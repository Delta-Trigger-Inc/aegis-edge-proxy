"""Performance and resource-bound regression tests for the outbound SMTP relay proxy.

These tests assert observable behavior (wire protocol, socket options, TLS context reuse,
bounded concurrency/memory/FDs, throughput) rather than private implementation details,
so they remain valid across performance refactors of server.py, server_config.py,
proxy_runtime.py and bounded_stream.py.

Four tests are marked strict=False xfail against pre-optimization source because they
cover newly required performance behaviors (TCP_NODELAY on accepted/upstream sockets,
backlog >= 1024 for small connection caps, and reload() reusing SSLContext/signing key).
They XPASS automatically once the optimization worker's changes are merged.
"""

from __future__ import annotations

import gc
import json
import os
import selectors
import socket
import ssl
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import proxy_runtime
import server as server_mod
from bounded_stream import RelayMultiplexer, relay
from proxy_runtime import (
    PROTOCOL_VERSION,
    _client_context,
    _native_request,
    _private_key,
    _receive_frame,
    _send_frame,
    _verify_signed,
)
from server import Server

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT = 30.0


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("perf")
    out = tmp / "pair"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/create_pair.py"),
            "--deployment-mode",
            "test",
            "--edge-peer-cidr",
            "127.0.0.1/32",
            "--edge-id",
            "edge-test",
            "--proxy-id",
            "proxy-test",
            "--endpoint-id",
            "endpoint-test",
            "--source-ip",
            "127.0.0.1",
            "--server-name",
            "proxy.test",
            "--allowed-destination-cidr",
            "127.0.0.1/32",
            "--output",
            str(out),
        ],
        check=True,
        capture_output=True,
    )
    cfg = json.loads((out / "proxy" / "config.json").read_text())
    for key in ("ca_file", "server_cert", "server_key", "proxy_signing_key"):
        cfg[key] = str(out / "proxy" / Path(cfg[key]).name)
    for client in cfg["authorized_clients"]:
        client["signing_public_key"] = str(
            out / "proxy" / Path(client["signing_public_key"]).name
        )
    cfg["health_file"] = str(tmp / "health.json")
    return out, tmp, cfg


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _write_config(path: Path, cfg: dict) -> None:
    path.write_text(json.dumps(cfg))
    path.chmod(0o600)


def _make_server(bundle, **overrides):
    out, tmp, base_cfg = bundle
    cfg = json.loads(json.dumps(base_cfg))
    defaults = {
        "listen_port": _free_port(),
        "maximum_connections": 64,
        "maximum_new_connections_per_second": 2048,
        "connect_timeout": 2,
        "header_timeout": 5,
        "idle_timeout": 15,
        "session_timeout": 30,
        "drain_timeout": 2,
    }
    defaults.update(overrides)
    cfg.update(defaults)
    path = tmp / f"config-{cfg['listen_port']}-{time.monotonic_ns()}.json"
    _write_config(path, cfg)
    return out, path, cfg, Server(str(path), allow_test=True)


class _EchoServer:
    """Concurrent loopback TCP echo peer used as a fake SMTP destination."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(256)
        # Wake accept() on close() via loopback connect rather than close(fd) alone
        # (closing a listening socket from another thread does not interrupt accept on Linux).
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.conns = 0
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def _accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if self.stop.is_set():
                conn.close()
                return
            with self._lock:
                self.conns += 1
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    @staticmethod
    def _echo(conn):
        try:
            conn.settimeout(TIMEOUT)
            while data := conn.recv(65536):
                conn.sendall(data)
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop.set()
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=1):
                pass
        except OSError:
            pass
        self._thread.join(timeout=2)
        try:
            self.sock.close()
        except OSError:
            pass


def _remap_destination_port(monkeypatch, remote_port: int) -> None:
    """Translate protocol-mandated destination port 25 to a loopback test listener.

    Keeps admission and destination-port validation in Server untouched while letting
    non-root CI connect to a fake SMTP peer. Handles both blocking connect() and
    non-blocking connect_ex() upstream implementations.
    """
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex

    def translate(address):
        if isinstance(address, tuple) and len(address) == 2 and address[1] == 25:
            return (address[0], remote_port)
        return address

    monkeypatch.setattr(
        socket.socket,
        "connect",
        lambda self, address: original_connect(self, translate(address)),
    )
    monkeypatch.setattr(
        socket.socket,
        "connect_ex",
        lambda self, address: original_connect_ex(self, translate(address)),
    )


class _ProxyProcess:
    """In-process Server.serve() loop on a background thread with graceful stop."""

    def __init__(self, srv: Server):
        self.srv = srv
        self.thread = threading.Thread(target=srv.serve, daemon=True)

    def __enter__(self):
        original_signal = server_mod.signal.signal
        server_mod.signal.signal = lambda *_args, **_kwargs: None
        self._original_signal = original_signal
        self.thread.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.srv.config.listen_port), 0.2).close()
                break
            except OSError:
                time.sleep(0.02)
        return self

    def __exit__(self, *_exc):
        self.srv.stopping = True
        self.srv._pending_signals.append("stop")
        self.thread.join(timeout=10)
        if self.thread.is_alive():
            self.srv.listener.close()
            self.thread.join(timeout=5)
        server_mod.signal.signal = self._original_signal


def _edge_args(out: Path) -> SimpleNamespace:
    edge = out / "edge"
    return SimpleNamespace(
        proxy_host="127.0.0.1",
        proxy_port=0,
        edge_id="edge-test",
        proxy_id="proxy-test",
        endpoint_id="endpoint-test",
        configuration_version="1",
        connect_timeout=5,
        header_timeout=5,
        ca_file=str(edge / "ca.pem"),
        client_cert=str(edge / "client.pem"),
        client_key=str(edge / "client.key"),
        edge_signing_key=str(edge / "edge-signing.key"),
        proxy_signing_public_key=str(edge / "proxy-signing-public.pem"),
        proxy_server_name="proxy.test",
        no_client_cert=False,
        channel_binding_mismatch=False,
    )


def _open_session(out: Path, port: int, *, request_id: str | None = None):
    """Perform the full mTLS + Ed25519 challenge/response admission handshake."""
    args = _edge_args(out)
    args.proxy_port = port
    verify_key = serialization.load_pem_public_key(
        (out / "edge" / "proxy-signing-public.pem").read_bytes()
    )
    raw = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    context, signing_key, _ = proxy_runtime._client_credentials(args)
    tls = context.wrap_socket(raw, server_hostname="proxy.test")
    try:
        tls.settimeout(TIMEOUT)
        hello = _verify_signed(_receive_frame(tls), verify_key)
        assert hello["version"] == PROTOCOL_VERSION
        request = _native_request(
            args,
            destination="127.0.0.1",
            destination_port=25,
            channel_binding=tls.get_channel_binding("tls-unique"),
            challenge=hello["challenge"],
            request_id=request_id,
            signing_key=signing_key,
        )
        _send_frame(tls, request)
        response = _verify_signed(_receive_frame(tls), verify_key)
        assert response["status"] == "accepted", response
        assert response["reason"] == "connection_admitted"
        return tls
    except BaseException:
        tls.close()
        raise


def _exchange_echo(sock, payload: bytes, *, tls: bool = True) -> None:
    """Send `payload` and assert the peer echoes it exactly with non-blocking I/O.

    Uses a selector loop so send and receive make progress concurrently (avoids
    deadlock when both endpoints have full buffers) and only this thread touches
    the socket/SSLSocket. Restores the previous blocking/timeout state on exit.
    """
    try:
        original_timeout = sock.gettimeout()
    except OSError:
        original_timeout = None
    sock.setblocking(False)
    view = memoryview(payload)
    sent = 0
    received = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            write_registered = len(payload) > 0
            selector.register(
                sock,
                selectors.EVENT_READ | (selectors.EVENT_WRITE if write_registered else 0),
            )
            deadline = time.monotonic() + TIMEOUT
            while len(received) < len(payload):
                if write_registered and sent >= len(payload):
                    selector.modify(sock, selectors.EVENT_READ)
                    write_registered = False
                remaining = deadline - time.monotonic()
                assert remaining > 0, "echo exchange timed out"
                try:
                    events = selector.select(timeout=min(remaining, 1.0))
                except (OSError, ValueError):
                    events = []
                if not events:
                    # Poll SSL pending data too (TLS records already in OpenSSL buffers).
                    try:
                        if not sock.pending():
                            continue
                    except (AttributeError, OSError):
                        continue
                masks = [m for _key, m in events]
                if not masks:
                    masks = [selectors.EVENT_READ | (selectors.EVENT_WRITE if sent < len(payload) else 0)]
                for mask in masks:
                    if sent < len(payload) and (
                        mask & selectors.EVENT_WRITE
                        or (tls and getattr(sock, "pending", lambda: 0)() > 0)
                    ):
                        try:
                            n = sock.send(view[sent : sent + 65536])
                            sent += n
                            if write_registered and sent >= len(payload):
                                selector.modify(sock, selectors.EVENT_READ)
                                write_registered = False
                        except (BlockingIOError, ssl.SSLWantWriteError):
                            pass
                        except ssl.SSLWantReadError:
                            pass
                        except OSError as exc:
                            raise AssertionError(f"send failed during echo: {exc}") from exc
                    if mask & selectors.EVENT_READ or (
                        tls and getattr(sock, "pending", lambda: 0)() > 0
                    ):
                        try:
                            chunk = sock.recv(65536)
                        except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                            continue
                        except OSError as exc:
                            raise AssertionError(f"recv failed during echo: {exc}") from exc
                        if not chunk:
                            raise AssertionError("unexpected EOF before echo completed")
                        received.extend(chunk)
            assert bytes(received) == payload
    finally:
        try:
            sock.settimeout(original_timeout)
        except OSError:
            pass


def _tcp_pair():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    cli = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
    acc, _ = srv.accept()
    srv.close()
    return acc, cli


def _tls_pair(server_ctx, client_ctx):
    srv_raw, cli_raw = _tcp_pair()
    cli_raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    srv_raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    box = []

    def handshake():
        box.append(client_ctx.wrap_socket(cli_raw, server_hostname="proxy.test"))

    thread = threading.Thread(target=handshake, daemon=True)
    thread.start()
    server_tls = server_ctx.wrap_socket(srv_raw, server_side=True)
    thread.join(timeout=10)
    assert box
    return server_tls, box[0]


@pytest.fixture
def tls_contexts(bundle):
    out, _, _ = bundle
    proxy_dir = out / "proxy"
    edge_dir = out / "edge"
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.verify_mode = ssl.CERT_REQUIRED
    server_ctx.load_cert_chain(str(proxy_dir / "server.pem"), str(proxy_dir / "server.key"))
    server_ctx.load_verify_locations(str(proxy_dir / "ca.pem"))
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    client_ctx.load_verify_locations(str(edge_dir / "ca.pem"))
    client_ctx.load_cert_chain(str(edge_dir / "client.pem"), str(edge_dir / "client.key"))
    return server_ctx, client_ctx


# ---------------------------------------------------------------------------
# Socket options, backlog and SSLContext reuse
# ---------------------------------------------------------------------------


def test_listener_backlog_is_at_least_1024_for_large_connection_cap(bundle, monkeypatch):
    recorded = []
    original_listen = socket.socket.listen

    def recording_listen(self, backlog=0):
        recorded.append(backlog)
        return original_listen(self, backlog)

    monkeypatch.setattr(socket.socket, "listen", recording_listen)

    _, _, _, srv = _make_server(
        bundle, maximum_connections=2048, maximum_new_connections_per_second=2048
    )
    try:
        assert recorded, "listener.listen() was not called during Server construction"
        assert all(backlog >= 1024 for backlog in recorded), recorded
    finally:
        srv.listener.close()


@pytest.mark.xfail(
    reason="New perf requirement (Worker 1): backlog >= 1024 for small maximum_connections; "
    "passes once listener.listen(max(1024, ...)) optimization lands",
    strict=False,
)
def test_listener_backlog_at_least_1024_even_for_small_connection_cap(bundle, monkeypatch):
    """New requirement: listen backlog is >=1024 regardless of maximum_connections."""
    recorded = []
    original_listen = socket.socket.listen

    def recording_listen(self, backlog=0):
        recorded.append(backlog)
        return original_listen(self, backlog)

    monkeypatch.setattr(socket.socket, "listen", recording_listen)

    _, _, _, srv = _make_server(
        bundle, maximum_connections=16, maximum_new_connections_per_second=16
    )
    try:
        assert recorded, "listener.listen() was not called during Server construction"
        assert all(backlog >= 1024 for backlog in recorded), recorded
    finally:
        srv.listener.close()


@pytest.mark.xfail(
    reason="New perf requirement (Worker 1): reload() reuses SSLContext/signing_key when files "
    "unchanged; passes once server_config/server reload caching lands",
    strict=False,
)
def test_reload_reuses_ssl_context_and_signing_key_when_files_unchanged(bundle, capsys):
    _, _, _, srv = _make_server(bundle)
    try:
        context_before = srv.config.tls_context
        key_before = srv.config.signing_key
        srv.reload()
        capsys.readouterr()
        assert srv.last_reload_ok is True
        assert srv.config.tls_context is context_before
        assert srv.config.signing_key is key_before
    finally:
        srv.listener.close()


def test_ssl_context_reused_across_many_connections(bundle, monkeypatch):
    echo = _EchoServer()
    _remap_destination_port(monkeypatch, echo.port)
    out, _, _, srv = _make_server(bundle)
    try:
        with _ProxyProcess(srv):
            # Warm client credential caches before installing server-side spies.
            warm = _open_session(out, srv.config.listen_port)
            _exchange_echo(warm, b"WARM")
            warm.close()

            context = srv.config.tls_context
            wrap_calls = []
            original_wrap_socket = ssl.SSLContext.wrap_socket

            def counting_wrap(self, *args, **kwargs):
                if self is context:
                    wrap_calls.append(args)
                return original_wrap_socket(self, *args, **kwargs)

            monkeypatch.setattr(ssl.SSLContext, "wrap_socket", counting_wrap)
            for _ in range(12):
                tls = _open_session(out, srv.config.listen_port)
                _exchange_echo(tls, b"PING")
                tls.close()
            assert len(wrap_calls) == 12, (
                f"expected all connections to reuse the same server SSLContext, "
                f"observed {len(wrap_calls)} wrap_socket calls on it"
            )
            assert srv.config.tls_context is context
    finally:
        srv.listener.close()
        echo.close()


@pytest.mark.xfail(
    reason="New perf requirement (Worker 1): TCP_NODELAY on upstream remote SMTP sockets; "
    "passes once server.py sets it",
    strict=False,
)
def test_upstream_remote_socket_sets_tcp_nodelay(bundle, monkeypatch):
    echo = _EchoServer()
    _remap_destination_port(monkeypatch, echo.port)
    recorded = []
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_close = socket.socket.close

    def _record_socket(sock, phase):
        try:
            nodelay = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)
        except OSError:
            nodelay = None
        recorded.append({"socket": sock, "phase": phase, "nodelay": nodelay})

    def connect(self, address):
        _record_socket(self, "connect")
        return original_connect(self, address)

    def connect_ex(self, address):
        _record_socket(self, "connect_ex")
        return original_connect_ex(self, address)

    def close(self):
        for entry in recorded:
            if entry["socket"] is self and entry["phase"] == "connect":
                _record_socket(self, "close")
                break
        return original_close(self)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket.socket, "close", close)

    out, _, _, srv = _make_server(bundle)
    try:
        with _ProxyProcess(srv):
            tls = _open_session(out, srv.config.listen_port)
            _exchange_echo(tls, b"NO-DELAY-CHECK\r\n")
            tls.close()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and not any(
                entry["phase"] == "close" for entry in recorded
            ):
                time.sleep(0.02)
            assert recorded, "upstream remote.connect() was never observed"
            assert any(entry["nodelay"] == 1 for entry in recorded), (
                "TCP_NODELAY not enabled on upstream remote socket(s): "
                + repr([(e["phase"], e["nodelay"]) for e in recorded])
            )
    finally:
        srv.listener.close()
        echo.close()


@pytest.mark.xfail(
    reason="New perf requirement (Worker 1): TCP_NODELAY on accepted client sockets; "
    "passes once server.py sets it",
    strict=False,
)
def test_accepted_client_socket_sets_tcp_nodelay(bundle, monkeypatch):
    echo = _EchoServer()
    _remap_destination_port(monkeypatch, echo.port)
    records = []

    class RecordingSocket(socket.socket):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._perf_record = {
                "accepted": False,
                "nodelay_set_value": None,
                "nodelay_at_accept": None,
                "nodelay_at_detach": None,
                "nodelay_at_close": None,
            }
            records.append(self._perf_record)

        def accept(self):
            sock, addr = super().accept()
            if isinstance(sock, RecordingSocket):
                patron = sock._perf_record
                patron["accepted"] = True
                try:
                    patron["nodelay_at_accept"] = sock.getsockopt(
                        socket.IPPROTO_TCP, socket.TCP_NODELAY
                    )
                except OSError:
                    patron["nodelay_at_accept"] = None
            return sock, addr

        def setsockopt(self, *args):
            result = super().setsockopt(*args)
            if (
                len(args) >= 2
                and args[0] == socket.IPPROTO_TCP
                and args[1] == socket.TCP_NODELAY
            ):
                self._perf_record["nodelay_set_value"] = args[2] if len(args) >= 3 else None
            return result

        def detach(self):
            try:
                self._perf_record["nodelay_at_detach"] = self.getsockopt(
                    socket.IPPROTO_TCP, socket.TCP_NODELAY
                )
            except OSError:
                self._perf_record["nodelay_at_detach"] = None
            return super().detach()

        def close(self):
            if self._perf_record["accepted"] and self._perf_record["nodelay_at_close"] is None:
                try:
                    self._perf_record["nodelay_at_close"] = self.getsockopt(
                        socket.IPPROTO_TCP, socket.TCP_NODELAY
                    )
                except OSError:
                    self._perf_record["nodelay_at_close"] = None
            return super().close()

    monkeypatch.setattr(socket, "socket", RecordingSocket)
    ssl_nodelay_set = []
    original_ssl_setsockopt = ssl.SSLSocket.setsockopt

    def ssl_setsockopt(self, *args):
        if (
            len(args) >= 2
            and args[0] == socket.IPPROTO_TCP
            and args[1] == socket.TCP_NODELAY
        ):
            ssl_nodelay_set.append(self)
        return original_ssl_setsockopt(self, *args)

    monkeypatch.setattr(ssl.SSLSocket, "setsockopt", ssl_setsockopt)
    out, _, _, srv = _make_server(bundle)
    try:
        with _ProxyProcess(srv):
            tls = _open_session(out, srv.config.listen_port)
            _exchange_echo(tls, b"CLIENT-NODELAY\r\n")
            tls.close()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if any(
                    r["accepted"] and r["nodelay_at_close"] is not None for r in records
                ):
                    break
                time.sleep(0.02)
        accepted = [r for r in records if r["accepted"]]
        assert accepted, "server accepted a connection but no accepted socket was tracked"
        assert any(
            r["nodelay_set_value"] == 1
            or r["nodelay_at_accept"] == 1
            or r["nodelay_at_detach"] == 1
            or r["nodelay_at_close"] == 1
            for r in accepted
        ), f"TCP_NODELAY not enabled on accepted client socket(s): {accepted}"
    finally:
        srv.listener.close()
        echo.close()


# ---------------------------------------------------------------------------
# proxy_runtime credential caches
# ---------------------------------------------------------------------------


def test_proxy_runtime_credential_caches_return_same_objects_and_avoid_pem_rereads(
    bundle, monkeypatch, tmp_path
):
    out, _, _, _ = _make_server(bundle)
    args = _edge_args(out)
    # Isolate the mutable signing key from the shared module-scoped fixture.
    temp_key = tmp_path / "edge-signing.key"
    temp_key.write_bytes((out / "edge" / "edge-signing.key").read_bytes())
    temp_key.chmod(0o600)
    args.edge_signing_key = str(temp_key)
    proxy_runtime._clear_credential_cache()
    try:
        context1 = _client_context(args)
        context2 = _client_context(args)
        assert context1 is context2
        key_path = args.edge_signing_key
        key1 = _private_key(key_path)
        key2 = _private_key(key_path)
        assert key1 is key2

        # Repeated calls must not re-read PEM contents from disk.
        opens = []
        original_read_bytes = Path.read_bytes

        def counting_read_bytes(self):
            opens.append(str(self))
            return original_read_bytes(self)

        monkeypatch.setattr(Path, "read_bytes", counting_read_bytes)
        for _ in range(10):
            assert _client_context(args) is context1
            assert _private_key(key_path) is key1
        assert not opens, f"credential cache unexpectedly re-read PEM files: {opens}"

        # Updating a credential file on disk invalidates the cache entry.
        private_path = Path(key_path)
        replacement = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        time.sleep(0.01)
        private_path.write_bytes(replacement)
        refreshed = _private_key(key_path)
        assert refreshed is not key1
        assert _private_key(key_path) is refreshed
    finally:
        proxy_runtime._clear_credential_cache()


# ---------------------------------------------------------------------------
# Bounded stream throughput, byte_limit, slow peer isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("size", [4 * 1024 * 1024, 8 * 1024 * 1024])
def test_multiplexer_large_bidirectional_transfer_throughput_and_accuracy(tls_contexts, size):
    server_ctx, client_ctx = tls_contexts
    mux = RelayMultiplexer(name="perf-mux-throughput")
    tls_srv, tls_cli = _tls_pair(server_ctx, client_ctx)
    rem_relay, rem_peer = _tcp_pair()
    rem_relay.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    rem_peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    rem_relay.settimeout(TIMEOUT)
    rem_peer.settimeout(TIMEOUT)

    result = {}
    done = threading.Event()

    def on_done(counts, reason):
        result["counts"] = list(counts)
        result["reason"] = reason
        done.set()

    mux.submit(
        tls_srv,
        rem_relay,
        idle_timeout=30,
        session_timeout=60,
        byte_limit=64 * 1024 * 1024,
        stopped=lambda: False,
        on_done=on_done,
    )

    up_payload = bytes([0x5A]) * size

    def tls_client_worker():
        _exchange_echo(tls_cli, up_payload)
        tls_cli.close()

    def remote_echo_worker():
        # Echo upstream bytes back downstream using two plain-TCP threads.
        def reader():
            try:
                while True:
                    chunk = rem_peer.recv(65536)
                    if not chunk:
                        break
                    rem_peer.sendall(chunk)
            except OSError:
                pass
            finally:
                try:
                    rem_peer.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        thread.join(timeout=TIMEOUT)

    tls_thread = threading.Thread(target=tls_client_worker, daemon=True)
    remote_thread = threading.Thread(target=remote_echo_worker, daemon=True)
    started = time.monotonic()
    tls_thread.start()
    remote_thread.start()
    try:
        assert done.wait(timeout=45), "multiplexer did not finish large transfer in time"
        elapsed = time.monotonic() - started
        tls_thread.join(timeout=TIMEOUT)
        remote_thread.join(timeout=TIMEOUT)
        assert result["reason"] == "stream_closed"
        assert result["counts"] == [size, size]
        # Generous CI-safe sanity bounds: bidirectionally echoed aggregate traffic is 2*size.
        assert elapsed < 30.0, f"bidirectional transfer took {elapsed:.2f}s"
        assert 2 * size / max(elapsed, 1e-6) > 1.0, f"throughput too low: {elapsed:.2f}s"
    finally:
        mux.close(timeout=5)
        for sock in (tls_cli, rem_peer, tls_srv, rem_relay):
            try:
                sock.close()
            except OSError:
                pass


def test_multiplexer_slow_stalled_peer_does_not_block_healthy_streams(tls_contexts):
    server_ctx, client_ctx = tls_contexts
    mux = RelayMultiplexer(name="perf-mux-slow-isolation")
    healthy_results = {}
    healthy_done = threading.Event()
    sockets = []
    try:
        # Healthy stream pair.
        h_tls_srv, h_tls_cli = _tls_pair(server_ctx, client_ctx)
        h_rem_relay, h_rem_peer = _tcp_pair()
        sockets.extend([h_tls_cli, h_rem_peer, h_tls_srv, h_rem_relay])

        # Stalled stream: remote peer never reads, so mux->remote backpressure builds.
        s_tls_srv, s_tls_cli = _tls_pair(server_ctx, client_ctx)
        s_rem_relay, s_rem_peer = _tcp_pair()
        s_rem_peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sockets.extend([s_tls_cli, s_rem_peer, s_tls_srv, s_rem_relay])

        def healthy_cb(counts, reason):
            healthy_results["counts"] = list(counts)
            healthy_results["reason"] = reason
            healthy_done.set()
            for sock in (h_tls_srv, h_rem_relay):
                try:
                    sock.close()
                except OSError:
                    pass

        def slow_cb(counts, reason):
            for sock in (s_tls_srv, s_rem_relay):
                try:
                    sock.close()
                except OSError:
                    pass

        mux.submit(
            s_tls_srv,
            s_rem_relay,
            idle_timeout=10,
            session_timeout=15,
            byte_limit=64 * 1024 * 1024,
            stopped=lambda: False,
            on_done=slow_cb,
        )

        def stall_writer():
            try:
                s_tls_cli.settimeout(3)
                s_tls_cli.sendall(b"S" * (2 * 1024 * 1024))
            except OSError:
                pass

        threading.Thread(target=stall_writer, daemon=True).start()
        time.sleep(0.1)

        mux.submit(
            h_tls_srv,
            h_rem_relay,
            idle_timeout=10,
            session_timeout=15,
            byte_limit=8 * 1024 * 1024,
            stopped=lambda: False,
            on_done=healthy_cb,
        )

        payload = b"H" * (2 * 1024 * 1024)
        h_rem_peer.settimeout(TIMEOUT)

        def healthy_peer():
            healthy_peer.error = None
            try:
                got = bytearray()
                while len(got) < len(payload):
                    chunk = h_rem_peer.recv(65536)
                    assert chunk
                    got.extend(chunk)
                assert bytes(got) == payload
            except BaseException as exc:
                healthy_peer.error = exc

        healthy_peer.error = None
        peer_thread = threading.Thread(target=healthy_peer, daemon=True)
        peer_thread.start()
        started = time.monotonic()
        h_tls_cli.settimeout(TIMEOUT)
        h_tls_cli.sendall(payload)
        peer_thread.join(timeout=10)
        assert not peer_thread.is_alive(), "healthy stream blocked by stalled peer"
        if healthy_peer.error is not None:
            raise healthy_peer.error
        elapsed = time.monotonic() - started
        assert elapsed < 8.0
        # Healthy transfer completed while the stalled stream remained blocked.
        # Half-close both healthy endpoints so the mux observes clean EOF both ways.
        h_tls_cli.close()
        try:
            h_rem_peer.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            h_rem_peer.settimeout(1)
            while h_rem_peer.recv(65536):
                pass
        except OSError:
            pass
        assert healthy_done.wait(timeout=10), "healthy stream did not finish after close"
        assert healthy_results["reason"] in {"stream_closed", "connection_closed"}
        assert healthy_results["counts"][0] == len(payload)
    finally:
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass
        mux.close(timeout=5)


def test_multiplexer_byte_limit_still_enforced_for_large_payload(tls_contexts):
    server_ctx, client_ctx = tls_contexts
    mux = RelayMultiplexer(name="perf-mux-byte-limit")
    tls_srv, tls_cli = _tls_pair(server_ctx, client_ctx)
    rem_relay, rem_peer = _tcp_pair()
    done = threading.Event()
    result = {}

    def cb(counts, reason):
        result["counts"] = list(counts)
        result["reason"] = reason
        done.set()

    mux.submit(
        tls_srv,
        rem_relay,
        idle_timeout=5,
        session_timeout=15,
        byte_limit=64 * 1024,
        stopped=lambda: False,
        on_done=cb,
    )
    try:
        tls_cli.settimeout(5)
        rem_peer.settimeout(5)

        def drain():
            try:
                while rem_peer.recv(65536):
                    pass
            except OSError:
                pass

        threading.Thread(target=drain, daemon=True).start()
        try:
            tls_cli.sendall(b"B" * (64 * 1024 + 4096))
        except OSError:
            pass
        assert done.wait(timeout=5)
        assert result["reason"] == "byte_limit"
        assert result["counts"][0] <= 64 * 1024
    finally:
        mux.close(timeout=5)
        for sock in (tls_cli, rem_peer, tls_srv, rem_relay):
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# High-concurrency end-to-end sessions through Server
# ---------------------------------------------------------------------------


def _run_echo_sessions(out: Path, port: int, n_sessions: int, payload_size: int):
    def one(idx: int):
        payload = f"MSG-{idx:04d}-".encode() + (bytes([idx % 251]) * payload_size)
        tls = _open_session(out, port)
        try:
            _exchange_echo(tls, payload)
        finally:
            tls.close()
        return len(payload)

    results = []
    with ThreadPoolExecutor(max_workers=min(8, n_sessions)) as pool:
        futures = [pool.submit(one, idx) for idx in range(n_sessions)]
        for fut in futures:
            results.append(fut.result(timeout=60))
    assert results == [
        len(f"MSG-{idx:04d}-".encode()) + payload_size for idx in range(n_sessions)
    ]


def _open_fd_count():
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return None


def _rss_bytes():
    try:
        # /proc/self/statm field 2 is resident set size in pages.
        parts = Path("/proc/self/statm").read_text().split()
        return int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return None


def test_high_concurrency_parallel_sessions_bounded_threads_fds_and_memory(
    bundle, monkeypatch
):
    echo = _EchoServer()
    _remap_destination_port(monkeypatch, echo.port)
    out, _, _, srv = _make_server(
        bundle,
        maximum_connections=128,
        maximum_new_connections_per_second=2048,
    )
    n_sessions = 96
    payload_size = 32 * 1024
    try:
        with _ProxyProcess(srv):
            gc.collect()
            baseline_fds = _open_fd_count()
            baseline_rss = _rss_bytes()
            baseline_threads = threading.active_count()
            started = time.monotonic()
            _run_echo_sessions(out, srv.config.listen_port, n_sessions, payload_size)
            elapsed = time.monotonic() - started

            # All sessions must finalize and be removed from active tracking.
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and (
                len(srv.sessions) > 0 or srv.completed < n_sessions
            ):
                time.sleep(0.05)
            assert srv.completed == n_sessions, (
                f"expected {n_sessions} completed sessions, got {srv.completed}"
            )
            assert len(srv.sessions) == 0

            # Thread count must not grow linearly per connection (mux design).
            # The client test harness uses at most 8 worker threads; server owns a
            # fixed handshake/connector/mux/evidence set independent of connection count.
            assert threading.active_count() <= baseline_threads + 16, (
                f"thread count grew from {baseline_threads} to {threading.active_count()}"
            )

            # No FD leaks: allow generous GC/temporary tolerance.
            gc.collect()
            if baseline_fds is not None:
                deadline = time.monotonic() + 5
                after_fds = _open_fd_count()
                while time.monotonic() < deadline and after_fds > baseline_fds + 16:
                    time.sleep(0.1)
                    gc.collect()
                    after_fds = _open_fd_count()
                assert after_fds <= baseline_fds + 16, (
                    f"FD leak suspected: baseline={baseline_fds}, after={after_fds}"
                )

            # Bounded memory: RSS delta must stay well under a generous ceiling and
            # not scale with aggregate payload (3 MB here) or per-session buffers.
            if baseline_rss is not None:
                after_rss = _rss_bytes()
                if after_rss is not None:
                    delta = after_rss - baseline_rss
                    assert delta < 100 * 1024 * 1024, (
                        f"RSS grew by {delta / (1024 * 1024):.1f} MB across {n_sessions} sessions"
                    )
            assert elapsed < 60.0, f"session batch took too long: {elapsed:.2f}s"
    finally:
        srv.listener.close()
        echo.close()


def test_aggregate_throughput_benchmark_smoke(bundle, monkeypatch, capsys):
    echo = _EchoServer()
    _remap_destination_port(monkeypatch, echo.port)
    out, _, _, srv = _make_server(
        bundle,
        maximum_connections=64,
        maximum_new_connections_per_second=2048,
    )
    n_sessions = 32
    payload_size = 1024 * 1024  # 32 MB each direction => 64 MB aggregate traffic
    try:
        with _ProxyProcess(srv):
            started = time.monotonic()
            _run_echo_sessions(out, srv.config.listen_port, n_sessions, payload_size)
            elapsed = time.monotonic() - started
            aggregate_bytes = 2 * n_sessions * (payload_size + 16)
            throughput_mb_s = aggregate_bytes / max(elapsed, 1e-6) / (1024 * 1024)
            with capsys.disabled():
                print(
                    f"\n[perf] {n_sessions} parallel sessions, "
                    f"{aggregate_bytes / (1024 * 1024):.1f} MB aggregate in "
                    f"{elapsed:.2f}s ({throughput_mb_s:.1f} MB/s)"
                )
            assert elapsed < 60.0, f"aggregate throughput too slow: {elapsed:.2f}s"
    finally:
        srv.listener.close()
        echo.close()


def test_capacity_limit_rejected_connection_without_deadlock(bundle, monkeypatch):
    echo = _EchoServer()
    _remap_destination_port(monkeypatch, echo.port)
    out, _, _, srv = _make_server(
        bundle,
        maximum_connections=4,
        maximum_new_connections_per_second=2048,
    )
    accepted = []
    try:
        with _ProxyProcess(srv):
            for _ in range(4):
                accepted.append(_open_session(out, srv.config.listen_port))
            # A 5th connection must be rejected/closed (capacity bound).
            extra = socket.create_connection(
                ("127.0.0.1", srv.config.listen_port), timeout=5
            )
            extra.settimeout(5)
            try:
                data = extra.recv(16)
            except socket.timeout:
                raise AssertionError(
                    "connection beyond maximum_connections was not rejected (timed out)"
                ) from None
            except OSError:
                data = b""
            assert data == b"", "connection beyond maximum_connections was not rejected"
            extra.close()
            # Existing sessions remain healthy and can complete normally.
            for tls in accepted:
                _exchange_echo(tls, b"STILL-OK")
                tls.close()
            accepted.clear()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and (
                srv.completed < 4 or len(srv.sessions) > 0
            ):
                time.sleep(0.05)
            assert srv.completed == 4
            assert srv.rejected >= 1
    finally:
        for tls in accepted:
            try:
                tls.close()
            except OSError:
                pass
        srv.listener.close()
        echo.close()


def test_relay_function_single_thread_large_transfer_regression(tls_contexts):
    server_ctx, client_ctx = tls_contexts
    tls_srv, tls_cli = _tls_pair(server_ctx, client_ctx)
    rem_relay, rem_peer = _tcp_pair()
    payload = b"R" * (4 * 1024 * 1024)
    ack = b"ACK-" + b"Z" * 100
    got = bytearray()
    result = {}

    def client_worker():
        tls_cli.settimeout(TIMEOUT)
        got_peer = bytearray()

        def peer_reader():
            rem_peer.settimeout(TIMEOUT)
            while len(got_peer) < len(payload):
                chunk = rem_peer.recv(65536)
                assert chunk
                got_peer.extend(chunk)
            rem_peer.sendall(ack)
            try:
                rem_peer.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        reader = threading.Thread(target=peer_reader, daemon=True)
        reader.start()
        tls_cli.sendall(payload)
        while len(got) < len(ack):
            chunk = tls_cli.recv(4096)
            assert chunk
            got.extend(chunk)
        reader.join(timeout=TIMEOUT)
        assert bytes(got_peer) == payload
        tls_cli.close()

    thread = threading.Thread(target=client_worker, daemon=True)
    thread.start()
    try:
        counts, reason = relay(
            tls_srv,
            rem_relay,
            idle_timeout=10,
            session_timeout=30,
            byte_limit=64 * 1024 * 1024,
            stopped=lambda: False,
        )
        result["counts"] = counts
        result["reason"] = reason
    finally:
        tls_srv.close()
        rem_relay.close()
    thread.join(timeout=TIMEOUT)
    assert result["reason"] == "stream_closed"
    assert result["counts"] == [len(payload), len(ack)]
    assert bytes(got) == ack
