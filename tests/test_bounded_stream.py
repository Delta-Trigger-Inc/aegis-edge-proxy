from __future__ import annotations

import json
import selectors
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import bounded_stream
from bounded_stream import relay

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def tls_contexts(tmp_path):
    out = tmp_path / "pair"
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
    proxy_dir = out / "proxy"
    edge_dir = out / "edge"
    cfg = json.loads((proxy_dir / "config.json").read_text())
    assert cfg["proxy_id"] == "proxy-test"

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.verify_mode = ssl.CERT_REQUIRED
    server_ctx.load_cert_chain(str(proxy_dir / "server.pem"), str(proxy_dir / "server.key"))
    server_ctx.load_verify_locations(str(proxy_dir / "ca.pem"))
    server_ctx.num_tickets = 0
    server_ctx.options |= ssl.OP_NO_TICKET

    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    client_ctx.load_verify_locations(str(edge_dir / "ca.pem"))
    client_ctx.load_cert_chain(str(edge_dir / "client.pem"), str(edge_dir / "client.key"))
    return server_ctx, client_ctx


def _tcp_pair():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    cli = socket.create_connection(("127.0.0.1", port))
    acc, _ = srv.accept()
    srv.close()
    return acc, cli


def _tls_pair(server_ctx, client_ctx):
    s_raw, c_raw = _tcp_pair()
    client_box = []

    def handshake_client():
        client_box.append(client_ctx.wrap_socket(c_raw, server_hostname="proxy.test"))

    t = threading.Thread(target=handshake_client, daemon=True)
    t.start()
    s_tls = server_ctx.wrap_socket(s_raw, server_side=True)
    t.join(timeout=5)
    assert client_box
    return s_tls, client_box[0]


def test_plain_tcp_half_close_does_not_truncate_unread_tls_bytes(tls_contexts):
    server_ctx, client_ctx = tls_contexts
    tls_srv, tls_cli = _tls_pair(server_ctx, client_ctx)
    remote_relay, remote_peer = _tcp_pair()

    received_by_remote = bytearray()
    remote_half_closed = threading.Event()

    def remote_worker():
        try:
            remote_peer.sendall(b"220 ready\r\n")
            # Plain-TCP peer half-closes its write side while continuing to read from TLS.
            remote_peer.shutdown(socket.SHUT_WR)
            remote_half_closed.set()
            remote_peer.settimeout(5)
            while True:
                chunk = remote_peer.recv(4096)
                if not chunk:
                    break
                received_by_remote.extend(chunk)
        finally:
            remote_peer.close()

    def tls_client_worker():
        try:
            tls_cli.settimeout(5)
            banner = tls_cli.recv(64)
            assert banner == b"220 ready\r\n"
            assert remote_half_closed.wait(timeout=2)
            # Wait briefly so relay has definitely processed remote EOF (read_remote=False).
            time.sleep(0.05)
            tls_cli.sendall(b"DATA-AFTER-REMOTE-SHUT-WR-" + b"X" * 4096)
        finally:
            tls_cli.close()

    t_remote = threading.Thread(target=remote_worker, daemon=True)
    t_client = threading.Thread(target=tls_client_worker, daemon=True)
    t_remote.start()
    t_client.start()
    try:
        counts, reason = relay(
            tls_srv,
            remote_relay,
            idle_timeout=5,
            session_timeout=10,
            byte_limit=1024 * 1024,
            stopped=lambda: False,
        )
    finally:
        tls_srv.close()
        remote_relay.close()
    t_remote.join(timeout=5)
    t_client.join(timeout=5)

    expected = b"DATA-AFTER-REMOTE-SHUT-WR-" + b"X" * 4096
    assert reason == "stream_closed"
    assert bytes(received_by_remote) == expected
    assert counts == [len(expected), len(b"220 ready\r\n")]


def test_relay_uses_default_selector_not_select_select(tls_contexts, monkeypatch):
    server_ctx, client_ctx = tls_contexts
    tls_srv, tls_cli = _tls_pair(server_ctx, client_ctx)
    remote_relay, remote_peer = _tcp_pair()

    selector_used = {"count": 0}
    real_default_selector = selectors.DefaultSelector

    def tracking_selector():
        selector_used["count"] += 1
        return real_default_selector()

    monkeypatch.setattr(bounded_stream.selectors, "DefaultSelector", tracking_selector)

    def peer_exchange():
        try:
            remote_peer.settimeout(5)
            assert remote_peer.recv(32) == b"ping"
            remote_peer.sendall(b"pong")
        finally:
            remote_peer.close()

    def tls_exchange():
        try:
            tls_cli.settimeout(5)
            tls_cli.sendall(b"ping")
            assert tls_cli.recv(32) == b"pong"
        finally:
            tls_cli.close()

    t1 = threading.Thread(target=peer_exchange, daemon=True)
    t2 = threading.Thread(target=tls_exchange, daemon=True)
    t1.start()
    t2.start()
    try:
        counts, reason = relay(
            tls_srv,
            remote_relay,
            idle_timeout=5,
            session_timeout=10,
            byte_limit=1024 * 1024,
            stopped=lambda: False,
        )
    finally:
        tls_srv.close()
        remote_relay.close()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert selector_used["count"] == 1
    assert reason == "stream_closed"
    assert counts == [4, 4]


def test_relay_multiplexer_handles_100_concurrent_tls_streams_on_one_thread(tls_contexts):
    from bounded_stream import RelayMultiplexer

    server_ctx, client_ctx = tls_contexts
    mux = RelayMultiplexer(name="test-mux-100")
    n_streams = 100
    results: list[tuple[list[int], str] | None] = [None] * n_streams
    done_events = [threading.Event() for _ in range(n_streams)]
    threads_before = threading.active_count()

    pairs = []
    try:
        for idx in range(n_streams):
            tls_srv, tls_cli = _tls_pair(server_ctx, client_ctx)
            remote_relay, remote_peer = _tcp_pair()
            pairs.append((idx, tls_srv, tls_cli, remote_relay, remote_peer))

            def make_cb(slot: int, s_tls, s_rem):
                def _cb(counts, reason):
                    results[slot] = (counts, reason)
                    try:
                        s_tls.close()
                    except OSError:
                        pass
                    try:
                        s_rem.close()
                    except OSError:
                        pass
                    done_events[slot].set()

                return _cb

            mux.submit(
                tls_srv,
                remote_relay,
                idle_timeout=10,
                session_timeout=20,
                byte_limit=1024 * 1024,
                stopped=lambda: False,
                on_done=make_cb(idx, tls_srv, remote_relay),
            )

        # Wait briefly so all 100 streams are registered simultaneously on the single mux thread.
        time.sleep(0.05)
        assert mux.active_count() == n_streams
        assert threading.active_count() <= threads_before + 2

        # Exchange bidirectional SMTP-sized payloads across all 100 concurrent TLS streams.
        def drive_stream(idx, _tls_srv, tls_cli, _rem_relay, remote_peer):
            payload = f"MAIL-{idx:04d}-".encode() + (b"X" * 2048)
            reply = f"250 2.0.0 Ok {idx:04d}\r\n".encode()
            try:
                tls_cli.settimeout(10)
                remote_peer.settimeout(10)
                remote_peer.sendall(b"220 mx.test ESMTP\r\n")
                assert tls_cli.recv(64) == b"220 mx.test ESMTP\r\n"
                tls_cli.sendall(payload)
                got = bytearray()
                while len(got) < len(payload):
                    chunk = remote_peer.recv(4096)
                    assert chunk
                    got.extend(chunk)
                assert bytes(got) == payload
                remote_peer.sendall(reply)
                # Plain-TCP peer half-closes write side while TLS client drains reply.
                remote_peer.shutdown(socket.SHUT_WR)
                got_reply = bytearray()
                while len(got_reply) < len(reply):
                    chunk = tls_cli.recv(4096)
                    assert chunk
                    got_reply.extend(chunk)
                assert bytes(got_reply) == reply
            finally:
                tls_cli.close()
                remote_peer.close()

        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=20) as client_pool:
            futs = [client_pool.submit(drive_stream, *item) for item in pairs]
            for fut in futs:
                fut.result(timeout=15)

        for idx, ev in enumerate(done_events):
            assert ev.wait(timeout=10), f"stream {idx} did not finish"
            counts, reason = results[idx]
            assert reason == "stream_closed"
            assert counts[0] == len(f"MAIL-{idx:04d}-".encode()) + 2048
            assert counts[1] == len(b"220 mx.test ESMTP\r\n") + len(
                f"250 2.0.0 Ok {idx:04d}\r\n".encode()
            )
        assert mux.active_count() == 0
    finally:
        mux.close(timeout=5)
        for _, tls_srv, tls_cli, rem_relay, rem_peer in pairs:
            for s in (tls_srv, tls_cli, rem_relay, rem_peer):
                try:
                    s.close()
                except OSError:
                    pass


def test_relay_multiplexer_administrative_close_and_byte_limit(tls_contexts):
    from bounded_stream import RelayMultiplexer

    server_ctx, client_ctx = tls_contexts
    mux = RelayMultiplexer(name="test-mux-limits")
    try:
        # 1. Byte limit enforcement
        tls_srv, tls_cli = _tls_pair(server_ctx, client_ctx)
        rem_relay, rem_peer = _tcp_pair()
        done1 = threading.Event()
        res1: list[tuple[list[int], str]] = []
        mux.submit(
            tls_srv,
            rem_relay,
            idle_timeout=5,
            session_timeout=10,
            byte_limit=100,
            stopped=lambda: False,
            on_done=lambda c, r: (res1.append((c, r)), done1.set()),
        )
        try:
            tls_cli.sendall(b"A" * 256)
            assert done1.wait(timeout=5)
            assert res1[0][1] == "byte_limit"
        finally:
            for s in (tls_srv, tls_cli, rem_relay, rem_peer):
                s.close()

        # 2. Immediate administrative_close wakeup (<250ms)
        tls_srv2, tls_cli2 = _tls_pair(server_ctx, client_ctx)
        rem_relay2, rem_peer2 = _tcp_pair()
        flag = {"closed": False}
        done2 = threading.Event()
        res2: list[tuple[list[int], str]] = []
        mux.submit(
            tls_srv2,
            rem_relay2,
            idle_timeout=30,
            session_timeout=60,
            byte_limit=1024 * 1024,
            stopped=lambda: flag["closed"],
            on_done=lambda c, r: (res2.append((c, r)), done2.set()),
        )
        try:
            time.sleep(0.02)
            t0 = time.monotonic()
            flag["closed"] = True
            mux.wake()
            assert done2.wait(timeout=2)
            elapsed = time.monotonic() - t0
            assert res2[0][1] == "administrative_close"
            assert elapsed < 0.5
        finally:
            for s in (tls_srv2, tls_cli2, rem_relay2, rem_peer2):
                s.close()
    finally:
        mux.close(timeout=5)
