import hashlib
import ipaddress
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization

import proxy as proxy_cli
from proxy_runtime import PROTOCOL_VERSION, _native_request, _receive_frame, _send_frame, _signed
from server import Rejected, Server
from server_config import VERSION, load

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def pair(tmp_path):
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
    p = out / "proxy/config.json"
    cfg = json.loads(p.read_text())
    for key in ["ca_file", "server_cert", "server_key", "proxy_signing_key"]:
        cfg[key] = str(out / "proxy" / Path(cfg[key]).name)
    for client in cfg["authorized_clients"]:
        client["signing_public_key"] = str(out / "proxy" / Path(client["signing_public_key"]).name)
    cfg["health_file"] = str(tmp_path / "health.json")
    p.write_text(json.dumps(cfg))
    return out, p, cfg


def policy(pair):
    out, p, cfg = pair
    c = load(p, allow_test=True)
    s = object.__new__(Server)
    s.lock = threading.RLock()
    s.state = "active"
    s.generation = 1
    s.replays = {}
    s._replay_order = deque()
    a = SimpleNamespace(
        edge_id=c.edge_id,
        proxy_id=c.proxy_id,
        endpoint_id=c.endpoint_id,
        configuration_version=c.configuration_version,
        edge_signing_key=str(out / "edge/edge-signing.key"),
    )
    req = _native_request(
        a,
        destination="127.0.0.1",
        destination_port=25,
        channel_binding=b"bound-channel",
        challenge="a" * 64,
    )
    key = next(iter(c.client_keys.values()))
    private = serialization.load_pem_private_key(
        (out / "edge/edge-signing.key").read_bytes(), password=None
    )
    session = {
        "closed": False,
        "generation": 1,
        "challenge": req["challenge"],
        "deadline": time.monotonic() + 5,
    }
    return s, c, req, key, private, session


def resign(req, private, **updates):
    return _signed({**{k: v for k, v in req.items() if k != "signature"}, **updates}, private)


def test_production_never_accepts_fixture_mode_implicitly(pair):
    with pytest.raises(ValueError, match="test_mode"):
        load(pair[1])


@pytest.mark.parametrize(
    "field,value",
    [
        ("maximum_connections", True),
        ("header_timeout", float("nan")),
        ("idle_timeout", 0),
        ("maximum_new_connections_per_second", 0),
        ("maximum_session_bytes", 2**40),
    ],
)
def test_invalid_limits_fail_before_listen(pair, field, value):
    _, p, cfg = pair
    cfg[field] = value
    p.write_text(json.dumps(cfg))
    with pytest.raises(ValueError):
        load(p, allow_test=True)


def test_world_readable_private_key_rejected(pair):
    out, p, cfg = pair
    (out / "proxy/server.key").chmod(0o644)
    with pytest.raises(ValueError, match="permissions"):
        load(p, allow_test=True)


def test_exact_signed_admission_and_replay(pair):
    s, c, r, key, private, session = policy(pair)
    assert (
        s.admit(r, b"bound-channel", key, ipaddress.ip_address("127.0.0.1"), c, session)[0]
        == "127.0.0.1"
    )
    with pytest.raises(Rejected, match="challenge_invalid"):
        s.admit(r, b"bound-channel", key, ipaddress.ip_address("127.0.0.1"), c, session)
    session["challenge"] = "b" * 64
    with pytest.raises(Rejected, match="challenge_invalid"):
        s.admit(r, b"bound-channel", key, ipaddress.ip_address("127.0.0.1"), c, session)
    session["challenge"] = "c" * 64
    r = resign(r, private, challenge=session["challenge"])
    with pytest.raises(Rejected, match="replayed"):
        s.admit(r, b"bound-channel", key, ipaddress.ip_address("127.0.0.1"), c, session)


@pytest.mark.parametrize(
    "updates",
    [
        {"destination_port": True},
        {"destination_port": 443},
        {"issued_at": True},
        {"version": "aegis-egress-v1"},
        {"challenge": None},
        {"challenge": "d" * 64},
        {"expires_at": 0},
        {"expires_at": int(time.time()) + 90},
        {"request_id": "recipient@example.com"},
        {"edge_id": "other-edge"},
        {"endpoint_id": "other-endpoint"},
        {"configuration_version": "999"},
        {"channel_binding": "wrong"},
    ],
)
def test_malformed_or_cross_scope_request_fails(pair, updates):
    s, c, r, key, private, session = policy(pair)
    with pytest.raises(Rejected):
        s.admit(
            resign(r, private, **updates),
            b"bound-channel",
            key,
            ipaddress.ip_address("127.0.0.1"),
            c,
            session,
        )


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.100.100.200",
        "192.0.2.1",
        "224.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "8.8.8.8",
        "9.9.9.9",
    ],
)
def test_public_destination_mode_blocks_private_special_self_and_peer(pair, address):
    s, c, r, key, private, session = policy(pair)
    c.deployment_mode = "production"
    c.source_address = ipaddress.ip_address("8.8.8.8")
    c.allowed_destination_cidrs = (ipaddress.ip_network("0.0.0.0/0"),)
    with pytest.raises(Rejected):
        s.admit(
            resign(r, private, destination_ip=address),
            b"bound-channel",
            key,
            ipaddress.ip_address("9.9.9.9"),
            c,
            session,
        )


def test_public_mx_and_explicit_deny_policy(pair):
    s, c, r, key, private, session = policy(pair)
    c.deployment_mode = "production"
    c.source_address = ipaddress.ip_address("8.8.8.8")
    c.allowed_destination_cidrs = (ipaddress.ip_network("0.0.0.0/0"),)
    r = resign(r, private, destination_ip="1.1.1.1")
    assert (
        s.admit(r, b"bound-channel", key, ipaddress.ip_address("9.9.9.9"), c, session)[0]
        == "1.1.1.1"
    )
    session["challenge"] = r["challenge"]
    c.denied_destination_cidrs = (ipaddress.ip_network("1.1.1.0/24"),)
    with pytest.raises(Rejected, match="destination"):
        s.admit(r, b"bound-channel", key, ipaddress.ip_address("9.9.9.9"), c, session)


@pytest.mark.parametrize(
    "address",
    [
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:8.8.8.8",
        "2002:0808:0808::1",
        "ff02::1",
        "2001:db8::1",
    ],
)
def test_ipv6_special_and_transition_destinations_rejected(pair, address):
    s, c, r, key, private, session = policy(pair)
    c.deployment_mode = "production"
    c.source_address = ipaddress.ip_address("2606:4700:4700::1111")
    c.allowed_destination_cidrs = (ipaddress.ip_network("::/0"),)
    with pytest.raises(Rejected):
        s.admit(
            resign(r, private, destination_ip=address),
            b"bound-channel",
            key,
            ipaddress.ip_address("2001:4860:4860::8888"),
            c,
            session,
        )


def test_reload_generation_and_halt_invalidate_admission(pair):
    s, c, r, key, private, session = policy(pair)
    session["generation"] = 0
    with pytest.raises(Rejected, match="not_active"):
        s.admit(r, b"bound-channel", key, ipaddress.ip_address("127.0.0.1"), c, session)
    session["generation"] = 1
    session["challenge"] = r["challenge"]
    s.state = "draining"
    with pytest.raises(Rejected, match="not_active"):
        s.admit(r, b"bound-channel", key, ipaddress.ip_address("127.0.0.1"), c, session)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _make_server(pair):
    out, p, cfg = pair
    cfg["listen_port"] = _free_port()
    p.write_text(json.dumps(cfg))
    srv = Server(str(p), allow_test=True)
    return out, p, cfg, srv


def test_failed_reload_logs_reason_and_recovers_on_subsequent_valid_reload(pair, capsys):
    _, p, cfg, srv = _make_server(pair)
    try:
        p.write_text('{"broken": true}')
        srv.reload()
        # Last-known-good config remains active instead of halting live traffic.
        assert srv.state == "active"
        assert srv.last_reload_ok is False
        rejected_log = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert rejected_log["event"] == "configuration_reload_rejected"
        assert rejected_log["error_type"] == "ValueError"
        assert "configuration_schema_invalid" in rejected_log["reason"]

        p.write_text(json.dumps(cfg))
        srv.reload()
        assert srv.state == "active"
        assert srv.last_reload_ok is True
        reloaded_log = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert reloaded_log["event"] == "configuration_reloaded"
    finally:
        srv.listener.close()


def test_valid_reload_does_not_override_explicit_administrative_halt(pair):
    _, p, cfg, srv = _make_server(pair)
    try:
        srv.change_state("halted")
        srv.reload()
        assert srv.last_reload_ok is True
        assert srv.state == "halted"
    finally:
        srv.listener.close()


def test_signal_handlers_defer_state_mutations_until_main_loop(pair, monkeypatch):
    _, _, _, srv = _make_server(pair)
    handlers = {}
    monkeypatch.setattr(signal, "signal", lambda sig, fn: handlers.__setitem__(sig, fn))
    try:
        srv._install_signal_handlers()
        # Hold the lock on a background thread and prove handlers do not touch
        # self.lock or mutate self.state directly.
        entered = threading.Event()
        release = threading.Event()

        def hold_lock():
            with srv.lock:
                entered.set()
                release.wait(timeout=5)

        holder = threading.Thread(target=hold_lock, daemon=True)
        holder.start()
        assert entered.wait(timeout=2)
        try:
            handlers[signal.SIGUSR1](signal.SIGUSR1, None)
            handlers[signal.SIGUSR2](signal.SIGUSR2, None)
            handlers[signal.SIGHUP](signal.SIGHUP, None)
            handlers[signal.SIGTERM](signal.SIGTERM, None)
            assert srv.state == "active"
            assert srv.stopping is True
            assert srv.reload_requested is True
        finally:
            release.set()
            holder.join(timeout=2)

        # Process queued signals on main loop.
        srv.stopping = False
        srv._pending_signals.clear()
        srv.reload_requested = False
        handlers[signal.SIGUSR1](signal.SIGUSR1, None)
        assert srv.state == "active"
        srv._process_signals()
        assert srv.state == "draining"

        handlers[signal.SIGUSR2](signal.SIGUSR2, None)
        assert srv.state == "draining"
        srv._process_signals()
        assert srv.state == "halted"
    finally:
        srv.listener.close()


def test_handle_removes_session_before_closing_socket(pair, monkeypatch):
    _, _, _, srv = _make_server(pair)
    try:
        raw_left, raw_right = socket.socketpair()
        token = object()
        observed = {}

        class TrackingSocket:
            def __init__(self, wrapped):
                self._wrapped = wrapped

            def settimeout(self, timeout):
                self._wrapped.settimeout(timeout)

            def fileno(self):
                return self._wrapped.fileno()

            def close(self):
                observed["in_sessions_during_close"] = token in srv.sessions
                observed["session_sockets_during_close"] = list(session["sockets"])
                self._wrapped.close()

        tracked = TrackingSocket(raw_left)
        session = {
            "sockets": [tracked],
            "closed": False,
            "generation": srv.generation,
        }
        srv.sessions[token] = session
        raw_right.close()

        class FailingTLSContext:
            def wrap_socket(self, sock, server_side=True):
                raise ssl.SSLError("simulated_handshake_failure")

        monkeypatch.setattr(srv.config, "tls_context", FailingTLSContext())
        srv.handle(token, session, tracked, ipaddress.ip_address("127.0.0.1"), srv.config)

        assert observed["in_sessions_during_close"] is False
        assert observed["session_sockets_during_close"] == []
        assert token not in srv.sessions
        assert srv.rejected == 1
        assert srv.completed == 0
    finally:
        srv.listener.close()


@pytest.mark.parametrize(
    "case",
    ["revoked_cert", "bad_signature", "wrong_challenge", "disallowed_destination", "no_alpn"],
)
def test_post_tls_rejections_increment_rejected_not_completed(pair, case):
    out, _, _, srv = _make_server(pair)
    try:
        edge = out / "edge"
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if case != "no_alpn":
            client_ctx.set_alpn_protocols([PROTOCOL_VERSION])
        client_ctx.load_verify_locations(str(edge / "ca.pem"))
        client_ctx.load_cert_chain(str(edge / "client.pem"), str(edge / "client.key"))

        s_sock, c_sock = socket.socketpair()
        token = object()
        session = {
            "sockets": [s_sock],
            "closed": False,
            "generation": srv.generation,
        }
        srv.sessions[token] = session

        if case == "revoked_cert":
            srv.config.client_keys = {}

        def client_side():
            try:
                with client_ctx.wrap_socket(c_sock, server_hostname="proxy.test") as tls_c:
                    if case in {"revoked_cert", "no_alpn"}:
                        tls_c.settimeout(2)
                        tls_c.recv(16)
                        return
                    a = SimpleNamespace(
                        edge_id=srv.config.edge_id,
                        proxy_id=srv.config.proxy_id,
                        endpoint_id=srv.config.endpoint_id,
                        configuration_version=srv.config.configuration_version,
                        edge_signing_key=str(edge / "edge-signing.key"),
                    )
                    req = _native_request(
                        a,
                        challenge=_receive_frame(tls_c)["challenge"],
                        destination=(
                            "127.0.0.2" if case == "disallowed_destination" else "127.0.0.1"
                        ),
                        destination_port=25,
                        channel_binding=tls_c.get_channel_binding("tls-unique"),
                    )
                    if case == "bad_signature":
                        req["signature"] = "A" * 86
                    elif case == "wrong_challenge":
                        private = serialization.load_pem_private_key(
                            (edge / "edge-signing.key").read_bytes(), password=None
                        )
                        req = resign(
                            req,
                            private,
                            challenge="0" * 64,
                        )
                    _send_frame(tls_c, req)
                    tls_c.settimeout(2)
                    tls_c.recv(4096)
            except OSError:
                pass

        t = threading.Thread(target=client_side, daemon=True)
        t.start()
        srv.handle(token, session, s_sock, ipaddress.ip_address("127.0.0.1"), srv.config)
        t.join(timeout=5)

        assert srv.rejected == 1
        assert srv.completed == 0
    finally:
        srv.listener.close()


def test_version_read_from_version_file(pair):
    _, _, _, srv = _make_server(pair)
    try:
        expected = (ROOT / "VERSION").read_text().strip()
        assert VERSION == expected
        health = json.loads(Path(srv.config.health_file).read_text())
        assert health["version"] == expected
    finally:
        srv.listener.close()


def test_health_cli_honors_config_health_file_and_ntp_backstep(tmp_path):
    custom_health = tmp_path / "custom" / "health.json"
    custom_health.parent.mkdir()
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"health_file": str(custom_health)}))

    def write_health(observed_at, **overrides):
        payload = {
            "schema": "aegis.proxy.health.v1",
            "version": VERSION,
            "state": "active",
            "pid": os.getpid(),
            "observed_at": observed_at,
            "uptime_seconds": 5,
            "active_connections": 0,
            "maximum_connections": 2,
            "configuration_digest": hashlib.sha256(b"cfg").hexdigest(),
            "configuration_version": "1",
            "reload_ok": True,
            "completed_connections": 0,
            "rejected_connections": 0,
            "certificate_expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
            **overrides,
        }
        custom_health.write_text(json.dumps(payload))

    # Normal healthy check via custom --config path
    write_health(time.time())
    proxy_cli.check_health(str(cfg_path))

    # Moderate backward NTP clock step (-14s) is tolerated (15s tolerance)
    write_health(time.time() + 14.0)
    proxy_cli.check_health(str(cfg_path))

    # Backward clock step beyond 15s tolerance fails
    write_health(time.time() + 16.0)
    with pytest.raises(SystemExit):
        proxy_cli.check_health(str(cfg_path))

    # Stale health file beyond 30s max_age fails
    write_health(time.time() - 31.0)
    with pytest.raises(SystemExit):
        proxy_cli.check_health(str(cfg_path))

    # CLI invocation honors --config's health_file
    write_health(time.time() + 1.0)
    res = subprocess.run(
        [sys.executable, str(ROOT / "proxy.py"), "--config", str(cfg_path), "--health"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr


def test_write_health_throttles_steady_state_and_flushes_transitions(pair, monkeypatch):
    import server as server_mod

    clock = [100.0]
    monkeypatch.setattr(server_mod.time, "monotonic", lambda: clock[0])

    replaces = 0
    orig_replace = server_mod.os.replace

    def counting_replace(src, dst):
        nonlocal replaces
        replaces += 1
        return orig_replace(src, dst)

    monkeypatch.setattr(server_mod.os, "replace", counting_replace)

    _, p, cfg, srv = _make_server(pair)
    try:
        # Startup wrote health immediately.
        assert replaces == 1

        # Steady-state calls within 1 second are throttled.
        clock[0] = 100.2
        assert srv.write_health() is False
        clock[0] = 100.99
        assert srv.write_health() is False
        assert replaces == 1

        # Once 1 second elapses, steady-state heartbeat writes once.
        clock[0] = 101.0
        assert srv.write_health() is True
        assert replaces == 2

        # Reaching connection capacity flushes immediately once, then stays throttled.
        clock[0] = 101.05
        for idx in range(srv.config.maximum_connections):
            srv.sessions[idx] = {"sockets": [], "closed": False, "generation": srv.generation}
        assert srv.write_health() is True
        assert replaces == 3
        assert json.loads(Path(srv.config.health_file).read_text())["active_connections"] == (
            srv.config.maximum_connections
        )
        # Rapid capacity churn within <1s does not bypass throttling.
        clock[0] = 101.10
        srv.sessions.clear()
        assert srv.write_health() is False
        for idx in range(srv.config.maximum_connections):
            srv.sessions[idx] = {"sockets": [], "closed": False, "generation": srv.generation}
        assert srv.write_health() is False
        assert replaces == 3
        srv.sessions.clear()

        # State transitions write immediately even within the throttle window.
        clock[0] = 101.15
        srv.change_state("draining")
        assert replaces == 4
        assert json.loads(Path(srv.config.health_file).read_text())["state"] == "draining"

        # Reload writes immediately even within the throttle window.
        clock[0] = 101.20
        p.write_text(json.dumps(cfg))
        srv.reload()
        assert replaces == 5

        # Explicit forced write (shutdown) always writes immediately.
        clock[0] = 101.21
        assert srv.write_health(force=True) is True
        assert replaces == 6
    finally:
        srv.listener.close()


def test_challenge_times_out_before_admission(pair):
    s, c, req, key, _, session = policy(pair)
    session["deadline"] = time.monotonic() - 1
    with pytest.raises(Rejected, match="header_timeout"):
        s.admit(req, b"bound-channel", key, ipaddress.ip_address("127.0.0.1"), c, session)
    assert not s.replays


def test_replay_retention_uses_elapsed_time_and_is_bounded(pair, monkeypatch):
    import server

    s, c, r, key, private, session = policy(pair)
    now = [100]
    monkeypatch.setattr(server, "time", SimpleNamespace(monotonic=lambda: now[0]))
    c.maximum_connections = 1
    peer = ipaddress.ip_address("127.0.0.1")

    def admit(idx):
        session.update(challenge=f"{idx:064x}", deadline=now[0] + 5)
        req = resign(r, private, request_id=f"request-{idx}", challenge=session["challenge"])
        s.admit(req, b"bound-channel", key, peer, c, session)

    for idx in range(64):
        admit(idx)
    assert len(s.replays) == 64
    now[0] += 29
    with pytest.raises(Rejected, match="replayed"):
        admit(0)
    with pytest.raises(Rejected, match="capacity_reached"):
        admit(65)
    now[0] += 2
    admit(65)
    assert set(s.replays) == {"request-65"}
    assert len(s._replay_order) == 1


def test_reload_drains_authorized_sessions_and_closes_revoked_sessions(pair):
    _, p, cfg, srv = _make_server(pair)
    try:
        authorized_fp = cfg["authorized_clients"][0]["certificate_sha256"]
        active_session = {"sockets": [], "closed": False, "fingerprint": authorized_fp}
        srv.sessions["tok-active"] = active_session

        # Routine reload (no revoked client certs) leaves authorized active sessions open.
        cfg["idle_timeout"] = 20
        p.write_text(json.dumps(cfg))
        srv.reload()
        assert srv.state == "active"
        assert srv.last_reload_ok is True
        assert active_session["closed"] is False

        # Revoking the client cert immediately closes sessions using that fingerprint.
        cfg["authorized_clients"][0]["certificate_sha256"] = "b" * 64
        p.write_text(json.dumps(cfg))
        srv.reload()
        assert srv.state == "active"
        assert srv.last_reload_ok is True
        assert active_session["closed"] is True
    finally:
        srv.listener.close()


def test_high_concurrency_limits_accept_2048_and_reject_2049(pair):
    _, p, cfg = pair
    cfg["maximum_connections"] = 2048
    cfg["maximum_new_connections_per_second"] = 2048
    p.write_text(json.dumps(cfg))
    loaded = load(p, allow_test=True)
    assert loaded.maximum_connections == 2048
    assert loaded.maximum_new_connections_per_second == 2048

    cfg["maximum_connections"] = 2049
    p.write_text(json.dumps(cfg))
    with pytest.raises(ValueError, match="invalid_integer_limit"):
        load(p, allow_test=True)

    cfg["maximum_connections"] = 2048
    cfg["maximum_new_connections_per_second"] = 2049
    p.write_text(json.dumps(cfg))
    with pytest.raises(ValueError, match="invalid_integer_limit"):
        load(p, allow_test=True)
