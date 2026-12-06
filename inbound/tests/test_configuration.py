import json
import socket
import stat
import subprocess
import threading
from types import SimpleNamespace

import pytest

from inbound.runtime import (
    NoRedirect,
    check_health,
    configuration,
    disable_postfix_chroot,
    ensure_tls_certificate,
    has_control_refresh,
    shutdown_services,
)


def test_receiver_accepts_only_its_domain_and_uses_srs():
    config, aliases = configuration(
        dict(
            domain="example.com",
            hostname="mx.example.com",
            shared_inbox="team@destination.com",
            listen_address="8.8.8.8",
        )
    )
    assert aliases == "@example.com team@destination.com\n"
    assert config["smtpd_relay_restrictions"] == "reject_unauth_destination"
    assert config["relay_domains"] == config["mydestination"] == ""
    assert config["sender_canonical_classes"] == "envelope_sender"
    assert config["inet_interfaces"] == "8.8.8.8"


@pytest.mark.parametrize(
    "inbox", ["mail@example.com", "mail@mx.example.com", "mail@other.com\n@evil.com x@z.com"]
)
def test_no_forwarding_loops_or_alias_injection(inbox):
    with pytest.raises(ValueError):
        configuration(dict(domain="example.com", hostname="mx.example.com", shared_inbox=inbox))


def test_no_token_forwarding_redirect():
    with pytest.raises(ValueError, match="redirect"):
        NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://other.example/")


def test_disable_postfix_chroot_updates_and_verifies_master_cf():
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd == ["postconf", "-F", "*/*/chroot"]:
            return SimpleNamespace(stdout="smtp/inet/chroot = n\nsmtp/unix/chroot = n\n")
        return SimpleNamespace(stdout="")

    disable_postfix_chroot(run_cmd=fake_run)
    assert calls == [
        ["postconf", "-F", "*/*/chroot=n"],
        ["postconf", "-F", "*/*/chroot"],
    ]


@pytest.mark.parametrize(
    "stdout,expected",
    [
        ("smtp/inet/chroot = n\n", "missing smtp/unix"),
        ("smtp/inet/chroot = n\nsmtp/unix/chroot = y\n", "chroot still enabled"),
    ],
)
def test_disable_postfix_chroot_rejects_unverified_master_cf(stdout, expected):
    def fake_run(cmd, **kwargs):
        return SimpleNamespace(stdout=stdout if cmd == ["postconf", "-F", "*/*/chroot"] else "")

    with pytest.raises(RuntimeError, match=expected):
        disable_postfix_chroot(run_cmd=fake_run)


def test_ensure_tls_certificate_generates_under_private_umask_and_renews_near_expiry(tmp_path):
    cert = tmp_path / "inbound-cert.pem"
    key = tmp_path / "inbound-key.pem"
    observed_umask = []

    def tracking_run(cmd, **kwargs):
        if "umask" in kwargs:
            observed_umask.append(kwargs["umask"])
        return subprocess.run(cmd, **kwargs)

    # First run generates key & cert under umask 0o077.
    assert ensure_tls_certificate(
        "mx.example.com", cert_path=cert, key_path=key, run_cmd=tracking_run
    )
    assert observed_umask == [0o077]
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert cert.exists() and key.exists()

    # Valid 365-day cert with 30-day margin does not renew.
    first_cert_bytes = cert.read_bytes()
    assert not ensure_tls_certificate(
        "mx.example.com", cert_path=cert, key_path=key, run_cmd=tracking_run
    )
    assert cert.read_bytes() == first_cert_bytes

    # If remaining lifetime is inside the renewal margin (e.g., 400-day margin), it renews.
    assert ensure_tls_certificate(
        "mx.example.com",
        cert_path=cert,
        key_path=key,
        margin_seconds=400 * 24 * 3600,
        run_cmd=tracking_run,
    )
    assert cert.read_bytes() != first_cert_bytes
    assert stat.S_IMODE(key.stat().st_mode) == 0o600


def test_shutdown_services_still_waits_for_postfix_when_srs_times_out():
    events = []

    class StubProc:
        def __init__(self, name, *, fail_first_wait=False):
            self.name = name
            self.fail_first_wait = fail_first_wait
            self.waits = 0

        def terminate(self):
            events.append((self.name, "terminate"))

        def kill(self):
            events.append((self.name, "kill"))

        def wait(self, timeout=None):
            self.waits += 1
            events.append((self.name, "wait", timeout))
            if self.fail_first_wait and self.waits == 1:
                raise subprocess.TimeoutExpired(cmd=self.name, timeout=timeout)
            return 0

    srs = StubProc("postsrsd", fail_first_wait=True)
    postfix = StubProc("postfix")
    shutdown_services(srs, postfix, run_cmd=lambda cmd, **kw: events.append(("run", cmd)))

    assert ("run", ["postfix", "stop"]) in events
    assert ("postsrsd", "terminate") in events
    assert ("postsrsd", "wait", 10) in events
    assert ("postsrsd", "kill") in events
    assert ("postfix", "wait", 20) in events


def test_check_health_sends_smtp_quit_and_checks_both_srs_ports(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"listen_address": "all"}))

    smtp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    smtp_srv.bind(("127.0.0.1", 0))
    smtp_srv.listen(2)
    smtp_port = smtp_srv.getsockname()[1]

    srs_fwd = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srs_fwd.bind(("127.0.0.1", 0))
    srs_fwd.listen(2)
    srs_fwd_port = srs_fwd.getsockname()[1]

    srs_rev = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srs_rev.bind(("127.0.0.1", 0))
    srs_rev.listen(2)
    srs_rev_port = srs_rev.getsockname()[1]

    received_commands = []

    def serve_smtp():
        conn, _ = smtp_srv.accept()
        with conn:
            conn.settimeout(2)
            conn.sendall(b"220 mx.example.com ESMTP\r\n")
            received_commands.append(conn.recv(1024))
            conn.sendall(b"221 Bye\r\n")

    t = threading.Thread(target=serve_smtp, daemon=True)
    t.start()
    try:
        check_health(cfg, smtp_port=smtp_port, srs_ports=(srs_fwd_port, srs_rev_port))
        t.join(timeout=2)
        assert received_commands == [b"QUIT\r\n"]

        # Closing reverse SRS port causes healthcheck to fail.
        srs_rev.close()
        t2 = threading.Thread(target=serve_smtp, daemon=True)
        t2.start()
        with pytest.raises(OSError):
            check_health(cfg, smtp_port=smtp_port, srs_ports=(srs_fwd_port, srs_rev_port))
        t2.join(timeout=2)
    finally:
        smtp_srv.close()
        srs_fwd.close()
        srs_rev.close()


@pytest.mark.parametrize(
    "value,expected",
    [
        ({}, False),
        ({"control_url": "https://edge.example/route"}, False),
        ({"control_url": "https://edge.example/route", "control_token": ""}, False),
        ({"control_url": "https://edge.example/route", "control_token": "   "}, False),
        ({"control_url": "https://edge.example/route", "control_token": None}, False),
        ({"control_url": "https://edge.example/route", "control_token": "tok-123"}, True),
    ],
)
def test_control_refresh_guard_requires_url_and_token(value, expected):
    assert has_control_refresh(value) is expected
