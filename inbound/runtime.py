"""Stock Postfix catch-all forwarding; separate from the stateless outbound proxy."""

import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

TLS_CERT_PATH = Path("/var/lib/postfix/inbound-cert.pem")
TLS_KEY_PATH = Path("/var/lib/postfix/inbound-key.pem")
TLS_RENEW_MARGIN_SECONDS = 30 * 24 * 3600
TLS_CHECK_INTERVAL_SECONDS = 12 * 3600


def hostname(value):
    if (
        not isinstance(value, str)
        or len(value) > 253
        or "." not in value
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in value.split(".")
        )
    ):
        raise ValueError("invalid hostname")
    return value


def configuration(value):
    if set(value) - {
        "domain",
        "hostname",
        "shared_inbox",
        "control_url",
        "control_token",
        "listen_address",
    } or not {"domain", "hostname", "shared_inbox"} <= set(value):
        raise ValueError("invalid configuration fields")
    domain, host = hostname(value["domain"]), hostname(value["hostname"])
    inbox = value["shared_inbox"]
    if (
        not isinstance(inbox, str)
        or len(inbox) > 254
        or not re.fullmatch(r"[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+", inbox)
    ):
        raise ValueError("invalid shared inbox")
    destination_domain = hostname(inbox.split("@")[1])
    listen = value.get("listen_address", "all")
    if listen != "all" and (
        not ipaddress.ip_address(listen).is_global or ipaddress.ip_address(listen).version != 4
    ):
        raise ValueError("public listener address required")
    if destination_domain == domain or host == destination_domain:
        raise ValueError("forwarding destination would loop")
    main = {
        "compatibility_level": "3.6",
        "myhostname": host,
        "myorigin": domain,
        "mydestination": "",
        "inet_interfaces": listen,
        "inet_protocols": "ipv4",
        "mynetworks": "127.0.0.1/32",
        "relay_domains": "",
        "relayhost": "",
        "virtual_alias_domains": domain,
        "virtual_alias_maps": "hash:/etc/postfix/aegis_aliases",
        "smtpd_relay_restrictions": "reject_unauth_destination",
        "smtpd_recipient_restrictions": "reject_non_fqdn_recipient,reject_unauth_destination",
        "smtpd_sasl_auth_enable": "no",
        "disable_vrfy_command": "yes",
        "smtpd_authorized_xclient_hosts": "",
        "smtpd_authorized_xforward_hosts": "",
        "smtpd_client_connection_count_limit": "10",
        "smtpd_client_connection_rate_limit": "30",
        "smtpd_client_message_rate_limit": "60",
        "smtpd_recipient_limit": "20",
        "default_process_limit": "30",
        "default_destination_concurrency_limit": "2",
        "message_size_limit": "15728640",
        "queue_minfree": "268435456",
        "maximal_queue_lifetime": "5d",
        "bounce_queue_lifetime": "1d",
        "minimal_backoff_time": "300s",
        "maximal_backoff_time": "3600s",
        "smtp_tls_security_level": "may",
        "smtpd_tls_security_level": "may",
        "smtpd_tls_cert_file": "/var/lib/postfix/inbound-cert.pem",
        "smtpd_tls_key_file": "/var/lib/postfix/inbound-key.pem",
        "smtp_tls_CAfile": "/etc/ssl/certs/ca-certificates.crt",
        "sender_canonical_maps": "tcp:127.0.0.1:10001",
        "sender_canonical_classes": "envelope_sender",
        "recipient_canonical_maps": "tcp:127.0.0.1:10002",
        "recipient_canonical_classes": "envelope_recipient",
        "alias_maps": "",
        "alias_database": "",
        "local_transport": "error:local delivery disabled",
        "maillog_file": "/dev/stdout",
        "smtputf8_enable": "no",
        "biff": "no",
    }
    # The shared address is the sole alias destination; arbitrary external RCPTs
    # are rejected before alias expansion. SRS preserves forwarding SPF identity.
    return main, f"@{domain} {inbox}\n"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        # Never forward the pairing credential to a redirected destination.
        raise ValueError("Routing redirects are not allowed")


def check_health(
    config_path=Path("/run/aegis-inbound/config.json"),
    *,
    smtp_port=25,
    srs_ports=(10001, 10002),
):
    value = json.loads(Path(config_path).read_text())
    address = value.get("listen_address", "all")
    with socket.create_connection(
        ("127.0.0.1" if address == "all" else address, smtp_port), timeout=2
    ) as stream:
        if not stream.recv(1024).startswith(b"220 "):
            raise RuntimeError("inbound listener unavailable")
        try:
            stream.sendall(b"QUIT\r\n")
            stream.recv(1024)
        except OSError:
            pass
    for port in srs_ports:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass


def tls_certificate_needs_renewal(
    cert_path=TLS_CERT_PATH,
    key_path=TLS_KEY_PATH,
    *,
    margin_seconds=TLS_RENEW_MARGIN_SECONDS,
    run_cmd=subprocess.run,
):
    cert_path = Path(cert_path)
    key_path = Path(key_path)
    if not key_path.exists() or not cert_path.exists():
        return True
    result = run_cmd(
        [
            "openssl",
            "x509",
            "-checkend",
            str(int(margin_seconds)),
            "-noout",
            "-in",
            str(cert_path),
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode != 0


def ensure_tls_certificate(
    host,
    *,
    cert_path=TLS_CERT_PATH,
    key_path=TLS_KEY_PATH,
    margin_seconds=TLS_RENEW_MARGIN_SECONDS,
    run_cmd=subprocess.run,
):
    cert_path = Path(cert_path)
    key_path = Path(key_path)
    if not tls_certificate_needs_renewal(
        cert_path, key_path, margin_seconds=margin_seconds, run_cmd=run_cmd
    ):
        return False
    key_tmp = key_path.with_name(key_path.name + ".tmp")
    cert_tmp = cert_path.with_name(cert_path.name + ".tmp")
    key_tmp.unlink(missing_ok=True)
    cert_tmp.unlink(missing_ok=True)
    try:
        run_cmd(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "365",
                "-subj",
                "/CN=" + host,
                "-keyout",
                str(key_tmp),
                "-out",
                str(cert_tmp),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            umask=0o077,
        )
        key_tmp.chmod(0o600)
        cert_tmp.chmod(0o644)
        os.replace(key_tmp, key_path)
        os.replace(cert_tmp, cert_path)
        return True
    except BaseException:
        key_tmp.unlink(missing_ok=True)
        cert_tmp.unlink(missing_ok=True)
        raise


def has_control_refresh(value):
    url = value.get("control_url")
    token = value.get("control_token")
    return bool(url and isinstance(token, str) and token.strip())


def shutdown_services(srs, postfix, *, run_cmd=subprocess.run):
    run_cmd(["postfix", "stop"], check=False)
    srs.terminate()
    try:
        srs.wait(timeout=10)
    except subprocess.TimeoutExpired:
        srs.kill()
        srs.wait(timeout=5)
    finally:
        try:
            postfix.wait(timeout=20)
        except subprocess.TimeoutExpired:
            postfix.kill()
            postfix.wait(timeout=5)


def disable_postfix_chroot(run_cmd=subprocess.run):
    # Container isolation replaces Postfix's legacy chroot so smtp(8) reads the
    # live /etc/resolv.conf and TLS CA bundle even with a persistent queue volume.
    run_cmd(["postconf", "-F", "*/*/chroot=n"], check=True)
    output = run_cmd(
        ["postconf", "-F", "*/*/chroot"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    entries = [line.strip() for line in output.splitlines() if line.strip()]
    if not any(line.startswith("smtp/unix/chroot") for line in entries):
        raise RuntimeError("postfix master.cf missing smtp/unix entry")
    chrooted = [line for line in entries if line.split("=", 1)[-1].strip() != "n"]
    if chrooted:
        raise RuntimeError(f"postfix chroot still enabled: {', '.join(chrooted)}")


def run():
    value = json.loads(Path("/run/aegis-inbound/config.json").read_text())
    main, aliases = configuration(value)
    root = Path("/etc/postfix")
    (root / "main.cf").write_text("".join(f"{key} = {v}\n" for key, v in main.items()))
    disable_postfix_chroot()
    (root / "aegis_aliases").write_text(aliases)
    subprocess.run(["postmap", str(root / "aegis_aliases")], check=True)
    ensure_tls_certificate(value["hostname"])
    secret = Path("/var/lib/postsrsd/secret")
    if not secret.exists():
        fd = os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as output:
            output.write(secrets.token_hex(32))
    srs = subprocess.Popen(
        [
            "postsrsd",
            "-d",
            value["domain"],
            "-s",
            str(secret),
            "-l",
            "127.0.0.1",
            "-f",
            "10001",
            "-r",
            "10002",
            "-u",
            "nobody",
        ]
    )
    subprocess.run(["postfix", "check"], check=True)
    postfix = subprocess.Popen(["postfix", "start-fg"])
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    next_update, applied_revision = 0, 0
    next_cert_check = time.monotonic() + TLS_CHECK_INTERVAL_SECONDS
    control_enabled = has_control_refresh(value)
    if value.get("control_url") and not control_enabled:
        print(
            "Control URL configured without control_token; routing refresh disabled.",
            flush=True,
        )
    try:
        while not stopping:
            if srs.poll() is not None or postfix.poll() is not None:
                raise RuntimeError("inbound service exited")
            if time.monotonic() >= next_cert_check:
                next_cert_check = time.monotonic() + TLS_CHECK_INTERVAL_SECONDS
                try:
                    if ensure_tls_certificate(value["hostname"]):
                        subprocess.run(["postfix", "reload"], check=True)
                except Exception:
                    print(
                        "TLS certificate renewal check failed; retained existing certificate.",
                        flush=True,
                    )
            if control_enabled and time.monotonic() >= next_update:
                next_update = time.monotonic() + 60
                try:
                    url = urllib.parse.urlsplit(value["control_url"])
                    if (
                        url.scheme != "https"
                        or not url.hostname
                        or url.username
                        or url.password
                        or url.query
                        or url.fragment
                    ):
                        raise ValueError("HTTPS control URL required")
                    request = urllib.request.Request(
                        value["control_url"] + "?applied_revision=" + str(applied_revision),
                        headers={"Authorization": "Bearer " + value["control_token"]},
                    )
                    with urllib.request.build_opener(NoRedirect()).open(
                        request, timeout=8
                    ) as response:
                        new = json.loads(response.read(4096))
                    if new["domain"] != value["domain"]:
                        raise ValueError("domain changed")
                    updated = {**value, "shared_inbox": new["shared_inbox"]}
                    _, new_aliases = configuration(updated)
                    if new_aliases != aliases:
                        (root / "aegis_aliases").write_text(new_aliases)
                        subprocess.run(["postmap", str(root / "aegis_aliases")], check=True)
                        subprocess.run(["postfix", "reload"], check=True)
                        value, aliases = updated, new_aliases
                    applied_revision = int(new["revision"])
                except Exception:
                    print(
                        "Routing refresh unavailable; retained existing forwarding destination.",
                        flush=True,
                    )
            time.sleep(0.5)
    finally:
        shutdown_services(srs, postfix)


if __name__ == "__main__":
    if sys.argv[1:] == ["health"]:
        check_health()
    elif sys.argv[1:] == ["run"]:
        run()
    else:
        raise SystemExit("use run or health")
