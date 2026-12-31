"""One-step zero-knowledge adoption client for aegis-edge-proxy hosts.

Generates the proxy's TLS server keypair (ECDSA P-256) and Ed25519 request-signing
keypair locally on the proxy VPS, sends only public keys and a CSR to the Edge
adoption endpoint over HTTPS, verifies the signed certificate bundle matches the
local private keys, writes outbound, inbound, and public-web configuration files,
and notifies Edge once containers and firewall rules are ready.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _default_version() -> str:
    version_file = REPO_ROOT / "VERSION"
    if version_file.exists():
        text = version_file.read_text(encoding="utf-8").strip()
        if text:
            return text
    app_version = Path("/app/VERSION")
    if app_version.exists():
        text = app_version.read_text(encoding="utf-8").strip()
        if text:
            return text
    return "2.0.0"


def _validate_https_origin(edge_url: str) -> str:
    cleaned = edge_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("edge_url must be an https:// origin without credentials or query")
    port = parsed.port
    if port is not None and port != 443:
        return f"https://{parsed.hostname}:{port}"
    return f"https://{parsed.hostname}"


def _canonical_https_host_origin(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("origin must use https://")
    return f"https://{parsed.hostname}"


def detect_source_ip() -> str:
    """Best-effort detection of this host's primary outbound IPv4 address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 53))
        addr = ipaddress.ip_address(sock.getsockname()[0])
        if isinstance(addr, ipaddress.IPv4Address) and addr.is_global and not addr.is_multicast:
            return str(addr)
    except OSError:
        pass
    finally:
        sock.close()
    raise ValueError("Could not auto-detect a globally routable IPv4 source IP; pass --source-ip")


def _detect_ssh_host_public_key() -> str | None:
    """Return this host's ed25519/ecdsa SSH public key line for known_hosts pinning."""
    for candidate in (
        Path("/etc/ssh/ssh_host_ed25519_key.pub"),
        Path("/etc/ssh/ssh_host_ecdsa_key.pub"),
    ):
        try:
            text = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        parts = text.split()
        if len(parts) >= 2 and parts[0] in {"ssh-ed25519", "ecdsa-sha2-nistp256"}:
            return f"{parts[0]} {parts[1]}"
    return None


def _build_ssl_context(ca_cert: Path | None) -> ssl.SSLContext:
    if ca_cert is not None:
        return ssl.create_default_context(cafile=str(ca_cert))
    return ssl.create_default_context()


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str],
    ca_cert: Path | None = None,
    timeout: int = 30,
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json", "Accept": "application/json", **headers}
    request = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    context = _build_ssl_context(ca_cert)
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            return dict(json.loads(body)) if body else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Edge API returned HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to contact Edge at {url}: {exc.reason}") from exc


def _write_file(
    path: Path,
    content: str | bytes,
    *,
    mode: int,
    uid: int | None = None,
    gid: int | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = content.encode("utf-8") if isinstance(content, str) else content
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    if uid is not None and gid is not None:
        os.chown(tmp, uid, gid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _render_public_caddyfile(
    *, public_host: str, edge_origin: str, cloud_origin: str, tenant_id: str
) -> str:
    try:
        from public_web.configure import configuration as render_public_web
    except ImportError:
        import public_web_configure  # type: ignore[import-not-found]

        render_public_web = public_web_configure.configuration
    return render_public_web(
        public_host=public_host,
        edge_origin=edge_origin,
        cloud_origin=cloud_origin,
        tenant_id=tenant_id,
    )


def _verify_bundle_matches_keys(
    bundle: dict[str, Any],
    *,
    server_key: ec.EllipticCurvePrivateKey,
) -> None:
    server_pem = str(bundle["server_pem"]).encode("utf-8")
    cert = x509.load_pem_x509_certificate(server_pem)
    expected_pub = server_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    actual_pub = cert.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if expected_pub != actual_pub:
        raise ValueError(
            "Returned proxy certificate public key does not match generated private key"
        )
    ca_pem = str(bundle["ca_pem"]).encode("utf-8")
    x509.load_pem_x509_certificate(ca_pem)


def render_dns_table(dns_records: list[dict[str, Any]]) -> str:
    lines = ["Required DNS records:", "TYPE   HOST                               VALUE"]
    lines.append("-" * 78)
    for rec in dns_records:
        rtype = str(rec.get("type", "")).ljust(6)
        host = str(rec.get("host", "")).ljust(34)
        value = str(rec.get("value", ""))
        priority = rec.get("priority")
        if priority is not None:
            value = f"{priority} {value}"
        lines.append(f"{rtype} {host} {value}")
    return "\n".join(lines)


def adopt(
    *,
    edge_url: str,
    token: str,
    domain: str,
    source_ip: str | None = None,
    ehlo: str | None = None,
    public_host: str | None = None,
    proxy_port: int = 5443,
    output_dir: Path = Path("/opt/aegis-proxy"),
    ca_cert: Path | None = None,
    proxy_version: str | None = None,
    bundle_uid: int | None = None,
    bundle_gid: int | None = None,
    post_fn: Any = None,
) -> dict[str, Any]:
    """Enroll this proxy host with Edge and materialize its configuration files."""
    origin = _validate_https_origin(edge_url)
    cleaned_domain = domain.strip().rstrip(".").lower()
    if not cleaned_domain:
        raise ValueError("domain must not be empty")
    resolved_ip = source_ip.strip() if source_ip else detect_source_ip()
    addr = ipaddress.ip_address(resolved_ip)
    if not isinstance(addr, ipaddress.IPv4Address):
        raise ValueError("source_ip must be IPv4")

    server_key = ec.generate_private_key(ec.SECP256R1())
    signing_key = ed25519.Ed25519PrivateKey.generate()

    csr_cn = (ehlo or f"mail.{cleaned_domain}").strip().rstrip(".").lower()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, csr_cn)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(csr_cn)]), critical=False)
        .sign(server_key, hashes.SHA256())
    )
    server_csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    proxy_signing_public_pem = signing_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    request_body: dict[str, Any] = {
        "sending_domain": cleaned_domain,
        "source_ip": str(addr),
        "proxy_port": int(proxy_port),
        "server_csr_pem": server_csr_pem,
        "proxy_signing_public_pem": proxy_signing_public_pem,
        "proxy_version": proxy_version or _default_version(),
    }
    if ehlo:
        request_body["ehlo_hostname"] = ehlo.strip().rstrip(".").lower()
    if public_host:
        request_body["public_host"] = public_host.strip().rstrip(".").lower()
    ssh_host_pub = _detect_ssh_host_public_key()
    if ssh_host_pub:
        request_body["ssh_host_public_key"] = ssh_host_pub

    poster = post_fn or _http_post_json
    response = poster(
        f"{origin}/edge/v1/proxy/adopt",
        request_body,
        headers={"X-Aegis-Adoption-Token": token.strip()},
        ca_cert=ca_cert,
    )

    proxy_bundle = response["proxy_bundle"]
    _verify_bundle_matches_keys(proxy_bundle, server_key=server_key)

    uid = (10001 if os.geteuid() == 0 else None) if bundle_uid is None else bundle_uid
    gid = (10001 if os.geteuid() == 0 else None) if bundle_gid is None else bundle_gid

    out = Path(output_dir)
    bundle_dir = out / "bundle"
    inbound_dir = out / "inbound"
    public_dir = out / "public-web"
    for directory in (out, bundle_dir, inbound_dir, public_dir):
        directory.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o750)
    os.chmod(bundle_dir, 0o750)
    if uid is not None and gid is not None:
        os.chown(bundle_dir, uid, gid)

    server_key_pem = server_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    signing_key_pem = signing_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    proxy_config = proxy_bundle["config_json"]
    config_text = (
        json.dumps(proxy_config, indent=2, sort_keys=True) + "\n"
        if isinstance(proxy_config, dict)
        else str(proxy_config)
    )

    _write_file(bundle_dir / "ca.pem", str(proxy_bundle["ca_pem"]), mode=0o444, uid=uid, gid=gid)
    _write_file(
        bundle_dir / "server.pem", str(proxy_bundle["server_pem"]), mode=0o444, uid=uid, gid=gid
    )
    _write_file(bundle_dir / "server.key", server_key_pem, mode=0o400, uid=uid, gid=gid)
    _write_file(
        bundle_dir / "edge-signing-public.pem",
        str(proxy_bundle["edge_signing_public_pem"]),
        mode=0o444,
        uid=uid,
        gid=gid,
    )
    _write_file(bundle_dir / "proxy-signing.key", signing_key_pem, mode=0o400, uid=uid, gid=gid)
    _write_file(bundle_dir / "config.json", config_text, mode=0o444, uid=uid, gid=gid)

    inbound_config = json.dumps(response["inbound_config"], indent=2, sort_keys=True) + "\n"
    _write_file(inbound_dir / "config.json", inbound_config, mode=0o644)

    pub_spec = response["public_web"]
    edge_for_web = pub_spec.get("edge_origin") or _canonical_https_host_origin(origin)
    cloud_for_web = pub_spec["cloud_origin"]
    caddyfile = _render_public_caddyfile(
        public_host=pub_spec["public_host"],
        edge_origin=edge_for_web,
        cloud_origin=cloud_for_web,
        tenant_id=pub_spec["tenant_id"],
    )
    _write_file(public_dir / "Caddyfile", caddyfile, mode=0o644)

    dns_records = list(response.get("dns_records") or [])
    _write_file(out / "dns-records.txt", render_dns_table(dns_records) + "\n", mode=0o644)

    state = {
        "adoption_id": response["adoption_id"],
        "endpoint_id": response["endpoint_id"],
        "proxy_id": response["proxy_id"],
        "edge_id": response["edge_id"],
        "edge_url": origin,
        "edge_public_ip": response["edge_public_ip"],
        "sending_domain": response["sending_domain"],
        "ehlo_hostname": response["ehlo_hostname"],
        "public_host": response["public_host"],
        "source_ip": response["source_ip"],
        "proxy_port": response["proxy_port"],
        "renewal_ssh_public_key": response.get("renewal_ssh_public_key"),
        "dns_records": dns_records,
    }
    _write_file(out / "state.json", json.dumps(state, indent=2, sort_keys=True) + "\n", mode=0o600)
    return state


def notify_ready(
    *,
    state_path: Path,
    edge_url: str | None = None,
    token: str,
    ca_cert: Path | None = None,
    post_fn: Any = None,
) -> dict[str, Any]:
    """Notify Edge that the proxy containers and firewall rules are ready."""
    state = json.loads(Path(state_path).read_text(encoding="utf-8"))
    origin = _validate_https_origin(edge_url or state["edge_url"])
    adoption_id = state["adoption_id"]
    poster = post_fn or _http_post_json
    return poster(
        f"{origin}/edge/v1/proxy/adopt/{adoption_id}/ready",
        {},
        headers={"X-Aegis-Adoption-Token": token.strip()},
        ca_cert=ca_cert,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS Edge Proxy zero-knowledge adoption CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_adopt = sub.add_parser("adopt", help="Enroll this proxy server with an Edge client")
    p_adopt.add_argument("--edge-url", required=True, help="HTTPS URL of your Edge client")
    p_adopt.add_argument("--token", required=True, help="One-time/batch adoption token")
    p_adopt.add_argument("--domain", required=True, help="Sending domain (e.g. mail.example.com)")
    p_adopt.add_argument("--ehlo", default=None, help="Optional EHLO hostname")
    p_adopt.add_argument("--public-host", default=None, help="Optional public HTTPS web hostname")
    p_adopt.add_argument("--source-ip", default=None, help="Optional global IPv4 override")
    p_adopt.add_argument(
        "--proxy-port", type=int, default=5443, help="Proxy mTLS port (default 5443)"
    )
    p_adopt.add_argument(
        "--output", type=Path, default=Path("/opt/aegis-proxy"), help="Install directory"
    )
    p_adopt.add_argument("--ca-cert", type=Path, default=None, help="Custom TLS CA bundle")

    p_ready = sub.add_parser("notify-ready", help="Signal Edge that proxy services are online")
    p_ready.add_argument("--state", type=Path, default=Path("/opt/aegis-proxy/state.json"))
    p_ready.add_argument("--edge-url", default=None)
    p_ready.add_argument("--token", required=True)
    p_ready.add_argument("--ca-cert", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "adopt":
        state = adopt(
            edge_url=args.edge_url,
            token=args.token,
            domain=args.domain,
            source_ip=args.source_ip,
            ehlo=args.ehlo,
            public_host=args.public_host,
            proxy_port=args.proxy_port,
            output_dir=args.output,
            ca_cert=args.ca_cert,
        )
        print(json.dumps(state, indent=2, sort_keys=True))
        print()
        print(render_dns_table(state["dns_records"]))
        return 0

    if args.command == "notify-ready":
        res = notify_ready(
            state_path=args.state,
            edge_url=args.edge_url,
            token=args.token,
            ca_cert=args.ca_cert,
        )
        print(json.dumps(res))
        return 0

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
