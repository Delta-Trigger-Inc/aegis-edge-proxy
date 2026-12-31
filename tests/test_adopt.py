import json
import os
import stat
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from scripts.adopt import adopt, notify_ready, render_dns_table


def _sign_csr_as_fake_edge(url: str, body: dict, *, headers: dict, ca_cert=None) -> dict:
    assert url == "https://edge.example.test/edge/v1/proxy/adopt"
    assert headers["X-Aegis-Adoption-Token"] == "aegis_adopt_test_token_1234"
    csr = x509.load_pem_x509_csr(body["server_csr_pem"].encode("utf-8"))
    now = datetime.now(UTC)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "adopt-ca")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mail.sender.test")]))
        .issuer_name(ca_name)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    edge_sig = ed25519.Ed25519PrivateKey.generate()
    return {
        "adoption_id": "adopt_99",
        "endpoint_id": "mta_99",
        "proxy_id": "proxy_99",
        "edge_id": "edge-1",
        "tenant_id": "tenant-1",
        "edge_public_ip": "198.51.100.10",
        "edge_origin": None,
        "cloud_origin": "https://aegis-cloud.c13.io",
        "sending_domain": body["sending_domain"],
        "ehlo_hostname": "mail.sender.test",
        "public_host": "mail.sender.test",
        "source_ip": body["source_ip"],
        "proxy_port": body["proxy_port"],
        "proxy_bundle": {
            "ca_pem": ca.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
            "server_pem": server.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
            "edge_signing_public_pem": edge_sig.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode("utf-8"),
            "config_json": {"listen_port": 5443, "edge_id": "edge-1"},
        },
        "inbound_config": {
            "domain": body["sending_domain"],
            "hostname": "mail.sender.test",
            "listen_address": body["source_ip"],
            "control_url": "https://edge.example.test/public/inbound-routing/mta_99",
            "control_token": "inbound-tok",
        },
        "public_web": {
            "public_host": "mail.sender.test",
            "edge_origin": None,
            "cloud_origin": "https://aegis-cloud.c13.io",
            "tenant_id": "tenant-1",
        },
        "renewal_ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey renewal",
        "dns_records": [
            {"type": "A", "host": "mail.sender.test", "value": body["source_ip"]},
            {"type": "MX", "host": "mail.sender.test", "priority": 10, "value": "mail.sender.test"},
        ],
    }


def test_adopt_generates_local_keys_and_writes_full_stack_config(tmp_path):
    state = adopt(
        edge_url="https://edge.example.test",
        token="aegis_adopt_test_token_1234",
        domain="sender.test",
        source_ip="203.0.113.55",
        output_dir=tmp_path,
        bundle_uid=None,
        bundle_gid=None,
        post_fn=_sign_csr_as_fake_edge,
    )
    assert state["adoption_id"] == "adopt_99"
    assert "token" not in (tmp_path / "state.json").read_text()

    server_key = serialization.load_pem_private_key(
        (tmp_path / "bundle/server.key").read_bytes(), password=None
    )
    server_cert = x509.load_pem_x509_certificate((tmp_path / "bundle/server.pem").read_bytes())
    assert (
        server_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        == server_cert.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    assert (tmp_path / "bundle/proxy-signing.key").exists()
    assert stat.S_IMODE((tmp_path / "bundle").stat().st_mode) == 0o700
    for name in (
        "ca.pem",
        "server.pem",
        "server.key",
        "edge-signing-public.pem",
        "proxy-signing.key",
        "config.json",
    ):
        assert stat.S_IMODE((tmp_path / "bundle" / name).stat().st_mode) == 0o600
    assert json.loads((tmp_path / "inbound/config.json").read_text())["domain"] == "sender.test"
    assert "mail.sender.test" in (tmp_path / "public-web/Caddyfile").read_text()
    assert "Required DNS records:" in render_dns_table(state["dns_records"])

    calls = []
    ready = notify_ready(
        state_path=tmp_path / "state.json",
        token="aegis_adopt_test_token_1234",
        post_fn=lambda url, payload, **kw: (
            calls.append((url, kw["headers"])) or {"stage": "verifying"}
        ),
    )
    assert ready["stage"] == "verifying"
    assert calls == [
        (
            "https://edge.example.test/edge/v1/proxy/adopt/adopt_99/ready",
            {"X-Aegis-Adoption-Token": "aegis_adopt_test_token_1234"},
        )
    ]


def test_adopt_rejects_non_https_and_mismatched_cert(tmp_path):
    with pytest.raises(ValueError, match="https"):
        adopt(
            edge_url="http://edge.example.test",
            token="tok",
            domain="sender.test",
            source_ip="203.0.113.55",
            output_dir=tmp_path,
            post_fn=_sign_csr_as_fake_edge,
        )

    def _wrong_cert(url: str, body: dict, **kw) -> dict:
        _sign_csr_as_fake_edge(url, body, **kw)
        other_csr, _ = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wrong")]))
            .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode("utf-8"),
            "",
        )
        return _sign_csr_as_fake_edge(url, {**body, "server_csr_pem": other_csr}, **kw)

    with pytest.raises(ValueError, match="public key does not match"):
        adopt(
            edge_url="https://edge.example.test",
            token="aegis_adopt_test_token_1234",
            domain="sender.test",
            source_ip="203.0.113.55",
            output_dir=tmp_path,
            post_fn=_wrong_cert,
        )


def test_renew_pair_handles_csr_adopted_bundle_without_proxy_private_keys(tmp_path):
    from scripts.renew_pair import renew, validate_bundle

    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "csr-adopt-ca")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    client_key = ec.generate_private_key(ec.SECP256R1())
    client_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "edge-1")]))
        .issuer_name(ca_name)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    remote_server_key = ec.generate_private_key(ec.SECP256R1())
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "egress.sender.test")]))
        .issuer_name(ca_name)
        .public_key(remote_server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    initial = tmp_path / "initial"
    for d in ("ca", "edge", "proxy"):
        (initial / d).mkdir(parents=True)
    ca_pem = ca.public_bytes(serialization.Encoding.PEM)
    (initial / "ca/ca.pem").write_bytes(ca_pem)
    (initial / "ca/ca.key").write_bytes(
        ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (initial / "edge/ca.pem").write_bytes(ca_pem)
    (initial / "edge/client.pem").write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
    (initial / "edge/client.key").write_bytes(
        client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (initial / "edge/edge-signing.key").write_text("edge-sig\n")
    (initial / "edge/proxy-signing-public.pem").write_text("proxy-pub\n")
    (initial / "edge/security-profile.json").write_text("{}\n")
    # Zero-knowledge CSR-adopted proxy dir intentionally lacks server.key and proxy-signing.key.
    (initial / "proxy/ca.pem").write_bytes(ca_pem)
    (initial / "proxy/server.pem").write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))
    (initial / "proxy/edge-signing-public.pem").write_text("edge-pub\n")
    old_pin = client_cert.fingerprint(hashes.SHA256()).hex()
    (initial / "proxy/config.json").write_text(
        json.dumps(
            {
                "authorized_clients": [
                    {
                        "certificate_sha256": old_pin,
                        "signing_public_key": "/run/aegis-proxy/edge-signing-public.pem",
                    }
                ]
            }
        )
    )
    (initial / "metadata.json").write_text(json.dumps({"certificate_expires": now.isoformat()}))

    assert validate_bundle(initial) > now
    gen = tmp_path / "generation-0123456789abcdef01234567"
    renew(initial, gen)
    assert (gen / "proxy/server.key").exists()
    assert (gen / "proxy/server.pem").exists()
    assert (gen / "edge/client.key").exists()
    assert (gen / "edge/client.pem").exists()
    assert not (gen / "proxy/proxy-signing.key").exists()
    assert not (gen / "transition-proxy/proxy-signing.key").exists()
    transition_cfg = json.loads((gen / "transition-proxy/config.json").read_text())
    assert len(transition_cfg["authorized_clients"]) == 2
    assert validate_bundle(gen) > now


def test_adopt_bundle_permissions_satisfy_server_config_load(tmp_path):
    import server_config

    bundle_dir = tmp_path / "bundle"

    def _full_config_edge(url: str, body: dict, *, headers: dict, ca_cert=None) -> dict:
        csr = x509.load_pem_x509_csr(body["server_csr_pem"].encode("utf-8"))
        now = datetime.now(UTC)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "adopt-ca")])
        ca = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        server = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "egress.sender.test")])
            )
            .issuer_name(ca_name)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("egress.sender.test")]), critical=False
            )
            .sign(ca_key, hashes.SHA256())
        )
        edge_sig = ed25519.Ed25519PrivateKey.generate()
        return {
            "adoption_id": "adopt_perm",
            "endpoint_id": "mta_perm",
            "proxy_id": "proxy_perm",
            "edge_id": "edge-1",
            "tenant_id": "tenant-1",
            "edge_public_ip": "45.55.10.10",
            "edge_origin": None,
            "cloud_origin": "https://aegis-cloud.c13.io",
            "sending_domain": body["sending_domain"],
            "ehlo_hostname": "egress.sender.test",
            "public_host": "mail.sender.test",
            "source_ip": body["source_ip"],
            "proxy_port": body["proxy_port"],
            "proxy_bundle": {
                "ca_pem": ca.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
                "server_pem": server.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
                "edge_signing_public_pem": edge_sig.public_key()
                .public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                )
                .decode("utf-8"),
                "config_json": {
                    "schema_version": 1,
                    "deployment_mode": "production",
                    "listen_host": "0.0.0.0",
                    "listen_port": 5443,
                    "edge_id": "edge-1",
                    "proxy_id": "proxy_perm",
                    "endpoint_id": "mta_perm",
                    "configuration_version": "v1",
                    "source_ip": body["source_ip"],
                    "allowed_peer_cidrs": ["45.55.10.10/32"],
                    "allowed_destination_cidrs": ["0.0.0.0/0"],
                    "denied_destination_cidrs": [],
                    "maximum_connections": 64,
                    "maximum_new_connections_per_second": 16,
                    "connect_timeout": 10,
                    "header_timeout": 10,
                    "idle_timeout": 60,
                    "session_timeout": 300,
                    "maximum_session_bytes": 1048576,
                    "drain_timeout": 10,
                    "ca_file": str(bundle_dir / "ca.pem"),
                    "server_cert": str(bundle_dir / "server.pem"),
                    "server_key": str(bundle_dir / "server.key"),
                    "proxy_signing_key": str(bundle_dir / "proxy-signing.key"),
                    "authorized_clients": [
                        {
                            "certificate_sha256": "a" * 64,
                            "signing_public_key": str(bundle_dir / "edge-signing-public.pem"),
                        }
                    ],
                    "health_file": str(tmp_path / "health.json"),
                },
            },
            "inbound_config": {
                "domain": body["sending_domain"],
                "hostname": "egress.sender.test",
                "listen_address": body["source_ip"],
                "control_url": "https://edge.example.test/public/inbound-routing/mta_perm",
                "control_token": "inbound-tok",
            },
            "public_web": {
                "public_host": "mail.sender.test",
                "edge_origin": None,
                "cloud_origin": "https://aegis-cloud.c13.io",
                "tenant_id": "tenant-1",
            },
            "renewal_ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey renewal",
            "dns_records": [],
        }

    adopt(
        edge_url="https://edge.example.test",
        token="aegis_adopt_test_token_1234",
        domain="sender.test",
        ehlo="egress.sender.test",
        source_ip="45.55.10.99",
        output_dir=tmp_path,
        bundle_uid=os.geteuid(),
        bundle_gid=os.getegid(),
        post_fn=_full_config_edge,
    )
    assert stat.S_IMODE(bundle_dir.stat().st_mode) == 0o700
    for name in (
        "ca.pem",
        "server.pem",
        "server.key",
        "edge-signing-public.pem",
        "proxy-signing.key",
        "config.json",
    ):
        assert stat.S_IMODE((bundle_dir / name).stat().st_mode) == 0o600

    loaded = server_config.load(bundle_dir / "config.json")
    assert loaded.endpoint_id == "mta_perm"
    assert loaded.source_ip == "45.55.10.99"
