"""Exercise real TLS and proxy semantics with synthetic, host-loopback fixtures only."""

import http.client
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from public_web.configure import configuration  # noqa: E402


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run(image):
    import ipaddress

    observed = []
    token = "a" * 43
    click = "b" * 64
    asset = "asset_" + "c" * 24

    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            observed.append(("GET", self.path, dict(self.headers), b""))
            if self.path == "/c/" + click:
                self.send_response(302)
                self.send_header("Location", "https://offer.example.test/?fname=&lname=")
                payload = b""
            elif self.path == "/shared/assets/tenant-fixture/" + asset:
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                payload = b"synthetic-image-bytes"
            else:
                self.send_response(200)
                payload = b"confirmation"
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            payload = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            observed.append(("POST", self.path, dict(self.headers), payload))
            self.send_response(200)
            self.send_header("Content-Length", "12")
            self.end_headers()
            self.wfile.write(b"unsubscribed")

    with tempfile.TemporaryDirectory(prefix="aegis-public-web-fixture-") as temp:
        root = Path(temp)
        root.chmod(0o755)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "links.example.test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
            .not_valid_after(datetime.now(UTC) + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("links.example.test"),
                        x509.DNSName("edge.example.test"),
                        x509.DNSName("cloud.example.test"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        (root / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (root / "tls.key").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        backend = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "tls.crt", root / "tls.key")
        backend.socket = context.wrap_socket(backend.socket, server_side=True)
        thread = threading.Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        listen_port, health_port = port(), port()
        cfg = configuration(
            public_host="links.example.test",
            edge_origin="https://edge.example.test",
            cloud_origin="https://cloud.example.test",
            tenant_id="tenant-fixture",
        )
        # Only the fixture swaps certificate issuance, listener ports and upstream
        # socket addresses. Production routing/method/header rules remain intact.
        cfg = cfg.replace("https_port 8443", f"https_port {listen_port}")
        cfg = cfg.replace("127.0.0.1:8088", f"127.0.0.1:{health_port}")
        cfg = cfg.replace(
            "https://links.example.test {",
            f"https://links.example.test:{listen_port} {{\n    bind 127.0.0.1",
        )
        cfg = cfg.replace(
            "tls {\n        issuer acme {\n            disable_http_challenge\n        }\n    }",
            "tls /fixture/tls.crt /fixture/tls.key",
        )
        for origin in ("https://edge.example.test", "https://cloud.example.test"):
            cfg = cfg.replace(origin, f"https://127.0.0.1:{backend.server_port}")
        cfg = cfg.replace(
            "transport http {",
            "transport http {\n                tls_trust_pool file /fixture/tls.crt",
        )
        (root / "Caddyfile").write_text(cfg)
        container = "aegis-public-web-test-" + root.name.rsplit("-", 1)[-1]
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container,
                "--network",
                "host",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-v",
                f"{root}:/fixture:ro",
                image,
                "run",
                "--config",
                "/fixture/Caddyfile",
                "--adapter",
                "caddyfile",
            ],
            check=True,
            capture_output=True,
        )
        try:
            client_context = ssl.create_default_context(cafile=str(root / "tls.crt"))

            def request(method, path, body=None, headers=None):
                connection = http.client.HTTPSConnection(
                    "127.0.0.1", listen_port, context=client_context, timeout=5
                )
                connection.request(
                    method,
                    path,
                    body=body,
                    headers={"Host": "links.example.test", **(headers or {})},
                )
                response = connection.getresponse()
                result = response.status, dict(response.getheaders()), response.read()
                connection.close()
                return result

            for _attempt in range(50):
                try:
                    request("GET", "/public/health")
                    break
                except (OSError, ssl.SSLError):
                    time.sleep(0.1)
            else:
                raise AssertionError("HTTPS fixture did not start")
            observed.clear()
            status, headers, body = request("GET", "/u/" + token)
            assert status == 200 and body == b"confirmation"
            assert len(observed) == 1 and observed[0][0] == "GET"
            assert "no-store" in headers["Cache-Control"]
            status, headers, body = request(
                "POST",
                "/u/" + token,
                "List-Unsubscribe=One-Click",
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Cookie": "private=1",
                    "Authorization": "Bearer synthetic",
                },
            )
            assert status == 200 and "Location" not in headers and body == b"unsubscribed"
            assert observed[-1][3] == b"List-Unsubscribe=One-Click"
            assert not any(k.lower() in {"authorization", "cookie"} for k in observed[-1][2])
            status, headers, _ = request("GET", "/c/" + click)
            assert status == 302 and headers["Location"].endswith("?fname=&lname=")
            assert "no-store" in headers["Cache-Control"]
            status, headers, body = request("GET", "/assets/" + asset)
            assert status == 200 and body == b"synthetic-image-bytes"
            assert headers["Content-Type"] == "image/png"
            assert observed[-1][1] == "/shared/assets/tenant-fixture/" + asset
            count = len(observed)
            for method, path in (
                ("GET", "/edge/v1/audiences"),
                ("POST", "/assets/" + asset),
                ("GET", "/assets/../private"),
                ("GET", "/assets/asset_" + "e" * 18),
                ("GET", "/assets/asset_" + "e" * 32),
                ("PUT", "/u/" + token),
            ):
                assert request(method, path)[0] == 404
            assert len(observed) == count
            print(
                json.dumps(
                    {
                        "https": True,
                        "one_click_post_preserved": True,
                        "get_does_not_unsubscribe": True,
                        "click_redirect": True,
                        "asset_proxy": True,
                        "management_and_other_methods_denied": True,
                    }
                )
            )
        except BaseException:
            print(
                subprocess.run(["docker", "logs", container], capture_output=True, text=True).stderr
            )
            raise
        finally:
            subprocess.run(["docker", "rm", "-f", container], check=True, capture_output=True)
            backend.shutdown()
            backend.server_close()


if __name__ == "__main__":
    run(sys.argv[1])
