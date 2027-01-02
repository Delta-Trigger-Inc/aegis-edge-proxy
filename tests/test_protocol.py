from __future__ import annotations

import os
import socket
import ssl
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization

import proxy_runtime
from proxy_runtime import (
    _clear_credential_cache,
    _client_context,
    _client_credentials,
    _private_key,
    _public_key,
    _receive_frame,
    _send_frame,
)

ROOT = Path(__file__).resolve().parents[1]


def test_native_frames_reject_duplicate_keys() -> None:
    sender, receiver = socket.socketpair()
    try:
        payload = b'{"request_id":"one","request_id":"two"}'
        sender.sendall(struct.pack("!I", len(payload)) + payload)
        with pytest.raises(ValueError, match="duplicate_key"):
            _receive_frame(receiver)
    finally:
        sender.close()
        receiver.close()


def test_native_frames_round_trip_fixed_schema_json() -> None:
    sender, receiver = socket.socketpair()
    try:
        expected = {"status": "accepted", "request_id": "request-001"}
        _send_frame(sender, expected)
        assert _receive_frame(receiver) == expected
    finally:
        sender.close()
        receiver.close()


def _create_edge_bundle(tmp_path: Path) -> SimpleNamespace:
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
    edge = out / "edge"
    return SimpleNamespace(
        ca_file=str(edge / "ca.pem"),
        client_cert=str(edge / "client.pem"),
        client_key=str(edge / "client.key"),
        edge_signing_key=str(edge / "edge-signing.key"),
        proxy_signing_public_key=str(edge / "proxy-signing-public.pem"),
        no_client_cert=False,
    )


def test_client_credentials_cache_reuses_and_invalidates_on_stat_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_credential_cache()
    args = _create_edge_bundle(tmp_path)

    counts = {"ssl": 0, "priv": 0, "pub": 0}
    orig_ctx = ssl.create_default_context
    orig_priv = serialization.load_pem_private_key
    orig_pub = serialization.load_pem_public_key

    def tracked_ctx(*a, **kw):
        counts["ssl"] += 1
        return orig_ctx(*a, **kw)

    def tracked_priv(*a, **kw):
        counts["priv"] += 1
        return orig_priv(*a, **kw)

    def tracked_pub(*a, **kw):
        counts["pub"] += 1
        return orig_pub(*a, **kw)

    monkeypatch.setattr(proxy_runtime.ssl, "create_default_context", tracked_ctx)
    monkeypatch.setattr(proxy_runtime.serialization, "load_pem_private_key", tracked_priv)
    monkeypatch.setattr(proxy_runtime.serialization, "load_pem_public_key", tracked_pub)

    first = _client_credentials(args)
    second = _client_credentials(args)
    assert first == second
    assert first[0] is second[0]
    assert first[1] is second[1]
    assert first[2] is second[2]
    assert counts == {"ssl": 1, "priv": 1, "pub": 1}

    # Atomic file replacement (new inode) invalidates the cached bundle.
    cert_path = Path(args.client_cert)
    tmp_cert = cert_path.with_name("client.pem.new")
    tmp_cert.write_bytes(cert_path.read_bytes())
    os.replace(tmp_cert, cert_path)

    third = _client_credentials(args)
    assert third[0] is not first[0]
    assert counts == {"ssl": 2, "priv": 1, "pub": 1}

    # mtime_ns change on Ed25519 key also invalidates the cache.
    signing_path = Path(args.edge_signing_key)
    st = signing_path.stat()
    os.utime(signing_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

    fourth = _client_credentials(args)
    assert fourth[1] is not third[1]
    assert counts == {"ssl": 2, "priv": 2, "pub": 1}

    # no_client_cert=True caches independently without statting client_cert/client_key.
    no_cert_args = SimpleNamespace(**vars(args))
    no_cert_args.no_client_cert = True
    no_cert_args.client_cert = str(tmp_path / "does-not-exist.pem")
    no_cert_args.client_key = str(tmp_path / "does-not-exist.key")
    no_cert_first = _client_credentials(no_cert_args)
    no_cert_second = _client_credentials(no_cert_args)
    assert no_cert_first[0] is no_cert_second[0]
    assert counts == {"ssl": 3, "priv": 2, "pub": 1}

    # Standalone helpers share the underlying caches and cache by file stat signature.
    ctx1 = _client_context(args)
    ctx2 = _client_context(args)
    assert ctx1 is ctx2
    priv1 = _private_key(args.edge_signing_key)
    priv2 = _private_key(args.edge_signing_key)
    assert priv1 is priv2
    pub1 = _public_key(args.proxy_signing_public_key)
    pub2 = _public_key(args.proxy_signing_public_key)
    assert pub1 is pub2
    assert counts == {"ssl": 3, "priv": 2, "pub": 1}
