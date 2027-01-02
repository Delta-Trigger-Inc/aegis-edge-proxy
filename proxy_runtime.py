"""Native protocol framing, signing and authenticated connection probe."""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypeVar

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MAX_FRAME_BYTES = 4096
PROTOCOL_VERSION = "aegis-egress-v2"
LEGACY_VERSION = "aegis-egress-v1"
_CREDENTIAL_CACHE_MAX_ENTRIES = 128

_T = TypeVar("_T")
_StatKey = tuple[int, int, int]
_CREDENTIAL_CACHE_LOCK = threading.Lock()
# Hot connections reuse file stat signatures for a short window so credential
# lookups avoid repeated stat() syscalls on every connection while still
# observing atomic file replacement within _STAT_CACHE_TTL seconds.
_STAT_CACHE_TTL = 1.0
_STAT_CACHE: dict[str, tuple[float, _StatKey]] = {}
_CREDENTIAL_CACHE: OrderedDict[
    tuple[str, str | None, str | None, str, str],
    tuple[
        tuple[_StatKey, ...],
        tuple[ssl.SSLContext, Ed25519PrivateKey, Ed25519PublicKey],
    ],
] = OrderedDict()
_PRIVATE_KEY_CACHE: OrderedDict[str, tuple[_StatKey, Ed25519PrivateKey]] = OrderedDict()
_PUBLIC_KEY_CACHE: OrderedDict[str, tuple[_StatKey, Ed25519PublicKey]] = OrderedDict()
_CLIENT_CONTEXT_CACHE: OrderedDict[
    tuple[str, str | None, str | None],
    tuple[tuple[_StatKey, ...], ssl.SSLContext],
] = OrderedDict()


def _file_stat(path: str | Path, *, cache_stat: bool = False) -> _StatKey:
    resolved = os.fspath(path)
    if cache_stat:
        now = time.monotonic()
        cached = _STAT_CACHE.get(resolved)
        if cached is not None and now - cached[0] < _STAT_CACHE_TTL:
            return cached[1]
    st = os.stat(resolved)
    key = (st.st_mtime_ns, st.st_ino, st.st_size)
    if cache_stat:
        if len(_STAT_CACHE) >= 256:
            _STAT_CACHE.clear()
        _STAT_CACHE[resolved] = (time.monotonic(), key)
    return key


def _cache_get_or_load(
    cache: OrderedDict[Any, tuple[Any, _T]],
    cache_key: Any,
    stat_key: Any,
    loader: Callable[[], _T],
    *,
    fresh_stat_key: Callable[[], Any] | None = None,
) -> _T:
    with _CREDENTIAL_CACHE_LOCK:
        entry = cache.get(cache_key)
        if entry is not None and entry[0] == stat_key:
            cache.move_to_end(cache_key)
            return entry[1]
        seen = entry[0] if entry is not None else None
    stable = True
    if fresh_stat_key is None:
        value = loader()
        loaded_stat_key = stat_key
    else:
        # stat_key may come from the short-lived TTL stat cache. Never tag a
        # freshly loaded value with a stale signature: stat without TTL caching
        # around the load so the stored signature matches the loaded bytes.
        stable = False
        for _ in range(3):
            before = fresh_stat_key()
            value = loader()
            loaded_stat_key = fresh_stat_key()
            if before == loaded_stat_key:
                stable = True
                break
    if not stable:
        return value
    with _CREDENTIAL_CACHE_LOCK:
        existing = cache.get(cache_key)
        # Store the freshly loaded snapshot unless another thread installed a
        # newer entry while we were loading.
        if existing is None or existing[0] == seen or existing[0] == loaded_stat_key:
            cache[cache_key] = (loaded_stat_key, value)
        cache.move_to_end(cache_key)
        while len(cache) > _CREDENTIAL_CACHE_MAX_ENTRIES:
            cache.popitem(last=False)
    return value


def _clear_credential_cache() -> None:
    with _CREDENTIAL_CACHE_LOCK:
        _CREDENTIAL_CACHE.clear()
        _PRIVATE_KEY_CACHE.clear()
        _PUBLIC_KEY_CACHE.clear()
        _CLIENT_CONTEXT_CACHE.clear()
        _STAT_CACHE.clear()


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _load_private_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key must be Ed25519")
    return key


def _private_key(path: str | Path, *, cache_stat: bool = False) -> Ed25519PrivateKey:
    resolved = os.fspath(path)
    return _cache_get_or_load(
        _PRIVATE_KEY_CACHE,
        resolved,
        _file_stat(resolved, cache_stat=cache_stat),
        lambda: _load_private_key(resolved),
        fresh_stat_key=lambda: _file_stat(resolved),
    )


def _load_public_key(path: str | Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("verification key must be Ed25519")
    return key


def _public_key(path: str | Path, *, cache_stat: bool = False) -> Ed25519PublicKey:
    resolved = os.fspath(path)
    return _cache_get_or_load(
        _PUBLIC_KEY_CACHE,
        resolved,
        _file_stat(resolved, cache_stat=cache_stat),
        lambda: _load_public_key(resolved),
        fresh_stat_key=lambda: _file_stat(resolved),
    )


def _signed(values: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    return {**values, "signature": _encode(key.sign(_canonical(values)))}


def _verify_signed(value: dict[str, Any], key: Ed25519PublicKey) -> dict[str, Any]:
    signature = value.get("signature")
    if not isinstance(signature, str):
        raise ValueError("signature_missing")
    unsigned = {name: item for name, item in value.items() if name != "signature"}
    try:
        key.verify(_decode(signature), _canonical(unsigned))
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("signature_invalid") from exc
    return unsigned


def _send_frame(connection: socket.socket, value: Mapping[str, Any]) -> None:
    payload = _canonical(value)
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError("frame_too_large")
    connection.sendall(struct.pack("!I", len(payload)) + payload)


def _receive_exact(connection: socket.socket, count: int, *, deadline=None) -> bytes:
    value = bytearray()
    while len(value) < count:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("frame_deadline_exceeded")
            connection.settimeout(remaining)
        chunk = connection.recv(count - len(value))
        if not chunk:
            raise ConnectionError("unexpected_eof")
        value.extend(chunk)
    return bytes(value)


def _receive_frame(connection: socket.socket, *, deadline=None) -> dict[str, Any]:
    size = struct.unpack("!I", _receive_exact(connection, 4, deadline=deadline))[0]
    if size < 2 or size > MAX_FRAME_BYTES:
        raise ValueError("frame_size_invalid")

    def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("frame_duplicate_key")
            value[key] = item
        return value

    value = json.loads(
        _receive_exact(connection, size, deadline=deadline), object_pairs_hook=strict_object
    )
    if not isinstance(value, dict):
        raise ValueError("frame_not_object")
    return value


def _build_client_context(
    ca_path: str,
    cert_path: str | None,
    key_path: str | None,
) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_path)
    if cert_path is not None and key_path is not None:
        context.load_cert_chain(cert_path, key_path)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols([PROTOCOL_VERSION])
    return context


def _client_context(args: argparse.Namespace, *, cache_stat: bool = False) -> ssl.SSLContext:
    ca_path = os.fspath(args.ca_file)
    cert_path = None if args.no_client_cert else os.fspath(args.client_cert)
    key_path = None if args.no_client_cert else os.fspath(args.client_key)
    cache_key = (ca_path, cert_path, key_path)
    stat_key = (
        (_file_stat(ca_path, cache_stat=cache_stat),)
        if cert_path is None or key_path is None
        else (
            _file_stat(ca_path, cache_stat=cache_stat),
            _file_stat(cert_path, cache_stat=cache_stat),
            _file_stat(key_path, cache_stat=cache_stat),
        )
    )
    stat_paths = (
        (ca_path,)
        if cert_path is None or key_path is None
        else (ca_path, cert_path, key_path)
    )
    return _cache_get_or_load(
        _CLIENT_CONTEXT_CACHE,
        cache_key,
        stat_key,
        lambda: _build_client_context(ca_path, cert_path, key_path),
        fresh_stat_key=lambda: tuple(_file_stat(path) for path in stat_paths),
    )


def _client_credentials(
    args: argparse.Namespace, *, cache_stat: bool = False
) -> tuple[ssl.SSLContext, Ed25519PrivateKey, Ed25519PublicKey]:
    ca_path = os.fspath(args.ca_file)
    cert_path = None if args.no_client_cert else os.fspath(args.client_cert)
    key_path = None if args.no_client_cert else os.fspath(args.client_key)
    signing_path = os.fspath(args.edge_signing_key)
    verify_path = os.fspath(args.proxy_signing_public_key)
    cache_key = (ca_path, cert_path, key_path, signing_path, verify_path)
    stat_paths = (
        (ca_path, signing_path, verify_path)
        if cert_path is None or key_path is None
        else (ca_path, cert_path, key_path, signing_path, verify_path)
    )
    stat_key = tuple(_file_stat(path, cache_stat=cache_stat) for path in stat_paths)
    return _cache_get_or_load(
        _CREDENTIAL_CACHE,
        cache_key,
        stat_key,
        lambda: (
            _client_context(args),
            _private_key(signing_path),
            _public_key(verify_path),
        ),
        fresh_stat_key=lambda: tuple(_file_stat(path) for path in stat_paths),
    )


def _native_request(
    args: argparse.Namespace,
    *,
    destination: str,
    destination_port: int,
    channel_binding: bytes,
    challenge: str | None,
    request_id: str | None = None,
    signing_key: Ed25519PrivateKey | None = None,
) -> dict[str, Any]:
    values = {
        "version": PROTOCOL_VERSION if challenge is not None else LEGACY_VERSION,
        "request_id": request_id or uuid.uuid4().hex,
        "edge_id": args.edge_id,
        "proxy_id": args.proxy_id,
        "endpoint_id": args.endpoint_id,
        "configuration_version": args.configuration_version,
        "destination_ip": str(ipaddress.ip_address(destination)),
        "destination_port": destination_port,
        "channel_binding": _encode(hashlib.sha256(channel_binding).digest()),
    }
    if challenge is not None:
        values["challenge"] = challenge
    else:
        issued_at = int(time.time())
        values.update(issued_at=issued_at, expires_at=issued_at + 20)
    key = signing_key if signing_key is not None else _private_key(args.edge_signing_key)
    return _signed(values, key)


def _request_digest(request: Mapping[str, Any]) -> str:
    return _encode(hashlib.sha256(_canonical(request)).digest())


def _exchange(connection, args, destination, destination_port, request_id, signing_key, verify_key):
    """One authenticated negotiation, one absolute deadline, no retry on handshake failure."""
    deadline = time.monotonic() + args.header_timeout
    binding = connection.get_channel_binding("tls-unique")
    if not binding:
        raise ssl.SSLError("TLS channel binding is unavailable")
    protocol = connection.selected_alpn_protocol()
    challenge = None
    if protocol == PROTOCOL_VERSION:
        hello = _verify_signed(_receive_frame(connection, deadline=deadline), verify_key)
        if (
            set(hello) != {"version", "proxy_id", "challenge", "channel_binding"}
            or hello["version"] != PROTOCOL_VERSION
            or hello["proxy_id"] != args.proxy_id
            or hello["channel_binding"] != _encode(hashlib.sha256(binding).digest())
            or not isinstance(hello["challenge"], str)
            or not re.fullmatch("[0-9a-f]{64}", hello["challenge"])
        ):
            raise ValueError("proxy_challenge_invalid")
        challenge = hello["challenge"]
    elif protocol is not None:
        raise ValueError("proxy_protocol_invalid")
    # Only a legacy proxy without ALPN uses the original timestamped exchange.
    request = _native_request(
        args,
        destination=destination,
        destination_port=destination_port,
        channel_binding=(
            b"deliberately-invalid-channel-binding" if args.channel_binding_mismatch else binding
        ),
        challenge=challenge,
        request_id=request_id,
        signing_key=signing_key,
    )
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("frame_deadline_exceeded")
    connection.settimeout(remaining)
    _send_frame(connection, request)
    values = _verify_signed(_receive_frame(connection, deadline=deadline), verify_key)
    if time.monotonic() >= deadline:
        raise TimeoutError("frame_deadline_exceeded")
    if values.get("request_id") != request["request_id"]:
        raise ValueError("response_request_mismatch")
    required = {"version", "request_id", "proxy_id", "status", "reason", "observed_at"}
    if challenge is not None:
        required.add("request_digest")
        if values.get("request_digest") != _request_digest(request):
            raise ValueError("response_request_mismatch")
    if (
        set(values) != required
        or values["version"] != (PROTOCOL_VERSION if challenge is not None else LEGACY_VERSION)
        or values["proxy_id"] != args.proxy_id
        or values["status"] not in ("accepted", "rejected")
        or not isinstance(values["reason"], str)
        or not 1 <= len(values["reason"]) <= 160
        or type(values["observed_at"]) is not int
        or (challenge is None and abs(int(time.time()) - values["observed_at"]) > 30)
        or (values["status"] == "accepted" and values["reason"] != "connection_admitted")
    ):
        raise ValueError("response_schema_invalid")
    return values


def _native_open(
    args: argparse.Namespace,
    *,
    destination: str,
    destination_port: int,
    request_id: str | None = None,
    track=None,
) -> tuple[ssl.SSLSocket, dict[str, Any]]:
    raw = socket.create_connection((args.proxy_host, args.proxy_port), timeout=args.connect_timeout)
    connection = None
    try:
        if track is not None:
            track(raw)
        context, signing_key, verify_key = _client_credentials(args, cache_stat=True)
        connection = context.wrap_socket(raw, server_hostname=args.proxy_server_name)
        if track is not None:
            track(connection)
        values = _exchange(
            connection, args, destination, destination_port, request_id, signing_key, verify_key
        )
        connection.settimeout(None)
        return connection, values
    except Exception:
        (connection if connection is not None else raw).close()
        raise
