"""Bounded, single-tenant egress server; SMTP and queue ownership stay on Edge."""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import os
import re
import secrets
import selectors
import signal
import socket
import ssl
import struct
import threading
import time
from collections import deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bounded_stream import RelayMultiplexer, relay
from proxy_runtime import (
    PROTOCOL_VERSION,
    _encode,
    _request_digest,
    _send_frame,
    _signed,
    _verify_signed,
)
from server_config import VERSION, load, read_file, unique


class Rejected(Exception):
    pass


_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}\Z")


# Destination IP literals are validated with ipaddress and cached so the common
# dotted-quad form is not reparsed on every admission.
_DESTINATION_CACHE: dict[str, object] = {}
_DESTINATION_CACHE_MAX = 4096


def _set_nodelay(sock) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except (OSError, AttributeError, TypeError):
        pass


def _fast_destination(value: str):
    """Parse a destination IP literal, caching repeat destinations."""
    cached = _DESTINATION_CACHE.get(value)
    if cached is not None:
        return cached
    destination = ipaddress.ip_address(value)
    if len(_DESTINATION_CACHE) >= _DESTINATION_CACHE_MAX:
        _DESTINATION_CACHE.clear()
    _DESTINATION_CACHE[value] = destination
    return destination


class _Connector:
    """Single-thread non-blocking TCP connector for upstream MX connects.

    Slow or unreachable destinations no longer pin handshake workers: the
    handshake worker submits the bound remote socket and is released; this
    selector loop tracks connect completion and deadlines and discharges the
    completion callback on a small bounded worker pool.
    """

    def __init__(self, *, name: str = "aegis-proxy-connect", callback_workers: int = 8):
        self._lock = threading.Lock()
        self._pending: deque[tuple[socket.socket, float, Callable[[bool], None]]] = deque()
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._closed = False
        self._callbacks = ThreadPoolExecutor(
            max_workers=callback_workers, thread_name_prefix=name + "-done"
        )
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)
        self._thread.start()

    def _signal_wake(self) -> None:
        wake_w = self._wake_w
        if wake_w is None:
            return
        try:
            wake_w.send(b"\x01")
        except OSError:
            pass

    def _dispatch(self, callback: Callable[[bool], None], ok: bool) -> None:
        try:
            self._callbacks.submit(callback, ok)
        except RuntimeError:
            try:
                callback(ok)
            except Exception:
                pass

    def start(
        self,
        sock: socket.socket,
        address: tuple,
        timeout: float,
        callback: Callable[[bool], None],
    ) -> bool:
        """Start a non-blocking connect.

        Returns True when connect already resolved (callback invoked inline),
        False when it is in flight (callback will run on the callback pool).
        """
        sock_nonblocking = False
        try:
            sock.setblocking(False)
            sock_nonblocking = True
            err = sock.connect_ex(address)
        except OSError:
            err = errno.EINVAL
        if err == 0:
            callback(True)
            return True
        if err not in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR):
            callback(False)
            return True
        if not sock_nonblocking:
            callback(False)
            return True
        item = (sock, time.monotonic() + timeout, callback)
        with self._lock:
            if self._closed:
                closed = True
            else:
                closed = False
                self._pending.append(item)
        if closed:
            self._dispatch(callback, False)
            return False
        self._signal_wake()
        return False

    def close(self, timeout: float = 2.0) -> None:
        with self._lock:
            self._closed = True
        self._signal_wake()
        if self._thread is not threading.current_thread():
            self._thread.join(timeout=timeout)
        self._callbacks.shutdown(wait=True)

    def _run(self) -> None:
        selector = selectors.DefaultSelector()
        wake_r = self._wake_r
        assert wake_r is not None
        selector.register(wake_r, selectors.EVENT_READ, None)
        # Track in-flight connects by integer fd, not socket object identity:
        # callers may close a pending socket and the OS may immediately reuse
        # its descriptor for another connect.
        pending: dict[int, tuple[socket.socket, float, Callable[[bool], None]]] = {}

        def drop(fd: int) -> None:
            try:
                selector.unregister(fd)
            except (KeyError, ValueError, OSError):
                pass

        try:
            while True:
                with self._lock:
                    closing = self._closed
                    new_items = list(self._pending)
                    self._pending.clear()
                for sock, deadline, callback in new_items:
                    if closing:
                        self._dispatch(callback, False)
                        continue
                    try:
                        fd = sock.fileno()
                        if fd < 0:
                            raise ValueError("closed socket")
                        try:
                            selector.register(fd, selectors.EVENT_WRITE, callback)
                        except KeyError:
                            # Descriptor was reused while an old connect entry
                            # was still registered: retire the stale owner and
                            # register the new socket cleanly.
                            stale = pending.pop(fd, None)
                            drop(fd)
                            if stale is not None:
                                self._dispatch(stale[2], False)
                            selector.register(fd, selectors.EVENT_WRITE, callback)
                    except (KeyError, ValueError, OSError):
                        self._dispatch(callback, False)
                        continue
                    pending[fd] = (sock, deadline, callback)
                if closing:
                    break
                now = time.monotonic()
                if pending:
                    wait = min(deadline for _, deadline, _ in pending.values()) - now
                    if wait < 0.0:
                        wait = 0.0
                    elif wait > 0.25:
                        wait = 0.25
                else:
                    wait = 0.5
                for key, _mask in selector.select(timeout=wait):
                    sock = key.fileobj
                    if key.data is None:
                        try:
                            while wake_r.recv(4096):
                                pass
                        except OSError:
                            pass
                        continue
                    info = pending.pop(key.fd, None)
                    if info is None:
                        continue
                    _sock, _deadline, callback = info
                    drop(key.fd)
                    try:
                        so_error = _sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    except OSError:
                        so_error = errno.EBADF
                    self._dispatch(callback, so_error == 0)
                now = time.monotonic()
                expired = [fd for fd, (_, deadline, _) in pending.items() if deadline <= now]
                for fd in expired:
                    _sock, _deadline, callback = pending.pop(fd)
                    drop(fd)
                    self._dispatch(callback, False)
        finally:
            for _sock, _deadline, callback in pending.values():
                self._dispatch(callback, False)
            pending.clear()
            drop(wake_r)
            selector.close()
            for sock in (self._wake_r, self._wake_w):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            self._wake_r = None
            self._wake_w = None


class Server:
    HEALTH_WRITE_INTERVAL_SECONDS = 1.0

    def __init__(self, path, *, allow_test=False):
        self.path = path
        self.allow_test = allow_test
        self.config = load(path, allow_test=allow_test)
        self.lock = threading.RLock()
        self._health_write_lock = threading.Lock()
        self.state = "active"
        self.stopping = False
        self.reload_requested = False
        self._pending_signals = deque(maxlen=64)
        self._halted_by_reload = False
        self.sessions = {}
        self.replays = {}
        self._replay_order = deque()
        self.workers = set()
        self._mux: RelayMultiplexer | None = None
        self._connector: _Connector | None = None
        self.rejected = 0
        self.completed = 0
        self.last_reload_ok = True
        self.started = time.monotonic()
        self.generation = 1
        self.open_tokens = float(self.config.maximum_new_connections_per_second)
        self.open_clock = time.monotonic()
        self._last_health_write = None
        self._last_health_signature = None
        self._last_health_at_capacity = False
        self._last_capacity_health_write = None
        self._evidence_queue = None
        self._evidence_cond = None
        self._evidence_max = 8192
        self.config.signing_key = self.signing_key(self.config)
        family = socket.AF_INET if self.config.source_address.version == 4 else socket.AF_INET6
        # Kernel ownership check; no IP_FREEBIND or capability that could bypass it.
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.bind((self.config.source_ip, 0))
        self.listener = socket.socket(family, socket.SOCK_STREAM)
        if family == socket.AF_INET6:
            self.listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((self.config.listen_host, self.config.listen_port))
        self.listener.listen(max(1024, min(self.config.maximum_connections, 2048)))
        self.listener.settimeout(0.5)
        self.write_health(force=True)

    @staticmethod
    def signing_key(cfg):
        k = serialization.load_pem_private_key(
            read_file(cfg.proxy_signing_key, secret=True), password=None
        )
        if not isinstance(k, Ed25519PrivateKey):
            raise ValueError("invalid_server_signing_key")
        return k

    def write_health(self, *, force: bool = False) -> bool:
        # Fast path: skip taking the hot-path lock when the steady-state
        # heartbeat would be throttled anyway. All inputs are read atomically
        # enough for this pure throttle check; the locked section re-validates.
        now_mono = time.monotonic()
        last_write = getattr(self, "_last_health_write", None)
        last_signature = getattr(self, "_last_health_signature", None)
        was_at_capacity = getattr(self, "_last_health_at_capacity", False)
        last_capacity_write = getattr(self, "_last_capacity_health_write", None)
        active = len(self.sessions)
        at_capacity = active >= self.config.maximum_connections
        signature = (
            self.state,
            self.last_reload_ok,
            self.config.digest,
            self.config.configuration_version,
        )
        entering_capacity = (
            at_capacity
            and not was_at_capacity
            and (
                last_capacity_write is None
                or now_mono - last_capacity_write >= self.HEALTH_WRITE_INTERVAL_SECONDS
            )
        )
        if (
            not force
            and last_write is not None
            and signature == last_signature
            and not entering_capacity
            and now_mono - last_write < self.HEALTH_WRITE_INTERVAL_SECONDS
        ):
            return False
        with self.lock:
            now_mono = time.monotonic()
            last_write = getattr(self, "_last_health_write", None)
            last_signature = getattr(self, "_last_health_signature", None)
            was_at_capacity = getattr(self, "_last_health_at_capacity", False)
            last_capacity_write = getattr(self, "_last_capacity_health_write", None)
            signature = (
                self.state,
                self.last_reload_ok,
                self.config.digest,
                self.config.configuration_version,
            )
            active = len(self.sessions)
            at_capacity = active >= self.config.maximum_connections
            entering_capacity = (
                at_capacity
                and not was_at_capacity
                and (
                    last_capacity_write is None
                    or now_mono - last_capacity_write >= self.HEALTH_WRITE_INTERVAL_SECONDS
                )
            )
            if (
                not force
                and last_write is not None
                and signature == last_signature
                and not entering_capacity
                and now_mono - last_write < self.HEALTH_WRITE_INTERVAL_SECONDS
            ):
                return False
            v = {
                "schema": "aegis.proxy.health.v1",
                "version": VERSION,
                "state": self.state,
                "pid": os.getpid(),
                "observed_at": time.time(),
                "uptime_seconds": int(now_mono - self.started),
                "active_connections": active,
                "maximum_connections": self.config.maximum_connections,
                "configuration_digest": self.config.digest,
                "configuration_version": self.config.configuration_version,
                "reload_ok": self.last_reload_ok,
                "completed_connections": self.completed,
                "rejected_connections": self.rejected,
                "certificate_expires_at": self.config.certificate_expires_at,
            }
            self._last_health_write = now_mono
            self._last_health_signature = signature
            self._last_health_at_capacity = at_capacity
            if entering_capacity:
                self._last_capacity_health_write = now_mono
            p = Path(self.config.health_file)
        write_lock = getattr(self, "_health_write_lock", None)
        if write_lock is None:
            write_lock = threading.Lock()
            self._health_write_lock = write_lock
        with write_lock:
            temp = p.with_name("health.tmp")
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(v, f)
            os.replace(temp, p)
        return True

    def close_sessions(self, *, fingerprints=None):
        with self.lock:
            for session in tuple(self.sessions.values()):
                fp = session.get("fingerprint")
                if fingerprints is not None and fp is not None and fp not in fingerprints:
                    continue
                session["closed"] = True
                for sock in tuple(session["sockets"]):
                    # shutdown on the underlying descriptor wakes reads; only
                    # the owning worker manipulates the SSL object itself.
                    try:
                        fd = sock.fileno()
                        if fd >= 0:
                            with socket.socket(fileno=os.dup(fd)) as raw:
                                raw.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        mux = getattr(self, "_mux", None)
        if mux is not None:
            mux.wake()

    def change_state(self, state, *, from_reload=False):
        with self.lock:
            changed = self.state != state
            self.state = state
            self._halted_by_reload = state == "halted" and from_reload
        if state == "halted":
            self.close_sessions()
        if changed and hasattr(self, "config"):
            self.write_health(force=True)

    @staticmethod
    def _same_signing_key(old, new) -> bool:
        from cryptography.hazmat.primitives import serialization

        old_path = getattr(old, "proxy_signing_key", None)
        new_path = getattr(new, "proxy_signing_key", None)
        previous = getattr(old, "signing_key", None)
        if not old_path or not new_path or previous is None:
            return False
        try:
            with open(new_path, "rb") as f:
                current = f.read(65537)
            if isinstance(previous, (bytes, bytearray)):
                previous_pem = bytes(previous)
            else:
                previous_pem = previous.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
        except (OSError, ValueError, TypeError):
            return False
        if old_path != new_path:
            return False
        return current == previous_pem

    def reload(self):
        try:
            old = getattr(self, "config", None)
            cfg = load(self.path, allow_test=self.allow_test)
            # Reuse the already-loaded Ed25519 key object when the signing key
            # file still holds the same key.
            previous_key = getattr(old, "signing_key", None) if old is not None else None
            if previous_key is not None and self._same_signing_key(old, cfg):
                cfg.signing_key = previous_key
            else:
                cfg.signing_key = self.signing_key(cfg)
            fixed = (
                "listen_host",
                "listen_port",
                "source_ip",
                "edge_id",
                "proxy_id",
                "endpoint_id",
                "deployment_mode",
                "maximum_connections",
                "health_file",
            )
            if any(getattr(old, k) != getattr(cfg, k) for k in fixed):
                raise ValueError("restart_required_for_topology_change")
            revoked = set(old.client_keys) - set(cfg.client_keys)
            with self.lock:
                self.config = cfg
                self.generation += 1
                if self.state == "halted" and getattr(
                    self, "_halted_by_reload", not self.last_reload_ok
                ):
                    self.state = "active"
                self._halted_by_reload = False
                self.last_reload_ok = True
            # Immediately terminate sessions belonging to any revoked client certificate,
            # while letting still-authorized in-flight SMTP sessions drain cleanly.
            if revoked:
                self.close_sessions(fingerprints=revoked)
            self.write_health(force=True)
            print(
                json.dumps({"event": "configuration_reloaded", "digest": cfg.digest}),
                flush=True,
            )
        except Exception as exc:
            with self.lock:
                self.last_reload_ok = False
            # Keep the last-known-good configuration serving live traffic instead of
            # halting the proxy on a bad reload file; report reload_ok=false in health.
            self.write_health(force=True)
            message = str(exc).splitlines()[0][:200] if str(exc) else type(exc).__name__
            print(
                json.dumps(
                    {
                        "event": "configuration_reload_rejected",
                        "error_type": type(exc).__name__,
                        "reason": message,
                    }
                ),
                flush=True,
            )

    def _process_signals(self):
        pending = getattr(self, "_pending_signals", None)
        while pending:
            action = pending.popleft()
            if action == "stop":
                self.stopping = True
                if self.state == "active":
                    self.change_state("draining")
            elif action == "draining":
                self.change_state("draining")
            elif action == "halted":
                self.change_state("halted")
            elif action == "reload":
                self.reload_requested = False
                self.reload()
        if self.reload_requested:
            self.reload_requested = False
            self.reload()

    def _install_signal_handlers(self):
        def on_stop(*_):
            self.stopping = True
            self._pending_signals.append("stop")

        def on_drain(*_):
            self._pending_signals.append("draining")

        def on_halt(*_):
            self._pending_signals.append("halted")

        def on_reload(*_):
            self.reload_requested = True
            self._pending_signals.append("reload")

        signal.signal(signal.SIGTERM, on_stop)
        signal.signal(signal.SIGINT, on_stop)
        signal.signal(signal.SIGUSR1, on_drain)
        signal.signal(signal.SIGUSR2, on_halt)
        signal.signal(signal.SIGHUP, on_reload)

    def serve(self):
        self._install_signal_handlers()
        mux = RelayMultiplexer(name="aegis-proxy-relay-mux")
        self._mux = mux
        pool_workers = min(max(32, self.config.maximum_connections // 4), 64)
        handshake_pool = ThreadPoolExecutor(
            max_workers=pool_workers, thread_name_prefix="aegis-proxy-hs"
        )
        connector = _Connector(name="aegis-proxy-connect", callback_workers=min(16, pool_workers))
        self._connector = connector
        # Bound queued handshakes so a burst of slow/unauthenticated connections
        # cannot pin unbounded sockets in the pool queue or hold them past their
        # absolute header deadline before a worker even starts.
        handshake_slots = threading.BoundedSemaphore(pool_workers * 2)
        # Dedicated evidence writer offloads JSON serialization/signing and
        # blocking stdout writes off the single relay mux thread and handshake
        # workers. The queue is bounded so a stalled stdout cannot grow memory
        # unboundedly; overflow falls back to a synchronous write.
        evidence_queue: deque[tuple[dict, object]] = deque()
        evidence_max = 8192
        evidence_cond = threading.Condition()
        evidence_stop = False

        def evidence_worker() -> None:
            while True:
                with evidence_cond:
                    while not evidence_queue and not evidence_stop:
                        evidence_cond.wait()
                    if not evidence_queue and evidence_stop:
                        return
                    evidence, signing_key = evidence_queue.popleft()
                try:
                    record = {"event": "proxy_evidence", **_signed(evidence, signing_key)}
                    print(json.dumps(record, sort_keys=True), flush=True)
                except Exception:
                    pass

        evidence_thread = threading.Thread(
            target=evidence_worker, name="aegis-proxy-evidence", daemon=True
        )
        evidence_thread.start()
        self._evidence_queue = evidence_queue
        self._evidence_cond = evidence_cond
        self._evidence_max = evidence_max

        def drain_evidence() -> None:
            nonlocal evidence_stop
            with evidence_cond:
                evidence_stop = True
                evidence_cond.notify_all()
            evidence_thread.join(timeout=2.0)

        print(json.dumps({"event": "proxy_ready", "version": VERSION}), flush=True)
        try:
            while not self.stopping:
                self._process_signals()
                if self.stopping:
                    break
                self.write_health()
                try:
                    raw, peer = self.listener.accept()
                except TimeoutError:
                    continue
                _set_nodelay(raw)
                peer_ip = ipaddress.ip_address(peer[0])
                cfg = self.config
                rejected = False
                with self.lock:
                    now = time.monotonic()
                    rate = cfg.maximum_new_connections_per_second
                    self.open_tokens = min(
                        float(rate), self.open_tokens + (now - self.open_clock) * rate
                    )
                    self.open_clock = now
                    if (
                        self.state != "active"
                        or len(self.sessions) >= cfg.maximum_connections
                        or self.open_tokens < 1
                        or not any(peer_ip in n for n in cfg.allowed_peer_cidrs)
                    ):
                        self.rejected += 1
                        rejected = True
                    elif not handshake_slots.acquire(blocking=False):
                        self.rejected += 1
                        rejected = True
                    else:
                        self.open_tokens -= 1
                        token = object()
                        session = {
                            "sockets": [raw],
                            "closed": False,
                            "generation": self.generation,
                        }
                        self.sessions[token] = session
                        try:
                            fut = handshake_pool.submit(
                                self._handle_session,
                                token,
                                session,
                                raw,
                                peer_ip,
                                cfg,
                                mux,
                            )
                        except BaseException:
                            handshake_slots.release()
                            self.sessions.pop(token, None)
                            session["sockets"] = []
                            raw.close()
                            raise
                        self.workers.add(fut)
                        fut.add_done_callback(self._drop_worker)
                        fut.add_done_callback(lambda _f: handshake_slots.release())
                if rejected:
                    raw.close()
        finally:
            if "halted" in self._pending_signals:
                self.change_state("halted")
            elif self.state == "active":
                self.change_state("draining")
            self.listener.close()
            deadline = time.monotonic() + self.config.drain_timeout
            while self.sessions and time.monotonic() < deadline:
                self.write_health()
                time.sleep(0.05)
            self.change_state("halted")
            mux.close(timeout=2.0)
            handshake_pool.shutdown(wait=True, cancel_futures=False)
            self._mux = None
            self._connector = None
            connector.close(timeout=2.0)
            drain_evidence()
            self.write_health(force=True)

    def _drop_worker(self, future) -> None:
        with self.lock:
            self.workers.discard(future)

    def frame(self, tls, deadline):
        def read(n):
            data = bytearray()
            while len(data) < n:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Rejected("header_timeout")
                tls.settimeout(remaining)
                b = tls.recv(n - len(data))
                if not b:
                    raise Rejected("unexpected_eof")
                data.extend(b)
            return bytes(data)

        size = struct.unpack("!I", read(4))[0]
        if not 1 <= size <= 4096:
            raise Rejected("frame_size_invalid")

        value = json.loads(read(size), object_pairs_hook=unique)
        if not isinstance(value, dict):
            raise Rejected("request_schema_invalid")
        return value

    def admit(self, request, binding, key, peer, cfg, session):
        try:
            v = _verify_signed(request, key)
        except (ValueError, TypeError):
            raise Rejected("signature_invalid") from None
        required = {
            "version",
            "request_id",
            "edge_id",
            "proxy_id",
            "endpoint_id",
            "configuration_version",
            "destination_ip",
            "destination_port",
            "challenge",
            "channel_binding",
        }
        if set(v) != required or v["version"] != PROTOCOL_VERSION:
            raise Rejected("request_schema_invalid")
        for k in ("edge_id", "proxy_id", "endpoint_id", "configuration_version"):
            if v[k] != getattr(cfg, k):
                raise Rejected("identity_not_authorized")
        request_id = v["request_id"]
        if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
            raise Rejected("request_id_invalid")
        if not binding or v["channel_binding"] != _encode(hashlib.sha256(binding).digest()):
            raise Rejected("channel_binding_invalid")
        # One frame per connection, including rejected probes. A challenge is
        # private to this session and can never authorize a second request.
        challenge = session.pop("challenge", None)
        if not challenge or v["challenge"] != challenge:
            raise Rejected("challenge_invalid")
        if time.monotonic() >= session["deadline"]:
            raise Rejected("header_timeout")
        if type(v["destination_port"]) is not int or v["destination_port"] != 25:
            raise Rejected("destination_port_not_allowed")
        if not isinstance(v["destination_ip"], str):
            raise Rejected("destination_not_allowed")
        try:
            destination = _fast_destination(v["destination_ip"])
        except ValueError:
            raise Rejected("destination_not_allowed") from None
        if (
            destination.version != cfg.source_address.version
            or destination.is_multicast
            or destination.is_unspecified
            or getattr(destination, "ipv4_mapped", None)
            or getattr(destination, "sixtofour", None)
            or getattr(destination, "teredo", None)
        ):
            raise Rejected("destination_not_allowed")
        if cfg.deployment_mode == "production" and (
            not destination.is_global or destination in (peer, cfg.source_address)
        ):
            raise Rejected("destination_not_allowed")
        if not any(destination in n for n in cfg.allowed_destination_cidrs) or any(
            destination in n for n in cfg.denied_destination_cidrs
        ):
            raise Rejected("destination_not_allowed")
        with self.lock:
            if (
                self.state != "active"
                or session["closed"]
                or session["generation"] != self.generation
            ):
                raise Rejected("proxy_not_active")
            # Also reject reused request IDs across distinct valid sessions.
            # Fixed retention and insertion under one lock keep expiries in order.
            now = time.monotonic()
            if now >= session["deadline"]:
                raise Rejected("header_timeout")
            while self._replay_order and self._replay_order[0][0] <= now:
                _, expired_id = self._replay_order.popleft()
                del self.replays[expired_id]
            if request_id in self.replays:
                raise Rejected("request_replayed")
            if len(self.replays) >= cfg.maximum_connections * 64:
                raise Rejected("request_capacity_reached")
            expires = now + 30
            self.replays[request_id] = expires
            self._replay_order.append((expires, request_id))
        return str(destination), request_id

    def challenge(self, tls, cfg, session, binding, deadline):
        if tls.selected_alpn_protocol() != PROTOCOL_VERSION or not binding:
            raise Rejected("proxy_protocol_invalid")
        nonce = secrets.token_hex(32)
        hello = _signed(
            {
                "version": PROTOCOL_VERSION,
                "proxy_id": cfg.proxy_id,
                "challenge": nonce,
                "channel_binding": _encode(hashlib.sha256(binding).digest()),
            },
            cfg.signing_key,
        )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Rejected("header_timeout")
        session.update(challenge=nonce, deadline=deadline)
        tls.settimeout(remaining)
        _send_frame(tls, hello)

    def response(self, tls, cfg, request_id, request, status, reason):
        value = _signed(
            {
                "version": PROTOCOL_VERSION,
                "request_id": request_id,
                "proxy_id": cfg.proxy_id,
                "status": status,
                "request_digest": _request_digest(request),
                "reason": reason,
                "observed_at": int(time.time()),
            },
            cfg.signing_key,
        )
        tls.settimeout(cfg.header_timeout)
        _send_frame(tls, value)

    def _finalize_session(
        self, token, session, raw, tls, remote, cfg, request_id, start, counts, terminal, admitted
    ) -> None:
        with self.lock:
            self.sessions.pop(token, None)
            session["sockets"] = []
            if admitted:
                self.completed += 1
            else:
                self.rejected += 1
        for sock in (remote, tls, raw):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        evidence = {
            "schema": "aegis.egress_proxy.connection.v1",
            "request_id": request_id,
            "endpoint_id": cfg.endpoint_id,
            "configuration_version": cfg.configuration_version,
            "terminal": terminal,
            "bytes_from_edge": counts[0],
            "bytes_from_destination": counts[1],
            "duration_ms": int((time.monotonic() - start) * 1000),
        }
        queue = getattr(self, "_evidence_queue", None)
        if queue is not None:
            # Capture the signing key with the record so a concurrent config
            # reload cannot mismatch evidence with the session's key.
            cond = self._evidence_cond
            with cond:
                if len(queue) < self._evidence_max:
                    queue.append((evidence, cfg.signing_key))
                    cond.notify()
                    return
        record = {"event": "proxy_evidence", **_signed(evidence, cfg.signing_key)}
        print(json.dumps(record, sort_keys=True), flush=True)

    def _handle_session(self, token, session, raw, peer, cfg, mux: RelayMultiplexer | None):
        tls = remote = None
        request_id = "unknown"
        terminal = "tls_rejected"
        counts = [0, 0]
        admitted = False
        handed_off = False
        start = time.monotonic()
        try:
            # One absolute deadline covers TLS handshake plus complete framed header.
            deadline = start + cfg.header_timeout
            raw.settimeout(cfg.header_timeout)
            tls = cfg.tls_context.wrap_socket(raw, server_side=True)
            with self.lock:
                session["sockets"] = [tls]
            fingerprint = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            with self.lock:
                session["fingerprint"] = fingerprint
            key = cfg.client_keys.get(fingerprint)
            if key is None:
                raise Rejected("client_certificate_revoked")
            binding = tls.get_channel_binding("tls-unique")
            self.challenge(tls, cfg, session, binding, deadline)
            request = self.frame(tls, deadline)
            if isinstance(request.get("request_id"), str) and _REQUEST_ID_RE.fullmatch(
                request["request_id"]
            ):
                request_id = request["request_id"]
            try:
                dest, request_id = self.admit(
                    request,
                    binding,
                    key,
                    peer,
                    cfg,
                    session,
                )
                family = socket.AF_INET if cfg.source_address.version == 4 else socket.AF_INET6
                remote = socket.socket(family, socket.SOCK_STREAM)
                with self.lock:
                    if session["closed"]:
                        raise Rejected("proxy_not_active")
                    session["sockets"].append(remote)
                remote.bind((cfg.source_ip, 0))
                _set_nodelay(remote)
                connector = getattr(self, "_connector", None)
                if connector is not None:
                    # Mark handed off before start(): an immediately-resolved
                    # connect invokes the callback inline (including failure)
                    # and must not be double-finalized by this frame's finally.
                    handed_off = True
                    connector.start(
                        remote,
                        (dest, 25),
                        cfg.connect_timeout,
                        lambda ok: self._complete_upstream(
                            ok,
                            token,
                            session,
                            raw,
                            tls,
                            remote,
                            cfg,
                            request,
                            request_id,
                            start,
                            mux,
                        ),
                    )
                    return
                remote.settimeout(cfg.connect_timeout)
                remote.connect((dest, 25))
                with self.lock:
                    if session["closed"]:
                        raise Rejected("proxy_not_active")
                remote.settimeout(None)
            except (Rejected, OSError) as e:
                reason = str(e) if isinstance(e, Rejected) else "destination_connect_failed"
                self.response(tls, cfg, request_id, request, "rejected", reason)
                terminal = reason
                return
            self.response(tls, cfg, request_id, request, "accepted", "connection_admitted")
            admitted = True
            remaining_session = max(0.001, cfg.session_timeout - (time.monotonic() - start))
            if mux is not None:
                # Hand off the established TLS<->TCP tunnel to the single epoll
                # multiplexer thread and free this handshake worker immediately.
                handed_off = True
                mux.submit(
                    tls,
                    remote,
                    idle_timeout=cfg.idle_timeout,
                    session_timeout=remaining_session,
                    byte_limit=cfg.maximum_session_bytes,
                    stopped=lambda: session["closed"],
                    on_done=lambda final_counts, final_term: self._finalize_session(
                        token,
                        session,
                        raw,
                        tls,
                        remote,
                        cfg,
                        request_id,
                        start,
                        final_counts,
                        final_term,
                        True,
                    ),
                )
                return
            counts, terminal = relay(
                tls,
                remote,
                idle_timeout=cfg.idle_timeout,
                session_timeout=remaining_session,
                byte_limit=cfg.maximum_session_bytes,
                stopped=lambda: session["closed"],
            )
        except Rejected as e:
            terminal = str(e)
        except TimeoutError:
            terminal = "connection_timeout"
        except ssl.SSLError:
            terminal = "tls_rejected"
        except (ValueError, TypeError, OverflowError, RecursionError):
            terminal = "request_invalid"
        except OSError:
            terminal = "connection_closed"
        finally:
            if not handed_off:
                self._finalize_session(
                    token,
                    session,
                    raw,
                    tls,
                    remote,
                    cfg,
                    request_id,
                    start,
                    counts,
                    terminal,
                    admitted,
                )

    def _complete_upstream(
        self,
        ok,
        token,
        session,
        raw,
        tls,
        remote,
        cfg,
        request,
        request_id,
        start,
        mux: RelayMultiplexer | None,
    ) -> None:
        """Finish an asynchronous upstream connect; runs on the connector pool."""
        counts = [0, 0]
        terminal = "destination_connect_failed"
        admitted = False
        handed_off = False
        try:
            try:
                if not ok:
                    raise Rejected("destination_connect_failed")
                with self.lock:
                    if session["closed"]:
                        raise Rejected("proxy_not_active")
            except Rejected as e:
                reason = str(e)
                self.response(tls, cfg, request_id, request, "rejected", reason)
                terminal = reason
                return
            self.response(tls, cfg, request_id, request, "accepted", "connection_admitted")
            admitted = True
            remaining_session = max(0.001, cfg.session_timeout - (time.monotonic() - start))
            if mux is not None:
                handed_off = True
                mux.submit(
                    tls,
                    remote,
                    idle_timeout=cfg.idle_timeout,
                    session_timeout=remaining_session,
                    byte_limit=cfg.maximum_session_bytes,
                    stopped=lambda: session["closed"],
                    on_done=lambda final_counts, final_term: self._finalize_session(
                        token,
                        session,
                        raw,
                        tls,
                        remote,
                        cfg,
                        request_id,
                        start,
                        final_counts,
                        final_term,
                        True,
                    ),
                )
                return
            counts, terminal = relay(
                tls,
                remote,
                idle_timeout=cfg.idle_timeout,
                session_timeout=remaining_session,
                byte_limit=cfg.maximum_session_bytes,
                stopped=lambda: session["closed"],
            )
        except Rejected as e:
            terminal = str(e)
        except TimeoutError:
            terminal = "connection_timeout"
        except ssl.SSLError:
            terminal = "tls_rejected"
        except (ValueError, TypeError, OverflowError, RecursionError):
            terminal = "request_invalid"
        except OSError:
            terminal = "connection_closed"
        finally:
            if not handed_off:
                self._finalize_session(
                    token,
                    session,
                    raw,
                    tls,
                    remote,
                    cfg,
                    request_id,
                    start,
                    counts,
                    terminal,
                    admitted,
                )

    def handle(self, token, session, raw, peer, cfg):
        try:
            self._handle_session(token, session, raw, peer, cfg, None)
        finally:
            with self.lock:
                self.workers.discard(threading.current_thread())
