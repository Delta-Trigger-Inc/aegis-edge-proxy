"""One worker owns TLS I/O; both directions have bounded buffering and deadlines."""

from __future__ import annotations

import selectors
import socket
import ssl
import threading
import time
from collections import deque
from collections.abc import Callable

BUFFER = 65536


class _MuxSession:
    __slots__ = (
        "tls",
        "remote",
        "start",
        "last",
        "idle_timeout",
        "session_timeout",
        "byte_limit",
        "stopped",
        "on_done",
        "postfix_client",
        "to_remote",
        "to_tls",
        "counts",
        "read_tls",
        "read_remote",
        "remote_shutdown",
        "tls_recv_wants_write",
        "tls_send_wants_read",
        "tls_events",
        "remote_events",
        "finished",
    )

    def __init__(
        self,
        tls: ssl.SSLSocket,
        remote: socket.socket,
        *,
        idle_timeout: float,
        session_timeout: float,
        byte_limit: int,
        stopped: Callable[[], bool],
        on_done: Callable[[list[int], str], None],
        postfix_client: bool = False,
    ) -> None:
        now = time.monotonic()
        self.tls = tls
        self.remote = remote
        self.start = now
        self.last = now
        self.idle_timeout = idle_timeout
        self.session_timeout = session_timeout
        self.byte_limit = byte_limit
        self.stopped = stopped
        self.on_done = on_done
        self.postfix_client = postfix_client
        self.to_remote = bytearray()
        self.to_tls = bytearray()
        self.counts = [0, 0]
        self.read_tls = True
        self.read_remote = True
        self.remote_shutdown = False
        self.tls_recv_wants_write = False
        self.tls_send_wants_read = False
        self.tls_events = 0
        self.remote_events = 0
        self.finished = False


class RelayMultiplexer:
    """Single-thread epoll/kqueue relay multiplexing thousands of TLS<->TCP streams.

    Only the multiplexer thread touches registered SSLSocket objects and the
    selector, preserving single-owner TLS safety and half-close invariants while
    eliminating per-session OS threads and per-session selectors.
    """

    def __init__(self, *, name: str = "aegis-relay-mux") -> None:
        self._name = name
        self._lock = threading.Lock()
        self._pending: deque[_MuxSession] = deque()
        self._closed = False
        self._started = False
        self._thread: threading.Thread | None = None
        self._wake_r: socket.socket | None = None
        self._wake_w: socket.socket | None = None
        self._active_count = 0

    def _ensure_started_locked(self) -> None:
        if self._started:
            return
        wake_r, wake_w = socket.socketpair()
        wake_r.setblocking(False)
        wake_w.setblocking(False)
        self._wake_r = wake_r
        self._wake_w = wake_w
        self._started = True
        thread = threading.Thread(target=self._run, name=self._name, daemon=True)
        self._thread = thread
        thread.start()

    def _signal_wake(self) -> None:
        wake_w = self._wake_w
        if wake_w is None:
            return
        try:
            wake_w.send(b"\x01")
        except OSError:
            pass

    def wake(self) -> None:
        self._signal_wake()

    def active_count(self) -> int:
        with self._lock:
            return self._active_count

    def submit(
        self,
        tls: ssl.SSLSocket,
        remote: socket.socket,
        *,
        idle_timeout: float,
        session_timeout: float,
        byte_limit: int,
        stopped: Callable[[], bool],
        on_done: Callable[[list[int], str], None],
        postfix_client: bool = False,
    ) -> None:
        sess = _MuxSession(
            tls,
            remote,
            idle_timeout=idle_timeout,
            session_timeout=session_timeout,
            byte_limit=byte_limit,
            stopped=stopped,
            on_done=on_done,
            postfix_client=postfix_client,
        )
        with self._lock:
            if self._closed:
                closed_now = True
            else:
                closed_now = False
                self._ensure_started_locked()
                self._pending.append(sess)
                self._active_count += 1
        if closed_now:
            on_done([0, 0], "administrative_close")
            return
        self._signal_wake()

    def close(self, timeout: float = 5.0) -> None:
        with self._lock:
            self._closed = True
            thread = self._thread
        self._signal_wake()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    def _run(self) -> None:
        active: set[_MuxSession] = set()
        tls_pending: set[_MuxSession] = set()
        wake_r = self._wake_r
        assert wake_r is not None
        selector = selectors.DefaultSelector()
        selector.register(wake_r, selectors.EVENT_READ, ("wake", None))

        def unregister_quiet(sock) -> None:
            try:
                selector.unregister(sock)
            except (KeyError, ValueError, OSError):
                pass

        def finish(sess: _MuxSession, reason: str) -> None:
            if sess.finished:
                return
            sess.finished = True
            if sess.tls_events:
                unregister_quiet(sess.tls)
                sess.tls_events = 0
            if sess.remote_events:
                unregister_quiet(sess.remote)
                sess.remote_events = 0
            active.discard(sess)
            tls_pending.discard(sess)
            with self._lock:
                self._active_count = max(0, self._active_count - 1)
            try:
                sess.on_done(sess.counts, reason)
            except Exception:
                pass

        def sync_events(sess: _MuxSession) -> None:
            if sess.finished:
                return
            if (
                sess.postfix_client
                and not sess.read_remote
                and not sess.to_tls
                and not sess.to_remote
            ):
                finish(sess, "postfix_disconnected")
                return
            if not sess.read_tls and not sess.to_remote and not sess.remote_shutdown:
                try:
                    sess.remote.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                sess.remote_shutdown = True
            if (
                not sess.read_tls
                and not sess.read_remote
                and not sess.to_tls
                and not sess.to_remote
            ):
                finish(sess, "stream_closed")
                return
            want_tls = 0
            if (sess.read_tls and len(sess.to_remote) < BUFFER) or (
                sess.to_tls and sess.tls_send_wants_read
            ):
                want_tls |= selectors.EVENT_READ
            if (sess.to_tls and not sess.tls_send_wants_read) or sess.tls_recv_wants_write:
                want_tls |= selectors.EVENT_WRITE
            want_remote = 0
            if sess.read_remote and len(sess.to_tls) < BUFFER:
                want_remote |= selectors.EVENT_READ
            if sess.to_remote:
                want_remote |= selectors.EVENT_WRITE
            try:
                if want_tls != sess.tls_events:
                    if sess.tls_events and want_tls:
                        selector.modify(sess.tls, want_tls, ("tls", sess))
                    elif want_tls:
                        selector.register(sess.tls, want_tls, ("tls", sess))
                    else:
                        unregister_quiet(sess.tls)
                    sess.tls_events = want_tls
                if want_remote != sess.remote_events:
                    if sess.remote_events and want_remote:
                        selector.modify(sess.remote, want_remote, ("remote", sess))
                    elif want_remote:
                        selector.register(sess.remote, want_remote, ("remote", sess))
                    else:
                        unregister_quiet(sess.remote)
                    sess.remote_events = want_remote
            except (OSError, ValueError):
                finish(sess, "connection_closed")
                return
            try:
                if sess.read_tls and len(sess.to_remote) < BUFFER and sess.tls.pending():
                    tls_pending.add(sess)
                else:
                    tls_pending.discard(sess)
            except OSError:
                finish(sess, "connection_closed")

        def step_io(sess: _MuxSession, ready_tls: int, ready_remote: int) -> None:
            if sess.finished:
                return
            now = time.monotonic()
            if sess.stopped():
                finish(sess, "administrative_close")
                return
            if now - sess.start >= sess.session_timeout:
                finish(sess, "session_timeout")
                return
            if now - sess.last >= sess.idle_timeout:
                finish(sess, "idle_timeout")
                return
            try:
                if (
                    sess.read_tls
                    and len(sess.to_remote) < BUFFER
                    and (
                        (ready_tls & selectors.EVENT_READ)
                        or (sess.tls_recv_wants_write and (ready_tls & selectors.EVENT_WRITE))
                        or sess.tls.pending()
                    )
                ):
                    try:
                        b = sess.tls.recv(
                            min(
                                BUFFER - len(sess.to_remote),
                                sess.byte_limit - sum(sess.counts) + 1,
                            )
                        )
                        sess.tls_recv_wants_write = False
                        if b:
                            if sum(sess.counts) + len(b) > sess.byte_limit:
                                finish(sess, "byte_limit")
                                return
                            sess.to_remote.extend(b)
                            sess.counts[0] += len(b)
                            sess.last = time.monotonic()
                        else:
                            sess.read_tls = False
                    except ssl.SSLWantReadError:
                        sess.tls_recv_wants_write = False
                    except ssl.SSLWantWriteError:
                        sess.tls_recv_wants_write = True
                if (
                    sess.read_remote
                    and len(sess.to_tls) < BUFFER
                    and (ready_remote & selectors.EVENT_READ)
                ):
                    try:
                        b = sess.remote.recv(
                            min(BUFFER - len(sess.to_tls), sess.byte_limit - sum(sess.counts) + 1)
                        )
                        if b:
                            if sum(sess.counts) + len(b) > sess.byte_limit:
                                finish(sess, "byte_limit")
                                return
                            sess.to_tls.extend(b)
                            sess.counts[1] += len(b)
                            sess.last = time.monotonic()
                        else:
                            sess.read_remote = False
                    except BlockingIOError:
                        pass
                if sess.to_remote and (ready_remote & selectors.EVENT_WRITE):
                    try:
                        n = sess.remote.send(sess.to_remote)
                        del sess.to_remote[:n]
                        if n:
                            sess.last = time.monotonic()
                    except BlockingIOError:
                        pass
                if sess.to_tls and (
                    (ready_tls & selectors.EVENT_WRITE)
                    or (sess.tls_send_wants_read and (ready_tls & selectors.EVENT_READ))
                ):
                    try:
                        n = sess.tls.send(sess.to_tls)
                        del sess.to_tls[:n]
                        sess.tls_send_wants_read = False
                        if n:
                            sess.last = time.monotonic()
                    except ssl.SSLWantReadError:
                        sess.tls_send_wants_read = True
                    except ssl.SSLWantWriteError:
                        sess.tls_send_wants_read = False
            except ssl.SSLError:
                finish(sess, "tls_rejected")
                return
            except OSError:
                finish(sess, "connection_closed")
                return
            sync_events(sess)

        next_sweep = time.monotonic() + 0.25
        try:
            while True:
                woke = False
                with self._lock:
                    closing = self._closed
                    new_items = list(self._pending)
                    self._pending.clear()
                for sess in new_items:
                    if closing or sess.stopped():
                        finish(sess, "administrative_close")
                        continue
                    try:
                        sess.tls.setblocking(False)
                        sess.remote.setblocking(False)
                    except OSError:
                        finish(sess, "connection_closed")
                        continue
                    active.add(sess)
                    sync_events(sess)
                if closing and not active:
                    break
                if closing:
                    for sess in tuple(active):
                        finish(sess, "administrative_close")
                    break
                now = time.monotonic()
                if tls_pending:
                    wait = 0.0
                elif active:
                    wait = max(0.0, min(0.25, next_sweep - now))
                else:
                    wait = 0.5
                ready_events = selector.select(timeout=wait)
                per_session: dict[_MuxSession, list[int]] = {}
                for key, mask in ready_events:
                    kind, sess = key.data
                    if kind == "wake":
                        woke = True
                        try:
                            while wake_r.recv(4096):
                                pass
                        except OSError:
                            pass
                        continue
                    flags = per_session.get(sess)
                    if flags is None:
                        flags = [0, 0]
                        per_session[sess] = flags
                    if kind == "tls":
                        flags[0] |= mask
                    else:
                        flags[1] |= mask
                for sess in tuple(tls_pending):
                    if sess not in per_session:
                        per_session[sess] = [0, 0]
                for sess, (r_tls, r_rem) in per_session.items():
                    step_io(sess, r_tls, r_rem)
                now = time.monotonic()
                if woke or now >= next_sweep:
                    next_sweep = now + 0.25
                    for sess in tuple(active):
                        if sess.stopped():
                            finish(sess, "administrative_close")
                        elif now - sess.start >= sess.session_timeout:
                            finish(sess, "session_timeout")
                        elif now - sess.last >= sess.idle_timeout:
                            finish(sess, "idle_timeout")
        finally:
            for sess in tuple(active):
                finish(sess, "administrative_close")
            with self._lock:
                leftovers = list(self._pending)
                self._pending.clear()
            for sess in leftovers:
                finish(sess, "administrative_close")
            unregister_quiet(wake_r)
            selector.close()
            for sock in (self._wake_r, self._wake_w):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            self._wake_r = None
            self._wake_w = None


def relay(tls, remote, *, idle_timeout, session_timeout, byte_limit, stopped):
    tls.setblocking(False)
    remote.setblocking(False)
    start = last = time.monotonic()
    to_remote = bytearray()
    to_tls = bytearray()
    counts = [0, 0]
    read_tls = read_remote = True
    remote_shutdown = False
    tls_recv_wants_write = tls_send_wants_read = False
    with selectors.DefaultSelector() as selector:
        tls_events = 0
        remote_events = 0
        while True:
            now = time.monotonic()
            if stopped():
                return counts, "administrative_close"
            if now - start >= session_timeout:
                return counts, "session_timeout"
            if now - last >= idle_timeout:
                return counts, "idle_timeout"
            if not read_tls and not to_remote and not remote_shutdown:
                try:
                    remote.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                remote_shutdown = True
            # Never invoke SSLSocket.shutdown(): it discards Python's SSL object and
            # corrupts reads. Wait until both directions reach EOF and drain so a
            # plain-TCP SHUT_WR half-close never truncates unread bytes from TLS.
            if not read_tls and not read_remote and not to_tls and not to_remote:
                return counts, "stream_closed"
            want_tls = 0
            want_remote = 0
            if (read_tls and len(to_remote) < BUFFER) or (to_tls and tls_send_wants_read):
                want_tls |= selectors.EVENT_READ
            if (to_tls and not tls_send_wants_read) or tls_recv_wants_write:
                want_tls |= selectors.EVENT_WRITE
            if read_remote and len(to_tls) < BUFFER:
                want_remote |= selectors.EVENT_READ
            if to_remote:
                want_remote |= selectors.EVENT_WRITE
            if want_tls != tls_events:
                if tls_events and want_tls:
                    selector.modify(tls, want_tls)
                elif want_tls:
                    selector.register(tls, want_tls)
                else:
                    selector.unregister(tls)
                tls_events = want_tls
            if want_remote != remote_events:
                if remote_events and want_remote:
                    selector.modify(remote, want_remote)
                elif want_remote:
                    selector.register(remote, want_remote)
                else:
                    selector.unregister(remote)
                remote_events = want_remote
            wait = min(0.5, idle_timeout - (now - last), session_timeout - (now - start))
            if read_tls and len(to_remote) < BUFFER and tls.pending():
                wait = 0
            ready_r = set()
            ready_w = set()
            for key, mask in selector.select(timeout=max(0, wait)):
                if mask & selectors.EVENT_READ:
                    ready_r.add(key.fileobj)
                if mask & selectors.EVENT_WRITE:
                    ready_w.add(key.fileobj)
            if (
                read_tls
                and len(to_remote) < BUFFER
                and (tls in ready_r or (tls_recv_wants_write and tls in ready_w) or tls.pending())
            ):
                try:
                    b = tls.recv(min(BUFFER - len(to_remote), byte_limit - sum(counts) + 1))
                    tls_recv_wants_write = False
                    if b:
                        if sum(counts) + len(b) > byte_limit:
                            return counts, "byte_limit"
                        to_remote.extend(b)
                        counts[0] += len(b)
                        last = time.monotonic()
                    else:
                        read_tls = False
                except ssl.SSLWantReadError:
                    tls_recv_wants_write = False
                except ssl.SSLWantWriteError:
                    tls_recv_wants_write = True
            if read_remote and len(to_tls) < BUFFER and remote in ready_r:
                try:
                    b = remote.recv(min(BUFFER - len(to_tls), byte_limit - sum(counts) + 1))
                    if b:
                        if sum(counts) + len(b) > byte_limit:
                            return counts, "byte_limit"
                        to_tls.extend(b)
                        counts[1] += len(b)
                        last = time.monotonic()
                    else:
                        read_remote = False
                except BlockingIOError:
                    pass
            if to_remote and remote in ready_w:
                try:
                    n = remote.send(to_remote)
                    del to_remote[:n]
                    if n:
                        last = time.monotonic()
                except BlockingIOError:
                    pass
            if to_tls and (tls in ready_w or (tls_send_wants_read and tls in ready_r)):
                try:
                    n = tls.send(to_tls)
                    del to_tls[:n]
                    tls_send_wants_read = False
                    if n:
                        last = time.monotonic()
                except ssl.SSLWantReadError:
                    tls_send_wants_read = True
                except ssl.SSLWantWriteError:
                    tls_send_wants_read = False
