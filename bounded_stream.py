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
_RING_MIN = 4096
_EVENT_READ = selectors.EVENT_READ
_EVENT_WRITE = selectors.EVENT_WRITE


class _Ring:
    """Bounded byte ring avoiding per-write head compaction copies.

    Capacity starts small and doubles up to BUFFER only as queued bytes
    require it, so idle/trickle sessions keep a small footprint while busy
    bursts reuse one buffer without memmoving the queue head on partial sends.
    """

    __slots__ = ("_buf", "_view", "end", "size", "start")

    def __init__(self, capacity: int = BUFFER) -> None:
        self._buf: bytearray | None = None
        self._view: memoryview | None = None
        self.start = 0
        self.end = 0
        self.size = 0

    def __len__(self) -> int:
        return self.size

    def __bool__(self) -> bool:
        return self.size > 0

    def readable(self) -> memoryview | None:
        if self.size == 0:
            return None
        view = self._view
        assert view is not None
        cap = len(view)
        if self.end > self.start:
            return view[self.start : self.end]
        return view[self.start : cap]

    def _grow(self) -> None:
        old = self._view
        assert old is not None
        old_cap = len(old)
        new_cap = old_cap * 2
        if new_cap > BUFFER:
            new_cap = BUFFER
        buf = bytearray(new_cap)
        view = memoryview(buf)
        if self.size:
            if self.end > self.start:
                end = self.end - self.start
                view[:end] = old[self.start : self.end]
            else:
                first = old_cap - self.start
                view[:first] = old[self.start : old_cap]
                view[first : first + self.end] = old[: self.end]
        self._buf = buf
        self._view = view
        self.start = 0
        self.end = self.size

    def writable(self) -> memoryview:
        view = self._view
        if view is None:
            buf = bytearray(_RING_MIN)
            view = memoryview(buf)
            self._buf = buf
            self._view = view
        cap = len(view)
        if self.size >= cap:
            if cap < BUFFER:
                self._grow()
                view = self._view
                assert view is not None
                cap = len(view)
                if self.size >= cap:
                    return view[:0]
            else:
                return view[:0]
        if self.size == 0:
            self.start = 0
            self.end = 0
            return view
        if self.end == cap:
            self.end = 0
        if self.end < self.start:
            return view[self.end : self.start]
        return view[self.end : cap]

    def commit(self, n: int) -> None:
        if n <= 0:
            return
        assert self._view is not None
        cap = len(self._view)
        end = self.end + n
        self.end = end - cap if end >= cap else end
        self.size += n

    def consume(self, n: int) -> None:
        if n <= 0:
            return
        self.size -= n
        if self.size == 0:
            self.start = 0
            self.end = 0
            return
        assert self._view is not None
        cap = len(self._view)
        start = self.start + n
        self.start = start - cap if start >= cap else start


def _recv_into(sock, view: memoryview) -> int:
    recv_into = getattr(sock, "recv_into", None)
    if recv_into is not None:
        return recv_into(view)
    data = sock.recv(len(view))
    if data:
        view[: len(data)] = data
        return len(data)
    return 0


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
        "total",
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
        self.to_remote = _Ring()
        self.to_tls = _Ring()
        self.counts = [0, 0]
        self.total = 0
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
        # _active_total is written by submitters under _lock; _active_done is
        # written exclusively by the mux thread, so completion never contends.
        self._active_total = 0
        self._active_done = 0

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
        active = self._active_total - self._active_done
        return active if active > 0 else 0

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
                self._active_total += 1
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
        selector.register(wake_r, _EVENT_READ, ("wake", None))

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
            # Only the mux thread writes _active_done; submit incremented the
            # matching _active_total under the lock, so completion is lock-free.
            self._active_done += 1
            try:
                sess.on_done(sess.counts, reason)
            except Exception:
                pass

        def sync_events(sess: _MuxSession, pending: bool | None = None) -> None:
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
                want_tls |= _EVENT_READ
            if (sess.to_tls and not sess.tls_send_wants_read) or sess.tls_recv_wants_write:
                want_tls |= _EVENT_WRITE
            want_remote = 0
            if sess.read_remote and len(sess.to_tls) < BUFFER:
                want_remote |= _EVENT_READ
            if sess.to_remote:
                want_remote |= _EVENT_WRITE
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
            if pending is None:
                try:
                    pending = bool(
                        sess.read_tls and len(sess.to_remote) < BUFFER and sess.tls.pending()
                    )
                except OSError:
                    finish(sess, "connection_closed")
                    return
            if pending:
                tls_pending.add(sess)
            else:
                tls_pending.discard(sess)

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
            progress = False
            try:
                if (
                    sess.read_tls
                    and len(sess.to_remote) < BUFFER
                    and (
                        (ready_tls & _EVENT_READ)
                        or (sess.tls_recv_wants_write and (ready_tls & _EVENT_WRITE))
                        or sess.tls.pending()
                    )
                ):
                    limit = sess.byte_limit - sess.total + 1
                    free = BUFFER - len(sess.to_remote)
                    want = free if free < limit else limit
                    view = sess.to_remote.writable()
                    if want > len(view):
                        want = len(view)
                    if want > 0:
                        target = view if want == len(view) else view[:want]
                        try:
                            n = _recv_into(sess.tls, target)
                            sess.tls_recv_wants_write = False
                        except ssl.SSLWantReadError:
                            sess.tls_recv_wants_write = False
                            n = -1
                        except ssl.SSLWantWriteError:
                            sess.tls_recv_wants_write = True
                            n = -1
                        if n > 0:
                            if sess.total + n > sess.byte_limit:
                                finish(sess, "byte_limit")
                                return
                            sess.to_remote.commit(n)
                            sess.counts[0] += n
                            sess.total += n
                            progress = True
                        elif n == 0:
                            sess.read_tls = False
                if sess.read_remote and len(sess.to_tls) < BUFFER and (ready_remote & _EVENT_READ):
                    limit = sess.byte_limit - sess.total + 1
                    free = BUFFER - len(sess.to_tls)
                    want = free if free < limit else limit
                    view = sess.to_tls.writable()
                    if want > len(view):
                        want = len(view)
                    if want > 0:
                        target = view if want == len(view) else view[:want]
                        try:
                            n = _recv_into(sess.remote, target)
                        except BlockingIOError:
                            n = -1
                        if n > 0:
                            if sess.total + n > sess.byte_limit:
                                finish(sess, "byte_limit")
                                return
                            sess.to_tls.commit(n)
                            sess.counts[1] += n
                            sess.total += n
                            progress = True
                        elif n == 0:
                            sess.read_remote = False
                if sess.to_remote and (ready_remote & _EVENT_WRITE):
                    buf = sess.to_remote
                    try:
                        while True:
                            view = buf.readable()
                            if view is None:
                                break
                            n = sess.remote.send(view)
                            if n > 0:
                                buf.consume(n)
                                progress = True
                            if n <= 0 or n < len(view):
                                break
                    except BlockingIOError:
                        pass
                if sess.to_tls and (
                    (ready_tls & _EVENT_WRITE)
                    or (sess.tls_send_wants_read and (ready_tls & _EVENT_READ))
                ):
                    buf = sess.to_tls
                    while True:
                        view = buf.readable()
                        if view is None:
                            break
                        try:
                            n = sess.tls.send(view)
                        except ssl.SSLWantReadError:
                            sess.tls_send_wants_read = True
                            break
                        except ssl.SSLWantWriteError:
                            sess.tls_send_wants_read = False
                            break
                        sess.tls_send_wants_read = False
                        if n > 0:
                            buf.consume(n)
                            progress = True
                        if n <= 0 or n < len(view):
                            break
            except ssl.SSLError:
                finish(sess, "tls_rejected")
                return
            except OSError:
                finish(sess, "connection_closed")
                return
            if progress:
                sess.last = time.monotonic()
            try:
                pending = bool(
                    sess.read_tls and len(sess.to_remote) < BUFFER and sess.tls.pending()
                )
            except OSError:
                finish(sess, "connection_closed")
                return
            sync_events(sess, pending)

        per_session: dict[_MuxSession, int] = {}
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
                    wait = next_sweep - now
                    if wait <= 0.0:
                        wait = 0.0
                    elif wait > 0.25:
                        wait = 0.25
                else:
                    wait = 0.5
                ready_events = selector.select(timeout=wait)
                per_session.clear()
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
                    # Low byte: TLS event mask; high byte: remote event mask.
                    flags = per_session.get(sess, 0)
                    if kind == "tls":
                        flags |= mask
                    else:
                        flags |= mask << 8
                    per_session[sess] = flags
                if tls_pending:
                    for sess in tls_pending:
                        if sess not in per_session:
                            per_session[sess] = 0
                for sess, flags in per_session.items():
                    step_io(sess, flags & 0xFF, (flags >> 8) & 0xFF)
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
    to_remote = _Ring()
    to_tls = _Ring()
    counts = [0, 0]
    total = 0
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
                want_tls |= _EVENT_READ
            if (to_tls and not tls_send_wants_read) or tls_recv_wants_write:
                want_tls |= _EVENT_WRITE
            if read_remote and len(to_tls) < BUFFER:
                want_remote |= _EVENT_READ
            if to_remote:
                want_remote |= _EVENT_WRITE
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
            tls_ready = 0
            remote_ready = 0
            for key, mask in selector.select(timeout=max(0, wait)):
                fileobj = key.fileobj
                if fileobj is tls:
                    tls_ready |= mask
                elif fileobj is remote:
                    remote_ready |= mask
            progress = False
            if (
                read_tls
                and len(to_remote) < BUFFER
                and (
                    (tls_ready & _EVENT_READ)
                    or (tls_recv_wants_write and (tls_ready & _EVENT_WRITE))
                    or tls.pending()
                )
            ):
                limit = byte_limit - total + 1
                free = BUFFER - len(to_remote)
                want = free if free < limit else limit
                view = to_remote.writable()
                if want > len(view):
                    want = len(view)
                if want > 0:
                    target = view if want == len(view) else view[:want]
                    try:
                        n = _recv_into(tls, target)
                        tls_recv_wants_write = False
                    except ssl.SSLWantReadError:
                        tls_recv_wants_write = False
                        n = -1
                    except ssl.SSLWantWriteError:
                        tls_recv_wants_write = True
                        n = -1
                    if n > 0:
                        if total + n > byte_limit:
                            return counts, "byte_limit"
                        to_remote.commit(n)
                        counts[0] += n
                        total += n
                        progress = True
                    elif n == 0:
                        read_tls = False
            if read_remote and len(to_tls) < BUFFER and (remote_ready & _EVENT_READ):
                limit = byte_limit - total + 1
                free = BUFFER - len(to_tls)
                want = free if free < limit else limit
                view = to_tls.writable()
                if want > len(view):
                    want = len(view)
                if want > 0:
                    target = view if want == len(view) else view[:want]
                    try:
                        n = _recv_into(remote, target)
                    except BlockingIOError:
                        n = -1
                    if n > 0:
                        if total + n > byte_limit:
                            return counts, "byte_limit"
                        to_tls.commit(n)
                        counts[1] += n
                        total += n
                        progress = True
                    elif n == 0:
                        read_remote = False
            if to_remote and (remote_ready & _EVENT_WRITE):
                try:
                    while True:
                        view = to_remote.readable()
                        if view is None:
                            break
                        n = remote.send(view)
                        if n > 0:
                            to_remote.consume(n)
                            progress = True
                        if n <= 0 or n < len(view):
                            break
                except BlockingIOError:
                    pass
            if to_tls and (
                (tls_ready & _EVENT_WRITE) or (tls_send_wants_read and (tls_ready & _EVENT_READ))
            ):
                while True:
                    view = to_tls.readable()
                    if view is None:
                        break
                    try:
                        n = tls.send(view)
                    except ssl.SSLWantReadError:
                        tls_send_wants_read = True
                        break
                    except ssl.SSLWantWriteError:
                        tls_send_wants_read = False
                        break
                    tls_send_wants_read = False
                    if n > 0:
                        to_tls.consume(n)
                        progress = True
                    if n <= 0 or n < len(view):
                        break
            if progress:
                last = time.monotonic()
