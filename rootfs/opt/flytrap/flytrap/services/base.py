"""Shared plumbing for TCP decoys: per-device listeners, connection limits, event helpers."""
from __future__ import annotations

import asyncio
import logging
import socket
import time
from collections import defaultdict
from dataclasses import dataclass

from ..events import Event

log = logging.getLogger("flytrap.services")

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
MAX_PER_SOURCE = 10
MAX_TOTAL = 300
CONN_TIMEOUT = 120
HANDSHAKE_TIMEOUT = 15
ERROR_LOG_INTERVAL = 60   # seconds between handler-failure log lines for one source

_active_total = 0
_active_src: dict[str, int] = defaultdict(int)
_last_error_log: dict[str, float] = {}


def log_handler_error(svc: str, port, src: str, exc: BaseException):
    """One line per source per minute: input that trips a decoy bug is attacker-controlled, so a
    traceback per connection would let anyone flood the journal (and drown real messages)."""
    now = time.monotonic()
    if now - _last_error_log.get(src, -ERROR_LOG_INTERVAL) < ERROR_LOG_INTERVAL:
        return
    if len(_last_error_log) > 4096:   # many sources: forget the stale ones so the dict stays bounded
        for k in [k for k, t in _last_error_log.items() if now - t >= ERROR_LOG_INTERVAL]:
            del _last_error_log[k]
    _last_error_log[src] = now
    log.warning("handler %s:%s failed for %s: %s: %s", svc, port, src, exc.__class__.__name__,
                str(exc)[:200].encode("unicode_escape").decode("ascii"))


@dataclass
class Ctx:
    """Everything a handler needs about the decoy it is serving."""
    hub: object
    cfg: object
    iface: object
    persona_name: str
    persona: dict
    svc: dict
    fill: dict          # template values: hostname, fqdn, serial, ip
    tls: object = None  # ssl.SSLContext for this interface


class Conn:
    def __init__(self, ctx: Ctx, reader, writer):
        self.ctx = ctx
        self.reader = reader
        self.writer = writer
        peer = writer.get_extra_info("peername") or ("?", 0)
        local = writer.get_extra_info("sockname") or ("?", 0)
        self.src_ip, self.src_port = peer[0], peer[1]
        self.dst_ip, self.dst_port = local[0], local[1]
        self.service = ctx.svc["type"]

    def emit(self, kind: str, username=None, password=None, **detail):
        ev = Event(kind=kind, src_ip=self.src_ip, src_port=self.src_port, dst_ip=self.dst_ip,
                   dst_port=self.dst_port, proto="tcp", service=self.service,
                   persona=self.ctx.persona_name, iface=self.ctx.iface.label or self.ctx.iface.name,
                   username=username, password=password, detail=detail)
        self.ctx.hub.emit(ev, device=self.ctx.iface.device)

    async def write(self, data: bytes | str):
        if isinstance(data, str):
            data = data.encode("latin-1", "replace")
        self.writer.write(data)
        await self.writer.drain()

    async def readline(self, limit: int = 1024, timeout: float = 60) -> bytes:
        """Read up to CR or LF; tolerant of clients that send bare CR (telnet)."""
        buf = bytearray()
        while len(buf) < limit:
            ch = await asyncio.wait_for(self.reader.read(1), timeout)
            if not ch:
                if buf:
                    break
                raise ConnectionResetError
            if ch in (b"\n", b"\r"):
                if ch == b"\r":
                    # swallow a following \n or \0 if it is already buffered
                    try:
                        nxt = await asyncio.wait_for(self.reader.read(1), 0.05)
                        if nxt not in (b"\n", b"\0", b""):
                            buf += nxt
                            continue
                    except asyncio.TimeoutError:
                        pass
                break
            buf += ch
        return bytes(buf)


def make_listen_socket(device: str, port: int, kind=socket.SOCK_STREAM) -> socket.socket:
    s = socket.socket(socket.AF_INET, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if device:
        s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, device.encode())
    s.bind(("0.0.0.0", port))
    if kind == socket.SOCK_STREAM:
        s.listen(128)
    s.setblocking(False)
    return s


class _TlsServer:
    """What serve_tcp returns for a TLS service: enough of asyncio.Server for __main__ and the tests."""

    def __init__(self, sock, accept_task, conns):
        self.sockets = [sock]
        self._sock = sock
        self._accept = accept_task
        self._conns = conns

    def close(self):
        self._accept.cancel()
        for t in list(self._conns):
            t.cancel()
        try:
            self._sock.close()
        except OSError:
            pass

    async def wait_closed(self):
        await asyncio.gather(self._accept, *self._conns, return_exceptions=True)


def _reserve(src_ip) -> bool:
    global _active_total
    if _active_total >= MAX_TOTAL or _active_src[src_ip] >= MAX_PER_SOURCE:
        return False
    _active_total += 1
    _active_src[src_ip] += 1
    return True


def _release(src_ip):
    global _active_total
    _active_total -= 1
    _active_src[src_ip] -= 1
    if _active_src[src_ip] <= 0:
        _active_src.pop(src_ip, None)


async def serve_tcp(ctx: Ctx, handler, ssl_ctx=None):
    port = ctx.svc["port"]
    sock = make_listen_socket(ctx.iface.device, port)

    async def run(conn):
        try:
            conn.emit("connect")
            await asyncio.wait_for(handler(conn), CONN_TIMEOUT)
        except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        except Exception as exc:  # a decoy bug must never take the daemon down
            log_handler_error(ctx.svc["type"], port, conn.src_ip, exc)
        finally:
            try:
                conn.writer.close()
            except Exception:
                pass

    async def on_conn(reader, writer):
        conn = Conn(ctx, reader, writer)
        if not _reserve(conn.src_ip):
            conn.emit("connect", note="connection limit reached; dropped")
            writer.close()
            return
        try:
            await run(conn)
        finally:
            _release(conn.src_ip)

    if ssl_ctx is None:
        server = await asyncio.start_server(on_conn, sock=sock)
        log.info("listening %s/tcp on %s (%s %s)", port, ctx.iface.device or "*", ctx.persona_name, ctx.svc["type"])
        return server

    # TLS: accept the raw socket here, count it against the limits, and only then hand it to
    # asyncio with TLS from the start. If asyncio accepted and handshook on its own, a flood of
    # half-done handshakes would never be counted; if a plain stream accepted it and start_tls
    # came later, the plain reader would swallow a ClientHello sent at once and the handshake
    # would hang (pause_reading does not stop that on Python 3.11). Nothing reads the socket
    # before the TLS layer owns it.
    loop = asyncio.get_running_loop()
    conns: set = set()

    async def tls_conn(csock, addr):
        src_ip = addr[0] if addr else "?"
        if not _reserve(src_ip):
            try:   # a plain transport only to log the drop with the usual fields; nothing is read
                reader = asyncio.StreamReader(limit=2 ** 16, loop=loop)
                transport, proto = await loop.connect_accepted_socket(
                    lambda: asyncio.StreamReaderProtocol(reader, loop=loop), csock)
                writer = asyncio.StreamWriter(transport, proto, reader, loop)
                Conn(ctx, reader, writer).emit("connect", note="connection limit reached; dropped")
                transport.abort()
            except Exception:
                csock.close()
            return
        try:
            reader = asyncio.StreamReader(limit=2 ** 16, loop=loop)
            try:
                transport, proto = await asyncio.wait_for(loop.connect_accepted_socket(
                    lambda: asyncio.StreamReaderProtocol(reader, loop=loop), csock,
                    ssl=ssl_ctx, ssl_handshake_timeout=HANDSHAKE_TIMEOUT), HANDSHAKE_TIMEOUT + 1)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                csock.close()   # ssl.SSLError is an OSError: a failed handshake, no connect event
                return
            # no connect event until the handshake succeeds, as when asyncio did the handshake
            await run(Conn(ctx, reader, asyncio.StreamWriter(transport, proto, reader, loop)))
        finally:
            _release(src_ip)

    async def accept_loop():
        while True:
            try:
                csock, addr = await loop.sock_accept(sock)
            except asyncio.CancelledError:
                raise
            except OSError:     # EMFILE and friends: back off instead of spinning
                await asyncio.sleep(0.1)
                continue
            csock.setblocking(False)
            t = loop.create_task(tls_conn(csock, addr))
            conns.add(t)
            t.add_done_callback(conns.discard)

    server = _TlsServer(sock, loop.create_task(accept_loop()), conns)
    log.info("listening %s/tcp on %s (%s %s)", port, ctx.iface.device or "*", ctx.persona_name, ctx.svc["type"])
    return server
