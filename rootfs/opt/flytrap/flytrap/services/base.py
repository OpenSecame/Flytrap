"""Shared plumbing for TCP decoys: per-device listeners, connection limits, event helpers."""
from __future__ import annotations

import asyncio
import logging
import socket
from collections import defaultdict
from dataclasses import dataclass

from ..events import Event

log = logging.getLogger("flytrap.services")

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
MAX_PER_SOURCE = 10
MAX_TOTAL = 300
CONN_TIMEOUT = 120

_active_total = 0
_active_src: dict[str, int] = defaultdict(int)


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


async def serve_tcp(ctx: Ctx, handler, ssl_ctx=None):
    port = ctx.svc["port"]
    sock = make_listen_socket(ctx.iface.device, port)

    async def on_conn(reader, writer):
        global _active_total
        conn = Conn(ctx, reader, writer)
        if _active_total >= MAX_TOTAL or _active_src[conn.src_ip] >= MAX_PER_SOURCE:
            conn.emit("connect", note="connection limit reached; dropped")
            writer.close()
            return
        _active_total += 1
        _active_src[conn.src_ip] += 1
        try:
            conn.emit("connect")
            await asyncio.wait_for(handler(conn), CONN_TIMEOUT)
        except (asyncio.TimeoutError, ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        except Exception:  # a decoy bug must never take the daemon down
            log.exception("handler %s:%s failed", ctx.svc["type"], port)
        finally:
            _active_total -= 1
            _active_src[conn.src_ip] -= 1
            if _active_src[conn.src_ip] <= 0:
                _active_src.pop(conn.src_ip, None)
            try:
                writer.close()
            except Exception:
                pass

    server = await asyncio.start_server(on_conn, sock=sock, ssl=ssl_ctx,
                                        ssl_handshake_timeout=15 if ssl_ctx else None)
    log.info("listening %s/tcp on %s (%s %s)", port, ctx.iface.device or "*", ctx.persona_name, ctx.svc["type"])
    return server
