"""RDP decoy on 3389.

X.224 connection request -> confirm (captures the mstshash cookie username). If the client
offers NLA (CredSSP) we upgrade to TLS, run the NTLM exchange inside TSRequest and capture
DOMAIN\\user and workstation before refusing the logon. Plain TLS clients are held briefly.
"""
from __future__ import annotations

import asyncio
import re

from . import ntlm
from .base import HANDSHAKE_TIMEOUT, Conn
from .smb import names_for

PROTOCOL_RDP, PROTOCOL_SSL, PROTOCOL_HYBRID = 0, 1, 2


def tpkt(payload: bytes) -> bytes:
    return b"\x03\x00" + (len(payload) + 4).to_bytes(2, "big") + payload


def cc(neg: bytes | None) -> bytes:
    x224 = b"\xd0\x00\x00\x12\x34\x00" + (neg or b"")
    return tpkt(bytes([len(x224)]) + x224)


def tsrequest(version: int, nego_token: bytes | None = None, error_code: int | None = None) -> bytes:
    body = ntlm.der(0xA0, ntlm.der(0x02, bytes([version])))
    if nego_token is not None:
        body += ntlm.der(0xA1, ntlm.der(0x30, ntlm.der(0x30, ntlm.der(0xA0, ntlm.der(0x04, nego_token)))))
    if error_code is not None:
        body += ntlm.der(0xA4, ntlm.der(0x02, b"\x00" + error_code.to_bytes(4, "big")))
    return ntlm.der(0x30, body)


async def read_der(conn: Conn, timeout=30) -> bytes:
    first = await asyncio.wait_for(conn.reader.readexactly(2), timeout)
    ln = first[1]
    extra = b""
    if ln & 0x80:
        n = ln & 0x7F
        extra = await asyncio.wait_for(conn.reader.readexactly(n), timeout)
        ln = int.from_bytes(extra, "big")
    if ln > 65536:
        raise ConnectionResetError
    return first + extra + await asyncio.wait_for(conn.reader.readexactly(ln), timeout)


async def rdp(conn: Conn):
    ctx = conn.ctx
    head = await asyncio.wait_for(conn.reader.readexactly(4), 30)
    if head[0] != 3:
        conn.emit("data", note=f"non-RDP data on 3389: {head!r}")
        return
    ln = int.from_bytes(head[2:4], "big")
    pdu = await asyncio.wait_for(conn.reader.readexactly(max(0, min(ln, 2048) - 4)), 30)
    if len(pdu) < 7 or pdu[1] & 0xF0 != 0xE0:
        return
    rest = pdu[7:]
    cookie_user = None
    m = re.match(rb"Cookie: mstshash=([^\r\n]*)\r\n", rest)
    if m:
        cookie_user = m.group(1).decode("latin-1")
        rest = rest[m.end():]
    requested = None
    if len(rest) >= 8 and rest[0] == 0x01:
        requested = int.from_bytes(rest[4:8], "little")
    if cookie_user:
        conn.emit("login", username=cookie_user, password=None, extra="RDP mstshash cookie")

    if requested is None:
        await conn.write(cc(None))         # legacy RDP security; nothing more to learn
        await asyncio.sleep(2)
        return
    if requested & PROTOCOL_HYBRID:
        selected = PROTOCOL_HYBRID
    elif requested & PROTOCOL_SSL:
        selected = PROTOCOL_SSL
    else:
        # server requires TLS: RDP_NEG_FAILURE, SSL_REQUIRED_BY_SERVER
        await conn.write(cc(b"\x03\x00\x08\x00" + (1).to_bytes(4, "little")))
        return
    await conn.write(cc(b"\x02\x1f\x08\x00" + selected.to_bytes(4, "little")))
    if ctx.tls is None:
        return
    # a stalled handshake must not hold the connection slot for the full CONN_TIMEOUT
    await asyncio.wait_for(conn.writer.start_tls(ctx.tls), HANDSHAKE_TIMEOUT)
    if selected == PROTOCOL_SSL:
        data = await asyncio.wait_for(conn.reader.read(4096), 20)
        conn.emit("data", note=f"RDP TLS session, {len(data)} bytes of MCS data")
        return

    names = names_for(ctx)
    req = await read_der(conn)
    flags = ntlm.negotiate_flags(req)
    version = 6
    vm = re.search(rb"\xa0\x03\x02\x01(.)", req[:16], re.S)
    if vm:
        version = min(vm.group(1)[0], 6) or 6
    await conn.write(tsrequest(version, ntlm.challenge(names, flags)))
    req2 = await read_der(conn)
    auth = ntlm.parse_authenticate(req2)
    if auth:
        who, extra = ntlm.describe(auth)
        conn.emit("login", username=who, password=None, extra=f"RDP NLA {extra}")
    await asyncio.sleep(0.5)
    if version >= 3:
        await conn.write(tsrequest(version, error_code=0xC000006D))
