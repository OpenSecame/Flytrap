"""SMB2 decoy on 445 (and NetBIOS session service on 139).

Speaks enough SMB2 for nmap's smb2 scripts and for Windows/smbclient to reach NTLM
authentication: NEGOTIATE (incl. the SMB1 multi-protocol upgrade), SESSION_SETUP challenge,
then STATUS_LOGON_FAILURE. SMB1-only clients are dropped, as on a modern Windows server.
"""
from __future__ import annotations

import asyncio
import logging
import os
import struct
import uuid

from ..events import clean
from . import ntlm
from .base import Conn

log = logging.getLogger("flytrap.smb")
NTLM_STORE_MAX = 10 * 1024 * 1024   # ntlm_hashes.txt stops growing here: a flood must not fill the disk
_stored: set = set()                # (user, domain, challenge) already written this run
_store_full_warned = False

STATUS_SUCCESS = 0
STATUS_MORE_PROCESSING = 0xC0000016
STATUS_LOGON_FAILURE = 0xC000006D
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_NOT_SUPPORTED = 0xC00000BB

DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302)


def names_for(ctx) -> dict:
    host = ctx.fill["hostname"].split(".")[0]
    dns_domain = ctx.iface.dns_domain or ctx.cfg.dns_domain
    return {"nb_domain": (ctx.iface.domain or ctx.cfg.domain).upper()[:15], "nb_computer": host.upper()[:15],
            "dns_domain": dns_domain, "dns_computer": f"{host.lower()}.{dns_domain}"}


def hdr(cmd, status, msg_id, session_id=0, credits=1):
    return (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, status, cmd, credits, 0x1, 0, msg_id,
                                     0xFEFF, 0, session_id) + b"\x00" * 16)


def negotiate_body(dialect: int, guid: bytes) -> bytes:
    sec = ntlm.spnego_init()
    caps = 0x07 if dialect < 0x0300 else 0x27
    ft = struct.unpack("<Q", ntlm.filetime())[0]
    return struct.pack("<HHHH16sIIIIQQHHI", 65, 0x01, dialect, 0, guid, caps, 8388608, 8388608,
                       8388608, ft, 0, 128, len(sec), 0) + sec


def error_body() -> bytes:
    return struct.pack("<HBBIB", 9, 0, 0, 0, 0)


async def read_frame(conn: Conn):
    h = await asyncio.wait_for(conn.reader.readexactly(4), 60)
    ln = int.from_bytes(h[1:4], "big")
    if ln > 1 << 17:
        raise ConnectionResetError
    body = await asyncio.wait_for(conn.reader.readexactly(ln), 30) if ln else b""
    return h[0], body


async def send_frame(conn: Conn, payload: bytes, ftype: int = 0):
    await conn.write(bytes([ftype]) + len(payload).to_bytes(3, "big") + payload)


async def smb(conn: Conn):
    try:
        await _smb(conn)
    except struct.error:
        # a frame too short for the fields its command implies: bad input, not a decoy bug
        conn.emit("data", note="malformed SMB2 message; dropped")


async def _smb(conn: Conn):
    ctx = conn.ctx
    names = names_for(ctx)
    guid = uuid.uuid5(uuid.NAMESPACE_DNS, names["dns_computer"]).bytes_le
    session_id = int.from_bytes(os.urandom(8), "little") | 1
    dialect = None
    pending_challenge = b""
    for _ in range(30):
        ftype, msg = await read_frame(conn)
        if ftype == 0x81:                      # NetBIOS session request (port 139)
            await send_frame(conn, b"", 0x82)
            continue
        if ftype != 0x00 or len(msg) < 4:
            return
        if msg[:4] == b"\xffSMB":
            if len(msg) < 35 or msg[4] != 0x72:
                return
            dialects = [d.decode("latin-1") for d in msg[35:].split(b"\x02") if d]
            dialects = [d.rstrip("\x00") for d in dialects]
            if "SMB 2.???" in dialects:
                dialect = 0x02FF
            elif "SMB 2.002" in dialects:
                dialect = 0x0202
            else:
                conn.emit("data", note=f"SMB1-only negotiate ({', '.join(dialects)[:120]}); dropped")
                return
            await send_frame(conn, hdr(0, STATUS_SUCCESS, 0) + negotiate_body(dialect, guid))
            continue
        if msg[:4] != b"\xfeSMB" or len(msg) < 64:
            return
        cmd = struct.unpack_from("<H", msg, 12)[0]
        msg_id = struct.unpack_from("<Q", msg, 24)[0]
        credits = max(1, struct.unpack_from("<H", msg, 18)[0])
        if cmd == 0:                                            # NEGOTIATE
            count = struct.unpack_from("<H", msg, 66)[0]
            offered = list(struct.unpack_from(f"<{count}H", msg, 100)) if count < 64 else []
            choice = max((d for d in offered if d in DIALECTS), default=None)
            if choice is None:
                conn.emit("data", note=f"SMB2 negotiate with unsupported dialects {[hex(d) for d in offered]}")
                await send_frame(conn, hdr(0, STATUS_NOT_SUPPORTED, msg_id) + error_body())
                return
            dialect = choice
            await send_frame(conn, hdr(0, STATUS_SUCCESS, msg_id, credits=credits) + negotiate_body(dialect, guid))
        elif cmd == 1:                                          # SESSION_SETUP
            off, ln = struct.unpack_from("<HH", msg, 64 + 12)
            blob = msg[off:off + ln]
            flags = ntlm.negotiate_flags(blob)
            if flags is not None or (blob and ntlm.NTLMSSP not in blob):
                ch = ntlm.challenge(names, flags)
                pending_challenge = ntlm.server_challenge_of(ch)
                tok = ntlm.spnego_challenge(ch)
                body = struct.pack("<HHHH", 9, 0, 72, len(tok)) + tok
                await send_frame(conn, hdr(1, STATUS_MORE_PROCESSING, msg_id, session_id, credits) + body)
                continue
            auth = ntlm.parse_authenticate(blob)
            if auth:
                who, extra = ntlm.describe(auth)
                conn.emit("login", username=who, password=None, extra=f"SMB {extra}")
                if ctx.cfg.store_ntlm_hashes and auth["ntlm"] == "NTLMv2":
                    _store_hash(ctx, auth, pending_challenge)
            await asyncio.sleep(0.5)
            await send_frame(conn, hdr(1, STATUS_LOGON_FAILURE, msg_id, session_id, credits) + error_body())
        elif cmd == 2:                                          # LOGOFF
            await send_frame(conn, hdr(2, STATUS_SUCCESS, msg_id, session_id) + struct.pack("<HH", 4, 0))
            return
        else:
            await send_frame(conn, hdr(cmd, STATUS_ACCESS_DENIED, msg_id, session_id) + error_body())


def _store_hash(ctx, auth: dict, server_challenge: bytes):
    """Append a NetNTLMv2 line, if it is new and the file is under its cap. User and domain are
    attacker text: control characters are escaped so a newline cannot forge extra lines."""
    global _store_full_warned
    auth = {**auth, "user": clean(auth.get("user"), 256), "domain": clean(auth.get("domain"), 256)}
    key = (auth["user"], auth["domain"], server_challenge)
    if key in _stored:
        return
    path = os.path.join(ctx.cfg.state_dir, "ntlm_hashes.txt")
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    if size >= NTLM_STORE_MAX:
        if not _store_full_warned:
            _store_full_warned = True
            log.warning("%s has reached %d bytes; further NTLM hashes are not stored", path, NTLM_STORE_MAX)
        return
    line = ntlm.hashcat_line(auth, server_challenge)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a") as fh:
        fh.write(line + "\n")
    _stored.add(key)
