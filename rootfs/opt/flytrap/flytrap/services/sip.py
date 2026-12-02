"""SIP decoy (UDP and TCP) and a log-only UDP listener.

SIP: parses each request and answers like a PBX that wants credentials. OPTIONS gets a 200 with an
Allow header, REGISTER and INVITE get a 401 Digest challenge, anything else a 405. It never proxies or
relays, a reply is never larger than the request that caused it (no amplification), and replies are
rate limited per source. A request carrying a Digest Authorization header is a login event; the digest
response goes in `extra`, never as the password.

UDP log listener: records each datagram (for example Mitel's TP-240 test port, UDP 10074) and never
replies, so it cannot be used for reflection.
"""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
import socket
import time
from collections import defaultdict

from ..events import Event
from .base import Conn, make_listen_socket

log = logging.getLogger("flytrap.sip")

MAX_SIP = 8192
REPLIES_PER_SEC = 5             # per source, across all SIP listeners
ALLOW = "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, NOTIFY, REFER, INFO, SUBSCRIBE"
SCANNER_UAS = ("friendly-scanner", "sipvicious", "sipcli", "sip-scan", "sipsak", "sundayddr", "pplsip",
               "iWar", "VaxSIPUserAgent", "SIPScan")

_reply_budget: dict[str, list] = defaultdict(lambda: [0.0, 0])


def _allowed(src: str) -> bool:
    now = time.monotonic()
    b = _reply_budget[src]
    if now - b[0] >= 1.0:
        b[0], b[1] = now, 0
    b[1] += 1
    if len(_reply_budget) > 5000:            # bound memory under a spoofed-source flood
        _reply_budget.clear()
    return b[1] <= REPLIES_PER_SEC


def parse(data: bytes) -> dict | None:
    """-> {method, uri, headers{lower: value}} or None when it is not a SIP request."""
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
    lines = head.replace("\r\n", "\n").split("\n")
    parts = lines[0].split(" ")
    if len(parts) < 3 or not parts[2].upper().startswith("SIP/2.0"):
        return None
    compact = {"v": "via", "f": "from", "t": "to", "i": "call-id", "m": "contact", "l": "content-length"}
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        k, sep, v = ln.partition(":")
        if not sep:
            continue
        k = k.strip().lower()
        k = compact.get(k, k)
        if k == "via" and k in headers:
            continue                             # keep the top Via only
        headers[k] = v.strip()
    return {"method": parts[0].upper()[:20], "uri": parts[1][:200], "headers": headers}


def _user(value: str) -> str:
    m = re.search(r"sips?:([^@;>\s]+)@", value or "")
    return m.group(1) if m else ""


def digest_fields(value: str) -> dict:
    if not value.lower().startswith("digest"):
        return {}
    return {k.lower(): (v1 or v2) for k, v1, v2 in re.findall(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', value)}


def build_reply(req: dict, status: int, reason: str, realm: str, tag: str, agent: str,
                minimal: bool = False) -> bytes:
    h = req["headers"]
    to = h.get("to", "")
    if to and ";tag=" not in to:
        to += f";tag={tag}"
    lines = [f"SIP/2.0 {status} {reason}", f"Via: {h.get('via', '')}", f"From: {h.get('from', '')}",
             f"To: {to}", f"Call-ID: {h.get('call-id', '')}", f"CSeq: {h.get('cseq', '')}"]
    if status in (200, 405) and not minimal:
        lines.append(f"Allow: {ALLOW}")
    elif status == 401:
        lines.append(f'WWW-Authenticate: Digest realm="{realm}", nonce="{secrets.token_hex(8)}", algorithm=MD5')
    if not minimal:
        lines.append(f"Server: {agent}")
    lines += ["Content-Length: 0", "", ""]
    return "\r\n".join(lines).encode("latin-1", "replace")


def handle(data: bytes, emit, realm: str, agent: str) -> bytes | None:
    """Log one SIP request through emit(kind, username=, password=, **detail) and return the reply
    bytes, or None to stay silent."""
    req = parse(data)
    if req is None:
        emit("data", note=f"non-SIP data on a SIP port: {data[:48]!r}")
        return None
    h = req["headers"]
    ua = h.get("user-agent", "")[:120]
    frm, to, contact = _user(h.get("from", "")), _user(h.get("to", "")), _user(h.get("contact", ""))
    emit("data", note=f"SIP {req['method']} from '{frm}' to '{to}' contact '{contact}' UA '{ua}'")
    if any(s.lower() in ua.lower() for s in SCANNER_UAS):
        emit("exploit", severity="probe", signature=f"SIP scanner ({ua.split('/')[0] or 'unknown'})",
             method=req["method"], path=req["uri"])
    auth = h.get("authorization") or h.get("proxy-authorization") or ""
    d = digest_fields(auth)
    if d:
        emit("login", username=d.get("username", ""), password=None,
             extra=f"SIP {req['method']} digest response {d.get('response', '')[:64]} realm {d.get('realm', '')[:40]}")
    if req["method"] == "OPTIONS":
        status, reason = 200, "OK"
    elif req["method"] in ("REGISTER", "INVITE", "SUBSCRIBE"):
        status, reason = (403, "Forbidden") if d else (401, "Unauthorized")
    elif req["method"] == "ACK":
        return None
    else:
        status, reason = 405, "Method Not Allowed"
    tag = secrets.token_hex(4)
    reply = build_reply(req, status, reason, realm, tag, agent)
    if len(reply) > len(data):
        reply = build_reply(req, status, reason, realm, tag, agent, minimal=True)
    return reply if len(reply) <= len(data) else None      # never larger than what was sent


def _realm(ctx) -> str:
    return ctx.svc.get("realm") or ctx.fill.get("ip") or "asterisk"


class SipUdp(asyncio.DatagramProtocol):
    def __init__(self, ctx):
        self.ctx = ctx
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        ctx = self.ctx

        def emit(kind, username=None, password=None, **detail):
            ev = Event(kind=kind, src_ip=addr[0], src_port=addr[1], dst_ip=ctx.iface.ip or "",
                       dst_port=ctx.svc["port"], proto="udp", service="sip", persona=ctx.persona_name,
                       iface=ctx.iface.label or ctx.iface.name, username=username, password=password,
                       detail=detail)
            ctx.hub.emit(ev, device=ctx.iface.device)
        try:
            reply = handle(data[:MAX_SIP], emit, _realm(ctx), ctx.svc.get("agent", "Asterisk PBX"))
        except Exception:
            log.exception("sip parse failed")
            return
        if reply and _allowed(addr[0]):
            self.transport.sendto(reply, addr)


async def sip_tcp(conn: Conn):
    """SIP over TCP (and TLS on 5061): one request per read, same rules as UDP."""
    conn.service = "sip"
    ctx = conn.ctx
    for _ in range(20):
        data = await asyncio.wait_for(conn.reader.read(MAX_SIP), 30)
        if not data:
            return
        reply = handle(data, conn.emit, _realm(ctx), ctx.svc.get("agent", "Asterisk PBX"))
        if reply and _allowed(conn.src_ip):
            await conn.write(reply)


class UdpLog(asyncio.DatagramProtocol):
    """Log-only: never sends a byte back."""

    def __init__(self, ctx):
        self.ctx = ctx

    def datagram_received(self, data, addr):
        ctx = self.ctx
        svc = ctx.svc
        sig = svc.get("signature", "")
        attempt = next((name for marker, name in svc.get("markers", []) if marker in data.lower()), None)
        base = dict(src_ip=addr[0], src_port=addr[1], dst_ip=ctx.iface.ip or "", dst_port=svc["port"],
                    proto="udp", service=svc.get("service", "udp"), persona=ctx.persona_name,
                    iface=ctx.iface.label or ctx.iface.name)
        if attempt or sig:
            ctx.hub.emit(Event(kind="exploit", detail={"severity": "attempt" if attempt else "probe",
                                                        "signature": attempt or sig, "method": "UDP",
                                                        "path": f"port {svc['port']}",
                                                        "body": data[:120].decode("latin-1", "replace")},
                               **base), device=ctx.iface.device)
        else:
            ctx.hub.emit(Event(kind="data", detail={"note": f"UDP {svc['port']} datagram {len(data)} bytes: "
                                                            f"{data[:48]!r}"}, **base), device=ctx.iface.device)


async def serve_udp(ctx, protocol_factory):
    sock = make_listen_socket(ctx.iface.device, ctx.svc["port"], socket.SOCK_DGRAM)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: protocol_factory(ctx), sock=sock)
    log.info("listening %s/udp on %s (%s %s)", ctx.svc["port"], ctx.iface.device or "*", ctx.persona_name,
             ctx.svc["type"])
    return transport
