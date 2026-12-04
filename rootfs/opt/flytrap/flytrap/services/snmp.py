"""SNMP v1/v2c decoy (UDP). Logs every request with its community string; answers the
system group read-only when the community is in the accepted list, so nmap and snmpwalk
see a believable device. SET attempts are logged and refused. v3 requests are logged only."""
from __future__ import annotations

import asyncio
import logging
import time

from ..events import Event
from ..personas import fill
from .base import make_listen_socket

log = logging.getLogger("flytrap.snmp")

PDU_NAMES = {0xA0: "get", 0xA1: "getnext", 0xA2: "response", 0xA3: "set", 0xA4: "trap-v1",
             0xA5: "getbulk", 0xA6: "inform", 0xA7: "trap", 0xA8: "report"}

# UDP replies go to whatever source address the request claims, so the decoy could be used to
# reflect and amplify traffic at a spoofed victim. Replies are therefore capped in size relative
# to the request and rate limited per source and overall; over the limit we stay silent.
REPLY_MIN_CAP = 300       # a small walk request may still get a normal-sized answer
REPLY_FACTOR = 4          # otherwise a reply is at most this many times the request
REPLY_MAX = 1400          # and never more than fits one unfragmented packet
MAX_PAIRS = 100           # varbinds computed per request; more could never fit in REPLY_MAX
SRC_BURST, SRC_RATE = 20.0, 10.0          # replies per source: burst, then per second
GLOBAL_BURST, GLOBAL_RATE = 200.0, 200.0  # all sources together, so many spoofed ones cannot add up
MAX_TRACKED = 4096


class ReplyLimiter:
    """Token buckets: one per source address plus one shared by all sources."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.sources: dict[str, tuple[float, float]] = {}   # ip -> (tokens, last refill time)
        self.global_tokens, self.global_t = GLOBAL_BURST, clock()

    def allow(self, ip: str) -> bool:
        now = self.clock()
        self.global_tokens = min(GLOBAL_BURST, self.global_tokens + (now - self.global_t) * GLOBAL_RATE)
        self.global_t = now
        tokens, t = self.sources.get(ip, (SRC_BURST, now))
        tokens = min(SRC_BURST, tokens + (now - t) * SRC_RATE)
        if tokens < 1 or self.global_tokens < 1:
            if ip in self.sources:   # an unseen source is not stored, so a spoofed flood cannot grow the dict
                self.sources[ip] = (tokens, now)
            return False
        if ip not in self.sources and len(self.sources) >= MAX_TRACKED:
            self._prune(now)
        self.sources[ip] = (tokens - 1, now)
        self.global_tokens -= 1
        return True

    def _prune(self, now: float):
        # a source idle long enough to have refilled is the same as an unseen one: forget it
        idle = SRC_BURST / SRC_RATE
        for ip in [ip for ip, (_, t) in self.sources.items() if now - t >= idle]:
            del self.sources[ip]
        if len(self.sources) >= MAX_TRACKED:
            self.sources.clear()   # still too many live sources: the global bucket keeps the cap


LIMITER = ReplyLimiter()   # shared by every interface: the global limit is per appliance


# ------------------------------------------------------------------------------ BER helpers
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def enc_int(v: int, tag: int = 0x02) -> bytes:
    if tag == 0x02:
        return tlv(tag, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))
    b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")   # unsigned app types (TimeTicks)
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(tag, b)


def enc_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def dec_oid(b: bytes) -> str:
    if not b:
        return ""
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def parse_tlv(data: bytes, i: int = 0):
    tag = data[i]
    ln = data[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + ln], i + ln


def parse_seq(data: bytes):
    items, i = [], 0
    while i < len(data):
        tag, val, i = parse_tlv(data, i)
        items.append((tag, val))
    return items


def oid_key(oid: str):
    return tuple(int(x) for x in oid.split("."))


# ------------------------------------------------------------------------------ MIB
def build_mib(persona: dict, ctx_fill: dict, boot: float) -> dict:
    s = persona["snmp"]
    mib = {
        "1.3.6.1.2.1.1.1.0": ("str", fill(s["sysDescr"], ctx_fill)),
        "1.3.6.1.2.1.1.2.0": ("oid", s["sysObjectID"]),
        "1.3.6.1.2.1.1.3.0": ("ticks", None),
        "1.3.6.1.2.1.1.4.0": ("str", s.get("sysContact", "")),
        "1.3.6.1.2.1.1.5.0": ("str", ctx_fill["hostname"]),
        "1.3.6.1.2.1.1.6.0": ("str", s.get("sysLocation", "")),
        "1.3.6.1.2.1.1.7.0": ("int", s.get("sysServices", 72)),
        "1.3.6.1.2.1.2.1.0": ("int", 1),
    }
    for oid, val in s.get("extra", {}).items():
        mib[oid] = ("str", fill(val, ctx_fill))
    return mib


def enc_value(kind, val, boot):
    if kind == "str":
        return tlv(0x04, val.encode())
    if kind == "oid":
        return enc_oid(val)
    if kind == "int":
        return enc_int(val)
    if kind == "ticks":
        return enc_int(int((time.time() - boot) * 100) & 0xFFFFFFFF, 0x43)
    return tlv(0x05, b"")


class SnmpProtocol(asyncio.DatagramProtocol):
    def __init__(self, ctx, communities):
        self.ctx = ctx
        self.communities = set(communities)
        self.boot = time.time() - 86400 * 23 - 3600 * 7   # "up 23 days"
        self.mib = build_mib(ctx.persona, ctx.fill, self.boot)
        self.sorted = sorted(self.mib, key=oid_key)
        self.transport = None
        self.local = None
        self.limiter = LIMITER
        self._req_len = 0

    def connection_made(self, transport):
        self.transport = transport
        self.local = transport.get_extra_info("sockname")

    def _emit(self, addr, **detail):
        ev = Event(kind="snmp", src_ip=addr[0], src_port=addr[1], dst_ip=self.ctx.iface.ip or "", dst_port=161, proto="udp",
                   service="snmp", persona=self.ctx.persona_name,
                   iface=self.ctx.iface.label or self.ctx.iface.name,
                   username=detail.get("community"), detail=detail)
        self.ctx.hub.emit(ev, device=self.ctx.iface.device)

    def datagram_received(self, data, addr):
        self._addr = addr
        self._req_len = len(data)
        try:
            self._handle(data, addr)
        except Exception as exc:
            self._emit(addr, community="", pdu="malformed", oids=[], note=f"unparseable SNMP ({exc.__class__.__name__})")

    def _handle(self, data, addr):
        tag, body, _ = parse_tlv(data)
        if tag != 0x30:
            raise ValueError("not a sequence")
        items = parse_seq(body)
        version = int.from_bytes(items[0][1], "big")
        if version == 3:
            user = ""
            try:  # msgSecurityParameters -> USM sequence -> userName (4th element)
                usm = parse_seq(parse_tlv(items[2][1])[1])
                user = usm[3][1].decode("latin-1")
            except Exception:
                pass
            self._emit(addr, community=f"v3 user '{user}'", pdu="v3", oids=[], version="v3")
            return
        community = items[1][1].decode("latin-1", "replace")
        pdu_tag, pdu_body = items[2]
        pdu = parse_seq(pdu_body)
        req_id = pdu[0][1]
        p1 = int.from_bytes(pdu[1][1], "big")   # non-repeaters for getbulk
        p2 = int.from_bytes(pdu[2][1], "big")   # max-repetitions
        oids = [dec_oid(parse_seq(vb)[0][1]) for _, vb in parse_seq(pdu[3][1])]
        ver_s = "v1" if version == 0 else "v2c"
        self._emit(addr, community=community, pdu=PDU_NAMES.get(pdu_tag, hex(pdu_tag)), oids=oids[:10],
                   version=ver_s, accepted=community in self.communities)
        if community not in self.communities:
            return   # real agents drop bad communities silently
        if pdu_tag not in (0xA0, 0xA1, 0xA3, 0xA5):
            return
        if not self.limiter.allow(addr[0]):
            return   # over the reply rate: the request is logged above, the reply is dropped
        if pdu_tag == 0xA3:
            self._reply(version, community, req_id, [(o, None) for o in oids],
                        err=4 if version == 0 else 17, err_idx=1)
            return
        # at most MAX_PAIRS varbinds are worked out: no more could fit under REPLY_MAX, and a request
        # naming thousands of OIDs must not cost thousands of MIB walks
        if pdu_tag == 0xA0:
            out = [(o, o if o in self.mib else None) for o in oids[:MAX_PAIRS]]
        elif pdu_tag == 0xA1:
            out = [(o, self._next(o)) for o in oids[:MAX_PAIRS]]
        else:
            nr = min(p1, len(oids), MAX_PAIRS)
            out = [(o, self._next(o)) for o in oids[:nr]]
            for o in oids[nr:]:
                cur = o
                for _ in range(min(p2, 20)):
                    if len(out) >= MAX_PAIRS:
                        break
                    nxt = self._next(cur)
                    out.append((cur, nxt))
                    if nxt is None:
                        break
                    cur = nxt
        if version == 0 and any(v is None for _, v in out):
            idx = next(i for i, (_, v) in enumerate(out) if v is None) + 1
            self._reply(version, community, req_id, [(o, None) for o in oids], err=2, err_idx=idx)
            return
        self._reply(version, community, req_id, out, getnext=pdu_tag != 0xA0)

    def _next(self, oid: str):
        k = oid_key(oid) if oid else ()
        for cand in self.sorted:
            if oid_key(cand) > k:
                return cand
        return None

    def _reply(self, version, community, req_id, pairs, err=0, err_idx=0, getnext=False):
        cap = min(REPLY_MAX, max(REPLY_FACTOR * self._req_len, REPLY_MIN_CAP))

        def wrap(vbs: bytes) -> bytes:
            pdu = tlv(0x02, req_id) + enc_int(err) + enc_int(err_idx) + tlv(0x30, vbs)
            msg = enc_int(version) + tlv(0x04, community.encode("latin-1")) + tlv(0xA2, pdu)
            return tlv(0x30, msg)

        vbs = b""
        packet = None if pairs else wrap(b"")   # an empty request gets an empty answer, as before
        for asked, found in pairs:
            if found is None:
                if err:
                    vb = tlv(0x30, enc_oid(asked) + tlv(0x05, b""))
                else:
                    vb = tlv(0x30, enc_oid(asked) + tlv(0x82 if getnext else 0x80, b""))
            else:
                kind, val = self.mib[found]
                vb = tlv(0x30, enc_oid(found) + enc_value(kind, val, self.boot))
            candidate = wrap(vbs + vb)
            if len(candidate) > cap:
                # GETBULK may legitimately return fewer repetitions (RFC 3416 4.2.3); for the other
                # PDUs a request this size is abnormal and a short answer is the safe choice
                break
            vbs, packet = vbs + vb, candidate
        if packet is not None:   # not even the first varbind fits: say nothing
            self.transport.sendto(packet, self._addr)


async def serve_snmp(ctx, communities):
    import socket
    sock = make_listen_socket(ctx.iface.device, ctx.svc["port"], socket.SOCK_DGRAM)
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: SnmpProtocol(ctx, communities), sock=sock)
    log.info("listening %s/udp on %s (%s snmp)", ctx.svc["port"], ctx.iface.device or "*", ctx.persona_name)
    return transport
