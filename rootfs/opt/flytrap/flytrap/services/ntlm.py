"""NTLMSSP challenge/authenticate handling shared by the SMB and RDP decoys.

We issue a CHALLENGE carrying the persona's NetBIOS/DNS names (what nmap's smb/rdp ntlm-info
scripts read), then parse the client's AUTHENTICATE for domain, user and workstation and always
fail the logon. The NetNTLM response is only kept if store_ntlm_hashes is set.
"""
from __future__ import annotations

import os
import struct
import time

NTLMSSP = b"NTLMSSP\x00"
OID_SPNEGO = bytes.fromhex("2b0601050502")
OID_NTLM = bytes.fromhex("2b06010401823702020a")
FLAGS = 0xE2898215


def der(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + value


def filetime(t: float | None = None) -> bytes:
    t = time.time() if t is None else t
    return struct.pack("<Q", int((t + 11644473600) * 10_000_000))


def spnego_init() -> bytes:
    """GSS-API negTokenInit advertising NTLMSSP only (SMB2 NEGOTIATE security buffer)."""
    mech = der(0xA0, der(0x30, der(0x06, OID_NTLM)))
    return der(0x60, der(0x06, OID_SPNEGO) + der(0xA0, der(0x30, mech)))


def spnego_challenge(token: bytes) -> bytes:
    return der(0xA1, der(0x30, der(0xA0, der(0x0A, b"\x01")) +
                         der(0xA1, der(0x06, OID_NTLM)) +
                         der(0xA2, der(0x04, token))))


def challenge(names: dict, client_flags: int | None = None) -> bytes:
    """names: nb_domain, nb_computer, dns_domain, dns_computer"""
    def av(t, s):
        v = s.encode("utf-16-le")
        return struct.pack("<HH", t, len(v)) + v
    target = names["nb_domain"].encode("utf-16-le")
    info = (av(2, names["nb_domain"]) + av(1, names["nb_computer"]) + av(4, names["dns_domain"]) +
            av(3, names["dns_computer"]) + av(5, names["dns_domain"]) +
            struct.pack("<HH", 7, 8) + filetime() + struct.pack("<HH", 0, 0))
    flags = FLAGS
    if client_flags is not None and not client_flags & 1:
        flags = (flags & ~1) | 2          # client cannot do Unicode: offer OEM
    base = 56
    hdr = (NTLMSSP + struct.pack("<I", 2) +
           struct.pack("<HHI", len(target), len(target), base) +
           struct.pack("<I", flags) + os.urandom(8) + b"\x00" * 8 +
           struct.pack("<HHI", len(info), len(info), base + len(target)) +
           bytes([10, 0]) + struct.pack("<H", 20348) + b"\x00\x00\x00\x0f")
    return hdr + target + info


def negotiate_flags(buf: bytes) -> int | None:
    i = buf.find(NTLMSSP)
    if i < 0 or len(buf) < i + 16:
        return None
    if struct.unpack_from("<I", buf, i + 8)[0] != 1:
        return None
    return struct.unpack_from("<I", buf, i + 12)[0]


def parse_authenticate(buf: bytes) -> dict | None:
    i = buf.find(NTLMSSP)
    if i < 0:
        return None
    m = buf[i:]
    if len(m) < 64 or struct.unpack_from("<I", m, 8)[0] != 3:
        return None
    flags = struct.unpack_from("<I", m, 60)[0]
    uni = bool(flags & 1)

    def field(off):
        ln, _, o = struct.unpack_from("<HHI", m, off)
        return m[o:o + ln]

    def s(b):
        return b.decode("utf-16-le" if uni else "latin-1", "replace")

    lm, nt = field(12), field(20)
    out = {"domain": s(field(28)), "user": s(field(36)), "workstation": s(field(44))}
    if len(nt) > 24:
        out["ntlm"] = "NTLMv2"
    elif len(nt) == 24:
        out["ntlm"] = "NTLMv1"
    else:
        out["ntlm"] = "anonymous" if not nt and not out["user"] else "none"
    out["_nt"] = nt.hex()
    out["_lm"] = lm.hex()
    return out


def describe(auth: dict) -> tuple[str, str]:
    """-> (username as DOMAIN\\user, detail text)"""
    who = f"{auth['domain']}\\{auth['user']}" if auth["domain"] else auth["user"]
    return who, f"{auth['ntlm']} from workstation '{auth['workstation']}'"


def hashcat_line(auth: dict, server_challenge: bytes) -> str:
    """NetNTLMv2 in hashcat 5600 format, for offline checking against known passwords."""
    nt = bytes.fromhex(auth["_nt"])
    return f"{auth['user']}::{auth['domain']}:{server_challenge.hex()}:{nt[:16].hex()}:{nt[16:].hex()}"


def server_challenge_of(msg: bytes) -> bytes:
    return msg[24:32]
