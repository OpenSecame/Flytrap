"""FTP, Telnet, JetDirect (9100) and silent banner decoys."""
from __future__ import annotations

import asyncio

from ..personas import fill
from .base import Conn

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


async def banner(conn: Conn):
    if conn.ctx.svc.get("signature"):    # a port nothing legitimate should touch (e.g. Cisco Smart Install)
        conn.emit("exploit", severity="probe", signature=conn.ctx.svc["signature"], method="TCP",
                  path=f"port {conn.dst_port}")
    b = fill(conn.ctx.svc.get("banner", ""), conn.ctx.fill)
    if b:
        await conn.write(b)
    data = await asyncio.wait_for(conn.reader.read(8192), 30)
    if data:
        conn.emit("data", bytes_=len(data), note=f"first bytes: {data[:48]!r}")
        low = data.lower()
        hit = next((name for marker, name in conn.ctx.svc.get("markers", []) if marker in low), None)
        if hit:   # a payload, not just a connection (e.g. .NET deserialisation gadgets on a Veeam port)
            conn.emit("exploit", severity="attempt", signature=hit, method="TCP", path=f"port {conn.dst_port}",
                      body=data[:300].decode("latin-1", "replace"))


async def ftp(conn: Conn):
    svc = conn.ctx.svc
    anon_ok = conn.ctx.cfg.ftp_allow_anonymous
    if anon_ok is None:
        anon_ok = svc.get("anonymous", False)
    await conn.write(fill(svc["banner"], conn.ctx.fill) + "\r\n")
    user, logged_in = None, False
    for _ in range(40):
        line = (await conn.readline(512, 60)).decode("latin-1").strip()
        if not line:
            continue
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            user, logged_in = arg, False
            await conn.write("331 Password required\r\n")
        elif cmd == "PASS":
            conn.emit("login", username=user or "", password=arg)
            if anon_ok and (user or "").lower() in ("anonymous", "ftp"):
                logged_in = True
                await conn.write("230 User logged in\r\n")
            else:
                await asyncio.sleep(1)
                await conn.write("530 Login incorrect\r\n")
        elif cmd == "SYST":
            await conn.write(svc.get("syst", "215 UNIX Type: L8") + "\r\n")
        elif cmd == "FEAT":
            await conn.write("211-Features:\r\n SIZE\r\n MDTM\r\n211 End\r\n")
        elif cmd in ("QUIT", "BYE"):
            await conn.write("221 Goodbye\r\n")
            return
        elif cmd == "NOOP":
            await conn.write("200 NOOP command successful\r\n")
        elif cmd == "AUTH":
            await conn.write("502 Command not implemented\r\n")
        elif not logged_in:
            await conn.write("530 Please login with USER and PASS\r\n")
        elif cmd == "PWD":
            await conn.write('257 "/" is current directory\r\n')
        elif cmd in ("TYPE", "MODE", "STRU"):
            await conn.write("200 Command okay\r\n")
        elif cmd in ("CWD", "CDUP"):
            await conn.write("250 Directory changed\r\n")
        elif cmd in ("PASV", "EPSV", "PORT", "EPRT", "LIST", "NLST", "RETR", "STOR", "MLSD"):
            conn.emit("data", note=f"FTP {cmd} {arg[:80]}")
            await conn.write("425 Can't open data connection\r\n")
        else:
            await conn.write("502 Command not implemented\r\n")


async def smtp(conn: Conn):
    """SMTP that wants authentication: captures AUTH PLAIN and AUTH LOGIN, relays nothing."""
    import base64

    def b64(s: str) -> str:
        try:
            return base64.b64decode(s.strip() + "==", validate=False).decode("latin-1")
        except Exception:
            return s
    host = conn.ctx.fill["fqdn"]
    await conn.write(fill(conn.ctx.svc.get("banner", "220 {fqdn} ESMTP"), conn.ctx.fill) + "\r\n")
    for _ in range(30):
        line = (await conn.readline(1024, 60)).decode("latin-1").strip()
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        if cmd in ("EHLO", "HELO"):
            await conn.write(f"250-{host} Hello [{conn.src_ip}]\r\n250-SIZE 37748736\r\n250-PIPELINING\r\n"
                             "250-DSN\r\n250-ENHANCEDSTATUSCODES\r\n250-AUTH NTLM LOGIN\r\n250-8BITMIME\r\n"
                             "250-BINARYMIME\r\n250 CHUNKING\r\n" if cmd == "EHLO" else f"250 {host} Hello\r\n")
        elif cmd == "AUTH":
            mech, _, initial = arg.partition(" ")
            mech = mech.upper()
            if mech == "PLAIN":
                if not initial:
                    await conn.write("334 \r\n")
                    initial = (await conn.readline(1024, 60)).decode("latin-1").strip()
                parts = b64(initial).split("\x00")
                conn.emit("login", username=parts[1] if len(parts) > 2 else "", password=parts[-1],
                          extra="SMTP AUTH PLAIN")
            elif mech == "LOGIN":
                user = b64(initial) if initial else None
                if user is None:
                    await conn.write("334 VXNlcm5hbWU6\r\n")
                    user = b64((await conn.readline(1024, 60)).decode("latin-1"))
                await conn.write("334 UGFzc3dvcmQ6\r\n")
                pw = b64((await conn.readline(1024, 60)).decode("latin-1"))
                conn.emit("login", username=user, password=pw, extra="SMTP AUTH LOGIN")
            else:
                conn.emit("login", username="", password=None, extra=f"SMTP AUTH {mech[:20]}")
            await asyncio.sleep(1)
            await conn.write("535 5.7.3 Authentication unsuccessful\r\n")
        elif cmd in ("MAIL", "RCPT", "DATA", "BDAT"):
            conn.emit("data", note=f"SMTP {line[:100]}")
            await conn.write("530 5.7.57 Client was not authenticated to send anonymous mail during MAIL FROM\r\n")
        elif cmd == "QUIT":
            await conn.write("221 2.0.0 Service closing transmission channel\r\n")
            return
        elif cmd in ("NOOP", "RSET"):
            await conn.write("250 2.0.0 OK\r\n")
        elif cmd == "STARTTLS":
            await conn.write("454 4.7.0 TLS not available\r\n")
        else:
            await conn.write("500 5.3.3 Unrecognized command\r\n")


def _strip_iac(data: bytes) -> bytes:
    out, i = bytearray(), 0
    while i < len(data):
        b = data[i]
        if b == IAC and i + 1 < len(data):
            op = data[i + 1]
            if op in (DO, DONT, WILL, WONT):
                i += 3
                continue
            if op == SB:
                end = data.find(bytes([IAC, SE]), i)
                i = len(data) if end < 0 else end + 2
                continue
            if op == IAC:
                out.append(IAC)
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out)


async def _telnet_line(conn: Conn, echo: bool) -> str:
    buf = bytearray()
    while len(buf) < 256:
        chunk = await asyncio.wait_for(conn.reader.read(64), 60)
        if not chunk:
            raise ConnectionResetError
        chunk = _strip_iac(chunk)
        for b in chunk:
            if b in (10, 13):
                if echo:
                    await conn.write("\r\n")
                return buf.decode("latin-1")
            if b in (8, 127):
                if buf:
                    buf.pop()
                continue
            if b == 0:
                continue
            buf.append(b)
            if echo:
                await conn.write(bytes([b]))
    return buf.decode("latin-1")


async def telnet(conn: Conn):
    svc = conn.ctx.svc
    # server echoes and suppresses go-ahead, like real embedded telnetd
    await conn.write(bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 24, IAC, DO, 31]))
    await conn.write(fill(svc.get("banner", ""), conn.ctx.fill))
    for _ in range(3):
        user = ""
        if svc.get("user_prompt"):
            await conn.write(svc["user_prompt"])
            user = await _telnet_line(conn, echo=True)
        await conn.write(svc["pass_prompt"])
        pw = await _telnet_line(conn, echo=False)
        conn.emit("login", username=user, password=pw)
        await asyncio.sleep(1.5)
        await conn.write(svc.get("fail", "\r\nLogin incorrect\r\n"))
    await conn.write("\r\nConnection closed by foreign host.\r\n")


async def jetdirect(conn: Conn):
    """HP PJL on 9100: answer identification queries, never keep job content."""
    model = conn.ctx.persona.get("title", "HP LaserJet")
    total, cmds = 0, []
    while total < 5_000_000:
        data = await asyncio.wait_for(conn.reader.read(4096), 30)
        if not data:
            break
        total += len(data)
        text = data.decode("latin-1", "replace")
        for raw in text.replace("\r", "\n").split("\n"):
            s = raw.replace("\x1b%-12345X", "").strip()
            if s.upper().startswith("@PJL") and len(cmds) < 20:
                cmds.append(s[:100])
            u = s.upper()
            if u.startswith("@PJL INFO ID"):
                await conn.write(f'@PJL INFO ID\r\n"{model}"\r\n\x0c')
            elif u.startswith("@PJL INFO STATUS"):
                await conn.write('@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY="Ready"\r\nONLINE=TRUE\r\n\x0c')
            elif u.startswith("@PJL INFO CONFIG"):
                await conn.write("@PJL INFO CONFIG\r\nIN TRAYS [2 ENUMERATED]\r\n\tINTRAY1\r\n\tINTRAY2\r\n\x0c")
            elif u.startswith("@PJL FSDIRLIST") or u.startswith("@PJL FSUPLOAD") or u.startswith("@PJL FSQUERY"):
                await conn.write('@PJL FSDIRLIST NAME="0:/"\r\nFILEERROR=3\r\n\x0c')
    conn.emit("data", bytes_=total, note=f"9100 session {total} bytes; PJL: {' | '.join(cmds)[:180]}")
