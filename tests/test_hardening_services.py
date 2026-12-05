"""Hardening tests for the decoy services: SNMP reflection limits, malformed input, the NTLM hash
store and TLS connection counting. No network beyond 127.0.0.1, no root, no third-party packages.
Run: python3 -m unittest discover -s tests -v   (from the repo root, Python 3.11+)
"""
import asyncio
import base64
import os
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "rootfs", "opt", "flytrap"))

from flytrap.services import base, http, smb, snmp  # noqa: E402


class Iface:
    name, label, device, ip = "nic1", "", "", "192.0.2.246"
    dns_domain, domain = "", ""


class Hub:
    def __init__(self):
        self.events = []

    def emit(self, ev, device=""):
        self.events.append(ev)


def snmp_proto(limiter=None):
    from flytrap.personas import PERSONAS

    class Ctx:
        persona_name = "apc-ups"
        persona = PERSONAS["apc-ups"]
        iface = Iface()
        fill = {"hostname": "UPS-03", "serial": "ZA1234", "fqdn": "x", "ip": ""}
        hub = Hub()

    proto = snmp.SnmpProtocol(Ctx(), ["public"])
    proto.limiter = limiter or snmp.ReplyLimiter()
    out = []
    proto.transport = type("T", (), {"sendto": lambda self, d, a: out.append(d)})()
    return proto, out


def snmp_request(pdu_tag, oids, p1=0, p2=0, req_id=1):
    vbs = b"".join(snmp.tlv(0x30, snmp.enc_oid(o) + snmp.tlv(0x05, b"")) for o in oids)
    pdu = snmp.tlv(pdu_tag, snmp.enc_int(req_id) + snmp.enc_int(p1) + snmp.enc_int(p2) + snmp.tlv(0x30, vbs))
    return snmp.tlv(0x30, snmp.enc_int(1) + snmp.tlv(0x04, b"public") + pdu)


class SnmpReflectionTests(unittest.TestCase):
    def test_getbulk_many_oids_is_capped(self):
        proto, out = snmp_proto()
        req = snmp_request(0xA5, ["1.3.6.1.2.1.1"] * 40, p1=0, p2=20)
        proto.datagram_received(req, ("198.51.100.7", 161))
        self.assertEqual(len(out), 1)
        self.assertLessEqual(len(out[0]), snmp.REPLY_MAX)
        self.assertLessEqual(len(out[0]), 4 * len(req))
        self.assertIn(b"APC Web", out[0])          # truncated, but still a real answer

    def test_small_getbulk_stays_under_floor(self):
        proto, out = snmp_proto()
        req = snmp_request(0xA5, ["1.3.6.1.2.1.1"], p1=0, p2=20)
        proto.datagram_received(req, ("198.51.100.7", 161))
        self.assertEqual(len(out), 1)
        self.assertLessEqual(len(out[0]), max(4 * len(req), snmp.REPLY_MIN_CAP))

    def test_per_source_rate_limit(self):
        proto, out = snmp_proto(snmp.ReplyLimiter(clock=lambda: 1000.0))   # frozen clock: no refill
        req = snmp_request(0xA1, ["1.3.6.1.2.1.1"])
        for _ in range(100):
            proto.datagram_received(req, ("203.0.113.9", 40000))
        self.assertLessEqual(len(out), 20)
        self.assertGreater(len(out), 0)
        self.assertEqual(len(proto.ctx.hub.events), 100)   # every request is still logged

    def test_global_rate_limit(self):
        proto, out = snmp_proto(snmp.ReplyLimiter(clock=lambda: 1000.0))
        req = snmp_request(0xA1, ["1.3.6.1.2.1.1"])
        for i in range(300):
            proto.datagram_received(req, (f"198.51.100.{i % 250 + 1}" if i < 250 else f"203.0.113.{i - 249}", 1))
        self.assertEqual(len(out), snmp.GLOBAL_BURST)

    def test_limiter_refills(self):
        now = [0.0]
        lim = snmp.ReplyLimiter(clock=lambda: now[0])
        for _ in range(20):
            self.assertTrue(lim.allow("192.0.2.80"))
        self.assertFalse(lim.allow("192.0.2.80"))
        now[0] += 1.0
        self.assertTrue(lim.allow("192.0.2.80"))

    def test_plain_getnext_walk_still_works(self):
        proto, out = snmp_proto()
        oid = "1.3.6.1.2.1.1"
        seen = []
        for i in range(12):
            proto.datagram_received(snmp_request(0xA1, [oid], req_id=i + 1), ("192.0.2.90", 50000))
            vb = snmp.parse_seq(snmp.parse_seq(snmp.parse_seq(snmp.parse_tlv(out[-1])[1])[2][1])[3][1])[0][1]
            name_tag, name = snmp.parse_seq(vb)[0]
            val_tag = snmp.parse_seq(vb)[1][0]
            if val_tag == 0x82:                    # endOfMibView
                break
            oid = snmp.dec_oid(name)
            seen.append(oid)
        self.assertIn("1.3.6.1.2.1.1.1.0", seen)
        self.assertIn("1.3.6.1.2.1.1.5.0", seen)


class FakeConn:
    def __init__(self, data: bytes, ctx=None):
        self.reader = asyncio.StreamReader()
        self.reader.feed_data(data)
        self.reader.feed_eof()
        self.ctx = ctx
        self.events = []
        self.written = b""

    def emit(self, kind, username=None, password=None, **detail):
        self.events.append((kind, username, password, detail))

    async def write(self, data):
        self.written += data if isinstance(data, bytes) else data.encode("latin-1")


def drive(handler, data: bytes, ctx=None):
    """Run handler(conn) on a FakeConn fed with data; the StreamReader must be made inside the loop."""
    async def go():
        conn = FakeConn(data, ctx)
        return conn, await handler(conn)
    return asyncio.run(go())


class HttpMalformedTests(unittest.TestCase):
    def test_deep_json_returns_empty(self):
        self.assertEqual(http._json_fields(b"[" * 100000 + b"]" * 100000), {})
        self.assertEqual(http._json_fields(b'{"a":' * 100000 + b"1" + b"}" * 100000), {})

    def test_deep_json_keeps_header_login(self):
        auth = base64.b64encode(b"admin:hunter2").decode()
        req = http.Request("POST", "/login", "", "HTTP/1.1",
                           {"authorization": f"Basic {auth}", "content-type": "application/json"},
                           b"[" * 30000 + b"]" * 30000)
        found = http._extract_creds(req)
        self.assertTrue(any(u == "admin" and p == "hunter2" for u, p, _ in found))

    def test_bad_content_length(self):
        for value in ("abc", "-5", "²", "99999999999999999999"):
            data = f"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: {value}\r\n\r\nuser=a".encode("utf-8")
            conn, req = drive(http.read_request, data)
            self.assertIsNotNone(req, value)
            self.assertEqual(req.body, b"")
            self.assertEqual(req.headers["connection"], "close")
            self.assertTrue(any("invalid Content-Length" in e[3].get("note", "") for e in conn.events))

    def test_good_content_length_unchanged(self):
        _, req = drive(http.read_request, b"POST /login HTTP/1.1\r\nContent-Length: 6\r\n\r\nuser=a")
        self.assertEqual(req.body, b"user=a")
        self.assertNotIn("connection", req.headers)


def smb_ctx(state_dir=""):
    class Cfg:
        dns_domain, domain, store_ntlm_hashes = "example.invalid", "EXAMPLE", True

    class Ctx:
        fill = {"hostname": "FS01", "ip": "192.0.2.246"}
        iface = Iface()
        cfg = Cfg()
    Ctx.cfg.state_dir = state_dir
    return Ctx()


class SmbTests(unittest.TestCase):
    def test_short_session_setup_frame(self):
        msg = bytearray(b"\xfeSMB" + b"\x00" * 60)          # 64-byte header, no SESSION_SETUP body
        struct.pack_into("<H", msg, 12, 1)
        frame = b"\x00" + len(msg).to_bytes(3, "big") + bytes(msg)
        conn, _ = drive(smb.smb, frame, smb_ctx())           # must not raise struct.error
        self.assertTrue(any("malformed" in e[3].get("note", "") for e in conn.events))

    def test_short_negotiate_frame(self):
        msg = bytearray(b"\xfeSMB" + b"\x00" * 64)
        struct.pack_into("<H", msg, 66, 10)                   # claims 10 dialects, carries none
        frame = b"\x00" + len(msg).to_bytes(3, "big") + bytes(msg)
        conn, _ = drive(smb.smb, frame, smb_ctx())
        self.assertTrue(any("malformed" in e[3].get("note", "") for e in conn.events))


class NtlmStoreTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.ctx = smb_ctx(self.dir)
        self.path = os.path.join(self.dir, "ntlm_hashes.txt")
        smb._stored.clear()
        smb._store_full_warned = False

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        smb._stored.clear()
        smb._store_full_warned = False

    def auth(self, user, domain="EXAMPLE"):
        return {"user": user, "domain": domain, "workstation": "W", "ntlm": "NTLMv2", "_nt": "ab" * 40, "_lm": ""}

    def lines(self):
        with open(self.path, encoding="utf-8") as fh:
            return fh.read().splitlines()

    def test_newlines_escaped_and_deduped(self):
        chal = b"\x01" * 8
        smb._store_hash(self.ctx, self.auth("bob\nforged::X:00:00:00", "DOM\r\n"), chal)
        smb._store_hash(self.ctx, self.auth("bob\nforged::X:00:00:00", "DOM\r\n"), chal)
        lines = self.lines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("bob\\x0aforged"))
        smb._store_hash(self.ctx, self.auth("bob\nforged::X:00:00:00", "DOM\r\n"), b"\x02" * 8)
        self.assertEqual(len(self.lines()), 2)               # new challenge: a new line

    def test_size_cap(self):
        with mock.patch.object(smb, "NTLM_STORE_MAX", 1000):
            with self.assertLogs("flytrap.smb", "WARNING") as logs:
                for i in range(50):
                    smb._store_hash(self.ctx, self.auth(f"user{i}"), b"\x03" * 8)
        self.assertLess(os.path.getsize(self.path), 1000 + 400)
        self.assertLess(len(self.lines()), 50)
        self.assertEqual(len(logs.records), 1)               # warned once, not per hash


class TlsCountingTests(unittest.TestCase):
    """Connections to a TLS decoy are counted on accept, before any handshake, so clients that
    connect and never send a ClientHello still hit MAX_PER_SOURCE. The context has no certificate:
    no handshake is attempted, so none is needed."""

    def test_limit_applies_before_handshake(self):
        def listen_local(device, port, kind=socket.SOCK_STREAM):
            s = socket.socket(socket.AF_INET, kind)
            s.bind(("127.0.0.1", 0))
            s.listen(128)
            s.setblocking(False)
            return s

        hub = Hub()

        class Ctx:
            persona_name = "test"
            iface = Iface()
            svc = {"type": "https", "port": 0}
        Ctx.hub = hub

        async def run():
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            with mock.patch.object(base, "make_listen_socket", listen_local):
                server = await base.serve_tcp(Ctx(), lambda conn: asyncio.sleep(30), ssl_ctx)
            port = server.sockets[0].getsockname()[1]
            clients = []
            try:
                for _ in range(base.MAX_PER_SOURCE):
                    clients.append(await asyncio.open_connection("127.0.0.1", port))
                await asyncio.sleep(0.2)
                self.assertEqual(base._active_src.get("127.0.0.1"), base.MAX_PER_SOURCE)
                extra_r, extra_w = await asyncio.open_connection("127.0.0.1", port)
                clients.append((extra_r, extra_w))
                data = await asyncio.wait_for(extra_r.read(100), 3)   # closed promptly: EOF
                self.assertEqual(data, b"")
                self.assertTrue(any("limit" in e.detail.get("note", "") for e in hub.events))
            finally:
                for _, w in clients:
                    w.close()
                server.close()
                await server.wait_closed()
                for _ in range(30):                           # slots are released once clients go
                    if not base._active_src.get("127.0.0.1"):
                        break
                    await asyncio.sleep(0.1)
            self.assertFalse(base._active_src.get("127.0.0.1"))

        asyncio.run(run())


class HandlerErrorLogTests(unittest.TestCase):
    def test_one_line_per_source_per_minute(self):
        base._last_error_log.clear()
        with self.assertLogs("flytrap.services", "WARNING") as logs:
            for _ in range(20):
                base.log_handler_error("http", 80, "203.0.113.5", ValueError("bad\nline"))
            base.log_handler_error("http", 80, "203.0.113.6", KeyError("x"))
        self.assertEqual(len(logs.records), 2)
        self.assertNotIn("\n", logs.output[0])
        self.assertIsNone(logs.records[0].exc_info)
        base._last_error_log.clear()


class TlsHandshakeTests(unittest.TestCase):
    """1.2.4: TLS listeners count a connection first, then call start_tls. The ClientHello must
    not be read as plain text in between, or the handshake hangs until it times out."""

    def test_listener_reads_nothing_before_tls(self):
        calls = []

        class T:
            def pause_reading(self):
                calls.append("pause")

            def get_extra_info(self, name, default=None):
                return default

            def is_closing(self):
                return True

        async def run():
            loop = asyncio.get_running_loop()
            proto = base._PausedUntilTls(asyncio.StreamReader(loop=loop), lambda r, w: None, loop=loop)
            proto.connection_made(T())
        asyncio.run(run())
        self.assertEqual(calls, ["pause"])

    def test_handshake_when_clienthello_arrives_first(self):
        from flytrap import certs
        tmp = tempfile.mkdtemp()
        key, crt = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
        try:
            certs.make_self_signed("/CN=decoy.example.invalid", key, crt, 30, "test/nic1")
        except Exception as exc:     # no python3-cryptography and no openssl on this machine
            shutil.rmtree(tmp, ignore_errors=True)
            self.skipTest(f"cannot make a test certificate: {exc}")
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(crt, key)
        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE

        def listen_local(device, port, kind=socket.SOCK_STREAM):
            s = socket.socket(socket.AF_INET, kind)
            s.bind(("127.0.0.1", 0))
            s.listen(128)
            s.setblocking(False)
            return s

        class Ctx:
            persona_name = "test"
            iface = Iface()
            svc = {"type": "https", "port": 0}
        Ctx.hub = Hub()

        async def handler(conn):
            conn.writer.write(b"decoy")
            await conn.writer.drain()

        real_start_tls = asyncio.StreamWriter.start_tls

        async def late_start_tls(self, *a, **kw):
            await asyncio.sleep(0.3)      # the ClientHello is on the wire before TLS takes over
            return await real_start_tls(self, *a, **kw)

        async def run():
            with mock.patch.object(base, "make_listen_socket", listen_local), \
                    mock.patch.object(base, "HANDSHAKE_TIMEOUT", 3), \
                    mock.patch.object(asyncio.StreamWriter, "start_tls", late_start_tls):
                server = await base.serve_tcp(Ctx(), handler, server_ctx)
                port = server.sockets[0].getsockname()[1]
                try:
                    r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port, ssl=client_ctx), 5)
                    data = await asyncio.wait_for(r.read(100), 5)
                    w.close()
                finally:
                    server.close()
                    await server.wait_closed()
            return data

        try:
            self.assertEqual(asyncio.run(run()), b"decoy")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
