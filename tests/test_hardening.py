"""Hardening tests for 1.2.4: log budgets and disk guard, incident table cap, email caps, the
forged-address warning, the syslog TCP queue and config sanitising. Offline, no root.
"""
import asyncio
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "rootfs", "opt", "flytrap"))
sys.path.insert(0, HERE)

from flytrap import alerting, appliance  # noqa: E402
from flytrap.alerting import Aggregator, Incident, render  # noqa: E402
from flytrap.events import Event, Hub  # noqa: E402
from flytrap.syslogout import SyslogSender  # noqa: E402
from test_offline import FakeMailer, load_cfg  # noqa: E402

DECOY = "192.0.2.246"


async def _no_rdns(ip):
    return ""


class HubBudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_cfg(self.tmp)
        self.agg = Aggregator(self.cfg, FakeMailer())
        self.hub = Hub(self.cfg, self.agg)

    def tearDown(self):
        self.hub._jsonl.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def lines(self):
        with open(os.path.join(self.tmp, "events.jsonl"), encoding="utf-8") as fh:
            return fh.read().splitlines()

    def test_every_kind_is_budgeted(self):
        for i in range(500):
            self.hub.emit(Event("snmp", "10.0.0.5", dst_ip=DECOY, dst_port=161, proto="udp", service="snmp"))
        self.assertEqual(len(self.lines()), Hub.LOG_BUDGET_PER_MIN)
        self.assertEqual(self.hub.suppressed["10.0.0.5"], 500 - Hub.LOG_BUDGET_PER_MIN)

    def test_logins_have_their_own_larger_budget(self):
        for i in range(200):
            self.hub.emit(Event("syn", "10.0.0.6", dst_ip=DECOY, dst_port=i + 1))
        for i in range(10):
            self.hub.emit(Event("login", "10.0.0.6", dst_ip=DECOY, dst_port=21, service="ftp", username="u"))
        kinds = [ln for ln in self.lines() if '"login"' in ln]
        self.assertEqual(len(kinds), 10)   # a scan flood does not use up the login budget

    def test_budgets_are_pruned(self):
        for i in range(50):
            self.hub.emit(Event("syn", f"10.1.0.{i}", dst_ip=DECOY, dst_port=80))
        self.assertEqual(len(self.hub._budget), 50)
        later = time.time() + 300
        with mock.patch("flytrap.events.time.time", return_value=later):
            self.hub.emit(Event("syn", "10.2.0.1", dst_ip=DECOY, dst_port=80))
        self.assertEqual(set(self.hub._budget), {"10.2.0.1"})

    def test_disk_guard(self):
        class St:
            f_frsize = 4096
            f_bavail = 0

        def statvfs(free):
            st = St()
            st.f_bavail = free // 4096
            return lambda path: st

        with mock.patch("flytrap.events.os.statvfs", statvfs(Hub.MIN_FREE_BYTES - 4096)):
            self.hub._disk_checked = 0
            self.hub.emit(Event("syn", "10.0.0.7", dst_ip=DECOY, dst_port=80))
            self.hub.emit(Event("login", "10.0.0.7", dst_ip=DECOY, dst_port=21, service="ftp", username="u"))
        self.assertEqual(self.hub._disk_state, "critical-only")
        self.assertEqual(len(self.lines()), 1)
        self.assertIn('"login"', self.lines()[0])
        with mock.patch("flytrap.events.os.statvfs", statvfs(Hub.HARD_FREE_BYTES - 4096)):
            self.hub._disk_checked = 0
            self.hub.emit(Event("login", "10.0.0.8", dst_ip=DECOY, dst_port=21, service="ftp", username="u"))
        self.assertEqual(self.hub._disk_state, "full")
        self.assertEqual(len(self.lines()), 1)

    def test_snmp_oids_capped(self):
        ev = Event("snmp", "10.0.0.9", dst_ip=DECOY, dst_port=161, proto="udp", service="snmp")
        ev.detail["oids"] = ["1.3.6." + "1" * 500] * 50
        self.hub.emit(ev)
        self.assertEqual(len(ev.detail["oids"]), 10)
        self.assertTrue(all(len(o) <= 67 for o in ev.detail["oids"]))


class AggregatorCapTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_cfg(self.tmp)
        self.mailer = FakeMailer()
        self.agg = Aggregator(self.cfg, self.mailer)
        self.rdns = mock.patch.object(alerting, "reverse_dns", _no_rdns)
        self.rdns.start()

    def tearDown(self):
        self.rdns.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_table_full_keeps_logins(self):
        self.cfg.alerts.max_open_incidents = 3
        t0 = 1000.0
        for i in range(3):
            self.agg.add(Event("syn", f"10.3.0.{i}", dst_ip=DECOY, dst_port=80, ts=t0 + i))
        self.agg.add(Event("login", "10.3.1.1", dst_ip=DECOY, dst_port=21, service="ftp", username="u", ts=t0 + 5))
        self.assertIn("10.3.1.1", self.agg.incidents)
        self.assertNotIn("10.3.0.0", self.agg.incidents)       # stalest scan-only went
        self.assertEqual(len(self.agg.incidents), 3)
        # once every slot holds a login, a new scan-only source is turned away
        for i in range(2):
            self.agg.add(Event("login", f"10.3.2.{i}", dst_ip=DECOY, dst_port=21, service="ftp", username="u",
                               ts=t0 + 6))
        self.agg.add(Event("syn", "10.3.3.3", dst_ip=DECOY, dst_port=80, ts=t0 + 7))
        self.assertNotIn("10.3.3.3", self.agg.incidents)
        self.assertGreaterEqual(self.agg.dropped_sources, 2)

    def test_urgent_sent_first_under_cap(self):
        self.cfg.alerts.max_emails_per_hour = 1
        t0 = 1000.0
        for i in range(5):
            self.agg.add(Event("syn", f"10.4.0.{i}", dst_ip=DECOY, dst_port=80, ts=t0))
        self.agg.add(Event("login", "10.4.9.9", dst_ip=DECOY, dst_port=21, service="ftp", username="u", ts=t0 + 1))
        asyncio.run(self.agg.tick(now=t0 + 10 ** 4))
        self.assertEqual(len(self.mailer.sent), 1)
        self.assertIn("10.4.9.9", self.mailer.sent[0][0])

    def test_flush_keeps_caps(self):
        self.cfg.alerts.max_emails_per_hour = 2
        t0 = time.time()
        for i in range(6):
            self.agg.add(Event("connect", f"10.5.0.{i}", dst_ip=DECOY, dst_port=80, ts=t0))
        asyncio.run(self.agg.tick(flush=True))
        self.assertEqual(len(self.mailer.sent), 2)

    def test_daily_cap(self):
        self.cfg.alerts.max_emails_per_hour = 100
        self.cfg.alerts.max_emails_per_day = 3
        t0 = 100000.0
        for hour in range(5):
            now = t0 + hour * 3600
            self.agg.add(Event("connect", f"10.6.0.{hour}", dst_ip=DECOY, dst_port=80, ts=now))
            asyncio.run(self.agg.tick(now=now + 400))
        self.assertEqual(len(self.mailer.sent), 3)


class SpoofWordingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.cfg = load_cfg(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def verdict(self, *events):
        inc = Incident(src=events[0].src_ip, first=events[0].ts, last=events[-1].ts)
        for ev in events:
            inc.add(ev, self.cfg.alerts)
        return render(inc, self.cfg, lambda d, p, n: False, "", False, 0)[1]

    def test_udp_only_warns(self):
        text = self.verdict(Event("snmp", "10.7.0.1", dst_ip=DECOY, dst_port=161, proto="udp", service="snmp"))
        self.assertIn("forged", text)

    def test_syn_only_warns(self):
        text = self.verdict(Event("syn", "10.7.0.2", dst_ip=DECOY, dst_port=80))
        self.assertIn("forged", text)

    def test_tcp_session_does_not(self):
        text = self.verdict(Event("syn", "10.7.0.3", dst_ip=DECOY, dst_port=80),
                            Event("connect", "10.7.0.3", dst_ip=DECOY, dst_port=80))
        self.assertNotIn("forged", text)


class SyslogQueueTests(unittest.TestCase):
    def test_tcp_send_never_blocks(self):
        tmp = tempfile.mkdtemp()
        try:
            cfg = load_cfg(tmp)
            cfg.syslog.protocol = "tcp"
            cfg.syslog.port = 6514
            slow = mock.Mock(side_effect=lambda *a, **k: (time.sleep(2), (_ for _ in ()).throw(OSError("down")))[1])
            with mock.patch("flytrap.syslogout.socket.create_connection", slow):
                s = SyslogSender(cfg)
                t = time.monotonic()
                for i in range(SyslogSender.QUEUE_MAX + 50):
                    s.send(f"event {i}")
                self.assertLess(time.monotonic() - t, 1.0)
                self.assertGreaterEqual(s.dropped, 49)   # the worker holds one
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_udp_still_inline(self):
        tmp = tempfile.mkdtemp()
        try:
            cfg = load_cfg(tmp)
            cfg.syslog.protocol = "udp"
            rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rx.bind(("127.0.0.1", 0))
            rx.settimeout(2)
            cfg.syslog.host, cfg.syslog.port = "127.0.0.1", rx.getsockname()[1]
            SyslogSender(cfg).send("hello")
            self.assertIn(b"hello", rx.recv(2048))
            rx.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ConfigSanitiseTests(unittest.TestCase):
    def test_valid_ips(self):
        self.assertEqual(appliance.valid_ips(["192.0.2.1", "2001:db8::1", "x; flush ruleset", " 192.0.2.2 "]),
                         ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(appliance.valid_ips(["192.0.2.0/24", "192.0.2.9"], networks=True),
                         ["192.0.2.0/24", "192.0.2.9/32"])

    def nft(self, admin_ips, devices):
        cfg = {"management": {"interface": "nic1", "admin_ips": admin_ips}, "appliance": {}}
        return appliance.render_nftables(cfg, devices)

    def test_nft_injection_dropped(self):
        text = self.nft(["192.0.2.50/32", "1.2.3.4 }; flush ruleset; set x {"], {"nic1": "ens160"})
        self.assertIn("elements = { 192.0.2.50/32 }", text)
        self.assertEqual(text.count("flush ruleset"), 1)

    def test_admin_chain_fails_closed(self):
        ok = self.nft(["192.0.2.50/32"], {"nic1": "ens160"})
        self.assertIn('iifname != "ens160" drop', ok)
        for devices in ({}, {"nic1": 'ens160" accept'}):
            text = self.nft(["192.0.2.50/32"], devices)
            chain = text.split("chain admin_ssh {")[1].split("}")[0]
            self.assertTrue(chain.strip().startswith("drop"), chain)

    def test_networkd_values_checked(self):
        cfg = {"management": {"interface": "nic1"}, "appliance": {"hostname": "UPS\n[Network]\nDNS=1.1.1.1"},
               "interface": [{"name": "nic1", "persona": "apc-ups", "address": "dhcp",
                              "mac": "00:c0:b7:11:22:33\n[Link]"},
                             {"name": "nic2", "persona": "hp-laserjet", "address": "192.0.2.5/24",
                              "gateway": "192.0.2.1\nDNS=9.9.9.9", "mac": "00:c0:b7:11:22:34"}]}
        files = appliance.render_networkd(cfg, {"nic1": "ens160", "nic2": "ens192"})
        text = "".join(files.values())
        self.assertNotIn("\nDNS=", text)
        self.assertNotIn("\nHostname=", text)
        self.assertEqual(text.count("MACAddress="), 1)
        self.assertNotIn("Gateway=", text)

    def test_validate_warns(self):
        cfg = {"management": {"interface": "nic9", "admin_ips": ["2001:db8::/64"]},
               "appliance": {"dns_servers": ["dns.example"]},
               "interface": [{"name": "nic1", "persona": "apc-ups", "address": "dhcp", "mac": "bogus"}]}
        problems = appliance.validate(cfg, {"nic1": "ens160"}, True)
        self.assertTrue(any("mac" in p for p in problems))
        self.assertTrue(any("nic9" in p and "closed" in p for p in problems))
        self.assertTrue(any("admin_ips" in p and "IPv4" in p for p in problems))
        self.assertTrue(any("dns_servers" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
