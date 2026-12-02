"""Event model and the hub every decoy reports into.

The hub enriches events with persona and interface, writes them to the local JSONL log and
syslog (rate limited per source), and hands them to the aggregator, which decides on email.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import time
from collections import defaultdict
from dataclasses import asdict, dataclass, field

log = logging.getLogger("flytrap.events")

# kinds, roughly in order of severity
KINDS = ("syn", "udp", "connect", "data", "http", "snmp", "login", "exploit", "portscan", "outbound_blocked")


@dataclass
class Event:
    kind: str
    src_ip: str
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    proto: str = "tcp"
    service: str = ""
    persona: str = ""
    iface: str = ""
    username: str | None = None
    password: str | None = None
    detail: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def to_json(self) -> str:
        d = asdict(self)
        d["ts_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.ts))
        return json.dumps(d, default=str, ensure_ascii=True)


def clean(value, limit: int = 200) -> str:
    """Attacker-controlled text: drop control characters and cap length."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "backslashreplace")
    s = "".join(ch if (ch.isprintable() or ch == " ") else f"\\x{ord(ch):02x}" for ch in str(value))
    return s if len(s) <= limit else s[:limit] + "..."


class Hub:
    LOG_BUDGET_PER_MIN = 60   # per source: JSONL/syslog lines beyond this are counted, not written

    def __init__(self, cfg, aggregator, syslog_sender=None):
        self.cfg = cfg
        self.aggregator = aggregator
        self.syslog = syslog_sender
        self.white = cfg.whitelist.nets()
        self.white_snmp = cfg.whitelist.snmp_nets()
        self.admin = cfg.admin_nets()
        self.infra = {ip for ip in cfg.infra_ips}
        self.addr_map: dict[str, object] = {}     # local ip -> Interface
        self.dev_map: dict[str, object] = {i.device: i for i in cfg.interfaces if i.device}
        for i in cfg.interfaces:
            if i.ip:
                self.addr_map[i.ip] = i
        self._budget = defaultdict(lambda: [0.0, 0])  # src -> [window_start, count]
        self.suppressed = defaultdict(int)
        os.makedirs(cfg.log_dir, exist_ok=True)
        self._jsonl = open(os.path.join(cfg.log_dir, "events.jsonl"), "a", encoding="utf-8", buffering=1)

    # -- lookups ---------------------------------------------------------------------------
    def iface_for(self, dst_ip: str = "", device: str = ""):
        if device and device in self.dev_map:
            return self.dev_map[device]
        return self.addr_map.get(dst_ip)

    def learn_address(self, ip: str, device: str):
        iface = self.dev_map.get(device)
        if iface is not None:
            self.addr_map[ip] = iface

    def is_whitelisted(self, ip: str, ev: Event | None = None) -> bool:
        """Whitelisted on every service, or (for an SNMP event or a UDP/161 probe) SNMP-only."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(a in n for n in self.white):
            return True
        if ev is not None and self.white_snmp and (
                ev.kind == "snmp" or (ev.kind == "udp" and ev.dst_port == 161)):
            return any(a in n for n in self.white_snmp)
        return False

    def is_admin_mgmt(self, ip: str, dport: int) -> bool:
        if dport != self.cfg.admin_ssh_port:
            return False
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.admin)

    # -- intake ----------------------------------------------------------------------------
    def emit(self, ev: Event, device: str = ""):
        if ev.src_ip in self.infra and ev.kind == "udp":
            return   # stray DNS/NTP/syslog replies; a SYN from these servers still alerts
        if self.is_admin_mgmt(ev.src_ip, ev.dst_port):
            return
        iface = self.iface_for(ev.dst_ip, device)
        if iface is not None:
            ev.persona = ev.persona or iface.persona
            ev.iface = ev.iface or (iface.label or iface.name)
        ev.username = None if ev.username is None else clean(ev.username, 128)
        ev.password = None if ev.password is None else clean(ev.password, 128)

        white = self.is_whitelisted(ev.src_ip, ev)
        if white:
            ev.detail["whitelisted"] = True
        if not white or self.cfg.whitelist.syslog:
            self._record(ev)
        if not white:
            self.aggregator.add(ev)

    def _record(self, ev: Event):
        now = time.time()
        b = self._budget[ev.src_ip]
        if now - b[0] > 60:
            b[0], b[1] = now, 0
        b[1] += 1
        # credentials and SNMP are always written; raw SYN/UDP noise is budgeted
        if b[1] > self.LOG_BUDGET_PER_MIN and ev.kind in ("syn", "udp", "connect", "data", "http"):
            self.suppressed[ev.src_ip] += 1
            return
        line = ev.to_json()
        try:
            self._jsonl.write(line + "\n")
        except OSError as exc:
            log.warning("jsonl write failed: %s", exc)
        if self.syslog:
            self.syslog.send(line, severity=4 if ev.kind in ("syn", "udp", "connect") else 2)
        log.info("%s %s:%s -> %s:%s/%s %s %s", ev.kind, ev.src_ip, ev.src_port, ev.dst_ip,
                 ev.dst_port, ev.proto, ev.service, ev.username or "")

    def record_summary(self, summary: dict):
        """Called by the aggregator when it closes an incident window."""
        line = json.dumps({"kind": "incident_summary", **summary}, default=str)
        try:
            self._jsonl.write(line + "\n")
        except OSError:
            pass
        if self.syslog:
            self.syslog.send(line, severity=1)
