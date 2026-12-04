"""Configuration loading.

/etc/flytrap/flytrap.toml is the single source of truth. flytrap-apply turns it into
network, firewall and sshd config and writes /etc/flytrap/runtime.json, which maps each
configured interface to the real Linux device name. The daemon reads both.
"""
from __future__ import annotations

import ipaddress
import re
import json
import os
import tomllib
from dataclasses import dataclass, field

DEFAULT_CONFIG = "/etc/flytrap/flytrap.toml"
DEFAULT_RUNTIME = "/etc/flytrap/runtime.json"


@dataclass
class Interface:
    name: str                 # logical name, e.g. "nic1" or "nic1.16"
    persona: str
    device: str = ""          # resolved Linux device, e.g. "ens160.16" (from runtime.json)
    address: str = "dhcp"     # "dhcp" or CIDR
    hostname: str = ""
    disable: list[str] = field(default_factory=list)
    label: str = ""           # free text shown in alerts, e.g. "VLAN 16 servers"
    domain: str = ""          # NetBIOS domain for this decoy; blank = appliance domain
    dns_domain: str = ""      # DNS domain for this decoy; blank = appliance dns_domain

    @property
    def ip(self) -> str | None:
        if self.address == "dhcp":
            return None
        return str(ipaddress.ip_interface(self.address).ip)


@dataclass
class Alerts:
    provider: str = "sendgrid"   # sendgrid | brevo | mailgun | postmark | resend | mailjet | ses
    recipients: list[str] = field(default_factory=list)
    sender: str = ""
    sender_name: str = ""        # default "Flytrap" or "Flytrap (<organisation>)"
    api_url: str = ""            # override the provider's endpoint (testing, proxies)
    region: str = ""             # mailgun: "eu" or "us"; ses: e.g. "eu-west-2"
    mailgun_domain: str = ""     # mailgun sending domain; default = sender's domain
    subject_prefix: str = "[FLYTRAP]"
    quiet_seconds: int = 45
    max_hold_seconds: int = 300
    cooldown_seconds: int = 3600
    login_followup_seconds: int = 300   # a login during cooldown is emailed this soon at the earliest
    max_emails_per_hour: int = 30
    max_emails_per_day: int = 200      # second cap, so a long flood cannot exhaust a mail API quota
    max_open_incidents: int = 5000     # sources tracked at once; scan-only ones are dropped first
    portscan_ports: int = 4
    portscan_window: int = 60
    alert_on_outbound_block: bool = True
    show_passwords: bool = True
    heartbeat: str = "Mon 09:00"        # weekly check-in email, UTC day and time; "off" = none


@dataclass
class Syslog:
    host: str = ""
    port: int = 514
    protocol: str = "udp"     # udp | tcp
    facility: int = 4         # auth / security


@dataclass
class Whitelist:
    sources: list[str] = field(default_factory=list)   # silenced on every service
    snmp: list[str] = field(default_factory=list)      # silenced for SNMP only (print servers, NMS)
    syslog: bool = True

    def nets(self):
        return [ipaddress.ip_network(s, strict=False) for s in self.sources]

    def snmp_nets(self):
        return [ipaddress.ip_network(s, strict=False) for s in self.snmp]


@dataclass
class Config:
    hostname: str = "flytrap"
    organisation: str = ""
    domain: str = "CORP"
    dns_domain: str = "corp.local"
    interfaces: list[Interface] = field(default_factory=list)
    alerts: Alerts = field(default_factory=Alerts)
    syslog: Syslog = field(default_factory=Syslog)
    whitelist: Whitelist = field(default_factory=Whitelist)
    admin_ips: list[str] = field(default_factory=list)
    admin_ssh_port: int = 22222
    ignore_udp_ports: list[int] = field(default_factory=lambda: [67, 68, 137, 138, 1900, 5353, 5355])
    infra_ips: list[str] = field(default_factory=list)   # DNS/NTP/syslog servers: never counted as probes
    state_dir: str = "/var/lib/flytrap"
    log_dir: str = "/var/log/flytrap"
    store_ntlm_hashes: bool = False
    snmp_communities: list[str] = field(default_factory=lambda: ["public"])
    ftp_allow_anonymous: bool | None = None  # None = persona default
    mail_key: str = ""

    def admin_nets(self):
        return [ipaddress.ip_network(s, strict=False) for s in self.admin_ips]


def _sub(cls, data: dict | None):
    data = data or {}
    known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
    return cls(**known)


def load(path: str = DEFAULT_CONFIG, runtime_path: str = DEFAULT_RUNTIME) -> Config:
    with open(path, "rb") as fh:
        raw = tomllib.load(fh)

    app = raw.get("appliance", {})
    mgmt = raw.get("management", {})
    org = str(app.get("organisation", "")).strip()
    cfg = Config(
        hostname=app.get("hostname", "flytrap"),
        organisation=org,
        domain=app.get("domain") or netbios_from(org) or "CORP",
        dns_domain=app.get("dns_domain") or dns_from(org) or "corp.local",
        alerts=_sub(Alerts, raw.get("alerts")),
        syslog=_sub(Syslog, raw.get("syslog")),
        whitelist=_sub(Whitelist, raw.get("whitelist")),
        admin_ips=mgmt.get("admin_ips", []),
        admin_ssh_port=int(mgmt.get("ssh_port", 22222)),
    )
    det = raw.get("detection", {})
    for k in ("ignore_udp_ports", "store_ntlm_hashes", "snmp_communities", "ftp_allow_anonymous"):
        if k in det:
            setattr(cfg, k, det[k])
    cfg.infra_ips = list(app.get("dns_servers", [])) + list(app.get("ntp_servers", []))
    if cfg.syslog.host:
        cfg.infra_ips.append(cfg.syslog.host)
    if "state_dir" in app:
        cfg.state_dir = app["state_dir"]
    if "log_dir" in app:
        cfg.log_dir = app["log_dir"]

    runtime = {}
    if runtime_path and os.path.exists(runtime_path):
        with open(runtime_path, encoding="utf-8") as fh:
            runtime = json.load(fh)

    for item in raw.get("interface", []):
        iface = _sub(Interface, item)
        iface.device = runtime.get("devices", {}).get(iface.name, item.get("device", ""))
        if not iface.hostname:
            iface.hostname = cfg.hostname
        cfg.interfaces.append(iface)

    if not cfg.alerts.sender_name:
        cfg.alerts.sender_name = f"Flytrap ({org})" if org else "Flytrap"
    cfg.mail_key = _read_key()
    return cfg


def netbios_from(org: str) -> str:
    """'Acme Widgets Ltd' -> 'ACMEWIDGETS' (NetBIOS: 15 chars, letters/digits)."""
    words = [w for w in re.split(r"[^A-Za-z0-9]+", org) if w and w.lower() not in ("ltd", "limited", "plc", "inc", "llc", "gmbh", "the")]
    return "".join(words).upper()[:15]


def dns_from(org: str) -> str:
    """'Acme Widgets Ltd' -> 'acmewidgets.local'"""
    nb = netbios_from(org)
    return f"{nb.lower()}.local" if nb else ""


def _read_key() -> str:
    """systemd LoadCredential puts the key in $CREDENTIALS_DIRECTORY; tests may use an env var."""
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir:
        p = os.path.join(cred_dir, "mail_key")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                return fh.read().strip()
    env = os.environ.get("FLYTRAP_MAIL_KEY", "").strip()
    if env:
        return env
    try:  # root running --check / --test-email directly
        with open("/etc/flytrap/mail.key", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""
