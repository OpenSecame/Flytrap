"""Appliance configuration (runs as root).

  flytrap-firstboot  : on every boot. If /etc/flytrap/flytrap.toml is missing (or
                        /etc/flytrap/reconfigure exists) build it from, in order: a CD-ROM
                        carrying flytrap.toml, the vApp/OVF environment, or guestinfo.flytrap.*
                        keys. Then apply.
  flytrap-apply      : render networkd, nftables, sshd, timesyncd, apt and runtime files from
                        the TOML and restart what changed.

--root lets tests render into a scratch directory without touching the system.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET

ROOT = "/"
ETC = "etc/flytrap"
PERSONAS = ("hp-laserjet", "apc-ups", "vcenter", "linux-server", "windows-server",
            "zyxel-usg", "unifi-controller", "dell-idrac", "hpe-ilo", "cisco-switch", "juniper-srx", "synology-nas",
            "mitel-micollab", "mitel-mbg", "citrix-netscaler", "cisco-cucm", "veeam-backup", "fortigate",
            "paloalto-globalprotect", "sonicwall", "exchange-owa")
OVF_NS = "{http://schemas.dmtf.org/ovf/environment/1}"
PROP_KEYS = ("hostname", "persona", "ip", "gateway", "mac", "vlan", "extra_interfaces", "dns", "ntp",
             "domain", "dns_domain", "mgmt", "admin_ips", "admin_ssh_port", "admin_ssh_key",
             "admin_password_hash", "organisation", "mail_provider", "alert_to", "alert_from", "mail_api_key",
             "mail_region", "syslog", "whitelist", "whitelist_snmp",
             "apt_proxy", "snmp_communities", "reboot_time")


def p(*parts) -> str:
    return os.path.join(ROOT, *parts)


def sh(*cmd, check=False, quiet=True):
    if ROOT != "/":
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return subprocess.run(cmd, check=check, text=True,
                          stdout=subprocess.PIPE if quiet else None, stderr=subprocess.PIPE if quiet else None)


def write(path: str, content: str, mode: int = 0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,62})$")


def valid_ips(items, networks: bool = False) -> list[str]:
    """Only well-formed IPv4 addresses (or networks) reach the nftables sets, so a config value can
    never smuggle nftables syntax in."""
    out = []
    for item in items or []:
        try:
            text = str(item).strip()
            v = ipaddress.ip_network(text, strict=False) if networks else ipaddress.ip_address(text)
        except ValueError:
            continue
        if v.version == 4:
            out.append(str(v))
    return out


def csv(value: str) -> list[str]:
    return [x.strip() for x in re.split(r"[,\s]+", value or "") if x.strip()]


# ===================================================================== config sources

def rpctool(key: str) -> str | None:
    if not shutil.which("vmware-rpctool"):
        return None
    r = subprocess.run(["vmware-rpctool", f"info-get {key}"], text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None


def props_from_ovf_xml(xml_text: str) -> dict:
    props = {}
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
        raise ET.ParseError("OVF environment with DTD/entities rejected")
    root = ET.fromstring(xml_text)
    for prop in root.iter(f"{OVF_NS}Property"):
        k = prop.get(f"{OVF_NS}key", "")
        if k.startswith("flytrap."):
            props[k[len("flytrap."):]] = prop.get(f"{OVF_NS}value", "")
    return props


def props_from_vmware() -> tuple[dict, str]:
    xml_text = rpctool("guestinfo.ovfEnv")
    if xml_text:
        try:
            return props_from_ovf_xml(xml_text), "OVF environment"
        except ET.ParseError:
            pass
    props = {}
    for k in PROP_KEYS:
        v = rpctool(f"guestinfo.flytrap.{k}")
        if v is not None:
            props[k] = v
    return props, ("guestinfo.flytrap.* keys" if props else "")


def config_from_cdrom() -> tuple[str | None, str | None]:
    """Look for flytrap.toml (+ optional mail.key) on any attached ISO.

    Optical drives can attach a moment after this unit starts, so keep trying for up to
    20 s while a drive exists (5 s when none has appeared)."""
    if ROOT != "/":
        return None, None
    import glob
    import time
    start = time.time()
    while True:
        r = subprocess.run(["blkid", "-c", "/dev/null", "-t", "TYPE=iso9660", "-o", "device"], text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        drives = sorted(glob.glob("/dev/sr*"))
        for dev in dict.fromkeys(r.stdout.split() + drives):
            text, key = _read_cd(dev)
            if text:
                return text, key
        waited = time.time() - start
        if waited > 20 or (not drives and waited > 5):
            return None, None
        time.sleep(1)


def _read_cd(dev: str) -> tuple[str | None, str | None]:
    mnt = "/run/flytrap-cd"
    os.makedirs(mnt, exist_ok=True)
    if subprocess.run(["mount", "-t", "iso9660", "-o", "ro", dev, mnt],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        return None, None
    try:
        # plain ISO 9660 (no Rock Ridge/Joliet) truncates names to 8.3: FLYTRAP.TOM, MAIL.KEY
        names = {n.lower().split(";")[0]: n for n in os.listdir(mnt)}
        cfg_name = next((names[n] for n in names if n.startswith("flytrap.tom")), None)
        if cfg_name is None:
            return None, None
        cfg = os.path.join(mnt, cfg_name)
        key = None
        kp = os.path.join(mnt, names.get("mail.key", "mail.key"))
        if os.path.exists(kp):
            with open(kp, encoding="utf-8") as fh:
                key = fh.read().strip()
        with open(cfg, encoding="utf-8") as fh:
            return fh.read(), key
    finally:
        subprocess.run(["umount", mnt], stderr=subprocess.DEVNULL)


# ===================================================================== props -> TOML

def toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, list):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    return json.dumps(str(v))


def to_toml(doc: dict) -> str:
    out = ["# Generated by flytrap-firstboot. Edit and run flytrap-apply to change.", ""]
    for section, body in doc.items():
        if isinstance(body, list):
            for item in body:
                out.append(f"[[{section}]]")
                out += [f"{k} = {toml_value(v)}" for k, v in item.items()]
                out.append("")
        else:
            out.append(f"[{section}]")
            out += [f"{k} = {toml_value(v)}" for k, v in body.items()]
            out.append("")
    return "\n".join(out)


def props_to_doc(props: dict) -> dict:
    g = lambda k, d="": (props.get(k) or d).strip()
    persona = g("persona", "linux-server")
    vlan = int(g("vlan", "0") or 0)
    primary = {"name": "nic1" if not vlan else f"nic1.{vlan}", "persona": persona,
               "address": g("ip", "dhcp"), "gateway": g("gateway"), "mac": g("mac"), "hostname": g("hostname")}
    ifaces = [primary]
    for spec in [s for s in g("extra_interfaces").split(";") if s.strip()]:
        f = [x.strip() for x in spec.split(",")] + [""] * 6
        ifaces.append({"name": f[0], "persona": f[1], "address": f[2] or "dhcp", "gateway": f[3],
                       "hostname": f[4], "mac": f[5]})

    mgmt = {"interface": primary["name"], "admin_ips": csv(g("admin_ips")),
            "ssh_port": int(g("admin_ssh_port", "22222") or 22222),
            "ssh_authorized_keys": [k.strip() for k in g("admin_ssh_key").split("\n") if k.strip()]}
    m = g("mgmt", "shared")
    if m and m != "shared":
        f = [x.strip() for x in m.split(":")] + ["", ""]
        mgmt.update({"interface": f[0], "address": f[1] or "dhcp", "gateway": f[2]})
    if g("admin_password_hash"):
        mgmt["console_password_hash"] = g("admin_password_hash")

    syslog = {}
    s = g("syslog")
    if s:
        mm = re.match(r"^(?:(udp|tcp)://)?([^:/]+)(?::(\d+))?$", s)
        if mm:
            syslog = {"host": mm.group(2), "port": int(mm.group(3) or 514), "protocol": mm.group(1) or "udp"}

    doc = {
        "appliance": {"hostname": g("hostname", "flytrap"), "organisation": g("organisation"),
                      # blank domain / dns_domain = derived from organisation (or CORP / corp.local)
                      **({"domain": g("domain")} if g("domain") else {}),
                      **({"dns_domain": g("dns_domain")} if g("dns_domain") else {}),
                      "dns_servers": csv(g("dns")),
                      "ntp_servers": csv(g("ntp")), "apt_proxy": g("apt_proxy"),
                      "reboot_time": g("reboot_time", "03:30")},
        "management": mgmt,
        "alerts": {"provider": g("mail_provider", "sendgrid"), "recipients": csv(g("alert_to")),
                   "sender": g("alert_from"), **({"region": g("mail_region")} if g("mail_region") else {})},
        "syslog": syslog or {"host": ""},
        "whitelist": {"sources": csv(g("whitelist")), "snmp": csv(g("whitelist_snmp")), "syslog": True},
        "detection": {"snmp_communities": csv(g("snmp_communities", "public"))},
        "interface": ifaces,
    }
    return doc


# Where each property lands in flytrap.toml. The interface properties (persona, ip, gateway, mac,
# vlan, extra_interfaces, mgmt) shape the [[interface]] list and the management interface as a
# whole, so they are not carried over piecemeal.
PROP_PATHS = {
    "hostname": [("appliance", "hostname")], "dns": [("appliance", "dns_servers")],
    "ntp": [("appliance", "ntp_servers")], "domain": [("appliance", "domain")],
    "dns_domain": [("appliance", "dns_domain")], "organisation": [("appliance", "organisation")],
    "apt_proxy": [("appliance", "apt_proxy")], "reboot_time": [("appliance", "reboot_time")],
    "admin_ips": [("management", "admin_ips")], "admin_ssh_port": [("management", "ssh_port")],
    "admin_ssh_key": [("management", "ssh_authorized_keys")],
    "admin_password_hash": [("management", "console_password_hash")],
    "mail_provider": [("alerts", "provider")], "alert_to": [("alerts", "recipients")],
    "alert_from": [("alerts", "sender")], "mail_region": [("alerts", "region")],
    "syslog": [("syslog", "host"), ("syslog", "port"), ("syslog", "protocol")],
    "whitelist": [("whitelist", "sources")], "whitelist_snmp": [("whitelist", "snmp")],
    "snmp_communities": [("detection", "snmp_communities")],
}
IFACE_PROP_KEYS = {"name", "persona", "address", "gateway", "hostname", "mac"}
MGMT_IFACE_KEYS = {"interface", "address", "gateway"}


def keep_previous(doc: dict, props: dict, old: dict) -> list[str]:
    """A reset rebuilds flytrap.toml from the VM's properties. Keep what the properties cannot say:
    settings whose property this VM does not have (an appliance deployed from an older OVA lacks the
    newer ones, such as whitelist_snmp) and settings no property covers (match_mac, labels, alert
    timings). A property that exists always wins, even when blank. -> the dotted names kept."""
    kept = []
    owned = {path for paths in PROP_PATHS.values() for path in paths}
    plain = lambda v: not isinstance(v, dict) and not (isinstance(v, list) and any(isinstance(x, dict) for x in v))
    old = {s: ({k: v for k, v in b.items() if plain(v)} if isinstance(b, dict) else b) for s, b in old.items()}
    old["interface"] = [{k: v for k, v in i.items() if plain(v)}
                        for i in old.get("interface", []) if isinstance(i, dict)]
    for prop, paths in PROP_PATHS.items():
        if prop in props:
            continue
        for sec, key in paths:
            if isinstance(old.get(sec), dict) and key in old[sec]:
                if doc.setdefault(sec, {}).get(key) != old[sec][key]:
                    doc[sec][key] = old[sec][key]
                    kept.append(f"{sec}.{key}")
    for sec, body in old.items():
        if not isinstance(body, dict):
            continue
        for key, val in body.items():
            if (sec, key) in owned or (sec == "management" and key in MGMT_IFACE_KEYS):
                continue
            if key not in doc.setdefault(sec, {}):
                doc[sec][key] = val
                kept.append(f"{sec}.{key}")
    old_ifaces = {i.get("name"): i for i in old.get("interface", []) if isinstance(i, dict)}
    for iface in doc.get("interface", []):
        for key, val in old_ifaces.get(iface["name"], {}).items():
            if key not in IFACE_PROP_KEYS and key not in iface:
                iface[key] = val
                kept.append(f"{iface['name']}.{key}")
    return kept


# ===================================================================== NIC discovery

def physical_nics() -> list[tuple[str, str, str]]:
    """[(name, pci_path, mac)] sorted by PCI address = vSphere adapter order for <= 4 vmxnet3 NICs."""
    base = p("sys/class/net")
    out = []
    if not os.path.isdir(base):
        return out
    for name in os.listdir(base):
        dev = os.path.join(base, name, "device")
        if name == "lo" or not os.path.exists(dev) or "." in name:
            continue
        pci = os.path.realpath(dev)
        try:
            mac = open(os.path.join(base, name, "address")).read().strip()
        except OSError:
            mac = ""
        out.append((name, pci, mac))
    return sorted(out, key=lambda t: t[1])


def resolve_devices(cfg: dict, nics=None, pins=None) -> dict:
    """Map logical names (nic1, nic2.40, ens192) to devices.

    nicN means the Nth adapter, but adding an adapter can change the PCI order, which would move
    decoys onto other networks. So the first time nicN is resolved its MAC goes into `pins`
    ({"nic2": "00:50:56:..."}, saved by apply), and from then on nicN follows that MAC. An explicit
    match_mac always wins. A pin whose MAC is gone (a replaced adapter or a clone) falls back to
    the adapter order and is pinned afresh."""
    nics = physical_nics() if nics is None else nics
    pins = {} if pins is None else pins
    by_mac = {mac.lower(): name for name, _, mac in nics if mac}
    mac_of = {name: mac.lower() for name, _, mac in nics}
    ordered = [n for n, _, _ in nics]
    ifaces = cfg.get("interface", [])
    names = {i["name"] for i in ifaces} | {cfg.get("management", {}).get("interface", "nic1")}
    explicit = {i["name"]: i["match_mac"].lower() for i in ifaces if i.get("match_mac")}

    claimed = {by_mac[m] for m in explicit.values() if m in by_mac}
    parents = sorted({n.partition(".")[0] for n in names if n not in explicit},
                     key=lambda s: (len(s), s))
    positional = [n for n in parents if n.startswith("nic") and n[3:].isdigit() and n not in explicit]
    parent_dev: dict[str, str] = {}
    for n in positional:              # pinned first, so a new nicN cannot take a pinned adapter
        dev = by_mac.get(pins.get(n, "").lower())
        if dev and dev not in claimed:
            parent_dev[n] = dev
            claimed.add(dev)
    for n in positional:
        if n in parent_dev:
            continue
        idx = int(n[3:]) - 1
        dev = ordered[idx] if 0 <= idx < len(ordered) else None
        if dev in claimed:
            dev = next((d for d in ordered if d not in claimed), None)
        if dev:
            parent_dev[n] = dev
            claimed.add(dev)
            if mac_of.get(dev):
                pins[n] = mac_of[dev]

    devices = {}
    for lname in sorted(names):
        parent, _, vlan = lname.partition(".")
        if lname in explicit:
            dev = by_mac.get(explicit[lname])
        elif parent in explicit:          # nic2.30 rides on an explicitly matched nic2
            dev = by_mac.get(explicit[parent])
        elif parent in parent_dev:
            dev = parent_dev[parent]
        elif parent.startswith("nic") and parent[3:].isdigit():
            dev = None                # more nicN than adapters
        else:
            dev = parent if IFNAME_RE.match(parent) else None   # literal device name
        if dev:
            devices[lname] = f"{dev}.{vlan}" if vlan else dev
    return devices


def load_pins() -> dict:
    try:
        with open(p(ETC, "nicmap.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}
    except (OSError, ValueError, AttributeError):
        return {}


def save_pins(pins: dict) -> None:
    write(p(ETC, "nicmap.json"), json.dumps(pins, indent=2, sort_keys=True) + "\n", 0o640)


# ===================================================================== renderers

def render_networkd(cfg: dict, devices: dict) -> dict[str, str]:
    files = {}
    mgmt = cfg.get("management", {})
    mgmt_name = mgmt.get("interface", "nic1")
    entries = [dict(i) for i in cfg.get("interface", [])]
    if mgmt_name not in {i["name"] for i in entries}:
        entries.append({"name": mgmt_name, "address": mgmt.get("address", "dhcp"),
                        "gateway": mgmt.get("gateway", ""), "mac": "", "persona": None})
    hostname = cfg.get("appliance", {}).get("hostname", "flytrap")
    parents: dict[str, dict] = {}
    table = 100
    for e in entries:
        dev = devices.get(e["name"])
        if not dev:
            continue
        parent, _, vlan = dev.partition(".")
        par = parents.setdefault(parent, {"vlans": [], "untagged": None})
        if vlan:
            par["vlans"].append(dev)
            netdev = f"[NetDev]\nName={dev}\nKind=vlan\n"
            if MAC_RE.match(e.get("mac") or ""):
                netdev += f"MACAddress={e['mac']}\n"
            netdev += f"\n[VLAN]\nId={vlan}\n"
            files[f"10-hp-{dev}.netdev"] = netdev
        else:
            par["untagged"] = e
        is_mgmt = e["name"] == mgmt_name
        table += 1
        body = network_body(e, dev, is_mgmt, table, hostname)
        if vlan:
            files[f"30-hp-{dev}.network"] = f"[Match]\nName={dev}\n\n" + body
        else:
            par["body"] = body
    for parent, par in parents.items():
        txt = f"[Match]\nName={parent}\n\n"
        if par["untagged"] and MAC_RE.match(par["untagged"].get("mac") or ""):
            txt += f"[Link]\nMACAddress={par['untagged']['mac']}\n\n"
        if par.get("body"):
            body = par["body"]
            if par["vlans"]:
                body = body.replace("[Network]\n", "[Network]\n" + "".join(f"VLAN={v}\n" for v in par["vlans"]), 1)
            txt += body
        else:
            txt += ("[Network]\n" + "".join(f"VLAN={v}\n" for v in par["vlans"]) +
                    "LinkLocalAddressing=no\nIPv6AcceptRA=no\nLLMNR=no\nMulticastDNS=no\n")
        files[f"20-hp-{parent}.network"] = txt
    return files


def network_body(e: dict, dev: str, is_mgmt: bool, table: int, hostname: str) -> str:
    lines = ["[Network]", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "LLMNR=no", "MulticastDNS=no"]
    addr = (e.get("address") or "dhcp").strip()
    # everything written below is a parsed address or a checked name: a newline in a config value
    # must not be able to add networkd settings
    gw = valid_ips([e.get("gateway") or ""])
    gw = gw[0] if gw else ""
    extra = []
    if addr == "dhcp":
        lines.append("DHCP=ipv4")
        name = e.get("hostname") or hostname
        extra += ["", "[DHCPv4]", "UseDNS=no", "UseNTP=no", "UseHostname=no"]
        if HOSTNAME_RE.match(name or ""):
            extra.append(f"Hostname={name}")
        if not is_mgmt:
            extra += [f"RouteTable={table}", "", "[RoutingPolicyRule]", f"OutgoingInterface={dev}",
                      f"Table={table}", f"Priority={table}"]
    else:
        iface = ipaddress.ip_interface(addr)
        lines.append(f"Address={iface.with_prefixlen}")
        if gw and is_mgmt:
            extra += ["", "[Route]", f"Gateway={gw}"]
        elif not is_mgmt:
            # replies from this decoy leave by this interface, whatever the main table says
            extra += ["", "[Route]", f"Destination={iface.network}", "Scope=link", f"Table={table}"]
            if gw:
                extra += ["", "[Route]", f"Gateway={gw}", f"Table={table}"]
            extra += ["", "[RoutingPolicyRule]", f"From={iface.ip}/32", f"Table={table}", f"Priority={table}",
                      "", "[RoutingPolicyRule]", f"OutgoingInterface={dev}", f"Table={table}",
                      f"Priority={table + 100}"]
    return "\n".join(lines + extra) + "\n"


def render_nftables(cfg: dict, devices: dict) -> str:
    app = cfg.get("appliance", {})
    mgmt = cfg.get("management", {})
    sysl = cfg.get("syslog", {})
    mgmt_dev = devices.get(mgmt.get("interface", "nic1"), "")
    port = int(mgmt.get("ssh_port", 22222))

    def ipset(name, items, flags=""):
        ips = valid_ips(items, networks=bool(flags))
        el = f" elements = {{ {', '.join(ips)} }};" if ips else ""
        fl = f" flags {flags};" if flags else ""
        return f"\tset {name} {{ type ipv4_addr;{fl}{el} }}\n"

    proxy_rule = ""
    proxy = app.get("apt_proxy", "")
    m = re.match(r"^https?://([\d.]+):(\d+)", proxy or "")
    if m:
        proxy_rule = f'\t\tmeta skuid "_apt" ip daddr {m.group(1)} tcp dport {m.group(2)} accept\n'
    syslog_rule = ""
    if sysl.get("host"):
        proto = "tcp" if sysl.get("protocol", "udp") == "tcp" else "udp"
        syslog_rule = f"\t\tip daddr @syslog4 {proto} dport {int(sysl.get('port', 514))} accept\n"

    return (
        "#!/usr/sbin/nft -f\n# Generated by flytrap-apply. Do not edit: change flytrap.toml instead.\n"
        "flush ruleset\n\ntable inet flytrap {\n"
        + ipset("admin4", mgmt.get("admin_ips", []), "interval")
        + ipset("dns4", app.get("dns_servers", []))
        + ipset("ntp4", app.get("ntp_servers", []))
        + ipset("syslog4", [sysl.get("host", "")])
        + "\tset mailapi4 { type ipv4_addr; flags timeout; }\n"
        + "\tset apt4 { type ipv4_addr; flags timeout; }\n\n"
        "\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n"
        "\t\tiif \"lo\" accept\n\t\tmeta nfproto ipv6 drop\n"
        f"\t\ttcp dport {port} jump admin_ssh\n\t}}\n\n"
        "\tchain admin_ssh {\n"
        # no management adapter found: fail closed instead of leaving out the interface check
        + (f"\t\tiifname != \"{mgmt_dev}\" drop\n" if mgmt_dev and IFNAME_RE.match(mgmt_dev) else "\t\tdrop\n")
        + "\t\tip saddr @admin4 accept\n\t\tdrop\n\t}\n\n"
        "\tchain output {\n\t\ttype filter hook output priority filter; policy drop;\n"
        "\t\toif \"lo\" accept\n\t\tmeta nfproto ipv6 drop\n"
        "\t\tct state established,related accept\n"
        "\t\ttcp flags & rst == rst accept\n"
        "\t\ticmp type { destination-unreachable, echo-reply, time-exceeded } accept\n"
        "\t\tudp sport 68 udp dport 67 accept\n"
        "\t\tip daddr @dns4 udp dport 53 accept\n\t\tip daddr @dns4 tcp dport 53 accept\n"
        "\t\tip daddr @ntp4 udp dport 123 accept\n"
        + syslog_rule
        + "\t\tmeta skuid { \"flytrap\", \"root\" } ip daddr @mailapi4 tcp dport 443 accept\n"
        + "\t\tmeta skuid \"_apt\" ip daddr @apt4 tcp dport { 80, 443 } accept\n"
        + proxy_rule
        + "\t\tlimit rate 6/minute log prefix \"FT-OUT-DROP \" flags skuid\n\t\tdrop\n\t}\n\n"
        "\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n"
    )


def render_sshd(cfg: dict) -> str:
    port = int(cfg.get("management", {}).get("ssh_port", 22222))
    return (f"# Generated by flytrap-apply: admin SSH only (decoy SSH is a separate process)\n"
            f"Port {port}\nAddressFamily inet\nPermitRootLogin no\nAllowUsers ftadmin\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
            "AuthenticationMethods publickey\nAllowTcpForwarding no\nAllowStreamLocalForwarding no\n"
            "AllowAgentForwarding no\nX11Forwarding no\nPermitTunnel no\nGatewayPorts no\n"
            "PermitUserEnvironment no\nMaxAuthTries 3\nLoginGraceTime 30\nClientAliveInterval 300\n"
            "ClientAliveCountMax 2\nMaxSessions 2\nLogLevel VERBOSE\nDebianBanner no\n"
            "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org\n"
            "Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com\n"
            "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com\n"
            "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256\n")


def render_allow_hosts(cfg: dict) -> str:
    from .config import Alerts, _sub
    from .mailers import api_host
    host = api_host(_sub(Alerts, cfg.get("alerts")))
    lines = [f"mailapi4 {host}"] if host else []
    if not cfg.get("appliance", {}).get("apt_proxy"):
        lines += ["apt4 deb.debian.org", "apt4 security.debian.org"]
    return "\n".join(lines) + "\n"


def render_apt(cfg: dict) -> dict[str, str]:
    app = cfg.get("appliance", {})
    # Its timed reboot needs logind and D-Bus, which are not on the image: flytrap-reboot.timer does it.
    files = {"etc/apt/apt.conf.d/52flytrap-unattended": (
        'Unattended-Upgrade::Automatic-Reboot "false";\n'
        'Unattended-Upgrade::Remove-Unused-Dependencies "true";\n'
        'Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=${distro_codename},label=Debian-Security";'
        ' "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";'
        ' "origin=Debian,codename=${distro_codename}-updates"; };\n')}
    proxy = app.get("apt_proxy", "")
    files["etc/apt/apt.conf.d/51flytrap-proxy"] = (f'Acquire::http::Proxy "{proxy}";\nAcquire::https::Proxy "{proxy}";\n'
                                                     if proxy else "// no proxy\n")
    return files


def render_issue(cfg: dict, devices: dict, problems: list[str]) -> str:
    lines = ["Flytrap appliance  \\n", ""]
    for i in cfg.get("interface", []):
        dev = devices.get(i["name"], "?")
        addr = i.get("address", "dhcp")
        if addr == "dhcp" and dev != "?":
            addr = f"dhcp \\4{{{dev}}}"      # agetty prints the interface's current IPv4 here
        lines.append(f"  {i['name']:<9} {dev:<12} {addr:<18} {i['persona']}")
    mg = cfg.get("management", {})
    lines.append(f"  admin ssh: {devices.get(mg.get('interface', 'nic1'), '?')} port {mg.get('ssh_port', 22222)} "
                 f"from {', '.join(mg.get('admin_ips', [])) or 'NOBODY (admin_ips empty)'}")
    lines += [f"  ! {x}" for x in problems]
    return "\n".join(lines) + "\n\n"


def validate(cfg: dict, devices: dict, key_present: bool) -> list[str]:
    problems = []
    names = [i["name"] for i in cfg.get("interface", [])]
    if not names:
        problems.append("no decoy interfaces configured")
    for i in cfg.get("interface", []):
        if i.get("persona") not in PERSONAS:
            problems.append(f"{i['name']}: unknown persona {i.get('persona')!r}")
        if i["name"] not in devices:
            problems.append(f"{i['name']}: no matching network adapter")
        a = i.get("address", "dhcp")
        if a != "dhcp":
            try:
                net = ipaddress.ip_interface(a).network
            except ValueError:
                problems.append(f"{i['name']}: bad address {a!r}")
                continue
            if "/" not in a:
                problems.append(f"{i['name']}: address {a} has no prefix length, so it is read as /32. "
                                f"Write it as {a}/24 (or the VLAN's real prefix)")
            gw = i.get("gateway", "")
            try:
                if gw and ipaddress.ip_address(gw) not in net:
                    problems.append(f"{i['name']}: gateway {gw} is outside {net}, so it is unreachable")
            except ValueError:
                problems.append(f"{i['name']}: bad gateway {gw!r}")
    for i in cfg.get("interface", []):
        if i.get("mac") and not MAC_RE.match(i["mac"]):
            problems.append(f"{i['name']}: mac {i['mac']!r} is not aa:bb:cc:dd:ee:ff, ignored")
        if i.get("match_mac") and not MAC_RE.match(i["match_mac"]):
            problems.append(f"{i['name']}: match_mac {i['match_mac']!r} is not aa:bb:cc:dd:ee:ff")
    mgmt = cfg.get("management", {})
    mgmt_name = mgmt.get("interface", "nic1")
    if mgmt_name not in devices:
        problems.append(f"management interface {mgmt_name} has no network adapter: admin SSH is closed")
    bad = [x for x in mgmt.get("admin_ips", []) if not valid_ips([x], networks=True)]
    if bad:
        problems.append(f"management.admin_ips: ignored {', '.join(map(str, bad))} (not IPv4)")
    for key in ("dns_servers", "ntp_servers"):
        bad = [x for x in cfg.get("appliance", {}).get(key, []) if not valid_ips([x])]
        if bad:
            problems.append(f"appliance.{key}: ignored {', '.join(map(str, bad))} (not IPv4 addresses)")
    if not mgmt.get("admin_ips"):
        problems.append("management.admin_ips is empty: admin SSH is closed to everyone")
    if not mgmt.get("ssh_authorized_keys"):
        problems.append("no admin SSH key: console only")
    al = cfg.get("alerts", {})
    from .mailers import PROVIDERS
    if al.get("provider", "sendgrid") not in PROVIDERS:
        problems.append(f"alerts.provider {al.get('provider')!r} unknown: use one of {', '.join(PROVIDERS)}")
    if not al.get("recipients"):
        problems.append("alerts.recipients is empty: no email alerts")
    if not al.get("sender"):
        problems.append("alerts.sender is empty: set a sender verified with your mail provider")
    if not key_present:
        problems.append("no mail API key in /etc/flytrap/mail.key: no email alerts")
    from .heartbeat import parse as parse_heartbeat
    try:
        parse_heartbeat(al.get("heartbeat", "Mon 09:00"))
    except ValueError as exc:
        problems.append(f"{exc}: no weekly check-in")
    from .reboot import parse_time
    try:
        parse_time(cfg.get("appliance", {}).get("reboot_time"))
    except ValueError as exc:
        problems.append(f"{exc}: using 03:30")
    if not cfg.get("appliance", {}).get("dns_servers"):
        problems.append("appliance.dns_servers is empty: the mail API cannot be resolved")
    if len(cfg.get("interface", [])) > 1:
        mg = mgmt.get("interface")
        for i in cfg["interface"]:
            if i["name"] != mg and i.get("address", "dhcp") == "dhcp":
                problems.append(f"{i['name']}: use a static address on non-management decoys")
    return problems


# ===================================================================== apply

def config_error(msg: str, flag: str | None = None) -> int:
    """Leave the box unconfigured but say why on the console, and look again next boot."""
    print(f"flytrap: CONFIG ERROR: {msg}", file=sys.stderr)
    write(p("etc/issue"), "Flytrap appliance  \\n\n\n  ! CONFIG ERROR: " + msg.replace("\\", "\\\\") +
          "\n  ! Fix the config source and reboot.\n\n")
    if flag:
        write(flag, msg + "\n")
    rt = p(ETC, "runtime.json")
    if os.path.exists(rt):
        os.remove(rt)               # flytrap.service only runs against an applied config
    return 3


def apply(boot: bool = False, nics=None) -> int:
    cfg_path = p(ETC, "flytrap.toml")
    try:
        with open(cfg_path, "rb") as fh:
            cfg = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return config_error(f"{cfg_path}: {exc}")
    pins = load_pins()
    before = dict(pins)
    devices = resolve_devices(cfg, nics, pins)
    if pins != before:
        save_pins(pins)
    key_path = p(ETC, "mail.key")
    problems = validate(cfg, devices, os.path.exists(key_path) and os.path.getsize(key_path) > 0)

    netdir = p("etc/systemd/network")
    os.makedirs(netdir, exist_ok=True)
    for f in os.listdir(netdir):
        if "-hp-" in f or f == "99-default-dhcp.network":
            os.remove(os.path.join(netdir, f))
    for name, content in render_networkd(cfg, devices).items():
        write(os.path.join(netdir, name), content)
    if not devices:  # keep the console reachable on DHCP if nothing matched
        write(os.path.join(netdir, "99-default-dhcp.network"), "[Match]\nType=ether\n\n[Network]\nDHCP=ipv4\n")

    app = cfg.get("appliance", {})
    host = app.get("hostname", "flytrap")
    if not HOSTNAME_RE.match(str(host)):
        problems.append(f"appliance.hostname {host!r} is not a valid host name: using 'flytrap'")
        host = "flytrap"
    write(p("etc/hostname"), host + "\n")
    write(p("etc/hosts"), f"127.0.0.1\tlocalhost\n127.0.1.1\t{host}\n")
    dns = valid_ips(app.get("dns_servers", []))
    write(p("etc/resolv.conf"), "".join(f"nameserver {d}\n" for d in dns) + "options timeout:2 attempts:2\n")
    ntp = " ".join(app.get("ntp_servers", []))
    write(p("etc/systemd/timesyncd.conf.d/flytrap.conf"), f"[Time]\nNTP={ntp}\nFallbackNTP=\n")

    nft = render_nftables(cfg, devices)
    write(p("etc/nftables.conf"), nft, 0o755)
    write(p("etc/ssh/sshd_config.d/10-flytrap.conf"), render_sshd(cfg))
    for name, content in render_apt(cfg).items():
        write(p(name), content)
    write(p(ETC, "allow-hosts"), render_allow_hosts(cfg))
    write(p(ETC, "runtime.json"), json.dumps({"devices": devices}, indent=2) + "\n")

    keys = cfg.get("management", {}).get("ssh_authorized_keys", [])
    ak = p("home/ftadmin/.ssh/authorized_keys")
    write(ak, "".join(k.strip() + "\n" for k in keys), 0o600)
    sh("chown", "-R", "ftadmin:ftadmin", "/home/ftadmin/.ssh")
    sh("chmod", "700", "/home/ftadmin/.ssh")
    ph = cfg.get("management", {}).get("console_password_hash", "")
    if ph.startswith("$"):
        sh("usermod", "-p", ph, "ftadmin")

    # decoy SSH host keys (separate from the admin sshd keys)
    kd = p("var/lib/flytrap/keys")
    os.makedirs(kd, exist_ok=True)
    for t in ("ed25519", "rsa"):
        kf = os.path.join(kd, f"ssh_host_{t}_key")
        if not os.path.exists(kf):
            sh("ssh-keygen", "-q", "-t", t, *(["-b", "3072"] if t == "rsa" else []), "-N", "", "-f", kf)
    sh("chown", "-R", "flytrap:flytrap", "/var/lib/flytrap")
    if not os.path.exists(key_path):      # systemd LoadCredential needs the file to exist
        write(key_path, "", 0o600)
    os.chmod(key_path, 0o600)
    sh("chown", "root:root", "/etc/flytrap/mail.key")
    sh("chown", "root:flytrap", "/etc/flytrap", "/etc/flytrap/flytrap.toml")
    sh("chmod", "750", "/etc/flytrap")
    sh("chmod", "640", "/etc/flytrap/flytrap.toml")
    sh("ssh-keygen", "-A")

    write(p("etc/issue"), render_issue(cfg, devices, problems))
    for msg in problems:
        print(f"WARNING: {msg}", file=sys.stderr)

    if ROOT == "/":
        chk = sh("nft", "-c", "-f", "/etc/nftables.conf")
        if chk.returncode != 0:
            print("nftables config failed validation:\n" + chk.stderr, file=sys.stderr)
            return 2
        sh("hostname", host)
        # Time sync, at first boot too: with no NTP servers configured, timesyncd falls back to the
        # public Debian pool, which the egress firewall blocks, and every boot raised OUTBOUND BLOCKED.
        if app.get("ntp_servers"):
            sh("systemctl", "unmask", "systemd-timesyncd")
            sh("systemctl", "enable", "systemd-timesyncd")
            if not boot:
                sh("systemctl", "restart", "systemd-timesyncd")
        else:
            sh("systemctl", "disable", "--now", "systemd-timesyncd")
            sh("systemctl", "mask", "systemd-timesyncd")
        if not boot:
            # reload, not restart, wherever that is enough: restarting sshd or networkd from an admin
            # SSH session would cut the session off part-way through this script
            # networkctl talks to networkd over D-Bus, which the image does not ship, so on the
            # appliance it fails. Restarting networkd applies the files and keeps the links up.
            r = sh("networkctl", "reload")
            if r.returncode == 0:
                r = sh("networkctl", "reconfigure", *sorted(set(devices.values())))
            if r.returncode != 0:
                r = sh("systemctl", "restart", "systemd-networkd")
                if r.returncode != 0:
                    print("WARNING: network changes not applied, reboot to apply them: "
                          + (r.stderr or "").strip(), file=sys.stderr)
            sh("systemctl", "restart", "nftables")
            sh("systemctl", "start", "flytrap-allowrefill.service")   # active, so it follows nftables
            sh("systemctl", "start", "flytrap-heartbeat.timer")       # enabled by an upgrade, not yet started
            sh("systemctl", "start", "flytrap-reboot.timer")
            sh("systemctl", "reload", "ssh")
            sh("systemctl", "start", "flytrap-dnsallow.service")
            sh("systemctl", "restart", "flytrap.service")
    return 0


def firstboot() -> int:
    cfg_path = p(ETC, "flytrap.toml")
    flag = p(ETC, "reconfigure")
    if ROOT == "/":
        sh("udevadm", "settle", "--timeout=30")
    if not os.path.exists(cfg_path) or os.path.exists(flag):
        text, key = config_from_cdrom()
        source = "CD-ROM flytrap.toml" if text else ""
        if not text:
            props, source = props_from_vmware()
            if props:
                key = props.pop("mail_api_key", "") or None
                doc = props_to_doc(props)
                try:
                    with open(cfg_path, "rb") as fh:
                        kept = keep_previous(doc, props, tomllib.load(fh))
                except (OSError, tomllib.TOMLDecodeError):
                    kept = []
                text = to_toml(doc)
                if kept:
                    print("flytrap: kept from the previous configuration (no property for these): "
                          + ", ".join(kept))
        if text:
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as exc:
                return config_error(f"{source} is not valid TOML: {exc}", flag)
            write(cfg_path, text, 0o640)
            if key:
                write(p(ETC, "mail.key"), key.strip() + "\n", 0o600)
            print(f"flytrap: configuration written from {source}")
            if os.path.exists(flag):
                os.remove(flag)
        elif not os.path.exists(cfg_path):
            # stay "unconfigured": defaults now (DHCP, console only), look for a source again next boot
            write(cfg_path, to_toml(props_to_doc({})), 0o640)
            write(flag, "no configuration source found at first boot\n")
            print("flytrap: no configuration source found; DHCP defaults written, will retry next boot")
    if ROOT == "/":
        sh("userdel", "-rf", "packer")   # build account, should already be gone
    return apply(boot=True)


def main_apply():
    global ROOT
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="/")
    ap.add_argument("--boot", action="store_true")
    a = ap.parse_args()
    ROOT = a.root
    sys.exit(apply(boot=a.boot))


def main_firstboot():
    global ROOT
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="/")
    a = ap.parse_args()
    ROOT = a.root
    sys.exit(firstboot())
