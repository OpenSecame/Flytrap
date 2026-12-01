"""Persona catalogue.

Each persona lists the decoy services it exposes, the banners they present, SNMP system group
values and TLS certificate subject. {hostname}, {serial}, {fqdn} are filled in per interface.
MAC OUI guidance lives in the README: the best OUI is one copied from a real device of the same
make that already sits on the target VLAN.
"""
from __future__ import annotations

HP_MODEL = "HP LaserJet Enterprise M607"
HP_PRODUCT = "K0Q14A"
APC_CARD = "AP9631"
APC_UPS = "Smart-UPS 3000 RM"
SYNO_MODEL = "DS920+"
SYNO_DSM = "DSM 7.2-72806"

PERSONAS: dict[str, dict] = {
    "hp-laserjet": {
        "title": HP_MODEL,
        "services": [
            {"type": "ftp", "port": 21, "banner": "220 JD FTP Server Ready", "syst": "215 UNIX Type: L8",
             "anonymous": True},
            {"type": "telnet", "port": 23, "banner": "\r\nHP JetDirect\r\n\r\n", "user_prompt": None,
             "pass_prompt": "Password: ", "fail": "\r\nInvalid password.\r\n\r\n"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "hp-ews"},
            {"type": "jetdirect", "port": 9100},
            {"type": "banner", "port": 515, "banner": ""},      # LPD: silent accept
            {"type": "banner", "port": 631, "banner": ""},      # IPP
            {"type": "snmp", "port": 161},
        ],
        "server_header": (f"HP HTTP Server; {HP_MODEL} - {HP_PRODUCT}; Serial Number: {{serial}}; "
                          "Built: Fri Jun 14, 2024 03:20:41PM {{DLP1CN2425AR}}"),
        "snmp": {
            "sysDescr": "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012,CIDATE 06/14/2024",
            "sysObjectID": "1.3.6.1.4.1.11.2.3.9.1",
            "sysContact": "",
            "sysLocation": "",
            "sysServices": 72,
            "extra": {
                "1.3.6.1.2.1.25.3.2.1.3.1": HP_MODEL,                        # hrDeviceDescr
                "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0": "{serial}",              # HP serial
            },
        },
        "tls_subject": "/CN=HP{serial}/O=HP/OU=HP Jetdirect",
        "ttl_hint": 64,
    },
    "apc-ups": {
        "title": f"APC {APC_UPS}",
        "services": [
            {"type": "ftp", "port": 21, "banner": f"220 {APC_CARD} Network Management Card AOS v6.9.6 FTP server ready.",
             "syst": "215 UNIX Type: L8", "anonymous": False},
            {"type": "telnet", "port": 23,
             "banner": "\r\n\r\n", "user_prompt": "User Name : ", "pass_prompt": "Password  : ",
             "fail": "\r\n\r\n"},
            {"type": "http", "port": 80, "site": "apc-nmc"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "",
        "snmp": {
            "sysDescr": (f"APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.9.6 PN:apc_hw05_aos_696.bin "
                         f"AF1:v6.9.6 AN1:apc_hw05_sumx_696.bin MN:{APC_CARD} HR:05 SN: {{serial}} "
                         f"MD:03/11/2021) (Embedded PowerNET SNMP Agent SW v2.2 compatible)"),
            "sysObjectID": "1.3.6.1.4.1.318.1.3.27",
            "sysContact": "Unknown",
            "sysLocation": "Unknown",
            "sysServices": 72,
            "extra": {
                "1.3.6.1.4.1.318.1.1.1.1.1.1.0": APC_UPS,      # upsBasicIdentModel
                "1.3.6.1.4.1.318.1.1.1.1.1.2.0": "{hostname}",  # upsBasicIdentName
                "1.3.6.1.4.1.318.1.1.1.1.2.3.0": "{serial}",    # upsAdvIdentSerialNumber
            },
        },
        "tls_subject": "/CN={hostname}/O=American Power Conversion Corp/OU=Internally Generated Certificate",
        "ttl_hint": 64,
    },
    "vcenter": {
        "title": "VMware vCenter Server 8.0",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_8.8"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "vcenter"},
            {"type": "https", "port": 5480, "site": "vcenter-vami"},
            {"type": "banner", "port": 902, "banner": "220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP, MKSDisplayProtocol:VNC , , NFCSSL supported/t\r\n"},
        ],
        "server_header": "envoy",
        "snmp": None,
        "tls_subject": "/C=US/ST=California/O={fqdn}/OU=VMware Engineering/CN={fqdn}",
        "ttl_hint": 64,
    },
    "linux-server": {
        "title": "Linux server",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"},
            {"type": "smb", "port": 445, "flavour": "samba"},
            {"type": "smb", "port": 139, "flavour": "samba"},
            {"type": "rdp", "port": 3389},
        ],
        "server_header": "Apache/2.4.62 (Debian)",
        "snmp": None,
        "tls_subject": "/CN={fqdn}",
        "ttl_hint": 64,
    },
    "zyxel-usg": {
        # Zyxel USG FLEX / ATP class firewall: common SME edge kit and a frequent mass-exploitation target
        "title": "USG FLEX 100",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_8.0"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "zyxel-usg"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "Apache",
        "snmp": {
            "sysDescr": "USG FLEX 100",
            "sysObjectID": "1.3.6.1.4.1.890.1.15",
            "sysContact": "",
            "sysLocation": "",
            "sysServices": 78,
            "extra": {},
        },
        "tls_subject": "/CN={hostname}/O=Zyxel Communications Corp./OU=Zyxel Self-signed",
        "ttl_hint": 64,
    },
    "unifi-controller": {
        # UniFi Network application (self-hosted controller). Log4Shell went in via /api/login "remember".
        "title": "UniFi Network",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3"},
            {"type": "http", "port": 8080, "site": "unifi-inform"},
            {"type": "https", "port": 8443, "site": "unifi"},
        ],
        "server_header": "",
        "snmp": None,
        "tls_subject": "/C=US/ST=New York/L=New York/O=Ubiquiti Inc./OU=UniFi/CN=UniFi",
        "ttl_hint": 64,
    },
    "dell-idrac": {
        "title": "iDRAC9",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_7.4"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "idrac"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "",
        "snmp": {
            "sysDescr": "Linux idrac-{serial} 4.9.164 #1 SMP PREEMPT Tue Mar 21 2023 armv7l",
            "sysObjectID": "1.3.6.1.4.1.674.10892.5",
            "sysContact": "", "sysLocation": "", "sysServices": 72,
            "extra": {"1.3.6.1.4.1.674.10892.5.1.3.2.0": "{serial}"},   # service tag
        },
        "tls_subject": "/C=US/ST=Texas/L=Round Rock/O=Dell Inc./OU=Remote Access Group/CN=idrac-{serial}",
        "ttl_hint": 64,
    },
    "hpe-ilo": {
        "title": "iLO 5",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-mpSSH_0.2.1"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "ilo"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "HPE-iLO-Server/1.0",
        "snmp": {
            "sysDescr": "Integrated Lights-Out 5 2.81 Jan 26 2023",
            "sysObjectID": "1.3.6.1.4.1.232.9.4.10",
            "sysContact": "", "sysLocation": "", "sysServices": 72,
            "extra": {},
        },
        "tls_subject": "/C=US/ST=Texas/L=Houston/O=Hewlett Packard Enterprise/OU=ISS/CN=ILO{serial}",
        "ttl_hint": 64,
    },
    "cisco-switch": {
        # Catalyst access switch running IOS; Smart Install (4786) answers like an unhardened switch
        "title": "Cisco Catalyst 2960-X",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-Cisco-1.25"},
            {"type": "telnet", "port": 23, "banner": "\r\n\r\nUser Access Verification\r\n\r\n",
             "user_prompt": "Username: ", "pass_prompt": "Password: ", "fail": "\r\n% Login invalid\r\n\r\n"},
            {"type": "http", "port": 80, "site": "cisco-ios"},
            {"type": "banner", "port": 4786, "banner": "",
             "signature": "Cisco Smart Install probe (CVE-2018-0171 / SIET)"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "cisco-IOS",
        "snmp": {
            "sysDescr": ("Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, "
                         "RELEASE SOFTWARE (fc1)\r\nTechnical Support: http://www.cisco.com/techsupport\r\n"
                         "Copyright (c) 1986-2023 by Cisco Systems, Inc.\r\nCompiled Mon 09-Oct-23 13:07 by mcpre"),
            "sysObjectID": "1.3.6.1.4.1.9.1.1208",
            "sysContact": "", "sysLocation": "", "sysServices": 6,
            "extra": {},
        },
        "tls_subject": "/CN={hostname}",
        "ttl_hint": 255,
    },
    "juniper-srx": {
        # SRX branch firewall with J-Web enabled
        "title": "SRX300",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_7.5"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "jweb"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "Embedthis-http",
        "snmp": {
            "sysDescr": ("Juniper Networks, Inc. srx300 internet router, kernel JUNOS 21.4R3-S5.4, "
                         "Build date: 2023-09-21 01:12:41 UTC Copyright (c) 1996-2023 Juniper Networks, Inc."),
            "sysObjectID": "1.3.6.1.4.1.2636.1.1.1.2.133",
            "sysContact": "", "sysLocation": "", "sysServices": 4,
            "extra": {},
        },
        "tls_subject": "/CN=system generated/O=Juniper Networks/OU=SRX",
        "ttl_hint": 64,
    },
    "synology-nas": {
        # DiskStation on DSM 7.2: file shares plus the DSM web UI. NAS boxes are a favourite ransomware
        # target, and intruders hunt them for backups and the data on them.
        "title": SYNO_MODEL,
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_8.2"},
            {"type": "smb", "port": 139, "flavour": "samba"},
            {"type": "smb", "port": 445, "flavour": "samba"},
            {"type": "http", "port": 5000, "site": "synology-dsm"},
            {"type": "https", "port": 5001, "site": "synology-dsm"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "nginx",
        "snmp": {
            "sysDescr": "Linux {hostname} 4.4.302+ #72806 SMP Thu Sep 5 13:45:09 CST 2024 x86_64",
            "sysObjectID": "1.3.6.1.4.1.8072.3.2.10",          # net-snmp on Linux, as DSM reports
            "sysContact": "", "sysLocation": "", "sysServices": 72,
            "extra": {
                "1.3.6.1.4.1.6574.1.5.1.0": SYNO_MODEL,             # SYNOLOGY-SYSTEM-MIB modelName
                "1.3.6.1.4.1.6574.1.5.2.0": "{serial}",              # serialNumber
                "1.3.6.1.4.1.6574.1.5.3.0": SYNO_DSM,                # version
            },
        },
        "tls_subject": "/C=TW/L=Taipei/O=Synology Inc./OU=FQDN/CN=synology",
        "ttl_hint": 64,
    },
    "windows-server": {
        "title": "Windows Server 2022",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_for_Windows_9.5"},
            {"type": "banner", "port": 135, "banner": ""},
            {"type": "smb", "port": 139, "flavour": "windows"},
            {"type": "smb", "port": 445, "flavour": "windows"},
            {"type": "rdp", "port": 3389},
            {"type": "http", "port": 5985, "site": "winrm"},
        ],
        "server_header": "Microsoft-HTTPAPI/2.0",
        "snmp": None,
        "tls_subject": "/CN={fqdn}",
        "ttl_hint": 128,
    },
}


def serial_for(hostname: str, persona: str) -> str:
    """Stable, plausible-looking serial derived from the hostname so it survives restarts."""
    import hashlib
    digest = hashlib.sha256(f"{persona}:{hostname}".encode()).hexdigest().upper()
    digits = str(int(digest[:12], 16))[:6]
    if persona == "hp-laserjet":
        return f"PHB{digest[0]}{digits}{digest[1]}"[:10]
    if persona == "apc-ups":
        return f"ZA{digits[:4]}{digits[2:]}{digest[2:4]}"[:12]
    if persona == "dell-idrac":   # 7-character service tag
        alnum = "".join(c for c in digest if c.isalnum())
        return (alnum[0] + digits[:2] + alnum[1:5])[:7]
    if persona == "hpe-ilo":      # HPE serial, e.g. CZJ1234567
        return f"CZJ{digits}{digest[3]}"[:10]
    if persona == "synology-nas":  # e.g. 2150PDN123456: year+week, model code, sequence
        return f"2{digits[0]}{digits[1]}0PDN{digits}"[:13]
    return digest[:10]


def fill(value, ctx: dict):
    if isinstance(value, str):
        out = value
        for k, v in ctx.items():
            out = out.replace("{" + k + "}", v)
        return out.replace("{{", "{").replace("}}", "}")
    return value


def services_for(persona: str, disable: list[str]) -> list[dict]:
    p = PERSONAS[persona]
    return [s for s in p["services"] if s["type"] not in disable and str(s["port"]) not in disable]
