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

# payload markers (lower case) that turn a connection into an exploit attempt
TP240_MARKERS = [(b"call.startblast", "Mitel TP-240 reflection trigger (CVE-2022-26143)"),
                 (b"call.", "Mitel TP-240 test command (CVE-2022-26143)")]
VEEAM_MARKERS = [(b"credentialsdbscope", "Veeam credential dump (CVE-2023-27532)"),
                 (b"binaryformatter", "Veeam .NET deserialisation (CVE-2024-40711)"),
                 (b"objectdataprovider", "Veeam .NET deserialisation (CVE-2024-40711)"),
                 (b"typeconfusedelegate", "Veeam .NET deserialisation (CVE-2024-40711)"),
                 (b"system.windows.data", "Veeam .NET deserialisation (CVE-2024-40711)")]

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
                          "Built: Fri Jun 14, 2024 03:20:41PM {{2406048_029607}}"),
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
        "hsts": "max-age=31536000",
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
        "hsts": "max-age=63072000",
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
        "hsts": "max-age=31536000",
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
    # ---------------------------------------------------------------- 1.1.0: edge, UC, backup, mail
    "mitel-micollab": {
        # MiCollab on Mitel Standard Linux: end-user portal, AWV conferencing, NuPoint, and the TP-240
        # test port that was abused for DDoS reflection
        "title": "MiCollab 9.8",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_7.4"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "micollab"},
            {"type": "udplog", "port": 10074, "service": "mitel-tp240",
             "signature": "Mitel TP-240 test port probe (CVE-2022-26143)", "markers": TP240_MARKERS},
        ],
        "server_header": "Apache",
        "snmp": None,
        "tls_subject": "/C=CA/ST=Ontario/L=Ottawa/O=Mitel Networks Corporation/OU=MSL/CN={fqdn}",
        "ttl_hint": 64,
    },
    "mitel-mbg": {
        # MiVoice Border Gateway: teleworker and SIP trunk edge, managed through MSL server-manager
        "title": "MiVoice Border Gateway 12.0",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_7.4"},
            {"type": "https", "port": 443, "site": "mitel-mbg"},
            {"type": "banner", "port": 6801, "banner": ""},     # MiNet teleworker (SSL MiNet on 6802)
            {"type": "banner", "port": 6802, "banner": ""},
            {"type": "sip", "port": 5060, "proto": "udp", "agent": "Mitel-Border-GW"},
            {"type": "sip", "port": 5060, "proto": "tcp", "agent": "Mitel-Border-GW"},
            {"type": "sips", "port": 5061, "agent": "Mitel-Border-GW"},
            {"type": "udplog", "port": 10074, "service": "mitel-tp240",
             "signature": "Mitel TP-240 test port probe (CVE-2022-26143)", "markers": TP240_MARKERS},
        ],
        "server_header": "Apache",
        "snmp": None,
        "tls_subject": "/C=CA/ST=Ontario/L=Ottawa/O=Mitel Networks Corporation/OU=MSL/CN={fqdn}",
        "ttl_hint": 64,
    },
    "citrix-netscaler": {
        # NetScaler (Citrix ADC) Gateway: the remote-access front door behind CitrixBleed
        "title": "NetScaler Gateway",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_8.8"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "netscaler"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "",
        "snmp": {
            "sysDescr": "NetScaler NS14.1: Build 29.63.nc, Date: Jul 15 2024, 10:54:40   (64-bit)",
            "sysObjectID": "1.3.6.1.4.1.5951.1",
            "sysContact": "WebMaster (default)", "sysLocation": "POP (default)", "sysServices": 72,
            "extra": {"1.3.6.1.4.1.5951.4.1.1.14.0": "{serial}"},     # sysHardwareSerialNumber
        },
        "tls_subject": "/C=US/ST=Florida/L=Ft. Lauderdale/O=Citrix ANG/OU=NS Internal/CN=default{serial}",
        "ttl_hint": 255,
    },
    "cisco-cucm": {
        # Unified Communications Manager: admin and Self Care logins, AXL, UDS, TFTP-over-HTTP, SIP, SCCP
        "title": "Cisco Unified CM 14",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_7.4"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "http", "port": 8080, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "cucm"},
            {"type": "https", "port": 8443, "site": "cucm"},
            {"type": "http", "port": 6970, "site": "cucm-tftp"},
            {"type": "sip", "port": 5060, "proto": "udp", "agent": "Cisco-CUCM14.0"},
            {"type": "sip", "port": 5060, "proto": "tcp", "agent": "Cisco-CUCM14.0"},
            {"type": "sips", "port": 5061, "agent": "Cisco-CUCM14.0"},
            {"type": "banner", "port": 2000, "banner": ""},     # SCCP (Skinny)
            {"type": "snmp", "port": 161},
        ],
        "server_header": "",
        "snmp": {
            "sysDescr": ("Hardware:VMware, 2 Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz, 8192 MB Memory: "
                         "Software:UCOS 14.0.1.13900-155"),
            "sysObjectID": "1.3.6.1.4.1.9.1.1348",
            "sysContact": "", "sysLocation": "", "sysServices": 72,
            "extra": {},
        },
        "tls_subject": "/C=US/ST=California/L=San Jose/O=Cisco/OU=UC/CN={fqdn}",
        "ttl_hint": 64,
    },
    "veeam-backup": {
        # Veeam Backup & Replication server with Enterprise Manager: backups are what ransomware
        # crews delete first, and the Backup Service hands out stored credentials (CVE-2023-27532)
        "title": "Veeam Backup & Replication 12",
        "services": [
            {"type": "banner", "port": 135, "banner": ""},
            {"type": "smb", "port": 445, "flavour": "windows"},
            {"type": "rdp", "port": 3389},
            {"type": "https", "port": 9443, "site": "veeam-em"},
            {"type": "banner", "port": 9401, "banner": "",
             "signature": "Veeam Backup Service port touched (CVE-2023-27532 target)", "markers": VEEAM_MARKERS},
            {"type": "banner", "port": 9392, "banner": "", "markers": VEEAM_MARKERS},
            {"type": "banner", "port": 6160, "banner": "", "markers": VEEAM_MARKERS},
        ],
        "server_header": "Microsoft-IIS/10.0",
        "snmp": None,
        "tls_subject": "/CN=Veeam Backup Enterprise Manager",
        "ttl_hint": 128,
    },
    "fortigate": {
        "hsts": "max-age=15552000",
        "title": "FortiGate 60F",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-sMkRWNbe"},   # FortiOS sends a random-looking ID
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "fortigate"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "xxxxxxxx-xxxxx",                  # literally what FortiOS sends
        "snmp": {
            "sysDescr": "FortiGate-60F",
            "sysObjectID": "1.3.6.1.4.1.12356.101.1.60",
            "sysContact": "", "sysLocation": "", "sysServices": 78,
            "extra": {"1.3.6.1.4.1.12356.101.4.1.1.0": "v7.2.8,build1639,240313 (GA.M)",   # fgSysVersion
                      "1.3.6.1.4.1.12356.100.1.1.1.0": "{serial}"},                       # fnSysSerial
        },
        "tls_subject": "/C=US/ST=California/L=Sunnyvale/O=Fortinet/OU=FortiGate/CN={serial}",
        "ttl_hint": 255,
    },
    "paloalto-globalprotect": {
        "title": "PA-440",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-OpenSSH_8.0"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "globalprotect"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "",
        "snmp": {
            "sysDescr": "Palo Alto Networks PA-400 series firewall",
            "sysObjectID": "1.3.6.1.4.1.25461.2.3.62",
            "sysContact": "", "sysLocation": "", "sysServices": 76,
            "extra": {"1.3.6.1.4.1.25461.2.1.2.1.1.0": "10.2.9-h1",    # panSysSwVersion
                      "1.3.6.1.4.1.25461.2.1.2.1.3.0": "{serial}"},    # panSysSerialNumber
        },
        "tls_subject": "/CN={fqdn}",
        "ttl_hint": 64,
    },
    "sonicwall": {
        "hsts": "max-age=31536000; includeSubDomains",
        "title": "TZ370",
        "services": [
            {"type": "ssh", "port": 22, "version": "SSH-2.0-SonicWall"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "https", "port": 443, "site": "sonicwall"},
            {"type": "snmp", "port": 161},
        ],
        "server_header": "SonicWALL",
        "snmp": {
            "sysDescr": "SonicWALL TZ 370 (SonicOS 7.0.1-5161)",
            "sysObjectID": "1.3.6.1.4.1.8741.1",
            "sysContact": "", "sysLocation": "", "sysServices": 78,
            "extra": {"1.3.6.1.4.1.8741.2.1.1.2.0": "{serial}"},     # snwlSysSerialNumber
        },
        "tls_subject": "/C=US/ST=California/L=Milpitas/O=HTTPS Management Certificate for SonicWALL (self-signed)"
                       "/CN=192.168.168.168",
        "ttl_hint": 64,
    },
    "exchange-owa": {
        # Exchange Server 2019 front end: OWA, EWS, ActiveSync and Autodiscover, plus SMTP
        "title": "Exchange Server 2019",
        "services": [
            {"type": "smtp", "port": 25, "banner": "220 {fqdn} Microsoft ESMTP MAIL Service ready"},
            {"type": "http", "port": 80, "site": "redirect-https"},
            {"type": "banner", "port": 135, "banner": ""},
            {"type": "https", "port": 443, "site": "exchange"},
            {"type": "smb", "port": 445, "flavour": "windows"},
        ],
        "server_header": "Microsoft-IIS/10.0",
        "snmp": None,
        "tls_subject": "/CN={fqdn}",
        "ttl_hint": 128,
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
    if persona == "fortigate":     # e.g. FGT60FTK22091234
        return f"FGT60FTK22{digits}"[:16]
    if persona == "paloalto-globalprotect":
        return f"0210010{digits}"[:12]
    if persona == "sonicwall":     # 12 hex digits, the LAN MAC
        return "2CB8ED" + digest[4:10]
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
