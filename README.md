<p align="center"><img src="docs/brand/banner.png" alt="Flytrap: quiet until touched, then it tells you" width="100%"></p>

# Flytrap

Flytrap is a low-interaction honeypot appliance: a Debian 12 VM (OVA for VMware vSphere, VHDX
for Hyper-V) that pretends to be network kit or a server on one or more internal VLANs. That
might be an HP printer, an APC UPS card, a Cisco switch, a Zyxel, Juniper or UniFi device, a Dell
iDRAC or HPE iLO, a vCenter, a Synology NAS, a Linux or Windows server, or (from 1.1.0) a VPN gateway
or firewall (NetScaler, FortiGate, GlobalProtect, SonicWall), a phone system (Mitel MiCollab or Border
Gateway, Cisco Unified CM), a Veeam backup server or an Exchange server: 21 personas in all. Nothing
legitimate ever talks to it. Any
connection, login attempt, SNMP query or port scan sends **one** summary email through a
transactional mail API (SendGrid, Brevo, Mailgun, Postmark, Resend, Mailjet or Amazon SES),
plus syslog.

It is built for the small IT team with no security operations centre. Attackers who land
inside a network usually scan it and try default credentials on printers, UPS cards and
hypervisors. Devices like these are often the only thing that notices: a UPS card that emails
"unauthorised FTP login attempt" can be the one alert in an entire intrusion. This appliance
puts that tripwire on every VLAN on purpose.

All decoys are low-interaction: Python protocol stubs that never authenticate and never run
commands. OpenCanary was considered and not used:
- its SMB decoy needs a real Samba server;
- its SNMP module answers nothing, so nmap shows no device;
- it has no per-source aggregation, so a scan would send one email per event.

## Layout

| Path | What |
|---|---|
| `build/build.sh` | Builds the OVA (Packer + QEMU/KVM, then VMDK + OVF + manifest into an OVA) |
| `build/flytrap.pkr.hcl`, `build/http/preseed.pkrtpl.cfg` | Packer template and Debian unattended install |
| `build/make_ova.py` | Writes the OVF descriptor (vApp properties) and packs the OVA |
| `build/make_update.py` | Builds and signs the in-place update bundle for a release |
| `build/make_update_iso.sh` | Wraps the signed bundle in the update ISO (attach and reboot to upgrade) |
| `build/make_hyperv_zip.sh` | Packs the Hyper-V download: the disk as a VHDX plus the PowerShell scripts |
| `build/hyperv/` | `New-FlytrapVM.ps1` and `New-FlytrapConfigIso.ps1`: deploy on Hyper-V from Windows alone |
| `provision/provision.sh` | Turns minimal Debian into the appliance (packages, users, hardening) |
| `rootfs/` | Files copied into the image: daemon in `opt/flytrap`, units, sysctl, helper scripts |
| `rootfs/etc/flytrap/flytrap.toml.example` | Every config option, commented |
| `rootfs/opt/flytrap/flytrap/webui/` | Lookalike login pages for each web decoy: HTML templates and static files served at the vendor's paths |
| `tests/test_offline.py` | Unit tests: alert dedup, SNMP, SIP, NTLM, personas, config rendering, OVF, upgrades, web UIs, certificates, weekly check-in |
| `docs/brand/` | Logo, favicon, README banner, social preview, brand guide |
| `local/` | Git-ignored: your own site notes and configs |

## Build

Needs Linux or WSL2 with `/dev/kvm`, and internet access for the Debian netinst ISO and packages.

```bash
# one-off, Ubuntu 24.04 or WSL2 (on Windows: wsl --install -d Ubuntu-24.04)
sudo build/setup-wsl.sh        # Packer, QEMU, ISO tools; add --test for nmap, Trivy, Lynis and friends
sudo usermod -aG kvm $USER     # then log out/in

build/build.sh 1.2.8           # about 20 minutes; writes dist/Flytrap-1.2.8.ova (+ .sha256)
python3 -m unittest discover -s tests -v
```

`build.sh` finds the newest Debian 12.x netinst under `cdimage.debian.org/cdimage/archive` and
checks it against SHA256SUMS. Set `ISO_URL` and `ISO_CHECKSUM` to pin an ISO, and `APT_PROXY`
to use a proxy. The build logs in as a temporary `packer` user with a random password that is
never displayed. That user is deleted before the VM shuts down. The image ships with no host keys,
machine-id or config, so each deployed copy generates its own.

Debian 12 has security support until June 2028 (LTS). Moving to Debian 13 means changing the
ISO path in `build.sh` and `vmw:osType` in `make_ova.py`.

## Deploy

1. In vCenter, choose **Deploy OVF Template**. Map the `Decoy` network to the first target port
   group and fill in the properties (table below). Do not power on yet if you are adding adapters.
2. For more VLANs, add vmxnet3 adapters, or one trunk adapter (see Multi-VLAN), **before first boot**.
3. Power on. The console shows the interfaces, the personas and any config problems.
4. Once it works, open **Edit Settings > vApp Options** and blank the mail API key property. The
   appliance reads the properties only on first boot. After that the key lives in
   `/etc/flytrap/mail.key`, which only root can read, and reaches the daemon as a systemd
   credential.

Standalone ESXi without vCenter does not deliver vApp properties. Use either of these instead:
- set the advanced VM options `guestinfo.flytrap.<key>` (same keys as the table below);
- attach an ISO holding `flytrap.toml` (and optionally `mail.key`) at first boot. Any ISO
  tool works, including plain ISO 9660 that truncates names to `FLYTRAP.TOM`. For example:
  `genisoimage -V FTCONFIG -o config.iso dir/`. Detach the ISO afterwards: it holds the key.

An appliance that finds no config source boots on DHCP with console access only, and looks again
at every boot until it finds one.

To re-read the properties later, `sudo touch /etc/flytrap/reconfigure` and reboot. Otherwise
edit `/etc/flytrap/flytrap.toml` and run `sudo flytrap-apply`.

From 1.2.2 a re-read keeps what the properties cannot say. That covers settings whose property
the VM does not have (a VM deployed from an older OVA lacks newer properties such as
`whitelist_snmp`) and settings no property covers (`match_mac`, labels, alert timings). A property
that exists always wins, even when blank. The boot log lists what was kept. A config from an
attached ISO still replaces the file whole.

### Hyper-V

Hyper-V cannot import an OVA, so each release also carries `Flytrap-X.Y.Z-hyperv.zip`: the same
disk as a VHDX for a Generation 1 VM, and two PowerShell scripts. Nothing else is needed on the
Windows side, no WSL and no ISO tools. Configuration comes from a config ISO, because Hyper-V has
no vApp properties.

1. Fill in `flytrap.toml` from `flytrap.toml.example` in the zip, one `[[interface]]` per decoy,
   and put the mail API key in a file of its own.
2. As a member of Hyper-V Administrators (or elevated):

   ```powershell
   Unblock-File .\*.ps1
   .\New-FlytrapVM.ps1 -Vhdx .\Flytrap-1.2.8.vhdx -Config .\flytrap.toml -MailKey .\mail.key `
       -Name PRN-FLOOR2 -SwitchName 'Production' -Vlan @{ nic1 = 16; nic2 = 40; nic3 = 100 }
   ```

3. When the console shows the addresses, detach the config ISO and delete it: it holds the key.

The script copies the disk, adds one adapter per nicN (eight synthetic, then up to four legacy),
puts each on its access VLAN, or a trunk with `-Trunk @{ nic1 = '1-4094' }` for sub-interfaces
such as `nic1.40`, builds the config ISO and starts the VM. Hyper-V adapters reach the guest in no
fixed order, so the script gives each a fixed MAC and writes it into the config as `match_mac`.
That keeps every decoy on the network you meant. The config with those lines is kept beside the
VM for later changes. An interface that sets `mac` gets that MAC from Hyper-V itself, so no MAC
spoofing is needed.

For a lab on the Default Switch, use `address = "dhcp"` and admin IPs covering its NAT range; the
console shows the leased addresses. `New-FlytrapConfigIso.ps1` also works on its own, to make a
config ISO for re-configuring a VM or for standalone ESXi. On Linux, `build/make-hyperv.sh` makes
the VHDX and config ISO from a built OVA.

### OVF properties

| Key | Meaning | Default |
|---|---|---|
| `persona` | Persona for adapter 1: any name from the Personas table | `apc-ups` |
| `hostname` | Used in banners, SNMP sysName, the TLS cert and NTLM. Copy the real naming scheme | |
| `ip` / `gateway` | Adapter 1 address with its prefix (`192.0.2.41/24`), or `dhcp`. A bare IP reads as /32 and the console flags it | `dhcp` |
| `vlan` | 802.1Q tag on adapter 1. Set only when the adapter sits on a trunk (4095) port group | `0` |
| `mac` | MAC override for adapter 1 (see MAC OUIs) | VMware MAC |
| `extra_interfaces` | `iface,persona,ip/cidr,gateway[,hostname[,mac]]` entries separated by `;` | |
| `dns`, `ntp` | Comma lists. DNS is required for alerting | |
| `organisation` | Your organisation's name. Shown in alerts and the sender name; used to derive the two domains below | |
| `domain`, `dns_domain` | Domain names the SMB/RDP decoys announce. Use your real AD domain | derived from `organisation`, else `CORP`, `corp.local` |
| `mgmt` | `shared` (admin SSH on adapter 1), or `nicN:ip/cidr:gateway` for a dedicated adapter | `shared` |
| `admin_ips` | IPs/CIDRs allowed to reach admin SSH | (nobody) |
| `admin_ssh_port` | Admin sshd port | `22222` |
| `admin_ssh_key` | OpenSSH public key for `ftadmin` (password login is off) | |
| `admin_password_hash` | Optional `$6$` hash for console login only | |
| `mail_provider` | `sendgrid`, `brevo`, `mailgun`, `postmark`, `resend`, `mailjet` or `ses` | `sendgrid` |
| `alert_to` | Alert mailbox(es), comma list | **required** |
| `alert_from` | Sender address verified with your mail provider | **required** |
| `mail_api_key` | Send-only API key (password field). Mailjet and SES take `ID:SECRET` | **required** |
| `mail_region` | Mailgun `eu`/`us`; SES region such as `eu-west-2` | |
| `syslog` | `udp://host:514` or `tcp://host:514` | off |
| `whitelist` | IPs/CIDRs of your vulnerability scanners | |
| `whitelist_snmp` | IPs/CIDRs whose SNMP queries alone are not emailed (print servers, monitoring) | |
| `snmp_communities` | Communities the SNMP decoy answers (every request is logged) | `public` |
| `apt_proxy` | `http://ip:port` for updates | direct |
| `reboot_time` | Reboot time after kernel updates | `03:30` |

**Organisation and domains.** Set `organisation` once, for example `Acme Widgets Ltd`. Alerts
then come from "Flytrap (Acme Widgets Ltd)". If `domain` and `dns_domain` are blank, the
Windows decoys announce `ACMEWIDGETS` and `acmewidgets.local`. For realism, set them to your
real Active Directory names. A decoy that claims a domain nobody uses stands out to anyone
probing it.

In the TOML, either domain can also be overridden per interface. For example, a DMZ decoy can
announce `WORKGROUP` while the internal ones announce the real domain:

```toml
[appliance]
organisation = "Acme Widgets Ltd"
domain = "ACME"                  # optional: real NetBIOS domain
dns_domain = "ad.acme.example"   # optional: real AD DNS domain

[[interface]]
name = "nic3"
persona = "linux-server"
domain = "WORKGROUP"             # this decoy only
dns_domain = "dmz.local"
```

### Email providers

Alerts go through a transactional mail **HTTPS API**, configured under `[alerts]`:

```toml
[alerts]
provider = "brevo"                       # sendgrid | brevo | mailgun | postmark | resend | mailjet | ses
recipients = ["it-alerts@example.com"]
sender = "flytrap@alerts.example.com"    # must be verified with the provider
# sender_name = "Flytrap (Acme)"         # default: "Flytrap (<organisation>)"
# region = "eu"                          # mailgun eu/us, ses AWS region
# mailgun_domain = "mg.example.com"      # mailgun only; default = sender's domain
```

The key goes in `/etc/flytrap/mail.key` (root only, mode 0600). Set it through the
`mail_api_key` OVF property, the config ISO, or by hand followed by
`sudo systemctl restart flytrap`. Check it with `sudo flytrap-test-email`.

**Why no SMTP, Microsoft 365 or Google Workspace.** A honeypot exists to be attacked.
- An SMTP AUTH password is a real mailbox credential.
- A Graph `Mail.Send` app registration can send as any user in the tenant unless you remember
  to fence it with an application access policy.

Either one stored on a decoy is a credential leak waiting to happen. A transactional-mail API
key can be limited to sending, often to one domain, and revoked on its own without touching
anyone's mailbox. Use a dedicated key per appliance.

Whatever the provider:
- The appliance's firewall only lets the daemon reach that provider's API host. The allow-list
  follows `provider` automatically.
- Allow outbound TCP 443 from the management address to that host on your perimeter firewall.
- Verify the sender's domain with the provider (SPF and DKIM records). Otherwise alerts land in
  spam, or are rejected.
- Turn off open and click tracking. Flytrap requests this per message where the API allows it.

#### SendGrid

1. **Settings > Sender Authentication > Authenticate Your Domain.** Add the DKIM CNAMEs it
   gives you to DNS. Single Sender Verification of one address also works.
2. **Settings > API Keys > Create API Key > Restricted Access.** Grant **Mail Send: Full Access**
   and nothing else.
3. `provider = "sendgrid"`. `mail.key` = the key (`SG.…`).

API host: `api.sendgrid.com`.

#### Brevo

1. **Senders, Domains & Dedicated IPs > Domains > Add a domain.** Publish the DKIM and DMARC
   records, then add the sender address under **Senders**.
2. **SMTP & API > API Keys > Generate a new API key.**
3. `provider = "brevo"`. `mail.key` = the key (`xkeysib-…`).

Brevo API keys are not scoped: one key can use the whole account. Use a dedicated Brevo
account, or turn on **Security > Authorised IPs**, so the key only works from your public egress
address.

API host: `api.brevo.com`.

#### Mailgun

1. **Sending > Domains > Add new domain** (for example `mg.example.com`), in the **EU** or **US**
   region. Publish its SPF/DKIM records.
2. **Sending > Domain settings > Sending API keys > Add sending key.** A sending key can only
   send mail for that one domain.
3. `provider = "mailgun"`, `region = "eu"` or `"us"`. Set `mailgun_domain` if the sending domain
   differs from the sender's domain. `mail.key` = the sending key.

API host: `api.mailgun.net` or `api.eu.mailgun.net`.

#### Postmark

1. Create a **Server** just for Flytrap, and use its **Transactional** message stream.
2. **Sender Signatures > Add Domain.** Publish the DKIM and Return-Path records.
3. In the server, open **API Tokens** and copy the **Server API token**. Never use the Account
   token: it controls every server.
4. `provider = "postmark"`. `mail.key` = the server token.

API host: `api.postmarkapp.com`.

#### Resend

1. **Domains > Add Domain.** Publish the records it shows.
2. **API Keys > Create API Key.** Set Permission to **Sending access**, and restrict it to the
   domain above.
3. `provider = "resend"`. `mail.key` = the key (`re_…`).

API host: `api.resend.com`.

#### Mailjet

1. **Account settings > Senders & Domains.** Add and validate the domain (SPF and DKIM).
2. **Account settings > API Key Management.** Mailjet keys are full-access, so create a
   **sub-account** for Flytrap and use its key pair.
3. `provider = "mailjet"`. `mail.key` = `APIKEY:SECRETKEY` (one line, colon-separated).

API host: `api.mailjet.com`.

#### Amazon SES

1. In the chosen region, go to **SES > Identities > Create identity** and verify the domain
   (Easy DKIM).
2. Request **production access**. In the sandbox, SES only delivers to verified addresses.
3. **IAM:** create a user for Flytrap with no console access. Give it only this policy, then
   create an access key:
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": "ses:SendEmail",
       "Resource": "*",
       "Condition": { "StringEquals": { "ses:FromAddress": "flytrap@alerts.example.com" } }
     }]
   }
   ```
4. `provider = "ses"`, `region = "eu-west-2"` (your region). `mail.key` = `ACCESSKEYID:SECRET`.

API host: `email.<region>.amazonaws.com`. Requests are signed with AWS Signature V4 by Flytrap
itself; no SDK is needed.

### Personas

From 1.2.0 every web decoy serves its own lookalike pages: the product's login layout, labels, error
messages, cookies and response headers, with its CSS, scripts and icons at the paths the product
uses, so fingerprinting tools and people both see the device they expect. The pages are written for
Flytrap (`rootfs/opt/flytrap/flytrap/webui/<site>/`): no vendor files, scripts or logos are copied.
Decoy TLS certificates are dated 200 to 1100 days back, so a new decoy does not look new, and HSTS
is only sent where the real product sends it.

| Persona | Ports | Looks like |
|---|---|---|
| `hp-laserjet` | 21 FTP (anonymous accepted, no data), 23 Telnet, 80 (redirects to 443), 443 EWS sign-in, 9100 PJL, 515, 631, 161/udp | HP LaserJet Enterprise M607, Jetdirect FTP/Telnet banners, `HP ETHERNET MULTI-ENVIRONMENT` sysDescr |
| `apc-ups` | 21 FTP, 23 Telnet (`User Name :`), 80 `/logon.htm`, 161/udp | AP9631 NMC on AOS 6.9.6, Smart-UPS 3000, PowerNet sysObjectID |
| `vcenter` | 22, 80 (redirects to 443), 443 vSphere SSO login, 5480 VAMI, 902 | vCenter 8 (`envoy` server header, VMCA-style cert) |
| `linux-server` | 22 OpenSSH 9.2 Debian, 139/445 SMB2, 3389 | Debian file server |
| `windows-server` | 22 OpenSSH for Windows, 135, 139/445 SMB2, 3389 RDP/NLA, 5985 WinRM | Server 2022 (NTLM version 10.0.20348) |
| `zyxel-usg` | 22, 80 (redirects to 443), 443 web login, 161/udp | Zyxel USG FLEX 100 firewall (Zyxel enterprise OID) |
| `unifi-controller` | 22, 8080 device inform, 8443 UniFi Network login and `/api/login`, `/status` | Self-hosted UniFi Network application 8.0 (Ubiquiti default cert) |
| `dell-idrac` | 22, 80 (redirects to 443), 443 iDRAC9 login, Redfish, 161/udp | Dell iDRAC9 with service tag, Dell Remote Access Group cert, Dell OID |
| `hpe-ilo` | 22 (`mpSSH`), 80 (redirects to 443), 443 iLO 5 login, Redfish, `/xmldata` fingerprint, 161/udp | HPE iLO 5 2.81 on a ProLiant DL360 Gen10 |
| `cisco-switch` | 22 (`Cisco-1.25`), 23 `User Access Verification`, 80 IOS HTTP (Basic auth), 4786 Smart Install, 161/udp | Catalyst 2960-X on IOS 15.2(7)E8 |
| `juniper-srx` | 22, 80 (redirects to 443), 443 J-Web login, 161/udp | Juniper SRX300 on Junos 21.4 |
| `synology-nas` | 22 OpenSSH 8.2, 139/445 SMB2 (Samba), 5000 and 5001 DSM sign-in and `/webapi` login API, 161/udp | Synology DS920+ on DSM 7.2 (SYNOLOGY-SYSTEM-MIB model, serial and version) |
| `mitel-micollab` | 22, 80 (redirects to 443), 443 MiCollab end-user portal, AWV conferencing and MSL server-manager logins, 10074/udp (log only) | MiCollab 9.8 on Mitel Standard Linux |
| `mitel-mbg` | 22, 443 server-manager login, 6801/6802 teleworker, SIP 5060 udp and tcp, 5061 TLS, 10074/udp (log only) | MiVoice Border Gateway 12 |
| `citrix-netscaler` | 22, 80 (redirects to 443), 443 Gateway logon (`/logon/LogonPoint/`, `/vpn/index.html`), OpenID endpoint, 161/udp | NetScaler 14.1 Gateway (Citrix enterprise OID) |
| `cisco-cucm` | 22, 80 and 8080 (redirect), 443 and 8443 CM Administration and Self Care logins, AXL (Basic auth), UDS, 6970 TFTP-over-HTTP, SIP 5060 udp and tcp, 5061, 2000 SCCP, 161/udp | Cisco Unified CM 14 |
| `veeam-backup` | 135, 445 SMB2, 3389 RDP, 9443 Enterprise Manager login and REST API, 9401 Backup Service, 9392, 6160 | Veeam Backup & Replication 12 on Windows |
| `fortigate` | 22, 80 (redirects to 443), 443 admin login (`/logincheck`) and SSL-VPN portal (`/remote/logincheck`), 161/udp | FortiGate 60F on FortiOS 7.2.8 (`xxxxxxxx-xxxxx` server header, Fortinet OIDs) |
| `paloalto-globalprotect` | 22, 80 (redirects to 443), 443 GlobalProtect portal, `prelogin.esp` and PAN-OS management login, 161/udp | PA-440 on PAN-OS 10.2 |
| `sonicwall` | 22, 80 (redirects to 443), 443 SonicOS 7 login, `/api/sonicos/` and SSL-VPN Virtual Office, 161/udp | SonicWall TZ370 on SonicOS 7.0.1 |
| `exchange-owa` | 25 SMTP (AUTH captured), 80 (redirects to 443), 135, 443 OWA forms login, EWS, ActiveSync, MAPI and Autodiscover with NTLM, 445 | Exchange Server 2019 CU14 on IIS 10 |

What each decoy captures:
- **FTP, Telnet, SSH, web forms:** the username and password in clear.
- **HTTP Basic auth on any path:** the username and password. Credential-spraying scripts favour Basic auth.
- **SNMP:** the community string, PDU type and OIDs. SET requests are always refused.
- **SMB and RDP (NLA):** `DOMAIN\user` and the workstation name from NTLM, plus the RDP `mstshash`
  cookie. NetNTLMv2 responses are discarded unless `store_ntlm_hashes = true`.
- **JetDirect:** the PJL commands and job size, never the job content.
- **Script-driven logins:** the pages that sign in from JavaScript are captured too. That covers
  the UniFi and iLO JSON login APIs, iDRAC's `user`/`password` request headers, the vSphere SSO
  `CastleAuthorization` header, DSM's `/webapi/entry.cgi`, FortiGate's `/logincheck` and the
  SonicOS `/api/sonicos/auth` Basic login. Each gives the username and password in clear.
- **Exploit detection (every HTTP decoy), at two levels, each shown with the request:**
  - **EXPLOIT ATTEMPT:** an actual attack. That means a shell-injection, traversal, SQL-injection
    or Log4Shell (`${jndi:`) payload, a body POSTed to a known-vulnerable endpoint, or a request
    whose mere GET is the exploit, such as the FortiOS SSL-VPN traversal or J-Web `PHPRC`.
    Someone is trying to break in.
  - **Vulnerability probe:** a check for whether a known-vulnerable endpoint exists, such as the
    Zyxel ZTP handler (CVE-2022-30525), D-Link HNAP, Exchange, Citrix, or `.env`/`.git` grabs.
    This is what `nmap -sC` and mass scanners do. It's still an intruder, but one looking, not
    yet attacking.
- **Cisco Smart Install (4786):** any connection is flagged as a vulnerability probe. Nothing
  legitimate touches it once a switch is deployed, and it is scanned for CVE-2018-0171.
- **SIP (5060 udp and tcp, 5061 TLS):** the method, From/To/Contact users and User-Agent of every
  request. `OPTIONS` gets a 200 and `REGISTER`/`INVITE` a Digest challenge, like a real PBX; a
  request carrying a digest is logged as a login with the digest response (never stored as a
  password). Scanners such as SIPVicious (`friendly-scanner`) are flagged as probes. It never
  proxies or relays, a reply is never bigger than its request, and replies are rate limited per
  source, so it cannot be used for amplification.
- **SMTP (Exchange persona):** `AUTH PLAIN` and `AUTH LOGIN` usernames and passwords. Mail is never
  accepted or relayed.
- **NTLM over HTTP (Exchange persona):** EWS, ActiveSync, MAPI and Autodiscover answer an NTLM or
  Negotiate handshake with a real challenge, so the client sends `DOMAIN\user` and its workstation
  name, as the SMB decoy does.
- **Mitel TP-240 (10074/udp):** every datagram is logged as a probe for CVE-2022-26143, and the
  `call.startblast` command as an attempt. Nothing is ever sent back.
- **Veeam (9401, 9392, 6160):** touching 9401 is a probe for CVE-2023-27532; a credential-dump call
  or .NET deserialisation gadget (CVE-2024-40711) in the payload is an attempt.
- **Edge and UC signatures (1.1.0), attempts unless marked probe:** CitrixBleed (oversized Host on
  the OpenID endpoint; a plain GET is a probe), NetScaler CVE-2023-3519 and CVE-2019-19781,
  FortiOS CVE-2018-13379, CVE-2022-40684 (`Forwarded` / "Report Runner") and CVE-2024-21762, PAN-OS
  CVE-2024-3400 and CVE-2024-0012 (`X-PAN-AUTHCHECK: off`), SonicWall Shellshock and SQL injection,
  Exchange ProxyLogon, ProxyShell and ProxyNotShell, Mitel MiCollab CVE-2024-41713, CVE-2024-55550,
  CVE-2024-47223 and CVE-2024-35286, and Cisco UCM UDS user enumeration and TFTP config harvesting
  (probes).

**Naming:** never put your organisation's name in a decoy hostname. Use the names the real devices
carry. Printers and UPS cards usually keep the factory defaults: HP Jetdirect uses `NPI` plus the
last six hex digits of the MAC (for example `NPI5E219A`), and APC cards are often left unnamed or
named after their rack. Servers should follow your real server naming scheme.

Pick the persona that fits the VLAN:
- **Server and management VLANs:** a UPS card, `dell-idrac` or `hpe-ilo` (a BMC login gives
  console access to the server underneath, so intruders hunt them), or `vcenter`.
- **Network management VLANs:** `cisco-switch`, `unifi-controller`, `zyxel-usg` or `juniper-srx`.
  Match whatever kit you actually run.
- **User and voice VLANs:** a printer.
- **Storage and backup VLANs:** `synology-nas` or `veeam-backup`. Ransomware crews hunt NAS boxes
  and backup servers, and delete the backups, before they encrypt.
- **Voice VLANs and UC server networks:** `mitel-micollab`, `mitel-mbg` or `cisco-cucm`, matching
  your phone system.
- **Server VLANs where users reach mail:** `exchange-owa`. Intruders go after Exchange for
  credentials and for a foothold with domain rights.
- **Internal side of the edge, and DMZs:** `citrix-netscaler`, `fortigate`,
  `paloalto-globalprotect` or `sonicwall`, matching your real gateway, or `linux-server` /
  `windows-server` for whatever really lives there. Keep these decoys on internal and DMZ networks
  only: the real products are hammered by bots on the internet, so an internet-facing decoy would
  alert all day and tell you nothing.

### MAC OUIs

nmap reports the vendor from the MAC OUI, but only to hosts on the same L2 segment; routed scans
see the router's MAC. On the decoy's own VLAN, a VMware `00:50:56` MAC under a "printer" persona
gives the game away.
- **Best:** copy the OUI of a real device of the same make on that VLAN (from your firewall's ARP
  table, or `Get-NetNeighbor`), and randomise the last three bytes.
- Typical OUIs, to check against the IEEE register: APC `00:C0:B7` / `28:29:86`. HP printers use
  several, for example `3C:52:82`, `10:E7:C6` and `00:68:EB`.
- `vcenter`, `linux-server` and `windows-server` should keep the VMware MAC: those are VMs anyway.
- A custom MAC needs **MAC address changes = Accept** and **Forged transmits = Accept** on its
  port group. Set those on a dedicated flytrap port group per VLAN, not the shared one.

### Multi-VLAN

There are two ways, and they can be mixed:
- **One vmxnet3 adapter per VLAN** (simplest), each on that VLAN's port group, for example
  `extra_interfaces = nic2,linux-server,198.51.100.20/24,198.51.100.1;nic3,apc-ups,203.0.113.20/24,203.0.113.1`.
  vSphere adapters 1 to 4 map to nic1 to nic4. Beyond four, use `match_mac` in the TOML.
  From 1.2.1 each nicN is pinned to its adapter's MAC the first time it is applied
  (`/etc/flytrap/nicmap.json`), so adding or hot-adding an adapter later cannot move existing
  decoys onto other networks. A new nicN takes adapter N if that one is free, otherwise the first free adapter. An explicit
  `match_mac` always wins; delete `nicmap.json` and run `sudo flytrap-apply` to re-pin from scratch.
- **One trunk adapter** on a VLAN 4095 port group, with 802.1Q sub-interfaces in the guest. Set
  `vlan = 16` for the primary, plus `nic1.40,apc-ups,...;nic1.100,hp-laserjet,...`.

Each decoy gets its own routing table and source rule, so replies leave by the interface the
probe arrived on. Without that, the firewall would drop the asymmetric replies. Only the
management interface holds the main default route. DNS, NTP, syslog and mail API traffic all
leave through it. Use a static address on every decoy except a DHCP management interface.

On the firewall:
- Allow traffic **into** the decoy addresses from everywhere internal. Do not filter the lure.
- Allow traffic **out** from the management address only: TCP 443 to your mail provider's API host, DNS, NTP and syslog.
- Turn on session logging for both.

## Test procedure

Run this from a workstation that is **not** in the whitelist. An admin IP is fine: only the
admin SSH port is exempt from alerts.

```bash
ssh -p 22222 ftadmin@<decoy-ip>
sudo flytrap-status            # config, listeners, allow-sets, spooled alerts, last events
sudo flytrap-test-email        # proves key, sender and recipient; prints "sent"
```

Then, from the test workstation, run these within about a minute of each other:

```bash
nmap -sS -sV -p- <decoy-ip>                 # add -sU -p161 for SNMP
ftp <decoy-ip>                              # user anonymous / pass test@  (or apc / apc)
curl -u admin:admin http://<decoy-ip>/      # HTTP Basic
```

Expect **one** email, 45 seconds after the last packet (at most 5 minutes after the first). It
shows:
- the source IP and its reverse DNS;
- the persona and decoy address;
- "port scan", the decoy services hit and the probed port ranges;
- every username and password tried.

Repeating the test from the same IP within the hour sends nothing until the hour is up. Then
one "continued activity" digest arrives. To re-test at once, run `sudo systemctl restart flytrap`.

## Whitelisting your own scanners

Put the scanner addresses in the `whitelist` property, or under `[whitelist] sources` followed by
`sudo flytrap-apply`. Whitelisted traffic still goes to the event log and syslog, tagged
`"whitelisted": true`, but is never emailed. List only the scanner hosts themselves, never a
subnet with users in it: an attacker on a whitelisted host is invisible.

Print servers and monitoring tools often sweep a subnet with SNMP to discover devices. To quiet
that without hiding the host completely, list it for SNMP only, in the `whitelist_snmp` property or:

```toml
[whitelist]
snmp = ["192.0.2.60"]
```

Its SNMP queries are then logged as whitelisted and never emailed. A login, port scan or any other
contact from the same host still alerts. Better still, exclude the decoys from that tool's discovery
range.

In the other direction, exclude the decoy IPs from scheduled scans if they clutter the scanner's
reports. Do not add the decoys to any monitoring system that polls SNMP or HTTP. That would
trigger alerts, and a decoy that has to be whitelisted for monitoring has been deployed wrong.

## Alerting rules

<p align="center"><img src="docs/brand/email-alert.png" alt="Example Flytrap alert email" width="420"></p>

- **One incident per source IP.** Every event joins it: a SYN to any port, a connect, a login, an
  SNMP request or an HTTP request.
- **When the email goes:** once the source has been quiet for `quiet_seconds` (45), or
  `max_hold_seconds` (300) after its first packet, whichever comes first.
- **Cooldown:** then `cooldown_seconds` (3600). New activity during it is collected into one
  follow-up digest; a quiet source produces nothing more.
- **Logins don't wait:** a login or exploit attempt during the cooldown is sent as a follow-up
  once the source is quiet again, no sooner than `login_followup_seconds` (300) after the last
  email. A brute force therefore produces at most one email per source every 5 minutes.
- **Global caps:** `max_emails_per_hour` (30) and `max_emails_per_day` (200). Incidents over a
  cap wait their turn rather than being dropped, and logins and exploits go first. Shutdown sends
  what is due but keeps the caps.
- **Floods:** at most `max_open_incidents` (5000) sources are tracked at once. When the table is
  full, the stalest scan-only incident that has not been emailed makes room; a login or exploit
  always gets in.
- **Forged addresses:** an incident made only of UDP or bare SYN packets says so in the email,
  because those can carry a spoofed source. A completed TCP connection proves the address.
- **Port scan:** `portscan_ports` (4) distinct ports within `portscan_window` (60 s). A raw
  socket also sees probes to closed ports, so SYN, NULL, FIN and Xmas scans all count.
- **Outbound:** packets the appliance itself tries to send and the firewall blocks alert as
  `OUTBOUND BLOCKED`. A decoy that tries to reach out has probably been compromised.
- **Delivery failures:** if the mail API is unreachable, messages spool to
  `/var/lib/flytrap/outbox` and are retried every minute.
- **Syslog:** RFC 5424 with a JSON body. Each event is one line, budgeted at 60 lines per
  source per minute (300 for logins and exploits), plus one `incident_summary` line per email.
  TCP syslog goes through a bounded queue, so a dead collector never stalls the decoys.
- **Local log:** `/var/log/flytrap/events.jsonl`, kept for 90 days and rotated early at 200 MB.
  Past 256 MB, or with under 512 MB free, only logins and exploits are written; under 128 MB
  free, nothing is.
- **Weekly check-in:** a decoy nobody touches never emails, so silence alone cannot tell "quiet"
  from "dead". From 1.2.3 the appliance sends a check-in every `heartbeat` ("Mon 09:00" UTC by
  default): the decoys are running, and the week's alerts, logins and exploit attempts. If it
  stops arriving, the appliance is down or cannot reach the mail API. A slot missed while the
  appliance was off is sent when it is back. Set `heartbeat = "off"` under `[alerts]` to turn it
  off, or run `sudo flytrap-test-email --heartbeat` to send one now.

Captured passwords may be real ones, typed by mistake. Protect the alert mailbox and the syslog
store accordingly.

## Hardening

**No real services on the decoy interfaces.**
- Every decoy is a stub in one Python process.
- It runs as user `flytrap`, with only `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW`.
- A strict systemd sandbox applies: read-only OS, no home directory, no new privileges, a
  syscall filter and a 512 MB memory cap.
- Each listener is bound to its own interface.
- Connection limits per source and in total are counted before any TLS handshake.
- SNMP replies are capped at four times the request (300 to 1400 bytes) and rate limited per
  source and overall, so a decoy cannot be used to amplify traffic at a spoofed victim.

**Admin SSH.**
- OpenSSH on port `22222`, user `ftadmin`, key only, with no forwarding, tunnels or agent.
- nftables allows it only from `admin_ips`, and only on the management interface. If the
  management adapter cannot be found, admin SSH is closed rather than open on every interface.
- Config values reach nftables and systemd-networkd only as parsed addresses, MACs and host
  names, so a stray character in a setting cannot add rules.
- The root and `ftadmin` passwords are locked.

**Egress allow-list** (nftables, default drop):
- DNS and NTP to the configured servers;
- syslog to the configured host;
- TCP 443 to the mail provider's API host, for the `flytrap` and root users only;
- the Debian mirrors, or the proxy, for user `_apt` only;
- replies to inbound probes.

`flytrap-dnsallow` refreshes the mail API and Debian address sets every 10 minutes. Anything
else is logged and alerted. Nothing is forwarded, and IPv6 is disabled.

**Updates.** `unattended-upgrades` applies Debian security and stable updates daily. When one needs
a restart (a new kernel), `flytrap-reboot.timer` restarts the appliance at `reboot_time`, local time.
If a restart is still outstanding after a day, the appliance emails the alert recipients, then
weekly until it is done; `flytrap-status` and the weekly check-in show it too. Versions before
1.2.8 install updates but never restart by themselves: restart those by hand, or upgrade.

**Kernel.** ptrace, BPF and dmesg are restricted, USB storage and unused protocols are
blacklisted, and the journal is persistent.

## Operations

| Task | Command |
|---|---|
| Health | `sudo flytrap-status` |
| Change config | edit `/etc/flytrap/flytrap.toml`, then `sudo flytrap-apply` (applies network changes live from 1.2.1; before that, reboot or `sudo systemctl restart systemd-networkd`) |
| Set or rotate the mail API key | `sudo flytrap-set-key` (prompts with input hidden, restarts, sends a test email). If your terminal can't paste into a hidden prompt, pipe it in from a file: `Get-Content -Raw key.txt \| ssh -p 22222 ftadmin@<ip> sudo flytrap-set-key` |
| Live events | `sudo tail -f /var/log/flytrap/events.jsonl` or `journalctl -u flytrap -f` |
| Check config | `PYTHONPATH=/opt/flytrap python3 -m flytrap --check` |
| Upgrade in place | `sudo flytrap-upgrade flytrap-update-X.Y.Z.tar.gz` (see below) |
| Upgrade from an attached update ISO | reboot, or `sudo flytrap-upgrade --iso` |
| Undo the last upgrade | `sudo flytrap-upgrade --rollback` |
| Send the weekly check-in now | `sudo flytrap-test-email --heartbeat` |
| Installed version | `sudo flytrap-upgrade --version` |

### Upgrading in place

From 1.1.0, each release carries an update bundle beside the OVA:
`flytrap-update-X.Y.Z.tar.gz` and its signature `flytrap-update-X.Y.Z.tar.gz.sig`. Installing it
keeps the VM, its MAC addresses, configuration, mail key, TLS certificates and decoy SSH host keys
exactly as they are; only Flytrap's own software changes.

There are two ways to install it.

**Update ISO (no file copying).** The release also carries `flytrap-update-X.Y.Z.iso`, which holds
the bundle and its signature. Check the ISO against its `.sha256`, attach it to the VM's CD drive
and reboot. At boot, `flytrap-upgrade-iso.service` installs the update if it is signed by the
release key and newer than what is installed. Otherwise it does nothing, so the ISO can stay
attached. To install without a reboot, run `sudo flytrap-upgrade --iso` over admin SSH.

The OVA ships without a CD drive. If the VM has none, add a CD/DVD drive in **Edit Settings**
first (an IDE drive needs the VM powered off). Without one, `/dev/sr0` does not exist and the mount
fails.

**Over SSH.**
1. Download both files from the release page.
2. Copy them to the appliance over admin SSH:
   `scp -P 22222 flytrap-update-1.2.8.tar.gz* ftadmin@<ip>:`
3. Run `sudo flytrap-upgrade flytrap-update-1.2.8.tar.gz`.

The upgrader:
- checks the signature against the release key the appliance shipped with
  (`/opt/flytrap/release-signers`), and refuses anything unsigned, re-signed or altered;
- refuses to install the same or an older version unless you pass `--force`;
- backs up every file it will replace (the last two backups are kept in
  `/var/lib/flytrap-upgrade`);
- installs the new files, then runs `flytrap-apply`, which re-renders the firewall, sshd and
  network files from your unchanged `flytrap.toml` and restarts the service;
- checks the service stays up, and puts the previous version back on its own if it does not.

`sudo flytrap-upgrade --rollback` restores the version before the last upgrade at any time.

The appliance never downloads anything itself, so its outbound firewall stays as tight as before.
Debian packages, including the kernel, keep updating through unattended-upgrades as they always
have; `flytrap-upgrade` covers Flytrap's own code.

**From 1.0.x (one time only).** 1.0.x has neither the upgrader nor the release key, so you vouch
for the update yourself with its published SHA-256.

The easiest way is to check the update ISO against its `.sha256` on the release page and attach it
to the VM's CD drive. Then, over admin SSH:

```
sudo mount -o ro /dev/sr0 /mnt && sudo sh /mnt/install.sh; sudo umount /mnt
```

Or, with the bundle copied over by SCP, run the upgrader that is inside it:

```
tar -xzf flytrap-update-1.2.8.tar.gz flytrap-update/upgrade.py
sudo python3 flytrap-update/upgrade.py --sha256 <checksum from the release page> flytrap-update-1.2.8.tar.gz
```

After that the appliance holds the release key and later upgrades are checked by signature.

**Releasing (maintainers).** `python3 build/make_update.py --version X.Y.Z --sign <release key>`
builds the bundle from the committed `rootfs/`, signs it with `ssh-keygen -Y sign -n
flytrap-update` and checks the signature against `rootfs/opt/flytrap/release-signers`. Then
`build/make_update_iso.sh X.Y.Z` wraps the signed bundle in the update ISO, and
`build/make_hyperv_zip.sh X.Y.Z` packs the Hyper-V download from the OVA. Keep the private key
off the build VM and out of the repository.

## Known limits

- **Low interaction by design.** A careful attacker who completes a TLS handshake, or reads the
  SSH key-exchange algorithms (paramiko, not OpenSSH), can tell it is a decoy. By then the
  tripwire has already fired.
- **OS fingerprint.** nmap `-O` sees a Linux TCP stack whatever the persona. Printers and UPS
  cards run embedded Linux anyway; only the Windows persona does not match.
- **SMB 3.1.1.** Clients that insist on SMB 3.1.1 only are refused at negotiate. This is not the
  Windows default, and the connection is still alerted.
- **vSphere compatibility.** Deployed and alerting in production through vCenter on ESXi 8.
  The hardware version is 14, so the OVA runs on ESXi 6.7 and later.
  The guest type is `debian10_64Guest` because ESXi only accepts the Debian 11 and 12 types on
  hardware version 19 and later. Debian 12 runs normally under the Debian 10 type. To use the
  newer type, upgrade the VM's compatibility first, then change Guest OS in VM Options.

## Licence

Flytrap is free software under the [GNU Affero General Public License v3.0](LICENSE). It is
provided without warranty. Website: [www.opensecame.com/flytrap](https://www.opensecame.com/flytrap/). An
[OpenSecame](https://www.opensecame.com/) project, from
the same stable as [VulnVerdict](https://github.com/OpenSecame/VulnVerdict).
