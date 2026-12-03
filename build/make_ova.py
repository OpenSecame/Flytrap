#!/usr/bin/env python3
"""Wrap a stream-optimised VMDK into an OVA with vApp properties for the flytrap.

usage: make_ova.py --vmdk disk.vmdk --capacity-bytes N --version 1.2.3 --out Flytrap-1.2.3.ova
"""
import argparse
import hashlib
import os
import tarfile
from xml.sax.saxutils import escape, quoteattr

PERSONAS = ["hp-laserjet", "apc-ups", "vcenter", "linux-server", "windows-server",
            "zyxel-usg", "unifi-controller", "dell-idrac", "hpe-ilo", "cisco-switch", "juniper-srx", "synology-nas",
            "mitel-micollab", "mitel-mbg", "citrix-netscaler", "cisco-cucm", "veeam-backup", "fortigate",
            "paloalto-globalprotect", "sonicwall", "exchange-owa"]

# key, label, description, default, category, extra attributes
PROPS = [
    ("persona", "Persona", "What the decoy pretends to be on its first network adapter.", "apc-ups", "1. Decoy",
     {"qualifiers": "ValueMap{" + ",".join(f'"{p}"' for p in PERSONAS) + "}"}),
    ("hostname", "Hostname", "Name shown in banners, SNMP sysName, TLS certificate and NTLM. Make it match "
     "the naming scheme of real kit on that VLAN.", "", "1. Decoy", {}),
    ("ip", "IP address (CIDR)", "e.g. 192.0.2.41/24, or dhcp.", "dhcp", "2. Network", {}),
    ("gateway", "Gateway", "Default gateway for adapter 1.", "", "2. Network", {}),
    ("vlan", "802.1Q VLAN on adapter 1", "0 when the port group tags (normal). Set only when adapter 1 is on a "
     "trunk (VLAN 4095) port group.", "0", "2. Network", {}),
    ("mac", "MAC address override", "Optional, e.g. 00:c0:b7:xx:xx:xx for an APC persona. Needs MAC address "
     "changes and forged transmits accepted on the port group. Blank keeps the VMware MAC.", "", "2. Network", {}),
    ("extra_interfaces", "Extra decoy interfaces",
     "Semicolon-separated list of iface,persona,ip/cidr,gateway[,hostname[,mac]]. iface is nic2, nic3, or "
     "nic1.40 for a VLAN sub-interface on a trunk adapter.", "", "2. Network", {}),
    ("dns", "DNS servers", "Comma-separated. Required: alerts need to resolve the mail provider's API.", "",
     "2. Network", {}),
    ("ntp", "NTP servers", "Comma-separated.", "", "2. Network", {}),
    ("organisation", "Organisation", "Your organisation's name, e.g. Acme Widgets Ltd. Shown in alerts and used to "
     "derive the domain names below when they are blank.", "", "1. Decoy", {}),
    ("domain", "NetBIOS domain", "Domain the SMB/RDP decoys announce in their NTLM challenge. Use your real AD "
     "domain. Blank = derived from Organisation (ACMEWIDGETS), else CORP.", "", "1. Decoy", {}),
    ("dns_domain", "DNS domain", "DNS domain the SMB/RDP decoys announce. Blank = derived from Organisation "
     "(acmewidgets.local), else corp.local.", "", "1. Decoy", {}),
    ("mgmt", "Management interface", "shared = admin SSH on adapter 1 (admin IPs only). Or nicN:ip/cidr:gateway "
     "for a dedicated management adapter, which then holds the default route.", "shared", "3. Management", {}),
    ("admin_ips", "Admin source IPs", "Comma-separated IPs/CIDRs allowed to reach admin SSH.", "", "3. Management", {}),
    ("admin_ssh_port", "Admin SSH port", "Admin sshd port (decoy SSH, if any, stays on 22).", "22222",
     "3. Management", {}),
    ("admin_ssh_key", "Admin SSH public key", "OpenSSH public key for user ftadmin. Password login is disabled.",
     "", "3. Management", {}),
    ("admin_password_hash", "Console password hash (optional)", "SHA-512 crypt hash ($6$...) for ftadmin on the "
     "VM console only. Never a plain password.", "", "3. Management", {}),
    ("mail_provider", "Mail provider", "Transactional mail API used for alerts. API keys only: no SMTP or "
     "Microsoft 365 credentials are ever stored on the appliance.", "sendgrid", "4. Alerting",
     {"qualifiers": 'ValueMap{"sendgrid","brevo","mailgun","postmark","resend","mailjet","ses"}'}),
    ("alert_to", "Alert recipients", "Comma-separated mailbox(es) for alerts. Required.", "",
     "4. Alerting", {}),
    ("alert_from", "Alert sender", "Required. An address your mail provider has verified (domain authentication "
     "or single-sender verification).", "", "4. Alerting", {}),
    ("mail_api_key", "Mail API key", "Send-only key for the provider. Mailjet: APIKEY:SECRET. SES: "
     "ACCESSKEYID:SECRET for an IAM user allowed only ses:SendEmail. Copied to a root-only file on first boot; "
     "blank this property afterwards.", "", "4. Alerting", {"password": "true"}),
    ("mail_region", "Mail region", "Mailgun: eu or us (default us). SES: AWS region, e.g. eu-west-2. Others: blank.",
     "", "4. Alerting", {}),
    ("syslog", "Syslog target", "udp://host:514 or tcp://host:514. Blank = off.", "", "4. Alerting", {}),
    ("whitelist", "Scanner whitelist", "Comma-separated IPs/CIDRs of your own vulnerability scanners: logged, "
     "never emailed.", "", "4. Alerting", {}),
    ("whitelist_snmp", "SNMP-only whitelist", "Comma-separated IPs/CIDRs (print servers, monitoring) whose SNMP "
     "queries are logged but never emailed. Anything else they do still alerts.", "", "4. Alerting", {}),
    ("snmp_communities", "SNMP communities answered", "Communities the SNMP decoy answers (all are logged).",
     "public", "4. Alerting", {}),
    ("apt_proxy", "APT proxy", "Optional http://ip:port for security updates; otherwise Debian mirrors direct.",
     "", "5. Updates", {}),
    ("reboot_time", "Update reboot time", "HH:MM local time for reboots after kernel updates.", "03:30",
     "5. Updates", {}),
]


def product_section(version: str) -> str:
    out = ['    <ProductSection ovf:required="false">',
           "      <Info>Flytrap settings, read once on first boot</Info>",
           "      <Product>Flytrap</Product>", 
           f"      <Version>{escape(version)}</Version>", f"      <FullVersion>{escape(version)}</FullVersion>"]
    cat = None
    for key, label, desc, default, category, extra in PROPS:
        if category != cat:
            out.append(f"      <Category>{escape(category)}</Category>")
            cat = category
        attrs = [f'ovf:key="flytrap.{key}"', 'ovf:type="string"', 'ovf:userConfigurable="true"',
                 f"ovf:value={quoteattr(default)}"]
        if "qualifiers" in extra:
            attrs.append(f"ovf:qualifiers={quoteattr(extra['qualifiers'])}")
        if extra.get("password"):
            attrs.append('ovf:password="true"')
        out.append(f"      <Property {' '.join(attrs)}>")
        out.append(f"        <Label>{escape(label)}</Label>")
        out.append(f"        <Description>{escape(desc)}</Description>")
        out.append("      </Property>")
    out.append("    </ProductSection>")
    return "\n".join(out)


def ovf(name: str, vmdk_name: str, vmdk_size: int, capacity: int, version: str) -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
  xmlns:cim="http://schemas.dmtf.org/wbem/wscim/1/common"
  xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
  xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData"
  xmlns:vmw="http://www.vmware.com/schema/ovf" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <References>
    <File ovf:id="file1" ovf:href="{vmdk_name}" ovf:size="{vmdk_size}"/>
  </References>
  <DiskSection>
    <Info>Virtual disk information</Info>
    <Disk ovf:diskId="vmdisk1" ovf:fileRef="file1" ovf:capacity="{capacity}" ovf:capacityAllocationUnits="byte"
      ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>
  </DiskSection>
  <NetworkSection>
    <Info>Decoy network</Info>
    <Network ovf:name="Decoy"><Description>Port group of the first decoy VLAN</Description></Network>
  </NetworkSection>
  <VirtualSystem ovf:id="{name}">
    <Info>Internal-network flytrap appliance</Info>
    <Name>{name}</Name>
    <OperatingSystemSection ovf:id="96" vmw:osType="debian10_64Guest">
      <Info>Debian GNU/Linux 12 (64-bit)</Info>
    </OperatingSystemSection>
    <VirtualHardwareSection ovf:transport="com.vmware.guestInfo">
      <Info>Virtual hardware requirements</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>{name}</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>vmx-14</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:AllocationUnits>hertz * 10^6</rasd:AllocationUnits>
        <rasd:Description>Number of Virtual CPUs</rasd:Description>
        <rasd:ElementName>1 virtual CPU(s)</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>1</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>
        <rasd:Description>Memory Size</rasd:Description>
        <rasd:ElementName>1024MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>1024</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:Address>0</rasd:Address>
        <rasd:Description>SCSI Controller</rasd:Description>
        <rasd:ElementName>SCSI controller 0</rasd:ElementName>
        <rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>VirtualSCSI</rasd:ResourceSubType>
        <rasd:ResourceType>6</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>0</rasd:AddressOnParent>
        <rasd:ElementName>Hard disk 1</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource>
        <rasd:InstanceID>4</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>7</rasd:AddressOnParent>
        <rasd:AutomaticAllocation>true</rasd:AutomaticAllocation>
        <rasd:Connection>Decoy</rasd:Connection>
        <rasd:Description>VMXNET3 ethernet adapter on "Decoy"</rasd:Description>
        <rasd:ElementName>Network adapter 1</rasd:ElementName>
        <rasd:InstanceID>5</rasd:InstanceID>
        <rasd:ResourceSubType>VmxNet3</rasd:ResourceSubType>
        <rasd:ResourceType>10</rasd:ResourceType>
      </Item>
      <vmw:Config ovf:required="false" vmw:key="tools.syncTimeWithHost" vmw:value="false"/>
      <vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="bios"/>
    </VirtualHardwareSection>
{product_section(version)}
    <AnnotationSection ovf:required="false">
      <Info>Notes</Info>
      <Annotation>Flytrap {version}. Low-interaction decoys; any contact is alerted. Do not whitelist in monitoring.</Annotation>
    </AnnotationSection>
  </VirtualSystem>
</Envelope>
"""


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vmdk", required=True)
    ap.add_argument("--capacity-bytes", type=int, required=True)
    ap.add_argument("--version", default="1.2.3")
    ap.add_argument("--name", default="Flytrap")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    base = os.path.splitext(os.path.basename(a.out))[0]
    workdir = os.path.dirname(os.path.abspath(a.out))
    vmdk_name = f"{base}-disk1.vmdk"
    ovf_name, mf_name = f"{base}.ovf", f"{base}.mf"
    vmdk_path = os.path.join(workdir, vmdk_name)
    if os.path.abspath(a.vmdk) != vmdk_path:
        os.replace(a.vmdk, vmdk_path)
    ovf_path, mf_path = os.path.join(workdir, ovf_name), os.path.join(workdir, mf_name)
    with open(ovf_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(ovf(a.name, vmdk_name, os.path.getsize(vmdk_path), a.capacity_bytes, a.version))
    with open(mf_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"SHA256({ovf_name})= {sha256(ovf_path)}\n")
        fh.write(f"SHA256({vmdk_name})= {sha256(vmdk_path)}\n")
    # OVA = ustar tar with the descriptor first
    with tarfile.open(a.out, "w", format=tarfile.USTAR_FORMAT) as tar:
        for name in (ovf_name, mf_name, vmdk_name):
            info = tar.gettarinfo(os.path.join(workdir, name), arcname=name)
            info.uid = info.gid = 64
            info.uname = info.gname = "someone"
            info.mode = 0o644
            with open(os.path.join(workdir, name), "rb") as fh:
                tar.addfile(info, fh)
    for f in (ovf_path, mf_path, vmdk_path):
        os.remove(f)
    print(f"{a.out}: {os.path.getsize(a.out) / 1048576:.0f} MB")


if __name__ == "__main__":
    main()
