"""Connection-attempt sensor.

A raw IPPROTO_TCP socket sees every inbound TCP segment after the firewall, so SYNs to closed
ports (nmap -sS, half-open scans) are counted as well as connects to decoys. A raw UDP socket
does the same for UDP probes. Only unicast traffic addressed to this appliance counts.
Also follows the kernel log for outbound packets the firewall dropped: a decoy that tries to
reach out is a strong sign it has been compromised.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import socket
import struct

from .events import Event

log = logging.getLogger("flytrap.sniffer")


class Sniffer:
    def __init__(self, hub, cfg):
        self.hub = hub
        self.cfg = cfg
        self.local: dict[str, str] = {}      # ip -> device
        self.ignore_udp = set(cfg.ignore_udp_ports)
        self.socks = []

    async def refresh_addresses(self):
        while True:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "/usr/bin/ip" if os.path.exists("/usr/bin/ip") else "/sbin/ip", "-j", "-4", "addr", "show", stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL)
                out, _ = await proc.communicate()
                local = {}
                for link in json.loads(out or b"[]"):
                    for a in link.get("addr_info", []):
                        if a.get("family") == "inet" and link.get("ifname") != "lo":
                            local[a["local"]] = link["ifname"]
                            self.hub.learn_address(a["local"], link["ifname"])
                self.local = local
            except Exception as exc:
                log.warning("address refresh failed: %s", exc)
            await asyncio.sleep(60)

    def start(self, loop):
        for proto in (socket.IPPROTO_TCP, socket.IPPROTO_UDP):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                s.setblocking(False)
            except PermissionError:
                log.error("raw socket needs CAP_NET_RAW; half-open scan detection disabled")
                return
            loop.add_reader(s.fileno(), self._read, s, proto)
            self.socks.append(s)
        log.info("sniffer running (TCP SYN + UDP)")

    def _read(self, s, proto):
        for _ in range(256):
            try:
                pkt = s.recv(256)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            self._parse(pkt, proto)

    def _parse(self, pkt: bytes, proto: int):
        if len(pkt) < 20:
            return
        ihl = (pkt[0] & 0x0F) * 4
        src = socket.inet_ntoa(pkt[12:16])
        dst = socket.inet_ntoa(pkt[16:20])
        device = self.local.get(dst)
        if device is None or src == dst or src.startswith("127."):
            return
        if len(pkt) < ihl + 8:
            return
        sport, dport = struct.unpack_from("!HH", pkt, ihl)
        if proto == socket.IPPROTO_TCP:
            if len(pkt) < ihl + 14:
                return
            flags = pkt[ihl + 13]
            if flags & 0x12 == 0x02:              # SYN without ACK: connection attempt
                kind_note = ""
            elif flags & 0x16 == 0:               # no SYN/ACK/RST: NULL, FIN or Xmas scan
                kind_note = "stealth scan flags 0x%02x" % flags
            else:
                return
            ev = Event(kind="syn", src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, proto="tcp",
                       detail={"note": kind_note} if kind_note else {})
        else:
            if dport in self.ignore_udp or sport in (53, 123):
                return
            ev = Event(kind="udp", src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, proto="udp")
        self.hub.emit(ev, device=device)


DROP_RE = re.compile(r"FT-OUT-DROP.*?SRC=(\S+) DST=(\S+).*?PROTO=(\S+)(?:.*?DPT=(\d+))?(?:.*?UID=(\d+))?")


async def watch_outbound_drops(hub, cfg):
    """Follow the kernel log for the firewall's outbound drop prefix."""
    if not cfg.alerts.alert_on_outbound_block:
        return
    while True:
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "/usr/bin/journalctl", "-k", "-f", "-n", "0", "-o", "cat", "--grep", "FT-OUT-DROP",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode("utf-8", "replace").strip()
                m = DROP_RE.search(text)
                if not m:
                    continue
                src, dst, proto, dpt, uid = m.groups()
                # one incident for all egress attempts, so a burst gives one email, not one per destination
                ev = Event(kind="outbound_blocked", src_ip="appliance-egress", dst_ip="",
                           dst_port=int(dpt or 0), proto=proto.lower(), service="firewall",
                           persona="appliance", iface="egress",
                           detail={"line": f"blocked {proto} {src} -> {dst}:{dpt or '-'} uid={uid or '?'}"})
                hub.emit(ev)
            await proc.wait()
        except FileNotFoundError:
            return
        except asyncio.CancelledError:
            if proc is not None and proc.returncode is None:
                proc.kill()
                await proc.wait()
            raise
        except Exception as exc:
            log.warning("outbound drop watcher: %s", exc)
        await asyncio.sleep(10)
