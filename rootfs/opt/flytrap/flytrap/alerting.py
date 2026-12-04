"""Per-source incident aggregation and alert email rendering (sending is in mailers.py).

One source IP = one incident. The first email goes out once the source has been quiet for
quiet_seconds, or max_hold_seconds after its first event, whichever comes first, so an nmap
run plus a login attempt a few seconds later produce a single summary. After that the source
is in cooldown: further activity is collected and sent as one follow-up digest when the
cooldown ends (nothing is sent if the source stayed quiet). A login or an exploit attempt during
the cooldown does not wait: its follow-up goes out once the source is quiet again, at most one
per source every login_followup_seconds. A global hourly cap stops a
distributed sweep from flooding the mailbox; held incidents go out as the cap frees up.
"""
from __future__ import annotations

import asyncio
import html
import logging
import socket
import time
from dataclasses import dataclass, field

from .events import Event, clean

log = logging.getLogger("flytrap.alerting")

MAX_EVENTS = 3000
MAX_CREDS = 200


@dataclass
class Incident:
    src: str
    first: float
    last: float
    ports: dict = field(default_factory=dict)        # (proto, port) -> count
    targets: set = field(default_factory=set)        # (dst_ip, proto, port)
    decoys: dict = field(default_factory=dict)       # dst_ip -> (iface, persona)
    services: set = field(default_factory=set)
    creds: list = field(default_factory=list)        # (service, user, password, extra)
    snmp: list = field(default_factory=list)         # (community/user, pdu, oids)
    http: list = field(default_factory=list)         # (method, path, ua)
    exploits: list = field(default_factory=list)     # (severity, signature, method, path, body)
    notes: list = field(default_factory=list)
    notes_more: int = 0
    kinds: dict = field(default_factory=dict)
    event_count: int = 0
    syn_times: list = field(default_factory=list)    # (ts, proto, port) for scan detection
    portscan: bool = False
    sent: bool = False
    sent_count: int = 0
    cooldown_until: float = 0.0
    new_since_sent: int = 0
    last_sent: float = 0.0
    urgent_since: float = 0.0     # first login/exploit attempt since the last email (0 = none)
    tcp_session: bool = False     # a completed TCP exchange: the source address cannot be forged

    def add(self, ev: Event, cfg):
        self.last = ev.ts
        self.event_count += 1
        self.kinds[ev.kind] = self.kinds.get(ev.kind, 0) + 1
        if ev.proto == "tcp" and ev.kind not in ("syn", "outbound_blocked"):
            self.tcp_session = True   # accepted connection: the handshake proves the address
        if self.sent:
            self.new_since_sent += 1
            if not self.urgent_since and (ev.kind == "login" or (
                    ev.kind == "exploit" and ev.detail.get("severity", "attempt") == "attempt")):
                self.urgent_since = ev.ts
        if ev.dst_port:
            key = (ev.proto, ev.dst_port)
            self.ports[key] = self.ports.get(key, 0) + 1
            if ev.dst_ip and len(self.targets) < 5000:
                self.targets.add((ev.dst_ip, ev.proto, ev.dst_port))
        if ev.dst_ip:
            self.decoys.setdefault(ev.dst_ip, (ev.iface, ev.persona))
        if ev.service:
            self.services.add(ev.service)
        if ev.kind == "login" and len(self.creds) < MAX_CREDS:
            extra = clean(ev.detail.get("extra", ""), 120)
            c = (ev.service, ev.username or "", ev.password if ev.password is not None else "", extra)
            if c not in self.creds:
                self.creds.append(c)
        elif ev.kind == "snmp" and len(self.snmp) < 50:
            s = (clean(ev.detail.get("community", ev.username or ""), 64), ev.detail.get("pdu", ""),
                 ", ".join(ev.detail.get("oids", [])[:4]))
            if s not in self.snmp:
                self.snmp.append(s)
        elif ev.kind == "http" and len(self.http) < 40:
            h = (ev.detail.get("method", ""), clean(ev.detail.get("path", ""), 120),
                 clean(ev.detail.get("ua", ""), 120))
            if h not in self.http:
                self.http.append(h)
        elif ev.kind == "exploit" and len(self.exploits) < 30:
            x = (ev.detail.get("severity", "attempt"), clean(ev.detail.get("signature", ""), 120),
                 ev.detail.get("method", ""), clean(ev.detail.get("path", ""), 160),
                 clean(ev.detail.get("body", ""), 160))
            if x[:4] not in [y[:4] for y in self.exploits]:
                self.exploits.append(x)
        elif ev.kind == "outbound_blocked":
            if len(self.notes) < 30:
                self.notes.append(clean(ev.detail.get("line", ""), 300))
        elif ev.detail.get("note"):
            n = clean(ev.detail["note"], 160)
            if n in self.notes:
                pass
            elif len(self.notes) < 8:
                self.notes.append(n)
            else:
                self.notes_more += 1   # e.g. dozens of nmap -sV service probes

        if ev.kind in ("syn", "udp", "connect") and ev.dst_port:
            self.syn_times.append((ev.ts, ev.proto, ev.dst_port))
            horizon = ev.ts - cfg.portscan_window
            if len(self.syn_times) > 4000 or self.syn_times[0][0] < horizon:
                self.syn_times = [t for t in self.syn_times if t[0] >= horizon][-4000:]
            if not self.portscan:
                distinct = {(p, n) for _, p, n in self.syn_times}
                if len(distinct) >= cfg.portscan_ports:
                    self.portscan = True
                    return True   # newly detected scan
        return False


def summarise_ports(ports) -> str:
    """Readable port list; big sweeps collapse to one line instead of thousands of ranges."""
    ports = sorted(set(ports))
    if len(ports) > 200:
        low = [p for p in ports if p < 1024]
        return (f"sweep of {ports[0]}-{ports[-1]} ({len(ports)} ports seen, {len(low)} below 1024; "
                "full list in the event log)")
    return compress_ports(ports)


def compress_ports(ports) -> str:
    """[21, 22, 23, 80, 81, 82] -> '21-23, 80-82'"""
    ports = sorted(set(ports))
    out, start, prev = [], None, None
    for p in ports:
        if start is None:
            start = prev = p
        elif p == prev + 1:
            prev = p
        else:
            out.append(f"{start}" if start == prev else f"{start}-{prev}")
            start = prev = p
    if start is not None:
        out.append(f"{start}" if start == prev else f"{start}-{prev}")
    return ", ".join(out)


class Aggregator:
    def __init__(self, cfg, mailer, is_decoy=None, on_summary=None, on_scan=None):
        self.cfg = cfg.alerts
        self.full_cfg = cfg
        self.mailer = mailer
        # is_decoy(dst_ip, proto, port) -> True if a decoy listens there
        self.is_decoy = is_decoy or (lambda dst, proto, port: False)
        self.on_summary = on_summary
        self.on_scan = on_scan
        self.incidents: dict[str, Incident] = {}
        self.sent_times: list[float] = []
        self.deferred_notice = 0
        self.dropped_sources = 0      # new sources turned away while the incident table was full
        self._dropped_logged = 0.0

    def _make_room(self, ev: Event) -> bool:
        """The table is full (a flood, probably from spoofed addresses). Evict the stalest incident
        that has not been emailed and holds no login or exploit. A newcomer that is itself only a
        scan is turned away if nothing can go; a login or exploit always gets in, so a flood
        cannot hide a real attack."""
        victim = None
        for src, inc in self.incidents.items():
            if inc.sent or self._urgent(inc):
                continue
            if victim is None or inc.last < self.incidents[victim].last:
                victim = src
        if victim is not None:
            del self.incidents[victim]
            self.dropped_sources += 1
            return True
        return ev.kind in ("login", "exploit")

    @staticmethod
    def _urgent(inc: Incident) -> bool:
        return bool(inc.creds or inc.exploits or inc.kinds.get("login") or inc.kinds.get("exploit"))

    def add(self, ev: Event):
        inc = self.incidents.get(ev.src_ip)
        if inc is None:
            if len(self.incidents) >= self.cfg.max_open_incidents and not self._make_room(ev):
                self.dropped_sources += 1
                return
            inc = self.incidents[ev.src_ip] = Incident(src=ev.src_ip, first=ev.ts, last=ev.ts)
        if inc.event_count >= MAX_EVENTS and ev.kind in ("syn", "udp", "connect"):
            inc.last = ev.ts
            inc.event_count += 1
            if inc.sent:
                inc.new_since_sent += 1
            key = (ev.proto, ev.dst_port)
            inc.ports[key] = inc.ports.get(key, 0) + 1
            return
        if inc.add(ev, self.cfg) and self.on_scan:
            self.on_scan(inc, ev)

    def _budget_ok(self, now: float) -> bool:
        self.sent_times = [t for t in self.sent_times if now - t < 86400]
        hour = sum(1 for t in self.sent_times if now - t < 3600)
        if hour >= self.cfg.max_emails_per_hour:
            return False
        return not self.cfg.max_emails_per_day or len(self.sent_times) < self.cfg.max_emails_per_day

    async def tick(self, now: float | None = None, flush: bool = False):
        """flush=True (shutdown): treat every open incident as due, but keep the caps, so a restart
        after a flood cannot send the whole backlog at once."""
        now = now or time.time()
        if self.dropped_sources and now - self._dropped_logged > 300:
            log.warning("incident table full (%d sources): %d new scan-only sources not tracked",
                        len(self.incidents), self.dropped_sources)
            self._dropped_logged = now
        # logins and exploits first, so a pile of scan-only incidents cannot delay a real attack
        order = sorted(self.incidents, key=lambda k: (not self._urgent(self.incidents[k]), self.incidents[k].first))
        for src in order:
            inc = self.incidents.get(src)
            if inc is None:
                continue
            if not inc.sent:
                due = flush or (now - inc.last >= self.cfg.quiet_seconds) or (now - inc.first >= self.cfg.max_hold_seconds)
                if not due:
                    continue
                if not self._budget_ok(now):
                    self.deferred_notice += 1
                    continue
                await self._send(inc, followup=False, now=now)
                inc.sent = True
                inc.sent_count = 1
                inc.new_since_sent = 0
                inc.urgent_since = 0.0
                inc.last_sent = now
                inc.cooldown_until = now + self.cfg.cooldown_seconds
            elif inc.urgent_since and now < inc.cooldown_until:
                # credentials or an exploit during cooldown: tell someone now, not in an hour
                if now - inc.last_sent < self.cfg.login_followup_seconds:
                    continue
                if not flush and now - inc.last < self.cfg.quiet_seconds and now - inc.urgent_since < self.cfg.max_hold_seconds:
                    continue
                if not self._budget_ok(now):
                    continue
                await self._send(inc, followup=True, now=now)
                inc.sent_count += 1
                inc.new_since_sent = 0
                inc.urgent_since = 0.0
                inc.last_sent = now
                inc.cooldown_until = now + self.cfg.cooldown_seconds
            elif now >= inc.cooldown_until:
                if inc.new_since_sent == 0:
                    del self.incidents[src]
                    continue
                if not flush and now - inc.last < self.cfg.quiet_seconds and now - inc.cooldown_until < self.cfg.max_hold_seconds:
                    continue
                if not self._budget_ok(now):
                    continue
                await self._send(inc, followup=True, now=now)
                inc.sent_count += 1
                inc.new_since_sent = 0
                inc.urgent_since = 0.0
                inc.last_sent = now
                inc.cooldown_until = now + self.cfg.cooldown_seconds

    async def _send(self, inc: Incident, followup: bool, now: float | None = None):
        self.sent_times.append(now or time.time())   # same clock as _budget_ok, or the cap drifts
        rdns = await reverse_dns(inc.src)
        subject, text, html_body, summary = render(inc, self.full_cfg, self.is_decoy, rdns, followup,
                                                   self.deferred_notice)
        self.deferred_notice = 0
        if self.on_summary:
            self.on_summary(summary)
        await self.mailer.send(subject, text, html_body)


async def reverse_dns(ip: str) -> str:
    loop = asyncio.get_running_loop()
    try:
        host, _ = await asyncio.wait_for(loop.getnameinfo((ip, 0), socket.NI_NAMEREQD), 3)
        return host
    except Exception:
        return ""


def _fmt_ts(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


EGRESS_SRC = "appliance-egress"

# ---------------------------------------------------------------------------- branded email shell
# Email-safe only: tables, inline styles, no web fonts, no images (Outlook blocks remote images and
# they would leak opens). Palette and voice from docs/brand: charcoal, amber, plain sentences.
CHARCOAL, AMBER, AMBER_INK, RED, MUTED, LINE, LIGHT = (
    "#1E222A", "#FF9F0A", "#8a5200", "#c21d00", "#5c6470", "#e1e5eb", "#F5F7FA")
FONT = "'Segoe UI',Inter,Helvetica,Arial,sans-serif"
HEAD = "'Space Grotesk','Segoe UI',Helvetica,Arial,sans-serif"
MONO = "Consolas,'SFMono-Regular',Menlo,monospace"

PILLS = {"attempt": ("#fde8e4", RED), "warn": ("#FFF1DC", AMBER_INK), "info": ("#eef1f5", "#4a5a70")}


def _pill(label: str, kind: str) -> str:
    bg, fg = PILLS[kind]
    return (f'<span style="display:inline-block;background:{bg};color:{fg};font:700 11px {HEAD};'
            f'letter-spacing:.06em;text-transform:uppercase;padding:3px 8px;border-radius:4px;'
            f'margin:0 6px 6px 0">{html.escape(label)}</span>')


def _section(title: str, inner: str, colour: str = AMBER_INK) -> str:
    return (f'<tr><td style="padding:14px 24px 4px"><div style="font:700 12px {HEAD};letter-spacing:.08em;'
            f'text-transform:uppercase;color:{colour};margin-bottom:8px">{html.escape(title)}</div>{inner}</td></tr>')


def _table(head: list[str], rows: list[list[str]], mono_cols: tuple = ()) -> str:
    """rows hold already-escaped cell HTML."""
    th = (f'style="text-align:left;font:600 12px {FONT};color:{MUTED};padding:4px 8px 4px 0;'
          f'border-bottom:1px solid {LINE}"')
    out = ['<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse">']
    if head:
        out.append("<tr>" + "".join(f"<th {th}>{html.escape(h)}</th>" for h in head) + "</tr>")
    for r in rows:
        cells = []
        for i, c in enumerate(r):
            font = f"13px {MONO}" if i in mono_cols else f"14px {FONT}"
            cells.append(f'<td style="font:{font};color:{CHARCOAL};padding:6px 8px 6px 0;'
                         f'border-bottom:1px solid {LINE};vertical-align:top;word-break:break-word">{c}</td>')
        out.append("<tr>" + "".join(cells) + "</tr>")
    out.append("</table>")
    return "".join(out)


def _kv(rows: list[tuple[str, str]]) -> str:
    return _table([], [[f'<span style="color:{MUTED}">{html.escape(k)}</span>', html.escape(v)] for k, v in rows])


def _shell(cfg, when: float, pills: str, headline: str, verdict: str, sections: str, footer: str) -> str:
    who = html.escape(cfg.hostname + (f" · {cfg.organisation}" if cfg.organisation else ""))
    return (
        f'<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f'<meta name="color-scheme" content="light"></head>'
        f'<body style="margin:0;padding:0;background:{LIGHT}">'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{LIGHT}">'
        f'<tr><td align="center" style="padding:24px 12px">'
        f'<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;'
        f'background:#ffffff;border:1px solid {LINE};border-radius:10px;border-collapse:separate;overflow:hidden">'
        # header bar: the wordmark in text, amber A
        f'<tr><td style="background:{CHARCOAL};padding:16px 24px;border-radius:10px 10px 0 0">'
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
        f'<td style="font:700 20px {HEAD};letter-spacing:.04em;color:{LIGHT}">FLYTR<span style="color:{AMBER}">A</span>P</td>'
        f'<td align="right" style="font:13px {FONT};color:#9aa3b2">{who}<br>{html.escape(_fmt_ts(when))}</td>'
        f'</tr></table></td></tr>'
        # headline block
        f'<tr><td style="padding:20px 24px 6px">{pills}'
        f'<div style="font:700 21px/1.3 {HEAD};color:{CHARCOAL};margin:6px 0 8px">{headline}</div>'
        f'<div style="font:15px/1.5 {FONT};color:#3a4250">{verdict}</div></td></tr>'
        f'{sections}'
        # footer
        f'<tr><td style="padding:18px 24px 22px"><div style="border-top:1px solid {LINE};padding-top:12px;'
        f'font:12px/1.6 {FONT};color:{MUTED}">{footer}<br>Sent by Flytrap, the open-source honeypot appliance.'
        f'</div></td></tr>'
        f'</table></td></tr></table></body></html>')


def short_ua(ua: str) -> str:
    """Readable client name instead of a 150-character user-agent string."""
    import re
    if not ua:
        return "(none)"
    for pat, name in ((r"Nmap Scripting Engine", "nmap scripts"), (r"masscan", "masscan"), (r"zgrab", "zgrab"),
                      (r"Nuclei", "nuclei"), (r"sqlmap", "sqlmap"), (r"Nikto", "nikto"),
                      (r"python-requests/([\d.]+)", "python-requests {0}"), (r"curl/([\d.]+)", "curl {0}"),
                      (r"Wget/([\d.]+)", "wget {0}"), (r"Edg/(\d+)", "Edge {0}"), (r"Firefox/(\d+)", "Firefox {0}"),
                      (r"Chrome/(\d+)", "Chrome {0}"), (r"Version/(\d+)[\d.]* Safari", "Safari {0}")):
        m = re.search(pat, ua)
        if m:
            return name.format(*m.groups())
    return ua[:40] + ("..." if len(ua) > 40 else "")


def _persona_title(name: str) -> str:
    try:
        from .personas import PERSONAS
        return PERSONAS[name]["title"]
    except Exception:
        return name


def render_egress(inc: Incident, cfg, followup: bool):
    """The appliance itself tried to connect out: a different message from an attacker alert."""
    a = cfg.alerts
    e = html.escape
    blocked = [n for n in inc.notes if n.startswith("blocked")]
    subject = clean(f"{a.subject_prefix} OUTBOUND BLOCKED on {cfg.hostname}"
                    + (" (continued)" if followup else ""), 200)
    headline_t = f"{cfg.hostname} tried to connect out, and its firewall blocked it."
    meaning = ("Flytrap only ever talks to its mail API, DNS, NTP, syslog and Debian updates. Anything else "
               "is stopped and reported here.")
    advice = ["On a newly deployed or reconfigured box, check the DNS, NTP and syslog settings first: a "
              "wrong server address causes this.",
              "uid 0 is root (system services); the Flytrap daemon has its own uid. Repeated attempts to "
              "unknown addresses on unusual ports are the warning sign.",
              "If nothing explains it, treat the appliance as compromised: disconnect it and rebuild it "
              "from the image."]
    rows = [("Appliance", cfg.hostname + (f" ({cfg.organisation})" if cfg.organisation else "")),
            ("First seen", _fmt_ts(inc.first)), ("Last seen", _fmt_ts(inc.last)),
            ("Blocked attempts", str(inc.event_count))]
    text = "\n".join(["FLYTRAP  " + headline_t, "", meaning, "", "Blocked:"] + [f"  {b}" for b in blocked[:30]]
                     + ["", "What to do:"] + [f"  - {x}" for x in advice] + [""]
                     + [f"{k:<18} {v}" for k, v in rows])
    sections = (_section("Blocked", _table([], [[e(b)] for b in blocked[:30]], mono_cols=(0,)), RED)
                + _section("What to do", "".join(f'<div style="font:14px/1.5 {FONT};color:{CHARCOAL};'
                                                  f'margin:0 0 6px">&bull; {e(x)}</div>' for x in advice))
                + _section("Details", _kv(rows)))
    html_body = _shell(cfg, inc.last, _pill("Outbound blocked", "attempt")
                       + (_pill("continued", "info") if followup else ""),
                       e(headline_t), e(meaning), sections,
                       "Full event log: <code>/var/log/flytrap/events.jsonl</code> on the appliance, and syslog.")
    summary = {"src_ip": inc.src, "first": inc.first, "last": inc.last, "events": inc.event_count,
               "outbound_blocked": blocked[:30], "followup": followup}
    return subject, text, html_body, summary


def render(inc: Incident, cfg, is_decoy, rdns: str, followup: bool, deferred: int):
    if inc.src == EGRESS_SRC:
        return render_egress(inc, cfg, followup)
    a = cfg.alerts
    e = html.escape
    tcp = [p for (proto, p) in inc.ports if proto == "tcp"]
    udp = [p for (proto, p) in inc.ports if proto == "udp"]
    hit_decoys = sorted({f"{p}/{proto}" for (dst, proto, p) in inc.targets if is_decoy(dst, proto, p)},
                        key=lambda s: int(s.split("/")[0]))
    personas = sorted({pers for (_, pers) in inc.decoys.values() if pers})
    attempts = [x[1:] for x in inc.exploits if x[0] == "attempt"]
    probes = [x[1:] for x in inc.exploits if x[0] != "attempt"]

    # ---- tags: subject line and pills
    tags = []   # (label, pill kind)
    if attempts:
        tags.append(("EXPLOIT ATTEMPT", "attempt"))
    elif probes:
        tags.append(("vulnerability probe", "warn"))
    if inc.portscan:
        tags.append(("port scan", "warn"))
    if inc.creds:
        tags.append((f"{len(inc.creds)} login attempt{'s' if len(inc.creds) != 1 else ''}", "warn"))
    if inc.snmp:
        tags.append(("SNMP", "info"))
    if not tags:
        tags.append(("connection", "info"))
    what = "continued activity" if followup else ", ".join(t for t, _ in tags)
    subject = clean(f"{a.subject_prefix} {inc.src}{' (' + rdns + ')' if rdns else ''} -> "
                    f"{'/'.join(personas) or cfg.hostname}: {what}", 200)

    # ---- one plain sentence, VulnVerdict style
    src = inc.src + (f" ({rdns})" if rdns else "")
    if len(inc.decoys) == 1:
        ip, (_, pers) = next(iter(inc.decoys.items()))
        target = f"the {_persona_title(pers)} decoy at {ip}"
    elif inc.decoys:
        target = f"{len(inc.decoys)} decoys ({', '.join(_persona_title(p) for p in personas)})"
    else:
        target = cfg.hostname
    if attempts:
        headline_t = f"{src} tried to exploit {target}."
    elif inc.creds:
        headline_t = f"{src} tried {len(inc.creds)} login{'s' if len(inc.creds) != 1 else ''} on {target}."
    elif inc.portscan:
        headline_t = f"{src} port-scanned {target}."
    elif probes:
        headline_t = f"{src} probed {target} for known vulnerabilities."
    elif inc.snmp:
        headline_t = f"{src} queried SNMP on {target}."
    else:
        headline_t = f"{src} connected to {target}."
    verdict_t = ("Nothing legitimate talks to a decoy. Treat this source as compromised or misused until "
                 "you know why.")
    if followup:
        verdict_t = f"Activity continued after the first alert (follow-up #{inc.sent_count}). " + verdict_t
    if not inc.tcp_session and inc.src != EGRESS_SRC:
        verdict_t += (" Everything from this source was UDP or bare SYN packets, which can carry a forged "
                      "address: check firewall or switch logs before acting on the address.")
    if deferred:
        verdict_t += f" ({deferred} other alerts are waiting on the email cap.)"

    def pw(p):
        return p if a.show_passwords else ("*" * len(p) if p else "")

    cred_rows = [(s, u, pw(p), x) for (s, u, p, x) in inc.creds]
    decoy_lines = [f"{ip} ({iface or '?'}, {pers or '?'})" for ip, (iface, pers) in sorted(inc.decoys.items())]
    details = [("Source", src), ("Decoys touched", "; ".join(decoy_lines) or "-"),
               ("First seen", _fmt_ts(inc.first)), ("Last seen", _fmt_ts(inc.last)),
               ("Events", str(inc.event_count)), ("Decoy services hit", ", ".join(hit_decoys) or "-"),
               (f"TCP ports probed ({len(tcp)})", summarise_ports(tcp) or "-"),
               (f"UDP ports probed ({len(udp)})", summarise_ports(udp) or "-")]

    # web requests: one line per method+path, readable client names, capped
    web, seen = [], set()
    for m, p, ua in inc.http:
        if (m, p) in seen:
            continue
        seen.add((m, p))
        web.append((m, p, short_ua(ua)))
    web_more = max(0, len(web) - 10)
    web = web[:10]

    # ---- text part
    lines = ["FLYTRAP  " + headline_t, "", verdict_t, ""]
    if attempts:
        lines += ["EXPLOIT ATTEMPTS:"] + [f"  {sig}: {m} {p}" + (f"  body: {b}" if b else "")
                                         for sig, m, p, b in attempts] + [""]
    if cred_rows:
        lines += ["Login attempts (service / username / password / how):"]
        lines += [f"  {s:<7} {u!r:<26} {p!r:<26} {x}" for s, u, p, x in cred_rows] + [""]
    if probes:
        lines += ["Vulnerability probes:"] + [f"  {sig}: {m} {p}" for sig, m, p, b in probes] + [""]
    if inc.snmp:
        lines += ["SNMP (community / request / OIDs):"] + [f"  {c!r:<20} {pdu:<9} {o}" for c, pdu, o in inc.snmp] + [""]
    if web:
        lines += ["Web requests:"] + [f"  {m:<6} {p}  ({ua})" for m, p, ua in web]
        lines += ([f"  +{web_more} more"] if web_more else []) + [""]
    lines += ["Details:"] + [f"  {k:<24} {v}" for k, v in details]
    if inc.notes:
        lines += ["", "Notes:"] + [f"  {n}" for n in inc.notes[:30]]
        if inc.notes_more:
            lines.append(f"  +{inc.notes_more} more unrecognised probes (typical of nmap -sV)")
    lines += ["", "Full event log: /var/log/flytrap/events.jsonl on the appliance, and syslog."]
    text = "\n".join(lines)

    # ---- html part (every attacker-supplied string is escaped)
    secs = []
    if attempts:
        secs.append(_section("Exploit attempts", _table(
            ["What", "Request", "Payload"],
            [[f"<b>{e(sig)}</b>", e(f"{m} {p}"), e(b or "-")] for sig, m, p, b in attempts], mono_cols=(1, 2)), RED))
    if cred_rows:
        secs.append(_section("Login attempts", _table(
            ["Service", "Username", "Password", "How"],
            [[e(s), e(u) or "&nbsp;", e(p) or "&nbsp;", e(x)] for s, u, p, x in cred_rows], mono_cols=(1, 2))))
    if probes:
        secs.append(_section("Vulnerability probes", _table(
            ["What", "Request"], [[e(sig), e(f"{m} {p}")] for sig, m, p, b in probes], mono_cols=(1,))))
    if inc.snmp:
        secs.append(_section("SNMP", _table(
            ["Community", "Request", "OIDs"], [[e(c), e(pdu), e(o)] for c, pdu, o in inc.snmp], mono_cols=(0, 2))))
    if web:
        rows_w = [[e(m), e(p), e(ua)] for m, p, ua in web]
        if web_more:
            rows_w.append(["", f'<span style="color:{MUTED}">+{web_more} more in the event log</span>', ""])
        secs.append(_section("Web requests", _table(["Method", "Path", "Client"], rows_w, mono_cols=(1,))))
    secs.append(_section("Details", _kv(details)))
    if inc.notes:
        note_rows = [[e(n)] for n in inc.notes[:30]]
        if inc.notes_more:
            note_rows.append([f"+{inc.notes_more} more unrecognised probes (typical of nmap -sV)"])
        secs.append(_section("Notes", _table([], note_rows)))
    pills = "".join(_pill(t, k) for t, k in tags) + (_pill("follow-up", "info") if followup else "")
    html_body = _shell(cfg, inc.last, pills, e(headline_t), e(verdict_t), "".join(secs),
                       "Full event log: <code>/var/log/flytrap/events.jsonl</code> on the appliance, and syslog.")

    summary = {
        "src_ip": inc.src, "rdns": rdns, "first": inc.first, "last": inc.last, "events": inc.event_count,
        "portscan": inc.portscan, "decoys": inc.decoys, "personas": personas, "decoy_services": hit_decoys,
        "tcp_ports": len(tcp), "udp_ports": len(udp), "logins": len(inc.creds),
        "users": sorted({u for _, u, _, _ in inc.creds})[:50], "followup": followup,
    }
    return subject, text, html_body, summary
