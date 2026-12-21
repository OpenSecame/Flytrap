"""Weekly check-in email: "still here", and what happened in the last seven days.

A decoy that is never touched never emails, so silence cannot tell "nobody came" from "the
appliance is dead" or "its mail key was revoked". This message settles that: if it stops arriving,
something is wrong.

flytrap-heartbeat.timer runs `python3 -m flytrap --heartbeat` every hour. It sends once the weekly
slot (alerts.heartbeat, default "Mon 09:00" UTC) has passed and nothing was sent since, so a slot
missed while the appliance was off is sent when it is back. A failed send is retried next hour.
"""
import gzip
import html
import json
import logging
import os
import re
import time

from . import __version__
from .alerting import _kv, _pill, _section, _shell, _table, _fmt_ts
from .events import clean

log = logging.getLogger("flytrap.heartbeat")

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
WEEK = 7 * 86400
SPEC = re.compile(r"^\s*([A-Za-z]{3})[a-z]*\s+(\d{1,2}):(\d{2})\s*$")


def parse(spec: str):
    """'Mon 09:00' -> (0, 9, 0); 'off' or '' -> None. Raises ValueError on anything else."""
    s = str(spec or "").strip().lower()
    if s in ("", "off", "false", "no", "none"):
        return None
    m = SPEC.match(s)
    if not m or m.group(1).lower() not in DAYS or int(m.group(2)) > 23 or int(m.group(3)) > 59:
        raise ValueError(f"alerts.heartbeat {spec!r}: use a day and a UTC time such as \"Mon 09:00\", or \"off\"")
    return DAYS.index(m.group(1).lower()), int(m.group(2)), int(m.group(3))


def last_slot(now: float, slot) -> float:
    """The latest weekly slot at or before now (UTC)."""
    day, hh, mm = slot
    t = time.gmtime(now)
    midnight = now - (t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec)
    start = midnight - ((t.tm_wday - day) % 7) * 86400 + hh * 3600 + mm * 60
    return start if start <= now else start - WEEK


def _log_lines(log_dir: str, since: float):
    """events.jsonl and its rotated copies (daily, .1 plain, .2.gz onwards) back to `since`."""
    names = ["events.jsonl", "events.jsonl.1"] + [f"events.jsonl.{n}.gz" for n in range(2, 10)]
    for name in names:
        path = os.path.join(log_dir, name)
        if not os.path.exists(path):
            continue
        if os.path.getmtime(path) < since:
            break
        try:
            opener = gzip.open if name.endswith(".gz") else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
                yield from fh
        except OSError as exc:
            log.warning("cannot read %s: %s", path, exc)


def week_stats(log_dir: str, now: float) -> dict:
    since = now - WEEK
    st = {"alerts": 0, "logins": 0, "exploits": 0, "events": 0, "whitelisted": 0, "sources": set(),
          "incidents": []}
    for line in _log_lines(log_dir, since):
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        kind = ev.get("kind")
        if kind == "incident_summary":
            if float(ev.get("last") or 0) >= since:
                st["alerts"] += 1
                st["incidents"].append(ev)
            continue
        if float(ev.get("ts") or 0) < since:
            continue
        if (ev.get("detail") or {}).get("whitelisted"):
            st["whitelisted"] += 1
            continue
        st["events"] += 1
        st["sources"].add(ev.get("src_ip", ""))
        if kind == "login":
            st["logins"] += 1
        elif kind == "exploit":
            st["exploits"] += 1
    st["incidents"].sort(key=lambda s: float(s.get("last") or 0))
    st["sources"] = len(st["sources"] - {""})
    return st


def daemon_running() -> bool:
    """Is the decoy daemon (python3 -m flytrap --config ...) running? Read /proc: no D-Bus needed."""
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                argv = fh.read().split(b"\0")
        except OSError:
            continue
        if b"flytrap" in argv and b"--config" in argv and b"--heartbeat" not in argv and b"-m" in argv:
            return True
    return False


def _uptime() -> str:
    try:
        with open("/proc/uptime") as fh:
            secs = int(float(fh.read().split()[0]))
    except (OSError, ValueError):
        return "unknown"
    d, rem = divmod(secs, 86400)
    return f"{d} day{'s' if d != 1 else ''}, {rem // 3600} h" if d else f"{rem // 3600} h {rem % 3600 // 60} min"


def render(cfg, st: dict, running: bool, now: float, spooled: int = 0, reboot: dict | None = None):
    a = cfg.alerts
    e = html.escape
    n = st["alerts"]
    if not running:
        tag, kind = "decoys down", "attempt"
        head = "Still here, but the decoys are not running."
        verdict = ("The appliance is up and can send mail, but the decoy service is not running, so nothing "
                   "would be caught. Check it with sudo flytrap-status over admin SSH.")
        subj = f"DECOYS NOT RUNNING on {cfg.hostname}"
    elif n == 0 and st["events"] == 0:
        tag, kind = "weekly check-in", "info"
        head = "Still here. Nobody has touched me this week."
        verdict = "The decoys are up and listening. Nothing has connected to them in the last seven days."
        subj = f"{cfg.hostname} check-in: quiet week"
    elif n == 0:
        tag, kind = "weekly check-in", "info"
        head = "Still here. A little traffic, nothing worth an alert."
        verdict = (f"The decoys are up and listening. {st['events']} event{'s' if st['events'] != 1 else ''} from "
                   f"{st['sources']} source{'s' if st['sources'] != 1 else ''} in the last seven days, none of "
                   f"them enough to email about.")
        subj = f"{cfg.hostname} check-in: quiet week"
    else:
        tag, kind = "weekly check-in", "warn"
        head = f"Still here. {n} alert{'s' if n != 1 else ''} this week."
        verdict = (f"The decoys are up and listening. In the last seven days {st['sources']} "
                   f"source{'s' if st['sources'] != 1 else ''} touched them and {n} alert email"
                   f"{'s were' if n != 1 else ' was'} sent. The latest are listed below.")
        subj = f"{cfg.hostname} check-in: {n} alert{'s' if n != 1 else ''} this week"
    subject = clean(f"{a.subject_prefix} {subj}", 200)

    rows = [("Version", __version__), ("Up for", _uptime()),
            ("Decoy service", "running" if running else "NOT RUNNING"),
            ("Alert emails sent", str(n)), ("Logins captured", str(st["logins"])),
            ("Exploit attempts and probes", str(st["exploits"])),
            ("Whitelisted scanner events", str(st["whitelisted"]))]
    if spooled:
        rows.append(("Alerts waiting to be resent", str(spooled)))
    if reboot:
        rows.append(("Restart needed for updates", f"since {_fmt_ts(reboot['since'])}"))
    secs = [_section("Last seven days", _kv(rows))]
    decoys = [[e(i.name), e(i.persona), e(i.address), e(i.label)] for i in cfg.interfaces]
    if decoys:
        secs.append(_section("Decoys", _table(["Adapter", "Persona", "Address", "Label"], decoys, (0, 2))))
    if st["incidents"]:
        inc_rows = []
        for s in st["incidents"][-10:]:
            src = s.get("src_ip", "") + (f" ({s['rdns']})" if s.get("rdns") else "")
            what = ", ".join(s.get("personas") or []) or ("outbound blocked" if s.get("outbound_blocked") else "")
            logins = int(s.get("logins") or 0)
            inc_rows.append([e(_fmt_ts(float(s.get("last") or 0))), e(src), e(what),
                             e(f"{logins} login{'s' if logins != 1 else ''}" if logins else "")])
        secs.append(_section("Latest alerts", _table(["When", "Source", "Decoys", ""], inc_rows, (1,))))

    slot = a.heartbeat or "off"
    from .mailers import PROVIDERS
    via = getattr(PROVIDERS.get(a.provider), "label", "") or a.provider
    footer = (f"Flytrap sends this every {e(slot)} UTC. If it stops arriving, the appliance is down or cannot "
              f"reach {e(via)}. Change or turn it off with <code>heartbeat</code> under "
              f"<code>[alerts]</code> in <code>/etc/flytrap/flytrap.toml</code>.")
    html_body = _shell(cfg, now, _pill(tag, kind), e(head), e(verdict), "".join(secs), footer)
    text = (f"FLYTRAP  {head}\n\n{verdict}\n\n"
            + "\n".join(f"{k}: {v}" for k, v in rows)
            + "\n\nDecoys:\n" + "\n".join(f"  {i.name}  {i.persona}  {i.address}" for i in cfg.interfaces)
            + f"\n\nSent every {slot} UTC. If it stops arriving, check the appliance.\n")
    return subject, text, html_body


async def run(cfg, now: float | None = None, force: bool = False) -> int:
    """Send the check-in if it is due (or force). -> exit code."""
    from .mailers import Mailer
    from .reboot import pending
    now = time.time() if now is None else now
    try:
        slot = parse(cfg.alerts.heartbeat)
    except ValueError as exc:
        print(exc)
        return 2
    if slot is None and not force:
        return 0
    state_path = os.path.join(cfg.state_dir, "heartbeat.json")
    if not force:
        try:
            with open(state_path, encoding="utf-8") as fh:
                last_sent = float(json.load(fh).get("last_sent", 0))
        except (OSError, ValueError, AttributeError, TypeError):
            # first run on this appliance: start counting from now, so the first check-in is the
            # next weekly slot rather than an hour after install
            _save(state_path, now)
            return 0
        if last_sent >= last_slot(now, slot):
            return 0
    mailer = Mailer(cfg)
    spooled = len([f for f in os.listdir(mailer.spool) if f.endswith(".json")]) if os.path.isdir(mailer.spool) else 0
    subject, text, html_body = render(cfg, week_stats(cfg.log_dir, now), daemon_running(), now, spooled, pending())
    ok = await mailer.send(subject, text, html_body, spool=False)
    if not ok:
        print(f"check-in not sent: {mailer.last_error} (retried next hour)")
        return 1
    if not force:
        _save(state_path, now)
    print(f"sent: {subject}")
    return 0


def _save(path: str, now: float):
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"last_sent": now}, fh)
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("cannot write %s: %s", path, exc)
