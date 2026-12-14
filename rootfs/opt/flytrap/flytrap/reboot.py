"""Restart after Debian updates that need it, and email the admins if that has not happened.

unattended-upgrades installs kernel updates and leaves /run/reboot-required, but its own timed
reboot (`shutdown -r 03:30`) needs logind and D-Bus, which the image leaves out on purpose. So
flytrap-reboot.timer runs `python3 -m flytrap.reboot` (root) every five minutes. If a reboot is
wanted and the local time is inside the hour that starts at appliance.reboot_time, it restarts the
appliance through systemd's own socket.

The hourly check-in job (user flytrap, which holds the mail key) calls notify(): if a reboot is
still outstanding after a whole day, so the nightly one was missed, it emails, and again weekly.
"""
import html
import json
import logging
import os
import re
import subprocess
import sys
import time
import tomllib

from .events import clean

log = logging.getLogger("flytrap.reboot")

FLAG = "/run/reboot-required"           # on tmpfs: gone after any restart
PKGS = "/run/reboot-required.pkgs"
BOOT_ID = "/proc/sys/kernel/random/boot_id"
DPKG_LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock")
DEFAULT_TIME = "03:30"
WINDOW = 60                             # minutes after reboot_time in which a restart may start
OVERDUE = 26 * 3600                     # a nightly slot has certainly passed
REMIND = 7 * 86400


def parse_time(spec) -> int:
    """'03:30' -> minutes after midnight. Empty means the default. Raises ValueError otherwise."""
    s = str(spec or DEFAULT_TIME).strip()
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", s)
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise ValueError(f"appliance.reboot_time {spec!r}: use a local time such as \"03:30\"")
    return int(m.group(1)) * 60 + int(m.group(2))


def in_window(start: int, now: float) -> bool:
    t = time.localtime(now)
    return (t.tm_hour * 60 + t.tm_min - start) % 1440 < WINDOW


def pending() -> dict | None:
    """None, or {"since": when the flag appeared, "packages": [...]}."""
    try:
        since = os.stat(FLAG).st_mtime
    except OSError:
        return None
    try:
        with open(PKGS, encoding="utf-8", errors="replace") as fh:
            pkgs = sorted({clean(x.strip(), 80) for x in fh if x.strip()})
    except OSError:
        pkgs = []
    return {"since": since, "packages": pkgs}


def dpkg_busy() -> bool:
    """Is apt or dpkg part-way through something? They hold these fcntl locks while they work."""
    import fcntl
    for path in DPKG_LOCKS:
        try:
            with open(path, "r+b") as fh:
                fcntl.lockf(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return False


def restart_if_due(cfg_path: str, now: float | None = None) -> bool:
    """-> True if a restart was asked for."""
    if not pending():
        return False
    spec = DEFAULT_TIME
    try:
        with open(cfg_path, "rb") as fh:
            spec = tomllib.load(fh).get("appliance", {}).get("reboot_time", DEFAULT_TIME)
        start = parse_time(spec)
    except (OSError, ValueError) as exc:          # TOMLDecodeError is a ValueError
        print(f"{exc}: using {DEFAULT_TIME}", file=sys.stderr)
        start = parse_time(DEFAULT_TIME)
    if not in_window(start, time.time() if now is None else now):
        return False
    if dpkg_busy():
        print("reboot wanted, but packages are being installed: trying again in five minutes")
        return False
    print("restarting to finish installed updates", flush=True)     # systemd stops this process next
    r = subprocess.run(["systemctl", "reboot"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        print("restart failed: " + r.stderr.decode("utf-8", "replace").strip(), file=sys.stderr)
        return False
    return True


# ===================================================================== email

def render(cfg, p: dict, now: float):
    from .alerting import _fmt_ts, _kv, _pill, _section, _shell
    from .heartbeat import _uptime
    head = "Updates are installed, but I need a restart."
    verdict = ("Debian updates on this appliance do not take full effect until it restarts. It restarts itself "
               "overnight when an update needs it, and that has not happened. Restart it with "
               "sudo systemctl reboot over admin SSH, or from the hypervisor. The decoys are off the air while it "
               "restarts.")
    rows = [("Waiting since", _fmt_ts(p["since"])), ("Needed by", ", ".join(p["packages"]) or "not recorded"),
            ("Running kernel", os.uname().release if hasattr(os, "uname") else "unknown"), ("Up for", _uptime())]
    subject = clean(f"{cfg.alerts.subject_prefix} RESTART NEEDED on {cfg.hostname} to finish updates", 200)
    body = _shell(cfg, now, _pill("restart needed", "warn"), html.escape(head), html.escape(verdict),
                  _section("Details", _kv(rows)),
                  "Flytrap repeats this weekly until the appliance has been restarted.")
    text = f"FLYTRAP  {head}\n\n{verdict}\n\n" + "\n".join(f"{k}: {v}" for k, v in rows) + "\n"
    return subject, text, body


def _boot_id() -> str:
    try:
        with open(BOOT_ID, encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return ""


async def notify(cfg, now: float | None = None) -> int:
    """Email if a restart has been outstanding for more than a day. -> exit code."""
    p = pending()
    if not p:
        return 0
    now = time.time() if now is None else now
    path = os.path.join(cfg.state_dir, "reboot.json")
    boot = _boot_id()
    try:
        with open(path, encoding="utf-8") as fh:
            st = json.load(fh)
        if st["boot"] != boot:                    # an earlier restart's record
            raise ValueError
        p["since"] = min(p["since"], float(st["since"]))     # a later update touches the flag again
        last_sent = float(st["last_sent"])
    except (OSError, ValueError, KeyError, TypeError):
        last_sent = 0.0
        _save(path, boot, p["since"], last_sent)
    if now - p["since"] < OVERDUE or now - last_sent < REMIND:
        return 0
    from .mailers import Mailer
    mailer = Mailer(cfg)
    subject, text, body = render(cfg, p, now)
    if not await mailer.send(subject, text, body, spool=False):
        print(f"restart notice not sent: {mailer.last_error} (retried next hour)")
        return 1
    _save(path, boot, p["since"], now)
    print(f"sent: {subject}")
    return 0


def _save(path: str, boot: str, since: float, last_sent: float):
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"boot": boot, "since": since, "last_sent": last_sent}, fh)
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("cannot write %s: %s", path, exc)


if __name__ == "__main__":
    restart_if_due(sys.argv[1] if len(sys.argv) > 1 else "/etc/flytrap/flytrap.toml")
