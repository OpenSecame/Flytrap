"""In-place upgrade of the Flytrap software on a running appliance.

    sudo flytrap-upgrade flytrap-update-1.1.0.tar.gz          verify, back up, install, health-check
    sudo flytrap-upgrade --iso                                 the same, from an attached update ISO
    sudo flytrap-upgrade --rollback                            put the previous version back
    flytrap-upgrade --version                                  print the installed version

An update bundle is a .tar.gz from the GitHub release, with a detached SSH signature beside it
(flytrap-update-X.Y.Z.tar.gz.sig). The appliance checks the signature against the release key it
shipped with (/opt/flytrap/release-signers) before it unpacks anything. Copy both files over admin SSH,
or attach the release's update ISO (flytrap-update-X.Y.Z.iso) to the VM's CD drive: at boot,
flytrap-upgrade-iso.service installs a signed, newer bundle it finds there. The appliance never downloads
anything itself, so its outbound firewall stays as tight as it is.

Upgrading from 1.0.x, which has no release key yet: pass --sha256 with the checksum from the release page
and run the upgrader from inside the bundle (see the README, "Upgrading in place").

Only Flytrap's own files change: /opt/flytrap, the flytrap-* commands and the systemd units and
sysctl/journald/limits drop-ins it ships. Your configuration (/etc/flytrap: flytrap.toml, the mail
key, TLS and SSH host keys under /var/lib/flytrap) is never touched. Debian packages keep updating
through unattended-upgrades as before.

If the service does not come back healthy, the previous files are restored automatically.
This file is stdlib-only and also runs on its own (python3 upgrade.py ...), which is how a 1.0.x
appliance runs it the first time.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = "/"
SIGNERS = "opt/flytrap/release-signers"
STATE = "var/lib/flytrap-upgrade"
NAMESPACE = "flytrap-update"
IDENTITY = "flytrap-release"
TOP = "flytrap-update"
KEEP_BACKUPS = 2
# Files flytrap-apply renders from flytrap.toml, or that only matter at build time: never shipped in an update.
NEVER_SHIP = ("etc/nftables.conf", "etc/ssh/sshd_config.d/10-flytrap.conf",
              "etc/systemd/network/99-default-dhcp.network")
ALLOWED_PREFIXES = ("opt/flytrap/", "usr/local/sbin/flytrap-", "etc/systemd/system/flytrap", "etc/sysctl.d/",
                    "etc/systemd/journald.conf.d/", "etc/security/limits.d/", "etc/modprobe.d/",
                    "etc/logrotate.d/flytrap", "etc/apt/apt.conf.d/20auto-upgrades", "etc/flytrap/flytrap.toml.example")


class UpgradeError(Exception):
    pass


def p(rel: str) -> str:
    return os.path.join(ROOT, rel)


def live() -> bool:
    return ROOT == "/"


def run(*cmd, check=False, inp=None):
    return subprocess.run(cmd, input=inp, check=check, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def installed_version() -> str:
    try:
        with open(p("opt/flytrap/flytrap/__init__.py"), encoding="utf-8") as fh:
            m = re.search(r'__version__\s*=\s*"([^"]+)"', fh.read())
        return m.group(1) if m else "unknown"
    except OSError:
        return "unknown"


def path_ok(rel: str) -> bool:
    """A shipped file may only land inside Flytrap's own territory."""
    if rel.startswith("/") or "\\" in rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return False
    if rel in NEVER_SHIP:
        return False
    return any(rel.startswith(pre) for pre in ALLOWED_PREFIXES)


ENABLE = ["flytrap-firstboot.service", "flytrap.service", "flytrap-dnsallow.timer", "flytrap-upgrade-iso.service",
          "flytrap-allowrefill.service", "flytrap-heartbeat.timer", "flytrap-reboot.timer"]
ISO_MOUNT = "/run/flytrap-update-cd"
BUNDLE_NAME = re.compile(r"flytrap-update-(\d+\.\d+\.\d+)\.tar\.gz")


def pick_bundle(names) -> str | None:
    """The newest flytrap-update-X.Y.Z.tar.gz among a directory listing."""
    found = [n for n in names if BUNDLE_NAME.fullmatch(n)]
    return max(found, key=lambda n: vtuple(BUNDLE_NAME.fullmatch(n).group(1))) if found else None


def media_devices() -> list[str]:
    import glob
    r = run("blkid", "-c", "/dev/null", "-t", "TYPE=iso9660", "-o", "device")
    return list(dict.fromkeys(r.stdout.decode().split() + sorted(glob.glob("/dev/sr*"))))


def fetch_from_media(devices=None) -> tuple[str, str | None] | None:
    """Copy the newest update bundle (and its .sig) from an attached CD into a temp dir, so the drive is
    not held mounted during the upgrade. Returns (bundle, sig or None), or None if no CD carries one."""
    os.makedirs(ISO_MOUNT, exist_ok=True)
    for dev in media_devices() if devices is None else devices:
        if run("mount", "-t", "iso9660", "-o", "ro,nodev,nosuid,noexec", dev, ISO_MOUNT).returncode != 0:
            continue
        try:
            name = pick_bundle(os.listdir(ISO_MOUNT))
            if not name:
                continue
            tmp = tempfile.mkdtemp(prefix="flytrap-iso-")
            bundle = os.path.join(tmp, name)
            shutil.copyfile(os.path.join(ISO_MOUNT, name), bundle)
            sig = None
            if os.path.isfile(os.path.join(ISO_MOUNT, name + ".sig")):
                sig = bundle + ".sig"
                shutil.copyfile(os.path.join(ISO_MOUNT, name + ".sig"), sig)
            return bundle, sig
        finally:
            run("umount", ISO_MOUNT)
    return None


def from_media(force: bool = False, boot: bool = False, log=print) -> int:
    """Install from an attached update ISO. Only a bundle signed by the release key is accepted. At boot
    (--boot), no ISO or a version that is not newer is a quiet no-op, so the ISO can stay attached."""
    if not live():
        raise UpgradeError("--iso works only on the appliance itself")
    got = fetch_from_media()
    if not got:
        if boot:
            return 0
        raise UpgradeError("no update ISO found in the CD drive (it should hold flytrap-update-X.Y.Z.tar.gz)")
    bundle, sig = got
    try:
        if sig is None:
            raise UpgradeError(f"the update ISO has no {os.path.basename(bundle)}.sig: refusing it")
        new = BUNDLE_NAME.fullmatch(os.path.basename(bundle)).group(1)
        cur = installed_version()
        if boot and cur != "unknown" and vtuple(new) <= vtuple(cur):
            log(f"update ISO holds {new} and {cur} is installed: nothing to do (detach the ISO when convenient)")
            return 0
        log(f"update ISO holds {new}; installed is {cur}")
        return upgrade(bundle, sig, None, force and not boot, log)
    finally:
        shutil.rmtree(os.path.dirname(bundle), ignore_errors=True)


def build_manifest(rootfs: str, version: str, min_from: str = "1.0.0") -> dict:
    """Manifest for a rootfs tree (the repo's rootfs/ when building, /tmp/rootfs inside the image build)."""
    files = {}
    for dirpath, dirs, names in os.walk(rootfs):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for n in sorted(names):
            full = os.path.join(dirpath, n)
            rel = os.path.relpath(full, rootfs).replace(os.sep, "/")
            if not path_ok(rel) or n.endswith((".pyc", ".tmp")):
                continue
            mode = "0755" if rel.startswith("usr/local/sbin/") else "0644"
            files[rel] = {"sha256": sha256_file(full), "mode": mode}
    return {"version": version, "min_from": min_from, "files": files, "enable": ENABLE}


def write_installed_record(rootfs: str) -> None:
    """Called by the image build so the first in-place upgrade knows exactly what shipped."""
    man = build_manifest(rootfs, installed_version())
    state = p(STATE)
    os.makedirs(state, mode=0o700, exist_ok=True)
    with open(os.path.join(state, "installed.json"), "w", encoding="utf-8") as fh:
        json.dump({"version": man["version"], "files": man["files"], "installed": "image build"}, fh, indent=1)


# ------------------------------------------------------------------------------------ verify

def verify_signature(bundle: str, sig: str, signers: str) -> None:
    """ssh-keygen -Y verify: the same tool, key type and format as `git verify-commit` with SSH keys."""
    if not shutil.which("ssh-keygen"):
        raise UpgradeError("ssh-keygen not found: cannot check the signature")
    with open(bundle, "rb") as fh:
        r = run("ssh-keygen", "-Y", "verify", "-f", signers, "-I", IDENTITY, "-n", NAMESPACE, "-s", sig,
                inp=fh.read())
    if r.returncode != 0:
        raise UpgradeError("signature check FAILED: this bundle was not signed by the Flytrap release key. "
                           + r.stderr.decode("utf-8", "replace").strip()[:300])


def verify(bundle: str, sig: str | None, expect_sha: str | None) -> str:
    """-> how the bundle was verified. Raises unless it is signed by the installed release key or
    matches the checksum the admin typed in."""
    digest = sha256_file(bundle)
    if expect_sha:
        if digest.lower() != expect_sha.strip().lower():
            raise UpgradeError(f"checksum mismatch: the bundle is {digest}, you expected {expect_sha.strip()}")
    signers = p(SIGNERS)
    sig = sig or bundle + ".sig"
    if os.path.exists(signers) and os.path.exists(sig):
        verify_signature(bundle, sig, signers)
        return "signature by the Flytrap release key" + (" and checksum" if expect_sha else "")
    if expect_sha:
        return "sha256 checksum you supplied"
    if not os.path.exists(signers):
        raise UpgradeError("this appliance has no release key yet (1.0.x): pass --sha256 <checksum from the "
                           "release page> to vouch for the bundle")
    raise UpgradeError(f"no signature file: expected {sig} (copy the .sig from the release beside the bundle)")


# ------------------------------------------------------------------------------------ unpack

def unpack(bundle: str, dest: str) -> dict:
    """Extract regular files only, after checking every name. -> manifest dict."""
    with tarfile.open(bundle, "r:gz") as tar:
        members = tar.getmembers()
        for m in members:
            name = m.name
            if not (name == TOP or name.startswith(TOP + "/")) or ".." in name.split("/") or name.startswith("/"):
                raise UpgradeError(f"unexpected path in bundle: {name!r}")
            if not (m.isfile() or m.isdir()):
                raise UpgradeError(f"bundle holds a link or device ({name!r}): refusing it")
        for m in members:
            target = os.path.join(dest, *m.name.split("/"))
            if m.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = tar.extractfile(m)
            with open(target, "wb") as out:
                shutil.copyfileobj(src, out)
    try:
        with open(os.path.join(dest, TOP, "MANIFEST.json"), encoding="utf-8") as fh:
            man = json.load(fh)
    except (OSError, ValueError) as exc:
        raise UpgradeError(f"bundle has no readable MANIFEST.json ({exc})")
    files = man.get("files", {})
    if not files or not man.get("version"):
        raise UpgradeError("MANIFEST.json lists no files or no version")
    base = os.path.join(dest, TOP, "rootfs")
    for rel, meta in files.items():
        if not path_ok(rel):
            raise UpgradeError(f"bundle wants to write outside Flytrap's files: {rel!r}")
        src = os.path.join(base, *rel.split("/"))
        if not os.path.isfile(src) or sha256_file(src) != meta.get("sha256"):
            raise UpgradeError(f"{rel}: content does not match the manifest")
    for dirpath, _, names in os.walk(base):
        for n in names:
            rel = os.path.relpath(os.path.join(dirpath, n), base).replace(os.sep, "/")
            if rel not in files:
                raise UpgradeError(f"{rel}: in the bundle but not in the manifest")
    return man


# ------------------------------------------------------------------------------------ install

def current_files(prev_manifest: dict | None) -> set[str]:
    """What Flytrap installed last time. 1.0.x kept no record: take what is on disk in its own places."""
    if prev_manifest:
        return set(prev_manifest.get("files", {}))
    found = set()
    for top in ("opt/flytrap",):
        for dirpath, dirs, names in os.walk(p(top)):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for n in names:
                rel = os.path.relpath(os.path.join(dirpath, n), ROOT).replace(os.sep, "/")
                if path_ok(rel):
                    found.add(rel)
    return found


def load_json(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def backup(version: str, touched: set[str]) -> str:
    """Tar up every existing file the upgrade will overwrite or delete; note the ones it will add."""
    state = p(STATE)
    os.makedirs(state, mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(state, f"backup-{version}-{stamp}.tar.gz")
    existing, added = [], []
    with tarfile.open(path, "w:gz") as tar:
        for rel in sorted(touched):
            full = p(rel)
            if os.path.isfile(full):
                tar.add(full, arcname=rel, recursive=False)
                existing.append(rel)
            else:
                added.append(rel)
        meta = json.dumps({"version": version, "restore": existing, "delete": added}).encode()
        info = tarfile.TarInfo("BACKUP.json")
        info.size = len(meta)
        tar.addfile(info, io.BytesIO(meta))
    os.chmod(path, 0o600)
    for old in backups_newest_last()[:-KEEP_BACKUPS]:
        os.remove(old)
    return path


def backups_newest_last() -> list[str]:
    state = p(STATE)
    if not os.path.isdir(state):
        return []
    paths = [os.path.join(state, f) for f in os.listdir(state) if f.startswith("backup-") and f.endswith(".tar.gz")]
    return sorted(paths, key=lambda f: (os.path.getmtime(f), f))


def install_file(src: str, rel: str, mode: int):
    dst = p(rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = dst + ".ftnew"
    shutil.copyfile(src, tmp)
    os.chmod(tmp, mode)
    if live():
        os.chown(tmp, 0, 0)
    os.replace(tmp, dst)


def remove_file(rel: str):
    try:
        os.remove(p(rel))
    except FileNotFoundError:
        pass


def clear_pycache():
    for dirpath, dirs, _ in os.walk(p("opt/flytrap")):
        for d in list(dirs):
            if d == "__pycache__":
                shutil.rmtree(os.path.join(dirpath, d), ignore_errors=True)
                dirs.remove(d)


def activate(man: dict) -> None:
    """Make the running system pick up the new files. flytrap-apply re-renders the firewall, sshd and
    network files from the unchanged flytrap.toml with the new code and restarts the service."""
    if not live():
        return
    run("python3", "-m", "compileall", "-q", "/opt/flytrap")
    run("systemctl", "daemon-reload")
    run("sysctl", "--system")
    for unit in man.get("enable", []):
        if re.fullmatch(r"flytrap[\w.-]*\.(service|timer)", unit):
            # a timer must also be started, or it waits for the next reboot
            run("systemctl", "enable", *(["--now"] if unit.endswith(".timer") else []), unit)
    r = run("/usr/local/sbin/flytrap-apply")
    if r.returncode not in (0,):
        raise UpgradeError("flytrap-apply failed: " + r.stderr.decode("utf-8", "replace").strip()[-400:])


def healthy(timeout: float = 25) -> tuple[bool, str]:
    if not live():
        return True, "not checked (test root)"
    chk = run("/usr/bin/env", "PYTHONPATH=/opt/flytrap", "python3", "-m", "flytrap", "--check")
    if chk.returncode != 0:
        return False, "flytrap --check failed: " + chk.stderr.decode("utf-8", "replace").strip()[-300:]
    if not os.path.exists("/etc/flytrap/runtime.json"):
        return True, "configuration not applied yet (unconfigured appliance): service not expected to run"
    deadline = time.time() + timeout
    stable_since = None
    while time.time() < deadline:
        state = run("systemctl", "is-active", "flytrap").stdout.decode().strip()
        if state == "active":
            stable_since = stable_since or time.time()
            if time.time() - stable_since >= 8:
                return True, "flytrap.service active"
        else:
            stable_since = None
        time.sleep(1)
    log = run("journalctl", "-u", "flytrap", "-n", "15", "--no-pager").stdout.decode("utf-8", "replace")
    return False, "flytrap.service did not stay up:\n" + log[-1200:]


def restore(backup_path: str) -> str:
    with tarfile.open(backup_path, "r:gz") as tar:
        meta = json.loads(tar.extractfile("BACKUP.json").read())
        for rel in meta.get("delete", []):
            if not path_ok(rel):
                continue
            unit = os.path.basename(rel)
            if live() and rel.startswith("etc/systemd/system/") and re.fullmatch(r"flytrap[\w.-]*\.(service|timer)", unit):
                # a unit the upgrade added: stop and disable it before its file goes, or systemd keeps
                # a running timer for a unit that no longer exists (and a dangling enable link)
                run("systemctl", "disable", "--now", unit)
            remove_file(rel)
        for m in tar.getmembers():
            if m.name == "BACKUP.json" or not m.isfile() or not path_ok(m.name):
                continue
            dst = p(m.name)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            tmp = dst + ".ftold"
            with open(tmp, "wb") as out:
                shutil.copyfileobj(tar.extractfile(m), out)
            os.chmod(tmp, m.mode & 0o7777)
            if live():
                os.chown(tmp, 0, 0)
            os.replace(tmp, dst)
    clear_pycache()
    return meta.get("version", "?")


def upgrade(bundle: str, sig: str | None = None, expect_sha: str | None = None, force: bool = False,
            log=print) -> int:
    cur = installed_version()
    work = tempfile.mkdtemp(prefix="flytrap-upgrade-")   # 0700, root only
    try:
        # verify and unpack one private copy: checking the file by path and then re-opening it would
        # let whoever owns the original (it sits in the admin's home) swap it in between
        priv = os.path.join(work, "bundle.tar.gz")
        shutil.copyfile(bundle, priv)
        sig_src = sig or bundle + ".sig"
        priv_sig = None
        if os.path.exists(sig_src):
            priv_sig = priv + ".sig"
            shutil.copyfile(sig_src, priv_sig)
        how = verify(priv, priv_sig, expect_sha)
        log(f"verified: {how}")
        bundle = priv
        man = unpack(bundle, work)
        new = man["version"]
        if cur != "unknown" and vtuple(new) <= vtuple(cur) and not force:
            raise UpgradeError(f"bundle is {new} and {cur} is installed: nothing to do (use --force to reinstall "
                               "or go back a version)")
        if man.get("min_from") and cur != "unknown" and vtuple(cur) < vtuple(man["min_from"]):
            raise UpgradeError(f"{new} upgrades from {man['min_from']} or later; this appliance runs {cur}")
        state = p(STATE)
        prev = load_json(os.path.join(state, "installed.json"))
        old = current_files(prev)
        new_files = set(man["files"])
        stale = {rel for rel in old - new_files if path_ok(rel)}
        bpath = backup(cur, new_files | stale)
        log(f"backed up {cur} to {bpath}")
        if live():
            run("systemctl", "stop", "flytrap")
        base = os.path.join(work, TOP, "rootfs")
        try:
            for rel, meta in sorted(man["files"].items()):
                install_file(os.path.join(base, *rel.split("/")), rel, int(meta.get("mode", "0644"), 8))
            for rel in sorted(stale):
                remove_file(rel)
            clear_pycache()
            activate(man)
            ok, why = healthy()
        except (UpgradeError, OSError) as exc:
            ok, why = False, str(exc)
        if not ok:
            log(f"UPGRADE FAILED: {why}")
            log(f"restoring {cur} ...")
            restore(bpath)
            try:
                activate(prev or {})
            except UpgradeError as exc:
                log(f"after restore: {exc}")
            ok2, why2 = healthy()
            log(f"rolled back to {cur}: {'healthy' if ok2 else 'STILL UNHEALTHY: ' + why2}")
            return 1
        with open(os.path.join(state, "installed.json"), "w", encoding="utf-8") as fh:
            json.dump({"version": new, "files": man["files"], "installed": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                                          time.gmtime()),
                       "previous": cur, "backup": bpath}, fh, indent=1)
        log(f"upgraded {cur} -> {new}: {why}")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def rollback(log=print) -> int:
    state = p(STATE)
    backups = backups_newest_last()
    if not backups:
        log("no backup to roll back to")
        return 1
    path = backups[-1]
    if live():
        run("systemctl", "stop", "flytrap")
    ver = restore(path)
    prev = load_json(os.path.join(state, "installed.json"))
    try:
        activate({"enable": []})
    except UpgradeError as exc:
        log(str(exc))
    if live():
        run("systemctl", "reset-failed")
    ok, why = healthy()
    os.remove(path)
    if prev:   # the record now describes the restored version only loosely: drop it, 1.0.x-style scan applies
        os.remove(os.path.join(state, "installed.json"))
    log(f"rolled back to {ver}: {why}")
    return 0 if ok else 1


def main(argv=None) -> int:
    global ROOT
    ap = argparse.ArgumentParser(prog="flytrap-upgrade", description="Upgrade Flytrap in place from a signed "
                                 "update bundle (flytrap-update-X.Y.Z.tar.gz plus its .sig).")
    ap.add_argument("bundle", nargs="?")
    ap.add_argument("--sig", help="signature file (default: BUNDLE.sig)")
    ap.add_argument("--sha256", help="expected SHA-256 of the bundle, from the release page")
    ap.add_argument("--force", action="store_true", help="reinstall the same version or go back a version")
    ap.add_argument("--rollback", action="store_true", help="restore the version before the last upgrade")
    ap.add_argument("--iso", action="store_true", help="install the signed bundle from an attached update ISO")
    ap.add_argument("--version", action="store_true", help="print the installed version")
    ap.add_argument("--boot", action="store_true", help=argparse.SUPPRESS)   # flytrap-upgrade-iso.service
    ap.add_argument("--root", default="/", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    ROOT = a.root
    if a.version:
        print(installed_version())
        return 0
    if live() and os.geteuid() != 0:
        print("run with sudo")
        return 1
    try:
        if a.rollback:
            return rollback()
        if a.iso:
            return from_media(a.force, a.boot)
        if not a.bundle:
            ap.print_usage()
            return 2
        return upgrade(a.bundle, a.sig, a.sha256, a.force)
    except UpgradeError as exc:
        print(f"flytrap-upgrade: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
