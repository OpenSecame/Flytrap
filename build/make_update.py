#!/usr/bin/env python3
"""Build the in-place update bundle for a release, and sign it.

    python3 build/make_update.py --version 1.1.0 [--sign KEYFILE] [--out dist]

Writes dist/flytrap-update-<version>.tar.gz (plus .sha256), and with --sign a detached SSH signature
dist/flytrap-update-<version>.tar.gz.sig made by `ssh-keygen -Y sign -n flytrap-update`. Appliances
check that signature against rootfs/opt/flytrap/release-signers before installing.

Only files tracked by git under rootfs/ go in, so stray local files never ship. The tarball is
reproducible: fixed order, times and owners.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "rootfs", "opt", "flytrap"))
from flytrap import upgrade  # noqa: E402

MTIME = 1_700_000_000


def tracked_rootfs(stage: str) -> str:
    """Copy git-tracked rootfs files (LF, as committed) into a staging tree."""
    names = subprocess.run(["git", "-C", REPO, "ls-files", "-z", "rootfs"], check=True,
                           stdout=subprocess.PIPE).stdout.decode().split("\0")
    root = os.path.join(stage, "rootfs")
    for name in filter(None, names):
        blob = subprocess.run(["git", "-C", REPO, "show", f"HEAD:{name}"], check=True, stdout=subprocess.PIPE).stdout
        dst = os.path.join(stage, *name.split("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as fh:
            fh.write(blob)
    return root


def add_bytes(tar, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), mode, MTIME
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    tar.addfile(info, io.BytesIO(data))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--min-from", default="1.0.0")
    ap.add_argument("--sign", help="private SSH key that signs releases")
    ap.add_argument("--out", default=os.path.join(REPO, "dist"))
    a = ap.parse_args()

    dirty = subprocess.run(["git", "-C", REPO, "status", "--porcelain", "rootfs"], stdout=subprocess.PIPE).stdout
    if dirty.strip():
        sys.exit("rootfs/ has uncommitted changes: commit first (the bundle is built from HEAD)")
    import tempfile
    stage = tempfile.mkdtemp(prefix="ftu-")
    rootfs = tracked_rootfs(stage)
    man = upgrade.build_manifest(rootfs, a.version, a.min_from)
    init = os.path.join(rootfs, "opt", "flytrap", "flytrap", "__init__.py")
    if f'"{a.version}"' not in open(init, encoding="utf-8").read():
        sys.exit(f"__version__ in {init} is not {a.version}")

    os.makedirs(a.out, exist_ok=True)
    out = os.path.join(a.out, f"flytrap-update-{a.version}.tar.gz")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        top = upgrade.TOP
        add_bytes(tar, f"{top}/MANIFEST.json", json.dumps(man, indent=1, sort_keys=True).encode())
        with open(os.path.join(rootfs, "opt", "flytrap", "flytrap", "upgrade.py"), "rb") as fh:
            add_bytes(tar, f"{top}/upgrade.py", fh.read(), 0o755)        # bootstrap for 1.0.x appliances
        for rel in sorted(man["files"]):
            with open(os.path.join(rootfs, *rel.split("/")), "rb") as fh:
                add_bytes(tar, f"{top}/rootfs/{rel}", fh.read(), int(man["files"][rel]["mode"], 8))
    with open(out, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=MTIME) as gz:
            gz.write(raw.getvalue())
    digest = hashlib.sha256(open(out, "rb").read()).hexdigest()
    with open(out + ".sha256", "w", newline="\n") as fh:
        fh.write(f"{digest}  {os.path.basename(out)}\n")
    print(f"{out}: {len(man['files'])} files, sha256 {digest}")
    if a.sign:
        sig = out + ".sig"
        if os.path.exists(sig):
            os.remove(sig)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", a.sign, "-n", upgrade.NAMESPACE, out], check=True)
        signers = os.path.join(REPO, "rootfs", "opt", "flytrap", "release-signers")
        with open(out, "rb") as fh:
            r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", signers, "-I", upgrade.IDENTITY,
                                "-n", upgrade.NAMESPACE, "-s", sig], stdin=fh)
        if r.returncode != 0:
            sys.exit("signed, but the signature does not verify against rootfs/opt/flytrap/release-signers")
        print(f"signed: {sig}")
    import shutil
    shutil.rmtree(stage, ignore_errors=True)


if __name__ == "__main__":
    main()
