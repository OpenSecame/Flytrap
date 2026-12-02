#!/bin/bash
# Wrap a signed update bundle in an ISO, for upgrading by attaching it to the VM's CD drive.
#   build/make_update_iso.sh 1.1.0        (after make_update.py --sign; needs genisoimage, mkisofs or xorriso)
# Writes dist/flytrap-update-<ver>.iso and its .sha256.
#   1.1.0 and later: attach the ISO and reboot (flytrap-upgrade-iso.service), or run `sudo flytrap-upgrade --iso`.
#   1.0.x (no upgrader, no release key yet): attach it, then over admin SSH
#     sudo mount -o ro /dev/sr0 /mnt && sudo sh /mnt/install.sh; sudo umount /mnt
set -euo pipefail
cd "$(dirname "$0")/.."
VER="${1:?usage: $0 <version>}"
B="dist/flytrap-update-$VER.tar.gz"
for f in "$B" "$B.sig" "$B.sha256"; do [ -f "$f" ] || { echo "missing $f: run build/make_update.py --version $VER --sign <key>"; exit 1; }; done
( cd dist && sha256sum -c "flytrap-update-$VER.tar.gz.sha256" >/dev/null ) || { echo "$B does not match its .sha256"; exit 1; }

S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
cp "$B" "$B.sig" "$B.sha256" "$S/"
tar -xzf "$B" -C "$S" --strip-components=1 flytrap-update/upgrade.py
cat > "$S/install.sh" <<'EOF'
#!/bin/sh
# Install the Flytrap update on this ISO. Over admin SSH, with the ISO in the VM's CD drive:
#   sudo mount -o ro /dev/sr0 /mnt && sudo sh /mnt/install.sh; sudo umount /mnt
set -e
D=$(cd "$(dirname "$0")" && pwd)
B=$(ls "$D"/flytrap-update-*.tar.gz | tail -n 1)
if [ -x /usr/local/sbin/flytrap-upgrade ] && [ -f /opt/flytrap/release-signers ]; then
    # 1.1.0 and later: checked against the release key the appliance already holds
    exec /usr/local/sbin/flytrap-upgrade --sig "$B.sig" "$@" "$B"
fi
# 1.0.x: no release key yet. The ISO itself is what you vouched for (its SHA-256 matched the release
# page); this checks the bundle on it is intact, then installs it with the upgrader it carries.
SHA=$(cut -d' ' -f1 "$B.sha256")
echo "This appliance predates signed updates: installing $(basename "$B") by its checksum $SHA"
exec python3 "$D/upgrade.py" --sha256 "$SHA" "$@" "$B"
EOF
cat > "$S/README.txt" <<EOF
Flytrap $VER update ISO

Check this ISO's SHA-256 against the release page before attaching it to the appliance's CD drive.

Flytrap 1.1.0 or later:
  Attach the ISO and reboot the VM. At boot the appliance installs the update if it is signed by the
  Flytrap release key and newer than what is installed; otherwise it does nothing, so the ISO can stay
  attached. Or, without a reboot, over admin SSH:  sudo flytrap-upgrade --iso

Flytrap 1.0.x (one time; later upgrades use the signed path above):
  Attach the ISO, then over admin SSH:
    sudo mount -o ro /dev/sr0 /mnt && sudo sh /mnt/install.sh; sudo umount /mnt

Your configuration, mail key, TLS certificates and SSH host keys are never changed. If the service does
not come back healthy, the previous version is put back automatically. Undo with:
  sudo flytrap-upgrade --rollback
EOF
chmod 644 "$S"/*
OUT="dist/flytrap-update-$VER.iso"
if command -v genisoimage >/dev/null; then MK=genisoimage; elif command -v mkisofs >/dev/null; then MK=mkisofs; else MK="xorriso -as mkisofs"; fi
$MK -quiet -J -r -V "FTUPDATE_${VER//./_}" -o "$OUT" "$S"
( cd dist && sha256sum "flytrap-update-$VER.iso" > "flytrap-update-$VER.iso.sha256" )
echo "wrote $OUT ($(stat -c %s "$OUT") bytes)"; cat "$OUT.sha256"
