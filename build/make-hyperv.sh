#!/bin/bash
# Make Hyper-V artefacts from a built OVA:
#   dist/Flytrap-<ver>.vhdx    the appliance disk (dynamic VHDX)
#   <config>.iso                first-boot config ISO from a flytrap.toml (+ optional mail.key)
# usage: build/make-hyperv.sh <flytrap.toml> [mail.key-file] [version]
# needs: qemu-img, genisoimage (or mkisofs/xorriso)
set -euo pipefail
cd "$(dirname "$0")/.."
CFG="${1:?usage: $0 <flytrap.toml> [mail.key-file] [version]}"
KEY="${2:-}"
VER="${3:-1.2.4}"
OVA="dist/Flytrap-$VER.ova"
[ -f "$OVA" ] || { echo "missing $OVA: run build/build.sh first"; exit 1; }

VHDX="dist/Flytrap-$VER.vhdx"
if [ ! -f "$VHDX" ] || [ "$OVA" -nt "$VHDX" ]; then
    T=$(mktemp -d)
    tar -xf "$OVA" -C "$T" --wildcards '*.vmdk'
    qemu-img convert -p -O vhdx -o subformat=dynamic "$T"/*.vmdk "$VHDX"
    rm -rf "$T"
    echo "wrote $VHDX"
fi

ISO="${CFG%.toml}.iso"
S=$(mktemp -d)
cp "$CFG" "$S/flytrap.toml"
[ -n "$KEY" ] && cp "$KEY" "$S/mail.key"
if command -v genisoimage >/dev/null; then MK=genisoimage; elif command -v mkisofs >/dev/null; then MK=mkisofs; else MK="xorriso -as mkisofs"; fi
$MK -quiet -J -r -V FTCONFIG -o "$ISO" "$S"
rm -rf "$S"
echo "wrote $ISO"
