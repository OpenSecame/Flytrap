#!/bin/bash
# Pack the Hyper-V download for a release from its OVA: the disk as a dynamic VHDX, the two
# PowerShell scripts, the example config and a short README.
#   usage: build/make_hyperv_zip.sh X.Y.Z      -> dist/Flytrap-X.Y.Z-hyperv.zip (+ .sha256)
#   needs: qemu-img, zip
set -euo pipefail
cd "$(dirname "$0")/.."
VER="${1:?usage: $0 X.Y.Z}"
OVA="dist/Flytrap-$VER.ova"
[ -f "$OVA" ] || { echo "missing $OVA: run build/build.sh $VER first"; exit 1; }
OUT="dist/Flytrap-$VER-hyperv.zip"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/Flytrap-$VER-hyperv"
D="$T/Flytrap-$VER-hyperv"
tar -xf "$OVA" -C "$T" --wildcards '*.vmdk'
qemu-img convert -O vhdx -o subformat=dynamic "$T"/*.vmdk "$D/Flytrap-$VER.vhdx"
cp build/hyperv/New-FlytrapVM.ps1 build/hyperv/New-FlytrapConfigIso.ps1 "$D/"
cp rootfs/etc/flytrap/flytrap.toml.example "$D/"
sed "s/<version>/$VER/g" build/hyperv/README.txt > "$D/README.txt"
# Windows line endings for the files people open in Notepad
for f in README.txt flytrap.toml.example; do sed -i 's/$/\r/' "$D/$f"; done
rm -f "$OUT"
(cd "$T" && zip -q -9 -r - "Flytrap-$VER-hyperv") > "$OUT"
(cd dist && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256" && cat "$(basename "$OUT").sha256")
ls -l "$OUT"
