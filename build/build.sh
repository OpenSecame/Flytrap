#!/bin/bash
# Build the flytrap OVA. Run on Linux or WSL2 with KVM (ls -l /dev/kvm).
#   needs: packer, qemu-system-x86, qemu-utils, python3, openssl, curl
#   usage: build/build.sh [version]          e.g. build/build.sh 1.2.4
#   env:   ISO_URL / ISO_CHECKSUM to pin an ISO, APT_PROXY=http://ip:port, HEADLESS=false to watch
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${1:-1.2.4}"
OUT=../dist
mkdir -p "$OUT"

for tool in packer qemu-system-x86_64 qemu-img python3 openssl curl; do
    command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 1; }
done
[ -w /dev/kvm ] || { echo "/dev/kvm not writable: add yourself to the kvm group or run with sudo"; exit 1; }

if [ -z "${ISO_URL:-}" ]; then
    # Debian 12 is oldstable: point releases live under cdimage/archive. Pick the newest 12.x.
    BASE=https://cdimage.debian.org/cdimage/archive
    REL=$(curl -fsSL "$BASE/" | grep -oE 'href="12\.[0-9]+\.[0-9]+/' | grep -oE '12\.[0-9]+\.[0-9]+' | sort -V | tail -1)
    [ -n "$REL" ] || { echo "cannot find a Debian 12 release under $BASE"; exit 1; }
    ISO_URL="$BASE/$REL/amd64/iso-cd/debian-$REL-amd64-netinst.iso"
    ISO_CHECKSUM="file:$BASE/$REL/amd64/iso-cd/SHA256SUMS"
fi
echo "ISO: $ISO_URL"

# Throwaway credential for the build user only: random, never shown, user deleted before shutdown.
BUILD_PW=$(openssl rand -base64 24)
BUILD_HASH=$(openssl passwd -6 "$BUILD_PW")

rm -rf output/qemu
packer init flytrap.pkr.hcl
PKR_VAR_build_password="$BUILD_PW" PKR_VAR_build_password_hash="$BUILD_HASH" \
packer build -force \
    -var "iso_url=$ISO_URL" -var "iso_checksum=$ISO_CHECKSUM" \
    -var "apt_proxy=${APT_PROXY:-}" -var "headless=${HEADLESS:-true}" \
    flytrap.pkr.hcl
unset BUILD_PW BUILD_HASH

QCOW=output/qemu/flytrap.qcow2
CAP=$(qemu-img info --output=json "$QCOW" | python3 -c 'import json,sys;print(json.load(sys.stdin)["virtual-size"])')
VMDK="$OUT/tmp-disk.vmdk"
qemu-img convert -p -O vmdk -o subformat=streamOptimized,adapter_type=lsilogic "$QCOW" "$VMDK"
python3 make_ova.py --vmdk "$VMDK" --capacity-bytes "$CAP" --version "$VERSION" \
    --out "$OUT/Flytrap-$VERSION.ova"
(cd "$OUT" && sha256sum "Flytrap-$VERSION.ova" > "Flytrap-$VERSION.ova.sha256")   # bare name: sha256sum -c works after download
rm -rf output/qemu
echo "built $OUT/Flytrap-$VERSION.ova"
