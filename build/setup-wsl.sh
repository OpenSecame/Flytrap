#!/usr/bin/env bash
# One-off setup of an Ubuntu 24.04 machine (or WSL2 distro) for building and testing Flytrap.
#   sudo build/setup-wsl.sh          build tools only (Packer, QEMU, ISO tools)
#   sudo build/setup-wsl.sh --test   also the tools for attacking and scanning a built image
# Needs /dev/kvm. On Windows 11, WSL2 exposes it by default when virtualisation is on in firmware.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq gnupg curl ca-certificates lsb-release >/dev/null

# Packer from HashiCorp's apt repository
if [ ! -f /etc/apt/sources.list.d/hashicorp.list ]; then
  curl -fsSL https://apt.releases.hashicorp.com/gpg | gpg --dearmor --yes -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" \
    > /etc/apt/sources.list.d/hashicorp.list
fi

if [ "${1:-}" = "--test" ] && [ ! -f /etc/apt/sources.list.d/trivy.list ]; then
  curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor --yes -o /usr/share/keyrings/trivy.gpg
  echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
    > /etc/apt/sources.list.d/trivy.list
fi
apt-get update -qq

apt-get install -y -qq packer qemu-system-x86 qemu-utils genisoimage python3 openssl >/dev/null
if [ "${1:-}" = "--test" ]; then
  apt-get install -y -qq nmap smbclient snmp python3-paramiko trivy lynis ssh-audit python3-bandit testssl.sh >/dev/null
fi

[ -e /dev/kvm ] && echo "kvm: ok" || echo "kvm: MISSING (builds will be very slow or fail)"
packer version | head -1
qemu-system-x86_64 --version | head -1
if [ "${1:-}" = "--test" ]; then
  nmap --version | head -1; trivy --version | head -1; lynis --version; ssh-audit -h 2>&1 | grep -m1 -i 'ssh-audit v' || true
fi
