#!/bin/bash
# Runs inside the build VM as root (Packer shell provisioner). Turns a minimal Debian 12
# install into the flytrap appliance. /tmp/rootfs holds this repo's rootfs/ tree.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update
apt-get -y full-upgrade
apt-get -y install --no-install-recommends \
    python3 python3-paramiko open-vm-tools nftables unattended-upgrades \
    openssh-server openssl ca-certificates iproute2 sudo logrotate systemd-timesyncd

# ifupdown/dhclient are replaced by systemd-networkd; drop anything that listens or phones home
apt-get -y purge ifupdown isc-dhcp-client isc-dhcp-common installation-report reportbug \
    popularity-contest avahi-daemon exim4-base exim4-config rpcbind nfs-common 2>/dev/null || true
# attack-surface trim: the installer adds qemu-guest-agent when it sees QEMU (the build host), and
# nothing here needs vim, busybox (initramfs falls back to klibc) or eject. nano stays as the editor.
for pkg in qemu-guest-agent vim-tiny vim-common busybox eject; do
    dpkg -s "$pkg" >/dev/null 2>&1 && apt-get -y purge "$pkg" || true
done
apt-get -y install --no-install-recommends nano
apt-get -y autoremove --purge
rm -f /etc/network/interfaces

# accounts: flytrap (daemon, no shell) and ftadmin (key-only admin, password locked)
id flytrap >/dev/null 2>&1 || useradd --system --home-dir /var/lib/flytrap --shell /usr/sbin/nologin flytrap
id ftadmin  >/dev/null 2>&1 || useradd --create-home --shell /bin/bash ftadmin
passwd -l ftadmin
passwd -l root
install -d -m 700 -o ftadmin -g ftadmin /home/ftadmin/.ssh
echo 'ftadmin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/ftadmin
chmod 440 /etc/sudoers.d/ftadmin
chmod 750 /etc/sudoers.d /home/ftadmin
# stricter default umask, no core dumps (Lynis AUTH-9328, KRNL-5820)
sed -i 's/^UMASK.*/UMASK\t\t027/' /etc/login.defs
systemctl mask systemd-coredump.socket 2>/dev/null || true

# payload
cp -a /tmp/rootfs/. /
chown -R root:root /opt/flytrap /usr/local/sbin /etc/systemd/system /etc/flytrap
# files arrive from a Windows checkout with odd modes: normalise (systemd warns on executable units)
for f in $(cd /tmp/rootfs && find etc opt -type f); do chmod 644 "/$f"; done
chmod 755 /usr/local/sbin/flytrap-* /etc/nftables.conf
install -d -m 750 -o root -g flytrap /etc/flytrap
install -d -m 750 -o flytrap -g flytrap /var/lib/flytrap /var/log/flytrap
python3 -m compileall -q /opt/flytrap
# in-place upgrades (flytrap-upgrade): record exactly what this image shipped, root-only state dir
install -d -m 700 -o root -g root /var/lib/flytrap-upgrade
python3 -c 'import sys; sys.path.insert(0, "/opt/flytrap"); from flytrap.upgrade import write_installed_record; write_installed_record("/tmp/rootfs")'

# services
systemctl enable systemd-networkd systemd-timesyncd nftables ssh \
    flytrap-firstboot.service flytrap.service flytrap-dnsallow.timer flytrap-upgrade-iso.service flytrap-allowrefill.service flytrap-heartbeat.timer flytrap-reboot.timer
systemctl disable networking.service 2>/dev/null || true
systemctl mask systemd-networkd-wait-online.service   # do not hang boot when a VLAN has no link
# systemd-resolved is not installed: /etc/resolv.conf is written by flytrap-apply

# kernel: IPv6 off, quiet, quick boot
sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=1/' /etc/default/grub
sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT="quiet ipv6.disable=1"/' /etc/default/grub
update-grub
# make sure the VMware storage/network drivers are in the initramfs whatever the build host used
printf 'vmw_pvscsi\nmptspi\nvmxnet3\nahci\n' >> /etc/initramfs-tools/modules
update-initramfs -u

# per-clone identity: regenerated on first boot
rm -f /etc/ssh/ssh_host_*
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id
rm -f /etc/flytrap/flytrap.toml /etc/flytrap/runtime.json
install -m 600 -o root -g root /dev/null /etc/flytrap/mail.key   # empty: LoadCredential needs the file
rm -rf /var/lib/flytrap/*

# record what listens in the image (should be nothing but sshd on 22222 once configured)
ss -lntup || true

# shrink
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/rootfs /var/log/installer
find /var/log -type f -exec truncate -s 0 {} +
journalctl --rotate && journalctl --vacuum-time=1s || true
dd if=/dev/zero of=/zero bs=1M status=none || true
rm -f /zero
sync
