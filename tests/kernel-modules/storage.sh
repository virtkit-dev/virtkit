#!/bin/sh
# Test installer operations on vk's kernel without udev. Create an LVM volume
# group inside LUKS2 with an ext4 filesystem and a snapshot. Mirror two devices
# with MD, partition a qcow2 image over NBD and mount FAT, ISO 9660 and squashfs.
set -eu
fail() {
  echo "FAIL: $1"
  dmesg | tail -15
  exit 1
}
loaded() { grep -q "^$1 " /proc/modules; }
work=/var/tmp/storage
mkdir -p "$work/tree" /mnt/t
echo hello >"$work/tree/file"
image() {
  truncate -s "$2" "$work/$1"
  losetup --find --show "$work/$1"
}
holds_a_file() {
  echo hello >/mnt/t/file && [ "$(cat /mnt/t/file)" = hello ]
}

loaded dm_mod && fail "dm_mod is loaded before anything used it"
disk=$(image luks.img 512M)
printf secret >"$work/key"
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf argon2id --key-file "$work/key" "$disk" \
  || fail "no LUKS2 volume"
cryptsetup open --key-file "$work/key" "$disk" vkcrypt || fail "the LUKS2 volume does not open"
[ -b /dev/mapper/vkcrypt ] && loaded dm_crypt || fail "no dm-crypt device"
cryptsetup status vkcrypt | grep -q 'cipher: *aes-xts-plain64' || fail "not aes-xts-plain64"
echo "ok: a LUKS2 volume (argon2id, aes-xts) opens"

# Without udev, LVM makes its device nodes itself.
lvm_config='devices { obtain_device_list_from_udev = 0 } activation { udev_sync = 0 udev_rules = 0 }'
lvm_do() {
  local command=$1
  shift
  lvm "$command" --config "$lvm_config" "$@" >/dev/null
}
lvm_do pvcreate /dev/mapper/vkcrypt || fail "no physical volume"
lvm_do vgcreate vkvg /dev/mapper/vkcrypt || fail "no volume group"
lvm_do lvcreate --yes -L 128M -n root vkvg || fail "no logical volume"
mkfs.ext4 -q /dev/vkvg/root && mount /dev/vkvg/root /mnt/t || fail "the logical volume does not mount"
holds_a_file || fail "the logical volume does not hold a file"
lvm_do lvcreate --yes -s -L 32M -n snap vkvg/root || fail "no snapshot"
loaded dm_snapshot || fail "a snapshot without dm_snapshot"
umount /mnt/t
lvm_do vgchange -an vkvg || fail "the volume group does not deactivate"
cryptsetup close vkcrypt || fail "the LUKS2 volume does not close"
losetup -d "$disk"
echo "ok: LVM on it: a filesystem on a logical volume, a snapshot, all closed again"

loaded md_mod && fail "md_mod is loaded before anything used it"
a=$(image md-a.img 64M)
b=$(image md-b.img 64M)
mdadm --create /dev/md0 --quiet --run --level=1 --raid-devices=2 --metadata=1.2 "$a" "$b" \
  || fail "no MD mirror"
loaded raid1 || fail "an MD mirror without raid1"
mkfs.ext4 -q /dev/md0 && mount /dev/md0 /mnt/t || fail "the MD mirror does not mount"
holds_a_file || fail "the MD mirror does not hold a file"
umount /mnt/t
mdadm --stop --quiet /dev/md0
losetup -d "$a" "$b"
echo "ok: an MD mirror"

# /dev/nbd0 appears only after nbd loads. Request it through the netlink
# family lookup and check the partition default from virtkit/options.
qemu-img create -q -f qcow2 "$work/disk.qcow2" 64M
loaded nbd && fail "nbd is loaded before anything used it"
genl ctrl get name nbd >/dev/null || fail "nbd does not load"
# nbd rounds the minor count up to a power of two including the whole disk.
# max_part=16 reserves 32 minors and reports 31 usable partition numbers.
[ "$(cat /sys/module/nbd/parameters/max_part)" = 31 ] || fail "nbd did not reserve 31 partitions"
qemu-nbd --connect=/dev/nbd0 "$work/disk.qcow2" || fail "qemu-nbd does not connect"
echo 'type=83' | sfdisk -q /dev/nbd0 || fail "the NBD disk does not take a partition table"
tries=0
until [ -b /dev/nbd0p1 ]; do
  tries=$((tries + 1))
  [ "$tries" -le 600 ] || fail "no partition on the NBD disk"
  sleep 0.1
done
mkfs.ext4 -q /dev/nbd0p1 && mount /dev/nbd0p1 /mnt/t || fail "the NBD partition does not mount"
holds_a_file || fail "the NBD partition does not hold a file"
umount /mnt/t
qemu-nbd --disconnect /dev/nbd0 >/dev/null
echo "ok: a qcow2 image as a partitioned NBD disk"

truncate -s 64M "$work/esp.img"
mkfs.vfat -F 32 "$work/esp.img" >/dev/null
mount -o loop "$work/esp.img" /mnt/t || fail "no FAT mount"
mkdir -p /mnt/t/EFI/BOOT && holds_a_file || fail "the FAT filesystem does not hold a file"
umount /mnt/t
echo "ok: a FAT filesystem"

xorriso -as mkisofs -quiet -J -R -o "$work/cd.iso" "$work/tree" 2>/dev/null
mount -o loop,ro "$work/cd.iso" /mnt/t || fail "no ISO 9660 mount"
[ "$(cat /mnt/t/file)" = hello ] || fail "the ISO 9660 filesystem lacks its file"
umount /mnt/t
echo "ok: an ISO 9660 filesystem"

mksquashfs "$work/tree" "$work/tree.squashfs" -quiet -comp xz >/dev/null
mount -o loop,ro "$work/tree.squashfs" /mnt/t || fail "no squashfs mount"
[ "$(cat /mnt/t/file)" = hello ] || fail "the squashfs filesystem lacks its file"
umount /mnt/t
echo "ok: a squashfs filesystem"
