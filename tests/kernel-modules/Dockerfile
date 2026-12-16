# Exercise link, netfilter, btrfs, device mapper (LUKS, LVM), MD RAID, NBD and
# installer filesystem modules in the guest.
FROM debian:trixie

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        iproute2 iptables kmod btrfs-progs util-linux fdisk e2fsprogs \
        cryptsetup-bin lvm2 mdadm dosfstools xorriso squashfs-tools qemu-utils; \
    rm -rf /var/lib/apt/lists/*
