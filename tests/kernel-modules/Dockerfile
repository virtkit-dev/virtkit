# A kmod from before it left unpacking modules to the kernel, and busybox's modprobe.
FROM debian:bookworm AS old-kmod
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends kmod; \
    rm -rf /var/lib/apt/lists/*

FROM alpine:3.22 AS busybox

# Exercise link, netfilter, btrfs, device mapper (LUKS, LVM), MD RAID, NBD and
# installer filesystem modules in the guest.
# vk must leave the module tree for another kernel intact.
FROM debian:trixie

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        iproute2 iptables kmod btrfs-progs util-linux fdisk e2fsprogs \
        cryptsetup-bin lvm2 mdadm dosfstools xorriso squashfs-tools qemu-utils; \
    rm -rf /var/lib/apt/lists/*; \
    mkdir -p /lib/modules/6.1.0-vk-other; \
    echo other > /lib/modules/6.1.0-vk-other/marker
# Creating the mount point during a build would leave it in the image.
RUN test ! -e "/lib/modules/$(uname -r)"
