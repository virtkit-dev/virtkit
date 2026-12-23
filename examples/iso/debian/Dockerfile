# Debian, or an appliance made with its installer, installed unattended from its ISO:
#
#   vk build -f examples/iso/debian/Dockerfile --context examples/iso/debian --out ./box
#
# The ISO must hold every package it installs (a DVD, not a netinst). Get its paths and
# arguments from the entry to use in its boot menu, for instance
# `xorriso -osirrox on -indev debian.iso -extract /isolinux isolinux`.
#
# d-i/ goes into the installer's initrd: hooks that hand the installed system to vk, and
# preseed.cfg, the answers the installer reads first. Name directories by their real path there.
# Since Debian 13 the installer's /lib is a symlink to usr/lib: a d-i/lib/ would replace it and
# break the installer.
#
# TERM=dumb keeps the installer out of GNU screen, whose status line would fill the console log.

# vk: cpus=4 mem=4G disk=20G
FROM iso:debian.iso@sha256:0000000000000000000000000000000000000000000000000000000000000000 \
    --kernel=/install.amd/vmlinuz --initrd=/install.amd/initrd.gz --initrd-dir=d-i \
    --append="TERM=dumb DEBIAN_FRONTEND=text auto=true priority=critical"
RUN apt-get --version
