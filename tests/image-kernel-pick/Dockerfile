# An image with one real kernel among decoys. Debian's kernel postinst links /vmlinuz to
# the kernel it installs.
FROM docker.io/library/debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2 AS kernel
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       linux-image-amd64 \
    && rm -rf /var/lib/apt/lists/* \
    && ls -l /vmlinuz

# The /vmlinuz link wins over a higher-numbered decoy.
FROM kernel AS linked
RUN mkdir -p /lib/modules/99.0.0-decoy && echo decoy >/boot/vmlinuz-99.0.0-decoy

# With the default links removed, an older kernel and a newer modules-only directory
# leave the installed Debian kernel as the newest candidate.
FROM kernel AS unlinked
RUN rm -f /vmlinuz /vmlinuz.old /boot/vmlinuz /boot/vmlinuz.old \
    && mkdir -p /lib/modules/6.1.0-1-decoy /lib/modules/99.0.0-orphan \
    && echo decoy >/boot/vmlinuz-6.1.0-1-decoy

# Ubuntu 18.04's 4.15 kernel: its PVH entry is Xen's alone, and it has no virtio-fs.
FROM docker.io/library/ubuntu:18.04@sha256:152dc042452c496007f07ca9127571cb9c29697f42acbfad72324b2bb2e43c98 AS bionic
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       linux-image-virtual=4.15.0.213.196 \
    && rm -rf /var/lib/apt/lists/*

# Two bootable kernels: Ubuntu 18.04's, which its links name, and Debian's beside it.
# Debian links /vmlinuz, not /boot/vmlinuz, so copying /boot leaves Ubuntu's links alone.
FROM bionic AS pair
COPY --from=kernel /boot/ /boot/
COPY --from=kernel /lib/modules/ /lib/modules/
RUN readlink /vmlinuz | grep -q 4.15 \
    && { ! test -e /boot/vmlinuz || readlink /boot/vmlinuz | grep -q 4.15; }
