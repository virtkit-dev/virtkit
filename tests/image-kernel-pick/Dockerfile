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
