# Ubuntu Server from its live ISO:
#
#   vk build -f examples/iso/ubuntu/Dockerfile --context examples/iso/ubuntu --out ./box
#
# The installer reads seed/user-data by itself, from the volume labelled CIDATA. The argument
# `autoinstall` lets it start without a confirmation.

# vk: cpus=4 mem=4G disk=20G
FROM iso:ubuntu.iso@sha256:0000000000000000000000000000000000000000000000000000000000000000 \
    --kernel=/casper/vmlinuz --initrd=/casper/initrd --append="autoinstall" \
    --seed=seed --seed-label=CIDATA
RUN apt-get --version
