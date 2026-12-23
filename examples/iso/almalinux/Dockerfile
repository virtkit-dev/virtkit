# AlmaLinux, or another system installed by Anaconda (Red Hat Enterprise Linux, Fedora Server),
# from its minimal or DVD ISO:
#
#   vk build -f examples/iso/almalinux/Dockerfile --context examples/iso/almalinux --out ./box
#
# Anaconda reads seed/ks.cfg by itself, from the volume labelled OEMDRV.

# vk: cpus=4 mem=4G disk=20G
FROM iso:almalinux.iso@sha256:0000000000000000000000000000000000000000000000000000000000000000 \
    --kernel=/images/pxeboot/vmlinuz --initrd=/images/pxeboot/initrd.img \
    --append="inst.stage2=hd:/dev/vdb" --seed=seed --seed-label=OEMDRV
RUN rpm -q systemd
