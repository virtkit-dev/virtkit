#!/bin/sh
# Build the answer CD of a BIOS install (winiso.rs), which vk attaches as the second CD beside
# Microsoft's ISO (attached unmodified and booted). Its root holds autounattend.xml, which
# Setup finds on any CD; $WinPEDriver$ with the virtio drivers, which Setup loads into WinPE
# and adds to the installed Windows; and $OEM$, which the answer file's UseConfigurationSet
# has Setup copy to the system drive (the installers, to C:\vk). The answer file's windowsPE languages become
# the ISO's own, which Setup requires of that pass.
#
# In: /in/iso/$ISO, /in/drivers/$DRIVERS, /assets/autounattend.xml, $DRIVERDIR (virtio-win's
#     directory for this Windows, e.g. 2k8R2). Out: /out/answer.iso.
set -eu
T=/out/tmp; rm -rf "$T"; mkdir -p "$T/iso" "$T/drv" "$T/vw" "$T/wim" "$T/cd"
echo "vk-media: the ISO's language"
(cd "$T/wim" && 7z x -y "/in/iso/$ISO" sources/boot.wim >/dev/null)
lang=$(wimlib-imagex info "$T/wim/sources/boot.wim" 2 | sed -n 's/^Default Language: *\([A-Za-z-]*\).*/\1/p' | head -n 1)
[ -n "$lang" ] || echo "vk-media: boot.wim names no language; Setup runs in en-US" >&2
echo "vk-media: language ${lang:=en-US}"
sed -E "/<(SetupUILanguage|InputLocale)>/s/en-US/$lang/g" /assets/autounattend.xml >"$T/cd/autounattend.xml"
@DRIVERS@
mv "$T/iso/sources/\$OEM\$" "$T/cd/"
mv "$T/drv" "$T/cd/\$WinPEDriver\$"
echo "vk-media: answer CD"
xorriso -as mkisofs -quiet -J -joliet-long -r -V VKANSWER -o /out/answer.iso "$T/cd"
rm -rf "$T"
echo "vk-media: done"
