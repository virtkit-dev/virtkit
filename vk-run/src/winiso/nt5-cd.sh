#!/bin/sh
# Build the install CD of Windows Server 2003 (winiso.rs): Microsoft's ISO with virtio-win's
# storage driver added to text-mode setup (TXTSETUP.SIF), the answer file as I386/WINNT.SIF,
# and $OEM$, which Setup copies to the system drive: the drivers Plug and Play installs from
# (OemPnPDriversPath) and, in C:\vk, qemu-ga's installer and the first logon's script. A CD
# with no floppy drive offers no other way in. The boot sector is copied as it is.
#
# virtio-win's INFs for Server 2003 (viostor's from xp, the others from 2k3) name the
# transitional (pre-1.0) device ids only. The drivers also drive the virtio 1.0 devices vk
# has, so each INF (and viostor.sys) gets the 1.0 id; WINNT.SIF has Setup ignore the
# signatures this breaks.
#
# In: $ISO, an x86 Server 2003 ISO in /in/iso; $DRIVERS, virtio-win's ISO (0.1.141) in
# /in/drivers; /assets/winnt.sif; $DRIVERDIR (2k3).
# Out: /out/install.iso.
set -eu
T=/out/tmp; rm -rf /out/tmp; mkdir -p "$T/vw" "$T/sif" "$T/oem/\$1/vk" "$T/oem/\$1/drivers"
crlf() { sed 's/\r*$/\r/'; }
die() { echo "vk-media: $*" >&2; exit 1; }
echo "vk-media: virtio drivers ($DRIVERDIR)"
# viostor from xp: the 2k3 one is a storport miniport that needs a storport newer than
# Server 2003 RTM's (StorPortExtendedFunction); the xp one, on scsiport, runs on both.
(cd "$T/vw" && 7z x -y "/in/drivers/$DRIVERS" "viostor/xp/x86/*" \
  "vioserial/$DRIVERDIR/x86/*" "NetKVM/$DRIVERDIR/x86/*" "Balloon/$DRIVERDIR/x86/*" \
  guest-agent/qemu-ga-x86.msi >/dev/null)
# scsiport starts a miniport on a PCI device only if its ids match the miniport's own:
# viostor names the transitional 1AF4:1001. Name the 1.0 device (1042) instead, and redo
# the PE checksum. The modern interface is what it drives either way.
perl -e '
  my $f = shift; open my $fh, "+<:raw", $f or die "$f: $!"; local $/; my $d = <$fh>;
  my $n = ($d =~ s/\xc7\x45\xf8\x31\x30\x30\x31/\xc7\x45\xf8\x31\x30\x34\x32/g) || 0;
  $n == 1 or die "vk-media: viostor.sys names its device id $n times, not once: "
    . "use virtio-win 0.1.141\n";
  my $o = unpack("V", substr($d, 0x3c, 4)) + 88; substr($d, $o, 4) = pack("V", 0);
  my $s = 0; for (unpack("v*", $d)) { $s += $_; $s = ($s & 0xffff) + ($s >> 16) }
  substr($d, $o, 4) = pack("V", $s + length $d);
  seek $fh, 0, 0; print $fh $d; close $fh or die "$f: $!";
' "$T/vw/viostor/xp/x86/viostor.sys"
# Present in many releases: this checks the file, not that it is 0.1.141's.
[ -f "$T/vw/guest-agent/qemu-ga-x86.msi" ] || die "the drivers ISO has no" \
  "guest-agent/qemu-ga-x86.msi; virtio-win 0.1.141 has the last qemu-ga that runs on" \
  "Windows Server 2003"
for d in viostor:xp:1001:1042 vioserial:$DRIVERDIR:1003:1043 NetKVM:$DRIVERDIR:1000:1041 \
  Balloon:$DRIVERDIR:1002:1045; do
  name=${d%%:*}; d=${d#*:}; dir=${d%%:*}; d=${d#*:}; old=${d%%:*}; new=${d#*:}
  src="$T/vw/$name/$dir/x86"
  [ -d "$src" ] || die "no $name/$dir/x86 in the drivers ISO"
  dst="$T/oem/\$1/drivers/$(echo "$name" | tr A-Z a-z)"
  mkdir -p "$dst"
  cp "$src"/* "$dst/"
  rm -f "$dst"/*.pdb
  for inf in "$dst"/*.inf; do
    # Only the bare ID matches whatever subsystem and revision the device reports.
    grep -qE "^[^;].*PCI\\\\VEN_1AF4&DEV_$new *(,|$(printf '\r')?\$)" "$inf" ||
      sed -i -E "/^[^;].*PCI\\\\VEN_1AF4&DEV_$old/ \
        s/\r?\$/, PCI\\\\VEN_1AF4\&DEV_$new\r/" "$inf"
  done
done
cp "$T/vw/guest-agent/qemu-ga-x86.msi" "$T/oem/\$1/vk/"
crlf >"$T/oem/\$1/vk/firstlogon.cmd" <<'CMD'
@echo off
rem The first logon (WINNT.SIF's GuiRunOnce): qemu-ga, then power off, which ends
rem the install.
msiexec /i C:\vk\qemu-ga-x86.msi /qn /norestart /l*v C:\vk\qemu-ga.log
echo %ERRORLEVEL%> C:\vk\install-done.txt
shutdown -s -f -t 5
CMD
crlf </assets/winnt.sif >"$T/WINNT.SIF"
echo "vk-media: text-mode setup"
(cd "$T/sif" && 7z x -y "/in/iso/$ISO" I386/TXTSETUP.SIF >/dev/null)
[ -f "$T/sif/I386/TXTSETUP.SIF" ] ||
  die "the ISO has no I386/TXTSETUP.SIF: vk installs x86 Windows Server 2003 only"
awk '
  { print }
  /^\[SourceDisksFiles\.x86\]/ && !files++ { print "viostor.sys = 1,,,,,,4_,4,1,,,1,4\r" }
  /^\[HardwareIdsDatabase\]/ {
    print "PCI\\VEN_1AF4&DEV_1042 = \"viostor\"\r"
    print "PCI\\VEN_1AF4&DEV_1001 = \"viostor\"\r"
  }
  /^\[SCSI\.Load\]/ { print "viostor = viostor.sys,4\r" }
  /^\[SCSI\]/ { print "viostor = \"Red Hat VirtIO SCSI controller\"\r" }
' "$T/sif/I386/TXTSETUP.SIF" >"$T/TXTSETUP.SIF"
# Five lines more, whatever the ISO already names (a slipstreamed one).
before=$(grep -c viostor "$T/sif/I386/TXTSETUP.SIF" || true)
[ "$(grep -c viostor "$T/TXTSETUP.SIF")" -eq $((before + 5)) ] ||
  die "TXTSETUP.SIF lacks a section viostor goes in"
echo "vk-media: install CD"
# The boot sector (no emulation, 4 virtual sectors) is no file of the tree: copied apart.
# Through a file: a pipe would hide xorriso's failure (no pipefail in sh).
xorriso -indev "/in/iso/$ISO" -report_el_torito plain >"$T/eltorito.txt"
lba=$(awk '/El Torito boot img/ {print $NF}' "$T/eltorito.txt")
[ -n "$lba" ] || die "the ISO does not boot (no El Torito image)"
dd if="/in/iso/$ISO" of="$T/boot.img" bs=2048 skip="$lba" count=1 2>/dev/null
rm -f /out/install.iso
# WARNING reports ISO 9660 name mangling, such as $OEM$'s (Joliet keeps the name).
xorriso -report_about WARNING -indev "/in/iso/$ISO" -outdev /out/install.iso \
  -rockridge off -joliet on -compliance omit_version:no_force_dots \
  -map "$T/boot.img" /VKBOOT.IMG -boot_image any bin_path=/VKBOOT.IMG \
  -boot_image any load_size=2048 -boot_image any cat_path=/VKBOOT.CAT \
  -boot_image any cat_hidden=on \
  -map "$T/TXTSETUP.SIF" /I386/TXTSETUP.SIF -map "$T/WINNT.SIF" /I386/WINNT.SIF \
  -map "$T/vw/viostor/xp/x86/viostor.sys" /I386/VIOSTOR.SYS \
  -map "$T/oem" '/$OEM$' -commit
rm -rf /out/tmp
echo "vk-media: done"
