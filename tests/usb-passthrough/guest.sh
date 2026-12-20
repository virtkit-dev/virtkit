#!/bin/sh
# Runs in the guest the USB device is passed to. $1: the device's VID:PID; $2: `echo` when
# the device is the test's CDC-ACM gadget, whose other end upper-cases what it is sent, or
# `unplug` to say `ready` and wait for the device to go; $3: `locked` on vk's own kernel,
# whose USB drivers the agent loaded at boot and which takes no module of the image's.
set -eu
id=$1
mode=${2:-}
kernel=${3:-}

if [ "$kernel" = locked ]; then
  grep -q '^xhci_pci ' /proc/modules || { echo "FAIL: no xhci_pci loaded at boot"; exit 1; }
  # The mounted module tree is trusted. A copy on a different filesystem is not.
  module=$(find /lib/modules -name 'cp210x.ko*' | head -n 1)
  cp "$module" /tmp/cp210x.ko
  if out=$(insmod /tmp/cp210x.ko 2>&1); then
    echo "FAIL: insmod $module worked"
    exit 1
  fi
  case $out in
    *"Operation not permitted"*) ;;
    *) echo "FAIL: insmod failed otherwise: $out"; exit 1 ;;
  esac
  echo "ok: vk's kernel has its USB drivers and takes none of the image's"
else
  modprobe xhci_pci
  modprobe cdc_acm 2>/dev/null || true
fi

# The controller, then the device on one of its root ports.
for _ in $(seq 600); do
  for dev in /sys/bus/usb/devices/*-*; do
    [ -r "$dev/idVendor" ] || continue
    if [ "$(cat "$dev/idVendor"):$(cat "$dev/idProduct")" = "$id" ]; then
      found=$dev
      break 2
    fi
  done
  sleep 0.1
done
[ -n "${found:-}" ] || { echo "FAIL: no $id on the guest's USB bus"; lsusb; dmesg | tail -40; exit 1; }
echo "ok: the guest enumerated $id at ${found##*/} ($(cat "$found/speed") Mb/s)"
[ -d /sys/bus/pci/drivers/xhci_hcd ] || { echo "FAIL: no xHCI driver bound"; exit 1; }
# The configuration descriptor, read through the control endpoint.
lsusb -v -d "$id" 2>/dev/null | grep -q bNumInterfaces \
  || { echo "FAIL: lsusb -v reads no configuration descriptor"; lsusb -v -d "$id"; exit 1; }
echo "ok: lsusb -v reads its descriptors"

if [ "$mode" = unplug ]; then
  echo "ready"
  for _ in $(seq 300); do
    [ -e "$found" ] || { echo "ok: the device left the guest when it was unplugged"; exit 0; }
    sleep 0.1
  done
  echo "FAIL: $id is still on the guest's bus 30 s after it was unplugged"
  exit 1
fi
[ "$mode" = echo ] || exit 0

for _ in $(seq 600); do
  [ -c /dev/ttyACM0 ] && break
  sleep 0.1
done
[ -c /dev/ttyACM0 ] || { echo "FAIL: cdc_acm made no /dev/ttyACM0"; dmesg | tail -40; exit 1; }
stty -F /dev/ttyACM0 raw -echo
exec 3<>/dev/ttyACM0
fail() {
  echo "FAIL: $1"
  dmesg | tail -40
  exit 1
}

# A line each way over the bulk endpoints.
printf 'hello usb\n' >&3
reply=$(timeout 20 head -n 1 <&3) || fail "no reply to a line within 20 s"
[ "$reply" = "HELLO USB" ] || fail "sent 'hello usb', got '$reply'"
echo "ok: a line went out and came back upper-cased"

# 256 KiB each way: many packets per transfer, and transfers queued behind one another.
payload=$(head -c 196608 /dev/urandom | base64 -w0 | tr 'A-Z+/=' 'a-z___')
want=$(printf %s "$payload" | tr a-z A-Z | sha256sum)
( printf '%s\n' "$payload" >&3 ) &
got=$(timeout 120 head -c "${#payload}" <&3 | sha256sum)
wait
[ "$got" = "$want" ] || fail "${#payload} bytes came back altered or short"
echo "ok: ${#payload} bytes went out and came back intact"
