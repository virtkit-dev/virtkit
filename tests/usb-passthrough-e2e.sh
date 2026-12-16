#!/usr/bin/env bash
# Check `vk run --usb`: a guest enumerates a host USB device on its xHCI controller, reads
# its descriptors and moves data over its bulk endpoints, on vk's own kernel (whose USB
# modules vk loads before the guest runs) and on its image's kernel.
#
# An image's kernel keeps loading its own modules (tests/kernel-modules-e2e.sh checks
# those of vk's kernel).
#
# No host device is touched by default, and no privilege is needed: the test boots a guest
# with nested virtualization, where it is root, makes a USB device up there (the kernel's
# CDC-ACM gadget on dummy_hcd), and passes that device to a guest of that guest. Lines and
# 256 KiB of data sent to the inner guest's /dev/ttyACM0 come back upper-cased by the gadget's
# end, and the gadget disconnected under another inner guest leaves that guest's bus.
#
# USB_DEVICE=<VID:PID|BUS-PORT> passes that host device to a guest instead and
# checks only that the guest enumerates it and reads its descriptors. The device leaves its
# host driver for the run, and this user needs read-write access to its usbfs node first,
# e.g. `sudo setfacl -m u:$USER:rw /dev/bus/usb/BBB/DDD` (`vk run --usb` prints the node).
#
# Run:  VK=./dist/vk tests/usb-passthrough-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM with nesting enabled, and network to
#        pull Debian and its kernel (twice: the outer guest builds the inner one's image).
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
ctx="$(cd "$(dirname "$0")" && pwd)/usb-passthrough"

run_in() {
  timeout -k 30 1800 "$VK" run -q -f "$ctx/Dockerfile" --context "$ctx" "$@"
}

# The image's kernel loads its own modules, as before.
got=$(run_in --kernel image -- sh -c 'modprobe dummy && cat /proc/sys/kernel/modules_disabled') \
  || { echo "FAIL: the image's kernel did not load its own module"; exit 1; }
[ "$got" = 0 ] || { echo "FAIL: the image's kernel: modules_disabled is $got"; exit 1; }
echo "ok: the image's kernel loads its own modules"

if [ -n "${USB_DEVICE:-}" ]; then
  # What the guest looks for is the device's ID.
  case $USB_DEVICE in
    *:*) id=$USB_DEVICE ;;
    *-*)
      sys=/sys/bus/usb/devices/$USB_DEVICE
      id=$(cat "$sys/idVendor"):$(cat "$sys/idProduct") ;;
    *) echo "USB_DEVICE: a VID:PID or a port path BUS-PORT"; exit 2 ;;
  esac
  run_in --usb "$USB_DEVICE" -v "$ctx:/ctx:ro" -- /ctx/guest.sh "$id" "" locked \
    || { echo "FAIL: the guest did not drive $USB_DEVICE"; exit 1; }
  echo "PASS: usb-passthrough-e2e ($USB_DEVICE)"
  exit 0
fi

nested=$(cat /sys/module/kvm_intel/parameters/nested /sys/module/kvm_amd/parameters/nested \
  2>/dev/null || true)
case $nested in
  Y | 1) ;;
  *) echo "SKIP: KVM nesting is off (kvm_intel.nested / kvm_amd.nested)"; exit 0 ;;
esac

timeout -k 30 3600 "$VK" run -q -f "$ctx/Dockerfile" --context "$ctx" --kernel image \
  --nested --net --cpus 4 --mem 6G -v "$VK:/vk:ro" -v "$ctx:/ctx:ro" -- /ctx/outer.sh /vk /ctx \
  || { echo "FAIL: the nested passthrough run"; exit 1; }
echo "PASS: usb-passthrough-e2e"
