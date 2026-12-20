#!/bin/sh
# Runs as root in the outer guest: make a USB device up (a CDC-ACM gadget on dummy_hcd),
# serve its gadget end, and pass it to a guest of this guest. $1: vk; $2: this directory.
set -eu
vk=$1
ctx=$2
id=0525:a4a7

# The image's kernel has KVM as a module, which vk does not load.
modprobe kvm_intel 2>/dev/null || modprobe kvm_amd
modprobe dummy_hcd
modprobe g_serial
for _ in $(seq 600); do
  [ -c /dev/ttyGS0 ] && [ -n "$(lsusb -d "$id")" ] && break
  sleep 0.1
done
lsusb -d "$id" >/dev/null || { echo "FAIL: no gadget on the dummy bus"; dmesg | tail -20; exit 1; }
echo "the gadget: $(lsusb -d "$id")"

# The gadget's end: what the inner guest sends comes back upper-cased. Each reset of the
# device by a new driver hangs the gadget's terminal up, so it is opened again.
(
  while :; do
    (stty raw -echo && exec stdbuf -o0 tr a-z A-Z) </dev/ttyGS0 >/dev/ttyGS0 2>/dev/null || true
    sleep 0.1
  done
) &
echo_pid=$!
trap 'kill $echo_pid 2>/dev/null; pkill -x tr 2>/dev/null || true' EXIT

# On vk's own kernel, whose USB drivers come with --usb and are loaded before the guest runs.
"$vk" run -q -f "$ctx/Dockerfile" --context "$ctx" --usb "$id" \
  -v "$ctx:/ctx:ro" -- /ctx/guest.sh "$id" echo locked \
  || { echo "--- the outer guest's log"; dmesg | tail -30; exit 1; }
echo "ok: an inner guest on vk's kernel drove the gadget"

# On the image's kernel, which loads its own.
"$vk" run -q -f "$ctx/Dockerfile" --context "$ctx" --kernel image --usb "$id" \
  -v "$ctx:/ctx:ro" -- /ctx/guest.sh "$id" echo \
  || { echo "--- the outer guest's log"; dmesg | tail -30; exit 1; }
echo "ok: an inner guest on the image's kernel drove the gadget"

# Unplugged under a running guest, the device leaves it and the guest carries on.
"$vk" run -q -f "$ctx/Dockerfile" --context "$ctx" --kernel image --usb "$id" \
  -v "$ctx:/ctx:ro" -- /ctx/guest.sh "$id" unplug >/run/unplug.log 2>&1 &
inner=$!
for _ in $(seq 900); do
  grep -q '^ready' /run/unplug.log && break
  kill -0 $inner 2>/dev/null || break
  sleep 0.2
done
echo disconnect >/sys/class/udc/dummy_udc.0/soft_connect
wait $inner || { cat /run/unplug.log; echo "FAIL: the guest did not survive the unplug"; exit 1; }
grep '^ok: the device left' /run/unplug.log \
  || { cat /run/unplug.log; echo "FAIL: the guest did not see the unplug"; exit 1; }
