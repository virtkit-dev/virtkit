#!/usr/bin/env bash
# Boot a Debian generic cloud image with a UEFI display. At each start, vk sets the firmware's
# resolution from vm.json. Through vnc.sock, capture the boot screen (firmware or GRUB) and
# check the size of the Linux console at two resolutions, one per boot. Cloud-init logs root in
# on tty1. Type a command over VNC and check its output on the serial console (console.log).
#
# Build an ISO from the image's EFI system partition and attach it. With "boot": "cdrom", check
# that the VM boots from the CD, then from disk when the guest reboots. With the default "disk",
# check that the VM boots from disk and that the guest sees the CD drive.
# Repeat the CD boot using only compose settings. Connect over TCP through the port set by
# x-virtkit.display.listen and through the vk vnc relay.
# Check the UEFI screen resolution in a VM with an empty disk.
#
# The guest logs in as root without a password. Both VNC listeners expose the root console
# on 127.0.0.1. On a shared host, run this script in a VM.
#
# Run:  VK=./dist/vk DISPLAY_IMAGE=debian-13-generic-amd64.qcow2 tests/display-e2e.sh
#       (OUT=dir keeps the screenshots; KEEP_WORK=1 keeps the work directory)
# Needs: KVM, python3, mkfs.vfat, mcopy, qemu-img, partx and xorriso. Set DISPLAY_IMAGE to the
#        path of a Debian generic amd64 qcow2 image from cloud.debian.org. The genericcloud image
#        lacks the display driver.
set -euo pipefail

VK="$(realpath "${VK:-./dist/vk}")"
[ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
IMAGE="$(realpath "${DISPLAY_IMAGE:?must be the path of a Debian generic amd64 qcow2 image}")"
here="$(cd "$(dirname "$0")" && pwd)"
client="$here/display/vncclient.py"
vm=""
relay=""
work="$(mktemp -d "${TMPDIR:-/tmp}/vk-display-e2e.XXXXXX")"
# The run directory of the VM under test.
dir="$work/run"
# Names of VMs go here instead of the user's own state directory.
export XDG_STATE_HOME="$work/state"
cleanup() {
  if [ -n "$relay" ]; then kill "$relay" 2>/dev/null || true; fi
  if [ -n "$vm" ] && kill -0 "$vm" 2>/dev/null; then
    kill -TERM "$vm"
    wait "$vm" || true
  fi
  if [ -n "${KEEP_WORK:-}" ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
keep_shots="${OUT:-${KEEP_WORK:-}}"
OUT="${OUT:-$work/shots}"
mkdir -p "$OUT"
fail() {
  echo "FAIL: $*" >&2
  [ -f "$dir/console.log" ] && tail -30 "$dir/console.log" >&2
  exit 1
}

bundle="$work/bundle"
mkdir -p "$bundle"
cp --reflink=auto "$IMAGE" "$bundle/disk.qcow2"
# Configure automatic root login on tty1 with a NoCloud seed.
cat > "$work/user-data" <<'YAML'
#cloud-config
bootcmd:
  - mkdir -p /etc/systemd/system/getty@tty1.service.d
  - printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %%I $TERM\n' > /etc/systemd/system/getty@tty1.service.d/autologin.conf
  - systemctl daemon-reload
YAML
printf 'instance-id: display-e2e\nlocal-hostname: display-e2e\n' > "$work/meta-data"
truncate -s 4M "$bundle/seed.img"
mkfs.vfat -n CIDATA "$bundle/seed.img" >/dev/null
mcopy -i "$bundle/seed.img" "$work/user-data" "$work/meta-data" ::

boot() { # RESOLUTION [EXTRA_JSON]
  printf '{"firmware": "uefi", "cpus": 2, "mem": "2G", "disks": ["disk.qcow2", "seed.img"], "display": {"resolution": "%s"}%s}\n' "$1" "${2:-}" \
    > "$bundle/vm.json"
  # Skip console output from earlier boots.
  from=$(($(stat -c %s "$work/run/console.log" 2>/dev/null || echo 0) + 1))
  # Without a network, the guest waits two minutes for one at each boot.
  "$VK" run "$bundle" --net --state-dir "$work/run" > "$work/run.log" 2>&1 &
  vm=$!
  wait_vnc
}

wait_vnc() {
  for _ in $(seq 1 60); do
    [ -S "$dir/vnc.sock" ] && return
    kill -0 "$vm" 2>/dev/null || { cat "$work/run.log"; fail "the VM exited"; }
    sleep 1
  done
  fail "no vnc.sock"
}

stop() {
  local code=0
  kill -TERM "$vm"
  wait "$vm" || code=$?
  vm=""
  # Accept status 143 because this test sent SIGTERM to vk.
  [ "$code" = 0 ] || [ "$code" = 143 ] || { cat "$work/run.log" >&2; fail "vk run exited with $code"; }
}

# Avoid grep -q here. If grep exits at the first match, tail can receive SIGPIPE
# and pipefail can mark the pipeline as failed.
wait_for() { # PATTERN SECONDS
  for _ in $(seq 1 "$2"); do
    tail -c +"$from" "$dir/console.log" 2>/dev/null | grep "$1" > /dev/null && return
    kill -0 "$vm" 2>/dev/null || fail "the VM exited waiting for $1"
    sleep 1
  done
  fail "no '$1' on the console in $2 s"
}

# Repeat COMMAND on tty1 until PATTERN appears on the serial console. The serial login prompt
# can appear before the shell on tty1 is ready.
type_until() { # COMMAND PATTERN
  for _ in $(seq 1 20); do
    python3 "$client" "$dir/vnc.sock" type "$1"
    for _ in 1 2 3; do
      sleep 1
      tail -c +"$from" "$dir/console.log" | grep "$2" > /dev/null && return
    done
  done
  fail "typing gave no '$2' on the console"
}

shot() { # WIDTHxHEIGHT NAME
  python3 "$client" "$dir/vnc.sock" shot "$1" "$OUT/$2.png" || fail "screenshot $2"
}

echo "== 1280x800: firmware, then Linux =="
mkdir -p "$work/run"
boot 1280x800
shot 1280x800 boot
wait_for "login:" 600
type_until "echo vnc-\$((6 * 7))-typed > /dev/ttyS0" vnc-42-typed
shot 1280x800 linux-1280x800
echo "ok: the console is 1280x800, and typing reaches the guest"
stop

echo "== 1920x1080, set at the next start =="
boot 1920x1080
wait_for "login:" 600
type_until "echo vnc-\$((7 * 7))-typed > /dev/ttyS0" vnc-49-typed
shot 1920x1080 linux-1920x1080
stop

echo "== Boot from the ISO, then boot from disk with the ISO attached =="
# Use the EFI system partition as the El Torito boot image. Also copy its EFI files
# onto the ISO so GRUB can find grub.cfg and locate the root filesystem on disk.
qemu-img convert -O raw "$IMAGE" "$work/disk.raw"
read -r start sectors < <(partx -g -o START,SECTORS,TYPE "$work/disk.raw" \
  | awk 'tolower($3) == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" {print $1, $2}')
mkdir -p "$work/iso"
dd if="$work/disk.raw" of="$work/iso/efiboot.img" bs=512 skip="$start" count="$sectors" status=none
rm "$work/disk.raw"
mcopy -s -i "$work/iso/efiboot.img" ::/EFI "$work/iso/"
xorriso -as mkisofs -quiet -V VKCD -e efiboot.img -no-emul-boot -o "$bundle/boot.iso" "$work/iso"
# In efivarfs, the BootCurrent file starts with four attribute bytes, then the
# little-endian boot entry number.
print_entry='echo booted-$(od -An -tx1 -j4 /sys/firmware/efi/efivars/BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c | tr -d " \n")-entry > /dev/ttyS0'
boot_entry() {
  type_until "$print_entry" 'booted-[0-9a-f]\{4\}-entry'
  tail -c +"$from" "$dir/console.log" | grep -o 'booted-[0-9a-f]\{4\}-entry' | head -1 | cut -c8-11
}
boot 1280x800
wait_for "login:" 600
disk_entry=$(boot_entry)
stop
boot 1280x800 ', "cdroms": ["boot.iso"], "boot": "cdrom"'
wait_for "login:" 600
cd_entry=$(boot_entry)
[ "$cd_entry" = 0d0f ] || fail "expected a CD boot (entry 0d0f), but the VM booted entry $cd_entry"
from=$(($(stat -c %s "$dir/console.log") + 1))
type_until "echo reboot-\$((1 + 1))-now > /dev/ttyS0; systemctl reboot" "reboot-2-now"
wait_for "login:" 600
entry=$(boot_entry)
[ "$entry" = "$disk_entry" ] || fail "expected the guest to reboot from disk (entry $disk_entry), but the VM booted entry $entry"
type_until "test -b /dev/sr0 && echo kept-\$((1 + 1))-drive > /dev/ttyS0" "kept-2-drive"
stop
boot 1280x800 ', "cdroms": ["boot.iso"]'
wait_for "login:" 600
entry=$(boot_entry)
[ "$entry" = "$disk_entry" ] || fail "expected a disk boot (entry $disk_entry), but the VM booted entry $entry"
type_until "test -b /dev/sr0 && echo has-\$((1 + 1))-drive > /dev/ttyS0" "has-2-drive"
stop
echo "ok: the VM booted from the CD once, then from disk with the CD still attached"

echo "== Boot from CD using compose settings and check both VNC listeners =="
printf '{"firmware": "uefi", "cpus": 2, "mem": "2G", "disks": ["disk.qcow2", "seed.img"]}\n' \
  > "$bundle/vm.json"
cat > "$work/compose.yml" <<'YAML'
services:
  box:
    image: ./bundle
    x-virtkit:
      persistent: true
      display: { resolution: 1920x1080, listen: "${VNC_PORT}" }
      cdroms: [./bundle/boot.iso]
      boot: cdrom
YAML
dir="$work/lab/svc-box"
from=1
# Choose a port from 20000 to 29999, below the usual ephemeral port range.
# If another program binds the port before vk does, the VM cannot start and the test fails.
VNC_PORT=$((20000 + RANDOM % 10000))
while (exec 3<> "/dev/tcp/127.0.0.1/$VNC_PORT") 2>/dev/null; do
  VNC_PORT=$((20000 + RANDOM % 10000))
done
export VNC_PORT
"$VK" run --compose "$work/compose.yml" --name display-e2e --state-dir "$work/lab" > "$work/run.log" 2>&1 &
vm=$!
wait_vnc
wait_for "login:" 600
entry=$(boot_entry)
[ "$entry" = 0d0f ] || fail "expected a CD boot (entry 0d0f), but the VM booted entry $entry"
shot 1920x1080 compose-1920x1080
# Complete a VNC handshake and receive the screen.
check_vnc() { # PORT DESCRIPTION
  python3 "$client" "127.0.0.1:$1" check || fail "no VNC screen on port $1 ($2)"
}
check_vnc "$VNC_PORT" "listen in compose"
# Port 0 lets the kernel choose a free port. vk vnc prints the address to stderr.
"$VK" vnc display-e2e/box --listen 127.0.0.1:0 2> "$work/relay.log" &
relay=$!
port=""
for _ in $(seq 1 60); do
  # `read` fails until the line is complete.
  if IFS= read -r line < "$work/relay.log"; then port="${line##*:}"; break; fi
  kill -0 "$relay" 2>/dev/null || break
  sleep 0.5
done
[[ "$port" =~ ^[0-9]+$ ]] || fail "vk vnc printed no address: $(cat "$work/relay.log")"
# The relay must accept another client after the first one disconnects.
check_vnc "$port" "vk vnc, first client"
check_vnc "$port" "vk vnc, second client"
stop
# vk vnc must exit when vk run exits.
timeout 30 tail --pid="$relay" -f /dev/null || fail "vk vnc did not exit within 30 seconds after vk run stopped"
wait "$relay" || fail "vk vnc failed: $(cat "$work/relay.log")"
relay=""
echo "ok: compose enabled the display and selected CD boot. Both VNC listeners answered."

echo "== The firmware's screen =="
empty="$work/empty"
mkdir -p "$empty"
truncate -s 64M "$empty/disk.raw"
echo '{"firmware": "uefi", "disks": ["disk.raw"], "display": {"resolution": "1920x1080"}}' > "$empty/vm.json"
dir="$work/empty-run"
"$VK" run "$empty" --state-dir "$dir" > "$work/run.log" 2>&1 &
vm=$!
wait_vnc
shot 1920x1080 firmware
# The firmware ignores the power button.
# vk serves the display shortly before it registers the VM, so a first attempt can find no VM.
for attempt in $(seq 1 30); do
  "$VK" stop --kill "$dir" && break
  [ "$attempt" -lt 30 ] || fail "vk stop --kill failed"
  sleep 1
done
wait "$vm" || true
vm=""
echo "ok: the firmware's screen is 1920x1080"

[ -z "$keep_shots" ] || echo "screenshots: $OUT"
echo "PASS: display-e2e"
