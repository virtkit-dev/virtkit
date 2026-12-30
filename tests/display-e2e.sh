#!/usr/bin/env bash
# Boot a Debian generic cloud image with a UEFI display. At each start, vk sets PlatformConfig
# from the display resolution in vm.json. Use vnc.sock to capture the boot screen (firmware
# or GRUB) and check the Linux bochs-drm console at two resolutions across successive boots.
# Cloud-init logs root in on tty1. Type a command over VNC and check its output on the serial
# console in the run's console.log.
#
# Build an ISO from the image's ESP and attach it with "cdroms". With "boot": "cdrom",
# BootCurrent should be 0F0D in this fixture. With the default "disk", check that the ISO
# remains attached as /dev/sr0. Repeat the CD boot and display checks with compose settings
# alone, then check both TCP listeners and capture the firmware screen with no bootable disk.
#
# Run:  VK=./dist/vk DISPLAY_IMAGE=debian-13-generic-amd64.qcow2 tests/display-e2e.sh
#       (OUT=dir keeps the screenshots; KEEP_WORK=1 keeps the work directory)
# Needs: KVM, python3, mkfs.vfat, mcopy, qemu-img, partx and xorriso, and
#        DISPLAY_IMAGE, a Debian generic (not genericcloud) amd64 qcow2 from
#        cloud.debian.org.
set -euo pipefail

VK="$(realpath "${VK:-./dist/vk}")"
[ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
IMAGE="$(realpath "${DISPLAY_IMAGE:?a Debian generic amd64 qcow2}")"
here="$(cd "$(dirname "$0")" && pwd)"
client="$here/display/vncclient.py"
work="$(mktemp -d "${TMPDIR:-/tmp}/vk-display-e2e.XXXXXX")"
OUT="${OUT:-$work/shots}"
mkdir -p "$OUT"
vm=""
# The run directory of the machine under test.
dir="$work/run"
relay=""
cleanup() {
  if [ -n "$relay" ]; then kill "$relay" 2>/dev/null || true; fi
  if [ -n "$vm" ] && kill -0 "$vm" 2>/dev/null; then
    kill -TERM "$vm"
    wait "$vm" || true
  fi
  if [ -n "${KEEP_WORK:-}" ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2
  [ -f "$dir/console.log" ] && tail -30 "$dir/console.log" >&2
  exit 1
}

bundle="$work/bundle"
mkdir -p "$bundle"
cp --reflink=auto "$IMAGE" "$bundle/disk.qcow2"
# NoCloud seed: root logs in on tty1 by itself.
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
  "$VK" run "$bundle" --state-dir "$work/run" > "$work/run.log" 2>&1 &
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
  kill -TERM "$vm"
  wait "$vm" || true
  vm=""
}

wait_for() { # PATTERN SECONDS
  for _ in $(seq 1 "$2"); do
    tail -c +"$from" "$dir/console.log" 2>/dev/null | grep -qs "$1" && return
    kill -0 "$vm" 2>/dev/null || fail "the VM exited waiting for $1"
    sleep 1
  done
  fail "no '$1' on the console in $2 s"
}

# Repeat COMMAND on tty1 until PATTERN appears on the serial console. Its login prompt
# can appear before the autologin shell on tty1 is ready.
type_until() { # COMMAND PATTERN
  for _ in $(seq 1 20); do
    python3 "$client" "$dir/vnc.sock" type "$1"
    for _ in 1 2 3; do
      sleep 1
      tail -c +"$from" "$dir/console.log" | grep -qs "$2" && return
    done
  done
  fail "typing gave no '$2' on the console"
}

echo "== 1280x800: firmware, then Linux =="
mkdir -p "$work/run"
boot 1280x800
python3 "$client" "$work/run/vnc.sock" shot "$OUT/boot.png" >/dev/null
wait_for "login:" 300
# Allow time for the tty1 login after cloud-init configures it in bootcmd.
sleep 10
size=$(python3 "$client" "$work/run/vnc.sock" shot "$OUT/linux-1280x800.png")
[ "$size" = 1280x800 ] || fail "Linux console at $size, not 1280x800"
token="vnc-typed-$RANDOM"
# The serial getty prompt may precede the token on the same line.
type_until "echo $token > /dev/ttyS0" "$token"
python3 "$client" "$work/run/vnc.sock" shot "$OUT/typed.png" >/dev/null
echo "ok: 1280x800, and typing reaches the guest"
stop

echo "== 1920x1080, set at the next start =="
boot 1920x1080
wait_for "login:" 300
sleep 5
size=$(python3 "$client" "$work/run/vnc.sock" shot "$OUT/linux-1920x1080.png")
[ "$size" = 1920x1080 ] || fail "Linux console at $size, not 1920x1080"
stop

echo "== an ISO in a CD drive, booted, then attached =="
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
# The variable's 4 attribute bytes, then BootCurrent, little-endian.
current='echo booted-$(od -An -tx1 /sys/firmware/efi/efivars/BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c | tr -d " \n") > /dev/ttyS0'
boot 1280x800 ', "cdroms": ["boot.iso"], "boot": "cdrom"'
wait_for "login:" 300
sleep 5
type_until "$current" "booted-........0d0f"
stop
boot 1280x800 ', "cdroms": ["boot.iso"]'
wait_for "login:" 300
sleep 5
type_until "$current" "booted-........[0-9a-f]"
tail -c +"$from" "$work/run/console.log" | grep -q "booted-........0d0f" \
  && fail "the disk boot booted the CD"
type_until "test -b /dev/sr0 && echo has-sr0 > /dev/ttyS0" "has-sr0"
stop
echo "ok: the CD boots once asked, and stays attached"

echo "== the same from a compose file, over vk vnc =="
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
name="display-e2e-$$"
dir="$work/lab/svc-box"
from=1
# Pick a port in 20000–29999 to stay below the usual ephemeral port range.
VNC_PORT=$((20000 + RANDOM % 10000))
while (exec 3<> "/dev/tcp/127.0.0.1/$VNC_PORT") 2>/dev/null; do
  VNC_PORT=$((20000 + RANDOM % 10000))
done
export VNC_PORT
"$VK" run --compose "$work/compose.yml" --name "$name" --state-dir "$work/lab" > "$work/run.log" 2>&1 &
vm=$!
wait_vnc
wait_for "login:" 300
sleep 5
size=$(python3 "$client" "$dir/vnc.sock" shot "$OUT/compose-1920x1080.png")
[ "$size" = 1920x1080 ] || fail "Linux console at $size, not 1920x1080"
type_until "$current" "booted-........0d0f"
banner() { # PORT
  local got
  got=$(timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$1; head -c 11 <&3") || true
  [ "$got" = "RFB 003.008" ] || fail "port $1 answered '$got' ($2)"
}
banner "$VNC_PORT" "listen in compose"
# Port 0: the kernel picks a free one, which vk prints.
"$VK" vnc "$name/box" --listen 127.0.0.1:0 2> "$work/relay.log" &
relay=$!
for _ in $(seq 1 20); do grep -q ' on 127' "$work/relay.log" && break; sleep 0.5; done
port=$(sed -n 's/.* on 127\.0\.0\.1:\([0-9]*\)$/\1/p' "$work/relay.log")
banner "$port" "vk vnc: $(cat "$work/relay.log")"
kill "$relay"
wait "$relay" || true
relay=""
stop
echo "ok: compose gives the display and boots the CD, and vk vnc relays it"

echo "== the firmware's screen =="
empty="$work/empty"
mkdir -p "$empty"
truncate -s 64M "$empty/disk.raw"
echo '{"firmware": "uefi", "disks": ["disk.raw"], "display": true}' > "$empty/vm.json"
"$VK" run "$empty" --state-dir "$work/empty-run" > "$work/empty.log" 2>&1 &
vm=$!
for _ in $(seq 1 30); do [ -S "$work/empty-run/vnc.sock" ] && break; sleep 1; done
sleep 8
size=$(python3 "$client" "$work/empty-run/vnc.sock" shot "$OUT/firmware.png")
[ "$size" = 1280x800 ] || fail "the firmware's screen at $size, not 1280x800"
"$VK" stop --kill "$work/empty-run" >/dev/null 2>&1 || kill -TERM "$vm"
wait "$vm" || true
vm=""
echo "screenshots: $OUT"
echo "PASS: display-e2e"
