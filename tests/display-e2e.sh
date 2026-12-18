#!/usr/bin/env bash
# Boot a Debian generic cloud image with a UEFI display. At each start, vk sets PlatformConfig
# from the display resolution in vm.json. Use vnc.sock to capture the boot screen (firmware
# or GRUB) and check the Linux bochs-drm console at two resolutions across successive boots.
# Cloud-init logs root in on tty1. Type a command over VNC and check its output on the serial
# console, i.e. the run's console.log.
#
# Run:  VK=./dist/vk DISPLAY_IMAGE=debian-13-generic-amd64.qcow2 tests/display-e2e.sh
#       (OUT=dir keeps the screenshots; KEEP_WORK=1 keeps the work directory)
# Needs: KVM, python3, mkfs.vfat and mcopy, and DISPLAY_IMAGE, a Debian generic (not genericcloud)
#        amd64 qcow2 from cloud.debian.org.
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
cleanup() {
  if [ -n "$vm" ] && kill -0 "$vm" 2>/dev/null; then
    kill -TERM "$vm"
    wait "$vm" || true
  fi
  if [ -n "${KEEP_WORK:-}" ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2
  [ -f "$work/run/console.log" ] && tail -30 "$work/run/console.log" >&2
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

boot() { # RESOLUTION
  printf '{"firmware": "uefi", "cpus": 2, "mem": "2G", "disks": ["disk.qcow2", "seed.img"], "display": {"resolution": "%s"}}\n' "$1" \
    > "$bundle/vm.json"
  # Skip console output from earlier boots.
  from=$(($(stat -c %s "$work/run/console.log" 2>/dev/null || echo 0) + 1))
  "$VK" run "$bundle" --state-dir "$work/run" > "$work/run.log" 2>&1 &
  vm=$!
  for _ in $(seq 1 60); do
    [ -S "$work/run/vnc.sock" ] && return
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
    tail -c +"$from" "$work/run/console.log" 2>/dev/null | grep -qs "$1" && return
    kill -0 "$vm" 2>/dev/null || fail "the VM exited waiting for $1"
    sleep 1
  done
  fail "no '$1' on the console in $2 s"
}

# Repeat COMMAND on tty1 until PATTERN appears on the serial console. Its login prompt
# can appear before the autologin shell on tty1 is ready.
type_until() { # COMMAND PATTERN
  for _ in $(seq 1 20); do
    python3 "$client" "$work/run/vnc.sock" type "$1"
    for _ in 1 2 3; do
      sleep 1
      tail -c +"$from" "$work/run/console.log" | grep -qs "$2" && return
    done
  done
  fail "typing gave no '$2' on the console"
}

echo "== 1280x800: firmware, then Linux =="
mkdir -p "$work/run"
boot 1280x800
# The firmware's screen, then GRUB's, before Linux takes the display over.
sleep 1
python3 "$client" "$work/run/vnc.sock" shot "$OUT/firmware.png"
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
echo "screenshots: $OUT"
echo "PASS: display-e2e"
