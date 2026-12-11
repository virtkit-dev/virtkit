#!/usr/bin/env bash
# Verify CLI and compose argument order in /proc/cmdline on embedded, image and --ram boots.
# The sysctl proves an argument took effect. Check vsyscall=none on the command line so the
# test needs no [vsyscall] mapping in /proc/<pid>/maps. PID 1 must ignore the bare word poweroff.
# Cover reserved arguments and services-only CLI rejection here. MICROVM_KERNEL_ARGS has unit
# coverage only.
#
# Run:  VK=./dist/vk tests/kernel-args-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and network to pull Alpine and Debian's
#        kernel.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
ctx="$(cd "$(dirname "$0")" && pwd)/image-kernel-pick"
alpine=docker.io/library/alpine:3.21
args="vsyscall=none sysctl.kernel.printk_ratelimit_burst=17 vk_e2e=1 poweroff"
report='cat /proc/cmdline /proc/sys/kernel/printk_ratelimit_burst'

# Usage: check WHAT WANT_SUFFIX REPORT
check() {
  local what=$1 suffix=$2 out=$3 cmdline burst
  cmdline=$(sed -n 1p <<<"$out")
  burst=$(sed -n 2p <<<"$out")
  case $cmdline in
    *" $suffix") ;;
    *) echo "FAIL: $what: /proc/cmdline does not end with \"$suffix\": $cmdline"; exit 1 ;;
  esac
  case $cmdline in
    *VIRTKIT_HOSTNAME=*" $suffix") ;;
    *) echo "FAIL: $what: the arguments do not follow vk's own: $cmdline"; exit 1 ;;
  esac
  [ "$burst" = 17 ] || { echo "FAIL: $what: the sysctl argument was not applied: $out"; exit 1; }
  echo "ok: $what ends its command line with \"$suffix\" and applies it"
}

# The sysctl's default differs, so its value is the argument's doing.
out=$(timeout -k 30 900 "$VK" run -q "$alpine" -- sh -c "$report") \
  || { echo "FAIL: the plain boot failed"; exit 1; }
[ "$(sed -n 2p <<<"$out")" != 17 ] || { echo "FAIL: the sysctl is 17 by default"; exit 1; }
echo "ok: a plain boot keeps the sysctl's default"

kargs=()
for a in $args; do kargs+=(--kernel-arg "$a"); done
out=$(timeout -k 30 900 "$VK" run -q "${kargs[@]}" "$alpine" -- sh -c "$report") \
  || { echo "FAIL: --kernel-arg on vk's kernel did not boot"; exit 1; }
check "the primary on vk's kernel" "$args" "$out"
# --ram boots the image itself as the initramfs, the agent as its rdinit.
out=$(timeout -k 30 900 "$VK" run -q --ram "${kargs[@]}" "$alpine" -- sh -c "$report") \
  || { echo "FAIL: --kernel-arg with --ram did not boot"; exit 1; }
check "a --ram primary" "$args" "$out"

work=$(mktemp -d "${TMPDIR:-/tmp}/vk-kernel-args-e2e.XXXXXX")
trap 'rm -rf "$work"' EXIT
# A service on vk's kernel and one on Debian's, each reporting into the shared volume.
cat >"$work/compose.yml" <<YAML
services:
  onvk:
    image: $alpine
    command: ["sh", "-c", '{ $report; } >/out/onvk.tmp && mv /out/onvk.tmp /out/onvk']
    volumes: ["$work:/out"]
    x-virtkit: {kernel_args: ["vsyscall=none sysctl.kernel.printk_ratelimit_burst=17 vk_e2e=1", poweroff]}
  onimage:
    build: {context: "$ctx", target: kernel}
    command: ["sh", "-c", '{ $report; } >/out/onimage.tmp && mv /out/onimage.tmp /out/onimage']
    volumes: ["$work:/out"]
    x-virtkit:
      kernel: image
      kernel_args: [vsyscall=none, sysctl.kernel.printk_ratelimit_burst=17, vk_e2e=1, poweroff]
YAML
timeout -k 30 1800 "$VK" run -q --compose "$work/compose.yml" -v "$work:/out" "$alpine" -- \
  sh -c 'for i in $(seq 240); do [ -s /out/onvk ] && [ -s /out/onimage ] && break; sleep 0.5; done' \
  || { echo "FAIL: the compose run failed"; exit 1; }
for svc in onvk onimage; do
  [ -s "$work/$svc" ] || { echo "FAIL: service $svc reported nothing"; exit 1; }
done
check "a compose service on vk's kernel" "$args" "$(cat "$work/onvk")"
check "a compose service on an image kernel" "$args" "$(cat "$work/onimage")"

# Isolate the image-kernel primary so its sibling stays down. CLI arguments follow its own.
sed '/^  onvk:/,/^  onimage:/{/^  onimage:/!d}' "$work/compose.yml" >"$work/primary.yml"
out=$(timeout -k 30 900 "$VK" run -q --compose "$work/primary.yml" --primary onimage \
  --kernel-arg vk_e2e_flag=1 -- sh -c "$report") \
  || { echo "FAIL: the --primary service on its image kernel did not boot"; exit 1; }
check "the --primary service on an image kernel" "$args vk_e2e_flag=1" "$out"

for bad in console=ttyS1 VIRTKIT_HOSTNAME=x init=/bin/sh -- ro; do
  if out=$(timeout -k 10 300 "$VK" run -q --kernel-arg="$bad" "$alpine" -- true 2>&1); then
    echo "FAIL: --kernel-arg $bad booted"
    exit 1
  fi
  grep -qF "\`$bad\` would override vk's own kernel arguments" <<<"$out" \
    || { echo "$out"; echo "FAIL: no refusal for --kernel-arg $bad"; exit 1; }
done
echo "ok: vk's own kernel arguments are refused"
if out=$(timeout -k 10 300 "$VK" run -q --compose "$work/compose.yml" --kernel-arg quiet 2>&1); then
  echo "FAIL: --kernel-arg was taken by a run without a primary"
  exit 1
fi
grep -qF "a services-only compose run boots none" <<<"$out" \
  || { echo "$out"; echo "FAIL: no services-only refusal for --kernel-arg"; exit 1; }
echo "ok: --kernel-arg is refused without a primary"
echo "PASS: extra kernel arguments reach the guest kernel"
