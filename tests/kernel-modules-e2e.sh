#!/usr/bin/env bash
# Across init modes, check that vk-agent loads WireGuard, an iptables match,
# conntrack, NAT, TUN, autofs and btrfs on first use. With the default init,
# storage.sh also checks device mapper with LUKS and LVM, MD RAID, NBD, FAT,
# ISO 9660 and squashfs.
# Only --nested guests should boot with KVM loaded and /dev/kvm available.
# Test dm_crypt, NBD and squashfs with current and older kmod and BusyBox modprobe.
# LoadPin must reject modules from other filesystems or memory, and the module
# disk must stay read-only. A private /dev hides the helper from containers
# while still allowing kernel requests.
#
# Run:  VK=./dist/vk tests/kernel-modules-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and network to pull Debian.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
ctx="$(cd "$(dirname "$0")" && pwd)/kernel-modules"

run_in() {
  timeout -k 30 1800 "$VK" run -q -f "$ctx/Dockerfile" --context "$ctx" -v "$ctx:/ctx:ro" "$@"
}

check_modules() {
  local what=$1
  shift
  run_in "$@" -- /ctx/modules.sh || { echo "FAIL: vk's kernel modules with $what"; exit 1; }
  echo "ok: with $what"
}
check_modules "the default init"
check_modules "--ram" --ram
check_modules "--init entrypoint" --init entrypoint
check_modules "--init image" --init image --init-argv '/bin/sleep infinity'
case $(cat /sys/module/kvm_intel/parameters/nested /sys/module/kvm_amd/parameters/nested \
  2>/dev/null || true) in
  Y | 1) check_modules "--nested" --nested ;;
  *) echo "skip: KVM nesting is off, /dev/kvm in a guest is not checked" ;;
esac

for stage in old-kmod busybox; do
  run_in --target "$stage" -- /ctx/modprobe.sh || { echo "FAIL: modprobe of $stage"; exit 1; }
done

# Argon2id sizes its memory cost to the guest's.
run_in --mem 4G -- /ctx/storage.sh || { echo "FAIL: storage on vk's kernel"; exit 1; }

echo "PASS: kernel-modules-e2e"
