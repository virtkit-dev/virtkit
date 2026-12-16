#!/usr/bin/env bash
# Check that vk-agent handles first-use requests for WireGuard, an iptables match
# and TUN across init modes. LoadPin must reject modules from other filesystems
# or memory, and the module disk must stay read-only. A container with a private
# /dev cannot invoke the helper directly, but kernel requests still work.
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

echo "PASS: kernel-modules-e2e"
