#!/usr/bin/env bash
# `vk reboot` returns once the guest runs again: a command sent to the VM right after it, without
# any retry, must answer from a new boot. Checked for a reboot the guest's agent carries out, then
# for a hard reset (`--force`). Each time, the run stays up and starts its command again. It also
# does so when the command itself requests the reboot.
#
# Run:  VK=./dist/vk tests/reboot-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and a registry to pull alpine.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
VK=$(cd "$(dirname "$VK")" && pwd)/$(basename "$VK")
IMAGE=${IMAGE:-docker.io/library/alpine:3.21}
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vk-reboot-e2e.XXXXXX")
trap '"$VK" stop "$WORK" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
mkdir "$WORK/out"
fail() { echo "FAIL: $*"; exit 1; }
# Counted on the host: a hard reset loses what the guest has not written to its own disk yet.
runs() { grep -c '^run$' "$WORK/out/runs" 2>/dev/null || true; }
# The run starts its command once the guest answers. If the command ran for less than 10 seconds
# before the reboot, the run pauses first, longer each time.
runs_are() { # <count>
  for _ in $(seq 150); do
    [ "$(runs)" != "$1" ] || return 0
    sleep 0.2
  done
  return 1
}
boot_id() { "$VK" exec "$WORK" -- cat /proc/sys/kernel/random/boot_id; }

(cd "$WORK" && "$VK" run --detach --inactivity-timeout 0 --state-dir "$WORK/state" \
  -v "$WORK/out:/out" \
  "$IMAGE" -- sh -c 'echo run >>/out/runs; exec sleep infinity') || fail "the run did not start"
runs_are 1 || fail "the command did not start"
before=$(boot_id) || fail "the guest did not answer"
count=1
for force in "" --force; do
  # shellcheck disable=SC2086 # no argument when empty
  out=$("$VK" reboot $force "$WORK") || fail "vk reboot $force failed: $out"
  echo "$out"
  after=$(boot_id) || fail "the guest did not answer once vk reboot $force returned"
  [ "$after" != "$before" ] || fail "vk reboot $force returned before the guest restarted"
  before=$after
  count=$((count + 1))
  runs_are "$count" || fail "the run did not start its command again after vk reboot $force"
done
# The command requests the reboot itself the first time, and ends with a status the second time.
code=0
"$VK" run -v "$WORK/out:/out" "$IMAGE" -- sh -c '
  echo run >>/out/self
  [ "$(grep -c "^run$" /out/self)" -lt 2 ] || exit 7
  /run/vk/bin/vk-agent reboot && exec sleep infinity' || code=$?
[ "$code" = 7 ] || fail "a command that requests a reboot ended with $code instead of 7"
[ "$(grep -c '^run$' "$WORK/out/self")" = 2 ] || fail "the command did not run exactly twice"
echo "PASS: vk reboot returned once the guest had restarted, cleanly and with --force,"
echo "and the run started its command again, also when the command itself requested the reboot"
