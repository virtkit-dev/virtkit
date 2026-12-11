#!/usr/bin/env bash
# Check that --kernel image honors /vmlinuz and, without a default link, boots the newest
# release with both a kernel and a modules directory. Both --init entrypoint and --init
# image also boot the fixture with vk's own kernel.
#
# Ubuntu 18.04's 4.15 kernel boots too: its PVH entry is Xen's alone and reset the guest,
# so vk boots it through the 64-bit boot protocol. It has no virtio-fs, so a volume on it
# is refused before boot.
#
# --kernel-path, and a compose service's `kernel: {path}` (sibling or --primary), boot a
# kernel the image's links do not name.
#
# A compose service on its image's kernel writes the kernel release to a shared volume.
# A service's missing kernel file is refused.
#
# Run:  VK=./dist/vk tests/image-kernel-pick-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and network to pull Debian's and
#        Ubuntu 18.04's kernels and Alpine.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
ctx="$(cd "$(dirname "$0")" && pwd)/image-kernel-pick"

# Usage: run_in STAGE [vk run flags] -- COMMAND [ARG...]
run_in() {
  local target=$1
  shift
  timeout -k 30 900 "$VK" run -q -f "$ctx/Dockerfile" --context "$ctx" --target "$target" "$@"
}

want=$(run_in kernel -- sh -c 'readlink /vmlinuz | sed "s|.*/vmlinuz-||"') \
  || { echo "FAIL: building the fixture"; exit 1; }
echo "the image's kernel: $want"

for target in linked unlinked; do
  got=$(run_in "$target" --kernel image -- uname -r) \
    || { echo "FAIL: --kernel image did not boot the $target image"; exit 1; }
  [ "$got" = "$want" ] || { echo "FAIL: $target booted $got, want $want"; exit 1; }
  echo "ok: --kernel image boots $got in the $target image"
done

# Check vk's own kernel in the unlinked stage with the requested --init mode.
vk_kernel() {
  local init=$1 got
  shift
  got=$(run_in unlinked --init "$init" "$@" -- uname -r) \
    || { echo "FAIL: --init $init with vk's kernel did not boot the image"; exit 1; }
  [ "$got" != "$want" ] || { echo "FAIL: --init $init booted the image's kernel"; exit 1; }
  echo "ok: --init $init boots vk's kernel $got"
}
vk_kernel entrypoint
# Use sleep as PID 1 because the fixture has no init of its own.
vk_kernel image --init-argv '/bin/sleep infinity'

got=$(run_in bionic --kernel image -- uname -r) \
  || { echo "FAIL: --kernel image did not boot Ubuntu 18.04's kernel"; exit 1; }
case $got in
  4.15.*) echo "ok: --kernel image boots Ubuntu 18.04's $got" ;;
  *) echo "FAIL: the bionic image booted $got, want 4.15.*"; exit 1 ;;
esac
if out=$(run_in bionic --kernel image -v "$ctx:/ctx" -- uname -r 2>&1); then
  echo "FAIL: a volume on a kernel without virtio-fs booted"
  exit 1
fi
grep -q "has no virtio-fs" <<<"$out" || { echo "$out"; echo "FAIL: no virtio-fs error"; exit 1; }
echo "ok: a volume on 4.15 is refused"

# The pair stage's links name Ubuntu's kernel; --kernel-path boots Debian's beside it.
got=$(run_in pair --kernel image -- uname -r) \
  || { echo "FAIL: --kernel image did not boot the pair image"; exit 1; }
case $got in
  4.15.*) echo "ok: --kernel image boots the pair's default $got" ;;
  *) echo "FAIL: the pair image booted $got by default, want 4.15.*"; exit 1 ;;
esac
got=$(run_in pair --kernel-path "/boot/vmlinuz-$want" -- uname -r) \
  || { echo "FAIL: --kernel-path did not boot the pair image"; exit 1; }
[ "$got" = "$want" ] || { echo "FAIL: --kernel-path booted $got, want $want"; exit 1; }
echo "ok: --kernel-path boots the image's other kernel $got"
if out=$(run_in pair --kernel image --kernel-path /boot/vmlinuz-none -- true 2>&1); then
  echo "FAIL: a missing --kernel-path booted"
  exit 1
fi
grep -qF "kernel /boot/vmlinuz-none: not found in the image" <<<"$out" \
  || { echo "$out"; echo "FAIL: no missing --kernel-path error"; exit 1; }
echo "ok: a missing --kernel-path is refused"
if out=$(run_in pair --kernel default --kernel-path "/boot/vmlinuz-$want" -- true 2>&1); then
  echo "FAIL: --kernel-path booted beside --kernel default"
  exit 1
fi
grep -qF "it needs --kernel image" <<<"$out" \
  || { echo "$out"; echo "FAIL: no --kernel-path conflict error"; exit 1; }
echo "ok: --kernel-path beside another --kernel is refused"

# A compose service on the image's kernel, beside an Alpine primary sharing its volume.
work=$(mktemp -d "${TMPDIR:-/tmp}/vk-kernel-pick-e2e.XXXXXX")
trap 'rm -rf "$work"' EXIT
cat >"$work/compose.yml" <<YAML
services:
  svc:
    build: {context: "$ctx", target: linked}
    command: ["sh", "-c", "uname -r >/out/svc"]
    volumes: ["$work:/out"]
    x-virtkit: {kernel: image}
YAML
timeout -k 30 900 "$VK" run -q --compose "$work/compose.yml" -v "$work:/out" \
  docker.io/library/alpine:3.21 -- \
  sh -c 'for i in $(seq 120); do [ -s /out/svc ] && break; sleep 0.5; done' \
  || { echo "FAIL: the compose run failed"; exit 1; }
got=$(cat "$work/svc" 2>/dev/null || true)
[ "$got" = "$want" ] || { echo "FAIL: the kernel: image service ran nothing (got \"$got\")"; exit 1; }
echo "ok: a kernel: image compose service runs its command on $got"

# A service naming the pair's other kernel boots it.
rm -f "$work/svc"
sed -e "s|target: linked|target: pair|" \
  -e "s|kernel: image|kernel: {path: /boot/vmlinuz-$want}|" \
  "$work/compose.yml" >"$work/named.yml"
timeout -k 30 900 "$VK" run -q --compose "$work/named.yml" -v "$work:/out" \
  docker.io/library/alpine:3.21 -- \
  sh -c 'for i in $(seq 120); do [ -s /out/svc ] && break; sleep 0.5; done' \
  || { echo "FAIL: the named-kernel compose run failed"; exit 1; }
got=$(cat "$work/svc" 2>/dev/null || true)
[ "$got" = "$want" ] \
  || { echo "FAIL: the named-kernel service ran on \"$got\", want $want"; exit 1; }
echo "ok: a compose service boots the kernel its path names, $got"
# As the primary too, where a bare --kernel image keeps the service's kernel file.
for flag in none --kernel=image; do
  args=()
  [ "$flag" = none ] || args=("$flag")
  got=$(timeout -k 30 900 "$VK" run -q --compose "$work/named.yml" --primary svc "${args[@]}" \
    -- uname -r) || { echo "FAIL: the named-kernel primary ($flag) did not boot"; exit 1; }
  [ "$got" = "$want" ] \
    || { echo "FAIL: the named-kernel primary ($flag) booted $got, want $want"; exit 1; }
  echo "ok: a --primary service (--kernel: $flag) boots the kernel its path names"
done
sed "s|vmlinuz-$want|vmlinuz-none|" "$work/named.yml" >"$work/none.yml"
if out=$(timeout -k 30 900 "$VK" run -q --compose "$work/none.yml" \
  docker.io/library/alpine:3.21 -- true 2>&1); then
  echo "FAIL: a service with a missing kernel path booted"
  exit 1
fi
grep -qF "kernel /boot/vmlinuz-none: not found in the image" <<<"$out" \
  || { echo "$out"; echo "FAIL: no missing kernel path error for the service"; exit 1; }
echo "ok: a service's missing kernel path is refused"

# A missing relative kernel path must be reported from the compose file's directory.
sed "s|kernel: image|kernel: missing-vmlinux|" "$work/compose.yml" >"$work/path.yml"
if out=$(timeout -k 30 900 "$VK" run -q --compose "$work/path.yml" \
  docker.io/library/alpine:3.21 -- true 2>&1); then
  echo "FAIL: a service with a missing kernel file booted"
  exit 1
fi
grep -qF "kernel file not found at $work/missing-vmlinux" <<<"$out" \
  || { echo "$out"; echo "FAIL: no missing-kernel error beside the compose file"; exit 1; }
echo "ok: a service's missing kernel file is refused"
echo "PASS: image kernels boot as expected"
