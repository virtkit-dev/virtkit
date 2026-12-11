#!/usr/bin/env bash
# Check that --kernel image honors /vmlinuz and, without a default link, boots the newest
# release with both a kernel and a modules directory. Both --init entrypoint and --init
# image also boot the fixture with vk's own kernel.
#
# Ubuntu 18.04's 4.15 kernel boots too: its PVH entry is Xen's alone and reset the guest,
# so vk boots it through the 64-bit boot protocol. It has no virtio-fs, so a volume on it
# is refused before boot.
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
