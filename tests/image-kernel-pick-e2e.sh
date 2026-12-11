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
# Boot Alpine with the kernel and boot modules from local/pair, using --kernel-from and
# compose kernel.from. The pair stage needs no registry for the kernel image. Check that
# a missing kernel names the pulled image and a virtio-fs refusal names --kernel-from.
# Host paths and --kernel-from on a services-only run must fail.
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

# Keep the caller's config for pulls (VIRTKIT_CONFIG or the first standard config file).
# Skip these checks if it already defines [local], since the fixture needs its own table.
kernel_from_checks() {
  local got out
  mkdir -p "$work/images/pair"
  timeout -k 30 1800 "$VK" build -f "$ctx/Dockerfile" --context "$ctx" --target pair \
    --out "$work/images/pair/runner.ext4" >"$work/build.log" 2>&1 \
    || { cat "$work/build.log"; echo "FAIL: building the pair bundle"; exit 1; }
  echo generic-disk >"$work/images/pair/boot.kind"
  {
    [ -z "$base_config" ] || cat "$base_config"
    printf '\n[local]\ndir = "%s"\n' "$work/images"
  } >"$work/config.toml"
  export VIRTKIT_CONFIG="$work/config.toml"
  alpine=docker.io/library/alpine:3.21
  got=$(timeout -k 30 900 "$VK" run -q --kernel-from local/pair "$alpine" -- \
    sh -c '. /etc/os-release && echo "$ID $(uname -r)"') \
    || { echo "FAIL: --kernel-from did not boot"; exit 1; }
  case $got in
    "alpine 4.15."*) echo "ok: --kernel-from boots the pair's default kernel under Alpine: $got" ;;
    *) echo "FAIL: --kernel-from booted \"$got\", want alpine 4.15.*"; exit 1 ;;
  esac
  got=$(timeout -k 30 900 "$VK" run -q --kernel-from local/pair \
    --kernel-path "/boot/vmlinuz-$want" "$alpine" -- \
    sh -c '. /etc/os-release && echo "$ID $(uname -r)"') \
    || { echo "FAIL: --kernel-from --kernel-path did not boot"; exit 1; }
  [ "$got" = "alpine $want" ] \
    || { echo "FAIL: --kernel-from --kernel-path booted \"$got\", want alpine $want"; exit 1; }
  echo "ok: --kernel-from --kernel-path boots $want under Alpine"
  if out=$(timeout -k 30 900 "$VK" run -q --kernel-from "$alpine" "$alpine" -- true 2>&1); then
    echo "FAIL: a kernel image without a kernel booted"
    exit 1
  fi
  grep -qF "kernel image $alpine: " <<<"$out" \
    || { echo "$out"; echo "FAIL: no error naming the kernel image"; exit 1; }
  echo "ok: a pulled kernel image without a kernel is refused"
  if out=$("$VK" run -q --kernel-from "$work/images/pair" "$alpine" -- true 2>&1); then
    echo "FAIL: a path booted as a kernel image"
    exit 1
  fi
  grep -qF "a kernel image must be an image reference, not a path" <<<"$out" \
    || { echo "$out"; echo "FAIL: no path refusal for --kernel-from"; exit 1; }
  echo "ok: a path is refused as a kernel image"
  # The refusal of a volume on the pair's default 4.15 kernel names the flag that chose it.
  if out=$(timeout -k 30 900 "$VK" run -q --kernel-from local/pair -v "$work:/x" "$alpine" \
    -- true 2>&1); then
    echo "FAIL: a volume on a --kernel-from kernel without virtio-fs booted"
    exit 1
  fi
  grep -qF "or drop --kernel-from" <<<"$out" \
    || { echo "$out"; echo "FAIL: the virtio-fs refusal does not name --kernel-from"; exit 1; }
  echo "ok: a volume on a --kernel-from kernel without virtio-fs is refused, naming the flag"
  # An Alpine service on Debian's kernel from the bundle, sharing a volume, as a sibling and
  # as the --primary.
  rm -f "$work/svc"
  cat >"$work/from.yml" <<YAML
services:
  svc:
    image: $alpine
    command: ["sh", "-c", ". /etc/os-release && echo \$\$ID \$\$(uname -r) >/out/svc"]
    volumes: ["$work:/out"]
    x-virtkit: {kernel: {from: local/pair, path: /boot/vmlinuz-$want}}
YAML
  timeout -k 30 900 "$VK" run -q --compose "$work/from.yml" -v "$work:/out" "$alpine" -- \
    sh -c 'for i in $(seq 120); do [ -s /out/svc ] && break; sleep 0.5; done' \
    || { echo "FAIL: the kernel-from compose run failed"; exit 1; }
  got=$(cat "$work/svc" 2>/dev/null || true)
  [ "$got" = "alpine $want" ] \
    || { echo "FAIL: the kernel-from service ran on \"$got\", want alpine $want"; exit 1; }
  echo "ok: an Alpine service boots $want from another image"
  got=$(timeout -k 30 900 "$VK" run -q --compose "$work/from.yml" --primary svc -- uname -r) \
    || { echo "FAIL: the kernel-from primary did not boot"; exit 1; }
  [ "$got" = "$want" ] || { echo "FAIL: the kernel-from primary booted $got, want $want"; exit 1; }
  echo "ok: a --primary service boots $want from another image"
  # A compose run without a primary boots no kernel of its own to take.
  if out=$("$VK" run -q --compose "$work/from.yml" --kernel-from local/pair 2>&1); then
    echo "FAIL: --kernel-from was taken by a run without a primary"
    exit 1
  fi
  grep -qF "a services-only compose run boots none" <<<"$out" \
    || { echo "$out"; echo "FAIL: no services-only refusal for --kernel-from"; exit 1; }
  echo "ok: --kernel-from is refused without a primary"
}
saved_config=${VIRTKIT_CONFIG-}
base_config=$saved_config
if [ -z "$base_config" ]; then
  for c in "${XDG_CONFIG_HOME:-$HOME/.config}/virtkit/config.toml" /etc/virtkit/config.toml; do
    [ -f "$c" ] && { base_config=$c; break; }
  done
fi
if [ -n "$base_config" ] && grep -Eq '^[[:space:]]*\[[[:space:]]*local[[:space:]]*\]' "$base_config"; then
  echo "SKIP: --kernel-from checks: $base_config sets [local]"
else
  kernel_from_checks
  if [ -n "$saved_config" ]; then export VIRTKIT_CONFIG=$saved_config; else unset VIRTKIT_CONFIG; fi
fi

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
