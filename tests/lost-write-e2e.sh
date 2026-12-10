#!/usr/bin/env bash
# Check that a build reports a lost stage write with and without a build cache.
# Stage images share the small tmpfs with `--out`. The RUN writes more than fits and
# exits successfully even if the guest sees an I/O error. Check for the lost-write
# diagnostic because copying or exporting the stage can also fail on the full tmpfs.
# This test does not exercise a mid-stage reboot.
#
# Run as root to mount the tmpfs, for example inside a vk microVM:
#   VK=./dist/vk tests/lost-write-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and network to pull Alpine.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
[ "$(id -u)" -eq 0 ] || { echo "SKIP: needs root to mount a tmpfs"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/vk-lost-write-e2e.XXXXXX")
small=$work/small
mkdir "$small" "$work/ctx"
trap 'umount "$small" 2>/dev/null || true; rm -rf "$work"' EXIT
cat >"$work/ctx/Dockerfile" <<'DOCKERFILE'
FROM docker.io/library/alpine:3.21
# `true`: the step must succeed even if the guest's ext4 gives up and turns read-only.
RUN head -c 512m /dev/urandom >/fill; true
DOCKERFILE

check() { # <case> [vk build flags...]
  local case=$1 status=0
  shift
  mount -t tmpfs -o size=256m vk-lost-write "$small"
  timeout -k 30 900 "$VK" build -f "$work/ctx/Dockerfile" --context "$work/ctx" --build-jobs 1 \
    --out "$small/out.ext4" "$@" >"$work/build.log" 2>&1 || status=$?
  umount "$small"
  if [ "$status" -eq 0 ]; then
    cat "$work/build.log"
    echo "FAIL: $case: the build succeeded though the host could not store the RUN's data"
    exit 1
  fi
  if ! grep -q "could not write some of the build's data" "$work/build.log"; then
    cat "$work/build.log"
    echo "FAIL: $case: the build failed (exit $status) without the lost-write error"
    exit 1
  fi
  echo "PASS: $case: the build failed on the lost write"
}

check "without a cache" --cache-registry none
check "with a cache" --build-cache instructions --cache-registry "$work/cache"
