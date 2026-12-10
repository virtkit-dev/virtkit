#!/usr/bin/env bash
# CentOS 6 bash segfaults (exit 139) when glibc's time() calls the legacy
# vsyscall page without kernel emulation. Exercise both vk run and a build step.
# Run: VK=./dist/vk bash tests/vsyscall-e2e.sh
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
IMAGE=docker.io/library/centos:6.10
status=0
out=$(timeout -k 30 900 "$VK" run -q "$IMAGE" -- /bin/bash -c 'date +%s >/dev/null && echo OK') ||
  status=$?
[ "$status" -eq 0 ] ||
  { echo "FAIL: vk run exited $status (139: no vsyscall emulation): $out"; exit 1; }
[ "$out" = OK ] || { echo "FAIL: vk run printed: $out"; exit 1; }

ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
printf 'FROM %s\nRUN rpm -q bash && date +%%Y >/built\n' "$IMAGE" >"$ctx/Dockerfile"
status=0
out=$(timeout -k 30 900 "$VK" run -q -f "$ctx/Dockerfile" --context "$ctx" --cache-registry none \
  -- /bin/cat /built) || status=$?
[ "$status" -eq 0 ] || { echo "FAIL: the build or its run exited $status: $out"; exit 1; }
case $out in
  20[0-9][0-9]) ;;
  *) echo "FAIL: the build's RUN left: $out"; exit 1 ;;
esac
echo "PASS: CentOS 6 programs run in vk run and in build steps"
