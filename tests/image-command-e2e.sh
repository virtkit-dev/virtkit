#!/usr/bin/env bash
# With no trailing command, `vk run --image-command` preserves ENTRYPOINT and CMD
# argument boundaries, runs as USER in WORKDIR and returns the command's status.
# It rejects `--init entrypoint` before building the image. A WORKDIR that no other
# instruction fills exists in the image, owned by the USER that declared it.
#
# Run:  VK=./dist/vk tests/image-command-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and network to pull Alpine.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
ctx="$(cd "$(dirname "$0")" && pwd)/image-command"

rc=0
out=$(timeout -k 30 900 "$VK" run -q --image-command -f "$ctx/Dockerfile" --context "$ctx") || rc=$?
grep -qxF "marker:1:one word:/tmp:nobody" <<<"$out" \
  || { echo "FAIL: the image's ENTRYPOINT and CMD did not run as declared: $out"; exit 1; }
[ "$rc" = 7 ] || { echo "FAIL: the run ended with $rc, not the command's 7"; exit 1; }
echo "ok: --image-command runs ENTRYPOINT+CMD as the image's USER in its WORKDIR, status 7"

rc=0
out=$(timeout -k 30 300 "$VK" run -q --image-command --init entrypoint -f "$ctx/Dockerfile" --context "$ctx" 2>&1) \
  || rc=$?
[ "$rc" != 0 ] && grep -qF -- "--image-command needs vk-agent as PID 1" <<<"$out" \
  || { echo "FAIL: --init entrypoint was not refused: $out"; exit 1; }
echo "ok: --image-command refuses an image init axis"

out=$(timeout -k 30 900 "$VK" run -q --image-command -f "$ctx/Dockerfile.workdir" --context "$ctx") \
  || { echo "FAIL: the command did not run in an otherwise empty WORKDIR: $out"; exit 1; }
[ "$out" = $'/srv/app/data\nroot 755\nnobody 755\n/from-bare:\ndeep\n\n/srv/kept:\n\n/srv/late:\n\n/srv/mounted:' ] \
  || { echo "FAIL: the build did not create each WORKDIR for its USER: $out"; exit 1; }
echo "ok: the build creates a WORKDIR that nothing else fills, owned by its USER"
