#!/usr/bin/env bash
# Check how much space a RUN sees after copying Alpine into a FROM scratch stage.
#
# Run:  VK=./dist/vk tests/scratch-stage-size-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and network to pull Alpine.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/vk-scratch-size-e2e.XXXXXX")
trap 'rm -rf "$work"' EXIT
cat >"$work/Dockerfile" <<'DOCKERFILE'
FROM docker.io/library/alpine:3.21 AS root
FROM scratch
COPY --from=root / /
RUN df -Pk / | awk 'NR == 2 { print $4 }' >/avail-kib
DOCKERFILE

avail=$(timeout -k 30 900 "$VK" run -q -f "$work/Dockerfile" --context "$work" \
  --cache-registry none -- cat /avail-kib) \
  || { echo "FAIL: the scratch stage did not build"; exit 1; }
[[ $avail =~ ^[0-9]+$ ]] || { echo "FAIL: unexpected df output: '$avail'"; exit 1; }
# Allow for space used by the copied root when checking the 32 GiB headroom.
if [ "$avail" -lt $((30 * 1024 * 1024)) ]; then
  echo "FAIL: the scratch stage had $avail KiB free, want about 32 GiB"
  exit 1
fi
echo "PASS: a FROM scratch stage builds with $((avail / 1024 / 1024)) GiB free"
