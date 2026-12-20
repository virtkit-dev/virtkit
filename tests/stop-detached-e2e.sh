#!/usr/bin/env bash
# A detached run inherits its state-dir lock from the foreground process, which exits
# once the VM is up. Check that `vk stop` still recognizes the run by name.
#
# 1. `vk stop NAME/db` stops the run's compose service and leaves the run up.
# 2. `vk stop NAME` exits 0 and the run's process is gone.
#
# Run:  VK=./dist/vk tests/stop-detached-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and a registry to pull alpine.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
# Use an absolute path because the run starts in the work directory.
VK=$(cd "$(dirname "$VK")" && pwd)/$(basename "$VK")
IMAGE=${IMAGE:-docker.io/library/alpine:3.21}
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "SKIP: no usable /dev/kvm"; exit 0; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vk-stop-detached-e2e.XXXXXX")
NAME=stop-detached-$$
pid=
# Also kill the run by pid in case `vk stop` fails.
trap '"$VK" stop "$NAME" >/dev/null 2>&1 || true; [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
"$VK" rm --yes "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

cat > "$WORK/compose.yml" <<EOF
services:
  db:
    image: $IMAGE
    command: [sleep, "600"]
EOF

fail() { echo "FAIL: $*"; exit 1; }

echo "== boot a detached run with a compose service =="
out=$(cd "$WORK" && "$VK" run --detach --inactivity-timeout 0 --name "$NAME" \
  --compose "$WORK/compose.yml" "$IMAGE" -- sleep 600 2>&1) || fail "the run did not start: $out"
pid=$(sed -n 's/.*detached (pid \([0-9]*\)).*/\1/p' <<<"$out")
[ -n "$pid" ] || fail "no pid in the run's output: $out"
kill -0 "$pid" || fail "the detached run (pid $pid) is not running"

echo "== stop its service =="
"$VK" stop "$NAME/db" || fail "vk stop $NAME/db failed"
kill -0 "$pid" || fail "stopping the service took the run down"

echo "== stop the run =="
"$VK" stop --timeout 30 "$NAME" || fail "vk stop $NAME failed"
for _ in $(seq 300); do
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.2
done
! kill -0 "$pid" 2>/dev/null || fail "the run (pid $pid) is still running"

echo "PASS: vk stop stopped the detached run's service, then the run"
