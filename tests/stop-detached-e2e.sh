#!/usr/bin/env bash
# A detached run inherits its state-dir lock from the foreground process, which exits
# once the VM is up. Check that `vk stop` still recognizes the run by name.
#
# 1. `vk stop NAME/db` stops the run's compose service and leaves the run up.
# 2. `vk stop NAME` exits 0 and the run's process is gone.
# 3. A named compose up appears with its services in `vk list` and survives a refused reboot.
#    Stop one service, then the whole project, and bring it back with `vk start NAME`.
# 4. A service whose guest has crashed, deaf to the agent and to the power button, is ended
#    with its VM: nothing of it runs on.
# 5. A detached compose up without `--name` finds what the project's earlier runs wrote under
#    `.virtkit/`, on a rerun and on `vk start`, and `vk rm` leaves it. `--name` has its own copy.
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
UP=compose-up-$$
PROJ=proj-$$
OWN=proj-own-$$
HUNG=hung-$$
# Every run the script may leave: the project's reruns are PROJ, PROJ-2, ...
RUNS="$NAME $UP $PROJ $PROJ-2 $PROJ-3 $OWN $HUNG"
pid=
# Also kill the run by pid in case `vk stop` fails.
trap 'for n in $RUNS; do "$VK" stop "$n" >/dev/null 2>&1 || true; done
[ -z "$pid" ] || kill "$pid" 2>/dev/null || true
for n in $RUNS; do "$VK" rm --yes "$n" >/dev/null 2>&1 || true; done; rm -rf "$WORK"' EXIT

cat > "$WORK/compose.yml" <<EOF
services:
  db:
    image: $IMAGE
    command: [sleep, "600"]
EOF
cat > "$WORK/up.yml" <<EOF
services:
  db:
    image: $IMAGE
    command: [sleep, "600"]
  web:
    image: $IMAGE
    command: [sleep, "600"]
    x-virtkit: { mem: 160M }
EOF

fail() { echo "FAIL: $*"; exit 1; }
wait_gone() {
  for _ in $(seq 300); do
    kill -0 "$1" 2>/dev/null || return 0
    sleep 0.2
  done
  fail "the run (pid $1) is still running"
}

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
wait_gone "$pid"
pid=

echo "== boot a named compose up =="
out=$(cd "$WORK" && "$VK" run --detach --name "$UP" \
  --compose "$WORK/up.yml" 2>&1) || fail "compose up did not start: $out"
pid=$(sed -n 's/.*detached (pid \([0-9]*\)).*/\1/p' <<<"$out")
[ -n "$pid" ] || fail "no pid in compose up's output: $out"
list=$("$VK" list --running --field name 2>&1)
for row in "$UP" "$UP/db" "$UP/web"; do
  grep -qx "$row" <<<"$list" || fail "vk list has no running $row: $list"
done

echo "== reboot refuses it and leaves it up =="
! "$VK" reboot "$UP" >/dev/null 2>&1 || fail "vk reboot $UP succeeded"
kill -0 "$pid" || fail "vk reboot took compose up down"

echo "== stop one service, then the project =="
"$VK" stop "$UP/db" || fail "vk stop $UP/db failed"
kill -0 "$pid" || fail "stopping a service took compose up down"
"$VK" stop --timeout 30 "$UP" || fail "vk stop $UP failed"
wait_gone "$pid"
pid=

echo "== start it again by name =="
"$VK" start "$UP" || fail "vk start $UP failed"
list=$("$VK" list --running --field name 2>&1)
grep -qx "$UP/web" <<<"$list" || fail "vk start $UP did not bring web back: $list"
pid=

echo "== a crashed guest's VM is gone once its service is stopped =="
vmm=$("$VK" list --running --field name --field pid 2>/dev/null | awk -v n="$UP/web" '$1 == n { print $2 }')
[ -n "$vmm" ] || fail "vk list gives no pid for $UP/web"
vm=$(pgrep -P "$vmm" || true)
[ -n "$vm" ] || fail "the VMM of $UP/web (pid $vmm) has no VM under it"
for _ in $(seq 300); do
  ! "$VK" exec "$UP/web" -- true >/dev/null 2>&1 || break
  sleep 1
done
# The guest dies under the command, so its status says nothing.
crash='cd /proc/sys; echo 0 > kernel/panic; echo 2 > vm/panic_on_oom; tail /dev/zero'
timeout 60 "$VK" exec "$UP/web" -- sh -c "$crash" >/dev/null 2>&1 || true
grep -q "Kernel panic" <<<"$("$VK" logs "$UP/web")" || fail "the guest of $UP/web did not crash"
out=$("$VK" stop "$UP/web") || fail "vk stop $UP/web failed: $out"
grep -q killed <<<"$out" || fail "the crashed guest of $UP/web powered off: $out"
for p in $vmm $vm; do
  ! kill -0 "$p" 2>/dev/null || fail "pid $p of $UP/web is still running after vk stop"
done
"$VK" stop --timeout 30 "$UP" || fail "vk stop $UP failed after vk start"

# A service that appends a line to each kind of persistent storage at every start: the line
# counts say how many starts that storage has seen.
P=$WORK/$PROJ
mkdir -p "$P/src" "$P/seen"
cat > "$P/compose.yaml" <<EOF
services:
  db:
    image: $IMAGE
    command: [sh, -c, "for f in /root.log /over/log /vol/log; do echo up >>\$\$f; done; sync; echo up >>/seen/log; exec sleep 600"]
    x-virtkit: { persist_root: true }
    volumes:
      - ./src:/over:overlay,persist
      - data:/vol
      - ./seen:/seen
volumes:
  data:
EOF
# Boot the project detached with the given flags, and set `run` to the name it got.
up() {
  local out
  out=$("$VK" run --detach --compose "$P/compose.yaml" "$@" 2>&1) || fail "the project did not start: $out"
  run=$(sed -n 's/.*the run is named //p' <<<"$out")
  [ -n "$run" ] || fail "no name in the project's output: $out"
}
# Check that run $1's storage has seen $2 starts. The service may still be writing its lines.
starts() {
  local f got
  for f in ${3:-/root.log /over/log /vol/log}; do
    for _ in $(seq 300); do
      got=$("$VK" exec "$1/db" -- sh -c "wc -l <$f" 2>/dev/null) || got=
      [ "$got" != "$2" ] || break
      sleep 0.2
    done
    [ "$got" = "$2" ] || fail "$1: $f has seen ${got:-no} starts, not $2"
  done
}

echo "== a foreground compose up leaves its data beside the compose file =="
"$VK" run --compose "$P/compose.yaml" >"$WORK/fg.log" 2>&1 &
pid=$!
for _ in $(seq 600); do
  [ ! -s "$P/seen/log" ] || break
  kill -0 "$pid" 2>/dev/null || fail "the foreground compose up ended: $(cat "$WORK/fg.log")"
  sleep 0.2
done
[ -s "$P/seen/log" ] || fail "the service never wrote its data: $(cat "$WORK/fg.log")"
kill -INT "$pid"
wait_gone "$pid"
pid=
[ -f "$P/.virtkit/roots/db.qcow2" ] || fail "no persistent root in $P/.virtkit"

echo "== detached, the project finds it, again after a stop and with vk start =="
up
starts "$run" 2
! out=$("$VK" run --detach --compose "$P/compose.yaml" 2>&1) || fail "a second live run started: $out"
grep -q 'persistent root .* is in use by another guest' <<<"$out" || fail "not refused for its root: $out"
"$VK" restart "$run/db" || fail "vk restart $run/db failed"
starts "$run" 3
"$VK" stop --timeout 30 "$run"
up
starts "$run" 4
"$VK" stop --timeout 30 "$run"
"$VK" start "$run" || fail "vk start $run failed"
starts "$run" 5
"$VK" stop --timeout 30 "$run"
"$VK" rm --yes "$run"

echo "== --name has its own copy =="
up --name "$OWN"
starts "$OWN" 1
"$VK" stop --timeout 30 "$OWN"
"$VK" start "$OWN" || fail "vk start $OWN failed"
starts "$OWN" 2
"$VK" stop --timeout 30 "$OWN"
"$VK" rm --yes "$OWN"

echo "== neither removal took the project's data =="
up
starts "$run" 6
"$VK" stop --timeout 30 "$run"

echo "== a service whose agent is gone restarts on its persistent root =="
cat > "$WORK/hung.yml" <<EOF
services:
  db:
    image: $IMAGE
    command: [sh, -c, "echo up >>/root.log; sync; while :; do sleep 1; done"]
    x-virtkit: { init: entrypoint, persist_root: true }
EOF
"$VK" run --detach --name "$HUNG" --compose "$WORK/hung.yml" || fail "$HUNG did not start"
starts "$HUNG" 1 /root.log
# The agent is the parent of the command it runs.
"$VK" exec "$HUNG/db" -- sh -c 'kill -9 $PPID' || true
! "$VK" exec "$HUNG/db" -- true 2>/dev/null || fail "the agent of $HUNG/db still answers"
"$VK" restart "$HUNG/db" || fail "vk restart $HUNG/db failed"
starts "$HUNG" 2 /root.log
"$VK" stop --timeout 30 "$HUNG"

echo "PASS: vk stop and vk start handle a detached run, a named compose up and a project's data"
