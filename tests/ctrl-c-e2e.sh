#!/usr/bin/env bash
# Check Ctrl-C and SIGTERM during foreground runs.
#
# 1. Unsynced writes survive on a compose service's named volume with or without a primary,
#    and on a plain run's disk with or without a terminal (`-t`).
# 2. One Ctrl-C stops a run during primary boot, a service build or a wait for another run's build.
# 3. One Ctrl-C stops a run during a build requested by `vk start RUN/SERVICE`.
# 4. A second Ctrl-C cuts short the wait for an unresponsive guest and ends its VM, even
#    while services are still starting.
#
# Run:  VK=./dist/vk tests/ctrl-c-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, procps, python3, and a registry to pull
# alpine.
set -euo pipefail
# Each run is a job in a process group of its own, which `interrupt` signals as a terminal does.
set -m

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
VK=$(cd "$(dirname "$VK")" && pwd)/$(basename "$VK")
IMAGE=${IMAGE:-docker.io/library/alpine:3.21}
command -v python3 >/dev/null || { echo "SKIP: no python3"; exit 0; }
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "SKIP: no usable /dev/kvm"; exit 0; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vk-ctrl-c-e2e.XXXXXX")
run=
vms=
# Other jobs to end with the script.
jobs=
# shellcheck disable=SC2086 # a list of pids
cleanup() {
  [ -z "$run" ] || vms="$vms $(descendants "$run")"
  [ -z "$run$vms$jobs" ] || kill -KILL $run $vms $jobs 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*"; tail -n 30 "$WORK/log" 2>/dev/null || true; exit 1; }
wait_for() { # SECONDS COMMAND...
  local n=$1
  shift
  for _ in $(seq $((n * 10))); do
    "$@" && return
    # Check once more in case the run exited after the last check.
    if [ -n "$run" ] && gone "$run"; then "$@" && return || return 1; fi
    sleep 0.1
  done
  return 1
}
descendants() { # PID
  local p
  for p in $(pgrep -P "$1" || true); do echo "$p"; descendants "$p"; done
}
gone() { # PID...
  local p
  for p in "$@"; do
    ! grep -q '^State:[[:space:]]*[^ZX]' "/proc/$p/status" 2>/dev/null || return 1
  done
}
start() { # vk run's ARGUMENT...
  "$VK" run --boot-timeout 600 "$@" >"$WORK/log" 2>&1 </dev/null &
  run=$!
}
# Run a command on a terminal of its own, where SIGINT types a Ctrl-C and SIGTERM is passed on
# to the command alone.
cat > "$WORK/on-terminal.py" <<'EOF'
import os, pty, signal, sys
pid, tty = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
signal.signal(signal.SIGINT, lambda *_: os.write(tty, b"\x03"))
signal.signal(signal.SIGTERM, lambda *_: os.kill(pid, signal.SIGTERM))
while True:
    try:
        out = os.read(tty, 4096)
    except OSError:  # the command has ended
        break
    if not out:
        break
    os.write(1, out)
code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
sys.exit(code if code >= 0 else 128 - code)
EOF
start_tty() { # vk run's ARGUMENT...
  python3 "$WORK/on-terminal.py" "$VK" run -t --boot-timeout 600 "$@" >"$WORK/log" 2>&1 </dev/null &
  run=$!
}
logged() { grep -q "$1" "$WORK/log"; }
interrupt() { kill -INT -"$run"; }
# Wait for the run to end; its exit status is in $status.
finish() { # SECONDS
  wait_for "$1" gone "$run" || fail "the run is still there ${1}s after it was stopped"
  status=0
  wait "$run" || status=$?
  run=
}

# Save the previous log, then append each line to disk without syncing and copy it to the host.
mkdir "$WORK/host"
cat > "$WORK/host/write.sh" <<'EOF'
cp /data/log /host/kept.new 2>/dev/null || : > /host/kept.new
mv /host/kept.new /host/kept
i=0
while :; do
  i=$((i + 1))
  echo $i >> /data/log
  echo $i >> /host/written
  sleep 0.1
done
EOF
cat > "$WORK/up.yml" <<EOF
services:
  db:
    image: $IMAGE
    command: [sh, /host/write.sh]
    volumes: ["data:/data", "./host:/host"]
volumes: { data: {} }
EOF
cat > "$WORK/primary.yml" <<EOF
services:
  db:
    image: $IMAGE
    command: [sh, /host/write.sh]
    volumes: ["data:/data", "./host:/host"]
  main:
    image: $IMAGE
    depends_on: [db]
volumes: { data: {} }
EOF

lines() { if [ -e "$1" ]; then wc -l < "$1"; else echo 0; fi; }
wrote_enough() { [ "$(lines "$WORK/host/written")" -ge 30 ]; }
kept_after() { # SIGNAL START WHAT EXPECTED-STATUS ARGUMENT...
  local signal=$1 start=$2 what=$3 expected=$4 wrote kept
  shift 4
  echo "== SIG$signal at $what =="
  rm -f "$WORK/host/written"
  "$start" "$@"
  wait_for 600 wrote_enough || fail "$what wrote nothing"
  kill -"$signal" -"$run"
  finish 60
  [ "$status" = "$expected" ] || fail "$what exited $status after SIG$signal, not $expected"
  wrote=$(lines "$WORK/host/written")
  rm -f "$WORK/host/written" "$WORK/host/kept"
  "$start" "$@"
  wait_for 600 wrote_enough || fail "$what did not start again"
  interrupt
  finish 60
  kept=$(lines "$WORK/host/kept")
  [ "$kept" -ge "$wrote" ] || fail "$what wrote $wrote lines, and its disk kept $kept"
}
kept_after INT start "a compose up" 0 \
  --compose "$WORK/up.yml" --state-dir "$WORK/up"
kept_after INT start "a primary with services" 130 \
  --compose "$WORK/primary.yml" --primary main --state-dir "$WORK/primary" -- sleep 600
plain=(-v "$WORK/disk.qcow2:/data:disk" -v "$WORK/host:/host" "$IMAGE" -- sh /host/write.sh)
kept_after INT start "a plain run" 130 "${plain[@]}"
kept_after TERM start "a plain run" 0 "${plain[@]}"

echo "== Ctrl-C at a run in a shell loop =="
rm -f "$WORK/host/written"
# A shell goes on unless the command died of the signal.
bash -c 'for _ in 1 2; do "$@"; echo "exited $?"; done' loop \
  "$VK" run --boot-timeout 600 "${plain[@]}" >"$WORK/log" 2>&1 </dev/null &
run=$!
wait_for 600 wrote_enough || fail "the looped run wrote nothing"
interrupt
finish 60
[ "$status" = 130 ] || fail "the loop exited $status after Ctrl-C, not 130"
! logged "exited" || fail "the loop went on after Ctrl-C"

# The guest's command takes this Ctrl-C, and ends by itself.
kept_after INT start_tty "a run with a terminal" 130 "${plain[@]}"
kept_after TERM start_tty "a run with a terminal" 0 "${plain[@]}"

# vk rejects --mem 32M. Limit memory in the kernel so boot fails, and disable panic reboots.
for start in start start_tty; do
  echo "== Ctrl-C at a primary that does not come up ($start) =="
  dir=$WORK/boot-$start
  "$start" --state-dir "$dir" --kernel-arg "mem=32M panic=0" "${plain[@]}"
  wait_for 600 test -S "$dir/vmm.sock" || fail "the primary has no VM"
  vms=$(descendants "$run")
  interrupt
  # Stay well below the normal poweroff grace.
  finish 30
  [ "$status" = 130 ] || fail "the run exited $status after Ctrl-C, not 130"
  # shellcheck disable=SC2086 # a list of pids
  wait_for 2 gone $vms || fail "a process of the run outlived it: $vms"
  vms=
  logged "it has not answered yet" || fail "the primary was not ended as one still booting"
done

# Crash db. In `starting`, web waits for db to become healthy, keeping startup pending.
cat > "$WORK/deaf.yml" <<EOF
services:
  db:
    image: $IMAGE
    command:
      - sh
      - -c
      - "cd /proc/sys; echo 0 > kernel/panic; echo 2 > vm/panic_on_oom; tail /dev/zero"
    x-virtkit: { mem: 160M }
EOF
cat "$WORK/deaf.yml" - > "$WORK/starting.yml" <<EOF
    healthcheck: { test: ["CMD", "false"], interval: 5s, retries: 1000 }
  web:
    image: $IMAGE
    command: [sleep, "600"]
    depends_on: { db: { condition: service_healthy } }
EOF
cat > "$WORK/Dockerfile" <<EOF
FROM $IMAGE
RUN echo building $$ && sleep 600
EOF
cat > "$WORK/build.yml" <<EOF
services:
  db: { build: . }
EOF
cat > "$WORK/on-demand.yml" <<EOF
services:
  db:
    image: $IMAGE
    command: [sleep, "600"]
    volumes: ["data:/data"]
  web:
    build: .
    profiles: [later]
volumes: { data: {} }
EOF

echo "== Ctrl-C while a service's image is building =="
start --compose "$WORK/build.yml" --state-dir "$WORK/build"
wait_for 600 logged "RUN echo building $$" || fail "the build did not reach its RUN"
interrupt
finish 60
[ "$status" = 130 ] || fail "the run exited $status after Ctrl-C, not 130"
! logged "ending the guests" || fail "the build was not cancelled"

echo "== a run whose build another holds =="
"$VK" run --boot-timeout 600 --compose "$WORK/build.yml" --state-dir "$WORK/holder" \
  > "$WORK/holder.log" 2>&1 </dev/null &
jobs=$!
holding() { grep -q "RUN echo building $$" "$WORK/holder.log"; }
wait_for 600 holding || { cat "$WORK/holder.log"; fail "no build to wait for"; }
for sig in INT TERM; do
  echo "== SIG$sig during that wait =="
  start --compose "$WORK/build.yml" --state-dir "$WORK/waiting"
  wait_for 600 logged "waiting for a concurrent build" || fail "the run does not wait"
  kill -"$sig" -"$run"
  finish 30
  [ "$status" = "$([ "$sig" = INT ] && echo 130 || echo 143)" ] || fail "the run exited $status"
  logged "virtkit: stopping" || fail "the run did not stop by itself"
done

echo "== a failed start during that wait =="
mkdir "$WORK/bad"
printf 'FROM %s\nRUN echo failing %s && false\n' "$IMAGE" $$ > "$WORK/bad/Dockerfile"
echo "services: { db: { build: . }, bad: { build: ./bad } }" > "$WORK/bad.yml"
start --compose "$WORK/bad.yml" --state-dir "$WORK/waiting-bad"
wait_for 600 gone "$run" || fail "the run waits for the other build"
finish 1
[ "$status" != 0 ] || fail "the run succeeded"
logged "waiting for a concurrent build" || fail "the run did not wait"
logged "booting service bad" || fail "the failure was not reported"
kill -INT -"$jobs"
wait_for 60 gone "$jobs" || fail "the holder is still there"
wait "$jobs" || true
jobs=

on_demand() { grep -q "RUN echo building $$" "$WORK/start"; }
for sig in INT TERM; do
  echo "== SIG$sig during a build asked for from elsewhere =="
  name=ctrl-c-on-demand-$$
  start --compose "$WORK/on-demand.yml" --name "$name"
  wait_for 600 logged "compose up on" || fail "the run is not up"
  vms=$(descendants "$run")
  "$VK" start --build "$name/web" > "$WORK/start" 2>&1 </dev/null &
  jobs=$!
  wait_for 600 on_demand || { cat "$WORK/start"; fail "the build did not reach its RUN"; }
  vms="$vms $(descendants "$run")"
  kill -"$sig" -"$run"
  finish 60
  [ "$status" = 0 ] || fail "the run exited $status"
  # shellcheck disable=SC2086 # a list of pids
  wait_for 2 gone $vms || fail "a process of the run outlived it: $vms"
  vms=
  wait_for 60 gone "$jobs" || fail "vk start outlived the run"
  wait "$jobs" || true
  jobs=
  "$VK" delete --yes "$name" </dev/null
done

crashed() { grep -rqs "Kernel panic" --include=console.log "$WORK/$what"; }
for what in deaf starting; do
  echo "== a second Ctrl-C with a crashed guest ($what) =="
  start --compose "$WORK/$what.yml" --state-dir "$WORK/$what"
  wait_for 600 crashed || fail "db did not crash"
  [ "$what" = starting ] || wait_for 60 logged "compose up on" || fail "the run is not up"
  vms=$(descendants "$run")
  [ -n "$vms" ] || fail "the run has no VM"
  interrupt
  wait_for 60 logged "virtkit: stopping" || fail "the first Ctrl-C was not heard"
  interrupt
  finish 30
  logged "ending the guests" || fail "the second Ctrl-C was not heard"
  [ "$status" = "$([ "$what" = deaf ] && echo 0 || echo 130)" ] || fail "the run exited $status"
  # shellcheck disable=SC2086 # a list of pids
  wait_for 2 gone $vms || fail "a process of the run outlived it: $vms"
  vms=
done
echo "PASS: Ctrl-C keeps what the guests wrote, ends a run that is not up, and leaves no VM"
