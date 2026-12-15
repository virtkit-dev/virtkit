#!/usr/bin/env bash
# The host publisher and `vk exec` both reach the guest agent through the VMM's vsock muxer.
# A stalled reader must not block other transfers or commands.
#
# Run with VK=./dist/vk tests/publish-throughput-e2e.sh
# Requires `vk` with an embedded kernel and agent, KVM, network access for the image pull,
# Bash 5 with /dev/tcp and EPOCHREALTIME, sha256sum and GNU coreutils timeout.
#
# PUBLISH_IMAGE overrides the guest image.
# STEP_TIMEOUT sets the timeout in seconds for boot, checksum readiness, each publish
# attempt and file transfers (default 300).
# PUBLISH_FLOOR_MBS sets the minimum throughput for the single published stream and
# both `vk exec` transfers in MiB/s. The default (0) only reports rates.
set -euo pipefail
cd "$(dirname "$0")/.."

STEP_TIMEOUT=${STEP_TIMEOUT:-300}
case "$STEP_TIMEOUT" in ''|*[!0-9]*|0) echo "publish-e2e: invalid STEP_TIMEOUT" >&2; exit 2 ;; esac
FLOOR=${PUBLISH_FLOOR_MBS:-0}
case "$FLOOR" in ''|*[!0-9]*) echo "publish-e2e: invalid PUBLISH_FLOOR_MBS" >&2; exit 2 ;; esac
IMAGE=${PUBLISH_IMAGE:-docker.io/library/alpine:3.21}
MIB=256      # size of the served file
CONNS=4      # concurrent streams

asked=${VK:-./dist/vk}
VK=$(command -v "$asked" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "publish-e2e: no executable vk at $asked (build one: ./build.sh --fast)" >&2; exit 2; }
VK=$(cd "$(dirname "$VK")" && pwd)/$(basename "$VK")

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "publish-e2e: no rw access to /dev/kvm" >&2; exit 2; }
command -v timeout >/dev/null || { echo "publish-e2e: need GNU-coreutils timeout" >&2; exit 2; }
command -v sha256sum >/dev/null || { echo "publish-e2e: need sha256sum" >&2; exit 2; }
[ -n "${EPOCHREALTIME:-}" ] || { echo "publish-e2e: need bash 5 (EPOCHREALTIME)" >&2; exit 2; }

echo "publish-e2e: testing $VK"

# Keep the state directory short so socket paths fit in sun_path (108 bytes including NUL).
base=${TMPDIR:-/tmp}
[ "${#base}" -le 40 ] || base=/tmp
work=$(mktemp -d "$base/vk-publish-e2e.XXXXXX")
state=$work/state
cleanup() {
  exec 3<&- || true
  jobs -p | xargs -r kill 2>/dev/null || true
  timeout 60 "$VK" stop "$state" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "publish-e2e: FAIL: $*" >&2
  [ ! -s "$state/console.log" ] || tail -20 "$state/console.log" | sed 's/^/  | /' >&2
  exit 1
}

# Serve the whole file to concurrent TCP clients on guest port 9999.
guest="head -c $((MIB << 20)) /dev/urandom > /data && sha256sum /data | cut -d' ' -f1 > /data.sum &&
  exec nc -lk -p 9999 -e cat /data"
timeout "$STEP_TIMEOUT" "$VK" run --state-dir "$state" --detach --mem 1024 "$IMAGE" \
  -- sh -c "$guest" > "$work/run.log" 2>&1 || { cat "$work/run.log" >&2; fail "the VM did not boot"; }

want=
deadline=$((SECONDS + STEP_TIMEOUT))
while [ "$SECONDS" -lt "$deadline" ]; do
  want=$(timeout 10 "$VK" exec "$state" -- cat /data.sum 2>/dev/null || true)
  [ -z "$want" ] || break
  sleep 1
done
[ -n "$want" ] || fail "the guest never wrote its file"

port=
for p in $(seq 20000 20100); do
  rc=0
  timeout "$STEP_TIMEOUT" "$VK" publish ensure "$state" --name data \
    --listen "tcp://127.0.0.1:$p" --to tcp://127.0.0.1:9999 > "$work/publish.log" 2>&1 || rc=$?
  [ "$rc" -eq 4 ] && continue
  [ "$rc" -eq 0 ] || { cat "$work/publish.log" >&2; fail "vk publish ensure exited $rc"; }
  port=$p
  break
done
[ -n "$port" ] || fail "no free port in 20000-20100"

# Write the SHA-256 checksum of the stream to `$1`.
fetch() { timeout "$STEP_TIMEOUT" bash -c 'sha256sum < /dev/tcp/127.0.0.1/'"$port" > "$1"; }
sum_of() { cut -d' ' -f1 "$1"; }
now_ms() { local t=${EPOCHREALTIME//[!0-9]/}; echo $((t / 1000)); }
# Report MiB/s for path `$1` since start time `$2` (ms). Fail below the configured floor.
rate() {
  local ms=$(( $(now_ms) - $2 ))
  local mbs=$(( MIB * 1000 / (ms > 0 ? ms : 1) ))
  echo "publish-e2e: $MIB MiB in ${ms} ms on $1: $mbs MiB/s"
  [ "$FLOOR" -eq 0 ] || [ "$mbs" -ge "$FLOOR" ] || fail "$mbs MiB/s on $1, under the $FLOOR MiB/s floor"
}

# 1. Time one transfer through the published port and verify its checksum.
start=$(now_ms)
fetch "$work/one" || fail "the stream through the published port failed"
[ "$(sum_of "$work/one")" = "$want" ] || fail "the stream through the published port arrived altered"
rate "the published port" "$start"

# 2. Leave one connection unread while verifying CONNS concurrent transfers.
exec 3<>"/dev/tcp/127.0.0.1/$port" || fail "could not open the stalled connection"
sleep 2
pids=()
for i in $(seq "$CONNS"); do
  fetch "$work/c$i" & pids+=("$!")
done
for i in $(seq "$CONNS"); do
  wait "${pids[$((i - 1))]}" || fail "concurrent stream $i failed beside a stalled one"
  [ "$(sum_of "$work/c$i")" = "$want" ] || fail "concurrent stream $i arrived altered"
done
echo "publish-e2e: $CONNS concurrent streams arrived whole beside a stalled one"

# 3. Check that the agent still responds before reading and verifying the stalled stream.
timeout 30 "$VK" exec "$state" -- true || fail "the agent stopped answering beside a stalled stream"
timeout "$STEP_TIMEOUT" sha256sum <&3 > "$work/stalled" || fail "the stalled stream failed once read"
exec 3<&-
[ "$(sum_of "$work/stalled")" = "$want" ] || fail "the stalled stream arrived altered"

# 4. Time and verify both directions of `vk exec` (stdout first, then stdin).
start=$(now_ms)
timeout "$STEP_TIMEOUT" "$VK" exec "$state" -- cat /data > "$work/out" || fail "vk exec cat failed"
rate "vk exec's stdout" "$start"
[ "$(sha256sum < "$work/out" | cut -d' ' -f1)" = "$want" ] || fail "exec stdout arrived altered"
start=$(now_ms)
got=$(timeout "$STEP_TIMEOUT" "$VK" exec "$state" -- sha256sum < "$work/out") || fail "vk exec sha256sum failed"
rate "vk exec's stdin" "$start"
[ "${got%% *}" = "$want" ] || fail "exec stdin arrived altered"
rm -f "$work/out"

# 5. Check that `vk exec` shows a prompt without a trailing newline before the command exits.
: > "$work/prompt"
timeout 90 "$VK" exec "$state" -- sh -c 'printf ready; sleep 60' > "$work/prompt" &
prompt_pid=$!
shown=
for _ in $(seq 300); do
  [ "$(cat "$work/prompt")" != ready ] || { shown=1; break; }
  kill -0 "$prompt_pid" 2>/dev/null || break
  sleep 0.1
done
[ -n "$shown" ] || fail "output without a newline did not show within 30 s"
kill -0 "$prompt_pid" 2>/dev/null || fail "output without a newline waited for the command's end"
kill "$prompt_pid" 2>/dev/null || true
wait "$prompt_pid" 2>/dev/null || true

echo "publish-e2e: PASS"
