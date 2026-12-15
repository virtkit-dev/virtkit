#!/usr/bin/env bash
# End-to-end test for a virtio-fs share larger than the VMM's descriptor limit.
#
# The VMM holds one descriptor per shared inode cached by the guest. When descriptors
# run low, requests can wait for the guest to drop its caches.
#
# Walk DIRS×PER_DIR files under `ulimit -n NOFILE`, well below the file count.
#   1. BusyBox `find` must list every file without errors. Each inode release restarts
#      libkrun's 5 s wait. A heavily loaded host can exceed that window.
#   2. Pin as many inodes as the share allows, then repeat the walk. For every missing
#      file, `find` must report an error on the file or an ancestor directory.
#   3. BusyBox `find` ignores readdir errors. After each walk, with descriptors still
#      held, check that every successful directory listing includes all names.
#
# Run:  VK=./dist/vk tests/virtiofs-fd-limit-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, network for the image pull, and
#        GNU-coreutils `timeout`.
# Tunables: STEP_TIMEOUT caps the run (seconds, default 300); FDL_IMAGE overrides the guest
#        image.
set -euo pipefail
cd "$(dirname "$0")/.."

STEP_TIMEOUT=${STEP_TIMEOUT:-300}
case "$STEP_TIMEOUT" in ''|*[!0-9]*|0) echo "fd-limit-e2e: invalid STEP_TIMEOUT" >&2; exit 2 ;; esac
FDL_IMAGE=${FDL_IMAGE:-docker.io/library/alpine:3.21}
NOFILE=512
DIRS=10
# 5,000 files total, nearly 10 times NOFILE. Each directory exceeds the 384-inode cap.
PER_DIR=500

asked=${VK:-./dist/vk}
VK=$(command -v "$asked" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "fd-limit-e2e: no executable vk at $asked (build one: ./build.sh --fast)" >&2; exit 2; }
VK=$(cd "$(dirname "$VK")" && pwd)/$(basename "$VK")

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "fd-limit-e2e: no rw access to /dev/kvm" >&2; exit 2; }
command -v timeout >/dev/null || { echo "fd-limit-e2e: need GNU-coreutils timeout" >&2; exit 2; }

echo "fd-limit-e2e: testing $VK"

work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$work"' EXIT

mkdir "$work/share" "$work/state"
for d in $(seq "$DIRS"); do
  mkdir "$work/share/d$d"
  (cd "$work/share/d$d" && seq -f "f%g" "$PER_DIR" | xargs touch)
done
files=$(find "$work/share" | wc -l)
echo "fd-limit-e2e: $files entries on the host, under a limit of $NOFILE descriptors"

fail() { echo "fd-limit-e2e: FAIL: $*" >&2; [ ! -s "$work/out.log" ] || sed 's/^/  | /' "$work/out.log" >&2; exit 1; }

# Run as `sh -c "$guest" sh DIRS PER_DIR`. Match missing paths to find's errors
# in the guest so only counts reach the host.
guest=$(cat <<'GUEST'
dirs=$1 per=$2
walk() {
  find /share > /tmp/found 2> /tmp/errors
  echo "$1: found $(wc -l < /tmp/found)"; echo "$1: errors $(wc -l < /tmp/errors)"
  awk -v dirs="$dirs" -v per="$per" -v walk="$1" '
    FILENAME == "/tmp/errors" { sub(/^find: /, ""); sub(/: [^:]*$/, ""); err[$0] = 1; next }
    { seen[$0] = 1 }
    END {
      for (d = 1; d <= dirs; d++) for (f = 1; f <= per; f++) {
        dir = "/share/d" d; p = dir "/f" f
        if (!(p in seen) && !(p in err) && !(dir in err) && !("/share" in err)) silent++
      }
      print walk ": silent " silent + 0
    }' /tmp/errors /tmp/found
}
# Count incomplete listings only when `ls` succeeds. Skip directories it cannot open.
short() {
  short=0
  for d in /share/d*; do
    names=$(ls "$d" 2> /dev/null) || continue
    [ "$(echo "$names" | wc -l)" -eq "$per" ] || short=$((short + 1))
  done
  echo "$1: short listings $short"
}
walk free
short free
# Bind-mount each file onto itself so cache drops cannot free its inode.
# Stop at the first refusal.
pinned=0
for f in /share/d1/f*; do
  mount --bind "$f" "$f" 2> /dev/null || break
  pinned=$((pinned + 1))
done
echo "pinned $pinned"
walk pinned
short pinned
GUEST
)
(
  ulimit -n "$NOFILE"
  exec timeout -k 30 "$STEP_TIMEOUT" "$VK" run --state-dir "$work/state" \
    -v "$work/share:/share" "$FDL_IMAGE" -- sh -c "$guest" sh "$DIRS" "$PER_DIR"
) > "$work/out.log" 2>&1 || fail "the run failed"
vmm_log=$work/state/console.vmm.log
count() { sed -n "s/^$1 //p" "$work/out.log"; }

grep -qx "free: found $files" "$work/out.log" || fail "find did not list the host's $files entries"
grep -qx "free: errors 0" "$work/out.log" || fail "find reported errors though the guest could drop its caches"
grep -qx "free: short listings 0" "$work/out.log" || fail "a directory listing was cut short"
trims=$(grep -c "had it drop its" "$vmm_log" || true)
[ "$trims" -gt 0 ] || fail "the VMM never had the guest drop its caches"
echo "fd-limit-e2e: found all $files entries, with $trims report(s) of the guest dropping its caches"

pinned=$(count pinned)
[ "${pinned:-0}" -gt 0 ] && [ "$pinned" -lt "$PER_DIR" ] \
  || fail "the share did not refuse a file past its limit (pinned: ${pinned:-none})"
errors=$(count "pinned: errors")
[ "${errors:-0}" -gt 0 ] || fail "find reported no error with $pinned inodes pinned"
grep -qx "pinned: silent 0" "$work/out.log" || fail "find missed files without reporting an error"
grep -q "failing requests with EMFILE" "$vmm_log" || fail "the VMM did not report that requests fail"
grep -qx "pinned: short listings 0" "$work/out.log" || fail "a directory listing was cut short with $pinned inodes pinned"
echo "fd-limit-e2e: with $pinned inodes pinned, found $(count "pinned: found") of $files entries with $(count "pinned: errors") errors, none missed silently"

echo "fd-limit-e2e: PASS"
