#!/usr/bin/env bash
# End-to-end test for a virtio-fs share larger than the VMM's descriptor limit.
#
# The VMM holds one host descriptor per inode cached by the guest. A walk may miss
# files when the VMM runs low on descriptors. Listings must stay complete, and the
# walker must report any file it cannot open.
#
# Run BusyBox `find` under `ulimit -n NOFILE`. It ignores readdir errors, so check
# that it reports an error for each missing file or one of its parent directories.
# Then check that each directory matched by the glob lists PER_DIR entries.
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

# Match missing files to find's errors in the guest so only counts reach the host.
guest='find /share > /tmp/found 2> /tmp/errors;
  echo "found $(wc -l < /tmp/found)"; echo "errors $(wc -l < /tmp/errors)";
  awk -v dirs='"$DIRS"' -v per='"$PER_DIR"' "
    FILENAME == \"/tmp/errors\" { sub(/^find: /, \"\"); sub(/: [^:]*\$/, \"\"); err[\$0] = 1; next }
    { seen[\$0] = 1 }
    END {
      for (d = 1; d <= dirs; d++) for (f = 1; f <= per; f++) {
        dir = \"/share/d\" d; p = dir \"/f\" f
        if (!(p in seen) && !(p in err) && !(dir in err) && !(\"/share\" in err)) silent++
      }
      print \"silent \" silent + 0
    }" /tmp/errors /tmp/found;
  short=0; for d in /share/d*; do set -- "$d"/*; [ "$#" -eq '"$PER_DIR"' ] || short=$((short + 1)); done;
  echo "short listings $short"'
(
  ulimit -n "$NOFILE"
  exec timeout -k 30 "$STEP_TIMEOUT" "$VK" run --state-dir "$work/state" \
    -v "$work/share:/share" "$FDL_IMAGE" -- sh -c "$guest"
) > "$work/out.log" 2>&1 || fail "the run failed"

grep -qx "silent 0" "$work/out.log" || fail "find missed files without reporting an error"
grep -qx "short listings 0" "$work/out.log" || fail "a directory listing was cut short"
echo "fd-limit-e2e: $(grep -E '^(found|errors) ' "$work/out.log" | tr '\n' ' ')of $files entries, none missed silently"

echo "fd-limit-e2e: PASS"
