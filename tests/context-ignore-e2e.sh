#!/usr/bin/env bash
# A build step does not see what .dockerignore excludes, neither in a RUN --mount=type=bind of the
# context nor in one of a --build-context directory. A change to an excluded file does not run the
# step again; a change to a file that the step sees does. COPY of an excluded file fails and names
# it.
#
# Run:  VK=./dist/vk tests/context-ignore-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and a registry to pull alpine.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
IMAGE=${IMAGE:-docker.io/library/alpine:3.21}
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vk-context-ignore-e2e.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

# `**` excludes everything, `!./dir` takes a directory back with its contents, and `dir/*.log`
# excludes some of them again. 500 excluded names fill whole directory reads of the guest.
tree() { # <dir>
  mkdir -p "$1/dir/sub" "$1/other"
  printf '**\n!./dir\ndir/*.log\n' >"$1/.dockerignore"
  echo "$2" >"$1/dir/f"
  echo sub >"$1/dir/sub/f.log"
  echo log >"$1/dir/f.log"
  echo secret >"$1/other/key"
  for i in $(seq 500); do : >"$1/dir/$i.log"; done
}
tree "$WORK/ctx" one
tree "$WORK/named" named
# The date tells whether the step ran again.
cat >"$WORK/Dockerfile" <<EOF
FROM $IMAGE
RUN --mount=type=bind,target=/ctx --mount=type=bind,from=named,target=/named \
  (cd /ctx && find . | sort && cat dir/f; cd /named && find . | sort && cat dir/f; \
   cat /ctx/other/key /ctx/dir/f.log /ctx/.dockerignore 2>&1) >/seen; date +%s%N >/ran
EOF
build() { # <file> to print
  timeout -k 30 600 "$VK" run -q -f "$WORK/Dockerfile" --context "$WORK/ctx" \
    --build-context "named=$WORK/named" -- cat "$1"
}
seen=$(build /seen) || fail "the build failed: $seen"
none="No such file or directory"
want=". ./dir ./dir/f ./dir/sub ./dir/sub/f.log one"
want+=" . ./dir ./dir/f ./dir/sub ./dir/sub/f.log ./lost+found named"
for path in other/key dir/f.log .dockerignore; do
  want+=" cat: can't open '/ctx/$path': $none"
done
[ "$(echo $seen)" = "$want" ] || fail "the step saw:
$seen
instead of:
$want"

ran=$(build /ran)
echo changed >"$WORK/ctx/other/key"
[ "$(build /ran)" = "$ran" ] || fail "a change to an excluded file ran the step again"
echo two >"$WORK/ctx/dir/f"
[ "$(build /ran)" != "$ran" ] || fail "a change to a file of the context did not run the step again"

printf 'FROM %s\nCOPY other/key /\n' "$IMAGE" >"$WORK/Dockerfile"
! out=$(build /key 2>&1) || fail "COPY of an excluded file succeeded: $out"
grep -qF "other/key: $WORK/ctx/.dockerignore excludes this source" <<<"$out" || fail "COPY failed with: $out"
echo "PASS: what .dockerignore excludes is hidden from the build steps"
