#!/usr/bin/env bash
# Build from a context and a named context that are symlinks to directories. The build must
# read the files of these directories, and must run again after one of them changes.
# Run: VK=./dist/vk bash tests/context-symlink-e2e.sh
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/ctx" "$work/named"
ln -s ctx "$work/ctx-link"
ln -s named "$work/named-link"
# Copy the named context in a stage of its own. In the same stage, a change in the other context
# could also rebuild this copy, and hide a cache key that does not cover the named context's files.
cat >"$work/Dockerfile" <<'EOF'
FROM docker.io/library/alpine:3.21 AS named
COPY --from=extra . /named/
FROM docker.io/library/alpine:3.21
COPY --from=named /named/ /named/
COPY . /copy/
RUN --mount=type=bind,source=.,target=/bind cp /bind/f /from-bind
EOF

# Use unique content, so that the first build cannot reuse the cache of an earlier run.
seed=$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')
for content in "$seed-1" "$seed-2"; do
  echo "$content" >"$work/ctx/f"
  echo "$content" >"$work/named/f"
  out=$(timeout -k 30 900 "$VK" run -q -f "$work/Dockerfile" --context "$work/ctx-link" \
    --build-context "extra=$work/named-link" -- cat /copy/f /named/f /from-bind)
  want=$(printf '%s\n' "$content" "$content" "$content")
  [ "$out" = "$want" ] || { printf 'FAIL: got:\n%s\nwant:\n%s\n' "$out" "$want"; exit 1; }
done
echo "PASS: a build reads the current files of contexts given as symlinks"
