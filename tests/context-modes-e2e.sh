#!/usr/bin/env bash
# Build the same tree from a checkout made under umask 022, then from one made under umask 002.
# The guest must see the same modes through COPY, ADD, a bind mount and a named context. The
# second build must come from the cache: the image holds a random id, which a rebuild would
# change. A file unpacked from an archive must keep the mode it has in the archive. A directory
# that the archive does not list must get mode 0755.
# Run: VK=./dist/vk bash tests/context-modes-e2e.sh
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Use unique content, so that the first build cannot reuse the cache of an earlier run.
seed=$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')

# checkout DIR UMASK: create the tree in DIR under UMASK.
checkout() {
  local dir=$1
  (
    umask "$2"
    mkdir -p "$dir/ctx/d/sub" "$dir/extra/sub"
    echo "$seed" >"$dir/ctx/d/sub/f"
    echo "$seed" >"$dir/ctx/d/sub/tool"
    chmod +x "$dir/ctx/d/sub/tool"
    ln -s f "$dir/ctx/d/sub/link"
    echo "$seed" >"$dir/extra/sub/f"
    tar -C "$dir/ctx/d" --mode=664 --mtime=@0 --owner=0 --group=0 -cf "$dir/ctx/a.tar" sub/f
    cat >"$dir/ctx/Dockerfile" <<'DOCKERFILE'
FROM docker.io/library/alpine:3.21
COPY d /copy
ADD a.tar d/sub/f /add/
COPY --from=extra sub /named/sub
RUN --mount=type=bind,source=d,target=/bind stat -c '%a %n' /bind/sub /bind/sub/* >/bind-modes
RUN od -An -N8 -tx8 /dev/urandom >/id
DOCKERFILE
  )
}

# build_and_list DIR UMASK: build the tree in DIR with vk running under UMASK. Print the modes that
# the image holds, then its random id.
build_and_list() {
  (
    umask "$2"
    timeout -k 30 900 "$VK" run -q -f "$1/ctx/Dockerfile" --context "$1/ctx" \
      --build-context "extra=$1/extra" -- sh -c '
        cat /bind-modes
        stat -c "%a %n" /copy/sub /copy/sub/* /add/f /add/sub /add/sub/f /named/sub/f
        cat /id'
  )
}

checkout "$work/a" 022
checkout "$work/b" 002
[ "$(stat -c %a "$work/b/ctx/d/sub/f")" = 664 ] || { echo "the checkout made under umask 002 has no file with mode 664"; exit 2; }
first=$(build_and_list "$work/a" 022)
second=$(build_and_list "$work/b" 002)

want="755 /bind/sub
644 /bind/sub/f
777 /bind/sub/link
755 /bind/sub/tool
755 /copy/sub
644 /copy/sub/f
777 /copy/sub/link
755 /copy/sub/tool
644 /add/f
755 /add/sub
664 /add/sub/f
644 /named/sub/f"
[ "$(sed '$d' <<<"$first")" = "$want" ] || { printf 'FAIL: got:\n%s\nwant:\n%s\n' "$first" "$want"; exit 1; }
[ "$first" = "$second" ] || { printf 'FAIL: the build of the umask 002 checkout did not come from the cache:\n%s\nfirst:\n%s\n' "$second" "$first"; exit 1; }

# Build new content, only from a checkout made under umask 002. None of its steps are cached, so
# this checks the modes that the build itself gives.
seed=$seed-2
checkout "$work/c" 002
third=$(build_and_list "$work/c" 002)
[ "$(sed '$d' <<<"$third")" = "$want" ] || { printf 'FAIL: got:\n%s\nwant:\n%s\n' "$third" "$want"; exit 1; }
[ "$(tail -1 <<<"$third")" != "$(tail -1 <<<"$first")" ] || { echo "FAIL: new content was not rebuilt"; exit 1; }
echo "PASS: checkouts made under umask 022 and 002 give the same image and share the build cache"
