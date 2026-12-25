#!/usr/bin/env bash
# Exercise wildcard COPY from the context and a stage, including --chmod, .dockerignore,
# middle components and negated classes. Multiple matches make a directory without a
# trailing slash. An empty match creates nothing (BuildKit's AllowEmptyWildcard).
# Rebuild after editing a match to check cache invalidation. Also copy a whole context whose
# .dockerignore excludes everything but one file.
# Run: VK=./dist/vk bash tests/copy-glob-e2e.sh
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
mkdir -p "$ctx/etc/ssh/ssh_host_extra" "$ctx/mid/a" "$ctx/mid/b" "$ctx/mid/c"
echo rsa >"$ctx/etc/ssh/ssh_host_rsa_key"
echo pub >"$ctx/etc/ssh/ssh_host_rsa_key.pub"
echo inner >"$ctx/etc/ssh/ssh_host_extra/inner"
echo ignored >"$ctx/etc/ssh/ssh_host_ignored"
echo cfg >"$ctx/etc/ssh/sshd_config"
echo x >"$ctx/mid/a/x.txt"
echo y >"$ctx/mid/b/y.txt"
echo z >"$ctx/mid/c/z.txt"
echo 'etc/ssh/ssh_host_ignored' >"$ctx/.dockerignore"
cat >"$ctx/Dockerfile" <<'EOF'
FROM docker.io/library/alpine:3.21 AS stage
RUN mkdir -p /out && echo one >/out/a.txt && echo two >/out/b.txt && echo no >/out/c.log
FROM docker.io/library/alpine:3.21
COPY --chmod=600 etc/ssh/ssh_host_* /etc/ssh/
COPY --from=stage /out/[ab].txt /from-stage/
COPY mid/*/?.txt /mid/
COPY mid/[^c]/*.txt /neg/
COPY etc/ssh/ssh_host_rsa_key* /multi
COPY nothing-matches-* /none/
EOF

build_and_list() {
  timeout -k 30 900 "$VK" run -q -f "$ctx/Dockerfile" --context "$ctx" -- sh -c '
    cd /etc/ssh && stat -c "%a %n" ssh_host_* inner 2>&1
    cat ssh_host_rsa_key
    ls /from-stage
    ls /mid
    ls /neg
    ls /multi
    [ -e /none ] && echo none-exists || echo none-absent
  '
}

expect() {
  local out=$1 key=$2
  local want="600 ssh_host_rsa_key
600 ssh_host_rsa_key.pub
600 inner
$key
a.txt
b.txt
x.txt
y.txt
z.txt
x.txt
y.txt
ssh_host_rsa_key
ssh_host_rsa_key.pub
none-absent"
  [ "$out" = "$want" ] || { printf 'FAIL: got:\n%s\nwant:\n%s\n' "$out" "$want"; exit 1; }
}

out=$(build_and_list)
expect "$out" rsa
echo rsa2 >"$ctx/etc/ssh/ssh_host_rsa_key"
out=$(build_and_list)
expect "$out" rsa2

# Copy a whole context whose .dockerignore excludes everything but one file. Then edit that
# file and rebuild.
only=$ctx/only
mkdir "$only"
printf '*\n!conf\n' >"$only/.dockerignore"
echo no >"$only/other"
printf 'FROM docker.io/library/alpine:3.21\nCOPY . /only/\n' >"$ctx/Dockerfile.only"
for want in one two; do
  echo "$want" >"$only/conf"
  got=$(timeout -k 30 900 "$VK" run -q -f "$ctx/Dockerfile.only" --context "$only" -- \
    sh -c 'ls -A /only && cat /only/conf') || got="$got (exit $?)"
  [ "$got" = "conf
$want" ] || { printf 'FAIL: COPY . with a .dockerignore that keeps only conf gave:\n%s\n' "$got"; exit 1; }
done
echo "PASS: COPY expanded its wildcards from the context and from a stage, and rebuilt on an edit; COPY . copied the file that .dockerignore re-includes"
