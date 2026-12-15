#!/usr/bin/env bash
# Guest scenario for tests/artifact-import-e2e.sh. Python's http.server serves the
# original tree for comparison with the service account's registry after import.
set -euo pipefail

E2E=/opt/artifact-import
W=/var/lib/vkreg/work
OLD=/srv/import/old
REF=http://127.0.0.1:8000
GITLAB=0123456789abcdef0123456789abcdef
ISO=product-1.2-20260101-000000-0123abcd.iso

fail() {
  echo "artifact-import-e2e: FAIL: $*" >&2
  echo "--- registry log" >&2
  tail -n 40 "$W/registry.log" >&2 || true
  exit 1
}
step() { echo "== $*"; }
as_reg() { runuser -u vkreg -- "$@"; }
import() { # <exit wanted> <source below $OLD> <to> [options…]
  local want=$1 src=$2 to=$3 code=0
  shift 3
  as_reg "$E2E/vk-registry" artifact-import --config /etc/vk-registry/registry.toml \
    --source "$OLD/$src" --to "$to" "$@" || code=$?
  [ "$code" = "$want" ] || fail "importing $src to $to exited $code, not $want"
}
# The action the report <file> gives <path>, and a field of its line.
action() { jq -r --arg p "$2" 'select(.path == $p) | .action' "$1" | head -n 1; }
field() { jq -r --arg p "$2" --arg f "$3" 'select(.path == $p) | .[$f] // empty' "$1" | head -n 1; }

echo "127.0.0.1 repositories.example old.example" >>/etc/hosts
useradd --system --create-home --home-dir /var/lib/vkreg vkreg
as_reg mkdir -p "$W"

step "the old tree"
master=$OLD/product/ci-iso/master
mkdir -p "$master" "$OLD/product/ci-iso/pending" "$OLD/java"
head -c 3000000 /dev/urandom >"$master/$ISO"
(cd "$master" && sha256sum -b "$ISO" >"$ISO.sha256sum")
head -c 64 /dev/urandom >"$master/$ISO.sig"
ln -s "$ISO" "$master/latest.iso"
printf '%064d  missing.iso\n' 0 >"$master/orphan.sha256sum"
printf 'not what the sum says' >"$master/bad.iso"
printf '%064d  bad.iso\n' 0 >"$master/bad.iso.sha256sum"
mkfifo "$master/fifo"
printf 'private' >"$master/private.iso"
chmod 600 "$master/private.iso"
ln -s ../../../../etc/hostname "$master/out"
head -c 200000 /dev/urandom >"$OLD/java/apache-maven-3.9.6-bin.tar.gz"
printf 'a tool' >"$OLD/java/tool~1.0.tar.gz"
find "$OLD" -exec touch -h -d '2026-01-01 00:00:00 UTC' {} +
chmod -R a+rX "$OLD"
chmod 600 "$master/private.iso"
printf 'still being written' >"$OLD/product/ci-iso/pending/new.iso"
chmod 644 "$OLD/product/ci-iso/pending/new.iso"
(cd "$OLD" && exec python3 -m http.server 8000 --bind 127.0.0.1) >/dev/null 2>&1 &

step "registry"
mkdir -p /etc/vk-registry
cat >/etc/vk-registry/registry.toml <<EOF
addr = "127.0.0.1:5000"
root = "$W/images"

[artifacts]
root = "$W/artifacts"
cap = "4G"
import_from = ["/srv/import"]

[[publish.root]]
name = "product"
access = "anonymous"
http = true
mutable = ["ci-iso/*/latest*"]
ordered = ["**/latest*"]

[[publish.root]]
name = "tools"
access = "anonymous"
http = true

[dist]
http_addr = "127.0.0.1:8080"
hosts = [
  { name = "repositories.example", roots = ["product", "tools"] },
  { name = "old.example", roots = ["product", "tools"] },
]

[[dist.alias]]
from = "java"
to = "tools/java"
EOF
as_reg "$E2E/vk-registry" serve --config /etc/vk-registry/registry.toml >"$W/registry.log" 2>&1 &
serving() {
  as_reg "$E2E/vk-registry" artifact-import --config /etc/vk-registry/registry.toml --status \
    2>/dev/null | grep -q '"serving":true'
}
for _ in $(seq 80); do
  serving && break
  sleep 0.25
done
serving || fail "the registry does not take imports: $(tail -n 20 "$W/registry.log")"
for _ in $(seq 80); do
  curl -fsS -o /dev/null "$REF/java/" 2>/dev/null && break
  sleep 0.25
done
curl -fsS -o /dev/null "$REF/java/" || fail "the reference server did not start"

step "plan"
import 3 product/ci-iso product:ci-iso/ --plan --min-age 1h --report "$W/plan.jsonl"
[ "$(action "$W/plan.jsonl" "master/$ISO")" = add ] || fail "the plan does not add the image"
[ "$(curl -s -o /dev/null -w '%{http_code}' http://repositories.example:8080/product/ci-iso/)" = 404 ] ||
  fail "a plan wrote something"

step "import"
sum=$(sha256sum "$master/$ISO" | cut -d' ' -f1)
jq -cn --arg p "ci-iso/master/$ISO" --arg s "$sum" '{path: $p, sha256: $s, project_id: 42,
  ref_type: "branch", ref: "main", sha: ("ab" * 20), protected: true, pipeline: 123,
  job_id: 456, job_name: "build-iso"}' >"$W/identity.jsonl"
chown vkreg "$W/identity.jsonl"
import 3 product/ci-iso product:ci-iso/ --min-age 1h --identity "$W/identity.jsonl" \
  --gitlab "$GITLAB" --report "$W/report.jsonl"
r=$W/report.jsonl
for row in "master/$ISO added" "master/$ISO.sha256sum added" "master/$ISO.sig added" \
  "master/latest.iso added" "master/bad.iso withheld" "master/bad.iso.sha256sum withheld" \
  "master/missing.iso sums-orphan" "master/fifo skipped" "master/private.iso skipped" \
  "master/out link-out" "pending/new.iso skipped"; do
  set -- $row
  [ "$(action "$r" "$1")" = "$2" ] || fail "$1 is $(action "$r" "$1"), not $2"
done
[ "$(field "$r" "master/$ISO" identity)" = true ] || fail "the image carries no identity"
[ "$(field "$r" pending/new.iso reason)" = young ] || fail "the pending file is not young"
[ "$(field "$r" master/fifo reason)" = special ] || fail "the fifo is not special"
import 0 java tools:java/

step "the old URLs"
# Check Java downloads at both the original /java/ alias and the /tools/java/ root path.
served() { # <path on the old server>
  case $1 in
    java/*) echo "/$1" "/tools/$1" ;;
    *) echo "/$1" ;;
  esac
}
headers() { curl -s -D - -o "$2" -H "Host: $3" "$1" | tr -d '\r'; }
for path in "product/ci-iso/master/$ISO" "product/ci-iso/master/$ISO.sha256sum" \
  "product/ci-iso/master/$ISO.sig" product/ci-iso/master/latest.iso \
  java/apache-maven-3.9.6-bin.tar.gz 'java/tool~1.0.tar.gz'; do
  ref=$(headers "$REF/$path" "$W/ref.body" 127.0.0.1)
  printf '%s\n' "$ref" | head -n 1 | grep -q ' 200' || fail "the reference does not serve $path"
  ref_date=$(printf '%s\n' "$ref" | sed -n 's/^[Ll]ast-[Mm]odified: //p')
  for host in repositories.example old.example; do
    for url in $(served "$path"); do
      got=$(headers "http://127.0.0.1:8080$url" "$W/got.body" "$host")
      printf '%s\n' "$got" | head -n 1 | grep -q ' 200' || fail "$host$url: $(printf '%s' "$got" | head -n 1)"
      cmp -s "$W/ref.body" "$W/got.body" || fail "$host$url differs from the reference"
      date=$(printf '%s\n' "$got" | sed -n 's/^[Ll]ast-[Mm]odified: //p')
      [ "$date" = "$ref_date" ] || fail "$host$url: Last-Modified $date, not $ref_date"
    done
  done
done
for url in /product/ci-iso/master/bad.iso /product/ci-iso/master/private.iso \
  /product/ci-iso/master/out /product/ci-iso/pending/new.iso /product/ci-iso/master/fifo; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: old.example' "http://127.0.0.1:8080$url")
  [ "$code" = 404 ] || fail "$url is $code, not 404"
done
for url in /product/ci-iso/master /java; do
  loc=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: old.example' \
    "http://127.0.0.1:8080$url")
  [ "$loc" = "301 http://127.0.0.1:8080$url/" ] || fail "$url redirects as $loc"
done
names=$(curl -fsS -H 'Accept: application/json' -H 'Host: old.example' \
  "http://127.0.0.1:8080/java/" | jq -r '[.entries[].name] | join(" ")')
[ "$names" = "apache-maven-3.9.6-bin.tar.gz tool~1.0.tar.gz" ] || fail "the alias lists $names"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: elsewhere.example' \
  http://127.0.0.1:8080/java/apache-maven-3.9.6-bin.tar.gz)
[ "$code" = 404 ] || fail "a host that sees no root reads through the alias ($code)"
listing=$(curl -fsS -H 'Accept: application/json' -H 'Host: old.example' \
  "http://127.0.0.1:8080/product/ci-iso/master/")
[ "$(printf '%s' "$listing" | jq -r --arg n "$ISO" '.entries[] | select(.name == $n) |
  .provenance.source + " " + (.provenance.job_id | tostring)')" = "legacy 456" ] ||
  fail "the image's provenance is not the mapping's, legacy"

step "a job beside the imports"
mkdir -p "$W/job/master"
printf 'the 1.3 image' >"$W/job/master/product-1.3.iso"
printf 'add master/product-1.3.iso\nlink master/latest.iso product-1.3.iso\n' >"$W/job.manifest"
chown -R vkreg "$W/job" "$W/job.manifest"
as_reg "$E2E/vk-testkit" artifact-seed --config /etc/vk-registry/registry.toml --root product \
  --top ci-iso --pipeline 200 --ref main --project 42 "$W/job.manifest" "$W/job" >/dev/null ||
  fail "the job's publication"
import 3 product/ci-iso product:ci-iso/ --min-age 1h --report "$W/again.jsonl"
[ "$(action "$W/again.jsonl" master/latest.iso)" = conflict ] || fail "latest.iso is not a conflict"
[ "$(field "$W/again.jsonl" master/latest.iso holder)" = job ] || fail "latest.iso is not the job's"
[ "$(action "$W/again.jsonl" "master/$ISO")" = present ] || fail "the image is not present"
got=$(curl -fsS -H 'Host: old.example' http://127.0.0.1:8080/product/ci-iso/master/latest.iso)
[ "$got" = "the 1.3 image" ] || fail "latest.iso no longer is the job's"

echo "artifact-import-e2e: OK"
