#!/usr/bin/env bash
# Guest scenario for tests/artifact-dist-e2e.sh.
#
# run.sh              run the scenario
# run.sh publish <N>  publish repository version N and print its tree
# run.sh publish-next publish the version in $W/next for the proxy
set -euo pipefail

E2E=/opt/artifact-dist
W=${W:-/work}
export W GNUPGHOME=$W/gnupg
ARCH=$(dpkg --print-architecture)
SUITES=(bookworm bookworm-alt)
LOCS=(main others/topic_x)
ORIGIN=repositories.example
HTTPS=https://$ORIGIN:8443
HTTP=http://$ORIGIN:8080
PROJECT=7
BRANCH=main

fail() {
  echo "artifact-dist-e2e: FAIL: $*" >&2
  echo "--- registry log" >&2
  tail -n 40 "$W/registry.log" >&2 || true
  echo "--- proxy log" >&2
  cat "$W/proxy.log" >&2 2>/dev/null || true
  exit 1
}
step() { echo "== $*"; }

# Seed one batch of <root>:<top> from the manifest <manifest>, files under <dir>, as
# pipeline <pipeline> of $BRANCH: prints the tree.
seed() { # <root> <top> <pipeline> <manifest> <dir>
  "$E2E/vk-testkit" artifact-seed --config "$W/registry.toml" --root "$1" --top "$2" \
    --pipeline "$3" --ref "$BRANCH" --project "$PROJECT" "$4" "$5"
}

# A package whose marker reads <label>: same size for labels of the same length.
build_deb() { # <package> <label> <out>
  local d
  d=$(mktemp -d)
  mkdir -p "$d/DEBIAN" "$d/usr/share/$1"
  printf 'Package: %s\nVersion: 1.0\nArchitecture: all\nMaintainer: fixture <fixture@example.invalid>\nDescription: a fixture\n' \
    "$1" >"$d/DEBIAN/control"
  printf '%s' "$2" >"$d/usr/share/$1/marker"
  SOURCE_DATE_EPOCH=1700000000 dpkg-deb -Znone --uniform-compression --root-owner-group \
    --build "$d" "$3" >/dev/null
  rm -rf "$d"
}

# Version <N> of the repository in $W/repo, and the batch publishing it in $W/manifest-<N>:
# every pool file replaced, the new snapshot directories added, every `latest` and suite link
# moved to them.
publish() { # <N>
  local n=$1 m suite loc snap up
  m=$W/manifest-$n
  cd "$W/repo"
  build_deb hello-a "v$n" pool/main/h/hello-a/hello-a_1.0_all.deb
  [ -e pool/main/h/hello-b/hello-b_1.0_all.deb ] ||
    build_deb hello-b v1 pool/main/h/hello-b/hello-b_1.0_all.deb
  : >"$m"
  for f in pool/main/h/hello-a/hello-a_1.0_all.deb pool/main/h/hello-b/hello-b_1.0_all.deb; do
    echo "replace $f" >>"$m"
  done
  for suite in "${SUITES[@]}"; do
    for loc in "${LOCS[@]}"; do
      snap=dists-snapshots/$suite/$loc/$n
      mkdir -p "$snap/main/binary-$ARCH"
      apt-ftparchive packages pool >"$snap/main/binary-$ARCH/Packages" 2>/dev/null
      gzip -kn9 "$snap/main/binary-$ARCH/Packages"
      # Written outside the directory it indexes, then moved in.
      apt-ftparchive -o APT::FTPArchive::Release::Suite="$suite" \
        -o APT::FTPArchive::Release::Codename="$suite" \
        -o APT::FTPArchive::Release::Components=main \
        -o APT::FTPArchive::Release::Architectures="$ARCH all" release "$snap" >"$W/Release.tmp"
      mv "$W/Release.tmp" "$snap/Release"
      gpg --batch --pinentry-mode loopback --passphrase '' --armor --detach-sign \
        -o "$snap/Release.gpg" "$snap/Release" 2>/dev/null
      for f in Release Release.gpg "main/binary-$ARCH/Packages" "main/binary-$ARCH/Packages.gz"; do
        echo "add $snap/$f" >>"$m"
      done
      echo "link dists-snapshots/$suite/$loc/latest $n" >>"$m"
      # From the link's own parent: dists/<suite>/ or dists/<suite>/others/.
      up=../../
      [ "${loc%/*}" = "$loc" ] || up=../../../
      echo "link dists/$suite/$loc ${up}dists-snapshots/$suite/$loc/$n" >>"$m"
    done
  done
  cd - >/dev/null
  seed product repo $((100 + n)) "$m" "$W/repo"
}

if [ "${1:-}" = publish ]; then
  publish "$2"
  exit 0
fi
if [ "${1:-}" = publish-next ]; then
  # The proxy's hook: publish the version $W/next names, its tree into $W/tree-<N>.
  n=$(cat "$W/next")
  publish "$n" >"$W/tree-$n"
  exit 0
fi

mkdir -p "$W"
cd "$W"
echo "127.0.0.1 $ORIGIN" >>/etc/hosts

step "certificates, signing key, fixtures"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=fixture-ca -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$ORIGIN" \
  -keyout dist.key -out dist.csr 2>/dev/null
printf 'subjectAltName=DNS:%s\n' "$ORIGIN" >san.ext
openssl x509 -req -in dist.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
  -extfile san.ext -out dist.pem 2>/dev/null
cp ca.pem /usr/local/share/ca-certificates/fixture-ca.crt
update-ca-certificates >/dev/null 2>&1
mkdir -p -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key 'fixture <fixture@example.invalid>' ed25519 sign 1d 2>/dev/null
mkdir -p /etc/apt/keyrings
gpg --export >/etc/apt/keyrings/fixture.gpg
chmod 644 /etc/apt/keyrings/fixture.gpg
mkdir -p repo/pool/main/h/hello-a repo/pool/main/h/hello-b
mkdir -p iso/main/dumps/a docs/manual
printf 'the 1.0 image' >iso/main/product-1.0-abcdef12.iso
printf 'the 1.1 image' >iso/main/product-1.1-abcdef12.iso
printf 'another commit' >iso/main/product-1.1-12345678.iso
printf 'a dump' >iso/main/dumps/a/x.iso.dump
(cd iso/main && sha256sum product-1.1-abcdef12.iso >product-1.1-abcdef12.iso.sha256sum)
printf 'the manual' >docs/manual/x.pdf

step "registry"
openssl rand -hex 24 >token
chmod 600 token
"$E2E/vk-registry" dist-key reader --root private >private.key 2>private.line
"$E2E/vk-registry" dist-key product --root product >product.key 2>product.line
tail -n 1 private.line >dist-keys
tail -n 1 product.line >>dist-keys
cat >registry.toml <<EOF
addr = "127.0.0.1:5000"
root = "$W/images"
token_file = "$W/token"

[artifacts]
root = "$W/artifacts"
cap = "4G"

[[publish.root]]
name = "product"
access = "anonymous"
http = true
mutable = ["repo/pool/**", "repo/dists/**", "repo/dists-snapshots/*/**/latest", "iso/**"]
ordered = ["**/latest*", "repo/dists/**"]
atomic = ["repo"]

[[publish.root]]
name = "private"

[dist]
addr = "127.0.0.1:8443"
http_addr = "127.0.0.1:8080"
tls_cert = "$W/dist.pem"
tls_key = "$W/dist.key"
url = "$HTTPS"
hosts = [{ name = "$ORIGIN", roots = ["*"] }, { name = "127.0.0.1", roots = ["product"] }]
keys = "$W/dist-keys"
EOF
"$E2E/vk-registry" serve --config registry.toml >registry.log 2>&1 &
for _ in $(seq 80); do
  curl -fsS -o /dev/null "$HTTP/icons/folder.gif" 2>/dev/null &&
    curl -fsS -o /dev/null "$HTTPS/icons/folder.gif" 2>/dev/null && break
  sleep 0.25
done
curl -fsS -o /dev/null "$HTTPS/icons/folder.gif" || fail "the listeners did not start"

step "seed"
t1=$(publish 1) || fail "publishing version 1"
printf 'add main/%s\n' product-1.0-abcdef12.iso product-1.1-abcdef12.iso \
  product-1.1-12345678.iso product-1.1-abcdef12.iso.sha256sum dumps/a/x.iso.dump >iso.manifest
echo 'link main/latest.iso product-1.1-abcdef12.iso' >>iso.manifest
seed product iso 50 iso.manifest iso >/dev/null || fail "seeding the ISO directory"
echo 'add manual/x.pdf' >docs.manifest
seed private docs 60 docs.manifest docs >/dev/null || fail "seeding private documents"
for suite in "${SUITES[@]}"; do
  for loc in "${LOCS[@]}"; do
    wget --spider -q "$HTTP/product/repo/dists/$suite/$loc/Release" ||
      fail "Release through dists/$suite/$loc"
  done
done

step "listings"
page=$(wget -q -O - "$HTTP/product/iso/main") || fail "listing the ISO directory"
# (c) no line holds two hrefs
[ "$(printf '%s\n' "$page" | awk -F'href=' 'NF > 2' | wc -l)" = 0 ] || fail "two hrefs on a line"
# greedy, then the first; and the name pattern, then the last
got=$(printf '%s\n' "$page" | grep -o 'href=".*abcdef12[^"]*\.iso"' | cut -d'"' -f2 | head -1)
[ "$got" = product-1.0-abcdef12.iso ] || fail "the greedy grep found $got"
got=$(printf '%s\n' "$page" | grep -oE 'href="product-[^"]*-abcdef12\.iso"' | cut -d'"' -f2 |
  sort | tail -n 1)
[ "$got" = product-1.1-abcdef12.iso ] || fail "the pattern grep found $got"
# (a) a directory row: the folder icon first, its name, a dash for its size
row=$(printf '%s\n' "$page" | grep 'href="dumps/"')
[ "$(printf '%s' "$row" | sed -n 's|^<tr><td valign="top"><img src="/icons/folder.gif" alt="\[DIR\]"></td><td><a href="dumps/">dumps/</a></td><td align="right">[^<]*</td><td align="right">  - </td></tr>$|ok|p')" = ok ] ||
  fail "the directory row is $row"
# (d) a base ending in / joined with "/" + name
wget -q -O nested.dump "$HTTP/product/iso/main/dumps//a//x.iso.dump" || fail "a doubled slash"
cmp -s nested.dump iso/main/dumps/a/x.iso.dump || fail "the nested dump differs"
code=$(curl -s -o /dev/null -w '%{http_code}' -r 0-99 "$HTTP/product/iso/main/")
[ "$code" = 206 ] || fail "a range of a listing is $code"

step "access"
private=$HTTPS/private/docs/manual/x.pdf
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
[ "$(status "$private")" = 401 ] || fail "no key"
[ "$(status -H 'Authorization: Bearer vkp_0000' "$private")" = 401 ] || fail "a wrong key"
[ "$(status -H "Authorization: Bearer $(cat product.key)" "$private")" = 403 ] ||
  fail "the other root's key"
[ "$(status -H "Authorization: Bearer $(cat private.key)" "$private")" = 200 ] || fail "Bearer"
[ "$(status -u "x:$(cat private.key)" "$private")" = 200 ] || fail "basic"
[ "$(status -u "x:$(cat private.key)" -H 'Host: 127.0.0.1' "$private")" = 404 ] ||
  fail "a host that does not see the root"
headers=$(curl -s -D - -o /dev/null "$HTTP/private/docs/manual/x.pdf")
printf '%s' "$headers" | head -n 1 | grep -q ' 404' || fail "a key root over plain HTTP"
! printf '%s' "$headers" | grep -qi '^www-authenticate' || fail "a challenge over plain HTTP"

step "files"
iso=$HTTPS/product/iso/main
curl -fsSI "$iso/latest.iso" | grep -qi '^x-vk-tree: sha256:' || fail "HEAD names no tree"
[ "$(curl -fsS -r 0-9 "$iso/product-1.0-abcdef12.iso")" = "the 1.0 im" ] || fail "a range"
[ "$(status -r 100- "$iso/product-1.0-abcdef12.iso")" = 416 ] || fail "a range past the end"
cmp -s <(curl -fsS "$iso/latest.iso") iso/main/product-1.1-abcdef12.iso || fail "a link's bytes"
sum=$(curl -fsS -D h.txt "$iso/product-1.1-abcdef12.iso" | sha256sum | cut -d' ' -f1)
grep -qi "^x-vk-sha256: $sum" h.txt || fail "x-vk-sha256 is not the download's"

# An apt state of its own: lists, archives and its one source line.
apt_state() { # <name> <source line> [<proxy>]
  local d=$W/apt-$1
  rm -rf "$d"
  mkdir -p "$d/lists/partial" "$d/archives/partial" "$d/cache"
  chown -R _apt "$d/lists/partial" "$d/archives/partial"
  printf '%s\n' "$2" >"$d/sources.list"
  {
    echo "Dir::State::lists \"$d/lists\";"
    echo "Dir::Cache \"$d/cache\";"
    echo "Dir::Cache::archives \"$d/archives\";"
    echo "Dir::Etc::sourcelist \"$d/sources.list\";"
    echo 'Dir::Etc::sourceparts "-";'
    echo 'Acquire::Languages "none";'
    echo 'Acquire::http::Pipeline-Depth "0";'
    echo 'Acquire::Retries "0";'
    [ -z "${3:-}" ] || echo "Acquire::http::Proxy \"$3\";"
  } >"$d/apt.conf"
  echo "$d/apt.conf"
}
line() { # <base> <suite>/<loc>
  echo "deb [signed-by=/etc/apt/keyrings/fixture.gpg] $1 $2 main"
}
marker() { cat "/usr/share/$1/marker" 2>/dev/null || echo none; }

step "apt, unpinned"
export APT_RETRY_DELAY=0 DEBIAN_FRONTEND=noninteractive
APT_CONFIG=$(apt_state plain "$(line "$HTTP/product/repo" bookworm/main)") \
  "$E2E/apt-retry.sh" install -y hello-b || fail "installing hello-b"
[ "$(marker hello-b)" = v1 ] || fail "hello-b is $(marker hello-b)"
APT_CONFIG=$(apt_state nested "$(line "$HTTP/product/repo" bookworm-alt/others/topic_x)") \
  apt-get update || fail "updating from a nested suite"

python3 "$E2E/swap-proxy.py" 3128 "$W/proxy.log" "$W/armed" "$E2E/run.sh publish-next" &
for _ in $(seq 240); do (exec 3<>/dev/tcp/127.0.0.1/3128) 2>/dev/null && break; sleep 0.25; done
(exec 3<>/dev/tcp/127.0.0.1/3128) 2>/dev/null || fail "the swap proxy did not start"
PROXY=http://127.0.0.1:3128
arm() { # <version the hook publishes>
  echo "$1" >"$W/next"
  : >"$W/proxy.log"
  : >"$W/armed"
}
# Check for a swap between HTTP 200 responses for Release and Release.gpg.
swapped_between() { # <log> <url prefix>
  awk -v p="$2" '
    $2 == p "/Release" && $3 == 200 { release = NR }
    $1 == "SWAP" && release { swap = NR }
    $2 == p "/Release.gpg" && $3 == 200 && swap { ok = 1 }
    END { exit !ok }' "$1"
}
# Whether the proxy log holds the swap, then a Release answered 200.
release_after_swap() { # <log> <url prefix>
  awk -v p="$2" '
    $1 == "SWAP" { swap = NR }
    $2 == p "/Release" && $3 == 200 && swap { ok = 1 }
    END { exit !ok }' "$1"
}

step "a swap between Release and Release.gpg, pinned"
arm 2
pinned=$HTTP/product/repo/@$t1
conf=$(apt_state pinned "$(line "$pinned" bookworm/main)" "$PROXY")
APT_CONFIG=$conf apt-get update || fail "a pinned update across a swap"
APT_CONFIG=$conf apt-get install -y hello-a || fail "a pinned install across a swap"
[ "$(marker hello-a)" = v1 ] || fail "hello-a is $(marker hello-a), not v1"
t2=$(cat "$W/tree-2")
[ -n "$t2" ] && [ "$t2" != "$t1" ] || fail "version 2 made no new tree"
swapped_between "$W/proxy.log" "$pinned/dists/bookworm/main" || fail "no swap between the two"
grep -q "^GET $pinned/dists/bookworm/main/main/binary-$ARCH/Packages[^ ]* 200$" "$W/proxy.log" ||
  fail "no index read under the pin"
! grep -v "^SWAP" "$W/proxy.log" | grep -v " $pinned/" | grep -q . ||
  fail "a request left the pin"
grep -q "/pool/main/h/hello-a/hello-a_1.0_all.deb 200$" "$W/proxy.log" || fail "no pool file"
deb=pool/main/h/hello-a/hello-a_1.0_all.deb
cmp -s <(curl -fsS "$HTTP/product/repo/$deb") "$W/repo/$deb" || fail "the pool file by name"
for p in dists/bookworm/main dists-snapshots/bookworm/main/latest; do
  curl -fsS "$HTTP/product/repo/$p/Release" | cmp -s - "$W/repo/dists-snapshots/bookworm/main/2/Release" ||
    fail "$p/Release by name is not version 2's"
  curl -fsS "$pinned/$p/Release" | cmp -s - "$W/repo/dists-snapshots/bookworm/main/1/Release" ||
    fail "$p/Release under the pin is not version 1's"
done

step "the hazard, unpinned"
arm 3
conf=$(apt_state bare "$(line "$HTTP/product/repo" bookworm/main)" "$PROXY")
if APT_CONFIG=$conf apt-get -o APT::Update::Error-Mode=any update; then
  fail "an update across a swap succeeded"
fi
swapped_between "$W/proxy.log" "$HTTP/product/repo/dists/bookworm/main" ||
  fail "no swap between the two"

step "the wrapper rides it out"
# apt would reuse the cached hello-a by name and size despite its different bytes.
# The wrapper downloads each attempt into a fresh archive.
cached=$W/apt-bare/archives/hello-a_1.0_all.deb
cp "$W/apt-pinned/archives/hello-a_1.0_all.deb" "$cached"
rm -rf "$W/apt-bare/lists" && mkdir -p "$W/apt-bare/lists/partial" &&
  chown _apt "$W/apt-bare/lists/partial"
if TMPDIR=/nonexistent APT_CONFIG=$conf "$E2E/apt-retry.sh" install -y --reinstall hello-a; then
  fail "the wrapper ran without an archive of its own"
fi
[ "$(marker hello-a)" = v1 ] || fail "the failed wrapper changed hello-a"
arm 4
APT_CONFIG=$conf "$E2E/apt-retry.sh" install -y --reinstall hello-a 2>wrapper.err ||
  fail "the wrapper failed: $(cat wrapper.err)"
grep -q 'apt-retry: failed; trying once more' wrapper.err || fail "the wrapper did not retry"
swapped_between "$W/proxy.log" "$HTTP/product/repo/dists/bookworm/main" ||
  fail "no swap between the two"
release_after_swap "$W/proxy.log" "$HTTP/product/repo/dists/bookworm/main" ||
  fail "no Release after the swap"
[ "$(marker hello-a)" = v4 ] || fail "hello-a is $(marker hello-a), not v4"
[ "$(stat -c %s "$cached")" = "$(stat -c %s "$W/repo/$deb")" ] ||
  fail "two versions of a package differ in size"
! cmp -s "$cached" "$W/repo/$deb" || fail "two versions of a package are the same"

step "pin by branch"
pin() { # <branch>: the tree its last publication made, as a client asks it
  local info tree
  info=$(curl -fsS --get -H 'Accept: application/vnd.virtkit.dir+json' \
    --data-urlencode "ref=refs/heads/$1" --data-urlencode "project=$PROJECT" \
    "https://$ORIGIN:8443/product/repo/") || return 1
  tree=$(printf %s "$info" | jq -er --arg ref "refs/heads/$1" --argjson project "$PROJECT" \
    '.published | select(.ref == $ref and .project_id == $project)
                | select(.current or .remaining > 3600) | .tree') &&
    printf %s "$tree" | grep -Eqx 'sha256:[0-9a-f]{64}' || return 1
  echo "$tree"
}
[ "$(pin "$BRANCH")" = "$(cat "$W/tree-4")" ] || fail "the branch's pin is not its last tree"
! pin other >/dev/null || fail "an unknown branch pinned"

echo "artifact-dist-e2e: OK"
