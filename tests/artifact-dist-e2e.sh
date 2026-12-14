#!/usr/bin/env bash
# tests/artifact-dist/run.sh runs the distribution listener in one Debian microVM so
# nothing listens on the host. vk-testkit seeds an apt repository, an ISO directory
# and a key-protected root. wget and curl check HTTP listings, key and host access,
# ranges and links. The test fetches the latest branch pin over HTTPS.
# A mid-update swap breaks an unpinned apt update. A tree pin keeps the update
# consistent, and examples/apt/apt-retry.sh recovers from the unpinned failure.
# The test also covers unpinned installs without a swap.
#
# Run: VK=./dist/vk tests/artifact-dist-e2e.sh
# VK_REGISTRY defaults to the vk-registry beside $VK (a full ./build.sh build). VK_TESTKIT
# names a vk-testkit binary; by default the test builds it with `./dev.sh build -p
# vk-testkit`. Needs KVM and access to the Debian image and its package mirror.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh)"; exit 2; }
VK=$(cd "$(dirname "$VK")" && pwd)/$(basename "$VK")
VK_REGISTRY=${VK_REGISTRY:-$(dirname "$VK")/vk-registry}
[ -x "$VK_REGISTRY" ] || { echo "no $VK_REGISTRY (build it: ./build.sh)"; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ -z "${VK_TESTKIT:-}" ]; then
  # CI supplies VK as an artifact path; dev.sh locates vk through PATH.
  mkdir "$work/bin"
  ln -s "$VK" "$work/bin/vk"
  PATH="$work/bin:$PATH" "$here/dev.sh" build -p vk-testkit ||
    { echo "artifact-dist-e2e: building vk-testkit failed"; exit 1; }
  VK_TESTKIT=$here/target/x86_64-unknown-linux-musl/debug/vk-testkit
fi
[ -x "$VK_TESTKIT" ] || { echo "artifact-dist-e2e: no vk-testkit at $VK_TESTKIT"; exit 1; }

ctx=$work/ctx
mkdir "$ctx"
cp "$here/tests/artifact-dist/Dockerfile" "$here/tests/artifact-dist/run.sh" \
  "$here/tests/artifact-dist/swap-proxy.py" "$here/examples/apt/apt-retry.sh" "$ctx/"
cp "$VK_REGISTRY" "$ctx/vk-registry"
cp "$VK_TESTKIT" "$ctx/vk-testkit"
chmod 755 "$ctx/run.sh" "$ctx/swap-proxy.py" "$ctx/apt-retry.sh"

out=$work/out.log
status=0
timeout -k 30 1800 "$VK" run -f "$ctx/Dockerfile" --context "$ctx" --mem 2G -- \
  /opt/artifact-dist/run.sh 2>&1 | tee "$out" || status=${PIPESTATUS[0]}
[ "$status" = 0 ] && grep -qx 'artifact-dist-e2e: OK' "$out" || {
  echo "artifact-dist-e2e: FAIL (vk run exited $status)"
  exit 1
}
echo "artifact-dist-e2e: PASS"
