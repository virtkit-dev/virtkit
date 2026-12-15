#!/usr/bin/env bash
# Run both servers in one Debian microVM so neither listens on the host.
# In tests/artifact-import/run.sh, a registry running under a service account imports
# the reference server's tree with `vk-registry artifact-import`. Compare file bytes
# and Last-Modified on the distribution listener under two host names and a path alias.
# Check the report and 404 responses for excluded paths, then verify that a job's
# update to latest.iso survives a second import.
#
# Run: VK=./dist/vk tests/artifact-import-e2e.sh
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
    { echo "artifact-import-e2e: building vk-testkit failed"; exit 1; }
  VK_TESTKIT=$here/target/x86_64-unknown-linux-musl/debug/vk-testkit
fi
[ -x "$VK_TESTKIT" ] || { echo "artifact-import-e2e: no vk-testkit at $VK_TESTKIT"; exit 1; }

ctx=$work/ctx
mkdir "$ctx"
cp "$here/tests/artifact-import/Dockerfile" "$here/tests/artifact-import/run.sh" "$ctx/"
cp "$VK_REGISTRY" "$ctx/vk-registry"
cp "$VK_TESTKIT" "$ctx/vk-testkit"
chmod 755 "$ctx/run.sh"

out=$work/out.log
status=0
timeout -k 30 1800 "$VK" run -f "$ctx/Dockerfile" --context "$ctx" --mem 2G -- \
  /opt/artifact-import/run.sh 2>&1 | tee "$out" || status="${PIPESTATUS[*]}"
[ "$status" = 0 ] && grep -qx 'artifact-import-e2e: OK' "$out" || {
  echo "artifact-import-e2e: FAIL (vk run exited $status)"
  exit 1
}
echo "artifact-import-e2e: PASS"
