#!/usr/bin/env bash
# Pull and boot mysql:5.7.12 while Docker Hub serves it only as signed schema 1.
# Run: VK=./dist/vk bash tests/schema1-pull-e2e.sh
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
IMAGE=docker.io/library/mysql:5.7.12
status=0
out=$(timeout -k 30 900 "$VK" run -q "$IMAGE" -- mysqld --version) || status=$?
[ "$status" -eq 0 ] || { echo "FAIL: vk run exited $status: $out"; exit 1; }
case $out in
  *"Ver 5.7.12"*) echo "PASS: $IMAGE booted: $out" ;;
  *) echo "FAIL: mysqld --version printed: $out"; exit 1 ;;
esac
