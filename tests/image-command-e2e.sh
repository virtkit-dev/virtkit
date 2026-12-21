#!/usr/bin/env bash
# With no trailing command, `vk run --image-command` preserves ENTRYPOINT and CMD
# argument boundaries, runs as USER in WORKDIR and returns the command's status.
# It rejects `--init entrypoint` before the build. WORKDIR creates missing directories
# owned by the current USER even if they stay empty. Image and trailing commands use
# the image's PATH, WORKDIR and ENV without a shell. On startup failure, `vk run`
# reports the guest's error without retrying. An exec-form RUN also starts its program
# without a shell. A shell-form RUN starts /bin/sh with ENV and ARG in its environment, and
# ENV takes escaped quotes as Docker does.
#
# Run:  VK=./dist/vk tests/image-command-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and network to pull Alpine and BusyBox.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
ctx="$(cd "$(dirname "$0")" && pwd)/image-command"

rc=0
out=$(timeout -k 30 900 "$VK" run -q --image-command -f "$ctx/Dockerfile" --context "$ctx") || rc=$?
grep -qxF "marker:1:one word:/tmp:nobody" <<<"$out" \
  || { echo "FAIL: the image's ENTRYPOINT and CMD did not run as declared: $out"; exit 1; }
[ "$rc" = 7 ] || { echo "FAIL: the run ended with $rc, not the command's 7"; exit 1; }
echo "ok: --image-command runs ENTRYPOINT+CMD as the image's USER in its WORKDIR, status 7"

rc=0
out=$(timeout -k 30 300 "$VK" run -q --image-command --init entrypoint -f "$ctx/Dockerfile" --context "$ctx" 2>&1) \
  || rc=$?
[ "$rc" != 0 ] && grep -qF -- "--image-command needs vk-agent as PID 1" <<<"$out" \
  || { echo "FAIL: --init entrypoint was not refused: $out"; exit 1; }
echo "ok: --image-command refuses an image init axis"

out=$(timeout -k 30 900 "$VK" run -q --image-command -f "$ctx/Dockerfile.workdir" --context "$ctx") \
  || { echo "FAIL: the command did not run in an otherwise empty WORKDIR: $out"; exit 1; }
[ "$out" = $'/srv/app/data\nroot 755\nnobody 755\n/from-bare:\ndeep\n\n/srv/kept:\n\n/srv/late:\n\n/srv/mounted:' ] \
  || { echo "FAIL: the build did not create each WORKDIR for its USER: $out"; exit 1; }
echo "ok: the build creates a WORKDIR that nothing else fills, owned by its USER"

noshell=(-q -f "$ctx/Dockerfile.noshell" --context "$ctx")
out=$(timeout -k 30 900 "$VK" run "${noshell[@]}" --image-command) \
  || { echo "FAIL: the shell-less image's command did not run: $out"; exit 1; }
[ "$out" = /tools ] || { echo "FAIL: the shell-less image's command printed: $out"; exit 1; }
out=$(timeout -k 30 300 "$VK" run "${noshell[@]}" -- printenv MARK) \
  || { echo "FAIL: a trailing command did not run in the shell-less image: $out"; exit 1; }
[ "$out" = noshell ] || { echo "FAIL: the trailing command printed: $out"; exit 1; }
echo "ok: an image with no shell runs its command and a trailing one"

out=$(timeout -k 30 900 "$VK" run -q --image-command -f "$ctx/Dockerfile.run" --context "$ctx") \
  || { echo "FAIL: the RUN steps did not build: $out"; exit 1; }
[ "$out" = $'two  words|7|/out|1000|1000:755|a  b\nit\'s  "here";|7|/out\nit\'s  "here"; again|7|/out' ] \
  || { echo "FAIL: the RUN steps did not see their ENV, ARG, USER and WORKDIR: $out"; exit 1; }
echo "ok: an exec-form RUN needs no shell; a shell-form one reads ENV and ARG"

# Omit `-q` so a retry prints "guest rebooted".
cannot_start() {
  local what=$1 want=$2 rc=0 out
  shift 2
  out=$(timeout -k 30 300 "$VK" run "$@" 2>&1) || rc=$?
  [ "$rc" != 0 ] && [ "$rc" -lt 124 ] \
    || { echo "FAIL: $what ended the run with $rc: $out"; exit 1; }
  grep -qF -- "$want" <<<"$out" \
    || { echo "FAIL: $what did not fail with '$want': $out"; exit 1; }
  ! grep -qF "guest rebooted" <<<"$out" \
    || { echo "FAIL: $what was re-run: $out"; exit 1; }
}
nostart=(-f "$ctx/Dockerfile.nostart" --context "$ctx")
cannot_start "a missing program" "starting no-such-program in the VM: No such file" \
  "${nostart[@]}" --target noprogram -- no-such-program one two
cannot_start "a missing working directory" "working directory /gone" \
  "${nostart[@]}" --target noworkdir -- busybox true
cannot_start "an exec-form RUN's missing program" \
  'RUN ["no-such-program", "one"]: starting no-such-program in the VM: No such file' \
  "${nostart[@]}" --target norun -- busybox true
cannot_start "a shell-form RUN's missing shell" "RUN true: starting /bin/sh in the VM: No such file" \
  "${nostart[@]}" --target nosh -- busybox true
echo "ok: a command that cannot start fails the run once"
