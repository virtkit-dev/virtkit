#!/usr/bin/env bash
# `vk run` runs its command again when that command ends with `systemctl reboot` in a guest that
# runs systemd, even if a service delays the shutdown by a few seconds. After `systemctl poweroff`,
# `vk run` does not run the command again.
#
# Run:  VK=./dist/vk tests/systemd-reboot-e2e.sh
# Needs: a `vk` with an embedded agent, KVM, and access to a Debian mirror.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
here=$(cd "$(dirname "$0")" && pwd)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vk-systemd-reboot-e2e.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/out"
fail() { echo "FAIL: $*"; exit 1; }

# logind, which can delay a shutdown, needs D-Bus. The longer limit makes the delay visible.
cp "$here/systemd-boot/Dockerfile" "$WORK/Dockerfile"
cat >>"$WORK/Dockerfile" <<'EOF'
RUN apt-get update && apt-get install -y --no-install-recommends dbus && \
  mkdir -p /etc/systemd/logind.conf.d && \
  printf '[Login]\nInhibitDelayMaxSec=15\n' >/etc/systemd/logind.conf.d/delay.conf
EOF

# Take a lock that delays a shutdown for as long as logind allows.
delay='systemd-run -q systemd-inhibit --what=shutdown --mode=delay --who=e2e sleep infinity
      for i in $(seq 100); do ! systemd-inhibit --list | grep -q e2e || break; sleep 0.2; done'

# Run a command that calls `systemctl <verb>` the first time and ends with status 7 the second time.
# Check how many times the command ran, and the status of `vk run`. After a power-off, that status
# depends on whether the shutdown ended the command first: it only must not be the time limit's.
check() { # <name> <verb> <wanted runs> [<command to run before>]
  local code=0 runs
  timeout -k 30 900 "$VK" run --init image --kernel image -f "$WORK/Dockerfile" \
    --context "$here/systemd-boot" -v "$WORK/out:/out" -- sh -c "
      echo run >>/out/$1
      [ \"\$(grep -c '^run\$' /out/$1)\" -lt 2 ] || exit 7
      for i in \$(seq 300); do
        case \$(systemctl is-system-running 2>/dev/null) in running|degraded) break;; esac
        sleep 1
      done
      ${4:-:}
      systemctl $2 || exit 9
      systemctl show -p Job --value reboot.target poweroff.target | grep . >/out/$1.job; exit 0" \
    >"$WORK/$1.log" 2>&1 || code=$?
  runs=$(grep -c '^run$' "$WORK/out/$1" || true)
  case "$2 $code" in "reboot 7") ;; *124 | *137 | reboot*) runs="$runs, status $code" ;; esac
  [ "$runs" = "$3" ] || {
    cat "$WORK/$1.log"
    fail "$1: vk run ran its command $runs times instead of $3"
  }
}
check reboot reboot 2
check poweroff poweroff 1
check delayed-reboot reboot 2 "$delay"
check delayed-poweroff poweroff 1 "$delay"
for name in delayed-reboot delayed-poweroff; do
  [ -e "$WORK/out/$name.job" ] && [ ! -s "$WORK/out/$name.job" ] ||
    fail "$name: nothing delayed the shutdown"
done
echo "PASS: vk run ran its command again after systemctl reboot, and not after systemctl poweroff"
