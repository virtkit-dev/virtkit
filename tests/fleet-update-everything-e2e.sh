#!/usr/bin/env bash
# The primary runs a supervised hub, two GitLab relays and two registries. Two node services
# run managed runners. Each member can replace its installed binary.
#
# With the second relay offline, only the hub and first relay update. Restart the hub
# while it waits, then abort. Reconnect the relay, start a new update and restart
# the hub during the registry phase.
#
# Verify phase order, all seven reported versions and binary digests, and one update
# per relay, registry and node across both runs.
#
# Run:  VK=./dist/vk tests/fleet-update-everything-e2e.sh
# Point VK_NEXT_DIR at the newer vk, vk-hub, vk-gitlab and vk-registry. To build them
# locally, follow tests/fleet-update-e2e.sh and save all four. CI uses .github/workflows/next-build.yml.
# Without VK_NEXT_DIR, tests/fleet/next-version.py (Python 3) patches copies from ./build.sh --fast.
# Needs: a `vk` with an embedded kernel/agent and vk-hub, vk-gitlab and vk-registry beside it,
# KVM with nesting, openssl, and a registry to pull alpine.
set -euo pipefail
DIST=$(cd "$(dirname "${VK:-./dist/vk}")" && pwd)
for b in vk-hub vk-gitlab vk-registry; do
  [ -x "$DIST/$b" ] || { echo "no $DIST/$b (build it: ./build.sh --fast)"; exit 2; }
done
if [ -n "${VK_NEXT_DIR:-}" ]; then
  NEXT=$(cd "$VK_NEXT_DIR" && pwd)
  for b in vk vk-hub vk-gitlab vk-registry; do
    [ -x "$NEXT/$b" ] || { echo "no $NEXT/$b"; exit 2; }
  done
else
  command -v python3 >/dev/null || { echo "need python3 to raise the binaries' version, or VK_NEXT_DIR"; exit 2; }
fi
export HUB_SUPERVISED=1 HUB_MEM=2G
export HUB_TOML='[update]
allow = true'
. "$(dirname "$0")/fleet/lib.sh"
# The fleet exit trap removes the shared releases.
FLEET_SHARE=$FLEET/share
mkdir -p "$FLEET_SHARE"
if [ -z "${VK_NEXT_DIR:-}" ]; then
  NEXT=$FLEET_SHARE/next
  python3 "$FLEET_LIB/next-version.py" "$DIST" "$NEXT" vk vk-hub vk-gitlab vk-registry >/dev/null
else
  mkdir "$FLEET_SHARE/next"
  cp "$NEXT/vk" "$NEXT/vk-hub" "$NEXT/vk-gitlab" "$NEXT/vk-registry" "$FLEET_SHARE/next/"
fi
cp "$DIST/vk-gitlab" "$DIST/vk-registry" "$FLEET_SHARE/"

old=$("$VK" --version | awk '{print $2}')
next=$("$NEXT/vk" --version | awk '{print $2}')
[ "$old" != "$next" ] && [ "$(printf '%s\n' "$old" "$next" | sort -V | tail -n 1)" = "$next" ] ||
  fail "the release is vk $next, not higher than the vk under test ($old)"

echo "== boot a supervised hub and two nodes with managed runners =="
fleet_up a b
managed='[node]
runner = "managed"
runner_config = "/etc/gitlab-runner/config.toml"
gitlab_runner = "/seed/gitlab-runner"'
for n in a b; do
  node_config "$n" <<<"$managed"
  node_start "$n"
  in_node "$n" sh -c 'mkdir -p /etc/gitlab-runner && echo "concurrent = 1" >/etc/gitlab-runner/config.toml'
  node_join "$n" >/dev/null || fail "$n could not join"
done
a=$(node_id a)
b=$(node_id b)
for id in "$a" "$b"; do
  wait_for 60 node_reported "$id" || fail "node $id did not report in"
  wait_for 30 cell_is "$id" STATE ready || fail "node $id is $(node_cell "$id" STATE)"
done

in_hub() {
  "$VK" exec "$RUN" -- sh -c "$1"
}

# Relay and registry supervisors run their installed binaries in the primary.
peer_start() {
  "$VK" exec -b "$RUN" -- sh "/opt/$1/supervise.sh"
}

peer_stop() {
  in_hub "pkill -f '^sh /opt/$1/supervise.sh' ; pkill -f '^/opt/$1/' ; true"
}

echo "== two registries and two GitLab relays beside the hub =="
port=5001
for g in g1 g2; do
  in_hub "mkdir -p /opt/$g /var/lib/$g && cp /usr/local/share/fleet/vk-registry /opt/$g/ &&
    printf '%s\n' 'addr = \"127.0.0.1:$port\"' 'root = \"/var/lib/$g\"' '[hub]' \
      'allow = [\"update\"]' >/opt/$g/config.toml &&
    printf '%s\n' 'while :; do /opt/$g/vk-registry serve --config /opt/$g/config.toml \
      >>/var/log/$g.log 2>&1; sleep 1; done' >/opt/$g/supervise.sh"
  hub token create --kind registry |
    "$VK" exec "$RUN" -- /opt/$g/vk-registry join https://localhost:8443 --token - \
      --ca /etc/vk-hub/ca.pem --config /opt/$g/config.toml >/dev/null || fail "$g could not join"
  peer_start "$g"
  port=$((port + 1))
done
system=1
for r in r1 r2; do
  in_hub "mkdir -p /opt/$r && mkdir -m 700 /var/lib/$r && cp /usr/local/share/fleet/vk-gitlab /opt/$r/ &&
    printf '%s\n' 'state_dir = \"/var/lib/$r\"' 'system_id = \"s_00000000000$system\"' \
      '[gitlab]' 'url = \"https://127.0.0.1:9\"' '[[runners]]' 'name = \"ci\"' \
      'token = \"glrt-e2e\"' '[hub]' 'allow = [\"update\"]' >/opt/$r/config.toml &&
    printf '%s\n' 'while :; do /opt/$r/vk-gitlab run --config /opt/$r/config.toml \
      >>/var/log/$r.log 2>&1; sleep 1; done' >/opt/$r/supervise.sh"
  hub token create --kind gitlab |
    "$VK" exec "$RUN" -- /opt/$r/vk-gitlab join https://localhost:8443 --token - \
      --ca /etc/vk-hub/ca.pem --config /opt/$r/config.toml >/dev/null || fail "$r could not join"
  peer_start "$r"
  system=$((system + 1))
done

# ids <registries|relays>: their IDs, in the hub's listing order.
ids() {
  hub "$1" | awk 'NR > 1 && $1 ~ /^[0-9a-f]{32}$/ {print $1}'
}
# Registries and relays report the primary's single-field hostname.
# connected <registries|relays> <id>
connected() {
  [ "$(hub "$1" | awk -v id="$2" '$1 == id {print $3}')" = connected ]
}
# version_of <registries|relays> <id>: the version it reports.
version_of() {
  hub "$1" | awk -v id="$2" '$1 == id {print $4}'
}
wait_for 60 eval '[ "$(ids registries | wc -l)" = 2 ] && [ "$(ids relays | wc -l)" = 2 ]' ||
  { hub registries; hub relays; fail "the registries and relays did not enroll"; }
for id in $(ids registries); do
  wait_for 60 connected registries "$id" || { hub registries; fail "registry $id is not connected"; }
done
for id in $(ids relays); do
  wait_for 60 connected relays "$id" || { hub relays; fail "relay $id is not connected"; }
done
hub registries
hub relays
# The shared hostname cannot distinguish r1 from r2.
relay_id() {
  in_hub "cat /var/lib/$1/hub/enrollment.json" | sed -n 's/.*"relay_id": *"\([0-9a-f]*\)".*/\1/p'
}
r1=$(relay_id r1)
r2=$(relay_id r2)
[ -n "$r1" ] && [ -n "$r2" ] || fail "the relays' IDs are not known"

echo "== the hub holds every program at $next =="
for p in vk vk-hub vk-gitlab vk-registry; do
  hub release add "/usr/local/share/fleet/next/$p" --version "$next" --program "$p" >/dev/null
done
hub release list
hub fleet-update plan | tee "$FLEET/plan"
grep -qx "update everything to $next: 7 member(s) behind" "$FLEET/plan" ||
  fail "the plan does not have the hub, two relays, two registries and two nodes behind"
! grep -q blocked "$FLEET/plan" || fail "the update is blocked"
# The relays share a hostname, so the plan orders them by ID.
order=$(awk '$1 == "relay" {print $3}' "$FLEET/plan" | tr -d '()')
[ "$(echo "$order" | wc -l)" = 2 ] || fail "the plan does not list two relays"
if [ "${r1:0:8}" = "$(echo "$order" | head -n 1)" ]; then
  early=r1 late=r2
else
  early=r2 late=r1
fi
early_id=$(relay_id "$early")
late_id=$(relay_id "$late")

# Audit entries are oldest first.
audit() {
  hub audit --limit 5000
}
# updates_issued <program> [<ID>]: count audited updates, optionally for one member.
updates_issued() {
  local log
  log=$(audit) || return 1
  grep -E "issued update to $1 " <<<"$log" | grep -cF -- "${2:-$1}" || true
}
# The hub lists the update holding the fleet first, then the newest others.
state() {
  hub fleet-update list 2>/dev/null | head -n 1 | awk '{print $3}' | tr -d ,
}

echo "== 1. $late offline: the hub and $early update, then everything waits for $late =="
peer_stop "$late"
wait_for 60 eval '! connected relays "$late_id"' || fail "$late is still connected"
id1=$(hub fleet-update start --version "$next")
wait_for 300 eval '[ "$("$VK" exec "$RUN" -- /opt/vk-hub/vk-hub --version | awk "{print \$2}")" = "$next" ]' ||
  fail "the hub's installed binary is not vk-hub $next"
wait_for 120 eval '[ "$(hub update | head -n 1)" = "vk-hub $next" ]' ||
  { hub update || true; fail "the hub does not run vk-hub $next"; }
wait_for 300 eval '[ "$(version_of relays "$early_id")" = "$next" ]' ||
  { hub fleet-update || true; fail "$early was not updated"; }
sleep 20
hub fleet-update | tee "$FLEET/status"
[ "$(state)" = running ] || fail "the fleet update is $(state), not waiting for $late"
grep -q "relay .*(${late_id:0:8}) .* pending" "$FLEET/status" ||
  fail "the fleet update is not waiting for $late"
n=$(updates_issued vk-registry)
[ "$n" = 0 ] || fail "a registry was sent an update while $late was offline"
n=$(updates_issued vk)
[ "$n" = 0 ] || fail "a node was sent an update while $late was offline"

echo "== the hub killed: started again, it carries on waiting =="
hub_kill
wait_for 60 hub nodes >/dev/null 2>&1 || fail "the supervisor did not start the hub again"
sleep 20
[ "$(state)" = running ] || fail "the fleet update is $(state) after the hub restarted"
n=$(updates_issued vk-registry)
[ "$n" = 0 ] || fail "a registry was sent an update after the restart"
n=$(updates_issued vk)
[ "$n" = 0 ] || fail "a node was sent an update after the restart"
n=$(updates_issued vk-gitlab)
[ "$n" = 1 ] || fail "the relays were sent $n updates, not $early's alone"

echo "== abort =="
hub fleet-update abort "${id1:0:8}"
[ "$(state)" = aborted ] || fail "the fleet update is $(state), not aborted"
sleep 10
n=$(updates_issued vk-registry)
[ "$n" = 0 ] || fail "a registry was sent an update after the abort"

echo "== 2. $late back: everything is updated, the hub killed as a registry updates =="
peer_start "$late"
wait_for 60 connected relays "$late_id" || fail "$late did not reconnect"
id2=$(hub fleet-update start --version "$next")
[ "$id2" != "$id1" ] || fail "the second fleet update has the first's ID"
wait_for 300 eval 'hub fleet-update >"$FLEET/status" 2>/dev/null &&
  grep -qE "^ +registry .* updating for" "$FLEET/status"' ||
  { hub fleet-update || true; fail "no registry was being updated"; }
updating=$(grep -E "^ +registry .* updating for" "$FLEET/status" | grep -o '([0-9a-f]\{8\})' | tr -d '()')
hub_kill
# The hub's audit entry confirming the registry update must postdate the kill timestamp.
killed=$(in_hub "date -u +%Y-%m-%dT%H:%M:%SZ")
wait_for 60 hub nodes >/dev/null 2>&1 || fail "the supervisor did not start the hub again"
wait_for 1800 eval '[ "$(state)" = done ]' ||
  { hub fleet-update || true; fail "the fleet update did not finish"; }
hub fleet-update

echo "== every member runs the $next release binary, and each peer was sent one update =="
[ "$(hub update | head -n 1)" = "vk-hub $next" ] || fail "the hub does not run vk-hub $next"
[ "$(in_hub "sha256sum /opt/vk-hub/vk-hub" | awk '{print $1}')" = "$(sha256sum "$NEXT/vk-hub" | awk '{print $1}')" ] ||
  fail "the hub's installed binary is not the release"
for id in $(ids relays); do
  [ "$(version_of relays "$id")" = "$next" ] || fail "relay $id runs $(version_of relays "$id")"
done
for id in $(ids registries); do
  [ "$(version_of registries "$id")" = "$next" ] || fail "registry $id runs $(version_of registries "$id")"
done
for p in g1 g2 r1 r2; do
  bin=vk-registry
  case $p in r*) bin=vk-gitlab ;; esac
  installed=$(in_hub "sha256sum /opt/$p/$bin" | awk '{print $1}')
  [ "$installed" = "$(sha256sum "$NEXT/$bin" | awk '{print $1}')" ] ||
    fail "$p's installed $bin is not the release"
done
next_vk=$(sha256sum "$NEXT/vk" | awk '{print $1}')
for n in a b; do
  id=$(node_id "$n")
  cell_is "$id" VK "$next" || fail "$n reports vk $(node_cell "$id" VK)"
  [ "$(in_node "$n" sha256sum /opt/vk/bin/vk | awk '{print $1}')" = "$next_vk" ] ||
    fail "$n's installed vk is not the release"
done
relays=$(ids relays)
registries=$(ids registries)
nodes="$a $b"
for id in $relays; do
  n=$(updates_issued vk-gitlab "$id")
  [ "$n" = 1 ] || fail "relay $id was sent $n updates, not 1"
done
for id in $registries; do
  n=$(updates_issued vk-registry "$id")
  [ "$n" = 1 ] || fail "registry $id was sent $n updates, not 1"
done
for id in $nodes; do
  n=$(updates_issued vk "$id")
  [ "$n" = 1 ] || fail "node $id was sent $n updates, not 1"
done

echo "== the audit log has them phase by phase =="
audit >"$FLEET/audit"
# at <ERE> [first]: print the last matching audit line number, or the first if requested.
at() {
  local l
  l=$(grep -nE "$1" "$FLEET/audit" | if [ "${2:-}" = first ]; then head -n 1; else tail -n 1; fi |
    cut -d: -f1)
  [ -n "$l" ] || { cat "$FLEET/audit"; fail "the audit log has no line matching: $1"; }
  echo "$l"
}
relays_over=$(at "fleet update to $next: all the GitLab relays run it; updating the registries")
registries_over=$(at "fleet update to $next: all the registries run it; updating the nodes")
# Relays must report the new version before registries start, and registries before nodes.
for id in $relays; do
  [ "$(at "issued update to vk-gitlab .*$id")" -lt "$relays_over" ] &&
    [ "$(at "$id .*fleet update: (verified at|runs) $next")" -lt "$relays_over" ] ||
    { cat "$FLEET/audit"; fail "relay $id was not back before the registries' turn"; }
done
for id in $registries; do
  [ "$(at "issued update to vk-registry .*$id")" -gt "$relays_over" ] &&
    [ "$(at "$id .*fleet update: verified at $next")" -lt "$registries_over" ] ||
    { cat "$FLEET/audit"; fail "registry $id was not updated in its turn"; }
done
[ "$(at "issued update to vk " first)" -gt "$registries_over" ] ||
  { cat "$FLEET/audit"; fail "a node was sent an update before the registries were back"; }
back=$(sed -n "$(at " $updating[0-9a-f]* .*fleet update: verified at $next")p" "$FLEET/audit" |
  awk '{print $1}')
[[ "$back" > "$killed" ]] ||
  { cat "$FLEET/audit"; fail "registry $updating was back at $back, before the hub was killed at $killed"; }
grep -q "fleet update to $next done" "$FLEET/audit" || fail "the audit log does not say it was done"

echo "PASS: updating everything updates the hub, then relays, registries and nodes in turn, waits for an offline relay sending nothing to the next phase across the hub's restart, aborts, then finishes with every member on the release's binary"
