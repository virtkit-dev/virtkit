#!/usr/bin/env bash
# What a hub sees of its nodes, end to end: a hub, a node service, and a node on the test host
# with its KVM (tests/fleet/lib.sh).
#
# 1. Heartbeats keep a node's last-seen time fresh.
# 2. A VM started on the host's node shows up among its workloads, and is gone once stopped.
# 3. A node with no VMs reports none.
# 4. Each node's Usage page charts its CPU, memory and network over the last hour, and the
#    disk under a node service's job storage.
# 5. Once a minute has closed, its 24h range charts the node's usage history.
# 6. The fleet's Utilization page charts both nodes over 24h and ranks them.
# 7. A request for room no node can take waits, and the Utilization page shows it by lane.
# 8. A CI job run on the host's node is listed under the page's job sizing once it ends.
#
# Run:  VK=./dist/vk tests/fleet-monitoring-e2e.sh
# Needs: a `vk` with an embedded kernel/agent and the `vk-hub` beside it, KVM with nesting,
# openssl, curl, and a registry to pull alpine.
set -euo pipefail
HUB_UI=1
. "$(dirname "$0")/fleet/lib.sh"
command -v curl >/dev/null || { echo "need curl, for the hub's web UI"; exit 2; }

echo "== boot a hub, a node service and a node on this host =="
fleet_up n1
node_up n1
fleet_kvm_node
n1=$(node_id n1)
kvm=$(node_id kvm)
wait_for 60 node_is "$n1" connected || fail "n1 did not connect"
wait_for 60 node_is "$kvm" connected || fail "the host's node did not connect"
hub nodes

# `<n>s ago`, in seconds; anything coarser is minutes or more.
seen_secs() {
  local seen
  seen=$(node_cell "$1" "LAST SEEN")
  case $seen in
    *s\ ago) echo "${seen%s ago}" ;;
    *) echo 9999 ;;
  esac
}

echo "== heartbeats keep the last-seen time fresh =="
# A heartbeat every few seconds: over half a minute, the node never goes unseen for long.
for _ in 1 2 3; do
  sleep 10
  for id in "$n1" "$kvm"; do
    secs=$(seen_secs "$id")
    echo "$id last seen ${secs}s ago"
    [ "$secs" -le 15 ] || fail "node $id was last seen ${secs}s ago"
  done
done

echo "== a VM started on the host's node appears among its workloads, and goes =="
WL=$FLEET/workload
counted() { case $(node_cell "$kvm" VMS) in '' | *[!0-9]*) return 1 ;; esac; }
wait_for 60 counted || fail "the host's node has not reported its VMs"
before=$(node_cell "$kvm" VMS)
"$VK" run --detach --inactivity-timeout 0 --state-dir "$WL" \
  docker.io/library/alpine:3.21 -- sleep infinity >"$FLEET/workload.log" 2>&1 ||
  { cat "$FLEET/workload.log"; fail "the workload VM did not boot"; }
listed() { hub workloads --node "$kvm" | grep -F -- "$WL" >/dev/null; }
wait_for 60 listed || { hub workloads; fail "the VM in $WL is not among the host's workloads"; }
hub workloads --node "$kvm"
after=$(node_cell "$kvm" VMS)
[ "$after" = $((before + 1)) ] ||
  fail "the nodes table counts $after VMs on the host, not $((before + 1))"
"$VK" stop "$WL" >/dev/null
wait_for 60 eval '! listed' || fail "the VM in $WL is still listed once stopped"

echo "== a node with no VMs reports none =="
[ "$(node_cell "$n1" VMS)" = 0 ] || fail "n1 reports VMs it does not run"
hub workloads --node "$n1"

echo "== each node's Usage page charts what it reports =="
# charted <query> <id> <pattern>...: node <id>'s Usage page at <query> has every pattern.
charted() {
  local query=$1 id=$2 page p
  shift 2
  page=$(hub_ui "/node/$id?$query") || return 1
  for p in "$@"; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
}
charts=('<figcaption>CPU, ' 'busy <b>' '<figcaption>Memory (GiB)</figcaption>'
  'in use <b>' '<figcaption>Network ' 'received <b>' '<path class="s1" d="M')
for id in "$kvm" "$n1"; do
  extra=()
  # The node service's job storage is on its VM's disk; the test host's may be tmpfs.
  [ "$id" = "$n1" ] && extra=('<figcaption>Disk ' 'read <b>')
  wait_for 60 charted tab=usage "$id" "${charts[@]}" "${extra[@]}" || {
    hub_ui "/node/$id?tab=usage" | grep -o '<figcaption>[^<]*</figcaption>\|<li>.*</li>' || true
    fail "node $id's Usage page charts too little"
  }
  hub_ui "/node/$id?tab=usage" | grep -o '<figcaption>[^<]*</figcaption>' | sed "s/^/$id: /"
done

echo "== the 24h range charts the history once a minute has closed =="
# A minute closes four heartbeats after its end.
history='tab=usage&range=24h'
wait_for 150 charted "$history" "$n1" '<h2>Last 24 hours</h2>' "${charts[@]}" \
  'busiest minute <b>' || {
  hub_ui "/node/$n1?$history" | grep -o '<h2>[^<]*</h2>\|<figcaption>[^<]*</figcaption>\|<li>.*</li>\|<p class="empty">[^<]*' || true
  fail "node $n1's 24h range charts too little"
}
hub_ui "/node/$n1?$history" | grep -o '<figcaption>[^<]*</figcaption>' | sed "s/^/$n1 24h: /"

echo "== the Utilization page sums and ranks both nodes =="
# utilized: the fleet's 24h figures, with a row leading to each node's own.
utilized() {
  local page p
  page=$(hub_ui "/utilization?range=24h") || return 1
  for p in '<span class="k">CPU busy</span><span class="v">' 'online <b>' \
    "href=\"/node/$kvm?tab=usage&amp;range=24h\"" "href=\"/node/$n1?tab=usage&amp;range=24h\""; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
}
wait_for 60 utilized || {
  hub_ui "/utilization?range=24h" | grep -o '<span class="[kv]">[^<]*\|<tr><td><a href="[^"]*"' || true
  fail "the Utilization page does not show both nodes"
}
hub_ui "/utilization?range=24h" | grep -o '<span class="[kv]">[^<]*' | sed 's/<span class="[kv]">//' |
  paste - - | sed 's/^/fleet 24h: /'

echo "== a request for room in a pool no node is in waits, and the page shows it =="
# The key goes in a header file, off the command line.
key=$(hub keys create --name e2e-waits --pool '*' 2>/dev/null) ||
  fail "could not issue an API key"
(umask 077 && printf 'Authorization: Bearer %s\n' "$key" >"$FLEET/key.header")
code=$(curl -sS -o "$FLEET/reservation.json" -w '%{http_code}' --cacert "$FLEET/ca.pem" \
  --connect-to "hub:8443:127.0.0.1:$HUB_PORT" -H @"$FLEET/key.header" \
  -H 'Content-Type: application/json' https://hub:8443/v1/reservations --data \
  '{"request_id": "'"$(openssl rand -hex 16)"'", "lease_secs": 60, "wait_secs": 5,
    "placement": {"pool": "e2e-none", "labels": [], "envelope": {"mem_mib": 64, "cpus": 1, "disk_bytes": 0}}}')
[ "$code" = 503 ] || { cat "$FLEET/reservation.json"; fail "the request was answered $code, not 503"; }
waited() {
  local page p
  page=$(hub_ui /utilization) || return 1
  for p in '<h3>Waiting by lane</h3>' '<tr><td>Other API keys</td>' \
    'runner requests for room <b>' '<figcaption>Placement waits per minute (job-min)</figcaption>'; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
}
wait_for 30 waited || {
  hub_ui /utilization | grep -o '<h3>[^<]*</h3>\|<figcaption>[^<]*</figcaption>\|<li>.*</li>\|<tr><td>.*</tr>' || true
  fail "the Utilization page does not show the request's wait"
}
hub_ui /utilization | grep -o '<h3>Waiting by lane</h3>.*' | sed 's#</table>.*##; s/<[^>]*>/ /g; s/  */ /g'

echo "== a CI job run on the host's node is listed under job sizing once it ends =="
# Journaled as the node journals a placed job, and run by its driver as the node runs it.
job=$(printf '%032x' 4242)
jdir=$FLEET/kvm/journal/$job
mkdir -p "$jdir"
chmod 700 "$FLEET/kvm/journal" "$jdir"
cat >"$jdir/start.json" <<EOF
{"job": "$job", "envelope": {"mem_mib": 512, "cpus": 1, "disk_bytes": 0},
 "spec": {"kind": "gitlab_ci",
  "server_url": "https://gitlab.example.com",
  "job": {"id": 4242, "name": "e2e-sizing", "stage": "test", "pipeline_id": 1, "project_id": 12,
          "project_name": "web", "project_path": "acme/web", "namespace_id": 1,
          "root_namespace_id": 1, "user_id": 1, "runner_id": 1},
  "token": "glcbt-64_e2etoken",
  "timeout_secs": 600,
  "sources": {"repo_url": "https://gitlab.example.com/acme/web.git", "object_format": "sha1",
              "ref": "main", "ref_type": "branch", "sha": "$(printf '%040d' 0)",
              "before_sha": "$(printf '%040d' 0)", "depth": 0, "protected": false,
              "allow_fetch": false},
  "image": {"name": "docker.io/library/alpine:3.21"},
  "variables": [
    {"key": "GIT_STRATEGY", "value": "none", "public": true, "file": false, "masked": false, "raw": false}
  ],
  "steps": [
    {"name": "script", "script": ["sleep 30"], "timeout_secs": 600, "when": "on_success", "allow_failure": false}
  ],
  "trace": {"sections": true, "limit_bytes": 1048576}}}
EOF
printf '{"gitlab_id": 4242, "slot": 0, "project_slot": 0, "project_id": 12}' >"$jdir/meta.json"
printf '{"id": 4242, "job_info": {"name": "e2e-sizing", "project_id": 12, "project_full_path": "acme/web"}}' \
  >"$jdir/job_response.json"
VIRTKIT_CONFIG=$FLEET/kvm/config.toml "$KVM_VK" node job "$jdir" >"$jdir/driver.log" 2>&1 &
driver=$!
running() { hub workloads --node "$kvm" | grep -F -- e2e-sizing >/dev/null; }
wait_for 120 running || {
  cat "$jdir/driver.log"
  hub workloads
  fail "the CI job is not among the host's workloads"
}
hub workloads --node "$kvm"
wait "$driver" || { cat "$jdir/driver.log"; fail "the CI job's driver failed"; }
# sized: the 7d page lists the job's class: one job, measured.
sized() {
  hub_ui "/utilization?range=7d" | grep -qF -- \
    '<tr><td>acme/web</td><td>e2e-sizing</td><td class="num">1</td><td class="num">1</td>'
}
# Its minute closes four heartbeats after its end.
wait_for 150 sized || {
  hub_ui "/utilization?range=7d" | grep -o '<h2>Job sizing.*' | sed 's#</section>.*##' || true
  fail "the Utilization page does not list the CI job"
}
hub_ui "/utilization?range=7d" | grep -o '<h2>Job sizing.*' |
  sed 's#</table>.*##; s/<[^>]*>/ /g; s/  */ /g'

echo "PASS: heartbeats, workloads, usage, its history, placement waits and job sizing reach the hub"
