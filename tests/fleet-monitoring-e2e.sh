#!/usr/bin/env bash
# What a hub sees of its nodes, end to end: a hub, a node service, and a node on the test host
# with its KVM (tests/fleet/lib.sh).
#
# 1. Heartbeats keep a node's last-seen time fresh.
# 2. A VM started on the host's node shows up among its workloads, and is gone once stopped.
# 3. A node with no VMs reports none.
# 4. Each node's Usage page charts its CPU, memory and network over the last hour, and the
#    disk under a node service's job storage.
#    Administration → Hub and the GitLab relay page chart their respective hosts.
# 5. Once a minute has closed, its 24h range charts the node's usage history.
# 6. The Fleet dashboard charts both nodes over 24h and ranks them, and switches between its
#    Compute and Storage views over the same range. Its Hub view shows the hub's health over
#    the last hour and, from its usage history, 24h.
# 7. The Fleet dashboard shows waits by lane when no node can take a request. The Relays view
#    charts relay load and waiting requests over 1h and 24h. Its live tiles count the runner
#    whose token GitLab refused.
# 8. A CI job run on the host's node is listed under the page's job sizing once it ends.
# 9. Only a metrics-scoped key can scrape both nodes, the relay's host and load, placement
#    waits and hub health. The Fleet dashboard links to the Grafana dashboard.
# 10. Prometheus evaluates the downloaded dashboard's pool and node variables and every panel
#     query for all nodes, one pool and one node. Relay queries use the enrolled relay's ID.
#
# Set VK_TESTKIT to an existing vk-testkit binary for the fake GitLab. By default the test
# builds it with `./dev.sh build -p vk-testkit`.
#
# Run:  VK=./dist/vk tests/fleet-monitoring-e2e.sh
# Needs: `vk` with an embedded kernel and agent, `vk-hub` and `vk-gitlab` beside it, nested KVM,
# openssl, curl, jq, and a registry to pull alpine and prom/prometheus; promtool, if on PATH,
# checks the metrics.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
HUB_UI=1
FLEET_PROMETHEUS=1
. "$(dirname "$0")/fleet/lib.sh"
command -v curl >/dev/null || { echo "need curl, for the hub's web UI"; exit 2; }
command -v jq >/dev/null || { echo "need jq, for the Grafana dashboard's queries"; exit 2; }
# Build the helper after the fleet library checks the host prerequisites.
if [ -z "${VK_TESTKIT:-}" ]; then
  # CI supplies VK as an artifact path; dev.sh locates vk through PATH.
  bin=$(mktemp -d)
  ln -s "$VK" "$bin/vk"
  PATH="$bin:$PATH" "$here/dev.sh" build -p vk-testkit ||
    { rm -rf "$bin"; fail "building vk-testkit (./dev.sh build -p vk-testkit)"; }
  rm -rf "$bin"
  VK_TESTKIT=$here/target/x86_64-unknown-linux-musl/debug/vk-testkit
fi
[ -x "$VK_TESTKIT" ] || fail "no vk-testkit at $VK_TESTKIT"

echo "== boot a hub, a node service and a node on this host =="
fleet_up n1
node_up n1
fleet_kvm_node
n1=$(node_id n1)
kvm=$(node_id kvm)
wait_for 60 node_is "$n1" connected || fail "n1 did not connect"
wait_for 60 node_is "$kvm" connected || fail "the host's node did not connect"
hub nodes
# Approve the relay's GitLab and map its runner to an empty pool so requests wait on the hub.
fleet_fake_gitlab "$VK_TESTKIT"
fleet_relay "$GITLAB_URL"
relay_up() { hub relays | grep "^$RELAY_ID .*connected" >/dev/null; }
wait_for 60 relay_up || { hub relays; fail "the relay did not connect"; }
hub gitlabs add e2e "$GITLAB_URL" >/dev/null || fail "could not approve the relay's GitLab"
digest=$(hub capacity-policy show 2>&1 >/dev/null | sed -n 's/^Policy digest: //p')
"$VK" exec "$RUN" -- sh -c "printf '%s' '{\"version\": 2, \"lanes\": [
  {\"runner\": {\"gitlab\": \"e2e\", \"id\": 7}, \"pools\": [\"e2e-relay\"]},
  {\"default\": true}]}' >/tmp/policy.json"
hub capacity-policy set /tmp/policy.json --expected "$digest" >/dev/null ||
  fail "could not map the relay's runner to a lane"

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
charts=('<figcaption>Host CPU (%)</figcaption>' 'CPU busy <b>' '<figcaption>Host memory ('
  'Used <b>' '<figcaption>Network traffic · ' 'Received <b>' '<path class="s1" d="M')
for id in "$kvm" "$n1"; do
  extra=()
  # The node service's job storage is on its VM's disk; the test host's may be tmpfs.
  [ "$id" = "$n1" ] && extra=('<figcaption>Disk I/O · ' 'Read <b>')
  wait_for 60 charted tab=usage "$id" "${charts[@]}" "${extra[@]}" || {
    hub_ui "/node/$id?tab=usage" | grep -o '<figcaption>[^<]*</figcaption>\|<li>.*</li>' || true
    fail "node $id's Usage page charts too little"
  }
  hub_ui "/node/$id?tab=usage" | grep -o '<figcaption>[^<]*</figcaption>' | sed "s/^/$id: /"
done

echo "== the hub's page charts its own host =="
# hub_charted: the hub's page charts its host's CPU and memory.
hub_charted() {
  local page p
  page=$(hub_ui /hub) || return 1
  for p in '<figcaption>Host CPU (%)</figcaption>' 'CPU busy <b>' '<figcaption>Host memory (' 'Used <b>'; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
}
wait_for 60 hub_charted || {
  hub_ui /hub | grep -o '<figcaption>[^<]*</figcaption>\|<p class="empty">[^<]*' || true
  fail "the hub's page does not chart its own host"
}
hub_ui /hub | grep -o '<figcaption>[^<]*</figcaption>' | sed 's/^/hub: /'

echo "== a GitLab relay's page charts its host =="
relay_charts=('<figcaption>Host CPU (%)</figcaption>' 'CPU busy <b>' '<figcaption>Host memory (' 'Used <b>')
# The relay samples only device-backed NICs on the test host.
if compgen -G '/sys/class/net/*/device' >/dev/null; then
  relay_charts+=('<figcaption>Network traffic · ' 'Received <b>')
fi
relay_charted() {
  local page p
  page=$(hub_ui "/relay/$RELAY_ID") || return 1
  for p in "${relay_charts[@]}"; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
}
wait_for 60 relay_charted || {
  hub_ui "/relay/$RELAY_ID" | grep -o '<figcaption>[^<]*</figcaption>\|<p class="empty">[^<]*' || true
  fail "the relay's page does not chart its host"
}
hub_ui "/relay/$RELAY_ID" | grep -o '<figcaption>[^<]*</figcaption>' | sed 's/^/relay: /'
hub_ui /gitlab | grep -qF "<a href=\"/relay/$RELAY_ID\">Usage</a>" ||
  fail "the relays list does not link the relay's page"

echo "== the 24h range charts the history once a minute has closed =="

# A minute closes four heartbeats after its end.
history='tab=usage&range=24h'
history_charts=('<figcaption>Host CPU (%)</figcaption>' 'Mean busy <b>' 'Busiest 1-min mean <b>'
  '<figcaption>Host memory (' 'Mean used <b>' '<figcaption>Network traffic · ' 'Mean received <b>'
  '<path class="s1" d="M')
wait_for 150 charted "$history" "$n1" '<h2>Last 24 hours</h2>' "${history_charts[@]}" || {
  hub_ui "/node/$n1?$history" | grep -o '<h2>[^<]*</h2>\|<figcaption>[^<]*</figcaption>\|<li>.*</li>\|<p class="empty">[^<]*' || true
  fail "node $n1's 24h range charts too little"
}
hub_ui "/node/$n1?$history" | grep -o '<figcaption>[^<]*</figcaption>' | sed "s/^/$n1 24h: /"

echo "== the Fleet dashboard sums and ranks both nodes =="
# utilized: the fleet's 24h figures, with a row leading to each node's own.
utilized() {
  local page p
  page=$(hub_ui "/dashboard?range=24h") || return 1
  for p in '<span class="k">Fleet CPU busy · range mean</span><span class="v">' 'Online cores <b>' \
    "href=\"/node/$kvm?tab=usage&amp;range=24h\"" "href=\"/node/$n1?tab=usage&amp;range=24h\"" \
    '<a href="/dashboard?range=24h" aria-current="page">Compute</a>' \
    '<a href="/dashboard?view=storage&amp;range=24h">Storage</a>'; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
}
wait_for 60 utilized || {
  hub_ui "/dashboard?range=24h" | grep -o '<span class="[kv]">[^<]*\|<tr><td><a href="[^"]*"' || true
  fail "the Fleet dashboard does not show both nodes"
}
hub_ui "/dashboard?range=24h" | grep -o '<span class="[kv]">[^<]*' | sed 's/<span class="[kv]">//' |
  paste - - | sed 's/^/fleet 24h: /'
page=$(hub_ui "/dashboard?view=storage&range=24h") || fail "the Storage dashboard does not load"
grep -qF '<a href="/dashboard?view=storage&amp;range=24h" aria-current="page">Storage</a>' <<<"$page" ||
  fail "the Fleet dashboard does not switch to its Storage view over the same range"

echo "== the Fleet dashboard's Hub view shows the hub's health =="
# hub_viewed <range>: the Hub view's tiles and charts over <range>, its sessions those of the
# two nodes.
hub_viewed() {
  local page p
  local here="/dashboard?view=hub&amp;range=$1"
  [ "$1" != 1h ] || here=/dashboard?view=hub
  page=$(hub_ui "/dashboard?view=hub&range=$1") || return 1
  grep -q '<span class="k">Hub process CPU</span><span class="v">[0-9.]* cores</span>' <<<"$page" || return 1
  grep -q '<span class="k">Hub process memory</span><span class="v">[0-9.]* [KMG]iB resident</span>' <<<"$page" || return 1
  grep -q '<span class="k">Hub limit nearest capacity</span><span class="v">[0-9]* of [0-9]* in use</span>' <<<"$page" || return 1
  for p in "<a href=\"$here\" aria-current=\"page\">Hub</a>" \
    '<figcaption>CPU used by the hub process (cores)</figcaption>' 'Mean cores used <b>' \
    '<figcaption>Hub process resident memory (' '<figcaption>Hub state filesystem headroom (' \
    '<figcaption>Hub database and history size (' 'Hub database · interval mean <b>' \
    '<figcaption>Connected peers by type</figcaption>' 'Peak connected nodes <b>2</b>' \
    '<figcaption>API request rate (requests/min)</figcaption>' \
    '<figcaption>Scheduler pass duration (ms)</figcaption>' '<figcaption>History recording delay (' \
    '<figcaption>Host CPU (%)</figcaption>'; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
}
for range in 1h 24h; do
  wait_for 150 hub_viewed "$range" || {
    hub_ui "/dashboard?view=hub&range=$range" | grep -o '<span class="[kvs]">[^<]*\|<figcaption>[^<]*</figcaption>\|<li>.*</li>\|<p class="empty">[^<]*' || true
    fail "the Hub view over $range does not show the hub's health"
  }
done
hub_ui "/dashboard?view=hub" | grep -o '<span class="[kv]">[^<]*' | sed 's/<span class="[kv]">//' |
  paste - - | sed 's/^/hub: /'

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
  page=$(hub_ui /dashboard) || return 1
  for p in '<h3>Placement waits by lane</h3>' '<tr><td>Other API keys</td>' \
    '<span class="k">Runner requests for room</span><span class="v">' \
    '<figcaption>How long did runner requests wait for room? ('; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
}
wait_for 30 waited || {
  hub_ui /dashboard | grep -o '<h3>[^<]*</h3>\|<figcaption>[^<]*</figcaption>\|<li>.*</li>\|<tr><td>.*</tr>' || true
  fail "the Fleet dashboard does not show the request's wait"
}
hub_ui /dashboard | grep -o '<h3>Placement waits by lane</h3>.*' | sed 's#</table>.*##; s/<[^>]*>/ /g; s/  */ /g'

echo "== the Fleet dashboard's Relays view shows the relay's load and its waits =="
# relays_viewed <range>: the Relays view's tiles and the relay's charts over <range>.
relays_viewed() {
  local page p
  local here="/dashboard?view=relays&amp;range=$1"
  [ "$1" != 1h ] || here=/dashboard?view=relays
  page=$(hub_ui "/dashboard?view=relays&range=$1") || return 1
  grep -q '<span class="k">Oldest active placement wait</span><span class="v">[^<]*[0-9] [smh][^<]*</span><span class="s">[^·]* · [12] requests\? and 0 queued jobs waiting' <<<"$page" ||
    return 1
  for p in "<a href=\"$here\" aria-current=\"page\">Relays</a>" \
    '<span class="k">Relays reporting now</span><span class="v">1 of 1</span>' \
    '<span class="k">GitLab jobs held by relays</span><span class="v">0 of 3 slots</span>' \
    '<span class="k">Job requests in progress now</span><span class="v">0 of 4 request slots</span>' \
    '<span class="k">Runners reporting failures</span><span class="v">1 affected</span><span class="s">0 unhealthy · 1 token rejected' \
    "<h3><a href=\"/relay/$RELAY_ID\">" '<figcaption>GitLab jobs held by this relay</figcaption>' 'Configured job slots <b>3</b>' \
    '<figcaption>Job requests in progress</figcaption>' 'Configured request slots <b>4</b>' \
    '<figcaption>Peak work waiting for placement</figcaption>' '<figcaption>Oldest active wait observed ('; do
    grep -qF -- "$p" <<<"$page" || return 1
  done
  grep -q 'Runner requests <b>[1-9]' <<<"$page"
}
for range in 1h 24h; do
  wait_for 150 relays_viewed "$range" || {
    hub_ui "/dashboard?view=relays&range=$range" | grep -o '<span class="[kvs]">[^<]*\|<figcaption>[^<]*</figcaption>\|<li>.*</li>\|<p class="empty">[^<]*' || true
    hub relays show "$RELAY_ID" || true
    fail "the Relays view over $range does not show the relay's load"
  }
done
hub_ui "/dashboard?view=relays" | grep -o '<span class="[kvs]">[^<]*' | sed 's/<span class="[kvs]">//' |
  paste - - - | sed 's/^/relays: /'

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
  hub_ui "/dashboard?range=7d" | grep -qF -- \
    '<tr><td>acme/web</td><td>e2e-sizing</td><td class="num">1</td><td class="num">1</td>'
}
# Its minute closes four heartbeats after its end.
wait_for 150 sized || {
  hub_ui "/dashboard?range=7d" | grep -o '<summary>Job sizing.*' | sed 's#</section>.*##' || true
  fail "the Fleet dashboard does not list the CI job"
}
hub_ui "/dashboard?range=7d" | grep -o '<summary>Job sizing.*' |
  sed 's#</table>.*##; s/<[^>]*>/ /g; s/  */ /g'

echo "== Prometheus scrapes both nodes' metrics with a key of scope metrics =="
mkey=$(hub keys create --name e2e-metrics --scope metrics 2>/dev/null) ||
  fail "could not issue a metrics key"
(umask 077 && printf 'Authorization: Bearer %s\n' "$mkey" >"$FLEET/metrics.header")
# scrape [<header file>]: the status of GET /v1/metrics, its body in $FLEET/metrics.txt and its
# headers in $FLEET/metrics.head.
scrape() {
  curl -sS -o "$FLEET/metrics.txt" -D "$FLEET/metrics.head" -w '%{http_code}' \
    --cacert "$FLEET/ca.pem" --connect-to "hub:8443:127.0.0.1:$HUB_PORT" \
    ${1:+-H @"$1"} https://hub:8443/v1/metrics
}
[ "$(scrape)" = 401 ] || fail "metrics were answered without a key"
[ "$(scrape "$FLEET/key.header")" = 403 ] || fail "metrics were answered to a key without the scope"
[ "$(scrape "$FLEET/metrics.header")" = 200 ] || { cat "$FLEET/metrics.txt"; fail "metrics refused"; }
grep -qi '^content-type: text/plain; version=0.0.4' "$FLEET/metrics.head" ||
  { cat "$FLEET/metrics.head"; fail "metrics are not in the text format"; }
if command -v promtool >/dev/null; then
  promtool check metrics <"$FLEET/metrics.txt" || fail "promtool finds the metrics malformed"
fi
# value <series>: the value of the series named so, whole, in the last scrape.
value() { awk -v s="$1" 'index($0, s " ") == 1 { print $NF }' "$FLEET/metrics.txt"; }
for id in "$n1" "$kvm"; do
  for s in "vk_node_up{node=\"$id\"}" "vk_node_usage_reporting{node=\"$id\"}"; do
    [ "$(value "$s")" = 1 ] || { grep -F "node=\"$id\"" "$FLEET/metrics.txt"; fail "$s is not 1"; }
  done
  for s in "vk_node_cpu_seconds_total{node=\"$id\",mode=\"user\"}" \
    "vk_node_memory_available_bytes{node=\"$id\"}" "vk_node_cpus{node=\"$id\"}"; do
    [ -n "$(value "$s")" ] || { grep -F "node=\"$id\"" "$FLEET/metrics.txt"; fail "no $s"; }
  done
  grep -q "^vk_node_info{node=\"$id\",hostname=\"[^\"]*\"} 1\$" "$FLEET/metrics.txt" ||
    fail "node $id has no vk_node_info"
done
own='component="hub",id="hub"'
for s in "vk_host_up{$own} 1" "vk_host_usage_reporting{$own} 1" "vk_host_cpus{$own} " \
  "vk_host_cpu_seconds_total{$own,mode=\"user\"} " "vk_host_memory_available_bytes{$own} "; do
  grep -qF -- "$s" "$FLEET/metrics.txt" || { grep -F "$own" "$FLEET/metrics.txt"; fail "no $s in the metrics"; }
done
relay="component=\"relay\",id=\"$RELAY_ID\""
for s in "vk_host_up{$relay} 1" "vk_host_usage_reporting{$relay} 1" "vk_host_cpus{$relay} " \
  "vk_host_cpu_seconds_total{$relay,mode=\"user\"} " "vk_host_memory_available_bytes{$relay} "; do
  grep -qF -- "$s" "$FLEET/metrics.txt" || { grep -F "$relay" "$FLEET/metrics.txt"; fail "no $s in the metrics"; }
done
# The relay is waiting for room and one runner's token was refused.
relay="id=\"$RELAY_ID\""
for s in "vk_relay_jobs_unsettled{$relay} 0" "vk_relay_jobs_limit{$relay} 3" \
  "vk_relay_job_requests_open{$relay} 0" "vk_relay_job_requests_limit{$relay} 4" \
  "vk_relay_hub_waiting{$relay,work=\"job\"} 0" "vk_relay_runners{$relay,state=\"token_refused\"} 1"; do
  grep -qF -- "$s" "$FLEET/metrics.txt" || { grep '^vk_relay_' "$FLEET/metrics.txt"; fail "no $s in the metrics"; }
done
[ "$(value "vk_relay_hub_waiting{$relay,work=\"request\"}")" -ge 1 ] ||
  { grep '^vk_relay_' "$FLEET/metrics.txt"; fail "the relay's waiting requests are not counted"; }
[ "$(value "vk_relay_hub_oldest_wait_seconds{$relay}")" -ge 1 ] ||
  { grep '^vk_relay_' "$FLEET/metrics.txt"; fail "the relay's oldest wait is not counted"; }
# Check the hub's process and files, two node sessions, permit pools, history writer and
# completed API requests. This scrape is counted after its response is built.
for s in "vk_hub_process_cpu_seconds_total " "vk_hub_process_resident_memory_bytes " \
  'vk_hub_database_size_bytes{database="state"} ' 'vk_hub_database_size_bytes{database="history"} ' \
  "vk_hub_state_filesystem_free_bytes " 'vk_hub_sessions{kind="node"} 2' \
  'vk_hub_permits_limit{pool="client_requests"} ' 'vk_hub_permits_refused_total{pool="pre_auth"} ' \
  'vk_hub_api_request_duration_seconds_bucket{route="metrics",le="+Inf"} ' \
  'vk_hub_api_server_errors_total{route="reservations"} ' 'vk_hub_scheduler_pass_duration_seconds_count ' \
  "vk_hub_history_write_lag_seconds " "vk_hub_history_queued_minutes " "vk_hub_history_dropped_minutes_total 0"; do
  grep -qF -- "$s" "$FLEET/metrics.txt" || { grep '^vk_hub_' "$FLEET/metrics.txt"; fail "no $s in the metrics"; }
done
# The reservation waited for a node, so it counts as a long poll.
[ "$(value 'vk_hub_api_request_duration_seconds_count{route="long_poll"}')" -ge 1 ] ||
  fail "the reservation request is not counted as a long poll"
[ "$(value 'vk_hub_api_server_errors_total{route="long_poll"}')" -ge 1 ] ||
  fail "the reservation answered 503 is not counted as a server error"
[ "$(value 'vk_hub_scheduler_pass_duration_seconds_count')" -ge 1 ] || fail "no placement pass is counted"
grep -q '^vk_node_disk_read_bytes_total{node="'"$n1"'",device="[0-9]*:[0-9]*"} ' "$FLEET/metrics.txt" ||
  fail "n1's job storage has no disk counters"
grep -q '^vk_placement_wait_seconds_total{lane="[^"]*",scope="[a-z]*",pools="[^"]*",work="request",reason="[a-z_]*"} [1-9]' \
  "$FLEET/metrics.txt" || { grep '^vk_placement' "$FLEET/metrics.txt"; fail "the request's wait is not counted"; }
grep -q '^vk_placement_wait_duration_seconds_bucket{.*,work="request",le="+Inf"} [1-9]' \
  "$FLEET/metrics.txt" || fail "the request's ended wait is not in the histogram"
user=$(value "vk_node_cpu_seconds_total{node=\"$kvm\",mode=\"user\"}")
grown() {
  scrape "$FLEET/metrics.header" >/dev/null &&
    awk -v a="$user" -v b="$(value "vk_node_cpu_seconds_total{node=\"$kvm\",mode=\"user\"}")" \
      'BEGIN { exit !(b > a) }'
}
wait_for 30 grown || fail "the host's CPU time did not grow from scrape to scrape"
grep -c '^vk_' "$FLEET/metrics.txt" | sed 's/$/ series/'
page=$(hub_ui /dashboard) && grep -qF 'href="/dashboard/grafana-dashboard.json" download' <<<"$page" ||
  fail "the Fleet dashboard does not offer the Grafana dashboard"
dashboard=$(hub_ui /dashboard/grafana-dashboard.json) &&
  grep -qF '"uid": "vk-hub-fleet"' <<<"$dashboard" || fail "the Grafana dashboard does not download"

echo "== a Prometheus scrapes the hub and evaluates the Grafana dashboard =="
hub nodes pools "$n1" e2e-mon >/dev/null || fail "could not put n1 in a pool"
(umask 022 && printf '%s' "$mkey" >"$FLEET/prometheus/key")
ctl prometheus start
# The image declares USER nobody and ships BusyBox's setpriv, which cannot switch users.
prom_uid() { "$VK" exec "$RUN" --service prometheus -- sh -c \
  'awk "/^Uid:/ { print \$2 }" /proc/$(pidof prometheus)/status' </dev/null; }
wait_for 60 prom_uid >/dev/null || fail "Prometheus did not start"
uid=$(prom_uid)
[ "$uid" = 65534 ] || fail "Prometheus runs as uid $uid, not nobody"
# prom <path> [<query>]: Prometheus' JSON answer at /api/v1/<path>, the query posted.
prom() {
  "$VK" exec "$RUN" --service prometheus -- wget -qO- \
    ${2+--post-data "query=$(jq -rn --arg q "$2" '$q | @uri')"} \
    "http://127.0.0.1:9090/api/v1/$1" </dev/null
}
# result <query>: its instant result; fails on an error.
result() {
  local r
  r=$(prom query "$1") && jq -e '.status == "success"' >/dev/null <<<"$r" &&
    jq -c '.data.result' <<<"$r"
}
# Wait for all three targets to have two samples per node for rates and one for the pool.
ready() {
  [ "$(result 'count(count by (node, job, cluster) (rate(vk_node_cpu_seconds_total[1m])))' |
    jq -r '.[0].value[1]')" = 6 ] &&
    [ "$(result 'vk_node_pool{pool="e2e-mon"}' | jq length)" = 3 ]
}
wait_for 120 ready || { "$VK" exec "$RUN" -- tail -n 20 /run/vk/services/prometheus/log;
  prom query up || true; fail "Prometheus has no rates of both nodes, or not n1's pool"; }
var() { jq -r --arg v "$1" ".templating.list[] | select(.name == \$v) | .$2" <<<"$dashboard"; }
# Substitute the selected job and instance in a dashboard query.
targeted() { local q=${1//\$job/$job}; printf '%s' "${q//\$instance/$instance}"; }
# List the values of a dashboard variable defined by label_values(<selector>, <label>).
label_var() {
  local def
  def=$(var "$1" query.query)
  [[ $def =~ ^label_values\((.+),\ ([a-z_]+)\)$ ]] || fail "unexpected $1 variable: $def"
  prom "label/${BASH_REMATCH[2]}/values?match[]=$(targeted "${BASH_REMATCH[1]}" | jq -sRr @uri)" |
    jq -r '.data[]'
}
# Use Grafana's defaults, the first scrape job and its first instance.
job= instance=
jobs=$(label_var job)
[ "$jobs" = "$(printf '%s\n' vk-hub vk-hub-again)" ] ||
  fail "the dashboard's job variable lists [$jobs], not both scrape jobs"
job=vk-hub
instance=$(label_var instance)
[ "$instance" = hub:8443 ] || fail "the dashboard's instance variable lists [$instance], not hub:8443"
pools=$(label_var pool)
grep -qx e2e-mon <<<"$pools" || fail "the dashboard's pool variable lists [$pools], not e2e-mon"
# node_var <pool>: the node IDs the node variable lists for <pool>, as Grafana takes them with
# the variable's regex. jq drops an empty match, which a regex of lookaheads alone is.
node_var() {
  local q
  q=$(targeted "$(var node query.query | sed 's/^query_result(\(.*\))$/\1/')")
  result "${q//\$pool/$1}" | jq -r --arg re "$(var node regex | sed 's|^/||; s|/$||')" \
    '.[].metric | "{hostname=\"\(.hostname)\", node=\"\(.node)\"} 1" |
      capture($re + ".*") | .value' | sort
}
[ "$(node_var '.*')" = "$(printf '%s\n' "$n1" "$kvm" | sort)" ] ||
  fail "the dashboard's node variable lists [$(node_var '.*')], not both nodes"
[ "$(node_var e2e-mon)" = "$n1" ] ||
  fail "the dashboard's node variable lists [$(node_var e2e-mon)] for pool e2e-mon, not n1"
# Relay panel queries use the ID from Grafana's relay variable.
relay_var() {
  local q
  q=$(targeted "$(var relay query.query | sed 's/^query_result(\(.*\))$/\1/')")
  result "$q" | jq -r --arg re "$(var relay regex | sed 's|^/||; s|/$||')" \
    '.[].metric | "{hostname=\"\(.hostname)\", id=\"\(.id)\"} 1" | capture($re + ".*") | .value' |
    sort
}
relays=$(relay_var)
[ "$relays" = "$RELAY_ID" ] || fail "the dashboard's relay variable lists [$relays], not $RELAY_ID"
# Every panel's query, over all nodes, pool e2e-mon (n1 alone) and n1, whose job storage has a
# disk: each answers, and those of node metrics with series. Placement waits, admission budgets
# and link speeds may have none. This fleet has no registry. tests/registry-hub-e2e.sh
# checks registry series. Check the node count in each selection.
# need_series: the query in $q has series in $got.
need_series() { [ "$(jq length <<<"$got")" -gt 0 ] || fail "no series for the dashboard's query: $q"; }
exprs=$(jq -c '[.. | .expr? // empty]' <<<"$dashboard")
[ "$(jq length <<<"$exprs")" -gt 0 ] || fail "the dashboard has no queries"
counted=0 checked=0
while IFS= read -r expr; do
  expr=$(jq -r . <<<"$expr")
  for vars in ".*|.*|2" "e2e-mon|.*|1" ".*|$n1|1"; do
    IFS='|' read -r p n nodes <<<"$vars"
    q=$(targeted "${expr//\$__rate_interval/1m}")
    q=${q//\$pool/$p}
    q=${q//\$node/$n}
    q=${q//\$registry/.*}
    q=${q//\$relay/$relays}
    got=$(result "$q") || fail "Prometheus refuses the dashboard's query: $q"
    # The hub's own series all answer but its memory limit, which needs a cgroup limit. The
    # relay's CPU and memory answer; its state disk may be on tmpfs, its NICs without a speed.
    case $q in *vk_hub_process_memory_limit_bytes*) ;;
      *'component="hub"'* | *vk_hub_*) need_series ;;
      *vk_host_cpu_seconds_total*'component="relay"'* | *vk_host_memory_*'component="relay"'*)
        need_series ;;
      *vk_relay_*) need_series ;;
      *vk_placement_* | *admission_*_budget* | *_speed_* | *vk_host_* | *vk_registry_*) ;;
      *) need_series ;;
    esac
    # Both scrape jobs report each node. Enrolled and online counts must count it once.
    case $q in count\(\(vk_node_info* | sum\(\(vk_node_up\{*)
      [ "$(jq -r '.[0].value[1]' <<<"$got")" = "$nodes" ] ||
        fail "the dashboard counts $got nodes, not $nodes: $q"
      counted=$((counted + 1)) ;;
    esac
    # An unknown scrape job must give an empty panel.
    other=${q//job=\"$job\"/job=\"no-such-job\"}
    [ "$(result "$other")" = "[]" ] || fail "the dashboard's query reads other scrape jobs: $q"
    # Two targets sharing a job and instance must not break a join.
    other=${q//job=\"$job\"/job=\"vk-hub-again\"}
    result "$other" >/dev/null || fail "Prometheus refuses the query over two targets: $other"
    checked=$((checked + 1))
  done
done < <(jq -c '.[]' <<<"$exprs")
[ "$counted" -gt 0 ] || fail "the dashboard has no node count"
echo "$checked dashboard queries answered"

# Only the selected job sees the hostname change and the node go offline.
# The jobs also report different running job counts and mean scheduler pass durations.
# panel <prefix>: the dashboard's first query starting with <prefix>, for all pools and nodes.
panel() {
  local q
  q=$(jq -r --arg p "$1" '[.. | .expr? // empty | select(startswith($p))][0] // empty' \
    <<<"$dashboard")
  [ -n "$q" ] || fail "the dashboard has no query starting $1"
  q=$(targeted "${q//\$__rate_interval/3m}")
  q=${q//\$pool/.*}
  printf '%s' "${q//\$node/.*}"
}
online=$(panel 'sum((vk_node_up{')
running=$(panel '(vk_node_jobs_running{')
pass=$(panel 'rate(vk_hub_scheduler_pass_duration_seconds_sum{')
jq -n --arg online "$online" --arg running "$running" --arg pass "$pass" '
  def at($job): "job=\"\($job)\",instance=\"hub:8443\"";
  def s($name; $labels; $job; $values): {series: "\($name){\($labels)\(at($job))}", values: $values};
  {rule_files: [], evaluation_interval: "1m", tests: [{interval: "1m",
    input_series: [
      s("vk_node_info"; "node=\"n\",hostname=\"old\","; "vk-hub"; "1 1 stale"),
      s("vk_node_info"; "node=\"n\",hostname=\"new\","; "vk-hub"; "_ _ 1 1"),
      s("vk_node_info"; "node=\"n\",hostname=\"old\","; "vk-hub-again"; "1 1 1 1"),
      s("vk_node_pool"; "node=\"n\",pool=\"p\","; "vk-hub"; "1 1 1 1"),
      s("vk_node_pool"; "node=\"n\",pool=\"p\","; "vk-hub-again"; "1 1 1 1"),
      s("vk_node_up"; "node=\"n\","; "vk-hub"; "1 1 0 0"),
      s("vk_node_up"; "node=\"n\","; "vk-hub-again"; "1 1 1 1"),
      s("vk_node_jobs_running"; "node=\"n\","; "vk-hub"; "2 2 2 2"),
      s("vk_node_jobs_running"; "node=\"n\","; "vk-hub-again"; "3 3 3 3"),
      s("vk_hub_scheduler_pass_duration_seconds_sum"; ""; "vk-hub"; "0 10 20 30"),
      s("vk_hub_scheduler_pass_duration_seconds_count"; ""; "vk-hub"; "0 1 2 3"),
      s("vk_hub_scheduler_pass_duration_seconds_sum"; ""; "vk-hub-again"; "0 10 20 30"),
      s("vk_hub_scheduler_pass_duration_seconds_count"; ""; "vk-hub-again"; "0 100 200 300")],
    promql_expr_test: [
      {expr: $online, eval_time: "3m", exp_samples: [{labels: "{}", value: 0}]},
      {expr: $running, eval_time: "3m", exp_samples: [
        {labels: "{\(at("vk-hub")),node=\"n\",hostname=\"new\"}", value: 2}]},
      {expr: $pass, eval_time: "3m", exp_samples: [{labels: "{\(at("vk-hub"))}", value: 10}]}]},
    # Two targets share the job and instance, told apart by a cluster label: both count.
    {interval: "1m",
    input_series: [["a", 2], ["b", 3] | .[0] as $c | "cluster=\"\($c)\",node=\"n\"," as $l |
      s("vk_node_info"; "\($l)hostname=\"h\","; "vk-hub"; "1 1"),
      s("vk_node_pool"; "\($l)pool=\"p\","; "vk-hub"; "1 1"),
      s("vk_node_up"; $l; "vk-hub"; "1 1"),
      s("vk_node_jobs_running"; $l; "vk-hub"; "\(.[1]) \(.[1])")],
    promql_expr_test: [
      {expr: $online, eval_time: "1m", exp_samples: [{labels: "{}", value: 2}]},
      {expr: $running, eval_time: "1m", exp_samples: [["a", 2], ["b", 3] | {
        labels: "{\(at("vk-hub")),cluster=\"\(.[0])\",node=\"n\",hostname=\"h\"}",
        value: .[1]}]}]}]}' \
  >"$FLEET/prometheus/target-test.yml"
"$VK" exec "$RUN" --service prometheus -- promtool test rules /etc/prometheus/target-test.yml \
  </dev/null || fail "the dashboard's panels mishandle series of several scrape targets"

echo "PASS: heartbeats, workloads, usage, its history, placement waits, job sizing and metrics reach the hub"
