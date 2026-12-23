#!/usr/bin/env bash
# Exercise a hub-managed registry with `vk-hub serve` and `vk-registry serve` on loopback.
# With KVM, Prometheus runs in a microVM.
#
# 1. A registry token enrolls the registry (`vk-registry join`); `serve` reports in, its mode
#    and keys untouched, and the hub lists it connected. A few heartbeats on, its page's Usage
#    tab charts its host's CPU and memory, and its store disk and network where the host has
#    them; the Storage dashboard shows its store, blobs and connections, and the Hub view and
#    the hub's metrics count its session. The hub exports
#    registry host and store metrics. Prometheus checks the Grafana registry selector query and
#    panel queries against those metrics.
# 2. The hub makes it read-only: a push is refused with 503 while reads go on; writable again,
#    the push is taken.
# 3. A command its `[hub] allow` does not list is refused, and reported refused.
# 4. An update to a vk-registry release the hub holds: the registry downloads it, runs it on
#    trial, and once back in session installs it over its own binary; then a second one.
# 5. `vk-registry leave` forgets the hub; `vk-hub registries remove` the registry.
# 6. Storage-area cleanup windows, on a second registry taking the hub's tokens and gc with
#    `min_retention_days = 7` and a 2-day `[[gc.prefix]]`: a 3-day area window is refused and
#    reported so, and the web UI's edit form and Cleanup cell say it is not applied; raised to
#    8 days, the cell shows it once the registry applies it; an area on the config's prefix
#    shows the config's window. A third registry, which sets no minimum, applies a 1-day area
#    window and the CI pipeline area's 2-day one without a word on the form, and a 6-hour one,
#    which a hub-triggered gc uses to drop only tags idle past six hours. It prunes the
#    empty repository directories. The Storage dashboard shows that run.
# 7. A delete from the hub's web UI, confirmed first: refused where `[hub] allow` lacks delete;
#    elsewhere deleting a repository spares its child, and the next gc removes its blob.
#    A group delete removes its members and spares other repositories. An emptied flat store
#    accepts puts again. Deletion leaves no empty directories.
#
# Run:  DIST=./dist tests/registry-hub-e2e.sh
# Needs dist/vk-hub and dist/vk-registry from this tree (./build.sh), curl, python3 and jq.
# The dashboard queries also need vk ($VK or $DIST/vk), KVM and access to prom/prometheus.
# Without KVM, E2E_REQUIRE_KVM=1 fails the test. Otherwise it skips the dashboard queries.
set -euo pipefail

DIST=$(cd "${DIST:-./dist}" && pwd)
for b in vk-hub vk-registry; do
  [ -x "$DIST/$b" ] || { echo "no $DIST/$b (build it: ./build.sh)"; exit 2; }
done
WORK=$(mktemp -d "${WORK_DIR:-$HOME}/vk-registry-hub-e2e.XXXXXX")
pids=()
cleanup() {
  [ -z "${PROM_RUN:-}" ] || "$VK" stop "$PROM_RUN" >/dev/null 2>&1 || true
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*"
  echo "--- hub log"; tail -n 30 "$WORK/hub.log" || true
  echo "--- registry log"; tail -n 30 "$WORK/registry.log" || true
  exit 1
}
wait_for() {
  local secs=$1; shift
  for _ in $(seq "$((secs * 2))"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 0.5
  done
  return 1
}
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

HUB_PORT=$(port)
UI_PORT=$(port)
UI=http://127.0.0.1:$UI_PORT
REG_PORT=$(port)
# The store as a release before shards left it, unsharded: the updates below install releases of
# this build's version, which a sharded store would refuse as older than the first that reads it.
mkdir -p "$WORK/hub" "$WORK/store/blobs/sha256" "$WORK/bin"
cat >"$WORK/hub.toml" <<EOF
addr = "127.0.0.1:$HUB_PORT"
data_dir = "$WORK/hub"
ui_addr = "127.0.0.1:$UI_PORT"
ui_url = "$UI"
EOF
hub() { "$DIST/vk-hub" "$@" --config "$WORK/hub.toml"; }
# The registry runs from a copy it may replace, as an installed one would.
cp "$DIST/vk-registry" "$WORK/bin/vk-registry"
cat >"$WORK/registry.toml" <<EOF
addr = "127.0.0.1:$REG_PORT"
root = "$WORK/store"

[hub]
allow = ["read-only", "update"]
EOF
"$DIST/vk-hub" serve --config "$WORK/hub.toml" >"$WORK/hub.log" 2>&1 &
pids+=($!)
wait_for 20 hub registries || fail "the hub did not come up"

echo "== 1. a registry token enrolls the registry, which reports in =="
hub token create --kind registry >"$WORK/token"
"$WORK/bin/vk-registry" join "http://127.0.0.1:$HUB_PORT" --token - \
  --config "$WORK/registry.toml" <"$WORK/token" >"$WORK/id" || fail "join"
id=$(cat "$WORK/id")
"$WORK/bin/vk-registry" serve --config "$WORK/registry.toml" >"$WORK/registry.log" 2>&1 &
reg_pid=$!
pids+=($reg_pid)
connected() { hub registries | awk -v id="$id" '$1 == id && $3 == "connected"' | grep . >/dev/null; }
wait_for 30 connected || fail "the registry did not connect"
hub registries
hub registries show "$id" | tee "$WORK/show"
grep -q "shared-secret" "$WORK/show" || fail "the registry's mode is not shown"
grep -q "read-only, update" "$WORK/show" || fail "what the hub may do is not shown"
ui() { curl -sSf -b "$WORK/cookies" -c "$WORK/cookies" -H "Origin: $UI" "$@"; }
link=$(hub ui login --role operator)
ui -o /dev/null -H 'Sec-Fetch-Site: same-origin' --data-urlencode "t=${link##*t=}" "$UI/login" ||
  fail "could not sign in to the web UI"
# Check for a non-tmpfs store device in /proc/diskstats. A btrfs subvolume can have a
# device number with no entry. Network counters require a device-backed NIC, and pressure
# requires PSI.
store_dev=$(stat -c '%Hd:%Ld' "$WORK/store")
has_disk=$(awk -v d="$store_dev" '$1 ":" $2 == d { print 1; exit }' /proc/diskstats)
[ "$(stat -f -c %T "$WORK/store")" != tmpfs ] || has_disk=
has_nic=$(for d in /sys/class/net/*/device; do [ -e "$d" ] && { echo 1; break; }; done || true)
has_psi=$(cat /proc/pressure/cpu /proc/pressure/memory /proc/pressure/io >/dev/null 2>&1 && echo 1 || true)
yn() { if [ -n "$1" ]; then echo yes; else echo no; fi; }
echo "this host reports: store disk $(yn "$has_disk"), NICs $(yn "$has_nic"), pressure $(yn "$has_psi")"
# Check CPU utilization, memory in use and the absence of jobs. Check store disk and NIC
# rates when the host reports them.
charted() {
  ui "$UI/registry/$id?tab=usage" >"$WORK/usage.html" &&
    grep -q '>CPU (%)</figcaption>' "$WORK/usage.html" &&
    grep -q '[0-9]* logical CPUs\?' "$WORK/usage.html" &&
    grep -q 'CPU busy</span> <b>' "$WORK/usage.html" &&
    grep -q '>Memory (' "$WORK/usage.html" &&
    grep -q 'Used</span> <b>' "$WORK/usage.html" &&
    { [ -z "$has_disk" ] || { grep -q ">Disk I/O · store ($store_dev) (" "$WORK/usage.html" &&
      grep -q 'Write</span> <b>' "$WORK/usage.html"; }; } &&
    { [ -z "$has_nic" ] || { grep -q '>Network · [^<]*</figcaption>' "$WORK/usage.html" &&
      grep -q 'Received</span> <b>' "$WORK/usage.html"; }; } &&
    ! grep -q '>Jobs</figcaption>' "$WORK/usage.html"
}
wait_for 60 charted || {
  python3 -c 'import html,re,sys; print(html.unescape(re.sub(r"<[^>]+>", " ", sys.stdin.read())))' \
    <"$WORK/usage.html" | tr -s ' ' | tail -c 3000
  fail "the registry's Usage tab does not chart its host"
}
grep -o '<figcaption[^>]*>[^<]*</figcaption>' "$WORK/usage.html" | sed 's/<[^>]*>//g'
ui "$UI/registry/$id" | grep -q '<a href="/registry/[0-9a-f]*" aria-current="page">Overview</a>' ||
  fail "the registry's page does not open on its Overview"
mkey=$(hub keys create --name e2e-metrics --scope metrics 2>/dev/null) || fail "could not issue a metrics key"
scrape() { curl -sSf -H "Authorization: Bearer $mkey" "http://127.0.0.1:$HUB_PORT/v1/metrics" -o "$1"; }
scrape "$WORK/metrics.txt" || fail "the hub's metrics were refused"
reg="component=\"registry\",id=\"$id\""
for s in "vk_host_info{$reg,hostname=" "vk_host_up{$reg} 1" "vk_host_usage_reporting{$reg} 1" \
  "vk_host_cpus{$reg} " "vk_host_memory_total_bytes{$reg} " "vk_host_memory_available_bytes{$reg} " \
  "vk_host_cpu_seconds_total{$reg,mode=\"user\"} " \
  ${has_psi:+"vk_host_pressure_stall_seconds_total{$reg,"} \
  ${has_disk:+"vk_host_disk_written_bytes_total{$reg,device=\"$store_dev\"} "} \
  ${has_nic:+"vk_host_network_receive_bytes_total{$reg,interface="}; do
  grep -qF "$s" "$WORK/metrics.txt" || { grep -F "$reg" "$WORK/metrics.txt"; fail "no $s in the metrics"; }
done
grep -F 'vk_node_' "$WORK/metrics.txt" && fail "the registry's host is given as a node's"
for s in "vk_registry_store_size_bytes{id=\"$id\"} " "vk_registry_store_free_bytes{id=\"$id\"} " \
  "vk_registry_connections{id=\"$id\"} " "vk_registry_connections_limit{id=\"$id\"} " \
  "vk_registry_uploads{id=\"$id\"} " "vk_registry_locks{id=\"$id\"} " "vk_registry_blobs{id=\"$id\"} " \
  "vk_registry_blob_stored_bytes{id=\"$id\"} " "vk_registry_tags{id=\"$id\"} "; do
  grep -qF "$s" "$WORK/metrics.txt" || { grep -F "$id" "$WORK/metrics.txt"; fail "no $s in the metrics"; }
done
# Print the Storage dashboard's tiles.
tiles() {
  python3 -c 'import html,re,sys; print(" | ".join(" ".join(html.unescape(re.sub(r"<[^>]+>", " ", t)).split()) for t in re.findall(r"<div class=\"tile\">.*?</div>", sys.stdin.read())))' \
    <"$WORK/storage.html"
}
# Wait for the dashboard tiles and charts to reflect the registry's reports.
stored() {
  ui "$UI/dashboard?view=storage" >"$WORK/storage.html" &&
    grep -q '<span class="k">Registries reporting now</span><span class="v">1 of 1</span>' "$WORK/storage.html" &&
    grep -q '<span class="k">Fullest registry store</span><span class="v">[^<]* % free</span><span class="s">[^<]* · [0-9.]* [KMGT]\?i\?B of [0-9.]* [KMGT]\?i\?B free' "$WORK/storage.html" &&
    grep -q '<span class="k">Registry nearest its connection limit</span><span class="v">[0-9]* of [1-9][0-9]* open</span><span class="s">[^<]* · [^<]* % of limit' "$WORK/storage.html" &&
    grep -q '<span class="s">[0-9.]* [KMGT]\?i\?B at last count, ' "$WORK/storage.html" &&
    grep -q '>Free space ([KMGT]\?i\?B)</figcaption>' "$WORK/storage.html" &&
    grep -q 'Mean free</span> <b>[0-9.]* [KMGT]\?i\?B</b>' "$WORK/storage.html" &&
    grep -q 'Filesystem capacity</span> <b>' "$WORK/storage.html" &&
    grep -q '>Data size ([KMGT]\?i\?B)</figcaption>' "$WORK/storage.html" &&
    grep -q 'Image blobs stored</span> <b>' "$WORK/storage.html" &&
    grep -q '>Connection load (%)</figcaption>' "$WORK/storage.html" &&
    grep -q 'Mean open</span> <b>[0-9.]*</b>' "$WORK/storage.html" &&
    grep -q 'At peak utilization, [0-9]* of [1-9][0-9]* allowed connections were open ([^)]* %).' "$WORK/storage.html"
}
wait_for 60 stored || {
  python3 -c 'import html,re,sys; print(html.unescape(re.sub(r"<[^>]+>", " ", sys.stdin.read())))' \
    <"$WORK/storage.html" | tr -s ' ' | tail -c 3000
  fail "the Storage dashboard does not show the registry's store"
}
tiles
echo "metrics: $(grep -c "$reg" "$WORK/metrics.txt") series of the registry's host"
# The dashboard's Hub view counts the registry's session among the hub's.
hub_view() { ui "$UI/dashboard?view=hub" | grep -qF 'Peak connected registries</span> <b>1</b>'; }
wait_for 30 hub_view || fail "the Hub view does not count the registry's session"
grep -q 'vk_hub_sessions{kind="registry"} 1' "$WORK/metrics.txt" ||
  fail "the hub's metrics do not count the registry's session"

# The microVM cannot reach the hub on the host's loopback. The host refreshes a shared
# metrics file every second, and Prometheus scrapes it over HTTP inside the VM.
dashboard=$(cat "$(dirname "$0")/../vk-hub/grafana/fleet-dashboard.json")
# The registry reports the first eight device-backed NICs by name, in byte order. Link speed requires
# carrier and a positive speed from the driver.
has_speed=$(for d in /sys/class/net/*/device; do basename "$(dirname "$d")"; done 2>/dev/null |
  LC_ALL=C sort | head -n 8 | while read -r n; do
    [ "$(cat "/sys/class/net/$n/carrier" 2>/dev/null)" = 1 ] &&
      [ "$(cat "/sys/class/net/$n/speed" 2>/dev/null || echo 0)" -gt 0 ] 2>/dev/null &&
      { echo 1; break; }
  done || true)
echo "this host reports link speeds: $(yn "$has_speed")"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  VK=$(realpath "${VK:-$DIST/vk}") && [ -x "$VK" ] ||
    fail "no ${VK:-$DIST/vk}, to run Prometheus in (build it: ./build.sh)"
  PROM=$WORK/prometheus
  mkdir -p "$PROM/etc" "$PROM/www"
  cp "$WORK/metrics.txt" "$PROM/www/metrics.txt"
  (while sleep 1; do
    scrape "$PROM/.metrics" 2>/dev/null && mv "$PROM/.metrics" "$PROM/www/metrics.txt"
  done) &
  pids+=($!)
  cat >"$PROM/etc/prometheus.yml" <<EOF
global: {scrape_interval: 2s}
scrape_configs:
  - job_name: vk-hub
    metrics_path: /metrics.txt
    fallback_scrape_protocol: PrometheusText0.0.4
    static_configs: [{targets: ["127.0.0.1:8080"]}]
EOF
  cat >"$PROM/compose.yml" <<EOF
services:
  prometheus:
    image: docker.io/prom/prometheus:v3.5.0
    entrypoint: ["sh", "-c"]
    command: ["httpd -p 127.0.0.1:8080 -h /srv && exec prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/prometheus"]
    volumes:
      - ./etc:/etc/prometheus:ro
      - ./www:/srv:ro
    x-virtkit: {mem: 512M}
EOF
  PROM_RUN=$PROM/run
  (cd "$PROM" && "$VK" run --compose compose.yml --primary prometheus --state-dir "$PROM_RUN" \
    --detach --inactivity-timeout 0 >"$PROM/run.log" 2>&1) ||
    { cat "$PROM/run.log"; fail "Prometheus did not boot"; }
  # Print the instant query result and fail on a query error.
  result() {
    local r
    r=$("$VK" exec "$PROM_RUN" -- wget -qO- --post-data "query=$(jq -rn --arg q "$1" '$q | @uri')" \
      http://127.0.0.1:9090/api/v1/query </dev/null) &&
      jq -e '.status == "success"' >/dev/null <<<"$r" && jq -c '.data.result' <<<"$r"
  }
  # Rates need two scrapes.
  ready() {
    [ "$(result "count(rate(vk_host_cpu_seconds_total{$reg}[1m]))" | jq -r '.[0].value[1]')" -gt 0 ]
  }
  wait_for 120 ready || { tail -n 20 "$PROM/run.log"; fail "Prometheus has no CPU rate of the registry"; }
  # Substitute this test's scrape job and instance in a dashboard query.
  targeted() { local q=${1//\$job/vk-hub}; printf '%s' "${q//\$instance/127.0.0.1:8080}"; }
  q=$(targeted "$(jq -r '.templating.list[] | select(.name == "registry") | .query.query' \
    <<<"$dashboard" | sed 's/^query_result(\(.*\))$/\1/')")
  result "$q" | jq -e --arg id "$id" 'any(.[]; .metric.id == $id)' >/dev/null ||
    fail "the dashboard's registry variable does not list the registry: $q"
  # Require a series for each query whose metrics this host supplies.
  checked=0 empty=0
  while IFS= read -r expr; do
    q=$(targeted "${expr//\$__rate_interval/1m}")
    q=${q//\$registry/$id}
    case $q in
      *vk_host_network_speed_*) need=$has_speed ;;
      *vk_host_network_*) need=$has_nic ;;
      *vk_host_disk_*) need=$has_disk ;;
      *vk_host_pressure_*) need=$has_psi ;;
      # This registry has run no gc and has no flat store.
      *vk_registry_last_gc_* | *vk_registry_flat_*) need= ;;
      *) need=1 ;;
    esac
    got=$(result "$q") || fail "Prometheus refuses the dashboard's query: $q"
    if [ "$(jq length <<<"$got")" = 0 ]; then
      [ -z "$need" ] || fail "no series for the dashboard's query: $q"
      echo "no series, as this host has nothing it charts: $q"
      empty=$((empty + 1))
    fi
    checked=$((checked + 1))
  done < <(jq -r '.. | .expr? // empty | select(test("vk_host_|vk_registry_")) |
    select(test("component=\"relay\"") | not)' <<<"$dashboard")
  [ "$checked" -gt 0 ] || fail "the dashboard charts no registry host"
  echo "$checked registry panel queries answered, $empty without series"
elif [ "${E2E_REQUIRE_KVM:-}" = 1 ]; then
  fail "no writable /dev/kvm to run Prometheus in (E2E_REQUIRE_KVM=1)"
else
  echo "SKIP: no writable /dev/kvm to run Prometheus in; the dashboard's queries are not evaluated"
fi

push() { curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$REG_PORT/v2/e2e/blobs/uploads/"; }
echo "== 2. read-only from the hub refuses pushes, and writable takes them again =="
[ "$(push)" = 202 ] || fail "a push was refused before the hub asked anything"
hub registries read-only "$id" on
wait_for 15 eval '[ "$(push)" = 503 ]' || fail "the registry still takes pushes"
curl -sf "http://127.0.0.1:$REG_PORT/v2/" >/dev/null || fail "reads stopped with writes"
wait_for 15 eval 'hub registries | grep read-only >/dev/null' || fail "the hub does not show it read-only"
hub registries read-only "$id" off
wait_for 15 eval '[ "$(push)" = 202 ]' || fail "the registry did not take pushes again"

echo "== 3. what [hub] allow does not list is refused =="
hub registries gc "$id" --dry-run
wait_for 15 eval 'hub registries show "$id" | grep "refused: .*allow does not list gc" >/dev/null' ||
  fail "a gc the config does not allow was not refused"

echo "== 4. an update installs a vk-registry release on trial =="
version=$("$DIST/vk-registry" --version | awk '{print $2}')
# The same version, other bytes: a release of its own that still runs.
cp "$DIST/vk-registry" "$WORK/next"
printf 'vk-registry-hub-e2e' >>"$WORK/next"
sha=$(hub release add "$WORK/next" --version "$version" --program vk-registry)
before=$(sha256sum "$WORK/bin/vk-registry" | awk '{print $1}')
[ "$before" != "$sha" ] || fail "the release is the installed binary"
hub registries update "$id" --release "${sha:0:12}"
installed() { [ "$(sha256sum "$WORK/bin/vk-registry" | awk '{print $1}')" = "$sha" ]; }
wait_for 120 installed || fail "the release was not installed"
wait_for 30 eval 'hub registries show "$id" | grep "update to vk-registry .*: done" >/dev/null' ||
  fail "the hub does not show the update done"
kill -0 "$reg_pid" || fail "the registry exited across its update"
wait_for 30 connected || fail "the updated registry is not connected"
[ "$(push)" = 202 ] || fail "the updated registry does not serve"

# Again, now that the registry runs from the release it confirmed: the installed path is
# still what the update replaces, and only that release and the one before are kept.
cp "$DIST/vk-registry" "$WORK/next2"
printf 'vk-registry-hub-e2e-2' >>"$WORK/next2"
sha=$(hub release add "$WORK/next2" --version "$version" --program vk-registry)
hub registries update "$id" --release "${sha:0:12}"
wait_for 120 installed || fail "the second release was not installed"
kept() { [ "$(ls "$WORK/store/hub/releases" | wc -l)" -le 2 ]; }
wait_for 30 kept || fail "old releases were not pruned"
wait_for 30 connected || fail "the registry is not connected after its second update"
[ "$(push)" = 202 ] || fail "the registry does not serve after its second update"

echo "== 5. leave and remove =="
"$WORK/bin/vk-registry" leave --config "$WORK/registry.toml"
[ ! -e "$WORK/store/hub" ] || fail "leave left <root>/hub"
hub registries remove "$id"
wait_for 15 eval '[ -z "$(hub registries | awk -v id="$id" '\''$1 == id'\'')" ]' ||
  fail "the hub still lists the registry"
[ "$(push)" = 202 ] || fail "the registry stopped serving when removed from the hub"

echo "== 6. area cleanup windows against the registry's minimum and its config =="
REG2_PORT=$(port)
mkdir -p "$WORK/store2"
cat >"$WORK/registry2.toml" <<EOF
addr = "127.0.0.1:$REG2_PORT"
root = "$WORK/store2"

[hub]
allow = ["gc"]
tokens = true
min_retention_days = 7

# An exact prefix match lets the CI pipeline area keep its 2-day default below the minimum.
[[gc.prefix]]
path = "ci-pipeline"
retention_days = 2

[[gc.prefix]]
path = "e2e-config"
retention_days = 2
EOF
hub token create --kind registry |
  "$DIST/vk-registry" join "http://127.0.0.1:$HUB_PORT" --token - \
    --config "$WORK/registry2.toml" >"$WORK/id" || fail "join of the second registry"
id=$(cat "$WORK/id")
"$DIST/vk-registry" serve --config "$WORK/registry2.toml" >>"$WORK/registry.log" 2>&1 &
pids+=($!)
wait_for 30 connected || fail "the second registry did not connect"
access() { ui "$UI/registry/$id?tab=access${1:-}"; }
# cell <path>: print the area's Cleanup cell from the Job access tab.
cell() {
  access | python3 -c '
import html, re, sys
for row in sys.stdin.read().split("<tr>"):
    if re.search("<code>" + re.escape(sys.argv[1].rstrip("/")) + "(?=[/<])", row):
        td = re.findall(r"<td>(.*?)</td>", row, re.S)[3]
        print(" ".join(html.unescape(re.sub(r"<[^>]+>", " ", td)).split()))' "$1"
}
# applied <path> <n> [<unit>]: the cell shows the area's window, in days unless <unit> says
# otherwise, as the registry confirms applying it.
applied() {
  c=$(cell "$1") && [[ $c == "after $2 idle ${3:-day}"* && $c != *"not applied"* &&
    $c != *"not confirmed"* && $c != *"rounded up"* ]]
}
refused() { access | grep -q 'The registry refused a cleanup window'; }
wait_for 30 applied ci-pipeline/ 2 || fail "the CI pipeline area's window is not applied: $(cell ci-pipeline/)"
! refused || fail "the registry refused a window before any was set below its minimum"

hub namespaces add "$id" short --path e2e-short --grant r:nodes --retention-days 3
hub namespaces add "$id" own --path e2e-config --grant r:nodes
wait_for 30 refused || fail "the registry did not report the 3-day window refused"
access "&edit=short" >"$WORK/form.html"
grep -q 'Cleanup after 3 idle days is not applied.' "$WORK/form.html" ||
  fail "the edit form does not warn that 3 idle days is not applied"
grep -q 'This registry takes cleanup windows of 7 idle days or more.' "$WORK/form.html" ||
  fail "the edit form does not show the registry's minimum"
echo "e2e-short: $(cell e2e-short)"
cell e2e-short | grep -q '3 idle days not applied' || fail "the Cleanup cell does not say so"

hub namespaces add "$id" short --path e2e-short --grant r:nodes --retention-days 8
wait_for 30 applied e2e-short 8 || fail "the 8-day window is not shown applied: $(cell e2e-short)"
echo "e2e-short: $(cell e2e-short)"
wait_for 15 eval '! refused' || fail "the registry still reports a window refused"
echo "e2e-config: $(cell e2e-config)"
[[ $(cell e2e-config) == "after 2 idle days registry's config"* ]] ||
  fail "the area on the config's prefix does not show the config's window"


echo "== 6b. a registry that sets no minimum takes any window =="
REG3_PORT=$(port)
mkdir -p "$WORK/store3"
cat >"$WORK/registry3.toml" <<EOF
addr = "127.0.0.1:$REG3_PORT"
root = "$WORK/store3"

[hub]
allow = ["gc"]
tokens = true
EOF
hub token create --kind registry |
  "$DIST/vk-registry" join "http://127.0.0.1:$HUB_PORT" --token - \
    --config "$WORK/registry3.toml" >"$WORK/id" || fail "join of the third registry"
id=$(cat "$WORK/id")
"$DIST/vk-registry" serve --config "$WORK/registry3.toml" >>"$WORK/registry.log" 2>&1 &
pids+=($!)
wait_for 30 connected || fail "the third registry did not connect"
wait_for 30 applied ci-pipeline/ 2 ||
  fail "the CI pipeline area's 2-day window is not applied without a minimum: $(cell ci-pipeline/)"
hub namespaces add "$id" brief --path e2e-brief --grant r:nodes --retention-days 1
wait_for 30 applied e2e-brief 1 || fail "the 1-day window is not shown applied: $(cell e2e-brief)"
echo "e2e-brief: $(cell e2e-brief)"
! refused || fail "a registry without a minimum refused a window"
access "&edit=brief" >"$WORK/form.html"
! grep -q 'This registry takes cleanup windows of' "$WORK/form.html" ||
  fail "the edit form shows a minimum the registry does not set"
! grep -q 'callout warn' "$WORK/form.html" || fail "the edit form warns about a 1-day window"

hub namespaces add "$id" hourly --path e2e-hourly --grant r:nodes --retention 6h |
  grep -q '(retention 6 hours)' || fail "namespaces add does not show the 6-hour window"
wait_for 30 applied e2e-hourly 6 hour || fail "the 6-hour window is not shown applied: $(cell e2e-hourly)"
echo "e2e-hourly: $(cell e2e-hourly)"
access "&edit=hourly" | grep -q '<option value="hours" selected>idle hours</option>' ||
  fail "the edit form does not show the window in hours"
# A tag under each window, both idle for 7 hours: past the 6-hour window only.
# tag <repo>: push a manifest tagged t, and backdate the tag's last use.
tag() {
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT \
    -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' \
    --data-binary '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},"layers":[]}' \
    "http://127.0.0.1:$REG3_PORT/v2/$1/manifests/t")
  [ "$code" = 201 ] || fail "pushing $1:t answered $code"
  touch -d '7 hours ago' "$WORK/store3/repos/$1/tags/t" || fail "no tag file for $1:t"
}
curl -sf -o /dev/null -X POST --data-binary '{}' \
  "http://127.0.0.1:$REG3_PORT/v2/e2e-hourly/x/blobs/uploads/?digest=sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" ||
  fail "pushing the empty config blob"
tag e2e-hourly/x
tag e2e-brief/x
# Only e2e-hourly/gone holds this image. Age its blobs past the grace window so gc can
# remove the whole repository.
# put_blob <port> <repo> <content>: push <content> as a blob of <repo>, opening an upload and
# finishing it with the content (a POST alone only opens one).
put_blob() {
  local location sha
  sha=$(printf '%s' "$3" | sha256sum | awk '{print $1}')
  location=$(curl -sf -o /dev/null -D - -X POST "http://127.0.0.1:$1/v2/$2/blobs/uploads/" |
    tr -d '\r' | sed -n 's/^[Ll]ocation: //p') || return 1
  [ -n "$location" ] || return 1
  curl -sf -o /dev/null -X PUT --data-binary "$3" \
    "http://127.0.0.1:$1$location?digest=sha256:$sha"
}
gone_config='{"e2e":"gone"}'
gone_config_sha=$(printf '%s' "$gone_config" | sha256sum | awk '{print $1}')
put_blob "$REG3_PORT" e2e-hourly/gone "$gone_config" || fail "pushing e2e-hourly/gone's config blob"
gone_manifest='{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:'$gone_config_sha'","size":'${#gone_config}'},"layers":[]}'
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT \
  -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' --data-binary "$gone_manifest" \
  "http://127.0.0.1:$REG3_PORT/v2/e2e-hourly/gone/manifests/t")
[ "$code" = 201 ] || fail "pushing e2e-hourly/gone:t answered $code"
gone_manifest_sha=$(printf '%s' "$gone_manifest" | sha256sum | awk '{print $1}')
touch -d '7 hours ago' "$WORK/store3/repos/e2e-hourly/gone/tags/t"
# The registry keeps a blob it could compress under zstd/, any other under sha256/.
for hex in "$gone_config_sha" "$gone_manifest_sha"; do
  blob=
  for f in "$WORK/store3/blobs/zstd/${hex:0:2}/$hex" "$WORK/store3/blobs/sha256/${hex:0:2}/$hex"; do
    [ -f "$f" ] && blob=$f
  done
  [ -n "$blob" ] || fail "no blob $hex"
  touch -d '2 days ago' "$blob"
done
hub registries gc "$id" --retention-days 7 --grace-days 1
wait_for 30 eval '[ ! -e "$WORK/store3/repos/e2e-hourly/x/tags/t" ]' ||
  fail "gc did not drop the tag idle past the 6-hour window"
[ -e "$WORK/store3/repos/e2e-brief/x/tags/t" ] || fail "gc dropped the tag within the 1-day window"
wait_for 30 eval '[ ! -e "$WORK/store3/repos/e2e-hourly/gone" ]' ||
  fail "gc left e2e-hourly/gone behind: $(find "$WORK/store3/repos/e2e-hourly/gone")"
empty=$(find "$WORK/store3/repos" -mindepth 1 -type d -empty)
[ -z "$empty" ] || fail "gc left empty directories: $empty"

# Check the latest gc tile and the registry's gc chart.
# section <id>: print registry <id>'s charts on the Storage dashboard, up to the next registry's.
section() {
  python3 -c '
import re, sys
page = sys.stdin.read()
start = page.find("<h3><a href=\"/registry/%s\">" % sys.argv[1])
if start >= 0:
    end = re.search(r"<h3>|</section>", page[start + 4:])
    print(page[start:start + 4 + end.start()] if end else page[start:])' "$1" <"$WORK/storage.html"
}
collected() {
  ui "$UI/dashboard?view=storage" >"$WORK/storage.html" &&
    grep -q '<span class="k">Latest garbage collection</span><span class="v">Freed [0-9.]* [KMGT]\?i\?B</span><span class="s">[^<]* · \(just now\|[^<]* ago\)</span>' "$WORK/storage.html" &&
    section "$id" >"$WORK/gc-section.html" &&
    grep -q '>GC reclaimed ([KMGT]\?i\?B)</figcaption>' "$WORK/gc-section.html" &&
    grep -q '1 run · 0 failed · [0-9.]* [KMGT]\?i\?B reclaimed' "$WORK/gc-section.html"
}
wait_for 30 collected || {
  python3 -c 'import html,re,sys; print(html.unescape(re.sub(r"<[^>]+>", " ", sys.stdin.read())))' \
    <"$WORK/storage.html" | tr -s ' ' | tail -c 3000
  fail "the Storage dashboard does not show the gc run"
}
tiles

echo "== 7. deleting a repository and a flat store's objects from the hub's web UI =="
# ui_delete <registry> <what> <name> submits and confirms the UI delete, then prints its HTTP status.
ui_delete() {
  local csrf nonce members
  csrf=$(ui "$UI/registry/$1" | sed -n 's/.*name="_csrf" value="\([0-9a-f]*\)".*/\1/p' | head -n 1)
  [ -n "$csrf" ] || fail "the registry page has no form for an operator"
  ui -o "$WORK/confirm.html" --data-urlencode "_csrf=$csrf" --data-urlencode op=delete \
    --data-urlencode "what=$2" --data-urlencode "name=$3" "$UI/registry/$1/action" ||
    fail "posting the delete of $3"
  nonce=$(sed -n 's/.*name="nonce" value="\([0-9a-f]*\)".*/\1/p' "$WORK/confirm.html" | head -n 1)
  [ -n "$nonce" ] || fail "deleting $3 was not asked first"
  # A group's confirmation is bound to the repositories it lists.
  members=$(sed -n 's/.*name="members" value="\([0-9a-f]*\)".*/\1/p' "$WORK/confirm.html" | head -n 1)
  curl -s -o "$WORK/deleted.html" -w '%{http_code}' -b "$WORK/cookies" -c "$WORK/cookies" \
    -H "Origin: $UI" --data-urlencode "_csrf=$csrf" --data-urlencode op=delete \
    --data-urlencode "what=$2" --data-urlencode "name=$3" --data-urlencode back= \
    ${members:+--data-urlencode "members=$members"} \
    --data-urlencode "nonce=$nonce" --data-urlencode confirm=yes "$UI/registry/$1/action"
}
# The third registry's [hub] allow lacks delete: the hub refuses, and offers no button.
[ "$(ui_delete "$id" repository e2e-brief/x)" = 409 ] ||
  fail "a delete the registry does not allow was taken"
grep -q "lacks delete" "$WORK/deleted.html" ||
  fail "the refusal does not say why: $(cat "$WORK/deleted.html")"
! ui "$UI/registry/$id" | grep -q 'name="what"' ||
  fail "the page offers a delete the registry refuses"
[ -e "$WORK/store3/repos/e2e-brief/x/tags/t" ] || fail "the refused delete removed the repository"

REG4_PORT=$(port)
mkdir -p "$WORK/store4"
cat >"$WORK/registry4.toml" <<EOF
addr = "127.0.0.1:$REG4_PORT"
root = "$WORK/store4"

[hub]
allow = ["gc", "delete"]

[[flat]]
prefix = "e2e-flat"
cap = "1G"
EOF
hub token create --kind registry |
  "$DIST/vk-registry" join "http://127.0.0.1:$HUB_PORT" --token - \
    --config "$WORK/registry4.toml" >"$WORK/id" || fail "join of the fourth registry"
id=$(cat "$WORK/id")
"$DIST/vk-registry" serve --config "$WORK/registry4.toml" >>"$WORK/registry.log" 2>&1 &
pids+=($!)
wait_for 30 connected || fail "the fourth registry did not connect"
for k in a b c; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary "object $k" \
    "http://127.0.0.1:$REG4_PORT/s3/e2e-flat/sub/$k")
  [ "$code" = 200 ] || fail "putting a flat store object answered $code"
done
objects() { find "$WORK/store4/flat/e2e-flat/objects" -type f | wc -l; }
[ "$(objects)" = 3 ] || fail "the flat store holds $(objects) objects, not 3"
# push4 <config> <repo>: push an image of that config, tagged v1, to the fourth registry.
push4() {
  local sha manifest code
  sha=$(printf '%s' "$1" | sha256sum | awk '{print $1}')
  put_blob "$REG4_PORT" "$2" "$1" || fail "pushing $2's config"
  manifest='{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:'$sha'","size":'${#1}'},"layers":[]}'
  code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT \
    -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' --data-binary "$manifest" \
    "http://127.0.0.1:$REG4_PORT/v2/$2/manifests/v1")
  [ "$code" = 201 ] || fail "pushing $2:v1 answered $code"
}
push4 '{"e2e":"app"}' e2e-del/app
push4 '{"e2e":"child"}' e2e-del/app/child
push4 '{"e2e":"one"}' e2e-grp/one
push4 '{"e2e":"two"}' e2e-grp/two/x
# A dry-run gc refreshes the usage shown on the registry page.
hub registries gc "$id" --dry-run
listed() { ui "$UI/registry/$id" | grep -q 'name="name" value="e2e-del/app"'; }
wait_for 30 listed || fail "the registry page offers no delete of e2e-del/app"
ui "$UI/registry/$id" | grep -q 'name="name" value="e2e-flat"' ||
  fail "the registry page offers no delete of the flat store"

[ "$(ui_delete "$id" repository e2e-del/app)" = 303 ] ||
  fail "deleting e2e-del/app was refused: $(cat "$WORK/deleted.html")"
# deleted <what>: the hub shows the delete of <what> done.
deleted() { hub registries show "$id" | grep -q "delete $1 at .*: done"; }
wait_for 30 deleted "repository e2e-del/app" || fail "the hub does not show the repository deleted"
hub registries show "$id" | grep "delete repository e2e-del/app"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$REG4_PORT/v2/e2e-del/app/manifests/v1")
[ "$code" = 404 ] || fail "e2e-del/app:v1 answered $code once deleted"
curl -sf -o /dev/null "http://127.0.0.1:$REG4_PORT/v2/e2e-del/app/child/manifests/v1" ||
  fail "deleting e2e-del/app took the repository below it"
for sub in tags manifests blobs; do
  [ ! -e "$WORK/store4/repos/e2e-del/app/$sub" ] || fail "e2e-del/app/$sub is left on disk"
done

[ "$(ui_delete "$id" flat e2e-flat)" = 303 ] ||
  fail "deleting the flat store's objects was refused: $(cat "$WORK/deleted.html")"
wait_for 30 deleted "flat store files/e2e-flat" || fail "the hub does not show the flat store emptied"
hub registries show "$id" | grep "delete flat store files/e2e-flat" | tee "$WORK/flat-deleted"
grep -q "3 objects removed, 24 bytes freed" "$WORK/flat-deleted" ||
  fail "the outcome does not say what went"
[ "$(objects)" = 0 ] || fail "the flat store still holds $(objects) objects"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$REG4_PORT/s3/e2e-flat/sub/a")
[ "$code" = 404 ] || fail "a deleted flat object answered $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data-binary again \
  "http://127.0.0.1:$REG4_PORT/s3/e2e-flat/sub/a")
[ "$code" = 200 ] || fail "the emptied flat store refused a put ($code)"
# Successful deletes omit their targets from the journal an older release leaves intact.
grep -q '"kind": "flat"' "$WORK/store4/hub/deletes.json" ||
  fail "the registry did not journal its deletes: $(cat "$WORK/store4/hub/deletes.json")"
! grep -q 'e2e-del' "$WORK/store4/hub/deletes.json" ||
  fail "the delete journal keeps the names deleted"
! grep -q 'delete_' "$WORK/store4/hub/state.json" ||
  fail "the state an older release rewrites holds deletes"

# Deleting the group from the Overview must spare repositories outside it.
ui "$UI/registry/$id" | grep -q '<code>e2e-grp</code></span><span>2 repositories</span>' ||
  fail "the registry page does not group e2e-grp's repositories"
[ "$(ui_delete "$id" group :e2e-grp)" = 303 ] ||
  fail "deleting the group e2e-grp was refused: $(cat "$WORK/deleted.html")"
grep -q 'Delete these 2 repositories? The registry deletes their tags when it runs the command.' \
  "$WORK/confirm.html" && grep -q '<li><code>e2e-grp/two/x</code></li>' "$WORK/confirm.html" ||
  fail "the group's delete was not asked with its list: $(cat "$WORK/confirm.html")"
# One command deletes both.
wait_for 30 deleted "2 repositories e2e-grp/[a-z/]*, e2e-grp/[a-z/]*" ||
  fail "the hub does not show e2e-grp's repositories deleted"
for r in e2e-grp/one e2e-grp/two/x; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$REG4_PORT/v2/$r/manifests/v1")
  [ "$code" = 404 ] || fail "$r:v1 answered $code once its group was deleted"
done
curl -sf -o /dev/null "http://127.0.0.1:$REG4_PORT/v2/e2e-del/app/child/manifests/v1" ||
  fail "deleting the group e2e-grp took a repository outside it"

# The deleted repository's blob goes with the next gc past its grace, and no empty directory
# is left.
app_sha=$(printf '%s' '{"e2e":"app"}' | sha256sum | awk '{print $1}')
app_blob() { [ -e "$WORK/store4/blobs/sha256/${app_sha:0:2}/$app_sha" ] || [ -e "$WORK/store4/blobs/zstd/${app_sha:0:2}/$app_sha" ]; }
app_blob || fail "no blob $app_sha"
find "$WORK/store4/blobs" -type f -exec touch -d '2 days ago' {} +
hub registries gc "$id" --retention-days 7 --grace-days 1
wait_for 30 eval '! app_blob' ||
  fail "gc kept the deleted repository's blob"
curl -sf -o /dev/null "http://127.0.0.1:$REG4_PORT/v2/e2e-del/app/child/manifests/v1" ||
  fail "gc took the repository below the deleted one"
wait_for 30 eval '[ -z "$(find "$WORK/store4/repos" -mindepth 1 -type d -empty)" ]' ||
  fail "empty directories are left: $(find "$WORK/store4/repos" -mindepth 1 -type d -empty)"

echo "PASS: a registry joins, reports its host's usage and its store, is steered within [hub] allow, updates on trial, and leaves; area cleanup windows show its minimum, refusal and config, and any window applies without a minimum, in hours too, gc leaving no empty directory; the Storage dashboard shows its gc run; the web UI groups repositories and deletes a repository, a group of them and a flat store's objects once confirmed, only where [hub] allow lists delete"
