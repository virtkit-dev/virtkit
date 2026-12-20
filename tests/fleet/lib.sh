# Shared by tests/fleet-*.sh: a fleet as one `vk` compose group.
#
# The primary runs `vk-hub serve` over TLS, its certificate from a CA made for the run; each
# node service runs `vk node run` from /opt/vk/bin/vk, copied on first boot from the shared
# `vk` under test so updates can replace it. The binary is not baked into the image.
# The tests drive the hub's CLI with `vk exec` into the primary, and start and stop node
# services from there through /run/vk/services. Node guests nest, so each passes `vk check`
# and enrolls itself with `vk node join`; its root persists, so it keeps its identity across
# restarts. A node service's vk config can be set with node_config before it boots, and a
# gitlab-runner stand-in is in its /seed (tests/fleet/node/gitlab-runner). `fleet_kvm_node`
# runs one more node on the test host itself, enrolled through the hub's port published on
# loopback. `fleet_relay` enrolls a relay through the same port. `fleet_fake_gitlab` serves its
# GitLab API. HUB_UI=1 publishes the hub's web UI on loopback for `hub_ui`.
#
# Source it, then call fleet_up; everything is torn down on exit.
#
# Env: VK (default ./dist/vk) and VK_HUB (default: the vk-hub beside VK), the binaries under
# test; VK_GITLAB (default: the vk-gitlab beside VK), the relay `fleet_relay` runs; VK_HUB_V1,
# an older vk-hub mounted beside it in the primary as vk-hub-v1 (HUB_BIN
# picks which one hub_start and hub run); VK_NEXT, a vk mounted in the primary as
# /usr/local/share/vk-next, for the hub to hold as a release; FLEET_SHARE, a directory mounted
# at /usr/local/share/fleet in the primary; HUB_SUPERVISED=1 runs a replaceable copy at
# /opt/vk-hub/vk-hub and restarts it on exit; HUB_MEM, the primary's memory (default 512M);
# IMAGE, the node services' base image (tests/fleet/node/Dockerfile otherwise); HUB_TOML,
# lines appended to hub.toml; FLEET_TOOLS=1 keeps the default `tools` setting, which has every
# node build the hub's built-in CI tools, rather than `none`; FLEET_PROMETHEUS=1 adds a
# `prometheus` service, started with `ctl prometheus start`, which scrapes the hub's metrics with
# the key in $FLEET/prometheus/key; E2E_REQUIRE_KVM=1 fails, rather than skips, on a host without
# KVM or nesting.
# Needs: KVM with nesting, openssl, and a registry to pull alpine.

FLEET_LIB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# Absolute: both binaries are bind-mounted into the guests.
VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
VK=$(cd "$(dirname "$VK")" && pwd)/$(basename "$VK")
VK_HUB=${VK_HUB:-$(dirname "$VK")/vk-hub}
[ -x "$VK_HUB" ] || { echo "no usable vk-hub at $VK_HUB (set VK_HUB)"; exit 2; }
VK_HUB=$(cd "$(dirname "$VK_HUB")" && pwd)/$(basename "$VK_HUB")
no_kvm() {
  [ "${E2E_REQUIRE_KVM:-}" = 1 ] && { echo "FAIL: $1 (E2E_REQUIRE_KVM=1)"; exit 1; }
  echo "SKIP: $1"
  exit 0
}
[ -r /dev/kvm ] && [ -w /dev/kvm ] || no_kvm "no writable /dev/kvm"
grep -qsx '[Y1]' /sys/module/kvm_intel/parameters/nested /sys/module/kvm_amd/parameters/nested ||
  no_kvm "nested virtualization is off"
command -v openssl >/dev/null || { echo "fleet: need openssl, for the hub's certificate"; exit 2; }

FLEET=$(mktemp -d "${TMPDIR:-/tmp}/vk-fleet.XXXXXX")
RUN=$FLEET/run
HUB_CONFIG=/etc/vk-hub/hub.toml
HUB_PORT=
UI_PORT=
HUB_BIN=vk-hub
KVM_VK=$VK
KVM_NODE_PID=
RELAY_PID=
FAKE_GITLAB_PID=

fail() {
  echo "FAIL: $*"
  exit 1
}

# wait_for <seconds> <condition...>: poll until the condition holds.
wait_for() {
  local i=0 limit=$(($1 * 2))
  shift
  until "$@"; do
    i=$((i + 1))
    [ "$i" -lt "$limit" ] || return 1
    sleep 0.5
  done
}

fleet_down() {
  local rc=$?
  if [ "$rc" -ne 0 ] && [ -d "$RUN" ]; then
    echo "== evidence =="
    "$VK" exec "$RUN" -- sh -c 'tail -n 40 /var/log/vk-hub.log; for s in /run/vk/services/*; do
      echo "-- ${s##*/}: $(cat "$s/state")"; tail -n 20 "$s/log"; done' 2>&1 || true
    [ -f "$FLEET/kvm/node.log" ] && { echo "-- kvm node"; tail -n 20 "$FLEET/kvm/node.log"; }
    [ -f "$FLEET/relay/relay.log" ] && { echo "-- relay"; tail -n 20 "$FLEET/relay/relay.log"; }
  fi
  [ -z "$KVM_NODE_PID" ] || kill "$KVM_NODE_PID" 2>/dev/null || true
  if [ -n "$RELAY_PID" ]; then
    # Give the relay 10 s to exit after TERM.
    kill "$RELAY_PID" 2>/dev/null || true
    for _ in $(seq 20); do kill -0 "$RELAY_PID" 2>/dev/null || break; sleep 0.5; done
    kill -9 "$RELAY_PID" 2>/dev/null || true
  fi
  [ -z "$FAKE_GITLAB_PID" ] || kill "$FAKE_GITLAB_PID" 2>/dev/null || true
  "$VK" publish stop "$RUN" >/dev/null 2>&1 || true
  # Every VM under the fleet's directory: the group, and any a test started beside it.
  "$VK" stop "$FLEET" >/dev/null 2>&1 || true
  rm -rf "$FLEET"
  exit "$rc"
}
trap fleet_down EXIT

# A CA for the run, and the hub's certificate under it: by its compose name for the nodes in
# the group, by loopback for the ones on the test host.
fleet_certs() {
  local d=$FLEET/hub
  mkdir -p "$d"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=vk-fleet-e2e-ca -keyout "$FLEET/ca.key" -out "$FLEET/ca.pem" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=hub \
    -keyout "$d/key.pem" -out "$FLEET/hub.csr" 2>/dev/null
  printf '%s\n' 'subjectAltName=DNS:hub,DNS:localhost,IP:127.0.0.1' \
    'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth' >"$FLEET/hub.ext"
  openssl x509 -req -in "$FLEET/hub.csr" -CA "$FLEET/ca.pem" -CAkey "$FLEET/ca.key" \
    -CAcreateserial -days 2 -extfile "$FLEET/hub.ext" -out "$d/cert.pem" 2>/dev/null
  # Peers in the primary use this CA to enroll.
  cp "$FLEET/ca.pem" "$d/ca.pem"
}

# fleet_up <node service>...: boot the group, the hub in its primary, and publish the hub on
# a loopback port of the test host.
fleet_up() {
  fleet_certs
  cat >"$FLEET/hub/hub.toml" <<EOF
addr = "0.0.0.0:8443"
tls_cert = "/etc/vk-hub/cert.pem"
tls_key = "/etc/vk-hub/key.pem"
data_dir = "/var/lib/vk-hub"
EOF
  [ "${HUB_UI:-}" != 1 ] ||
    printf '%s\n' 'ui_addr = "0.0.0.0:8444"' 'ui_url = "https://hub:8444"' >>"$FLEET/hub/hub.toml"
  [ -z "${HUB_TOML:-}" ] || printf '%s\n' "$HUB_TOML" >>"$FLEET/hub/hub.toml"
  cp -r "$FLEET_LIB/node" "$FLEET/node"
  {
    echo "services:"
    echo "  hub:"
    echo "    image: docker.io/library/alpine:3.21"
    echo "    command: [\"sleep\", \"infinity\"]"
    echo "    volumes:"
    echo "      - $VK_HUB:/usr/local/bin/vk-hub:ro"
    echo "      - ./hub:/etc/vk-hub:ro"
    [ -z "${VK_HUB_V1:-}" ] || echo "      - $VK_HUB_V1:/usr/local/bin/vk-hub-v1:ro"
    [ -z "${VK_NEXT:-}" ] || echo "      - $VK_NEXT:/usr/local/share/vk-next:ro"
    [ -z "${FLEET_SHARE:-}" ] || echo "      - $FLEET_SHARE:/usr/local/share/fleet:ro"
    echo "    x-virtkit: {mem: ${HUB_MEM:-512M}}"
    local n
    for n in "$@"; do
      mkdir -p "$FLEET/seed/$n"
      cp "$FLEET_LIB/node/run-node.sh" "$FLEET_LIB/node/gitlab-runner" "$FLEET/ca.pem" \
        "$FLEET/seed/$n/"
      chmod +x "$FLEET/seed/$n/gitlab-runner"
      echo "  $n:"
      if [ -n "${IMAGE:-}" ]; then
        echo "    image: $IMAGE"
      else
        echo "    build: ./node"
      fi
      echo "    command: [\"sh\", \"/seed/run-node.sh\"]"
      echo "    volumes:"
      echo "      - \${VK_SELF}:/usr/local/bin/vk:ro"
      echo "      - ./seed/$n:/seed:ro"
      echo "    x-virtkit: {mem: 1G, nested: true, persist_root: true}"
    done
    [ "${FLEET_PROMETHEUS:-}" != 1 ] || fleet_prometheus
  } >"$FLEET/compose.yml"
  # Only the primary boots: a node service is started by node_start.
  (cd "$FLEET" && "$VK" run --compose compose.yml --primary hub --state-dir "$RUN" \
    --detach --inactivity-timeout 0 >"$FLEET/run.log" 2>&1) ||
    { cat "$FLEET/run.log"; fail "the fleet did not boot"; }
  hub_start
  # The hub builds its own CI tools on every node it can reach: a build of minutes, which needs
  # network and holds back an update or a settings reload. Off unless a test asks for it.
  [ "${FLEET_TOOLS:-}" = 1 ] || hub settings set tools none >/dev/null 2>&1 || true
  fleet_publish hub 8443 HUB_PORT
  [ "${HUB_UI:-}" != 1 ] || fleet_publish ui 8444 UI_PORT
}

# fleet_prometheus: two Prometheus scrape jobs target the same hub every 5 s to test duplicate series.
fleet_prometheus() {
  mkdir -p "$FLEET/prometheus"
  cp "$FLEET/ca.pem" "$FLEET/prometheus/"
  {
    echo "global: {scrape_interval: 5s}"
    echo "scrape_configs:"
    for job in vk-hub vk-hub-again; do
      # The second job scrapes the hub twice, the targets told apart only by a cluster label.
      targets='{targets: ["hub:8443"]}'
      [ "$job" = vk-hub ] || targets='{targets: ["hub:8443"], labels: {cluster: a}},
      {targets: ["hub:8443"], labels: {cluster: b}}'
      cat <<EOF
  - job_name: $job
    scheme: https
    metrics_path: /v1/metrics
    authorization: {credentials_file: /etc/prometheus/key}
    tls_config: {ca_file: /etc/prometheus/ca.pem}
    static_configs: [$targets]
EOF
    done
  } >"$FLEET/prometheus/prometheus.yml"
  echo "  prometheus:"
  echo "    image: docker.io/prom/prometheus:v3.5.0"
  echo "    volumes:"
  echo "      - ./prometheus:/etc/prometheus:ro"
  echo "    x-virtkit: {mem: 512M}"
}

# fleet_publish <name> <port> <var>: publish the primary's <port> on a free test-host loopback
# port and store that port in <var>.
fleet_publish() {
  local port rc
  for port in $(shuf -i 20000-60000 -n 20); do
    rc=0
    "$VK" publish ensure --name "$1" --listen "tcp://127.0.0.1:$port" \
      --to "tcp://127.0.0.1:$2" "$RUN" >"$FLEET/publish.log" 2>&1 || rc=$?
    # 4: the port is taken; try another. Anything else will not go away.
    case $rc in
      0) printf -v "$3" %s "$port" && return ;;
      4) ;;
      *) cat "$FLEET/publish.log"; fail "could not publish the $1 (exit $rc)" ;;
    esac
  done
  fail "could not publish the $1 on a loopback port"
}

# `vk-hub <args>` in the primary, against the hub's config.
hub() {
  "$VK" exec "$RUN" -- "$HUB_BIN" "$@" --config "$HUB_CONFIG"
}

hub_start() {
  if [ "${HUB_SUPERVISED:-}" = 1 ]; then
    HUB_BIN=/opt/vk-hub/vk-hub
    "$VK" exec "$RUN" -- sh -c "[ -x $HUB_BIN ] || { mkdir -p /opt/vk-hub &&
      cp /usr/local/bin/vk-hub $HUB_BIN; }
      printf '%s\n' 'while :; do $HUB_BIN serve --config $HUB_CONFIG >>/var/log/vk-hub.log 2>&1;
        sleep 1; done' >/opt/vk-hub/supervise.sh"
    "$VK" exec -b "$RUN" -- sh /opt/vk-hub/supervise.sh
  else
    "$VK" exec -b "$RUN" -- sh -c \
      "exec $HUB_BIN serve --config $HUB_CONFIG >>/var/log/vk-hub.log 2>&1"
  fi
  wait_for 30 hub nodes >/dev/null 2>&1 || fail "$HUB_BIN serve did not come up"
}

hub_kill() {
  if [ "${HUB_SUPERVISED:-}" = 1 ]; then
    # A trial binary keeps the hub's command line even when its executable name changes.
    "$VK" exec "$RUN" -- pkill -9 -f "^$HUB_BIN serve"
    return
  fi
  "$VK" exec "$RUN" -- sh -c "kill -9 \$(pidof $HUB_BIN)"
  # kill returns before the process is gone, and until then its admin socket answers: a hub
  # started meanwhile refuses the data directory as served.
  wait_for 30 "$VK" exec "$RUN" -- sh -c "! pidof $HUB_BIN" || fail "$HUB_BIN outlived kill -9"
}

# hub_ui <path>: a page of the hub's web UI (HUB_UI=1), as a viewer signed in on first use.
hub_ui() {
  local get=(curl -sSf --cacert "$FLEET/ca.pem" --connect-to "hub:8444:127.0.0.1:$UI_PORT"
    -H 'Sec-Fetch-Site: none' -b "$FLEET/ui.cookies" -c "$FLEET/ui.cookies")
  if ! grep -qs vk-hub "$FLEET/ui.cookies"; then
    local link
    link=$(hub ui login 2>/dev/null) || return 1
    "${get[@]}" -o /dev/null --data-urlencode "t=${link##*t=}" https://hub:8444/login || return 1
  fi
  "${get[@]}" "https://hub:8444$1"
}

# hub_audit <id>: node <id>'s lines of the audit log.
hub_audit() {
  hub audit --node "$1" --limit 200
}

# audit_says <id> <ERE>: node <id>'s audit log has a line matching <ERE>. Captured first: an
# early-exiting grep -q would fail the pipeline under pipefail.
audit_says() {
  local a
  a=$(hub_audit "$1") && grep -qE -- "$2" <<<"$a"
}

# `vk node <args>` on the test host, as node <name>: its own config and state dir.
host_vk() {
  local name=$1
  shift
  mkdir -p "$FLEET/$name"
  [ -f "$FLEET/$name/config.toml" ] ||
    printf 'state_dir = "%s"\n' "$FLEET/$name/state" >"$FLEET/$name/config.toml"
  VIRTKIT_CONFIG=$FLEET/$name/config.toml "$KVM_VK" "$@"
}

# node_join <name> [token]: enroll node <name> with a new token, or the one given — from
# its guest for a node service, on the test host for `kvm`.
node_join() {
  local name=$1 token=${2:-}
  [ -n "$token" ] || token=$(hub token create) || return 1
  if [ "$name" = kvm ]; then
    printf '%s\n' "$token" |
      host_vk kvm node join "https://127.0.0.1:$HUB_PORT" --token - --ca "$FLEET/ca.pem"
  else
    in_node "$name" sh -c "printf '%s\n' '$token' |
      vk node join https://hub:8443 --token - --ca /seed/ca.pem"
  fi
}

# The ID node <name> was enrolled as.
node_id() {
  local enrollment
  if [ "$1" = kvm ]; then
    enrollment=$(cat "$FLEET/kvm/state/node/enrollment.json")
  else
    enrollment=$(in_node "$1" cat /var/lib/virtkit/node/enrollment.json)
  fi
  sed -n 's/.*"node_id": *"\([0-9a-f]*\)".*/\1/p' <<<"$enrollment"
}

# node_config <name>: node service <name>'s vk config, from stdin; its guest takes it as
# /etc/virtkit/config.toml when it boots.
node_config() {
  cat >"$FLEET/seed/$1/config.toml"
}

# Start node service <name> and enroll it.
node_up() {
  node_start "$1"
  node_join "$1" >/dev/null || fail "$1 could not join"
}

# Boot node service <name>: its `vk node run` starts once it is enrolled.
node_start() {
  ctl "$1" start
  wait_for 60 in_node "$1" true 2>/dev/null || fail "$1 did not boot"
}

# ctl <service> start|stop: from the primary, as a test drives the fleet from inside.
ctl() {
  "$VK" exec "$RUN" -- sh -c "echo $2 > /run/vk/services/$1/ctl"
}

service_state() {
  "$VK" exec "$RUN" -- cat "/run/vk/services/$1/state"
}

# in_node <service> <command...>: run a command in a node's guest.
in_node() {
  local name=$1
  shift
  "$VK" exec "$RUN" --service "$name" -- "$@"
}

# A node's row of `vk-hub nodes`, by ID.
node_row() {
  hub nodes | awk -v id="$1" '$1 == id'
}

# node_cell <id> <column>: one cell of a node's row, by its column's header. The table is
# aligned, and a cell may hold spaces (`3s ago`), so it is cut by the header's offsets.
node_cell() {
  hub nodes | awk -v id="$1" -v col="$2" '
    NR == 1 {
      start = index($0, col)
      rest = substr($0, start + length(col))
      end = match(rest, /[^ ]/) ? start + length(col) + RSTART - 1 : 0
      next
    }
    $1 == id {
      v = end ? substr($0, start, end - start) : substr($0, start)
      gsub(/^ +| +$/, "", v)
      print v
    }'
}

# cell_is <id> <column> <glob>: whether node <id>'s cell matches.
cell_is() {
  # Unquoted on the right: a glob.
  [[ "$(node_cell "$1" "$2")" == $3 ]]
}

# Whether node <id> is connected and its inventory has arrived.
node_reported() {
  node_is "$1" connected && [ "$(node_cell "$1" VK)" != - ]
}

# node_is <id> <connected|unreachable>
node_is() {
  node_row "$1" | grep -w -- "$2" >/dev/null
}

# fleet_kvm_node [vk]: start a node on the test host, with its KVM, using the given vk or VK.
# Enroll as `kvm` and log to kvm/node.log.
fleet_kvm_node() {
  KVM_VK=${1:-$VK}
  node_join kvm >/dev/null || fail "the test host's node could not join"
  kvm_node_run
}

# fake_gitlab_settled <port>: the fake GitLab accepts connections on the port, or has exited.
fake_gitlab_settled() {
  ! kill -0 "$FAKE_GITLAB_PID" 2>/dev/null || (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# fleet_fake_gitlab <vk-testkit>: run the fake GitLab on a free loopback port on the test host.
# GITLAB_URL holds its address.
fleet_fake_gitlab() {
  local port
  for port in $(shuf -i 20000-60000 -n 20); do
    # Skip occupied ports so another listener cannot pass the readiness probe.
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && continue
    "$1" fake-gitlab "$port" >"$FLEET/fake-gitlab.log" 2>&1 &
    FAKE_GITLAB_PID=$!
    GITLAB_URL=http://127.0.0.1:$port
    # Up once it accepts a connection; a bind failure makes the child exit.
    wait_for 30 fake_gitlab_settled "$port" ||
      { cat "$FLEET/fake-gitlab.log"; fail "the fake GitLab neither served port $port nor exited"; }
    kill -0 "$FAKE_GITLAB_PID" 2>/dev/null && return
    wait "$FAKE_GITLAB_PID" 2>/dev/null || true
  done
  cat "$FLEET/fake-gitlab.log"
  fail "could not serve the fake GitLab on a loopback port"
}

# fleet_relay <GitLab URL> [<concurrent>]: enroll and run a relay on the test host.
# Its e2e and refused runners share the URL and each allow two requests. The fake GitLab
# rejects the refused runner's token. RELAY_ID holds the relay ID. Enrollment logs to
# $FLEET/relay/join.log and the running relay logs to $FLEET/relay/relay.log.
fleet_relay() {
  local d=$FLEET/relay
  VK_GITLAB=${VK_GITLAB:-$(dirname "$VK")/vk-gitlab}
  [ -x "$VK_GITLAB" ] || fail "no usable vk-gitlab at $VK_GITLAB (set VK_GITLAB)"
  mkdir -p "$d"
  (umask 077 && printf 'glrt-e2e\n' >"$d/runner.token" && printf 'glrt-refused\n' >"$d/refused.token")
  cat >"$d/config.toml" <<EOF
concurrent = ${2:-3}
check_interval = 1
shutdown_timeout = 5
state_dir = "$d/state"
system_id_file = "$d/system-id"

[gitlab]
url = "$1"

[[runners]]
name = "e2e"
token_file = "$d/runner.token"
request_concurrency = 2
envelope = { mem = "1G", cpus = 1, disk = "4G" }

[[runners]]
name = "refused"
token_file = "$d/refused.token"
request_concurrency = 2
envelope = { mem = "1G", cpus = 1, disk = "4G" }
EOF
  hub token create --kind gitlab 2>/dev/null |
    "$VK_GITLAB" join "https://127.0.0.1:$HUB_PORT" --token - --ca "$FLEET/ca.pem" \
      --config "$d/config.toml" >"$d/join.log" 2>&1 ||
    { cat "$d/join.log"; fail "the relay could not join"; }
  RELAY_ID=$(sed -n 's/.*"relay_id": *"\([0-9a-f]*\)".*/\1/p' "$d/state/hub/enrollment.json")
  "$VK_GITLAB" run --config "$d/config.toml" >>"$d/relay.log" 2>&1 &
  RELAY_PID=$!
}

# Run the test host's enrolled node, logging to kvm/node.log.
kvm_node_run() {
  VIRTKIT_CONFIG=$FLEET/kvm/config.toml "$KVM_VK" node run >>"$FLEET/kvm/node.log" 2>&1 &
  KVM_NODE_PID=$!
}
