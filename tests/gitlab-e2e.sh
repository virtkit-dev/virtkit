#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# End-to-end: vk-gitlab between a real GitLab CE and a real virtkit fleet, all on this host.
#
#   GitLab CE ── job requests, traces ──> vk-gitlab ── client API ──> vk-hub ── session ──> vk node
#        ^                                                                                     │
#        └──────────── clone, artifacts (job token), from the job's microVM ───────────────────┘
#
# GitLab runs in a vk microVM (gitlab/gitlab.sh) whose state is cached across runs; vk-hub, a
# vk-registry for caches, one enrolled `vk node run` and vk-gitlab run as host processes
# (gitlab/fleet.sh). Each scenario (gitlab/scenarios.sh) pushes a branch with its own
# .gitlab-ci.yml and asserts the outcome through GitLab's API. See docs/gitlab-e2e.md.
#
# Not part of the release gate: tests/release-e2e.sh runs it only with E2E_GITLAB=1, or
# when named.
#
# Usage: tests/gitlab-e2e.sh [options]
#
#   --vk PATH            the vk under test: the node runs it (default: $VK, else dist/vk)
#   --vk-hub PATH        the vk-hub under test (default: beside --vk)
#   --vk-registry PATH   vk-registry for the node's [registry] (default: beside --vk-hub);
#                        without one the cache, registry, pipeline_build, pipeline_capture,
#                        pipeline_iso, build_cache, pipeline_artifacts, child_pipeline_artifacts
#                        and share scenarios are skipped
#   --vk-gitlab PATH     the vk-gitlab under test (default: beside --vk-hub)
#   --vk-boot PATH       the vk that boots GitLab (default: vk on PATH, else --vk)
#   --scenario NAME      run only these (repeatable, or comma-separated); default: all
#   --keep               leave everything running (GitLab, hub, node, vk-gitlab)
#   --reset-gitlab       discard the cached GitLab instance first (a cold boot)
#   --stop-gitlab        stop a GitLab left running by --keep, and exit
#   --run-dir DIR        where logs and state go, absent or empty (default: target/e2e/<timestamp>,
#                        which `cargo clean` deletes, live VM sockets included)
#
# Environment: VK_GITLAB_E2E_CACHE (default ~/.cache/vk-gitlab-e2e) holds the GitLab
# instance; GL_MEM (6G) and GL_CPUS (4) size its VM; GL_BOOT_TIMEOUT (1500 s). E2E_TOKENS=0
# runs the fleet without hub registry tokens: the registry not enrolled, the node's own
# credential for caches, and the `registry`, `pipeline_build`, `pipeline_capture`,
# `pipeline_iso`, `build_cache`, `pipeline_artifacts`, `child_pipeline_artifacts` and `share`
# scenarios skipped. `pipeline_capture` and `pipeline_iso` also need E2E_CAPTURE_DIR, a directory
# whose Dockerfile installs a Linux system with `FROM iso:` (as examples/iso does), and 5 GiB more
# of free RAM each. For `pipeline_iso`, this Dockerfile must name the ISO by its URL.
#
# Needs: KVM, curl, jq, git, openssl, ss, ip, shuf, network to Docker Hub; about 9 GiB of free RAM
# (GitLab 6 GiB, job VMs 1 GiB each) and 15 GiB of disk for the GitLab image and its state.
set -euo pipefail
E2E=$(cd "$(dirname "$0")/gitlab" && pwd)
REPO=$(cd "$E2E/../.." && pwd)

# shellcheck source=gitlab/images.env
. "$E2E/images.env"
# shellcheck source=gitlab/common.sh
. "$E2E/common.sh"
# shellcheck source=gitlab/gitlab.sh
. "$E2E/gitlab.sh"
# shellcheck source=gitlab/fleet.sh
. "$E2E/fleet.sh"
# shellcheck source=gitlab/scenarios.sh
. "$E2E/scenarios.sh"

ALL_SCENARIOS=(basic scripts variables exit_codes artifacts cache registry pipeline_build
  pipeline_capture pipeline_iso build_cache pipeline_artifacts child_pipeline_artifacts share
  services timeout cancel restart)

usage() {
  sed -n '/^# Usage:/,/^# Needs:/p' "$0" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

abs() {
  local p
  p=$(command -v "$1" 2>/dev/null) || die "$1: not found"
  [ -x "$p" ] || die "$1: not executable"
  echo "$(cd "$(dirname "$p")" && pwd)/$(basename "$p")"
}

E2E_TOKENS=${E2E_TOKENS:-1}
VK=${VK:-$REPO/dist/vk} VK_HUB='' VK_REGISTRY='' VK_BOOT='' VK_GITLAB='' KEEP='' RESET='' STOP_ONLY='' RUN=''
SCENARIOS=()
while [ $# -gt 0 ]; do
  case $1 in
    --vk) VK=$2 && shift ;;
    --vk-hub) VK_HUB=$2 && shift ;;
    --vk-registry) VK_REGISTRY=$2 && shift ;;
    --vk-boot) VK_BOOT=$2 && shift ;;
    --vk-gitlab) VK_GITLAB=$2 && shift ;;
    --scenario) IFS=, read -r -a s <<<"$2" && SCENARIOS+=("${s[@]}") && shift ;;
    --keep) KEEP=1 ;;
    --reset-gitlab) RESET=1 ;;
    --stop-gitlab) STOP_ONLY=1 ;;
    --run-dir) RUN=$2 && shift ;;
    -h | --help) usage ;;
    *) echo "unknown argument: $1" >&2 && usage ;;
  esac
  shift
done

for tool in curl jq git openssl ss ip shuf; do
  command -v "$tool" >/dev/null || die "needs $tool"
done
if [ -z "$VK_BOOT" ]; then
  VK_BOOT=$(command -v vk || true)
  [ -n "$VK_BOOT" ] || VK_BOOT=$VK
fi
[ -n "$VK_BOOT" ] || usage
VK_BOOT=$(abs "$VK_BOOT")

GL_HOST=${GL_HOST:-$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')}
[ -n "$GL_HOST" ] || die "no host address for GitLab (set GL_HOST)"
digest=${GITLAB_IMAGE##*@sha256:}
GL_DIR=${VK_GITLAB_E2E_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/vk-gitlab-e2e}/gitlab-${digest:0:12}

if [ -n "$STOP_ONLY" ]; then
  gl_load
  gl_down
  exit 0
fi

VK=$(abs "$VK")
VK_HUB=$(abs "${VK_HUB:-$(dirname "$VK")/vk-hub}")
if [ -z "$VK_REGISTRY" ] && [ -x "$(dirname "$VK_HUB")/vk-registry" ]; then
  VK_REGISTRY=$(dirname "$VK_HUB")/vk-registry
fi
[ -z "$VK_REGISTRY" ] || VK_REGISTRY=$(abs "$VK_REGISTRY")
VK_GITLAB=$(abs "${VK_GITLAB:-$(dirname "$VK_HUB")/vk-gitlab}")
[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "no writable /dev/kvm"

[ ${#SCENARIOS[@]} -gt 0 ] || SCENARIOS=("${ALL_SCENARIOS[@]}")
for s in "${SCENARIOS[@]}"; do
  declare -F "sc_$s" >/dev/null || die "unknown scenario $s (known: ${ALL_SCENARIOS[*]})"
done

RUN_ID=$(date +%Y%m%d-%H%M%S)
RUN=${RUN:-$REPO/target/e2e/$RUN_ID}
[ ! -e "$RUN" ] || [ -z "$(ls -A "$RUN")" ] || die "--run-dir $RUN is not empty"
# The node refuses to share CI tools if another user could replace their directory.
umask go-w
mkdir -p "$RUN"
RUN=$(cd "$RUN" && pwd -P)
dir=$RUN
while :; do
  owner=$(stat -c %u "$dir") mode=$((8#$(stat -c %a "$dir")))
  [ "$owner" = 0 ] || [ "$owner" = "$(id -u)" ] ||
    die "$dir belongs to another user: choose another --run-dir"
  if ((mode & 8#022)) && ! ((mode & 8#1000)); then
    die "other users can write to $dir: chmod go-w it, or choose another --run-dir"
  fi
  [ "$dir" != / ] || break
  dir=$(dirname "$dir")
done
LOGS=$RUN/logs
mkdir -p "$LOGS" "$RUN/results"
E2E_MASKED_VALUE="e2eMasked$(openssl rand -hex 8)"
E2E_FILE_VALUE="e2e-file-content-$RUN_ID"
# The protected branch of the `share` scenario, which the hub's share rule names.
SHARE_TARGET=e2e-share-main
log "run dir: $RUN"

T0=$(date +%s)
teardown() {
  local rc=$?
  set +e
  # Scenarios still running in the background (not `jobs -p`: the fleet's components are
  # background jobs too, and --keep leaves them up).
  local p
  for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null; done
  if [ -n "$KEEP" ]; then
    log "--keep: leaving everything up. GitLab: ${GL_URL:-?} (root / see $GL_DIR/instance.env);"
    log "  hub: $RUN/hub/hub.toml; node: VIRTKIT_CONFIG=$RUN/node/config.toml;"
    log "  stop with: tests/gitlab-e2e.sh --stop-gitlab, and kill the pids in $RUN/*.pid"
  else
    fleet_down
    [ -z "${GL_PAT:-}" ] || [ -z "${GL_RUNNER_ID:-}" ] ||
      api DELETE "/runners/$GL_RUNNER_ID" >/dev/null 2>&1
    gl_down
  fi
  print_summary
  log "logs: $LOGS; job traces: $RUN/jobs; total $(($(date +%s) - T0))s"
  [ "$rc" -ne 0 ] || [ "$FAILED" -eq 0 ] || rc=1
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

if [ -n "$RESET" ]; then
  log "gitlab: discarding the cached instance in $GL_DIR"
  gl_load
  gl_down
  rm -rf "$GL_DIR"
fi

log "vk-gitlab: $("$VK_GITLAB" --version)"
log "vk: $("$VK" --version); vk-hub: $("$VK_HUB" --version 2>&1 | head -1)"

T_GL=$(date +%s)
gl_up
gl_seed
T_GL=$(($(date +%s) - T_GL))

hub_up
if [ -n "$VK_REGISTRY" ]; then
  [ "$E2E_TOKENS" = 0 ] || hub_subjects
  registry_up
fi
node_up
vk_gitlab_config
"$VK_GITLAB" verify --config "$RUN/vk-gitlab/config.toml" >"$LOGS/vk-gitlab-verify.log" 2>&1 ||
  { cat "$LOGS/vk-gitlab-verify.log" >&2; die "vk-gitlab verify failed"; }
vk_gitlab_up

# run_scenario <name>: its log in $LOGS/scenario-<name>.log, its result in
# $RUN/results/<name>. Callers run it in a subshell (`&` or `( )`), and it forks none of its
# own, so killing that subshell stops the scenario.
run_scenario() {
  local name=$1
  local log=$LOGS/scenario-$name.log
  set +e
  {
    SC_ERRORS=0 SC_DETAIL=''
    log "scenario $name: start"
    if "sc_$name" && [ "$SC_ERRORS" -eq 0 ]; then
      echo "PASS|$SC_DETAIL" >"$RUN/results/$name"
    fi
    log "scenario $name: done"
  } >>"$log" 2>&1
  [ -s "$RUN/results/$name" ] ||
    echo "FAIL|$(grep -h 'assertion:' "$log" | head -3 | sed 's/.*assertion: //' | paste -sd ';')" \
      >"$RUN/results/$name"
}

T_SC=$(date +%s)
pids=()
for s in "${SCENARIOS[@]}"; do
  case $s in
    restart) ;;
    registry | pipeline_build | pipeline_capture | pipeline_iso | build_cache | \
      pipeline_artifacts | child_pipeline_artifacts | share)
      if [ -z "$VK_REGISTRY" ] || [ "$E2E_TOKENS" = 0 ]; then
        echo "SKIP|needs a vk-registry taking hub tokens" >"$RUN/results/$s"
      elif [[ $s == pipeline_capture || $s == pipeline_iso ]] && [ -z "${E2E_CAPTURE_DIR:-}" ]; then
        echo "SKIP|needs E2E_CAPTURE_DIR, a directory whose Dockerfile installs a system" \
          >"$RUN/results/$s"
      else
        run_scenario "$s" &
        pids+=($!)
      fi
      ;;
    cache)
      if [ -z "$VK_REGISTRY" ]; then
        echo "SKIP|no vk-registry: the node keeps caches only in a remote [registry]" \
          >"$RUN/results/cache"
      else
        run_scenario cache &
        pids+=($!)
      fi
      ;;
    *)
      run_scenario "$s" &
      pids+=($!)
      ;;
  esac
done
for p in ${pids[@]+"${pids[@]}"}; do wait "$p" || true; done
pids=()
for s in "${SCENARIOS[@]}"; do
  [ "$s" = restart ] && (run_scenario restart)
done
T_SC=$(($(date +%s) - T_SC))

for s in "${SCENARIOS[@]}"; do
  r=$(cat "$RUN/results/$s" 2>/dev/null || echo "FAIL|no result")
  case ${r%%|*} in
    PASS) pass "$s" "${r#*|}" ;;
    SKIP) skip "$s" "${r#*|}" ;;
    *) failed "$s" "${r#*|} (see $LOGS/scenario-$s.log)" ;;
  esac
done
# Every hub request vk-gitlab drops mid-flight costs a connection (and a TLS handshake for the
# next). A few come from the restart scenario's SIGKILL; one per job is already a leak.
jobs_run=$(find "$RUN/jobs" -name '*.json' 2>/dev/null | wc -l)
aborts=$(grep -c 'connection closed before message completed' "$LOGS/hub.log" || true)
if [ "$aborts" -le "$jobs_run" ]; then
  pass hub_requests "$aborts requests dropped mid-flight over $jobs_run jobs"
else
  failed hub_requests "$aborts requests dropped mid-flight over $jobs_run jobs (see $LOGS/hub.log)"
fi
log "timings: gitlab up+seed ${T_GL}s ($([ -n "${GL_REUSED:-}" ] && echo reused || echo booted)), scenarios ${T_SC}s"
