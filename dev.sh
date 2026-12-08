#!/usr/bin/env bash
# dev.sh — fast, crate-scoped type checking, linting, formatting and targeted tests, plus
# an interactive shell in a shared vk development VM that shuts down when idle. The
# mold-linking RUSTFLAGS match every build.sh invocation, and the dev profile and target/
# directory match build.sh --fast, so the two workflows reuse each other's artifacts.
#
# Examples:
#   ./dev.sh check
#   ./dev.sh clippy
#   ./dev.sh fmt
#   ./dev.sh fmt --check
#   ./dev.sh test
#   ./dev.sh build -p vk-testkit
#   ./dev.sh check -p vk-core
#   ./dev.sh clippy -p vk-run --lib
#   ./dev.sh test -p vk-core dockerignore::tests
#   ./dev.sh test -p vk-core --lib dockerignore::tests
#   ./dev.sh test -p vk-core --test exec disconnect_kills_remote_process
#   ./dev.sh test -p vk-driver --bin vk lifecycle::tests
#   ./dev.sh shell
#   ./dev.sh stop
#
# When the vk on PATH can lend shared caches (`vk check --feature shared-cache`), Cargo
# compiles through sccache, cached in vk's `sccache` shared cache. VK_DEV_SCCACHE=0 turns
# that off.
#
# VK_DEV_CPUS / VK_DEV_MEM size the VM (default: host cpus, 8G). VK_DEV_IDLE_SECS sets how
# long it survives with no cargo command or open shell (default: 1800, 0 = until
# ./dev.sh stop). VK_DEV_CMD_TIMEOUT caps each cargo command (default: 3600 s, 0 = no cap).
# Starting a VM also deletes the stopped VMs, disks included, of this
# repository's checkouts that no longer exist.
#
# The VM boots with nested virtualization when the host allows it and the vk on PATH can ask
# for it, so `./dev.sh shell` can run vk inside vk — build and boot microVMs, not just
# compile them.
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$PWD

usage() {
  cat >&2 <<'EOF'
usage: ./dev.sh check  [-p <package>] [cargo check arguments]
       ./dev.sh clippy [-p <package>] [cargo clippy arguments] [-- <lint flags>]
       ./dev.sh fmt    [-p <package>] [cargo fmt arguments] [-- <rustfmt flags>]
       ./dev.sh test   [-p <package>] [target] [test filter]
       ./dev.sh build  -p <package> [cargo build arguments]
       ./dev.sh shell
       ./dev.sh stop

`build` makes debug binaries of helpers such as vk-testkit; a runnable vk, which embeds the
kernel and agent, comes from ./build.sh --fast.

Bare `./dev.sh check`, `clippy` or `test` covers the whole workspace, every target, the
way CI does it — so nothing hides in a crate or a test file you did not think to name.
Narrow it when the change is small: `-p <package>` for one crate, and --lib, --bin NAME
or --test NAME (--doc and --example NAME also count) for one target, plus the changed
module or test name as a filter. `check` and `clippy` pass --all-targets unless you
select a target, which excludes doctests — `test` does not need it, since cargo already
runs every target and the doctests with it. Optimized profiles stay rejected: use
./build.sh when shipping. `clippy` is `check` with the lints CI gates on: it defaults to
`-- -D warnings`, so a warning fails the command as it would on a pull request, and your
own `--` flags replace that default. `fmt` uses the pinned toolchain's rustfmt to match
CI; a different host rustfmt may disagree. `--check` reports without writing. With no
`-p` or `--all`, it formats the whole workspace. `shell` opens an interactive shell in
the same VM under the cargo commands' own environment, and holds the VM for as long as
it runs; that VM nests where the host allows it and the vk on PATH can ask for it, so
the shell can boot vk's own microVMs rather than only compile them, keeping their images
and boot scratch on the guest's disk. The first command boots a vk development VM; by
default it powers off after 1800 seconds without a cargo command. Set VK_DEV_IDLE_SECS
to change the window, or to 0 to keep the VM until ./dev.sh stop. A cargo command is
killed after VK_DEV_CMD_TIMEOUT seconds (default 3600, 0 = no limit), so a hung test or
build fails instead of holding the VM.
EOF
  exit 2
}

command -v vk >/dev/null 2>&1 || {
  echo "dev.sh: vk is required for the Docker-free development loop" >&2
  exit 1
}
command -v flock >/dev/null 2>&1 || {
  echo "dev.sh: flock is required to coordinate the shared development VM" >&2
  exit 1
}
VK=$(command -v vk)
# Outside the repo on purpose. Inside target/ a `cargo clean` — host-side or from the
# guest, where target/ is shared read-write — would delete a live VM's sockets and lock
# from under it, and the VM's own control sockets would be re-exported into the guest
# over virtiofs. Keyed by checkout path so two checkouts get two VMs.
STATE_DIR="${XDG_STATE_HOME:-${HOME:?set HOME or XDG_STATE_HOME so the VM has a state directory}/.local/state}/virtkit/dev-vm-$(printf %s "$ROOT" | sha256sum | cut -c1-16)"

# A state dir's name is only a hash of its checkout's path, so it records the checkout and
# its repository; the sweep below needs both. Empty outside git: no sweep.
CHECKOUT_FILE=checkout
GIT_COMMON=$(git -C "$ROOT" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)

# Delete the state dirs of this repository's checkouts that are gone. dev.lock keeps out
# dev.sh, and the flock on the dir itself, which a `vk run` holds for its whole life, keeps
# out a VM that is running, building its image or wedged. The checkout is checked again
# under both locks, and the record goes only once the rest is gone, so a failed delete is
# retried next time. A checkout on an unmounted volume counts as gone. Another repository's
# dirs, dirs from before the record and those of a deleted repository are left alone.
sweep_gone_checkouts() {
  local dir checkout common
  [ -n "$GIT_COMMON" ] || return 0
  for dir in "${STATE_DIR%/*}"/dev-vm-*; do
    if [ "$dir" = "$STATE_DIR" ] || [ ! -f "$dir/$CHECKOUT_FILE" ]; then
      continue
    fi
    { IFS= read -r checkout && IFS= read -r common; } <"$dir/$CHECKOUT_FILE" || continue
    if [ "$common" != "$GIT_COMMON" ] || [ -z "$checkout" ] || [ -e "$checkout" ]; then
      continue
    fi
    (
      # Read-only, so a sweep that lost the race cannot recreate dev.lock in a dir being
      # deleted. Every recorded dir has one: lock_state_dir runs before the record is written.
      { exec 8<"$dir/dev.lock" 7<"$dir"; } 2>/dev/null || exit 0
      flock -n 8 || exit 0
      flock -n 7 || exit 0
      [ -f "$dir/$CHECKOUT_FILE" ] || exit 0
      [ ! -e "$checkout" ] || exit 0
      find "$dir" -mindepth 1 -maxdepth 1 ! -name "$CHECKOUT_FILE" ! -name dev.lock \
        -exec rm -rf -- {} + || exit 1
      rm -f -- "$dir/$CHECKOUT_FILE" "$dir/dev.lock" || exit 1
      rmdir -- "$dir" || exit 1
      echo "dev.sh: deleted the development VM of $checkout, which is gone" >&2
    ) || echo "dev.sh: warning: could not delete $dir" >&2
  done
}

# Take the lock on fd 9 and hold it for the caller. It closes the window between probing
# the VM and starting one, which vk's own state-dir lock turns into a hard failure rather
# than a wait. The timeout keeps a wedged first boot from hanging every other terminal.
# A lock won on a dev.lock that a sweep has since deleted guards nothing, so retry on the new
# one.
lock_state_dir() {
  while :; do
    mkdir -p "$STATE_DIR"
    # A sweep can remove the directory between mkdir and open.
    exec 9>"$STATE_DIR/dev.lock" || {
      if [ -d "$STATE_DIR" ]; then
        echo "dev.sh: cannot open $STATE_DIR/dev.lock" >&2
        exit 1
      fi
      continue
    }
    flock -w 600 9 || {
      echo "dev.sh: timed out waiting for another dev.sh to release the VM lock" >&2
      exit 1
    }
    [ /dev/fd/9 -ef "$STATE_DIR/dev.lock" ] && return
  done
}

MODE=${1:-}
case "$MODE" in
  check | clippy | fmt | test | build)
    shift
    ;;
  shell)
    shift
    [ "$#" -eq 0 ] || usage
    # The remote pty needs -t, which vk exec only accepts with both local ends on a
    # terminal; and a shell reading a redirected stdin would exit before the caller
    # could type into it.
    { [ -t 0 ] && [ -t 1 ]; } || {
      echo "dev.sh: shell needs a terminal on stdin and stdout" >&2
      exit 1
    }
    ;;
  stop)
    shift
    [ "$#" -eq 0 ] || usage
    [ -d "$STATE_DIR" ] || {
      echo "dev.sh: development VM is not running" >&2
      exit 0
    }
    lock_state_dir
    # Gate on the registry rather than on an agent probe: a VM still building its image,
    # or one whose agent has wedged, is running and must stay stoppable. `vk stop DIR`
    # exits non-zero when nothing matches, which is "already stopped" here.
    "$VK" stop "$STATE_DIR" || true
    exit 0
    ;;
  *) usage ;;
esac
args=("$@")

# Reject optimized profiles; broad validation is the default, and ./build.sh produces
# shippable binaries.
has_target=""
# fmt uses this to preserve an explicit scope (`--all`, `-p`); build requires a package.
# The shared parser also recognizes scope flags that cargo fmt does not use.
has_scope=""
has_package=""

reject() {
  echo "dev.sh: $1" >&2
  exit 2
}
# cargo's `bench` profile inherits `release`, so both mean an optimized build.
check_profile() {
  case "$1" in
    release | bench) reject "the $1 profile is optimized and disabled here; use ./build.sh when shipping" ;;
  esac
}
# .cargo/config.toml builds for musl, which is what ships; a glibc build would pass where
# the shipped binary fails, or the reverse.
check_target() {
  [ "$1" = x86_64-unknown-linux-musl ] ||
    reject "--target $1: binaries ship for x86_64-unknown-linux-musl, the default target here"
}
# Insert before a bare `--` to pass the argument to Cargo, not the invoked program.
insert_cargo_arg() {
  local out=() arg spliced=""
  for arg in ${args[@]+"${args[@]}"}; do
    if [ -z "$spliced" ] && [ "$arg" = -- ]; then
      out+=("$1")
      spliced=1
    fi
    out+=("$arg")
  done
  [ -n "$spliced" ] || out+=("$1")
  args=("${out[@]}")
}

# Validate Cargo arguments and record whether the caller selected a target.
check_cargo_args() {
  local argv=("$@") i arg
  for ((i = 0; i < ${#argv[@]}; i++)); do
    arg=${argv[$i]}
    # After `--`, arguments belong to libtest or rustfmt, not Cargo. Libtest's
    # `--test` and `--lib` must not count as Cargo target selection.
    if [ "$arg" = -- ]; then
      break
    fi
    case "$arg" in
      -r | --release)
        reject "release builds are intentionally disabled; use ./build.sh when shipping"
        ;;
      --profile)
        [ $((i + 1)) -lt ${#argv[@]} ] || usage
        check_profile "${argv[$((i + 1))]}"
        ;;
      --profile=*) check_profile "${arg#--profile=}" ;;
      --target)
        [ $((i + 1)) -lt ${#argv[@]} ] || usage
        check_target "${argv[$((i + 1))]}"
        ;;
      --target=*) check_target "${arg#--target=}" ;;
      --lib | --doc | --bin | --bin=* | --test | --test=* | --example | --example=* | \
        --all-targets | --bins | --tests | --benches | --examples)
        has_target=1
        ;;
      # `-p?*` covers both the attached (`-pvk-core`) and the `=` (`-p=vk-core`) forms.
      --all | --workspace)
        has_scope=1
        ;;
      -p | -p?* | --package | --package=*)
        has_scope=1
        has_package=1
        ;;
    esac
  done
}
# `shell` takes no cargo arguments to vet; every other mode is a cargo invocation.
[ "$MODE" = shell ] || check_cargo_args ${args[@]+"${args[@]}"}

# Default check/clippy to --all-targets to include test code, and fmt to --all to match
# CI's workspace scope. Leave test alone: Cargo runs every target; --all-targets omits doctests.
case "$MODE" in
  check | clippy) [ -n "$has_target" ] || insert_cargo_arg --all-targets ;;
  # Insert before `--` to support both Cargo's `./dev.sh fmt --check` and
  # rustfmt's `./dev.sh fmt -- --check`.
  fmt) [ -n "$has_scope" ] || insert_cargo_arg --all ;;
  # A whole-workspace build would make a vk without its embedded kernel: not a usable one.
  build) [ -n "$has_package" ] || reject "build needs -p <package>; a runnable vk comes from ./build.sh --fast" ;;
esac

# Match CI's `-D warnings` default unless the caller provides lint flags after a bare
# `--`. The exact match avoids treating arguments that merely contain `--` as separators.
if [ "$MODE" = clippy ]; then
  has_lint_sep=""
  for arg in "${args[@]}"; do
    if [ "$arg" = -- ]; then
      has_lint_sep=1
      break
    fi
  done
  [ -n "$has_lint_sep" ] || args+=(-- -D warnings)
fi
# Checked on every invocation, not just the one that boots: a typo should surface before it
# has waited for the VM lock. `:-` already substituted for an empty value.
idle_secs=${VK_DEV_IDLE_SECS:-1800}
case "$idle_secs" in
  *[!0-9]*) reject "VK_DEV_IDLE_SECS must be a whole number of seconds (0 = no timeout)" ;;
esac
cmd_secs=${VK_DEV_CMD_TIMEOUT:-3600}
case "$cmd_secs" in
  *[!0-9]*) reject "VK_DEV_CMD_TIMEOUT must be a whole number of seconds (0 = no limit)" ;;
esac
case "${VK_DEV_SCCACHE:-1}" in
  0 | 1) ;;
  *) reject "VK_DEV_SCCACHE must be 0 (compile without sccache) or 1" ;;
esac

# An older vk on PATH must still be able to build the version that introduces a flag, so
# what it can do is probed rather than assumed.
run_help=$("$VK" run --help 2>&1 || true)
# The shared cache store this vk would serve, if it can lend shared caches: the probe passes
# only for a vk that has them and a store it would serve, and names that store.
store=""
if [ "${VK_DEV_SCCACHE:-1}" = 1 ] && probe=$("$VK" check --feature shared-cache 2>/dev/null); then
  store=$(printf '%s\n' "$probe" | sed -n 's/^ok *shared-cache *store \(.*\)$/\1/p')
  store=${store%, made on first use}
fi

commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)
[ -n "$(git status --porcelain 2>/dev/null)" ] && commit="$commit (dirty)"
# Keep the Cargo build flags in sync with build.sh's BUILD_ENV, the mold-linking RUSTFLAGS
# included, so both workflows can reuse artifacts in target/.
DEV_ENV=(
  HOME=/tmp
  CARGO_HOME=/work/target/.cargo-home
  CARGO_TARGET_DIR=/work/target
  SOURCE_DATE_EPOCH=0
  "RUSTFLAGS=--remap-path-prefix=/work=/src --remap-path-prefix=/work/target/.cargo-home=/cargo -C link-arg=-fuse-ld=mold"
  "CFLAGS_x86_64_unknown_linux_musl=-ffile-prefix-map=/work=/src -ffile-prefix-map=/work/target/.cargo-home=/cargo"
  "VK_GIT_COMMIT=$commit"
)
shared_cache_args=()
[ -z "$store" ] || shared_cache_args=(--shared-cache sccache)
if [ "$MODE" = shell ]; then
  # Not a login shell: a login shell would run the image's profile scripts, which can reset
  # the PATH that puts the toolchain (/opt/toolchain/bin) in front.
  guest_cmd=(/bin/sh)
  what="opening a shell"
  # A vk run from the shell keeps its image cache and boot scratch on the guest's own
  # disk. HOME=/tmp above (which vk would otherwise derive both from) is the tmpfs the
  # agent mounts, capped at half the guest's RAM — an image conversion fills it. Added
  # in this branch only, so cargo's environment stays byte-identical to build.sh's.
  DEV_ENV+=(XDG_DATA_HOME=/var/tmp/vk/share XDG_CACHE_HOME=/var/tmp/vk/cache)
else
  guest_cmd=(cargo "$MODE" ${args[@]+"${args[@]}"})
  # Killing vk exec on the host or cargo alone can leave rustc and tests running
  # in the guest. Signal cargo's guest process group on timeout, Ctrl-C or stop.
  if [ "$cmd_secs" -gt 0 ]; then
    # shellcheck disable=SC2016 # expanded by the guest's sh
    guest_cmd=(sh -c '
      secs=$1; shift
      setsid "$@" & group=$!
      setsid sh -c "sleep $secs; kill -TERM -- -$group; sleep 60; kill -KILL -- -$group" \
        </dev/null >/dev/null 2>&1 & timer=$!
      trap "kill -INT -- -$group" INT
      trap "kill -TERM -- -$group" TERM HUP
      while :; do
        wait "$group" && rc=0 || rc=$?
        kill -0 "$group" 2>/dev/null || break
      done
      kill -TERM -- "-$timer" 2>/dev/null
      exit "$rc"' sh "$cmd_secs" "${guest_cmd[@]}")
  fi
  what="running cargo $MODE"
fi

# Does the host let a guest run guests of its own? `vk run --nested` refuses when it does
# not, and that must not take the whole dev loop down with it.
host_nests() {
  local path
  for path in /sys/module/kvm_intel/parameters/nested /sys/module/kvm_amd/parameters/nested; do
    case "$(cat "$path" 2>/dev/null)" in
      1 | Y | y) return 0 ;;
    esac
  done
  return 1
}
# vk inside vk: with --nested the VM gets VMX/SVM and so its own /dev/kvm, which is what
# lets `./dev.sh shell` build and boot microVMs (./dist/vk run …, ./build.sh) rather than
# only compile them.
nested_args=()
if [[ $run_help == *"--nested"* ]] && host_nests; then
  nested_args=(--nested)
fi

# The stamp holds what the running VM was booted from: the build image's inputs, then its
# shape — whether it nests, and the shared cache store it lends sccache, if any.
# VK_DEV_CPUS and VK_DEV_MEM take effect at the next boot. The image gets its Rust channel
# from the flake; update.sh keeps it in sync with rust-toolchain.toml, which the Dockerfile
# does not copy. Source and Cargo manifest edits are shared live at /work and never require
# a reboot.
# A changed image restarts the VM. So does a changed shape — a vk that can now nest or lend
# a shared cache, or VK_DEV_SCCACHE or the store changing — but only while no other dev.sh
# uses the VM: each holds use.lock shared from before it lets go of dev.lock until its
# command ends. One in use keeps its shape until its next boot, and this command uses it as
# it is: cargo is pointed at sccache only when the VM lends the cache.
image_inputs=$(sha256sum \
  .devcontainer/Dockerfile \
  .devcontainer/nix/flake.nix \
  .devcontainer/nix/flake.lock \
  rust-toolchain.toml | sha256sum | cut -d ' ' -f 1)
shape="${nested_args[*]} ${shared_cache_args[*]} $store"
stamp_file="$STATE_DIR/vm.stamp"
lock_state_dir
exec 8>"$STATE_DIR/use.lock"
# Retire the pre-rename stamp: a state dir is reused and never removed, so image.stamp
# would otherwise sit beside vm.stamp forever. Delete this line once no dev VM predating
# the rename can still be around.
rm -f "$STATE_DIR/image.stamp"
checkout_record=$(printf '%s\n%s' "$ROOT" "$GIT_COMMON")
[ "$(cat "$STATE_DIR/$CHECKOUT_FILE" 2>/dev/null)" = "$checkout_record" ] ||
  printf '%s\n' "$checkout_record" >"$STATE_DIR/$CHECKOUT_FILE"
agent_up=""
"$VK" status "$STATE_DIR" >/dev/null 2>&1 && agent_up=1
if [ -n "$agent_up" ]; then
  booted_image="" booted_shape=""
  { IFS= read -r booted_image && IFS= read -r booted_shape; } <"$stamp_file" 2>/dev/null || true
  if [ "$booted_image" != "$image_inputs" ]; then
    echo "dev.sh: development VM inputs changed; restarting it" >&2
    "$VK" stop "$STATE_DIR" || true
    agent_up=""
  elif [ "$booted_shape" != "$shape" ]; then
    if flock -x -n 8; then
      echo "dev.sh: development VM nesting or sccache changed; restarting it" >&2
      "$VK" stop "$STATE_DIR" || true
      agent_up=""
    else
      echo "dev.sh: development VM nesting or sccache changed, but the VM is in use;" >&2
      echo "        the change takes effect at its next boot" >&2
      shape=$booted_shape
    fi
  fi
fi

if [ -z "$agent_up" ]; then
  sweep_gone_checkouts
  echo "dev.sh: starting the development VM" >&2
  # The timeout owns the VM's lifetime, so the startup command only has to succeed quietly —
  # `true` says that outright instead of falling through to vk run's boot-info probe.
  lifetime_args=(--inactivity-timeout "$idle_secs" -- true)
  # Keep the source tree self-hosting across an upgrade: the vk already on PATH may predate
  # --inactivity-timeout, and it must still be able to compile the vk that introduces it.
  # Without the probe that vk fails on the unknown argument and the caller is sent chasing
  # the stuck-lock advice below. Delete this branch once the released vk carries the flag.
  if [[ $run_help != *"--inactivity-timeout"* ]]; then
    echo "dev.sh: the vk on PATH predates --inactivity-timeout, so this VM ignores" >&2
    echo "        VK_DEV_IDLE_SECS and lives until ./dev.sh stop; install a current vk" >&2
    echo "        (./build.sh --fast, then install dist/vk) to get the idle timeout" >&2
    lifetime_args=(-- sleep infinity)
  fi
  # --workdir associates this VM with the checkout, so list, stop and reboot from the tree
  # include it like any other VM in the project.
  #
  # fd 9 is closed for the child: --detach daemonizes with fork+setsid and inherits open
  # descriptors, so the VM would hold this lock for its whole lifetime — an flock lives on
  # the open file description, so our own close would not release it, and every later
  # dev.sh (./dev.sh stop included) would block on it.
  "$VK" run \
    --file "$ROOT/.devcontainer/Dockerfile" \
    --context "$ROOT/.devcontainer" \
    --workdir "$ROOT" \
    --state-dir "$STATE_DIR" \
    --net --cpus "${VK_DEV_CPUS:-host}" --mem "${VK_DEV_MEM:-8G}" --detach \
    "${nested_args[@]}" "${shared_cache_args[@]}" "${lifetime_args[@]}" 8>&- 9>&- || {
    echo "dev.sh: the development VM did not start; if a previous one is stuck holding" >&2
    echo "        $STATE_DIR — or one just expired and has not let go yet — clear it" >&2
    echo "        with ./dev.sh stop and retry" >&2
    exit 1
  }
  printf '%s\n%s\n' "$image_inputs" "$shape" >"$stamp_file"
fi
flock -s 8
exec 9>&-

# Checkouts sharing a store can reuse matching dependency and incremental workspace builds.
# A hit leaves local incremental state untouched, so the next edit can take longer to build.
# New entries from edited crates share the store's size cap with dependencies.
# Cargo excludes RUSTC_WRAPPER from unit fingerprints, and no build script here tracks it.
# This lets build.sh --fast reuse target/ even though it runs without sccache. A release
# build compiles in its own target dir, so cached objects never reach a shipped binary.
case " $shape " in
  *" --shared-cache sccache "*)
    DEV_ENV+=(
      RUSTC_WRAPPER=sccache
      SCCACHE_ALLOW_INCREMENTAL=cache
      SCCACHE_ENDPOINT=http://registry.vk/s3
      SCCACHE_BUCKET=job
      SCCACHE_S3_KEY_PREFIX=sccache
      SCCACHE_REGION=auto
      SCCACHE_S3_NO_CREDENTIALS=true
      SCCACHE_S3_USE_SSL=false
    )
    ;;
esac

# Run guest commands as the host uid/gid: rootless virtio-fs creates files in /work only as
# the host owner (or root). Explicit gid too, so an entry-less uid does not fall to gid 0
# (HOME is in DEV_ENV); one substitution per assignment so set -e catches either `id` failing.
host_uid=$(id -u)
host_gid=$(id -g)
exec_args=(--user "$host_uid:$host_gid" --dir /work)

# -t keeps cargo's colour and progress rendering, and is what makes the shell usable at
# all; vk exec requires both local stdin and stdout to be terminals for it, which `shell`
# has already insisted on.
if [ -t 0 ] && [ -t 1 ]; then
  exec_args+=(-t)
fi
for entry in "${DEV_ENV[@]}"; do exec_args+=(--env "$entry"); done
# /work is shared with cache=auto, which trusts cached attributes for 5 s: a host edit
# inside that window (git rebase --exec picks the next commit in under a second) is read
# from the guest's stale page cache. Drop dentries, inodes and pages so every run starts
# from the host's tree. Root is needed, hence a separate exec without --user.
"$VK" exec "$STATE_DIR" -- sh -c 'echo 3 >/proc/sys/vm/drop_caches'
echo "dev.sh: $what in the development VM" >&2
if [ "$MODE" = shell ] || [ "$cmd_secs" -eq 0 ]; then
  exec "$VK" exec "$STATE_DIR" "${exec_args[@]}" -- "${guest_cmd[@]}"
fi
rc=0 start=$SECONDS
"$VK" exec "$STATE_DIR" "${exec_args[@]}" -- "${guest_cmd[@]}" || rc=$?
if [ "$rc" -ne 0 ] && [ $((SECONDS - start)) -ge "$cmd_secs" ]; then
  echo "dev.sh: cargo $MODE hit the ${cmd_secs}s limit and was killed (VK_DEV_CMD_TIMEOUT)" >&2
fi
exit "$rc"
