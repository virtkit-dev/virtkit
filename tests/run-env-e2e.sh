#!/usr/bin/env bash
# Run with VK=./dist/vk. Needs KVM and access to the Debian image.
set -euo pipefail
VK="${VK:-vk}"
VK="$(realpath "$(command -v "$VK")")"
cd "$(dirname "$0")"
multi=$'first line\nsecond \'quoted\' line\n'
"$VK" run -f run-env/Dockerfile --context run-env --target base --env "MULTI=$multi" -- sh -c '
    set -eu
    expected=$MULTI
    export EXPECTED="$expected"
    unset MULTI IMAGE_ONLY
    /bin/bash -lc '\''
        set -eu
        test "$MULTI" = "$EXPECTED"
        test "$IMAGE_ONLY" = from-image
        test "$(image-tool)" = image-path-ok
        test ! -e /etc/virtkit/env
        test ! -e /etc/virtkit/user
        test -f /run/vk/env.json
        test ! -e /virtkit-service.json
        before=$PATH
        . /etc/profile.d/zz-virtkit-env.sh
        . /etc/profile.d/zz-virtkit-env.sh
        test "$PATH" = "$before"
        test "$MULTI" = "$EXPECTED"
        IMAGE_ONLY=session
        export IMAGE_ONLY
        . /etc/profile.d/zz-virtkit-env.sh
        test "$IMAGE_ONLY" = session
    '\''
    # Inspect the covered root directory: no placeholder or boot config was written.
    mkdir /run/root-view
    mount --bind / /run/root-view
    test ! -e /run/root-view/etc/profile.d/zz-virtkit-env.sh
    test ! -e /run/root-view/virtkit-service.json
    umount /run/root-view
    printf invalid >/run/vk/env/0.json
    if output=$(/run/vk/bin/vk-agent env --export 2>/dev/null); then
        echo "corrupt environment unexpectedly accepted" >&2
        exit 1
    fi
    test -z "$output"
    echo "login environment: PASS"
'

# The RAM image carries its config inside the root initramfs: PID 1 must unlink it.
"$VK" run --ram --mem 2G --source oci debian:bookworm \
    --env "MULTI=$multi" --env PATH=/ram/image/bin:/usr/bin:/bin -- sh -c '
    set -eu
    export EXPECTED="$MULTI"
    unset MULTI
    /bin/bash -lc '\''
        set -eu
        test "$MULTI" = "$EXPECTED"
        case "$PATH" in /ram/image/bin:*) ;; *) exit 1 ;; esac
        test ! -e /virtkit-service.json
        test ! -e /etc/virtkit/env
        echo "RAM login environment: PASS"
    '\''
'
"$VK" run --ram --mem 2G --source oci debian:bookworm --env MARK=set --login-env= -- sh -c '
    set -eu
    test "$MARK" = set
    unset MARK
    test -z "$(/bin/bash -lc "echo \${MARK-}")"
    test ! -e /etc/profile.d/zz-virtkit-env.sh
    echo "RAM --login-env=: PASS"
'

"$VK" run -f run-env/Dockerfile --context run-env --target nonroot \
    --env "MULTI=$multi" -- sh -c '
    set -eu
    test "$(id -u)" = 65534
    export EXPECTED="$MULTI"
    unset MULTI IMAGE_ONLY
    /bin/bash -lc '\''
        set -eu
        test "$MULTI" = "$EXPECTED"
        test "$IMAGE_ONLY" = from-image
        test "$(image-tool)" = image-path-ok
        test ! -r /run/vk/env.json
        echo "non-root login environment: PASS"
    '\''
'

# Plain OCI boots take a different conversion path from Dockerfile builds. Exercise
# both disk and RAM boots with an image that declares an unprivileged USER.
for medium in disk ram; do
    flags=()
    if [ "$medium" = ram ]; then flags+=(--ram); fi
    "$VK" run "${flags[@]}" --mem 2G --source oci nginxinc/nginx-unprivileged:1.27-alpine \
        --env "MULTI=$multi" -- sh -c '
        set -eu
        test "$(id -u)" -ne 0
        test "$(stat -c %u /var/cache/nginx)" = "$(id -u)"
        mkdir /var/cache/nginx/vk-env-private
        chmod 700 /var/cache/nginx/vk-env-private
        printf writable >/var/cache/nginx/vk-env-private/value
        test "$(cat /var/cache/nginx/vk-env-private/value)" = writable
        export EXPECTED="$MULTI"
        unset MULTI
        /bin/sh -lc '\''
            set -eu
            test "$MULTI" = "$EXPECTED"
            test ! -e /virtkit-service.json
            test ! -r /run/vk/env.json
            echo "plain non-root login environment: PASS"
        '\''
    '
done

# Keep the image entrypoint as PID 1 and use the reparented agent for exec and SSH. Its login
# shells recover nothing by default.
work=$(mktemp -d)
cleanup() {
    # A failed boot may not have registered a VM yet.
    for vm in vm login; do
        "$VK" stop "$work/$vm" >/dev/null 2>&1 || true
    done
    rm -rf "$work"
}
trap cleanup EXIT
"$VK" run -f run-env/Dockerfile --context run-env --target fullvm --init entrypoint --kernel default \
    --env "MULTI=$multi" --ssh-client --state-dir "$work/vm" --detach -- sleep infinity
"$VK" exec "$work/vm" -- sh -c '
    set -eu
    test "$IMAGE_ONLY" = from-image
    test "$(image-tool)" = image-path-ok
    test ! -e /etc/profile.d/zz-virtkit-env.sh
    unset MULTI IMAGE_ONLY
    /bin/bash -lc '\''
        set -eu
        test -z "${MULTI+set}${IMAGE_ONLY+set}"
        case "$PATH" in */opt/image/bin*) exit 1 ;; esac
        echo "full-VM login environment of its own: PASS"
    '\''
'
"$VK" stop "$work/vm"
"$VK" run -f run-env/Dockerfile --context run-env --target fullvm --init entrypoint --kernel default \
    --login-env all \
    --env "MULTI=$multi" --env "EXPECTED=$multi" --ssh-client --state-dir "$work/vm" --detach \
    -- sleep infinity
"$VK" exec "$work/vm" -- sh -c '
    set -eu
    for i in $(seq 1 30); do
        test "$(cat /proc/1/comm)" = sleep && break
        sleep 1
    done
    test "$(cat /proc/1/comm)" = sleep
    test "$(stat -f -c %T /run)" = tmpfs
    test "$(stat -c %u:%g /etc/profile.d)" = 0:65534
    test "$(stat -c %u:%g /etc/profile.d/private)" = 0:65534
    unset MULTI IMAGE_ONLY
    /bin/bash -lc '\''
        set -eu
        test "$MULTI" = "$EXPECTED"
        test "$IMAGE_ONLY" = from-image
        test "$(image-tool)" = image-path-ok
        echo "full-VM login environment: PASS"
    '\''
'
"$VK" ssh "$work/vm" -- /bin/bash -l -s <<'GUEST'
set -eu
case "$PATH" in /opt/image/bin:*) ;; *) exit 1 ;; esac
unset MULTI IMAGE_ONLY
. /etc/profile.d/zz-virtkit-env.sh
test "$MULTI" = "$EXPECTED"
test "$IMAGE_ONLY" = from-image
GUEST
"$VK" exec "$work/vm" -- sh -c '
    set -eu
    umask 077
    printf "PATH=/session/bin:/usr/bin:/bin\n" >/run/virtkit-session-env
'
"$VK" ssh "$work/vm" -- /bin/bash -l -s <<'GUEST'
set -eu
test "$PATH" = /session/bin:/usr/bin:/bin
. /etc/profile.d/zz-virtkit-env.sh
test "$PATH" = /session/bin:/usr/bin:/bin
echo "SSH login PATH: PASS"
GUEST
"$VK" stop "$work/vm"

# login_env, on an image whose login files own PATH and the loader path.
system=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
image=/opt/image/bin:/opt/appliance/bin:/opt/appliance/sbin:$system
login=$system:/opt/appliance/bin:/opt/appliance/sbin
lib=/opt/appliance/lib
own="PATH=$login LD_LIBRARY_PATH=$lib IMAGE_ONLY= MARK="
marked="PATH=$login LD_LIBRARY_PATH=$lib IMAGE_ONLY= MARK=set"
merged="PATH=$image:/opt/appliance/bin:/opt/appliance/sbin LD_LIBRARY_PATH=$lib IMAGE_ONLY=from-image MARK=set"
appliance() { # vk run flags
    "$VK" run -f run-env/Dockerfile --context run-env --target appliance --kernel default \
        --env MARK=set --state-dir "$work/login" --detach "$@" -- sleep infinity
}
check() { # what login shells hold, hook or no-hook, vk exec's target
    local want=$1 hook=$2
    shift 2
    "$VK" exec "$@" -- login-check "$want" "$hook" "$image"
}
stop() { "$VK" stop "$work/login"; }

appliance --init entrypoint
# The login files alone: the same root, without what vk mounts over it.
"$VK" exec "$work/login" -- sh -c '
    set -eu
    mkdir /run/root-view
    mount --bind / /run/root-view
    mount --rbind /dev /run/root-view/dev
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin chroot /run/root-view \
        /usr/local/bin/login-check "$1" bare "$2"
    umount -l /run/root-view
' sh "$own" "$image"
check "$own" no-hook "$work/login"
stop
appliance --init image --init-argv '/bin/sleep infinity'
check "$own" no-hook "$work/login"
stop
appliance --init entrypoint --login-env MARK
check "$marked" hook "$work/login"
stop
appliance --init entrypoint --login-env all
check "$merged" hook "$work/login"
stop
# vk-agent as PID 1.
appliance
check "$merged" hook "$work/login"
stop
appliance --login-env=
check "$own" no-hook "$work/login"
stop
echo "--login-env: PASS"

# A compose primary and its sibling, on roots that outlive the setting.
compose() { # init, x-virtkit.login_env (empty = unset), vk run flags
    local x="init: $1, kernel: default, persist_root: true${2:+, login_env: $2}"
    shift 2
    cat >"$work/compose.yaml" <<EOF
services:
  main:
    build: { context: "$PWD/run-env", target: appliance }
    environment: { MARK: set }
    depends_on: [side]
    x-virtkit: { $x }
  side:
    build: { context: "$PWD/run-env", target: appliance }
    environment: { MARK: set }
    x-virtkit: { $x }
EOF
    "$VK" run --compose "$work/compose.yaml" --primary main "$@" \
        --state-dir "$work/login" --detach -- sleep infinity
}
compose entrypoint ""
# Without a primary there is nothing for the flag to set.
if "$VK" run --compose "$work/compose.yaml" --login-env all 2>"$work/refused"; then exit 1; fi
grep -q -- --login-env "$work/refused"
check "$own" no-hook "$work/login"
check "$own" no-hook "$work/login" --service side
"$VK" exec "$work/login" -- touch /kept
stop
compose entrypoint "[MARK]"
"$VK" exec "$work/login" -- test -e /kept
check "$marked" hook "$work/login"
check "$marked" hook "$work/login" --service side
stop
# The flag is the primary's alone.
compose entrypoint all --login-env MARK
"$VK" exec "$work/login" -- test -e /kept
check "$marked" hook "$work/login"
check "$merged" hook "$work/login" --service side
stop
# Without service exec, which puts the agent on the primary's PATH.
compose default "[]" --no-service-exec
check "$own" no-hook "$work/login"
check "$own" no-hook "$work/login" --service side
stop
echo "x-virtkit.login_env: PASS"
