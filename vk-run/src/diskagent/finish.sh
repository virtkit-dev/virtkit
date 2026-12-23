#!/bin/sh
# finish <root>
#
# Ends an unattended installation: installs vk's launcher (vk-agent.service, beside this script)
# into the system mounted at <root>, then reports success on the serial console. vk caches the
# system only after that line. Call it last, once the installer's own checks passed, then power
# off or restart.

here=${0%/*}
root=${1%/}

fail() {
	sh "$here/fail" "$1"
	exit 1
}

[ -n "$1" ] || fail "finish: name the root of the installed system"
[ -d "$root/etc" ] || fail "finish: no installed system at $1"

# After a disk error a file system turns read-only, and an installer may go on without noticing.
while read -r _ mounted type options _; do
	case "$mounted" in "${root:-/}" | "$root"/*) ;; *) continue ;; esac
	case "$type:$options" in
	ext[234]:ro | ext[234]:ro,* | btrfs:ro | btrfs:ro,* | xfs:ro | xfs:ro,*)
		fail "read-only file system: $mounted"
		;;
	esac
done </proc/mounts

units=$root/etc/systemd/system
# As `systemctl enable` does, which an installer may lack.
enable() {
	mkdir -p "$units/$1.wants" && ln -sf ../vk-agent.service "$units/$1.wants/vk-agent.service"
}
if mkdir -p "$units" &&
	cp "$here/vk-agent.service" "$units/vk-agent.service" &&
	chmod 644 "$units/vk-agent.service" &&
	enable "dev-disk-by\\x2dlabel-VKAGENT.device" && enable multi-user.target; then
	sync
	printf '\nvirtkit: the installation is complete\n' >/dev/ttyS0
else
	fail "finish: could not install vk-agent.service in $units"
fi
