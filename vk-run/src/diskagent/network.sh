#!/bin/sh
# network [<mac> <address>/<prefix> <gateway>|none]
#
# At each boot, assign vk's address by MAC. Keep the guest's own default route
# and name server. Supply either if missing and a gateway is given.
# With no arguments, only remove vk's name server from the previous boot.

mac=$1 address=$2 gateway=$3

# Poll the network.target job because systemd-run needs systemd 233 for After=network.target.
network_target_pending() {
	case $(systemctl show -p Job network.target) in Job=[1-9]*) ;; *) return 1 ;; esac
}

# port matches the MAC. card holds the address and may be the port itself,
# its bridge or its bond.
find_card() {
	port=
	for dev in /sys/class/net/*; do
		# Bridges and VLANs can share the port's MAC.
		if [ -e "$dev/device" ] && [ "$(cat "$dev/address")" = "$mac" ]; then
			port=${dev##*/}
		fi
	done
	card=$port
	while [ -e "/sys/class/net/$card/master" ]; do
		card=$(cd -P "/sys/class/net/$card/master" && pwd)
		card=${card##*/}
	done
	[ -n "$card" ]
}

# A udev rename can invalidate the interface name during this attempt.
configure() {
	if ! find_card; then
		echo "no network card has the MAC $mac" >&2
		return 1
	fi
	ip link set "$port" up && ip link set "$card" up &&
		ip address replace "$address" dev "$card" || return 1
	if [ "$gateway" != none ] && [ -z "$(ip -4 route show default)" ]; then
		ip route replace default via "$gateway" dev "$card" || return 1
	fi
}

in_place() {
	ip -4 address show dev "$card" | grep -qF "inet $address " &&
		{ [ "$gateway" = none ] || [ -n "$(ip -4 route show default)" ]; }
}

mark='# added by vk, which replaces it at each boot'
newline='
'

forget_name_server() {
	grep -qsxF "$mark" /etc/resolv.conf || return 0
	kept=$(sed "/^$mark\$/{N;/\\nnameserver /d;}" /etc/resolv.conf) &&
		printf '%s' "$kept${kept:+$newline}" >/etc/resolv.conf
}

add_name_server() {
	servers=$(grep -s '^nameserver' /etc/resolv.conf)
	if [ -z "$servers" ]; then
		# The last line may lack a newline.
		if [ -n "$(tail -c 1 /etc/resolv.conf 2>/dev/null)" ]; then
			echo >>/etc/resolv.conf
		fi
		printf '%s\nnameserver %s\n' "$mark" "$gateway" >>/etc/resolv.conf
	elif ! printf '%s\n' "$servers" | grep -qv '[[:space:]]127\.0\.0\.53[[:space:]]*$' &&
		! grep -qs '^nameserver' /run/systemd/resolve/resolv.conf; then
		# The systemd-resolved stub is the only resolver and has no upstream.
		# By default it treats single-label names such as vk guest names as local.
		mkdir -p /run/systemd/resolved.conf.d &&
			printf '[Resolve]\nDNS=%s\nResolveUnicastSingleLabel=yes\n' "$gateway" \
				>/run/systemd/resolved.conf.d/vk.conf &&
			systemctl restart systemd-resolved
	fi
}

forget_name_server
[ $# != 0 ] || exit 0

left=300
while network_target_pending; do
	if [ "$left" = 0 ]; then
		echo "network.target is not reached yet: not waiting for it" >&2
		break
	fi
	left=$((left - 1))
	sleep 1
done
# A kernel may refuse to rename a card that is up.
udevadm settle --timeout=30
# Network managers can remove unfamiliar addresses when configuring a card.
if systemctl is-active --quiet NetworkManager; then
	nm-online -s -q -t 60
fi

# A network manager can still remove the address after these waits.
card= held=0 tries=60
while [ "$held" -lt 3 ]; do
	if [ -n "$card" ] && in_place; then
		held=$((held + 1))
	elif [ "$tries" -gt 0 ]; then
		held=0
		tries=$((tries - 1))
		configure || card=
	else
		echo "the system has no lasting address $address" >&2
		exit 1
	fi
	sleep 1
done
if [ "$gateway" != none ]; then
	add_name_server || echo "the system has no name server: vk could not add its own" >&2
fi
: >/run/vk-network
