#!/bin/sh
# network.sh <mac> <address>/<prefix> <gateway>|none
#
# Gives the system its address on vk's network, whatever its own configuration, which it leaves
# as it is: the card with that MAC, the default route and the name server only if the system
# has none. Run at each boot, once the system has set up its own network.

mac=$1 address=$2 gateway=$3

# One attempt, which udev may defeat by renaming the card meanwhile.
configure() {
	card=
	for dev in /sys/class/net/*; do
		# Not the bridges and VLANs that take their card's MAC.
		if [ -e "$dev/device" ] && [ "$(cat "$dev/address")" = "$mac" ]; then
			card=${dev##*/}
		fi
	done
	if [ -z "$card" ]; then
		echo "no network card has the MAC $mac" >&2
		return 1
	fi
	ip link set "$card" up && ip address replace "$address" dev "$card" || return 1
	if [ "$gateway" != none ] && [ -z "$(ip -4 route show default)" ]; then
		ip route replace default via "$gateway" dev "$card" || return 1
	fi
}

# A kernel may refuse to rename a card that is up.
udevadm settle --timeout=30
tries=60
until configure; do
	tries=$((tries - 1))
	[ "$tries" -gt 0 ] || exit 1
	sleep 1
done
if [ "$gateway" != none ] && ! grep -qs '^nameserver' /etc/resolv.conf; then
	# Its last line may lack an end.
	printf '\nnameserver %s\n' "$gateway" >>/etc/resolv.conf ||
		echo "the system has no name server: /etc/resolv.conf cannot be written" >&2
fi
: >/run/vk-network
