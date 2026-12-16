#!/bin/sh
# Verify that vk's kernel loads only its own modules on demand.
set -eu
fail() {
  echo "FAIL: $1"
  dmesg | tail -15
  exit 1
}
loaded() { grep -q "^$1 " /proc/modules; }
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }

for m in wireguard nf_conntrack nf_nat iptable_nat iptable_raw autofs4; do
  loaded "$m" && fail "$m is loaded before anything used it"
done
start=$(date +%s%N)
ip link add wg0 type wireguard || fail "no WireGuard link"
took=$(ms "$start")
loaded wireguard || fail "a WireGuard link without the module"
echo "ok: WireGuard loaded on first use (${took} ms)"

start=$(date +%s%N)
iptables-legacy -A OUTPUT -m owner --uid-owner 0 -j ACCEPT || fail "no iptables owner match"
took=$(ms "$start")
loaded xt_owner || fail "an owner match without xt_owner"
echo "ok: an iptables match loaded on first use (${took} ms)"
iptables -A OUTPUT -m owner --uid-owner 0 -j ACCEPT || fail "no owner match through nf_tables"
loaded nf_tables || fail "an nf_tables rule without nf_tables"
echo "ok: the same rule through nf_tables"
iptables-legacy -t nat -A POSTROUTING -o lo -j MASQUERADE || fail "no iptables nat table"
for m in iptable_nat nf_nat nf_conntrack xt_MASQUERADE; do
  loaded "$m" || fail "NAT without $m"
done
iptables-legacy -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT \
  || fail "no conntrack match"
loaded xt_conntrack || fail "a conntrack match without xt_conntrack"
[ -e /proc/sys/net/netfilter/nf_conntrack_max ] || fail "no conntrack sysctls"
iptables -t nat -A POSTROUTING -o lo -j MASQUERADE || fail "no NAT through nf_tables"
loaded nft_chain_nat || fail "nft NAT without nft_chain_nat"
echo "ok: conntrack and NAT loaded on first use"

# virtkit/with pairs br_netfilter with bridge.
loaded br_netfilter && fail "br_netfilter is loaded before anything used it"
ip link add vkbr0 type bridge || fail "no bridge link"
loaded bridge || fail "a bridge without the module"
loaded br_netfilter || fail "the bridge came without br_netfilter"
echo "ok: br_netfilter loaded along with the bridge"

# A packet socket, as a DHCP client or tcpdump opens one (AF_PACKET 17, SOCK_RAW 3).
perl -e 'socket(my $s, 17, 3, 0) or die "$!\n"' || fail "no packet socket"
loaded af_packet || fail "a packet socket without af_packet"
echo "ok: af_packet loaded on first use"

loaded btrfs && fail "btrfs is loaded before anything used it"
truncate -s 256M /var/tmp/btrfs.img
mkfs.btrfs -q /var/tmp/btrfs.img
mkdir -p /mnt/btrfs
start=$(date +%s%N)
mount -o loop /var/tmp/btrfs.img /mnt/btrfs || fail "no btrfs mount"
took=$(ms "$start")
echo hello >/mnt/btrfs/file
[ "$(cat /mnt/btrfs/file)" = hello ] && loaded btrfs || fail "btrfs does not hold a file"
umount /mnt/btrfs
echo "ok: btrfs loaded on first mount (${took} ms)"

# A device node that exists before its module: the first open loads it.
loaded tun && fail "tun is loaded before anything used it"
ip tuntap add dev vktun0 mode tun || fail "no TUN device"
loaded tun || fail "a TUN device without the module"
[ "$(stat -c %a /dev/net/tun)" = 666 ] || fail "/dev/net/tun is $(stat -c %a /dev/net/tun), not 666"
echo "ok: tun loaded when /dev/net/tun was opened"
[ -c /dev/autofs ] || fail "no /dev/autofs before autofs loads"
mkdir -p /mnt/auto
# The kernel loads autofs before the mount fails for lack of an fd= option.
mount -t autofs none /mnt/auto 2>/dev/null && umount /mnt/auto
loaded autofs4 || fail "mount -t autofs did not load autofs4"
echo "ok: autofs loaded on first mount"
# Expect KVM and /dev/kvm at boot only if the guest CPU exposes VMX or SVM.
if grep -Eq '^flags.* (vmx|svm)( |$)' /proc/cpuinfo; then
  loaded kvm_intel || loaded kvm_amd || fail "a guest that may virtualize without kvm"
  : </dev/kvm || fail "/dev/kvm does not open"
  [ "$(stat -c %a /dev/kvm)" = 666 ] || fail "/dev/kvm is $(stat -c %a /dev/kvm), not 666"
  echo "ok: kvm is loaded and /dev/kvm opens"
else
  [ -e /dev/kvm ] && fail "/dev/kvm on a CPU that cannot virtualize"
  loaded kvm && fail "kvm is loaded on a CPU that cannot virtualize"
  echo "ok: no /dev/kvm, the CPU cannot virtualize"
fi

# A PID namespace alone still sees the agent in the guest's /dev. A private
# /dev hides the helper from the container, but the kernel can still invoke it.
helper=$(cat /proc/sys/kernel/modprobe)
[ "$helper" = /dev/vk-modprobe ] || fail "kernel.modprobe is $helper"
unshare --pid --fork --mount-proc "$helper" xt_mac || fail "no load from another PID namespace"
loaded xt_mac || fail "xt_mac is not loaded"
# The helper must recognize built-in ext4 by alias.
"$helper" fs-ext4 || fail "the loader did not find ext4 built in by its alias"
loaded macvlan && fail "macvlan is loaded before anything used it"
unshare --pid --fork --mount --mount-proc sh -c '
  mount -t tmpfs none /dev
  helper=$(cat /proc/sys/kernel/modprobe)
  if [ -e "$helper" ] || "$helper" xt_iprange 2>/dev/null; then
    echo "the container ran $helper"
    exit 1
  fi
  # Fails (macvlan takes no loopback parent), after the kernel loaded the module for it.
  ip link add vkmv0 link lo type macvlan 2>/dev/null
  ip link del vkmv0 2>/dev/null
  # The kernel requests iptable_raw. Built-in ip_tables spares iptables-legacy a loader call.
  iptables-legacy -t raw -L -n >/dev/null || { echo "no raw table in a container"; exit 1; }
  exit 0' || fail "a container reaches a module loader"
loaded xt_iprange && fail "a container loaded a module by hand"
loaded macvlan || fail "the kernel did not load macvlan for a container"
loaded iptable_raw || fail "the kernel did not load iptable_raw for a container"
echo "ok: the module loader is the agent, for the guest and not for a container"

# What LoadPin holds: only the module disk, as the host attached it, is a source of modules.
[ "$(cat /proc/sys/kernel/loadpin/enforce)" = 1 ] || fail "LoadPin does not enforce"
if echo 0 2>/dev/null >/proc/sys/kernel/loadpin/enforce; then
  fail "LoadPin could be switched off"
fi
disk=$(tr ' ' '\n' </proc/cmdline | sed -n 's/^VIRTKIT_MODULES=//p' | tail -n1)
[ -b "$disk" ] || fail "no module disk named on the command line"
mkdir -p /mnt/modules
mount -t cramfs -o ro "$disk" /mnt/modules || fail "the module disk does not mount"
# binfmt_misc has no module dependencies.
module=$(find /mnt/modules -name 'binfmt_misc.ko')
[ -n "$module" ] || fail "no binfmt_misc module on the disk"

# A copy on another filesystem, through finit_module(2).
mkdir -p /mnt/copy
mount -t tmpfs none /mnt/copy
cp "$module" /mnt/copy/binfmt_misc.ko
if out=$(insmod /mnt/copy/binfmt_misc.ko 2>&1); then
  fail "insmod of a copy worked"
fi
case $out in
  *"Operation not permitted"*) ;;
  *) fail "insmod of a copy failed otherwise: $out" ;;
esac
# From memory, through init_module(2).
out=$(perl -e '
  open(my $f, "<", "/mnt/copy/binfmt_misc.ko") or die; binmode $f; local $/; my $image = <$f>;
  my $params = "";
  my $rc = syscall(175, $image, length($image), $params);
  print $rc == 0 ? "loaded" : "$!";')
[ "$out" = "Operation not permitted" ] || fail "init_module from memory: $out"
loaded binfmt_misc && fail "binfmt_misc loaded from a copy"
echo "ok: a module from another filesystem or from memory is refused"

# The disk cannot be written, by the filesystem or underneath it.
if mount -o remount,rw /mnt/modules 2>/dev/null && touch /mnt/modules/x 2>/dev/null; then
  fail "the module filesystem is writable"
fi
if dd if=/dev/zero of="$disk" bs=4096 count=1 conv=fsync 2>/dev/null; then
  fail "the module disk is writable"
fi
echo "ok: the module disk cannot be written"

# The file on the disk itself loads, by whatever path it is reached.
insmod "$module" || fail "the module on the disk does not load"
loaded binfmt_misc || fail "binfmt_misc is not loaded"
echo "ok: the module on the disk loads"

# The guest's modprobe must find vk's modules without disturbing another release.
/ctx/modprobe.sh
[ "$(cat /lib/modules/6.1.0-vk-other/marker)" = other ] || fail "another kernel's modules changed"
[ "$(ls /lib/modules/6.1.0-vk-other)" = marker ] || fail "another kernel's modules changed"
