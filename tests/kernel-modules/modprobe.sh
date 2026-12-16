#!/bin/sh
# On vk's kernel, check that kmod and BusyBox modprobe load vk's modules from
# /lib/modules/<release> by name and alias, with parameters and dependencies.
set -eu
fail() {
  echo "FAIL: $1"
  dmesg | tail -15
  exit 1
}
loaded() { grep -q "^$1 " /proc/modules; }

tree=/lib/modules/$(uname -r)
[ -s "$tree/modules.dep" ] && [ -s "$tree/modules.dep.bin" ] || fail "no module tree at $tree"
if touch "$tree/x" 2>/dev/null; then
  fail "the module tree is writable"
fi

loaded dm_mod && fail "dm_mod is loaded before anything used it"
modprobe dm_crypt || fail "modprobe dm_crypt"
loaded dm_crypt && loaded dm_mod || fail "dm_crypt without what it depends on"
[ -e /sys/module/nbd ] && fail "nbd is loaded before modprobe could give it a parameter"
modprobe nbd nbds_max=4 || fail "modprobe nbd nbds_max=4"
[ "$(cat /sys/module/nbd/parameters/nbds_max)" = 4 ] || fail "nbd did not get its parameter"
modprobe fs-squashfs || fail "modprobe by alias"
loaded squashfs || fail "the alias fs-squashfs did not load squashfs"
# Built in, which modprobe knows from modules.builtin.
modprobe ext4 || fail "modprobe of a built-in feature"
if modprobe vk_no_such_module 2>/dev/null; then
  fail "modprobe of a module that does not exist"
fi
echo "ok: the image's modprobe loads vk's modules ($(readlink -f "$(command -v modprobe)"))"
