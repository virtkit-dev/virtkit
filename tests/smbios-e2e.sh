#!/usr/bin/env bash
# Check that x-virtkit.smbios gives a directly booted guest a system UUID and serial number:
# Debian's kernel shows them in /sys/class/dmi/id, vk's kernel in the raw tables dmidecode
# reads. A persistent root keeps the generated UUID, and a service without the setting has
# no tables.
#
# Run:  VK=./dist/vk tests/smbios-e2e.sh
# Needs: a `vk` with an embedded kernel/agent, KVM, and network to pull Debian's kernel.
set -euo pipefail

VK=$(command -v "${VK:-./dist/vk}" || true)
[ -n "$VK" ] && [ -x "$VK" ] || { echo "no usable vk (build one: ./build.sh --fast)"; exit 2; }
VK=$(realpath "$VK")
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
ctx="$(cd "$(dirname "$0")" && pwd)/image-kernel-pick"
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT

uuid=4c4c4544-0042-3510-8054-b7c04f4a3732
cat >"$work/compose.yaml" <<EOF
services:
  kept:
    build: { context: "$ctx", target: kernel }
    x-virtkit: { kernel: image, persist_root: true, smbios: true }
  given:
    build: { context: "$ctx", target: kernel }
    x-virtkit: { kernel: image, smbios: { uuid: $uuid, serial: "SN 42" } }
  pinned:
    build: { context: "$ctx", target: kernel }
    x-virtkit: { smbios: { uuid: $uuid, serial: "SN 42" } }
  none:
    build: { context: "$ctx", target: kernel }
    x-virtkit: { kernel: image }
EOF

# Usage: in_service SERVICE SCRIPT
in_service() {
  timeout -k 30 900 "$VK" run -q --compose "$work/compose.yaml" --primary "$1" -- sh -c "$2"
}
ids='cd /sys/class/dmi/id && cat product_uuid product_serial'

first=$(in_service kept "$ids") || { echo "FAIL: no identity with smbios: true"; exit 1; }
[[ $(head -n 1 <<<"$first") =~ ^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]] \
  || { echo "FAIL: not a random UUID: $first"; exit 1; }
[ "$(sort -u <<<"$first" | wc -l)" = 1 ] \
  || { echo "FAIL: the serial number is not the UUID: $first"; exit 1; }
again=$(in_service kept "$ids")
[ "$again" = "$first" ] || { echo "FAIL: the UUID changed from $first to $again"; exit 1; }
echo "ok: a persistent root keeps the generated UUID"

got=$(in_service given "$ids")
[ "$got" = "$uuid"$'\nSN 42' ] || { echo "FAIL: want $uuid and SN 42, got $got"; exit 1; }
echo "ok: the guest has the given UUID and serial number"

in_service pinned 'grep -aq "SN 42" /sys/firmware/dmi/tables/DMI' \
  || { echo "FAIL: vk's kernel does not show the tables"; exit 1; }
echo "ok: vk's kernel shows the tables"

in_service none 'test ! -e /sys/firmware/dmi/tables/DMI && test ! -e /sys/class/dmi/id/product_uuid' \
  || { echo "FAIL: a service without smbios has tables"; exit 1; }
echo "ok: no tables without smbios"
echo "PASS: x-virtkit.smbios"
