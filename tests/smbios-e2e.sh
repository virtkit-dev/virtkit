#!/usr/bin/env bash
# Check that x-virtkit.smbios gives a guest that boots without UEFI a system UUID and serial
# number, as the main VM of the run and as a service beside it. Debian's kernel shows them in
# /sys/class/dmi/id, vk's kernel in the raw tables that dmidecode reads. With a persistent root,
# the generated UUID stays the same across restarts and image changes. A service without the
# setting has no tables.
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
  beside:
    build: { context: "$ctx", target: kernel }
    x-virtkit: { kernel: image, smbios: { uuid: $uuid, serial: "SN 42" } }
    healthcheck:
      test: [CMD, grep, -qx, "SN 42", /sys/class/dmi/id/product_serial]
      interval: 1s
      retries: 60
  waits:
    build: { context: "$ctx", target: kernel }
    depends_on: { beside: { condition: service_healthy } }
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
again=$(in_service kept "touch /marker && $ids") || { echo "FAIL: no second start"; exit 1; }
[ "$again" = "$first" ] || { echo "FAIL: the UUID changed from $first to $again"; exit 1; }
sed -i '/^  kept:/,/target:/s/target: kernel/target: linked/' "$work/compose.yaml"
again=$(in_service kept "test ! -e /marker && $ids") \
  || { echo "FAIL: the new image did not reset the root, or has no identity"; exit 1; }
[ "$again" = "$first" ] || { echo "FAIL: a new image changed $first to $again"; exit 1; }
echo "ok: with a persistent root, the UUID survives a restart and a new image"

got=$(in_service given "$ids") || { echo "FAIL: no identity with a UUID and serial"; exit 1; }
[ "$got" = "$uuid"$'\nSN 42' ] || { echo "FAIL: want $uuid and SN 42, got $got"; exit 1; }
echo "ok: the guest has the given UUID and serial number"

# SMBIOS stores the first three fields of a UUID in little-endian order.
in_service pinned 'grep -aq "SN 42" /sys/firmware/dmi/tables/DMI \
    && od -An -v -tx1 /sys/firmware/dmi/tables/DMI | tr -d " \n" \
      | grep -q 44454c4c420010358054b7c04f4a3732' \
  || { echo "FAIL: vk's kernel does not show the tables"; exit 1; }
echo "ok: vk's kernel shows the tables"

in_service none 'test ! -e /sys/firmware/dmi/tables/DMI && test ! -e /sys/class/dmi/id/product_uuid' \
  || { echo "FAIL: a service without smbios has tables"; exit 1; }
echo "ok: no tables without smbios"
in_service waits true || { echo "FAIL: the service beside the main VM lacks its serial"; exit 1; }
echo "ok: a service beside the main VM has the given serial number"
echo "PASS: x-virtkit.smbios"
