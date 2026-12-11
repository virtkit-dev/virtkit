#!/usr/bin/env bash
# =====================================================================================
# Windows Server 2012 installation, Dockerfile build and guest access through qemu-ga.
# =====================================================================================
# Builds `FROM winiso:` with the Server 2012 evaluation ISO (RTM, 9200), ENV, WORKDIR,
# COPY and RUN. Boots the bundle, runs commands with `vk exec` and round-trips a file
# with `vk cp`. Covers all five drivers from WinPE, qemu-ga at first logon, the settle
# step and vk's PowerShell wrappers on PowerShell 3 (4 with WINDOWS=2012r2).
#
# Run:  VK=./dist/vk ISO_DIR=~/.cache/vk-windows tests/windows-legacy-e2e.sh
# WINDOWS=2012r2 selects Windows Server 2012 R2. KEEP_WORK=1 keeps the bundle and logs
# in the work directory under WORK_DIR (default $HOME, as the bundle is too large for tmpfs).
#
# Needs KVM, about 4 GiB of free memory, 25 GB of disk and two ISOs in ISO_DIR.
# Use ws2012-eval-en-us.iso (or ws2012r2-eval-en-us.iso) from download.microsoft.com
# and virtio-win-0.1.208.iso from fedorapeople.org's virtio-win archive. DRIVERS overrides
# the latter. Versions 0.1.217 and later test-sign the drivers for both releases.
# Skip if either ISO is missing, as neither is required by the other Windows tests.
# The first install takes about 20 minutes. Later runs reuse cached layers.
set -euo pipefail

VK="$(realpath "${VK:-./dist/vk}")"
ISO_DIR="${ISO_DIR:-$HOME/.cache/vk-windows}"
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
case ${WINDOWS:-2012} in
  2012) iso=ws2012-eval-en-us.iso edition="Windows Server 2012 SERVERSTANDARD" version=6.2.9200 ;;
  2012r2) iso=ws2012r2-eval-en-us.iso edition="Windows Server 2012 R2 SERVERSTANDARD" version=6.3.9600 ;;
  *) echo "WINDOWS=$WINDOWS: expected 2012 or 2012r2" >&2; exit 2 ;;
esac
drivers=${DRIVERS:-virtio-win-0.1.208.iso}
for f in "$iso" "$drivers"; do
  [ -f "$ISO_DIR/$f" ] || { echo "SKIP: no $ISO_DIR/$f"; exit 0; }
done
work="$(mktemp -d "${WORK_DIR:-$HOME}/vk-windows-legacy.XXXXXX")"
run=""
cleanup() {
  if [ -n "$run" ] && kill -0 "$run" 2>/dev/null; then
    kill -TERM "$run"
    wait "$run" || true
  fi
  if [ -n "${KEEP_WORK:-}" ]; then echo "work directory kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

for f in "$iso" "$drivers"; do
  ln -sf "$ISO_DIR/$f" "$work/$f"
done
cd "$work"
echo "== pinning the ISOs =="
iso_sha=$(sha256sum "$iso" | cut -d' ' -f1)
drivers_sha=$(sha256sum "$drivers" | cut -d' ' -f1)
echo "hello from the build context" >hello.txt
cat >Dockerfile <<EOF
# vk: cpus=4 mem=4G
FROM winiso:$iso@sha256:$iso_sha \\
    --edition="$edition" \\
    --drivers=$drivers@sha256:$drivers_sha
SHELL ["powershell", "-NoLogo", "-NoProfile", "-Command"]
ENV VK_E2E=from-env
WORKDIR C:/work
COPY hello.txt C:/work/
RUN Set-Content result.txt (\$env:VK_E2E + ' ' + (Get-Content hello.txt) + ' ps' + \$PSVersionTable.PSVersion.Major)
EOF

echo "== build =="
t=$SECONDS
"$VK" build -f Dockerfile --out ./out || fail "the build"
echo "ok: built ($((SECONDS - t))s)"

echo "== run =="
"$VK" run ./out --state-dir "$work/run" >run.log 2>&1 &
run=$!
# Each `vk exec` waits up to a minute for qemu-ga while Windows starts.
answered=""
for _ in $(seq 1 30); do
  ver=$("$VK" exec "$work/run" -- cmd /c ver 2>&1) && { answered=1; break; }
  kill -0 "$run" 2>/dev/null || { cat run.log; fail "the run exited before its agent answered"; }
  sleep 10
done
[ -n "$answered" ] || { cat run.log; fail "its agent never answered: $ver"; }
echo "$ver"
grep -qF "Version $version" <<<"$ver" || fail "not Windows $version"
echo "ok: Windows $version answers vk exec"

result=$("$VK" exec "$work/run" -- cmd /c type C:\\work\\result.txt) || fail "reading the build's result"
echo "$result"
grep -q "^from-env hello from the build context ps[3-9]" <<<"$result" ||
  fail "the RUN step did not see its ENV, WORKDIR and COPY"
echo "ok: ENV, WORKDIR, COPY and RUN"

# WinPE supplies the RNG and pvpanic drivers alongside the disk, network and serial drivers.
for svc in VirtRng PVPanic; do
  state=$("$VK" exec "$work/run" -- sc query "$svc") || fail "querying the $svc driver"
  grep -q RUNNING <<<"$state" || fail "the $svc driver is not running"
done
echo "ok: the virtio drivers are running"

"$VK" cp hello.txt :C:/work/copied.txt --target "$work/run" || fail "vk cp to the guest"
"$VK" cp --target "$work/run" :C:/work/copied.txt copied-back.txt || fail "vk cp from the guest"
cmp hello.txt copied-back.txt || fail "vk cp did not round-trip the file"
echo "ok: vk cp both ways"

echo "== stop =="
kill -TERM "$run"
wait "$run" || fail "the run exited with $?"
run=""
echo "PASS"
