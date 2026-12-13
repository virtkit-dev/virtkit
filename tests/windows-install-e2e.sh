#!/usr/bin/env bash
# =====================================================================================
# A Windows Server install from Microsoft's ISO, Dockerfile build and guest access.
# =====================================================================================
# Builds `FROM winiso:` with a Server evaluation ISO (2012 RTM by default), ENV, WORKDIR,
# COPY and RUN. Boots the bundle, runs commands with `vk exec` and round-trips a file
# with `vk cp`. Covers qemu-ga at first logon and the settle step. On 2012 and 2012 R2
# it also covers all five WinPE drivers and vk's wrappers for PowerShell 3 and 4.
# French media exercise Setup in French and the localized built-in Administrator name.
#
# Run:  VK=./dist/vk ISO_DIR=~/.cache/vk-windows tests/windows-install-e2e.sh
# Set WINDOWS to 2012 (default), 2012r2, 2016, 2019 or 2022. Append `fr` (e.g. 2016fr)
# for fr-fr media. KEEP_WORK=1 keeps the bundle and logs under WORK_DIR, which defaults
# to $HOME because the bundle is too large for tmpfs.
#
# Needs KVM, about 4 GiB of free memory, 25 GB of disk and two ISOs in ISO_DIR.
# Name Microsoft's evaluation ISO ws<release>-eval-<en-us|fr-fr>.iso (e.g.
# ws2012-eval-en-us.iso). Get the virtio-win drivers from fedorapeople.org.
# Use virtio-win-0.1.208.iso for 2012 and 2012 R2 because 0.1.217 and later test-sign
# those drivers. For later releases use virtio-win.iso (0.1.302 tested).
# DRIVERS overrides the drivers ISO's name.
# Skip if either ISO is missing, as neither is required by the other Windows tests.
# The first install takes about 20 minutes. Later runs reuse cached layers.
set -euo pipefail

VK="$(realpath "${VK:-./dist/vk}")"
ISO_DIR="${ISO_DIR:-$HOME/.cache/vk-windows}"
[ -r /dev/kvm ] || { echo "SKIP: no /dev/kvm"; exit 0; }
windows=${WINDOWS:-2012}
release=${windows%fr} lang=en-us
[ "$release" = "$windows" ] || lang=fr-fr
drivers=virtio-win.iso
case $release in
  2012) name="2012" version=6.2.9200 drivers=virtio-win-0.1.208.iso ;;
  2012r2) name="2012 R2" version=6.3.9600 drivers=virtio-win-0.1.208.iso ;;
  2016) name=2016 version=10.0.14393 ;;
  2019) name=2019 version=10.0.17763 ;;
  2022) name=2022 version=10.0.20348 ;;
  *) echo "WINDOWS=$windows: expected 2012, 2012r2, 2016, 2019 or 2022, optionally with fr" >&2; exit 2 ;;
esac
iso=ws$release-eval-$lang.iso edition="Windows Server $name SERVERSTANDARD"
drivers=${DRIVERS:-$drivers}
for f in "$iso" "$drivers"; do
  [ -f "$ISO_DIR/$f" ] || { echo "SKIP: no $ISO_DIR/$f"; exit 0; }
done
work="$(mktemp -d "${WORK_DIR:-$HOME}/vk-windows-install.XXXXXX")"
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
# French Windows says "version".
grep -qiF "Version $version" <<<"$ver" || fail "not Windows $version"
echo "ok: Windows $version answers vk exec"

code=0
"$VK" exec "$work/run" -- cmd /c exit 7 || code=$?
[ "$code" = 7 ] || fail "vk exec of a command exiting 7 exited $code"
echo "ok: vk exec returns the command's exit code"

result=$("$VK" exec "$work/run" -- cmd /c type C:\\work\\result.txt) || fail "reading the build's result"
echo "$result"
grep -q "^from-env hello from the build context ps[3-9]" <<<"$result" ||
  fail "the RUN step did not see its ENV, WORKDIR and COPY"
echo "ok: ENV, WORKDIR, COPY and RUN"

# WinPE supplies the disk, network and serial drivers. On 2012 and 2012 R2 it also
# supplies RNG and pvpanic. Later releases get those two from virtio-win's installer.
for svc in VirtRng PVPanic; do
  state=$("$VK" exec "$work/run" -- powershell -NoProfile -Command "(Get-Service $svc).Status") ||
    fail "querying the $svc driver"
  grep -qx 'Running.*' <<<"$state" || fail "the $svc driver is not running: $state"
done
echo "ok: the virtio drivers are running"

if [ "$lang" = fr-fr ]; then
  # The UI and system locale should match the medium. The settle step finds the
  # built-in Administrator by RID 500 even when its name is French.
  said=$("$VK" exec "$work/run" -- powershell -NoProfile -Command \
    "[Globalization.CultureInfo]::InstalledUICulture.Name; (Get-WinSystemLocale).Name; (Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Where-Object SID -like 'S-1-5-21-*-500').Name") ||
    fail "reading the guest's locale"
  echo "$said"
  [ "$(tr -d '\r' <<<"$said" | paste -sd' ')" = "fr-FR fr-FR Administrateur" ] ||
    fail "not a French install: $said"
  echo "ok: a French install"
fi

"$VK" cp hello.txt :C:/work/copied.txt --target "$work/run" || fail "vk cp to the guest"
"$VK" cp --target "$work/run" :C:/work/copied.txt copied-back.txt || fail "vk cp from the guest"
cmp hello.txt copied-back.txt || fail "vk cp did not round-trip the file"
echo "ok: vk cp both ways"

echo "== stop =="
kill -TERM "$run"
wait "$run" || fail "the run exited with $?"
run=""
echo "PASS"
