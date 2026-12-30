# Windows guests: how they work

The README's [Windows guests](../README.md#windows-guests) section says how to build, run and
reach a Windows machine, and [`examples/windows`](../examples/windows) builds whole labs. This
page is the other half: how vk boots and drives Windows, what each piece does, and what is
known not to work yet.

A Windows machine is a UEFI guest on virtio devices, in the same embedded VMM as vk's Linux
guests (no QEMU, no AHCI emulation, no other VMM on the host), driven through its qemu-ga
agent instead of vk-agent.

## Overview

```text
 Dockerfile ─► vk build ─► winiso install (cached) ─► RUN/COPY layers (qcow2, cached) ─► bundle
                                                                                          │
 compose file ─► vk run --compose ─► manager ─► bundle::service: boot, wait, secrets, CMD │
                                       │                                                  ▼
                                       └──────────────► libkrun VMM (boot child) ◄── vm.json
                                                         ├ UEFI firmware (embedded)
                                                         ├ virtio-pci: blk, net, console, rng
                                                         ├ uefi-vars: UEFI variables (vk-uefi-vars)
                                                         ├ TPM 2.0 CRB: vk-tpm
                                                         └ ACPI, SMBIOS, Hyper-V, pvpanic
 vk exec / cp / healthcheck ─► qemu-ga over virtio-serial (qga.sock in the run dir)
```

## Firmware

The firmware is edk2's `OvmfPkg/CloudHv` platform, built by `./build-firmware.sh` from the
nixpkgs revision the build image pins (the `firmware` output of
`.devcontainer/nix/flake.nix`), with Secure Boot and the TPM on and without SMM, which libkrun
does not emulate. `build.sh` embeds it into `vk` (`VIRTKIT_UEFI_FIRMWARE` names another at run
time); libkrun loads it as a PVH ELF, like a Linux kernel. Two variable store templates come
with it: an empty one, and one with Microsoft's Secure Boot keys enrolled
(`firmware=uefi-secboot`).

A local patch, `.devcontainer/nix/firmware/cloudhv-host-variables.patch`, changes the build's
configuration only:

- The UEFI variables are the host's. edk2's variable driver for a variable service outside the
  guest (`VirtMmCommunicationDxe` with `VariableSmmRuntimeDxe`, written for QEMU's `uefi-vars`
  device) replaces the platform's own, which kept them in the guest and checked signed writes
  there. vk's `vk-uefi-vars` is that service: it keeps the variables in `uefi-vars.fd`, checks
  PK, KEK, db and dbx updates against the keys above them, and enforces the firmware's variable
  policies, out of the guest kernel's reach. The variable driver's runtime cache is off, as
  that client requires (it stops the boot otherwise). See [the design](uefi-vars-design.md).
- edk2's TCG MOR driver is in, so the firmware has the `MemoryOverwriteRequestControl`
  variable BitLocker looks for with a TPM. MorLock is not supported.

`.devcontainer/nix/firmware/cloudhv-display.patch` adds QemuVideoDxe to provide UEFI's Graphics
Output Protocol for `bochs-display`. XhciDxe, UsbBusDxe and UsbKbDxe let the firmware read USB
keyboard input. The patch includes `OvmfDisplayPcds.dsc.inc` so PlatformDxe can use the
`PlatformConfig` variable to set the console resolution at boot.

`.devcontainer/nix/firmware/cloudhv-cdrom.patch` adds IdeControllerDxe so the firmware's
ATA driver can find the bundle's `"cdroms"` on libkrun's legacy IDE controller. With
`"boot": "cdrom"`, vk sets `BootNext` at each start to the entry for the first CD drive
(`PciRoot(0)/Pci(0x1F,0)/Ata(Primary,Master,0)`). vk reuses the CD entry if present.
Otherwise, vk creates the entry at the first unused number from `Boot0F0D` through `Boot0F1C`.

## VMM

libkrun is vendored under `third_party/libkrun`; its `VENDOR.md` lists every local patch with
its rationale and test. For Windows they add:

- the platform devices Windows and the firmware expect: an ACPI PM timer, a PCI host bridge at
  00:00.0 that the CloudHv firmware identifies, a CMOS real-time clock, COM1/COM2, ACPI
  processor objects, a FACS in the XSDT, a 32-bit PCI hole the firmware assigns BARs in;
- virtio-pci with MSI-X and QEMU's subsystem IDs, which the virtio-win drivers bind to, and
  device reset (Windows' drivers reset their devices as they start; virtio-net keeps its
  backend across a reset, since it owns the tap or socket and must not open it twice);
- the UEFI variable service's device (`uefi-vars`, edk2's QemuUefiVars register interface, DMA
  transfers) and the fw_cfg file the firmware finds it through, in front of `vk-uefi-vars`; a
  snapshot taken before it, with the CFI flash the variables used to live on, restores with the
  flash;
- a TPM 2.0 CRB device backed by `vk-tpm`, a TPM 2.0 in Rust inside `vk` (no swtpm on the
  host), its state in `tpm-state`;
- SMBIOS tables with a per-machine UUID, a VM generation ID, KVM's Hyper-V enlightenments,
  pvpanic (a guest crash is logged to the run's `console.vmm.log`);
- on a host whose KVM delivers an `int1` onto itself (Hyper-V's nested SVM on AMD: WSL2,
  Azure), which the VMM probes in a throwaway VM, the guest's debug exceptions taken by the
  VMM, which steps over `int1`: the guest ran it again forever, and Windows' PatchGuard runs
  one now and then;
- pause and resume, and snapshot and restore of memory, CPU and device state.
- with `"display"` enabled, QEMU's bochs-display (PCI 1234:1111, no legacy VGA). The EDID
  advertises the configured resolution. KVM maps the framebuffer BAR to a memory slot with
  dirty logging so the guest can draw without VMM exits. The USB keyboard and tablet share
  the xHCI controller with passthrough devices. Before the OS starts, QemuVideoDxe drives
  the display and XhciDxe, UsbBusDxe and UsbKbDxe handle the USB keyboard.

The VMM runs `vk-vnc` and captures the screen only while clients are connected, at about
30 frames per second. It reads lines that overlap dirty pages, or the whole screen when
the mode changes or the dirty log is unavailable.

The server supports RFB 3.8 with Raw, ZRLE and Tight (zlib and JPEG), DesktopSize,
ExtendedDesktopSize, Fence and ContinuousUpdates. QEMU extended key events send scancodes
so the guest's keyboard layout applies. Clients can follow guest mode changes. Resizing
the Windows desktop to match a client window would require virtio-gpu and the viogpudo
driver. vk sets the firmware resolution at boot.

## Driver (`vk-driver`)

| Module | Role |
| --- | --- |
| `winiso` | Builds the FAT32 install disk or BIOS answer CD in a Linux helper VM, runs unattended Setup and waits for first-boot servicing during the settle step. |
| `bundle::media` | Install media pinned by digest: from the build context, the registry or their URL. |
| `bundle::install` | The base layers in the cache: an install, then the first boot that settles it. |
| `bundle::build` | Windows Dockerfile stages: the `RUN`/`COPY` layers through qemu-ga, sysprep, the bundle. |
| `bundle::cache` | Layers shared through the build cache registry, and the host's Windows cache sweep. |
| `uefi` | Prepares the VM spec, firmware and run directory, boots Windows through UEFI or the paravirtual BIOS, waits for startup and stops the guest. |
| `qga` | The qemu-ga client: one connection at a time, resynchronized after a guest reboot. |
| `relay` | The boot child's sockets: qemu-ga shared among its clients, COM1's input. |
| `winexec` | Commands through qemu-ga: a script staged in the guest, its output streamed back, its exit code; file copies. |
| `bundle::service` | A Windows compose service: secrets, provisioning with restarts, stop. |
| `wintap` | A guest on a host tap: its static address and the run's names, set over qemu-ga. |
| `wineval` | Online activation and the evaluation lifetime Windows reports for an image. |
| `snapshot` | `vk snapshot` of a machine or a run, and the snapshot bundle. |
| `vmmctl` | The run's `vmm.sock`: pause, resume, snapshot, quit. |
| `console` | `vk console` on the serial console. |

The run directory of a Windows machine holds its overlays (`disk0.qcow2`), `uefi-vars.fd`,
`tpm-state`, `system-uuid`, `vmgenid`, the qemu-ga socket (`qga.sock`), the control socket
(`vmm.sock`), the serial console (`console.log`, `console.sock`) and the VMM's own log
(`console.vmm.log`).

A graceful stop presses the ACPI power button and, if Windows is still up 10 seconds later, asks
qemu-ga to shut it down. Three minutes after the button (ten for a build step's guest), vk asks
the VMM to quit, which flushes the disks (a kill would leave a qcow2 overlay's cached metadata
unwritten, and the next run of a kept disk would corrupt it), and kills it only if it is still
running 10 seconds later. All targets of `vk stop` share one timeout (210 seconds by
default). If vk crashes, a surviving VM requests a VMM quit 11 minutes after the power
button. A backup alarm ends the VM if the shutdown thread stalls.

## Windows before Server 2016

`--edition` selects both the image and its virtio-win drivers. Use the image name including
the Windows release, such as `Windows Server 2012 R2 SERVERSTANDARD`. For every evaluation
ISO, the hub's catalog uses `Windows Server <release> SERVERSTANDARD`. Without `--edition`,
vk selects the first image and assumes Server 2025 drivers, so older installs can fail.
If the drivers ISO lacks `2k25`, the media build fails first. If WinPE cannot find the
install medium, vk points to `--edition`.

For Windows Server 2012 and 2012 R2, set `--drivers` to virtio-win 0.1.208, the last
release known to work. Versions 0.1.217 and later use a test certificate for the `2k12`
and `2k12R2` drivers. Windows rejects it outside test mode, so WinPE sees no disk.
If vk finds the certificate's organization (`virtio-win`) in the driver catalogs while
building the medium, it rejects the ISO and recommends 0.1.208.

Red Hat signs these drivers in 0.1.208. They lack Microsoft's signature, so installing
them on a running system prompts for publisher trust. Setup installs them silently from
WinPE, including the random number generator and pvpanic drivers. The first logon skips
virtio-win's installer and installs only qemu-ga, which runs on Windows 8 and Server 2012.

Server 2012's WinPE passes only the first word of the arguments in `winpeshl.ini`.
On both releases, vk passes `/c` and the script path to `cmd.exe` as one argument.
The settle step, `RUN`, `COPY`, `ENV` and tap address setup work unchanged on
PowerShell 3 (2012) and 4 (2012 R2).

### Windows Server 2008 R2

`FROM winiso:` uses MBR disks only for Windows Server 2008 R2 and
[2003](#windows-server-2003-partial). vk supports neither edition under UEFI. Its
paravirtual BIOS serves the boot code and switches off when Windows takes over the disk
or CD drive.

Setup boots from the unmodified ISO on the first IDE CD drive. A Linux helper VM builds
the second CD with the answer file, WinPE's virtio drivers and the qemu-ga installer for
first logon. vk removes both drives on reset so Setup reboots from disk.

```dockerfile
FROM winiso:ws2008r2.iso@sha256:<digest> --edition="Windows Server 2008 R2 SERVERSTANDARD" \
    --drivers=virtio-win-0.1.208.iso@sha256:<digest> \
    --serial-rng-drivers=virtio-win-0.1.141.iso@sha256:<digest>
```

The `2k8R2` serial and random number generator drivers fail to start (Code 10) in
virtio-win 0.1.173 and later, so qemu-ga never answers. Use `--serial-rng-drivers`
(0.1.141) for those two and `--drivers` (0.1.208) for the rest. vk requires both ISOs
for this edition and rejects `--serial-rng-drivers` for all others.

Setup installs all five drivers from WinPE. First logon installs only qemu-ga because
virtio-win's installer refuses Windows before 8. The settle step, `RUN` and `vk exec`
support PowerShell 2.0. The settle script uses WMI for CIM queries and `schtasks.exe`
for scheduled tasks. Without the NetConnection cmdlets, it leaves vk's network Public.
PowerShell 2.0 needs a console and qemu-ga provides none, so vk starts PowerShell in
its own console on Windows before 8.

### Windows Server 2003 (partial)

For Windows Server 2003 (x86), use virtio-win 0.1.141, the last release with a compatible
qemu-ga. vk requires `--product-key` because even the evaluation ISO asks for a key.

A Linux helper VM remasters one CD with the `winnt.sif` answer file and virtio-win's
`xp` viostor for text-mode setup. The `2k3` driver needs a newer storport. The `xp`
driver uses scsiport, which requires a matching PCI ID, so the helper changes the
driver's transitional ID from 1AF4:1001 to 1AF4:1042. The CD stays attached across resets.
After text-mode setup reboots, the CD's boot sector boots the disk and GUI setup copies
files from the CD.

```dockerfile
FROM winiso:ws2003.iso@sha256:<digest> --edition="Windows Server 2003" \
    --drivers=virtio-win-0.1.141.iso@sha256:<digest> --product-key=<key>
```

The bundle's `vm.json` selects the NT 5 platform with `"nt5": true`. The VM exposes the
VGA I/O registers that `vga.sys` probes and puts the COM ports under the PCI host bridge
to avoid an `acpi.sys` bugcheck. The VM's memory cannot be saved in a snapshot.

Support is limited to a bare `FROM winiso:` and its bundle. Server 2003 lacks PowerShell,
so the settle step uses VBScript. Build steps (`RUN`, `COPY`, `ENV`, `WORKDIR`), `vk exec`
and `vk run` with a tap or as a compose service require PowerShell and are unsupported.
Only text-mode setup has completed. GUI setup and the settle step are untested.

## Languages

`FROM winiso:` uses the default language of the Setup image in `boot.wim`. If the image
names no language, vk uses `en-US`. Setup rejects languages absent from the medium.
vk sets the Setup language in the answer file's `windowsPE` pass. The same pass sets
the Windows display language, system and user locales, and keyboard layout to match.
vk has no language override.

Microsoft's fr-fr Windows Server evaluation ISOs in the hub catalog install like the en-us
ISOs and use the same edition names, such as `Windows Server 2016 SERVERSTANDARD`.
The fr-fr installs were tested on Server 2012, 2016 and 2022. Server 2019 is untested.

French Windows localizes built-in accounts and groups (`Administrateur`, `Administrateurs`,
`Utilisateurs du Bureau à distance`), firewall display groups (`Bureau à distance`) and
command output (`ver` prints `[version …]` in lowercase). The settle step finds the built-in
Administrator by RID 500. vk restricts access to Windows service secrets by SID and reads
exit codes and untranslated PowerShell values.

In Dockerfiles and provisioning scripts, avoid localized names and output as in
[`examples/windows`](../examples/windows). Use `S-1-5-32-544` for Administrators,
`S-1-5-32-555` for Remote Desktop Users and the domain SID plus `-512` for Domain Admins.
Select firewall rule groups by resource string (`-Group '@FirewallAPI.dll,-28752'` for
Remote Desktop).

## Sharing builds between hosts

With a build cache registry server (`[build] cache_registry`, or `--cache-registry`), a Windows
build shares its layers as Linux build steps do (`bundle::cache`):

- **Push.** The install, once settled, and each `RUN`/`COPY` layer go to
  `build-cache:win-<key>`, chunked by content (FastCDC, zstd), each chunk stored once registry
  wide. A layer whose parent is in the registry as this host has it is pushed as a diff: the
  parent's chunks are reused and only the ranges the step wrote are chunked again. The install
  is pushed whole.
- **Pull.** A host missing a layer pulls it as a `.vk_ro_img` view: its chunks are fetched,
  then decompressed as Windows reads them, and the next step's overlay or a bundle builds on
  it. A pulled layer stands alone; it needs none of the layers under it, so a build takes only
  the registry's record of each layer it finds there (its password, its licensing) and pulls
  the one a step builds on or the bundle boots: a host whose target is cached downloads that
  layer only, never the install under it. The record's manifest digest pins what is pulled
  later. A failed lookup makes the layer here; a layer found but then not pulled (its
  manifest gone since) starts the build over taking no layer from the registry; a failed push
  leaves it local.
- **Once.** While a host makes a layer it holds the registry's build lock on its key; the others
  wait for its push rather than install Windows again (up to three hours, longer than a
  Windows 11 install; then they build too, and say so).
- **Product keys.** A `--product-key` stays in the install and every derived layer, including
  registry copies. Use a retail or MAK key only where every host and puller may use it.
  On the building host, the install medium containing it is accessible only to its owner.
- **Passwords.** Each layer's entry records its install's Administrator password. Concurrent
  installs of the same key get different passwords, so a pulled layer must carry its own.
  These passwords are stored in plaintext: anyone who can pull from `build-cache` can read
  them, so restrict pull access to the build hosts.
- **Media.** `vk registry put <iso>...` stores install media in the registry's `files/` area,
  by digest (`files/sha256:<hex>`). For a URL or a file missing from the build context,
  `winiso:` looks up the digest in the host's Windows cache, then the registry. It tries
  the URL last if `--build-net` permits. vk caches the file locally, so there's no need
  to put a copy in the repository or on every host.

  Each build tries to mark its media as used in the registry, limited to approved
  digests where required. By default, use renews retention.
  `vk registry put --ttl` sets a fixed expiry. `vk registry put --keep` keeps media
  regardless of use.

  On nodes [caching by scope](build-cache-design.md), hub-placed jobs need approval for
  all media outside the build context, including cached copies and URL downloads, but not for
  [files of their own pipeline](gitlab-ci.md#services-installed-from-pipeline-files). The job
  names the digest and the file store accepts arbitrary uploads, so `[executor] windows_media`
  (also a [hub setting](fleet-design.md#hub-settings)) must list each approved sha256.
  The node uses its remote `[build] cache_registry` or the root file store of `[registry]`
  with a read-only media token the hub issues to the job and withholds from its guest.
  If neither credential is available, the build tries the URL or reports what is missing.
  In a fleet, `vk-hub media add <iso>` uploads and approves a medium,
  retaining its source and licence ([install media](fleet-prototype.md#install-media)). On the
  hub's Media page, operators can download Microsoft's Windows Server evaluation ISOs and
  virtio-win 0.1.208 and 0.1.302 directly to a registry. The catalog offers en-us ISOs for
  2012–2025 and fr-fr ISOs for 2012, 2016, 2019 and 2022. Each entry shows how to use it in a
  Dockerfile.
- **Scopes.** Such a build keeps its installs, settled bases and layers in its local scope's
  cache, `<cache>/windows/scopes/<scope>`, laid out as the host's own, and takes layers from
  its job's build cache, so no other project's or branch's build reuses them; media stay in
  the host's media cache. Each sweep walks every scope's cache.

A store on disk — the builtin one, or a `cache_registry` naming a path — is not used: it would
only hold a second copy of the host's own layer cache, and `--cache-registry` naming one is
refused. A `--reinstall` never pulls the install: its keys count this host's reinstalls, which
another host's count may match, so it installs again and pushes over what that host pushed.

**Reclaiming.** A CI host sweeps this cache after each successful CI build from an ISO.
Fleet nodes also sweep the node user's cache at startup and every 10 minutes. A regular
sweep removes unreferenced layers, installs, media and fetched ISOs after
`[executor] windows_cache_idle_secs` of inactivity (7 days by default). The setting cannot
be `0` because a build releases its reference to the underlying install when publishing a
layer. The sweep keeps every layer and install that a remaining layer depends on. It locks
unused entries before removing them, in batches when there are many.

The sweep then removes chunks that no remaining pulled layer reads. It also removes
unfinished builds left by processes that have exited. In both cases the last modification
must be at least as old as the idle time for that sweep.

When a filesystem holding part of the cache has less free space than `[gc] min_free`,
fleet nodes [can shorten the idle time for that filesystem](fleet-prototype.md). The sweep
can also remove idle layers on another filesystem if they depend on an install, layer or
chunk store on the filesystem short of space.

If listing layers, settled bases or installs fails, the sweep warns and skips that cache.
A dangling symlink can hide a layer on an unmounted disk. An empty mount
point looks like an empty cache, so link to a directory inside the mount when storing part of
the cache on another disk. Only `layers`, `winiso`, a directory in `winiso`, `registry`,
`scopes` and a scope's own directory can be such links, and one may lead through further links
outside the cache, which are the operator's. A symlink in place of a layer or an
install counts as a failure to list it, and one there, or in place of a file of one, fails a
build that would read through it. When the `registry` links of a host's cache and its
scopes lead to one directory, its chunks go once no layer of any of them reads them, and none
goes while one of these caches cannot be read. Caches under different roots must not share one:
neither knows of the other's layers. A build references each entry before it reads it,
waiting behind the sweep's lock, and fails with "gone from the Windows build cache; build
again" when the sweep took it. The build holds its references until it finishes. A CI job holds
its service's whole chain for the life of the job. A pull blocks chunk cleanup until it
publishes its layer. `vk build` releases its references when the build ends; `vk run` holds
those of the bundles it runs, from its start until their VMs end, if they stand on the cache of
its own environment (`XDG_CACHE_HOME`). On a CI host, a bundle nobody
runs cannot boot once the sweep has reclaimed its layers.

## Tests

- `tests/windows-ad-e2e.sh`: the AD lab (a DC, a Linux job creating its users, two members,
  RDP sign-ins), then a snapshot of the lab and its restore.
- `tests/windows-rdp-e2e.sh`: a full Remote Desktop session into a standalone server.
- `tests/windows-ci-e2e.sh`: a CI job's Windows service built from a Dockerfile, with ISOs
  from `REGISTRY` or a local build cache registry filled from `ISO_DIR`.
- `tests/windows-install-e2e.sh` builds Windows Server with `ENV`, `WORKDIR`, `COPY` and
  `RUN`, boots it and tests `vk exec` and `vk cp`. It defaults to 2012. Set `WINDOWS`
  to `2012r2`, `2016`, `2019` or `2022` for another release. Append `fr` (e.g. `2016fr`)
  to use fr-fr media and check the installed language and the built-in Administrator's
  French name.
  It skips the test if `ISO_DIR` lacks either the Windows ISO or the drivers ISO
  (`virtio-win-0.1.208.iso` for 2012 and 2012 R2, `virtio-win.iso` otherwise).
  Set `DRIVERS` to override the drivers ISO filename.
- `tests/int1-e2e.sh`: a guest's `int1` traps once, with the VMM stepping over it; says
  whether the host has the nested-SVM fault without it.
- `tests/release-e2e.sh` runs the Windows tests when `ISO_DIR` names where the ISOs are, and
  `int1-e2e.sh` always.

## Known limits

- **A domain controller ignores the ACPI power button**: its winlogon waits on the Group Policy
  client, which on a domain controller started as a new machine can last as long as it runs.
  vk then asks qemu-ga after 10 seconds, and Active Directory takes most of a minute to stop.
- **Windows expects things a VM does not have**, which it logs at each first boot: TPM-WMI 519
  ("TPM has been cleared", Windows taking ownership of a new TPM), 1040 and 1041 (no EK
  certificate, so the device cannot be attested), and with Secure Boot off, 1796 (the Secure
  Boot update task cannot apply its updates).
- **A guest on a host tap gets its static address over qemu-ga**, once it answers, about a
  minute after it starts; until then the adapter has what DHCP on the tap gave it, or nothing.
- **A Windows compose service also has an address on the run's switch**, from the top of the
  subnet down (.254, .253, ...), like any compose service, besides its tap.
- **Build steps run without a TPM**: a key sealed to an ephemeral TPM would leave the layer
  unbootable.
- **No hardware breakpoints in a Windows guest where the host delivers `int1` onto itself**
  (Hyper-V's nested SVM on AMD: WSL2, Azure): the VMM takes the guest's debug exceptions there
  to step over `int1` (see VMM above), so a kernel debugger's hardware breakpoints and
  watchpoints in the guest do not fire. `tests/int1-e2e.sh` says whether a host has the fault.
- **Secure Boot without SMM** guards the boot chain: the variables are out of the guest's reach
  now, but the firmware itself runs unprotected from the guest's kernel while it boots.
- **Restarting Windows during BitLocker's first encryption on a saturated host disk can leave
  it unbootable** (open, under investigation): with the host disk taking tens of seconds per
  write (a QLC SSD past its cache, under several guests), a Windows 11 guest restarted
  mid-conversion (`Enable-BitLocker -UsedSpaceOnly` with a TPM protector) often does not boot
  again, with NTFS_FILE_SYSTEM, UNMOUNTABLE_BOOT_VOLUME or CRITICAL_SERVICE_FAILED
  (0xC0000428). It predates the host-kept variables and the flushing stop (it reproduces on
  0.86.0). The 255 s disk timeout vk sets at install (`Disk\TimeOutValue`) stops the I/O
  errors and the bug check during the conversion, but not this failure. A restart under the
  same load without the conversion boots, and a machine encrypted with the earlier firmware
  keeps booting on this one.

## Secure Boot database updates

Windows' Secure-Boot-Update task writes authenticated variables (db, dbx, KEK) at run time.
While the firmware checked those writes itself, the first one stopped the guest with bug check
0x1E: a memory image of the faulting guest (`vk snapshot` taken just before, the guest-physical
fault address from its crash dump, and the bytes there matched against the firmware modules'
`.debug` files) put the fault in `CRYPTO_new_ex_data`, OpenSSL linked into
`VariableRuntimeDxe`, following a pointer into the crypto heap by its physical address. The
crypto state built during boot keeps physical addresses, and Windows, unlike Linux, maps the
runtime services only at the virtual addresses it gives them. The variables are now the host's
(above), and no signature is checked in the guest any more: the same update on Windows 11
applies (event 1034, dbx from 76 to 14072 bytes) and dbx keeps it across a restart.
