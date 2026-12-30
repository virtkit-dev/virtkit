<p align="center"><img src="docs/assets/logo.svg" alt="virtkit" width="480"></p>

# virtkit

virtkit boots OCI images as rootless Linux microVMs and builds Dockerfiles without
Docker. Each guest runs its own kernel; the host side is a single static binary with an
embedded VMM, guest kernel, and agent.

`vk` runs as an ordinary user and needs read/write access to `/dev/kvm`. There is no
host daemon in the local workflow and no requirement for tap devices, bridges, firewall
rules, or `CAP_NET_ADMIN`.

Typical uses are:

- running an OCI image as a disposable development or test machine;
- building Dockerfiles without a Docker daemon, with each `RUN` isolated in a microVM;
- running compose-style service fleets on a private guest network;
- isolating GitLab custom-executor jobs in fresh VMs; and
- producing raw disks, VMDKs, OVAs, and bootable ISOs from Dockerfile-driven builds.

virtkit is Linux- and KVM-specific. Release artifacts are built for x86-64 Linux
(`x86_64-unknown-linux-musl`); this is not a cross-platform Docker Desktop replacement.

## Requirements

- An x86-64 Linux host with KVM enabled.
- Read/write access to `/dev/kvm` for the user running `vk`.
- Network access when pulling images or using guest egress.
- Docker or an existing `vk` binary only when building virtkit itself from source.

## Install

```sh
curl -fsSL https://github.com/virtkit-dev/virtkit/releases/latest/download/install.sh | sh
```

This installs the latest `vk` into `$XDG_BIN_HOME` (else `~/.local/bin`) and verifies the
checksum published beside it. `BINDIR` selects another directory and `VIRTKIT_VERSION` another
release. From a checkout with `.virtkit/toolchain.lock`, it installs the pinned release.
`vk update` updates an installed `vk` to a later release.

`vk toolchain lock` pins the team's release in `.virtkit/toolchain.lock`, with each
artifact's checksum and download URLs. `vk toolchain install` populates a per-version
cache without changing the `vk` on PATH. `vk toolchain export` provides those paths and
checksums to scripts and image builds; `vk toolchain status` reports what is pinned and
installed.

Tab completion queries the `vk` on PATH for VM names, pids, compose services and
`vk dev` tasks and endpoints. To enable it for `$SHELL` (bash, zsh or fish), run

```sh
vk completion --install
```

For bash, the installer appends a line to `~/.bashrc`. For zsh it uses `$ZDOTDIR/.zshrc`
(default `~/.zshrc`) and requires `compinit` earlier in that file. For fish it writes
`fish/completions/vk.fish` under `$XDG_CONFIG_HOME` (default `~/.config`).
To print the script, run `vk completion bash`.

Run the host preflight before debugging a failed boot:

```sh
vk check
```

It checks KVM access, the embedded VMM, the guest kernel and agent, and the
host-side requirements for configured features. Scripts can require a release with
`vk check --min-version 0.45`, which exits non-zero on an older `vk`.

### WSL2

A fresh WSL2 distro cannot boot microVMs: nested virtualization is off, and nothing loads
KVM or opens `/dev/kvm` to the user. `vk check` says which of those still holds and prints
the steps that remain. `vk check --fix` asks first, then takes the ones it can — the two
files below and the commands, leaving you the WSL restart and the new login — and reports
the checks again so what is left is visible. It needs a terminal to ask on.

In full, starting on the Windows side:

```ini
# %UserProfile%\.wslconfig — needs Windows 11, or the Store WSL on a recent Windows 10.
[wsl2]
nestedVirtualization=true
```

That key applies only when WSL itself restarts: run `wsl --shutdown` from Windows and reopen
the distro, after which `/proc/cpuinfo` carries `vmx` or `svm`. Then, in the distro:

```sh
sudo modprobe kvm_intel          # kvm_amd on an AMD host
sudo groupadd kvm                # only if the distro has no kvm group
sudo usermod -aG kvm "$USER"     # log in again before it applies
sudo chown root:kvm /dev/kvm
sudo chmod 660 /dev/kvm
```

Neither the module nor the device's ownership survives the next `wsl --shutdown`. An
`/etc/wsl.conf` boot command redoes both on every start of the distro:

```ini
[boot]
command = modprobe kvm_intel; chown root:kvm /dev/kvm; chmod 660 /dev/kvm
```

## Quick start

```sh
# Pull Alpine and open an interactive shell in a fresh microVM.
vk run alpine:latest --shell

# Run one command and return its exit status.
vk run debian:trixie-slim -- cat /etc/os-release

# Compile the current checkout in a disposable VM. /work maps this directory,
# so target/ remains on the host after the VM exits.
vk run rust:1-alpine --workdir . --net --cpus host --mem 4G -- \
  cargo build --release

# Build the final Dockerfile stage, boot it, and run the test entrypoint.
vk run -f Dockerfile --net -- ./run-tests.sh
```

Image conversions and Dockerfile build results are content-addressed and reused on
later runs. Use `vk help <command>` for full command documentation; short `-h` output is
kept intentionally compact.

## Core workflows

### Run an OCI image

`vk run IMAGE` pulls the image, converts its root filesystem to a bootable ext4 disk,
starts a microVM, and executes either the requested command or a shell. By default the
guest uses virtkit's embedded kernel and runs `vk-agent` as PID 1.

By default, `vk run IMAGE` prints boot information and exits. Use `--image-command`
to run the image's ENTRYPOINT and CMD as `docker run` does. For example, to start
Grafana in the background, run
`vk run --detach --name grafana --net --image-command grafana/grafana`.
As with a trailing command, `vk-agent` stays PID 1. By default, the run ends when
the command exits. `vk run` executes the image's command directly, so `FROM scratch`
and distroless images can run without a shell. The boot-info probe still needs `sh`.
Without an ENTRYPOINT, `vk run` treats a single trailing argument as a `sh` one-liner.

The image's `ENV`, with `--env` and `--env-file` over it, reaches commands the agent
starts. Its `USER` sets their default identity. When `vk-agent` is PID 1, login shells restore
the environment by default through `/etc/profile.d/zz-virtkit-env.sh`. vk mounts the hook
from `/run` without writing it to the root disk. The hook preserves session values and puts
the image's `PATH` before any directories the profile adds. An SSH session's `PATH` override
takes precedence. The hook skips login identity variables for everyone and skips `PATH` and
loader variables for UIDs other than the run user's. Images without `/etc/profile.d` get no hook.

With `--init image` or `--init entrypoint`, vk leaves `/etc/profile.d` untouched by default.
The image's profiles control the login environment. Use `--login-env A,B` to restore just those
variables under the rules above, `--login-env all` to restore all eligible variables, or
`--login-env=` to disable the hook even when `vk-agent` is PID 1. Services accept
`x-virtkit.login_env: all` or a list of names. Restart the run or use `vk dev refresh` to apply
changes at boot. The setting restores variables a login shell lacks: those it inherits, as from
`vk ssh`, stay unless a profile changes them. `vk exec` always gets the full run environment.

Older `--agent` versions ignore the setting and still install the hook where they can. Older
`vk` versions with a newer `--agent` get its defaults. Nodes older than 0.142.0 refuse a compose
file with `x-virtkit.login_env`.

Other processes can use `/run/vk/bin/vk-agent env --export`, `--print0`, or `--exec CMD`.
The environment lives on tmpfs: `/run/vk/env.json` is root-only, with private copies
for the run and SSH users. The export command validates its complete output before
printing; callers should check its exit status before evaluating it. Boot configuration
travels in the host-supplied initramfs, never in the guest root disk. Build `RUN` steps
receive their changing environment and user through the exec channel instead.
Older images' `/etc/virtkit/{env,user}` files are still read as a fallback.

Bundles must declare `generic-disk` in `boot.kind`; legacy `systemd` and unmarked
bundles are rejected. Rebuild them with `vk build`. When packaging an ext4 manually,
keep its generated `<out>.json` sidecar beside `runner.ext4` as `runner.ext4.json`.
For an image that needs its own init, use compose `x-virtkit.init: image` or
`entrypoint` (and `kernel: image` if needed); vk supplies the preinit agent and config.

Use `--net` to allow guest egress. Networking is implemented by a userspace switch in
the `vk` process, and outbound traffic leaves through ordinary host sockets. The host
does not need a bridge, tap device, or firewall changes.

To hold the guest to an allowlist, add `--allow-name SUFFIX` and `--allow-ip CIDR[:PORT]`
(both repeatable), as `vk dev`'s `egress = "restricted"` does. A name suffix is
dot-anchored: `debian.org` also allows `deb.debian.org`. A name outside every suffix
resolves to nothing, and the guest may reach the addresses an allowed name resolved to.
`--allow-ip` takes IPv4 CIDRs, each optionally scoped to one port, for destinations dialed
by address; IPv6 is refused. `--egress-restrict` alone denies all egress. The flags need
`--net` (or `--compose`, whose services they bind too) and refuse `--tap`, whose egress
bypasses the switch. `--build-allow-name` / `--build-allow-ip` hold a build's `RUN` steps
the same way, and check their entries as these flags do. Every other allowlist (`vk dev`,
`vk switch`, an egress file, the CI executor's `[egress]` and `[egress.build]`) checks its
entries alike: a name is a bare DNS suffix, never a URL, a pattern, a port or a trailing
dot.

```sh
vk run --net --allow-name debian.org debian:12 -- apt-get update
```

For images intended to boot as full machines, `--kernel image --init image` loads the
image's kernel, modules, and init system. For each release in `/lib/modules`, vk looks for
`/boot/vmlinuz-<release>`, then `/lib/modules/<release>/vmlinuz`. It checks the targets of
`/boot/vmlinuz` and `/vmlinuz`, in that order, for a basename `vmlinuz-<release>` naming a
release with a kernel. Without a match, vk picks the newest candidate if version sort and
RPM agree. If they disagree, select a kernel with `--kernel-path`. With one release and
neither kernel file, vk accepts a sole regular `/boot/vmlinuz-*` file.
`--init entrypoint` instead runs the image's ENTRYPOINT and
CMD as PID 1. To choose among installed kernels, use `--kernel-path /boot/vmlinuz-<release>`.
This implies `--kernel image` and loads modules from `/lib/modules/<release>`.
`--kernel-from REF` supplies the kernel and boot modules without changing the guest root.
For example, Alpine can boot a Debian kernel. vk resolves and caches REF like a compose
service image. Disk, filesystem, network, vsock and virtio-fs boot drivers come from REF.
Other modules need a matching `/lib/modules/<release>` in the root. Use `--kernel-path`
to select a kernel in REF, or `--kernel <path>` to boot a host kernel.

`vk run --kernel-arg ARG` adds arguments to the primary VM's kernel, whether embedded,
selected with `--kernel <path>` or taken from an image.
For example, `--kernel-arg vsyscall=xonly` enables vsyscalls for old glibc binaries on a
kernel that disables the vsyscall page by default. Repeat the flag or separate arguments
with whitespace. Compose services use `x-virtkit.kernel_args`. With `--primary`, the order
is vk's arguments, the service's arguments, then the flags. For parameters that take the
last value, the flag wins. Dockerfile build stages boot without these arguments.

For unknown names without a dot, Linux passes bare words to PID 1 as arguments and
`name=value` pairs as environment variables. vk's agent ignores its arguments. Commands
it runs may inherit its environment. Linux panics if either the argument list or the
environment passed to PID 1 exceeds the guest kernel's limit (typically about 30 entries
each). vk's `VIRTKIT_*` settings count toward the environment limit.

vk reserves `--`, `VIRTKIT_*`, `init`, `rdinit`, `console`, `pci`, `psi`, `ip`, `nfsaddrs`,
`net.ifnames`, `biosdevname`, `ro` and `rw` (use `--root` for the mount mode). Each token
must contain only printable ASCII and cannot contain a double quote. The full command line
must fit in 2047 bytes. `--boot-cmdline` checks tokens under the same rules, except that it
allows bare `ro` and `rw` and `ip=` and `nfsaddrs=` settings.

`--nested` exposes KVM to the guest so it can run microVMs of its own. The host must have
KVM nesting enabled (`kvm_intel.nested=1` or `kvm_amd.nested=1`), which the flag checks
before pulling or building anything. Treat this as a grant for trusted guests: nested
virtualization reaches the host kernel's KVM paths.

`--usb DEVICE` passes a host USB device to the guest: a Zigbee or Z-Wave stick, a USB-serial
adapter, a Bluetooth dongle. The guest finds it on an xHCI controller and drives it with its
own driver; the host needs none, and its driver lets go of the device for the run. DEVICE is
an ID as `lsusb` prints it (`10c4:ea60`), a port path (`1-2`, the device's name under
`/sys/bus/usb/devices`, which stays the same when the device is plugged in again) or a bus
and address (`1/4`). Repeat the flag for more devices, up to four USB 1.1/2.0 ones and four
USB 3 ones. With a [display](#windows-guests), the keyboard and tablet leave two USB 1.1/2.0 ports
and four USB 3 ports for host devices.

```sh
vk run --usb 10c4:ea60 local/zigbee2mqtt
```

vk's own kernel drives USB-serial and CDC-ACM devices: CP210x, FTDI, CH341 and PL2303
adapters (`/dev/ttyUSB0`) and modems or sticks that appear as `/dev/ttyACM0`. Their drivers
are [modules](#kernel-modules) that a `--usb` guest gets loaded before anything runs in it. For another
device, boot a kernel with its driver: the image's (`--kernel image`), a kernel file
(`--kernel <path>`), a `--boot-disk` or a [bundle](#windows-guests), whose `vm.json`
can also list its devices (`"usb": ["10c4:ea60"]`). A compose service names its devices in
`x-virtkit.usb`, a list. CI jobs get none.

The user running `vk` needs read-write access to the device's `/dev/bus/usb/BBB/DDD` node.
vk checks it before booting and prints the node; a udev rule grants it for good:

```
SUBSYSTEM=="usb", ATTR{idVendor}=="10c4", ATTR{idProduct}=="ea60", OWNER="<user>", MODE="0600"
```

Control, bulk and interrupt transfers are relayed; isochronous ones (audio, video) fail.
Hubs are refused: pass the devices behind them. A device that is unplugged disappears from
the guest and is found again when the guest next boots (`vk reboot`), as is one that changes
identity on reset, such as a device loading firmware. After the run the device stays without
a host driver until it is plugged in again. A VM with a USB device cannot be snapshotted with
its memory.

#### Kernel modules

vk's kernel loads the following features on first use. You don't need to declare
them or install modules in the guest image.

- links and tunnels: `ip link add wg0 type wireguard`, bridges, veth pairs, macvlan and
  macvtap, TUN/TAP, packet sockets;
- netfilter: connection tracking and NAT, nf_tables (`nft`, `iptables-nft`), iptables
  tables, matches and targets, arptables, conntrack's netlink interface and FTP helper,
  NFLOG, NFQUEUE. The `nf_conntrack` sysctls appear only after the module loads.
  Before setting them, list `nf_conntrack` in `/etc/modules-load.d` or run
  `modprobe nf_conntrack`;
- the `fq`, `fq_codel` and `multiq` qdiscs and the cgroup classifier;
- storage: device mapper targets for LUKS and LVM (`cryptsetup`, `lvm`), MD RAID 0, 1,
  10 and 4/5/6 (`mdadm`), and NBD (`qemu-nbd`). `/dev/nbd0` appears only after `nbd`
  loads. Load it with `/dev/vk-modprobe nbd` or by looking up its netlink family;
- filesystems: btrfs, FAT, ISO 9660, UDF, squashfs, erofs, autofs, binfmt_misc;
- KVM, loaded at boot only for `--nested` guests;
- the crypto API's AES-NI ciphers and modes (`xts`, `cbc`, `gcm`, ...) and `AF_ALG`.

The first use adds a few milliseconds per module.

vk mounts its modules at `/lib/modules/$(uname -r)` so LVM, dockerd and scripts can
load them by name with the image's own `modprobe` (kmod or BusyBox).

```sh
modprobe nbd max_part=16
```

With `--init image`, udev and systemd-modules-load can find the modules there too.
vk creates the directory if needed, even if the image lacks `/lib/modules`, and leaves
other kernel releases untouched. On a persistent root, the empty directory remains
after unmounting.

vk skips this mount in three cases.

- A `vk build` stage uses its root as the output image, so creating the directory
  would add it to the image.
- The root is read-only at boot and lacks the directory.
- Symlinks redirect the release directory away from both `/lib/modules/$(uname -r)`
  and `/usr/lib/modules/$(uname -r)`.

The kernel can still request modules without this mount.

vk attaches a small read-only disk containing the kernel's modules after the guest's
own disks. The kernel command line identifies it with `VIRTKIT_MODULES=/dev/vdX`.
Before guest workloads start, vk-agent pins LoadPin to that filesystem. The guest
cannot write to the disk. Loading a module from memory or using `insmod` on a file
from another filesystem fails with `Operation not permitted`. If vk cannot verify
the pin, it stops the VM.

If no device slot remains or the kernel command line has no room for the disk name,
vk warns and boots without the disk. Module loading is then disabled, so the features
above are unavailable.

For other modules, boot a guest kernel that supplies them with `--kernel image`,
`--boot-disk` or a bundle.

### Build a Dockerfile

`vk build` evaluates Dockerfiles directly; it does not call Docker. Each `RUN` executes
in a microVM, instruction snapshots are cached, and independent stages may build in
parallel. `vk run -f Dockerfile` builds and runs the image. To warm the instruction
cache, run `vk build` without `--out`, `--disk` or `--tag`. A later `vk build` or
`vk run -f` can reuse the cached steps for the same Dockerfile.

A build hides the group and other write bits of the files and directories in its context,
because these bits depend on the umask of the checkout. `COPY` gives mode 0644 to a file whose
mode is 0664. To choose another mode, use `COPY --chmod`, which gives the same mode to every
file and directory it copies, or run `chmod` in a later `RUN`.

The build warns when a `COPY` or `ADD` without `--chmod` removes the world-writable bit of a file
or directory, even if a later `RUN` sets the mode. There is no warning if the root of the context
is itself world-writable, as in a checkout made under umask 000, or for files that a `RUN` copies
from a bind mount.

A stage can declare resources without making the Dockerfile incompatible with Docker:

```dockerfile
# vk: mem=8G cpus=16
FROM rust:1-alpine AS build
RUN cargo build --release
```

Per-run overrides take precedence:

```sh
vk build --stage-mem build=12G --stage-cpus build=8 -f Dockerfile --out rootfs.ext4
```

The resource hint is a comment and does not enter the instruction cache key. When a
stage asks for more memory than the host can allocate to one guest, virtkit clamps the
request and emits a warning explaining the effective size and OOM risk.

A stage can also declare the network its `RUN` steps need, as `--build-allow-name` and
`--build-allow-ip` lists:

```dockerfile
# vk: allow-name=cache.nixos.org,github.com allow-ip=10.0.0.0/8:443
FROM nixos/nix AS build
```

Its steps then reach only that, on top of whatever the build allows: with `--build-allow-*`
they reach what both allow, and `--build-net none` still gives them nothing. `allow-name=`
alone declares no network at all. `--build-net declared` gives each stage only what it
declares, so a stage that declares nothing has no network. A stage restored from the
instruction cache is not rebuilt to check its declaration, which, like the size, is not part
of the cache key.

Builds report each stage's peak guest memory as the stage finishes and in a block under
the final timing breakdown:

```
 Stage memory (peak demand / guest size)
  [build]     3.1 GiB of 8.0 GiB
  [runtime]   412 MiB of 4.0 GiB
```

The guest measures `MemTotal - MemAvailable`, excluding reclaimable page cache so the
result reflects demand rather than every page touched. The per-stage line is printed as a
stage finishes, so a stage that fails has none; the final block still lists whatever its
guests had reported by then.

### Run compose services

`vk run --compose compose.yml` boots services as separate VMs on a shared network. Each
service resolves by name. Services can run alongside a primary command, as the primary
with `--primary`, or as a standalone fleet until interrupted.

[`examples/compose.yaml`](examples/compose.yaml) exercises everything below in one
annotated file; it is parsed by the test suite, so it always matches what `vk` accepts.

#### The file

A compose file is `services:`, `volumes:` ([named volumes](#named-volumes)) and `secrets:`
(a deprecated `version:` is accepted and ignored). vk parses it strictly: an unknown key
anywhere is an error, so a docker `networks:` section is refused rather than skipped. A
service uses `image:` or `build:`. An `image:` starting with `.` or `/` names a
[bundle](#windows-guests) directory containing `vm.json`. Relative host paths resolve from
the compose file's directory. Services can also specify `environment`, `env_file`, `command`,
`entrypoint`, `user`, `hostname`, `depends_on`, `healthcheck`, `volumes`, `profiles`,
`secrets` and `x-virtkit`.

#### Images and builds

`image:` names an OCI image, pulled and converted host-side and shared across runs.
`build:` is a directory (`build: ./app`) or a mapping:

```yaml
services:
  app:
    build:
      context: ./app
      dockerfile: [Dockerfile, Dockerfile.dev]   # several files merge into one stage namespace
      target: runtime                            # any stage across them
      args:
        UID: "$VK_UID"                           # bare and braced both interpolate; keeps a
        GID: "${VK_GID}"                         # shared tree's ownership coherent
      additional_contexts:
        assets: ./assets                         # `COPY --from=assets`; local directories only
```

Built images are content-addressed and reused; a `build:` sibling is built on its first
start (`vk-agent service up` streams the build), the `--primary` service up front.

#### Environment and interpolation

`environment:` (map or list) upserts over the image's own environment; `env_file:` is a
path, a list of paths, or `{path, required: false}` entries, layered beneath it.
`entrypoint:` replaces the image's entrypoint *and* drops its command; `command:` alone
replaces only the command; `user:` replaces the user. `hostname:` (a DNS label) defaults to
the service name. Other guests resolve services, including the primary, by service name or
hostname. A non-service primary (an image or a `-f` build) resolves as `vm`. Siblings keep
shared names on collision with the primary.

Values interpolate `$VAR`, `${VAR}` and `${VAR:-default}` from the environment over a
sibling `.env`; `$$` is a literal `$`. An unset variable with no default **fails the load**
— an empty image tag or bind path is always a bug — and the other docker modifiers (`:?`,
`:+`, `${VAR-default}`) are rejected. Five reserved names come from the run itself, so a
committed file needs no host paths or ids: `${VK_WORKSPACE}` (`--workspace`, else the
cwd), `${VK_STATE_DIR}` (`--state-dir`, else the run's scratch), `${VK_SELF}` (the running
`vk`, to hand a guest its own copy), `${VK_UID}` and `${VK_GID}`. A variable holding several
newline-separated binds expands into several `volumes:` entries.

#### Start order and profiles

`depends_on` (a list, or a map of `condition:`s) orders starts. `service_started`, the
default, is start order alone: retry a first connection. `service_healthy` waits until the
dependency's `healthcheck` passes; `service_completed_successfully` waits until the
dependency's guest has ended, for a Linux one with its service's exit code 0 (a job). Any other
condition is refused when the file is read, as is waiting for the health of a service without a
healthcheck. `restart:` and `required: true` are accepted and ignored; `required: false` is
refused.

All independent services start at the same time: several
Windows guests provisioning side by side each take longer to start than one alone.

A `healthcheck` runs its `test` in the service's guest: `["CMD", prog, args…]` as is,
`["CMD-SHELL", "line"]` or a string under `/bin/sh -c` (as the service's `user`) in a Linux
guest and `cmd /S /C` in a Windows one; `["NONE"]` or `disable: true` declares none. `interval`
and `timeout` default to 30 s, `retries` to 3 (a zero means the default) and `start_period` to
none; `start_interval` is ignored. vk probes only for a dependent: once per start of the
dependency, until it passes or fails `retries` times in a row, the start period running from
when the dependent starts waiting. Services with
`profiles:` stay declared but down unless a profile is activated (`--profile NAME`,
repeatable) or an enabled service depends on them; `vk-agent service up NAME` starts one
anyway.

#### Guest size, init, kernel and NICs

virtkit-specific settings live under `x-virtkit`. Services default to 2 vCPUs and 1 GiB of
memory; set `cpus` and `mem` when a service needs a different guest size, and `nested: true`
for a service that runs microVMs of its own (the host must allow nesting):

```yaml
services:
  database:
    image: postgres:17
    x-virtkit:
      cpus: 2
      mem: 2G
  builder:
    image: local/builder
    x-virtkit:
      nested: true
    volumes:
      - ${VK_SELF}:/usr/local/bin/vk:ro          # the host's own vk, for nested builds
```

`--service-cpus NAME=N` and `--service-mem NAME=SIZE` override those values for one run.
`init` chooses PID 1 — `default` (the vk agent), `image` (the image's own `/sbin/init`) or
`entrypoint` (its ENTRYPOINT+CMD) — and `kernel` the kernel: `default` (the pinned guest
kernel), `image` (the image's own kernel and modules) or a kernel file path. Relative paths
resolve from the compose file's directory. `kernel: { path: /boot/vmlinuz-<release> }` boots
that kernel with modules from `/lib/modules/<release>` in the service image.
`kernel: { from: <image> }` takes the kernel and its boot modules from another image, pulled
like an `image:`; add `path` to choose among its kernels. GitLab accepts kernels from images and
rejects host paths. `kernel: {}` means `kernel: image`. `kernel_args: [vsyscall=xonly]`
adds arguments to whichever kernel boots. Each token follows the `vk run --kernel-arg` rules.
Compose skips blank entries after interpolation.
Set `kernel: image` and `init: image` to boot a systemd or other self-booting service image.
With `init: image`, `init_argv` gives the init's argv, e.g.
`[/lib/systemd/systemd, --log-level=info]` (`vk run --init-argv`
for the primary); the default is `/sbin/init` with no arguments. `root: ro` (`vk run --root ro`)
hands that init a read-only `/`, as a real boot does, so what it does first cannot write it —
e.g. systemd's first-boot unit presets. `/` stays read-only until the image remounts it: for
systemd, a `/` line with `rw` in its `/etc/fstab` (pass number 0, or `systemd-fsck-root`
checks it first). `prepare` (`vk run --prepare`) runs a command to completion before that,
as root on the still-writable root and with the exec channel already up: the init starts only
if it exits 0, and otherwise the guest stays up, without it, for inspection. `vk ping`
reports where that handoff stands: `pending` while the agent still holds PID 1, `done`, or
`failed` and why. A boot is up once the guest answers and does not wait for the handoff, so a
`prepare` can itself wait for something the host does after the boot. `persist_root` keeps the root
filesystem across restarts (see [Volumes and persistent state](#volumes-and-persistent-state)).
Set `smbios: true` for software that uses SMBIOS to identify the guest. The guest gets a random
system UUID and uses the UUID as text for the serial number. With `persist_root`, vk keeps the
UUID across restarts and image changes. Without `persist_root`, each start gets a new UUID.
Use `smbios: { uuid: <UUID>, serial: <text> }` to set either value or both. Quote a serial number
that YAML could read as a number. With `kernel: image`, look for `product_uuid` and
`product_serial` in `/sys/class/dmi/id`. vk's own kernel has no such directory. Run `dmidecode`
in the guest instead.
`login_env` (`vk run --login-env`) accepts `all` or a list of variables to restore at login.
The default is `all` with `vk-agent` as PID 1 and none with `init: image` or `entrypoint`.

Guests give idle memory back. Pages one frees return to the host through the balloon, and a
guest not under memory pressure also evicts the file cache it has not touched for a minute or
two (by age, through the kernel's multi-gen LRU) and hands those pages back, so a dev VM that
read a few gigabytes while building stops holding them once it idles, while what a running
build keeps re-reading stays cached. That is `reclaim: auto`; `off` keeps everything, a size
(`512M`) or share (`5%`) keeps that much as a fixed floor. `vk run --reclaim` sets it for the
primary and services unless they set `x-virtkit.reclaim`. The GitLab executor uses
`[executor.vm] reclaim`. Trimming works with every Linux `init` mode and covers services
started by systemd in the guest. `vk build` stages skip trimming to preserve their peak-memory
measurements.

A [bundle](#windows-guests) boots a system of its own, and has a balloon only if its
`vm.json` says `"balloon": true` (Windows has no driver for it unless the image installs
virtio-win's). A Linux guest then returns the pages it frees, and if it runs qemu-ga with
`guest-exec` and the `guest-file-*` commands allowed, `vk` also trims its file cache: it
uses the guest's shell and `stat` to find a tmpfs under `/run`, `/tmp` or `/dev/shm`.
It installs vk-agent in a private directory there and starts the trimmer after each boot.
Set `"reclaim"` in `vm.json` to one of the values above; `vk run --reclaim` and
`x-virtkit.reclaim` override it on a fresh boot. In CI, services installed from an ISO
have no balloon.

Windows guests keep their RAM by default because virtio-win's balloon driver reports
memory statistics instead of free pages. Any explicit `reclaim` other than `off` in
`vm.json`, `--reclaim` or `x-virtkit.reclaim` enables balloon sizing. `vk` samples the
statistics once a second. Specifying a size or share does not change the calculation.

The guest reserves one eighth of its RAM (512 MiB to 2 GiB, capped at half its RAM).
After three consecutive reports above twice the reserve, the balloon grows in steps
to leave about 1½ times the reserve available. It can take up to three quarters of RAM.
`vk` requests full deflation when available memory falls below the reserve or reports
stop for about ten seconds (three if the last report was near the reserve). It waits
at least two minutes before growing the balloon again.

Before enabling balloon sizing, check that the guest can tolerate both limits.

- Ballooned memory counts against Windows' commit limit. Unless the pagefile can grow,
  Windows can refuse large allocations without `vk` seeing the failure.
- Memory returns page by page. If the host is itself a VM, this can take minutes for
  a few gigabytes at speeds as low as 20 MB/s.

A snapshot keeps its reclaim policy, whether the balloon is sized, and the balloon's size; its
guest reuses its copy of vk-agent until it reboots. `--reclaim auto` also starts sizing on a
snapshot that was taken without it, if `auto` is the policy it saved.
A guest without qemu-ga or a usable tmpfs keeps its cache. vk reports this once.

Directory virtio-fs shares — `--workdir`, `-v` directory binds and compose volumes — use
DAX windows to read the host page cache directly. The host maps shared files into guest
address space, avoiding a second copy through the filesystem protocol. Several VMs cache a
shared tree once; host-side content edits are visible without a re-read, and reopening a
file no longer re-reads it. Mappings are 4 KiB-granular, so the win is in memory rather than
in per-fault latency.

The host maps file data on demand. At boot, the guest allocates 1/64 of each window's
size in RAM for its page map (128 MiB for an 8G window), so `vk` sizes windows to the
guest's RAM:

- Default windows start at 8G per share and together use at most four times guest RAM
  (at most 1/16 of RAM for page maps). A 1G guest with one share gets 4G. A 512M service
  with two shares gets 1G each.
- Explicit sizes take priority and round up to a power of two. All windows together can
  use up to 16 times guest RAM (at most 1/4 of RAM for page maps). If explicit sizes
  exceed that limit, `vk` caps each at an equal share rounded down to a power of two.
- If a window would shrink below 64M, the share runs without DAX.

`vk` warns when it reduces a size or lowers a file-size floor you set.

A guest rereads a file at memory speed if the file fits in the window. A larger file is
mapped again on every pass, which is much slower. If a guest rereads such files, name a
window larger than the file, such as `--dax 16G`. With no size named, more RAM also gives
larger windows, up to 8G.

`vk run --dax`, a service's `x-virtkit.dax` and the executor's `[executor.vm] dax` name the
window's size or turn it `off`. Each 2 MiB range costs the host an mmap and the guest an
EPT invalidation regardless of file size. By default, the host marks only regular files of
1M or more for DAX (`dax=inode`). Smaller files use the guest's page cache. `<size>:always`
maps every file, and `<size>:inode=<min>` moves the floor. `always` and `inode=<min>` alone
keep the default size. Each guest supports 64G of windows: windows without a size shrink to
fit, and named sizes past it are served without DAX. Guests with more than 63.25G of RAM
have no room for windows and receive none. Single-file binds and `vk build` stage guests
are served the ordinary way.

A guest gets one interface, `eth0`, by default. `nics` gives it more — `eth1` upward, each
with its own address on the same LAN — for an appliance that assigns services to separate
interfaces:

```yaml
services:
  appliance:
    image: local/appliance
    x-virtkit:
      nics: 3
```

`--service-nics NAME=N` overrides that for one run, like `--service-cpus`/`--service-mem`.
`vk run --nics N` does the same for the primary VM (it needs `--net`, which `--compose`
implies). `eth0` keeps the default route and stays the address a service name resolves to;
the extra interfaces are addressed but given no route, so egress leaves through `eth0`
unless the guest routes it elsewhere. Every interface is a real port on the LAN: each has
its own MAC, answers ARP, and can carry its own listening services — which is what an
appliance separating admin from user traffic needs. Up to 8 per guest;
`vk check --feature nics` reports whether a `vk` supports them.

`tap` puts a guest's `eth0` on a host tap instead, so the guest holds an address on the
LAN that tap is bridged to — a machine moved off another hypervisor keeps its MAC and IP:

```yaml
services:
  devbox:
    image: local/devbox
    x-virtkit:
      tap: { name: vkdev0, mac: BC:24:11:00:27:D9, ip: 10.10.132.201/23, gw: 10.10.132.1, dns: [10.10.0.53] }
```

The tap is the caller's: create it owned by the user running `vk` and enslave it to the
bridge (`ip tuntap add vkdev0 mode tap user $USER && ip link set vkdev0 master vmbr0 up`).
A static `ip` needs `gw` and `dns`; without one the guest asks the LAN's DHCP. The guest's
switch ports follow as `eth1` upward, addressed without a route: egress and DNS go through
the tap, it still reaches its siblings, and their names are pinned in its `/etc/hosts`
since the LAN's resolver does not know them. `vk` checks a tap before booting on it: it
must exist, be owned by or open to the user running `vk` (root included), and not be held
by another VM. Two services naming the same tap fail the run, as does a tap the CI executor
uses (`net.mode = "tap"` or a `pool` tap) and a static `ip` overlapping the switch LAN
(`192.168.127.0/24`).
`vk run --tap NAME` (with `--tap-mac`, `--tap-ip`, `--tap-gw`, `--tap-dns`) does the same
for the primary, overriding its service's `tap`, and combines with `--net`. A tap guest
rules out `--audit-egress` and a restricted egress policy, which live on the switch, and a
tap primary rules out both `--registry-proxy` and `--shared-cache`.
`vk check --feature tap` reports whether a `vk` supports it.
A [Windows guest](#windows-guests) takes a tap too, `vk run --tap` on a bundle or `tap` on a
Windows service: Windows reads no kernel command line, so vk sets a static `ip` through
qemu-ga once Windows has started (until then the guest has no address on the tap), and
pins the siblings' names in `C:\Windows\System32\drivers\etc\hosts`; its switch port's
DHCP lease carries no router or DNS server, so the tap holds the only default route.

Without `mac` / `--tap-mac`, the MAC is derived from the host's machine ID and tap name,
so hosts using the same tap name get different MACs. On a host without `/etc/machine-id`,
the boot ID is used instead; set an explicit MAC to keep it across host reboots there.
The VMM claims the tap before starting the guest and holds it across guest resets.

#### Volumes and persistent state

A service starts from a clean copy of its image every time: its root filesystem is a
throwaway layer over the image, and `volumes:` bind host paths into the guest or mount
[named volumes](#named-volumes). A bind is `host:guest[:mode]`, with the host path relative
to the compose file:

| mode | the guest sees | writes go |
|------|----------------|-----------|
| `rw` (default), `ro` | the host directory or file, live | to the host (`rw`), or are refused (`ro`) |
| `overlay` | the host tree, read-only underneath | to guest RAM — fast, gone at reboot |
| `overlay,persist[,size=SIZE]` | the host tree, read-only underneath | to a disk that survives restarts (see below) |
| `disk[,size=SIZE]` | a private filesystem of its own | to that disk; the host path is its image |
| `socket` | a unix socket at the guest path | each connection is relayed to the host socket |

`overlay` is for build trees and checkouts: reads come from the host, every write lands
in guest memory and never touches the host tree. Add `persist` to keep those writes on
disk instead. A read-only share (`ro`, `overlay`) takes `immutable` when the host will not
change the tree while the service runs: the guest then keeps what it read for its whole
life, so a pass over the tree (`git status`, a build's dependency check) asks the host once
rather than on every pass, and the share carries no extended attributes. `disk` is for data that needs real filesystem semantics (ownership, sockets,
device nodes) a shared directory cannot offer, such as a database's data directory.
A VM or service cannot start while another VM holds the `disk` volume. The lock lasts
until that VM exits. On SMB or filesystems without locks, `vk` warns and allows startup.
`socket` forwards a host service's unix socket and is implied when the host path is one — for
example, `/var/run/docker.sock:/var/run/docker.sock` lets the guest drive the host's Docker.
Only bytes cross over vsock, so the guest never learns the host path, but it receives
everything the socket grants: a Docker socket is host-root-equivalent, so grant it
deliberately. Shares take `,optional` to skip a bind whose source is absent; `size=` (`10G`,
`512M`) sets a new disk's capacity and is ignored once it exists. Like a new Docker volume,
an empty disk inherits the files, owner and mode of the image directory it covers.

On directory binds and `--workdir`, a non-root run user (`user:`, else the image's
`USER`, e.g. `USER 1000`) sees the host user's files as its own and creates files as
the user running `vk`. This applies to services and `vk run` when `vk` cannot switch
ids. With both `CAP_SETUID` and `CAP_SETGID` (normally as root), `vk` creates files
as each guest user, as Docker does.

`vk` looks up names and primary groups in the image's `/etc/passwd` and `/etc/group`.
Use a numeric `uid:gid` with `--ram` or `--boot-disk` to skip the lookup. If the
lookup fails, `vk` warns and still maps a numeric uid. Without a group map, the
guest may be unable to create files.

Set `persist_root` when the whole root must persist — an appliance whose state is not
confined to a few directories:

```yaml
services:
  appliance:
    build: ./appliance
    x-virtkit:
      persist_root: true                       # / survives restart and down/up
    volumes:
      - ./config:/etc/appliance:ro
  database:
    image: postgres:17
    volumes:
      - ./pgdata.qcow2:/var/lib/postgresql:disk,size=20G
  builder:
    image: local/builder
    volumes:
      - ./src:/workspace:overlay                # scratch: reads from the host, writes in RAM
      - ./cache:/root/.cache:overlay,persist    # keeps its writes across restarts
```

Persistent state — a `persist_root` root, an `overlay,persist` layer — survives an in-guest
reboot, `vk-agent service down`/`up`, and stopping and restarting the run. `vk dev`,
`vk run` with `--name` or `--state-dir`, and detached runs with a primary VM keep it in
the run's state directory. By default this is outside the workspace and the guest's view.
Other runs, including [compose up](#running-the-fleet) with `--detach` alone, reuse
`.virtkit/` beside the compose file. Add it to `.gitignore`. `vk delete` leaves this data
in place. Either way it is reset when what it
was built on changes: a new image rebuilds a persistent root from scratch, and a new image
or a changed host tree discards a persistent overlay's writes. A second run fails to start
if another guest holds the lock on that root or overlay. If locking is unavailable, `vk`
warns and continues. A `disk` volume persists
unconditionally; delete its file to start over. All of this applies alike to a service
booted with `--primary` and to its siblings; ad-hoc `-v` binds on `vk run` accept every
mode but `overlay,persist`, which has no compose file to keep its state beside.

<a id="named-volumes"></a>
**Named volumes.** Declare a volume under top-level `volumes:` and mount it as
`name:guest[:rw]`. Each volume is a `disk` with an ext4 filesystem in a sparse qcow2.
Only one guest can mount it at a time, always read-write. At mount time, vk copies the
image directory's contents into the volume only if it's empty, ignoring an empty `lost+found`.

```yaml
services:
  db:
    image: postgres:17
    volumes:
      - pgdata:/var/lib/postgresql
      - media:/srv/media
volumes:
  pgdata:
    x-virtkit: { size: 20G }   # a new volume's capacity (default 64G)
  media:
    external: true             # the host's volume "media", which must exist
```

A plain entry (`pgdata:` or `pgdata: {}`) belongs to the project. Each run with its own
state directory keeps separate `volumes/<name>.qcow2` files there. Other runs share
`.virtkit/volumes/` beside the compose file. `vk start` reuses these disks. `vk delete`
removes them only when it removes their state directory. Named volumes survive image
changes, unlike persistent roots and overlays.

Use `name: NAME` to share a host volume across runs and projects. The first mount creates
it. With `external: true`, the host volume must already exist under `name:` or, if omitted,
the volume key. To create it, mount it with `name:` and no `external` first.

vk keeps host volumes in `$XDG_DATA_HOME/virtkit/volumes/` (`~/.local/share/virtkit/volumes/`)
regardless of `state_dir` and never removes them. A run cannot mount the same named
volume in two services. Across projects, a guest's lock blocks a second boot until
the first VM exits. On SMB or filesystems without locks, vk can only warn.
The GitLab executor rejects named volumes and binds. vk rejects Docker's `driver`,
`driver_opts` and `labels`.

#### Running the fleet

`vk run --compose FILE` with an image or `-f` boots that as the primary VM and the services
beside it, torn down when the run exits. `--primary NAME` boots a compose service as the
primary instead — `docker compose run` semantics: its image is the rootfs, its config the
command's environment, with no trailing command its entrypoint and command run, and only
its `depends_on` chain boots alongside. With neither, `--compose` alone is compose up: the
services only, held until Ctrl-C. Give the project a name with `--name`. With `--detach` or
`--state-dir`, the name defaults to the compose file's directory (its parent if hidden).
With neither `--name` nor `--state-dir`, a detached project shares its
[persistent state](#volumes-and-persistent-state) with its foreground runs.
`vk list` shows the project as `NAME` and its services as `NAME/SERVICE`. `vk stop NAME`
stops all services. `vk start NAME` replays `run.json`. Use `vk start`, `stop` or `restart`
with `NAME/SERVICE` for one service. Stopping it leaves the others running. Starting it
while the project is down starts the project first.

The project has no VM of its own. `vk exec` and `vk logs` on `NAME` ask for a service.
`vk atop` cannot record compose services. `vk reboot NAME` suggests `vk restart NAME/SERVICE`.

Inside the primary guest, `/run/vk/services/<name>/{state,ctl,log}` exposes service
state, control, and logs through ordinary files. `vk-agent service up|down|reboot|status`
(or `vk service`, with a `vk` in the guest) is the corresponding command interface: `up`
starts a declared (or profiled-down) service, building it on first use, and returns once it
answers; `down` powers it off; `reboot` restarts its guest in place on the same disks;
`status` reports one or all.

`vk-agent exec --service NAME -- CMD` runs a command in one of them, with the host `vk
exec`'s flags. The primary needs no `vk` for either: its agent, `/run/vk/bin/vk-agent`
(whose directory goes last on the `PATH`, behind the image's own commands), asks the service
manager for `service`, and passes `exec --service` to the host over the primary's host
command channel. The host runs that one form, into this run's services, and nothing else.
The agent says why when the VM has no service exec. A full `vk` in the guest — the image's
own, or one mounted there — keeps `vk exec --service` for the VMs it runs itself.
`--no-service-exec` turns service exec off.
With `--host-exec-wrapper` the channel serves both: a request named `vk` goes to service
exec, every other to the wrapper. `--host-exec` without a wrapper replaces this restricted
channel with the whole channel. While service exec is on, with or without a wrapper, the
run's `--state-dir` must be out of the guest's reach: not in a read-write volume nor under
`--workdir`. None of the entries vk keeps in it — the services' directories, the root
image, the run's sockets and logs, `vk dev`'s control files — may be shared writable or
back a `disk` or `socket` volume. No path vk follows there — the state dir's own, a share's,
a volume's — may pass through a name below a writable share, which the guest could repoint.

`vk run --ssh` enables SSH access for development VMs, including VS Code Remote-SSH
workflows. In a CI fleet a service's `environment:` may also carry its own egress allowlist
— see [Per-service egress](docs/gitlab-ci.md#per-service-egress).

### Develop in a project environment

`vk dev` boots a project's development environment from `.virtkit/config.toml`.
The same configuration drives the shell, editor, services, hooks and host integration.

```sh
vk dev init                         # write a first config from devcontainer.json, a compose file,
                                    # a Dockerfile or a stock image; validate an existing one
vk dev shell                        # boot if needed, then a login shell as the config's user
vk dev exec -- cargo test           # a command in the environment, exit status reproduced
vk dev code                         # VS Code over Remote-SSH, extensions and settings reconciled
vk dev up runner                    # a profiled compose service, built on first use
vk dev endpoints                    # the stable host addresses its ports are published on
vk dev task pre-commit -- "$@"      # a project command under its declared execution policy
vk dev status                       # what is running and whether its configuration matches
vk dev plan                         # inspect the resolved configuration without running it
vk dev doctor                       # check the host and configuration requirements
vk dev refresh                      # rebuild and restart into the current config
vk dev stop                         # or `down`; `vk dev stop db redis` stops two services
vk dev start                        # boot again without building images
vk dev reset --dry-run              # preview local boot-image cleanup; --storage selects data
vk dev list                         # this workspace's environments; --all for host-wide state
vk clean --stale                    # review/remove stale state host-wide; asks on a terminal
vk dev delete                       # remove this workspace's environment; asks first
```

Configuration, local overrides, compose services, endpoints, persistent storage, editor
setup, lifecycle hooks and isolated tasks are covered in the
[project development guide](docs/dev.md). It includes a complete workflow and a
service layout with on-demand test appliances.

### Manage VMs

Dev environments get a stable **name** from their workspace directory, with `-ENV` appended
for environments other than `dev`. `vk run --name` requests an exact name. Without it,
`--state-dir` or `--detach` derives a name from what the run boots. If the automatic name
`app` is taken, `vk` tries `app-2`, `app-3`, and so on. A detached run prints its name.
`vk rename REF NEW` changes a name.

A foreground run without `--name` or `--state-dir` stays unnamed and is forgotten on exit.
Of these runs, only bundle VMs appear in `vk list` while running.
The same naming rules apply to `--compose` without an image, `-f` or `--primary`. Its row
represents the project, which has no VM of its own. Without `--state-dir`, a named run gets
a directory under `$XDG_STATE_HOME/virtkit/run`. At startup, once the run is ready, `vk`
saves its arguments there in an owner-only `run.json`. `vk start NAME` replays the run in
the background unless it used `-t` or `--shell`. `vk gc` removes a `-f` run's root
image after `[gc] run_image_idle_days` days of inactivity (14 by default). The next `-f`
run in that directory rebuilds it.

If a run dies before its name is committed, a later name claim may remove its directory
directly under `$XDG_STATE_HOME/virtkit/run`, whoever created it. The directory must be
empty or contain only the `.virtkit-made` allocation marker.

```sh
vk run --name app --detach --ssh -f Dockerfile --target dev
vk list
```

```
NAME        STATUS   PID    MEM       ON_DISK  CREATED_BY  WORKSPACE
app         running  41230  1.2G/8G   1.3G     vk-0.118.0  ~/app
shop        running  41877  5.9G/16G  10.5G    vk-0.118.0  ~/shop
shop/db     running  41950  610M/1G   4.5G     vk-0.118.0  ~/shop
shop/redis  stopped  -      -         80M      vk-0.118.0  ~/shop
scratch     stopped  -      -         2.0G     -           ~/tmp
```

`vk list` groups rows by WORKSPACE. Each primary is followed by its compose services in name
order. A service gets a row when its manager reports it active or its console log records
an earlier start. A dev environment's project is its workspace. A run uses `--workspace`,
then `--workdir`, then its launch directory. A declared service that never started has no
row; `vk start VM/SERVICE` still starts it. A stopped VM stays listed if it has no saved
registration. Its image and service list come from that registration when available.

Use the primary's NAME to select the VM. A dev environment without a stable name uses its
state directory's name. An unnamed running `vk run` uses its pid. `vk list`, `start`, `stop`,
`restart`, `delete`, `exec`, `cp`, `logs`, `ping`, `publish`, `console` and `vnc` also accept
`NAME/SERVICE`.

`vk list app virtkit` lists either name. A name pattern containing `*`, `?` or `[` is a glob, as in
`vk list 'app*'`. You can also use `--name`, `--glob`, pids or directories. A primary's name
includes its services. Other filters narrow the selection.

`--state` accepts one or more states. `--running` selects `running`, `--stopped` selects
`stopped,never-booted`, and `--active` selects `running,starting,stopping`. A never-booted
dev state directory has no recorded boot. Each service matches its own state. An unknown
service state shows `-` and matches no state filter. Use
`--kind dev|run|service` for one kind, `--service runner,db` for those service rows, and
`--workspace DIR` for one project. Add `-r` to include projects below DIR.

For a primary with a persistent state directory, STATUS shows `starting` during pull,
build or boot before registration. A recorded whole-VM stop shows `stopping`. If the
stop times out or is interrupted while the run is alive, the table shows `stopping!`.
Without `--json` or `--field`, vk prints recovery advice on stderr. Use the JSON
`attention` key or `--field attention` to read it in scripts.

A `*` marks a row derived from stale VM records (`stale_record` in JSON).
Listing leaves the records untouched. `vk start`, `stop`, `restart` and `delete`
attempt to clear stale run records for their target. `vk stop --tidy` checks all VMs.
An unnamed dev environment uses its directory name until a boot or `vk stop --tidy`
claims a stable name. `--problems` selects rows with either mark.

In the table, a running primary's MEM shows the resident memory of its process tree over the recorded
boot size (`--mem`). The tree includes the guest, its service VMs, the switch and forwards.
Proportional usage counts shared pages once. When it is unavailable, resident usage can
count shared pages more than once. An unknown half shows `-`. The whole cell shows `-`
when both halves are unknown and on stopped rows. A running service shows its own VM's
memory use over its boot size. The primary's usage already includes that service.

ON_DISK counts allocated blocks under the VM's state directory. Each service row shows
its share of the primary's total. `--no-sizes` skips the directory walk. CREATED_BY shows
the version of `vk` that started the VM. Services inherit their primary's version. A run
without a recorded version shows `-`.

The default columns are NAME, STATUS, PID, MEM, ON_DISK, CREATED_BY and WORKSPACE. The
first six are also the defaults for `vk dev list`. Use `--columns name,mem,on_disk` to
select columns in order, `--columns +last_boot,+image` to add to the defaults, or
`--columns all` for every available column. LAST_BOOT shows the time since boot (uptime
for a running VM). Other columns are KIND, ENV, IMAGE (Dockerfile and target stage, compose
primary or image ref), IP, PUBLISHED, EXEC_ADDRESS and, with `--stale`, STALE.
`--published` adds the host ports held by `vk publish ensure` to the row of the VM that
dials the target. PUBLISHED shows `listen->to` with `@NAME` for a service and
`(unconfirmed)` when liveness is unknown. The table abbreviates `$HOME` to `~`.
`--wide` (`-w`) adds EXEC_ADDRESS and shows full paths in WORKSPACE. `--wide`, `--published`
and `--columns` conflict with `--detail`, `--json` and `--field`.

**Naming a VM.** `vk list` accepts references to VMs in any listed state. `vk atop` also accepts recorded jobs.

| REF | Means |
|---|---|
| `app`, `shop/db`, `41877/db` | a VM name from `vk list`, or a compose service selected by `NAME/SERVICE` or `PID/SERVICE` with `list`, `start`, `stop`, `restart`, `exec`, `cp`, `logs`, `ping`, `publish`, `console` or `vnc`. To delete a service, stop its VM and use `NAME/SERVICE`. |
| `41877` | the pid of a running VM's `vk run`. `vk atop` looks up the recorded job only if no running VM matches a directory named `41877`. |
| `.`, `./x`, `../x`, `/abs`, `~/x` | a project or state directory, matched exactly. `list`, `stop`, `reboot`, `pause` and `resume` also match projects below it with `--recursive` (`-r`). |
| (none) | the current directory where the command accepts a default target. `-r` includes projects below it. `vk list` alone lists every VM `vk` knows. |

A bare word is a name: write `./app` for a directory called `app`. A dev environment's state
dir name (`app-3f9c0d1e2a4b5c6d`) still works.

```sh
vk start app                  # a stopped run again, from its run.json
vk start shop/redis           # a compose service, booting its VM first if stopped
vk stop shop                  # that VM alone, and what it publishes
vk stop shop/redis            # one compose service
vk stop app shop --timeout 60 # both at once, 60 s in all
vk stop --force app           # SIGTERM for 5 s, then kill its VMMs
vk restart app
vk delete scratch             # prompts on a terminal before deleting
vk delete -n scratch shop/db  # only list what would go
vk rename app web
vk reset shop --storage       # remove the stopped environment's persistent data
vk clean                      # pick what goes from a table of VMs and caches
vk clean --regenerable --older-than 7d --yes  # delete recreatable runs idle for a week
```

To boot a stopped dev environment, `vk start` runs `vk dev start` with its recorded
workspace, environment and config. With `--build`, it runs `vk dev up`. For a run,
it replays `run.json` in its original working directory with `--detach`. Runs recorded
with `-t` or `--shell` need a terminal. Start those with `vk run`. `vk start` and
`vk restart` build missing images only with `--build`. Without it, they exit 3 if a
build is needed and no target failed for another reason.

`vk start NAME/SERVICE` boots a stopped primary VM, then prints its service manager's
reply. `vk stop NAME/SERVICE` stops one service. `vk stop NAME` stops the named VM and its
published endpoints. An explicit reference to a stopped VM exits 1 with `vk stop`.
`vk stop REF…` resolves all references and signals every selected VM before waiting.
The targets share one timeout (210 seconds by default, unlimited with `--timeout 0`).
If time runs out, vk reports unconfirmed stops and exits 1. Shutdowns in progress continue.
`--force` sends SIGTERM to each VM's `vk run` once a second for 5 seconds before sending
SIGKILL to its VMMs. `--kill` sends SIGKILL to the VMMs immediately. This cuts guest power
and loses unwritten data. After the whole batch, surviving runs get 5 seconds to finish
cleanup before SIGKILL. Both options require whole-VM targets.
If a primary is already starting, `vk start` reports that and returns successfully.
`stop`, `restart`, `delete` and service starts refuse it until it registers.

`vk stop --tidy` repairs stale records across all VMs. On a terminal, it asks before using
`--kill` on a run whose stop timed out or was interrupted. It exits 1 if an overdue stop
remains or it reports a repair error. It skips dev directories without a valid `dev.json`
when assigning names. `--tidy` takes no REF or other stop option.

`vk restart` resolves each reference once. Before stopping a primary, it checks the dev
workspace and recorded config, or the run recipe, working directory and any recorded
`--config`. If the primary is already down, `vk restart` starts it.

`vk delete` (aliases `rm`, `remove`) removes run directories directly under `run/`
and dev environments directly under `dev/`, even if they never finished booting. Both
bases are under `$XDG_STATE_HOME/virtkit` (default `~/.local/state/virtkit`). If a dev
directory also holds a run recipe, or the directory is elsewhere (for example, a
`vk run --state-dir` of your own), `vk delete` removes only its name, `run.json` and
`.virtkit-last.json`.

For a running VM, `--force` stops it first. To delete a declared service's `svc-<name>/`,
stop its VM first, even with `--force`, then use `vk delete NAME/SERVICE`.
By default, `vk delete` lists the planned removals and asks for confirmation on a terminal.
Without a terminal, pass `-y`/`--yes` or `-f`/`--force`. Use `-n`/`--dry-run` to preview.
An unresolved REF or a busy VM prevents all removals. A failure during removal can leave
some targets deleted.

`vk reset REF` removes a stopped dev environment's boot images by default. Use
`--storage` for persistent data or `--all` for both. `vk ls` is an alias for `vk list`.

`vk clean` lists every VM `vk delete` would remove whole, largest first: what its state
takes on disk, what `vk reset` would free of it, how long since a run last held it and
whether its workspace is gone. Below them is what `vk gc --all-unused` would reclaim.
Stopped and never-booted VMs are numbered unless a run below holds them, which reads
`in use below`; the others are listed without one. Enter your selection on one line.
Use `1-3` to delete three VMs, `2 r` to reset only VM 2's boot images and `c` to collect
unused caches. Each `d` or `r` applies to rows since the last `d`, `r` or `c`. Both `c` and
the end of the line mark pending rows for deletion. For example, `1,3 c 2 r` deletes
1 and 3, collects caches and resets VM 2's boot images. Press Enter to review the names
and total space to reclaim before confirming.

The table also lists `vk run --state-dir` runs that `vk delete` only forgets. To get a
number, the run must be at rest and its directory must contain a recipe and only
recognized run files. vk checks names and types, including logs, sockets, qcow2 overlays
and registry records, even under `svc-<name>/`, `bin/` and `atop/`. You must own every
entry, and regular files must have a single link. Compose `persist` backings, TPM state,
`vk publish` output or an unexpected file such as a script's lock file keep the entire
directory. The `kept:` status identifies the entry or gives the reason.

Deletion removes the name and directory, including all disk changes. For a UEFI bundle,
the review warns that the machine's disks and identity will be lost. This includes its
`disk<N>.qcow2` overlays and UEFI variables. Rerun the original command to start fresh.

Use Left, Right, Home and End to move, Delete to remove a character and Ctrl-U to clear
the line. You can edit a rejected selection in place. With `TERM=dumb`, the terminal
reads the line directly and you must retype a rejected selection.

An empty selection or `q` exits with status 0. Only `y`, `Y` or `yes` confirms. Other
answers exit with status 1. In the editor, Escape leaves either prompt, as does Ctrl-D
on an empty line. This exits 0 at selection and 1 at confirmation. On a nonempty line,
Ctrl-D deletes the character under the cursor. Ctrl-C exits 130 at either prompt.

A terminal is required. `-n`/`--dry-run` stops after review. `vk clean --stale` skips the
table and selects stopped dev environments whose workspace is gone or that have no record
of a boot, such as a throwaway task's leftovers. Scripts can use `--yes` to remove them
without prompting.

`vk clean --regenerable` skips the table and selects runs at rest that the original
command can recreate. It checks both directories vk created and those you chose with
`--state-dir`. It keeps dev environments and UEFI bundles' machines. `--older-than 7d`
requires at least a week of recorded idle time, so it skips never-booted runs with no
activity record. Like `--stale`, it previews the selection and asks for confirmation by
default. Use `--yes` to run it from a timer.

`vk list` defaults to the table even for one match. With `--detail` (`-d`), each primary
gets a record. A service gets its own record when its primary is absent, as in
`vk list --detail shop/db`. Each record starts with NAME, KIND and STATUS. ATTENTION
and STALE_RECORD explain the table's `!` and `*` marks. ON_DISK, CREATED_BY and ENV
follow. Primary records also include LAST_BOOT.

A running primary's record shows boot settings, current memory usage and every declared
compose service with its state, LAN address and exec address. Each published port shows
its name, `listen->to` (`@NAME` for a service) and publisher pid. `(unconfirmed)` marks
the pid in the record and the address in the table. A primary without a registered run
shows its image, workspace, state directory, memory size and previously started services.
Detail records use full paths. `--detail` conflicts with `--wide`, `--json` and `--field`.

```sh
vk list --detail shop        # one VM, in full
vk list 41877                # one VM, by pid
vk list -r ~/work            # every VM under a tree
vk list --stopped            # stopped VMs and environments that never booted
```

```
NAME          shop
KIND          dev
STATUS        running
ATTENTION     -
STALE_RECORD  no
ON_DISK       10.5G
CREATED_BY    vk-0.118.0
ENV           dev
IMAGE         devcontainer
PID           41877
LAST_BOOT     35m (since 2026/09/04 08:12:03 UTC)
WORKSPACE     /home/me/shop
STATE_DIR     /home/me/.local/state/virtkit/dev/shop-3f586d79eb02d9d9
EXEC_ADDRESS  vsock-auto:///home/me/.local/state/virtkit/dev/shop-3f586d79eb02d9d9/vsock.sock:4444
SSH           127.0.0.1:2222
IP            10.0.0.2
VMM           libkrun (pid 41902)
CPUS          4
MEM           16G
MEM_USED      5.9G
NESTED        no
ATOP_LOG      -
SERVICES      db     running  10.0.0.3  vsock-auto:///home/me/.local/state/virtkit/dev/shop-3f586d79eb02d9d9/svc-db/vsock.sock:4444
              redis  stopped  10.0.0.4  vsock-auto:///home/me/.local/state/virtkit/dev/shop-3f586d79eb02d9d9/svc-redis/vsock.sock:4444
PUBLISHED     pg  127.0.0.1:5432->127.0.0.1:5432@db  pid 42011
```

`--json` returns an array with one object per row. Its keys are `name`, `kind`, `status`,
`parent` (the primary's name for a service, `null` for a primary), `pid`, `uptime_secs`,
`mem_used_bytes`, `mem`, `image`, `project`, `environment`, `state_dir`, `exec_addr`,
`ssh_addr`, `ip`, `published` (an array of `listen->to` strings) and, when known,
`disk_bytes` (allocated bytes, left out with `--no-sizes`), `created_by` and
`last_boot_secs`. A path that is not
UTF-8 is encoded as `{"bytes": [...]}`. An overdue whole-VM stop adds `attention` with
recovery advice. An explicit `--field attention` returns `null` when no advice applies.
Plain JSON omits `stale_record` when false. Selecting it with `--field` returns `false`.

Repeat `--field` to print tab-separated values in flag order, one line per row. With
`--json`, each object contains only the requested fields. A dotted path such as
`published.0` selects a nested value. A missing nested value reads `null`. An unknown
top-level key is an error when a row is selected.

```sh
vk list app --field pid                 # the pid of a VM
vk list shop/db --field ip              # a service's address on the run's LAN
vk list --stopped --field name          # stopped and never-booted VM names
vk list --running --kind service --field name   # the services to pass to vk exec
vk list --json | jq '.[] | select(.image == "ci")'
```

`--stale` checks whether a fresh run would rebuild the running primary's image or a
`build:` service's image after a change to a Dockerfile, build context or base image. It
can resolve base image digests over the network. The table and detail records show
STALE. Both use `yes`, `no` or `-` for unknown. An image-only workload
without a build recipe has unknown freshness. JSON adds `stale` to every row, with `null`
for unknown results and for all service and stopped rows.

### Isolate GitLab jobs

The GitLab custom executor creates a fresh microVM for each job and destroys it during
cleanup. Job images from `.gitlab-ci.yml` are converted on demand. A repository can also
use `image: dockerfile:…` to build its job image directly from a checked-in Dockerfile.

The executor supports concurrent jobs, service VMs, per-phase egress policy, resource
accounting, and optional host-load throttling through `vk-runnerctl`. Configuration and
the security model are covered in the [GitLab CI guide](docs/gitlab-ci.md).

### Build appliances

`vk build --disk` lets a Dockerfile stage partition and install a bootloader into a
caller-owned raw disk. That disk can then be packaged natively, without `qemu-img`,
`ovftool`, or `xorriso` on the host:

```sh
vk export vmdk disk.raw appliance.vmdk
vk export ova disk.raw appliance.ova
vk export iso staged-root installer.iso \
  --bios-boot boot/grub/eltorito.img \
  --efi-boot boot/grub/efi.img \
  --hybrid-mbr isohdpfx.bin
```

VMDK output uses VMware's streamOptimized format; OVA output is ready for ESXi/vCenter
import. ISO output can include BIOS and UEFI boot images, plus an optional hybrid MBR for
USB media. See the [appliance guide](docs/appliance.md) for the expected disk and
staged-tree layouts.

### Windows guests

`vk` also boots Windows guests, through UEFI or a paravirtual BIOS, natively in its own
VMM; running one needs only KVM on the host. The first build also needs network access (a Linux helper VM prepares the
install medium) and about 15 GB of cache. [`examples/windows`](examples/windows) builds whole labs this way (IIS, Active
Directory, two forests with a trust, a Windows 11 workstation, an RDP session).

**Build an image.** A Dockerfile stage starting `FROM winiso:` installs Windows unattended
from Microsoft's ISO. Each later step becomes a cached qcow2 layer through the guest's
qemu-ga:

```dockerfile
# vk: cpus=4 mem=4G disk=60G
FROM winiso:ws2025.iso@sha256:<digest> --edition="Windows Server 2025 Standard Evaluation" \
    --drivers=virtio-win.iso@sha256:<digest> AS base
SHELL ["powershell", "-NoProfile", "-Command"]
RUN Install-WindowsFeature Web-Server
COPY index.html C:/inetpub/wwwroot/index.html
COPY boot.ps1 C:/vk/
CMD & C:\vk\boot.ps1; exit $LASTEXITCODE
```

```sh
vk build -f Dockerfile --out ./web-out    # a bundle: vm.json, disks, admin-password
```

- Pin local ISOs and HTTP(S) URLs by digest. `--drivers` points to virtio-win's ISO
  (drivers and qemu-ga). `--edition` selects the image and drivers. Without it, Setup uses the ISO's
  first image. For Windows Server 2012 and 2012 R2, specify `--edition` and use the
  recommended virtio-win 0.1.208
  ([details](docs/windows.md#windows-before-server-2016)). Windows Server 2008 R2 boots
  through a paravirtual BIOS and needs a second drivers ISO, `--serial-rng-drivers`
  ([details](docs/windows.md#windows-server-2008-r2)). Windows Server 2003 support is
  partial and needs `--product-key` and virtio-win 0.1.141
  ([details](docs/windows.md#windows-server-2003-partial)). For Windows 11, `--edition` must
  name a Windows 11 edition: otherwise it installs as a server would and Setup stops at its
  TPM check. The install medium determines the [Windows language](docs/windows.md#languages).
  Retail and volume media work too. vk converts `install.esd` to `install.wim` when needed.
  If Setup requires a key, pass `--product-key=<key>`. A KMS client setup key for the edition
  lets you install without activating. Windows retains the key in every derived layer and
  bundle. The install takes about 20 minutes (70 for Windows 11). vk caches the install and
  every later step. A build cache registry server lets hosts
  [share both](docs/windows.md#sharing-builds-between-hosts),
  and `vk registry put` keeps the ISOs there for hosts that lack them.
- `# vk:` directives: `disk=<size>` sizes the install (default 40G), `generalize=on` ends
  the stage with sysprep (each copy gets its own name and SID), `activate=online` starts
  the stage by activating Windows online, `firmware=uefi-secboot` enrolls Microsoft's Secure
  Boot keys, `tpm=on` gives each machine a TPM 2.0, and `cpus`/`mem` size the build's guests
  and the bundle's machine.
- `RUN` has no network unless it says `--network=default`, and then reaches what
  `--build-allow-ip`/`--build-allow-name` allow (everything without them; `--build-net none`
  refuses it). Under an allowlist Windows' own connectivity check fails, so it reports no
  Internet, and a downloader that asks it first (BITS, winget) may refuse to run unless the
  allowlist lets that check through. Exit code 3010 or 1641 restarts Windows
  (`--reboot=auto|always|never`). Steps run as SYSTEM. `ENV`, `WORKDIR`, `SHELL` and
  `COPY` apply; `USER`, `ARG`, `ADD`, `ONBUILD`, `ENTRYPOINT`, `COPY --from` and `$VAR`
  substitution in `ENV`, `WORKDIR` or `COPY` are refused. Without `# escape=`, an unquoted
  `\` in those instructions is refused unless it escapes a quote, `$`, whitespace or another
  `\`. Otherwise it would disappear from the path. This check runs after JSON `COPY` decoding,
  so `"C:\\b"` also fails. Write `/` or start the file with ``# escape=` `` and use `` ` ``
  for line continuations.
- `CMD` is the image's provisioning command, run at each compose service start.
- Another Windows Dockerfile can start `FROM ./web-out`, on the build cache that made it.

**Evaluation media.** Microsoft's evaluation terms: Server evaluations must be activated
online within 10 days and then run 180 days from activation; Windows 11 Enterprise
evaluation 90 days. Evaluation media is for evaluation only: see Microsoft's terms before
sharing images built from it.

- A generalized image (`generalize=on`) starts a new 10-day grace on each machine, so each
  must activate online within 10 days of its start (e.g. `slmgr /ato` in its `CMD`, with a
  network), or Windows shuts down periodically.
- An image that is not generalized carries its build's licensing: activated online during
  its build, a Server evaluation runs for 180 days from activation on every machine started
  from it. Put `# vk: activate=online` on the `FROM winiso:` stage or the first stage after
  it to activate before the stage's first instruction. Windows can also activate during a
  networked step. If an earlier step or base image already activated the evaluation, its
  clock keeps running. The build warns when it detects that earlier activation.

  Windows may already be activating when the stage starts. The build retries that error
  for five minutes and other caught errors for one minute. `--build-net none` forbids
  online activation. With `--build-allow-ip` or `--build-allow-name`, allow access to
  Microsoft's activation servers. `generalize=on` conflicts with `activate=online` in the
  same stage. Generalizing an activated image in a later stage discards its activation.

  Builds reuse the activation for up to 30 days, then activate from the same parent and
  rebuild subsequent layers. Hosts sharing a build cache can reuse one host's renewal.
  If renewal fails, the build warns and uses the newest cached activation from the previous
  two periods, if available. Otherwise the build fails with the reason.

  `vk build` records when the evaluation or activation grace expires. `vk build`, `vk run`,
  compose services and stages built `FROM` the bundle warn with less than 30 days left on
  an evaluation or less than 3 days left to activate.
- `vk build --reinstall` installs each `FROM winiso:` stage again under new cache keys and
  rebuilds every step on it. The old install and its layers stay cached (tens of GB).
  Outside CI, bundles built on those layers keep working until you rebuild the bundles.
  A CI host removes the old install and its layers once no build or job has used them for
  `[executor] windows_cache_idle_secs` (7 days by default). A fleet node can remove them
  sooner when the cache disk has less free space than `[gc] min_free`. A bundle holds no
  references to its layers after the build ends. If a layer is removed, the bundle stops
  booting. Outside CI, nothing removes the layers automatically. Once no bundle
  uses the Windows build cache, emptying `~/.cache/virtkit/windows`
  (`$XDG_CACHE_HOME/virtkit/windows` when that is set) frees it all, and the next build
  installs from the ISO again.

**Run it.** `vk run ./web-out` boots the bundle on fresh copy-on-write overlays (`--net`
for a DHCP lease, `--tap` for [a host network](#guest-size-init-kernel-and-nics), `--cpus`/`--mem` to
resize, `--state-dir` to keep its disks); `vk list`
shows it. In a compose file, `image: ./web-out` makes a Windows service on the run's LAN,
at the address its name resolves to:

- each start is a new machine; it is up once its provisioning (`command:`, else the image's
  `CMD`) has run as SYSTEM, with `VK_HOSTNAME`, `VK_IP`, `VK_PREFIX` and `VK_GATEWAY` set
  ahead of its `environment:`; exit code 3010 or 1641 restarts Windows and runs it again;
- `secrets:` land in `C:\ProgramData\Docker\secrets\<target>`, readable by SYSTEM and
  administrators only;
- `healthcheck:` runs through qemu-ga, so `depends_on` conditions work across Windows and
  Linux services, and services start side by side as their dependencies allow.

**Machines in compose.** By default, each start creates a fresh VM from the bundle's disks
or resumes a snapshot. Set `x-virtkit: { persistent: true }` to keep the same VM across starts,
as with `vk run ./bundle --state-dir DIR`. The old spelling `machine: true` still works.
vk reuses the overlays in `svc-<name>/` or the persistent bundle's own disks, along with the
VM's UEFI variables, TPM state and identity. vk skips provisioning and treats the service as
up as soon as its VMM starts.

A machine accepts `cpus`, `mem`, `reclaim`, `usb`, [`display`, `cdroms`, `boot`](#windows-guests),
`depends_on`, `profiles` and these settings.

- `tap` makes the switch port a second NIC with a lease but no route. In Windows, vk sets
  a static `ip:` and adds the other services' names to the hosts file. If qemu-ga cannot
  identify the OS, vk still tries Windows setup for a static `ip:` but skips it for DHCP.
  On other systems, set the address in the guest. [`FROM iso:`](#linux-systems-installed-from-their-iso)
  guests reject both `ip:` and `vk run --tap-ip`.
- `hostname` names the machine on the run's LAN without changing the guest's hostname.
- `healthcheck` runs through qemu-ga. Outside Windows, use the exec form (`["CMD", …]`).
  For [`FROM iso:`](#linux-systems-installed-from-their-iso) guests, vk-agent runs both
  shell and exec health checks.

Machines such as a Windows desktop or the Home Assistant OS appliance below accept no
`command`, `environment`, `env_file`, `secrets` or `volumes`.

```yaml
services:
  haos:
    image: ./haos                    # vm.json + disks, "persistent": true
    x-virtkit:
      persistent: true
      mem: 4G
      usb: ["10c4:ea60"]             # a Zigbee stick
      tap: { name: vknas0, mac: "02:76:6b:00:00:01" }
```

While the project runs, `vk start`, `stop` and `restart NAME/haos` control just that service.
`vk console NAME/haos` attaches to its serial console. For a VM with a [display](#windows-guests),
`vk vnc NAME/haos --listen 5901` relays VNC to a local port. If the guest runs qemu-ga, `vk exec`
runs commands as root.

Use `--name`, `--detach` or `--state-dir` to keep the machine. Resume it with `vk start NAME`.
A new `vk run --detach` starts another machine unless you reuse the same `--state-dir`.

With the project stopped, `vk delete NAME/haos` removes the service directory. `vk delete NAME`
removes the managed run directory but keeps a custom state directory outside vk's run base.
A persistent bundle keeps its own disks.

vk checks the saved machine's bundle before reusing its state. A persistent bundle can be
renamed. Leave any other where it is: the machine's disks are overlays over its path.
When switching bundles or changing `x-virtkit.persistent` in the compose file, you can discard
the saved service state. To do so, stop the run and remove `svc-<name>/`. Removing this directory
does not erase a persistent bundle's disks.
If you copied a persistent bundle or want to keep a previous service's disks, follow the error's
instructions for recording the bundle path instead.

`vk snapshot --run-dir` leaves machines running. `--from-snapshot` boots them from their
own disks. A snapshot bundle cannot be a machine.

**Reach a running guest.** `vk exec` uses qemu-ga to run commands as SYSTEM on Windows
and as root on Linux. On Linux, up to 4 MiB of output wait in the guest, less
after short writes, then the command blocks until `vk exec` reads on. If `vk exec` is killed, it
may block for good. With `--background`, the output goes to a file on the guest's `/run`, without
a limit.
For `FROM iso:` guests, `vk exec` uses vk-agent.

```sh
vk exec ./run -- ipconfig                       # a vk run --state-dir ./run of a bundle
vk cp setup.ps1 :C:/vk/setup.ps1 --target ./run
vk cp app.conf :/etc/app.conf --target ./lab --service web   # a Linux guest running vk-agent
vk exec ./lab --service dc -- nltest /dsgetdc:corp.lab   # a compose run's --state-dir
vk cp --target ./lab --service dc :C:/Windows/debug/dcpromo.log .
vk console ./run                                # the serial console (SAC), when qemu-ga is down
vk vnc ./run --listen 5901                      # then connect a VNC client to 127.0.0.1:5901
vk pause ./run && vk resume ./run               # freeze and thaw a vk run of a bundle
```

**Snapshots.** `vk snapshot <pid|dir> --out <dir>` saves a running bundle's memory, device
state and disks, then ends it. `vk run <dir>` resumes it as often as wanted.
`vk snapshot --run-dir <state-dir> --out <dir>` does the same for every Windows service of
a compose run except machines. `vk run --compose … --from-snapshot <dir>` resumes the saved
services without provisioning (the AD lab in 8 s). Each needs its original address, tap,
vCPUs and memory. Kerberos may fail until qemu-ga sets the restored guest's clock.
A snapshot depends on its source bundle and must be written on the run's filesystem.

With `--offline`, `vk snapshot` powers the VM off and saves its disks without its memory. This is
the only way to snapshot a Linux guest running vk-agent. The new bundle boots like its source and
keeps the `CMD`, `ENV` and `WORKDIR` a compose service uses. Any number of VMs can run it, all with
the guest's identity (host keys, machine id). It depends on the source bundle and must be on the
run's filesystem. A Dockerfile cannot start `FROM` it. VMs with a TPM are refused.

The disks move out of the run: the next run with the same `--state-dir` starts again from the
source bundle. If the guest does not power off by itself or the host fails to write a disk, there
is no snapshot. The error says whether the disks are still in the run directory or `--out` is kept
because it may hold the only copy. To boot that copy, make sure the run has ended and its directory
has none of the disks, then rename `vm.json.pending` to `vm.json` in `--out`. Unless the guest had
powered off, the disks are as after a power cut.

**Persistent bundles.** With `"persistent": true` in its `vm.json`, a bundle is its machine: a
run writes the bundle's disks themselves instead of overlays, so they hold what the guest
wrote and a guest's trims (`fstrim`) give the space back to the host. A run holds each disk
locked, so no second run of the bundle starts meanwhile. Such a VM cannot be snapshotted
(`vk snapshot` refuses it). If `vm.json` sets `persistent` to `true`, the compose service must
also set `persistent: true` under `x-virtkit`. Other bundles start fresh or resume a snapshot by
default.

When a bundle becomes persistent, vk merges any saved `--state-dir` overlay into its disk
at the next start, then removes the overlay. It writes a new qcow2 or, for a raw disk,
uses a reflink where available and a copy otherwise. It syncs the merged disk before
renaming it into place. Without `persistent`, vk uses overlays over the existing disks.

**Display.** UEFI bundles start without a display by default. To enable one in compose,
set `x-virtkit.display` on the service.

```yaml
services:
  desktop:
    image: ./windows                 # a bundle directory
    x-virtkit:
      persistent: true
      display:                       # or just: display: true
        resolution: 1920x1080
        listen: 5901                 # VNC on 127.0.0.1:5901
```

vk serves VNC on `vnc.sock` in the service's run directory. The VM gets a USB keyboard, a
tablet and a bochs-display framebuffer. The UEFI firmware, the Windows Basic Display Adapter
and the Linux bochs-drm driver support this framebuffer.

The default resolution is 1280x800. You can choose a size from 640x480 to 4095x4095.
At each start, vk sets the firmware's `PlatformConfig` variable to the requested resolution.
Windows keeps the resolution the firmware sets.

With `listen`, vk also serves VNC over TCP while the VM runs. A port alone binds to
127.0.0.1. To bind to another address, use `listen: 10.0.0.5:5901`. Without `listen`, vk
opens no VNC port. **VNC has no password or encryption. Anyone who can reach the port
can control the VM.**

For `vk run ./bundle`, set `"display": true` or `"display": {"resolution": "1920x1080"}` in
`vm.json`, the VM description beside the bundle's disks. Compose services inherit this setting.
Use `x-virtkit.display` to override it or `x-virtkit.display: false` to disable the display.

`vk vnc REF --listen 5902` relays VNC to `127.0.0.1:5902` until you stop the command or the VM's
run ends. Choose a free port, even if the service already sets `listen`. Use `NAME/SERVICE` for a
compose service. To connect from another host, run
`ssh -L 5902:127.0.0.1:5902 HOST vk vnc REF --listen 5902` there and connect a VNC client to
`127.0.0.1:5902`. With `--listen ADDR:PORT`, anyone who can reach that address can control the VM.
Without `--listen`, `vk vnc` uses stdin and stdout.

Only UEFI bundles support displays. To save a VM's memory with `vk snapshot`, start the VM
without a display. For a standalone VM without a TPM or persistent disks, you can also use
`vk snapshot --offline`, which saves the disks and the UEFI variables but not the memory. A guest
reboot disconnects VNC clients. Reconnect after the reboot.

**CD images.** A UEFI or BIOS machine can attach up to two read-only ISO images and boot
from the first. To install a system on an empty disk over VNC, create a UEFI bundle and
save the compose service below in `compose.yml`.

```sh
mkdir box
qemu-img create -f qcow2 box/disk.qcow2 40G
echo '{"firmware": "uefi", "disks": ["disk.qcow2"], "persistent": true}' > box/vm.json
```

```yaml
services:
  box:
    image: ./box
    x-virtkit:
      persistent: true
      display: true
      cdroms: [./installer.iso, /isos/virtio-win.iso]   # ./installer.iso is relative to compose.yml
      boot: cdrom                                       # default: disk
```

Start the VM with `vk run --compose compose.yml --name lab --detach`. Run
`vk vnc lab/box --listen 5901` and connect a VNC client to `127.0.0.1:5901`.

With `boot: cdrom`, vk selects the first CD each time you start the service. When the guest
reboots, it can boot from disk so the installer can continue. A BIOS machine that booted
from CD loses its CD drives on guest reboot. After installation, remove `boot` and run
`vk restart lab`. Restarting only `lab/box` does not reload the compose file.

In compose, `cdroms` and `boot` require `persistent: true` to [keep the VM's disks](#windows-guests)
across starts. Otherwise the next start would discard the installation.

For `vk run ./bundle`, set `"cdroms": ["installer.iso", "/isos/virtio-win.iso"]` and
`"boot": "cdrom"` in `vm.json`. Relative paths start at the bundle directory and cannot contain
`..`. Compose settings override the corresponding settings in `vm.json`. Set `cdroms: []` to detach
both drives and boot from disk.

A memory snapshot cannot include CD drives. For a standalone VM without a TPM or persistent disks,
use `vk snapshot --offline`, which saves the disks and the UEFI variables but not the memory. The
new bundle still needs the original ISO files.

**Firmware, Secure Boot and TPM.** Released `vk` embeds edk2's CloudHv firmware; a source
build embeds `dist/CLOUDHV.fd` from `./build-firmware.sh` (`VIRTKIT_UEFI_FIRMWARE` selects
another). A bundle's `vm.json` says whether its machine has Secure Boot (`"secure_boot"`)
and a TPM (`"tpm"`). The UEFI variables are kept and checked by `vk` itself, as SMM keeps them
on a physical machine (`vk-uefi-vars`), in `uefi-vars.fd` beside the disks: PK, KEK, db and dbx
are out of the guest's reach and Windows applies Microsoft's updates to them. Secure Boot runs
without SMM, so the firmware itself is unprotected from the guest's kernel while it boots. The
TPM runs inside `vk` (`vk-tpm`, a TPM 2.0 in Rust; no swtpm), its state in `tpm-state`,
carried by snapshots; build steps run without one. [How Windows guests work](docs/windows.md)
describes the firmware, the VMM and the driver, and their known limits.

### Linux systems installed from their ISO

The installed system boots from its own disk with its own boot loader and kernel.
It requires systemd and a kernel with vsock. No preinstalled guest agent or network is needed.

```dockerfile
# vk: cpus=4 mem=4G disk=60G
FROM iso:debian.iso@sha256:<digest> \
    --kernel=/install.amd/vmlinuz --initrd=/install.amd/initrd.gz \
    --append="auto=true priority=critical" --initrd-dir=d-i
COPY setup.sh /usr/local/sbin/
RUN /usr/local/sbin/setup.sh
```

```sh
vk build -f Dockerfile --out ./box    # a bundle: vm.json, disks
vk run ./box
```

vk boots the installer's kernel directly with an empty disk (`vda`) and the unmodified ISO
attached read-only as a second disk (`vdb`). The stage supplies the distribution-specific
settings for an unattended installation.

Specify a path in the build context or an HTTP(S) URL such as
`FROM iso:https://example.org/debian.iso@sha256:<digest>`. vk looks up the ISO by
digest alone, first in the media cache, then in the build cache registry
(`vk registry put debian.iso`). If neither supplies it and `--build-net` allows
downloads, vk tries the URL. Each URL download is limited to 32 GiB.
`FROM winiso:` and its drivers also accept URLs.

- Find the `--kernel` and `--initrd` paths in the ISO's boot menu entry. For multiple
  initrds, separate the paths with commas.
- `--append` adds kernel arguments after vk's own, which send the console to `ttyS0`.
- `--initrd-dir=<dir>` adds files from the build context to the installer's initrd,
  such as Debian's `/preseed.cfg` and hooks. Files belong to root and retain their
  executable bit. Use real directory paths. Adding `lib/` replaces a `/lib` symlink
  to `usr/lib` and breaks the installer. Existing directories get mode 0755.
- `--seed=<dir>` attaches a build context directory as a third disk (`vdc`), a read-only
  ISO 9660 volume. `--seed-label` defaults to `VKSEED`. Red Hat's installer reads `/ks.cfg`
  from `OEMDRV`. Ubuntu reads its autoinstall configuration from `CIDATA`.

Configure the installer to finish in this order.

1. **Call `finish <root>`** after a successful install, with the new system mounted at
   `<root>`. `finish` fails if an ext2, ext3, ext4, Btrfs or XFS mount at or below `<root>`
   is read-only. It installs `vk-agent.service`, which starts vk-agent from a disk vk
   attaches at each boot. **In a VM, the service runs the `start` script as root from
   any disk labelled `VKAGENT`, even one attached later.** Without that disk or outside
   a VM, the service stays inactive. vk requires a success message from `finish`.
   Call `fail <reason>` to abort the build.
2. **Power off or restart.**

vk provides `/vk/finish` and `/vk/fail` in the installer's initrd and under `vk/` on the
`--seed` disk. See [`examples/iso`](examples/iso) for working Debian, AlmaLinux and Ubuntu
Server stages.

- The installer has no network. Use an ISO that holds every package it installs, not a netinst.
  After 10 minutes without console or disk progress, vk fails the build and shows the last
  console lines.
- Prefer `RUN` to installer hooks to cache changes separately. The install key covers the
  ISO digest, kernel and initrd paths, kernel arguments, injected files and seed label.
  Changing only the firmware reuses the installation.
- vk boots without the installer and waits for systemd before shutting down. It warns
  about failed units and lists pending units after 2 minutes without progress, for example
  while waiting for input or a network. Either way, vk can still cache the base.
- vk never caches a failed install. If the first boot fails, vk keeps the install so you
  can try different firmware, but builds nothing on it. Host disk I/O errors such as a
  full disk prevent caching the affected layer. vk ignores unsupported requests and
  failed discards.
- The default firmware is the paravirtual BIOS. Use `# vk: firmware=uefi` only if the
  installer can prepare a UEFI disk without booting under UEFI itself. Set `disk=<size>`
  (default 40G) larger than the ISO so installers that choose the largest disk pick the
  target. Both `disk` and `mem` affect the install cache key.
- Each `RUN` or `COPY` produces a cached qcow2 layer. On a cache miss, vk boots an overlay,
  runs the step as root and shuts down. Steps can start before the system finishes booting.
  A step must not restart or power off the guest.
- `RUN` has no network unless you specify `--network=default`. The system must then configure
  its interface by DHCP. If no default route appears within 2 minutes, vk warns and runs
  the step anyway.
- `ENV` applies to later `RUN` steps without changing the installed environment. vk honours
  `WORKDIR` and `SHELL` and records `CMD` in the bundle. It rejects every other instruction
  (`USER`, `ARG`, `ADD`, `ENTRYPOINT`, `LABEL`, `EXPOSE`, `VOLUME`, `HEALTHCHECK`, `STOPSIGNAL`,
  `ONBUILD`), `RUN --mount` and `--security`, and `COPY --from`, `--chown`, `--chmod`, `--link`
  and `--exclude`.
- `COPY` accepts files and directories from the build context, honours `.dockerignore` and
  takes no wildcards. Copied files belong to root and retain only the executable bit.
  `COPY` skips empty directories, follows file symlinks and rejects directory symlinks
  inside a copied tree. End the destination with `/` to copy a file into an existing directory.
- vk shares the installed base and layers through the same build cache registry as Windows.
  `vk build --reinstall` repeats the installation. Use `vk run` or a compose service to boot the
  bundle, `vk exec` to run commands and `vk cp` to copy files. `vk snapshot` needs
  `--offline`.

**Networking.** With `vk run --net` or a compose service, vk assigns the guest an address
at every boot, even without DHCP. vk waits for the guest's network setup or a timeout, then
sets the address on the interface or its bridge or bond. Without a tap, vk adds a missing
default route and supplies a name server if needed. If `/etc/resolv.conf` has no
`nameserver` line, vk adds one and marks it for replacement or removal at the next boot. If
the file lists only the systemd-resolved stub and it has no upstream server, vk configures
one until shutdown.

Check the `vk-network.service` journal for failures. If the unit is missing, check the
`vk-agent.service` journal. Builds skip this setup.
`RUN --network=default` still relies on the guest to request a DHCP lease.

**Compose services.** Set `image: ./box` to boot the bundle. The
[Windows service rules](#windows-guests) apply with these exceptions.

- vk-agent runs provisioning as root with the image's `ENV`. vk passes a `command:` list
  directly and splits a string into words as Docker does. Without `command:`, vk runs the
  image's `CMD` under `/bin/sh -c`. Provisioning can start during boot. To wait for startup,
  begin with `systemctl is-system-running --wait || :` (systemd 240 or later). It exits
  non-zero if any unit failed. Provisioning must exit with status 0 and leave the system
  running without a restart.
- Only root can read `secrets:` in `/run/secrets/<target>`. They disappear on reboot.
- vk-agent runs `healthcheck:` with the same environment and `WORKDIR` as provisioning.
  `vk exec --service` also uses vk-agent, without the image's `ENV` or the service's
  `environment:`.
- Only [machines](#windows-guests) accept `x-virtkit.tap`. Omit `ip:` and configure the
  tap's address in the guest. vk does not add the other services' names to its hosts file.
- Before version 246, systemd-resolved (as on Ubuntu 20.04) does not forward single-label
  service names to DNS. Add the names you need to `/etc/hosts` during provisioning.

In CI, use compose `build:` with a `FROM iso:` Dockerfile. A bundle `image:` is refused. See
[installed systems in CI](docs/gitlab-ci.md#installed-systems-windows-linux-from-an-iso). The ISO
can come [from an earlier job](docs/gitlab-ci.md#services-installed-from-pipeline-files).

## Operational behavior

### Isolation and privilege

Each guest has its own kernel. The default local path is rootless and daemonless, but
the isolation boundary still depends on KVM and the selected VMM. Guest networking is
userspace-only on the host. Nested KVM should be reserved for trusted workloads.

`vk-runnerctl` is the one optional component designed to run as root. It accepts no
caller-controlled arguments or paths; it only applies the configured GitLab runner
concurrency range. Local image execution and building do not require it.

### Resource accounting

Builds, `vk run`, and CI jobs report host CPU time, peak memory, disk traffic, and guest
network traffic when they finish. Concurrent builds and compose fleets also identify the
largest host process, which helps distinguish an oversized guest from excessive
concurrency.

Treat the CPU, memory, and disk figures as ceilings: they include `vk` and its host
helpers alongside the guests. Network figures cover guest traffic alone because
host-side image pulls do not cross the userspace switch that counts it.

CI jobs also report how much of the guest's writable layer they filled. That layer can
hit `ENOSPC` while the host still has free disk space.

The guest agent records processes killed by the guest kernel's OOM killer. The host reports
them alongside memory figures in build-stage completion output, CI traces, completed
`vk run` output, and `vk ping` for a live VM. Each line identifies the victim, the
anonymous RSS reclaimed, its guest uptime at death, and the setting that raises the memory
limit. This can explain a command that exited with signal 9.

```
virtkit: guest OOM: the kernel killed cc1plus (pid 1234, 1.9 GiB RSS) at +48s (raise --mem)
```

By default, each CI guest records an `atop -P`-compatible sample every 10 seconds,
covering CPU, memory, disk, network, and process activity. `vk atop` follows a running
recording or inspects one retained after the job VM has been removed. See the
[resource-usage documentation](docs/gitlab-ci.md#resource-usage) for accounting
boundaries and interpretation.

### Caching and registries

Local image conversion and build caches require no server. `vk-registry` is optional and
is useful when several runners need a shared OCI store, pull-through cache, build-once
coordination, or a shared compiler cache. Its lease and heartbeat protocol prevents runners
from independently building the same content while a healthy peer is already doing so.

Plain files use the registry's TLS and credentials. `/files/<dir>/<name>` supports reads
(including a single byte range), writes and deletions. With sccache's S3 backend at `/s3`,
jobs in disposable microVMs can reuse compiled units. Each top-level directory is a bucket.
Use the registry's bearer token or key as both AWS keys. A shared username and password
cannot sign S3 requests. In accounts mode, `write:files/<dir>/*` can populate the cache
and `read:files/<dir>/*` gives read-only access. `vk-registry gc` applies the same tag
retention and manifest keep or expiry rules as for other tags. Set `s3 = false` to disable S3.
For a busy sccache bucket, add a `[[flat]]` table with `prefix = "<dir>"` and `cap = "200G"`
to the registry config. The registry stores one file per entry and evicts the least recently
used entries when the bucket exceeds its cap.

```sh
SCCACHE_BUCKET=cache SCCACHE_ENDPOINT=https://<registry>/s3 SCCACHE_REGION=auto \
  AWS_ACCESS_KEY_ID=$KEY AWS_SECRET_ACCESS_KEY=$KEY sccache …
```

The endpoint supports object reads and single-request writes. See `vk-registry/DESIGN.md`.
Treat the access key ID as a secret. S3 clients may log it (`SCCACHE_LOG=debug`).
In a CI job, the guest registry proxy supplies the token. Use
`SCCACHE_ENDPOINT=$VK_REGISTRY/s3`, `SCCACHE_REGION=auto` and
`SCCACHE_S3_NO_CREDENTIALS=true` instead of AWS keys.

`vk registry put [--dir <dir>] [--ttl 7d | --keep] <file>...` stores files there, each once by
digest (`/files/sha256/<hex>`) and, with `--dir`, by name (`/files/<dir>/<name>`), and
`vk registry get <sha256:hex | dir/name>` fetches one back, checked against its digest;
without `-o` it lands in the current directory and never over a file there. A put file is
kept while it is used, for `--ttl` after the put whether used or not, or with `--keep` until
a later put changes that — a put of the same file into any `--dir` changes it under its
digest too. The registry is `--cache-registry`, else `[build] cache_registry`, else this
host's builtin store: a `vk-registry` server or a store on disk.

A registry that turns requests away, as a busy `vk-registry` does past its per-host
connection cap, is waited out: `vk` retries a 503 or 429, or a connection closed before any
answer, with growing randomized delays for up to three minutes before a pull or push fails.

Use `vk registry push|pull|inspect` for guest bundles and `vk registry status|gc` for a
local store. The central server and storage model are documented in
[`vk-registry/DESIGN.md`](vk-registry/DESIGN.md).

A `vk-hub` can manage registries (experimental). `vk-registry join` enrolls one without
changing its mode, database, keys or UI. The hub shows its health and usage and, within the
registry's `[hub] allow`, makes it read-only, schedules or runs gc, deletes a repository or a
flat store's objects, and updates it on trial.
See [`docs/registry-hub.md`](docs/registry-hub.md).

## Binaries

| Binary | Purpose |
| --- | --- |
| `vk` | Host CLI, VMM, image builder, userspace network, compose runner, and GitLab executor. It embeds the default guest kernel and `vk-agent`. |
| `vk-agent` | Guest PID 1 and command server. It configures mounts, networking, hostname, shared directories, optional SSH, and host-driven execution over vsock. |
| `vk-registry` | Optional OCI-distribution server with a pull-through cache, plain files for compiler caches (over S3) and artifacts, and build-once locking. |
| `vk-hub` | Experimental hub for a fleet of `vk node` hosts, and a web UI for the VMs on this machine: `vk-hub local` serves it on loopback. See the [fleet design](docs/fleet-design.md) and [prototype reference](docs/fleet-prototype.md). |
| `vk-gitlab` | Experimental GitLab runner for a `vk-hub` fleet: takes jobs from GitLab and has the hub run each on a `vk node`. See [GitLab dispatch](docs/gitlab-dispatch.md). |
| `vk-runnerctl` | Optional root-side helper that adjusts GitLab runner concurrency within an administrator-configured range. |

## Architecture

The VMM is the embedded [libkrun](https://github.com/containers/libkrun); `vk` needs no
external VMM binary.

The host converts OCI layers to native ext4 images in userspace. Build inputs identify
cached disks and instruction snapshots. Guests communicate with the host over vsock for
command execution, service control, and CI lifecycle operations. Guest Ethernet frames
are handled by the in-process userspace switch, which provides ARP, DHCP, DNS, and TCP/UDP
egress through host sockets.

Release binaries are static musl PIE executables. The Rust toolchain, build image, its
packages, guest kernel, and vendored libkrun source are pinned so release artifacts can be
rebuilt byte-for-byte — see [Build from source](#build-from-source).

## Command guide

| Command | Use it for |
| --- | --- |
| `vk run` | Boot an image, Dockerfile target, or compose fleet; run a command or shell. |
| `vk build` | Build Dockerfile stages into a bootable ext4 image or caller-owned disk, or a Windows Dockerfile into a bundle. |
| `vk exec` | Run a command in an existing guest and return the command's exit status. |
| `vk list` | List known VMs by project, including stopped VMs and compose services that have started. Select by name, pid or directory (`-r` includes subdirectories). Filter by status (`--running`, `--stopped`), `--kind` or `--problems`. Use `-w` for the wide table, `-d` for detail records, or `--json` and `--field` for scripts. |
| `vk start`, `vk stop`, `vk restart`, `vk delete` | Select a VM by name, pid or directory. Only `stop` accepts an unnamed primary or `--all`. Select a service by `NAME/SERVICE`, or by `PID/SERVICE` for start, stop and restart. Deleting a service requires a stopped parent VM. `start`, `stop`, `restart` and `delete` accept multiple references. Use `stop --force` to escalate after 5 seconds or `stop --kill` to cut power immediately. |
| `vk rename` | Give a VM another name. |
| `vk reset` | Remove a stopped dev environment's boot images or persistent data. |
| `vk clean` | Pick, from one table of the host's VMs by size and its reclaimable caches, what to delete, reset or collect. `--stale` removes the stopped dev environments whose workspace is gone or that hold no record of an environment boot, such as a throwaway task's leftovers. `--regenerable [--older-than DUR]` removes runs at rest that the original command can recreate, including those with only vk-generated files in `--state-dir`. It keeps UEFI bundles' machines. |
| `vk reboot` | Reboot a running VM in place through its guest, or power-cycle it with `--force`, and wait until it is back. |
| `vk ping` (alias `vk status`) | Probe a guest agent. Add `--stale` to check the VM and its service images for changes. |
| `vk logs` | Show a VM's console log, telling kernel, agent and guest output apart; `--level warn`, `--agent`, `--service NAME`, `-f`. |
| `vk pause`, `vk resume` | Freeze or thaw the vCPUs of a registered VM and its running compose services. Use `NAME/SERVICE` for one service. |
| `vk cp`, `vk console`, `vk snapshot` | Copy files into or out of a guest, attach to a [Windows guest](#windows-guests)'s serial console, or save it to restore later. |
| `vk vnc` | Relay the [display](#windows-guests) of a UEFI bundle to a local VNC port or to stdin/stdout. |
| `vk atop` | Follow or inspect guest resource recordings. |
| `vk check` | Validate KVM, VMM, embedded assets, configured host features, and an optional minimum `vk` version. |
| `vk gc` | Reclaim unused image bases, CI checkouts, image-cache chunks, the local build cache and the shared caches past their retention and size cap, the images of long-unused dev environments and run state dirs, and scratch left by killed builds and runs, then summarize what went and what stayed; `--dry-run` only reports, and `--json` prints the summary as one object. `vk run` (not of a bundle), `vk build`, `vk export`, `vk registry pull` and a booting `vk dev` start a pass in the background once a day, and sooner when the disk runs low. |
| `vk update` | Check for or install a digest-verified GitHub release. |
| `vk dev ...` | Boot, enter, refresh and stop a project's development environment from `.virtkit/config.toml`; its services, endpoints, storage, tasks and editor. `vk dev list` lists this workspace's environments. `vk dev list --all` lists host-wide state. `vk clean --stale` removes stopped environments whose workspace is gone or that hold no record of an environment boot. |
| `vk toolchain lock\|install\|export\|status` | Pin a project's virtkit release and install its artifacts from the lock. |
| `vk-agent service up\|down\|reboot\|status` | Control compose services from the primary guest; a full `vk` there has `vk service`. |
| `vk registry ...` | Publish, fetch, inspect, report on, or sweep OCI stores. |
| `vk gitlab ...` | Implement the GitLab custom-executor lifecycle. |
| `vk export ...` | Package raw disks or staged files as VMDK, OVA, or ISO artifacts. |

Advanced commands are listed by `vk help-all`. They include the stdio/vsock connector,
network forwarding processes, SSH agent proxy, path inspection, OCI/ext4 conversion
tools, and image fingerprinting.

## Configuration

`vk` uses the first configuration source that applies:

1. `--config <path>`
2. `$VIRTKIT_CONFIG`
3. `$XDG_CONFIG_HOME/virtkit/config.toml`, or `~/.config/virtkit/config.toml`
4. `/etc/virtkit/config.toml`

An explicit path that does not exist is an error. Standard user and system paths are
optional. With no configuration file, local `run` and `build` workflows use defaults.

```sh
vk config             # print the effective TOML and its source
vk config --example   # print the annotated reference configuration
vk config --path      # print the resolved configuration path
vk paths              # print the cache and data dirs, VM state dirs and registry paths
```

By default, the image caches, build store, Windows build cache and shared caches use
`$XDG_CACHE_HOME/virtkit` (normally `~/.cache/virtkit`). The VM registry, runs ledger and
baked `local/<name>` bundles use `$XDG_DATA_HOME/virtkit` (normally `~/.local/share/virtkit`).
On first use, `vk` moves a cache an older release kept there and leaves a link at its old
path; on another filesystem it links the new path to the old directory instead of copying
it. If you already moved a cache and linked it there, `vk` follows your link.

[`vk-driver/config.example.toml`](vk-driver/config.example.toml) documents every key.
The small environment-variable surface is:

| Variable | Effect |
| --- | --- |
| `VIRTKIT_CONFIG` | Select a configuration file. |
| `VIRTKIT_DEBUG=1` | Enable verbose VMM and guest logging. |
| `VK_SWITCH_LOG=debug` | Set the userspace network switch's log level in `switch.log` (default: `warn`). |
| `VIRTKIT_TIMING=1` | Print per-phase build and boot timing. |
| `VIRTKIT_PROGRESS=plain` | Use line-oriented build progress suitable for CI logs (also the default off a terminal); a long step, cache restore or wait reports that it is still running every 10 s. |
| `VIRTKIT_NO_TITLE` | Disable terminal-title updates without disabling the dashboard. |
| `VK_GC_AUTO=0` | Start no background `vk gc` pass (see `[gc] auto`). |

Two configuration values can point at the same content-addressed store:

- `[build] cache_registry` stores build stages and base snapshots in `build-cache`.
- `[registry] repo` stores named bootable guest bundles.

Each accepts either a registry endpoint or a local absolute path/`file://` URL. Pointing
both local settings at one directory enables chunk deduplication across build cache and
guest bundles. `cache_registry = "none"` disables future build-cache writes. `vk gc`
collects idle tags in the local `build-cache` repository. The default window is 14 days,
capped at 3 for legacy tags and tags from older cache generations. It then drops eligible
tags in least-recently-used order to bring the cache within 10% of its filesystem, up to
50 GiB. Set the window and size limit with `[gc] build_cache_retention_days` and
`build_cache_max`. Use `vk registry status` and `vk registry gc` to inspect and reclaim a
whole local store.

`vk-registry` has a separate configuration namespace. Its store-oriented subcommands
recognize `VK_REGISTRY_CONFIG`, `VK_REGISTRY_ROOT`, and
`VK_REGISTRY_ADMIN_SOCKET` as documented in its design file and command help.

## Build from source

Build the pinned guest kernel first, then the static binaries:

```sh
./build-kernel.sh    # dist/vmlinux
./build-firmware.sh  # dist/CLOUDHV.fd: UEFI firmware (optional; embedded by build.sh)
./build.sh           # dist/{vk,vk-agent,vk-registry,vk-hub,vk-gitlab,vk-runnerctl,...}
```

The scripts use a `vk` found on `PATH` to build inside a microVM; otherwise they use
Docker. Pass `--docker` to force Docker. `build.sh --use-virtkit=<dist>` selects a
specific existing virtkit build.

`build.sh` compiles a bare `vk`, then appends `vk-agent`, `dist/vmlinux` and the firmware to
it as the self-contained `dist/vk`; it refuses to proceed when the kernel is missing.
`--no-kernel` produces a non-shippable binary that requires `--kernel` at runtime.
`build.sh` embeds whatever `dist/vmlinux` holds, so run `./build-kernel.sh` again after
changing `kernel/`, `build-kernel.sh` or the toolchain. Do not strip or re-link `dist/vk`, which drops what was appended;
strip `dist/vk-bare` and assemble again instead.

The two steps also run apart: `build.sh --only=vk,vk-agent` compiles just those binaries,
and `build.sh --assemble` makes `dist/vk` from the parts already in `dist/`, refusing any
that were compiled with other flags or at another commit.

For iteration, use the repository's development commands:

```sh
./dev.sh check -p vk-core                          # one crate, while iterating
./dev.sh test -p vk-core --lib dockerignore::tests # one module's tests
./dev.sh fmt --check && ./dev.sh check && ./dev.sh clippy && ./dev.sh test # before committing
./build.sh --fast  # only when a runnable debug vk is needed
```

### Reproducible builds

Release builds produce byte-for-byte reproducible artifacts, and every input that fixes
those bytes is pinned to something that stays fetchable:

- the build image (`.devcontainer/Dockerfile`) is the official `nixos/nix` image by
  digest, and its toolchain — Rust, a musl cross gcc for the vendored C, mold, and the
  kernel build tools — comes from `.devcontainer/nix/flake.nix` locked to exact nixpkgs
  commits in `flake.lock`. Nix runs only inside the image while it is built; no host needs
  Nix, and nothing is pushed to any registry;
- the guest kernel is a pinned vanilla release, checked against its published sha256 (with
  a signed-tag fallback), and libkrun is vendored;
- `dist/build-info.txt` and `dist/kernel-build-info.txt` record the commit, base image
  digest, locked nixpkgs revision, and the sha256 of every artifact, with the exact
  command that rebuilds and verifies them.

`./build.sh --bootstrap-check` is the proof: it performs the Docker build, rebuilds a clean
copy of the tree from scratch in a microVM booted by the `vk` it just produced, and fails
unless the binaries are identical. Releases run this check in CI, one binary per job, so a
published binary has been reproduced independently before it is published. `--fast` uses
the unoptimized development profile and is not a release artifact.

## Repository layout

```text
vk-core/         shared host/guest protocol and runtime helpers
vk-driver/       the vk binary: its command line, vk start/stop/delete
vk-run/          vk run, image builds, Windows guests, the VM registry, host checks
vk-node/         vk node and the GitLab executor's jobs, vk workloads
vk-dev/          vk dev, vk gc, the pinned toolchain
vk-disk/         disk image formats: qcow2, ext4, GPT, ISO 9660, VMDK, initramfs
vk-host/         host-side plumbing: subprocesses, priority, terminal, cache locks
vk-config/       host configuration and the node's registry access
vk-image/        images, the registries and stores they come from, the registry proxy
vk-switch/       per-job userspace network switch and its egress reports
vk-vmm/          microVM runtime: VM spec, libkrun boot child, boot disks, taps
vk-compose/      compose model: services, volumes, boot axes, healthchecks
vk-accounting/   host usage, NUMA placement, job admission, atop recordings
vk-guest/        qemu-ga and Windows exec over it, the filtered ssh-agent forward
vk-agent/        guest PID 1 and exec server
vk-registry/     optional central OCI store and distribution server
vk-hub/          experimental fleet hub, and local web UI for this machine's VMs
vk-gitlab/       experimental GitLab runner that hands jobs to a vk-hub fleet
vk-runnerctl/    optional root-side GitLab concurrency helper
vk-selfupdate/   shared self-update implementation for vk and vk-registry
vk-fs/           filesystem objects created private and published whole
vk-ro-img/       chunk lookup of lazy image views, shared with the vendored libkrun
vk-hub-proto/    the VM list `vk workloads` prints, and the hub↔node protocol
vk-peer/         joining a vk-hub and holding its session, shared by its peers
vk-oidc/         OIDC sign-in shared by vk-registry and vk-hub
third_party/     vendored libkrun and local patches
.devcontainer/   pinned build image (nixos/nix base + nix/flake.nix and flake.lock toolchain)
kernel/          pinned guest-kernel configuration and build inputs
firmware/        UEFI firmware (edk2 CloudHv) build inputs
docs/            operational guides and the fleet design
examples/        annotated guide to the main compose features
tests/           end-to-end scripts run against a built vk; release-e2e.sh gates a release
build.sh         reproducible binary build
build-kernel.sh  reproducible guest-kernel build
build-firmware.sh  UEFI firmware build, for UEFI (Windows) guests
dev.sh           check/fmt/lint/test environment in a reusable development VM
```

## License

Copyright © Vincent Vanackere and WALLIX. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
