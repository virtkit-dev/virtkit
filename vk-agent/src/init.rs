//! `vk-agent init` — PID 1 for guest images that ship no systemd. It brings
//! the rootfs and (optionally) the shared LAN up, then either supervises a `serve`
//! agent you drive over vsock (the default — a managed VM), or `exec`s the image's
//! own entrypoint (`VIRTKIT_MODE=service`).
//!
//! Configuration comes from the kernel cmdline (the executor passes it; a guest
//! booted `init=/usr/local/bin/vk-agent` gets no usable argv) and from the boot
//! initramfs:
//!   /virtkit-service.json  (initramfs) the service's runtime config — env, user,
//!                       workdir, entrypoint+cmd — merged by the host (image defaults
//!                       + per-service overrides) and read *before* the pivot hides
//!                       the initramfs. The image itself stays byte-clean. Its env is
//!                       published for login shells under /run/vk (see `runenv`).
//!                       With `VIRTKIT_INIT=image` it also says what PID 1 is handed
//!                       to (an init argv) and what runs to completion first (`prepare`);
//!                       a handoff whose config does not parse does not happen.
//!   /etc/virtkit/{env,user}  image ENV and USER as older vk wrote them into a converted
//!                       image; still read, under the boot config, when present
//!
//! Cmdline params (all VIRTKIT_*):
//!   VIRTKIT_VSOCK_PORT   serve agent's vsock port (default 4444)
//!   VIRTKIT_HOSTNAME     hostname (+ a 127.0.1.1 self-entry in /etc/hosts)
//!   VIRTKIT_HOSTS        `name=ip,…` pinned in /etc/hosts: the switch LAN's names, for a
//!                        guest whose eth0 is a host tap and whose resolver is that LAN's
//!   VIRTKIT_NET_VIRTIO=1 bring eth0 up: the VMM attached it as a virtio-net device on
//!                        the host switch or a host tap (libkrun), so it exists from
//!                        kernel boot; then
//!                        DHCP (VIRTKIT_NET_DHCP=1) or a static VIRTKIT_VM_IP /
//!                        VIRTKIT_VM_GW / VIRTKIT_VM_DNS
//!   VIRTKIT_NET_EXTRA_IPS  ip/prefix[,ip/prefix] — additional NICs in order. Entry i
//!                        configures eth{i+1}, which receives its address but no
//!                        default route; that belongs to eth0
//!   VIRTKIT_VIRTIOFS     tag:path[,tag:path] virtiofs shares to mount
//!   VIRTKIT_VIRTIOFS_DAX tag[,tag] — these shares have a DAX window, so mount them
//!                        through it: file data is read straight out of the host page
//!                        cache through the window instead of being copied into this
//!                        guest's own. `dax=always` unless the tag is also in
//!                        VIRTKIT_VIRTIOFS_DAX_INODE. A share whose DAX mount fails is
//!                        mounted without it (a slower share, not a failed boot)
//!   VIRTKIT_VIRTIOFS_DAX_INODE tag[,tag] — mount these DAX shares `dax=inode`: the host
//!                        marks the files worth mapping (regular files above a size
//!                        floor) and the rest read through this guest's page cache
//!   VIRTKIT_VIRTIOFS_OVERLAY  tag[,tag] — mount these shares as the read-only lower
//!                        layer of a tmpfs-backed overlayfs at their path, so every
//!                        write under the mountpoint runs at guest-native speed. A
//!                        listed share that fails to overlay-mount fails the boot (no
//!                        silent fallback to the far slower direct mount)
//!   VIRTKIT_VIRTIOFS_OVERLAY_SIZE  how much of this VM's memory each overlay layer
//!                        above may take, as a tmpfs size= (e.g. 80%, 12G). Unset
//!                        leaves the kernel's own tmpfs default (half the RAM)
//!   VIRTKIT_VIRTIOFS_OVERLAY_SEED  tag:path[,tag:path] — before mounting share `tag`'s
//!                        overlay, unpack the tar at `path` (a file on a share mounted
//!                        earlier in VIRTKIT_VIRTIOFS order) into its upper layer, so the
//!                        whole tree starts in guest RAM and no read of it crosses
//!                        virtio-fs. A seed that fails to unpack is logged and skipped:
//!                        the lower layer still holds every file, only slower
//!   VIRTKIT_DISKS        /dev/vdX:path[,/dev/vdX:path] — mount each already-formatted ext4
//!                        raw disk (a compose/`-v` `disk` volume) read-write at path, creating
//!                        it. Unlike a virtiofs share, this is a real block device: full POSIX
//!                        semantics (arbitrary chown, mknod, sockets), and content that
//!                        persists in the backing file across boots
//!   VIRTKIT_SOCKETS      path:port[,path:port] — present each `socket` volume at its guest
//!                        path and relay connections over vsock to the host socket. Only
//!                        bytes cross; the host path never enters the guest
//!   VIRTKIT_SYMLINKS     src:dest[,src:dest] — after virtiofs mounts, create each
//!                        `dest` as a symlink pointing to `src`. Entries where `src`
//!                        does not exist are silently skipped.
//!   VIRTKIT_TOOLS        tag:mountpoint — mount this virtio-fs share (read-only)
//!                        and link the CI tools it carries (git/git-lfs/…) onto
//!                        the PATH, skipping any the image already provides
//!   VIRTKIT_NO_RUNNER=1  suppress missing-gitlab-runner reports and logs: the host
//!                        transfers this job's artifacts and caches
//!   VIRTKIT_TMPFS        /path:size[,/path:size] RAM scratch dirs (e.g. CI /builds)
//!   VIRTKIT_ATOP         tag:mountpoint:interval_secs — mount this virtio-fs share
//!                        read-write and fork the guest statistics sampler on it: one
//!                        atop-parseable sample of this guest's /proc per interval,
//!                        appended to <mountpoint>/atop.log (see the `atop` module)
//!   VIRTKIT_RECLAIM      auto:<floor_mib> | <floor_mib> — fork the page-cache trimmer:
//!                        while this guest is not under memory pressure, file cache it has
//!                        not touched for a while (`auto`, via the multi-gen LRU) or above
//!                        the floor is reclaimed and reported back to the host. The `reclaim`
//!                        module mounts debugfs for age-based trimming. On image-init boots,
//!                        the trimmer uses a private mount namespace.
//!   VIRTKIT_BUILD=1      a build stage's guest: its root disk becomes an image, so
//!                        /etc/hosts and /etc/resolv.conf are written only for the duration
//!                        of a RUN step (see the `stepetc` module), not at boot
//!   VIRTKIT_MEMMARK=1    keep this guest's peak memory demand (MemTotal - MemAvailable)
//!                        in a PID 1 sampler, for `vk-agent memmark` to read back at
//!                        teardown (see the `memmark` module). Set by the build backend
//!                        on stage guests; no other guest pays for the sampler
//!   VIRTKIT_CTL=1        mount the compose control fs at /run/vk/services (a FUSE
//!                        bridge to the host service manager over vsock). Honored on
//!                        the full-VM path too, which claims /run as a tmpfs first so
//!                        the image's own init does not mount over the bridge
//!   VIRTKIT_HOST_EXEC_PORT  host command channel: present /run/vk/host.sock and
//!                        relay it over this vsock port to the host's `vk-agent
//!                        serve` (whose --exec-wrapper enforces the allowlist)
//!   VIRTKIT_SSH=1        also run ssh-serve (vsock 2222); keys VIRTKIT_SSH_KEYS
//!                        (comma-separated `type:base64` entries, no spaces),
//!                        user VIRTKIT_SSH_USER (default root)
//!   VIRTKIT_SSH_AGENT_PORT  forward the host SSH agent: run a guest-side forwarder that
//!                        presents SSH_AUTH_SOCK and relays it over this vsock port to the
//!                        host (which splices to the host's real agent). Only agent
//!                        protocol bytes cross — private keys never enter the guest.
//!   VIRTKIT_INACTIVITY_TIMEOUT  power off after this many seconds without an active
//!                        exec command (status probes do not reset the clock). Honored in
//!                        the default mode only: the service and full-VM paths arm no
//!                        watchdog, and their exec server is not what powers the VM off.
//!   VIRTKIT_INIT         the image takes PID 1 through the preinit handoff, and this
//!                        names what it becomes: `image` (the image's own init) or
//!                        `entrypoint` (the boot config's entrypoint+cmd). Absent: the
//!                        agent keeps PID 1 (the default and service modes below)
//!   VIRTKIT_HANDOFF      which init `VIRTKIT_INIT=image` execs (default /sbin/init)
//!   ro / rw              (bare, the kernel's own) how `/` is mounted when `VIRTKIT_INIT=image`
//!                        hands PID 1 over; the last one wins, and neither keeps it rw. The
//!                        setup before the handoff always runs on a writable root
//!   VIRTKIT_MODE=service fork the boot config's entrypoint; the agent stays as PID 1
//!                        and reaps orphans. A systemd image hands off via its entrypoint.
//!   VIRTKIT_SERVE=1      (service) also start the vsock exec server (port 4444) for
//!                        live debugging: `vk-agent -s vsock-auto://<vsock.sock>:4444 exec`
//!   VIRTKIT_DEBUG=1      (service) fork+wait the entrypoint, then hold the VM on exit
//!                        for post-mortem inspection (overrides VIRTKIT_SERVE)
//!
//! The whole module is sync: no tokio in PID 1.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use log::{info, warn};

use vk_core::addr::SocketAddr;
use vk_core::exec::server::{ResolvedUser, drop_to, resolve_user};
use vk_core::runcfg::{ImageInit, LoginEnv, RunConfig};

use crate::tools::{SharedRunner, ToolsScan};

const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const SSH_VSOCK_PORT: u32 = 2222;
/// Guest-side SSH_AUTH_SOCK the forwarder binds (on the /run tmpfs, never in the image).
const SSH_AGENT_SOCK: &str = "/run/virtkit-ssh-agent.sock";
const HOST_EXEC_AGENT_SOURCE: &str = "/proc/1/exe";

/// Entry point for `… init`. Sets the guest up, then serves (default) or execs the
/// image entrypoint (VIRTKIT_MODE=service).
pub fn run_init(socket: &SocketAddr, inactivity_timeout: Option<u64>) -> Result<()> {
    info!("vk-agent init: PID {} ({socket})", std::process::id());
    // SAFETY: single-threaded here (no tokio, no serve fork yet).
    unsafe { std::env::set_var("PATH", DEFAULT_PATH) };
    // Before forking, so every guest process inherits the limit.
    raise_nofile_hard_limit();

    // The boot config rides the initramfs, which the pivot below hides — read it first.
    let boot_config = read_boot_config();

    // Mount /proc up front so the kernel cmdline is readable now — every path below
    // is cmdline-driven, and the module load / init check run before the pivot that
    // would otherwise be the first to mount it. Harmless if already mounted.
    let _ = std::fs::create_dir_all("/proc");
    let _ = mount("proc", "/proc", "proc", 0);

    let raw_cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let cmdline = parse_cmdline(&raw_cmdline);
    let inactivity_timeout = resolve_inactivity_timeout(inactivity_timeout, &cmdline);

    // A modular image kernel (`--kernel image`) ships its boot-critical modules on the
    // preinit initramfs with a `/virtkit-modules` load list — insmod them before any
    // path mounts /dev/vda, in BOTH init modes. Absent (pinned kernel, or a plain run)
    // there is no list, so this is a no-op.
    if std::path::Path::new("/virtkit-modules").exists() {
        load_preinit_modules();
    }
    // Restrict vk's kernel before starting guest workloads. Abort the boot
    // if we cannot rule out loading arbitrary modules.
    restrict_modules(&raw_cmdline, Path::new("/proc")).context("vk-agent preinit")?;
    // For `vk run --boot-disk`, vk's archive lists the module names. The guest initrd
    // beneath it supplies the modules and the modprobe that resolves their dependencies.
    if matches!(
        cmdline.get("VIRTKIT_BOOT").map(String::as_str),
        Some("disk" | "initrd")
    ) {
        modprobe_listed().context("vk-agent preinit: loading the disk boot's modules")?;
    }

    // Image init (`vk run --init image|entrypoint`): the IMAGE takes PID 1. Handled
    // entirely by run_full_vm — pivot into the real root, fork a reparented serve, then
    // exec what the axis names (the image's init, or its entrypoint) so that, not this
    // agent, becomes PID 1. Gated on the cmdline token so every default-init boot path
    // stays unchanged.
    if let Some(axis) = cmdline.get("VIRTKIT_INIT") {
        match ImageInit::from_token(axis) {
            Some(axis) => {
                // From the read that named the axis: a later one could fail, and quietly hand
                // over the writable root a read-only one was asked for.
                let root_ro = root_read_only(&raw_cmdline);
                return run_full_vm(socket, &cmdline, boot_config, axis, root_ro);
            }
            // Only this driver writes the token, so a value it does not name means the
            // two have drifted apart: say so instead of quietly keeping PID 1 and
            // serving a guest that never ran what the axis asked for.
            None => warn!("vk-agent init: unknown VIRTKIT_INIT={axis} — keeping PID 1"),
        }
    }

    let boot_config = boot_config.unwrap_or_else(|e| {
        warn!("vk-agent init: {e:#}");
        None
    });

    // If booted from the agent-only initramfs (`VIRTKIT_PIVOT=<root dev>`), mount the
    // real image ext4 and switch into it — keeping this process as PID 1 — so the agent
    // never lives inside the image. A no-op on the legacy in-rootfs `init=` boot.
    if let Err(e) = pivot_to_real_root(None) {
        warn!("vk-agent init: pivot to real root failed: {e:#} — continuing in place");
    }

    mount_api_filesystems()?;
    apply_sysctls(); // honor /etc/sysctl.d/*.conf — there is no systemd-sysctl here
    bring_up_loopback();
    set_hostname(&cmdline);
    write_self_hosts(&cmdline);
    let legacy_env = load_legacy_image_env(); // so served/exec'd commands inherit the image PATH
    export_default_run_user(); // so served stages drop to the image's USER
    apply_boot_config(boot_config.as_ref()); // the boot config wins over any capture
    ensure_home_for_default_user(); // default user's passwd HOME, not the kernel's inherited /
    if agent_on_path(&cmdline) {
        // The agent, whose `exec --service` and `build` reach the host command channel and
        // whose `cp`, `ls`, `rm` and `artifact` reach the registry proxy, for every command and
        // login shell — last, so it shadows none of the image's commands.
        set_env(
            "PATH",
            &with_agent_bin_dir(&std::env::var("PATH").unwrap_or_else(|_| DEFAULT_PATH.into())),
        );
        // A job VM with no host command channel has nothing else to install it for the
        // pipeline's files.
        if cmdline
            .get(vk_core::pipeline_artifacts::CMDLINE_KEY)
            .is_some_and(|v| v == "1")
        {
            install_agent_bin();
        }
    }
    // the merged env, for login shells
    publish_env(boot_config.as_ref(), legacy_env, &cmdline, Pid1::Agent);
    // Filesystems to freeze clean at poweroff: disk volumes and any persistent overlay uppers
    // (both host-backed ext4); see [`DISK_MOUNTS`].
    let image_dirs = disk_image_dirs(&cmdline);
    let mut disk_freeze = mount_virtiofs(&cmdline)?;
    disk_freeze.extend(mount_disks(&cmdline, image_dirs)?);
    let _ = DISK_MOUNTS.set(disk_freeze);
    apply_symlinks(&cmdline);
    link_ci_tools(&cmdline); // host CI tools (git/git-lfs/…) onto PATH, if the image lacks them
    maybe_atop(&cmdline); // record this guest's own stats, before anything else runs in it
    maybe_reclaim(&cmdline, false); // give idle file cache back to the host
    configure_network(&cmdline);
    write_resolv_conf(&cmdline); // DNS for every net mode (kernel `ip=` pool + static switch)
    apply_tmpfs(&cmdline); // RAM scratch dirs (e.g. CI /builds) before the payload starts
    // Start `socket` volumes before the mode split so an entrypoint can use one immediately.
    maybe_socket_volumes(&cmdline);
    // orphans reparent to PID 1 (this process): reap them.
    set_child_subreaper();

    // VIRTKIT_MODE=service: fork the boot config's entrypoint and supervise it as
    // PID 1 (reaps orphans). A systemd image uses this too — its entrypoint execs
    // /sbin/init, handing off to systemd which then takes over process supervision.
    if cmdline.get("VIRTKIT_MODE").map(String::as_str) == Some("service") {
        return run_service(&cmdline, boot_config.as_ref());
    }

    maybe_ssh_serve(&cmdline);
    maybe_ctlfs(&cmdline);
    maybe_host_exec(&cmdline);
    maybe_ssh_agent(&cmdline);
    let serve = spawn_serve(socket, inactivity_timeout, None)?;
    // Start thread samplers after the last fork to keep children from inheriting locked state.
    // The server has not accepted commands yet, so all writes and memory demand remain covered.
    crate::fsmark::watch();
    crate::memmark::watch(cmdline.get("VIRTKIT_MEMMARK").map(String::as_str) == Some("1"));
    crate::oomkills::watch(); // Record guest kernel OOM kills for the host.
    start_stop_worker();
    install_term_handler();
    // Catch a host power-button press (the stop fallback when the exec channel is gone).
    crate::button::watch_power_button();
    supervise(serve)
}

/// The open-file hard limit PID 1 hands down, as systemd sets it (`DefaultLimitNOFILE`).
const NOFILE_HARD: libc::rlim_t = 524_288;

/// Keep the soft limit for `select()` users; raise the hard limit to at least [`NOFILE_HARD`].
fn nofile_limits(soft: libc::rlim_t, hard: libc::rlim_t) -> (libc::rlim_t, libc::rlim_t) {
    (soft, hard.max(NOFILE_HARD))
}

/// Raise `RLIMIT_NOFILE`'s hard limit from the kernel's 4096 for the whole guest. Nothing
/// else does in an agent-init guest, so a nested `vk`, which lifts its soft limit to the
/// hard one, can serve a source tree over virtio-fs.
fn raise_nofile_hard_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit/setrlimit read/write only the `rlimit` we pass.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return;
    }
    let (cur, max) = nofile_limits(lim.rlim_cur, lim.rlim_max);
    if max == lim.rlim_max {
        return;
    }
    let lim = libc::rlimit {
        rlim_cur: cur,
        rlim_max: max,
    };
    // SAFETY: as above.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
        warn!(
            "vk-agent init: raising the open-file hard limit to {max} failed: {}",
            io::Error::last_os_error()
        );
    }
}

/// Switch from the initramfs to the real root while staying PID 1. `VIRTKIT_PIVOT`
/// names the root device (e.g. `/dev/vda`), or `disk` to use this launch's root partition.
/// Returns `Ok(false)` on a legacy boot where the agent was
/// `init=`'d from inside the rootfs and `VIRTKIT_PIVOT` is absent.
///
/// This is the initramfs→real-root `switch_root` dance: the new root is mounted, moved
/// onto `/`, and `chroot`'d into. The initramfs (carrying our `/init`) is left hidden
/// underneath; this process keeps running and its binary stays reachable via
/// `/proc/self/exe` even though the path is gone — which is how the host re-invokes the
/// agent's `copy`/`mount`/`fsfreeze` subcommands without it being present in the image.
fn pivot_to_real_root(layout: Option<&DiskLayout>) -> Result<bool> {
    // /proc to read the cmdline, /dev for the root block-device node.
    let _ = std::fs::create_dir_all("/proc");
    let _ = mount("proc", "/proc", "proc", 0);
    let cmdline = read_cmdline();
    if cmdline.get("VIRTKIT_BOOT").map(String::as_str) == Some("initrd") {
        // Detach both early /proc mounts before /init mounts its own and moves it
        // into the new root. Otherwise the old mounts stay in the initramfs.
        // SAFETY: a NUL-terminated literal path; a failure ends the loop.
        while unsafe { libc::umount2(c"/proc".as_ptr(), libc::MNT_DETACH) } == 0 {}
        let timeout = cmdline
            .get("VIRTKIT_INITRD_TIMEOUT")
            .and_then(|s| s.parse().ok())
            .map_or(INITRD_ROOT_TIMEOUT, Duration::from_secs);
        root_from_distro_initrd(timeout)?;
        return Ok(true);
    }
    let Some(dev) = cmdline.get("VIRTKIT_PIVOT").cloned() else {
        return Ok(false);
    };
    let dev = if dev == "disk" {
        layout
            .and_then(|l| l.root.clone())
            .context("VIRTKIT_PIVOT=disk, and no disk layout names a root partition")?
    } else {
        dev
    };
    let _ = std::fs::create_dir_all("/dev");
    let _ = mount("devtmpfs", "/dev", "devtmpfs", 0);
    publish_modprobe();
    // devtmpfs alone leaves /dev/fd and friends absent, and the entrypoint this path
    // hands PID 1 to is a shell script as often as not: a `<(…)` in it would fail on
    // /dev/fd/<n> until the image's own init got around to creating the links.
    link_dev_std_fds();
    std::fs::create_dir_all("/newroot")?;
    // Wait for the disk driver to expose the root partition.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !Path::new(&dev).exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    // If the image kernel builds btrfs as a module, preinit must load it before this mount.
    let fstype = vk_core::fsprobe::fstype_of(Path::new(&dev))
        .with_context(|| format!("reading the superblock of {dev}"))?
        .with_context(|| format!("{dev}: the superblock is neither ext4 nor btrfs"))?;
    mount(&dev, "/newroot", fstype, 0)
        .with_context(|| format!("mounting real root {dev} ({fstype})"))?;
    // Reclaim the guest initrd before the pivot hides it for the rest of the boot.
    // The running agent remains accessible through /proc/self/exe after unlinking.
    if cmdline.get("VIRTKIT_BOOT").map(String::as_str) == Some("disk") {
        free_initramfs(Path::new("/"));
    }
    std::env::set_current_dir("/newroot").context("chdir /newroot")?;
    mount(".", "/", "", libc::MS_MOVE).context("mount --move /newroot /")?;
    let rc = unsafe { libc::chroot(c".".as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("chroot into the new root");
    }
    std::env::set_current_dir("/").context("chdir / after chroot")?;
    info!("vk-agent init: pivoted into real root {dev}");
    Ok(true)
}

/// File where the `run-init` stand-in writes the mounted root's path.
const INITRD_ROOT: &str = "/virtkit-root";
/// Fallback when the host omits `VIRTKIT_INITRD_TIMEOUT` (seconds). The initrd
/// may need to unlock a disk and wait for its devices.
const INITRD_ROOT_TIMEOUT: Duration = Duration::from_secs(110);

/// Run the initrd's `/init` as a child to mount the root, for example on LUKS or
/// LVM. It moves `/dev`, `/run`, `/sys` and `/proc` into the root, then execs
/// `run-init`. vk's stand-in writes the root path to [`INITRD_ROOT`] and exits,
/// leaving the agent to take over. This requires `/sbin` to point to `usr/sbin`.
/// On an unmerged initrd, the original `run-init` refuses to run outside PID 1.
fn root_from_distro_initrd(timeout: Duration) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    let _ = std::fs::remove_file(INITRD_ROOT);
    // On timeout, kill /init and any helpers still in its process group.
    let mut child = std::process::Command::new("/init")
        .process_group(0)
        .spawn()
        .context("starting the initrd's /init")?;
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait().context("waiting for the initrd's /init")? {
            break st;
        }
        if std::time::Instant::now() > deadline {
            // SAFETY: kill(2) on the group this process just made.
            unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
            let _ = child.wait();
            bail!(
                "the initrd's /init mounted no root within {}s",
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let root = match std::fs::read_to_string(INITRD_ROOT) {
        Ok(root) if status.success() && !root.trim().is_empty() => root.trim().to_string(),
        _ => bail!("the initrd's /init ended ({status}) without mounting the root"),
    };
    // Require a separate filesystem before cleanup could empty a directory
    // on the initramfs mistaken for the mounted root.
    let dev = |p: &str| std::fs::symlink_metadata(p).map(|m| m.dev()).ok();
    if !root.starts_with('/')
        || dev(&root).is_none()
        || dev(&root) == dev("/")
        || dev(&root) == dev(&format!("{root}/.."))
    {
        bail!("the initrd's /init named {root:?}, which is no mounted root");
    }
    // Reclaim the initramfs files and modules from RAM, as switch_root does.
    free_initramfs(Path::new("/"));
    std::env::set_current_dir(&root).with_context(|| format!("chdir {root}"))?;
    mount(".", "/", "", libc::MS_MOVE).with_context(|| format!("mount --move {root} /"))?;
    // SAFETY: chroot(2) on a NUL-terminated literal path.
    let rc = unsafe { libc::chroot(c".".as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("chroot into the new root");
    }
    std::env::set_current_dir("/").context("chdir / after chroot")?;
    // Standard fds may still refer to the old console or be closed if the
    // initramfs had none. Use the new root's console for the handoff.
    reopen_console();
    // A later `ro` can override vk's `rw`. Setup and `prepare` need a writable
    // root until the read-only handoff.
    let flags = statvfs_flags("/")?;
    if flags & libc::ST_RDONLY != 0 {
        mount("", "/", "", libc::MS_REMOUNT | ms_flags(flags))
            .context("remounting the root read-write")?;
    }
    info!("vk-agent init: took the root the initrd mounted at {root}");
    Ok(())
}

/// Remove initramfs files under `dir`, skipping other filesystems such as the new root and `/proc`.
fn free_initramfs(dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    let Ok(dev) = std::fs::symlink_metadata(dir).map(|m| m.dev()) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(md) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if md.dev() != dev {
            continue;
        }
        if md.is_dir() {
            free_initramfs(&path);
            let _ = std::fs::remove_dir(&path);
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Point stdin, stdout and stderr at `/dev/console`.
fn reopen_console() {
    // SAFETY: open/dup2/close on a NUL-terminated path and descriptors this process owns.
    unsafe {
        let fd = libc::open(c"/dev/console".as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        if fd < 0 {
            warn!(
                "vk-agent init: opening /dev/console: {}",
                io::Error::last_os_error()
            );
            return;
        }
        for target in 0..3 {
            if libc::dup2(fd, target) < 0 {
                warn!(
                    "vk-agent init: pointing fd {target} at /dev/console: {}",
                    io::Error::last_os_error()
                );
            }
        }
        if fd > 2 {
            libc::close(fd);
        }
    }
}

/// A remount clears omitted flags such as nosuid, nodev, noexec and the atime policy.
/// The caller sets read-only separately.
fn mount_flags_of(path: &str) -> Result<libc::c_ulong> {
    Ok(ms_flags(statvfs_flags(path)?))
}

fn statvfs_flags(path: &str) -> Result<libc::c_ulong> {
    let c = CString::new(path).context("a mountpoint with a NUL")?;
    // SAFETY: statvfs is plain data, valid zeroed, and statvfs writes only the struct passed.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("statvfs {path}"));
    }
    Ok(st.f_flag)
}

// statvfs and mount flags the libc crate does not name for musl.
const ST_NOSYMFOLLOW: libc::c_ulong = 0x2000;
const MS_NOSYMFOLLOW: libc::c_ulong = 0x100;
const ST_RELATIME: libc::c_ulong = 0x1000;

/// The mount flags matching statvfs's `f_flag`, read-only aside.
fn ms_flags(f_flag: libc::c_ulong) -> libc::c_ulong {
    [
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_SYNCHRONOUS, libc::MS_SYNCHRONOUS),
        (libc::ST_NOATIME, libc::MS_NOATIME),
        (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
        (ST_NOSYMFOLLOW, MS_NOSYMFOLLOW),
        (ST_RELATIME, libc::MS_RELATIME),
    ]
    .iter()
    .filter(|(st_flag, _)| f_flag & st_flag != 0)
    .fold(0, |acc, (_, ms)| acc | ms)
}

/// Image-init handoff (`vk run --init image|entrypoint`): pivot into the real root,
/// apply the virtkit-provided setup the image's init won't do itself (the guest's name,
/// host volume mounts, symlinks, the ssh and exec serves, image env), fork a reparented
/// `vk-agent serve`, then exec what `axis` names — the image's own init (systemd), or its
/// entrypoint — so that becomes PID 1.
///
/// What is applied is that list and nothing more — whatever takes PID 1 next brings the
/// rest of the machine up itself (/dev/pts, /run, loopback, tmpfs scratch), the way an init
/// does. An entrypoint that needs those *without* exec'ing an init belongs in
/// `VIRTKIT_MODE=service`, which sets them up and forks it. `/run` is the exception when
/// the boot publishes environment files, a compose control fs or socket volumes there:
/// [`claim_run_tmpfs`] mounts it first so those survive the handoff.
///
/// Any modular image kernel's boot-critical modules are already loaded by the caller
/// (`run_init`) before this runs — they must precede the pivot, which mounts the ext4
/// rootfs at `/dev/vda`. The serves are forked just before the exec; once the exec hands
/// PID 1 over, they reparent to the new PID 1 and keep carrying the run's `-- <cmd>` /
/// ssh over vsock. The guest's assigned address is applied before the handoff (see
/// `configure_network_fullvm`); everything else about the network stays the image's.
fn run_full_vm(
    socket: &SocketAddr,
    cmdline: &HashMap<String, String>,
    boot_config: Result<Option<RunConfig>>,
    axis: ImageInit,
    root_ro: bool,
) -> Result<()> {
    // Logged now, refused at the handoff: the config may have carried a `prepare` the image's
    // init counts on, so its init does not start without it. The other axes go on without it,
    // as they always have.
    let (cfg, cfg_error) = match boot_config {
        Ok(cfg) => (cfg, None),
        Err(e) => {
            warn!("vk-agent image-init: {e:#}");
            (None, Some(e))
        }
    };
    let cfg = cfg.as_ref();
    // The pivot is mandatory here: the whole point is to hand off to something in the
    // image — its own /sbin/init, or its entrypoint — and neither exists anywhere but the
    // real root. Unlike the serve-mode path (which can keep serving in place), continuing
    // without the pivot would just exec the initramfs's own tree — so fail loudly instead.
    // Read the layout before the pivot hides the initramfs.
    let disk_layout = match cmdline.get("VIRTKIT_BOOT").map(String::as_str) {
        Some("disk" | "initrd") => Some(DiskLayout::read()?),
        _ => None,
    };
    pivot_to_real_root(disk_layout.as_ref()).context("vk-agent image-init: pivot to real root")?;
    // Re-mount /proc and /dev in the pivoted root before the setup below: the
    // pivot's MS_MOVE hid the initramfs mounts, so the new root has neither. /proc
    // is needed because `spawn_serve` execs `/proc/self/exe` (else exit 127); /dev
    // (devtmpfs) is needed for the device nodes the setup opens. systemd re-mounts these
    // after the handoff (already-mounted is fine).
    // The initrd already moved /proc and /dev into its root. Keep their mount options.
    if cmdline.get("VIRTKIT_BOOT").map(String::as_str) != Some("initrd") {
        let _ = std::fs::create_dir_all("/proc");
        let _ = mount("proc", "/proc", "proc", 0);
        let _ = std::fs::create_dir_all("/dev");
        let _ = mount("devtmpfs", "/dev", "devtmpfs", 0);
        publish_modprobe();
        mount_module_tree();
    }
    // Re-create the /dev/fd links directly rather than relying on the pre-pivot
    // devtmpfs (which carries them across this remount only because devtmpfs is a
    // single kernel-global instance, not a fresh tree per mount) — idempotent, and
    // keeps this call site correct even if that pivot ever changes.
    link_dev_std_fds();
    // /sys too: the interface state the setup below reads lives there
    // (/sys/class/net/<iface>), so without it the agent cannot see even the VMM's own
    // eth0 — it would look absent until the image's init mounted sysfs, long after the
    // handoff. Worth a warning, unlike the two above: the only symptom of a missing /sys
    // is an eth0 that never appears.
    // The initrd also moves /sys into its root.
    let _ = std::fs::create_dir_all("/sys");
    let initrd_root = cmdline.get("VIRTKIT_BOOT").map(String::as_str) == Some("initrd");
    if !initrd_root
        && let Err(e) = mount("sysfs", "/sys", "sysfs", 0)
        && e.raw_os_error() != Some(libc::EBUSY)
    {
        warn!("vk-agent image-init: mounting /sys failed: {e} — eth0 will look absent");
    }

    // Try to mount supported fstab entries before `prepare` can install a kernel
    // under the root filesystem's /boot directory.
    if matches!(
        cmdline.get("VIRTKIT_BOOT").map(String::as_str),
        Some("disk" | "initrd")
    ) {
        mount_fstab();
    }

    // Apply only the virtkit-provided setup the image's own init won't do: the guest's name
    // (until the image's own init sets one), host volume mounts (`--volume`/`--workdir`),
    // symlinks, eth0's address on the vk switch, and the run's env (so the served command
    // and ssh sessions inherit it). Each is a no-op unless its cmdline param is set.
    //
    // The name first, because what runs next reads it: an entrypoint that prepares the
    // machine (an appliance assembling itself) asks for the hostname long before any init
    // would set one, and without this it reads the kernel default `(none)` — which is not
    // a valid hostname to pass on. An image that ships /etc/hostname renames the host once
    // its own init applies that, leaving the /etc/hosts self-entry under the name set here —
    // harmless (it never shadows a *.lan DNS answer), and what the default path already does.
    set_hostname(cmdline);
    write_self_hosts(cmdline);
    let legacy_env = load_legacy_image_env();
    export_default_run_user();
    apply_boot_config(cfg);
    // Before the shares: a volume under /run must land on that tmpfs. Before the environment
    // is published there, too.
    claim_run_tmpfs(cmdline, cfg.is_some());
    publish_env(cfg, legacy_env, cmdline, Pid1::Image);
    let image_dirs = disk_image_dirs(cmdline);
    let mut disk_freeze = mount_virtiofs(cmdline)?;
    disk_freeze.extend(mount_disks(cmdline, image_dirs)?);
    let _ = DISK_MOUNTS.set(disk_freeze);
    apply_symlinks(cmdline);
    configure_network_fullvm(cmdline);
    // Check after volume setup because a volume can cover the fstab mount.
    let boot_check = match disk_layout.as_ref().map(|l| l.boot.as_deref()) {
        None => Ok(()),
        Some(Some(dev)) => verify_boot_mount(dev),
        Some(None) => Err(anyhow::anyhow!("the disk layout names no /boot partition")),
    };

    // Fork vsock services before exec so they reparent to systemd and keep serving:
    // ssh-serve, host-agent and socket forwarders, the compose control fs, and exec.
    // Each optional service is gated on its cmdline parameter.
    maybe_ssh_serve(cmdline);
    maybe_ssh_agent(cmdline);
    maybe_socket_volumes(cmdline);
    maybe_ctlfs(cmdline);
    // Isolate the trimmer's debugfs mount so it cannot race the image init's mount.
    maybe_reclaim(cmdline, true);
    // The image's init gets its link to the exec server, which reports over it, first, that
    // it listens.
    let link = (axis == ImageInit::Init).then(crate::handoff::Link::new);
    let serve_end = link
        .as_ref()
        .and_then(|l| l.as_ref().ok())
        .map(|(_, theirs)| std::os::fd::AsRawFd::as_raw_fd(theirs));
    let serve = spawn_serve(socket, None, serve_end)?;
    // The server's end closes here, so no later child inherits it. PID 1's is held until the
    // exec closes it.
    let (mut link, link_error) = match link.map(|l| l.map(|(link, _theirs)| link)) {
        None => (None, None),
        Some(Ok(link)) => (Some(link), None),
        Some(Err(e)) => (None, Some(e)),
    };
    // Start the exec server before handling a failed check so the guest can be inspected.
    let boot_check = match (axis, boot_check) {
        (ImageInit::Init, check) => check,
        (_, Err(e)) => return hold_failed_handoff(serve, None, &e),
        (_, Ok(())) => Ok(()),
    };
    if axis == ImageInit::Init
        && let Err(e) = ready_for_init(
            link.as_mut(),
            link_error,
            cfg,
            cfg_error.as_ref(),
            boot_check,
            root_ro.then_some(if disk_layout.is_some() {
                RoRemount::Mount
            } else {
                RoRemount::Superblock
            }),
            serve,
        )
    {
        return hold_failed_handoff(serve, link.as_mut(), &e);
    }

    // Only the entrypoint axis chdirs: /sbin/init neither has nor wants a workdir. It
    // precedes the exec so a relative entrypoint (`./prepare.sh`) resolves there.
    if let (ImageInit::Entrypoint, Some(cfg)) = (axis, cfg) {
        chdir_workdir(cfg);
    }
    let drop_ids = (axis == ImageInit::Entrypoint)
        .then(|| drop_ids_for_user(cfg.map_or("", |c| c.user.as_str())))
        .flatten();
    let candidates = image_init_candidates(axis, cmdline, cfg, drop_ids);
    // The image's own init is the one candidate of its axis: an exec of it that returns is a
    // handoff that failed, reported and held like any other, rather than PID 1 exiting.
    if axis == ImageInit::Init {
        let [init] = candidates.as_slice() else {
            unreachable!("the init axis offers the image's init alone");
        };
        info!("vk-agent image-init: exec {init:?} (it takes PID 1)");
        if let Some(l) = link.as_mut() {
            l.report_exec();
        }
        let e = anyhow::anyhow!("exec {init:?}: {}", try_exec_argv(init));
        return hold_failed_handoff(serve, link.as_mut(), &e);
    }
    exec_first(&candidates) // never returns
}

/// How long the handoff waits for the exec server to listen, so the host can watch `prepare`
/// from the start. A healthy server listens in milliseconds.
const SERVE_LISTEN_WAIT: Duration = Duration::from_secs(30);

/// The image's init requires a valid boot config if present and, on disk boots, `/boot`
/// at the boot partition's root. Any configured `prepare` must
/// run to success once the exec server listens, then `/` remounted read-only if the cmdline
/// asks — last, so the setup and `prepare` could still write it, and an init handed a
/// read-only `/`, as a real boot hands it one, remounts it rw itself. A stop that came in
/// meanwhile wins over the handoff.
fn ready_for_init(
    link: Option<&mut crate::handoff::Link>,
    link_error: Option<anyhow::Error>,
    cfg: Option<&RunConfig>,
    cfg_error: Option<&anyhow::Error>,
    boot_check: Result<()>,
    root_ro: Option<RoRemount>,
    serve: libc::pid_t,
) -> Result<()> {
    if let Some(e) = cfg_error {
        bail!("the boot config: {e:#}");
    }
    boot_check?;
    let prepare = cfg
        .map(|c| c.handoff.prepare.as_slice())
        .filter(|argv| !argv.is_empty());
    // Read whether or not `prepare` needs it: left unread, the server's word would make the
    // exec's close of this end reset the server's, losing the `exec` report before it.
    match (link, link_error) {
        (Some(link), _) => link.wait_listening(SERVE_LISTEN_WAIT)?,
        (None, Some(e)) if prepare.is_some() => {
            bail!("{e:#}: prepare would run before the host could watch it")
        }
        (None, Some(e)) => warn!("vk-agent image-init: {e:#} — the handoff goes unreported"),
        (None, None) => {}
    }
    if let Some(prepare) = prepare {
        run_prepare(prepare, serve)?;
    }
    if let Some(how) = root_ro {
        remount_root_read_only(how)?;
    }
    // Checked last, just before the exec: a stop accepted during the remount above must end
    // the machine, not be dropped by an init that never heard of it. Only a stop between
    // this check and the exec itself still is.
    if STOP_REQUESTED.load(std::sync::atomic::Ordering::SeqCst) {
        wait_out_stop();
    }
    Ok(())
}

/// A stop is under way: the stop worker, or the alarm it armed, ends the machine.
fn wait_out_stop() -> ! {
    loop {
        // SAFETY: pause(2) has no failure mode that matters here.
        unsafe { libc::pause() };
    }
}

/// Set when the exec server exits while `prepare` runs, so a failed handoff does not hold a
/// guest no one can reach.
static SERVE_EXITED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Run the boot config's `prepare` to completion: as root, from `/`, on the root the setup
/// ran on, with the exec channel already up to watch it. A stop while it runs is honored as
/// the service path honors one — SIGTERM to it, then the machine ends — never by handing over.
/// Every child is reaped meanwhile, as PID 1 does, orphans `prepare` leaves included.
fn run_prepare(argv: &[String], serve: libc::pid_t) -> Result<()> {
    use std::sync::atomic::Ordering::SeqCst;
    info!("vk-agent image-init: prepare {argv:?}");
    // SAFETY: fork(2); the child only execs, or exits 127.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("forking prepare: {}", io::Error::last_os_error());
    }
    if pid == 0 {
        exec_argv(argv);
    }
    SERVICE_PID.store(pid, SeqCst);
    // After the fork, which must not inherit the stop worker's thread.
    arm_stop_handling();
    let status = loop {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid(2) into a local.
        let reaped = unsafe { libc::waitpid(-1, &mut status, 0) };
        if reaped == pid {
            break status;
        }
        if reaped == serve {
            warn!("vk-agent image-init: the exec server exited (status {status}) during prepare");
            SERVE_EXITED.store(true, SeqCst);
        }
        if reaped < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINTR) {
                bail!("waiting for prepare: {e}");
            }
        }
    };
    if STOP_REQUESTED.load(SeqCst) {
        if end_on_service_exit() {
            poweroff();
        }
        // The stop worker ends the machine once the workloads' grace is over.
        wait_out_stop();
    }
    SERVICE_PID.store(0, SeqCst);
    if libc::WIFEXITED(status) {
        match libc::WEXITSTATUS(status) {
            0 => Ok(()),
            code => bail!("prepare {argv:?} exited {code}"),
        }
    } else {
        bail!(
            "prepare {argv:?} was killed by signal {}",
            libc::WTERMSIG(status)
        )
    }
}

/// Arm the stop path once: the stop worker, the signal handlers and the power-button watch.
/// The first two start threads, so only after the last fork that must not inherit them.
fn arm_stop_handling() {
    static ARMED: std::sync::Once = std::sync::Once::new();
    ARMED.call_once(|| {
        start_stop_worker();
        install_term_handler();
        crate::button::watch_power_button();
    });
}

/// Whether the kernel cmdline asks for a read-only root: its last bare `ro` or `rw`, as the
/// kernel and initramfs-tools read it, up to the `--` that starts init's own arguments.
fn root_read_only(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .take_while(|tok| *tok != "--")
        .filter_map(|tok| match tok {
            "ro" => Some(true),
            "rw" => Some(false),
            _ => None,
        })
        .last()
        .unwrap_or(false)
}

/// What `root: ro` makes read-only at the handoff.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RoRemount {
    /// The root's filesystem, as the kernel's `ro` mounts it.
    Superblock,
    /// Only the `/` mount, preserving its existing mount flags where available.
    /// Sibling btrfs subvolumes such as `/var` and `/home` can stay writable.
    Mount,
}

/// How long [`remount_root_read_only`] waits out a writer still holding a file on `/` open.
const RO_REMOUNT_WAIT: Duration = Duration::from_secs(5);

/// Remount `/` read-only for the image's init. Setup children may still have files
/// open for writing, so retry EBUSY for up to [`RO_REMOUNT_WAIT`].
fn remount_root_read_only(how: RoRemount) -> Result<()> {
    let flags = if how == RoRemount::Mount {
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | mount_flags_of("/")?
    } else {
        libc::MS_REMOUNT | libc::MS_RDONLY
    };
    let deadline = std::time::Instant::now() + RO_REMOUNT_WAIT;
    loop {
        // SAFETY: sync(2) has no failure mode.
        unsafe { libc::sync() };
        match mount("", "/", "", flags) {
            Ok(()) => {
                info!("vk-agent image-init: remounted / read-only for the handoff");
                return Ok(());
            }
            Err(e)
                if e.raw_os_error() == Some(libc::EBUSY)
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => bail!(
                "remounting / read-only: a process still had a file on it open for writing \
                 after {}s",
                RO_REMOUNT_WAIT.as_secs()
            ),
            Err(e) => return Err(e).context("remounting / read-only"),
        }
    }
}

/// The handoff cannot go ahead. Rather than hand PID 1 to an init on a machine it was not
/// promised, keep it, with the exec channel already serving, so the guest can be inspected
/// and still stops when the host asks — as the default path does — and tell the exec server
/// why, for the host to read in its status. The machine ends with the exec server.
fn hold_failed_handoff(
    serve: libc::pid_t,
    link: Option<&mut crate::handoff::Link>,
    e: &anyhow::Error,
) -> Result<()> {
    log::error!("vk-agent image-init: {e:#} — not handing PID 1 over; holding for inspection");
    if let Some(link) = link {
        link.report_failed(&format!("{e:#}"));
    }
    if SERVE_EXITED.load(std::sync::atomic::Ordering::SeqCst) {
        log::error!(
            "vk-agent image-init: no exec server left to inspect it with — ending the machine"
        );
        poweroff();
    }
    arm_stop_handling();
    supervise(serve)
}

/// Become the first candidate that execs. `execvp` returns only when it failed, leaving
/// this process untouched, so it is what decides whether the image can actually become a
/// candidate — a probe here would have to predict PATH lookup, the execute bit, and a
/// shebang's interpreter, and be wrong about all three between the check and the exec.
/// Never returns: PID 1 exiting is a kernel panic, so the last candidate's failure is
/// terminal and [`exec_argv`] reports it.
fn exec_first(candidates: &[Vec<String>]) -> ! {
    let (last, rest) = candidates
        .split_last()
        .expect("image_init_candidates always offers the image's init");
    for argv in rest {
        info!("vk-agent image-init: exec {argv:?} (it takes PID 1)");
        let e = try_exec_argv(argv);
        warn!("vk-agent image-init: exec {argv:?} failed: {e} — trying the next candidate");
    }
    info!("vk-agent image-init: exec {last:?} (it takes PID 1)");
    exec_argv(last)
}

/// What PID 1 becomes after the handoff, as [`ImageInit`] names it — in preference order,
/// since only the exec itself can tell whether the image really carries a candidate.
///
/// [`ImageInit::Init`] offers the image's own init alone: the boot config's `handoff.init`
/// argv if it has one, else `VIRTKIT_HANDOFF` if the host named one, else `/sbin/init`. An
/// image booted for its own init and missing it is broken: PID 1 reports the failed exec and
/// holds the guest for inspection ([`hold_failed_handoff`]).
///
/// [`ImageInit::Entrypoint`] leads with the image's ENTRYPOINT+CMD (merged host-side with
/// any compose override), exec'd — NOT forked as `VIRTKIT_MODE=service` does — so an
/// entrypoint that sets the machine up and then execs systemd hands PID 1 straight on.
/// Service mode cannot do that: systemd refuses to run anywhere but PID 1, which the agent
/// holds there. The entrypoint keeps root unless the image's passwd lists the `USER` and its
/// `setpriv` can switch to those IDs. In service mode, [`service_user`] and the child enforce
/// `USER` even without `setpriv`. An entrypoint that execs an init
/// still needs root, and an image declaring otherwise is broken under `docker run` too. A
/// host share carries no id map, so a non-root uid cannot create files in one.
///
/// The image's init and then a shell follow it, so an image with no entrypoint to exec — or
/// one PID 1 cannot exec — reaches a debuggable guest rather than exiting 127 from PID 1 and
/// panicking the kernel, the same ladder [`service_argv`] climbs. A drop spends that ladder:
/// PID 1 becomes `setpriv`, which execs and only then reports, so anything it finds wrong is
/// terminal. That is why [`drop_ids_for_user`] settles the drop before the exec and hands
/// over ids it has already resolved.
fn image_init_candidates(
    axis: ImageInit,
    cmdline: &HashMap<String, String>,
    cfg: Option<&RunConfig>,
    drop_ids: Option<(u32, u32)>,
) -> Vec<Vec<String>> {
    let init = vec![
        cmdline
            .get("VIRTKIT_HANDOFF")
            .cloned()
            .unwrap_or_else(|| "/sbin/init".to_string()),
    ];
    if axis == ImageInit::Init {
        return vec![
            cfg.map(|c| c.handoff.init.clone())
                .filter(|argv| !argv.is_empty())
                .unwrap_or(init),
        ];
    }
    let mut candidates = Vec::new();
    // ENTRYPOINT+CMD and the USER that owns them come from the same config.
    if let Some((entrypoint, user)) = cfg
        .map(|c| (c.argv(), c.user.as_str()))
        .filter(|(argv, _)| !argv.is_empty())
    {
        // Only this candidate is dropped to the USER: the init below it must be root, and so
        // must the debug shell that follows, or a mis-declared image would land somewhere it
        // cannot work at all.
        candidates.push(if let Some((uid, gid)) = drop_ids {
            info!(
                "vk-agent image-init: entrypoint runs as the image's USER {user} ({uid}:{gid}), \
                 as `docker run` does — an entrypoint that execs an init needs root (declare \
                 `user: root` to keep it)"
            );
            setpriv_wrap(entrypoint, &uid.to_string(), &gid.to_string())
        } else {
            entrypoint
        });
    } else {
        warn!("vk-agent image-init: no entrypoint in the boot config — falling back to the init");
    }
    candidates.push(init);
    candidates.push(vec!["/bin/sh".to_string()]);
    candidates
}

/// The ids to hand the entrypoint over as, or `None` to keep root. Settled before the exec
/// rather than discovered by it, because PID 1 becomes `setpriv`, which execs fine and only
/// then reports that it cannot become the user — and PID 1 exiting panics the kernel, so
/// [`exec_first`]'s ladder never gets its turn.
///
/// The USER has to have a passwd entry in the image: the ids come out of that entry, because
/// `setpriv --init-groups` looks the uid up itself and fails on a `USER 1000` no passwd knows,
/// and `--regid` given a name needs a group of that name, which a user's own primary group
/// need not have. Handing over `pw_uid`/`pw_gid` asks neither question. The image also has to
/// carry a `setpriv` that can make the drop, which is a question only the drop itself answers
/// — busybox provides the name without `--reuid`. Any miss keeps the entrypoint at root, with
/// the reason on the console.
fn drop_ids_for_user(user: &str) -> Option<(u32, u32)> {
    if user.is_empty() || user == "root" {
        return None;
    }
    let (uid, gid) = match passwd_ids(user) {
        // `USER 0` is root under another name; nothing to drop, and setpriv would be noise.
        Some((0, _)) => return None,
        Some(ids) => ids,
        None => {
            warn!(
                "vk-agent image-init: USER {user} has no passwd entry in the image — keeping root"
            );
            return None;
        }
    };
    if !setpriv_can_drop("setpriv", uid, gid) {
        warn!(
            "vk-agent image-init: no setpriv in the image that can drop to USER {user} \
             ({uid}:{gid}) — keeping root"
        );
        return None;
    }
    Some((uid, gid))
}

/// Whether `prog` can actually drop to `uid`/`gid`, asked by making the drop in a child that
/// does nothing but print a version. PID 1 cannot ask: it *becomes* `setpriv`, and a busybox
/// one — the name without the flags — execs fine and then exits, which panics the kernel.
/// Unlike the exec-time discovery [`exec_first`] relies on, a wrong answer here is safe: it
/// only keeps the entrypoint at root.
fn setpriv_can_drop(prog: &str, uid: u32, gid: u32) -> bool {
    let (uid, gid) = (uid.to_string(), gid.to_string());
    run_cmd(
        prog,
        &[
            "--reuid",
            &uid,
            "--regid",
            &gid,
            "--init-groups",
            "--",
            "/proc/self/exe",
            "--version",
        ],
    )
}

/// The image's own passwd entry for `user` — a name via `getpwnam`, a number via `getpwuid` —
/// as (uid, gid). `None` when the image's passwd does not have it.
fn passwd_ids(user: &str) -> Option<(u32, u32)> {
    // SAFETY: getpwnam/getpwuid return a pointer into a static buffer (single-threaded,
    // short-lived process); we read two fields before any further call.
    unsafe {
        let p = match user.parse::<u32>() {
            Ok(uid) => libc::getpwuid(uid),
            Err(_) => libc::getpwnam(CString::new(user).ok()?.as_ptr()),
        };
        if p.is_null() {
            return None;
        }
        Some(((*p).pw_uid, (*p).pw_gid))
    }
}

/// The image's own passwd home (`pw_dir`) for `user` — a name via `getpwnam`, a number via
/// `getpwuid`. `None` when the passwd has no entry or it carries no home.
fn passwd_home(user: &str) -> Option<std::ffi::OsString> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: as passwd_ids — the returned pointer is into a static buffer (single-threaded,
    // short-lived process); we read pw_dir before any further libc call.
    unsafe {
        let p = match user.parse::<u32>() {
            Ok(uid) => libc::getpwuid(uid),
            Err(_) => libc::getpwnam(CString::new(user).ok()?.as_ptr()),
        };
        if p.is_null() || (*p).pw_dir.is_null() {
            return None;
        }
        let bytes = std::ffi::CStr::from_ptr((*p).pw_dir).to_bytes();
        (!bytes.is_empty()).then(|| std::ffi::OsStr::from_bytes(bytes).to_os_string())
    }
}

/// Partitions the host selected for this launch. The root partition is omitted
/// when the guest's initrd mounts the root.
#[derive(Debug, Default, PartialEq)]
struct DiskLayout {
    boot: Option<String>,
    root: Option<String>,
}

impl DiskLayout {
    /// Read the host's [`vk_core::runcfg::DISK_LAYOUT`] from the initramfs.
    fn read() -> Result<Self> {
        let path = format!("/{}", vk_core::runcfg::DISK_LAYOUT);
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
        Ok(Self::parse(&text))
    }

    fn parse(text: &str) -> Self {
        let mut layout = DiskLayout::default();
        for line in text.lines() {
            match line.split_once('=') {
                Some(("boot", dev)) => layout.boot = Some(dev.to_string()),
                Some(("root", dev)) => layout.root = Some(dev.to_string()),
                // Only the host writes this file. Unknown lines can indicate a format mismatch.
                _ => warn!("vk-agent init: disk layout line {line:?} not understood"),
            }
        }
        layout
    }
}

/// Require `/boot` to expose the root of `dev`, where the host looks for kernels.
/// After a failed mount or a volume mounted over `/boot`, a kernel update can land elsewhere.
fn verify_boot_mount(dev: &str) -> Result<()> {
    /// An ext2 filesystem's root directory.
    const EXT2_ROOT_INO: u64 = 2;
    use std::os::unix::fs::MetadataExt;
    let want = std::fs::metadata(dev)
        .with_context(|| dev.to_string())?
        .rdev();
    let boot = std::fs::metadata("/boot").context("/boot")?;
    if boot.dev() != want {
        bail!(
            "/boot is not mounted from {dev}, the partition vk boots kernels from (no fstab \
             entry for it, a failed mount, or a volume over /boot?)"
        );
    }
    // A bind mount of a subdirectory has the same device number.
    if boot.ino() != EXT2_ROOT_INO {
        bail!("/boot is a directory of {dev}, not its root, where vk looks for kernels");
    }
    Ok(())
}

/// Use the guest's `mount` for fstab entries on btrfs, ext2, ext4 and vfat, including
/// subvolumes, /boot, data volumes and the ESP. Failures warn. On disk boots,
/// [`verify_boot_mount`] checks `/boot` after volume setup.
fn mount_fstab() {
    match std::process::Command::new("mount")
        .args(["-a", "-t", "btrfs,ext2,ext4,vfat"])
        .status()
    {
        Ok(st) if st.success() => info!("vk-agent image-init: mounted the fstab's filesystems"),
        Ok(st) => warn!("vk-agent image-init: mount -a: {st}"),
        Err(e) => warn!("vk-agent image-init: running mount -a: {e}"),
    }
}

/// Load [`vk_core::runcfg::MODPROBE_LIST`] with the guest initrd's modprobe and kernel modules.
/// The list spans boot configurations, so warn and continue when modprobe exits unsuccessfully.
/// A missing required module fails later at the root mount or exec channel. An unreadable list
/// or failure to run modprobe is fatal.
fn modprobe_listed() -> Result<()> {
    let path = format!("/{}", vk_core::runcfg::MODPROBE_LIST);
    let list = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    // modprobe reads parameters from /proc/cmdline and loaded-module state from /sys.
    // A sysfs mount failure still allows the load attempt.
    let _ = std::fs::create_dir_all("/sys");
    let _ = mount("sysfs", "/sys", "sysfs", 0);
    let mut loaded = 0;
    let mods: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    for m in &mods {
        match std::process::Command::new("modprobe").arg(m).status() {
            Ok(st) if st.success() => loaded += 1,
            Ok(st) => warn!("vk-agent preinit: modprobe {m}: {st}"),
            Err(e) => return Err(e).context("running the initrd's modprobe"),
        }
    }
    info!(
        "vk-agent preinit: modprobe loaded {loaded}/{} modules",
        mods.len()
    );
    // Detach sysfs before the pivot hides it. The real root mounts its own.
    // SAFETY: a NUL-terminated literal path; a failure only leaves the mount in place.
    while unsafe { libc::umount2(c"/sys".as_ptr(), libc::MNT_DETACH) } == 0 {}
    Ok(())
}

/// The `KBUILD_BUILD_USER@KBUILD_BUILD_HOST` from kernel/Dockerfile as it
/// appears in `/proc/version`.
const VK_KERNEL_BUILDER: &str = "(virtkit@virtkit)";
/// `BLKROGET` of <linux/fs.h>: whether a block device is read-only.
const BLKROGET: libc::c_ulong = 0x125e;
/// The program the kernel runs to load a module (`kernel.modprobe`).
const MODPROBE_SYSCTL: &str = "/proc/sys/kernel/modprobe";

/// Restrict vk's kernel to its own modules before starting guest workloads.
///
/// With `VIRTKIT_MODULES=<device>` on `cmdline`, [`pin_modules`] pins LoadPin
/// to the disk. Then [`publish_modprobe`] installs the agent as the on-demand
/// loader and [`make_module_nodes`] creates nodes that trigger module requests.
/// Both steps warn on failure. The agent then loads the boot modules (USB drivers and KVM)
/// selected by [`crate::modprobe::sets_of`]. Without the disk, [`lock_modules`]
/// disables loading.
///
/// Other kernels from an image, a disk or `--kernel` keep their own module
/// policy. `proc` is the path to `/proc`.
fn restrict_modules(cmdline: &str, proc: &Path) -> Result<()> {
    let Some(device) = crate::modprobe::disk_of(cmdline) else {
        return lock_modules(proc);
    };
    if !vk_kernel(proc)? {
        return Ok(());
    }
    let root = Path::new(crate::modprobe::BOOT_MOUNT);
    pin_modules(device, root)?;
    // Preinit pins the disk once per boot, before guest workloads start.
    let _ = PINNED.set(Pinned {
        device: device.to_string(),
        tree: crate::modprobe::tree_of(cmdline),
    });
    publish_modprobe();
    make_module_nodes(root);
    for set in crate::modprobe::sets_of(cmdline) {
        // A missing driver leaves the device unavailable but should not prevent boot.
        let names = std::fs::read_to_string(root.join("virtkit").join(set))
            .with_context(|| format!("the module set {set}"));
        match names {
            Ok(names) => {
                for name in names.split_whitespace() {
                    if let Err(e) = crate::modprobe::load(root, name, &[]) {
                        warn!("vk-agent preinit: loading {name} ({set}): {e}");
                    }
                }
            }
            Err(e) => warn!("vk-agent preinit: {e:#}"),
        }
    }
    Ok(())
}

/// Mount the module image on `device` at `root` and pin LoadPin to it.
///
/// LoadPin pins the first file's filesystem before the kernel checks the module
/// format. Try `modules.dep` first so its filesystem gets pinned even though the
/// index is invalid as a module. LoadPin then rejects other filesystems and
/// in-memory loads via `init_module(2)`. Loading the agent from another filesystem
/// must fail with `EPERM`. Abort if the probes indicate a missing or misplaced pin.
///
/// Check that the device is read-only so the pin lasts until reboot. A writable
/// device would leave `kernel.loadpin.enforce` writable. We can check and mount
/// by path because no other guest process can change it yet.
fn pin_modules(device: &str, root: &Path) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    // The initramfs needs devtmpfs. It may already be mounted (EBUSY).
    // If the device is still inaccessible, open reports its name.
    let _ = std::fs::create_dir_all("/dev");
    let _ = mount("devtmpfs", "/dev", "devtmpfs", 0);
    let disk = std::fs::File::open(device).with_context(|| format!("opening {device}"))?;
    let mut read_only: libc::c_int = 0;
    // SAFETY: BLKROGET writes one int through the pointer, which outlives the call.
    if unsafe { libc::ioctl(disk.as_raw_fd(), BLKROGET as _, &raw mut read_only) } != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("BLKROGET on {device}"));
    }
    if read_only == 0 {
        bail!("the module disk {device} is writable");
    }
    std::fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    let flags = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    mount(device, &root.to_string_lossy(), "cramfs", flags)
        .with_context(|| format!("mounting the module disk {device}"))?;

    let try_load = |path: &Path| -> Result<io::Error> {
        let file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        // SAFETY: `file` outlives the call and the parameters are a NUL-terminated string.
        let rc =
            unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), c"".as_ptr(), 0) };
        if rc == 0 {
            bail!("{} loaded as a module", path.display());
        }
        Ok(io::Error::last_os_error())
    };
    let pinned = try_load(&root.join("modules.dep"))?;
    if pinned.raw_os_error() == Some(libc::EPERM) {
        bail!("the kernel refuses to read the module disk: LoadPin is pinned elsewhere");
    }
    let refused = try_load(Path::new("/proc/self/exe"))?;
    if refused.raw_os_error() != Some(libc::EPERM) {
        bail!("LoadPin does not hold: a load from another filesystem failed with {refused}");
    }
    Ok(())
}

/// Whether this boot pinned LoadPin to the kernel's module image.
static PINNED: OnceLock<Pinned> = OnceLock::new();

/// The disk pinned by LoadPin and whether the host requested a second mount
/// at `/lib/modules/<release>`.
struct Pinned {
    device: String,
    tree: bool,
}

/// Install the agent as the kernel's loader at [`crate::modprobe::HELPER_PATH`].
/// Repeat for each new `/dev`. The file is shared across devtmpfs mounts, but
/// the bind mount that exposes the agent belongs to just one of them.
///
/// The kernel resolves the loader in PID 1's root and mount namespace even
/// after PID 1 changes programs. In a container with a private `/dev`, the path
/// is absent. A separate devtmpfs mount shows only the empty file. In either
/// case, programs such as iptables cannot run the helper directly via `kernel.modprobe`.
fn publish_modprobe() {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if PINNED.get().is_none() {
        return;
    }
    let path = crate::modprobe::HELPER_PATH;
    let publish = || -> io::Result<()> {
        let agent = std::fs::metadata("/proc/self/exe")?;
        let created = std::fs::OpenOptions::new()
            .create_new(true)
            .append(true)
            .mode(0o444)
            .open(path);
        match created {
            Ok(_) => {}
            // Another devtmpfs mount may have created the file. Check whether
            // this mount already exposes the agent.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let there = std::fs::symlink_metadata(path)?;
                if (there.dev(), there.ino()) == (agent.dev(), agent.ino()) {
                    return Ok(());
                }
                if !there.file_type().is_file() {
                    return Err(io::Error::other("not a regular file"));
                }
            }
            Err(e) => return Err(e),
        }
        mount("/proc/self/exe", path, "", libc::MS_BIND)?;
        // Read-only, so that nothing written to the path reaches the agent's file.
        let read_only = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
        mount("", path, "", read_only)?;
        std::fs::write(MODPROBE_SYSCTL, path)
    };
    if let Err(e) = publish() {
        warn!("vk-agent: no module loader at {path}: {e}");
    }
}

/// Create the nodes listed under `root` in the shared devtmpfs. Opening a node
/// requests its module, so the node already exists when the driver registers.
fn make_module_nodes(root: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let devname = match std::fs::read_to_string(root.join("modules.devname")) {
        Ok(devname) => devname,
        Err(e) => {
            warn!(
                "vk-agent preinit: no device nodes for the kernel's modules: modules.devname: {e}"
            );
            return;
        }
    };
    for node in crate::modprobe::device_nodes(&devname) {
        let path = Path::new("/dev").join(&node.name);
        if let Some(parent) = path.parent() {
            // A failure shows in mknod below.
            let _ = std::fs::create_dir_all(parent);
        }
        let kind = if node.block {
            libc::S_IFBLK
        } else {
            libc::S_IFCHR
        };
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            continue;
        };
        // Clear the umask just for mknod to preserve the requested mode.
        // No other thread can create files yet.
        // SAFETY: umask(2) cannot fail; a NUL-terminated path that outlives the call.
        let rc = unsafe {
            let umask = libc::umask(0);
            let rc = libc::mknod(
                c_path.as_ptr(),
                kind | node.mode,
                libc::makedev(node.major, node.minor),
            );
            libc::umask(umask);
            rc
        };
        if rc != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EEXIST) {
                warn!("vk-agent preinit: mknod {}: {e}", path.display());
            }
        }
    }
}

/// Mount vk's modules at `/lib/modules/<release>` so LVM, dockerd and scripts can
/// load them by name with the guest's `modprobe`. The mount covers only this release.
/// LoadPin already prevents loading modules from the underlying directory.
///
/// The host omits [`crate::modprobe::TREE_TOKEN`] during builds so creating the
/// mount point cannot leave a directory in the output image. Skip the mount if
/// a read-only root lacks the directory or symlinks redirect it away from the
/// expected paths under `/lib/modules` or `/usr/lib/modules`. Kernel requests
/// still work without this mount.
fn mount_module_tree() {
    let Some(pinned) = PINNED.get().filter(|pinned| pinned.tree) else {
        return;
    };
    let release = match std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(release) => release,
        Err(e) => {
            warn!("vk-agent init: no module tree: reading the kernel release: {e}");
            return;
        }
    };
    let target = Path::new("/lib/modules").join(release.trim());
    // Allow /lib -> usr/lib on merged-/usr systems. A link into /proc or /dev
    // could hide files the agent runs from. Check the deepest existing path
    // before creating anything, then check the completed directory.
    let in_place = |path: &Path, real: &Path| {
        real == path || real == Path::new("/usr").join(path.strip_prefix("/").unwrap_or(path))
    };
    let existing = target
        .ancestors()
        .find(|path| path.exists())
        .unwrap_or(Path::new("/"));
    match std::fs::canonicalize(existing) {
        Ok(real) if in_place(existing, &real) => {}
        Ok(real) => {
            info!(
                "vk-agent init: no module tree: {} leads to {}",
                existing.display(),
                real.display()
            );
            return;
        }
        Err(e) => {
            warn!("vk-agent init: no module tree: {}: {e}", existing.display());
            return;
        }
    }
    if let Err(e) = std::fs::create_dir_all(&target) {
        info!(
            "vk-agent init: no {} for the kernel's modules: {e}",
            target.display()
        );
        return;
    }
    let real = match std::fs::canonicalize(&target) {
        Ok(real) if in_place(&target, &real) => real,
        Ok(real) => {
            info!(
                "vk-agent init: no module tree: {} leads to {}",
                target.display(),
                real.display()
            );
            return;
        }
        Err(e) => {
            warn!("vk-agent init: no module tree: {}: {e}", target.display());
            return;
        }
    };
    let flags = libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if let Err(e) = mount(&pinned.device, &real.to_string_lossy(), "cramfs", flags) {
        warn!(
            "vk-agent init: mounting the kernel's modules at {}: {e}",
            real.display()
        );
    }
}

/// Identify vk's kernel under `proc`. Fail if `/proc/version` is unreadable.
fn vk_kernel(proc: &Path) -> Result<bool> {
    let version = std::fs::read_to_string(proc.join("version"))
        .context("reading /proc/version to tell whose kernel this is")?;
    Ok(version.contains(VK_KERNEL_BUILDER))
}

/// Without a module disk, set `kernel.modules_disabled=1` on vk's kernel
/// until reboot. Fail if [`vk_kernel`] cannot identify the kernel or if the
/// switch does not read back as 1.
///
/// Skip other kernels and builds of vk's kernel without module support.
fn lock_modules(proc: &Path) -> Result<()> {
    if !vk_kernel(proc)? {
        return Ok(());
    }
    // Use /proc/modules to detect module support.
    if !proc.join("modules").exists() {
        return Ok(());
    }
    let switch = proc.join("sys/kernel/modules_disabled");
    std::fs::write(&switch, "1").context("writing kernel.modules_disabled=1")?;
    let state = std::fs::read_to_string(&switch).context("reading kernel.modules_disabled")?;
    if state.trim() != "1" {
        bail!(
            "kernel.modules_disabled reads {:?} after writing 1",
            state.trim()
        );
    }
    Ok(())
}

/// Load the boot-critical modules listed (one absolute `.ko` path per line) in the
/// preinit's `/virtkit-modules`, in order. Runs while the initramfs is still the
/// root, so both the list and the `.ko` files are present. A single module failing
/// (or already loaded) never aborts the boot.
fn load_preinit_modules() {
    let list = match std::fs::read_to_string("/virtkit-modules") {
        Ok(list) => list,
        Err(e) => {
            warn!("vk-agent preinit: no /virtkit-modules ({e}) — loading no modules");
            return;
        }
    };
    let mods: Vec<&str> = list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut loaded = 0;
    for path in &mods {
        if insmod(path) {
            loaded += 1;
        }
    }
    info!(
        "vk-agent preinit: loaded {loaded}/{} preinit modules",
        mods.len()
    );
}

/// `insmod` one module via `finit_module(2)` (load straight from the open fd, no
/// params). `EEXIST`/`EBUSY` mean it is already loaded — fine. Any other error is
/// logged and skipped: a missing optional module must not stall the boot.
fn insmod(path: &str) -> bool {
    use std::os::unix::io::AsRawFd;
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            warn!("vk-agent preinit: opening module {path} failed: {e}");
            return false;
        }
    };
    let params = c"";
    // SAFETY: `file` outlives the call, so the fd is valid; params is a valid C string.
    let rc = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), params.as_ptr(), 0) };
    if rc == 0 {
        return true;
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EEXIST) | Some(libc::EBUSY) => true, // already loaded — fine
        _ => {
            warn!("vk-agent preinit: loading module {path} failed: {e}");
            false
        }
    }
}

/// The standard /dev file-descriptor symlinks. devtmpfs does not create these (a
/// container runtime/udev normally would), but shells rely on them: bash process
/// substitution `<(…)` opens /dev/fd/<n>, and scripts read /dev/stdin et al. Both init
/// paths need them — the image-init one before it hands PID 1 to a script that may use
/// either, since the init that would create them has not run yet.
fn link_dev_std_fds() {
    for (link, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        if !std::path::Path::new(link).exists()
            && let Err(e) = std::os::unix::fs::symlink(target, link)
        {
            warn!("vk-agent init: symlink {link} -> {target} failed: {e}");
        }
    }
}

/// Mount the kernel API filesystems a from-scratch rootfs lacks. Best effort:
/// each may already be mounted (the initrd/kernel set some up) — tolerate it.
fn mount_api_filesystems() -> Result<()> {
    // Mountpoint dirs we create here (that the base lacked, e.g. a FROM scratch image) are
    // recorded so `cleanup` can drop them before commit — otherwise an empty /proc, /sys,
    // /dev, /run, /tmp would litter the built image. Recorded after /run is mounted (the
    // registry lives on it). Pre-existing dirs (a normal debian/alpine base ships them) are
    // left untouched and kept.
    let mut created: Vec<&str> = Vec::new();
    // What an earlier boot of this image already claimed, read once for the whole table.
    let noted = crate::diskmount::ephemeral_registry();
    // (source, target, fstype, flags)
    let mounts: &[(&str, &str, &str, libc::c_ulong)] = &[
        ("proc", "/proc", "proc", 0),
        ("sysfs", "/sys", "sysfs", 0),
        ("devtmpfs", "/dev", "devtmpfs", 0),
        ("devpts", "/dev/pts", "devpts", 0),
        // POSIX shared memory: devtmpfs does not provide /dev/shm, but Python's
        // multiprocessing (shared_memory, semaphores) and other libs need it — without
        // it they fail with ENOENT on /dev/shm. tmpfs defaults to mode 1777 (like /tmp),
        // so an unprivileged process can create segments. Mounted after /dev exists.
        (
            "tmpfs",
            "/dev/shm",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
        ),
    ];
    for (src, target, fstype, flags) in mounts {
        if is_ephemeral_mountpoint(&noted, target) {
            created.push(target);
        }
        let _ = std::fs::create_dir_all(target);
        if let Err(e) = mount(src, target, fstype, *flags)
            && e.raw_os_error() != Some(libc::EBUSY)
        // EBUSY = already mounted (the common case for /proc /sys /dev)
        {
            warn!("vk-agent init: mount {fstype} on {target} failed: {e}");
        }
    }
    link_dev_std_fds();
    publish_modprobe();
    // Before the volumes: one at /lib/modules hides the tree.
    mount_module_tree();
    // /dev/kvm, when nested virtualization gave this guest one: devtmpfs creates it
    // root-only and there is no udev here to widen it, so an unprivileged in-guest
    // process (a `vk exec --user` shell, a CI job) could not boot a microVM of its own.
    // On vk's kernel, `restrict_modules` runs first and loads KVM for `--nested` guests.
    // Expect NotFound if KVM registered no device. Widening it is harmless: the isolation
    // boundary is the VM around this and no host access is handed out here.
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions("/dev/kvm", std::fs::Permissions::from_mode(0o666))
            && e.kind() != io::ErrorKind::NotFound
        {
            warn!("vk-agent init: chmod /dev/kvm failed: {e}");
        }
    }
    // /run and /tmp as fresh tmpfs, but recreate the image's baked top-level dirs so
    // a service's runtime dir survives — e.g. /run/redis (owned by redis) that redis
    // binds its unix socket into. systemd-tmpfiles would recreate these; we have no
    // systemd, and a bare tmpfs mount would hide them.
    //
    // /run gets the mount an init would have given it (RUN_TMPFS_FLAGS/RUN_TMPFS_DATA)
    // rather than the kernel tmpfs default: root's, as it is on any real system, and
    // bounded. /tmp keeps that default, where 1777 is what it should be.
    //
    // /tmp is the exception when a build hands us a disk-backed scratch device
    // (VIRTKIT_TMP_DEV): a build's RUN steps write bulk transient data (tar extractions,
    // ./configure) to /tmp, and a RAM tmpfs caps that at ½·guest-RAM. The device is a
    // separate, sparse ext4 disk — not RAM-bound, and never part of the stage snapshot — so
    // it stays a fresh mount that leaks nothing into the image.
    let tmp_dev = tmp_dev_from_cmdline();
    for target in ["/run", "/tmp"] {
        if is_ephemeral_mountpoint(&noted, target) {
            created.push(target);
        }
        let _ = std::fs::create_dir_all(target);
        let res = if target == "/tmp"
            && let Some(dev) = &tmp_dev
        {
            crate::diskmount::mount_rw(
                dev,
                std::path::Path::new(target),
                libc::MS_NOSUID | libc::MS_NODEV,
            )
            .and_then(|()| {
                // A freshly-made ext4's root is mode 0755 owned by root, but a kernel tmpfs
                // /tmp is 1777 (world-writable + sticky). Restore that so unprivileged RUN
                // steps (apt dropping to _apt, ./configure) can create temp files there.
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    std::path::Path::new(target),
                    std::fs::Permissions::from_mode(0o1777),
                )
            })
        } else if target == "/run" {
            mount_tmpfs_keep_dirs(target, RUN_TMPFS_FLAGS, RUN_TMPFS_DATA)
        } else {
            mount_tmpfs_keep_dirs(target, libc::MS_NOSUID | libc::MS_NODEV, "")
        };
        if let Err(e) = res
            && e.raw_os_error() != Some(libc::EBUSY)
        {
            // A build explicitly provisioned the disk-backed /tmp scratch (VIRTKIT_TMP_DEV):
            // if it will not mount, /tmp would silently stay on the (small, lineage-shared)
            // rootfs overlay and a bulk RUN write would later ENOSPC with no hint why. Fail
            // the boot instead — the build surfaces this as a boot failure with the console
            // tail, so the cause is visible rather than a mystery out-of-space mid-RUN.
            if target == "/tmp"
                && let Some(dev) = &tmp_dev
            {
                bail!(
                    "mounting the disk-backed /tmp scratch device {dev} failed: {e} — \
                     refusing to fall back to an on-rootfs /tmp (a bulk write would then \
                     exhaust the rootfs). Check that {dev} is a valid ext4 scratch disk."
                );
            }
            warn!("vk-agent init: mounting {target} failed: {e}");
        }
    }
    // Now that /run (the registry's tmpfs) is mounted, record the mountpoints we created
    // so the pre-commit cleanup can remove them from a FROM scratch image. A mountpoint that
    // is itself image content is recorded in the image as well as on tmpfs, so a build that
    // restores a mid-stage snapshot still knows the directory is the agent's and not the
    // base's. /dev/pts and /dev/shm are not: their entries live on the devtmpfs mounted over
    // /dev, so they never reach the image, and the next boot finds them missing again anyway.
    // Recording them there would put the registry file into every image built — even on a base
    // that ships every API mountpoint — and cost the host a re-push to take it back out.
    for target in created {
        let p = std::path::Path::new(target);
        if p.parent() == Some(std::path::Path::new("/")) {
            crate::diskmount::note_ephemeral(p);
        } else {
            crate::diskmount::note_created(p);
        }
    }
    Ok(())
}

/// Whether `target` is a mountpoint the agent owns rather than one the base image ships:
/// either it is not there yet, or an earlier boot of this image already recorded it as ours
/// in `noted` (the in-image registry) and a snapshot carried it here.
fn is_ephemeral_mountpoint(noted: &str, target: &str) -> bool {
    let p = std::path::Path::new(target);
    !p.exists() || crate::diskmount::noted_ephemeral_in(noted, p)
}

/// The disk-backed `/tmp` scratch device a build's `boot_session` passes as
/// `VIRTKIT_TMP_DEV=/dev/vdN`, or `None` for a plain run (tmpfs `/tmp`). Read straight from
/// `/proc/cmdline` because `/tmp` is mounted before the general cmdline parse.
fn tmp_dev_from_cmdline() -> Option<String> {
    std::fs::read_to_string("/proc/cmdline")
        .ok()?
        .split_whitespace()
        .find_map(|t| t.strip_prefix("VIRTKIT_TMP_DEV=").map(str::to_string))
}

/// Mount a fresh tmpfs on `target` with `data` as its tmpfs options (empty for the
/// kernel defaults), first snapshotting its underlying top-level directories (name, mode,
/// uid, gid) and recreating them on the new tmpfs — so a service's baked runtime dir
/// (e.g. /run/redis owned by redis) isn't hidden.
fn mount_tmpfs_keep_dirs(target: &str, flags: libc::c_ulong, data: &str) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut dirs: Vec<(std::ffi::OsString, u32, u32, u32)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(target) {
        for e in rd.flatten() {
            if let Ok(md) = e.metadata()
                && md.is_dir()
            {
                dirs.push((e.file_name(), md.mode(), md.uid(), md.gid()));
            }
        }
    }
    mount_data("tmpfs", target, "tmpfs", flags, data)?;
    for (name, mode, uid, gid) in dirs {
        let path = std::path::Path::new(target).join(&name);
        if std::fs::create_dir(&path).is_ok() {
            let _ = std::fs::set_permissions(&path, PermissionsExt::from_mode(mode & 0o7777));
            if let Some(p) = path.to_str() {
                unsafe { libc::chown(cstr(p).as_ptr(), uid, gid) };
            }
        }
    }
    Ok(())
}

/// `mount(2)` wrapper (source/target/fstype, no data).
pub(crate) fn mount(src: &str, target: &str, fstype: &str, flags: libc::c_ulong) -> io::Result<()> {
    let (c_src, c_tgt, c_fs) = (cstr(src), cstr(target), cstr(fstype));
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `mount(2)` with a filesystem-specific data string (e.g. tmpfs "size=64G,mode=0755").
fn mount_data(
    src: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
    data: &str,
) -> io::Result<()> {
    let (c_src, c_tgt, c_fs, c_data) = (cstr(src), cstr(target), cstr(fstype), cstr(data));
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            c_data.as_ptr().cast(),
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Mount the RAM scratch dirs named on the cmdline (VIRTKIT_TMPFS=/path:size[,/path:size],
/// e.g. /builds:64G). For job scratch (CI clones into /builds): guest memory is allocated
/// on demand and returned to the host when the VM is torn down, so an over-sized cap is
/// free. Each dir is chowned to the run user (the image USER) so a job stage
/// running as that user can write into it. Runs before the payload (service/systemd) so
/// the mounts are already in place.
fn apply_tmpfs(cmdline: &HashMap<String, String>) {
    let Some(spec) = cmdline.get("VIRTKIT_TMPFS") else {
        return;
    };
    let user = std::env::var("VIRTKIT_DEFAULT_RUN_USER").unwrap_or_default();
    for entry in spec.split(',').filter(|e| !e.is_empty()) {
        let Some((path, size)) = parse_tmpfs_entry(entry) else {
            warn!("vk-agent init: bad VIRTKIT_TMPFS entry {entry:?} (want /path:size)");
            continue;
        };
        let _ = std::fs::create_dir_all(path);
        let data = format!("size={size},mode=0755");
        let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME;
        if let Err(e) = mount_data("tmpfs", path, "tmpfs", flags, &data) {
            warn!("vk-agent init: tmpfs {path} (size={size}) failed: {e}");
            continue;
        }
        if !user.is_empty() && user != "root" {
            let owner = format!("{user}:{user}");
            let _ = run_cmd("chown", &[owner.as_str(), path]);
        }
        info!("vk-agent init: tmpfs {path} (size={size})");
    }
}

/// Validate one VIRTKIT_TMPFS entry "/path:size" → (path, size); None if malformed
/// (no ':', empty field, or a non-absolute path).
fn parse_tmpfs_entry(entry: &str) -> Option<(&str, &str)> {
    let (path, size) = entry.split_once(':')?;
    if path.is_empty() || size.is_empty() || !path.starts_with('/') {
        return None;
    }
    Some((path, size))
}

/// Apply sysctl settings from the standard config files (the systemd-sysctl job a
/// generic-boot guest has no systemd to run), so the rootfs's /etc/sysctl.d/*.conf
/// still takes effect in the VM — e.g. kernel.perf_event_paranoid for in-VM perf,
/// or a service's vm.overcommit_memory. Best effort: a key the guest kernel lacks or
/// won't accept is warned and skipped. Requires /proc mounted (call after the API
/// mounts). The guest has its own kernel, so these touch only the VM.
fn apply_sysctls() {
    // Lowest precedence first so a later (higher-precedence) write wins; an exact
    // systemd cross-directory same-name shadow is not reproduced (not needed here).
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    for dir in ["/usr/lib/sysctl.d", "/etc/sysctl.d", "/run/sysctl.d"] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut confs: Vec<_> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "conf"))
                .collect();
            confs.sort();
            files.append(&mut confs);
        }
    }
    files.push(std::path::PathBuf::from("/etc/sysctl.conf"));

    for f in &files {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let (path, value) = (sysctl_path(key), value.trim());
            if let Err(e) = std::fs::write(&path, value) {
                warn!("vk-agent init: sysctl {}={value} failed: {e}", key.trim());
            }
        }
    }
}

/// Map a sysctl key to its /proc/sys path: '.' separators become '/', a leading '-'
/// (the "ignore errors" marker) is stripped, and a key already written with '/' is
/// taken as-is.
fn sysctl_path(key: &str) -> String {
    let key = key.trim().trim_start_matches('-').trim();
    let rel = if key.contains('/') {
        key.to_string()
    } else {
        key.replace('.', "/")
    };
    format!("/proc/sys/{rel}")
}

/// Parse /proc/cmdline into KEY=VALUE pairs (bare flags are ignored).
fn read_cmdline() -> HashMap<String, String> {
    parse_cmdline(&std::fs::read_to_string("/proc/cmdline").unwrap_or_default())
}

/// A kernel cmdline's KEY=VALUE pairs; bare flags are read by their own parsers
/// ([`root_read_only`]).
fn parse_cmdline(raw: &str) -> HashMap<String, String> {
    raw.split_whitespace()
        .filter_map(|tok| tok.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// An explicit `vk-agent init` argument wins; PID 1 normally has no usable argv, so
/// `vk run` carries the same value on the kernel cmdline. Zero means no watchdog.
fn resolve_inactivity_timeout(
    explicit: Option<u64>,
    cmdline: &HashMap<String, String>,
) -> Option<u64> {
    explicit
        .or_else(|| {
            cmdline
                .get("VIRTKIT_INACTIVITY_TIMEOUT")
                .and_then(|value| value.parse().ok())
        })
        .filter(|timeout| *timeout > 0)
}

/// Derive the serve agent's vsock listen socket from the kernel cmdline
/// (`VIRTKIT_VSOCK_PORT`, default 4444). A guest booted `init=…` gets no usable
/// argv, so the executor passes the port on the cmdline instead.
pub fn socket_from_cmdline() -> SocketAddr {
    const DEFAULT_VSOCK_PORT: u32 = 4444;
    let port = read_cmdline()
        .get("VIRTKIT_VSOCK_PORT")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(DEFAULT_VSOCK_PORT);
    SocketAddr::Vsock { cid: None, port }
}

/// Bring loopback up (the VS Code server and many tools bind 127.0.0.1, and glibc's
/// resolver needs it for source-address selection). Via ioctl so it works on guests
/// without iproute2/net-tools (minimal glibc images). Best effort.
fn bring_up_loopback() {
    if let Err(e) = crate::netcfg::set_up("lo") {
        warn!("vk-agent init: could not bring up loopback: {e:#}");
    }
}

fn set_hostname(cmdline: &HashMap<String, String>) {
    let Some(name) = cmdline.get("VIRTKIT_HOSTNAME") else {
        return;
    };
    let rc = unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) };
    if rc != 0 {
        warn!(
            "vk-agent init: sethostname({name}) failed: {}",
            io::Error::last_os_error()
        );
    }
}

/// Make this VM's own name resolvable offline (sudo etc. look it up before/without
/// the network), via the standard 127.0.1.1 entry. Only the bare name — a *.lan name
/// stays a DNS answer (its real LAN IP), never shadowed by a loopback entry. Also pins the
/// `VIRTKIT_HOSTS` names ([`pin_lan_hosts`]).
fn write_self_hosts(cmdline: &HashMap<String, String>) {
    if build_guest(cmdline) {
        return;
    }
    let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
    if let Err(e) = write_etc("hosts", &self_hosts(cmdline, &hosts)) {
        warn!("vk-agent init: writing /etc/hosts failed: {e}");
    }
}

/// `/etc/hosts` with the entries [`write_self_hosts`] adds to the image's.
fn self_hosts(cmdline: &HashMap<String, String>, image: &str) -> String {
    let mut hosts = pin_lan_hosts(image, cmdline.get("VIRTKIT_HOSTS").map(String::as_str));
    if !hosts
        .lines()
        .any(|l| l.split_whitespace().next() == Some("127.0.0.1"))
    {
        hosts.push_str("127.0.0.1\tlocalhost\n");
    }
    if let Some(host) = cmdline.get("VIRTKIT_HOSTNAME")
        && !hosts
            .lines()
            .any(|l| l.split_whitespace().any(|w| w == host))
    {
        hosts.push_str(&format!("127.0.1.1\t{host}\n"));
    }
    hosts
}

/// Whether this guest builds an image (see `VIRTKIT_BUILD`).
fn build_guest(cmdline: &HashMap<String, String>) -> bool {
    cmdline.get("VIRTKIT_BUILD").map(String::as_str) == Some("1")
}

/// What a build guest's `RUN` steps get in `/etc/<name>`, given the image's text.
pub(crate) fn step_etc_content() -> impl Fn(&str, &str) -> Option<String> {
    let cmdline = read_cmdline();
    move |name, image| match name {
        "hosts" => Some(self_hosts(&cmdline, image)),
        "resolv.conf" => cmdline
            .get("VIRTKIT_VM_DNS")
            .map(|dns| resolv_conf(dns))
            .filter(|conf| !conf.is_empty()),
        _ => None,
    }
}

/// Marks the `/etc/hosts` lines [`pin_lan_hosts`] writes, so the next boot replaces them
/// rather than stacking another set on a persistent root.
const LAN_HOSTS_TAG: &str = "# vk-lan";

/// `hosts` with last boot's pinned LAN names dropped and `spec`'s (`name=ip,…`) appended.
/// An entry whose address does not parse, or whose name is not a hostname, is skipped.
fn pin_lan_hosts(hosts: &str, spec: Option<&str>) -> String {
    let mut out: String = hosts
        .lines()
        .filter(|l| !l.ends_with(LAN_HOSTS_TAG))
        .flat_map(|l| [l, "\n"])
        .collect();
    for entry in spec
        .unwrap_or_default()
        .split(',')
        .filter(|e| !e.is_empty())
    {
        let Some((name, ip)) = entry.split_once('=') else {
            warn!("vk-agent init: VIRTKIT_HOSTS entry {entry:?} is not name=ip");
            continue;
        };
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
        if !name_ok || ip.parse::<std::net::Ipv4Addr>().is_err() {
            warn!("vk-agent init: VIRTKIT_HOSTS entry {entry:?} skipped");
            continue;
        }
        out.push_str(&format!("{ip}\t{name}\t{LAN_HOSTS_TAG}\n"));
    }
    out
}

/// Load the image ENV an older vk wrote into a converted image (/etc/virtkit/env, one
/// KEY=VALUE per line) into our own environment, so the serve agent and any exec'd command
/// inherit it, and return it for [`publish_env`]. Today's vk carries the image config in the
/// boot config instead and leaves the image byte-clean; this read, and
/// [`export_default_run_user`]'s, can go once no image converted by vk 0.86 or older — a bundle
/// already pushed, say — is still booted.
fn load_legacy_image_env() -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string("/etc/virtkit/env") else {
        return Vec::new();
    };
    let mut env = Vec::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=')
            && set_env(k, v)
        {
            env.push((k.to_string(), v.to_string()));
        }
    }
    env
}

/// `std::env::set_var`, minus its panic — this is PID 1 — on a name it cannot set: such an
/// entry is skipped with a warning naming it, and `false` returned.
fn set_env(k: &str, v: &str) -> bool {
    if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
        warn!("vk-agent init: env var {k:?} cannot be set, skipped");
        return false;
    }
    // SAFETY: called only from the single-threaded init, before any fork.
    unsafe { std::env::set_var(k, v) };
    true
}

/// Export the image USER an older vk wrote into a converted image (/etc/virtkit/user) as
/// VIRTKIT_DEFAULT_RUN_USER, so the serve agent's exec server drops each stage to it
/// — a generic guest then runs like `docker run` would. Empty/root is left unset (the
/// agent already runs as root). The serve child inherits this env across the fork. A boot
/// config's user wins ([`apply_boot_config`]); see [`load_legacy_image_env`] for when this
/// can go.
fn export_default_run_user() {
    let user = std::fs::read_to_string("/etc/virtkit/user")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if !user.is_empty() && user != "root" {
        // SAFETY: still single-threaded init, before any serve/service fork.
        unsafe { std::env::set_var("VIRTKIT_DEFAULT_RUN_USER", &user) };
        info!("vk-agent init: VIRTKIT_DEFAULT_RUN_USER={user}");
    }
}

/// Give the guest's default run user its passwd home in `HOME`. The kernel starts PID 1 with
/// `HOME=/` (init/main.c `envp_init`), which every process that then runs as that user without
/// dropping privileges inherits — the image entrypoint, a compose service, an exec'd root shell
/// — where `docker run` hands the user its home. Correct it once here, unless the image `ENV`
/// or the boot config already set `HOME` to a real path (a `/` or empty setting reads as the
/// kernel default and is replaced; see [`home_for_default_user`]). Runs after both so those
/// win; the default user is `VIRTKIT_DEFAULT_RUN_USER` (a non-root image USER) or root.
fn ensure_home_for_default_user() {
    let user = std::env::var("VIRTKIT_DEFAULT_RUN_USER").unwrap_or_default();
    let user = if user.is_empty() {
        "root"
    } else {
        user.as_str()
    };
    if let Some(home) =
        home_for_default_user(std::env::var_os("HOME").as_deref(), user, passwd_home(user))
    {
        // SAFETY: still single-threaded init, before any serve/service fork.
        unsafe { std::env::set_var("HOME", &home) };
        info!(
            "vk-agent init: HOME={} (default user {user})",
            home.display()
        );
    }
}

/// The HOME to export for the default run `user`, or `None` to keep the inherited one.
/// `current` is the inherited `HOME` and `resolved` the user's passwd home. A `HOME` that is
/// unset, empty, or `/` is replaced; any other value is kept. That target is the kernel's own
/// `HOME=/`, but an image `ENV` or boot config that sets `HOME` to `/` or empty is
/// indistinguishable from it and so is not preserved either. A rootful guest whose image
/// carries no passwd falls back to `/root`, as docker does.
fn home_for_default_user(
    current: Option<&std::ffi::OsStr>,
    user: &str,
    resolved: Option<std::ffi::OsString>,
) -> Option<std::path::PathBuf> {
    if current.is_some_and(|h| !h.is_empty() && h != std::ffi::OsStr::new("/")) {
        return None;
    }
    resolved
        .or_else(|| (user == "root").then(|| std::ffi::OsString::from("/root")))
        .map(std::path::PathBuf::from)
}

/// The boot-time service config carried in the agent initramfs — `None` when the
/// initramfs carries none (a builder boot), an error when it cannot be read or parsed.
/// Must run before the pivot: the initramfs is hidden underneath afterwards. On a boot that
/// stays in the initramfs (`vk run --ram`) it would stay visible at `/` for the VM's life,
/// so it is unlinked once read: its env may hold secrets.
fn read_boot_config() -> Result<Option<RunConfig>> {
    let path = format!("/{}", vk_core::runcfg::INITRAMFS_PATH);
    let read = std::fs::read_to_string(&path);
    if !matches!(&read, Err(e) if e.kind() == io::ErrorKind::NotFound)
        && root_is_initramfs()
        && let Err(e) = std::fs::remove_file(&path)
    {
        warn!("vk-agent init: removing {path} failed: {e}");
    }
    parse_boot_config(&path, read)
}

/// [`read_boot_config`]'s verdict on what reading `path` gave: only an absent file is no
/// config, since one that is there but unreadable may have carried a `prepare`.
fn parse_boot_config(path: &str, read: io::Result<String>) -> Result<Option<RunConfig>> {
    match read {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {path}")),
        Ok(text) => RunConfig::from_json(&text)
            .map(Some)
            .with_context(|| format!("unparsable {path}")),
    }
}

/// Apply the boot config's environment and user — over any legacy `/etc/virtkit` capture
/// (a clean image has none). The entrypoint/workdir parts are consumed by `run_service`.
fn apply_boot_config(cfg: Option<&RunConfig>) {
    let Some(cfg) = cfg else { return };
    for (k, v) in &cfg.env {
        set_env(k, v);
    }
    if !cfg.user.is_empty() && cfg.user != "root" {
        // SAFETY: still single-threaded init, before any serve/service fork.
        unsafe { std::env::set_var("VIRTKIT_DEFAULT_RUN_USER", &cfg.user) };
        info!("vk-agent init: VIRTKIT_DEFAULT_RUN_USER={}", cfg.user);
    } else {
        // SAFETY: boot config is applied before threads or children exist.
        unsafe { std::env::remove_var("VIRTKIT_DEFAULT_RUN_USER") };
    }
}

fn run_is_tmpfs() -> bool {
    // SAFETY: statfs writes a plain struct through a valid pointer.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    #[allow(clippy::unnecessary_cast)] // statfs differs between glibc and musl
    unsafe {
        libc::statfs(c"/run".as_ptr(), &mut st) == 0 && st.f_type as i64 == libc::TMPFS_MAGIC as i64
    }
}

/// Whether `/` is still the initramfs the kernel unpacked (a ramfs or tmpfs), rather than an
/// image filesystem the kernel mounted — where nothing is the agent's to remove.
fn root_is_initramfs() -> bool {
    // SAFETY: `statfs` is plain old data, for which all-zero bytes are a valid value.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the path is NUL-terminated and `st` is a writable `statfs`.
    if unsafe { libc::statfs(c"/".as_ptr(), &mut st) } != 0 {
        return false;
    }
    // libc names no RAMFS_MAGIC (linux/magic.h's 0x858458f6).
    const RAMFS_MAGIC: i64 = 0x8584_58f6;
    #[allow(clippy::unnecessary_cast)] // f_type's width differs between libcs
    let fs = st.f_type as i64;
    fs == RAMFS_MAGIC || fs == libc::TMPFS_MAGIC
}

/// Which program runs as PID 1 after boot.
#[derive(Clone, Copy)]
enum Pid1 {
    Agent,
    /// The image's init or entrypoint controls logins by default.
    Image,
}

/// Use the boot configuration if set. Otherwise restore all eligible variables when the agent
/// is PID 1 and none when the image supplies PID 1.
fn login_env(cfg: &RunConfig, pid1: Pid1) -> LoginEnv {
    match (&cfg.login_env, pid1) {
        (Some(asked), _) => asked.clone(),
        (None, Pid1::Agent) => LoginEnv::All,
        (None, Pid1::Image) => LoginEnv::Names(Vec::new()),
    }
}

/// Publish the run's environment — any legacy capture with the boot config's env over it —
/// under `/run/vk`. Root, the run user and the SSH user each get a separate file. Without
/// either source there is nothing to publish. Login profiles can reset PATH, so install a hook
/// in `/etc/profile.d` for the variables `login_env` selects (see `runenv`). An empty selection
/// leaves the directory untouched. Publication is best effort. If it fails, commands the agent
/// starts still inherit the environment, but login shells lose it.
fn publish_env(
    cfg: Option<&RunConfig>,
    legacy: Vec<(String, String)>,
    cmdline: &HashMap<String, String>,
    pid1: Pid1,
) {
    if cfg.is_none() && legacy.is_empty() {
        return;
    }
    if !run_is_tmpfs() {
        warn!("vk-agent init: /run is not tmpfs; refusing to publish the environment");
        return;
    }
    let mut env: Vec<(String, String)> = Vec::new();
    let empty = RunConfig::default();
    let cfg = cfg.unwrap_or(&empty);
    for (k, v) in legacy.iter().chain(&cfg.env) {
        if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
            continue; // skipped, with a warning, by apply_boot_config
        }
        match env.iter_mut().find(|(ek, _)| ek == k) {
            Some(e) => e.1 = v.clone(),
            None => env.push((k.clone(), v.clone())),
        }
    }
    // The PATH run_init gave every command, with the agent on it.
    if agent_on_path(cmdline)
        && let Ok(path) = std::env::var("PATH")
    {
        match env.iter_mut().find(|(k, _)| k == "PATH") {
            Some(e) => e.1 = path,
            None => env.push(("PATH".to_string(), path)),
        }
    }
    let run = user_ids(&std::env::var("VIRTKIT_DEFAULT_RUN_USER").unwrap_or_default());
    let mut readers = vec![(0, 0)];
    let ssh = (cmdline.get("VIRTKIT_SSH").map(String::as_str) == Some("1"))
        .then(|| {
            user_ids(
                cmdline
                    .get("VIRTKIT_SSH_USER")
                    .map_or("root", String::as_str),
            )
        })
        .flatten();
    for ids in [run, ssh].into_iter().flatten() {
        if !readers.iter().any(|(uid, _)| *uid == ids.0) {
            readers.push(ids);
        }
    }
    let file = crate::runenv::EnvFile {
        run_uid: run.map(|(uid, _)| uid),
        env,
    };
    let base = Path::new(crate::runenv::RUN_VK);
    if let Err(e) = crate::runenv::publish(base, &file, &readers) {
        warn!("vk-agent init: publishing the environment for login shells failed: {e:#}");
        return;
    }
    install_agent_bin();
    let profile_d = Path::new("/etc/profile.d");
    if let Err(e) = crate::runenv::hook_login_shells(base, profile_d, &login_env(cfg, pid1)) {
        warn!("vk-agent init: login shells will not get the run's environment: {e:#}");
    }
}

/// The uid and primary gid `user` (a name, uid or `user:group` spec) runs as; root for an
/// empty spec. `None`, with a warning, when the image's passwd cannot resolve it.
fn user_ids(user: &str) -> Option<(u32, u32)> {
    if user.is_empty() || user == "root" {
        return Some((0, 0));
    }
    match vk_core::exec::server::resolve_user(user) {
        Ok(ru) => Some((ru.uid, ru.gid)),
        Err(e) => {
            warn!("vk-agent init: user {user} does not resolve ({e}) — no environment file for it");
            None
        }
    }
}

/// Mount the virtiofs shares named on the cmdline (VIRTKIT_VIRTIOFS=tag:path,...).
///
/// Tags listed in VIRTKIT_VIRTIOFS_OVERLAY are not mounted at their path directly: the
/// share becomes the read-only lower layer of an overlayfs whose upper/work live on a
/// guest tmpfs, so writes under the path never cross virtio-fs (each synchronous
/// create/write/unlink round-trip costs 50–90µs vs ~2µs on tmpfs). An overlay share
/// that fails to mount fails the boot: falling back to the direct mount would silently
/// run the workload 15–50× slower. Tags listed in VIRTKIT_VIRTIOFS_DAX are mounted through
/// their DAX window, overlay lower layers included.
///
/// Returns the ext4 mountpoints (persistent overlay uppers) to freeze at poweroff — empty
/// unless a share used `overlay,persist`.
fn mount_virtiofs(cmdline: &HashMap<String, String>) -> Result<Vec<CString>> {
    let mut overlay = overlay_tags(cmdline)?;
    let dax = share_tags(cmdline, "VIRTKIT_VIRTIOFS_DAX")?;
    let dax_inode = share_tags(cmdline, "VIRTKIT_VIRTIOFS_DAX_INODE")?;
    // A share can only be mounted `dax=inode` through a window it has.
    let windowless: HashSet<String> = dax_inode.difference(&dax).cloned().collect();
    if !windowless.is_empty() {
        warn!(
            "vk-agent init: VIRTKIT_VIRTIOFS_DAX_INODE names {}, which has no DAX window; \
             mounting without DAX",
            sorted_join(&windowless)
        );
    }
    let dax_mode = |tag: &str| DaxMount::of(tag, &dax, &dax_inode);
    let size = overlay_size(cmdline)?;
    let overlay_disks = overlay_disk_devices(cmdline)?;
    // Each overlay-upper disk names a tag; that tag must be one of the overlay shares, or the
    // disk would attach unused and its writes would silently stay in RAM.
    for tag in overlay_disks.keys() {
        if !overlay.contains(tag) {
            bail!("VIRTKIT_VIRTIOFS_OVERLAY_DISK names {tag:?}, which is not an overlay share");
        }
    }
    // A seed requires an overlay upper to unpack into.
    let seeds = overlay_seeds(cmdline)?;
    for tag in seeds.keys() {
        if !overlay.contains(tag) {
            bail!("VIRTKIT_VIRTIOFS_OVERLAY_SEED names {tag:?}, which is not an overlay share");
        }
    }
    // Persistent overlay uppers (host-backed ext4) to freeze at poweroff.
    let mut freeze: Vec<CString> = Vec::new();
    let Some(spec) = cmdline.get("VIRTKIT_VIRTIOFS") else {
        if !overlay.is_empty() {
            bail!(
                "VIRTKIT_VIRTIOFS_OVERLAY names {} but VIRTKIT_VIRTIOFS declares no shares",
                sorted_join(&overlay)
            );
        }
        warn_unused_dax_tags(&dax, &HashSet::new());
        return Ok(freeze);
    };
    let _ = run_cmd("modprobe", &["virtiofs"]); // built-in on our kernel; harmless
    let mut overlaid: HashSet<String> = HashSet::new();
    let mut mounted: HashSet<&str> = HashSet::new();
    for entry in spec.split(',').filter(|e| !e.is_empty()) {
        let Some((tag, path)) = entry.split_once(':') else {
            warn!("vk-agent init: bad VIRTKIT_VIRTIOFS entry {entry:?} (want tag:path)");
            continue;
        };
        mounted.insert(tag);
        if overlay.remove(tag) {
            let upper = mount_share_overlay(
                tag,
                path,
                size,
                overlay_disks.get(tag).map(String::as_str),
                seeds.get(tag).map(String::as_str),
                dax_mode(tag),
            )
            .with_context(|| format!("overlay-mounting virtiofs share {tag} at {path}"))?;
            freeze.extend(upper);
            overlaid.insert(tag.to_string());
            continue;
        }
        // A duplicated overlay tag must not fall through here: the plain mount would
        // silently shadow the overlay and restore the very slowdown it exists to avoid.
        if overlaid.contains(tag) {
            bail!("VIRTKIT_VIRTIOFS lists overlay share {tag} more than once");
        }
        let mountpoint = Path::new(path);
        let created_parents = match create_mountpoint(mountpoint) {
            Ok(created) => created,
            Err(e) => {
                warn!(
                    "vk-agent init: creating virtiofs mountpoint {} failed: {e}",
                    mountpoint.display()
                );
                continue;
            }
        };
        if let Err(e) = mount_share(tag, path, 0, dax_mode(tag)) {
            warn!(
                "vk-agent init: mount virtiofs {tag} at {} failed: {e}",
                mountpoint.display()
            );
        } else {
            chown_created_mount_parents(mountpoint, &created_parents);
        }
    }
    if !overlay.is_empty() {
        bail!(
            "VIRTKIT_VIRTIOFS_OVERLAY names {} but VIRTKIT_VIRTIOFS declares no such share",
            sorted_join(&overlay)
        );
    }
    warn_unused_dax_tags(&dax, &mounted);
    Ok(freeze)
}

/// Report DAX tags that named no virtio-fs share: the host and the guest disagree about what
/// is shared, and whatever the host meant is quietly running without its window. A warning
/// rather than the `bail!` the overlay knobs use, because a missing window costs speed, not
/// correctness — the shares that were declared are mounted either way.
fn warn_unused_dax_tags(dax: &HashSet<String>, mounted: &HashSet<&str>) {
    let unused: HashSet<String> = dax
        .iter()
        .filter(|tag| !mounted.contains(tag.as_str()))
        .cloned()
        .collect();
    if !unused.is_empty() {
        warn!(
            "vk-agent init: VIRTKIT_VIRTIOFS_DAX names {}, which is not a virtiofs share",
            sorted_join(&unused)
        );
    }
}

/// Parse VIRTKIT_VIRTIOFS_OVERLAY_DISK=tag:/dev/vdX[,tag:/dev/vdY]: the persistent ext4 disk
/// backing each `overlay,persist` upper. The agent mounts it as the overlay's writable upper
/// layer in place of a tmpfs, so overlay writes survive across boots.
fn overlay_disk_devices(cmdline: &HashMap<String, String>) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    let Some(spec) = cmdline.get("VIRTKIT_VIRTIOFS_OVERLAY_DISK") else {
        return Ok(map);
    };
    for entry in spec.split(',').filter(|e| !e.is_empty()) {
        let Some((tag, device)) = entry.split_once(':') else {
            bail!("bad VIRTKIT_VIRTIOFS_OVERLAY_DISK entry {entry:?} (want tag:/dev/vdX)");
        };
        if tag.is_empty() || tag.contains('/') {
            bail!("VIRTKIT_VIRTIOFS_OVERLAY_DISK tag {tag:?} is not a valid share tag");
        }
        if !device.starts_with("/dev/") {
            bail!("VIRTKIT_VIRTIOFS_OVERLAY_DISK device {device:?} is not a /dev path");
        }
        if map.insert(tag.to_string(), device.to_string()).is_some() {
            bail!("VIRTKIT_VIRTIOFS_OVERLAY_DISK lists tag {tag:?} more than once");
        }
    }
    Ok(map)
}

/// Open `VIRTKIT_DISKS` directories before mounting shares and disks so a share over
/// a parent cannot supply the seed. Skip missing paths, non-directories and entries
/// without a colon. [`mount_disks`] rejects nonempty entries without a colon.
fn disk_image_dirs(cmdline: &HashMap<String, String>) -> HashMap<String, std::fs::File> {
    let Some(spec) = cmdline.get("VIRTKIT_DISKS") else {
        return HashMap::new();
    };
    let mut dirs = HashMap::new();
    for (_, path) in spec.split(',').filter_map(|e| e.split_once(':')) {
        match crate::diskmount::open_dir(Path::new(path)) {
            Ok(dir) => {
                dirs.insert(path.to_string(), dir);
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {}
            Err(e) => warn!("vk-agent init: opening the image's {path} to seed its disk: {e}"),
        }
    }
    dirs
}

/// Mount each `VIRTKIT_DISKS=/dev/vdX:path[,/dev/vdX:path]` entry — a compose/`-v` `disk`
/// volume's already-formatted ext4 raw disk — read-write at path, creating it. Unlike a
/// virtiofs share, this is a real block device: no host-side ownership mapping, so the guest
/// gets full POSIX semantics (arbitrary chown, mknod, sockets), and — being the host's own
/// file, not a tmpfs layer — its content persists across boots. A disk that fails to mount
/// fails the boot: the volume is why the service exists, so silently starting without it is
/// worse than not starting.
///
/// Seed each empty disk from its directory in `image_dirs` (see [`disk_image_dirs`])
/// as Docker seeds a new volume. A copy error aborts boot.
///
/// Returns the mounted paths so the caller can hand them, together with any persistent overlay
/// uppers, to [`DISK_MOUNTS`] for the poweroff freeze.
fn mount_disks(
    cmdline: &HashMap<String, String>,
    mut image_dirs: HashMap<String, std::fs::File>,
) -> Result<Vec<CString>> {
    let Some(spec) = cmdline.get("VIRTKIT_DISKS") else {
        return Ok(Vec::new());
    };
    let mut mounted = Vec::new();
    for entry in spec.split(',').filter(|e| !e.is_empty()) {
        let Some((device, path)) = entry.split_once(':') else {
            bail!("bad VIRTKIT_DISKS entry {entry:?} (want /dev/vdX:path)");
        };
        let target = Path::new(path);
        let created_parents = create_mountpoint(target)
            .with_context(|| format!("creating disk mountpoint {}", target.display()))?;
        mount(device, path, "ext4", libc::MS_NOSUID | libc::MS_NODEV)
            .with_context(|| format!("mounting disk {device} at {}", target.display()))?;
        chown_created_mount_parents(target, &created_parents);
        if let Some(dir) = image_dirs.remove(path) {
            let seeded = crate::diskmount::seed_volume(&dir, target, target)
                .with_context(|| format!("seeding disk {path} from the image"))?;
            if seeded {
                info!("vk-agent init: seeded disk {path} from the image");
            }
        }
        mounted.push(cstr(path));
    }
    Ok(mounted)
}

/// Host-backed ext4 mount paths retained for [`poweroff`]: `disk` volumes and persistent
/// overlay (`overlay,persist`) uppers. Their files outlive the guest and must be frozen clean;
/// virtiofs shares and tmpfs overlay uppers have no host-visible superblock to flush. Paths,
/// rather than file descriptors, allow guest unmounts, which open descriptors would block with
/// `EBUSY`. An overmount skips the affected mount; after an unmount, opening its path reaches
/// `/`, which is frozen separately. `CString` avoids allocation in the signal handler. Set once
/// per boot from `mount_virtiofs` + `mount_disks`; only supervising PID 1 reads the list, and
/// `run_full_vm` execs the real init before this path can run.
static DISK_MOUNTS: OnceLock<Vec<CString>> = OnceLock::new();

/// Root under which overlay-backed shares keep their private lower/upper/work mounts.
pub(crate) const OVERLAY_ROOT: &str = "/run/virtkit-overlay";

/// The tmpfs holding one overlay's upper+work, under its private directory. Named here rather
/// than spelled twice because [`crate::fsmark`] measures that layer from the outside and must
/// not drift from where [`overlay_dirs`] mounts it.
pub(crate) const OVERLAY_RW: &str = "rw";

/// Parse VIRTKIT_VIRTIOFS_OVERLAY_SEED=tag:path[,tag:path] for extraction before overlay mount.
/// Each absolute tar path must be on a share mounted earlier in VIRTKIT_VIRTIOFS order.
/// Tags follow the overlay tag rules.
fn overlay_seeds(cmdline: &HashMap<String, String>) -> Result<HashMap<String, String>> {
    let mut seeds = HashMap::new();
    let Some(spec) = cmdline.get("VIRTKIT_VIRTIOFS_OVERLAY_SEED") else {
        return Ok(seeds);
    };
    for entry in spec.split(',').filter(|e| !e.is_empty()) {
        let Some((tag, path)) = entry.split_once(':') else {
            bail!("bad VIRTKIT_VIRTIOFS_OVERLAY_SEED entry {entry:?} (want tag:/path/to.tar)");
        };
        if tag.is_empty() || tag.contains('/') || tag == "." || tag == ".." {
            bail!("VIRTKIT_VIRTIOFS_OVERLAY_SEED tag {tag:?} is not a valid share tag");
        }
        if !path.starts_with('/') {
            bail!("VIRTKIT_VIRTIOFS_OVERLAY_SEED path {path:?} is not absolute");
        }
        if seeds.insert(tag.to_string(), path.to_string()).is_some() {
            bail!("VIRTKIT_VIRTIOFS_OVERLAY_SEED lists tag {tag:?} more than once");
        }
    }
    Ok(seeds)
}

/// The share tags VIRTKIT_VIRTIOFS_OVERLAY marks for an in-guest overlay.
///
/// A tag becomes a path component under OVERLAY_ROOT, so anything that would escape it
/// (`/`, `.`, `..`) is rejected rather than resolved outside the private root.
fn overlay_tags(cmdline: &HashMap<String, String>) -> Result<HashSet<String>> {
    share_tags(cmdline, "VIRTKIT_VIRTIOFS_OVERLAY")
}

/// Parse and validate the comma-separated share tags in `key`. A tag names a virtio-fs mount
/// source and, for overlays, a directory under the agent's private root, so one carrying a
/// path separator is refused rather than followed.
fn share_tags(cmdline: &HashMap<String, String>, key: &str) -> Result<HashSet<String>> {
    let Some(spec) = cmdline.get(key) else {
        return Ok(HashSet::new());
    };
    let mut tags = HashSet::new();
    for tag in spec.split(',').filter(|t| !t.is_empty()) {
        if tag.contains('/') || tag == "." || tag == ".." {
            bail!("{key} tag {tag:?} is not a valid share tag");
        }
        tags.insert(tag.to_string());
    }
    Ok(tags)
}

/// How a virtio-fs share uses its DAX window, from the cmdline's tag sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DaxMount {
    /// No window.
    None,
    /// Every file's data goes through the window (`dax=always`).
    Always,
    /// Only the files the host marks — regular files above its size floor — go through the
    /// window; the rest read through this guest's page cache (`dax=inode`).
    Inode,
}

impl DaxMount {
    fn of(tag: &str, dax: &HashSet<String>, dax_inode: &HashSet<String>) -> DaxMount {
        if !dax.contains(tag) {
            DaxMount::None
        } else if dax_inode.contains(tag) {
            DaxMount::Inode
        } else {
            DaxMount::Always
        }
    }
}

/// A virtio-fs share's mount options: `dax=always` or `dax=inode` where the share has a DAX
/// window, none otherwise. `always` rather than `inode` for the whole-share case, so a
/// kernel or a device that cannot honour it says so (`inode` would quietly mount without the
/// window and leave nothing to fall back from); a per-inode share accepts that silence — a
/// file the host does not mark reads through the page cache either way.
fn virtiofs_data(dax: DaxMount) -> Option<&'static str> {
    match dax {
        DaxMount::None => None,
        DaxMount::Always => Some("dax=always"),
        DaxMount::Inode => Some("dax=inode"),
    }
}

/// Mount virtio-fs share `tag` at `path`, through its DAX window when it has one.
///
/// With a window the guest maps the host's own page cache for the file data it reads, so the
/// data is never copied into a second cache here and a host-side edit is visible at once.
/// A failed DAX mount falls back to an ordinary one — the share is then slower, which is not
/// a reason to fail the boot. The fallback is unconditional rather than keyed on the errno:
/// a mount that fails for some other reason fails again and reports itself properly, which
/// beats guessing which errnos mean "no DAX here".
fn mount_share(tag: &str, path: &str, flags: libc::c_ulong, dax: DaxMount) -> io::Result<()> {
    if let Some(data) = virtiofs_data(dax) {
        match mount_data(tag, path, "virtiofs", flags, data) {
            Ok(()) => {
                info!("vk-agent init: mounted virtiofs {tag} at {path} with {data}");
                return Ok(());
            }
            Err(e) => warn!(
                "vk-agent init: mounting virtiofs {tag} at {path} with {data} failed ({e}); \
                 retrying without the DAX window"
            ),
        }
    }
    mount(tag, path, "virtiofs", flags)
}

/// How much of this VM's memory an overlay layer may take, from
/// VIRTKIT_VIRTIOFS_OVERLAY_SIZE: a tmpfs `size=` value, either a percentage of the RAM
/// (`80%`) or an absolute size (`12G`). `None` where the host named none, which leaves the
/// kernel's own tmpfs default of half the RAM.
///
/// Validated here as well as host-side, because the value ends up inside a mount option list:
/// a token carrying a comma would mount the layer with options nobody asked for, and one
/// carrying nonsense would fail the mount long after the cause is visible. A boot with a size
/// this agent cannot make sense of is refused rather than quietly given a different layer.
fn overlay_size(cmdline: &HashMap<String, String>) -> Result<Option<&str>> {
    let Some(spec) = cmdline.get("VIRTKIT_VIRTIOFS_OVERLAY_SIZE") else {
        return Ok(None);
    };
    let split = spec
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(spec.len());
    let (digits, unit) = spec.split_at(split);
    if digits.is_empty() || !matches!(unit, "" | "%" | "k" | "K" | "m" | "M" | "g" | "G") {
        bail!("VIRTKIT_VIRTIOFS_OVERLAY_SIZE {spec:?} is not a tmpfs size (e.g. 80%, 12G)");
    }
    Ok(Some(spec))
}

/// The tags of a set, sorted and comma-joined for a stable error message.
fn sorted_join(tags: &HashSet<String>) -> String {
    let mut tags: Vec<&str> = tags.iter().map(String::as_str).collect();
    tags.sort_unstable();
    tags.join(", ")
}

/// The private paths backing one overlay share.
struct OverlayDirs {
    /// The read-only virtiofs mount serving as the overlay's lower layer.
    lower: String,
    /// The tmpfs mountpoint holding upper+work.
    rw: String,
    upper: String,
    work: String,
}

fn overlay_dirs(tag: &str) -> OverlayDirs {
    let base = format!("{OVERLAY_ROOT}/{tag}");
    let rw = format!("{base}/{OVERLAY_RW}");
    OverlayDirs {
        lower: format!("{base}/lower"),
        upper: format!("{rw}/upper"),
        work: format!("{rw}/work"),
        rw,
    }
}

/// The overlay mount data string. `redirect_dir=on`: builds rename directories, and
/// without it rename(2) of a lower dir fails with EXDEV. `metacopy=on`: chmod/chown of
/// a lower file copies up its metadata only, not the data. `index=off`: the index
/// feature needs exportfs (file-handle) support the virtiofs lower lacks; the cost is
/// only that a lower hardlink copies up as independent files.
fn overlay_data(lower: &str, upper: &str, work: &str) -> String {
    format!(
        "lowerdir={lower},upperdir={upper},workdir={work},redirect_dir=on,metacopy=on,index=off"
    )
}

/// The overlay upper tmpfs's mount options. Without a `size=` the kernel caps it at half the
/// RAM, which is its default for a general-purpose machine rather than a choice made here.
fn overlay_tmpfs_data(size: Option<&str>) -> String {
    match size {
        Some(size) => format!("mode=0755,size={size}"),
        None => "mode=0755".to_string(),
    }
}

/// Mount the virtiofs share `tag` at `path` behind an overlayfs: the share is the read-only
/// lower layer. The writable upper/work live either on a persistent host-backed ext4 disk
/// (`upper_device`, from `overlay,persist`) or, by default, on a dedicated guest tmpfs of `size`
/// (`None` = the kernel's own default). Only first-touch reads of lower files cross virtio-fs
/// and then stay in the guest page cache — or, with `dax`, are mapped from the host's own and
/// never cached twice; the host never sees guest writes.
///
/// With `seed`, a tar of the lower's tree is unpacked into a fresh upper first, so the tree is
/// read from guest RAM rather than through virtio-fs (see [`seed_overlay_upper`]).
///
/// Returns the upper's ext4 mountpoint to freeze at poweroff on the persistent path, `None` on
/// the tmpfs path (nothing on the host to flush).
fn mount_share_overlay(
    tag: &str,
    path: &str,
    size: Option<&str>,
    upper_device: Option<&str>,
    seed: Option<&str>,
    dax: DaxMount,
) -> Result<Option<CString>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let OverlayDirs {
        lower,
        rw,
        upper,
        work,
    } = overlay_dirs(tag);
    std::fs::create_dir_all(&lower).with_context(|| format!("creating {lower}"))?;
    mount_share(tag, &lower, libc::MS_RDONLY, dax)
        .with_context(|| format!("mounting virtiofs {tag} (lower layer) at {lower}"))?;
    // The upper+work layer, on its own mount (not the shared /run) to keep bulk writes off the
    // agent's runtime dirs. Persistent: a host-backed ext4 whose contents (and the upper/work
    // dirs) survive across boots. Default: a fresh per-boot tmpfs whose size is what a build
    // tree must fit under — the host states it (`[gitlab] checkout_overlay_size`), else the
    // kernel's own default of half the RAM applies, with VM memory as the lever either way.
    std::fs::create_dir_all(&rw).with_context(|| format!("creating {rw}"))?;
    match upper_device {
        Some(device) => mount(
            device,
            &rw,
            "ext4",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME,
        )
        .with_context(|| format!("mounting the overlay upper disk {device} at {rw}"))?,
        None => mount_data(
            "tmpfs",
            &rw,
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOATIME,
            &overlay_tmpfs_data(size),
        )
        .with_context(|| format!("mounting the overlay upper tmpfs at {rw}"))?,
    }
    // A persistent upper keeps its dirs (and their contents) from the previous boot; a tmpfs one
    // starts empty. `created_upper` is true only when this boot made the dir, gating the reseed.
    let created_upper =
        create_overlay_layer_dir(&upper).with_context(|| format!("creating {upper}"))?;
    create_overlay_layer_dir(&work).with_context(|| format!("creating {work}"))?;
    // A dir present in both layers takes its merged metadata from the UPPER one: a freshly
    // created upper root must replicate the lower root's ownership/mode, or the merged tree
    // would appear root-owned 0755 and the mapped job user could not create files in it. A
    // reused persistent upper already carries whatever the workload left, so leave it.
    if created_upper {
        let meta = std::fs::metadata(&lower).with_context(|| format!("stat {lower}"))?;
        std::os::unix::fs::chown(&upper, Some(meta.uid()), Some(meta.gid()))
            .with_context(|| format!("chown {upper} to the share owner"))?;
        std::fs::set_permissions(
            &upper,
            std::fs::Permissions::from_mode(meta.mode() & 0o7777),
        )
        .with_context(|| format!("chmod {upper} to the share mode"))?;
    }
    // Only a fresh upper is seeded: a persistent one already carries its tree from the previous
    // boot. A failed seed is not a failed boot — it empties the upper again (see
    // `seed_overlay_upper`), so the lower serves the whole tree through virtio-fs — so it is
    // reported, not raised.
    if let (Some(tar), true) = (seed, created_upper) {
        match seed_overlay_upper(tar, &upper) {
            Ok((bytes, secs)) => info!(
                "vk-agent init: seeded the overlay {tag} upper from {tar}: {} MiB in {secs:.2}s",
                bytes >> 20
            ),
            Err(e) => warn!(
                "vk-agent init: seeding the overlay {tag} upper from {tar} failed ({e:#}); \
                 the lower layer serves the tree instead"
            ),
        }
    }
    let mountpoint = Path::new(path);
    let created_parents = create_mountpoint(mountpoint)
        .with_context(|| format!("creating overlay mountpoint {path}"))?;
    mount_data(
        "overlay",
        path,
        "overlay",
        0,
        &overlay_data(&lower, &upper, &work),
    )
    .with_context(|| format!("mounting the overlay at {path}"))?;
    chown_created_mount_parents(mountpoint, &created_parents);
    Ok(upper_device.is_some().then(|| cstr(&rw)))
}

/// Create an overlay layer dir, reporting whether this call made it. A persistent upper's dirs
/// already exist from a previous boot (`false`); a tmpfs upper's never do (`true`).
fn create_overlay_layer_dir(path: &str) -> io::Result<bool> {
    match std::fs::create_dir(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// Unpack `tar` — the host's packing of the lower's tree — into the overlay upper `upper`,
/// keeping modes, ownership and mtimes: the host stamped the entries with the guest job user's
/// ids, matching what the id-mapped lower shows. One streamed read of a large file (through the
/// share's DAX window when it has one) replaces a virtio-fs round trip per file every time the
/// tree is read.
///
/// `upper` must be a freshly created, empty layer. The tar crate writes each file in place, so a
/// failure part way — a short tmpfs truncating a file mid-write is the case to fear — would leave
/// a truncated file that then shadows the lower's complete one. So on any error the upper is
/// emptied again before returning, and the caller mounts the overlay with the lower serving the
/// whole tree, not a corrupt file.
///
/// xattrs and ACLs are not carried, and an mtime keeps only the tar's one-second granularity, so
/// a seeded file can differ from the lower in those; a source checkout depends on neither.
///
/// Returns the tar's size in bytes and the elapsed seconds.
fn seed_overlay_upper(tar: &str, upper: &str) -> Result<(u64, f64)> {
    let started = std::time::Instant::now();
    let file = std::fs::File::open(tar).with_context(|| format!("opening {tar}"))?;
    let bytes = file
        .metadata()
        .with_context(|| format!("stat {tar}"))?
        .len();
    let mut archive = tar::Archive::new(std::io::BufReader::with_capacity(1 << 20, file));
    archive.set_preserve_permissions(true);
    archive.set_preserve_ownerships(true);
    archive.set_preserve_mtime(true);
    archive.set_unpack_xattrs(false);
    archive.set_overwrite(true);
    if let Err(e) = archive.unpack(upper) {
        clear_dir_contents(Path::new(upper));
        return Err(e).with_context(|| format!("unpacking {tar} into {upper}"));
    }
    Ok((bytes, started.elapsed().as_secs_f64()))
}

/// Remove everything inside `dir` but keep `dir` itself. Best-effort: it undoes a partial unpack
/// into a freshly created overlay upper, where any leftover file would wrongly shadow the lower.
fn clear_dir_contents(dir: &Path) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            warn!("vk-agent init: reading {} to clear it: {e}", dir.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let removed = match entry.file_type() {
            Ok(t) if t.is_dir() => std::fs::remove_dir_all(&path),
            _ => std::fs::remove_file(&path),
        };
        if let Err(e) = removed {
            warn!(
                "vk-agent init: clearing a partial seed left {}: {e}",
                path.display()
            );
        }
    }
}

/// Create a mountpoint without losing which parent directories were synthesized.
///
/// The mountpoint itself is excluded from the returned list: after the mount it is the
/// shared host directory, so chowning it would alter host ownership.
fn create_mountpoint(path: &Path) -> io::Result<Vec<PathBuf>> {
    let mut created = Vec::new();
    if let Some(parent) = path.parent() {
        let mut parents: Vec<&Path> = parent.ancestors().collect();
        parents.reverse();
        for dir in parents {
            if dir.as_os_str().is_empty() || dir.exists() {
                continue;
            }
            match std::fs::create_dir(dir) {
                Ok(()) => created.push(dir.to_path_buf()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }
    match std::fs::create_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    Ok(created)
}

fn chown_created_mount_parents(mountpoint: &Path, created_parents: &[PathBuf]) {
    if created_parents.is_empty() {
        return;
    }
    use std::os::unix::fs::MetadataExt;

    let meta = match std::fs::metadata(mountpoint) {
        Ok(meta) => meta,
        Err(e) => {
            warn!(
                "vk-agent init: stat mount {} to chown its synthesized parents failed: {e}",
                mountpoint.display()
            );
            return;
        }
    };
    for dir in created_parents {
        if let Err(e) = std::os::unix::fs::chown(dir, Some(meta.uid()), Some(meta.gid())) {
            warn!(
                "vk-agent init: chown synthesized mount parent {} to {}:{} failed: {e}",
                dir.display(),
                meta.uid(),
                meta.gid()
            );
        }
    }
}

/// Create symlinks declared in VIRTKIT_SYMLINKS=src:dest[,src:dest,...].
/// Called after virtiofs mounts so the sources are accessible. Entries whose
/// source path does not exist are silently skipped (e.g. optional host files).
fn apply_symlinks(cmdline: &HashMap<String, String>) {
    let Some(spec) = cmdline.get("VIRTKIT_SYMLINKS") else {
        return;
    };
    for entry in spec.split(',').filter(|e| !e.is_empty()) {
        let Some((src, dest)) = entry.split_once(':') else {
            warn!("vk-agent init: bad VIRTKIT_SYMLINKS entry {entry:?} (want src:dest)");
            continue;
        };
        if !Path::new(src).exists() {
            continue;
        }
        if let Some(parent) = Path::new(dest).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(dest);
        if let Err(e) = std::os::unix::fs::symlink(src, dest) {
            warn!("vk-agent init: symlink {src} -> {dest}: {e}");
        }
    }
}

/// Mount the host CI-tools virtio-fs share (VIRTKIT_TOOLS=tag:mountpoint, set by the
/// GitLab executor) read-only, then link each tool it carries onto the guest PATH
/// (/usr/local/bin) — but only when the job image does not already provide that
/// command (per-image opt-out, checked here in-guest where PATH is accurate). The
/// host keeps the binaries; nothing is copied into the guest or baked into a bundle.
///
/// A job left without gitlab-runner, by the share and the image alike, is recorded for
/// `vk-agent tools` (the `tools` module) with the share's reason, unless it needs none
/// (`VIRTKIT_NO_RUNNER=1`).
fn link_ci_tools(cmdline: &HashMap<String, String>) {
    let Some(spec) = cmdline.get("VIRTKIT_TOOLS") else {
        return;
    };
    let Some((tag, mnt)) = spec.split_once(':') else {
        warn!("vk-agent init: bad VIRTKIT_TOOLS {spec:?} (want tag:mountpoint)");
        return;
    };
    // Before linking, which would put the share's own gitlab-runner on PATH.
    let image_has_runner = which_runnable("gitlab-runner");
    let scan = link_ci_tools_from(tag, mnt, image_has_runner);
    let problem = crate::tools::problem(&scan, image_has_runner).filter(|_| needs_runner(cmdline));
    let Some(why) = problem else {
        if let Err(why) = &scan {
            warn!("vk-agent init: CI tools {tag} at {mnt}: {why}");
        }
        return;
    };
    warn!("vk-agent init: CI tools {tag} at {mnt}: this job has no gitlab-runner: {why}");
    crate::tools::record(&why);
}

/// Whether CI tool `name` is git or one of the programs it runs from PATH: its https helpers,
/// `git submodule` with the scripts and helper it uses, and the commands a local or ssh fetch
/// or push runs by name.
fn of_git(name: &str) -> bool {
    name == "git"
        || name.starts_with("git-remote")
        || name.starts_with("git-sh-")
        || matches!(
            name,
            "git-submodule" | "git-upload-pack" | "git-receive-pack"
        )
}

/// Jobs need gitlab-runner for artifact and cache transfers unless marked as a hub job
/// by `VIRTKIT_NO_RUNNER=1`.
fn needs_runner(cmdline: &HashMap<String, String>) -> bool {
    cmdline.get("VIRTKIT_NO_RUNNER").map(String::as_str) != Some("1")
}

/// Mount the share `tag` at `mnt` and link its tools onto PATH; `Err` when it cannot be
/// mounted or read. The share's gitlab-runner is left to the image's when `image_has_runner`.
fn link_ci_tools_from(tag: &str, mnt: &str, image_has_runner: bool) -> Result<ToolsScan, String> {
    let _ = run_cmd("modprobe", &["virtiofs"]); // built-in on our kernel; harmless
    let _ = std::fs::create_dir_all(mnt);
    mount(tag, mnt, "virtiofs", 0).map_err(|e| format!("the share cannot be mounted: {e}"))?;
    let entries = std::fs::read_dir(mnt).map_err(|e| format!("the share cannot be read: {e}"))?;
    let _ = std::fs::create_dir_all("/usr/local/bin");
    // `git` ships with its `git-remote-http(s)` helpers (https is not a builtin) and the
    // programs git runs by name ([`of_git`]); the family is all-or-nothing, governed by whether the image already has git, so we
    // never mix our helpers with the image's git. Captured before we link anything.
    let image_has_git = which("git");
    let mut linked_git = false;
    let mut scan = ToolsScan {
        empty: true,
        runner: SharedRunner::Absent,
    };
    for entry in entries.flatten() {
        scan.empty = false;
        let src = entry.path();
        let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "gitlab-runner" {
            if !crate::tools::runnable(&src) {
                scan.runner = SharedRunner::Unusable;
                continue;
            }
        } else if !src.is_file() {
            continue; // is_file follows the symlink (git-remote-https -> git-remote-http)
        }
        // per-image opt-out: leave a tool to the image when it already provides it
        let skip = if of_git(name) {
            image_has_git
        } else if name == "gitlab-runner" {
            image_has_runner // only a runnable one: a stray file must not block the share's
        } else {
            which(name)
        };
        if skip {
            continue;
        }
        let link = format!("/usr/local/bin/{name}");
        let _ = std::fs::remove_file(&link);
        match std::os::unix::fs::symlink(&src, &link) {
            Ok(()) => {
                info!("vk-agent init: CI tool {name} -> {link}");
                if name == "git" {
                    linked_git = true;
                }
                if name == "gitlab-runner" {
                    scan.runner = SharedRunner::Linked;
                }
            }
            Err(e) => {
                warn!("vk-agent init: link {} -> {link}: {e}", src.display());
                if name == "gitlab-runner" {
                    scan.runner = SharedRunner::LinkFailed(e.to_string());
                }
            }
        }
    }
    // The injected static git's compiled-in CA bundle is where its build environment kept
    // one, absent in most job images. Point it at the image's own CA store so https clones
    // work; only when we linked our git and the job has not set its own.
    if linked_git && std::env::var_os("GIT_SSL_CAINFO").is_none() {
        const CA_CANDIDATES: &[&str] = &[
            "/etc/ssl/certs/ca-certificates.crt", // debian/ubuntu/alpine
            "/etc/pki/tls/certs/ca-bundle.crt",   // rhel/fedora
            "/etc/ssl/ca-bundle.pem",             // suse
            "/etc/ssl/cert.pem",                  // alpine/busybox default
        ];
        if let Some(ca) = CA_CANDIDATES.iter().find(|p| Path::new(p).exists()) {
            // SAFETY: still single-threaded init, before any serve/service fork.
            unsafe { std::env::set_var("GIT_SSL_CAINFO", ca) };
            info!("vk-agent init: GIT_SSL_CAINFO={ca}");
        }
    }
    Ok(scan)
}

/// `VIRTKIT_RECLAIM=[auto:]<floor_mib>`: fork the page-cache trimmer (the `reclaim` module).
/// `private_mounts` isolates the trimmer's debugfs mount from the image init.
/// Best effort: a guest that cannot trim still runs.
fn maybe_reclaim(cmdline: &HashMap<String, String>, private_mounts: bool) {
    let Some(spec) = cmdline.get(vk_core::reclaim::CMDLINE_KEY) else {
        return;
    };
    if vk_core::reclaim::parse_cmdline_value(spec).is_none() {
        warn!(
            "vk-agent init: bad {} {spec:?} (want [auto:]<floor_mib>)",
            vk_core::reclaim::CMDLINE_KEY
        );
        return;
    }
    // The trimmer re-parses the same spec (validated above).
    let mut args = vec!["reclaim".to_string()];
    if private_mounts {
        args.push(crate::reclaim::PRIVATE_MOUNTS.into());
    }
    args.push(spec.clone());
    if let Err(e) = fork_agent(&args) {
        warn!("vk-agent init: page-cache trimmer failed to start: {e}");
    }
}

/// `VIRTKIT_ATOP=tag:mountpoint:interval_secs`: mount the host's per-job statistics
/// archive read-write and fork the sampler onto it, so the guest records what the job
/// running in it does — every tick, page and byte belongs to that one job (see the
/// `atop` module for the format). The sampler's pid is left in
/// [`vk_core::atop::PID_FILE`] for the host to signal at the end of the job.
///
/// Best effort throughout: a job whose stats cannot be recorded still runs.
fn maybe_atop(cmdline: &HashMap<String, String>) {
    let Some(spec) = cmdline.get("VIRTKIT_ATOP") else {
        return;
    };
    let Some((tag, mnt, interval)) = vk_core::atop::parse_knob(spec) else {
        warn!("vk-agent init: bad VIRTKIT_ATOP {spec:?} (want tag:mountpoint:interval_secs)");
        return;
    };
    // The same mountpoint handling as every other share (see mount_virtiofs): virtiofs
    // itself is built into the pinned guest kernel, so there is nothing to load first.
    if let Err(e) = create_mountpoint(Path::new(mnt)) {
        warn!("vk-agent init: creating stats mountpoint {mnt} failed: {e}");
        return;
    }
    if let Err(e) = mount(tag, mnt, "virtiofs", 0) {
        warn!("vk-agent init: mount stats archive {tag} at {mnt} failed: {e}");
        return;
    }
    // Written here rather than by the sampler: the pid is known the moment the fork
    // returns, so the host never races a child that has not got round to it.
    match fork_agent(&["atop".into(), mnt.into(), interval.to_string()]) {
        Ok(pid) => {
            if let Err(e) = std::fs::write(vk_core::atop::PID_FILE, pid.to_string()) {
                warn!("vk-agent init: writing {}: {e}", vk_core::atop::PID_FILE);
            }
            info!("vk-agent init: stats sampler on {mnt} every {interval}s (pid {pid})");
        }
        Err(e) => warn!("vk-agent init: stats sampler failed to start: {e}"),
    }
}

/// Whether the cmdline attached this guest to the host switch: `VIRTKIT_NET_VIRTIO=1` says
/// the VMM attached each NIC as a virtio-net device backed by its switch port, so `eth<i>`
/// exists from kernel boot and only needs an address.
fn net_attached(cmdline: &HashMap<String, String>) -> bool {
    cmdline.get("VIRTKIT_NET_VIRTIO").map(String::as_str) == Some("1")
}

/// Map additional addresses to `(interface, address)` in cmdline order. Entry `i` is
/// `eth{i+1}`; blank entries are ignored.
fn extra_nics(extra_ips: &str) -> Vec<(String, String)> {
    extra_ips
        .split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .enumerate()
        .map(|(i, ip)| (format!("eth{}", i + 1), ip.to_string()))
        .collect()
}

/// Give each NIC after eth0 its address.
///
/// Leave default routing to eth0 to avoid ambiguous egress across the shared L2 segment.
/// Callers may add routes for specific NICs. Warn and continue when one NIC fails so it
/// does not prevent boot or disrupt working interfaces.
fn configure_extra_nics(cmdline: &HashMap<String, String>, tag: &str) {
    let Some(extra_ips) = cmdline.get("VIRTKIT_NET_EXTRA_IPS") else {
        return;
    };
    for (iface, ip_cidr) in extra_nics(extra_ips) {
        // `set_iface_addr` parses the address too; checking it first skips the wait for an
        // interface that could never be configured.
        if let Err(e) = ip_cidr
            .split('/')
            .next()
            .unwrap_or_default()
            .parse::<std::net::Ipv4Addr>()
        {
            warn!("vk-agent {tag}: {iface} address {ip_cidr:?} is not an IPv4 address: {e}");
            continue;
        }
        if !wait_for_iface(&iface, EXTRA_IFACE_TRIES) {
            warn!("vk-agent {tag}: {iface} never appeared");
            continue;
        }
        if let Err(e) = set_iface_addr(&iface, &ip_cidr) {
            warn!("vk-agent {tag}: configuring {iface} {ip_cidr} failed: {e:#}");
        } else {
            info!("vk-agent {tag}: {iface} {ip_cidr} (no default route)");
        }
    }
}

/// Wait for an interface in 100 ms attempts; its absence means the VMM did not attach it.
const EXTRA_IFACE_TRIES: u32 = 100;

/// The gateway to use when the run assigned an address but no `VIRTKIT_VM_GW` — the vk
/// switch's own address in the default subnet. Every producer sets the param; this is the
/// fallback both network paths share.
const DEFAULT_GATEWAY: &str = "192.168.127.1";

/// Wait in 100 ms attempts for the gateway's ARP reply, so the first DNS query does not
/// race the switch. The switch answers ARP under every egress policy.
const GATEWAY_TRIES: u32 = 100;

/// Bring eth0 up on the shared LAN (see [`net_attached`]), then DHCP or a static address.
fn configure_network(cmdline: &HashMap<String, String>) {
    if !net_attached(cmdline) {
        return;
    }
    if !wait_for_iface("eth0", 50) {
        warn!("vk-agent init: eth0 did not come up");
        return;
    }
    if cmdline.get("VIRTKIT_NET_DHCP").map(String::as_str) == Some("1") {
        // -1: one attempt; the gateway's DHCP also hands out the resolver.
        if !run_cmd("timeout", &["20", "dhclient", "-1", "eth0"]) {
            warn!("vk-agent init: dhclient failed");
        }
    } else if let Some(ip) = cmdline.get("VIRTKIT_VM_IP") {
        let gw = cmdline
            .get("VIRTKIT_VM_GW")
            .map_or(DEFAULT_GATEWAY, String::as_str);
        // ioctls, not `ip`: minimal glibc images (debian:*-slim) ship no iproute2, so
        // shelling out left them with no address/route and a broken resolver. The gateway
        // wait is skipped when addressing failed — there is nothing to wait for.
        if let Err(e) = set_static_network(ip, gw) {
            warn!("vk-agent init: configuring eth0 {ip} via {gw} failed: {e:#}");
        } else if !wait_for_gateway(gw, GATEWAY_TRIES) {
            warn!(
                "vk-agent init: gateway {gw} unreachable after {}s; continuing anyway",
                GATEWAY_TRIES / 10
            );
        }
    }
    // Configure additional NICs after eth0 owns the default route.
    configure_extra_nics(cmdline, "init");
    // DNS is written separately (write_resolv_conf) so it applies to the kernel `ip=`
    // pool net too, not just this static path.
}

/// Full-VM networking: bring eth0 up on the vk switch (see [`net_attached`]) and give it the
/// address the run assigned this guest (`VIRTKIT_VM_IP`/`VIRTKIT_VM_GW`) — the same one
/// the switch's DHCP would hand back, so applying it directly settles the address instead
/// of waiting to see whether the image does. A run without an assigned address keeps the
/// old behaviour: give the image's own client a grace period, then fall back to `dhclient`.
///
/// The assigned address is applied before the exec; only the DHCP fallback waits in a forked
/// child, which reparents to the image's init after the exec.
fn configure_network_fullvm(cmdline: &HashMap<String, String>) {
    // How long to wait for eth0 to appear, in 100 ms tries. A virtio NIC is there from
    // boot, so this guards against a VMM that did not attach it — not a race to lose. The
    // inline wait is paid before PID 1 is handed over, so it is the shorter of the two; the
    // fallback child blocks nothing and keeps the 15 s it always waited.
    const IFACE_TRIES: u32 = 100;
    const IFACE_TRIES_FALLBACK: u32 = 150;
    if !net_attached(cmdline) {
        return;
    }
    if let Some(ip) = cmdline.get("VIRTKIT_VM_IP") {
        let gw = cmdline
            .get("VIRTKIT_VM_GW")
            .map_or(DEFAULT_GATEWAY, String::as_str);
        // Addressed here, before PID 1 is handed over: whatever runs next may need the
        // network in its first seconds — an appliance that configures itself from the
        // running interface does — and a child racing it cannot promise that. eth0 is the
        // VMM's device, there from boot.
        //
        // ioctls, not `ip`: minimal images ship no iproute2. An image client that DHCPs
        // later lands on this same address — every guest holds a per-MAC reservation for
        // the one assigned to it — so this cannot disagree with what the image believes.
        if !wait_for_iface("eth0", IFACE_TRIES) {
            warn!("vk-agent image-init: eth0 never appeared — leaving it to the image");
        } else if let Err(e) = set_static_network(ip, gw) {
            warn!("vk-agent image-init: configuring eth0 {ip} via {gw} failed: {e:#}");
        } else {
            info!("vk-agent image-init: eth0 {ip} via {gw}");
            // Wait for the gateway as the default path does: what takes PID 1 next should
            // not lose its first DNS query to a switch that has not answered ARP yet.
            if !wait_for_gateway(gw, GATEWAY_TRIES) {
                warn!(
                    "vk-agent image-init: gateway {gw} unreachable after {}s; continuing anyway",
                    GATEWAY_TRIES / 10
                );
            }
        }
    } else {
        // No address assigned to this guest, so the image's own client owns addressing.
        // Wait for it in a child (it may take a while, and nothing here should block the
        // handoff on it), then step in with dhclient only if it did nothing.
        // SAFETY: single-threaded preinit (no tokio); the child only waits and runs a
        // helper before _exit.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            warn!(
                "vk-agent image-init: fork for the dhclient fallback failed: {} — eth0 is \
                 the image's alone",
                io::Error::last_os_error()
            );
        } else if pid == 0 {
            if !wait_for_iface("eth0", IFACE_TRIES_FALLBACK) {
                warn!("vk-agent image-init: eth0 never appeared");
                unsafe { libc::_exit(0) };
            }
            // Head start for the image's own client; step in only if it did nothing.
            std::thread::sleep(Duration::from_secs(8));
            if iface_configured("eth0") {
                info!("vk-agent image-init: eth0 configured by the image");
            } else {
                info!("vk-agent image-init: image did not configure eth0 — running dhclient");
                if !run_cmd("dhclient", &["-1", "eth0"]) {
                    warn!(
                        "vk-agent image-init: dhclient fallback failed (no dhcp client in image?)"
                    );
                }
            }
            unsafe { libc::_exit(0) };
        }
    }
    // Configure additional NICs before the PID 1 handoff so startup sees every interface.
    configure_extra_nics(cmdline, "image-init");
    // Seed /etc/resolv.conf with the switch's resolver so name resolution works even
    // on images that DHCP an address but don't wire up DNS (no systemd-resolved).
    write_resolv_conf(cmdline);
}

/// Whether `iface` has an address/route yet — proxied by an entry in
/// `/proc/net/route` (a freshly link-up-only interface has none; a DHCP'd or
/// statically-configured one does). Avoids depending on iproute2 in the image.
fn iface_configured(iface: &str) -> bool {
    std::fs::read_to_string("/proc/net/route")
        .map(|s| {
            s.lines()
                .skip(1)
                .any(|l| l.split_whitespace().next() == Some(iface))
        })
        .unwrap_or(false)
}

/// Assign `ip_cidr` to `iface` and bring it up without adding a route.
fn set_iface_addr(iface: &str, ip_cidr: &str) -> Result<()> {
    let (ip_str, prefix) = match ip_cidr.split_once('/') {
        Some((ip, p)) => (ip, p.parse::<u32>().context("parsing the IP prefix")?),
        None => (ip_cidr, 24),
    };
    let ip: std::net::Ipv4Addr = ip_str.parse().context("parsing the NIC address")?;
    crate::netcfg::set_addr(iface, ip, prefix)
}

/// Apply a static `VIRTKIT_VM_IP` (`a.b.c.d/prefix`) + `VIRTKIT_VM_GW` to eth0 via
/// ioctls (address, netmask, default route).
fn set_static_network(ip_cidr: &str, gw: &str) -> Result<()> {
    let (ip_str, prefix) = match ip_cidr.split_once('/') {
        Some((ip, p)) => (ip, p.parse::<u32>().context("parsing the IP prefix")?),
        None => (ip_cidr, 24),
    };
    let ip: std::net::Ipv4Addr = ip_str.parse().context("parsing VIRTKIT_VM_IP")?;
    let gw: std::net::Ipv4Addr = gw.parse().context("parsing VIRTKIT_VM_GW")?;
    crate::netcfg::set_addr("eth0", ip, prefix)?;
    crate::netcfg::add_default_route(gw)?;
    Ok(())
}

/// Write /etc/resolv.conf from VIRTKIT_VM_DNS (comma-separated nameservers), set by
/// the executor for both the kernel `ip=` pool net and the static switch address — the
/// kernel `ip=` autoconf brings the interface up but carries no resolver, and a
/// generic guest has no initramfs/userland to write one. DHCP guests get their
/// resolver from dhclient (no VIRTKIT_VM_DNS), so this is a no-op there.
fn write_resolv_conf(cmdline: &HashMap<String, String>) {
    if build_guest(cmdline) {
        return;
    }
    let Some(dns) = cmdline.get("VIRTKIT_VM_DNS") else {
        return;
    };
    let conf = resolv_conf(dns);
    if conf.is_empty() {
        return;
    }
    match write_etc("resolv.conf", &conf) {
        Ok(()) => info!("vk-agent init: resolv.conf nameservers {dns}"),
        Err(e) => warn!("vk-agent init: writing /etc/resolv.conf failed: {e}"),
    }
}

/// Write `/etc/<name>`, creating `/etc` if the image omits it.
fn write_etc(name: &str, content: &str) -> io::Result<()> {
    let root = Path::new("/");
    ensure_etc(root);
    std::fs::write(root.join("etc").join(name), content)
}

/// Create `root/etc` (0755) for `resolv.conf` and `hosts` if the image omits it.
/// Images built `FROM scratch` can lack `/etc`.
pub(crate) fn ensure_etc(root: &Path) {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let etc = root.join("etc");
    match std::fs::DirBuilder::new().mode(0o755).create(&etc) {
        // Restore bits masked by umask. If chmod fails, the directory still exists.
        Ok(()) => {
            let _ = std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o755));
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => warn!("vk-agent init: creating {} failed: {e}", etc.display()),
    }
}

/// Render a resolv.conf body from a `VIRTKIT_VM_DNS` value: one `nameserver` line
/// per comma-separated entry (the cmdline allows `1.1.1.1,8.8.8.8`). Empty in, empty out.
fn resolv_conf(dns: &str) -> String {
    dns.split(',')
        .filter(|s| !s.is_empty())
        .map(|ns| format!("nameserver {ns}\n"))
        .collect()
}

/// Wait up to `tries` × 100 ms for the default gateway to become reachable. A poke
/// datagram makes the kernel ARP for the gateway (payload irrelevant — a drop just re-ARPs
/// next poll); a completed `/proc/net/arp` entry means the switch answered. The switch
/// itself answers ARP for the gateway, so the probe works under any egress policy.
fn wait_for_gateway(gw: &str, tries: u32) -> bool {
    for _ in 0..tries {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            let _ = sock.send_to(&[0], (gw, 53));
        }
        if gateway_reachable(gw) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// True when `/proc/net/arp` lists `gw` with a resolved hardware address (ATF_COM set).
fn gateway_reachable(gw: &str) -> bool {
    std::fs::read_to_string("/proc/net/arp")
        .map(|text| arp_has_resolved_entry(&text, gw))
        .unwrap_or(false)
}

/// True when an `/proc/net/arp` dump lists `gw` with the ATF_COM flag set — a resolved
/// hardware address. Columns: IP address, HW type, Flags, HW address, Mask, Device.
fn arp_has_resolved_entry(text: &str, gw: &str) -> bool {
    /// `/proc/net/arp` flag for a completed (resolved) entry — `ATF_COM`.
    const ATF_COM: u32 = 0x2;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3
            && cols[0] == gw
            && let Ok(flags) = u32::from_str_radix(cols[2].trim_start_matches("0x"), 16)
        {
            return flags & ATF_COM != 0;
        }
    }
    false
}

/// Wait up to `tries` × 100 ms for a network interface to appear.
fn wait_for_iface(name: &str, tries: u32) -> bool {
    let path = format!("/sys/class/net/{name}");
    for _ in 0..tries {
        if Path::new(&path).exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Whether the run manages compose services (`VIRTKIT_CTL=1`) — the one gate
/// `claim_run_tmpfs` and `maybe_ctlfs` must agree on, since a claim without the control fs
/// is a pointless tmpfs and a control fs without the claim is the mount an image's init
/// hides.
fn ctl_enabled(cmdline: &HashMap<String, String>) -> bool {
    cmdline.get("VIRTKIT_CTL").map(String::as_str) == Some("1")
}

/// VIRTKIT_CTL=1: fork the agent's `ctlfs` — the compose control plane mounted
/// at /run/vk/services (each operation bridges to the host manager over vsock).
/// Mounted one level down so /run/vk stays a plain directory with room for the
/// run's other endpoints. Its nodes are attributed to the run's own user, so a
/// primary that runs as the image's `USER` can drive its siblings — off the same
/// `VIRTKIT_DEFAULT_RUN_USER` the exec server drops served commands by. The variable, not a
/// `RunConfig`: an older image's `/etc/virtkit/user` capture can name the user with no boot
/// config to carry it, and the run's other endpoints read it the same way.
fn maybe_ctlfs(cmdline: &HashMap<String, String>) {
    if !ctl_enabled(cmdline) {
        return;
    }
    let (uid, gid) = ctl_owner_ids(&std::env::var("VIRTKIT_DEFAULT_RUN_USER").unwrap_or_default());
    if let Err(e) = fork_agent(&[
        "ctlfs".into(),
        "/run/vk/services".into(),
        uid.to_string(),
        gid.to_string(),
    ]) {
        warn!("vk-agent init: control fs failed to start: {e}");
    }
}

/// The ids the control fs attributes its nodes to. The run's own user owns them — writing a
/// `ctl` file is the run's business, and a primary the image declares a `USER` for is not root
/// once it drops (`--init entrypoint`) or once a served command does.
///
/// Resolved by the same [`vk_core::exec::server::resolve_user`] the served commands are dropped
/// with, off the same `VIRTKIT_DEFAULT_RUN_USER` the exec server reads, so the owner is the uid
/// those processes actually get: a `USER` the image's passwd does not list still resolves — as a
/// bare uid with gid 0, the way `docker run --user <uid>` does — and a `user:group` spec takes
/// its gid from the group half. `drop_ids_for_user` cannot share this: `setpriv --init-groups`
/// needs a real passwd entry, where the kernel checking this mount needs only the number. So
/// the two can disagree — an image with no usable `setpriv` keeps a root entrypoint while these
/// nodes are the USER's; root writes them anyway (`CAP_DAC_OVERRIDE`), so the mismatch costs
/// nothing and is not worth reconciling.
///
/// Root when the image declares no user, and when the spec does not resolve at all.
fn ctl_owner_ids(user: &str) -> (u32, u32) {
    if user.is_empty() || user == "root" {
        return (0, 0);
    }
    match vk_core::exec::server::resolve_user(user) {
        Ok(ru) => (ru.uid, ru.gid),
        Err(e) => {
            warn!(
                "vk-agent init: USER {user} does not resolve ({e}) — the control fs stays root's"
            );
            (0, 0)
        }
    }
}

// The flags and tmpfs options systemd's own `mount_setup` mounts /run with (`mode=0755` +
// `TMPFS_LIMITS_RUN`, systemd v257) — not the kernel tmpfs default, which is 1777 and capped
// only at ½·guest-RAM. Both init paths mount /run this way: `mount_api_filesystems` for the
// guest the agent keeps, `claim_run_tmpfs` for the one it hands to the image — which then
// finds the /run it would have mounted itself, options and all.
const RUN_TMPFS_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_STRICTATIME;
const RUN_TMPFS_DATA: &str = "mode=0755,size=20%,nr_inodes=800k";

/// The full-VM path: claim /run as a tmpfs before anything is put under it.
/// An init that finds nothing mounted on /run mounts its own tmpfs
/// there — which would hide the FUSE mount underneath it, leaving /run/vk/services in
/// /proc/self/mounts and unreachable — while one that finds /run already a mount point
/// leaves it alone (systemd checks exactly that, in `mount_one`, for every API mount
/// point it sets up). The image's baked /run dirs are recreated on the new tmpfs, so a
/// service's runtime dir (e.g. /run/redis) survives the claim.
///
/// Should an init ever mount over a claimed /run anyway, the control fs goes back to being
/// unreachable — what the full-VM path did before it was mounted at all — and nothing else
/// about the boot changes.
///
/// The default path needs none of this: `mount_api_filesystems` already put /run on a
/// tmpfs and no image init follows it.
///
/// The compose control fs, `socket` volumes under /run and the run's environment published
/// for login shells (`publish_env`, whenever the boot carries a config) all require this
/// claim. The warning therefore refers to anything this boot placed there.
fn claim_run_tmpfs(cmdline: &HashMap<String, String>, publishes_env: bool) {
    // An image init that replaces /run would hide a socket bound there before exec.
    if !publishes_env && !ctl_enabled(cmdline) && !socket_volume_under_run(cmdline) {
        return;
    }
    // Keep the initrd's /run with udev's records for unlocked disks and LVM volumes.
    if cmdline.get("VIRTKIT_BOOT").map(String::as_str) == Some("initrd") {
        return;
    }
    // As `mount_api_filesystems` does: an image that ships no /run (FROM scratch) has
    // nothing to mount on otherwise.
    let _ = std::fs::create_dir_all("/run");
    if let Err(e) = mount_tmpfs_keep_dirs("/run", RUN_TMPFS_FLAGS, RUN_TMPFS_DATA) {
        // Mount the control fs anyway: an image whose init leaves /run alone still gets a
        // working one, and one that does not is no worse off than before.
        warn!(
            "vk-agent image-init: mounting /run failed: {e} — what this boot puts \
             under /run may not survive the image's own init"
        );
    }
}

/// Guest vsock port + socket of the host-exec channel (`VIRTKIT_HOST_EXEC_PORT`):
/// the guest-side forwarder presents `/run/vk/host.sock`, relaying each connection
/// to the host's `vk-agent serve` (which enforces its own command allowlist).
const HOST_EXEC_SOCK: &str = "/run/vk/host.sock";

/// Argv for the guest-side host-exec forwarder: listen on [`HOST_EXEC_SOCK`] and
/// relay to the host over `port` — the exact shape of the SSH-agent forward. When
/// a non-root run user is given, the socket is chowned to it so a job stage running
/// as that user can reach the host channel (`vk-agent -s /run/vk/host.sock exec …`).
fn host_exec_forward_args(port: &str, run_user: Option<&str>) -> Vec<String> {
    unix_forward_args(HOST_EXEC_SOCK, port, run_user)
}

/// Build argv for the common SSH-agent, host-exec and `socket`-volume forwarder. It listens
/// on `listen`, relays over vsock `port`, and chowns the socket to a non-root run user.
fn unix_forward_args(listen: &str, port: &str, run_user: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--socket".into(),
        format!("vsock://{port}"),
        "forward".into(),
        "--listen".into(),
        listen.into(),
    ];
    if let Some(user) = run_user {
        args.push("--chown".into());
        args.push(user.into());
    }
    args
}

/// Parse `VIRTKIT_SOCKETS=path:port[,…]` into guest paths and vsock ports. The driver
/// excludes ':' from guest paths, so splitting at the last one is exact. Ignore blanks;
/// warn and skip malformed entries without failing the boot.
fn socket_volume_specs(raw: &str) -> Vec<(String, u32)> {
    raw.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .filter_map(|e| match e.rsplit_once(':') {
            Some((path, port)) if path.starts_with('/') => match port.parse::<u32>() {
                Ok(port) => Some((path.to_string(), port)),
                Err(err) => {
                    warn!("vk-agent init: VIRTKIT_SOCKETS entry {e:?}: bad port: {err}");
                    None
                }
            },
            _ => {
                warn!("vk-agent init: VIRTKIT_SOCKETS entry {e:?}: want /guest/path:port");
                None
            }
        })
        .collect()
}

/// Whether a `socket` volume requires /run to be claimed before image init. `/var/run`
/// counts because images commonly link it to /run; the claim is redundant when it is real.
fn socket_volume_under_run(cmdline: &HashMap<String, String>) -> bool {
    cmdline
        .get("VIRTKIT_SOCKETS")
        .map(|raw| {
            socket_volume_specs(raw)
                .iter()
                .any(|(p, _)| p.starts_with("/run/") || p.starts_with("/var/run/"))
        })
        .unwrap_or(false)
}

/// Wait this long for all socket forwarders to exec and bind before the entrypoint or image
/// init can race them and see ENOENT. One deadline bounds the whole set.
const SOCKET_VOLUME_WAIT: Duration = Duration::from_secs(2);
/// How often to look, waiting out [`SOCKET_VOLUME_WAIT`].
const SOCKET_VOLUME_POLL: Duration = Duration::from_millis(10);

/// Present each `socket` volume through a guest-side forwarder at its guest path. Create
/// parent directories and give the socket to the run user so non-root entrypoints can
/// connect. Binding replaces any existing guest-path inode, so callers must use guest-owned
/// paths. Fail entries independently, then wait once for all that started.
fn maybe_socket_volumes(cmdline: &HashMap<String, String>) {
    let Some(raw) = cmdline.get("VIRTKIT_SOCKETS") else {
        return;
    };
    use std::os::unix::fs::DirBuilderExt;
    let run_user = std::env::var("VIRTKIT_DEFAULT_RUN_USER").ok();
    let mut started = Vec::new();
    for (path, port) in socket_volume_specs(raw) {
        if let Some(parent) = Path::new(&path).parent()
            && let Err(e) = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
        {
            warn!(
                "vk-agent init: socket volume {path}: creating {}: {e}",
                parent.display()
            );
            continue;
        }
        let args = unix_forward_args(&path, &port.to_string(), run_user.as_deref());
        match fork_agent(&args) {
            Ok(_) => {
                info!("vk-agent init: socket volume {path} -> host (vsock {port})");
                started.push(path);
            }
            Err(e) => warn!("vk-agent init: socket volume {path}: forwarder failed to start: {e}"),
        }
    }
    let deadline = std::time::Instant::now() + SOCKET_VOLUME_WAIT;
    for path in started {
        if !wait_for_socket(&path, deadline) {
            warn!(
                "vk-agent init: socket volume {path}: no socket within \
                 {SOCKET_VOLUME_WAIT:?}; whatever opens it first may see ENOENT"
            );
        }
    }
}

/// Poll for a unix socket at `path` until `deadline`. A stale file or directory does not
/// satisfy the wait. Check once even when the deadline has passed.
fn wait_for_socket(path: &str, deadline: std::time::Instant) -> bool {
    use std::os::unix::fs::FileTypeExt;
    loop {
        if std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(SOCKET_VOLUME_POLL);
    }
}

/// Optionally expose the host command channel (`VIRTKIT_HOST_EXEC_PORT`): a
/// guest-side forwarder presents [`HOST_EXEC_SOCK`], so guest tooling reaches the
/// host's `vk-agent serve` at a discoverable path with no transport knowledge
/// (`vk-agent -s /run/vk/host.sock exec …`). Only protocol bytes cross the vsock;
/// what may actually run is decided host-side (`serve --exec-wrapper`).
fn maybe_host_exec(cmdline: &HashMap<String, String>) {
    let Some(port) = cmdline.get("VIRTKIT_HOST_EXEC_PORT") else {
        return;
    };
    if let Err(e) = std::fs::create_dir_all("/run/vk") {
        warn!("vk-agent init: creating /run/vk failed: {e}");
        return;
    }
    let agent_bin = install_agent_bin();
    // Give the socket to the run user (VIRTKIT_DEFAULT_RUN_USER, set above by
    // export_default_run_user/apply_boot_config; unset when the stage runs as root)
    // so a non-root job stage can reach the host channel.
    let run_user = std::env::var("VIRTKIT_DEFAULT_RUN_USER").ok();
    if let Err(e) = fork_agent(&host_exec_forward_args(port, run_user.as_deref())) {
        warn!("vk-agent init: host-exec forward failed to start: {e}");
    }
    if !agent_bin && agent_on_path(cmdline) {
        warn!("vk-agent init: `vk-agent` is not on the PATH for the host command channel");
    }
}

/// Whether the host serves this VM's compose services to `vk-agent exec --service`.
fn service_exec(cmdline: &HashMap<String, String>) -> bool {
    vk_core::service_exec::enabled(
        cmdline
            .get(vk_core::service_exec::CMDLINE_KEY)
            .map(String::as_str),
    )
}

/// Whether the guest's commands find the agent on their `PATH`: when its host serves the VM's
/// compose services ([`service_exec`]) or `vk-agent build` and `snapshot`
/// ([`vk_core::guest_build::CMDLINE_KEY`]) over the host command channel, or the job has a
/// pipeline space for `vk-agent cp`, `ls`, `rm` and `artifact`
/// ([`vk_core::pipeline_artifacts::CMDLINE_KEY`]).
fn agent_on_path(cmdline: &HashMap<String, String>) -> bool {
    let on = |key| cmdline.get(key).is_some_and(|v| v == "1");
    service_exec(cmdline)
        || on(vk_core::guest_build::CMDLINE_KEY)
        || on(vk_core::pipeline_artifacts::CMDLINE_KEY)
}

/// The directory of [`crate::runenv::AGENT_BIN`], on the `PATH` of a VM where
/// [`agent_on_path`]; on the `/run` tmpfs, never in the image.
const AGENT_BIN_DIR: &str = "/run/vk/bin";

/// `path` with [`AGENT_BIN_DIR`] last, once.
fn with_agent_bin_dir(path: &str) -> String {
    if path.split(':').any(|d| d == AGENT_BIN_DIR) {
        path.to_string()
    } else if path.is_empty() {
        AGENT_BIN_DIR.to_string()
    } else {
        format!("{path}:{AGENT_BIN_DIR}")
    }
}

/// Make the running agent reachable at [`crate::runenv::AGENT_BIN`] for guest processes — the
/// host-exec client and the login-shell hook — once per boot, whichever needs it first.
/// Whether it is there.
fn install_agent_bin() -> bool {
    static DONE: OnceLock<bool> = OnceLock::new();
    *DONE.get_or_init(|| {
        match install_host_exec_agent(HOST_EXEC_AGENT_SOURCE, crate::runenv::AGENT_BIN) {
            Ok(()) => true,
            Err(e) => {
                warn!(
                    "vk-agent init: mounting {} failed: {e:#}",
                    crate::runenv::AGENT_BIN
                );
                false
            }
        }
    })
}

fn install_host_exec_agent(src: &str, dest: &str) -> Result<()> {
    let dest_path = Path::new(dest);
    let parent = dest_path
        .parent()
        .with_context(|| format!("{dest} has no parent directory"))?;
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let _ = std::fs::remove_file(dest_path);
    // Bind-mount the running agent rather than copying it: the client always matches the
    // live binary and the image needn't ship it. The bind needs an existing dest inode,
    // hence the empty placeholder file created just above.
    std::fs::File::create(dest_path).with_context(|| format!("creating {dest}"))?;
    if let Err(e) = mount(src, dest, "", libc::MS_BIND) {
        let _ = std::fs::remove_file(dest_path);
        return Err(e).with_context(|| format!("mounting {src} on {dest}"));
    }
    Ok(())
}

fn maybe_ssh_serve(cmdline: &HashMap<String, String>) {
    if cmdline.get("VIRTKIT_SSH").map(String::as_str) != Some("1") {
        return;
    }
    // VIRTKIT_SSH_KEYS: comma-separated public keys encoded as `type:base64`
    // (spaces stripped so they fit on the kernel cmdline).
    let keys_raw = cmdline
        .get("VIRTKIT_SSH_KEYS")
        .map(String::as_str)
        .unwrap_or("");
    let keys: Vec<String> = keys_raw
        .split(',')
        .filter(|s| !s.is_empty())
        .filter_map(|entry| match entry.split_once(':') {
            Some((t, b)) => Some(format!("{t} {b}")),
            None => {
                warn!("vk-agent init: skipping malformed VIRTKIT_SSH_KEYS entry (no `:`)");
                None
            }
        })
        .collect();
    if keys.is_empty() {
        warn!("vk-agent init: VIRTKIT_SSH_KEYS empty — ssh server disabled");
        return;
    }
    let user = cmdline
        .get("VIRTKIT_SSH_USER")
        .cloned()
        .unwrap_or_else(|| "root".into());
    let mut args = vec![
        "--socket".into(),
        format!("vsock://{SSH_VSOCK_PORT}"),
        "ssh-serve".into(),
    ];
    for key in &keys {
        args.push("--authorized-key".into());
        args.push(key.clone());
    }
    args.push("--user".into());
    args.push(user);
    if let Err(e) = fork_agent(&args) {
        warn!("vk-agent init: ssh server failed to start: {e}");
    }
}

/// Argv for the guest-side SSH-agent forwarder: listen on the guest SSH_AUTH_SOCK and
/// relay to the host over `port` (the host splices it to its real `$SSH_AUTH_SOCK`).
/// When a non-root run user is given, the socket is chowned to it so that user's
/// ssh/git (a served/exec'd stage) can open it.
fn ssh_agent_forward_args(port: &str, run_user: Option<&str>) -> Vec<String> {
    unix_forward_args(SSH_AGENT_SOCK, port, run_user)
}

/// Optionally forward the host's SSH agent (`VIRTKIT_SSH_AGENT_PORT`): start the guest-side
/// forwarder presenting a unix socket, then point `SSH_AUTH_SOCK` at it so served/exec'd
/// commands (ssh, git) find it. Only agent protocol bytes cross the vsock — keys stay host-side.
fn maybe_ssh_agent(cmdline: &HashMap<String, String>) {
    let Some(port) = cmdline.get("VIRTKIT_SSH_AGENT_PORT") else {
        return;
    };
    // Give the socket to the run user (VIRTKIT_DEFAULT_RUN_USER, set earlier in init;
    // unset when stages run as root) so that user's ssh/git can open it.
    let run_user = std::env::var("VIRTKIT_DEFAULT_RUN_USER").ok();
    match fork_agent(&ssh_agent_forward_args(port, run_user.as_deref())) {
        // Set it before spawn_serve so the served stages inherit it (single-threaded here).
        // SAFETY: PID 1, no other threads yet (serve/net not forked).
        Ok(_) => unsafe { std::env::set_var("SSH_AUTH_SOCK", SSH_AGENT_SOCK) },
        Err(e) => warn!("vk-agent init: ssh-agent forward failed to start: {e}"),
    }
}

/// `VIRTKIT_MODE=service`: run the boot config's entrypoint as its user, in its
/// workdir. Normally forked (the agent stays PID 1 and reaps orphans); under
/// VIRTKIT_DEBUG it is run then held so a crash doesn't panic PID 1 and the console
/// keeps the error.
fn run_service(cmdline: &HashMap<String, String>, config: Option<&RunConfig>) -> Result<()> {
    let cfg = config.cloned().unwrap_or_default();
    let argv = service_argv(&cfg, Path::new("/sbin/init").exists());
    let user = service_user(&cfg.user);
    chdir_workdir(&cfg);
    info!(
        "vk-agent init: service as {}: {:?}",
        if cfg.user.is_empty() {
            "root"
        } else {
            &cfg.user
        },
        argv
    );

    // VIRTKIT_DEBUG=1: fork, wait, then hold for inspection. This path installs no signal
    // handler, so `vk-agent poweroff` reports success but the hold, and every process in the
    // guest, lasts until host teardown.
    if cmdline.get("VIRTKIT_DEBUG").map(String::as_str) == Some("1") {
        match fork_exec_wait(&argv, &user) {
            Ok(code) => {
                warn!("vk-agent init: service exited rc={code} — holding (VIRTKIT_DEBUG)")
            }
            Err(e) => warn!("vk-agent init: service failed: {e} — holding (VIRTKIT_DEBUG)"),
        }
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }

    // Fork the service as a child — the agent (PID 1) stays to reap orphans.
    let service_pid = fork_exec(&argv, &user)?;
    info!("vk-agent init: service pid {service_pid}");
    SERVICE_PID.store(service_pid, std::sync::atomic::Ordering::Relaxed);

    // Handle a forwarded shutdown (poweroff or reboot) even while the readiness gate below is
    // still waiting.
    install_term_handler();

    // Gate readiness on the image's EXPOSEd ports before advertising the guest as up: the host
    // (prepare) polls the exec server started just below, so holding it back until the ports
    // accept connections keeps a CI job from racing a still-initializing service.
    wait_for_exposed_ports(cmdline, &cfg, service_pid);

    // VIRTKIT_SERVE=1: start the vsock exec server — the readiness signal prepare polls, also a
    // live-debugging channel: vk-agent -s vsock-auto://<vsock.sock>:4444 exec -- <cmd>
    let serve_pid = if cmdline.get("VIRTKIT_SERVE").map(String::as_str) == Some("1") {
        let socket = socket_from_cmdline();
        match spawn_serve(&socket, None, None) {
            Ok(pid) => {
                info!("vk-agent init: exec server up on {socket} (pid {pid})");
                Some(pid)
            }
            Err(e) => {
                warn!("vk-agent init: exec server failed to start: {e}");
                None
            }
        }
    } else {
        None
    };

    // Watch the power button and the kernel's OOM kills after the last fork, so the forked
    // children never inherit these threads (matching `run_init`). A stop requested before the
    // worker starts goes straight to the service: the exec server is not up to run workloads.
    start_stop_worker();
    crate::button::watch_power_button();
    crate::oomkills::watch();

    supervise_service(service_pid, serve_pid)
}

/// Hold guest readiness until every EXPOSEd TCP port accepts connections. The host observes
/// readiness through the exec server the caller starts *after* this returns, so blocking here
/// delays "ready" until the service truly listens — a CI job then never connects before, say,
/// the database is up. Probes the guest's own LAN address, not loopback: a listener bound only
/// to 127.0.0.1 (as some DB init phases briefly are) must not count as ready, since a peer over
/// the LAN could not reach it. Orphans are reaped meanwhile; if the service process itself exits
/// before its ports open, the VM powers off (as supervise_service would), which the host reads
/// as the service failing to come up. No ports — or no known address — returns at once, leaving
/// readiness at "the guest booted".
fn wait_for_exposed_ports(
    cmdline: &HashMap<String, String>,
    cfg: &RunConfig,
    service_pid: libc::pid_t,
) {
    if cfg.exposed_ports.is_empty() {
        return;
    }
    let Some(ip) = guest_ip_from_cmdline(cmdline) else {
        warn!("vk-agent init: no VIRTKIT_VM_IP — skipping the exposed-port readiness gate");
        return;
    };
    for &port in &cfg.exposed_ports {
        let target = std::net::SocketAddr::from((ip, port));
        loop {
            reap_orphans_or_poweroff(service_pid);
            if std::net::TcpStream::connect_timeout(&target, Duration::from_secs(1)).is_ok() {
                info!("vk-agent init: service port {port} ready");
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// The guest's own LAN address from `VIRTKIT_VM_IP` (`a.b.c.d/prefix`), dropping the prefix.
/// `None` when the key is absent (e.g. a DHCP boot) or unparseable, which leaves readiness at
/// the boot-level gate.
fn guest_ip_from_cmdline(cmdline: &HashMap<String, String>) -> Option<std::net::Ipv4Addr> {
    cmdline
        .get("VIRTKIT_VM_IP")
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
}

/// Non-blocking reap of exited children while gating on readiness. If the reaped child is the
/// service itself, power off — mirroring supervise_service's rule that the service exiting ends
/// the guest, so a crash during init surfaces to the host as the service never becoming ready.
fn reap_orphans_or_poweroff(service_pid: libc::pid_t) {
    loop {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            break; // 0 = no child has exited; <0 = EINTR/ECHILD
        }
        if pid == service_pid {
            let code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                -libc::WTERMSIG(status)
            };
            if end_on_service_exit() {
                info!(
                    "vk-agent init: service exited (code {code}) before its ports opened; \
                     powering off"
                );
                poweroff();
            }
        }
    }
}

/// Reap orphans as PID 1. On service exit, power off unless the stop worker is still giving
/// workloads time to exit (see [`end_on_service_exit`]).
/// If the optional exec server exits, log it and continue (service is the primary).
fn supervise_service(service_pid: libc::pid_t, serve_pid: Option<libc::pid_t>) -> Result<()> {
    let mut deferred = false;
    loop {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                // ECHILD after the service's exit was handed to the stop worker: it ends the
                // machine once the grace is over, and the alarm `end_on_service_exit` armed
                // bounds the wait.
                Some(libc::ECHILD) if deferred => {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                _ => break, // ECHILD: nothing left to wait on
            }
        }
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -libc::WTERMSIG(status)
        };
        if pid == service_pid {
            info!("vk-agent init: service exited (code {code})");
            if end_on_service_exit() {
                break;
            }
            deferred = true;
            continue;
        }
        if Some(pid) == serve_pid {
            info!("vk-agent init: exec server exited (code {code})");
            continue; // service is still running; keep supervising
        }
        // an orphan was reaped — keep supervising
    }
    poweroff();
}

/// The argv a service boots: the config's entrypoint+cmd; with none, a self-booting
/// image (systemd) hands off to /sbin/init, else a shell (debuggable, never a panic).
fn service_argv(cfg: &RunConfig, have_sbin_init: bool) -> Vec<String> {
    let argv = cfg.argv();
    if !argv.is_empty() {
        return argv;
    }
    if have_sbin_init {
        warn!("vk-agent init: no service command in the boot config — forking /sbin/init");
        vec!["/sbin/init".into()]
    } else {
        warn!("vk-agent init: no service command in the boot config — forking /bin/sh");
        vec!["/bin/sh".into()]
    }
}

/// chdir into the config's WORKDIR, like `docker run` — so a relative argv resolves there,
/// and so anything PID 1 goes on to start inherits it. Best effort: a directory the image
/// does not have warns and leaves the cwd alone. `/` (or none) is already the cwd.
fn chdir_workdir(cfg: &RunConfig) {
    if cfg.workdir.is_empty() || cfg.workdir == "/" {
        return;
    }
    if let Err(e) = std::env::set_current_dir(&cfg.workdir) {
        warn!("vk-agent init: chdir {} failed: {e}", cfg.workdir);
    }
}

/// The parent's resolution result, including the diagnostic the child can write after fork.
type ServiceUser = std::result::Result<Option<ResolvedUser>, String>;

/// Resolve the image's `USER` or compose `user:` override as for a served command, including
/// an explicit group. An empty value or `root` keeps the current credentials. The child drops
/// privileges without `setpriv`. An unresolved name fails startup as in `docker run`, leaving
/// PID 1 to power off or hold the guest in debug mode.
fn service_user(user: &str) -> ServiceUser {
    if user.is_empty() || user == "root" {
        return Ok(None);
    }
    resolve_user(user)
        .map(Some)
        .map_err(|e| format!("vk-agent init: user {user} does not resolve: {e}"))
}

/// Hand PID 1 to the entrypoint through `setpriv`. The caller verifies the drop and supplies
/// numeric IDs from the image's passwd.
fn setpriv_wrap(argv: Vec<String>, reuid: &str, regid: &str) -> Vec<String> {
    let mut v: Vec<String> = [
        "setpriv",
        "--reuid",
        reuid,
        "--regid",
        regid,
        "--init-groups",
        "--",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    v.extend(argv);
    v
}

/// Apply the service credentials in the child before calling [`exec_argv`]. A lookup or
/// credential error exits 126 to prevent the command from running as root. Preparing argv
/// and reporting a failed drop can allocate after fork.
fn exec_as(argv: &[String], user: &ServiceUser) -> ! {
    match user {
        Ok(None) => {}
        Ok(Some(user)) => {
            if let Err(e) = drop_to(user) {
                eprintln!(
                    "vk-agent init: cannot become {}:{}: {e}",
                    user.uid, user.gid
                );
                // SAFETY: _exit(2) ends the child without running the parent's destructors.
                unsafe { libc::_exit(126) };
            }
        }
        Err(msg) => {
            // SAFETY: write(2) and _exit(2) are async-signal-safe after fork in a multithreaded test.
            unsafe {
                libc::write(2, msg.as_ptr().cast(), msg.len());
                libc::write(2, c"\n".as_ptr().cast(), 1);
                libc::_exit(126);
            }
        }
    }
    exec_argv(argv)
}

/// execvp(argv) — replaces this process (PATH-searched). Never returns on success.
fn exec_argv(argv: &[String]) -> ! {
    let e = try_exec_argv(argv);
    eprintln!("vk-agent init: exec {:?} failed: {e}", argv.first());
    unsafe { libc::_exit(127) };
}

/// Try to become `argv`, handing back the error if that failed: `execvp` returns only on
/// failure, and leaves this process able to try something else.
fn try_exec_argv(argv: &[String]) -> io::Error {
    let c_argv: Vec<CString> = argv.iter().map(|a| cstr(a)).collect();
    let mut ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe { libc::execvp(c_argv[0].as_ptr(), ptrs.as_ptr()) };
    io::Error::last_os_error()
}

fn set_child_subreaper() {
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) } != 0 {
        warn!(
            "vk-agent init: PR_SET_CHILD_SUBREAPER failed: {}",
            io::Error::last_os_error()
        );
    }
}

/// fork() + exec the serve agent (`… --socket <socket> serve [--inactivity-timeout]`).
fn spawn_serve(
    socket: &SocketAddr,
    inactivity_timeout: Option<u64>,
    handoff_fd: Option<std::os::fd::RawFd>,
) -> Result<libc::pid_t> {
    let mut args = vec![
        "--socket".to_string(),
        socket.to_string(),
        "serve".to_string(),
    ];
    if let Some(t) = inactivity_timeout {
        args.push("--inactivity-timeout".to_string());
        args.push(t.to_string());
    }
    if let Some(fd) = handoff_fd {
        args.push("--handoff-fd".to_string());
        args.push(fd.to_string());
    }
    let pid = fork_agent(&args)?;
    info!("vk-agent init: serve started (pid {pid})");
    Ok(pid)
}

/// fork() and exec this agent binary (/proc/self/exe) with `args`; return the child
/// pid in the parent. For the long-running children init supervises (serve/net/ssh).
fn fork_agent(args: &[String]) -> Result<libc::pid_t> {
    // Exec the magic `/proc/self/exe` path directly rather than its readlink target:
    // after an initramfs pivot the agent's on-disk path (the initramfs `/init`) is gone,
    // but `/proc/self/exe` still execs the running binary in the forked child.
    let mut argv_owned = vec![cstr("/proc/self/exe")];
    argv_owned.extend(args.iter().map(|a| cstr(a)));
    let mut argv: Vec<*const libc::c_char> = argv_owned.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());

    // SAFETY: fork in a sync, single-threaded PID 1 (no tokio runtime here); the
    // child only calls execv before touching anything else.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("fork failed: {}", io::Error::last_os_error());
    }
    if pid == 0 {
        unsafe { libc::execv(argv_owned[0].as_ptr(), argv.as_ptr()) };
        unsafe { libc::_exit(127) };
    }
    Ok(pid)
}

/// fork() + exec `argv`; return the child pid in the parent without waiting.
fn fork_exec(argv: &[String], user: &ServiceUser) -> Result<libc::pid_t> {
    // SAFETY: PID 1 is single-threaded here (no Tokio runtime), so the child can allocate
    // while preparing argv or reporting a failed credential change or exec.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("fork failed: {}", io::Error::last_os_error());
    }
    if pid == 0 {
        exec_as(argv, user); // never returns
    }
    Ok(pid)
}

/// Run the debug-mode service as `user` and wait for its exit status.
fn fork_exec_wait(argv: &[String], user: &ServiceUser) -> Result<i32> {
    // SAFETY: as in `fork_exec`. Multithreaded tests must pass a resolution error so the
    // child takes the async-signal-safe error path.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("fork failed: {}", io::Error::last_os_error());
    }
    if pid == 0 {
        exec_as(argv, user);
    }
    loop {
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            return Ok(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                -1
            });
        }
        if r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            bail!("waitpid failed: {}", io::Error::last_os_error());
        }
    }
}

/// Install shutdown handlers. SIGTERM and reboot requests reboot unless power-off was
/// requested; SIGINT and the service-stop alarm use the same decision. A power-off request
/// always powers off. A request first terminates the workloads (see [`start_stop_worker`]),
/// then SIGTERMs any running service and waits up to [`SERVICE_STOP_GRACE_SECS`], so
/// applications such as databases can flush state.
fn install_term_handler() {
    // SAFETY: `poweroff` never returns and is async-signal-safe enough for this handler: it
    // uses `sync`, atomic `DISK_MOUNTS`/`REBOOT_REQUESTED`/`POWEROFF_REQUESTED` reads, raw
    // open/ioctl/close, and `reboot`. The request handlers only store atomics and call
    // write(2) — or, before the stop worker runs, kill(2) and alarm(2) or `poweroff`.
    unsafe {
        // SIGTERM is how busybox's `reboot` signals PID 1, so treat it as a reboot request
        // (the host never SIGTERMs guest init — it uses SIG_POWEROFF or the ACPI button).
        libc::signal(
            libc::SIGTERM,
            handle_reboot_request as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGINT, handle_term as *const () as libc::sighandler_t);
        libc::signal(
            libc::SIGALRM,
            handle_term as *const () as libc::sighandler_t,
        );
        libc::signal(
            crate::poweroff::SIG_POWEROFF,
            handle_poweroff_request as *const () as libc::sighandler_t,
        );
        libc::signal(
            crate::poweroff::SIG_REBOOT,
            handle_reboot_request as *const () as libc::sighandler_t,
        );
    }
}

/// SIGINT (console interrupt) or SIGALRM (the service-stop grace elapsed): power off, or
/// reboot if a reboot was requested and a power-off was not (see [`poweroff`]).
extern "C" fn handle_term(_sig: libc::c_int) {
    poweroff();
}

/// Service process to terminate before shutdown. Zero means an agent-only boot, which shuts
/// down immediately.
static SERVICE_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Set by a reboot request so the shutdown path ([`poweroff`]) restarts the guest (ACPI reset)
/// instead of powering it off (ACPI S5), unless [`POWEROFF_REQUESTED`] is set; the host's VMM
/// keeper then relaunches it in place.
static REBOOT_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A host or power-button stop request. Overrides [`REBOOT_REQUESTED`] in either order
/// so the host keeper does not relaunch the VM after a reset.
static POWEROFF_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Prevent repeated requests from re-signalling the service or extending the grace period.
static STOP_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set once [`stop_service`] runs: from then on the service's exit ends the machine.
static SERVICE_STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by the first [`poweroff`] call, so a second one (the service-stop alarm, a racing
/// supervision loop) waits for it rather than freezing and ending the machine again.
static ENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Write end of the pipe that wakes [`start_stop_worker`]'s thread; negative until it runs.
static STOP_WAKE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Service grace period after SIGTERM. systemd allows units 90 seconds; this single-service
/// guest stays well below the host's own VMM shutdown grace period, `poweroff::TERM_GRACE`
/// for the workloads included.
const SERVICE_STOP_GRACE_SECS: libc::c_uint = 20;

extern "C" fn handle_poweroff_request(_sig: libc::c_int) {
    POWEROFF_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
    begin_shutdown();
}

/// A reboot request: same orderly shutdown as a poweroff, but the machine restarts (ACPI
/// reset) so the host keeper relaunches the VM in place.
extern "C" fn handle_reboot_request(_sig: libc::c_int) {
    REBOOT_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
    begin_shutdown();
}

/// Hand the first stop request to the stop worker; before it runs, stop the service directly.
fn begin_shutdown() {
    if STOP_REQUESTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let wake = STOP_WAKE.load(std::sync::atomic::Ordering::Relaxed);
    // SAFETY: write(2) is async-signal-safe.
    if wake >= 0 && unsafe { libc::write(wake, [0u8].as_ptr().cast(), 1) } == 1 {
        return;
    }
    stop_service();
}

/// Terminate the workloads away from the signal handlers: `poweroff::terminate_workloads`
/// reads `/proc` and sleeps through their grace. A thread waits on a pipe that
/// [`begin_shutdown`] writes, then runs it and [`stop_service`]. Without the worker, a stop
/// skips that step.
fn start_stop_worker() {
    let mut fds = [0; 2];
    // SAFETY: pipe2(2) into a two-element array. CLOEXEC keeps both ends out of the guest's
    // processes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        warn!(
            "vk-agent init: stop worker pipe: {}",
            io::Error::last_os_error()
        );
        return;
    }
    let [wait, wake] = fds;
    STOP_WAKE.store(wake, std::sync::atomic::Ordering::Relaxed);
    let worker = std::thread::Builder::new().spawn(move || {
        let mut byte = 0u8;
        loop {
            // SAFETY: read(2) of one byte into a local.
            match unsafe { libc::read(wait, (&raw mut byte).cast(), 1) } {
                1 => break,
                n if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
                // Not while `wake` is open; hand stop requests back to the handlers.
                _ => return retire_stop_worker(wait),
            }
        }
        // Record the reboot before terminating the workloads: when a command ends, the host asks
        // the agent whether the guest is rebooting.
        if REBOOT_REQUESTED.load(std::sync::atomic::Ordering::Relaxed)
            && !POWEROFF_REQUESTED.load(std::sync::atomic::Ordering::Relaxed)
            && let Err(e) = crate::poweroff::note_reboot()
        {
            warn!("vk-agent init: recording the reboot: {e}");
        }
        crate::poweroff::terminate_workloads(
            SERVICE_PID.load(std::sync::atomic::Ordering::Relaxed),
        );
        stop_service();
    });
    if let Err(e) = worker {
        warn!("vk-agent init: stop worker: {e}");
        retire_stop_worker(wait);
    }
}

/// Send stop requests back to the handlers' own [`stop_service`]. `wait` is closed but the
/// write end kept open, so a handler that loaded it meanwhile fails with EPIPE and falls back
/// too, rather than writing to a reused descriptor.
fn retire_stop_worker(wait: libc::c_int) {
    STOP_WAKE.store(-1, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: closing the pipe's read end, which nothing else uses.
    unsafe { libc::close(wait) };
}

/// Decide whether to end the machine after reaping the service. During the workloads' grace,
/// defer to the stop worker so workloads can finish flushing. Clearing [`SERVICE_PID`] makes
/// its [`stop_service`] call power off; an alarm bounds the wait if the worker stalls.
fn end_on_service_exit() -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    // Clear before checking: whichever of this and `stop_service` runs second sees the other.
    SERVICE_PID.store(0, SeqCst);
    let deferred = STOP_REQUESTED.load(SeqCst) && !SERVICE_STOPPING.load(SeqCst);
    if deferred {
        info!("vk-agent init: service exited; ending the machine after the workloads' grace");
        // The grace began before this exit, so it ends within TERM_GRACE; the margin keeps
        // the alarm from cutting it short. No other alarm is pending: `stop_service` arms the
        // service's, and it has not run (it would see no service and power off, arming none).
        let backstop = crate::poweroff::TERM_GRACE.as_secs().saturating_add(5);
        // SAFETY: alarm(2); its SIGALRM runs `handle_term`, which powers off.
        unsafe { libc::alarm(libc::c_uint::try_from(backstop).unwrap_or(libc::c_uint::MAX)) };
    }
    !deferred
}

/// Stop the service (if any), then end the machine. With no service, end it now; otherwise
/// SIGTERM the service and let its exit reach supervision, which ends the machine — the alarm
/// bounds a service that ignores SIGTERM.
fn stop_service() {
    SERVICE_STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
    let service = SERVICE_PID.load(std::sync::atomic::Ordering::SeqCst);
    if service <= 0 {
        poweroff()
    }
    // Like `docker stop`, signal only the service process, so wrappers must forward SIGTERM.
    // SAFETY: kill(2) and alarm(2) are async-signal-safe.
    unsafe {
        libc::kill(service, libc::SIGTERM);
        libc::alarm(SERVICE_STOP_GRACE_SECS);
    }
}

/// Reap reparented orphans; when the serve child exits, power off.
fn supervise(serve_pid: libc::pid_t) -> Result<()> {
    loop {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                _ => break, // ECHILD: nothing left to wait on
            }
        }
        if pid == serve_pid {
            info!("vk-agent init: serve exited (status {status}); ending the machine");
            break;
        }
        // an orphan (or the net/ssh child) was reaped — keep supervising
    }
    poweroff();
}

/// Flush, then end the machine — power off, or reboot if [`REBOOT_REQUESTED`] is set and
/// [`POWEROFF_REQUESTED`] is not. Host cleanup can still force-stop the VMM, but this path
/// preserves a clean guest shutdown. Never returns; a second call waits (see [`ENDING`]).
fn poweroff() -> ! {
    // Block every signal on this thread first: a handler (the service-stop alarm, SIGINT)
    // interrupting the winner would otherwise park in the loser's branch below, and the winner
    // would never resume. Nothing after this waits for a signal on this thread.
    // SAFETY: sigfillset(3) and pthread_sigmask(3) on a local set; both async-signal-safe.
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_BLOCK, &all, std::ptr::null_mut());
    }
    if ENDING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        loop {
            // SAFETY: pause(2) is async-signal-safe; the first caller ends the machine, and
            // with every signal blocked this thread just parks.
            unsafe { libc::pause() };
        }
    }
    // SAFETY: async-signal-safe syscall (poweroff also runs from a signal handler).
    unsafe {
        libc::sync();
    }
    // Freeze disk volumes before `/` so each ext4 journal is checkpointed, its counters
    // written, and its superblock marked clean for the next mount. `sync()` flushes dirty
    // pages but leaves superblocks dirty. See `fsfreeze::freeze_for_poweroff`. Best-effort;
    // power-off needs no thaw.
    for mnt in DISK_MOUNTS.get().into_iter().flatten() {
        crate::fsfreeze::freeze_for_poweroff(mnt);
    }
    crate::fsfreeze::freeze_for_poweroff(c"/");
    let reboot = REBOOT_REQUESTED.load(std::sync::atomic::Ordering::Relaxed)
        && !POWEROFF_REQUESTED.load(std::sync::atomic::Ordering::Relaxed);
    let action = if reboot {
        crate::poweroff::Action::Reboot
    } else {
        crate::poweroff::Action::PowerOff
    };
    crate::poweroff::end_machine(action)
}

/// Run a helper command, output discarded; true on exit 0. Used for the few
/// userspace tools the guest images provide (ip, dhclient, modprobe, ...).
fn run_cmd(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// True if `cmd` is found in any PATH directory.
fn which(cmd: &str) -> bool {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|d| !d.is_empty() && Path::new(d).join(cmd).is_file())
}

/// [`which`], counting only a [`crate::tools::runnable`] file.
fn which_runnable(cmd: &str) -> bool {
    std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .any(|d| !d.is_empty() && crate::tools::runnable(&Path::new(d).join(cmd)))
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("cmdline/path contains an interior NUL")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mock `/proc` with a version, an optional module list and the initial
    /// `modules_disabled` value, if supplied.
    fn proc_of(test: &str, version: &str, modules: bool, switch: Option<&str>) -> PathBuf {
        let dir = vk_testtmp::root().join(format!("lock-modules-{test}"));
        std::fs::create_dir_all(dir.join("sys/kernel")).unwrap();
        std::fs::write(dir.join("version"), version).unwrap();
        if modules {
            std::fs::write(dir.join("modules"), "").unwrap();
        }
        if let Some(state) = switch {
            std::fs::write(dir.join("sys/kernel/modules_disabled"), state).unwrap();
        }
        dir
    }

    const VK_VERSION: &str = "Linux version 6.18.67 (virtkit@virtkit) (gcc 14.3.0) #1 SMP\n";
    const DEBIAN_VERSION: &str =
        "Linux version 6.12.121+deb13-amd64 (debian-kernel@lists.debian.org) (gcc-14) #1 SMP\n";

    #[test]
    fn etc_is_ensured_for_an_image_without_one() {
        use std::os::unix::fs::PermissionsExt;
        let root = vk_testtmp::Scratch::dir("init-make-etc");
        ensure_etc(&root);
        let mode = std::fs::metadata(root.join("etc"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755);
        std::fs::write(root.join("etc/hosts"), "kept").unwrap();
        ensure_etc(&root);
        assert_eq!(
            std::fs::read_to_string(root.join("etc/hosts")).unwrap(),
            "kept"
        );
    }

    #[test]
    fn a_dangling_etc_symlink_is_left_alone() {
        let root = vk_testtmp::Scratch::dir("init-ensure-etc-symlink");
        std::os::unix::fs::symlink("missing", root.join("etc")).unwrap();
        ensure_etc(&root);
        assert!(
            std::fs::symlink_metadata(root.join("etc"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!root.join("missing").exists());
    }

    #[test]
    fn module_loading_ends_on_vks_kernel() {
        let proc = proc_of("vk", VK_VERSION, true, Some("0\n"));
        lock_modules(&proc).unwrap();
        let state = std::fs::read_to_string(proc.join("sys/kernel/modules_disabled")).unwrap();
        assert_eq!(state, "1");
    }

    #[test]
    fn another_kernel_keeps_loading_its_modules() {
        let proc = proc_of("debian", DEBIAN_VERSION, true, Some("0\n"));
        lock_modules(&proc).unwrap();
        let state = std::fs::read_to_string(proc.join("sys/kernel/modules_disabled")).unwrap();
        assert_eq!(state, "0\n");
    }

    #[test]
    fn a_kernel_of_vks_without_modules_has_nothing_to_lock() {
        let proc = proc_of("no-modules", VK_VERSION, false, None);
        lock_modules(&proc).unwrap();
        assert!(!proc.join("sys/kernel/modules_disabled").exists());
    }

    #[test]
    fn module_restriction_follows_the_kernel_and_its_disk() {
        let switch = |proc: &Path| {
            std::fs::read_to_string(proc.join("sys/kernel/modules_disabled")).unwrap()
        };
        // vk's kernel without its module disk: locked.
        let proc = proc_of("restrict-vk", VK_VERSION, true, Some("0\n"));
        restrict_modules("console=hvc0", &proc).unwrap();
        assert_eq!(switch(&proc), "1");
        // Another kernel, with a module disk named or not: left alone, nothing mounted.
        let proc = proc_of("restrict-debian", DEBIAN_VERSION, true, Some("0\n"));
        restrict_modules("console=hvc0", &proc).unwrap();
        restrict_modules("console=hvc0 VIRTKIT_MODULES=/dev/vdz", &proc).unwrap();
        assert_eq!(switch(&proc), "0\n");
        assert!(PINNED.get().is_none());
    }

    #[test]
    fn a_switch_that_cannot_be_set_is_an_error() {
        // The kernel supports modules but lacks the switch to disable them.
        let proc = proc_of("no-switch", VK_VERSION, true, None);
        std::fs::remove_dir(proc.join("sys/kernel")).unwrap();
        let err = format!("{:#}", lock_modules(&proc).unwrap_err());
        assert!(err.contains("writing kernel.modules_disabled=1"), "{err}");
        // Without /proc/version the agent cannot identify the kernel.
        let proc = vk_testtmp::root().join("lock-modules-no-proc");
        let err = format!("{:#}", lock_modules(&proc).unwrap_err());
        assert!(err.contains("/proc/version"), "{err}");
    }

    #[test]
    fn statvfs_flags_map_to_mount_flags() {
        use super::{MS_NOSYMFOLLOW, ST_NOSYMFOLLOW, ST_RELATIME, ms_flags};
        assert_eq!(ms_flags(0), 0);
        assert_eq!(
            ms_flags(libc::ST_RDONLY),
            0,
            "read-only is the caller's to set"
        );
        assert_eq!(
            ms_flags(libc::ST_NOSUID | libc::ST_NODEV | ST_RELATIME),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_RELATIME
        );
        assert_eq!(
            ms_flags(ST_NOSYMFOLLOW | libc::ST_NOEXEC),
            MS_NOSYMFOLLOW | libc::MS_NOEXEC
        );
    }

    /// git's helpers and scripts are left to an image with git; git-lfs is a tool of its own.

    #[test]
    fn disk_layout_reads_its_partitions() {
        assert_eq!(
            super::DiskLayout::parse("boot=/dev/vda3\nroot=/dev/vda4\nother=x\n"),
            super::DiskLayout {
                boot: Some("/dev/vda3".into()),
                root: Some("/dev/vda4".into()),
            }
        );
        assert_eq!(super::DiskLayout::parse("boot=/dev/vda3\n").root, None);
    }

    #[test]
    fn git_family() {
        for name in [
            "git",
            "git-remote-http",
            "git-remote-https",
            "git-submodule",
        ] {
            assert!(of_git(name), "{name}");
        }
        assert!(of_git("git-sh-setup") && of_git("git-sh-i18n") && of_git("git-sh-i18n--envsubst"));
        assert!(of_git("git-upload-pack") && of_git("git-receive-pack"));
        for name in ["git-lfs", "gitlab-runner", "git-crypt"] {
            assert!(!of_git(name), "{name}");
        }
    }

    /// The agent's directory goes last on the PATH, after anything of the image's, and once.
    #[test]
    fn the_agent_goes_last_on_the_path() {
        assert_eq!(
            with_agent_bin_dir("/usr/local/bin:/usr/bin"),
            "/usr/local/bin:/usr/bin:/run/vk/bin"
        );
        assert_eq!(
            with_agent_bin_dir("/run/vk/bin:/usr/bin"),
            "/run/vk/bin:/usr/bin"
        );
        assert_eq!(with_agent_bin_dir(""), "/run/vk/bin");
    }

    /// The agent is on the PATH of a VM whose host serves it `vk-agent build` or its
    /// services, or of a job VM with a pipeline space, not of one with a bare host command
    /// channel (`vk run --host-exec`).
    #[test]
    fn the_agent_is_on_the_path_with_a_host_channel() {
        let on = |pairs: &[(&str, &str)]| {
            agent_on_path(
                &pairs
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            )
        };
        assert!(on(&[
            ("VIRTKIT_HOST_EXEC_PORT", "1100"),
            ("VIRTKIT_GUEST_BUILD", "1")
        ]));
        assert!(on(&[("VIRTKIT_SERVICE_EXEC", "1")]));
        // A job with a pipeline space, and no host command channel at all.
        assert!(on(&[("VIRTKIT_ARTIFACTS", "1")]));
        assert!(!on(&[("VIRTKIT_ARTIFACTS", "0")]));
        assert!(!on(&[("VIRTKIT_HOST_EXEC_PORT", "1100")]));
        assert!(!on(&[("VIRTKIT_GUEST_BUILD", "0")]));
        assert!(!on(&[("VIRTKIT_SERVICE_EXEC", "0")]));
        assert!(!on(&[]));
    }

    /// Service exec is on with `VIRTKIT_SERVICE_EXEC=1` only, as `vk-agent exec --service`
    /// reads it.
    #[test]
    fn service_exec_is_on_with_1_only() {
        let on = |v: Option<&str>| {
            service_exec(
                &v.map(|v| ("VIRTKIT_SERVICE_EXEC".to_string(), v.to_string()))
                    .into_iter()
                    .collect(),
            )
        };
        assert!(on(Some("1")));
        assert!(!on(Some("0")));
        assert!(!on(Some("")));
        assert!(!on(None));
    }

    #[test]
    fn only_a_job_a_hub_placed_needs_no_gitlab_runner() {
        let with = |v: &str| HashMap::from([("VIRTKIT_NO_RUNNER".to_owned(), v.to_owned())]);
        assert!(needs_runner(&HashMap::new()));
        assert!(needs_runner(&with("0")));
        assert!(needs_runner(&with("")));
        assert!(!needs_runner(&with("1")));
    }

    #[test]
    fn lan_hosts_replace_last_boots_and_skip_bad_entries() {
        let base = "127.0.0.1\tlocalhost\n10.0.0.9\told\t# vk-lan\n";
        assert_eq!(
            pin_lan_hosts(
                base,
                Some("db=192.168.127.3,bad name=1.2.3.4,web=x,web=192.168.127.4")
            ),
            "127.0.0.1\tlocalhost\n\
             192.168.127.3\tdb\t# vk-lan\n\
             192.168.127.4\tweb\t# vk-lan\n"
        );
        // No spec: last boot's entries go, the rest stays.
        assert_eq!(pin_lan_hosts(base, None), "127.0.0.1\tlocalhost\n");
    }

    #[test]
    fn cmdline_parses_key_values() {
        let raw = "console=ttyS0 VIRTKIT_HOSTNAME=runner VIRTKIT_VM_DNS=1.1.1.1,8.8.8.8 ro init=/x";
        let m: HashMap<String, String> = raw
            .split_whitespace()
            .filter_map(|t| t.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(m.get("VIRTKIT_HOSTNAME").unwrap(), "runner");
        assert_eq!(m.get("VIRTKIT_VM_DNS").unwrap(), "1.1.1.1,8.8.8.8");
        assert!(!m.contains_key("ro"));
    }

    #[test]
    fn nofile_limits_raise_the_hard_limit_only() {
        assert_eq!(nofile_limits(1024, 4096), (1024, NOFILE_HARD));
        // Never lowered, and the soft limit is left alone.
        assert_eq!(nofile_limits(4096, 1 << 20), (4096, 1 << 20));
        assert_eq!(nofile_limits(1024, NOFILE_HARD), (1024, NOFILE_HARD));
    }

    #[test]
    fn inactivity_timeout_comes_from_explicit_arg_or_cmdline() {
        let cmdline =
            HashMap::from([("VIRTKIT_INACTIVITY_TIMEOUT".to_string(), "1800".to_string())]);
        assert_eq!(resolve_inactivity_timeout(None, &cmdline), Some(1800));
        assert_eq!(resolve_inactivity_timeout(Some(60), &cmdline), Some(60));
        assert_eq!(resolve_inactivity_timeout(Some(0), &cmdline), None);

        let invalid = HashMap::from([(
            "VIRTKIT_INACTIVITY_TIMEOUT".to_string(),
            "invalid".to_string(),
        )]);
        assert_eq!(resolve_inactivity_timeout(None, &invalid), None);

        // Zero disables the watchdog whichever side carries it.
        let zero = HashMap::from([("VIRTKIT_INACTIVITY_TIMEOUT".to_string(), "0".to_string())]);
        assert_eq!(resolve_inactivity_timeout(None, &zero), None);
    }

    #[test]
    fn overlay_tags_absent_is_empty() {
        assert!(overlay_tags(&HashMap::new()).unwrap().is_empty());
    }

    #[test]
    fn overlay_tags_splits_commas() {
        let m = HashMap::from([(
            "VIRTKIT_VIRTIOFS_OVERLAY".to_string(),
            "cibuild,b".to_string(),
        )]);
        let tags = overlay_tags(&m).unwrap();
        assert_eq!(
            tags,
            HashSet::from(["cibuild".to_string(), "b".to_string()])
        );
    }

    #[test]
    fn dax_tags_name_the_shares_with_a_window() {
        assert!(
            share_tags(&HashMap::new(), "VIRTKIT_VIRTIOFS_DAX")
                .unwrap()
                .is_empty()
        );
        let m = HashMap::from([("VIRTKIT_VIRTIOFS_DAX".to_string(), "work,vol1".to_string())]);
        assert_eq!(
            share_tags(&m, "VIRTKIT_VIRTIOFS_DAX").unwrap(),
            HashSet::from(["work".to_string(), "vol1".to_string()])
        );
        // The error names the key to fix.
        for bad in ["a/b", "/abs", ".", ".."] {
            let m = HashMap::from([("VIRTKIT_VIRTIOFS_DAX".to_string(), bad.to_string())]);
            let err = share_tags(&m, "VIRTKIT_VIRTIOFS_DAX")
                .unwrap_err()
                .to_string();
            assert!(err.contains("VIRTKIT_VIRTIOFS_DAX"), "{bad}: {err}");
            assert!(err.contains(&format!("{bad:?}")), "{bad}: {err}");
        }
    }

    /// Invalid tags are host configuration errors even when no shares are declared.
    #[test]
    fn mount_virtiofs_rejects_a_bad_dax_tag_with_no_shares_declared() {
        let m = HashMap::from([("VIRTKIT_VIRTIOFS_DAX".to_string(), "a/b".to_string())]);
        let err = mount_virtiofs(&m).unwrap_err().to_string();
        assert!(err.contains("VIRTKIT_VIRTIOFS_DAX"), "{err}");
    }

    /// A DAX tag naming no share is a host/guest disagreement, but it costs speed rather than
    /// correctness, so it warns and the declared shares still mount.
    #[test]
    fn mount_virtiofs_tolerates_a_dax_tag_for_no_share() {
        let m = HashMap::from([("VIRTKIT_VIRTIOFS_DAX".to_string(), "gone".to_string())]);
        assert!(mount_virtiofs(&m).unwrap().is_empty());
    }

    #[test]
    fn a_dax_share_asks_for_the_window_and_the_others_ask_for_nothing() {
        // `always` and not `inode` for a whole-share window: a kernel that cannot honour the
        // option must fail the mount so mount_share can retry without it.
        assert_eq!(virtiofs_data(DaxMount::Always), Some("dax=always"));
        assert_eq!(virtiofs_data(DaxMount::Inode), Some("dax=inode"));
        assert_eq!(virtiofs_data(DaxMount::None), None);
        // The mode of a tag comes from the two cmdline sets; a tag named for per-inode DAX
        // without a window is not a DAX share at all.
        let set = |tags: &[&str]| tags.iter().map(|t| t.to_string()).collect::<HashSet<_>>();
        let (dax, inode) = (set(&["work", "big"]), set(&["work", "stray"]));
        assert_eq!(DaxMount::of("work", &dax, &inode), DaxMount::Inode);
        assert_eq!(DaxMount::of("big", &dax, &inode), DaxMount::Always);
        assert_eq!(DaxMount::of("stray", &dax, &inode), DaxMount::None);
        assert_eq!(DaxMount::of("other", &dax, &inode), DaxMount::None);
    }

    #[test]
    fn overlay_tags_reject_path_escapes() {
        for bad in ["a/b", "/abs", ".", ".."] {
            let m = HashMap::from([("VIRTKIT_VIRTIOFS_OVERLAY".to_string(), bad.to_string())]);
            let err = overlay_tags(&m).unwrap_err().to_string();
            assert!(err.contains("VIRTKIT_VIRTIOFS_OVERLAY"), "{bad}: {err}");
            assert!(err.contains(&format!("{bad:?}")), "{bad}: {err}");
        }
    }

    #[test]
    fn overlay_seeds_parse_and_reject_bad_entries() {
        let key = "VIRTKIT_VIRTIOFS_OVERLAY_SEED".to_string();
        let m = HashMap::from([(
            key.clone(),
            "cibuild:/run/virtkit-checkout/worktree.tar".to_string(),
        )]);
        assert_eq!(
            overlay_seeds(&m)
                .unwrap()
                .get("cibuild")
                .map(String::as_str),
            Some("/run/virtkit-checkout/worktree.tar")
        );
        assert!(overlay_seeds(&HashMap::new()).unwrap().is_empty());
        // No path, a tag that escapes the private root, a relative path, a repeated tag.
        for bad in [
            "cibuild",
            "a/b:/x.tar",
            "cibuild:relative.tar",
            "cibuild:/x.tar,cibuild:/y.tar",
        ] {
            let m = HashMap::from([(key.clone(), bad.to_string())]);
            let err = overlay_seeds(&m).unwrap_err().to_string();
            assert!(
                err.contains("VIRTKIT_VIRTIOFS_OVERLAY_SEED"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn mount_virtiofs_rejects_a_seed_for_a_non_overlay_share() {
        let m = HashMap::from([
            (
                "VIRTKIT_VIRTIOFS_OVERLAY".to_string(),
                "cibuild".to_string(),
            ),
            (
                "VIRTKIT_VIRTIOFS_OVERLAY_SEED".to_string(),
                "other:/run/virtkit-checkout/worktree.tar".to_string(),
            ),
        ]);
        let err = mount_virtiofs(&m).unwrap_err().to_string();
        assert!(err.contains("VIRTKIT_VIRTIOFS_OVERLAY_SEED"), "{err}");
        assert!(err.contains("other"), "{err}");
    }

    #[test]
    fn seed_overlay_upper_unpacks_a_tar_into_the_upper() {
        let base = std::env::temp_dir().join(format!("vk-seed-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let upper = base.join("upper");
        std::fs::create_dir_all(&upper).unwrap();

        // A two-entry tar, built the way `pack_checkout_seed` produces one.
        let mut buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut buf);
            b.append_data(&mut file_header(b"hello"), "a.txt", &b"hello"[..])
                .unwrap();
            b.append_data(&mut file_header(b"world"), "sub/b.txt", &b"world"[..])
                .unwrap();
            b.finish().unwrap();
        }
        let tar_path = base.join("t.tar");
        std::fs::write(&tar_path, &buf).unwrap();

        let (bytes, _secs) =
            seed_overlay_upper(tar_path.to_str().unwrap(), upper.to_str().unwrap()).unwrap();
        assert_eq!(bytes, std::fs::metadata(&tar_path).unwrap().len());
        assert_eq!(std::fs::read(upper.join("a.txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(upper.join("sub/b.txt")).unwrap(), b"world");

        std::fs::remove_dir_all(&base).ok();
    }

    // The critical fallback: an unpack that fails part way must leave the fresh upper empty, so
    // no half-written file shadows the lower — the lower then serves the whole tree.
    #[test]
    fn seed_overlay_upper_empties_the_upper_on_a_failed_unpack() {
        let base = std::env::temp_dir().join(format!("vk-seed-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let upper = base.join("upper");
        std::fs::create_dir_all(&upper).unwrap();

        // A corrupt header after `a.txt` makes unpack fail with a non-empty upper to clear.
        let mut buf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut buf);
            b.append_data(&mut file_header(b"hello"), "a.txt", &b"hello"[..])
                .unwrap();
            b.finish().unwrap();
        }
        buf.truncate(1024); // drop the all-zero end-of-archive trailer (header + data block)
        buf.extend([0xFFu8; 512]); // a block with a bad checksum

        let tar_path = base.join("bad.tar");
        std::fs::write(&tar_path, &buf).unwrap();

        assert!(seed_overlay_upper(tar_path.to_str().unwrap(), upper.to_str().unwrap()).is_err());
        assert_eq!(
            std::fs::read_dir(&upper).unwrap().count(),
            0,
            "a failed unpack must leave the upper empty"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    // A minimal 0644 tar header sized to `data`. Stamped with our own ids (not root's) so that
    // `seed_overlay_upper`'s ownership-preserving unpack chowns to a no-op and works unprivileged;
    // the guest agent runs as root, where any owner would.
    fn file_header(data: &[u8]) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_uid(unsafe { libc::geteuid() }.into());
        h.set_gid(unsafe { libc::getegid() }.into());
        h.set_mtime(0);
        h.set_cksum();
        h
    }

    #[test]
    fn mount_virtiofs_rejects_overlay_tags_without_shares() {
        let m = HashMap::from([(
            "VIRTKIT_VIRTIOFS_OVERLAY".to_string(),
            "cibuild,extra".to_string(),
        )]);
        let err = mount_virtiofs(&m).unwrap_err().to_string();
        assert!(err.contains("cibuild, extra"), "{err}");
    }

    #[test]
    fn mount_disks_is_a_noop_without_the_cmdline_key() {
        assert!(
            mount_disks(&HashMap::new(), HashMap::new())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn overlay_disk_devices_parses_and_validates() {
        assert!(overlay_disk_devices(&HashMap::new()).unwrap().is_empty());

        let m = HashMap::from([(
            "VIRTKIT_VIRTIOFS_OVERLAY_DISK".to_string(),
            "vol1:/dev/vdb,vol2:/dev/vdc".to_string(),
        )]);
        let got = overlay_disk_devices(&m).unwrap();
        assert_eq!(got.get("vol1").map(String::as_str), Some("/dev/vdb"));
        assert_eq!(got.get("vol2").map(String::as_str), Some("/dev/vdc"));

        let bad = |v: &str| {
            let m = HashMap::from([("VIRTKIT_VIRTIOFS_OVERLAY_DISK".to_string(), v.to_string())]);
            overlay_disk_devices(&m).unwrap_err().to_string()
        };
        assert!(bad("vol1").contains("want tag:/dev/vdX"));
        assert!(bad("vol1:sda").contains("is not a /dev path"));
        assert!(bad("vol1:/dev/vdb,vol1:/dev/vdc").contains("more than once"));
        // An empty tag, or a tag with a `/`, is not a valid share tag.
        assert!(bad(":/dev/vdb").contains("is not a valid share tag"));
        assert!(bad("vo/l:/dev/vdb").contains("is not a valid share tag"));
    }

    #[test]
    fn mount_virtiofs_rejects_an_overlay_disk_for_a_non_overlay_share() {
        // A named upper disk whose tag is not an overlay share would attach unused; fail loud.
        let m = HashMap::from([
            ("VIRTKIT_VIRTIOFS".to_string(), "vol1:/mnt".to_string()),
            (
                "VIRTKIT_VIRTIOFS_OVERLAY_DISK".to_string(),
                "vol1:/dev/vdb".to_string(),
            ),
        ]);
        let err = mount_virtiofs(&m).unwrap_err().to_string();
        assert!(err.contains("not an overlay share"), "{err}");
    }

    #[test]
    fn disk_image_dirs_opens_only_the_directories_the_image_has() {
        let root = vk_testtmp::Scratch::dir("init-disk-image-dirs");
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("file"), "").unwrap();
        let path = |n: &str| root.join(n).to_str().unwrap().to_string();
        let spec = format!(
            "/dev/vdb:{},/dev/vdc:{},/dev/vdd:{},malformed",
            path("dir"),
            path("file"),
            path("missing")
        );
        let dirs = disk_image_dirs(&HashMap::from([("VIRTKIT_DISKS".to_string(), spec)]));
        assert_eq!(dirs.keys().collect::<Vec<_>>(), [&path("dir")]);
    }

    #[test]
    fn mount_disks_rejects_a_malformed_entry() {
        let m = HashMap::from([("VIRTKIT_DISKS".to_string(), "no-colon-here".to_string())]);
        let err = mount_disks(&m, HashMap::new()).unwrap_err().to_string();
        assert!(err.contains("no-colon-here"), "{err}");
    }

    #[test]
    fn the_overlay_layer_is_sized_by_the_host_or_left_to_the_kernel() {
        // Told nothing, the layer keeps the kernel's own default (half the RAM) rather than a
        // size this agent invents — the policy belongs to the host that knows the workload.
        assert_eq!(overlay_tmpfs_data(None), "mode=0755");
        assert_eq!(overlay_tmpfs_data(Some("80%")), "mode=0755,size=80%");
        assert_eq!(overlay_size(&HashMap::new()).unwrap(), None);
        let sized =
            |v: &str| HashMap::from([("VIRTKIT_VIRTIOFS_OVERLAY_SIZE".to_string(), v.to_string())]);
        assert_eq!(overlay_size(&sized("80%")).unwrap(), Some("80%"));
        assert_eq!(overlay_size(&sized("12G")).unwrap(), Some("12G"));
        // Checked again on this side of the cmdline: the value lands in a mount option list, so
        // one carrying a separator would mount the layer with options nobody asked for. A boot
        // is refused rather than given a silently different writable layer.
        for bad in ["", "80%,mode=0777", "eighty", "80 %", "12GB"] {
            assert!(overlay_size(&sized(bad)).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn overlay_dirs_live_under_the_private_root() {
        let dirs = overlay_dirs("cibuild");
        assert_eq!(dirs.lower, "/run/virtkit-overlay/cibuild/lower");
        assert_eq!(dirs.rw, "/run/virtkit-overlay/cibuild/rw");
        assert_eq!(dirs.upper, "/run/virtkit-overlay/cibuild/rw/upper");
        assert_eq!(dirs.work, "/run/virtkit-overlay/cibuild/rw/work");
    }

    #[test]
    fn the_control_fs_belongs_to_the_run_s_own_user() {
        // The run's user owns the control nodes, so a primary that is not root — an entrypoint
        // that dropped to the image's USER, or a served stage that did — can still write `ctl`.
        // An image that declares no USER leaves them root's, as does a *name* that resolves to
        // nothing. A bare uid needs no passwd entry: the kernel compares the attributed number
        // to the caller's fsuid (`default_permissions`).
        assert_eq!(ctl_owner_ids(""), (0, 0));
        assert_eq!(ctl_owner_ids("root"), (0, 0));
        assert_eq!(ctl_owner_ids("0"), (0, 0));
        // Only a spec that does not resolve at all falls back to root — an unknown *name*. A
        // number always resolves, which is the point of the case below.
        assert_eq!(ctl_owner_ids("nosuchuser-virtkit"), (0, 0));
        // A uid the passwd does not list still owns them, as a bare uid with gid 0 — what the
        // exec server drops such a `USER` to, and a distroless image's usual shape. Attributing
        // the number is the whole job: the kernel checks this mount against it, not against a
        // passwd entry.
        assert_eq!(ctl_owner_ids("65532"), (65532, 0));
        // A `user:group` spec takes its gid from the group half, as the drop does.
        assert_eq!(ctl_owner_ids("65532:1500"), (65532, 1500));
        // A name the image's passwd does have resolves to that entry's own ids.
        if let Some((uid, gid)) = passwd_ids("daemon")
            && uid != 0
        {
            assert_eq!(ctl_owner_ids("daemon"), (uid, gid));
        }
    }

    #[test]
    fn run_is_mounted_with_an_init_s_own_options() {
        // systemd's `mount_setup` row for /run, so an image's init finds the mount it would
        // have made itself — and the guest the agent keeps gets the same bounded, root-owned
        // /run rather than the kernel's 1777, half-the-RAM default.
        assert_eq!(RUN_TMPFS_DATA, "mode=0755,size=20%,nr_inodes=800k");
        assert_eq!(
            RUN_TMPFS_FLAGS,
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_STRICTATIME
        );
    }

    #[test]
    fn overlay_data_pins_the_mount_options() {
        assert_eq!(
            overlay_data("/l", "/u", "/w"),
            "lowerdir=/l,upperdir=/u,workdir=/w,redirect_dir=on,metacopy=on,index=off"
        );
    }

    #[test]
    fn ssh_agent_forward_args_relay_to_host_port() {
        assert_eq!(
            ssh_agent_forward_args("2223", None),
            vec![
                "--socket",
                "vsock://2223",
                "forward",
                "--listen",
                SSH_AGENT_SOCK,
            ]
        );
    }

    #[test]
    fn ssh_agent_forward_args_chowns_socket_to_run_user() {
        assert_eq!(
            ssh_agent_forward_args("2223", Some("build")),
            vec![
                "--socket",
                "vsock://2223",
                "forward",
                "--listen",
                SSH_AGENT_SOCK,
                "--chown",
                "build",
            ]
        );
    }

    #[test]
    fn host_exec_forward_args_relay_to_host_port() {
        assert_eq!(
            host_exec_forward_args("1100", None),
            vec![
                "--socket",
                "vsock://1100",
                "forward",
                "--listen",
                HOST_EXEC_SOCK,
            ]
        );
    }

    /// Removes its directory on drop so a panicking assertion never leaks the temp tree.
    struct TempTree(PathBuf);
    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn host_exec_forward_args_chowns_socket_to_run_user() {
        assert_eq!(
            host_exec_forward_args("1100", Some("build")),
            vec![
                "--socket",
                "vsock://1100",
                "forward",
                "--listen",
                HOST_EXEC_SOCK,
                "--chown",
                "build",
            ]
        );
    }

    #[test]
    fn create_mountpoint_tracks_only_created_parents() {
        let root = std::env::temp_dir().join(format!(
            "virtkit-init-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let root = TempTree(root);
        let root = &root.0;
        let target = root.join("home/user/project/repo/.git");

        let created = create_mountpoint(&target).unwrap();

        assert_eq!(
            created,
            vec![
                root.join("home"),
                root.join("home/user"),
                root.join("home/user/project"),
                root.join("home/user/project/repo"),
            ]
        );
        assert!(target.is_dir());
        assert!(!created.contains(&target));

        // Re-run: nothing new to create, including no re-report of existing parents.
        let created_again = create_mountpoint(&target).unwrap();
        assert!(created_again.is_empty());

        // Partial prefix already present: only the missing tail is reported.
        let other = root.join("home/user/project/other/.git");
        let created_partial = create_mountpoint(&other).unwrap();
        assert_eq!(created_partial, vec![root.join("home/user/project/other"),]);
    }

    #[test]
    fn resolv_conf_one_line_per_nameserver() {
        assert_eq!(resolv_conf("192.168.231.1"), "nameserver 192.168.231.1\n");
        assert_eq!(
            resolv_conf("1.1.1.1,8.8.8.8"),
            "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
        );
        assert_eq!(resolv_conf(""), "");
    }

    #[test]
    fn arp_resolved_entry_detected() {
        let header =
            "IP address       HW type     Flags       HW address            Mask     Device\n";
        let resolved = format!(
            "{header}192.168.127.1    0x1         0x2         52:54:00:12:34:56     *        eth0\n"
        );
        assert!(arp_has_resolved_entry(&resolved, "192.168.127.1"));
        // Entry present but ATF_COM (0x2) not set — still resolving, not reachable.
        let pending = format!(
            "{header}192.168.127.1    0x1         0x0         00:00:00:00:00:00     *        eth0\n"
        );
        assert!(!arp_has_resolved_entry(&pending, "192.168.127.1"));
        // Gateway not listed.
        assert!(!arp_has_resolved_entry(&resolved, "10.0.0.1"));
        // Header only / empty input.
        assert!(!arp_has_resolved_entry(header, "192.168.127.1"));
        assert!(!arp_has_resolved_entry("", "192.168.127.1"));
    }

    #[test]
    fn tmpfs_entry_parse() {
        assert_eq!(parse_tmpfs_entry("/builds:64G"), Some(("/builds", "64G")));
        assert_eq!(parse_tmpfs_entry("/rd:16G"), Some(("/rd", "16G")));
        assert_eq!(parse_tmpfs_entry("builds:64G"), None); // not absolute
        assert_eq!(parse_tmpfs_entry("/builds"), None); // no size
        assert_eq!(parse_tmpfs_entry("/builds:"), None); // empty size
        assert_eq!(parse_tmpfs_entry(":64G"), None); // empty path
    }

    #[test]
    fn sysctl_key_to_path() {
        assert_eq!(
            sysctl_path("kernel.perf_event_paranoid"),
            "/proc/sys/kernel/perf_event_paranoid"
        );
        assert_eq!(
            sysctl_path("  kernel.kptr_restrict "),
            "/proc/sys/kernel/kptr_restrict"
        );
        assert_eq!(
            sysctl_path("-net.ipv4.ip_forward"),
            "/proc/sys/net/ipv4/ip_forward"
        ); // '-' marker
        assert_eq!(
            sysctl_path("net/ipv4/ip_forward"),
            "/proc/sys/net/ipv4/ip_forward"
        ); // slash form
    }

    #[test]
    fn service_user_resolves_the_images_user() {
        assert!(service_user("").unwrap().is_none());
        assert!(service_user("root").unwrap().is_none());
        // A numeric uid needs no passwd entry. An explicit group sets the gid.
        let u = service_user("4321:765").unwrap().unwrap();
        assert_eq!((u.uid, u.gid, u.groups), (4321, 765, vec![765]));
        assert!(service_user("no-such-user-in-this-image").is_err());
    }

    #[test]
    fn a_service_whose_user_does_not_resolve_exits_126() {
        let user = service_user("no-such-user-in-this-image");
        assert_eq!(fork_exec_wait(&["true".to_string()], &user).unwrap(), 126);
    }

    #[test]
    fn the_root_is_read_only_only_when_the_last_bare_flag_says_so() {
        assert!(!root_read_only("console=ttyS0 VIRTKIT_INIT=image"));
        assert!(root_read_only("console=ttyS0 ro VIRTKIT_INIT=image"));
        assert!(!root_read_only("ro rw"));
        assert!(root_read_only("rw ro"));
        // a value, not the flag
        assert!(!root_read_only("VIRTKIT_X=ro rootflags=ro"));
        // init's own arguments, not the kernel's
        assert!(!root_read_only("console=ttyS0 -- ro"));
    }

    #[test]
    fn image_init_candidates_lead_with_the_entrypoint_only_for_the_entrypoint_axis() {
        let cfg = RunConfig {
            entrypoint: vec!["/prepare-machine.sh".into()],
            cmd: vec!["--log-level=info".into()],
            ..Default::default()
        };
        let empty = HashMap::new();
        let handoff = HashMap::from([(
            "VIRTKIT_HANDOFF".to_string(),
            "/lib/systemd/systemd".to_string(),
        )]);

        // the init axis offers the init and nothing else, exactly as it did before the
        // entrypoint axis existed — the host's handoff where it named one
        assert_eq!(
            image_init_candidates(ImageInit::Init, &empty, Some(&cfg), None),
            [["/sbin/init"]]
        );
        assert_eq!(
            image_init_candidates(ImageInit::Init, &handoff, Some(&cfg), None),
            [["/lib/systemd/systemd"]]
        );
        // the boot config's init argv wins over both: it is the only carrier of arguments
        let with_argv = RunConfig {
            handoff: vk_core::runcfg::Handoff {
                init: vec!["/lib/systemd/systemd".into(), "--log-level=debug".into()],
                ..Default::default()
            },
            ..cfg.clone()
        };
        assert_eq!(
            image_init_candidates(ImageInit::Init, &handoff, Some(&with_argv), None),
            [["/lib/systemd/systemd", "--log-level=debug"]]
        );

        // the entrypoint axis leads with the config's entrypoint+cmd, verbatim: a bare name
        // is left for execvp's PATH lookup rather than resolved here
        assert_eq!(
            image_init_candidates(ImageInit::Entrypoint, &empty, Some(&cfg), None),
            [
                vec!["/prepare-machine.sh", "--log-level=info"],
                vec!["/sbin/init"],
                vec!["/bin/sh"]
            ]
        );
        let bare = RunConfig {
            entrypoint: vec!["prepare-machine.sh".into()],
            ..Default::default()
        };
        assert_eq!(
            image_init_candidates(ImageInit::Entrypoint, &empty, Some(&bare), None)[0],
            ["prepare-machine.sh"]
        );
        // A guest that can drop to the image's USER hands the entrypoint over under setpriv, by
        // the ids the image's passwd gave — a name would make setpriv resolve it again, and a
        // group of that name need not exist. Only the entrypoint is dropped: the init below it
        // and the debug shell below that stay root, for a guest that could not start the
        // entrypoint at all.
        let as_app = RunConfig {
            entrypoint: vec!["/prepare-machine.sh".into()],
            user: "app".into(),
            ..Default::default()
        };
        assert_eq!(
            image_init_candidates(
                ImageInit::Entrypoint,
                &empty,
                Some(&as_app),
                Some((1000, 100))
            ),
            [
                vec![
                    "setpriv",
                    "--reuid",
                    "1000",
                    "--regid",
                    "100",
                    "--init-groups",
                    "--",
                    "/prepare-machine.sh"
                ],
                vec!["/sbin/init"],
                vec!["/bin/sh"]
            ]
        );
        // A guest that cannot (no setpriv, or a USER the image's passwd does not know) keeps
        // root rather than exec'ing a setpriv that would exit from PID 1 and panic the kernel.
        assert_eq!(
            image_init_candidates(ImageInit::Entrypoint, &empty, Some(&as_app), None)[0],
            ["/prepare-machine.sh"]
        );
        // Neither a missing USER nor an explicit root is ever a drop — nor is `USER 0`, which
        // is root by number and needs no setpriv to become.
        assert_eq!(drop_ids_for_user(""), None);
        assert_eq!(drop_ids_for_user("root"), None);
        assert_eq!(drop_ids_for_user("0"), None);
        // The ids come out of the passwd entry, so a USER with none is not a drop.
        assert_eq!(passwd_ids("nosuchuser-virtkit"), None);
        assert_eq!(passwd_ids("4294967294"), None);
        assert_eq!(passwd_ids("root"), Some((0, 0)));
        assert_eq!(passwd_ids("0"), Some((0, 0)));

        // nothing to exec: straight to the init, then a shell — PID 1 always has a next
        // candidate, since exiting from it panics the kernel
        assert_eq!(
            image_init_candidates(ImageInit::Entrypoint, &handoff, None, None),
            [vec!["/lib/systemd/systemd"], vec!["/bin/sh"]]
        );
    }

    #[test]
    fn the_default_user_gets_its_home_only_when_the_image_set_none() {
        use std::ffi::{OsStr, OsString};
        use std::path::PathBuf;
        let home = |current: Option<&str>, user: &str, resolved: Option<&str>| {
            home_for_default_user(current.map(OsStr::new), user, resolved.map(OsString::from))
        };
        // A HOME that is unset, empty, or `/` is replaced with the passwd home — whether it is
        // the kernel's inherited HOME=/ or an image/boot-config `/` or empty, which cannot be
        // told apart from it. Root falls back to /root when the image carries no passwd, as
        // docker does.
        assert_eq!(
            home(Some("/"), "root", Some("/root")),
            Some(PathBuf::from("/root"))
        );
        assert_eq!(home(Some("/"), "root", None), Some(PathBuf::from("/root")));
        assert_eq!(home(None, "root", None), Some(PathBuf::from("/root")));
        assert_eq!(
            home(Some(""), "root", Some("/root")),
            Some(PathBuf::from("/root"))
        );
        assert_eq!(
            home(Some("/"), "app", Some("/home/app")),
            Some(PathBuf::from("/home/app"))
        );
        assert_eq!(
            home(None, "app", Some("/home/app")),
            Some(PathBuf::from("/home/app"))
        );
        // Any other HOME the image ENV or boot config set is kept, root or not (an explicit
        // `/` or empty is the exception above — replaced, not preserved).
        assert_eq!(home(Some("/root"), "root", Some("/root")), None);
        assert_eq!(home(Some("/home/dev"), "dev", Some("/home/dev")), None);
        // A non-root user the passwd does not know is not guessed at.
        assert_eq!(home(Some("/"), "app", None), None);
    }

    #[test]
    fn a_setpriv_that_cannot_make_the_drop_is_not_one() {
        let dir = std::env::temp_dir().join(format!("vk-setpriv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = |name: &str, code: u8| {
            let p = dir.join(name);
            vk_fs::write_executable(&p, format!("#!/bin/sh\nexit {code}\n").as_bytes(), 0o755)
                .unwrap();
            p.to_string_lossy().into_owned()
        };
        // util-linux: takes the flags and makes the drop.
        assert!(setpriv_can_drop(&fake("setpriv-ok", 0), 1000, 100));
        // busybox: has the name, rejects --reuid — the case PID 1 must not discover by exec'ing
        // it, since a setpriv that exits from PID 1 panics the kernel.
        assert!(!setpriv_can_drop(&fake("setpriv-busybox", 1), 1000, 100));
        // no setpriv at all.
        assert!(!setpriv_can_drop(
            &dir.join("setpriv-absent").to_string_lossy(),
            1000,
            100
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn service_argv_prefers_config_then_init_then_shell() {
        let cfg = RunConfig {
            entrypoint: vec!["redis-server".into()],
            cmd: vec!["--appendonly".into(), "yes".into()],
            ..Default::default()
        };
        assert_eq!(
            service_argv(&cfg, true),
            vec!["redis-server", "--appendonly", "yes"]
        );
        // no configured command: a systemd image hands off, else a shell.
        assert_eq!(
            service_argv(&RunConfig::default(), true),
            vec!["/sbin/init"]
        );
        assert_eq!(service_argv(&RunConfig::default(), false), vec!["/bin/sh"]);
    }

    #[test]
    fn only_an_absent_boot_config_is_none() {
        let p = "/virtkit-service.json";
        let absent = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(parse_boot_config(p, Err(absent)).unwrap(), None);
        // invalid UTF-8, as read_to_string reports it
        let garbled = io::Error::from(io::ErrorKind::InvalidData);
        assert!(parse_boot_config(p, Err(garbled)).is_err());
        assert!(parse_boot_config(p, Ok("{".into())).is_err());
        assert_eq!(
            parse_boot_config(p, Ok("{}".into())).unwrap(),
            Some(RunConfig::default())
        );
    }

    #[test]
    fn login_shells_are_the_images_own_under_its_init_unless_asked() {
        let mut cfg = RunConfig::default(); // also what a legacy capture alone boots with
        let none = LoginEnv::Names(Vec::new());
        assert_eq!(login_env(&cfg, Pid1::Agent), LoginEnv::All);
        assert_eq!(login_env(&cfg, Pid1::Image), none);
        for asked in [LoginEnv::All, none, LoginEnv::Names(vec!["PORT".into()])] {
            cfg.login_env = Some(asked.clone());
            for pid1 in [Pid1::Agent, Pid1::Image] {
                assert_eq!(login_env(&cfg, pid1), asked);
            }
        }
    }

    #[test]
    fn boot_config_parses_the_runcfg_json() {
        let cfg = RunConfig {
            env: vec![("PORT".into(), "6379".into())],
            user: "redis".into(),
            workdir: "/data".into(),
            entrypoint: vec!["redis-server".into()],
            cmd: vec![],
            exposed_ports: vec![6379],
            handoff: vk_core::runcfg::Handoff {
                init: vec!["/sbin/init".into(), "--log-level=info".into()],
                prepare: vec!["/setup.sh".into()],
            },
            login_env: Some(LoginEnv::Names(vec!["PORT".into()])),
        };
        assert_eq!(RunConfig::from_json(&cfg.to_json()).unwrap(), cfg);
    }

    /// A name `set_var` would panic on is skipped, not PID 1's end.
    #[test]
    fn an_env_var_no_environment_can_hold_is_skipped() {
        set_env("", "v");
        set_env("A=B", "v");
        set_env("A\0", "v");
        set_env("VK_TEST_NUL_VALUE", "a\0b");
        assert!(std::env::var_os("VK_TEST_NUL_VALUE").is_none());
    }

    #[test]
    fn guest_ip_drops_the_prefix() {
        let m: HashMap<String, String> =
            [("VIRTKIT_VM_IP".to_string(), "10.0.2.15/24".to_string())]
                .into_iter()
                .collect();
        assert_eq!(
            guest_ip_from_cmdline(&m),
            Some("10.0.2.15".parse().unwrap())
        );
    }

    #[test]
    fn guest_ip_absent_or_unparseable_is_none() {
        assert_eq!(guest_ip_from_cmdline(&HashMap::new()), None);
        let m: HashMap<String, String> =
            [("VIRTKIT_VM_IP".to_string(), "not-an-ip/24".to_string())]
                .into_iter()
                .collect();
        assert_eq!(guest_ip_from_cmdline(&m), None);
    }

    #[test]
    fn extra_nics_number_ifaces_from_position() {
        assert_eq!(
            extra_nics("192.168.127.254/24,192.168.127.253/24"),
            vec![
                ("eth1".to_string(), "192.168.127.254/24".to_string()),
                ("eth2".to_string(), "192.168.127.253/24".to_string()),
            ]
        );
    }

    #[test]
    fn extra_nics_skips_blank_entries() {
        assert_eq!(
            extra_nics(" 10.0.0.5/24 ,"),
            vec![("eth1".to_string(), "10.0.0.5/24".to_string())]
        );
        assert!(extra_nics("").is_empty());
    }

    #[test]
    fn socket_volume_specs_split_at_the_last_colon_and_skip_malformed_entries() {
        assert_eq!(
            socket_volume_specs("/var/run/docker.sock:1300, /run/x.sock:1301,"),
            vec![
                ("/var/run/docker.sock".to_string(), 1300),
                ("/run/x.sock".to_string(), 1301),
            ]
        );
        // A relative path, a missing port and a non-numeric port are each dropped alone.
        assert_eq!(
            socket_volume_specs("rel.sock:1300,/no-port,/x.sock:abc,/ok.sock:7"),
            vec![("/ok.sock".to_string(), 7)]
        );
        assert!(socket_volume_specs("").is_empty());
    }

    #[test]
    fn socket_volume_under_run_sees_var_run_too() {
        let m = |raw: &str| -> HashMap<String, String> {
            [("VIRTKIT_SOCKETS".to_string(), raw.to_string())]
                .into_iter()
                .collect()
        };
        assert!(socket_volume_under_run(&m("/var/run/docker.sock:1300")));
        assert!(socket_volume_under_run(&m(
            "/tmp/a.sock:1300,/run/b.sock:1301"
        )));
        assert!(!socket_volume_under_run(&m("/tmp/a.sock:1300")));
        assert!(!socket_volume_under_run(&HashMap::new()));
    }

    #[test]
    fn net_attached_needs_the_virtio_param() {
        let m = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        assert!(net_attached(&m(&[("VIRTKIT_NET_VIRTIO", "1")])));
        assert!(!net_attached(&m(&[])));
        assert!(!net_attached(&m(&[("VIRTKIT_NET_VIRTIO", "0")])));
    }
}
