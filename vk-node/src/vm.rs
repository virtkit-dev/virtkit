//! microVM lifecycle: prepare (overlay + VMM + wait for the in-guest
//! agent) and cleanup (ACPI poweroff, escalation, state removal). One VM per job.

use std::collections::HashMap;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use vk_disk::qcow2::ChunkDirs;
use vk_hub_proto::egress::{
    EgressDimension, EgressLayer, EgressPhase, EgressRefusal, EgressSource, RefusalReason,
};

use crate::config::GuestCredential;
use crate::hostexec::{HostForms, spawn_service_exec_serve_at, wait_child_gone};
use crate::image::ResolvedImage;
use crate::jobctx::JobCtx;
use crate::pipeline::PipelineRef;

/// The clean rootfs and runtime config the host agent boots through a CoW overlay.
struct Media {
    rootfs: PathBuf,
    config: Option<vk_core::runcfg::RunConfig>,
    /// The held reference on `rootfs` that its build or resolve returned, `None` for a
    /// `[local]` bundle no cache evicts. Whoever ends up with this `Media` must hold it
    /// for as long as it keeps referring to `rootfs`: nothing else protects a resolved base
    /// from the idle GC.
    use_guard: Option<crate::cachelock::Guard>,
}

impl Media {
    fn files(&self) -> Vec<&Path> {
        vec![self.rootfs.as_path()]
    }
}

/// The resolved image and the compose primary's nesting policy and kernel arguments.
struct BootPlan {
    media: Media,
    /// The compose primary's own `x-virtkit.nested`; the boot ORs it with the runner's
    /// `[executor.vm] nested` through [`crate::run::effective_nested`]. False for every non-compose
    /// form: nothing else carries the marker.
    nested: bool,
    /// The compose primary's own `x-virtkit.kernel_args`, which `MICROVM_KERNEL_ARGS` follows
    /// ([`job_kernel_args`]). Empty for every non-compose form.
    kernel_args: Vec<String>,
    /// The primary service's `x-virtkit.smbios`. Jobs without compose use `None`.
    smbios: Option<crate::compose::Smbios>,
}

/// The virtio-fs tag of the host_checkout share. The cmdline helper and the FsShare
/// registration must agree on it: the agent mounts whatever tag the cmdline names.
const CIBUILD_TAG: &str = "cibuild";

/// Seed share tag, guest mountpoint and tar name ([`pack_checkout_seed`]).
/// The cmdline helper and FsShare registration must agree on all three.
const CICHECKOUT_TAG: &str = "cicheckout";
const CICHECKOUT_MOUNT: &str = "/run/virtkit-checkout";
const CICHECKOUT_TAR: &str = "worktree.tar";

/// The cmdline fragment mounting the host_checkout share in the guest. The agent mounts
/// VIRTKIT_VIRTIOFS shares at boot (mkdir -p'ing the mount point), in order; CI supervise sets
/// no other share, so a plain assignment is safe. With `overlay`, VIRTKIT_VIRTIOFS_OVERLAY
/// tells the agent to build the tree on a tmpfs-backed overlay above the (then read-only)
/// share instead of mounting it directly, and VIRTKIT_VIRTIOFS_OVERLAY_SIZE how much of the
/// VM's memory that layer may take. With `seed`, list its share first so the tar is available
/// before overlay mount. VIRTKIT_VIRTIOFS_OVERLAY_SEED names the tar to unpack into the upper.
fn checkout_virtiofs_cmdline(mount: &str, overlay: bool, size: &str, seed: bool) -> String {
    let seed = overlay && seed;
    let mut s = if seed {
        format!(" VIRTKIT_VIRTIOFS={CICHECKOUT_TAG}:{CICHECKOUT_MOUNT},{CIBUILD_TAG}:{mount}")
    } else {
        format!(" VIRTKIT_VIRTIOFS={CIBUILD_TAG}:{mount}")
    };
    if overlay {
        s.push_str(&format!(" VIRTKIT_VIRTIOFS_OVERLAY={CIBUILD_TAG}"));
        s.push_str(&format!(" VIRTKIT_VIRTIOFS_OVERLAY_SIZE={size}"));
    }
    if seed {
        s.push_str(&format!(
            " VIRTKIT_VIRTIOFS_OVERLAY_SEED={CIBUILD_TAG}:{CICHECKOUT_MOUNT}/{CICHECKOUT_TAR}"
        ));
    }
    s
}

/// Pack the host checkout's worktree — everything but the top-level `.git` — into `dest`, for the
/// guest to unpack onto its overlay's tmpfs upper at boot. Read file by file through virtio-fs the
/// tree costs a round trip per file on every pass over it (a build tool hashing its inputs, a
/// scanner, git); as one tar it streams through the share's DAX window at memory speed and unpacks
/// in guest RAM in well under a second per 100k files.
///
/// Built with the `tar` crate rather than the `tar` binary, so it needs no GNU tar on the host:
/// virtkit ships as a static musl binary and runs where only BusyBox tar may exist, and BusyBox
/// tar cannot stamp ownership at all. `owner` is the guest job user's `(uid, gid)`: every entry is
/// stamped with it, so the unpacked tree is the job's just as the id-mapped lower appears to be;
/// `None` (root, or an unresolved user) keeps the host owner, as the unmapped lower does.
///
/// Regular files, directories (empty ones and their modes included) and symlinks are packed;
/// mtimes keep tar's one-second granularity and xattrs are not carried, so a seeded file can
/// differ from the lower in those — neither of which a source checkout depends on. Returns the
/// tar's size in bytes.
fn pack_checkout_seed(host_dir: &Path, dest: &Path, owner: Option<(u32, u32)>) -> Result<u64> {
    let file =
        std::fs::File::create(dest).with_context(|| format!("creating {}", dest.display()))?;
    let mut builder = tar::Builder::new(std::io::BufWriter::new(file));
    append_checkout_entries(&mut builder, host_dir, host_dir, owner)?;
    let buffered = builder.into_inner().context("finishing the checkout tar")?;
    buffered
        .into_inner()
        .map_err(std::io::IntoInnerError::into_error)
        .context("flushing the checkout tar")?;
    Ok(std::fs::metadata(dest)
        .with_context(|| format!("stat {}", dest.display()))?
        .len())
}

/// Append every entry under `dir` to `builder` recursively, naming each by its path relative to
/// `root` and stamping `owner` (when set) onto it. The top-level `.git` is skipped, and anything
/// that is not a regular file, directory or symlink (a device, fifo or socket a source tree never
/// has) is left out. Entries are visited in name order so the tar is reproducible run to run.
fn append_checkout_entries<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    root: &Path,
    owner: Option<(u32, u32)>,
) -> Result<()> {
    let mut entries = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("reading {}", dir.display()))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let disk = entry.path();
        let rel = disk
            .strip_prefix(root)
            .expect("a read_dir entry is under the root");
        if dir == root && rel == Path::new(".git") {
            continue;
        }
        let meta = entry
            .metadata()
            .with_context(|| format!("stat {}", disk.display()))?;
        let file_type = meta.file_type();
        let mut header = tar::Header::new_gnu();
        header.set_metadata(&meta);
        if let Some((uid, gid)) = owner {
            header.set_uid(uid.into());
            header.set_gid(gid.into());
        }
        if file_type.is_dir() {
            header.set_size(0);
            builder
                .append_data(&mut header, rel, std::io::empty())
                .with_context(|| format!("packing directory {}", disk.display()))?;
            append_checkout_entries(builder, &disk, root, owner)?;
        } else if file_type.is_symlink() {
            let target = std::fs::read_link(&disk)
                .with_context(|| format!("reading symlink {}", disk.display()))?;
            header.set_size(0);
            header.set_entry_type(tar::EntryType::Symlink);
            append_symlink(builder, &mut header, rel, target.as_os_str().as_bytes())
                .with_context(|| format!("packing symlink {}", disk.display()))?;
        } else if file_type.is_file() {
            let f = std::fs::File::open(&disk)
                .with_context(|| format!("opening {}", disk.display()))?;
            builder
                .append_data(&mut header, rel, f)
                .with_context(|| format!("packing {}", disk.display()))?;
        }
    }
    Ok(())
}

/// Append the symlink `rel` with the target bytes readlink returned. `Builder::append_link`
/// stores a target through `Header::set_link_name`, which re-joins the target's `Path`
/// components: `a//b` and `a/./b` come out as `a/b`. The unpacked link then differs from the
/// blob git committed and the job's tree starts out modified. A target the 100-byte header field
/// cannot hold goes in a GNU long-link record, as `append_link` writes it.
fn append_symlink<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    header: &mut tar::Header,
    rel: &Path,
    target: &[u8],
) -> std::io::Result<()> {
    if header.set_link_name_literal(target).is_err() {
        let mut long = tar::Header::new_gnu();
        let name = b"././@LongLink";
        long.as_gnu_mut().expect("a GNU header").name[..name.len()].copy_from_slice(name);
        long.set_mode(0o644);
        long.set_uid(0);
        long.set_gid(0);
        long.set_mtime(0);
        long.set_size(target.len() as u64 + 1);
        long.set_entry_type(tar::EntryType::GNULongLink);
        long.set_cksum();
        builder.append(&long, target.chain(std::io::repeat(0).take(1)))?;
    }
    builder.append_data(header, rel, std::io::empty())
}

/// `[executor] checkout_overlay_size` as a tmpfs `size=` token: a percentage (`80%`) or an
/// absolute size (`12G`), the units `mount` itself takes.
///
/// Rejected rather than passed on when it is anything else. The value is spliced into the
/// kernel cmdline and then into the guest's mount options, where a stray space or comma would
/// not fail but silently mount something other than what was asked for — and a layer sized
/// wrong is discovered as a job dying for want of space.
fn checkout_overlay_size(spec: &str) -> Result<&str> {
    let (digits, unit) = spec.split_at(
        spec.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(spec.len()),
    );
    let sized = !digits.is_empty() && matches!(unit, "" | "%" | "k" | "K" | "m" | "M" | "g" | "G");
    // A percentage of nothing and a zero-byte layer are both a checkout that cannot be written
    // to at all, which is a misconfiguration rather than a policy anyone means.
    if !sized || digits.trim_start_matches('0').is_empty() {
        bail!(
            "[executor] checkout_overlay_size {spec:?} is not a tmpfs size: \
             want a percentage of the VM memory (e.g. \"80%\") or an absolute size (e.g. \"12G\")"
        );
    }
    // A parse failure on all-digit input is u32 overflow, which is even more than 100%.
    if unit == "%" && !digits.parse::<u32>().is_ok_and(|pct| pct <= 100) {
        bail!("[executor] checkout_overlay_size {spec:?} is more than all of the VM's memory");
    }
    Ok(spec)
}

/// Prepare the job ([`prepare_job`]). A placed job's refused egress declarations also go to its
/// egress record, beside the error in its trace, for the hub to show.
pub async fn prepare(ctx: &JobCtx) -> Result<()> {
    let prepared = prepare_job(ctx).await;
    if let Err(e) = &prepared {
        record_refusals(ctx, e);
    }
    prepared
}

/// Append the refusals in `e`'s chain to a placed job's egress record.
fn record_refusals(ctx: &JobCtx, e: &anyhow::Error) {
    let Some(dir) = &ctx.egress_record else {
        return;
    };
    let path = dir.join(crate::egress_report::REFUSED);
    for refused in e.chain().filter_map(|c| c.downcast_ref::<Refused>()) {
        crate::egress_report::append_refusals(&path, &refused.refusals);
    }
}

/// Make the job dir afresh, a leftover's dropped, with what the job's later commands read back
/// from it: the Fallback its prepare took, which its supervisor holds the run phase to.
pub fn fresh_job_dir(ctx: &JobCtx) -> Result<()> {
    if ctx.job_dir.exists() {
        std::fs::remove_dir_all(&ctx.job_dir)
            .with_context(|| format!("removing stale {}", ctx.job_dir.display()))?;
    }
    std::fs::create_dir_all(&ctx.job_dir)
        .with_context(|| format!("creating {}", ctx.job_dir.display()))
        .map_err(|e| name_full_fs(e, ctx.jobs_dir()))?;
    ctx.keep_fallback()
}

async fn prepare_job(ctx: &JobCtx) -> Result<()> {
    let cfg = &ctx.cfg;
    // Cheap fail-fast checks first (crisp errors in the runner-visible process beat a
    // supervisor-log pointer).
    crate::check::require_kvm()?;
    refuse_unsupported_nesting(cfg.executor.vm.nested, crate::vmm::host_nesting_enabled())?;
    let (cpus, mem) = vm_size(ctx)?;
    // Report invalid MICROVM_KERNEL_ARGS in the job trace before starting the supervisor, and
    // before a build; the compose primary's own are checked once resolved, below.
    check_job_cmdline_floor(cfg, &job_kernel_args(ctx, Vec::new())?)?;
    // Check the run-phase egress declaration here so an invalid MICROVM_EGRESS_ALLOW_* entry
    // fails with a crisp job-visible error — the switch itself is spawned later in the
    // detached supervisor, whose log the job never sees. (The build phase checks its own in
    // build_git_image / build_compose_unit, also in prepare.)
    run_job_filter(cfg, ctx)?;
    for line in hub_egress_lines(ctx)? {
        println!("{line}");
    }
    // An entry a layer above leaves nothing of is kept, every layer being checked when the job
    // runs, and said here, once per phase.
    warn_unreachable_job(ctx, EgressPhase::Run);
    warn_unreachable_job(ctx, EgressPhase::Build);
    // Only the per-job switch holds a job to the hub's layer: a tap reaches the host's network.
    if !matches!(cfg.net.mode.as_str(), "switch" | "none")
        && hub_bound(ctx, EgressPhase::Run)?.is_some()
    {
        bail!(
            "{} restrict the run phase, which only [net] mode = \"switch\" holds a job to \
             (got {:?})",
            hub_rules_label(ctx),
            cfg.net.mode
        );
    }
    if ctx.egress_dry_run_req && !ctx.egress_run_dry_run() {
        eprintln!(
            "virtkit: MICROVM_EGRESS_DRY_RUN ignored: the host enforces a run-phase allowlist"
        );
    }
    // Same fail-fast rationale for the writable-layer size: it is pure config, and the
    // authoritative check runs in the detached supervisor whose log the job never sees.
    checkout_overlay_size(&cfg.executor.checkout_overlay_size)?;
    // And `[executor] atop_interval_secs`, before admission can hold a misconfigured job in
    // the queue for its whole wait.
    let atop_interval = match crate::atop::enabled(cfg) {
        true => Some(crate::atop::interval_secs(cfg)?),
        false => None,
    };

    // A leftover job (failed cleanup, retried job id) must not leak: signal its
    // supervisor — everything it owns cascades by PDEATHSIG — and drop the state. Done before
    // the checkout so a dying supervisor is not still virtio-fs-sharing the checkout dir.
    stop_supervisor(ctx);
    crate::net::release(&ctx.cfg, &ctx.job_id, &ctx.job_dir);
    fresh_job_dir(ctx)?;

    // Admission (`[executor.schedule]`) reserves guest and service RAM and vCPUs and job-dir
    // growth, waiting for all before boot. Reserve after stale-job teardown frees the previous
    // claim, and before boot. Hold through prepare until the supervisor has its
    // own hold, so the reservation never lapses. With a memory or vCPU budget and switch
    // networking, `compose:` jobs need their checkout to size services, so checkout comes
    // first. The clone (RAM on a tmpfs `checkout_dir`) is not admitted and stays held while
    // admission waits. Otherwise admission comes first: the checkout has no sizes it needs.
    let sizes_services = budget_mib(cfg).is_some() || cpu_budget(cfg).is_some();
    let services_in_checkout = sizes_services
        && cfg.net.mode == "switch"
        && ctx
            .image_ref
            .as_deref()
            .is_some_and(|image| image.starts_with("compose:"));
    let (_checkout_use, _reservation) = if services_in_checkout {
        let checkout_use = host_checkout(ctx)?;
        (checkout_use, admit(ctx, cpus, &mem, services_size(ctx)?)?)
    } else {
        // Without a budget nothing reads the services' sizes; env `services:` need no checkout.
        let services = match sizes_services {
            true => services_size(ctx)?,
            false => (0, 0),
        };
        let reservation = admit(ctx, cpus, &mem, services)?;
        (host_checkout(ctx)?, reservation)
    };
    // Record job metadata beside the VM for `vk workloads`. Like the VM registry, this is
    // best-effort: failure to record metadata must not prevent the job from running.
    if let Err(e) = ctx.record(cpus, &mem) {
        eprintln!("virtkit: warning: could not record the job in its job dir: {e:#}");
    }

    // [executor] atop: give this job somewhere to record what its guest does, and remember
    // where — the supervisor shares that directory into the guest, and the last stage
    // reports the log's path. Fatal only for a full job dirs' filesystem, which has no room for
    // the overlay either: a host whose archive cannot be written still runs jobs, unrecorded but
    // for the warning.
    if let Some(interval) = atop_interval {
        // Bound what the archive costs the host before adding a job to it.
        crate::atop::prune_archive_daily(cfg);
        // Each failure paired with whether it was a write to the job dirs' filesystem: the
        // archive may be elsewhere, but the marker recording it is in the job dir.
        let recorded = match crate::atop::prepare_archive(ctx) {
            Ok(dir) => crate::atop::record_archive_dir(ctx, &dir)
                .map(|()| dir)
                .map_err(|e| (e, true)),
            Err(e) => {
                let on_jobs_fs = same_fs(ctx.jobs_dir(), &crate::atop::archive_root(cfg));
                Err((e, on_jobs_fs))
            }
        };
        match recorded {
            Ok(dir) => println!(
                "virtkit: recording guest stats every {interval}s -> {} ({} once the job ends)",
                dir.join(vk_core::atop::LOG_NAME).display(),
                crate::atop::LOG_ZST_NAME
            ),
            Err((e, on_jobs_fs))
                if atop_failure_is_fatal(storage_full(&e), on_jobs_fs, || {
                    jobs_fs_full(ctx).is_some()
                }) =>
            {
                return Err(name_full_fs(e, ctx.jobs_dir()));
            }
            Err((e, _)) => eprintln!("virtkit: warning: not recording guest stats: {e:#}"),
        }
    }

    // Resolve (and, for a `dockerfile:` image, build) the boot media in the runner-visible process;
    // the supervisor re-resolves from the same env (a fingerprint hit for a build). A ref by
    // tag alone, such as a bare `pipeline/<name>` (`current`), may move in between.
    let mut plan = resolve_media(ctx)?;
    // The supervisor checks the full command line, but its log is not the job's.
    check_job_cmdline_floor(cfg, &job_kernel_args(ctx, plan.kernel_args.clone())?)?;
    // The bases this job boots, for its next admission to keep (see `admit`); supervise notes
    // them again with the services only it resolves.
    let mut booted: Vec<PathBuf> = plan
        .media
        .rootfs
        .parent()
        .map(Path::to_path_buf)
        .into_iter()
        .collect();
    // Every base this phase resolves or builds, held until prepare returns — same rationale as
    // `_checkout_use` above: nothing else protects a resolved base from the idle GC, and this
    // (possibly long, sequential) phase warms every service image before the supervisor, in
    // another process, takes its own references. A `vk gc` landing in between would otherwise
    // evict one this phase, or the supervisor moments later, still means to use. The primary
    // contributes the guard its build or its resolve already took.
    let mut warm_guards = Vec::from_iter(plan.media.use_guard.take());
    // Referenced first, then checked, so nothing can be evicted between the two. A base
    // already gone before this runs now reports itself from the acquisition rather than from
    // the check below, which is the cost of closing that window.
    for p in plan.media.files() {
        if !p.is_file() {
            bail!("image file missing: {}", p.display());
        }
    }

    // Warm any git-defined service images into the build tier NOW, alongside the primary — a
    // stage build is far slower than a boot, so building it here (rather than in supervise's
    // plan_services) keeps the guest boot within the runner's readiness budget. supervise then
    // just hits the fresh tier. A captured service's disk is pulled here too; other images are
    // left for supervise (a pull is quick).
    let image_ref = ctx.image_ref.as_deref().unwrap_or("local/default");
    // Each service, and whether it boots a system installed from an ISO.
    let mut service_names: Vec<(String, bool)> = Vec::new();
    // Pass the supervisor the chunk directories backing the installed systems' pulled disks.
    let mut chunk_dirs = ChunkDirs::default();
    if let Some(spec) = image_ref.strip_prefix("compose:") {
        for unit in compose_service_units(&load_compose_fleet(ctx, spec)?)? {
            validate_service_egress(ctx, &unit)?;
            let windows = installed(ctx, &unit)?;
            if let Some(system) = &windows {
                let (_, held) = installed_bundle(ctx, &unit, system, &chunk_dirs)?;
                warm_guards.extend(held.guards);
                chunk_dirs = held.chunk_dirs;
            } else if matches!(unit.source, crate::compose::Source::Build { .. }) {
                let (rootfs, _, guard) = build_compose_unit(ctx, &unit)
                    .with_context(|| format!("service {}", unit.name))?;
                booted.extend(rootfs.parent().map(Path::to_path_buf));
                warm_guards.push(guard);
            }
            service_names.push((unit.name, windows.is_some()));
        }
    } else {
        for unit in crate::services::to_units(crate::services::from_env()?) {
            validate_service_egress(ctx, &unit)?;
            // Refuses a captured service.
            installed(ctx, &unit)?;
            if let crate::compose::Source::Image(image) = &unit.source
                && let Some(spec) = image.strip_prefix("dockerfile:")
            {
                let (rootfs, _, guard) = build_git_image(ctx, spec, Some(&unit.name))
                    .with_context(|| format!("service {}", unit.name))?;
                booted.extend(rootfs.parent().map(Path::to_path_buf));
                warm_guards.push(guard);
            }
            service_names.push((unit.name, false));
        }
    }

    crate::image::remember_bases(&ctx.images_dir(), &ctx.usage_key(), &booted);

    // ONE detached process owns the job from here (the runner protocol requires
    // this stage to exit — ready is signaled by exiting 0): the supervisor spawns
    // the switch/forwards/VMM as tied children, supervises them, and
    // tears everything down on SIGTERM (cleanup) or by dying. The job dir on its
    // cmdline is the pid-reuse guard for the later signal.
    let mut sup_cmd = Command::new(crate::spawn::self_exe());
    sup_cmd.args(["gitlab", "supervise"]).arg(&ctx.job_dir);
    // The supervisor re-loads the config; pin it to the file THIS phase resolved,
    // which the inherited environment alone does not carry when it came from --config.
    if let Some(src) = &ctx.cfg.source {
        sup_cmd.arg("--config").arg(src);
    }
    hand_chunk_dirs(&mut sup_cmd, chunk_dirs)?;
    let mut sup = spawn_detached(sup_cmd, &ctx.supervisor_log())
        .context("spawning the job supervisor")
        .map_err(|e| name_full_fs(e, ctx.jobs_dir()))?;

    println!("virtkit: booting microVM {image_ref} (cpus={cpus}, mem={mem})");

    // Ready = the in-guest virtkit-agent answers on vsock. The supervisor exiting
    // during boot (the VMM died, a helper failed to start) fails the poll fast.
    let addr = crate::vmm::exec_addr(&ctx.vsock_sock(), cfg.executor.vm.vsock_port);
    let start = Instant::now();
    let deadline = start + Duration::from_secs(cfg.executor.vm.boot_timeout_secs);
    loop {
        if let Some(status) = sup.try_wait()? {
            log_tail(&ctx.supervisor_log(), 15);
            log_tail(&ctx.console_log(), 30);
            log_tail(&ctx.vmm_log(), 20);
            // The supervisor's log is in the job dir, so a supervisor that ran out of space
            // there could not write down why; this process still can.
            let full = jobs_fs_no_room(ctx)
                .map(|why| format!(" — {why}"))
                .unwrap_or_default();
            bail!(
                "the job supervisor exited during boot ({status}, see {}){full}",
                ctx.supervisor_log().display()
            );
        }
        match vk_core::status::get_status_within(&addr, vk_core::status::BOOT_PROBE_BUDGET).await {
            Ok(status) => {
                check_agent_protocol(status.protocol())?;
                println!(
                    "vk: VM ready in {:.1}s (vk-agent {status})",
                    start.elapsed().as_secs_f32()
                );
                probe_guest_shell(ctx, &addr).await;
                report_tools_share(ctx, &addr).await;
                // Only signal ready (exit 0) once the services the job declared are up too:
                // they boot concurrently in the supervisor and the job script runs the moment
                // this stage exits.
                wait_for_services(ctx, &service_names, &mut sup).await?;
                // The supervisor holds its own references now: this phase is done depending
                // on the bases it warmed. Explicit so a later edit cannot shorten the hold
                // without noticing.
                drop(warm_guards);
                return Ok(());
            }
            Err(e) => {
                if Instant::now() >= deadline {
                    log_tail(&ctx.console_log(), 30);
                    log_tail(&ctx.vmm_log(), 20);
                    bail!(
                        "VM not ready after {}s ({e}) — console tail above, logs in {}",
                        cfg.executor.vm.boot_timeout_secs,
                        ctx.job_dir.display()
                    );
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Require an exact protocol match at job boot, even for compatible capability bumps.
/// The host checks `[build].agent` first, then the embedded agent, then
/// `/usr/local/lib/vk/vk-agent`. Report a stale override or installation at boot
/// to avoid an opaque "connection to the VM lost" mid-command. Agents predating
/// versioning report protocol 0.
fn check_agent_protocol(got: u32) -> Result<()> {
    let want = vk_core::messages::PROTOCOL_VERSION;
    if got != want {
        bail!(
            "guest vk-agent wire protocol v{got} != vk v{want} — job VMs need the vk-agent \
             built with this vk; check [build].agent in the host config, or install vk \
             with its matching vk-agent"
        );
    }
    Ok(())
}

/// Gate `prepare` on every declared service's readiness. Each service boots concurrently in
/// the detached supervisor as a sibling VM, and gitlab-runner runs the job script the instant
/// prepare exits — so a service still coming up, or one that died at boot, must surface here as
/// a crisp prepare failure (system_failure) instead of an opaque connection error mid-script.
/// Readiness is the sibling's in-guest agent answering on its exec channel — the same signal
/// the primary uses — served via `VIRTKIT_SERVE=1` and bridged to the host by `units::boot_unit`.
/// For an image that declares `EXPOSE`d ports the guest holds that channel back until each port
/// accepts connections (see vk-agent's `wait_for_exposed_ports`), so a database service gates on
/// the port being up, not merely on the guest booting. The names mirror `plan_services`, so each
/// path addresses the same `svc-<name>` runtime dir.
async fn wait_for_services(
    ctx: &JobCtx,
    names: &[(String, bool)],
    sup: &mut std::process::Child,
) -> Result<()> {
    let cfg = &ctx.cfg;
    // The siblings boot concurrently in the supervisor, so a single readiness budget spans them
    // all rather than a fresh one per service.
    let start = Instant::now();
    let deadline = start + Duration::from_secs(cfg.executor.vm.boot_timeout_secs);
    // Wait for ISO services last. Their separate wait could exhaust the shared container
    // deadline before the first probe, leaving each container service a single try.
    let mut ordered: Vec<_> = names.iter().collect();
    ordered.sort_by_key(|(_, windows)| *windows);
    for (name, windows) in ordered {
        let dir = ctx.job_dir.join(format!("svc-{name}"));
        if *windows {
            // The supervisor runs the provisioning: once it is gone, no outcome is coming.
            let mut supervisor = || -> Result<Option<String>> {
                let Some(status) = sup.try_wait()? else {
                    return Ok(None);
                };
                log_tail(&ctx.supervisor_log(), 15);
                Ok(Some(format!(
                    "the job supervisor exited ({status}, see {})",
                    ctx.supervisor_log().display()
                )))
            };
            wait_for_windows(&dir, name, start, WINDOWS_READY, &mut supervisor).await?;
            continue;
        }
        let addr = crate::vmm::exec_addr(&dir.join("vsock.sock"), crate::units::VSOCK_PORT);
        loop {
            match vk_core::status::get_status_within(&addr, vk_core::status::BOOT_PROBE_BUDGET)
                .await
            {
                Ok(_) => {
                    println!(
                        "vk: service {name} ready in {:.1}s",
                        start.elapsed().as_secs_f32()
                    );
                    break;
                }
                Err(e) => {
                    if Instant::now() >= deadline {
                        log_tail(&dir.join(crate::run::CONSOLE_LOG), 30);
                        bail!(
                            "service {name} not ready after {}s ({e}) — console tail above",
                            cfg.executor.vm.boot_timeout_secs
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    }
    Ok(())
}

/// Wait up to `ready` for the ISO-based service `name` with runtime directory `dir` to be
/// provisioned: its supervisor thread marks the outcome there. `start` is when the services
/// began booting. `supervisor` says why no outcome can come any more, once the supervisor that
/// runs the provisioning is gone.
async fn wait_for_windows(
    dir: &Path,
    name: &str,
    start: Instant,
    ready: Duration,
    supervisor: &mut dyn FnMut() -> Result<Option<String>>,
) -> Result<()> {
    let mut said = Instant::now();
    loop {
        if dir.join(PROVISIONED).exists() {
            println!(
                "vk: service {name} ready in {:.1}s",
                start.elapsed().as_secs_f32()
            );
            return Ok(());
        }
        if let Ok(why) = std::fs::read_to_string(dir.join(PROVISION_FAILED)) {
            log_tail(&dir.join(crate::run::CONSOLE_LOG), 30);
            bail!("service {name}: provisioning failed: {why}");
        }
        if let Some(gone) = supervisor()? {
            log_tail(&dir.join(crate::run::CONSOLE_LOG), 30);
            bail!("service {name}: not provisioned: {gone}");
        }
        if start.elapsed() >= ready {
            log_tail(&dir.join(crate::run::CONSOLE_LOG), 30);
            bail!("service {name} not provisioned after {}s", ready.as_secs());
        }
        if said.elapsed() >= Duration::from_secs(60) {
            println!(
                "vk: service {name}: still starting ({:.0}s)",
                start.elapsed().as_secs_f32()
            );
            said = Instant::now();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Resolve MICROVM_IMAGE to the [`BootPlan`] the job VM boots: its media, plus
/// whether a compose primary asked to nest.
///
/// `MICROVM_IMAGE: dockerfile:<path>[#<stage>]` builds a **git-defined** image from the
/// host-side checkout into the shared build tier and boots that; `compose:<file>#<primary>`
/// takes the primary out of the fleet and resolves that unit; any other form resolves
/// through the shared image cache under the job's pipeline scope
/// (`pipeline::resolve_ref`).
fn resolve_media(ctx: &JobCtx) -> Result<BootPlan> {
    let image_ref = ctx.image_ref.as_deref().unwrap_or("local/default");
    if let Some(spec) = image_ref.strip_prefix("dockerfile:") {
        return resolve_dockerfile_form(ctx, spec);
    }
    if let Some(spec) = image_ref.strip_prefix("compose:") {
        let fleet = load_compose_fleet(ctx, spec)?;
        return compose_unit_media(ctx, &fleet.units[fleet.primary]);
    }
    match ctx.resolve_image(image_ref)? {
        ResolvedImage::Disk {
            rootfs,
            config,
            guard,
        } => Ok(BootPlan {
            media: Media {
                rootfs,
                config,
                use_guard: guard,
            },
            // A plain image ref carries no compose marker; only `[executor.vm] nested` can grant it.
            nested: false,
            kernel_args: Vec::new(),
            smbios: None,
        }),
    }
}

/// The job's primary as a git-defined image
/// (`MICROVM_IMAGE: dockerfile:<path>[?context=<dir>&buildcontext=<N>=<dir>&arg=<N>=<V>][#<stage>]`):
/// build it and return it as generic-disk boot media (embedded kernel, agent + config riding
/// the preinit initramfs — the byte-clean model `vk build`/bundles use).
fn resolve_dockerfile_form(ctx: &JobCtx, spec: &str) -> Result<BootPlan> {
    let (rootfs, config, guard) = build_git_image(ctx, spec, None)?;
    Ok(BootPlan {
        media: Media {
            rootfs,
            config: Some(config),
            use_guard: Some(guard),
        },
        nested: false,
        kernel_args: Vec::new(),
        smbios: None,
    })
}

/// Build a git-defined image
/// `<path>[?context=<dir>&buildcontext=<N>=<dir>&arg=<N>=<V>][#<stage>]` from the host-side
/// checkout into the shared build tier and return its rootfs, captured runtime config, and a
/// held reference on the entry (see [`crate::ensure::ensure_build_tier`]). Shared
/// by the job's primary (`resolve_dockerfile_form`) and its git-defined services
/// (`plan_services`). `service` names the service whose image it is, for the job's egress
/// record; `None` for the job's own.
fn build_git_image(
    ctx: &JobCtx,
    spec: &str,
    service: Option<&str>,
) -> Result<(PathBuf, vk_core::runcfg::RunConfig, crate::cachelock::Guard)> {
    build_image_sources(ctx, git_image_sources(ctx, spec, service)?)
}

/// Image build inputs, with every path confined to its source tree.
pub struct ImageSources {
    pub dockerfile: PathBuf,
    pub context: PathBuf,
    /// Named build contexts, for `COPY --from=<NAME>`.
    pub build_contexts: Vec<(String, PathBuf)>,
    pub build_args: Vec<(String, String)>,
    /// The build target, if any.
    pub stage: Option<String>,
    /// Names the image in the build tier's wait message and in errors.
    pub label: String,
    /// The service whose image it is, for the job's egress record; `None` for the job's own.
    pub service: Option<String>,
}

/// Resolve a `dockerfile:` spec's sources against the job's checkout. Requires
/// `[executor] host_checkout`: the Dockerfile + context are the checked-out sources. The
/// context defaults to the Dockerfile's directory; `?context=<dir>` overrides it.
/// `--build-arg`s come from `?arg=<NAME>=<VALUE>` parameters (repeatable), and
/// `?buildcontext=<NAME>=<DIR>` (repeatable) names an extra context directory — every path
/// confined to the checkout, since all of them are job-authored.
fn git_image_sources(ctx: &JobCtx, spec: &str, service: Option<&str>) -> Result<ImageSources> {
    if !ctx.cfg.executor.host_checkout {
        bail!(
            "a git-defined (dockerfile:/compose:) image requires [executor] host_checkout — the \
             Dockerfile and its context are the checked-out sources"
        );
    }
    let parsed = parse_dockerfile_spec(spec)?;
    let checkout = ctx.host_checkout_dir();
    // The Dockerfile path is job-controlled; confine it to the checkout so a `dockerfile:` job
    // cannot read another tenant's checkout or an arbitrary host file during the host-side
    // build (this runs outside the microVM boundary).
    let dockerfile = confined_dockerfile(&checkout, parsed.path)?;
    let context = resolve_build_context(&checkout, &dockerfile, parsed.context)?;
    let build_args: Vec<(String, String)> = parsed
        .build_args
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    // Named contexts are job-controlled paths too: confine each to the checkout, exactly as
    // the Dockerfile path and `context=` are, so a job cannot read outside its own checkout
    // during the host-side build.
    let build_contexts: Vec<(String, PathBuf)> = parsed
        .build_contexts
        .iter()
        .map(|(name, dir)| {
            let dir = confined_dockerfile(&checkout, dir)
                .with_context(|| format!("resolving buildcontext {name}"))?;
            Ok(((*name).to_string(), dir))
        })
        .collect::<Result<_>>()?;
    Ok(ImageSources {
        dockerfile,
        context,
        build_contexts,
        build_args,
        stage: parsed.stage.map(str::to_string),
        label: spec.to_string(),
        service: service.map(str::to_string),
    })
}

/// Build `sources` into the build tier using the job's build-phase egress, cache destination
/// and local scope, and build record. Return the rootfs, captured runtime config,
/// and a held reference on the entry (see [`crate::ensure::ensure_build_tier`]).
/// The caller has confined every path in `sources`: the build reads them on the host,
/// outside the microVM boundary.
pub fn build_image_sources(
    ctx: &JobCtx,
    sources: ImageSources,
) -> Result<(PathBuf, vk_core::runcfg::RunConfig, crate::cachelock::Guard)> {
    let cfg = &ctx.cfg;
    let ImageSources {
        dockerfile,
        context,
        build_contexts,
        build_args,
        stage,
        label,
        service,
    } = sources;
    let stage = stage.as_deref();
    let dockerfiles = vec![dockerfile];
    let contexts = vec![context];
    let (net, audit) = effective_build_egress(cfg, ctx)?;
    // Apply the job's build egress rules when fingerprinting `ADD` inputs.
    let fetch = crate::build::Fetch::for_build(
        net.clone(),
        build_record(ctx, service.as_deref())?.as_ref(),
    );
    let stage_key = crate::build::target_stage_key(
        &dockerfiles,
        &contexts,
        &build_contexts,
        &build_args,
        stage,
        cfg.registry.as_ref(),
        fetch,
    )
    .context("computing the image's stage fingerprint")?;
    let job_cache = job_cache_dest(ctx);
    let recipe = crate::ensure::BuildRecipe {
        dockerfiles,
        contexts,
        build_contexts,
        build_args,
        kernel: cfg.build.kernel.clone(),
        agent: cfg.build.agent.clone(),
        cache: job_cache.dest,
        local_scope: job_cache.local.key().map(str::to_string),
        net,
        audit,
        record: build_record(ctx, service.as_deref())?,
        base_registry: cfg.registry.clone(),
        require_cached: false,
    };
    let (dir, guard) = crate::ensure::ensure_build_tier(
        cfg.state_dir(),
        cfg.image_cache_idle(),
        &recipe,
        stage,
        &stage_key,
        &label,
        None,
    )
    .with_context(|| format!("building the image {label:?}"))?;
    if matches!(job_cache.local, crate::jobctx::LocalScope::Private(_)) {
        note_private_build(&ctx.job_dir, &dir)?;
    }
    let rootfs = dir.join(crate::ensure::UNIT_IMAGE);
    // The stage's Env/User captured by the build (applied at boot via the preinit initramfs).
    let config = crate::build::read_config_sidecar(&rootfs)?;
    Ok((rootfs, config, guard))
}

/// Resolve a job-controlled repo-relative path — the Dockerfile, a `context=`, a
/// `buildcontext=` directory — against the checkout root, refusing to escape it. Rejects an absolute path (`Path::join` would discard the base) and any `..`/root
/// component up front, then canonicalizes and re-checks the prefix so a symlink committed in
/// the repo cannot redirect the read outside the checkout (`read_to_string` follows symlinks).
/// A `dockerfile:` job fully controls its repo, so this is the boundary that keeps it inside its
/// own tree on a shared runner. The checked path is later read in a separate syscall, but the
/// checkout is host-private to this job and the job author owns its contents, so the resolve↔read
/// window is not a cross-tenant boundary — the confinement guards against reaching *another*
/// tenant's tree or the host, not against the job racing itself.
fn confined_dockerfile(checkout: &Path, rel: &str) -> Result<PathBuf> {
    use std::path::Component;
    let rel_path = Path::new(rel);
    if rel_path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        bail!("dockerfile:/context path must be relative and stay inside the repo: {rel:?}");
    }
    let root = checkout
        .canonicalize()
        .with_context(|| format!("resolving the checkout {}", checkout.display()))?;
    confine_under(&root, &checkout.join(rel_path))
}

/// Require an already-joined path to stay within `root` (a canonicalized checkout root):
/// canonicalize it and assert the prefix, defeating `..`/absolute/symlink escape. Used to
/// confine a compose file's job-authored `build:` context/Dockerfile paths, which the shared
/// compose parser resolves relative to the file without any confinement (fine for a trusted
/// `vk run --compose`, unsafe for an untrusted executor job).
fn confine_under(root: &Path, path: &Path) -> Result<PathBuf> {
    let canon = path
        .canonicalize()
        .with_context(|| format!("resolving {}", path.display()))?;
    if !canon.starts_with(root) {
        bail!("path {} resolves outside the repo checkout", path.display());
    }
    Ok(canon)
}

/// Read a unit's job-authored `env_file`s, confining every path to the checkout first.
///
/// `compose::load_with_env` leaves them unread so a file naming runner secrets cannot be
/// opened first. Keeping validation and reading together enforces that order.
///
/// Resolving and reading are separate operations. No job code can race them because this
/// runs before any guest boots in a slot-private, freshly `git clean`ed checkout, as does
/// [`confined_dockerfile`].
fn resolve_job_env_files(root: &Path, unit: &mut crate::compose::Unit) -> Result<()> {
    let mut vetted = Vec::new();
    for (path, required) in std::mem::take(&mut unit.env_files) {
        // Check confinement before existence so optional files cannot probe host paths.
        let abs = crate::compose::absolute(&path)?;
        if !abs.starts_with(root) {
            bail!(
                "compose service {:?}: env_file {} resolves outside the repo checkout",
                unit.name,
                path.display()
            );
        }
        // Canonicalize paths inside the checkout to reject symlinks that escape it.
        match abs.canonicalize() {
            Ok(real) if real.starts_with(root) => vetted.push((real, required)),
            Ok(_) => bail!(
                "compose service {:?}: env_file {} resolves outside the repo checkout",
                unit.name,
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "compose service {:?}: env_file {}",
                        unit.name,
                        path.display()
                    )
                });
            }
        }
    }
    unit.env_files = vetted;
    crate::compose::resolve_env_files(unit)
}

/// Resolve a git-defined image's build context against the checkout. It defaults to the
/// (already-confined) Dockerfile's own directory — like `docker build <dir>`, so the
/// Dockerfile's `COPY`/`.dockerignore` paths are relative to where it lives — and re-confines
/// that directory, so a degenerate Dockerfile path resolving to the checkout root itself (whose
/// parent lies outside the checkout) is rejected rather than escaping it. A `?context=<dir>`
/// override is confined to the checkout the same way the Dockerfile path is.
fn resolve_build_context(
    checkout: &Path,
    dockerfile: &Path,
    rel_context: Option<&str>,
) -> Result<PathBuf> {
    match rel_context {
        Some(rel) => confined_dockerfile(checkout, rel),
        None => {
            let root = checkout
                .canonicalize()
                .with_context(|| format!("resolving the checkout {}", checkout.display()))?;
            let parent = dockerfile
                .parent()
                .context("a dockerfile: path has no parent directory")?;
            confine_under(&root, parent)
        }
    }
}

/// Parsed body of a `dockerfile:` image ref — `<path>[?<params>][#<stage>]`, query before
/// fragment (URL-style). `<params>` are `&`-separated `key=value`.
struct DockerfileSpec<'a> {
    /// The Dockerfile, relative to the checkout.
    path: &'a str,
    /// `context=<dir>`: the build context, defaulting to the Dockerfile's own directory.
    context: Option<&'a str>,
    /// `#<stage>`: the build target, if any.
    stage: Option<&'a str>,
    /// `arg=<NAME>=<VALUE>` (repeatable): `--build-arg`s for the build.
    build_args: Vec<(&'a str, &'a str)>,
    /// `buildcontext=<NAME>=<DIR>` (repeatable): named build contexts, so a stage can
    /// `COPY --from=<NAME>` files that live outside its own context — no staging copy into
    /// the context. Each `<DIR>` is checkout-relative and confined like `context=`.
    build_contexts: Vec<(&'a str, &'a str)>,
}

/// Parse a `dockerfile:` image spec's body into a [`DockerfileSpec`]. Query before fragment,
/// URL-style: the `#` binds first, so a `?`-parameter placed after a `#` lands inside the stage
/// rather than being parsed. `<params>` are `&`-separated `key=value`: `context=<dir>` overrides
/// the build context (default: the Dockerfile's own directory), `arg=<NAME>=<VALUE>`
/// (repeatable) supplies a `--build-arg`, and `buildcontext=<NAME>=<DIR>` (repeatable) names an
/// extra context directory a `COPY --from=<NAME>` or `RUN --mount=…,from=<NAME>` may read.
/// Anything else — an unknown parameter, an empty or repeated `context=`, an `arg` missing its
/// `=VALUE`, or a `buildcontext` that is not `NAME=DIR`, has an empty half, or repeats a name —
/// is rejected so a typo fails loudly rather than silently building the wrong thing. A build-arg `VALUE` may itself contain `=`, but
/// no value can contain `&` (the parameter separator) or `#` (the stage delimiter).
fn parse_dockerfile_spec(spec: &str) -> Result<DockerfileSpec<'_>> {
    let (head, stage) = match spec.split_once('#') {
        Some((h, s)) => (h, Some(s)),
        None => (spec, None),
    };
    let (path, query) = match head.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (head, None),
    };
    let mut context = None;
    let mut build_args = Vec::new();
    let mut build_contexts: Vec<(&str, &str)> = Vec::new();
    for kv in query
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter(|s| !s.is_empty())
    {
        match kv.split_once('=') {
            Some(("context", "")) => {
                bail!(
                    "dockerfile: context= value must not be empty (use context=. for the repo root)"
                )
            }
            Some(("context", _)) if context.is_some() => {
                bail!("dockerfile: context specified more than once in {query:?}")
            }
            Some(("context", v)) => context = Some(v),
            Some(("arg", v)) => {
                let nv = v
                    .split_once('=')
                    .with_context(|| format!("dockerfile: arg must be NAME=VALUE: {v:?}"))?;
                build_args.push(nv);
            }
            Some(("buildcontext", v)) => {
                let (name, dir) = v
                    .split_once('=')
                    .with_context(|| format!("dockerfile: buildcontext must be NAME=DIR: {v:?}"))?;
                if name.is_empty() || dir.is_empty() {
                    bail!("dockerfile: buildcontext NAME and DIR must both be set: {v:?}");
                }
                if build_contexts.iter().any(|(n, _)| *n == name) {
                    bail!("dockerfile: buildcontext {name:?} specified more than once");
                }
                build_contexts.push((name, dir));
            }
            _ => bail!(
                "unknown dockerfile: parameter {kv:?} (expected context=<dir>, \
                 buildcontext=NAME=DIR or arg=NAME=VALUE)"
            ),
        }
    }
    Ok(DockerfileSpec {
        path,
        context,
        stage,
        build_args,
        build_contexts,
    })
}

/// A `compose:<file>#<primary>` job's fleet, loaded from the host checkout: the parsed compose
/// units, the primary index (the job VM the stages exec into), and which units boot (the
/// primary's dependency closure, plus any `MICROVM_PROFILE`-enabled set). The primary + its
/// deps always boot; a profile can pull in extra services.
struct ComposeFleet {
    units: Vec<crate::compose::Unit>,
    primary: usize,
    enabled: Vec<bool>,
}

/// Parse `compose:<file>#<primary>` and load the fleet from the host checkout. Requires
/// `[executor] host_checkout` (the compose file + its build contexts are the checked-out
/// sources) and a `#<primary>` naming the job VM. `MICROVM_PROFILE` (space/comma separated)
/// selects extra services.
fn load_compose_fleet(ctx: &JobCtx, spec: &str) -> Result<ComposeFleet> {
    if !ctx.cfg.executor.host_checkout {
        bail!(
            "a compose: image requires [executor] host_checkout — the compose file and its build \
             contexts are the checked-out sources"
        );
    }
    let (rel_file, primary_name) = spec.split_once('#').with_context(|| {
        format!("compose: image {spec:?} must name the primary service: compose:<file>#<service>")
    })?;
    let checkout = ctx.host_checkout_dir();
    let file = confined_dockerfile(&checkout, rel_file)?;
    // The compose file is job-authored (untrusted): interpolate only the job's own
    // `CUSTOM_ENV_*` variables (plus the committed `.env`), never the executor's ambient
    // process environment, so it cannot pull runner-level secrets into an image or sibling.
    // Withhold `${VK_*}` too because it exposes runner paths and ids.
    let mut units = crate::compose::load_with_env(
        &file,
        &|name| std::env::var(format!("CUSTOM_ENV_{name}")).ok(),
        None,
    )?;
    let primary = units
        .iter()
        .position(|u| u.name == primary_name)
        .with_context(|| {
            format!(
                "compose: primary {primary_name:?} is not a service in {rel_file} (declared: {})",
                units
                    .iter()
                    .map(|u| u.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    let profiles: Vec<String> = std::env::var("CUSTOM_ENV_MICROVM_PROFILE")
        .unwrap_or_default()
        .split([',', ' ', '\t'])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    // Boot the primary + its dependency closure, plus anything a profile enables.
    let mut enabled = crate::compose::enabled(&units, &profiles);
    for (i, on) in crate::compose::dependency_closure(&units, primary)
        .into_iter()
        .enumerate()
    {
        enabled[i] |= on;
    }
    enabled[primary] = true;
    refuse_handoff(&units[primary], "the job VM, whose PID 1 stays the agent")?;
    // Confine every booting unit's job-authored `build:` and `env_file` paths to the
    // checkout before the host reads them. Reject `volumes:`, `secrets:` and kernel files
    // because they hand host files to the untrusted guest.
    let root = checkout
        .canonicalize()
        .with_context(|| format!("resolving the checkout {}", checkout.display()))?;
    for (i, unit) in units.iter_mut().enumerate() {
        // Leave disabled units' `env_files` unread.
        if !enabled[i] {
            continue;
        }
        refuse_job_host_files(unit)?;
        refuse_job_nesting(ctx.cfg.executor.vm.nested, unit)?;
        resolve_job_env_files(&root, unit)?;
        // The job author controls the checkout. A committed disk or symlink could redirect
        // reads and writes to files on the node outside the checkout.
        unit.keep_root_in(&ctx.job_dir);
        if let crate::compose::Source::Build {
            context,
            dockerfiles,
            build_contexts,
            ..
        } = &mut unit.source
        {
            *context = confine_under(&root, context)?;
            for df in dockerfiles.iter_mut() {
                *df = confine_under(&root, df)?;
            }
            // `additional_contexts` are job-authored paths too, and they are read host-side
            // during the build — confine each like the context and the Dockerfiles.
            for (name, dir) in build_contexts.iter_mut() {
                *dir = confine_under(&root, dir)
                    .with_context(|| format!("compose additional_contexts {name}"))?;
            }
        }
    }
    Ok(ComposeFleet {
        units,
        primary,
        enabled,
    })
}

/// The enabled service units of a compose fleet — every booting unit except the primary — in
/// boot order, for provisioning + warming as siblings.
fn compose_service_units(fleet: &ComposeFleet) -> Result<Vec<crate::compose::Unit>> {
    Ok(crate::compose::boot_order(&fleet.units)?
        .into_iter()
        .filter(|&i| i != fleet.primary && fleet.enabled[i])
        .map(|i| fleet.units[i].clone())
        .collect())
}

/// Why a CI job does not boot `unit`, whose `image:` is a bundle.
fn windows_service_refused(unit: &crate::compose::Unit) -> anyhow::Error {
    anyhow!(
        "service {}: a CI job builds its services from their Dockerfile (`build:`); \
         a bundle `image:` path runs under `vk run --compose` only",
        unit.name
    )
}

/// A compose `build:` that installs Windows (`FROM winiso:`) or Linux (`FROM iso:`).
struct WindowsBuild {
    /// Whether the selected `target` runs Linux.
    linux: bool,
    dockerfile: PathBuf,
    context: PathBuf,
    target: Option<String>,
}

/// Check `unit` for a `build:` whose Dockerfiles install from an ISO or target Windows.
/// Reject unsupported settings before a potentially long install. Confine `FROM` paths
/// to the build context ([`crate::bundle::build::check_confined`]) because the
/// Dockerfile is the job's, and its paths must not reach another job's bundle or the host.
fn windows_build(unit: &crate::compose::Unit) -> Result<Option<WindowsBuild>> {
    let crate::compose::Source::Build {
        dockerfiles,
        context,
        build_contexts,
        target,
        args,
    } = &unit.source
    else {
        return Ok(None);
    };
    let mut windows = None;
    for dockerfile in dockerfiles {
        // An unreadable Dockerfile is the Linux build's to report.
        let Ok(text) = std::fs::read_to_string(dockerfile) else {
            continue;
        };
        // By its text alone: a job may not build on a bundle (see `check_confined`), so the
        // filesystem is not probed for one.
        let at = || format!("service {}: {}", unit.name, dockerfile.display());
        if crate::bundle::build::installs_linux(&text).with_context(at)?
            || crate::bundle::build::installs_windows(&text).with_context(at)?
        {
            windows = Some((dockerfile, text));
            break;
        }
    }
    let Some((dockerfile, text)) = windows else {
        return Ok(None);
    };
    crate::bundle::build::check_confined(&text, context)
        .with_context(|| format!("service {}: {}", unit.name, dockerfile.display()))?;
    refuse_installed(unit)?;
    if dockerfiles.len() > 1 || !build_contexts.is_empty() || !args.is_empty() {
        bail!(
            "service {}: a build from an ISO takes one Dockerfile, without build args or \
             additional contexts",
            unit.name
        );
    }
    let linux = crate::bundle::build::target_runs_linux(&text, target.as_deref(), context)
        .with_context(|| format!("service {}: {}", unit.name, dockerfile.display()))?;
    if linux {
        refuse_installed_linux(unit)?;
    }
    Ok(Some(WindowsBuild {
        linux,
        dockerfile: dockerfile.clone(),
        context: context.clone(),
        target: target.clone(),
    }))
}

/// Refuse what no installed system can be asked.
fn refuse_installed(unit: &crate::compose::Unit) -> Result<()> {
    refuse_job_tap(unit)?;
    refuse_job_usb(&unit.name, &unit.usb)?;
    refuse_handoff(unit, "an installed system")?;
    refuse_windows_nics(unit)?;
    refuse_windows_boot(unit)?;
    refuse_windows_kernel(unit)?;
    refuse_windows_login_env(unit)
}

/// Refuse what an installed Linux system cannot be asked either.
fn refuse_installed_linux(unit: &crate::compose::Unit) -> Result<()> {
    if unit.entrypoint.is_some() {
        bail!(
            "service {}: a system installed from an ISO has no `entrypoint:`; `command:` says what \
             provisions it",
            unit.name
        );
    }
    if unit.user.is_some() {
        bail!(
            "service {}: `command:` runs as root in a system installed from an ISO, without `user:`",
            unit.name
        );
    }
    Ok(())
}

/// A captured service, as a job found it in its pipeline.
struct Captured {
    image: PipelineRef,
    registry: crate::config::Registry,
    digest: String,
    machine: crate::servicecapture::Capture,
}

/// The installed system a service boots.
enum Installed {
    Build(WindowsBuild),
    /// A service another job of the pipeline captured, always Linux.
    Capture(Box<Captured>),
}

impl Installed {
    fn linux(&self) -> bool {
        match self {
            Installed::Build(build) => build.linux,
            Installed::Capture(_) => true,
        }
    }
}

/// The installed system the service `unit` boots; `None` when it boots an image. A capture is
/// refused in GitLab's `services:`.
fn installed(ctx: &JobCtx, unit: &crate::compose::Unit) -> Result<Option<Installed>> {
    let crate::compose::Source::Image(image) = &unit.source else {
        return Ok(windows_build(unit)?.map(Installed::Build));
    };
    let Some(captured) = captured(ctx, image).with_context(|| format!("service {}", unit.name))?
    else {
        return Ok(None);
    };
    let compose = |image: &str| image.starts_with("compose:");
    if !ctx.image_ref.as_deref().is_some_and(compose) {
        bail!(
            "service {}: image {image}: a captured service only boots as a service of a job's \
             compose file",
            unit.name
        );
    }
    refuse_installed(unit)?;
    refuse_installed_linux(unit)?;
    Ok(Some(Installed::Capture(Box::new(captured))))
}

/// The bundle the service `unit` boots `system` from ([`windows_bundle_dir`]) and the cache
/// entries it stands on: the one prepare's warm pass made if still usable, else made here.
/// `dirs` as for [`build_windows_unit`].
fn installed_bundle(
    ctx: &JobCtx,
    unit: &crate::compose::Unit,
    system: &Installed,
    dirs: &ChunkDirs,
) -> Result<(PathBuf, crate::bundle::cache::HeldEntries)> {
    if let Some(prepared) = prepared_bundle(ctx, &unit.name, dirs)? {
        return Ok(prepared);
    }
    match system {
        Installed::Build(build) => build_windows_unit(ctx, unit, build, dirs),
        Installed::Capture(captured) => capture_bundle(ctx, unit, captured, dirs),
    }
}

/// The pipeline image `r` a service boots. The digest `r` first resolves to is kept in the job
/// directory and holds for all the job's services: another job may move `current` between this
/// job's admission and their boot.
fn pinned(ctx: &JobCtx, r: &PipelineRef) -> Result<crate::pipeline::Found> {
    // By its hash: with a digest, a long name could exceed a file name's limit.
    let key = crate::devstate::sha256_hex(r.to_string());
    let pin = ctx.job_dir.join(format!("image-{key}"));
    let digest = match std::fs::read_to_string(&pin) {
        Ok(digest) => Some(digest),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", pin.display())),
    };
    ctx.receive_images()?;
    let found = crate::pipeline::find(&ctx.cfg, ctx.job_registry.as_ref(), r, digest.as_deref())?;
    if digest.is_none() {
        vk_fs::write_atomic(&pin, found.digest.as_bytes(), 0o600)?;
    }
    Ok(found)
}

/// The pipeline files that `build` installs from, and their digests; `None` if it names none. The
/// digest first read for a file is kept in the job directory and holds for all the job's services,
/// even if another job replaces the file.
fn pipeline_media(
    ctx: &JobCtx,
    build: &WindowsBuild,
) -> Result<Option<crate::bundle::media::PipelineMedia>> {
    let dockerfile = || build.dockerfile.display().to_string();
    let text = std::fs::read_to_string(&build.dockerfile).with_context(dockerfile)?;
    let paths = crate::bundle::build::pipeline_files(&text, build.target.as_deref())
        .with_context(dockerfile)?;
    if paths.is_empty() {
        return Ok(None);
    }
    let space = crate::space::Space::of(&ctx.cfg, ctx.job_registry.as_ref(), ctx.share.as_deref())?;
    let record = ctx.job_dir.join("pipeline-media");
    let reading = || format!("reading {}", record.display());
    let mut pins: std::collections::BTreeMap<String, String> = match std::fs::read(&record) {
        Ok(bytes) => serde_json::from_slice(&bytes).with_context(reading)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
        Err(e) => return Err(e).with_context(reading),
    };
    let known = pins.len();
    for path in paths {
        if let std::collections::btree_map::Entry::Vacant(unread) = pins.entry(path) {
            let sha256 = space.sha256(unread.key())?;
            unread.insert(sha256);
        }
    }
    if pins.len() != known {
        vk_fs::write_atomic(&record, &serde_json::to_vec(&pins)?, 0o600)?;
    }
    Ok(Some(crate::bundle::media::PipelineMedia { space, pins }))
}

/// Resolve the `image` of a service as the job's own is
/// ([`crate::pipeline::resolve_ref`]), a pipeline image as [`pinned`].
fn resolve_service_image(ctx: &JobCtx, image: &str) -> Result<crate::image::ResolvedImage> {
    let (cfg, state) = (&ctx.cfg, ctx.cfg.state_dir());
    match PipelineRef::parse(image)? {
        Some(r) => crate::pipeline::resolve_found(cfg, state, &r, pinned(ctx, &r)?),
        None => crate::pipeline::resolve_ref(cfg, state, ctx.job_registry.as_ref(), image),
    }
}

/// The capture a service boots when its `image` names one.
fn captured(ctx: &JobCtx, image: &str) -> Result<Option<Captured>> {
    let Some(r) = PipelineRef::parse(image)? else {
        return Ok(None);
    };
    let found = pinned(ctx, &r)?;
    let Some(recorded) = found.capture else {
        return Ok(None);
    };
    let machine =
        crate::servicecapture::Capture::parse(recorded).with_context(|| format!("image {r}"))?;
    Ok(Some(Captured {
        image: r,
        registry: found.registry,
        digest: found.digest,
        machine,
    }))
}

/// Make the bundle of the service `unit` from `captured`, its disk pulled into the job's Windows
/// cache unless it is there.
fn capture_bundle(
    ctx: &JobCtx,
    unit: &crate::compose::Unit,
    captured: &Captured,
    dirs: &ChunkDirs,
) -> Result<(PathBuf, crate::bundle::cache::HeldEntries)> {
    let Captured {
        image, registry, ..
    } = captured;
    let out = windows_bundle_dir(&ctx.job_dir, &unit.name);
    let root = job_windows_root(&ctx.cache_dest().local)?;
    println!("virtkit: service {}: pulling {image}", unit.name);
    let held = captured
        .machine
        .bundle(registry, &image.name, &captured.digest, &root, dirs, &out)
        .with_context(|| format!("service {}: pulling {image}", unit.name))?;
    crate::bundle::cache::gc_all(&crate::run::windows_cache()?, ctx.cfg.windows_cache_idle());
    Ok((out, held))
}

/// Bundle directory for service `name` in the job directory. Linux and Windows layers and
/// captured services use the host's Windows cache; layers can also be shared through the build
/// cache registry.
pub(crate) fn windows_bundle_dir(job_dir: &Path, name: &str) -> PathBuf {
    job_dir.join(format!("win-{name}"))
}

/// Prepare's chunk directories, in the supervisor's environment ([`hand_chunk_dirs`]).
const CHUNK_DIRS_ENV: &str = "VIRTKIT_CHUNK_DIRS";

/// Have the supervisor `cmd` starts take `dirs` ([`handed_chunk_dirs`]): the caches the layers
/// prepare pulled were checked in, whatever has their paths by the time it boots their machines.
fn hand_chunk_dirs(cmd: &mut Command, dirs: ChunkDirs) -> Result<()> {
    let fds = serde_json::to_string(&crate::vmm::chunk_fds(&dirs)?)?;
    cmd.env(CHUNK_DIRS_ENV, fds);
    crate::vmm::inherit_chunk_dirs(cmd, dirs);
    Ok(())
}

/// What [`hand_chunk_dirs`] gave this process; nothing from a prepare that hands none over. To
/// call first: until then, what this process starts inherits them too.
fn handed_chunk_dirs() -> Result<ChunkDirs> {
    let Some(fds) = std::env::var_os(CHUNK_DIRS_ENV) else {
        return Ok(ChunkDirs::default());
    };
    let fds = serde_json::from_slice::<Vec<_>>(fds.as_bytes()).context(CHUNK_DIRS_ENV)?;
    crate::vmm::take_chunk_dirs(&fds)
}

/// The entries of the Windows cache `root` that prepare's build of `disk` stands on, each view
/// of them read from the directory `dirs` has for it. `None` when it stands on none.
fn prepared_windows(
    root: &Path,
    disk: &Path,
    dirs: &ChunkDirs,
) -> Result<Option<crate::bundle::cache::HeldEntries>> {
    let refs = crate::bundle::cache::Refs::with_dirs(dirs.clone());
    refs.reference_chain(root, disk)?;
    let held = refs.into_held();
    Ok((!held.guards.is_empty()).then_some(held))
}

/// The bundle prepare's warm pass made for the service `name`; `None` if it made none, or if the
/// bundle's disk stands on nothing in the job's current Windows cache.
fn prepared_bundle(
    ctx: &JobCtx,
    name: &str,
    dirs: &ChunkDirs,
) -> Result<Option<(PathBuf, crate::bundle::cache::HeldEntries)>> {
    let out = windows_bundle_dir(&ctx.job_dir, name);
    let made = [crate::uefi::MANIFEST, crate::bundle::build::LAYER_RECORD];
    if !made.iter().all(|file| out.join(file).is_file()) {
        return Ok(None);
    }
    let root = job_windows_root(&ctx.cache_dest().local)?;
    if let Some(held) = prepared_windows(&root, &out.join("disk.qcow2"), dirs)? {
        return Ok(Some((out, held)));
    }
    // The chain uses another cache than the job's now: its scope changed since prepare, or its
    // token expired. Make it again rather than leave it to the sweep.
    eprintln!("virtkit: {name}: its prepared disk stands on another cache now, making it again");
    Ok(None)
}

/// Build the service `unit` from its ISO into its bundle ([`windows_bundle_dir`]). A layer it
/// shares with a build before it is read from the directory `dirs` has for it; those held come
/// back, added to by what it stands on. A step's network (`RUN --network=default`) follows the
/// `[egress.build]` policy, as a Linux build step's does.
fn build_windows_unit(
    ctx: &JobCtx,
    unit: &crate::compose::Unit,
    build: &WindowsBuild,
    dirs: &ChunkDirs,
) -> Result<(PathBuf, crate::bundle::cache::HeldEntries)> {
    let out = windows_bundle_dir(&ctx.job_dir, &unit.name);
    let cfg = &ctx.cfg;
    let (net, audit) = effective_build_egress(cfg, ctx)?;
    // ISO build steps run on a separate switch that cannot enforce the hub's egress rules.
    if hub_bound(ctx, EgressPhase::Build)?.is_some() {
        bail!(
            "service {}: the build steps of an image from an ISO cannot be held to {}; build it \
             where the hub's rules leave the build phase unrestricted",
            unit.name,
            hub_rules_label(ctx)
        );
    }
    if audit {
        println!(
            "virtkit: warning: service {}: [egress.build] audit does not cover the steps of a \
             build from an ISO",
            unit.name
        );
    }
    // Nor does the job's egress record: say so, so that its build phase reads as unrecorded
    // rather than as quiet. Best-effort, like the record itself.
    if let Some(dir) = &ctx.egress_record {
        let _ = std::fs::write(dir.join(crate::egress_report::UNRECORDED_BUILD), b"");
    }
    // Media are shared across projects: fetch by digest through a remote `[build] cache_registry`,
    // else with the hub's media token for scoped jobs. Layers use the job's build cache.
    let job_cache = job_cache_dest(ctx);
    // A placed job on a node caching by scope takes only approved media from outside its
    // build context, except the files of its own pipeline.
    let approved = job_cache.local != crate::jobctx::LocalScope::Unscoped;
    let media_registry = ctx.media_registry(approved)?;
    let registry = match &job_cache.dest {
        crate::build::CacheDest::Configured(_) => {
            crate::bundle::cache::windows_registry(None, false, &cfg.build)?
        }
        crate::build::CacheDest::Scoped(rg) => Some(rg.clone()),
        crate::build::CacheDest::Off => None,
    };
    let (cpus, mem) = crate::bundle::build::default_size();
    let opts = crate::bundle::build::Options {
        dockerfile: build.dockerfile.clone(),
        context: build.context.clone(),
        target: build.target.clone(),
        out: out.clone(),
        cpus,
        mem,
        net,
        reinstall: false,
        registry,
        media_registry,
        approved_media: approved.then(|| cfg.executor.windows_media.clone()),
        pipeline: pipeline_media(ctx, build)
            .with_context(|| format!("service {}: finding its install media", unit.name))?,
        scope: job_cache.local.key().map(str::to_string),
        chunk_dirs: dirs.clone(),
        pull_layers: true,
        // A job's Dockerfile sizes its build guests no larger than its services.
        ceiling: Some(service_ceiling(cfg)?),
    };
    println!("virtkit: service {}: building its image", unit.name);
    // A step's switch needs a runtime outside prepare's runtime.
    let held = std::thread::spawn(move || crate::bundle::build::build(&opts))
        .join()
        .map_err(|_| anyhow!("the build panicked"))?
        .with_context(|| format!("service {}: building its image", unit.name))?;
    // Bound what the host's Windows cache costs, holding this job's own chain.
    crate::bundle::cache::gc_all(&crate::run::windows_cache()?, cfg.windows_cache_idle());
    Ok((out, held))
}

/// The job's local Windows cache: scoped or unscoped.
fn job_windows_root(local: &crate::jobctx::LocalScope) -> Result<PathBuf> {
    Ok(windows_root_in(&crate::run::windows_cache()?, local))
}

/// [`job_windows_root`] under the unscoped cache `shared`.
fn windows_root_in(shared: &Path, local: &crate::jobctx::LocalScope) -> PathBuf {
    match local.key() {
        Some(scope) => crate::bundle::build::scope_root(shared, scope),
        None => shared.to_path_buf(),
    }
}

/// Remove the Windows cache of a job's private scope, through descriptors as the build tier's
/// entries go: no symlink inside followed, nothing mounted inside entered, nothing another user
/// owns removed. Cleanup is best effort. A later sweep reclaims idle leftovers.
fn remove_windows_scope(root: &Path) {
    remove_windows_scope_with(root, || {});
}

/// [`remove_windows_scope`], calling `trying` before each try.
fn remove_windows_scope_with(root: &Path, mut trying: impl FnMut()) {
    use std::os::fd::AsFd;
    let (Some(parent), Some(name)) = (root.parent(), root.file_name()) else {
        return;
    };
    let removed = vk_fs::open_dir(parent).and_then(|parent| {
        // Opened once: what another job makes under the name between two tries is its own.
        let dir = vk_fs::open_dir_in(parent.as_fd(), name)?;
        let mut remove = || {
            trying();
            vk_fs::remove_tree_in(parent.as_fd(), name, dir.as_fd())
        };
        // Retry on error. A concurrent sweep can recreate a lock file in a newly emptied
        // directory.
        remove().or_else(|_| remove()).or_else(|_| remove())
    });
    match removed {
        Ok(done) if done.skipped.is_empty() => {}
        Ok(_) => eprintln!(
            "virtkit: {}: left in place what was mounted or another user's",
            root.display()
        ),
        Err(e) if crate::cachelock::is_not_found(&e) => {}
        Err(e) => eprintln!("virtkit: removing {}: {e:#}", root.display()),
    }
}

/// The supervisor marks an ISO service ready in its runtime directory after provisioning
/// succeeds. On failure it writes the reason to [`PROVISION_FAILED`].
pub(crate) const PROVISIONED: &str = "provisioned";
const PROVISION_FAILED: &str = "provision-failed";
/// Prepare's deadline covers boot and provisioning, including Windows restarts. The supervisor
/// allows `bundle::service::START_TIMEOUT` per boot, which could keep prepare waiting for hours.
const WINDOWS_READY: Duration = Duration::from_secs(30 * 60);

/// A host tap is the caller's own network plumbing; a runner has none to hand a job.
fn refuse_job_tap(unit: &crate::compose::Unit) -> Result<()> {
    if unit.tap.is_some() {
        bail!(
            "service {}: x-virtkit.tap is a `vk run` setting; a CI job's services stay on the \
             job switch",
            unit.name
        );
    }
    Ok(())
}

/// A CI job may not take over a USB device on the runner.
fn refuse_job_usb(service: &str, usb: &[String]) -> Result<()> {
    if !usb.is_empty() {
        bail!("service {service}: USB passthrough is not available to a CI job");
    }
    Ok(())
}

/// Resolve one compose unit to boot media: a `build:` unit is built into the shared build tier
/// (from the host checkout), an `image:` unit resolves through the shared image cache. Its
/// compose `environment`/`user` overrides are merged into the boot config either way.
fn compose_unit_media(ctx: &JobCtx, unit: &crate::compose::Unit) -> Result<BootPlan> {
    refuse_job_usb(&unit.name, &unit.usb)?;
    if windows_build(unit)?.is_some() {
        bail!(
            "service {}: the job VM runs the script on an image; a system installed from an ISO \
             runs beside it",
            unit.name
        );
    }
    match &unit.source {
        crate::compose::Source::Bundle { .. } => Err(windows_service_refused(unit)),
        crate::compose::Source::Build { .. } => {
            let (rootfs, config, guard) = build_compose_unit(ctx, unit)?;
            Ok(BootPlan {
                media: Media {
                    rootfs,
                    config: Some(config),
                    use_guard: Some(guard),
                },
                nested: unit.nested,
                kernel_args: unit.kernel_args.clone(),
                smbios: job_smbios(unit),
            })
        }
        crate::compose::Source::Image(image) => {
            let crate::image::ResolvedImage::Disk {
                rootfs,
                config,
                guard,
            } = ctx.resolve_image(image)?;
            let config = Some(crate::compose::merged_config(
                &config.unwrap_or_default(),
                unit,
            ));
            Ok(BootPlan {
                media: Media {
                    rootfs,
                    config,
                    use_guard: guard,
                },
                nested: unit.nested,
                kernel_args: unit.kernel_args.clone(),
                smbios: job_smbios(unit),
            })
        }
    }
}

/// Use the primary service's SMBIOS settings. The job VM always boots a fresh root,
/// so discard the path for saving a generated UUID.
fn job_smbios(unit: &crate::compose::Unit) -> Option<crate::compose::Smbios> {
    unit.smbios.clone().map(|smbios| crate::compose::Smbios {
        uuid_file: None,
        ..smbios
    })
}

/// Build a compose `build:` unit into the shared build tier (from the host checkout) and return
/// its rootfs, merged runtime config, and a held reference on the entry (see
/// [`crate::ensure::ensure_build_tier`]). The build wiring comes from `[build]` (embedded kernel/
/// agent by default); `--build-arg`s are the unit's own (from the compose file / its `.env`).
fn build_compose_unit(
    ctx: &JobCtx,
    unit: &crate::compose::Unit,
) -> Result<(PathBuf, vk_core::runcfg::RunConfig, crate::cachelock::Guard)> {
    let cfg = &ctx.cfg;
    // Held across the build: an embedded asset lives in a memfd whose /proc/self/fd path is
    // valid only while the handle is open, and the build is synchronous.
    let agent = crate::embed::resolve(crate::embed::Asset::Agent, cfg.build.agent.as_deref())?;
    let kernel = crate::embed::resolve(crate::embed::Asset::Kernel, cfg.build.kernel.as_deref())?;
    // A compose `build:` service's RUN egress is the build phase — same `[egress.build]`
    // policy and audit as the git-defined primary.
    let (net, audit) = effective_build_egress(cfg, ctx)?;
    let job_cache = job_cache_dest(ctx);
    let private = matches!(job_cache.local, crate::jobctx::LocalScope::Private(_));
    let build = crate::units::BuildOpts {
        // A compose unit's build args are its own (compose file / `.env`); there is no
        // executor-global build-arg channel.
        build_args: vec![],
        kernel: kernel.path.clone(),
        agent: agent.path.clone(),
        cache: job_cache.dest,
        local_scope: job_cache.local.key().map(str::to_string),
        net,
        audit,
        record: build_record(ctx, Some(&unit.name))?,
        base_registry: cfg.registry.clone(),
    };
    // The build reports the entry it materialized; addressing it separately would pin the
    // fingerprint computed here rather than the one the build settled on.
    let built = crate::units::ensure_unit_build_sync(
        unit,
        cfg.state_dir(),
        cfg.image_cache_idle(),
        &build,
        None,
        false,
    )?;
    if private && let Some(dir) = built.0.parent() {
        note_private_build(&ctx.job_dir, dir)?;
    }
    Ok(built)
}

/// The detached job supervisor (`vk gitlab supervise <job_dir>`, spawned by
/// prepare): assembles and boots everything the job needs — switch,
/// forwards, the VMM — as tied children (PDEATHSIG), then supervises. SIGTERM
/// (cleanup, or the stale-state sweep) shuts the guest down gracefully and exits;
/// the children cascade. Readiness is prepare's business (it polls the agent).
pub async fn supervise(ctx: &JobCtx, job_dir_arg: &Path) -> Result<()> {
    if job_dir_arg != ctx.job_dir {
        bail!(
            "supervise arg {} != the job dir the environment derives ({}) — refusing",
            job_dir_arg.display(),
            ctx.job_dir.display()
        );
    }
    let chunk_dirs = handed_chunk_dirs()?;
    // The pidfile is written by this process (not prepare): it exists from the
    // first moment there is something to signal, whatever happens to prepare.
    std::fs::write(ctx.supervisor_pidfile(), std::process::id().to_string())
        .with_context(|| format!("writing {}", ctx.supervisor_pidfile().display()))?;

    let cfg = &ctx.cfg;
    // Prepare still holds its own reference on the checkout — it does not return until this
    // process has booted the VM it is polling for — so taking ours here leaves no window in
    // which the tree is unreferenced. Taken before resolving any git-defined image out of it,
    // and kept until the VM and its virtio-fs share are gone.
    let _checkout_use = if cfg.executor.host_checkout {
        let dest = ctx.host_checkout_dir();
        Some(
            crate::checkout::acquire_use_lock(&dest)
                .with_context(|| format!("locking host checkout {}", dest.display()))?,
        )
    } else {
        None
    };
    let BootPlan {
        mut media,
        nested: primary_nested,
        kernel_args: primary_kernel_args,
        smbios: primary_smbios,
    } = resolve_media(ctx)?;
    let (cpus, mem) = vm_size(ctx)?;
    let kernel_args = job_kernel_args(ctx, primary_kernel_args)?;
    // The agent and kernel back each guest boot (they ride the boot media) and any
    // service build; an embedded copy lives in a memfd whose path is valid only while
    // its handle is open — supervise runs for the job's whole life. `[build] agent`/
    // `[build] kernel` override the embedded assets.
    let agent = crate::embed::resolve(crate::embed::Asset::Agent, cfg.build.agent.as_deref())?;
    let kernel = crate::embed::resolve(crate::embed::Asset::Kernel, cfg.build.kernel.as_deref())?;
    // The VMMs of installed systems read firmware through these handles; keep them until
    // supervision ends.
    let mut firmwares = Vec::new();
    // Reference the materialized image bases this job overlays (the primary plus every
    // service) for the whole life of `supervise`, so the cache's idle GC cannot evict a
    // base out from under a running overlay. A shared advisory lock the kernel drops when
    // this process exits — held in this Vec until supervise returns (job teardown).
    let mut use_guards: Vec<crate::cachelock::Guard> = Vec::new();
    // The other half of the admission reservation prepare took (see admit): held here for the
    // job's whole life, so the memory and disk this job claimed keep counting until the VM is
    // gone. `None` when admission is off.
    let reservation = crate::admit::hold(&ctx.admit_dir(), &ctx.job_id);
    // Record placement in the reservation this supervisor holds for the VM's lifetime.
    let placement = job_placement(ctx, reservation.as_ref(), cpus).unwrap_or_else(|e| {
        // Fall back to live host memory; a placement error must not fail the job.
        eprintln!("virtkit: placing this job from the ledger ({e:#}) — using the live figures");
        crate::numa::Numa::Auto
    });
    // Declare helpers last so an error stops them before releasing the reservation,
    // image locks and firmware.
    let mut helpers = Helpers::default();
    // The base's own reference, held since its build or resolve (see `Media::use_guard`).
    use_guards.extend(media.use_guard.take());
    // Every guest gets a throwaway CoW overlay over the ro base rootfs.
    let overlay = ctx.overlay();
    crate::qcow2::create_overlay(&overlay, &media.rootfs)?;

    // The host agent and config ride a separate initramfs, never the root disk.
    let cpio = ctx.job_dir.join("initramfs.cpio");
    crate::initramfs::build_agent_initramfs_with_config(&agent.path, media.config.as_ref(), &cpio)
        .context("building the guest preinit initramfs")?;
    let mut cmdline = job_cmdline_head(cfg);
    let initramfs = Some(cpio);

    let mut shares: Vec<crate::vmm::FsShare> = Vec::new();
    // `[executor.vm] dax`: the window each directory share gets, so the guest reads a shared tree
    // out of the host page cache rather than copying it into its own. Same window for every
    // share here — the tools tree is the one several job VMs read at once.
    let dax = crate::run::dax_share(vm_dax(cfg)?, None);
    // Computed once, so both shares are judged against the same trees: the tools share against
    // the directory the workdir share resolved to.
    let mut guest_writable = GuestWritable::new(cfg);
    if let Some(share) = &cfg.executor.share {
        let dir = guest_writable
            .resolve_share(share)
            .with_context(|| format!("resolving share root {}", share.dir.display()))?;
        shares.push(crate::vmm::FsShare {
            tag: "workdir".into(),
            host_dir: dir,
            read_only: share.readonly,
            dax,
            uid_map: Vec::new(),
            gid_map: Vec::new(),
            hidden_mode: 0,
            ignore: Default::default(),
            cache: crate::vmm::ShareCache::Auto,
        });
    }

    // GitLab CI tools ([executor] tools_dir): a second, read-only virtio-fs share. The
    // in-guest agent links the tools the job image lacks onto its PATH — dynamic,
    // so nothing is baked into the bundle and a host update needs no re-conversion.
    if let Some(dir) = &cfg.executor.tools_dir {
        let dir = guest_writable
            .resolve(dir)
            .with_context(|| format!("resolving share root {}", dir.display()))?;
        // Tools a fleet node installed reach a job only as they were installed. Checked on the
        // directory resolved, which the VMM reopens: a change at rest is caught, not a race.
        crate::node::tools::for_job(cfg, &dir)?;
        // The job's tools report names this directory, and a node's tools build keeps it
        // while a job dir names it: a job that cannot record it does not boot.
        let record = ctx.tools_root_file();
        std::fs::write(&record, dir.as_os_str().as_bytes())
            .with_context(|| format!("writing {}", record.display()))?;
        shares.push(crate::vmm::FsShare {
            tag: "vktools".into(),
            host_dir: dir,
            read_only: true,
            dax,
            uid_map: Vec::new(),
            gid_map: Vec::new(),
            hidden_mode: 0,
            ignore: Default::default(),
            cache: crate::vmm::ShareCache::Auto,
        });
        cmdline.push_str(tools_cmdline(ctx));
    }

    // [executor] host_checkout: the sources checked out on the host in prepare, shared
    // into the guest at CI_PROJECT_DIR. The job sets GIT_STRATEGY: none so its
    // get_sources reuses this tree — the git token never enters the guest. With
    // checkout_overlay (the default) the share is exported read-only and the guest
    // builds on an overlay above it; checkout_overlay = false exports it read-write,
    // which is added attack surface toward an untrusted guest.
    if cfg.executor.host_checkout {
        let overlay = cfg.executor.checkout_overlay;
        let mount = ctx
            .ci_project_dir
            .as_deref()
            .context("host_checkout is set but CI_PROJECT_DIR is unset")?;
        let host_dir = ctx.host_checkout_dir();
        // Mark the read-write export under the use lock before the guest can write, so the
        // next job re-clones instead of running host `git` in this tree.
        if !overlay {
            crate::checkout::mark_guest_writable(&host_dir)
                .with_context(|| format!("marking host checkout {}", host_dir.display()))?;
        }

        // The checkout tree is 0700 and owned by the user vk runs as (protects the embedded
        // git token at rest). Map the guest job user 1:1 onto that host owner, both ways: the
        // guest writes the tree as the owner, and — since the guest FUSE enforces perms on the
        // ownership it SEES — the tree must appear owned by the job user, so host-owned files
        // map back to the job user guest-side. We resolve the job's ids here; the run user is
        // MICROVM_USER, else the image `User`; root (or a failed resolve) needs no map.
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(&host_dir)
            .with_context(|| format!("stat host checkout dir {}", host_dir.display()))?;
        let run_user = ctx
            .user_req
            .clone()
            .or_else(|| media.config.as_ref().map(|c| c.user.clone()))
            .unwrap_or_default();
        let run_ids = vk_run::runuser::guest_run_user_ids(&run_user, Some(&media.rootfs))
            .unwrap_or_else(|e| {
                eprintln!(
                    "virtkit: warning: job user {run_user:?} does not resolve ({e}); the checkout \
                     is shown to it as the host user's"
                );
                None
            });
        let (uid_map, gid_map) =
            vk_run::runuser::share_id_maps(run_ids, (owner.uid(), owner.gid()));
        // Behind the overlay the host tree is read-only for the whole job (prepare wrote it,
        // nothing on the host touches it until cleanup), so the guest may keep every entry,
        // attribute and miss it fetched: a tree-wide pass — git status, a build tool's
        // dependency check — round-trips to the host once instead of once per pass. Exported
        // read-write instead, the tree is the guest's alone for the job — the host only resets
        // it for the next one — so it caches the same way and skips every flush and fsync
        // besides: its writes need survive neither the job nor a host crash.
        let cache = if overlay {
            crate::vmm::ShareCache::Immutable
        } else {
            crate::vmm::ShareCache::Ephemeral
        };

        // checkout_tmpfs: the tree itself goes into the overlay's upper at boot, packed here as
        // one tar the guest streams and unpacks onto its tmpfs — every read of it is then guest
        // RAM, where the lower costs a virtio-fs round trip per file on every pass. A pack
        // failure loses only that: the lower still serves the tree.
        let seed_dir = if overlay && cfg.executor.checkout_tmpfs {
            let seed_dir = ctx.job_dir.join("checkout");
            std::fs::create_dir_all(&seed_dir)
                .with_context(|| format!("creating {}", seed_dir.display()))?;
            let started = std::time::Instant::now();
            match pack_checkout_seed(&host_dir, &seed_dir.join(CICHECKOUT_TAR), run_ids) {
                Ok(bytes) => {
                    let secs = started.elapsed().as_secs_f64();
                    eprintln!(
                        "virtkit: checkout packed for the guest tmpfs: {} MiB in {secs:.1}s",
                        bytes >> 20
                    );
                    // This process's output stays in the supervisor log; the cleanup stage
                    // reads this record to put the figures in the job trace.
                    let _ = std::fs::write(ctx.checkout_seed_log(), format!("{bytes} {secs:.1}\n"));
                    Some(seed_dir)
                }
                // No space for the tar is no space for the overlay beside it either.
                Err(e) if storage_full(&e).is_some() => {
                    return Err(name_full_fs(e, ctx.jobs_dir()));
                }
                Err(e) => {
                    eprintln!(
                        "virtkit: warning: checkout not seeded into the guest tmpfs ({e:#}); \
                         the guest reads it through virtio-fs"
                    );
                    None
                }
            }
        } else {
            None
        };

        shares.push(crate::vmm::FsShare {
            tag: CIBUILD_TAG.into(),
            host_dir,
            read_only: overlay,
            dax,
            uid_map,
            gid_map,
            hidden_mode: 0,
            ignore: Default::default(),
            cache,
        });
        // Keep the tar outside the checkout, on a private read-only share removed with the job.
        if let Some(seed_dir) = &seed_dir {
            shares.push(crate::vmm::FsShare {
                tag: CICHECKOUT_TAG.into(),
                host_dir: seed_dir.clone(),
                read_only: true,
                dax,
                uid_map: Vec::new(),
                gid_map: Vec::new(),
                hidden_mode: 0,
                ignore: Default::default(),
                cache: crate::vmm::ShareCache::Immutable,
            });
        }
        cmdline.push_str(&checkout_virtiofs_cmdline(
            mount,
            overlay,
            checkout_overlay_size(&cfg.executor.checkout_overlay_size)?,
            seed_dir.is_some(),
        ));
    }

    // [executor] atop: this job's statistics archive (created by prepare), shared
    // read-write — the guest's own sampler writes the log, so this is the one share a
    // job guest must be able to write. Only its own directory is exported, and the
    // knob on the cmdline is what starts the sampler at all.
    if let Some(dir) = crate::atop::job_archive_dir(ctx) {
        // Both together or neither: the share with no knob mounts an archive nothing writes
        // to, and the knob with no share starts a sampler with nowhere to write.
        shares.push(crate::vmm::FsShare {
            tag: vk_core::atop::TAG.into(),
            host_dir: dir,
            read_only: false,
            dax: None,
            uid_map: Vec::new(),
            gid_map: Vec::new(),
            hidden_mode: 0,
            ignore: Default::default(),
            cache: crate::vmm::ShareCache::Auto,
        });
        crate::run::push_knob(
            &mut cmdline,
            &vk_core::atop::cmdline_knob(crate::atop::interval_secs(cfg)?),
        );
    }

    // Charged before the tag list is built: a share whose window will not fit must not be
    // named to the agent, which would mount it `dax=always` and be refused every boot.
    crate::vmm::apply_dax_budget(&mut shares, &mem);
    let dax_tags = crate::run::dax_tags(&shares);
    if !dax_tags.is_empty() {
        cmdline.push_str(&format!(" VIRTKIT_VIRTIOFS_DAX={dax_tags}"));
    }
    // Tell the agent which shares use `dax=inode` and a file-size floor.
    let dax_inode_tags = crate::run::dax_inode_tags(&shares);
    if !dax_inode_tags.is_empty() {
        cmdline.push_str(&format!(" VIRTKIT_VIRTIOFS_DAX_INODE={dax_inode_tags}"));
    }

    // Idle page-cache trimming (`[executor.vm] reclaim`): the job guest gives file cache it stopped
    // using back to the host whenever it is not under memory pressure, so a job's read-once
    // trees stop counting against host RAM once the job moves on. Without
    // `[executor.vm] balloon`, trimming would evict cache without returning RAM through
    // free-page reporting. Linux services have their own balloons: `plan_services` hands them
    // `[executor.vm] reclaim` even then, unless they set a policy of their own.
    // Services installed from an ISO have no balloon and never trim.
    let reclaim = vm_reclaim(cfg)?;
    if cfg.executor.vm.balloon {
        crate::run::push_knob(&mut cmdline, &crate::run::reclaim_cmdline(reclaim, &mem)?);
    }

    let mut net = crate::vmm::Net::None;
    // services: need the per-job LAN — they are sibling VMs on the switch.
    if cfg.net.mode != "switch" && !crate::services::from_env()?.is_empty() {
        bail!(
            "the job declares services:, which boot as sibling VMs on the per-job \
             switch — set [net] mode = \"switch\" (got {:?})",
            cfg.net.mode
        );
    }
    // (ip, prefix, gw, dns) once a tap is wired, rendered onto the cmdline below
    // in the form the chosen init understands.
    let mut net_info: Option<(String, u32, String, String)> = None;
    // The job VM's switch attach (`net.mode = switch`): its NICs or vsock bridge.
    let mut job_attach: Option<crate::vmm::SwitchAttach> = None;
    // The job's services, by name, for its `vk-agent exec --service` ([`service_exec`]).
    let mut service_names: Vec<String> = Vec::new();
    // Its run phase is held to the caps this config says, whatever the node's inventory says.
    if let Some(record) = &ctx.egress_record {
        crate::egress_report::mark_caps(record, EgressPhase::Run, &crate::node::egress_caps(cfg));
    }
    match cfg.net.mode.as_str() {
        "none" => {}
        "tap" => {
            if cfg.net.tap.is_empty() {
                bail!("net.mode = \"tap\" requires net.tap");
            }
            net = crate::vmm::Net::Tap {
                tap: cfg.net.tap.clone(),
                mac: cfg.net.mac.clone(),
            };
            if !cfg.net.ip.is_empty() {
                let (ip, prefix) = split_cidr(&cfg.net.ip)?;
                net_info = Some((ip, prefix, cfg.net.gw.clone(), cfg.net.dns.clone()));
            }
        }
        "pool" => {
            let lease = crate::net::allocate(&ctx.cfg, &ctx.job_id, &ctx.job_dir)?;
            net = crate::vmm::Net::Tap {
                tap: lease.tap.clone(),
                mac: lease.mac.clone(),
            };
            net_info = Some((lease.ip, lease.prefix.into(), lease.gw, lease.dns));
        }
        "switch" => {
            // Per-job userspace switch, no kernel `ip=`: the agent sets the static
            // address on eth0 — a virtio-net device backed by the switch's socket. Spawn
            // the switch (with the egress allowlist) so it is listening before the VMM
            // dials it; then point the agent at it. The same shared LAN/egress core
            // `run --compose` uses.
            let (gateway, prefix, guest_ip) = crate::net::switch_addrs(&cfg.net.subnet)?;
            // Every service's guard lands directly in `use_guards` inside `plan_services`: a
            // git-defined/`build:` service's the moment its build promotes it, an `image:`
            // service's and a kernel image's (`kernel: {from}`) from their resolve.
            let mut windows = HashMap::new();
            let services = plan_services(
                ctx,
                gateway,
                prefix,
                &mut use_guards,
                &mut windows,
                &chunk_dirs,
            )?;
            // Replaces prepare's note whole: `plan_services` returns every service, the ones
            // prepare built included, and adds what only this process resolves (`image:`
            // services, `services:` refs, kernel images), so the next admission keeps them all.
            let booted: Vec<PathBuf> = std::iter::once(&media.rootfs)
                .chain(services.iter().map(|s| &s.ext4))
                .chain(services.iter().filter_map(|s| s.kernel_image.as_ref()))
                .filter_map(|p| p.parent())
                .map(Path::to_path_buf)
                .collect();
            crate::image::remember_bases(&ctx.images_dir(), &ctx.usage_key(), &booted);
            service_names = services.iter().map(|s| s.name.clone()).collect();
            // the switch binds each service's vsock socket at startup: the
            // runtime dirs must exist before it spawns.
            for svc in &services {
                std::fs::create_dir_all(ctx.job_dir.join(format!("svc-{}", svc.name)))
                    .with_context(|| format!("creating service dir for {}", svc.name))?;
            }
            let switch = spawn_switch(ctx, gateway, prefix, guest_ip, &services)?;
            helpers.switch_pid = Some(switch.id());
            helpers.children.push(switch);
            for svc in &services {
                let dir = ctx.job_dir.join(format!("svc-{}", svc.name));
                if let Some(provisioning) = windows.remove(&svc.name) {
                    // A new machine holds no disk locks, and the job its layers itself.
                    let crate::bundle::service::Booted {
                        child, firmware, ..
                    } = crate::bundle::service::boot(svc, &dir, cfg.net.net_port, gateway)
                        .with_context(|| format!("booting service {}", svc.name))?;
                    firmwares.push(firmware);
                    println!(
                        "virtkit: service {} booting its disk ({})",
                        svc.name, svc.ip
                    );
                    let pid = child.id();
                    helpers.children.push(child);
                    helpers
                        .captures
                        .services
                        .push(crate::guestcapture::Service {
                            name: svc.name.clone(),
                            pid,
                            cpus: svc.cpus.context("a service sized to nothing")?,
                            mem: svc.mem.clone().context("a service sized to nothing")?,
                            chunk_dirs: svc.chunk_dirs.clone(),
                        });
                    std::thread::spawn(move || {
                        let running = &mut || crate::spawn::pid_running(pid);
                        let (marker, body) = match provisioning.run(running) {
                            Ok(()) => (PROVISIONED, String::new()),
                            Err(e) => (PROVISION_FAILED, format!("{e:#}")),
                        };
                        // Whole or not at all: prepare reads it as it polls. A marker that
                        // cannot be written ends in prepare's timeout; say why here.
                        let path = provisioning.dir.join(marker);
                        if let Err(e) = vk_fs::write_atomic(&path, body.as_bytes(), 0o644) {
                            eprintln!(
                                "virtkit: service {}: recording its provisioning: {e:#}",
                                provisioning.name
                            );
                        }
                    });
                    continue;
                }
                let (child, aux) = crate::units::boot_unit(
                    svc,
                    &dir,
                    &kernel.path,
                    &agent.path,
                    cfg.net.net_port,
                    gateway,
                )
                .with_context(|| format!("booting service {}", svc.name))?;
                println!("virtkit: service {} booting ({})", svc.name, svc.ip);
                helpers.children.push(child);
                helpers.children.extend(aux);
            }
            let attach = crate::vmm::switch_attach(
                &ctx.vsock_sock(),
                cfg.net.net_port,
                &[guest_ip],
                prefix,
                gateway,
            );
            cmdline.push_str(&attach.cmdline);
            job_attach = Some(attach);
        }
        other => bail!("unsupported net.mode {other:?} (none|tap|pool|switch)"),
    }
    if let Some((ip, prefix, gw, dns)) = net_info {
        // Both flavours bring eth0 up from the kernel `ip=` autoconfig param
        // (CONFIG_IP_PNP) at boot — earlier and more reliable than configuring it
        // from a userspace init. Format:
        // <client>:<server>:<gw>:<netmask>:<host>:<device>:<autoconf>.
        // The agent writes resolv.conf from VIRTKIT_VM_DNS.
        cmdline.push_str(" net.ifnames=0 biosdevname=0");
        cmdline.push_str(&format!(
            " ip={ip}::{gw}:{}::eth0:off",
            prefix_to_netmask(prefix)
        ));
        if !dns.is_empty() {
            cmdline.push_str(&format!(" VIRTKIT_VM_DNS={dns}"));
        }
    }

    // RAM scratch mounts (e.g. CI /builds): the agent mounts these (VIRTKIT_TMPFS)
    // before handing off to the payload, in any mode.
    if !cfg.executor.guest.tmpfs.is_empty() {
        // lands on the kernel cmdline: a space or comma in an entry would split
        // or corrupt the VIRTKIT_TMPFS list the agent parses
        for entry in &cfg.executor.guest.tmpfs {
            if !entry.starts_with('/')
                || !entry.contains(':')
                || entry.contains(|c: char| c.is_whitespace() || c == ',')
            {
                bail!("invalid guest.tmpfs entry {entry:?} (want \"/path:size\")");
            }
        }
        cmdline.push_str(&format!(
            " VIRTKIT_TMPFS={}",
            cfg.executor.guest.tmpfs.join(",")
        ));
    }

    // SSH-agent forwarding ([executor.auth] ssh_agent): tell the guest agent to present
    // SSH_AUTH_SOCK and relay it over a vsock port to the host side (the forward from
    // ssh_agent_forward_command, started by the supervisor). A no-op if the runner has
    // no agent — warn so a misconfig is visible.
    if ssh_agent_forwarding(cfg) {
        cmdline.push_str(&format!(
            " VIRTKIT_SSH_AGENT_PORT={}",
            crate::run::SSH_AGENT_VSOCK_PORT
        ));
    } else if cfg.executor.auth.ssh_agent {
        eprintln!(
            "virtkit: [executor.auth] ssh_agent set but SSH_AUTH_SOCK is unset — not forwarding"
        );
    }

    // What the guest may ask of its host over its host command channel, served below.
    let host_forms = HostForms {
        exec: cfg.executor.guest_service_exec && !service_names.is_empty(),
        build: guest_build_offered(ctx),
    };
    let host_channel = host_forms.any();
    // Without it the job still runs, as below.
    if host_forms.build
        && let Err(e) = helpers.captures.listen(&ctx.job_dir)
    {
        eprintln!("virtkit: warning: the job's services cannot be captured: {e:#}");
    }
    if host_channel {
        cmdline.push_str(&format!(
            " VIRTKIT_HOST_EXEC_PORT={}",
            crate::run::HOST_EXEC_PORT
        ));
    }
    if host_forms.exec {
        cmdline.push_str(&format!(" {}=1", vk_core::service_exec::CMDLINE_KEY));
    }
    if host_forms.build {
        cmdline.push_str(&format!(" {}=1", vk_core::guest_build::CMDLINE_KEY));
    }
    // A job told its pipeline space runs `vk-agent cp` and the like, host command channel or not.
    if crate::node::jobs::vars::tells_artifact_space(cfg, ctx.job_registry.as_ref()) {
        cmdline.push_str(&format!(" {}=1", vk_core::pipeline_artifacts::CMDLINE_KEY));
    }

    // The runner's cmdline_extra wins for kernel parameters that take the last value.
    cmdline.push_str(&job_cmdline_tail(cfg, &kernel_args));
    crate::fullvm::check_kernel_cmdline_len(&cmdline).context("the job VM")?;

    // The overlay is deleted with the job, so it offers the guest no FLUSH: each fsync a
    // package manager or build tool issues per file would otherwise be a host fsync plus
    // qcow2 metadata writeback, for data nobody keeps.
    let disks = vec![crate::vmm::Disk::overlay(overlay.clone()).ephemeral()];

    // vsock ports the guest uses: the exec channel always, plus the switch bridge in
    // `switch` net mode (guest egress over the userspace switch) and the ssh-agent
    // bridge when agent forwarding is on. Tap/pool networking uses a virtio-net device,
    // not vsock.
    let mut vsock_ports = vec![crate::vmm::VsockPort::exec(
        &ctx.vsock_sock(),
        cfg.executor.vm.vsock_port,
    )];
    let nics = job_attach.map(|attach| attach.nics).unwrap_or_default();
    if ssh_agent_forwarding(cfg) {
        vsock_ports.push(crate::vmm::VsockPort::bridge(
            &ctx.vsock_sock(),
            crate::run::SSH_AGENT_VSOCK_PORT,
        ));
    }
    if host_channel {
        vsock_ports.push(crate::vmm::VsockPort::bridge(
            &ctx.vsock_sock(),
            crate::run::HOST_EXEC_PORT,
        ));
    }

    let identity = crate::units::system_identity(primary_smbios.as_ref())?;
    let spec = crate::vmm::VmSpec {
        kernel: kernel.path.clone(),
        cmdline,
        disks,
        initramfs,
        shares,
        vsock_ports,
        cpus,
        mem: mem.clone(),
        net,
        nics,
        balloon: cfg.executor.vm.balloon,
        balloon_sizing: false,
        serial_log: ctx.console_log(),
        // an image (stock) kernel keeps serial via the VIRTKIT_KERNEL=image cmdline token;
        // the executor has no BYO-kernel flag, so nothing forces it otherwise.
        console_serial: false,
        pmu: false,
        // `[executor.vm] nested`, the runner's grant (checked against the host in prepare), ORed
        // with the compose primary's own marker exactly as `vk run` does it. The grant is
        // what let that marker past `refuse_job_nesting`, so today the OR only ever agrees
        // with the grant — it is here so the two paths cannot drift apart.
        nested: crate::run::effective_nested(cfg.executor.vm.nested, primary_nested),
        pass_fds: Vec::new(),
        chunk_dirs: Default::default(),
        chunk_fds: Vec::new(),
        // The CI job runs in its own process (no `--vm-name`), so the default template
        // applies: `vk:<hostname>`.
        proc_name: crate::vmm::resolve_proc_name(&cfg.executor.vm.hostname),
        // A CI job VM ends on a guest reset rather than rebooting in place.
        reboot: false,
        numa: placement,
        guest_agent: None,
        rng: true,
        hyperv: false,
        vm_generation_id: None,
        system_uuid: identity.uuid,
        system_serial: identity.serial,
        uefi_vars: None,
        tpm_state: None,
        usb: Vec::new(),
        serial_input: None,
        control: crate::vmm::vm_control_socket(&ctx.job_dir),
        restore_from: None,
        boot_disk: None,
        bios: false,
        bios_cdroms: Vec::new(),
        bios_cdroms_kept: false,
        bios_nt5: false,
        display: None,
        cdroms: Vec::new(),
    };
    // passive listeners the guest dials once up: safe (and simplest) to start before
    // the VMM, and intentionally not bind-waited — they bind long before the guest
    // boots far enough to dial them. Both are plain `vk forward` children.
    if let Some(fwd) = ssh_agent_forward_command(ctx)? {
        helpers.children.push(
            spawn_tied_logged(fwd, &ctx.ssh_agent_forward_log())
                .context("spawning the ssh-agent forward")?,
        );
    }
    // Without it the job still runs: its `vk-agent exec --service` then finds no one serving
    // the channel.
    if host_channel {
        match spawn_service_exec_serve(ctx, &agent.path, host_forms) {
            Ok(child) => helpers.children.push(child),
            Err(e) => {
                eprintln!("virtkit: warning: the job's host command channel is off: {e:#}")
            }
        }
    }
    let vmm = crate::vmm::selected();
    // The one VMM spawn shared with `vk run`/`vk build`: it clears CLOEXEC on the
    // embedded-kernel (and any pass-fd) so those fds survive the exec into the VMM
    // subprocess — open-coding a plain spawn here silently dropped them.
    let mut vmm_child = crate::run::spawn_vmm(&*vmm, &spec, crate::prio::Prio::Normal)
        .with_context(|| format!("spawning the {} VMM", vmm.name()))?;

    // Own the job until told to stop (SIGTERM: cleanup or a stale-state sweep) or
    // the guest dies on its own. Tied children die with this process either way;
    // the explicit kills below just make teardown prompt instead of lazy.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("installing the SIGTERM handler")?;
    let in_job = crate::guestcapture::InJob::new(ctx);
    loop {
        tokio::select! {
            _ = term.recv() => {
                helpers.captures.give_up();
                graceful_vmm_stop(ctx, &mut vmm_child);
                drop(helpers);
                return Ok(());
            }
            _ = tokio::time::sleep(Duration::from_millis(500)) => {
                if let Some(status) = vmm_child.try_wait()? {
                    drop(helpers);
                    bail!("{} exited ({status})", vmm.name());
                }
                // any owned helper dying (the switch, a service VM, a forward) leaves a
                // broken job: fail loudly rather than limp.
                for c in &mut helpers.children {
                    if let Some(status) = c.try_wait()? {
                        helpers.captures.give_up();
                        graceful_vmm_stop(ctx, &mut vmm_child);
                        drop(helpers);
                        bail!("a supervised helper exited ({status}) — job torn down");
                    }
                }
                // After that scan: a service it takes to capture was running, and is no helper
                // any more.
                helpers.captures.step(&ctx.job_dir, &mut helpers.children, &in_job);
            }
        }
    }
}

/// A job's helper processes: its switch, service VMs and forwards.
#[derive(Default)]
struct Helpers {
    children: Vec<std::process::Child>,
    /// Set only for `net.mode = "switch"`.
    switch_pid: Option<u32>,
    /// The installed systems among the services, and the one `vk-agent snapshot` is capturing.
    captures: crate::guestcapture::Captures,
}

/// After the primary stops, cut power to service VMs and idle helpers. Their disks expire
/// with the job. Let the switch drain the VMs' uploads last ([`crate::run::stop_switch`]).
impl Drop for Helpers {
    fn drop(&mut self) {
        let (switch, mut others): (Vec<_>, Vec<_>) = std::mem::take(&mut self.children)
            .into_iter()
            .partition(|c| Some(c.id()) == self.switch_pid);
        self.captures.end();
        crate::shutdown::cut_power_all(&mut others);
        for switch in switch {
            crate::run::stop_switch(switch);
        }
    }
}

/// SSH-agent forwarding is on when `[executor.auth] ssh_agent` is set AND the runner actually has an
/// agent (`$SSH_AUTH_SOCK`). The guest side is driven by the cmdline var; the host side is
/// the forward started below.
fn ssh_agent_forwarding(cfg: &crate::config::Config) -> bool {
    cfg.executor.auth.ssh_agent && std::env::var_os("SSH_AUTH_SOCK").is_some()
}

/// Host side of the SSH-agent forward ([executor.auth] ssh_agent): the guest dials vsock
/// port SSH_AGENT_VSOCK_PORT, surfaced by the VMM as `<vsock.sock>_<port>`; a
/// `vk forward` binds it and splices to the runner's `$SSH_AUTH_SOCK`. Only agent
/// protocol bytes cross — the keys never enter the guest. `None` when forwarding
/// is off. A passive listener: started before the guest, no readiness to wait for.
fn ssh_agent_forward_command(ctx: &JobCtx) -> Result<Option<Command>> {
    if !ssh_agent_forwarding(&ctx.cfg) {
        return Ok(None);
    }
    let host_sock = std::env::var_os("SSH_AUTH_SOCK").expect("checked by ssh_agent_forwarding");
    let mut listen = ctx.vsock_sock().into_os_string();
    listen.push(format!("_{}", crate::run::SSH_AGENT_VSOCK_PORT));

    let mut fwd = Command::new(crate::spawn::self_exe());
    fwd.arg("forward")
        .arg("--listen")
        .arg(&listen)
        .arg("--to")
        .arg(&host_sock)
        .arg("--max-conns")
        .arg(crate::run::SSH_AGENT_MAX_CONNS.to_string());
    Ok(Some(fwd))
}

/// Serve the job VM's host command channel — the `/run/vk/host.sock` its `vk-agent exec
/// --service` dials — for the forms it allows ([`spawn_service_exec_serve_at`]).
fn spawn_service_exec_serve(
    ctx: &JobCtx,
    agent: &Path,
    forms: HostForms,
) -> Result<std::process::Child> {
    // The build form loads the config the job runs with; exec needs none.
    let config = ctx.cfg.source.as_deref().filter(|_| forms.build);
    spawn_service_exec_serve_at(&ctx.vsock_sock(), &ctx.job_dir, agent, forms, config)
}

/// Whether the job's guest may ask for `vk-agent build` and `snapshot`: the node offers them
/// ([`crate::config::Config::guest_build`]) with a remote `[registry]` to publish to, and the
/// job's start names a pipeline namespace, with a registry token to publish there.
fn guest_build_offered(ctx: &JobCtx) -> bool {
    ctx.cfg.guest_build()
        && ctx
            .cfg
            .registry
            .as_ref()
            .and_then(|rg| rg.base_url())
            .is_some()
        && ctx
            .job_registry
            .as_ref()
            .is_some_and(|j| j.pipeline_prefix.is_some() && !j.token.is_empty())
}

/// The command a VM's `vk-agent exec --service` may run on the host: `vk exec --service`,
/// with the host's `vk exec` flags that apply to a service.
#[derive(clap::Parser, Debug)]
#[command(
    name = "vk-agent",
    bin_name = "vk-agent",
    about = "the `vk exec --service` request a VM's `vk-agent exec --service` sends"
)]
struct ServiceExecCli {
    #[command(subcommand)]
    cmd: ServiceExecCmd,
}

#[derive(clap::Subcommand, Debug)]
enum ServiceExecCmd {
    /// Run a command in one of this VM's compose services
    Exec {
        /// The service, as the compose file names it
        #[arg(long)]
        service: String,
        /// Background mode: no stdio, do not wait for the command to exit
        #[arg(short, long, conflicts_with = "tty")]
        background: bool,
        /// Start the command with an empty environment
        #[arg(long)]
        clear_env: bool,
        /// Allocate a pty: stdin and stdout must be a terminal
        #[arg(short = 't', long)]
        tty: bool,
        /// Run as this user of the service
        #[arg(long)]
        user: Option<String>,
        /// Working directory in the service
        #[arg(long)]
        dir: Option<String>,
        /// Add an environment variable, KEY=value (repeatable)
        #[arg(long, value_name = "KEY=VALUE")]
        env: Vec<String>,
        /// The command and its arguments, after `--`
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
}

/// What a VM's `vk-agent exec --service` asked to run in a service ([`service_request`]).
#[derive(Debug)]
struct ServiceRequest {
    addr: vk_core::addr::SocketAddr,
    background: bool,
    clear_env: bool,
    env: Vec<String>,
    workdir: Option<String>,
    tty: bool,
    user: Option<String>,
    program: String,
    args: Vec<String>,
}

/// `vk service-exec <dir> --allow <forms> [--config <file>] -- vk …`: what a VM's agent asked,
/// run when `forms` allow it and it is an exec into one of the `svc-<name>` services under
/// `dir` (a CI job's dir, a compose run's), or a `vk-agent build` or `snapshot` of the CI job
/// in `dir` with the config at `config`; refused with exit 2 otherwise.
pub async fn service_exec(
    dir: &Path,
    forms: HostForms,
    config: Option<&Path>,
    argv: &[String],
) -> std::process::ExitCode {
    let req = match host_request(dir, forms, argv) {
        Ok(HostRequest::Exec(req)) => req,
        Ok(HostRequest::Capture(req)) => {
            let (dir, config) = (dir.to_path_buf(), config.map(Path::to_path_buf));
            return tokio::task::spawn_blocking(move || {
                crate::guestcapture::serve(&dir, config.as_deref(), &req)
            })
            .await
            .unwrap_or(std::process::ExitCode::FAILURE);
        }
        Ok(HostRequest::Build(req)) => {
            let (dir, config) = (dir.to_path_buf(), config.map(Path::to_path_buf));
            return tokio::task::spawn_blocking(move || {
                crate::guestbuild::serve(&dir, config.as_deref(), req)
            })
            .await
            .unwrap_or(std::process::ExitCode::FAILURE);
        }
        Err(code) => return code,
    };
    match crate::exec::run(
        req.addr,
        req.background,
        req.clear_env,
        req.env,
        req.workdir,
        req.tty,
        req.user,
        req.program,
        req.args,
        vk_core::exec::client::Stdin::Forward,
    )
    .await
    {
        Ok(result) => crate::exec::exit(result),
        // As the host's `vk exec` fails.
        Err(e) => {
            eprintln!("vk: {e:#}");
            std::process::ExitCode::from(1)
        }
    }
}

/// What a VM's agent asked of its host ([`host_request`]).
#[derive(Debug)]
enum HostRequest {
    Exec(ServiceRequest),
    Build(crate::guestbuild::BuildRequest),
    Capture(crate::guestcapture::CaptureRequest),
}

/// [`service_exec`]'s decision: the request when `forms` allow it and `argv` is the guest
/// agent's `vk exec --service` into a service under `dir`, its `vk build` or its `vk snapshot`,
/// else the exit status, the reason already on stderr.
fn host_request(
    dir: &Path,
    forms: HostForms,
    argv: &[String],
) -> Result<HostRequest, std::process::ExitCode> {
    // `vk build …` is a `vk-agent build`, `vk snapshot …` a `vk-agent snapshot`, both publishing
    // in the job's pipeline; anything else is taken for an exec request.
    let words: Vec<&str> = argv.iter().take(2).map(String::as_str).collect();
    match words[..] {
        ["vk", verb @ ("build" | "snapshot")] if !forms.build => {
            eprintln!("vk: this VM's host does not allow `vk-agent {verb}`");
            Err(std::process::ExitCode::from(2))
        }
        ["vk", "build"] => crate::guestbuild::request(argv).map(HostRequest::Build),
        ["vk", "snapshot"] => crate::guestcapture::request(argv).map(HostRequest::Capture),
        _ => service_request(dir, forms, argv).map(HostRequest::Exec),
    }
}

/// [`host_request`]'s decision on an exec: the request when `forms` allow exec and `argv` is
/// the guest agent's `vk exec --service` into a service under `dir`, else the exit status, the
/// reason already on stderr.
fn service_request(
    dir: &Path,
    forms: HostForms,
    argv: &[String],
) -> Result<ServiceRequest, std::process::ExitCode> {
    use clap::Parser;
    let refuse = |why: String| {
        eprintln!("vk: {why}");
        std::process::ExitCode::from(2)
    };
    if !forms.exec {
        return Err(refuse(
            "this VM's host does not allow `vk-agent exec --service`".to_string(),
        ));
    }
    // A service exec request names `vk` first; anything else is not one.
    if argv.first().map(String::as_str) != Some("vk") {
        return Err(refuse(
            "this VM runs only `vk exec --service NAME -- CMD` on its host, \
             `vk-agent exec --service NAME -- CMD` in the VM"
                .to_string(),
        ));
    }
    let parsed = match ServiceExecCli::try_parse_from(argv) {
        Ok(p) => p,
        Err(e) => {
            // Usage or help text, for the guest's stderr; the exit status says the rest.
            let _ = e.print();
            return Err(std::process::ExitCode::from(
                u8::try_from(e.exit_code()).unwrap_or(2),
            ));
        }
    };
    let ServiceExecCmd::Exec {
        service,
        background,
        clear_env,
        tty,
        user,
        dir: workdir,
        env,
        cmd,
    } = parsed.cmd;
    let valid = crate::vms::is_service_name(&service);
    let svc_dir = dir.join(format!("svc-{service}"));
    // The service's own directory, not a link to some other one.
    let is_dir = std::fs::symlink_metadata(&svc_dir).is_ok_and(|m| m.is_dir());
    if !valid || !is_dir {
        let mut known: Vec<String> = std::fs::read_dir(dir)
            .map(|d| {
                d.flatten()
                    .filter_map(|e| {
                        e.file_name()
                            .to_str()
                            .and_then(|n| n.strip_prefix("svc-"))
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();
        known.sort();
        return Err(refuse(format!(
            "no service {service:?} here; the services: {}",
            if known.is_empty() {
                "none".to_string()
            } else {
                known.join(", ")
            }
        )));
    }
    let mut cmd = cmd.into_iter();
    let Some(program) = cmd.next() else {
        return Err(refuse("no command to run".to_string()));
    };
    // The socket the service's VMM listens on, not a link to another VM's.
    let vsock = svc_dir.join("vsock.sock");
    let dialed = vk_core::net::hybrid_socket(&vsock, crate::units::VSOCK_PORT);
    if !std::fs::symlink_metadata(&dialed)
        .is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()))
    {
        return Err(refuse(format!("service {service:?} is not running")));
    }
    Ok(ServiceRequest {
        addr: crate::vmm::exec_addr(&vsock, crate::units::VSOCK_PORT),
        background,
        clear_env,
        env,
        workdir,
        tty,
        user,
        program,
        args: cmd.collect(),
    })
}

/// Probe the booted guest for bash and record the result for the run stage (a
/// separate process): the configured run_command (bash) serves most images, but a
/// bash-less OCI guest (alpine, distroless) needs the POSIX-sh fallback. Probing
/// the actual guest replaces the old medium-based guess (cpio => sh), which broke
/// bash-less images once generic bundles became ext4 disks. Best-effort: an
/// unreadable marker falls back to the configured command.
async fn probe_guest_shell(ctx: &JobCtx, addr: &vk_core::addr::SocketAddr) {
    let has_bash = matches!(
        crate::guestexec::exec_script(
            addr,
            &["sh".to_string()],
            b"command -v bash >/dev/null 2>&1".to_vec(),
            None,
            &crate::guestexec::OutputSink::Inherit,
            None,
        )
        .await,
        Ok(res) if res.code == Some(0)
    );
    let _ = std::fs::write(
        ctx.job_dir.join("guest.shell"),
        if has_bash { "configured" } else { "sh" },
    );
}

/// Warn in the job trace when gitlab-runner is missing, with the guest's reason about the
/// CI tools share (`[executor] tools_dir`). Without it, helper steps transfer no artifacts,
/// caches or dotenv reports and the job still passes, so the warning explains the loss.
/// The guest decides because only it knows whether the image provides gitlab-runner.
/// Best-effort: an agent that cannot answer delays prepare by at most 5 s, never failing
/// the job. A job a hub placed is not asked: the node transfers its artifacts and caches.
async fn report_tools_share(ctx: &JobCtx, addr: &vk_core::addr::SocketAddr) {
    if ctx.cfg.executor.tools_dir.is_none() || ctx.hub_placed {
        return;
    }
    let (out, sink) = crate::guestexec::stdout_capture();
    let asked = tokio::time::timeout(
        Duration::from_secs(5),
        crate::guestexec::exec_script(
            addr,
            &[crate::run::GUEST_AGENT.to_string(), "tools".to_string()],
            Vec::new(),
            None,
            &sink,
            None,
        ),
    )
    .await;
    if !matches!(asked, Ok(Ok(r)) if r.code == Some(0)) {
        return;
    }
    let Ok(out) = out.lock() else {
        return;
    };
    if crate::guestexec::capture_overran(&out) {
        return;
    }
    if let Some(warning) = tools_warning(ctx, &out) {
        eprintln!("{warning}");
    }
}

/// The job trace's warning for what the guest said, `out`, about its tools share: `None`
/// when the job has a gitlab-runner or needs none.
fn tools_warning(ctx: &JobCtx, out: &[u8]) -> Option<String> {
    let dir = ctx.cfg.executor.tools_dir.as_ref()?;
    if ctx.hub_placed {
        return None;
    }
    let why = tools_problem(out)?;
    // The tree this job booted with, not what a link repointed since names now.
    let shown = match std::fs::read(ctx.tools_root_file()) {
        Ok(root) if !root.is_empty() && root != dir.as_os_str().as_bytes() => format!(
            "{} -> {}",
            dir.display(),
            Path::new(std::ffi::OsStr::from_bytes(&root)).display()
        ),
        _ => dir.display().to_string(),
    };
    Some(format!(
        "virtkit: warning: this job has no gitlab-runner, so artifacts, caches and dotenv \
         reports will not be transferred ([executor] tools_dir {shown}: {why})"
    ))
}

/// Kernel arguments for the CI tools mount. Hub jobs need no gitlab-runner because the
/// node transfers their artifacts and caches.
fn tools_cmdline(ctx: &JobCtx) -> &'static str {
    if ctx.hub_placed {
        " VIRTKIT_TOOLS=vktools:/run/virtkit-tools VIRTKIT_NO_RUNNER=1"
    } else {
        " VIRTKIT_TOOLS=vktools:/run/virtkit-tools"
    }
}

/// Format the guest-written `vk-agent tools` diagnostic as one job-trace line. Replace
/// control characters to prevent forged lines and cap the length. `None` means no report.
fn tools_problem(out: &[u8]) -> Option<String> {
    let line = std::str::from_utf8(out).ok()?.lines().next()?.trim();
    if line.is_empty() {
        return None;
    }
    Some(
        line.chars()
            .take(200)
            .map(|c| if c.is_control() { '\u{fffd}' } else { c })
            .collect(),
    )
}

/// Where a CI service's image comes from — the choice [`plan_services`] makes.
#[derive(Debug, PartialEq, Eq)]
enum ServiceMedia<'a> {
    Git(&'a str),
    Build,
    Image(&'a str),
    /// a bundle, which a CI job does not boot
    Bundle,
}

/// [`ServiceMedia`] for one unit's source. Split out so the choice itself is testable:
/// provisioning a service needs a job context, a checkout and a real build, but which of the
/// three a unit takes is a function of its source alone.
fn service_media(source: &crate::compose::Source) -> ServiceMedia<'_> {
    match source {
        crate::compose::Source::Image(image) => match image.strip_prefix("dockerfile:") {
            Some(spec) => ServiceMedia::Git(spec),
            None => ServiceMedia::Image(image),
        },
        crate::compose::Source::Build { .. } => ServiceMedia::Build,
        crate::compose::Source::Bundle { .. } => ServiceMedia::Bundle,
    }
}

/// Map the job's services onto provisioned units, assigning static addresses from the top of
/// the job subnet and CIDs from the service range, and merging each unit's boot config. The
/// services come from a `compose:<file>#<primary>` fleet (every enabled unit but the primary)
/// or, otherwise, from the GitLab `services:` list (`CI_JOB_SERVICES`). A `dockerfile:` service
/// (or a compose `build:` unit) is git-defined — built from the host checkout into the shared
/// build tier; a service captured in the pipeline boots its own disk ([`capture_bundle`]); any
/// other name resolves through the shared digest-keyed cache the job's own image uses (a job
/// image and a service naming the same ref share one cache entry).
fn plan_services(
    ctx: &JobCtx,
    gateway: Ipv4Addr,
    prefix: u8,
    guards: &mut Vec<crate::cachelock::Guard>,
    windows: &mut HashMap<String, crate::bundle::service::Provisioning>,
    chunk_dirs: &ChunkDirs,
) -> Result<Vec<crate::units::Provisioned>> {
    let units = job_service_units(ctx)?;
    let mut out = Vec::new();
    // Addresses for the NICs after eth0, from the static region past the service slots — one
    // allocator for the job's whole LAN, so no two services are handed the same address. The
    // job VM itself stays on one NIC: the executor has no axis to ask for more.
    let mut extra = crate::units::ExtraNics::after_slots(units.len() as u32);
    let reclaim = vm_reclaim(&ctx.cfg)?;
    let dax = vm_dax(&ctx.cfg)?;
    for (slot, mut unit) in units.into_iter().enumerate() {
        refuse_job_tap(&unit)?;
        // A compose service's declared sizing obeys the same host ceilings as the job's own.
        clamp_service_size(&ctx.cfg, &mut unit)?;
        // A service without an x-virtkit.reclaim of its own trims like the job guest does.
        let system = installed(ctx, &unit)?;
        unit.reclaim = service_reclaim(unit.reclaim, reclaim, system.is_some());
        // Likewise for its shares' DAX window.
        unit.dax = unit.dax.or(dax);
        refuse_job_usb(&unit.name, &unit.usb)?;
        let extra_ips = extra.take(gateway, prefix, unit.nics.saturating_sub(1))?;
        // The three media paths resolve the image differently but site the unit identically.
        let siting = |slot: usize, extra_ips: Vec<Ipv4Addr>| crate::units::Siting {
            gateway,
            prefix,
            slot: slot as u32,
            extra_ips,
        };
        if let Some(system) = system {
            let (bundle, held) = installed_bundle(ctx, &unit, &system, chunk_dirs)?;
            // Held for the job's life: its machine's overlays stand on these layers.
            guards.extend(held.guards);
            let manifest = crate::uefi::Bundle::open(&bundle)?.manifest;
            refuse_job_usb(&unit.name, &manifest.usb)?;
            size_windows_service(
                &ctx.cfg,
                &mut unit,
                manifest.cpus,
                manifest.mem,
                system.linux(),
            )?;
            let config = crate::compose::merged_config(&Default::default(), &unit);
            let mut prov =
                crate::units::provisioned(&unit, bundle, config, siting(slot, extra_ips), None)?;
            prov.chunk_dirs = held.chunk_dirs;
            let dir = ctx.job_dir.join(format!("svc-{}", unit.name));
            windows.insert(
                unit.name.clone(),
                crate::bundle::service::Provisioning::of(&prov, &unit, &dir, gateway)?,
            );
            out.push(prov);
            continue;
        }
        // A kernel image is pulled under the job's registry rules, as the service's own
        // `image:` is, and held for the job's life like it.
        let (kernel_image, kernel_guard) =
            crate::units::kernel_image(&unit.kernel, |image| ctx.resolve_image(image))
                .with_context(|| format!("service {}", unit.name))?
                .unzip();
        guards.extend(kernel_guard.flatten());
        let prov = match service_media(&unit.source) {
            ServiceMedia::Bundle => return Err(windows_service_refused(&unit)),
            ServiceMedia::Git(spec) => {
                let (ext4, config, guard) = build_git_image(ctx, spec, Some(&unit.name))
                    .with_context(|| format!("service {}", unit.name))?;
                guards.push(guard);
                let merged = crate::compose::merged_config(&config, &unit);
                crate::units::provisioned(
                    &unit,
                    ext4,
                    merged,
                    siting(slot, extra_ips),
                    kernel_image,
                )?
            }
            // Ask the build where it put the image, as the primary does (`resolve_media` ->
            // `compose_unit_media`), rather than predicting the address: normally a fingerprint
            // hit on what prepare's warm pass built moments ago, and on a miss a rebuild inside
            // prepare's readiness budget. Predicting would assume this process reaches the
            // stage key prepare's build used, and that key is not a function of the sources
            // alone (`build::tests::a_base_digest_that_does_not_resolve_changes_the_stage_key`).
            // The build also reports the image's own config, already merged with the unit's
            // compose overrides, which an address cannot carry — hence no `merged_config` here.
            ServiceMedia::Build => {
                let (ext4, config, guard) = build_compose_unit(ctx, &unit)
                    .with_context(|| format!("service {}", unit.name))?;
                guards.push(guard);
                crate::units::provisioned(
                    &unit,
                    ext4,
                    config,
                    siting(slot, extra_ips),
                    kernel_image,
                )?
            }
            ServiceMedia::Image(image) => {
                let crate::image::ResolvedImage::Disk {
                    rootfs,
                    config,
                    guard,
                } = resolve_service_image(ctx, image)
                    .with_context(|| format!("service {}", unit.name))?;
                guards.extend(guard);
                let config = crate::compose::merged_config(&config.unwrap_or_default(), &unit);
                crate::units::provisioned(
                    &unit,
                    rootfs,
                    config,
                    siting(slot, extra_ips),
                    kernel_image,
                )?
            }
        };
        out.push(prov);
    }
    Ok(out)
}

/// The alias GitLab's docker executor gives the job container on a per-build network.
const JOB_ALIAS: &str = "build";

/// What the guest's registry proxy lends a job's VM.
#[derive(Debug, PartialEq, Eq)]
enum GuestProxy<'a> {
    /// No proxy.
    None,
    /// The node's own `[registry]` credential (`proxy_guests`).
    Node,
    /// The job's token and areas, or nothing at all when it has none
    /// (`guest_credential = "job"`, and `"job-or-node"` for a job a hub placed).
    Job(Option<&'a vk_hub_proto::dispatch::JobRegistry>),
    /// The token the hub gives the node for its runner's guests, or nothing at all while it
    /// holds none (`guest_credential = "job-or-node"`, for a job no hub placed).
    Guests,
}

/// The proxy a job given `job` registry access, placed by a hub if `hub_placed`, gets under
/// the node's `rg`. Under `"job"` and `"job-or-node"` the node's credential is never lent,
/// whatever `proxy_guests` says, and a local store gets none; a placed job gets its own token
/// only, never the guests', which go to the jobs of the node's own runner.
fn guest_proxy<'a>(
    rg: Option<&crate::config::Registry>,
    job: Option<&'a vk_hub_proto::dispatch::JobRegistry>,
    hub_placed: bool,
) -> GuestProxy<'a> {
    match rg {
        Some(rg) if rg.guest_credential != GuestCredential::Node => {
            match (rg.lends_job_token(), rg.guest_credential, hub_placed) {
                (false, _, _) => GuestProxy::None,
                (true, GuestCredential::JobOrNode, false) => GuestProxy::Guests,
                (true, _, _) => GuestProxy::Job(job),
            }
        }
        Some(rg) if rg.proxy_guests => GuestProxy::Node,
        _ => GuestProxy::None,
    }
}

/// The per-job userspace switch (net.mode = "switch"): a tied supervisor child
/// on the guest's vsock-bridge socket (`<vsock.sock>_<net_port>`) plus each
/// service's, with the `[egress]` allowlist, the service aliases and the job's
/// names in the gateway resolver. Returns once every socket is bound.
fn spawn_switch(
    ctx: &JobCtx,
    gateway: Ipv4Addr,
    prefix: u8,
    guest_ip: Ipv4Addr,
    services: &[crate::units::Provisioned],
) -> Result<std::process::Child> {
    let cfg = &ctx.cfg;
    // Bind every socket to its assigned address and VM id. The job uses 0, services use their
    // position, and all NICs of a service share its id so its addresses work on any port.
    const JOB_VM: u32 = 0;
    let mut listen = vec![(ctx.net_vsock_sock(cfg.net.net_port), guest_ip, JOB_VM)];
    let mut hosts = Vec::new();
    // Reserve the job VM's eth0 by its attach-assigned MAC so image-init DHCP receives the
    // job-assigned address, not a pool lease. Services follow the same rule below.
    let mut reservations = vec![(crate::units::mac_for_ip(guest_ip), guest_ip.to_string())];
    for (i, svc) in services.iter().enumerate() {
        let vm = JOB_VM + 1 + i as u32;
        let svc_dir = ctx.job_dir.join(format!("svc-{}", svc.name));
        listen.push((
            svc_dir.join(format!("vsock.sock_{}", cfg.net.net_port)),
            svc.addr,
            vm,
        ));
        let ip = svc.ip.split('/').next().unwrap_or_default();
        hosts.push((svc.hostname.clone(), ip.to_string()));
        if let Ok(ip4) = ip.parse::<Ipv4Addr>() {
            reservations.push((crate::units::mac_for_ip(ip4), ip.to_string()));
        }
        // Each NIC after eth0 is its own port on the switch: its own socket (net_port + the
        // interface index, matching the bridge ports `boot_unit` gives the guest), bound to
        // its own address, with the same per-MAC reservation. The resolver still names only
        // eth0 — a service name is one address.
        for (i, extra) in svc.extra_ips.iter().enumerate() {
            let port = cfg.net.net_port + i as u32 + 1;
            listen.push((svc_dir.join(format!("vsock.sock_{port}")), *extra, vm));
            reservations.push((crate::units::mac_for_ip(*extra), extra.to_string()));
        }
    }
    // The job VM, dialed by the services as they dial each other: by its hostname and as
    // `JOB_ALIAS`.
    let job = [cfg.executor.vm.hostname.as_str(), JOB_ALIAS];
    let job_hosts = crate::units::unclaimed_hosts(&job, &hosts, guest_ip);
    hosts.extend(job_hosts);
    // Opt-in credential proxy: expose the runner's `[registry]` to the job at
    // `registry.vk`, injecting its credentials, so the job stays credential-free. The
    // switch redirects the sentinel (an unroutable class-E address) to the host-local
    // proxy; see regproxy.rs / switch.rs.
    // Under `guest_credential = "job"` the proxy lends the token the hub minted for this job
    // instead, and runs for every job: one without a token gets a proxy that refuses all.
    // `"job-or-node"` lends a job no hub placed the token the hub gave the node for its guests.
    let proxy_cfg = match (
        guest_proxy(
            cfg.registry.as_ref(),
            ctx.job_registry.as_ref(),
            ctx.hub_placed,
        ),
        &cfg.registry,
    ) {
        (GuestProxy::Job(job), Some(rg)) => {
            let space = job.is_some_and(|r| crate::node::jobs::vars::artifact_space(r).is_some());
            let proxy = crate::regproxy::ProxyCfg::for_job(rg, job.map(|r| r.token.as_str()))?
                .with_areas(job.map_or(&[], |r| r.areas.as_slice()))
                .with_space(space);
            // The space is in the hub's artifact registry, which need not be the node's.
            Some(match job.and_then(|r| r.artifacts.as_ref()) {
                Some(a) if space => {
                    proxy.with_artifact_registry(&a.origin, a.ca_pem.as_deref(), &a.token)?
                }
                _ => proxy,
            })
        }
        (GuestProxy::Guests, Some(rg)) => Some(crate::regproxy::ProxyCfg::for_guests(rg)?),
        (GuestProxy::Node, Some(rg)) => Some(crate::regproxy::ProxyCfg::from_registry(rg)?),
        _ => None,
    };
    let registry_proxy = match proxy_cfg {
        Some(proxy_cfg) => {
            const SENTINEL: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 1);
            let socket = crate::regproxy::spawn_blocking(proxy_cfg)
                .context("starting the job registry proxy")?;
            hosts.push((
                crate::regproxy::GUEST_HOST.to_string(),
                SENTINEL.to_string(),
            ));
            Some((SENTINEL, socket))
        }
        None => None,
    };
    let (allow_ip, allow_name, restrict) = switch_lists(run_job_filter(cfg, ctx)?);
    let per_source = service_per_source(services)?;
    let vm_names = services
        .iter()
        .flat_map(|svc| {
            std::iter::once(svc.addr)
                .chain(svc.extra_ips.iter().copied())
                .map(|addr| (addr, svc.name.clone()))
        })
        .collect();
    crate::switch::spawn(&crate::switch::Spawn {
        // A CI job's allowlist is the job's, fixed for its run.
        egress_file: None,
        listen,
        gateway,
        prefix,
        hosts,
        reservations,
        // A CI job's guests reach the switch through eth0, never beside a tap.
        unrouted: Vec::new(),
        allow_ip,
        allow_name,
        restrict,
        dry_run: ctx.egress_run_dry_run(),
        per_source,
        cap: Some(egress_cap(
            cfg.egress.allow_ip.as_deref(),
            cfg.egress.allow_name.as_deref(),
        )),
        // The run phase: no Dockerfile declares its egress.
        declared: None,
        vm_names,
        hub: hub_layer(ctx, EgressPhase::Run)?,
        // A placed job's switch records within a bound, for its report: its guests choose how
        // much. The trace's lines and summaries read what is recorded.
        record_limit: ctx
            .egress_record
            .as_ref()
            .map(|_| crate::egress_report::RECORD_LIMIT),
        registry_proxy,
        log: ctx.switch_log(),
        denied_log: Some(ctx.egress_denied_log()),
        // Not gated on audit mode: the names a job resolves are what its allowlist is
        // written from, and a host that only records them once someone turns auditing on has
        // them for the run after the question was asked. The audit *summary* stays opt-in.
        audit_log: Some(ctx.egress_audit_log()),
        bytes_log: Some(ctx.net_bytes_log()),
        // A CI job's own switch: the runner has nothing else to stay responsive for.
        prio: crate::prio::Prio::Normal,
    })
    .context("spawning the per-job switch")
}

/// A phase's cap as the switch takes it: unrestricted when neither list is set, and once one is,
/// an allowlist whose absent sibling denies.
fn egress_cap(cap_ip: Option<&[String]>, cap_name: Option<&[String]>) -> crate::switch::Cap {
    match (cap_ip, cap_name) {
        (None, None) => crate::switch::Cap::Unrestricted,
        (ips, names) => crate::switch::Cap::Allow {
            ips: ips.unwrap_or_default().to_vec(),
            names: names.unwrap_or_default().to_vec(),
        },
    }
}

/// A phase's cap, `[egress]`'s or `[egress.build]`'s (`section`), its entries checked as every
/// allowlist's are, so a bad one fails the job by its config key.
fn checked_cap(
    cap_ip: Option<&[String]>,
    cap_name: Option<&[String]>,
    section: &str,
) -> Result<crate::switch::Cap> {
    crate::switch::check_allowlist(
        cap_ip.unwrap_or_default(),
        cap_name.unwrap_or_default(),
        &format!("{section} allow_ip"),
        &format!("{section} allow_name"),
    )?;
    Ok(egress_cap(cap_ip, cap_name))
}

/// A filter as `switch::Spawn` takes its default policy: `(allow_ip, allow_name, restrict)`,
/// `restrict` set for an allowlist so that an empty one denies (the switch's
/// `--egress-restrict`).
fn switch_lists(filter: crate::switch::Cap) -> (Vec<String>, Vec<String>, bool) {
    match filter {
        crate::switch::Cap::Unrestricted => (Vec::new(), Vec::new(), false),
        crate::switch::Cap::Allow { ips, names } => (ips, names, true),
    }
}

/// This job's own run-phase filter, its `MICROVM_EGRESS_ALLOW_IP` / `_ALLOW_NAME`
/// ([`declared_filter`]), with the `[egress]` cap checked by its keys. The switch checks it on
/// its own, after the cap and the hub's layer: it narrows nothing and is narrowed by nothing.
pub fn run_job_filter(cfg: &crate::config::Config, ctx: &JobCtx) -> Result<crate::switch::Cap> {
    checked_cap(
        cfg.egress.allow_ip.as_deref(),
        cfg.egress.allow_name.as_deref(),
        "[egress]",
    )?;
    declared_filter(
        ctx.egress_allow_ip_req.as_deref(),
        ctx.egress_allow_name_req.as_deref(),
        Declarer::JOB_RUN,
    )
}

/// Check a service's own egress declaration in prepare, so a bad `MICROVM_EGRESS_ALLOW_*` in a
/// service's `variables:` fails with a crisp job-visible error rather than an opaque switch
/// failure in the detached supervisor, and warn of each entry a layer above leaves nothing of.
/// No-op when the service declared none.
fn validate_service_egress(ctx: &JobCtx, unit: &crate::compose::Unit) -> Result<()> {
    let ip_req = crate::units::service_egress_req(&unit.environment, "MICROVM_EGRESS_ALLOW_IP");
    let name_req = crate::units::service_egress_req(&unit.environment, "MICROVM_EGRESS_ALLOW_NAME");
    if ip_req.is_none() && name_req.is_none() {
        return Ok(());
    }
    let declarer = Declarer::service(&unit.name);
    let own = declared_filter(ip_req.as_deref(), name_req.as_deref(), declarer)?;
    let job = run_job_filter(&ctx.cfg, ctx)?;
    let mut above = layers_above(ctx, EgressPhase::Run)?;
    above.push(Above {
        layer: EgressLayer::Job,
        filter: job,
        within: Box::new(|d| format!("the job's {}", Declarer::JOB_RUN.variable(d))),
    });
    warn_unreachable(ctx, declarer, &own, &above);
    Ok(())
}

/// Return `(source-ip, allow_ip, allow_name)` for every address (eth0 and extra NICs) of
/// services declaring `MICROVM_EGRESS_ALLOW_IP` / `_ALLOW_NAME` in `variables:`: each its own
/// filter, always a restricted allowlist (an empty list denies), which the switch checks for
/// that service's VM after the job's. Services without a declaration get no entries: the job's
/// filter alone holds them, as it holds every VM. The switch selects filters by source address
/// and accepts every NIC's address, so each address needs an entry.
#[allow(clippy::type_complexity)]
fn service_per_source(
    services: &[crate::units::Provisioned],
) -> Result<Vec<(Ipv4Addr, Vec<String>, Vec<String>)>> {
    let mut out = Vec::new();
    for svc in services {
        if svc.egress_allow_ip_req.is_none() && svc.egress_allow_name_req.is_none() {
            continue;
        }
        let (ips, names, _) = switch_lists(declared_filter(
            svc.egress_allow_ip_req.as_deref(),
            svc.egress_allow_name_req.as_deref(),
            Declarer::service(&svc.name),
        )?);
        for addr in std::iter::once(svc.addr).chain(svc.extra_ips.iter().copied()) {
            out.push((addr, ips.clone(), names.clone()));
        }
    }
    Ok(out)
}

/// Where a placed job's build of `service`'s image (`None`: the job's own) records its egress
/// for the job's report, with the hub's build-phase layer its stage switches enforce; `None`
/// for a job no hub placed. A hub layer with nowhere to go fails the build rather than run its
/// steps without it.
fn build_record(ctx: &JobCtx, service: Option<&str>) -> Result<Option<crate::build::EgressRecord>> {
    let hub = hub_layer(ctx, EgressPhase::Build)?;
    let Some(dir) = &ctx.egress_record else {
        if hub.is_some() {
            bail!("the hub's build-phase egress rules need the job's egress record");
        }
        return Ok(None);
    };
    // Held to the caps this config says, whatever the node's inventory says.
    crate::egress_report::mark_caps(dir, EgressPhase::Build, &crate::node::egress_caps(&ctx.cfg));
    Ok(Some(crate::build::EgressRecord {
        dir: dir.clone(),
        source: service.map(str::to_string),
        hub,
    }))
}

/// Where this job's builds cache ([`JobCtx::cache_dest`]). When the cache is off, the job's
/// trace says why, once ([`first_cache_off`]).
fn job_cache_dest(ctx: &JobCtx) -> crate::jobctx::JobCacheDest {
    let cache = ctx.cache_dest();
    if let Some(why) = &cache.why_off
        && first_cache_off(&ctx.job_dir)
    {
        println!("virtkit: building with no build cache: {why}");
    }
    cache
}

/// Whether to report why build caching is off for `job_dir`. A marker suppresses repeats
/// across builds and commands; failure to create it reports each time.
fn first_cache_off(job_dir: &Path) -> bool {
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(job_dir.join(BUILD_CACHE_OFF))
    {
        Err(e) => e.kind() != std::io::ErrorKind::AlreadyExists,
        Ok(_) => true,
    }
}

/// In a job dir: [`job_cache_dest`] has said why the job's build cache is off.
const BUILD_CACHE_OFF: &str = "build-cache-off";

/// In a job dir: the build-tier entries a job built in its private scope, one name a line,
/// which its cleanup removes ([`remove_private_builds`]).
const PRIVATE_BUILDS: &str = "private-builds";

/// Record the private build `dir` in `job_dir` for cleanup, skipping duplicate names.
fn note_private_build(job_dir: &Path, dir: &Path) -> Result<()> {
    use std::io::Write;
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("a build-tier entry has a name")?;
    let list = job_dir.join(PRIVATE_BUILDS);
    match std::fs::read_to_string(&list) {
        Ok(noted) if noted.lines().any(|n| n == name) => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("reading {}", list.display())),
    }
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&list)
        .context("noting a private build")?;
    writeln!(f, "{name}").context("noting a private build")
}

/// Remove the job's private build-tier entries through descriptors, under each entry's
/// lock, and only while unused ([`crate::image::evict_unused`]), as the idle GC does.
/// Accept only fingerprint names to confine the list to `<state_dir>/build`.
/// Best-effort; idle GC handles leftovers.
fn remove_private_builds(state_dir: &Path, job_dir: &Path) {
    let Ok(list) = std::fs::read_to_string(job_dir.join(PRIVATE_BUILDS)) else {
        return;
    };
    let root = state_dir.join("build");
    for name in list.lines() {
        if crate::ensure::parse_uuid(name).is_none() || name.len() != 36 {
            continue;
        }
        crate::image::evict_unused(&root.join(name));
    }
}

/// This job's build-phase egress ([`crate::build::BuildNet`]) plus its build-audit flag: the
/// `[egress.build]` cap and the job's own `MICROVM_BUILD_EGRESS_ALLOW_IP` / `_ALLOW_NAME`, each
/// checked on its own by the stage switches (`BuildNet::Filtered`), both unrestricted by default,
/// as `docker build`. Always filtered, even so: the switch then still tells the hub's layer's
/// denials from the others.
fn effective_build_egress(
    cfg: &crate::config::Config,
    ctx: &JobCtx,
) -> Result<(crate::build::BuildNet, bool)> {
    let build = &cfg.egress.build;
    let cap = checked_cap(
        build.allow_ip.as_deref(),
        build.allow_name.as_deref(),
        "[egress.build]",
    )?;
    let job = declared_filter(
        ctx.egress_build_allow_ip_req.as_deref(),
        ctx.egress_build_allow_name_req.as_deref(),
        Declarer::JOB_BUILD,
    )?;
    Ok((
        crate::build::BuildNet::Filtered { cap, job },
        ctx.egress_build_audit(),
    ))
}

/// Who declared a phase's filter — the job, or one of its services in the run phase — which
/// names its variables in messages and its entries in the job's report.
#[derive(Clone, Copy)]
struct Declarer<'a> {
    phase: EgressPhase,
    service: Option<&'a str>,
}

impl Declarer<'_> {
    const JOB_RUN: Declarer<'static> = Declarer {
        phase: EgressPhase::Run,
        service: None,
    };
    const JOB_BUILD: Declarer<'static> = Declarer {
        phase: EgressPhase::Build,
        service: None,
    };

    fn service(name: &str) -> Declarer<'_> {
        Declarer {
            phase: EgressPhase::Run,
            service: Some(name),
        }
    }

    /// The variable that declares `dimension`.
    fn variable(&self, dimension: EgressDimension) -> &'static str {
        match (self.phase, dimension) {
            (EgressPhase::Build, EgressDimension::Ip) => "MICROVM_BUILD_EGRESS_ALLOW_IP",
            (EgressPhase::Build, _) => "MICROVM_BUILD_EGRESS_ALLOW_NAME",
            (_, EgressDimension::Ip) => "MICROVM_EGRESS_ALLOW_IP",
            _ => "MICROVM_EGRESS_ALLOW_NAME",
        }
    }

    /// [`Self::variable`] as a message names it: a service's, by its service.
    fn label(&self, dimension: EgressDimension) -> String {
        match self.service {
            Some(name) => format!("service {name:?} {}", self.variable(dimension)),
            None => self.variable(dimension).to_string(),
        }
    }

    /// `entry` of `dimension`, found at fault for `reason` — outside `layer`, for one a layer
    /// above leaves nothing of — as the job's report lists it.
    fn refusal(
        &self,
        dimension: EgressDimension,
        entry: String,
        reason: RefusalReason,
        layer: Option<EgressLayer>,
    ) -> EgressRefusal {
        EgressRefusal {
            variable: self.variable(dimension).to_string(),
            entry,
            dimension,
            phase: self.phase,
            source: match self.service {
                Some(name) => EgressSource::Service {
                    name: name.to_string(),
                },
                None => EgressSource::Job,
            },
            layer,
            reason,
        }
    }
}

/// A job's or a service's declaration with invalid entries: the error the job fails with, the
/// first, as it would read alone, and every entry refused. Found in the error's chain by
/// [`prepare`], which records the refusals for the job's report.
#[derive(Debug)]
pub struct Refused {
    error: anyhow::Error,
    pub refusals: Vec<EgressRefusal>,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The whole chain, as `{:#}` prints it, and no source below: the message is unchanged.
        write!(f, "{:#}", self.error)
    }
}

impl std::error::Error for Refused {}

/// A dimension's invalid entries ([`checked_names`], [`checked_ips`]), and the error naming the
/// first.
struct Invalid {
    error: anyhow::Error,
    entries: Vec<String>,
}

/// The filter a job's or a service's `MICROVM_*EGRESS_ALLOW_*` declare (`ip_req`, `name_req`):
/// unrestricted where neither is declared; once one is, an allowlist whose undeclared dimension
/// denies, as the node's caps read. Only its own entries decide it: the layers above are checked
/// apart when the job runs. Every entry is checked as every allowlist's is; a declaration with
/// invalid entries fails with [`Refused`] listing each, in both dimensions, and the error is the
/// IPs' first, else the names'.
fn declared_filter(
    ip_req: Option<&str>,
    name_req: Option<&str>,
    declarer: Declarer<'_>,
) -> Result<crate::switch::Cap> {
    if ip_req.is_none() && name_req.is_none() {
        return Ok(crate::switch::Cap::Unrestricted);
    }
    let ips = ip_req.map_or(Ok(Vec::new()), |r| {
        checked_ips(r, &declarer.label(EgressDimension::Ip))
    });
    let names = name_req.map_or(Ok(Vec::new()), |r| {
        checked_names(r, &declarer.label(EgressDimension::Name))
    });
    match (ips, names) {
        (Ok(ips), Ok(names)) => Ok(crate::switch::Cap::Allow { ips, names }),
        (ips, names) => {
            let mut refusals = Vec::new();
            let mut first = None;
            for (dimension, checked) in [(EgressDimension::Ip, ips), (EgressDimension::Name, names)]
            {
                if let Err(invalid) = checked {
                    refusals.extend(invalid.entries.into_iter().map(|entry| {
                        declarer.refusal(dimension, entry, RefusalReason::InvalidEntry, None)
                    }));
                    first.get_or_insert(invalid.error);
                }
            }
            let error = first.unwrap_or_else(|| anyhow!("egress declaration refused"));
            Err(Refused { error, refusals }.into())
        }
    }
}

/// A job's requested DNS-name suffixes, each checked as every allowlist's is; the error names
/// the variable, `var`, and the first invalid entry.
fn checked_names(req: &str, var: &str) -> std::result::Result<Vec<String>, Invalid> {
    let requested = split_req(req);
    let Err(error) = crate::switch::check_allow_names(&requested, var) else {
        return Ok(requested);
    };
    let entries = requested
        .iter()
        .filter(|n| crate::switch::check_allow_names(std::slice::from_ref(*n), var).is_err())
        .cloned()
        .collect();
    Err(Invalid { error, entries })
}

/// A job's requested IPv4 CIDRs, each checked as every allowlist's is; the error names the
/// variable, `var`.
fn checked_ips(req: &str, var: &str) -> std::result::Result<Vec<String>, Invalid> {
    let requested = split_req(req);
    let Err(error) =
        crate::switch::Egress::restricted(&requested, &[]).with_context(|| var.to_string())
    else {
        return Ok(requested);
    };
    let entries = requested
        .iter()
        .filter(|ip| crate::switch::Egress::restricted(std::slice::from_ref(*ip), &[]).is_err())
        .cloned()
        .collect();
    Err(Invalid { error, entries })
}

/// A layer above a declaration, as [`warn_unreachable`] checks the declaration against it: the
/// layer, its filter, and how a message names its list of a dimension.
struct Above<'a> {
    layer: EgressLayer,
    filter: crate::switch::Cap,
    within: Box<dyn Fn(EgressDimension) -> String + 'a>,
}

/// The layers above a job's declaration of `phase`, in the order the switch checks them: the
/// node's cap, then the hub's layer where it restricts the phase.
fn layers_above(ctx: &JobCtx, phase: EgressPhase) -> Result<Vec<Above<'_>>> {
    let cfg = &ctx.cfg;
    let (section, cap) = match phase {
        EgressPhase::Build => (
            "[egress.build]",
            checked_cap(
                cfg.egress.build.allow_ip.as_deref(),
                cfg.egress.build.allow_name.as_deref(),
                "[egress.build]",
            )?,
        ),
        _ => (
            "[egress]",
            checked_cap(
                cfg.egress.allow_ip.as_deref(),
                cfg.egress.allow_name.as_deref(),
                "[egress]",
            )?,
        ),
    };
    let mut above = vec![Above {
        layer: EgressLayer::NodeCap,
        filter: cap,
        within: Box::new(move |d| match d {
            EgressDimension::Ip => format!("the node's {section} allow_ip"),
            _ => format!("the node's {section} allow_name"),
        }),
    }];
    if let Some(hub) = hub_bound(ctx, phase)? {
        above.push(Above {
            layer: EgressLayer::HubRule,
            filter: crate::switch::Cap::Allow {
                ips: hub.list.ips,
                names: hub.list.names,
            },
            within: Box::new(move |_| hub.rules.clone()),
        });
    }
    Ok(above)
}

/// Warn of each entry of `declared`, `declarer`'s filter, that a layer `above` leaves nothing
/// of: a name none of its names overlaps, whose lookups it refuses, or a range none of its
/// ranges overlaps, which it admits only as an address of a name it allows. The entry is kept —
/// every layer is checked when the job runs — so this is a trace line and, for a placed job, a
/// declaration its report lists as unreachable, never a failure. An entry that only overlaps
/// a layer's, wider or narrower than it, says nothing: that layer keeps what they share.
fn warn_unreachable(
    ctx: &JobCtx,
    declarer: Declarer<'_>,
    declared: &crate::switch::Cap,
    above: &[Above<'_>],
) {
    let crate::switch::Cap::Allow { ips, names } = declared else {
        return;
    };
    // Every list here has passed its checks; a layer that would not build checks nothing.
    let layers: Vec<(&Above, crate::switch::Egress)> = above
        .iter()
        .filter_map(|a| match &a.filter {
            crate::switch::Cap::Unrestricted => None,
            crate::switch::Cap::Allow { ips, names } => {
                crate::switch::Egress::restricted(ips, names)
                    .ok()
                    .map(|e| (a, e))
            }
        })
        .collect();
    // The node's dry-run carries what every layer of the run phase but the hub's refuses.
    let soft = declarer.phase == EgressPhase::Run && ctx.egress_run_dry_run();
    let mut refusals = Vec::new();
    for (dimension, entries) in [(EgressDimension::Ip, ips), (EgressDimension::Name, names)] {
        for entry in entries {
            let outside = layers.iter().find(|(_, e)| match dimension {
                EgressDimension::Ip => !e.overlaps_cidr(entry).unwrap_or(true),
                _ => !e.overlaps_host(entry),
            });
            let Some((above, egress)) = outside else {
                continue;
            };
            let effect = match dimension {
                EgressDimension::Ip if egress.names_none() => "it will not be reachable",
                EgressDimension::Ip => "reachable only as an address of a name it allows",
                _ => "its lookups will be refused",
            };
            let dry = match soft && above.layer != EgressLayer::HubRule {
                true => " (dry-run: reported, not enforced)",
                false => "",
            };
            println!(
                "virtkit: warning: {} {entry}: outside {}, {effect}{dry}",
                declarer.label(dimension),
                (above.within)(dimension),
            );
            refusals.push(declarer.refusal(
                dimension,
                entry.clone(),
                RefusalReason::Unreachable,
                Some(above.layer),
            ));
        }
    }
    if let Some(dir) = &ctx.egress_record
        && !refusals.is_empty()
    {
        crate::egress_report::append_refusals(&dir.join(crate::egress_report::REFUSED), &refusals);
    }
}

/// Warn of the entries of this job's own declaration of `phase` that a layer above leaves
/// nothing of ([`warn_unreachable`]). A declaration or a cap that does not pass its checks says
/// nothing here: it fails the job where the phase's egress is set up.
fn warn_unreachable_job(ctx: &JobCtx, phase: EgressPhase) {
    let (ip_req, name_req, declarer) = match phase {
        EgressPhase::Build => (
            &ctx.egress_build_allow_ip_req,
            &ctx.egress_build_allow_name_req,
            Declarer::JOB_BUILD,
        ),
        _ => (
            &ctx.egress_allow_ip_req,
            &ctx.egress_allow_name_req,
            Declarer::JOB_RUN,
        ),
    };
    let Ok(declared) = declared_filter(ip_req.as_deref(), name_req.as_deref(), declarer) else {
        return;
    };
    if let Ok(above) = layers_above(ctx, phase) {
        warn_unreachable(ctx, declarer, &declared, &above);
    }
}

/// What a phase's filters are checked against beyond the node's cap: the hub's layer for it,
/// a restricted one, and how a message names its rules.
struct HubBound {
    list: crate::switch::HubList,
    rules: String,
}

/// The hub's layer for `phase` of a job — a placed job's, or the Fallback a job its node's
/// gitlab-runner runs took at prepare — as its switches take it: held to its bounds,
/// every entry checked as a switch checks it. `None` where the hub sends none, or sets nothing
/// for the phase and has no dry-run rule for it. A layer that fails the checks fails the job:
/// it would otherwise run under less than the hub's rules.
pub fn hub_layer(ctx: &JobCtx, phase: EgressPhase) -> Result<Option<crate::switch::HubLayer>> {
    let Some(egress) = &ctx.hub_egress else {
        return Ok(None);
    };
    egress
        .check()
        .map_err(|e| anyhow!("the hub's egress rules for this job: {e}"))?;
    let layer = crate::switch::HubLayer::of(egress, phase);
    if let Some(layer) = &layer {
        layer
            .check()
            .context("the hub's egress rules for this job")?;
    }
    Ok(layer)
}

/// [`hub_layer`]'s enforced lists for `phase`, as a job's and its services' declarations are
/// warned against ([`warn_unreachable`]); `None` where the hub's layer restricts nothing.
fn hub_bound(ctx: &JobCtx, phase: EgressPhase) -> Result<Option<HubBound>> {
    let Some(list) = hub_layer(ctx, phase)?.and_then(|l| l.enforce) else {
        return Ok(None);
    };
    Ok(Some(HubBound {
        list,
        rules: hub_rules_label(ctx),
    }))
}

/// What a job's trace says of the hub's layer: the rules applied, then each phase's
/// lists layer by layer — the node's cap, the hub's, the job's own — never one list
/// flattened from them. Nothing without a hub layer.
fn hub_egress_lines(ctx: &JobCtx) -> Result<Vec<String>> {
    let Some(egress) = &ctx.hub_egress else {
        return Ok(Vec::new());
    };
    let names = |rules: &mut dyn Iterator<Item = &String>| {
        let rules: Vec<&str> = rules.map(String::as_str).collect();
        match rules.is_empty() {
            true => "none".to_string(),
            false => rules.join(", "),
        }
    };
    let mut head = format!(
        "virtkit: egress under the hub's rules: {}",
        names(&mut egress.rules.iter())
    );
    if !egress.dry_run.is_empty() {
        head.push_str(&format!(
            " (dry-run, not enforced: {})",
            names(&mut egress.dry_run.iter().map(|d| &d.rule))
        ));
    }
    let mut lines = vec![head];
    let cfg = &ctx.cfg;
    for (phase, cap_ip, cap_name, job_ip, job_name) in [
        (
            EgressPhase::Run,
            &cfg.egress.allow_ip,
            &cfg.egress.allow_name,
            &ctx.egress_allow_ip_req,
            &ctx.egress_allow_name_req,
        ),
        (
            EgressPhase::Build,
            &cfg.egress.build.allow_ip,
            &cfg.egress.build.allow_name,
            &ctx.egress_build_allow_ip_req,
            &ctx.egress_build_allow_name_req,
        ),
    ] {
        let hub = match hub_layer(ctx, phase)?.and_then(|l| l.enforce) {
            Some(l) => lists(Some(&l.ips), Some(&l.names)),
            None => "unrestricted".to_string(),
        };
        // Once the job lists one dimension, the one it does not list allows none.
        let narrowed = |req: &Option<String>| match req.as_deref().map(split_req) {
            Some(l) if !l.is_empty() => l.join(" "),
            _ => "none".to_string(),
        };
        let job = match (job_ip, job_name) {
            (None, None) => "not narrowed".to_string(),
            (ip, name) => format!("names {}, ips {}", narrowed(name), narrowed(ip)),
        };
        let phase = match phase {
            EgressPhase::Build => "build",
            _ => "run",
        };
        lines.push(format!(
            "virtkit:   {phase}: node cap {}; hub {hub}; job {job}",
            lists(cap_ip.as_deref(), cap_name.as_deref())
        ));
    }
    Ok(lines)
}

/// A phase's lists as the trace names them: unrestricted where neither is listed, else each
/// dimension's entries, an unlisted or empty one allowing none.
fn lists(ips: Option<&[String]>, names: Option<&[String]>) -> String {
    if ips.is_none() && names.is_none() {
        return "unrestricted".to_string();
    }
    let one = |l: Option<&[String]>| match l.unwrap_or_default() {
        [] => "none".to_string(),
        l => l.join(" "),
    };
    format!("names {}, ips {}", one(names), one(ips))
}

/// How a message names the hub's rules for a placed job.
pub fn hub_rules_label(ctx: &JobCtx) -> String {
    match ctx.hub_egress.as_ref().map(|e| e.rules.as_slice()) {
        None | Some([]) => "the hub's egress rules (none selects this job)".to_string(),
        Some(rules) => format!("the hub's egress rules ({})", rules.join(", ")),
    }
}

/// Split a space/comma/newline-separated job-variable list into non-empty items. A `#`
/// begins an end-of-line comment (the rest of that line is dropped), so a YAML block-scalar
/// list can annotate each entry inline — e.g. `crates.io   # Rust registry`.
fn split_req(req: &str) -> Vec<String> {
    req.lines()
        .map(|line| line.split_once('#').map_or(line, |(head, _)| head))
        .flat_map(|line| line.split([',', ' ', '\t']))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// `[executor.vm] dax` as a policy, `None` where the host set none; a misspelt value fails naming
/// the key.
fn vm_dax(cfg: &crate::config::Config) -> Result<Option<crate::vmm::Dax>> {
    cfg.executor
        .vm
        .dax
        .as_deref()
        .map(|s| s.parse().map_err(|e| anyhow!("[executor.vm] dax: {e}")))
        .transpose()
}

/// `[executor.vm] reclaim` as a policy; a misspelt value fails prepare naming the key.
fn vm_reclaim(cfg: &crate::config::Config) -> Result<vk_core::reclaim::Policy> {
    cfg.executor
        .vm
        .reclaim
        .parse()
        .map_err(|e| anyhow!("[executor.vm] reclaim: {e}"))
}

/// `x-virtkit.reclaim` overrides `[executor.vm] reclaim`. ISO services (`windows`) have no
/// balloon, so they inherit only `off`. [`refuse_windows_boot`] rejects other explicit policies.
fn service_reclaim(
    own: Option<vk_core::reclaim::Policy>,
    runner: vk_core::reclaim::Policy,
    windows: bool,
) -> Option<vk_core::reclaim::Policy> {
    let inherits = !windows || runner == vk_core::reclaim::Policy::Off;
    own.or(inherits.then_some(runner))
}

/// Append `MICROVM_KERNEL_ARGS` to the compose primary's `x-virtkit.kernel_args`.
/// Each token follows the `vk run --kernel-arg` rules.
fn job_kernel_args(ctx: &JobCtx, mut primary: Vec<String>) -> Result<Vec<String>> {
    // Whitespace alone, e.g. `"$A $B"` with both empty, sets none.
    if let Some(req) = ctx
        .kernel_args_req
        .as_ref()
        .filter(|s| !s.trim().is_empty())
    {
        primary.extend(
            crate::fullvm::kernel_args(std::slice::from_ref(req)).context("MICROVM_KERNEL_ARGS")?,
        );
    }
    Ok(primary)
}

/// The job VM's command line up to the arguments that depend on its shares, network and
/// guest services.
fn job_cmdline_head(cfg: &crate::config::Config) -> String {
    format!(
        "console=ttyS0 rdinit=/init VIRTKIT_PIVOT=/dev/vda \
         VIRTKIT_HOSTNAME={} VIRTKIT_VSOCK_PORT={}",
        cfg.executor.vm.hostname, cfg.executor.vm.vsock_port
    )
}

/// The end of the job VM's command line: the job's kernel arguments ([`job_kernel_args`]),
/// then the runner's `[executor.vm] cmdline_extra`.
fn job_cmdline_tail(cfg: &crate::config::Config, kernel_args: &[String]) -> String {
    let mut tail = String::new();
    for arg in kernel_args
        .iter()
        .map(String::as_str)
        .chain(Some(cfg.executor.vm.cmdline_extra.as_str()).filter(|s| !s.is_empty()))
    {
        tail.push(' ');
        tail.push_str(arg);
    }
    tail
}

/// Refuse kernel arguments that cannot fit before the supervisor builds the line: its head
/// and tail ([`job_cmdline_head`], [`job_cmdline_tail`]) are a floor on its length.
fn check_job_cmdline_floor(cfg: &crate::config::Config, kernel_args: &[String]) -> Result<()> {
    let floor = job_cmdline_head(cfg).len() + job_cmdline_tail(cfg, kernel_args).len();
    if floor > crate::fullvm::MAX_KERNEL_CMDLINE {
        bail!(
            "the job VM's kernel command line would be at least {floor} bytes (kernel arguments \
             and [executor.vm] cmdline_extra included), over the kernel's {}",
            crate::fullvm::MAX_KERNEL_CMDLINE
        );
    }
    Ok(())
}

/// Effective vCPU count and memory size: the job's MICROVM_CPUS/MICROVM_MEM
/// requests, else the base values, silently clamped to the host ceilings
/// (vm.max_cpus/max_mem, defaulting to the base values — config opt-in for any
/// elevation).
fn vm_size(ctx: &JobCtx) -> Result<(u32, String)> {
    let vm = &ctx.cfg.executor.vm;
    let max_cpus = vm.max_cpus.unwrap_or(vm.cpus);
    let cpus = match &ctx.cpus_req {
        None => vm.cpus.min(max_cpus),
        Some(s) => {
            let n: u32 = s
                .parse()
                .ok()
                .filter(|n| *n > 0)
                .with_context(|| format!("invalid MICROVM_CPUS {s:?}"))?;
            // Held to the vCPU budget as MICROVM_MEM is to the memory budget: a request no
            // admission could ever grant would fail every retry.
            n.min(max_cpus)
                .min(cpu_budget(&ctx.cfg).unwrap_or(u32::MAX))
        }
    };
    let base_mem = parse_gib(&vm.mem).context("invalid vm.mem")?;
    let max_mem = match &vm.max_mem {
        Some(m) => parse_gib(m).context("invalid vm.max_mem")?,
        None => base_mem,
    };
    let mem = match &ctx.mem_req {
        // Not clamped to the memory budget: admission reports a base size above it as a
        // configuration error.
        None => format!("{}G", base_mem.min(max_mem)),
        Some(s) => {
            let req = parse_gib(s).with_context(|| format!("invalid MICROVM_MEM {s:?}"))?;
            // `[executor.schedule] mem_budget` is a host ceiling like the others: a request above the
            // whole budget could never be admitted, and failing prepare over it would be a
            // *system* failure — the retryable class, which no retry could ever satisfy.
            let max = match budget_mib(&ctx.cfg) {
                Some(b) => max_mem.min(b? / 1024),
                None => max_mem,
            };
            format!("{}G", req.min(max))
        }
    };
    Ok((cpus, mem))
}

/// Jobs cannot expose node files to their guests through compose services.
fn refuse_job_host_files(unit: &crate::compose::Unit) -> Result<()> {
    // Check secrets before `volumes:`: Linux secrets also appear there as binds.
    if !unit.secrets.is_empty() {
        bail!(
            "compose service {:?}: secrets: are not supported on the GitLab executor — a \
             secret is a host file handed to the guest",
            unit.name
        );
    }
    if unit.volumes.iter().any(|v| v.named.is_some()) {
        bail!(
            "compose service {:?}: named volumes are not supported on the GitLab executor — \
             each is a disk kept on the host",
            unit.name
        );
    }
    if !unit.volumes.is_empty() {
        bail!(
            "compose service {:?}: volumes: are not supported on the GitLab executor — a \
             bind mount would expose a host path across the microVM boundary",
            unit.name
        );
    }
    if let crate::run::KernelSource::Path(path) = &unit.kernel {
        bail!(
            "compose service {:?}: x-virtkit.kernel: {} is not supported on the GitLab \
             executor — it names a host file; use `default`, `image`, or a kernel from an \
             image (`{{ from: <image>, path: <file> }}`)",
            unit.name,
            path.display()
        );
    }
    Ok(())
}

/// A compose file may ask a service to nest only where the runner granted nesting
/// (`[executor.vm] nested`). Nesting widens the guest's attack surface on host KVM (see
/// `VmSpec::nested`), so the grant is the host admin's and not a job-authored compose
/// file's — the same reason the executor never hands a job the PMU. Once granted, the
/// marker is honoured, so a fleet can put its nesting builder wherever it belongs instead
/// of only in the primary. Ungranted it is refused rather than quietly cleared: a fleet
/// that asked for a nesting builder must not look like it got one. Checked where the fleet
/// loads, so it covers the primary as well as the siblings and the error reaches the job
/// from `prepare` rather than only the supervisor's log.
fn refuse_job_nesting(granted: bool, unit: &crate::compose::Unit) -> Result<()> {
    if unit.nested && !granted {
        bail!(
            "compose service {:?}: x-virtkit.nested needs a runner that allows nesting — it \
             reaches host KVM, so `[executor.vm] nested` is the host admin's grant to make, not a job's",
            unit.name
        );
    }
    Ok(())
}

/// `[executor.vm] nested` on a host whose KVM will not nest boots a job guest that advertises VMX/SVM
/// and cannot use it, so the jobs counting on it fail deep inside themselves instead of at
/// the misconfiguration. Refused in `prepare`, whose error reaches the job trace, rather than
/// in the detached supervisor's log.
pub fn refuse_unsupported_nesting(requested: bool, host_nests: bool) -> Result<()> {
    if requested && !host_nests {
        bail!(
            "[executor.vm] nested is set but this host does not allow nesting — load kvm_intel or \
             kvm_amd with nested=1, or unset it"
        );
    }
    Ok(())
}

/// The handoff settings (`x-virtkit.init_argv`, `prepare`, `root: ro`) are for a guest whose agent hands
/// PID 1 to the image's init. Refused where no agent does — the job VM keeps it for the stages to exec
/// into, an installed system starts its own — rather than dropped, so the fleet does not look
/// like it got what it asked for.
fn refuse_handoff(unit: &crate::compose::Unit, guest: &str) -> Result<()> {
    let Some(key) = crate::compose::handoff_key(&unit.handoff, unit.root) else {
        return Ok(());
    };
    bail!(
        "compose service {:?}: {key} has no init to reach in {guest}",
        unit.name
    );
}

/// `bundle::service` attaches installed systems only to the job switch, with one NIC.
fn refuse_windows_nics(unit: &crate::compose::Unit) -> Result<()> {
    if unit.nics > 1 {
        bail!(
            "service {}: x-virtkit.nics: a system installed from an ISO has one NIC in a CI job",
            unit.name
        );
    }
    Ok(())
}

/// ISO services boot their own disk and init without nesting, virtio-fs or a balloon.
/// Accept explicit `off` for DAX and reclaim. Compose rejects these settings on provisioned
/// bundles. Bundle machines can set `reclaim`.
fn refuse_windows_boot(unit: &crate::compose::Unit) -> Result<()> {
    let settings = [
        (unit.init != crate::run::InitSource::Default, "init"),
        (unit.persist_root_backing.is_some(), "persist_root"),
        (unit.nested, "nested"),
        (unit.smbios.is_some(), "smbios"),
        (
            unit.dax.is_some_and(|dax| dax != crate::vmm::Dax::Off),
            "dax",
        ),
        (
            unit.reclaim
                .is_some_and(|policy| policy != vk_core::reclaim::Policy::Off),
            "reclaim",
        ),
    ];
    if let Some((_, key)) = settings.iter().find(|(set, _)| *set) {
        bail!(
            "service {}: x-virtkit.{key} does not apply to a system installed from an ISO in a \
             CI job",
            unit.name
        );
    }
    Ok(())
}

/// Services installed from an ISO boot the kernel on their disk, with its own arguments. Compose
/// parsing rejects both settings on bundle services.
fn refuse_windows_kernel(unit: &crate::compose::Unit) -> Result<()> {
    let key = if unit.kernel != crate::run::KernelSource::Default {
        "x-virtkit.kernel"
    } else if !unit.kernel_args.is_empty() {
        "x-virtkit.kernel_args"
    } else {
        return Ok(());
    };
    bail!(
        "service {}: {key}: a system installed from an ISO boots its own kernel",
        unit.name
    );
}

/// Installed systems lack the login profile hook that restores variables. Compose already
/// rejects this setting for bundle services.
fn refuse_windows_login_env(unit: &crate::compose::Unit) -> Result<()> {
    if unit.login_env.is_some() {
        bail!(
            "service {}: x-virtkit.login_env: a system installed from an ISO has its own login \
             environment",
            unit.name
        );
    }
    Ok(())
}

/// Compose overrides the bundle's `cpus` and `mem` (the Dockerfile's `# vk:` line or the
/// build guest defaults). Apply [`clamp_service_size`] to both sources. Check the Windows
/// memory minimum here so prepare need not wait for a boot that would fail.
fn size_windows_service(
    cfg: &crate::config::Config,
    unit: &mut crate::compose::Unit,
    cpus: Option<u32>,
    mem: Option<String>,
    linux: bool,
) -> Result<()> {
    unit.cpus = unit.cpus.or(cpus);
    unit.mem = unit.mem.take().or(mem);
    clamp_service_size(cfg, unit)?;
    if !linux
        && let Some(mem) = &unit.mem
        && crate::run::parse_mem_mib(mem)
            .with_context(|| format!("service {}: invalid mem {mem:?}", unit.name))?
            < crate::bundle::build::WINDOWS_MIN_MIB
    {
        bail!(
            "service {}: mem {mem}: less than the {}M Windows needs",
            unit.name,
            crate::bundle::build::WINDOWS_MIN_MIB
        );
    }
    Ok(())
}

/// Clamp a service unit's declared sizing (its compose `x-virtkit.cpus`/`.mem`) to the
/// same host ceilings a job's MICROVM_CPUS/MICROVM_MEM requests are clamped to
/// (vm.max_cpus/max_mem, defaulting to the base values) — a committed compose file must
/// not size a service past what the runner's config lets a job declare. Silent, like
/// `vm_size`; an undeclared axis stays `None` (the service default), not the job base.
fn clamp_service_size(cfg: &crate::config::Config, unit: &mut crate::compose::Unit) -> Result<()> {
    let (max_cpus, max_mib) = service_ceiling(cfg)?;
    if let Some(n) = unit.cpus {
        unit.cpus = Some(n.min(max_cpus));
    }
    if let Some(mem) = &unit.mem {
        // parse validated at compose load; the context covers a unit built elsewhere.
        let req_mib = crate::run::parse_mem_mib(mem)
            .with_context(|| format!("service {:?}: invalid mem {mem:?}", unit.name))?;
        if req_mib > max_mib {
            unit.mem = Some(format!("{max_mib}M"));
        }
    }
    Ok(())
}

/// Maximum CPU count and memory in MiB for this runner's job guests, bounded by the job
/// VM's limits and the host's `[executor.schedule] mem_budget`.
fn service_ceiling(cfg: &crate::config::Config) -> Result<(u32, u64)> {
    let vm = &cfg.executor.vm;
    let max_mib = match &vm.max_mem {
        Some(m) => parse_gib(m).context("invalid vm.max_mem")?,
        None => parse_gib(&vm.mem).context("invalid vm.mem")?,
    }
    .checked_mul(1024)
    .context("guest memory ceiling is absurdly large")?;
    // `[executor.schedule] mem_budget` also caps guest memory (see `vm_size`): a guest above
    // the whole budget cannot boot healthily on this runner.
    let max_mib = match budget_mib(cfg) {
        Some(b) => max_mib.min(b?),
        None => max_mib,
    };
    Ok((vm.max_cpus.unwrap_or(vm.cpus), max_mib))
}

/// Where this job's VM goes on a multi-socket host, announced in the job trace.
///
/// Use the admission ledger on hosts with a memory budget: other runners' grants count
/// even before guests fault in their RAM. Without a budget, in `mode = "interleave"`, or on
/// a single-node host, defer to the shared boot path ([`crate::numa::auto_place`]).
fn job_placement(
    ctx: &JobCtx,
    reservation: Option<&crate::admit::Reservation>,
    cpus: u32,
) -> Result<crate::numa::Numa> {
    use crate::config::NumaMode;
    let cfg = &ctx.cfg;
    match cfg.numa.mode {
        NumaMode::Off => return Ok(crate::numa::Numa::Off),
        // Interleaving chooses no node, so it needs neither the ledger nor a job's size.
        NumaMode::Interleave => return Ok(crate::numa::Numa::Auto),
        NumaMode::Auto => {}
    }
    let (Some(reservation), Some(budget), Some(topology)) = (
        reservation,
        budget_mib(cfg),
        crate::numa::Topology::detect(),
    ) else {
        return Ok(crate::numa::Numa::Auto);
    };
    let placement = reservation.place(
        &ctx.admit_dir(),
        &topology,
        budget?,
        crate::schedule::host_total_mib(),
        cpus,
    )?;
    println!("virtkit: NUMA: {}", crate::numa::announce(&placement));
    Ok(crate::numa::Numa::Placed(placement))
}

/// The vCPUs and guest RAM (MiB) this job declares: `MICROVM_CPUS` and `MICROVM_MEM` clamped
/// by the host ceilings.
pub fn declared_size(ctx: &JobCtx) -> Result<(u32, u64)> {
    let (cpus, mem) = vm_size(ctx)?;
    let mem_mib = parse_gib(&mem)?
        .checked_mul(1024)
        .context("guest memory size is absurdly large")?;
    Ok((cpus, mem_mib))
}

/// The guest RAM this job declares, in MiB (see `declared_size`): the figure a reservation is
/// capped at and the job's history is read against.
pub fn declared_mem_mib(ctx: &JobCtx) -> Result<u64> {
    Ok(declared_size(ctx)?.1)
}

/// `[executor] host_checkout`: check the sources out on the host, before the image is resolved
/// (a `dockerfile:`/`compose:` image is built from them) and before the guest boots, so
/// supervise can share the tree in and the git token never enters the guest (the job sets
/// GIT_STRATEGY: none). Crisp errors here (the runner-visible prepare) beat a supervisor-log
/// pointer; like any prepare failure a checkout error exits system_failure. The use lock it
/// returns is held to the end of prepare, which outlasts the supervisor taking its own, so the
/// tree is referenced continuously from the clone until the job's VM is gone.
fn host_checkout(ctx: &JobCtx) -> Result<Option<crate::cachelock::Guard>> {
    if !ctx.cfg.executor.host_checkout {
        return Ok(None);
    }
    let url = ctx
        .ci_repo_url
        .as_deref()
        .context("host_checkout is set but CI_REPOSITORY_URL is unset")?;
    let sha = ctx
        .ci_commit_sha
        .as_deref()
        .context("host_checkout is set but CI_COMMIT_SHA is unset")?;
    let dest = ctx.host_checkout_dir();
    let guard = crate::checkout::acquire_use_lock(&dest)
        .with_context(|| format!("locking host checkout {}", dest.display()))?;
    // Bound what abandoned checkouts cost the host before adding one more — on a tmpfs
    // `checkout_dir` they hold RAM that `vk tune` charges against this runner's concurrency.
    // Swept while already holding our own reference, so an idle window that has just
    // elapsed cannot evict the tree this job is about to reuse and turn its fetch into a
    // re-clone.
    crate::checkout::gc_idle(&ctx.host_checkout_root(), ctx.cfg.checkout_cache_idle());
    // An explicit tools_dir in the local config is the operator's trust decision. The hub's
    // tools are the enrolled default: they run on the host only when unsigned releases are
    // allowed, otherwise only in job VMs.
    let tools = ctx.cfg.executor.tools_dir.as_deref().filter(|_| {
        crate::node::hub_settings::is_set(&ctx.cfg.layers.local, "executor.tools_dir")
            || crate::node::tools::run_on_host(&ctx.cfg)
    });
    let git = crate::checkout::Git::host(tools);
    println!(
        "virtkit: host checkout of {sha} -> {} ({})",
        dest.display(),
        git.shown()
    );
    crate::checkout::discard_if_untrusted(&dest, url, &git)
        .with_context(|| format!("checking host checkout {}", dest.display()))?;
    // Bind the external bookkeeping to the destination before the clone fills it, so a
    // prepare killed part-way through leaves a partial tree the idle sweep can still find.
    crate::checkout::claim(&dest)
        .with_context(|| format!("claiming host checkout {}", dest.display()))?;
    crate::checkout::ensure(
        url,
        ctx.ci_commit_ref.as_deref().unwrap_or(""),
        sha,
        &dest,
        &git,
    )
    .context("host checkout")?;
    Ok(Some(guard))
}

/// Reserve guest and service RAM against `[executor.schedule] mem_budget`, their vCPUs
/// against `cpu_overcommit`, and job-dir space against `disk_admission` on its filesystem.
/// Wait until all fit (see admit). With all three off, return `None` and admit every job.
/// A job that never gets room
/// fails prepare, which exits `SYSTEM_FAILURE_EXIT_CODE`: a system failure, not the job's fault.
fn admit(
    ctx: &JobCtx,
    cpus: u32,
    mem: &str,
    (services_cpus, services_mib): (u32, u64),
) -> Result<Option<crate::admit::Reservation>> {
    let declared_mib = mem_mib(mem)?;
    let mem_ask = admit_memory(ctx, declared_mib, services_mib)?;
    if let Some(ask) = &mem_ask
        && services_mib > 0
    {
        println!("virtkit: the job's services count {services_mib} MiB of its reservation");
        // Said here, as `admit::acquire` would blame the guest's size alone.
        if ask.want_mib > ask.budget_mib {
            bail!(
                "this job's reservation of {} MiB, its services' {services_mib} MiB included, \
                 exceeds the host's whole {} MiB budget ([executor.schedule] mem_budget) — it \
                 can never be admitted",
                ask.want_mib,
                ask.budget_mib
            );
        }
    }
    let cpu_ask = cpu_budget(&ctx.cfg).map(|budget| crate::admit::CpuAsk {
        want: cpus.saturating_add(services_cpus),
        budget,
    });
    if let Some(ask) = &cpu_ask
        && services_cpus > 0
    {
        println!("virtkit: the job's services count {services_cpus} vCPUs of its reservation");
        if ask.want > ask.budget {
            bail!(
                "this job's {} vCPUs, its services' {services_cpus} included, exceed the host's \
                 whole budget of {} ([executor.schedule] cpu_overcommit) — it can never be \
                 admitted",
                ask.want,
                ask.budget
            );
        }
    }
    // Images nobody is using make way for a job short of disk, as they would once idle — but
    // not those it booted last time: it resolves its own only after admission, so nothing
    // references them yet, and evicting them would only have it pull them back into the room
    // it was admitted to. The wait for another eviction counts against the job's own for
    // admission.
    let keep = crate::image::remembered_bases(&ctx.images_dir(), &ctx.usage_key());
    let timeout = Duration::from_secs(
        ctx.cfg
            .executor
            .schedule
            .wait_timeout_secs
            .unwrap_or(crate::config::WAIT_TIMEOUT_SECS),
    );
    let deadline = Instant::now() + timeout;
    let reclaim = |need| {
        let (state_dir, idle) = (ctx.cfg.state_dir(), ctx.cfg.image_cache_idle());
        let wait = crate::image::EVICT_WAIT.min(deadline.saturating_duration_since(Instant::now()));
        crate::image::evict_for_room(state_dir, idle, ctx.jobs_dir(), need, &keep, wait).reclaimed()
    };
    let ask = crate::admit::Ask {
        mem: mem_ask,
        disk: admit_disk(ctx, declared_mib, &reclaim)?,
        cpus: cpu_ask,
    };
    if ask.is_empty() {
        return Ok(None);
    }
    let reservation = crate::admit::acquire(&ctx.admit_dir(), &ctx.job_id, &ask, timeout)?;
    Ok(Some(reservation))
}

/// `mem`, a whole number of GiB (`4G`), in MiB.
fn mem_mib(mem: &str) -> Result<u64> {
    parse_gib(mem)
        .context("invalid guest memory size")?
        .checked_mul(1024)
        .context("guest memory size is absurdly large")
}

/// The services this job boots beside its guest: a `compose:` fleet's, else the job's
/// `services:`. What admission counts and what supervise boots.
fn job_service_units(ctx: &JobCtx) -> Result<Vec<crate::compose::Unit>> {
    let image_ref = ctx.image_ref.as_deref().unwrap_or("local/default");
    match image_ref.strip_prefix("compose:") {
        Some(spec) => compose_service_units(&load_compose_fleet(ctx, spec)?),
        None => Ok(crate::services::to_units(crate::services::from_env()?)),
    }
}

/// Total service vCPUs and RAM in MiB, as in [`plan_services`]. Only switch mode boots services.
/// Compose sizing takes precedence. For ISO builds, pass the target stage's `# vk: cpus=`/`mem=`
/// or build defaults to [`size_windows_service`], which checks the Windows memory minimum
/// before admission; for a captured service, the size recorded with it.
/// [`clamp_service_size`] caps all sizes except default container vCPUs.
fn services_size(ctx: &JobCtx) -> Result<(u32, u64)> {
    if ctx.cfg.net.mode != "switch" {
        return Ok((0, 0));
    }
    let (mut cpus, mut mib) = (0u32, 0u64);
    for unit in job_service_units(ctx)? {
        let mut sized = unit.clone();
        match installed(ctx, &unit)? {
            Some(Installed::Capture(captured)) => {
                let was = captured.machine;
                size_windows_service(&ctx.cfg, &mut sized, Some(was.cpus), Some(was.mem), true)?;
            }
            Some(Installed::Build(build)) => {
                let (build_cpus, build_mem) = crate::bundle::build::default_size();
                let (win_cpus, mem) = crate::bundle::build::target_size(
                    &build.dockerfile,
                    build.target.as_deref(),
                    (build_cpus, &build_mem),
                )
                .with_context(|| format!("service {}", unit.name))?;
                size_windows_service(&ctx.cfg, &mut sized, Some(win_cpus), Some(mem), build.linux)?;
            }
            None => {
                sized.mem = sized
                    .mem
                    .or_else(|| Some(crate::units::DEFAULT_MEM.to_string()));
                // Undeclared vCPUs stay `None`: the service boots the default unclamped.
                clamp_service_size(&ctx.cfg, &mut sized)?;
            }
        }
        cpus = cpus.saturating_add(sized.cpus.unwrap_or(crate::units::DEFAULT_CPUS));
        // Both branches fill in missing memory.
        let mem = sized.mem.context("a service sized to nothing")?;
        let unit_mib = crate::run::parse_mem_mib(&mem)
            .with_context(|| format!("service {}: memory size {mem:?}", unit.name))?;
        mib = mib.saturating_add(unit_mib);
    }
    Ok((cpus, mib))
}

/// This job's share of `[executor.schedule] mem_budget`, or `None` without a budget.
/// Reserve the guest's declared RAM plus service RAM, or under `from_history` the job's
/// usage capped at that sum. History covers the supervisor's whole process tree,
/// including service VMs.
fn admit_memory(
    ctx: &JobCtx,
    declared_mib: u64,
    services_mib: u64,
) -> Result<Option<crate::admit::MemAsk>> {
    let Some(budget) = budget_mib(&ctx.cfg) else {
        return Ok(None);
    };
    let budget_mib = budget?;
    // `[executor.schedule] from_history`: reserve what this job has been using rather than what it
    // declares. Announced, because it is the difference between a job waiting and not.
    let ceiling_mib = declared_mib.saturating_add(services_mib);
    let want_mib = match ctx.cfg.executor.schedule.from_history {
        true => crate::admit::expect_mib(
            &ctx.history_dir(),
            &ctx.usage_key(),
            declared_mib,
            ceiling_mib,
        )
        .inspect(|mib| {
            // Only worth saying when it changes the reservation: a job whose peak fills
            // its ceiling would otherwise be told it reserves what it declares.
            if *mib < ceiling_mib {
                println!(
                    "virtkit: reserving {mib} MiB from what this job has been using \
                         (its guest declares {declared_mib} MiB, its services \
                         {services_mib} MiB)"
                );
            }
        })
        .unwrap_or(ceiling_mib),
        false => ceiling_mib,
    };
    Ok(Some(crate::admit::MemAsk {
        want_mib,
        budget_mib,
    }))
}

/// What this job's dir is expected to grow to, for `[executor.schedule] disk_admission`: from
/// its history where it has one, else `disk_default`. `None` when disk admission is off.
fn admit_disk<'a>(
    ctx: &'a JobCtx,
    declared_mib: u64,
    reclaim: &'a dyn Fn(u64) -> crate::admit::Reclaimed,
) -> Result<Option<crate::admit::DiskAsk<'a>>> {
    let schedule = &ctx.cfg.executor.schedule;
    if !schedule.disk_admission.unwrap_or(true) {
        return Ok(None);
    }
    let jobs = ctx.jobs_dir();
    let total = crate::usage::fs_space(jobs)
        .with_context(|| format!("reading the free space of {}", jobs.display()))?
        .total;
    // Resolved whether or not this job needs it, so a mistyped setting fails the first job
    // rather than the first one without a history, days later.
    let default = disk_default(schedule.disk_default.as_deref(), total)?;
    let want = crate::admit::expect_disk(&ctx.history_dir(), &ctx.usage_key(), declared_mib, total)
        .unwrap_or(default);
    Ok(Some(crate::admit::DiskAsk {
        want,
        jobs,
        reclaim: Some(reclaim),
    }))
}

/// What a job with no history is expected to write into its job dir, on a filesystem of
/// `total` bytes: `[executor.schedule] disk_default` as set — admission refuses one larger than
/// the filesystem, which no job could ever be admitted against — or, unset, [`DISK_DEFAULT`]
/// capped at the filesystem, as an expectation from history is: a host that never chose the
/// figure must not have every new job fail on a filesystem smaller than it.
fn disk_default(raw: Option<&str>, total: u64) -> Result<u64> {
    let Some(raw) = raw else {
        return Ok(DISK_DEFAULT.min(total));
    };
    parse_gib(raw)
        .ok()
        .and_then(|gib| gib.checked_mul(1 << 30))
        .with_context(|| {
            format!("[executor.schedule] disk_default {raw:?} is not a size (want \"<n>G\")")
        })
}

/// `[executor.schedule] disk_default` unset: what a job with no history is expected to write,
/// 8 GiB.
const DISK_DEFAULT: u64 = 8 << 30;

/// The host's `[executor.schedule] mem_budget` in MiB, resolving a percentage against this host, for a
/// report that says there is no budget rather than inventing one. `None` when no budget is set,
/// `Some(Err(..))` when one is set that this host cannot resolve — it does not parse, or it is a
/// percentage and `/proc/meminfo` is unreadable — which the report has to tell apart, since a
/// budget it cannot resolve is one every job's prepare is already failing on, not the absence of
/// a budget. The error names the setting, so callers add no context of their own.
pub fn budget_mib(cfg: &crate::config::Config) -> Option<Result<u64>> {
    let raw = cfg.executor.schedule.mem_budget.as_deref()?;
    // Only a percentage needs the host measured, and a `<n>G` budget must keep working on a host
    // whose `/proc/meminfo` cannot be read.
    let host_total_mib = raw
        .ends_with('%')
        .then(crate::schedule::host_total_mib)
        .flatten();
    Some(
        // "cannot resolve", not "invalid": a percentage is a valid setting on a host whose
        // memory this process simply cannot read.
        parse_budget_mib(raw, host_total_mib)
            .with_context(|| format!("cannot resolve [executor.schedule] mem_budget {raw:?}")),
    )
}

/// The host's vCPU budget, `[executor.schedule] cpu_overcommit` times its online CPUs (see
/// [`cpu_budget_of`]). `None` without a ratio, or on a host whose CPUs cannot be counted.
pub fn cpu_budget(cfg: &crate::config::Config) -> Option<u32> {
    cpu_budget_of(
        crate::node::online_cpus(),
        cfg.executor.schedule.cpu_overcommit?,
    )
}

/// `online` CPUs times `ratio`, rounded down and at least one; `None` for no CPUs.
pub fn cpu_budget_of(online: u32, ratio: f64) -> Option<u32> {
    // A float-to-int `as` saturates, and the config refuses a ratio that is not positive.
    (online > 0).then(|| ((f64::from(online) * ratio) as u32).max(1))
}

/// `"<n>G"` as an exact size, or `"<n>%"` as a share of `host_total_mib`.
fn parse_budget_mib(raw: &str, host_total_mib: Option<u64>) -> Result<u64> {
    let Some(percent) = raw.strip_suffix('%') else {
        if !raw.ends_with('G') {
            bail!("expected <n>G or <n>%");
        }
        return parse_gib(raw)
            .context("expected <n>G or <n>%")?
            .checked_mul(1024)
            .context("size is absurdly large");
    };
    let percent: u64 = percent.parse().context("expected <n>%")?;
    if !(1..=100).contains(&percent) {
        bail!("a percentage budget must be between 1% and 100%");
    }
    let total_mib = host_total_mib
        .context("cannot read MemTotal from /proc/meminfo to resolve a percentage")?;
    // Guest sizes are whole GiB, so the share is one too. Round it *up*, so 50% of a nominal
    // 32 GiB runner — whose MemTotal is always somewhat under 32 GiB — still admits the two 8G
    // jobs the operator asked for rather than one; and cap it at the whole GiB the host really
    // has, so 100% cannot round past the machine.
    let gib = (total_mib.checked_mul(percent))
        .context("size is absurdly large")?
        .div_ceil(100 * 1024)
        .min(total_mib / 1024);
    if gib == 0 {
        bail!("this host has under 1 GiB to give a percentage budget");
    }
    Ok(gib * 1024)
}

/// "<n>G" (GiB) — the only size format the sizing variables accept
pub fn parse_gib(s: &str) -> Result<u64> {
    let n = s
        .strip_suffix('G')
        .ok_or_else(|| anyhow!("expected <n>G"))?
        .parse::<u64>()?;
    if n == 0 {
        bail!("expected a non-zero size");
    }
    Ok(n)
}

/// Split "a.b.c.d/prefix" into (ip, prefix).
fn split_cidr(cidr: &str) -> Result<(String, u32)> {
    let (ip, p) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("net.ip {cidr:?} is not CIDR (a.b.c.d/prefix)"))?;
    let prefix: u32 = p
        .parse()
        .ok()
        .filter(|p| *p <= 32)
        .with_context(|| format!("invalid prefix in {cidr:?}"))?;
    Ok((ip.to_string(), prefix))
}

/// IPv4 prefix length → dotted netmask, for the kernel `ip=` autoconf param.
fn prefix_to_netmask(prefix: u32) -> String {
    let bits: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    };
    format!(
        "{}.{}.{}.{}",
        (bits >> 24) & 0xff,
        (bits >> 16) & 0xff,
        (bits >> 8) & 0xff,
        bits & 0xff
    )
}

/// The pid of the job's supervisor, or `None` if the pidfile is absent or unparseable,
/// or if its pid no longer belongs to this job (`pid_running`'s pid-reuse guard).
pub fn live_supervisor_pid(ctx: &JobCtx) -> Option<i32> {
    live_supervisor_pid_in(&ctx.job_dir)
}

/// The supervisor of the job in `job_dir` while its pid still names the job dir; `None` for a
/// job dir with no pidfile, or none at all. A pidfile that cannot be read is an error.
pub(crate) fn live_supervisor_in(job_dir: &Path) -> Result<Option<i32>> {
    let pidfile = JobCtx::supervisor_pidfile_in(job_dir);
    let pid = match std::fs::read_to_string(&pidfile) {
        Ok(text) => text.trim().parse().ok(),
        // Not started yet, cleaned up, or not a job dir.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            None
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", pidfile.display())),
    };
    Ok(pid.filter(|&pid| pid_running(pid, job_dir)))
}

/// [`live_supervisor_pid`] of the job in `job_dir`.
pub fn live_supervisor_pid_in(job_dir: &Path) -> Option<i32> {
    let pid = read_pidfile(&JobCtx::supervisor_pidfile_in(job_dir))?;
    pid_running(pid, job_dir).then_some(pid)
}

/// The job dirs under `jobs_dir` whose supervisor is alive, each with its pid: each job dir's
/// recorded supervisor, counted only while that pid still names the job dir
/// ([`live_supervisor_pid_in`]). A job dir left behind by a failed cleanup counts only
/// if its supervisor — and so its VM — is still up; dot-directories are shared state, not
/// jobs. A directory or a supervisor's pidfile that cannot be read is an error, never a job
/// left out.
pub fn live_job_supervisors(jobs_dir: &Path) -> Result<Vec<(PathBuf, i32)>> {
    let entries = match std::fs::read_dir(jobs_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", jobs_dir.display())),
    };
    let mut out = Vec::new();
    for e in entries {
        let e = e.with_context(|| format!("reading {}", jobs_dir.display()))?;
        if e.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let dir = e.path();
        if let Some(pid) = live_supervisor_in(&dir)? {
            out.push((dir, pid));
        }
    }
    Ok(out)
}

/// Signal the job's supervisor and wait for it to go — everything it owns (the
/// switch, forwards, the VMM after its graceful guest shutdown)
/// follows, by its TERM handler or by PDEATHSIG. Idempotent: tolerates a missing
/// or stale pidfile (the job-dir cmdline tag guards against pid reuse).
pub fn stop_supervisor(ctx: &JobCtx) {
    let Some(pid) = live_supervisor_pid(ctx) else {
        return;
    };
    unsafe { libc::kill(pid, libc::SIGTERM) };
    // the supervisor's own teardown runs the graceful guest shutdown; give it
    // that budget, the switch drain, and margin for the VMM fallback shutdown steps.
    let grace = Duration::from_secs(ctx.cfg.executor.vm.shutdown_timeout_secs + 15)
        + crate::run::SWITCH_STOP;
    if !wait_gone(pid, &ctx.job_dir, grace) {
        unsafe { libc::kill(pid, libc::SIGKILL) };
        wait_gone(pid, &ctx.job_dir, Duration::from_secs(3));
    }
}

/// Gracefully stop the supervisor's own VMM child: SIGTERM, which the libkrun boot child
/// turns into an ACPI power-button press, then SIGKILL once the timeout passes. What its
/// threads were doing is recorded first, for a job stopped because it hung.
fn graceful_vmm_stop(ctx: &JobCtx, child: &mut std::process::Child) {
    crate::vmmthreads::record(ctx, child.id());
    let timeout = Duration::from_secs(ctx.cfg.executor.vm.shutdown_timeout_secs);
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    if !wait_child_gone(child, timeout) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

pub fn cleanup(ctx: &JobCtx) -> Result<()> {
    stop_supervisor(ctx);
    crate::net::release(&ctx.cfg, &ctx.job_id, &ctx.job_dir);
    // After the supervisor is gone, so the freed budget is visible to the next job the
    // moment its entry disappears rather than while its VM is still shutting down.
    crate::admit::release(&ctx.admit_dir(), &ctx.job_id);
    // Before the job dir goes: the marker naming the archive directory is in it.
    crate::atop::compress_job_log(ctx);
    crate::vmmthreads::archive(ctx);
    // And the run phase's egress channels, which a placed job's report is read from.
    if let Some(record) = &ctx.egress_record {
        crate::egress_report::keep_run_channels(&ctx.job_dir, record);
    }
    // Before the job dir goes: the list of what it built in its private scope is in it.
    remove_private_builds(ctx.cfg.state_dir(), &ctx.job_dir);
    let local = ctx.cache_dest().local;
    if matches!(local, crate::jobctx::LocalScope::Private(_))
        && let Ok(root) = job_windows_root(&local)
    {
        remove_windows_scope(&root);
    }
    let removed = match std::fs::remove_dir_all(&ctx.job_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", ctx.job_dir.display())),
    };
    // A job killed mid-build leaves its staging dir behind, and nothing else may build here
    // again for a while: reclaim what dead jobs left, this one's included. Likewise images
    // idle past the cache's window, which otherwise go only when a job misses the cache.
    crate::image::sweep_orphaned_staging(ctx.cfg.state_dir(), crate::image::Leftovers::Quiet);
    crate::image::evict_idle_images(ctx.cfg.state_dir(), ctx.cfg.image_cache_idle());
    removed
}

/// Spawn a tied child (PDEATHSIG — it dies with this process, see
/// `spawn::spawn_tied`) with stdout+stderr appended to a log file. The
/// supervisor's spawn primitive: children need no pidfiles, killing the
/// supervisor cascades.
fn spawn_tied_logged(mut cmd: Command, log: &Path) -> Result<std::process::Child> {
    let logfile = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .with_context(|| format!("opening {}", log.display()))?;
    cmd.stdin(Stdio::null())
        .stdout(logfile.try_clone()?)
        .stderr(logfile);
    crate::spawn::spawn_tied(cmd).map_err(Into::into)
}

/// Spawn a long-lived child in its own process group (it must survive this
/// short-lived executor stage and never receive its signals), stdout+stderr
/// appended to a log file. The returned Child is never killed on drop; later
/// stages find the process again through its pidfile. Only the job supervisor is
/// spawned this way — everything else is its tied child.
fn spawn_detached(mut cmd: Command, log: &Path) -> Result<std::process::Child> {
    let logfile = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .with_context(|| format!("opening {}", log.display()))?;
    Ok(cmd
        .stdin(Stdio::null())
        .stdout(logfile.try_clone()?)
        .stderr(logfile)
        .process_group(0)
        .spawn()?)
}

/// The executor share a root is resolved for, which decides the guest-writable trees it must
/// stay out of.
#[derive(Clone, Copy)]
pub enum ShareRoot {
    /// `[executor.share] dir`.
    Workdir,
    /// `[executor] tools_dir`.
    Tools,
}

/// The most symlinks [`resolve_root`] follows, at any depth of a root and of the targets it
/// leads through, before giving up: the kernel's own limit for one lookup (`MAXSYMLINKS`).
const ROOT_LINK_HOPS: usize = 40;

/// A directory's identity: `(st_dev, st_ino)`.
type DirId = (u64, u64);

/// A host tree a job guest can write, in each form a path into it can take.
struct GuestTree {
    /// As configured, made absolute.
    configured: PathBuf,
    /// Where it resolves to, where it exists.
    canonical: Option<PathBuf>,
    /// Its root's identity, which also matches a bind mount of that root elsewhere.
    id: Option<DirId>,
}

impl GuestTree {
    /// A tree as configured: resolved as it stands. One that does not resolve (a checkout root
    /// no job has made yet) holds nothing a root could resolve into, so it is kept as
    /// configured.
    fn new(configured: &Path) -> Self {
        let canonical = std::fs::canonicalize(configured).ok();
        let id = canonical.as_deref().and_then(|c| dir_id(c).ok());
        Self::with(configured, canonical, id)
    }

    fn with(configured: &Path, canonical: Option<PathBuf>, id: Option<DirId>) -> Self {
        let configured =
            std::path::absolute(configured).unwrap_or_else(|_| configured.to_path_buf());
        GuestTree {
            configured,
            canonical,
            id,
        }
    }

    /// Whether the absolute path `p` lies in this tree, by either of its forms.
    fn holds(&self, p: &Path) -> bool {
        p.starts_with(&self.configured)
            || self.canonical.as_deref().is_some_and(|c| p.starts_with(c))
    }

    /// Whether this tree lies in the canonical directory `root`, by path. A bind mount of the
    /// tree's root somewhere below `root` is not recognised: that would take walking everything
    /// under it.
    fn inside(&self, root: &Path) -> bool {
        self.configured.starts_with(root)
            || self
                .canonical
                .as_deref()
                .is_some_and(|c| c.starts_with(root))
    }

    fn shown(&self) -> std::path::Display<'_> {
        self.canonical
            .as_deref()
            .unwrap_or(&self.configured)
            .display()
    }
}

/// Guest-writable host trees that a share root must neither lie in nor contain: the atop
/// archive when recording, host checkouts when `host_checkout` is on (the job's author
/// controls their contents, with or without an overlay), and, for the tools share only,
/// a read-write `[executor.share]`. Computed once per boot: [`GuestWritable::resolve_share`]
/// adds the resolved workdir tree, so the tools share is checked against the directory
/// actually served to the job.
pub struct GuestWritable(Vec<GuestTree>);

impl GuestWritable {
    /// The trees that bar either share: everything but the read-write `[executor.share]`.
    pub fn new(cfg: &crate::config::Config) -> Self {
        let ex = &cfg.executor;
        let mut trees = Vec::new();
        if crate::atop::enabled(cfg) {
            trees.push(GuestTree::new(&crate::atop::archive_root(cfg)));
        }
        if ex.host_checkout {
            trees.push(GuestTree::new(&cfg.checkout_root()));
        }
        GuestWritable(trees)
    }

    /// Resolve the `[executor.share]` root, then, when it is read-write, bar the tools share
    /// from the directory it resolved to.
    pub fn resolve_share(&mut self, share: &crate::config::Share) -> Result<PathBuf> {
        let (root, id) = resolve_root(&share.dir, &self.0)?;
        if !share.readonly {
            self.0
                .push(GuestTree::with(&share.dir, Some(root.clone()), Some(id)));
        }
        Ok(root)
    }

    /// Resolve a share root against these trees.
    pub fn resolve(&self, dir: &Path) -> Result<PathBuf> {
        Ok(resolve_root(dir, &self.0)?.0)
    }
}

/// Resolve a share root as a job boot does, for `vk check`: a tools root is barred from the
/// read-write `[executor.share]` as it resolves now, or as configured where it does not.
pub fn share_root(cfg: &crate::config::Config, dir: &Path, which: ShareRoot) -> Result<PathBuf> {
    let mut trees = GuestWritable::new(cfg);
    if let (ShareRoot::Tools, Some(share)) = (which, &cfg.executor.share)
        && !share.readonly
        && trees.resolve_share(share).is_err()
    {
        trees.0.push(GuestTree::new(&share.dir));
    }
    trees.resolve(dir)
}

/// Resolve a share root before passing it to the VMM, returning it canonical with its
/// identity. Both directory servers open it with `O_PATH | O_NOFOLLOW`, so a symlink root
/// serves the link itself and the guest sees an empty share. Resolved at each boot so
/// repointing a link (an atomic `tools_dir` swap) takes effect from the next job; a running
/// job keeps the tree it opened.
///
/// Whoever can replace a name on the way picks the host directory every later job is served —
/// writable for a read-write `[executor.share]`. So the path is walked one name at a time from
/// a descriptor — on `/` for an absolute path, on the working directory for a relative one,
/// which is trusted like `/` — and every name met, at any depth of the path or of a symlink's
/// target it leads through, is walked only
///
/// - where no other user can have made or swapped it (see [`vk_fs::entry_in`]), a directory as
///   much as a link, and
/// - when it is a link, or `..`, from a directory that lies in no guest-writable tree: not by
///   its path, and neither it nor any directory above it is a tree's root by identity. A link
///   there is the guest's to point, and a directory there the guest's to move.
///
/// `..` goes to the parent of the directory reached, as the kernel has it. The directory the
/// walk ends at may neither lie in a guest-writable tree, by the same test, nor hold one.
///
/// What that directory holds is trusted as configured: its own mode is not checked. A bind
/// mount of a directory *inside* a guest-writable tree is not detected, nor one of a tree's
/// root below the resolved root; one of a tree's root at or above a directory tested is. The
/// VMM reopens the returned path, so this vouches for what the path names now, not for what it
/// names by then. Directories are named from their descriptors, which needs `/proc` mounted
/// on the host.
///
/// The one place these rules live: the executor calls it at each boot and `vk check` through
/// [`share_root`], so a check passes exactly the roots a job would boot with.
fn resolve_root(dir: &Path, trees: &[GuestTree]) -> Result<(PathBuf, DirId)> {
    use std::os::fd::AsFd;
    let fd = walk_root(dir, trees)?;
    let (root, id) = fd_dir(fd.as_fd())?;
    if let Some(hit) = lies_in(fd.as_fd(), &root, id, trees)? {
        bail!("it resolves to {}", hit.shown(&root));
    }
    if let Some(tree) = trees.iter().find(|t| t.inside(&root)) {
        bail!(
            "it resolves to {}, which holds {}, a tree job guests can write",
            root.display(),
            tree.shown()
        );
    }
    Ok((root, id))
}

/// Walk `dir` to the directory it leads to, following links under [`resolve_root`]'s rules,
/// and return a descriptor on that directory.
fn walk_root(dir: &Path, trees: &[GuestTree]) -> Result<std::os::fd::OwnedFd> {
    use std::ffi::{OsStr, OsString};
    use std::os::fd::AsFd;
    use std::path::Component;
    // The names still to walk, the next one last.
    fn push(todo: &mut Vec<OsString>, path: &Path) {
        let names: Vec<OsString> = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(name) => Some(name.to_os_string()),
                Component::ParentDir => Some("..".into()),
                Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
            })
            .collect();
        todo.extend(names.into_iter().rev());
    }
    let slash = || vk_fs::open_dir(Path::new("/"));
    // The directory reached, as a descriptor and, for messages, as a path.
    let (mut fd, mut at) = if dir.is_absolute() {
        (slash()?, PathBuf::from("/"))
    } else {
        let cwd = std::env::current_dir().context("reading the working directory")?;
        (vk_fs::open_dir(Path::new("."))?, cwd)
    };
    let mut todo = Vec::new();
    push(&mut todo, dir);
    // The last link followed, to name the hop a failure is on.
    let mut via: Option<PathBuf> = None;
    let mut hops = 0;
    // Why a name was refused: where it stands, the entry there being anyone's to replace.
    let replaceable = |what: &str, next: &Path, at: &Path| {
        anyhow!(
            "refusing to {what} {}: {} lets other users replace it (a path is walked only \
             through directories writable by no one but this user or root, or sticky ones \
             where the entry is owned by this user or root)",
            next.display(),
            at.display()
        )
    };
    while let Some(name) = todo.pop() {
        let next = at.join(&name);
        let cannot = |e: anyhow::Error| match &via {
            Some(link) => anyhow!(
                "cannot open {} (through the link {}): {}",
                next.display(),
                link.display(),
                e.root_cause()
            ),
            None => anyhow!("cannot open {}: {}", next.display(), e.root_cause()),
        };
        if name == ".." {
            // A directory in a guest-writable tree is the guest's to move, and its parent
            // with it.
            if !trees.is_empty() {
                let (holder, id) = fd_dir(fd.as_fd())?;
                if let Some(hit) = lies_in(fd.as_fd(), &holder, id, trees)? {
                    bail!("refusing to take `..` from {}", hit.shown(&holder));
                }
            }
            fd = vk_fs::open_dir_in(fd.as_fd(), OsStr::new("..")).map_err(cannot)?;
            at.pop();
            continue;
        }
        let entry = vk_fs::entry_in(fd.as_fd(), &name).map_err(cannot)?;
        let Some(target) = entry.link else {
            if !entry.ours {
                return Err(replaceable("walk through", &next, &at));
            }
            // Not a link, so a directory or nothing to walk through: `O_NOFOLLOW` refuses a
            // name that has become a link since, rather than following it unchecked.
            fd = vk_fs::open_dir_in(fd.as_fd(), &name).map_err(cannot)?;
            at = next;
            continue;
        };
        hops += 1;
        if hops > ROOT_LINK_HOPS {
            bail!(
                "more than {ROOT_LINK_HOPS} symlinks, the last {}",
                next.display()
            );
        }
        if !entry.ours {
            return Err(replaceable("follow the symlink", &next, &at));
        }
        if !trees.is_empty() {
            let (holder, id) = fd_dir(fd.as_fd())?;
            if let Some(hit) = lies_in(fd.as_fd(), &holder, id, trees)? {
                bail!(
                    "refusing to follow the symlink {}: {}",
                    next.display(),
                    hit.shown(&holder)
                );
            }
        }
        if target.as_os_str().is_empty() {
            bail!("the symlink {} is empty", next.display());
        }
        if target.is_absolute() {
            fd = slash()?;
            at = PathBuf::from("/");
        }
        push(&mut todo, &target);
        via = Some(next);
    }
    Ok(fd)
}

/// How a directory lies in a guest-writable tree: `above` is `None` when the directory itself
/// is inside the tree, or the directory above it that is the tree's root by identity.
struct TreeHit<'t> {
    tree: &'t GuestTree,
    above: Option<PathBuf>,
}

impl TreeHit<'_> {
    /// The hit, for an error about the directory `dir`.
    fn shown(&self, dir: &Path) -> String {
        let (dir, tree) = (dir.display(), self.tree.shown());
        match &self.above {
            None => format!("{dir}, inside {tree}, which job guests can write"),
            Some(above) => format!(
                "{dir}, inside {tree}, which job guests can write: {} is that tree's root",
                above.display()
            ),
        }
    }
}

/// Whether the directory open on `fd`, at `path` with identity `id`, lies in a guest-writable
/// tree: by path, or with it or a directory above it being a tree's root by identity. The
/// directories above are reached by `..` from the descriptor, not by the path.
fn lies_in<'t>(
    fd: std::os::fd::BorrowedFd<'_>,
    path: &Path,
    id: DirId,
    trees: &'t [GuestTree],
) -> Result<Option<TreeHit<'t>>> {
    use std::os::fd::AsFd;
    if let Some(tree) = trees.iter().find(|t| t.holds(path) || t.id == Some(id)) {
        return Ok(Some(TreeHit { tree, above: None }));
    }
    if trees.iter().all(|t| t.id.is_none()) {
        return Ok(None);
    }
    let up = std::ffi::OsStr::new("..");
    let mut cur = vk_fs::open_dir_in(fd, up)?;
    let mut below = id;
    for above in path.ancestors().skip(1) {
        let cur_id = fd_id(cur.as_fd())?;
        // `/` is its own parent.
        if cur_id == below {
            break;
        }
        if let Some(tree) = trees.iter().find(|t| t.id == Some(cur_id)) {
            return Ok(Some(TreeHit {
                tree,
                above: Some(above.to_path_buf()),
            }));
        }
        below = cur_id;
        cur = vk_fs::open_dir_in(cur.as_fd(), up)?;
    }
    Ok(None)
}

fn dir_id(path: &Path) -> Result<DirId> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    Ok((m.dev(), m.ino()))
}

fn fd_proc(fd: std::os::fd::BorrowedFd<'_>) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

fn fd_id(fd: std::os::fd::BorrowedFd<'_>) -> Result<DirId> {
    dir_id(&fd_proc(fd))
}

/// The path of the directory open on `fd`, and its identity, read from the descriptor through
/// `/proc`. The path is checked to still name that directory, which also rules out a removed
/// one.
fn fd_dir(fd: std::os::fd::BorrowedFd<'_>) -> Result<(PathBuf, DirId)> {
    let proc = fd_proc(fd);
    let path = std::fs::read_link(&proc).with_context(|| format!("reading {}", proc.display()))?;
    let id = dir_id(&proc)?;
    if dir_id(&path).ok() == Some(id) {
        return Ok((path, id));
    }
    // The kernel names a removed directory by the path it had, with this appended.
    if let Some(gone) = path.as_os_str().as_bytes().strip_suffix(b" (deleted)") {
        bail!(
            "{} was removed while it was being resolved",
            Path::new(std::ffi::OsStr::from_bytes(gone)).display()
        );
    }
    bail!("{} changed while it was being resolved", path.display());
}

fn read_pidfile(path: &Path) -> Option<i32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// A recorded pid counts as ours only while one of its arguments is exactly the job dir —
/// guards the kill/wait logic against pid reuse after a crash. Compared as whole arguments
/// and as bytes: a substring of the command line would also match `/jobs/12` inside
/// `/jobs/123`.
fn pid_running(pid: i32, job_dir: &Path) -> bool {
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    cmdline
        .split(|&b| b == 0)
        .any(|arg| arg == job_dir.as_os_str().as_bytes())
}

fn wait_gone(pid: i32, job_dir: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while pid_running(pid, job_dir) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    true
}

/// Free space under which the job dirs' filesystem counts as full: the overlay's metadata and
/// the agent's initramfs alone take more.
const FULL_BELOW: u64 = 16 * 1024 * 1024;

/// Free inodes under which the job dirs' filesystem counts as full: a job dir alone takes
/// a couple of dozen.
const FULL_INODES_BELOW: u64 = 64;

/// Whether `space` has next to no bytes or inodes left.
fn exhausted(space: &crate::usage::FsSpace) -> bool {
    space.avail < FULL_BELOW || inodes_exhausted(space)
}

fn inodes_exhausted(space: &crate::usage::FsSpace) -> bool {
    space.files > 0 && space.files_avail < FULL_INODES_BELOW
}

/// The figures of the filesystem holding the job dirs, if it has next to nothing left. A
/// quota does not show in them, so an exhausted one goes unnoticed here; a write it refuses
/// is still named by [`name_full_fs`].
fn jobs_fs_full(ctx: &JobCtx) -> Option<crate::usage::FsSpace> {
    // A filesystem statvfs cannot read goes undiagnosed: the diagnosis is an extra, and the
    // caller's own error stands without it.
    crate::usage::fs_space(ctx.jobs_dir())
        .ok()
        .filter(exhausted)
}

/// Why the job dirs' filesystem has no room, if it has none: its figures where they show it
/// full, else what it answers a small write into the job dir — a quota, or a btrfs out of
/// metadata space, does not show in the figures.
fn jobs_fs_no_room(ctx: &JobCtx) -> Option<String> {
    if let Some(space) = jobs_fs_full(ctx) {
        return Some(full_fs(ctx.jobs_dir(), space));
    }
    let probe = ctx.job_dir.join(".space-probe");
    use std::io::Write;
    let wrote = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|mut f| f.write_all(&[0u8; 4096]));
    // Best effort: the job dir, probe and all, goes at cleanup.
    let _ = std::fs::remove_file(&probe);
    let kind = wrote.err()?.kind();
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    matches!(kind, StorageFull | QuotaExceeded)
        .then(|| no_room(kind, ctx.jobs_dir()))
        .flatten()
}

/// Whether a failure to set up the atop archive fails the job: only one that found the job
/// dirs' filesystem full (`kind` is [`storage_full`]'s). `on_jobs_fs` is whether the failed
/// write was to that filesystem; for one that was not, `jobs_full` asks whether it is full all
/// the same. A full archive elsewhere costs the job only its statistics.
fn atop_failure_is_fatal(
    kind: Option<std::io::ErrorKind>,
    on_jobs_fs: bool,
    jobs_full: impl FnOnce() -> bool,
) -> bool {
    kind.is_some() && (on_jobs_fs || jobs_full())
}

/// The kind of `e` if it is a write refused for want of space or quota.
fn storage_full(e: &anyhow::Error) -> Option<std::io::ErrorKind> {
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    e.chain().find_map(|c| {
        c.downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind)
            .filter(|kind| matches!(kind, StorageFull | QuotaExceeded))
    })
}

/// Whether `a` and `b` are on the same filesystem. `b` may not exist yet, so its nearest
/// existing ancestor answers for it.
fn same_fs(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &Path| {
        p.ancestors()
            .find_map(|p| std::fs::metadata(p).ok())
            .map(|m| m.dev())
    };
    matches!((dev(a), dev(b)), (Some(x), Some(y)) if x == y)
}

/// `e` led by `dir`, the directory whose filesystem it filled, and what that filesystem ran out
/// of: a bare `ENOSPC` names neither, and the job dir holding the file is gone by the time
/// anyone reads the trace. Any other error, or one whose filesystem cannot be read, comes back
/// as it is.
fn name_full_fs(e: anyhow::Error, dir: &Path) -> anyhow::Error {
    match storage_full(&e).and_then(|kind| no_room(kind, dir)) {
        Some(lead) => e.context(lead),
        None => e,
    }
}

/// What the filesystem holding `dir` ran out of, for a write refused with `kind`
/// (`StorageFull` or `QuotaExceeded`).
fn no_room(kind: std::io::ErrorKind, dir: &Path) -> Option<String> {
    match kind {
        // statvfs does not see quotas: its figures would show a filesystem with room.
        std::io::ErrorKind::QuotaExceeded => {
            Some(format!("{} is over its disk quota", dir.display()))
        }
        // Figures statvfs cannot read give no lead: the caller's error stands as it came.
        _ => crate::usage::fs_space(dir)
            .ok()
            .map(|space| full_fs(dir, space)),
    }
}

/// How full the filesystem holding `dir` is, in inodes where those ran out with bytes left.
/// Figures that show room (space freed since, or a btrfs out of metadata space) get "ran out
/// of space" rather than "is full".
fn full_fs(dir: &Path, space: crate::usage::FsSpace) -> String {
    if inodes_exhausted(&space) && space.avail >= FULL_BELOW {
        return format!(
            "{} is out of inodes ({} of {} used)",
            dir.display(),
            space.files_used(),
            space.files
        );
    }
    format!(
        "{} {} ({} of {} used)",
        dir.display(),
        match exhausted(&space) {
            true => "is full",
            false => "ran out of space",
        },
        crate::usage::fmt_bytes(space.used()),
        crate::usage::fmt_bytes(space.total)
    )
}

/// Dump the end of the serial console to stderr — the only useful trace when the
/// guest never brings virtkit-agent up.
fn log_tail(path: &Path, lines: usize) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let all: Vec<&str> = text.lines().collect();
    let tail = &all[all.len().saturating_sub(lines)..];
    if !tail.is_empty() {
        eprintln!("--- console tail ({}) ---", path.display());
        for line in tail {
            eprintln!("{line}");
        }
        eprintln!("--- end console tail ---");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mock keeper stops its VM on SIGPWR. SIGKILL would leave the VM holding stdout open.
    #[test]
    fn a_jobs_service_vms_end_with_it() {
        use std::io::{BufRead as _, Read as _};
        let script = "trap 'kill $!; wait $!; exit 0' PWR; sleep 3600 & echo; wait";
        let mut keeper = Command::new("sh")
            .args(["-c", script])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(keeper.stdout.take().unwrap());
        out.read_line(&mut String::new()).unwrap();
        drop(Helpers {
            children: vec![keeper],
            switch_pid: None,
            captures: Default::default(),
        });
        assert_eq!(out.read_to_end(&mut Vec::new()).unwrap(), 0);
    }

    /// A protocol mismatch must report both versions and the fix.
    #[test]
    fn a_job_agent_must_speak_this_protocol() {
        let want = vk_core::messages::PROTOCOL_VERSION;
        check_agent_protocol(want).unwrap();
        for got in [0, 4, want + 1] {
            let err = check_agent_protocol(got).unwrap_err().to_string();
            assert!(err.contains(&format!("v{got} ")), "{err}");
            assert!(err.contains(&format!("vk v{want} ")), "{err}");
            assert!(err.contains("[build].agent"), "{err}");
            assert!(!err.contains("bundle"), "{err}");
        }
    }

    /// A job says why its build cache is off once, whatever builds follow.
    #[test]
    fn a_job_says_once_why_its_build_cache_is_off() {
        let dir = std::env::temp_dir().join(format!("vk-cache-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(first_cache_off(&dir));
        assert!(!first_cache_off(&dir));
        // No job dir to mark: said each time rather than never.
        assert!(first_cache_off(&dir.join("absent")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A job's Windows cache is scoped under the unscoped cache. Removing a private scope
    /// removes its whole cache and nothing outside it.
    #[test]
    fn a_jobs_windows_cache_is_its_scopes() {
        use crate::jobctx::LocalScope;
        let tmp = std::env::temp_dir().join(format!("vk-win-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let shared = tmp.join("windows");
        assert_eq!(windows_root_in(&shared, &LocalScope::Unscoped), shared);
        let mine = windows_root_in(&shared, &LocalScope::Private("ab12".into()));
        assert_eq!(mine, shared.join("scopes/ab12"));
        assert_eq!(
            windows_root_in(&shared, &LocalScope::Shared("cd34".into())),
            shared.join("scopes/cd34")
        );
        let layer = mine.join("layers/k");
        let kept = shared.join("layers/k");
        for d in [&layer, &kept] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(layer.join("disk.qcow2"), b"x").unwrap();
        remove_windows_scope(&mine);
        assert!(!mine.exists() && kept.exists());
        // Gone already: nothing to do.
        remove_windows_scope(&mine);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Removing a private scope is tried again on an error, but never on another directory that
    /// took its name meanwhile.
    #[test]
    fn removing_a_scope_leaves_another_that_took_its_name() {
        let tmp = vk_testtmp::Scratch::dir("vk-win-scope-replaced");
        let (mine, away) = (tmp.join("scopes/ab12"), tmp.join("away"));
        std::fs::create_dir_all(mine.join("layers")).unwrap();
        let mut tries = 0;
        remove_windows_scope_with(&mine, || {
            tries += 1;
            if tries == 1 {
                std::fs::rename(&mine, &away).unwrap();
                std::fs::create_dir_all(mine.join("layers/theirs")).unwrap();
            }
        });
        assert!(tries > 1);
        assert!(mine.join("layers/theirs").exists());
    }

    /// The supervisor's installed systems read a pulled layer from the cache prepare checked it
    /// in, though another has its path since. The supervisor is this test, run again.
    #[test]
    fn a_supervisor_reads_the_chunk_directories_prepare_held() {
        const TEST: &str = "vm::tests::a_supervisor_reads_the_chunk_directories_prepare_held";
        const ROOT: &str = "VK_TEST_WINDOWS_ROOT";
        let layer = |root: &Path| root.join("layers/k/disk.vk_ro_img");
        let held_by = |root: &Path, dirs: &ChunkDirs| {
            let held = prepared_windows(root, &root.join("job.qcow2"), dirs).unwrap();
            held.expect("the job's disk stands on the layer").chunk_dirs
        };
        let reads = |root: &Path, dirs: &ChunkDirs, name: &str| {
            let dir = dirs.get(&layer(root)).unwrap();
            dir.same(&vk_fs::Dir::open(&root.join(name)).unwrap())
                .unwrap()
        };
        if let Some(root) = std::env::var_os(ROOT).map(PathBuf::from) {
            let dirs = held_by(&root, &handed_chunk_dirs().unwrap());
            assert!(reads(&root, &dirs, "away"));
            assert!(handed_chunk_dirs().is_err(), "taken once");
            // SAFETY: this test alone runs in the process.
            unsafe { std::env::set_var(CHUNK_DIRS_ENV, std::ffi::OsStr::from_bytes(b"[\xff")) };
            assert!(handed_chunk_dirs().is_err(), "not what a prepare writes");
            return;
        }

        let tmp = vk_testtmp::Scratch::dir("prepare-chunk-dirs");
        let (root, chunks) = (&*tmp, tmp.join("chunks"));
        std::fs::create_dir(&chunks).unwrap();
        let view = layer(root);
        crate::registry::write_vk_ro_img(&view, 1 << 20, 0, &chunks, &[]).unwrap();
        vk_disk::qcow2::create_overlay(&root.join("job.qcow2"), &view).unwrap();
        let dirs = held_by(root, &ChunkDirs::default());
        assert!(reads(root, &dirs, "chunks"));
        std::fs::rename(&chunks, tmp.join("away")).unwrap();
        std::fs::create_dir(&chunks).unwrap();

        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", TEST]).env(ROOT, root);
        hand_chunk_dirs(&mut cmd, dirs).unwrap();
        let out = cmd.output().unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("1 passed"), "{said}");
    }

    /// A job's cleanup removes what it built in its private scope, and only build-tier
    /// entries: a name in the list that is not a fingerprint reaches nothing.
    #[test]
    fn a_jobs_private_builds_go_with_it() {
        let tmp = std::env::temp_dir().join(format!("vk-private-builds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let (state, job) = (tmp.join("state"), tmp.join("job"));
        let mine = crate::ensure::build_tier_dir(&state, Some("mine"), "k");
        let shared = crate::ensure::build_tier_dir(&state, None, "k");
        for d in [&mine, &shared, &job, &tmp.join("outside")] {
            std::fs::create_dir_all(d).unwrap();
        }
        // As a build leaves an entry: dated by its use.
        std::fs::write(mine.join(".used"), b"").unwrap();
        note_private_build(&job, &mine).unwrap();
        note_private_build(&job, &mine).unwrap();
        let noted = std::fs::read_to_string(job.join(PRIVATE_BUILDS)).unwrap();
        assert_eq!(noted.lines().count(), 1, "noted once: {noted}");
        let mut list = std::fs::OpenOptions::new()
            .append(true)
            .open(job.join(PRIVATE_BUILDS))
            .unwrap();
        std::io::Write::write_all(&mut list, b"../../outside\n\n").unwrap();
        remove_private_builds(&state, &job);
        assert!(!mine.exists());
        assert!(shared.exists() && tmp.join("outside").exists());
        // Nothing listed, nothing to do.
        remove_private_builds(&state, &tmp.join("none"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    use crate::config::Config;
    use crate::jobctx::JobCtx;

    /// Under `"job"` the guest gets the job's token or nothing, never the node's credential,
    /// whatever `proxy_guests` says; under `"node"` it gets the node's only with `proxy_guests`;
    /// under `"job-or-node"` a job no hub placed gets the guests' token.
    #[test]
    fn the_guest_proxy_lends_the_job_token_or_nothing_under_job() {
        let rg = |toml: &str| -> crate::config::Registry {
            let cfg: Config = toml::from_str(&format!("[registry]\n{toml}")).unwrap();
            cfg.registry.unwrap()
        };
        let job = vk_hub_proto::dispatch::JobRegistry {
            registry_id: "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708".into(),
            token: "vkt_x.y".into(),
            expires_at: 99,
            grants: Vec::new(),
            cache_repo: None,
            pipeline_prefix: None,
            areas: vec![],
            build_prefix: None,
            media: None,
            dirs: Vec::new(),
            space: None,
            artifacts: None,
        };
        let remote_job =
            rg("repo = \"reg.example/t\"\nguest_credential = \"job\"\nproxy_guests = true\n");
        assert_eq!(
            guest_proxy(Some(&remote_job), Some(&job), true),
            GuestProxy::Job(Some(&job))
        );
        assert_eq!(
            guest_proxy(Some(&remote_job), None, true),
            GuestProxy::Job(None)
        );
        let local_job =
            rg("repo = \"/srv/store\"\nguest_credential = \"job\"\nproxy_guests = true\n");
        assert_eq!(
            guest_proxy(Some(&local_job), Some(&job), true),
            GuestProxy::None
        );
        let node = rg("repo = \"reg.example/t\"\nproxy_guests = true\n");
        assert_eq!(guest_proxy(Some(&node), Some(&job), true), GuestProxy::Node);
        let plain = rg("repo = \"reg.example/t\"\n");
        assert_eq!(
            guest_proxy(Some(&plain), Some(&job), true),
            GuestProxy::None
        );
        assert_eq!(guest_proxy(None, Some(&job), true), GuestProxy::None);
        // `"job"` refuses a job no hub placed; `"job-or-node"` lends it the guests' token, and
        // a placed job its own token or nothing, never the guests'.
        assert_eq!(
            guest_proxy(Some(&remote_job), None, false),
            GuestProxy::Job(None)
        );
        let either = rg(
            "repo = \"reg.example/t\"\nguest_credential = \"job-or-node\"\nproxy_guests = true\n",
        );
        assert_eq!(guest_proxy(Some(&either), None, false), GuestProxy::Guests);
        assert_eq!(
            guest_proxy(Some(&either), Some(&job), true),
            GuestProxy::Job(Some(&job))
        );
        assert_eq!(
            guest_proxy(Some(&either), None, true),
            GuestProxy::Job(None)
        );
        let local_either = rg("repo = \"/srv/store\"\nguest_credential = \"job-or-node\"\n");
        assert_eq!(
            guest_proxy(Some(&local_either), None, false),
            GuestProxy::None
        );
    }

    /// What a VM's `vk-agent exec --service` may ask of its host: an exec into one of its own
    /// services, with the host `vk exec`'s flags. Any other `vk` command, a service the VM does
    /// not have, a name that would leave its dir, a flag where the name goes, a command not
    /// after `--`, and a caller that is not a service exec request are refused, before anything
    /// is dialed.
    #[test]
    fn a_vms_service_exec_reaches_only_its_own_services() {
        let job = crate::qga::testutil::TempDir::new("service-exec");
        std::fs::create_dir_all(job.0.join("svc-db")).unwrap();
        std::fs::create_dir_all(job.0.join("other")).unwrap();
        // A link named like a service is not one: it could name another run's.
        std::os::unix::fs::symlink(job.0.join("other"), job.0.join("svc-linked")).unwrap();
        // Nor is a link where a service's socket goes, or a service with none.
        let socket = |svc: &str| {
            job.0
                .join(svc)
                .join(format!("vsock.sock_{}", crate::units::VSOCK_PORT))
        };
        let _listener = std::os::unix::net::UnixListener::bind(socket("svc-db")).unwrap();
        std::fs::create_dir_all(job.0.join("svc-relinked")).unwrap();
        std::os::unix::fs::symlink(socket("svc-db"), socket("svc-relinked")).unwrap();
        std::fs::create_dir_all(job.0.join("svc-down")).unwrap();
        let argv = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for asked in [
            argv(&["sh", "-c", "id"]),
            argv(&["vk", "run", "alpine"]),
            argv(&["vk", "exec", "--service", "web", "--", "true"]),
            argv(&["vk", "exec", "--service", "../other", "--", "true"]),
            argv(&["vk", "exec", "--service=../other", "--", "true"]),
            argv(&["vk", "exec", "--service", "..", "--", "true"]),
            argv(&["vk", "exec", "--service", "-x", "--", "true"]),
            argv(&["vk", "exec", "--service", "db", "true"]),
            argv(&["vk", "exec", "--service", "db", "-b", "-t", "--", "true"]),
            argv(&["vk", "exec", "--", "true"]),
            argv(&["vk", "exec", "--service", "linked", "--", "true"]),
            argv(&["vk", "exec", "--service", "relinked", "--", "true"]),
            argv(&["vk", "exec", "--service", "down", "--", "true"]),
        ] {
            let refused = service_request(&job.0, HostForms::EXEC, &asked).map(|_| ());
            assert_eq!(refused, Err(std::process::ExitCode::from(2)), "{asked:?}");
        }

        let req = service_request(
            &job.0,
            HostForms::EXEC,
            &argv(&[
                "vk",
                "exec",
                "--service",
                "db",
                "-t",
                "--user",
                "pg",
                "--dir",
                "/srv",
                "--env",
                "A=1",
                "--clear-env",
                "--",
                "psql",
                "-c",
                "select 1",
            ]),
        )
        .unwrap();
        let vk_core::addr::SocketAddr::VsockAuto { path, .. } = &req.addr else {
            panic!("a service's exec address is vsock-auto: {:?}", req.addr)
        };
        assert_eq!(path, &job.0.join("svc-db/vsock.sock"));
        assert!(req.tty && req.clear_env && !req.background);
        assert_eq!(req.user.as_deref(), Some("pg"));
        assert_eq!(req.workdir.as_deref(), Some("/srv"));
        assert_eq!(req.env, ["A=1"]);
        assert_eq!(
            (req.program.as_str(), req.args),
            ("psql", argv(&["-c", "select 1"]))
        );
        let req = service_request(
            &job.0,
            HostForms::EXEC,
            &argv(&["vk", "exec", "--service", "db", "-b", "--", "x"]),
        )
        .unwrap();
        assert!(req.background);
    }

    /// A VM's host command channel runs only the forms its wrapper was given: an exec request
    /// with `exec`, never with `build` alone; a `vk-agent build` request with `build` only.
    #[test]
    fn a_vms_host_command_channel_runs_only_the_forms_it_allows() {
        let job = crate::qga::testutil::TempDir::new("host-forms");
        std::fs::create_dir_all(job.0.join("svc-db")).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(
            job.0
                .join("svc-db")
                .join(format!("vsock.sock_{}", crate::units::VSOCK_PORT)),
        )
        .unwrap();
        let argv = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let exec = argv(&["vk", "exec", "--service", "db", "--", "true"]);
        let build = argv(&["vk", "build", "--as", "runner"]);
        let capture = argv(&["vk", "snapshot", "--offline", "--as", "lab", "--", "db"]);
        let refused = Err(std::process::ExitCode::from(2));
        let exec_only: HostForms = "exec".parse().unwrap();
        let build_only: HostForms = "build".parse().unwrap();
        let both: HostForms = "exec,build".parse().unwrap();
        assert_eq!(exec_only, HostForms::EXEC);
        let is_exec = |r: Result<HostRequest, _>| matches!(r, Ok(HostRequest::Exec(_)));
        let is_build = |r: Result<HostRequest, _>| matches!(r, Ok(HostRequest::Build(_)));
        let is_capture = |r: Result<HostRequest, _>| matches!(r, Ok(HostRequest::Capture(_)));
        assert!(is_exec(host_request(&job.0, exec_only, &exec)));
        assert!(is_exec(host_request(&job.0, both, &exec)));
        assert_eq!(host_request(&job.0, build_only, &exec).map(|_| ()), refused);
        assert_eq!(host_request(&job.0, exec_only, &build).map(|_| ()), refused);
        assert!(is_build(host_request(&job.0, build_only, &build)));
        assert!(is_build(host_request(&job.0, both, &build)));
        let denied = host_request(&job.0, exec_only, &capture).map(|_| ());
        assert_eq!(denied, refused);
        assert!(is_capture(host_request(&job.0, build_only, &capture)));
        assert!(is_capture(host_request(&job.0, both, &capture)));
        // One of those that does not parse is refused, never taken for an exec.
        for bad in [
            argv(&["vk", "build", "--as", "Runner"]),
            argv(&["vk", "snapshot", "--as", "lab", "--", "db"]),
        ] {
            assert_eq!(host_request(&job.0, both, &bad).map(|_| ()), refused);
        }
        // What `service_exec_command` passes is what the wrapper reads back.
        for forms in [exec_only, build_only, both] {
            assert_eq!(forms.to_string().parse::<HostForms>(), Ok(forms));
        }
        assert_eq!(both.to_string(), "exec,build");
        for bad in ["", "exec,", "shell", "exec,shell", "EXEC"] {
            assert!(bad.parse::<HostForms>().is_err(), "{bad:?}");
        }
    }

    /// A job's guest is offered `vk-agent build` when the node offers it and the job's start
    /// names a pipeline namespace with a token to publish there.
    #[test]
    fn guest_build_is_offered_to_a_job_with_a_pipeline_namespace() {
        let env = [("CUSTOM_ENV_CI_JOB_ID".to_string(), "7".to_string())];
        let ctx = |cfg: Config, prefix: Option<&str>, token: &str| {
            let mut ctx = JobCtx::for_env(cfg, &env).unwrap();
            ctx.job_registry = Some(vk_hub_proto::dispatch::JobRegistry {
                registry_id: "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708".into(),
                token: token.into(),
                expires_at: u64::MAX,
                grants: Vec::new(),
                cache_repo: None,
                pipeline_prefix: prefix.map(str::to_string),
                areas: vec![],
                build_prefix: None,
                media: None,
                dirs: Vec::new(),
                space: None,
                artifacts: None,
            });
            ctx
        };
        let cfg = |toml: &str| toml::from_str::<Config>(toml).unwrap();
        const PIPELINE: Option<&str> = Some("ci-pipeline/gl/42/7");
        const REMOTE: &str = "[registry]\nrepo = \"reg.example/x\"\n";
        assert!(guest_build_offered(&ctx(cfg(REMOTE), PIPELINE, "vkt_x.y")));
        assert!(!guest_build_offered(&ctx(cfg(REMOTE), None, "vkt_x.y")));
        assert!(!guest_build_offered(&ctx(cfg(REMOTE), PIPELINE, "")));
        let mut unplaced = ctx(cfg(REMOTE), PIPELINE, "vkt_x.y");
        unplaced.job_registry = None;
        assert!(!guest_build_offered(&unplaced));
        // No registry to publish to, or a local store.
        assert!(!guest_build_offered(&ctx(cfg(""), PIPELINE, "vkt_x.y")));
        let local = cfg("[registry]\nrepo = \"/srv/registry\"\n");
        assert!(!guest_build_offered(&ctx(local, PIPELINE, "vkt_x.y")));
        let off = cfg(&format!("[executor]\nguest_build = false\n{REMOTE}"));
        assert!(!guest_build_offered(&ctx(off, PIPELINE, "vkt_x.y")));
        let node = cfg("[registry]\nrepo = \"reg.example/x\"\nproxy_guests = true\n");
        assert!(!guest_build_offered(&ctx(node, PIPELINE, "vkt_x.y")));
        let job = cfg(
            "[registry]\nrepo = \"reg.example/x\"\nproxy_guests = true\nguest_credential = \"job\"\n",
        );
        assert!(guest_build_offered(&ctx(job, PIPELINE, "vkt_x.y")));
    }

    /// A `compose:` job's services count in its admission: each one's `x-virtkit.cpus`/`.mem`,
    /// then the ISO stage's `# vk: cpus=`/`mem=` and build defaults, or the container defaults.
    /// Ceilings apply except to default container vCPUs. The primary counts as the job VM.
    /// Only Windows requires 2G before admission. Outside `net.mode = "switch"` no services
    /// boot or count.
    #[test]
    fn a_compose_jobs_services_count_in_its_admission() {
        let dir = std::env::temp_dir().join(format!("vk-svc-mem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config {
            state_dir: Some(dir.clone()),
            ..Config::default()
        };
        cfg.executor.host_checkout = true;
        cfg.net.mode = "switch".into();
        cfg.executor.vm.max_cpus = Some(4);
        let mut ctx = JobCtx::new_for_job(cfg, "9".into()).unwrap();
        ctx.image_ref = Some("compose:ci/c.yaml#job".into());
        let checkout = ctx.host_checkout_dir();
        std::fs::create_dir_all(checkout.join("ci")).unwrap();
        std::fs::write(
            checkout.join("ci/win.Dockerfile"),
            "# vk: cpus=3 mem=3G\n\
             FROM winiso:ws.iso@sha256:aa --drivers=v.iso@sha256:bb AS base\n",
        )
        .unwrap();
        std::fs::write(
            checkout.join("ci/c.yaml"),
            "services:\n\
             \x20 job:\n    image: alpine:3.21\n\
             \x20 win:\n    build: { context: ., dockerfile: win.Dockerfile }\n\
             \x20 db:\n    image: postgres:17\n\
             \x20 cache:\n    image: redis:7\n    x-virtkit: { cpus: 1, mem: 512M }\n\
             \x20 big:\n    image: x\n    x-virtkit: { cpus: 64, mem: 100000G }\n",
        )
        .unwrap();
        let (max_cpus, max_mib) = service_ceiling(&ctx.cfg).unwrap();
        assert_eq!(max_cpus, 4);
        assert_eq!(
            services_size(&ctx).unwrap(),
            (
                3 + crate::units::DEFAULT_CPUS + 1 + max_cpus,
                3 * 1024 + 1024 + 512 + max_mib
            )
        );
        std::fs::write(
            checkout.join("ci/win.Dockerfile"),
            "# vk: mem=1G\nFROM winiso:ws.iso@sha256:aa --drivers=v.iso@sha256:bb AS base\n",
        )
        .unwrap();
        let err = format!("{:#}", services_size(&ctx).unwrap_err());
        assert!(err.contains("Windows needs"), "{err}");
        std::fs::write(
            checkout.join("ci/win.Dockerfile"),
            "# vk: cpus=1 mem=1G\nFROM iso:a.iso@sha256:aa --kernel=/k --initrd=/i\n",
        )
        .unwrap();
        assert_eq!(
            services_size(&ctx).unwrap(),
            (
                1 + crate::units::DEFAULT_CPUS + 1 + max_cpus,
                1024 + 1024 + 512 + max_mib
            )
        );
        ctx.cfg.net.mode = "none".into();
        assert_eq!(services_size(&ctx).unwrap(), (0, 0));
        // The services count beside the guest; under `from_history`, a job without one yet
        // reserves both, which is also the ceiling its history is capped at.
        ctx.cfg.executor.schedule.mem_budget = Some("64G".into());
        for from_history in [false, true] {
            ctx.cfg.executor.schedule.from_history = from_history;
            let ask = admit_memory(&ctx, 4096, 1024).unwrap().unwrap();
            assert_eq!(ask.want_mib, 5120, "{from_history}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Detect ISO builds in any Dockerfile and leave container builds alone. Reject ISO builds
    /// with args, multiple Dockerfiles, extra contexts, `FROM` paths outside the build context
    /// or unsupported settings. The job VM boots an image.
    #[test]
    fn builds_from_an_iso_are_told_from_container_ones() {
        let dir = std::env::temp_dir().join(format!("vk-winbuild-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("shared")).unwrap();
        let pin = |c: &str| c.repeat(64);
        std::fs::write(
            dir.join("win.Dockerfile"),
            format!(
                "FROM winiso:ws.iso@sha256:{} --drivers=v.iso@sha256:{} AS base\nRUN echo\n",
                pin("a"),
                pin("b")
            ),
        )
        .unwrap();
        std::fs::write(dir.join("linux.Dockerfile"), "FROM debian:13\nRUN true\n").unwrap();
        std::fs::write(
            dir.join("escape.Dockerfile"),
            format!(
                "FROM winiso:../other-job/ws.iso@sha256:{} --drivers=v.iso@sha256:{}\n",
                pin("a"),
                pin("b")
            ),
        )
        .unwrap();
        for (name, iso) in [("deb", "a.iso"), ("debout", "../other-job/a.iso")] {
            let from = format!(
                "FROM debian:13 AS img\nFROM img AS app\n\
                 FROM iso:{iso}@sha256:{pin} --kernel=/k --initrd=/i AS deb\n\
                 FROM winiso:ws.iso@sha256:{pin} --drivers=v.iso@sha256:{pin} AS win\n",
                pin = pin("a")
            );
            std::fs::write(dir.join(format!("{name}.Dockerfile")), from).unwrap();
        }
        // Not even probed for: a bundle is no base a job may build on.
        std::fs::write(dir.join("bundle.Dockerfile"), "FROM ../other-job/win-dc\n").unwrap();
        std::fs::write(
            dir.join("compose.yaml"),
            "services:\n\
             \x20 win:\n    build: { context: ., dockerfile: win.Dockerfile, target: base }\n\
             \x20 lin:\n    build: { context: ., dockerfile: linux.Dockerfile }\n\
             \x20 args:\n    build: { context: ., dockerfile: win.Dockerfile, args: { A: b } }\n\
             \x20 two:\n    build: { context: ., dockerfile: [linux.Dockerfile, win.Dockerfile] }\n\
             \x20 ctx:\n    build:\n      context: .\n      dockerfile: win.Dockerfile\n      \
             additional_contexts: { shared: ./shared }\n\
             \x20 escape:\n    build: { context: ., dockerfile: escape.Dockerfile }\n\
             \x20 bundle:\n    build: { context: ., dockerfile: bundle.Dockerfile }\n\
             \x20 deb:\n    build: { context: ., dockerfile: deb.Dockerfile, target: deb }\n\
             \x20 debwin:\n    build: { context: ., dockerfile: deb.Dockerfile, target: win }\n\
             \x20 debentry:\n    build: { context: ., dockerfile: deb.Dockerfile, target: deb }\n    \
             entrypoint: /x\n\
             \x20 debuser:\n    build: { context: ., dockerfile: deb.Dockerfile, target: deb }\n    \
             user: www-data\n\
             \x20 debout:\n    build: { context: ., dockerfile: debout.Dockerfile }\n\
             \x20 debimg:\n    build: { context: ., dockerfile: deb.Dockerfile, target: app }\n    \
             x-virtkit: { mem: 1G }\n",
        )
        .unwrap();
        let units = crate::compose::load(&dir.join("compose.yaml"), None).unwrap();
        let unit = |name: &str| units.iter().find(|u| u.name == name).unwrap();
        let win = windows_build(unit("win")).unwrap().unwrap();
        assert!(win.dockerfile.ends_with("win.Dockerfile"));
        assert_eq!(win.target.as_deref(), Some("base"));
        assert!(!win.linux);
        for (name, linux) in [("deb", true), ("debwin", false)] {
            let build = windows_build(unit(name)).unwrap().unwrap();
            assert_eq!(build.linux, linux, "{name}");
        }
        let err = windows_build(unit("debentry")).err().unwrap().to_string();
        assert!(err.contains("`entrypoint:`"), "{err}");
        let err = windows_build(unit("debuser")).err().unwrap().to_string();
        assert!(err.contains("without `user:`"), "{err}");
        // Report the container base before checking the Windows memory minimum.
        let err = format!("{:#}", windows_build(unit("debimg")).err().unwrap());
        assert!(err.contains("builds on debian:13"), "{err}");
        assert!(windows_build(unit("lin")).unwrap().is_none());
        for name in ["args", "two", "ctx"] {
            let err = format!("{:#}", windows_build(unit(name)).err().unwrap());
            assert!(err.contains("without build args"), "{name}: {err}");
        }
        for name in ["escape", "debout"] {
            let err = format!("{:#}", windows_build(unit(name)).err().unwrap());
            assert!(err.contains("outside the build context"), "{name}: {err}");
        }
        assert!(windows_build(unit("bundle")).unwrap().is_none());
        let ctx = JobCtx::new_for_job(Config::default(), "1".into()).unwrap();
        let err = format!("{:#}", compose_unit_media(&ctx, unit("win")).err().unwrap());
        assert!(
            err.contains("the job VM runs the script on an image"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Both systems reject unsupported settings before the build and accept explicit `off`.
    #[test]
    fn a_setting_an_installed_system_ignores_is_refused_before_its_build() {
        let dir = crate::testtmp::Scratch::dir(format!("vk-iso-settings-{}", std::process::id()));
        let pin = "a".repeat(64);
        std::fs::write(
            dir.join("Dockerfile"),
            format!(
                "FROM winiso:ws.iso@sha256:{pin} --drivers=v.iso@sha256:{pin} AS win\n\
                 FROM iso:a.iso@sha256:{pin} --kernel=/k --initrd=/i AS deb\n"
            ),
        )
        .unwrap();
        for target in ["win", "deb"] {
            let built = |setting: &str| {
                let yaml = format!(
                    "services:\n  s:\n    build: {{ context: ., target: {target} }}\n    \
                     x-virtkit: {{ {setting} }}\n"
                );
                let units = crate::compose::parse(&yaml, &dir, &|_| None, None).unwrap();
                windows_build(&units[0]).map(|build| build.is_some())
            };
            for (setting, key) in [
                ("init: image", "init"),
                ("init: entrypoint", "init"),
                ("persist_root: true", "persist_root"),
                ("nested: true", "nested"),
                ("smbios: true", "smbios"),
                ("dax: 2G", "dax"),
                ("reclaim: auto", "reclaim"),
                ("reclaim: 1G", "reclaim"),
                ("tap: { name: vktap0, mac: '52:54:00:00:00:01' }", "tap"),
            ] {
                let err = format!("{:#}", built(setting).unwrap_err());
                let named = format!("service s: x-virtkit.{key} ");
                assert!(err.contains(&named), "{target}: {setting}: {err}");
            }
            let err = format!("{:#}", built("usb: ['1-2']").unwrap_err());
            assert!(err.contains("USB passthrough"), "{target}: {err}");
            for kept in ["cpus: 2, mem: 4G", "nested: false, dax: off, reclaim: off"] {
                assert!(built(kept).unwrap(), "{target}: {kept}");
            }
        }
    }

    /// A `compose:` job of one pipeline, whose registry's store is in `dir` with its state.
    fn pipeline_job(dir: &Path, job_id: &str) -> JobCtx {
        let mut cfg = Config {
            state_dir: Some(dir.join("state")),
            registry: Some(crate::registry::testutil::served_store(&dir.join("store"))),
            ..Config::default()
        };
        cfg.executor.host_checkout = true;
        cfg.net.mode = "switch".into();
        let mut ctx = JobCtx::new_for_job(cfg, job_id.into()).unwrap();
        ctx.image_ref = Some("compose:c.yaml#job".into());
        let registry = serde_json::json!({
            "registry_id": "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708",
            "token": "vkt_x.y",
            "expires_at": u64::MAX,
            "pipeline_prefix": "ci-pipeline/gl/42/7",
        });
        ctx.job_registry = Some(serde_json::from_value(registry).unwrap());
        std::fs::create_dir_all(&ctx.job_dir).unwrap();
        ctx
    }

    /// Publish `pipeline/<name>` as the job of `ctx`: a disk of the byte `seed`, built or
    /// captured. Returns its digest.
    fn publish(ctx: &JobCtx, name: &str, seed: u8, captured: bool) -> String {
        use crate::registry::Pushed;
        let dir = ctx.job_dir.join(format!("made-{name}"));
        std::fs::create_dir(&dir).unwrap();
        let (ext4, disk) = (dir.join("runner.ext4"), dir.join("disk.qcow2"));
        std::fs::write(&ext4, vec![seed; 100 << 10]).unwrap();
        std::fs::write(dir.join("boot.kind"), "generic-disk").unwrap();
        vk_disk::qcow2::create_overlay(&disk, &ext4).unwrap();
        let what = match captured {
            true => Pushed::Disk {
                disk: &disk,
                dirs: &ChunkDirs::default(),
                meta: &serde_json::json!({
                    "version": 1, "cpus": 3, "mem": "3G", "bios": true,
                    "shell": ["/bin/sh", "-c"], "env": [], "workdir": null, "provision": null,
                }),
            },
            false => Pushed::Bundle(&dir),
        };
        let job = ctx.job_registry.as_ref();
        let made = crate::pipeline::publish(&ctx.cfg, job, &ctx.job_id, name, what).unwrap();
        made.digest.unwrap()
    }

    /// The service `s` of a compose file with `settings`, booting `image`.
    fn image_service(image: &str, settings: &str) -> crate::compose::Unit {
        let yaml = format!("services:\n  s:\n    image: {image}\n{settings}");
        let mut units = crate::compose::parse(&yaml, Path::new("/b"), &|_| None, None).unwrap();
        units.pop().unwrap()
    }

    fn capture_digest(ctx: &JobCtx, unit: &crate::compose::Unit) -> String {
        match installed(ctx, unit).unwrap() {
            Some(Installed::Capture(captured)) => captured.digest,
            _ => panic!("not a capture"),
        }
    }

    /// Every lookup of an image of the pipeline first receives the share: for the job's own image,
    /// for a service, built or captured, and for a name in the old form. For any other image, the
    /// node does not receive the share.
    #[test]
    fn a_share_is_received_before_each_lookup_of_a_pipeline_image() {
        let _ = vk_tls::install_default();
        let dir = crate::testtmp::Scratch::dir("vk-share-first");
        let mut ctx = pipeline_job(&dir, "20");
        ctx.share = Some("vksi_x".into());
        type Lookup = fn(&JobCtx, &str) -> Result<()>;
        let lookups: [(&str, Lookup); 3] = [
            ("job", |ctx, image| ctx.resolve_image(image).map(drop)),
            ("service", |ctx, image| {
                resolve_service_image(ctx, image).map(drop)
            }),
            ("capture", |ctx, image| {
                installed(ctx, &image_service(image, "")).map(drop)
            }),
        ];
        for (what, look) in lookups {
            for image in ["pipeline/box", "pipeline/build/box"] {
                let answer = r#"{"images":["box"]}"#;
                let (url, asked) = crate::registry::testutil::serve_receipt(200, answer);
                let rg = crate::config::Registry::for_share;
                ctx.cfg.registry = Some(rg(url, true, None, String::new(), None, None, None));
                let e = format!("{:#}", look(&ctx, image).unwrap_err());
                assert!(e.contains("is not in this pipeline"), "{what} {image}: {e}");
                let asked = asked.lock().unwrap();
                let receipts: Vec<usize> = (0..asked.len())
                    .filter(|i| asked[*i].starts_with("POST /artifacts/shares/receive "))
                    .collect();
                assert_eq!(receipts, [0], "{what} {image}: {asked:?}");
                assert!(asked.len() > 1, "{what} {image}: {asked:?}");
            }
        }
        let (url, asked) = crate::registry::testutil::serve_receipt(200, "");
        let rg = crate::config::Registry::for_share;
        ctx.cfg.registry = Some(rg(url, true, None, String::new(), None, None, None));
        assert!(ctx.resolve_image("virtkit/box").is_err());
        // The node does not receive a share without images when it looks for an image.
        ctx.share = Some("vks_x".into());
        assert!(ctx.resolve_image("pipeline/box").is_err());
        assert!(!asked.lock().unwrap().iter().any(|r| r.starts_with("POST")));
    }

    /// The digest that the node first reads for a pipeline file holds for all the services of the
    /// job, even if the file is replaced. A later job reads the new digest.
    #[test]
    fn a_service_keeps_the_pipeline_file_its_job_first_read() {
        use std::collections::BTreeMap;
        use std::io::{BufRead, Write};
        use std::sync::{Arc, Mutex};

        let _ = vk_tls::install_default();
        // A registry that gives the digest of each file in `files`. It serves until the process
        // exits.
        let files = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = listener.local_addr().unwrap().to_string();
        let served = files.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let mut lines = std::io::BufReader::new(&stream).lines();
                let request = lines.next().unwrap().unwrap();
                while lines.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
                let path = request.split(' ').nth(1).unwrap();
                let name = path.strip_prefix("/artifacts/dir/space/").unwrap();
                let status = match served.lock().unwrap().get(name) {
                    Some(sha256) => format!("200 OK\r\nX-Vk-Sha256: {sha256}"),
                    None => "404 Not Found".to_string(),
                };
                let answer =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                (&stream).write_all(answer.as_bytes()).unwrap();
            }
        });
        let digest = |c: &str| c.repeat(64);
        let set = |path: &str, sha256: &str| {
            files.lock().unwrap().insert(path.into(), digest(sha256));
        };

        let dir = crate::testtmp::Scratch::dir("vk-media-pin");
        let [job, later] = ["20", "21"].map(|id| {
            let mut ctx = pipeline_job(&dir, id);
            let rg = crate::config::Registry::for_share;
            ctx.cfg.registry = Some(rg(url.clone(), true, None, String::new(), None, None, None));
            ctx.job_registry.as_mut().unwrap().space = Some("space/gl/42/7".into());
            ctx
        });
        let build = |name: &str, text: &str| {
            let dockerfile = dir.join(name);
            std::fs::write(&dockerfile, text).unwrap();
            WindowsBuild {
                linux: false,
                dockerfile,
                context: dir.to_path_buf(),
                target: None,
            }
        };
        let pins = |ctx: &JobCtx, build: &WindowsBuild| {
            let media = pipeline_media(ctx, build).unwrap().unwrap();
            Vec::from_iter(media.pins)
        };
        let box_ = build("box", "FROM iso:pipeline/iso/a.iso\n");
        let missing = format!("{:#}", pipeline_media(&job, &box_).err().unwrap());
        assert_eq!(missing, "pipeline/iso/a.iso: no such file in this pipeline");
        set("iso/a.iso", "a");
        assert_eq!(pins(&job, &box_), [("iso/a.iso".into(), digest("a"))]);
        set("iso/a.iso", "b");
        set("drivers.iso", "d");
        let dc = build(
            "dc",
            "FROM winiso:pipeline/iso/a.iso --drivers=pipeline/drivers.iso\n",
        );
        let kept = [
            ("drivers.iso".into(), digest("d")),
            ("iso/a.iso".into(), digest("a")),
        ];
        assert_eq!(pins(&job, &dc), kept);
        assert_eq!(pins(&job, &box_), kept);
        assert_eq!(pins(&later, &box_), [("iso/a.iso".into(), digest("b"))]);
        // Without a pipeline file, the node asks the registry nothing.
        let local = build("local", "FROM iso:a.iso@sha256:0\n");
        assert!(pipeline_media(&later, &local).unwrap().is_none());
    }

    /// What a service's image first names holds for the job, whatever is published under the
    /// name before it boots; a later job gets the later one.
    #[test]
    fn a_service_keeps_the_pipeline_image_its_job_first_found() {
        let dir = crate::testtmp::Scratch::dir("vk-service-pin");
        let [first, second, job, later] = ["11", "12", "20", "21"].map(|id| pipeline_job(&dir, id));

        let unit = image_service("pipeline/box", "");
        let old = publish(&first, "box", 1, true);
        assert_eq!(capture_digest(&job, &unit), old);
        let new = publish(&second, "box", 2, true);
        assert_ne!(old, new);
        // A second service of the job boots what the first one does.
        let twin = crate::compose::Unit {
            name: "twin".into(),
            ..image_service("pipeline/box", "")
        };
        assert_eq!(capture_digest(&job, &unit), old);
        assert_eq!(capture_digest(&job, &twin), old);
        assert_eq!(capture_digest(&later, &unit), new);

        let unit = crate::compose::Unit {
            name: "built".into(),
            ..image_service("pipeline/tool", "")
        };
        let disk_of = |ctx: &JobCtx| {
            let ResolvedImage::Disk { rootfs, .. } =
                resolve_service_image(ctx, "pipeline/tool").unwrap();
            std::fs::read(rootfs).unwrap()[0]
        };
        publish(&first, "tool", 3, false);
        // Prepare finds what kind of image it is, supervise boots it.
        assert!(installed(&job, &unit).unwrap().is_none());
        publish(&second, "tool", 4, false);
        assert_eq!(disk_of(&job), 3);
        assert_eq!(disk_of(&later), 4);
    }

    /// Only a compose file's services boot a capture: one in GitLab's `services:` is refused, as
    /// is the job's own image. What an installed Linux system cannot be asked is refused when the
    /// job is prepared, as for one built from an ISO.
    #[test]
    fn a_captured_service_is_refused_where_it_cannot_boot_as_asked() {
        let dir = crate::testtmp::Scratch::dir("vk-capture-service-refused");
        let mut ctx = pipeline_job(&dir, "11");
        publish(&ctx, "box", 1, true);
        let refused = |ctx: &JobCtx, settings: &str| {
            let unit = image_service("pipeline/box", settings);
            format!("{:#}", installed(ctx, &unit).err().unwrap())
        };
        for (settings, why) in [
            ("    entrypoint: /x\n", "has no `entrypoint:`"),
            ("    user: www-data\n", "without `user:`"),
            ("    x-virtkit: { nics: 2 }\n", "x-virtkit.nics"),
            ("    x-virtkit: { kernel: /k }\n", "x-virtkit.kernel:"),
            (
                "    x-virtkit: { kernel_args: [quiet] }\n",
                "x-virtkit.kernel_args",
            ),
            (
                "    x-virtkit: { init: entrypoint }\n",
                "x-virtkit.init does not apply",
            ),
            (
                "    x-virtkit: { nested: true }\n",
                "x-virtkit.nested does not apply",
            ),
            (
                "    x-virtkit: { reclaim: auto }\n",
                "x-virtkit.reclaim does not apply",
            ),
            (
                "    x-virtkit: { tap: { name: t0, mac: '52:54:00:00:00:01' } }\n",
                "x-virtkit.tap",
            ),
            ("    x-virtkit: { usb: ['1-2'] }\n", "USB passthrough"),
        ] {
            let err = refused(&ctx, settings);
            assert!(err.contains(why), "{settings}: {err}");
        }
        installed(&ctx, &image_service("pipeline/box", "    command: /x\n"))
            .unwrap()
            .unwrap();

        let unit = image_service("pipeline/box", "");
        let err = format!("{:#}", compose_unit_media(&ctx, &unit).err().unwrap());
        assert!(err.contains("only boots as a service"), "{err}");
        for image_ref in [None, Some("alpine:3".to_string())] {
            ctx.image_ref = image_ref;
            let err = refused(&ctx, "");
            assert!(err.contains("only boots as a service"), "{err}");
        }
    }

    /// Admission counts a captured service at the size recorded with it, compose sizing over it,
    /// both under the node's ceilings.
    #[test]
    fn a_captured_service_counts_at_its_recorded_size() {
        let dir = crate::testtmp::Scratch::dir("vk-capture-size");
        let mut ctx = pipeline_job(&dir, "11");
        publish(&ctx, "box", 1, true);
        let checkout = ctx.host_checkout_dir();
        std::fs::create_dir_all(&checkout).unwrap();
        let compose = |settings: &str| {
            let yaml = format!(
                "services:\n  job:\n    image: alpine:3.21\n  box:\n    \
                 image: pipeline/box\n{settings}"
            );
            std::fs::write(checkout.join("c.yaml"), yaml).unwrap();
        };
        ctx.cfg.executor.vm.max_cpus = Some(8);
        ctx.cfg.executor.vm.max_mem = Some("8G".into());
        compose("");
        assert_eq!(services_size(&ctx).unwrap(), (3, 3072));
        // Linux: no Windows minimum.
        compose("    x-virtkit: { mem: 1G }\n");
        assert_eq!(services_size(&ctx).unwrap(), (3, 1024));
        ctx.cfg.executor.vm.max_cpus = Some(2);
        ctx.cfg.executor.vm.max_mem = Some("2G".into());
        compose("");
        assert_eq!(services_size(&ctx).unwrap(), (2, 2048));
    }

    /// A job author could commit a disk or symlink at the service's root disk path if
    /// that path were inside the checkout.
    #[test]
    fn a_jobs_persistent_roots_stay_out_of_its_checkout() {
        let dir = crate::testtmp::Scratch::dir("vk-job-roots");
        let ctx = pipeline_job(&dir, "11");
        let checkout = ctx.host_checkout_dir();
        std::fs::create_dir_all(&checkout).unwrap();
        std::fs::write(
            checkout.join("c.yaml"),
            "services:\n  job:\n    image: alpine:3.21\n    depends_on: [db]\n    \
             x-virtkit: { persist_root: true }\n  db:\n    image: alpine:3.21\n    \
             x-virtkit: { persist_root: true }\n",
        )
        .unwrap();
        let fleet = load_compose_fleet(&ctx, "c.yaml#job").unwrap();
        assert_eq!(fleet.enabled, [true, true]);
        for unit in &fleet.units {
            let root = ctx.job_dir.join(format!("roots/{}.qcow2", unit.name));
            assert_eq!(unit.persist_root_backing, Some(root), "{}", unit.name);
        }
        assert!(!ctx.job_dir.starts_with(&checkout));
        assert!(!checkout.starts_with(&ctx.job_dir));
    }

    /// A job VM boots a fresh root even with `persist_root`, so its generated UUID is not kept.
    #[test]
    fn a_job_vm_gets_a_new_uuid_at_each_start() {
        let unit = |settings: &str| {
            let yaml =
                format!("services:\n  job:\n    image: x\n    x-virtkit: {{ {settings} }}\n");
            crate::compose::parse(&yaml, Path::new("/b"), &|_| None, None)
                .unwrap()
                .remove(0)
        };
        assert_eq!(job_smbios(&unit("persist_root: true")), None);
        let mut kept = unit("persist_root: true, smbios: { serial: SN-42 }");
        kept.keep_root_in(Path::new("/job"));
        let smbios = kept.smbios.as_ref().unwrap();
        assert_eq!(
            smbios.uuid_file.as_deref(),
            Some(Path::new("/job/roots/job.qcow2.uuid"))
        );
        let smbios = job_smbios(&kept).unwrap();
        assert_eq!(smbios.uuid_file, None);
        assert_eq!(smbios.serial.as_deref(), Some("SN-42"));
    }

    /// Prepare waits for provisioning to succeed or report why it failed, the supervisor to
    /// exit, or the deadline to expire.
    #[tokio::test]
    async fn a_windows_service_wait_ends_on_its_outcome() {
        let dir = std::env::temp_dir().join(format!("vk-winwait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wait = |ready: u64, gone: Option<&'static str>| {
            let dir = dir.clone();
            async move {
                let mut supervisor = || Ok(gone.map(str::to_string));
                wait_for_windows(
                    &dir,
                    "dc",
                    Instant::now(),
                    Duration::from_secs(ready),
                    &mut supervisor,
                )
                .await
            }
        };
        let err = format!("{:#}", wait(0, None).await.unwrap_err());
        assert!(err.contains("not provisioned after 0s"), "{err}");
        let err = format!(
            "{:#}",
            wait(60, Some("the job supervisor exited"))
                .await
                .unwrap_err()
        );
        assert!(err.contains("the job supervisor exited"), "{err}");
        std::fs::write(dir.join(PROVISION_FAILED), "CMD exited 3").unwrap();
        let err = format!("{:#}", wait(60, None).await.unwrap_err());
        assert!(err.contains("provisioning failed: CMD exited 3"), "{err}");
        std::fs::remove_file(dir.join(PROVISION_FAILED)).unwrap();
        std::fs::write(dir.join(PROVISIONED), "").unwrap();
        wait(60, Some("ignored once provisioned")).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_service_policy_covers_every_address_it_can_source() {
        let compose = "services:\n  db:\n    image: x\n    x-virtkit: { nics: 2 }\n    \
                       environment:\n      MICROVM_EGRESS_ALLOW_NAME: db.internal\n";
        let units = crate::compose::parse(compose, Path::new("/proj"), &|_| None, None).unwrap();
        let extra = Ipv4Addr::new(192, 168, 127, 200);
        let svc = crate::units::provisioned(
            &units[0],
            PathBuf::from("/tier/db.ext4"),
            Default::default(),
            crate::units::Siting {
                gateway: Ipv4Addr::new(192, 168, 127, 1),
                prefix: 24,
                slot: 0,
                extra_ips: vec![extra],
            },
            None,
        )
        .unwrap();
        let rows = service_per_source(std::slice::from_ref(&svc)).unwrap();
        let addrs: Vec<_> = rows.iter().map(|r| r.0).collect();
        assert_eq!(addrs, [svc.addr, extra]);
        for (_, ips, names) in &rows {
            assert!(ips.is_empty());
            assert_eq!(names, &["db.internal"]);
        }
    }

    /// Resolve share-root symlinks before passing them to the VMM, on every job so a
    /// swapped link serves the new tree.
    #[test]
    fn share_roots_resolve_symlinks_each_time() {
        let dir = std::env::temp_dir().join(format!("vk-share-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (a, b) = (dir.join("a"), dir.join("b"));
        crate::testtmp::create_dir_all(&a).unwrap();
        crate::testtmp::create_dir_all(&b).unwrap();
        let cfg = Config::default();
        let root = |p: &Path| share_root(&cfg, p, ShareRoot::Tools);
        let link = dir.join("tools");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let a = std::fs::canonicalize(&a).unwrap();
        assert_eq!(root(&link).unwrap(), a);
        assert_eq!(root(&a).unwrap(), a, "a real directory is its own root");

        let next = dir.join("tools.new");
        std::os::unix::fs::symlink(&b, &next).unwrap();
        std::fs::rename(&next, &link).unwrap();
        assert_eq!(root(&link).unwrap(), std::fs::canonicalize(&b).unwrap());

        std::fs::remove_dir_all(&b).unwrap();
        let err = format!("{:#}", root(&link).unwrap_err());
        assert!(err.contains(&link.display().to_string()), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A link at the end of a share root is followed only where no other user can swap it,
    /// hop by hop: its directory private to us, or sticky with the link ours. The owners a test
    /// cannot create are covered by vk-fs's own tests of the rule.
    #[test]
    fn a_share_root_link_is_followed_only_where_others_cannot_swap_it() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join(format!("vk-share-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (real, shared) = (dir.join("real"), dir.join("shared"));
        crate::testtmp::create_dir_all(&real).unwrap();
        crate::testtmp::create_dir_all(&shared).unwrap();
        let real = std::fs::canonicalize(&real).unwrap();
        let mode = |m| std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(m));
        let resolve = |p: &Path| resolve_root(p, &[]).map(|(root, _)| root);
        let link = shared.join("tools");
        symlink(&real, &link).unwrap();

        assert_eq!(resolve(&link).unwrap(), real, "a private directory");
        mode(0o1777).unwrap();
        assert_eq!(resolve(&link).unwrap(), real, "sticky, link ours");
        mode(0o775).unwrap();
        let err = resolve(&link).unwrap_err().to_string();
        assert!(
            err.contains(&link.display().to_string()) && err.contains("other users"),
            "{err}"
        );

        // A private first hop does not vouch for a second that anyone in the group can swap.
        let first = dir.join("first");
        symlink(&link, &first).unwrap();
        let err = resolve(&first).unwrap_err().to_string();
        assert!(
            err.contains("shared/tools") && err.contains("other users"),
            "{err}"
        );
        mode(0o755).unwrap();
        assert_eq!(resolve(&first).unwrap(), real);

        // A relative target is taken from the directory the link is in, `..` included.
        crate::testtmp::create_dir_all(dir.join("links")).unwrap();
        let up = dir.join("links/up");
        symlink("../real", &up).unwrap();
        assert_eq!(resolve(&up).unwrap(), real);

        // A link to itself is refused rather than followed forever.
        let own = dir.join("loop");
        symlink("loop", &own).unwrap();
        let err = resolve(&own).unwrap_err().to_string();
        assert!(err.contains("symlinks"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Up to [`ROOT_LINK_HOPS`] links are followed, and a hop that leads nowhere is named.
    #[test]
    fn a_share_root_chain_is_bounded_and_names_a_dangling_hop() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("vk-share-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::testtmp::create_dir_all(dir.join("real")).unwrap();
        // Canonical, as the hops are named from the directories the links are read in.
        let dir = std::fs::canonicalize(&dir).unwrap();
        let real = dir.join("real");
        // l1 -> real, l2 -> l1, ..., l9 -> l8: resolving lN follows N links.
        symlink(&real, dir.join("l1")).unwrap();
        for n in 2..=ROOT_LINK_HOPS + 1 {
            symlink(format!("l{}", n - 1), dir.join(format!("l{n}"))).unwrap();
        }
        let resolve = |p: &Path| resolve_root(p, &[]).map(|(root, _)| root);
        let at_bound = dir.join(format!("l{ROOT_LINK_HOPS}"));
        assert_eq!(resolve(&at_bound).unwrap(), real);
        let past = dir.join(format!("l{}", ROOT_LINK_HOPS + 1));
        let err = resolve(&past).unwrap_err().to_string();
        let last = dir.join("l1");
        assert!(
            err.contains("symlinks") && err.ends_with(&format!("the last {}", last.display())),
            "{err}"
        );

        let gone = dir.join("gone");
        symlink(&gone, dir.join("mid")).unwrap();
        symlink(dir.join("mid"), dir.join("first")).unwrap();
        let err = format!("{:#}", resolve(&dir.join("first")).unwrap_err());
        assert_eq!(
            err,
            format!(
                "cannot open {} (through the link {}): No such file or directory (os error 2)",
                gone.display(),
                dir.join("mid").display()
            )
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Neither a link, a directory above one or above the root, nor the root it resolves to
    /// may lie in a tree job guests write, and the root may not hold one: a read-write
    /// `[executor.share]` for the tools share, and the atop archive and the host checkouts for
    /// either share.
    #[test]
    fn a_share_root_stays_out_of_guest_writable_trees() {
        use crate::config::{Executor, Share};
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("vk-share-rw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (work, tools) = (dir.join("work"), dir.join("tools.d"));
        crate::testtmp::create_dir_all(work.join("tools")).unwrap();
        crate::testtmp::create_dir_all(&tools).unwrap();
        let cfg = |readonly, host_checkout, checkout_overlay| Config {
            state_dir: Some(dir.clone()),
            executor: Executor {
                share: Some(Share {
                    dir: work.clone(),
                    readonly,
                }),
                host_checkout,
                checkout_overlay,
                ..Default::default()
            },
            ..Default::default()
        };
        let tools_root = |c: &Config, p: &Path| share_root(c, p, ShareRoot::Tools);
        let refused = |r: Result<PathBuf>| format!("{:#}", r.unwrap_err());
        let rw = cfg(false, false, true);

        // A link the guest could repoint, and a tree the guest could fill.
        let planted = work.join("link");
        symlink(&tools, &planted).unwrap();
        let err = refused(tools_root(&rw, &planted));
        assert!(err.contains("which job guests can write"), "{err}");
        let err = refused(tools_root(&rw, &work.join("tools")));
        assert!(err.contains("which job guests can write"), "{err}");
        let into = dir.join("into");
        symlink(work.join("tools"), &into).unwrap();
        let err = refused(tools_root(&rw, &into));
        assert!(err.contains("which job guests can write"), "{err}");
        let onto = dir.join("onto");
        symlink(&work, &onto).unwrap();
        let err = refused(tools_root(&rw, &onto));
        assert!(err.contains("resolves to"), "{err}");
        // A read-only share is no such tree, and a read-write one is its own root.
        assert!(tools_root(&cfg(true, false, true), &planted).is_ok());
        assert!(share_root(&rw, &work, ShareRoot::Workdir).is_ok());

        // A directory part-way up: planted by the guest to lead out of the share, or a trusted
        // link that leads into it.
        let elsewhere = dir.join("elsewhere");
        crate::testtmp::create_dir_all(elsewhere.join("tools")).unwrap();
        symlink(&elsewhere, work.join("sub")).unwrap();
        let err = refused(tools_root(&rw, &work.join("sub/tools")));
        assert!(err.contains("which job guests can write"), "{err}");
        crate::testtmp::create_dir_all(work.join("real/tools")).unwrap();
        let via = dir.join("via");
        symlink(work.join("real"), &via).unwrap();
        let err = refused(tools_root(&rw, &via.join("tools")));
        assert!(err.contains("which job guests can write"), "{err}");
        let hop = dir.join("hop");
        symlink(via.join("tools"), &hop).unwrap();
        let err = refused(tools_root(&rw, &hop));
        assert!(err.contains("which job guests can write"), "{err}");
        assert!(tools_root(&cfg(true, false, true), &hop).is_ok());

        // A root that holds a guest-writable tree serves what the guest wrote there.
        let err = refused(tools_root(&rw, &dir));
        assert!(err.contains("which holds"), "{err}");

        // The atop archive, while recording is on.
        let archive = crate::atop::archive_root(&rw);
        crate::testtmp::create_dir_all(archive.join("tools")).unwrap();
        let err = refused(tools_root(&cfg(true, false, true), &archive.join("tools")));
        assert!(err.contains("which job guests can write"), "{err}");
        let mut quiet = cfg(true, false, true);
        quiet.executor.atop = false;
        assert!(tools_root(&quiet, &archive.join("tools")).is_ok());
        let workdir = |c: &Config, p: &Path| share_root(c, p, ShareRoot::Workdir);
        let err = refused(workdir(&cfg(true, false, true), &archive.join("tools")));
        assert!(err.contains("which job guests can write"), "{err}");
        assert!(workdir(&quiet, &dir).is_ok());
        let err = refused(workdir(&cfg(true, false, true), &dir));
        assert!(err.contains("which holds"), "{err}");

        // The host checkouts, whether or not the guest sees them through an overlay.
        let checkouts = dir.join("checkouts");
        crate::testtmp::create_dir_all(checkouts.join("tools")).unwrap();
        let inside = checkouts.join("tools");
        assert!(tools_root(&cfg(true, false, false), &inside).is_ok());
        // With the overlay too: the job's author picks what the checkout holds.
        let err = refused(tools_root(&cfg(true, true, true), &inside));
        assert!(err.contains("which job guests can write"), "{err}");
        let err = refused(tools_root(&cfg(true, true, false), &inside));
        assert!(err.contains("which job guests can write"), "{err}");
        let err = refused(workdir(&cfg(true, true, false), &inside));
        assert!(err.contains("which job guests can write"), "{err}");
        let mut holds_checkouts = cfg(true, true, false);
        holds_checkouts.executor.atop = false;
        let err = refused(workdir(&holds_checkouts, &dir));
        assert!(err.contains("which holds"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A tree is also recognised by its root's identity, which is what a bind mount of that
    /// root elsewhere shares with it (a test cannot mount one, so the tree is given by identity
    /// alone).
    #[test]
    fn a_share_root_under_a_guest_tree_by_identity_is_refused() {
        let dir = std::env::temp_dir().join(format!("vk-share-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::testtmp::create_dir_all(dir.join("mount/tools")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let tree = GuestTree {
            configured: PathBuf::from("/nonexistent/tree"),
            canonical: None,
            id: Some(dir_id(&dir.join("mount")).unwrap()),
        };
        let err = format!(
            "{:#}",
            resolve_root(&dir.join("mount/tools"), &[tree]).unwrap_err()
        );
        let root = format!("{} is that tree's root", dir.join("mount").display());
        assert!(
            err.contains("which job guests can write") && err.contains(&root),
            "{err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A link part-way up is checked like one at the end: an operator's link that leads into
    /// a read-write share does not vouch for a link the guest made on the way.
    #[test]
    fn a_share_root_walk_checks_every_link_on_the_way() {
        use crate::config::{Executor, Share};
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("vk-share-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::testtmp::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let (work, somewhere, opt) = (dir.join("work"), dir.join("somewhere"), dir.join("opt"));
        for d in [&work, &somewhere.join("tools"), &opt] {
            crate::testtmp::create_dir_all(d).unwrap();
        }
        let rw = Config {
            state_dir: Some(dir.clone()),
            executor: Executor {
                share: Some(Share {
                    dir: work.clone(),
                    readonly: false,
                }),
                atop: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let tools_root = |p: &Path| share_root(&rw, p, ShareRoot::Tools);
        // The operator's /opt/x -> /w/sub, and the guest's /w/sub -> somewhere of its choosing.
        symlink(work.join("sub"), opt.join("x")).unwrap();
        symlink(&somewhere, work.join("sub")).unwrap();
        let err = format!("{:#}", tools_root(&opt.join("x/tools")).unwrap_err());
        assert_eq!(
            err,
            format!(
                "refusing to follow the symlink {}: {}, inside {}, which job guests can write",
                work.join("sub").display(),
                work.display(),
                work.display()
            )
        );
        // The same link reached directly, and one hop further down a chain.
        let err = format!("{:#}", tools_root(&work.join("sub/tools")).unwrap_err());
        assert!(err.starts_with("refusing to follow the symlink"), "{err}");
        symlink(opt.join("x/tools"), dir.join("chain")).unwrap();
        let err = format!("{:#}", tools_root(&dir.join("chain")).unwrap_err());
        assert!(err.starts_with("refusing to follow the symlink"), "{err}");
        // Without a read-write share nothing there is the guest's.
        assert_eq!(
            share_root(&Config::default(), &opt.join("x/tools"), ShareRoot::Tools).unwrap(),
            somewhere.join("tools")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `..` is taken from the directory reached, in the root and in a link's target; a relative
    /// root is walked from the working directory; `/` is a root like any other.
    #[test]
    fn a_share_root_walk_takes_dot_dot_from_where_it_is() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("vk-share-dots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::testtmp::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let real = dir.join("real");
        crate::testtmp::create_dir_all(real.join("sub")).unwrap();
        let resolve = |p: &Path| resolve_root(p, &[]).map(|(root, _)| root);

        assert_eq!(resolve(&real.join("sub/..")).unwrap(), real);
        symlink("real/sub/..", dir.join("up")).unwrap();
        assert_eq!(resolve(&dir.join("up")).unwrap(), real);
        // `..` from where a link led, not from the path as written.
        symlink(real.join("sub"), dir.join("into")).unwrap();
        assert_eq!(resolve(&dir.join("into/..")).unwrap(), real);

        // Relative: up from the working directory to `/`, then down to `real`.
        let cwd = std::env::current_dir().unwrap();
        let mut rel = PathBuf::new();
        for _ in cwd.ancestors().skip(1) {
            rel.push("..");
        }
        rel.push(real.strip_prefix("/").unwrap());
        assert!(rel.is_relative());
        assert_eq!(resolve(&rel).unwrap(), real);

        assert_eq!(resolve(Path::new("/")).unwrap(), Path::new("/"));
        let tree = GuestTree::new(&real);
        let err = format!("{:#}", resolve_root(Path::new("/"), &[tree]).unwrap_err());
        assert!(err.contains("which holds"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every directory on the way is walked only where no other user can replace it, not just
    /// every link: a group-writable directory anywhere above the root is refused, a private or
    /// sticky one (the entry ours) is not. The owners a test cannot create are covered by
    /// vk-fs's own tests of the rule.
    #[test]
    fn a_share_root_walks_only_names_others_cannot_replace() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vk-share-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::testtmp::create_dir_all(dir.join("mid/tools")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let mode =
            |m| std::fs::set_permissions(dir.join("mid"), std::fs::Permissions::from_mode(m));
        let resolve = |p: &Path| resolve_root(p, &[]).map(|(root, _)| root);
        let tools = dir.join("mid/tools");

        mode(0o755).unwrap();
        assert_eq!(resolve(&tools).unwrap(), tools, "a private path");
        mode(0o1777).unwrap();
        assert_eq!(resolve(&tools).unwrap(), tools, "sticky, the entry ours");
        mode(0o775).unwrap();
        let err = resolve(&tools).unwrap_err().to_string();
        assert_eq!(
            err,
            format!(
                "refusing to walk through {}: {} lets other users replace it (a path is walked \
                 only through directories writable by no one but this user or root, or sticky \
                 ones where the entry is owned by this user or root)",
                tools.display(),
                dir.join("mid").display()
            )
        );
        mode(0o755).unwrap();

        // The layouts a root usually sits in.
        for p in ["/", "/var/lib", "/tmp", "/home"].map(Path::new) {
            if p.is_dir() {
                assert_eq!(resolve(p).unwrap(), p, "{}", p.display());
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `..` is not taken from a directory inside a guest-writable tree: the guest can move that
    /// directory, and its parent with it.
    #[test]
    fn a_share_root_takes_no_dot_dot_inside_a_guest_tree() {
        use crate::config::{Executor, Share};
        let dir = std::env::temp_dir().join(format!("vk-share-up-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::testtmp::create_dir_all(dir.join("work/sub")).unwrap();
        crate::testtmp::create_dir_all(dir.join("tools")).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let work = dir.join("work");
        let rw = Config {
            state_dir: Some(dir.clone()),
            executor: Executor {
                share: Some(Share {
                    dir: work.clone(),
                    readonly: false,
                }),
                atop: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let err = format!(
            "{:#}",
            share_root(&rw, &work.join("sub/../../tools"), ShareRoot::Tools).unwrap_err()
        );
        assert_eq!(
            err,
            format!(
                "refusing to take `..` from {}, inside {}, which job guests can write",
                work.join("sub").display(),
                work.display()
            )
        );
        assert_eq!(
            share_root(
                &Config::default(),
                &work.join("sub/../../tools"),
                ShareRoot::Tools
            )
            .unwrap(),
            dir.join("tools")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A directory removed under its descriptor is named as removed, not as some other path.
    #[test]
    fn a_removed_directory_is_named_as_removed() {
        use std::os::fd::AsFd;
        let dir = std::env::temp_dir().join(format!("vk-share-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::testtmp::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let fd = vk_fs::open_dir(&dir).unwrap();
        assert_eq!(fd_dir(fd.as_fd()).unwrap().0, dir);
        std::fs::remove_dir(&dir).unwrap();
        let err = fd_dir(fd.as_fd()).unwrap_err().to_string();
        assert_eq!(
            err,
            format!("{} was removed while it was being resolved", dir.display())
        );
    }

    /// What the guest says about its tools share reaches the trace as one line at most.
    #[test]
    fn a_tools_problem_is_one_trace_line() {
        assert_eq!(tools_problem(b""), None);
        assert_eq!(tools_problem(b"\n"), None);
        assert_eq!(
            tools_problem(b"the share is empty\n").as_deref(),
            Some("the share is empty")
        );
        assert_eq!(
            tools_problem(b"bad\x1b[2Kline\nvirtkit: forged\n").as_deref(),
            Some("bad\u{fffd}[2Kline")
        );
        assert_eq!(tools_problem(b"bad \xff utf-8\n"), None);
        let long = "x".repeat(1000);
        assert_eq!(tools_problem(long.as_bytes()).unwrap().len(), 200);
    }

    /// A job of the host's own runner left without gitlab-runner is warned about, and has its
    /// guest report it; a job a hub placed needs none, and neither happens.
    #[test]
    fn only_a_job_of_the_hosts_runner_is_warned_it_has_no_gitlab_runner() {
        let dir = std::env::temp_dir().join(format!("vk-tools-warning-{}", std::process::id()));
        let cfg = || Config {
            state_dir: Some(dir.clone()),
            executor: crate::config::Executor {
                tools_dir: Some(dir.join("tools")),
                ..Default::default()
            },
            ..Default::default()
        };
        let job = |placed: bool| {
            let mut env = vec![("CUSTOM_ENV_CI_JOB_ID".to_string(), "7".to_string())];
            if placed {
                env.push((
                    crate::jobctx::JOB_SERVER_URL.to_string(),
                    "https://gitlab.example.com/".to_string(),
                ));
            }
            JobCtx::for_env(cfg(), &env).unwrap()
        };
        let said = b"the share has no gitlab-runner\n";
        let own = job(false);
        assert!(!own.hub_placed);
        assert!(
            tools_warning(&own, said).is_some_and(|w| w.contains("has no gitlab-runner")),
            "{:?}",
            tools_warning(&own, said)
        );
        assert!(!tools_cmdline(&own).contains("VIRTKIT_NO_RUNNER"));
        let placed = job(true);
        assert!(placed.hub_placed);
        assert_eq!(tools_warning(&placed, said), None);
        assert!(tools_cmdline(&placed).contains(" VIRTKIT_NO_RUNNER=1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_runners_reclaim_reaches_a_windows_service_only_to_turn_it_off() {
        use vk_core::reclaim::Policy::{Auto, Off, Percent};
        for runner in [Auto, Percent(5), Off] {
            assert_eq!(service_reclaim(None, runner, false), Some(runner));
            for windows in [false, true] {
                assert_eq!(service_reclaim(Some(Auto), runner, windows), Some(Auto));
                assert_eq!(service_reclaim(Some(Off), runner, windows), Some(Off));
            }
        }
        assert_eq!(service_reclaim(None, Auto, true), None);
        assert_eq!(service_reclaim(None, Percent(5), true), None);
        assert_eq!(service_reclaim(None, Off, true), Some(Off));
    }

    /// Unset parses to no explicit policy, so the default applies where the share is built.
    #[test]
    fn vm_dax_is_unset_by_default_and_names_its_key_when_misspelt() {
        let mut cfg = Config::default();
        assert_eq!(vm_dax(&cfg).unwrap(), None);
        cfg.executor.vm.dax = Some("4G".into());
        assert_eq!(
            vm_dax(&cfg).unwrap(),
            Some(crate::vmm::Dax::Inode {
                window: Some(4 << 30),
                min: crate::vmm::DAX_INODE_MIN_DEFAULT
            })
        );
        cfg.executor.vm.dax = Some("off".into());
        assert_eq!(vm_dax(&cfg).unwrap(), Some(crate::vmm::Dax::Off));
        cfg.executor.vm.dax = Some("lots".into());
        let err = vm_dax(&cfg).unwrap_err().to_string();
        assert!(err.contains("[executor.vm] dax"), "{err}");
    }

    fn ctx(cpus_req: Option<&str>, mem_req: Option<&str>) -> JobCtx {
        let mut cfg = Config::default();
        cfg.executor.vm.cpus = 4;
        cfg.executor.vm.mem = "8G".into();
        cfg.executor.vm.max_cpus = Some(16);
        cfg.executor.vm.max_mem = Some("64G".into());
        let mut ctx = JobCtx::new_for_job(cfg, "42".into()).unwrap();
        ctx.cpus_req = cpus_req.map(String::from);
        ctx.mem_req = mem_req.map(String::from);
        ctx
    }

    #[test]
    fn live_supervisor_pid_rejects_a_pid_that_is_no_longer_ours() {
        let dir = std::env::temp_dir().join(format!("vk-live-pid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = Config {
            state_dir: Some(dir.clone()),
            ..Default::default()
        };
        let ctx = JobCtx::new_for_job(cfg, "42".into()).unwrap();
        std::fs::create_dir_all(&ctx.job_dir).unwrap();

        // No pidfile: nothing was ever recorded.
        assert_eq!(live_supervisor_pid(&ctx), None);

        // A live pid whose cmdline does not name the job dir is a reused pid, not ours
        // — this test process itself stands in for one.
        std::fs::write(ctx.supervisor_pidfile(), std::process::id().to_string()).unwrap();
        assert_eq!(live_supervisor_pid(&ctx), None);

        // Positive control for that guard: the same pid does match an argument it carries,
        // so the None above is the tag mismatch and not an unreadable /proc. Only a whole
        // argument matches.
        let argv0 = std::env::args_os().next().unwrap();
        let me = std::process::id() as i32;
        assert!(pid_running(me, Path::new(&argv0)));
        let cut = &argv0.as_bytes()[..argv0.len().saturating_sub(1)];
        assert!(!pid_running(
            me,
            Path::new(std::ffi::OsStr::from_bytes(cut))
        ));

        // A live process naming a job dir that merely starts with this one's (`42` and
        // `420`) is another job's, not this one's. A stand-in supervisor shows it; not a lone
        // `sleep`, which a shell may exec in its own place, dropping the argument.
        let other = ctx.job_dir.with_file_name("420");
        let mut stand_in = crate::testchild::Kept::spawn(
            Command::new("sh")
                .args(["-c", "sleep 30; :", "sh"])
                .arg(&other),
        );
        let pid = stand_in.id() as i32;
        // /proc/<pid>/cmdline reads empty until the new image's argv is set up.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !pid_running(pid, &other) {
            assert!(
                Instant::now() < deadline,
                "the stand-in never named its job dir"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::write(ctx.supervisor_pidfile(), pid.to_string()).unwrap();
        assert_eq!(live_supervisor_pid(&ctx), None);
        stand_in.kill().unwrap();
        stand_in.wait().unwrap();

        // An unparseable pidfile yields None, like an absent one.
        std::fs::write(ctx.supervisor_pidfile(), "not-a-pid").unwrap();
        assert_eq!(live_supervisor_pid(&ctx), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_declaration_is_its_own_filter_its_entries_checked() {
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Nothing declared: no restriction of its own.
        assert_eq!(
            declared_filter(None, None, Declarer::JOB_RUN).unwrap(),
            crate::switch::Cap::Unrestricted
        );
        // One dimension declared: the other allows none, within this filter alone.
        assert_eq!(
            declared_filter(None, Some("a.com, b.com"), Declarer::JOB_RUN).unwrap(),
            crate::switch::Cap::Allow {
                ips: Vec::new(),
                names: names(&["a.com", "b.com"]),
            }
        );
        assert_eq!(
            declared_filter(Some(""), None, Declarer::service("db")).unwrap(),
            crate::switch::Cap::Allow {
                ips: Vec::new(),
                names: Vec::new(),
            }
        );
        // A request that is not a DNS suffix fails by its variable.
        let msg = format!(
            "{:#}",
            declared_filter(None, Some("https://a.com"), Declarer::JOB_RUN).unwrap_err()
        );
        assert!(
            msg.contains("MICROVM_EGRESS_ALLOW_NAME \"https://a.com\"")
                && msg.contains("DNS suffix"),
            "{msg}"
        );
        // A malformed IP request fails by its variable too.
        let msg = format!(
            "{:#}",
            declared_filter(Some("2001:db8::/32"), None, Declarer::JOB_BUILD).unwrap_err()
        );
        assert!(
            msg.starts_with("MICROVM_BUILD_EGRESS_ALLOW_IP: ") && msg.contains("IPv6 is refused"),
            "{msg}"
        );
    }

    /// Invalid caps fail by config key, whether or not the job declares anything.
    #[test]
    fn a_bad_cap_fails_by_its_config_key() {
        let bad_name = ["*.corp.com".to_string()];
        let bad_ip = ["2001:db8::/32".to_string()];
        let msg = format!(
            "{:#}",
            checked_cap(None, Some(&bad_name), "[egress.build]").unwrap_err()
        );
        assert!(msg.starts_with("[egress.build] allow_name "), "{msg}");
        let msg = format!(
            "{:#}",
            checked_cap(Some(&bad_ip), None, "[egress.build]").unwrap_err()
        );
        assert!(msg.starts_with("[egress.build] allow_ip"), "{msg}");
        let mut cfg = Config::default();
        cfg.egress.allow_name = Some(bad_name.to_vec());
        let mut c = JobCtx::new_for_job(cfg, "1".into()).unwrap();
        c.egress_allow_name_req = Some("api.corp.com".into());
        let msg = format!("{:#}", run_job_filter(&c.cfg, &c).unwrap_err());
        assert!(msg.starts_with("[egress] allow_name "), "{msg}");
    }

    /// A placed job's hub layer reaches its switches by phase, its dry-run rules with it; one
    /// the node cannot hold to its checks fails the job rather than run it under less.
    #[test]
    fn the_hubs_layer_is_taken_by_phase_and_checked() {
        use vk_hub_proto::egress::{DryRunRule, HubEgress, HubPhase};
        let allow = |names: &[&str]| HubPhase::Allow {
            names: names.iter().map(|n| n.to_string()).collect(),
            ips: Vec::new(),
        };
        let mut c = JobCtx::new_for_job(Config::default(), "1".into()).unwrap();
        assert!(hub_layer(&c, EgressPhase::Run).unwrap().is_none());
        c.hub_egress = Some(HubEgress {
            rules: vec!["wab".into(), "default".into()],
            run: allow(&["corp.example.com"]),
            build: HubPhase::Unrestricted,
            dry_run: vec![DryRunRule {
                rule: "wab-release".into(),
                run: HubPhase::Unrestricted,
                build: allow(&["debian.org"]),
            }],
        });
        let run = hub_layer(&c, EgressPhase::Run).unwrap().unwrap();
        assert_eq!(
            run.enforce.as_ref().map(|l| l.names.clone()),
            Some(vec!["corp.example.com".to_string()])
        );
        assert!(
            run.dry_run.is_empty(),
            "an unrestricted rule refuses nothing"
        );
        let build = hub_layer(&c, EgressPhase::Build).unwrap().unwrap();
        assert!(build.enforce.is_none());
        assert_eq!(build.dry_run[0].rule, "wab-release");
        assert!(hub_bound(&c, EgressPhase::Build).unwrap().is_none());
        assert_eq!(
            hub_bound(&c, EgressPhase::Run).unwrap().unwrap().rules,
            "the hub's egress rules (wab, default)"
        );
        // The trace names the rules, then each phase layer by layer.
        c.cfg.egress.build.allow_name = Some(vec!["debian.org".into()]);
        c.egress_allow_name_req = Some("api.corp.example.com".into());
        assert_eq!(
            hub_egress_lines(&c).unwrap(),
            [
                "virtkit: egress under the hub's rules: wab, default (dry-run, not enforced: \
                 wab-release)",
                "virtkit:   run: node cap unrestricted; hub names corp.example.com, ips none; job \
                 names api.corp.example.com, ips none",
                "virtkit:   build: node cap names debian.org, ips none; hub unrestricted; job not \
                 narrowed",
            ]
        );
        for bad in [allow(&["https://x.example"]), HubPhase::Other] {
            c.hub_egress.as_mut().unwrap().run = bad;
            assert!(hub_layer(&c, EgressPhase::Run).is_err());
        }
        c.hub_egress = None;
        assert!(hub_egress_lines(&c).unwrap().is_empty());
    }

    /// A declaration with invalid entries fails with the error it always did, the first IP's, and
    /// lists every invalid entry, in both dimensions, as the job's report names them; a placed
    /// job records them through the error's chain.
    #[test]
    fn an_invalid_declaration_lists_every_entry_it_refused() {
        let err = declared_filter(
            Some("10.1.0.0/16 2001:db8::/32"),
            Some("crates.io https://x.com"),
            Declarer::service("db"),
        )
        .unwrap_err()
        .context("service db");
        assert!(
            format!("{err:#}").starts_with("service db: service \"db\" MICROVM_EGRESS_ALLOW_IP: "),
            "{err:#}"
        );
        let refusal = |dimension, entry: &str| EgressRefusal {
            variable: match dimension {
                EgressDimension::Ip => "MICROVM_EGRESS_ALLOW_IP".into(),
                _ => "MICROVM_EGRESS_ALLOW_NAME".into(),
            },
            entry: entry.into(),
            dimension,
            phase: EgressPhase::Run,
            source: EgressSource::Service { name: "db".into() },
            layer: None,
            reason: RefusalReason::InvalidEntry,
        };
        let refused = err
            .chain()
            .find_map(|c| c.downcast_ref::<Refused>())
            .unwrap();
        assert_eq!(
            refused.refusals,
            [
                refusal(EgressDimension::Ip, "2001:db8::/32"),
                refusal(EgressDimension::Name, "https://x.com"),
            ]
        );
        // An invalid name alone fails as it did, naming the variable; the build phase's are
        // the job's own.
        let err = declared_filter(None, Some("https://x.com"), Declarer::JOB_BUILD).unwrap_err();
        assert!(
            format!("{err:#}").starts_with("MICROVM_BUILD_EGRESS_ALLOW_NAME \"https://x.com\": "),
            "{err:#}"
        );

        let dir = std::env::temp_dir().join(format!("vk-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = JobCtx::new_for_job(Config::default(), "1".into()).unwrap();
        c.egress_record = Some(dir.clone());
        record_refusals(&c, &err.context("building the image"));
        assert_eq!(
            recorded_refusals(&dir),
            [EgressRefusal {
                variable: "MICROVM_BUILD_EGRESS_ALLOW_NAME".into(),
                phase: EgressPhase::Build,
                source: EgressSource::Job,
                ..refusal(EgressDimension::Name, "https://x.com")
            }]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The refusals a job's egress record holds, in order.
    fn recorded_refusals(dir: &Path) -> Vec<EgressRefusal> {
        std::fs::read_to_string(dir.join(crate::egress_report::REFUSED))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn split_req_strips_inline_comments() {
        // `#` begins an end-of-line comment; entries still split on comma/space/newline and a
        // whole-line comment yields nothing.
        assert_eq!(
            split_req("crates.io # Rust registry\npypi.org, debian.org\n# whole-line comment\n"),
            vec![
                "crates.io".to_string(),
                "pypi.org".to_string(),
                "debian.org".to_string()
            ]
        );
        // Comment text never leaks in as a bogus allowlist entry.
        assert_eq!(
            checked_names("a.com # note", "V").ok(),
            Some(vec!["a.com".to_string()])
        );
        // `\r\n` line endings are stripped and a `#` with no leading space still starts a
        // comment.
        assert_eq!(
            split_req("crates.io#tight\r\ndebian.org\r\n"),
            vec!["crates.io".to_string(), "debian.org".to_string()]
        );
    }

    /// A job's lists are its own filter, never checked against the cap: an entry the cap leaves
    /// nothing of no longer fails the job, and a dimension the job does not list allows none of
    /// it within the job's filter, whatever the cap lists of it.
    #[test]
    fn a_job_is_held_to_its_own_lists_beside_the_cap() {
        let mut cfg = Config::default();
        cfg.egress.allow_name = Some(vec!["corp.example.com".into()]);
        let mut c = JobCtx::new_for_job(cfg, "1".into()).unwrap();
        c.egress_allow_ip_req = Some("8.8.8.8/32".into());
        assert_eq!(
            switch_lists(run_job_filter(&c.cfg, &c).unwrap()),
            (vec!["8.8.8.8/32".to_string()], Vec::new(), true)
        );
        c.egress_allow_ip_req = None;
        assert_eq!(
            switch_lists(run_job_filter(&c.cfg, &c).unwrap()),
            (Vec::new(), Vec::new(), false)
        );
    }

    #[test]
    fn effective_build_egress_maps_config_and_job_vars() {
        // Absent [egress.build] and no job var => unrestricted, audit off, the cap still told
        // apart.
        let mut cfg = Config::default();
        let c = JobCtx::new_for_job(cfg, "1".into()).unwrap();
        let (net, audit) = effective_build_egress(&c.cfg, &c).unwrap();
        assert_eq!(
            net,
            crate::build::BuildNet::Filtered {
                cap: crate::switch::Cap::Unrestricted,
                job: crate::switch::Cap::Unrestricted,
            }
        );
        assert!(!audit && net.switch_policy() == (&[][..], &[][..], false));

        // Configured allow_name (+ audit): the cap and the job's own filter, each apart.
        cfg = Config::default();
        cfg.egress.build.allow_name = Some(vec!["crates.io".into(), "pypi.org".into()]);
        cfg.egress.build.audit = true;
        let mut c = JobCtx::new_for_job(cfg, "1".into()).unwrap();
        let cap = crate::switch::Cap::Allow {
            ips: Vec::new(),
            names: vec!["crates.io".into(), "pypi.org".into()],
        };
        let (net, audit) = effective_build_egress(&c.cfg, &c).unwrap();
        assert_eq!(
            net,
            crate::build::BuildNet::Filtered {
                cap: cap.clone(),
                job: crate::switch::Cap::Unrestricted,
            }
        );
        assert!(audit && net.switch_policy() == (&[][..], &[][..], false));
        assert_eq!(net.cap(), Some(&cap));
        // A job var outside the cap is the job's filter all the same.
        c.egress_build_allow_name_req = Some("evil.com".into());
        let (net, _) = effective_build_egress(&c.cfg, &c).unwrap();
        let job = ["evil.com".to_string()];
        assert_eq!(net.switch_policy(), (&[][..], &job[..], true));
        assert_eq!(net.cap(), Some(&cap));
        // An invalid one fails the job.
        c.egress_build_allow_name_req = Some("https://evil.com".into());
        assert!(effective_build_egress(&c.cfg, &c).is_err());
    }

    /// An entry a layer above leaves nothing of is kept, warned of, and recorded as unreachable
    /// with the first such layer: the node's cap, the hub's rules, then for a service the job's
    /// own lists. One sharing anything with them, wider or narrower, says nothing.
    #[test]
    fn an_entry_a_layer_above_leaves_nothing_of_is_kept_and_reported() {
        let dir = std::env::temp_dir().join(format!("vk-unreachable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::default();
        cfg.egress.allow_name = Some(vec!["crates.io".into(), "corp.example.com".into()]);
        cfg.egress.allow_ip = Some(vec!["10.0.0.0/8".into()]);
        let mut c = JobCtx::new_for_job(cfg, "1".into()).unwrap();
        c.egress_record = Some(dir.clone());
        c.hub_egress = Some(vk_hub_proto::egress::HubEgress {
            rules: vec!["wab".into()],
            run: vk_hub_proto::egress::HubPhase::Allow {
                names: vec!["corp.example.com".into()],
                ips: vec!["10.0.0.0/8".into()],
            },
            build: vk_hub_proto::egress::HubPhase::Unrestricted,
            dry_run: Vec::new(),
        });
        c.egress_allow_name_req = Some("pypi.org crates.io example.com".into());
        c.egress_allow_ip_req = Some("192.168.0.0/16 10.1.0.0/16".into());
        warn_unreachable_job(&c, EgressPhase::Run);
        let unreachable = |variable: &str, entry: &str, dimension, layer, source| EgressRefusal {
            variable: variable.into(),
            entry: entry.into(),
            dimension,
            phase: EgressPhase::Run,
            source,
            layer: Some(layer),
            reason: RefusalReason::Unreachable,
        };
        const IP: &str = "MICROVM_EGRESS_ALLOW_IP";
        const NAME: &str = "MICROVM_EGRESS_ALLOW_NAME";
        assert_eq!(
            recorded_refusals(&dir),
            [
                unreachable(
                    IP,
                    "192.168.0.0/16",
                    EgressDimension::Ip,
                    EgressLayer::NodeCap,
                    EgressSource::Job
                ),
                unreachable(
                    NAME,
                    "pypi.org",
                    EgressDimension::Name,
                    EgressLayer::NodeCap,
                    EgressSource::Job
                ),
                unreachable(
                    NAME,
                    "crates.io",
                    EgressDimension::Name,
                    EgressLayer::HubRule,
                    EgressSource::Job
                ),
            ]
        );

        // A service is held to the job's lists too: what they leave nothing of is reported as
        // outside them, the layers above coming first.
        let compose = "services:\n  db:\n    image: x\n    environment:\n      \
                       MICROVM_EGRESS_ALLOW_NAME: corp.example.com pypi.org\n      \
                       MICROVM_EGRESS_ALLOW_IP: 10.2.0.0/16\n";
        let units = crate::compose::parse(compose, Path::new("/proj"), &|_| None, None).unwrap();
        std::fs::remove_file(dir.join(crate::egress_report::REFUSED)).unwrap();
        c.egress_allow_name_req = Some("api.corp.example.com".into());
        c.egress_allow_ip_req = None;
        validate_service_egress(&c, &units[0]).unwrap();
        let db = || EgressSource::Service { name: "db".into() };
        assert_eq!(
            recorded_refusals(&dir),
            [
                unreachable(
                    IP,
                    "10.2.0.0/16",
                    EgressDimension::Ip,
                    EgressLayer::Job,
                    db()
                ),
                unreachable(
                    NAME,
                    "pypi.org",
                    EgressDimension::Name,
                    EgressLayer::NodeCap,
                    db()
                ),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A placed job's build records into its egress record, with whose image it is and the hub's
    /// build-phase layer.
    #[test]
    fn a_placed_jobs_build_records_with_the_hubs_layer() {
        let mut c = JobCtx::new_for_job(Config::default(), "1".into()).unwrap();
        assert_eq!(build_record(&c, None).unwrap(), None);
        c.egress_record = Some(PathBuf::from("/n/j/egress"));
        assert_eq!(
            build_record(&c, Some("db")).unwrap(),
            Some(crate::build::EgressRecord {
                dir: PathBuf::from("/n/j/egress"),
                source: Some("db".into()),
                hub: None,
            })
        );
        // The hub's build-phase layer rides with it, and never goes without it.
        let names = vec!["debian.org".to_string()];
        c.hub_egress = Some(vk_hub_proto::egress::HubEgress {
            rules: vec!["default".into()],
            run: vk_hub_proto::egress::HubPhase::Unrestricted,
            build: vk_hub_proto::egress::HubPhase::Allow {
                names: names.clone(),
                ips: Vec::new(),
            },
            dry_run: Vec::new(),
        });
        assert_eq!(
            build_record(&c, None).unwrap().and_then(|r| r.hub),
            Some(crate::switch::HubLayer {
                enforce: Some(crate::switch::HubList {
                    ips: Vec::new(),
                    names,
                }),
                dry_run: Vec::new(),
            })
        );
        c.egress_record = None;
        assert!(build_record(&c, None).is_err());
    }

    // pack_checkout_seed builds a portable tar (the `tar` crate, no host `tar` binary): it drops
    // the top-level .git, packs files/dirs/symlinks, stamps `owner`, and round-trips.
    #[test]
    fn pack_checkout_seed_excludes_git_stamps_owner_and_round_trips() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("vk-packseed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::create_dir_all(src.join(".git")).unwrap();
        std::fs::write(src.join("a.txt"), b"hello").unwrap();
        std::fs::write(src.join("sub/b.txt"), b"world").unwrap();
        std::fs::write(src.join(".git/config"), b"[core]").unwrap();
        symlink("a.txt", src.join("link")).unwrap();
        // Targets tar-rs would rewrite: a doubled slash, and one past the 100-byte header field.
        symlink("sub//./b.txt", src.join("odd")).unwrap();
        let long_target = format!("{}/b.txt", "sub/..//".repeat(20));
        assert!(long_target.len() > 100);
        symlink(&long_target, src.join("long")).unwrap();

        let dest = root.join(CICHECKOUT_TAR);
        let bytes = pack_checkout_seed(&src, &dest, Some((4242, 4243))).unwrap();
        assert_eq!(bytes, std::fs::metadata(&dest).unwrap().len());

        // Collect (name, entry-type, owner, symlink target) from the archive.
        let mut entries = std::collections::BTreeMap::new();
        for e in tar::Archive::new(std::fs::File::open(&dest).unwrap())
            .entries()
            .unwrap()
        {
            let e = e.unwrap();
            let name = e.path().unwrap().to_string_lossy().into_owned();
            let link = e
                .link_name()
                .unwrap()
                .map(|p| p.to_string_lossy().into_owned());
            entries.insert(
                name,
                (
                    e.header().entry_type(),
                    e.header().uid().unwrap(),
                    e.header().gid().unwrap(),
                    link,
                ),
            );
        }

        // The worktree is packed; the top-level .git is not.
        assert!(entries.contains_key("a.txt"), "{entries:?}");
        assert!(entries.contains_key("sub/b.txt"), "{entries:?}");
        assert!(entries.contains_key("sub"), "{entries:?}");
        assert!(
            !entries.keys().any(|n| n.starts_with(".git")),
            ".git must be excluded: {entries:?}"
        );
        // The symlink is a symlink pointing at its target, not the target's contents.
        assert_eq!(
            entries
                .get("link")
                .map(|(t, .., l)| (t.is_symlink(), l.clone())),
            Some((true, Some("a.txt".to_string())))
        );
        // Link targets are stored byte for byte, so the unpacked tree matches git's blobs.
        assert_eq!(
            entries.get("odd").and_then(|(.., l)| l.clone()).as_deref(),
            Some("sub//./b.txt")
        );
        assert_eq!(
            entries.get("long").and_then(|(.., l)| l.clone()).as_deref(),
            Some(long_target.as_str())
        );
        // Every entry is stamped with the requested owner.
        for (name, (_, uid, gid, _)) in &entries {
            assert_eq!((*uid, *gid), (4242, 4243), "owner of {name}");
        }

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn checkout_virtiofs_cmdline_pins_the_agent_contract() {
        assert_eq!(
            checkout_virtiofs_cmdline("/builds/grp/proj", false, "80%", false),
            " VIRTKIT_VIRTIOFS=cibuild:/builds/grp/proj",
            "a read-write checkout has no layer to size"
        );
        assert_eq!(
            checkout_virtiofs_cmdline("/builds/grp/proj", false, "80%", true),
            " VIRTKIT_VIRTIOFS=cibuild:/builds/grp/proj",
            "a read-write checkout has no upper to seed either"
        );
        assert_eq!(
            checkout_virtiofs_cmdline("/builds/grp/proj", true, "80%", false),
            " VIRTKIT_VIRTIOFS=cibuild:/builds/grp/proj VIRTKIT_VIRTIOFS_OVERLAY=cibuild \
             VIRTKIT_VIRTIOFS_OVERLAY_SIZE=80%"
        );
        assert_eq!(
            checkout_virtiofs_cmdline("/builds/grp/proj", true, "80%", true),
            " VIRTKIT_VIRTIOFS=cicheckout:/run/virtkit-checkout,cibuild:/builds/grp/proj \
             VIRTKIT_VIRTIOFS_OVERLAY=cibuild VIRTKIT_VIRTIOFS_OVERLAY_SIZE=80% \
             VIRTKIT_VIRTIOFS_OVERLAY_SEED=cibuild:/run/virtkit-checkout/worktree.tar",
            "the seed share is mounted first, then named as the overlay's seed"
        );
    }

    /// The size crosses into the guest's mount options, so what reaches the cmdline has to be a
    /// tmpfs size and nothing else — a value carrying a separator would mount the job's writable
    /// layer with options the operator never wrote.
    #[test]
    fn only_a_tmpfs_size_reaches_the_overlay_cmdline() {
        for good in ["80%", "100%", "1%", "12G", "512M", "1024k", "2048"] {
            assert_eq!(checkout_overlay_size(good).unwrap(), good);
        }
        for bad in [
            "",
            "80 %",
            "80%,mode=0777",
            "eighty",
            "%80",
            "12GB",
            "12Gi",
            "-1",
            // All of the memory is a policy; more than all of it is a typo, and zero is a layer
            // no job could write a byte to. A percentage that overflows a u32 is not a bypass.
            "101%",
            "4294967296%",
            "0",
            "0%",
        ] {
            assert!(
                checkout_overlay_size(bad).is_err(),
                "accepted {bad:?} as a tmpfs size"
            );
        }
    }

    #[test]
    fn sizing() {
        assert_eq!(vm_size(&ctx(None, None)).unwrap(), (4, "8G".into()));
        assert_eq!(
            vm_size(&ctx(Some("12"), Some("32G"))).unwrap(),
            (12, "32G".into())
        );
        // clamped to the ceilings
        assert_eq!(
            vm_size(&ctx(Some("64"), Some("256G"))).unwrap(),
            (16, "64G".into())
        );
        // garbage rejected
        assert!(vm_size(&ctx(Some("zero"), None)).is_err());
        assert!(vm_size(&ctx(Some("0"), None)).is_err());
        assert!(vm_size(&ctx(None, Some("64"))).is_err());
        assert!(vm_size(&ctx(None, Some("4096M"))).is_err());
    }

    /// A memory budget is a host ceiling like `max_mem`: a request above the whole budget is
    /// clamped to it rather than left to fail admission, which no retry could ever satisfy.
    #[test]
    fn sizing_clamps_to_the_memory_budget() {
        let mut ctx = ctx(None, Some("64G"));
        assert_eq!(vm_size(&ctx).unwrap().1, "64G", "max_mem alone");
        ctx.cfg.executor.schedule.mem_budget = Some("48G".into());
        assert_eq!(vm_size(&ctx).unwrap().1, "48G");
        // The lower of the two ceilings wins whichever it is.
        ctx.cfg.executor.schedule.mem_budget = Some("256G".into());
        assert_eq!(vm_size(&ctx).unwrap().1, "64G");
        // A job that asked for nothing keeps the configured default, budget or not.
        let mut plain = self::ctx(None, None);
        plain.cfg.executor.schedule.mem_budget = Some("2G".into());
        assert_eq!(vm_size(&plain).unwrap().1, "8G");
    }

    /// Base sizes above the ceilings are clamped like explicit requests.
    #[test]
    fn sizing_clamps_the_base_values_to_the_ceilings() {
        let mut ctx = ctx(None, None);
        ctx.cfg.executor.vm.max_cpus = Some(2);
        ctx.cfg.executor.vm.max_mem = Some("6G".into());
        assert_eq!(vm_size(&ctx).unwrap(), (2, "6G".into()));
    }

    /// A compose service's declared sizing obeys the same `[executor.vm] max_*` ceilings a job's
    /// own MICROVM_CPUS/MICROVM_MEM requests are clamped to; an undeclared axis stays
    /// `None` (the service default), never the job base size.
    #[test]
    fn service_sizing_clamps_to_the_host_ceilings() {
        let ctx = ctx(None, None); // vm: 4 cpus / 8G, max: 16 / 64G
        let service = |marker: &str| {
            crate::compose::parse(
                &format!("services:\n  db:\n    image: x\n{marker}"),
                std::path::Path::new("/b"),
                &|_| None,
                None,
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        // over the ceilings: clamped to them
        let mut unit = service("    x-virtkit: { cpus: 32, mem: 100G }\n");
        clamp_service_size(&ctx.cfg, &mut unit).unwrap();
        assert_eq!(unit.cpus, Some(16));
        assert_eq!(unit.mem.as_deref(), Some("65536M"));
        // a `[executor.schedule] mem_budget` below `max_mem` is the effective ceiling: a service
        // sized above the whole budget could never boot healthily.
        let mut budgeted = self::ctx(None, None);
        budgeted.cfg.executor.schedule.mem_budget = Some("32G".into());
        let mut unit = service("    x-virtkit: { cpus: 2, mem: 100G }\n");
        clamp_service_size(&budgeted.cfg, &mut unit).unwrap();
        assert_eq!(unit.mem.as_deref(), Some("32768M"));
        // under them: kept verbatim
        let mut unit = service("    x-virtkit: { cpus: 2, mem: 512M }\n");
        clamp_service_size(&ctx.cfg, &mut unit).unwrap();
        assert_eq!(unit.cpus, Some(2));
        assert_eq!(unit.mem.as_deref(), Some("512M"));
        // undeclared: untouched
        let mut unit = service("");
        clamp_service_size(&ctx.cfg, &mut unit).unwrap();
        assert_eq!((unit.cpus, unit.mem), (None, None));
    }

    /// A service installed from an ISO takes its compose size, else its bundle's, clamped either
    /// way; only Windows has a minimum. It has one NIC, and its own kernel and login environment.
    #[test]
    fn a_windows_service_is_sized_from_its_bundle_and_clamped() {
        let ctx = ctx(None, None); // vm: 4 cpus / 8G, max: 16 / 64G
        let service = |marker: &str| {
            crate::compose::parse(
                &format!("services:\n  dc:\n    image: x\n{marker}"),
                std::path::Path::new("/b"),
                &|_| None,
                None,
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        let mut unit = service("");
        size_windows_service(&ctx.cfg, &mut unit, Some(32), Some("6G".into()), false).unwrap();
        assert_eq!((unit.cpus, unit.mem.as_deref()), (Some(16), Some("6G")));
        let mut unit = service("    x-virtkit: { cpus: 2, mem: 100G }\n");
        size_windows_service(&ctx.cfg, &mut unit, Some(8), Some("6G".into()), false).unwrap();
        assert_eq!((unit.cpus, unit.mem.as_deref()), (Some(2), Some("65536M")));
        let mut unit = service("    x-virtkit: { mem: 1G }\n");
        let err = format!(
            "{:#}",
            size_windows_service(&ctx.cfg, &mut unit, None, None, false).unwrap_err()
        );
        assert!(err.contains("Windows needs"), "{err}");
        size_windows_service(&ctx.cfg, &mut unit, None, None, true).unwrap();
        assert!(refuse_windows_nics(&service("")).is_ok());
        let err = format!(
            "{:#}",
            refuse_windows_nics(&service("    x-virtkit: { nics: 2 }\n")).unwrap_err()
        );
        assert!(err.contains("one NIC"), "{err}");
        assert!(refuse_windows_kernel(&service("")).is_ok());
        for (marker, key) in [
            ("kernel_args: [quiet]", "x-virtkit.kernel_args"),
            ("kernel: image", "x-virtkit.kernel"),
            ("kernel: { from: local/k }", "x-virtkit.kernel"),
        ] {
            let yaml = format!("    x-virtkit: {{ {marker} }}\n");
            let err = format!("{:#}", refuse_windows_kernel(&service(&yaml)).unwrap_err());
            assert!(
                err.contains(&format!(
                    "{key}: a system installed from an ISO boots its own"
                )),
                "{err}"
            );
        }
        assert!(refuse_windows_login_env(&service("")).is_ok());
        for value in ["all", "[]", "[MARK]"] {
            let yaml = format!("    x-virtkit: {{ login_env: {value} }}\n");
            let err = refuse_windows_login_env(&service(&yaml)).unwrap_err();
            assert!(err.to_string().contains("x-virtkit.login_env"), "{err}");
        }
    }

    /// Neither the job VM nor an installed system hands PID 1 to an image init, so a fleet asking
    /// for that init's argv is refused there rather than booted without it.
    #[test]
    fn a_handoff_is_refused_where_no_agent_hands_pid_1_over() {
        let service = |marker: &str| {
            crate::compose::parse(
                &format!("services:\n  db:\n    image: x\n{marker}"),
                std::path::Path::new("/b"),
                &|_| None,
                None,
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        refuse_handoff(
            &service("    x-virtkit: { init: image }\n"),
            "an installed system",
        )
        .unwrap();
        let asks = service("    x-virtkit: { init: image, init_argv: [/sbin/init, -s] }\n");
        let err = refuse_handoff(&asks, "an installed system")
            .unwrap_err()
            .to_string();
        assert!(err.contains("init_argv has no init to reach"), "{err}");
        let asks = service("    x-virtkit: { init: image, root: ro }\n");
        let err = refuse_handoff(&asks, "an installed system")
            .unwrap_err()
            .to_string();
        assert!(err.contains("`root: ro` has no init to reach"), "{err}");
    }

    #[test]
    fn a_job_cannot_claim_host_usb_devices() {
        let unit = crate::compose::parse(
            "services:\n  db:\n    image: x\n    x-virtkit: { usb: ['1-2'] }\n",
            std::path::Path::new("/b"),
            &|_| None,
            None,
        )
        .unwrap()
        .pop()
        .unwrap();
        let err = compose_unit_media(&ctx(None, None), &unit).err().unwrap();
        assert!(err.to_string().contains("USB passthrough"), "{err}");
        refuse_job_usb(&unit.name, &[]).unwrap();
    }

    /// A job-authored fleet cannot grant itself host KVM. Checked where the fleet loads, so
    /// it covers the primary as well as the siblings — `compose_service_units` drops the
    /// primary, so a later per-service pass would let `compose:file#builder` nest silently.
    #[test]
    fn a_fleet_may_ask_to_nest_only_where_the_runner_allows_it() {
        let service = |marker: &str| {
            crate::compose::parse(
                &format!("services:\n  db:\n    image: x\n{marker}"),
                std::path::Path::new("/b"),
                &|_| None,
                None,
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        let asks = service("    x-virtkit: { nested: true }\n");
        // ungranted the request is refused, not cleared
        let err = refuse_job_nesting(false, &asks).unwrap_err().to_string();
        assert!(err.contains("needs a runner that allows nesting"), "{err}");
        // granted, the same fleet loads
        refuse_job_nesting(true, &asks).unwrap();
        // declaring it off is not a request, and neither is leaving it out
        for granted in [false, true] {
            refuse_job_nesting(granted, &service("    x-virtkit: { nested: false }\n")).unwrap();
            refuse_job_nesting(granted, &service("")).unwrap();
        }
    }

    #[test]
    fn a_kernel_image_ref_is_refused_where_an_image_ref_is() {
        // The resolver plan_services hands `kernel_image`: a bad pipeline ref and a local name
        // leaving `[local] dir` are refused before any pull.
        let cfg = Config::default();
        let state = std::env::temp_dir().join(format!("vk-vm-kimage-{}", std::process::id()));
        for (from, want) in [
            ("pipeline/x:1", "invalid pipeline image tag"),
            ("local/../../etc", "invalid local image name"),
            ("local/.hidden", "invalid local image name"),
        ] {
            let kernel = crate::run::KernelSource::image(Some(from), None).unwrap();
            let err = crate::units::kernel_image(&kernel, |image| {
                crate::pipeline::resolve_ref(&cfg, &state, None, image)
            })
            .unwrap_err();
            let err = format!("{err:#}");
            // Named once, whether or not the resolver's own error names it.
            let named = [
                format!("kernel image {from}: "),
                format!("kernel: image {from}"),
            ];
            assert!(named.iter().any(|n| err.starts_with(n)), "{err}");
            assert_eq!(err.matches(from).count(), 1, "{err}");
            assert!(err.contains(want), "{from}: {err}");
        }
    }

    #[test]
    fn a_fleet_may_not_hand_its_guests_secrets_volumes_or_kernel_files() {
        let dir = std::env::temp_dir().join(format!("vk-vm-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pw"), "s3cret").unwrap();
        let unit = |yaml: &str| {
            crate::compose::parse(
                &format!("services:\n  db:\n    image: x\n{yaml}"),
                &dir,
                &|_| None,
                None,
            )
            .unwrap()
            .pop()
            .unwrap()
        };
        let secret = unit("    secrets: [pw]\nsecrets:\n  pw:\n    file: ./pw\n");
        let volume = unit("    volumes: [\"./pw:/etc/pw\"]\n");
        let named = unit("    volumes: [v:/d]\nvolumes:\n  v:\n");
        let host_wide = unit("    volumes: [v:/d]\nvolumes:\n  v:\n    name: media\n");
        let kernel = unit("    x-virtkit: { kernel: /boot/vmlinuz }\n");
        let image_kernel = unit("    x-virtkit: { kernel: image }\n");
        let image_kernel_file = unit("    x-virtkit: { kernel: { path: /boot/vmlinuz } }\n");
        // Another image's kernel is pulled like the service's own image.
        let from_kernel = unit(
            "    x-virtkit: { kernel: { from: docker.io/library/debian:13, path: /vmlinuz } }\n",
        );
        // A path in `from` would reach the node's files: the fleet does not load.
        for from in ["./pw", "/etc", "../x"] {
            let yaml = format!(
                "services:\n  db:\n    image: x\n    x-virtkit: {{ kernel: {{ from: {from} }} }}\n"
            );
            let err = crate::compose::parse(&yaml, &dir, &|_| None, None).unwrap_err();
            assert!(
                format!("{err:#}").contains("must be an image reference, not a path"),
                "{from}: {err:#}"
            );
        }
        // Kernel arguments do not name files for the host to open.
        let kernel_args = unit("    x-virtkit: { kernel_args: [vsyscall=xonly] }\n");
        let plain = unit("");
        let _ = std::fs::remove_dir_all(&dir);
        let err = refuse_job_host_files(&secret).unwrap_err().to_string();
        assert!(err.contains("secrets: are not supported"), "{err}");
        let err = refuse_job_host_files(&volume).unwrap_err().to_string();
        assert!(err.contains("volumes: are not supported"), "{err}");
        for unit in [&named, &host_wide] {
            let err = refuse_job_host_files(unit).unwrap_err().to_string();
            assert!(err.contains("named volumes are not supported"), "{err}");
        }
        let err = refuse_job_host_files(&kernel).unwrap_err().to_string();
        assert!(
            err.contains("x-virtkit.kernel: /boot/vmlinuz is not supported"),
            "{err}"
        );
        assert!(err.contains("{ from: <image>, path: <file> }"), "{err}");
        refuse_job_host_files(&image_kernel).unwrap();
        refuse_job_host_files(&image_kernel_file).unwrap();
        refuse_job_host_files(&from_kernel).unwrap();
        refuse_job_host_files(&kernel_args).unwrap();
        refuse_job_host_files(&plain).unwrap();
    }

    #[test]
    fn the_job_vm_takes_its_primarys_kernel_args_then_the_jobs() {
        let mut job = ctx(None, None);
        assert!(job_kernel_args(&job, Vec::new()).unwrap().is_empty());
        let primary = vec!["vsyscall=none".to_string()];
        assert_eq!(
            job_kernel_args(&job, primary.clone()).unwrap(),
            ["vsyscall=none"]
        );
        job.kernel_args_req = Some("  ".into());
        assert!(job_kernel_args(&job, Vec::new()).unwrap().is_empty());
        job.kernel_args_req = Some("vsyscall=xonly  mitigations=off".into());
        assert_eq!(
            job_kernel_args(&job, primary).unwrap(),
            ["vsyscall=none", "vsyscall=xonly", "mitigations=off"]
        );
        for (req, want) in [
            (
                "quiet ip=dhcp",
                "`ip=dhcp` would override vk's own kernel arguments",
            ),
            ("VIRTKIT_HOSTNAME=x", "`VIRTKIT_HOSTNAME=x` would override"),
            ("a=\"b c\"", "printable ASCII without double quotes"),
        ] {
            job.kernel_args_req = Some(req.into());
            let err = format!("{:#}", job_kernel_args(&job, Vec::new()).unwrap_err());
            assert!(err.starts_with("MICROVM_KERNEL_ARGS: "), "{err}");
            assert!(err.contains(want), "{req}: {err}");
        }
    }

    #[test]
    fn the_job_vms_kernel_args_precede_cmdline_extra_and_must_fit() {
        let mut cfg = Config::default();
        let args = ["vsyscall=xonly".to_string(), "quiet".to_string()];
        assert_eq!(job_cmdline_tail(&cfg, &[]), "");
        assert_eq!(job_cmdline_tail(&cfg, &args), " vsyscall=xonly quiet");
        cfg.executor.vm.cmdline_extra = "vsyscall=none".into();
        assert_eq!(
            job_cmdline_tail(&cfg, &args),
            " vsyscall=xonly quiet vsyscall=none"
        );
        // The head and tail are a floor: what fits them alone is the supervisor's to judge.
        let room = crate::fullvm::MAX_KERNEL_CMDLINE
            - job_cmdline_head(&cfg).len()
            - job_cmdline_tail(&cfg, &[]).len();
        check_job_cmdline_floor(&cfg, &["a".repeat(room - 1)]).unwrap();
        let err = check_job_cmdline_floor(&cfg, &["a".repeat(room)]).unwrap_err();
        assert!(
            err.to_string().ends_with(
                "at least 2048 bytes (kernel arguments and [executor.vm] cmdline_extra \
                            included), over the kernel's 2047"
            ),
            "{err}"
        );
    }

    /// The runner may grant nesting, but only where host KVM will actually nest — asking
    /// on a host that will not is a misconfiguration, not a guest that quietly lacks VMX.
    #[test]
    fn nesting_is_refused_on_a_host_that_will_not_nest() {
        let err = refuse_unsupported_nesting(true, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not allow nesting"), "{err}");
        // granted and supported, and every shape of not asking
        refuse_unsupported_nesting(true, true).unwrap();
        refuse_unsupported_nesting(false, false).unwrap();
        refuse_unsupported_nesting(false, true).unwrap();
    }

    #[test]
    fn a_percentage_memory_budget_is_a_share_of_this_host() {
        // MemTotal always reads somewhat under the machine's nominal size, so the share is
        // rounded up to the whole-GiB unit job sizes come in — except at 100%, which never
        // claims more whole GiB than the host reports.
        let total = 30 * 1024 + 512;
        assert_eq!(parse_budget_mib("50%", Some(total)).unwrap(), 16 * 1024);
        assert_eq!(parse_budget_mib("60%", Some(total)).unwrap(), 19 * 1024);
        assert_eq!(parse_budget_mib("100%", Some(total)).unwrap(), 30 * 1024);
        // An exact size is unchanged, and needs no reading of the host.
        assert_eq!(parse_budget_mib("20G", None).unwrap(), 20 * 1024);
        for invalid in ["0%", "101%", "%", "50", "0G", "-1%", "5 %", "50g"] {
            assert!(
                parse_budget_mib(invalid, Some(total)).is_err(),
                "{invalid:?} must be rejected"
            );
        }
        // A percentage of a host that cannot be measured is refused, not silently taken as all
        // of it: the budget is the one number that must never be guessed upwards.
        assert!(
            parse_budget_mib("50%", None)
                .unwrap_err()
                .to_string()
                .contains("MemTotal")
        );
        // Rounding up means any percentage of a host with at least a GiB resolves to at least
        // one whole GiB; only a host with under a GiB has no budget to give at all.
        assert_eq!(parse_budget_mib("1%", Some(1024)).unwrap(), 1024);
        assert!(parse_budget_mib("50%", Some(512)).is_err());
    }

    /// The ceiling a finished run is stamped with and the ceiling the next admission looks it
    /// up under are computed in two different processes. They agree only because both route
    /// through `declared_mem_mib`, and `under_ceiling` matches on exact equality — so any drift
    /// between them turns `from_history` into a permanent, silent fallback to declared sizes.
    #[test]
    fn a_remembered_run_is_what_the_next_admission_reserves() {
        let dir = std::env::temp_dir().join(format!("vk-hist-seam-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut ctx = ctx(None, Some("8G"));
        ctx.cfg.state_dir = Some(dir.clone());
        ctx.cfg.executor.schedule.mem_budget = Some("48G".into());
        ctx.cfg.executor.schedule.from_history = true;

        let ceiling_mib = declared_mem_mib(&ctx).unwrap();
        assert_eq!(ceiling_mib, 8192, "the job declares what the test set");
        crate::admit::remember(
            &ctx.history_dir(),
            &ctx.usage_key(),
            crate::admit::Run {
                peak: 1000 * 1024 * 1024,
                ceiling: ceiling_mib * 1024 * 1024,
                ..crate::admit::Run::default()
            },
        );
        // 1000 MiB + 25% headroom, under the 8 GiB it declares.
        assert_eq!(
            crate::admit::expect_mib(
                &ctx.history_dir(),
                &ctx.usage_key(),
                ceiling_mib,
                ceiling_mib
            ),
            Some(1250),
            "the run just recorded is what the next admission reserves"
        );
        // With services, the history is still the one stamped with the guest's size, and
        // capped at the guest's and the services' together: their VMs are in its peaks.
        assert_eq!(
            admit_memory(&ctx, ceiling_mib, 4096)
                .unwrap()
                .unwrap()
                .want_mib,
            1250
        );
        crate::admit::remember(
            &ctx.history_dir(),
            &ctx.usage_key(),
            crate::admit::Run {
                peak: 20000 * 1024 * 1024,
                ceiling: ceiling_mib * 1024 * 1024,
                ..crate::admit::Run::default()
            },
        );
        assert_eq!(
            admit_memory(&ctx, ceiling_mib, 4096)
                .unwrap()
                .unwrap()
                .want_mib,
            ceiling_mib + 4096
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A job's services count against the budget beside its guest; a job and services that
    /// never fit are refused, naming the services rather than the guest's size alone.
    #[test]
    fn admission_counts_the_services() {
        let dir = std::env::temp_dir().join(format!("vk-admit-svc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config {
            state_dir: Some(dir.clone()),
            ..Config::default()
        };
        cfg.executor.schedule.disk_admission = Some(false);
        cfg.executor.schedule.mem_budget = Some("8G".into());
        cfg.executor.schedule.wait_timeout_secs = Some(0);
        let ctx = JobCtx::new_for_job(cfg, "43".into()).unwrap();
        drop(admit(&ctx, 2, "4G", (0, 4096)).unwrap().unwrap());
        let err = format!("{:#}", admit(&ctx, 2, "4G", (0, 5120)).unwrap_err());
        assert!(err.contains("its services' 5120 MiB"), "{err}");

        // vCPUs likewise, against the host's vCPU budget.
        let mut ctx = ctx;
        ctx.cfg.executor.schedule.mem_budget = None;
        ctx.cfg.executor.schedule.cpu_overcommit = Some(1.0);
        let budget = cpu_budget(&ctx.cfg).unwrap();
        drop(admit(&ctx, 1, "4G", (budget - 1, 0)).unwrap().unwrap());
        let err = format!("{:#}", admit(&ctx, 1, "4G", (budget, 0)).unwrap_err());
        assert!(
            err.contains(&format!("its services' {budget} included")),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With no budget configured and disk admission off the gate is absent: nothing is claimed,
    /// and no ledger is created under the state dir. Disk admission is on by default, and on
    /// its own claims room for the job dir and no memory.
    #[test]
    fn admission_is_absent_without_a_budget_or_disk_admission() {
        let dir = std::env::temp_dir().join(format!("vk-admit-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config {
            state_dir: Some(dir.clone()),
            ..Config::default()
        };
        cfg.executor.schedule.disk_admission = Some(false);
        let mut ctx = JobCtx::new_for_job(cfg, "42".into()).unwrap();
        assert!(ctx.cfg.executor.schedule.mem_budget.is_none());
        assert!(admit(&ctx, 2, "8G", (0, 0)).unwrap().is_none());
        assert!(!ctx.admit_dir().exists(), "no ledger without a budget");

        let schedule = &mut ctx.cfg.executor.schedule;
        schedule.disk_admission = None;
        schedule.disk_default = Some("1G".into());
        schedule.wait_timeout_secs = Some(0);
        std::fs::create_dir_all(&ctx.job_dir).unwrap();
        let held = admit(&ctx, 2, "8G", (0, 0)).unwrap();
        assert!(held.is_some(), "disk admission is on by default");
        let entry = std::fs::read_to_string(ctx.admit_dir().join("42")).unwrap();
        assert!(
            entry.starts_with("0 ") && entry.ends_with(&format!(" granted disk={}\n", 1u64 << 30)),
            "{entry}"
        );
        drop(held);

        // Not a size at all (only `G` is): refused before any history is consulted.
        ctx.cfg.executor.schedule.disk_default = Some("1T".into());
        let err = admit(&ctx, 2, "8G", (0, 0)).unwrap_err();
        assert!(
            format!("{err:#}").contains("disk_default \"1T\""),
            "{err:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Unset, the default is capped at the filesystem, so a small one runs new jobs one at a
    /// time rather than none; set, it is taken as given, for admission to refuse if it cannot
    /// fit.
    #[test]
    fn the_built_in_disk_default_fits_the_filesystem_and_a_set_one_is_as_given() {
        const GIB: u64 = 1 << 30;
        assert_eq!(disk_default(None, 100 * GIB).unwrap(), DISK_DEFAULT);
        assert_eq!(disk_default(None, 3 * GIB).unwrap(), 3 * GIB);
        assert_eq!(disk_default(Some("20G"), 3 * GIB).unwrap(), 20 * GIB);
        assert!(disk_default(Some("8GiB"), 100 * GIB).is_err());
        assert!(disk_default(Some("0G"), 100 * GIB).is_err());
    }

    #[test]
    fn cidr_and_netmask() {
        assert_eq!(
            split_cidr("192.168.231.16/24").unwrap(),
            ("192.168.231.16".into(), 24)
        );
        assert_eq!(split_cidr("10.0.0.1/8").unwrap(), ("10.0.0.1".into(), 8));
        assert!(split_cidr("10.0.0.1").is_err());
        assert!(split_cidr("10.0.0.1/33").is_err());
        assert_eq!(prefix_to_netmask(24), "255.255.255.0");
        assert_eq!(prefix_to_netmask(16), "255.255.0.0");
        assert_eq!(prefix_to_netmask(8), "255.0.0.0");
        assert_eq!(prefix_to_netmask(0), "0.0.0.0");
        assert_eq!(prefix_to_netmask(32), "255.255.255.255");
    }

    #[test]
    fn confined_dockerfile_stays_inside_the_checkout() {
        let root = std::env::temp_dir().join(format!("vk-confine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("docker")).unwrap();
        std::fs::write(root.join("Dockerfile"), b"FROM scratch\n").unwrap();
        std::fs::write(root.join("docker").join("ci"), b"FROM scratch\n").unwrap();

        // A plain repo-relative Dockerfile resolves inside the checkout.
        assert!(confined_dockerfile(&root, "Dockerfile").is_ok());
        assert!(confined_dockerfile(&root, "docker/ci").is_ok());

        // Absolute paths (which `Path::join` would honour, discarding the base) and `..`
        // traversal are refused before any read.
        assert!(confined_dockerfile(&root, "/etc/passwd").is_err());
        assert!(confined_dockerfile(&root, "../../etc/passwd").is_err());
        assert!(confined_dockerfile(&root, "docker/../../escape").is_err());

        // A symlink committed in the repo that points outside the checkout is refused after
        // canonicalization, even though it has no `..` component.
        let outside = std::env::temp_dir().join(format!("vk-confine-out-{}", std::process::id()));
        let _ = std::fs::remove_file(&outside);
        std::fs::write(&outside, b"FROM scratch\n").unwrap();
        let link = root.join("evil");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(
            confined_dockerfile(&root, "evil").is_err(),
            "a symlink escaping the checkout must be refused"
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_file(&outside);
    }

    #[test]
    fn a_job_env_file_cannot_reach_outside_the_checkout() {
        let root = std::env::temp_dir().join(format!("vk-envconfine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        std::fs::write(root.join("app.env"), b"OK=1\n").unwrap();
        let secrets = std::env::temp_dir().join(format!("vk-envsecret-{}", std::process::id()));
        std::fs::write(&secrets, b"RUNNER_TOKEN=glrt-real\n").unwrap();

        let unit = |files: Vec<(PathBuf, bool)>| {
            let mut u = crate::services::to_units(vec![crate::services::Service {
                name: "x".into(),
                alias: "s".into(),
                entrypoint: vec![],
                command: vec![],
                variables: Default::default(),
            }])
            .pop()
            .unwrap();
            u.env_files = files;
            u
        };

        // Inside the checkout: read, with the paths consumed on the way.
        let mut ok = unit(vec![(root.join("app.env"), true)]);
        resolve_job_env_files(&root, &mut ok).unwrap();
        assert_eq!(ok.environment, vec![("OK".to_string(), "1".to_string())]);
        assert!(ok.env_files.is_empty());

        // An absolute path (which `Path::join` honours, discarding the base), a `..`
        // traversal, and a symlink that leaves the checkout are all refused — before the
        // file is opened, so nothing leaks even into the error.
        let link = root.join("out.env");
        std::os::unix::fs::symlink(&secrets, &link).unwrap();
        for escape in [secrets.clone(), root.join("../../etc/passwd"), link.clone()] {
            let mut bad = unit(vec![(escape.clone(), true)]);
            let msg = format!("{:#}", resolve_job_env_files(&root, &mut bad).unwrap_err());
            assert!(
                msg.contains("outside the repo checkout"),
                "{escape:?}: {msg}"
            );
            assert!(!msg.contains("glrt-real"), "leaked the file: {msg}");
        }

        // Optional does not buy a way past the check: a path outside the checkout is
        // refused whether or not it is there, so the error cannot be read as an answer to
        // "does this host file exist?".
        let outside_absent = std::env::temp_dir().join("vk-definitely-not-here.env");
        for probe in [secrets.clone(), outside_absent] {
            let mut bad = unit(vec![(probe.clone(), false)]);
            let err = resolve_job_env_files(&root, &mut bad).unwrap_err();
            assert!(
                format!("{err:#}").contains("outside the repo checkout"),
                "{probe:?} should be refused the same way whether or not it exists"
            );
        }

        // Inside the checkout, existence is the job's own business: optional and absent is
        // skipped, required and absent is an error.
        let mut absent = unit(vec![(root.join("nope.env"), false)]);
        resolve_job_env_files(&root, &mut absent).unwrap();
        assert!(absent.environment.is_empty());
        let mut needed = unit(vec![(root.join("nope.env"), true)]);
        assert!(resolve_job_env_files(&root, &mut needed).is_err());

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_file(&secrets);
    }

    #[test]
    fn parse_dockerfile_spec_splits_path_params_and_stage() {
        // Bare path: no params, no stage — the context defaults to the Dockerfile's dir.
        let p = parse_dockerfile_spec("docker/wabbuilder/Dockerfile").unwrap();
        assert_eq!(p.path, "docker/wabbuilder/Dockerfile");
        assert_eq!(p.context, None);
        assert_eq!(p.stage, None);
        assert!(p.build_args.is_empty());

        // `#<stage>` selects a target.
        let p = parse_dockerfile_spec("docker/wabbuilder/Dockerfile#bastion-builder").unwrap();
        assert_eq!(p.path, "docker/wabbuilder/Dockerfile");
        assert_eq!(p.context, None);
        assert_eq!(p.stage, Some("bastion-builder"));
        assert!(p.build_args.is_empty());

        // `?context=<dir>` plus repeated `?arg=NAME=VALUE`; query comes before the `#` fragment,
        // and a build-arg value may itself contain `=`.
        let p = parse_dockerfile_spec(
            "docker/wabbuilder/Dockerfile?context=.&arg=UID=1000&arg=KV=a=b#bastion-builder",
        )
        .unwrap();
        assert_eq!(p.path, "docker/wabbuilder/Dockerfile");
        assert_eq!(p.context, Some("."));
        assert_eq!(p.stage, Some("bastion-builder"));
        assert_eq!(p.build_args, vec![("UID", "1000"), ("KV", "a=b")]);

        // A context override without a stage.
        let p = parse_dockerfile_spec("a/Dockerfile?context=a/ctx").unwrap();
        assert_eq!(p.path, "a/Dockerfile");
        assert_eq!(p.context, Some("a/ctx"));
        assert_eq!(p.stage, None);
        assert!(p.build_args.is_empty());

        // Named contexts (repeatable), mixed with the other params and a stage: each is a
        // NAME=DIR pair, distinct from the positional `context=`.
        let p = parse_dockerfile_spec(
            "docker/dev-container/Dockerfile?buildcontext=shared=shared&arg=X=y\
             &buildcontext=tools=ci/tools#builder-ci",
        )
        .unwrap();
        assert_eq!(p.path, "docker/dev-container/Dockerfile");
        assert_eq!(p.context, None);
        assert_eq!(p.stage, Some("builder-ci"));
        assert_eq!(p.build_args, vec![("X", "y")]);
        assert_eq!(
            p.build_contexts,
            vec![("shared", "shared"), ("tools", "ci/tools")]
        );

        // A malformed or duplicated named context is refused rather than half-honoured.
        assert!(parse_dockerfile_spec("a/Dockerfile?buildcontext=shared").is_err());
        assert!(parse_dockerfile_spec("a/Dockerfile?buildcontext==shared").is_err());
        assert!(parse_dockerfile_spec("a/Dockerfile?buildcontext=shared=").is_err());
        assert!(parse_dockerfile_spec("a/Dockerfile?buildcontext=p=a&buildcontext=p=b").is_err());

        // A param-only spec without a stage.
        let p = parse_dockerfile_spec("a/Dockerfile?arg=X=y").unwrap();
        assert_eq!(p.stage, None);
        assert_eq!(p.build_args, vec![("X", "y")]);

        // An empty query (`?` with nothing after it) leaves the path bare, no params.
        let p = parse_dockerfile_spec("a/Dockerfile?").unwrap();
        assert_eq!(p.path, "a/Dockerfile");
        assert_eq!(p.context, None);
        assert_eq!(p.stage, None);
        assert!(p.build_args.is_empty());

        // The `#` binds before the `?`, so a `?context=` placed after a `#` is swallowed by the
        // stage rather than parsed as a parameter — pin that ordering.
        let p = parse_dockerfile_spec("a/Dockerfile#s?context=.").unwrap();
        assert_eq!(p.path, "a/Dockerfile");
        assert_eq!(p.context, None);
        assert_eq!(p.stage, Some("s?context=."));

        // An unknown parameter is rejected rather than silently ignored.
        assert!(parse_dockerfile_spec("a/Dockerfile?ctx=.#s").is_err());
        // A known parameter mixed with an unknown one still fails loudly.
        assert!(parse_dockerfile_spec("a/Dockerfile?context=.&bogus=1").is_err());
        // An empty `context=` value is a mistake (use `context=.` for the repo root), not a
        // silent revert to the old repo-root default.
        assert!(parse_dockerfile_spec("a/Dockerfile?context=").is_err());
        // A repeated `context=` is rejected rather than silently taking one.
        assert!(parse_dockerfile_spec("a/Dockerfile?context=a&context=b").is_err());
        // An `arg` missing its `=VALUE` is rejected.
        assert!(parse_dockerfile_spec("a/Dockerfile?arg=NOEQUALS").is_err());
    }

    #[test]
    fn resolve_build_context_defaults_to_the_dockerfile_dir_and_stays_confined() {
        let root = std::env::temp_dir().join(format!("vk-ctx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("docker").join("ci")).unwrap();
        std::fs::write(root.join("docker").join("Dockerfile"), b"FROM scratch\n").unwrap();
        let canon_root = root.canonicalize().unwrap();

        // With no override, the context defaults to the (confined) Dockerfile's own directory.
        let dockerfile = confined_dockerfile(&root, "docker/Dockerfile").unwrap();
        assert_eq!(
            resolve_build_context(&root, &dockerfile, None).unwrap(),
            canon_root.join("docker")
        );

        // A `?context=<dir>` override is confined and resolves inside the checkout.
        assert_eq!(
            resolve_build_context(&root, &dockerfile, Some("docker/ci")).unwrap(),
            canon_root.join("docker").join("ci")
        );
        // An override escaping the checkout is refused, the same way the Dockerfile path is.
        assert!(resolve_build_context(&root, &dockerfile, Some("../escape")).is_err());

        // A degenerate Dockerfile path that resolves to the checkout root itself would default
        // its context to the root's parent — outside the checkout — so it is refused.
        let root_as_dockerfile = confined_dockerfile(&root, ".").unwrap();
        assert!(resolve_build_context(&root, &root_as_dockerfile, None).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn confine_under_rejects_paths_outside_the_root() {
        // Guards a compose file's job-authored `build:` context/Dockerfile paths, which arrive
        // already joined (absolute or `..`-laden) from the shared parser.
        let root = std::env::temp_dir().join(format!("vk-confine-under-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("ctx")).unwrap();
        let canon_root = root.canonicalize().unwrap();

        // An in-checkout context resolves.
        assert!(confine_under(&canon_root, &root.join("ctx")).is_ok());
        // An absolute path outside the checkout (what `base.join("/etc")` yields) is refused.
        assert!(confine_under(&canon_root, Path::new("/etc")).is_err());
        // A `..` traversal out of the checkout is refused after canonicalization.
        assert!(confine_under(&canon_root, &root.join("ctx").join("../../..")).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_ci_service_takes_its_image_from_its_build_not_the_image_cache() {
        use crate::compose::Source;
        // A compose `build:` unit is built and then asked where it landed, rather than
        // provisioned at a predicted address: this process need not reach the stage key
        // prepare's build used, so the address it would compute can name an entry that was
        // never written (see the branch in `plan_services`).
        assert_eq!(
            service_media(&Source::Build {
                dockerfiles: vec![PathBuf::from("Dockerfile")],
                context: PathBuf::from("."),
                build_contexts: Vec::new(),
                target: None,
                args: Vec::new(),
            }),
            ServiceMedia::Build
        );
        // The other two are unchanged: a `dockerfile:` ref builds from the job's checkout,
        // and a plain ref resolves through the shared image cache.
        assert_eq!(
            service_media(&Source::Image("dockerfile:svc/Dockerfile".into())),
            ServiceMedia::Git("svc/Dockerfile")
        );
        assert_eq!(
            service_media(&Source::Image("alpine:3.21".into())),
            ServiceMedia::Image("alpine:3.21")
        );
        // `plan_services` rejects bundles as a distinct media type.
        assert_eq!(
            service_media(&Source::Bundle {
                dir: PathBuf::from("/b/win"),
                command: None,
                snapshot: false,
                machine: false,
            }),
            ServiceMedia::Bundle
        );
    }

    /// A write that found no space names the filesystem it filled and how full that is, ahead
    /// of the bare `ENOSPC`; any other failure is left as it was.
    #[test]
    fn a_full_filesystem_is_named_in_front_of_the_error() {
        use std::io::ErrorKind::{PermissionDenied, QuotaExceeded, StorageFull};
        let dir = std::env::temp_dir();
        let failed = |kind| {
            anyhow::Error::new(std::io::Error::from(kind)).context("writing /jobs/1/atop.dir")
        };
        let enospc = failed(StorageFull);
        assert_eq!(storage_full(&enospc), Some(StorageFull));
        let named = format!("{:#}", name_full_fs(enospc, &dir));
        // "is full" or "ran out of space", as the real filesystem's figures have it.
        let lead = format!("{} ", dir.display());
        assert!(named.starts_with(&lead), "{named}");
        assert!(
            named.contains(" used): writing /jobs/1/atop.dir: "),
            "{named}"
        );

        // A quota is not in the filesystem's figures, so none are given.
        let edquot = failed(QuotaExceeded);
        assert_eq!(storage_full(&edquot), Some(QuotaExceeded));
        assert_eq!(
            format!(
                "{:#}",
                name_full_fs(edquot, Path::new("/var/lib/virtkit/jobs"))
            ),
            format!(
                "/var/lib/virtkit/jobs is over its disk quota: writing /jobs/1/atop.dir: {}",
                std::io::Error::from(QuotaExceeded)
            )
        );

        let other = failed(PermissionDenied);
        assert_eq!(storage_full(&other), None);
        let kept = format!("{:#}", name_full_fs(other, &dir));
        assert!(kept.starts_with("writing /jobs/1/atop.dir: "), "{kept}");

        // No filesystem to ask about leaves the error as it came.
        let unnamed = anyhow::Error::new(std::io::Error::from(StorageFull));
        let missing = dir.join("vk-no-such-dir-for-name-full-fs");
        assert_eq!(
            format!("{:#}", name_full_fs(unnamed, &missing)),
            std::io::Error::from(StorageFull).to_string()
        );

        let jobs = Path::new("/var/lib/virtkit/jobs");
        let bytes_out = crate::usage::FsSpace {
            avail: 0,
            total: 128 << 30,
            files_avail: 1 << 20,
            files: 8 << 20,
        };
        assert!(exhausted(&bytes_out));
        assert_eq!(
            full_fs(jobs, bytes_out),
            "/var/lib/virtkit/jobs is full (128.0 GiB of 128.0 GiB used)"
        );
        let inodes_out = crate::usage::FsSpace {
            avail: 64 << 30,
            files_avail: 0,
            ..bytes_out
        };
        assert!(exhausted(&inodes_out));
        assert_eq!(
            full_fs(jobs, inodes_out),
            "/var/lib/virtkit/jobs is out of inodes (8388608 of 8388608 used)"
        );
        // A filesystem with no fixed inode count (btrfs) is never out of inodes.
        let no_inode_count = crate::usage::FsSpace {
            files_avail: 0,
            files: 0,
            ..inodes_out
        };
        assert!(!exhausted(&no_inode_count));
        assert_eq!(
            full_fs(jobs, no_inode_count),
            "/var/lib/virtkit/jobs ran out of space (64.0 GiB of 128.0 GiB used)"
        );
    }

    /// An atop setup failure fails the job only where it found the job dirs' filesystem full.
    #[test]
    fn only_a_full_job_dirs_filesystem_fails_the_atop_setup() {
        use std::io::ErrorKind::StorageFull;
        let unasked = || panic!("a write to the job dirs' filesystem needs no statvfs");
        assert!(atop_failure_is_fatal(Some(StorageFull), true, unasked));
        assert!(atop_failure_is_fatal(Some(StorageFull), false, || true));
        // A full archive elsewhere costs only the statistics.
        assert!(!atop_failure_is_fatal(Some(StorageFull), false, || false));
        assert!(!atop_failure_is_fatal(None, true, || true));
    }

    /// A path that does not exist yet is on its nearest existing ancestor's filesystem.
    #[test]
    fn same_fs_answers_for_a_missing_path_with_its_ancestor() {
        let dir = std::env::temp_dir();
        assert!(same_fs(&dir, &dir.join("vk-no-such-dir/child")));
        assert!(!same_fs(&dir, Path::new("/proc")));
    }
}
