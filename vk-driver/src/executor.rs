//! run_exec: execute one gitlab-runner stage script inside the job's VM.
//!
//! gitlab-runner hands us a script *path*; we pipe its content into the stdin of
//! a shell started by the in-guest virtkit-agent (vsock), and relay stdout/stderr —
//! gitlab-runner captures both for the job log. This is the virtkit-agent client
//! protocol with a file (not the terminal) as the stdin source, hence a local
//! pump instead of vk_core::exec::client.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use futures::{SinkExt, StreamExt};
use tokio_util::sync::CancellationToken;
use vk_core::addr::SocketAddr;
use vk_core::messages::{CmdExec, CmdResult, Fd, Message, RunMode};

use crate::jobctx::JobCtx;
use crate::task::AbortOnDrop;

const STDIN_CHUNK: usize = 4096;

/// Where a guest command's stdout/stderr go. `Inherit` relays them straight to the
/// process stdout/stderr (the default — `vk run`, the gitlab-runner stages, internal
/// quiesce commands). `Routed` hands each chunk to a callback tagged by fd — the `vk
/// build` progress reporter uses this to line-buffer and stage-prefix RUN output so
/// concurrent stages stay legible instead of interleaving unattributed.
/// The callback a [`OutputSink::Routed`] hands each output chunk to, tagged by fd.
pub type OutputFn = Arc<dyn Fn(Fd, &[u8]) + Send + Sync>;

#[derive(Clone)]
pub enum OutputSink {
    Inherit,
    Routed(OutputFn),
}

impl OutputSink {
    fn relay(&self, fd: Fd, msg: &[u8]) -> std::io::Result<()> {
        match self {
            OutputSink::Inherit => {
                if matches!(fd, Fd::Stderr) {
                    let mut err = std::io::stderr();
                    err.write_all(msg)?;
                    err.flush()
                } else {
                    let mut out = std::io::stdout();
                    out.write_all(msg)?;
                    out.flush()
                }
            }
            OutputSink::Routed(f) => {
                f(fd, msg);
                Ok(())
            }
        }
    }
}

/// gitlab-runner's final `run_exec` sub-stage, run unconditionally after every other stage
/// (even after a failed script). Its output still lands in the job trace — unlike
/// `cleanup_exec` — so it is where the once-per-job summaries are emitted: the egress audit,
/// the names the job reaches out to, and what it cost the runner.
const FINAL_STAGE: &str = "cleanup_file_variables";

pub async fn run_stage(ctx: &JobCtx, script_path: &Path, stage: Option<&str>) -> Result<CmdResult> {
    let script = std::fs::read(script_path)
        .with_context(|| format!("reading stage script {}", script_path.display()))?;
    // None => virtkit-agent falls back to VIRTKIT_DEFAULT_RUN_USER (the guest
    // image's USER), so an unset MICROVM_USER runs as the image default.
    let result = exec_script(
        &vsock_addr(ctx),
        &guest_shell(ctx),
        script,
        ctx.user_req.clone(),
        &OutputSink::Inherit,
        None,
    )
    .await;
    // Surface egress the switch blocked during this step into the job trace: the switch
    // logs allowlist refusals to a host-side file the job never sees, so a script that
    // fails because it could not reach a host would otherwise get no hint why. Reported
    // whether the step passed or failed.
    report_egress_blocks(ctx, stage);
    // On the last stage, print the once-per-job summaries — the "domains contacted" audit
    // (a no-op unless audit is on), the job's standing list of names, and what the job cost
    // the runner — so they appear at the end of the trace.
    if stage == Some(FINAL_STAGE) {
        report_egress_audit(ctx);
        report_contacted_names(ctx);
        report_resource_usage(ctx).await;
        report_project_usage(ctx);
        finalize_atop(ctx).await;
    }
    result
}

/// Time limit for each guest-agent query in the job's final stage.
const MARK_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// End this job's statistics log on a whole sample and say where it is (`[executor] atop`).
///
/// The guest sampler takes SIGUSR2 as "one last sample, then exit", so asking for that here —
/// the last stage whose output the trace keeps, with the guest still alive — means the log
/// covers the job to its very end instead of stopping at the last interval boundary before
/// teardown. The agent does the asking (`vk-agent atop --stop`, like the writable-layer mark
/// above), so the job's own image needs no shell and the pid it signals is confirmed to be
/// the sampler rather than whatever the job left in that file.
///
/// Briefly bounded: nothing about this may hold a job up, and a log one interval short is a
/// far smaller loss than a stage that hangs. Best effort throughout — a guest that is
/// already gone just gets no signal.
async fn finalize_atop(ctx: &JobCtx) {
    let Some(dir) = crate::atop::job_archive_dir(ctx) else {
        return;
    };
    // Output discarded: the guest side has nothing to say that belongs in a job's trace.
    let quiet = OutputSink::Routed(Arc::new(|_fd, _msg| {}));
    let _ = tokio::time::timeout(
        MARK_BUDGET,
        exec_script(
            &vsock_addr(ctx),
            &[
                crate::run::GUEST_AGENT.to_string(),
                "atop".to_string(),
                "--stop".to_string(),
            ],
            Vec::new(),
            // The sampler is a child of the guest's PID 1, which a job running as the
            // image's own user could not signal.
            Some(GUEST_ROOT.into()),
            &quiet,
            None,
        ),
    )
    .await;
    report_guest(ctx, &crate::atop::log_path(&dir));
}

/// End the trace with what the job's guest did, folded away.
///
/// The log holds a few hundred lines per interval and the account of it is twenty; those twenty
/// are worth a reader's attention at the end of every job, which is why they are here rather
/// than only in `vk atop --summary`. They go in a collapsed section, so a reader who
/// wants them opens them and everyone else sees one line.
///
/// Silent whenever there is nothing to say — recording off, a guest that died before it
/// finished a sample, a log that will not read — because a job's trace is not the place to
/// report that its accounting was unavailable.
fn report_guest(ctx: &JobCtx, log: &std::path::Path) {
    let Some(body) = crate::atop_report::trace_body(log) else {
        return;
    };
    // The command that opens the same log again, so a reader who wants the samples behind the
    // account knows where they are without a path to copy.
    let header = format!("what the job's guest did (vk atop {})", ctx.job_id);
    // One write: the markers and what they wrap have to reach the trace together, or a section
    // that opens in one chunk and closes in another folds the wrong lines away.
    eprint!("{}", section("vk_atop", &header, &body, now_secs()));
}

/// A GitLab trace section, collapsed: the markers it folds between are exact byte sequences
/// (`\e[0K` before each, a carriage return between marker and text), and a section whose
/// framing is off by one byte is a section GitLab does not fold — it prints the escapes into
/// the log instead. Hence one place that writes them, and a test that reads them back.
///
/// `name` identifies the section to the web UI and may hold only letters, digits, `_`, `.` and
/// `-`; anything else is replaced, since a name GitLab rejects would take the fold with it.
fn section(name: &str, header: &str, body: &str, at: u64) -> String {
    let name: String = name
        .chars()
        .map(
            |c| match c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                true => c,
                false => '_',
            },
        )
        .collect();
    let body = match body.ends_with('\n') {
        true => body.to_string(),
        false => format!("{body}\n"),
    };
    // Each marker is preceded by the erase-line escape and separated from the text after it by
    // a carriage return: that is the shape GitLab matches on, and the reason this is one
    // format string rather than a few pushes.
    let start = format!("\x1b[0Ksection_start:{at}:{name}[collapsed=true]\r\x1b[0K");
    let end = format!("\x1b[0Ksection_end:{at}:{name}\r\x1b[0K\n");
    format!("{start}{header}\n{body}{end}")
}

/// Now, in seconds since the epoch — what the section markers are stamped with.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Name the stage in an egress-denied header. The switch records throughout the guest's
/// lifetime, so the same cause can produce denials in several stages. In dry-run the switch
/// carried every flow it records, so the header says nothing was blocked.
fn blocked_header(dry_run: bool, stage: Option<&str>) -> String {
    let label = stage.map(|s| format!(" [{s}]")).unwrap_or_default();
    if dry_run {
        format!("virtkit: egress the allowlist would block (dry-run, not enforced){label}:")
    } else {
        format!("virtkit: egress blocked by the allowlist{label}:")
    }
}

/// Forward egress refusals from the per-job switch (`net.mode = "switch"`) to the job trace.
/// Its denial channel (see egress_report) is hidden from the job and holds one typed record
/// per refusal, except DNS repeats, which arrive as counts a few seconds later. Read from
/// the byte offset saved in the job directory so each record is reported once, in the stage
/// when it was recorded. Deduplicate and print to stderr, captured by gitlab-runner, under
/// a [`blocked_header`] naming `stage`. Best-effort: no channel (net.mode != "switch") or an
/// IO error is a silent no-op.
fn report_egress_blocks(ctx: &JobCtx, stage: Option<&str>) {
    let pos_file = ctx.job_dir.join("egress-denied.offset");
    let start: u64 = std::fs::read_to_string(&pos_file)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let (records, new_offset) =
        crate::egress_report::read_records_since(&ctx.egress_denied_log(), start);
    if new_offset == start {
        return; // nothing new (and no offset to persist)
    }

    for (header, denials) in denial_groups(ctx, stage, records) {
        let lines = crate::egress_report::denial_lines(&denials);
        if !lines.is_empty() {
            eprintln!("{header}");
            for line in &lines {
                eprintln!("  {line}");
            }
        }
    }
    let _ = std::fs::write(&pos_file, new_offset.to_string());
}

/// `records` grouped under the header of what decided them, in this order: blocked by the
/// node's layers, blocked by the hub's rules, flagged by the node's dry-run, then flagged by
/// each of the hub's dry-run rules. A record that does not say — an older switch's — falls in
/// with the run's own dry-run setting, as all of them once did.
fn denial_groups(
    ctx: &JobCtx,
    stage: Option<&str>,
    records: Vec<(crate::egress_report::Denial, crate::egress_report::Attrs)>,
) -> Vec<(String, Vec<crate::egress_report::Denial>)> {
    use vk_hub_proto::egress::EgressLayer;
    let label = stage.map(|s| format!(" [{s}]")).unwrap_or_default();
    let mut groups = vec![
        (blocked_header(false, stage), Vec::new()),
        (
            format!(
                "virtkit: egress blocked by {}{label}:",
                crate::vm::hub_rules_label(ctx)
            ),
            Vec::new(),
        ),
        (blocked_header(true, stage), Vec::new()),
    ];
    for (denial, attrs) in records {
        let at = match (&attrs.rule, attrs.would_block, attrs.layer) {
            (Some(rule), _, _) => {
                let header = format!(
                    "virtkit: egress the hub's dry-run rule {rule} would block (not enforced){label}:"
                );
                match groups.iter().position(|(h, _)| *h == header) {
                    Some(at) => at,
                    None => {
                        groups.push((header, Vec::new()));
                        groups.len() - 1
                    }
                }
            }
            (None, true, _) => 2,
            (None, false, Some(EgressLayer::HubRule)) => 1,
            (None, false, Some(_)) => 0,
            (None, false, None) => match ctx.egress_run_dry_run() {
                true => 2,
                false => 0,
            },
        };
        if let Some((_, denials)) = groups.get_mut(at) {
            denials.push(denial);
        }
    }
    groups
}

/// Print the per-job egress audit summary into the job trace: every external domain the switch
/// saw this job's guest resolve, then every external IP it dialed directly (without a matching
/// resolution), each most-contacted first. In audit mode (`[egress] audit` or
/// `MICROVM_EGRESS_AUDIT`) the switch records each contact to its audit channel (see
/// egress_report); this reads the whole file at the end of the job and leaves it, which the
/// standing list of names below depends on — it reads the same channel just after. The channel
/// is there either way, so this stays gated on the audit setting rather than on the file.
/// Best-effort: nothing contacted is a silent no-op.
fn report_egress_audit(ctx: &JobCtx) {
    // The channel is written whether or not this job audits (see the switch spawn), so what
    // makes the per-run summary an audit feature is this: without it the trace gets the
    // job's standing list of names, not every resolution of this one run.
    if !ctx.egress_audit() {
        return;
    }
    if let Some(summary) = crate::egress_report::contacts_summary(
        &ctx.egress_audit_log(),
        "external domains contacted (audit)",
    ) {
        eprintln!("{summary}");
    }
    if let Some(summary) = crate::egress_report::ip_contacts_summary(
        &ctx.egress_audit_log(),
        "external IPs/ports contacted (audit)",
    ) {
        eprintln!("{summary}");
    }
}

/// Print the names this job is known to reach out to — everything its guests have resolved
/// across the runs it has had under the egress policy in force now, this run included (see
/// sites). Unlike the audit summary above, which is one run's resolutions and opt-in, this is
/// the standing list an `[egress] allow_name` is written from, and every job gets it.
///
/// Recorded before the resource lines so the trace ends with what the job cost, which is what
/// most readers are after. Best-effort: a job whose policy will not resolve — one already
/// failed for it — has nothing to stamp a list with, and says nothing.
fn report_contacted_names(ctx: &JobCtx) {
    let Ok(job) = crate::vm::run_job_filter(&ctx.cfg, ctx) else {
        return;
    };
    // The node's cap, then the job's own lists where it declares them: each holds what the job
    // may reach, the switch checking them apart.
    let egress = &ctx.cfg.egress;
    let mut policy = crate::sites::fingerprint(
        egress.allow_ip.as_deref().unwrap_or_default(),
        egress.allow_name.as_deref().unwrap_or_default(),
        egress.allow_ip.is_some() || egress.allow_name.is_some(),
    );
    if let crate::switch::Cap::Allow { ips, names } = job {
        let job = crate::sites::fingerprint(&ips, &names, true);
        policy = format!("{policy}+job:{job}");
    }
    // The hub's layer holds the job as much as the node's: what a job reached without it
    // says nothing of what it needs under it.
    if let Ok(Some(hub)) = crate::vm::hub_layer(ctx, vk_hub_proto::egress::EgressPhase::Run)
        && let Some(list) = hub.enforce
    {
        let hub = crate::sites::fingerprint(&list.ips, &list.names, true);
        policy = format!("{policy}+hub:{hub}");
    }
    let contacted: Vec<String> = crate::egress_report::read_contacts(&ctx.egress_audit_log())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    if let Some(names) =
        crate::sites::remember(&ctx.sites_dir(), &ctx.usage_key(), &policy, &contacted)
        && let Some(summary) = crate::sites::summary(&names, &policy)
    {
        eprintln!("{summary}");
    }
}

/// Print what the job cost the runner — the CPU time, peak memory, the writable layer it
/// filled, and the disk and network traffic of its microVM and the host helpers around it (see
/// usage) — into the job trace, so a job can be sized from what it actually used. Sampled here
/// rather than at cleanup because this is the last stage whose output the trace still keeps,
/// and the job's processes are all still alive to be read: it therefore covers everything but
/// the guest's own shutdown. Best-effort: a job whose supervisor is already gone (the guest
/// died) reports no usage figures, but its OOM report remains independent of that host-side
/// measurement.
///
/// The same figure is what the next run of this job is admitted against where the host
/// reserves from history (`[executor.schedule] from_history`), so it is recorded here too.
async fn report_resource_usage(ctx: &JobCtx) {
    // Asked of the guest before the tree is read, so the memory marks stay the last thing
    // measured and cover as much of the job as they can.
    let overlay = overlay_mark(ctx).await;
    // Fetch while the guest is alive to explain signal 9 exits in the trace.
    let oom = crate::oomkills::fetch(&vsock_addr(ctx), None).await;
    // Report independently of the host-side supervisor measurement below.
    if let Some(line) = crate::oomkills::line(oom.as_deref(), "raise MICROVM_MEM") {
        eprintln!("virtkit: {line}");
    }
    // The fleet driver reports events with the job result; classic gitlab-runner
    // executors report them here in the trace.
    let from_node = std::env::var_os(crate::jobevents::FROM_NODE_ENV);
    let vmm_log = ctx.vmm_log();
    let events = tokio::task::spawn_blocking(move || {
        crate::jobevents::for_executor(&vmm_log, from_node.as_deref())
    })
    .await
    .unwrap_or_default();
    for event in events {
        eprintln!("virtkit: {event}");
    }
    // Report `vm::pack_checkout_seed`'s guest tmpfs seed figures here: the supervisor's output
    // stays in its own log, outside the job trace.
    if let Ok(seed) = std::fs::read_to_string(ctx.checkout_seed_log())
        && let Some((bytes, secs)) = seed.trim().split_once(' ')
        && let Ok(bytes) = bytes.parse::<u64>()
    {
        eprintln!(
            "virtkit: checkout seeded into the guest tmpfs: {} MiB, packed in {secs}s",
            bytes >> 20
        );
    }
    if let Some(pid) = crate::vm::live_supervisor_pid(ctx)
        && let Some(usage) = crate::usage::tree(pid).map(|u| {
            u.with_network(crate::egress_report::read_net_bytes(&ctx.net_bytes_log()))
                .with_overlay(overlay)
        })
    {
        eprintln!("{}", usage.summary("job"));
        // Recorded before it is summarised, so the line below counts this run too, and in the
        // same bytes the line above prints, so one run never reads as two figures. Stamped
        // with the ceiling it ran under, which is what makes a job whose MICROVM_MEM changed
        // start again rather than be predicted from runs it can no longer repeat. A job whose
        // declared size will not parse — or will not fit in bytes — never booted, so there is
        // nothing to remember.
        if let Ok(ceiling_mib) = crate::vm::declared_mem_mib(ctx)
            && let Some(ceiling) = ceiling_mib.checked_mul(1024 * 1024)
        {
            crate::admit::remember(
                &ctx.history_dir(),
                &ctx.usage_key(),
                crate::admit::Run {
                    peak: usage.peak_rss,
                    ceiling,
                    disk: usage.disk,
                    network: usage.network,
                    overlay: usage.overlay,
                    // Nothing in the job dir is removed before cleanup, so by the last stage
                    // it holds about the most it ever will.
                    footprint: crate::usage::allocated_bytes(&ctx.job_dir),
                },
            );
            report_job_history(ctx, ceiling_mib);
        }
    }
}

/// How full the guest's writable layer got, asked of the guest's own agent (`vk-agent fsmark`):
/// with `[executor] checkout_overlay` the job's writes land on a tmpfs inside the VM, which is
/// guest RAM and so invisible to every host counter — the agent is the only thing that can
/// measure it, and it keeps the high-water mark rather than what happens to be left now.
///
/// `None` where there is no such layer to ask about, so a host that mounts the checkout
/// read-write costs no round-trip at all. A guest whose agent predates the subcommand answers
/// non-zero and reads the same way: unmeasured, which is not a layer that stayed empty.
/// A query that exceeds [`MARK_BUDGET`] also counts as unmeasured.
async fn overlay_mark(ctx: &JobCtx) -> Option<(u64, u64)> {
    let ex = &ctx.cfg.executor;
    if !(ex.host_checkout && ex.checkout_overlay) {
        return None;
    }
    let (out, sink) = stdout_capture();
    // The binary answering is whatever the guest put at that path.
    let asked = tokio::time::timeout(
        MARK_BUDGET,
        exec_script(
            &vsock_addr(ctx),
            &[crate::run::GUEST_AGENT.to_string(), "fsmark".to_string()],
            Vec::new(),
            None,
            &sink,
            None,
        ),
    )
    .await;
    if !matches!(asked, Ok(Ok(r)) if r.code == Some(0)) {
        return None;
    }
    parse_mark(&out.lock().ok()?)
}

/// The most of a guest command's stdout [`stdout_capture`] keeps. Every caller asks the agent
/// for a few lines of figures; the guest decides what answers, so past this it is not one.
const MAX_CAPTURE: usize = 1 << 20;

/// Capture a guest command's stdout into a shared buffer, discarding its stderr. At most
/// `MAX_CAPTURE + 1` bytes are kept; [`capture_overran`] reports a buffer that hit the bound.
///
/// Agent mark commands return figures on stdout and diagnostics on stderr.
pub(crate) fn stdout_capture() -> (Arc<std::sync::Mutex<Vec<u8>>>, OutputSink) {
    let out = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = {
        let out = Arc::clone(&out);
        OutputSink::Routed(Arc::new(move |fd, bytes: &[u8]| {
            if matches!(fd, Fd::Stdout)
                && let Ok(mut buf) = out.lock()
            {
                let room = (MAX_CAPTURE + 1).saturating_sub(buf.len());
                buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
            }
        }))
    };
    (out, sink)
}

/// Whether a [`stdout_capture`] buffer exceeded its limit and holds truncated output
/// rather than a complete answer.
pub(crate) fn capture_overran(buf: &[u8]) -> bool {
    buf.len() > MAX_CAPTURE
}

/// Parse the exact `<used> <total>` byte pair printed by `vk-agent fsmark` and `memmark`.
/// Anything else is not a measurement, preventing partial lines from understating demand.
pub(crate) fn parse_mark(out: &[u8]) -> Option<(u64, u64)> {
    let text = std::str::from_utf8(out).ok()?;
    let mut figures = text.split_whitespace();
    let used = figures.next()?.parse().ok()?;
    let total = figures.next()?.parse().ok()?;
    if figures.next().is_some() {
        return None;
    }
    Some((used, total))
}

/// Follow the run's own figures with what runs of this job have been using lately — the
/// number `[executor.schedule] mem_budget` has to be sized against, and what a host reserving from
/// history sizes the next run's reservation from. Printed whether or not the host reserves
/// that way: seeing it is how an operator decides to.
fn report_job_history(ctx: &JobCtx, declared_mib: u64) {
    let schedule = &ctx.cfg.executor.schedule;
    if let Some(line) = crate::admit::history_summary(
        &ctx.history_dir(),
        &ctx.usage_key(),
        declared_mib,
        // The reserve clause only where there is a reservation to promise: `from_history`
        // decides how a job is admitted, but without a budget nothing is admitted at all.
        schedule.from_history && schedule.mem_budget.is_some(),
    ) {
        eprintln!("{line}");
    }
}

/// `MICROVM_USAGE_REPORT`: end the trace with what every job of this project has been using,
/// not just this one. A `when: manual` job carrying the variable is how an operator sizes a
/// project from the GitLab UI, without a shell on the runner. Printed after this run has been
/// recorded, so the job asking is counted in its own report.
///
/// This project exactly, never one whose directory name merely contains it: the job asking
/// may have no sight of the other's pipelines at all. Which project that is comes from the
/// runner's account of the job rather than the variables beside it (see jobctx), so it is
/// not something a job can name for itself.
fn report_project_usage(ctx: &JobCtx) {
    if !ctx.usage_report_req {
        return;
    }
    // This prints a whole project's history into a job's trace, so it goes out only where the
    // project is the runner's word and not the job's. Without a readable job response the
    // identity falls back to `CUSTOM_ENV_CI_PROJECT_*`, which a job sets for itself — and a job
    // could then name another project and read its jobs, peaks and traffic out of its own log.
    if !ctx.identity_from_runner {
        eprintln!(
            "virtkit: not reporting this project's usage: without a readable JOB_RESPONSE_FILE \
             the project is only what this job's own variables claim"
        );
        return;
    }
    match crate::admit::own_project_report(
        &ctx.history_dir(),
        &ctx.usage_project(),
        crate::vm::budget_mib(&ctx.cfg).map(|r| r.map_err(|e| format!("{e:#}"))),
        ctx.cfg.executor.schedule.from_history,
    ) {
        Some(report) => eprint!("{report}"),
        None => eprintln!("virtkit: no job of this project has run on this host yet"),
    }
}

/// The exec-channel connect address for this job's VM: libkrun's per-port socket.
pub fn vsock_addr(ctx: &JobCtx) -> SocketAddr {
    crate::vmm::exec_addr(&ctx.vsock_sock(), ctx.cfg.executor.vm.vsock_port)
}

/// The shell stage scripts are piped into: the configured run_command (bash) when
/// the guest has bash, else POSIX sh — prepare probes the booted guest and records
/// the result in the job dir (run is a separate process and cannot probe cheaply).
pub fn guest_shell(ctx: &JobCtx) -> Vec<String> {
    let sh = std::fs::read_to_string(ctx.job_dir.join("guest.shell"))
        .map(|s| s.trim() == "sh")
        .unwrap_or(false);
    if sh {
        vec!["sh".into()]
    } else {
        ctx.cfg.executor.guest.run_command.clone()
    }
}

/// Run guest commands as root regardless of the image's USER.
/// Numeric uid 0 also works without a `root` passwd entry.
pub(crate) const GUEST_ROOT: &str = "0";

/// Run `script` (piped to `command`, e.g. bash) as `user` and relay its output,
/// returning the command result.
///
/// `cancel`, when set, aborts the running command promptly (the caller tears the guest
/// down afterwards): the parallel build passes the shared build-cancellation token so a
/// stage failure stops the RUN steps still executing in sibling stages' guests.
pub async fn exec_script(
    addr: &SocketAddr,
    command: &[String],
    script: Vec<u8>,
    user: Option<String>,
    output: &OutputSink,
    cancel: Option<&CancellationToken>,
) -> Result<CmdResult> {
    exec_script_env(addr, command, Vec::new(), script, user, output, cancel).await
}

/// [`exec_script`], with `env` (`NAME=value` entries) added to the command's environment.
pub async fn exec_script_env(
    addr: &SocketAddr,
    command: &[String],
    env: Vec<String>,
    script: Vec<u8>,
    user: Option<String>,
    output: &OutputSink,
    cancel: Option<&CancellationToken>,
) -> Result<CmdResult> {
    let (mut stream, mut sink) = vk_core::net::connect(addr)
        .await
        .context("connecting to the VM's vk-agent")?;

    let (name, args) = command
        .split_first()
        .ok_or_else(|| anyhow!("run command is empty"))?;
    sink.send(Message::CmdExec(CmdExec {
        name: name.clone(),
        args: args.to_vec(),
        env,
        clear_env: false,
        mode: RunMode::Interactive,
        dir: None,
        tty: None,
        user,
    }))
    .await?;

    match next(&mut stream).await? {
        Message::StartOK => {}
        Message::StartErr { msg } => bail!("starting {name} in the VM: {msg}"),
        other => bail!("unexpected reply to exec: {other:?}"),
    }

    // The guest interleaves stdin consumption with output: pump the script in
    // concurrently with the output loop, or a chatty script would deadlock both
    // sides on full buffers. The feeder owns the connection's write half, so an early `?`
    // that merely dropped its handle would leave it pumping into a socket nobody closes:
    // the guest never sees stdin EOF, the remote process keeps running, and the fd plus
    // the whole script buffer leak. Hence abort on drop.
    let feed_stdin = AbortOnDrop(tokio::spawn(async move {
        for chunk in script.chunks(STDIN_CHUNK) {
            sink.send(Message::Data {
                fd: Fd::Stdin,
                msg: chunk.to_vec(),
            })
            .await?;
        }
        sink.send(Message::Close {
            fd: Fd::Stdin,
            error: None,
        })
        .await?;
        Ok::<_, std::io::Error>(())
    }));

    let result = loop {
        let msg = match cancel {
            // Race the next guest message against cancellation so a build-wide abort
            // interrupts a long RUN mid-flight instead of waiting for it to finish.
            Some(c) => tokio::select! {
                biased;
                () = c.cancelled() => {
                    bail!("guest command aborted: build stopped after an earlier stage failed");
                }
                m = next(&mut stream) => m?,
            },
            None => next(&mut stream).await?,
        };
        match msg {
            Message::Data {
                fd: Fd::Stdout,
                msg,
            } => output.relay(Fd::Stdout, &msg)?,
            Message::Data {
                fd: Fd::Stderr,
                msg,
            } => output.relay(Fd::Stderr, &msg)?,
            // the shell exited without draining the script: stop feeding it
            Message::Close { fd: Fd::Stdin, .. } => feed_stdin.abort(),
            Message::Close { .. } => {}
            Message::ExecDone(result) => break result,
            other => bail!("unexpected message: {other:?}"),
        }
    };
    Ok(result)
}

/// The next message from the guest, with the connection falling silent reported as the
/// error it is. Shared with the other exec-channel drivers (`atop_attach`).
pub async fn next(
    stream: &mut (impl futures::Stream<Item = Result<Message, std::io::Error>> + Unpin),
) -> Result<Message> {
    Ok(stream
        .next()
        .await
        .ok_or_else(|| anyhow!("connection to the VM lost"))??)
}

#[cfg(test)]
mod tests {
    use super::{Fd, MAX_CAPTURE, OutputSink, blocked_header, parse_mark, section, stdout_capture};

    /// A guest answering a mark with far more than a mark is kept to the bound.
    #[test]
    fn a_capture_holds_no_more_than_its_bound() {
        let (out, sink) = stdout_capture();
        let OutputSink::Routed(route) = &sink else {
            panic!("a capture routes its output");
        };
        let chunk = vec![b'7'; 64 << 10];
        for _ in 0..(2 * MAX_CAPTURE / chunk.len()) {
            route(Fd::Stdout, &chunk);
        }
        assert_eq!(out.lock().unwrap().len(), MAX_CAPTURE + 1);
        assert_eq!(parse_mark(&out.lock().unwrap()), None);
    }

    /// The egress-denied block header names its stage and, in dry-run, says nothing was
    /// actually blocked — so a recurring block is not read as a duplicate, and a dry-run
    /// rollout is not read as a broken pipeline.
    #[test]
    fn blocked_header_names_the_stage_and_dry_run() {
        assert_eq!(
            blocked_header(false, Some("after_script")),
            "virtkit: egress blocked by the allowlist [after_script]:"
        );
        assert_eq!(
            blocked_header(false, None),
            "virtkit: egress blocked by the allowlist:"
        );
        assert_eq!(
            blocked_header(true, Some("step_script")),
            "virtkit: egress the allowlist would block (dry-run, not enforced) [step_script]:"
        );
    }

    /// A stage's denials go under what decided them: a hub dry-run rule's apart, by rule, and
    /// a bare record — an older switch's — with the run's own dry-run setting.
    #[test]
    fn denials_are_grouped_by_what_decided_them() {
        use super::denial_groups;
        use crate::config::Config;
        use crate::egress_report::{Attrs, Denial, Proto};
        use crate::jobctx::JobCtx;
        use vk_hub_proto::egress::EgressLayer;
        let mut ctx = JobCtx::new_for_job(Config::default(), "1".into()).unwrap();
        ctx.hub_egress = Some(vk_hub_proto::egress::HubEgress {
            rules: vec!["wab".into()],
            run: vk_hub_proto::egress::HubPhase::Unrestricted,
            build: vk_hub_proto::egress::HubPhase::Unrestricted,
            dry_run: Vec::new(),
        });
        let denial = |target: &str| Denial {
            proto: Proto::Dns,
            target: target.into(),
            count: 1,
        };
        let attrs = |layer, would_block, rule: Option<&str>| Attrs {
            layer,
            would_block,
            rule: rule.map(str::to_string),
            ..Attrs::default()
        };
        let groups = denial_groups(
            &ctx,
            Some("step_script"),
            vec![
                (denial("a"), attrs(Some(EgressLayer::NodeCap), false, None)),
                (denial("b"), attrs(Some(EgressLayer::HubRule), false, None)),
                (denial("c"), attrs(Some(EgressLayer::Job), true, None)),
                (
                    denial("d"),
                    attrs(Some(EgressLayer::HubRule), true, Some("trial")),
                ),
                (denial("e"), Attrs::default()),
            ],
        );
        let got: Vec<(&str, Vec<&str>)> = groups
            .iter()
            .map(|(h, d)| (h.as_str(), d.iter().map(|d| d.target.as_str()).collect()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "virtkit: egress blocked by the allowlist [step_script]:",
                    vec!["a", "e"]
                ),
                (
                    "virtkit: egress blocked by the hub's egress rules (wab) [step_script]:",
                    vec!["b"]
                ),
                (
                    "virtkit: egress the allowlist would block (dry-run, not enforced) [step_script]:",
                    vec!["c"]
                ),
                (
                    "virtkit: egress the hub's dry-run rule trial would block (not enforced) [step_script]:",
                    vec!["d"]
                ),
            ]
        );
    }

    /// The framing of a collapsed section, byte for byte. GitLab reads these markers with no
    /// tolerance at all: an escape or a carriage return out of place and the section does not
    /// fold — the trace shows the raw markers instead, on every job.
    #[test]
    fn a_section_is_framed_exactly_as_gitlab_reads_it() {
        let out = section(
            "vk_atop",
            "what the job's guest did (vk atop 42137)",
            "one\ntwo\n",
            1_767_225_600,
        );
        assert_eq!(
            out,
            "\x1b[0Ksection_start:1767225600:vk_atop[collapsed=true]\r\x1b[0K\
             what the job's guest did (vk atop 42137)\n\
             one\ntwo\n\
             \x1b[0Ksection_end:1767225600:vk_atop\r\x1b[0K\n"
        );
        // The markers open and close once each, and the body sits between them.
        assert_eq!(out.matches("section_start:").count(), 1);
        assert_eq!(out.matches("section_end:").count(), 1);
        assert!(out.find("one").unwrap() > out.find("section_start:").unwrap());
        assert!(out.find("two").unwrap() < out.find("section_end:").unwrap());
        // Folded by default, and the same name at both ends or the fold never closes.
        assert!(out.contains("[collapsed=true]"));
        assert!(
            out.ends_with('\n'),
            "the next line of the trace starts clean"
        );

        // A body without its own trailing newline still gets one, or the closing marker would
        // land on the end of the last line and be read as part of it.
        let out = section("vk_atop", "head", "no newline", 1);
        assert!(out.contains("no newline\n\x1b[0Ksection_end:"), "{out:?}");

        // A name GitLab would reject takes the fold with it, so it cannot get out.
        let out = section("vk atop/2", "head", "body\n", 7);
        assert!(
            out.contains("section_start:7:vk_atop_2[collapsed=true]"),
            "{out:?}"
        );
        assert!(out.contains("section_end:7:vk_atop_2"), "{out:?}");
    }

    #[test]
    fn the_writable_layer_mark_is_the_two_figures_the_agent_prints() {
        assert_eq!(
            parse_mark(b"10431037440 10737418240\n"),
            Some((10_431_037_440, 10_737_418_240))
        );
    }

    #[test]
    fn anything_but_two_figures_is_no_mark() {
        // The guest is asked over the same channel that runs job scripts, so the reply has to
        // be checked rather than trusted: an agent too old for the subcommand, a shell that
        // wrote a diagnostic to stdout, or a reply cut short all mean "unmeasured" — and half a
        // pair reported as a whole one would understate the layer a job was working in.
        for out in [
            &b""[..],
            b"10431037440",
            b"10431037440 \n",
            b"nine 10737418240",
            b"/proc/self/exe: not found\n",
            b"-1 10737418240",
            b"10431037440 10737418240 trailing",
        ] {
            assert_eq!(
                parse_mark(out),
                None,
                "accepted {:?}",
                String::from_utf8_lossy(out)
            );
        }
    }

    #[test]
    fn a_mark_that_is_not_utf8_is_no_mark() {
        assert_eq!(parse_mark(&[0xff, 0xfe]), None);
    }
}
