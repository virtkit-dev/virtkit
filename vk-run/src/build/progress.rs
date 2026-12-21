//! `vk build` progress reporting — a Docker/buildkit-style overview of where a build is.
//!
//! One [`Progress`] is created per interactive build and shared (an `Arc`) across the
//! parallel stage workers. It tracks every step the build will touch — one `FROM` line
//! plus one line per `RUN`/`COPY`/`WORKDIR` per needed stage, and a final `exporting` line.
//!
//! Rendering is delegated to [`indicatif`], which handles the terminal quirks that a
//! hand-rolled ANSI renderer gets wrong across emulators and multiplexers (tmux/zellij) —
//! all but a terminal resize, which [`ResizeTerm`] recovers from on indicatif's behalf:
//! a header bar plus one live spinner line per in-flight step stay pinned at the bottom,
//! while completed/cached steps and each guest command's (stage-prefixed) output scroll
//! into history above them while the live block is temporarily suspended. Three modes,
//! picked once:
//! - **Tty**: the live indicatif dashboard (stdout is a terminal).
//! - **Plain**: no cursor control — each event and output line prints as a `#N …` line
//!   (buildkit `--progress=plain`). Used off-terminal (CI logs) or `VIRTKIT_PROGRESS=plain`.
//! - **Disabled**: every method is a no-op (used by `--print-plan`, which owns stdout).
//!
//! Plain and routed builds have no spinner to show that a long phase is still alive — a
//! cache restore, a wait on another runner's build or on host memory, a RUN with no output —
//! so a ticker thread prints a heartbeat line for each one every [`HEARTBEAT`]: what is in
//! progress, for how long, and how many bytes a registry pull has restored when it knows.
//!
//! Because stages build concurrently, RUN output is routed here (via
//! [`crate::guestexec::OutputSink`]) rather than written straight to stdout, so it can be
//! line-buffered and stage-prefixed instead of interleaving unattributed.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IsTerminal, Write};

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use vk_host::progress::{HEARTBEAT, fmt_wait, plain_progress};

use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle, TermLike};
use unicode_width::UnicodeWidthChar;
use vk_core::messages::Fd;
use vk_core::pty::get_winsize;

use crate::guestexec::OutputSink;
use crate::registry::TransferMeter;

/// Stage identity as the build driver knows it (the plan's stage index).
pub type StageId = usize;

/// Whether a step actually ran or was served from the instruction cache.
#[derive(Clone, Copy)]
pub enum Outcome {
    Ran,
    Cached,
}

/// One needed stage's display shape, handed to [`Progress::init`] in build order.
pub struct StageInit {
    pub id: StageId,
    pub name: String,
    /// the `FROM` line label, e.g. `FROM docker.io/library/rust:1.75`.
    pub base_label: String,
    /// one label per filesystem-changing step (`RUN …` / `COPY … -> …` / `WORKDIR …`), in order.
    pub steps: Vec<String>,
}

/// A stage's display metadata: its cells are numbered `1..=total`, cell 1 the `FROM`
/// line and cells `2..` the `RUN`/`COPY`/`WORKDIR` steps, each with a global `#N` id.
struct StageMeta {
    name: String,
    total: usize,
    /// labels index 0 = `FROM`, 1.. = steps (so cell `num` is `labels[num - 1]`).
    labels: Vec<String>,
    /// global `#N` ids aligned with `labels`.
    seqs: Vec<usize>,
}

impl StageMeta {
    fn label(&self, num: usize) -> &str {
        &self.labels[num - 1]
    }
    fn seq(&self, num: usize) -> usize {
        self.seqs[num - 1]
    }
}

struct Meta {
    stages: HashMap<StageId, StageMeta>,
    /// the `#N` id of each `exporting to image` tail — one per output image (a unified
    /// multi-service build exports several).
    export_seqs: Vec<usize>,
}

/// The indicatif dashboard: a rule + header bar pinned at the bottom, plus one live bar
/// per in-flight step/export. The rule divides the pinned live block from the scrolling
/// log above it.
struct Tty {
    mp: MultiProgress,
    /// a dim horizontal rule at the top of the pinned block (the visual separator).
    sep: ProgressBar,
    header: ProgressBar,
    /// running bars keyed by (stage, cell num); export uses [`export_key`].
    bars: Mutex<HashMap<(StageId, usize), ProgressBar>>,
    /// the most recently started cell's label, mirrored into the terminal title so a parallel
    /// build's title tracks the latest work item (empty until the first cell starts).
    activity: Mutex<String>,
    /// whether to emit terminal-title (OSC) updates; suppressed by `VIRTKIT_NO_TITLE`.
    title: bool,
}

/// bars-map key for the `index`-th export tail (no real stage has this id, so the
/// `usize::MAX` stage never collides with a real stage's cells).
fn export_key(index: usize) -> (StageId, usize) {
    (usize::MAX, index)
}

/// bars-map cell num for a stage's transient "restoring" spinner (real cells are 1..=total).
const RESTORE_NUM: usize = 0;

/// bars-map cell num for a stage's transient "finishing" spinner (real cells are 1..=total).
const FINISH_NUM: usize = usize::MAX;

/// bars-map cell num for a stage's transient "waiting for a concurrent build" spinner (real
/// cells are 1..=total; distinct from [`RESTORE_NUM`] and [`FINISH_NUM`]).
const WAIT_LOCK_NUM: usize = usize::MAX - 1;

/// bars-map cell num for a stage's transient live "output tail" — the current partial
/// (carriage-return-updated) guest line, shown in place until a newline commits it to the
/// scrolling log (real cells are 1..=total; distinct from the other transient sentinels).
const OUTPUT_TAIL_NUM: usize = usize::MAX - 2;

/// bars-map cell num for a stage's transient "waiting for host memory" spinner (real cells
/// are 1..=total; distinct from the other transient sentinels).
const WAIT_MEM_NUM: usize = usize::MAX - 3;

/// How often the heartbeat thread looks for a phase that is due — the slack on [`HEARTBEAT`].
const HEARTBEAT_TICK: Duration = Duration::from_secs(1);

/// The longest step label a heartbeat repeats; its `#N` start line already has the whole of it.
const HEARTBEAT_LABEL: usize = 48;

/// One long phase in flight, as the plain/routed heartbeat reports it.
struct Phase {
    /// the `#N` the heartbeat line carries: the cell's own, or its stage's `FROM` line.
    seq: usize,
    /// what is in progress, e.g. `restoring stage builder from the cache`.
    what: String,
    /// a cell whose command is running: reported as `… still running, 2m10s`.
    running: bool,
    since: Instant,
    /// when this phase last beat (its start until the first beat).
    last: Instant,
    /// the stage's pull meter, for a phase that pulls from the registry.
    meter: Option<Arc<TransferMeter>>,
}

/// The heartbeat thread: dropping the sender stops it.
type Ticker = (mpsc::Sender<()>, JoinHandle<()>);

enum Backend {
    Tty(Box<Tty>),
    Plain,
    /// Plain-style `#N …` lines routed to a sink instead of stdout — the streamed
    /// on-demand build the service manager forwards to the guest that requested a
    /// service start, so its `vk service up` sees live build progress.
    Routed(super::ProgressSink),
    Disabled,
}

pub struct Progress {
    backend: Backend,
    /// Send warnings directly to stderr for [`Progress::held`].
    warn_stderr: bool,
    /// Suppress [`Progress::status`] lines in the held log.
    quiet: bool,
    color: bool,
    start: Instant,
    meta: OnceLock<Meta>,
    done: AtomicUsize,
    total: AtomicUsize,
    /// partial (not-yet-newline-terminated) guest output per (stage, fd) — 1 stdout, 2 stderr.
    line_buf: Mutex<HashMap<(StageId, u8), Vec<u8>>>,
    /// the cell num currently running per stage, for prefixing that stage's output.
    cur: Mutex<HashMap<StageId, usize>>,
    /// when each in-flight cell started, keyed by (stage, cell num). Kept here rather than
    /// read off the tty bar so a plain/routed build (a git hook, a CI log) reports real
    /// durations too — that is precisely where the numbers are read after the fact.
    cell_start: Mutex<HashMap<(StageId, usize), Instant>>,
    /// a step's command run-time, frozen at [`Progress::step_committing`] so the emitted line
    /// reports how long the step took — not that plus the snapshot + cache push that
    /// `cache_save` folds in after it (which would inflate a trivial step to minutes).
    cell_ran: Mutex<HashMap<(StageId, usize), Duration>>,
    /// cached cells counted per stage but not yet materialized — a cache hit resolves an
    /// instruction instantly, but its filesystem is in hand only once the stage's snapshot
    /// is restored. Held here until [`Progress::restore_done`] moves it into `done`, so the
    /// header tracks real materialization instead of racing ahead of a running restore pull.
    pending: Mutex<HashMap<StageId, usize>>,
    /// the long phases in flight, keyed like the tty bars (a cell, or a stage's transient
    /// sentinel), for the heartbeat. Kept for the plain/routed backends only.
    phases: Mutex<HashMap<(StageId, usize), Phase>>,
    /// each stage's registry-pull meter, handed to its executor by [`Progress::stage_meter`].
    meters: Mutex<HashMap<StageId, Arc<TransferMeter>>>,
    /// the heartbeat thread, started by [`Progress::init`] and stopped by
    /// [`Progress::finish`] (or drop).
    ticker: Mutex<Option<Ticker>>,
}

/// braille spinner frames + a trailing space (the finished frame, never shown — bars are
/// cleared, not finished in place).
const SPINNER_TICKS: &str = "⣷⣯⣟⡿⢿⣻⣽⣾ ";

impl Progress {
    /// A disabled reporter — every method is a no-op. For `--print-plan`.
    pub fn disabled() -> Arc<Self> {
        Arc::new(Progress::new_backend(Backend::Disabled, false))
    }

    /// A reporter for a real build. Picks the live dashboard vs plain streaming from stdout
    /// and the environment; [`Progress::init`] must be called before any event.
    pub fn new() -> Arc<Self> {
        let color = std::env::var_os("NO_COLOR").is_none();
        if !plain_progress() {
            Arc::new(Progress::new_backend(
                Backend::Tty(Box::new(Tty::new())),
                color,
            ))
        } else {
            Arc::new(Progress::new_backend(Backend::Plain, false))
        }
    }

    /// A reporter that streams plain `#N …` lines to `sink` instead of stdout — used to
    /// forward an in-process build's progress to a remote consumer (the guest that asked the
    /// service manager to bring a service up). Like [`Progress::new`], [`Progress::init`]
    /// must be called before any event.
    pub fn routed(sink: super::ProgressSink) -> Arc<Self> {
        Arc::new(Progress::new_backend(Backend::Routed(sink), false))
    }

    /// Buffer plain `#N …` progress lines in `sink` and send warnings directly to stderr.
    pub fn held(sink: super::ProgressSink) -> Arc<Self> {
        let mut p = Progress::new_backend(Backend::Routed(sink), false);
        p.warn_stderr = true;
        p.quiet = true;
        Arc::new(p)
    }

    /// Emit one already-formatted plain line to the plain/routed target — stdout for the
    /// plain backend, the sink for a routed (streamed) build. Only the `Plain`/`Routed`
    /// event arms call it; the tty/disabled backends render (or drop) their own lines.
    fn plain_line(&self, args: std::fmt::Arguments) {
        match &self.backend {
            Backend::Plain => println!("{args}"),
            Backend::Routed(sink) => sink(&std::fmt::format(args)),
            Backend::Tty(_) | Backend::Disabled => {}
        }
    }

    /// Emit one free-form line into the build's log — a note from the driver rather than a
    /// step event. Routed like every other line, because the tty backend's pinned block is
    /// drawing (and steady-ticking) from the moment the reporter exists, so a raw write would
    /// land inside it: the tty prints above that block with indicatif suspended, the plain
    /// backend writes stdout, and a routed build streams the line to its consumer.
    pub fn note(&self, line: &str) {
        match &self.backend {
            Backend::Tty(tty) => {
                let _ = tty.println(self.dim(line));
            }
            Backend::Plain | Backend::Routed(_) => self.plain_line(format_args!("{line}")),
            Backend::Disabled => {}
        }
    }

    /// Emit a [`Progress::note`] about build settings. Quiet builds omit these
    /// settings even from failure logs.
    pub fn status(&self, line: &str) {
        if !self.quiet {
            self.note(line);
        }
    }

    /// Emit one warning into the build's log. Like [`Progress::note`], but for something the
    /// user is likely to be bitten by later in the build, so it is drawn to stand out rather
    /// than dimmed.
    pub fn warn(&self, line: &str) {
        match &self.backend {
            Backend::Tty(tty) => {
                let _ = tty.println(self.paint(line, "\x1b[1;33m"));
            }
            // Keep live warnings out of the buffer so a failure prints them only once.
            Backend::Plain | Backend::Routed(_) if self.warn_stderr => eprintln!("{line}"),
            Backend::Plain | Backend::Routed(_) => self.plain_line(format_args!("{line}")),
            Backend::Disabled => {}
        }
    }

    fn new_backend(backend: Backend, color: bool) -> Self {
        Progress {
            backend,
            warn_stderr: false,
            quiet: false,
            color,
            start: Instant::now(),
            meta: OnceLock::new(),
            done: AtomicUsize::new(0),
            total: AtomicUsize::new(0),
            line_buf: Mutex::new(HashMap::new()),
            cur: Mutex::new(HashMap::new()),
            cell_start: Mutex::new(HashMap::new()),
            cell_ran: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            phases: Mutex::new(HashMap::new()),
            meters: Mutex::new(HashMap::new()),
            ticker: Mutex::new(None),
        }
    }

    /// Populate the step metadata (in build order, assigning each cell its `#N` id) and
    /// prime the header. `exports` is the number of `exporting to image` tails (one per
    /// output image — a unified multi-service build produces several). No-op when disabled.
    pub fn init(self: &Arc<Self>, stages: Vec<StageInit>, exports: usize) {
        if matches!(self.backend, Backend::Disabled) {
            return;
        }
        let mut seq = 0usize;
        let mut total = 0usize;
        let mut map = HashMap::new();
        for s in stages {
            let cells = s.steps.len() + 1;
            total += cells;
            let mut labels = Vec::with_capacity(cells);
            let mut seqs = Vec::with_capacity(cells);
            let mut push = |label: String, labels: &mut Vec<String>, seqs: &mut Vec<usize>| {
                seq += 1;
                labels.push(label);
                seqs.push(seq);
            };
            push(s.base_label, &mut labels, &mut seqs);
            for st in s.steps {
                push(st, &mut labels, &mut seqs);
            }
            map.insert(
                s.id,
                StageMeta {
                    name: s.name,
                    total: cells,
                    labels,
                    seqs,
                },
            );
        }
        let export_seqs: Vec<usize> = (0..exports).map(|i| seq + 1 + i).collect();
        total += exports; // one exporting tail per output image
        self.total.store(total, Ordering::Relaxed);
        let _ = self.meta.set(Meta {
            stages: map,
            export_seqs,
        });
        self.refresh_header();
        self.start_ticker();
    }

    /// `stage`'s registry-pull meter, for its executor to count pulls into. A phase that
    /// pulls (a restore, a `FROM`) resets it as it starts, and its heartbeat reads it.
    pub fn stage_meter(&self, stage: StageId) -> Arc<TransferMeter> {
        Arc::clone(self.meters.lock().unwrap().entry(stage).or_default())
    }

    /// The output sink for `stage`'s guest commands: routes each chunk here (line-buffered,
    /// stage-prefixed) in tty/plain mode, or inherits stdout when disabled.
    pub fn stage_sink(self: &Arc<Self>, stage: StageId) -> OutputSink {
        if matches!(self.backend, Backend::Disabled) {
            return OutputSink::Inherit;
        }
        let me = Arc::clone(self);
        OutputSink::Routed(Arc::new(move |fd, bytes| {
            let f = if matches!(fd, Fd::Stderr) { 2 } else { 1 };
            me.emit(stage, f, bytes);
        }))
    }

    pub fn base_start(&self, stage: StageId) {
        self.start_cell(stage, 1);
    }
    pub fn base_done(&self, stage: StageId, outcome: Outcome) {
        self.done_cell(stage, 1, outcome);
    }
    pub fn step_start(&self, stage: StageId, step: usize) {
        self.start_cell(stage, step + 2);
    }
    /// The step's command has finished; its snapshot + cache push are about to run. Freeze
    /// the command's elapsed for the final line and switch the live bar to a dim "caching"
    /// state, so the dashboard keeps moving through the commit instead of appearing to stall
    /// on a step whose command is already done.
    pub fn step_committing(&self, stage: StageId, step: usize) {
        let num = step + 2;
        // Copy the Instant out so cell_start and cell_ran are never held together
        // (parallel stage workers would otherwise race the locks in opposite orders).
        let started = self.cell_start.lock().unwrap().get(&(stage, num)).copied();
        if let Some(started) = started {
            self.cell_ran
                .lock()
                .unwrap()
                .insert((stage, num), started.elapsed());
        }
        if let Some(p) = self.phases.lock().unwrap().get_mut(&(stage, num)) {
            let now = Instant::now();
            p.what = "caching the step's snapshot".to_string();
            p.running = false;
            (p.since, p.last) = (now, now);
        }
        if let Backend::Tty(tty) = &self.backend
            && let Some(pb) = tty.bars.lock().unwrap().get(&(stage, num))
        {
            pb.set_style(self.commit_style());
        }
    }
    pub fn step_done(&self, stage: StageId, step: usize, outcome: Outcome) {
        self.flush_partial(stage);
        self.done_cell(stage, step + 2, outcome);
    }

    /// The step's command failed. Emit its line marked `FAILED` and drop its live bar, so
    /// the dashboard shows which instruction stopped the build instead of clearing the
    /// in-flight line (which would leave only the error text below the CACHED lines).
    pub fn step_failed(&self, stage: StageId, step: usize) {
        self.flush_partial(stage);
        let num = step + 2;
        self.cell_start.lock().unwrap().remove(&(stage, num));
        self.cell_ran.lock().unwrap().remove(&(stage, num));
        self.phase_end((stage, num));
        let Some(meta) = self.meta.get() else { return };
        let Some(sm) = meta.stages.get(&stage) else {
            return;
        };
        match &self.backend {
            Backend::Tty(tty) => {
                if let Some(pb) = tty.bars.lock().unwrap().remove(&(stage, num)) {
                    pb.finish_and_clear();
                }
                let head = format!(" => [{} {}/{}] {}", sm.name, num, sm.total, sm.label(num));
                let line = self.paint(&right_align(&head, "FAILED"), "\x1b[31m");
                let _ = tty.println(line);
            }
            Backend::Plain | Backend::Routed(_) => {
                self.plain_line(format_args!("#{} ERROR", sm.seq(num)))
            }
            Backend::Disabled => {}
        }
    }

    /// The whole stage restores from its final snapshot in one shot, so collapse it to a
    /// single `[stage] CACHED` line rather than itemizing every instruction. Every step
    /// still counts toward the header's done/total — the work is accounted, just not listed.
    pub fn stage_fully_cached(&self, stage: StageId) {
        let Some(meta) = self.meta.get() else { return };
        let Some(sm) = meta.stages.get(&stage) else {
            return;
        };
        // Counted into `done` only once the stage's snapshot is restored (restore_done).
        *self.pending.lock().unwrap().entry(stage).or_default() += sm.total;
        match &self.backend {
            Backend::Tty(tty) => {
                let line = self.dim(&right_align(&format!(" => [{}]", sm.name), "CACHED"));
                let _ = tty.println(line);
            }
            Backend::Plain | Backend::Routed(_) => {
                self.plain_line(format_args!("#{} CACHED [{}]", sm.seq(1), sm.name))
            }
            Backend::Disabled => {}
        }
        self.refresh_header();
    }

    /// Mark a stage shared by content key with another unit as complete without running it.
    /// `owner` names the stage whose rootfs it adopts.
    pub fn stage_shared(&self, stage: StageId, owner: &str) {
        let Some(meta) = self.meta.get() else { return };
        let Some(sm) = meta.stages.get(&stage) else {
            return;
        };
        self.done.fetch_add(sm.total, Ordering::Relaxed);
        match &self.backend {
            Backend::Tty(tty) => {
                let line = self.dim(&right_align(
                    &format!(" => [{}] = [{owner}]", sm.name),
                    "SHARED",
                ));
                let _ = tty.println(line);
            }
            Backend::Plain | Backend::Routed(_) => self.plain_line(format_args!(
                "#{} SHARED [{}] = [{owner}]",
                sm.seq(1),
                sm.name
            )),
            Backend::Disabled => {}
        }
        self.refresh_header();
    }

    /// Show a transient spinner while a stage's cached snapshot is pulled from the registry
    /// and reassembled — an otherwise silent, sometimes long gap that runs after the stage's
    /// cells are already marked CACHED (so the header advances with nothing visibly running).
    /// Cleared by [`Progress::restore_done`], or drained by [`Progress::finish`] on error.
    pub fn restore_start(&self, stage: StageId, name: &str) {
        self.phase_begin(
            (stage, RESTORE_NUM),
            self.stage_seq(stage),
            format!("restoring stage {name} from the cache"),
            false,
            true,
        );
        if let Backend::Tty(tty) = &self.backend {
            let pb = tty.mp.add(ProgressBar::new_spinner());
            pb.set_style(self.step_style());
            pb.set_message(format!("[{name}] restoring cached image"));
            pb.enable_steady_tick(Duration::from_millis(120));
            tty.bars.lock().unwrap().insert((stage, RESTORE_NUM), pb);
        }
    }
    pub fn restore_done(&self, stage: StageId) {
        // The snapshot is now materialized: the stage's cached cells become done.
        let n = self.pending.lock().unwrap().remove(&stage).unwrap_or(0);
        if n > 0 {
            self.done.fetch_add(n, Ordering::Relaxed);
        }
        self.phase_end((stage, RESTORE_NUM));
        if let Backend::Tty(tty) = &self.backend
            && let Some(pb) = tty.bars.lock().unwrap().remove(&(stage, RESTORE_NUM))
        {
            pb.finish_and_clear();
        }
        self.refresh_header();
    }

    /// Show a transient spinner while this stage waits on a cross-runner build-once lock a peer
    /// holds — the peer is building the same stage, so we park until it releases and then restore
    /// its result rather than rebuild. `holder` names who owns the build. Cleared by
    /// [`Progress::wait_lock_done`], or drained by [`Progress::finish`] on error.
    pub fn wait_lock_start(&self, stage: StageId, name: &str, holder: &str) {
        let msg = format!("[{name}] waiting for a concurrent build (held by {holder})");
        self.phase_begin(
            (stage, WAIT_LOCK_NUM),
            self.stage_seq(stage),
            format!("waiting for {holder}'s build of stage {name}"),
            false,
            false,
        );
        match &self.backend {
            Backend::Tty(tty) => {
                let pb = tty.mp.add(ProgressBar::new_spinner());
                pb.set_style(self.step_style());
                pb.set_message(msg);
                pb.enable_steady_tick(Duration::from_millis(120));
                tty.bars.lock().unwrap().insert((stage, WAIT_LOCK_NUM), pb);
            }
            // Off-terminal (CI logs) the wait is exactly where a stuck build is diagnosed, so
            // emit the holder as a plain line too.
            Backend::Plain | Backend::Routed(_) => self.plain_line(format_args!("{msg}")),
            Backend::Disabled => {}
        }
    }
    pub fn wait_lock_done(&self, stage: StageId) {
        self.phase_end((stage, WAIT_LOCK_NUM));
        if let Backend::Tty(tty) = &self.backend
            && let Some(pb) = tty.bars.lock().unwrap().remove(&(stage, WAIT_LOCK_NUM))
        {
            pb.finish_and_clear();
        }
    }

    /// Show a transient spinner while this stage waits for the host to have room for its
    /// guest — it holds a job slot but not yet the memory, and without a line of its own the
    /// wait is indistinguishable from a guest that is slow to boot. `short` is how many MiB
    /// it is waiting on. Cleared by [`Progress::wait_mem_done`], or drained by
    /// [`Progress::finish`] on error.
    pub fn wait_mem_start(&self, stage: StageId, name: &str, short: u64) {
        let msg = format!("[{name}] waiting for host memory ({short} MiB short)");
        self.phase_begin(
            (stage, WAIT_MEM_NUM),
            self.stage_seq(stage),
            // Not the shortfall: it changes while the stage waits, and the start line has it.
            format!("stage {name} waiting for host memory"),
            false,
            false,
        );
        match &self.backend {
            Backend::Tty(tty) => {
                let pb = tty.mp.add(ProgressBar::new_spinner());
                pb.set_style(self.step_style());
                pb.set_message(msg);
                pb.enable_steady_tick(Duration::from_millis(120));
                tty.bars.lock().unwrap().insert((stage, WAIT_MEM_NUM), pb);
            }
            // Off-terminal (CI logs) a build that is waiting on memory rather than working
            // is exactly what someone reading the log needs told.
            Backend::Plain | Backend::Routed(_) => self.plain_line(format_args!("{msg}")),
            Backend::Disabled => {}
        }
    }

    /// Clear [`Progress::wait_mem_start`]'s spinner. `started` says why the wait ended: the
    /// host found room, or the build was cancelled and the stage was let through to fail its
    /// own check. Off-terminal only the first prints the other half of the pair — a log that
    /// shows every park and no resume cannot tell a two-second wait from a twenty-minute
    /// one, but a cancelled build must not claim a stage is starting.
    pub fn wait_mem_done(&self, stage: StageId, name: &str, started: bool) {
        self.phase_end((stage, WAIT_MEM_NUM));
        match &self.backend {
            Backend::Tty(tty) => {
                if let Some(pb) = tty.bars.lock().unwrap().remove(&(stage, WAIT_MEM_NUM)) {
                    pb.finish_and_clear();
                }
            }
            Backend::Plain | Backend::Routed(_) if started => {
                self.plain_line(format_args!("[{name}] host memory available, starting"));
            }
            Backend::Plain | Backend::Routed(_) | Backend::Disabled => {}
        }
    }

    /// Show a transient spinner while a stage's guest shuts down at `stage_end` — after the last
    /// step's bar is cleared but before the stage counts as done, an otherwise silent gap with
    /// the header frozen and nothing visibly running. The final cache upload no longer blocks
    /// here (it drains in the background), so this covers only the guest flush + shutdown.
    /// Cleared by [`Progress::stage_finishing_done`], or drained by [`Progress::finish`] on error.
    pub fn stage_finishing_start(&self, stage: StageId, name: &str) {
        self.phase_begin(
            (stage, FINISH_NUM),
            self.stage_seq(stage),
            format!("finishing stage {name}"),
            false,
            false,
        );
        if let Backend::Tty(tty) = &self.backend {
            let pb = tty.mp.add(ProgressBar::new_spinner());
            pb.set_style(self.step_style());
            pb.set_message(format!("[{name}] flushing cache"));
            pb.enable_steady_tick(Duration::from_millis(120));
            tty.bars.lock().unwrap().insert((stage, FINISH_NUM), pb);
        }
    }
    pub fn stage_finishing_done(&self, stage: StageId) {
        self.phase_end((stage, FINISH_NUM));
        if let Backend::Tty(tty) = &self.backend
            && let Some(pb) = tty.bars.lock().unwrap().remove(&(stage, FINISH_NUM))
        {
            pb.finish_and_clear();
        }
    }

    pub fn export_start(&self, index: usize) {
        self.phase_begin(
            export_key(index),
            self.export_seq(index),
            "exporting to image".to_string(),
            false,
            false,
        );
        match &self.backend {
            Backend::Tty(tty) => {
                let pb = tty.mp.add(ProgressBar::new_spinner());
                pb.set_style(self.step_style());
                pb.set_message("exporting to image".to_string());
                pb.enable_steady_tick(Duration::from_millis(120));
                tty.bars.lock().unwrap().insert(export_key(index), pb);
            }
            Backend::Plain | Backend::Routed(_) => {
                let seq = self.export_seq(index);
                self.plain_line(format_args!("#{seq} exporting to image"));
            }
            Backend::Disabled => {}
        }
    }

    pub fn export_done(&self, index: usize) {
        self.done.fetch_add(1, Ordering::Relaxed);
        self.phase_end(export_key(index));
        let seq = self.export_seq(index);
        match &self.backend {
            Backend::Tty(tty) => {
                let elapsed = tty
                    .bars
                    .lock()
                    .unwrap()
                    .remove(&export_key(index))
                    .map(|pb| {
                        let e = pb.elapsed();
                        pb.finish_and_clear();
                        e
                    })
                    .unwrap_or_default();
                let line = self.green(&right_align(" => exporting to image", &fmt_dur(elapsed)));
                let _ = tty.println(line);
                self.refresh_header();
            }
            Backend::Plain | Backend::Routed(_) => self.plain_line(format_args!("#{seq} DONE")),
            Backend::Disabled => {}
        }
    }

    /// The `#N` id of the `index`-th export tail (0 if init has not run / index is out
    /// of range — plain-mode cosmetics only).
    fn export_seq(&self, index: usize) -> usize {
        self.meta
            .get()
            .and_then(|m| m.export_seqs.get(index).copied())
            .unwrap_or(0)
    }

    /// Stop the renderer and leave a final summary line. Any still-running step is marked
    /// failed when `!ok`.
    pub fn finish(&self, ok: bool) {
        let tag = if ok { "FINISHED" } else { "FAILED" };
        // No heartbeat may land after the closing line.
        self.stop_ticker();
        self.phases.lock().unwrap().clear();
        // A successful build restores every cached prefix, so all pending is already in
        // `done`; fold in any remainder (a build that stopped before a restore) so the final
        // count is never stuck below total.
        let leftover: usize = self.pending.lock().unwrap().drain().map(|(_, n)| n).sum();
        if leftover > 0 {
            self.done.fetch_add(leftover, Ordering::Relaxed);
        }
        match &self.backend {
            Backend::Tty(tty) => {
                for (_, pb) in tty.bars.lock().unwrap().drain() {
                    pb.finish_and_clear();
                }
                tty.header.finish_and_clear();
                tty.sep.finish_and_clear();
                let line = format!(
                    "[+] Building {} ({}/{}) {tag}",
                    fmt_dur(self.start.elapsed()),
                    self.done.load(Ordering::Relaxed),
                    self.total.load(Ordering::Relaxed),
                );
                let styled = if ok {
                    self.paint(&line, "\x1b[1;32m")
                } else {
                    self.paint(&line, "\x1b[1;31m")
                };
                let _ = tty.println(styled);
                tty.set_title(&format!(
                    "vk build {tag} ({}/{})",
                    self.done.load(Ordering::Relaxed),
                    self.total.load(Ordering::Relaxed),
                ));
            }
            Backend::Plain | Backend::Routed(_) => self.plain_line(format_args!("#0 {tag}")),
            Backend::Disabled => {}
        }
    }

    // ---- internals -------------------------------------------------------------------

    fn start_cell(&self, stage: StageId, num: usize) {
        self.cur.lock().unwrap().insert(stage, num);
        self.cell_start
            .lock()
            .unwrap()
            .insert((stage, num), Instant::now());
        let Some(meta) = self.meta.get() else { return };
        let Some(sm) = meta.stages.get(&stage) else {
            return;
        };
        // The FROM cell pulls its base, from the cache registry when that holds it.
        self.phase_begin(
            (stage, num),
            sm.seq(num),
            clip(sm.label(num), HEARTBEAT_LABEL),
            true,
            num == 1,
        );
        match &self.backend {
            Backend::Tty(tty) => {
                let msg = format!("[{} {}/{}] {}", sm.name, num, sm.total, sm.label(num));
                let pb = tty.mp.add(ProgressBar::new_spinner());
                pb.set_style(self.step_style());
                pb.set_message(msg.clone());
                pb.enable_steady_tick(Duration::from_millis(120));
                tty.bars.lock().unwrap().insert((stage, num), pb);
                *tty.activity.lock().unwrap() = msg;
                self.refresh_header();
            }
            Backend::Plain | Backend::Routed(_) => {
                self.plain_line(format_args!(
                    "#{} [{} {}/{}] {}",
                    sm.seq(num),
                    sm.name,
                    num,
                    sm.total,
                    sm.label(num)
                ));
            }
            Backend::Disabled => {}
        }
    }

    fn done_cell(&self, stage: StageId, num: usize, outcome: Outcome) {
        match outcome {
            // A ran cell is materialized now; a cached cell counts only once its stage's
            // snapshot is restored (restore_done), so the header does not race a restore.
            Outcome::Ran => {
                self.done.fetch_add(1, Ordering::Relaxed);
            }
            Outcome::Cached => {
                *self.pending.lock().unwrap().entry(stage).or_default() += 1;
            }
        }
        // reclaim this cell's elapsed (None if it never started — cache hits don't).
        // A step reports its frozen command time (see `step_committing`); the base has none
        // frozen, so it falls back to the cell's full lifetime (its materialize time).
        let started = self.cell_start.lock().unwrap().remove(&(stage, num));
        let ran = self.cell_ran.lock().unwrap().remove(&(stage, num));
        let elapsed = ran.or_else(|| started.map(|t| t.elapsed()));
        self.phase_end((stage, num));
        if let Backend::Tty(tty) = &self.backend
            && let Some(pb) = tty.bars.lock().unwrap().remove(&(stage, num))
        {
            pb.finish_and_clear();
        }
        if let Some(meta) = self.meta.get()
            && let Some(sm) = meta.stages.get(&stage)
        {
            self.emit_cell_line(sm, num, outcome, elapsed);
        }
        self.refresh_header();
    }

    /// Print a completed/cached cell as a permanent line above the dashboard (tty) or as a
    /// `#N …` line (plain).
    fn emit_cell_line(
        &self,
        sm: &StageMeta,
        num: usize,
        outcome: Outcome,
        elapsed: Option<Duration>,
    ) {
        match &self.backend {
            Backend::Tty(tty) => {
                let head = format!(" => [{} {}/{}] {}", sm.name, num, sm.total, sm.label(num));
                let line = match outcome {
                    Outcome::Cached => self.dim(&right_align(&head, "CACHED")),
                    Outcome::Ran => {
                        self.green(&right_align(&head, &fmt_dur(elapsed.unwrap_or_default())))
                    }
                };
                let _ = tty.println(line);
            }
            Backend::Plain | Backend::Routed(_) => match outcome {
                // a ran cell already printed its `#N [stage …]` start line, so just close it;
                // a cached cell never started, so print the whole line.
                Outcome::Ran => self.plain_line(format_args!(
                    "#{} DONE {}",
                    sm.seq(num),
                    fmt_dur(elapsed.unwrap_or_default())
                )),
                Outcome::Cached => self.plain_line(format_args!(
                    "#{} CACHED [{} {}/{}] {}",
                    sm.seq(num),
                    sm.name,
                    num,
                    sm.total,
                    sm.label(num)
                )),
            },
            Backend::Disabled => {}
        }
    }

    /// The `#N` of `stage`'s `FROM` line, which a stage-wide phase's heartbeat carries.
    fn stage_seq(&self, stage: StageId) -> usize {
        self.meta
            .get()
            .and_then(|m| m.stages.get(&stage))
            .map_or(0, |sm| sm.seq(1))
    }

    /// Track a long phase for the heartbeat (plain/routed only: the tty animates its own).
    /// `metered` attaches the stage's pull meter, reset so it shows only this phase's pull.
    fn phase_begin(
        &self,
        key: (StageId, usize),
        seq: usize,
        what: String,
        running: bool,
        metered: bool,
    ) {
        if !matches!(self.backend, Backend::Plain | Backend::Routed(_)) {
            return;
        }
        let meter = metered.then(|| self.stage_meter(key.0));
        if let Some(m) = &meter {
            m.reset();
        }
        let now = Instant::now();
        let phase = Phase {
            seq,
            what,
            running,
            since: now,
            last: now,
            meter,
        };
        self.phases.lock().unwrap().insert(key, phase);
    }

    fn phase_end(&self, key: (StageId, usize)) {
        self.phases.lock().unwrap().remove(&key);
    }

    /// The heartbeat lines due at `now`: one for each phase that has not reported for
    /// `every`, in `#N` order. Marks each as just reported.
    fn due_beats(&self, now: Instant, every: Duration) -> Vec<String> {
        let mut due: Vec<(usize, String)> = self
            .phases
            .lock()
            .unwrap()
            .values_mut()
            .filter(|p| now.saturating_duration_since(p.last) >= every)
            .map(|p| {
                p.last = now;
                (p.seq, heartbeat_line(p, now))
            })
            .collect();
        due.sort();
        due.into_iter().map(|(_, l)| l).collect()
    }

    /// Print the heartbeats due now. Each is a whole line through [`Progress::plain_line`],
    /// so it never splits a line of stage output.
    fn beat(&self) {
        for line in self.due_beats(Instant::now(), HEARTBEAT) {
            self.plain_line(format_args!("{line}"));
        }
    }

    /// Start the heartbeat thread (plain/routed only, once). It holds the reporter weakly,
    /// so a reporter dropped without [`Progress::finish`] still ends it.
    fn start_ticker(self: &Arc<Self>) {
        if !matches!(self.backend, Backend::Plain | Backend::Routed(_)) {
            return;
        }
        let mut slot = self.ticker.lock().unwrap();
        if slot.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel::<()>();
        let me = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("vk-build-heartbeat".into())
            .spawn(move || {
                while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(HEARTBEAT_TICK) {
                    match me.upgrade() {
                        Some(p) => p.beat(),
                        None => break,
                    }
                }
            });
        // Without the thread the build only loses its heartbeats.
        if let Ok(handle) = spawned {
            *slot = Some((tx, handle));
        }
    }

    fn stop_ticker(&self) {
        let ticker = self.ticker.lock().unwrap().take();
        if let Some((tx, handle)) = ticker {
            drop(tx);
            // The last reference can drop on the ticker itself, which cannot join itself.
            if handle.thread().id() != std::thread::current().id() {
                // Ignored: a ticker that panicked only lost heartbeats.
                let _ = handle.join();
            }
        }
    }

    fn refresh_header(&self) {
        if let Backend::Tty(tty) = &self.backend {
            tty.header.set_message(self.header_msg());
            let activity = tty.activity.lock().unwrap();
            tty.set_title(&build_title(&self.header_msg(), &activity));
        }
    }

    fn header_msg(&self) -> String {
        format!(
            "{}/{}",
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed)
        )
    }

    fn step_style(&self) -> ProgressStyle {
        // {wide_msg} takes the remaining width and truncates, so a long label can't wrap (a
        // wrapped bar line would break indicatif's line accounting); the trailing {elapsed}
        // is thereby pushed to the right margin, matching the completed lines' status column.
        ProgressStyle::with_template(" => {spinner:.green} {wide_msg} {elapsed:.dim}")
            .unwrap()
            .tick_chars(SPINNER_TICKS)
    }

    /// The style for a step whose command has finished and is committing to the cache: a
    /// dimmed label with a `caching` marker, distinguishing the snapshot/push phase from the
    /// still-running command above it.
    fn commit_style(&self) -> ProgressStyle {
        ProgressStyle::with_template(" => {spinner:.yellow} {wide_msg:.dim} caching {elapsed:.dim}")
            .unwrap()
            .tick_chars(SPINNER_TICKS)
    }

    // ---- guest output routing --------------------------------------------------------

    /// Accept a chunk of a stage's guest output. Complete (newline-terminated) lines are
    /// printed to the scrolling log, each with its carriage-return overwrites collapsed to the
    /// final visible text. The remaining partial — including a carriage-return progress frame
    /// with no trailing newline — updates the stage's live [output tail](Self::set_output_tail)
    /// in place, so a `foo\rbar\r…` progress stream refreshes one pinned line instead of being
    /// buffered whole and dumped as an unwrapped mega-line that derails the dashboard.
    /// Progress is emitted on a single stream in practice, so the tail tracks whichever fd
    /// last carried a partial.
    fn emit(&self, stage: StageId, fd: u8, bytes: &[u8]) {
        if matches!(self.backend, Backend::Disabled) {
            return;
        }
        let (lines, tail) = {
            let mut buf = self.line_buf.lock().unwrap();
            fold_output(buf.entry((stage, fd)).or_default(), bytes)
        };
        self.print_output(stage, &lines);
        self.set_output_tail(stage, (!tail.is_empty()).then_some(tail.as_str()));
    }

    /// Commit a stage's held partial line (a prompt or a final progress frame with no trailing
    /// newline) to the scrolling log at a step boundary so it is not swallowed, and clear the
    /// live output tail (now committed above).
    fn flush_partial(&self, stage: StageId) {
        let mut lines: Vec<String> = Vec::new();
        {
            let mut buf = self.line_buf.lock().unwrap();
            for fd in [1u8, 2] {
                if let Some(b) = buf.get_mut(&(stage, fd))
                    && !b.is_empty()
                {
                    let visible = visible_tail(&std::mem::take(b));
                    if !visible.is_empty() {
                        lines.push(visible);
                    }
                }
            }
        }
        self.print_output(stage, &lines);
        self.set_output_tail(stage, None);
    }

    /// Update `stage`'s transient live output-tail cell to `text`, or clear it when `None`.
    /// Tty only: rendered as a width-truncated line ({wide_msg}) in the pinned block, so a
    /// carriage-return progress frame updates in place and never wraps — a wrapped line would
    /// break indicatif's line accounting, the very corruption this cell exists to avoid.
    /// Tabs are flattened for that reason: nothing measuring the line counts one as more than
    /// zero columns, while the terminal advances the cursor to the next tab stop, which is
    /// exactly the width disagreement that wraps the line.
    /// Plain/routed backends have no in-place line, so a partial surfaces only when a newline
    /// (or [`flush_partial`](Self::flush_partial)) commits it.
    fn set_output_tail(&self, stage: StageId, text: Option<&str>) {
        let Backend::Tty(tty) = &self.backend else {
            return;
        };
        match text {
            Some(t) if !t.is_empty() => {
                let prefix = self.dim(&format!("#{}", self.output_seq(stage)));
                let msg = format!("{prefix} {}", t.replace('\t', " "));
                let mut bars = tty.bars.lock().unwrap();
                bars.entry((stage, OUTPUT_TAIL_NUM))
                    .or_insert_with(|| {
                        let pb = tty.mp.add(ProgressBar::new_spinner());
                        pb.set_style(ProgressStyle::with_template("{wide_msg}").unwrap());
                        pb
                    })
                    .set_message(msg);
            }
            _ => {
                if let Some(pb) = tty.bars.lock().unwrap().remove(&(stage, OUTPUT_TAIL_NUM)) {
                    pb.finish_and_clear();
                }
            }
        }
    }

    fn print_output(&self, stage: StageId, lines: &[String]) {
        if lines.is_empty() {
            return;
        }
        let seq = self.output_seq(stage);
        match &self.backend {
            Backend::Tty(tty) => {
                let prefix = self.dim(&format!("#{seq}"));
                let _ = tty.print_lines(lines.iter().map(|l| format!("{prefix} {l}")));
            }
            Backend::Plain | Backend::Routed(_) => {
                for l in lines {
                    self.plain_line(format_args!("#{seq} {l}"));
                }
                // Output says the running step is alive: its heartbeat waits a full interval.
                let num = self.cur.lock().unwrap().get(&stage).copied().unwrap_or(1);
                if let Some(p) = self.phases.lock().unwrap().get_mut(&(stage, num)) {
                    p.last = Instant::now();
                }
            }
            Backend::Disabled => {}
        }
    }

    /// The `#N` id of the stage's currently-running cell, for prefixing its output.
    fn output_seq(&self, stage: StageId) -> usize {
        let num = self.cur.lock().unwrap().get(&stage).copied().unwrap_or(1);
        self.meta
            .get()
            .and_then(|m| m.stages.get(&stage))
            .map(|sm| sm.seq(num))
            .unwrap_or(0)
    }

    // ---- styling ---------------------------------------------------------------------

    fn dim(&self, s: &str) -> String {
        self.paint(s, "\x1b[2m")
    }
    fn green(&self, s: &str) -> String {
        self.paint(s, "\x1b[32m")
    }
    fn paint(&self, s: &str, code: &str) -> String {
        if self.color {
            format!("{code}{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.stop_ticker();
    }
}

/// One heartbeat line for `p` at `now`: `#7 restoring stage builder from the cache… 40s
/// (1.2 GiB of 3.4 GiB)`, or `#12 RUN cargo build still running, 2m10s` for a running cell.
/// The byte figures appear once the phase's pull has counted something.
fn heartbeat_line(p: &Phase, now: Instant) -> String {
    let waited = fmt_wait(now.saturating_duration_since(p.since));
    let mut line = if p.running {
        format!("#{} {} still running, {waited}", p.seq, p.what)
    } else {
        format!("#{} {}… {waited}", p.seq, p.what)
    };
    match p.meter.as_ref().map(|m| m.get()) {
        Some((done, total)) if total > 0 => line.push_str(&format!(
            " ({} of {})",
            crate::usage::fmt_bytes(done),
            crate::usage::fmt_bytes(total)
        )),
        _ => {}
    }
    line
}

impl Tty {
    fn new() -> Self {
        // `ProgressDrawTarget::stdout` cannot be used — the resize recovery needs `ResizeTerm` as
        // the target — so its off-a-terminal check is made here instead, and it is the whole of
        // what is reproduced. `stdout` also hides on `console::is_dumb()`, which counts an *unset*
        // `TERM` as dumb where `Progress::new` counts only `TERM=dumb`: a real terminal with no
        // `TERM` used to reach a hidden target and so print nothing at all, neither dashboard nor
        // step log.
        let target = if io::stdout().is_terminal() {
            // 20 Hz, the refresh rate `ProgressDrawTarget::stdout` sets.
            ProgressDrawTarget::term_like_with_hz(Box::new(ResizeTerm::new()), 20)
        } else {
            ProgressDrawTarget::hidden()
        };
        let mp = MultiProgress::with_draw_target(target);
        // Rule first, so it sits at the top of the pinned block, just under the log.
        let sep = sep_bar(&mp);
        let header = mp.add(ProgressBar::new_spinner());
        header.set_style(
            ProgressStyle::with_template("{prefix} {elapsed} ({msg})")
                .unwrap()
                .tick_chars(SPINNER_TICKS),
        );
        header.set_prefix("[+] Building");
        header.enable_steady_tick(Duration::from_millis(120));
        let tty = Tty {
            mp,
            sep,
            header,
            bars: Mutex::new(HashMap::new()),
            activity: Mutex::new(String::new()),
            title: std::env::var_os("VIRTKIT_NO_TITLE").is_none(),
        };
        // Save the terminal's current title on the xterm title stack so it can be restored on
        // exit (paired with the `\x1b[23;2t` pop in `Drop`). Must precede any `set_title`.
        tty.write_seq("\x1b[22;2t");
        tty
    }

    /// Write a raw control sequence to the terminal, serialized against indicatif's draws by
    /// the shared stdout lock. No-op when title updates are disabled or the target is hidden.
    /// The save (`Tty::new`) and restore (`Drop`) go through the same gate, and the draw
    /// target is chosen once in `Tty::new`, so `is_hidden()` cannot change under the dashboard
    /// and the stack push/pop stay paired.
    fn write_seq(&self, seq: &str) {
        if !self.title || self.mp.is_hidden() {
            return;
        }
        let mut out = io::stdout().lock();
        let _ = out.write_all(seq.as_bytes());
        let _ = out.flush();
    }

    /// Set the terminal window title (OSC 2, BEL-terminated). No visible glyph, so it needs no
    /// indicatif suspend; the shared stdout lock keeps the sequence intact against indicatif.
    fn set_title(&self, title: &str) {
        self.write_seq(&format!("\x1b]2;{title}\x07"));
    }

    fn println(&self, line: impl AsRef<str>) -> io::Result<()> {
        self.print_lines(std::iter::once(line))
    }

    fn print_lines<I, S>(&self, lines: I) -> io::Result<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        if self.mp.is_hidden() {
            return Ok(());
        }
        // `MultiProgress::println` misaccounts wrapped text rows in indicatif 0.18, which
        // can leave stale pinned separator rows behind. Suspending lets stdout perform a
        // normal line write while indicatif only clears/redraws the live block.
        self.mp.suspend(|| {
            let mut out = io::stdout().lock();
            for line in lines {
                writeln!(out, "{}", line.as_ref())?;
            }
            out.flush()
        })
    }
}

impl Drop for Tty {
    /// Restore the terminal title saved in [`Tty::new`] (pop the xterm title stack), so `vk`
    /// leaves the title as it found it — on success, failure, or an early error return.
    fn drop(&mut self) {
        self.write_seq("\x1b[23;2t");
    }
}

/// The pinned block's [`TermLike`] target, adding resize recovery and explicit right-margin
/// row breaks to stdout (see [`Frame::put`]).
struct ResizeTerm {
    state: Mutex<Frame>,
    /// the terminal's `(columns, rows)` source — [`term_size`], swapped out by the tests.
    size: Box<dyn Fn() -> (u16, u16) + Send + Sync>,
    /// where a finished frame goes — [`write_stdout`], swapped out by the tests.
    sink: Box<FrameSink>,
}

/// Where [`ResizeTerm`] writes a finished frame. A named type because the boxed signature
/// trips `clippy::type_complexity` inline.
type FrameSink = dyn Fn(&[u8]) -> io::Result<()> + Send + Sync;

impl fmt::Debug for ResizeTerm {
    /// [`TermLike`] requires it. Neither hook has a representation worth printing, so the
    /// bookkeeping is the whole of it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResizeTerm")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// [`ResizeTerm`]'s per-draw bookkeeping.
#[derive(Debug, Default)]
struct Frame {
    /// the open draw's bytes, held back until it ends and then written under one stdout
    /// lock, so a frame never reaches the terminal half-written.
    buf: Vec<u8>,
    /// the width the frame now on screen was drawn at, or `None` when the screen holds no
    /// frame: before the first draw, and after a draw that emitted no line (the erase half of
    /// `MultiProgress::suspend`).
    drawn_width: Option<u16>,
    /// the width the open draw is laying its lines out at: sampled when the draw opens and
    /// again on each of indicatif's `width` calls, the last of which is the one it lays the
    /// frame out against.
    render_width: u16,
    /// a draw is open: the first byte-emitting call opens one, `flush` closes it.
    drawing: bool,
    /// the open draw is the first at a new width, so its erase phase is suppressed.
    recovering: bool,
    /// the open draw still owes the fresh row a recovery starts on. It is opened by the
    /// draw's first line, or by `end_draw` when there is none (the erase half of
    /// `MultiProgress::suspend`) — either way it only ends the stale frame's last row, so the
    /// log lines that follow start clean and no blank row is spent.
    open_row: bool,
    /// the open draw has emitted a line, so it leaves a frame on screen.
    wrote: bool,
    /// Visible columns on the current row, used to break before terminal auto-wrap.
    col: u16,
    /// Escape scanner state, retained across `write_str` calls.
    esc: Esc,
}

/// [`Frame`]'s escape-sequence scanner state: which part of a sequence the next character
/// continues. Every state but [`Esc::Text`] also ends at a `\r` or `\n`, which no sequence can
/// contain and a truncated one can be cut short before.
///
/// This follows what a terminal skips, which is what decides where the cursor is and so where
/// the row has to break. indicatif's own measure (`console::AnsiCodeIterator`) is narrower —
/// it takes an OSC, and a CSI outside its final-byte set, for text — so a line carrying one is
/// laid out for more rows than it occupies. That predates the frame breaking its own rows: the
/// terminal wrapped by the same count before, and matching indicatif here would only move the
/// break away from where the cursor actually lands.
#[derive(Debug, Default, Clone, Copy)]
enum Esc {
    /// not in a sequence — the next character is text.
    #[default]
    Text,
    /// after `ESC`: the next character selects the sequence kind.
    Start,
    /// inside a CSI (`ESC [`), which ends at a character in `@`..=`~`.
    Csi,
    /// inside a sequence whose intermediates are still running (`ESC (`, `ESC #`, …), which
    /// ends at the first character outside `\x20`..=`\x2f`. `tput sgr0` leads with `ESC ( B`.
    Inter,
    /// inside an OSC (`ESC ]`), which ends at `BEL` or `ESC \`.
    Osc,
    /// inside an OSC that has just read an `ESC`: `\` ends it, anything else does not.
    OscTerm,
}

impl ResizeTerm {
    fn new() -> Self {
        Self::with(term_size, write_stdout)
    }

    fn with(
        size: impl Fn() -> (u16, u16) + Send + Sync + 'static,
        sink: impl Fn(&[u8]) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        ResizeTerm {
            state: Mutex::new(Frame::default()),
            size: Box::new(size),
            sink: Box::new(sink),
        }
    }

    /// Open a draw (a no-op once one is open) and decide whether it has to recover from a
    /// resize. Every [`TermLike`] method that appends a byte calls this first, so the decision
    /// is taken from the state the draw actually starts in whichever call indicatif leads
    /// with — today always `move_cursor_up`, but nothing in the trait promises that.
    fn begin(&self, f: &mut Frame) {
        if f.drawing {
            return;
        }
        let cols = (self.size)().0;
        f.drawing = true;
        f.wrote = false;
        f.recovering = f.drawn_width.is_some_and(|w| w != cols);
        f.open_row = f.recovering;
        // The erase phase leaves the cursor at the start of a row, and a draw that skips it
        // opens its own row, so either way this draw starts counting columns from zero.
        f.col = 0;
        f.esc = Esc::Text;
        // A width for `end_draw` to record even if indicatif never asks for one.
        f.render_width = cols;
    }

    /// Close the open draw and take its bytes, recording whether it left a frame on screen and
    /// at which width — the baseline the next draw's resize check compares against.
    fn end_draw(&self) -> Vec<u8> {
        let mut f = self.state.lock().unwrap();
        // A recovering draw that wrote nothing still owes the row break: without it the
        // cursor stays wherever the abandoned frame left it — mid-row, since that frame was
        // padded to the old width — and the next log line is glued onto its tail.
        if std::mem::take(&mut f.open_row) {
            f.break_row();
        }
        f.drawn_width = f.wrote.then_some(f.render_width);
        f.drawing = false;
        f.recovering = false;
        std::mem::take(&mut f.buf)
    }
}

impl Frame {
    /// Append `s` to a line, first opening the fresh row owed by resize recovery.
    ///
    /// Explicit `\r\n` breaks at the right margin avoid emulator-side continuation rows. They
    /// land at the same cursor position without a continuation flag; otherwise resize reflow
    /// can join the scrolling build log into one line.
    fn put(&mut self, s: &str) {
        if std::mem::take(&mut self.open_row) {
            self.break_row();
        }
        self.wrote = true;
        for c in s.chars() {
            // A truncated `{wide_msg}` can split an OSC 8 hyperlink. End any open sequence at
            // `\r` or `\n` so the rest of the frame retains its column count.
            if !matches!(self.esc, Esc::Text) && matches!(c, '\r' | '\n') {
                self.esc = Esc::Text;
            }
            match self.esc {
                Esc::Text => self.put_text_char(c),
                Esc::Start => {
                    self.push_char(c);
                    self.esc = match c {
                        '[' => Esc::Csi,
                        ']' => Esc::Osc,
                        '\x20'..='\x2f' => Esc::Inter,
                        _ => Esc::Text,
                    };
                }
                Esc::Inter => {
                    self.push_char(c);
                    if !matches!(c, '\x20'..='\x2f') {
                        self.esc = Esc::Text; // the final byte, and free like the rest
                    }
                }
                Esc::Csi => {
                    self.push_char(c);
                    if matches!(c, '\x40'..='\x7e') {
                        self.esc = Esc::Text;
                    }
                }
                Esc::Osc => {
                    self.push_char(c);
                    self.esc = match c {
                        '\x07' => Esc::Text,
                        '\x1b' => Esc::OscTerm,
                        _ => Esc::Osc,
                    };
                }
                Esc::OscTerm => {
                    self.push_char(c);
                    self.esc = if c == '\\' { Esc::Text } else { Esc::Osc };
                }
            }
        }
    }

    /// Append one text character, breaking first if its display width crosses the margin.
    ///
    /// Matching terminal auto-wrap keeps the visible height aligned with indicatif's cursor
    /// arithmetic. Use `unicode-width` display columns to match indicatif's layout and the
    /// terminal cursor.
    fn put_text_char(&mut self, c: char) {
        match c {
            '\x1b' => {
                self.esc = Esc::Start;
                self.push_char(c);
            }
            // The 8-bit CSI introducer. A terminal in UTF-8 mode mostly prints it, but
            // indicatif's measure takes it as a CSI, and following that is the safe way to
            // disagree: a sequence counted free where indicatif counted text leaves the frame
            // shorter than indicatif laid it out for, never longer.
            '\u{9b}' => {
                self.esc = Esc::Csi;
                self.push_char(c);
            }
            // A cooked tty translates the `\n` to `\r\n`, so either way the cursor lands at
            // column zero. The frame's own breaks are written `\r\n` and do not rely on that.
            '\r' | '\n' => {
                self.col = 0;
                self.push_char(c);
            }
            _ => {
                let width = u16::try_from(c.width().unwrap_or(0)).unwrap_or(u16::MAX);
                // Zero-width characters never break: the count cannot pass the margin without
                // one. A character too wide for a whole row does, spending an empty row —
                // which is what indicatif counts for it too, so the two stay in step.
                if self.col.saturating_add(width) > self.width() {
                    self.break_row();
                }
                self.push_char(c);
                self.col = self.col.saturating_add(width);
            }
        }
    }

    /// Append one character verbatim, costing no columns.
    fn push_char(&mut self, c: char) {
        self.buf
            .extend_from_slice(c.encode_utf8(&mut [0u8; 4]).as_bytes());
    }

    /// End the current row and reset its column count and escape scanner. Input `\r` or `\n` is
    /// the only other row-ending path.
    fn break_row(&mut self) {
        self.buf.extend_from_slice(b"\r\n");
        self.col = 0;
        self.esc = Esc::Text;
    }

    /// Return a nonzero layout width while preserving the reported width for resize detection.
    fn width(&self) -> u16 {
        self.render_width.max(1)
    }
}

impl TermLike for ResizeTerm {
    /// Sampled fresh per call: indicatif lays every line out against it, so a widened terminal
    /// is used immediately, and [`ResizeTerm::end_draw`] records it as the drawn width.
    fn width(&self) -> u16 {
        let cols = (self.size)().0;
        self.state.lock().unwrap().render_width = cols;
        cols
    }

    fn height(&self) -> u16 {
        (self.size)().1
    }

    fn move_cursor_up(&self, n: usize) -> io::Result<()> {
        let mut f = self.state.lock().unwrap();
        self.begin(&mut f);
        if !f.recovering {
            move_cursor(&mut f.buf, n, 'A');
        }
        Ok(())
    }

    fn move_cursor_down(&self, n: usize) -> io::Result<()> {
        let mut f = self.state.lock().unwrap();
        self.begin(&mut f);
        if !f.recovering {
            move_cursor(&mut f.buf, n, 'B');
        }
        Ok(())
    }

    /// Horizontal moves are neither erase nor content, so they neither suppress under a
    /// recovery nor open its fresh row — they only reposition within the row the draw is
    /// already on. They leave the column count alone, and so would move the frame's margin
    /// off the terminal's; indicatif's own draws never emit one.
    fn move_cursor_right(&self, n: usize) -> io::Result<()> {
        let mut f = self.state.lock().unwrap();
        self.begin(&mut f);
        move_cursor(&mut f.buf, n, 'C');
        Ok(())
    }

    fn move_cursor_left(&self, n: usize) -> io::Result<()> {
        let mut f = self.state.lock().unwrap();
        self.begin(&mut f);
        move_cursor(&mut f.buf, n, 'D');
        Ok(())
    }

    /// indicatif calls this only for bottom-alignment shifts, which [`Tty`] never selects.
    /// Keep its row ending consistent with [`write_str`](Self::write_str) regardless.
    fn write_line(&self, s: &str) -> io::Result<()> {
        let mut f = self.state.lock().unwrap();
        self.begin(&mut f);
        f.put(s);
        f.break_row();
        Ok(())
    }

    fn write_str(&self, s: &str) -> io::Result<()> {
        let mut f = self.state.lock().unwrap();
        self.begin(&mut f);
        f.put(s);
        Ok(())
    }

    /// Clearing a row is the erase phase, so it too is skipped while recovering.
    fn clear_line(&self) -> io::Result<()> {
        let mut f = self.state.lock().unwrap();
        self.begin(&mut f);
        if !f.recovering {
            f.buf.extend_from_slice(b"\r\x1b[2K");
        }
        // Clearing or recovering starts the next write at column zero in text state.
        f.col = 0;
        f.esc = Esc::Text;
        Ok(())
    }

    /// indicatif ends every draw with a flush, so this is where a whole frame reaches the
    /// terminal — under one stdout lock, taken without holding the frame lock across it. A
    /// draw that emitted nothing at all skips the write rather than syscalling for zero bytes.
    fn flush(&self) -> io::Result<()> {
        let frame = self.end_draw();
        if frame.is_empty() {
            return Ok(());
        }
        (self.sink)(&frame)
    }
}

/// The rule at the top of the pinned block, added to `mp`.
///
/// It is a `wide_bar` filled to `position == len`, with `─` as both its filled and its empty
/// cluster so that any width renders as a solid rule — not a message of that many dashes,
/// because indicatif re-fits a `wide_bar` to the terminal every time it renders the bar, which
/// is what makes the rule follow a resize. That only happens when the bar itself ticks: a
/// member that does not is re-emitted from indicatif's cached lines, frozen at the width it
/// last rendered at. Hence the steady tick, matching the header's.
fn sep_bar(mp: &MultiProgress) -> ProgressBar {
    let sep = mp.add(ProgressBar::new(1));
    sep.set_style(
        ProgressStyle::with_template("{wide_bar:.dim}")
            .unwrap()
            .progress_chars("──"),
    );
    sep.set_position(1);
    sep.enable_steady_tick(Duration::from_millis(120));
    sep
}

/// [`ResizeTerm`]'s production sink: a finished frame, written and flushed under one lock,
/// so nothing else on stdout can land inside it.
fn write_stdout(frame: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(frame)?;
    out.flush()
}

/// Append a CSI cursor move of `n` cells in `dir` (`A` up, `B` down, `C` right, `D` left).
/// A zero-cell move emits nothing: terminals read a zero parameter as one cell.
fn move_cursor(buf: &mut Vec<u8>, n: usize, dir: char) {
    if n > 0 {
        buf.extend_from_slice(format!("\x1b[{n}{dir}").as_bytes());
    }
}

/// The controlling terminal's `(columns, rows)`, each falling back to the conventional 80x24
/// when the terminal does not report it.
fn term_size() -> (u16, u16) {
    let (rows, cols) = get_winsize(libc::STDOUT_FILENO).unwrap_or((0, 0));
    (
        if cols > 0 { cols } else { 80 },
        if rows > 0 { rows } else { 24 },
    )
}

/// The controlling terminal's column count, or 80 if unknown.
fn term_cols() -> usize {
    term_size().0 as usize
}

/// Elapsed as `12.3s` (buildkit style).
fn fmt_dur(d: Duration) -> String {
    format!("{:.1}s", d.as_secs_f64())
}

/// `head` with `status` pushed to the terminal's right margin: pad between them so the
/// combined visible width fills the terminal (`head` clipped with an ellipsis if it would
/// otherwise collide with `status`). Terminals defer the last-column wrap, so a full-width
/// line does not spill onto the next row.
fn right_align(head: &str, status: &str) -> String {
    right_align_to(head, status, term_cols())
}

fn right_align_to(head: &str, status: &str, width: usize) -> String {
    let sw = status.chars().count();
    // reserve room for the status plus a one-space gap.
    let head = clip(head, width.saturating_sub(sw + 1));
    let pad = width.saturating_sub(head.chars().count() + sw).max(1);
    format!("{head}{}{status}", " ".repeat(pad))
}

/// The terminal-title string for an in-progress build: the header counts, plus the current
/// activity clipped to a title-sized budget when there is one.
fn build_title(counts: &str, activity: &str) -> String {
    if activity.is_empty() {
        format!("vk build ({counts})")
    } else {
        format!("vk build ({counts}) {}", clip(activity, 72))
    }
}

/// Fold a chunk of raw guest bytes for one output stream into the complete lines it
/// terminated and the current visible "tail" (the partial after the last newline). `buf`
/// carries the unterminated remainder across chunks. Applies terminal carriage-return
/// semantics: `\r` returns to column 0 so following text overwrites, `\r\n` is a plain line
/// end, and each result is the final visible segment. `buf` is kept bounded — bytes a later
/// carriage return has already overwritten are dropped rather than accumulated.
fn fold_output(buf: &mut Vec<u8>, chunk: &[u8]) -> (Vec<String>, String) {
    buf.extend_from_slice(chunk);
    let mut lines = Vec::new();
    while let Some(nl) = buf.iter().position(|&c| c == b'\n') {
        let line: Vec<u8> = buf.drain(..=nl).collect();
        lines.push(visible_tail(&line[..line.len() - 1])); // drop the '\n', collapse '\r's
    }
    // Drop everything up to and including the last interior carriage return: it has been
    // overwritten and can never become visible. A lone trailing '\r' is kept — it may begin a
    // '\r\n' whose '\n' lands in the next chunk.
    let end = buf.len() - usize::from(buf.last() == Some(&b'\r'));
    if let Some(i) = buf[..end].iter().rposition(|&c| c == b'\r') {
        buf.drain(..=i);
    }
    (lines, visible_tail(buf))
}

/// The visible text of a (newline-stripped) line after applying carriage-return overwrites:
/// the segment following the last interior `\r`, with a lone trailing `\r` dropped.
fn visible_tail(b: &[u8]) -> String {
    let end = b.len() - usize::from(b.last() == Some(&b'\r'));
    let start = b[..end]
        .iter()
        .rposition(|&c| c == b'\r')
        .map_or(0, |i| i + 1);
    String::from_utf8_lossy(&b[start..end]).into_owned()
}

/// Clip `s` to at most `max` characters, marking a truncation with a trailing ellipsis.
fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else if max == 0 {
        String::new()
    } else {
        let mut out: String = s.chars().take(max - 1).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU16;

    use super::*;

    fn two_stages() -> Vec<StageInit> {
        vec![
            StageInit {
                id: 0,
                name: "base".into(),
                base_label: "FROM rust:1.75".into(),
                steps: vec![],
            },
            StageInit {
                id: 1,
                name: "build".into(),
                base_label: "FROM base".into(),
                steps: vec!["RUN cargo fetch".into(), "RUN cargo build".into()],
            },
        ]
    }

    /// A full event sequence must not panic and must account every cell (each stage's
    /// FROM + steps, plus the export tail) into `done == total`. Runs in each live mode;
    /// the Tty backend's draw target is hidden under `cargo test` (stdout not a terminal),
    /// so it exercises the state machine without emitting escape codes.
    fn drive(p: &Arc<Progress>) {
        p.init(two_stages(), 1);
        p.stage_fully_cached(0); // base: FROM (1 cell)
        p.restore_start(0, "base");
        p.restore_done(0);
        p.base_start(1);
        p.base_done(1, Outcome::Ran);
        p.step_start(1, 0);
        p.emit(1, 1, b"Compiling foo\npartial-no-newline");
        p.step_committing(1, 0);
        p.step_done(1, 0, Outcome::Ran);
        p.step_done(1, 1, Outcome::Cached); // a cache hit: no start
        p.export_start(0);
        p.export_done(0);
        p.finish(true);
        assert_eq!(
            p.done.load(Ordering::Relaxed),
            p.total.load(Ordering::Relaxed),
            "every cell (2 stages' cells + export) should be accounted"
        );
        assert_eq!(p.total.load(Ordering::Relaxed), 1 + 3 + 1);
    }

    #[test]
    fn plain_mode_drives_without_panicking() {
        drive(&Arc::new(Progress::new_backend(Backend::Plain, false)));
    }

    #[test]
    fn tty_mode_drives_without_panicking() {
        drive(&Arc::new(Progress::new_backend(
            Backend::Tty(Box::new(Tty::new())),
            false,
        )));
    }

    /// The shared handles a [`ResizeTerm`] under test is driven through: a settable terminal
    /// width, and the bytes its `flush` wrote. Per-instance rather than in statics, so the
    /// tests stay independent of each other under cargo's parallel runner.
    struct Screen {
        cols: Arc<AtomicU16>,
        out: Arc<Mutex<Vec<u8>>>,
    }

    impl Screen {
        /// An 80x24 screen, plus the `ResizeTerm` that draws to it.
        fn new() -> (Self, ResizeTerm) {
            let screen = Screen {
                cols: Arc::new(AtomicU16::new(80)),
                out: Arc::new(Mutex::new(Vec::new())),
            };
            let (cols, out) = (Arc::clone(&screen.cols), Arc::clone(&screen.out));
            let term = ResizeTerm::with(
                move || (cols.load(Ordering::Relaxed), 24),
                move |bytes| {
                    out.lock().unwrap().extend_from_slice(bytes);
                    Ok(())
                },
            );
            (screen, term)
        }

        fn resize(&self, cols: u16) {
            self.cols.store(cols, Ordering::Relaxed);
        }

        /// Everything written since the last call, draining it.
        fn take(&self) -> String {
            String::from_utf8(std::mem::take(&mut *self.out.lock().unwrap())).unwrap()
        }
    }

    /// The erase phase indicatif opens every draw with, for `rows` previously drawn rows.
    /// Mirrors `indicatif::DrawState::draw_to_term`.
    fn erase(t: &ResizeTerm, rows: usize) {
        t.move_cursor_up(rows.saturating_sub(1)).unwrap();
        for i in 0..rows {
            t.clear_line().unwrap();
            if i + 1 != rows {
                t.move_cursor_down(1).unwrap();
            }
        }
        t.move_cursor_up(rows.saturating_sub(1)).unwrap();
        t.width(); // indicatif samples the width to lay the frame out
    }

    /// Draw `lines` without indicatif's width padding and return the emitted bytes.
    fn draw(t: &ResizeTerm, screen: &Screen, rows: usize, lines: &[&str]) -> String {
        erase(t, rows);
        for line in lines {
            t.write_str(line).unwrap();
        }
        t.flush().unwrap();
        screen.take()
    }

    /// Draw with indicatif's width padding so each fill reaches the next row.
    fn draw_padded(t: &ResizeTerm, screen: &Screen, rows: usize, lines: &[&str]) -> String {
        erase(t, rows);
        let width = usize::from(t.width());
        for line in lines {
            t.write_str(line).unwrap();
            t.write_str(&" ".repeat(width - last_row_width(line, width)))
                .unwrap();
        }
        t.flush().unwrap();
        screen.take()
    }

    /// Reproduce indicatif's `LineType::wrapped_metrics` width for a line's last row.
    fn last_row_width(line: &str, width: usize) -> usize {
        let mut column = 0;
        for (text, is_ansi) in console::AnsiCodeIterator::new(line) {
            if is_ansi {
                continue;
            }
            for w in text.chars().filter_map(UnicodeWidthChar::width) {
                column += w;
                if column > width {
                    column = w;
                }
            }
        }
        column
    }

    /// A draw that writes no line — `MultiProgress::clear`, and the first half of its
    /// `suspend`, which take the block off the screen so the log can scroll under it.
    fn clear(t: &ResizeTerm, screen: &Screen, rows: usize) -> String {
        erase(t, rows);
        t.flush().unwrap();
        screen.take()
    }

    /// At a steady width the erase phase passes straight through, so indicatif's own row
    /// accounting drives the frame exactly as it would against a plain terminal.
    #[test]
    fn resize_term_passes_the_erase_through_at_a_steady_width() {
        let (screen, t) = Screen::new();
        // The very first draw has no frame to erase and no width to have changed from, so it
        // is not a recovery either — it just writes.
        assert_eq!(draw(&t, &screen, 0, &["first frame"]), "first frame");
        assert_eq!(
            draw(&t, &screen, 3, &["second frame"]),
            "\x1b[2A\r\x1b[2K\x1b[1B\r\x1b[2K\x1b[1B\r\x1b[2K\x1b[2Asecond frame"
        );
        assert_eq!(clear(&t, &screen, 1), "\r\x1b[2K");
    }

    /// The first draw at a new width abandons the frame on screen instead of erasing it: no
    /// cursor motion and no line clears, just a fresh row to draw on. The row count indicatif
    /// held for that frame described the pre-resize screen, and nothing portable can say what
    /// the emulator did with those rows.
    #[test]
    fn resize_term_skips_the_erase_after_a_resize() {
        for cols in [60, 100] {
            let (screen, t) = Screen::new();
            draw(&t, &screen, 0, &["first frame"]);
            screen.resize(cols);
            assert_eq!(draw(&t, &screen, 3, &["after resize"]), "\r\nafter resize");
            // ...and the frame that recovered is itself the new baseline, so the draw after it
            // erases normally again.
            assert!(draw(&t, &screen, 1, &["settled"]).starts_with("\r\x1b[2K"));
        }
    }

    /// Full-width rows get explicit breaks, escape sequences cost no columns, and shorter rows
    /// remain open. This avoids continuation rows that resize reflow can join to the build log.
    #[test]
    fn resize_term_breaks_a_full_width_row_itself() {
        let (screen, t) = Screen::new();
        screen.resize(10);
        let colored = format!("\x1b[32m{}\x1b[0m", "b".repeat(10));
        assert_eq!(
            draw(
                &t,
                &screen,
                0,
                &["a".repeat(10).as_str(), &colored, "short"]
            ),
            // The colour prefix rides on the row it closes; the break precedes visible text.
            "aaaaaaaaaa\x1b[32m\r\nbbbbbbbbbb\x1b[0m\r\nshort"
        );
        // Leave the last row open for indicatif's next draw.
        assert_eq!(
            draw(&t, &screen, 1, &["x".repeat(10).as_str()]),
            "\r\x1b[2Kxxxxxxxxxx"
        );
    }

    /// Over-wide lines break at every margin without terminal auto-wrap.
    #[test]
    fn resize_term_breaks_an_over_wide_line_at_every_margin() {
        let (screen, t) = Screen::new();
        screen.resize(4);
        assert_eq!(draw(&t, &screen, 0, &["abcdefghij"]), "abcd\r\nefgh\r\nij");
    }

    /// Margins use indicatif's display columns: box drawing and spinner glyphs cost one, wide
    /// characters cost two without straddling, and combining marks cost zero. All can reach the
    /// pinned block through `{wide_msg}`.
    #[test]
    fn resize_term_counts_the_margin_in_display_columns() {
        let (screen, t) = Screen::new();
        screen.resize(4);
        // Eight columns, with the combining acute costing zero: four per row.
        let spinner = SPINNER_TICKS.chars().next().unwrap();
        let acute = '\u{301}';
        let line = format!("──{spinner}{spinner}e{acute}xyz");
        assert_eq!(
            draw(&t, &screen, 0, &[line.as_str()]),
            format!("──{spinner}{spinner}\r\ne{acute}xyz")
        );
        // Each glyph costs two columns, so the third starts a new row.
        assert_eq!(draw(&t, &screen, 1, &["日本語"]), "\r\x1b[2K日本\r\n語");
    }

    /// Escape scanner state survives across writes, so a split sequence costs no columns.
    #[test]
    fn resize_term_counts_a_split_escape_sequence_as_free() {
        let (screen, t) = Screen::new();
        screen.resize(4);
        erase(&t, 0);
        for chunk in ["ab\x1b[", "32mcdef"] {
            t.write_str(chunk).unwrap();
        }
        t.flush().unwrap();
        assert_eq!(screen.take(), "ab\x1b[32mcd\r\nef");
    }

    /// A sequence is free whatever shape it takes — not only the colour CSIs the dashboard
    /// writes itself. Guest output brings the rest: `tput sgr0` leads with the charset escape
    /// `ESC ( B`, and an 8-bit `CSI` introducer stands in for `ESC [`. Counting either as text
    /// would break the row early and leave the frame a row taller than indicatif laid it out.
    #[test]
    fn resize_term_counts_every_sequence_shape_as_free() {
        let (screen, t) = Screen::new();
        screen.resize(4);
        assert_eq!(
            draw(&t, &screen, 0, &["ab\x1b(B\x1b[mcdef"]),
            "ab\x1b(B\x1b[mcd\r\nef"
        );
        assert_eq!(
            draw(&t, &screen, 1, &["ab\u{9b}32mcdef"]),
            "\r\x1b[2Kab\u{9b}32mcd\r\nef"
        );
    }

    /// A line break ends a truncated escape sequence so later text retains its width.
    #[test]
    fn resize_term_ends_a_truncated_sequence_at_the_line_break() {
        let (screen, t) = Screen::new();
        screen.resize(4);
        assert_eq!(
            draw(&t, &screen, 0, &["\x1b]8;;https://exa\nabcdef"]),
            "\x1b]8;;https://exa\nabcd\r\nef"
        );
    }

    /// `write_line` uses the frame's row-break path. Test it directly because [`Tty`] never
    /// selects the bottom-alignment shift that calls it.
    #[test]
    fn resize_term_breaks_a_written_line_itself() {
        let (screen, t) = Screen::new();
        screen.resize(4);
        erase(&t, 0);
        t.write_line("abcdef").unwrap();
        t.write_str("gh").unwrap();
        t.flush().unwrap();
        assert_eq!(screen.take(), "abcd\r\nef\r\ngh");
    }

    /// Match indicatif's padding exactly: one break per row, none inside the fill, so the next
    /// draw's cursor arithmetic stays synchronized.
    #[test]
    fn resize_term_breaks_where_indicatif_ends_a_line() {
        let (screen, t) = Screen::new();
        screen.resize(8);
        // A plain line, a coloured one, and one that takes two rows on its own.
        let drawn = draw_padded(
            &t,
            &screen,
            0,
            &["rule", "\x1b[32mstep 1/2\x1b[0m", "日本語です"],
        );
        assert_eq!(
            drawn,
            // The colour prefix rides on the prior row; the break precedes visible text.
            "rule    \x1b[32m\r\nstep 1/2\x1b[0m\r\n日本語で\r\nす      "
        );
        // One break per boundary, without blank rows.
        assert!(!drawn.contains("\r\n\r\n"));
    }

    /// The fresh row a recovery starts on is opened once, ahead of the frame, however many
    /// lines that frame turns out to have.
    #[test]
    fn resize_term_opens_one_row_for_a_multi_line_recovery() {
        let (screen, t) = Screen::new();
        draw(&t, &screen, 0, &["first frame"]);
        screen.resize(60);
        assert_eq!(draw(&t, &screen, 2, &["rule", "header"]), "\r\nruleheader");
    }

    /// A resize noticed by a draw that writes no line costs no blank row: all the recovery
    /// owes is the break off the abandoned frame's last row, so the log lines that follow land
    /// under it on a clean row and the redraw beneath them needs no recovery of its own.
    #[test]
    fn resize_term_recovery_is_free_for_a_draw_without_lines() {
        let (screen, t) = Screen::new();
        draw(&t, &screen, 0, &["first frame"]);
        screen.resize(60);
        assert_eq!(clear(&t, &screen, 3), "\r\n");
        assert_eq!(draw(&t, &screen, 0, &["redrawn"]), "redrawn");
    }

    /// The size and the horizontal moves are plain pass-throughs, and a zero-cell move emits
    /// nothing at all (terminals read a zero parameter as one cell).
    #[test]
    fn resize_term_passes_size_and_horizontal_moves_through() {
        let (screen, t) = Screen::new();
        screen.resize(120);
        assert_eq!(t.width(), 120);
        assert_eq!(t.height(), 24);
        t.move_cursor_right(3).unwrap();
        t.move_cursor_left(0).unwrap();
        t.move_cursor_left(2).unwrap();
        t.flush().unwrap();
        assert_eq!(screen.take(), "\x1b[3C\x1b[2D");
    }

    /// The separator rule follows the terminal instead of freezing at the width it was built
    /// at. Drawn through a real `MultiProgress`, because what makes it follow is indicatif
    /// re-rendering the bar — which only its own tick triggers.
    #[test]
    fn separator_rule_refits_to_the_terminal_width() {
        let (screen, term) = Screen::new();
        let mp = MultiProgress::with_draw_target(ProgressDrawTarget::term_like_with_hz(
            Box::new(term),
            20,
        ));
        let sep = sep_bar(&mp);
        assert!(
            wait_for_rule(&screen, 80),
            "the rule was never drawn at the terminal's width"
        );
        screen.resize(40);
        assert!(
            wait_for_rule(&screen, 40),
            "the rule did not follow the terminal down to 40 columns"
        );
        sep.finish_and_clear();
    }

    /// Poll the screen until the rule it last drew is `cols` glyphs wide. The steady tick
    /// redraws every 120ms, so only a rule that never re-fits runs out the deadline.
    fn wait_for_rule(screen: &Screen, cols: usize) -> bool {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            let drawn = screen.take();
            if !drawn.is_empty() && rule_width(&drawn) == cols {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// The length of the last run of rule glyphs in `s`.
    fn rule_width(s: &str) -> usize {
        let mut last = 0;
        let mut run = 0;
        for c in s.chars() {
            if c == '─' {
                run += 1;
            } else {
                if run > 0 {
                    last = run;
                }
                run = 0;
            }
        }
        if run > 0 { run } else { last }
    }

    /// The status column sits flush at the right margin: the line fills the width, ends
    /// with the status, and a label too long to fit is clipped with an ellipsis.
    #[test]
    fn right_align_fills_width_and_clips() {
        let short = right_align_to(" => [build 2/5] RUN x", "CACHED", 40);
        assert_eq!(short.chars().count(), 40);
        assert!(short.ends_with("CACHED"));

        let long = right_align_to(&format!(" => {}", "x".repeat(100)), "2.1s", 40);
        assert_eq!(long.chars().count(), 40);
        assert!(long.ends_with("2.1s"));
        assert!(
            long.contains('…'),
            "an over-long label is clipped: {long:?}"
        );
    }

    /// A cached cell resolves instantly but counts toward the header only once its stage's
    /// snapshot is restored — so the count does not race ahead of a running restore pull.
    #[test]
    fn cached_cells_count_only_after_restore() {
        let p = Arc::new(Progress::new_backend(
            Backend::Tty(Box::new(Tty::new())),
            false,
        ));
        p.init(two_stages(), 1);
        p.stage_fully_cached(0); // stage 0's single cell is now cached...
        assert_eq!(
            p.done.load(Ordering::Relaxed),
            0,
            "a cached cell is pending until its snapshot is restored"
        );
        p.restore_start(0, "base");
        p.restore_done(0);
        assert_eq!(
            p.done.load(Ordering::Relaxed),
            1,
            "the restore materializes the cached cell into the header count"
        );
    }

    /// A build that stops before a cached stage's restore leaves that cell pending; `finish`
    /// folds the remainder into `done` so the final count is never stuck below what resolved.
    #[test]
    fn finish_flushes_pending_cached_cells() {
        let p = Arc::new(Progress::new_backend(
            Backend::Tty(Box::new(Tty::new())),
            false,
        ));
        p.init(two_stages(), 1);
        p.stage_fully_cached(0); // stage 0's cell resolves as a cache hit...
        assert_eq!(
            p.done.load(Ordering::Relaxed),
            0,
            "still pending — no restore ran"
        );
        p.finish(false); // build stopped before restore_done
        assert_eq!(
            p.done.load(Ordering::Relaxed),
            1,
            "finish flushes the un-restored pending cell into done"
        );
    }

    /// A failed step emits its line and finishes without panicking, in each live mode.
    #[test]
    fn step_failure_drives_without_panicking() {
        for p in [
            Arc::new(Progress::new_backend(Backend::Plain, false)),
            Arc::new(Progress::new_backend(
                Backend::Tty(Box::new(Tty::new())),
                false,
            )),
        ] {
            p.init(two_stages(), 1);
            p.base_start(1);
            p.base_done(1, Outcome::Ran);
            p.step_start(1, 0);
            p.step_failed(1, 0);
            p.finish(false);
        }
    }

    /// A restore that errors mid-way leaves its spinner without a matching `restore_done`;
    /// `finish(false)` must drain it so no steady-tick bar lingers, in each live mode.
    #[test]
    fn failed_restore_spinner_is_drained_by_finish() {
        for p in [
            Arc::new(Progress::new_backend(Backend::Plain, false)),
            Arc::new(Progress::new_backend(
                Backend::Tty(Box::new(Tty::new())),
                false,
            )),
        ] {
            p.init(two_stages(), 1);
            p.stage_fully_cached(0);
            p.restore_start(0, "base"); // no restore_done: the restore failed
            p.finish(false);
            if let Backend::Tty(tty) = &p.backend {
                assert!(
                    tty.bars.lock().unwrap().is_empty(),
                    "finish must drain the leftover restore spinner"
                );
            }
        }
    }

    /// A build that errors while parked on a peer's build-once lock leaves its wait spinner
    /// without a matching `wait_lock_done`; `finish(false)` must drain it so no steady-tick bar
    /// lingers, in each live mode.
    #[test]
    fn wait_lock_spinner_is_drained_by_finish() {
        for p in [
            Arc::new(Progress::new_backend(Backend::Plain, false)),
            Arc::new(Progress::new_backend(
                Backend::Tty(Box::new(Tty::new())),
                false,
            )),
        ] {
            p.init(two_stages(), 1);
            p.wait_lock_start(0, "base", "job 42"); // no wait_lock_done: the build failed
            p.finish(false);
            if let Backend::Tty(tty) = &p.backend {
                assert!(
                    tty.bars.lock().unwrap().is_empty(),
                    "finish must drain the leftover wait-lock spinner"
                );
            }
        }
    }

    /// The host-memory wait is the pair that repeats — a stage can park once per admission —
    /// so both halves have to hold: the spinner is cleared whether the stage was let in or
    /// cancelled, and `finish(false)` drains one left behind by a failure.
    #[test]
    fn wait_mem_spinner_is_cleared_however_the_wait_ends() {
        for started in [true, false] {
            let p = Arc::new(Progress::new_backend(
                Backend::Tty(Box::new(Tty::new())),
                false,
            ));
            p.init(two_stages(), 1);
            let Backend::Tty(tty) = &p.backend else {
                unreachable!("built with a tty backend")
            };
            p.wait_mem_start(0, "base", 2048);
            assert!(
                tty.bars.lock().unwrap().contains_key(&(0, WAIT_MEM_NUM)),
                "a parked stage shows a spinner of its own"
            );
            p.wait_mem_done(0, "base", started);
            assert!(
                !tty.bars.lock().unwrap().contains_key(&(0, WAIT_MEM_NUM)),
                "and loses it once the wait ends, admitted or cancelled"
            );
        }
        for p in [
            Arc::new(Progress::new_backend(Backend::Plain, false)),
            Arc::new(Progress::new_backend(
                Backend::Tty(Box::new(Tty::new())),
                false,
            )),
        ] {
            p.init(two_stages(), 1);
            p.wait_mem_start(0, "base", 2048); // no wait_mem_done: the build failed
            p.finish(false);
            if let Backend::Tty(tty) = &p.backend {
                assert!(
                    tty.bars.lock().unwrap().is_empty(),
                    "finish must drain the leftover wait-memory spinner"
                );
            }
        }
    }

    /// `fold_output` splits complete lines on `\n`, honours carriage-return overwrites
    /// (interior `\r` keeps only the final segment; `\r\n` is a plain line end), and returns
    /// the current partial as the live tail.
    #[test]
    fn fold_output_applies_carriage_return_semantics() {
        let mut buf = Vec::new();
        // plain newline-terminated lines, no partial left over.
        assert_eq!(
            fold_output(&mut buf, b"one\ntwo\n"),
            (vec!["one".into(), "two".into()], String::new())
        );
        assert!(buf.is_empty());
        // '\r\n' is an ordinary line end (the '\r' must not blank the line).
        assert_eq!(
            fold_output(&mut buf, b"crlf\r\n"),
            (vec!["crlf".into()], String::new())
        );
        // interior '\r' overwrites: only the segment after the last '\r' survives.
        assert_eq!(
            fold_output(&mut buf, b"a\rb\rc\n"),
            (vec!["c".into()], String::new())
        );
        // a carriage-return progress frame with no newline is returned as the live tail.
        assert_eq!(
            fold_output(&mut buf, b"Read 1%\rRead 2%\r"),
            (vec![], "Read 2%".into())
        );
        // an empty chunk commits nothing and leaves an empty tail.
        let mut buf = Vec::new();
        assert_eq!(fold_output(&mut buf, b""), (vec![], String::new()));
        assert!(buf.is_empty());
        // a lone '\r' is held (it may begin a '\r\n'), not shown as a blank tail; the '\n'
        // arriving next commits the empty line the overwrite left behind.
        assert_eq!(fold_output(&mut buf, b"\r"), (vec![], String::new()));
        assert_eq!(
            fold_output(&mut buf, b"\n"),
            (vec!["".into()], String::new())
        );
        // multibyte content survives an interior '\r' overwrite (the cut is on the ASCII
        // '\r', never inside a codepoint): "é" is 0xC3 0xA9.
        assert_eq!(
            fold_output(&mut buf, "old\rné\n".as_bytes()),
            (vec!["né".into()], String::new())
        );
    }

    /// `fold_output` keeps `buf` bounded across chunks: a long carriage-return progress stream
    /// (no newline) never accumulates the overwritten frames — `buf` holds ~one frame — and a
    /// `\r\n` split across chunks still yields the intended line.
    #[test]
    fn fold_output_bounds_the_partial_buffer() {
        let mut buf = Vec::new();
        for i in 0..1000 {
            let (lines, tail) = fold_output(&mut buf, format!("Read {i}%\r").as_bytes());
            assert!(lines.is_empty());
            assert_eq!(tail, format!("Read {i}%"));
        }
        assert!(
            buf.len() < 32,
            "overwritten frames must not accumulate, got {} bytes",
            buf.len()
        );
        // a '\r\n' whose '\n' arrives in the next chunk still ends the line cleanly.
        assert_eq!(fold_output(&mut buf, b"done\r"), (vec![], "done".into()));
        assert_eq!(
            fold_output(&mut buf, b"\n"),
            (vec!["done".into()], String::new())
        );
    }

    /// A carriage-return progress frame with no trailing newline shows in the live output-tail
    /// cell; a newline commits it and clears the cell; `finish` drains any leftover tail.
    #[test]
    fn output_tail_tracks_and_is_drained() {
        let p = Arc::new(Progress::new_backend(
            Backend::Tty(Box::new(Tty::new())),
            false,
        ));
        p.init(two_stages(), 1);
        p.base_start(1);
        p.base_done(1, Outcome::Ran);
        p.step_start(1, 0);
        let has_tail = |p: &Arc<Progress>| {
            let Backend::Tty(tty) = &p.backend else {
                unreachable!()
            };
            tty.bars.lock().unwrap().contains_key(&(1, OUTPUT_TAIL_NUM))
        };
        // a bare progress frame (no newline) is held live in the tail cell.
        p.emit(1, 1, b"Read: 5.65 GiB / 32.6 GiB ==> 1%\r");
        assert!(
            has_tail(&p),
            "a carriage-return frame must show in the tail"
        );
        // a newline commits the line and clears the tail cell.
        p.emit(1, 1, b"Read: 32.6 GiB / 32.6 GiB ==> 100%\n");
        assert!(!has_tail(&p), "a committed line must clear the tail");
        // a leftover tail (frame still pending) is drained by finish.
        p.emit(1, 1, b"trailing\r");
        assert!(has_tail(&p));
        p.finish(false);
        let Backend::Tty(tty) = &p.backend else {
            unreachable!()
        };
        assert!(
            tty.bars.lock().unwrap().is_empty(),
            "finish must drain the leftover output tail"
        );
    }

    /// A tab in guest output is flattened before it reaches the tail cell: everything that
    /// measures the line costs it nothing while the terminal advances to the next tab stop, so
    /// leaving it in is what pushes the cell past the margin and wraps it.
    #[test]
    fn output_tail_flattens_tabs() {
        let p = Arc::new(Progress::new_backend(
            Backend::Tty(Box::new(Tty::new())),
            false,
        ));
        p.init(two_stages(), 1);
        p.base_start(1);
        p.base_done(1, Outcome::Ran);
        p.step_start(1, 0);
        p.emit(1, 1, b"pkg\tv1.2\tready\r");
        let Backend::Tty(tty) = &p.backend else {
            unreachable!()
        };
        let msg = tty.bars.lock().unwrap()[&(1, OUTPUT_TAIL_NUM)].message();
        assert!(msg.ends_with("pkg v1.2 ready"), "got {msg:?}");
    }

    /// `clip` keeps a string within its character budget, ellipsizing only when it must, and
    /// counts by chars (not bytes) so a multibyte label is clipped on a char boundary.
    #[test]
    fn clip_respects_char_budget() {
        assert_eq!(clip("abc", 5), "abc"); // under budget: untouched
        assert_eq!(clip("abcde", 5), "abcde"); // exact fit: no ellipsis
        assert_eq!(clip("abcdef", 5), "abcd…"); // over budget: last char is the ellipsis
        assert_eq!(clip("abc", 0), ""); // zero budget: empty
        assert_eq!(clip("abc", 1), "…"); // budget of one: just the ellipsis
        // Multibyte input clips by chars, and the result stays within the char budget.
        let clipped = clip("héllo wörld", 5);
        assert_eq!(clipped.chars().count(), 5);
        assert!(clipped.ends_with('…'));
    }

    /// The terminal title carries the counts alone until a cell starts, then appends the
    /// current activity clipped to the title budget.
    #[test]
    fn build_title_appends_clipped_activity() {
        assert_eq!(build_title("2/5", ""), "vk build (2/5)");
        assert_eq!(
            build_title("2/5", "[build 1/2] RUN cargo build"),
            "vk build (2/5) [build 1/2] RUN cargo build"
        );
        let long = build_title("2/5", &"x".repeat(100));
        assert!(long.starts_with("vk build (2/5) "));
        assert!(
            long.ends_with('…'),
            "an over-long activity is clipped: {long:?}"
        );
    }

    #[test]
    fn disabled_is_inert() {
        let p = Arc::new(Progress::new_backend(Backend::Disabled, false));
        p.init(two_stages(), 1);
        p.base_start(1);
        p.base_done(1, Outcome::Ran);
        p.finish(true);
        assert!(matches!(p.stage_sink(1), OutputSink::Inherit));
    }

    #[test]
    fn routed_mode_streams_plain_lines_to_the_sink() {
        // The routed backend must emit the same `#N …` lines the plain backend prints, but
        // to the sink instead of stdout — the transport the manager forwards to the guest.
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = {
            let lines = Arc::clone(&lines);
            Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string()))
                as Arc<dyn Fn(&str) + Send + Sync>
        };
        let p = Progress::routed(sink);
        drive(&p);
        let got = lines.lock().unwrap();
        assert!(!got.is_empty(), "routed build must stream lines");
        assert!(got.iter().all(|l| l.starts_with('#')), "plain `#N …` lines");
        assert!(got.iter().any(|l| l.contains("exporting to image")));
        assert!(got.iter().any(|l| l.contains("FINISHED")));
        // routed guest output must carry through, not inherit stdout
        assert!(matches!(p.stage_sink(1), OutputSink::Routed(_)));
    }

    #[test]
    fn note_streams_to_a_routed_builds_consumer() {
        // A note is the driver's own line rather than a step event, and it travels the same
        // transport: on a routed build the reader is the guest that asked for the build, which
        // never sees the driver's stdout.
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = {
            let lines = Arc::clone(&lines);
            Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string()))
                as Arc<dyn Fn(&str) + Send + Sync>
        };
        let p = Progress::routed(sink);
        p.note("virtkit: build: up to 4 stage(s) at once");
        assert_eq!(
            lines.lock().unwrap().as_slice(),
            ["virtkit: build: up to 4 stage(s) at once"]
        );
    }

    #[test]
    fn a_warning_reaches_a_routed_build() {
        // A warning is what the user needs in order to read a later failure — an oversized
        // stage clamped down, and then killed out of memory. On a routed build it travels the
        // same transport as every other line.
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = {
            let lines = Arc::clone(&lines);
            Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string()))
                as Arc<dyn Fn(&str) + Send + Sync>
        };
        Progress::routed(sink).warn("virtkit: warning: build: [big] mem=32G ...");
        assert_eq!(
            lines.lock().unwrap().as_slice(),
            ["virtkit: warning: build: [big] mem=32G ..."]
        );
    }

    #[test]
    fn plain_lines_report_the_step_run_time() {
        // A non-tty build (a git hook, a CI log) is exactly where durations are read after
        // the fact, so its `#N DONE <d>` must carry the step's real run time — not the 0.0s
        // it printed while the elapsed was reclaimed off the (tty-only) progress bar.
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = {
            let lines = Arc::clone(&lines);
            Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string()))
                as Arc<dyn Fn(&str) + Send + Sync>
        };
        let p = Progress::routed(sink);
        p.init(two_stages(), 0);
        p.step_start(1, 0);
        std::thread::sleep(Duration::from_millis(150));
        p.step_committing(1, 0);
        p.step_done(1, 0, Outcome::Ran);
        let got = lines.lock().unwrap();
        let done = got
            .iter()
            .find(|l| l.contains(" DONE "))
            .expect("a ran step emits a DONE line");
        assert!(
            !done.ends_with(" 0.0s"),
            "DONE line lost the run time: {done}"
        );
    }

    #[test]
    fn a_held_reporter_keeps_steps_and_failure_but_not_warnings() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = {
            let lines = Arc::clone(&lines);
            Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string()))
                as Arc<dyn Fn(&str) + Send + Sync>
        };
        let p = Progress::held(sink);
        p.init(two_stages(), 0);
        p.step_start(1, 0);
        p.warn("virtkit: warning: careful");
        p.step_done(1, 0, Outcome::Ran);
        p.finish(false);
        let got = lines.lock().unwrap();
        assert!(got.iter().any(|l| l.contains(" DONE ")), "{got:?}");
        assert!(got.iter().any(|l| l.contains("FAILED")), "{got:?}");
        assert!(!got.iter().any(|l| l.contains("careful")), "{got:?}");
    }

    #[test]
    fn a_held_reporter_drops_status_but_keeps_notes() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = {
            let lines = Arc::clone(&lines);
            Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string()))
                as Arc<dyn Fn(&str) + Send + Sync>
        };
        let held = Progress::held(Arc::clone(&sink));
        held.status("virtkit: build: up to 2 stage(s) at once");
        held.note("virtkit: build: [a] peak guest memory");
        let routed = Progress::routed(sink);
        routed.status("virtkit: build: host memory 1 MiB");
        let got = lines.lock().unwrap();
        assert_eq!(
            *got,
            [
                "virtkit: build: [a] peak guest memory",
                "virtkit: build: host memory 1 MiB",
            ],
        );
    }

    /// A routed reporter whose lines go nowhere, for the heartbeat tests.
    fn routed() -> Arc<Progress> {
        Progress::routed(Arc::new(|_: &str| {}))
    }

    /// Stop the ticker after initialisation so it cannot consume a beat while tests
    /// drive `due_beats` at exact offsets.
    fn untimed(p: &Arc<Progress>, exports: usize) {
        p.init(two_stages(), exports);
        p.stop_ticker();
    }

    /// Pin every tracked phase's start (and last beat) to `t0`, so `due_beats` can be driven
    /// with exact offsets from it.
    fn backdate(p: &Progress, t0: Instant) {
        for ph in p.phases.lock().unwrap().values_mut() {
            (ph.since, ph.last) = (t0, t0);
        }
    }

    #[test]
    fn a_restore_beats_every_interval_with_its_pull_progress() {
        let p = routed();
        untimed(&p, 1);
        p.restore_start(1, "build");
        // The executor's pull starts after the phase does (which resets the meter).
        let meter = p.stage_meter(1);
        meter.start(2 << 30);
        meter.add(512 << 20);
        let t0 = Instant::now();
        backdate(&p, t0);
        assert!(
            p.due_beats(t0 + Duration::from_secs(9), HEARTBEAT)
                .is_empty()
        );
        assert_eq!(
            p.due_beats(t0 + HEARTBEAT, HEARTBEAT),
            ["#2 restoring stage build from the cache… 10s (512 MiB of 2.0 GiB)"]
        );
        // Not again until another full interval has gone by.
        assert!(
            p.due_beats(t0 + Duration::from_secs(15), HEARTBEAT)
                .is_empty()
        );
        assert_eq!(
            p.due_beats(t0 + Duration::from_secs(20), HEARTBEAT),
            ["#2 restoring stage build from the cache… 20s (512 MiB of 2.0 GiB)"]
        );
        p.restore_done(1);
        assert!(
            p.due_beats(t0 + Duration::from_secs(60), HEARTBEAT)
                .is_empty()
        );
    }

    #[test]
    fn a_phase_with_nothing_measured_reports_its_elapsed_only() {
        let p = routed();
        untimed(&p, 1);
        p.wait_lock_start(1, "build", "runner-7 job 42");
        p.wait_mem_start(0, "base", 512);
        p.restore_start(0, "base"); // a meter that never started
        let t0 = Instant::now();
        backdate(&p, t0);
        // In `#N` order: stage 0's FROM is #1, stage 1's #2.
        assert_eq!(
            p.due_beats(t0 + Duration::from_secs(30), HEARTBEAT),
            [
                "#1 restoring stage base from the cache… 30s",
                "#1 stage base waiting for host memory… 30s",
                "#2 waiting for runner-7 job 42's build of stage build… 30s",
            ]
        );
    }

    #[test]
    fn a_running_step_beats_until_done_and_then_as_caching() {
        let p = routed();
        untimed(&p, 1);
        p.step_start(1, 0);
        let t0 = Instant::now();
        backdate(&p, t0);
        assert_eq!(
            p.due_beats(t0 + Duration::from_secs(130), HEARTBEAT),
            ["#3 RUN cargo fetch still running, 2m10s"]
        );
        // The command is done: what is left is the snapshot, timed from here.
        p.step_committing(1, 0);
        let t1 = Instant::now();
        backdate(&p, t1);
        assert_eq!(
            p.due_beats(t1 + HEARTBEAT, HEARTBEAT),
            ["#3 caching the step's snapshot… 10s"]
        );
        p.step_done(1, 0, Outcome::Ran);
        assert!(
            p.due_beats(t1 + Duration::from_secs(60), HEARTBEAT)
                .is_empty()
        );
    }

    #[test]
    fn output_from_a_running_step_holds_its_heartbeat_off() {
        let p = routed();
        untimed(&p, 1);
        p.step_start(1, 0);
        let Some(t0) = Instant::now().checked_sub(HEARTBEAT) else {
            return; // a clock too young to date a phase back
        };
        backdate(&p, t0);
        p.emit(1, 1, b"Compiling foo\n");
        let now = Instant::now();
        assert!(p.due_beats(now, HEARTBEAT).is_empty());
        assert_eq!(
            p.due_beats(now + HEARTBEAT, HEARTBEAT).len(),
            1,
            "a full interval after the output, it beats again"
        );
    }

    #[test]
    fn export_and_finishing_beat_and_finish_stops_the_ticker() {
        let p = routed();
        p.init(two_stages(), 1);
        assert!(p.ticker.lock().unwrap().is_some(), "init starts the ticker");
        // Stopped while `due_beats` is driven by hand, as in `untimed`.
        p.stop_ticker();
        p.stage_finishing_start(1, "build");
        p.export_start(0);
        let t0 = Instant::now();
        backdate(&p, t0);
        assert_eq!(
            p.due_beats(t0 + HEARTBEAT, HEARTBEAT),
            [
                "#2 finishing stage build… 10s",
                "#5 exporting to image… 10s"
            ]
        );
        p.start_ticker();
        assert!(p.ticker.lock().unwrap().is_some());
        p.finish(false);
        assert!(
            p.ticker.lock().unwrap().is_none(),
            "finish stops the ticker"
        );
        assert!(p.phases.lock().unwrap().is_empty());
    }

    #[test]
    fn only_plain_and_routed_track_phases() {
        for p in [
            Arc::new(Progress::new_backend(
                Backend::Tty(Box::new(Tty::new())),
                false,
            )),
            Progress::disabled(),
        ] {
            p.init(two_stages(), 1);
            p.restore_start(1, "build");
            p.step_start(1, 0);
            assert!(p.phases.lock().unwrap().is_empty());
            assert!(p.ticker.lock().unwrap().is_none());
        }
    }

    /// The thread itself: with a short interval it prints through the routed sink, and the
    /// reporter's drop ends it.
    #[test]
    fn the_ticker_prints_due_beats_through_the_sink() {
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = {
            let lines = Arc::clone(&lines);
            Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string()))
                as Arc<dyn Fn(&str) + Send + Sync>
        };
        let p = Progress::routed(sink);
        p.init(two_stages(), 1);
        p.restore_start(1, "build");
        let Some(due) = Instant::now().checked_sub(HEARTBEAT) else {
            return; // a clock too young to date a phase back
        };
        backdate(&p, due);
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline
            && !lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("#2 restoring"))
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            lines
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.starts_with("#2 restoring")),
            "no heartbeat: {:?}",
            lines.lock().unwrap()
        );
        drop(p);
    }
}
