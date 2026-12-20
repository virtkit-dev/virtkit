//! What work cost the host: the CPU time, peak memory and disk traffic it consumed, for the
//! line each phase reports when it ends.
//!
//! Each phase is measured the way its own processes allow:
//!
//! - a **job's** microVM ([`tree`]) is a live process tree — the VMM, the service VMs, the
//!   switch, the forwards, all tied children of the job supervisor — read
//!   from `/proc` while it runs. The supervisor is detached and no `run` stage waits for
//!   it, so there is no `rusage` to collect; by the time it is reaped (cleanup) the job
//!   trace is already closed.
//! - a **build**, and a **`vk run`** ([`Meter`]), are the opposite: their guests are this
//!   process's own children, and every one is gone before the phase ends. Their CPU and disk
//!   therefore come from `getrusage`, which has already added the reaped children up — but
//!   how much memory several guests held *together* exists only while they are alive, so a
//!   sampler tracks it as the phase runs.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The host resources some work used.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// User + system CPU time, guest execution included: KVM accounts the time a vCPU
    /// thread spends running the guest into the VMM process's user time.
    pub cpu: Duration,
    /// The most resident memory the work held at one time, in bytes. A high-water mark, not
    /// the memory left at the end: a guest hands freed RAM straight back to the host (free
    /// page reporting), so the live figure says little about the demand it passed through.
    /// How closely the mark is known depends on how it was taken — see [`tree`] and
    /// [`Meter::read`].
    pub peak_rss: u64,
    /// The most any one process in the work was seen to hold — the per-guest figure next to
    /// the whole-phase `peak_rss`, so a build says whether to raise the memory each stage
    /// guest gets or to run fewer at once, and a compose run how much its heaviest single
    /// service held. Over every process in the tree, the driver and its helpers included, so a
    /// fleet of small services can be topped by something that is not a guest at all. A
    /// maximum over measurements rather than any single process's own peak: one that peaked
    /// while a larger sibling was resident never shows. `None` where nothing tracked it.
    pub largest_rss: Option<u64>,
    /// `(read, written)` against the block layer, not bytes the programs asked for: a guest
    /// re-reading what its own page cache already holds costs nothing here, and work a tmpfs
    /// absorbs is absent for the same reason — those pages never reach a disk. The write half
    /// is charged a step earlier than the read: the kernel counts a write when its pages are
    /// dirtied rather than when they go out, so a file deleted before writeback still counts.
    /// Near enough for sizing a host's storage, which is what it is for.
    ///
    /// `None` where the kernel accounts no block I/O at all (`CONFIG_TASK_IO_ACCOUNTING`,
    /// which [`io_accounted`] answers for). Not the same as a phase that moved none, and not
    /// to be recorded as if it were: one is a fact about the job, the other about the host.
    pub disk: Option<(u64, u64)>,
    /// `(sent, received)` between the guests and the outside, payload only, as counted by
    /// the userspace switch that forwards it — the only thing in a position to: the traffic
    /// never touches a host interface, and no `/proc` counter has it. Guest-to-guest traffic
    /// is switched at layer 2 and never proxied, so it is not in here.
    ///
    /// `None` where no switch reported, which a `net.mode = "tap"` phase is: its traffic is
    /// real and uncounted, and calling that zero would be a lie about a job that pulled
    /// gigabytes.
    pub network: Option<(u64, u64)>,
    /// `(the high-water mark, the capacity)` of the guest's writable layer, in bytes — the
    /// tmpfs a job's writes land on where its checkout is built on an in-guest overlay
    /// (`[executor] checkout_overlay`). The pair reads as "how close the build tree came to the
    /// wall": the capacity is `[executor] checkout_overlay_size` (default 80% of the VM
    /// memory, or an explicit size), so a job can fail with `ENOSPC` at a peak well under the
    /// ceiling beside it while `disk` says it wrote nothing at all — those pages are RAM, and
    /// no host counter is in a position to see them.
    ///
    /// `None` where there was no such layer to ask about: every phase but a job on an overlaid
    /// checkout, and a guest whose agent is too old to answer.
    pub overlay: Option<(u64, u64)>,
}

impl Usage {
    /// Fold in what the switch forwarded, `(sent, received)` as its byte log reads
    /// (`egress_report::read_net_bytes`). Separate from the rest because the egress is
    /// measured by another process entirely: neither `getrusage` nor `/proc` can say what it
    /// carried, only the switch that carried it.
    pub fn with_network(self, network: Option<(u64, u64)>) -> Usage {
        Usage { network, ..self }
    }

    /// Fold in the guest's writable-layer mark, for the same reason [`Usage::with_network`]
    /// is separate: it is measured inside the VM, by the only thing that can see a tmpfs.
    /// The caller that knows how to ask hands it over.
    pub fn with_overlay(self, overlay: Option<(u64, u64)>) -> Usage {
        Usage { overlay, ..self }
    }

    /// The trace line for `phase` (`job`, `build`, `run`):
    /// `virtkit: build resource usage: cpu 2m14s, peak memory 1.6 GiB (largest process 900 MiB)`.
    pub fn summary(&self, phase: &str) -> String {
        let total = fmt_bytes(self.peak_rss);
        // The largest process is worth a clause only where it says something the total does
        // not: one guest holding everything reads the same either way.
        let largest = match self.largest_rss.map(fmt_bytes) {
            Some(one) if one != total => format!(" (largest process {one})"),
            _ => String::new(),
        };
        // Beside the memory rather than the disk: the layer is guest RAM, so what it says is
        // how much of the peak above went to the build tree rather than to processes — and,
        // against its capacity, whether the job had any room left.
        let overlay = match self.overlay {
            Some((used, cap)) => {
                format!(", overlay {} of {}", fmt_bytes(used), fmt_bytes(cap))
            }
            None => String::new(),
        };
        // A measured zero is printed — it says this phase touched no disk, which is a fact
        // about the phase. What is left out is the figure nobody could take.
        let disk = match self.disk {
            Some((read, written)) => {
                format!(", read {}, written {}", fmt_bytes(read), fmt_bytes(written))
            }
            None => String::new(),
        };
        // Same rule as the disk clause: a switch that carried nothing says so, and a phase
        // with no switch to ask says nothing.
        let net = match self.network {
            Some((sent, received)) => format!(
                ", sent {}, received {}",
                fmt_bytes(sent),
                fmt_bytes(received)
            ),
            None => String::new(),
        };
        format!(
            "virtkit: {phase} resource usage: cpu {}, peak memory \
             {total}{largest}{overlay}{disk}{net}",
            fmt_cpu(self.cpu),
        )
    }
}

/// How often the sampler adds up what a phase is holding. Two orders of magnitude under the
/// seconds a guest takes to fault its memory in, so it lands on the plateau rather than
/// between two of them.
const SAMPLE: Duration = Duration::from_millis(100);

/// Meters ever started in this process (high half) and running right now (low half). Both of
/// a meter's sources are process-wide — `getrusage` counts every child this process reaped,
/// and the sampler walks everything under its pid — so two phases running at once cannot be
/// told apart, and the manager does run two on-demand service builds at once. A meter that
/// shared the process with another reports nothing rather than charging it for the other's
/// guests. Packed into one word so a single `fetch_add` claims a place in the sequence and
/// reads how many were already running: taken apart, two meters starting at once could each
/// find the other's half unwritten and both believe they were alone.
static METERS: AtomicU64 = AtomicU64::new(0);
const ONE_STARTED: u64 = 1 << 32;
const RUNNING_MASK: u64 = u32::MAX as u64;

/// Measures a phase this process runs in guests of its own — a build's stage guests, a
/// `vk run`'s VM and its compose siblings. Started before the phase, read after it.
pub struct Meter {
    cpu_before: Duration,
    disk_before: (u64, u64),
    /// This meter's place in the process's sequence of meters, and whether any other was
    /// already running when it began — together they say whether it had the process to
    /// itself for its whole life (see [`Meter::read`]).
    seq: u64,
    alone_at_start: bool,
    /// The largest total the sampler has seen this process's tree hold.
    peak: Arc<AtomicU64>,
    /// The largest any one process in it reached, from the same samples.
    largest: Arc<AtomicU64>,
    /// Raised when the phase ends. A condvar rather than a flag the sampler polls: teardown
    /// runs on the thread that ran the phase — a tokio worker, for a `vk run` — and must not
    /// block there for whatever is left of a backoff.
    stop: Arc<(Mutex<bool>, Condvar)>,
    sampler: Option<std::thread::JoinHandle<()>>,
}

/// The stop flag, taken past a poisoning: a panic while it was held says only that some
/// thread died, and the flag it guards is a plain bool that is never left half-written.
fn stop_flag(stop: &(Mutex<bool>, Condvar)) -> std::sync::MutexGuard<'_, bool> {
    stop.0.lock().unwrap_or_else(|e| e.into_inner())
}

impl Meter {
    pub fn start() -> Meter {
        let root = std::process::id() as i32;
        let claimed = METERS.fetch_add(ONE_STARTED | 1, Ordering::Relaxed);
        let seq = (claimed >> 32) + 1;
        let alone_at_start = claimed & RUNNING_MASK == 0;
        // Whatever already runs under this process came from before this phase — a service VM
        // the manager booted, say. Recorded now and left out of every sample, so the phase is
        // charged for its own guests alone.
        let mut before: HashSet<i32> = descendants(root, &HashSet::new()).into_iter().collect();
        before.remove(&root);

        let peak = Arc::new(AtomicU64::new(0));
        let largest = Arc::new(AtomicU64::new(0));
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        // Named and fallibly spawned: a host too short on threads to take one must not lose
        // the build over a figure it only reports. Without the sampler the phase keeps no
        // memory marks, and `read` reports nothing at all.
        let sampler = std::thread::Builder::new()
            .name("vk-usage-sampler".into())
            .spawn({
                let (peak, largest, stop) =
                    (Arc::clone(&peak), Arc::clone(&largest), Arc::clone(&stop));
                move || {
                    while !*stop_flag(&stop) {
                        let swept = Instant::now();
                        let (held, biggest) = sweep(root, &before);
                        // Total first, largest second and released — `read` takes them the
                        // other way round, so a largest it picks up is never newer than the
                        // total it already holds. Publishing them in the same order a reader
                        // consumes them would let a growing tree hand back a largest process
                        // bigger than the whole phase.
                        peak.fetch_max(held, Ordering::Relaxed);
                        largest.fetch_max(biggest, Ordering::Release);
                        // Back off from an expensive sweep so the measurement never costs more
                        // than ~2% of a core: reading the tree from the kernel's child lists is
                        // orders of magnitude cheaper than the ppid-scan fallback, which walks
                        // all of `/proc`. Waited on the stop condvar, so the end of the phase
                        // cuts the backoff short.
                        let backoff = SAMPLE.max(swept.elapsed() * 50);
                        // Whether it woke on the signal or the timeout makes no difference:
                        // the loop reads the flag again either way, so the wait's own result
                        // (a poisoning included) has nothing left to say.
                        let _ = stop
                            .1
                            .wait_timeout_while(stop_flag(&stop), backoff, |s| !*s);
                    }
                }
            })
            .ok();
        Meter {
            cpu_before: rusage_cpu(),
            disk_before: rusage_disk(),
            seq,
            alone_at_start,
            peak,
            largest,
            stop,
            sampler,
        }
    }

    /// The usage since [`Meter::start`], or `None` for a phase whose figures cannot be
    /// attributed to it: one that shared the process with another meter, one whose sampler
    /// never started, and one the sampler never got to sweep at all.
    ///
    /// `cpu` is the whole delta, the driver's own work (assembling an image, pushing to the
    /// cache) counted alongside the guests'. Unlike the memory samples it has no counterpart
    /// to the `before` set, since `getrusage` reports one running total rather than a tree:
    /// it also absorbs whatever unrelated work this process did in the window, and the whole
    /// lifetime of any process that predated the phase and was reaped inside it — a service
    /// VM torn down during an on-demand service build charges its entire run to that build.
    ///
    /// The memory marks are the sampler's, not `getrusage`'s: `ru_maxrss` would be exact but
    /// covers this process's whole life, so a build inside a supervisor already running
    /// service VMs would report their peak as its own, and it tracks only the largest single
    /// child — never what several guests held together.
    pub fn read(&self) -> Option<Usage> {
        // Alone for the whole phase, not merely at its start: a meter that began and ended
        // inside this one's window would leave the counter back where it was.
        let alone = self.alone_at_start && METERS.load(Ordering::Relaxed) >> 32 == self.seq;
        // Largest before the total, against the order the sampler publishes them in: `read`
        // can run while it still sweeps, and taking them the same way round would let a
        // growing tree yield a largest process bigger than the phase that held it.
        let largest = self.largest.load(Ordering::Acquire);
        let peak = self.peak.load(Ordering::Relaxed);
        // A sweep always covers at least this process, so a zero largest means none ever
        // landed — a phase shorter than the sampler took to start. Omitted rather than
        // reported as having held no memory. Gated on the mark read first: a largest above
        // zero already implies a total at least as big, where a nonzero total says nothing
        // about a largest read before it.
        (alone && self.sampler.is_some() && largest > 0).then(|| {
            let (read, written) = rusage_disk();
            Usage {
                cpu: rusage_cpu().saturating_sub(self.cpu_before),
                // Not this process's to measure: the switch counts the egress, and the caller
                // that knows where it publishes folds it in with [`Usage::with_network`].
                network: None,
                // A build or a `vk run` has no overlaid checkout to fill, so there is no layer
                // here to have a mark; a job's is folded in by the executor that asks its guest.
                overlay: None,
                peak_rss: peak,
                largest_rss: Some(largest),
                disk: io_accounted().then(|| {
                    (
                        read.saturating_sub(self.disk_before.0),
                        written.saturating_sub(self.disk_before.1),
                    )
                }),
            }
        })
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        *stop_flag(&self.stop) = true;
        self.stop.1.notify_all();
        METERS.fetch_sub(1, Ordering::Relaxed);
        if let Some(sampler) = self.sampler.take() {
            // A panicked sampler leaves the marks at their last good value, which is all
            // `read` needs; there is nothing to do about it here but let the phase end.
            let _ = sampler.join();
        }
    }
}

/// One pass over the tree under `root`: `(what it holds altogether, the most any one process
/// in it holds)`. Both from the same reads, so the total always covers the process that set
/// the second figure — the two marks a [`Meter`] keeps are each a maximum over these, and so
/// can come from different passes, but neither can ever exceed a total this one measured.
///
/// Resident size, where [`tree`] takes the kernel's own `VmHWM` high-water mark. A sampler
/// wants what the tree holds *right now*: the maximum over passes is then the high-water mark
/// of the total, which per-process marks summed could never give — they never coincided.
fn sweep(root: i32, skip: &HashSet<i32>) -> (u64, u64) {
    let mut held = 0;
    let mut biggest = 0;
    for rss in descendants(root, skip)
        .into_iter()
        .filter_map(|pid| Some(mem(pid)?.0))
    {
        held += rss;
        biggest = biggest.max(rss);
    }
    (held, biggest)
}

/// This process's CPU time plus that of every child it has reaped.
fn rusage_cpu() -> Duration {
    [libc::RUSAGE_SELF, libc::RUSAGE_CHILDREN]
        .into_iter()
        .filter_map(rusage)
        .map(|ru| timeval(ru.ru_utime) + timeval(ru.ru_stime))
        .sum()
}

/// The same for the disk: `(read, written)` in bytes, this process and every child it has
/// reaped. The kernel counts these in 512-byte blocks, from the same accounting
/// `/proc/<pid>/io` reports — so a phase whose guests are already gone still has its I/O,
/// exactly as it still has their CPU.
fn rusage_disk() -> (u64, u64) {
    [libc::RUSAGE_SELF, libc::RUSAGE_CHILDREN]
        .into_iter()
        .filter_map(rusage)
        .fold((0, 0), |(read, written), ru| {
            // Saturating for the same reason the counters are read at all: nothing here is
            // worth a panic in a release build or a wrapped figure in a debug one.
            let bytes = |blocks: libc::c_long| (blocks.max(0) as u64).saturating_mul(512);
            (
                read.saturating_add(bytes(ru.ru_inblock)),
                written.saturating_add(bytes(ru.ru_oublock)),
            )
        })
}

fn rusage(who: libc::c_int) -> Option<libc::rusage> {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage fills the whole struct through the pointer, and only on success.
    unsafe { (libc::getrusage(who, ru.as_mut_ptr()) == 0).then(|| ru.assume_init()) }
}

fn timeval(t: libc::timeval) -> Duration {
    Duration::new(t.tv_sec.max(0) as u64, t.tv_usec.max(0) as u32 * 1000)
}

/// The usage of `root` and every process descending from it, summed — including their peak
/// memory, so two that never peaked together read as an upper bound on what the tree held at
/// once. Unlike a build, a job's VM cannot be sampled: the reader is a short-lived stage in
/// another process. `None` when `root` is gone: a job whose supervisor already died reports
/// nothing rather than a partial figure.
pub fn tree(root: i32) -> Option<Usage> {
    let pids = descendants(root, &HashSet::new());
    if pids.is_empty() {
        return None;
    }
    let hz = clock_ticks();
    let mut usage = Usage {
        // Asked once for the tree, not per process: whether the kernel accounts block I/O is
        // a property of the host, and a process that exits mid-walk must not read as the
        // host having stopped accounting.
        disk: io_accounted().then_some((0, 0)),
        ..Usage::default()
    };
    for pid in pids {
        if let Some((_, ticks)) = stat(pid) {
            usage.cpu += ticks_to_duration(ticks, hz);
        }
        usage.peak_rss += mem(pid).map_or(0, |(_, peak)| peak);
        if let Some((read, written)) = usage.disk.as_mut() {
            // A process gone since the walk began contributes nothing rather than unmeasuring
            // the whole tree: the kernel accounts I/O, this one is simply over.
            let (r, w) = disk(pid).unwrap_or((0, 0));
            *read += r;
            *written += w;
        }
    }
    Some(usage)
}

/// `root` and every process descending from it, each child after its parent. A pid in `skip` is
/// left out along with everything under it — nothing descends through a process the caller
/// has disowned, which is how a [`Meter`] ignores what was already running. Empty when
/// `root` itself is gone.
fn descendants(root: i32, skip: &HashSet<i32>) -> Vec<i32> {
    if skip.contains(&root) || stat(root).is_none() {
        return Vec::new();
    }
    descendants_in(root, skip, &Links::read())
}

/// Every process descending from `root`, `root` itself left out, each after its parent.
/// Empty when `root` is gone.
pub fn descendants_of(root: i32) -> Vec<i32> {
    descendants(root, &HashSet::new())
        .into_iter()
        .skip(1)
        .collect()
}

/// How the walk from a process to its children goes: the kernel's own child lists, or —
/// without them — the parent → children links of every process on the host, derived once
/// from their ppids and shared by every walk made over one reading.
pub struct Links(Option<HashMap<i32, Vec<i32>>>);

impl Links {
    pub fn read() -> Links {
        Links((!kernel_lists_children()).then(ppid_links))
    }
}

/// [`descendants`] over `links`, for a `root` known to exist.
fn descendants_in(root: i32, skip: &HashSet<i32>, links: &Links) -> Vec<i32> {
    let scanned = &links.0;
    let mut out = vec![root];
    let mut next = 0;
    while next < out.len() {
        let pid = out[next];
        next += 1;
        let children = match &scanned {
            Some(links) => links.get(&pid).cloned().unwrap_or_default(),
            None => kernel_children(pid),
        };
        for child in children {
            // `out.contains` keeps a pid the kernel reports twice — or a link that a mid-walk
            // pid reuse turned into a cycle — from being visited again.
            if !skip.contains(&child) && !out.contains(&child) {
                out.push(child);
            }
        }
    }
    out
}

/// One process's direct children, from the kernel's own lists. A child is recorded under the
/// thread that forked it, so this reads one small file per thread — a handful of reads against
/// the whole-of-`/proc` scan [`ppid_links`] needs to derive the same links, which is what makes
/// sampling a running build affordable.
fn kernel_children(pid: i32) -> Vec<i32> {
    let Ok(threads) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new(); // the process exited mid-walk
    };
    threads
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("children")).ok())
        .flat_map(|list| {
            list.split_whitespace()
                .filter_map(|child| child.parse().ok())
                .collect::<Vec<i32>>()
        })
        .collect()
}

/// Whether this kernel publishes per-thread child lists (`CONFIG_PROC_CHILDREN`). Probed
/// once: the answer cannot change while we run, and the fallback costs a scan of every
/// process on the host.
pub fn kernel_lists_children() -> bool {
    static PRESENT: OnceLock<bool> = OnceLock::new();
    *PRESENT.get_or_init(|| {
        std::fs::read_dir("/proc/self/task").is_ok_and(|mut threads| {
            threads.any(|entry| entry.is_ok_and(|t| t.path().join("children").exists()))
        })
    })
}

/// Parent → children over every process on the host, from their `stat` ppid. The stand-in
/// for [`kernel_children`] on a kernel that publishes no child lists.
fn ppid_links() -> HashMap<i32, Vec<i32>> {
    let mut links: HashMap<i32, Vec<i32>> = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return links;
    };
    for pid in entries.flatten().filter_map(|e| {
        e.file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
    }) {
        // A process exiting mid-scan just drops out: it is no longer part of anything held.
        if let Some((ppid, _)) = stat(pid) {
            links.entry(ppid).or_default().push(pid);
        }
    }
    links
}

/// The parent of `pid`, `None` once it is gone.
pub fn parent_of(pid: i32) -> Option<i32> {
    stat(pid).map(|(ppid, _)| ppid)
}

/// `(ppid, CPU ticks)` for `pid`. Fields are counted from the last `)`: before it sits the
/// comm field, a process name that may hold spaces and parentheses — the ppid scan reads
/// every process on the host, and vk's own VMM name comes from a `--vm-name` template — so
/// splitting from the front would misalign everything after it.
fn stat(pid: i32) -> Option<(i32, u64)> {
    parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn parse_stat(line: &str) -> Option<(i32, u64)> {
    let fields: Vec<&str> = line
        .get(line.rfind(')')? + 1..)?
        .split_whitespace()
        .collect();
    // The first field after comm is state (3), so field N is at index N - 3: ppid is 4,
    // utime 14, stime 15, cutime 16, cstime 17.
    let ppid = fields.get(1)?.parse().ok()?;
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    // cutime/cstime hold the time of children this process has already reaped — the only
    // record left of a helper that came and went before the tree was read, such as the build
    // microVMs of a service the supervisor had to build itself. A live descendant has not
    // been waited for, so it is in nobody's cutime and cannot be counted twice. Defaulted
    // rather than `?` so a line that stops before these two still yields the ppid and the
    // process's own time.
    let reaped = |i: usize| -> u64 { fields.get(i).and_then(|f| f.parse().ok()).unwrap_or(0) };
    Some((ppid, utime + stime + reaped(13) + reaped(14)))
}

/// How long `pid` has been alive, from its `starttime` in `/proc/<pid>/stat` against
/// `/proc/uptime`. Both are boot-relative, so no wall-clock jump can skew the answer.
/// `None` for a pid that is already gone, one procfs times against a boot it predates,
/// or a procfs that does not answer.
pub fn proc_age(pid: i32) -> Option<Duration> {
    let started = proc_starttime(pid)?;
    let uptime: f64 = std::fs::read_to_string("/proc/uptime")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    // clock_ticks never yields zero, and starttime is unsigned, so the only way this goes
    // negative is a process older than the boot it is measured against — which
    // try_from_secs_f64 rejects, leaving no age rather than a wrapped one.
    Duration::try_from_secs_f64(uptime - started as f64 / clock_ticks() as f64).ok()
}

/// Start time in clock ticks since boot; paired with `pid`, distinguishes reused pids.
/// Returns `None` for a process that is gone or has exited, including one awaiting reap.
pub fn proc_starttime(pid: i32) -> Option<u64> {
    parse_starttime(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// Like [`proc_starttime`], but distinguish exit (`Ok(None)`) from an unreadable or
/// malformed procfs entry (`Err`), which gives no evidence of exit.
pub fn proc_start(pid: i32) -> std::io::Result<Option<u64>> {
    let line = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(line) => line,
        Err(e) if proc_gone(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    if exited_state(&line) {
        return Ok(None);
    }
    parse_starttime(&line).map(Some).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("no start time in /proc/{pid}/stat"),
        )
    })
}

/// In the same pid namespace, a missing procfs entry, zombie or dead state, or changed
/// start ticks confirm exit. Other read errors and inconclusive stat data do not.
pub fn proc_exited(pid: i32, started: u64) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(e) => proc_gone(&e),
        Ok(line) => {
            exited_state(&line) || parse_starttime(&line).is_some_and(|ticks| ticks != started)
        }
    }
}

/// Whether reading a process's procfs entry failed because there is no such process: no
/// entry (`ENOENT`), or one whose task went away once opened (`ESRCH`).
fn proc_gone(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// Whether a `/proc/<pid>/stat` line is a zombie's or a dead process's (state `Z` or `X`).
fn exited_state(line: &str) -> bool {
    let state = line
        .rfind(')')
        .and_then(|end| line.get(end + 1..))
        .and_then(|rest| rest.split_whitespace().next());
    matches!(state, Some("Z" | "X"))
}

/// `starttime` — the clock ticks since boot at which the process started. Indexed from the
/// last `)` for the same reason [`parse_stat`] is: the comm in between is free to contain
/// spaces and parentheses. `None` for a zombie or dead process (state `Z` or `X`): it has
/// exited, whatever its entry still says.
fn parse_starttime(line: &str) -> Option<u64> {
    let mut fields = line.get(line.rfind(')')? + 1..)?.split_whitespace();
    if matches!(fields.next()?, "Z" | "X") {
        return None;
    }
    fields
        .nth(18)? // starttime is field 22, i.e. the 19th after the state
        .parse()
        .ok()
}

/// `(resident, peak resident)` for `pid` in bytes — what it holds now and its high-water
/// mark. `None` for a process that reports neither (it has gone, or has no memory of its
/// own); a process reporting only one of the two still counts for that one.
fn mem(pid: i32) -> Option<(u64, u64)> {
    parse_mem(&std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
}

fn parse_mem(status: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        status.lines().find_map(|l| {
            let kb: u64 = l
                .strip_prefix(name)?
                .split_whitespace()
                .next()?
                .parse()
                .ok()?;
            Some(kb * 1024)
        })
    };
    let (rss, peak) = (field("VmRSS:"), field("VmHWM:"));
    // Looked up independently, so a status missing one field does not zero the other.
    (rss.is_some() || peak.is_some()).then(|| (rss.unwrap_or(0), peak.unwrap_or(0)))
}

/// Whether this kernel accounts the block I/O a process causes
/// (`CONFIG_TASK_IO_ACCOUNTING`). Without it `/proc/<pid>/io` is not published and
/// `getrusage`'s block counters stay at zero, so a phase's disk figures were never
/// measurable — which is a different thing from a phase that touched no disk. Probed once:
/// a kernel does not grow the option while we run.
pub fn io_accounted() -> bool {
    static ACCOUNTED: OnceLock<bool> = OnceLock::new();
    *ACCOUNTED.get_or_init(|| std::path::Path::new("/proc/self/io").exists())
}

/// `(read, written)` for `pid` in bytes, the [`Usage`] fields of the same names: a read
/// served from the page cache is not here, while a write is counted as it is dirtied.
/// Children `pid` has reaped are in the figure, exactly as they are in its `cutime` — a live
/// descendant has not been waited for, so summing one of these per process counts nothing
/// twice. `None` for a process that reports none — it has gone, the kernel was built without
/// task I/O accounting, or the file is not ours to read (a process that dropped its
/// dumpable flag denies it even to its own owner).
fn disk(pid: i32) -> Option<(u64, u64)> {
    parse_disk(&std::fs::read_to_string(format!("/proc/{pid}/io")).ok()?)
}

fn parse_disk(io: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        io.lines()
            .find_map(|l| l.strip_prefix(name)?.trim().parse::<u64>().ok())
    };
    Some((field("read_bytes:")?, field("write_bytes:")?))
}

/// The kernel's CPU-time unit — `stat` counts in these. Falls back to the near-universal
/// 100 Hz if the sysconf query fails, so a usage line is still roughly right.
fn clock_ticks() -> u64 {
    // SAFETY: sysconf reads a constant of the running libc; it takes no pointer and cannot
    // fail other than by returning -1, which the guard below turns into the fallback.
    match unsafe { libc::sysconf(libc::_SC_CLK_TCK) } {
        hz if hz > 0 => hz as u64,
        _ => 100,
    }
}

/// Clock ticks as a `Duration`. Whole seconds first, so scaling the remainder to nanoseconds
/// cannot overflow whatever the tick count. `hz` comes from [`clock_ticks`], which never
/// yields zero.
fn ticks_to_duration(ticks: u64, hz: u64) -> Duration {
    debug_assert!(hz > 0, "a zero tick rate would divide by zero");
    Duration::new(ticks / hz, ((ticks % hz) * 1_000_000_000 / hz) as u32)
}

/// CPU time at job scale: `12.3s` under a minute, then `2m14s`, then `1h04m`.
pub fn fmt_cpu(d: Duration) -> String {
    // Rounded, not truncated: branching on 59 while the sub-minute arm prints the rounded
    // 60.0 would render 59.97s as "60.0s" instead of "1m00s".
    let secs = d.as_secs_f64().round() as u64;
    if secs < 60 {
        format!("{:.1}s", d.as_secs_f64())
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// A sizing figure — `1.6 GiB`, `842 MiB`, `300 KiB`. Memory never reaches the smaller units,
/// but disk traffic does: a job that fetched a few hundred kilobytes moved something, and
/// rounding it to `0 MiB` would report it as having moved nothing.
pub fn fmt_bytes(bytes: u64) -> String {
    let (mib, kib) = (bytes as f64 / (1024.0 * 1024.0), bytes as f64 / 1024.0);
    // Rounded at each boundary rather than truncated, for the same reason as fmt_cpu:
    // branching on the untruncated value while printing the rounded one renders 1023.7 MiB as
    // "1024 MiB" and 1048575 bytes as "1024 KiB". Each arm also branches on the figure it
    // prints and not on a coarser one — `round` breaks a tie upwards where `{:.0}` breaks it to
    // even, so choosing the MiB arm by the MiB value renders exactly 512 KiB as "0 MiB".
    match bytes {
        _ if mib.round() >= 1024.0 => format!("{:.1} GiB", mib / 1024.0),
        _ if kib.round() >= 1024.0 => format!("{mib:.0} MiB"),
        1024.. => format!("{kib:.0} KiB"),
        _ => format!("{bytes} B"),
    }
}

/// Format bytes with a single unit letter and no space (`10.5G`, `780M`, `64K`, `512B`),
/// compact enough for a memory column such as `1.2G/8G`. Round at unit boundaries as
/// [`fmt_bytes`] does, so 1023.7 MiB reads `1.0G`.
pub fn fmt_compact(bytes: u64) -> String {
    let (gib, mib, kib) = (
        bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        bytes as f64 / (1024.0 * 1024.0),
        bytes as f64 / 1024.0,
    );
    match bytes {
        _ if mib.round() >= 1024.0 => format!("{gib:.1}G"),
        _ if kib.round() >= 1024.0 => format!("{mib:.0}M"),
        1024.. => format!("{kib:.0}K"),
        _ => format!("{bytes}B"),
    }
}

/// What everything under `dir` takes on disk, in bytes: allocated blocks rather than lengths,
/// so a sparse qcow2 overlay counts for what its guest wrote and not for the disk it describes.
/// Symlinks are not followed, nor mount points crossed: what is mounted inside the dir is
/// another filesystem's space. A file linked in several places counts once. `None` when `dir`
/// cannot be read; anything under it that goes away or cannot be read during the walk counts
/// as nothing.
pub fn allocated_bytes(dir: &std::path::Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let dev = std::fs::metadata(dir).ok()?.dev();
    let mut total = 0u64;
    let mut linked = std::collections::HashSet::new();
    let mut dirs = vec![std::fs::read_dir(dir).ok()?];
    while let Some(entries) = dirs.pop() {
        for entry in entries.flatten() {
            // `DirEntry::metadata` does not traverse a symlink.
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            // Everything counted is on `dir`'s device, so the inode alone names a file.
            if meta.dev() != dev || (meta.nlink() > 1 && !linked.insert(meta.ino())) {
                continue;
            }
            total = total.saturating_add(meta.blocks().saturating_mul(512));
            if meta.is_dir()
                && let Ok(sub) = std::fs::read_dir(entry.path())
            {
                dirs.push(sub);
            }
        }
    }
    Some(total)
}

/// What removing the tree at `dir` through [`vk_fs::remove_tree_in`] would free, in bytes, by
/// its rule: every directory, `dir` itself included, and every other entry with no link left
/// elsewhere. Symlinks are not followed, nor another device entered — what is mounted inside
/// is neither removed nor counted. `None` when `dir` cannot be read; anything under it that
/// goes away or cannot be read during the walk counts as nothing.
pub fn removable_bytes(dir: &std::path::Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let top = std::fs::metadata(dir).ok()?;
    let dev = top.dev();
    let mut total = top.blocks().saturating_mul(512);
    let mut dirs = vec![std::fs::read_dir(dir).ok()?];
    while let Some(entries) = dirs.pop() {
        for entry in entries.flatten() {
            // `DirEntry::metadata` does not traverse a symlink.
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.dev() != dev {
                continue;
            }
            if meta.is_dir() {
                total = total.saturating_add(meta.blocks().saturating_mul(512));
                if let Ok(sub) = std::fs::read_dir(entry.path()) {
                    dirs.push(sub);
                }
            } else if meta.nlink() <= 1 {
                total = total.saturating_add(meta.blocks().saturating_mul(512));
            }
        }
    }
    Some(total)
}

/// [`allocated_bytes`] for a path that may name a file, or a symlink counted as itself: its
/// own allocated blocks. 0 when `path` cannot be read.
pub fn allocated_bytes_at(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => allocated_bytes(path).unwrap_or(0),
        Ok(m) => m.blocks().saturating_mul(512),
        Err(_) => 0,
    }
}

/// [`removable_bytes`] for a path that may name a file, or a symlink counted as itself: its
/// allocated blocks unless another link keeps them. 0 when `path` cannot be read.
pub fn removable_bytes_at(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => removable_bytes(path).unwrap_or(0),
        Ok(m) if m.nlink() <= 1 => m.blocks().saturating_mul(512),
        Ok(_) | Err(_) => 0,
    }
}

/// The memory a process tree holds *now*, in bytes — `root` and every process descending
/// from it, which for a VM is the guest, its compose service VMs, the switch, the
/// forwards. The live figure [`Usage::peak_rss`] deliberately is not:
/// `vk list` reports what a VM is costing the host at this moment, not the demand it once
/// passed through.
///
/// Only a process's own memory counts: anonymous and shared-memory pages, the latter
/// proportionally (`Pss`) since the tree may share them with itself. File pages are left
/// out: they are page cache the host can reclaim, and a VMM mapping the shared files a guest
/// reads (virtio-fs) would otherwise be charged gigabytes of them. Reading them requires a
/// page-table walk per process.
///
/// Processes that exit during the walk are skipped. Returns `None` when `root` is gone
/// or no process has a readable memory measurement.
pub fn tree_resident(root: i32) -> Option<u64> {
    tree_resident_in(root, &Links::read())
}

/// [`tree_resident`] over process links already read, for several trees measured together.
pub fn tree_resident_in(root: i32, links: &Links) -> Option<u64> {
    stat(root)?;
    let pids = descendants_in(root, &HashSet::new(), links);
    if pids.is_empty() {
        return None;
    }
    // Saturate to avoid wrapping or a debug-build panic if /proc reports an impossible total.
    pids.into_iter()
        .filter_map(resident)
        .reduce(u64::saturating_add)
}

/// One process's own resident memory, in bytes: its anonymous pages and its share of shared
/// memory. `smaps_rollup` where the kernel breaks it down, else `smaps`, else
/// `VmRSS` — which over-counts rather than dropping the process from the tree, the safer
/// way to be wrong about a figure the caller is summing. `None` for a process that is gone.
fn resident(pid: i32) -> Option<u64> {
    std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))
        .ok()
        .and_then(|rollup| parse_rollup(&rollup))
        .or_else(|| {
            std::fs::read(format!("/proc/{pid}/smaps"))
                .ok()
                .and_then(|smaps| parse_smaps(&smaps))
        })
        .or_else(|| mem(pid).map(|(rss, _)| rss))
}

/// A `Name:   123 kB` line's value in bytes, for `name` with its colon.
fn kib_field(line: &str, name: &str) -> Option<u64> {
    let kb: u64 = line
        .strip_prefix(name)?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    kb.checked_mul(1024)
}

/// `Pss_Anon` plus `Pss_Shmem` from `smaps_rollup`; `None` from a kernel that prints
/// an incomplete breakdown.
fn parse_rollup(rollup: &str) -> Option<u64> {
    let (mut anon, mut shmem) = (None, None);
    for l in rollup.lines() {
        anon = anon.or_else(|| kib_field(l, "Pss_Anon:"));
        shmem = shmem.or_else(|| kib_field(l, "Pss_Shmem:"));
    }
    Some(anon?.saturating_add(shmem?))
}

/// Estimate the same total on older kernels. Use Pss for known shared memory
/// mappings and Anonymous elsewhere. The latter counts fork-shared anonymous
/// pages in each process. Mapped filenames may contain arbitrary bytes.
fn parse_smaps(smaps: &[u8]) -> Option<u64> {
    let mut total: Option<u64> = None;
    let mut shmem = false;
    for line in smaps.split(|&byte| byte == b'\n') {
        // A mapping's header: start-end perms offset dev inode [path].
        let mut words = line
            .split(u8::is_ascii_whitespace)
            .filter(|w| !w.is_empty());
        if words
            .next()
            .is_some_and(|word| word.contains(&b'-') && !word.ends_with(b":"))
        {
            let path = words.nth(4).unwrap_or_default();
            shmem = path == b"/dev/zero"
                || path.starts_with(b"/memfd:")
                || path.starts_with(b"/SYSV")
                || path.starts_with(b"/dev/shm/");
            continue;
        }
        let field = if shmem { "Pss:" } else { "Anonymous:" };
        if let Ok(text) = std::str::from_utf8(line)
            && let Some(bytes) = kib_field(text, field)
        {
            total = Some(total.unwrap_or(0).saturating_add(bytes));
        }
    }
    total
}

/// A filesystem's size and what is left of it for an unprivileged writer, in bytes and in
/// inodes. The blocks and inodes ext4 reserves for root count as used: `vk` cannot take them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsSpace {
    pub avail: u64,
    pub total: u64,
    pub files_avail: u64,
    /// 0 on a filesystem with no fixed inode count (btrfs, for one).
    pub files: u64,
}

impl FsSpace {
    pub fn used(&self) -> u64 {
        self.total.saturating_sub(self.avail)
    }
    pub fn files_used(&self) -> u64 {
        self.files.saturating_sub(self.files_avail)
    }
}

/// Which filesystem holds `path`, following a final symlink: the device of the superblock
/// behind the mount `statx(2)` places it on, as `/proc/self/mountinfo` gives it. Not `st_dev`,
/// which btrfs answers per subvolume, so two subvolumes drawing on one pool of space would read
/// as two filesystems; nor `statvfs`'s `f_fsid`, which btrfs also mixes the subvolume into and an
/// older kernel leaves zero for every tmpfs. Every mount of one superblock, a tmpfs bind-mounted
/// twice say, reads as one. Falls back to `st_dev` where the kernel (before 5.8) names no mount
/// or mountinfo does not list it.
pub fn fs_id(path: &std::path::Path) -> Option<u64> {
    const STATX_MNT_ID: u32 = 0x1000;
    let sx = crate::checkout::statx_at(path, 0, STATX_MNT_ID).ok()?;
    let st_dev = libc::makedev(sx.stx_dev_major, sx.stx_dev_minor);
    if sx.stx_mask & STATX_MNT_ID == 0 {
        return Some(st_dev);
    }
    let info = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
    Some(mount_dev(&info, sx.stx_mnt_id).unwrap_or(st_dev))
}

/// The superblock device mountinfo `info` lists for mount `id`: each line opens with the mount
/// ID, its parent's, then `major:minor`.
fn mount_dev(info: &[u8], id: u64) -> Option<u64> {
    let num = |b: &[u8]| std::str::from_utf8(b).ok()?.parse::<u64>().ok();
    info.split(|&b| b == b'\n').find_map(|line| {
        let mut fields = line.split(|&b| b == b' ');
        (num(fields.next()?)? == id).then_some(())?;
        let mut dev = fields.nth(1)?.splitn(2, |&b| b == b':');
        let major = u32::try_from(num(dev.next()?)?).ok()?;
        let minor = u32::try_from(num(dev.next()?)?).ok()?;
        Some(libc::makedev(major, minor))
    })
}

/// [`FsSpace`] of the filesystem holding `path`.
pub fn fs_space(path: &std::path::Path) -> std::io::Result<FsSpace> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut buf = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: statvfs fills the whole struct through the pointer, and only on success.
    let vfs = unsafe {
        if libc::statvfs(c_path.as_ptr(), buf.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        buf.assume_init()
    };
    // Saturating: figures the kernel filled in are not worth a panic or a wrapped total.
    Ok(FsSpace {
        avail: vfs.f_bavail.saturating_mul(vfs.f_frsize),
        total: vfs.f_blocks.saturating_mul(vfs.f_frsize),
        files_avail: vfs.f_favail,
        files: vfs.f_files,
    })
}

/// What this host's `/proc/meminfo` says, in MiB.
#[derive(Clone, Copy)]
pub struct HostMemory {
    pub available_mib: u64,
    pub total_mib: u64,
    /// tmpfs and other shared pages. They sit on the file LRU, so `MemAvailable` counts them
    /// as reclaimable although they can only leave for swap — a reader that must not
    /// over-count what the host can hand out subtracts them again (see
    /// `crate::build::foreign_used_mib`). `0` on a kernel that does not report it.
    pub shmem_mib: u64,
}

/// This host's memory, from `/proc/meminfo`. `None` — a host whose memory cannot be read — is
/// treated as roomy: the ledger is the real guard, and this is only the brake for what the
/// ledger cannot see.
pub fn host_memory() -> Option<HostMemory> {
    let (available_kib, total_kib, shmem_kib) = meminfo(std::path::Path::new("/proc/meminfo"))?;
    Some(HostMemory {
        available_mib: available_kib / 1024,
        total_mib: total_kib / 1024,
        shmem_mib: shmem_kib / 1024,
    })
}

/// This host's `MemTotal` in MiB — what a percentage `[executor.schedule] mem_budget` is a share of,
/// and what a build fits its stages' declared sizes into to pick an auto `[build] jobs`
/// (`build::resolve_build_jobs`), and measures against to admit them. `None` on a host whose
/// memory cannot be read, which each caller answers its own way: the budget is a share that
/// cannot be resolved, the build falls back to a modest assumed size.
pub fn host_total_mib() -> Option<u64> {
    total_mib(std::path::Path::new("/proc/meminfo"))
}

/// `MemTotal` in MiB, on its own: a caller that wants only the size of the host must not be
/// denied it by a `/proc/meminfo` that happens to omit `MemAvailable`.
fn total_mib(path: &std::path::Path) -> Option<u64> {
    Some(meminfo_field(&std::fs::read_to_string(path).ok()?, "MemTotal:")? / 1024)
}

/// `(MemAvailable, MemTotal, Shmem)` in kB. The first two are required — a `/proc/meminfo`
/// without them is not one this can read — while `Shmem` reads as 0 when absent, which is
/// what a kernel that does not report it effectively means.
fn meminfo(path: &std::path::Path) -> Option<(u64, u64, u64)> {
    let text = std::fs::read_to_string(path).ok()?;
    Some((
        meminfo_field(&text, "MemAvailable:")?,
        meminfo_field(&text, "MemTotal:")?,
        meminfo_field(&text, "Shmem:").unwrap_or(0),
    ))
}

/// One `/proc/meminfo` field in kB, by its `Name:` prefix. `None` when it is absent or
/// unparsable.
fn meminfo_field(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        l.strip_prefix(name)?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A child that holds `mib` of memory until it is killed.
    fn hog(mib: usize) -> Reap {
        // Written in shell so the test needs no helper binary: a string the child holds
        // until it is killed. Read in one go rather than doubled up to size — the doubling
        // copies megabytes over and over, which on a loaded host takes long enough that the
        // test waiting for the child gives up on it.
        let script = format!(
            "s=$(head -c {} /dev/zero | tr '\\0' x); while true; do sleep 1; done",
            mib * 1024 * 1024
        );
        Reap::running_sh(vk_testchild::Kept::spawn(
            std::process::Command::new("sh").args(["-c", &script]),
        ))
    }

    /// These fixtures loop forever. Killing their group on drop or test process death
    /// releases the memory they hold on the runner.
    struct Reap(vk_testchild::Kept);

    impl Reap {
        /// `child`, once its `/proc/<pid>/cmdline` is `sh`'s. `spawn` goes through a
        /// vfork-style clone that shares this process's memory map, and the kernel lets the
        /// parent go on as the exec releases that map, a moment before the child's new one is
        /// installed: read in between, the child's `VmHWM` and `VmRSS` are this test binary's,
        /// which after a run of sibling tests is far above any threshold a test waits for — so
        /// the wait would end on a figure not the child's.
        fn running_sh(child: vk_testchild::Kept) -> Self {
            let mut reap = Reap(child);
            let started = Instant::now();
            while !std::fs::read(format!("/proc/{}/cmdline", reap.pid()))
                .is_ok_and(|cmdline| cmdline.starts_with(b"sh\0"))
            {
                if let Some(status) = reap.0.try_wait().expect("the child can be waited on") {
                    panic!("the child exited before running sh: {status}");
                }
                assert!(
                    started.elapsed() < Duration::from_secs(30),
                    "the child never ran sh"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            reap
        }

        fn pid(&self) -> i32 {
            self.0.id() as i32
        }
    }

    /// A scratch directory on whatever backs the build tree, rather than the temp dir: `/tmp`
    /// is a tmpfs on many hosts, and the tests that use this are about traffic reaching a
    /// block layer. Left behind if one of them panics, which a gitignored build dir can bear.
    fn scratch(name: &str) -> std::path::PathBuf {
        let leaf = format!("{name}-{}", std::process::id());
        // Under `target/` by preference. A checkout that cannot be written falls back to the
        // temp dir rather than failing the run: these tests already handle a host that charges
        // them nothing, and a RAM-backed temp dir is that same case.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../target/usage-io")
            .join(&leaf);
        let _ = std::fs::remove_dir_all(&dir);
        if std::fs::create_dir_all(&dir).is_ok() {
            return dir;
        }
        let dir = std::env::temp_dir().join("vk-usage-io").join(&leaf);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch dir for the disk tests");
        dir
    }

    /// A real `/proc/<pid>/stat` line, with a process name that would break
    /// front-to-back field splitting.
    const STAT_LINE: &str = "42 (vk:my (odd) vm) S 7 42 42 0 -1 4194560 900 0 0 0 130 27 0 0 \
                             20 0 9 0 123456 2 3 4";

    #[test]
    fn parses_a_stat_line_whose_comm_holds_spaces_and_parens() {
        let line = STAT_LINE;
        assert_eq!(parse_stat(line), Some((7, 157)));
        // Children this process reaped count too, or a helper that came and went before the
        // reading — a service's build microVMs, say — would go unbilled.
        let reaped = line.replace(" 130 27 0 0 20 ", " 130 27 40 3 20 ");
        assert_eq!(parse_stat(&reaped), Some((7, 200)));
        // A truncated line yields nothing rather than a wrong figure.
        assert_eq!(parse_stat("42 (vk) S 7"), None);
        assert_eq!(parse_stat("no parens here"), None);
    }

    #[test]
    fn reads_a_process_start_time_and_turns_it_into_an_age() {
        assert_eq!(parse_starttime(STAT_LINE), Some(123_456));
        // A line that stops before starttime yields nothing rather than a wrong age.
        assert_eq!(parse_starttime("42 (vk) S 7"), None);
        // An exited process awaiting its reap has no start time to match against.
        assert_eq!(parse_starttime(&STAT_LINE.replace(") S ", ") Z ")), None);
        // This process started after the boot it is measured against, so it has an age;
        // a pid that cannot exist has none.
        assert!(proc_age(std::process::id() as i32).is_some());
        assert!(proc_age(-1).is_none());
    }

    #[test]
    fn a_process_start_is_gone_only_when_procfs_says_so() {
        let me = std::process::id() as i32;
        assert!(proc_start(me).unwrap().is_some());
        assert_eq!(proc_start(me).unwrap(), proc_starttime(me));
        // No such pid: gone.
        assert_eq!(proc_start(-1).unwrap(), None);
        assert!(proc_gone(&std::io::Error::from_raw_os_error(libc::ESRCH)));
        assert!(proc_gone(&std::io::Error::from_raw_os_error(libc::ENOENT)));
        // A procfs that does not answer says nothing about the process.
        assert!(!proc_gone(&std::io::Error::from_raw_os_error(libc::EACCES)));
        assert!(!proc_gone(&std::io::Error::from_raw_os_error(libc::EIO)));
        assert!(exited_state(&STAT_LINE.replace(") S ", ") Z ")));
        assert!(!exited_state(STAT_LINE));
    }

    #[test]
    fn converts_clock_ticks_at_any_hz_without_overflowing() {
        assert_eq!(ticks_to_duration(157, 100), Duration::from_millis(1570));
        assert_eq!(ticks_to_duration(0, 100), Duration::ZERO);
        assert_eq!(ticks_to_duration(3, 1000), Duration::from_millis(3));
        // A tick count that scaling to nanoseconds up front would overflow.
        assert_eq!(
            ticks_to_duration(u64::MAX / 2, 100).as_secs(),
            u64::MAX / 200
        );
    }

    #[test]
    fn reads_the_two_io_fields_it_needs() {
        let io = "rchar: 1015058199240\nwchar: 145316407580\nsyscr: 587512211\n\
                  read_bytes: 45834027008\nwrite_bytes: 141635293184\n\
                  cancelled_write_bytes: 7357886464\n";
        // The block-layer figures, not the syscall ones: rchar counts a guest's page-cache
        // hits and its socket traffic, which cost the disk nothing.
        assert_eq!(parse_disk(io), Some((45834027008, 141635293184)));
        assert_eq!(parse_disk("rchar: 1\n"), None);
    }

    #[test]
    fn reads_live_and_peak_memory_in_bytes() {
        let status = "Name:\tvk\nVmRSS:\t    7064 kB\nVmHWM:\t  375372 kB\nThreads:\t8\n";
        assert_eq!(parse_mem(status), Some((7064 * 1024, 375372 * 1024)));
        // Either field alone still counts: one missing must not zero the other.
        assert_eq!(
            parse_mem("Name:\tvk\nVmHWM:\t  375372 kB\n"),
            Some((0, 375372 * 1024))
        );
        // A process with no mm of its own reports neither.
        assert_eq!(parse_mem("Name:\tkthread\nThreads:\t1\n"), None);
    }

    /// Both routes to a process's children — the kernel's lists and the ppid scan that
    /// stands in for them — must find a child this process spawned, `skip` must hide it, and the
    /// walk must carry on past that first level: a job's deeper helpers are why it descends
    /// at all.
    #[test]
    fn both_child_lookups_find_a_spawned_child() {
        let me = std::process::id() as i32;
        // `sleep` under a shell that waits on it: the shell is the child, the sleep the
        // grandchild, and both outlive the assertions, killed with the group on drop.
        let child = Reap(vk_testchild::Kept::spawn(
            std::process::Command::new("sh").args(["-c", "sleep 3600 & wait"]),
        ));
        let pid = child.pid();

        if kernel_lists_children() {
            assert!(kernel_children(me).contains(&pid), "kernel child list");
        }
        assert!(
            ppid_links().get(&me).is_some_and(|c| c.contains(&pid)),
            "ppid scan"
        );
        assert!(descendants(me, &HashSet::new()).contains(&pid));
        assert!(!descendants(me, &HashSet::from([pid])).contains(&pid));

        // The grandchild appears once the shell has forked it, which is not instant.
        let forked = std::time::Instant::now();
        let grandchild = loop {
            if let Some(&g) = descendants(pid, &HashSet::new())
                .iter()
                .find(|&&p| p != pid)
            {
                break g;
            }
            assert!(
                forked.elapsed() < Duration::from_secs(30),
                "the child never forked"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(
            descendants(me, &HashSet::new()).contains(&grandchild),
            "the walk must descend past the root's own children"
        );
        // Skipping the child prunes what is under it, so the grandchild goes too.
        assert!(!descendants(me, &HashSet::from([pid])).contains(&grandchild));

        // pid 0 is never a process: nothing to walk.
        assert!(descendants(0, &HashSet::new()).is_empty());
    }

    #[test]
    fn tree_sums_the_peaks_of_a_root_and_its_children() {
        let me = std::process::id() as i32;
        let alone = tree(me).expect("this process is running");
        assert!(alone.peak_rss > 0, "the test process has resident memory");

        // Waited on through the child's own `/proc` entry: a total measured against `alone`
        // would be at the mercy of the sibling tests' children, whose peaks join the tree and
        // leave it as they come and go, and a rise this one has to clear can vanish with them.
        let child = hog(64);
        let grown = std::time::Instant::now();
        while mem(child.pid()).is_none_or(|(_, peak)| peak < 32 * 1024 * 1024) {
            assert!(
                grown.elapsed() < Duration::from_secs(30),
                "child never grew"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        // The child's peak is in the total beside this process's own. Both are members of the
        // tree and a peak never falls, so the sum covers the pair whatever else runs alongside
        // — where a tree that did not descend would carry this process alone.
        let (mine, theirs) = (mem(me).unwrap().1, mem(child.pid()).unwrap().1);
        assert!(
            tree(me).unwrap().peak_rss >= mine + theirs,
            "the total must cover this process and its child"
        );
        drop(child);

        // A root that is gone reports nothing rather than a partial figure.
        assert_eq!(tree(0), None);
    }

    /// A meter reports only when it had the process to itself, so the tests that build one
    /// must not run at the same time — the harness runs them as threads of one process.
    /// Poisoning is ignored: a failing test has already reported, and the counters it leaves
    /// behind are exactly what the next test would see anyway.
    static METER_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A meter's first reading. Until the sampler lands a sweep there is nothing to attribute
    /// and the meter says so, so a test that wants a baseline has to wait for one.
    fn first_reading(meter: &Meter) -> Usage {
        let started = std::time::Instant::now();
        loop {
            if let Some(usage) = meter.read() {
                return usage;
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "the sampler never landed a sweep"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn meter_counts_a_child_that_burns_cpu_and_one_that_holds_memory() {
        let _alone = METER_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let me = std::process::id() as i32;
        let meter = Meter::start();
        // A mark only ever rises, so once the first sweep has landed every later read reports.
        let idle = first_reading(&meter);
        let read = || meter.read().expect("the only meter in this process");

        // CPU: a child burning a measurable slice, waited for — its time lands in this
        // process's children rusage, which is how a build's stage guests are accounted.
        let status = std::process::Command::new("sh")
            .args(["-c", "i=0; while [ $i -lt 400000 ]; do i=$((i+1)); done"])
            .status()
            .expect("running a child");
        assert!(status.success());
        assert!(
            read().cpu > idle.cpu,
            "the child's cpu must show up: {:?} vs {idle:?}",
            read()
        );

        // Memory: a child holding ~64 MiB while it lives is only visible to the sampler,
        // since it is killed — like a stage guest — before the meter is read.
        //
        // Both waits are on absolute marks, and the first reads the child's own `/proc` entry
        // rather than the meter. A threshold measured off `idle` would be at the mercy of what
        // the sampler happened to see in it: a sweep covers this test binary and every sibling
        // test's children too, so an `idle` that caught their hogs resident would put a
        // 64 MiB child's rise out of reach — and a mark never falls, so it would stay there.
        const GREW: u64 = 32 * 1024 * 1024;
        let child = hog(64);
        let held = std::time::Instant::now();
        while mem(child.pid()).is_none_or(|(rss, _)| rss < GREW) {
            assert!(held.elapsed() < Duration::from_secs(60), "child never grew");
            std::thread::sleep(Duration::from_millis(50));
        }
        // And a sweep has since totalled it up with this process, which is the whole point of
        // sampling a tree: no per-process reading gives what two held together. Both are tree
        // members and a mark never falls, so one sweep covering the pair is enough. (A sibling
        // test's own hog can only carry the total further, never hold it back.) Recomputed each
        // turn rather than frozen: the shell overshoots while it reads its string in and then
        // falls back, so a target caught at that spike could sit above anything a later sweep
        // sees.
        while read().peak_rss < mem(me).unwrap().0 + mem(child.pid()).unwrap().0 {
            assert!(
                held.elapsed() < Duration::from_secs(60),
                "no sweep ever covered this process and its child together"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(child);

        // Each mark is a maximum over sweeps and the two can come from different ones, so
        // only their ordering is guaranteed here — what a single sweep totals is the
        // business of the test below.
        let after = read();
        assert!(
            after.peak_rss >= after.largest_rss.unwrap(),
            "a total can never be under the largest process in it: {after:?}"
        );
    }

    /// A child's disk write, checked against the two counters the meter's disk figure is built
    /// from. Its own `/proc/<pid>/io`, read while it is still alive and so isolated from every
    /// sibling test, can never report more than the 64 MiB it wrote — the accounting invents no
    /// traffic — and reads zero where nothing reaches a disk (tmpfs, a virtiofs share), the case
    /// the usage line documents by leaving the clause off. Where it did reach a block device,
    /// the same bytes must also surface in this process's `getrusage` children total once the
    /// child is reaped. A kernel built without task I/O accounting publishes no such counter at
    /// all, and the test bows out.
    ///
    /// The private counter is what keeps this isolated: `getrusage` folds in every child this
    /// process reaps, so a sibling test's writes land there too — which once made this flaky.
    /// Its half is asserted only as a lower bound, past which those sibling writes can push but
    /// never pull back.
    #[test]
    fn disk_accounting_counts_a_childs_write() {
        use std::io::BufRead;

        let dir = scratch("meter");
        // getrusage's children total before the writer joins it; the delta once it is reaped
        // holds at least what it wrote.
        let written_before = rusage_disk().1;
        // Keep the writer blocked on stdin after it fills the blob, so its own
        // `/proc/<pid>/io` is still there to read. `&&` so a failed `dd` never signals ready.
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "dd if=/dev/zero of={} bs=1M count=64 conv=fsync 2>/dev/null && echo ready && read _",
                dir.join("blob").display()
            ))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawning the writer");
        let pid = child.id() as i32;
        // The `ready` line means `dd` has finished and been reaped, so its bytes are now in
        // the shell's own counter.
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .expect("reading the writer's stdout");
        // The child's private counter, taken while it is still alive: no sibling test's
        // children can reach it, which is why it is read here rather than off getrusage.
        let by_child = disk(pid).map(|(_, written)| written);
        // Close stdin so the shell's `read` sees EOF and exits, then reap it — before any
        // assertion below, so a failure never leaves it a zombie.
        drop(child.stdin.take());
        let _ = child.wait();
        let written_after = rusage_disk().1;
        let _ = std::fs::remove_dir_all(&dir);

        // `dd` short-circuits `echo ready` on failure, so a missing signal means it never wrote.
        assert!(
            ready.starts_with("ready"),
            "the writer failed before it signalled: {ready:?}"
        );
        // No task I/O accounting on this kernel: neither counter has a claim to make.
        if !io_accounted() {
            return;
        }
        // Accounted, and the child was ours and alive when read, so its `/proc/<pid>/io` was
        // there to read.
        let by_child = by_child.expect("the writer's /proc/<pid>/io");
        // The child wrote 64 MiB and its own counter is isolated from every sibling test, so it
        // can never report materially more: the accounting invents no traffic. It reads zero
        // where nothing reaches a disk (tmpfs, a virtiofs share) and up to the 64 MiB on a real
        // block device — the write reaching the block layer is what the 8 MiB line below tells
        // apart from a filesystem that passes it through, not any stray kilobytes of metadata.
        assert!(
            by_child <= 96 * 1024 * 1024,
            "the counter reports more than the 64 MiB written: {by_child}"
        );
        // Where the write did reach a block device, the same bytes must also surface in
        // getrusage, the source the meter's disk figure is built from — a lower bound
        // concurrent writers can push past but never below.
        if by_child >= 8 * 1024 * 1024 {
            assert!(
                written_after.saturating_sub(written_before) >= 8 * 1024 * 1024,
                "a block-charged child write must reach getrusage: {written_before} -> {written_after}"
            );
        }
    }

    /// A sweep of a process tree picks up each member's I/O, from the same `/proc` pass that
    /// takes its memory — so a job's figure covers its helpers, not just its VMM.
    #[test]
    fn a_sweep_counts_the_disk_of_every_process_in_the_tree() {
        let dir = scratch("tree");
        let me = std::process::id() as i32;

        // Kept alive past the measurement on purpose: a child this process had already
        // reaped would have its bytes folded into this process's own `/proc/<pid>/io`, and
        // the sweep would pass without ever descending. Only a live one puts them where
        // nothing but the walk can find them.
        let (blob, done) = (dir.join("blob"), dir.join("done"));
        let child = Reap(vk_testchild::Kept::spawn(
            std::process::Command::new("sh").arg("-c").arg(format!(
                "dd if=/dev/zero of={} bs=1M count=32 conv=fsync 2>/dev/null; \
                 : > {}; while true; do sleep 1; done",
                blob.display(),
                done.display()
            )),
        ));
        let started = std::time::Instant::now();
        while !done.exists() {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "child never wrote"
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        // Read before the sweep, so the three are ordered: every counter only ever rises,
        // and the child's are disjoint from this process's while it is still running.
        let own = disk(me).map(|(_, written)| written);
        let by_child = disk(child.pid()).map_or(0, |(_, written)| written);
        let swept = tree(me)
            .expect("this process is a tree")
            .disk
            .map_or(0, |(_, written)| written);

        match own {
            // On a RAM-backed build tree `by_child` is zero and this falls back to the
            // weaker claim, which is all there is to make where nothing reached a disk.
            Some(written) => assert!(
                swept >= written + by_child,
                "the sweep must carry the child's writes as well as its own: \
                 {swept} vs {written} + {by_child}"
            ),
            None => assert_eq!(swept, 0, "no accounting, no figure"),
        }
        drop(child);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `getrusage` and the process tree are both process-wide, so two phases running at once
    /// cannot be told apart — each must report nothing rather than the other's guests.
    #[test]
    fn overlapping_meters_report_nothing() {
        let _alone = METER_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let first = Meter::start();
        {
            let second = Meter::start();
            // The one that found the process already metered knows immediately.
            assert!(second.read().is_none(), "started inside another meter");
        }
        // And the one that was there first, even though the other has since gone: it was
        // charged for that meter's guests for as long as they overlapped.
        assert!(first.read().is_none(), "another meter ran inside this one");

        // A meter that follows a finished one, rather than overlapping it, reports again.
        drop(first);
        let third = Meter::start();
        first_reading(&third);
    }

    /// The whole point of sweeping: what several processes hold *together*, which no
    /// per-process maximum can give.
    #[test]
    fn a_sweep_totals_every_process_and_names_the_largest() {
        // Use a dedicated shell as the root: a sibling test's forked, not-yet-exec'd child
        // is resident as the whole test binary and could appear in only one of two sweeps
        // rooted at the test process.
        let root = nested_hogs(2, 64);
        let cmdline = |pid: i32| std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();

        // Measured once the tree is still: the root, both holders, and the `sleep` each started
        // once its string was held. Any fork in between — a holder reading its string in, or
        // starting its `sleep` — shows as an extra process.
        let settling = Instant::now();
        let (pid_one, pid_two) = loop {
            let tree = descendants(root.pid(), &HashSet::new());
            let holders: Vec<i32> = tree
                .iter()
                .skip(1)
                .copied()
                .filter(|&pid| cmdline(pid).starts_with(b"sh\0"))
                .collect();
            let sleeps = tree
                .iter()
                .filter(|&&pid| cmdline(pid).starts_with(b"sleep\0"))
                .count();
            // 5 = the root + two holders + their two `sleep`s; any more is a fork in flight.
            if let (&[one, two], 2, 5) = (&holders[..], sleeps, tree.len()) {
                break (one, two);
            }
            assert!(
                settling.elapsed() < Duration::from_secs(60),
                "the holders never settled: {tree:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        };

        // One pass, so the figures are comparable: the total holds both children at once,
        // where the largest process holds one.
        let rss_of = |pid: i32| mem(pid).map_or(0, |(rss, _)| rss);
        let (held, biggest) = sweep(root.pid(), &HashSet::new());
        let (rss_one, rss_two) = (rss_of(pid_one), rss_of(pid_two));
        assert!(
            rss_one.min(rss_two) >= 64 * 1024 * 1024,
            "{rss_one} and {rss_two}"
        );
        assert!(held >= rss_one + rss_two, "both children counted: {held}");
        assert!(biggest >= rss_one.max(rss_two), "largest: {biggest}");
        assert!(
            held >= biggest + rss_one.min(rss_two),
            "the total must exceed its largest process by the other child: {held} vs {biggest}"
        );

        // A skipped pid leaves the total, so a phase is charged for its own processes alone.
        let (without_one, _) = sweep(root.pid(), &HashSet::from([pid_one]));
        assert!(without_one < held, "{without_one} vs {held}");
    }

    #[test]
    fn formats_cpu_and_memory_across_the_unit_boundaries() {
        assert_eq!(fmt_cpu(Duration::from_millis(1230)), "1.2s");
        assert_eq!(fmt_cpu(Duration::from_secs(59)), "59.0s");
        assert_eq!(fmt_cpu(Duration::from_secs(134)), "2m14s");
        assert_eq!(fmt_cpu(Duration::from_secs(3600)), "1h00m");
        assert_eq!(fmt_cpu(Duration::from_secs(3840)), "1h04m");
        // Just short of a minute crosses into the minutes form rather than printing "60.0s".
        assert_eq!(fmt_cpu(Duration::from_millis(59_970)), "1m00s");
        // The hour boundary rounds the same way, and never reads "59m60s".
        assert_eq!(fmt_cpu(Duration::from_millis(3_599_700)), "1h00m");

        // The first byte count to take the GiB branch still reads as a whole GiB.
        assert_eq!(fmt_bytes(1023 * 1024 * 1024 + 512 * 1024), "1.0 GiB");
        assert_eq!(fmt_bytes(842 * 1024 * 1024), "842 MiB");
        assert_eq!(fmt_bytes(1024 * 1024 * 1024), "1.0 GiB");
        assert_eq!(fmt_bytes(1717986918), "1.6 GiB");
        // Just short of a GiB likewise, rather than printing "1024 MiB".
        assert_eq!(fmt_bytes(1024 * 1024 * 1024 - 1), "1.0 GiB");
        // Below a MiB the smaller units carry it, so disk traffic too small to round to one
        // still reads as the something it was — and just short of a MiB is not "1024 KiB".
        assert_eq!(fmt_bytes(1024 * 1024), "1 MiB");
        assert_eq!(fmt_bytes(1024 * 1024 - 1), "1 MiB");
        assert_eq!(fmt_bytes(300 * 1024), "300 KiB");
        // Exactly half a MiB: the arm that prints MiB has to agree with the arm that chose it,
        // or a real 512 KiB transfer reads as having moved nothing.
        assert_eq!(fmt_bytes(512 * 1024), "512 KiB");
        assert_eq!(fmt_bytes(1023 * 1024), "1023 KiB");
        assert_eq!(fmt_bytes(1023), "1023 B");
        assert_eq!(fmt_bytes(0), "0 B");

        // A job reports one figure; a build adds the largest single process.
        let usage = Usage {
            cpu: Duration::from_secs(134),
            peak_rss: 1717986918,
            largest_rss: None,
            ..Usage::default()
        };
        assert_eq!(
            usage.summary("job"),
            "virtkit: job resource usage: cpu 2m14s, peak memory 1.6 GiB"
        );
        // Disk joins the line where it was measured.
        assert_eq!(
            Usage {
                disk: Some((3_650_722_201, 851_443_712)),
                ..usage
            }
            .summary("job"),
            "virtkit: job resource usage: cpu 2m14s, peak memory 1.6 GiB, \
             read 3.4 GiB, written 812 MiB"
        );
        // The distinction the figure exists to keep: a phase that moved nothing says so,
        // one whose host could not measure says nothing at all. Reading the same for both
        // is what this prevents — the first is a fact about the job, the second about the
        // host.
        assert_eq!(
            Usage {
                disk: Some((0, 0)),
                ..usage
            }
            .summary("job"),
            "virtkit: job resource usage: cpu 2m14s, peak memory 1.6 GiB, read 0 B, written 0 B"
        );
        assert_eq!(
            Usage {
                disk: None,
                ..usage
            }
            .summary("job"),
            "virtkit: job resource usage: cpu 2m14s, peak memory 1.6 GiB"
        );
        assert_eq!(
            Usage {
                largest_rss: Some(900 * 1024 * 1024),
                ..usage
            }
            .summary("build"),
            "virtkit: build resource usage: cpu 2m14s, peak memory 1.6 GiB \
             (largest process 900 MiB)"
        );
        // One guest holding the whole total: the clause would only repeat the figure.
        assert_eq!(
            Usage {
                largest_rss: Some(1717986918),
                ..usage
            }
            .summary("build"),
            "virtkit: build resource usage: cpu 2m14s, peak memory 1.6 GiB"
        );
        // The writable layer follows the memory it is part of, and against its capacity, so a
        // job that died of ENOSPC with an empty disk can be read off the line it ends with.
        assert_eq!(
            Usage {
                overlay: Some((10_431_037_440, 10_737_418_240)),
                disk: Some((0, 0)),
                ..usage
            }
            .summary("job"),
            "virtkit: job resource usage: cpu 2m14s, peak memory 1.6 GiB, \
             overlay 9.7 GiB of 10.0 GiB, read 0 B, written 0 B"
        );
        // A phase with no overlaid checkout leaves it out rather than claiming an empty layer.
        assert_eq!(
            Usage {
                overlay: None,
                ..usage
            }
            .summary("job"),
            "virtkit: job resource usage: cpu 2m14s, peak memory 1.6 GiB"
        );
    }

    #[test]
    fn counts_anonymous_and_shared_memory_but_not_file_pages() {
        let rollup = "55d0-7ffc ---p 00000000 00:00 0  [rollup]\n\
                      Rss:                8148 kB\n\
                      Pss:                7736 kB\n\
                      Pss_Dirty:           128 kB\n\
                      Pss_Anon:            128 kB\n\
                      Pss_File:           7600 kB\n\
                      Pss_Shmem:             8 kB\n";
        assert_eq!(parse_rollup(rollup), Some(136 * 1024));
        // Fall back to smaps if either subtotal is missing.
        assert_eq!(parse_rollup("Pss_Anon: 128 kB\n"), None);
        assert_eq!(parse_rollup("Rss:  8148 kB\nPss:  7736 kB\n"), None);
        assert_eq!(
            parse_rollup("Pss_Anon:  18446744073709551615 kB\nPss_Shmem: 0 kB\n"),
            None
        );

        // A 4.4 VMM: its guest RAM anonymous, a shared file a guest reads mapped, a
        // copied-on-write page of its binary, and guest RAM in a memfd it shares.
        let smaps = b"\
55d0a000-55d0b000 r-xp 00000000 08:03 1234                       /usr/bin/vk
Rss:                 400 kB
Pss:                 200 kB
Anonymous:             4 kB
7f0000000000-7f0100000000 rw-p 00000000 00:00 0
Rss:             1213472 kB
Pss:             1213466 kB
Anonymous:       1213472 kB
7f2000000000-7f2100000000 r--s 00000000 00:2e 99                 /volume1/media/film-\xff.mp4
Rss:             3600000 kB
Pss:             3600000 kB
Anonymous:             0 kB
7f3000000000-7f3000100000 rw-s 00000000 00:05 7                  /memfd:guest (deleted)
Rss:                2048 kB
Pss:                1024 kB
Anonymous:             0 kB
7f4000000000-7f4000001000 rw-s 00000000 00:05 8                  /dev/zero (deleted)
Rss:                  20 kB
Pss:                  20 kB
Anonymous:             0 kB
VmFlags: rd wr sh mr mw me ms sd
";
        assert_eq!(parse_smaps(smaps), Some((4 + 1213472 + 1024 + 20) * 1024));
        assert_eq!(parse_smaps(b""), None);
    }

    /// A shell that holds nothing itself and waits on children that each hold `mib`.
    /// This dedicated root excludes sibling tests' children, whose arrivals and exits
    /// would change a reading rooted at the test process.
    fn nested_hogs(count: usize, mib: usize) -> Reap {
        // Once its string is held, each child starts one `sleep` and waits on it; the tree
        // then stops forking. Starting `sleep` every second would fork a child temporarily
        // resident as the parent's whole string.
        let inner = format!(
            "s=$(head -c {} /dev/zero | tr \"\\0\" x); sleep 100000 & wait",
            mib * 1024 * 1024
        );
        Reap::running_sh(vk_testchild::Kept::spawn(
            std::process::Command::new("sh").args([
                "-c",
                &format!("{}wait", format!("sh -c '{inner}' & ").repeat(count)),
            ]),
        ))
    }

    /// A filesystem is named by its superblock: one path and another under it, or a symlink to
    /// it, are one; procfs is another. Mountinfo is read by mount ID, whatever follows.
    #[test]
    fn fs_id_names_the_superblock() {
        let dir = std::env::temp_dir().join(format!("vk-fs-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let link = dir.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let here = fs_id(&dir).unwrap();
        assert_eq!(fs_id(&dir.join("sub")), Some(here));
        assert_eq!(fs_id(&link), Some(here));
        assert_ne!(fs_id(std::path::Path::new("/proc")), Some(here));
        assert_eq!(fs_id(&dir.join("missing")), None);

        let info = b"21 1 0:20 / /proc rw - proc proc rw\n\
                     36 21 259:3 /@home /home rw - btrfs /dev/x rw\n\
                     37 21 259:3 /@ / rw - btrfs /dev/x rw\n";
        assert_eq!(mount_dev(info, 36), Some(libc::makedev(259, 3)));
        assert_eq!(mount_dev(info, 37), mount_dev(info, 36));
        assert_eq!(mount_dev(info, 21), Some(libc::makedev(0, 20)));
        assert_eq!(mount_dev(info, 2), None);
        assert_eq!(mount_dev(b"36 21 nonsense /\n", 36), None);
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_compact_size_keeps_a_table_cell_narrow_without_lying_at_a_boundary() {
        assert_eq!(fmt_compact(0), "0B");
        assert_eq!(fmt_compact(1023), "1023B");
        assert_eq!(fmt_compact(1024), "1K");
        assert_eq!(fmt_compact(1024 * 1024), "1M");
        assert_eq!(fmt_compact(1024 * 1024 * 1024), "1.0G");
        assert_eq!(fmt_compact(1_717_986_918), "1.6G");
        // Round into the larger unit instead of printing "1024M" or "1024K" by branching
        // on the rounded figure, as `fmt_bytes` does.
        assert_eq!(fmt_compact(1024 * 1024 * 1024 - 1), "1.0G");
        assert_eq!(fmt_compact(1024 * 1024 - 1), "1M");
    }

    /// Blocks, not lengths: a sparse file counts for what was written into it, a nested dir is
    /// walked, and a hard-linked file counts once.
    #[test]
    fn allocated_bytes_counts_what_is_written_not_what_is_described() {
        let dir = std::env::temp_dir().join(format!("vk-allocated-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("svc")).unwrap();
        // 1 GiB described, nothing written.
        std::fs::File::create(dir.join("sparse"))
            .unwrap()
            .set_len(1 << 30)
            .unwrap();
        // Bytes no filesystem can compress away, so the blocks counted are really allocated.
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let noise: Vec<u8> = (0..1 << 20)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        std::fs::write(dir.join("svc/written"), noise).unwrap();
        let bytes = allocated_bytes(&dir).unwrap();
        assert!(
            (1 << 20..1 << 24).contains(&bytes),
            "{bytes} bytes for 1 MiB written and a sparse 1 GiB file"
        );
        // A second name for the same file adds nothing.
        std::fs::hard_link(dir.join("svc/written"), dir.join("linked")).unwrap();
        assert_eq!(allocated_bytes(&dir), Some(bytes));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(allocated_bytes(&dir), None);
    }

    /// A file counts its own blocks; one linked elsewhere frees nothing when removed, and a
    /// missing path counts as nothing.
    #[test]
    fn bytes_at_a_file_count_its_blocks_and_skip_what_another_link_keeps() {
        let dir = std::env::temp_dir().join(format!("vk-bytes-at-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("data");
        std::fs::write(&file, vec![7u8; 64 * 1024]).unwrap();
        let sparse = dir.join("sparse");
        std::fs::File::create(&sparse)
            .unwrap()
            .set_len(1 << 30)
            .unwrap();
        let own = allocated_bytes_at(&file);
        assert!(own >= 64 * 1024, "{own}");
        assert!(allocated_bytes_at(&sparse) < 1 << 20);
        assert_eq!(removable_bytes_at(&file), own);
        std::fs::hard_link(&file, dir.join("link")).unwrap();
        assert_eq!(allocated_bytes_at(&file), own);
        assert_eq!(removable_bytes_at(&file), 0);
        assert!(removable_bytes_at(&dir) >= allocated_bytes_at(&sparse));
        assert_eq!(allocated_bytes_at(&dir.join("absent")), 0);
        assert_eq!(removable_bytes_at(&dir.join("absent")), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tree_resident_descends_to_a_child_and_reports_nothing_for_a_dead_root() {
        // A pid that cannot exist has no tree, which is not the same as a tree of zero:
        // `vk list` dashes the cell rather than claiming the VM holds nothing.
        assert_eq!(tree_resident(-1), None);

        let root = nested_hogs(1, 64);
        let grown = Instant::now();
        while tree_resident(root.pid()).is_none_or(|t| t < 32 * 1024 * 1024) {
            assert!(
                grown.elapsed() < Duration::from_secs(30),
                "the child never grew"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        // The memory is all in the child, so a reading that stopped at the root would see
        // almost none of it — which is exactly how `vmm_pid` reads for a VM booted with
        // reboot-in-place, where the libkrun keeper holds nothing and its forked child holds
        // the guest.
        let (total, own) = (
            tree_resident(root.pid()).unwrap(),
            resident(root.pid()).unwrap(),
        );
        assert!(
            own * 4 < total,
            "the root holds {own} of the tree's {total}; the walk did not descend"
        );
    }

    #[test]
    fn fs_space_reads_the_filesystem_holding_a_path() {
        let space = fs_space(&std::env::temp_dir()).unwrap();
        assert!(space.total > 0 && space.avail <= space.total, "{space:?}");
        assert_eq!(space.used(), space.total - space.avail);
        assert!(
            space.files_avail <= space.files || space.files == 0,
            "{space:?}"
        );
        let gone = std::env::temp_dir().join("vk-fs-space-no-such-dir");
        assert_eq!(
            fs_space(&gone).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn reads_the_meminfo_fields_each_caller_needs() {
        let dir = std::env::temp_dir().join(format!("vk-meminfo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("meminfo");
        std::fs::write(
            &path,
            "MemTotal:       65790616 kB\nMemFree:  123 kB\nMemAvailable:   32895308 kB\n\
             Shmem:           1048576 kB\n",
        )
        .unwrap();
        assert_eq!(meminfo(&path), Some((32895308, 65790616, 1048576)));
        // A kernel that reports no Shmem reads as none held, not as an unreadable host.
        let no_shmem = dir.join("meminfo-no-shmem");
        std::fs::write(&no_shmem, "MemTotal: 100 kB\nMemAvailable: 50 kB\n").unwrap();
        assert_eq!(meminfo(&no_shmem), Some((50, 100, 0)));
        assert_eq!(meminfo(std::path::Path::new("/nonexistent")), None);
        assert_eq!(total_mib(&path), Some(64248));

        // A size question is answered from `MemTotal` alone. A kernel that reports no
        // `MemAvailable` still has a size, and a caller asking only for it gets an answer.
        std::fs::write(&path, "MemTotal:       65790616 kB\nMemFree:  123 kB\n").unwrap();
        assert_eq!(total_mib(&path), Some(64248));
        assert_eq!(meminfo(&path), None);
        assert_eq!(total_mib(std::path::Path::new("/nonexistent")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
