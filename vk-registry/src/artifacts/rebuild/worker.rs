//! The engine runs in a child process: on a damaged recipe, or one built to do harm, the engine may
//! crash, take more memory than its limits allow, or never end. The registry calls [`run`], and the
//! child runs [`serve`].
//!
//! The registry and the child share one socket. The registry sends, in this order:
//! - the length of the output, then the length of the recipe blob, each 64 bits, little endian;
//! - the recipe blob;
//! - the bytes of all the leaves, end to end.
//!
//! The registry then shuts down its side of the socket. The child answers with the output. A child
//! that fails sends no output, and writes the reason to its standard error.

use std::ffi::OsString;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, ExitCode, Stdio};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use vk_bitfold::{RebuildLimits, Recipe};

use super::decompose;
use crate::artifacts::objects::fold::{MAX_FILE, MAX_LEAVES, MAX_RECIPE, split_recipe};

/// The subcommand of `vk-registry` that runs [`serve`].
pub const SUBCOMMAND: &str = "rebuild-span";

/// The most decompressed content the engine may hold at once, in bytes, including streams nested in
/// other streams. Like the limits of a fold, this limit may only grow: a store may hold a fold that
/// needs this much.
const MAX_PLAIN: u64 = 2 << 30;

/// How often a rebuild checks whether it must stop.
const TICK: Duration = Duration::from_millis(100);
/// How long the registry waits for the error message and the end of a child that closed its socket
/// too early. Such a child normally ends at once, unless the machine is very busy.
const LAST_WORDS: Duration = Duration::from_secs(30);
/// The most bytes kept of a child's error message.
const MAX_SAID: usize = 2048;

/// What the work on a file, to rebuild it or to take it apart, may use, and what each of its
/// children may use.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Elapsed time for the whole file, including the work of the registry and of every child.
    pub(crate) wall: Duration,
    /// CPU time of one child, in seconds.
    pub(crate) cpu: u64,
    /// Address space of one child, in bytes. Like [`MAX_PLAIN`], this limit may only grow.
    pub(crate) memory: u64,
}

impl Default for Limits {
    /// The limits of a rebuild whose caller does not choose other limits.
    fn default() -> Self {
        Limits {
            wall: Duration::from_secs(600),
            cpu: 600,
            memory: 4 << 30,
        }
    }
}

impl Limits {
    /// The limits of the rebuild that checks a fold before the fold is published. They are lower
    /// than the limits of a reader's rebuild, so that a reader can still rebuild the file on a
    /// machine that is somewhat slower or busier.
    pub(crate) const CHECK: Limits = Limits {
        wall: Duration::from_secs(300),
        cpu: 300,
        memory: 3 << 30,
    };
}

/// The command a child runs.
#[derive(Clone, Debug)]
pub(crate) struct Program {
    pub(crate) exe: PathBuf,
    pub(crate) args: Vec<OsString>,
    pub(crate) env: Vec<(OsString, OsString)>,
}

impl Default for Program {
    /// The binary this process is running, even if another file has replaced it at its path.
    #[cfg(not(test))]
    fn default() -> Self {
        Program::of(SUBCOMMAND)
    }

    #[cfg(test)]
    fn default() -> Self {
        tests::program("rebuild")
    }
}

impl Program {
    #[cfg(not(test))]
    fn of(subcommand: &str) -> Self {
        Program {
            exe: "/proc/self/exe".into(),
            args: vec![subcommand.into()],
            env: Vec::new(),
        }
    }

    /// The program that takes a file apart ([`decompose::serve`]).
    #[cfg(not(test))]
    pub(crate) fn taker() -> Self {
        Program::of(decompose::SUBCOMMAND)
    }

    #[cfg(test)]
    pub(crate) fn taker() -> Self {
        tests::program("decompose")
    }
}

/// The error of the work on a file, to rebuild it or to take it apart, that was told to stop.
#[derive(Debug)]
pub(crate) struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the work on this file was stopped")
    }
}

impl std::error::Error for Stopped {}

/// The error of the work on a file, to rebuild it or to take it apart, that ran out of time.
#[derive(Debug)]
pub(crate) struct TooLong;

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the work on this file took too long")
    }
}

impl std::error::Error for TooLong {}

/// The error of a child that used up the CPU time of its [`Limits`], and of the work of a
/// [`Turn`](super::copies::Turn) that used up the elapsed time of its limits. If the caller's
/// deadline has passed, the error is [`TooLong`] instead.
#[derive(Debug)]
pub(crate) struct OverLimit;

impl std::fmt::Display for OverLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the work on this file took longer, or used more CPU time, than its limits allow",
        )
    }
}

impl std::error::Error for OverLimit {}

/// The error of a child that did not answer as it should.
#[derive(Debug)]
pub(crate) struct Failed {
    /// Whether something other than the registry killed the child. A machine short of memory may
    /// kill any child, and so may an administrator, so the file may not be the cause.
    pub(crate) killed: bool,
    pub(crate) why: String,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Failed {}

/// The error [`Failed`] that says `why`, for a child that nothing killed.
pub(crate) fn unfit(why: String) -> anyhow::Error {
    Failed { killed: false, why }.into()
}

/// The error of a child that could not be started.
#[derive(Debug)]
struct NotStarted;

impl std::fmt::Display for NotStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot start a process to take a file apart or to rebuild it")
    }
}

impl std::error::Error for NotStarted {}

/// Whether `e` says that a child could not be started, or that the host lacks memory, processes or
/// descriptors. Any other file would then fail as well.
pub(crate) fn is_short(e: &anyhow::Error) -> bool {
    let short = |e: &std::io::Error| {
        let lacks = [libc::ENOMEM, libc::EAGAIN, libc::EMFILE, libc::ENFILE];
        e.raw_os_error().is_some_and(|n| lacks.contains(&n))
    };
    e.is::<NotStarted>() || e.chain().any(|c| c.downcast_ref().is_some_and(short))
}

/// When the work on a file must end, even unfinished: at `deadline`, or once `stop` returns true.
#[derive(Clone, Copy)]
pub struct Until<'a> {
    pub deadline: Instant,
    /// Whether the work is told to stop.
    pub stop: &'a dyn Fn() -> bool,
}

impl Until<'_> {
    /// The time left before the deadline. Fails if the work must end now.
    pub(crate) fn left(&self) -> Result<Duration> {
        if (self.stop)() {
            return Err(Stopped.into());
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(TooLong.into());
        }
        Ok(left)
    }
}

/// A child process, killed and reaped when dropped. The registry waits for this child by its pid.
/// It never waits for whichever child ends first: during a hand-over the new release is also a
/// child of the registry, and its exit status must be left for the service manager.
struct Worker(Child);

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Have a child rebuild `size` bytes from the recipe blob `recipe` and the leaf blobs that `next`
/// returns one after another. The rebuilt bytes are passed to `out` as they arrive, and the caller
/// must check them. The child has ended and is reaped before this function returns. The one
/// exception is a child that is still being started at the deadline: that child is killed and
/// reaped soon after.
pub(crate) fn run(
    program: &Program,
    limits: &Limits,
    until: &Until<'_>,
    size: u64,
    recipe: Vec<u8>,
    next: &mut dyn FnMut() -> Result<Option<Vec<u8>>>,
    out: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let head = [size, recipe.len() as u64].map(u64::to_le_bytes).concat();
    let mut recipe = Some(recipe);
    let mut got = 0u64;
    let ended = converse(
        program,
        limits,
        until,
        head,
        &mut || match recipe.take() {
            Some(recipe) => Ok(Some(recipe)),
            None => next(),
        },
        &mut |bytes| {
            got += bytes.len() as u64;
            if got > size {
                return Err(unfit(format!("the child wrote more than {size} bytes")));
            }
            out(bytes)
        },
    )?;
    if got == size {
        return Ok(());
    }
    Err(ended.failure(until, &format!("wrote {got} bytes of {size}"))?)
}

/// A child that has closed its socket.
pub(super) struct Ended {
    worker: Worker,
    stderr: ChildStderr,
    said: Vec<u8>,
    /// Whether the child may still write to its standard error.
    listening: bool,
}

impl Ended {
    /// The error of this child, whose answer was too short. If the child stopped on an error of its
    /// own, this is that error, as the child wrote it to its standard error. Otherwise the error
    /// says what the child `did`, how the child ended, and what the child wrote.
    pub(super) fn failure(mut self, until: &Until<'_>, did: &str) -> Result<anyhow::Error> {
        let patience = Instant::now() + LAST_WORDS;
        while self.listening && Instant::now() < patience {
            let left = until.left()?;
            if poll_one(&self.stderr, libc::POLLIN, left)? {
                self.listening = hear(&mut self.stderr, &mut self.said)?;
            }
        }
        // The child's socket closes a moment before the child exits.
        let (status, by_us) = loop {
            if let Some(status) = self.worker.0.try_wait().context("waiting for the child")? {
                break (status, false);
            }
            if Instant::now() >= patience {
                let _ = self.worker.0.kill();
                break (self.worker.0.wait().context("waiting for the child")?, true);
            }
            std::thread::sleep(until.left()?.min(Duration::from_millis(5)));
        };
        if status.signal() == Some(libc::SIGXCPU) {
            return Ok(OverLimit.into());
        }
        let said = String::from_utf8_lossy(&self.said);
        let why = match said.trim() {
            "" => format!("the child {did} ({status})"),
            // The status that [`serve_with`] gives an error. A panic has another status.
            said if status.code() == Some(1) => said.escape_debug().to_string(),
            said => format!("the child {did} ({status}): {}", said.escape_debug()),
        };
        // Nothing in the child raises these signals. A program that frees memory may send SIGTERM
        // before SIGKILL.
        let from_outside = [libc::SIGKILL, libc::SIGTERM, libc::SIGINT, libc::SIGHUP];
        let killed = !by_us && status.signal().is_some_and(|n| from_outside.contains(&n));
        Ok(Failed { killed, why }.into())
    }
}

/// Start a child. Send it `head`, then everything `next` gives. Pass what the child answers to
/// `out`, until the child closes its socket.
pub(super) fn converse(
    program: &Program,
    limits: &Limits,
    until: &Until<'_>,
    head: Vec<u8>,
    next: &mut dyn FnMut() -> Result<Option<Vec<u8>>>,
    out: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<Ended> {
    let (mut worker, mut socket) = start(program, limits, until)?;
    socket.set_nonblocking(true)?;
    let mut stderr = worker.0.stderr.take().context("the child has no stderr")?;

    let mut sending = Some((head, 0));
    let mut said = Vec::new();
    let mut listening = true;
    let mut buf = vec![0u8; 256 << 10];
    loop {
        let left = until.left()?;
        if let Some((bytes, at)) = &sending
            && *at == bytes.len()
        {
            sending = next()?.map(|bytes| (bytes, 0));
            if sending.is_none() {
                // This fails if the child has ended. Reading from the socket will show that.
                let _ = socket.shutdown(std::net::Shutdown::Write);
            }
            continue;
        }
        let ready = poll(
            &socket,
            sending.is_some(),
            listening.then_some(&stderr),
            left,
        )?;
        if ready.write
            && let Some((bytes, at)) = &mut sending
        {
            match socket.write(&bytes[*at..]) {
                Ok(n) => *at += n,
                Err(e) if waits(&e) => {}
                // The child reads no more. Reading from the socket will show why.
                Err(_) => sending = None,
            }
        }
        if ready.said {
            listening = hear(&mut stderr, &mut said)?;
        }
        if ready.read {
            match socket.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out(&buf[..n])?,
                Err(e) if waits(&e) => {}
                Err(e) if e.kind() == ErrorKind::ConnectionReset => break,
                Err(e) => return Err(e).context("reading from the child"),
            }
        }
    }
    Ok(Ended {
        worker,
        stderr,
        said,
        listening,
    })
}

/// Whether `e` only means that the same call must be tried again later.
fn waits(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

/// Read what the child writes to its standard error into `said`, which keeps only the first
/// [`MAX_SAID`] bytes. Returns whether more may come.
fn hear(stderr: &mut impl Read, said: &mut Vec<u8>) -> Result<bool> {
    let mut buf = [0u8; 4096];
    let n = match stderr.read(&mut buf) {
        Ok(n) => n,
        Err(e) if waits(&e) => return Ok(true),
        Err(e) => return Err(e).context("reading the child's stderr"),
    };
    let room = MAX_SAID - said.len();
    said.extend(&buf[..n.min(room)]);
    Ok(n > 0)
}

struct Ready {
    read: bool,
    write: bool,
    said: bool,
}

/// Wait until `socket` or `stderr` is ready, for at most `left` and never longer than [`TICK`].
fn poll(
    socket: &UnixStream,
    write: bool,
    stderr: Option<&impl AsRawFd>,
    left: Duration,
) -> Result<Ready> {
    let of = |fd, events| libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    let events = libc::POLLIN | if write { libc::POLLOUT } else { 0 };
    // `poll` ignores a negative descriptor.
    let mut fds = [
        of(socket.as_raw_fd(), events),
        of(stderr.map_or(-1, |s| s.as_raw_fd()), libc::POLLIN),
    ];
    wait_for(&mut fds, left)?;
    let ended = libc::POLLERR | libc::POLLHUP;
    let [socket, stderr] = fds.map(|f| f.revents);
    Ok(Ready {
        read: socket & (libc::POLLIN | ended) != 0,
        write: socket & (libc::POLLOUT | ended) != 0,
        said: stderr & (libc::POLLIN | ended) != 0,
    })
}

fn poll_one(fd: &impl AsRawFd, events: libc::c_short, left: Duration) -> Result<bool> {
    let mut fds = [libc::pollfd {
        fd: fd.as_raw_fd(),
        events,
        revents: 0,
    }];
    wait_for(&mut fds, left)?;
    Ok(fds[0].revents != 0)
}

fn wait_for(fds: &mut [libc::pollfd], left: Duration) -> Result<()> {
    // Wait at least one millisecond. A timeout rounded down to zero would make the caller loop
    // without waiting until the deadline.
    let ms = left.min(TICK).as_millis().max(1) as libc::c_int;
    // SAFETY: `fds` is a live slice of pollfd of the length given.
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) } < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(e).context("waiting for the child");
        }
        for f in fds {
            f.revents = 0;
        }
    }
    Ok(())
}

/// Start a child. Returns the child and the registry's end of the socket.
fn start(program: &Program, limits: &Limits, until: &Until<'_>) -> Result<(Worker, UnixStream)> {
    until.left()?;
    let (ours, theirs) = UnixStream::pair().context(NotStarted)?;
    let mut cmd = Command::new(&program.exe);
    cmd.arg0("vk-registry")
        .args(&program.args)
        .env_clear()
        .envs(program.env.iter().map(|(k, v)| (k, v)))
        .current_dir("/")
        .stdin(OwnedFd::from(theirs))
        // The child answers on its socket. Anything a library prints to stdout is discarded.
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let limits = *limits;
    let parent = std::process::id();
    // SAFETY: `confine` makes system calls only, all async-signal-safe.
    unsafe { cmd.pre_exec(move || confine(&limits, parent)) };
    let child = spawn(cmd, until).context(NotStarted)?;
    Ok((child, ours))
}

/// Runs in the child, before it executes the program. Makes the kernel kill the child when the
/// registry, whose pid is `parent`, dies. Keeps the child from inheriting what the registry has
/// open, and applies `limits`.
fn confine(limits: &Limits, parent: u32) -> std::io::Result<()> {
    let done = |r: libc::c_int| match r {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    };
    // SAFETY: the only pointers are to strings that last as long as the program.
    unsafe {
        done(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL))?;
        // The registry may have died before the call above, and the kernel would then send no
        // signal.
        if libc::getppid() as u32 != parent {
            return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
        }
        // The requests the registry serves get the CPU before the child does. If the registry
        // already has the lowest priority, the child has the same one.
        libc::nice(10);
        // When memory runs out, the kernel kills the child first. If this value cannot be written,
        // the kernel chooses the child or another process as usual.
        let fd = libc::open(
            c"/proc/self/oom_score_adj".as_ptr(),
            libc::O_WRONLY | libc::O_CLOEXEC,
        );
        if fd >= 0 {
            libc::write(fd, c"1000".as_ptr().cast(), 4);
            libc::close(fd);
        }
    }
    limit(libc::RLIMIT_AS, limits.memory, limits.memory)?;
    // At the first limit the kernel sends SIGXCPU, which nothing else sends. At the second it
    // sends SIGKILL.
    limit(libc::RLIMIT_CPU, limits.cpu, limits.cpu + 1)?;
    limit(libc::RLIMIT_FSIZE, 0, 0)?;
    limit(libc::RLIMIT_CORE, 0, 0)?;
    close_on_exec()
}

fn limit(which: LimitOf, soft: u64, hard: u64) -> std::io::Result<()> {
    let mut now = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `now` is a live rlimit for the call to fill.
    if unsafe { libc::getrlimit(which, &mut now) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let hard = now.rlim_max.min(hard);
    let new = libc::rlimit {
        rlim_cur: hard.min(soft),
        rlim_max: hard,
    };
    // SAFETY: `new` is a live rlimit the call reads.
    match unsafe { libc::setrlimit(which, &new) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

#[cfg(target_env = "gnu")]
type LimitOf = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type LimitOf = libc::c_int;

/// Make `exec` close every descriptor except the three standard ones. The registry already opens
/// its descriptors close-on-exec, but a hand-over makes some of them inheritable for a moment.
fn close_on_exec() -> std::io::Result<()> {
    // SAFETY: takes no pointers.
    let done = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if done == 0 {
        return Ok(());
    }
    // Linux before 5.11 refuses the call above: set the flag on each descriptor instead, up to the
    // 1,048,576 descriptors that the systemd unit of the registry allows.
    let mut most = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `most` is a live rlimit for the call to fill.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut most) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let end = most.rlim_cur.min(1 << 20) as libc::c_int;
    for fd in 3..end {
        // SAFETY: sets a flag, or fails on a number that names no descriptor.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok(())
}

type Reply = mpsc::Sender<std::io::Result<Worker>>;

/// The channel to the thread that starts the children, once that thread has been started.
static SPAWNER: Mutex<Option<mpsc::Sender<(Command, Reply)>>> = Mutex::new(None);

fn spawner() -> std::io::Result<mpsc::Sender<(Command, Reply)>> {
    let (tx, rx) = mpsc::channel::<(Command, Reply)>();
    std::thread::Builder::new()
        .name("vk-rebuild-spawn".into())
        .spawn(move || {
            for (mut cmd, reply) in rx {
                let child = cmd.spawn().map(Worker);
                // This also closes the registry's copy of the child's end of the socket.
                drop(cmd);
                // If the rebuild no longer waits for this child, the reply is dropped, now or with
                // the channel. Dropping it kills the child and reaps it.
                let _ = reply.send(child);
            }
        })?;
    Ok(tx)
}

/// Spawn `cmd` from a thread that lasts as long as the process: the kernel sends a child its
/// parent-death signal when the thread that forked it ends.
fn spawn(cmd: Command, until: &Until<'_>) -> Result<Worker> {
    let (reply, child) = mpsc::channel();
    {
        let mut thread = SPAWNER.lock().unwrap_or_else(|e| e.into_inner());
        let mut asked = (cmd, reply);
        // Start the thread if there is none yet, or if it has ended.
        loop {
            let tx = match thread.take() {
                Some(tx) => tx,
                None => spawner()?,
            };
            match tx.send(asked) {
                Ok(()) => {
                    *thread = Some(tx);
                    break;
                }
                Err(mpsc::SendError(back)) => asked = back,
            }
        }
    }
    loop {
        let left = until.left();
        if (left.as_ref()).is_err_and(|e| e.is::<Stopped>()) {
            // Another program may be about to be executed in this process. It must not inherit the
            // child, so wait until the child is started. Dropping the reply kills and reaps the
            // child.
            drop(child.recv_timeout(until.deadline.saturating_duration_since(Instant::now())));
        }
        match child.recv_timeout(left?.min(TICK)) {
            Ok(child) => return Ok(child?),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                bail!("the thread that starts processes is gone")
            }
        }
    }
}

/// The child's side. Reads a recipe and its leaves from standard input, which is a socket, writes
/// the rebuilt bytes to the same socket, and returns the exit status.
pub fn serve() -> ExitCode {
    serve_with(answer)
}

/// Run `answer` on the child's socket, which is its standard input, and return the exit status of
/// the child.
pub(super) fn serve_with(answer: fn(std::fs::File) -> Result<()>) -> ExitCode {
    // SAFETY: descriptor 0 is this process's own, and nothing else here uses it.
    let socket = unsafe { std::fs::File::from_raw_fd(0) };
    match answer(socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn answer(mut socket: std::fs::File) -> Result<()> {
    let (size, recipe) = (long(&mut socket)?, long(&mut socket)?);
    ensure!(
        size <= MAX_FILE,
        "an output of {size} bytes is over the limit of {MAX_FILE}"
    );
    ensure!(
        recipe <= MAX_RECIPE,
        "a recipe of {recipe} bytes is over the limit of {MAX_RECIPE}"
    );
    let blob = take(&mut socket, recipe).context("reading the recipe")?;
    let (lengths, recipe) = split_recipe(&blob)?;
    let recipe = Recipe::from_bytes(recipe)?;
    drop(blob);
    let total = lengths.iter().try_fold(0u64, |t, l| t.checked_add(*l));
    let total = total
        .filter(|t| *t <= MAX_LEAVES)
        .context("the leaves add up to too many bytes")?;
    let held = take(&mut socket, total).context("reading the leaves")?;
    let mut leaves = Vec::with_capacity(lengths.len());
    let mut rest = &held[..];
    for l in lengths {
        let (leaf, after) = rest
            .split_at_checked(l as usize)
            .context("a leaf ends past the last byte of the leaves")?;
        leaves.push(leaf);
        rest = after;
    }
    let limits = RebuildLimits {
        max_output: size,
        max_plain: MAX_PLAIN,
    };
    let mut out = Vec::new();
    out.try_reserve_exact(size as usize)?;
    vk_bitfold::rebuild(&recipe, &leaves, &limits, &mut out)?;
    socket.write_all(&out).context("writing the output")
}

/// Read the next length from `from`: 64 bits, little endian.
pub(super) fn long(from: &mut impl Read) -> Result<u64> {
    let mut b = [0u8; 8];
    from.read_exact(&mut b).context("reading a length")?;
    Ok(u64::from_le_bytes(b))
}

/// The next `n` bytes of `from`.
pub(super) fn take(from: &mut impl Read, n: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(usize::try_from(n)?)?;
    from.take(n).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == n, "got {} of {n} bytes", bytes.len());
    Ok(bytes)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// The environment variable that tells [`the_child`] what to do.
    const MODE: &str = "VK_REGISTRY_TEST_REBUILD_CHILD";

    /// This test binary, running [`the_child`] alone in `mode`.
    pub(crate) fn program(mode: &str) -> Program {
        Program {
            exe: "/proc/self/exe".into(),
            args: vec![
                "--exact".into(),
                "--nocapture".into(),
                "artifacts::rebuild::worker::tests::the_child".into(),
            ],
            env: vec![(MODE.into(), mode.into())],
        }
    }

    /// Not a test: the other tests run this function as their child process.
    #[test]
    fn the_child() {
        let Some(mode) = std::env::var_os(MODE) else {
            return;
        };
        // SAFETY: the parent gave the socket as descriptor 0, and nothing else here uses it.
        let mut socket = unsafe { std::fs::File::from_raw_fd(0) };
        let mut asked = Vec::new();
        let mut read = || socket.read_to_end(&mut asked).unwrap();
        // `gated:PATH` does nothing until PATH is there, then rebuilds.
        let mode = match mode.to_str().unwrap().split_once(':') {
            Some(("gated", gate)) => {
                while !std::path::Path::new(gate).exists() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                "rebuild".into()
            }
            _ => mode.into_string().unwrap(),
        };
        match mode.as_str() {
            "rebuild" => {
                std::mem::forget(socket);
                std::process::exit(match serve() == ExitCode::SUCCESS {
                    true => 0,
                    false => 1,
                });
            }
            "decompose" => {
                std::mem::forget(socket);
                std::process::exit(match decompose::serve() == ExitCode::SUCCESS {
                    true => 0,
                    false => 1,
                });
            }
            // Ignores the file it is given, and takes another file apart.
            "another" => {
                read();
                let (ours, mut theirs) = UnixStream::pair().unwrap();
                let bytes = super::super::tests::gzip(&super::super::tests::words(1, 20_000));
                theirs
                    .write_all(&(bytes.len() as u64).to_le_bytes())
                    .unwrap();
                theirs.write_all(&bytes).unwrap();
                decompose::answer(std::fs::File::from(OwnedFd::from(ours))).unwrap();
                std::io::copy(&mut theirs, &mut socket).unwrap();
            }
            // Answers as `decompose` does, but with more leaves than the bytes that it announces.
            "lengths" => {
                read();
                let recipe =
                    crate::artifacts::objects::fold::recipe_blob(&[1 << 20; 1000], b"").unwrap();
                for size in [recipe.len() as u64, 1] {
                    socket.write_all(&size.to_le_bytes()).unwrap();
                }
                socket.write_all(&recipe).unwrap();
                socket.write_all(b"a").unwrap();
            }
            "kill" | "term" => {
                read();
                let signal = match mode.as_str() {
                    "term" => libc::SIGTERM,
                    _ => libc::SIGKILL,
                };
                // SAFETY: takes no pointers, and ends this process.
                unsafe { libc::raise(signal) };
            }
            // Ends as the kernel ends a child that has used up its CPU time.
            "overtime" => {
                read();
                // SAFETY: takes no pointers, and ends this process.
                unsafe { libc::raise(libc::SIGXCPU) };
            }
            "crash" => {
                read();
                eprintln!("the last words");
                std::process::abort();
            }
            // Sends a report of how the child is confined, instead of the output.
            "report" => {
                read();
                socket.write_all(report().as_bytes()).unwrap();
            }
            "more" => {
                read();
                socket.write_all(&vec![b'x'; 1 << 20]).unwrap();
            }
            // Sends as many bytes as the registry asked for, but the wrong ones.
            "wrong" => {
                read();
                let size = u64::from_le_bytes(asked[..8].try_into().unwrap());
                socket.write_all(&vec![b'x'; size as usize]).unwrap();
            }
            "spin" => loop {
                std::hint::spin_loop();
            },
            "hang" => {
                read();
                loop {
                    std::thread::park();
                }
            }
            "deaf" => loop {
                std::thread::park();
            },
            // Acts as a registry: starts a child of its own, and sends the pid of that child.
            "parent" => {
                let (worker, _socket) = start(&program("deaf"), &LIMITS, &patiently()).unwrap();
                socket.write_all(&worker.0.id().to_le_bytes()).unwrap();
                loop {
                    std::thread::park();
                }
            }
            // `says:RECIPE,LEAVES,WRITTEN` answers as `decompose` does, with the sizes RECIPE and
            // LEAVES, then writes WRITTEN bytes. A size given as `-` is not sent.
            mode if mode.starts_with("says:") => {
                read();
                let mut said = mode["says:".len()..].split(',').map(str::parse::<u64>);
                let mut head = Vec::new();
                for size in said.by_ref().take(2).flatten() {
                    head.extend(size.to_le_bytes());
                }
                let written = said.next().unwrap().unwrap();
                head.resize(head.len() + written as usize, 7);
                let _ = socket.write_all(&head);
            }
            mode => panic!("no such mode: {mode}"),
        }
        std::process::exit(0);
    }

    fn report() -> String {
        let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
        let limit = |name: &str| {
            let line = limits.lines().find(|l| l.starts_with(name)).unwrap();
            let values = line[name.len()..].split_whitespace();
            values.take(2).collect::<Vec<_>>().join("/")
        };
        // Listing the directory opens one more descriptor.
        let mut fds: Vec<u32> = std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .map(|n| n.parse().unwrap())
            .collect();
        fds.sort();
        let env: Vec<_> = std::env::vars_os().map(|(k, _)| k).collect();
        // SAFETY: takes no pointers.
        let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        [
            format!("memory {}", limit("Max address space")),
            format!("cpu {}", limit("Max cpu time")),
            format!("file {}", limit("Max file size")),
            format!("core {}", limit("Max core file size")),
            format!("fds {fds:?}"),
            format!("env {env:?}"),
            format!("nice {nice}"),
            format!(
                "oom {}",
                std::fs::read_to_string("/proc/self/oom_score_adj")
                    .unwrap()
                    .trim()
            ),
            format!("cwd {:?}", std::env::current_dir().unwrap()),
        ]
        .join("\n")
    }

    const LIMITS: Limits = Limits {
        wall: LONG,
        cpu: 33,
        memory: 3 << 30,
    };
    /// Longer than any of these children needs, even on a busy machine.
    const LONG: Duration = Duration::from_secs(3600);

    pub(crate) fn patiently() -> Until<'static> {
        Until {
            deadline: Instant::now() + LONG,
            stop: &|| false,
        }
    }

    /// Call [`run`] with a child in `mode`, for `size` bytes and with 1 MiB of leaves. Returns the
    /// bytes the child sent, and the result of [`run`].
    fn run_as(mode: &str, size: u64, wall: Duration, stop: &AtomicBool) -> (Vec<u8>, Result<()>) {
        let until = Until {
            deadline: Instant::now() + wall,
            stop: &|| stop.load(Ordering::Relaxed),
        };
        let mut leaves = std::iter::repeat_n(vec![7u8; 64 << 10], 16);
        let mut wrote = Vec::new();
        let ran = run(
            &program(mode),
            &LIMITS,
            &until,
            size,
            vec![1; 8],
            &mut || Ok(leaves.next()),
            &mut |b| {
                wrote.extend(b);
                Ok(())
            },
        );
        (wrote, ran)
    }

    /// The pids of this process's children, including those that have ended but are not reaped yet.
    fn children() -> Vec<u32> {
        let mut all = Vec::new();
        for entry in std::fs::read_dir("/proc").unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let Ok(pid) = name.parse() else { continue };
            // The process may have ended since the listing. In `stat`, the parent's pid follows the
            // name, in parentheses, and the state.
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            let parent = stat
                .rsplit_once(") ")
                .and_then(|(_, rest)| rest.split(' ').nth(1));
            if parent == Some(&std::process::id().to_string()) {
                all.push(pid);
            }
        }
        all
    }

    /// The child has only its three standard descriptors, and no environment except the one
    /// variable of these tests. It may write no file, and its memory and CPU time are bounded. Its
    /// priority is lower than the registry's, unless the registry already has the lowest one. When
    /// memory runs out, the child is the first process to be killed.
    #[test]
    fn a_child_is_confined() {
        // A descriptor the registry left inheritable, as a hand-over does for a moment.
        let (inheritable, _other) = std::io::pipe().unwrap();
        // SAFETY: clears the flag of a descriptor this test owns.
        unsafe { libc::fcntl(inheritable.as_raw_fd(), libc::F_SETFD, 0) };
        // SAFETY: takes no pointers.
        let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let (report, ran) = run_as("report", 1 << 20, LONG, &AtomicBool::new(false));
        // The report is shorter than the output the registry asked for.
        assert!(ran.is_err());
        let report = String::from_utf8(report).unwrap();
        let expected = [
            format!("memory {0}/{0}", LIMITS.memory),
            format!("cpu {}/{}", LIMITS.cpu, LIMITS.cpu + 1),
            "file 0/0".into(),
            "core 0/0".into(),
            // Descriptor 0 is the socket. Descriptor 3 is the one that lists the directory.
            "fds [0, 1, 2, 3]".into(),
            format!("env [{MODE:?}]"),
            format!("nice {}", (nice + 10).min(19)),
            "oom 1000".into(),
            "cwd \"/\"".into(),
        ];
        assert_eq!(report.lines().collect::<Vec<_>>(), expected);
    }

    /// The rebuild fails if the child crashes, writes too much or refuses its recipe. The error
    /// says what the child did.
    #[test]
    fn a_failing_child_fails_the_rebuild() {
        let stop = AtomicBool::new(false);
        let failed = |mode, size| {
            let (wrote, ran) = run_as(mode, size, LONG, &stop);
            assert!(wrote.len() as u64 <= size, "{mode}");
            format!("{:#}", ran.unwrap_err())
        };
        let why = failed("crash", 10);
        assert!(
            why.contains("signal: 6") && why.contains("the last words"),
            "{why}"
        );
        let why = failed("more", 10);
        assert!(why.contains("more than 10 bytes"), "{why}");
        // The blob ends before the lengths of its leaves.
        let why = failed("rebuild", 10);
        assert!(why.starts_with("a recipe blob is too short"), "{why}");
    }

    /// A child that uses more CPU time than its limit gets a different error from a child that
    /// something else killed.
    #[test]
    fn a_child_past_its_cpu_time_is_told_apart() {
        let limits = Limits { cpu: 1, ..LIMITS };
        let ended = |mode: &str| {
            let (none, out) = (&mut || Ok(None), &mut |_: &[u8]| Ok(()));
            run(
                &program(mode),
                &limits,
                &patiently(),
                1,
                Vec::new(),
                none,
                out,
            )
            .unwrap_err()
        };
        assert!(ended("spin").is::<OverLimit>());
        for mode in ["kill", "term"] {
            assert!(
                ended(mode).downcast_ref::<Failed>().unwrap().killed,
                "{mode}"
            );
        }
    }

    /// A child that runs past its time is killed and reaped, whether it read everything it was sent
    /// or none of it. So is the child of a rebuild that is told to stop.
    #[test]
    fn a_child_is_killed_and_reaped() {
        if vk_testchild::rerun_alone(
            "artifacts::rebuild::worker::tests::a_child_is_killed_and_reaped",
        ) {
            return;
        }
        // Another child, which ends and which the rebuild must not reap. During a hand-over, the
        // new release may be such a child.
        let mut other = Command::new("true").spawn().unwrap();
        // On a busy machine, the time may be up while the child is still being started. That child
        // is reaped only after `run` has returned.
        let until_alone = |mode| {
            let patience = Instant::now() + LONG;
            while children() != [other.id()] {
                assert!(Instant::now() < patience, "{mode}: {:?}", children());
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        for mode in ["hang", "deaf"] {
            let stop = AtomicBool::new(false);
            let (_, ran) = run_as(mode, 10, Duration::from_millis(300), &stop);
            let why = format!("{:#}", ran.unwrap_err());
            assert!(why.contains("took too long"), "{why}");
            until_alone(mode);

            let ran = std::thread::scope(|s| {
                let run = s.spawn(|| run_as(mode, 10, LONG, &stop));
                let patience = Instant::now() + LONG;
                while children().len() < 2 {
                    assert!(Instant::now() < patience, "no child");
                    std::thread::yield_now();
                }
                stop.store(true, Ordering::Relaxed);
                run.join().unwrap().1
            });
            assert!(ran.unwrap_err().is::<Stopped>());
            until_alone(mode);
        }
        assert!(other.wait().unwrap().success());
    }

    /// No child is started for a rebuild that was told to stop or is out of time.
    #[test]
    fn no_child_is_started_too_late() {
        // This test runs in a process of its own, so that no other test starts a child meanwhile.
        if vk_testchild::rerun_alone(
            "artifacts::rebuild::worker::tests::no_child_is_started_too_late",
        ) {
            return;
        }
        let (thread, asked) = mpsc::channel();
        *SPAWNER.lock().unwrap() = Some(thread);
        let why = |deadline, stop: bool| {
            let stop = &|| stop;
            let started = start(&program("deaf"), &LIMITS, &Until { deadline, stop });
            started.err().unwrap()
        };
        let later = Instant::now() + LONG;
        assert!(why(later, true).is::<Stopped>());
        let late = why(Instant::now(), false);
        assert!(format!("{late:#}").contains("took too long"));
        assert!(asked.try_recv().is_err(), "a child was asked for");
    }

    /// A rebuild may end while its child is being started, even at the moment when the child is
    /// handed over. That child is killed and reaped.
    #[test]
    fn a_child_started_too_late_is_killed_and_reaped() {
        // This test runs in a process of its own, so that no other test starts a child meanwhile.
        if vk_testchild::rerun_alone(
            "artifacts::rebuild::worker::tests::a_child_started_too_late_is_killed_and_reaped",
        ) {
            return;
        }
        let (thread, asked) = mpsc::channel();
        *SPAWNER.lock().unwrap() = Some(thread);
        // Once the child has been asked for, start it and hand it over, then stop the rebuild.
        let stop = || {
            let Ok((mut cmd, reply)) = asked.try_recv() else {
                return false;
            };
            let child = cmd.spawn().map(Worker);
            assert!(child.is_ok() && children().len() == 1);
            assert!(reply.send(child).is_ok());
            true
        };
        let until = Until {
            deadline: Instant::now() + LONG,
            stop: &stop,
        };
        let started = start(&program("deaf"), &LIMITS, &until);
        assert!(started.err().unwrap().is::<Stopped>());
        assert_eq!(children(), [0; 0]);

        // The rebuild is stopped before the child is started. The rebuild then waits for the child.
        let stop = || {
            let Ok((mut cmd, reply)) = asked.try_recv() else {
                return false;
            };
            std::thread::spawn(move || {
                std::thread::sleep(2 * TICK);
                let child = cmd.spawn().map(Worker);
                assert!(child.is_ok() && reply.send(child).is_ok());
            });
            true
        };
        let until = Until {
            deadline: Instant::now() + LONG,
            stop: &stop,
        };
        let started = start(&program("deaf"), &LIMITS, &until);
        assert!(started.err().unwrap().is::<Stopped>());
        assert_eq!(children(), [0; 0]);
    }

    /// The thread that starts children is replaced if it is gone.
    #[test]
    fn children_start_after_their_thread_is_gone() {
        // This test runs in a process of its own: when it replaces the thread, the children that
        // the old thread started for other tests would be killed.
        if vk_testchild::rerun_alone(
            "artifacts::rebuild::worker::tests::children_start_after_their_thread_is_gone",
        ) {
            return;
        }
        *SPAWNER.lock().unwrap() = Some(mpsc::channel().0);
        for _ in 0..2 {
            assert!(start(&program("deaf"), &LIMITS, &patiently()).is_ok());
        }
    }

    /// A child does not outlive the registry, even if the registry is killed and cannot stop the
    /// child.
    #[test]
    fn a_child_dies_with_the_registry() {
        let (registry, mut socket) = start(&program("parent"), &LIMITS, &patiently()).unwrap();
        let mut pid = [0; 4];
        socket.read_exact(&mut pid).unwrap();
        // SAFETY: takes no pointers.
        let child = unsafe {
            libc::syscall(
                libc::SYS_pidfd_open,
                u32::from_le_bytes(pid) as libc::pid_t,
                0,
            )
        };
        assert!(child >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: just opened, and nothing else owns it.
        let child = unsafe { OwnedFd::from_raw_fd(child as libc::c_int) };
        // A pidfd is ready to read once its process has ended.
        assert!(!poll_one(&child, libc::POLLIN, TICK).unwrap());
        drop(registry);
        let patience = Instant::now() + LONG;
        while !poll_one(&child, libc::POLLIN, TICK).unwrap() {
            assert!(Instant::now() < patience, "the child is still there");
        }
    }

    /// A child keeps running after the thread that asked for it has ended, as the threads of a pool
    /// do.
    #[test]
    fn a_child_outlives_the_thread_that_started_it() {
        let (mut worker, mut socket) =
            std::thread::spawn(|| start(&program("more"), &LIMITS, &patiently()))
                .join()
                .unwrap()
                .unwrap();
        // The child answers only once the registry has shut down its side of the socket.
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let mut wrote = Vec::new();
        socket.read_to_end(&mut wrote).unwrap();
        assert_eq!(wrote.len(), 1 << 20);
        assert!(worker.0.wait().unwrap().success());
    }
}
