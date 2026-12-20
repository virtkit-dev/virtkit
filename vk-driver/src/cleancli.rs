//! `vk clean`: gathers what [`crate::clean`] offers, reads the selection on the terminal, and
//! carries it out through `vk delete`, `vk reset` and a `vk gc --all-unused` pass.

use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};

use crate::clean::{self, Caches, Item, Plan};
use crate::config::Config;
use crate::lifecycle;
use crate::term::{self, Press};
use crate::vmlist::{self, Kind};
use crate::vms;

pub fn clean(cfg: &Config, dry_run: bool, o: lifecycle::Opts) -> ExitCode {
    if !crate::dev::on_terminal() {
        eprintln!(
            "vk: clean asks what to remove and needs a terminal; without one, use `vk delete`, \
             `vk reset`, `vk gc` or `vk clean --stale --yes`"
        );
        return crate::exit_code(2);
    }
    let state_dir = match crate::run::located_cache_root(cfg) {
        Ok(d) => d,
        Err(e) => return crate::fail(&e, 2),
    };
    eprintln!("virtkit: measuring what the VMs and the caches hold");
    let mut items = match items() {
        Ok(items) => items,
        Err(e) => return crate::fail(&e, 2),
    };
    clean::order(&mut items);
    let caches = gc_pass(cfg, &state_dir, true)
        .map(|sum| Caches {
            parts: sum.categories(),
            images: (sum.dev_images().iter())
                .chain(sum.run_images())
                .map(|(dir, bytes)| (vms::canonical(dir), *bytes))
                .collect(),
        })
        .unwrap_or_default();
    let home = std::env::var_os("HOME").map(|h| vms::canonical(Path::new(&h)));
    print!("{}", clean::render(&items, &caches, home.as_deref()));
    if !items.iter().any(|i| i.at_rest) && caches.total() == 0 {
        println!("nothing to clean");
        return ExitCode::SUCCESS;
    }
    eprint!("{}", clean::hint(&items, &caches));
    // Raw mode turns SIGINT into a key; the others would leave the terminal raw.
    if let Some(saved) = term::current_termios(libc::STDIN_FILENO) {
        term::catch_terminating_signals(saved);
    }
    let nothing_removed = |code: u8| {
        eprintln!("vk: nothing was removed");
        ExitCode::from(code)
    };
    let stdin = libc::STDIN_FILENO;
    let mut line = Line::new("select> ");
    let plan = match select(&mut line, stdin, &items, &caches) {
        Ok(Outcome::Done(plan)) => plan,
        Ok(stopped) => return nothing_removed(stopped.status(false)),
        Err(e) => return crate::fail(&e, 1),
    };
    eprint!("{}", clean::summary(&plan, &items, &caches));
    if dry_run {
        eprintln!("vk: dry run: nothing was removed");
        return ExitCode::SUCCESS;
    }
    match confirm(&mut line, stdin) {
        Ok(Outcome::Done(true)) => {}
        Ok(stopped) => return nothing_removed(stopped.status(true)),
        Err(e) => {
            eprintln!("vk: {e:#}");
            return nothing_removed(1);
        }
    }
    let watched = watched_dirs(cfg, &state_dir);
    let before = free_space(&watched);
    let ok = carry_out(&plan, &items, cfg, &state_dir, o);
    let freed = (free_space(&watched).iter().zip(&before))
        .filter_map(|(after, before)| Some(after.as_ref()?.saturating_sub(*before.as_ref()?)))
        .fold(0u64, u64::saturating_add);
    println!(
        "virtkit: clean freed {}",
        vk_accounting::usage::fmt_compact(freed)
    );
    match ok {
        true => ExitCode::SUCCESS,
        false => crate::exit_code(1),
    }
}

/// Parse `--older-than` in seconds. Accept days (`7d`) and the units supported by
/// [`crate::config::parse_duration`] (`90s`, `10m`, `12h`).
pub fn parse_age(text: &str) -> std::result::Result<u64, String> {
    let bad = || "expected a duration such as 90s, 10m, 12h or 7d".to_string();
    match text.strip_suffix('d') {
        Some(days) => (days.parse::<u64>().map_err(|_| bad())).map(|d| d.saturating_mul(86_400)),
        None => (crate::config::parse_duration(text).map_err(|_| bad())).map(|d| d.as_secs()),
    }
}

/// Preview the runs from [`select_regenerable`]. Removal requires `--yes` or
/// confirmation at a terminal.
pub fn regenerable(
    older_than: Option<u64>,
    yes: bool,
    dry_run: bool,
    o: lifecycle::Opts,
) -> ExitCode {
    let items = match items() {
        Ok(items) => items,
        Err(e) => return crate::fail(&e, 2),
    };
    // Even a directory vk created can hold compose `persist` data.
    // Only the interactive table may discard a bundle's machine.
    let picked = select_regenerable(&items, older_than, |i| {
        crate::regen::classify(&i.dir, crate::regen::Machine::Keep).is_ok()
    });
    if picked.is_empty() {
        println!("nothing to clean");
        return ExitCode::SUCCESS;
    }
    let width = picked
        .iter()
        .map(|i| i.name.chars().count())
        .max()
        .unwrap_or(0);
    let total = (picked.iter()).fold(0u64, |t, i| t.saturating_add(i.disk_bytes.unwrap_or(0)));
    let total = vk_accounting::usage::fmt_compact(total);
    let mut preview = match picked.len() {
        1 => format!("delete 1 run that its command makes afresh ({total}):\n"),
        n => format!("delete {n} runs that their commands make afresh ({total}):\n"),
    };
    for i in &picked {
        preview.push_str(&format!(
            "  {:<width$}  {:>6}  {}\n",
            i.name,
            vk_run::devlist::fmt_size(i.disk_bytes),
            i.dir.display()
        ));
    }
    eprint!("{preview}");
    if dry_run {
        eprintln!("vk: dry run: nothing was removed");
        return ExitCode::SUCCESS;
    }
    if !yes {
        if !crate::dev::on_terminal() {
            eprintln!("vk: use --yes to remove them without asking. Nothing was removed.");
            return crate::exit_code(1);
        }
        match crate::dev::ask_on_terminal("go ahead?") {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("vk: nothing was removed");
                return crate::exit_code(1);
            }
            Err(e) => return crate::fail(&e, 1),
        }
    }
    // Activity during the prompt can put a run below the idle threshold.
    let now = std::time::SystemTime::now();
    let (picked, used): (Vec<&Item>, Vec<&Item>) = (picked.into_iter())
        .partition(|i| older_than.is_none_or(|age| idle_at_least(&i.dir, age, now, i.idle_secs)));
    for i in &used {
        eprintln!("vk: {} was used meanwhile: kept", i.name);
    }
    let refs: Vec<OsString> = picked.iter().map(|i| OsString::from(&i.name)).collect();
    let dirs: Vec<lifecycle::Picked> = (picked.iter())
        .map(|i| lifecycle::Picked {
            dir: i.dir.clone(),
            id: Some(i.id),
        })
        .collect();
    let o = lifecycle::Opts {
        regenerable: lifecycle::Regen::All,
        ..o
    };
    match lifecycle::delete_each(&refs, &dirs, o) {
        true => ExitCode::SUCCESS,
        false => crate::exit_code(1),
    }
}

/// Select regenerable runs at rest. With `older_than`, require at least that many
/// seconds of recorded idle time.
fn select_regenerable(
    items: &[Item],
    older_than: Option<u64>,
    regenerable: impl Fn(&Item) -> bool,
) -> Vec<&Item> {
    (items.iter())
        .filter(|i| i.run && i.at_rest)
        .filter(|i| older_than.is_none_or(|age| i.idle_secs.is_some_and(|idle| idle >= age)))
        .filter(|i| regenerable(i))
        .collect()
}

/// Recheck the `age` threshold in seconds against the latest activity stamp.
/// Stamp updates are best-effort. Without a readable stamp, use the listed idle
/// time, which can come from the last boot on older versions of vk.
fn idle_at_least(dir: &Path, age: u64, now: std::time::SystemTime, listed: Option<u64>) -> bool {
    match crate::run::last_active(dir) {
        Some(t) => now
            .duration_since(t)
            .is_ok_and(|idle| idle.as_secs() >= age),
        None => listed.is_some_and(|idle| idle >= age),
    }
}

/// The table's status of a run whose state dir `kept` keeps: the entry is enough.
fn kept_status(kept: &crate::regen::Kept) -> String {
    match &kept.entry {
        Some(entry) => format!("kept: holds {}", entry.display()),
        None => format!("kept: {}", kept.why),
    }
}

/// The host's VMs as `vk list` finds them, measured, as the table's items: those whose state
/// `vk delete` removes whole, plus runs in caller-chosen dirs. At rest, the latter get
/// a number only if [`crate::regen`] accepts the dir. Otherwise the table shows the first
/// offending entry or the reason. Save each dir's identity to reject a replacement at the
/// same path while waiting for confirmation.
fn items() -> Result<Vec<Item>> {
    let rows = vms::list_rows(vms::ListOpts {
        sizes: true,
        ..Default::default()
    })?;
    let now = std::time::SystemTime::now();
    let items =
        rows.into_iter()
            .filter(|r| r.parent.is_none())
            .filter_map(|r| {
                let own = lifecycle::deletes_dir(&r.state_dir, r.kind);
                if !own && r.kind != Kind::Run {
                    return None;
                }
                let dir = vms::canonical(&r.state_dir);
                // Gone since it was listed: nothing of it to remove.
                let m = std::fs::symlink_metadata(&dir).ok()?;
                // A run below it holds it: nothing of it goes, so it gets no number.
                let in_use = (r.status == vmlist::STOPPED || r.status == vmlist::NEVER_BOOTED)
                    && in_use_below(&dir);
                let stopped = r.status == vmlist::STOPPED && !in_use;
                let at_rest_now = !in_use && (stopped || r.status == vmlist::NEVER_BOOTED);
                // Classified only at rest: a running VM is still writing there.
                let (regenerable, machine, kept) = match (own, at_rest_now) {
                    (true, _) | (false, false) => (false, false, None),
                    (false, true) => {
                        match crate::regen::classify(&dir, crate::regen::Machine::Discard) {
                            Ok(m) => (true, m.machine, None),
                            Err(why) => (false, false, Some(why)),
                        }
                    }
                };
                let images = (r.kind == Kind::Dev && stopped)
                    .then(|| crate::dev::prune::breakdown(&r.state_dir).images)
                    .filter(|bytes| *bytes > 0);
                // A run of a `vk` older than the activity stamp left only its last boot.
                let idle_secs = crate::run::last_active(&r.state_dir)
                    .and_then(|t| now.duration_since(t).ok())
                    .map(|d| d.as_secs())
                    .or(r.last_boot_secs);
                let workspace_gone = r.project.as_deref().is_some_and(|w| {
                    crate::dev::list::gone(w) && w.parent().is_some_and(Path::exists)
                });
                Some(Item {
                    name: r.name,
                    at_rest: at_rest_now && kept.is_none(),
                    status: match (in_use, &kept) {
                        (true, _) => IN_USE_BELOW.into(),
                        (false, Some(why)) => kept_status(why),
                        (false, None) => r.status,
                    },
                    dir,
                    id: (m.dev(), m.ino()),
                    disk_bytes: r.disk_bytes,
                    images,
                    idle_secs,
                    workspace: r.project,
                    workspace_gone,
                    run: r.kind == Kind::Run,
                    regenerable,
                    machine,
                })
            })
            .collect();
    Ok(items)
}

/// The status of a VM at rest whose state dir a run below it holds.
const IN_USE_BELOW: &str = "in use below";

/// Whether a run on the state dir `dir` or below it holds it, which its deletion and reset
/// refuse. Makes nothing.
fn in_use_below(dir: &Path) -> bool {
    vk_fs::open_dir(dir).is_ok_and(|d| crate::run::in_use_below(dir, std::os::fd::AsFd::as_fd(&d)))
}

/// How the reader left a prompt.
#[derive(Debug, PartialEq, Eq)]
enum Outcome<T> {
    Done(T),
    /// Escape, Ctrl-D on an empty line, end of input, or `q` at the selection
    Quit,
    /// Ctrl-C, which raw mode delivers as a key rather than as SIGINT
    Interrupted,
}

impl<T> Outcome<T> {
    /// The exit status of stopping here: Ctrl-C is 130 at either prompt, and anything else
    /// is 0 at the selection and 1 at the confirmation, where it declines.
    fn status(&self, confirming: bool) -> u8 {
        match (self, confirming) {
            (Outcome::Interrupted, _) => 130,
            (_, false) => 0,
            (_, true) => 1,
        }
    }
}

/// The selection and confirmation use ASCII prompts and text, so byte offsets
/// match screen columns.
struct Line {
    prompt: &'static str,
    text: String,
    cursor: usize,
    /// Kept from one key to the next, so a sequence split across reads still decodes.
    keys: term::Keys,
    /// `TERM=dumb`: read the line as typed, without editing.
    plain: bool,
}

impl Line {
    fn new(prompt: &'static str) -> Line {
        Line {
            prompt,
            text: String::new(),
            cursor: 0,
            keys: term::Keys::default(),
            plain: std::env::var_os("TERM").is_some_and(|t| t == "dumb"),
        }
    }

    fn edit(&mut self, key: Press) {
        match key {
            Press::Left => self.cursor = self.cursor.saturating_sub(1),
            Press::Right if self.cursor < self.text.len() => self.cursor += 1,
            Press::Home => self.cursor = 0,
            Press::End => self.cursor = self.text.len(),
            Press::ClearLine => {
                self.text.clear();
                self.cursor = 0;
            }
            Press::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.text.remove(self.cursor);
            }
            Press::Delete | Press::Eof if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            Press::Char(c) if c.is_ascii() => {
                self.text.insert(self.cursor, c);
                self.cursor += 1;
            }
            // Dropping an unsupported separator could turn two row numbers into one.
            Press::NonAscii => self.edit(Press::Char('?')),
            Press::Tab => self.edit(Press::Char(' ')),
            _ => {}
        }
    }

    /// Leave the last column blank to prevent wrapping. Scroll long lines to keep
    /// the cursor and some following text visible.
    fn draw(&self, cols: usize) -> String {
        let room = cols.saturating_sub(1);
        let prompt = &self.prompt[..self.prompt.len().min(room)];
        let width = room - prompt.len();
        let after = (self.text.len() - self.cursor).min(width / 4);
        let start = (self.cursor + 1 + after)
            .saturating_sub(width.max(1))
            .min(self.cursor);
        let end = (start + width).min(self.text.len());
        let visible = &self.text[start..end];
        let col = prompt.len() + self.cursor - start + 1;
        format!("\r\x1b[K{prompt}{visible}\x1b[{col}G")
    }

    /// Read a line from the terminal `fd` into `text`. A resize shows at the next key.
    fn read(&mut self, fd: libc::c_int) -> Result<Outcome<()>> {
        if self.plain {
            return self.read_plain(fd);
        }
        let _raw = vk_core::pty::RawModeGuard::enable(fd)?;
        loop {
            let cols = match vk_core::pty::get_winsize(libc::STDERR_FILENO) {
                Ok((_, cols)) if cols > 0 => usize::from(cols),
                _ => 80,
            };
            eprint!("{}", self.draw(cols));
            let ended = match term::read_key(fd, &mut self.keys)? {
                Some(Press::Enter) => Outcome::Done(()),
                Some(Press::Interrupt) => Outcome::Interrupted,
                Some(Press::Eof) if !self.text.is_empty() => {
                    self.edit(Press::Eof);
                    continue;
                }
                None | Some(Press::Escape | Press::Eof) => Outcome::Quit,
                Some(key) => {
                    self.edit(key);
                    continue;
                }
            };
            eprint!("\r\n");
            return Ok(ended);
        }
    }

    /// The line as the terminal's own line discipline reads it, its non-ASCII characters
    /// each a `?` as in the editor, so they are rejected rather than ending the prompt.
    fn read_plain(&mut self, fd: libc::c_int) -> Result<Outcome<()>> {
        eprint!("{}", self.prompt);
        let mut bytes = Vec::new();
        loop {
            let mut byte = 0u8;
            // SAFETY: a one-byte buffer this function owns.
            match unsafe { libc::read(fd, (&raw mut byte).cast(), 1) } {
                1 if byte == b'\n' => break,
                1 => bytes.push(byte),
                0 if bytes.is_empty() => {
                    eprintln!();
                    return Ok(Outcome::Quit);
                }
                0 => break,
                _ => {
                    let e = std::io::Error::last_os_error();
                    if e.kind() != std::io::ErrorKind::Interrupted {
                        return Err(e.into());
                    }
                }
            }
        }
        self.text = (bytes.iter())
            .filter(|b| !(0x80..0xc0).contains(*b))
            .map(|&b| if b.is_ascii() { char::from(b) } else { '?' })
            .collect();
        self.cursor = self.text.len();
        Ok(Outcome::Done(()))
    }
}

/// Read the selection from the terminal `fd`, keeping a rejected one in the editor for
/// correction.
fn select(
    line: &mut Line,
    fd: libc::c_int,
    items: &[Item],
    caches: &Caches,
) -> Result<Outcome<Plan>> {
    loop {
        match line.read(fd).context("reading the answer")? {
            Outcome::Done(()) => {}
            Outcome::Quit => return Ok(Outcome::Quit),
            Outcome::Interrupted => return Ok(Outcome::Interrupted),
        }
        match clean::parse(&line.text, items, caches) {
            Ok(Some(plan)) => return Ok(Outcome::Done(plan)),
            Ok(None) => return Ok(Outcome::Quit),
            Err(e) => eprintln!("vk: {e:#}"),
        }
    }
}

/// Reuse the editor for confirmation. Accept only `y`, `Y` or `yes`.
fn confirm(line: &mut Line, fd: libc::c_int) -> Result<Outcome<bool>> {
    line.prompt = "virtkit: go ahead? [y/N] ";
    line.edit(Press::ClearLine);
    // Discard pasted input and keys typed during the summary before asking. Input that
    // cannot be discarded could answer the question, so that is an error, nothing removed.
    // SAFETY: tcflush only discards the fd's pending input.
    if unsafe { libc::tcflush(fd, libc::TCIFLUSH) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("discarding what was typed before the confirmation");
    }
    line.keys = term::Keys::default();
    Ok(match line.read(fd).context("reading the answer")? {
        Outcome::Done(()) => Outcome::Done(matches!(line.text.trim(), "y" | "Y" | "yes")),
        Outcome::Quit => Outcome::Quit,
        Outcome::Interrupted => Outcome::Interrupted,
    })
}

/// Delete, then reset, then collect the caches, each through its own command's code and
/// checks; whether all of it went through.
fn carry_out(
    plan: &Plan,
    items: &[Item],
    cfg: &Config,
    state_dir: &Path,
    o: lifecycle::Opts,
) -> bool {
    let mut ok = true;
    let picked = |set: &std::collections::BTreeSet<usize>| -> Vec<&Item> {
        set.iter().filter_map(|&i| items.get(i)).collect()
    };
    let deleted = picked(&plan.delete);
    if !deleted.is_empty() {
        let refs: Vec<OsString> = deleted.iter().map(|i| OsString::from(&i.name)).collect();
        let dirs: Vec<lifecycle::Picked> = (deleted.iter())
            .map(|i| lifecycle::Picked {
                dir: i.dir.clone(),
                id: Some(i.id),
            })
            .collect();
        // Delete separately so a refusal, e.g. for a nested run, leaves the others eligible.
        // Caller-chosen dirs must pass the regenerability check.
        let o = lifecycle::Opts {
            regenerable: lifecycle::Regen::Foreign,
            ..o
        };
        ok &= lifecycle::delete_each(&refs, &dirs, o);
    }
    for item in picked(&plan.reset) {
        let options = crate::dev::prune::Options::images_confirmed();
        // By its state dir, so a name taken by another VM since cannot redirect it, and only
        // while that is the dir it was picked by.
        match lifecycle::reset(item.dir.as_os_str(), Some(item.id), &options) {
            Ok(report) => print!("{report}"),
            Err(e) => {
                eprintln!("vk: {}: {e:#}", item.name);
                ok = false;
            }
        }
    }
    if plan.caches {
        match gc_pass(cfg, state_dir, false) {
            Some(sum) => print!("{}", sum.render()),
            None => ok = false,
        }
    }
    ok
}

/// A manual `vk gc --all-unused` pass, or with `dry_run` what it would reclaim; `None` when a
/// background pass holds the lock past the wait a manual one gives it.
fn gc_pass(cfg: &Config, state_dir: &Path, dry_run: bool) -> Option<crate::gc::Summary> {
    let pass = crate::autogc::lock(state_dir, crate::autogc::MANUAL_WAIT);
    if let crate::autogc::Pass::Busy = pass {
        eprintln!(
            "virtkit: gc: a background pass is running (log {}); the caches are left to it",
            crate::autogc::log_path(state_dir).display()
        );
        return None;
    }
    let req = crate::gc::Request {
        dry_run,
        all_unused: true,
        auto: false,
        image_idle: crate::image::EVICT_GRACE,
        checkout_idle: crate::image::EVICT_GRACE,
    };
    let sum = crate::gc::run(cfg, state_dir, &req);
    if !dry_run {
        crate::autogc::finished(state_dir, sum.complete, sum.still_short);
    }
    drop(pass);
    Some(sum)
}

/// One directory on each filesystem a clean frees space on: the dev and run state bases, the
/// image caches and the checkouts.
fn watched_dirs(cfg: &Config, state_dir: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [
        crate::dev::plan::dev_state_base().ok(),
        crate::names::run_base().ok(),
        Some(state_dir.to_path_buf()),
        Some(cfg.checkout_root()),
    ]
    .into_iter()
    .flatten()
    .filter(|d| d.exists())
    .collect();
    let mut seen = Vec::new();
    dirs.retain(|d| match vk_accounting::usage::fs_id(d) {
        Some(id) if seen.contains(&id) => false,
        Some(id) => {
            seen.push(id);
            true
        }
        None => false,
    });
    dirs
}

/// The space available on each of `dirs`' filesystems; `None` where it cannot be read.
fn free_space(dirs: &[PathBuf]) -> Vec<Option<u64>> {
    dirs.iter()
        .map(|d| vk_accounting::usage::fs_space(d).ok().map(|s| s.avail))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages_take_days_and_shorter_units() {
        assert_eq!(parse_age("7d"), Ok(7 * 86_400));
        assert_eq!(parse_age("0d"), Ok(0));
        assert_eq!(parse_age("12h"), Ok(12 * 3_600));
        assert_eq!(parse_age("90s"), Ok(90));
        assert_eq!(parse_age(&format!("{}d", u64::MAX)), Ok(u64::MAX));
        for bad in ["d", "7days", "-1d", "", "1.5d"] {
            assert!(parse_age(bad).is_err(), "{bad}");
        }
    }

    fn run(name: &str, status: &str, idle: Option<u64>) -> Item {
        Item {
            name: name.into(),
            dir: PathBuf::from("/state").join(name),
            id: (0, 0),
            status: status.into(),
            at_rest: status != "running",
            disk_bytes: Some(1),
            images: None,
            idle_secs: idle,
            workspace: None,
            workspace_gone: false,
            run: true,
            regenerable: false,
            machine: false,
        }
    }

    /// A never-booted run with no idle time qualifies only without `--older-than`.
    #[test]
    fn regenerable_selects_idle_runs_at_rest() {
        let dev = Item {
            run: false,
            ..run("dev", "stopped", Some(9 * 86_400))
        };
        let items = vec![
            run("old", "stopped", Some(9 * 86_400)),
            run("recent", "stopped", Some(3_600)),
            run("never", "never booted", None),
            run("up", "running", Some(9 * 86_400)),
            run("mixed", "stopped", Some(9 * 86_400)),
            dev,
        ];
        let names = |older: Option<u64>| -> Vec<String> {
            select_regenerable(&items, older, |i| i.name != "mixed")
                .into_iter()
                .map(|i| i.name.clone())
                .collect()
        };
        assert_eq!(names(None), ["old", "recent", "never"]);
        assert_eq!(names(Some(7 * 86_400)), ["old"]);
    }

    /// A recent activity stamp overrides the idle time shown in the listing.
    #[test]
    fn idleness_reads_the_activity_stamp_again() {
        let tmp = crate::testutil::scratch("idle");
        let dir = &tmp.0;
        let stamp = dir.join(crate::run::ACTIVE_STAMP);
        let now = std::time::SystemTime::now();
        let (week, ten_days) = (7 * 86_400, 10 * 86_400);
        let f = std::fs::File::create(&stamp).unwrap();
        f.set_modified(now - std::time::Duration::from_secs(ten_days))
            .unwrap();
        assert!(idle_at_least(dir, week, now, Some(ten_days)));
        f.set_modified(now).unwrap();
        assert!(!idle_at_least(dir, week, now, Some(ten_days)));
        std::fs::remove_file(&stamp).unwrap();
        // Older versions of vk recorded only the last boot.
        assert!(idle_at_least(dir, week, now, Some(ten_days)));
        assert!(!idle_at_least(dir, week, now, None), "never booted");
    }

    #[test]
    fn a_kept_dir_shows_the_entry_that_keeps_it() {
        let kept = crate::regen::Kept {
            entry: Some(PathBuf::from("a, b.lock")),
            why: "which vk did not write".into(),
        };
        assert_eq!(kept_status(&kept), "kept: holds a, b.lock");
        let kept = crate::regen::Kept::from("no run.json".to_string());
        assert_eq!(kept_status(&kept), "kept: no run.json");
    }

    fn typed(text: &str) -> Line {
        let mut line = Line::new("select> ");
        line.plain = false;
        for c in text.chars() {
            line.edit(Press::Char(c));
        }
        line
    }

    #[test]
    fn correct_a_range_without_retyping_the_action() {
        let mut line = typed("2-4 d");
        for key in [
            Press::Home,
            Press::Delete,
            Press::Char('1'),
            Press::Right,
            Press::Right,
            Press::Backspace,
            Press::Char('3'),
        ] {
            line.edit(key);
        }
        assert_eq!(line.text, "1-3 d");
        assert_eq!(line.cursor, 3);
        line.edit(Press::Home);
        line.edit(Press::Right);
        line.edit(Press::NonAscii);
        assert_eq!(line.text, "1?-3 d");
        line.edit(Press::ClearLine);
        assert_eq!((line.cursor, line.text.as_str()), (0, ""));
    }

    #[test]
    fn delete_keys_take_the_byte_under_the_cursor() {
        let mut line = typed("1 2");
        line.edit(Press::Delete);
        line.edit(Press::Eof);
        assert_eq!(
            (line.text.as_str(), line.cursor),
            ("1 2", 3),
            "nothing under it"
        );
        line.edit(Press::Left);
        line.edit(Press::Eof);
        assert_eq!((line.text.as_str(), line.cursor), ("1 ", 2));
        line.edit(Press::Home);
        line.edit(Press::Delete);
        line.edit(Press::Tab);
        assert_eq!(
            (line.text.as_str(), line.cursor),
            ("  ", 1),
            "Tab is a separator"
        );
    }

    #[test]
    fn a_long_line_scrolls_to_keep_the_cursor_in_view() {
        let mut line = typed("1 2 3 4 5 6");
        assert_eq!(line.draw(12), "\r\x1b[Kselect>  6\x1b[11G");
        assert_eq!(line.draw(80), "\r\x1b[Kselect> 1 2 3 4 5 6\x1b[20G");
        for _ in 0..5 {
            line.edit(Press::Left);
        }
        // the cursor on the `4`, which stays in view, with a column of what follows when
        // there is room for one
        assert_eq!(line.draw(12), "\r\x1b[Kselect> 3 4\x1b[11G");
        assert_eq!(line.draw(16), "\r\x1b[Kselect>  2 3 4 \x1b[14G");
        line.edit(Press::Home);
        assert_eq!(line.draw(12), "\r\x1b[Kselect> 1 2\x1b[9G");
        // Narrower than the prompt: the prompt is cut, and nothing wraps.
        assert_eq!(line.draw(5), "\r\x1b[Ksele\x1b[5G");
        assert_eq!(line.draw(0), "\r\x1b[K\x1b[1G");
    }

    /// A pseudo-terminal: what is written to the first fd is typed on the second.
    fn pty() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd;
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        // SAFETY: each fd is checked, then owned once.
        unsafe {
            let master = libc::posix_openpt(flags);
            assert!(master >= 0);
            assert_eq!(libc::grantpt(master), 0);
            assert_eq!(libc::unlockpt(master), 0);
            let slave = libc::ioctl(master, libc::TIOCGPTPEER, flags);
            assert!(slave >= 0);
            (
                std::os::fd::OwnedFd::from_raw_fd(master),
                std::os::fd::OwnedFd::from_raw_fd(slave),
            )
        }
    }

    /// Run `prompt` on a terminal where `early` was typed before it started and `keys` are
    /// typed once it reads in raw mode: after the confirmation has discarded what came before.
    /// Raw mode not seen within [`TYPIST_WAIT`] fails the test; the keys are typed then
    /// anyway, ending with Ctrl-C, so the prompt returns rather than hang.
    fn typing<T>(early: &[u8], keys: &'static [u8], prompt: impl FnOnce(i32) -> T) -> T {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let (master, slave) = pty();
        let mut master = std::fs::File::from(master);
        master.write_all(early).unwrap();
        let mut late = master.try_clone().unwrap();
        let watched = slave.try_clone().unwrap();
        let typist = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + TYPIST_WAIT;
            let raw = loop {
                // SAFETY: `termios` is plain old data, for which all-zero bytes are valid.
                let mut t: libc::termios = unsafe { std::mem::zeroed() };
                // SAFETY: a live fd and a writable `termios`.
                if unsafe { libc::tcgetattr(watched.as_raw_fd(), &mut t) } == 0
                    && t.c_lflag & libc::ICANON == 0
                {
                    break true;
                }
                if std::time::Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            };
            late.write_all(keys).unwrap();
            if !raw {
                late.write_all(b"\x03\r\n\x04").unwrap();
            }
            raw
        });
        let out = prompt(slave.as_raw_fd());
        assert!(
            typist.join().unwrap(),
            "the prompt did not read in raw mode within {TYPIST_WAIT:?}"
        );
        out
    }

    /// How long [`typing`] waits for the prompt to read.
    const TYPIST_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

    fn confirmed(early: &[u8], keys: &'static [u8]) -> Outcome<bool> {
        typing(early, keys, |fd| confirm(&mut typed(""), fd).unwrap())
    }

    #[test]
    fn only_y_or_yes_typed_after_the_question_goes_ahead() {
        assert_eq!(confirmed(b"", b"y\r"), Outcome::Done(true));
        assert_eq!(confirmed(b"", b"yes\r"), Outcome::Done(true));
        assert_eq!(confirmed(b"", b"n\r"), Outcome::Done(false));
        assert_eq!(confirmed(b"", b"\r"), Outcome::Done(false));
        assert_eq!(confirmed(b"", b"\x1b"), Outcome::Quit);
        assert_eq!(confirmed(b"", b"\x04"), Outcome::Quit);
        assert_eq!(confirmed(b"", b"\x03"), Outcome::Interrupted);
        // What was typed before the question, a pasted LF included, is dropped unread.
        assert_eq!(confirmed(b"y\n", b"\r"), Outcome::Done(false));
    }

    /// Input that cannot be discarded before the question might answer it.
    #[test]
    fn a_confirmation_that_cannot_discard_earlier_input_fails() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let (read, mut write) = std::io::pipe().unwrap();
        write.write_all(b"y\r").unwrap();
        assert!(confirm(&mut typed(""), read.as_raw_fd()).is_err());
    }

    #[test]
    fn the_selection_is_read_until_one_parses() {
        let caches = Caches {
            parts: vec![("images", 1 << 20)],
            images: Vec::new(),
        };
        let selected = |keys: &'static [u8]| {
            typing(b"", keys, |fd| {
                select(&mut typed(""), fd, &[], &caches).unwrap()
            })
        };
        let plan = Plan {
            caches: true,
            ..Plan::default()
        };
        assert_eq!(selected(b"1\r\x15c\r"), Outcome::Done(plan));
        assert_eq!(selected(b"q\r"), Outcome::Quit);
        assert_eq!(selected(b"\r"), Outcome::Quit);
        assert_eq!(selected(b"1\r\x03"), Outcome::Interrupted);
    }

    #[test]
    fn stopping_at_a_prompt_sets_the_exit_status() {
        assert_eq!(Outcome::<Plan>::Quit.status(false), 0);
        assert_eq!(Outcome::<Plan>::Interrupted.status(false), 130);
        assert_eq!(Outcome::Done(false).status(true), 1);
        assert_eq!(Outcome::<bool>::Quit.status(true), 1);
        assert_eq!(Outcome::<bool>::Interrupted.status(true), 130);
    }

    /// A state dir a run below it holds reads as in use; a free one does not.
    #[test]
    fn a_state_dir_held_below_reads_as_in_use() {
        if crate::testutil::rerun_alone("cleancli::tests::a_state_dir_held_below_reads_as_in_use") {
            return;
        }
        let homes = crate::testutil::Homes::new("clean-in-use");
        let dir = homes.dir().join("env");
        std::fs::create_dir_all(dir.join("inner")).unwrap();
        std::fs::write(dir.join(crate::run::HOLD_LOCK), b"").unwrap();
        assert!(!in_use_below(&dir));
        let below = crate::run::lock_state_dir(&dir.join("inner")).unwrap();
        assert!(in_use_below(&dir));
        drop(below);
        assert!(!in_use_below(&dir));
    }
}
