//! Folds published files in the background once they are old enough: `[artifacts.fold]`.
//!
//! The work is done in passes. A pass looks at every publication directory and folds the files that
//! are due, the oldest first. Most passes find nothing to do. They read one tag per directory,
//! because the process remembers when the next file of each directory is due.
//!
//! What it took a child process to find out about a file is also kept in the store, in [`TRIED`].
//! A restart then does not repeat that work, and a file that takes the registry down is not tried
//! for ever.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::super::dirs::{CURRENT, Directory};
use super::super::folds::{smallest, tag_at};
use super::super::objects::fold::Engine;
use super::super::rebuild::copies::is_full;
use super::super::rebuild::worker::{Until, is_short};
use super::super::{Artifacts, NoSpare, durable};
use super::run::{PER_FILE, in_words};
use super::{Left, WRITER_MAX};
use crate::{digest_hex, human_bytes};

/// The file, in the artifact store's root, that lists the files for which a child was started and
/// that are not folded.
const TRIED: &str = ".fold-tried";

/// To be changed when a release may fold files that the previous release left. The new release then
/// forgets the files that [`TRIED`] lists.
const WRITER: u32 = 1;

/// The most files that [`TRIED`] lists, and the most bytes it may have: a longer file is ignored.
const MAX_TRIED: usize = 50_000;
const MAX_TRIED_LEN: u64 = 64 << 20;

/// How many tries a file gets. A try is a child started for the file that did not lead to a fold.
/// Stopping the registry while it folds a file counts as a try, unless an update stops it: such a
/// stop cannot be told apart from a file that takes the registry down.
const TRIES: u32 = 3;

/// How long after a file's last try its tries are forgotten, so that the file is tried again. The
/// failure may have come from the host. A file that cannot be folded at all is not tried again.
const TRIED_FOR: Duration = Duration::from_secs(30 * 24 * 3600);

/// Why a pass ends when its store is no longer the one that the registry serves. Nothing more is
/// written to that store.
pub(crate) const DISPLACED: &str = "the store was replaced";

/// Why a file is in [`TRIED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Why {
    /// The last try began and never ended.
    Begun,
    /// Nothing in it can be decompressed, or the engine cannot take it.
    Unfit,
    NotWorth,
    Slow,
    Killed,
    /// It takes more of the store than background work may.
    TooMuch,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Try {
    why: Why,
    /// When the last try began or ended, in milliseconds since the epoch.
    at: u64,
    tries: u32,
}

impl Try {
    /// Whether the file gets no other try for now. A file that was not worth folding may get one
    /// more try once another file of its directory is folded, as the two may share content: see
    /// [`Passes::walk`].
    fn is_last(&self) -> bool {
        self.why == Why::Unfit || self.tries >= TRIES
    }
}

/// What [`TRIED`] holds.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Tried {
    /// How the process that wrote this folds files: see [`writer`].
    writer: String,
    /// The stamp of the last gc when this was written. `added` is what background work had added
    /// since that gc, so that a restart does not start that count again.
    #[serde(default)]
    gc: Option<String>,
    #[serde(default)]
    added: u64,
    /// By the hex digest of the file object.
    files: BTreeMap<String, Try>,
}

/// How this release folds files: [`WRITER`] and the engine it uses.
fn writer() -> String {
    format!("{WRITER}, {}", Engine::current())
}

/// The error when [`TRIED`] could not be written: no child may be started then.
#[derive(Debug)]
struct NotRecorded;

impl std::fmt::Display for NotRecorded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot write {TRIED}")
    }
}

impl std::error::Error for NotRecorded {}

impl Tried {
    /// What the store of `a` remembers. A damaged file is ignored. If the file was written by a
    /// release that folds in another way, the tries it lists are forgotten.
    fn load(a: &Artifacts) -> Tried {
        let at = a.store.root.join(TRIED);
        let read = || -> Option<Tried> {
            if at.stat().ok()?.size > MAX_TRIED_LEN {
                return None;
            }
            serde_json::from_slice(&at.read().ok()?).ok()
        };
        let mut tried = read().unwrap_or_default();
        a.restore_background(tried.gc.as_deref(), tried.added);
        if tried.writer != writer() {
            tried.files.clear();
            tried.writer = writer();
        }
        tried
    }

    /// Write this to the store, durably. The caller holds a [`super::super::Writing`].
    fn save(&mut self, a: &Artifacts) -> Result<()> {
        (self.gc, self.added) = a.background();
        let save = || {
            let at = a.store.root.hold(TRIED.as_ref());
            durable::replace(&at, &serde_json::to_vec(self)?, &a.store.uploads()?)
        };
        save().context(NotRecorded)
    }

    /// Record durably what is known of the file `hex`, or forget the file if `now` is `None`.
    /// Returns the files that were forgotten to make room for this one.
    fn set(&mut self, a: &Artifacts, hex: &str, now: Option<Try>) -> Result<Vec<String>> {
        let mut forgotten = Vec::new();
        match now {
            Some(t) => {
                self.files.insert(hex.to_string(), t);
                while self.files.len() > MAX_TRIED {
                    let others = self.files.iter().filter(|(h, _)| *h != hex);
                    let Some((oldest, _)) = others.min_by_key(|(_, t)| t.at) else {
                        break;
                    };
                    let oldest = oldest.clone();
                    self.files.remove(&oldest);
                    forgotten.push(oldest);
                }
            }
            None => {
                self.files.remove(hex);
            }
        }
        self.save(a)?;
        Ok(forgotten)
    }
}

/// A publication directory as a pass last saw it.
struct Seen {
    /// The digest of the directory's record at that time. Once the record is another, a pass looks
    /// at the directory again.
    record: String,
    /// When the next file of the directory is due, if one will be.
    next: Option<SystemTime>,
}

/// A file that is due to be folded.
struct Due {
    hex: String,
    size: u64,
    since: SystemTime,
    /// How many times it was tried.
    tries: u32,
    /// Where the file was found first: the index of its directory in [`Look::dirs`], and its names
    /// below that directory.
    dir: usize,
    names: Vec<String>,
}

/// A directory looked at by this pass.
struct Walked {
    dir: Directory,
    /// `<root>:<top>`.
    at: String,
    seen: Seen,
    /// The hex of its files that are due.
    due: Vec<String>,
}

/// What a pass found.
struct Look {
    now: SystemTime,
    dirs: Vec<Walked>,
    due: Vec<Due>,
    /// The hex digests of the files in `due`.
    named: HashSet<String>,
}

/// What a pass did.
#[derive(Default)]
struct Did {
    folded: HashSet<String>,
    added: u64,
    frees: u64,
    left: u64,
    failed: u64,
    /// The hex digests of the files found not worth folding.
    not_worth: HashSet<String>,
    /// Why the pass ended before its last file, if the log is to say so.
    ended: Option<String>,
    /// Whether the pass ended for lack of room.
    no_room: bool,
}

/// The passes of a process, one after the other, and what the process remembers between them.
pub(crate) struct Passes {
    after: Duration,
    clock: Box<dyn Fn() -> SystemTime + Send>,
    /// Loaded by the first pass, not before: a registry that hands over to this process may write
    /// [`TRIED`] until this process serves.
    tried: Option<Tried>,
    /// By `<root>:<top>`.
    seen: HashMap<String, Seen>,
    /// The hex digests of the files that need no other look, whatever directory names them.
    settled: HashSet<String>,
    /// How many times a file failed before any child was started.
    failures: HashMap<String, u32>,
    /// The gc stamp when this process last forgot the files that are gone.
    tidied: Option<Option<String>>,
    /// Why a file last had no room, and what [`Artifacts::fullness`] returned at that time.
    full: Option<(NoSpare, (Option<String>, u64))>,
    /// The lack of room last logged, and the gc stamp at that time. The same lack of room is logged
    /// again only after another gc.
    told: Option<(String, Option<String>)>,
    /// The lines already logged about what cannot be read: each is logged once.
    said: HashSet<String>,
}

impl Passes {
    pub(crate) fn new(after: Duration, clock: Box<dyn Fn() -> SystemTime + Send>) -> Self {
        Passes {
            after,
            clock,
            tried: None,
            seen: HashMap::new(),
            settled: HashSet::new(),
            failures: HashMap::new(),
            tidied: None,
            full: None,
            told: None,
            said: HashSet::new(),
        }
    }

    /// Have the next pass look at every directory again, because somebody else folded files.
    pub(crate) fn look_again(&mut self) {
        self.seen.clear();
    }

    /// Fold the files that are due in the store of `a`, one after the other, until `stopped` says
    /// why the pass must end. `say` is given each line for the log. A pass with nothing to do logs
    /// nothing.
    pub(crate) fn pass(
        &mut self,
        a: &Artifacts,
        stopped: &dyn Fn() -> Option<&'static str>,
        say: &dyn Fn(&str),
    ) {
        let handing_over = || a.handing_over().then_some("the registry is restarting");
        let stopped = || stopped().or_else(handing_over);
        if stopped().is_some() {
            return;
        }
        let mut tried = self.tried.take().unwrap_or_else(|| Tried::load(a));
        self.expire(&mut tried);
        self.tidy(a, &mut tried);
        let mut did = Did::default();
        let mut dirs = Vec::new();
        // Checked before any directory is walked: without room, a child would do its work for
        // nothing.
        match self.is_full(a) {
            Ok(None) => {
                let look = self.look(a, &tried, &stopped, say);
                self.fold(a, &mut tried, &look, &mut did, &stopped, say);
                dirs = look.dirs;
            }
            Ok(Some(why)) => (did.ended, did.no_room) = (Some(why.to_string()), true),
            Err(e) => (did.ended, did.no_room) = (Some(format!("{e:#}")), true),
        }
        for w in dirs {
            // A file that was not worth folding is still due if this pass did not come to it.
            let settled = |hex: &String| {
                self.settled.contains(hex)
                    || did.not_worth.contains(hex)
                    || tried.files.get(hex).is_some_and(Try::is_last)
            };
            let mut seen = w.seen;
            // A folded file is not settled either: it may make another file of its directory worth
            // folding.
            if !w.due.iter().all(settled) {
                seen.next = Some(UNIX_EPOCH);
            }
            self.seen.insert(w.at, seen);
        }
        self.tried = Some(tried);
        let Did {
            folded,
            added,
            frees,
            left,
            failed,
            ended,
            no_room,
            not_worth: _,
        } = did;
        let ended = ended.filter(|why| {
            let told = no_room.then(|| (why.clone(), super::super::gc_stamp(&a.store)));
            let news = told.is_none() || self.told != told;
            if no_room {
                self.told = told;
            }
            news
        });
        let mut parts = Vec::new();
        if !folded.is_empty() {
            parts.push(format!(
                "{} file{} folded: {} added, up to {} for a gc to free",
                folded.len(),
                if folded.len() == 1 { "" } else { "s" },
                human_bytes(added),
                human_bytes(frees)
            ));
        }
        if left > 0 {
            parts.push(format!("{left} left unfolded"));
        }
        if failed > 0 {
            parts.push(format!("{failed} failed"));
        }
        if let Some(why) = ended {
            parts.push(format!("stopped: {why}"));
        }
        if !parts.is_empty() {
            say(&format!("round ended: {}", parts.join("; ")));
        }
    }

    /// Forget the tries made long ago, and look for their files again.
    fn expire(&mut self, tried: &mut Tried) {
        let now = in_millis((self.clock)());
        let most = TRIED_FOR.as_millis() as u64;
        let settled = &mut self.settled;
        let before = tried.files.len();
        tried.files.retain(|hex, t| {
            let kept = t.why == Why::Unfit || now.saturating_sub(t.at) < most;
            if !kept {
                settled.remove(hex);
            }
            kept
        });
        if tried.files.len() < before {
            self.seen.clear();
        }
    }

    /// Once a gc has run, forget the files that are gone.
    fn tidy(&mut self, a: &Artifacts, tried: &mut Tried) {
        let stamp = super::super::gc_stamp(&a.store);
        if self.tidied.as_ref() == Some(&stamp) {
            return;
        }
        // A file that cannot be looked at is kept: it is not known to be gone.
        let there = |hex: &String| !matches!(a.store.locate_blob(hex), Ok(None));
        self.settled.retain(there);
        self.failures.retain(|hex, _| there(hex));
        let before = tried.files.len();
        tried.files.retain(|hex, _| there(hex));
        if tried.files.len() < before {
            // If this fails, the next change to [`TRIED`] writes it.
            let _ = a.writing().map(|_writing| tried.save(a));
        }
        self.tidied = Some(stamp);
    }

    /// Log, once, that `what` cannot be read.
    fn unread(&mut self, what: &str, e: &anyhow::Error, say: &dyn Fn(&str)) {
        let line = format!("cannot read {what}, skipped until it can be read: {e:#}");
        if self.said.insert(line.clone()) {
            say(&line);
        }
    }

    /// The files that are due, in the order in which they are to be folded. Only the directories
    /// that changed, or whose next file is due by now, are walked.
    fn look(
        &mut self,
        a: &Artifacts,
        tried: &Tried,
        stopped: &dyn Fn() -> Option<&'static str>,
        say: &dyn Fn(&str),
    ) -> Look {
        let now = (self.clock)();
        let mut look = Look {
            now,
            dirs: Vec::new(),
            due: Vec::new(),
            named: HashSet::new(),
        };
        let mut folds = None;
        let mut unread = Vec::new();
        let dirs = a.publication_dirs_past(&mut |at, e| unread.push((at, e)));
        let whole = unread.is_empty();
        for (root, e) in unread {
            let what = match root.is_empty() {
                true => "the list of publication roots".to_string(),
                false => format!("{root}:"),
            };
            self.unread(&what, &e, say);
        }
        let mut there = HashSet::new();
        for dir in dirs {
            if stopped().is_some() {
                return look;
            }
            let Directory::Publish { root, top } = &dir else {
                continue;
            };
            let at = format!("{root}:{top}");
            there.insert(at.clone());
            let record = dir.repository().and_then(|r| {
                let tag = a.store.tag_path(&r, CURRENT);
                Ok(tag_at(&tag)?.map(|t| t.trim().to_string()))
            });
            let record = match record {
                Ok(Some(record)) => record,
                // Removed.
                Ok(None) => continue,
                Err(e) => {
                    self.unread(&at, &e, say);
                    continue;
                }
            };
            if let Some(seen) = self.seen.get(&at)
                && seen.record == record
                && seen.next.is_none_or(|next| next > now)
            {
                continue;
            }
            let folds = folds.get_or_insert_with(|| {
                a.folded_at().unwrap_or_else(|e| {
                    self.unread("the list of folded files", &e, say);
                    HashMap::new()
                })
            });
            self.walk(a, tried, folds, (dir, at), &mut look, say);
        }
        if whole {
            self.seen.retain(|at, _| there.contains(at));
        }
        // The oldest first, but the files already tried in vain come after the others: a file that
        // fails each time holds back no other.
        (look.due).sort_by(|x, y| (x.tries, x.since, &x.hex).cmp(&(y.tries, y.since, &y.hex)));
        look
    }

    /// Add to `look` the directory `dir`, whose name is `at`, and its files that are due. `folds`
    /// says when each folded file was folded.
    fn walk(
        &mut self,
        a: &Artifacts,
        tried: &Tried,
        folds: &HashMap<String, SystemTime>,
        (dir, at): (Directory, String),
        look: &mut Look,
        say: &dyn Fn(&str),
    ) {
        let (record, tree) = match a.current(&dir) {
            Ok(Some((record, r))) => (record, r.current),
            // Expired, or removed meanwhile.
            Ok(None) => return,
            Err(e) => return self.unread(&at, &e, say),
        };
        let mut unread = Vec::new();
        let mut files = HashMap::new();
        // When a file of the directory was last folded.
        let mut folded = None;
        a.files_past(
            &tree,
            &mut Vec::new(),
            &mut |names, e, info| {
                let Some(hex) = digest_hex(&e.object.digest) else {
                    return;
                };
                if info.size <= smallest() || info.size > WRITER_MAX || self.settled.contains(hex) {
                    return;
                }
                if let Some(at) = folds.get(hex) {
                    folded = folded.max(Some(*at));
                } else if !tried.files.get(hex).is_some_and(Try::is_last)
                    && !files.contains_key(hex)
                {
                    files.insert(hex.to_string(), (names.to_vec(), info.size));
                }
            },
            &mut |names, e| unread.push((names.join("/"), e)),
        );
        let mut next: Option<SystemTime> = None;
        for (below, e) in unread {
            self.unread(format!("{at}/{below}").trim_end_matches('/'), &e, say);
            next = Some(UNIX_EPOCH);
        }
        let mut due = Vec::new();
        for (hex, (names, size)) in files {
            if let Some(t) = tried.files.get(&hex)
                && t.why == Why::NotWorth
                && folded.is_none_or(|at| at <= UNIX_EPOCH + Duration::from_millis(t.at))
            {
                continue;
            }
            // If the file object is missing, the fold reports it.
            let since = dated(a, &hex).unwrap_or(UNIX_EPOCH);
            match since.checked_add(self.after) {
                Some(at) if at <= look.now => {}
                Some(at) => {
                    next = Some(next.map_or(at, |n| n.min(at)));
                    continue;
                }
                None => continue,
            }
            if look.named.insert(hex.clone()) {
                look.due.push(Due {
                    tries: tried.files.get(&hex).map_or(0, |t| t.tries),
                    hex: hex.clone(),
                    size,
                    since,
                    dir: look.dirs.len(),
                    names,
                });
            }
            due.push(hex);
        }
        look.dirs.push(Walked {
            dir,
            at,
            seen: Seen { record, next },
            due,
        });
    }

    /// Whether `file` is still where it was found, and still due: the pass may have begun long ago.
    fn is_due(&self, a: &Artifacts, w: &Walked, file: &Due) -> Result<bool> {
        let Some((record, r)) = a.current(&w.dir)? else {
            return Ok(false);
        };
        if record != w.seen.record {
            let e = a.entry_at(&r.current, &file.names)?;
            if e.is_none_or(|e| digest_hex(&e.object.digest) != Some(&file.hex)) {
                return Ok(false);
            }
        }
        let due = dated(a, &file.hex).map(|since| since.checked_add(self.after));
        Ok(due.is_none_or(|due| due.is_some_and(|due| due <= (self.clock)())))
    }

    /// Fold the files of `look`.
    fn fold(
        &mut self,
        a: &Artifacts,
        tried: &mut Tried,
        look: &Look,
        did: &mut Did,
        stopped: &dyn Fn() -> Option<&'static str>,
        say: &dyn Fn(&str),
    ) {
        for file in &look.due {
            if stopped().is_some() {
                break;
            }
            let w = &look.dirs[file.dir];
            let path = format!("{}/{}", w.at, file.names.join("/"));
            match self.is_due(a, w, file) {
                Ok(true) => {}
                // The next pass looks at the directory again.
                Ok(false) => continue,
                Err(e) => {
                    did.failed += 1;
                    self.unread(&path, &e, say);
                    continue;
                }
            }
            // Held until the outcome for this file is written: a hand-over stops the fold, then
            // waits for that write.
            let Ok(_writing) = a.writing() else {
                break;
            };
            let before = tried.files.get(&file.hex).cloned();
            let tries = before.as_ref().map_or(0, |t| t.tries) + 1;
            let clock = &self.clock;
            let trial = |why| Try {
                why,
                at: in_millis(clock()),
                tries,
            };
            let mut begun = false;
            let mut forgotten = Vec::new();
            let digest = format!("sha256:{}", file.hex);
            let until = Until {
                deadline: Instant::now() + PER_FILE,
                stop: &|| stopped().is_some(),
            };
            let done = a.fold_in_background(&digest, &until, &mut || {
                forgotten = tried.set(a, &file.hex, Some(trial(Why::Begun)))?;
                begun = true;
                Ok(())
            });
            // `now` is what to record about the file for the next processes, which is nothing if no
            // child was started. `settled` is whether this process need not look at the file again.
            let mut now = None;
            let mut settled = false;
            let mut ends = false;
            match done {
                Ok(Ok(gain)) => {
                    did.folded.insert(file.hex.clone());
                    did.added += gain.added;
                    did.frees += gain.frees;
                    let event = json!({
                        "event": "file", "path": path, "size": file.size, "result": "folded",
                        "added": gain.added, "frees": gain.frees,
                    });
                    say(&in_words(&event).unwrap_or_default());
                }
                Ok(Err(left)) => {
                    match &left {
                        Left::Folded | Left::Revoked | Left::Small | Left::Large | Left::Format => {
                            settled = true
                        }
                        Left::Nothing | Left::Unfit(_) => now = Some(trial(Why::Unfit)),
                        Left::NotWorth(_) => {
                            did.not_worth.insert(file.hex.clone());
                            now = Some(trial(Why::NotWorth));
                        }
                        Left::Slow => now = Some(trial(Why::Slow)),
                        // The host is probably short of memory, and would kill the children of the
                        // next files too. The pass ends, so that only this file uses up a try.
                        Left::Killed => {
                            now = Some(trial(Why::Killed));
                            ends = true;
                            did.ended = Some(format!("{path}: {left}"));
                        }
                        Left::NoSpare(NoSpare::TooMuch) => {
                            settled = true;
                            now = Some(trial(Why::TooMuch));
                        }
                        // The file is not the cause: this does not count as a try.
                        Left::Busy | Left::TooLong => now.clone_from(&before),
                        Left::Full
                        | Left::NoSpare(_)
                        | Left::NoRoom
                        | Left::HandingOver
                        | Left::Stopped => {
                            now.clone_from(&before);
                            ends = true;
                            let why = stopped().map_or_else(|| left.to_string(), str::to_string);
                            // Before a child is started, no work is cut short: log nothing.
                            did.ended = begun.then_some(why);
                            did.no_room =
                                matches!(left, Left::Full | Left::NoSpare(_) | Left::NoRoom);
                        }
                    }
                    if let Left::NoSpare(why @ (NoSpare::Cap | NoSpare::SinceGc)) = left {
                        self.full = Some((why, a.fullness()));
                    }
                    did.left += (begun && !ends) as u64;
                }
                Err(e) if e.is::<NotRecorded>() || is_full(&e) => {
                    now.clone_from(&before);
                    ends = true;
                    did.no_room = is_full(&e);
                    did.ended = Some(format!("{e:#}"));
                }
                Err(e) => {
                    did.failed += 1;
                    say(&format!("{path}: failed: {e:#}"));
                    // If a child was about to start, its try was already written: keep it, as a try
                    // that never ended.
                    now = tried.files.get(&file.hex).cloned();
                    // The host lacks something that the next files would need too.
                    ends = is_short(&e);
                    if ends {
                        did.ended = Some("this host lacks memory, processes or descriptors".into());
                    } else if !begun {
                        let failures = self.failures.entry(file.hex.clone()).or_default();
                        *failures += 1;
                        settled = *failures >= TRIES;
                    }
                }
            }
            self.settled.extend(forgotten);
            if settled {
                self.settled.insert(file.hex.clone());
            }
            if tried.files.get(&file.hex) != now.as_ref()
                && stopped() != Some(DISPLACED)
                && let Err(e) = tried.set(a, &file.hex, now)
            {
                ends = true;
                did.ended.get_or_insert(format!("{e:#}"));
            }
            if ends {
                break;
            }
        }
    }

    /// Why no file at all can be folded for now, if that is so.
    fn is_full(&mut self, a: &Artifacts) -> Result<Option<NoSpare>> {
        // Otherwise each pass would start a child, only to find the same lack of room.
        if let Some((why, (stamp, used))) = &self.full {
            let now = a.fullness();
            if *stamp == now.0 && now.1 >= *used {
                return Ok(Some(*why));
            }
            self.full = None;
        }
        Ok(a.reserve_spare(0)?.err())
    }
}

/// The milliseconds since the epoch.
fn in_millis(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Since when the file object `hex` is published, or `None` if it cannot be looked at. This is the
/// time of the file object's blob. A commit that names the file object sets that time, unless the
/// directory already had the very same entry, with the same path and the same publisher. Uploading
/// the same bytes again also sets it. A read, a gc and a fold do not.
fn dated(a: &Artifacts, hex: &str) -> Option<SystemTime> {
    let (blob, _) = a.store.locate_blob(hex).ok()??;
    Some(blob.stat().ok()?.modified())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};

    use super::super::super::dirs::tests::{age, open, open_at, released_binary};
    use super::super::super::folds::tests::{BEFORE_FOLDS, DAY, gc, has, name, store_cut, tag};
    use super::super::super::objects::{Entry, FileInfo, Kind, ObjectRef};
    use super::super::super::rebuild::tests::{gzip, words};
    use super::super::super::rebuild::worker::Program;
    use super::super::super::rebuild::worker::tests::{patiently, program};
    use super::super::run::tests::{a_zip, publish};
    use super::*;

    const AFTER: Duration = Duration::from_secs(48 * 3600);

    /// The passes of a process, and their clock, which starts at the current time.
    fn passes() -> (Passes, Arc<Mutex<SystemTime>>) {
        let clock = Arc::new(Mutex::new(SystemTime::now()));
        let read = Arc::clone(&clock);
        let passes = Passes::new(AFTER, Box::new(move || *read.lock().unwrap()));
        (passes, clock)
    }

    /// What a pass logs.
    fn pass(a: &Artifacts, passes: &mut Passes) -> Vec<String> {
        pass_until(a, passes, &|| None)
    }

    fn pass_until(
        a: &Artifacts,
        passes: &mut Passes,
        stopped: &dyn Fn() -> Option<&'static str>,
    ) -> Vec<String> {
        let said = RefCell::new(Vec::new());
        passes.pass(a, stopped, &|line| said.borrow_mut().push(line.into()));
        said.into_inner()
    }

    /// The paths of the files that the log lines `said` report as folded, in order.
    fn folded(said: &[String]) -> Vec<&str> {
        let of = |l: &'_ String| l.contains("): folded: ").then_some(());
        let lines = said.iter().filter(|l| of(l).is_some());
        lines.map(|l| l.split(" (").next().unwrap()).collect()
    }

    /// Make `at` the time when the file object `file` was published.
    fn date(a: &Artifacts, file: &str, at: SystemTime) {
        let (blob, _) = a
            .store
            .find_blob(digest_hex(file).unwrap())
            .map(|f| (crate::path_of(f.0), ()))
            .unwrap();
        let blob = std::fs::File::options().write(true).open(blob).unwrap();
        blob.set_modified(at).unwrap();
    }

    /// [`publish`], with files old enough to be folded.
    fn publish_old(a: &Artifacts, top: &str, files: &[(&str, &[u8])]) -> Vec<String> {
        let digests = publish(a, top, files);
        for d in &digests {
            date(a, d, SystemTime::now() - 3 * DAY);
        }
        digests
    }

    fn tries(a: &Artifacts, file: &str) -> Option<(Why, u32)> {
        let tried = std::fs::read(a.root().join(TRIED)).ok()?;
        let tried: Tried = serde_json::from_slice(&tried).unwrap();
        let t = tried.files.get(digest_hex(file).unwrap())?;
        Some((t.why, t.tries))
    }

    /// Stops a pass for the reason `why`, once a child is about to take `file` apart.
    fn once_begun<'a>(
        a: &'a Artifacts,
        file: &'a str,
        why: &'static str,
    ) -> impl Fn() -> Option<&'static str> + 'a {
        move || matches!(tries(a, file), Some((Why::Begun, _))).then_some(why)
    }

    /// A gc of the whole store, as the command does it.
    fn gc_run(a: &Artifacts) {
        let policy = (Duration::ZERO, Duration::ZERO, false);
        crate::artifacts::gc_to(&mut Vec::new(), "vk-registry", a.root(), policy).unwrap();
    }

    /// A file is folded once it has the age set, and not a moment before. The oldest file goes
    /// first. A file with several names is folded once. A file dated in the future is too young,
    /// and so is a file that was uploaded again.
    #[test]
    fn a_file_is_folded_at_its_age() {
        let a = open("aging");
        let (one, two, three) = (a_zip(1), a_zip(2), a_zip(3));
        let files: [(&str, &[u8]); 4] = [("a", &one), ("b", &two), ("c", b""), ("d", &two)];
        let x = publish(&a, "x", &files);
        let y = publish(&a, "y", &[("e", &two), ("f", &three)]);
        let (mut passes, clock) = passes();
        let now = *clock.lock().unwrap();
        date(&a, &x[0], now - Duration::from_secs(10));
        date(&a, &x[1], now - Duration::from_secs(20));
        date(&a, &y[1], now + 10 * DAY);
        let mut at = |then: SystemTime| {
            *clock.lock().unwrap() = then;
            pass(&a, &mut passes)
        };
        let moment = Duration::from_nanos(1);
        assert_eq!(at(now), [""; 0]);
        let due = now - Duration::from_secs(20) + AFTER;
        assert_eq!(at(due - moment), [""; 0]);
        assert_eq!(folded(&at(due)), ["release:x/b"]);
        assert_eq!(at(due), [""; 0]);
        // The directory is looked at again when its next file is due. That file was uploaded again,
        // so it waits.
        store_cut(&a, &one, 60_000);
        date(&a, &x[0], now);
        assert_eq!(at(due + Duration::from_secs(10)), [""; 0]);
        let said = at(now + AFTER);
        assert_eq!(folded(&said), ["release:x/a"]);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[1].starts_with("round ended: 1 file folded: "),
            "{said:?}"
        );
        assert!(!tag(&a, &y[1]).exists());

        // Both files are due by now: the oldest goes first, whatever their names.
        let z = publish(&a, "z", &[("g", &a_zip(4)), ("h", &a_zip(5))]);
        date(&a, &z[0], now);
        date(&a, &z[1], now - Duration::from_secs(1));
        assert_eq!(folded(&at(now + AFTER)), ["release:z/h", "release:z/g"]);
    }

    /// The age of a file counts from its publication at its path, whatever date the file itself
    /// bears. A later publication that keeps the file does not reset its age, nor does a read, a gc
    /// or a fold.
    #[test]
    fn a_file_kept_by_later_publications_keeps_its_age() {
        let a = open("aging-kept");
        let bytes = a_zip(6);
        let (info, object) = store_cut(&a, &bytes, 60_000);
        let again = |other: &[u8]| {
            let (other, other_object) = store_cut(&a, other, 60_000);
            name(&a, "daily", |set| {
                let entry = |name: &str, info: &FileInfo, object: &ObjectRef| Entry {
                    name: name.into(),
                    kind: Kind::File(info.clone()),
                    object: object.clone(),
                    mode: 0o644,
                    mtime: 0,
                    set: set.clone(),
                    owner: None,
                    order: None,
                    origin: None,
                };
                vec![
                    entry("kept", &info, &object),
                    entry("new", &other, &other_object),
                ]
            });
        };
        let hex = digest_hex(&object.digest).unwrap();
        let since = SystemTime::now() - AFTER + Duration::from_secs(3600);
        again(b"day 1");
        date(&a, &object.digest, since);
        let (mut passes, clock) = passes();
        for day in 2..5 {
            again(format!("day {day}").as_bytes());
            a.file(&object).unwrap();
            assert_eq!(pass(&a, &mut passes), [""; 0]);
        }
        assert_eq!(dated(&a, hex), Some(since));
        *clock.lock().unwrap() += Duration::from_secs(3600);
        assert_eq!(folded(&pass(&a, &mut passes)), ["release:daily/kept"]);
        a.store
            .gc(Duration::ZERO, Duration::from_secs(3600), false)
            .unwrap();
        assert_eq!(dated(&a, hex), Some(since));
        // Published at another path, the file starts over.
        name(&a, "other", |set| {
            vec![Entry {
                name: "moved".into(),
                kind: Kind::File(info.clone()),
                object: object.clone(),
                mode: 0o644,
                mtime: 0,
                set: set.clone(),
                owner: None,
                order: None,
                origin: None,
            }]
        });
        assert!(dated(&a, hex).unwrap() > since + AFTER / 2);
    }

    /// With nothing due, a pass reads one tag per directory and logs nothing. It does so even when
    /// the blobs or the folds are gone.
    #[test]
    fn an_idle_pass_reads_a_tag_per_directory() {
        let a = open("aging-idle");
        publish_old(&a, "x", &[("a", &a_zip(7)), ("b", b"text")]);
        publish(&a, "y", &[("c", &a_zip(8))]);
        let (mut passes, _) = passes();
        assert_eq!(folded(&pass(&a, &mut passes)), ["release:x/a"]);
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        for dir in ["blobs", "repos/folds"] {
            std::fs::rename(a.root().join(dir), a.root().join("aside")).unwrap();
            assert_eq!(pass(&a, &mut passes), [""; 0]);
            if dir == "blobs" {
                // A pass that looks at every directory again does read the blobs.
                passes.look_again();
                assert_eq!(pass(&a, &mut passes).len(), 2);
            }
            std::fs::rename(a.root().join("aside"), a.root().join(dir)).unwrap();
            assert_eq!(pass(&a, &mut passes), [""; 0]);
        }
    }

    /// A directory that cannot be read is logged once and does not stop the rest of the pass. It is
    /// read again once it can be.
    #[test]
    fn a_damaged_directory_is_skipped() {
        let a = open("aging-damaged");
        publish_old(&a, "a", &[("f", &a_zip(9))]);
        publish_old(&a, "b", &[("g", &a_zip(10))]);
        let record =
            std::fs::read_to_string(a.root().join("repos/publish/release/a/tags").join(CURRENT));
        let record = record.unwrap();
        let hex = digest_hex(record.trim()).unwrap().to_string();
        let blob = crate::path_of(a.store.find_blob(&hex).unwrap().0);
        let aside = a.root().join("aside");
        std::fs::rename(&blob, &aside).unwrap();
        let (mut passes, _) = passes();
        let said = pass(&a, &mut passes);
        assert!(said[0].starts_with("cannot read release:a, "), "{said:?}");
        assert_eq!((folded(&said), said.len()), (vec!["release:b/g"], 3));
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        std::fs::rename(&aside, &blob).unwrap();
        assert_eq!(folded(&pass(&a, &mut passes)), ["release:a/f"]);
        let publish = a.root().join("repos/publish");
        std::fs::rename(&publish, &aside).unwrap();
        std::fs::write(&publish, "").unwrap();
        let said = pass(&a, &mut passes);
        let what = "cannot read the list of publication roots, ";
        assert!(said[0].starts_with(what), "{said:?}");
        assert_eq!(said.len(), 1, "{said:?}");
    }

    /// What it took a child to find out is not found out again by the next process. A file that
    /// cannot be folded gets one try. A file that is too slow, or whose child is killed, gets three
    /// tries, whichever process makes them. The tries are forgotten if another release wrote them,
    /// or if the file that lists them is damaged.
    #[test]
    fn a_costly_outcome_outlives_the_process() {
        for (mode, why, most) in [
            ("crash", Why::Unfit, 1),
            ("overtime", Why::Slow, TRIES),
            ("kill", Why::Killed, TRIES),
        ] {
            let mut a = open("aging-tried");
            let file = &publish_old(&a, "x", &[("a", &a_zip(11))])[0];
            // The same file under a second name does not get a second try.
            publish_old(&a, "y", &[("b", &a_zip(11))]);
            a.copies.taker = program(mode);
            let (mut same, _) = passes();
            for n in 1..=most {
                let said = match n {
                    2 => pass(&a, &mut same),
                    _ => pass(&a, &mut passes().0),
                };
                let ended = match why {
                    Why::Killed => {
                        "stopped: release:x/a: a process was killed, perhaps for lack of memory"
                    }
                    _ => "1 left unfolded",
                };
                assert_eq!(said, [format!("round ended: {ended}")], "{mode}");
                assert_eq!(tries(&a, file), Some((why, n)), "{mode}");
                same = passes().0;
            }
            assert_eq!(pass(&a, &mut same), [""; 0], "{mode}");
            assert_eq!(pass(&a, &mut same), [""; 0], "{mode}");
            assert!(same.tried.is_some());

            a.copies.taker = program("decompose");
            assert_eq!(pass(&a, &mut same), [""; 0], "{mode}");
            let at = a.root().join(TRIED);
            let text = std::fs::read_to_string(&at).unwrap();
            for other in [
                text.replace(&writer(), "0, another 1"),
                text[..text.len() / 2].to_string(),
                String::new(),
                "[]".into(),
            ] {
                assert_ne!(other, text);
                std::fs::write(&at, other).unwrap();
                assert_eq!(folded(&pass(&a, &mut passes().0)), ["release:x/a"]);
                assert_eq!(tries(&a, file), None);
                a.unfold_file(file, &patiently()).unwrap().unwrap();
            }
        }
    }

    /// When a host kills the children, or cannot start any, only one file uses up a try per pass.
    /// Each file is tried once before any file is tried again. Files published meanwhile go first.
    #[test]
    fn a_host_short_of_memory_costs_one_file_a_pass() {
        let absent = Program {
            exe: "/nonexistent".into(),
            ..program("decompose")
        };
        for (child, why) in [(program("kill"), Why::Killed), (absent, Why::Begun)] {
            let mut a = open("aging-short");
            let zips = [31, 32, 33].map(a_zip);
            let files = [("a", &zips[0][..]), ("b", &zips[1]), ("c", &zips[2])];
            let digests = publish_old(&a, "x", &files);
            for (n, d) in (0..).zip(&digests) {
                date(&a, d, SystemTime::now() - 10 * DAY + Duration::from_secs(n));
            }
            a.copies.taker = child;
            let (mut passes, _) = passes();
            for n in 0..4 {
                let said = pass(&a, &mut passes);
                assert!(said.last().unwrap().contains("stopped: "), "{said:?}");
                let tried = |i: usize| (n >= i).then(|| (why, 1 + (n >= i + 3) as u32));
                assert_eq!(
                    [0, 1, 2].map(|i| tries(&a, &digests[i])),
                    [0, 1, 2].map(tried)
                );
            }
            publish_old(&a, "y", &[("d", &a_zip(34))]);
            a.copies.taker = program("decompose");
            assert_eq!(
                folded(&pass(&a, &mut passes)),
                ["release:y/d", "release:x/b", "release:x/c", "release:x/a"]
            );
        }
    }

    /// A file that was given up is tried again 30 days after its last try, by this process or by
    /// another. A file that cannot be folded is not.
    #[test]
    fn a_try_is_forgotten_after_a_while() {
        for (mode, why) in [
            ("kill", Why::Killed),
            ("overtime", Why::Slow),
            ("crash", Why::Unfit),
        ] {
            let mut a = open("aging-expiry");
            let file = &publish_old(&a, "x", &[("a", &a_zip(35))])[0];
            a.copies.taker = program(mode);
            let (mut same, clock) = passes();
            for _ in 0..TRIES {
                pass(&a, &mut same);
            }
            let tried = tries(&a, file);
            assert_eq!(tried.unwrap().0, why);
            let last = *clock.lock().unwrap();
            // The time of a try is kept in milliseconds.
            let expiry = last + TRIED_FOR;
            let (mut other, other_clock) = passes();
            for (passes, clock) in [(&mut same, clock), (&mut other, other_clock)] {
                *clock.lock().unwrap() = expiry - Duration::from_millis(2);
                assert_eq!(pass(&a, passes), [""; 0], "{mode}");
                assert_eq!(tries(&a, file), tried);
                *clock.lock().unwrap() = expiry;
                if why == Why::Unfit {
                    assert_eq!(pass(&a, passes), [""; 0]);
                    continue;
                }
                let before = std::fs::read(a.root().join(TRIED)).unwrap();
                assert_eq!(pass(&a, passes).len(), 1, "{mode}");
                assert_eq!(tries(&a, file), Some((why, 1)), "{mode}");
                std::fs::write(a.root().join(TRIED), before).unwrap();
            }
        }
    }

    /// A try is written before its child starts. So a file is not tried again after the process was
    /// killed during three of its tries.
    #[test]
    fn a_try_that_ends_the_process_counts() {
        let mut a = open("aging-crash");
        let file = publish_old(&a, "x", &[("a", &a_zip(12))]).remove(0);
        let dir = a.root().parent().unwrap().to_path_buf();
        for n in 1..=TRIES {
            a.copies.taker = program("hang");
            let (mut passes, _) = passes();
            let dies = std::panic::AssertUnwindSafe(|| {
                let stopped = || {
                    let begun = tries(&a, &file) == Some((Why::Begun, n));
                    assert!(!begun, "the process ends");
                    None
                };
                pass_until(&a, &mut passes, &stopped)
            });
            std::panic::catch_unwind(dies).unwrap_err();
            assert_eq!(tries(&a, &file), Some((Why::Begun, n)));
            drop(a);
            a = open_at(&dir);
        }
        assert_eq!(pass(&a, &mut passes().0), [""; 0]);
        // If the try cannot be written, no child is started.
        let at = a.root().join(TRIED);
        std::fs::remove_file(&at).unwrap();
        std::fs::create_dir(&at).unwrap();
        a.copies.taker = program("crash");
        let said = pass(&a, &mut passes().0);
        assert!(
            said[0].starts_with("round ended: stopped: cannot write "),
            "{said:?}"
        );
        assert_eq!(said.len(), 1);
    }

    /// A fold that is cut short does not count as a try, whatever the reason: the next pass folds
    /// the file.
    #[test]
    fn a_fold_cut_short_is_done_later() {
        let mut a = open("aging-stopped");
        let file = &publish_old(&a, "x", &[("a", &a_zip(13)), ("b", &a_zip(14))])[0];
        date(&a, file, SystemTime::now() - 4 * DAY);
        let (mut passes, _) = passes();
        assert_eq!(pass_until(&a, &mut passes, &|| Some("no")), [""; 0]);
        for why in ["the registry is read-only", "a command folds files"] {
            a.copies.taker = program("hang");
            let said = pass_until(&a, &mut passes, &once_begun(&a, file, why));
            assert_eq!(said, [format!("round ended: stopped: {why}")]);
            assert_eq!(tries(&a, file), None);
        }
        // Nothing more is written to a store that was replaced.
        let said = pass_until(&a, &mut passes, &once_begun(&a, file, DISPLACED));
        assert_eq!(said.len(), 1);
        assert_eq!(tries(&a, file), Some((Why::Begun, 1)));

        // A hand-over waits for the writes under way to end. It stops the fold, so its wait ends.
        std::fs::remove_file(a.root().join(TRIED)).unwrap();
        let mut passes = self::passes().0;
        let said = std::thread::scope(|s| {
            let a = &a;
            s.spawn(move || {
                while tries(a, file).is_none() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(a.stop_writes(Duration::from_secs(60)));
                assert_eq!(tries(a, file), None);
            });
            pass(a, &mut passes)
        });
        assert_eq!(said, ["round ended: stopped: the registry is restarting"]);
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        assert!(a.folds().unwrap().0.is_empty());
        // The hand-over failed: this process goes on.
        a.resume_writes();
        a.copies.taker = program("decompose");
        let said = pass(&a, &mut passes);
        assert_eq!(folded(&said), ["release:x/a", "release:x/b"]);
    }

    /// A file that is not worth folding is tried again once another file of its directory is
    /// folded, and only then.
    #[test]
    fn a_file_not_worth_it_waits_for_its_siblings() {
        let mut a = open("aging-siblings");
        let content = words(15, 300_000);
        // A single gzip stream, whose content is as large as two such streams.
        let lone = gzip(&content);
        let file = &publish_old(&a, "x", &[("lone", &lone)])[0];
        let (mut passes, _) = passes();
        assert_eq!(pass(&a, &mut passes), ["round ended: 1 left unfolded"]);
        assert_eq!(tries(&a, file), Some((Why::NotWorth, 1)));
        for passes in [&mut passes, &mut self::passes().0] {
            assert_eq!(pass(&a, passes), [""; 0]);
        }
        // A fold in another directory does not have the file tried again.
        publish_old(&a, "y", &[("other", &a_zip(16))]);
        assert_eq!(folded(&pass(&a, &mut passes)).len(), 1);
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        a.copies.taker = program("decompose");
        let same = gzip(&content.repeat(4));
        publish(&a, "x", &[("lone", &lone), ("same", &same)]);
        age(&a.root().join("blobs"), 3 * DAY);
        let said = pass(&a, &mut passes);
        assert_eq!(folded(&said), ["release:x/same"], "{said:?}");
        // The pass that would try the file again ends before the file's turn.
        let other = publish_old(&a, "z", &[("before", &a_zip(36))]).remove(0);
        a.copies.taker = program("hang");
        pass_until(&a, &mut passes, &once_begun(&a, &other, "no"));
        assert_eq!(tries(&a, file), Some((Why::NotWorth, 1)));
        a.copies.taker = program("decompose");
        let said = pass(&a, &mut passes);
        assert_eq!(folded(&said), ["release:z/before", "release:x/lone"]);
        assert_eq!(tries(&a, file), None);
    }

    /// A pass without room to spare ends, and later passes start no child before a gc. What this
    /// process added still counts in the next process.
    #[test]
    fn a_pass_without_room_to_spare_ends() {
        let mut a = open("aging-full");
        let files = publish_old(&a, "x", &[("a", &a_zip(17)), ("b", &a_zip(18))]);
        a.recount().unwrap();
        let used = a.used();
        a.cap = used + used / 10;
        let (mut passes, _) = passes();
        let full =
            "round ended: stopped: less than a tenth of the store's cap would be left: run a gc";
        assert_eq!(pass(&a, &mut passes), [full]);
        assert_eq!(tries(&a, &files[0]), None);
        // The lack of room is logged once. Meanwhile nothing is read: a pass does not even notice
        // that the blobs are gone.
        std::fs::rename(a.root().join("blobs"), a.root().join("aside")).unwrap();
        passes.look_again();
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        std::fs::rename(a.root().join("aside"), a.root().join("blobs")).unwrap();
        // After a gc that frees too little, the lack of room is logged again.
        gc_run(&a);
        assert_eq!(pass(&a, &mut passes), [full]);
        assert_eq!(pass(&a, &mut passes), [""; 0]);

        // Under a large cap, both files are folded: this tells how much they add.
        a.cap = 1 << 40;
        assert_eq!(folded(&pass(&a, &mut passes)).len(), 2);
        let (_, added) = a.background();
        assert!(added > 0);
        for f in &files {
            a.unfold_file(f, &patiently()).unwrap().unwrap();
        }
        gc_run(&a);
        a.recount().unwrap();
        assert_eq!(a.background().1, 0);
        // The first file is folded. The second would add more than background work may add between
        // two gcs.
        a.cap = added * 10 * 3 / 4;
        assert!(a.used() < a.cap / 2);
        let since = "stopped: background folds may add only a tenth of the store's cap between \
                     gcs: run a gc";
        passes.look_again();
        let said = pass(&a, &mut passes);
        assert_eq!((folded(&said).len(), said.len()), (1, 2), "{said:?}");
        assert!(said[1].ends_with(since), "{said:?}");

        // No child is started, by this process or after a restart: the child would crash, and that
        // would count as a try.
        a.copies.taker = program("crash");
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        let dir = a.root().parent().unwrap().to_path_buf();
        let (cap, added) = (a.cap, a.background().1);
        drop(a);
        a = open_at(&dir);
        a.cap = cap;
        let mut passes = self::passes().0;
        let said = pass(&a, &mut passes);
        assert_eq!(a.background().1, added);
        assert_eq!(said, [format!("round ended: {since}")]);
        gc_run(&a);
        assert_eq!(folded(&pass(&a, &mut passes)).len(), 1);
    }

    /// A file is left if, when its turn comes, it is no longer published where it was or was
    /// uploaded again. A file that is still there is folded, even though the directory changed. A
    /// file that fails does not end the pass.
    #[test]
    fn a_directory_that_changes_meanwhile_is_followed() {
        let a = open("aging-moved");
        let zips = [19, 20, 21, 22, 23].map(a_zip);
        let names = ["a", "b", "c", "d", "e"];
        let files: Vec<(&str, &[u8])> =
            names.into_iter().zip(zips.iter().map(|z| &z[..])).collect();
        let digests = publish_old(&a, "x", &files);
        for (n, d) in (0..).zip(&digests) {
            date(&a, d, SystemTime::now() - 10 * DAY + Duration::from_secs(n));
        }
        // "b" fails: one of its chunks is missing.
        let chunk = &super::super::super::folds::tests::chunks_of(&a, &digests[1])[0];
        let chunk = a.store.find_blob(digest_hex(chunk).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(chunk)).unwrap();
        let (mut passes, _) = passes();
        let said = RefCell::new(Vec::new());
        passes.pass(&a, &|| None, &|line| {
            if said.borrow().is_empty() {
                // "a" is folded. Now "c" is removed, and "d" is uploaded again.
                publish(&a, "x", &[files[0], files[3], files[4]]);
                date(&a, &digests[4], SystemTime::now() - 10 * DAY);
            }
            said.borrow_mut().push(line.to_string());
        });
        let said = said.into_inner();
        assert_eq!(folded(&said), ["release:x/a", "release:x/e"], "{said:?}");
        assert_eq!(said.len(), 3, "{said:?}");
        let (mut passes, _) = self::passes();
        assert_eq!(pass(&a, &mut passes), [""; 0]);
    }

    /// A file that is revoked after the pass found it is left, and this does not count as a try.
    /// The files after it are folded.
    #[test]
    fn a_file_revoked_meanwhile_is_left() {
        let a = open("aging-revoked");
        let zips = [41, 42, 43].map(a_zip);
        let files = [("a", &zips[0][..]), ("b", &zips[1]), ("c", &zips[2])];
        let digests = publish_old(&a, "x", &files);
        for (n, d) in (0..).zip(&digests) {
            date(&a, d, SystemTime::now() - 10 * DAY + Duration::from_secs(n));
        }
        let (mut passes, _) = passes();
        let said = RefCell::new(Vec::new());
        passes.pass(&a, &|| None, &|line| {
            if said.borrow().is_empty() {
                let sha256 = crate::sha256_hex_raw(&zips[1]);
                a.revoke(&sha256, "test").unwrap().unwrap();
            }
            said.borrow_mut().push(line.to_string());
        });
        let said = said.into_inner();
        assert_eq!(folded(&said), ["release:x/a", "release:x/c"], "{said:?}");
        assert_eq!(said.len(), 3, "{said:?}");
        assert!(!tag(&a, &digests[1]).exists());
        assert_eq!(tries(&a, &digests[1]), None);
        for passes in [&mut passes, &mut self::passes().0] {
            assert_eq!(pass(&a, passes), [""; 0]);
        }
    }

    /// A process tries a file that fails three times at most. Such a file does not end the pass.
    #[test]
    fn a_file_that_fails_is_given_up() {
        let a = open("aging-fails");
        let files = publish_old(&a, "x", &[("a", &a_zip(24)), ("b", &a_zip(25))]);
        date(&a, &files[0], SystemTime::now() - 9 * DAY);
        let object = a.store.find_blob(digest_hex(&files[0]).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(object)).unwrap();
        let (mut passes, _) = passes();
        for n in 0..TRIES {
            let said = pass(&a, &mut passes);
            assert!(said[0].starts_with("release:x/a: failed: "), "{said:?}");
            assert_eq!(folded(&said).len(), (n == 0) as usize);
            assert!(said.last().unwrap().ends_with("1 failed"), "{said:?}");
        }
        assert_eq!(pass(&a, &mut passes), [""; 0]);
    }

    /// The list of tries has a maximum length: the oldest tries are forgotten first. The list keeps
    /// no file that a gc removed.
    #[test]
    fn what_is_remembered_is_bounded() {
        let a = open("aging-bounded");
        let trial = |at| Try {
            why: Why::Slow,
            at,
            tries: 1,
        };
        let mut tried = Tried::load(&a);
        let hex = |n: usize| format!("{n:064x}");
        for n in 0..MAX_TRIED {
            tried.files.insert(hex(n), trial(10 + (n as u64 ^ 1)));
        }
        let forgotten = tried.set(&a, &"f".repeat(64), Some(trial(0))).unwrap();
        assert_eq!(forgotten, [hex(1)]);
        let size = std::fs::metadata(a.root().join(TRIED)).unwrap().len();
        assert!(size < MAX_TRIED_LEN / 4, "{size}");
        assert_eq!(Tried::load(&a).files, tried.files);

        // The first pass records a file. A gc then removes the file, and the next pass forgets it.
        let mut a = a;
        a.copies.taker = program("overtime");
        let file = publish_old(&a, "x", &[("a", &a_zip(26))]).remove(0);
        let (mut passes, _) = passes();
        pass(&a, &mut passes);
        assert_eq!(passes.tried.as_ref().unwrap().files.len(), 1);
        publish(&a, "x", &[("b", b"text")]);
        gc(&a);
        assert!(!has(&a, &file));
        gc_run(&a);
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        assert_eq!(passes.tried.as_ref().unwrap().files.len(), 0);
        assert_eq!(tries(&a, &file), None);
    }

    /// The gc and the status of the release before folds work on a store that has [`TRIED`], and
    /// leave that file as it is.
    #[test]
    #[ignore = "needs vk-registry 0.142.0"]
    fn the_release_before_folds_leaves_what_was_tried() {
        let (release, sha256) = BEFORE_FOLDS;
        let binary = released_binary(release, sha256, "VK_REGISTRY_BEFORE_FOLDS");
        let mut a = open("aging-downgrade");
        a.copies.taker = program("overtime");
        let file = publish_old(&a, "x", &[("a", &a_zip(27))]).remove(0);
        pass(&a, &mut passes().0);
        assert!(tries(&a, &file).is_some());
        let at = a.root().join(TRIED);
        let before = std::fs::read(&at).unwrap();
        let config = a.root().with_file_name("registry.toml");
        let text = format!(
            "root = {:?}\n[artifacts]\nroot = {:?}\ncap = \"1T\"\n",
            a.root().with_file_name("image"),
            a.root()
        );
        std::fs::write(&config, text).unwrap();
        let root = ["--root".as_ref(), a.root().as_os_str()];
        let config = ["--config".as_ref(), config.as_os_str()];
        let gc = ["gc", "--retention-days", "7", "--grace-days", "0"];
        for (command, on) in [(&gc[..], root), (&gc[..], config), (&["status"][..], root)] {
            age(a.root(), 60 * DAY);
            let out = std::process::Command::new(&binary)
                .args(command)
                .args(on)
                .output()
                .unwrap();
            let said = [out.stdout, out.stderr].map(|b| String::from_utf8_lossy(&b).into_owned());
            assert!(out.status.success(), "{command:?}: {said:?}");
            assert_eq!(std::fs::read(&at).unwrap(), before);
        }
        assert!(has(&a, &file));
    }
}
