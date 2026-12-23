//! Folds published files in the background once they are old enough: `[artifacts.fold]`.
//!
//! The work is done in passes. A pass looks at every publication directory and folds the files that
//! are due, the oldest first. Most passes find nothing to do. They read one tag per directory,
//! because the process remembers when the next file of each directory is due.
//!
//! The tries that did not lead to a fold are also recorded in the store, in [`TRIED`]. So a restart
//! does not repeat that work, and a file that takes the registry down is not tried for ever.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::super::dirs::{CURRENT, Directory};
use super::super::folds::{smallest, tag_at};
use super::super::objects::fold::Engine;
use super::super::rebuild::copies::is_full;
use super::super::rebuild::worker::{Until, is_short};
use super::super::{Artifacts, NoSpare, durable};
use super::run::{PER_FILE, in_words};
use super::{LARGEST, Left};
use crate::{digest_hex, human_bytes};

/// The file, in the artifact store's root, that lists the files that were tried and not folded. See
/// [`TRIES`] for what counts as a try.
const TRIED: &str = ".fold-tried";

/// To be changed when a release may fold files that the previous release left. The new release then
/// forgets the files that [`TRIED`] lists.
const WRITER: u32 = 1;

/// The most files that [`TRIED`] lists: the oldest tries are forgotten first. The list is written
/// in full twice for each file tried, so it must stay small beside the files themselves.
const MAX_TRIED: usize = 20_000;
/// The most bytes that [`TRIED`] may have. A longer file is damaged, and is not read.
const MAX_TRIED_LEN: u64 = 64 << 20;

/// How many tries a file gets. A try is a child started for the file that did not lead to a fold. A
/// child does not count as a try if the file found no room, if its time was up, or if the pass was
/// told to stop, as an update does. A plain stop of the registry while it folds a file does count,
/// because this cannot be told apart from a file that takes the registry down.
const TRIES: u32 = 3;

/// How long after a file's last try its tries are forgotten, so that the file is tried again. The
/// failure may have come from the host. A file that cannot be folded at all is not tried again. A
/// file that was not worth folding may be tried three times again, but it still waits until another
/// file of its directory is folded.
const TRIED_FOR: Duration = Duration::from_secs(30 * 24 * 3600);

/// How long after a lack of disk space, or of room for temporary files, the files that found no
/// room are tried again if no gc has run.
const NO_ROOM_FOR: Duration = Duration::from_secs(24 * 3600);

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
    /// The fold alone would add more to the store than background work may add between two gcs.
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
    /// What the store of `a` remembers. If the file cannot be read or is damaged, this is logged
    /// with `say`, and nothing is remembered. If the file was written by a release that folds in
    /// another way, the tries it lists are forgotten.
    fn load(a: &Artifacts, say: &dyn Fn(&str)) -> Tried {
        let at = a.store.root.join(TRIED);
        let read = || -> Result<Tried> {
            let len = match at.stat() {
                Ok(file) => file.size,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Tried::default()),
                Err(e) => return Err(e.into()),
            };
            ensure!(len <= MAX_TRIED_LEN, "the file is too long");
            Ok(serde_json::from_slice(&at.read()?)?)
        };
        let mut tried = read().unwrap_or_else(|e| {
            say(&format!(
                "cannot read {at}, so the files that could not be folded are tried again: {e:#}"
            ));
            Tried::default()
        });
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
    /// Its place in [`Passes::put_off`], or 0 if it was never put off.
    put_off: u64,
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
    /// What kept files from being folded and is likely to last. The log says it once between two
    /// gcs.
    lasts: Option<String>,
}

/// The last lack of room.
struct Full {
    /// What [`Artifacts::fullness`] returned at that time. There may be room again once another gc
    /// has run or the store holds less.
    then: (Option<String>, u64),
    /// When this was, if there may also be room again without a gc, after [`NO_ROOM_FOR`].
    at: Option<SystemTime>,
    /// The size of the smallest file that found no room. Until there may be room again, only files
    /// of at most half that size are tried. So a few children are started at most, whatever the
    /// number of files.
    size: u64,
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
    full: Option<Full>,
    /// The files that found no room, or whose time was up, by their hex digests. They come after
    /// the others, in the order of these numbers: the file put off last comes last. So none of them
    /// holds back another file each time.
    put_off: HashMap<String, u64>,
    /// How many times a file was put off.
    puts_off: u64,
    /// What was logged from [`Did::lasts`], and the gc stamp at that time. The same text is logged
    /// again only after another gc.
    told: (Option<String>, HashSet<String>),
    /// The most time that one file may take: [`PER_FILE`].
    per_file: Duration,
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
            put_off: HashMap::new(),
            puts_off: 0,
            told: (None, HashSet::new()),
            per_file: PER_FILE,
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
        let mut tried = self.tried.take().unwrap_or_else(|| Tried::load(a, say));
        self.expire(a, &mut tried);
        self.tidy(a, &mut tried);
        self.forget_lack(a);
        let mut did = Did::default();
        let mut dirs = Vec::new();
        // Checked before any directory is walked: without room, a child would do its work for
        // nothing.
        match a.reserve_spare(0).map(|room| room.err()) {
            Ok(None) => {
                let look = self.look(a, &tried, &stopped, say);
                self.fold(a, &mut tried, &look, &mut did, &stopped, say);
                dirs = look.dirs;
            }
            Ok(Some(why)) => did.lasts = Some(format!("stopped: {why}")),
            Err(e) => did.lasts = Some(format!("stopped: {e:#}")),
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
            lasts,
            not_worth: _,
        } = did;
        let lasts = lasts.filter(|what| {
            let stamp = super::super::gc_stamp(&a.store);
            if self.told.0 != stamp {
                self.told = (stamp, HashSet::new());
            }
            self.told.1.insert(what.clone())
        });
        let mut parts = Vec::new();
        if !folded.is_empty() {
            parts.push(format!(
                "{} file{} folded: {} added to the store, and a gc can free up to {}",
                folded.len(),
                if folded.len() == 1 { "" } else { "s" },
                human_bytes(added),
                human_bytes(frees)
            ));
        }
        match left {
            0 => {}
            1 => parts.push("1 file left as it is".into()),
            n => parts.push(format!("{n} files left as they are")),
        }
        if failed > 0 {
            parts.push(format!("{failed} failed"));
        }
        parts.extend(lasts);
        if let Some(why) = ended {
            parts.push(format!("stopped: {why}"));
        }
        if !parts.is_empty() {
            say(&format!("round ended: {}", parts.join("; ")));
        }
    }

    /// Forget the tries made long ago, and look for their files again.
    fn expire(&mut self, a: &Artifacts, tried: &mut Tried) {
        let now = in_millis((self.clock)());
        let most = TRIED_FOR.as_millis() as u64;
        let settled = &mut self.settled;
        let (mut changed, mut dated) = (false, false);
        tried.files.retain(|hex, t| {
            // The clock may have been ahead when the file was tried.
            if t.at > now {
                t.at = now;
                dated = true;
            }
            if t.why == Why::Unfit || now - t.at < most {
                return true;
            }
            let kept = t.why == Why::NotWorth;
            if !kept || t.tries > 0 {
                settled.remove(hex);
                changed = true;
            }
            t.tries = 0;
            kept
        });
        if dated {
            // Otherwise the 30 days would start again after each restart. If this fails, the next
            // change to [`TRIED`] writes it.
            let _ = a.writing().map(|_writing| tried.save(a));
        }
        if changed {
            self.seen.clear();
        }
    }

    /// Forget the last lack of room once there may be room again.
    fn forget_lack(&mut self, a: &Artifacts) {
        let Some(full) = &self.full else {
            return;
        };
        let now = a.fullness();
        // If the clock went back, the time since then is not known.
        let past = |at| {
            (self.clock)()
                .duration_since(at)
                .map_or(true, |since| since >= NO_ROOM_FOR)
        };
        if full.then.0 != now.0 || now.1 < full.then.1 || full.at.is_some_and(past) {
            self.full = None;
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
        self.put_off.retain(|hex, _| there(hex));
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
        let mut folds: Option<HashMap<String, SystemTime>> = None;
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
                Ok(tag_at(&tag)?.map(|t| String::from_utf8_lossy(&t).trim().to_string()))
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
            let folds = match &mut folds {
                Some(folds) => folds,
                // Without this list, a folded file would look like one that is not folded. No
                // directory was walked yet, so this pass does nothing.
                none => match a.folded_at() {
                    Ok(list) => none.insert(list),
                    Err(e) => {
                        let line = format!(
                            "cannot read the list of folded files, so no file is folded until it \
                             can be read: {e:#}"
                        );
                        if self.said.insert(line.clone()) {
                            say(&line);
                        }
                        return look;
                    }
                },
            };
            self.walk(a, tried, folds, (dir, at), &mut look, say);
        }
        if whole {
            self.seen.retain(|at, _| there.contains(at));
        }
        // The oldest first, but the files already tried in vain or put off come after the others: a
        // file that fails each time holds back no other.
        fn rank(d: &Due) -> (u32, u64, SystemTime, &str) {
            (d.tries, d.put_off, d.since, &d.hex)
        }
        look.due.sort_by(|x, y| rank(x).cmp(&rank(y)));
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
                if info.size <= smallest() || info.size > LARGEST || self.settled.contains(hex) {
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
                    put_off: self.put_off.get(&hex).copied().unwrap_or(0),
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
                return;
            }
            if self.full.as_ref().is_some_and(|f| file.size > f.size / 2) {
                continue;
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
                return;
            };
            let before = tried.files.get(&file.hex).cloned();
            let tries = before.as_ref().map_or(0, |t| t.tries) + 1;
            let clock = &self.clock;
            let trial = |why| Try {
                why,
                at: in_millis(clock()),
                tries,
            };
            // Read before the fold: a gc that runs meanwhile may make room.
            let gc = super::super::gc_stamp(&a.store);
            let mut begun = false;
            let mut forgotten = Vec::new();
            let digest = format!("sha256:{}", file.hex);
            let until = Until {
                deadline: Instant::now() + self.per_file,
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
                    // Whether the child's work showed that this file is better left as it is.
                    let mut is_left = begun;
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
                        // For these reasons, the file is not the cause: this does not count as a
                        // try. The next files would have to wait as well.
                        Left::Busy | Left::TooLong => {
                            now.clone_from(&before);
                            ends = true;
                            self.put_off(&file.hex);
                            did.lasts = Some(format!(
                                "stopped: {path}: the work took more than {} minutes, including \
                                 the time spent waiting for readers or for a gc",
                                self.per_file.as_secs() / 60
                            ));
                        }
                        // Smaller files may still find room.
                        Left::Full | Left::NoSpare(_) | Left::NoRoom | Left::Readers => {
                            now.clone_from(&before);
                            is_left = false;
                            self.put_off(&file.hex);
                            did.lasts = Some(format!("no room for some files: {left}"));
                            let needs_gc = matches!(
                                left,
                                Left::Full | Left::NoSpare(NoSpare::Cap | NoSpare::SinceGc)
                            );
                            self.full = Some(Full {
                                then: (gc, a.used()),
                                at: (!needs_gc).then(|| (self.clock)()),
                                size: file.size,
                            });
                        }
                        Left::HandingOver | Left::Stopped => {
                            now.clone_from(&before);
                            ends = true;
                            let why = stopped().map_or_else(|| left.to_string(), str::to_string);
                            // Before a child is started, no work is cut short: log nothing.
                            did.ended = begun.then_some(why);
                        }
                    }
                    if is_left && !ends {
                        did.left += 1;
                        let mut event = json!({
                            "event": "file", "path": path, "size": file.size, "result": "left",
                            "reason": left.to_string(),
                        });
                        if let Left::NotWorth(gain) = &left {
                            event["added"] = json!(gain.added);
                            event["frees"] = json!(gain.frees);
                        }
                        say(&in_words(&event).unwrap_or_default());
                    }
                }
                Err(e) if e.is::<NotRecorded>() || is_full(&e) => {
                    now.clone_from(&before);
                    ends = true;
                    did.lasts = Some(format!("stopped: {e:#}"));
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
                        did.ended =
                            Some("the other files would probably fail in the same way".into());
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
                return;
            }
        }
    }

    /// Put the file `hex` after all the others.
    fn put_off(&mut self, hex: &str) {
        self.puts_off += 1;
        self.put_off.insert(hex.to_string(), self.puts_off);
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
    use super::super::super::rebuild::copies::Bounds;
    use super::super::super::rebuild::tests::{gzip, words, zip};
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

    /// The next process knows the tries of the previous one. A file that cannot be folded gets one
    /// try. A file that is too slow, or whose child is killed, gets three tries, whichever process
    /// makes them. The tries are forgotten if another release wrote them,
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
                        "stopped: release:x/a: a process that worked on the file was killed, \
                         perhaps because the machine is short of memory"
                    }
                    _ => {
                        assert!(said[0].starts_with("release:x/a ("), "{said:?}");
                        assert!(said[0].contains("): left as it is: the file "), "{said:?}");
                        "1 file left as it is"
                    }
                };
                assert_eq!(
                    *said.last().unwrap(),
                    format!("round ended: {ended}"),
                    "{mode}"
                );
                assert_eq!(said.len(), 1 + (why != Why::Killed) as usize, "{said:?}");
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
                let is_damaged = !other.contains("another 1");
                std::fs::write(&at, &other).unwrap();
                let said = pass(&a, &mut passes().0);
                assert_eq!(folded(&said), ["release:x/a"]);
                assert_eq!(said[0].starts_with("cannot read "), is_damaged, "{said:?}");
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
                assert!(!pass(&a, passes).is_empty(), "{mode}");
                assert_eq!(tries(&a, file), Some((why, 1)), "{mode}");
                std::fs::write(a.root().join(TRIED), before).unwrap();
            }
        }
    }

    /// If the clock was ahead when a file was tried, the 30 days start once the clock is right.
    #[test]
    fn a_clock_that_was_ahead_delays_no_try() {
        let mut a = open("aging-clock");
        let file = &publish_old(&a, "x", &[("a", &a_zip(44))])[0];
        a.copies.taker = program("overtime");
        let (mut passes, clock) = passes();
        let now = *clock.lock().unwrap();
        *clock.lock().unwrap() = now + 1000 * DAY;
        for _ in 0..TRIES {
            pass(&a, &mut passes);
        }
        *clock.lock().unwrap() = now;
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        // The next process counts from the same time.
        let (mut passes, clock) = self::passes();
        *clock.lock().unwrap() = now + TRIED_FOR;
        assert_eq!(pass(&a, &mut passes).len(), 2);
        assert_eq!(tries(&a, file), Some((Why::Slow, 1)));
    }

    /// A file that was not worth folding still waits for another file of its directory after 30
    /// days. It then has all its tries again.
    #[test]
    fn a_file_not_worth_it_waits_for_ever() {
        let a = open("aging-not-worth");
        let file = &publish_old(&a, "x", &[("lone", &gzip(&words(45, 300_000)))])[0];
        let (mut passes, clock) = passes();
        pass(&a, &mut passes);
        let hex = digest_hex(file).unwrap();
        let tried = |passes: &mut Passes, tries| {
            let tried = passes.tried.as_mut().unwrap().files.get_mut(hex).unwrap();
            std::mem::replace(&mut tried.tries, tries)
        };
        assert_eq!(tried(&mut passes, TRIES), 1);
        *clock.lock().unwrap() += TRIED_FOR;
        for _ in 0..2 {
            assert_eq!(pass(&a, &mut passes), [""; 0]);
            assert_eq!(tried(&mut passes, 0), 0);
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
        assert!(said[0].starts_with("cannot read "), "{said:?}");
        assert!(
            said[1].starts_with("round ended: stopped: cannot write "),
            "{said:?}"
        );
        assert_eq!(said.len(), 2);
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
        let said = pass(&a, &mut passes);
        let why = "): left as it is: folding the file would not save enough space; if folded: ";
        assert!(said[0].contains(why), "{said:?}");
        assert_eq!(said[1..], ["round ended: 1 file left as it is"]);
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

    /// While there is no room to spare, passes start no child before a gc. What this process added
    /// still counts in the next process.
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
        let since = "no room for some files: the registry would have added more than a tenth of \
                     the store's cap since the last gc: run a gc";
        passes.look_again();
        let said = pass(&a, &mut passes);
        assert_eq!((folded(&said).len(), said.len()), (1, 2), "{said:?}");
        assert!(said[1].ends_with(since), "{said:?}");

        // This process starts no child: the child would crash, and that would count as a try. After
        // a restart, a child is started, and the file finds no room again.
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

    /// A file that finds no room lets the smaller files go first, and does not make each pass start
    /// a child. It is tried again after a day, or after a gc.
    #[test]
    fn a_file_without_room_holds_back_no_other() {
        let a = open("aging-no-room");
        let contents = [51, 52, 53, 54].map(|seed| words(seed, 300_000));
        let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"];
        let members: Vec<(&str, &[u8])> = (names.into_iter())
            .zip(contents.iter().cycle().map(|c| &c[..]))
            .collect();
        let large = zip(&members);
        let small = a_zip(55);
        assert!(large.len() / 2 > small.len());
        let files = publish_old(&a, "x", &[("large", &large), ("small", &small)]);
        date(&a, &files[0], SystemTime::now() - 4 * DAY);
        let added = [0, 1].map(|n| {
            let plan = a.plan_fold(&files[n], &patiently(), &mut HashSet::new());
            plan.unwrap().unwrap().added
        });
        let copies = Bounds::default().bytes;
        let free = |bytes: Option<u64>| *a.copies.beside.lock().unwrap() = bytes;
        // A little more space is reserved for a fold than it adds: twice as much is enough.
        assert!(added[0] > 2 * added[1], "{added:?}");
        free(Some(copies + 2 * added[1]));
        let (mut passes, clock) = passes();
        let said = pass(&a, &mut passes);
        assert_eq!(folded(&said), ["release:x/small"], "{said:?}");
        let why = "no room for some files: less than 5 GiB would be left free on the disk";
        assert!(said.last().unwrap().contains(why), "{said:?}");
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(tries(&a, &files[0]), None);

        // No other child is started for a day. Then one is, and the log does not say so again.
        let later = |hours: u64| *clock.lock().unwrap() += Duration::from_secs(hours * 3600);
        let looked = |passes: &Passes| passes.full.as_ref().unwrap().at.unwrap();
        let first = looked(&passes);
        later(23);
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        assert_eq!(looked(&passes), first);
        later(1);
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        assert_ne!(looked(&passes), first);
        // A smaller file that is published meanwhile is folded.
        publish_old(&a, "z", &[("small", &a_zip(59))]);
        assert_eq!(folded(&pass(&a, &mut passes)), ["release:z/small"]);
        // After a gc, the file is tried after the files that were never put off.
        free(None);
        gc_run(&a);
        publish_old(&a, "y", &[("other", &a_zip(56))]);
        assert_eq!(
            folded(&pass(&a, &mut passes)),
            ["release:y/other", "release:x/large"]
        );
    }

    /// Of the files that were put off, the one put off last is tried last. Otherwise the oldest
    /// file would find no room each time, and the limit on the size would hold back the others.
    #[test]
    fn files_put_off_take_turns() {
        let a = open("aging-turns");
        let zips = [60, 61, 62].map(a_zip);
        let files = publish_old(
            &a,
            "x",
            &[("a", &zips[0]), ("b", &zips[1]), ("c", &zips[2])],
        );
        for (file, days) in files.iter().zip([5, 4, 3]) {
            date(&a, file, SystemTime::now() - days * DAY);
        }
        *a.copies.beside.lock().unwrap() = Some(Bounds::default().bytes);
        let (mut passes, clock) = passes();
        let hexes: Vec<&str> = files.iter().map(|f| digest_hex(f).unwrap()).collect();
        let mut turns = Vec::new();
        for _ in 0..4 {
            pass(&a, &mut passes);
            let last = passes.put_off.iter().max_by_key(|(_, n)| **n).unwrap().0;
            turns.push(hexes.iter().position(|h| h == last).unwrap());
            *clock.lock().unwrap() += NO_ROOM_FOR;
        }
        assert_eq!(turns, [0, 1, 2, 0]);
    }

    /// Readers may take all the room for temporary files, or keep the work waiting. The log says
    /// so, and this does not count as a try. A file that alone needs too much of the store is left.
    #[test]
    fn a_pass_says_why_it_does_nothing() {
        let mut a = open("aging-readers");
        let file = &publish_old(&a, "x", &[("a", &a_zip(57))])[0];
        let turn = a.copies.turn(&patiently()).unwrap();
        let root = a.store.root.as_ref();
        let held = turn.room(Bounds::default().bytes, root, false).unwrap();
        drop(turn);
        let said = pass(&a, &mut passes().0);
        let why = "readers need all the room for temporary files now";
        assert_eq!(
            said,
            [format!("round ended: no room for some files: {why}")]
        );
        drop(held);

        let turn = a.copies.turn(&patiently()).unwrap();
        let mut passes = passes().0;
        passes.per_file = Duration::from_millis(100);
        let said = pass(&a, &mut passes);
        assert!(said[0].contains("waiting for readers"), "{said:?}");
        assert_eq!((said.len(), tries(&a, file)), (1, None));
        // It is said once.
        assert_eq!(pass(&a, &mut passes), [""; 0]);
        drop(turn);

        let plan = a.plan_fold(file, &patiently(), &mut HashSet::new());
        a.cap = plan.unwrap().unwrap().added * 9;
        let mut passes = self::passes().0;
        let said = pass(&a, &mut passes);
        assert!(
            said[0].contains("takes more than a tenth of the store's cap"),
            "{said:?}"
        );
        assert_eq!(tries(&a, file), Some((Why::TooMuch, 1)));
        assert_eq!(pass(&a, &mut passes), [""; 0]);
    }

    /// If the folds cannot be listed, a pass does nothing: folded files would look unfolded.
    #[test]
    fn a_pass_needs_the_list_of_folds() {
        let a = open("aging-folds");
        publish_old(&a, "x", &[("a", &a_zip(58))]);
        let folds = a.root().join("repos/folds");
        std::fs::write(&folds, "").unwrap();
        let (mut passes, _) = passes();
        let said = pass(&a, &mut passes);
        assert!(
            said[0].starts_with("cannot read the list of folded files"),
            "{said:?}"
        );
        assert_eq!(said.len(), 1);
        std::fs::remove_file(&folds).unwrap();
        assert_eq!(folded(&pass(&a, &mut passes)), ["release:x/a"]);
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
        let mut tried = Tried::load(&a, &|e| panic!("{e}"));
        let hex = |n: usize| format!("{n:064x}");
        for n in 0..MAX_TRIED {
            tried.files.insert(hex(n), trial(10 + (n as u64 ^ 1)));
        }
        let forgotten = tried.set(&a, &"f".repeat(64), Some(trial(0))).unwrap();
        assert_eq!(forgotten, [hex(1)]);
        let size = std::fs::metadata(a.root().join(TRIED)).unwrap().len();
        assert!(size < MAX_TRIED_LEN / 4, "{size}");
        assert_eq!(Tried::load(&a, &|e| panic!("{e}")).files, tried.files);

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
    #[ignore = "needs vk-registry 0.143.0"]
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
