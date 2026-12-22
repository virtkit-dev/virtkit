//! What a registry keeps of its hub's asks across restarts: the desired state it applied, a
//! journal of the commands it was sent — so a command redelivered after a reconnect is
//! answered with its outcome rather than run twice — the last gc runs, recent delete counts,
//! and the current update. Keep the latest unparsable copy of each file as `<file>.unreadable`.
//!
//! `<root>/hub/state.json` holds everything but deletes, in the form 0.121.0 reads and writes
//! back. Deletes are journaled in `<root>/hub/deletes.json`, which that release never opens,
//! so a rollback to it and back keeps their replay protection. Both are written whole.
//!
//! Keep reporting a delete and its counts until the hub records the outcome or replies that
//! it has forgotten the command. Withhold delete acknowledgments from 0.121.0, which answers
//! unknown commands as recorded.

use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use vk_hub_proto::registry::{DeleteKind, DeleteRun, DesiredState, GcRun, Operation};
use vk_hub_proto::{CommandAck, Outcome, UpdatePhase, UpdateProgress};
use vk_peer::trial::{Event, Ledger};

pub use vk_peer::trial::Trial;

const STATE_FILE: &str = "state.json";
const DELETES_FILE: &str = "deletes.json";

/// Prune settled commands once a journal exceeds this size.
const JOURNAL_MAX: usize = 256;

/// A command as the registry journaled it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub op: Operation,
    pub expires_at: u64,
    pub outcome: Outcome,
    /// The outcome the hub said it stored; the ack is repeated until it matches.
    #[serde(default)]
    pub recorded: Option<Outcome>,
}

/// Record the delete kind and outcome without copying the command's target list.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeleteEntry {
    pub id: String,
    pub kind: DeleteKind,
    pub expires_at: u64,
    pub outcome: Outcome,
    /// As [`Entry::recorded`].
    #[serde(default)]
    pub recorded: Option<Outcome>,
}

/// What `deletes.json` holds.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Deletes {
    /// As [`Persisted::issuer`]: deletes journaled for another enrollment are forgotten.
    #[serde(default)]
    pub issuer: Option<(String, String)>,
    /// Oldest first.
    #[serde(default)]
    pub journal: Vec<DeleteEntry>,
    /// Counts awaiting the hub's reply to a final delete outcome, oldest first.
    #[serde(default)]
    pub runs: Vec<DeleteRun>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Persisted {
    /// The hub and registry ID these were asked under; a new enrollment forgets them.
    #[serde(default)]
    pub issuer: Option<(String, String)>,
    #[serde(default)]
    pub applied: Option<DesiredState>,
    /// Every command but deletes, oldest first.
    #[serde(default)]
    pub journal: Vec<Entry>,
    #[serde(default)]
    pub last_gc: Option<GcRun>,
    /// The latest gc runs that were not dry runs, oldest first, at most
    /// [`vk_hub_proto::registry::MAX_RECENT_GC`]: reported until newer ones push them out.
    #[serde(default)]
    pub recent_gc: Vec<GcRun>,
    /// When the scheduled gc last ran.
    #[serde(default)]
    pub scheduled_gc_at: Option<u64>,
    #[serde(default)]
    pub trial: Option<Trial>,
    #[serde(default)]
    pub update: Option<UpdateProgress>,
    /// The installed `vk-registry` an update replaces: the binary `serve` last started from
    /// outside `<root>/hub/`, since a confirmed release goes on running from `releases/`.
    #[serde(default)]
    pub installed: Option<PathBuf>,
    /// Kept in `deletes.json`.
    #[serde(skip)]
    pub deletes: Deletes,
}

impl Ledger for Persisted {
    const PROGRAM: &'static str = "vk-registry";
    const PEER: &'static str = "registry";
    const SUBCOMMAND: &'static str = "serve";
    const STATE_FILE: &'static str = STATE_FILE;

    fn load(dir: &Path) -> Result<Self> {
        Persisted::load(dir)
    }

    fn save(&self, dir: &Path) -> Result<()> {
        Persisted::save(self, dir)
    }

    fn trial(&mut self) -> &mut Option<Trial> {
        &mut self.trial
    }

    fn set_progress(&mut self, progress: UpdateProgress) {
        self.update = Some(progress);
    }

    fn set_outcome(&mut self, id: &str, outcome: Outcome) {
        Persisted::set_outcome(self, id, outcome);
    }

    fn log(event: Event<'_>) {
        match event {
            Event::Unreadable(e) | Event::Unwritable(e) => eprintln!("vk-registry: hub: {e:#}"),
            Event::Starting { version, attempt } => {
                eprintln!(
                    "vk-registry: hub: starting vk-registry {version} on trial (attempt {attempt})"
                )
            }
            Event::RolledBack { version, why } => {
                eprintln!("vk-registry: hub: update to {version} rolled back: {why}")
            }
            Event::ConfirmFailed(e) => eprintln!("vk-registry: hub: confirming the update: {e:#}"),
            Event::Installed { version, path } => eprintln!(
                "vk-registry: hub: vk-registry {version} installed at {}",
                path.display()
            ),
            Event::InstallFailed(e) => eprintln!("vk-registry: hub: installing the update: {e:#}"),
            Event::RunInstalledFailed(e) => {
                eprintln!("vk-registry: hub: starting the installed release: {e:#}")
            }
        }
    }
}

impl Persisted {
    /// Keep `run` as the last gc run, and among the recent ones unless it was a dry run.
    pub fn ran_gc(&mut self, run: GcRun) {
        if !run.dry_run {
            self.recent_gc.push(run.clone());
            let extra =
                (self.recent_gc.len()).saturating_sub(vk_hub_proto::registry::MAX_RECENT_GC);
            self.recent_gc.drain(..extra);
        }
        self.last_gc = Some(run);
    }

    /// Seed older state from its last non-dry run, if `last_gc` holds one, so the next gc
    /// cannot displace it before the hub sees it.
    fn seed_recent_gc(&mut self) {
        if self.recent_gc.is_empty()
            && let Some(run) = self.last_gc.as_ref().filter(|r| !r.dry_run)
        {
            self.recent_gc.push(run.clone());
        }
    }

    /// The state in `dir`, empty if absent. Parse failures include a [`serde_json::Error`]
    /// in the error chain, identified by [`Persisted::unparsable`].
    pub fn load(dir: &Path) -> Result<Self> {
        let mut p = Persisted::load_state(dir)?;
        p.deletes = read(&dir.join(DELETES_FILE))?.unwrap_or_default();
        Ok(p)
    }

    /// [`Persisted::load`] without the delete journal, which a desired state never depends on.
    pub fn load_state(dir: &Path) -> Result<Self> {
        let mut p: Persisted = read(&dir.join(STATE_FILE))?.unwrap_or_default();
        p.seed_recent_gc();
        Ok(p)
    }

    /// Write it whole and private, then sync its directory: confirmation must survive a
    /// crash before the release is installed.
    pub fn save(&self, dir: &Path) -> Result<()> {
        let opened = vk_fs::open_dir(dir)?;
        self.save_in(opened.as_fd())
            .with_context(|| format!("saving the hub state in {}", dir.display()))
    }

    /// [`Persisted::save`] through the open directory `dir`, even after a rename.
    pub fn save_in(&self, dir: BorrowedFd<'_>) -> Result<()> {
        write(dir, DELETES_FILE, &self.deletes)?;
        write(dir, STATE_FILE, self)
    }

    /// Whether [`Persisted::load`] failed to parse a file rather than read it; a read
    /// error may clear on retry.
    pub fn unparsable(e: &anyhow::Error) -> bool {
        e.chain().any(|c| c.is::<serde_json::Error>())
    }

    /// Move each file in `dir` that does not parse to `<file>.unreadable`, replacing the
    /// previous copy through the directory's descriptor. Saving fresh state next syncs the
    /// directory; this rename does not.
    pub fn set_aside(dir: &Path) -> Result<()> {
        let fd = vk_fs::open_dir_nofollow(dir)?;
        let unparsable = |r: Result<()>| r.as_ref().is_err_and(Persisted::unparsable);
        for (name, from, to, bad) in [
            (
                STATE_FILE,
                c"state.json",
                c"state.json.unreadable",
                unparsable(read::<Persisted>(&dir.join(STATE_FILE)).map(drop)),
            ),
            (
                DELETES_FILE,
                c"deletes.json",
                c"deletes.json.unreadable",
                unparsable(read::<Deletes>(&dir.join(DELETES_FILE)).map(drop)),
            ),
        ] {
            if !bad {
                continue;
            }
            // SAFETY: the descriptor is live and both names are NUL-terminated.
            let rc = unsafe {
                libc::renameat(
                    std::os::fd::AsRawFd::as_raw_fd(&fd),
                    from.as_ptr(),
                    std::os::fd::AsRawFd::as_raw_fd(&fd),
                    to.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("setting {} aside", dir.join(name).display()));
            }
        }
        Ok(())
    }

    /// Forget requests from another hub or enrollment. Return whether state changed.
    pub fn adopt_issuer(&mut self, hub: &str, id: &str) -> bool {
        let issuer = Some((hub.to_string(), id.to_string()));
        let mut changed = false;
        if self.deletes.issuer != issuer {
            self.deletes = Deletes {
                issuer: issuer.clone(),
                ..Deletes::default()
            };
            changed = true;
        }
        if self.issuer != issuer {
            *self = Persisted {
                issuer,
                installed: self.installed.take(),
                deletes: std::mem::take(&mut self.deletes),
                ..Persisted::default()
            };
            changed = true;
        }
        changed
    }

    /// The outcome journaled for command `id`.
    pub fn outcome(&self, id: &str) -> Option<&Outcome> {
        self.journal
            .iter()
            .find(|e| e.id == id)
            .map(|e| &e.outcome)
            .or_else(|| self.delete_entry(id).map(|e| &e.outcome))
    }

    fn delete_entry(&self, id: &str) -> Option<&DeleteEntry> {
        self.deletes.journal.iter().find(|e| e.id == id)
    }

    /// Journal the first outcome. Each journal prunes its oldest settled entries above
    /// [`JOURNAL_MAX`]. An expired, finished non-delete can also be pruned because the
    /// registry refuses it on redelivery. Deletes await a recorded or forgotten reply.
    pub fn journal(
        &mut self,
        id: &str,
        op: Operation,
        expires_at: u64,
        outcome: Outcome,
        now: u64,
    ) {
        if let Some(kind) = op.delete_kind() {
            self.deletes.journal.push(DeleteEntry {
                id: id.to_string(),
                kind,
                expires_at,
                outcome,
                recorded: None,
            });
            prune(&mut self.deletes.journal, |e| {
                stored(&e.outcome, e.recorded.as_ref())
            });
            return;
        }
        self.journal.push(Entry {
            id: id.to_string(),
            op,
            expires_at,
            outcome,
            recorded: None,
        });
        prune(&mut self.journal, |e| {
            stored(&e.outcome, e.recorded.as_ref())
                || (e.outcome != Outcome::Accepted && e.expires_at <= now)
        });
    }

    /// Record command `id`'s new outcome.
    pub fn set_outcome(&mut self, id: &str, outcome: Outcome) {
        if let Some(e) = self.journal.iter_mut().find(|e| e.id == id) {
            e.outcome = outcome;
        } else if let Some(e) = self.deletes.journal.iter_mut().find(|e| e.id == id) {
            e.outcome = outcome;
        }
    }

    /// Outstanding acknowledgments. Include deletes only on a session that supports them.
    pub fn unrecorded(&self, stores_deletes: bool) -> Vec<CommandAck> {
        let ack = |id: &str, outcome: &Outcome| CommandAck {
            id: id.to_string(),
            outcome: outcome.clone(),
        };
        self.journal
            .iter()
            .filter(|e| e.recorded.as_ref() != Some(&e.outcome))
            .map(|e| ack(&e.id, &e.outcome))
            .chain(
                self.deletes
                    .journal
                    .iter()
                    .filter(|_| stores_deletes)
                    .filter(|e| e.recorded.as_ref() != Some(&e.outcome))
                    .map(|e| ack(&e.id, &e.outcome)),
            )
            .collect()
    }

    /// Whether an update command is under way: accepted and not ended.
    pub fn update_under_way(&self) -> bool {
        self.journal
            .iter()
            .any(|e| matches!(e.op, Operation::Update { .. }) && e.outcome == Outcome::Accepted)
    }

    /// Fail what a restart cut short: every accepted command but the update on trial, and
    /// the progress of an update that never reached its trial. Whether anything changed.
    pub fn fail_interrupted(&mut self) -> bool {
        const WHY: &str = "interrupted by a restart";
        let on_trial = self.trial.as_ref().map(|t| t.command.clone());
        let mut changed = false;
        let outcomes = self
            .journal
            .iter_mut()
            .filter(|e| on_trial.as_ref() != Some(&e.id))
            .map(|e| &mut e.outcome)
            .chain(self.deletes.journal.iter_mut().map(|e| &mut e.outcome));
        for outcome in outcomes {
            if *outcome == Outcome::Accepted {
                *outcome = Outcome::Failed {
                    message: WHY.to_string(),
                };
                changed = true;
            }
        }
        if let Some(u) = &mut self.update
            && matches!(u.phase, UpdatePhase::Downloading | UpdatePhase::Validating)
            && on_trial.as_ref() != Some(&u.command)
        {
            u.phase = UpdatePhase::Failed;
            u.message = Some(WHY.to_string());
            changed = true;
        }
        changed
    }

    /// Record the hub's acknowledgment and drop counts for a final delete outcome.
    pub fn recorded(&mut self, ack: &CommandAck) {
        if let Some(e) = self.journal.iter_mut().find(|e| e.id == ack.id) {
            e.recorded = Some(ack.outcome.clone());
        } else if let Some(e) = self.deletes.journal.iter_mut().find(|e| e.id == ack.id) {
            e.recorded = Some(ack.outcome.clone());
            if ack.outcome != Outcome::Accepted {
                self.deletes.runs.retain(|d| d.command != ack.id);
            }
        }
    }

    /// Keep removal counts until the hub answers the final outcome.
    pub fn add_delete(&mut self, run: DeleteRun) {
        self.deletes.runs.push(run);
    }

    /// Accepted deletes still running or awaiting a final reply. Capping these at
    /// [`MAX_DELETES`](vk_hub_proto::registry::MAX_DELETES) keeps their counts in one report.
    pub fn deletes_held(&self) -> usize {
        (self.deletes.journal.iter())
            .filter(|e| !matches!(e.outcome, Outcome::Refused { .. } | Outcome::Expired))
            .filter(|e| !stored(&e.outcome, e.recorded.as_ref()))
            .count()
    }

    /// Whether this reply changes a journaled outcome's acknowledgment. Ignore delete
    /// replies on sessions that cannot report whether the hub stored the outcome.
    pub fn records(&self, ack: &CommandAck, stores_deletes: bool) -> bool {
        let recorded = match self.journal.iter().find(|e| e.id == ack.id) {
            Some(e) => &e.recorded,
            None => match self.delete_entry(&ack.id) {
                Some(e) if stores_deletes => &e.recorded,
                _ => return false,
            },
        };
        recorded.as_ref() != Some(&ack.outcome)
    }
}

/// Whether the hub has answered the final outcome.
fn stored(outcome: &Outcome, recorded: Option<&Outcome>) -> bool {
    *outcome != Outcome::Accepted && recorded == Some(outcome)
}

/// Drop the oldest `settled` entries of `journal` past [`JOURNAL_MAX`].
fn prune<T>(journal: &mut Vec<T>, settled: impl Fn(&T) -> bool) {
    while journal.len() > JOURNAL_MAX {
        match journal.iter().position(&settled) {
            Some(i) => {
                journal.remove(i);
            }
            None => break,
        }
    }
}

/// The JSON file at `path`, `None` if absent.
fn read<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>> {
    match vk_peer::net::read_nofollow(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .with_context(|| format!("parsing {}", path.display())),
        Err(e) if vk_peer::net::is_not_found(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Atomically write `value` to `name` in `dir` with mode `0600`, then sync `dir`.
fn write(dir: BorrowedFd<'_>, name: &str, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value).context("encoding the hub state")?;
    vk_fs::write_atomic_durable_in(dir, name.as_ref(), &bytes, 0o600)
        .with_context(|| format!("writing {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gc() -> Operation {
        Operation::Gc {
            retention_days: 30,
            grace_days: 1,
            dry_run: false,
        }
    }

    /// A dry run replaces `last_gc`. Only non-dry runs can displace older runs from
    /// `recent_gc`.
    #[test]
    fn recent_gc_runs_keep_the_latest_real_ones() {
        let run = |at, dry_run| GcRun {
            at,
            dry_run,
            ..GcRun::default()
        };
        let mut p = Persisted::default();
        p.ran_gc(run(1, false));
        p.ran_gc(run(2, true));
        assert_eq!(p.last_gc, Some(run(2, true)));
        assert_eq!(p.recent_gc, [run(1, false)]);
        let max = vk_hub_proto::registry::MAX_RECENT_GC as u64;
        for at in 3..3 + max {
            p.ran_gc(run(at, false));
        }
        let ats: Vec<u64> = p.recent_gc.iter().map(|g| g.at).collect();
        assert_eq!(ats, (3..3 + max).collect::<Vec<_>>());
    }

    #[test]
    fn an_older_last_gc_starts_the_recent_runs() {
        let dir = crate::testtmp::root().join("state-older-gc");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let older = |dry_run: bool| {
            format!(
                r#"{{"last_gc":{{"at":5,"dry_run":{dry_run},"tags_dropped":0,"manifests_dropped":0,"blobs_dropped":0,"bytes_freed":0,"uploads_dropped":0}}}}"#
            )
        };
        std::fs::write(dir.join(STATE_FILE), older(false)).unwrap();
        let mut p = Persisted::load(&dir).unwrap();
        p.ran_gc(GcRun {
            at: 6,
            ..GcRun::default()
        });
        let ats: Vec<u64> = p.recent_gc.iter().map(|g| g.at).collect();
        assert_eq!(ats, [5, 6]);
        std::fs::write(dir.join(STATE_FILE), older(true)).unwrap();
        assert!(Persisted::load(&dir).unwrap().recent_gc.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_ack_is_repeated_until_the_hub_stores_it() {
        let mut p = Persisted::default();
        p.journal("a", gc(), 10, Outcome::Accepted, 0);
        assert_eq!(p.unrecorded(true).len(), 1);
        let ack = CommandAck {
            id: "a".into(),
            outcome: Outcome::Accepted,
        };
        assert!(p.records(&ack, true));
        p.recorded(&ack);
        assert!(p.unrecorded(true).is_empty());
        // Stored already, or never journaled: nothing to save.
        assert!(!p.records(&ack, true));
        assert!(!p.records(
            &CommandAck {
                id: "b".into(),
                outcome: Outcome::Done,
            },
            true
        ));
        p.set_outcome("a", Outcome::Done);
        assert_eq!(p.unrecorded(true)[0].outcome, Outcome::Done);
    }

    #[test]
    fn another_hub_s_asks_are_forgotten() {
        let mut p = Persisted::default();
        assert!(p.adopt_issuer("https://a", "1"));
        p.journal("x", gc(), 10, Outcome::Done, 0);
        assert!(!p.adopt_issuer("https://a", "1"));
        assert!(p.outcome("x").is_some());
        assert!(p.adopt_issuer("https://b", "1"));
        assert!(p.outcome("x").is_none());
    }

    /// Unrecorded entries are pruned only once expired; commands under way stay.
    #[test]
    fn the_journal_drops_expired_entries_the_hub_never_stored() {
        let mut p = Persisted::default();
        p.journal("accepted", gc(), 10, Outcome::Accepted, 0);
        p.journal("live", gc(), 1000, Outcome::Done, 0);
        for i in 0..JOURNAL_MAX {
            p.journal(&i.to_string(), gc(), 10, Outcome::Done, 100);
        }
        assert_eq!(p.journal.len(), JOURNAL_MAX);
        assert!(p.outcome("accepted").is_some() && p.outcome("live").is_some());
        assert!(p.outcome("0").is_none() && p.outcome("1").is_none());
    }

    #[test]
    fn the_journal_is_bounded_by_settled_entries() {
        let mut p = Persisted::default();
        for i in 0..JOURNAL_MAX + 10 {
            let id = i.to_string();
            p.journal(&id, gc(), 10, Outcome::Done, 0);
            p.recorded(&CommandAck {
                id,
                outcome: Outcome::Done,
            });
        }
        assert_eq!(p.journal.len(), JOURNAL_MAX);
        assert!(p.outcome("0").is_none());
    }

    fn delete_repository() -> Operation {
        Operation::DeleteRepository { name: "a/b".into() }
    }

    /// A final acknowledgment drops counts, and only from a hub that stores deletes: one
    /// rolled back past them is sent no delete's acknowledgment, and its answers count for
    /// nothing.
    #[test]
    fn delete_counts_last_until_the_hub_stores_the_outcome() {
        let mut p = Persisted::default();
        p.journal("d", delete_repository(), 10, Outcome::Accepted, 0);
        p.add_delete(DeleteRun {
            command: "d".into(),
            removed: 2,
            ..DeleteRun::default()
        });
        p.set_outcome("d", Outcome::Done);
        let ack = |outcome| CommandAck {
            id: "d".into(),
            outcome,
        };
        assert!(p.unrecorded(false).is_empty());
        assert!(!p.records(&ack(Outcome::Done), false));
        assert_eq!(p.unrecorded(true), [ack(Outcome::Done)]);
        assert!(p.records(&ack(Outcome::Accepted), true));
        p.recorded(&ack(Outcome::Accepted));
        assert_eq!(
            p.deletes.runs.len(),
            1,
            "gone on the hub's storing an earlier outcome"
        );
        p.recorded(&ack(Outcome::Done));
        assert!(p.deletes.runs.is_empty());
        assert!(!p.records(&ack(Outcome::Done), true));
    }

    /// Deletes running and those whose outcome awaits the hub hold a place each. A full
    /// journal keeps an expired delete's outcome and counts until the hub stores them.
    #[test]
    fn deletes_held_count_running_and_unrecorded_ones() {
        let mut p = Persisted::default();
        p.journal("a", delete_repository(), 10, Outcome::Accepted, 0);
        p.journal("b", delete_repository(), 10, Outcome::Done, 0);
        p.add_delete(DeleteRun {
            command: "b".into(),
            ..DeleteRun::default()
        });
        p.journal("c", delete_repository(), 10, Outcome::Done, 0);
        p.recorded(&CommandAck {
            id: "c".into(),
            outcome: Outcome::Done,
        });
        assert_eq!(p.deletes_held(), 2);
        for i in 0..JOURNAL_MAX {
            let id = i.to_string();
            p.journal(&id, delete_repository(), 10, Outcome::Done, 100);
            p.recorded(&CommandAck {
                id,
                outcome: Outcome::Done,
            });
        }
        assert!(
            p.outcome("c").is_none(),
            "a stored outcome outlived the bound"
        );
        assert_eq!(p.outcome("b"), Some(&Outcome::Done));
        assert_eq!(p.deletes.runs.len(), 1);
        assert_eq!(p.deletes_held(), 2);
        assert_eq!(p.unrecorded(true).len(), 2);
    }

    /// Each journal prunes its own entries. Delete entries omit the command's target list.
    #[test]
    fn the_journals_are_pruned_apart_and_deletes_keep_no_names() {
        let dir = crate::testtmp::root().join("hub-state-journals");
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = Persisted::default();
        let long = "a".repeat(vk_hub_proto::registry::MAX_REPOSITORY_LEN);
        let settle = |p: &mut Persisted, id: &str| {
            p.recorded(&CommandAck {
                id: id.into(),
                outcome: Outcome::Done,
            })
        };
        for i in 0..JOURNAL_MAX {
            let id = format!("d{i}");
            let names = vec![long.clone(); vk_hub_proto::registry::MAX_DELETE_NAMES];
            p.journal(
                &id,
                Operation::DeleteRepositories { names },
                10,
                Outcome::Done,
                0,
            );
            settle(&mut p, &id);
        }
        p.journal("g", gc(), 10, Outcome::Done, 0);
        settle(&mut p, "g");
        p.save(&dir).unwrap();
        let mut p = Persisted::load(&dir).unwrap();
        p.journal("d-last", delete_repository(), 10, Outcome::Done, 0);
        assert!(p.outcome("g").is_some(), "a delete pushed out a newer gc");
        assert!(p.outcome("d0").is_none() && p.outcome("d1").is_some());
        assert_eq!(p.deletes.journal.len(), JOURNAL_MAX);
        assert_eq!(
            p.deletes.journal.last().unwrap().kind,
            DeleteKind::Repository
        );
        let size = std::fs::metadata(dir.join(DELETES_FILE)).unwrap().len();
        assert!(size < 128 * 1024, "{size} bytes");
    }

    /// The state as 0.121.0, the last release without deletes, has it: what it reads of a
    /// newer state file, and writes back.
    mod v0_121 {
        use serde::{Deserialize, Serialize};
        use vk_hub_proto::registry::{DesiredState, GcRun};
        use vk_hub_proto::{Outcome, UpdateProgress};

        #[derive(Debug, Deserialize, Serialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        #[allow(dead_code)]
        pub enum Operation {
            Gc {
                retention_days: u64,
                grace_days: u64,
                #[serde(default)]
                dry_run: bool,
            },
            Update {
                version: String,
                sha256: String,
                size: u64,
                #[serde(default)]
                signature: Option<String>,
            },
        }

        #[derive(Debug, Deserialize, Serialize)]
        #[allow(dead_code)]
        pub struct Entry {
            pub id: String,
            pub op: Operation,
            pub expires_at: u64,
            pub outcome: Outcome,
            #[serde(default)]
            pub recorded: Option<Outcome>,
        }

        #[derive(Debug, Deserialize, Serialize)]
        #[allow(dead_code)]
        pub struct Persisted {
            #[serde(default)]
            pub issuer: Option<(String, String)>,
            #[serde(default)]
            pub applied: Option<DesiredState>,
            #[serde(default)]
            pub journal: Vec<Entry>,
            #[serde(default)]
            pub last_gc: Option<GcRun>,
            #[serde(default)]
            pub scheduled_gc_at: Option<u64>,
            #[serde(default)]
            pub trial: Option<super::Trial>,
            #[serde(default)]
            pub update: Option<UpdateProgress>,
            #[serde(default)]
            pub installed: Option<std::path::PathBuf>,
        }
    }

    /// 0.121.0 reads `state.json` and writes it back without what it does not know. It never
    /// opens `deletes.json`, so the delete journal outlasts a rollback: a delete the hub
    /// redelivers after it is answered with its outcome, not run again.
    #[test]
    fn deletes_survive_a_rollback() {
        let dir = crate::testtmp::root().join("hub-state-rollback");
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = Persisted::default();
        assert!(p.adopt_issuer("https://hub", "r"));
        p.applied = Some(DesiredState {
            generation: 3,
            read_only: Some(true),
            ..DesiredState::default()
        });
        p.journal("g", gc(), 10, Outcome::Done, 0);
        p.journal("d", delete_repository(), 10, Outcome::Done, 0);
        p.journal(
            "f",
            Operation::DeleteFlat { prefix: "c".into() },
            10,
            Outcome::Accepted,
            0,
        );
        p.journal(
            "m",
            Operation::DeleteRepositories {
                names: vec!["a/c".into(), "a/d".into()],
            },
            10,
            Outcome::Done,
            0,
        );
        p.add_delete(DeleteRun {
            command: "d".into(),
            removed: 1,
            ..DeleteRun::default()
        });
        p.save(&dir).unwrap();

        // 0.121.0 reads the state and saves it again.
        let bytes = std::fs::read(dir.join(STATE_FILE)).unwrap();
        let old: v0_121::Persisted = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(old.applied.as_ref().unwrap().read_only, Some(true));
        let ids: Vec<&str> = old.journal.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["g"]);
        std::fs::write(dir.join(STATE_FILE), serde_json::to_vec(&old).unwrap()).unwrap();

        let mut back = Persisted::load(&dir).unwrap();
        assert!(!back.adopt_issuer("https://hub", "r"));
        let ids: Vec<&str> = back.journal.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["g"]);
        let ids: Vec<&str> = back.deletes.journal.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["d", "f", "m"]);
        assert_eq!(back.outcome("d"), Some(&Outcome::Done));
        assert_eq!(back.deletes.runs, p.deletes.runs);
        // Another enrollment forgets them.
        assert!(back.adopt_issuer("https://hub", "other"));
        assert!(back.outcome("d").is_none() && back.deletes.runs.is_empty());
        // A file 0.121.0 wrote reads as it did.
        let old_file = br#"{"journal":[{"id":"g","op":{"kind":"gc","retention_days":30,"grace_days":1},"expires_at":10,"outcome":{"state":"done"}}]}"#;
        let p: Persisted = serde_json::from_slice(old_file).unwrap();
        assert_eq!(p.journal.len(), 1);
    }

    /// A file that does not parse is set aside alone; the other one stays.
    #[test]
    fn an_unparsable_file_is_set_aside_alone() {
        let dir = crate::testtmp::root().join("hub-state-aside");
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = Persisted::default();
        p.adopt_issuer("https://hub", "r");
        p.journal("g", gc(), 10, Outcome::Done, 0);
        p.save(&dir).unwrap();
        std::fs::write(dir.join(DELETES_FILE), b"{ not json").unwrap();
        let e = Persisted::load(&dir).unwrap_err();
        assert!(Persisted::unparsable(&e), "{e:#}");
        Persisted::set_aside(&dir).unwrap();
        assert!(dir.join("deletes.json.unreadable").is_file());
        let p = Persisted::load(&dir).unwrap();
        assert!(p.outcome("g").is_some());
    }

    #[test]
    fn a_restart_fails_what_it_interrupted_but_the_trial() {
        let update = || Operation::Update {
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            size: 1,
            signature: None,
        };
        let progress = |command: &str| UpdateProgress {
            command: command.into(),
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            phase: UpdatePhase::Downloading,
            message: None,
        };
        let mut p = Persisted::default();
        p.journal("gc", gc(), 10, Outcome::Accepted, 0);
        p.journal("u", update(), 10, Outcome::Accepted, 0);
        p.journal("done", gc(), 10, Outcome::Done, 0);
        p.update = Some(progress("u"));
        assert!(p.update_under_way());
        assert!(p.fail_interrupted());
        for id in ["gc", "u"] {
            assert!(matches!(*p.outcome(id).unwrap(), Outcome::Failed { .. }));
        }
        assert_eq!(p.outcome("done"), Some(&Outcome::Done));
        assert_eq!(p.update.as_ref().unwrap().phase, UpdatePhase::Failed);
        assert!(!p.update_under_way());
        assert!(!p.fail_interrupted());

        // The update on trial goes on: the release confirms or the previous binary ends it.
        p.journal("t", update(), 10, Outcome::Accepted, 0);
        p.update = Some(UpdateProgress {
            phase: UpdatePhase::Validating,
            ..progress("t")
        });
        p.trial = Some(Trial {
            command: "t".into(),
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            exe: PathBuf::from("/x"),
            exe_id: (0, 0),
            next: PathBuf::from("/y"),
            previous: "1".repeat(64),
            attempts: 1,
            deadline: 1,
            confirmed: false,
        });
        assert!(!p.fail_interrupted());
        assert_eq!(p.outcome("t"), Some(&Outcome::Accepted));
        assert!(p.update_under_way());
    }
}
