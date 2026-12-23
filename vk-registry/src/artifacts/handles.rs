//! Expiring handles a pipeline's jobs mint: capability URLs and handoff tickets.
//!
//! A handle is a secret, `<prefix><gitlab>_<project>_<pipeline>_<64 hex digits>`, naming the
//! pipeline that minted it. The pipelines of a kind each have a file,
//! `<kind>/<gitlab>/<project>/<pipeline>.json`: a list of rows, each kept by the sha256 of its
//! handle, never the handle, with its expiry. A file changes under a lock and is replaced
//! whole, durably, as a pipeline's delegations are; gc drops the expired rows. The locks are
//! a fixed set the files share, so the store gains no lock file with each pipeline.
//!
//! A later release may add fields that restrict access. [`Artifacts::handle_row`] rejects
//! rows with unknown fields. They still count against the pipeline's limit and survive
//! unchanged until expiry or revocation, individually or in bulk.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;

use super::Artifacts;
use super::dirs::DIR_LOCKS;
use super::durable;
use super::objects::DirOwner;

/// A kind of handle: the directory its files are in, its handles' prefix, and how long the
/// longest of them lasts.
pub(super) struct Kind {
    pub dir: &'static str,
    pub prefix: &'static str,
    pub longest: u64,
}

/// A row as kept, and the fields every row has.
pub(super) type Row = serde_json::Value;

/// The handle files share 256 locks: each file changes under the one named by the first hex
/// digits of its path's sha256, in this process or another.
const LOCK_STRIPE_DIGITS: usize = 2;

/// Durable, irreversible states such as ticket redemptions, by store. This process synced each
/// row after writing it or reading it under lock.
static SETTLED: Mutex<Vec<Settled>> = Mutex::new(Vec::new());

/// The states settled in one store, by file and state: forgotten past [`SETTLED_MAX`], and once
/// the handle that noted the first is gone, which costs only extra syncs.
struct Settled {
    /// The directory the store is open on: every handle on it shares the entry, whatever path
    /// it was opened by, and one on another directory put at that path does not.
    root: Weak<vk_fs::Dir>,
    states: HashSet<(PathBuf, String)>,
}

const SETTLED_MAX: usize = 1 << 16;

/// Run `f` on the states settled in the store open on `root`.
fn settled_in<T>(
    root: &Arc<vk_fs::Dir>,
    f: impl FnOnce(&mut HashSet<(PathBuf, String)>) -> T,
) -> T {
    let mut stores = SETTLED.lock().unwrap_or_else(|e| e.into_inner());
    stores.retain(|s| s.root.strong_count() > 0);
    let found = stores.iter().position(|s| {
        s.root
            .upgrade()
            .is_some_and(|r| Arc::ptr_eq(&r, root) || r.same(root).unwrap_or(false))
    });
    let i = found.unwrap_or_else(|| {
        stores.push(Settled {
            root: Arc::downgrade(root),
            states: HashSet::new(),
        });
        stores.len() - 1
    });
    f(&mut stores[i].states)
}

/// Sync the directory `dir` below `root`, if there is one: what was removed from it stays
/// removed.
fn sync_if_there(root: &vk_fs::Dir, dir: &Path) -> Result<()> {
    match root.dir(dir) {
        Ok(dir) => durable::sync_dir(&dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("reading {}", root.at(dir))),
    }
}

pub(super) fn key_of(row: &Row) -> &str {
    row["key"].as_str().unwrap_or_default()
}

pub(super) fn expires_of(row: &Row) -> u64 {
    row["expires"].as_u64().unwrap_or(0)
}

/// A new handle of `owner`, and the sha256 it is kept by.
pub(super) fn mint(kind: &Kind, owner: &DirOwner) -> Result<(String, String)> {
    let mut secret = [0u8; 32];
    vk_peer::fill_random(&mut secret).context("making a handle")?;
    let handle = format!(
        "{}{}_{}_{}_{}",
        kind.prefix,
        owner.gitlab,
        owner.project_id,
        owner.pipeline,
        vk_hub_proto::to_hex(&secret)
    );
    let key = crate::sha256_hex_raw(handle.as_bytes());
    Ok((handle, key))
}

/// The pipeline a handle of `kind` names and the sha256 it is kept by, if it is one.
pub(super) fn parse(kind: &Kind, handle: &str) -> Option<(DirOwner, String)> {
    let mut parts = handle.strip_prefix(kind.prefix)?.split('_');
    let (gitlab, project, pipeline, secret) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let number = |s: &str| {
        (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    let owner = DirOwner {
        gitlab: gitlab.to_string(),
        project_id: number(project)?,
        pipeline: number(pipeline)?,
    };
    (parts.next().is_none() && vk_hub_proto::valid_id(gitlab) && vk_hub_proto::valid_sha256(secret))
        .then(|| (owner, crate::sha256_hex_raw(handle.as_bytes())))
}

fn parse_rows(bytes: &[u8]) -> Result<Vec<Row>> {
    let rows: Vec<Row> = serde_json::from_slice(bytes)?;
    if rows
        .iter()
        .any(|r| r["key"].as_str().is_none() || r["expires"].as_u64().is_none())
    {
        bail!("a row with no key or expiry");
    }
    Ok(rows)
}

impl Artifacts {
    /// `owner`'s file of `kind`, relative to the store's root.
    pub(super) fn handles_file(&self, kind: &Kind, owner: &DirOwner) -> PathBuf {
        Path::new(kind.dir)
            .join(&owner.gitlab)
            .join(owner.project_id.to_string())
            .join(format!("{}.json", owner.pipeline))
    }

    fn lock_handles_file(&self, rel: &Path) -> Result<[crate::LockGuard; 2]> {
        let hash = crate::sha256_hex_raw(rel.as_os_str().as_encoded_bytes());
        let own = format!("{DIR_LOCKS}/handles-{}", &hash[..LOCK_STRIPE_DIGITS]);
        let own = self.store.flock_at(&own, libc::LOCK_EX)?;
        Ok([own, self.store.lock_shared()?])
    }

    /// The locks a change of `owner`'s handles of `kind` is made under, in this process or
    /// another: the one its file shares; and the store's shared, so a gc waits for it.
    pub(super) fn lock_handles(
        &self,
        kind: &Kind,
        owner: &DirOwner,
    ) -> Result<[crate::LockGuard; 2]> {
        self.lock_handles_file(&self.handles_file(kind, owner))
    }

    /// `owner`'s rows of `kind` as kept, expired ones included; none when it has no file.
    pub(super) fn read_handles(&self, kind: &Kind, owner: &DirOwner) -> Result<Vec<Row>> {
        let path = self.handles_file(kind, owner);
        let at = self.store.root.at(&path);
        match at.read() {
            Ok(bytes) => parse_rows(&bytes).with_context(|| format!("the handles in {at}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e).with_context(|| format!("reading {at}")),
        }
    }

    /// Keep `rows` as `owner`'s of `kind`, durably; no file for none. Under
    /// [`Artifacts::lock_handles`].
    pub(super) fn write_handles(&self, kind: &Kind, owner: &DirOwner, rows: &[Row]) -> Result<()> {
        let path = self.handles_file(kind, owner);
        let at = self.store.root.at(&path);
        if !rows.is_empty() {
            return self.write_handles_file(&durable::place(&at)?, rows);
        }
        match at.pin_parent() {
            Ok(held) => self.write_handles_file(&held, rows),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("opening {at}")),
        }
    }

    /// Keep `rows` in the file `at`, in its directory, which is there; no file for none.
    fn write_handles_file(&self, at: &vk_fs::Held, rows: &[Row]) -> Result<()> {
        if rows.is_empty() {
            match at.unlink() {
                Ok(()) => {
                    durable::log::event(durable::log::Event::Removed(durable::shown(at)))?;
                }
                // Gone already, perhaps by a removal that failed before its sync.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("removing {at}")),
            }
            return durable::sync_dir(at.dir());
        }
        durable::replace(at, &serde_json::to_vec(rows)?, &self.store.uploads()?)
    }

    /// Under [`Artifacts::lock_handles`], sync the current state before acknowledging it.
    /// An earlier write or removal may have failed before sync and could be lost on power
    /// failure. If `kept` is true, the caller read a row, so a missing file is an error.
    pub(super) fn settle_handles(&self, kind: &Kind, owner: &DirOwner, kept: bool) -> Result<()> {
        let path = self.handles_file(kind, owner);
        let at = self.store.root.at(&path);
        let held = match at.pin_parent() {
            Ok(held) => held,
            Err(e) if !kept && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("opening {at}")),
        };
        if kept || held.exists().with_context(|| format!("reading {at}"))? {
            return durable::sync_existing(&held);
        }
        durable::sync_dir(held.dir())
    }

    /// Make durable that project `project_id` of instance `gitlab` holds the files of `kind`
    /// it now does, a pipeline's removed ones included.
    pub(super) fn settle_handle_files(
        &self,
        kind: &Kind,
        gitlab: &str,
        project_id: u64,
    ) -> Result<()> {
        let dir = Path::new(kind.dir)
            .join(gitlab)
            .join(project_id.to_string());
        sync_if_there(&self.store.root, &dir)
    }

    /// Whether this process knows `owner`'s row of `kind` durable in the state `state` names
    /// ([`Artifacts::note_settled`]).
    pub(super) fn settled(&self, kind: &Kind, owner: &DirOwner, state: &str) -> bool {
        let row = (self.handles_file(kind, owner), state.to_string());
        settled_in(&self.store.root, |states| states.contains(&row))
    }

    /// Note that `owner`'s row of `kind` is durable in the state `state` names, one it never
    /// leaves: written and synced, or read under its lock and synced
    /// ([`Artifacts::settle_handles`]).
    pub(super) fn note_settled(&self, kind: &Kind, owner: &DirOwner, state: &str) {
        let row = (self.handles_file(kind, owner), state.to_string());
        settled_in(&self.store.root, |states| {
            if states.len() >= SETTLED_MAX {
                states.clear();
            }
            states.insert(row);
        });
    }

    /// Forget what this process knows durable, as one just started does.
    #[cfg(test)]
    pub(super) fn forget_settled() {
        SETTLED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// The pipelines of project `project_id` of instance `gitlab` that have a file of `kind`.
    pub(super) fn handle_owners(
        &self,
        kind: &Kind,
        gitlab: &str,
        project_id: u64,
    ) -> Result<Vec<u64>> {
        let dir = Path::new(kind.dir)
            .join(gitlab)
            .join(project_id.to_string());
        let opened = match self.store.root.dir(&dir) {
            Ok(opened) => opened,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(e).with_context(|| format!("reading {}", self.store.root.at(&dir)));
            }
        };
        let entries = match opened.entries() {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(e).with_context(|| format!("reading {}", self.store.root.at(&dir)));
            }
        };
        let mut pipelines = Vec::new();
        for entry in entries {
            let name = entry?.into_name();
            let pipeline = (name.to_str())
                .and_then(|n| n.strip_suffix(".json"))
                .and_then(|n| n.parse::<u64>().ok());
            pipelines.extend(pipeline);
        }
        pipelines.sort_unstable();
        Ok(pipelines)
    }

    /// The row `handle` of `kind` names, live at `now`, with the pipeline that minted it and
    /// the sha256 it is kept by: `None` for what is no handle, or names a row unknown,
    /// expired, or that this release does not understand, `T` refusing the fields it does
    /// not know.
    pub(super) fn handle_row<T: DeserializeOwned>(
        &self,
        kind: &Kind,
        handle: &str,
        now: u64,
    ) -> Result<Option<(DirOwner, String, T)>> {
        let Some((owner, key)) = parse(kind, handle) else {
            return Ok(None);
        };
        let rows = self.read_handles(kind, &owner)?;
        let row = rows
            .into_iter()
            .find(|r| key_of(r) == key && expires_of(r) > now)
            .and_then(|r| serde_json::from_value(r).ok());
        Ok(row.map(|row| (owner, key, row)))
    }

    /// Drop every row of `kind` expired at `now`, and a file that does not read once nothing
    /// in it can be live still. How many rows went. A file that cannot be swept is left for
    /// the next gc, and the first such failure returned once the others are done.
    pub(super) fn sweep_handles(&self, kind: &Kind, now: u64) -> Result<usize> {
        self.sweep_projects(kind.dir, "handles", |file, at| {
            self.sweep_handles_file(kind, file, at, now)
        })
    }

    fn sweep_handles_file(
        &self,
        kind: &Kind,
        file: &Path,
        at: &vk_fs::Held,
        now: u64,
    ) -> Result<usize> {
        let _lock = self.lock_handles_file(file)?;
        let read = match at.read() {
            Ok(bytes) => parse_rows(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => Err(e.into()),
        };
        let rows = match read {
            Ok(rows) => rows,
            Err(e) => {
                let written = super::files::mtime_at(&at.stat()?);
                if written.saturating_add(kind.longest) >= now {
                    return Err(e.context("not readable"));
                }
                eprintln!(
                    "vk-registry: artifacts: removing the unreadable handles in {at}, all \
                     expired: {e:#}"
                );
                at.unlink()?;
                return Ok(0);
            }
        };
        let live: Vec<Row> = (rows.iter())
            .filter(|r| expires_of(r) > now)
            .cloned()
            .collect();
        if live.len() < rows.len() {
            self.write_handles_file(at, &live)?;
        }
        Ok(rows.len() - live.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIND: Kind = Kind {
        dir: "capabilities",
        prefix: "vkc_",
        longest: 3600,
    };

    /// What is known durable is known of a directory: by every handle on it, and by none on
    /// another put at its path.
    #[test]
    fn a_settled_state_is_of_the_directory_it_was_settled_in() {
        // Alone: other tests forget what the process knows.
        if vk_testchild::rerun_alone(
            "artifacts::handles::tests::a_settled_state_is_of_the_directory_it_was_settled_in",
        ) {
            return;
        }
        let a = super::super::dirs::tests::open("handles-settled");
        let base = a.root().parent().unwrap().to_path_buf();
        a.note_settled(&KIND, &owner(), "x");
        let again = super::super::dirs::tests::open_at(&base);
        assert!(again.settled(&KIND, &owner(), "x"));
        std::fs::rename(a.root(), base.join("moved")).unwrap();
        let other = super::super::dirs::tests::open_at(&base);
        assert_eq!(other.root(), a.root());
        assert!(!other.settled(&KIND, &owner(), "x"));
        assert!(a.settled(&KIND, &owner(), "x"));
    }

    fn owner() -> DirOwner {
        DirOwner {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline: 100,
        }
    }

    #[test]
    fn a_handle_names_its_pipeline_and_no_other_kind() {
        let (handle, key) = mint(&KIND, &owner()).unwrap();
        assert_eq!(parse(&KIND, &handle), Some((owner(), key.clone())));
        assert_ne!(key, handle);
        let other = Kind {
            prefix: "vkh_",
            ..KIND
        };
        assert_eq!(parse(&other, &handle), None);
        for bad in [
            "",
            "vkc_",
            &handle[..handle.len() - 1],
            &format!("{handle}_x"),
            &handle.replace("_7_", "_07_"),
            &handle.replace("_7_", "_../x_"),
        ] {
            assert_eq!(parse(&KIND, bad), None, "{bad}");
        }
    }

    /// Rows are kept by their handle's sha256, found while live, and swept once expired; a
    /// row of another shape, a field more or a field less, is found by no one and kept as it
    /// is until it expires.
    #[test]
    fn rows_are_kept_until_they_expire() {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Named {
            #[serde(rename = "key")]
            _key: String,
            #[serde(rename = "expires")]
            _expires: u64,
            name: String,
        }
        let a = super::super::dirs::tests::open("handles");
        let (handle, key) = mint(&KIND, &owner()).unwrap();
        let (later, later_key) = mint(&KIND, &owner()).unwrap();
        let (foreign, foreign_key) = mint(&KIND, &owner()).unwrap();
        let (newer, newer_key) = mint(&KIND, &owner()).unwrap();
        let more = serde_json::json!({
            "key": newer_key, "expires": 200, "name": "c", "only_from": "10.0.0.0/8",
        });
        {
            let _lock = a.lock_handles(&KIND, &owner()).unwrap();
            let rows = [
                serde_json::json!({ "key": key, "expires": 100, "name": "a" }),
                serde_json::json!({ "key": later_key, "expires": 200, "name": "b" }),
                serde_json::json!({ "key": foreign_key, "expires": 200, "title": 1 }),
                more.clone(),
            ];
            a.write_handles(&KIND, &owner(), &rows).unwrap();
        }
        // The lock is one of a fixed set, whatever the pipeline.
        let locks: Vec<String> = std::fs::read_dir(a.store.root.shown().join(DIR_LOCKS))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("handles-"))
            .collect();
        assert_eq!(locks.len(), 1, "{locks:?}");
        assert_eq!(locks[0].len(), "handles-".len() + 2, "{locks:?}");
        let file = a.root().join(a.handles_file(&KIND, &owner()));
        let kept = std::fs::read_to_string(&file).unwrap();
        assert!(!kept.contains(&handle) && kept.contains(&key));
        let found = |handle: &str, now| {
            a.handle_row::<Named>(&KIND, handle, now)
                .unwrap()
                .map(|(o, _, n)| (o, n.name))
        };
        assert_eq!(found(&handle, 99), Some((owner(), "a".into())));
        assert_eq!(found(&handle, 100), None);
        assert_eq!(found(&later, 100), Some((owner(), "b".into())));
        assert_eq!(found(&foreign, 100), None);
        assert_eq!(
            found(&newer, 100),
            None,
            "a field this release does not know"
        );
        assert_eq!(found(&mint(&KIND, &owner()).unwrap().0, 0), None);
        assert_eq!(a.sweep_handles(&KIND, 100).unwrap(), 1);
        let kept = a.read_handles(&KIND, &owner()).unwrap();
        assert_eq!(kept.len(), 3);
        assert!(kept.contains(&more), "kept with the field it came with");
        assert_eq!(a.sweep_handles(&KIND, 200).unwrap(), 3);
        assert!(!file.exists());
        // A file that does not read is left while a row in it could be live.
        std::fs::write(&file, b"not json").unwrap();
        let written = vk_peer::now_secs();
        assert!(a.sweep_handles(&KIND, written + 60).is_err());
        assert_eq!(a.sweep_handles(&KIND, written + 3700).unwrap(), 0);
        assert!(!file.exists());
    }
}
