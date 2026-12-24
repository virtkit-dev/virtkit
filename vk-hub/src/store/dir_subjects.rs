//! `vk-hub subjects` stores named `[[subject]]` tables alongside `hub.toml` without a restart.
//! Placement reads them in [`super::Db::mint_snapshot`] and applies them in name order
//! after the configured subjects. Order matters because the registry prefers the first
//! eligible grant that assigns an entry to the job's ref.
//!
//! Each change advances the stored subjects' generation and creates an audit entry.
//! Issued tokens keep their directories until they expire.

use anyhow::{Context, Result, bail};
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};

use super::{Db, append_audit, decode, encode};
use crate::dirs::{DirSubject, MAX_SUBJECTS};

/// Key: a subject's name. Value: JSON [`SubjectRow`].
pub(super) const DIR_SUBJECTS: TableDefinition<&str, &[u8]> = TableDefinition::new("dir_subjects");
/// [`GENERATION`] holds the generation of the entire set of stored subjects.
pub(super) const DIR_SUBJECTS_META: TableDefinition<&str, u64> =
    TableDefinition::new("dir_subjects_meta");
const GENERATION: &str = "generation";

/// The largest subject the hub stores, as JSON.
pub const MAX_SUBJECT_BYTES: usize = 16 * 1024;

/// A stored subject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectRow {
    pub name: String,
    pub subject: DirSubject,
    /// Starts at 1 and increments on each change to this subject.
    pub version: u64,
    /// Generation of the set after this subject's last change.
    pub generation: u64,
    pub created_at: u64,
    pub created_by: String,
    pub updated_at: u64,
    pub updated_by: String,
}

/// The expected generation differs from the current one.
#[derive(Debug)]
pub struct SubjectsChanged;

impl std::fmt::Display for SubjectsChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the hub's subjects changed since this change was prepared")
    }
}

impl std::error::Error for SubjectsChanged {}

/// Whether `name` may name a stored subject: 1 to 64 ASCII letters, digits, `.`, `_` and `-`.
pub fn valid_subject_name(name: &str) -> bool {
    vk_hub_proto::egress::valid_rule_name(name)
}

/// Apply the `hub.toml` checks and enforce [`crate::dirs::MAX_SELECTORS`] and
/// [`MAX_SUBJECT_BYTES`].
pub fn check_stored_subject(subject: &DirSubject) -> Result<(), String> {
    subject.check_stored()?;
    let len = serde_json::to_vec(subject)
        .map_err(|e| e.to_string())?
        .len();
    if len > MAX_SUBJECT_BYTES {
        return Err(format!(
            "{len} bytes as stored, past the {MAX_SUBJECT_BYTES} the hub takes"
        ));
    }
    Ok(())
}

/// The generation starts at 0 before the first change.
fn generation_in<T: ReadableTable<&'static str, u64>>(table: &T) -> Result<u64> {
    Ok(table.get(GENERATION)?.map_or(0, |g| g.value()))
}

/// The stored subjects of `table`, by name.
pub(super) fn rows_in<T: ReadableTable<&'static str, &'static [u8]>>(
    table: &T,
) -> Result<Vec<SubjectRow>> {
    let mut out = Vec::new();
    for entry in table.iter()? {
        let entry = entry?;
        out.push(row_of(entry.1.value())?);
    }
    Ok(out)
}

/// Decode a stored subject. Hubs before 0.143 stored `handoff` rules, which `share` rules
/// replace, and grants with `via = "delegation"`, which only a child pipeline could use. Ignore a
/// `handoff` rule. Drop a grant with `via` completely: without its `via`, the job itself could use
/// it. Keep the other grants. Any other unknown field is an error.
fn row_of(bytes: &[u8]) -> Result<SubjectRow> {
    let refused = match decode::<SubjectRow>(bytes) {
        Ok(row) => return Ok(row),
        Err(e) => e,
    };
    let Ok(mut row) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return Err(refused);
    };
    let mut dropped = false;
    if let Some(subject) = row.get_mut("subject").and_then(|s| s.as_object_mut()) {
        dropped |= drop_retired(subject);
        for route in (subject.get_mut("route").and_then(|r| r.as_array_mut()))
            .into_iter()
            .flatten()
        {
            dropped |= route.as_object_mut().is_some_and(drop_retired);
        }
    }
    match dropped {
        true => serde_json::from_value(row).context("reading a stored subject"),
        false => Err(refused),
    }
}

/// Remove from `part`, a stored subject or one of its routes, what [`row_of`] ignores. Return
/// whether there was any.
fn drop_retired(part: &mut serde_json::Map<String, serde_json::Value>) -> bool {
    let mut dropped = part.remove("handoff").is_some();
    if let Some(grant) = part.get_mut("grant").and_then(|g| g.as_array_mut()) {
        let held = grant.len();
        grant.retain(|rule| rule.get("via").is_none());
        dropped |= grant.len() < held;
    }
    dropped
}

/// The stored subjects and their generation, from the read `txn`.
pub(super) fn read_in(txn: &redb::ReadTransaction) -> Result<(u64, Vec<SubjectRow>)> {
    let generation = generation_in(&txn.open_table(DIR_SUBJECTS_META)?)?;
    let rows = rows_in(&txn.open_table(DIR_SUBJECTS)?)?;
    Ok((generation, rows))
}

impl Db {
    /// The stored subjects, by name, and their generation.
    pub fn stored_dir_subjects(&self) -> Result<(u64, Vec<SubjectRow>)> {
        let txn = self.db.begin_read().context("starting a read")?;
        read_in(&txn)
    }

    /// Add or replace `name` and audit changes under `actor`. Return the stored row and
    /// whether it changed. If supplied, `expect` must match the current generation or the
    /// write fails with [`SubjectsChanged`].
    pub fn put_dir_subject(
        &self,
        name: &str,
        subject: &DirSubject,
        expect: Option<u64>,
        actor: &str,
        now: u64,
    ) -> Result<(SubjectRow, bool)> {
        if !valid_subject_name(name) {
            bail!("subject {name:?}: a name is 1 to 64 ASCII letters, digits, '.', '_' and '-'");
        }
        if let Err(why) = check_stored_subject(subject) {
            bail!("subject {name}: {why}");
        }
        let txn = self.db.begin_write().context("starting a write")?;
        let (row, changed) = {
            let mut table = txn.open_table(DIR_SUBJECTS)?;
            let mut meta = txn.open_table(DIR_SUBJECTS_META)?;
            let now_at = generation_in(&meta)?;
            if expect.is_some_and(|g| g != now_at) {
                return Err(SubjectsChanged.into());
            }
            let before = table.get(name)?.map(|g| row_of(g.value())).transpose()?;
            let generation = now_at.saturating_add(1);
            match before {
                Some(b) if b.subject == *subject => (b, false),
                Some(b) => {
                    let row = SubjectRow {
                        subject: subject.clone(),
                        version: b.version.saturating_add(1),
                        generation,
                        updated_at: now,
                        updated_by: actor.to_string(),
                        ..b
                    };
                    table.insert(name, encode(&row)?.as_slice())?;
                    meta.insert(GENERATION, generation)?;
                    (row, true)
                }
                None => {
                    if table.len()? >= MAX_SUBJECTS as u64 {
                        bail!("the hub stores {MAX_SUBJECTS} subjects already");
                    }
                    let row = SubjectRow {
                        name: name.to_string(),
                        subject: subject.clone(),
                        version: 1,
                        generation,
                        created_at: now,
                        created_by: actor.to_string(),
                        updated_at: now,
                        updated_by: actor.to_string(),
                    };
                    table.insert(name, encode(&row)?.as_slice())?;
                    meta.insert(GENERATION, generation)?;
                    (row, true)
                }
            }
        };
        if changed {
            let verb = if row.version == 1 { "added" } else { "changed" };
            let event = format!(
                "{actor} {verb} subject {} (version {}, generation {}): {}",
                row.name,
                row.version,
                row.generation,
                row.subject.summary()
            );
            append_audit(&txn, None, actor, &event, now)?;
        }
        txn.commit().context("storing a subject")?;
        Ok((row, changed))
    }

    /// Remove `name`, audit the removal under `actor` and return whether the subject existed.
    /// A mismatched `expect` fails with [`SubjectsChanged`].
    pub fn remove_dir_subject(
        &self,
        name: &str,
        expect: Option<u64>,
        actor: &str,
        now: u64,
    ) -> Result<bool> {
        let txn = self.db.begin_write().context("starting a write")?;
        let removed = {
            let mut meta = txn.open_table(DIR_SUBJECTS_META)?;
            let now_at = generation_in(&meta)?;
            if expect.is_some_and(|g| g != now_at) {
                return Err(SubjectsChanged.into());
            }
            let removed = txn.open_table(DIR_SUBJECTS)?.remove(name)?.is_some();
            if removed {
                let generation = now_at.saturating_add(1);
                meta.insert(GENERATION, generation)?;
                let event = format!("{actor} removed subject {name} (generation {generation})");
                append_audit(&txn, None, actor, &event, now)?;
            }
            removed
        };
        txn.commit().context("removing a subject")?;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GL: &str = "0123456789abcdef0123456789abcdef";

    fn subject(dir: &str) -> DirSubject {
        toml::from_str(&format!(
            "gitlab = \"{GL}\"\nproject = 4242\nref_type = \"branch\"\n\
             grant = [{{ dir = \"{dir}\" }}]\n"
        ))
        .unwrap()
    }

    #[test]
    fn subjects_are_stored_changed_and_removed_audited() {
        let db = Db::open_memory().unwrap();
        let (row, changed) = db
            .put_dir_subject("wab", &subject("bastion:iso/others/"), None, "uid 1", 10)
            .unwrap();
        assert!(changed);
        assert_eq!((row.version, row.generation), (1, 1));
        // An identical subject leaves the row and generation unchanged.
        let (_, changed) = db
            .put_dir_subject("wab", &subject("bastion:iso/others/"), None, "uid 1", 11)
            .unwrap();
        assert!(!changed);
        let (row, changed) = db
            .put_dir_subject("wab", &subject("bastion:iso/x/"), Some(1), "uid 2", 12)
            .unwrap();
        assert!(changed);
        assert_eq!(
            (row.version, row.generation, row.created_by.as_str()),
            (2, 2, "uid 1")
        );
        assert_eq!(row.updated_by, "uid 2");
        // Stale edits and removals leave the row intact.
        let stale = db.put_dir_subject("wab", &subject("bastion:iso/y/"), Some(1), "uid 1", 13);
        assert!(
            stale
                .unwrap_err()
                .downcast_ref::<SubjectsChanged>()
                .is_some()
        );
        let stale = db.remove_dir_subject("wab", Some(1), "uid 1", 13);
        assert!(
            stale
                .unwrap_err()
                .downcast_ref::<SubjectsChanged>()
                .is_some()
        );
        // Reject invalid names and subjects before writing.
        assert!(
            db.put_dir_subject("a b", &subject("bastion:x/"), None, "uid 1", 13)
                .is_err()
        );
        assert!(
            db.put_dir_subject("bad", &subject("tags:x/"), None, "uid 1", 13)
                .is_err()
        );
        assert!(db.remove_dir_subject("wab", Some(2), "uid 1", 14).unwrap());
        assert!(!db.remove_dir_subject("wab", None, "uid 1", 15).unwrap());
        let (generation, rows) = db.stored_dir_subjects().unwrap();
        assert_eq!((generation, rows.len()), (3, 0));
        let found = db
            .audit_search(&crate::store::AuditFilter::default(), None, 10)
            .unwrap();
        let events: Vec<&str> = found.rows.iter().map(|(_, r)| r.event.as_str()).collect();
        assert_eq!(
            events,
            vec![
                "uid 1 removed subject wab (generation 3)",
                "uid 2 changed subject wab (version 2, generation 2): gitlab \
                 0123456789abcdef0123456789abcdef, project 4242, branches: \
                 bastion:iso/x/",
                "uid 1 added subject wab (version 1, generation 1): gitlab \
                 0123456789abcdef0123456789abcdef, project 4242, branches: \
                 bastion:iso/others/",
            ]
        );
    }

    #[test]
    fn stored_subjects_are_bounded_apart_from_hub_toml_s() {
        let full = vec![subject("bastion:x/"); MAX_SUBJECTS];
        let db = Db::open_memory().unwrap().with_dir_subjects(full);
        db.put_dir_subject("one", &subject("bastion:y/"), None, "uid 1", 1)
            .unwrap();
        let mut wide = subject("bastion:z/");
        wide.products = (0..=crate::dirs::MAX_SELECTORS)
            .map(|n| format!("p{n}"))
            .collect();
        assert!(wide.check().is_ok());
        let refused = db.put_dir_subject("wide", &wide, None, "uid 1", 2);
        assert!(
            refused
                .unwrap_err()
                .to_string()
                .contains("products: at most 64")
        );
        wide.products.pop();
        db.put_dir_subject("wide", &wide, None, "uid 1", 3).unwrap();
        let mut big = subject("bastion:z/");
        big.grant = (0..vk_hub_proto::token::MAX_DIR_GRANTS)
            .map(|n| crate::dirs::DirRule {
                dir: format!("bastion:{}{n}/", "d".repeat(200)),
                trust: Vec::new(),
            })
            .collect();
        assert!(big.check().is_ok());
        let refused = db.put_dir_subject("big", &big, None, "uid 1", 4);
        assert!(refused.unwrap_err().to_string().contains("past the 16384"));
    }

    /// Rewrite the stored subject `name` with `edit`, as another release would have stored it.
    fn rewrite(db: &Db, name: &str, edit: &dyn Fn(&mut serde_json::Value)) {
        let (_, rows) = db.stored_dir_subjects().unwrap();
        let row = rows.iter().find(|r| r.name == name).unwrap();
        let mut row = serde_json::to_value(row).unwrap();
        edit(&mut row["subject"]);
        let txn = db.db.begin_write().unwrap();
        let bytes = serde_json::to_vec(&row).unwrap();
        (txn.open_table(DIR_SUBJECTS).unwrap())
            .insert(name, bytes.as_slice())
            .unwrap();
        txn.commit().unwrap();
    }

    /// A stored grant with `via` gives nothing, in a subject or in a route, and the other grants
    /// remain. A route that loses all its grants still matches, so that no later route applies.
    #[test]
    fn a_stored_grant_held_for_delegations_gives_nothing() {
        let db = Db::open_memory().unwrap();
        db.put_dir_subject("a", &subject("product:a/"), None, "uid 1", 1)
            .unwrap();
        db.put_dir_subject("b", &subject("product:b/"), None, "uid 1", 2)
            .unwrap();
        let job = crate::dirs::DirJob {
            gitlab: GL.into(),
            project_id: 4242,
            ref_type: Some(vk_hub_proto::job::RefType::Branch),
            git_ref: "main".into(),
            ..Default::default()
        };
        let granted = || -> Vec<String> {
            let rows = db.mint_snapshot().unwrap().subjects;
            let subjects: Vec<DirSubject> = rows.into_iter().map(|r| r.subject).collect();
            (crate::dirs::resolve(&subjects, &job).into_iter())
                .map(|g| g.dir)
                .collect()
        };
        assert_eq!(granted(), ["product:a/", "product:b/"]);
        let held = serde_json::json!({"dir": "product:held/", "via": "delegation"});
        rewrite(&db, "a", &|s| {
            s["grant"].as_array_mut().unwrap().insert(0, held.clone());
        });
        assert_eq!(granted(), ["product:a/", "product:b/"]);
        rewrite(&db, "a", &|s| s["grant"] = serde_json::json!([held]));
        assert_eq!(granted(), ["product:b/"]);
        rewrite(&db, "a", &|s| {
            let s = s.as_object_mut().unwrap();
            s.remove("grant");
            let others = serde_json::json!({"dir": "product:others/"});
            let routes = serde_json::json!([
                {"refs": ["main"], "grant": [held]},
                {"grant": [held, others]},
            ]);
            s.insert("route".into(), routes);
        });
        assert_eq!(granted(), ["product:b/"], "the first route still matches");
        let (_, rows) = db.stored_dir_subjects().unwrap();
        let routes = &rows[0].subject.route;
        assert_eq!((routes[0].grant.len(), routes[1].grant.len()), (0, 1));
    }

    /// A subject stored with the `handoff` rule of an earlier release keeps its grants. Any other
    /// field this release does not know is an error.
    #[test]
    fn a_stored_handoff_rule_is_left_out() {
        let db = Db::open_memory().unwrap();
        let kept = subject("product:a/");
        db.put_dir_subject("a", &kept, None, "uid 1", 1).unwrap();
        let store = |edit: &dyn Fn(&mut serde_json::Value)| rewrite(&db, "a", edit);
        store(&|s| {
            s["handoff"] = serde_json::json!({"from": "x/*", "issuer": "j", "publishers": ["p"]});
        });
        assert_eq!(db.mint_snapshot().unwrap().subjects[0].subject, kept);
        let (_, changed) = db.put_dir_subject("a", &kept, None, "uid 1", 2).unwrap();
        assert!(!changed);
        store(&|s| {
            s["route"] = serde_json::json!([{"handoff": {"from": "x/*"}, "refs": ["main"]}]);
        });
        let (_, rows) = db.stored_dir_subjects().unwrap();
        assert_eq!(rows[0].subject.route[0].refs, ["main"]);
        store(&|s| s["later"] = serde_json::json!(1));
        assert!(db.stored_dir_subjects().is_err());
    }

    #[test]
    fn the_mint_snapshot_reads_the_stored_subjects_by_name() {
        let db = Db::open_memory().unwrap();
        db.put_dir_subject("b", &subject("bastion:b/"), None, "uid 1", 1)
            .unwrap();
        db.put_dir_subject("a", &subject("bastion:a/"), None, "uid 1", 2)
            .unwrap();
        let snap = db.mint_snapshot().unwrap();
        let dirs: Vec<&str> = (snap.subjects.iter())
            .map(|r| r.subject.grant[0].dir.as_str())
            .collect();
        assert_eq!(dirs, ["bastion:a/", "bastion:b/"]);
        assert_eq!(snap.subjects_generation, 2);
    }
}
