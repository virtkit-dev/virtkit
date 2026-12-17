//! The keys the hub signs registry tokens with: which exist, which one signs, and since when
//! the others no longer do. The private keys are files in the hub's `token-keys` directory;
//! a row names its file and carries the public half registries get. Beside them, the token
//! subjects revoked, as removed nodes', which registries refuse.

use anyhow::{Context, Result};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use vk_hub_proto::token::{MAX_TTL_SECS, SKEW_SECS, TokenKey};

use std::collections::BTreeMap;

use super::namespaces::{NAMESPACES, NamespaceRow};
use super::registries::{REGISTRIES, RegistryRow};
use super::relays::{RELAYS, RelayRow, Servers};
use super::{Db, append_audit, decode, encode};

/// Key: the key's ID. Value: JSON [`TokenKeyRow`].
pub(super) const TOKEN_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("token_keys");

/// Key: a revoked token subject, as `node:<id>`. Value: when it was revoked.
pub(super) const REVOKED_SUBJECTS: TableDefinition<&str, u64> =
    TableDefinition::new("revoked_subjects");

/// How long a subject stays revoked: past it, no token signed before the revocation is live,
/// however long it was made to last.
const REVOCATION_KEPT_SECS: u64 = MAX_TTL_SECS + SKEW_SECS;

/// Revoke `subject` as of `now` in `txn`, the write that removes what it names.
pub(super) fn revoke_subject_in(
    txn: &redb::WriteTransaction,
    subject: &str,
    now: u64,
) -> Result<()> {
    txn.open_table(REVOKED_SUBJECTS)?.insert(subject, now)?;
    Ok(())
}

/// A token-signing key as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenKeyRow {
    /// Its private key's file name in the `token-keys` directory.
    pub file: String,
    pub public: TokenKey,
    pub created_at: u64,
    /// Its place among the keys, oldest first, whatever the clock did.
    #[serde(default)]
    pub seq: u64,
    /// When a newer key took over signing; `None` for the newest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at: Option<u64>,
    /// When the hub first found it superseded and signing for no registry: a registry that
    /// has not applied a newer key yet still gets tokens signed with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unused_since: Option<u64>,
}

/// The key to sign registry `row`'s tokens with: the newest whose generation it has applied.
/// This takes a registry that applied a generation to hold its keys; one that pins a fleet
/// root may refuse a key the root did not certify, which the trust model makes the hub check.
pub fn signing_key<'a>(keys: &'a [TokenKeyRow], row: &RegistryRow) -> Option<&'a TokenKeyRow> {
    let applied = row.applied();
    keys.iter().rev().find(|key| {
        row.key_generations
            .get(&key.public.kid)
            .is_some_and(|g| *g <= applied)
    })
}

/// One snapshot captures URL-bound token registries, namespaces, signing keys oldest first,
/// approved relay bindings and enrollment IDs by instance name. Other bound URLs explain
/// missing tokens.
pub struct MintSnapshot {
    pub registries: Vec<(String, RegistryRow, Vec<NamespaceRow>)>,
    pub keys: Vec<TokenKeyRow>,
    pub bound: BTreeMap<String, String>,
    pub instance_ids: BTreeMap<String, String>,
    pub untokened: BTreeMap<String, String>,
    /// The registry the hub chose to keep pipeline artifacts in
    /// ([`Db::settle_artifact_registry`]).
    pub artifact_registry: Option<String>,
    /// The subjects stored on the hub, by name ([`super::dir_subjects`]), and their generation.
    pub subjects: Vec<super::SubjectRow>,
    pub subjects_generation: u64,
}

impl Db {
    /// [`MintSnapshot`] as of one read, at `now`.
    pub fn mint_snapshot(&self) -> Result<MintSnapshot> {
        let txn = self.db.begin_read().context("starting a read")?;
        let namespaces = txn.open_table(NAMESPACES)?;
        let mut registries = Vec::new();
        let mut untokened = BTreeMap::new();
        for entry in txn.open_table(REGISTRIES)?.iter()? {
            let (id, value) = entry?;
            let id = id.value().to_string();
            let row = decode::<RegistryRow>(value.value())?;
            let Some(url) = &row.url else {
                continue;
            };
            if !row.takes_tokens() {
                untokened.insert(url.clone(), id);
                continue;
            }
            let (start, end) = (format!("{id}/"), format!("{id}0"));
            let mut ns = Vec::new();
            for entry in namespaces.range(start.as_str()..end.as_str())? {
                ns.push(decode::<NamespaceRow>(entry?.1.value())?);
            }
            registries.push((id, row, ns));
        }
        let mut keys = Vec::new();
        for entry in txn.open_table(TOKEN_KEYS)?.iter()? {
            keys.push(decode::<TokenKeyRow>(entry?.1.value())?);
        }
        keys.sort_by_key(|r| r.seq);
        let servers = Servers::read(&txn)?;
        let mut bound = BTreeMap::new();
        for entry in txn.open_table(RELAYS)?.iter()? {
            let (id, value) = entry?;
            let row = decode::<RelayRow>(value.value())?;
            if let Some(gitlab) = servers.relay_status(&row).and_then(|s| s.name) {
                bound.insert(id.value().to_string(), gitlab);
            }
        }
        let (subjects_generation, subject_rows) = super::dir_subjects::read_in(&txn)?;
        let instance_ids = (servers.instances.iter())
            .map(|(name, row)| (name.clone(), row.id.clone()))
            .collect();
        Ok(MintSnapshot {
            registries,
            keys,
            bound,
            instance_ids,
            untokened,
            artifact_registry: Self::chosen_artifact_registry(&txn)?,
            subjects: subject_rows,
            subjects_generation,
        })
    }

    /// The subjects revoked at `now`, sorted: those revoked less than
    /// [`REVOCATION_KEPT_SECS`] ago.
    pub fn revoked_subjects(&self, now: u64) -> Result<Vec<String>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let mut out = Vec::new();
        for entry in txn.open_table(REVOKED_SUBJECTS)?.iter()? {
            let (subject, at) = entry?;
            if now <= at.value().saturating_add(REVOCATION_KEPT_SECS) {
                out.push(subject.value().to_string());
            }
        }
        Ok(out)
    }

    /// Forget the subjects revoked longer than [`REVOCATION_KEPT_SECS`] before `now`.
    pub fn prune_revoked_subjects(&self, now: u64) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        let pruned = {
            let mut table = txn.open_table(REVOKED_SUBJECTS)?;
            let mut past = Vec::new();
            for entry in table.iter()? {
                let (subject, at) = entry?;
                if now > at.value().saturating_add(REVOCATION_KEPT_SECS) {
                    past.push(subject.value().to_string());
                }
            }
            for subject in &past {
                table.remove(subject.as_str())?;
            }
            !past.is_empty()
        };
        if !pruned {
            txn.abort().context("dropping a write")?;
            return Ok(());
        }
        txn.commit().context("forgetting revoked token subjects")?;
        Ok(())
    }

    /// Every token-signing key, oldest first.
    pub fn token_keys(&self) -> Result<Vec<TokenKeyRow>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(TOKEN_KEYS)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            out.push(decode::<TokenKeyRow>(entry?.1.value())?);
        }
        out.sort_by_key(|r| r.seq);
        Ok(out)
    }

    /// Record `row` as the newest key, superseding the others, audited as `actor`'s.
    pub fn add_token_key(&self, row: &TokenKeyRow, actor: &str, now: u64) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        {
            let mut table = txn.open_table(TOKEN_KEYS)?;
            let mut current = Vec::new();
            let mut seq = 0;
            for entry in table.iter()? {
                let (kid, value) = entry?;
                let old = decode::<TokenKeyRow>(value.value())?;
                seq = seq.max(old.seq.saturating_add(1));
                if old.superseded_at.is_none() {
                    current.push((kid.value().to_string(), old));
                }
            }
            for (kid, mut old) in current {
                old.superseded_at = Some(now);
                table.insert(kid.as_str(), encode(&old)?.as_slice())?;
            }
            let row = TokenKeyRow { seq, ..row.clone() };
            table.insert(row.public.kid.as_str(), encode(&row)?.as_slice())?;
        }
        let event = format!(
            "{actor} made token-signing key {} the signer",
            row.public.kid
        );
        append_audit(&txn, None, actor, &event, now)?;
        txn.commit().context("adding a token-signing key")?;
        Ok(())
    }

    /// Mark the superseded keys no registry that takes tokens signs with any more as unused
    /// since `now`, then forget those unused since before `before`: no token they signed is
    /// live any more. Their rows, so the caller removes their files.
    pub fn retire_token_keys(&self, before: u64, now: u64) -> Result<Vec<TokenKeyRow>> {
        let txn = self.db.begin_write().context("starting a write")?;
        let mut retired = Vec::new();
        let mut changed = false;
        {
            let mut keys = Vec::new();
            for entry in txn.open_table(TOKEN_KEYS)?.iter()? {
                keys.push(decode::<TokenKeyRow>(entry?.1.value())?);
            }
            keys.sort_by_key(|r| r.seq);
            let mut signing = std::collections::BTreeSet::new();
            for entry in txn.open_table(REGISTRIES)?.iter()? {
                let row = decode::<RegistryRow>(entry?.1.value())?;
                if let Some(key) = signing_key(&keys, &row).filter(|_| row.takes_tokens()) {
                    signing.insert(key.public.kid.clone());
                }
            }
            let mut table = txn.open_table(TOKEN_KEYS)?;
            for mut row in keys {
                let unused = row.superseded_at.is_some() && !signing.contains(&row.public.kid);
                match (unused, row.unused_since) {
                    (true, Some(at)) if at < before => {
                        table.remove(row.public.kid.as_str())?;
                        retired.push(row);
                    }
                    (true, None) | (false, Some(_)) => {
                        row.unused_since = unused.then_some(now);
                        table.insert(row.public.kid.as_str(), encode(&row)?.as_slice())?;
                    }
                    _ => continue,
                }
                changed = true;
            }
        }
        if !changed {
            txn.abort().context("dropping a write")?;
            return Ok(retired);
        }
        for row in &retired {
            let event = format!("token-signing key {} retired", row.public.kid);
            append_audit(&txn, None, "hub", &event, now)?;
        }
        txn.commit().context("retiring token-signing keys")?;
        Ok(retired)
    }
}
