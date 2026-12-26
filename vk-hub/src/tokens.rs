//! Registry tokens: the keys the hub signs them with, what it sends registries to check them,
//! and minting one for a placed job ([`for_job`]), for a node's own use ([`for_node`]) or for
//! an operator ([`mint`]).
//!
//! The keys live in `<data_dir>/token-keys/`, one file each, created on first need. A
//! registry that takes tokens gets the public halves in its desired state, with its
//! namespaces' retention windows. A new key signs a registry's tokens only once the registry
//! reports applying the generation that first carried it, so a token never reaches a registry
//! before the key to check it does; until then the previous key signs. A key that has signed
//! for no registry for longer than any token lives goes, at the next sync or the hourly sweep.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use vk_hub_proto::dispatch::{ArtifactRegistry, JobRegistry, MediaToken};
use vk_hub_proto::job::JobSpec;
use vk_hub_proto::token::{
    CiClaims, Claims, DirGrant, Grant, MAX_DIR_GRANTS, MAX_LABEL_LEN, MAX_TTL_SECS, SKEW_SECS,
    Shares, TokenKey,
};
use vk_peer::token::Signer;

use crate::server::Hub;
pub(crate) use crate::store::signing_key;
use crate::store::{
    Db, NamespaceRow, NoAccess, NodeRow, RegistryAccess, RegistryRow, TokenKeyRow,
    normalize_registry_url,
};
use crate::subject::JobClaims;

/// The longest a job's token lives, by default: a day.
pub const DEFAULT_MAX_JOB_TOKEN: Duration = Duration::from_secs(86_400);

/// What a job's token lives past its timeout: the caches and artifacts stored after its last
/// step.
pub const JOB_TOKEN_MARGIN: u64 = 900;

/// How often superseded keys are looked at for retirement, besides every sync.
pub const SWEEP_EVERY: Duration = Duration::from_secs(3600);

/// The signing keys, loaded as they are needed.
pub struct Keys {
    dir: Option<PathBuf>,
    pub(crate) max_token: Duration,
    loaded: Mutex<BTreeMap<String, Arc<Signer>>>,
    /// Held across a sync, a rotation and a sweep, so that a key list computed before a
    /// rotation is never written after it.
    sync: Mutex<()>,
    /// Held across minting a node's token and removing a node, so that no token is minted for
    /// a node once its removal commits.
    nodes: Mutex<()>,
    /// Bumped when what nodes' tokens are minted from may have changed: a registry's URL, CA
    /// or namespaces.
    node_access: tokio::sync::watch::Sender<u64>,
}

impl Keys {
    /// Keys kept in `dir`, or none at all; tokens live at most `max_token`.
    pub fn new(dir: Option<PathBuf>, max_token: Duration) -> Self {
        Keys {
            dir,
            max_token,
            loaded: Mutex::new(BTreeMap::new()),
            sync: Mutex::new(()),
            nodes: Mutex::new(()),
            node_access: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Note that what nodes' tokens are minted from may have changed, for every session to
    /// look again.
    pub(crate) fn node_access_changed(&self) {
        self.node_access.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Wake on the next [`Keys::node_access_changed`].
    pub(crate) fn subscribe_node_access(&self) -> tokio::sync::watch::Receiver<u64> {
        self.node_access.subscribe()
    }

    /// The key directory, refusing one other users may read or enter.
    fn dir(&self) -> Result<&PathBuf> {
        let dir = self
            .dir
            .as_ref()
            .ok_or_else(|| anyhow!("this hub keeps no token-signing keys"))?;
        match std::fs::symlink_metadata(dir) {
            Ok(m) if !m.is_dir() => bail!("{} is not a directory", dir.display()),
            Ok(m) if m.permissions().mode() & 0o077 != 0 => bail!(
                "{} has mode {:o}: the token-signing keys' directory is its owner's only \
                 (chmod 700)",
                dir.display(),
                m.permissions().mode() & 0o7777
            ),
            _ => Ok(dir),
        }
    }

    pub(crate) fn signer(&self, row: &TokenKeyRow) -> Result<Arc<Signer>> {
        let mut loaded = self.loaded.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = loaded.get(&row.public.kid) {
            return Ok(s.clone());
        }
        let path = self.dir()?.join(key_file(row)?);
        let signer = Arc::new(Signer::load(&path)?);
        if signer.public() != &row.public {
            bail!(
                "{} is not token-signing key {}",
                path.display(),
                row.public.kid
            );
        }
        loaded.insert(row.public.kid.clone(), signer.clone());
        Ok(signer)
    }

    fn forget(&self, kid: &str) {
        self.loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(kid);
    }

    /// A new key in the directory, `0700`, not yet recorded.
    pub(crate) fn generate(&self) -> Result<TokenKeyRow> {
        let dir = self
            .dir
            .as_ref()
            .ok_or_else(|| anyhow!("this hub keeps no token-signing keys"))?;
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .recursive(true)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        let dir = self.dir()?;
        let file = format!("{}.pk8", crate::random_hex(16)?);
        let signer = Signer::generate(&dir.join(&file))?;
        let row = TokenKeyRow {
            file,
            public: signer.public().clone(),
            created_at: crate::now_secs(),
            seq: 0,
            superseded_at: None,
            unused_since: None,
        };
        self.loaded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(row.public.kid.clone(), Arc::new(signer));
        Ok(row)
    }

    /// Remove key `row`'s file; a failure is logged, since its private key then stays.
    fn remove(&self, row: &TokenKeyRow) {
        self.forget(&row.public.kid);
        let Ok(dir) = self.dir() else {
            return;
        };
        let Ok(file) = key_file(row) else {
            return;
        };
        let path = dir.join(file);
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!(
                "vk-hub: removing retired token-signing key {}: {e}",
                path.display()
            );
        }
    }
}

/// The file name of key `row`: `<32 hex digits>.pk8`, as [`Keys::generate`] writes it, never a
/// path.
fn key_file(row: &TokenKeyRow) -> Result<&str> {
    row.file
        .strip_suffix(".pk8")
        .filter(|hex| vk_hub_proto::valid_id(hex))
        .map(|_| row.file.as_str())
        .ok_or_else(|| anyhow!("{:?} is not a token-signing key's file name", row.file))
}

/// A new key, recorded as the signer by `actor`; its file goes again if recording fails.
fn create(hub: &Hub, actor: &str) -> Result<TokenKeyRow> {
    let row = hub.token_keys.generate()?;
    if let Err(e) = hub.db.add_token_key(&row, actor, row.created_at) {
        hub.token_keys.remove(&row);
        return Err(e);
    }
    Ok(row)
}

/// Make a new key the signer, as `actor`, and send it to every registry that takes tokens.
pub fn rotate(hub: &Hub, actor: &str) -> Result<TokenKeyRow> {
    let _sync = hub
        .token_keys
        .sync
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let row = create(hub, actor)?;
    for (id, _) in hub.db.registries()? {
        sync_locked(hub, &id)?;
    }
    Ok(row)
}

/// The keys registries should hold: every key but those retired now, generating the first
/// when there is none. A key is retired once it has signed for no registry for longer than
/// any token lives, whatever `max_job_token_secs` says now: it may have been longer when the
/// key signed.
fn published(hub: &Hub) -> Result<Vec<TokenKey>> {
    let now = crate::now_secs();
    let before = now.saturating_sub(MAX_TTL_SECS).saturating_sub(SKEW_SECS);
    for gone in hub.db.retire_token_keys(before, now)? {
        hub.token_keys.remove(&gone);
    }
    hub.db.prune_revoked_subjects(now)?;
    let mut rows = hub.db.token_keys()?;
    if rows.is_empty() {
        rows.push(create(hub, "hub")?);
    }
    Ok(rows.into_iter().map(|r| r.public).collect())
}

/// Bring registry `id`'s token state up to date: its default namespaces the first time it
/// takes tokens, then the keys, retention windows and revoked subjects in its desired state.
/// Sends the change.
pub fn sync_registry(hub: &Hub, id: &str) -> Result<()> {
    let _sync = hub
        .token_keys
        .sync
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    sync_locked(hub, id)
}

fn sync_locked(hub: &Hub, id: &str) -> Result<()> {
    let Some(row) = hub.db.registry(id)? else {
        return Ok(());
    };
    if !row.takes_tokens() {
        return Ok(());
    }
    let now = crate::now_secs();
    hub.db.seed_namespaces(id, now)?;
    let keys = published(hub)?;
    let retention = crate::store::prefix_retention(&hub.db.namespaces(id)?);
    let revoked = hub.db.revoked_subjects(now)?;
    if hub
        .db
        .sync_registry_tokens(id, &keys, &retention, &revoked, now)?
        .is_some()
    {
        hub.kick(id);
        hub.changed(id);
    }
    Ok(())
}

/// [`sync_registry`] for every registry: at start, and every [`SWEEP_EVERY`] so that keys
/// retire even when nothing else changes.
pub fn sync_all(hub: &Hub) -> Result<()> {
    let _sync = hub
        .token_keys
        .sync
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (id, _) in hub.db.registries()? {
        sync_locked(hub, &id)?;
    }
    Ok(())
}

/// [`sync_all`] every [`SWEEP_EVERY`], logging what fails.
pub async fn sweep(hub: Arc<Hub>) {
    loop {
        tokio::time::sleep(SWEEP_EVERY).await;
        let h = hub.clone();
        match tokio::task::spawn_blocking(move || sync_all(&h)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("vk-hub: syncing registry tokens: {e:#}"),
            Err(e) => eprintln!("vk-hub: syncing registry tokens: {e}"),
        }
    }
}

/// A minted job token.
pub struct Minted {
    /// The access to send in the job's start.
    pub access: JobRegistry,
    /// The job's right to share, as the token reaching the artifact registry says it.
    pub share: Option<Shares>,
    /// Its audit event, indexed under the registry.
    pub audit: (Option<String>, String),
    /// What the job's record shows of it.
    pub shown: RegistryAccess,
}

/// Minting inputs, read and signing keys loaded before taking the dispatch lock:
/// registries that take tokens, their namespaces, signing keys, and the relays whose GitLab
/// server is approved.
#[derive(Default)]
pub struct MintCtx {
    registries: Vec<(String, RegistryRow, Vec<NamespaceRow>)>,
    keys: Vec<TokenKeyRow>,
    signers: BTreeMap<String, Arc<Signer>>,
    bound: BTreeMap<String, String>,
    /// Each GitLab instance's enrollment ID, by name.
    instance_ids: BTreeMap<String, String>,
    untokened: BTreeMap<String, String>,
    /// Placement order in this snapshot starts with `hub.toml` tables in file order,
    /// followed by stored subjects in name order.
    subjects: Arc<Vec<crate::dirs::DirSubject>>,
    /// The stored subjects' generation in that snapshot.
    subjects_generation: u64,
    /// `[artifacts] registry`: the ID of the hub's artifact registry, when the config names
    /// one.
    artifact_registry: Option<String>,
    /// The last choice recorded by [`Db::settle_artifact_registry`], used when none is named.
    chosen_artifact_registry: Option<String>,
}

/// A registry that takes tokens, with its ID and namespaces.
type Tokened = (String, RegistryRow, Vec<NamespaceRow>);

/// How a node's jobs reach the hub's artifact registry ([`MintCtx::artifact_route`]).
#[derive(Clone, Copy)]
enum ArtifactRoute<'a> {
    /// The node's own registry. The job can use one token if its grants fit.
    Own,
    /// It is another, which the node forwards artifact requests to with a token of its own.
    Other(&'a Tokened),
}

/// What a job needs of the node it runs on and of the artifact registry, beyond a route to
/// it, for its directory grants and its right to share to be of use
/// ([`MintCtx::takes_dirs`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct DirNeeds<'a> {
    /// A share rule names the job ([`MintCtx::job_shares`]).
    pub shares: bool,
    /// Whether the job matches a rule with `protection = "any"`. Some registries support
    /// sharing but reject tokens with [`Shares::any_protection`].
    any_protection: bool,
    /// The grants and the right to share, and the job they are for, by its instance's name
    /// and its spec: what a node that takes one token only must get in that one.
    job: Option<(&'a str, &'a JobSpec, &'a [DirGrant], Option<&'a Shares>)>,
}

impl<'a> DirNeeds<'a> {
    /// Ignore this job's token size and `any_protection` requirement when checking other jobs.
    pub fn of_any(self) -> DirNeeds<'static> {
        DirNeeds {
            shares: self.shares,
            any_protection: false,
            job: None,
        }
    }

    /// What `dirs` and `share` need, granted to the job of instance `gitlab` whose spec is
    /// `spec`.
    pub fn of(
        gitlab: &'a str,
        spec: &'a JobSpec,
        dirs: &'a [DirGrant],
        share: Option<&'a Shares>,
    ) -> DirNeeds<'a> {
        DirNeeds {
            shares: share.is_some(),
            any_protection: share.is_some_and(|s| !s.any_protection.is_empty()),
            job: Some((gitlab, spec, dirs, share)),
        }
    }

    /// Whether the job is granted anything a node must take.
    pub fn any(&self) -> bool {
        self.shares || self.job.is_some_and(|(_, _, dirs, _)| !dirs.is_empty())
    }
}

/// Keep configured subjects first for [`crate::dirs::resolve`].
fn merged_subjects(
    config: &[crate::dirs::DirSubject],
    stored: impl IntoIterator<Item = crate::dirs::DirSubject>,
) -> Vec<crate::dirs::DirSubject> {
    config.iter().cloned().chain(stored).collect()
}

impl MintCtx {
    /// Read from `db` in one snapshot, and load the signing keys from `keys`: a key that does
    /// not load is logged and signs nothing.
    pub fn read(db: &Db, keys: &Keys) -> Result<Self> {
        let snap = db.mint_snapshot()?;
        let mut signers = BTreeMap::new();
        if !snap.registries.is_empty() {
            for row in &snap.keys {
                match keys.signer(row) {
                    Ok(s) => {
                        signers.insert(row.public.kid.clone(), s);
                    }
                    Err(e) => eprintln!("vk-hub: token-signing key {}: {e:#}", row.public.kid),
                }
            }
        }
        Ok(MintCtx {
            registries: snap.registries,
            keys: snap.keys,
            signers,
            bound: snap.bound,
            instance_ids: snap.instance_ids,
            untokened: snap.untokened,
            subjects: Arc::new(merged_subjects(
                &db.dir_subjects(),
                snap.subjects.into_iter().map(|r| r.subject),
            )),
            subjects_generation: snap.subjects_generation,
            artifact_registry: db.artifact_registry().map(str::to_string),
            chosen_artifact_registry: snap.artifact_registry,
        })
    }

    /// Use `[artifacts] registry` for all pipeline spaces and publication directories.
    /// If unset, use the choice recorded by [`Db::settle_artifact_registry`] only while
    /// it is the sole candidate. Switching stores would split a running pipeline's files.
    fn artifact_registry(&self) -> Option<&Tokened> {
        match &self.artifact_registry {
            Some(id) => self.registries.iter().find(|(r, _, _)| r == id),
            None => {
                let mut serving =
                    (self.registries.iter()).filter(|(_, r, _)| r.artifact_candidate());
                let only = serving.next()?;
                (serving.next().is_none()
                    && self.chosen_artifact_registry.as_ref() == Some(&only.0))
                .then_some(only)
            }
        }
    }

    /// Whether registry `reg` has a signing key it applied, loaded.
    fn signs_for(&self, reg: &RegistryRow) -> bool {
        signing_key(&self.keys, reg).is_some_and(|k| self.signers.contains_key(&k.public.kid))
    }

    /// How the jobs of node `row` reach the artifact registry, as its latest session says:
    /// the node takes job tokens and directory grants and forwards its guest's artifact
    /// requests with the job's token;
    /// the artifact registry takes a job's claims and serves an artifact store, also in its
    /// latest session, and has a signing key it applied, loaded; and it is the registry the
    /// node uses, or the node forwards artifact requests to another
    /// (`Inventory::artifact_registry`), bound to an `https://` URL or one of the node's own
    /// host, and its own registry has such a key too.
    fn artifact_route(&self, row: &NodeRow) -> Option<ArtifactRoute<'_>> {
        let inventory = row
            .inventory
            .as_ref()
            .filter(|_| row.inventory_session == row.session)?;
        if !(inventory.job_tokens && inventory.dir_grants && inventory.artifact_space) {
            return None;
        }
        let (own, own_row, _) = self.registry_at(inventory.registry.as_deref()?)?;
        let artifacts = self.artifact_registry()?;
        let (id, reg, _) = artifacts;
        if !(reg.takes_job_claims() && reg.serves_artifacts() && self.signs_for(reg)) {
            return None;
        }
        if own == id {
            return Some(ArtifactRoute::Own);
        }
        // Not over plain HTTP to another host: the node did not choose that for a registry
        // it does not name, and refuses.
        let in_clear = reg.url.as_deref().is_none_or(crosses_in_clear);
        (inventory.artifact_registry && self.signs_for(own_row) && !in_clear)
            .then_some(ArtifactRoute::Other(artifacts))
    }

    /// Resolve `[[subject]]` grants for `spec` using the relay's GitLab instance name.
    /// Unknown instances get none. `Err` says why a granted job can never get them: its
    /// identity does not fit a token's claims, or the grants exceed what a token carries.
    pub fn job_dirs(&self, gitlab: &str, spec: &JobSpec) -> Result<Vec<DirGrant>, String> {
        let JobSpec::GitlabCi(ci) = spec;
        let Some(id) = self
            .instance_ids
            .get(gitlab)
            .filter(|_| !self.subjects.is_empty())
        else {
            return Ok(Vec::new());
        };
        let dirs = crate::dirs::resolve(&self.subjects, &crate::dirs::DirJob::of(id, ci));
        if dirs.is_empty() {
            return Ok(dirs);
        }
        if !ci_claims(id, ci, false).is_some_and(|c| c.sha.is_some()) {
            return Err(
                "the hub's [[subject]] tables grant it directories, but its pipeline, job, ref \
                 or commit does not identify it in a token"
                    .to_string(),
            );
        }
        if dirs.len() > MAX_DIR_GRANTS {
            return Err(format!(
                "the hub's subjects grant it more than the {} directories a token carries",
                MAX_DIR_GRANTS
            ));
        }
        Ok(dirs)
    }

    /// Resolve share permissions for `spec` on the relay's `gitlab` instance.
    /// Grant no permissions for an unknown instance or a ref whose protection status GitLab
    /// did not report. Otherwise, the registry would record an unknown status as unprotected.
    /// Return `Err` if the job's identity or permissions cannot fit in a token.
    pub fn job_shares(&self, gitlab: &str, spec: &JobSpec) -> Result<Option<Shares>, String> {
        let JobSpec::GitlabCi(ci) = spec;
        let Some(id) = self.instance_ids.get(gitlab) else {
            return Ok(None);
        };
        if ci.sources.protected.is_none() {
            return Ok(None);
        }
        let share = crate::dirs::shares(&self.subjects, &crate::dirs::DirJob::of(id, ci))?;
        if share.is_some() && !ci_claims(id, ci, false).is_some_and(|c| c.sha.is_some()) {
            return Err(
                "the hub's share rules let it share files, but its token cannot identify it: \
                 its pipeline, job, ref or commit is missing or invalid"
                    .to_string(),
            );
        }
        Ok(share)
    }

    /// Node `row` must reach the artifact registry ([`MintCtx::artifact_route`]).
    /// A right to share requires a node whose guests have `vk-agent share`
    /// (`Inventory::artifact_shares`) and a registry that shares files. Older registries reject
    /// the entire token. Registries that support sharing but lack `any_protection` support
    /// also reject the entire token if it contains that field.
    /// If the artifact claims and the node's other grants exceed one token, the
    /// node must accept a second token (`Inventory::artifact_registry`).
    pub fn takes_dirs(&self, row: &NodeRow, needs: DirNeeds<'_>) -> bool {
        let shares = || {
            let registry = self.artifact_registry().is_some_and(|(_, reg, _)| {
                reg.inventory_session == reg.session
                    && (reg.inventory.as_ref()).is_some_and(|i| {
                        i.shares && (i.shares_any_protection || !needs.any_protection)
                    })
            });
            let node = row.inventory_session == row.session
                && (row.inventory.as_ref()).is_some_and(|i| i.artifact_shares);
            registry && node
        };
        // Grants that fit no token with the job's others need a node taking a second one.
        let fit = |route| match (route, needs.job) {
            (ArtifactRoute::Own, Some(job)) => {
                let second = row.inventory.as_ref().is_some_and(|i| i.artifact_registry);
                let own =
                    (row.inventory.as_ref()).and_then(|i| self.registry_at(i.registry.as_deref()?));
                second || own.is_none_or(|own| self.one_token_holds(own, job))
            }
            _ => true,
        };
        self.artifact_route(row).is_some_and(fit) && (!needs.shares || shares())
    }

    /// Whether one token for registry `own` holds a job's grants there with its directory
    /// grants `dirs` and its right to share `share`: the claims [`mint_for_job`] would
    /// sign, for their size. Also where those fit no token of their own, which fails the job
    /// on any node.
    fn one_token_holds(
        &self,
        (id, reg, namespaces): &Tokened,
        (gitlab, spec, dirs, share): (&str, &JobSpec, &[DirGrant], Option<&Shares>),
    ) -> bool {
        let JobSpec::GitlabCi(ci) = spec;
        let Some(key) = signing_key(&self.keys, reg) else {
            return true;
        };
        let claims = JobClaims::of(gitlab, ci);
        let now = crate::now_secs();
        let resolved = crate::store::resolve(namespaces, &claims);
        let with = Claims {
            share: share.cloned(),
            images: resolved.pipeline_images.filter(|_| reg.takes_images()),
            kid: key.public.kid.clone(),
            aud: id.clone(),
            // As long as a job's ID and a token's.
            sub: format!("job:{:032x}", 0),
            jti: vk_peer::token::new_jti().unwrap_or_default(),
            pipeline: (claims.pipeline_id > 0).then(|| format!("{gitlab}/{}", claims.pipeline_id)),
            iat: now,
            exp: now,
            grants: resolved.grants,
            ci: (self.instance_ids.get(gitlab))
                .and_then(|instance| ci_claims(instance, ci, reg.takes_pipeline_sources())),
            dirs: dirs.to_vec(),
        };
        with.fits()
            || !(Claims {
                grants: Vec::new(),
                ..with
            })
            .fits()
    }

    /// The registry bound to `url`, which takes tokens.
    fn registry_at(&self, url: &str) -> Option<&Tokened> {
        let url = normalize_registry_url(url)?;
        self.registries
            .iter()
            .find(|(_, r, _)| r.url.as_ref() == Some(&url))
    }
}

/// Whether a token sent to registry URL `url` leaves its sender's host unencrypted: plain
/// HTTP, to anything but a loopback address.
pub(crate) fn crosses_in_clear(url: &str) -> bool {
    let Some(authority) = url.strip_prefix("http://") else {
        return false;
    };
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split_once(']').map_or(v6, |(host, _)| host),
        None => authority
            .split_once(':')
            .map_or(authority, |(host, _)| host),
    };
    host != "localhost"
        && !host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The token for placed job `job`, sent to `node`, when everything it needs holds: the node
/// uses job tokens and names a registry the hub binds, that registry takes tokens and has a
/// key it applied, and the job's relay (`key`) is still enrolled and its GitLab server
/// approved; else what the job's record shows of why there is none, nothing on a hub where no
/// registry takes tokens or is bound to an address, whose jobs are not meant to get any.
/// The token carries `dirs`, the job's directory grants ([`MintCtx::job_dirs`]), and
/// `share`, its right to share ([`MintCtx::job_shares`]), when the node takes them
/// ([`MintCtx::takes_dirs`]). What cannot be minted is logged; the caller decides whether the
/// job goes without.
pub fn for_job(
    hub: &Hub,
    ctx: &MintCtx,
    node: (&str, &NodeRow),
    job: &str,
    (spec, dirs, share): (&JobSpec, &[DirGrant], Option<&Shares>),
    key: Option<&str>,
) -> Result<Minted, Box<NotMinted>> {
    if ctx.registries.is_empty() && ctx.untokened.is_empty() {
        return Err(Box::default());
    }
    let none = |reason, registry: Option<&String>, url: Option<&String>| {
        Box::new(NotMinted {
            shown: Some(RegistryAccess::None {
                reason,
                registry: registry.cloned(),
                url: url.cloned(),
            }),
            too_large: None,
        })
    };
    let Some(gitlab) = key.and_then(|k| ctx.bound.get(k)) else {
        return Err(none(NoAccess::UnboundKey, None, None));
    };
    let inventory = node.1.inventory.as_ref();
    if !inventory.is_some_and(|i| i.job_tokens) {
        return Err(none(NoAccess::NodeWithoutJobTokens, None, None));
    }
    let Some(url) = inventory.and_then(|i| i.registry.as_ref()) else {
        return Err(none(NoAccess::UnknownRegistry, None, None));
    };
    let Some((registry, row, namespaces)) = ctx.registry_at(url) else {
        let untokened = normalize_registry_url(url).and_then(|u| ctx.untokened.get(&u));
        return Err(match untokened {
            Some(id) => none(NoAccess::RegistryTakesNoTokens, Some(id), Some(url)),
            None => none(NoAccess::UnknownRegistry, None, Some(url)),
        });
    };
    let Some(key) = signing_key(&ctx.keys, row) else {
        return Err(none(NoAccess::NoAppliedKey, Some(registry), None));
    };
    let route = ctx.artifact_route(node.1);
    let taken = ctx.takes_dirs(node.1, DirNeeds::of(gitlab, spec, dirs, share));
    let target = MintTarget {
        registry,
        namespaces,
        key,
        gitlab,
        areas: inventory.is_some_and(|i| i.registry_areas),
        build_cache: inventory.is_some_and(|i| i.job_build_cache),
        media: inventory.is_some_and(|i| i.job_media),
        // An older registry refuses a token with claims it does not know.
        instance: ctx
            .instance_ids
            .get(gitlab.as_str())
            .filter(|_| row.takes_job_claims())
            .map(String::as_str),
        sources: row.takes_pipeline_sources(),
        images: row.takes_images() && matches!(route, Some(ArtifactRoute::Own)),
        dirs: if taken { dirs } else { &[] },
        space: route.is_some(),
        share: share.filter(|_| taken),
        artifacts: match route {
            Some(ArtifactRoute::Other(registry)) => Some(registry),
            _ => None,
        },
        split: match route {
            Some(ArtifactRoute::Own) if inventory.is_some_and(|i| i.artifact_registry) => {
                ctx.registry_at(url)
            }
            _ => None,
        },
    };
    match mint_for_job(hub, ctx, &target, (node.0, job), spec) {
        Ok((access, audit, (jti, artifacts_jti), share)) => {
            let shown = RegistryAccess::Issued {
                registry: access.registry_id.clone(),
                grants: access.grants.clone(),
                dirs: access.dirs.clone(),
                artifacts: access.artifacts.as_ref().map(|a| a.registry_id.clone()),
                artifacts_jti,
                expires_at: access.expires_at,
                jti,
            };
            Ok(Minted {
                access,
                share,
                audit,
                shown,
            })
        }
        Err(e) => {
            eprintln!("vk-hub: job {job}: no registry token: {e:#}");
            Err(Box::new(NotMinted {
                too_large: e.downcast_ref::<TooLarge>().map(|t| t.0.clone()),
                ..*none(NoAccess::MintFailed, Some(registry), None)
            }))
        }
    }
}

/// Why a job got no token from [`for_job`].
#[derive(Debug, Default)]
pub struct NotMinted {
    /// What the job's record shows of it; nothing on a hub whose jobs are not meant to get any.
    pub shown: Option<RegistryAccess>,
    /// Why the job's directory grants and its right to share cannot fit a token, even one
    /// holding nothing else: placing it again changes nothing.
    pub too_large: Option<String>,
}

/// Directory grants, with the job's right to share, that take a token holding nothing else
/// past [`vk_hub_proto::token::MAX_TOKEN_LEN`].
#[derive(Debug)]
struct TooLarge(String);

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TooLarge {}

struct MintTarget<'a> {
    registry: &'a String,
    namespaces: &'a [NamespaceRow],
    key: &'a TokenKeyRow,
    gitlab: &'a str,
    /// Whether the node maps a job's aliases ([`vk_hub_proto::Inventory::registry_areas`]).
    areas: bool,
    /// Whether the node caches a job's builds at its build prefix
    /// ([`vk_hub_proto::Inventory::job_build_cache`]).
    build_cache: bool,
    /// Whether the node fetches Windows job media with a separate token
    /// ([`vk_hub_proto::Inventory::job_media`]).
    media: bool,
    /// The enrollment ID of the job's GitLab instance, when the registry takes a job's claims
    /// ([`vk_hub_proto::registry::Inventory::job_claims`]).
    instance: Option<&'a str>,
    /// Whether the registry takes the source of the job's pipeline in those claims
    /// ([`vk_hub_proto::registry::Inventory::pipeline_sources`]).
    sources: bool,
    /// Whether the registry is the artifact registry the node reaches, and shares the images of
    /// the job's pipeline ([`vk_hub_proto::registry::Inventory::shares_images`]).
    images: bool,
    /// The job's directory grants, when its node reaches the artifact registry.
    dirs: &'a [DirGrant],
    /// Whether the job gets its pipeline's space ([`JobRegistry::space`]): its node reaches
    /// the artifact registry ([`MintCtx::takes_dirs`]) and forwards artifact requests
    /// (`Inventory::artifact_space`).
    space: bool,
    /// The branches the job may share with ([`MintCtx::job_shares`]), when its node takes a right
    /// to share. They go with the directory grants, in the token the artifact registry gets.
    share: Option<&'a Shares>,
    /// The artifact registry, when it is not `registry`: the directory grants and the space
    /// then go in a token of its own ([`JobRegistry::artifacts`]).
    artifacts: Option<&'a Tokened>,
    /// `registry` itself, when it is the artifact registry and the node forwards artifact
    /// requests with a token of their own: directory grants that do not fit the job's one
    /// token with its other grants then go in a second, as on a node of another registry.
    split: Option<&'a Tokened>,
}

/// The `jti` of a job's token, and of its token for the artifact registry, if it got one.
type Jtis = (String, Option<String>);

/// What [`mint_for_job`] gives: the job's access, its audit line, its tokens' `jti`s, and the
/// right to share the token reaching the artifact registry carries.
type MintedJob = (JobRegistry, (Option<String>, String), Jtis, Option<Shares>);

fn mint_for_job(
    hub: &Hub,
    ctx: &MintCtx,
    target: &MintTarget<'_>,
    (node, job): (&str, &str),
    spec: &JobSpec,
) -> Result<MintedJob> {
    let MintTarget {
        registry,
        namespaces,
        key,
        gitlab,
        areas,
        build_cache,
        media,
        instance,
        sources,
        images,
        dirs,
        space,
        share,
        artifacts,
        split,
    } = *target;
    let Some(signer) = ctx.signers.get(&key.public.kid) else {
        bail!("token-signing key {} is not loaded", key.public.kid);
    };
    let registry = registry.clone();
    let JobSpec::GitlabCi(ci) = spec;
    let claims = JobClaims::of(gitlab, ci);
    let resolved = crate::store::resolve(namespaces, &claims);
    let now = crate::now_secs();
    let ttl = ci
        .timeout_secs
        .saturating_add(JOB_TOKEN_MARGIN)
        .min(hub.token_keys.max_token.as_secs())
        .max(1);
    let identity = instance.and_then(|id| ci_claims(id, ci, sources));
    let claims = Claims {
        share: None,
        images: (resolved.pipeline_images).filter(|_| images && identity.is_some()),
        kid: signer.public().kid.clone(),
        aud: registry.clone(),
        sub: format!("job:{job}"),
        jti: vk_peer::token::new_jti()?,
        pipeline: (claims.pipeline_id > 0).then(|| format!("{gitlab}/{}", claims.pipeline_id)),
        iat: now,
        exp: now.saturating_add(ttl),
        grants: resolved.grants,
        ci: identity,
        dirs: Vec::new(),
    };
    // Directory grants and a right to share that fit no token, even one of their own: the
    // same on every node.
    let too_large = |with: &Claims| {
        let shares = match with.share {
            Some(_) => " and the branches it may share files with",
            None => "",
        };
        TooLarge(format!(
            "its {} directory grants{shares} take a token for registry {} past {} bytes: \
             shorten or split the hub's [[subject]] tables that name it",
            with.dirs.len(),
            with.aud,
            vk_hub_proto::token::MAX_TOKEN_LEN
        ))
    };
    // What the artifact registry is told of the job: where its node takes it and the token
    // names the job's commit.
    let granted = !dirs.is_empty() || share.is_some();
    // Use one token when the registries coincide and all grants fit. Otherwise
    // split off the artifact claims so the job gets the same permissions on any node.
    let together = artifacts.is_none() && instance.is_some() && claims.ci.is_some();
    let artifacts = match split {
        Some(own)
            if together
                && granted
                && !(Claims {
                    dirs: dirs.to_vec(),
                    share: share.cloned(),
                    ..claims.clone()
                })
                .fits() =>
        {
            Some(own)
        }
        _ => artifacts,
    };
    // The artifact registry's own token, when the node's token does not carry the directory
    // grants: the job's identity under that registry's key, its directory grants, its right
    // to share, and no other grant.
    let separate = match artifacts {
        Some((id, row, _)) => {
            let key = signing_key(&ctx.keys, row)
                .and_then(|k| ctx.signers.get(&k.public.kid))
                .ok_or_else(|| anyhow!("registry {id} has no token-signing key loaded"))?;
            let ci = (ctx.instance_ids.get(gitlab))
                .and_then(|instance| ci_claims(instance, ci, row.takes_pipeline_sources()));
            match ci {
                Some(ci) => {
                    let with = Claims {
                        kid: key.public().kid.clone(),
                        aud: id.clone(),
                        jti: vk_peer::token::new_jti()?,
                        grants: Vec::new(),
                        dirs: if ci.sha.is_some() {
                            dirs.to_vec()
                        } else {
                            Vec::new()
                        },
                        share: share.filter(|_| ci.sha.is_some()).cloned(),
                        ci: Some(ci),
                        ..claims.clone()
                    };
                    if !with.fits() {
                        return Err(too_large(&with).into());
                    }
                    let origin = (row.url.clone())
                        .ok_or_else(|| anyhow!("registry {id} has no URL bound"))?;
                    Some((with, key, origin, row.ca_pem.clone()))
                }
                None => None,
            }
        }
        None => None,
    };
    let claims = match instance {
        Some(_) if artifacts.is_none() && granted && claims.ci.is_some() => {
            let with = Claims {
                dirs: dirs.to_vec(),
                share: share.cloned(),
                ..claims
            };
            let alone = Claims {
                grants: Vec::new(),
                ..with.clone()
            };
            if !alone.fits() {
                return Err(too_large(&alone).into());
            }
            // Too large with this registry's other grants only, on a node that takes no
            // second token: one [`MintCtx::takes_dirs`] keeps the job from, unless its
            // registry's namespaces changed since. Another node gets them.
            if !with.fits() {
                bail!(
                    "its {} directory grants and the branches it may share files with do not fit \
                     in one token with its {} other grants, and the node does not take a second \
                     token",
                    with.dirs.len(),
                    with.grants.len()
                );
            }
            with
        }
        _ => claims,
    };
    // Keep media access separate from the job token lent by the guest proxy. The media token
    // reads MEDIA_PREFIX, including files/sha256 and image repositories under sha256.
    // The store holds arbitrary uploads, so the node accepts only operator-approved digests.
    let media = media
        .then(|| -> Result<_> {
            let grant = Grant {
                prefix: vk_hub_proto::dispatch::MEDIA_PREFIX.to_string(),
                read: true,
                write: false,
                lock: false,
            };
            Ok(Claims {
                jti: vk_peer::token::new_jti()?,
                pipeline: None,
                grants: vec![grant],
                ci: None,
                dirs: Vec::new(),
                share: None,
                images: None,
                ..claims.clone()
            })
        })
        .transpose()?;
    // The job record keeps every directory grant. Put the count before the repository
    // grants so it survives truncation of the audit line.
    let dirs = match &separate {
        Some((a, ..)) => format!(
            " with token {} for artifact registry {} holding {} directory grants",
            a.jti,
            a.aud,
            a.dirs.len()
        ),
        None => match claims.dirs.len() {
            0 => String::new(),
            n => format!(" with {n} directory grants"),
        },
    };
    // Put the nonzero generation before the grant list so audit truncation preserves it.
    let subjects = match granted && ctx.subjects_generation > 0 {
        true => format!(" under subjects generation {}", ctx.subjects_generation),
        false => String::new(),
    };
    let mut event = format!(
        "issued registry token {} for job {job} on node {node}{subjects}{dirs}: {}",
        claims.jti,
        grants_text(&claims.grants)
    );
    if let Some(m) = &media {
        event.push_str(&format!(
            "; media token {}: {}",
            m.jti,
            grants_text(&m.grants)
        ));
    }
    // The audit row is written once the start is sent; this line stands in should that fail.
    eprintln!("vk-hub: registry {registry}: {event}");
    let jti = (
        claims.jti.clone(),
        separate.as_ref().map(|(a, ..)| a.jti.clone()),
    );
    // The claims reaching the artifact registry: the separate token's, else the job's own.
    let reaching = match (&separate, artifacts) {
        (Some((a, ..)), _) => a.clone(),
        // Another registry, but no identity to give it: no grants and no space.
        (None, Some(_)) => Claims {
            ci: None,
            dirs: Vec::new(),
            ..claims.clone()
        },
        (None, None) => claims.clone(),
    };
    let carried = reaching.share.clone();
    let access = JobRegistry {
        registry_id: registry.clone(),
        expires_at: claims.exp,
        grants: claims.grants.clone(),
        dirs: reaching.dirs.clone(),
        // The space a token with the job's identity reaches, as the registry names it.
        space: (reaching.ci.as_ref())
            .filter(|_| space)
            .map(|ci| format!("space/{}/{}/{}", ci.gitlab, ci.project_id, ci.pipeline)),
        cache_repo: resolved.cache_repo,
        pipeline_prefix: resolved.pipeline_prefix,
        // An older node would leave `job/…` paths unmapped.
        areas: if areas { resolved.areas } else { Vec::new() },
        // An older node would cache the job's builds in its shared cache all the same.
        build_prefix: resolved.build_prefix.filter(|_| build_cache),
        media: media
            .map(|m| -> Result<_> {
                Ok(MediaToken {
                    expires_at: m.exp,
                    token: signer.sign(m)?,
                })
            })
            .transpose()?,
        artifacts: separate
            .map(|(a, key, origin, ca_pem)| -> Result<_> {
                Ok(ArtifactRegistry {
                    registry_id: a.aud.clone(),
                    origin,
                    ca_pem,
                    expires_at: a.exp,
                    token: key.sign(a)?,
                })
            })
            .transpose()?,
        token: signer.sign(claims)?,
    };
    Ok((access, (Some(registry), event), jti, carried))
}

/// Identify the relay's job by GitLab enrollment ID and include only full commit hashes.
/// Log and omit invalid job claims so the job can still receive a token.
/// Include the pipeline source only when `sources` indicates registry support. If GitLab omits
/// the ref's protection status, the token marks the ref as unprotected. Omit `push` in that case
/// to prevent the pipeline from receiving a share from an unprotected branch.
pub(crate) fn ci_claims(
    gitlab: &str,
    ci: &vk_hub_proto::job::CiJob,
    sources: bool,
) -> Option<CiClaims> {
    let commit =
        |sha: &str| crate::client::commit(sha).filter(|c| vk_hub_proto::token::full_commit(c));
    let claims = CiClaims {
        gitlab: gitlab.to_string(),
        project_id: ci.job.project_id,
        ref_type: ci.sources.asserted_ref_type(),
        git_ref: ci.sources.git_ref.clone(),
        sha: commit(&ci.sources.sha),
        // GitLab's all-zero hash means no previous commit, as in a pipeline without a push.
        before_sha: commit(&ci.sources.before_sha).filter(|c| vk_hub_proto::token::real_commit(c)),
        protected: ci.sources.protected == Some(true),
        pipeline: ci.job.pipeline_id,
        source: (ci.job.pipeline_source.clone())
            .filter(|s| sources && vk_hub_proto::job::valid_pipeline_source(s))
            .filter(|s| s != "push" || ci.sources.protected.is_some()),
        job_id: ci.job.id,
        job_name: ci.job.name.clone(),
    };
    if !claims.well_formed() {
        eprintln!(
            "vk-hub: GitLab job {} of project {}: its identity does not fit a token's claims",
            ci.job.id, ci.job.project_id
        );
        return None;
    }
    Some(claims)
}

/// How long a node's own token lives.
pub const NODE_TOKEN_TTL: u64 = 3600;

/// What a node is to hold of its own registry access, as the hub stands now
/// ([`node_target`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeTarget {
    /// Access bound to this: the node uses the registry, which may get its tokens, and its
    /// namespaces grant the node something.
    Grant(NodeBinding),
    /// None, for the reason given: the node is to drop what it holds.
    Clear(&'static str),
    /// None yet, for the reason given, which passes without anything changing on the node:
    /// what it holds stays until then.
    Wait(&'static str),
}

/// What a node's access is minted for: the registry, where and how the node reaches it, and
/// the grants it carries. Minted again whenever it changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeBinding {
    pub registry: String,
    pub origin: String,
    /// [`vk_hub_proto::NodeRegistryAccess::ca_sha256`].
    pub ca_sha256: Option<String>,
    pub grants: Vec<Grant>,
    /// What the token the node lends its own runner's guests carries; none minted when empty.
    pub guest_grants: Vec<Grant>,
}

/// What node `id`, whose row is `row`, is to hold of its own access to the registry it uses,
/// read from `ctx`: the registry its inventory names, bound and taking tokens, refusing a
/// removed node's, with a signing key it applied and namespaces granting the node something.
pub fn node_target(ctx: &MintCtx, id: &str, row: &NodeRow) -> NodeTarget {
    let Some(url) = row.inventory.as_ref().and_then(|i| i.registry.as_ref()) else {
        return NodeTarget::Clear("the node names no registry");
    };
    let Some((registry, reg, namespaces)) = ctx.registry_at(url) else {
        return NodeTarget::Clear("the node's registry takes no tokens of this hub");
    };
    if !reg.revokes_subjects() {
        return NodeTarget::Clear("the node's registry does not refuse a removed node's tokens");
    }
    let grants = crate::store::resolve_node(namespaces, id);
    if grants.is_empty() {
        return NodeTarget::Clear("no namespace grants the node anything");
    }
    if signing_key(&ctx.keys, reg).is_none() {
        return NodeTarget::Wait("the registry has not applied a token-signing key yet");
    }
    let Some(origin) = reg.url.clone() else {
        return NodeTarget::Clear("the node's registry has no URL bound");
    };
    let ca_sha256 = reg.ca_pem.as_deref().map(|pem| {
        use sha2::Digest;
        vk_hub_proto::to_hex(&sha2::Sha256::digest(pem.as_bytes()))
    });
    NodeTarget::Grant(NodeBinding {
        registry: registry.clone(),
        origin,
        ca_sha256,
        grants,
        guest_grants: crate::store::resolve_guest(namespaces, id),
    })
}

/// Mint node `id`'s own access as `binding` says, from `ctx`: a token whose subject is the
/// node's ([`vk_hub_proto::token::node_subject`]), living [`NODE_TOKEN_TTL`], and beside it,
/// when `binding` grants guests anything, the guest token, same subject and lifetime with its
/// own jti, which removing the node revokes with the other. Refused for a
/// node no longer enrolled, which [`remove_node`] makes certain of: none is minted once its
/// removal commits. Each issue is logged by jti; a renewal (`renewal`) is not audited, which
/// would add a line per node every hour.
pub fn for_node(
    db: &Db,
    keys: &Keys,
    ctx: &MintCtx,
    id: &str,
    binding: &NodeBinding,
    renewal: bool,
) -> Result<vk_hub_proto::NodeRegistryAccess> {
    let Some((registry, reg, _)) = ctx
        .registries
        .iter()
        .find(|(r, _, _)| *r == binding.registry)
    else {
        bail!("registry {} takes no tokens", binding.registry);
    };
    let Some(key) = signing_key(&ctx.keys, reg) else {
        bail!("registry {registry} has not applied a token-signing key yet");
    };
    let Some(signer) = ctx.signers.get(&key.public.kid) else {
        bail!("token-signing key {} is not loaded", key.public.kid);
    };
    let _nodes = keys.nodes.lock().unwrap_or_else(|e| e.into_inner());
    let Some(row) = db.node(id)? else {
        return Err(crate::store::NotEnrolled(id.to_string()).into());
    };
    let now = crate::now_secs();
    let claims = Claims {
        share: None,
        images: None,
        kid: signer.public().kid.clone(),
        aud: registry.clone(),
        sub: vk_hub_proto::token::node_subject(id),
        jti: vk_peer::token::new_jti()?,
        pipeline: None,
        iat: now,
        exp: now.saturating_add(NODE_TOKEN_TTL),
        grants: binding.grants.clone(),
        ci: None,
        dirs: Vec::new(),
    };
    let guest = (!binding.guest_grants.is_empty())
        .then(|| -> Result<Claims> {
            Ok(Claims {
                jti: vk_peer::token::new_jti()?,
                grants: binding.guest_grants.clone(),
                ..claims.clone()
            })
        })
        .transpose()?;
    let mut event = format!(
        "issued registry token {} for node {id}: {}",
        claims.jti,
        grants_text(&claims.grants)
    );
    if let Some(guest) = &guest {
        event.push_str(&format!(
            "; token {} for its runner's guests: {}",
            guest.jti,
            grants_text(&guest.grants)
        ));
    }
    eprintln!("vk-hub: registry {registry}: {event}");
    if !renewal {
        db.audit_node(Some(registry), HUB, &event, now)?;
    }
    let (guest_token, guest_grants) = match guest {
        Some(guest) => {
            let grants = guest.grants.clone();
            (Some(signer.sign(guest)?), grants)
        }
        None => (None, Vec::new()),
    };
    Ok(vk_hub_proto::NodeRegistryAccess {
        registry_id: registry.clone(),
        origin: binding.origin.clone(),
        ca_sha256: binding.ca_sha256.clone(),
        generation: row.desired.map_or(0, |d| d.generation),
        issued_at: claims.iat,
        expires_at: claims.exp,
        grants: claims.grants.clone(),
        token: signer.sign(claims)?,
        guest_token,
        guest_grants,
    })
}

/// The actor of what the hub audits on its own.
const HUB: &str = "hub";

/// Audit that node `id` was told to drop the access it was granted to `registry`, for `why`.
pub fn cleared_node(db: &Db, registry: &str, id: &str, why: &str) -> Result<()> {
    let event = format!("withdrew node {id}'s registry access: {why}");
    eprintln!("vk-hub: registry {registry}: {event}");
    db.audit_node(Some(registry), HUB, &event, crate::now_secs())
}

/// Remove node `id` as `actor`, serialized with [`for_node`]; whether there was one.
pub fn remove_node(hub: &Hub, id: &str, actor: &str) -> Result<bool> {
    let _nodes = hub
        .token_keys
        .nodes
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    hub.db.remove_node(id, actor, crate::now_secs())
}

/// Grants as the audit log and the CLI print them: `prefix=rwl`, comma-separated.
pub fn grants_text(grants: &[Grant]) -> String {
    if grants.is_empty() {
        return "no grants".to_string();
    }
    grants
        .iter()
        .map(|g| format!("{}={}", g.prefix, g.rights()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A grant from `prefix=rights`, rights some of `r`, `w` and `l`.
pub fn parse_grant(s: &str) -> Result<Grant, String> {
    let (prefix, rights) = s
        .split_once('=')
        .ok_or_else(|| format!("{s:?}: expected <prefix>=<rights>, as images=r"))?;
    if !vk_hub_proto::token::servable_prefix(prefix) {
        return Err(format!(
            "{prefix:?} is not a repository name the registry serves: lowercase components, at \
             most {}, none of them {}",
            vk_hub_proto::token::MAX_PREFIX_COMPONENTS,
            vk_hub_proto::token::RESERVED_COMPONENTS.join(", ")
        ));
    }
    if rights.is_empty() || !rights.chars().all(|c| matches!(c, 'r' | 'w' | 'l')) {
        return Err(format!("{rights:?}: rights are some of r, w and l"));
    }
    Ok(Grant {
        prefix: prefix.to_string(),
        read: rights.contains('r'),
        write: rights.contains('w'),
        lock: rights.contains('l'),
    })
}

/// `actor` as a token's `sub`: `operator:` and the actor, every byte outside printable ASCII
/// (spaces included) replaced by `_`, cut to fit.
fn operator_sub(actor: &str) -> String {
    let mut sub: String = format!("operator:{actor}")
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .collect();
    sub.truncate(MAX_LABEL_LEN);
    sub
}

/// Whether `pipeline` is a pipeline claim the hub would mint: `<instance>/<pipeline id>`, the
/// instance one it knows.
fn known_pipeline(db: &Db, pipeline: &str) -> Result<bool> {
    let Some((gitlab, id)) = pipeline.split_once('/') else {
        return Ok(false);
    };
    if !id.parse::<u64>().is_ok_and(|id| id > 0) {
        return Ok(false);
    }
    Ok(db.gitlab(gitlab)?.is_some())
}

/// Mint and audit an operator (`actor`) token for registry `id`, with `grants` and lifetime
/// `ttl`, for automation or a test.
pub fn mint(
    hub: &Hub,
    actor: &str,
    id: &str,
    grants: Vec<Grant>,
    pipeline: Option<String>,
    ttl: Duration,
) -> Result<String> {
    mint_for(hub, actor, &operator_sub(actor), id, grants, pipeline, ttl)
}

/// [`mint`] a token for subject `sub` at operator `actor`'s request.
pub(crate) fn mint_for(
    hub: &Hub,
    actor: &str,
    sub: &str,
    id: &str,
    grants: Vec<Grant>,
    pipeline: Option<String>,
    ttl: Duration,
) -> Result<String> {
    if ttl.is_zero() || ttl > hub.token_keys.max_token {
        bail!(
            "a token lives between 1s and {}s (max_job_token_secs)",
            hub.token_keys.max_token.as_secs()
        );
    }
    if grants.len() > vk_hub_proto::token::MAX_GRANTS {
        bail!(
            "a token carries at most {} grants",
            vk_hub_proto::token::MAX_GRANTS
        );
    }
    if let Some(p) = &pipeline
        && !known_pipeline(&hub.db, p)?
    {
        bail!(
            "{p:?}: a pipeline is <GitLab instance>/<pipeline ID>, for an instance the hub knows"
        );
    }
    let Some(row) = hub.db.registry(id)? else {
        bail!("there is no registry {id}");
    };
    if !row.takes_tokens() {
        bail!("registry {id} does not take tokens: set `[hub] tokens = true` in its config");
    }
    let keys = hub.db.token_keys()?;
    let Some(key) = signing_key(&keys, &row) else {
        bail!("registry {id} has not applied a token-signing key yet; retry once it has");
    };
    let signer = hub.token_keys.signer(key)?;
    let now = crate::now_secs();
    let claims = Claims {
        share: None,
        images: None,
        kid: signer.public().kid.clone(),
        aud: id.to_string(),
        sub: sub.to_string(),
        jti: vk_peer::token::new_jti()?,
        pipeline,
        iat: now,
        exp: now.saturating_add(ttl.as_secs()),
        grants,
        ci: None,
        dirs: Vec::new(),
    };
    let event = format!(
        "{actor} minted registry token {} for registry {id}, valid for {}s: {}",
        claims.jti,
        ttl.as_secs(),
        grants_text(&claims.grants)
    );
    let token = signer.sign(claims)?;
    hub.db.audit_node(Some(id), actor, &event, now)?;
    eprintln!("vk-hub: admin: {event}");
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Why a job gets no token, in the order they are checked: a hub with no registry for
    /// tokens says nothing; then the key, then the node.
    #[test]
    fn a_job_gets_the_first_reason_it_has_no_token() {
        let hub = Hub::new(Arc::new(Db::open_memory().unwrap()), None);
        let spec = JobSpec::GitlabCi(Default::default());
        let bare = NodeRow::default();
        let mut ctx = MintCtx::default();
        let none = |ctx: &MintCtx, key| {
            for_job(&hub, ctx, ("n", &bare), "j", (&spec, &[], None), key)
                .err()
                .unwrap()
                .shown
        };
        assert_eq!(none(&ctx, None), None);
        ctx.untokened
            .insert("https://reg.example.com".into(), "r".into());
        let reason = |access: Option<RegistryAccess>| match access {
            Some(RegistryAccess::None { reason, .. }) => reason,
            other => panic!("{other:?}"),
        };
        // A relay bound to no approved instance wins over a node with no inventory at all.
        assert_eq!(reason(none(&ctx, None)), NoAccess::UnboundKey);
        ctx.bound.insert("k".into(), "gl".into());
        assert_eq!(
            reason(none(&ctx, Some("k"))),
            NoAccess::NodeWithoutJobTokens
        );
    }

    #[test]
    fn an_operator_grant_names_a_prefix_the_registry_serves() {
        assert!(parse_grant("images=r").is_ok());
        for bad in [
            "a/tags=r",
            "Images=r",
            &format!("{}=r", vec!["a"; 17].join("/")),
        ] {
            assert!(parse_grant(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_operator_sub_fits_a_token() {
        assert_eq!(operator_sub("uid 1001"), "operator:uid_1001");
        assert_eq!(operator_sub("é"), "operator:_");
        assert_eq!(operator_sub(&"a".repeat(300)).len(), MAX_LABEL_LEN);
    }

    #[test]
    fn key_files_are_bare_names() {
        let row = |file: &str| TokenKeyRow {
            file: file.into(),
            public: TokenKey {
                kid: "k".into(),
                public_key: String::new(),
            },
            created_at: 0,
            seq: 0,
            superseded_at: None,
            unused_since: None,
        };
        assert!(key_file(&row(&format!("{}.pk8", "ab".repeat(16)))).is_ok());
        for bad in ["../x.pk8", "x.pk8", &format!("{}.key", "ab".repeat(16))] {
            assert!(key_file(&row(bad)).is_err(), "{bad}");
        }
    }
}
