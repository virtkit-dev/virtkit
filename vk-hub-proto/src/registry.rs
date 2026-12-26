//! What `vk-registry` and `vk-hub` exchange when the hub manages a registry.
//!
//! A registry enrolls as a node does — `POST` [`ENROLL_PATH`] with an
//! [`EnrollRequest`](crate::EnrollRequest), answered with an [`EnrollResponse`] naming the
//! registry's ID — and holds a session at [`SESSION_PATH`] that opens with the handshake every
//! peer shares: [`NodeMsg::Hello`](crate::NodeMsg::Hello) (its `node_id` the registry's ID, its
//! `incarnation` new each time `vk-registry` starts, its `vk_version` `vk-registry`'s version) →
//! [`HubMsg::Challenge`](crate::HubMsg::Challenge) → [`NodeMsg::Auth`](crate::NodeMsg::Auth) →
//! [`HubMsg::Welcome`](crate::HubMsg::Welcome), versioned by [`PROTOCOL`]. After the welcome
//! the registry sends [`RegistryMsg`]s and the hub [`HubRegistryMsg`]s. The registry's ID and
//! key live in a table of their own on the hub, so a node's enrollment or session is never
//! taken for a registry's, nor the reverse.
//!
//! A registry downloads the release an [`Operation::Update`] names from [`RELEASE_PATH`], as a
//! node does from its own: its ID, the time and its signature over
//! [`download_message`](crate::download_message) in the [`REGISTRY_HEADER`],
//! [`TIME_HEADER`](crate::TIME_HEADER) and [`SIGNATURE_HEADER`](crate::SIGNATURE_HEADER)
//! headers. A release is signed over this module's [`release_message`], not a `vk` one's.
//!
//! Version 1 is the first; it follows the crate's rule: only optional fields are added within
//! a version. In version [`DELETES`] the hub stores delete outcomes, and answers an outcome
//! for a command it no longer keeps with [`HubRegistryMsg::Forgotten`].

use serde::{Deserialize, Serialize};

use crate::{
    CommandAck, RefusalCode, SHA256_LEN, UpdateProgress, VersionRange, display_safe, part,
    valid_id, valid_sha256,
};

/// Where a registry enrolls.
pub const ENROLL_PATH: &str = "/v1/registry/enroll";

/// Where a registry holds its session.
pub const SESSION_PATH: &str = "/v1/registry/session";

/// Where a registry downloads a release: this, then its sha256 in lowercase hex.
pub const RELEASE_PATH: &str = "/v1/registry/releases/";

/// A registry's release download's header carrying its ID.
pub const REGISTRY_HEADER: &str = "vk-registry";

/// Where a registry takes a file streamed in whole: `PUT` this, then `<dir>/<name>`, and
/// optionally `?under=<path>`. The file is stored as one blob, tagged
/// `[<path>/]files/sha256:<its sha256>` and `[<path>/]files/<dir>:<name>`, the manifest's
/// layer titled `<name>`, and answered with a [`FilePut`] once both tags are written. The
/// writer needs write on both repositories. An [`Inventory::files_put`] registry takes it.
pub const FILES_PATH: &str = "/files/";

/// A [`FILES_PATH`] put's header naming the sha256 the file must hash to, lowercase hex.
pub const FILE_SHA256_HEADER: &str = "vk-sha256";

/// A [`FILES_PATH`] put's header asking the tags be marked [`RETENTION_KEEP`]: kept however
/// long they sit idle, unless a retention window the registry configures for their prefix
/// says otherwise.
pub const FILE_RETENTION_HEADER: &str = "vk-retention";

/// [`FILE_RETENTION_HEADER`]'s one value.
pub const RETENTION_KEEP: &str = "keep";

/// A [`FILES_PATH`] put's header carrying annotations for the tags' manifest: a JSON object
/// of strings, base64url without padding, at most [`MAX_FILE_ANNOTATIONS`] bytes once decoded.
pub const FILE_ANNOTATIONS_HEADER: &str = "vk-annotations";

/// The most a [`FILE_ANNOTATIONS_HEADER`] may carry, decoded.
pub const MAX_FILE_ANNOTATIONS: usize = 16 * 1024;

/// A registry's answer to a [`FILES_PATH`] put it stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePut {
    /// What the bytes hash to, lowercase hex, and how many there were.
    pub sha256: String,
    pub size: u64,
    /// The digest of the manifest both tags name, `sha256:<hex>`.
    pub manifest: String,
}

/// The protocol versions of a registry's session.
pub const PROTOCOL: VersionRange = VersionRange { min: 1, max: 2 };

/// First version to distinguish a recorded delete outcome from [`HubRegistryMsg::Forgotten`].
/// Older hubs acknowledge unknown commands as recorded, including deletes.
pub const DELETES: u32 = 2;

/// The most repositories a [`Usage`] lists: the largest ones.
pub const MAX_REPOS: usize = 256;

/// The most entries a list of names keeps once made display-safe: an [`Inventory`]'s
/// upstreams, `[hub] allow` and `[[gc.prefix]]` (also what a registry sends of the latter), a
/// [`Report`]'s refused fields.
pub const MAX_NAMES: usize = 64;

/// The hub's answer to a registry's enrollment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// The registry's ID ([`valid_id`]); its `Hello.node_id`.
    pub registry_id: String,
}

/// A registry's messages after the welcome.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RegistryMsg {
    /// On connect, and when it changes.
    Inventory(Inventory),
    /// Every heartbeat interval the hub asked for.
    Heartbeat(Heartbeat),
    /// After each gc, and every few minutes.
    Usage(Usage),
    /// What it applied and what it is doing: on connect and whenever it changes.
    Report(Report),
    /// A command's outcome, repeated until the hub answers with [`HubRegistryMsg::Recorded`]
    /// or [`HubRegistryMsg::Forgotten`].
    Ack(CommandAck),
}

/// The hub's messages after the welcome.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubRegistryMsg {
    Desired(DesiredState),
    Command(Command),
    /// The hub has stored this outcome; the registry stops repeating it.
    Recorded(CommandAck),
    /// The hub keeps no command by this ID — never issued, or aged out of its history — so
    /// stored nothing of this outcome; the registry stops repeating it all the same. From
    /// version [`DELETES`].
    Forgotten(CommandAck),
    /// The session is ended — the registry was removed, or a newer session took over — and
    /// the connection closes after this. Frozen as [`HubMsg::Refused`](crate::HubMsg::Refused)
    /// is, with the same JSON, so a registry reads it before or after the welcome.
    Refused {
        code: RefusalCode,
        reason: String,
    },
}

/// What a registry is: sent on connect and when it changes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub hostname: String,
    /// `vk-registry`'s version, and the sha256 of its binary when it could be read.
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The address it listens on, and whether over TLS.
    pub listen: String,
    pub tls: bool,
    /// `shared-secret` or `accounts`.
    pub mode: String,
    /// Current registries send `false` for compatibility with hubs that require this field.
    #[serde(default)]
    pub webdav: bool,
    /// The pull-through upstreams' prefixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<String>,
    /// The store's directory, and its filesystem's size; its free space moves, so it rides on
    /// the [`Heartbeat`].
    pub store: String,
    pub store_size_bytes: u64,
    /// A hash of the effective configuration, so drift between registries shows.
    pub config_hash: String,
    /// What its config lets the hub do (`[hub] allow`): [`ALLOW_READ_ONLY`], [`ALLOW_GC`],
    /// [`ALLOW_UPDATE`], [`ALLOW_FLAT`], [`ALLOW_DELETE`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Whether an update must be signed by one of its own `[hub] release_keys`.
    #[serde(default)]
    pub requires_signed: bool,
    /// Whether it checks hub tokens (`[hub] tokens = true`): the hub mints tokens only for
    /// a registry that does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tokens: bool,
    /// Whether it refuses the tokens of [`DesiredState::revoked_subjects`]: the hub mints node
    /// tokens only for a registry that does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub revokes_subjects: bool,
    /// Whether the registry accepts job identity ([`Claims::ci`]) and publication grants
    /// ([`Claims::dirs`]). Older registries reject unknown fields, so the hub may send
    /// either field only if the registry advertises support.
    ///
    /// [`Claims::ci`]: crate::token::Claims::ci
    /// [`Claims::dirs`]: crate::token::Claims::dirs
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub job_claims: bool,
    /// Whether the registry accepts [`CiClaims::source`](crate::token::CiClaims::source).
    /// Older registries reject a token that names a source, so the hub adds the source only if
    /// the registry advertises support.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pipeline_sources: bool,
    /// Whether the registry serves `[artifacts]` under `/artifacts/`, including publication
    /// batches. A registry can accept job claims without serving artifacts. Older registries
    /// omit this flag.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub artifacts: bool,
    /// Whether its artifact store shares a pipeline's files with another pipeline, and takes
    /// tokens that list the branches a job may share with ([`Claims::share`]). An older registry
    /// refuses such a token.
    ///
    /// [`Claims::share`]: crate::token::Claims::share
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shares: bool,
    /// Whether the registry accepts tokens with [`Shares::any_protection`], which allows branches
    /// with different protection settings to share. Older registries reject the entire token.
    ///
    /// [`Shares::any_protection`]: crate::token::Shares::any_protection
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shares_any_protection: bool,
    /// Whether the registry shares a pipeline's images with another pipeline, and accepts tokens
    /// with an image prefix ([`Claims::images`]). An older registry refuses such a token.
    ///
    /// [`Claims::images`]: crate::token::Claims::images
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shares_images: bool,
    /// Whether it takes files streamed to [`FILES_PATH`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub files_put: bool,
    /// Whether the registry serves its plain files to sccache under `/s3/`.
    /// The hub reads this as false when an older registry omits the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub s3: bool,
    /// Whether it takes flat store bindings from [`DesiredState::flat`]. The hub reads this
    /// as false when an older registry omits the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub flat: bool,
    /// `[hub] min_retention_days`: the shortest cleanup window it takes from the hub on a
    /// prefix its config does not list; a covering `[[gc.prefix]]` can raise it. `Some(0)` when
    /// the config sets none, `None` from an older registry, which does not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_retention_days: Option<u64>,
    /// Its config's `[[gc.prefix]]` windows, at most [`MAX_NAMES`]: the hub's may lengthen
    /// one on its exact prefix, and may not go below the closest one covering its prefix.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gc_prefixes: Vec<PrefixRetention>,
    /// Whether [`Self::gc_prefixes`] lacks some of the config's windows, so it cannot tell
    /// which applies on a prefix.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gc_prefixes_incomplete: bool,
    /// Whether it reads [`PrefixRetention`]'s windows in hours. An older registry omits it and
    /// reads only their days, rounded up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hour_windows: bool,
    /// The host it runs on, for its [`Heartbeat::usage`]; `None` from an older registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<crate::Host>,
    /// The device ID, `major:minor`, of the store's filesystem; `None` on tmpfs, when
    /// unreadable, or from an older registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_device: Option<String>,
    /// Supports [`Operation::DeleteRepository`], [`Operation::DeleteRepositories`] and
    /// [`Operation::DeleteFlat`]. Older registries omit this field and disconnect on any of them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deletes: bool,
}

impl Inventory {
    /// Apply [`display_safe`] to strings, drop the sha256 unless [`valid_sha256`] and the
    /// windows on an invalid prefix, marking them incomplete, and truncate lists to
    /// [`MAX_NAMES`].
    pub fn make_display_safe(&mut self) {
        for s in [
            &mut self.hostname,
            &mut self.version,
            &mut self.listen,
            &mut self.mode,
            &mut self.store,
            &mut self.config_hash,
        ] {
            *s = display_safe(s);
        }
        if let Some(device) = &mut self.store_device {
            *device = display_safe(device);
        }
        if let Some(nics) = self.host.as_mut().and_then(|h| h.nics.as_mut()) {
            nics.truncate(crate::MAX_NICS);
            for n in nics {
                n.name = display_safe(&n.name);
            }
        }
        self.sha256 = self.sha256.take().filter(|s| valid_sha256(s));
        safe_names(&mut self.upstreams);
        safe_names(&mut self.allow);
        let sent = self.gc_prefixes.len();
        self.gc_prefixes
            .retain(|p| crate::token::valid_prefix(&p.prefix));
        self.gc_prefixes.truncate(MAX_NAMES);
        self.gc_prefixes_incomplete |= self.gc_prefixes.len() < sent;
    }
}

fn safe_names(names: &mut Vec<String>) {
    names.truncate(MAX_NAMES);
    for s in names {
        *s = display_safe(s);
    }
}

/// `[hub] allow`'s value letting the hub make the registry read-only.
pub const ALLOW_READ_ONLY: &str = "read-only";
/// `[hub] allow`'s value letting the hub schedule gc and run it.
pub const ALLOW_GC: &str = "gc";
/// `[hub] allow`'s value letting the hub update the registry.
pub const ALLOW_UPDATE: &str = "update";
/// `[hub] allow`'s value letting the hub bind prefixes to flat stores.
pub const ALLOW_FLAT: &str = "flat";
/// `[hub] allow`'s value letting the hub delete a repository or a flat store's contents.
pub const ALLOW_DELETE: &str = "delete";

/// Maximum number of deletes in a [`Report`].
pub const MAX_DELETES: usize = 64;

/// The most repositories one [`Operation::DeleteRepositories`] names.
pub const MAX_DELETE_NAMES: usize = 256;

/// The most bytes the names of one [`Operation::DeleteRepositories`] take together, so the
/// command fits a session message whatever names it carries.
pub const MAX_DELETE_BYTES: usize = 256 * 1024;

/// Whether `names` fit one [`Operation::DeleteRepositories`]: one to [`MAX_DELETE_NAMES`] of
/// them, [`MAX_DELETE_BYTES`] together.
pub fn delete_batch_fits(names: &[String]) -> bool {
    !names.is_empty()
        && names.len() <= MAX_DELETE_NAMES
        && names.iter().map(String::len).sum::<usize>() <= MAX_DELETE_BYTES
}

/// The names of a repository's own layout directories, which no component of a repository
/// name may take.
pub const REPOSITORY_LAYOUT: &[&str] = &["tags", "manifests", "blobs"];

/// The most `/`-separated components a repository name has.
pub const MAX_REPOSITORY_COMPONENTS: usize = 16;

/// The longest repository name, in bytes.
pub const MAX_REPOSITORY_LEN: usize = 4096;

/// A repository name as a registry takes it: one to [`MAX_REPOSITORY_COMPONENTS`]
/// `/`-separated components of `[A-Za-z0-9._-]`, at most [`MAX_REPOSITORY_LEN`] bytes. No
/// component is empty, `.`, `..` or one of [`REPOSITORY_LAYOUT`].
pub fn valid_repository(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_REPOSITORY_LEN
        && name.split('/').count() <= MAX_REPOSITORY_COMPONENTS
        && name.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && !REPOSITORY_LAYOUT.contains(&c)
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// `name` unchanged if `valid`, else [`display_safe`]. A changed name ends in `…`, which no
/// valid name has, so a name cut or cleaned for display never passes for another one.
fn shown(name: &str, valid: impl Fn(&str) -> bool) -> String {
    if valid(name) {
        return name.to_string();
    }
    let safe = display_safe(name);
    if safe == name {
        safe
    } else {
        format!("{safe}…")
    }
}

/// The field a [`Report`] lists among those refused when the registry refused the hub's
/// retention windows on prefixes.
pub const REFUSED_PREFIX_RETENTION: &str = "prefix-retention";

/// A registry's load, every heartbeat.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    /// Connections open, and the most it takes.
    pub connections: u32,
    pub max_connections: u32,
    /// Uploads in progress.
    pub uploads: u32,
    /// Build-once locks held.
    pub locks: u32,
    /// Free space on the store's filesystem; 0 when [`Heartbeat::store_unreadable`].
    pub store_free_bytes: u64,
    /// Whether reading the store's filesystem failed. Older registries omit this flag
    /// and report zero free bytes on failure.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub store_unreadable: bool,
    /// The host's memory available, as its kernel estimates it; `None` when unreadable or from
    /// an older registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_available_mib: Option<u64>,
    /// Cumulative host counters for rates between heartbeats. Disk counters cover only the
    /// store's device. `None` when unreadable or from an older registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<crate::Usage>,
}

impl Heartbeat {
    /// Reported free bytes, or `None` on a reported read failure. Older registries report
    /// zero on failure.
    pub fn store_free(&self) -> Option<u64> {
        (!self.store_unreadable).then_some(self.store_free_bytes)
    }
}

/// The most gc runs [`Report::recent_gc`] holds.
pub const MAX_RECENT_GC: usize = 8;

/// What a registry's store holds, as `vk-registry status` counts it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// When it was counted, in seconds since the epoch.
    pub at: u64,
    /// Count time in milliseconds since the epoch. Same-second counts advance by at least one
    /// millisecond unless the clock falls a second or more behind the previous timestamp. Older
    /// registries omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_ms: Option<u64>,
    /// Blobs stored, and their bytes on disk.
    pub blobs: u64,
    pub stored_bytes: u64,
    /// Of those bytes, what tags reference.
    pub referenced_bytes: u64,
    pub tags: u64,
    pub manifests: u64,
    /// The largest repositories holding anything, at most [`MAX_REPOS`], by referenced size.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<RepoUsage>,
    /// Whether the store holds such repositories beyond those in `repos`. Older registries omit
    /// this field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repos_truncated: bool,
    /// Saved desired-state generation at the start of the usage count. Older registries omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<u64>,
    /// Usage by flat store prefix, the config's and the hub's, excluded from the totals above.
    /// At most [`MAX_NAMES`] entries. Older registries omit this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flat: Vec<FlatUsage>,
    /// Whether some flat stores could not be counted, so [`Usage::flat`] leaves them out.
    /// `None` from older registries, which leave them out without saying so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flat_unreadable: Option<bool>,
    /// Whether [`Usage::flat`] omits readable flat stores beyond [`MAX_NAMES`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub flat_more: bool,
}

impl Usage {
    /// When it was counted, in milliseconds: [`Usage::at_ms`], or the start of
    /// [`Usage::at`]'s second from an older registry.
    pub fn when_ms(&self) -> u64 {
        self.at_ms.unwrap_or(self.at.saturating_mul(1000))
    }

    /// Whether [`Usage::flat`] lists every flat store: the registry says it could count each
    /// and none was left out for the limit.
    pub fn flat_complete(&self) -> bool {
        self.flat_unreadable == Some(false) && !self.flat_more
    }

    /// Keep at most [`MAX_REPOS`] repositories and [`MAX_NAMES`] flat stores. Set
    /// [`Usage::flat_more`] when truncating flat stores. Keep a [`valid_repository`] name and a
    /// [`valid_flat_prefix`] whole, and apply [`display_safe`] to any other, marking it with a
    /// final `…` when that changes it: a name shown is either exactly what the registry
    /// reported or valid for none. Take [`Usage::at`] from [`Usage::at_ms`] when both are
    /// given, so they name the same second.
    pub fn make_display_safe(&mut self) {
        if let Some(ms) = self.at_ms {
            self.at = ms / 1000;
        }
        self.repos_truncated |= self.repos.len() > MAX_REPOS;
        self.repos.truncate(MAX_REPOS);
        for r in &mut self.repos {
            r.name = shown(&r.name, valid_repository);
        }
        self.flat_more |= self.flat.len() > MAX_NAMES;
        self.flat.truncate(MAX_NAMES);
        for f in &mut self.flat {
            f.prefix = shown(&f.prefix, valid_flat_prefix);
        }
    }
}

/// Object count, size and settings for a prefix below `files/`. Both sizes are in bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatUsage {
    pub prefix: String,
    pub objects: u64,
    pub bytes: u64,
    pub cap: u64,
    /// Bound eviction target, as [`FlatSetting::evict_to_percent`]. Older registries omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evict_to_percent: Option<u8>,
    /// Whether the store is bound durable. Older registries omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable: Option<bool>,
    /// True for a binding from the registry's config, false for a hub binding.
    /// Older registries omit this field, leaving the binding source unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoUsage {
    pub name: String,
    pub tags: u64,
    /// The bytes its tags reference, uncompressed and counted once.
    pub bytes: u64,
    /// Manifest count, including untagged manifests. An untagged repository can retain manifests
    /// and blobs until gc. Older registries omit both counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifests: Option<u64>,
    /// Blobs recorded as belonging to this repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blobs: Option<u64>,
}

impl RepoUsage {
    /// Older registries omit manifest and blob counts. Only explicit zeroes establish emptiness.
    pub fn is_empty(&self) -> bool {
        self.tags == 0 && self.bytes == 0 && self.manifests == Some(0) && self.blobs == Some(0)
    }
}

/// What a registry applied and what it is doing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The generation of the desired state it last applied; `None` before any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<u64>,
    pub read_only: bool,
    /// The gc it runs on its own, from the hub's desired state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gc: Option<GcPolicy>,
    /// The last gc it ran, scheduled or commanded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_gc: Option<GcRun>,
    /// The last [`MAX_RECENT_GC`] non-dry gc runs, oldest first, retained across hub disconnects;
    /// a newer one pushes the oldest out, reported or not.
    /// Older registries omit it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_gc: Vec<GcRun>,
    /// The update in progress, or the last one's end. A registry has nothing to drain: its
    /// phases run from [`UpdatePhase::Downloading`](crate::UpdatePhase::Downloading) on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateProgress>,
    /// What its config does not let the hub set, so not applied: the `[hub] allow` value each
    /// refused desired-state field needs ([`ALLOW_READ_ONLY`], [`ALLOW_GC`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<String>,
    /// Prefixes whose requested bindings the registry refused. Local `[[flat]]` overlaps
    /// are refused individually. Missing [`ALLOW_FLAT`], an invalid list or an open failure
    /// refuses the whole request. An earlier binding can still serve a refused prefix.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flat_refused: Vec<String>,
    /// Counts for up to [`MAX_DELETES`] recent deletes awaiting acknowledgment, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deletes: Vec<DeleteRun>,
}

impl Report {
    /// Apply [`display_safe`] to strings and truncate refused fields to [`MAX_NAMES`] and the
    /// recent gc runs to the latest [`MAX_RECENT_GC`]. Drop a gc run's command unless
    /// [`valid_id`], and the update unless its command is [`valid_id`] and its sha256
    /// [`valid_sha256`]. Keep the last [`MAX_DELETES`] deletes with valid IDs.
    pub fn make_display_safe(&mut self) {
        safe_names(&mut self.refused);
        safe_names(&mut self.flat_refused);
        let extra = self.recent_gc.len().saturating_sub(MAX_RECENT_GC);
        self.recent_gc.drain(..extra);
        self.deletes.retain(|d| valid_id(&d.command));
        let extra = self.deletes.len().saturating_sub(MAX_DELETES);
        self.deletes.drain(..extra);
        for gc in self.last_gc.iter_mut().chain(&mut self.recent_gc) {
            gc.command = gc.command.take().filter(|c| valid_id(c));
            gc.error = gc.error.as_deref().map(display_safe);
        }
        self.update = self
            .update
            .take()
            .filter(|u| valid_id(&u.command) && valid_sha256(&u.sha256));
        if let Some(u) = &mut self.update {
            u.version = display_safe(&u.version);
            u.message = u.message.as_deref().map(display_safe);
        }
    }
}

/// The state the hub wants a registry in. Every field but `generation` is optional: one left
/// out leaves the registry as its own config has it, except `gc`: the config has no gc
/// schedule, so `None` leaves none; and `token_keys`, `revoked_subjects` and `flat`, which keep
/// what was sent last.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredState {
    pub generation: u64,
    /// Refuse writes — pushes, uploads, deletions — while reads go on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    /// Run gc on this schedule; `None` schedules none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gc: Option<GcPolicy>,
    /// The keys hub tokens are signed with, the current signer and those whose tokens may
    /// still be live; `None` leaves the registry's keys as they are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_keys: Option<Vec<crate::token::TokenKey>>,
    /// Retention windows on prefixes, from the hub's namespaces: each may lengthen the
    /// registry's own window on that prefix, never shorten it, and stays within its floors
    /// elsewhere. `None` leaves only the registry's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_retention: Option<Vec<PrefixRetention>>,
    /// Token subjects to refuse whatever their tokens say, as `node:<id>` for a removed node,
    /// each until no token for it can be live; `None` leaves the registry's list as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_subjects: Option<Vec<String>>,
    /// Additional flat stores. Local `[[flat]]` bindings take precedence over equal, parent
    /// and child prefixes. `None` keeps the last valid list. An empty list clears the hub's
    /// bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flat: Option<Vec<FlatSetting>>,
}

/// A prefix below `files/` the hub binds to a flat store ([`DesiredState::flat`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatSetting {
    pub prefix: String,
    /// The store's size cap in bytes.
    pub cap: u64,
    /// Evict down to this percentage of the cap; [`DEFAULT_EVICT_TO_PERCENT`] when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evict_to_percent: Option<u8>,
    /// Sync each object before acknowledging it; off when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable: Option<bool>,
}

/// The eviction target a registry applies when [`FlatSetting::evict_to_percent`] is `None`.
pub const DEFAULT_EVICT_TO_PERCENT: u8 = 90;

/// The most flat store bindings [`DesiredState::flat`] holds.
pub const MAX_FLAT: usize = 64;

/// A servable repository prefix outside `sha256`, the digest namespace under `/files/`.
/// `files/<prefix>` may occupy at most 255 bytes. Including a leaf, the path may have
/// at most 16 components.
pub fn valid_flat_prefix(prefix: &str) -> bool {
    crate::token::servable_prefix(prefix)
        && prefix.split('/').next() != Some("sha256")
        && prefix.split('/').count() <= crate::token::MAX_PREFIX_COMPONENTS - 2
        && prefix.len() + "files/".len() <= crate::token::MAX_PREFIX_LEN
}

/// Whether two prefixes are equal or one is below the other, component-wise.
pub fn flat_prefixes_overlap(a: &str, b: &str) -> bool {
    let under = |a: &str, b: &str| a == b || a.strip_prefix(b).is_some_and(|r| r.starts_with('/'));
    under(a, b) || under(b, a)
}

/// Accept up to [`MAX_FLAT`] nonoverlapping bindings. Each needs a [`valid_flat_prefix`],
/// a positive cap and an eviction target of at most 100%.
pub fn check_flat(settings: &[FlatSetting]) -> Result<(), String> {
    if settings.len() > MAX_FLAT {
        return Err(format!("more than {MAX_FLAT} flat stores"));
    }
    for (i, s) in settings.iter().enumerate() {
        let p = display_safe(&s.prefix);
        if !valid_flat_prefix(&s.prefix) {
            return Err(format!(
                "{p:?} is not a directory below files/ (lowercase components, at most 14, \
                 not sha256)"
            ));
        }
        if s.cap == 0 {
            return Err(format!("{p:?} has a cap of 0 bytes"));
        }
        if s.evict_to_percent.is_some_and(|e| e > 100) {
            return Err(format!("{p:?} evicts to more than 100% of its cap"));
        }
        if let Some(o) = settings[..i]
            .iter()
            .find(|o| flat_prefixes_overlap(&o.prefix, &s.prefix))
        {
            return Err(format!(
                "{p:?} overlaps {:?}: an object can live in one store only",
                display_safe(&o.prefix)
            ));
        }
    }
    Ok(())
}

/// A size: bytes, or a number with a binary `K`, `M`, `G` or `T` suffix (`"50G"`).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (digits, shift) = match s.char_indices().last()? {
        (i, 'K' | 'k') => (&s[..i], 10),
        (i, 'M' | 'm') => (&s[..i], 20),
        (i, 'G' | 'g') => (&s[..i], 30),
        (i, 'T' | 't') => (&s[..i], 40),
        _ => (s, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(1 << shift)
}

/// The most subjects [`DesiredState::revoked_subjects`] holds: a registry refuses a longer
/// list, keeping the one it has.
pub const MAX_REVOKED_SUBJECTS: usize = 4096;

/// A retention window on the tags under a prefix ([`crate::token::under`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixRetention {
    pub prefix: String,
    #[serde(flatten, with = "retention_hours")]
    pub retention_hours: u64,
}

/// A cleanup window in hours, as a field serde flattens into its struct: `retention_days`,
/// rounded up so that a peer reading only days never cleans up sooner than asked, and, when
/// the window is not whole days, `retention_hours`, which a peer that knows it prefers.
/// An older peer that rewrites the window keeps only its days. [`retention_hours::opt`] for
/// an optional window.
pub mod retention_hours {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Wire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retention_days: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retention_hours: Option<u64>,
    }

    impl Wire {
        fn of(hours: Option<u64>) -> Self {
            Wire {
                retention_days: hours.map(|h| h.div_ceil(24)),
                retention_hours: hours.filter(|h| !h.is_multiple_of(24)),
            }
        }

        fn hours(self) -> Option<u64> {
            self.retention_hours
                .or(self.retention_days.map(|d| d.saturating_mul(24)))
        }
    }

    pub fn serialize<S: Serializer>(hours: &u64, s: S) -> Result<S::Ok, S::Error> {
        Wire::of(Some(*hours)).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        Wire::deserialize(d)?
            .hours()
            .ok_or_else(|| serde::de::Error::missing_field("retention_days"))
    }

    /// An optional window: neither field when `None`.
    pub mod opt {
        use super::Wire;
        use serde::{Deserialize, Deserializer, Serialize, Serializer};

        pub fn serialize<S: Serializer>(hours: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
            Wire::of(*hours).serialize(s)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
            Ok(Wire::deserialize(d)?.hours())
        }
    }
}

/// A gc schedule: every `every_secs`, with `vk-registry gc`'s windows. A registry refuses an
/// `every_secs` of 0, and windows below its own floors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPolicy {
    pub every_secs: u64,
    pub retention_days: u64,
    pub grace_days: u64,
}

/// A gc pass, as `vk-registry gc` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcRun {
    /// The command's ID, when a command ran it rather than the schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub at: u64,
    #[serde(default)]
    pub dry_run: bool,
    pub tags_dropped: u64,
    pub manifests_dropped: u64,
    pub blobs_dropped: u64,
    pub bytes_freed: u64,
    pub uploads_dropped: u64,
    /// Unreferenced blobs it kept because a running build still reads them.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub blobs_leased: u64,
    /// Why it failed, when it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What a delete command removed, also when it failed part way.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRun {
    /// The command's ID.
    pub command: String,
    pub at: u64,
    /// What the command deleted from.
    pub kind: DeleteKind,
    /// A repository's tags, or a flat store's objects.
    pub removed: u64,
    /// Repositories deleted, by an [`Operation::DeleteRepositories`].
    #[serde(default, skip_serializing_if = "is_zero")]
    pub repositories: u64,
    /// Bytes freed by removing flat store objects. Zero for repositories, whose blobs gc reclaims.
    pub bytes_freed: u64,
}

/// What a delete command deletes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteKind {
    /// [`Operation::DeleteRepository`] or [`Operation::DeleteRepositories`].
    #[default]
    Repository,
    /// [`Operation::DeleteFlat`].
    Flat,
}

/// A command to a registry. Its ID is one [`valid_id`] takes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub id: String,
    /// After this, the registry refuses the command rather than starting it.
    pub expires_at: u64,
    pub op: Operation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operation {
    /// Run gc now, with the windows given.
    Gc {
        retention_days: u64,
        grace_days: u64,
        #[serde(default)]
        dry_run: bool,
    },
    /// Install this `vk-registry` release, downloaded from [`RELEASE_PATH`].
    Update {
        version: String,
        sha256: String,
        size: u64,
        /// base64 ed25519 over this module's [`release_message`], when the release is signed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    /// Delete repository `name`: its tags and its records of what it holds, not the
    /// repositories below it. gc then frees the blobs no other repository uses. Only for an
    /// [`Inventory::deletes`] registry.
    DeleteRepository { name: String },
    /// Delete each of `names` as [`Operation::DeleteRepository`] does, as many as
    /// [`delete_batch_fits`] takes, reporting one outcome for them all. Only for an
    /// [`Inventory::deletes`] registry.
    DeleteRepositories { names: Vec<String> },
    /// Delete every object of the flat store bound at `files/<prefix>`. The binding stays.
    /// Only for an [`Inventory::deletes`] registry.
    DeleteFlat { prefix: String },
}

impl Operation {
    /// The `[hub] allow` value a registry needs to take this command.
    pub fn allowed_by(&self) -> &'static str {
        match self {
            Operation::Gc { .. } => ALLOW_GC,
            Operation::Update { .. } => ALLOW_UPDATE,
            Operation::DeleteRepository { .. }
            | Operation::DeleteRepositories { .. }
            | Operation::DeleteFlat { .. } => ALLOW_DELETE,
        }
    }

    /// What a delete deletes from; `None` for any other command.
    pub fn delete_kind(&self) -> Option<DeleteKind> {
        match self {
            Operation::DeleteRepository { .. } | Operation::DeleteRepositories { .. } => {
                Some(DeleteKind::Repository)
            }
            Operation::DeleteFlat { .. } => Some(DeleteKind::Flat),
            Operation::Gc { .. } | Operation::Update { .. } => None,
        }
    }
}

/// What a release key signs for a `vk-registry` release: what
/// [`crate::release_message`] signs for a `vk` one, under a label of its own, so a signed
/// `vk` release never verifies as a registry's, nor the reverse.
pub fn release_message(sha256: &[u8; SHA256_LEN], version: &str) -> Vec<u8> {
    let mut m = b"vk-fleet registry-release v1\0".to_vec();
    part(&mut m, sha256);
    part(&mut m, version.as_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Outcome, UpdatePhase};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn sha() -> String {
        "ab".repeat(SHA256_LEN)
    }

    fn pinned<T>(value: &T, wire: &str)
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let wire: serde_json::Value = serde_json::from_str(wire).unwrap();
        assert_eq!(serde_json::to_value(value).unwrap(), wire);
        assert_eq!(&serde_json::from_value::<T>(wire).unwrap(), value);
    }

    /// Older peers' messages still parse when optional fields are absent.
    #[test]
    fn minimal_messages_read() {
        let inventory: RegistryMsg = serde_json::from_str(
            r#"{"type":"inventory","hostname":"h","version":"1","listen":"l","tls":false,"mode":"m","webdav":true,"store":"/s","store_size_bytes":1,"config_hash":"c"}"#,
        )
        .unwrap();
        assert_eq!(
            inventory,
            RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "1".into(),
                listen: "l".into(),
                mode: "m".into(),
                webdav: true,
                store: "/s".into(),
                store_size_bytes: 1,
                config_hash: "c".into(),
                ..Inventory::default()
            })
        );
        let gc: HubRegistryMsg = serde_json::from_str(
            r#"{"type":"command","id":"c","expires_at":9,"op":{"kind":"gc","retention_days":30,"grace_days":1}}"#,
        )
        .unwrap();
        assert_eq!(
            gc,
            HubRegistryMsg::Command(Command {
                id: "c".into(),
                expires_at: 9,
                op: Operation::Gc {
                    retention_days: 30,
                    grace_days: 1,
                    dry_run: false,
                },
            })
        );
    }

    /// Whole days go on the wire as days alone; a partial day also in hours, its days rounded
    /// up. Days alone read back, and hours win when both are sent.
    #[test]
    fn prefix_windows_carry_hours_and_days_rounded_up() {
        let w = |retention_hours| PrefixRetention {
            prefix: "ci".into(),
            retention_hours,
        };
        pinned(&w(48), r#"{"prefix":"ci","retention_days":2}"#);
        pinned(
            &w(6),
            r#"{"prefix":"ci","retention_days":1,"retention_hours":6}"#,
        );
        pinned(
            &w(30),
            r#"{"prefix":"ci","retention_days":2,"retention_hours":30}"#,
        );
        /// What an older peer reads a window as.
        #[derive(Deserialize)]
        struct Old {
            retention_days: u64,
        }
        let old: Old = serde_json::from_value(serde_json::to_value(w(1)).unwrap()).unwrap();
        assert_eq!(old.retention_days, 1);
        let read = |json| serde_json::from_str::<PrefixRetention>(json);
        assert_eq!(
            read(r#"{"prefix":"ci","retention_days":2,"retention_hours":5}"#).unwrap(),
            w(5)
        );
        assert_eq!(
            read(r#"{"prefix":"ci","retention_hours":5}"#).unwrap(),
            w(5)
        );
        assert!(read(r#"{"prefix":"ci"}"#).is_err());
    }

    /// An inventory keeps only the config windows on valid prefixes, at most [`MAX_NAMES`],
    /// and says so when it dropped any.
    #[test]
    fn inventory_windows_are_display_safe() {
        let w = |p: &str| PrefixRetention {
            prefix: p.into(),
            retention_hours: 24,
        };
        let valid = |n: usize| (0..n).map(|i| w(&format!("p{i}"))).collect::<Vec<_>>();
        let mut inventory = Inventory {
            gc_prefixes: valid(MAX_NAMES),
            ..Inventory::default()
        };
        inventory.make_display_safe();
        assert_eq!(inventory.gc_prefixes, valid(MAX_NAMES));
        assert!(!inventory.gc_prefixes_incomplete);

        inventory.gc_prefixes = [w("ci"), w("Bad\u{202e}"), w("files/x"), w("a//b")].into();
        inventory.make_display_safe();
        assert_eq!(inventory.gc_prefixes, [w("ci")]);
        assert!(inventory.gc_prefixes_incomplete);

        let mut inventory = Inventory {
            gc_prefixes: valid(MAX_NAMES + 1),
            ..Inventory::default()
        };
        inventory.make_display_safe();
        assert_eq!(inventory.gc_prefixes, valid(MAX_NAMES));
        assert!(inventory.gc_prefixes_incomplete);
    }

    /// Flat bindings are servable prefixes apart from one another.
    #[test]
    fn flat_settings_are_checked() {
        let s = |p: &str| FlatSetting {
            prefix: p.into(),
            cap: 1,
            evict_to_percent: None,
            durable: None,
        };
        check_flat(&[s("sccache"), s("dev/sccache"), s("a"), s("ab")]).unwrap();
        check_flat(&[s(&vec!["x"; 14].join("/"))]).unwrap();
        for bad in [
            vec![s("Bad")],
            vec![s("files/x")],
            vec![s("sha256")],
            vec![s("a/tags")],
            vec![s(&vec!["x"; 15].join("/"))],
            vec![s("a"), s("a/b")],
            vec![s("a/b"), s("a")],
            vec![FlatSetting { cap: 0, ..s("a") }],
            vec![FlatSetting {
                evict_to_percent: Some(101),
                ..s("a")
            }],
            (0..=MAX_FLAT).map(|i| s(&format!("p{i}"))).collect(),
        ] {
            assert!(check_flat(&bad).is_err(), "{bad:?}");
        }
        assert!(flat_prefixes_overlap("a/b", "a"));
        assert!(!flat_prefixes_overlap("ab", "a"));
        assert_eq!(parse_size("50G"), Some(50 << 30));
        assert_eq!(parse_size("1.5G"), None);
    }

    /// A registry before 0.143 announces a flag that this release no longer uses.
    #[test]
    fn an_earlier_registry_s_inventory_is_read() {
        let mut json = serde_json::to_value(Inventory::default()).unwrap();
        json["delegations"] = true.into();
        assert_eq!(
            serde_json::from_value::<Inventory>(json).unwrap(),
            Inventory::default()
        );
    }

    /// Pin every message's JSON for compatibility across peer versions.
    #[test]
    fn messages_keep_their_json() {
        pinned(
            &RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "0.89.0".into(),
                sha256: Some("s".into()),
                listen: "0.0.0.0:5000".into(),
                tls: true,
                mode: "accounts".into(),
                webdav: false,
                upstreams: vec!["docker.io".into()],
                store: "/srv".into(),
                store_size_bytes: 100,
                config_hash: "c".into(),
                allow: vec![ALLOW_GC.into()],
                requires_signed: true,
                tokens: false,
                revokes_subjects: false,
                job_claims: false,
                pipeline_sources: false,
                shares_images: false,
                artifacts: false,
                shares: false,
                shares_any_protection: false,
                files_put: false,
                s3: false,
                flat: false,
                min_retention_days: None,
                gc_prefixes: vec![],
                gc_prefixes_incomplete: false,
                hour_windows: false,
                host: None,
                store_device: None,
                deletes: false,
            }),
            r#"{"type":"inventory","hostname":"h","version":"0.89.0","sha256":"s","listen":"0.0.0.0:5000","tls":true,"mode":"accounts","webdav":false,"upstreams":["docker.io"],"store":"/srv","store_size_bytes":100,"config_hash":"c","allow":["gc"],"requires_signed":true}"#,
        );
        pinned(
            &RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "0.93.0".into(),
                listen: "l".into(),
                mode: "accounts".into(),
                store: "/srv".into(),
                config_hash: "c".into(),
                tokens: true,
                ..Inventory::default()
            }),
            r#"{"type":"inventory","hostname":"h","version":"0.93.0","listen":"l","tls":false,"mode":"accounts","webdav":false,"store":"/srv","store_size_bytes":0,"config_hash":"c","requires_signed":false,"tokens":true}"#,
        );
        pinned(
            &RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "0.118.0".into(),
                listen: "l".into(),
                mode: "accounts".into(),
                store: "/srv".into(),
                config_hash: "c".into(),
                flat: true,
                ..Inventory::default()
            }),
            r#"{"type":"inventory","hostname":"h","version":"0.118.0","listen":"l","tls":false,"mode":"accounts","webdav":false,"store":"/srv","store_size_bytes":0,"config_hash":"c","requires_signed":false,"flat":true}"#,
        );
        pinned(
            &RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "0.108.0".into(),
                listen: "l".into(),
                mode: "accounts".into(),
                store: "/srv".into(),
                config_hash: "c".into(),
                tokens: true,
                revokes_subjects: true,
                ..Inventory::default()
            }),
            r#"{"type":"inventory","hostname":"h","version":"0.108.0","listen":"l","tls":false,"mode":"accounts","webdav":false,"store":"/srv","store_size_bytes":0,"config_hash":"c","requires_signed":false,"tokens":true,"revokes_subjects":true}"#,
        );
        pinned(
            &RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "0.109.0".into(),
                listen: "l".into(),
                mode: "accounts".into(),
                store: "/srv".into(),
                config_hash: "c".into(),
                files_put: true,
                ..Inventory::default()
            }),
            r#"{"type":"inventory","hostname":"h","version":"0.109.0","listen":"l","tls":false,"mode":"accounts","webdav":false,"store":"/srv","store_size_bytes":0,"config_hash":"c","requires_signed":false,"files_put":true}"#,
        );
        pinned(
            &RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "0.117.0".into(),
                listen: "l".into(),
                mode: "accounts".into(),
                store: "/srv".into(),
                config_hash: "c".into(),
                files_put: true,
                s3: true,
                ..Inventory::default()
            }),
            r#"{"type":"inventory","hostname":"h","version":"0.117.0","listen":"l","tls":false,"mode":"accounts","webdav":false,"store":"/srv","store_size_bytes":0,"config_hash":"c","requires_signed":false,"files_put":true,"s3":true}"#,
        );
        pinned(
            &RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "0.121.0".into(),
                listen: "l".into(),
                mode: "accounts".into(),
                store: "/srv".into(),
                config_hash: "c".into(),
                min_retention_days: Some(7),
                gc_prefixes: vec![PrefixRetention {
                    prefix: "ci".into(),
                    retention_hours: 72,
                }],
                gc_prefixes_incomplete: true,
                hour_windows: true,
                ..Inventory::default()
            }),
            r#"{"type":"inventory","hostname":"h","version":"0.121.0","listen":"l","tls":false,"mode":"accounts","webdav":false,"store":"/srv","store_size_bytes":0,"config_hash":"c","requires_signed":false,"min_retention_days":7,"gc_prefixes":[{"prefix":"ci","retention_days":3}],"gc_prefixes_incomplete":true,"hour_windows":true}"#,
        );
        pinned(
            &RegistryMsg::Heartbeat(Heartbeat {
                connections: 3,
                max_connections: 1024,
                uploads: 1,
                locks: 2,
                store_free_bytes: 10,
                ..Heartbeat::default()
            }),
            r#"{"type":"heartbeat","connections":3,"max_connections":1024,"uploads":1,"locks":2,"store_free_bytes":10}"#,
        );
        // The host's usage, which an older hub ignores.
        pinned(
            &RegistryMsg::Heartbeat(Heartbeat {
                store_free_bytes: 10,
                mem_available_mib: Some(512),
                usage: Some(crate::Usage {
                    boot_id: "b".into(),
                    boottime_ms: 9,
                    ..crate::Usage::default()
                }),
                ..Heartbeat::default()
            }),
            r#"{"type":"heartbeat","connections":0,"max_connections":0,"uploads":0,"locks":0,"store_free_bytes":10,"mem_available_mib":512,"usage":{"boot_id":"b","boottime_ms":9}}"#,
        );
        // A store it could not read, still 0 free to an older hub.
        let unreadable = Heartbeat {
            store_unreadable: true,
            ..Heartbeat::default()
        };
        assert_eq!(unreadable.store_free(), None);
        pinned(
            &RegistryMsg::Heartbeat(unreadable),
            r#"{"type":"heartbeat","connections":0,"max_connections":0,"uploads":0,"locks":0,"store_free_bytes":0,"store_unreadable":true}"#,
        );
        pinned(
            &RegistryMsg::Inventory(Inventory {
                hostname: "h".into(),
                version: "0.122.0".into(),
                store: "/srv".into(),
                host: Some(crate::Host {
                    cpus: 4,
                    mem_total_mib: Some(1024),
                    nics: Some(vec![crate::Nic {
                        name: "eth0".into(),
                        speed_mbps: Some(1000),
                    }]),
                }),
                store_device: Some("8:1".into()),
                ..Inventory::default()
            }),
            r#"{"type":"inventory","hostname":"h","version":"0.122.0","listen":"","tls":false,"mode":"","webdav":false,"store":"/srv","store_size_bytes":0,"config_hash":"","requires_signed":false,"host":{"cpus":4,"mem_total_mib":1024,"nics":[{"name":"eth0","speed_mbps":1000}]},"store_device":"8:1"}"#,
        );
        pinned(
            &RegistryMsg::Usage(Usage {
                at: 7,
                at_ms: None,
                blobs: 5,
                stored_bytes: 50,
                referenced_bytes: 40,
                tags: 3,
                manifests: 4,
                repos: vec![
                    RepoUsage {
                        name: "r".into(),
                        tags: 3,
                        bytes: 40,
                        manifests: None,
                        blobs: None,
                    },
                    RepoUsage {
                        name: "u".into(),
                        tags: 0,
                        bytes: 0,
                        manifests: Some(1),
                        blobs: Some(0),
                    },
                ],
                repos_truncated: true,
                applied: None,
                flat: vec![],
                flat_unreadable: None,
                flat_more: false,
            }),
            r#"{"type":"usage","at":7,"blobs":5,"stored_bytes":50,"referenced_bytes":40,"tags":3,"manifests":4,"repos":[{"name":"r","tags":3,"bytes":40},{"name":"u","tags":0,"bytes":0,"manifests":1,"blobs":0}],"repos_truncated":true}"#,
        );
        pinned(
            &RegistryMsg::Usage(Usage {
                at: 7,
                applied: Some(3),
                flat: vec![FlatUsage {
                    prefix: "sccache".into(),
                    objects: 2,
                    bytes: 30,
                    cap: 100,
                    evict_to_percent: Some(90),
                    durable: Some(false),
                    config: Some(true),
                }],
                ..Usage::default()
            }),
            r#"{"type":"usage","at":7,"blobs":0,"stored_bytes":0,"referenced_bytes":0,"tags":0,"manifests":0,"applied":3,"flat":[{"prefix":"sccache","objects":2,"bytes":30,"cap":100,"evict_to_percent":90,"durable":false,"config":true}]}"#,
        );
        // 0.121.0 says nothing of who bound a store.
        pinned(
            &RegistryMsg::Usage(Usage {
                at: 7,
                flat: vec![FlatUsage {
                    prefix: "sccache".into(),
                    objects: 2,
                    bytes: 30,
                    cap: 100,
                    ..FlatUsage::default()
                }],
                ..Usage::default()
            }),
            r#"{"type":"usage","at":7,"blobs":0,"stored_bytes":0,"referenced_bytes":0,"tags":0,"manifests":0,"flat":[{"prefix":"sccache","objects":2,"bytes":30,"cap":100}]}"#,
        );
        pinned(
            &RegistryMsg::Report(Report {
                applied: Some(4),
                read_only: true,
                gc: Some(GcPolicy {
                    every_secs: 86_400,
                    retention_days: 30,
                    grace_days: 1,
                }),
                last_gc: None,
                recent_gc: vec![],
                update: Some(UpdateProgress {
                    command: "c".into(),
                    version: "0.89.0".into(),
                    sha256: "s".into(),
                    phase: UpdatePhase::Validating,
                    message: None,
                }),
                refused: vec![],
                flat_refused: vec![],
                deletes: vec![],
            }),
            r#"{"type":"report","applied":4,"read_only":true,"gc":{"every_secs":86400,"retention_days":30,"grace_days":1},"update":{"command":"c","version":"0.89.0","sha256":"s","phase":"validating"}}"#,
        );
        pinned(
            &RegistryMsg::Report(Report {
                deletes: vec![DeleteRun {
                    command: "c".into(),
                    at: 5,
                    kind: DeleteKind::Flat,
                    removed: 2,
                    repositories: 0,
                    bytes_freed: 8,
                }],
                ..Report::default()
            }),
            r#"{"type":"report","read_only":false,"deletes":[{"command":"c","at":5,"kind":"flat","removed":2,"bytes_freed":8}]}"#,
        );
        pinned(
            &RegistryMsg::Report(Report {
                last_gc: Some(GcRun {
                    command: Some("c".into()),
                    at: 8,
                    dry_run: true,
                    tags_dropped: 1,
                    manifests_dropped: 2,
                    blobs_dropped: 3,
                    bytes_freed: 4,
                    uploads_dropped: 5,
                    blobs_leased: 0,
                    error: Some("e".into()),
                }),
                refused: vec!["gc".into()],
                ..Report::default()
            }),
            r#"{"type":"report","read_only":false,"last_gc":{"command":"c","at":8,"dry_run":true,"tags_dropped":1,"manifests_dropped":2,"blobs_dropped":3,"bytes_freed":4,"uploads_dropped":5,"error":"e"},"refused":["gc"]}"#,
        );
        // Recent runs and a count's milliseconds, which older hubs ignore.
        pinned(
            &RegistryMsg::Report(Report {
                recent_gc: vec![GcRun {
                    at: 9,
                    ..GcRun::default()
                }],
                ..Report::default()
            }),
            r#"{"type":"report","read_only":false,"recent_gc":[{"at":9,"dry_run":false,"tags_dropped":0,"manifests_dropped":0,"blobs_dropped":0,"bytes_freed":0,"uploads_dropped":0}]}"#,
        );
        let counted = Usage {
            at: 7,
            at_ms: Some(7_250),
            ..Usage::default()
        };
        assert_eq!(counted.when_ms(), 7_250);
        let mut many = Usage {
            flat: vec![FlatUsage::default(); MAX_NAMES + 1],
            ..Usage::default()
        };
        many.make_display_safe();
        assert!(many.flat_more && !many.flat_complete());
        assert_eq!(many.flat.len(), MAX_NAMES);
        // From an older registry, whether flat stores were left out is unknown.
        let older = Usage::default();
        assert!(!older.flat_complete());
        let counted_all = Usage {
            flat_unreadable: Some(false),
            ..Usage::default()
        };
        assert!(counted_all.flat_complete());
        // The second and the millisecond agree once received.
        let mut skewed = Usage {
            at: 99,
            at_ms: Some(7_250),
            ..Usage::default()
        };
        skewed.make_display_safe();
        assert_eq!((skewed.at, skewed.when_ms()), (7, 7_250));
        assert_eq!(
            Usage {
                at_ms: None,
                ..counted.clone()
            }
            .when_ms(),
            7_000
        );
        pinned(
            &RegistryMsg::Usage(Usage {
                flat_unreadable: Some(true),
                flat_more: true,
                ..counted
            }),
            r#"{"type":"usage","at":7,"at_ms":7250,"blobs":0,"stored_bytes":0,"referenced_bytes":0,"tags":0,"manifests":0,"flat_unreadable":true,"flat_more":true}"#,
        );
        pinned(
            &RegistryMsg::Ack(CommandAck {
                id: "c".into(),
                outcome: Outcome::Done,
            }),
            r#"{"type":"ack","id":"c","outcome":{"state":"done"}}"#,
        );
        pinned(
            &HubRegistryMsg::Desired(DesiredState {
                generation: 2,
                read_only: Some(false),
                gc: None,
                token_keys: None,
                prefix_retention: None,
                revoked_subjects: None,
                flat: None,
            }),
            r#"{"type":"desired","generation":2,"read_only":false}"#,
        );
        pinned(
            &HubRegistryMsg::Desired(DesiredState {
                generation: 4,
                flat: Some(vec![
                    FlatSetting {
                        prefix: "sccache".into(),
                        cap: 50,
                        evict_to_percent: Some(80),
                        durable: Some(true),
                    },
                    FlatSetting {
                        prefix: "cc".into(),
                        cap: 9,
                        evict_to_percent: None,
                        durable: None,
                    },
                ]),
                ..DesiredState::default()
            }),
            r#"{"type":"desired","generation":4,"flat":[{"prefix":"sccache","cap":50,"evict_to_percent":80,"durable":true},{"prefix":"cc","cap":9}]}"#,
        );
        pinned(
            &RegistryMsg::Report(Report {
                refused: vec!["flat".into()],
                flat_refused: vec!["sccache".into()],
                ..Report::default()
            }),
            r#"{"type":"report","read_only":false,"refused":["flat"],"flat_refused":["sccache"]}"#,
        );
        pinned(
            &HubRegistryMsg::Desired(DesiredState {
                generation: 3,
                read_only: None,
                gc: None,
                token_keys: Some(vec![crate::token::TokenKey {
                    kid: "k".into(),
                    public_key: "p".into(),
                }]),
                prefix_retention: Some(vec![PrefixRetention {
                    prefix: "team/a".into(),
                    retention_hours: 90 * 24,
                }]),
                revoked_subjects: Some(vec!["node:n".into()]),
                flat: None,
            }),
            r#"{"type":"desired","generation":3,"token_keys":[{"kid":"k","public_key":"p"}],"prefix_retention":[{"prefix":"team/a","retention_days":90}],"revoked_subjects":["node:n"]}"#,
        );
        pinned(
            &HubRegistryMsg::Command(Command {
                id: "c".into(),
                expires_at: 9,
                op: Operation::Gc {
                    retention_days: 30,
                    grace_days: 1,
                    dry_run: true,
                },
            }),
            r#"{"type":"command","id":"c","expires_at":9,"op":{"kind":"gc","retention_days":30,"grace_days":1,"dry_run":true}}"#,
        );
        pinned(
            &HubRegistryMsg::Command(Command {
                id: "c".into(),
                expires_at: 9,
                op: Operation::Update {
                    version: "0.89.0".into(),
                    sha256: "s".into(),
                    size: 6,
                    signature: Some("g".into()),
                },
            }),
            r#"{"type":"command","id":"c","expires_at":9,"op":{"kind":"update","version":"0.89.0","sha256":"s","size":6,"signature":"g"}}"#,
        );
        pinned(
            &HubRegistryMsg::Command(Command {
                id: "c".into(),
                expires_at: 9,
                op: Operation::DeleteRepository { name: "a/b".into() },
            }),
            r#"{"type":"command","id":"c","expires_at":9,"op":{"kind":"delete_repository","name":"a/b"}}"#,
        );
        pinned(
            &HubRegistryMsg::Command(Command {
                id: "c".into(),
                expires_at: 9,
                op: Operation::DeleteRepositories {
                    names: vec!["a/b".into(), "a/c".into()],
                },
            }),
            r#"{"type":"command","id":"c","expires_at":9,"op":{"kind":"delete_repositories","names":["a/b","a/c"]}}"#,
        );
        pinned(
            &HubRegistryMsg::Command(Command {
                id: "c".into(),
                expires_at: 9,
                op: Operation::DeleteFlat {
                    prefix: "sccache".into(),
                },
            }),
            r#"{"type":"command","id":"c","expires_at":9,"op":{"kind":"delete_flat","prefix":"sccache"}}"#,
        );
        pinned(
            &HubRegistryMsg::Recorded(CommandAck {
                id: "c".into(),
                outcome: Outcome::Failed {
                    message: "m".into(),
                },
            }),
            r#"{"type":"recorded","id":"c","outcome":{"state":"failed","message":"m"}}"#,
        );
        pinned(
            &HubRegistryMsg::Forgotten(CommandAck {
                id: "c".into(),
                outcome: Outcome::Done,
            }),
            r#"{"type":"forgotten","id":"c","outcome":{"state":"done"}}"#,
        );
        pinned(
            &HubRegistryMsg::Refused {
                code: RefusalCode::Revoked,
                reason: "r".into(),
            },
            r#"{"type":"refused","code":"revoked","reason":"r"}"#,
        );
        pinned(
            &EnrollResponse {
                registry_id: "r".into(),
            },
            r#"{"registry_id":"r"}"#,
        );
    }

    /// Both enums parse the hub's refusal identically.
    #[test]
    fn a_refusal_reads_as_the_nodes() {
        let node = crate::HubMsg::Refused {
            code: RefusalCode::Superseded,
            reason: "r".into(),
        };
        let wire = serde_json::to_string(&node).unwrap();
        assert_eq!(
            serde_json::from_str::<HubRegistryMsg>(&wire).unwrap(),
            HubRegistryMsg::Refused {
                code: RefusalCode::Superseded,
                reason: "r".into(),
            }
        );
    }

    #[test]
    fn a_registry_release_signs_apart_from_a_vk_one() {
        let sha = [7; SHA256_LEN];
        let release = release_message(&sha, "0.89.0");
        assert!(release.starts_with(b"vk-fleet registry-release v1\0"));
        assert_ne!(release, crate::release_message(&sha, "0.89.0"));
        assert_ne!(release, release_message(&sha, "0.89.1"));
        assert_ne!(release, release_message(&[8; SHA256_LEN], "0.89.0"));
    }

    #[test]
    fn an_inventory_is_made_fit_to_show() {
        let mut i = Inventory {
            hostname: "h\u{1b}[2J".into(),
            version: "1\u{202e}".into(),
            sha256: Some("S".into()),
            listen: "l\n".into(),
            mode: "m\r".into(),
            store: "/s\u{200b}".into(),
            config_hash: "c\t".into(),
            upstreams: vec!["u\u{7}".into(); MAX_NAMES + 1],
            allow: vec!["gc\u{0}".into()],
            ..Inventory::default()
        };
        i.make_display_safe();
        let want = Inventory {
            hostname: "h[2J".into(),
            version: "1".into(),
            sha256: None,
            listen: "l".into(),
            mode: "m".into(),
            store: "/s".into(),
            config_hash: "c".into(),
            upstreams: vec!["u".into(); MAX_NAMES],
            allow: vec!["gc".into()],
            ..Inventory::default()
        };
        assert_eq!(i, want);

        let mut i = Inventory {
            sha256: Some(sha()),
            ..Inventory::default()
        };
        i.make_display_safe();
        assert_eq!(i.sha256, Some(sha()));
    }

    #[test]
    fn usage_is_made_fit_to_show() {
        let repo = RepoUsage {
            name: "r\u{1b}".into(),
            tags: 1,
            bytes: 2,
            ..RepoUsage::default()
        };
        let flat = FlatUsage {
            prefix: "f\u{1b}".into(),
            ..FlatUsage::default()
        };
        let mut u = Usage {
            repos: vec![repo; MAX_REPOS + 1],
            flat: vec![flat; MAX_NAMES + 1],
            ..Usage::default()
        };
        u.make_display_safe();
        assert!(u.repos_truncated);
        assert_eq!(u.repos.len(), MAX_REPOS);
        assert!(u.repos.iter().all(|r| r.name == "r…"));
        assert_eq!(u.flat.len(), MAX_NAMES);
        assert!(u.flat.iter().all(|f| f.prefix == "f…"));
    }

    /// A name cut for display is never taken for the shorter name it starts with; a valid
    /// one is kept whole, however long.
    #[test]
    fn a_shown_name_is_the_reported_one_or_none() {
        let long = format!("{}/x", "a".repeat(crate::MAX_DISPLAY + 10));
        let too_long = vec!["a".repeat(250); 17].join("/");
        let mut u = Usage {
            repos: [
                long.as_str(),
                &too_long,
                "a/b\u{200b}c",
                "a/tags",
                "ok/repo",
            ]
            .map(|name| RepoUsage {
                name: name.into(),
                ..RepoUsage::default()
            })
            .into(),
            flat: ["sccache", "Upper"]
                .map(|prefix| FlatUsage {
                    prefix: prefix.into(),
                    ..FlatUsage::default()
                })
                .into(),
            ..Usage::default()
        };
        u.make_display_safe();
        let names: Vec<&str> = u.repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names[0], long, "a valid name is cut");
        assert!(names[1].ends_with('…') && !valid_repository(names[1]));
        assert_eq!(names[2], "a/bc…");
        assert_eq!(names[3], "a/tags", "an unchanged name is not marked");
        assert!(!valid_repository(names[3]));
        assert_eq!(names[4], "ok/repo");
        assert_eq!(u.flat[0].prefix, "sccache");
        assert_eq!(u.flat[1].prefix, "Upper");
    }

    /// A batch of the longest names fits a session message, at most what it may hold.
    #[test]
    fn a_delete_batch_fits_a_message() {
        let name = "a".repeat(MAX_REPOSITORY_LEN);
        let most = MAX_DELETE_BYTES / MAX_REPOSITORY_LEN;
        assert!(delete_batch_fits(&vec![name.clone(); most]));
        assert!(!delete_batch_fits(&vec![name.clone(); most + 1]));
        assert!(!delete_batch_fits(&vec!["a".into(); MAX_DELETE_NAMES + 1]));
        assert!(!delete_batch_fits(&[]));
        let command = HubRegistryMsg::Command(Command {
            id: "c".repeat(64),
            expires_at: u64::MAX,
            op: Operation::DeleteRepositories {
                names: vec![name; most],
            },
        });
        assert!(serde_json::to_vec(&command).unwrap().len() < crate::MAX_MESSAGE);
    }

    /// A repository is empty only when reported so: counts an older registry left out are
    /// unknown, not zero.
    #[test]
    fn a_repository_is_empty_only_when_reported_so() {
        let older: RepoUsage = serde_json::from_str(r#"{"name":"r","tags":0,"bytes":0}"#).unwrap();
        assert!(!older.is_empty());
        let empty = RepoUsage {
            manifests: Some(0),
            blobs: Some(0),
            ..older.clone()
        };
        assert!(empty.is_empty());
        assert!(
            !RepoUsage {
                blobs: Some(1),
                ..empty
            }
            .is_empty()
        );
    }

    #[test]
    fn a_repository_name_is_what_a_registry_stores() {
        assert!(valid_repository("a/b.c/d_e-f"));
        for bad in [
            "",
            "a//b",
            "/a",
            "a/",
            ".",
            "a/..",
            "a/tags",
            "blobs",
            "a/manifests/b",
            "a b",
        ] {
            assert!(!valid_repository(bad), "{bad:?}");
        }
        let deep = |n: usize| vec!["a"; n].join("/");
        assert!(valid_repository(&deep(MAX_REPOSITORY_COMPONENTS)));
        assert!(!valid_repository(&deep(MAX_REPOSITORY_COMPONENTS + 1)));
        assert!(valid_repository(&"a".repeat(MAX_REPOSITORY_LEN)));
        assert!(!valid_repository(&"a".repeat(MAX_REPOSITORY_LEN + 1)));
    }

    #[test]
    fn a_report_is_made_fit_to_show() {
        let update = |command: &str, sha256: String| UpdateProgress {
            command: command.into(),
            version: "1\n".into(),
            sha256,
            phase: UpdatePhase::Failed,
            message: Some("m\u{202e}".into()),
        };
        let mut r = Report {
            last_gc: Some(GcRun {
                command: Some(ID.into()),
                error: Some("e\u{1b}".into()),
                ..GcRun::default()
            }),
            update: Some(update(ID, sha())),
            refused: vec!["f\n".into(); MAX_NAMES + 1],
            deletes: (0..=MAX_DELETES as u64)
                .map(|at| DeleteRun {
                    command: ID.into(),
                    at,
                    ..DeleteRun::default()
                })
                .chain([DeleteRun {
                    command: "c".into(),
                    ..DeleteRun::default()
                }])
                .collect(),
            ..Report::default()
        };
        r.make_display_safe();
        assert_eq!(r.deletes.len(), MAX_DELETES);
        assert_eq!(r.deletes[0].at, 1, "the oldest goes");
        assert!(r.deletes.iter().all(|d| d.command == ID));
        let gc = r.last_gc.as_ref().unwrap();
        assert_eq!(gc.command.as_deref(), Some(ID));
        assert_eq!(gc.error.as_deref(), Some("e"));
        let u = r.update.as_ref().unwrap();
        assert_eq!((u.version.as_str(), u.message.as_deref()), ("1", Some("m")));
        assert_eq!(r.refused, vec!["f".to_string(); MAX_NAMES]);

        let run = |at| GcRun {
            at,
            command: Some("c".into()),
            error: Some("e\n".into()),
            ..GcRun::default()
        };
        let mut r = Report {
            recent_gc: (0..MAX_RECENT_GC as u64 + 2).map(run).collect(),
            ..Report::default()
        };
        r.make_display_safe();
        assert_eq!(r.recent_gc.len(), MAX_RECENT_GC);
        assert_eq!(r.recent_gc[0].at, 2);
        assert!(
            r.recent_gc
                .iter()
                .all(|g| g.command.is_none() && g.error.as_deref() == Some("e"))
        );

        for bad in [update("c", sha()), update(ID, "s".into())] {
            let mut r = Report {
                last_gc: Some(GcRun {
                    command: Some("c".into()),
                    ..GcRun::default()
                }),
                update: Some(bad),
                ..Report::default()
            };
            r.make_display_safe();
            assert_eq!(r.last_gc.unwrap().command, None);
            assert_eq!(r.update, None);
        }
    }

    #[test]
    fn a_command_names_what_allows_it() {
        let update = Operation::Update {
            version: "1.0.0".into(),
            sha256: "s".into(),
            size: 1,
            signature: None,
        };
        assert_eq!(update.allowed_by(), ALLOW_UPDATE);
        let gc = Operation::Gc {
            retention_days: 1,
            grace_days: 1,
            dry_run: false,
        };
        assert_eq!(gc.allowed_by(), ALLOW_GC);
        let flat = Operation::DeleteFlat { prefix: "p".into() };
        assert_eq!(flat.allowed_by(), ALLOW_DELETE);
        assert_eq!(flat.delete_kind(), Some(DeleteKind::Flat));
        let repo = Operation::DeleteRepository { name: "r".into() };
        assert_eq!(repo.allowed_by(), ALLOW_DELETE);
        assert_eq!(repo.delete_kind(), Some(DeleteKind::Repository));
        let repos = Operation::DeleteRepositories {
            names: vec!["r".into()],
        };
        assert_eq!(repos.allowed_by(), ALLOW_DELETE);
        assert_eq!(repos.delete_kind(), Some(DeleteKind::Repository));
        assert_eq!(gc.delete_kind(), None);
    }
}
