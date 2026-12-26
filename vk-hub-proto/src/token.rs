//! Registry tokens: what the hub signs for a registry to check, without asking the hub.
//!
//! A token is `vkt_<claims>.<signature>`: the claims as JSON, then an ed25519 signature over
//! [`signed_message`] of the claims part, both base64url without padding. The claims say who
//! the token is for (`sub`), which registry may accept it (`aud`, the registry's ID), until
//! when (`exp`), and what it grants: path prefixes, each with read, write and lock rights
//! ([`Grant`]). This module holds the formats; signing and checking are `vk-peer`'s.
//!
//! A placed job's token may also carry the job's identity ([`CiClaims`]) and publication grants
//! ([`DirGrant`]). Older registries refuse unknown fields, so both require a registry
//! advertising [`Inventory::job_claims`](crate::registry::Inventory::job_claims).
//!
//! A grant's prefix covers every kind of reference beneath it alike:
//! - repositories `<prefix>` and `<prefix>/…`;
//! - plain files under `/files/<prefix>/…` and `/s3/<prefix>/…`, which the registry stores as
//!   the repositories `files/<prefix>/…`;
//! - lock and failure-memo names `<prefix>:<key>`, or `<prefix>/…:<key>`.

use serde::{Deserialize, Serialize};

use crate::{SHA256_LEN, is_false, valid_id};

/// What every token starts with.
pub const TOKEN_PREFIX: &str = "vkt_";

/// The domain the signature is made in, so it is never valid as any other signed message.
pub const SIGNATURE_LABEL: &[u8] = b"vk-fleet registry-token v1\0";

/// The longest token a registry reads, so a header cannot make it parse megabytes. The
/// largest well-formed claims without directory grants, [`MAX_GRANTS`] grants of
/// [`MAX_PREFIX_LEN`]-byte prefixes with every right and the longest job claims, take under
/// 30 KiB once encoded, so they always fit. Directory grants and share claims can take
/// claims past it: [`Claims::fits`] counts their serialized bytes.
pub const MAX_TOKEN_LEN: usize = 32 * 1024;

/// The most [`Grant`]s a token carries.
pub const MAX_GRANTS: usize = 64;

/// The most [`DirGrant`]s a token carries, beside its [`Grant`]s.
pub const MAX_DIR_GRANTS: usize = 128;

/// The longest a [`DirGrant::dir`], a ref or a job name may be.
pub const MAX_DIR_LEN: usize = 255;

/// The longest a grant's prefix may be, as a repository name may.
pub const MAX_PREFIX_LEN: usize = 255;

/// Maximum components in a grant prefix, matching the registry's repository-name limit.
pub const MAX_PREFIX_COMPONENTS: usize = 16;

/// Registry layout directories, forbidden as repository-name components.
pub const RESERVED_COMPONENTS: [&str; 3] = ["tags", "manifests", "blobs"];

/// How far a registry's clock may be ahead of the hub's when it checks `exp`.
pub const SKEW_SECS: u64 = 60;

/// The longest a token may live, `exp - iat`.
pub const MAX_TTL_SECS: u64 = 7 * 24 * 3600;

/// The longest `sub` or `pipeline` may be.
pub const MAX_LABEL_LEN: usize = 128;

/// Where plain files (`/files/`, `/s3/`) are stored as repositories.
pub const FILES_REPO: &str = "files";

/// Where a registry records the images that pipelines share and receive, as repositories. Only
/// the registry writes there.
pub const HELD_REPO: &str = "held";

/// The first path component of a job's aliases on its guest registry proxy: `job/<alias>`
/// stands for the prefix the alias names ([`crate::dispatch::Area`]). No namespace's path
/// may start with it, so an alias never hides a real repository.
pub const ALIAS_ROOT: &str = "job";

/// A token's claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    /// The signing key's ID ([`key_id`] of its public key).
    pub kid: String,
    /// The registry's ID: another registry refuses the token.
    pub aud: String,
    /// Who the token is for: `job:<hub job id>` for a placed job, [`node_subject`] for a
    /// node's own.
    pub sub: String,
    /// The token's own ID, for the audit log and revocation.
    pub jti: String,
    /// The pipeline the token's job belongs to, `<gitlab>/<pipeline id>`: a lock request's
    /// pipeline must be this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline: Option<String>,
    pub iat: u64,
    pub exp: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
    /// A placed job's identity. Omitted for other tokens and for registries without support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<CiClaims>,
    /// Publication grants require `ci` with a commit. Older registries and nodes parse
    /// [`Claims::grants`] strictly, so these grants have a separate field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<DirGrant>,
    /// The branches the hub's share rules let the job share files with. It requires `ci` with a
    /// commit of a confirmed branch, and a registry that advertises
    /// [`crate::registry::Inventory::shares`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Shares>,
    /// The image prefix of the job's pipeline in the target registry. No other pipeline has the
    /// same prefix, and the job can read and write there. It requires `ci`, and a registry that
    /// advertises [`crate::registry::Inventory::shares_images`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images: Option<String>,
}

/// The start of the token of a share with the pipeline that a push starts, when the share contains
/// images.
pub const IMAGES_SHARE_PREFIX: &str = "vksi_";

/// The start of the token of a share with child pipelines: without images, and with images.
pub const CHILD_SHARE_PREFIX: &str = "vksc_";
pub const CHILD_IMAGES_SHARE_PREFIX: &str = "vksci_";

/// Whether the share of `token` is for child pipelines.
pub fn shared_with_children(token: &str) -> bool {
    token.starts_with(CHILD_SHARE_PREFIX) || token.starts_with(CHILD_IMAGES_SHARE_PREFIX)
}

/// Whether the share of `token` contains images.
pub fn shares_images(token: &str) -> bool {
    token.starts_with(IMAGES_SHARE_PREFIX) || token.starts_with(CHILD_IMAGES_SHARE_PREFIX)
}

/// The most branches a token's [`Shares`] can list.
pub const MAX_SHARE_REFS: usize = 8;

/// The branches a job may share files and images with, by the hub's share rules. Only the
/// pipeline started by pushing the job's commit to the chosen branch can receive the share.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shares {
    pub to: Vec<String>,
    /// The branches of `to` that can receive the share even if only one of the two branches is
    /// protected. For the others, both must be protected, or neither. Only sent to a registry that
    /// advertises [`crate::registry::Inventory::shares_any_protection`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_protection: Vec<String>,
}

impl Shares {
    /// Between 1 and [`MAX_SHARE_REFS`] branches, each nonempty, at most [`MAX_DIR_LEN`] bytes
    /// and free of control characters. `any_protection` lists some of them, each once at most.
    pub fn well_formed(&self) -> bool {
        (1..=MAX_SHARE_REFS).contains(&self.to.len())
            && (self.to.iter()).all(|s| {
                !s.is_empty() && s.len() <= MAX_DIR_LEN && !s.chars().any(char::is_control)
            })
            && (self.any_protection.iter().enumerate())
                .all(|(i, s)| self.to.contains(s) && !self.any_protection[..i].contains(s))
    }
}

/// Whether `text` matches `glob`: `**` matches anything, `*` anything but `/`, every other
/// byte itself. It runs in time proportional to their lengths' product, whatever the glob:
/// the text is a submitter's claim, matched while jobs are placed or a request is served.
pub fn glob_match(glob: &str, text: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Tok {
        Any,
        Seg,
        Byte(u8),
    }
    let g = glob.as_bytes();
    let mut toks = Vec::with_capacity(g.len());
    let mut i = 0;
    while let Some(&b) = g.get(i) {
        if b == b'*' && g.get(i + 1) == Some(&b'*') {
            toks.push(Tok::Any);
            i += 2;
        } else {
            toks.push(if b == b'*' { Tok::Seg } else { Tok::Byte(b) });
            i += 1;
        }
    }
    let t = text.as_bytes();
    // `at[j]`: whether the tokens so far match `t[..j]`.
    let mut at = vec![false; t.len() + 1];
    at[0] = true;
    for tok in toks {
        let mut next = vec![false; t.len() + 1];
        match tok {
            Tok::Any => {
                let mut reached = false;
                for j in 0..=t.len() {
                    reached |= at[j];
                    next[j] = reached;
                }
            }
            Tok::Seg => {
                let mut reached = false;
                for j in 0..=t.len() {
                    reached |= at[j];
                    next[j] = reached;
                    if t.get(j) == Some(&b'/') {
                        reached = false;
                    }
                }
            }
            Tok::Byte(b) => {
                for j in 0..t.len() {
                    next[j + 1] = at[j] && t[j] == b;
                }
            }
        }
        at = next;
    }
    at[t.len()]
}

/// Job identity from the relay's structured payload and the hub's enrollment record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CiClaims {
    /// The GitLab instance's enrollment ID on the hub ([`valid_id`]).
    pub gitlab: String,
    pub project_id: u64,
    /// The ref's kind, only when the relay confirmed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_type: Option<crate::job::RefType>,
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// The job's commit as a full lowercase hex hash; absent when the job names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    /// The commit before the push, likewise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha: Option<String>,
    /// Whether the ref is protected; absent counts as unprotected.
    #[serde(default, skip_serializing_if = "is_false")]
    pub protected: bool,
    /// GitLab's pipeline ID.
    pub pipeline: u64,
    /// What started the pipeline (`push`, `parent_pipeline`, …), from
    /// [`CiJob`](crate::job::CiJob)'s `pipeline_source`. Absent if the relay reported no valid
    /// source or the registry does not advertise
    /// [`pipeline_sources`](crate::registry::Inventory::pipeline_sources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub job_id: u64,
    pub job_name: String,
}

/// A directory, or a single entry, a token may write in a publication root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirGrant {
    /// `<root>:<path>`: a root's name, a repository name component, then `/`-separated
    /// entry names. A whole `*` matches one path component. A trailing `/` includes
    /// descendants. Other paths grant the named entry only. The registry also checks the
    /// root and top directory ([`DirGrant::publishable`]).
    pub dir: String,
    /// Number of leading path components through the ref placeholder's expansion.
    /// The job's ref owns that entry. Literal paths have `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owned: Option<u8>,
    /// `None`, except in a grant from a hub before 0.143. Only a child pipeline could use a grant
    /// with `via`, through a delegation. Shares replace delegations, so this grant gives no access
    /// ([`DirGrant::publishable`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<Via>,
    /// Allowed sources for entries written under this grant. Empty accepts any source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust: Vec<Trust>,
}

/// The values of [`DirGrant::via`]. Hubs before 0.143 could sign them: decode them, so that a job
/// running during the upgrade keeps its other rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// A delegation from a parent pipeline.
    Delegation,
}

/// Sources allowed by [`DirGrant::trust`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// An export sealed by a protected pipeline.
    Protected,
    /// Files the publishing pipeline received from a share.
    Promoted,
}

impl DirGrant {
    /// Whether [`DirGrant::dir`] is `<root>:<path>` as described there, at most
    /// [`MAX_DIR_LEN`] bytes, every name printable, none `.` or `..`; `owned` names an entry
    /// of the path other than `*`; and `trust` holds strictly increasing values. Token
    /// verification skips [`DirGrant::publishable`] so older tokens still verify.
    pub fn well_formed(&self) -> bool {
        let Some((root, path)) = self.dir.split_once(':') else {
            return false;
        };
        let names: Vec<&str> = path.strip_suffix('/').unwrap_or(path).split('/').collect();
        let owned = self.owned.is_none_or(|n| {
            usize::from(n)
                .checked_sub(1)
                .and_then(|last| names.get(last))
                .is_some_and(|name| *name != "*")
        });
        self.dir.len() <= MAX_DIR_LEN
            && valid_component(root)
            && names.iter().all(|n| valid_entry_name(n))
            && owned
            && self.trust.windows(2).all(|w| w[0] < w[1])
    }

    /// A [`DirGrant::well_formed`] grant with a [`valid_root_name`] and either `*` or a
    /// [`valid_top_name`] as its first path component, without [`DirGrant::via`]. The hub issues
    /// only these grants. The registry and the node ignore the others.
    pub fn publishable(&self) -> bool {
        let Some((root, path)) = self.dir.split_once(':') else {
            return false;
        };
        let top = path.split('/').next().unwrap_or_default();
        self.via.is_none()
            && self.well_formed()
            && valid_root_name(root)
            && (top == "*" || valid_top_name(top))
    }

    /// The entry [`DirGrant::owned`] names, as `<root>:<path>`.
    pub fn owned_entry(&self) -> Option<&str> {
        let n = usize::from(self.owned?);
        let colon = self.dir.find(':')?;
        let path = &self.dir[colon + 1..];
        let end = match path.match_indices('/').nth(n - 1) {
            Some((at, _)) => colon + 1 + at,
            None => self.dir.len(),
        };
        Some(&self.dir[..end])
    }
}

/// The first component of a [`DirGrant`] path names the top directory. The registry
/// stores it as a single repository name component ([`valid_repository`]).
///
/// [`valid_repository`]: crate::registry::valid_repository
pub fn valid_top_name(name: &str) -> bool {
    !name.contains('/') && crate::registry::valid_repository(name)
}

/// Prefixes reserved for batch sources and paths outside publication roots
/// (`space:<path>`, `export:<id>/<path>`). Grants naming these roots still decode
/// but give no access because the registry rejects the roots.
pub const RESERVED_ROOTS: [&str; 3] = ["file", "space", "export"];

/// Whether `name` may name a publication root: a repository name component
/// ([`valid_component`]) that is not one of a repository's own directories (`tags`,
/// `manifests`, `blobs`), which gc never descends into.
pub fn valid_root_name(name: &str) -> bool {
    valid_component(name) && !crate::registry::REPOSITORY_LAYOUT.contains(&name)
}

/// The repository for `<root>:<top>` if both components and the full name are valid.
pub fn publication_repository(root: &str, top: &str) -> Option<String> {
    let name = format!("publish/{root}/{top}");
    (valid_root_name(root) && valid_top_name(top) && crate::registry::valid_repository(&name))
        .then_some(name)
}

/// Whether `name` may be a [`DirGrant`] path's entry name: `*`, or printable without `*`,
/// `/` or `\`, and not `.` or `..`.
pub fn valid_entry_name(name: &str) -> bool {
    name == "*"
        || (!name.is_empty()
            && name != "."
            && name != ".."
            && !name
                .chars()
                .any(|c| c.is_control() || matches!(c, '*' | '/' | '\\')))
}

impl CiClaims {
    /// Whether the claims identify a job: an instance ID; positive project, pipeline and job
    /// IDs; a ref and a job name of printable characters, up to [`MAX_DIR_LEN`] bytes; each
    /// commit named as a full hash ([`full_commit`]); and any source in GitLab's format
    /// ([`valid_pipeline_source`](crate::job::valid_pipeline_source)).
    pub fn well_formed(&self) -> bool {
        let text =
            |s: &str| !s.is_empty() && s.len() <= MAX_DIR_LEN && !s.chars().any(char::is_control);
        valid_id(&self.gitlab)
            && self.project_id > 0
            && self.pipeline > 0
            && self.job_id > 0
            && text(&self.git_ref)
            && text(&self.job_name)
            && self.sha.as_deref().is_none_or(full_commit)
            && self.before_sha.as_deref().is_none_or(full_commit)
            && (self.source.as_deref()).is_none_or(crate::job::valid_pipeline_source)
    }
}

/// Whether `s` is a full commit hash in lowercase hex: SHA-1's 40 digits or SHA-256's 64.
pub fn full_commit(s: &str) -> bool {
    (s.len() == 40 || s.len() == 2 * SHA256_LEN)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A [`full_commit`] other than GitLab's all-zero sentinel for a missing commit,
/// such as the previous commit of a pipeline started without a push.
pub fn real_commit(s: &str) -> bool {
    full_commit(s) && s.bytes().any(|b| b != b'0')
}

/// The `sub` of node `id`'s own tokens, which removing the node revokes.
pub fn node_subject(id: &str) -> String {
    format!("node:{id}")
}

/// What a token may do under a prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub prefix: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub read: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub write: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub lock: bool,
}

/// What a request needs of a repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepoRight {
    Read,
    Write,
}

/// A token-signing public key, as the hub sends it to its registries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenKey {
    /// [`key_id`] of `public_key`.
    pub kid: String,
    /// The raw ed25519 public key, standard base64.
    pub public_key: String,
}

impl Grant {
    /// Whether this grant gives `right` on the repository `name`, a plain file's repository
    /// (`files/<prefix>/…`) included. A name outside the repository grammar gets nothing.
    pub fn allows_repo(&self, name: &str, right: RepoRight) -> bool {
        let has = match right {
            RepoRight::Read => self.read,
            RepoRight::Write => self.write,
        };
        if !has || !valid_path(name) {
            return false;
        }
        under(&self.prefix, name)
            || name
                .strip_prefix(FILES_REPO)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|rest| under(&self.prefix, rest))
    }

    /// Whether this grant lets its holder use the lock or failure memo `name`:
    /// `<prefix>:<key>`, or a name under a sub-path of the prefix. A path outside the
    /// repository grammar gets nothing.
    pub fn allows_lock(&self, name: &str) -> bool {
        self.lock
            && name.split_once(':').is_some_and(|(path, key)| {
                !key.is_empty() && valid_path(path) && under(&self.prefix, path)
            })
    }

    /// Rights as a short string, `r`, `w` and `l` in that order: `VK_REGISTRY_NAMESPACES`'s.
    pub fn rights(&self) -> String {
        [(self.read, 'r'), (self.write, 'w'), (self.lock, 'l')]
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, c)| *c)
            .collect()
    }
}

/// Whether `path` is `prefix` or beneath it, cut at a component: `p/1` covers `p/1` and
/// `p/1/x`, never `p/10`. It does not check either against the repository grammar; the
/// `allows_*` methods do, before calling it.
pub fn under(prefix: &str, path: &str) -> bool {
    !prefix.is_empty()
        && path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether `prefix` may be a grant's: a repository name's grammar, lowercase components of
/// `[a-z0-9]+` joined by `.`, `_`, `__` or `-` runs, separated by `/`, and not under
/// [`FILES_REPO`], which grants reach through their own prefix, nor [`HELD_REPO`].
pub fn valid_prefix(prefix: &str) -> bool {
    prefix.len() <= MAX_PREFIX_LEN
        && valid_path(prefix)
        && !under(FILES_REPO, prefix)
        && !under(HELD_REPO, prefix)
}

/// A [`valid_prefix`] with at most [`MAX_PREFIX_COMPONENTS`] components and none of
/// [`RESERVED_COMPONENTS`], suitable for repositories on the registry.
/// The hub enforces this when minting and storing prefixes. Registry and node readers
/// retain the broader grammar, including lock paths, for older tokens and configs.
pub fn servable_prefix(prefix: &str) -> bool {
    valid_prefix(prefix)
        && prefix.split('/').count() <= MAX_PREFIX_COMPONENTS
        && !prefix.split('/').any(|c| RESERVED_COMPONENTS.contains(&c))
}

/// Whether `path` is in the repository grammar: `/`-separated [`valid_component`]s.
fn valid_path(path: &str) -> bool {
    path.split('/').all(valid_component)
}

/// Whether `c` is a repository name component, OCI's `[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*`.
pub fn valid_component(c: &str) -> bool {
    let alnum = |x: &u8| x.is_ascii_lowercase() || x.is_ascii_digit();
    let mut rest = c.as_bytes();
    loop {
        let run = rest.iter().take_while(|x| alnum(x)).count();
        if run == 0 {
            return false;
        }
        rest = rest.get(run..).unwrap_or_default();
        let sep = match rest {
            [] => return true,
            [b'_', b'_', ..] => 2,
            [b'.' | b'_', ..] => 1,
            [b'-', ..] => rest.iter().take_while(|&&x| x == b'-').count(),
            _ => return false,
        };
        rest = rest.get(sep..).unwrap_or_default();
    }
}

/// Whether `s` may be a `sub` or `pipeline`: printable ASCII without spaces, at most
/// [`MAX_LABEL_LEN`] bytes.
fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LABEL_LEN && s.bytes().all(|b| b.is_ascii_graphic())
}

impl Claims {
    /// Whether any grant gives `right` on the repository `name`.
    pub fn allows_repo(&self, name: &str, right: RepoRight) -> bool {
        self.grants.iter().any(|g| g.allows_repo(name, right))
    }

    /// Whether any grant covers the lock or memo `name`.
    pub fn allows_lock(&self, name: &str) -> bool {
        self.grants.iter().any(|g| g.allows_lock(name))
    }

    /// Whether the claims are well formed: IDs, bounded labels, bounded lists of valid
    /// prefixes and directory grants, directory grants only beside job claims naming a commit,
    /// share claims only beside job claims naming a commit of a confirmed branch,
    /// an images prefix only beside job claims,
    /// and an `exp` after `iat` by at most [`MAX_TTL_SECS`]. Says nothing of the signature,
    /// the time or the encoded size ([`Claims::fits`]).
    pub fn well_formed(&self) -> bool {
        valid_id(&self.aud)
            && valid_id(&self.kid)
            && valid_id(&self.jti)
            && valid_label(&self.sub)
            && self.pipeline.as_deref().is_none_or(valid_label)
            && self
                .exp
                .checked_sub(self.iat)
                .is_some_and(|ttl| ttl > 0 && ttl <= MAX_TTL_SECS)
            && self.grants.len() <= MAX_GRANTS
            && self.grants.iter().all(|g| valid_prefix(&g.prefix))
            && self.dirs.len() <= MAX_DIR_GRANTS
            && self.dirs.iter().all(DirGrant::well_formed)
            && self.ci.as_ref().is_none_or(CiClaims::well_formed)
            && (self.dirs.is_empty() || self.ci.as_ref().is_some_and(|c| c.sha.is_some()))
            && self.share.as_ref().is_none_or(|s| {
                s.well_formed()
                    && self.ci.as_ref().is_some_and(|c| {
                        c.sha.is_some() && c.ref_type == Some(crate::job::RefType::Branch)
                    })
            })
            && (self.images.as_ref()).is_none_or(|prefix| self.ci.is_some() && valid_prefix(prefix))
    }

    /// Whether a token for the claims stays within [`MAX_TOKEN_LEN`], counting the claims as
    /// serialized, escapes included.
    pub fn fits(&self) -> bool {
        let json = serde_json::to_vec(self).map_or(usize::MAX, |v| v.len());
        // Base64url without padding: 4 characters per 3 bytes, rounded up; a 64-byte signature.
        let encoded = |n: usize| n.saturating_mul(4).div_ceil(3);
        TOKEN_PREFIX
            .len()
            .saturating_add(encoded(json))
            .saturating_add(1)
            .saturating_add(encoded(64))
            <= MAX_TOKEN_LEN
    }

    /// Whether the claims are still valid at `now`, allowing [`SKEW_SECS`].
    pub fn live_at(&self, now: u64) -> bool {
        now <= self.exp.saturating_add(SKEW_SECS)
    }
}

/// The message a token's signature covers: [`SIGNATURE_LABEL`], then the claims part as it
/// appears in the token.
pub fn signed_message(claims_part: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGNATURE_LABEL.len() + claims_part.len());
    m.extend_from_slice(SIGNATURE_LABEL);
    m.extend_from_slice(claims_part.as_bytes());
    m
}

/// A token's parts, not yet checked: the claims part as it appears, the claims it decodes
/// to, and the signature.
#[derive(Debug)]
pub struct Parsed {
    pub claims_part: String,
    pub claims: Claims,
    pub signature: Vec<u8>,
}

/// Split and decode a token; `None` unless it has the prefix, two base64url parts, claims
/// that parse and are [`Claims::well_formed`], and a 64-byte signature.
pub fn parse(token: &str) -> Option<Parsed> {
    if token.len() > MAX_TOKEN_LEN {
        return None;
    }
    let (claims_part, sig_part) = token.strip_prefix(TOKEN_PREFIX)?.split_once('.')?;
    let claims = decode(&from_base64url(claims_part)?)?;
    let signature = from_base64url(sig_part)?;
    (claims.well_formed() && signature.len() == 64).then(|| Parsed {
        claims_part: claims_part.to_string(),
        claims,
        signature,
    })
}

/// The claims in `json`. Hubs before 0.143 could sign a `handoff` claim, for a feature that shares
/// replace. Ignore this claim, so that a job running during the upgrade keeps its other rights. A
/// token with any other unknown claim is refused.
fn decode(json: &[u8]) -> Option<Claims> {
    if let Ok(claims) = serde_json::from_slice(json) {
        return Some(claims);
    }
    let mut claims: serde_json::Value = serde_json::from_slice(json).ok()?;
    claims.as_object_mut()?.remove("handoff")?;
    serde_json::from_value(claims).ok()
}

/// The claims part of a token for `claims`.
pub fn claims_part(claims: &Claims) -> String {
    // A struct of strings, numbers and bools always serializes.
    to_base64url(&serde_json::to_vec(claims).unwrap_or_default())
}

/// A token from its claims part and signature.
pub fn assemble(claims_part: &str, signature: &[u8]) -> String {
    format!("{TOKEN_PREFIX}{claims_part}.{}", to_base64url(signature))
}

/// A key's ID ([`valid_id`]): the first [`ID_BYTES`](crate::ID_BYTES) bytes of
/// its raw public key's sha256. The caller supplies the hash.
pub fn key_id(public_key_sha256: &[u8; SHA256_LEN]) -> String {
    const _: () = assert!(crate::ID_BYTES <= SHA256_LEN);
    let (id, _) = public_key_sha256.split_at(crate::ID_BYTES);
    crate::to_hex(id)
}

/// `bytes` as base64url without padding (RFC 4648 §5).
pub fn to_base64url(bytes: &[u8]) -> String {
    crate::to_base64(bytes)
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect()
}

/// Decode base64url without padding; `None` for padding, `+`, `/` or anything
/// [`from_base64`](crate::from_base64) refuses.
pub fn from_base64url(s: &str) -> Option<Vec<u8>> {
    if s.bytes()
        .any(|b| matches!(b, b'+' | b'/' | b'=') || b.is_ascii_whitespace())
    {
        return None;
    }
    let mut std: String = s
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    match std.len() % 4 {
        0 => {}
        2 => std.push_str("=="),
        3 => std.push('='),
        _ => return None,
    }
    crate::from_base64(&std)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(prefix: &str, rights: &str) -> Grant {
        Grant {
            prefix: prefix.into(),
            read: rights.contains('r'),
            write: rights.contains('w'),
            lock: rights.contains('l'),
        }
    }

    #[test]
    fn a_prefix_covers_its_subtree_cut_at_components() {
        assert!(under("p/1", "p/1"));
        assert!(under("p/1", "p/1/dev"));
        assert!(!under("p/1", "p/10"));
        assert!(!under("p/1", "p"));
        assert!(!under("", "p"));
        assert!(under("p/1", "p/1/"));
        assert!(!under("p/1/", "p/1"));
    }

    #[test]
    fn names_outside_the_repository_grammar_get_nothing() {
        let g = grant("p/1", "rwl");
        assert!(g.allows_repo("files/p/1", RepoRight::Read));
        for bad in [
            "p/1/../x",
            "p/1/.",
            "p/1/",
            "p/1//x",
            "p/1/X",
            "files/p/1/../y",
        ] {
            assert!(!g.allows_repo(bad, RepoRight::Read), "{bad}");
        }
        for bad in ["p/1/..:k", "p/1/:k", "p/1/A:k"] {
            assert!(!g.allows_lock(bad), "{bad}");
        }
    }

    #[test]
    fn a_grant_reaches_repositories_files_and_locks_under_its_prefix() {
        let g = grant("ci-pipeline/gl/42/7", "rwl");
        assert!(g.allows_repo("ci-pipeline/gl/42/7/cache", RepoRight::Write));
        assert!(g.allows_repo("files/ci-pipeline/gl/42/7/x", RepoRight::Read));
        assert!(!g.allows_repo("files", RepoRight::Read));
        assert!(!g.allows_repo("ci-pipeline/gl/42/8", RepoRight::Read));
        assert!(g.allows_lock("ci-pipeline/gl/42/7:abc"));
        assert!(g.allows_lock("ci-pipeline/gl/42/7/sub:abc:def"));
        assert!(!g.allows_lock("ci-pipeline/gl/42/7:"));
        assert!(!g.allows_lock("ci-pipeline/gl/42/70:abc"));
        assert!(!g.allows_lock("abc"));
        let r = grant("images", "r");
        assert!(r.allows_repo("images/debian", RepoRight::Read));
        assert!(!r.allows_repo("images/debian", RepoRight::Write));
        assert!(!r.allows_lock("images:k"));
        assert_eq!(g.rights(), "rwl");
        assert_eq!(r.rights(), "r");
        assert_eq!(grant("x", "").rights(), "");
        assert_eq!(grant("x", "wl").rights(), "wl");
    }

    #[test]
    fn prefixes_follow_the_repository_grammar() {
        assert!(valid_prefix("ci-cache/gl/42/protected"));
        assert!(valid_prefix("a.b_c-d/e"));
        assert!(valid_prefix("a__b/a---b/files2"));
        for bad in [
            "", "/a", "a/", "a//b", "A", "a/-b", "files", "files/x", "a:b", "a..b", "a___b",
            "a._b", "a_-b", "a-.b", "a.", "_a", ".", "..",
        ] {
            assert!(!valid_prefix(bad), "{bad}");
        }
    }

    /// The hub mints servable prefixes; the registry still accepts valid prefixes,
    /// including lock paths.
    #[test]
    fn a_servable_prefix_is_one_the_store_takes_as_a_name() {
        let deep = vec!["a"; MAX_PREFIX_COMPONENTS].join("/");
        let deeper = format!("{deep}/a");
        for ok in ["a/tags2/blob", deep.as_str(), "ci-cache/gl/42/protected"] {
            assert!(servable_prefix(ok), "{ok}");
        }
        for bad in [
            "a/tags",
            "blobs",
            "a/manifests/b",
            deeper.as_str(),
            "A",
            "files/x",
        ] {
            assert!(!servable_prefix(bad), "{bad}");
        }
        assert!(valid_prefix("a/tags") && valid_prefix(&deeper));
    }

    #[test]
    fn base64url_round_trips_and_refuses_the_standard_alphabet() {
        for n in 0..40u8 {
            let bytes: Vec<u8> = (0..n)
                .map(|i| i.wrapping_mul(97).wrapping_add(250))
                .collect();
            let s = to_base64url(&bytes);
            assert!(!s.contains(['=', '+', '/']));
            assert_eq!(from_base64url(&s), Some(bytes));
        }
        assert_eq!(from_base64url("a+b/"), None);
        assert_eq!(from_base64url("YQ=="), None);
        assert_eq!(from_base64url("a"), None);
        assert_eq!(from_base64url("YW Jj"), None);
        assert_eq!(from_base64url("YWJj\n"), None);
    }

    fn claims() -> Claims {
        Claims {
            share: None,
            images: None,
            kid: "00112233445566778899aabbccddeeff".into(),
            aud: "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708".into(),
            sub: "job:j1".into(),
            jti: "a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4".into(),
            pipeline: Some("gl/1234".into()),
            iat: 100,
            exp: 200,
            grants: vec![grant("p/gl/42", "rwl"), grant("images", "r")],
            ci: None,
            dirs: Vec::new(),
        }
    }

    fn ci() -> CiClaims {
        CiClaims {
            gitlab: "0123456789abcdef0123456789abcdef".into(),
            project_id: 42,
            ref_type: Some(crate::job::RefType::Branch),
            git_ref: "feature/x".into(),
            sha: Some("ab".repeat(20)),
            before_sha: Some("0".repeat(40)),
            protected: true,
            pipeline: 1234,
            source: Some("push".into()),
            job_id: 5678,
            job_name: "build iso: [amd64]".into(),
        }
    }

    fn dir(dir: &str) -> DirGrant {
        DirGrant {
            dir: dir.into(),
            owned: None,
            via: None,
            trust: Vec::new(),
        }
    }

    #[test]
    fn a_job_s_claims_and_directories_round_trip() {
        let c = Claims {
            ci: Some(ci()),
            dirs: vec![
                dir("release:ci-iso/main/"),
                DirGrant {
                    owned: Some(3),
                    via: Some(Via::Delegation),
                    trust: vec![Trust::Protected, Trust::Promoted],
                    ..dir("release:dists/*/feature_x")
                },
            ],
            ..claims()
        };
        assert!(c.well_formed() && c.fits());
        let p = parse(&assemble(&claims_part(&c), &[7u8; 64])).expect("parses");
        assert_eq!(p.claims, c);
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(json["ci"]["ref"], "feature/x");
        assert_eq!(json["ci"]["ref_type"], "branch");
        assert_eq!(json["ci"]["source"], "push");
        assert_eq!(json["dirs"][1]["owned"], 3);
        assert_eq!(json["dirs"][1]["via"], "delegation");
        assert_eq!(json["dirs"][1]["trust"][1], "promoted");
        assert!(json["dirs"][0].get("owned").is_none());
        let mut bare = ci();
        bare.protected = false;
        bare.ref_type = None;
        bare.before_sha = None;
        bare.source = None;
        let json = serde_json::to_value(&bare).unwrap();
        for absent in ["protected", "ref_type", "before_sha", "source"] {
            assert!(json.get(absent).is_none(), "{absent}");
        }
        assert_eq!(serde_json::from_value::<CiClaims>(json).unwrap(), bare);
    }

    #[test]
    fn a_ref_s_entry_differs_from_the_same_literal_path() {
        let literal = dir("a:ci/feature_x/sub/");
        let derived = DirGrant {
            owned: Some(2),
            ..literal.clone()
        };
        assert!(literal.well_formed() && derived.well_formed());
        assert_ne!(literal, derived);
        assert_eq!(literal.owned_entry(), None);
        assert_eq!(derived.owned_entry(), Some("a:ci/feature_x"));
        let whole = DirGrant {
            owned: Some(3),
            ..literal.clone()
        };
        assert_eq!(whole.owned_entry(), Some("a:ci/feature_x/sub"));
        let leaf = DirGrant {
            owned: Some(2),
            ..dir("a:dists/x")
        };
        assert_eq!(leaf.owned_entry(), Some("a:dists/x"));
        for owned in [0, 4] {
            let bad = DirGrant {
                owned: Some(owned),
                ..literal.clone()
            };
            assert!(!bad.well_formed(), "{owned}");
        }
        let any = DirGrant {
            owned: Some(2),
            ..dir("a:dists/*/x")
        };
        assert!(!any.well_formed());
    }

    #[test]
    fn unknown_job_claims_and_directory_fields_are_refused() {
        let c = Claims {
            ci: Some(ci()),
            dirs: vec![dir("release:ci-iso/")],
            ..claims()
        };
        let json = serde_json::to_string(&c).unwrap();
        for extra in [
            json.replacen(r#""ci":{"#, r#""ci":{"admin":true,"#, 1),
            json.replacen(r#""dir":"#, r#""write":true,"dir":"#, 1),
            json.replacen(
                r#""dir":"release:ci-iso/""#,
                r#""dir":"release:ci-iso/","via":"anyone""#,
                1,
            ),
            json.replacen(r#""ref_type":"branch""#, r#""ref_type":"merge_request""#, 1),
            json.replacen(r#""dir":"#, r#""owned":-1,"dir":"#, 1),
        ] {
            assert_ne!(extra, json);
            assert!(serde_json::from_str::<Claims>(&extra).is_err(), "{extra}");
        }
    }

    #[test]
    fn directory_grants_are_bounded_names() {
        for ok in [
            "release:ci-iso/",
            "release:ci-iso/main",
            "release:dists/*/others/feature_x",
            "a:b",
            "a:x/Feature-X.1+@",
            "a:Ci-ISO_2/",
        ] {
            assert!(dir(ok).well_formed() && dir(ok).publishable(), "{ok}");
        }
        let long = format!("a:{}", "b".repeat(MAX_DIR_LEN - 2));
        assert!(dir(&long).well_formed());
        for bad in [
            "release",
            "release:",
            ":ci-iso/",
            "Release:x",
            "release:/x",
            "release:x//y",
            "release:x/../y",
            "release:./y",
            "release:x/a*b",
            "release:x\\y",
            "release:x\ty",
            "release:x//",
            &format!("{long}b"),
        ] {
            assert!(!dir(bad).well_formed(), "{bad}");
        }
        // These grants pass token verification but fail the registry's naming rules.
        for unusable in [
            "release:ci iso/",
            "release:tags/",
            "release:caf\u{e9}/x",
            "release:a+b",
            "blobs:x/",
            "tags:x",
            "manifests:*/",
        ] {
            assert!(dir(unusable).well_formed(), "{unusable}");
            assert!(!dir(unusable).publishable(), "{unusable}");
        }
        assert!(dir("release:*/x").publishable());
        assert!(dir("delegated:x/").publishable());
        // A grant with `via`, from a hub before 0.143, does not invalidate the token, but gives no
        // access.
        let via = DirGrant {
            via: Some(Via::Delegation),
            ..dir("release:ci-iso/")
        };
        assert!(via.well_formed() && !via.publishable());
        assert_eq!(
            publication_repository("release", "Ci-ISO_2").as_deref(),
            Some("publish/release/Ci-ISO_2")
        );
        for (root, top) in [
            ("release", "ci iso"),
            ("Release", "x"),
            ("release", "a/b"),
            ("release", "blobs"),
            ("blobs", "x"),
            ("tags", "x"),
            ("manifests", "x"),
        ] {
            assert_eq!(publication_repository(root, top), None, "{root}:{top}");
        }
        let twice = DirGrant {
            trust: vec![Trust::Protected, Trust::Protected],
            ..dir("a:b/")
        };
        assert!(!twice.well_formed());
        let mut c = Claims {
            ci: Some(ci()),
            ..claims()
        };
        c.dirs = (0..MAX_DIR_GRANTS)
            .map(|i| dir(&format!("a:{i}/")))
            .collect();
        assert!(c.well_formed() && c.fits());
        c.dirs.push(dir("a:x/"));
        assert!(!c.well_formed());
        // Directory grants need job claims naming the job's commit.
        c.dirs.truncate(1);
        c.ci.as_mut().unwrap().sha = None;
        assert!(!c.well_formed());
        c.ci = None;
        assert!(!c.well_formed());
    }

    #[test]
    fn an_images_prefix_needs_the_job_s_claims() {
        let images = |prefix: &str, ci| Claims {
            images: Some(prefix.into()),
            ci,
            ..claims()
        };
        assert!(images("ci-pipeline/gl/42/7", Some(ci())).well_formed());
        assert!(!images("ci-pipeline/gl/42/7", None).well_formed());
        for bad in ["", "Ci", "files/x", "held/ci-pipeline/gl/42/7", "a//b"] {
            assert!(!images(bad, Some(ci())).well_formed(), "{bad:?}");
        }
    }

    #[test]
    fn job_claims_identify_the_job() {
        assert!(ci().well_formed());
        let no_commit = CiClaims {
            sha: None,
            before_sha: None,
            ..ci()
        };
        assert!(no_commit.well_formed());
        let sha256 = CiClaims {
            sha: Some("ab".repeat(32)),
            ..ci()
        };
        assert!(sha256.well_formed());
        for bad in [
            CiClaims {
                gitlab: "gl".into(),
                ..ci()
            },
            CiClaims {
                project_id: 0,
                ..ci()
            },
            CiClaims {
                pipeline: 0,
                ..ci()
            },
            CiClaims { job_id: 0, ..ci() },
            CiClaims {
                git_ref: String::new(),
                ..ci()
            },
            CiClaims {
                job_name: String::new(),
                ..ci()
            },
            CiClaims {
                sha: Some("AB".repeat(20)),
                ..ci()
            },
            CiClaims {
                sha: Some("abcdef1".into()),
                ..ci()
            },
            CiClaims {
                sha: Some(String::new()),
                ..ci()
            },
            CiClaims {
                before_sha: Some("0".repeat(65)),
                ..ci()
            },
            CiClaims {
                source: Some("Not a source".into()),
                ..ci()
            },
            CiClaims {
                git_ref: "a\nb".into(),
                ..ci()
            },
            CiClaims {
                job_name: "j".repeat(MAX_DIR_LEN + 1),
                ..ci()
            },
        ] {
            assert!(!bad.well_formed(), "{bad:?}");
            let c = Claims {
                ci: Some(bad),
                ..claims()
            };
            assert!(parse(&assemble(&claims_part(&c), &[0; 64])).is_none());
        }
    }

    #[test]
    fn a_token_parses_back_into_its_claims() {
        let c = claims();
        let token = assemble(&claims_part(&c), &[7u8; 64]);
        assert!(token.starts_with(TOKEN_PREFIX));
        let p = parse(&token).expect("parses");
        assert_eq!(p.claims, c);
        assert_eq!(p.signature, vec![7u8; 64]);
        assert_eq!(p.claims_part, claims_part(&c));
        assert!(signed_message(&p.claims_part).starts_with(SIGNATURE_LABEL));
    }

    #[test]
    fn malformed_tokens_do_not_parse() {
        let c = claims();
        let part = claims_part(&c);
        assert!(parse(&assemble(&part, &[7u8; 63])).is_none());
        assert!(parse(&format!("vkr_{part}.{}", to_base64url(&[0; 64]))).is_none());
        assert!(parse(&format!("{TOKEN_PREFIX}{part}")).is_none());
        let mut bad = c.clone();
        bad.exp = bad.iat;
        assert!(parse(&assemble(&claims_part(&bad), &[0; 64])).is_none());
        let mut bad = c;
        bad.grants.push(grant("Upper", "r"));
        assert!(parse(&assemble(&claims_part(&bad), &[0; 64])).is_none());
        assert!(parse(&"x".repeat(MAX_TOKEN_LEN + 1)).is_none());
        let sig = to_base64url(&[0; 64]);
        assert!(parse(&format!("{TOKEN_PREFIX}{part}.{sig}.")).is_none());
        assert!(
            parse(&format!(
                "{TOKEN_PREFIX}{part}.{}.{}",
                &sig[..40],
                &sig[40..]
            ))
            .is_none()
        );
        assert!(parse(&format!("{TOKEN_PREFIX}{part}é.{sig}")).is_none());
        assert!(parse(&format!("{TOKEN_PREFIX}{part}.{sig}é")).is_none());
    }

    #[test]
    fn grants_are_bounded() {
        let mut c = claims();
        c.grants = (0..MAX_GRANTS)
            .map(|i| grant(&format!("p/{i}"), "r"))
            .collect();
        assert!(c.well_formed());
        c.grants.push(grant("q", "r"));
        assert!(!c.well_formed());
        assert!(parse(&assemble(&claims_part(&c), &[0; 64])).is_none());
    }

    #[test]
    fn labels_and_lifetime_are_bounded() {
        let ok = claims();
        assert!(ok.well_formed());
        for sub in [
            String::new(),
            "job j1".into(),
            "job:é".into(),
            "a".repeat(MAX_LABEL_LEN + 1),
        ] {
            let c = Claims { sub, ..ok.clone() };
            assert!(!c.well_formed(), "{:?}", c.sub);
        }
        let c = Claims {
            sub: "a".repeat(MAX_LABEL_LEN),
            ..ok.clone()
        };
        assert!(c.well_formed());
        let c = Claims {
            pipeline: Some("gl/1\t2".into()),
            ..ok.clone()
        };
        assert!(!c.well_formed());
        let c = Claims {
            pipeline: Some(String::new()),
            ..ok.clone()
        };
        assert!(!c.well_formed());
        let c = Claims {
            exp: ok.iat + MAX_TTL_SECS,
            ..ok.clone()
        };
        assert!(c.well_formed());
        let c = Claims {
            exp: ok.iat + MAX_TTL_SECS + 1,
            ..ok.clone()
        };
        assert!(!c.well_formed());
        let c = Claims {
            exp: ok.iat - 1,
            ..ok
        };
        assert!(!c.well_formed());
    }

    #[test]
    fn unknown_claims_are_refused() {
        let json = serde_json::to_string(&claims()).unwrap();
        let extra = json.replacen('{', r#"{"admin":true,"#, 1);
        assert!(serde_json::from_str::<Claims>(&extra).is_err());
        assert!(parse(&assemble(&to_base64url(extra.as_bytes()), &[0; 64])).is_none());
        let extra = json.replacen(r#""read":true"#, r#""read":true,"delete":true"#, 1);
        assert!(serde_json::from_str::<Claims>(&extra).is_err());
    }

    /// The claims of a 0.142.1 hub, as it signed them, keep every right but `handoff`.
    #[test]
    fn a_handoff_claim_of_an_earlier_hub_is_ignored() {
        let id = "00112233445566778899aabbccddeeff";
        let signed = |rest: &str| {
            let json = format!(
                r#"{{"kid":"{id}","aud":"{id}","sub":"job:j1","jti":"{id}","pipeline":"gl/7","iat":1000,"exp":2000,"grants":[{{"prefix":"p/gl/7","read":true,"write":true}}],"ci":{{"gitlab":"{id}","project_id":42,"ref_type":"branch","ref":"main","sha":"{sha}","protected":true,"pipeline":7,"job_id":8,"job_name":"build-iso"}},"dirs":[{{"dir":"product:ci-iso/main/","owned":2,"trust":["promoted"]}}]{rest}}}"#,
                sha = "ab".repeat(20),
            );
            parse(&assemble(&to_base64url(json.as_bytes()), &[0; 64])).map(|p| p.claims)
        };
        let without = signed("").unwrap();
        assert_eq!((without.grants.len(), without.dirs.len()), (1, 1));
        for handoff in [
            r#"{"issue":["main"]}"#,
            r#"{"redeem":[{"from":"integration/main/*","issuer":"push-commits"}]}"#,
            r#"{"issue":["release"],"redeem":[{"from":"staging/**","issuer":"push"}]}"#,
        ] {
            let claims = signed(&format!(r#","handoff":{handoff}"#)).unwrap();
            assert_eq!(claims, without, "{handoff}");
            assert_eq!(claims.share, None);
            // Encoding these claims again drops the field.
            assert!(!serde_json::to_string(&claims).unwrap().contains("handoff"));
        }
        // Other unknown claims still refuse the token.
        assert!(signed(r#","handoff":{"issue":["main"]},"later":1"#).is_none());
        assert!(signed(r#","later":1"#).is_none());
    }

    #[test]
    fn the_largest_well_formed_claims_fit_in_a_token() {
        let mut c = claims();
        let prefix = format!("{}/{}", "a".repeat(127), "b".repeat(127));
        assert_eq!(prefix.len(), MAX_PREFIX_LEN);
        c.grants = (0..MAX_GRANTS).map(|_| grant(&prefix, "rwl")).collect();
        assert!(c.well_formed());
        let token = assemble(&claims_part(&c), &[0; 64]);
        assert!(token.len() <= MAX_TOKEN_LEN, "{}", token.len());
        assert!(parse(&token).is_some());
        // Every byte of the full-length ref and half-length job name needs escaping.
        c.ci = Some(CiClaims {
            git_ref: "\"".repeat(MAX_DIR_LEN),
            job_name: "\\".repeat(MAX_DIR_LEN / 2),
            sha: Some("a".repeat(64)),
            before_sha: Some("b".repeat(64)),
            project_id: u64::MAX,
            pipeline: u64::MAX,
            job_id: u64::MAX,
            ..ci()
        });
        assert!(c.well_formed() && c.fits());
        let token = assemble(&claims_part(&c), &[0; 64]);
        assert!(token.len() <= MAX_TOKEN_LEN, "{}", token.len());
        assert!(parse(&token).is_some());
    }

    /// Directory grants count against the token's size as serialized: a quote takes two bytes.
    #[test]
    fn directory_grants_are_budgeted_by_their_encoded_size() {
        let mut c = Claims {
            grants: Vec::new(),
            ci: Some(ci()),
            ..claims()
        };
        let plain = format!("a:{}/", "b".repeat(MAX_DIR_LEN - 3));
        let quoted = format!("a:{}/", "\"".repeat(MAX_DIR_LEN - 3));
        assert_eq!(plain.len(), quoted.len());
        let most = (1..=MAX_DIR_GRANTS)
            .take_while(|&n| {
                c.dirs = vec![dir(&plain); n];
                c.fits()
            })
            .last()
            .unwrap();
        assert!(most < MAX_DIR_GRANTS, "{most}");
        c.dirs = vec![dir(&plain); most];
        assert!(c.well_formed() && c.fits());
        let token = assemble(&claims_part(&c), &[0; 64]);
        assert!(token.len() <= MAX_TOKEN_LEN && parse(&token).is_some());
        c.dirs = vec![dir(&quoted); most];
        assert!(c.well_formed());
        assert!(!c.fits());
        let token = assemble(&claims_part(&c), &[0; 64]);
        assert!(token.len() > MAX_TOKEN_LEN && parse(&token).is_none());
    }

    #[test]
    fn claims_are_live_until_exp_and_the_skew() {
        let c = claims();
        assert!(c.live_at(200 + SKEW_SECS));
        assert!(!c.live_at(201 + SKEW_SECS));
    }

    #[test]
    fn the_claims_json_is_pinned() {
        let mut c = claims();
        c.grants.truncate(1);
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"kid":"00112233445566778899aabbccddeeff","aud":"9c2f4e1a7b3d5e60f1a2b3c4d5e6f708","sub":"job:j1","jti":"a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4","pipeline":"gl/1234","iat":100,"exp":200,"grants":[{"prefix":"p/gl/42","read":true,"write":true,"lock":true}]}"#
        );
        assert_eq!(key_id(&[0xab; SHA256_LEN]), "ab".repeat(crate::ID_BYTES));
        assert_eq!(signed_message("abc"), b"vk-fleet registry-token v1\0abc");
    }

    /// Share claims require a confirmed branch and commit, and bounded, nonempty
    /// lists of branches. A token without share claims omits the field.
    #[test]
    fn a_share_part_is_bounded_and_a_branch_job_s() {
        let with = |share: Shares, ci: CiClaims| Claims {
            share: Some(share),
            ci: Some(ci),
            ..claims()
        };
        let issue = |refs: &[&str]| Shares {
            to: refs.iter().map(|r| r.to_string()).collect(),
            ..Shares::default()
        };
        let branch = CiClaims {
            ref_type: Some(crate::job::RefType::Branch),
            ..ci()
        };
        let ok = with(issue(&["main"]), branch.clone());
        assert!(ok.well_formed());
        let json = serde_json::to_value(&ok).unwrap();
        assert_eq!(json["share"]["to"][0], "main");
        assert!(json["share"].get("any_protection").is_none());
        assert_eq!(serde_json::from_value::<Claims>(json).unwrap(), ok);
        let any = |to: &[&str], any: &[&str]| Shares {
            any_protection: any.iter().map(|r| r.to_string()).collect(),
            ..issue(to)
        };
        let some = with(any(&["main", "dev"], &["dev"]), branch.clone());
        assert!(some.well_formed());
        let json = serde_json::to_value(&some).unwrap();
        assert_eq!(serde_json::from_value::<Claims>(json).unwrap(), some);
        assert!(
            serde_json::to_value(claims())
                .unwrap()
                .get("share")
                .is_none()
        );
        let many: Vec<String> = (0..=MAX_SHARE_REFS).map(|n| format!("r{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        for bad in [
            with(Shares::default(), branch.clone()),
            with(issue(&[""]), branch.clone()),
            with(issue(&["a\nb"]), branch.clone()),
            with(issue(&many), branch.clone()),
            with(any(&["main"], &["release"]), branch.clone()),
            with(any(&["main"], &["main", "main"]), branch.clone()),
            with(
                issue(&["main"]),
                CiClaims {
                    ref_type: None,
                    ..branch.clone()
                },
            ),
            with(
                issue(&["main"]),
                CiClaims {
                    sha: None,
                    ..branch.clone()
                },
            ),
            Claims {
                ci: None,
                ..ok.clone()
            },
        ] {
            assert!(!bad.well_formed(), "{bad:?}");
        }
    }

    /// The all-zero hash names no commit a branch moved from.
    #[test]
    fn a_real_commit_is_a_full_hash_other_than_zeroes() {
        for len in [40, 64] {
            assert!(full_commit(&"0".repeat(len)));
            assert!(!real_commit(&"0".repeat(len)));
            assert!(real_commit(&format!("{}1", "0".repeat(len - 1))));
        }
        assert!(!real_commit("abc"));
        assert!(!real_commit(""));
    }
}
