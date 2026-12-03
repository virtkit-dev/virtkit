//! What `vk dev` keeps of an environment in its state directory that the runs, the VM
//! registry and `vk workloads` read back too: where the state directories live, the identity
//! a boot records, the entries a guest must not write, the compose fingerprints a boot's
//! `vk run` leaves, the environment's SSH alias, and who holds its lock.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Where `vk dev` keeps environment state: `$XDG_STATE_HOME/virtkit/dev`, else
/// `~/.local/state/virtkit/dev`. State home, not the data or cache base: these directories
/// hold a live VM's sockets, keys and logs, which a cache sweep must never reclaim.
pub fn dev_state_base() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(dir);
        // Relative, it would put a VM's state wherever the command happened to be run.
        if !dir.is_absolute() {
            bail!("XDG_STATE_HOME {} is not an absolute path", dir.display());
        }
        return Ok(dir.join("virtkit/dev"));
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .context("neither XDG_STATE_HOME nor HOME is set, so there is nowhere to keep VM state")?;
    Ok(PathBuf::from(home).join(".local/state/virtkit/dev"))
}

/// What the running environment was booted from: `<state-dir>/dev.json`.
#[derive(Debug, Serialize, Deserialize)]
pub struct Identity {
    /// digest of `manifest`, which is what `up` compares
    pub digest: String,
    pub booted_secs: u64,
    /// the `vk` that booted it, as its `--version` reports — an environment built by a
    /// development build is worth telling apart from one built by a release. Defaulted, so
    /// a `dev.json` an older `vk` wrote still loads.
    #[serde(default)]
    pub created_by: String,
    /// the environment as materialized when it booted (see
    /// `vk dev`'s `generation_of`) — what the `create` hook's stamp is keyed
    /// on. Defaulted, so a `dev.json` an older `vk` wrote still loads.
    #[serde(default)]
    pub generation: String,
    /// the plan as booted, with host-environment values fingerprinted rather than stored
    pub manifest: serde_json::Value,
    /// the durable and managed storage backings this environment declared at boot, absolute:
    /// what `vk dev prune --storage` removes. Recorded so prune can find them by name, without
    /// re-reading the workspace's config — which may have moved or changed. `None` from a
    /// `dev.json` written before this was recorded; prune by name then falls back to its
    /// fixed-name storage and says the declared backings could not be identified.
    #[serde(default)]
    pub storage_backings: Option<Vec<std::path::PathBuf>>,
    /// whether the VM's own boot readied it. False when a later claim completes setup left
    /// unfinished, or when an older `vk` omitted the flag from `dev.json`. Only an explicit
    /// `true` counts as the VM's own boot.
    #[serde(default)]
    pub readied_by_its_boot: bool,
}

/// Allowlist file in the state dir, followed by a restricted environment's switch.
/// `vk dev up` rewrites it to apply edits without a restart.
pub const EGRESS_FILE: &str = "egress.json";

/// `<state-dir>/compose-booted.json`: the compose fingerprints of the text a boot's `vk run`
/// loaded (see [`write_compose_snapshot`]).
pub const COMPOSE_SNAPSHOT: &str = "compose-booted.json";

/// `vk dev`'s own files in the state dir, which the host reads back or runs: a guest that
/// could write the recorded identity, the host-exec wrapper or the allowlist would be steering
/// the host. [`crate::run::is_host_state_entry`] counts them with what the `vk run` it drives
/// keeps there (the SSH client setup, published ports, persistent backings), so neither a
/// mount nor, with service exec, a compose volume may name them.
pub const DEV_CONTROL_ENTRIES: &[&str] = &[
    "endpoints.json",
    // the declarations the run answers its primary's endpoint listing from
    "endpoints-declared.json",
    "dev.json",
    "lifecycle",
    "host-exec-wrapper",
    // the compose fingerprints the identity records
    COMPOSE_SNAPSHOT,
    "boot.log",
    // the allowlist the switch follows: a guest that could write it would choose its own
    EGRESS_FILE,
    // the readying marker and its lock (`vk dev`'s identity)
    "not-ready",
    "not-ready.lock",
    // the `[dev.ssh]` keys `vk run` lets through the agent forward (`vk dev`'s boot)
    "ssh-agent-allow",
];

/// Record the fingerprints of `text`, the compose file `vk run` has just loaded under the
/// state dir's lock, for the boot's readying to put in the identity.
pub fn write_compose_snapshot(path: &Path, text: &str) -> Result<()> {
    let json = serde_json::to_vec(&compose_fingerprints(text)).context("serializing")?;
    vk_fs::write_atomic(path, &json, 0o600)
}

/// The compose file as the identity records it: an opaque fingerprint of each top-level entry,
/// and of each service under `services`, over the parsed, uninterpolated document. A comment,
/// a reformat or the obsolete top-level `version` is no change; a reordered argument or an
/// emptied list is one; no value the file holds reaches the manifest or a diff. Interpolated
/// values (`.env`, the environment) and `env_file` contents are not part of it. Best effort: a
/// file that cannot be read or parsed is `null`, a difference from any document — and the
/// boot reports why.
pub fn compose_fingerprints(text: &str) -> serde_json::Value {
    let Ok(serde_json::Value::Object(doc)) = crate::compose::yaml_value(text) else {
        return serde_json::Value::Null;
    };
    let print = |v: &serde_json::Value| {
        serde_json::Value::String(sha256_hex(v.to_string())[..16].to_string())
    };
    doc.iter()
        // Compose ignores it, so it says nothing about what booted.
        .filter(|(key, _)| key.as_str() != "version")
        .map(|(key, value)| {
            let entry = match (key.as_str(), value) {
                ("services", serde_json::Value::Object(services)) => serde_json::Value::Object(
                    services
                        .iter()
                        .map(|(n, s)| (n.clone(), print(s)))
                        .collect(),
                ),
                _ => print(value),
            };
            (key.clone(), entry)
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// The SHA-256 of `bytes`, in lowercase hex.
pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    Sha256::digest(bytes.as_ref())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The SSH host alias `vk dev` gives the environment whose state directory is `state_dir`.
pub fn alias_for(state_dir: &Path) -> String {
    let name = state_dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "workspace".into());
    format!("vk-{name}")
}

/// Who holds a state directory's lock, if anyone: the `vk` booting the environment or
/// holding its VM — which is also what tells an idle state directory from one somebody is
/// in the middle of using ([`crate::dev::list`] removes only the idle ones), and what a
/// second boot names instead of failing on the lock with nothing to say about whose it is.
///
/// Asked of `/proc/locks`, never by taking the lock: a probe that grabs it, even for the
/// instant it takes to drop it again, is one a real [`crate::run::lock_state_dir`] running at
/// that moment has to wait out (see [`crate::run::STATE_DIR_LOCK_GRACE`]), and this one runs
/// in a loop. The trade is that a holder
/// procfs cannot name — a lock over NFS, or a filesystem whose `st_dev` is not the
/// superblock device the file lists — reads here as nobody, and the boot that follows fails
/// on the lock itself as it did before this existed.
pub fn lock_holder(state_dir: &Path) -> Option<String> {
    // No state dir is no lock and so no boot in flight: this runs before `up` creates it.
    let f = std::fs::File::open(state_dir).ok()?;
    crate::run::flock_holder(&f)
}
