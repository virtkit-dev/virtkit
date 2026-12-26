//! A registry managed by a `vk-hub`: `vk-registry join` enrolls it with a single-use token,
//! and `serve` then holds a session with the hub — inventory, heartbeats, store usage and
//! reports one way, desired state and commands the other — for as long as it runs, redialing
//! when the session is lost. See `docs/registry-hub.md`.
//!
//! The registry's mode, database, keys and UI are not touched: it serves exactly as it would
//! without a hub, reachable or not. The hub may only do what `[hub] allow` lists — make the
//! registry read-only, schedule or run gc, update it, bind flat stores, delete a repository or
//! a flat store's objects — and anything else it asks is refused and reported as refused.
//!
//! Everything kept for the hub is under `<root>/hub/`, a `0700` directory: `key.pk8` (the
//! registry's private key), `enrollment.json` (the hub's URL and the registry's ID), `ca.pem`
//! (the CA the hub is verified against, when `join` was given one), `state.json` (what the
//! hub asked, and the command journal), `deletes.json` (the delete journal; either set aside as
//! `<file>.unreadable` if it stopped parsing) and
//! `releases/` (an update's release, and the binary it replaces). `vk-registry leave` deletes
//! it.

mod session;
mod state;
mod update;

use std::collections::VecDeque;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use vk_fs::{Dir, Held};
use vk_hub_proto::registry::{
    ALLOW_FLAT, ALLOW_GC, ALLOW_READ_ONLY, Command, DeleteKind, DeleteRun, DesiredState,
    FlatSetting, GcPolicy, GcRun, Heartbeat, Inventory, MAX_DELETE_BYTES, MAX_DELETE_NAMES,
    MAX_DELETES, MAX_NAMES, MAX_REVOKED_SUBJECTS, Operation, PrefixRetention,
    REFUSED_PREFIX_RETENTION, Report, Usage, delete_batch_fits,
};
use vk_hub_proto::{CommandAck, EnrollRequest, Outcome};
use vk_peer::identity::Identity;

use crate::cachehome::ServerDir;
use crate::config::{GcPrefix, HubSettings};
use crate::handover::Changed;
use crate::{PrefixWindow, ServerState};
pub use state::Persisted;
pub use update::{Start, StoreRoot, on_start};

const HUB_DIR: &str = "hub";
const ENROLLMENT_FILE: &str = "enrollment.json";
const CA_FILE: &str = "ca.pem";

/// How often a registry not enrolled looks for an enrollment `join` made meanwhile, and a
/// scheduled gc checks whether it is due.
const POLL: Duration = Duration::from_secs(60);

/// How often a registry on trial looks at the enrollment the trial is recorded in: well within
/// the time its alarm leaves past the deadline.
const TRIAL_POLL: Duration = Duration::from_secs(10);

/// How often the store is counted again for the hub.
const USAGE_EVERY: Duration = Duration::from_secs(600);
/// Maximum queued store counts. A new count displaces the oldest when full.
const UNSENT_COUNTS: usize = 8;

/// Whether the registry keeping its hub state in `state` has an update under way or on trial:
/// its release may be one that cannot read what a change of the layout makes.
pub(crate) fn update_pending(state: &ServerDir) -> Result<bool> {
    let shown = state.path();
    let dir = match state.open() {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("looking at {}", shown.display())),
    };
    let p = state::Persisted::load(&dir)
        .with_context(|| format!("reading the update state in {}", shown.display()))?;
    Ok(p.trial.is_some() || p.update_under_way())
}

/// Leave the registry serving the store at `root` with an update on trial.
#[cfg(test)]
pub(crate) fn put_on_trial(root: &Path) {
    let dir = dir(root);
    std::fs::create_dir_all(&dir).unwrap();
    let p = state::Persisted {
        trial: Some(state::Trial {
            command: "u".into(),
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            exe: dir.join("exe"),
            exe_id: (0, 0),
            next: dir.join("next"),
            previous: "1".repeat(64),
            attempts: 1,
            deadline: 1 << 40,
            confirmed: false,
        }),
        ..state::Persisted::default()
    };
    p.save(&Dir::open(&dir).unwrap()).unwrap();
}

/// What the registry serving the store open on `root` keeps for its hub, `<root>/hub` except
/// where [`crate::cachehome::server_dir`] selects the default store's enrollment directory.
pub(crate) fn state_dir(root: &Arc<Dir>) -> ServerDir {
    ServerDir::of(root, HUB_DIR)
}

/// [`state_dir`] of the store at `root`, opened now.
pub(crate) fn state_dir_at(root: &Path) -> Result<ServerDir> {
    ServerDir::at(root, HUB_DIR)
}

/// Refuse what the registry of the store at `path`, open on `root` once there is one, keeps for
/// its hub when that is a symlink, as any directory of a store is: none is read through one,
/// and the registry would serve as if it were not enrolled.
pub(crate) fn check_dir(root: Option<&Arc<Dir>>, path: &Path) -> Result<()> {
    let state = match root {
        Some(root) => state_dir(root),
        None => state_dir_at(path)?,
    };
    match state.open() {
        Err(e) if vk_fs::is_refused_link(&e) => {
            Err(e).context("the registry's enrollment with its hub cannot be read")
        }
        // Whatever else is wrong with it is said as it is read, and the registry serves.
        _ => Ok(()),
    }
}

/// [`state_dir`] by path.
#[cfg(test)]
fn dir(root: &Path) -> PathBuf {
    crate::cachehome::server_dir(root, HUB_DIR)
}

/// What `join` leaves for `serve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrollment {
    pub hub: String,
    pub registry_id: String,
    /// Whether the hub is verified against `ca.pem` alone rather than the system's roots.
    #[serde(default)]
    pub ca: bool,
}

/// What [`join`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Joined {
    /// The ID the hub gave the registry.
    pub registry_id: String,
    /// Whether it took the place of another enrollment, which a running `serve` keeps to until
    /// it is restarted.
    pub replaced: bool,
}

/// `vk-registry join`: generate the registry's key under `<root>/hub/` and enroll it with
/// `hub` using `token`. Refused on a registry already enrolled unless `replace`, which
/// enrolls it anew, the old enrollment moved aside, and put back if the new one fails.
pub async fn join(
    root: &Path,
    hub: &str,
    token: &vk_peer::net::TokenSource,
    ca: Option<&Path>,
    replace: bool,
) -> Result<Joined> {
    let hub = vk_peer::net::normalize_hub_url(hub)?;
    let look = || -> Result<_> {
        let state = state_dir_at(root)?;
        let existing = (state.open().ok()).and_then(|dir| Some((read_enrollment(&dir).ok()?, dir)));
        if let Some((existing, _)) = &existing
            && !replace
        {
            bail!(
                "this registry is already enrolled with {} as {}: `vk-registry leave` first, \
                 or pass --replace",
                existing.hub,
                existing.registry_id
            );
        }
        Ok((state, existing))
    };
    // Before a token is asked for, whose typing nobody else waits for.
    look()?;
    if token.on_command_line() {
        eprintln!(
            "vk-registry: warning: a token on the command line is visible to every local user \
             in the process list; prefer `--token -` or --token-file"
        );
    }
    let token = token.read()?;
    let ca_pem = match ca {
        Some(path) => {
            let pem = vk_peer::net::read_nofollow(path)?;
            vk_peer::net::roots_from_pem(&pem, path)?;
            Some(pem)
        }
        None => None,
    };
    // Until the new enrollment is written or the previous one is back.
    let _change = wait_change(&ServerDir::adopted_at(root, HUB_DIR)?)?;
    let (state, existing) = look()?;
    // What follows is one directory's: the name the enrollment has there, and the one it is
    // moved aside to.
    let place = (state.hold())
        .with_context(|| format!("opening the directory {} is in", state.path().display()))?;
    let aside = match existing {
        Some((_, dir)) => Some(move_aside(&place, &dir)?),
        None => None,
    };
    let made = match place.dir().dir_or_create(Path::new(place.name()), 0o700) {
        Ok(made) => made,
        Err(e) => {
            if let Some(aside) = &aside {
                aside
                    .rename_noreplace(&place)
                    .with_context(|| format!("{e}; and putting back {}", aside.display()))?;
            }
            return Err(e).with_context(|| format!("creating {}", place.display()));
        }
    };
    if let Some(aside) = &aside
        && !made.made_any()
    {
        bail!(
            "{} was made again meanwhile and is left as it is; the previous enrollment is in {}",
            place.display(),
            aside.display()
        );
    }
    let dir = made.into_dir();
    let enrolled = enroll(&dir, &hub, token, ca_pem.as_deref()).await;
    match (enrolled, aside) {
        (Ok(registry_id), Some(aside)) => {
            eprintln!(
                "vk-registry: the previous enrollment is kept in {}",
                aside.display()
            );
            Ok(Joined {
                registry_id,
                replaced: true,
            })
        }
        (Err(e), Some(aside)) => {
            put_back(&place, &dir, &aside).with_context(|| {
                format!(
                    "{e:#}; and putting the previous enrollment back from {}",
                    aside.display()
                )
            })?;
            Err(e)
        }
        (enrolled, None) => Ok(Joined {
            registry_id: enrolled?,
            replaced: false,
        }),
    }
}

/// Directory prefix for enrollments moved aside by `join --replace`.
const REPLACED: &str = "hub.replaced-";

/// Whether the directory `opened` is the one at `place`.
fn is_at(opened: &Dir, place: &ServerDir) -> Result<bool> {
    // Holding the directory open prevents inode reuse.
    Ok(open_dir(place)?.same(opened)?)
}

/// A different directory occupies the link's enrollment path.
#[derive(Debug)]
struct Replaced(PathBuf);

impl std::fmt::Display for Replaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the enrollment in {} was replaced: restart `vk-registry serve`",
            self.0.display()
        )
    }
}

impl std::error::Error for Replaced {}

/// Put the enrollment `aside` back at `place`, in the stead of `dir`, made there for one that
/// failed. Another there by now, as of a `join` of an older release, is left as it is.
fn put_back(place: &Held, dir: &Dir, aside: &Held) -> Result<()> {
    if let Err(e) = remove_dir(place, dir) {
        eprintln!("vk-registry: removing {}: {e:#}", place.display());
    }
    Ok(aside.rename_noreplace(place)?)
}

/// [`lock_change`]'s file, beside the enrollment where [`ServerDir::adopted`] puts it.
const CHANGE_LOCK: &str = ".hub.lock";

/// The lock on which enrollment a registry has, in `dir`, the directory
/// [`ServerDir::adopted`] keeps it in: outside the enrollment, which is replaced, and the same
/// whether `serve` has moved it out of the default store or not. Held from the look at the
/// enrollment to the last change of it by `join`, until the new one is written or the previous
/// one back, by `leave`, and by `serve` as it moves one out of the store or confirms the
/// release on trial in one.
///
/// Waited for if `wait`, which is said, as `join` holds it while its hub answers, 30 s at most;
/// else fails with [`crate::layout::Busy`].
///
/// Order: after [`update::confirm`]'s lock on the trial, never waited for with that one held,
/// and before a link's own.
pub(crate) fn lock_change(dir: &Dir, wait: bool) -> Result<vk_fs::LockFile> {
    use crate::layout::{Access, Busy, flock};
    let lock = |wait| flock(dir, CHANGE_LOCK, Access::Exclusive, wait);
    match lock(false) {
        Err(e) if e.is::<Busy>() && wait => {
            eprintln!(
                "vk-registry: waiting for the `join` or `leave` under way, or an update being \
                 confirmed, to be done with the enrollment in {}; a `join` waits for its hub 30 s \
                 at most",
                dir.shown().display()
            );
            lock(true)
        }
        Err(e) if e.is::<Busy>() => {
            Err(e.context("a `join` or `leave` is changing the enrollment"))
        }
        locked => locked,
    }
}

/// [`lock_change`], however long that takes, of the enrollment `kept` is the lasting place of.
fn wait_change(kept: &ServerDir) -> Result<vk_fs::LockFile> {
    let at = (kept.hold())
        .with_context(|| format!("opening the directory {} is in", kept.path().display()))?;
    lock_change(at.dir(), true)
}

/// How long `serve` waits for a `join` to be done: longer than that waits for its hub.
const JOIN_LIMIT: Duration = Duration::from_secs(40);

/// Wait for a `join` or a `leave` under way on the store open on `root`, up to [`JOIN_LIMIT`],
/// and keep the next one out while the lock returned is held: a `join --replace` that fails puts
/// back the enrollment, and what its hub asked. `None` when none was under way, or it is still.
pub(crate) fn settled(root: &Arc<Dir>) -> Option<vk_fs::LockFile> {
    use crate::layout::Busy;
    let kept = ServerDir::adopted(root, HUB_DIR);
    // Made by the first of them, before anything else.
    let dir = match &kept {
        ServerDir::InStore(at) => at.dir().clone(),
        ServerDir::Outside(path) => Arc::new(Dir::open(path.parent()?).ok()?),
    };
    if !dir.at(CHANGE_LOCK).exists().unwrap_or(false) {
        return None;
    }
    let start = Instant::now();
    let mut said = false;
    loop {
        match lock_change(&dir, false) {
            Ok(lock) => return Some(lock),
            Err(e) if e.is::<Busy>() && start.elapsed() < JOIN_LIMIT => {
                if !said {
                    eprintln!(
                        "vk-registry: hub: waiting for the `join` or `leave` under way, {} s at \
                         most",
                        JOIN_LIMIT.as_secs()
                    );
                    said = true;
                }
                #[cfg(test)]
                let _ = crate::layout::fire(&dir, crate::layout::hook::CHANGE_AWAITED);
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                eprintln!("vk-registry: hub: going on with the enrollment as it is: {e:#}");
                return None;
            }
        }
    }
}

/// Move the enrollment open as `dir`, at `place`, to a sibling of its own,
/// `hub.replaced-<time>`, and return where. Another there by now, as of a `join` of an older
/// release, which takes no [`lock_change`], is left as it is.
fn move_aside(place: &Held, dir: &Dir) -> Result<Held> {
    if !(place.binds(dir)).with_context(|| format!("looking at {}", place.display()))? {
        bail!(
            "the enrollment in {} was replaced or removed meanwhile; what is there is left as \
             it is",
            place.display()
        );
    }
    let stem = format!("{REPLACED}{}", vk_peer::now_secs());
    // A rename onto an empty directory would replace it, hence a name found free.
    let aside = (0..)
        .map(|n| match n {
            0 => place.dir().hold(stem.as_ref()),
            n => place.dir().hold(format!("{stem}.{n}").as_ref()),
        })
        .find(|p| p.stat().is_err())
        .context("no free name to move the enrollment aside to")?;
    place
        .rename(&aside)
        .with_context(|| format!("moving {} aside to {}", place.display(), aside.display()))?;
    Ok(aside)
}

/// Remove the directory at `place` and all it holds; whether there was one.
fn remove(place: &Held) -> Result<bool> {
    let dir = match place.dir().dir(Path::new(place.name())) {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    remove_dir(place, &dir)?;
    Ok(true)
}

/// Remove `dir`, if it is the directory at `place`, and all it holds.
fn remove_dir(place: &Held, dir: &Dir) -> Result<()> {
    let done = vk_fs::remove_tree_in(place.dir().as_fd(), place.name(), dir.as_fd())?;
    if !done.skipped.is_empty() {
        bail!(
            "left in place: {}",
            done.kept(place.dir().shown()).join(", ")
        );
    }
    Ok(())
}

/// Enroll a new key in the directory `dir` with `hub`, and write the enrollment there.
async fn enroll(dir: &Dir, hub: &str, token: String, ca_pem: Option<&[u8]>) -> Result<String> {
    vk_peer::net::check_private_dir(dir)?;
    let identity = Identity::load_or_create_in(dir)?;
    let ask = EnrollRequest {
        signature: identity.sign(&vk_hub_proto::enroll_message(&token, identity.public_key())),
        public_key: vk_hub_proto::to_hex(identity.public_key()),
        token,
        hostname: hostname(),
    };
    let answer: vk_hub_proto::registry::EnrollResponse =
        vk_peer::net::enroll(hub, vk_hub_proto::registry::ENROLL_PATH, ca_pem, &ask).await?;
    if !vk_hub_proto::valid_id(&answer.registry_id) {
        bail!(
            "the hub assigned a malformed registry ID {:?}",
            vk_hub_proto::display_safe(&answer.registry_id)
        );
    }
    if let Some(pem) = ca_pem {
        vk_fs::write_atomic_durable_in(dir.as_fd(), CA_FILE.as_ref(), pem, 0o600)
            .context("keeping the CA")?;
    }
    let enrollment = Enrollment {
        hub: hub.to_string(),
        registry_id: answer.registry_id.clone(),
        ca: ca_pem.is_some(),
    };
    let json = serde_json::to_vec_pretty(&enrollment).context("encoding the enrollment")?;
    vk_fs::write_atomic_durable_in(dir.as_fd(), ENROLLMENT_FILE.as_ref(), &json, 0o600)
        .context("writing the enrollment")?;
    Ok(answer.registry_id)
}

/// `vk-registry leave`: forget the hub. Whether there was an enrollment to forget.
pub fn leave(root: &Path) -> Result<bool> {
    let missing =
        |state: &ServerDir| (state.open()).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    let kept = ServerDir::adopted_at(root, HUB_DIR)?;
    // No `join` moved it aside: that makes the lock's file first.
    let lock = kept.path().with_file_name(CHANGE_LOCK);
    if missing(&state_dir_at(root)?) && !lock.exists() {
        return Ok(false);
    }
    let _change = wait_change(&kept)?;
    let state = state_dir_at(root)?;
    if missing(&state) {
        return Ok(false);
    }
    (state.hold().map_err(Into::into))
        .and_then(|place| remove(&place))
        .with_context(|| format!("removing {}", state.path().display()))
}

/// `enrollment.json`, checked as `join` writes it.
fn read_enrollment(dir: &Dir) -> Result<Enrollment> {
    let path = dir.at(ENROLLMENT_FILE);
    let bytes = vk_peer::net::read_at(&path)?;
    let mut e: Enrollment =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    e.hub = vk_peer::net::normalize_hub_url(&e.hub)?;
    if !vk_hub_proto::valid_id(&e.registry_id) {
        bail!("{} holds a malformed registry ID", path.display());
    }
    Ok(e)
}

/// The host's name, as the hub lists the registry.
fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_default()
}

/// What a serving registry is, from its config: for its inventory and its steering.
#[derive(Clone, Debug)]
pub struct Facts {
    pub listen: String,
    pub tls: bool,
    pub mode: &'static str,
    pub s3: bool,
    pub upstreams: Vec<String>,
    pub max_connections: usize,
    pub settings: HubSettings,
    /// `[[gc.prefix]]`: the windows the hub may lengthen, never shorten.
    pub gc_prefixes: Vec<GcPrefix>,
    /// `[[flat]]`: the flat stores whose prefixes, and those above and below them, the hub may
    /// not bind.
    pub flat: Vec<crate::flat::FlatBinding>,
    /// The config file `serve` read, if any ([`crate::ServerConfig::source`]).
    pub config: Option<crate::config::Source>,
    pub config_hash: String,
}

/// A registry's link to its hub while it serves.
pub(crate) struct Link {
    /// Enrollment path. `vk-registry leave` removes it and `join --replace` replaces it.
    dir: ServerDir,
    /// The link keeps its state and releases only in this directory, even after a rename.
    opened: Dir,
    /// The operator's path of it, for messages.
    path: PathBuf,
    /// Whether the link has logged this replacement.
    replaced_said: AtomicBool,
    /// Whether [`Link::left`] saw a missing enrollment without detecting a replacement.
    missing: AtomicBool,
    enrollment: Enrollment,
    identity: Identity,
    tls: Arc<rustls::ClientConfig>,
    incarnation: String,
    ctx: Facts,
    state: Arc<ServerState>,
    persisted: Mutex<Persisted>,
    /// Woken when the report changed.
    changed: Notify,
    policy: vk_peer::release_key::Policy,
    /// The latest store count.
    usage: Mutex<Option<Usage>>,
    /// Up to [`UNSENT_COUNTS`] pending counts, oldest first.
    unsent: Mutex<VecDeque<Usage>>,
    /// Held while a gc runs, and by an update from recording its trial to its exec, so the
    /// registry never executes a release in the middle of a gc.
    gc_running: tokio::sync::Mutex<()>,
    /// Set while an update hands the registry to its release: the session is closed, and the
    /// state is the release's to change.
    handed_over: tokio::sync::watch::Sender<bool>,
    /// Whether binding the flat stores last asked for failed, to report and retry.
    flat_failed: Mutex<bool>,
    /// Prefixes in the current request if its flat store list was invalid.
    flat_invalid: Mutex<Vec<String>>,
    /// Held while the flat stores are bound.
    flat_binding: Mutex<()>,
}

/// Apply what the hub last asked, by the enrollment a `join` under way leaves.
fn restore(state: &Arc<ServerState>, ctx: &Facts) -> Result<()> {
    let _change = settled(&state.store.root);
    let dir = state_dir(&state.store.root);
    restore_read_only(&dir, state, &ctx.settings);
    restore_prefix_windows(&dir, state, ctx);
    restore_flat(&dir, state, ctx)?;
    restore_token_keys(&dir, state, ctx);
    Ok(())
}

/// Hold the hub link for as long as `serve` runs: wait for an enrollment if there is none,
/// then apply what the hub last asked and keep a session with it. Blocks while a `join` is under
/// way, in a runtime.
pub fn start(state: Arc<ServerState>, ctx: Facts) -> Result<()> {
    restore(&state, &ctx)?;
    // Whatever becomes of the link, which may open on another enrollment or on none.
    let root = state.store.root.clone();
    tokio::spawn(async move {
        while update::outlive_enrollment(&root) {
            tokio::time::sleep(TRIAL_POLL).await;
        }
    });
    tokio::spawn(async move {
        let mut waiting_said = false;
        let link = loop {
            // Looked up again each time, as it can change (`outlive_enrollment`).
            match open(&state_dir(&state.store.root), &state, &ctx) {
                Ok(Some(link)) => break Arc::new(link),
                Ok(None) => {}
                Err(e) => {
                    if !waiting_said {
                        eprintln!("vk-registry: hub: {e:#}");
                        waiting_said = true;
                    }
                }
            }
            tokio::time::sleep(POLL).await;
        };
        eprintln!(
            "vk-registry: hub: managed by {} as registry {}",
            link.enrollment.hub, link.enrollment.registry_id
        );
        // Read once, before the first inventory names the binary by it.
        let _ = tokio::task::spawn_blocking(vk_peer::update::own_sha256).await;
        tokio::spawn(scheduled_gc(link.clone()));
        tokio::spawn(count_usage(link.clone()));
        session::hold(link).await;
    });
    Ok(())
}

/// Make the registry read-only again if the hub last asked so, before `serve` takes a
/// connection, whether or not its link to the hub opens.
fn restore_read_only(dir: &ServerDir, state: &ServerState, settings: &HubSettings) {
    let asked = last_asked(dir)
        .and_then(|(_, applied)| applied)
        .is_some_and(|d| d.read_only == Some(true));
    if asked && settings.allows(ALLOW_READ_ONLY) {
        eprintln!("vk-registry: hub: read-only, as the hub asked");
        state.store.set_read_only(true);
    }
}

/// Open `dir`; a missing one is an `io::Error` of kind `NotFound`, as a missing enrollment is.
fn open_dir(dir: &ServerDir) -> Result<Dir> {
    dir.open()
        .map_err(|e| anyhow::Error::new(e).context(format!("opening {}", dir.path().display())))
}

/// What became of an enrollment open since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// It is where the registry's enrollment is.
    InPlace,
    /// Neither it nor another is there, or that could not be looked at: as while a
    /// `join --replace` makes the next one, which may yet put this one back.
    Unknown,
    /// Removed, or another enrollment is in its place.
    Over,
}

/// How the enrollment open as `opened` stands, whose place is `place`.
fn standing(place: &ServerDir, opened: &Dir) -> Standing {
    if opened.stat().is_ok_and(|st| st.nlink == 0) {
        return Standing::Over;
    }
    let there = open_dir(place).and_then(|dir| Ok((dir.same(opened)?, dir)));
    match there {
        Ok((true, _)) => Standing::InPlace,
        // `join` writes it last.
        Ok((false, dir)) if read_enrollment(&dir).is_ok() => Standing::Over,
        _ => Standing::Unknown,
    }
}

/// The enrollment, and what its hub last asked when the state on disk is that hub's; `None`
/// when the registry is not enrolled. A read that fails otherwise is logged, and taken as
/// not enrolled, or as nothing asked.
fn last_asked(dir: &ServerDir) -> Option<(Enrollment, Option<DesiredState>)> {
    let opened = open_dir(dir).and_then(|dir| Ok((read_enrollment(&dir)?, dir)));
    let (enrollment, dir) = match opened {
        Ok(opened) => opened,
        Err(e) if vk_peer::net::is_not_found(&e) => return None,
        Err(e) => {
            eprintln!("vk-registry: hub: {e:#}");
            return None;
        }
    };
    // Not the delete journal: one that does not parse must not undo a read-only request.
    let applied = match Persisted::load_state(&dir) {
        Ok(p) => p
            .issuer
            .filter(|i| *i == (enrollment.hub.clone(), enrollment.registry_id.clone()))
            .and(p.applied),
        Err(e) => {
            eprintln!("vk-registry: hub: {e:#}");
            None
        }
    };
    Some((enrollment, applied))
}

/// Apply the retention windows the hub last set, before `serve` takes a connection, whether
/// or not its link to the hub opens.
fn restore_prefix_windows(dir: &ServerDir, state: &ServerState, ctx: &Facts) {
    let applied = last_asked(dir).and_then(|(_, applied)| applied);
    state
        .store
        .set_prefix_windows(prefix_windows(ctx, applied.as_ref()).0);
}

/// Restore hub bindings before accepting connections, even when the hub is offline.
/// An open failure stops startup, as for `[[flat]]`. Falling back to tags would hide
/// intervening writes once the flat store opens.
fn restore_flat(dir: &ServerDir, state: &ServerState, ctx: &Facts) -> Result<()> {
    let asked = last_asked(dir).and_then(|(_, applied)| applied?.flat);
    if asked.as_ref().is_some_and(|a| !a.is_empty()) {
        bind_flat(state, ctx, asked.as_deref())
            .context("binding the flat stores the hub asked for")?;
    }
    Ok(())
}

/// The last valid flat store request from the hub the store open on `root` is enrolled with.
pub(crate) fn asked_flat(root: &Arc<Dir>) -> Option<Vec<FlatSetting>> {
    last_asked(&state_dir(root)).and_then(|(_, applied)| applied?.flat)
}

/// Return local bindings followed by permitted hub bindings, and the refused hub prefixes.
/// Refuse an invalid list in full. For a valid, permitted list, refuse only local overlaps.
pub fn flat_bindings(
    own: &[crate::flat::FlatBinding],
    allows: bool,
    asked: Option<&[FlatSetting]>,
) -> (Vec<crate::flat::FlatBinding>, Vec<String>) {
    let asked = asked.unwrap_or_default();
    let mut bound = own.to_vec();
    let mut refused = Vec::new();
    // Only the hub can choose which entries to keep in an invalid list.
    let valid = vk_hub_proto::registry::check_flat(asked).is_ok();
    for s in asked {
        let mine = own
            .iter()
            .any(|o| vk_hub_proto::registry::flat_prefixes_overlap(&o.prefix, &s.prefix));
        if !allows || !valid || mine {
            refused.push(s.prefix.clone());
        } else {
            bound.push(crate::flat::FlatBinding::of_setting(s));
        }
    }
    (bound, refused)
}

/// Bind the config's flat stores and those `asked`, logging what is refused; on failure, the
/// stores bound before stay.
fn bind_flat(state: &ServerState, ctx: &Facts, asked: Option<&[FlatSetting]>) -> Result<()> {
    let (bound, refused) = flat_bindings(&ctx.flat, ctx.settings.allows(ALLOW_FLAT), asked);
    if !refused.is_empty() {
        eprintln!(
            "vk-registry: hub: flat store(s) refused: {}: flat is not in [hub] allow, the list \
             is invalid, or [[flat]] binds the prefix or one above or below it",
            refused.join(", ")
        );
    }
    state.store.bind_flat(bound, crate::flat::Use::Serve)
}

/// Restore the hub's verification keys before `serve` accepts connections,
/// whether or not the connection to the hub succeeds.
fn restore_token_keys(dir: &ServerDir, state: &ServerState, ctx: &Facts) {
    if !ctx.settings.tokens {
        return;
    }
    let Some((enrollment, applied)) = last_asked(dir) else {
        eprintln!(
            "vk-registry: hub: [hub] tokens = true, but this registry is not enrolled; \
             no hub token is taken until it is"
        );
        return;
    };
    let applied = applied.unwrap_or_default();
    let revoked = applied.revoked_subjects.unwrap_or_default();
    let keys = applied.token_keys.unwrap_or_default();
    state.tokens.open(&enrollment.registry_id, keys, &revoked);
}

/// The retention windows under prefixes: the config's `[[gc.prefix]]`, lengthened by what
/// `desired` asks when `[hub] allow` lists gc, and the hub's own on other prefixes when no
/// shorter than the store-wide floor, if the config sets one, nor than the config's closest
/// window covering them. Whether anything the hub asked was refused: a shorter window on a
/// prefix the config lists is not, it leaves the config's in place.
fn prefix_windows(ctx: &Facts, desired: Option<&DesiredState>) -> (Vec<PrefixWindow>, bool) {
    let own: Vec<PrefixWindow> = ctx.gc_prefixes.iter().map(PrefixWindow::from).collect();
    let mut windows = own.clone();
    let asked = desired
        .and_then(|d| d.prefix_retention.as_deref())
        .unwrap_or_default();
    if asked.is_empty() {
        return (windows, false);
    }
    if !ctx.settings.allows(ALLOW_GC) {
        return (windows, true);
    }
    let mut refused = false;
    for r in asked {
        let window = Duration::from_secs(r.retention_hours.saturating_mul(3600));
        let own_prefix = ctx.gc_prefixes.iter().any(|p| p.path == r.prefix);
        // Below its floor otherwise: the store-wide one, if set, and the config's own window
        // on a prefix covering this one, which a sub-prefix must not shorten.
        let floor = crate::prefix_window(&own, &r.prefix)
            .map_or(Duration::ZERO, |w| w.window)
            .max(Duration::from_secs(
                ctx.settings
                    .min_retention_days
                    .unwrap_or(0)
                    .saturating_mul(86_400),
            ));
        if !vk_hub_proto::token::valid_prefix(&r.prefix) || r.retention_hours == 0 {
            refused = true;
        } else if own_prefix {
            // Lengthened, never shortened, and still the config's own.
            if let Some(w) = windows.iter_mut().find(|w| w.prefix == r.prefix) {
                w.window = w.window.max(window);
            }
        } else if window < floor {
            refused = true;
        } else if let Some(w) = windows.iter_mut().find(|w| w.prefix == r.prefix) {
            // Listed twice by the hub: the longer one.
            w.window = w.window.max(window);
        } else {
            windows.push(PrefixWindow {
                prefix: r.prefix.clone(),
                window,
                keep_holds: true,
            });
        }
    }
    (windows, refused)
}

/// The link for an enrolled registry, with what the hub last asked applied; `None` when it
/// is not enrolled.
fn open(dir: &ServerDir, state: &Arc<ServerState>, ctx: &Facts) -> Result<Option<Link>> {
    // Open before reading and check again afterward to reject a change of directory.
    let place = dir;
    let opened = open_dir(place).and_then(|dir| Ok((read_enrollment(&dir)?, dir)));
    let (enrollment, dir) = match opened {
        Ok(opened) => opened,
        Err(e) if vk_peer::net::is_not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let path = place.path();
    vk_peer::net::check_private_dir(&dir)?;
    let identity = Identity::load_in(&dir)?;
    let tls = if enrollment.ca {
        let pem = vk_peer::net::read_at(&dir.at(CA_FILE))?;
        vk_peer::net::client_tls_with(Some((&pem, &path.join(CA_FILE))))?
    } else {
        vk_peer::net::client_tls_with(None)?
    };
    let mut incarnation = [0u8; vk_hub_proto::ID_BYTES];
    vk_peer::fill_random(&mut incarnation)?;
    // Start afresh if state does not parse so the hub can steer the registry again.
    // Saved state is lost: desired state applies only after the hub resends it,
    // commands whose acks the hub has not stored may run again, and any trial is dropped.
    // A release on trial runs unconfirmed and takes no update until `serve` restarts
    // from the installed binary. Return read errors so the next attempt can retry.
    let (mut persisted, mut changed) = match Persisted::load(&dir) {
        Ok(p) => (p, false),
        Err(e) if Persisted::unparsable(&e) => {
            if let Err(set) = Persisted::set_aside(&dir) {
                return Err(set.context(format!("{e:#}")));
            }
            eprintln!("vk-registry: hub: {e:#}; set aside as .unreadable, starting afresh");
            // Saved below, which also makes the rename durable. What still parses is kept.
            (Persisted::load(&dir)?, true)
        }
        Err(e) => return Err(e),
    };
    changed |= persisted.adopt_issuer(&enrollment.hub, &enrollment.registry_id);
    // Left by a restart while a `join --replace` had the enrollment aside, or by one that could
    // not save the trial's end: its release does not run, and nothing else would end it. One
    // that passed is installed by the next start.
    if (persisted.trial.as_ref()).is_some_and(|t| !t.passed() && !vk_peer::trial::runs(&dir, t)) {
        persisted.trial = None;
        changed = true;
    }
    changed |= persisted.fail_interrupted();
    if let Ok(exe) = std::env::current_exe()
        && let Some(installed) =
            vk_peer::trial::installed_after::<Persisted>(persisted.installed.as_deref(), exe, &dir)
    {
        persisted.installed = Some(installed);
        changed = true;
    }
    if !is_at(&dir, place)? {
        bail!("the enrollment in {} is being replaced", path.display());
    }
    if changed {
        persisted.save(&dir)?;
    }
    let policy = ctx.settings.release_policy()?;
    let link = Link {
        dir: place.clone(),
        opened: dir,
        path,
        replaced_said: AtomicBool::new(false),
        missing: AtomicBool::new(false),
        enrollment,
        identity,
        tls,
        incarnation: vk_hub_proto::to_hex(&incarnation),
        ctx: ctx.clone(),
        state: state.clone(),
        persisted: Mutex::new(persisted),
        changed: Notify::new(),
        policy,
        usage: Mutex::new(None),
        unsent: Mutex::new(VecDeque::new()),
        gc_running: tokio::sync::Mutex::new(()),
        handed_over: tokio::sync::watch::channel(false).0,
        flat_failed: Mutex::new(false),
        flat_invalid: Mutex::new(Vec::new()),
        flat_binding: Mutex::new(()),
    };
    // What the hub asked before a restart holds until it asks otherwise.
    let applied = link.persisted().applied.clone();
    if let Some(d) = applied {
        link.apply_effects(&d);
    }
    Ok(Some(link))
}

impl Link {
    fn persisted(&self) -> std::sync::MutexGuard<'_, Persisted> {
        self.persisted.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a different directory now occupies the enrollment path.
    fn replaced(&self) -> bool {
        match is_at(&self.opened, &self.dir) {
            Ok(true) => {
                self.replaced_said.store(false, Ordering::Relaxed);
                false
            }
            Ok(false) => {
                if !self.replaced_said.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "vk-registry: hub: {}; until then it goes on under {}",
                        Replaced(self.path.clone()),
                        self.enrollment.hub
                    );
                }
                true
            }
            Err(_) => false,
        }
    }

    /// Return [`Replaced`] if the enrollment directory has changed.
    fn in_place(&self) -> Result<()> {
        if self.replaced() {
            return Err(Replaced(self.path.clone()).into());
        }
        Ok(())
    }

    /// Change the persisted state with `f`, save it, and wake the session to report. Nothing
    /// changes in memory when the save fails; on disk, the new state may have been published
    /// before its directory failed to sync.
    ///
    /// The link keeps serving its original hub until `serve` restarts. Saving through
    /// the open directory preserves changes if `join --replace` restores the enrollment.
    fn update<R>(&self, f: impl FnOnce(&mut Persisted) -> R) -> Result<R> {
        let out = {
            let mut p = self.persisted();
            if self.is_handed_over() {
                bail!("the registry was handed to the release updating it");
            }
            let mut next = p.clone();
            let out = f(&mut next);
            next.save(&self.opened).with_context(|| {
                format!(
                    "saving the state of the enrollment opened at {}",
                    self.path.display()
                )
            })?;
            *p = next;
            out
        };
        self.changed.notify_one();
        Ok(out)
    }

    /// For state the next start must find, `record` checks for replacement before and
    /// after [`Link::update`]. The second check can fail even if the save succeeded.
    fn record<R>(&self, f: impl FnOnce(&mut Persisted) -> R) -> Result<R> {
        self.in_place()?;
        let out = self.update(f)?;
        self.in_place()?;
        Ok(out)
    }

    fn allows(&self, what: &str) -> bool {
        self.ctx.settings.allows(what)
    }

    /// Leave the session and the state to the release updating the registry: the session
    /// closes, and nothing is saved here until [`Link::take_back`].
    pub(super) fn hand_over(&self) {
        let _p = self.persisted();
        self.handed_over.send_replace(true);
    }

    /// Hold the session and the state again: the release did not take over.
    pub(super) fn take_back(&self) {
        let _p = self.persisted();
        self.handed_over.send_replace(false);
    }

    fn is_handed_over(&self) -> bool {
        *self.handed_over.borrow()
    }

    /// Once the link is handed over, or at once if it is; with `false`, once it is taken back.
    async fn handed_over_is(&self, value: bool) {
        let mut rx = self.handed_over.subscribe();
        // The sender lives as long as the link.
        let _ = rx.wait_for(|v| *v == value).await;
    }

    /// The gc schedule in effect: the hub's, when its config lets it set one.
    fn gc_policy(&self) -> Option<GcPolicy> {
        self.persisted()
            .applied
            .as_ref()
            .and_then(|d| self.taken_gc(d))
    }

    /// The gc schedule `desired` sets, when `[hub] allow` lists gc and the schedule is
    /// within the config's floors.
    fn taken_gc(&self, desired: &DesiredState) -> Option<GcPolicy> {
        desired
            .gc
            .filter(|p| self.allows(ALLOW_GC) && self.ctx.settings.check_gc_policy(p).is_ok())
    }

    /// Make `desired`'s effects real, within what `[hub] allow` lets the hub set.
    fn apply_effects(&self, desired: &DesiredState) {
        if let Some(policy) = &desired.gc
            && self.allows(ALLOW_GC)
            && let Err(why) = self.ctx.settings.check_gc_policy(policy)
        {
            eprintln!("vk-registry: hub: gc schedule refused: {why}");
        }
        let read_only = self.allows(ALLOW_READ_ONLY) && desired.read_only == Some(true);
        if read_only != self.state.store.read_only() {
            eprintln!(
                "vk-registry: hub: {}",
                if read_only {
                    "read-only, as the hub asked"
                } else {
                    "taking writes again"
                }
            );
        }
        self.state.store.set_read_only(read_only);
        self.bind_flat();
        let (windows, refused) = prefix_windows(&self.ctx, Some(desired));
        if refused {
            eprintln!(
                "vk-registry: hub: a retention window on a prefix refused: gc is not in \
                 [hub] allow, or the window is below [hub] min_retention_days or the \
                 [[gc.prefix]] window covering it"
            );
        }
        self.state.store.set_prefix_windows(windows);
        if self.ctx.settings.tokens {
            self.state.tokens.open(
                &self.enrollment.registry_id,
                desired.token_keys.clone().unwrap_or_default(),
                desired.revoked_subjects.as_deref().unwrap_or_default(),
            );
        }
    }

    /// Apply desired state the hub sent, if newer than what was applied.
    fn apply_desired(&self, mut desired: DesiredState) -> Result<()> {
        self.state.in_place()?;
        let previous = self.persisted().applied.clone();
        let newer = previous
            .as_ref()
            .is_none_or(|a| a.generation < desired.generation);
        if !newer {
            return Ok(());
        }
        // No keys sent leaves the keys as they were: tokens already handed out stay good.
        if desired.token_keys.is_none() {
            desired.token_keys = previous.as_ref().and_then(|a| a.token_keys.clone());
        }
        // Nor does a list of revoked subjects left out, or one too long to hold, end a
        // revocation.
        if desired
            .revoked_subjects
            .as_ref()
            .is_some_and(|r| r.len() > MAX_REVOKED_SUBJECTS)
        {
            eprintln!(
                "vk-registry: hub: more than {MAX_REVOKED_SUBJECTS} revoked subjects sent; \
                 keeping those revoked before"
            );
            desired.revoked_subjects = None;
        }
        if desired.revoked_subjects.is_none() {
            desired.revoked_subjects = previous.as_ref().and_then(|a| a.revoked_subjects.clone());
        }
        // Older hubs omit flat stores. An omitted or invalid list preserves the last valid request.
        let invalid = desired
            .flat
            .as_deref()
            .filter(|f| vk_hub_proto::registry::check_flat(f).is_err());
        let invalid: Vec<String> = invalid
            .unwrap_or_default()
            .iter()
            .map(|s| s.prefix.clone())
            .collect();
        if !invalid.is_empty() {
            eprintln!(
                "vk-registry: hub: an invalid list of flat stores refused ({}); keeping the last",
                invalid.join(", ")
            );
            desired.flat = None;
        }
        *self.flat_invalid.lock().unwrap_or_else(|e| e.into_inner()) = invalid;
        if desired.flat.is_none() {
            desired.flat = previous.and_then(|a| a.flat);
        }
        // Kept first, so what takes effect is what a restart applies again.
        self.update(|p| p.applied = Some(desired.clone()))?;
        self.apply_effects(&desired);
        Ok(())
    }

    /// What the registry reports.
    #[cfg(test)]
    fn report(&self) -> Report {
        self.report_of(&self.persisted())
    }

    /// Snapshot the report and outstanding acknowledgments under one lock, a delete's only
    /// for a hub that `stores_deletes`.
    fn report_and_acks(&self, stores_deletes: bool) -> (Report, Vec<CommandAck>) {
        let p = self.persisted();
        (self.report_of(&p), p.unrecorded(stores_deletes))
    }

    /// The journaled answer to a redelivered command, with a report from the same snapshot to
    /// send first, so the hub has a delete's counts before it records the outcome.
    fn journaled(&self, id: &str) -> Option<(Report, CommandAck)> {
        let p = self.persisted();
        let ack = CommandAck {
            id: id.to_string(),
            outcome: p.outcome(id)?.clone(),
        };
        Some((self.report_of(&p), ack))
    }

    fn report_of(&self, p: &Persisted) -> Report {
        let mut refused = Vec::new();
        if let Some(d) = &p.applied {
            if d.read_only == Some(true) && !self.allows(ALLOW_READ_ONLY) {
                refused.push(ALLOW_READ_ONLY.to_string());
            }
            if d.gc.is_some() && self.taken_gc(d).is_none() {
                refused.push(ALLOW_GC.to_string());
            }
            if prefix_windows(&self.ctx, Some(d)).1 {
                refused.push(REFUSED_PREFIX_RETENTION.to_string());
            }
        }
        let asked = p.applied.as_ref().and_then(|d| d.flat.as_deref());
        let (_, mut flat_refused) = flat_bindings(&self.ctx.flat, self.allows(ALLOW_FLAT), asked);
        // Report the whole request as refused even if earlier bindings still serve some prefixes.
        if *self.flat_failed.lock().unwrap_or_else(|e| e.into_inner()) {
            flat_refused = asked
                .unwrap_or_default()
                .iter()
                .map(|s| s.prefix.clone())
                .collect();
        }
        flat_refused.extend(
            self.flat_invalid
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned(),
        );
        if !flat_refused.is_empty() {
            refused.push(ALLOW_FLAT.to_string());
        }
        Report {
            applied: p.applied.as_ref().map(|d| d.generation),
            read_only: self.state.store.read_only(),
            gc: p.applied.as_ref().and_then(|d| self.taken_gc(d)),
            last_gc: p.last_gc.clone(),
            recent_gc: p.recent_gc.clone(),
            update: p.update.clone(),
            refused,
            flat_refused,
            deletes: p.deletes.runs.clone(),
        }
    }

    /// Take `command`: answer one journaled already with its outcome, refuse an expired one
    /// or one `[hub] allow` does not list, a gc below the config's floors, and start the
    /// others. The ack to send now.
    fn command(self: &Arc<Self>, command: Command) -> Result<CommandAck> {
        // Not journaled: the hub sends it again to the registry started next.
        self.state.in_place()?;
        if let Some(outcome) = self.persisted().outcome(&command.id) {
            return Ok(CommandAck {
                id: command.id,
                outcome: outcome.clone(),
            });
        }
        let now = vk_peer::now_secs();
        let outcome = if command.expires_at <= now {
            Outcome::Expired
        } else if !self.allows(command.op.allowed_by()) {
            Outcome::Refused {
                reason: format!(
                    "this registry's [hub] allow does not list {}",
                    command.op.allowed_by()
                ),
            }
        } else {
            match &command.op {
                Operation::Gc {
                    retention_days,
                    grace_days,
                    ..
                } => match self.ctx.settings.check_gc(*retention_days, *grace_days) {
                    Ok(()) => Outcome::Accepted,
                    Err(reason) => Outcome::Refused { reason },
                },
                Operation::Update { .. } => match update::accept(self, &command) {
                    Ok(outcome) => outcome,
                    Err(reason) => Outcome::Refused { reason },
                },
                Operation::DeleteRepository { .. }
                | Operation::DeleteRepositories { .. }
                | Operation::DeleteFlat { .. }
                    if self.persisted().deletes_held() >= MAX_DELETES =>
                {
                    Outcome::Refused {
                        reason: format!(
                            "{MAX_DELETES} deletes are running or awaiting the hub's record of \
                             their outcome"
                        ),
                    }
                }
                Operation::DeleteRepositories { names } if !delete_batch_fits(names) => {
                    Outcome::Refused {
                        reason: format!(
                            "name 1 to {MAX_DELETE_NAMES} repositories, of at most \
                             {MAX_DELETE_BYTES} bytes together"
                        ),
                    }
                }
                Operation::DeleteRepository { .. }
                | Operation::DeleteRepositories { .. }
                | Operation::DeleteFlat { .. } => Outcome::Accepted,
            }
        };
        let (id, op) = (command.id.clone(), command.op.clone());
        self.update(|p| p.journal(&id, op.clone(), command.expires_at, outcome.clone(), now))?;
        if outcome == Outcome::Accepted {
            match op {
                Operation::Gc {
                    retention_days,
                    grace_days,
                    dry_run,
                } => {
                    let (link, id) = (self.clone(), id.clone());
                    tokio::spawn(async move {
                        let run = link
                            .gc(Some(id.clone()), retention_days, grace_days, dry_run)
                            .await;
                        let outcome = match &run.error {
                            None => Outcome::Done,
                            Some(e) => Outcome::Failed { message: e.clone() },
                        };
                        if let Err(e) = link.update(|p| {
                            p.ran_gc(run);
                            p.set_outcome(&id, outcome);
                        }) {
                            eprintln!("vk-registry: hub: {e:#}");
                        }
                    });
                }
                Operation::Update { .. } => update::spawn(self.clone(), command),
                op @ (Operation::DeleteRepository { .. }
                | Operation::DeleteRepositories { .. }
                | Operation::DeleteFlat { .. }) => {
                    let (link, id) = (self.clone(), id.clone());
                    tokio::spawn(async move { link.delete(id, op).await });
                }
            }
        }
        Ok(CommandAck { id, outcome })
    }

    /// Record the outcome and what went, also when it failed part way, then refresh usage.
    async fn delete(&self, id: String, op: Operation) {
        let state = self.state.clone();
        let Some(kind) = op.delete_kind() else {
            return;
        };
        let what = match &op {
            Operation::DeleteFlat { prefix } => format!("deleting flat store files/{prefix}"),
            Operation::DeleteRepository { name } => format!("deleting repository {name}"),
            Operation::DeleteRepositories { names } => {
                format!("deleting {} repositories", names.len())
            }
            Operation::Gc { .. } | Operation::Update { .. } => String::new(),
        };
        let (done, removed) = tokio::task::spawn_blocking(move || {
            let mut removed = Removed::default();
            let done = (state.in_place())
                .and_then(|()| delete(&state.store, &op, &mut removed))
                // Again once done: what went from a store displaced meanwhile is still in the
                // one the registry started next serves.
                .and_then(|()| match state.change_lost(Changed::Image) {
                    true => bail!("the store was replaced or removed at its path meanwhile"),
                    false => Ok(()),
                });
            (done, removed)
        })
        .await
        .unwrap_or_else(|e| (Err(e.into()), Removed::default()));
        let Removed {
            counts: (removed, bytes_freed),
            repositories,
        } = removed;
        let outcome = match &done {
            Ok(()) => {
                eprintln!(
                    "vk-registry: hub: {what}: {removed} removed, {bytes_freed} bytes freed \
                     (command {id})"
                );
                Outcome::Done
            }
            Err(e) => {
                let mut message = format!("{e:#}");
                if repositories > 1 {
                    message.push_str(&format!(
                        " (after deleting {repositories} repositories, {removed} tag(s))"
                    ));
                } else if removed > 0 {
                    message.push_str(&match kind {
                        DeleteKind::Repository => format!(" (after deleting {removed} tag(s))"),
                        DeleteKind::Flat => {
                            format!(" (after deleting {removed} object(s), {bytes_freed} bytes)")
                        }
                    });
                }
                eprintln!("vk-registry: hub: {what} failed (command {id}): {message}");
                Outcome::Failed {
                    message: cut(message, MAX_DELETE_MESSAGE),
                }
            }
        };
        if let Err(e) = self.update(|p| {
            if done.is_ok() || removed > 0 || repositories > 0 {
                p.add_delete(DeleteRun {
                    command: id.clone(),
                    at: vk_peer::now_secs(),
                    kind,
                    removed,
                    repositories,
                    bytes_freed,
                });
            }
            p.set_outcome(&id, outcome);
        }) {
            eprintln!("vk-registry: hub: {e:#}");
        }
        self.refresh_usage().await;
    }

    /// Run gc on the store, as `vk-registry gc` does, for `command` or the schedule, and
    /// refresh the usage.
    async fn gc(
        &self,
        command: Option<String>,
        retention_days: u64,
        grace_days: u64,
        dry_run: bool,
    ) -> GcRun {
        let _running = self.gc_running.lock().await;
        let state = self.state.clone();
        let at = vk_peer::now_secs();
        eprintln!(
            "vk-registry: hub: gc{} (retention {retention_days} days, grace {grace_days})",
            if dry_run { " dry run" } else { "" }
        );
        let started = Instant::now();
        let report = tokio::task::spawn_blocking(move || {
            state.in_place()?;
            let store = &state.store;
            let (retention, grace) = (
                Duration::from_secs(retention_days.saturating_mul(86_400)),
                Duration::from_secs(grace_days.saturating_mul(86_400)),
            );
            let report = store.gc(retention, grace, dry_run).and_then(|mut r| {
                if let Some(artifacts) = store.artifacts() {
                    let a = artifacts
                        .gc(retention, grace, dry_run)
                        .context("collecting the artifact store")?;
                    r.add(&a);
                }
                Ok(r)
            });
            let flat = if dry_run {
                (0, Vec::new())
            } else {
                evict_flat(store)
            };
            report.map(|r| (r, flat))
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r);
        let (report, flat_freed, flat_errors) = match report {
            Ok((r, (freed, errors))) => (Ok(r), freed, errors),
            Err(e) => (Err(e), 0, Vec::new()),
        };
        eprintln!(
            "vk-registry: hub: {}",
            gc_outcome(&report, dry_run, started.elapsed())
        );
        let run = match report {
            Ok(r) => GcRun {
                command,
                at,
                dry_run,
                tags_dropped: r.tags_dropped as u64,
                manifests_dropped: r.manifests_dropped as u64,
                blobs_dropped: r.blobs_dropped as u64,
                bytes_freed: r.bytes_freed + flat_freed,
                uploads_dropped: r.uploads_dropped as u64,
                blobs_leased: r.blobs_leased as u64,
                error: (!flat_errors.is_empty()).then(|| flat_errors.join("; ")),
            },
            Err(e) => GcRun {
                command,
                at,
                dry_run,
                error: Some(format!("{e:#}")),
                ..GcRun::default()
            },
        };
        self.refresh_usage().await;
        run
    }

    /// Bind the config's flat stores and those of the saved request, recording whether that
    /// failed for the report and [`Link::retry_flat`].
    fn bind_flat(&self) {
        // The request is read under the lock, so a retry cannot publish one older than the
        // binding before it.
        let _binding = self.flat_binding.lock().unwrap_or_else(|e| e.into_inner());
        let asked = self
            .persisted()
            .applied
            .as_ref()
            .and_then(|d| d.flat.clone());
        let failed = match bind_flat(&self.state, &self.ctx, asked.as_deref()) {
            Ok(()) => false,
            Err(e) => {
                eprintln!("vk-registry: hub: binding the flat stores the hub asked for: {e:#}");
                true
            }
        };
        let mut was = self.flat_failed.lock().unwrap_or_else(|e| e.into_inner());
        if *was != failed {
            *was = failed;
            self.changed.notify_one();
        }
    }

    /// Retry the saved request after a binding failure. The store may now be available.
    async fn retry_flat(self: &Arc<Self>) {
        if !*self.flat_failed.lock().unwrap_or_else(|e| e.into_inner()) {
            return;
        }
        let link = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || {
            // Nothing is made in a store displaced: the registry is ending.
            if link.state.displaced().is_none() {
                link.bind_flat();
            }
        })
        .await;
    }

    /// Count the store again, as `vk-registry status` does.
    async fn refresh_usage(&self) {
        let store = self.state.store.clone();
        // Sample the saved generation before counting. Flat bindings may still be changing.
        let applied = self.persisted().applied.as_ref().map(|d| d.generation);
        let own = self.ctx.flat.clone();
        match tokio::task::spawn_blocking(move || {
            store
                .stats()
                .map(|stats| usage_of(&stats, store.flat().usage(), &own))
        })
        .await
        {
            Ok(Ok(mut usage)) => {
                usage.applied = applied;
                let mut last = self.usage.lock().unwrap_or_else(|e| e.into_inner());
                let at_ms = count_ms(now_ms(), last.as_ref().and_then(|u| u.at_ms));
                (usage.at, usage.at_ms) = (at_ms / 1000, Some(at_ms));
                hold(
                    &mut self.unsent.lock().unwrap_or_else(|e| e.into_inner()),
                    usage.clone(),
                );
                *last = Some(usage);
                drop(last);
                self.changed.notify_one();
            }
            Ok(Err(e)) => eprintln!("vk-registry: hub: counting the store: {e:#}"),
            Err(e) => eprintln!("vk-registry: hub: counting the store: {e}"),
        }
    }

    /// `vk-registry leave` unlinks the directory, so saves fail even after an immediate
    /// `join`. During `join --replace` the path can briefly disappear or point to an
    /// empty directory, and the original may return. Require two consecutive misses
    /// unless the open directory is already unlinked. A replacement resets the count.
    fn left(&self) -> bool {
        if self.opened.stat().is_ok_and(|st| st.nlink == 0) {
            return true;
        }
        let none = matches!(open_dir(&self.dir).and_then(|dir| read_enrollment(&dir)), Err(e) if vk_peer::net::is_not_found(&e));
        if !none || self.replaced() {
            self.missing.store(false, Ordering::Relaxed);
            return false;
        }
        self.missing.swap(true, Ordering::Relaxed)
    }

    /// Take no more hub tokens: the hub no longer knows this registry, or it left the hub.
    /// The keys also go from the persisted state, so a restart takes none either; after a
    /// `leave` there is no state left to change.
    fn close_tokens(&self) {
        self.state.tokens.close();
        if self.left() {
            return;
        }
        if let Err(e) = self.update(|p| {
            if let Some(d) = &mut p.applied {
                d.token_keys = None;
            }
        }) {
            eprintln!("vk-registry: hub: {e:#}");
        }
    }

    fn usage(&self) -> Option<Usage> {
        self.usage.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The oldest pending count, left queued until [`Link::count_sent`].
    fn next_count(&self) -> Option<Usage> {
        (self
            .unsent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .front())
        .cloned()
    }

    /// Dequeue `count` once it is sent.
    fn count_sent(&self, count: &Usage) {
        sent(
            &mut self.unsent.lock().unwrap_or_else(|e| e.into_inner()),
            count,
        );
    }

    fn inventory(&self) -> Inventory {
        Inventory {
            hostname: hostname(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            sha256: vk_peer::update::known_sha256(),
            listen: self.ctx.listen.clone(),
            tls: self.ctx.tls,
            mode: self.ctx.mode.to_string(),
            webdav: false,
            upstreams: self.ctx.upstreams.clone(),
            store: self.state.store.root.shown().display().to_string(),
            store_size_bytes: self.state.store.space().map_or(0, |s| s.0),
            config_hash: self.ctx.config_hash.clone(),
            allow: self.ctx.settings.allow.clone(),
            requires_signed: self.policy.required(),
            tokens: self.ctx.settings.tokens,
            revokes_subjects: true,
            job_claims: true,
            pipeline_sources: true,
            shares_images: self.state.store.artifacts().is_some(),
            artifacts: self.state.store.artifacts().is_some(),
            shares: self.state.store.artifacts().is_some(),
            shares_any_protection: self.state.store.artifacts().is_some(),
            files_put: true,
            s3: self.ctx.s3,
            flat: true,
            min_retention_days: Some(self.ctx.settings.min_retention_days.unwrap_or(0)),
            gc_prefixes: self
                .ctx
                .gc_prefixes
                .iter()
                .take(MAX_NAMES)
                .map(|p| PrefixRetention {
                    prefix: p.path.clone(),
                    retention_hours: p.retention_hours,
                })
                .collect(),
            gc_prefixes_incomplete: self.ctx.gc_prefixes.len() > MAX_NAMES,
            hour_windows: true,
            host: Some(vk_peer::host::host()),
            store_device: vk_peer::host::device_of(&*self.state.store.root)
                .map(|(major, minor)| format!("{major}:{minor}")),
            deletes: true,
        }
    }

    fn heartbeat(&self) -> Heartbeat {
        let uploads = self.state.store.dir_files(Path::new("uploads")).len();
        let free = self.state.store.space().map(|s| s.1);
        Heartbeat {
            connections: u32::try_from(self.state.store.connections()).unwrap_or(u32::MAX),
            max_connections: u32::try_from(self.ctx.max_connections).unwrap_or(u32::MAX),
            uploads: u32::try_from(uploads).unwrap_or(u32::MAX),
            locks: u32::try_from(self.state.locks.held_count()).unwrap_or(u32::MAX),
            store_free_bytes: free.unwrap_or(0),
            store_unreadable: free.is_none(),
            mem_available_mib: vk_peer::host::mem_available_mib(),
            usage: vk_peer::host::usage(
                &vk_peer::host::device_of(&*self.state.store.root)
                    .into_iter()
                    .collect(),
            ),
        }
    }
}

/// What a delete removed, also when it failed part way.
#[derive(Default)]
struct Removed {
    /// The tags or objects removed, and the bytes freed.
    counts: (u64, u64),
    /// The repositories deleted whole.
    repositories: u64,
}

/// The most failures a [`Operation::DeleteRepositories`] outcome names.
const FAILURES_NAMED: usize = 5;

/// The longest message a failed delete's outcome keeps, in bytes, so its journal stays small.
const MAX_DELETE_MESSAGE: usize = 1024;

/// `text` cut to at most `max` bytes on a character boundary, ending in `…` when cut.
fn cut(mut text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max - '…'.len_utf8();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text.push('…');
    text
}

/// Run a delete, adding what it removed to `removed`, also when it fails part way. Deleting
/// several repositories goes on past a failure, which then names the repositories left.
fn delete(store: &crate::Store, op: &Operation, removed: &mut Removed) -> Result<()> {
    let mut repository = |name: &str| -> Result<()> {
        if !store.delete_repository(name, &mut removed.counts.0)? {
            bail!("there is no repository {name}");
        }
        removed.repositories += 1;
        Ok(())
    };
    match op {
        Operation::DeleteRepository { name } => repository(name),
        Operation::DeleteRepositories { names } => {
            let failed: Vec<String> = names
                .iter()
                .filter_map(|name| repository(name).err().map(|e| format!("{name}: {e:#}")))
                .collect();
            if failed.is_empty() {
                return Ok(());
            }
            let mut message = format!(
                "{} of {} repositories not deleted: {}",
                failed.len(),
                names.len(),
                failed[..failed.len().min(FAILURES_NAMED)].join("; ")
            );
            if failed.len() > FAILURES_NAMED {
                message.push_str(&format!("; and {} more", failed.len() - FAILURES_NAMED));
            }
            bail!("{message}")
        }
        Operation::DeleteFlat { prefix } => match store.flat().clear(prefix, &mut removed.counts) {
            Some(cleared) => cleared,
            None => bail!("no flat store is bound at files/{prefix}"),
        },
        Operation::Gc { .. } | Operation::Update { .. } => bail!("not a delete"),
    }
}

/// A panic in the gc task is logged as a failed run.
fn gc_outcome(report: &Result<crate::GcReport>, dry_run: bool, took: Duration) -> String {
    let took = took.as_secs_f64();
    let gc = if dry_run { "gc dry run" } else { "gc" };
    match report {
        Ok(r) => {
            let mut line = format!(
                "{gc} done in {took:.1} s: {}; held the store lock exclusive for {} ms at most",
                r.dropped(dry_run),
                r.longest_hold.as_millis(),
            );
            if r.blobs_leased > 0 {
                line += &format!(
                    "; kept {} leased blob(s) ({:.1} MiB) that running builds read",
                    r.blobs_leased,
                    r.bytes_leased as f64 / f64::from(1u32 << 20),
                );
            }
            line
        }
        Err(e) => format!("{gc} failed after {took:.1} s: {e:#}"),
    }
}

/// Log objects and bytes evicted per store and any errors. Return freed bytes and errors
/// for the hub's gc report.
fn evict_flat(store: &crate::Store) -> (u64, Vec<String>) {
    let (mut freed, mut errors) = (0, Vec::new());
    for e in store.flat().evict() {
        match e.outcome {
            Ok(crate::flat::Eviction::Done(r)) => {
                eprintln!(
                    "vk-registry: hub: gc: flat {}: evicted {} object(s), {} bytes",
                    e.prefix, r.evicted, r.freed
                );
                freed += r.freed;
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!("vk-registry: hub: gc: flat {}: {err:#}", e.prefix);
                errors.push(format!("flat {}: {err:#}", e.prefix));
            }
        }
    }
    (freed, errors)
}

/// Build the hub's usage report. `own` lists flat stores bound by the registry's config.
fn usage_of(
    s: &crate::StoreStats,
    flat: Vec<crate::flat::AreaUsage>,
    own: &[crate::flat::FlatBinding],
) -> Usage {
    let mut repos: Vec<_> = s
        .repos
        .iter()
        .map(|r| vk_hub_proto::registry::RepoUsage {
            name: r.name.clone(),
            tags: r.tags as u64,
            bytes: r.logical_bytes,
            manifests: Some(r.manifests as u64),
            blobs: Some(r.members as u64),
        })
        // Empty repositories must not displace entries in the size ranking.
        .filter(|r: &vk_hub_proto::registry::RepoUsage| !r.is_empty())
        .collect();
    repos.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    let repos_truncated = repos.len() > vk_hub_proto::registry::MAX_REPOS;
    repos.truncate(vk_hub_proto::registry::MAX_REPOS);
    let areas = flat.len();
    let mut flat: Vec<_> = flat
        .into_iter()
        .filter_map(|a| match a.usage {
            Ok(u) => {
                let u = u.unwrap_or_default();
                Some(vk_hub_proto::registry::FlatUsage {
                    config: Some(own.iter().any(|o| o.prefix == a.prefix)),
                    prefix: a.prefix,
                    objects: u.objects,
                    bytes: u.bytes,
                    cap: a.cap,
                    evict_to_percent: Some((a.evict_to * 100.0).round() as u8),
                    durable: Some(a.durable),
                })
            }
            Err(e) => {
                eprintln!("vk-registry: hub: counting flat {}: {e:#}", a.prefix);
                None
            }
        })
        .collect();
    let flat_unreadable = Some(flat.len() < areas);
    let flat_more = flat.len() > vk_hub_proto::registry::MAX_NAMES;
    flat.truncate(vk_hub_proto::registry::MAX_NAMES);
    Usage {
        at: vk_peer::now_secs(),
        at_ms: None,
        blobs: (s.identity_blobs + s.zstd_blobs) as u64,
        stored_bytes: s.identity_bytes + s.zstd_bytes,
        referenced_bytes: s.referenced_ondisk,
        tags: s.total_tags as u64,
        manifests: s.total_manifests as u64,
        repos,
        repos_truncated,
        // The caller supplies the generation sampled before the count.
        applied: None,
        flat,
        flat_unreadable,
        flat_more,
    }
}

/// Hold `count` for the session, dropping the oldest past [`UNSENT_COUNTS`].
fn hold(unsent: &mut VecDeque<Usage>, count: Usage) {
    if unsent.len() >= UNSENT_COUNTS {
        unsent.pop_front();
    }
    unsent.push_back(count);
}

/// Dequeue `count` if it is still the oldest: overflow may have dropped it during its send.
fn sent(unsent: &mut VecDeque<Usage>, count: &Usage) {
    if unsent.front() == Some(count) {
        unsent.pop_front();
    }
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Advance the timestamp for same-second counts. Use wall time if it falls at least a second
/// behind the previous timestamp.
fn count_ms(now_ms: u64, previous: Option<u64>) -> u64 {
    match previous {
        Some(p) if now_ms <= p && p - now_ms < 1000 => p + 1,
        _ => now_ms,
    }
}

/// Run gc on the schedule the hub set, as long as `serve` runs.
async fn scheduled_gc(link: Arc<Link>) {
    loop {
        tokio::time::sleep(POLL).await;
        // The hub's gc schedule expires when the registry leaves.
        if link.left() {
            return;
        }
        let Some(policy) = link.gc_policy() else {
            continue;
        };
        let now = vk_peer::now_secs();
        let due = link
            .persisted()
            .scheduled_gc_at
            .is_none_or(|at| now.saturating_sub(at) >= policy.every_secs);
        if !due {
            continue;
        }
        let run = link
            .gc(None, policy.retention_days, policy.grace_days, false)
            .await;
        if let Err(e) = link.update(|p| {
            p.scheduled_gc_at = Some(now);
            p.ran_gc(run);
        }) {
            eprintln!("vk-registry: hub: {e:#}");
        }
    }
}

/// Retry failed bindings before counting usage. The session sends the latest count.
/// While `serve` runs, wait [`USAGE_EVERY`] between counts.
async fn count_usage(link: Arc<Link>) {
    loop {
        link.retry_flat().await;
        link.refresh_usage().await;
        tokio::time::sleep(USAGE_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(root: &Path) -> ServerDir {
        state_dir_at(root).unwrap()
    }

    /// The enrollment of the store at `root`, moved aside.
    fn moved_aside(root: &Path) -> Held {
        let home = home(root);
        move_aside(&home.hold().unwrap(), &home.open().unwrap()).unwrap()
    }

    /// Wait for `thread` to wait for the lock on the file `held`, which the kernel lists as
    /// `->`. It fails with `early` if the thread ends first.
    fn wait_locked<T>(thread: &std::thread::JoinHandle<T>, held: &Path, early: &str) {
        use std::os::unix::fs::MetadataExt;
        let ino = format!(":{} ", std::fs::metadata(held).unwrap().ino());
        let deadline = Instant::now() + Duration::from_secs(60);
        while !std::fs::read_to_string("/proc/locks")
            .unwrap()
            .lines()
            .any(|l| l.contains("->") && l.contains(&ino))
        {
            assert!(!thread.is_finished(), "{early}");
            assert!(Instant::now() < deadline, "nothing waits");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// [`join`] `root` anew with the hub at `at`, on a thread of its own.
    fn joining(root: &Path, at: std::net::SocketAddr) -> std::thread::JoinHandle<Result<Joined>> {
        // As `main` does, for the enrollment's client.
        let _ = vk_tls::install_default();
        let root = root.to_path_buf();
        std::thread::spawn(move || {
            let token = vk_peer::net::TokenSource::Literal("t".into());
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(join(&root, &format!("http://{at}"), &token, None, true))
        })
    }

    /// Answer the enrollment asked for on `conn`: with `id`, or refused.
    fn answer(mut conn: std::net::TcpStream, id: Option<&str>) {
        use std::io::{Read, Write};
        let mut asked = Vec::new();
        // The body is JSON, and ends with it.
        while !asked.ends_with(b"}") {
            let mut buf = [0; 4096];
            let n = conn.read(&mut buf).unwrap();
            assert_ne!(n, 0, "cut short");
            asked.extend_from_slice(&buf[..n]);
        }
        let (status, body) = match id {
            Some(id) => ("200 OK", format!("{{\"registry_id\":\"{id}\"}}")),
            None => ("403 Forbidden", String::new()),
        };
        let len = body.len();
        write!(
            conn,
            "HTTP/1.1 {status}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}"
        )
        .unwrap();
    }

    /// A fresh store `tag`, enrolled with a hub it never reaches.
    fn enrolled(tag: &str) -> PathBuf {
        let root = crate::testtmp::root().join(format!("registry-link-{tag}"));
        let _ = std::fs::remove_dir_all(&root);
        enrolled_at(&dir(&root));
        root
    }

    /// Make an enrollment in the hub directory `dir`.
    pub(super) fn enrolled_at(dir: &Path) {
        vk_peer::net::create_dir(dir).unwrap();
        Identity::load_or_create(dir).unwrap();
        let enrollment = Enrollment {
            hub: "https://hub.invalid".into(),
            registry_id: "0".repeat(32),
            ca: false,
        };
        std::fs::write(
            dir.join(ENROLLMENT_FILE),
            serde_json::to_vec(&enrollment).unwrap(),
        )
        .unwrap();
    }

    /// The state `serve` builds over the store at `root`.
    fn server_state(root: &Path) -> Arc<ServerState> {
        state_over(crate::Store::new(root.to_path_buf()).unwrap())
    }

    fn state_over(store: crate::Store) -> Arc<ServerState> {
        Arc::new(ServerState {
            store: Arc::new(store),
            upstreams: Vec::new(),
            locks: crate::lock::LockManager::new(),
            auth: crate::Authenticator::Shared(crate::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        })
    }

    /// The link `serve` opens on `root`, configured with `settings`.
    fn open_link(root: &Path, settings: HubSettings) -> Arc<Link> {
        let state = server_state(root);
        Arc::new(
            open(
                &state_dir(&state.store.root),
                &state,
                &facts(settings, Vec::new()),
            )
            .unwrap()
            .unwrap(),
        )
    }

    fn link(tag: &str, settings: HubSettings) -> Arc<Link> {
        open_link(&enrolled(tag), settings)
    }

    fn allowing_gc() -> HubSettings {
        HubSettings {
            allow: vec![ALLOW_GC.into()],
            ..HubSettings::default()
        }
    }

    fn schedule(every_secs: u64, retention_days: u64, grace_days: u64) -> DesiredState {
        DesiredState {
            generation: every_secs + retention_days + grace_days,
            read_only: None,
            gc: Some(GcPolicy {
                every_secs,
                retention_days,
                grace_days,
            }),
            token_keys: None,
            prefix_retention: None,
            revoked_subjects: None,
            flat: None,
        }
    }

    #[test]
    fn a_gc_schedule_below_the_floors_is_refused_and_reported() {
        let link = link("schedule", allowing_gc());
        for refused in [
            schedule(0, 30, 1),
            schedule(3600, 0, 1),
            schedule(3600, 7, 0),
        ] {
            link.apply_desired(refused).unwrap();
            let report = link.report();
            assert_eq!(report.gc, None);
            assert_eq!(report.refused, vec![ALLOW_GC.to_string()]);
            assert_eq!(link.gc_policy(), None);
        }
        // No retention floor unless the config sets one.
        let taken = DesiredState {
            generation: u64::MAX,
            ..schedule(3600, 1, 1)
        };
        link.apply_desired(taken.clone()).unwrap();
        let report = link.report();
        assert_eq!(report.gc, taken.gc);
        assert!(report.refused.is_empty());
        assert_eq!(link.gc_policy(), taken.gc);
    }

    #[tokio::test]
    async fn a_gc_command_below_the_floors_is_refused() {
        let settings = HubSettings {
            min_retention_days: Some(30),
            min_grace_days: 2,
            ..allowing_gc()
        };
        let link = link("command", settings);
        let gc = |id: &str, retention_days, grace_days| Command {
            id: id.into(),
            expires_at: u64::MAX,
            op: Operation::Gc {
                retention_days,
                grace_days,
                dry_run: true,
            },
        };
        for (id, retention, grace, floor) in [
            ("a", 29, 2, "min_retention_days = 30"),
            ("b", 30, 1, "min_grace_days = 2"),
        ] {
            let ack = link.command(gc(id, retention, grace)).unwrap();
            let Outcome::Refused { reason } = ack.outcome else {
                panic!("{id}: {:?}", ack.outcome);
            };
            assert!(reason.contains(floor), "{reason}");
        }
        let ack = link.command(gc("c", 30, 2)).unwrap();
        assert_eq!(ack.outcome, Outcome::Accepted);
    }

    /// A gc the hub runs collects the artifact store too, and counts what it dropped there.
    #[tokio::test]
    async fn a_hub_gc_collects_the_artifact_store_too() {
        let root = enrolled("gc-artifacts");
        let link = open_link(&root, allowing_gc());
        let spec = crate::artifacts::ArtifactsSpec {
            root: root.with_extension("artifacts"),
            cap: 1 << 30,
            publish: Vec::new(),
            ..Default::default()
        };
        let artifacts = Arc::new(crate::artifacts::Artifacts::open(&spec, &root).unwrap());
        assert!(!link.inventory().artifacts);
        link.state
            .store
            .bind_artifacts(Arc::clone(&artifacts))
            .unwrap();
        assert!(link.inventory().artifacts);
        let digest = artifacts.store().put_blob(b"nothing reaches this").unwrap();
        let run = link.gc(None, 0, 0, false).await;
        assert_eq!(run.error, None);
        assert_eq!(run.blobs_dropped, 1);
        assert!(
            !artifacts
                .store()
                .has_blob(crate::digest_hex(&digest).unwrap())
        );
    }

    /// A delete runs only with delete in `[hub] allow`. A repository's tags go, as do a flat
    /// store's objects, and the report says what each removed; a prefix bound to no store
    /// fails. Deleting several repositories goes past one that fails, and names it.
    #[tokio::test]
    async fn deletes_run_when_allowed_and_report_what_they_removed() {
        use crate::flat::FlatBinding;
        use vk_hub_proto::registry::ALLOW_DELETE;
        let refusing = link("delete-refused", allowing_gc());
        let delete = |id: &str, op: Operation| Command {
            id: id.into(),
            expires_at: u64::MAX,
            op,
        };
        let repository = || Operation::DeleteRepository {
            name: "team/app".into(),
        };
        let ack = refusing.command(delete("r", repository())).unwrap();
        let Outcome::Refused { reason } = ack.outcome else {
            panic!("{:?}", ack.outcome);
        };
        assert!(reason.contains("does not list delete"), "{reason}");

        let root = enrolled("delete");
        let settings = HubSettings {
            allow: vec![ALLOW_DELETE.into()],
            ..HubSettings::default()
        };
        let ctx = Facts {
            flat: vec![FlatBinding::new("cache", 1 << 30)],
            ..facts(settings, Vec::new())
        };
        let state = server_state(&root);
        state
            .store
            .bind_flat(ctx.flat.clone(), crate::flat::Use::Serve)
            .unwrap();
        let link = Arc::new(open(&home(&root), &state, &ctx).unwrap().unwrap());
        assert!(link.inventory().deletes);
        for repo in ["team/app", "team/odd", "team/b1", "team/b2"] {
            state
                .store
                .put_manifest(repo, "v1", crate::DEFAULT_MANIFEST_TYPE, b"{}")
                .unwrap();
        }
        std::fs::create_dir(root.join("repos/team/odd/tags/nested")).unwrap();
        // Another instance of the area, as another process would hold.
        let area = std::fs::canonicalize(&root).unwrap().join("flat/cache");
        let other =
            crate::flatstore::FlatStore::open(&area, crate::flatstore::Options::default()).unwrap();
        for key in ["a", "b"] {
            other.put(key.as_bytes(), &mut &b"four"[..]).unwrap();
        }
        let ended = |id: &str| {
            let link = link.clone();
            let id = id.to_string();
            async move {
                let deadline = std::time::Instant::now() + Duration::from_secs(60);
                loop {
                    let outcome = link.persisted().outcome(&id).unwrap().clone();
                    if outcome != Outcome::Accepted {
                        return outcome;
                    }
                    assert!(std::time::Instant::now() < deadline, "{id} did not end");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        };
        let flat = |prefix: &str| Operation::DeleteFlat {
            prefix: prefix.into(),
        };
        let odd = Operation::DeleteRepository {
            name: "team/odd".into(),
        };
        let many = Operation::DeleteRepositories {
            names: ["team/b1", "team/none", "team/b2"].map(String::from).into(),
        };
        let too_many = Operation::DeleteRepositories {
            names: vec!["team/b1".into(); MAX_DELETE_NAMES + 1],
        };
        let too_long = Operation::DeleteRepositories {
            names: vec!["a".repeat(vk_hub_proto::registry::MAX_REPOSITORY_LEN); 65],
        };
        for (id, op) in [("big", too_many), ("long", too_long)] {
            let Outcome::Refused { reason } = link.command(delete(id, op)).unwrap().outcome else {
                panic!("too many repositories at once were taken");
            };
            assert!(reason.contains("name 1 to"), "{reason}");
        }
        for (id, op) in [
            ("repo", repository()),
            ("flat", flat("cache")),
            ("none", flat("unbound")),
            ("odd", odd),
            ("many", many),
        ] {
            assert_eq!(
                link.command(delete(id, op)).unwrap().outcome,
                Outcome::Accepted
            );
        }
        assert_eq!(ended("repo").await, Outcome::Done);
        assert_eq!(ended("flat").await, Outcome::Done);
        let Outcome::Failed { message } = ended("none").await else {
            panic!("a store not bound was deleted");
        };
        assert!(message.contains("no flat store"), "{message}");
        let Outcome::Failed { message } = ended("odd").await else {
            panic!("a repository holding a directory was deleted");
        };
        assert!(message.contains("not a file"), "{message}");
        let Outcome::Failed { message } = ended("many").await else {
            panic!("a missing repository among several went unreported");
        };
        assert!(
            message.contains("1 of 3 repositories not deleted: team/none: there is no")
                && message.contains("after deleting 2 repositories, 2 tag(s)"),
            "{message}"
        );
        for gone in ["team/b1", "team/b2"] {
            assert!(state.store.get_manifest(gone, "v1").unwrap().is_none());
        }
        assert!(root.join("repos/team/odd/tags/v1").is_file());
        assert!(
            state
                .store
                .get_manifest("team/app", "v1")
                .unwrap()
                .is_none()
        );
        other.sync().unwrap();
        assert!(!other.contains(b"a").unwrap());
        link.apply_desired(DesiredState {
            generation: 5,
            ..DesiredState::default()
        })
        .unwrap();
        link.refresh_usage().await;
        assert_eq!(link.usage().unwrap().applied, Some(5));
        // A redelivered delete is answered after a report carrying its counts.
        let (report, ack) = link.journaled("repo").unwrap();
        assert_eq!(ack.outcome, Outcome::Done);
        assert!(report.deletes.iter().any(|d| d.command == "repo"));
        assert!(link.journaled("unknown").is_none());
        // The same snapshot includes the counts for these completed deletes.
        let (report, acks) = link.report_and_acks(true);
        for ack in acks.iter().filter(|a| a.outcome == Outcome::Done) {
            assert!(
                report.deletes.iter().any(|d| d.command == ack.id),
                "{ack:?}"
            );
        }
        let mut runs: Vec<_> = link
            .report()
            .deletes
            .into_iter()
            .map(|d| (d.command, d.removed, d.repositories, d.bytes_freed))
            .collect();
        runs.sort();
        assert_eq!(
            runs,
            [
                ("flat".into(), 2, 0, 8),
                ("many".into(), 2, 2, 0),
                ("repo".into(), 1, 1, 0)
            ]
        );
    }

    fn delete_flat() -> Operation {
        Operation::DeleteFlat {
            prefix: "cache".into(),
        }
    }

    /// No more deletes are taken than a report carries the counts of: a place is freed when
    /// the hub stores a delete's outcome, not by a refusal.
    #[tokio::test]
    async fn deletes_past_what_a_report_carries_are_refused() {
        let link = link(
            "delete-cap",
            HubSettings {
                allow: vec![vk_hub_proto::registry::ALLOW_DELETE.into()],
                ..HubSettings::default()
            },
        );
        link.update(|p| {
            for i in 0..MAX_DELETES {
                let id = format!("d{i}");
                p.journal(&id, delete_flat(), u64::MAX, Outcome::Done, 0);
                p.add_delete(DeleteRun {
                    command: id,
                    ..DeleteRun::default()
                });
            }
        })
        .unwrap();
        let delete = Command {
            id: "one-more".into(),
            expires_at: u64::MAX,
            op: delete_flat(),
        };
        let Outcome::Refused { reason } = link.command(delete.clone()).unwrap().outcome else {
            panic!("a delete past the cap was taken");
        };
        assert!(reason.contains("64 deletes"), "{reason}");
        assert!(link.persisted().outcome("one-more").is_some());
        let refused = Command {
            id: "refused".into(),
            ..delete.clone()
        };
        assert!(matches!(
            link.command(refused).unwrap().outcome,
            Outcome::Refused { .. }
        ));
        link.update(|p| {
            p.recorded(&CommandAck {
                id: "d0".into(),
                outcome: Outcome::Done,
            })
        })
        .unwrap();
        let again = Command {
            id: "another".into(),
            ..delete
        };
        assert_eq!(link.command(again).unwrap().outcome, Outcome::Accepted);
    }

    /// What an untagged repository holds is reported, empty ones are not, and a list cut
    /// short says so.
    #[test]
    fn usage_lists_what_each_repository_holds() {
        use vk_hub_proto::registry::MAX_REPOS;
        let repo = |name: &str, tags, manifests, members| crate::RepoStat {
            name: name.into(),
            tags,
            manifests,
            members,
            ..crate::RepoStat::default()
        };
        let stats = crate::StoreStats {
            repos: vec![repo("a", 0, 1, 2), repo("b", 1, 1, 1)],
            ..crate::StoreStats::default()
        };
        let u = usage_of(&stats, Vec::new(), &[]);
        assert!(!u.repos_truncated);
        let a = u.repos.iter().find(|r| r.name == "a").unwrap();
        assert_eq!((a.tags, a.manifests, a.blobs), (0, Some(1), Some(2)));
        assert!(!a.is_empty());
        // Empty repositories are left out before the cut, so they never push one out.
        let stats = crate::StoreStats {
            repos: (0..MAX_REPOS)
                .map(|i| repo(&format!("e{i}"), 0, 0, 0))
                .chain([repo("kept", 0, 1, 0)])
                .collect(),
            ..crate::StoreStats::default()
        };
        let u = usage_of(&stats, Vec::new(), &[]);
        assert!(!u.repos_truncated);
        assert_eq!(u.repos.len(), 1);
        assert_eq!(u.repos[0].name, "kept");
        let stats = crate::StoreStats {
            repos: (0..=MAX_REPOS)
                .map(|i| repo(&format!("r{i}"), 1, 0, 0))
                .collect(),
            ..crate::StoreStats::default()
        };
        let u = usage_of(&stats, Vec::new(), &[]);
        assert!(u.repos_truncated);
        assert_eq!(u.repos.len(), MAX_REPOS);
    }

    /// Each flat store is counted with the settings it is bound with, and whose binding it is.
    #[test]
    fn usage_names_each_flat_store_s_settings_and_binding() {
        use crate::flat::{AreaUsage, FlatBinding};
        let area = |prefix: &str, evict_to, durable| AreaUsage {
            prefix: prefix.into(),
            cap: 9,
            evict_to,
            durable,
            usage: Ok(None),
        };
        let own = [FlatBinding::new("own", 9)];
        let u = usage_of(
            &crate::StoreStats::default(),
            vec![area("own", 0.9, false), area("hub", 0.75, true)],
            &own,
        );
        let settings: Vec<_> = (u.flat.iter())
            .map(|f| (f.prefix.as_str(), f.evict_to_percent, f.durable, f.config))
            .collect();
        assert_eq!(
            settings,
            [
                ("own", Some(90), Some(false), Some(true)),
                ("hub", Some(75), Some(true), Some(false))
            ]
        );
    }

    #[test]
    fn a_long_message_is_cut_on_a_character() {
        assert_eq!(cut("short".into(), 8), "short");
        let cut = cut("aé".repeat(1000), MAX_DELETE_MESSAGE);
        assert!(
            cut.len() <= MAX_DELETE_MESSAGE && cut.ends_with('…'),
            "{cut}"
        );
    }

    #[test]
    fn a_count_says_when_it_leaves_flat_stores_out() {
        let area = |prefix: &str, ok: bool| crate::flat::AreaUsage {
            prefix: prefix.into(),
            cap: 10,
            evict_to: 0.9,
            durable: false,
            usage: match ok {
                true => Ok(Some(crate::flatstore::Usage {
                    objects: 1,
                    bytes: 2,
                })),
                false => Err(anyhow::anyhow!("unreadable")),
            },
        };
        let stats = crate::StoreStats::default();
        let whole = usage_of(&stats, vec![area("a", true), area("b", true)], &[]);
        assert_eq!((whole.flat.len(), whole.flat_complete()), (2, true));
        let failed = usage_of(&stats, vec![area("a", true), area("b", false)], &[]);
        let flags = (failed.flat_unreadable, failed.flat_more);
        assert_eq!((failed.flat.len(), flags), (1, (Some(true), false)));
        let many = (0..=MAX_NAMES)
            .map(|i| area(&i.to_string(), true))
            .collect();
        let many = usage_of(&stats, many, &[]);
        let flags = (many.flat_unreadable, many.flat_more);
        assert_eq!((many.flat.len(), flags), (MAX_NAMES, (Some(false), true)));
    }

    #[test]
    fn counts_wait_for_the_session_up_to_a_limit() {
        let count = |at| Usage {
            at,
            ..Usage::default()
        };
        let mut unsent = VecDeque::new();
        for at in 0..UNSENT_COUNTS as u64 + 2 {
            hold(&mut unsent, count(at));
        }
        let held: Vec<u64> = unsent.iter().map(|u| u.at).collect();
        assert_eq!(held, (2..UNSENT_COUNTS as u64 + 2).collect::<Vec<_>>());
    }

    #[test]
    fn counts_leave_the_queue_only_once_sent() {
        let count = |at| Usage {
            at,
            ..Usage::default()
        };
        let mut unsent = VecDeque::new();
        for at in 0..3 {
            hold(&mut unsent, count(at));
        }
        // Sending the oldest failed: all three stay for the next session.
        assert_eq!(unsent.front(), Some(&count(0)));
        sent(&mut unsent, &count(0));
        let held = |unsent: &VecDeque<Usage>| unsent.iter().map(|u| u.at).collect::<Vec<_>>();
        assert_eq!(held(&unsent), [1, 2]);
        // Overflow dropped the count being sent: the next one stays queued.
        for at in 3..UNSENT_COUNTS as u64 + 2 {
            hold(&mut unsent, count(at));
        }
        sent(&mut unsent, &count(1));
        assert_eq!(held(&unsent).first(), Some(&2));
        assert_eq!(unsent.len(), UNSENT_COUNTS);
    }

    #[test]
    fn counts_within_a_second_stay_apart() {
        assert_eq!(count_ms(5_000, None), 5_000);
        assert_eq!(count_ms(5_000, Some(4_000)), 5_000);
        assert_eq!(count_ms(5_000, Some(5_000)), 5_001);
        assert_eq!(count_ms(5_000, Some(5_400)), 5_401);
        assert_eq!(count_ms(5_000, Some(6_000)), 5_000);
    }

    #[test]
    fn gc_outcome_names_duration_and_counts() {
        let report = || crate::GcReport {
            tags_dropped: 3,
            blobs_dropped: 5,
            bytes_freed: 3 << 20,
            longest_hold: Duration::from_millis(42),
            ..Default::default()
        };
        assert_eq!(
            gc_outcome(&Ok(report()), false, Duration::from_millis(12_340)),
            "gc done in 12.3 s: dropped 3 tag(s), 0 manifest(s), 5 blob(s) (3.0 MiB), \
             0 upload(s), 0 membership record(s); held the store lock exclusive for 42 ms \
             at most"
        );
        let leased = crate::GcReport {
            blobs_leased: 2,
            bytes_leased: 1 << 20,
            ..report()
        };
        assert_eq!(
            gc_outcome(&Ok(leased), true, Duration::from_secs(1)),
            "gc dry run done in 1.0 s: would drop 3 tag(s), 0 manifest(s), 5 blob(s) \
             (3.0 MiB), 0 upload(s), 0 membership record(s); held the store lock exclusive \
             for 42 ms at most; kept 2 leased blob(s) (1.0 MiB) that running builds read"
        );
        let failed = || anyhow::anyhow!("the store lock stayed taken");
        assert_eq!(
            gc_outcome(&Err(failed()), false, Duration::from_secs(2)),
            "gc failed after 2.0 s: the store lock stayed taken"
        );
        assert_eq!(
            gc_outcome(&Err(failed()), true, Duration::from_secs(2)),
            "gc dry run failed after 2.0 s: the store lock stayed taken"
        );
    }

    fn gc_command(id: &str, retention_days: u64) -> Command {
        Command {
            id: id.into(),
            expires_at: u64::MAX,
            op: Operation::Gc {
                retention_days,
                grace_days: 1,
                dry_run: true,
            },
        }
    }

    #[tokio::test]
    async fn a_restart_keeps_what_the_hub_asked_and_answers_from_the_journal() {
        let settings = HubSettings {
            allow: vec![ALLOW_READ_ONLY.into(), ALLOW_GC.into()],
            ..HubSettings::default()
        };
        let root = enrolled("restart");
        let first = open_link(&root, settings.clone());
        first
            .apply_desired(DesiredState {
                generation: 1,
                read_only: Some(true),
                gc: None,
                token_keys: None,
                prefix_retention: None,
                revoked_subjects: None,
                flat: None,
            })
            .unwrap();
        assert!(first.state.store.read_only());
        let refused = first.command(gc_command("r", 0)).unwrap();
        assert!(matches!(refused.outcome, Outcome::Refused { .. }));
        // Accepted, then cut short by the restart.
        first
            .update(|p| {
                p.journal(
                    "cut",
                    gc_command("cut", 30).op,
                    u64::MAX,
                    Outcome::Accepted,
                    0,
                )
            })
            .unwrap();
        drop(first);

        let again = open_link(&root, settings);
        // What an update replaces: the binary serve runs from, outside the hub directory.
        assert_eq!(again.persisted().installed, std::env::current_exe().ok());
        assert!(again.state.store.read_only());
        assert_eq!(again.report().applied, Some(1));
        // Redelivered after a reconnect: answered from the journal, not run again.
        assert_eq!(again.command(gc_command("r", 30)).unwrap(), refused);
        let cut = again.command(gc_command("cut", 30)).unwrap();
        assert!(matches!(cut.outcome, Outcome::Failed { .. }), "{cut:?}");
    }

    #[test]
    fn only_asking_for_read_only_is_refused_when_not_allowed() {
        let link = link("read-only", HubSettings::default());
        let read_only = |generation, read_only| DesiredState {
            generation,
            read_only: Some(read_only),
            gc: None,
            token_keys: None,
            prefix_retention: None,
            revoked_subjects: None,
            flat: None,
        };
        link.apply_desired(read_only(1, false)).unwrap();
        assert!(link.report().refused.is_empty());
        link.apply_desired(read_only(2, true)).unwrap();
        assert_eq!(link.report().refused, vec![ALLOW_READ_ONLY.to_string()]);
        assert!(!link.state.store.read_only());
    }

    #[test]
    fn a_second_update_waits_for_the_first() {
        let settings = HubSettings {
            allow: vec![vk_hub_proto::registry::ALLOW_UPDATE.into()],
            ..HubSettings::default()
        };
        let link = link("second-update", settings);
        let update = |id: &str| Command {
            id: id.into(),
            expires_at: u64::MAX,
            op: Operation::Update {
                version: "9.9.9".into(),
                sha256: "0".repeat(64),
                size: 1,
                signature: None,
            },
        };
        link.update(|p| p.journal("u", update("u").op, u64::MAX, Outcome::Accepted, 0))
            .unwrap();
        let ack = link.command(update("v")).unwrap();
        let Outcome::Refused { reason } = ack.outcome else {
            panic!("{:?}", ack.outcome);
        };
        assert!(reason.contains("under way"), "{reason}");
    }

    /// A registry serving a sharded store refuses a release that cannot read it, even one a
    /// downgrade would allow; one serving an unsharded store does not refuse it for that.
    #[test]
    fn a_sharded_store_keeps_out_a_release_that_cannot_read_it() {
        let settings = HubSettings {
            allow: vec![vk_hub_proto::registry::ALLOW_UPDATE.into()],
            allow_downgrade: true,
            ..HubSettings::default()
        };
        let update = |version: &str| Command {
            id: "u".into(),
            expires_at: u64::MAX,
            op: Operation::Update {
                version: version.into(),
                sha256: "0".repeat(64),
                size: 1,
                signature: None,
            },
        };
        let refusal_of = |link: &Link, version: &str| match update::accept(link, &update(version)) {
            Err(reason) => reason,
            Ok(outcome) => format!("{outcome:?}"),
        };
        let refusal = |link: &Link| refusal_of(link, "0.141.0");
        let link = link("update-sharded", settings.clone());
        let reason = refusal(&link);
        assert!(
            reason.contains("vk-registry 0.141.0 predates 0.142.0, which the sharded store"),
            "{reason}"
        );
        // The release just before the floor, whatever this build calls itself: not this
        // binary, so a replacement.
        let reason = refusal_of(&link, "0.141.0");
        assert!(
            reason.contains("vk-registry 0.141.0 predates 0.142.0"),
            "{reason}"
        );
        let unsharded = crate::layout::NewUnsharded::set();
        let link = self::link("update-unsharded", settings.clone());
        assert!(!link.state.store.is_sharded());
        let reason = refusal(&link);
        assert!(!reason.contains("predates"), "{reason}");
        // Its artifact store sharded, it refuses it all the same.
        let artifacts = link.state.store.root.shown().with_extension("artifacts");
        drop(unsharded);
        let spec = crate::artifacts::ArtifactsSpec {
            root: artifacts.clone(),
            cap: 1 << 30,
            ..Default::default()
        };
        let opened =
            crate::artifacts::Artifacts::open(&spec, link.state.store.root.shown()).unwrap();
        link.state.store.bind_artifacts(Arc::new(opened)).unwrap();
        let reason = refusal(&link);
        assert!(
            reason.contains(&format!("the sharded store at {}", artifacts.display())),
            "{reason}"
        );
        // A release that reads shards but no folds is refused only while a file is folded, or if
        // the configuration has the section that it does not know.
        let folds = artifacts.join("repos/folds").join("ab".repeat(32));
        std::fs::create_dir_all(folds.join("tags")).unwrap();
        let reason = refusal_of(&link, "0.143.0");
        assert!(!reason.contains("predates"), "{reason}");
        std::fs::write(folds.join("tags/current"), "a fold").unwrap();
        let reason = refusal_of(&link, "0.143.0");
        let needs = "vk-registry 0.143.0 predates 0.144.0, which the store with folded files at";
        assert!(
            reason.contains(needs) && reason.contains("unfold --all"),
            "{reason}"
        );
        std::fs::remove_dir_all(&folds).unwrap();
        let folding = self::link("update-folding", settings.clone());
        let spec = crate::artifacts::ArtifactsSpec {
            root: folding.state.store.root.shown().with_extension("artifacts"),
            cap: 1 << 30,
            fold_after: Some(Duration::from_secs(3600)),
            ..Default::default()
        };
        let opened =
            crate::artifacts::Artifacts::open(&spec, folding.state.store.root.shown()).unwrap();
        (folding.state.store.bind_artifacts(Arc::new(opened))).unwrap();
        let section = "which the [artifacts.fold] section of the configuration needs";
        let reason = refusal_of(&folding, "0.143.0");
        assert!(reason.contains(section), "{reason}");
        assert!(!refusal_of(&folding, crate::artifacts::folds::FOLDS_SINCE).contains("predates"));
        // Serving only an unsharded store, but its config file naming that sharded store now,
        // which the release would serve.
        let unsharded = crate::layout::NewUnsharded::set();
        let root = enrolled("update-config");
        let state = server_state(&root);
        drop(unsharded);
        assert!(!state.store.is_sharded());
        let config = root.with_extension("toml");
        std::fs::write(
            &config,
            format!(
                "root = {:?}\n[artifacts]\nroot = {:?}\ncap = \"1G\"\n",
                root.display().to_string(),
                artifacts.display().to_string()
            ),
        )
        .unwrap();
        let ctx = Facts {
            config: Some(crate::config::Source {
                file: config.clone(),
                root: None,
            }),
            ..facts(settings, Vec::new())
        };
        let link = open(&home(&root), &state, &ctx).unwrap().unwrap();
        let reason = refusal(&link);
        assert!(
            reason.contains(&format!("the sharded store at {}", artifacts.display())),
            "{reason}"
        );
        // The section counts once the file has it, even if the registry was not restarted since.
        let mut body = std::fs::read_to_string(&config).unwrap();
        assert!(!refusal_of(&link, "0.143.0").contains(section));
        body.push_str("[artifacts.fold]\n");
        std::fs::write(&config, body).unwrap();
        let reason = refusal_of(&link, "0.143.0");
        assert!(reason.contains(section), "{reason}");
        // A config file that cannot be read again refuses too.
        std::fs::remove_file(&config).unwrap();
        assert!(refusal(&link).contains("reading"), "{}", refusal(&link));
    }

    /// The release must find its trial, in the store served: a config naming another image store
    /// by the time it starts refuses it, as does the store's path naming another when the
    /// release opens it by that.
    #[test]
    fn a_release_is_not_started_where_it_would_not_find_its_trial() {
        let unsharded = crate::layout::NewUnsharded::set();
        let (root, other) = (enrolled("trial-served"), enrolled("trial-other"));
        let state = server_state(&root);
        drop(unsharded);
        let config = root.with_extension("toml");
        let ctx = Facts {
            config: Some(crate::config::Source {
                file: config.clone(),
                root: None,
            }),
            ..facts(HubSettings::default(), Vec::new())
        };
        let link = open(&home(&root), &state, &ctx).unwrap().unwrap();
        let takes_over = |configured: &Path, dirs| {
            let body = format!("root = {:?}\n", configured.display().to_string());
            std::fs::write(&config, body).unwrap();
            update::takes_over(&link, "9.9.9", "0", dirs).map_err(|e| format!("{e:#}"))
        };
        for dirs in [true, false] {
            takes_over(&root, dirs).unwrap();
            let e = takes_over(&other, dirs).unwrap_err();
            assert!(e.contains("is not the one served"), "{e}");
        }
        let moved = root.with_extension("moved");
        let _ = std::fs::remove_dir_all(&moved);
        std::fs::rename(&root, &moved).unwrap();
        std::fs::rename(&other, &root).unwrap();
        // The directory is handed over; the path is not what the release serves.
        takes_over(&root, true).unwrap();
        assert!(takes_over(&root, false).is_err());
    }

    /// A config file changed to name a sharded store between the update's acceptance and the
    /// hand-over keeps the release from starting: the registry takes everything back and serves
    /// on, the trial undone.
    #[tokio::test]
    async fn a_store_configured_since_acceptance_keeps_the_release_from_starting() {
        let unsharded = crate::layout::NewUnsharded::set();
        let root = enrolled("update-switch");
        let state = server_state(&root);
        drop(unsharded);
        let config = root.with_extension("toml");
        let write_config = |artifacts: Option<&Path>| {
            let mut body = format!("root = {:?}\n", root.display().to_string());
            if let Some(a) = artifacts {
                body.push_str(&format!(
                    "[artifacts]\nroot = {:?}\ncap = \"1G\"\n",
                    a.display().to_string()
                ));
            }
            std::fs::write(&config, body).unwrap();
        };
        write_config(None);
        let settings = HubSettings {
            allow: vec![vk_hub_proto::registry::ALLOW_UPDATE.into()],
            allow_downgrade: true,
            ..HubSettings::default()
        };
        let ctx = Facts {
            config: Some(crate::config::Source {
                file: config.clone(),
                root: None,
            }),
            ..facts(settings, Vec::new())
        };
        let link = Arc::new(open(&home(&root), &state, &ctx).unwrap().unwrap());
        // A release taking sockets handed over, which fails the test should it ever run.
        let release = format!(
            "#!/bin/sh\n# {}\n[ \"$1\" = --version ] && {{ echo \"vk-registry 0.141.0\"; exit 0; }}\nexit 97\n",
            vk_peer::handoff::ENV
        );
        let sha = vk_hub_proto::to_hex(&<sha2::Sha256 as sha2::Digest>::digest(release.as_bytes()));
        let releases = dir(&root).join(vk_peer::trial::RELEASES);
        vk_peer::net::create_dir(&releases).unwrap();
        vk_fs::write_executable(&releases.join(&sha), release.as_bytes(), 0o700).unwrap();
        let exe = root.with_extension("exe");
        std::fs::write(&exe, b"installed").unwrap();
        link.update(|p| p.installed = Some(exe.clone())).unwrap();
        let command = Command {
            id: "u".into(),
            expires_at: u64::MAX,
            op: Operation::Update {
                version: "0.141.0".into(),
                sha256: sha,
                size: release.len() as u64,
                signature: None,
            },
        };
        assert!(matches!(
            update::accept(&link, &command),
            Ok(Outcome::Accepted)
        ));

        let artifacts = root.with_extension("artifacts");
        let _ = std::fs::remove_dir_all(&artifacts);
        drop(crate::Store::new(artifacts.clone()).unwrap());
        write_config(Some(&artifacts));
        let err = update::prepare(&link, &command).await.unwrap_err();
        let why = format!("{err:#}");
        assert!(
            why.contains(&format!("the sharded store at {}", artifacts.display())),
            "{why}"
        );
        update::failed(&link, &command, &why).unwrap();
        assert!(link.persisted().trial.is_none());
        assert_eq!(
            link.persisted().update.as_ref().map(|u| u.phase),
            Some(vk_hub_proto::UpdatePhase::Failed)
        );
        // Taken back: it serves on.
        assert!(state.handover.gate.is_open());
        let _ = std::fs::remove_dir_all(&artifacts);
    }

    /// Once a store served is displaced, nothing the hub asks changes it, and no command is
    /// journaled: the registry started next is sent it again.
    #[tokio::test]
    async fn nothing_the_hub_asks_changes_a_displaced_store() {
        let root = enrolled("displaced");
        let store = crate::Store::new(root.clone()).unwrap();
        std::fs::create_dir_all(root.join("repos/team/app")).unwrap();
        let mut state = Arc::into_inner(state_over(store)).unwrap();
        let dirs = &mut state.handover.dirs;
        dirs.add("image", Arc::clone(&state.store.root)).unwrap();
        state.handover.serve();
        let state = Arc::new(state);
        let settings = HubSettings {
            allow: vec![ALLOW_GC.into(), vk_hub_proto::registry::ALLOW_DELETE.into()],
            ..HubSettings::default()
        };
        let link = open(&home(&root), &state, &facts(settings, Vec::new()));
        let link = Arc::new(link.unwrap().unwrap());
        let moved = root.with_extension("moved");
        let _ = std::fs::remove_dir_all(&moved);
        std::fs::rename(&root, &moved).unwrap();
        std::fs::create_dir(&root).unwrap();

        let command = Command {
            id: "d".into(),
            expires_at: u64::MAX,
            op: Operation::DeleteRepository {
                name: "team/app".into(),
            },
        };
        let op = command.op.clone();
        assert!(link.command(command).is_err());
        assert!(link.persisted().outcome("d").is_none());
        assert!(link.apply_desired(DesiredState::default()).is_err());
        let run = link.gc(None, 0, 0, false).await;
        assert!(run.error.unwrap().contains("not the directory served"));
        link.delete("d".into(), op).await;
        assert!(moved.join("repos/team/app").is_dir());
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        for dir in [&root, &moved] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A delete that ends in a store displaced meanwhile is reported failed: the store there
    /// now still has what it removed.
    #[tokio::test]
    async fn a_delete_in_a_store_displaced_meanwhile_is_failed() {
        let root = enrolled("delete-displaced");
        let hooks = vk_fs::Hooks::new();
        let pin = Dir::open(&root).unwrap().with_hooks(hooks.clone());
        let store = crate::Store::new_in(Arc::new(pin)).unwrap();
        (store.put_manifest("team/app", "v1", crate::DEFAULT_MANIFEST_TYPE, b"{}")).unwrap();
        let mut state = Arc::into_inner(state_over(store)).unwrap();
        let dirs = &mut state.handover.dirs;
        dirs.add("image", Arc::clone(&state.store.root)).unwrap();
        state.handover.serve();
        let state = Arc::new(state);
        let ctx = facts(HubSettings::default(), Vec::new());
        let link = open(&state_dir(&state.store.root), &state, &ctx);
        let link = Arc::new(link.unwrap().unwrap());
        let op = Operation::DeleteRepository {
            name: "team/app".into(),
        };
        link.update(|p| p.journal("d", op.clone(), u64::MAX, Outcome::Accepted, 0))
            .unwrap();
        let moved = root.with_extension("moved");
        let _ = std::fs::remove_dir_all(&moved);
        let (from, to) = (root.clone(), moved.clone());
        // Within the delete, after its first look.
        hooks.once(vk_fs::dir::hook::COMPONENT, move || {
            std::fs::rename(&from, &to)?;
            std::fs::create_dir(&from)
        });
        link.delete("d".into(), op).await;
        assert!(!moved.join("repos/team/app/tags/v1").exists());
        let p = link.persisted();
        let Some(Outcome::Failed { message }) = p.outcome("d") else {
            panic!("{:?}", p.outcome("d"));
        };
        assert!(message.contains("replaced or removed"), "{message}");
        assert!(message.contains("after deleting 1 tag"), "{message}");
    }

    #[tokio::test]
    async fn a_failed_replace_puts_the_old_enrollment_back() {
        // As `main` does, for the enrollment's client.
        let _ = vk_tls::install_default();
        let root = enrolled("replace");
        let dir = dir(&root);
        let key = std::fs::read(vk_peer::identity::key_path(&dir)).unwrap();
        let token = vk_peer::net::TokenSource::Literal("t".into());
        assert!(
            join(&root, "http://127.0.0.1:1", &token, None, true)
                .await
                .is_err()
        );
        assert_eq!(
            read_enrollment(&Dir::open(&dir).unwrap())
                .unwrap()
                .registry_id,
            "0".repeat(32)
        );
        assert_eq!(
            std::fs::read(vk_peer::identity::key_path(&dir)).unwrap(),
            key
        );
        let names: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !names.iter().any(|n| n.starts_with("hub.replaced")),
            "{names:?}"
        );
        // Without --replace, nothing is touched at all.
        assert!(
            join(&root, "http://127.0.0.1:1", &token, None, false)
                .await
                .is_err()
        );
        assert_eq!(
            read_enrollment(&Dir::open(&dir).unwrap())
                .unwrap()
                .registry_id,
            "0".repeat(32)
        );
    }

    /// A `join --replace` or a `leave` started while another `join --replace` waits for its hub
    /// waits for it, and then finds the enrollment that one, refused, put back.
    #[test]
    fn changes_of_an_enrollment_take_turns() {
        let hub = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = hub.local_addr().unwrap();
        for leaves in [false, true] {
            let root = enrolled(&format!("turns-{leaves}"));
            let first = joining(&root, at);
            let (asked, _) = hub.accept().unwrap();
            let lock = root.join(CHANGE_LOCK);
            let id = "1".repeat(32);
            if leaves {
                let second = std::thread::spawn({
                    let root = root.clone();
                    move || leave(&root)
                });
                wait_locked(&second, &lock, "left while another joins");
                answer(asked, None);
                assert!(first.join().unwrap().is_err());
                assert!(second.join().unwrap().unwrap());
                assert!(!dir(&root).exists());
                assert!(!leave(&root).unwrap());
                continue;
            }
            let second = joining(&root, at);
            wait_locked(&second, &lock, "joined while another does");
            answer(asked, None);
            assert!(first.join().unwrap().is_err());
            answer(hub.accept().unwrap().0, Some(&id));
            let joined = second.join().unwrap().unwrap();
            assert!(joined.registry_id == id && joined.replaced, "{joined:?}");
            let registry_id = |dir: &Path| {
                read_enrollment(&Dir::open(dir).unwrap())
                    .unwrap()
                    .registry_id
            };
            assert_eq!(registry_id(&dir(&root)), id);
            let aside: Vec<_> = std::fs::read_dir(&root)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.to_string_lossy().contains(REPLACED))
                .collect();
            let [aside] = &aside[..] else {
                panic!("{aside:?}");
            };
            assert_eq!(registry_id(aside), "0".repeat(32));
        }
    }

    /// A registry started while a `join --replace` waits for its hub restores what the hub asked
    /// of the enrollment that one, refused, puts back.
    #[test]
    fn a_start_waits_for_a_join_under_way() {
        let settings = HubSettings {
            allow: vec![ALLOW_READ_ONLY.into()],
            ..HubSettings::default()
        };
        let root = enrolled("start-joining");
        let link = open_link(&root, settings.clone());
        link.apply_desired(DesiredState {
            read_only: Some(true),
            gc: None,
            ..schedule(1, 1, 1)
        })
        .unwrap();
        drop(link);
        let hub = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let first = joining(&root, hub.local_addr().unwrap());
        let (asked, _) = hub.accept().unwrap();
        let (waits, waiting) = std::sync::mpsc::channel();
        let hooks = vk_fs::Hooks::new();
        hooks.once(crate::layout::hook::CHANGE_AWAITED, move || {
            waits.send(()).map_err(std::io::Error::other)
        });
        let dir = Dir::open(&root).unwrap().with_hooks(hooks.clone());
        let state = state_over(crate::Store::new_in(Arc::new(dir)).unwrap());
        let starting = std::thread::spawn({
            let state = state.clone();
            move || {
                let restored = restore(&state, &facts(settings, Vec::new()));
                // Not waited for: the test fails rather than waits.
                hooks.clear(crate::layout::hook::CHANGE_AWAITED);
                restored
            }
        });
        let waited = waiting.recv();
        answer(asked, None);
        assert!(first.join().unwrap().is_err());
        starting.join().unwrap().unwrap();
        assert!(waited.is_ok(), "started while another joins");
        assert!(state.store.read_only());
    }

    /// A registry whose `hub/` is a symlink does not start, rather than serve without its hub.
    #[tokio::test]
    async fn a_linked_enrollment_is_refused() {
        let root = enrolled("linked");
        let elsewhere = root.join("elsewhere");
        std::fs::rename(dir(&root), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join(HUB_DIR)).unwrap();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let serving = crate::serve_config(crate::ServerConfig::local(addr, root));
        let ended = tokio::time::timeout(Duration::from_secs(60), serving);
        let refused = format!("{:#}", ended.await.expect("it serves").unwrap_err());
        assert!(refused.contains("hub is a symbolic link"), "{refused}");
    }

    /// An enrollment another `join` made while a replacement failed is neither removed nor
    /// replaced: the previous one stays aside.
    #[test]
    fn putting_an_enrollment_back_spares_another_there() {
        let root = crate::testtmp::root().join("hub-put-back");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("aside")).unwrap();
        let parent = Arc::new(Dir::open(&root).unwrap());
        let (place, aside) = (parent.hold("hub".as_ref()), parent.hold("aside".as_ref()));
        std::fs::create_dir(root.join("hub")).unwrap();
        let made = parent.dir(Path::new("hub")).unwrap();
        std::fs::rename(root.join("hub"), root.join("failed")).unwrap();
        std::fs::create_dir(root.join("hub")).unwrap();
        std::fs::write(root.join("hub/kept"), b"kept").unwrap();
        assert!(put_back(&place, &made, &aside).is_err());
        assert_eq!(std::fs::read(root.join("hub/kept")).unwrap(), b"kept");
        assert!(root.join("aside").is_dir());
        // Its own goes, and the previous one is back.
        std::fs::rename(root.join("hub"), root.join("other")).unwrap();
        std::fs::rename(root.join("failed"), root.join("hub")).unwrap();
        std::fs::write(root.join("aside/old"), b"old").unwrap();
        put_back(&place, &made, &aside).unwrap();
        assert_eq!(std::fs::read(root.join("hub/old")).unwrap(), b"old");
        assert!(!root.join("aside").exists());
    }

    #[test]
    fn read_only_holds_across_a_restart_before_the_hub_is_reached() {
        let settings = HubSettings {
            allow: vec![ALLOW_READ_ONLY.into()],
            ..HubSettings::default()
        };
        let root = enrolled("read-only-restart");
        open_link(&root, settings.clone())
            .apply_desired(DesiredState {
                generation: 1,
                read_only: Some(true),
                gc: None,
                token_keys: None,
                prefix_retention: None,
                revoked_subjects: None,
                flat: None,
            })
            .unwrap();
        let state = server_state(&root);
        restore_read_only(&home(&root), &state, &HubSettings::default());
        assert!(!state.store.read_only(), "its config no longer allows it");
        restore_read_only(&home(&root), &state, &settings);
        assert!(state.store.read_only());
        // A delete journal that does not parse leaves the request standing.
        std::fs::write(dir(&root).join("deletes.json"), b"{ not json").unwrap();
        let state = server_state(&root);
        restore_read_only(&home(&root), &state, &settings);
        assert!(state.store.read_only());
    }

    /// The store replaced at its path while a change is saved: the change goes to the store
    /// served, and what was put at its path is left alone.
    #[test]
    fn state_is_saved_in_the_store_served() {
        let root = enrolled("state-replaced");
        let hooks = vk_fs::Hooks::new();
        let dir = Dir::open(&root).unwrap().with_hooks(hooks.clone());
        let state = state_over(crate::Store::new_in(Arc::new(dir)).unwrap());
        let ctx = facts(HubSettings::default(), Vec::new());
        let link = open(&state_dir(&state.store.root), &state, &ctx)
            .unwrap()
            .unwrap();
        let moved = root.with_extension("moved");
        let (from, to) = (root.clone(), moved.clone());
        hooks.once(vk_fs::dir::hook::COMPONENT, move || {
            std::fs::rename(&from, &to)?;
            std::fs::create_dir_all(from.join("hub"))?;
            std::fs::write(from.join("hub/state.json"), b"decoy")
        });
        link.record(|p| p.scheduled_gc_at = Some(7)).unwrap();
        let saved = Persisted::load(&Dir::open(&moved.join("hub")).unwrap()).unwrap();
        assert_eq!(saved.scheduled_gc_at, Some(7));
        assert!(!link.left());
        assert_eq!(
            std::fs::read(root.join("hub/state.json")).unwrap(),
            b"decoy"
        );
        assert_eq!(std::fs::read_dir(root.join("hub")).unwrap().count(), 1);
    }

    /// A link handed to the release saves nothing until taken back.
    #[test]
    fn a_link_handed_over_saves_nothing_until_taken_back() {
        let link = link("handed-over", HubSettings::default());
        link.hand_over();
        assert!(link.update(|p| p.scheduled_gc_at = Some(1)).is_err());
        assert_eq!(
            Persisted::load(&link.dir.open().unwrap())
                .unwrap()
                .scheduled_gc_at,
            None
        );
        link.take_back();
        link.update(|p| p.scheduled_gc_at = Some(1)).unwrap();
        assert_eq!(
            Persisted::load(&link.dir.open().unwrap())
                .unwrap()
                .scheduled_gc_at,
            Some(1)
        );
    }

    /// Snapshot entry names and readable file contents in `dir`.
    fn files(dir: &Path) -> Vec<(std::ffi::OsString, Option<Vec<u8>>)> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| (e.file_name(), std::fs::read(e.path()).ok()))
            .collect();
        files.sort();
        files
    }

    fn update_command(id: &str) -> Command {
        Command {
            id: id.into(),
            expires_at: u64::MAX,
            op: Operation::Update {
                version: "99.9.9".into(),
                sha256: "0".repeat(64),
                size: 1,
                signature: None,
            },
        }
    }

    /// Replace the enrollment during update `u`. Return the root, the old enrollment's
    /// new path and the original link.
    fn replaced_link(tag: &str) -> (PathBuf, PathBuf, Arc<Link>) {
        let root = enrolled(tag);
        let settings = HubSettings {
            allow: vec![
                ALLOW_READ_ONLY.into(),
                vk_hub_proto::registry::ALLOW_UPDATE.into(),
            ],
            ..HubSettings::default()
        };
        let link = open_link(&root, settings);
        // An installed binary the registry can replace.
        let exe = root.join("vk-registry");
        std::fs::write(&exe, b"installed").unwrap();
        link.update(|p| {
            p.installed = Some(exe);
            p.journal("u", update_command("u").op, u64::MAX, Outcome::Accepted, 0);
        })
        .unwrap();
        let aside = moved_aside(&root);
        let aside = aside.dir().shown().join(aside.name());
        // An empty replacement directory does not mean the registry left its hub.
        vk_peer::net::create_dir(&dir(&root)).unwrap();
        assert!(!link.left() && !link.left());
        enrolled_at(&dir(&root));
        assert!(!link.left());
        (root, aside, link)
    }

    /// The original link reports the failed update, refuses new updates and applies
    /// the hub's settings without saving state in the new enrollment.
    #[test]
    fn a_link_leaves_the_enrollment_that_replaced_its_own_alone() {
        let (root, aside, link) = replaced_link("replaced");
        let hub = dir(&root);
        let before = files(&hub);

        let e = link.record(|p| p.scheduled_gc_at = Some(1)).unwrap_err();
        assert!(e.is::<Replaced>(), "{e:#}");
        assert!(link.persisted().scheduled_gc_at.is_none());

        update::failed(&link, &update_command("u"), "why").unwrap();
        let update = link.report().update.unwrap();
        assert_eq!(update.phase, vk_hub_proto::UpdatePhase::Failed);
        assert!(!link.persisted().update_under_way());
        let ack = link.command(update_command("v")).unwrap();
        let Outcome::Refused { reason } = ack.outcome else {
            panic!("{:?}", ack.outcome);
        };
        assert!(reason.contains("was replaced"), "{reason}");
        link.apply_desired(DesiredState {
            read_only: Some(true),
            gc: None,
            ..schedule(1, 1, 1)
        })
        .unwrap();
        assert!(link.state.store.read_only());
        assert_eq!(files(&hub), before);

        // A failed `join --replace` restores the enrollment with all intervening changes.
        std::fs::remove_dir_all(&hub).unwrap();
        std::fs::rename(&aside, &hub).unwrap();
        let load = || Persisted::load(&Dir::open(&hub).unwrap()).unwrap();
        let p = load();
        assert!(!p.update_under_way() && p.applied.is_some());
        link.record(|p| p.scheduled_gc_at = Some(2)).unwrap();
        assert_eq!(load().scheduled_gc_at, Some(2));

        // After removal the link can no longer save state.
        assert!(leave(&root).unwrap());
        // Detect removal by the second check.
        let _ = link.left();
        assert!(link.left());
        assert!(link.update(|p| p.scheduled_gc_at = Some(3)).is_err());
    }

    /// Removing the original directory ends the link even after an immediate `join`
    /// or if `join --replace` already moved it aside.
    #[test]
    fn a_removed_enrollment_is_left_whatever_took_its_place() {
        let root = enrolled("left-and-joined");
        let link = open_link(&root, HubSettings::default());
        assert!(leave(&root).unwrap());
        enrolled_at(&dir(&root));
        let before = files(&dir(&root));
        assert!(link.left());
        link.close_tokens();
        assert_eq!(files(&dir(&root)), before);

        let (_, aside, link) = replaced_link("removed-aside");
        std::fs::remove_dir_all(&aside).unwrap();
        assert!(link.left());
    }

    /// Replacement after acceptance but before staging fails the update before it
    /// stages any files in the new enrollment.
    #[tokio::test]
    async fn an_update_is_not_staged_in_the_enrollment_that_replaced_its_own() {
        let (root, _, link) = replaced_link("replaced-staging");
        let before = files(&dir(&root));
        let e = update::prepare(&link, &update_command("u"))
            .await
            .unwrap_err();
        assert!(e.is::<Replaced>(), "{e:#}");
        assert!(link.persisted().trial.is_none());
        assert_eq!(files(&dir(&root)), before);
    }

    /// If replacement interrupts a trial, the original link reports failure to its hub
    /// without installing the release.
    #[test]
    fn a_release_whose_enrollment_was_replaced_is_not_installed() {
        let (root, _, link) = replaced_link("replaced-trial");
        let hub = dir(&root);
        let before = files(&hub);
        let exe = root.join("vk-registry");
        link.update(|p| {
            p.trial = Some(state::Trial {
                command: "u".into(),
                version: "99.9.9".into(),
                // Use this binary's digest so it counts as the release on trial.
                sha256: vk_peer::update::own_sha256().unwrap(),
                exe: exe.clone(),
                exe_id: (0, 0),
                next: hub.join("releases").join("0".repeat(64)),
                previous: "1".repeat(64),
                attempts: 1,
                deadline: 1 << 40,
                confirmed: false,
            });
        })
        .unwrap();
        update::confirm(&link);
        assert_eq!(std::fs::read(&exe).unwrap(), b"installed");
        assert!(link.persisted().trial.is_none());
        assert!(!link.persisted().update_under_way());
        let update = link.report().update.unwrap();
        assert_eq!(update.phase, vk_hub_proto::UpdatePhase::Failed);
        assert!(update.message.unwrap().contains("was replaced"));
        assert_eq!(files(&hub), before);

        // A trial lost for another reason keeps its alarm to end the release. Other tests that
        // arm an alarm or run a release on trial do so in a process of their own.
        vk_peer::update::alarm(Some(1 << 40), 0);
        update::confirm(&link);
        assert!(vk_peer::update::alarm(None, 0));
    }

    /// The deadline of a release on trial goes with the enrollment the trial is recorded in,
    /// removed or replaced, whether its link was open by then or not; it stays while a
    /// `join --replace` makes the next one and once that put this one back.
    #[test]
    fn a_trial_ends_with_its_enrollment() {
        // Alone: the alarm is the process's.
        if vk_testchild::rerun_alone("hub::tests::a_trial_ends_with_its_enrollment") {
            return;
        }
        // SAFETY: `alarm` takes a count and touches no memory.
        let arm = |secs| unsafe { libc::alarm(secs) };
        for (removed, linked) in [(false, true), (false, false), (true, false)] {
            let root = enrolled(&format!("trial-over-{removed}-{linked}"));
            let hub = dir(&root);
            let link = open_link(&root, HubSettings::default());
            let trial = state::Trial {
                command: "c".into(),
                version: "9.9.9".into(),
                // The binary running, as the release on trial is.
                sha256: vk_peer::update::own_sha256().unwrap(),
                exe: root.join("absent-exe"),
                exe_id: (0, 0),
                next: root.join("absent-next"),
                previous: "1".repeat(64),
                attempts: 1,
                deadline: 1 << 40,
                confirmed: false,
            };
            link.update(|p| p.trial = Some(trial)).unwrap();
            update::put_on_trial(vk_peer::trial::KeptIn::Dir(link.dir.open().unwrap()));
            arm(3600);
            let still = |when: &str| {
                assert!(update::outlive_enrollment(&link.state.store.root), "{when}");
                assert_ne!(arm(3600), 0, "disarmed {when}");
            };
            still("in place");
            let aside = moved_aside(&root);
            let aside = aside.dir().shown().join(aside.name());
            still("moved aside");
            vk_peer::net::create_dir(&hub).unwrap();
            still("while the next one is made");
            std::fs::remove_dir(&hub).unwrap();
            std::fs::rename(&aside, &hub).unwrap();
            still("put back");
            if removed {
                assert!(leave(&root).unwrap());
            } else {
                std::fs::rename(&hub, &aside).unwrap();
                enrolled_at(&hub);
            }
            if linked {
                update::confirm(&link);
                assert!(link.persisted().trial.is_none());
            } else {
                assert!(!update::outlive_enrollment(&link.state.store.root));
            }
            assert_eq!(arm(0), 0, "still armed");
            assert!(!update::outlive_enrollment(&link.state.store.root));
            assert!(!hub.join("state.json").exists());
        }
    }

    /// A release that reaches the hub while a `join --replace` has its enrollment aside is
    /// neither installed nor failed, and keeps its deadline: it is confirmed once the
    /// enrollment is back.
    #[test]
    fn a_release_is_confirmed_once_its_enrollment_is_back() {
        // Alone: the alarm is the process's.
        if vk_testchild::rerun_alone(
            "hub::tests::a_release_is_confirmed_once_its_enrollment_is_back",
        ) {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `alarm` takes a count and touches no memory.
        let arm = |secs| unsafe { libc::alarm(secs) };
        let root = enrolled("trial-put-back");
        let hub = dir(&root);
        let link = open_link(&root, HubSettings::default());
        let exe = root.join("vk-registry");
        std::fs::write(&exe, b"installed").unwrap();
        let meta = std::fs::metadata(&exe).unwrap();
        // The binary running, as the release on trial is.
        let sha256 = vk_peer::update::own_sha256().unwrap();
        let next = hub.join("releases").join(&sha256);
        std::fs::create_dir(hub.join("releases")).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), &next).unwrap();
        link.update(|p| {
            p.journal("u", update_command("u").op, u64::MAX, Outcome::Accepted, 0);
            p.trial = Some(state::Trial {
                command: "u".into(),
                version: "9.9.9".into(),
                sha256: sha256.clone(),
                exe: exe.clone(),
                exe_id: (meta.dev(), meta.ino()),
                next,
                previous: "1".repeat(64),
                attempts: 1,
                deadline: 1 << 40,
                confirmed: false,
            });
        })
        .unwrap();
        update::put_on_trial(vk_peer::trial::KeptIn::Dir(link.dir.open().unwrap()));
        arm(3600);
        let undecided = |when: &str| {
            update::confirm(&link);
            assert_ne!(arm(3600), 0, "disarmed {when}");
            assert_eq!(std::fs::read(&exe).unwrap(), b"installed", "{when}");
            assert!(
                link.persisted().trial.as_ref().is_some_and(|t| !t.passed()),
                "{when}"
            );
            assert!(link.persisted().update_under_way(), "{when}");
        };
        let place = home(&root).hold().unwrap();
        let aside = moved_aside(&root);
        undecided("moved aside");
        vk_peer::net::create_dir(&hub).unwrap();
        undecided("while the next one is made");
        put_back(&place, &Dir::open(&hub).unwrap(), &aside).unwrap();
        update::confirm(&link);
        assert_eq!(arm(0), 0, "still armed");
        assert_eq!(vk_peer::update::hash_file(&exe).unwrap(), sha256);
        assert!(link.persisted().trial.is_none());
        assert_eq!(*link.persisted().outcome("u").unwrap(), Outcome::Done);
    }

    /// A release is not confirmed while a `join` is at work on its enrollment, and its trial
    /// waits for that.
    #[test]
    fn a_release_is_not_confirmed_as_its_enrollment_is_changed() {
        // Alone: the trial is the process's.
        if vk_testchild::rerun_alone(
            "hub::tests::a_release_is_not_confirmed_as_its_enrollment_is_changed",
        ) {
            return;
        }
        let root = enrolled("trial-moved");
        let link = open_link(&root, HubSettings::default());
        link.update(|p| {
            p.trial = Some(state::Trial {
                command: "u".into(),
                version: "9.9.9".into(),
                // The binary running, as the release on trial is.
                sha256: vk_peer::update::own_sha256().unwrap(),
                exe: root.join("absent-exe"),
                exe_id: (0, 0),
                next: root.join("absent-next"),
                previous: "1".repeat(64),
                attempts: 1,
                deadline: 1 << 40,
                confirmed: false,
            });
        })
        .unwrap();
        let joining = lock_change(&Dir::open(&root).unwrap(), false).unwrap();
        update::confirm(&link);
        assert!(link.persisted().trial.as_ref().is_some_and(|t| !t.passed()));
        assert!(is_at(&link.opened, &home(&root)).unwrap());
        drop(joining);
        update::confirm(&link);
        assert!(!link.persisted().trial.as_ref().is_some_and(|t| !t.passed()));
    }

    /// `join --replace` moves aside no enrollment but the one it found.
    #[test]
    fn another_enrollment_than_the_one_found_is_not_moved() {
        let root = enrolled("moved-other");
        let hub = dir(&root);
        let (place, found) = (home(&root).hold().unwrap(), Dir::open(&hub).unwrap());
        std::fs::rename(&hub, root.join("aside")).unwrap();
        enrolled_at(&hub);
        let there = Dir::open(&hub).unwrap();
        let refused = move_aside(&place, &found).unwrap_err().to_string();
        assert!(
            refused.contains("replaced or removed meanwhile"),
            "{refused}"
        );
        assert!(is_at(&there, &home(&root)).unwrap());
    }

    /// A trial found recorded by a registry that runs another binary, as one restarted while a
    /// `join --replace` had the enrollment aside, is failed, so that the hub may update again;
    /// one confirmed is left for the next start to install.
    #[test]
    fn a_trial_no_start_took_up_is_ended_unless_confirmed() {
        for confirmed in [false, true] {
            let root = enrolled(&format!("trial-left-{confirmed}"));
            let link = open_link(&root, HubSettings::default());
            link.update(|p| {
                p.journal("u", update_command("u").op, u64::MAX, Outcome::Accepted, 0);
                p.trial = Some(state::Trial {
                    command: "u".into(),
                    version: "9.9.9".into(),
                    sha256: "0".repeat(64),
                    exe: root.join("absent-exe"),
                    exe_id: (0, 0),
                    next: root.join("absent-next"),
                    previous: "1".repeat(64),
                    attempts: 1,
                    deadline: 1 << 40,
                    confirmed,
                });
            })
            .unwrap();
            drop(link);
            let link = open_link(&root, HubSettings::default());
            assert_eq!(link.persisted().trial.is_some(), confirmed);
            assert_eq!(link.persisted().update_under_way(), confirmed);
        }
    }

    /// Startup skips a trial an older release left in another enrollment.
    /// Opening the link clears it.
    #[test]
    fn a_trial_of_another_enrollment_is_not_started() {
        let root = enrolled("foreign-trial");
        let hub = dir(&root);
        let mut p = Persisted::default();
        p.adopt_issuer("https://other.invalid", &"1".repeat(32));
        p.trial = Some(state::Trial {
            command: "u".into(),
            version: "99.9.9".into(),
            sha256: "0".repeat(64),
            exe: root.join("vk-registry"),
            exe_id: (0, 0),
            next: hub.join("absent"),
            previous: "1".repeat(64),
            attempts: 1,
            deadline: 1 << 40,
            confirmed: false,
        });
        p.save(&Dir::open(&hub).unwrap()).unwrap();
        let before = files(&hub);
        let opened = Arc::new(Dir::open(&root).unwrap());
        let store = update::StoreRoot {
            path: &root,
            open: Some(&opened),
        };
        assert!(matches!(on_start(store, None, 1), Start::Run));
        assert_eq!(files(&hub), before);
        let link = open_link(&root, HubSettings::default());
        assert!(link.persisted().trial.is_none());
    }

    #[test]
    fn a_failed_save_changes_nothing() {
        // SAFETY: reads the effective user ID and touches no memory.
        if unsafe { libc::geteuid() } == 0 {
            return; // root writes whatever the mode says
        }
        use std::os::unix::fs::PermissionsExt;
        let settings = HubSettings {
            allow: vec![ALLOW_READ_ONLY.into(), ALLOW_GC.into()],
            ..HubSettings::default()
        };
        let link = link("unsaved", settings);
        let mode = |m| std::fs::set_permissions(&link.path, std::fs::Permissions::from_mode(m));
        mode(0o500).unwrap();
        assert!(link.command(gc_command("g", 30)).is_err());
        let desired = DesiredState {
            generation: 1,
            read_only: Some(true),
            gc: None,
            token_keys: None,
            prefix_retention: None,
            revoked_subjects: None,
            flat: None,
        };
        assert!(link.apply_desired(desired).is_err());
        mode(0o700).unwrap();
        let p = link.persisted();
        assert!(p.outcome("g").is_none());
        assert!(p.applied.is_none());
        assert!(!link.state.store.read_only());
    }

    /// A state that does not parse is set aside, and the link opens on a fresh one rather
    /// than never: the hub could not steer the registry again otherwise.
    #[test]
    fn an_unreadable_state_is_set_aside_and_the_link_opens() {
        let root = enrolled("unreadable");
        std::fs::write(dir(&root).join("state.json"), b"{ not json").unwrap();
        // One set aside before is replaced.
        std::fs::write(dir(&root).join("state.json.unreadable"), b"older").unwrap();
        let _link = open_link(&root, HubSettings::default());
        assert_eq!(
            std::fs::read(dir(&root).join("state.json.unreadable")).unwrap(),
            b"{ not json"
        );
        let fresh = Persisted::load(&home(&root).open().unwrap()).unwrap();
        assert!(fresh.issuer.is_some() && fresh.journal.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Leave state unchanged on a read error and keep the link closed: a retry may succeed.
    #[test]
    fn a_state_that_cannot_be_read_is_kept() {
        let root = enrolled("unread");
        std::fs::create_dir(dir(&root).join("state.json")).unwrap();
        let state = server_state(&root);
        assert!(
            open(
                &home(&root),
                &state,
                &facts(HubSettings::default(), Vec::new())
            )
            .is_err()
        );
        assert!(dir(&root).join("state.json").is_dir());
        assert!(!dir(&root).join("state.json.unreadable").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_update_that_could_not_exec_leaves_no_trial() {
        let link = link("unexecuted", HubSettings::default());
        let command = Command {
            id: "u".into(),
            expires_at: u64::MAX,
            op: Operation::Update {
                version: "9.9.9".into(),
                sha256: "0".repeat(64),
                size: 1,
                signature: None,
            },
        };
        let releases = link.path.join("releases");
        std::fs::create_dir_all(&releases).unwrap();
        for release in ["0", "1"] {
            std::fs::write(releases.join(release.repeat(64)), b"r").unwrap();
        }
        link.update(|p| {
            p.journal("u", command.op.clone(), u64::MAX, Outcome::Accepted, 0);
            p.trial = Some(state::Trial {
                command: "u".into(),
                version: "9.9.9".into(),
                sha256: "0".repeat(64),
                exe: link.path.join("exe"),
                exe_id: (0, 0),
                next: releases.join("0".repeat(64)),
                previous: "1".repeat(64),
                attempts: 1,
                deadline: 1 << 40,
                confirmed: false,
            });
        })
        .unwrap();
        update::failed(&link, &command, "exec failed").unwrap();
        let p = Persisted::load(&link.dir.open().unwrap()).unwrap();
        assert!(p.trial.is_none());
        assert!(matches!(*p.outcome("u").unwrap(), Outcome::Failed { .. }));
        assert_eq!(p.update.unwrap().phase, vk_hub_proto::UpdatePhase::Failed);
        let kept: Vec<_> = std::fs::read_dir(&releases)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(kept, vec![std::ffi::OsString::from("1".repeat(64))]);
    }

    /// The windows the hub sets take effect, a refused one is reported, and on restart they
    /// are restored from what that hub last asked, never from what another hub did.
    #[test]
    fn prefix_windows_are_applied_reported_and_restored() {
        let root = enrolled("prefix-windows");
        let settings = HubSettings {
            min_retention_days: Some(7),
            ..allowing_gc()
        };
        let ctx = facts(settings, Vec::new());
        let state = server_state(&root);
        let link = open(&home(&root), &state, &ctx).unwrap().unwrap();
        let windows = |state: &ServerState| -> Vec<(String, u64)> {
            state
                .store
                .prefix_windows()
                .into_iter()
                .map(|w| (w.prefix, w.window.as_secs() / 86_400))
                .collect()
        };
        let images = vec![("images".to_string(), 10)];
        link.apply_desired(retention(&[("images", 10)])).unwrap();
        assert_eq!(windows(&state), images);
        assert!(link.report().refused.is_empty());
        link.apply_desired(DesiredState {
            generation: 2,
            ..retention(&[("images", 10), ("ci", 1)])
        })
        .unwrap();
        assert_eq!(
            windows(&state),
            images,
            "the window below the floor is left out"
        );
        assert_eq!(
            link.report().refused,
            vec![REFUSED_PREFIX_RETENTION.to_string()]
        );

        let state = server_state(&root);
        restore_prefix_windows(&home(&root), &state, &ctx);
        assert_eq!(windows(&state), images);

        // Enrolled with another hub since: what the first one set is not restored.
        let enrollment = Enrollment {
            hub: "https://other-hub.invalid".into(),
            registry_id: "1".repeat(32),
            ca: false,
        };
        std::fs::write(
            dir(&root).join(ENROLLMENT_FILE),
            serde_json::to_vec(&enrollment).unwrap(),
        )
        .unwrap();
        let state = server_state(&root);
        restore_prefix_windows(&home(&root), &state, &ctx);
        assert!(windows(&state).is_empty(), "no windows from another hub");
    }

    /// The flat stores the hub asks for are bound beside the config's, but for those its
    /// `[[flat]]` covers; a hub saying nothing keeps them; they come back on restart; without
    /// `flat` in `[hub] allow` none is bound and all are reported.
    #[test]
    fn flat_stores_the_hub_asks_for_are_bound_reported_and_restored() {
        use crate::flat::FlatBinding;
        let root = enrolled("flat");
        let settings = HubSettings {
            allow: vec![ALLOW_FLAT.into()],
            ..HubSettings::default()
        };
        let ctx = Facts {
            flat: vec![FlatBinding::new("dev/own", 100)],
            ..facts(settings, Vec::new())
        };
        let state = server_state(&root);
        state
            .store
            .bind_flat(ctx.flat.clone(), crate::flat::Use::Serve)
            .unwrap();
        let link = open(&home(&root), &state, &ctx).unwrap().unwrap();
        assert!(link.inventory().flat);
        let setting = |prefix: &str, cap| FlatSetting {
            prefix: prefix.into(),
            cap,
            evict_to_percent: Some(50),
            durable: Some(true),
        };
        let bound = |state: &ServerState| -> Vec<(String, u64)> {
            state
                .store
                .flat()
                .usage()
                .into_iter()
                .map(|a| (a.prefix, a.cap))
                .collect()
        };
        link.apply_desired(DesiredState {
            generation: 1,
            flat: Some(vec![setting("sccache", 7), setting("dev", 8)]),
            ..DesiredState::default()
        })
        .unwrap();
        let want = vec![("dev/own".to_string(), 100), ("sccache".to_string(), 7)];
        assert_eq!(bound(&state), want);
        let report = link.report();
        assert_eq!(report.refused, vec![ALLOW_FLAT.to_string()]);
        assert_eq!(report.flat_refused, vec!["dev".to_string()]);
        link.apply_desired(DesiredState {
            generation: 2,
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(bound(&state), want, "a hub saying nothing unbinds nothing");

        let restarted = server_state(&root);
        restored(&restarted, &ctx);
        assert_eq!(bound(&restarted), want);

        // An invalid list is refused whole and the last one kept.
        link.apply_desired(DesiredState {
            generation: 3,
            flat: Some(vec![setting("a", 1), setting("a/b", 1)]),
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(bound(&state), want);
        assert_eq!(link.report().flat_refused, ["dev", "a", "a/b"]);
        // An open failure preserves the previous bindings and reports every requested prefix.
        std::fs::write(root.join("flat/broken"), b"not a store").unwrap();
        link.apply_desired(DesiredState {
            generation: 4,
            flat: Some(vec![setting("sccache", 7), setting("broken", 1)]),
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(bound(&state), want, "the stores bound before stay");
        assert_eq!(link.report().flat_refused, ["sccache", "broken"]);
        assert!(restore_flat(&home(&root), &server_state(&root), &ctx).is_err());

        let link = open(&home(&root), &state, &ctx).unwrap().unwrap();
        link.apply_desired(DesiredState {
            generation: 5,
            flat: Some(Vec::new()),
            ..DesiredState::default()
        })
        .unwrap();
        assert!(link.report().flat_refused.is_empty());
        assert_eq!(bound(&state), vec![("dev/own".to_string(), 100)]);

        // Without `flat` in `[hub] allow`, the hub binds nothing.
        let (bound, refused) = flat_bindings(&[], false, Some(&[setting("sccache", 7)]));
        assert!(bound.is_empty());
        assert_eq!(refused, vec!["sccache".to_string()]);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `gc` caps a flat store as the hub of the store it opened asked, whatever was at its path
    /// when its config was read.
    #[test]
    fn gc_takes_the_flat_stores_of_the_store_it_opens() {
        let base = crate::testtmp::root().join("gc-flat-hub");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let store = |tag: &str, cap| {
            let root = enrolled(tag);
            let settings = HubSettings {
                allow: vec![ALLOW_FLAT.into()],
                ..HubSettings::default()
            };
            let link = open_link(&root, settings);
            link.apply_desired(DesiredState {
                generation: 1,
                flat: Some(vec![FlatSetting {
                    prefix: "cc".into(),
                    cap,
                    evict_to_percent: None,
                    durable: None,
                }]),
                ..DesiredState::default()
            })
            .unwrap();
            drop(link);
            let area = root.join("flat/cc");
            let area = crate::flatstore::FlatStore::open(&area, Default::default()).unwrap();
            for k in ["a", "b", "c"] {
                area.put(k.as_bytes(), &mut &[0u8; 600][..]).unwrap();
            }
            root
        };
        let (small, large) = (
            store("gc-flat-small", 1000),
            store("gc-flat-large", 1 << 30),
        );
        let (config, root) = (base.join("c.toml"), base.join("store"));
        std::fs::write(
            &config,
            format!("root = {root:?}\n\n[hub]\nallow = [\"flat\"]\n"),
        )
        .unwrap();
        std::fs::rename(&small, &root).unwrap();
        let stores = crate::ServerConfig::gc_store_of(Some(&config), None).unwrap();
        std::fs::rename(&root, &small).unwrap();
        std::fs::rename(&large, &root).unwrap();
        let gc = |stores| {
            let mut said = Vec::new();
            let policy = (Duration::ZERO, Duration::ZERO, false);
            crate::gc_stores_to(&mut said, "vk-registry", stores, policy).unwrap();
            String::from_utf8(said).unwrap()
        };
        let said = gc(stores.clone());
        assert!(said.contains("flat cc: evicted 0 object(s)"), "{said}");
        std::fs::rename(&root, &large).unwrap();
        std::fs::rename(&small, &root).unwrap();
        let said = gc(stores);
        assert!(said.contains("flat cc: evicted 2 object(s)"), "{said}");
    }

    /// What `start` restores before serving, for flat stores.
    fn restored(state: &ServerState, ctx: &Facts) {
        state
            .store
            .bind_flat(ctx.flat.clone(), crate::flat::Use::Serve)
            .unwrap();
        restore_flat(&state_dir(&state.store.root), state, ctx).unwrap();
    }

    fn facts(settings: HubSettings, gc_prefixes: Vec<GcPrefix>) -> Facts {
        Facts {
            listen: String::new(),
            tls: false,
            mode: "shared-secret",
            s3: false,
            upstreams: Vec::new(),
            max_connections: 1,
            settings,
            gc_prefixes,
            flat: Vec::new(),
            config: None,
            config_hash: String::new(),
        }
    }

    fn retention(pairs: &[(&str, u64)]) -> DesiredState {
        DesiredState {
            generation: 1,
            prefix_retention: Some(
                pairs
                    .iter()
                    .map(|(p, d)| vk_hub_proto::registry::PrefixRetention {
                        prefix: (*p).into(),
                        retention_hours: d * 24,
                    })
                    .collect(),
            ),
            ..DesiredState::default()
        }
    }

    /// The inventory reports the cleanup windows the hub's must meet, at most [`MAX_NAMES`] of
    /// the config's, and whether it left any out.
    #[test]
    fn the_inventory_reports_the_retention_floors() {
        let root = enrolled("floors");
        let settings = HubSettings {
            min_retention_days: Some(30),
            ..HubSettings::default()
        };
        let own = vec![GcPrefix {
            path: "ci-pipeline".into(),
            retention_hours: 6,
        }];
        let link = open(
            &home(&root),
            &server_state(&root),
            &facts(settings.clone(), own),
        )
        .unwrap()
        .unwrap();
        let inventory = link.inventory();
        assert_eq!(inventory.min_retention_days, Some(30));
        assert_eq!(
            inventory.gc_prefixes,
            [PrefixRetention {
                prefix: "ci-pipeline".into(),
                retention_hours: 6,
            }]
        );
        assert!(!inventory.gc_prefixes_incomplete);
        assert!(inventory.hour_windows);

        let own = (0..=MAX_NAMES)
            .map(|i| GcPrefix {
                path: format!("p{i}"),
                retention_hours: 48,
            })
            .collect();
        let link = open(&home(&root), &server_state(&root), &facts(settings, own))
            .unwrap()
            .unwrap();
        let inventory = link.inventory();
        assert_eq!(inventory.gc_prefixes.len(), MAX_NAMES);
        assert_eq!(
            inventory.gc_prefixes[MAX_NAMES - 1].prefix,
            format!("p{}", MAX_NAMES - 1)
        );
        assert!(inventory.gc_prefixes_incomplete);
        // No floor set reports 0, so the hub tells it from an older registry, which reports none.
        let link = open(
            &home(&root),
            &server_state(&root),
            &facts(HubSettings::default(), Vec::new()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(link.inventory().min_retention_days, Some(0));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The hub lengthens the config's prefix windows, never shortens them, directly or
    /// through a sub-prefix, and adds its own only within the store-wide floor, and only with
    /// gc in `[hub] allow`.
    #[test]
    fn the_hub_lengthens_prefix_windows_within_the_floors() {
        let own = vec![GcPrefix {
            path: "ci-pipeline".into(),
            retention_hours: 48,
        }];
        let days = |w: &PrefixWindow| w.window.as_secs() / 86_400;
        let ctx = facts(allowing_gc(), own.clone());
        let (w, refused) = prefix_windows(&ctx, Some(&retention(&[("ci-pipeline", 1)])));
        assert_eq!((w.len(), days(&w[0]), refused), (1, 2, false));
        let (w, refused) = prefix_windows(&ctx, Some(&retention(&[("ci-pipeline", 5)])));
        assert_eq!((days(&w[0]), refused), (5, false));
        // Any window when the config sets no store-wide floor, else at least that floor.
        let (w, refused) = prefix_windows(&ctx, Some(&retention(&[("images", 1)])));
        assert_eq!((w.len(), days(&w[1]), refused), (2, 1, false));
        let floored = facts(
            HubSettings {
                min_retention_days: Some(7),
                ..allowing_gc()
            },
            own.clone(),
        );
        let (w, refused) = prefix_windows(&floored, Some(&retention(&[("images", 3)])));
        assert_eq!((w.len(), refused), (1, true), "below min_retention_days");
        // A window in hours is held to the same floors as one in days.
        let hours = |prefix: &str, retention_hours| DesiredState {
            generation: 1,
            prefix_retention: Some(vec![PrefixRetention {
                prefix: prefix.into(),
                retention_hours,
            }]),
            ..DesiredState::default()
        };
        let (w, refused) = prefix_windows(&ctx, Some(&hours("images", 6)));
        assert_eq!(
            (w.len(), w[1].window, refused),
            (2, Duration::from_secs(6 * 3600), false)
        );
        let (w, refused) = prefix_windows(&floored, Some(&hours("images", 7 * 24 - 1)));
        assert_eq!((w.len(), refused), (1, true), "an hour below 7 days");
        let (w, refused) = prefix_windows(&floored, Some(&hours("images", 7 * 24)));
        assert_eq!((w.len(), refused), (2, false));
        let (w, refused) = prefix_windows(&ctx, Some(&hours("images", 0)));
        assert_eq!((w.len(), refused), (1, true));
        let (w, refused) = prefix_windows(&floored, Some(&retention(&[("images", 10)])));
        assert_eq!((w.len(), days(&w[1]), refused), (2, 10, false));
        let (w, refused) = prefix_windows(&ctx, Some(&retention(&[("Bad", 10)])));
        assert_eq!((w.len(), refused), (1, true));
        // A sub-prefix of the config's own window is held to it, not only to the floor.
        let images = vec![GcPrefix {
            path: "images".into(),
            retention_hours: 90 * 24,
        }];
        let ctx90 = facts(allowing_gc(), images);
        let (w, refused) = prefix_windows(&ctx90, Some(&retention(&[("images/x", 7)])));
        assert_eq!(
            (w.len(), refused),
            (1, true),
            "below the config's images window"
        );
        let (w, refused) = prefix_windows(&ctx90, Some(&retention(&[("images/x", 120)])));
        assert_eq!((w.len(), days(&w[1]), refused), (2, 120, false));
        assert!(w[1].keep_holds, "keep holds under a window the hub added");
        assert!(!w[0].keep_holds, "and not under the config's own");
        let ctx = facts(HubSettings::default(), own);
        let (w, refused) = prefix_windows(&ctx, Some(&retention(&[("ci-pipeline", 5)])));
        assert_eq!((days(&w[0]), refused), (2, true), "gc is not allowed");
        assert_eq!(prefix_windows(&ctx, None), (w, false));
    }

    /// With `[hub] tokens = true` the registry takes tokens signed by the keys the hub sent,
    /// keeps them when a later desired state sends none, and takes them again on restart.
    #[test]
    fn token_keys_are_applied_kept_and_restored() {
        let root = enrolled("tokens");
        let settings = HubSettings {
            tokens: true,
            ..HubSettings::default()
        };
        let link = open_link(&root, settings.clone());
        assert_eq!(
            link.state.tokens.keys(),
            None,
            "no keys until the hub sends some"
        );
        let key = vk_hub_proto::token::TokenKey {
            kid: "1".repeat(32),
            public_key: vk_hub_proto::to_base64(&[1; 32]),
        };
        link.apply_desired(DesiredState {
            generation: 1,
            token_keys: Some(vec![key.clone()]),
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(link.state.tokens.keys(), Some(vec![key.clone()]));
        link.apply_desired(DesiredState {
            generation: 2,
            read_only: Some(false),
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(link.state.tokens.keys(), Some(vec![key.clone()]));

        let state = server_state(&root);
        restore_token_keys(&home(&root), &state, &facts(settings.clone(), Vec::new()));
        assert_eq!(state.tokens.keys(), Some(vec![key]));
        let state = server_state(&root);
        restore_token_keys(
            &home(&root),
            &state,
            &facts(HubSettings::default(), Vec::new()),
        );
        assert_eq!(state.tokens.keys(), None, "tokens = false takes none");
        assert!(link.inventory().tokens);

        // Enrolled with another hub since: what the first one sent is not taken.
        let enrollment = Enrollment {
            hub: "https://other-hub.invalid".into(),
            registry_id: "1".repeat(32),
            ca: false,
        };
        std::fs::write(
            dir(&root).join(ENROLLMENT_FILE),
            serde_json::to_vec(&enrollment).unwrap(),
        )
        .unwrap();
        let state = server_state(&root);
        restore_token_keys(&home(&root), &state, &facts(settings, Vec::new()));
        assert_eq!(
            state.tokens.keys(),
            Some(Vec::new()),
            "no keys from another hub"
        );
    }

    /// The subjects the hub revokes are refused from the desired state that names them, kept
    /// when a later one names none or too many, replaced by a new list, and refused again
    /// after a restart.
    #[test]
    fn revoked_subjects_are_applied_kept_and_restored() {
        let root = enrolled("revoked");
        let settings = HubSettings {
            tokens: true,
            ..HubSettings::default()
        };
        let link = open_link(&root, settings.clone());
        assert!(link.inventory().revokes_subjects);
        assert!(link.inventory().job_claims && link.inventory().pipeline_sources);
        assert!(!link.inventory().artifacts, "no [artifacts]");
        let node = |n: u8| format!("node:{}", n.to_string().repeat(32));
        link.apply_desired(DesiredState {
            generation: 1,
            revoked_subjects: Some(vec![node(1), node(2)]),
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(link.state.tokens.revoked(), Some(vec![node(1), node(2)]));
        link.apply_desired(DesiredState {
            generation: 2,
            read_only: Some(false),
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(link.state.tokens.revoked(), Some(vec![node(1), node(2)]));
        let too_many = (0..=MAX_REVOKED_SUBJECTS)
            .map(|i| format!("node:{i}"))
            .collect();
        link.apply_desired(DesiredState {
            generation: 3,
            revoked_subjects: Some(too_many),
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(link.state.tokens.revoked(), Some(vec![node(1), node(2)]));

        let state = server_state(&root);
        restore_token_keys(&home(&root), &state, &facts(settings.clone(), Vec::new()));
        assert_eq!(state.tokens.revoked(), Some(vec![node(1), node(2)]));

        // The hub drops one once no token for it can be live.
        link.apply_desired(DesiredState {
            generation: 4,
            revoked_subjects: Some(vec![node(2)]),
            ..DesiredState::default()
        })
        .unwrap();
        assert_eq!(link.state.tokens.revoked(), Some(vec![node(2)]));
        let state = server_state(&root);
        restore_token_keys(&home(&root), &state, &facts(settings, Vec::new()));
        assert_eq!(state.tokens.revoked(), Some(vec![node(2)]));
    }

    /// A hub that no longer knows the registry closes its tokens, now and across a restart,
    /// and so does `vk-registry leave` under a running `serve`.
    #[test]
    fn tokens_close_when_the_hub_no_longer_knows_the_registry_or_it_leaves() {
        use vk_hub_proto::RefusalCode;
        let settings = HubSettings {
            tokens: true,
            ..HubSettings::default()
        };
        let key = vk_hub_proto::token::TokenKey {
            kid: "1".repeat(32),
            public_key: vk_hub_proto::to_base64(&[1; 32]),
        };
        let with_key = DesiredState {
            generation: 1,
            token_keys: Some(vec![key.clone()]),
            ..DesiredState::default()
        };
        let root = enrolled("tokens-revoked");
        let link = open_link(&root, settings.clone());
        link.apply_desired(with_key.clone()).unwrap();
        let _ = session::refused(&link, RefusalCode::Superseded, "another session");
        assert_eq!(link.state.tokens.keys(), Some(vec![key.clone()]));
        let e = session::refused(&link, RefusalCode::Revoked, "revoked");
        assert!(e.is::<vk_peer::session::Permanent>());
        assert_eq!(link.state.tokens.keys(), Some(Vec::new()));
        assert!(
            matches!(link.state.tokens.check("vkt_a.b", 0), Some(Err(_))),
            "a token is refused, not taken for another credential"
        );
        let state = server_state(&root);
        restore_token_keys(&home(&root), &state, &facts(settings.clone(), Vec::new()));
        assert_eq!(state.tokens.keys(), Some(Vec::new()), "nor after a restart");

        let root = enrolled("tokens-left");
        let link = open_link(&root, settings);
        link.apply_desired(with_key).unwrap();
        assert!(!link.left());
        assert!(leave(&root).unwrap());
        assert!(link.left());
        link.close_tokens();
        assert_eq!(link.state.tokens.keys(), Some(Vec::new()));
    }
}
