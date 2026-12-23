//! Updating the registry to a `vk-registry` release its hub holds, on trial, through
//! [`vk_peer::trial`]:
//!
//! 1. the release is downloaded from the hub under the registry's signature into
//!    `<root>/hub/releases/<sha256>`, checked against the command's digest and size, its
//!    signature against `[hub] release_keys`, and its `--version` against the command's;
//! 2. the running binary is kept beside it, by its own sha256, to go back to;
//! 3. the registry records a trial and hands over to the release ([`handover`]), `alarm(2)`
//!    armed in it past the trial's deadline: started beside the registry under systemd, which
//!    finishes its open transfers, or executed in its place with the listening sockets;
//! 4. the release, once in session with the hub, records confirmation, then installs itself
//!    over the installed binary's path, by rename, and reports the update done; a registry
//!    stopped in between finishes the install on its next start.
//!
//! Until then the installed binary is left as it is: whatever starts `vk-registry serve` —
//! a supervisor restarting a release that crashed or hung, or a person — starts the previous
//! one, which counts the attempt and hands over again ([`on_start`]), or, past
//! [`MAX_ATTEMPTS`](vk_peer::trial::MAX_ATTEMPTS) or the deadline, takes the registry back and
//! reports the update rolled back. So `serve` needs a supervisor that restarts it: a release
//! that cannot reach the hub is ended by its alarm, and nothing else starts the registry
//! again. The registry notes no signals, so a SIGTERM ends it at once, as it always has, and
//! under systemd the release beside it with it; one arriving after an exec ends the release,
//! which a supervisor told to stop does not start again, and the next start hands over again.
//!
//! The installed binary is the one `serve` last started from outside `<root>/hub/`, recorded
//! when it opens its hub link: a confirmed release goes on running from `releases/`, and the
//! next update still replaces the installed path.

use std::path::Path;
use std::sync::{Arc, Mutex, TryLockError};

use anyhow::{Context, Result, bail};
use vk_fs::{Dir, Named};
use vk_hub_proto::registry::{Command, Operation};
use vk_hub_proto::{Outcome, UpdatePhase, UpdateProgress};
use vk_peer::trial::{self, Asked, Keeper, KeptIn, TRIAL_WINDOW, Trial};

pub use vk_peer::trial::Start;

use super::state::Persisted;
use super::{Link, Replaced, Standing};
use crate::artifacts::folds::{FOLDS_SINCE, may_have_folds};
use crate::cachehome::ServerDir;
use crate::config::Stores;
use crate::handover::{self, Shape};

/// A store `serve` is about to open: its configured path, and the directory it opened there or
/// was handed, `None` when there is none yet.
#[derive(Clone, Copy)]
pub struct StoreRoot<'a> {
    pub path: &'a Path,
    pub open: Option<&'a Arc<Dir>>,
}

impl StoreRoot<'_> {
    /// Whether it may be sharded: as open, which a release handed the directory serves, or at
    /// its path, which one that takes none opens.
    fn sharded(&self) -> bool {
        self.open
            .is_some_and(|d| crate::layout::needs_sharded_reader_in(d))
            || crate::layout::needs_sharded_reader(self.path)
    }

    /// Whether this artifact store may have folded files. Like [`StoreRoot::sharded`], this looks
    /// at the open directory and at the path.
    fn folds(&self) -> bool {
        self.open.is_some_and(|d| may_have_folds(d)) || may_have_folds_at(self.path)
    }
}

/// [`may_have_folds`] for the artifact store at `root`, if there is one.
fn may_have_folds_at(root: &Path) -> bool {
    match Dir::open(root) {
        Ok(root) => may_have_folds(&root),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// What a store holds, or may hold, that older releases cannot read.
#[derive(Clone, Copy)]
struct Holds {
    /// The store is sharded: only [`crate::layout::SHARDED_SINCE`] and later read it.
    shards: bool,
    /// Files are folded: only [`FOLDS_SINCE`] and later read them. Always false for an image store.
    folds: bool,
}

/// The previous binary's part in a trial, run by `serve` before anything else
/// ([`trial::on_start`]), on what the image store it is about to serve keeps for its hub. The
/// release must still read both stores, or it is rolled back.
///
/// Ignore trials from another enrollment. Older releases could write them into the
/// new enrollment after `join --replace`.
///
/// When this process is the release on trial and runs on, note the enrollment it is on trial
/// in, by its running file: the state just read, or none, may not be there to be read again.
pub fn on_start(image: StoreRoot<'_>, artifacts: Option<StoreRoot<'_>>, now: u64) -> Start {
    let start = take_part(image, artifacts, now);
    if matches!(start, Start::Run) && trial::started_on_trial() {
        put_on_trial(trial::kept_in());
    }
    start
}

fn take_part(image: StoreRoot<'_>, artifacts: Option<StoreRoot<'_>>, now: u64) -> Start {
    // No store yet: no trial, but for the default one's, kept outside it.
    let place = match image.open {
        Some(dir) => super::state_dir(dir),
        None => ServerDir::Outside(crate::cachehome::server_dir(image.path, super::HUB_DIR)),
    };
    // Private to this user, as the link requires: the release it names is run.
    let private = |dir: Dir| vk_peer::net::check_private_dir(&dir).map(|()| dir);
    let dir = match super::open_dir(&place).and_then(private) {
        Ok(dir) => dir,
        Err(e) if vk_peer::net::is_not_found(&e) => return Start::Run,
        Err(e) => {
            eprintln!("vk-registry: hub: {e:#}");
            return Start::Run;
        }
    };
    if let (Ok(enrollment), Ok(p)) = (super::read_enrollment(&dir), Persisted::load_state(&dir))
        && p.trial.is_some()
        && p.issuer
            .is_some_and(|(hub, id)| hub != enrollment.hub || id != enrollment.registry_id)
    {
        eprintln!("vk-registry: hub: an update of the enrollment replaced is dropped");
        return Start::Run;
    }
    let stores = || {
        let of = |s: StoreRoot<'_>, folds| {
            let shards = s.sharded();
            Holds { shards, folds }
        };
        std::iter::once((image.path, of(image, false)))
            .chain(artifacts.map(|s| (s.path, of(s, s.folds()))))
    };
    trial::on_start_admitting::<Persisted>(&dir, now, |t| {
        reads_stores(stores(), &t.version, &t.sha256)
    })
}

/// The enrollment this process, a release, is on trial in. Until the trial ends, `alarm(2)`
/// ends the process past the deadline:
///
/// | the enrollment ([`Standing`])           | the hub is reached    | meanwhile          |
/// |-----------------------------------------|-----------------------|--------------------|
/// | in place                                | confirmed, installed  | the deadline holds |
/// | cannot be told, or a `join` is at work  | asked again later     | the deadline holds |
/// | over: removed, or another took its place | failed, not installed | no deadline        |
///
/// Only an enrollment that is over ends the deadline without a confirmation: a
/// `join --replace` that fails puts one moved aside back, with its trial. A trial once
/// confirmed is installed, whatever became of its enrollment since.
///
/// One a process, as its alarm is. [`confirm`] holds it throughout, so that no enrollment is
/// found over while its release is installed.
static ON_TRIAL: Mutex<Option<KeptIn>> = Mutex::new(None);

pub(super) fn put_on_trial(enrollment: KeptIn) {
    *ON_TRIAL.lock().unwrap_or_else(|e| e.into_inner()) = Some(enrollment);
}

/// The image store and the artifact store the config file names now: the release handed over to
/// reads the file again, which may have been changed since `serve` read it. With no config
/// file, the paths of those served.
fn configured(link: &Link) -> Result<Stores, String> {
    match &link.ctx.config {
        Some(source) => source
            .stores()
            .map_err(|e| format!("reading {} again: {e:#}", source.file.display())),
        None => {
            let store = &link.state.store;
            let artifacts = store.artifacts();
            Ok(Stores {
                image: store.root.shown().to_path_buf(),
                artifacts: artifacts.map(|a| a.root().to_path_buf()),
                folds: artifacts.is_some_and(|a| a.fold_after.is_some()),
            })
        }
    }
}

/// Whether the release `version`, hashing to `sha256`, reads the stores now at the paths
/// [`configured`], and knows the `[artifacts.fold]` section if the configuration has one.
fn reads_configured(configured: &Stores, version: &str, sha256: &str) -> Result<(), String> {
    if configured.folds {
        let section = "the [artifacts.fold] section of the configuration";
        trial::check_floor("vk-registry", version, sha256, FOLDS_SINCE, section).map_err(|e| {
            format!(
                "{e}: remove the section and restart the registry. Then run `vk-registry unfold \
                 --all`"
            )
        })?;
    }
    let of = |root: &Path, folds| {
        let shards = crate::layout::needs_sharded_reader(root);
        Holds { shards, folds }
    };
    let root = configured.image.as_path();
    let artifacts = configured.artifacts.as_deref();
    let roots = std::iter::once((root, of(root, false)))
        .chain(artifacts.map(|r| (r, of(r, may_have_folds_at(r)))));
    reads_stores(roots, version, sha256)
}

/// Last before the release starts: whether it reads the stores [`configured`], and finds its
/// trial, which is beside the image store served. It opens that store by its path, unless it
/// takes the `dirs` handed over.
pub(super) fn takes_over(link: &Link, version: &str, sha256: &str, dirs: bool) -> Result<()> {
    let configured = configured(link).map_err(anyhow::Error::msg)?;
    let (root, served) = (&configured.image, &link.state.store.root);
    let handed = dirs && served.shown() == root;
    if !handed && !matches!(served.names(root), Named::Here) {
        bail!(
            "{}, the image store configured now, is not the one served, which holds the \
             release's trial",
            root.display()
        );
    }
    // As the release looks for it: the default store's is elsewhere, while its path names it.
    link.in_place()?;
    let place = super::state_dir(served);
    if !super::open_dir(&place)?.same(&link.opened)? {
        bail!(
            "the release would look for its trial in {}, which does not hold it",
            place.path().display()
        );
    }
    reads_configured(&configured, version, sha256).map_err(anyhow::Error::msg)
}

/// Whether the release `version`, whose binary has the hash `sha256`, reads the stores at `roots`,
/// each given with what it holds.
fn reads_stores<'a>(
    roots: impl IntoIterator<Item = (&'a Path, Holds)>,
    version: &str,
    sha256: &str,
) -> Result<(), String> {
    let since = |floor, what: &str| trial::check_floor("vk-registry", version, sha256, floor, what);
    for (root, holds) in roots {
        let root = root.display();
        if holds.shards {
            since(
                crate::layout::SHARDED_SINCE,
                &format!("the sharded store at {root}"),
            )?;
        }
        if holds.folds {
            since(
                FOLDS_SINCE,
                &format!("the store with folded files at {root}"),
            )
            .map_err(|e| {
                format!(
                    "{e}: if the configuration has an [artifacts.fold] section, remove the section \
                     and restart the registry. Then run `vk-registry unfold --all`"
                )
            })?;
        }
    }
    Ok(())
}

impl Keeper for Link {
    type Ledger = Persisted;

    fn dir(&self) -> std::io::Result<Dir> {
        self.opened.try_clone()
    }

    fn trial(&self) -> Option<Trial> {
        self.persisted().trial.clone()
    }

    fn change<R>(&self, f: impl FnOnce(&mut Persisted) -> R) -> Result<R> {
        self.update(f)
    }
}

/// The release on trial reached the hub: record that it passed, install it over the installed
/// binary and report the update done ([`trial::confirm`]), or not yet, or fail the update, by
/// where its enrollment stands ([`ON_TRIAL`]). Only the link opened on the enrollment replaced
/// can report that failure. The release then serves on until the next start, which runs the
/// installed binary.
pub(super) fn confirm(link: &Link) {
    let on_trial = ON_TRIAL.lock().unwrap_or_else(|e| e.into_inner());
    settle(link);
    drop(on_trial);
    outlive_enrollment(&link.state.store.root);
}

fn settle(link: &Link) {
    // One recorded no more, as in a state that did not parse, leaves the deadline as it is, for
    // the supervisor to start the installed binary.
    let Some(trial) = trial::on_trial(link) else {
        return;
    };
    // So that it is not moved aside between the look at it and the confirmation. A lock that
    // cannot be taken otherwise does not keep a release from being confirmed.
    let kept = ServerDir::adopted(&link.state.store.root, super::HUB_DIR);
    let change =
        (kept.hold().map_err(Into::into)).and_then(|at| super::lock_change(at.dir(), false));
    if !trial.passed() && (change.as_ref()).is_err_and(|e| e.is::<crate::layout::Busy>()) {
        // The session asks again at each heartbeat.
        return;
    }
    match super::standing(&link.dir, &link.opened) {
        _ if trial.passed() => return trial::confirm(link),
        Standing::InPlace => return trial::confirm(link),
        // The session asks again at each heartbeat.
        Standing::Unknown => return,
        Standing::Over => {}
    }
    let why = format!(
        "the release is not installed: {}",
        Replaced(link.path.clone())
    );
    eprintln!("vk-registry: hub: {why}");
    match trial::failed(link, &trial.command, &trial.version, &trial.sha256, &why) {
        Ok(()) => {
            vk_peer::update::alarm(None, 0);
        }
        Err(e) => eprintln!("vk-registry: hub: {e:#}"),
    }
}

/// Let a release on trial serve on past its deadline once the enrollment it is on trial in,
/// that of the store open on `root`, is over ([`ON_TRIAL`]): nothing is left to roll back, and
/// the installed binary runs from the next start. Whether the release is on trial still.
///
/// Where the enrollment belongs is looked up each time: the default store keeps one an older
/// release left in it there only while it is there, so not while it is moved aside.
pub(super) fn outlive_enrollment(root: &Arc<Dir>) -> bool {
    let mut on_trial = match ON_TRIAL.try_lock() {
        Ok(on_trial) => on_trial,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        // Being confirmed.
        Err(TryLockError::WouldBlock) => return true,
    };
    let Some(enrollment) = &mut *on_trial else {
        return false;
    };
    // The trial ended.
    if !vk_peer::update::alarm_armed() {
        *on_trial = None;
        return false;
    }
    let place = &super::state_dir(root);
    if matches!(enrollment, KeptIn::Unknown) {
        *enrollment = trial::kept_in();
    }
    let over = match enrollment {
        KeptIn::Dir(dir) => super::standing(place, dir) == Standing::Over,
        // Removed before it was opened: with its enrollment, unless the one there has had
        // releases, which one made since has not.
        KeptIn::Removed => {
            let releases =
                super::open_dir(place).and_then(|dir| Ok(dir.dir(Path::new(trial::RELEASES))?));
            releases.is_err_and(|e| vk_peer::net::is_not_found(&e))
        }
        KeptIn::Unknown => false,
    };
    if !over {
        return true;
    }
    vk_peer::update::alarm(None, 0);
    eprintln!(
        "vk-registry: hub: release {} on trial is not installed: the enrollment in {} was \
         replaced or removed; it serves until the registry is restarted, which starts the \
         installed binary",
        env!("CARGO_PKG_VERSION"),
        place.path().display()
    );
    *on_trial = None;
    false
}

/// Whether the registry takes `command`, an update: `Ok` with its first outcome, `Err` with
/// why it refuses.
pub(super) fn accept(link: &Link, command: &Command) -> Result<Outcome, String> {
    let Operation::Update {
        version,
        sha256,
        size,
        signature,
    } = &command.op
    else {
        return Err("not an update".to_string());
    };
    if link.persisted().update_under_way() {
        return Err("an update is under way already".to_string());
    }
    if handover::overlapped() {
        return Err(
            "the registry this release updated is still finishing its transfers as the unit's \
             main process"
                .to_string(),
        );
    }
    let store = &link.state.store;
    let image = Holds {
        shards: store.is_sharded(),
        folds: false,
    };
    let artifacts = store.artifacts().map(|a| {
        let holds = Holds {
            shards: a.is_sharded(),
            folds: may_have_folds(&a.store().root),
        };
        (a.root(), holds)
    });
    let roots = std::iter::once((store.root.shown(), image)).chain(artifacts);
    reads_stores(roots, version, sha256)?;
    reads_configured(&configured(link)?, version, sha256)?;
    let outcome = trial::check::<Persisted>(
        &Asked {
            version,
            sha256,
            size: *size,
            signature: signature.as_deref(),
        },
        env!("CARGO_PKG_VERSION"),
        link.ctx.settings.allow_downgrade,
        &link.policy,
        link.persisted().installed.as_deref(),
        &link.opened,
    )?;
    if outcome == Outcome::Accepted {
        link.in_place().map_err(|e| format!("{e:#}"))?;
    }
    Ok(outcome)
}

/// Carry out the update `command` was accepted for: download, check, keep the running binary,
/// record the trial and execute the release. Reports a failure and serves on.
pub(super) fn spawn(link: Arc<Link>, command: Command) {
    tokio::spawn(async move {
        if let Err(e) = prepare(&link, &command).await {
            eprintln!("vk-registry: hub: update failed: {e:#}");
            if let Err(e) = failed(&link, &command, &format!("{e:#}")) {
                eprintln!("vk-registry: hub: {e:#}");
            }
        }
    });
}

/// Record that the update `command` failed with `why`. A trial recorded before an exec that
/// failed is undone, and its release dropped: no release runs on trial.
pub(super) fn failed(link: &Link, command: &Command, why: &str) -> Result<()> {
    let Operation::Update {
        version, sha256, ..
    } = &command.op
    else {
        return Ok(());
    };
    trial::failed(link, &command.id, version, sha256, why)
}

pub(super) async fn prepare(link: &Arc<Link>, command: &Command) -> Result<()> {
    let Operation::Update {
        version,
        sha256,
        size,
        ..
    } = &command.op
    else {
        return Ok(());
    };
    let progress = |phase| UpdateProgress {
        command: command.id.clone(),
        version: version.clone(),
        sha256: sha256.clone(),
        phase,
        message: None,
    };
    link.update(|p| p.update = Some(progress(UpdatePhase::Downloading)))?;
    let fetch = vk_peer::update::Download {
        hub: &link.enrollment.hub,
        tls: &link.tls,
        identity: &link.identity,
        id: &link.enrollment.registry_id,
        id_header: vk_hub_proto::registry::REGISTRY_HEADER,
        path: vk_hub_proto::registry::RELEASE_PATH,
        sign: vk_hub_proto::download_message,
        sha256,
        size: *size,
        mode: 0o700,
    };
    let installed = link.persisted().installed.clone();
    link.in_place()?;
    let staged =
        trial::stage::<Persisted>(&link.opened, &fetch, &command.id, version, installed).await;
    // Report replacement first because it can explain a staging failure.
    link.in_place()?;
    let (trial, binary) = staged?;
    // Off the runtime: it reads the whole release.
    let file = binary.file().try_clone().context("reading the release")?;
    let takes = tokio::task::spawn_blocking(move || handover::takes(&file))
        .await
        .context("reading the release")??;
    let shape = Shape::of(takes);
    // Held across the hand-over: a gc under way finishes first, and none starts after.
    let _gc = link.gc_running.lock().await;
    // Start the window after gc: collection can take longer than the window.
    let trial = Trial {
        deadline: vk_peer::now_secs() + TRIAL_WINDOW.as_secs(),
        ..trial
    };
    let deadline = trial.deadline;
    // Execute the release only if the next start can find its trial.
    link.record(|p| {
        p.trial = Some(trial);
        p.update = Some(progress(UpdatePhase::Validating));
    })?;
    let state = &link.state;
    // Last before the release starts, which reads the config file as it is then: it may have
    // changed since the update was accepted. A refusal undoes the trial ([`failed`]).
    let still_taken = || takes_over(link, version, sha256, takes.dirs);
    let e = match shape {
        Shape::Plain => {
            // Stopping the rebuilds may take a few seconds, so stop them before the config file is
            // checked.
            let _stopped = handover::stop_rebuilds(state).await;
            still_taken()?;
            eprintln!("vk-registry: hub: executing vk-registry {version} on trial");
            state.handover.begin()?;
            let e = handover::exec_plain(&binary, deadline);
            state.handover.resume();
            e
        }
        Shape::Exec | Shape::Overlap => {
            // Executed, the release takes over once the requests open had their grace, which
            // this process serves meanwhile; started beside it, the release serves them.
            let _stopped = match shape {
                Shape::Exec => Some(handover::drain(state).await?),
                _ => None,
            };
            let handing = state.clone();
            let handed =
                match tokio::task::spawn_blocking(move || handover::hand_over(&handing)).await {
                    Ok(handed) => handed?,
                    // A panic in there may leave the lock table frozen and the accounts db
                    // closed: end, as when the db cannot be opened again, for the supervisor
                    // to start the registry afresh, which retries the release.
                    Err(e) => {
                        eprintln!("vk-registry: hub: handing the registry over: {e}; ending");
                        std::process::exit(1);
                    }
                };
            // Once nothing is served here any more, so no edit of the config goes unseen.
            if let Err(e) = still_taken() {
                handover::take_back_handed(state, handed).await;
                return Err(e);
            }
            link.hand_over();
            let e = if shape == Shape::Overlap {
                eprintln!(
                    "vk-registry: hub: starting vk-registry {version} on trial beside this \
                     process"
                );
                let drain = link.ctx.settings.update_drain();
                handover::overlap(state, &binary, deadline, handed, takes.dirs, drain).await
            } else {
                eprintln!(
                    "vk-registry: hub: executing vk-registry {version} on trial, with the \
                     listening sockets"
                );
                handover::exec(state, &binary, deadline, handed, takes.dirs).await
            };
            link.take_back();
            e
        }
    };
    Err(e)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    use super::*;

    /// [`super::on_start`] as `serve` runs it on the stores at `root` and `artifacts`.
    fn on_start(root: &Path, artifacts: Option<&Path>, now: u64) -> Start {
        let open = |p: &Path| Dir::open(p).ok().map(Arc::new);
        let (image, artifact) = (open(root), artifacts.and_then(open));
        super::on_start(
            StoreRoot {
                path: root,
                open: image.as_ref(),
            },
            artifacts.map(|path| StoreRoot {
                path,
                open: artifact.as_ref(),
            }),
            now,
        )
    }

    /// A distant deadline distinct from the passed marker.
    const LATER: u64 = 1 << 40;

    fn temp(tag: &str) -> (PathBuf, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("vk-registry-trial-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = super::super::dir(&root);
        std::fs::create_dir_all(dir.join(trial::RELEASES)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        (root, dir)
    }

    fn update() -> Operation {
        Operation::Update {
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            size: 1,
            signature: None,
        }
    }

    fn trial(dir: &Path, attempts: u32) -> Trial {
        Trial {
            command: "c".into(),
            version: "9.9.9".into(),
            sha256: "0".repeat(64),
            exe: dir.join("absent-exe"),
            exe_id: (0, 0),
            next: dir.join("absent-next"),
            previous: "1".repeat(64),
            attempts,
            deadline: LATER,
            confirmed: false,
        }
    }

    /// An exhausted trial is rolled back in the registry's state file, with its command
    /// failed in the journal.
    #[test]
    fn a_trial_past_its_attempts_is_rolled_back_on_start() {
        let (root, dir) = temp("attempts");
        let mut p = Persisted::default();
        p.journal("c", update(), u64::MAX, Outcome::Accepted, 0);
        p.trial = Some(trial(&dir, trial::MAX_ATTEMPTS));
        p.save(&Dir::open(&dir).unwrap()).unwrap();
        assert!(matches!(on_start(&root, None, 1), Start::Run));
        let p = Persisted::load(&Dir::open(&dir).unwrap()).unwrap();
        assert!(p.trial.is_none());
        assert_eq!(p.update.as_ref().unwrap().phase, UpdatePhase::RolledBack);
        assert!(matches!(*p.outcome("c").unwrap(), Outcome::Failed { .. }));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A release on trial is rolled back, and not run again, if the registry restarts with an
    /// artifact store that the release cannot read: a sharded store, or a store with a folded file.
    /// The registry accepted the release while it served only stores that the release reads.
    #[test]
    fn a_trial_restarted_beside_a_store_it_cannot_read_is_rolled_back() {
        rolled_back_beside("sharded", "0.141.0", false, "the sharded store at");
        rolled_back_beside("folded", "0.143.0", true, "the store with folded files at");
    }

    fn rolled_back_beside(tag: &str, version: &str, folded: bool, why: &str) {
        let (root, dir) = temp(tag);
        let next = dir.join(trial::RELEASES).join("2".repeat(64));
        std::fs::write(&next, b"release").unwrap();
        let mut p = Persisted::default();
        p.journal("c", update(), u64::MAX, Outcome::Accepted, 0);
        p.trial = Some(Trial {
            version: version.into(),
            sha256: vk_peer::update::hash_file(&next).unwrap(),
            next,
            ..trial(&dir, 1)
        });
        p.save(&Dir::open(&dir).unwrap()).unwrap();
        let artifacts = root.with_extension("artifacts");
        let _ = std::fs::remove_dir_all(&artifacts);
        assert!(matches!(
            on_start(&root, Some(&artifacts), 1),
            Start::Exec(..)
        ));
        drop(crate::Store::new(artifacts.clone()).unwrap());
        if folded {
            // The release reads this sharded store as long as no file is folded.
            assert!(matches!(
                on_start(&root, Some(&artifacts), 1),
                Start::Exec(..)
            ));
            let tags = artifacts.join("repos/folds").join("ab".repeat(32));
            std::fs::create_dir_all(tags.join("tags")).unwrap();
            std::fs::write(tags.join("tags/current"), "a fold").unwrap();
        }
        assert!(matches!(on_start(&root, Some(&artifacts), 1), Start::Run));
        let p = Persisted::load(&Dir::open(&dir).unwrap()).unwrap();
        assert!(p.trial.is_none());
        assert_eq!(p.update.as_ref().unwrap().phase, UpdatePhase::RolledBack);
        let Some(Outcome::Failed { message }) = p.outcome("c") else {
            panic!("the update is not failed");
        };
        assert!(
            message.contains(&format!("{why} {}", artifacts.display())),
            "{message}"
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&artifacts);
    }

    /// A trial is the one of the store opened, wherever it was moved since: its state, its
    /// release and its layout are looked at there, and the store at its path now is untouched.
    /// That one's layout refuses a release all the same, as a release that takes no directory
    /// opens it.
    #[test]
    fn a_trial_is_of_the_store_opened_whatever_its_path_names() {
        for sharded in [false, true] {
            let (root, dir) = temp(if sharded { "moved-sharded" } else { "moved" });
            let next = dir.join(trial::RELEASES).join("2".repeat(64));
            std::fs::write(&next, b"release").unwrap();
            let mut p = Persisted::default();
            p.journal("c", update(), u64::MAX, Outcome::Accepted, 0);
            p.trial = Some(Trial {
                version: "0.141.0".into(),
                sha256: vk_peer::update::hash_file(&next).unwrap(),
                next,
                ..trial(&dir, 1)
            });
            p.save(&Dir::open(&dir).unwrap()).unwrap();
            let open = Arc::new(Dir::open(&root).unwrap());
            let moved = root.with_extension("moved");
            let _ = std::fs::remove_dir_all(&moved);
            std::fs::rename(&root, &moved).unwrap();
            // Another store there, its own trial past its attempts.
            let decoy = root.join(super::super::HUB_DIR);
            std::fs::create_dir_all(decoy.join(trial::RELEASES)).unwrap();
            std::fs::write(decoy.join(trial::RELEASES).join("2".repeat(64)), b"decoy").unwrap();
            let other = Persisted {
                trial: Some(trial(&decoy, trial::MAX_ATTEMPTS)),
                ..Persisted::default()
            };
            other.save(&Dir::open(&decoy).unwrap()).unwrap();
            if sharded {
                std::fs::write(root.join(crate::layout::LAYOUT_FILE), b"sharded-v1\n").unwrap();
            }
            let before = std::fs::read(decoy.join("state.json")).unwrap();

            let started = super::on_start(
                StoreRoot {
                    path: &root,
                    open: Some(&open),
                },
                None,
                1,
            );
            let state = moved.join(super::super::HUB_DIR);
            let p = Persisted::load(&Dir::open(&state).unwrap()).unwrap();
            let release = state.join(trial::RELEASES).join("2".repeat(64));
            if sharded {
                assert!(matches!(started, Start::Run));
                assert!(p.trial.is_none());
                assert_eq!(p.update.as_ref().unwrap().phase, UpdatePhase::RolledBack);
                assert!(!release.exists());
            } else {
                let Start::Exec(binary, _) = started else {
                    panic!("the release is not started");
                };
                use std::os::unix::fs::FileExt;
                let mut body = [0; 7];
                binary.file().read_exact_at(&mut body, 0).unwrap();
                assert_eq!(&body, b"release");
                assert_eq!(p.trial.unwrap().attempts, 2);
                assert_eq!(std::fs::read(&release).unwrap(), b"release");
            }
            assert_eq!(std::fs::read(decoy.join("state.json")).unwrap(), before);
            assert_eq!(
                std::fs::read(decoy.join(trial::RELEASES).join("2".repeat(64))).unwrap(),
                b"decoy"
            );
            for dir in [&root, &moved] {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    #[test]
    fn a_state_that_cannot_be_read_does_not_stop_serve() {
        let (root, dir) = temp("corrupt");
        std::fs::write(dir.join("state.json"), b"{ not json").unwrap();
        assert!(matches!(on_start(&root, None, 1), Start::Run));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A hub directory others can enter starts no release: `serve` runs on, and refuses it as it
    /// opens its link.
    #[test]
    fn a_trial_others_could_have_written_is_not_run() {
        let (root, dir) = temp("open");
        let next = dir.join(trial::RELEASES).join("2".repeat(64));
        std::fs::write(&next, b"release").unwrap();
        let p = Persisted {
            trial: Some(Trial {
                sha256: vk_peer::update::hash_file(&next).unwrap(),
                next,
                ..trial(&dir, 1)
            }),
            ..Persisted::default()
        };
        p.save(&Dir::open(&dir).unwrap()).unwrap();
        let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o755);
        assert!(matches!(on_start(&root, None, 1), Start::Run));
        mode(0o700);
        assert!(matches!(on_start(&root, None, 1), Start::Exec(..)));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A confirmed release stopped before installation replaces the installed binary on
    /// the next start and completes the update.
    #[test]
    fn a_confirmed_release_is_installed_on_the_next_start() {
        let (root, dir) = temp("confirmed");
        let exe = root.join("vk-registry");
        std::fs::write(&exe, b"previous").unwrap();
        let next = dir.join(trial::RELEASES).join("2".repeat(64));
        std::fs::write(&next, b"release").unwrap();
        let sha = vk_peer::update::hash_file(&next).unwrap();
        let meta = std::fs::metadata(&exe).unwrap();
        let mut p = Persisted::default();
        p.journal("c", update(), u64::MAX, Outcome::Accepted, 0);
        p.trial = Some(Trial {
            sha256: sha.clone(),
            exe: exe.clone(),
            exe_id: (meta.dev(), meta.ino()),
            next,
            confirmed: true,
            ..trial(&dir, 1)
        });
        p.save(&Dir::open(&dir).unwrap()).unwrap();
        let Start::Exec(binary, deadline) = on_start(&root, None, 1) else {
            panic!("the installed release is not run");
        };
        assert_eq!((binary.path(), deadline), (exe.as_path(), None));
        assert_eq!(vk_peer::update::hash_file(&exe).unwrap(), sha);
        let p = Persisted::load(&Dir::open(&dir).unwrap()).unwrap();
        assert!(p.trial.is_none());
        assert_eq!(p.update.as_ref().unwrap().phase, UpdatePhase::Done);
        assert_eq!(*p.outcome("c").unwrap(), Outcome::Done);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The release running keeps, from its start, the enrollment it is on trial in, and outlives
    /// it past the trial's deadline: also where the enrollment went before its state was read,
    /// was moved by `serve` meanwhile, was replaced, or was aside at the start of a `serve` that
    /// could not move it.
    #[test]
    fn a_release_started_on_trial_outlives_its_enrollment() {
        const NAME: &str = "hub::update::tests::a_release_started_on_trial_outlives_its_enrollment";
        const RELEASE: &str = "VK_TEST_TRIAL_RELEASE";
        const CASE: &str = "VK_TEST_TRIAL_CASE";
        if let Some(root) = vk_testchild::child_marker(RELEASE) {
            return release_on_trial(Path::new(&root), &std::env::var(CASE).unwrap());
        }
        // Alone: a copy of the binary is run, which no other child may hold open to write.
        if vk_testchild::rerun_alone(NAME) {
            return;
        }
        for case in [
            "removed",
            "gone",
            "anew",
            "replaced",
            "aside",
            "adopted",
            "unadopted",
        ] {
            let (root, dir) = temp(&format!("outlived-{case}"));
            let next = dir.join(trial::RELEASES).join("2".repeat(64));
            std::fs::copy(std::env::current_exe().unwrap(), &next).unwrap();
            let p = Persisted {
                trial: Some(Trial {
                    next: next.clone(),
                    ..trial(&dir, 1)
                }),
                ..Persisted::default()
            };
            p.save(&Dir::open(&dir).unwrap()).unwrap();
            let mut release = std::process::Command::new(&next);
            release.args(["--exact", NAME, "--nocapture"]);
            let output = vk_testchild::mark_child(&mut release, NAME)
                .env(RELEASE, &root)
                .env(CASE, case)
                .output()
                .unwrap();
            vk_testchild::ran_alone(NAME, &output);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// [`a_release_started_on_trial_outlives_its_enrollment`], in the release.
    fn release_on_trial(root: &Path, case: &str) {
        // SAFETY: `alarm` takes a count and touches no memory.
        let arm = |secs| unsafe { libc::alarm(secs) };
        let hub = super::super::dir(root);
        let aside = root.join("hub.replaced-1");
        let replace = || {
            std::fs::rename(&hub, &aside).unwrap();
            super::super::tests::enrolled_at(&hub);
        };
        // The binary that executed it armed the deadline.
        arm(3600);
        match case {
            "gone" => std::fs::remove_dir_all(&hub).unwrap(),
            "anew" => {
                std::fs::remove_dir_all(&hub).unwrap();
                super::super::tests::enrolled_at(&hub);
            }
            "replaced" => replace(),
            "aside" => std::fs::rename(&hub, &aside).unwrap(),
            _ => {}
        }
        // `serve` moves the state of the default store alone.
        let store = match case {
            "adopted" | "unadopted" => {
                let store = crate::cachehome::cache_base().unwrap().join("registry");
                std::fs::create_dir_all(store.parent().unwrap()).unwrap();
                std::fs::rename(root, &store).unwrap();
                store
            }
            _ => root.to_path_buf(),
        };
        let (hub, aside) = (store.join("hub"), store.join("hub.replaced-1"));
        if case == "unadopted" {
            std::fs::rename(&hub, &aside).unwrap();
        }
        assert!(matches!(on_start(&store, None, 1), Start::Run));
        assert_ne!(arm(3600), 0, "no deadline");
        let opened = Arc::new(Dir::open(&store).unwrap());
        crate::cachehome::adopt_server_state(&opened, None);
        let place = super::super::state_dir(&opened);
        let still = || {
            assert!(outlive_enrollment(&opened));
            assert_ne!(arm(3600), 0, "disarmed");
        };
        match case {
            "removed" => {
                still();
                std::fs::remove_dir_all(&hub).unwrap();
            }
            "aside" => {
                still();
                super::super::tests::enrolled_at(&hub);
            }
            "adopted" => {
                assert!(!store.join("hub").exists() && place.path().is_dir());
                still();
                std::fs::rename(place.path(), place.path().with_file_name("hub.replaced-1"))
                    .unwrap();
                still();
                super::super::tests::enrolled_at(&place.path());
            }
            "unadopted" => {
                still();
                std::fs::rename(&aside, &hub).unwrap();
                still();
                std::fs::rename(&hub, &aside).unwrap();
                super::super::tests::enrolled_at(&hub);
            }
            _ => {}
        }
        assert!(!outlive_enrollment(&opened));
        assert_eq!(arm(0), 0, "still armed");
    }
}
