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

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use vk_fs::{Dir, Named};
use vk_hub_proto::registry::{Command, Operation};
use vk_hub_proto::{Outcome, UpdatePhase, UpdateProgress};
use vk_peer::trial::{self, Asked, Keeper, TRIAL_WINDOW, Trial};

pub use vk_peer::trial::Start;

use super::Link;
use super::state::Persisted;
use crate::cachehome::ServerDir;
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
}

/// The previous binary's part in a trial, run by `serve` before anything else
/// ([`trial::on_start`]), on what the image store it is about to serve keeps for its hub. The
/// release must still read both stores, or it is rolled back.
///
/// Ignore trials from another enrollment. Older releases could write them into the
/// new enrollment after `join --replace`.
pub fn on_start(image: StoreRoot<'_>, artifacts: Option<StoreRoot<'_>>, now: u64) -> Start {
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
        std::iter::once(image)
            .chain(artifacts)
            .map(|s| (s.path, s.sharded()))
    };
    trial::on_start_admitting::<Persisted>(&dir, now, |t| {
        reads_stores(stores(), &t.version, &t.sha256)
    })
}

/// The image store and the artifact store the config file names now: the release handed over to
/// reads the file again, which may have been changed since `serve` read it. With no config
/// file, the paths of those served.
fn configured(link: &Link) -> Result<(PathBuf, Option<PathBuf>), String> {
    match &link.ctx.config {
        Some(source) => source
            .stores()
            .map_err(|e| format!("reading {} again: {e:#}", source.file.display())),
        None => {
            let store = &link.state.store;
            Ok((
                store.root.shown().to_path_buf(),
                store.artifacts().map(|a| a.root().to_path_buf()),
            ))
        }
    }
}

/// Whether the release `version`, hashing to `sha256`, reads the stores now at the paths
/// [`configured`].
fn reads_configured(
    (root, artifacts): &(PathBuf, Option<PathBuf>),
    version: &str,
    sha256: &str,
) -> Result<(), String> {
    let roots = std::iter::once(root)
        .chain(artifacts)
        .map(|r| (r.as_path(), crate::layout::needs_sharded_reader(r)));
    reads_stores(roots, version, sha256)
}

/// Last before the release starts: whether it reads the stores [`configured`], and finds its
/// trial, which is beside the image store served. It opens that store by its path, unless it
/// takes the `dirs` handed over.
pub(super) fn takes_over(link: &Link, version: &str, sha256: &str, dirs: bool) -> Result<()> {
    let configured = configured(link).map_err(anyhow::Error::msg)?;
    let (root, served) = (&configured.0, &link.state.store.root);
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

/// Whether the release `version`, hashing to `sha256`, reads the stores at `roots`, each with
/// whether it is, or may be, sharded: such a one needs a release of
/// [`crate::layout::SHARDED_SINCE`] or later.
fn reads_stores<'a>(
    roots: impl IntoIterator<Item = (&'a Path, bool)>,
    version: &str,
    sha256: &str,
) -> Result<(), String> {
    match roots.into_iter().find(|(_, sharded)| *sharded) {
        Some((root, _)) => trial::check_floor(
            "vk-registry",
            version,
            sha256,
            crate::layout::SHARDED_SINCE,
            &format!("the sharded store at {}", root.display()),
        ),
        None => Ok(()),
    }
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
/// binary and report the update done ([`trial::confirm`]). If replacement interrupts an
/// unconfirmed trial, only the original link can report failure. The release keeps
/// serving without a deadline or installation. The next start runs the installed binary.
pub(super) fn confirm(link: &Link) {
    if link.trial().is_none() {
        // If the trial vanished for another reason, such as a failure to parse the state,
        // leave the alarm armed so the supervisor can restart the installed binary.
        if std::env::current_exe().is_ok_and(|exe| super::in_replaced(&exe, &link.dir))
            && vk_peer::update::alarm(None, 0)
        {
            eprintln!(
                "vk-registry: hub: the enrollment this release was on trial in was replaced: \
                 it serves on, not installed"
            );
        }
        return;
    }
    let Some(trial) = trial::on_trial(link) else {
        return;
    };
    // Finish a confirmed trial even if its directory moved.
    let e = match link.in_place() {
        Err(e) if !trial.passed() => e,
        _ => return trial::confirm(link),
    };
    let why = format!("the release is not installed: {e:#}");
    eprintln!("vk-registry: hub: {why}");
    match trial::failed(link, &trial.command, &trial.version, &trial.sha256, &why) {
        Ok(()) => {
            vk_peer::update::alarm(None, 0);
        }
        Err(e) => eprintln!("vk-registry: hub: {e:#}"),
    }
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
    let roots = std::iter::once((store.root.shown(), store.is_sharded()))
        .chain(store.artifacts().map(|a| (a.root(), a.is_sharded())));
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
            if shape == Shape::Exec {
                handover::drain(state).await?;
            }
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

    /// A release taken while the registry served only unsharded stores, then restarted with a
    /// sharded artifact store configured, is rolled back rather than run again.
    #[test]
    fn a_trial_restarted_beside_a_sharded_store_is_rolled_back() {
        let (root, dir) = temp("sharded");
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
        let artifacts = root.with_extension("artifacts");
        let _ = std::fs::remove_dir_all(&artifacts);
        assert!(matches!(
            on_start(&root, Some(&artifacts), 1),
            Start::Exec(..)
        ));
        drop(crate::Store::new(artifacts.clone()).unwrap());
        assert!(matches!(on_start(&root, Some(&artifacts), 1), Start::Run));
        let p = Persisted::load(&Dir::open(&dir).unwrap()).unwrap();
        assert!(p.trial.is_none());
        assert_eq!(p.update.as_ref().unwrap().phase, UpdatePhase::RolledBack);
        let Some(Outcome::Failed { message }) = p.outcome("c") else {
            panic!("the update is not failed");
        };
        assert!(
            message.contains(&format!("the sharded store at {}", artifacts.display())),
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
}
