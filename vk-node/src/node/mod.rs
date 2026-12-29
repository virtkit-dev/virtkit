//! `vk node`: this host as a member of a fleet managed by a `vk-hub` (experimental).
//!
//! `vk node join` generates the node's ed25519 identity, passes the `vk check` gate, and
//! enrolls with the hub using a single-use token; `vk node run` then holds a session with the
//! hub for as long as it runs — inventory at the start and whenever it changes, a heartbeat
//! every few seconds — and redials with backoff whenever the session is lost, until SIGTERM
//! or SIGINT closes it (cleanly unless a send to the hub is stuck) or the hub refuses it for
//! good. It applies the desired state and commands the hub sends — a concurrency ceiling,
//! stopping acquisition, drain, quarantine, update, reset — through its persisted state
//! ([`state`]), sets the runner's concurrency every half minute within the hub's ceiling
//! ([`core`]), whether or not a session is up, with `[node] runner = "managed"` runs
//! gitlab-runner itself ([`runner`]), updates its own `vk` on trial ([`update`]), clears
//! what past jobs left ([`reset`]), and builds the CI tools its jobs are given ([`tools`]).
//! `vk node service` installs a systemd unit running it ([`service`]).
//! See `docs/fleet-prototype.md`, "Hub and node".
//!
//! Everything the node keeps is under `<state_dir>/node/`, a `0700` directory: `key.pk8`
//! (the private key, `0600`), `enrollment.json` (the hub's URL and the node ID it assigned),
//! `state.json` (what the hub asked, the node's own state and its command journal),
//! `runner.pid` (a managed runner's pid and start time, for a restarted node to find), `ca.pem`
//! (the CA the hub is verified against, copied at `join` when one was given), `settings.json`
//! and `registry-ca-*.pem` (the hub's settings and the CAs of the registries they name, see
//! [`hub_settings`]), `registry-access.json` (the node's own token for that registry, see
//! [`crate::registry_access`]), `releases/` (a release being installed, and the binary it
//! replaces) and `lock`, which one `vk node` process at a time holds. A `join` whose answer
//! was lost keeps the key it made and joins again with a new token: the hub answers a key it
//! already pinned with the node it pinned it to.
//!
//! Both HTTP paths go straight to the hub, never through `HTTP(S)_PROXY`: the session is a
//! raw socket a proxy variable cannot reach, and enrollment follows the same route rather
//! than handing its token to a proxy.

/// `eprintln!` with the `vk node: ` prefix, minus its panic when stderr cannot be written:
/// `vk node run` outlives whatever its stderr was pointed at, a full log disk included.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        // Nowhere left to report a failed write to.
        let _ = writeln!(std::io::stderr(), "vk node: {}", format_args!($($arg)*));
    }};
}

pub mod ci_user;
mod core;
pub mod hub_settings;
mod inventory;
pub mod jobs;
pub mod layer;
mod pressure;
mod reset;
mod runner;
pub mod service;
mod session;
mod state;
pub mod tools;
mod update;

pub use ci_user::{runner_mode, runner_mode_in};
pub use inventory::egress_caps;
pub use inventory::online_cpus;

use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::{EnrollRequest, EnrollResponse};

use crate::config::Config;
use identity::Identity;
pub use vk_peer::net::{Locked, TokenSource};
use vk_peer::net::{
    MAX_INPUT, check_private, check_private_to, client_tls, create_dir, is_not_found,
    normalize_hub_url, read_nofollow, roots_from_pem,
};
use vk_peer::{fill_random, identity, jittered};

const ENROLLMENT_FILE: &str = "enrollment.json";
const CA_FILE: &str = "ca.pem";
const LOCK_FILE: &str = "lock";

/// Tries at the lock, 100 ms apart: ten seconds, for a `vk tune` pass holding it shared to end.
const LOCK_TRIES: u32 = 100;

/// The first redial's delay, and the ceiling doubling reaches. A hub restart brings every
/// node back within seconds; a hub down for longer is not helped by being dialed more often.
const BACKOFF: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));

/// A session that lasted this long was a working one, so the next failure starts the backoff
/// over rather than continuing it.
const STABLE_SESSION: Duration = Duration::from_secs(60);

/// Supersessions in a row after which the node is taken to share its identity with another
/// running node, rather than to be racing its own previous session.
const SUPERSEDED_IN_A_ROW: u32 = 3;

/// How often the node sets its runner's concurrency when nothing prompts it sooner: the
/// half minute `vk tune`'s timer runs at.
const CONTROL_EVERY: Duration = Duration::from_secs(30);

/// How often the node sweeps its caches ([`sweep_node_caches`]).
const SWEEP_EVERY: Duration = Duration::from_secs(600);

/// `vk node run`'s exit status when another `vk node` holds the state dir (`EX_TEMPFAIL`):
/// a supervisor can tell it from a failure and start it again once the other is done.
pub const LOCKED_EXIT: i32 = 75;

/// What `join` leaves for `run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrollment {
    pub hub: String,
    pub node_id: String,
    /// Whether the hub is verified against `ca.pem` alone rather than the system's roots.
    #[serde(default)]
    pub ca: bool,
    /// The ed25519 public keys, base64, the hub gave to check `vk` releases against: pinned
    /// here, since no session changes them. `[node] release_keys` replaces them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_keys: Vec<String>,
}

/// `<state_dir>/node`.
fn dir(cfg: &Config) -> PathBuf {
    cfg.state_dir().join("node")
}

/// Whether this host is enrolled as a node.
pub fn enrolled(cfg: &Config) -> bool {
    dir(cfg).join(ENROLLMENT_FILE).exists()
}

/// Add enrollment instructions to `e` when an enrollment file is missing.
fn not_enrolled(e: anyhow::Error) -> anyhow::Error {
    if is_not_found(&e) {
        e.context("this host is not enrolled — run `vk node join <hub-url> --token -`")
    } else {
        e
    }
}

/// What `vk node join` does besides enrolling.
#[derive(Debug, Default)]
pub struct JoinOptions {
    /// Re-enroll a host as a new node, preserving its old identity in a separate directory.
    pub replace: bool,
    /// Set the host up for this user and enroll as it (root only).
    pub user: Option<String>,
    /// Then run the node as a service, stopping one already running first.
    pub service: bool,
    /// Go ahead though the host's CI jobs run as another user than `user`.
    pub ignore_ci_user: bool,
}

/// `vk node join`.
pub async fn join(
    cfg: &Config,
    hub: &str,
    token: &TokenSource,
    ca: Option<&Path>,
    opts: &JoinOptions,
) -> Result<()> {
    // The hub URL is checked, an enrolled host refused and the token read before anything
    // changes on the host.
    let hub = normalize_hub_url(hub)?;
    ci_user::runner_mode(cfg).map_err(anyhow::Error::msg)?;
    if !opts.replace {
        match read_enrollment(&dir(cfg)) {
            Ok(existing) => return Err(already_enrolled(&existing)),
            Err(e) if is_not_found(&e) => {}
            Err(e) => return Err(e),
        }
    }
    if token.on_command_line() {
        say!(
            "warning: a token on the command line is visible to every local user in the process \
             list; prefer `--token -` or --token-file"
        );
    }
    let token = token.read()?;
    if let Some(name) = &opts.user {
        service::root_for_user(name)?;
        // Checked as root here, and again as the user by the join run as it.
        host_checks(cfg)?;
        // Check before transferring state ownership hides the executor's user. A managed
        // runner runs as the node, so the transfer also fixes ownership of a former user's state.
        if cfg.node.runner != Some(vk_hub_proto::RunnerMode::Managed) {
            let uid = service::Account::lookup(name)?.map(|a| a.uid);
            service::ci_user_matches(cfg, uid, name, opts.ignore_ci_user)?;
        }
    }
    // A running node holds the state dir; the service is started again if the join fails.
    let stopped = opts.service && service::stop_running()?;
    let mut handed = false;
    let joined = async {
        match opts.user.as_deref() {
            // Enrolled as the user it will run as, by this same command run as that user.
            Some(name) => {
                service::idle_for_join(&dir(cfg), name, opts.service)?;
                let account = service::prepare_account(name, cfg, &mut handed)?;
                service::run_as(&account, &child_args(cfg, &hub, ca, opts.replace)?, &token)?
            }
            None => enroll_here(cfg, &hub, &token, ca, opts.replace).await?,
        }
        if opts.service {
            let timeout = crate::config::parse_duration(service::DEFAULT_STOP_TIMEOUT)?;
            let ci_user = match (&opts.user, opts.ignore_ci_user) {
                // Checked above, or left unchecked there for a managed runner.
                (Some(_), _) => service::CiUser::Checked,
                (None, true) => service::CiUser::Warn,
                (None, false) => service::CiUser::Refuse,
            };
            service::install(cfg, true, timeout, opts.user.as_deref(), ci_user)?;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    if let Err(e) = joined {
        if stopped {
            restart_after(cfg, opts.user.as_deref().filter(|_| handed));
        }
        return Err(e);
    }
    if !opts.service && std::env::var_os(service::JOIN_CHILD).is_none() {
        // Only the operator's join prints the next step; the child join leaves it to us.
        println!("vk node: {}", service::next_step(opts.user.as_deref()));
    }
    Ok(())
}

/// Start the node `join` stopped again after the join failed, unless [`why_left_stopped`].
/// `handed_to` is the user the state dir was handed to, if it was.
fn restart_after(cfg: &Config, handed_to: Option<&str>) {
    let enrolled = read_enrollment(&dir(cfg)).is_ok();
    let left = match why_left_stopped(enrolled, handed_to, service::unit_runs_as) {
        Some(why) => why,
        None => match service::start_again() {
            Ok(()) => return,
            Err(e) => format!("{e:#}"),
        },
    };
    println!("vk node: warning: {} stays stopped: {left}", service::UNIT);
}

/// Why a node stopped for a failed join cannot run as it did: a failed `--replace` leaves the
/// node dir without an enrollment, the error saying where the old one went, and once the state
/// dir is handed to `handed_to`, a unit that does not `runs_as` that user may no longer reach it.
fn why_left_stopped(
    enrolled: bool,
    handed_to: Option<&str>,
    runs_as: impl Fn(&str) -> bool,
) -> Option<String> {
    if !enrolled {
        return Some("this host has no enrollment left".to_string());
    }
    let user = handed_to.filter(|user| !runs_as(user))?;
    Some(format!(
        "it runs the node as another user than {user}, to whom the state dir now belongs"
    ))
}

/// That this host passes `vk check`, which a node needs.
fn host_checks(cfg: &Config) -> Result<()> {
    let failed: Vec<String> = inventory::checks(cfg)
        .into_iter()
        .filter(|c| !c.ok)
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();
    if !failed.is_empty() {
        bail!(
            "this host fails `vk check`, so it cannot join a fleet:\n  {}",
            failed.join("\n  ")
        );
    }
    Ok(())
}

/// Arguments for the child `vk node join`: pass the token on stdin and make paths absolute
/// because the child runs from `/` as the node's user.
fn child_args(
    cfg: &Config,
    hub: &str,
    ca: Option<&Path>,
    replace: bool,
) -> Result<Vec<std::ffi::OsString>> {
    let absolute =
        |p: &Path| std::path::absolute(p).with_context(|| format!("resolving {}", p.display()));
    let mut args: Vec<std::ffi::OsString> = Vec::new();
    if let Some(config) = &cfg.source {
        args.extend(["--config".into(), absolute(config)?.into()]);
    }
    args.extend(["node".into(), "join".into(), hub.into()]);
    args.extend(["--token".into(), "-".into()]);
    if let Some(ca) = ca {
        args.extend(["--ca".into(), absolute(ca)?.into()]);
    }
    if replace {
        args.push("--replace".into());
    }
    Ok(args)
}

/// Report that `existing` cannot be replaced without `--replace`.
fn already_enrolled(existing: &Enrollment) -> anyhow::Error {
    anyhow!(
        "this host is already enrolled as node {} with {} — pass --replace to enroll it again \
         as a new node, its old identity kept aside",
        existing.node_id,
        existing.hub,
    )
}

/// Enroll this host as the current user, moving any earlier enrollment aside if `replace`.
async fn enroll_here(
    cfg: &Config,
    hub: &str,
    token: &str,
    ca: Option<&Path>,
    replace: bool,
) -> Result<()> {
    let dir = dir(cfg);
    host_checks(cfg)?;
    // Copied, so the node does not depend on a file elsewhere staying where it was, and
    // checked now rather than on the first `run`.
    let ca_pem = match ca {
        Some(path) => {
            let mut pem = Vec::new();
            std::fs::File::open(path)
                .and_then(|f| f.take(MAX_INPUT).read_to_end(&mut pem))
                .with_context(|| format!("reading {}", path.display()))?;
            roots_from_pem(&pem, path)?;
            Some(pem)
        }
        None => None,
    };
    // An enrollment to be replaced is moved aside only once the host passes its checks.
    let (_lock, aside) = make_room(&dir, replace)?;
    let enrolled = async {
        let identity = Identity::load_or_create(&dir)?;
        let public_key = identity.public_key();
        let ask = EnrollRequest {
            token: token.to_string(),
            public_key: vk_hub_proto::to_hex(public_key),
            signature: identity.sign(&vk_hub_proto::enroll_message(token, public_key)),
            hostname: inventory::hostname(),
        };
        let (node_id, release_keys) = enroll(hub, ca_pem.as_deref(), &ask).await?;
        if let Some(pem) = &ca_pem {
            let path = dir.join(CA_FILE);
            vk_fs::write_atomic(&path, pem, 0o600)
                .with_context(|| format!("writing {}", path.display()))?;
        }
        // Settings, like generations, count for one hub and one enrollment.
        hub_settings::remove(&dir)?;
        crate::registry_access::clear(&dir)?;
        let enrollment = Enrollment {
            hub: hub.to_string(),
            node_id: node_id.clone(),
            ca: ca_pem.is_some(),
            release_keys,
        };
        let json = serde_json::to_vec_pretty(&enrollment).context("encoding the enrollment")?;
        let path = dir.join(ENROLLMENT_FILE);
        vk_fs::write_atomic(&path, &json, 0o600)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok::<_, anyhow::Error>(node_id)
    }
    .await;
    let node_id = enrolled.map_err(|e| match &aside {
        Some(aside) => e.context(format!(
            "the old identity is in {}: replace {} with it to stay the node it was",
            aside.display(),
            dir.display()
        )),
        None => e,
    })?;
    println!("vk node: enrolled with {hub} as node {node_id}");
    Ok(())
}

/// Lock `dir` and ensure it holds no enrollment. Refuse an existing enrollment unless
/// `replace` is set; then move it to a unique sibling `node.replaced-<time>` and recreate
/// `dir`. Return the lock and the previous enrollment's location.
fn make_room(dir: &Path, replace: bool) -> Result<(vk_fs::LockFile, Option<PathBuf>)> {
    create_dir(dir)?;
    let lock = lock(dir).map_err(|e| {
        if e.is::<Locked>() {
            e.context(
                "a node is running on this host: stop it first (`systemctl stop vk-node`), or \
                 pass --service, which stops it and starts it again once enrolled",
            )
        } else {
            e
        }
    })?;
    let existing = match read_enrollment(dir) {
        Ok(existing) => existing,
        Err(e) if is_not_found(&e) => return Ok((lock, None)),
        Err(e) => return Err(e),
    };
    if !replace {
        return Err(already_enrolled(&existing));
    }
    // Only a join holding this lock names these, so a name found free stays free; a rename
    // onto an empty directory would replace it, hence the check.
    let stem = format!("node.replaced-{}", session::now_secs());
    let aside = (0..)
        .map(|n| match n {
            0 => dir.with_file_name(&stem),
            n => dir.with_file_name(format!("{stem}.{n}")),
        })
        .find(|p| {
            std::fs::symlink_metadata(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        })
        .expect("an unbounded range");
    std::fs::rename(dir, &aside)
        .with_context(|| format!("moving {} aside to {}", dir.display(), aside.display()))?;
    println!(
        "vk node: moved this host's previous enrollment, node {} of {}, to {}",
        existing.node_id,
        existing.hub,
        aside.display()
    );
    println!(
        "vk node: {} still lists that node; remove it there: `vk-hub nodes remove {}`",
        existing.hub, existing.node_id
    );
    // The old lock moved with its directory. Lock the new directory before releasing the
    // old lock so waiters and new arrivals contend for the same lock during enrollment.
    create_dir(dir)?;
    let new = self::lock(dir)?;
    drop(lock);
    Ok((new, Some(aside)))
}

/// `vk node run`: hold a session with the hub, redialing until told to stop. Fails on a local
/// problem no redial can fix — no enrollment, an unreadable key — and when the hub refuses
/// the node for good (removed, or not the key it pinned).
pub async fn run(cfg: Config) -> Result<()> {
    let dir = dir(&cfg);
    check_private(&dir).map_err(not_enrolled)?;
    let _lock = lock(&dir).map_err(not_enrolled)?;
    // Before anything else: this may be the previous binary of an update on trial, whose part
    // is to count the attempt and hand over, or to take the node back.
    let stores = update::configured_stores(&cfg);
    let readable = |version: &str, sha256: &str| update::check_stores(&stores, version, sha256);
    match update::on_start(&dir, session::now_secs(), readable)? {
        update::Start::Run => {}
        update::Start::Exec(binary, alarm_at) => {
            drop(_lock);
            return Err(update::exec(&binary, alarm_at));
        }
    }
    update::arm_trial_deadline(&dir, session::now_secs())?;
    update::note_installed(&dir)?;
    reap_inherited();
    let enrollment = read_enrollment(&dir).map_err(not_enrolled)?;
    if let Some(why) = inventory::legacy_labels_warning(&cfg) {
        say!("warning: {why}");
    }
    let local_runner = ci_user::local_runner(&cfg);
    // A host that says it runs no runner but does would take the hub's jobs beside its own
    // and let a reset clear that runner's jobs: refused outright rather than half-trusted.
    let visible = local_runner.is_some() || ci_user::runner_visible(&ci_user::SYSTEMD_PATH);
    let mode = ci_user::runner_mode_of(cfg.node.runner, local_runner.as_deref(), visible)
        .map_err(anyhow::Error::msg)?;
    if let Some(why) = ci_user::this_node(&cfg) {
        say!("warning: {why}");
    }
    if let Some(why) = tools::unused_warning(&cfg) {
        say!("warning: {why}");
    }
    let identity = Identity::load(&dir).with_context(|| {
        format!(
            "loading the node's identity ({})",
            identity::key_path(&dir).display()
        )
    })?;
    let tls = client_tls(enrollment.ca.then(|| dir.join(CA_FILE)).as_deref())?;
    let mut incarnation = [0u8; vk_hub_proto::ID_BYTES];
    fill_random(&mut incarnation)?;
    let incarnation = vk_hub_proto::to_hex(&incarnation);
    say!(
        "node {} of {}, incarnation {incarnation}",
        enrollment.node_id,
        enrollment.hub
    );
    let spec = match mode {
        vk_hub_proto::RunnerMode::Managed => {
            let config = crate::schedule::runner_config(&cfg).context(
                "[node] runner = \"managed\" needs [node] runner_config, or HOME for the default",
            )?;
            warn_on_executor_config(&cfg, &config);
            Some(runner::Spec {
                binary: cfg
                    .node
                    .gitlab_runner
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("gitlab-runner")),
                config,
                dir: dir.clone(),
            })
        }
        vk_hub_proto::RunnerMode::External | vk_hub_proto::RunnerMode::None => None,
    };
    let (mut stop, abort) = stop_on_signal(spec.is_some())?;
    let issuer = state::Issuer {
        hub: enrollment.hub.clone(),
        node_id: enrollment.node_id.clone(),
    };
    let (runner_tx, runner_state) = tokio::sync::watch::channel(vk_hub_proto::RunnerState::Stopped);
    let policy = crate::release_key::Policy::for_node(
        &cfg.node.release_keys,
        &enrollment.release_keys,
        cfg.node.require_signed,
    )
    .context("checking [node] release_keys, or those pinned at enrollment")?;
    let runner = match mode {
        vk_hub_proto::RunnerMode::Managed => core::Runner::Managed(runner_state),
        vk_hub_proto::RunnerMode::External => core::Runner::External,
        vk_hub_proto::RunnerMode::None => core::Runner::None,
    };
    let held = hub_settings::Held::new(&cfg, &dir, &issuer);
    let core = core::Core::open(&dir, issuer, runner)?;
    core.set_settings(held);
    core.set_allow_downgrade(cfg.node.allow_downgrade);
    core.set_stores(update::configured_stores(&cfg));
    core.set_release_policy(policy);
    core.set_placed(vk_hub_proto::PlacedIntake {
        runner: local_runner,
        limit: (cfg.executor.schedule.max_concurrency).map(std::num::NonZeroU32::get),
        image_cache_idle_secs: Some(cfg.image_cache_idle().as_secs()),
    });
    let (halt, halted) = tokio::sync::watch::channel(false);
    let supervisor = spec.map(|spec| {
        let signals = runner::Signals {
            allowed: core.acquire(),
            halt: halted,
            abort,
            starting: core.starting(),
        };
        tokio::spawn(runner::supervise(spec, signals, runner_tx))
    });
    let cfg = Arc::new(cfg);
    tokio::spawn(
        core.clone()
            .control(cfg.clone(), CONTROL_EVERY, stop.clone()),
    );
    // Read now, so the first inventory carries it and no session waits on it.
    if tokio::task::spawn_blocking(update::own_sha256)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        say!("warning: cannot read the running vk to report its sha256");
    }
    let mut gatherer = session::Gatherer::spawn(cfg.clone());
    let jobs = jobs::Jobs::open(&dir, cfg.clone()).context("reading the placed jobs")?;
    let node = Arc::new(session::Node {
        dir,
        jobs,
        enrollment,
        core: core.clone(),
        identity,
        incarnation,
        tls,
    });
    tokio::spawn(tools::maintain(
        core.clone(),
        cfg.clone(),
        node.clone(),
        stop.clone(),
    ));
    tokio::spawn(sweep_node_caches(cfg.clone(), stop.clone()));
    tokio::spawn(reload_on_settings(
        core.clone(),
        node.jobs.clone(),
        stop.clone(),
    ));
    tokio::spawn(update::maintain(core, cfg, node.clone(), stop.clone()));
    let ended = hold_sessions(&node, &mut gatherer, &mut stop).await;
    // Stopping, or refused for good, the node quits a managed runner and waits for its jobs to
    // finish: a node its hub no longer knows should not go on taking the fleet's work, and a
    // runner left running would be one nothing steers.
    if let Some(supervisor) = supervisor {
        // `send_replace`: raised whether or not the supervisor still listens.
        halt.send_replace(true);
        say!(
            "waiting for gitlab-runner to finish its jobs (SIGTERM or SIGINT again abandons them)"
        );
        if let Err(e) = supervisor.await {
            say!("the runner supervisor failed: {e}");
        }
    }
    ended
}

/// Wait for each child this process has before it starts any, so none is left a zombie: those
/// a node that executed itself anew left running — job drivers, cleanups, a managed runner —
/// whose waiters went with the old image. A runner is adopted all the same, by its pid.
fn reap_inherited() {
    // SAFETY: `getpid` reads this process's own id and cannot fail.
    let me = unsafe { libc::getpid() };
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        // Field 4, after the name in parentheses, which may hold anything.
        let ppid = std::fs::read_to_string(entry.path().join("stat"))
            .ok()
            .and_then(|stat| {
                let (_, rest) = stat.rsplit_once(')')?;
                rest.split_whitespace().nth(1)?.parse::<i32>().ok()
            });
        if ppid == Some(me) {
            std::thread::spawn(move || {
                let mut status = 0;
                // SAFETY: waits for a child of this process, which nothing else here waits for:
                // it was started before this image ran.
                unsafe { libc::waitpid(pid, &mut status, 0) };
            });
        }
    }
}

/// How often a node due to execute itself anew checks whether its job cleanups have ended.
const RELOAD_DEFERRED: Duration = Duration::from_secs(5);

/// How long a node that failed to execute itself anew waits before it tries again.
const RELOAD_RETRY: Duration = Duration::from_secs(60);

/// Execute `vk node run` anew in this process's place once the hub's settings change what its
/// config would be, so everything it runs follows the new one; not while an update, a reset or
/// a tools build is under way, nor while starting a job or cleaning up after one. Placed jobs run on in their own
/// processes, and a managed runner is adopted, as across any restart of the node.
async fn reload_on_settings(
    core: Arc<core::Core>,
    jobs: Arc<jobs::Jobs>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut changes = core.subscribe();
    loop {
        if core.reload_due() && !*stop.borrow() {
            let (core, jobs) = (core.clone(), jobs.clone());
            let wait =
                match tokio::task::spawn_blocking(move || jobs.quiesced(|| core.reload())).await {
                    // Something got under way meanwhile: its end is a change too.
                    Ok(Some(None)) => continue,
                    // A cleanup still running, which says nothing when it ends.
                    Ok(None) => RELOAD_DEFERRED,
                    Ok(Some(Some(e))) => {
                        say!("starting again failed: {e:#}");
                        RELOAD_RETRY
                    }
                    Err(e) => {
                        say!("starting again failed: {e}");
                        RELOAD_RETRY
                    }
                };
            tokio::select! {
                () = tokio::time::sleep(wait) => continue,
                () = session::stopped(&mut stop) => return,
            }
        }
        tokio::select! {
            changed = changes.changed() => if changed.is_err() { return },
            () = session::stopped(&mut stop) => return,
        }
    }
}

/// Warn when the managed runner's config runs the vk executor with another vk config than
/// this node's own: the node tells a drain is done from the admission ledger and the job dirs
/// under its own state dir, so the executor must be keeping them there. Only what is cheap to
/// read is compared — a `--config` among a custom executor's arguments, or a `VIRTKIT_CONFIG`
/// in a runner's environment — and only when it names a file.
fn warn_on_executor_config(cfg: &Config, runner_config: &Path) {
    let Ok(text) = std::fs::read_to_string(runner_config) else {
        return;
    };
    let ours = cfg
        .source
        .as_deref()
        .and_then(|p| std::fs::canonicalize(p).ok());
    for (runner, named) in executor_configs(&text) {
        let theirs = std::fs::canonicalize(&named).ok();
        if theirs.is_none() || theirs != ours {
            say!(
                "warning: runner {runner:?} in {} runs the vk executor with the config {}, \
                 while this node reads {}: drains are judged from this node's state dir, which \
                 the executor must be using too",
                runner_config.display(),
                named.display(),
                ours.as_deref().map_or_else(
                    || "the built-in defaults".to_string(),
                    |p| p.display().to_string()
                ),
            );
        }
    }
}

/// Each custom-executor runner in a gitlab-runner config that names a vk config: its name and
/// the file.
fn executor_configs(text: &str) -> Vec<(String, PathBuf)> {
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return Vec::new();
    };
    let runners = table
        .get("runners")
        .and_then(toml::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut out = Vec::new();
    for runner in runners {
        if runner.get("executor").and_then(toml::Value::as_str) != Some("custom") {
            continue;
        }
        let name = runner
            .get("name")
            .and_then(toml::Value::as_str)
            .unwrap_or("")
            .to_string();
        let from_env = runner
            .get("environment")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .filter_map(|e| e.strip_prefix("VIRTKIT_CONFIG="));
        let from_args = runner
            .get("custom")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flat_map(|custom| custom.iter())
            .filter(|(key, _)| key.ends_with("_args"))
            .filter_map(|(_, args)| args.as_array())
            .filter_map(|args| {
                let args: Vec<&str> = args.iter().filter_map(toml::Value::as_str).collect();
                args.iter()
                    .position(|a| *a == "--config")
                    .and_then(|at| args.get(at + 1).copied())
            });
        let mut named: Vec<&str> = from_env.chain(from_args).collect();
        named.sort_unstable();
        named.dedup();
        out.extend(named.into_iter().map(|p| (name.clone(), PathBuf::from(p))));
    }
    out
}

/// Sessions back to back, with backoff between them, until the node is told to stop or the
/// hub refuses it for good.
async fn hold_sessions(
    node: &session::Node,
    gatherer: &mut session::Gatherer,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut backoff = BACKOFF.0;
    let mut superseded = 0u32;
    loop {
        let started = Instant::now();
        match session::run(node, gatherer, stop).await {
            Ok(()) => {
                say!("stopped");
                return Ok(());
            }
            Err(e) if e.is::<session::Permanent>() => return Err(e),
            Err(e) => {
                say!("{e:#}");
                superseded = if e.is::<session::Superseded>() {
                    superseded.saturating_add(1)
                } else {
                    0
                };
            }
        }
        if started.elapsed() >= STABLE_SESSION {
            backoff = BACKOFF.0;
        }
        // Each session taking over from the other's: two running nodes share this identity,
        // and redialing quickly only keeps them trading places.
        if superseded >= SUPERSEDED_IN_A_ROW {
            if superseded == SUPERSEDED_IN_A_ROW {
                say!(
                    "warning: the hub keeps handing this node's session to another — a \
                     `vk node run` on another host with a copy of this state dir? Each host \
                     needs a node identity of its own; redialing every {}s meanwhile",
                    BACKOFF.1.as_secs()
                );
            }
            backoff = BACKOFF.1;
        }
        let delay = jittered(backoff);
        say!("reconnecting in {}s", delay.as_secs());
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = session::stopped(stop) => {
                say!("stopped");
                return Ok(());
            }
        }
        backoff = (backoff * 2).min(BACKOFF.1);
    }
}

/// Reclaim the staging dirs of builds and pulls that died with their job — a job killed with
/// the node service, cancelled, or on a node taken out of its pool runs no cleanup — and the
/// built and pulled images no job has used for `image_cache_idle_secs`, now and every
/// [`SWEEP_EVERY`] until `stop`. This frees space even when every job hits the cache. Also sweep the Windows
/// cache of the node's user for entries idle for `windows_cache_idle_secs`, even if no
/// further Windows build succeeds for a job. Only the first sweep names leftover staging
/// dirs. Report each image eviction failure and suppress repeated Windows cache warnings.
/// Every [`pressure::CHECK_EVERY`], check each cache filesystem against `[gc] min_free`.
/// Free space between regular sweeps if the filesystem is below that target.
async fn sweep_node_caches(cfg: Arc<Config>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(pressure::CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut leftovers = crate::image::Leftovers::Name;
    let mut next_sweep = None;
    let mut watch = pressure::Watch::default();
    loop {
        // Schedule the next sweep from the tick's due time, even if the tick runs late.
        let at = tokio::select! {
            at = tick.tick() => at,
            () = session::stopped(&mut stop) => return,
        };
        let sweep = next_sweep.is_none_or(|due| at >= due);
        if sweep {
            next_sweep = Some(at + SWEEP_EVERY);
        }
        let cfg = cfg.clone();
        let mut watching = std::mem::take(&mut watch);
        // Off the runtime: it walks and removes trees.
        let swept = tokio::task::spawn_blocking(move || {
            let windows = crate::run::located_windows_cache();
            let root = windows.as_ref().ok().cloned();
            if sweep {
                sweep_caches(&cfg, windows, leftovers);
            }
            watching.check(&cfg, root.as_deref());
            watching
        });
        leftovers = crate::image::Leftovers::Quiet;
        match swept.await {
            Ok(watching) => watch = watching,
            Err(e) => say!("sweeping the caches failed: {e}"),
        }
    }
}

/// One sweep of [`sweep_node_caches`], with the Windows cache at `windows`.
fn sweep_caches(cfg: &Config, windows: Result<PathBuf>, leftovers: crate::image::Leftovers) {
    crate::image::sweep_orphaned_staging(cfg.state_dir(), leftovers);
    crate::image::evict_idle_images(cfg.state_dir(), cfg.image_cache_idle());
    match windows {
        Ok(root) => crate::bundle::cache::gc_all(&root, cfg.windows_cache_idle()),
        Err(e) => crate::bundle::cache::warn(&format!("not swept: {e:#}")),
    }
}

/// Two flags: `stop`, raised by the first SIGTERM or SIGINT, for the session to close on and a
/// managed runner to be quit; `abort`, raised by the second. Without a managed runner, the
/// second one exits at once, for a close the hub is not taking; with one, `abort` has the
/// runner sent SIGTERM, which abandons its jobs, and `vk node run` returns once it has exited.
/// A third exits at once, for a runner that does not.
///
/// A service manager that signals every process of the unit reaches gitlab-runner too, which
/// takes SIGTERM as abandoning its jobs: a unit running `vk node run` with a managed runner
/// wants `KillMode=mixed`, so that the stop reaches the node alone and the node quits the
/// runner.
fn stop_on_signal(managed: bool) -> Result<(Flag, Flag)> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).context("handling SIGTERM")?;
    let mut int = signal(SignalKind::interrupt()).context("handling SIGINT")?;
    let (raise_stop, stop) = tokio::sync::watch::channel(false);
    let (raise_abort, abort) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        // `send_replace`: raised whether or not anything still listens.
        raise_stop.send_replace(true);
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        if managed {
            raise_abort.send_replace(true);
            // A third leaves at once, whatever the runner is doing.
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            say!("stopped without waiting for gitlab-runner to exit");
        } else {
            say!("stopped without closing the session");
        }
        std::process::exit(1);
    });
    Ok((stop, abort))
}

/// Shared lock on the node's state dir for a `vk tune` pass, preventing `vk node run` from
/// starting mid-pass. Holds nothing on a host without a node.
pub struct TuneClaim {
    _lock: Option<vk_fs::LockFile>,
}

/// Claim the concurrency for `vk tune`, or `None` when a `vk node` holds this host's node
/// state dir: `vk node run` is then the one concurrency writer.
pub fn claim_tuning(cfg: &Config) -> Result<Option<TuneClaim>> {
    let path = dir(cfg).join(LOCK_FILE);
    let file = match std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Some(TuneClaim { _lock: None }));
        }
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    // SAFETY: the fd is owned by `file`, which outlives the call; flock returns 0 or -1.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        return Ok(Some(TuneClaim {
            _lock: Some(vk_fs::LockFile::new(file)),
        }));
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::WouldBlock {
        return Ok(None);
    }
    Err(e).with_context(|| format!("probing {}", path.display()))
}

/// Whether this node caches placed jobs' builds by scope: at the build prefix the hub gives
/// each job, with the job's token, or not at all, and never in `[build] cache_registry`. It
/// announces so (`job_build_cache`) and the hub then sends the prefix.
///
/// Disabled when the guest's registry proxy lends the node's credential
/// (`proxy_guests` without `guest_credential = "job"`): that credential reaches
/// every scope's cache, defeating build isolation.
pub fn caches_jobs_by_scope(cfg: &Config) -> bool {
    !cfg.registry
        .as_ref()
        .is_some_and(crate::config::Registry::lends_node_credential)
}

/// Last persisted hub concurrency ceiling, or `None` without a fleet enrollment or when the
/// state belongs to another enrollment. The next `vk node run` forgets that old ceiling.
pub fn hub_ceiling(cfg: &Config) -> Result<Option<u32>> {
    let dir = dir(cfg);
    let enrollment = match read_enrollment(&dir) {
        Ok(e) => e,
        Err(e) if is_not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let persisted = state::Persisted::load(&dir)?;
    let issuer = state::Issuer {
        hub: enrollment.hub,
        node_id: enrollment.node_id,
    };
    Ok(if persisted.issuer.as_ref() == Some(&issuer) {
        persisted.hub_ceiling()
    } else {
        None
    })
}

/// The hub's Fallback egress layer for the jobs this host's gitlab-runner runs, as last
/// applied: `None` without a fleet enrollment, when the state belongs to another enrollment,
/// or when the hub set none.
pub fn hub_fallback(cfg: &Config) -> Result<Option<vk_hub_proto::egress::HubEgress>> {
    let dir = dir(cfg);
    let enrollment = match read_enrollment(&dir) {
        Ok(e) => e,
        Err(e) if is_not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let persisted = state::Persisted::load(&dir)?;
    let issuer = state::Issuer {
        hub: enrollment.hub,
        node_id: enrollment.node_id,
    };
    Ok(match persisted.issuer.as_ref() == Some(&issuer) {
        true => persisted.hub_fallback().cloned(),
        false => None,
    })
}

type Flag = tokio::sync::watch::Receiver<bool>;

/// Hold `<dir>/lock` for as long as the returned file lives: one `vk node` process per state
/// dir, since two would supersede each other's sessions at the hub, or pair a key with an
/// enrollment made for another.
fn lock(dir: &Path) -> Result<vk_fs::LockFile> {
    lock_tries(dir, LOCK_TRIES)
}

/// [`lock`] with `tries` attempts 100 ms apart, so a shared lock held for one `vk tune` pass
/// is not mistaken for another node.
fn lock_tries(dir: &Path, tries: u32) -> Result<vk_fs::LockFile> {
    vk_peer::net::lock_tries(dir, LOCK_FILE, tries, "vk node")
}

/// `POST /v1/enroll`, answering with the node ID the hub assigned and the release keys it
/// gave.
async fn enroll(
    hub: &str,
    ca_pem: Option<&[u8]>,
    ask: &EnrollRequest,
) -> Result<(String, Vec<String>)> {
    let answer: EnrollResponse =
        vk_peer::net::enroll(hub, vk_hub_proto::ENROLL_PATH, ca_pem, ask).await?;
    if !vk_hub_proto::valid_id(&answer.node_id) {
        bail!(
            "the hub assigned a malformed node ID {:?}",
            vk_hub_proto::display_safe(&answer.node_id)
        );
    }
    // Held to what `run` will take, so a join never leaves an enrollment that cannot start.
    crate::release_key::Policy::for_node(&[], &answer.release_keys, None)
        .context("the hub's enrollment answer")?;
    Ok((answer.node_id, answer.release_keys))
}

/// `enrollment.json`, held to what `join` writes: the file is the node's own, but a hand
/// edit should not reach the dialer or the hub unchecked.
fn read_enrollment(dir: &Path) -> Result<Enrollment> {
    let path = dir.join(ENROLLMENT_FILE);
    let text = read_nofollow(&path)?;
    let mut enrollment: Enrollment =
        serde_json::from_slice(&text).with_context(|| format!("parsing {}", path.display()))?;
    enrollment.hub = normalize_hub_url(&enrollment.hub)
        .with_context(|| format!("checking {}", path.display()))?;
    if !vk_hub_proto::valid_id(&enrollment.node_id) {
        bail!(
            "{} holds a malformed node ID {:?}",
            path.display(),
            vk_hub_proto::display_safe(&enrollment.node_id)
        );
    }
    Ok(enrollment)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node caches placed jobs' builds by scope, and says so, unless its guests' proxy
    /// lends its own registry credential.
    #[test]
    fn a_node_caches_by_scope_unless_its_guests_get_its_credential() {
        let cfg = |toml: &str| toml::from_str::<Config>(toml).unwrap();
        for (toml, by_scope) in [
            ("", true),
            ("[registry]\nrepo = \"reg.example/n\"\n", true),
            (
                "[registry]\nrepo = \"reg.example/n\"\nproxy_guests = true\nguest_credential = \"job\"\n",
                true,
            ),
            (
                "[registry]\nrepo = \"reg.example/n\"\nproxy_guests = true\n",
                false,
            ),
            (
                "[registry]\nrepo = \"reg.example/n\"\nproxy_guests = true\nguest_credential = \"node\"\n",
                false,
            ),
            // A local store's proxy still lends the node's access: refused too.
            (
                "[registry]\nrepo = \"/srv/store\"\nproxy_guests = true\n",
                false,
            ),
        ] {
            assert_eq!(caches_jobs_by_scope(&cfg(toml)), by_scope, "{toml}");
        }
    }

    /// The sweep respects the configured idle time and leaves a missing Windows cache absent.
    #[test]
    fn a_sweep_reclaims_the_idle_windows_cache() {
        let tmp = crate::testtmp::Scratch::dir("node-sweep-windows");
        let mut cfg: Config =
            toml::from_str("[executor]\nwindows_cache_idle_secs = 3600\n").unwrap();
        cfg.state_dir = Some(tmp.join("state"));
        let root = tmp.join("windows");
        let sweep = || sweep_caches(&cfg, Ok(root.clone()), crate::image::Leftovers::Quiet);
        sweep();
        assert!(!root.exists());

        let layers = root.join("layers");
        for (key, hours) in [("aa", 2), ("bb", 0)] {
            std::fs::create_dir_all(layers.join(key)).unwrap();
            std::fs::File::create(layers.join(format!("{key}.used")))
                .unwrap()
                .set_modified(std::time::SystemTime::now() - Duration::from_secs(hours * 3600))
                .unwrap();
        }
        sweep();
        assert!(!layers.join("aa").exists() && layers.join("bb").exists());
    }

    #[test]
    fn the_executor_config_a_runner_names_is_found() {
        let text = r#"
concurrent = 4
[[runners]]
  name = "vk"
  executor = "custom"
  environment = ["VIRTKIT_CONFIG=/etc/virtkit/ci.toml", "OTHER=1"]
  [runners.custom]
    prepare_exec = "/usr/local/bin/vk"
    prepare_args = ["--config", "/etc/virtkit/ci.toml", "gitlab", "prepare"]
    run_args = ["gitlab", "run"]
[[runners]]
  name = "docker"
  executor = "docker"
  environment = ["VIRTKIT_CONFIG=/elsewhere.toml"]
"#;
        assert_eq!(
            executor_configs(text),
            [("vk".to_string(), PathBuf::from("/etc/virtkit/ci.toml"))]
        );
        assert!(executor_configs("not toml [").is_empty());
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-node-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        create_dir(&dir).unwrap();
        dir
    }

    /// The enrolled default tools run on the host only when unsigned releases are allowed.
    #[test]
    fn the_hub_s_tools_run_on_the_host_only_without_required_signatures() {
        let state = scratch("tools-host");
        let mut cfg = Config {
            state_dir: Some(state.clone()),
            ..Config::default()
        };
        assert!(!tools::run_on_host(&cfg), "not enrolled");
        let dir = dir(&cfg);
        create_dir(&dir).unwrap();
        let mut e = Enrollment {
            hub: "https://hub".into(),
            node_id: "cd".repeat(16),
            ca: false,
            release_keys: Vec::new(),
        };
        let write = |e: &Enrollment| {
            std::fs::write(dir.join(ENROLLMENT_FILE), serde_json::to_vec(e).unwrap()).unwrap();
        };
        write(&e);
        assert!(tools::run_on_host(&cfg), "no keys");
        e.release_keys = vec![crate::release_key::generate(&state.join("release.pk8")).unwrap()];
        write(&e);
        assert!(!tools::run_on_host(&cfg), "pinned keys require signatures");
        cfg.node.require_signed = Some(false);
        assert!(tools::run_on_host(&cfg), "signatures optional");
        std::fs::remove_dir_all(&state).unwrap();
    }

    #[test]
    fn an_enrolled_host_is_enrolled_again_only_when_asked_its_old_identity_kept() {
        let parent = scratch("replace");
        let dir = parent.join("node");
        drop(make_room(&dir, false).unwrap());
        let e = Enrollment {
            hub: "https://old".into(),
            node_id: "cd".repeat(16),
            ca: false,
            release_keys: Vec::new(),
        };
        std::fs::write(dir.join(ENROLLMENT_FILE), serde_json::to_vec(&e).unwrap()).unwrap();
        let refused = make_room(&dir, false).unwrap_err().to_string();
        assert!(
            refused.contains("--replace") && refused.contains(&e.node_id),
            "{refused}"
        );
        let (lock, moved) = make_room(&dir, true).unwrap();
        assert!(is_not_found(&read_enrollment(&dir).unwrap_err()));
        let aside: Vec<_> = std::fs::read_dir(&parent)
            .unwrap()
            .map(|d| d.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("node.replaced-")
            })
            .collect();
        assert_eq!(aside, [moved.unwrap()]);
        assert_eq!(read_enrollment(&aside[0]).unwrap(), e);
        // The new dir is held: no other node can take it until the join is done.
        assert!(lock_tries(&dir, 1).is_err());
        drop(lock);
        // Replaced again within the same second, it is moved aside under a name of its own:
        // neither an earlier identity nor an empty directory in the way is replaced.
        let first = aside[0].clone();
        let empty = PathBuf::from(format!("{}.1", first.display()));
        std::fs::create_dir(&empty).unwrap();
        let mut moved = Vec::new();
        for _ in 0..2 {
            std::fs::write(dir.join(ENROLLMENT_FILE), serde_json::to_vec(&e).unwrap()).unwrap();
            let (lock, aside) = make_room(&dir, true).unwrap();
            drop(lock);
            moved.push(aside.unwrap());
        }
        assert!(!moved.contains(&first) && !moved.contains(&empty) && moved[0] != moved[1]);
        for p in moved.iter().chain([&first]) {
            assert_eq!(read_enrollment(p).unwrap(), e);
        }
        assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
        std::fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn a_node_stopped_for_a_failed_join_restarts_unless_it_can_no_longer_run() {
        let as_ci = |user: &str| user == "ci";
        assert_eq!(why_left_stopped(true, None, as_ci), None);
        assert_eq!(why_left_stopped(true, Some("ci"), as_ci), None);
        let why = why_left_stopped(true, Some("other"), as_ci).unwrap();
        assert!(why.contains("another user than other"), "{why}");
        let why = why_left_stopped(false, None, as_ci).unwrap();
        assert!(why.contains("no enrollment"), "{why}");
    }

    #[test]
    fn a_join_as_another_user_passes_absolute_paths_and_replace_on() {
        let cfg = Config {
            source: Some(PathBuf::from("vk.toml")),
            ..Config::default()
        };
        let cwd = std::env::current_dir().unwrap();
        let args = child_args(&cfg, "https://hub", Some(Path::new("ca.pem")), true).unwrap();
        let want: Vec<std::ffi::OsString> = vec![
            "--config".into(),
            cwd.join("vk.toml").into(),
            "node".into(),
            "join".into(),
            "https://hub".into(),
            "--token".into(),
            "-".into(),
            "--ca".into(),
            cwd.join("ca.pem").into(),
            "--replace".into(),
        ];
        assert_eq!(args, want);
        let args = child_args(&Config::default(), "https://hub", None, false).unwrap();
        assert_eq!(args, ["node", "join", "https://hub", "--token", "-"]);
    }

    #[test]
    fn an_enrollment_round_trips_and_a_missing_one_is_not_found() {
        let dir = scratch("enroll");
        assert!(is_not_found(&read_enrollment(&dir).unwrap_err()));
        let e = Enrollment {
            hub: "https://hub".into(),
            node_id: "ab".repeat(16),
            ca: true,
            release_keys: vec!["k".into()],
        };
        std::fs::write(dir.join(ENROLLMENT_FILE), serde_json::to_vec(&e).unwrap()).unwrap();
        assert_eq!(read_enrollment(&dir).unwrap(), e);
        // One an older `vk` wrote pins no keys.
        let older = serde_json::json!({"hub": "https://hub", "node_id": "ab".repeat(16)});
        std::fs::write(dir.join(ENROLLMENT_FILE), older.to_string()).unwrap();
        assert!(read_enrollment(&dir).unwrap().release_keys.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_vk_node_holds_a_state_dir_at_a_time() {
        let dir = scratch("lock");
        let held = lock(&dir).unwrap();
        let err = lock_tries(&dir, 1).unwrap_err();
        assert!(err.is::<Locked>());
        assert!(format!("{err:#}").contains("another `vk node`"), "{err:#}");
        // The duplicate stands in for a descriptor inherited by a forked child.
        let copy = held.try_clone().unwrap();
        drop(held);
        lock_tries(&dir, 1).unwrap();
        drop(copy);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A node waiting through `join --replace` must lock the new directory or fail if
    /// the directory disappears.
    #[test]
    fn a_node_waiting_for_the_lock_follows_a_replaced_directory() {
        let parent = scratch("lock-replaced");
        let dir = parent.join("node");
        let wait_for_lock = |tries, wait: &mut dyn FnMut()| {
            vk_peer::net::lock_tries_with(&dir, LOCK_FILE, tries, "vk node", wait)
        };
        create_dir(&dir).unwrap();
        let mut old = Some(lock_tries(&dir, 1).unwrap());
        let mut new = None;
        // Simulate `make_room` and keep the new lock through enrollment.
        let err = wait_for_lock(3, &mut || {
            if let Some(old) = old.take() {
                std::fs::rename(&dir, parent.join("aside")).unwrap();
                create_dir(&dir).unwrap();
                new = Some(lock_tries(&dir, 1).unwrap());
                drop(old);
            }
        })
        .unwrap_err();
        assert!(err.is::<Locked>(), "{err:#}");

        // The join finishes between attempts, so the waiting node gets the lock.
        let held = wait_for_lock(2, &mut || drop(new.take())).unwrap();
        assert!(lock_tries(&dir, 1).unwrap_err().is::<Locked>());

        let mut held = Some(held);
        let err = wait_for_lock(LOCK_TRIES, &mut || {
            std::fs::remove_dir_all(&dir).unwrap();
            drop(held.take().expect("no try once the directory is gone"));
        })
        .unwrap_err();
        assert!(is_not_found(&err), "{err:#}");
        assert!(format!("{err:#}").contains("removed meanwhile"), "{err:#}");
        assert!(!dir.exists());
        std::fs::remove_dir_all(&parent).unwrap();
    }

    /// A job no hub placed takes the Fallback its node applied at prepare, keeps it in its job
    /// dir for its run stages, and its builds' layer an egress record to ride on.
    #[test]
    fn a_gitlab_runner_job_runs_under_the_fallback_its_prepare_took() {
        use vk_hub_proto::egress::{HubEgress, HubPhase};
        let root = scratch("fallback");
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", root.display().to_string())).unwrap();
        let job = |cfg: &Config| {
            let cfg: Config = toml::from_str(&format!(
                "state_dir = {:?}\n",
                cfg.state_dir().display().to_string()
            ))
            .unwrap();
            crate::jobctx::JobCtx::for_env(
                cfg,
                &[("CUSTOM_ENV_CI_JOB_ID".to_string(), "77".to_string())],
            )
            .unwrap()
        };
        let mut ctx = job(&cfg);
        ctx.take_fallback().unwrap();
        assert_eq!((&ctx.hub_egress, &ctx.egress_record), (&None, &None));
        let node = dir(&cfg);
        create_dir(&node).unwrap();
        let enrollment = Enrollment {
            hub: "https://hub".into(),
            node_id: "ab".repeat(16),
            ca: false,
            release_keys: Vec::new(),
        };
        std::fs::write(
            node.join(ENROLLMENT_FILE),
            serde_json::to_vec(&enrollment).unwrap(),
        )
        .unwrap();
        let fallback = HubEgress {
            rules: vec!["default".into()],
            run: HubPhase::Unrestricted,
            build: HubPhase::Allow {
                names: vec!["debian.org".into()],
                ips: Vec::new(),
            },
            dry_run: Vec::new(),
        };
        let applying = |egress: Option<HubEgress>, generation| {
            let mut persisted = state::Persisted::load(&node).unwrap();
            persisted.adopt_issuer(state::Issuer {
                hub: "https://hub".into(),
                node_id: enrollment.node_id.clone(),
            });
            persisted.apply_desired(vk_hub_proto::DesiredState {
                generation,
                ceiling: None,
                acquisition: vk_hub_proto::Acquisition::Run,
                egress,
                settings: Default::default(),
            });
            persisted.save(&node).unwrap();
        };
        applying(Some(fallback.clone()), 1);
        assert_eq!(hub_fallback(&cfg).unwrap(), Some(fallback.clone()));
        let mut ctx = job(&cfg);
        ctx.take_fallback().unwrap();
        assert_eq!(ctx.hub_egress, Some(fallback.clone()));
        // A leftover of the same job id, with the Fallback it ran under, goes at prepare.
        let stale = HubEgress {
            rules: vec!["stale".into()],
            ..fallback.clone()
        };
        std::fs::create_dir_all(&ctx.job_dir).unwrap();
        std::fs::write(
            ctx.job_dir.join("hub-fallback.json"),
            serde_json::to_vec(&stale).unwrap(),
        )
        .unwrap();
        crate::vm::fresh_job_dir(&ctx).unwrap();
        let record = ctx.egress_record.clone().unwrap();
        assert!(record.is_dir() && record.starts_with(&ctx.job_dir));
        // Its supervisor, and a later run stage, read back what prepare took, whatever the node
        // applied since; a cleanup does not.
        applying(None, 2);
        let mut supervisor = job(&cfg);
        assert_eq!(supervisor.hub_egress, None);
        supervisor.load_fallback().unwrap();
        assert_eq!(supervisor.hub_egress, Some(fallback.clone()));
        assert_eq!(supervisor.egress_record, Some(record.clone()));
        let mut later = job(&cfg);
        later.load_fallback().unwrap();
        assert_eq!(later.hub_egress, Some(fallback));
        assert_eq!(later.egress_record, Some(record));
        // One it cannot read is an error of the stage that reads it alone.
        std::fs::write(ctx.job_dir.join("hub-fallback.json"), b"{").unwrap();
        assert!(job(&cfg).load_fallback().is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn vk_tune_stands_aside_for_a_running_node_and_takes_its_ceiling() {
        let root = scratch("tune");
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", root.display().to_string())).unwrap();
        assert!(claim_tuning(&cfg).unwrap().is_some());
        assert_eq!(hub_ceiling(&cfg).unwrap(), None);
        let node = dir(&cfg);
        create_dir(&node).unwrap();
        let enrollment = Enrollment {
            hub: "https://hub".into(),
            node_id: "ab".repeat(16),
            ca: false,
            release_keys: Vec::new(),
        };
        std::fs::write(
            node.join(ENROLLMENT_FILE),
            serde_json::to_vec(&enrollment).unwrap(),
        )
        .unwrap();
        let ceiling_from = |hub: &str| {
            let mut persisted = state::Persisted::default();
            persisted.adopt_issuer(state::Issuer {
                hub: hub.into(),
                node_id: enrollment.node_id.clone(),
            });
            persisted.apply_desired(vk_hub_proto::DesiredState {
                generation: 1,
                ceiling: Some(3),
                acquisition: vk_hub_proto::Acquisition::Run,
                egress: None,
                settings: Default::default(),
            });
            persisted.save(&node).unwrap();
            hub_ceiling(&cfg).unwrap()
        };
        assert_eq!(ceiling_from("https://hub"), Some(3));
        // Another enrollment's ceiling is one `vk node run` would forget.
        assert_eq!(ceiling_from("https://other"), None);
        let held = lock(&node).unwrap();
        assert!(claim_tuning(&cfg).unwrap().is_none());
        drop(held);
        // Keep a duplicate of the shared tune lock open as a forked child would.
        let claim = claim_tuning(&cfg).unwrap().unwrap();
        let copy = claim._lock.as_ref().unwrap().try_clone().unwrap();
        assert!(lock_tries(&node, 1).unwrap_err().is::<Locked>());
        // End the tune pass between the node's two attempts.
        let mut claim = Some(claim);
        let held = vk_peer::net::lock_tries_with(&node, LOCK_FILE, 2, "vk node", || {
            drop(claim.take().expect("one wait between two attempts"))
        })
        .unwrap();
        assert!(claim.is_none(), "the first attempt met the pass");
        drop(held);
        drop(copy);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
