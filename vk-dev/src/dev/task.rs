//! `vk dev task <name>`: a project command, run where its policy says.
//!
//! The command itself is the project's; this module only decides *where* it runs: attached
//! to the environment already up, in one booted
//! for it, or in a throwaway VM that exists for the length of the command. The config
//! declares that as a policy per task; this carries it out and reproduces the command's exit
//! status, so a hook that calls `vk dev task` behaves exactly as the hook it replaced.
//!
//! An ephemeral run is deliberately not a small `vk dev up`: it boots no LAN, publishes no
//! endpoint, opens no session channel and leaves nothing behind. With `cached-only` the
//! image is restored from the build cache or the run refuses, and a `fallback` target — and
//! only a cache miss, never a failure to reach or run the guest — is what gets built
//! instead.

use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use vk_core::exec::client::Stdin;

use crate::dev::config::{CheckoutMode, Loaded, Policy};
use crate::dev::plan::{Plan, TaskPlan};

/// The task `name` declares, or an error naming the ones the config does.
pub fn find<'a>(plan: &'a Plan, name: &str) -> Result<&'a TaskPlan> {
    plan.tasks.iter().find(|t| t.name == name).with_context(|| {
        let known: Vec<&str> = plan.tasks.iter().map(|t| t.name.as_str()).collect();
        match known.is_empty() {
            true => format!("no task {name:?} in {}", plan.config.display()),
            false => format!(
                "no task {name:?} in {} (there is {})",
                plan.config.display(),
                known.join(", ")
            ),
        }
    })
}

/// Decide placement once so `boots` and `run` agree on where the task runs.
pub enum Placement {
    /// bring this environment up first, then run the task in it (`require`)
    Boot(Box<Plan>),
    /// run the task in this environment, which is already up
    Attach(Box<Plan>),
    /// nothing is running and the policy is `reuse`: the named environment is missing
    NotRunning(String),
    /// run the task in a throwaway VM
    Ephemeral,
}

impl Placement {
    /// The environment to bring up before the task runs, if any. `main` forks on this (see
    /// [`crate::detach`]), so it is answered before the task itself is.
    pub fn boots(&self) -> Option<&Plan> {
        match self {
            Placement::Boot(plan) => Some(plan),
            _ => None,
        }
    }
}

/// Read the task's policy and say where it will run. Only `require` boots the environment;
/// the others attach to what is running or boot a throwaway VM of their own, which is not
/// the environment and must not be left behind.
pub fn placement(loaded: &Loaded, plan: &Plan, name: &str) -> Result<Placement> {
    let task = find(plan, name)?;
    // `checkout = "overlay"` isolates the workspace only on the ephemeral path (see
    // `dev::task_args`); a policy that can attach would write through to the real workspace
    // whenever the environment is up. Reject the pairing rather than let one task isolate or
    // not by whether something happens to be running.
    if task.checkout == CheckoutMode::Overlay && task.policy != Policy::Ephemeral {
        bail!(
            "task {name}: `checkout = \"overlay\"` needs `policy = \"ephemeral\"` — the other \
             policies attach to a running environment, where overlay does not apply and the \
             task would write the real workspace"
        );
    }
    // Only the policies that use it: resolving is a whole second plan, and an unrelated
    // `reuse` environment that does not resolve is no reason to refuse a `require` task.
    let running = |env: &str| -> Result<Option<Plan>> {
        let plan = crate::dev::plan::resolve(loaded, env)?;
        Ok(crate::dev::running_vm(&plan).is_some().then_some(plan))
    };
    Ok(match task.policy {
        Policy::Require => Placement::Boot(Box::new(crate::dev::plan::resolve(
            loaded,
            &task.environment,
        )?)),
        Policy::Reuse => match running(&task.reuse)? {
            Some(plan) => Placement::Attach(Box::new(plan)),
            None => Placement::NotRunning(task.reuse.clone()),
        },
        Policy::ReuseOrEphemeral => match running(&task.reuse)? {
            Some(plan) => Placement::Attach(Box::new(plan)),
            None => Placement::Ephemeral,
        },
        Policy::Ephemeral => Placement::Ephemeral,
    })
}

/// Run the task at its [`placement`] and return its exit status.
pub async fn run(
    placement: Placement,
    loaded: &Loaded,
    plan: &Plan,
    name: &str,
    extra: &[String],
    cfg: &crate::config::Config,
    over: &crate::dev::Overrides,
) -> Result<ExitCode> {
    let task = find(plan, name)?;
    match placement {
        // A `require` task's environment is up: `main` brought it up before this ran.
        Placement::Boot(target) | Placement::Attach(target) => attach(&target, task, extra).await,
        Placement::NotRunning(environment) => bail!(
            "no running {environment} environment, and task {name} is `policy = \"reuse\"` — \
             `vk dev up` starts one"
        ),
        Placement::Ephemeral => ephemeral(loaded, plan, task, extra, cfg, over).await,
    }
}

/// The task in the running environment, as a session: its user, its `exec-env` plus the
/// task's own, in the workspace folder.
async fn attach(plan: &Plan, task: &TaskPlan, extra: &[String]) -> Result<ExitCode> {
    crate::quiet::enote!(
        "task {}: running in the {} environment",
        task.name,
        plan.environment
    );
    crate::sharedcache::refuse_guest_env(
        &plan.cache.shared,
        task.env.iter().map(|e| e.name.as_str()),
        &format!("task {}'s `env`", task.name),
        crate::sharedcache::DEV_SHARED,
    )?;
    let mut argv = task.argv.clone();
    argv.extend_from_slice(extra);
    let env: Vec<(String, String)> = task
        .env
        .iter()
        .map(|e| (e.name.clone(), e.value.clone()))
        .collect();
    let result =
        crate::dev::exec_in_guest_with(plan, &argv, None, false, Stdin::Forward, &env).await?;
    Ok(crate::exec::exit(result))
}

/// Run the task in its own VM and tear it down when the command ends. For a `cached-only`
/// environment, build the fallback target only on a cache miss, identified by the run's
/// typed error rather than its message or exit code.
async fn ephemeral(
    loaded: &Loaded,
    plan: &Plan,
    task: &TaskPlan,
    extra: &[String],
    cfg: &crate::config::Config,
    over: &crate::dev::Overrides,
) -> Result<ExitCode> {
    let env_plan = ephemeral_plan(loaded, plan, task)?;
    crate::quiet::enote!(
        "task {}: ephemeral {} VM ({})",
        task.name,
        task.environment,
        match env_plan.cached_only {
            true => "cached image only",
            false => "building what the cache misses",
        }
    );
    let mut args = crate::dev::task_args(&env_plan, over, cfg, task, extra, None, None)?;
    // The scratch directory is this run's alone. The guard removes it however run_ephemeral
    // returns — the command failing, the run refusing, an error on the way out; `exec::exit`
    // below would end the process before any destructor runs, so the guard is dropped first
    // on every return path. On SIGINT, SIGTERM or SIGQUIT, `vk` attempts to remove the directory
    // too (see `termclean`); one it cannot catch leaves it, marked for `vk gc` to sweep.
    let _scratch = args.state_dir.clone().map(Scratch::new);
    // Its runs hold the scratch dir through the guard's lock, which its removal converts.
    args.state_lock = _scratch.as_ref().and_then(|s| s.lock.clone());
    let outcome = run_ephemeral(&env_plan, task, extra, cfg, over, args).await;
    drop(_scratch);
    Ok(match outcome? {
        Outcome::Done => ExitCode::SUCCESS,
        Outcome::Exit(result) => crate::exec::exit(result),
    })
}

/// The plan of the environment `task` runs an ephemeral VM of, resolved.
///
/// `[environments.<name>]` inherits nothing from `[dev]`, which is right for what an
/// environment *is* — but where built stages are cached is a property of the project and
/// the machine, not of one environment, and a task warmed from another store rebuilds
/// everything. So the calling environment's cache registry stands in when the task's names
/// none. Its shared caches never do: what a guest reaches is its own environment's to say.
fn ephemeral_plan(loaded: &Loaded, plan: &Plan, task: &TaskPlan) -> Result<Plan> {
    let mut env_plan = crate::dev::plan::resolve(loaded, &task.environment)?;
    if env_plan.cache.registry.is_none() {
        env_plan.cache.registry = plan.cache.registry.clone();
        env_plan.cache.insecure = plan.cache.insecure;
    }
    env_plan.require_resolved()?;
    Ok(env_plan)
}

/// Return the outcome so [`ephemeral`] drops the scratch guard before `exec::exit`
/// ends the process.
enum Outcome {
    /// the run finished with no guest status to reproduce
    Done,
    /// reproduce the guest command's own exit — code or terminating signal
    Exit(vk_core::messages::CmdResult),
}

/// Identifies a throwaway state directory to `vk gc` regardless of its name.
pub(crate) const THROWAWAY_MARKER: &str = ".virtkit-throwaway";

/// A throwaway run owns its sockets, logs and root image. Dropping the guard removes
/// them, unless a run below the dir holds it. Built stages stay in the shared cache.
struct Scratch {
    path: std::path::PathBuf,
    /// The dir's lock, held for the guard's life and lent to the runs on it.
    lock: Option<std::sync::Arc<crate::run::StateDirLock>>,
    _on_signal: Option<crate::termclean::Registration>,
}

impl Scratch {
    /// Create `path`, private and marked as a throwaway, lock it, and register it for removal
    /// on a signal, which then holds its hold lock exclusive. Best-effort: the run creates it
    /// anyway. One this cannot lock is not the guard's to remove, on a signal or on drop:
    /// `vk gc` collects it once it settles.
    fn new(path: std::path::PathBuf) -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let _ = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path);
        let _ = std::fs::write(path.join(THROWAWAY_MARKER), b"");
        let lock = crate::run::lock_state_dir(&path)
            .ok()
            .map(std::sync::Arc::new);
        let on_signal = lock.as_ref().and_then(|l| signal_removal(&path, l));
        Self {
            path,
            lock,
            _on_signal: on_signal,
        }
    }
}

/// Register `path`, which `lock` holds, for removal on a signal, holding the hold lock of the
/// state dir that holds it: none when that is not `path`'s own, which a signal then leaves.
fn signal_removal(
    path: &std::path::Path,
    lock: &crate::run::StateDirLock,
) -> Option<crate::termclean::Registration> {
    let (top, hold) = lock.hold()?;
    if top != crate::vms::canonical(path) {
        return None;
    }
    let dir = vk_fs::open_dir(path).ok()?;
    let name = std::ffi::OsStr::new(crate::run::HOLD_LOCK);
    let hold = Some((std::os::fd::AsFd::as_fd(hold), name));
    Some(crate::termclean::remove_on_signal_held(
        path,
        std::os::fd::AsFd::as_fd(&dir),
        hold,
    ))
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let Some(lock) = self.lock.as_deref() else {
            return;
        };
        if let Err(e) = crate::run::remove_state_dir(&self.path, Some(lock))
            && e.downcast_ref::<crate::run::InUseBelow>().is_some()
        {
            eprintln!("vk: keeping {}: {e:#}", self.path.display());
        }
    }
}

async fn run_ephemeral(
    env_plan: &Plan,
    task: &TaskPlan,
    extra: &[String],
    cfg: &crate::config::Config,
    over: &crate::dev::Overrides,
    args: crate::run::RunArgs,
) -> Result<Outcome> {
    match crate::run::run_or_exit_on_stop(&args, cfg).await {
        Ok(()) => Ok(Outcome::Done),
        Err(e) => match (crate::run::guest_exit(&e), &env_plan.fallback_target) {
            (Some(result), _) => Ok(Outcome::Exit(result)),
            (None, Some(target)) if crate::build::not_cached(&e) => {
                crate::quiet::enote!(
                    "task {}: cache miss, building the fallback target {target}",
                    task.name
                );
                // Reuse this run's directory while building the stage missing from the cache.
                let fallback = crate::dev::task_args(
                    env_plan,
                    over,
                    cfg,
                    task,
                    extra,
                    Some(target),
                    args.state_dir.as_deref(),
                )?;
                let fallback = crate::run::RunArgs {
                    state_lock: args.state_lock.clone(),
                    ..fallback
                };
                match crate::run::run_or_exit_on_stop(&fallback, cfg).await {
                    Ok(()) => Ok(Outcome::Done),
                    Err(e) => match crate::run::guest_exit(&e) {
                        Some(result) => Ok(Outcome::Exit(result)),
                        None => Err(e),
                    },
                }
            }
            (None, _) => Err(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    /// A run below the scratch dir holds its hold lock: the guard keeps the dir for it.
    #[test]
    fn scratch_guard_keeps_a_dir_holding_a_run_below_it() {
        if crate::testutil::rerun_alone(
            "dev::task::tests::scratch_guard_keeps_a_dir_holding_a_run_below_it",
        ) {
            return;
        }
        let dir = std::env::temp_dir().join(format!("vk-task-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let scratch = Scratch::new(dir.clone());
        assert!(scratch.lock.is_some(), "the guard holds the dir");
        std::fs::create_dir_all(dir.join("inner")).unwrap();
        let below = crate::run::lock_state_dir(&dir.join("inner")).unwrap();
        drop(scratch);
        assert!(dir.join("inner").exists());
        drop(below);
        drop(Scratch::new(dir.clone()));
        assert!(!dir.exists());
    }

    /// Only a dir the guard locked, and holds the hold lock of, goes on a signal; one it
    /// could not lock is not its to remove at all.
    #[test]
    fn scratch_guard_removes_on_a_signal_only_what_it_holds() {
        let dir = std::env::temp_dir().join(format!("vk-task-sig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let own = Scratch::new(dir.join("own"));
        assert!(own._on_signal.is_some());
        drop(own);

        std::fs::create_dir_all(dir.join("outer")).unwrap();
        std::fs::write(dir.join("outer").join(crate::run::HOLD_LOCK), b"").unwrap();
        let below = Scratch::new(dir.join("outer/tw"));
        assert!(below.lock.is_some() && below._on_signal.is_none());
        drop(below);

        std::fs::create_dir_all(dir.join("taken")).unwrap();
        let other = crate::devlist::try_lock_state_dir(&dir.join("taken")).unwrap();
        let refused = Scratch::new(dir.join("taken"));
        assert!(refused.lock.is_none() && refused._on_signal.is_none());
        drop(refused);
        assert!(dir.join("taken").exists(), "not the guard's to remove");
        drop(other);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scratch_guard_removes_the_dir_on_drop() {
        let dir = std::env::temp_dir().join(format!("vk-task-scratch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("root.ext4"), b"x").unwrap();
        assert!(dir.is_dir());
        drop(Some(Scratch::new(dir.clone())));
        assert!(
            !dir.exists(),
            "the guard removes the whole state dir, contents and all"
        );
    }

    /// A workspace with a `[dev.tasks.<name>]` per policy. Nothing is registered against its
    /// derived state directory, so the reusing policies see their not-running branch.
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn fixture(tag: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!("vk-task-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".virtkit")).unwrap();
        std::fs::write(
            root.join(".virtkit/config.toml"),
            r#"
schema = 1

[dev]
image = "alpine"
workspace = "/w"

[dev.tasks.eph]
run = "true"
policy = "ephemeral"

[dev.tasks.req]
run = "true"
policy = "require"

[dev.tasks.reu]
run = "true"
policy = "reuse"

[dev.tasks.roe]
run = "true"
policy = "reuse-or-ephemeral"

[dev.tasks.eph-overlay]
run = "true"
policy = "ephemeral"
checkout = "overlay"

[dev.tasks.reuse-overlay]
run = "true"
policy = "reuse-or-ephemeral"
checkout = "overlay"
"#,
        )
        .unwrap();
        Fixture(root)
    }

    /// Planning puts a VM's sockets under XDG_STATE_HOME and refuses a base too long for
    /// them. Points it at a short directory, whatever the caller's environment or another
    /// test set, and holds the environment lock until it is put back.
    struct ShortStateHome {
        saved: Option<std::ffi::OsString>,
        _env: std::sync::MutexGuard<'static, ()>,
    }

    impl ShortStateHome {
        fn new() -> ShortStateHome {
            let env = crate::dev::testutil::env_guard();
            let saved = std::env::var_os("XDG_STATE_HOME");
            // SAFETY: serialized by env_guard, put back on drop.
            unsafe { std::env::set_var("XDG_STATE_HOME", "/tmp/vk-task-tests") };
            ShortStateHome { saved, _env: env }
        }
    }

    impl Drop for ShortStateHome {
        fn drop(&mut self) {
            // SAFETY: still under env_guard, released after this.
            match self.saved.take() {
                Some(v) => unsafe { std::env::set_var("XDG_STATE_HOME", v) },
                None => unsafe { std::env::remove_var("XDG_STATE_HOME") },
            }
        }
    }

    fn placement_of(root: &Path, name: &str) -> Result<Placement> {
        let _state = ShortStateHome::new();
        let loaded =
            crate::dev::config::load(crate::dev::config::discover(root, Some(root), None).unwrap())
                .unwrap();
        let plan = crate::dev::plan::resolve(&loaded, "dev").unwrap();
        placement(&loaded, &plan, name)
    }

    #[test]
    fn placement_maps_each_policy_with_no_environment_running() {
        let f = fixture("placement");
        // Nothing runs against the derived state dir, so the reusing policies take their
        // not-running branch. `Attach` needs a live VM and is not exercised here.
        assert!(matches!(
            placement_of(&f.0, "eph").unwrap(),
            Placement::Ephemeral
        ));
        assert!(matches!(
            placement_of(&f.0, "req").unwrap(),
            Placement::Boot(_)
        ));
        assert!(matches!(
            placement_of(&f.0, "reu").unwrap(),
            Placement::NotRunning(_)
        ));
        assert!(matches!(
            placement_of(&f.0, "roe").unwrap(),
            Placement::Ephemeral
        ));
    }

    /// An ephemeral task on another environment takes the caller's build cache registry when
    /// its own names none, and never the caller's shared caches: it has its own, or none.
    #[test]
    fn an_ephemeral_task_borrows_the_build_cache_and_never_the_shared_caches() {
        let f = fixture("ephemeral-cache");
        let config = std::fs::read_to_string(f.0.join(".virtkit/config.toml")).unwrap();
        std::fs::write(
            f.0.join(".virtkit/config.toml"),
            format!(
                "{config}
[dev.cache]
registry = \"127.0.0.1:5000/cache\"
insecure = true
shared = [\"mine\"]

[dev.tasks.on-hook]
run = \"true\"
policy = \"ephemeral\"
environment = \"hook\"

[dev.tasks.on-bare]
run = \"true\"
policy = \"ephemeral\"
environment = \"bare\"

[environments.hook]
image = \"alpine\"
workspace = \"/w\"
[environments.hook.cache]
shared = [\"theirs\"]

[environments.bare]
image = \"alpine\"
workspace = \"/w\"
"
            ),
        )
        .unwrap();
        let _state = ShortStateHome::new();
        let loaded =
            crate::dev::config::load(crate::dev::config::discover(&f.0, Some(&f.0), None).unwrap())
                .unwrap();
        let plan = crate::dev::plan::resolve(&loaded, "dev").unwrap();
        for (name, areas) in [("on-hook", vec!["theirs".to_string()]), ("on-bare", vec![])] {
            let task = find(&plan, name).unwrap();
            let env_plan = ephemeral_plan(&loaded, &plan, task).unwrap();
            assert_eq!(
                env_plan.cache.registry.as_deref(),
                Some("127.0.0.1:5000/cache"),
                "{name}"
            );
            assert!(env_plan.cache.insecure, "{name}");
            assert_eq!(env_plan.cache.shared, areas, "{name}");
        }
    }

    #[test]
    fn overlay_is_allowed_on_ephemeral_and_rejected_when_a_policy_can_attach() {
        let f = fixture("overlay");
        assert!(matches!(
            placement_of(&f.0, "eph-overlay").unwrap(),
            Placement::Ephemeral
        ));
        let e = placement_of(&f.0, "reuse-overlay")
            .err()
            .expect("overlay on a reusing policy must be rejected");
        assert!(e.to_string().contains("overlay"), "{e}");
        assert!(e.to_string().contains("ephemeral"), "{e}");
    }
}
