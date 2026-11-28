//! `vk dev`: bring up, attach to and tear down the environment a workspace's
//! `.virtkit/config.toml` describes. [`crate::dev::plan`] decides *what* the environment is;
//! this runs it, through the same `vk run` the CLI does — one boot path, not two.
//!
//! A boot is split across two processes, because `vk run --detach` is: the child boots and
//! then holds the VM for its lifetime, and the parent is released the moment the guest is
//! ready. That makes the parent the only place the steps *around* a boot can happen —
//! publishing ports, stamping what was booted — so `boot` runs in the child and
//! [`after_boot`] in the parent (see `main`, and [`crate::detach`]).
//!
//! What the environment is booted from is recorded in the state dir as its identity: a
//! digest over the resolved plan, with values that came from the host environment reduced to
//! a fingerprint so no secret is written down. A later `up` that resolves to a different
//! digest is drift, and the config's freshness policy says what to do about it — the running
//! VM is not what the config now says it should be, and it is never quietly relabelled as if
//! it were.

mod boot;
pub mod config;
pub mod devcontainer;
pub mod editor;
pub mod endpoints;
mod hooks;
mod identity;
pub mod init;
pub mod plan;
pub(crate) mod prune;
pub mod schema;
mod session;
pub mod sshsetup;
mod status;
pub mod storage;
mod table;
pub mod targets;
pub mod task;
pub mod wsl;

use std::time::Duration;

use crate::dev::config::Freshness;

// The inventory of dev state dirs, which the VM registry and `vk workloads` read too.
pub(crate) use crate::devlist as list;
pub(crate) use crate::devstate::{Identity, lock_holder};
pub use crate::term::{ask_on_terminal, on_terminal};
pub(crate) use boot::STOP_TIMEOUT_SECS;
pub use boot::{boot, build, task_args};
pub(crate) use hooks::{Where, run_hook};
pub use identity::{plan_diff, set_own_version};
pub use session::{
    LOGIN_SHELL, after_boot, exec_in_guest, exec_in_guest_with, exec_in_service, exec_session,
    guest_cwd, launch_checks, launch_editor, running_vm, service, service_within, stop,
};
pub use status::{doctor, status};

/// How long to wait for the note the child leaves for its parent.
const TRANSITION_WAIT: Duration = Duration::from_secs(2);
/// How often to look again while joining a boot someone else started.
const INFLIGHT_POLL: Duration = Duration::from_millis(500);

/// The token a managed directory carries for as long as it exists: `<dir>/.vk-generation`.
pub(crate) const GENERATION_MARKER: &str = ".vk-generation";

/// Did this invocation boot the environment, or find it already up? `postStartCommand` runs
/// on the transition, not on an idempotent `up`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Transition {
    Booted,
    Reused,
}

/// What a `vk dev` command says on top of the config. Precedence is the command line, then
/// the config, then whatever `vk run` does with nothing said — the same default as a boot,
/// since a prebuild aimed at a different cache would warm nothing the boot then reads.
#[derive(Debug, Default, Clone)]
pub struct Overrides {
    pub cache_registry: Option<String>,
    pub cache_insecure: bool,
    /// what to do about a running environment that no longer matches, over the config's `freshness`
    pub freshness: Option<Freshness>,
    /// boot only what is already built: a stage is restored from the cache or the boot fails
    /// (`vk dev start`)
    pub no_build: bool,
}

/// The fixtures every submodule's tests build on: a scratch directory that removes itself,
/// the plan they run against, and a one-line hook.
#[cfg(test)]
pub(crate) mod testutil {
    use std::path::{Path, PathBuf};

    use crate::dev::config::Freshness;
    use crate::dev::plan::{HookCommand, HookPlan, MountPlan, Plan, Source};

    pub(crate) use crate::testutil::{
        Homes, StandIn, TmpDir, child_marker, child_test, env_guard, in_child, ran_alone, scratch,
    };

    pub(super) fn plan_in(dir: &Path) -> Plan {
        Plan {
            workspace: dir.join("repo"),
            config: dir.join("repo/.virtkit/config.toml"),
            environment: "dev".into(),
            state_dir: dir.join("state"),
            source: Source::Compose {
                file: dir.join("repo/compose.yaml"),
                service: "devcontainer".into(),
                profiles: vec![],
            },
            workspace_folder: Some("/workdir".into()),
            user: Some("dev".into()),
            freshness: Freshness::Ask,
            cpus: None,
            mem: None,
            nested: crate::dev::config::Nested::Off,
            egress: None,
            mounts: vec![],
            container_env: vec![],
            exec_env: vec![],
            endpoints: vec![],
            host_exec: None,
            ssh: Default::default(),
            cache: Default::default(),
            requires: Default::default(),
            cached_only: false,
            fallback_target: None,
            tasks: Vec::new(),
            hooks: Default::default(),
            vscode: None,
            managed_dirs: vec![],
            unresolved: vec![],
            secrets: Default::default(),
        }
    }

    /// A plain read-write bind, as a `[dev.mounts.<name>]` resolves to.
    pub(super) fn mount(name: &str, source: impl Into<PathBuf>, to: &str) -> MountPlan {
        MountPlan {
            name: name.into(),
            source: source.into(),
            to: to.into(),
            read_only: false,
            optional: false,
        }
    }

    /// `plan`'s VM as up, managed by this process: its registry entry, and the state dir lock
    /// its `vk run` would hold, which is what makes the registry read it as alive. Only in a
    /// test process of its own, given a scratch `XDG_DATA_HOME`: the registry is per user.
    pub(super) fn register_vm(plan: &Plan) -> (crate::vms::Registration, vk_fs::LockFile) {
        register_vm_as(plan, std::process::id())
    }

    /// Like [`register_vm`], with `pid` as the managing process that stop signals. Since this
    /// process holds the lock, `vk stop DIR` signals `pid`, while [`crate::vms::stop_entry`]
    /// and [`crate::dev::stop`] read the entry as replaced and signal nothing.
    pub(super) fn register_vm_as(
        plan: &Plan,
        pid: u32,
    ) -> (crate::vms::Registration, vk_fs::LockFile) {
        std::fs::create_dir_all(&plan.state_dir).unwrap();
        let lock = crate::dev::list::try_lock_state_dir(&plan.state_dir).expect("lock it");
        (register_entry(plan, pid), lock)
    }

    /// Like [`register_vm`], managed by a stand-in that takes the state dir lock itself, as a
    /// `vk run` does: procfs names it as the holder, and a stop that signals it brings the VM
    /// down unless `ignores_term`.
    pub(super) fn register_vm_in_child(
        plan: &Plan,
        ignores_term: bool,
    ) -> (crate::vms::Registration, StandIn) {
        std::fs::create_dir_all(&plan.state_dir).unwrap();
        let stand_in = StandIn::locking(&plan.state_dir, ignores_term);
        // With its start time, as `vk run` records it.
        let ticks = crate::usage::proc_starttime(i32::try_from(stand_in.id()).unwrap());
        (register_entry_at(plan, stand_in.id(), ticks), stand_in)
    }

    /// Record `plan`'s VM as managed by `pid`, taking no lock: alive only while something
    /// else holds the state dir's.
    pub(super) fn register_entry(plan: &Plan, pid: u32) -> crate::vms::Registration {
        register_entry_at(plan, pid, None)
    }

    /// [`register_entry`], recording `ticks` as the start time of `pid`.
    fn register_entry_at(plan: &Plan, pid: u32, ticks: Option<u64>) -> crate::vms::Registration {
        let entry = serde_json::from_value(serde_json::json!({
            "state_dir": crate::vms::canonical(&plan.state_dir),
            "pid": pid,
            "label": "devcontainer",
            "exec_addr": "unused",
            "created_secs": 7,
            "pid_start_ticks": ticks,
        }))
        .unwrap();
        crate::vms::register(entry)
    }

    pub(super) fn shell(line: &str) -> HookPlan {
        HookPlan::Command(HookCommand {
            run: crate::dev::config::Command::Shell(line.into()),
            cwd: None,
            timeout_secs: None,
            required: true,
        })
    }
}
