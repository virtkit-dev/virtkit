//! The `vk check` features of the CI executor's own setup — the jobs dir, the node's
//! gitlab-runner and the tools it shares with the guest, guest statistics, nesting, and the
//! `[executor.share]` dir — registered with [`crate::check`] ([`checks`]).

use std::path::{Path, PathBuf};

use crate::check::{CiChecks, Outcome, dir_writable, fail, ok, skip};
use crate::config::Config;

/// What [`crate::check::register_ci`] takes.
pub(crate) fn checks() -> CiChecks {
    CiChecks { gitlab, share }
}

pub(crate) fn gitlab(cfg: &Config) -> Outcome {
    gitlab_with(cfg, &crate::node::ci_user::SYSTEMD_PATH)
}

/// [`gitlab`], looking for a gitlab-runner of the host's own in `path`.
fn gitlab_with(cfg: &Config, path: &[&str]) -> Outcome {
    // Without a config file this host runs no executor — return a skip that
    // run() escalates to a "requested but not enabled" failure (this check only
    // runs when named with --feature) rather than a confusing permission error
    // on the default root-owned state dir.
    if cfg.source.is_none() {
        return skip("no config file (gitlab executor not set up on this host)");
    }
    let jobs = cfg.state_dir().join("jobs");
    if let Err(e) = dir_writable(&jobs) {
        return fail(format!("{e} (per-job state lives there; see state_dir)"));
    }
    let mode = match crate::node::runner_mode_in(cfg, path) {
        Ok(mode) => mode,
        Err(e) => return fail(e),
    };
    // Said where it matters: a node, or a mode set for one.
    let runner = if cfg.node.runner.is_some() || crate::node::enrolled(cfg) {
        format!(", {}", runner_note(cfg.node.runner.is_some(), mode))
    } else {
        String::new()
    };
    if let Some(dir) = &cfg.executor.tools_dir
        && let Err(e) = check_tools_dir(cfg, dir, host_gitlab_runner(mode, path).as_deref())
    {
        return fail(format!("[executor] tools_dir {e}"));
    }
    // `[executor.vm] nested` needs host KVM loaded with nested=1. vm::prepare refuses each job it
    // would boot; failing here too catches the runner before any of them, as the atop
    // interval below does.
    if let Err(e) = crate::vm::refuse_unsupported_nesting(
        cfg.executor.vm.nested,
        crate::vmm::host_nesting_enabled(),
    ) {
        return fail(format!("{e:#}"));
    }
    // Guest statistics recording: whether jobs are recorded, and whether the archive they
    // are recorded into can actually be written. A misconfigured interval fails the check
    // rather than each job it would stop.
    let stats = if crate::atop::enabled(cfg) {
        let root = crate::atop::archive_root(cfg);
        match crate::atop::interval_secs(cfg) {
            Err(e) => return fail(format!("{e:#}")),
            Ok(secs) => match dir_writable(&root) {
                Err(e) => return fail(format!("{e} (guest stats are archived there)")),
                Ok(()) => format!(
                    "guest stats every {secs}s, {} -> {}",
                    crate::atop::retention_note(cfg),
                    root.display()
                ),
            },
        }
    } else {
        "guest stats off (`[executor] atop`)".to_string()
    };
    let nesting = if cfg.executor.vm.nested {
        "job VMs may nest (`[executor.vm] nested`)"
    } else {
        "no nesting"
    };
    let tools = crate::node::tools::unused_warning(cfg)
        .map_or_else(String::new, |why| format!("; note: {why}"));
    ok(format!(
        "jobs dir {} writable, {stats}, {nesting}{runner}{tools}",
        jobs.display()
    ))
}

/// `[node] runner` for `vk check`: `mode`, set explicitly when `set`, else implied by the host.
fn runner_note(set: bool, mode: vk_hub_proto::RunnerMode) -> String {
    use vk_hub_proto::RunnerMode;
    let mode = match mode {
        RunnerMode::Managed => "managed",
        RunnerMode::External => "external",
        RunnerMode::None => "none (placed jobs only)",
    };
    if set {
        format!("node runner {mode}")
    } else {
        format!("node runner {mode}, by what is found (`[node] runner` unset)")
    }
}

/// Resolve a share root as the executor does, refusing the links and trees it refuses, and
/// check readability. Display it as `configured -> resolved` when the paths differ.
fn readable_root(
    cfg: &Config,
    dir: &Path,
    which: crate::vm::ShareRoot,
) -> Result<(PathBuf, String), String> {
    let root =
        crate::vm::share_root(cfg, dir, which).map_err(|e| format!("{}: {e:#}", dir.display()))?;
    let shown = if root == dir {
        dir.display().to_string()
    } else {
        format!("{} -> {}", dir.display(), root.display())
    };
    std::fs::read_dir(&root).map_err(|e| format!("{shown} unreadable: {e}"))?;
    Ok((root, shown))
}

/// Why this host runs a gitlab-runner of its own, or `None`, by the runner `mode`: `vk node`
/// manages one, or, unless it runs none, one is in a directory of `path`. Only these are seen:
/// a runner started from another directory or in a container goes unnoticed, and its jobs pass
/// this check with no gitlab-runner.
fn host_gitlab_runner(mode: vk_hub_proto::RunnerMode, path: &[&str]) -> Option<String> {
    match mode {
        vk_hub_proto::RunnerMode::Managed => Some("vk node manages a gitlab-runner here".into()),
        vk_hub_proto::RunnerMode::None => None,
        vk_hub_proto::RunnerMode::External => crate::node::ci_user::runner_on_path(path)
            .map(|p| format!("this host runs gitlab-runner at {}", p.display())),
    }
}

/// Fails unless `[executor] tools_dir` is readable and, when `runner_here` says why the host
/// runs a gitlab-runner, holds one the guest can run: that runner's jobs transfer artifacts,
/// caches and dotenv reports with it. Jobs a hub places need none: the node transfers what
/// vk-agent archives.
fn check_tools_dir(cfg: &Config, dir: &Path, runner_here: Option<&str>) -> Result<(), String> {
    let (root, shown) = readable_root(cfg, dir, crate::vm::ShareRoot::Tools)?;
    let Some(why) = runner_here else {
        return Ok(());
    };
    shared_runner(&root, &shown).map_err(|e| format!("{e}, required because {why}"))
}

/// Fails unless the tools share `root`, shown as `shown`, holds a gitlab-runner the guest can
/// run.
fn shared_runner(root: &Path, shown: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let name = Path::new("gitlab-runner");
    match std::fs::symlink_metadata(root.join(name)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "{shown} has no gitlab-runner (jobs would transfer no artifacts, caches or dotenv \
                 reports)"
            ));
        }
        Err(e) => return Err(format!("{shown}: gitlab-runner: {e}")),
        Ok(_) => {}
    }
    let meta = follow_in_share(root, name).map_err(|e| {
        format!("{shown}: gitlab-runner is a symlink the guest cannot follow ({e})")
    })?;
    if !meta.is_file() {
        return Err(format!("{shown}: gitlab-runner is not a regular file"));
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(format!("{shown}: gitlab-runner is not executable"));
    }
    Ok(())
}

/// Follow `name` within the share `root` and return its target's metadata. The guest resolves
/// every link, including directory links, so each must be relative and stay inside the root:
/// an absolute target names a guest path.
fn follow_in_share(root: &Path, name: &Path) -> Result<std::fs::Metadata, String> {
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;
    // `at` is the link-free path walked so far below the root, `rest` what is left of it, and
    // `via` the last link followed. `components()` drops a trailing slash, so `slashed` keeps
    // a last link whose target ended in one: the guest then needs a directory there.
    let (mut at, mut rest, mut via) = (PathBuf::new(), name.to_path_buf(), String::new());
    let (mut hops, mut slashed) = (0, None);
    loop {
        let mut parts = rest.components();
        let Some(part) = parts.next() else {
            let end = root.join(&at);
            let meta =
                std::fs::symlink_metadata(&end).map_err(|e| format!("{}: {e}", end.display()))?;
            if let Some(link) = slashed.filter(|_| !meta.is_dir()) {
                return Err(format!("{link} ends in a slash but names no directory"));
            }
            return Ok(meta);
        };
        let tail = parts.as_path().to_path_buf();
        match part {
            Component::CurDir => {}
            Component::ParentDir if at.pop() => {}
            Component::ParentDir => return Err(format!("{via} leaves the share")),
            Component::RootDir | Component::Prefix(_) => return Err(format!("{via} is absolute")),
            Component::Normal(n) => {
                let path = root.join(&at).join(n);
                let meta = std::fs::symlink_metadata(&path)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                if meta.file_type().is_symlink() {
                    hops += 1;
                    if hops > 40 {
                        return Err("too many levels of symbolic links".into());
                    }
                    let target = std::fs::read_link(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    via = format!("{} -> {}", at.join(n).display(), target.display());
                    if tail.as_os_str().is_empty() && target.as_os_str().as_bytes().ends_with(b"/")
                    {
                        slashed = Some(via.clone());
                    }
                    rest = target.join(tail);
                    continue;
                }
                at.push(n);
            }
        }
        rest = tail;
    }
}

/// A configured `[executor.share] dir`: resolved as the executor does, and readable.
pub(crate) fn share(cfg: &Config, dir: &Path) -> Outcome {
    let shown = match readable_root(cfg, dir, crate::vm::ShareRoot::Workdir) {
        Ok((_, shown)) => shown,
        Err(e) => return fail(format!("share dir {e}")),
    };
    ok(format!(
        "dir {shown} readable, virtio-fs built into libkrun"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::Status;
    use crate::config::Executor;

    /// The executor check reports what the host will record and whether it can: a setting
    /// that would stop every job on this host fails here, once, instead of there, each time.
    #[test]
    fn the_gitlab_check_reports_the_guest_statistics_archive() {
        let root = std::env::temp_dir().join(format!("vk-check-atop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let with = |ex: Executor| Config {
            source: Some(root.join("config.toml")),
            state_dir: Some(root.clone()),
            executor: ex,
            ..Default::default()
        };

        // On by default: the interval and where the days of recordings go.
        let out = gitlab(&with(Executor::default()));
        assert_eq!(out.status, Status::Ok, "{}", out.detail);
        assert!(
            out.detail.contains("guest stats every 10s"),
            "{}",
            out.detail
        );
        // and how long what it records survives
        assert!(out.detail.contains("kept 14 days back"), "{}", out.detail);
        assert!(
            out.detail
                .contains(&root.join("atop").display().to_string()),
            "{}",
            out.detail
        );
        // The archive is created by the probe, so an operator sees the path that will fill.
        assert!(root.join("atop").is_dir());
        // The default config grants no nesting, and the check says so rather than leaving
        // an operator to guess whether the grant took.
        assert!(out.detail.contains("no nesting"), "{}", out.detail);
        // And how a fleet node runs gitlab-runner, if it does.
        let mut managed = with(Executor::default());
        managed.node.runner = Some(vk_hub_proto::RunnerMode::Managed);
        let out = gitlab(&managed);
        assert!(
            out.detail.contains("no nesting, node runner managed"),
            "{}",
            out.detail
        );
        assert_eq!(
            runner_note(true, vk_hub_proto::RunnerMode::None),
            "node runner none (placed jobs only)"
        );
        assert!(runner_note(false, vk_hub_proto::RunnerMode::External).contains("unset"));

        // Turned off, the check says so rather than going quiet about it.
        let out = gitlab(&with(Executor {
            atop: false,
            ..Default::default()
        }));
        assert_eq!(out.status, Status::Ok, "{}", out.detail);
        assert!(out.detail.contains("guest stats off"), "{}", out.detail);

        // An interval no job could sample at fails the check, naming the setting.
        let out = gitlab(&with(Executor {
            atop_interval_secs: 0,
            ..Default::default()
        }));
        assert_eq!(out.status, Status::Fail);
        assert!(out.detail.contains("atop_interval_secs"), "{}", out.detail);

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Resolve tools_dir as the executor does and, where the host runs a gitlab-runner of its
    /// own, require one the guest can follow to an executable regular file inside it.
    #[test]
    fn the_gitlab_check_requires_a_gitlab_runner_in_tools_dir_where_the_host_runs_one() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = std::env::temp_dir().join(format!("vk-check-tools-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real = root.join("tools.d");
        std::fs::create_dir_all(real.join("bin")).unwrap();
        let link = root.join("tools");
        symlink(&real, &link).unwrap();
        // A runner the node manages is one of the host's own, whatever is on PATH.
        let with = |tools: &Path| {
            let mut cfg = Config {
                source: Some(root.join("config.toml")),
                state_dir: Some(root.clone()),
                executor: Executor {
                    tools_dir: Some(tools.to_path_buf()),
                    ..Default::default()
                },
                ..Default::default()
            };
            cfg.node.runner = Some(vk_hub_proto::RunnerMode::Managed);
            cfg
        };
        // A host with no runner of its own needs none in tools_dir; one with a runner on
        // systemd's PATH does, and so does a node that manages one.
        let external = || {
            let mut cfg = with(&link);
            cfg.node.runner = Some(vk_hub_proto::RunnerMode::External);
            cfg
        };
        let out = gitlab_with(&external(), &[]);
        assert_eq!(out.status, Status::Ok, "{}", out.detail);
        let host_bin = root.join("host-bin");
        std::fs::create_dir_all(&host_bin).unwrap();
        std::fs::write(host_bin.join("gitlab-runner"), "").unwrap();
        let out = gitlab_with(&external(), &[host_bin.to_str().unwrap()]);
        assert_eq!(out.status, Status::Fail);
        let because = format!(
            "required because this host runs gitlab-runner at {}",
            host_bin.join("gitlab-runner").display()
        );
        assert!(out.detail.contains(&because), "{}", out.detail);
        let out = gitlab_with(&with(&link), &[]);
        assert_eq!(out.status, Status::Fail);
        assert!(
            out.detail.contains(
                "no gitlab-runner (jobs would transfer no artifacts, caches or dotenv \
                           reports), required because vk node manages a gitlab-runner here"
            ),
            "{}",
            out.detail
        );
        let fails = |why: &str, needle: &str| {
            let out = gitlab(&with(&link));
            assert_eq!(out.status, Status::Fail, "{why}");
            assert!(out.detail.contains(needle), "{why}: {}", out.detail);
        };
        let passes = || {
            let out = gitlab(&with(&link));
            assert_eq!(out.status, Status::Ok, "{}", out.detail);
        };
        let runner = real.join("gitlab-runner");
        let exe = real.join("bin/gitlab-runner");
        std::fs::write(&exe, "").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let relink = |target: &Path, at: &Path| {
            let _ = std::fs::remove_file(at);
            symlink(target, at).unwrap();
        };

        std::fs::write(real.join("git"), "").unwrap();
        let out = gitlab(&with(&real));
        assert_eq!(out.status, Status::Fail);
        assert!(out.detail.contains("no gitlab-runner"), "{}", out.detail);

        std::fs::create_dir(&runner).unwrap();
        fails("a directory", "is not a regular file");
        std::fs::remove_dir(&runner).unwrap();

        std::fs::write(&runner, "").unwrap();
        let resolved = std::fs::canonicalize(&real).unwrap();
        let named = format!("{} -> {}", link.display(), resolved.display());
        fails(
            "no execute bit",
            &format!("{named}: gitlab-runner is not executable"),
        );
        std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o755)).unwrap();
        passes();

        relink(&exe, &runner);
        fails("an absolute target is a guest path", "is absolute");
        relink(Path::new("../tools.d/bin/gitlab-runner"), &runner);
        fails(
            "a target above the root leaves the share",
            "leaves the share",
        );
        relink(Path::new("gitlab-runner"), &runner);
        fails("a link to itself", "too many levels of symbolic links");
        relink(Path::new("bin/gitlab-runner/"), &runner);
        fails(
            "a trailing slash on a file",
            "ends in a slash but names no directory",
        );
        relink(Path::new("bin/gitlab-runner"), &runner);
        passes();

        // Every hop is the guest's to follow, not only the first.
        let hop = real.join("bin/hop");
        relink(&exe, &hop);
        relink(Path::new("bin/hop"), &runner);
        fails("a relative link to an absolute one", "is absolute");
        let lib = real.join("lib");
        relink(&real.join("bin"), &lib);
        relink(Path::new("lib/gitlab-runner"), &runner);
        fails("an absolute directory link on the way", "is absolute");
        relink(Path::new("bin"), &lib);
        relink(Path::new("gitlab-runner"), &hop);
        relink(Path::new("lib/hop"), &runner);
        passes();
        // `..` after a directory link climbs from where the link points, still inside the root.
        relink(Path::new("../bin/gitlab-runner"), &hop);
        passes();

        let dangling = root.join("dangling");
        symlink(root.join("gone"), &dangling).unwrap();
        let out = gitlab(&with(&dangling));
        assert_eq!(out.status, Status::Fail);
        let gone = format!(
            "cannot open {} (through the link {})",
            root.join("gone").display(),
            dangling.display()
        );
        assert!(out.detail.contains(&gone), "{}", out.detail);

        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Refuse the links a job boot would refuse, with the same reason: one in a directory
    /// other users can write, and a tools_dir inside a read-write share.
    #[test]
    fn the_checks_refuse_a_share_root_a_job_would_refuse() {
        use crate::config::Share;
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = std::env::temp_dir().join(format!("vk-check-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (real, open, work) = (root.join("real"), root.join("open"), root.join("work"));
        for d in [&real, &open, &work] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let runner = real.join("gitlab-runner");
        std::fs::write(&runner, "").unwrap();
        std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o755)).unwrap();
        let swappable = open.join("tools");
        symlink(&real, &swappable).unwrap();
        let planted = work.join("tools");
        symlink(&real, &planted).unwrap();
        let with = |tools: &Path, share: &Path| Config {
            source: Some(root.join("config.toml")),
            state_dir: Some(root.clone()),
            executor: Executor {
                tools_dir: Some(tools.to_path_buf()),
                share: Some(Share {
                    dir: share.to_path_buf(),
                    readonly: false,
                }),
                ..Default::default()
            },
            ..Default::default()
        };

        let out = gitlab(&with(&swappable, &work));
        assert_eq!(out.status, Status::Fail);
        assert!(
            out.detail.contains("lets other users replace it"),
            "{}",
            out.detail
        );
        let out = share(&with(&real, &swappable), &swappable);
        assert_eq!(out.status, Status::Fail);
        assert!(
            out.detail.contains("lets other users replace it"),
            "{}",
            out.detail
        );
        let out = gitlab(&with(&planted, &work));
        assert_eq!(out.status, Status::Fail);
        assert!(
            out.detail.contains("which job guests can write"),
            "{}",
            out.detail
        );
        let out = gitlab(&with(&real, &work));
        assert_eq!(out.status, Status::Ok, "{}", out.detail);

        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }
}
