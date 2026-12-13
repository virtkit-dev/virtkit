//! `vk clean`: gathers what [`crate::clean`] offers, reads the selection on the terminal, and
//! carries it out through `vk delete`, `vk reset` and a `vk gc --all-unused` pass.

use std::ffi::OsString;
use std::io::BufRead;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};

use crate::clean::{self, Answer, Caches, Item, Plan};
use crate::config::Config;
use crate::lifecycle;
use crate::vmlist::{self, Kind};
use crate::vms;

pub fn clean(cfg: &Config, dry_run: bool, o: lifecycle::Opts) -> ExitCode {
    if !crate::dev::on_terminal() {
        eprintln!(
            "vk: clean asks what to remove and needs a terminal; without one, use `vk delete`, \
             `vk reset`, `vk gc` or `vk clean --stale --yes`"
        );
        return crate::exit_code(2);
    }
    let state_dir = match crate::run::located_cache_root(cfg) {
        Ok(d) => d,
        Err(e) => return crate::fail(&e, 2),
    };
    eprintln!("virtkit: measuring what the VMs and the caches hold");
    let mut items = match items() {
        Ok(items) => items,
        Err(e) => return crate::fail(&e, 2),
    };
    clean::order(&mut items);
    let caches = gc_pass(cfg, &state_dir, true)
        .map(|sum| Caches {
            parts: sum.categories(),
            images: (sum.dev_images().iter())
                .chain(sum.run_images())
                .map(|(dir, bytes)| (vms::canonical(dir), *bytes))
                .collect(),
        })
        .unwrap_or_default();
    let home = std::env::var_os("HOME").map(|h| vms::canonical(Path::new(&h)));
    print!("{}", clean::render(&items, &caches, home.as_deref()));
    if !items.iter().any(|i| i.at_rest) && caches.total() == 0 {
        println!("nothing to clean");
        return ExitCode::SUCCESS;
    }
    eprint!("{}", clean::hint(&items, &caches));
    let plan = match select(&items, &caches) {
        Ok(Some(plan)) => plan,
        Ok(None) => {
            eprintln!("vk: nothing was removed");
            return ExitCode::SUCCESS;
        }
        Err(e) => return crate::fail(&e, 1),
    };
    eprint!("{}", clean::summary(&plan, &items, &caches));
    if dry_run {
        eprintln!("vk: dry run: nothing was removed");
        return ExitCode::SUCCESS;
    }
    match crate::dev::ask_on_terminal("go ahead?") {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("vk: nothing was removed");
            return crate::exit_code(1);
        }
        Err(e) => return crate::fail(&e, 1),
    }
    let watched = watched_dirs(cfg, &state_dir);
    let before = free_space(&watched);
    let ok = carry_out(&plan, &items, cfg, &state_dir, o);
    let freed = (free_space(&watched).iter().zip(&before))
        .filter_map(|(after, before)| Some(after.as_ref()?.saturating_sub(*before.as_ref()?)))
        .fold(0u64, u64::saturating_add);
    println!(
        "virtkit: clean freed {}",
        vk_accounting::usage::fmt_compact(freed)
    );
    match ok {
        true => ExitCode::SUCCESS,
        false => crate::exit_code(1),
    }
}

/// The host's VMs as `vk list` finds them, measured, as the table's items: those whose state
/// `vk delete` removes whole. A VM in a directory `vk` did not make would only lose its name.
/// Each keeps its state dir's identity, so a VM made at the same path before the answer
/// comes is not taken for it.
fn items() -> Result<Vec<Item>> {
    let rows = vms::list_rows(vms::ListOpts {
        sizes: true,
        ..Default::default()
    })?;
    let now = std::time::SystemTime::now();
    let items =
        rows.into_iter()
            .filter(|r| r.parent.is_none() && lifecycle::deletes_dir(&r.state_dir, r.kind))
            .filter_map(|r| {
                let dir = vms::canonical(&r.state_dir);
                // Gone since it was listed: nothing of it to remove.
                let m = std::fs::symlink_metadata(&dir).ok()?;
                // A run below it holds it: nothing of it goes, so it gets no number.
                let in_use = (r.status == vmlist::STOPPED || r.status == vmlist::NEVER_BOOTED)
                    && in_use_below(&dir);
                let stopped = r.status == vmlist::STOPPED && !in_use;
                let images = (r.kind == Kind::Dev && stopped)
                    .then(|| crate::dev::prune::breakdown(&r.state_dir).images)
                    .filter(|bytes| *bytes > 0);
                // A run of a `vk` older than the activity stamp left only its last boot.
                let idle_secs = crate::run::last_active(&r.state_dir)
                    .and_then(|t| now.duration_since(t).ok())
                    .map(|d| d.as_secs())
                    .or(r.last_boot_secs);
                let workspace_gone = r.project.as_deref().is_some_and(|w| {
                    crate::dev::list::gone(w) && w.parent().is_some_and(Path::exists)
                });
                Some(Item {
                    name: r.name,
                    at_rest: !in_use && (stopped || r.status == vmlist::NEVER_BOOTED),
                    status: match in_use {
                        true => IN_USE_BELOW.into(),
                        false => r.status,
                    },
                    dir,
                    id: (m.dev(), m.ino()),
                    disk_bytes: r.disk_bytes,
                    images,
                    idle_secs,
                    workspace: r.project,
                    workspace_gone,
                })
            })
            .collect();
    Ok(items)
}

/// The status of a VM at rest whose state dir a run below it holds.
const IN_USE_BELOW: &str = "in use below";

/// Whether a run on the state dir `dir` or below it holds it, which its deletion and reset
/// refuse. Makes nothing.
fn in_use_below(dir: &Path) -> bool {
    vk_fs::open_dir(dir).is_ok_and(|d| crate::run::in_use_below(dir, std::os::fd::AsFd::as_fd(&d)))
}

/// Read answers until one asks for the review (`Some`) or to quit (`None`). A bad answer
/// prints why and the prompt repeats.
fn select(items: &[Item], caches: &Caches) -> Result<Option<Plan>> {
    let mut plan = Plan::default();
    let stdin = std::io::stdin();
    loop {
        eprint!("select> ");
        let mut line = String::new();
        if stdin
            .lock()
            .read_line(&mut line)
            .context("reading the answer")?
            == 0
        {
            eprintln!();
            return Ok(None);
        }
        match clean::parse(&line, items, caches, &plan) {
            Ok(Answer::Selected(more)) => {
                plan = more;
                eprint!("{}", clean::selected(&plan));
            }
            Ok(Answer::Review) => return Ok(Some(plan)),
            Ok(Answer::Quit) => return Ok(None),
            Err(e) => eprintln!("vk: {e:#}"),
        }
    }
}

/// Delete, then reset, then collect the caches, each through its own command's code and
/// checks; whether all of it went through.
fn carry_out(
    plan: &Plan,
    items: &[Item],
    cfg: &Config,
    state_dir: &Path,
    o: lifecycle::Opts,
) -> bool {
    let mut ok = true;
    let picked = |set: &std::collections::BTreeSet<usize>| -> Vec<&Item> {
        set.iter().filter_map(|&i| items.get(i)).collect()
    };
    let deleted = picked(&plan.delete);
    if !deleted.is_empty() {
        let refs: Vec<OsString> = deleted.iter().map(|i| OsString::from(&i.name)).collect();
        let dirs: Vec<lifecycle::Picked> = (deleted.iter())
            .map(|i| lifecycle::Picked {
                dir: i.dir.clone(),
                id: Some(i.id),
            })
            .collect();
        // One at a time: a VM refused, say for a run below it, leaves the others to go.
        ok &= lifecycle::delete_each(&refs, &dirs, o);
    }
    for item in picked(&plan.reset) {
        let options = crate::dev::prune::Options::images_confirmed();
        // By its state dir, so a name taken by another VM since cannot redirect it, and only
        // while that is the dir it was picked by.
        match lifecycle::reset(item.dir.as_os_str(), Some(item.id), &options) {
            Ok(report) => print!("{report}"),
            Err(e) => {
                eprintln!("vk: {}: {e:#}", item.name);
                ok = false;
            }
        }
    }
    if plan.caches {
        match gc_pass(cfg, state_dir, false) {
            Some(sum) => print!("{}", sum.render()),
            None => ok = false,
        }
    }
    ok
}

/// A manual `vk gc --all-unused` pass, or with `dry_run` what it would reclaim; `None` when a
/// background pass holds the lock past the wait a manual one gives it.
fn gc_pass(cfg: &Config, state_dir: &Path, dry_run: bool) -> Option<crate::gc::Summary> {
    let pass = crate::autogc::lock(state_dir, crate::autogc::MANUAL_WAIT);
    if let crate::autogc::Pass::Busy = pass {
        eprintln!(
            "virtkit: gc: a background pass is running (log {}); the caches are left to it",
            crate::autogc::log_path(state_dir).display()
        );
        return None;
    }
    let req = crate::gc::Request {
        dry_run,
        all_unused: true,
        auto: false,
        image_idle: crate::image::EVICT_GRACE,
        checkout_idle: crate::image::EVICT_GRACE,
    };
    let sum = crate::gc::run(cfg, state_dir, &req);
    if !dry_run {
        crate::autogc::finished(state_dir, sum.complete, sum.still_short);
    }
    drop(pass);
    Some(sum)
}

/// One directory on each filesystem a clean frees space on: the dev and run state bases, the
/// image caches and the checkouts.
fn watched_dirs(cfg: &Config, state_dir: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [
        crate::dev::plan::dev_state_base().ok(),
        crate::names::run_base().ok(),
        Some(state_dir.to_path_buf()),
        Some(cfg.checkout_root()),
    ]
    .into_iter()
    .flatten()
    .filter(|d| d.exists())
    .collect();
    let mut seen = Vec::new();
    dirs.retain(|d| match vk_accounting::usage::fs_id(d) {
        Some(id) if seen.contains(&id) => false,
        Some(id) => {
            seen.push(id);
            true
        }
        None => false,
    });
    dirs
}

/// The space available on each of `dirs`' filesystems; `None` where it cannot be read.
fn free_space(dirs: &[PathBuf]) -> Vec<Option<u64>> {
    dirs.iter()
        .map(|d| vk_accounting::usage::fs_space(d).ok().map(|s| s.avail))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A state dir a run below it holds reads as in use; a free one does not.
    #[test]
    fn a_state_dir_held_below_reads_as_in_use() {
        let homes = crate::testutil::Homes::new("clean-in-use");
        let dir = homes.dir().join("env");
        std::fs::create_dir_all(dir.join("inner")).unwrap();
        std::fs::write(dir.join(crate::run::HOLD_LOCK), b"").unwrap();
        assert!(!in_use_below(&dir));
        let below = crate::run::lock_state_dir(&dir.join("inner")).unwrap();
        assert!(in_use_below(&dir));
        drop(below);
        assert!(!in_use_below(&dir));
    }
}
