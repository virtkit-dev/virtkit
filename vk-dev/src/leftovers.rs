//! `vk gc` collects unfinished builds and tasks in unlocked dev and run state directories.
//! A build or task normally cleans up on success, failure or a handled termination signal.
//! SIGKILL, an OOM kill or a power cut can leave files behind. Cached steps survive cleanup.
//!
//! Boots and runs hold the state lock. Within an unlocked directory, abandoned build
//! scratch (`.build-*`) can be removed as soon as its own lock is free. Staged exports
//! (`*.tmp`), dead parents' boot notes (`.transition.<pid>`) and marked throwaway task
//! directories get a [`GRACE`] period. This gives a new task time to lock its directory.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// Minimum age by modification time for files and throwaway task directories.
const GRACE: Duration = Duration::from_secs(600);

/// What a pass removed, or would.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Collected {
    /// State directories affected, including throwaway directories removed whole.
    pub dirs: u64,
    /// Reclaimable bytes in those directories.
    pub bytes: u64,
}

/// Remove the leftovers in every state dir under the dev and run state bases; with
/// `dry_run`, count them and leave them.
pub(crate) fn collect(dry_run: bool) -> Collected {
    let mut out = Collected::default();
    let bases = [crate::devstate::dev_state_base(), crate::names::run_base()];
    for base in bases.into_iter().flatten() {
        let Ok(entries) = std::fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            // A state dir of vk's own, never a link leading elsewhere.
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                collect_in(&entry.path(), dry_run, SystemTime::now(), &mut out);
            }
        }
    }
    out
}

/// [`collect`] on the one state dir `dir`, judging what has settled against `now`.
fn collect_in(dir: &Path, dry_run: bool, now: SystemTime, out: &mut Collected) {
    let Some(_lock) = crate::devlist::try_lock_state_dir(dir) else {
        return; // a boot or a run holds it
    };
    let settled = |p: &Path| {
        std::fs::symlink_metadata(p)
            .and_then(|m| m.modified())
            .is_ok_and(|t| now.duration_since(t).is_ok_and(|age| age >= GRACE))
    };
    if dir.join(crate::dev::task::THROWAWAY_MARKER).is_file() {
        if settled(dir) {
            // A run below it holds it: kept, and not counted.
            if dry_run
                && vk_fs::open_dir(dir)
                    .is_ok_and(|d| crate::run::in_use_below(dir, std::os::fd::AsFd::as_fd(&d)))
            {
                return;
            }
            let bytes = crate::usage::removable_bytes_at(dir);
            if dry_run {
                out.dirs += 1;
                out.bytes = out.bytes.saturating_add(bytes);
                return;
            }
            // Hold the index lock from removal through name release, as in `vk delete`.
            // If locking fails, skip name release so a new run keeps any name it claims.
            let held = crate::names::Index::open().and_then(|idx| {
                let names = idx.lock()?;
                Ok((idx, names))
            });
            // A run below it holds its hold lock: it stays, with that run, while one does.
            let removed = crate::run::remove_state_dir(dir, None);
            if let Err(e) = &removed
                && e.downcast_ref::<crate::run::InUseBelow>().is_some()
            {
                eprintln!("vk: keeping {}: {e:#}", dir.display());
            }
            if removed.is_ok_and(|r| r.skipped.is_empty()) {
                if let Err(e) = held.and_then(|(idx, _names)| idx.release_locked(dir)) {
                    eprintln!(
                        "vk: warning: forgetting the name of {}: {e:#}",
                        dir.display()
                    );
                }
                out.dirs += 1;
                out.bytes = out.bytes.saturating_add(bytes);
            }
        }
        return;
    }
    let mut bytes = 0u64;
    let mut found = false;
    // A compose service's images are built into its own directory, a level down.
    let services = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| e.file_name().as_bytes().starts_with(b"svc-"))
        .map(|e| e.path());
    let scopes: Vec<_> = std::iter::once(dir.to_path_buf()).chain(services).collect();
    for scope in &scopes {
        let Ok(entries) = std::fs::read_dir(scope) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let bytes_of = name.as_bytes();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let gone =
                if kind.is_dir() && bytes_of.starts_with(crate::build::SCRATCH_PREFIX.as_bytes()) {
                    crate::build::remove_if_abandoned(&path, dry_run).is_some_and(|size| {
                        bytes = bytes.saturating_add(size);
                        true
                    })
                } else if kind.is_file()
                    && (bytes_of.ends_with(b".tmp") || dead_note(scope == dir, &name))
                {
                    settled(&path) && {
                        let size = crate::usage::removable_bytes_at(&path);
                        let ok = dry_run || std::fs::remove_file(&path).is_ok();
                        bytes = bytes.saturating_add(if ok { size } else { 0 });
                        ok
                    }
                } else {
                    false
                };
            found |= gone;
        }
    }
    if found {
        out.dirs += 1;
        out.bytes = out.bytes.saturating_add(bytes);
    }
}

/// Whether `name`, directly in a state dir (`top`), is a boot's note to a parent process that
/// is gone (`.transition.<pid>`): only that parent, while it lives, reads it.
fn dead_note(top: bool, name: &OsStr) -> bool {
    let Some(pid) = top
        .then(|| name.as_bytes().strip_prefix(b".transition."))
        .flatten()
        .and_then(|p| std::str::from_utf8(p).ok()?.parse::<libc::pid_t>().ok())
        .filter(|&p| p > 0)
    else {
        return false;
    };
    // SAFETY: kill(2) with signal 0 only checks that the process exists.
    let alive = unsafe { libc::kill(pid, 0) } == 0
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    !alive
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch state dir, removed when the guard drops.
    fn scratch(tag: &str) -> crate::testtmp::Scratch {
        crate::testtmp::Scratch::dir(format!("leftovers-{tag}"))
    }

    /// A pid no process has: past the kernel's maximum.
    const DEAD_PID: i32 = 4_194_305;

    #[test]
    fn a_state_dir_loses_only_what_an_unfinished_build_left() {
        let tmp = scratch("state");
        let dir = tmp.to_path_buf();
        for keep in ["root.qcow2", "root.qcow2.json", "dev.json", "id_ed25519"] {
            std::fs::write(dir.join(keep), b"x").unwrap();
        }
        std::fs::create_dir_all(dir.join("roots/home")).unwrap();
        std::fs::create_dir_all(dir.join(".build-1-0-x")).unwrap();
        std::fs::write(dir.join(".build-1-0-x/stage.qcow2"), vec![1u8; 8192]).unwrap();
        std::fs::write(dir.join("root.qcow2.tmp"), vec![1u8; 8192]).unwrap();
        std::fs::write(dir.join(format!(".transition.{DEAD_PID}")), b"booted 1").unwrap();
        let own = format!(".transition.{}", std::process::id());
        std::fs::write(dir.join(&own), b"booted 1").unwrap();
        std::fs::create_dir_all(dir.join("svc-db/.build-2-0-y")).unwrap();

        // Fresh, the files are left: a build may be about to rename or read them.
        let mut got = Collected::default();
        collect_in(&dir, false, SystemTime::now(), &mut got);
        assert!(
            !dir.join(".build-1-0-x").exists(),
            "an abandoned scratch goes at once"
        );
        assert!(!dir.join("svc-db/.build-2-0-y").exists(), "a service's too");
        assert!(
            dir.join("root.qcow2.tmp").exists(),
            "a fresh export is left"
        );
        assert_eq!(got.dirs, 1);

        let later = SystemTime::now() + GRACE + Duration::from_secs(1);
        let mut dry = Collected::default();
        collect_in(&dir, true, later, &mut dry);
        assert_eq!(dry.dirs, 1);
        assert!(
            dir.join("root.qcow2.tmp").exists(),
            "a dry run removes nothing"
        );

        let mut got = Collected::default();
        collect_in(&dir, false, later, &mut got);
        assert_eq!(got, dry, "a dry run counts what a pass removes");
        let mut left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        let mut want = vec![
            own,
            "dev.json".to_string(),
            "id_ed25519".into(),
            "root.qcow2".into(),
            "root.qcow2.json".into(),
            "roots".into(),
            "svc-db".into(),
        ];
        want.sort();
        assert_eq!(left, want, "a live parent's note and everything else stay");
    }

    /// An unfinished build's scratch with a VM run below it is left and not counted.
    #[test]
    fn a_build_scratch_holding_a_run_below_it_stays() {
        if crate::testutil::rerun_alone(
            "leftovers::tests::a_build_scratch_holding_a_run_below_it_stays",
        ) {
            return;
        }
        let tmp = scratch("build-held");
        let dir = tmp.to_path_buf();
        let build = dir.join(".build-1-0-x");
        std::fs::create_dir_all(build.join("inner")).unwrap();
        std::fs::write(build.join(crate::run::HOLD_LOCK), b"").unwrap();
        let below = crate::run::lock_state_dir(&build.join("inner")).unwrap();
        let mut got = Collected::default();
        collect_in(&dir, true, SystemTime::now(), &mut got);
        assert_eq!(got, Collected::default());
        collect_in(&dir, false, SystemTime::now(), &mut got);
        assert_eq!(got, Collected::default());
        assert!(build.join("inner").exists());
        drop(below);
        collect_in(&dir, false, SystemTime::now(), &mut got);
        assert!(!build.exists());
        assert_eq!(got.dirs, 1);
    }

    #[test]
    fn a_settled_throwaway_dir_goes_whole_and_a_held_one_stays() {
        let tmp = scratch("throwaway");
        let dir = tmp.to_path_buf();
        std::fs::write(dir.join(crate::dev::task::THROWAWAY_MARKER), b"").unwrap();
        std::fs::write(dir.join("root.qcow2"), b"x").unwrap();

        let mut got = Collected::default();
        collect_in(&dir, false, SystemTime::now(), &mut got);
        assert!(dir.exists(), "one made moments ago may be about to boot");

        let later = SystemTime::now() + GRACE + Duration::from_secs(1);
        let held = crate::devlist::try_lock_state_dir(&dir).unwrap();
        collect_in(&dir, false, later, &mut got);
        assert!(dir.exists(), "a dir a run holds is left");
        assert_eq!(got, Collected::default());
        drop(held);

        // A run below it holds its hold lock shared.
        std::fs::create_dir_all(dir.join("cache/vm")).unwrap();
        let below = (std::fs::File::options()
            .write(true)
            .create(true)
            .truncate(false))
        .open(dir.join(crate::run::HOLD_LOCK))
        .unwrap();
        below.try_lock_shared().unwrap();
        collect_in(&dir, true, later, &mut got);
        assert_eq!(got, Collected::default(), "nor counted in a dry run");
        collect_in(&dir, false, later, &mut got);
        assert!(
            dir.join("cache/vm").exists(),
            "a dir holding a run below it is left"
        );
        assert_eq!(got, Collected::default());
        // Unlock before closing. A sibling test's child can hold the lock
        // via the inherited descriptor between fork and exec.
        below.unlock().unwrap();
        drop(below);

        collect_in(&dir, false, later, &mut got);
        assert!(!dir.exists());
        assert_eq!(got.dirs, 1);
    }
}
