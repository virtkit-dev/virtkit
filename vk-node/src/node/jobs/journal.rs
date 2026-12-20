//! A placed job's directory, `<state_dir>/node/jobs/<hub job id>/` (`0700`). The session
//! (`vk node run`) writes the hub's requests; the driver (`vk node job`) writes the outcomes.
//! Both processes run as this user, so journal reads cross no trust boundary.
//!
//! - `start.json` (`0600`): the [`JobStart`], secrets and all, written before the job is
//!   accepted, so a start redelivered after a reconnect is recognized;
//! - `meta.json`: the GitLab job ID and the slots the session gave the job;
//! - `driver.pid`: the driver's pid, written by the session and by the driver itself;
//! - `output`: the trace, as the hub receives it;
//! - `stage`: the stage the driver is in;
//! - `cancel`: `graceful` or `immediate`, written by the session;
//! - `result.json`: how the job ended, written last by the driver;
//! - `egress/`: what the job's executor commands record of its egress for the hub, kept past
//!   the executor's job dir (see [`crate::egress_report`]);
//! - `egress.json`: the report of that record last taken while the job runs, for the session to
//!   send the hub, written by the driver whenever it changes;
//! - `scripts/`, `scratch/`: the driver's own.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use vk_hub_proto::dispatch::{CancelMode, JobStart};
use vk_hub_proto::egress::EgressReport;
use vk_hub_proto::job::JobResult;

pub const START: &str = "start.json";
pub const META: &str = "meta.json";
pub const PID: &str = "driver.pid";
pub const OUTPUT: &str = "output";
pub const STAGE: &str = "stage";
/// What the stage does, when prepare says ([`crate::activity`]): JSON.
pub const ACTIVITY: &str = "activity.json";
/// The size of the job's VM, once prepare sized it: JSON.
pub const GUEST: &str = "guest.json";
pub const CANCEL: &str = "cancel";
pub const RESULT: &str = "result.json";
pub const DRIVER_LOG: &str = "driver.log";
pub const EGRESS: &str = "egress";
/// The running job's egress report, as last taken: JSON.
pub const LIVE_EGRESS: &str = "egress.json";

/// What the session decided for a job when it took it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub gitlab_id: u64,
    /// `CI_CONCURRENT_ID`.
    pub slot: u32,
    /// `CI_CONCURRENT_PROJECT_ID`.
    pub project_slot: u32,
    pub project_id: u64,
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value).context("encoding the job journal")?;
    vk_fs::write_atomic(path, &bytes, 0o600).with_context(|| format!("writing {}", path.display()))
}

pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))
}

pub fn read_start(dir: &Path) -> Result<JobStart> {
    read_json(&dir.join(START))
}

/// Drop the registry access from the start journaled in `dir`, once the job is over: its
/// token is a secret no later reader of the journal needs.
pub fn forget_registry(dir: &Path) -> Result<()> {
    let mut start = read_start(dir)?;
    if start.registry.take().is_some() {
        write_json(&dir.join(START), &start)?;
    }
    Ok(())
}

pub fn read_meta(dir: &Path) -> Result<Meta> {
    read_json(&dir.join(META))
}

/// The result, once the driver has written it.
pub fn read_result(dir: &Path) -> Option<JobResult> {
    read_json(&dir.join(RESULT)).ok()
}

pub fn read_stage(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join(STAGE))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// What the job's stage does, as its prepare last said; `None` when it said nothing, or
/// nothing this node can read.
pub fn read_activity(dir: &Path) -> Option<vk_hub_proto::dispatch::Activity> {
    read_small(&dir.join(ACTIVITY))
}

/// The size of the job's VM, once its prepare has sized it.
pub fn read_guest(dir: &Path) -> Option<vk_hub_proto::dispatch::GuestSize> {
    read_small(&dir.join(GUEST))
}

/// The JSON at `path`, which the job's driver, or its prepare, writes; `None` when absent,
/// unreadable, or larger than any it writes.
fn read_small<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(4097)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

pub fn read_cancel(dir: &Path) -> Option<CancelMode> {
    match std::fs::read_to_string(dir.join(CANCEL)).ok()?.trim() {
        "immediate" => Some(CancelMode::Immediate),
        "graceful" => Some(CancelMode::Graceful),
        _ => None,
    }
}

/// Ask for a cancel; a graceful one never downgrades an immediate one.
pub fn write_cancel(dir: &Path, mode: CancelMode) -> Result<()> {
    if read_cancel(dir) == Some(CancelMode::Immediate) {
        return Ok(());
    }
    let word = match mode {
        CancelMode::Graceful => "graceful",
        CancelMode::Immediate | CancelMode::Other => "immediate",
    };
    vk_fs::write_atomic(&dir.join(CANCEL), word.as_bytes(), 0o600)
}

/// A file's inode, change time in seconds and nanoseconds, and length.
pub type Stamp = (u64, i64, i64, u64);

/// What tells one write of the running job's egress report from another: its file's inode,
/// change time and length. `None` while there is none.
pub fn egress_stamp(dir: &Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(dir.join(LIVE_EGRESS)).ok()?;
    Some((m.ino(), m.ctime(), m.ctime_nsec(), m.len()))
}

/// The running job's egress report, as the driver last wrote it; `None` when there is none,
/// or none this node can read within the bound of a report.
pub fn read_egress(dir: &Path) -> Option<EgressReport> {
    use std::io::Read;
    let max = vk_hub_proto::egress::MAX_EGRESS_REPORT as u64;
    let mut bytes = Vec::new();
    std::fs::File::open(dir.join(LIVE_EGRESS))
        .ok()?
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// The output's length so far.
pub fn output_len(dir: &Path) -> u64 {
    std::fs::metadata(dir.join(OUTPUT)).map_or(0, |m| m.len())
}

/// The driver's pid, while that pid is still the driver of `dir`: its command line names
/// the dir, canonical as the session spells it to the driver, which a recycled pid's does not.
pub fn live_driver(dir: &Path) -> Option<i32> {
    let dir = dir.canonicalize().ok()?;
    let pid: i32 = std::fs::read_to_string(dir.join(PID))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let want = dir.as_os_str().as_encoded_bytes();
    cmdline
        .split(|&b| b == 0)
        .any(|arg| arg == want)
        .then_some(pid)
}

/// GitLab IDs of accepted jobs without results in `jobs_dir` (`<state_dir>/node/jobs`),
/// including jobs still running or awaiting cleanup.
pub fn unfinished(jobs_dir: &Path) -> Result<Vec<u64>> {
    let entries = match std::fs::read_dir(jobs_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", jobs_dir.display())),
    };
    let mut ids = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("reading {}", jobs_dir.display()))?;
        // As `Jobs::open_with` reads it: anything not named by a hub job ID is not a job.
        if !entry
            .file_name()
            .to_str()
            .is_some_and(vk_hub_proto::valid_id)
        {
            continue;
        }
        let dir = entry.path();
        // No meta: taken down before it was accepted, and removed at the next start.
        if let Ok(meta) = read_meta(&dir)
            && !dir.join(RESULT).exists()
        {
            ids.push(meta.gitlab_id);
        }
    }
    Ok(ids)
}

pub fn scripts_dir(dir: &Path) -> PathBuf {
    dir.join("scripts")
}

pub fn scratch_dir(dir: &Path) -> PathBuf {
    dir.join("scratch")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cancel_never_downgrades() {
        let dir = std::env::temp_dir().join(format!("vk-journal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_cancel(&dir), None);
        write_cancel(&dir, CancelMode::Graceful).unwrap();
        assert_eq!(read_cancel(&dir), Some(CancelMode::Graceful));
        write_cancel(&dir, CancelMode::Immediate).unwrap();
        write_cancel(&dir, CancelMode::Graceful).unwrap();
        assert_eq!(read_cancel(&dir), Some(CancelMode::Immediate));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A finished job's journal keeps its start, but not the registry token in it.
    #[test]
    fn a_finished_jobs_start_forgets_its_registry_token() {
        use vk_hub_proto::dispatch::JobRegistry;
        let dir = std::env::temp_dir().join(format!("vk-journal-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let start = JobStart {
            job: "j".into(),
            reservation: None,
            envelope: Default::default(),
            spec: vk_hub_proto::job::JobSpec::GitlabCi(Default::default()),
            registry: Some(JobRegistry {
                registry_id: "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708".into(),
                token: "vkt_x.y".into(),
                expires_at: 99,
                grants: Vec::new(),
                cache_repo: None,
                pipeline_prefix: None,
                areas: vec![],
                build_prefix: None,
                media: None,
                dirs: Vec::new(),
                space: None,
                artifacts: None,
            }),
            egress: None,
        };
        write_json(&dir.join(START), &start).unwrap();
        forget_registry(&dir).unwrap();
        let kept = read_start(&dir).unwrap();
        assert_eq!(kept.registry, None);
        assert_eq!(kept.job, "j");
        assert!(
            !std::fs::read_to_string(dir.join(START))
                .unwrap()
                .contains("vkt_")
        );
        forget_registry(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_driver_is_found_whatever_the_dirs_spelling() {
        let base = std::env::temp_dir().join(format!("vk-journal-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("jobs").join("j");
        std::fs::create_dir_all(&dir).unwrap();
        let canonical = dir.canonicalize().unwrap();
        // A process whose command line names the canonical dir, as the driver's does.
        let mut child = crate::testchild::Kept::spawn(
            std::process::Command::new("sh")
                .args(["-c", "sleep 30; :", "driver"])
                .arg(&canonical),
        );
        std::fs::write(dir.join(PID), child.id().to_string()).unwrap();
        let other_spelling = base.join("jobs/../jobs/./j");
        // Its command line can read empty right after the spawn.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while live_driver(&other_spelling).is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            live_driver(&other_spelling),
            Some(child.id() as i32),
            "found through {}",
            other_spelling.display()
        );
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(live_driver(&dir), None, "gone once it exits");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The node reads prepare's activity with the stage. Nested reports restore the outer
    /// activity when they end; the last report removes the file.
    #[test]
    fn an_activity_reaches_the_node_and_goes() {
        use vk_hub_proto::dispatch::Activity;
        let dir = std::env::temp_dir().join(format!("vk-activity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sink = crate::activity::Sink::new(Some(dir.join(ACTIVITY)));
        let building = Activity::Building {
            image: "docker/wab/Dockerfile#builder".into(),
        };
        let pulling = Activity::Pulling {
            image: "cache".into(),
        };
        let outer = sink.say(building.clone());
        assert_eq!(read_activity(&dir), Some(building.clone()));
        let inner = sink.say(pulling.clone());
        assert_eq!(read_activity(&dir), Some(pulling.clone()));
        drop(inner);
        assert_eq!(read_activity(&dir), Some(building));
        outer.change(pulling.clone());
        assert_eq!(read_activity(&dir), Some(pulling));
        drop(outer);
        assert_eq!(read_activity(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
