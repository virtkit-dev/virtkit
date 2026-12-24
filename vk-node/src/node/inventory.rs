//! What `vk node` reports: the inventory — hardware, storage, versions, runner — and the
//! heartbeat's readings, with the workloads read alongside them. Everything comes from what
//! the rest of `vk` already measures: the admission ledger, the scheduler's
//! desired-concurrency file, the memory budget, the NUMA topology and `vk check` — except the
//! load average, read from `/proc/loadavg`, and the usage counters and device-backed NICs
//! ([`vk_peer::host`]).

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use sha2::{Digest, Sha256};
use vk_hub_proto::egress::{EgressCaps, HubPhase, NodeEgressCaps};
use vk_hub_proto::{
    Admission, Check, Filesystem, FsUsage, Hardware, Heartbeat, Inventory, MemMeasured, MemoryNode,
    Runner, StorageRole, Versions,
};

use crate::check::Feature;
use crate::config::Config;
use crate::workloads::{Ledger, Listed, Lister};

/// The `vk check` features a node must pass to enroll, and reports in its inventory: the
/// ones every VM this host boots depends on.
pub const GATE: [Feature; 3] = [Feature::Kvm, Feature::Vmm, Feature::Kernel];

/// `statfs`' `f_type` for tmpfs.
const TMPFS_MAGIC: u64 = 0x0102_1994;

/// The most of a gitlab-runner config read: a real one is a few kilobytes.
pub(super) const MAX_RUNNER_CONFIG: u64 = 1 << 20;

/// Whether the node said its egress caps are too large to report.
static CAPS_TOO_LARGE_SAID: AtomicBool = AtomicBool::new(false);

/// The most runner names reported, and the longest one kept.
const MAX_RUNNERS: usize = 64;
const MAX_RUNNER_NAME: usize = 256;

/// The `vk check` gate's results.
pub fn checks(cfg: &Config) -> Vec<Check> {
    GATE.iter()
        .map(|&f| {
            let result = crate::check::probe(cfg, f);
            Check {
                name: f.name().to_string(),
                ok: result.is_ok(),
                detail: result.err().unwrap_or_default(),
            }
        })
        .collect()
}

pub fn inventory(cfg: &Config) -> Inventory {
    Inventory {
        hostname: hostname(),
        hardware: Hardware {
            cpus: online_cpus(),
            cpu_model: cpu_model(Path::new("/proc/cpuinfo")),
            mem_total_mib: crate::schedule::host_total_mib(),
            memory_nodes: crate::numa::Topology::detect()
                .map(|t| {
                    t.nodes
                        .iter()
                        .map(|n| MemoryNode {
                            id: n.id,
                            cpus: u32::try_from(n.cpus.len()).unwrap_or(u32::MAX),
                            mem_total_mib: n.mem_total_mib,
                        })
                        .collect()
                })
                .unwrap_or_default(),
            checks: checks(cfg),
        },
        storage: storage_roots(cfg)
            .into_iter()
            .filter_map(|(role, path, speed)| filesystem(role, &path, speed))
            .collect(),
        versions: Versions {
            vk: env!("CARGO_PKG_VERSION").to_string(),
            guest_kernel: guest_kernel().clone(),
            config_hash: config_hash(cfg),
            vk_sha256: super::update::known_sha256(),
            tools: super::tools::installed(cfg),
        },
        runner: runner_config(cfg),
        registry: registry_url(cfg),
        user: crate::hostpolicy::self_passwd().ok().map(|(name, _)| name),
        // This node uses a job's registry token wherever the hub sends one: its caches and,
        // under `guest_credential = "job"`, its guest's proxy.
        job_tokens: true,
        // Its guest registry proxy maps `job/<alias>` to the job's areas.
        registry_areas: true,
        job_build_cache: super::caches_jobs_by_scope(cfg),
        job_media: job_media(cfg),
        dir_grants: super::jobs::vars::lends_guest_job_token(cfg),
        // The guest proxy forwards artifact requests for jobs with a pipeline space.
        artifact_space: super::jobs::vars::lends_guest_job_token(cfg),
        // Those requests go to the registry the job's start names, when it is not the node's.
        artifact_registry: super::jobs::vars::lends_guest_job_token(cfg),
        // The embedded agent creates delegations and takes `delegated:` paths.
        artifact_delegations: super::jobs::vars::lends_guest_job_token(cfg),
        // It seals, publishes, and issues and presents handoff tickets.
        artifact_handoffs: super::jobs::vars::lends_guest_job_token(cfg),
        // Each placed job's result carries its egress report.
        egress_reports: true,
        // A placed job's start may carry the hub's egress layer, which its switches enforce in
        // both phases, with its dry-run rules — a tap's job has no switch to enforce it.
        egress_rules: matches!(cfg.net.mode.as_str(), "switch" | "none"),
        // Its gitlab-runner's jobs take the hub's Fallback at prepare and enforce it as a placed
        // job's layer, with the same switch.
        egress_fallback: matches!(cfg.net.mode.as_str(), "switch" | "none"),
        egress_caps: Some(match egress_caps(cfg) {
            // Said once: the inventory is read again on every recheck, from the same config.
            NodeEgressCaps::TooLarge => {
                if !CAPS_TOO_LARGE_SAID.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "vk node: [egress] or [egress.build] lists more than the inventory \
                         reports: the hub is told the caps are too large to show"
                    );
                }
                NodeEgressCaps::TooLarge
            }
            caps => caps,
        }),
        // Its config takes the hub's settings under its own file, and its report says how.
        hub_settings: true,
        nics: vk_peer::host::nics(),
    }
}

/// The node's own egress caps, as its jobs are held to them: the run phase's by `[egress]` under
/// the per-job switch, to nothing without a network, and not at all over a tap; the build
/// phase's by `[egress.build]` whatever the network. Normalized and fingerprinted, or
/// [`NodeEgressCaps::TooLarge`] past the inventory's bounds.
pub fn egress_caps(cfg: &Config) -> NodeEgressCaps {
    let phase = |ips: Option<&Vec<String>>, names: Option<&Vec<String>>| match (ips, names) {
        (None, None) => HubPhase::Unrestricted,
        (ips, names) => HubPhase::Allow {
            names: names.cloned().unwrap_or_default(),
            ips: ips.cloned().unwrap_or_default(),
        },
    };
    let e = &cfg.egress;
    let (run, run_dry_run) = match cfg.net.mode.as_str() {
        "switch" => (phase(e.allow_ip.as_ref(), e.allow_name.as_ref()), e.dry_run),
        "none" => (
            HubPhase::Allow {
                names: Vec::new(),
                ips: Vec::new(),
            },
            false,
        ),
        _ => (HubPhase::Unrestricted, false),
    };
    let build = phase(e.build.allow_ip.as_ref(), e.build.allow_name.as_ref());
    match EgressCaps::normalized(run, run_dry_run, build) {
        Some(mut caps) => {
            caps.fingerprint = vk_hub_proto::to_hex(&Sha256::digest(caps.canonical()));
            NodeEgressCaps::Listed(caps)
        }
        None => NodeEgressCaps::TooLarge,
    }
}

/// The base URL of the node's `[registry]`, `<scheme>://<host>[:<port>]`; `None` for a local
/// store or none.
pub fn registry_url(cfg: &Config) -> Option<String> {
    Some(cfg.registry.as_ref()?.base_url()?.0)
}

/// Warn about `[node] labels`, ignored since 0.112.
pub fn legacy_labels_warning(cfg: &Config) -> Option<String> {
    cfg.node.labels.as_ref().map(|labels| {
        format!(
            "[node] labels ({}) is ignored since 0.112: the hub selects nodes with pools; drop \
             it from the config",
            vk_hub_proto::display_safe(&labels.join(", "))
        )
    })
}

/// What the heartbeat keeps from one reading to the next.
#[derive(Default)]
pub struct Readings {
    /// The admission as last read, standing in while an admission holds the ledger.
    admission: Option<Admission>,
    /// When `admission` was read.
    admission_read: Option<Instant>,
    /// The VM registry the workloads are read from; `None` for the user's own.
    registry: Option<PathBuf>,
    /// The workloads' lister, for its measuring cadence and last figures; made on the first
    /// heartbeat.
    lister: Option<Lister>,
}

impl Readings {
    /// Readings of the VMs in `registry`, or the user's own registry's when `None`.
    pub fn new(registry: Option<PathBuf>) -> Self {
        Readings {
            registry,
            ..Readings::default()
        }
    }

    /// When the admission the heartbeat carries was read; `None` without one.
    pub fn admission_read(&self) -> Option<Instant> {
        self.admission_read
    }
}

/// The heartbeat, and the workloads its memory readings are for: both read off one look at
/// the admission ledger.
pub fn heartbeat(cfg: &Config, readings: &mut Readings) -> (Heartbeat, Listed) {
    let lister = readings.lister.get_or_insert_with(|| {
        Lister::new(cfg.node.workload_mem_every(), readings.registry.clone())
    });
    // Do not wait for the admission's ledger lock: that would delay the heartbeat.
    // Reuse the last admission reading until the lock is free.
    let read = Instant::now();
    match lister.read_ledger(cfg) {
        Ledger::Read(held) => {
            readings.admission_read = Some(read);
            readings.admission = Some(Admission {
                committed_mib: held.granted_mib,
                // An unresolvable budget (a percentage on a host whose memory cannot be
                // read) is reported as none: `vk tune` refuses to run on it, so there is no
                // budget in force.
                budget_mib: crate::vm::budget_mib(cfg).and_then(Result::ok),
                running: u32::try_from(held.granted).unwrap_or(u32::MAX),
                waiting: u32::try_from(held.ahead).unwrap_or(u32::MAX),
                committed_cpus: Some(u32::try_from(held.granted_cpus).unwrap_or(u32::MAX)),
                cpu_budget: crate::vm::cpu_budget(cfg),
            });
        }
        Ledger::Busy => {}
        Ledger::Unreadable => (readings.admission, readings.admission_read) = (None, None),
    }
    let every_secs = u32::try_from(lister.mem_every().as_secs()).unwrap_or(u32::MAX);
    let (workloads, mem) = lister.look(cfg);
    let heartbeat = Heartbeat {
        admission: readings.admission.clone(),
        desired_concurrency: std::fs::read_to_string(crate::schedule::desired_file(cfg))
            .ok()
            .and_then(|t| t.trim().parse().ok()),
        mem_available_mib: crate::schedule::host_memory().map(|m| m.available_mib),
        storage: storage_roots(cfg)
            .into_iter()
            .filter_map(|(role, path, _)| {
                let space = crate::usage::fs_space(&existing_ancestor(&path)?).ok()?;
                Some(FsUsage {
                    role,
                    free_bytes: space.avail,
                    free_inodes: space.files_avail,
                    inodes: space.files,
                })
            })
            .collect(),
        workload_mem_bytes: mem.figures,
        workload_mem_measured: (!mem.measured.is_empty()).then_some(MemMeasured {
            every_secs,
            bytes: mem.measured,
        }),
        // Unreadable (no procfs): reported as none.
        load1_hundredths: std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|t| load1_hundredths(&t)),
        // Set at send time from [`Readings::admission_read`].
        admission_age_ms: None,
        usage: vk_peer::host::usage(&storage_devices(cfg)),
    };
    (heartbeat, workloads)
}

/// The 1-minute load average of a `/proc/loadavg` line, in hundredths.
fn load1_hundredths(loadavg: &str) -> Option<u32> {
    let (whole, frac) = loadavg.split_whitespace().next()?.split_once('.')?;
    let frac = frac.get(..2)?;
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    whole
        .parse::<u32>()
        .ok()?
        .checked_mul(100)?
        .checked_add(frac.parse().ok()?)
}

/// The filesystems a node reports: the job dirs always, host checkouts when the executor
/// makes them.
fn storage_roots(cfg: &Config) -> Vec<(StorageRole, PathBuf, Option<vk_hub_proto::SpeedClass>)> {
    let mut roots = vec![(
        StorageRole::Jobs,
        cfg.state_dir().join("jobs"),
        cfg.node.jobs_speed,
    )];
    if cfg.executor.host_checkout {
        roots.push((
            StorageRole::Checkouts,
            cfg.checkout_root(),
            cfg.node.checkouts_speed,
        ));
    }
    roots
}

/// Device numbers `(major, minor)` for heartbeat I/O counters, excluding tmpfs.
fn storage_devices(cfg: &Config) -> BTreeSet<(u32, u32)> {
    let bases = [
        vk_registry::cachehome::data_base(),
        vk_registry::cachehome::cache_base(),
    ];
    disk_paths(cfg, bases)
        .into_iter()
        .filter_map(|path| {
            let at = existing_ancestor(&path)?;
            if is_tmpfs(&at) {
                return None;
            }
            let dev = std::fs::metadata(&at).ok()?.dev();
            Some((libc::major(dev), libc::minor(dev)))
        })
        .collect()
}

/// Storage roots, the state and local image directories, and the data and cache `bases`.
/// These cover image caches, local bundles, the Windows cache and cache-only build scratch.
/// Only missing storage roots count against the disk of their nearest existing ancestor.
fn disk_paths(cfg: &Config, bases: [Option<PathBuf>; 2]) -> Vec<PathBuf> {
    storage_roots(cfg)
        .into_iter()
        .map(|(_, path, _)| path)
        .chain(
            [
                cfg.state_dir().to_path_buf(),
                cfg.local_dir_under(cfg.state_dir()),
            ]
            .into_iter()
            .chain(bases.into_iter().flatten())
            .filter(|p| p.exists()),
        )
        .collect()
}

/// The filesystem that holds `path`, or will once it exists. `None` when nothing on the way
/// up can be read, which leaves the role out of the inventory rather than reporting zeros.
fn filesystem(
    role: StorageRole,
    path: &Path,
    speed: Option<vk_hub_proto::SpeedClass>,
) -> Option<Filesystem> {
    let at = existing_ancestor(path)?;
    let space = crate::usage::fs_space(&at).ok()?;
    let dev = std::fs::metadata(&at).ok()?.dev();
    Some(Filesystem {
        role,
        path: path.display().to_string(),
        device: format!("{}:{}", libc::major(dev), libc::minor(dev)),
        size_bytes: space.total,
        tmpfs: is_tmpfs(&at),
        speed,
    })
}

/// `path`, or its nearest ancestor that exists: a job dir root is created by the first job.
fn existing_ancestor(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|p| std::fs::symlink_metadata(p).is_ok())
        .map(Path::to_path_buf)
}

fn is_tmpfs(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: statfs fills the whole struct through the pointer, and only on success.
    unsafe {
        if libc::statfs(c_path.as_ptr(), buf.as_mut_ptr()) != 0 {
            return false;
        }
        // `f_type` is signed on glibc and unsigned on musl; the magic fits either.
        #[allow(clippy::unnecessary_cast)]
        let f_type = buf.assume_init().f_type as u64;
        f_type == TMPFS_MAGIC
    }
}

pub use vk_peer::host::online_cpus;

/// The host's name, or empty where it cannot be read: a name is for display only, the hub
/// knows the node by its ID.
pub(super) fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_default()
}

/// The first `model name` in `/proc/cpuinfo`: x86's spelling, the one host `vk` runs on.
fn cpu_model(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines().find_map(|l| {
        let (key, value) = l.split_once(':')?;
        (key.trim() == "model name").then(|| value.trim().to_string())
    })
}

/// The guest kernel's release, from the `Linux version <release> ` banner every kernel image
/// carries: the embedded one, else the on-disk one `vk check` accepts in its place. Read once
/// per process: the image is tens of megabytes, and a replaced one is picked up by the next
/// `vk node run`, as it is by the next `vk`.
fn guest_kernel() -> &'static Option<String> {
    static RELEASE: OnceLock<Option<String>> = OnceLock::new();
    RELEASE.get_or_init(|| {
        let asset = crate::embed::Asset::Kernel;
        // A damaged payload reports no release here; the VMs this node boots, and its
        // `vk check`, fail on it with the reason.
        match asset.embedded().ok()? {
            Some(image) => kernel_release(image),
            None => kernel_release(&std::fs::read(asset.default_path()).ok()?),
        }
    })
}

fn kernel_release(image: &[u8]) -> Option<String> {
    const BANNER: &[u8] = b"Linux version ";
    let at = image.windows(BANNER.len()).position(|w| w == BANNER)? + BANNER.len();
    let rest = image.get(at..)?;
    let end = rest.iter().take(64).position(|&b| b == b' ')?;
    String::from_utf8(rest.get(..end)?.to_vec()).ok()
}

/// A hash of the effective configuration as `vk config` prints it, so two nodes loaded from
/// equivalent files agree however those files are laid out.
fn config_hash(cfg: &Config) -> String {
    // `Config` always serializes — `vk config` prints it the same way — so the fallback is
    // unreachable, and would only make every node's hash agree.
    let text = toml::to_string(cfg).unwrap_or_default();
    vk_hub_proto::to_hex(&Sha256::digest(text.as_bytes()))
}

/// The gitlab-runner configuration this node's runner reads: the one the node steers
/// ([`crate::schedule::runner_config`]) when there is one, else the root-managed one
/// `vk-runnerctl` steers, if it is readable.
fn runner_config(cfg: &Config) -> Option<Runner> {
    runner_config_in(cfg, std::env::var_os("HOME").as_deref())
}

/// [`runner_config`], with `home` for `$HOME`.
fn runner_config_in(cfg: &Config, home: Option<&std::ffi::OsStr>) -> Option<Runner> {
    let path = crate::schedule::runner_config_in(cfg, home)
        .unwrap_or_else(|| PathBuf::from("/etc/gitlab-runner/config.toml"));
    read_runner(&path)
}

fn read_runner(path: &Path) -> Option<Runner> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_RUNNER_CONFIG).read_to_string(&mut text))
        .ok()?;
    let mut runner = parse_runner(&text)?;
    runner.config = path.display().to_string();
    Some(runner)
}

/// `concurrent` and each `[[runners]]` name, up to [`MAX_RUNNERS`] of them, each cut to
/// [`MAX_RUNNER_NAME`] characters. Tags are not in this file — GitLab holds them — so they
/// are not reported.
fn parse_runner(text: &str) -> Option<Runner> {
    let table: toml::Table = toml::from_str(text).ok()?;
    Some(Runner {
        config: String::new(),
        concurrent: table
            .get("concurrent")
            .and_then(toml::Value::as_integer)
            .and_then(|n| u32::try_from(n).ok()),
        runners: table
            .get("runners")
            .and_then(toml::Value::as_array)
            .map(|rs| {
                rs.iter()
                    .filter_map(|r| r.get("name")?.as_str())
                    .take(MAX_RUNNERS)
                    .map(|name| name.chars().take(MAX_RUNNER_NAME).collect())
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// Request media tokens only for scoped jobs with approved media, `[registry]`, and no remote
/// `[build] cache_registry`. Invalid build-registry configuration also suppresses the request:
/// the build fails on that configuration instead.
fn job_media(cfg: &Config) -> bool {
    super::caches_jobs_by_scope(cfg)
        && !cfg.executor.windows_media.is_empty()
        && cfg.registry.is_some()
        && matches!(
            crate::bundle::cache::windows_registry(None, false, &cfg.build),
            Ok(None)
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_media_token_is_asked_for_only_where_it_would_be_used() {
        let cfg = |toml: &str| -> Config { toml::from_str(toml).unwrap() };
        let media = format!("[executor]\nwindows_media = [\"{}\"]\n", "a".repeat(64));
        let registry = "[registry]\nrepo = \"reg.example/node\"\n";
        assert!(job_media(&cfg(&format!("{media}{registry}"))));
        // No registry to use it on.
        assert!(!job_media(&cfg(&media)));
        // No media approved.
        assert!(!job_media(&cfg(registry)));
        // A cache registry of its own fetches them.
        assert!(!job_media(&cfg(&format!(
            "{media}[build]\ncache_registry = \"cache.example\"\n{registry}"
        ))));
        // A node lending its own credential does not cache placed jobs by scope.
        assert!(!job_media(&cfg(&format!(
            "{media}[registry]\nrepo = \"reg.example/node\"\nproxy_guests = true\nguest_credential = \"node\"\n"
        ))));
    }

    #[test]
    fn disk_io_covers_the_state_dir_and_the_existing_bases() {
        let state = crate::testtmp::Scratch::dir(format!("vk-disks-{}", std::process::id()));
        let cfg: Config =
            toml::from_str(&format!("state_dir = {:?}\n", state.display().to_string())).unwrap();
        let base = state.join("cache");
        std::fs::create_dir(&base).unwrap();
        let missing = state.join("data");
        let paths = disk_paths(&cfg, [Some(missing.clone()), Some(base.clone())]);
        assert!(paths.contains(&state.to_path_buf()));
        assert!(paths.contains(&base));
        assert!(!paths.contains(&missing));
        assert!(paths.contains(&state.join("jobs")));
        assert!(!paths.contains(&state.join("images")));

        let images = state.join("bundles");
        std::fs::create_dir(&images).unwrap();
        let gone = state.join("gone");
        let cfg: Config = toml::from_str(&format!(
            "state_dir = {:?}\n[local]\ndir = {:?}\n",
            gone.display().to_string(),
            images.display().to_string()
        ))
        .unwrap();
        let paths = disk_paths(&cfg, [None, None]);
        assert!(!paths.contains(&gone));
        assert!(paths.contains(&images));
    }

    #[test]
    fn load_average_is_read_in_hundredths() {
        assert_eq!(load1_hundredths("3.07 2.50 1.00 4/812 9921\n"), Some(307));
        assert_eq!(load1_hundredths("0.00 0.00 0.00 1/1 1"), Some(0));
        for bad in ["", "3 2 1", "x.07 1 1", "3.0", "3.-7 1 1"] {
            assert_eq!(load1_hundredths(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_registry_is_reported_by_its_base_url() {
        let cfg = |toml: &str| -> Config { toml::from_str(toml).unwrap() };
        assert_eq!(
            registry_url(&cfg("[registry]\nrepo = \"Reg.Example:5000/team/ci\"\n")).as_deref(),
            Some("https://reg.example:5000")
        );
        assert_eq!(
            registry_url(&cfg(
                "[registry]\nrepo = \"http://10.0.0.5:5000\"\ninsecure = true\n"
            ))
            .as_deref(),
            Some("http://10.0.0.5:5000")
        );
        assert_eq!(
            registry_url(&cfg("[registry]\nrepo = \"/srv/store\"\n")),
            None
        );
        assert_eq!(registry_url(&cfg("")), None);
    }

    #[test]
    fn legacy_labels_load_and_earn_a_warning() {
        let cfg = |toml: &str| -> Config { toml::from_str(toml).unwrap() };
        let labelled = cfg("[node]\nlabels = [\"performance-bench-microvm\"]\n");
        let warning = legacy_labels_warning(&labelled).unwrap();
        assert!(warning.contains("performance-bench-microvm"), "{warning}");
        // Ignored: neither printed with the config nor part of its hash.
        assert!(!toml::to_string(&labelled).unwrap().contains("labels"));
        assert_eq!(config_hash(&labelled), config_hash(&cfg("")));
        assert_eq!(legacy_labels_warning(&cfg("")), None);
    }

    #[test]
    fn the_kernel_release_is_read_from_its_banner() {
        let mut image = vec![0u8; 100];
        image.extend_from_slice(b"Linux version 6.18.52 (vk@build) #1 SMP");
        assert_eq!(kernel_release(&image).as_deref(), Some("6.18.52"));
        assert_eq!(kernel_release(b"no banner here"), None);
        assert_eq!(kernel_release(b"Linux version 6.18"), None);
    }

    #[test]
    fn the_runner_config_yields_concurrent_and_names() {
        let r = parse_runner(
            "concurrent = 12\ncheck_interval = 0\n\n[[runners]]\nname = \"ci-7\"\n\
             executor = \"custom\"\n\n[[runners]]\nname = \"ci-7-big\"\n",
        )
        .unwrap();
        assert_eq!(r.concurrent, Some(12));
        assert_eq!(r.runners, ["ci-7", "ci-7-big"]);
        let bare = parse_runner("").unwrap();
        assert_eq!((bare.concurrent, bare.runners.len()), (None, 0));
        assert!(parse_runner("not = [toml").is_none());
    }

    #[test]
    fn the_runner_config_the_node_steers_is_the_one_reported() {
        let dir = std::env::temp_dir().join(format!("vk-inventory-runner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let cfg: Config = toml::from_str(&format!(
            "[node]\nrunner_config = {:?}\n",
            path.display().to_string()
        ))
        .unwrap();
        // An unreadable configured path reports no config, without falling back.
        assert!(runner_config(&cfg).is_none());
        std::fs::write(&path, "concurrent = 3\n[[runners]]\nname = \"mine\"\n").unwrap();
        let r = runner_config(&cfg).unwrap();
        assert_eq!(r.config, path.display().to_string());
        assert_eq!(
            (r.concurrent, r.runners.as_slice()),
            (Some(3), &["mine".to_string()][..])
        );

        // Without runner_config, managed runners use the user's config; external runners
        // use root's, even when the user's config exists.
        let home = dir.join("home");
        let own = home.join(".gitlab-runner/config.toml");
        std::fs::create_dir_all(own.parent().unwrap()).unwrap();
        std::fs::write(&own, "concurrent = 5\n").unwrap();
        let managed: Config = toml::from_str("[node]\nrunner = \"managed\"\n").unwrap();
        let r = runner_config_in(&managed, Some(home.as_os_str())).unwrap();
        assert_eq!(
            (r.config, r.concurrent),
            (own.display().to_string(), Some(5))
        );
        let external = Config::default();
        assert!(
            runner_config_in(&external, Some(home.as_os_str()))
                .is_none_or(|r| r.config == "/etc/gitlab-runner/config.toml")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_cpu_model_is_the_first_model_name() {
        let dir = std::env::temp_dir().join(format!("vk-node-cpuinfo-{}", std::process::id()));
        std::fs::write(
            &dir,
            "processor\t: 0\nmodel name\t: AMD EPYC 7543 32-Core Processor\n\
             processor\t: 1\nmodel name\t: other\n",
        )
        .unwrap();
        assert_eq!(
            cpu_model(&dir).as_deref(),
            Some("AMD EPYC 7543 32-Core Processor")
        );
        std::fs::remove_file(&dir).unwrap();
    }

    #[test]
    fn storage_is_reported_for_the_nearest_existing_directory() {
        let cfg: Config = toml::from_str(&format!(
            "state_dir = {:?}\n[node]\njobs_speed = \"slow\"\n",
            std::env::temp_dir()
                .join("vk-node-no-such-state")
                .display()
                .to_string()
        ))
        .unwrap();
        let roots = storage_roots(&cfg);
        assert_eq!(roots.len(), 1);
        let (role, path, speed) = &roots[0];
        let fs = filesystem(*role, path, *speed).unwrap();
        assert_eq!(fs.role, StorageRole::Jobs);
        assert_eq!(fs.speed, Some(vk_hub_proto::SpeedClass::Slow));
        assert!(fs.size_bytes > 0);
        assert!(fs.path.ends_with("vk-node-no-such-state/jobs"));
        // The VMs from a registry with none in it, not this host's.
        let registry = std::env::temp_dir().join("vk-node-no-such-registry");
        let (hb, listed) = heartbeat(&cfg, &mut Readings::new(Some(registry)));
        assert_eq!(listed, Default::default());
        assert_eq!(hb.storage.len(), 1);
        // No ledger at all is a fresh host, not a failure.
        assert_eq!(hb.admission.map(|a| a.committed_mib), Some(0));
    }

    #[test]
    fn equal_configurations_hash_equal() {
        // A default spelled out is the same configuration as one left unsaid.
        let a: Config = toml::from_str("state_dir = \"/x\"\n").unwrap();
        let b: Config = toml::from_str("state_dir = \"/x\"\n\n[numa]\nmode = \"auto\"\n").unwrap();
        let c: Config = toml::from_str("state_dir = \"/y\"\n").unwrap();
        assert_eq!(config_hash(&a), config_hash(&b));
        assert_ne!(config_hash(&a), config_hash(&c));
    }

    /// The caps report each phase as the node holds its jobs to it, the same however spelled,
    /// their fingerprint moving with them.
    #[test]
    fn the_egress_caps_are_reported_as_enforced() {
        let caps = |toml: &str| match egress_caps(&toml::from_str(toml).unwrap()) {
            NodeEgressCaps::Listed(c) => c,
            other => panic!("{other:?}"),
        };
        let allow = |names: &[&str], ips: &[&str]| HubPhase::Allow {
            names: names.iter().map(|s| s.to_string()).collect(),
            ips: ips.iter().map(|s| s.to_string()).collect(),
        };
        let switch = caps(
            "[net]\nmode = \"switch\"\n[egress]\nallow_name = [\"Crates.io\", \"corp.example.com\"]\n\
             dry_run = true\n[egress.build]\nallow_ip = [\"10.0.0.0/8\"]\n",
        );
        assert_eq!(switch.run, allow(&["corp.example.com", "crates.io"], &[]));
        assert!(switch.run_dry_run);
        assert_eq!(switch.build, allow(&[], &["10.0.0.0/8"]));
        switch.check().unwrap();
        let same = caps(
            "[net]\nmode = \"switch\"\n[egress]\nallow_name = [\"corp.example.com\", \"crates.io\"]\n\
             dry_run = true\n[egress.build]\nallow_ip = [\"10.0.0.0/8\"]\n",
        );
        assert_eq!(same.fingerprint, switch.fingerprint);
        // A tap is held to nothing in the run phase, no network to nothing at all; the build
        // phase keeps its own.
        let tap = caps("[net]\nmode = \"tap\"\n[egress]\nallow_name = []\n");
        assert_eq!(
            (&tap.run, &tap.build),
            (&HubPhase::Unrestricted, &HubPhase::Unrestricted)
        );
        assert_ne!(tap.fingerprint, switch.fingerprint);
        let none = caps("[net]\nmode = \"none\"\n");
        assert_eq!(none.run, allow(&[], &[]));
    }
}
