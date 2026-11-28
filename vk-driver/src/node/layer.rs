//! What a host enrolled with a fleet hub lays under its config file ([`lay`], the layer
//! [`Config::load`] takes): the hub's settings, the node's own access to the registry they
//! name, and defaults from the host's size.

use std::path::PathBuf;

use super::hub_settings;
use crate::config::{Config, Layers, from_table};
use crate::registry_access::{Issuer, Source};

/// `[executor.schedule] cpu_overcommit` on a host enrolled with a fleet hub when unset.
pub const ENROLLED_CPU_OVERCOMMIT: f64 = 2.0;

/// Lay what this host adds under the config `cfg` loaded from its file alone: on a host
/// enrolled with a fleet hub, the hub's settings fill in what the file leaves unset (when they
/// would leave the config unloadable, they are warned about and ignored), then
/// [`enrolled_defaults`] and the hub's tools.
pub fn lay(cfg: &mut Config) {
    if let Some(hub) = hub_settings::layer(cfg.state_dir()) {
        let mut merged = cfg.layers.local.clone();
        let taken = hub_settings::merge(&mut merged, &hub);
        match from_table(merged) {
            Ok(mut with_hub) => {
                with_hub.layers = Layers {
                    local: std::mem::take(&mut cfg.layers.local),
                    hub: taken,
                    ..Layers::default()
                };
                *cfg = with_hub;
                // The node's own access is for the registry the hub names, never one the file
                // sets.
                if cfg.layers.hub.contains_key("registry") {
                    let source = registry_source(cfg);
                    cfg.build.node_access.clone_from(&source);
                    if let Some(registry) = cfg.registry.as_mut() {
                        registry.node_access = source;
                    }
                }
            }
            Err(e) => eprintln!(
                "virtkit: warning: ignoring the fleet hub's settings, which leave the \
                 configuration unloadable: {e:#}"
            ),
        }
    }
    if super::enrolled(cfg) {
        enrolled_defaults(
            cfg,
            crate::schedule::host_total_mib(),
            Some(super::online_cpus()),
        );
        let tools = super::tools::current_path(cfg);
        enrolled_tools_dir(cfg, tools);
    }
}

/// The source of the node's access for `cfg`, whose `[registry]` the hub's settings name: on
/// a host enrolled under its state dir, for the registry's URL and CA as the config has them.
/// `None` for a host not enrolled, as far as this user can tell, or a registry with no URL.
fn registry_source(cfg: &Config) -> Option<Source> {
    let dir = cfg.state_dir().join("node");
    let enrollment = super::read_enrollment(&dir).ok()?;
    let registry = cfg.registry.as_ref()?;
    let (origin, _) = registry.base_url()?;
    let issuer = Issuer {
        hub: enrollment.hub,
        node_id: enrollment.node_id,
    };
    Some(Source::new(&dir, issuer, origin, registry.ca_file.clone()))
}

/// Fill in what a host enrolled with a fleet hub takes from its own size where neither the
/// local file nor the hub sets it (`docs/fleet-design.md`, *Defaults on an enrolled node*): a
/// memory budget of [`enrolled_budget_gib`], a per-job vCPU ceiling of the host's `cpus`
/// online, a vCPU overcommit of [`ENROLLED_CPU_OVERCOMMIT`], and the base VM held to them, so
/// a job that asks for nothing fits. A figure this host cannot read leaves its default as it
/// is. Its jobs get the per-job switch's network unless the local file says otherwise: the
/// hub's egress layer narrows it, and only the switch serves `registry.vk`. The hub never sets
/// the mode, so it takes only the file's.
fn enrolled_defaults(cfg: &mut Config, total_mib: Option<u64>, cpus: Option<u32>) {
    if !hub_settings::is_set(&cfg.layers.local, "net.mode") {
        cfg.net.mode = "switch".into();
    }
    let detected = &mut cfg.layers.detected;
    let schedule = &mut cfg.executor.schedule;
    if schedule.mem_budget.is_none() {
        schedule.mem_budget = total_mib
            .map(enrolled_budget_gib)
            .filter(|gib| *gib > 0)
            .map(|gib| format!("{gib}G"));
        if schedule.mem_budget.is_some() {
            detected.insert("executor.schedule.mem_budget");
        }
    }
    let overcommit = *schedule
        .cpu_overcommit
        .get_or_insert(ENROLLED_CPU_OVERCOMMIT);
    let vm = &mut cfg.executor.vm;
    if vm.max_cpus.is_none() {
        vm.max_cpus = cpus.filter(|n| *n > 0);
        if vm.max_cpus.is_some() {
            detected.insert("executor.vm.max_cpus");
        }
    }
    let set =
        |key| hub_settings::is_set(&cfg.layers.local, key) || cfg.layers.hub.contains_key(key);
    if !set("executor.vm.cpus") {
        let budget = cpus.and_then(|n| crate::vm::cpu_budget_of(n, overcommit));
        if let Some(max) = vm.max_cpus.into_iter().chain(budget).min()
            && max < vm.cpus
        {
            vm.cpus = max;
            cfg.layers.detected.insert("executor.vm.cpus");
        }
    }
    // A budget that does not resolve fails every job anyway, which says why.
    if !set("executor.vm.mem")
        && let Some(Ok(budget_mib)) = crate::vm::budget_mib(cfg)
        && let Ok(mem) = crate::vm::parse_gib(&cfg.executor.vm.mem)
        && let gib @ 1.. = budget_mib / 1024
        && gib < mem
    {
        cfg.executor.vm.mem = format!("{gib}G");
        cfg.layers.detected.insert("executor.vm.mem");
    }
}

/// Give an enrolled host's jobs the CI tools the hub had it install, `tools` (the
/// `<state_dir>/tools/current` link), where the local file sets no `[executor] tools_dir` —
/// once the link is there: a job given a directory that is not there fails to boot. The hub
/// never sets it.
fn enrolled_tools_dir(cfg: &mut Config, tools: PathBuf) {
    if cfg.executor.tools_dir.is_none() && std::fs::symlink_metadata(&tools).is_ok() {
        cfg.executor.tools_dir = Some(tools);
    }
}

/// An enrolled host's `total_mib` less the smaller of 4 GiB and 10 %, reserved for the host,
/// rounded down to whole GiB like job sizes.
fn enrolled_budget_gib(total_mib: u64) -> u64 {
    let reserve = total_mib.div_ceil(10).min(4 * 1024);
    total_mib.saturating_sub(reserve) / 1024
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// A scratch dir of config files; removed on drop.
    struct Dir(crate::testtmp::Scratch);
    impl Dir {
        fn new(tag: &str) -> Dir {
            Dir(crate::testtmp::Scratch::dir(format!(
                "vk-cfg-{tag}-{}",
                std::process::id()
            )))
        }
        fn file(&self, name: &str, text: &str) -> PathBuf {
            let p = self.0.join(name);
            std::fs::write(&p, text).unwrap();
            p
        }
    }

    /// The config in the file at `path`, with what this host lays under it.
    fn load(path: &Path) -> Config {
        crate::config::load_resolved(Some(path.to_path_buf()), &[], lay).unwrap()
    }

    /// On an enrolled host the hub's settings fill in what the file leaves unset; they are
    /// ignored for another enrollment, or when unreadable.
    #[test]
    fn hub_settings_fill_in_under_the_file_on_an_enrolled_host() {
        let dir = Dir::new("hub-settings");
        let state = dir.0.join("state");
        let node = state.join("node");
        std::fs::create_dir_all(&node).unwrap();
        let node_id = "ab".repeat(16);
        std::fs::write(
            node.join("enrollment.json"),
            format!(r#"{{"hub": "https://hub.example", "node_id": "{node_id}"}}"#),
        )
        .unwrap();
        let settings = |hub: &str| {
            std::fs::write(
                node.join("settings.json"),
                format!(
                    r#"{{"hub": "{hub}", "node_id": "{node_id}", "generation": 3,
                        "settings": {{"executor.vm.cpus": 8, "executor.vm.max_cpus": 16,
                                      "state_dir": "/elsewhere"}}}}"#
                ),
            )
            .unwrap();
        };
        settings("https://hub.example");
        let file = dir.file(
            "c.toml",
            &format!("state_dir = {state:?}\n[executor.vm]\ncpus = 4\n"),
        );
        let cfg = load(&file);
        assert_eq!(cfg.executor.vm.cpus, 4);
        assert_eq!(cfg.executor.vm.max_cpus, Some(16));
        assert_eq!(cfg.state_dir.as_deref(), Some(state.as_path()));
        assert_eq!(
            cfg.layers.hub.keys().collect::<Vec<_>>(),
            ["executor.vm.max_cpus"]
        );
        // Else the host's own size, as on any enrolled host.
        let online = Some(super::super::online_cpus());
        settings("https://other.example");
        let cfg = load(&file);
        assert_eq!(cfg.executor.vm.max_cpus, online);
        std::fs::write(node.join("settings.json"), "{").unwrap();
        let cfg = load(&file);
        assert_eq!(
            (cfg.executor.vm.cpus, cfg.executor.vm.max_cpus),
            (4, online)
        );
    }

    /// The node's own registry access is read for a `[registry]` the hub names, never for one
    /// the file sets; it is live until it expires, then an error.
    #[test]
    fn the_node_s_registry_access_reaches_a_registry_the_hub_names() {
        let dir = Dir::new("node-access");
        let state = dir.0.join("state");
        let node = state.join("node");
        std::fs::create_dir_all(&node).unwrap();
        let node_id = "ab".repeat(16);
        std::fs::write(
            node.join("enrollment.json"),
            format!(r#"{{"hub": "https://hub.example", "node_id": "{node_id}"}}"#),
        )
        .unwrap();
        std::fs::write(
            node.join("settings.json"),
            format!(
                r#"{{"hub": "https://hub.example", "node_id": "{node_id}", "generation": 3,
                    "settings": {{"registry": {{"repo": "reg.example.com",
                                                "guest_credential": "job"}}}}}}"#
            ),
        )
        .unwrap();
        let issuer = Issuer {
            hub: "https://hub.example".into(),
            node_id: node_id.clone(),
        };
        let now = vk_peer::now_secs();
        let access = |expires_at: u64| vk_hub_proto::NodeRegistryAccess {
            registry_id: "cd".repeat(16),
            origin: "https://reg.example.com".into(),
            ca_sha256: None,
            generation: 3,
            issued_at: expires_at - 3600,
            expires_at,
            grants: Vec::new(),
            token: "vkt_node".into(),
            guest_token: None,
            guest_grants: Vec::new(),
        };
        crate::registry_access::store(&node, &issuer, &access(now + 600)).unwrap();
        let hub_named = dir.file("c.toml", &format!("state_dir = {state:?}\n"));
        let cfg = load(&hub_named);
        // A build cache on that registry reaches it the same way.
        assert!(cfg.build.node_access.is_some());
        let registry = cfg.registry.as_ref().unwrap();
        assert!(!registry.has_credential());
        assert_eq!(registry.node_token().unwrap().unwrap().token, "vkt_node");
        assert!(!format!("{registry:?}").contains("vkt_"));
        crate::registry_access::store(&node, &issuer, &access(now - 1)).unwrap();
        assert!(registry.node_token().is_err());

        let own = dir.file(
            "own.toml",
            &format!("state_dir = {state:?}\n[registry]\nrepo = \"reg.example.com\"\n"),
        );
        let cfg = load(&own);
        assert!(cfg.registry.as_ref().unwrap().node_access.is_none());
        assert!(cfg.build.node_access.is_none());
        assert_eq!(cfg.registry.unwrap().node_token().unwrap(), None);
    }

    /// An enrolled host with nothing set budgets its memory less a reserve, lets a job ask for
    /// every CPU and sizes the base VM within both; what a layer sets stays.
    #[test]
    fn an_enrolled_host_takes_defaults_from_its_size() {
        let defaults = |text: &str, hub: &[&str], total_mib, cpus| {
            let local: toml::Table = toml::from_str(text).unwrap();
            let mut cfg = from_table(local.clone()).unwrap();
            cfg.layers.local = local;
            cfg.layers.hub = hub
                .iter()
                .map(|k| (k.to_string(), serde_json::Value::Null))
                .collect();
            enrolled_defaults(&mut cfg, total_mib, cpus);
            let (schedule, vm) = (&cfg.executor.schedule, &cfg.executor.vm);
            let budget = schedule.mem_budget.clone();
            (budget, vm.max_cpus, vm.cpus, vm.mem.clone())
        };
        let some = |s: &str| Some(s.to_string());
        // 4 GiB kept back past 40 GiB, a tenth below; whole GiB.
        assert_eq!(
            defaults("", &[], Some(257_000), Some(64)),
            (some("246G"), Some(64), 4, "4G".into())
        );
        assert_eq!(
            defaults("", &[], Some(7_900), Some(2)),
            (some("6G"), Some(2), 2, "4G".into())
        );
        // The tenth rounded up: 4551 - 456 is under 4 GiB.
        assert_eq!(
            defaults("", &[], Some(4_551), Some(2)),
            (some("3G"), Some(2), 2, "3G".into())
        );
        // Unreadable figures leave the defaults as they are; a budget under a GiB is none.
        assert_eq!(
            defaults("", &[], None, Some(0)),
            (None, None, 4, "4G".into())
        );
        assert_eq!(
            defaults("", &[], Some(1_000), None),
            (None, None, 4, "4G".into())
        );
        // Set in the file or by the hub, a value stays; the base VM is held to a set ceiling.
        let set = "[executor.schedule]\nmem_budget = \"2G\"\n[executor.vm]\nmax_cpus = 3\n";
        assert_eq!(
            defaults(set, &[], Some(257_000), Some(64)),
            (some("2G"), Some(3), 3, "2G".into())
        );
        let vm = "[executor.vm]\ncpus = 8\nmem = \"8G\"\n";
        let (_, _, cpus, mem) = defaults(vm, &[], Some(4_551), Some(2));
        assert_eq!((cpus, mem.as_str()), (8, "8G"), "set in the file");
        let hub = ["executor.vm.cpus", "executor.vm.mem"];
        let (_, _, cpus, mem) = defaults("", &hub, Some(4_551), Some(2));
        assert_eq!((cpus, mem.as_str()), (4, "4G"), "set by the hub");
        // What the host's size supplied or held down is detected; the rest is built in.
        let detected = |total_mib, cpus| {
            let mut cfg = from_table(toml::Table::new()).unwrap();
            enrolled_defaults(&mut cfg, total_mib, cpus);
            cfg.layers.detected.into_iter().collect::<Vec<_>>()
        };
        assert_eq!(
            detected(Some(4_551), Some(2)),
            [
                "executor.schedule.mem_budget",
                "executor.vm.cpus",
                "executor.vm.max_cpus",
                "executor.vm.mem"
            ]
        );
        assert_eq!(
            detected(Some(257_000), Some(64)),
            ["executor.schedule.mem_budget", "executor.vm.max_cpus"]
        );
        assert!(detected(None, None).is_empty());
    }

    /// An enrolled host's jobs get the tools the hub installed once there are any, unless its
    /// file names a tools dir of its own.
    #[test]
    fn an_enrolled_host_gives_its_jobs_the_hubs_tools_once_installed() {
        let dir = std::env::temp_dir().join(format!("vk-cfg-tools-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let current = dir.join("current");
        let tools_dir = |text: &str| {
            let mut cfg = from_table(toml::from_str(text).unwrap()).unwrap();
            enrolled_tools_dir(&mut cfg, current.clone());
            cfg.executor.tools_dir
        };
        assert_eq!(tools_dir(""), None, "nothing installed yet");
        std::os::unix::fs::symlink("abc", &current).unwrap();
        assert_eq!(tools_dir(""), Some(current.clone()));
        let own = "[executor]\ntools_dir = \"/opt/tools\"\n";
        assert_eq!(tools_dir(own), Some(PathBuf::from("/opt/tools")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An enrolled host's jobs get the switch's network unless its file sets a mode, even
    /// the old default.
    #[test]
    fn an_enrolled_host_networks_its_jobs_through_the_switch() {
        let mode = |text: &str| {
            let local: toml::Table = toml::from_str(text).unwrap();
            let mut cfg = from_table(local.clone()).unwrap();
            cfg.layers.local = local;
            enrolled_defaults(&mut cfg, Some(257_000), Some(64));
            cfg.net.mode
        };
        assert_eq!(mode(""), "switch");
        assert_eq!(mode("[net]\nsubnet = \"10.9.8.0/24\"\n"), "switch");
        assert_eq!(mode("[net]\nmode = \"none\"\n"), "none");
        assert_eq!(mode("[net]\nmode = \"pool\"\n"), "pool");
        assert_eq!(Config::default().net.mode, "none", "not enrolled");
    }

    /// An enrolled host overcommits its CPUs twice unless told otherwise, and holds the base
    /// VM to the vCPU budget a smaller ratio leaves; a ratio may be written as a whole number.
    #[test]
    fn an_enrolled_host_overcommits_its_cpus_twice() {
        let defaults = |text: &str, cpus| {
            let local: toml::Table = toml::from_str(text).unwrap();
            let mut cfg = from_table(local.clone()).unwrap();
            cfg.layers.local = local;
            enrolled_defaults(&mut cfg, Some(257_000), cpus);
            (cfg.executor.schedule.cpu_overcommit, cfg.executor.vm.cpus)
        };
        assert_eq!(defaults("", Some(64)), (Some(2.0), 4));
        assert_eq!(defaults("", None), (Some(2.0), 4));
        let low = "[executor.schedule]\ncpu_overcommit = 0.5\n";
        assert_eq!(defaults(low, Some(6)), (Some(0.5), 3));
        let whole = "[executor.schedule]\ncpu_overcommit = 3\n";
        assert_eq!(defaults(whole, Some(6)), (Some(3.0), 4));
        assert_eq!(crate::vm::cpu_budget_of(6, 0.1), Some(1));
        assert_eq!(crate::vm::cpu_budget_of(6, 1.5), Some(9));
        assert_eq!(crate::vm::cpu_budget_of(0, 2.0), None);
    }
}
