//! When free space at a cache root falls below `[gc] min_free`, the node can evict images,
//! host checkouts and Windows builds before their usual idle time expires.
//!
//! Job admission (`image::evict_for_room`) only evicts images on the jobs' filesystem.
//! When job directories are on tmpfs, the caches can fill the root disk unless the node
//! checks the cache filesystems separately.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::image::EVICT_GRACE;
use crate::usage::fmt_bytes;

/// Normal interval between free space checks.
pub const CHECK_EVERY: Duration = Duration::from_secs(30);

/// Minimum time between checks if any filesystem still falls short. Entries in use or
/// within the [`EVICT_GRACE`] period may become eligible by the next check.
const RETRY: Duration = Duration::from_secs(120);

/// Available and required space in bytes on a filesystem below its minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Short {
    pub avail: u64,
    pub floor: u64,
}

/// Return the space available and required at `path` if free space is below `[gc] min_free`.
/// Return `None` if the path is missing, the check fails or the threshold is disabled or met.
fn short_of(cfg: &Config, path: &Path) -> Option<Short> {
    let space = crate::usage::fs_space(path).ok()?;
    let floor = cfg.gc.min_free(space.total)?;
    (space.avail < floor).then_some(Short {
        avail: space.avail,
        floor,
    })
}

/// Track when to retry and whether the node has already reported the shortage.
#[derive(Debug, Default)]
pub struct Watch {
    retry_at: Option<Instant>,
    reported: bool,
}

impl Watch {
    /// Try to reclaim space on each cache filesystem below its minimum. The Windows cache
    /// root is `windows`. Suppress repeat warnings until no shortage is detected.
    pub fn check(&mut self, cfg: &Config, windows: Option<&Path>) {
        self.check_with(cfg, windows, Instant::now(), &|path| short_of(cfg, path));
    }

    fn check_with(
        &mut self,
        cfg: &Config,
        windows: Option<&Path>,
        now: Instant,
        short: &dyn Fn(&Path) -> Option<Short>,
    ) {
        if self.retry_at.is_some_and(|at| now < at) {
            return;
        }
        let caches = caches(cfg, windows);
        let find = || {
            let mut roots = caches.iter().flat_map(|c| &c.roots);
            roots.find_map(|root| Some((root, short(root)?)))
        };
        let Some((root, was)) = find() else {
            *self = Watch::default();
            return;
        };
        if !self.reported {
            say!(
                "{} free under {}, below the {} target ([gc] min_free): removing idle cache \
                 entries early",
                fmt_bytes(was.avail),
                root.display(),
                fmt_bytes(was.floor)
            );
        }
        for cache in &caches {
            cache.relieve(short);
        }
        let Some((root, still)) = find() else {
            say!("no cache filesystem is below [gc] min_free");
            *self = Watch::default();
            return;
        };
        if !self.reported {
            say!(
                "still only {} free under {}: remaining data may be in use, used within the \
                 last {} minutes, or outside vk's caches",
                fmt_bytes(still.avail),
                root.display(),
                EVICT_GRACE.as_secs() / 60
            );
        }
        self.reported = true;
        self.retry_at = now.checked_add(RETRY);
    }
}

/// Evict entries idle for the given duration under the roots the predicate selects.
type Evict<'a> = Box<dyn Fn(Duration, &dyn Fn(&Path) -> bool) + 'a>;

/// A cache the node can shrink.
struct Cache<'a> {
    /// Its directories, which can be on different filesystems.
    roots: Vec<PathBuf>,
    /// Its configured idle time.
    idle: Duration,
    evict: Evict<'a>,
}

impl Cache<'_> {
    /// Evict older entries in batches. Recheck free space before lowering the idle time
    /// so newer entries can stay once the filesystem has enough room.
    fn relieve(&self, short: &dyn Fn(&Path) -> Option<Short>) {
        let is_short = |root: &Path| short(root).is_some();
        for idle in idle_steps(self.idle) {
            if !self.roots.iter().any(|root| is_short(root)) {
                return;
            }
            (self.evict)(idle, &is_short);
        }
    }
}

/// Start with the cheapest cache to refill. Pulling an image takes minutes, while a
/// Windows install can take hours.
fn caches<'a>(cfg: &'a Config, windows: Option<&'a Path>) -> Vec<Cache<'a>> {
    let checkouts = cfg.checkout_root();
    let mut caches = vec![
        Cache {
            roots: crate::image::cache_tiers(cfg.state_dir()).to_vec(),
            idle: cfg.image_cache_idle(),
            evict: Box::new(move |idle, wanted| {
                crate::image::evict_idle_images_in(cfg.state_dir(), idle, wanted);
            }),
        },
        Cache {
            roots: vec![checkouts.clone()],
            idle: cfg.checkout_cache_idle(),
            evict: Box::new(move |idle, _| crate::checkout::gc_idle(&checkouts, idle)),
        },
    ];
    if let Some(root) = windows {
        caches.push(Cache {
            roots: vec![root.to_path_buf()],
            idle: cfg.windows_cache_idle(),
            evict: Box::new(move |idle, _| crate::bundle::cache::gc_all(root, idle)),
        });
    }
    caches
}

/// Halve `idle` down to [`EVICT_GRACE`] to protect entries a job has looked up but has
/// yet to lock. If `idle` is already shorter, use it as the only step.
fn idle_steps(idle: Duration) -> impl Iterator<Item = Duration> {
    std::iter::successors(Some(idle), |step| {
        (*step > EVICT_GRACE).then(|| (*step / 2).max(EVICT_GRACE))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Option<Short> = Some(Short { avail: 1, floor: 2 });

    /// A node's state dir and Windows cache, with entries of chosen ages.
    struct Host {
        tmp: crate::testtmp::Scratch,
        cfg: Config,
    }

    impl Host {
        fn new(tag: &str) -> Host {
            let tmp = crate::testtmp::Scratch::dir(tag);
            let mut cfg: Config = toml::from_str(
                "image_cache_idle_secs = 14400\n[executor]\nwindows_cache_idle_secs = 14400\n",
            )
            .unwrap();
            cfg.state_dir = Some(tmp.join("state"));
            Host { tmp, cfg }
        }

        fn windows(&self) -> PathBuf {
            self.tmp.join("windows")
        }

        fn image(&self, tier: &str, name: &str, unused_mins: u64) -> PathBuf {
            let dir = self.cfg.state_dir().join(tier).join(name);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("runner.ext4"), b"x").unwrap();
            date(&dir.join(".used"), unused_mins);
            dir
        }

        fn layer(&self, key: &str, unused_mins: u64) -> PathBuf {
            let layers = self.windows().join("layers");
            let dir = layers.join(key);
            std::fs::create_dir_all(&dir).unwrap();
            date(&layers.join(format!("{key}.used")), unused_mins);
            dir
        }

        fn check(&self, watch: &mut Watch, now: Instant, short: &dyn Fn(&Path) -> Option<Short>) {
            watch.check_with(&self.cfg, Some(&self.windows()), now, short);
        }
    }

    fn date(file: &Path, unused_mins: u64) {
        std::fs::File::create(file)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(unused_mins * 60))
            .unwrap();
    }

    #[test]
    fn idle_steps_halve_down_to_the_grace() {
        let mins = |idle: u64| -> Vec<u64> {
            idle_steps(Duration::from_secs(idle * 60))
                .map(|s| s.as_secs() / 60)
                .collect()
        };
        assert_eq!(mins(240), [240, 120, 60, 30, 15, 10]);
        assert_eq!(mins(10), [10]);
        assert_eq!(mins(5), [5]);
    }

    /// With enough free space, the node keeps entries until their idle time expires.
    #[test]
    fn nothing_goes_while_there_is_room() {
        let host = Host::new("pressure-room");
        let (image, layer) = (host.image("docker", "a", 200), host.layer("aa", 200));
        host.check(&mut Watch::default(), Instant::now(), &|_| None);
        assert!(image.exists() && layer.exists());
    }

    /// Only the Windows cache is short of space. Removing the oldest layer frees enough
    /// space to keep the newer layer. The image on the other filesystem stays.
    #[test]
    fn a_short_windows_cache_loses_its_oldest_layers_only() {
        let host = Host::new("pressure-windows");
        let image = host.image("docker", "a", 200);
        let (oldest, newer) = (host.layer("aa", 200), host.layer("bb", 40));
        let windows = host.windows();
        host.check(&mut Watch::default(), Instant::now(), &|root| {
            SHORT.filter(|_| root == windows && oldest.exists())
        });
        assert!(!oldest.exists());
        assert!(newer.exists() && image.exists());
    }

    /// On the same filesystem, even a newer image goes before an older Windows layer.
    #[test]
    fn images_go_before_windows_layers() {
        let host = Host::new("pressure-order");
        let (image, layer) = (host.image("build", "a", 20), host.layer("aa", 200));
        host.check(&mut Watch::default(), Instant::now(), &|_| {
            SHORT.filter(|_| image.exists())
        });
        assert!(!image.exists() && layer.exists());
    }

    /// The grace period protects recently used entries even under disk pressure.
    /// If space is still low, wait for [`RETRY`] before trying again.
    #[test]
    fn a_pass_that_cannot_help_is_not_repeated_at_once() {
        let host = Host::new("pressure-retry");
        let (image, layer) = (host.image("docker", "a", 1), host.layer("aa", 1));
        let mut watch = Watch::default();
        let start = Instant::now();
        host.check(&mut watch, start, &|_| SHORT);
        assert!(image.exists() && layer.exists());

        let old = host.layer("bb", 200);
        host.check(&mut watch, start + RETRY / 2, &|_| SHORT);
        assert!(old.exists());
        host.check(&mut watch, start + RETRY, &|_| SHORT);
        assert!(!old.exists() && layer.exists());
    }

    /// `[gc] min_free` sets the threshold. `"none"` disables it.
    #[test]
    fn the_floor_is_min_free() {
        let host = Host::new("pressure-floor");
        let at = |min_free: &str| {
            let cfg: Config =
                toml::from_str(&format!("[gc]\nmin_free = \"{min_free}\"\n")).unwrap();
            short_of(&cfg, host.tmp.as_ref())
        };
        assert!(at("100%").is_some());
        assert_eq!(at("none"), None);
        assert_eq!(short_of(&host.cfg, &host.tmp.join("missing")), None);
    }
}
