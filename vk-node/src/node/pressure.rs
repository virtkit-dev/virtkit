//! When free space on a filesystem that holds a cache falls below `[gc] min_free`, the node
//! removes unused images, host checkouts and Windows builds there before their usual idle time.
//!
//! Job admission (`image::evict_for_room`) only evicts images on the jobs' filesystem.
//! When job directories are on tmpfs, the caches can fill the root disk unless the node
//! checks the cache filesystems separately.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use vk_fs::Dir;

use crate::config::Config;
use crate::image::EVICT_GRACE;
use crate::usage::fmt_bytes;

/// Interval between free space checks.
pub const CHECK_EVERY: Duration = Duration::from_secs(30);

/// How long to wait before retrying eviction on a filesystem still short of space.
/// By then, entries may no longer be in use or may have passed [`EVICT_GRACE`].
const RETRY: Duration = Duration::from_secs(120);

/// The filesystem that holds a cache directory, and its size and free space in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Space {
    /// Tells one filesystem from another ([`crate::usage::fs_id`]).
    fs: u64,
    avail: u64,
    total: u64,
}

/// Measures the filesystem that holds an open directory. The tests replace it.
type Measure<'a> = &'a dyn Fn(&Dir) -> io::Result<Space>;

/// Measure the filesystem through the open directory `dir`, even if the path has changed.
fn measure(dir: &Dir) -> io::Result<Space> {
    let vfs = dir.statvfs()?;
    let fs = crate::usage::fs_id(Path::new(&format!("/proc/self/fd/{}", dir.as_raw_fd())))
        .map_or_else(|| dir.stat().map(|st| st.dev), Ok)?;
    Ok(Space {
        fs,
        avail: vfs.f_bavail.saturating_mul(vfs.f_frsize),
        total: vfs.f_blocks.saturating_mul(vfs.f_frsize),
    })
}

/// What a check found out about one filesystem.
#[derive(Debug, Clone)]
struct Found {
    /// A cache directory on it, for messages.
    dir: PathBuf,
    avail: u64,
    /// The `[gc] min_free` target there.
    floor: u64,
}

impl Found {
    fn is_short(&self) -> bool {
        self.avail < self.floor
    }
}

/// Track filesystems still short of space after eviction and errors already reported.
#[derive(Debug, Default)]
pub struct Watch {
    /// When to try each filesystem again. The shortage on each has been reported.
    retry_at: BTreeMap<u64, Instant>,
    /// Suppress errors that the previous check already reported.
    errors: BTreeSet<String>,
}

impl Watch {
    /// Free space on each cache filesystem below its target. The Windows cache is at `windows`.
    /// Report each shortage when it starts, if the first sweep falls short and when it ends.
    pub fn check(&mut self, cfg: &Config, windows: Option<&Path>) {
        self.check_with(cfg, windows, &Instant::now, &measure);
    }

    fn check_with(
        &mut self,
        cfg: &Config,
        windows: Option<&Path>,
        now: &dyn Fn() -> Instant,
        measure: Measure<'_>,
    ) {
        // Any size has a target unless `min_free` is "none".
        if cfg.gc.min_free(u64::MAX).is_none() {
            *self = Watch::default();
            return;
        }
        let caches = caches(cfg, windows);
        let found = self.look(cfg, &caches, measure);
        // A filesystem that could not be measured keeps its state: it may still be short.
        self.retry_at.retain(|fs, _| {
            let ended = found.get(fs).filter(|f| !f.is_short());
            ended.inspect(|f| report_end(f)).is_none()
        });
        let due: BTreeMap<u64, &Found> = found
            .iter()
            .filter(|(fs, f)| f.is_short() && self.retry_at.get(fs).is_none_or(|at| now() >= *at))
            .map(|(fs, f)| (*fs, f))
            .collect();
        if due.is_empty() {
            return;
        }
        for (fs, f) in &due {
            if !self.retry_at.contains_key(fs) {
                say!(
                    "the filesystem that holds {} has {} free, less than the {} that [gc] \
                     min_free asks for: removing unused cache entries early",
                    f.dir.display(),
                    fmt_bytes(f.avail),
                    fmt_bytes(f.floor)
                );
            }
        }
        // Recheck free space through each open directory before sweeping it.
        let wanted = |dir: &Dir| {
            measure(dir).is_ok_and(|space| {
                due.contains_key(&space.fs)
                    && (cfg.gc.min_free(space.total)).is_some_and(|floor| space.avail < floor)
            })
        };
        for cache in &caches {
            cache.relieve(&wanted);
        }
        let after = self.look(cfg, &caches, measure);
        // A sweep can take minutes. Start the retry delay when the sweep ends.
        let retry_at = now().checked_add(RETRY);
        for fs in due.keys() {
            match after.get(fs) {
                Some(f) if !f.is_short() => {
                    report_end(f);
                    self.retry_at.remove(fs);
                }
                still => {
                    let known = retry_at.is_some_and(|at| self.retry_at.insert(*fs, at).is_some());
                    if let Some(f) = still.filter(|_| !known) {
                        say!(
                            "the filesystem that holds {} still has only {} free after removing \
                             unused cache entries. If this lasts, free space outside vk's caches",
                            f.dir.display(),
                            fmt_bytes(f.avail)
                        );
                    }
                }
            }
        }
    }

    /// Measure each filesystem that holds a directory of `caches`. Report each error once. Skip
    /// missing directories.
    fn look(
        &mut self,
        cfg: &Config,
        caches: &[Cache<'_>],
        measure: Measure<'_>,
    ) -> BTreeMap<u64, Found> {
        let mut found = BTreeMap::new();
        let mut errors = BTreeSet::new();
        let mut add = |dir: Opened| {
            let measured = dir.and_then(|dir| match measure(&dir) {
                Ok(space) => Ok((dir, space)),
                Err(e) => Err((dir.shown().to_path_buf(), e)),
            });
            match measured {
                Ok((dir, space)) => {
                    if let Some(floor) = cfg.gc.min_free(space.total) {
                        found.entry(space.fs).or_insert_with(|| Found {
                            dir: dir.shown().to_path_buf(),
                            avail: space.avail,
                            floor,
                        });
                    }
                }
                Err((_, e)) if e.kind() == io::ErrorKind::NotFound => {}
                Err((dir, e)) => {
                    errors.insert(format!(
                        "cannot check the free space of {}: {e}",
                        dir.display()
                    ));
                }
            }
        };
        for cache in caches {
            (cache.dirs)(&mut add);
        }
        for error in errors.difference(&self.errors) {
            say!("{error}");
        }
        self.errors = errors;
        found
    }
}

fn report_end(f: &Found) {
    say!(
        "the filesystem that holds {} has {} free again",
        f.dir.display(),
        fmt_bytes(f.avail)
    );
}

/// An open cache directory or the path and error if opening the directory failed.
type Opened = Result<Arc<Dir>, (PathBuf, io::Error)>;

/// Pass each cache directory to the callback, opening one at a time.
type Dirs<'a> = Box<dyn Fn(&mut dyn FnMut(Opened)) + 'a>;

fn open(path: &Path) -> Opened {
    Dir::open(path)
        .map(Arc::new)
        .map_err(|e| (path.to_path_buf(), e))
}

/// Remove the entries idle for the given time in the directories that the predicate accepts.
type Evict<'a> = Box<dyn Fn(Duration, &dyn Fn(&Dir) -> bool) + 'a>;

/// A cache the node can shrink.
struct Cache<'a> {
    /// Open its directories, which can be on different filesystems.
    dirs: Dirs<'a>,
    /// Its configured idle time.
    idle: Duration,
    evict: Evict<'a>,
}

impl Cache<'_> {
    /// Start with the configured idle time. Recheck free space before lowering the threshold
    /// so the sweep can leave newer entries alone once the filesystem has enough room.
    fn relieve(&self, wanted: &dyn Fn(&Dir) -> bool) {
        for idle in idle_steps(self.idle) {
            let mut short = false;
            (self.dirs)(&mut |dir| short = short || dir.is_ok_and(|dir| wanted(&dir)));
            if !short {
                return;
            }
            (self.evict)(idle, wanted);
        }
    }
}

/// Start with the cheapest cache to refill. Pulling an image takes minutes, while a
/// Windows install can take hours.
fn caches<'a>(cfg: &'a Config, windows: Option<&'a Path>) -> Vec<Cache<'a>> {
    let checkouts = cfg.checkout_root();
    let mut caches = vec![
        Cache {
            dirs: Box::new(|visit| {
                for tier in crate::image::cache_tiers(cfg.state_dir()) {
                    visit(open(&tier));
                }
            }),
            idle: cfg.image_cache_idle(),
            evict: Box::new(|idle, wanted| {
                crate::image::evict_idle_images_in(cfg.state_dir(), idle, wanted);
            }),
        },
        Cache {
            dirs: Box::new({
                let checkouts = checkouts.clone();
                move |visit| visit(open(&checkouts))
            }),
            idle: cfg.checkout_cache_idle(),
            evict: Box::new(move |idle, wanted| {
                crate::checkout::gc_idle_in(&checkouts, idle, wanted);
            }),
        },
    ];
    if let Some(root) = windows {
        caches.push(Cache {
            // `each_directory` warns about those it cannot open.
            dirs: Box::new(|visit| {
                crate::bundle::cache::each_directory(root, &mut |dir| visit(Ok(dir)));
            }),
            idle: cfg.windows_cache_idle(),
            evict: Box::new(|idle, wanted| {
                crate::bundle::cache::gc_all_in(root, idle, wanted);
            }),
        });
    }
    caches
}

/// Halve `idle` after each pass until it reaches [`EVICT_GRACE`], which protects entries that a
/// job has looked up but not locked yet. If `idle` is already shorter, make one pass with it.
fn idle_steps(idle: Duration) -> impl Iterator<Item = Duration> {
    std::iter::successors(Some(idle), |step| {
        (*step > EVICT_GRACE).then(|| (*step / 2).max(EVICT_GRACE))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    /// A filesystem of 100 GiB, whose default target is 10 GiB.
    fn space(fs: u64, full: bool) -> io::Result<Space> {
        Ok(Space {
            fs,
            avail: if full { GIB } else { 50 * GIB },
            total: 100 * GIB,
        })
    }

    /// A node's state dir, checkouts and Windows cache, with entries of chosen ages.
    struct Host {
        tmp: crate::testtmp::Scratch,
        cfg: Config,
    }

    impl Host {
        fn new(tag: &str) -> Host {
            let tmp = crate::testtmp::Scratch::dir(tag);
            let mut cfg: Config = toml::from_str(
                "image_cache_idle_secs = 14400\n[executor]\nwindows_cache_idle_secs = 14400\n\
                 checkout_cache_idle_secs = 14400\n",
            )
            .unwrap();
            cfg.state_dir = Some(tmp.join("state"));
            cfg.executor.checkout_dir = Some(tmp.join("builds"));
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

        fn check(&self, watch: &mut Watch, now: Instant, measure: Measure<'_>) {
            watch.check_with(&self.cfg, Some(&self.windows()), &|| now, measure);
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
    /// With `min_free` set to "none", it skips the check even on a full disk.
    #[test]
    fn nothing_goes_while_there_is_room_or_no_target() {
        let mut host = Host::new("pressure-room");
        let (image, layer) = (host.image("docker", "a", 200), host.layer("aa", 200));
        host.check(&mut Watch::default(), Instant::now(), &|_| space(1, false));
        assert!(image.exists() && layer.exists());
        host.cfg.gc.min_free = Some(crate::config::Limit::None);
        host.check(&mut Watch::default(), Instant::now(), &|_| {
            panic!("measured with no target")
        });
        assert!(image.exists() && layer.exists());
    }

    /// Only the disk that holds the Windows layers is short of space. Removing the oldest layer
    /// frees enough to keep the newer one. The image on the other filesystem stays.
    #[test]
    fn a_short_windows_disk_loses_its_oldest_layers_only() {
        let host = Host::new("pressure-windows");
        let image = host.image("docker", "a", 200);
        let (oldest, newer) = (host.layer("aa", 200), host.layer("bb", 40));
        let layers = host.windows().join("layers");
        host.check(
            &mut Watch::default(),
            Instant::now(),
            &|dir| match dir.shown() == layers {
                true => space(2, oldest.exists()),
                false => space(1, false),
            },
        );
        assert!(!oldest.exists());
        assert!(newer.exists() && image.exists());
    }

    /// On one filesystem, images go before checkouts and checkouts before Windows layers, even
    /// if the image was used last.
    #[test]
    fn images_go_first_then_checkouts_then_windows_layers() {
        let host = Host::new("pressure-order");
        let checkout = host.cfg.checkout_root().join("0").join("project");
        drop(crate::checkout::acquire_use_lock(&checkout).unwrap());
        crate::checkout::claim(&checkout).unwrap();
        let image = host.image("build", "a", 20);
        let layer = host.layer("aa", 200);
        host.check(&mut Watch::default(), Instant::now(), &|_| {
            space(1, image.exists())
        });
        assert!(!image.exists() && checkout.exists() && layer.exists());

        // The checkout was just used, so only an idle time of zero allows removal.
        // Some filesystems cannot distinguish a checkout from a replacement. On those
        // filesystems, the sweep keeps both this checkout and the one under a separate root.
        let probe = host.tmp.join("probe");
        let kept = probe.join("0").join("project");
        drop(crate::checkout::acquire_use_lock(&kept).unwrap());
        crate::checkout::claim(&kept).unwrap();
        crate::checkout::gc_idle(&probe, Duration::ZERO);
        let mut host = host;
        host.cfg.executor.checkout_cache_idle_secs = Some(0);
        host.check(&mut Watch::default(), Instant::now(), &|_| {
            space(1, checkout.exists())
        });
        assert_eq!(checkout.exists(), kept.exists());
        assert_eq!(layer.exists(), !kept.exists());
    }

    /// The grace period protects recently used entries even under disk pressure.
    /// If space is still low, wait for [`RETRY`] before trying again.
    #[test]
    fn a_pass_that_cannot_help_is_not_repeated_at_once() {
        let host = Host::new("pressure-retry");
        let (image, layer) = (host.image("docker", "a", 1), host.layer("aa", 1));
        let mut watch = Watch::default();
        let start = Instant::now();
        host.check(&mut watch, start, &|_| space(1, true));
        assert!(image.exists() && layer.exists());

        let old = host.layer("bb", 200);
        host.check(&mut watch, start + RETRY / 2, &|_| space(1, true));
        assert!(old.exists());
        host.check(&mut watch, start + RETRY, &|_| space(1, true));
        assert!(!old.exists() && layer.exists());
    }

    /// The full retry delay starts when the sweep ends, however long the sweep took.
    #[test]
    fn a_long_pass_is_followed_by_a_full_wait() {
        let host = Host::new("pressure-long");
        let layer = host.layer("aa", 1);
        let mut watch = Watch::default();
        let start = Instant::now();
        // Each look at the clock is one [`RETRY`] later.
        let looks = std::cell::Cell::new(0);
        let now = || {
            looks.set(looks.get() + 1);
            start + RETRY * looks.get()
        };
        watch.check_with(&host.cfg, Some(&host.windows()), &now, &|_| space(1, true));
        assert!(layer.exists());
        let ended = start + RETRY * looks.get();
        assert_eq!(watch.retry_at[&1], ended + RETRY);
    }

    /// Waiting to retry one filesystem does not delay the others.
    #[test]
    fn each_filesystem_waits_on_its_own() {
        let host = Host::new("pressure-two");
        let (image, layer) = (host.image("docker", "a", 1), host.layer("aa", 200));
        let images = host.cfg.state_dir().to_path_buf();
        let on = |dir: &Dir| {
            if dir.shown().starts_with(&images) {
                1
            } else {
                2
            }
        };
        let mut watch = Watch::default();
        let start = Instant::now();
        host.check(&mut watch, start, &|dir| space(on(dir), on(dir) == 1));
        assert!(image.exists() && layer.exists());
        host.check(&mut watch, start + CHECK_EVERY, &|dir| {
            space(on(dir), on(dir) == 1 || layer.exists())
        });
        assert!(image.exists() && !layer.exists());
        assert_eq!(watch.retry_at.keys().copied().collect::<Vec<_>>(), [1]);
        host.check(&mut watch, start + CHECK_EVERY * 2, &|dir| {
            space(on(dir), false)
        });
        assert!(watch.retry_at.is_empty());
    }

    /// A failed measurement does not tell the node whether free space has recovered.
    #[test]
    fn a_failed_measurement_does_not_end_a_shortage() {
        let host = Host::new("pressure-unread");
        host.image("docker", "a", 1);
        let mut watch = Watch::default();
        let start = Instant::now();
        host.check(&mut watch, start, &|_| space(1, true));
        host.check(&mut watch, start + CHECK_EVERY, &|_| {
            Err(io::Error::from_raw_os_error(libc::EIO))
        });
        assert_eq!(watch.retry_at.len(), 1);
        assert_eq!(watch.errors.len(), 1);
    }

    /// The real measurement of a directory agrees with that of its path.
    #[test]
    fn a_directory_is_measured_through_its_descriptor() {
        let tmp = crate::testtmp::Scratch::dir("pressure-measure");
        let space = measure(&Dir::open(&tmp).unwrap()).unwrap();
        assert_eq!(Some(space.fs), crate::usage::fs_id(&tmp));
        assert_eq!(space.total, crate::usage::fs_space(&tmp).unwrap().total);
    }
}
