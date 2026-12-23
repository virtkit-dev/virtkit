//! Pipeline artifacts (`[artifacts]`) use a separate store with the image store's on-disk
//! format and garbage collector. Only `/artifacts/`, and `/c/` by capability URL, serve its
//! contents.

use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::{GcReport, Store, StoredFrames};

pub mod bases;
pub mod batch;
pub mod capabilities;
pub mod dirs;
pub mod dist;
pub(crate) mod durable;
mod edit;
pub mod exports;
pub mod files;
pub mod folding;
pub mod folds;
mod handles;
pub(crate) mod import;
pub mod maintenance;
pub mod objects;
pub(crate) mod pack;
pub mod policy;
pub mod quota;
pub mod rebuild;
pub mod revoke;
pub(crate) mod routes;
pub mod shares;
pub(crate) mod uploads;

/// `[artifacts]`: where the store lives and how much of its filesystem it may take.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactsSpec {
    pub root: PathBuf,
    /// The most bytes the store's blobs may take on disk; an upload past it is refused.
    pub cap: u64,
    /// `[[publish.root]]`: the publication roots taking writes, each with its policies.
    pub publish: Vec<policy::PublishRoot>,
    /// Without a key file the store accepts no maintenance keys.
    pub maintenance_keys: Option<PathBuf>,
    /// `quota`: what each pipeline and each project may hold.
    pub quota: quota::PipelineQuotas,
    /// `[dist]`: the listener serving the publication roots read-only, if any.
    pub dist: Option<dist::DistSpec>,
    /// `[artifacts.fold]`: how long after its publication the registry folds a file by itself. With
    /// `None`, the registry folds no file by itself.
    pub fold_after: Option<Duration>,
}

/// Why the store took no write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteRefused {
    /// It would pass the cap.
    Full,
    /// The registry is handing over to its release: retry, and the release takes it.
    HandingOver,
}

impl std::fmt::Display for WriteRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            WriteRefused::Full => "the artifact store is full",
            WriteRefused::HandingOver => "the registry is handing over; retry",
        })
    }
}

impl std::error::Error for WriteRefused {}

impl WriteRefused {
    /// The refusal `e` carries, if it is one.
    pub fn of(e: &anyhow::Error) -> Option<WriteRefused> {
        e.downcast_ref::<WriteRefused>().copied()
    }
}

/// Deferred objects keyed by hex digest, with each object's transaction count and bytes.
type Pending = std::collections::HashMap<String, (usize, std::sync::Arc<[u8]>)>;

/// The least granularity reservations round to; a filesystem allocating larger blocks sets
/// its own.
const BLOCK: u64 = 4096;

/// How long a refused reservation trusts the last count when no gc says it is stale.
const RECOUNT_AFTER: Duration = Duration::from_secs(3600);

/// The file a gc of the store rewrites, so a registry serving it counts again.
const GC_STAMP: &str = ".gc-stamp";

/// What the cap is charged with: bytes allocated on disk, blobs only.
struct Usage {
    /// As the last count found them, plus what was charged since.
    used: u64,
    /// Held by writes under way for blobs they may add.
    reserved: u64,
    /// When the last count was, and the gc stamp it saw.
    counted: Instant,
    stamp: Option<String>,
    /// The bytes that background work added since the gc that wrote `stamp`: see
    /// [`Artifacts::reserve_spare`].
    background: u64,
}

/// The cap divided by this number is the room that background work leaves to others. It is also the
/// most that background work adds between two gcs.
const SPARED_SHARE: u64 = 10;

/// Why background work gets no room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoSpare {
    /// This work alone would add more than background work may add between two gcs.
    TooMuch,
    /// Background work has already added some bytes since the last gc. With this work, it would
    /// add more than it may between two gcs.
    SinceGc,
    /// Too little of the cap would be left.
    Cap,
    /// Too little free space would be left on the filesystem.
    Disk,
}

impl std::fmt::Display for NoSpare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NoSpare::TooMuch => "the fold alone takes more than a tenth of the store's cap",
            NoSpare::SinceGc => {
                "the registry would have added more than a tenth of the store's cap since the last \
                 gc: run a gc"
            }
            NoSpare::Cap => "less than a tenth of the store's cap would be left: run a gc",
            NoSpare::Disk => {
                "less than 5 GiB would be left free on the disk, which the registry keeps for \
                 uploads and readers: free some disk space"
            }
        })
    }
}

/// Writes under way, and whether more are taken.
#[derive(Default)]
struct Writes {
    closed: bool,
    open: usize,
}

/// The artifact store a registry serves.
pub struct Artifacts {
    store: Store,
    cap: u64,
    /// What a reservation rounds a blob to, and adds once more: the store's filesystem's
    /// block size, at least [`BLOCK`].
    block: u64,
    roots: std::collections::BTreeMap<String, policy::PublishRoot>,
    maintenance: maintenance::MaintenanceKeys,
    /// The revocation list as last read, by its digest.
    revocations: Mutex<std::sync::Arc<revoke::Revocations>>,
    /// The chunk sets of the bases probes and completions named lately.
    bases: bases::BaseCache,
    /// The objects directory transactions under way deferred ([`dirs::Txn::defer`]), by
    /// digest (hex): how many defer each, and its bytes.
    pending: Mutex<Pending>,
    /// Held while a staging or completion marker is renewed ([`Artifacts::mark`]).
    renewing: Mutex<()>,
    /// The records of spaces that received a share and are known to be durable.
    receipts: shares::Durable,
    /// The locks held while a pipeline shares files or receives a share.
    sharing: shares::Turns,
    /// What pipelines and projects hold, against their quotas.
    quota: quota::Tracker,
    /// Reserved and charged under one lock, so concurrent writes cannot pass the cap
    /// together. A blob is charged its allocation once it is on disk, while its writer still
    /// holds the store lock shared; the count runs under the exclusive lock, so it never sees
    /// a blob that is on disk but not yet charged.
    usage: Mutex<Usage>,
    writes: Mutex<Writes>,
    drained: Condvar,
    /// What chunk uploads may hold at once.
    uploads: uploads::Uploads,
    /// Whether the pack route answers: see [`Artifacts::set_takes_packs`].
    takes_packs: std::sync::atomic::AtomicBool,
    /// What a probe's answer advertises.
    advertised: Mutex<Advertised>,
    /// The distribution listener's state, when `[dist]` configures one.
    dist: Option<dist::Dist>,
    /// Reads being resolved on the distribution surfaces ([`dist::READ_SLOTS`]).
    read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    /// File bodies being sent on the distribution surfaces ([`dist::BODY_SLOTS`]).
    body_slots: std::sync::Arc<dist::BodySlots>,
    /// Slots shared by capability and `/public/` downloads on the registry listener
    /// ([`dist::REGISTRY_BODY_SLOTS`]).
    registry_body_slots: std::sync::Arc<dist::BodySlots>,
    /// The blob directories, shards or pools, whose entries this handle synced, by path below
    /// the store's root and held open: a blob published into one needs no directory synced on
    /// its way ([`Artifacts::durable_dir`]).
    durable_dirs: Mutex<DurableDirs>,
    /// The copies of files rebuilt from their folds, and the rebuilds under way.
    pub(crate) copies: rebuild::copies::Copies,
    /// [`ArtifactsSpec::fold_after`].
    pub(crate) fold_after: Option<Duration>,
}

type DurableDirs = std::collections::HashMap<PathBuf, durable::HeldShard>;

/// What a probe's answer tells an agent this registry does, beside what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advertised {
    /// A file is its size and SHA-256, however it was cut: a batch adding the same bytes cut
    /// another way finds them there (`any_cut`). Without it an agent keeps the one cut older
    /// registries saw, so that a retried `add` names the same file object.
    pub any_cut: bool,
    /// The longest pack it takes (`pack`), with at most [`MAX_PACK_FRAMES`] chunks
    /// (`pack_frames`); 0 for none, as before packs.
    pub pack: usize,
}

impl Default for Advertised {
    fn default() -> Advertised {
        Advertised {
            any_cut: true,
            pack: MAX_PACK,
        }
    }
}

pub use pack::{MAX_FRAMES as MAX_PACK_FRAMES, MAX_PACK};

/// Bytes held against the cap for a write, released on drop unless charged.
pub(crate) struct Reservation<'a> {
    artifacts: &'a Artifacts,
    bytes: u64,
    /// Whether what it writes may pass the cap: see [`Artifacts::past_cap`].
    past_cap: bool,
    /// Whether what it writes counts in [`Usage::background`].
    background: bool,
}

impl Reservation<'_> {
    /// Charge the blob's full allocation against the reservation. If the excess pushes
    /// usage plus reservations past the cap, refuse the write but keep the charge.
    pub(crate) fn charge(&mut self, allocated: u64) -> Result<(), WriteRefused> {
        let mut u = self.artifacts.usage();
        let held = allocated.min(self.bytes);
        u.reserved -= held;
        self.bytes -= held;
        u.used = u.used.saturating_add(allocated);
        if self.background {
            u.background = u.background.saturating_add(allocated);
        }
        if !self.past_cap
            && allocated > held
            && u.used.saturating_add(u.reserved) > self.artifacts.cap
        {
            return Err(WriteRefused::Full);
        }
        Ok(())
    }

    /// Hold `bytes` more, without counting again: the caller holds the store lock.
    pub(crate) fn grow(&mut self, bytes: u64) -> Result<(), WriteRefused> {
        let mut u = self.artifacts.usage();
        if !self.past_cap && !fits(&u, self.artifacts.cap, bytes) {
            return Err(WriteRefused::Full);
        }
        u.reserved += bytes;
        self.bytes += bytes;
        Ok(())
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.artifacts.usage().reserved -= self.bytes;
    }
}

/// A write under way, which a hand-over waits for.
pub(crate) struct Writing<'a>(&'a Artifacts);

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        let mut w = self.0.writes.lock().unwrap_or_else(|e| e.into_inner());
        w.open -= 1;
        if w.open == 0 {
            self.0.drained.notify_all();
        }
    }
}

fn fits(u: &Usage, cap: u64, bytes: u64) -> bool {
    u.used.saturating_add(u.reserved).saturating_add(bytes) <= cap
}

impl Artifacts {
    /// Open or create the artifact store. Its root must be disjoint from the image store's.
    pub fn open(spec: &ArtifactsSpec, image_root: &Path) -> Result<Self> {
        let image = match vk_fs::Dir::open(image_root) {
            Ok(dir) => Some(dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("opening {}", image_root.display())),
        };
        Self::open_apart(spec, image_root, image.as_ref())
    }

    /// [`Artifacts::open`] beside the image store open on `image`.
    pub(crate) fn open_beside(spec: &ArtifactsSpec, image: &vk_fs::Dir) -> Result<Self> {
        Self::open_apart(spec, image.shown(), Some(image))
    }

    /// [`Artifacts::open_beside`] on `root`, the directory opened of the artifact store.
    pub(crate) fn open_in(
        spec: &ArtifactsSpec,
        image: &vk_fs::Dir,
        root: std::sync::Arc<vk_fs::Dir>,
    ) -> Result<Self> {
        // Before anything is made in it, by path too, as [`Artifacts::open_beside`]: the
        // same configuration is refused whether the store is there yet or not.
        check_roots(image.shown(), &spec.root)?;
        check_dirs(image, &root)?;
        Self::over(spec, Store::new_in(root)?)
    }

    fn open_apart(
        spec: &ArtifactsSpec,
        image_root: &Path,
        image: Option<&vk_fs::Dir>,
    ) -> Result<Self> {
        // By path first, before anything is made where it should not be.
        check_roots(image_root, &spec.root)?;
        let store = Store::new(spec.root.clone())?;
        // Again on what was opened, which is what is served and collected.
        match image {
            Some(image) => check_dirs(image, &store.root)?,
            None => check_roots(image_root, &spec.root)?,
        }
        Self::over(spec, store)
    }

    /// Open the artifact store of `spec` in the directory `root`, already open, for a process that
    /// must be alone on the store ([`Store::open_alone`]). Returns `None` if there is no artifact
    /// store there.
    pub(crate) fn open_alone(
        spec: &ArtifactsSpec,
        root: vk_fs::Dir,
        image_root: &Path,
    ) -> Result<Option<Self>> {
        check_roots(image_root, &spec.root)?;
        match Store::open_alone(root)? {
            Some(store) if store.is_artifact_store()? => Self::over(spec, store).map(Some),
            _ => Ok(None),
        }
    }

    /// The artifact store `spec` configures, on `store`, open on its root.
    fn over(spec: &ArtifactsSpec, store: Store) -> Result<Self> {
        let store = store.with_stored_frames(StoredFrames::Served);
        durable::sync_chain(&store.root)?;
        let sync = |name: &str| {
            let at = store.root.join(name);
            let held = at.pin_parent().with_context(|| format!("opening {at}"))?;
            durable::sync_existing(&held)
        };
        let mut durable_dirs = DurableDirs::new();
        if store.is_sharded() {
            sync(crate::layout::LAYOUT_FILE)?;
            durable_dirs = make_shards(&store.root)?;
        }
        for dir in ["blobs/sha256", "blobs/zstd", "repos", "uploads"] {
            sync(dir)?;
        }
        durable::mkdirs(&store.root, Path::new(dirs::DIR_LOCKS))?;
        let mut roots = std::collections::BTreeMap::new();
        for r in &spec.publish {
            r.check()?;
            if roots.insert(r.name.clone(), r.clone()).is_some() {
                bail!("[[publish.root]] {:?} is configured twice", r.name);
            }
        }
        let block = store
            .root
            .stat()
            .with_context(|| store.root.shown().display().to_string())?
            .blksize
            .max(BLOCK);
        let maintenance = match &spec.maintenance_keys {
            Some(path) => {
                maintenance::MaintenanceKeys::load(path).context("[artifacts] maintenance_keys")?
            }
            None => maintenance::MaintenanceKeys::default(),
        };
        let dist = match &spec.dist {
            Some(d) => Some(dist::Dist::open(d, roots.keys().cloned())?),
            None => None,
        };
        let artifacts = Artifacts {
            store,
            cap: spec.cap,
            block,
            roots,
            maintenance,
            revocations: Mutex::default(),
            bases: bases::BaseCache::default(),
            pending: Mutex::default(),
            renewing: Mutex::default(),
            receipts: shares::Durable::default(),
            sharing: shares::Turns::default(),
            quota: quota::Tracker::new(spec.quota),
            usage: Mutex::new(Usage {
                used: 0,
                reserved: 0,
                counted: Instant::now(),
                stamp: None,
                background: 0,
            }),
            writes: Mutex::default(),
            drained: Condvar::new(),
            uploads: uploads::Uploads::new(),
            takes_packs: std::sync::atomic::AtomicBool::new(true),
            advertised: Mutex::default(),
            dist,
            read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(dist::READ_SLOTS)),
            body_slots: dist::BodySlots::new(dist::BODY_SLOTS),
            registry_body_slots: dist::BodySlots::new(dist::REGISTRY_BODY_SLOTS),
            durable_dirs: Mutex::new(durable_dirs),
            copies: rebuild::copies::Copies::default(),
            fold_after: spec.fold_after,
        };
        artifacts.recount()?;
        Ok(artifacts)
    }

    /// The artifact store at `store`, as `vk-registry gc` compacts it: no cap, no publication
    /// root.
    fn of_store(store: Store) -> Result<Self> {
        let block = store
            .root
            .stat()
            .with_context(|| store.root.shown().display().to_string())?
            .blksize
            .max(BLOCK);
        Ok(Artifacts {
            store,
            cap: u64::MAX,
            block,
            roots: std::collections::BTreeMap::new(),
            maintenance: maintenance::MaintenanceKeys::default(),
            revocations: Mutex::default(),
            bases: bases::BaseCache::default(),
            pending: Mutex::default(),
            renewing: Mutex::default(),
            receipts: shares::Durable::default(),
            sharing: shares::Turns::default(),
            quota: quota::Tracker::default(),
            usage: Mutex::new(Usage {
                used: 0,
                reserved: 0,
                counted: Instant::now(),
                stamp: None,
                background: 0,
            }),
            writes: Mutex::default(),
            drained: Condvar::new(),
            uploads: uploads::Uploads::new(),
            takes_packs: std::sync::atomic::AtomicBool::new(true),
            advertised: Mutex::default(),
            dist: None,
            read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(dist::READ_SLOTS)),
            body_slots: dist::BodySlots::new(dist::BODY_SLOTS),
            registry_body_slots: dist::BodySlots::new(dist::REGISTRY_BODY_SLOTS),
            durable_dirs: Mutex::default(),
            copies: rebuild::copies::Copies::default(),
            fold_after: None,
        })
    }

    /// Make the blob directory `dir` (relative to the store root) durable if this handle has
    /// not synced its entry: made at open, or by a writer since, which may not have synced it
    /// yet when another finds it there. The directory, held.
    pub(crate) fn durable_dir(&self, dir: &Path) -> Result<std::sync::Arc<vk_fs::Dir>> {
        let held = |found: &vk_fs::Stat| {
            let dirs = self.durable_dirs.lock().unwrap_or_else(|e| e.into_inner());
            dirs.get(dir).is_some_and(|held| held.is(found))
        };
        if let Ok(found) = self.store.root.dir(dir)
            && found.stat().is_ok_and(|st| held(&st))
        {
            return Ok(std::sync::Arc::new(found));
        }
        let made = durable::mkdirs(&self.store.root, dir)?;
        if let Some(held) = durable::HeldShard::of(&made) {
            self.durable_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(dir.to_path_buf(), held);
        }
        Ok(std::sync::Arc::new(made))
    }

    /// Run `sweep` on every file of the projects below `dir`, laid out as
    /// `<instance>/<project>/`, given its path relative to the store's root and its name in its
    /// project's directory, held: what a sweep reads, rewrites and removes is in that one. How
    /// many of the `what` they keep went. A file that cannot be swept, or a directory that
    /// cannot be read or is a symlink, is left for the next gc, and the first such failure
    /// returned once the others are done.
    fn sweep_projects(
        &self,
        dir: &str,
        what: &str,
        sweep: impl Fn(&Path, &vk_fs::Held) -> Result<usize>,
    ) -> Result<usize> {
        let root = match self.store.root.dir(Path::new(dir)) {
            Ok(root) => root,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => {
                return Err(e).with_context(|| format!("opening {}", self.store.root.at(dir)));
            }
        };
        let child = |of: &vk_fs::Dir, name: &std::ffi::OsStr| {
            of.dir(Path::new(name))
                .with_context(|| format!("opening {}", of.at(name)))
        };
        let (mut dropped, mut failed) = (0, None);
        let mut leave = |at: &dyn std::fmt::Display, e: anyhow::Error| {
            eprintln!("vk-registry: artifacts: leaving the {what} in {at}: {e:#}");
            failed.get_or_insert(e);
        };
        // Names, each opened in its turn: there may be more projects than descriptors.
        let children = |of: &vk_fs::Dir, leave: &mut dyn FnMut(&dyn std::fmt::Display, _)| {
            dirs::child_dirs_past(of, &mut |e| leave(&of.shown().display(), e))
        };
        for instance in children(&root, &mut leave) {
            let in_instance = match child(&root, &instance) {
                Ok(dir) => dir,
                Err(e) => {
                    leave(&root.at(&instance), e);
                    continue;
                }
            };
            for project in children(&in_instance, &mut leave) {
                let held = match child(&in_instance, &project) {
                    Ok(dir) => std::sync::Arc::new(dir),
                    Err(e) => {
                        leave(&in_instance.at(&project), e);
                        continue;
                    }
                };
                let shown = held.shown().display();
                let names = held.entries().and_then(|entries| {
                    let names = entries.map(|e| e.map(vk_fs::DirEntry::into_name));
                    names.collect::<std::io::Result<Vec<_>>>()
                });
                let names = match names.with_context(|| format!("listing {shown}")) {
                    Ok(names) => names,
                    Err(e) => {
                        leave(&shown, e);
                        continue;
                    }
                };
                for name in names {
                    let at = held.hold(&name);
                    let rel = Path::new(dir).join(&instance).join(&project).join(&name);
                    match sweep(&rel, &at) {
                        Ok(n) => dropped += n,
                        Err(e) => leave(&at, e),
                    }
                }
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(dropped),
        }
    }

    pub fn root(&self) -> &Path {
        self.store.root.shown()
    }

    /// Whether the artifact store is sharded ([`Store::is_sharded`]).
    pub fn is_sharded(&self) -> bool {
        self.store.is_sharded()
    }

    pub fn advertised(&self) -> Advertised {
        *self.advertised.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Advertise `a` instead, as an older registry would: for tests of the agents that read it.
    #[doc(hidden)]
    pub fn set_advertised(&self, a: Advertised) {
        *self.advertised.lock().unwrap_or_else(|e| e.into_inner()) = a;
    }

    /// Answer the pack route as if it did not exist, whatever is advertised, as a registry
    /// behind a proxy that dropped it would: for tests of the agents that use it.
    #[doc(hidden)]
    pub fn set_takes_packs(&self, on: bool) {
        self.takes_packs
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn takes_packs(&self) -> bool {
        self.takes_packs.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// What a reservation holds for a new blob of `len` bytes: its length rounded up to the
    /// filesystem's blocks, and one block more, for what the filesystem keeps of the file
    /// beside its data. [`Reservation::charge`] settles what it actually takes.
    pub(crate) fn allocation(&self, len: u64) -> u64 {
        len.div_ceil(self.block)
            .saturating_add(1)
            .saturating_mul(self.block)
    }

    /// The key's name if the store accepts `presented`.
    pub fn maintenance_key(&self, presented: &str) -> Option<&str> {
        self.maintenance.check(presented)
    }

    /// The distribution listener's state, when `[dist]` configures one.
    pub fn dist(&self) -> Option<&dist::Dist> {
        self.dist.as_ref()
    }

    /// Every publication root, in name order.
    pub fn publish_roots(&self) -> impl Iterator<Item = &policy::PublishRoot> {
        self.roots.values()
    }

    /// The policies of publication root `name`, `None` for one that takes no writes.
    pub fn publish_root(&self, name: &str) -> Option<&policy::PublishRoot> {
        self.roots.get(name)
    }

    /// Bytes charged against the cap: what the blobs took when last counted, plus the
    /// allocation of each written since.
    pub fn used(&self) -> u64 {
        self.usage().used
    }

    fn usage(&self) -> MutexGuard<'_, Usage> {
        self.usage.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reserve `bytes` against the cap. Before refusing, recount stale usage to pick up
    /// space freed by another process's gc. Callers holding the store lock must set
    /// `may_count` to false because a recount needs the exclusive lock.
    pub(crate) fn reserve(
        &self,
        bytes: u64,
        may_count: bool,
    ) -> Result<Reservation<'_>, WriteRefused> {
        for attempt in 0..2 {
            {
                let mut u = self.usage();
                if fits(&u, self.cap, bytes) {
                    u.reserved += bytes;
                    return Ok(Reservation {
                        artifacts: self,
                        bytes,
                        past_cap: false,
                        background: false,
                    });
                }
                let stale = u.stamp != gc_stamp(&self.store) || u.counted.elapsed() > RECOUNT_AFTER;
                if attempt > 0 || !may_count || !stale {
                    break;
                }
            }
            if self.recount().is_err() {
                break;
            }
        }
        Err(WriteRefused::Full)
    }

    /// A reservation of 0 bytes, for blobs that are already stored. It is given even in a store
    /// over its cap. If a blob has to be stored after all, the reservation grows, within the cap.
    pub(crate) fn no_space(&self) -> Reservation<'_> {
        Reservation {
            artifacts: self,
            bytes: 0,
            past_cap: false,
            background: false,
        }
    }

    /// The stamp of the gc that the last count saw, and what background work added since that gc.
    pub(crate) fn background(&self) -> (Option<String>, u64) {
        let u = self.usage();
        (u.stamp.clone(), u.background)
    }

    /// Count `added` as added by background work. A previous process says that it added this much
    /// since the gc of stamp `since`. If another gc ran since, nothing changes.
    pub(crate) fn restore_background(&self, since: Option<&str>, added: u64) {
        let mut u = self.usage();
        if u.stamp.as_deref() == since {
            u.background = u.background.max(added);
        }
    }

    /// The stamp of the last gc, and [`Artifacts::used`]. Background work that was refused room
    /// under the cap gets none until the stamp changes or the bytes used go down.
    pub(crate) fn fullness(&self) -> (Option<String>, u64) {
        (gc_stamp(&self.store), self.used())
    }

    /// [`Artifacts::reserve`] for background work, which leaves a margin of the cap and of the disk
    /// to others. What background work adds between two gcs is limited, because what it replaces is
    /// freed only by the next gc. If a gc ran since the last count, the store is counted again
    /// first: nothing but a gc gives room back, and what is added from here on counts from that gc.
    pub(crate) fn reserve_spare(
        &self,
        bytes: u64,
    ) -> Result<std::result::Result<Reservation<'_>, NoSpare>> {
        let share = self.cap / SPARED_SHARE;
        if bytes > share {
            return Ok(Err(NoSpare::TooMuch));
        }
        let counted = self.usage().stamp.clone();
        if counted != gc_stamp(&self.store) {
            self.recount()?;
        }
        let mut u = self.usage();
        let reserved = u.reserved.saturating_add(bytes);
        if u.background.saturating_add(bytes) > share {
            return Ok(Err(NoSpare::SinceGc));
        }
        if !fits(&u, self.cap - share, bytes) {
            return Ok(Err(NoSpare::Cap));
        }
        if !self.copies.leave_free(reserved, self.store.root.as_ref())? {
            return Ok(Err(NoSpare::Disk));
        }
        u.reserved = reserved;
        Ok(Ok(Reservation {
            artifacts: self,
            bytes,
            past_cap: false,
            background: true,
        }))
    }

    /// A reservation of nothing whose writes may pass the cap, charged all the same: for the
    /// few small objects compacting a history writes, so that a full store can still drop
    /// what it no longer keeps.
    pub(crate) fn past_cap(&self) -> Reservation<'_> {
        Reservation {
            artifacts: self,
            bytes: 0,
            past_cap: true,
            background: false,
        }
    }

    /// After a refused write releases the store lock, recount if gc ran or the count
    /// expired. Return true only if the recount succeeded.
    pub(crate) fn recount_if_stale(&self) -> bool {
        let stale = {
            let u = self.usage();
            u.stamp != gc_stamp(&self.store) || u.counted.elapsed() > RECOUNT_AFTER
        };
        stale && self.recount().is_ok()
    }

    /// Start a write, unless the registry is handing over.
    pub(crate) fn writing(&self) -> Result<Writing<'_>, WriteRefused> {
        let mut w = self.writes.lock().unwrap_or_else(|e| e.into_inner());
        if w.closed {
            return Err(WriteRefused::HandingOver);
        }
        w.open += 1;
        Ok(Writing(self))
    }

    /// Long writes check for hand-over so they can stop before delaying the release.
    pub(crate) fn handing_over(&self) -> bool {
        self.writes.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    /// Refuse new writes, for a hand-over, and wait up to `within` for those under way to end.
    /// Whether they did; if not, writes stay refused until [`Artifacts::resume_writes`].
    pub fn stop_writes(&self, within: Duration) -> bool {
        let mut w = self.writes.lock().unwrap_or_else(|e| e.into_inner());
        w.closed = true;
        let (w, _) = self
            .drained
            .wait_timeout_while(w, within, |w| w.open > 0)
            .unwrap_or_else(|e| e.into_inner());
        w.open == 0
    }

    /// Take writes again: a hand-over that did not happen.
    pub fn resume_writes(&self) {
        self.writes.lock().unwrap_or_else(|e| e.into_inner()).closed = false;
    }

    /// Stop rebuilding files from their folds, because another program is about to be executed in
    /// this process and would not know the child processes that rebuild files. Wait up to `within`
    /// for the rebuilds to end, and return whether they all ended. If they did, their child
    /// processes are reaped. No rebuild starts until [`Artifacts::resume_rebuilds`].
    pub fn stop_rebuilds(&self, within: Duration) -> bool {
        self.copies.stop(within)
    }

    /// Allow rebuilds again after [`Artifacts::stop_rebuilds`], when the other program could not be
    /// executed.
    pub fn resume_rebuilds(&self) {
        self.copies.resume();
    }

    /// Keep a rebuilt copy only while somebody reads it. Another process serves the store now, and
    /// has copies of its own.
    pub fn retire_rebuilds(&self) {
        self.copies.retire();
    }

    /// Compact the publication histories and drop the expired handles, then
    /// collect the store as the image store's gc does, with no prefix window: every artifact
    /// tag carries `keep` or `expires`. Then count what is left. A dry run compacts and drops
    /// nothing.
    pub fn gc(&self, retention: Duration, grace: Duration, dry_run: bool) -> Result<GcReport> {
        if !dry_run {
            self.compact_histories(vk_peer::now_secs())?;
        }
        let swept = dry_run || self.sweep_expired(false);
        let report = self.store.gc(retention, grace, dry_run)?;
        if !swept {
            self.sweep_expired(true);
        }
        if !dry_run {
            stamp_gc(&self.store);
            self.recount()?;
        }
        Ok(report)
    }

    /// Drop the expired handles, and return whether this worked for every kind. Nothing the
    /// collection of blobs keeps hangs on them, so a failure, as of a store too full to
    /// rewrite a file, is logged and leaves the collection to free the room: `again` is the
    /// try after it.
    fn sweep_expired(&self, again: bool) -> bool {
        let now = vk_peer::now_secs();
        // Each on its own: one kind's failure keeps no other's expired handles.
        let swept = [
            ("capabilities", self.sweep_capabilities(now)),
            ("shares", self.sweep_shares(now)),
        ];
        let mut all = true;
        for (what, swept) in swept {
            if let Err(e) = swept {
                let then = match again {
                    true => "left for the next gc",
                    false => "trying again once blobs are collected",
                };
                eprintln!("vk-registry: artifacts: gc: expired {what} not dropped, {then}: {e:#}");
                all = false;
            }
        }
        all
    }

    /// Count the bytes the store's blobs take, under the store lock exclusive: no blob is
    /// then on disk without being charged. A count that cannot read every blob fails, the
    /// last count kept.
    fn recount(&self) -> Result<()> {
        let _exclusive = self.store.lock_exclusive()?;
        let stamp = gc_stamp(&self.store);
        let mut used = 0u64;
        for sub in ["blobs/sha256", "blobs/zstd"] {
            used = used.saturating_add(allocated(
                &self.store.root.at(sub),
                self.store.is_sharded(),
            )?);
        }
        let mut u = self.usage();
        u.used = used;
        u.counted = Instant::now();
        if u.stamp != stamp {
            u.background = 0;
        }
        u.stamp = stamp;
        Ok(())
    }
}

/// Every shard of both pools of the sharded store at `root`, made if missing and its entry
/// synced: a blob published into one then needs no directory made or synced on its way.
/// Returns them, held.
fn make_shards(root: &vk_fs::Dir) -> Result<DurableDirs> {
    let mut made = DurableDirs::new();
    for sub in ["blobs/sha256", "blobs/zstd"] {
        let sub = Path::new(sub);
        let pool = root
            .dir(sub)
            .with_context(|| format!("opening {}", root.at(sub)))?;
        for b in 0..=u8::MAX {
            let name = format!("{b:02x}");
            let shard = pool
                .dir_or_create(Path::new(&name), 0o777)
                .with_context(|| format!("creating {}", pool.at(&name)))?;
            if let Some(held) = durable::HeldShard::of(shard.dir()) {
                made.insert(sub.join(&name), held);
            }
        }
        durable::sync_dir(&pool)?;
    }
    Ok(made)
}

/// The bytes the files of the pool directory `dir` take on disk, its shards' when `sharded`;
/// 0 for a missing `dir`.
fn allocated(dir: &vk_fs::At<'_>, sharded: bool) -> Result<u64> {
    let mut bytes = 0u64;
    let Some(dir) = crate::layout::pool_dir(dir, true)? else {
        return Ok(0);
    };
    crate::layout::each_entry(&dir, crate::layout::Pool::Blobs, sharded, |e| {
        let at = e.at();
        let m = at.stat().with_context(|| format!("reading {at}"))?;
        if m.is_file() {
            bytes = bytes.saturating_add(m.blocks.saturating_mul(512));
        }
        Ok(std::ops::ControlFlow::Continue(()))
    })?;
    Ok(bytes)
}

/// What the gc stamp of the store at `root` says, if there is one.
fn gc_stamp(store: &Store) -> Option<String> {
    store.root.join(GC_STAMP).read_to_string().ok()
}

/// Say a gc of `store` ran, for the registries serving it to count again.
fn stamp_gc(store: &Store) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let _ = store.atomic_write(
        &store.root.join(GC_STAMP),
        format!("{}-{nanos}", std::process::id()).as_bytes(),
    );
}

/// Refuse an artifact root that is the image store's root, inside it, or holds it: as given,
/// with symlinks resolved along each existing prefix, and by device and inode to catch
/// bind mounts. Otherwise one store's gc could sweep the other's files. Only missing
/// paths may go unresolved.
pub(crate) fn check_roots(image_root: &Path, artifacts_root: &Path) -> Result<()> {
    let absolute = |p: &Path| std::path::absolute(p).with_context(|| p.display().to_string());
    let (image, artifacts) = (absolute(image_root)?, absolute(artifacts_root)?);
    check_apart(&image, &artifacts)?;
    let (image, artifacts) = (resolved(&image)?, resolved(&artifacts)?);
    check_apart(&image, &artifacts)?;
    let (image_ids, artifacts_ids) = (identities(&image)?, identities(&artifacts)?);
    let inside =
        |own: &[(u64, u64)], all: &[(u64, u64)]| own.first().is_some_and(|id| all.contains(id));
    if inside(&image_ids.0, &artifacts_ids.1) || inside(&artifacts_ids.0, &image_ids.1) {
        bail!(
            "[artifacts] root {} overlaps the image store at {}: they are one directory, or one \
             holds the other: give it a directory of its own",
            artifacts_root.display(),
            image_root.display()
        );
    }
    Ok(())
}

/// [`check_roots`] of two stores open on `image` and `artifacts`: neither is the other, nor in
/// it, whatever their paths lead to by now.
pub(crate) fn check_dirs(image: &vk_fs::Dir, artifacts: &vk_fs::Dir) -> Result<()> {
    // Whether `dir` is `outer` or in it.
    let within = |dir: &vk_fs::Dir, outer: &vk_fs::Dir| -> std::io::Result<bool> {
        let mut at = dir.try_clone()?;
        loop {
            if at.same(outer)? {
                return Ok(true);
            }
            match at.above()? {
                Some(up) => at = up,
                None => return Ok(false),
            }
        }
    };
    let overlap = within(image, artifacts)
        .and_then(|inside| Ok(inside || within(artifacts, image)?))
        .context("looking at the directories the stores are in")?;
    if overlap {
        bail!(
            "[artifacts] root {} overlaps the image store at {}: they are one directory, or one \
             holds the other: give it a directory of its own",
            artifacts.shown().display(),
            image.shown().display()
        );
    }
    Ok(())
}

/// The absolute path `p` with its longest existing part resolved, symlinks included, and the
/// rest as given.
fn resolved(p: &Path) -> Result<PathBuf> {
    let mut rest = Vec::new();
    let mut at = p;
    loop {
        match std::fs::canonicalize(at) {
            Ok(mut real) => {
                real.extend(rest.iter().rev());
                return Ok(real);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (at.parent(), at.file_name()) else {
                    return Err(e).with_context(|| format!("resolving {}", p.display()));
                };
                rest.push(name.to_owned());
                at = parent;
            }
            Err(e) => return Err(e).with_context(|| format!("resolving {}", p.display())),
        }
    }
}

/// A file's filesystem identity: its device and inode.
type Identity = (u64, u64);

/// Return the identity of `p` if it exists, then the identities of all existing
/// paths from `p` up to the root, including `p` itself when present.
fn identities(p: &Path) -> Result<(Vec<Identity>, Vec<Identity>)> {
    use std::os::unix::fs::MetadataExt;
    let mut own = Vec::new();
    let mut all = Vec::new();
    for (i, up) in p.ancestors().enumerate() {
        match std::fs::metadata(up) {
            Ok(m) => {
                if i == 0 {
                    own.push((m.dev(), m.ino()));
                }
                all.push((m.dev(), m.ino()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", up.display())),
        }
    }
    Ok((own, all))
}

fn check_apart(image: &Path, artifacts: &Path) -> Result<()> {
    if image.starts_with(artifacts) || artifacts.starts_with(image) {
        bail!(
            "[artifacts] root {} overlaps the image store at {}: give it a directory of its own",
            artifacts.display(),
            image.display()
        );
    }
    Ok(())
}

/// Refuse `a` and `b` being one directory, or one holding the other: as given, with symlinks
/// resolved as far as the paths exist, and by filesystem identity.
pub(crate) fn check_apart_from(a: &Path, b: &Path) -> Result<()> {
    let absolute = |p: &Path| std::path::absolute(p).with_context(|| p.display().to_string());
    let overlap = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
    let (a, b) = (absolute(a)?, absolute(b)?);
    let (ra, rb) = (resolved(&a)?, resolved(&b)?);
    let (ia, ib) = (identities(&ra)?, identities(&rb)?);
    let inside =
        |own: &[(u64, u64)], all: &[(u64, u64)]| own.first().is_some_and(|id| all.contains(id));
    if overlap(&a, &b) || overlap(&ra, &rb) || inside(&ia.0, &ib.1) || inside(&ib.0, &ia.1) {
        bail!("one is the other, or holds it");
    }
    Ok(())
}

#[cfg(test)]
fn gc_to(
    out: &mut impl std::io::Write,
    cmd: &str,
    root: &Path,
    policy: (Duration, Duration, bool),
) -> Result<()> {
    gc_store(out, cmd, root, Store::open(root)?, policy)
}

/// `vk-registry gc` on the artifact store `store`, open on `root` if there is one there,
/// writing its summary to `out`.
pub(crate) fn gc_store(
    out: &mut impl std::io::Write,
    cmd: &str,
    root: &Path,
    store: Option<Store>,
    (retention, grace, dry_run): (Duration, Duration, bool),
) -> Result<()> {
    let Some(store) = store else {
        writeln!(
            out,
            "{cmd}: gc {}: no artifact store here, nothing to collect",
            root.display()
        )?;
        return Ok(());
    };
    let r = if dry_run {
        store.gc(retention, grace, dry_run)?
    } else {
        let a = Artifacts::of_store(store)?;
        a.compact_histories(vk_peer::now_secs())?;
        let swept = a.sweep_expired(false);
        let r = a.store.gc(retention, grace, dry_run)?;
        if !swept {
            a.sweep_expired(true);
        }
        stamp_gc(&a.store);
        r
    };
    writeln!(
        out,
        "{cmd}: gc {} (artifacts): {}",
        root.display(),
        r.dropped(dry_run)
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = crate::testtmp::root().join(format!("artifacts-{tag}"));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn the_artifact_store_has_a_directory_of_its_own() {
        let dir = tmp("apart");
        let image = dir.join("image");
        Store::new(image.clone()).unwrap();
        for bad in [image.clone(), image.join("artifacts"), dir.clone()] {
            let spec = ArtifactsSpec {
                root: bad,
                cap: 1,
                publish: Vec::new(),
                ..Default::default()
            };
            let e = Artifacts::open(&spec, &image).err().expect("refused");
            assert!(format!("{e:#}").contains("overlaps"), "{e:#}");
        }
        // gc must catch overlap through a symlink even before the artifact root exists.
        std::os::unix::fs::symlink(&image, dir.join("alias")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("alias/inner"),
            cap: 1,
            publish: Vec::new(),
            ..Default::default()
        };
        assert!(check_roots(&image, &dir.join("alias/not/yet")).is_err());
        assert!(check_roots(&dir.join("alias"), &image.join("x")).is_err());
        assert!(Artifacts::open(&spec, &image).is_err());
        assert!(!dir.join("alias/inner").exists());
        // Compare the alias without resolving it to simulate a bind mount:
        // distinct paths, same device and inode.
        let (image_ids, alias_ids) = (
            identities(&resolved(&image).unwrap()).unwrap(),
            identities(&dir.join("alias")).unwrap(),
        );
        assert_eq!(image_ids.0, alias_ids.0);
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 20,
            publish: Vec::new(),
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &image).unwrap();
        assert_eq!(a.root(), dir.join("artifacts"));
        assert!(a.reserve(1 << 20, false).is_ok());
        assert_eq!(
            a.reserve((1 << 20) + 1, false).err(),
            Some(WriteRefused::Full)
        );
    }

    /// Two stores open on one directory, or on one in the other, are told apart from what they
    /// are open on: their paths may lead elsewhere since.
    #[test]
    fn overlapping_stores_are_refused_by_what_they_are_open_on() {
        let dir = tmp("apart-open");
        let image = dir.join("image");
        std::fs::create_dir_all(image.join("in/side")).unwrap();
        std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
        let open = |p: &Path| vk_fs::Dir::open(p).unwrap();
        let (held, inside) = (open(&image), open(&image.join("in/side")));
        let elsewhere = open(&dir.join("elsewhere"));
        std::fs::rename(&image, dir.join("moved")).unwrap();
        for (a, b) in [(&held, &inside), (&inside, &held), (&held, &held)] {
            let e = check_dirs(a, b).unwrap_err();
            assert!(format!("{e:#}").contains("overlaps"), "{e:#}");
        }
        check_dirs(&held, &elsewhere).unwrap();
        check_dirs(&inside, &elsewhere).unwrap();
        // Moved into the other since both were opened.
        std::fs::rename(dir.join("elsewhere"), dir.join("moved/in/elsewhere")).unwrap();
        assert!(check_dirs(&held, &elsewhere).is_err());
    }

    /// An artifact root configured inside the image store is refused though it is a symlink out
    /// of it, on the directory opened as by path.
    #[test]
    fn a_root_configured_in_the_image_store_is_refused_as_opened() {
        let dir = tmp("configured-inside");
        let image = Store::new(dir.join("image")).unwrap();
        std::fs::create_dir(dir.join("apart")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("image/artifacts"),
            cap: 1 << 20,
            ..Default::default()
        };
        std::os::unix::fs::symlink(dir.join("apart"), &spec.root).unwrap();
        let root = std::sync::Arc::new(vk_fs::Dir::open(&spec.root).unwrap());
        for refused in [
            Artifacts::open_beside(&spec, &image.root),
            Artifacts::open_in(&spec, &image.root, root),
        ] {
            let Err(e) = refused else {
                panic!("opened inside the image store")
            };
            assert!(format!("{e:#}").contains("overlaps"), "{e:#}");
        }
        assert_eq!(std::fs::read_dir(dir.join("apart")).unwrap().count(), 0);
    }

    /// A shard removed and made again, by an operator or another process, is not the one whose
    /// entry was synced, though it is at its path: it is synced again.
    #[test]
    fn a_shard_made_again_is_synced_again() {
        let dir = tmp("shard-again");
        Store::new(dir.join("image")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 20,
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        let shard = Path::new("blobs/sha256/ab");
        let synced = || {
            durable::log::start();
            a.durable_dir(shard).unwrap();
            durable::log::take().contains(&durable::log::Event::SyncedDir(
                a.root().join("blobs/sha256"),
            ))
        };
        assert!(!synced(), "made and synced when the store was opened");
        // Tests hold identities, not directories: this one holds it as the store would.
        let held = std::fs::File::open(a.root().join(shard)).unwrap();
        std::fs::remove_dir(a.root().join(shard)).unwrap();
        std::fs::create_dir(a.root().join(shard)).unwrap();
        assert!(synced());
        assert!(!synced());
        drop(held);
    }

    /// An artifact store in a directory of its own, and the hooks of its root.
    fn hooked(name: &str) -> (PathBuf, ArtifactsSpec, vk_fs::Hooks, Artifacts) {
        let dir = tmp(name);
        let spec = batch::tests::spec_at(&dir);
        let hooks = vk_fs::Hooks::new();
        let root = vk_fs::Dir::create_all(&spec.root, 0o777).unwrap();
        let root = std::sync::Arc::new(root.with_hooks(hooks.clone()));
        let a = Artifacts::over(&spec, Store::new_in(root).unwrap()).unwrap();
        (dir, spec, hooks, a)
    }

    /// A blob whose shard is replaced once it is published is charged what it took, not what
    /// is at its name by then.
    #[test]
    fn a_blob_is_charged_in_the_shard_it_was_published_in() {
        let (dir, _, hooks, a) = hooked("shard-swapped");
        let bytes = b"published";
        let hex = crate::sha256_hex_raw(bytes);
        let at = a.store.blob_path(&hex);
        let path = crate::path_of(at.clone());
        let (shard, aside) = (path.parent().unwrap().to_path_buf(), dir.join("aside"));
        a.recount().unwrap();
        let before = a.used();
        {
            let _shared = a.store.lock_shared().unwrap();
            let mut held = a.reserve(a.allocation(bytes.len() as u64), false).unwrap();
            let (from, to, name) = (shard.clone(), aside.clone(), path.clone());
            hooks.on(vk_fs::dir::hook::PARENT, move || {
                if name.exists() && !to.exists() {
                    std::fs::rename(&from, &to)?;
                    std::fs::create_dir(&from)?;
                    std::fs::write(&name, vec![1u8; 1 << 20])?;
                }
                Ok(())
            });
            a.put_blob(&hex, &at, bytes, &mut held).unwrap();
            hooks.clear(vk_fs::dir::hook::PARENT);
        }
        let real = aside.join(path.file_name().unwrap());
        assert_eq!(std::fs::read(&real).unwrap(), bytes);
        let blocks = std::os::unix::fs::MetadataExt::blocks(&std::fs::metadata(&real).unwrap());
        assert_eq!(a.used() - before, blocks * 512);
    }

    /// A project's directory replaced as a sweep has listed it: what expired in the one listed
    /// goes, and the rows of the one put in its place stay as they are.
    #[test]
    fn a_sweep_reads_and_removes_in_one_directory() {
        for kind in ["capabilities", "shares"] {
            let (dir, spec, hooks, a) = hooked(&format!("swept-{kind}"));
            let project = spec.root.join(kind).join("ab".repeat(16)).join("42");
            let aside = dir.join("aside");
            std::fs::create_dir_all(&project).unwrap();
            // Nothing a release reads, written long ago as the sweeps see it.
            std::fs::write(project.join("7.json"), b"expired").unwrap();
            let live = project.join("7.json");
            let (from, to, decoy) = (project.clone(), aside.clone(), live.clone());
            hooks.once(crate::layout::hook::LOCKED, move || {
                std::fs::rename(&from, &to)?;
                std::fs::create_dir(&from)?;
                std::fs::write(&decoy, b"[]")
            });
            let later = vk_peer::now_secs() * 2;
            match kind {
                "capabilities" => a.sweep_capabilities(later).unwrap(),
                _ => a.sweep_shares(later).unwrap(),
            };
            assert!(!aside.join("7.json").exists(), "{kind}");
            assert_eq!(std::fs::read(&live).unwrap(), b"[]", "{kind}");
        }
    }

    /// A sweep refused a directory of one project, or a whole instance's, sweeps the others
    /// before it fails.
    #[test]
    fn a_sweep_goes_past_a_symlink_among_its_directories() {
        for kind in ["capabilities", "shares"] {
            let (dir, spec, _, a) = hooked(&format!("swept-past-{kind}"));
            let kept = spec.root.join(kind);
            let instance = |n: u8| kept.join(format!("{n:02x}").repeat(16));
            let mut expired = Vec::new();
            // Around the symlinks, in whatever order they are listed.
            for project in [
                instance(1).join("1"),
                instance(1).join("3"),
                instance(3).join("1"),
            ] {
                std::fs::create_dir_all(&project).unwrap();
                expired.push(project.join("7.json"));
                std::fs::write(expired.last().unwrap(), b"expired").unwrap();
            }
            for link in [instance(1).join("2"), instance(2)] {
                std::os::unix::fs::symlink(&dir, link).unwrap();
            }
            let later = vk_peer::now_secs() * 2;
            let e = match kind {
                "capabilities" => a.sweep_capabilities(later),
                _ => a.sweep_shares(later),
            };
            assert!(format!("{:#}", e.unwrap_err()).contains("is a symlink"));
            for file in expired {
                assert!(!file.exists(), "{}", file.display());
            }
        }
    }

    /// A sweep keeps no project open past its turn: it gets through more of them than the
    /// process may have descriptors.
    #[test]
    fn a_sweep_takes_more_projects_than_descriptors() {
        // Alone: the limit is the process's.
        if vk_testchild::rerun_alone(
            "artifacts::tests::a_sweep_takes_more_projects_than_descriptors",
        ) {
            return;
        }
        let (_dir, spec, _, a) = hooked("swept-many");
        let instance = spec.root.join("shares").join("ab".repeat(16));
        let expired: Vec<_> = (0..100)
            .map(|n| instance.join(n.to_string()).join("7.json"))
            .collect();
        for file in &expired {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"expired").unwrap();
        }
        let lim = libc::rlimit {
            rlim_cur: 64,
            rlim_max: 1024,
        };
        // SAFETY: setrlimit only reads the struct passed.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) }, 0);
        a.sweep_shares(vk_peer::now_secs() * 2).unwrap();
        for file in &expired {
            assert!(!file.exists(), "{}", file.display());
        }
    }

    /// A symlink where a survey or a sweep looks for a directory fails it: passed over, what
    /// the store kept there would be missed.
    #[test]
    fn a_symlink_among_the_directories_surveyed_is_refused() {
        let (dir, spec, _, a) = hooked("survey-symlink");
        let gitlab = "ab".repeat(16);
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        for (at, survey) in [
            ("repos/completed", 0),
            ("repos/staging", 1),
            ("capabilities", 2),
            ("shares", 3),
        ] {
            let project = spec.root.join(at).join(&gitlab).join("42");
            // A pipeline's directory of the first two, a project's of the others.
            let link = if survey < 2 {
                project.join("7")
            } else {
                project
            };
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            let e = match survey {
                0 => a.revoke(&"0".repeat(64), "test").map(|_| ()),
                1 => a.read_project(&(gitlab.clone(), 42), 1).map(|_| ()),
                2 => a.sweep_capabilities(1).map(|_| ()),
                _ => a.sweep_shares(1).map(|_| ()),
            };
            let e = format!("{:#}", e.unwrap_err());
            assert!(
                e.contains(&format!("{} is a symlink", link.display())),
                "{at}: {e}"
            );
            std::fs::remove_file(&link).unwrap();
        }
        // A sweep's own directory: a symlink is no absent one either.
        let own = spec.root.join("shares");
        std::fs::remove_dir_all(&own).unwrap();
        std::os::unix::fs::symlink(&outside, &own).unwrap();
        assert!(a.sweep_shares(1).is_err());
    }

    /// The directory of the locks is not followed through a symlink, and a lock taken in one
    /// replaced meanwhile is refused: the store's other users lock in the one there now.
    #[test]
    fn a_lock_is_of_the_directory_of_locks_there_is() {
        let (dir, spec, hooks, a) = hooked("dirlocks-swapped");
        let lock = format!("{}/x", dirs::DIR_LOCKS);
        let (locks, aside) = (spec.root.join(dirs::DIR_LOCKS), dir.join("aside"));
        drop(a.store.flock_at(&lock, libc::LOCK_EX).unwrap());
        let (from, to) = (locks.clone(), aside.clone());
        hooks.once(crate::layout::hook::LOCKED, move || {
            std::fs::rename(&from, &to)?;
            std::fs::create_dir(&from)?;
            std::fs::write(from.join("x"), b"")
        });
        let e = a.store.flock_at(&lock, libc::LOCK_EX).err().unwrap();
        assert!(format!("{e:#}").contains("was replaced"), "{e:#}");
        std::fs::remove_dir_all(&locks).unwrap();
        std::os::unix::fs::symlink(&aside, &locks).unwrap();
        assert!(a.store.flock_at(&lock, libc::LOCK_EX).is_err());
        assert_eq!(std::fs::read_dir(&aside).unwrap().count(), 1);
    }

    /// The store's root replaced at any point of an upload and the publication of it: all of
    /// both is in the directory opened, whole, and what was put at its path is left alone.
    #[test]
    fn a_store_replaced_while_it_is_written_is_written_whole() {
        use batch::tests::{GITLAB, add, content, grant, job, run, sha, spec_at, top, upload};
        let write = |a: &Artifacts| {
            let ci = job(1, "main", true);
            assert_eq!(ci.gitlab, GITLAB);
            let file = upload(a, &ci, b"published bytes");
            let grants = [grant("release:iso/")];
            run(a, &top("iso"), "", &ci, &grants, &[add("a/file", &file)]).unwrap();
        };
        let over = |dir: &Path, hooks: &vk_fs::Hooks| {
            let _ = std::fs::remove_dir_all(dir);
            let spec = spec_at(dir);
            let root = vk_fs::Dir::create_all(&spec.root, 0o777).unwrap();
            let store = Store::new_in(std::sync::Arc::new(root.with_hooks(hooks.clone()))).unwrap();
            (Artifacts::over(&spec, store).unwrap(), spec)
        };
        let component = vk_fs::dir::hook::COMPONENT;
        let dir = tmp("replaced");
        // How many directories a write enters.
        let steps = {
            let hooks = vk_fs::Hooks::new();
            let (a, _) = over(&dir, &hooks);
            let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = seen.clone();
            hooks.on(component, move || {
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            });
            write(&a);
            seen.load(std::sync::atomic::Ordering::Relaxed)
        };
        assert!(steps > 10, "{steps}");
        for at in (0..steps).step_by(steps.div_ceil(24)) {
            let hooks = vk_fs::Hooks::new();
            let (a, spec) = over(&dir, &hooks);
            let moved = dir.join("moved");
            let (from, to, mut left) = (spec.root.clone(), moved.clone(), at);
            hooks.on(component, move || {
                if left == 0 {
                    std::fs::rename(&from, &to)?;
                    std::fs::create_dir_all(from.join("repos/publish"))?;
                    std::fs::write(from.join("repos/publish/decoy"), b"decoy")?;
                }
                left = left.wrapping_sub(1);
                Ok(())
            });
            write(&a);
            hooks.clear(component);
            drop(a);
            assert_eq!(
                crate::pooled_files(&spec.root),
                Vec::<PathBuf>::new(),
                "replaced at {at}"
            );
            assert_eq!(
                std::fs::read(spec.root.join("repos/publish/decoy")).unwrap(),
                b"decoy"
            );
            let tops = std::fs::read_dir(spec.root.join("repos/publish")).unwrap();
            assert_eq!(tops.count(), 1, "replaced at {at}");
            let again = ArtifactsSpec {
                root: moved,
                ..spec
            };
            let a = Artifacts::open(&again, &dir.join("image")).unwrap();
            assert_eq!(
                content(&a, &top("iso"), "a/file"),
                sha(b"published bytes"),
                "replaced at {at}"
            );
        }
    }

    /// Reservations held together never pass the cap; what is charged is what a blob takes on
    /// disk, and a reservation not charged is released.
    #[test]
    fn reservations_share_the_cap() {
        let dir = tmp("reserve");
        Store::new(dir.join("image")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 10 * BLOCK,
            publish: Vec::new(),
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        let held = a.reserve(6 * BLOCK, true).unwrap();
        assert_eq!(a.reserve(5 * BLOCK, true).err(), Some(WriteRefused::Full));
        let mut more = a.reserve(4 * BLOCK, true).unwrap();
        drop(held);
        more.charge(BLOCK).unwrap();
        drop(more);
        assert_eq!(a.used(), BLOCK);
        assert!(a.reserve(9 * BLOCK, false).is_ok());
        assert!(a.reserve(9 * BLOCK + 1, false).is_err());
        // A blob taking more than was held is charged whole, and refuses its write once that
        // passes the cap.
        let mut under = a.reserve(BLOCK, false).unwrap();
        assert_eq!(under.charge(10 * BLOCK), Err(WriteRefused::Full));
        drop(under);
        assert_eq!(a.used(), 11 * BLOCK);
        assert!(a.reserve(0, false).is_err());
    }

    /// A count that cannot read the store fails and keeps the last count.
    #[test]
    fn an_incomplete_count_keeps_the_last() {
        // SAFETY: a plain getter.
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads what the mode refuses
        }
        let dir = tmp("recount-fails");
        Store::new(dir.join("image")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 30,
            publish: Vec::new(),
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        a.store.put_blob(&vec![1u8; 3 * BLOCK as usize]).unwrap();
        a.recount().unwrap();
        let counted = a.used();
        assert!(counted > 0);
        let blobs = a.root().join("blobs/sha256");
        let mode = |m: u32| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&blobs, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o000);
        let failed = a.recount();
        mode(0o755);
        assert!(failed.is_err());
        assert_eq!(a.used(), counted);
    }

    /// A gc of the store by another process frees space the next refused reservation finds.
    #[test]
    fn a_refused_reservation_counts_again_after_a_gc_elsewhere() {
        let dir = tmp("recount");
        Store::new(dir.join("image")).unwrap();
        let root = dir.join("artifacts");
        let spec = ArtifactsSpec {
            root: root.clone(),
            cap: 64 * BLOCK,
            publish: Vec::new(),
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        let mut x = 1u64;
        let noise: Vec<u8> = (0..40 * BLOCK)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 56) as u8
            })
            .collect();
        a.store.put_blob(&noise).unwrap();
        a.recount().unwrap();
        assert!(a.used() >= 10 * BLOCK, "{}", a.used());
        let big = 64 * BLOCK - a.used() + BLOCK;
        assert_eq!(a.reserve(big, true).err(), Some(WriteRefused::Full));
        let policy = (Duration::ZERO, Duration::ZERO, false);
        gc_to(&mut Vec::new(), "vk-registry", &root, policy).unwrap();
        assert!(a.reserve(big, false).is_err(), "not counted under the lock");
        assert!(a.reserve(big, true).is_ok());
        assert_eq!(a.used(), 0);
    }

    /// Background work leaves a tenth of the cap to others, adds at most a tenth of the cap between
    /// two gcs, and leaves room on the disk for the copies. When background work is refused, the
    /// store is counted again only if a gc ran.
    #[test]
    fn background_work_leaves_a_margin() {
        let dir = tmp("reserve-spare");
        Store::new(dir.join("image")).unwrap();
        let root = dir.join("artifacts");
        let spec = ArtifactsSpec {
            root: root.clone(),
            cap: 100 * BLOCK,
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        let spare = |blocks: u64| a.reserve_spare(blocks * BLOCK).unwrap();
        let why = |blocks: u64| spare(blocks).err();
        assert_eq!(why(11), Some(NoSpare::TooMuch));
        assert_eq!(why(10), None);
        assert_eq!(a.usage().reserved, 0);

        // The margin is exact to the block, and the room held by an upload under way counts.
        let upload = a.reserve(81 * BLOCK, true).unwrap();
        assert_eq!((why(9), why(10)), (None, Some(NoSpare::Cap)));
        drop(upload);

        // Only the 4 blocks stored count as added, not the 2 others that were held.
        spare(6).unwrap().charge(4 * BLOCK).unwrap();
        a.reserve(BLOCK, true).unwrap().charge(BLOCK).unwrap();
        assert_eq!((why(6), why(7)), (None, Some(NoSpare::SinceGc)));
        // The store holds none of these blocks: a new count would have found 0.
        assert_eq!(a.used(), 5 * BLOCK);
        assert!(!a.recount_if_stale());
        // A new count without a gc does not let background work add more.
        a.recount().unwrap();
        assert_eq!((a.used(), why(7)), (0, Some(NoSpare::SinceGc)));
        let policy = (Duration::ZERO, Duration::ZERO, false);
        gc_to(&mut Vec::new(), "vk-registry", &root, policy).unwrap();
        assert_eq!(why(10), None);
        // What is added right after a gc counts, even if nothing was refused since that gc.
        gc_to(&mut Vec::new(), "vk-registry", &root, policy).unwrap();
        spare(8).unwrap().charge(8 * BLOCK).unwrap();
        assert_eq!((why(2), why(3)), (None, Some(NoSpare::SinceGc)));
        gc_to(&mut Vec::new(), "vk-registry", &root, policy).unwrap();
        assert_eq!(why(10), None);

        // The disk must also keep room for all that the copies may take.
        let copies = rebuild::copies::Bounds::default().bytes;
        let free = |blocks: u64| {
            *a.copies.beside.lock().unwrap() = Some(copies + blocks * BLOCK);
        };
        free(9);
        assert_eq!((why(9), why(10)), (None, Some(NoSpare::Disk)));
        let _upload = a.reserve(BLOCK, true).unwrap();
        assert_eq!((why(8), why(9)), (None, Some(NoSpare::Disk)));
    }

    /// Uploads and background work that race for the last room under the cap never exceed the cap
    /// together.
    #[test]
    fn background_work_races_with_uploads() {
        let dir = tmp("reserve-race");
        Store::new(dir.join("image")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 100 * BLOCK,
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        // Nine uploads of 11 blocks take all but one block of the cap.
        let start = std::sync::Barrier::new(17);
        let held = |held| {
            assert!(a.usage().reserved <= 100 * BLOCK);
            std::thread::yield_now();
            drop(held);
        };
        std::thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    start.wait();
                    for _ in 0..2000 {
                        held(a.reserve(11 * BLOCK, false).ok());
                    }
                });
            }
            start.wait();
            for _ in 0..2000 {
                held(a.reserve_spare(3 * BLOCK).unwrap().ok());
            }
        });
        assert_eq!(a.usage().reserved, 0);
    }

    /// A hand-over refuses new writes, waits for those under way, and gives up past its wait.
    #[test]
    fn a_hand_over_waits_for_the_writes_under_way() {
        let dir = tmp("handover");
        Store::new(dir.join("image")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 20,
            publish: Vec::new(),
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        let w = a.writing().unwrap();
        assert!(!a.stop_writes(Duration::from_millis(50)), "one under way");
        assert_eq!(a.writing().err(), Some(WriteRefused::HandingOver));
        assert!(a.handing_over());
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                drop(w);
            });
            assert!(a.stop_writes(Duration::from_secs(10)));
        });
        a.resume_writes();
        assert!(a.writing().is_ok());
    }

    #[test]
    fn gc_collects_the_artifact_store_on_its_own() {
        let dir = tmp("gc");
        let root = dir.join("artifacts");
        let mut out = Vec::new();
        let policy = (Duration::ZERO, Duration::ZERO, false);
        gc_to(&mut out, "vk-registry", &root, policy).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("no artifact store here"));
        assert!(!root.exists());
        let store = Store::new(root.clone()).unwrap();
        let unreferenced = store.put_blob(b"left behind").unwrap();
        out.clear();
        gc_to(&mut out, "vk-registry", &root, policy).unwrap();
        let out = String::from_utf8_lossy(&out);
        assert!(out.contains("(artifacts)"), "{out}");
        assert!(!store.has_blob(crate::digest_hex(&unreferenced).unwrap()));
    }
}
