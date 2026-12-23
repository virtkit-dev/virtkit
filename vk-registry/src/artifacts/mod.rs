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
pub mod delegations;
pub mod dirs;
pub mod dist;
pub(crate) mod durable;
mod edit;
pub mod exports;
pub mod files;
mod handles;
pub mod handoffs;
pub(crate) mod import;
pub mod maintenance;
pub mod objects;
pub(crate) mod pack;
pub mod policy;
pub mod quota;
pub mod revoke;
pub(crate) mod routes;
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
    /// The delegation files read lately.
    delegations: delegations::Cache,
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
    /// The blob directories, shards or pools, whose entries this handle synced, by identity:
    /// a blob published into one needs no directory synced on its way ([`Artifacts::durable_dir`]).
    durable_dirs: Mutex<std::collections::HashSet<(u64, u64)>>,
}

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
        check_roots(image_root, &spec.root)?;
        let store = Store::new(spec.root.clone())?.with_stored_frames(StoredFrames::Served);
        // Again, now that the root exists to be resolved.
        check_roots(image_root, &spec.root)?;
        durable::sync_chain(store.root.shown())?;
        let mut durable_dirs = std::collections::HashSet::new();
        if store.is_sharded() {
            durable::sync_existing(&store.root.join(crate::layout::LAYOUT_FILE))?;
            durable_dirs = make_shards(&store.root)?;
        }
        for dir in ["blobs/sha256", "blobs/zstd", "repos", "uploads"] {
            durable::sync_existing(&store.root.join(dir))?;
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
            delegations: delegations::Cache::default(),
            quota: quota::Tracker::new(spec.quota),
            usage: Mutex::new(Usage {
                used: 0,
                reserved: 0,
                counted: Instant::now(),
                stamp: None,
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
            delegations: delegations::Cache::default(),
            quota: quota::Tracker::default(),
            usage: Mutex::new(Usage {
                used: 0,
                reserved: 0,
                counted: Instant::now(),
                stamp: None,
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
        })
    }

    /// Make the blob directory `dir` (relative to the store root) durable if this handle has
    /// not synced its entry: made at open, or by a writer since, which may not have synced it
    /// yet when another finds it there.
    pub(crate) fn durable_dir(&self, dir: &Path) -> Result<()> {
        let known = |dir: &Path| {
            self.store
                .root
                .at(dir)
                .stat()
                .ok()
                .filter(vk_fs::Stat::is_dir)
                .map(|m| (m.dev, m.ino))
        };
        let durable = |i| {
            self.durable_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&i)
        };
        if known(dir).is_some_and(durable) {
            return Ok(());
        }
        durable::mkdirs(&self.store.root, dir)?;
        if let Some(i) = known(dir) {
            self.durable_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(i);
        }
        Ok(())
    }

    /// What the directory `dir`, relative to the store's root, holds: its directories only
    /// when `dirs_only`. Each relative to the store's root too.
    pub(super) fn listed(&self, dir: &Path, dirs_only: bool) -> Result<Vec<PathBuf>> {
        let listing = || format!("reading {}", self.store.root.at(dir));
        let opened = self.store.root.dir(dir).with_context(listing)?;
        let mut names = Vec::new();
        for e in opened.entries().with_context(listing)? {
            let e = e.with_context(listing)?;
            if !dirs_only || e.kind() == vk_fs::Kind::Dir {
                names.push(dir.join(e.name()));
            }
        }
        Ok(names)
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

    /// A reservation of nothing whose writes may pass the cap, charged all the same: for the
    /// few small objects compacting a history writes, so that a full store can still drop
    /// what it no longer keeps.
    pub(crate) fn past_cap(&self) -> Reservation<'_> {
        Reservation {
            artifacts: self,
            bytes: 0,
            past_cap: true,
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

    /// Compact the publication histories and drop the expired delegations and handles, then
    /// collect the store as the image store's gc does, with no prefix window: every artifact
    /// tag carries `keep` or `expires`. Then count what is left. A dry run compacts and drops
    /// nothing.
    pub fn gc(&self, retention: Duration, grace: Duration, dry_run: bool) -> Result<GcReport> {
        if !dry_run {
            self.compact_histories(vk_peer::now_secs())?;
        }
        let swept = dry_run || self.swept_delegations(false);
        let report = self.store.gc(retention, grace, dry_run)?;
        if !swept {
            self.swept_delegations(true);
        }
        if !dry_run {
            stamp_gc(&self.store);
            self.recount()?;
        }
        Ok(report)
    }

    /// Drop the expired delegations and handles, and say whether all that could go did. Nothing the
    /// collection of blobs keeps hangs on them, so a failure, as of a store too full to
    /// rewrite a file, is logged and leaves the collection to free the room: `again` is the
    /// try after it.
    fn swept_delegations(&self, again: bool) -> bool {
        let now = vk_peer::now_secs();
        // Each on its own: one kind's failure keeps no other's expired handles.
        let swept = [
            ("delegations", self.sweep_delegations(now)),
            ("capabilities", self.sweep_capabilities(now)),
            ("handoff tickets", self.sweep_tickets(now)),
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
                &self.store.root.shown().join(sub),
                self.store.is_sharded(),
            )?);
        }
        let mut u = self.usage();
        u.used = used;
        u.counted = Instant::now();
        u.stamp = stamp;
        Ok(())
    }
}

/// Every shard of both pools of the sharded store at `root`, made if missing and its entry
/// synced: a blob published into one then needs no directory made or synced on its way.
/// Returns their identities.
fn make_shards(root: &vk_fs::Dir) -> Result<std::collections::HashSet<(u64, u64)>> {
    let mut made = std::collections::HashSet::new();
    for sub in ["blobs/sha256", "blobs/zstd"] {
        let pool = root
            .dir(Path::new(sub))
            .with_context(|| format!("opening {}", root.shown().join(sub).display()))?;
        for b in 0..=u8::MAX {
            let name = format!("{b:02x}");
            let shard = pool
                .dir_or_create(Path::new(&name), 0o777)
                .with_context(|| format!("creating {}", pool.shown().join(&name).display()))?;
            let m = shard
                .dir()
                .stat()
                .with_context(|| format!("reading {}", shard.dir().shown().display()))?;
            made.insert((m.dev, m.ino));
        }
        durable::sync_dir(&pool)?;
    }
    Ok(made)
}

/// The bytes the files of the pool directory `dir` take on disk, its shards' when `sharded`;
/// 0 for a missing `dir`.
fn allocated(dir: &Path, sharded: bool) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    let mut bytes = 0u64;
    crate::layout::each_entry(dir, crate::layout::Pool::Blobs, sharded, true, |e| {
        let m = e
            .dirent
            .metadata()
            .with_context(|| format!("reading {}", e.dirent.path().display()))?;
        if m.is_file() {
            bytes = bytes.saturating_add(m.blocks().saturating_mul(512));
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

/// `vk-registry gc` on the artifact store at `root`, writing its summary to `out`.
pub fn gc_to(
    out: &mut impl std::io::Write,
    cmd: &str,
    root: &Path,
    (retention, grace, dry_run): (Duration, Duration, bool),
) -> Result<()> {
    let Some(store) = Store::open(root)? else {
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
        let swept = a.swept_delegations(false);
        let r = a.store.gc(retention, grace, dry_run)?;
        if !swept {
            a.swept_delegations(true);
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
