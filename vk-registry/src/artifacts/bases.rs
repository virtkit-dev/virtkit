//! Bases: directories or files a job may read, whose chunks a probe reports present and a
//! completion takes without an upload. A base's chunk set is cached by the tree (or file) it
//! was computed from and the revocation generation; the oldest sets are evicted as the cache
//! fills.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use anyhow::Result;

use super::Artifacts;
use super::dirs::Resolved;
use super::objects::{Kind, ObjectRef};
use crate::digest_hex;

/// The most bases one probe or completion names.
pub const MAX_BASES: usize = 16;

/// The most chunks one base's set holds: 4 TiB at FastCDC's average chunk.
pub const MAX_BASE_CHUNKS: usize = 1 << 20;

/// The most chunks the cache keeps, all sets together, a set counting at least one; the
/// oldest sets go first.
const CACHED_CHUNKS: usize = 4 << 20;

/// The most sets the cache keeps, however small.
const CACHED_SETS: usize = 1024;

/// A base's chunks: the raw sha256 of each chunk of every unrevoked file it reaches, those a
/// revocation blocked left out.
#[derive(Debug, Default)]
pub struct ChunkSet(HashSet<[u8; 32]>);

impl ChunkSet {
    /// Whether it holds the chunk `digest` (`sha256:<hex>`).
    pub fn holds(&self, digest: &str) -> bool {
        raw(digest).is_some_and(|r| self.0.contains(&r))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The set of `digests`, as tests name a base's chunks.
    #[cfg(test)]
    pub(crate) fn of<S: AsRef<str>>(digests: &[S]) -> ChunkSet {
        ChunkSet(digests.iter().filter_map(|d| raw(d.as_ref())).collect())
    }

    /// What it costs the cache: its chunks, and one for an empty set.
    fn cost(&self) -> usize {
        self.0.len().max(1)
    }
}

/// `digest`'s 32 bytes, if it is `sha256:<64 hex digits>`.
fn raw(digest: &str) -> Option<[u8; 32]> {
    let hex = digest_hex(digest)?;
    let mut out = [0u8; 32];
    for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

/// What a set is cached by: the object it was computed from, and the revocation generation.
type Key = (String, u64);

/// Computed sets, by key, and the sets being computed.
pub(crate) struct BaseCache {
    cached: Mutex<Cached>,
    /// A lock for each key being computed: whoever asks for it meanwhile waits for that
    /// computation rather than repeating it.
    building: Mutex<HashMap<Key, Arc<Mutex<()>>>>,
    /// The most chunks kept, all sets together.
    limit: usize,
    /// The most sets kept.
    sets: usize,
}

#[derive(Default)]
struct Cached {
    sets: HashMap<Key, Arc<ChunkSet>>,
    /// The keys, oldest first.
    order: VecDeque<Key>,
    /// What the sets cost, all together ([`ChunkSet::cost`]).
    cost: usize,
}

impl Default for BaseCache {
    fn default() -> Self {
        BaseCache {
            cached: Mutex::default(),
            building: Mutex::default(),
            limit: CACHED_CHUNKS,
            sets: CACHED_SETS,
        }
    }
}

impl BaseCache {
    fn get(&self, key: &Key) -> Option<Arc<ChunkSet>> {
        let cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        cached.sets.get(key).cloned()
    }

    fn put(&self, key: Key, set: Arc<ChunkSet>) {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if cached.sets.contains_key(&key) {
            return;
        }
        cached.cost += set.cost();
        cached.order.push_back(key.clone());
        cached.sets.insert(key, set);
        while (cached.cost > self.limit || cached.sets.len() > self.sets) && cached.sets.len() > 1 {
            let Some(oldest) = cached.order.pop_front() else {
                break;
            };
            if let Some(gone) = cached.sets.remove(&oldest) {
                cached.cost -= gone.cost();
            }
        }
    }

    /// Serialize cache misses for each key. Waiters reuse the cached result if available.
    /// Only successful computations that return a set populate the cache.
    fn get_or_compute(
        &self,
        key: Key,
        compute: impl FnOnce() -> Result<Option<ChunkSet>>,
    ) -> Result<Option<Arc<ChunkSet>>> {
        if let Some(set) = self.get(&key) {
            return Ok(Some(set));
        }
        let gate = {
            let mut building = self.building.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(building.entry(key.clone()).or_default())
        };
        let computed = {
            let _turn = gate.lock().unwrap_or_else(|e| e.into_inner());
            match self.get(&key) {
                Some(set) => Ok(Some(set)),
                None => compute().map(|set| {
                    set.map(|set| {
                        let set = Arc::new(set);
                        self.put(key.clone(), Arc::clone(&set));
                        set
                    })
                }),
            }
        };
        drop(gate);
        // The last of the callers that shared the lock takes it away.
        let mut building = self.building.lock().unwrap_or_else(|e| e.into_inner());
        if building
            .get(&key)
            .is_some_and(|g| Arc::strong_count(g) == 1)
        {
            building.remove(&key);
        }
        computed
    }
}

impl Artifacts {
    /// The chunks of what `resolved` names, a directory or a file, as the revocation list
    /// stands now: from the cache when a set of that object and generation is there, else
    /// computed, once however many ask at a time. `None` past [`MAX_BASE_CHUNKS`].
    pub fn base_chunks(&self, resolved: &Resolved) -> Result<Option<Arc<ChunkSet>>> {
        let revocations = self.revocations()?;
        let object = match resolved {
            Resolved::Dir(tree) => tree,
            Resolved::File(entry) => &entry.object,
        };
        let key = (object.digest.clone(), revocations.generation());
        self.bases.get_or_compute(key, || {
            let mut set = ChunkSet::default();
            let mut files = HashSet::new();
            let within = match resolved {
                Resolved::Dir(tree) => {
                    self.tree_chunks(tree, &revocations, &mut files, &mut set)?
                }
                Resolved::File(entry) => {
                    self.file_chunks(&entry.object, &revocations, &mut files, &mut set)?
                }
            };
            Ok(within.then_some(set))
        })
    }

    fn tree_chunks(
        &self,
        tree: &ObjectRef,
        revocations: &super::revoke::Revocations,
        files: &mut HashSet<String>,
        set: &mut ChunkSet,
    ) -> Result<bool> {
        for e in self.entries(tree)? {
            let within = match e.kind {
                Kind::File(_) => self.file_chunks(&e.object, revocations, files, set)?,
                Kind::Dir(_) => self.tree_chunks(&e.object, revocations, files, set)?,
                // What a link leads to is in the directory too, or outside the base.
                Kind::Link { .. } => true,
            };
            if !within {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn file_chunks(
        &self,
        file: &ObjectRef,
        revocations: &super::revoke::Revocations,
        files: &mut HashSet<String>,
        set: &mut ChunkSet,
    ) -> Result<bool> {
        if !files.insert(file.digest.clone()) {
            return Ok(true);
        }
        let (info, chunks) = self.file(file)?;
        if revocations.revoked(&info.sha256) {
            return Ok(true);
        }
        for c in chunks {
            if revocations.blocked(&c.digest) {
                continue;
            }
            if let Some(r) = raw(&c.digest) {
                set.0.insert(r);
            }
            if set.0.len() > MAX_BASE_CHUNKS {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_is_held_by_its_bytes() {
        let d = format!("sha256:{}", "ab".repeat(32));
        let mut set = ChunkSet::default();
        set.0.insert(raw(&d).unwrap());
        assert!(set.holds(&d));
        assert!(!set.holds(&format!("sha256:{}", "cd".repeat(32))));
        assert!(!set.holds("sha256:ab"));
        assert!(!set.holds(&"ab".repeat(32)));
    }

    #[test]
    fn the_cache_keeps_the_newest_sets() {
        let cache = BaseCache {
            limit: 10,
            ..BaseCache::default()
        };
        let big = |n: usize| {
            let mut s = ChunkSet::default();
            for i in 0..n {
                let mut r = [0u8; 32];
                r[..8].copy_from_slice(&(i as u64).to_le_bytes());
                s.0.insert(r);
            }
            Arc::new(s)
        };
        let key = |d: &str, g| (d.to_string(), g);
        cache.put(key("a", 0), big(6));
        cache.put(key("b", 0), big(5));
        assert!(cache.get(&key("a", 0)).is_none(), "evicted");
        assert!(cache.get(&key("b", 0)).is_some());
        assert!(cache.get(&key("b", 1)).is_none(), "per generation");
        // Empty sets count too, and no more sets are kept than the cache takes.
        let cache = BaseCache {
            sets: 3,
            ..BaseCache::default()
        };
        for i in 0..10 {
            cache.put(key(&i.to_string(), 0), big(0));
        }
        let cached = cache.cached.lock().unwrap();
        assert_eq!((cached.sets.len(), cached.order.len()), (3, 3));
        assert_eq!(cached.cost, 3);
        assert!(cached.sets.contains_key(&key("9", 0)));
    }

    /// Callers asking for one set at once compute it once; the others take it from the cache.
    #[test]
    fn concurrent_askers_compute_a_set_once() {
        let cache = BaseCache::default();
        let computed = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let set = cache
                        .get_or_compute(("t".into(), 0), || {
                            computed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            std::thread::sleep(std::time::Duration::from_millis(50));
                            Ok(Some(ChunkSet::of(&[format!("sha256:{}", "ab".repeat(32))])))
                        })
                        .unwrap()
                        .unwrap();
                    assert_eq!(set.len(), 1);
                });
            }
        });
        assert_eq!(computed.into_inner(), 1);
        assert!(cache.building.lock().unwrap().is_empty());
    }
}
