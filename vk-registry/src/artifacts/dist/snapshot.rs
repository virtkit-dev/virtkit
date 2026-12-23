//! Look up a tree by digest or a ref's latest publication by stamp. Check the current
//! tree first, then scan retained history newest first. Cache results per record.

use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::Result;

use super::listing::Budget;
use crate::artifacts::objects::{HISTORY_WINDOW, ObjectRef, Published, Record, Stamp, Superseded};

/// The most answers kept per cache.
pub const SNAPSHOT_CACHE: usize = 1024;
/// The longest `ref` a query names: a longer one cannot have been stamped.
pub const MAX_QUERY_REF: usize = crate::artifacts::objects::MAX_STAMP;

/// Earliest supersession time still served at `now`, inclusive as in history pruning.
pub fn horizon(now: u64) -> u64 {
    now.saturating_sub(HISTORY_WINDOW.as_secs())
}

/// A tree a scan found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub tree: ObjectRef,
    /// When it was superseded; `None` for the record's current tree.
    pub superseded: Option<u64>,
    /// Who made it current, for a ref's publication.
    pub published: Option<Published>,
}

impl Found {
    /// Whether it is still served at `now`.
    fn live(&self, now: u64) -> bool {
        self.superseded.is_none_or(|at| at >= horizon(now))
    }
}

/// What a scan returns.
#[derive(Debug, PartialEq, Eq)]
pub enum Scan {
    Found(Found),
    /// Nothing in the window answers.
    None,
    /// The budget ran out first.
    OutOfTime,
}

/// A cached answer.
#[derive(Clone, Debug)]
enum Cached {
    Hit(Found),
    /// A complete scan down to `horizon` found nothing.
    Miss {
        horizon: u64,
    },
    /// A scan stopped by the budget: the shards before `next`, newest first, hold no answer.
    Resume {
        next: usize,
        horizon: u64,
    },
}

type Key = (String, String, String);

/// Cache by directory, record digest and query. A history change changes the key.
/// Recheck expiry on every hit. Evict the least recently used miss first, then the
/// least recently used entry. This protects scan progress from a stream of misses.
pub struct Cache {
    answers: Mutex<Answers>,
    capacity: usize,
}

#[derive(Default)]
struct Answers {
    map: HashMap<Key, (Cached, u64)>,
    /// Counts uses: an answer's is when it was last used.
    clock: u64,
}

impl Default for Cache {
    fn default() -> Self {
        Cache::with_capacity(SNAPSHOT_CACHE)
    }
}

impl Cache {
    fn with_capacity(capacity: usize) -> Self {
        Cache {
            answers: Mutex::default(),
            capacity,
        }
    }

    fn get(&self, key: &Key) -> Option<Cached> {
        let mut answers = self.answers.lock().unwrap_or_else(|e| e.into_inner());
        answers.clock += 1;
        let clock = answers.clock;
        let (cached, used) = answers.map.get_mut(key)?;
        *used = clock;
        Some(cached.clone())
    }

    fn put(&self, key: Key, value: Cached) {
        let mut answers = self.answers.lock().unwrap_or_else(|e| e.into_inner());
        answers.clock += 1;
        let clock = answers.clock;
        if answers.map.len() >= self.capacity && !answers.map.contains_key(&key) {
            let evicted = answers
                .map
                .iter()
                .min_by_key(|(_, (cached, used))| (!matches!(cached, Cached::Miss { .. }), *used))
                .map(|(k, _)| k.clone());
            if let Some(k) = evicted {
                answers.map.remove(&k);
            }
        }
        answers.map.insert(key, (value, clock));
    }
}

/// What a scan decides of one tree.
enum Decision {
    Take(Option<Published>),
    /// No tree past this one can answer.
    Stop,
    Next,
}

/// Check the current tree on a fresh scan. Read one shard at a time within the window,
/// counting `start` from the newest shard. Stop when `decide` accepts or rules out a
/// match. Check the budget only between shards so each call makes progress. On timeout,
/// return the index of the next unread shard.
fn scan(
    record: &Record,
    start: usize,
    now: u64,
    budget: &Budget,
    mut read: impl FnMut(&ObjectRef) -> Result<Vec<Superseded>>,
    mut decide: impl FnMut(&ObjectRef, &Stamp, bool) -> Decision,
) -> Result<Result<Option<Found>, usize>> {
    if start == 0 {
        match decide(&record.current, &record.published, true) {
            Decision::Take(published) => {
                return Ok(Ok(Some(Found {
                    tree: record.current.clone(),
                    superseded: None,
                    published,
                })));
            }
            Decision::Stop => return Ok(Ok(None)),
            Decision::Next => {}
        }
    }
    let horizon = horizon(now);
    for (i, shard) in record.history.iter().rev().enumerate().skip(start) {
        if shard.newest < horizon {
            break;
        }
        if i > start && budget.spent() {
            return Ok(Err(i));
        }
        for t in read(&shard.shard)?.iter().rev() {
            if t.at < horizon {
                continue;
            }
            match decide(&t.tree, &t.published, false) {
                Decision::Take(published) => {
                    return Ok(Ok(Some(Found {
                        tree: t.tree.clone(),
                        superseded: Some(t.at),
                        published,
                    })));
                }
                Decision::Stop => return Ok(Ok(None)),
                Decision::Next => {}
            }
        }
    }
    Ok(Ok(None))
}

/// Reuse live hits. A cached miss or resume point applies only if the window's start
/// has stayed the same or advanced since the scan.
fn cached_scan(
    cache: &Cache,
    key: (String, String, String),
    record: &Record,
    now: u64,
    budget: &Budget,
    read: impl FnMut(&ObjectRef) -> Result<Vec<Superseded>>,
    decide: impl FnMut(&ObjectRef, &Stamp, bool) -> Decision,
) -> Result<Scan> {
    let horizon = horizon(now);
    let start = match cache.get(&key) {
        Some(Cached::Hit(found)) if found.live(now) => return Ok(Scan::Found(found)),
        // An expired hit: nothing newer answered, and it no longer does.
        Some(Cached::Hit(_)) => return Ok(Scan::None),
        Some(Cached::Miss { horizon: h }) if h <= horizon => return Ok(Scan::None),
        Some(Cached::Resume { next, horizon: h }) if h <= horizon => next,
        // Scanned for a later horizon than this one, as a clock stepped back: again.
        _ => 0,
    };
    Ok(match scan(record, start, now, budget, read, decide)? {
        Ok(Some(found)) => {
            cache.put(key, Cached::Hit(found.clone()));
            Scan::Found(found)
        }
        Ok(None) => {
            cache.put(key, Cached::Miss { horizon });
            Scan::None
        }
        Err(next) => {
            cache.put(key, Cached::Resume { next, horizon });
            Scan::OutOfTime
        }
    })
}

/// The tree of digest `digest` that `record` (of digest `record_digest`, for directory
/// `repo`) serves at `now`: its current tree, or one it superseded within the window.
#[allow(clippy::too_many_arguments)]
pub fn select(
    cache: &Cache,
    repo: &str,
    record_digest: &str,
    record: &Record,
    digest: &str,
    now: u64,
    budget: &Budget,
    read: impl FnMut(&ObjectRef) -> Result<Vec<Superseded>>,
) -> Result<Scan> {
    if record.current.digest == digest {
        return Ok(Scan::Found(Found {
            tree: record.current.clone(),
            superseded: None,
            published: None,
        }));
    }
    let key = (
        repo.to_string(),
        record_digest.to_string(),
        digest.to_string(),
    );
    cached_scan(cache, key, record, now, budget, read, |tree, _, _| {
        if tree.digest == digest {
            Decision::Take(None)
        } else {
            Decision::Next
        }
    })
}

/// A ref's publication asked after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Want {
    pub project_id: u64,
    /// `refs/heads/<branch>` or `refs/tags/<tag>`.
    pub git_ref: String,
    pub gitlab: Option<String>,
}

impl Want {
    /// What the query `?ref=&project=[&gitlab=]` asks: `None` without `ref`, an error for a
    /// `ref` without a decimal `project`. A `ref` not under `refs/heads/` or `refs/tags/` is a
    /// branch name.
    pub fn of_query(query: Option<&str>) -> Result<Option<Want>, &'static str> {
        let query = query.unwrap_or("");
        let Some(git_ref) = crate::query_param(query, "ref") else {
            return Ok(None);
        };
        let project = crate::query_param(query, "project").ok_or("ref needs project")?;
        if project.is_empty() || project.len() > 20 || !project.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("project is not a project ID");
        }
        let project_id = project.parse().map_err(|_| "project is not a project ID")?;
        if git_ref.is_empty() {
            return Err("ref is empty");
        }
        if git_ref.len() > MAX_QUERY_REF {
            return Err("ref is too long");
        }
        let git_ref = if git_ref.starts_with("refs/heads/") || git_ref.starts_with("refs/tags/") {
            git_ref
        } else {
            format!("refs/heads/{git_ref}")
        };
        let gitlab = match crate::query_param(query, "gitlab") {
            Some(g) if !vk_hub_proto::valid_id(&g) => return Err("gitlab is not an instance ID"),
            g => g,
        };
        Ok(Some(Want {
            project_id,
            git_ref,
            gitlab,
        }))
    }

    fn matches(&self, p: &Published) -> bool {
        p.project_id == self.project_id
            && p.git_ref == self.git_ref
            && self.gitlab.as_ref().is_none_or(|g| *g == p.gitlab)
    }

    fn key(&self) -> String {
        format!(
            "{}\n{}\n{}",
            self.project_id,
            self.git_ref,
            self.gitlab.as_deref().unwrap_or("")
        )
    }
}

/// The tree the last publication `want` names made current, if `record` still serves it at
/// `now`: the newest tree stamped by it, unless a tree of unknown stamp comes first, which
/// may hide a newer one.
#[allow(clippy::too_many_arguments)]
pub fn published(
    cache: &Cache,
    repo: &str,
    record_digest: &str,
    record: &Record,
    want: &Want,
    now: u64,
    budget: &Budget,
    read: impl FnMut(&ObjectRef) -> Result<Vec<Superseded>>,
) -> Result<Scan> {
    let key = (
        repo.to_string(),
        record_digest.to_string(),
        format!("published\n{}", want.key()),
    );
    cached_scan(
        cache,
        key,
        record,
        now,
        budget,
        read,
        |_, stamp, _| match stamp {
            Stamp::By(p) if want.matches(p) => Decision::Take(Some(p.clone())),
            Stamp::Unknown => Decision::Stop,
            _ => Decision::Next,
        },
    )
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use super::*;
    use crate::artifacts::objects::{HistoryRef, INDEX, Retention, TREE, TreeTotals};

    const DAY: u64 = 24 * 3600;

    fn tree(n: u64) -> ObjectRef {
        ObjectRef {
            media_type: TREE.into(),
            digest: format!("sha256:{n:064x}"),
            size: 1,
        }
    }

    fn by(project_id: u64, git_ref: &str, gitlab: &str) -> Stamp {
        Stamp::By(Published {
            gitlab: gitlab.repeat(32),
            project_id,
            git_ref: git_ref.into(),
            sha: None,
            pipeline: 1,
            job_id: 1,
            at: 0,
        })
    }

    /// A record whose current tree is `current`, with shards of `(tree, at, stamp)`, oldest
    /// first; each shard is named by its index.
    struct History {
        record: Record,
        shards: Vec<Vec<Superseded>>,
    }

    fn history(current: (u64, Stamp), shards: Vec<Vec<(u64, u64, Stamp)>>) -> History {
        let shards: Vec<Vec<Superseded>> = shards
            .into_iter()
            .map(|s| {
                s.into_iter()
                    .map(|(n, at, published)| Superseded {
                        tree: tree(n),
                        at,
                        released: Default::default(),
                        published,
                    })
                    .collect()
            })
            .collect();
        let refs = shards
            .iter()
            .enumerate()
            .map(|(i, s)| HistoryRef {
                shard: ObjectRef {
                    media_type: INDEX.into(),
                    digest: format!("shard{i}"),
                    size: 1,
                },
                oldest: s.iter().map(|t| t.at).min().unwrap(),
                newest: s.iter().map(|t| t.at).max().unwrap(),
                released: Default::default(),
            })
            .collect();
        History {
            record: Record {
                current: tree(current.0),
                totals: TreeTotals::default(),
                history: refs,
                retention: Retention::Keep,
                owner: None,
                ref_owner: None,
                sealer: None,
                received: None,
                published: current.1,
            },
            shards,
        }
    }

    impl History {
        fn reader<'a>(
            &'a self,
            reads: &'a Cell<usize>,
        ) -> impl FnMut(&ObjectRef) -> Result<Vec<Superseded>> + 'a {
            move |r| {
                reads.set(reads.get() + 1);
                let i: usize = r.digest.strip_prefix("shard").unwrap().parse().unwrap();
                Ok(self.shards[i].clone())
            }
        }

        fn select(
            &self,
            cache: &Cache,
            digest: u64,
            now: u64,
            budget: &Budget,
            reads: &Cell<usize>,
        ) -> Scan {
            select(
                cache,
                "repo",
                "record",
                &self.record,
                &tree(digest).digest,
                now,
                budget,
                self.reader(reads),
            )
            .unwrap()
        }

        fn published(&self, cache: &Cache, want: &Want, now: u64, budget: &Budget) -> Option<u64> {
            let reads = Cell::new(0);
            match published(
                cache,
                "repo",
                "record",
                &self.record,
                want,
                now,
                budget,
                self.reader(&reads),
            )
            .unwrap()
            {
                Scan::Found(f) => Some(u64::from_str_radix(&f.tree.digest[7..], 16).unwrap()),
                Scan::None => None,
                Scan::OutOfTime => panic!("out of time"),
            }
        }
    }

    fn found(scan: Scan) -> Option<(u64, Option<u64>)> {
        match scan {
            Scan::Found(f) => Some((
                u64::from_str_radix(&f.tree.digest[7..], 16).unwrap(),
                f.superseded,
            )),
            Scan::None => None,
            Scan::OutOfTime => panic!("out of time"),
        }
    }

    fn ample() -> Budget {
        Budget::unspent()
    }

    #[test]
    fn a_snapshot_is_served_for_a_day() {
        let now = 100 * DAY;
        let h = history(
            (9, Stamp::None),
            vec![
                vec![(1, now - DAY - 1, Stamp::None), (2, now - DAY, Stamp::None)],
                vec![
                    (3, now - 23 * 3600, Stamp::None),
                    (1, now - 3600, Stamp::None),
                ],
                vec![(4, now - 60, Stamp::None), (5, now - 60, Stamp::None)],
            ],
        );
        let reads = Cell::new(0);
        let at = |d: u64| found(h.select(&Cache::default(), d, now, &ample(), &reads));
        assert_eq!(at(9), Some((9, None)));
        // exactly 24 h is still served, a second more is not
        assert_eq!(at(2), Some((2, Some(now - DAY))));
        assert_eq!(at(3), Some((3, Some(now - 23 * 3600))));
        // superseded twice: the newest time counts
        assert_eq!(at(1), Some((1, Some(now - 3600))));
        // equal times
        assert_eq!(
            (at(4), at(5)),
            (Some((4, Some(now - 60))), Some((5, Some(now - 60))))
        );
        assert_eq!(at(7), None);
        // the first one, superseded only once a day and a second ago
        let h = history(
            (9, Stamp::None),
            vec![vec![(1, now - DAY - 1, Stamp::None)]],
        );
        assert_eq!(
            found(h.select(&Cache::default(), 1, now, &ample(), &reads)),
            None
        );
        // more than 64 shards in the window
        let shards = (0..100)
            .map(|i| vec![(1000 + i, now - DAY + 600 * i, Stamp::None)])
            .collect();
        let h = history((9, Stamp::None), shards);
        assert_eq!(
            found(h.select(&Cache::default(), 1000, now, &ample(), &reads)),
            Some((1000, Some(now - DAY)))
        );
    }

    #[test]
    fn a_scan_stops_at_its_answer() {
        let now = 100 * DAY;
        let shards = (0..10)
            .map(|i| {
                vec![
                    (10 * i, now - 3600 * (10 - i), Stamp::None),
                    (10 * i + 1, now - 3600 * (10 - i) + 1, Stamp::None),
                ]
            })
            .collect();
        let h = history((999, Stamp::None), shards);
        let cache = Cache::default();
        let reads = Cell::new(0);
        // the current tree reads no shard
        assert!(found(h.select(&cache, 999, now, &ample(), &reads)).is_some());
        assert_eq!(reads.get(), 0);
        // a match in the newest shard reads one
        assert!(found(h.select(&cache, 90, now, &ample(), &reads)).is_some());
        assert_eq!(reads.get(), 1);
        // and once more none
        assert!(found(h.select(&cache, 90, now, &ample(), &reads)).is_some());
        assert_eq!(reads.get(), 1);
        // a miss reads everything once, then is cached
        reads.set(0);
        assert_eq!(found(h.select(&cache, 5, now, &ample(), &reads)), None);
        assert_eq!(reads.get(), 10);
        assert_eq!(found(h.select(&cache, 5, now, &ample(), &reads)), None);
        assert_eq!(reads.get(), 10);
        // ... but not for an earlier horizon, as after a clock stepped back
        assert_eq!(found(h.select(&cache, 5, now - 1, &ample(), &reads)), None);
        assert_eq!(reads.get(), 20);
        // another record is another key
        let other = select(
            &cache,
            "repo",
            "other",
            &h.record,
            &tree(5).digest,
            now,
            &ample(),
            h.reader(&reads),
        )
        .unwrap();
        assert_eq!(found(other), None);
        assert_eq!(reads.get(), 30);
        // a cached hit expires as time passes
        assert!(found(h.select(&cache, 0, now, &ample(), &reads)).is_some());
        assert_eq!(
            found(h.select(&cache, 0, now + 15 * 3600, &ample(), &reads)),
            None
        );
        // past its budget, a scan resumes where it stopped, a shard further each time: an
        // old pin is reached after a few refusals, an unknown digest ends as none
        for (digest, want) in [(0, Some((0, Some(now - 36_000)))), (7777, None)] {
            let cache = Cache::default();
            let spent = Budget::new(Duration::ZERO);
            reads.set(0);
            let mut refusals = 0;
            let answer = loop {
                match h.select(&cache, digest, now, &spent, &reads) {
                    Scan::OutOfTime => refusals += 1,
                    answer => break found(answer),
                }
            };
            assert_eq!(answer, want);
            assert_eq!((refusals, reads.get()), (9, 10));
        }
    }

    #[test]
    fn the_last_publication_of_a_ref_is_found() {
        let now = 100 * DAY;
        let want = |project_id, git_ref: &str| Want {
            project_id,
            git_ref: git_ref.into(),
            gitlab: None,
        };
        let main = want(7, "refs/heads/main");
        let dev = want(7, "refs/heads/dev");
        let tag = want(7, "refs/tags/main");
        let other = want(8, "refs/heads/main");
        // oldest first: main, dev, main, tag, a stale or maintenance write, dev current
        let h = history(
            (6, by(7, "refs/heads/dev", "a")),
            vec![vec![
                (1, now - 50, by(7, "refs/heads/main", "a")),
                (2, now - 40, by(7, "refs/heads/dev", "a")),
                (3, now - 30, by(7, "refs/heads/main", "a")),
                (4, now - 20, by(7, "refs/tags/main", "a")),
                (5, now - 10, Stamp::None),
            ]],
        );
        let get = |w: &Want| h.published(&Cache::default(), w, now, &ample());
        assert_eq!(get(&main), Some(3));
        assert_eq!(get(&dev), Some(6));
        assert_eq!(get(&tag), Some(4));
        assert_eq!(get(&other), None);
        let on = |g: &str| Want {
            gitlab: Some(g.repeat(32)),
            ..main.clone()
        };
        assert_eq!(get(&on("a")), Some(3));
        assert_eq!(get(&on("b")), None);
        // a tree of unknown stamp newer than the match hides it
        let h = history(
            (6, Stamp::None),
            vec![vec![
                (3, now - 30, by(7, "refs/heads/main", "a")),
                (5, now - 10, Stamp::Unknown),
            ]],
        );
        assert_eq!(h.published(&Cache::default(), &main, now, &ample()), None);
        let h = history(
            (6, Stamp::Unknown),
            vec![vec![(3, now - 30, by(7, "refs/heads/main", "a"))]],
        );
        assert_eq!(h.published(&Cache::default(), &main, now, &ample()), None);
        // expired: none, never an older one
        let h = history(
            (6, Stamp::None),
            vec![vec![(3, now - DAY - 1, by(7, "refs/heads/main", "a"))]],
        );
        assert_eq!(h.published(&Cache::default(), &main, now, &ample()), None);
    }

    /// Full, the cache drops the least recently used miss first, so new questions keep a
    /// scan's progress and the hits in use.
    #[test]
    fn a_full_cache_drops_misses_first() {
        let cache = Cache::with_capacity(4);
        let key = |n: u32| ("r".to_string(), "d".to_string(), n.to_string());
        let miss = Cached::Miss { horizon: 0 };
        cache.put(
            key(0),
            Cached::Resume {
                next: 3,
                horizon: 0,
            },
        );
        cache.put(key(1), miss.clone());
        cache.put(key(2), miss.clone());
        cache.put(key(3), miss.clone());
        assert!(cache.get(&key(1)).is_some());
        for n in 4..100 {
            cache.put(key(n), miss.clone());
        }
        assert!(matches!(
            cache.get(&key(0)),
            Some(Cached::Resume { next: 3, .. })
        ));
        assert!(cache.get(&key(99)).is_some());
        assert!(cache.get(&key(1)).is_none());
        // with no miss left to drop, the least recently used answer goes
        let cache = Cache::with_capacity(2);
        cache.put(
            key(0),
            Cached::Resume {
                next: 1,
                horizon: 0,
            },
        );
        cache.put(
            key(1),
            Cached::Resume {
                next: 2,
                horizon: 0,
            },
        );
        assert!(cache.get(&key(0)).is_some());
        cache.put(
            key(2),
            Cached::Resume {
                next: 3,
                horizon: 0,
            },
        );
        assert!(cache.get(&key(0)).is_some());
        assert!(cache.get(&key(1)).is_none());
        assert_eq!(cache.answers.lock().unwrap().map.len(), 2);
    }

    #[test]
    fn a_query_names_a_ref() {
        let w = |q| Want::of_query(Some(q));
        assert_eq!(w("x=1"), Ok(None));
        assert_eq!(
            w("ref=main&project=7"),
            Ok(Some(Want {
                project_id: 7,
                git_ref: "refs/heads/main".into(),
                gitlab: None
            }))
        );
        assert_eq!(
            w("ref=refs%2Ftags%2Fv1&project=7")
                .unwrap()
                .unwrap()
                .git_ref,
            "refs/tags/v1"
        );
        assert_eq!(
            w("ref=refs/heads/refs/heads/x&project=7")
                .unwrap()
                .unwrap()
                .git_ref,
            "refs/heads/refs/heads/x"
        );
        for bad in [
            "ref=main",
            "ref=main&project=",
            "ref=main&project=-1",
            "ref=main&project=x",
            "ref=&project=1",
            "ref=main&project=1&gitlab=zz",
            "ref=main&project=000000000000000000007",
        ] {
            assert!(w(bad).is_err(), "{bad}");
        }
        // no longer a ref than a stamp holds
        let long =
            |n: usize| Want::of_query(Some(&format!("ref=refs/heads/{}&project=7", "b".repeat(n))));
        assert!(long(MAX_QUERY_REF - "refs/heads/".len()).is_ok());
        assert_eq!(long(MAX_QUERY_REF), Err("ref is too long"));
        assert_eq!(Want::of_query(None), Ok(None));
    }
}
