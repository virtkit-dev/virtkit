//! Reads of files whose chunks are gone, on the artifact routes and on the distribution listener.
//! As in `copies`, a public reader is a reader that is neither a job nor a maintenance key.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::header::{ETAG, IF_NONE_MATCH, RANGE, RETRY_AFTER};
use vk_hub_proto::token::{Claims, DirGrant};

use super::body::{Charge, Opened, Wanted, open};
use super::copies::{Asker, Bounds, Copies, NoRoom, Refused};
use super::tests::{gzip, span_of, words, zip};
use super::worker::tests::{patiently, program};
use super::worker::{Limits, OverLimit, Stopped, TooLong, Until};
use crate::artifacts::capabilities::Origin;
use crate::artifacts::dirs::Directory;
use crate::artifacts::dirs::tests::{age, job};
use crate::artifacts::dist::{self, DistSpec};
use crate::artifacts::folds::tests::{
    BEFORE_FOLD, BEFORE_TAG, blobs_of_fold, chunks_of, drop_chunks, published_as, tag,
};
use crate::artifacts::objects::fold::{Fold, MAX_FILE, Span};
use crate::artifacts::objects::{self, FileInfo, MANIFEST, ObjectRef};
use crate::artifacts::policy::{Access, PublishRoot};
use crate::artifacts::{Artifacts, ArtifactsSpec};
use crate::{Authenticator, ServerState, Store, Wait, digest_hex, sha256_hex_raw};

const KEY: &str = "vkm_1111111111111111111111111111111111111111111111111111111111111111";
const AUD: &str = "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708";
/// The size of the files' chunks, in bytes. The last chunk of a file may be smaller.
const CHUNK: usize = 1000;
const PATIENCE: Duration = Duration::from_secs(60);

/// A store whose root `release` can be read by anybody over plain HTTP.
struct Fixture {
    a: Arc<Artifacts>,
    dir: PathBuf,
}

impl Fixture {
    /// A store whose rebuilds stay within `bounds` and run in a child in `mode`. In the mode
    /// `gated`, the child waits for [`Fixture::go`].
    fn new(tag: &str, bounds: Bounds, mode: &str) -> Fixture {
        let dir = crate::testtmp::root().join(format!("reads-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Store::new(dir.join("image")).unwrap();
        let keys = dir.join("keys");
        let line = format!("sha256:{} test\n", sha256_hex_raw(KEY.as_bytes()));
        std::fs::write(&keys, line).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 40,
            publish: vec![PublishRoot {
                name: "release".into(),
                access: Access::Anonymous,
                http: true,
                ..Default::default()
            }],
            maintenance_keys: Some(keys),
            dist: Some(DistSpec {
                http_addr: Some("127.0.0.1:0".parse().unwrap()),
                public: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        let mut f = Fixture {
            a: Arc::new(a),
            dir,
        };
        f.bound(bounds, mode);
        f
    }

    /// Replace the copies by an empty set, whose rebuilds stay within `bounds` and run in a child
    /// in `mode`.
    fn bound(&mut self, bounds: Bounds, mode: &str) {
        let mode = match mode {
            "gated" => format!("gated:{}", self.dir.join("go").display()),
            mode => mode.to_string(),
        };
        let a = Arc::get_mut(&mut self.a).unwrap();
        a.copies = Copies::new(bounds, program(&mode), Limits::default());
    }

    fn go(&self) {
        std::fs::write(self.dir.join("go"), "").unwrap();
    }

    /// Publish `bytes` as the only file of the directory `top`. Returns the digest of the file
    /// object.
    fn published(&self, top: &str, bytes: &[u8]) -> String {
        published_as(&self.a, top, bytes, CHUNK)
    }

    /// Fold `file`, whose bytes are `parts` end to end, then free the file's chunks. The
    /// parts at odd indexes are each a ZIP or a gzip file, folded into leaves of at most 5000
    /// bytes. The parts at even indexes stay raw, and may be empty.
    fn fold(&self, file: &str, parts: &[&[u8]]) {
        let mut change = self.a.change_fold(file).unwrap().unwrap();
        let mut at = 0;
        let mut spans = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            spans.push(match i % 2 {
                1 => span_of(&mut change, part, 5000),
                _ if part.is_empty() => continue,
                _ => Span::Raw {
                    chunks: change.chunks()[at / CHUNK..(at + part.len()).div_ceil(CHUNK)].to_vec(),
                    skip: (at % CHUNK) as u64,
                    len: part.len() as u64,
                },
            });
            at += part.len();
        }
        change.publish(spans, &|| true).unwrap().unwrap();
        drop(change);
        drop_chunks(&self.a, file);
    }

    /// Publish and fold a gzip file of `len` bytes once unpacked. Its content depends on `top`.
    /// Returns the digest of the file object and the file's bytes.
    fn folded(&self, top: &str, len: usize) -> (String, Vec<u8>) {
        let seed = top.bytes().fold(7, |n, b| n * 31 + b as u64);
        let bytes = gzip(&words(seed, len));
        let file = self.published(top, &bytes);
        self.fold(&file, &[b"", &bytes]);
        (file, bytes)
    }

    /// The handle of a capability to read the directory `top`.
    fn capability(&self, top: &str) -> String {
        let dir = Directory::Publish {
            root: "release".into(),
            top: top.into(),
        };
        let (_, record) = self.a.current(&dir).unwrap().unwrap();
        let origin = Origin::Publish {
            root: "release".into(),
            top: top.into(),
            path: String::new(),
        };
        let now = vk_peer::now_secs();
        let read = (&record.current, "release/");
        let made = (self.a).mint_capability(&job(), read, origin, None, (now, now + 600));
        made.unwrap().unwrap().handle
    }

    fn has(&self, digest: &str) -> bool {
        (self.a.store)
            .find_blob(digest_hex(digest).unwrap())
            .is_some()
    }

    /// Open `len` bytes of `file` from `start`, or the whole file if `len` is 0, as a download
    /// does. `charge` is given what the read costs.
    fn open_for(
        &self,
        file: &str,
        (start, len): (u64, u64),
        by: Asker,
        charge: &dyn Fn(usize) -> Option<Charge>,
    ) -> anyhow::Result<Opened> {
        let object = object_of(file);
        let shared = self.a.store.lock_shared().unwrap();
        let (info, chunks) = self.a.readable_file(&object).unwrap().unwrap();
        let wanted = Wanted {
            object: &object,
            info: &info,
            chunks,
            start,
            len: if len == 0 { info.size } else { len },
        };
        open(&self.a, &shared, wanted, by, charge)
    }

    fn open(&self, file: &str, by: Asker) -> anyhow::Result<Opened> {
        self.open_for(file, (0, 0), by, &free)
    }

    fn until(&self, what: &str, ready: impl Fn(&Copies) -> bool) {
        let patience = Instant::now() + PATIENCE;
        while !ready(&self.a.copies) {
            assert!(
                Instant::now() < patience,
                "{what}: {:?}",
                self.a.copies.counts()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Wait for a whole pass of the thread that looks for room again for the jobs that lack it. The
    /// first pass to end may have begun before this call, so this waits for two passes to end.
    fn looked_again(&self) {
        let looked = self.a.copies.looked();
        self.until("looked again", |c| c.looked() >= looked + 2);
    }

    fn serve(&self) -> Served {
        let _ = vk_tls::install_default();
        let key = self.dir.join("token-key");
        let _ = std::fs::remove_file(&key);
        let signer = vk_peer::token::Signer::generate(&key).unwrap();
        let store = Arc::new(Store::new(self.dir.join("image")).unwrap());
        store.bind_artifacts(Arc::clone(&self.a)).unwrap();
        let state = Arc::new(ServerState {
            store,
            upstreams: vec![],
            locks: crate::lock::LockManager::new(),
            auth: Authenticator::Shared(crate::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        });
        state.tokens.open(AUD, vec![signer.public().clone()], &[]);
        let now = vk_peer::now_secs();
        let token = signer
            .sign(Claims {
                share: None,
                images: None,
                kid: String::new(),
                aud: AUD.into(),
                sub: "job:j1".into(),
                jti: vk_peer::token::new_jti().unwrap(),
                pipeline: None,
                iat: now - 1,
                exp: now + 600,
                grants: vec![],
                ci: Some(job()),
                dirs: vec![DirGrant {
                    dir: "release:*/".into(),
                    owned: None,
                    via: None,
                    trust: vec![],
                }],
            })
            .unwrap();
        // Only one thread may run blocking work. Requests that wait for a rebuild must not hold
        // that thread.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let [registry, dist] = [(); 2].map(|()| {
            runtime
                .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
                .unwrap()
        });
        let served = Served {
            registry: registry.local_addr().unwrap(),
            dist: dist.local_addr().unwrap(),
            token,
            // Keep no idle connection: the server closes connections left idle, and some would be
            // idle while a file is folded.
            http: reqwest::Client::builder()
                .no_proxy()
                .pool_max_idle_per_host(0)
                .build()
                .unwrap(),
            state: Arc::clone(&state),
            _runtime: Some(runtime),
        };
        let runtime = served._runtime.as_ref().unwrap();
        runtime.spawn(crate::serve_on(registry, Arc::clone(&state)));
        runtime.spawn(crate::serve_dist_on(dist, state, None));
        served
    }
}

struct Served {
    registry: SocketAddr,
    dist: SocketAddr,
    token: String,
    http: reqwest::Client,
    state: Arc<ServerState>,
    _runtime: Option<tokio::runtime::Runtime>,
}

impl Drop for Served {
    fn drop(&mut self) {
        // Do not wait for this runtime to end: waiting is not allowed inside the test's own
        // runtime.
        self._runtime.take().unwrap().shutdown_background();
    }
}

impl Served {
    /// GET requests for the file in `top`: by anybody, then with a maintenance key, then with a
    /// job's token.
    fn gets(&self, top: &str) -> [reqwest::RequestBuilder; 3] {
        let artifacts = format!("http://{}/artifacts/dir/release:{top}/f", self.registry);
        [
            self.http
                .get(format!("http://{}/release/{top}/f", self.dist)),
            self.http.get(&artifacts).bearer_auth(KEY),
            self.http.get(&artifacts).bearer_auth(&self.token),
        ]
    }
}

fn object_of(file: &str) -> ObjectRef {
    ObjectRef {
        media_type: MANIFEST.into(),
        digest: file.into(),
        size: 0,
    }
}

fn free(_: usize) -> Option<Charge> {
    Some(Arc::new(()))
}

/// A job at the address 10.0.0.`n`.
fn a_job(n: u8) -> Asker {
    Asker {
        client: Some(IpAddr::from([10, 0, 0, n])),
        job: true,
    }
}

/// A public reader at the address 10.0.0.`n`.
fn anybody(n: u8) -> Asker {
    Asker {
        job: false,
        ..a_job(n)
    }
}

/// The bytes that `opened` reads, once the file is rebuilt.
async fn bytes_of(opened: anyhow::Result<Opened>) -> Result<Vec<u8>, Refused> {
    let mut reader = match opened.unwrap() {
        Opened::Ready(reader) => reader,
        Opened::Waiting(waiting) => waiting.reader().await?,
        Opened::Refused(why) => return Err(why),
    };
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    Ok(bytes)
}

/// Read `opened` on a thread of its own.
fn read_apart(opened: anyhow::Result<Opened>) -> std::thread::JoinHandle<Result<Vec<u8>, Refused>> {
    std::thread::spawn(move || runtime().block_on(bytes_of(opened)))
}

fn is_busy(opened: anyhow::Result<Opened>) -> bool {
    matches!(opened.unwrap(), Opened::Refused(Refused::Busy))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The status of an answer, its headers except `date`, and its bytes.
async fn answer(request: reqwest::RequestBuilder) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let r = request.send().await.unwrap();
    let headers = r.headers().iter().filter(|(name, _)| *name != "date");
    let mut headers: Vec<_> = headers
        .map(|(n, v)| (n.to_string(), v.to_str().unwrap().to_string()))
        .collect();
    headers.sort();
    (
        r.status().as_u16(),
        headers,
        r.bytes().await.unwrap().into(),
    )
}

in_both_layouts! {
/// Two files are folded, then the chunks that the folds replace are deleted. One file is a ZIP. The
/// other holds a gzip file and a ZIP, with raw bytes around them. Every read must get the same
/// answer as before the files were folded.
///
/// Whole reads, ranges, conditional requests and HEAD are tested on the distribution listener, at
/// `/public/` and at a capability URL. Whole reads and HEAD are also tested with a maintenance key
/// and with a job's token.
///
/// All these reads rebuild each file only once. An answer that carries none of the file's bytes
/// (304, 416 or HEAD) does not rebuild the file.
fn a_folded_file_is_read_as_before() {
    let f = Fixture::new("before", Bounds::default(), "rebuild");
    let zip = zip(&[("a", &words(1, 300_000)), ("b", b"b"), ("c", &words(2, 90_000))]);
    let gzip = gzip(&words(3, 200_000));
    let whole: &[&[u8]] = &[b"", &zip];
    let mixed: &[&[u8]] = &[b"before", &gzip, b"between", &zip, b"after"];
    let files = [("whole", whole), ("mixed", mixed)];
    let objects = files.map(|(top, parts)| f.published(top, &parts.concat()));
    // Ranges at both ends of the file, across the edges of spans and of chunks, and within one
    // span.
    let edge = 6 + gzip.len();
    let ranges = [
        "bytes=0-9".to_string(),
        "bytes=-9".to_string(),
        format!("bytes={}-{}", edge - 5, edge + 20),
        format!("bytes={}-", edge + 6),
        "bytes=1500-7777".to_string(),
    ];
    let served = f.serve();
    // GET requests for the file in `top`, without an `Authorization` header: on the distribution
    // listener, at `/public/`, and at a capability URL.
    let capabilities = files.map(|(top, _)| (top, f.capability(top)));
    let anybody = |top: &str| {
        let [dist, ..] = served.gets(top);
        let (_, handle) = capabilities.iter().find(|(t, _)| *t == top).unwrap();
        let on_registry = |path: String| {
            let url = format!("http://{}{path}", served.registry);
            served.http.get(url)
        };
        [
            dist,
            on_registry(format!("/public/release/{top}/f")),
            on_registry(format!("/c/{handle}/f")),
        ]
    };
    let bodiless = async |top: &str, etag: &str| {
        let [_, key, job] = served.gets(top);
        let head = |r: reqwest::RequestBuilder| {
            let (http, r) = r.build_split();
            let mut r = r.unwrap();
            *r.method_mut() = reqwest::Method::HEAD;
            reqwest::RequestBuilder::from_parts(http, r)
        };
        let mut answers = Vec::new();
        for get in anybody(top) {
            let get = || get.try_clone().unwrap();
            answers.push(answer(get().header(IF_NONE_MATCH, etag)).await);
            answers.push(answer(get().header(RANGE, "bytes=99999999-")).await);
            answers.push(answer(head(get())).await);
        }
        answers.push(answer(head(key)).await);
        answers.push(answer(head(job)).await);
        answers
    };
    let bodies = async |top: &str| {
        let mut answers = Vec::new();
        for get in anybody(top) {
            for range in &ranges {
                answers.push(answer(get.try_clone().unwrap().header(RANGE, range)).await);
            }
            answers.push(answer(get).await);
        }
        let [_, key, job] = served.gets(top);
        answers.push(answer(key).await);
        answers.push(answer(job).await);
        answers
    };
    runtime().block_on(async {
        let mut before = Vec::new();
        for (top, parts) in files {
            let etag = served.gets(top)[0].try_clone().unwrap().send().await.unwrap();
            let etag = etag.headers()[ETAG].to_str().unwrap().to_string();
            let without = bodiless(top, &etag).await;
            let statuses: Vec<u16> = without.iter().map(|a| a.0).collect();
            assert_eq!(statuses, [304, 416, 200, 304, 416, 200, 304, 416, 200, 200, 200]);
            let with = bodies(top).await;
            let statuses: Vec<u16> = with.iter().map(|a| a.0).collect();
            let each = [206, 206, 206, 206, 206, 200];
            assert_eq!(statuses, [&each[..], &each, &each, &[200, 200]].concat());
            assert!((with.iter()).all(|a| a.0 == 206 || a.2 == parts.concat()));
            before.push((etag, without, with));
        }
        for ((_, parts), object) in files.iter().zip(&objects) {
            f.fold(object, parts);
        }
        for ((top, _), (etag, without, _)) in files.iter().zip(&before) {
            assert!(bodiless(top, etag).await == *without);
        }
        assert_eq!(f.a.copies.counts().0, 0);
        for (i, ((top, _), (_, _, with))) in files.iter().zip(&before).enumerate() {
            assert!(bodies(top).await == *with, "{top}");
            assert_eq!(f.a.copies.counts().0, i + 1);
        }
    });
}
}

in_both_layouts! {
/// A rebuild leases every blob it reads. So a file is read whole even if the file and the tag of
/// its fold are removed from the store during the rebuild. A gc frees the blobs once the rebuild
/// has ended.
fn a_rebuild_outlives_a_gc() {
    let f = Fixture::new("gc", Bounds::default(), "gated");
    // The file is larger than what the socket to the child can buffer. The registry therefore still
    // has blobs to read while the child waits.
    let (file, bytes) = f.folded("one", 1_500_000);
    let blobs = blobs_of_fold(&f.a, &file);
    let opened = f.open(&file, a_job(1));
    f.until("running", |c| c.counts().2 == 1);
    std::fs::remove_dir_all(f.a.root().join("repos/publish/release/one")).unwrap();
    std::fs::remove_file(tag(&f.a, &file)).unwrap();
    gc(&f.a);
    assert!(!f.has(&file));
    assert!(blobs.iter().filter(|b| f.has(b)).count() > 2, "leased");
    f.go();
    assert!(runtime().block_on(bytes_of(opened)).unwrap() == bytes);
    f.until("ended", |c| c.counts().2 == 0);
    // The rebuild's thread releases its lease last, after the rebuild counts as ended: retry the
    // gc.
    let patience = Instant::now() + PATIENCE;
    while blobs.iter().any(|b| *b != objects::empty_config().digest && f.has(b)) {
        assert!(Instant::now() < patience, "still leased");
        gc(&f.a);
    }
}
}

/// Readers who ask for the same file share one rebuild. The rebuild stays charged to the reader who
/// began it, even after that reader has left.
#[test]
fn a_rebuild_is_shared_and_ends_without_its_readers() {
    let f = Fixture::new("shared", Bounds::default(), "gated");
    let (file, bytes) = f.folded("one", 100_000);
    let chunks = bytes.len().div_ceil(CHUNK);
    let paid = Mutex::new(Vec::new());
    let charge = |n: usize| {
        let charge: Charge = Arc::new(());
        paid.lock().unwrap().push((n, Arc::downgrade(&charge)));
        Some(charge)
    };
    let range = (0, 10);
    let mut readers = Vec::new();
    for n in 1..=5 {
        let opened = f.open_for(&file, range, anybody(n), &charge).unwrap();
        assert!(matches!(opened, Opened::Waiting(_)));
        readers.push(opened);
    }
    let waiting = f.open(&file, a_job(9));
    assert_eq!(f.a.copies.counts().0, 1);
    drop(readers);
    // Each reader first paid for the chunks of its range. It got that charge back once the file had
    // to be rebuilt.
    let held: Vec<_> = std::mem::take(&mut *paid.lock().unwrap())
        .into_iter()
        .map(|(n, charge)| (n, charge.strong_count() > 0))
        .collect();
    let gone = [(1, false), (chunks, false)];
    assert_eq!(held[..2], [(1, false), (chunks, true)]);
    assert!(held[2..].chunks(2).all(|c| c == gone));
    f.go();
    assert!(runtime().block_on(bytes_of(waiting)).unwrap() == bytes);

    // Reading the copy costs only the chunks that the range touches.
    let read = f.open_for(&file, range, anybody(1), &charge);
    assert!(runtime().block_on(bytes_of(read)).unwrap() == bytes[..10]);
    let paid: Vec<_> = paid.lock().unwrap().iter().map(|(n, _)| *n).collect();
    assert_eq!(paid, [1]);
    assert_eq!(f.a.copies.counts().0, 1);
}

/// A reader who cannot pay for the whole file does not start a rebuild.
#[test]
fn a_reader_pays_before_it_takes_a_turn() {
    let f = Fixture::new("pays", Bounds::default(), "gated");
    let (file, _) = f.folded("one", 100_000);
    let charge = |n: usize| (n < 5).then(|| free(n)).flatten();
    let refused = f.open_for(&file, (0, 10), anybody(1), &charge).unwrap();
    assert!(matches!(refused, Opened::Refused(Refused::Unpaid)));
    assert_eq!(f.a.copies.counts(), (0, 0, 0));
}

/// Requests that wait for a rebuild hold no lock, no read slot and no thread. The server has only
/// one blocking thread here, and still answers other requests. The requests that wait get no answer
/// until the whole file is rebuilt.
#[test]
fn nothing_is_held_while_a_rebuild_is_awaited() {
    let f = Fixture::new("awaited", Bounds::default(), "gated");
    let (_, bytes) = f.folded("one", 100_000);
    let plain = f.published("two", b"never folded");
    let served = f.serve();
    runtime().block_on(async {
        let readers = served.gets("one").map(|r| tokio::spawn(answer(r)));
        // Wait until all three requests are resolved, which takes the only blocking thread. One of
        // them began the rebuild, and the two others joined it.
        let copies = &f.a.copies;
        let patience = Instant::now() + PATIENCE;
        while copies.joined() < 2 {
            assert!(Instant::now() < patience, "{:?}", copies.counts());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for r in served.gets("two") {
            assert_eq!(answer(r).await.2, b"never folded");
        }
        let locked =
            f.a.store
                .lock_for(crate::STORE_LOCK, libc::LOCK_EX, Wait::Try);
        assert!(locked.unwrap().is_some());
        assert_eq!(
            f.a.read_slots.available_permits(),
            crate::artifacts::dist::READ_SLOTS
        );
        let waiters = f.a.store.lock_waiters.available_permits();
        assert_eq!(waiters, crate::LOCK_WAITERS);
        assert!(readers.iter().all(|r| !r.is_finished()));
        f.go();
        for r in readers {
            let (status, _, read) = r.await.unwrap();
            assert!(status == 200 && read == bytes);
        }
    });
    drop(plain);
}

/// If a rebuild makes wrong bytes or crashes, the answer is an error, and none of the wrong bytes
/// is sent.
#[test]
fn a_wrong_rebuild_is_an_error_before_any_byte() {
    for mode in ["wrong", "crash"] {
        let f = Fixture::new(&format!("bad-{mode}"), Bounds::default(), mode);
        f.folded("one", 100_000);
        let served = f.serve();
        runtime().block_on(async {
            for r in served.gets("one") {
                let (status, _, body) = answer(r).await;
                assert_eq!(status, 500, "{mode}");
                assert!(body.len() < 500);
            }
        });
        // The three requests began a rebuild each, and no copy is kept.
        assert_eq!(f.a.copies.counts(), (3, 0, 0));
        assert_eq!(f.a.copies.taken(), (0, 0, 0));
    }
}

/// Reading a revoked file is refused, even if a copy of the file is kept, or if the file is revoked
/// while it is being rebuilt.
#[test]
fn a_revoked_file_is_gone_rebuilt_or_not() {
    let f = Fixture::new("revoked", Bounds::default(), "gated");
    let (one, bytes) = f.folded("one", 100_000);
    let (_, other) = f.folded("two", 100_000);
    let served = f.serve();
    let revoke = |bytes: &[u8]| {
        let revoked = f.a.revoke(&sha256_hex_raw(bytes), "test").unwrap();
        assert!(revoked.is_ok());
    };
    let opened = f.open(&one, a_job(1));
    f.until("running", |c| c.counts().2 == 1);
    revoke(&bytes);
    f.go();
    let read = runtime().block_on(bytes_of(opened));
    assert!(matches!(read, Err(Refused::Revoked)));
    assert_eq!(f.a.copies.taken().1, 0);
    runtime().block_on(async {
        for (top, revoked) in [("one", true), ("two", false), ("two", true)] {
            if top == "two" && revoked {
                assert_eq!(f.a.copies.taken().1, 1);
                revoke(&other);
            }
            for r in served.gets(top) {
                let status = if revoked { 410 } else { 200 };
                assert_eq!(answer(r).await.0, status, "{top}");
            }
        }
    });
}

/// If a file has neither its chunks nor a fold that can rebuild it, reading the file fails, and the
/// error says why. The next reader starts a new rebuild.
#[test]
fn an_unfit_fold_fails_the_read_and_says_why() {
    let f = Fixture::new("unfit", Bounds::default(), "rebuild");
    let (file, bytes) = f.folded("one", 100_000);
    let named = std::fs::read_to_string(tag(&f.a, &file)).unwrap();
    let blobs = blobs_of_fold(&f.a, &file);
    let why = || match f.open(&file, a_job(1)) {
        Ok(opened) => match runtime().block_on(bytes_of(Ok(opened))) {
            Err(Refused::Failed(why)) => why.to_string(),
            other => panic!("{:?}", other.map(|b| b.len())),
        },
        Err(e) => format!("{e:#}"),
    };
    let old = f.a.store.stored_fold(digest_hex(&named).unwrap()).unwrap();
    let mut newer: Fold = old.unwrap().fold;
    let Span::Folded { engine, .. } = &mut newer.spans[0] else {
        unreachable!()
    };
    engine.version += 1;
    let newer = newer.build().unwrap();
    for o in &newer {
        f.a.store.put_blob(&o.bytes).unwrap();
    }
    let retag = |to: Option<&str>| match to {
        Some(to) => std::fs::write(tag(&f.a, &file), to).unwrap(),
        None => std::fs::remove_file(tag(&f.a, &file)).unwrap(),
    };
    retag(Some(&newer.last().unwrap().digest));
    let said = why();
    assert!(said.contains("this release does not have"), "{said}");
    retag(None);
    let said = why();
    assert!(said.contains("the file has no fold"), "{said}");
    retag(Some(&named));
    // Remove the recipe, then damage it. Then do the same with a leaf.
    for blob in [&blobs[0], &blobs[2]] {
        let path = crate::path_of(f.a.store.find_blob(digest_hex(blob).unwrap()).unwrap().0);
        let stored = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let said = why();
        assert!(said.contains(digest_hex(blob).unwrap()), "{said}");
        let mut damaged = stored.clone();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(&path, damaged).unwrap();
        let said = why();
        assert!(said.contains("cannot be read"), "{said}");
        std::fs::write(&path, stored).unwrap();
    }
    let read = runtime().block_on(bytes_of(f.open(&file, a_job(1))));
    assert!(read.unwrap() == bytes);
}

/// Run a gc as if nothing had used the store for 60 days.
fn gc(a: &Artifacts) {
    const DAY: Duration = Duration::from_secs(86_400);
    age(a.root(), 60 * DAY);
    a.store.gc(7 * DAY, Duration::ZERO, false).unwrap();
}

/// If a file is unfolded while a reader opens it, the file is read from the chunks that came back.
/// This holds whether the file is unfolded before or after the reader finds the tag of the fold.
#[test]
fn a_file_unfolded_meanwhile_is_read_from_its_chunks() {
    for (hook, begun) in [(&BEFORE_TAG, 0), (&BEFORE_FOLD, 1)] {
        let f = Fixture::new(&format!("unfolded-{begun}"), Bounds::default(), "crash");
        let (file, bytes) = f.folded("one", 100_000);
        let (a, unfolded, chunks) = (Arc::clone(&f.a), file.clone(), bytes.clone());
        // Unfold the file while it is being opened. This is possible because both take the store
        // lock shared. Unfolding puts the chunks back, then removes the tag.
        hook.set(Some(Box::new(move || {
            for c in chunks.chunks(CHUNK) {
                a.store.put_blob(c).unwrap();
            }
            std::fs::remove_file(tag(&a, &unfolded)).unwrap();
        })));
        let opened = f.open(&file, a_job(1)).unwrap();
        match &opened {
            Opened::Ready(_) => {}
            Opened::Waiting(_) => panic!("rebuilt"),
            Opened::Refused(why) => panic!("{why:?}"),
        }
        assert!(runtime().block_on(bytes_of(Ok(opened))).unwrap() == bytes);
        assert_eq!(f.a.copies.counts(), (begun, 0, 0));
        assert_eq!(f.a.copies.taken(), (0, 0, 0));
    }
}

/// Some files that lost a chunk cannot be rebuilt: those that have no fold, and those too large to
/// have a fold. Reading such a file fails at once, whoever asks and whatever room there is, and
/// evicts no copy.
#[test]
fn a_file_nothing_can_rebuild_waits_for_nothing() {
    let bounds = Bounds {
        running: 1,
        waiting_jobs: 1,
        waiting_public: 0,
        ..Bounds::default()
    };
    let f = Fixture::new("nothing", bounds, "gated");
    let files = several(&f, 3);
    let kept = &files[0].0;
    f.go();
    assert!(runtime().block_on(bytes_of(f.open(kept, a_job(1)))).is_ok());
    // From here on, one rebuild has the only turn, and another has the only place in the queue.
    std::fs::remove_file(f.dir.join("go")).unwrap();
    f.until("ended", |c| c.counts().2 == 0);
    let others = [1, 2].map(|i| f.open(&files[i].0, a_job(1)));
    let plain = f.published("plain", &words(5, 5000));
    let chunk = chunks_of(&f.a, &plain)[1].clone();
    let blob = f.a.store.find_blob(digest_hex(&chunk).unwrap()).unwrap().0;
    std::fs::remove_file(crate::path_of(blob)).unwrap();
    for by in [a_job(1), anybody(1)] {
        let why = |opened: anyhow::Result<Opened>| format!("{:#}", opened.err().unwrap());
        let said = why(f.open(&plain, by));
        let expected = format!("the chunk {chunk} of a published file is missing");
        assert!(
            said.contains(&expected) && said.contains("the file has no fold"),
            "{said}"
        );

        // A file too large to have a fold fails too, even if a fold is tagged for it.
        let object = object_of(kept);
        let shared = f.a.store.lock_shared().unwrap();
        let (info, chunks) = f.a.readable_file(&object).unwrap().unwrap();
        let wanted = Wanted {
            object: &object,
            info: &FileInfo {
                size: MAX_FILE + 1,
                sha256: "0".repeat(64),
            },
            chunks,
            start: 0,
            len: info.size,
        };
        let said = why(open(&f.a, &shared, wanted, by, &free));
        assert!(said.contains("is missing"), "{said}");
    }
    assert_eq!(f.a.copies.counts(), (3, 1, 1));
    assert_eq!(f.a.copies.taken().1, 2);
    f.go();
    for other in others {
        assert!(runtime().block_on(bytes_of(other)).is_ok());
    }
}

/// A reader that takes no bytes is dropped, so that it does not keep the room of its copy. This
/// holds for a public reader and for a job, whether the file has to be rebuilt first or not.
#[test]
fn a_reader_that_stalls_gives_its_copy_back() {
    const MIB: usize = 1 << 20;
    // Much more than the sockets can hold.
    const RAW: usize = 48 * MIB;
    let bounds = Bounds {
        bytes: 256 << 20,
        ..Bounds::default()
    };
    let f = Fixture::new("stalls", bounds, "rebuild");
    for (top, seed) in [("one", 1), ("two", 2)] {
        let packed = gzip(&words(seed, 20_000));
        let file = published_as(&f.a, top, &[&vec![7; RAW][..], &packed].concat(), MIB);
        let mut change = f.a.change_fold(&file).unwrap().unwrap();
        let raw = Span::Raw {
            chunks: change.chunks()[..RAW / MIB].to_vec(),
            skip: 0,
            len: RAW as u64,
        };
        let spans = vec![raw, span_of(&mut change, &packed, 5000)];
        change.publish(spans, &|| true).unwrap().unwrap();
        drop_chunks(&f.a, &file);
    }
    f.a.dist().unwrap().set_limits(dist::Limits {
        pace: dist::stall::Pace {
            stall: Duration::from_secs(1),
            min: dist::MIN_PROGRESS,
        },
        ..Default::default()
    });
    let served = f.serve();
    let public = |top: &str| format!("GET /public/release/{top}/f HTTP/1.1\r\n");
    let job = |top: &str| {
        let token = &served.token;
        format!("GET /artifacts/dir/release:{top}/f HTTP/1.1\r\nAuthorization: Bearer {token}\r\n")
    };
    for (get, begun) in [
        (public("one"), 1),
        (job("one"), 1),
        (job("two"), 2),
        (public("two"), 2),
    ] {
        let mut stream = std::net::TcpStream::connect(served.registry).unwrap();
        write!(stream, "{get}Host: localhost\r\n\r\n").unwrap();
        let mut got = vec![0; 12];
        stream.read_exact(&mut got).unwrap();
        assert_eq!(got, b"HTTP/1.1 200", "{get}");
        f.until("the reader keeps its copy", |c| c.read() == 0);
        // The connection may be reset instead of closed.
        let _ = stream.read_to_end(&mut got);
        assert!(got.len() < RAW, "{get}");
        assert_eq!(f.a.copies.counts().0, begun, "{get}");
    }
}

/// Publish and fold `n` files, each of a few chunks.
fn several(f: &Fixture, n: usize) -> Vec<(String, Vec<u8>)> {
    (0..n).map(|i| f.folded(&format!("f{i}"), 20_000)).collect()
}

/// Two rebuilds run at once, at most one of them for public readers. At most four rebuilds for
/// public readers wait, and at most two of these for one client address. Jobs wait for their turn,
/// however many of them share an address. Jobs that wait hold no room.
#[test]
fn readers_who_are_no_job_leave_jobs_their_turn() {
    let f = Fixture::new("turns", Bounds::default(), "gated");
    let files = several(&f, 20);
    let mut asked = files.iter().map(|(file, _)| file);
    let mut ask = |by| f.open(asked.next().unwrap(), by);
    let mut opened = Vec::new();
    let one_runs = || f.until("one runs", |c| c.counts().2 == 1);
    for n in [1, 2, 2] {
        opened.push(ask(anybody(n)));
        one_runs();
    }
    assert!(is_busy(ask(anybody(2))), "two wait for an address");
    opened.push(ask(anybody(3)));
    opened.push(ask(anybody(4)));
    assert!(is_busy(ask(anybody(5))), "four wait");
    assert_eq!(f.a.copies.counts(), (5, 4, 1));

    // Jobs have no limit per client address.
    for _ in 0..10 {
        opened.push(ask(a_job(1)));
    }
    let jobs = f.a.copies.running().iter().filter(|r| r.job).count();
    assert_eq!((jobs, f.a.copies.counts()), (1, (15, 13, 2)));
    assert!(is_busy(ask(anybody(5))));
    // A job asked for this file and has no room yet. Whether a public reader can have a share of
    // that room is not known, so the public reader is refused.
    assert!(is_busy(f.open(&files[16].0, anybody(6))));
    // Only six rebuilds hold room: the two that run, and the four that wait for public readers.
    assert_eq!(f.a.copies.taken().1, 6);
    f.go();
    for (opened, by) in opened.into_iter().zip(0..) {
        let read = runtime().block_on(bytes_of(opened));
        assert!(read.is_ok(), "{by}");
    }
    assert_eq!(f.a.copies.counts(), (15, 0, 0));
}

/// Ten requests from one address, by jobs and maintenance keys, ask for a different file each at
/// once. There is room for only two copies, and all ten requests get their file.
#[test]
fn jobs_at_one_address_all_get_their_files() {
    let bounds = Bounds {
        files: 2,
        ..Bounds::default()
    };
    let f = Fixture::new("ten", bounds, "rebuild");
    let files = several(&f, 10);
    let served = f.serve();
    runtime().block_on(async {
        let reads: Vec<_> = (0..10)
            .map(|i| {
                let [_, key, job] = served.gets(&format!("f{i}"));
                tokio::spawn(answer(if i % 2 == 0 { key } else { job }))
            })
            .collect();
        for (read, (_, bytes)) in reads.into_iter().zip(&files) {
            let (status, _, read) = read.await.unwrap();
            assert_eq!(status, 200);
            assert!(read == *bytes);
        }
    });
    assert_eq!(f.a.copies.counts().0, 10);
}

/// The number of rebuilds that wait for jobs is limited, and so is the time that a reader waits. A
/// rebuild that nobody waits for any more is dropped if it has not begun.
#[test]
fn a_job_waits_within_bounds() {
    let bounds = Bounds {
        waiting_jobs: 2,
        ..Bounds::default()
    };
    let mut f = Fixture::new("waits", bounds, "gated");
    let files = several(&f, 6);
    let mut opened: Vec<_> = (0..4).map(|i| f.open(&files[i].0, a_job(1))).collect();
    assert_eq!(f.a.copies.counts(), (4, 2, 2));
    assert!(is_busy(f.open(&files[4].0, a_job(1))));
    // A job that joins a rebuild already asked for adds nothing to the rebuilds that wait.
    drop(f.open(&files[3].0, a_job(1)));
    drop(opened.pop());
    opened.push(f.open(&files[4].0, a_job(1)));
    assert!(matches!(opened.last(), Some(Ok(Opened::Waiting(_)))));
    assert_eq!(f.a.copies.counts(), (5, 2, 2));
    f.go();
    for opened in opened {
        assert!(runtime().block_on(bytes_of(opened)).is_ok());
    }
    f.until("ended", |c| c.counts().2 == 0);

    std::fs::remove_file(f.dir.join("go")).unwrap();
    f.until("alone", |_| Arc::strong_count(&f.a) == 1);
    let patience = Duration::from_millis(300);
    f.bound(Bounds { patience, ..bounds }, "gated");
    let opened: Vec<_> = (0..3).map(|i| f.open(&files[i].0, a_job(1))).collect();
    for opened in opened {
        let read = runtime().block_on(bytes_of(opened));
        assert!(matches!(read, Err(Refused::Busy)));
    }
    f.go();
    // The two rebuilds that had begun go on. The third is dropped.
    f.until("ended", |c| c.counts() == (3, 0, 0));
    assert_eq!(f.a.copies.taken().1, 2);
}

/// If a job asks for a file that a public reader already waits for, the rebuild gets the turn of a
/// job.
#[test]
fn a_rebuild_a_job_joins_is_a_job_s() {
    let f = Fixture::new("joins", Bounds::default(), "gated");
    let files = several(&f, 2);
    let _others = [1, 2].map(|n| f.open(&files[n as usize - 1].0, anybody(n)));
    assert_eq!(f.a.copies.counts(), (2, 1, 1));
    let job = f.open(&files[1].0, a_job(3));
    assert_eq!(f.a.copies.counts(), (2, 0, 2));
    f.go();
    assert!(runtime().block_on(bytes_of(job)).unwrap() == files[1].1);
}

/// The room for copies is limited. Copies that nobody reads are evicted to make room for others,
/// the longest unused first. A copy that is being read stays, and takes its room until its reader
/// is done.
#[test]
fn copies_nobody_reads_make_way() {
    let bounds = Bounds {
        files: 2,
        ..Bounds::default()
    };
    let f = Fixture::new("room", bounds, "rebuild");
    let files = several(&f, 4);
    let rt = runtime();
    let begun = || f.a.copies.counts().0;
    let read = |i: usize| {
        let (file, bytes) = &files[i];
        assert!(rt.block_on(bytes_of(f.open(file, a_job(1)))).unwrap() == *bytes);
        f.until("ended", |c| c.counts().2 == 0);
    };
    for i in [0, 1, 0, 2] {
        read(i);
    }
    assert_eq!((begun(), f.a.copies.taken().1), (3, 2));
    read(0);
    assert_eq!(begun(), 3, "the one read last was kept");
    read(1);
    assert_eq!(begun(), 4, "the other made way");

    // Both copies are being read. The reader of the first has already read some bytes.
    let start = |i: usize| match f.open(&files[i].0, a_job(1)).unwrap() {
        Opened::Ready(reader) => reader,
        _ => panic!("no copy"),
    };
    let (mut one, two) = (start(0), start(1));
    let mut got = vec![0; 10];
    one.read_exact(&mut got).unwrap();
    assert!(is_busy(f.open(&files[2].0, anybody(1))));
    let waits = read_apart(f.open(&files[2].0, a_job(1)));
    f.looked_again();
    assert_eq!(f.a.copies.counts(), (5, 1, 0));
    // Neither copy was evicted for the rebuild that waits: both can still be opened.
    drop([start(0), start(1)]);
    let used = (files[0].1.len() + files[1].1.len()) as u64;
    assert_eq!(f.a.copies.taken(), (used, 2, 0));
    drop(two);
    assert!(waits.join().unwrap().unwrap() == files[2].1);
    one.read_to_end(&mut got).unwrap();
    assert!(got == files[0].1);
}

/// A file too large to have room, even without any other copy, fails at once. If the file could
/// have room later, a job waits and a public reader is refused.
#[test]
fn a_copy_needs_its_bytes() {
    let mut f = Fixture::new("bytes", Bounds::default(), "rebuild");
    let (file, bytes) = f.folded("one", 100_000);
    let size = bytes.len() as u64;
    for (room, headroom, never) in [
        (size - 1, 0, true),
        (size, 0, false),
        (size, 1 << 60, true),
        (size, 1 << 20, false),
    ] {
        let bounds = Bounds {
            bytes: room,
            headroom,
            ..Bounds::default()
        };
        f.bound(bounds, "rebuild");
        let read = runtime().block_on(bytes_of(f.open(&file, a_job(1))));
        match read {
            Ok(read) => assert!(!never && read == bytes),
            Err(why) => assert!(never && matches!(why, Refused::TooLarge(_)), "{why:?}"),
        }
        f.until("alone", |_| Arc::strong_count(&f.a) == 1);
    }

    f.bound(Bounds::default(), "rebuild");
    *f.a.copies.beside.lock().unwrap() = Some(size - 1);
    assert!(is_busy(f.open(&file, anybody(1))));
    let waits = read_apart(f.open(&file, a_job(1)));
    f.looked_again();
    assert_eq!(f.a.copies.counts(), (1, 1, 0));
    *f.a.copies.beside.lock().unwrap() = Some(size);
    assert!(waits.join().unwrap().unwrap() == bytes);
}

/// The first job that lacks room is the first to get some, before the jobs that ask for smaller
/// files after it. A rebuild that already has its room runs meanwhile, because the job may be
/// waiting for that very room. If only something other than the copies can free space for a job,
/// that job holds back no other reader.
#[test]
fn a_job_that_lacks_room_is_not_passed() {
    let mut f = Fixture::new("order", Bounds::default(), "rebuild");
    let (large, large_bytes) = f.folded("large", 400_000);
    let files = several(&f, 5);
    let size = |i: usize| files[i].1.len() as u64;
    // Room for the large file alone, or for a few of the small files.
    let bounds = Bounds {
        bytes: large_bytes.len() as u64 + size(0) / 2,
        ..Bounds::default()
    };
    f.bound(bounds, "rebuild");
    let rt = runtime();
    let first = match f.open(&files[0].0, a_job(1)).unwrap() {
        Opened::Waiting(waiting) => rt.block_on(waiting.reader()).unwrap(),
        _ => panic!("not rebuilt"),
    };
    let waits = read_apart(f.open(&large, a_job(1)));
    f.until("it waits", |c| c.counts() == (2, 1, 0));
    let small = read_apart(f.open(&files[1].0, a_job(1)));
    let read = rt.block_on(bytes_of(f.open(&files[2].0, anybody(1))));
    assert!(read.unwrap() == files[2].1);
    f.looked_again();
    assert_eq!(f.a.copies.counts(), (4, 2, 0));
    assert!(!waits.is_finished() && !small.is_finished());
    // No rebuild runs, but the work that no reader waits for gets no turn while the jobs wait.
    let soon = Until {
        deadline: Instant::now() + Duration::from_millis(50),
        ..patiently()
    };
    let refused = f.a.copies.turn(&soon).err().unwrap();
    assert!(refused.is::<TooLong>());
    drop(first);
    assert!(waits.join().unwrap().unwrap() == large_bytes);
    assert!(small.join().unwrap().unwrap() == files[1].1);

    // Even without any copy, the filesystem would have one byte too few for the large file. It
    // makes no difference that a copy is being read, and this copy is not evicted.
    f.until("alone", |_| Arc::strong_count(&f.a) == 1);
    f.bound(Bounds::default(), "rebuild");
    let read = |i: usize| {
        rt.block_on(bytes_of(f.open(&files[i].0, a_job(1))))
            .unwrap()
    };
    assert!(read(0) == files[0].1);
    let held = f.open(&files[0].0, a_job(1));
    *f.a.copies.beside.lock().unwrap() = Some(large_bytes.len() as u64 - 1);
    let waits = read_apart(f.open(&large, a_job(1)));
    f.looked_again();
    assert!(read(3) == files[3].1);
    assert!(read(4) == files[4].1);
    assert!(!waits.is_finished());
    assert!(rt.block_on(bytes_of(held)).unwrap() == files[0].1);
    *f.a.copies.beside.lock().unwrap() = Some(large_bytes.len() as u64);
    assert!(waits.join().unwrap().unwrap() == large_bytes);
}

/// Public readers together hold at most half of the room, even in copies made for jobs.
#[test]
fn readers_who_are_no_job_leave_jobs_their_room() {
    let bounds = Bounds {
        files: 4,
        ..Bounds::default()
    };
    let f = Fixture::new("share", bounds, "rebuild");
    let files = several(&f, 6);
    let rt = runtime();
    let start = |i: usize, by| match f.open(&files[i].0, by).unwrap() {
        Opened::Ready(reader) => Ok(reader),
        Opened::Waiting(waiting) => rt.block_on(waiting.reader()),
        Opened::Refused(why) => Err(why),
    };
    // The first copy was made for a job, and the second for a public reader.
    drop(start(0, a_job(1)).ok().unwrap());
    let held = [start(0, anybody(2)), start(1, anybody(3))];
    assert!(held.iter().all(|r| r.is_ok()));
    drop(start(2, a_job(1)).ok().unwrap());
    // A public reader can now get neither the copy of file 2, which exists, nor a new copy of file
    // 3.
    for i in [2, 3] {
        assert!(matches!(start(i, anybody(4)), Err(Refused::Busy)), "{i}");
    }
    let jobs = [start(2, a_job(1)), start(3, a_job(1))];
    assert!(jobs.iter().all(|r| r.is_ok()));
    // Once nobody reads the first two copies, they are evicted to make room for others.
    drop(held);
    assert!(start(3, anybody(4)).is_ok());
    assert!(start(2, anybody(4)).is_ok());
}

/// A public reader who is refused evicts no copy. This holds when the filesystem is short of space,
/// because the space that jobs' copies would free is left to jobs. It also holds when public
/// readers have no share left.
#[test]
fn a_reader_refused_evicts_nothing() {
    let bounds = Bounds {
        files: 3,
        ..Bounds::default()
    };
    let f = Fixture::new("refused", bounds, "rebuild");
    let files = several(&f, 5);
    let rt = runtime();
    let read = |i: usize, by| rt.block_on(bytes_of(f.open(&files[i].0, by)));
    for i in 0..3 {
        assert!(read(i, a_job(1)).is_ok());
    }
    let kept = f.a.copies.taken();
    *f.a.copies.beside.lock().unwrap() = Some(1 << 20);
    assert!(matches!(read(3, anybody(1)), Err(Refused::Busy)));
    assert_eq!(f.a.copies.taken(), kept);

    // Public readers may hold two copies here. Both are being read, and the room is full.
    *f.a.copies.beside.lock().unwrap() = None;
    let _held = [1, 2].map(|n| f.open(&files[n as usize].0, anybody(n)));
    assert!(matches!(read(3, anybody(3)), Err(Refused::Busy)));
    assert_eq!(f.a.copies.taken(), kept);
    assert!(read(0, a_job(1)).is_ok());
    assert_eq!(f.a.copies.counts().0, 3);
}

/// One client address holds at most half of the room of public readers, however slowly it reads.
/// Copies being made and copies being read both count, and a copy that the client reads twice
/// counts once.
#[test]
fn a_client_leaves_others_their_share() {
    let bounds = Bounds {
        files: 8,
        ..Bounds::default()
    };
    let f = Fixture::new("client", bounds, "rebuild");
    let files = several(&f, 4);
    let rt = runtime();
    let start = |i: usize, by| match f.open(&files[i].0, by).unwrap() {
        Opened::Ready(reader) => Ok(reader),
        Opened::Waiting(waiting) => rt.block_on(waiting.reader()),
        Opened::Refused(why) => Err(why),
    };
    assert!(start(2, a_job(1)).is_ok());
    let mut held: Vec<_> = [0, 1, 0].map(|i| start(i, anybody(1)).ok().unwrap()).into();
    for i in [2, 3] {
        assert!(matches!(start(i, anybody(1)), Err(Refused::Busy)), "{i}");
        assert!(start(i, anybody(2)).is_ok());
    }
    drop(held.remove(0));
    assert!(start(2, anybody(1)).is_err(), "another read of it goes on");
    drop(held.remove(1));
    assert!(start(2, anybody(1)).is_ok());
}

/// The filesystem may have less space than the copies may take. A public reader then gets no new
/// copy that would take the space left to jobs, but it can read the copies that exist.
#[test]
fn readers_who_are_no_job_leave_jobs_what_is_free() {
    let bounds = Bounds {
        // Half of this is more than any filesystem has, so all the free space is left to jobs.
        bytes: 1 << 60,
        ..Bounds::default()
    };
    let f = Fixture::new("scarce", bounds, "rebuild");
    let (file, bytes) = f.folded("one", 20_000);
    assert!(is_busy(f.open(&file, anybody(1))));
    assert!(
        runtime()
            .block_on(bytes_of(f.open(&file, a_job(1))))
            .unwrap()
            == bytes
    );
    // Reading the copy that exists takes no more space.
    assert!(
        runtime()
            .block_on(bytes_of(f.open(&file, anybody(1))))
            .unwrap()
            == bytes
    );
}

/// A reader who is refused for now is told when to ask again. On the distribution surfaces, a
/// reader who lacks a turn is told to come back once a rebuild may have ended. A file too large for
/// the room is an error, without a time to ask again.
#[test]
fn a_reader_turned_away_is_told_when_to_come_back() {
    let bounds = Bounds {
        waiting_jobs: 0,
        waiting_public: 0,
        ..Bounds::default()
    };
    let mut f = Fixture::new("busy", bounds, "rebuild");
    let (_, bytes) = f.folded("one", 20_000);
    let told = |f: &Fixture| {
        let served = f.serve();
        runtime().block_on(async {
            let mut told = Vec::new();
            for r in served.gets("one") {
                let r = r.send().await.unwrap();
                let after = r.headers().get(RETRY_AFTER);
                let after = after.map(|v| v.to_str().unwrap().to_string());
                told.push((r.status().as_u16(), after, r.text().await.unwrap()));
            }
            told
        })
    };
    let answers = |told: &[(u16, Option<String>, String)]| {
        let answers = told
            .iter()
            .map(|(status, after, _)| (*status, after.clone()));
        answers.collect::<Vec<_>>()
    };
    let busy = |after: &str| (503, Some(after.to_string()));
    assert_eq!(answers(&told(&f)), [busy("10"), busy("1"), busy("1")]);

    let slots = (0..).map_while(|_| f.a.hold_body_slots(1, None));
    let slots: Vec<_> = slots.collect();
    assert_eq!(answers(&told(&f))[0], busy("1"));
    drop(slots);

    let bytes = bytes.len() as u64 - 1;
    f.until("alone", |_| Arc::strong_count(&f.a) == 1);
    f.bound(Bounds { bytes, ..bounds }, "rebuild");
    let told = told(&f);
    assert_eq!(answers(&told), [(500, None), (507, None), (507, None)]);
    assert!(
        told[1].2.contains("too large to rebuild on this registry"),
        "{}",
        told[1].2
    );
}

/// Once another process serves the store, a copy is dropped with its last reader. Those who wait
/// for a rebuild still get their file.
#[test]
fn a_retired_process_keeps_no_copy() {
    let f = Fixture::new("retired", Bounds::default(), "gated");
    let files = several(&f, 3);
    let rt = runtime();
    f.go();
    for (file, _) in &files[..2] {
        assert!(rt.block_on(bytes_of(f.open(file, a_job(1)))).is_ok());
    }
    let read = f.open(&files[0].0, a_job(1));
    std::fs::remove_file(f.dir.join("go")).unwrap();
    let waits = f.open(&files[2].0, a_job(1));
    f.until("running", |c| c.counts().2 == 1);
    f.a.retire_rebuilds();
    assert_eq!(f.a.copies.taken().1, 2);
    assert!(rt.block_on(bytes_of(read)).unwrap() == files[0].1);
    assert_eq!(f.a.copies.taken().1, 1);
    f.go();
    assert!(rt.block_on(bytes_of(waits)).unwrap() == files[2].1);
    f.until("nothing is kept", |c| c.taken().1 == 0);
}

/// Whether a read was refused because the rebuilds are stopped.
fn is_stopped(opened: anyhow::Result<Opened>) -> bool {
    matches!(opened.unwrap(), Opened::Refused(Refused::HandingOver))
}

/// If there is no room for a rebuild that no reader waits for, or if a job waits for room, this
/// rebuild is refused at once. When its room and its turn are given back, the job gets both.
#[test]
fn a_turn_leaves_its_room_first() {
    let bounds = Bounds {
        files: 1,
        ..Bounds::default()
    };
    let f = Fixture::new("turn-room", bounds, "gated");
    let (file, bytes) = f.folded("one", 20_000);
    let root = || f.a.store.root.as_ref();
    let turn = f.a.copies.turn(&patiently()).unwrap();
    let room = turn.room(1000, root(), false).unwrap();
    assert!(turn.room(1000, root(), false).err().unwrap().is::<NoRoom>());
    let waits = f.open(&file, a_job(1));
    assert_eq!(f.a.copies.counts(), (1, 1, 1));
    drop(room);
    // The room was given back, but a job is waiting for it.
    assert!(turn.room(1000, root(), false).err().unwrap().is::<NoRoom>());
    drop(turn);
    assert_eq!(f.a.copies.counts(), (1, 0, 1));
    f.go();
    assert!(runtime().block_on(bytes_of(waits)).unwrap() == bytes);
}

/// Background work evicts no copy that was asked for recently.
#[test]
fn background_work_leaves_the_copies_in_use() {
    for (spared, evicts) in [(3600, false), (0, true)] {
        let bounds = Bounds {
            files: 1,
            spared: Duration::from_secs(spared),
            ..Bounds::default()
        };
        let f = Fixture::new("turn-spares", bounds, "rebuild");
        let (file, bytes) = f.folded("one", 20_000);
        let read = || {
            runtime()
                .block_on(bytes_of(f.open(&file, a_job(1))))
                .unwrap()
        };
        assert!(read() == bytes);
        let turn = f.a.copies.turn(&patiently()).unwrap();
        let room = |background| turn.room(1000, f.a.store.root.as_ref(), background);
        assert_eq!(room(true).is_ok(), evicts);
        assert_eq!(f.a.copies.taken().1, !evicts as usize);
        // Work that somebody asked for may evict the copy.
        assert!(room(false).is_ok());
        assert_eq!(f.a.copies.taken().1, 0);
    }
}

/// Background work leaves enough free disk space for the files rebuilt for readers. With just that
/// space, readers that are no job get all the copies they may hold, and the disk still has the room
/// kept for jobs and the headroom.
#[test]
fn background_work_leaves_the_disk_room_for_copies() {
    let mut f = Fixture::new("spare-disk", Bounds::default(), "rebuild");
    let files = ["one", "two"].map(|top| f.folded(top, 20_000));
    let most = files.iter().map(|(_, bytes)| bytes.len() as u64).max();
    let bounds = Bounds {
        bytes: 4 * most.unwrap(),
        headroom: 700,
        ..Bounds::default()
    };
    f.bound(bounds, "rebuild");
    let copies = &f.a.copies;
    let root = f.a.store.root.as_ref();
    let least = bounds.bytes + bounds.headroom;
    *copies.beside.lock().unwrap() = Some(least + 9);
    assert!(copies.leave_free(9, root).unwrap() && !copies.leave_free(10, root).unwrap());
    *copies.beside.lock().unwrap() = Some(least);
    let mut held = Vec::new();
    for (n, (file, bytes)) in (1..).zip(&files) {
        let reader = || f.open(file, anybody(n));
        assert!(runtime().block_on(bytes_of(reader())).unwrap() == *bytes);
        held.push(reader().unwrap());
        // Background work need not leave free again the disk space that the copies already take.
        assert!(copies.leave_free(0, root).unwrap() && !copies.leave_free(1, root).unwrap());
    }
}

/// If a job that lacked room leaves, the rebuild that has the turn can have that room at once.
#[test]
fn a_job_that_left_holds_back_no_turn() {
    let bounds = Bounds {
        files: 1,
        ..Bounds::default()
    };
    let f = Fixture::new("turn-left", bounds, "gated");
    let (file, _) = f.folded("one", 20_000);
    let root = || f.a.store.root.as_ref();
    let turn = f.a.copies.turn(&patiently()).unwrap();
    let room = turn.room(1000, root(), false).unwrap();
    // The job waits for its room, which the turn has. The job must leave before the turn gives the
    // room back: otherwise the job could take it.
    let lacks = f.open(&file, a_job(1));
    assert_eq!(f.a.copies.counts(), (1, 1, 1));
    drop(lacks);
    drop(room);
    assert!(turn.room(1000, root(), false).is_ok());
}

/// A rebuild that no reader waits for fails with [`OverLimit`] if it uses up the time of its own
/// limits, and with [`TooLong`] if the time that its caller gives it ends first.
#[test]
fn a_turn_tells_whose_time_is_up() {
    let f = Fixture::new("turn-time", Bounds::default(), "rebuild");
    let turn = f.a.copies.turn(&patiently()).unwrap();
    let ended = |wall: u64, waits: u64| {
        let wall = Duration::from_millis(wall);
        let limits = Limits {
            wall,
            ..Limits::default()
        };
        let until = Until {
            deadline: Instant::now() + Duration::from_millis(waits),
            ..patiently()
        };
        let work = |until: &Until<'_>| -> anyhow::Result<()> {
            loop {
                std::thread::sleep(until.left()?.min(Duration::from_millis(5)));
            }
        };
        turn.bounded(&limits, &until, work).unwrap_err()
    };
    assert!(ended(20, 60_000).is::<OverLimit>());
    assert!(ended(60_000, 20).is::<TooLong>());
}

/// A rebuild that no reader waits for has at most one of the two turns, so a reader can have the
/// other one. It starts only once no reader waits. Its wait for a turn ends when its caller tells
/// it to stop, or when its time is up.
#[test]
fn work_that_nobody_waits_for_lets_readers_go_first() {
    let f = Fixture::new("turn-order", Bounds::default(), "gated");
    let files = several(&f, 4);
    let copies = &f.a.copies;
    let refused = |stop: bool| {
        let deadline = Instant::now() + Duration::from_millis(50);
        let stop: &dyn Fn() -> bool = &|| stop;
        copies.turn(&Until { deadline, stop }).err().unwrap()
    };
    let turn = copies.turn(&patiently()).unwrap();
    assert!(refused(false).is::<TooLong>());
    assert!(refused(true).is::<Stopped>());
    let readers = [0, 1, 2].map(|i| f.open(&files[i].0, a_job(i as u8)));
    assert_eq!(copies.counts(), (3, 2, 2), "a reader has the other turn");

    let took: Mutex<Vec<usize>> = Mutex::default();
    std::thread::scope(|s| {
        let next = s.spawn(|| {
            let turn = copies.turn(&patiently()).unwrap();
            took.lock().unwrap().push(copies.counts().1);
            drop(turn);
        });
        drop(turn);
        // Readers have both turns now. The work cannot have a turn before a reader ends.
        assert_eq!(copies.counts(), (3, 1, 2));
        assert!(!next.is_finished());
        f.go();
        next.join().unwrap();
    });
    assert_eq!(*took.lock().unwrap(), [0], "no reader waited");
    for reader in readers {
        assert!(runtime().block_on(bytes_of(reader)).is_ok());
    }
}

/// Before another program is executed in the registry's process, the rebuild that checks a fold is
/// stopped like any other rebuild, and no such rebuild starts.
#[test]
fn a_hand_over_stops_the_check_of_a_fold() {
    let f = Fixture::new("check", Bounds::default(), "gated");
    let (file, _) = f.folded("one", 20_000);
    let named = std::fs::read_to_string(tag(&f.a, &file)).unwrap();
    let fold = f.a.store.stored_fold(digest_hex(&named).unwrap()).unwrap();
    let spans = fold.unwrap().fold.spans;
    let change = f.a.change_fold(&file).unwrap().unwrap();
    std::thread::scope(|s| {
        let check = s.spawn(|| change.check_rebuild(&spans, &patiently()));
        f.until("it runs", |c| c.counts().2 == 1);
        assert!(f.a.stop_rebuilds(PATIENCE));
        assert_eq!(f.a.copies.counts().2, 0);
        assert!(check.join().unwrap().unwrap_err().is::<Stopped>());
    });
    let refused = change.check_rebuild(&spans, &patiently()).unwrap_err();
    assert!(refused.is::<Stopped>());
    f.a.resume_rebuilds();
    f.go();
    change.check_rebuild(&spans, &patiently()).unwrap();
}

/// Before another program is executed in the registry's process, the rebuilds under way and the
/// rebuilds that wait are stopped, and no rebuild starts. If the program could not be executed,
/// rebuilds are allowed again.
#[test]
fn a_hand_over_gives_rebuilds_up() {
    let f = Fixture::new("hand-over", Bounds::default(), "gated");
    let files = several(&f, 4);
    let served = f.serve();
    let rt = runtime();
    let opened: Vec<_> = (0..3)
        .map(|i| f.open(&files[i].0, a_job(i as u8)))
        .collect();
    f.until("running", |c| c.counts() == (3, 1, 2));
    assert!(f.a.stop_rebuilds(PATIENCE));
    assert_eq!(f.a.copies.counts(), (3, 0, 0));
    for opened in opened {
        let read = rt.block_on(bytes_of(opened));
        assert!(matches!(read, Err(Refused::HandingOver)));
    }
    assert!(is_stopped(f.open(&files[3].0, a_job(1))));
    f.a.resume_rebuilds();

    // Requests that wait for a rebuild get a 503 while the open requests have their last seconds.
    rt.block_on(async {
        let readers = served.gets("f1").map(|r| tokio::spawn(answer(r)));
        let patience = Instant::now() + PATIENCE;
        while f.a.copies.joined() < 2 {
            assert!(Instant::now() < patience, "{:?}", f.a.copies.counts());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let stopped = crate::handover::drain(&served.state).await.unwrap();
        for r in readers {
            let (status, headers, _) = r.await.unwrap();
            assert_eq!(status, 503);
            assert!(headers.contains(&("retry-after".into(), "1".into())));
        }
        assert!(is_stopped(f.open(&files[1].0, a_job(1))));

        // If the release cannot be executed, the registry can rebuild files again.
        let path = f.dir.join("release");
        std::fs::write(&path, "no program").unwrap();
        let release = vk_peer::update::Binary::open(&path, None).unwrap();
        crate::handover::exec_plain(&release, vk_peer::now_secs() + 3600);
        drop(stopped);
        served.state.handover.resume();
    });
    f.go();
    let (file, bytes) = &files[0];
    assert!(rt.block_on(bytes_of(f.open(file, a_job(1)))).unwrap() == *bytes);
}
