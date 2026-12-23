use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use vk_hub_proto::token::DirGrant;

use super::super::batch::tests::{
    add, content, grant, job, link, listing, open_spec, provenance_at, run as batch, top, upload,
};
use super::super::batch::{Outcome, Refused};
use super::super::dirs::Resolved;
use super::super::objects::{Entry, Kind, Source, Stamp};
use super::super::policy::PathGlob;
use super::super::{Artifacts, ArtifactsSpec};
use super::*;

fn no() -> bool {
    false
}

fn nothing() {}

/// A store with the batch tests' `release` root, and a source directory beside it.
pub(crate) struct Fx {
    pub a: Artifacts,
    pub src: PathBuf,
    pub anchors: Vec<Anchor>,
    pub protected: Vec<(u64, u64)>,
}

pub(crate) fn fx(tag: &str, f: impl FnOnce(&mut ArtifactsSpec)) -> Fx {
    let a = open_spec(&format!("import-{tag}"), f);
    let src = crate::testtmp::root().join(format!("import-src-{tag}"));
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).unwrap();
    mode(&src, 0o755);
    let anchors = vec![Anchor::open(&src).unwrap()];
    let protected = vec![identity(a.root())];
    Fx {
        a,
        src,
        anchors,
        protected,
    }
}

fn identity(p: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).unwrap();
    (m.dev(), m.ino())
}

pub(crate) fn mode(p: &Path, m: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

/// Write `bytes` at `rel` below `root`, world-readable, modified at `mtime`.
pub(crate) fn put(root: &Path, rel: &str, bytes: &[u8], mtime: u64) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, bytes).unwrap();
    mode(&p, 0o644);
    let f = std::fs::File::options().write(true).open(&p).unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(mtime))
        .unwrap();
}

pub(crate) fn req(fx: &Fx, rel: &str, to: &str) -> Request {
    let (root, top, path) = parse_to(to).unwrap();
    let mut source = fx.src.clone();
    if !rel.is_empty() {
        source.push(rel);
    }
    Request {
        source,
        root,
        top,
        path,
        jobs: 2,
        ..Request::default()
    }
}

pub(crate) struct Ran {
    /// The paths the scan found, and the files and bytes the last progress counted.
    pub scanned: usize,
    pub progress: (u64, u64),
    pub status: Status,
    pub summary: Summary,
    pub lines: Vec<Line>,
}

impl Ran {
    pub fn action(&self, path: &str) -> Option<&str> {
        self.lines
            .iter()
            .find(|l| l.path == path)
            .map(|l| l.action.as_str())
    }

    pub fn line(&self, path: &str) -> &Line {
        self.lines
            .iter()
            .find(|l| l.path == path)
            .unwrap_or_else(|| panic!("no line for {path}: {:?}", self.lines))
    }
}

pub(crate) fn go_with(fx: &Fx, r: &Request, ctl: &Control<'_>) -> Ran {
    let lines = Mutex::new(Vec::new());
    let counts = Mutex::new((0, (0, 0)));
    let emit = |e: Event<'_>| match e {
        Event::Line(l) => lines.lock().unwrap().push(l.clone()),
        Event::Scanned { paths } => counts.lock().unwrap().0 = paths,
        Event::Progress { files, bytes } => {
            let mut c = counts.lock().unwrap();
            c.1 = c.1.max((files, bytes));
        }
    };
    let caller = Caller {
        anchors: &fx.anchors,
        protected: &fx.protected,
        control: ctl,
        emit: &emit,
    };
    let (status, summary) = super::run(&fx.a, r, &caller).unwrap();
    let (scanned, progress) = counts.into_inner().unwrap();
    Ran {
        scanned,
        progress,
        status,
        summary,
        lines: lines.into_inner().unwrap(),
    }
}

pub(crate) const IDLE: Control<'static> = Control {
    read_only: &no,
    cancelled: &no,
    between_chunks: &nothing,
    before_commit: &nothing,
    in_commit: &nothing,
};

pub(crate) fn go(fx: &Fx, r: &Request) -> Ran {
    go_with(fx, r, &IDLE)
}

/// Every entry of `dir`'s tree, by path, links not followed.
fn entries(a: &Artifacts, dir: &Directory) -> BTreeMap<String, Entry> {
    fn below(a: &Artifacts, tree: &ObjectRef, at: &str, out: &mut BTreeMap<String, Entry>) {
        for e in a.entries(tree).unwrap() {
            let path = match at {
                "" => e.name.clone(),
                _ => format!("{at}/{}", e.name),
            };
            if let Kind::Dir(_) = e.kind {
                below(a, &e.object, &path, out);
            }
            out.insert(path, e);
        }
    }
    let mut out = BTreeMap::new();
    if let Some((_, r)) = a.current(dir).unwrap() {
        below(a, &r.current, "", &mut out);
    }
    out
}

/// A tree as it is read back: names, kinds, modes, mtimes, link targets and provenance.
#[test]
fn an_import_adds_a_tree_as_it_is() {
    let fx = fx("basic", |_| {});
    put(&fx.src, "a.iso", b"an iso", 1_600_000_000);
    put(&fx.src, "sub/b.txt", b"notes", 1_600_000_100);
    std::fs::create_dir_all(fx.src.join("empty")).unwrap();
    std::os::unix::fs::symlink("a.iso", fx.src.join("latest.iso")).unwrap();
    std::os::unix::fs::symlink("x.test-report.zip", fx.src.join("report.zip")).unwrap();
    let r = req(&fx, "", "release:iso/main/");
    let plan = go(
        &fx,
        &Request {
            plan: true,
            ..r.clone()
        },
    );
    assert_eq!(plan.status, Status::Complete, "{:?}", plan.lines);
    assert_eq!(plan.action("main/a.iso"), Some("add"));
    assert!(
        fx.a.current(&top("iso")).unwrap().is_none(),
        "a plan writes nothing"
    );
    let ran = go(&fx, &r);
    assert_eq!(ran.status, Status::Complete, "{:?}", ran.lines);
    assert_eq!(ran.scanned, 6);
    assert_eq!(ran.progress, (2, 11));
    assert_eq!(ran.summary.bytes, 11);
    for (path, action) in [
        ("main", "added"),
        ("main/a.iso", "added"),
        ("main/sub", "added"),
        ("main/sub/b.txt", "added"),
        ("main/empty", "added"),
        ("main/latest.iso", "added"),
        ("main/report.zip", "dangling"),
    ] {
        assert_eq!(ran.action(path), Some(action), "{path}");
    }
    let iso = top("iso");
    assert_eq!(
        content(&fx.a, &iso, "main/latest.iso"),
        Some(crate::sha256_hex_raw(b"an iso"))
    );
    let all = entries(&fx.a, &iso);
    assert_eq!(
        (all["main/a.iso"].mode, all["main/a.iso"].mtime),
        (0o644, 1_600_000_000)
    );
    assert_eq!(all["main/sub/b.txt"].mtime, 1_600_000_100);
    assert_eq!(all["main"].mode, 0o755);
    assert_eq!(
        all["main/report.zip"].kind,
        Kind::Link {
            target: "x.test-report.zip".into()
        }
    );
    // Listings read legacy provenance, with no owner or stamp.
    for path in ["main", "main/a.iso", "main/latest.iso", "main/empty"] {
        let (p, e) = provenance_at(&fx.a, &iso, path);
        assert_eq!(
            (p.published.as_ref(), p.owner.as_ref()),
            (None, None),
            "{path}"
        );
        assert_eq!(p.sources.get(path), Some(&Source::Legacy), "{path}");
        assert_eq!((e.owner, e.order, e.origin), (None, None, None));
        assert_eq!(
            super::super::dist::listing::projection(&p, path),
            serde_json::json!({"source": "legacy"})
        );
    }
    let (record, rec) = fx.a.current(&iso).unwrap().unwrap();
    assert_eq!(rec.published, Stamp::None);
    assert_eq!(ran.summary.record.as_deref(), Some(record.as_str()));
    // Again: nothing to add, nothing committed.
    let again = go(&fx, &r);
    assert_eq!(again.status, Status::Complete);
    assert_eq!(again.action("main/a.iso"), Some("present"));
    assert_eq!(again.action("main/latest.iso"), Some("present"));
    assert_eq!(fx.a.current(&iso).unwrap().unwrap().0, record);
}

/// Whatever is in the tree before a run is there after it, as it was; a dangling link whose
/// target the run adds resolves.
#[test]
fn an_import_changes_nothing_that_is_there() {
    let fx = fx("invariance", |_| {});
    let a = &fx.a;
    let iso = top("iso");
    let grants = [grant("release:iso/")];
    let ci = job(10, "main", true);
    let x = upload(a, &ci, b"job x");
    batch(
        a,
        &iso,
        "",
        &ci,
        &grants,
        &[
            add("main/x.iso", &x),
            link("main/latest.iso", "x.iso"),
            link("main/doc", "doc.pdf"),
        ],
    )
    .unwrap();
    // A copied subtree.
    let space = Directory::Space {
        gitlab: super::super::batch::tests::GITLAB.into(),
        project_id: 7,
        pipeline: 10,
    };
    batch(a, &space, "", &ci, &[], &[add("out/y", &x)]).unwrap();
    batch(a, &iso, "", &ci, &grants, &[add("v1", "space:out")]).unwrap();
    // A directory its ref claimed through a placeholder grant.
    let mine = job(11, "feature/a", true);
    let owned = [DirGrant {
        owned: Some(2),
        ..grant("release:iso/feature_a/")
    }];
    let f = upload(a, &mine, b"feature");
    batch(a, &iso, "", &mine, &owned, &[add("feature_a/f", &f)]).unwrap();
    // An earlier import.
    put(&fx.src, "first/old", b"old", 1_500_000_000);
    assert_eq!(
        go(&fx, &req(&fx, "first", "release:iso/legacy/")).status,
        Status::Complete
    );
    let before = entries(a, &iso);
    assert!(before["v1"].origin.is_some() && before["main/latest.iso"].order.is_some());
    assert!(before["feature_a"].owner.is_some());

    let src = fx.src.join("second");
    put(&src, "main/x.iso", b"other bytes", 1);
    put(&src, "main/new.iso", b"new", 1);
    put(&src, "main/doc.pdf", b"a doc", 1);
    put(&src, "v1/new", b"new", 1);
    put(&src, "v1/y", b"job x", 1);
    put(&src, "feature_a/new", b"new", 1);
    put(&src, "legacy/old", b"OLD", 1);
    put(&src, "legacy/more", b"more", 1);
    std::os::unix::fs::symlink("y", src.join("main/latest.iso")).unwrap();
    let ran = go(&fx, &req(&fx, "second", "release:iso/"));
    assert_eq!(ran.status, Status::Incomplete);
    assert_eq!(ran.line("main/x.iso").holder.as_deref(), Some("job"));
    assert_eq!(ran.line("main/latest.iso").holder.as_deref(), Some("job"));
    assert_eq!(ran.line("v1/new").holder.as_deref(), Some("frozen"));
    assert_eq!(ran.line("v1/y").holder.as_deref(), Some("frozen"));
    assert_eq!(ran.action("legacy/old"), Some("present"), "same size");
    for path in [
        "main/new.iso",
        "main/doc.pdf",
        "feature_a/new",
        "legacy/more",
    ] {
        assert_eq!(ran.action(path), Some("added"), "{path}");
    }
    let after = entries(a, &iso);
    for (path, e) in &before {
        let n = &after[path];
        assert_eq!(
            (
                &n.name, n.mode, n.mtime, &n.set, &n.owner, n.order, &n.origin
            ),
            (
                &e.name, e.mode, e.mtime, &e.set, &e.owner, e.order, &e.origin
            ),
            "{path}"
        );
        match (&e.kind, &n.kind) {
            (Kind::Dir(_), Kind::Dir(_)) => {}
            _ => assert_eq!((&n.kind, &n.object), (&e.kind, &e.object), "{path}"),
        }
    }
    assert_eq!(
        content(a, &iso, "main/doc"),
        Some(crate::sha256_hex_raw(b"a doc"))
    );
    // `--compare` tells the same size from the same bytes.
    let compared = go(
        &fx,
        &Request {
            compare: true,
            ..req(&fx, "second", "release:iso/")
        },
    );
    assert_eq!(
        compared.line("legacy/old").holder.as_deref(),
        Some("legacy")
    );
    assert_eq!(compared.action("legacy/more"), Some("present"));
}

/// Nothing is added at or below a copy or an existing created-once path, the top included;
/// a created-once directory is added whole or not at all, and only from its own directory.
#[test]
fn created_once_paths_are_added_whole_once() {
    let fx = fx("create-once", |s| {
        s.publish[0]
            .create_once
            .push(PathGlob::parse("frozen").unwrap());
    });
    let delivery = top("delivery");
    put(&fx.src, "r1/a", b"a", 1);
    put(&fx.src, "r1/b", b"b", 1);
    let ran = go(&fx, &req(&fx, "r1", "release:delivery/r1/"));
    assert_eq!(ran.status, Status::Complete, "{:?}", ran.lines);
    assert_eq!(listing(&fx.a, &delivery, "r1"), ["a", "b"]);
    put(&fx.src, "r1/c", b"c", 1);
    let ran = go(&fx, &req(&fx, "r1", "release:delivery/r1/"));
    assert_eq!(ran.line("r1/c").holder.as_deref(), Some("frozen"));
    assert_eq!(listing(&fx.a, &delivery, "r1"), ["a", "b"]);
    // Below a missing created-once directory: refused.
    put(&fx.src, "r2/a", b"a", 1);
    let ran = go(&fx, &req(&fx, "r2", "release:delivery/r2/sub/"));
    assert!(matches!(ran.status, Status::Refused(ref why) if why.contains("created once")));
    // A member the run cannot bring holds the whole unit back, a link to it included.
    put(&fx.src, "r2/private", b"p", 1);
    mode(&fx.src.join("r2/private"), 0o600);
    std::os::unix::fs::symlink("private", fx.src.join("r2/latest")).unwrap();
    let ran = go(&fx, &req(&fx, "", "release:delivery/"));
    assert_eq!(ran.status, Status::Incomplete);
    assert_eq!(ran.line("r2/private").reason.as_deref(), Some("private"));
    assert_eq!(
        ran.line("r2/latest").reason.as_deref(),
        Some("target-missing")
    );
    assert_eq!(ran.action("r2/a"), Some("incomplete-unit"));
    assert_eq!(ran.action("r2"), Some("incomplete-unit"));
    assert_eq!(listing(&fx.a, &delivery, ""), ["r1"]);
    mode(&fx.src.join("r2/private"), 0o644);
    let ran = go(&fx, &req(&fx, "", "release:delivery/"));
    assert_eq!(ran.action("r2/latest"), Some("added"));
    assert_eq!(listing(&fx.a, &delivery, "r2"), ["a", "latest", "private"]);
    // A created-once top: whole, once.
    put(&fx.src, "f/x", b"x", 1);
    assert_eq!(
        go(&fx, &req(&fx, "f", "release:frozen/")).status,
        Status::Complete
    );
    put(&fx.src, "f/y", b"y", 1);
    let ran = go(&fx, &req(&fx, "f", "release:frozen/"));
    assert_eq!(ran.line("y").holder.as_deref(), Some("frozen"));
}

/// What a job writes between the plan and the commit wins: the commit looks every path up
/// again, and drops what can no longer stand.
#[test]
fn the_commit_sees_what_changed_since_the_plan() {
    let fx = fx("between", |_| {});
    put(&fx.src, "a.iso", b"import", 1);
    put(&fx.src, "f/x", b"x", 1);
    put(&fx.src, "same", b"same bytes", 1);
    let iso = top("iso");
    let ci = job(20, "main", false);
    let once = AtomicBool::new(false);
    let hook = || {
        if once.swap(true, Ordering::SeqCst) {
            return;
        }
        let other = upload(&fx.a, &ci, b"job's");
        let same = upload_cut(&fx.a, &ci, b"same bytes");
        let done = batch(
            &fx.a,
            &iso,
            "",
            &ci,
            &[grant("release:iso/")],
            &[
                add("main/a.iso", &other),
                add("main/f", &other),
                add("main/same", &same),
            ],
        )
        .unwrap();
        assert_eq!(done.ops, [Outcome::Applied; 3]);
    };
    let ctl = Control {
        before_commit: &hook,
        ..IDLE
    };
    let ran = go_with(&fx, &req(&fx, "", "release:iso/main/"), &ctl);
    assert_eq!(ran.status, Status::Incomplete);
    assert_eq!(ran.line("main/a.iso").holder.as_deref(), Some("job"));
    assert_eq!(ran.action("main/f"), Some("conflict"));
    assert_eq!(ran.action("main/f/x"), Some("conflict"));
    assert_eq!(ran.action("main/same"), Some("present"), "the same object");
    assert_eq!(
        content(&fx.a, &iso, "main/a.iso"),
        Some(crate::sha256_hex_raw(b"job's"))
    );
}

/// A file a job adds between the plan and the commit is present when it holds the same bytes,
/// however the job cut them, and a conflict when it holds others of the same length or sits
/// on a path created once.
#[test]
fn the_commit_compares_what_a_job_added_by_its_bytes() {
    let fx = fx("between-bytes", |s| {
        s.publish[0]
            .create_once
            .push(PathGlob::parse("iso/main/once").unwrap());
    });
    put(&fx.src, "recut", b"same bytes", 1);
    put(&fx.src, "other", b"these bytes", 1);
    put(&fx.src, "once", b"once bytes", 1);
    let iso = top("iso");
    let ci = job(20, "main", false);
    let once = AtomicBool::new(false);
    let hook = || {
        if once.swap(true, Ordering::SeqCst) {
            return;
        }
        let ops = [
            add("main/recut", &upload(&fx.a, &ci, b"same bytes")),
            add("main/other", &upload(&fx.a, &ci, b"those bytes")),
            add("main/once", &upload(&fx.a, &ci, b"once bytes")),
        ];
        let done = batch(&fx.a, &iso, "", &ci, &[grant("release:iso/")], &ops).unwrap();
        assert_eq!(done.ops, [Outcome::Applied; 3]);
    };
    let ctl = Control {
        before_commit: &hook,
        ..IDLE
    };
    let ran = go_with(&fx, &req(&fx, "", "release:iso/main/"), &ctl);
    assert_eq!(ran.status, Status::Incomplete, "{:?}", ran.lines);
    assert_eq!(ran.action("main/recut"), Some("present"), "cut another way");
    assert_eq!(ran.line("main/other").holder.as_deref(), Some("job"));
    assert_eq!(ran.line("main/once").holder.as_deref(), Some("frozen"));
    assert_eq!(
        content(&fx.a, &iso, "main/other"),
        Some(crate::sha256_hex_raw(b"those bytes"))
    );
}

/// A file revoked while the run stores it is not added.
#[test]
fn a_file_revoked_meanwhile_is_skipped() {
    let fx = fx("revoked", |_| {});
    put(&fx.src, "bad", b"bad bytes", 1);
    put(&fx.src, "good", b"good bytes", 1);
    let hook = || {
        fx.a.revoke(&crate::sha256_hex_raw(b"bad bytes"), "ops")
            .unwrap()
            .unwrap();
    };
    let ctl = Control {
        before_commit: &hook,
        ..IDLE
    };
    let ran = go_with(&fx, &req(&fx, "", "release:iso/"), &ctl);
    assert_eq!(ran.line("bad").reason.as_deref(), Some("revoked"));
    assert_eq!(ran.action("good"), Some("added"));
    assert_eq!(listing(&fx.a, &top("iso"), ""), ["good"]);
}

/// A run passing a quota commits nothing.
#[test]
fn a_quota_refusal_commits_nothing() {
    let fx = fx_quota("quota");
    put(&fx.src, "big", b"more than eight bytes", 1);
    // The plan says so, by the sizes it scanned; the run stores nothing.
    let plan = go(
        &fx,
        &Request {
            plan: true,
            ..req(&fx, "", "release:iso/")
        },
    );
    assert!(matches!(plan.status, Status::Failed(ref why) if why.contains("release:iso")));
    assert_eq!(plan.action("big"), Some("add"));
    let ran = go(&fx, &req(&fx, "", "release:iso/"));
    assert!(matches!(ran.status, Status::Failed(ref why) if why.contains("release:iso")));
    assert_eq!(ran.progress, (0, 0), "nothing stored");
    let hex = crate::sha256_hex_raw(b"more than eight bytes");
    assert!(fx.a.store.find_blob(&hex).is_none());
    assert!(fx.a.current(&top("iso")).unwrap().is_none());
    // Past the estimate, the commit still holds the run to its quota.
    let fx = fx_quota("quota-commit");
    put(&fx.src, "small", b"small", 1);
    let hook = || {
        let ci = job(21, "main", false);
        let x = upload(&fx.a, &ci, b"four");
        batch(
            &fx.a,
            &top("iso"),
            "",
            &ci,
            &[grant("release:iso/")],
            &[add("x", &x)],
        )
        .unwrap();
    };
    let ctl = Control {
        before_commit: &hook,
        ..IDLE
    };
    let ran = go_with(&fx, &req(&fx, "", "release:iso/"), &ctl);
    assert!(matches!(ran.status, Status::Failed(ref why) if why.contains("release:iso")));
    assert_eq!(listing(&fx.a, &top("iso"), ""), ["x"]);
}

/// A store whose `release:iso` holds 8 bytes.
fn fx_quota(tag: &str) -> Fx {
    fx(tag, |s| {
        s.publish[0].quota.insert(
            "iso".into(),
            super::super::batch::tests::quota(Some(8), None),
        );
    })
}

/// A client gone while the source is read stops the run there, at the next directory, a
/// plan's too.
#[test]
fn a_scan_stops_when_its_client_goes() {
    let fx = fx("scan-stop", |_| {});
    put(&fx.src, "d/e/f", b"f", 1);
    for plan in [true, false] {
        // Gone once the source's own directory is read.
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let gone = || asked.fetch_add(1, Ordering::SeqCst) >= 1;
        let ctl = Control {
            cancelled: &gone,
            ..IDLE
        };
        let r = Request {
            plan,
            ..req(&fx, "", "release:iso/")
        };
        let ran = go_with(&fx, &r, &ctl);
        assert_eq!(ran.status, Status::Stopped(Stop::Cancelled));
        assert_eq!(ran.scanned, 0, "stopped in the scan");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            3,
            "the source, `d`, then the run"
        );
    }
}

/// A lossy rendering of an invalid name must never shadow a valid sibling.
#[test]
fn a_lossy_name_shadows_no_valid_one() {
    use std::os::unix::ffi::OsStrExt;
    let fx = fx("lossy", |_| {});
    put(&fx.src, "a\u{FFFD}/f", b"f", 1);
    std::os::unix::fs::symlink("a\u{FFFD}/f", fx.src.join("ln")).unwrap();
    let bad = fx.src.join(std::ffi::OsStr::from_bytes(b"a\xff"));
    std::fs::create_dir(&bad).unwrap();
    mode(&bad, 0o755);
    // Under a created-once root too: the valid directory is whole.
    let ran = go(&fx, &req(&fx, "", "release:delivery/"));
    assert_eq!(ran.action("a\u{FFFD}/f"), Some("added"), "{:?}", ran.lines);
    let ran = go(&fx, &req(&fx, "", "release:iso/"));
    assert_eq!(ran.action("a\u{FFFD}/f"), Some("added"), "{:?}", ran.lines);
    assert_eq!(ran.action("ln"), Some("added"));
    assert_eq!(
        ran.lines
            .iter()
            .filter(|l| l.reason.as_deref() == Some("name"))
            .count(),
        1
    );
}

/// Leases protect imported blobs from gc before commit. A commit refused at the cap
/// recounts the store to pick up the space gc freed.
#[test]
fn a_gc_elsewhere_takes_nothing_and_frees_room() {
    let block = 4096;
    let fx = fx("gc", |s| s.cap = 64 * block);
    put(&fx.src, "f", b"imported", 1);
    let once = AtomicBool::new(false);
    let hook = || {
        if once.swap(true, Ordering::SeqCst) {
            return;
        }
        // Another writer takes the room, unseen until counted; then a gc elsewhere collects
        // what nothing references, which it was.
        let mut x = 5u64;
        let noise: Vec<u8> = (0..60 * block)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 56) as u8
            })
            .collect();
        fx.a.store.put_blob(&noise).unwrap();
        fx.a.recount().unwrap();
        let policy = (Duration::ZERO, Duration::ZERO, false);
        super::super::gc_to(&mut Vec::new(), "vk-registry", fx.a.root(), policy).unwrap();
    };
    let ctl = Control {
        before_commit: &hook,
        ..IDLE
    };
    let ran = go_with(&fx, &req(&fx, "", "release:iso/"), &ctl);
    assert_eq!(ran.status, Status::Complete, "{:?}", ran.lines);
    assert_eq!(
        content(&fx.a, &top("iso"), "f"),
        Some(crate::sha256_hex_raw(b"imported"))
    );
}

/// A blob lost between the store and the commit is stored again, once.
#[test]
fn a_lost_object_is_stored_again() {
    let fx = fx("lost", |_| {});
    put(&fx.src, "f", b"lost and found", 1);
    let once = AtomicBool::new(false);
    let hook = || {
        if !once.swap(true, Ordering::SeqCst) {
            let hex = crate::sha256_hex_raw(b"lost and found");
            let (path, _) = fx.a.store.find_blob(&hex).unwrap();
            std::fs::remove_file(path).unwrap();
        }
    };
    let ctl = Control {
        before_commit: &hook,
        ..IDLE
    };
    let ran = go_with(&fx, &req(&fx, "", "release:iso/"), &ctl);
    assert_eq!(ran.status, Status::Complete, "{:?}", ran.lines);
    assert_eq!(
        content(&fx.a, &top("iso"), "f"),
        Some(crate::sha256_hex_raw(b"lost and found"))
    );
}

/// [`upload`], cut as the agent cuts: `file:<digest>`.
fn upload_cut(a: &Artifacts, ci: &vk_hub_proto::token::CiClaims, bytes: &[u8]) -> String {
    let staging = super::super::files::Staging {
        gitlab: ci.gitlab.clone(),
        project_id: ci.project_id,
        pipeline: ci.pipeline,
    };
    let mut digests = Vec::new();
    vk_core::cdc::cut(bytes, vk_core::cdc::class(bytes.len() as u64), |c| {
        a.put_chunk(&staging, &c.digest, c.data).unwrap().unwrap();
        digests.push(c.digest);
        Ok(())
    })
    .unwrap();
    let done = a.complete_file(&staging, &digests, &[]).unwrap().unwrap();
    format!("file:{}", done.digest)
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 56) as u8
        })
        .collect()
}

/// No write is taken once the registry hands over, or is read-only, during the store or
/// before the commit; nothing is committed.
#[test]
fn hand_over_and_read_only_stop_the_run() {
    let fx = fx("stops", |_| {});
    put(&fx.src, "f", b"f", 1);
    let r = req(&fx, "", "release:iso/");
    assert!(fx.a.stop_writes(Duration::ZERO));
    assert_eq!(go(&fx, &r).status, Status::Stopped(Stop::HandingOver));
    fx.a.resume_writes();
    let yes = || true;
    let ctl = Control {
        read_only: &yes,
        ..IDLE
    };
    assert_eq!(
        go_with(&fx, &r, &ctl).status,
        Status::Stopped(Stop::ReadOnly)
    );
    let flag = AtomicBool::new(false);
    let read_only = || flag.load(Ordering::SeqCst);
    let set = || flag.store(true, Ordering::SeqCst);
    let ctl = Control {
        read_only: &read_only,
        before_commit: &set,
        ..IDLE
    };
    assert_eq!(
        go_with(&fx, &r, &ctl).status,
        Status::Stopped(Stop::ReadOnly)
    );
    // Between two chunks of a file.
    put(&fx.src, "big", &noise(12 << 20, 9), 1);
    flag.store(false, Ordering::SeqCst);
    let ctl = Control {
        read_only: &read_only,
        between_chunks: &set,
        ..IDLE
    };
    assert_eq!(
        go_with(&fx, &r, &ctl).status,
        Status::Stopped(Stop::ReadOnly)
    );
    let gone = || true;
    let ctl = Control {
        cancelled: &gone,
        ..IDLE
    };
    assert_eq!(
        go_with(&fx, &r, &ctl).status,
        Status::Stopped(Stop::Cancelled)
    );
    assert!(fx.a.current(&top("iso")).unwrap().is_none());
}

/// Every blob of a stored file is leased until the run ends, across as many lease files as
/// the limit takes, each line a blob's name.
#[test]
fn what_a_run_stores_is_leased() {
    let fx = fx("leases", |_| {});
    put(&fx.src, "f", &noise(6 << 20, 4), 1);
    put(&fx.src, "g", b"small", 1);
    let ingest = Ingest::with_lease_limit(&fx.a, &IDLE, 200);
    let s = source::scan(
        &fx.anchors[0],
        &ScanOptions {
            to_source: &[],
            dest: &[],
            exclude: &[],
            include_private: false,
            young_after: None,
            protected: &[],
            stopped: &|| false,
        },
    )
    .unwrap();
    let mut closure = Vec::new();
    for item in &s.items {
        match ingest.file(&fx.anchors[0], &[], item).unwrap() {
            Got::Stored(ing) => closure.extend(ing.closure),
            _ => panic!("not stored"),
        }
    }
    assert!(ingest.lease_files() > 2);
    let mut leased = std::collections::HashSet::new();
    for e in std::fs::read_dir(fx.a.root().join("leases")).unwrap() {
        for line in std::fs::read_to_string(e.unwrap().path()).unwrap().lines() {
            assert!(line.is_empty() || crate::is_blob_hex(line), "{line:?}");
            leased.insert(line.to_string());
        }
    }
    for d in &closure {
        assert!(leased.contains(crate::digest_hex(d).unwrap()), "{d}");
    }
    drop(ingest);
    assert_eq!(
        std::fs::read_dir(fx.a.root().join("leases"))
            .unwrap()
            .count(),
        0
    );
}

/// Each kind of link: imported, dangling, out of the top, looping, absolute, or to what the
/// run leaves out.
#[test]
fn links_are_kept_inside_their_top() {
    let fx = fx("links", |_| {});
    put(&fx.src, "d/f", b"f", 1);
    put(&fx.src, "d/private", b"p", 1);
    mode(&fx.src.join("d/private"), 0o600);
    let ln = |target: &str, at: &str| std::os::unix::fs::symlink(target, fx.src.join(at)).unwrap();
    ln("f", "d/ok");
    ln("../d/f", "d/up");
    ln("../../../x", "d/out");
    ln("loop2", "d/loop1");
    ln("loop1", "d/loop2");
    ln("/etc/hosts", "d/abs");
    ln("private", "d/hidden");
    ln("nowhere", "d/dangling");
    ln("f/below", "d/through-file");
    let ran = go(&fx, &req(&fx, "", "release:iso/main/"));
    for (path, action) in [
        ("main/d/ok", "added"),
        ("main/d/up", "added"),
        ("main/d/out", "link-out"),
        ("main/d/loop1", "link-out"),
        ("main/d/abs", "skipped"),
        ("main/d/hidden", "skipped"),
        ("main/d/dangling", "dangling"),
        ("main/d/through-file", "dangling"),
    ] {
        assert_eq!(ran.action(path), Some(action), "{path}");
    }
    assert_eq!(
        ran.line("main/d/hidden").reason.as_deref(),
        Some("target-missing")
    );
    // What the reader's walk makes of what was added agrees.
    let (_, r) = fx.a.current(&top("iso")).unwrap().unwrap();
    assert!(matches!(
        fx.a.resolve(&r.current, "main/d/up").unwrap(),
        Some((Resolved::File(_), _))
    ));
    assert!(
        fx.a.resolve(&r.current, "main/d/dangling")
            .unwrap()
            .is_none()
    );
}

/// An imported file is the very object a job's upload of the same bytes makes: a job's add
/// of it is a retry, and an import of what a job published finds it present.
#[test]
fn an_imported_file_is_the_one_a_job_uploads() {
    let fx = fx("cutter", |_| {});
    let bytes = noise(20 << 20, 11);
    put(&fx.src, "big.iso", &bytes, 1);
    assert_eq!(
        go(&fx, &req(&fx, "", "release:iso/")).status,
        Status::Complete
    );
    let iso = top("iso");
    let imported = entries(&fx.a, &iso)["big.iso"].object.digest.clone();
    let ci = job(30, "main", false);
    let staging = super::super::files::Staging {
        gitlab: ci.gitlab.clone(),
        project_id: ci.project_id,
        pipeline: ci.pipeline,
    };
    let mut digests = Vec::new();
    vk_core::cdc::cut(&bytes[..], vk_core::cdc::class(bytes.len() as u64), |c| {
        fx.a.put_chunk(&staging, &c.digest, c.data)
            .unwrap()
            .unwrap();
        digests.push(c.digest);
        Ok(())
    })
    .unwrap();
    assert!(digests.len() > 2);
    let done =
        fx.a.complete_file(&staging, &digests, &[])
            .unwrap()
            .unwrap();
    assert_eq!(done.digest, imported);
    let source = format!("file:{}", done.digest);
    let grants = [grant("release:iso/")];
    let r = batch(&fx.a, &iso, "", &ci, &grants, &[add("big.iso", &source)]).unwrap();
    assert_eq!(r.ops, [Outcome::Unchanged]);
    // The other way round.
    batch(
        &fx.a,
        &iso,
        "",
        &ci,
        &grants,
        &[add("job/big.iso", &source)],
    )
    .unwrap();
    put(&fx.src, "again/job/big.iso", &bytes, 1);
    let ran = go(
        &fx,
        &Request {
            compare: true,
            ..req(&fx, "again", "release:iso/")
        },
    );
    assert_eq!(ran.action("job/big.iso"), Some("present"));
    let other = upload(&fx.a, &ci, b"another");
    let r = batch(&fx.a, &iso, "", &ci, &grants, &[add("big.iso", &other)]);
    assert!(matches!(r, Err(Refused::Conflict { .. })), "{r:?}");
}

/// An import commit is unstamped: a ref's last publication stays the tree before it.
#[test]
fn an_import_commit_carries_no_stamp() {
    let fx = fx("stamp", |_| {});
    let iso = top("iso");
    let ci = job(40, "main", true);
    let x = upload(&fx.a, &ci, b"x");
    batch(
        &fx.a,
        &iso,
        "",
        &ci,
        &[grant("release:iso/")],
        &[add("x", &x)],
    )
    .unwrap();
    let (_, before) = fx.a.current(&iso).unwrap().unwrap();
    assert!(matches!(before.published, Stamp::By(_)));
    put(&fx.src, "y", b"y", 1);
    assert_eq!(
        go(&fx, &req(&fx, "", "release:iso/")).status,
        Status::Complete
    );
    let (digest, after) = fx.a.current(&iso).unwrap().unwrap();
    assert_eq!(after.published, Stamp::None);
    assert_ne!(after.current, before.current);
    // A lookup by the ref passes over the import to the tree the ref published.
    use super::super::dist::{listing::Budget, snapshot};
    let want = snapshot::Want {
        project_id: 7,
        git_ref: "refs/heads/main".into(),
        gitlab: None,
    };
    let found = snapshot::published(
        &snapshot::Cache::default(),
        &iso.repository().unwrap(),
        &digest,
        &after,
        &want,
        vk_peer::now_secs(),
        &Budget::unspent(),
        |r| super::super::objects::parse_history(&fx.a.object(r)?),
    )
    .unwrap();
    assert!(
        matches!(&found, snapshot::Scan::Found(f) if f.tree == before.current),
        "{found:?}"
    );
}

/// A hand-over begun while an import write is under way waits for it, and the run stops at
/// its next write; one begun while the commit holds the directory's lock waits for the
/// commit, which completes.
#[test]
fn a_hand_over_waits_for_the_import_write_under_way() {
    let fx = fx("handover-inflight", |_| {});
    put(&fx.src, "f", b"f", 1);
    let r = Request {
        jobs: 1,
        ..req(&fx, "", "release:iso/")
    };
    /// A hand-over begun on another thread, once it refuses writes, still waiting.
    fn waits<'s>(
        s: &'s std::thread::Scope<'s, '_>,
        a: &'s Artifacts,
    ) -> std::thread::ScopedJoinHandle<'s, bool> {
        let h = s.spawn(|| a.stop_writes(Duration::from_secs(30)));
        while !a.handing_over() {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(50));
        assert!(!h.is_finished(), "the hand-over waits");
        h
    }
    std::thread::scope(|s| {
        let waited = Mutex::new(None);
        // Called inside each store write, under its guard.
        let in_write = || {
            let mut w = waited.lock().unwrap();
            if w.is_none() {
                *w = Some(waits(s, &fx.a));
            }
            false
        };
        let ctl = Control {
            read_only: &in_write,
            ..IDLE
        };
        let ran = go_with(&fx, &r, &ctl);
        assert_eq!(ran.status, Status::Stopped(Stop::HandingOver));
        let h = waited.lock().unwrap().take().unwrap();
        assert!(h.join().unwrap(), "the write under way ended");
    });
    fx.a.resume_writes();
    std::thread::scope(|s| {
        let waited = Mutex::new(None);
        let in_commit = || *waited.lock().unwrap() = Some(waits(s, &fx.a));
        let ctl = Control {
            in_commit: &in_commit,
            ..IDLE
        };
        let ran = go_with(&fx, &r, &ctl);
        assert_eq!(ran.status, Status::Complete, "{:?}", ran.lines);
        let h = waited.lock().unwrap().take().unwrap();
        assert!(h.join().unwrap(), "the commit ended");
    });
    fx.a.resume_writes();
    assert_eq!(listing(&fx.a, &top("iso"), ""), ["f"]);
}

/// Near the cap, an import's reservation and a job's upload count together: neither is
/// admitted on room the other holds.
#[test]
fn an_import_and_an_upload_share_the_cap() {
    let len = 100_000;
    let probe = fx("cap-probe", |_| {});
    let need = probe.a.allocation(len as u64);
    // Either alone fits, with the import's small objects; both do not.
    let fx = fx("cap-shared", |s| s.cap = need * 3 / 2);
    assert!(fx.a.used() + 2 * need > fx.a.cap() && fx.a.used() + need + need / 4 < fx.a.cap());
    put(&fx.src, "f", &noise(len, 21), 1);
    let ci = job(22, "main", false);
    let staging = super::super::files::Staging {
        gitlab: ci.gitlab.clone(),
        project_id: ci.project_id,
        pipeline: ci.pipeline,
    };
    let other = noise(len, 23);
    let digest = format!("sha256:{}", crate::sha256_hex_raw(&other));
    let refused = Mutex::new(None);
    // Inside the import's first write, its reservation held.
    let in_write = || {
        let mut r = refused.lock().unwrap();
        if r.is_none() {
            *r = Some(fx.a.put_chunk(&staging, &digest, &other).unwrap());
        }
        false
    };
    let ctl = Control {
        read_only: &in_write,
        ..IDLE
    };
    let ran = go_with(&fx, &req(&fx, "", "release:iso/"), &ctl);
    assert_eq!(ran.status, Status::Complete, "{:?}", ran.lines);
    assert_eq!(
        refused.into_inner().unwrap(),
        Some(Err(super::super::files::Refused::Full))
    );
}

/// A failed checksum withholds the bundle, including the link to the payload.
/// The incomplete created-once directory then drops out, leaving an external
/// link without its target.
#[test]
fn the_commit_settles_what_stands_on_what_drops() {
    let fx = fx("chain", |_| {});
    let s = &fx.src;
    put(s, "u/x.iso", b"x", 1);
    put(
        s,
        "u/x.iso.sha256sum",
        format!("{}  x.iso\n", crate::sha256_hex_raw(b"y")).as_bytes(),
        1,
    );
    std::os::unix::fs::symlink("x.iso", s.join("u/cur")).unwrap();
    put(
        s,
        "u/cur.sha256sum",
        format!("{}  cur\n", crate::sha256_hex_raw(b"x")).as_bytes(),
        1,
    );
    std::os::unix::fs::symlink("u/cur", s.join("alias")).unwrap();
    put(s, "u/readme", b"r", 1);
    let ran = go(&fx, &req(&fx, "", "release:delivery/"));
    assert_eq!(ran.status, Status::Incomplete);
    for (path, action) in [
        ("u/x.iso", "withheld"),
        ("u/x.iso.sha256sum", "withheld"),
        ("u/cur", "withheld"),
        ("u/cur.sha256sum", "withheld"),
        ("alias", "skipped"),
        ("u/readme", "incomplete-unit"),
        ("u", "incomplete-unit"),
    ] {
        assert_eq!(ran.action(path), Some(action), "{path}: {:?}", ran.lines);
    }
    assert_eq!(ran.line("alias").reason.as_deref(), Some("target-missing"));
    assert!(fx.a.current(&top("delivery")).unwrap().is_none());
}

/// A directory the plan would create that a job made a link, or a copied subtree, before
/// the commit: nothing is added at or below it.
#[test]
fn a_prefix_made_a_link_or_a_copy_meanwhile_takes_what_is_below() {
    let fx = fx("prefix", |_| {});
    put(&fx.src, "l/x", b"x", 1);
    put(&fx.src, "c/y", b"y", 1);
    let a = &fx.a;
    let iso = top("iso");
    let ci = job(24, "main", false);
    let once = AtomicBool::new(false);
    let hook = || {
        if once.swap(true, Ordering::SeqCst) {
            return;
        }
        let space = Directory::Space {
            gitlab: super::super::batch::tests::GITLAB.into(),
            project_id: 7,
            pipeline: 24,
        };
        let x = upload(a, &ci, b"job's");
        batch(a, &space, "", &ci, &[], &[add("out/z", &x)]).unwrap();
        let done = batch(
            a,
            &iso,
            "",
            &ci,
            &[grant("release:iso/")],
            &[link("main/l", "elsewhere"), add("main/c", "space:out")],
        )
        .unwrap();
        assert_eq!(done.ops, [Outcome::Applied; 2]);
    };
    let ctl = Control {
        before_commit: &hook,
        ..IDLE
    };
    let ran = go_with(&fx, &req(&fx, "", "release:iso/main/"), &ctl);
    assert_eq!(ran.status, Status::Incomplete);
    for (path, holder) in [
        ("main/l", "job"),
        ("main/l/x", "job"),
        ("main/c", "frozen"),
        ("main/c/y", "frozen"),
    ] {
        let l = ran.line(path);
        assert_eq!(
            (l.action.as_str(), l.holder.as_deref()),
            ("conflict", Some(holder)),
            "{path}"
        );
    }
    assert_eq!(listing(a, &iso, "main"), ["c", "l"]);
    assert_eq!(listing(a, &iso, "main/c"), ["z"]);
}

/// The source must be below an anchor, named as it is: no `..`, nothing relative.
#[test]
fn a_source_outside_the_anchors_is_refused() {
    let fx = fx("anchored", |_| {});
    put(&fx.src, "x/f", b"f", 1);
    for source in [
        fx.src.join("../elsewhere"),
        PathBuf::from("relative"),
        fx.src.join("x/./y"),
        PathBuf::from("/"),
    ] {
        let r = Request {
            source: source.clone(),
            ..req(&fx, "", "release:iso/")
        };
        assert!(
            matches!(go(&fx, &r).status, Status::Refused(_)),
            "{source:?}"
        );
    }
    let r = Request {
        root: "nope".into(),
        ..req(&fx, "", "release:iso/")
    };
    assert!(matches!(go(&fx, &r).status, Status::Refused(_)));
}
