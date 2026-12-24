//! The pipeline's file commands against an in-process registry, talking to it directly with a job's
//! token where a guest's registry proxy would add it.

use std::sync::Arc;

use vk_hub_proto::token::{CiClaims, Claims, DirGrant};
use vk_peer::token::Signer;
use vk_registry::artifacts::policy::{PathGlob, PublishRoot};
use vk_registry::artifacts::quota::{PipelineQuotas, Quota};
use vk_registry::artifacts::{Artifacts as Store, ArtifactsSpec};
use vk_registry::lock::LockManager;
use vk_registry::{Authenticator, ServerState};

use super::*;

const AUD: &str = "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708";
const GITLAB: &str = "0123456789abcdef0123456789abcdef";

/// A fresh directory `tag` of the tests' scratch space.
fn scratch(tag: &str) -> PathBuf {
    let dir = crate::testtmp::root().join(tag);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A registry serving an artifact store under `dir`, with `quota` on each pipeline, and a
/// publication root `release`; its URL and the key signing its tokens.
fn registry(dir: &Path, quota: PipelineQuotas) -> (String, Signer) {
    let (url, signer, _) = registry_of(dir, quota);
    (url, signer)
}

/// [`registry`], and its artifact store.
fn registry_of(dir: &Path, quota: PipelineQuotas) -> (String, Signer, Arc<Store>) {
    let _ = vk_tls::install_default();
    let signer = Signer::generate(&dir.join("token-key")).unwrap();
    let store = Arc::new(vk_registry::Store::new(dir.join("store")).unwrap());
    let spec = ArtifactsSpec {
        quota,
        root: dir.join("artifacts"),
        cap: 1 << 32,
        publish: vec![PublishRoot {
            name: "release".into(),
            mutable: vec![PathGlob::parse("iso/*/latest*").unwrap()],
            ..PublishRoot::default()
        }],
        maintenance_keys: None,
        ..ArtifactsSpec::default()
    };
    let artifacts = Arc::new(Store::open(&spec, &dir.join("store")).unwrap());
    store.bind_artifacts(Arc::clone(&artifacts)).unwrap();
    let state = Arc::new(ServerState {
        store,
        upstreams: vec![],
        locks: LockManager::new(),
        auth: Authenticator::Shared(vk_registry::auth::Auth::None),
        tls: None,
        s3: true,
        tokens: Default::default(),
        handover: Default::default(),
    });
    state.tokens.open(AUD, vec![signer.public().clone()], &[]);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).unwrap();
            let _ = vk_registry::serve_on(l, state).await;
        });
    });
    (format!("http://{addr}"), signer, artifacts)
}

/// The token of a job of `pipeline`, reading and writing `release:iso/main/`.
fn token(signer: &Signer, pipeline: u64) -> String {
    token_with(signer, pipeline, |_| ())
}

/// The token of a job of `pipeline` on the branch `main`, at the commit `sha` repeats.
fn branch_token(signer: &Signer, pipeline: u64, sha: &str) -> String {
    token_with(signer, pipeline, |ci| {
        ci.ref_type = Some(vk_hub_proto::job::RefType::Branch);
        ci.sha = Some(sha.repeat(20));
    })
}

/// [`token`], its job's identity as `change` leaves it.
fn token_with(signer: &Signer, pipeline: u64, change: impl FnOnce(&mut CiClaims)) -> String {
    token_of(signer, pipeline, |claims| {
        change(claims.ci.as_mut().unwrap())
    })
}

/// [`token`], its claims as `change` leaves them.
fn token_of(signer: &Signer, pipeline: u64, change: impl FnOnce(&mut Claims)) -> String {
    let now = vk_peer::now_secs();
    let mut claims = Claims {
        share: None,
        images: None,
        kid: String::new(),
        aud: AUD.into(),
        sub: format!("job:{pipeline}"),
        jti: vk_peer::token::new_jti().unwrap(),
        pipeline: None,
        iat: now - 1,
        exp: now + 600,
        grants: Vec::new(),
        ci: Some(CiClaims {
            gitlab: GITLAB.into(),
            project_id: 7,
            ref_type: None,
            git_ref: "main".into(),
            sha: Some("ab".repeat(20)),
            before_sha: None,
            protected: false,
            pipeline,
            source: None,
            job_id: pipeline * 10,
            job_name: "build".into(),
        }),
        dirs: vec![DirGrant {
            dir: "release:iso/main/".into(),
            owned: None,
            via: None,
            trust: Vec::new(),
        }],
    };
    change(&mut claims);
    signer.sign(claims).unwrap()
}

/// `len` bytes no chunk of which repeats, from `seed`.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn paths_name_the_pipeline_or_a_publication_root() {
    let t = |s: &str| Target::parse(s).unwrap();
    assert_eq!(t("pipeline/iso/a.iso").api(), "space/iso/a.iso");
    assert_eq!(t("pipeline/iso/a.iso").to_string(), "pipeline/iso/a.iso");
    assert_eq!(t("pipeline/iso/").api(), "space/iso");
    assert_eq!(t("pipeline/./iso//a").api(), "space/iso/a");
    assert_eq!(t("pipeline/").api(), "space/");
    assert_eq!(t("pipeline").api(), "space/");
    assert_eq!(t("pipeline/a:b").api(), "space/a:b");
    assert_eq!(t("release:iso/main/").api(), "release:iso/main");
    assert!(
        t("release:iso/main")
            .route()
            .starts_with("/artifacts/dir/release:iso/main")
    );
    assert_eq!(
        t("pipeline/iso/a b%.iso").route(),
        "/artifacts/dir/space/iso/a%20b%25.iso"
    );
    assert!(!t("release:iso").in_space());
    let d = t("delegated:qa/reports/");
    assert!(d.delegated() && !d.in_space());
    assert_eq!(d.api(), "delegated/qa/reports");
    assert_eq!(d.to_string(), "delegated:qa/reports");
    assert_eq!(t("delegated:").api(), "delegated/");
    assert_eq!(t("delegated:a:b").api(), "delegated/a:b");
    assert_eq!(t("pipeline/delegated:x").api(), "space/delegated:x");
    assert!(Target::parse("delegated:../x").is_err());
    let e = t("export:0123/iso/a.iso");
    assert!(e.exported() && !e.in_space());
    assert_eq!(e.api(), "export:0123/iso/a.iso");
    assert_eq!(e.source().unwrap(), "export:0123/iso/a.iso");
    assert_eq!(t("export:0123/").source().unwrap(), "export:0123/");
    assert_eq!(t("pipeline/iso/a.iso").source().unwrap(), "space:iso/a.iso");
    assert_eq!(t("delegated:qa/x").source().unwrap(), "delegated:qa/x");
    assert_eq!(t("release:iso/main").source(), None);
    for bad in [
        "pipeline/../x",
        "pipeline/iso/../x",
        "iso/a.iso",
        "./pipeline/x",
        "pipelines/x",
        "/pipeline/x",
        "",
        ":iso",
        "release:",
    ] {
        assert!(Target::parse(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn cp_has_one_side_in_the_pipeline() {
    // Refused before the registry is asked.
    let job = Artifacts::new("http://127.0.0.1:1").unwrap();
    let base = [Target::parse("release:iso/main/").unwrap()];
    for (sources, dest, bases, why) in [
        (&["a"][..], "b", &[][..], "is local, as"),
        (&["pipeline/a", "b"], "c/", &[], "is local, as"),
        (&["./pipeline/a"], "b", &[], "is local, as"),
        (&["pipeline/a"], "pipeline/b", &[], "one side must be local"),
        (
            &["a", "release:iso/b"],
            "pipeline/",
            &[],
            "one side must be local",
        ),
        (&["pipeline/a"], "b", &base, "--base goes with"),
        (&["pipeline/a", "pipeline/b"], "c", &[], "not a directory"),
        (
            &["pipeline/", "pipeline/b"],
            "c/",
            &[],
            "with a separate command",
        ),
        (&["pipeline/../a"], "b", &[], "climb"),
        (&["a"], "release:iso/", &[], "vk-agent artifact publish"),
    ] {
        let sources: Vec<String> = sources.iter().map(|s| s.to_string()).collect();
        let e = job.cp(&sources, dest, bases).await.unwrap_err();
        assert!(format!("{e:#}").contains(why), "{sources:?} {dest}: {e:#}");
    }
}

/// `cp` takes several sources each way. Two with the same last name are refused before anything
/// is copied, unless both are directories, which merge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cp_copies_several_sources_each_way() {
    let dir = scratch("artifact-cp");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    for (name, content) in [
        ("amd64/report.xml", "amd64"),
        ("arm64/report.xml", "arm64"),
        ("amd64/logs/build", "amd64 build"),
        ("amd64/logs/both", "amd64 both"),
        ("arm64/logs/test", "arm64 test"),
        ("arm64/logs/both", "arm64 both"),
        ("other/logs", "a file"),
        ("notes", "notes"),
    ] {
        let path = dir.join("in").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    let local = |names: &[&str]| -> Vec<String> {
        (names.iter().map(|n| format!("{}/in/{n}", dir.display()))).collect()
    };
    let stored =
        |names: &[&str]| -> Vec<String> { names.iter().map(|n| format!("pipeline/{n}")).collect() };
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();

    let clashes = [
        ["amd64/report.xml", "arm64/report.xml"],
        ["amd64/logs", "other/logs"],
        ["other/logs", "amd64/logs"],
    ];
    for names in &clashes {
        let sources = local(&[&["notes"], &names[..]].concat());
        let e = job.cp(&sources, "pipeline/", &[]).await.unwrap_err();
        assert!(format!("{e:#}").contains("have the same name"), "{e:#}");
    }
    let top = Target::parse("pipeline/").unwrap();
    let e = job.ls(&top).await.unwrap_err();
    assert!(format!("{e:#}").contains("no such artifact path"), "{e:#}");

    let sources = local(&["amd64", "arm64", "other", "notes"]);
    let sent = job.cp(&sources, "pipeline/", &[]).await.unwrap().unwrap();
    assert_eq!(sent.files, 8);
    let sources = local(&["amd64/logs", "arm64/logs"]);
    let sent = job.cp(&sources, "pipeline/merged/", &[]).await.unwrap();
    assert_eq!(sent.unwrap().files, 4);

    let out = format!("{}/out/", dir.display());
    for names in &clashes {
        let sources = stored(&[&["notes"], &names[..]].concat());
        let e = job.cp(&sources, &out, &[]).await.unwrap_err();
        assert!(format!("{e:#}").contains("have the same name"), "{e:#}");
    }
    // `cp` reports the registry's reason, including when it first checks whether two sources
    // with the same name are directories.
    for sources in [
        &["release:iso/other/a/x"][..],
        &["release:iso/other/a/x", "release:iso/other/b/x"],
    ] {
        let sources: Vec<String> = sources.iter().map(|s| s.to_string()).collect();
        let e = job.cp(&sources, &out, &[]).await.unwrap_err();
        assert!(
            format!("{e:#}").contains("no grant covers this path"),
            "{sources:?}: {e:#}"
        );
    }
    assert!(!dir.join("out").exists());

    let sources = stored(&["notes", "amd64/logs", "arm64/logs", "amd64/report.xml"]);
    assert!(job.cp(&sources, &out, &[]).await.unwrap().is_none());
    assert_eq!(read("out/notes"), "notes");
    assert_eq!(read("out/report.xml"), "amd64");
    let sources = stored(&["merged"]);
    assert!(job.cp(&sources, &out, &[]).await.unwrap().is_none());
    for logs in ["out/logs", "out/merged/logs"] {
        assert_eq!(read(&format!("{logs}/build")), "amd64 build");
        assert_eq!(read(&format!("{logs}/test")), "arm64 test");
        // The later source's file wins.
        assert_eq!(read(&format!("{logs}/both")), "arm64 both");
    }
}

#[test]
fn chunks_are_cut_as_the_registry_takes_them() {
    let data = noise(40 << 20, 1);
    let class = vk_core::cdc::class(data.len() as u64);
    let cut = chunks(&data[..], class).unwrap();
    assert!(cut.len() > 2);
    assert_eq!(cut.iter().map(|c| c.len).sum::<usize>(), data.len());
    for c in &cut {
        assert!(c.len <= class.max);
        let bytes = &data[c.offset as usize..c.offset as usize + c.len];
        assert_eq!(c.digest, format!("sha256:{}", hex(&Sha256::digest(bytes))));
    }
    assert!(cut[..cut.len() - 1].iter().all(|c| c.len >= class.min));
    assert!(chunks(&[][..], class).unwrap().is_empty());
}

/// A pipeline's ISO, changed in one place and put again, uploads only the chunks around the
/// change; another pipeline putting it with the published build as its base does too, while
/// without one it uploads every chunk. What is read back is what was put.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_iso_uploads_only_its_changed_chunks() {
    let dir = scratch("artifact-iso");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let out = dir.as_path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    let old = out.join("product-1.0.iso");
    let mut bytes = noise(48 << 20, 2);
    std::fs::write(&old, &bytes).unwrap();
    // 1.1 changes a few bytes in the middle.
    let new = out.join("product-1.1.iso");
    bytes[(24 << 20)..(24 << 20) + 4096].copy_from_slice(&noise(4096, 3));
    std::fs::write(&new, &bytes).unwrap();

    let first = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    let sent = first
        .put(std::slice::from_ref(&old), "pipeline/iso/", &[])
        .await
        .unwrap();
    assert_eq!(sent.files, 1);
    assert_eq!(sent.uploaded, sent.chunks, "nothing to reuse yet");
    assert!(sent.chunks >= 6, "{sent:?}");
    let total = sent.chunks;
    let again = first
        .put(std::slice::from_ref(&new), "pipeline/iso/", &[])
        .await
        .unwrap();
    // Exactly the chunks 1.1 has and 1.0 lacks.
    let (want, want_bytes) = changed_chunks(&old, &new);
    assert!((1..=2).contains(&want), "{want}");
    assert_eq!((again.uploaded, again.uploaded_bytes), (want, want_bytes));
    let got = dir.as_path().join("got");
    assert_eq!(
        first
            .get(&Target::parse("pipeline/iso/").unwrap(), &got)
            .await
            .unwrap(),
        2
    );
    assert_eq!(std::fs::read(got.join("product-1.1.iso")).unwrap(), bytes);
    let names: Vec<String> = first
        .ls(&Target::parse("pipeline/iso").unwrap())
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["product-1.0.iso", "product-1.1.iso"]);

    // Published, 1.0 is the next pipeline's base.
    let publish = serde_json::json!({ "ops": [{
        "op": "add", "path": "product-1.0.iso", "source": "space:iso/product-1.0.iso",
    }]});
    let a = first
        .client
        .post_json(
            "/artifacts/dir/release:iso/main/",
            &publish,
            super::http::Retry::Refused,
        )
        .await
        .unwrap();
    assert_eq!(a.status, StatusCode::OK, "{}", a.reason());
    let next = Artifacts::with_token(&url, &token(&signer, 200)).unwrap();
    let base = [Target::parse("release:iso/main/").unwrap()];
    let sent = next
        .put(std::slice::from_ref(&new), "pipeline/iso/", &base)
        .await
        .unwrap();
    assert_eq!((sent.uploaded, sent.uploaded_bytes), (want, want_bytes));
    let other = Artifacts::with_token(&url, &token(&signer, 300)).unwrap();
    let sent = other
        .put(std::slice::from_ref(&new), "pipeline/iso/", &[])
        .await
        .unwrap();
    assert_eq!(sent.uploaded, total, "no base: every chunk");
    let one = dir.as_path().join("one.iso");
    next.get(
        &Target::parse("pipeline/iso/product-1.1.iso").unwrap(),
        &one,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&one).unwrap(), bytes);
}

/// How many distinct chunks the file `new` holds that `old` does not, and their bytes.
fn changed_chunks(old: &Path, new: &Path) -> (usize, u64) {
    let class = vk_core::cdc::class(std::fs::metadata(new).unwrap().len());
    let cut = |p: &Path| {
        chunks(
            std::io::BufReader::new(std::fs::File::open(p).unwrap()),
            class,
        )
        .unwrap()
    };
    let before: HashSet<String> = cut(old).into_iter().map(|c| c.digest).collect();
    let mut seen = HashSet::new();
    cut(new)
        .into_iter()
        .filter(|c| !before.contains(&c.digest) && seen.insert(c.digest.clone()))
        .fold((0, 0), |(n, b), c| (n + 1, b + c.len as u64))
}

/// The plan's acceptance check, at the size of an ISO: a 10 GiB file, changed in one place
/// and put again, uploads exactly the chunks around the change. `VK_ARTIFACT_TEST_GIB` sets
/// another size. Ignored: it writes the file, and the registry stores it, twice over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "writes tens of GiB"]
async fn a_large_changed_iso_uploads_only_its_changed_chunks() {
    use std::io::Write;
    let gib: u64 = std::env::var("VK_ARTIFACT_TEST_GIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    let dir = scratch("artifact-large");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let (old, new) = (dir.join("old.iso"), dir.join("new.iso"));
    let at = (gib << 30) / 2;
    for (path, changed) in [(&old, false), (&new, true)] {
        let mut f = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
        for block in 0..(gib << 30) / (1 << 20) {
            let mut b = noise(1 << 20, block);
            if changed && block == at >> 20 {
                b[..4096].copy_from_slice(&noise(4096, u64::MAX));
            }
            f.write_all(&b).unwrap();
        }
        f.flush().unwrap();
    }
    let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    job.put(std::slice::from_ref(&old), "pipeline/iso/", &[])
        .await
        .unwrap();
    let again = job
        .put(std::slice::from_ref(&new), "pipeline/iso/", &[])
        .await
        .unwrap();
    let want = changed_chunks(&old, &new);
    assert_eq!((again.uploaded, again.uploaded_bytes), want);
}

/// Putting and removing ever new files fills the pipeline's quota: what was staged counts
/// for a day, removed or not, and the put past it is refused as the registry's quota.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_and_rm_loops_hit_the_quota() {
    let dir = scratch("artifact-quota");
    let quota = PipelineQuotas {
        pipeline: Quota {
            bytes: Some(8 << 20),
            entries: None,
        },
        project: Quota::default(),
    };
    let (url, signer) = registry(dir.as_path(), quota);
    let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    let file = dir.as_path().join("build.log");
    let mut refused = None;
    for i in 0..16 {
        std::fs::write(&file, noise(1 << 20, 100 + i)).unwrap();
        match job
            .put(std::slice::from_ref(&file), "pipeline/logs/", &[])
            .await
        {
            Ok(_) => {}
            Err(e) => {
                refused = Some((i, e));
                break;
            }
        }
        let rm = [Target::parse("pipeline/logs/build.log").unwrap()];
        assert_eq!(job.rm(&rm, false).await.unwrap(), 1);
        assert!(
            job.ls(&Target::parse("pipeline/logs").unwrap())
                .await
                .unwrap()
                .is_empty()
        );
    }
    let (i, e) = refused.expect("the quota stops the loop");
    assert!(i >= 2, "refused at {i}: {e:#}");
    let r = e.downcast_ref::<Refused>().expect("the registry's refusal");
    assert_eq!(r.status, StatusCode::INSUFFICIENT_STORAGE);
    assert!(r.reason.contains("QUOTA"), "{}", r.reason);
}

/// A directory goes in whole and comes back whole; `rm -r` empties it in one batch, and
/// another pipeline sees none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_round_trips_and_goes() {
    let dir = scratch("artifact-dir");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let src = dir.as_path().join("reports");
    std::fs::create_dir_all(src.join("unit")).unwrap();
    std::fs::write(src.join("summary.txt"), b"ok").unwrap();
    std::fs::write(src.join("unit/a.xml"), b"<a/>").unwrap();
    std::fs::write(src.join("empty"), b"").unwrap();
    let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    let sent = job
        .put(std::slice::from_ref(&src), "pipeline/", &[])
        .await
        .unwrap();
    assert_eq!(sent.files, 3);
    let back = dir.as_path().join("back/");
    std::fs::create_dir_all(&back).unwrap();
    assert_eq!(
        job.get(&Target::parse("pipeline/reports").unwrap(), &back)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        std::fs::read(back.join("reports/unit/a.xml")).unwrap(),
        b"<a/>"
    );
    assert_eq!(std::fs::read(back.join("reports/empty")).unwrap(), b"");
    // `-r` on a file removes just the file.
    job.rm(
        &[Target::parse("pipeline/reports/summary.txt").unwrap()],
        true,
    )
    .await
    .unwrap();
    let left = job
        .ls(&Target::parse("pipeline/reports").unwrap())
        .await
        .unwrap();
    assert_eq!(left.len(), 2);
    // A name no read could give back never goes up.
    std::fs::write(src.join("a\\b"), b"x").unwrap();
    assert!(
        job.put(std::slice::from_ref(&src), "pipeline/", &[])
            .await
            .is_err()
    );
    let other = Artifacts::with_token(&url, &token(&signer, 200)).unwrap();
    assert!(
        other
            .ls(&Target::parse("pipeline/reports").unwrap())
            .await
            .is_err()
    );
    let not_empty = job
        .rm(&[Target::parse("pipeline/reports").unwrap()], false)
        .await;
    assert!(not_empty.is_err());
    job.rm(&[Target::parse("pipeline/reports").unwrap()], true)
        .await
        .unwrap();
    assert!(
        job.ls(&Target::parse("pipeline/").unwrap())
            .await
            .unwrap()
            .is_empty()
    );
}

/// What a fake registry answers a request: its whole response, head and body.
type Answerer = dyn Fn(&str, &str, usize) -> Vec<u8> + Send + Sync;

/// A registry that answers each request with what `answer` makes of its method, path and how
/// many requests for that method and path came before, then closes the connection; its URL.
fn fake(answer: Arc<Answerer>) -> String {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let seen = std::sync::Mutex::new(std::collections::HashMap::<String, usize>::new());
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match conn.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => break,
                }
            }
            let line = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            let mut words = line.split(' ');
            let (method, path) = (
                words.next().unwrap_or_default(),
                words.next().unwrap_or_default(),
            );
            let n = {
                let mut seen = seen.lock().unwrap();
                let n = seen.entry(format!("{method} {path}")).or_default();
                *n += 1;
                *n - 1
            };
            let _ = conn.write_all(&answer(method, path, n));
        }
    });
    format!("http://{addr}")
}

/// A response with `headers` whose body is `body`, cut short after `sent` bytes when given.
fn response(status: &str, headers: &[(&str, String)], body: &[u8], sent: Option<usize>) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(&body[..sent.unwrap_or(body.len())]);
    out
}

/// A file's response, read in record `r`, its registry naming `sha` its sha256.
fn file_response(head: bool, body: &[u8], sha: &str, r: &str, sent: Option<usize>) -> Vec<u8> {
    let headers = [
        ("content-type", "application/octet-stream".to_string()),
        ("x-vk-sha256", sha.to_string()),
        ("x-vk-record", r.to_string()),
    ];
    response("200 OK", &headers, body, if head { Some(0) } else { sent })
}

fn listing_response(entries: serde_json::Value, r: &str) -> Vec<u8> {
    let body = serde_json::to_vec(&serde_json::json!({ "record": r, "entries": entries })).unwrap();
    response(
        "200 OK",
        &[
            ("content-type", "application/json".to_string()),
            ("x-vk-record", r.to_string()),
        ],
        &body,
        None,
    )
}

fn sha_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// A download goes through a scratch name of its own, leaving one already taken as it is, and
/// replaces the destination only with what matches its sha256: an interrupted transfer starts
/// over, one that keeps breaking off and one of the wrong bytes leave the old file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_download_replaces_its_destination_only_once_verified() {
    let dir = scratch("artifact-download");
    let new = b"the new contents".to_vec();
    let (good, bad) = (sha_hex(&new), sha_hex(b"other"));
    // `ok`: whole; `flaky`: cut short once; `broken`: always cut short; `wrong`: wrong sha.
    let body = new.clone();
    let url = fake(Arc::new(move |method, path, n| {
        let head = method == "HEAD";
        let name = path.rsplit('/').next().unwrap_or_default();
        let sha = if name == "wrong" { &bad } else { &good };
        let cut = match name {
            "flaky" if n == 0 => Some(3),
            "broken" => Some(3),
            _ => None,
        };
        file_response(head, &body, sha, "sha256:r1", cut)
    }));
    let job = Artifacts::new(&url).unwrap();
    let dest = dir.join("f");
    let taken = dir.join(format!(".vk-part-{}-0", std::process::id()));
    let reset = || {
        std::fs::write(&dest, b"old").unwrap();
        std::fs::write(&taken, b"precious").unwrap();
    };
    let leftovers = || {
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    let taken_name = taken.file_name().unwrap().to_str().unwrap().to_string();
    for (name, ok) in [
        ("ok", true),
        ("flaky", true),
        ("broken", false),
        ("wrong", false),
    ] {
        reset();
        let got = job
            .get(
                &Target::parse(&format!("pipeline/iso/{name}")).unwrap(),
                &dest,
            )
            .await;
        assert_eq!(got.is_ok(), ok, "{name}: {got:?}");
        let want: &[u8] = if ok { &new } else { b"old" };
        assert_eq!(std::fs::read(&dest).unwrap(), want, "{name}");
        assert_eq!(std::fs::read(&taken).unwrap(), b"precious", "{name}");
        assert_eq!(leftovers(), [taken_name.clone(), "f".to_string()], "{name}");
    }
}

/// A directory that is a file by the time it is read, or a read naming no record or another
/// record than the first, fails the copy before anything of it is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_changed_while_read_fails_the_copy() {
    let dir = scratch("artifact-changed");
    let url = fake(Arc::new(|method, path, _| {
        let head = method == "HEAD";
        let listing = |r: &str| {
            let mut l = listing_response(
                serde_json::json!([{ "name": "a", "kind": "file", "size": 1, "sha256": "00" }]),
                r,
            );
            if head {
                let at = l.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                l.truncate(at);
            }
            l
        };
        match path.trim_start_matches("/artifacts/dir/space/") {
            // A directory to HEAD, a large file to GET.
            "now-a-file" if head => listing("sha256:r1"),
            "now-a-file" => file_response(false, &[0u8; 1 << 20], "00", "sha256:r2", Some(16)),
            "unrecorded" => response(
                "200 OK",
                &[("content-type", "application/json".to_string())],
                b"{\"entries\": []}",
                None,
            ),
            "moved" if head => listing("sha256:r1"),
            "moved" => listing("sha256:r2"),
            "moved/a" => file_response(head, b"a", &sha_hex(b"a"), "sha256:r2", None),
            "bad" if head => listing("sha256:r1"),
            "bad" => response(
                "200 OK",
                &[
                    ("content-type", "application/json".to_string()),
                    ("x-vk-record", "sha256:r1".to_string()),
                ],
                b"{\"entries\": [{\"name\": \"../x\", \"kind\": \"file\"}]}",
                None,
            ),
            _ => response("404 Not Found", &[], b"", None),
        }
    }));
    let job = Artifacts::new(&url).unwrap();
    for path in ["now-a-file", "unrecorded", "moved", "bad"] {
        let into = dir.join(path);
        let e = job
            .get(&Target::parse(&format!("pipeline/{path}")).unwrap(), &into)
            .await
            .expect_err(path);
        let text = format!("{e:#}");
        assert!(
            text.contains("changed while it was read")
                || text.contains("no record")
                || text.contains("listed"),
            "{path}: {text}"
        );
        assert!(
            std::fs::read_dir(&into).map_or(true, |mut d| d.next().is_none()),
            "{path}: nothing written"
        );
    }
}

/// Nothing below the source of a put is followed: a symlink in it refuses the put. Nothing
/// below the destination of a get is either: a symlink where a directory goes refuses the
/// copy, and what it leads to is untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_symlinks_are_never_followed() {
    let dir = scratch("artifact-links");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret"), b"not to upload").unwrap();
    let src = dir.join("reports");
    std::fs::create_dir_all(src.join("unit")).unwrap();
    std::fs::write(src.join("unit/a.xml"), b"<a/>").unwrap();
    std::os::unix::fs::symlink(&outside, src.join("escape")).unwrap();
    let e = job
        .put(std::slice::from_ref(&src), "pipeline/", &[])
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("a symlink"), "{e:#}");
    std::fs::remove_file(src.join("escape")).unwrap();
    job.put(std::slice::from_ref(&src), "pipeline/", &[])
        .await
        .unwrap();
    // `back/reports/unit` leads outside.
    let back = dir.join("back");
    std::fs::create_dir_all(back.join("reports")).unwrap();
    std::os::unix::fs::symlink(&outside, back.join("reports/unit")).unwrap();
    let e = job
        .get(&Target::parse("pipeline/reports").unwrap(), &back)
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("symlink"), "{e:#}");
    assert!(!outside.join("a.xml").exists());
    // A destination ending in `/` is made.
    let fresh = dir.join("fresh/");
    let got = job
        .get(
            &Target::parse("pipeline/reports/unit/a.xml").unwrap(),
            &fresh,
        )
        .await
        .unwrap();
    assert_eq!(got, 1);
    assert_eq!(std::fs::read(dir.join("fresh/a.xml")).unwrap(), b"<a/>");
}

/// `rm -r` reads what it removes from one version of the space and removes nothing once the
/// space changed since: a replacement put meanwhile stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recursive_rm_racing_a_replacement_removes_nothing() {
    let dir = scratch("artifact-rm-race");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    let file = dir.join("a.log");
    std::fs::write(&file, b"first").unwrap();
    job.put(std::slice::from_ref(&file), "pipeline/logs/", &[])
        .await
        .unwrap();
    let (ops, pinned) = job
        .rm_ops(&[Target::parse("pipeline/logs").unwrap()], true)
        .await
        .unwrap();
    assert_eq!(ops.len(), 2);
    assert!(pinned.is_some());
    std::fs::write(&file, b"second").unwrap();
    job.put(std::slice::from_ref(&file), "pipeline/logs/", &[])
        .await
        .unwrap();
    let e = job.rm_apply(&ops, pinned.as_deref()).await.unwrap_err();
    assert!(
        format!("{e:#}").contains("changed while rm read it"),
        "{e:#}"
    );
    let back = dir.join("back.log");
    job.get(&Target::parse("pipeline/logs/a.log").unwrap(), &back)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), b"second");
}

/// Files go in batches within the registry's operation count and body size, and a removal
/// past either is refused before it is sent.
#[test]
fn batches_fit_what_the_registry_takes() {
    let paths: Vec<String> = (0..10).map(|i| format!("dir/{i}")).collect();
    assert_eq!(batches(&paths, 4, MAX_BATCH_BODY).unwrap(), [4, 4, 2]);
    assert_eq!(batches(&paths, 4096, MAX_BATCH_BODY).unwrap(), [10]);
    assert!(batches(&[], 4, 100).unwrap().is_empty());
    // Long names fill a body before the operation count does.
    let long: Vec<String> = (0..10)
        .map(|i| format!("{}/{i}", "x".repeat(200)))
        .collect();
    let one = serde_json::to_vec(&put_op(&long[0], &format!("sha256:{}", "0".repeat(64))))
        .unwrap()
        .len();
    let sizes = batches(&long, 4096, 10 + 3 * (one + 1)).unwrap();
    assert_eq!(sizes, [3, 3, 3, 1]);
    assert!(batches(&long, 4096, one).is_err(), "no batch holds one");
    let ops = |n: usize| -> Vec<serde_json::Value> {
        (0..n)
            .map(|i| serde_json::json!({ "op": "remove", "path": format!("d/{i}") }))
            .collect()
    };
    fits_one_batch(&ops(MAX_OPS), MAX_OPS, MAX_BATCH_BODY).unwrap();
    let e = fits_one_batch(&ops(MAX_OPS + 1), MAX_OPS, MAX_BATCH_BODY).unwrap_err();
    assert!(e.to_string().contains("more than one batch holds"), "{e}");
    assert!(fits_one_batch(&ops(10), MAX_OPS, 100).is_err());
}

/// A put whose file's completion and chunks stopped counting before its batch repairs both
/// and lands: the batch names the file, which is completed again, its chunks uploaded again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_completes_again_what_expired_before_its_batch() {
    let dir = scratch("artifact-expired");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    let file = dir.join("build.log");
    std::fs::write(&file, noise(3 << 20, 9)).unwrap();
    let plan = job
        .cut(
            file.clone(),
            Target::parse("pipeline/logs/build.log").unwrap(),
            &[],
        )
        .await
        .unwrap();
    let mut sent = Sent::default();
    let (digest, _) = job.complete(&plan, &[], &mut sent).await.unwrap();
    // Let go, as a put lets go of a file once complete: the repair opens it again.
    plan.close();
    // A day and more on: its completion and its chunks no longer count.
    assert!(age_markers(&dir) > 0, "markers to age");
    let ops = [put_op("logs/build.log", &digest)];
    let before = sent.uploaded;
    job.batch(&ops, &[(digest, plan)], &[], &mut sent)
        .await
        .unwrap();
    assert!(sent.uploaded > before, "uploaded again: {sent:?}");
    let back = dir.join("back.log");
    job.get(&Target::parse("pipeline/logs/build.log").unwrap(), &back)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&file).unwrap());
}

/// Make every staging and completion marker of the registry under `dir` three days old, so
/// none counts: how many there were.
fn age_markers(dir: &Path) -> usize {
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 86_400);
    let mut aged = 0;
    let mut stack = vec![dir.join("artifacts/repos")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            } else {
                std::fs::File::options()
                    .write(true)
                    .open(e.path())
                    .unwrap()
                    .set_modified(long_ago)
                    .unwrap();
                aged += 1;
            }
        }
    }
    aged
}

/// A chunk of `len` bytes, named by `name`.
fn chunk(name: &str, len: usize) -> Chunk {
    Chunk {
        offset: 0,
        len,
        digest: name.into(),
    }
}

/// Of two cuts the one leaving fewer bytes to upload wins, each distinct chunk counted once
/// whatever the other cut shares, and the file's own class, first, on a tie.
#[test]
fn the_cut_leaving_the_fewest_bytes_wins() {
    let missing = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<HashSet<_>>();
    let own = vec![chunk("a", 10), chunk("b", 10), chunk("c", 10)];
    let other = vec![chunk("x", 25), chunk("c", 10)];
    assert_eq!(
        fewest_missing(&[own.clone(), other.clone()], &missing(&[])),
        0
    );
    assert_eq!(
        fewest_missing(&[own.clone(), other.clone()], &missing(&["a", "b"])),
        1
    );
    assert_eq!(
        fewest_missing(&[own.clone(), other.clone()], &missing(&["x"])),
        0
    );
    assert_eq!(
        fewest_missing(&[own.clone(), other.clone()], &missing(&["a", "b", "c"])),
        1
    );
    // Fewer chunks missing, but more bytes: the other loses.
    assert_eq!(
        fewest_missing(&[own.clone(), other.clone()], &missing(&["a", "b", "x"])),
        0
    );
    // A chunk the cut repeats is uploaded once.
    let repeats = vec![chunk("y", 15), chunk("y", 15), chunk("y", 15)];
    assert_eq!(
        fewest_missing(&[own.clone(), repeats.clone()], &missing(&["a", "b", "y"])),
        1
    );
    assert_eq!(
        fewest_missing(&[repeats, own.clone()], &missing(&["a", "y"])),
        1
    );
    // A chunk both cuts hold counts for each.
    assert_eq!(
        fewest_missing(&[own.clone(), other.clone()], &missing(&["c"])),
        0
    );
    assert_eq!(
        fewest_missing(&[other.clone(), own.clone()], &missing(&["c"])),
        0
    );
    let tie = vec![chunk("z", 20), chunk("c", 10)];
    assert_eq!(
        fewest_missing(&[own.clone(), tie.clone()], &missing(&["a", "b", "z"])),
        0
    );
    assert_eq!(fewest_missing(&[tie, own], &missing(&["a", "b", "z"])), 0);
    assert_eq!(fewest_missing(&[other], &missing(&["x"])), 0);
    assert_eq!(fewest_missing(&[], &missing(&["x"])), 0);
}

/// A registry that does not say it compares files by their bytes compares file objects: a
/// put there cuts as older agents did, so a retried publication of the same bytes names the
/// same file object and stays a retry. Seeing it, a put cuts at the file's own class.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_cuts_as_before_for_a_registry_comparing_file_objects() {
    use vk_registry::artifacts::Advertised;
    let dir = scratch("artifact-mixed-versions");
    let (url, signer, store) = registry_of(dir.as_path(), PipelineQuotas::default());
    store.set_advertised(Advertised {
        any_cut: false,
        pack: 0,
    });
    let out = dir.as_path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    let iso = out.join("a.iso");
    let bytes = noise(512 << 10, 4);
    std::fs::write(&iso, &bytes).unwrap();
    let old = chunks(&bytes[..], vk_core::cdc::LEGACY).unwrap();
    assert_eq!(old.len(), 1);
    let at = || Target::parse("pipeline/out/a.iso").unwrap();
    async fn publish(job: Artifacts, iso: &Path) -> Published {
        job.put(&[iso.to_path_buf()], "pipeline/out/a.iso", &[])
            .await
            .unwrap();
        let add = Change::Add {
            path: "a.iso".into(),
            from: "pipeline/out/a.iso".into(),
        };
        job.publish("release:iso/main/", &[add]).await.unwrap()
    }
    let job = || Artifacts::with_token(&url, &token(&signer, 100)).unwrap();

    let plan = job().cut(iso.clone(), at(), &[]).await.unwrap();
    assert_eq!(plan.chunks, old, "the legacy cut");
    let (legacy, _) = job()
        .complete(&plan, &[], &mut Sent::default())
        .await
        .unwrap();
    assert_eq!(publish(job(), &iso).await.applied, 1);
    // The job retried: the same file object, a retry to an older registry.
    assert_eq!(publish(job(), &iso).await.unchanged, 1);

    store.set_advertised(Advertised::default());
    let plan = job().cut(iso.clone(), at(), &[]).await.unwrap();
    assert!(plan.chunks.len() > 1, "{}", plan.chunks.len());
    let (recut, _) = job()
        .complete(&plan, &[], &mut Sent::default())
        .await
        .unwrap();
    assert_ne!(recut, legacy);
    assert_eq!(publish(job(), &iso).await.unchanged, 1, "the same bytes");
}

/// The classes of a file near a boundary, whatever its size: the 256 KiB class, then 64 KiB.
fn across(_: u64) -> Vec<Class> {
    vec![vk_core::cdc::CLASSES[1], vk_core::cdc::CLASSES[0]]
}

/// Near a boundary a put cuts the file both ways and keeps the cut its earlier version left
/// less of to upload. Chunks that probe found but that went missing before the completion
/// are uploaded then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_near_a_boundary_keeps_the_cut_lacking_less() {
    let dir = scratch("artifact-two-cuts");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let file = dir.as_path().join("a.iso");
    let mut bytes = noise(8 << 20, 6);
    std::fs::write(&file, &bytes).unwrap();
    // The earlier version, cut at 64 KiB alone.
    let mut first = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    first.hooks.classes = Some(|_| vec![vk_core::cdc::CLASSES[0]]);
    first
        .put(std::slice::from_ref(&file), "pipeline/a.iso", &[])
        .await
        .unwrap();
    let old = bytes.clone();
    bytes[(4 << 20)..(4 << 20) + 100].copy_from_slice(&noise(100, 7));
    std::fs::write(&file, &bytes).unwrap();
    let mut next = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    next.hooks.classes = Some(across);
    let changed = changed_at(&old, &bytes, vk_core::cdc::CLASSES[0]);
    assert!(changed.0 > 0);
    let sent = next
        .put(std::slice::from_ref(&file), "pipeline/a.iso", &[])
        .await
        .unwrap();
    assert_eq!((sent.uploaded, sent.uploaded_bytes), changed);
    // Its chunks expire between the probe that chose the cut and the completion.
    let old = bytes.clone();
    bytes[(2 << 20)..(2 << 20) + 100].copy_from_slice(&noise(100, 8));
    let changed = changed_at(&old, &bytes, vk_core::cdc::CLASSES[0]);
    std::fs::write(&file, &bytes).unwrap();
    let mut late = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    late.hooks.classes = Some(across);
    let root = dir.as_path().to_path_buf();
    late.hooks.at = Some(Arc::new(move |p| {
        if p == Point::Complete {
            age_markers(&root);
        }
    }));
    let sent = late
        .put(std::slice::from_ref(&file), "pipeline/a.iso", &[])
        .await
        .unwrap();
    // What the probe found lacking, then every chunk again.
    assert_eq!(sent.uploaded, changed.0 + sent.chunks, "{sent:?}");
    let back = dir.as_path().join("back.iso");
    late.get(&Target::parse("pipeline/a.iso").unwrap(), &back)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), bytes);
}

/// How many distinct chunks `new` holds that `old` does not, both cut at `class`, and their
/// bytes.
fn changed_at(old: &[u8], new: &[u8], class: Class) -> (usize, u64) {
    let before: HashSet<String> = (chunks(old, class).unwrap().into_iter())
        .map(|c| c.digest)
        .collect();
    let mut seen = HashSet::new();
    (chunks(new, class).unwrap().into_iter())
        .filter(|c| !before.contains(&c.digest) && seen.insert(c.digest.clone()))
        .fold((0, 0), |(n, b), c| (n + 1, b + c.len as u64))
}

/// Every cut and upload of a put reads the file it opened first: one renamed over it between
/// the two cuts is not read, though its chunks are all staged and the second cut would win
/// with them, and one changed in place fails the put, even when nothing is left to upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_reads_one_file_or_fails() {
    let dir = scratch("artifact-source");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let file = dir.as_path().join("a.iso");
    let bytes = noise(2 << 20, 10);
    let replacement = dir.as_path().join("replacement.iso");
    std::fs::write(&replacement, noise(2 << 20, 11)).unwrap();
    let mut staged = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    staged.hooks.classes = Some(|_| vec![vk_core::cdc::CLASSES[0]]);
    staged
        .put(
            std::slice::from_ref(&replacement),
            "pipeline/replacement.iso",
            &[],
        )
        .await
        .unwrap();
    std::fs::write(&file, &bytes).unwrap();
    let mut job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    job.hooks.classes = Some(across);
    let path = file.clone();
    let (read, first_read) = std::sync::mpsc::channel();
    let (read, first_read) = (
        std::sync::Mutex::new(read),
        std::sync::Mutex::new(first_read),
    );
    job.hooks.at = Some(Arc::new(move |p| match p {
        Point::Cut(0) => read.lock().unwrap().send(()).unwrap(),
        // The second cut starts once the first has read the file, which is then replaced.
        Point::Cutting(1) => {
            let first = first_read.lock().unwrap();
            first
                .recv_timeout(std::time::Duration::from_secs(60))
                .unwrap();
            std::fs::rename(&replacement, &path).unwrap();
        }
        _ => {}
    }));
    job.put(std::slice::from_ref(&file), "pipeline/a.iso", &[])
        .await
        .unwrap();
    let back = dir.as_path().join("back.iso");
    job.get(&Target::parse("pipeline/a.iso").unwrap(), &back)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), bytes, "what was opened");

    // Put again, every chunk staged already: the file grows before its completion.
    let bytes = std::fs::read(&file).unwrap();
    let mut job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    job.put(std::slice::from_ref(&file), "pipeline/b.iso", &[])
        .await
        .unwrap();
    let path = file.clone();
    job.hooks.at = Some(Arc::new(move |p| {
        if p == Point::Complete {
            use std::io::Write;
            let mut f = std::fs::File::options().append(true).open(&path).unwrap();
            f.write_all(b"more").unwrap();
        }
    }));
    let e = job
        .put(std::slice::from_ref(&file), "pipeline/b.iso", &[])
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("changed while it was put"),
        "{e:#}"
    );
    let back = dir.as_path().join("back-b.iso");
    job.get(&Target::parse("pipeline/b.iso").unwrap(), &back)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), bytes);

    // One that grows or shrinks while it is cut fails it, though its size and modification
    // time are back as they were by the time the cut ends.
    for len in [bytes.len() as u64 + 1, bytes.len() as u64 - 1] {
        std::fs::write(&file, &bytes).unwrap();
        let path = file.clone();
        let size = bytes.len() as u64;
        let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
        job.hooks.at = Some(Arc::new(move |p| {
            let f = || std::fs::File::options().write(true).open(&path).unwrap();
            match p {
                Point::Cutting(0) => f().set_len(len).unwrap(),
                Point::Cut(0) => {
                    let f = f();
                    f.set_len(size).unwrap();
                    f.set_modified(mtime).unwrap();
                }
                _ => {}
            }
        }));
        let e = job
            .put(std::slice::from_ref(&file), "pipeline/c.iso", &[])
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("changed while it was put"),
            "{len}: {e:#}"
        );
    }
}

/// A repair opens a file let go again only if it is the regular file it cut, unchanged: a FIFO
/// or another file renamed over it fails it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_opens_only_the_file_it_cut() {
    let dir = scratch("artifact-reopen");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    let file = dir.join("build.log");
    std::fs::write(&file, noise(1 << 20, 12)).unwrap();
    let plan = (job.cut(
        file.clone(),
        Target::parse("pipeline/build.log").unwrap(),
        &[],
    ))
    .await
    .unwrap();
    job.complete(&plan, &[], &mut Sent::default())
        .await
        .unwrap();
    plan.close();
    plan.file().unwrap();
    // The original kept under another name, so no file replacing it can take its inode; the
    // other file of its size and modification time, so only its identity tells them apart.
    std::fs::hard_link(&file, dir.join("kept")).unwrap();
    let other = dir.join("other");
    std::fs::write(&other, noise(1 << 20, 12)).unwrap();
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
    (std::fs::File::options().write(true).open(&other).unwrap())
        .set_modified(mtime)
        .unwrap();
    let fifo = dir.join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    std::fs::rename(&fifo, &file).unwrap();
    let e = plan.file().unwrap_err();
    assert!(format!("{e:#}").contains("not a regular file"), "{e:#}");
    std::fs::rename(&other, &file).unwrap();
    let e = plan.file().unwrap_err();
    assert!(
        format!("{e:#}").contains("changed while it was put"),
        "{e:#}"
    );
}

/// A put lets each file go once it completes: a batch of more files than the job may hold
/// open at once goes through.
#[test]
fn a_put_holds_no_file_past_its_completion() {
    if vk_testchild::rerun_alone("artifact::tests::a_put_holds_no_file_past_its_completion") {
        return;
    }
    const FILES: usize = 400;
    let limit = libc::rlimit {
        rlim_cur: 256,
        rlim_max: 256,
    };
    // SAFETY: setrlimit reads the struct it is given; this process runs this test alone.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    let dir = scratch("artifact-many-files");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let out = dir.as_path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    for n in 0..FILES {
        std::fs::write(out.join(n.to_string()), n.to_string()).unwrap();
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let sent = rt.block_on(async {
        let job = Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
        job.put(std::slice::from_ref(&out), "pipeline/", &[])
            .await
            .unwrap()
    });
    assert_eq!(sent.files, FILES);
}

#[test]
fn a_delegation_lasts_a_duration() {
    for (s, secs) in [
        ("90", 90),
        ("90s", 90),
        ("15m", 900),
        ("2h", 7200),
        ("7d", 604_800),
    ] {
        assert_eq!(parse_ttl(s).unwrap(), secs, "{s}");
    }
    for bad in [
        "",
        "0",
        "0h",
        "h",
        "2w",
        "1.5h",
        "-1",
        "2 h",
        "99999999999999999999d",
    ] {
        assert!(parse_ttl(bad).is_err(), "{bad}");
    }
}

/// A child pipeline handed a delegation reads and writes the delegated path of its parent's
/// space, whichever pipeline it is, until the parent revokes it; a pipeline at another commit
/// gets nothing from the handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_pipeline_writes_what_its_parent_delegated() {
    let dir = scratch("artifact-delegation");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let t = |s: &str| Target::parse(s).unwrap();
    let names = |l: Vec<Listed>| l.into_iter().map(|e| e.name).collect::<Vec<_>>();
    let parent = Artifacts::with_token(&url, &branch_token(&signer, 100, "ab")).unwrap();
    let iso = dir.as_path().join("product.iso");
    std::fs::write(&iso, noise(3 << 20, 7)).unwrap();
    parent
        .put(std::slice::from_ref(&iso), "pipeline/iso/", &[])
        .await
        .unwrap();

    assert!(parent.delegate(None, (&[], &[]), None).await.is_err());
    assert!(
        parent
            .delegate(Some("release:iso/main/"), (&[], &[]), None)
            .await
            .is_err()
    );
    let not_granted = parent
        .delegate(None, (&["release:repo/".into()], &[]), None)
        .await;
    assert!(format!("{:#}", not_granted.unwrap_err()).contains("grants covers"));
    let handle = parent
        .delegate(
            Some("pipeline/qa/reports/"),
            (&["release:iso/main/".into()], &[]),
            Some(3600),
        )
        .await
        .unwrap();
    assert!(handle.starts_with("vkd_"), "{handle}");

    // The child, and the child of the bridge retried: other pipelines of the same commit.
    let child = |pipeline: u64, sha: &str| {
        Artifacts::with_token(&url, &branch_token(&signer, pipeline, sha))
            .unwrap()
            .with_delegation(&handle)
            .unwrap()
    };
    let (first, retried) = (child(205, "ab"), child(310, "ab"));
    let reports = dir.as_path().join("reports");
    std::fs::create_dir_all(reports.join("unit")).unwrap();
    std::fs::write(reports.join("summary.txt"), b"1 failed").unwrap();
    std::fs::write(reports.join("unit/a.xml"), b"<a/>").unwrap();
    let sent = first
        .put(std::slice::from_ref(&reports), "delegated:qa/", &[])
        .await
        .unwrap();
    assert_eq!(sent.files, 2);
    std::fs::write(reports.join("summary.txt"), b"all passed").unwrap();
    retried
        .put(&[reports.join("summary.txt")], "delegated:qa/reports/", &[])
        .await
        .unwrap();
    // It is in the parent's space, and in neither child's.
    assert_eq!(
        names(parent.ls(&t("pipeline/qa/reports")).await.unwrap()),
        ["summary.txt", "unit"]
    );
    assert!(
        first.ls(&t("pipeline/")).await.is_err(),
        "no space of its own yet"
    );
    let back = dir.as_path().join("back/");
    std::fs::create_dir_all(&back).unwrap();
    let got = retried.get(&t("delegated:qa/reports"), &back).await;
    assert_eq!(got.unwrap(), 2);
    assert_eq!(
        std::fs::read(back.join("reports/summary.txt")).unwrap(),
        b"all passed"
    );
    // Nothing of the parent's outside the path, to read or to write.
    // The initial `HEAD` has no body, but the error still includes the registry's reason.
    let outside = first.ls(&t("delegated:iso")).await.unwrap_err();
    assert!(
        format!("{outside:#}").contains("no grant covers"),
        "{outside:#}"
    );
    assert!(
        first
            .get(&t("delegated:iso/product.iso"), &back)
            .await
            .is_err()
    );
    let out = first
        .put(std::slice::from_ref(&iso), "delegated:iso/", &[])
        .await;
    assert!(format!("{:#}", out.unwrap_err()).contains("no grant covers"));
    let mixed = first
        .rm(&[t("delegated:qa/reports/unit"), t("pipeline/iso")], true)
        .await;
    assert!(format!("{:#}", mixed.unwrap_err()).contains("use separate rm commands"));
    first
        .rm(&[t("delegated:qa/reports/unit")], true)
        .await
        .unwrap();
    assert_eq!(
        names(parent.ls(&t("pipeline/qa/reports")).await.unwrap()),
        ["summary.txt"]
    );
    // The delegated directory itself goes too, though the child lists nothing above it.
    retried
        .rm(&[t("delegated:qa/reports")], true)
        .await
        .unwrap();
    assert!(parent.ls(&t("pipeline/qa")).await.unwrap().is_empty());
    retried
        .put(&[reports.join("summary.txt")], "delegated:qa/reports/", &[])
        .await
        .unwrap();
    let base = first
        .put(
            &[reports.join("summary.txt")],
            "pipeline/mine/",
            &[t("delegated:qa/reports/")],
        )
        .await;
    assert!(format!("{:#}", base.unwrap_err()).contains("delegated: destination"));
    // Its own space stays its own, with the handle at hand.
    first
        .put(&[reports.join("summary.txt")], "pipeline/mine/", &[])
        .await
        .unwrap();
    assert_eq!(names(first.ls(&t("pipeline/")).await.unwrap()), ["mine"]);

    // A pipeline at another commit, and a job with no handle at all.
    let elsewhere = child(400, "cd");
    assert!(elsewhere.ls(&t("delegated:qa/reports")).await.is_err());
    let refused = elsewhere
        .put(&[reports.join("summary.txt")], "delegated:qa/reports/", &[])
        .await;
    assert!(format!("{:#}", refused.unwrap_err()).contains("project, ref and commit"));
    let none = Artifacts::with_token(&url, &branch_token(&signer, 205, "ab")).unwrap();
    let refused = none.ls(&t("delegated:qa/reports")).await;
    assert!(format!("{:#}", refused.unwrap_err()).contains(DELEGATION_VAR));

    // The pipeline that created it has its space already: the handle gives its own jobs
    // nothing.
    let own = child(100, "ab")
        .put(&[reports.join("summary.txt")], "delegated:qa/reports/", &[])
        .await;
    let own = format!("{:#}", own.unwrap_err());
    assert!(own.contains("not for its own jobs"), "{own}");

    // Only the parent revokes it; then it is of no use.
    let plain = Artifacts::with_token(&url, &branch_token(&signer, 205, "ab")).unwrap();
    assert!(plain.undelegate(Some(&handle)).await.is_err());
    assert_eq!(parent.undelegate(Some(&handle)).await.unwrap(), 1);
    assert_eq!(parent.undelegate(Some(&handle)).await.unwrap(), 0);
    assert!(retried.ls(&t("delegated:qa/reports")).await.is_err());
    let refused = retried
        .put(&[reports.join("summary.txt")], "delegated:qa/reports/", &[])
        .await;
    assert!(format!("{:#}", refused.unwrap_err()).contains("revoked or expired"));
    // All it created, at once, without their handles.
    for path in ["pipeline/qa/a/", "pipeline/qa/b/"] {
        parent.delegate(Some(path), (&[], &[]), None).await.unwrap();
    }
    assert_eq!(parent.undelegate(None).await.unwrap(), 2);
    assert_eq!(parent.undelegate(None).await.unwrap(), 0);
}

#[test]
fn a_publication_s_changes_are_spelled_on_the_command_line() {
    let words = |l: &[&str]| l.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    let changes = Change::parse(&words(&[
        "add",
        "a.iso",
        "export:01/a.iso",
        "replace",
        "sum",
        "out/sum",
        "link",
        "latest",
        "a.iso",
        "remove",
        "old",
    ]))
    .unwrap();
    assert_eq!(
        changes,
        [
            Change::Add {
                path: "a.iso".into(),
                from: "export:01/a.iso".into()
            },
            Change::Replace {
                path: "sum".into(),
                from: "out/sum".into()
            },
            Change::Link {
                path: "latest".into(),
                target: "a.iso".into()
            },
            Change::Remove { path: "old".into() },
        ]
    );
    for bad in [
        &[][..],
        &["add", "a.iso"],
        &["link", "a"],
        &["remove"],
        &["move", "a", "b"],
        &["add", "a", "b", "c"],
    ] {
        assert!(Change::parse(&words(bad)).is_err(), "{bad:?}");
    }
}

/// A pipeline seals what it built and publishes the export, hands a child pipeline a
/// delegation that reads it and a machine a URL. An integration pipeline shares what it built
/// with the pipeline that its push starts, which publishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pipeline_seals_publishes_and_hands_over_what_it_built() {
    use vk_hub_proto::token::{Shares, Trust};
    let dir = scratch("artifact-exports");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let t = |s: &str| Target::parse(s).unwrap();
    let names = |l: Vec<Listed>| l.into_iter().map(|e| e.name).collect::<Vec<_>>();
    let change = |words: &[&str]| {
        Change::parse(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>()).unwrap()
    };
    let job = Artifacts::with_token(&url, &branch_token(&signer, 100, "ab")).unwrap();
    let out = dir.as_path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("a.iso"), noise(2 << 20, 3)).unwrap();
    std::fs::write(out.join("a.iso.sha256sum"), b"sum").unwrap();
    job.put(std::slice::from_ref(&out), "pipeline/", &[])
        .await
        .unwrap();
    assert!(job.seal("release:iso/main", None).await.is_err());
    assert!(job.seal("pipeline/none", None).await.is_err());
    let id = job.seal("pipeline/out/", Some(3600)).await.unwrap();
    let export = format!("export:{id}");
    // The space moves on: the export, and what is published from it, do not.
    std::fs::write(out.join("a.iso.sha256sum"), b"another").unwrap();
    job.put(std::slice::from_ref(&out), "pipeline/", &[])
        .await
        .unwrap();
    assert_eq!(
        names(job.ls(&t(&format!("{export}/"))).await.unwrap()),
        ["a.iso", "a.iso.sha256sum"]
    );
    let from = |name: &str| format!("{export}/{name}");
    let done = job
        .publish(
            "release:iso/main/",
            &change(&[
                "add",
                "a.iso",
                &from("a.iso"),
                "replace",
                "latest.sha256sum",
                &from("a.iso.sha256sum"),
                "link",
                "latest.iso",
                "a.iso",
            ]),
        )
        .await
        .unwrap();
    assert_eq!((done.applied, done.unchanged, done.skipped), (3, 0, 0));
    let back = dir.as_path().join("back");
    job.get(&t("release:iso/main/latest.sha256sum"), &back)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), b"sum");
    let later = job
        .publish(
            "release:iso/main/",
            &change(&[
                "replace",
                "latest.sha256sum",
                "pipeline/out/a.iso.sha256sum",
                "remove",
                "none",
            ]),
        )
        .await
        .unwrap();
    assert_eq!(
        (later.applied, later.unchanged),
        (1, 1),
        "from the space, as it is now"
    );
    let refused = job.publish("out/", &change(&["remove", "a.iso"])).await;
    assert!(refused.is_err());
    let refused = job
        .publish(
            "release:iso/main/",
            &change(&["add", "x", "release:iso/main/a.iso"]),
        )
        .await;
    assert!(format!("{:#}", refused.unwrap_err()).contains("a source is"));

    // A URL for a machine with no token, until the pipeline revokes it.
    let minted = job.url(&format!("{export}/"), Some(600)).await.unwrap();
    // A registry that names no listener answers the path alone.
    assert_eq!(minted.url, None);
    assert_eq!(minted.printed(None, None), minted.path);
    let path = minted.path;
    assert!(path.starts_with("/c/vkc_") && path.ends_with('/'), "{path}");
    assert!(
        job.url("out/", None).await.is_err(),
        "a space is sealed first"
    );
    let anyone = Client::new(&url).unwrap();
    let fetch = async |path: String| {
        anyone
            .call(Method::GET, &path, None, Bytes::new(), Retry::Always)
            .await
            .unwrap()
    };
    let a = fetch(format!("{path}a.iso.sha256sum")).await;
    assert_eq!(
        (a.status, a.body.as_ref()),
        (StatusCode::OK, b"sum".as_slice())
    );
    assert_eq!(
        job.revoke_url(Some(&format!("https://r.example{path}")))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        fetch(format!("{path}a.iso.sha256sum")).await.status,
        StatusCode::NOT_FOUND
    );
    assert!(
        job.revoke_url(Some("https://r.example/c/x/"))
            .await
            .is_err()
    );

    // A child pipeline, handed a delegation that only reads the export.
    let handle = job
        .delegate(None, (&[], std::slice::from_ref(&export)), None)
        .await
        .unwrap();
    let child = |with: bool| {
        let a = Artifacts::with_token(&url, &branch_token(&signer, 205, "ab")).unwrap();
        match with {
            true => a.with_delegation(&handle).unwrap(),
            false => a,
        }
    };
    let got = dir.as_path().join("got");
    child(true)
        .get(&t(&from("a.iso.sha256sum")), &got)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&got).unwrap(), b"sum");
    assert!(
        child(false)
            .get(&t(&from("a.iso.sha256sum")), &got)
            .await
            .is_err()
    );
    // It puts into its own space all the same, and publishes its parent's export itself.
    child(true)
        .put(std::slice::from_ref(&got), "pipeline/mine/", &[])
        .await
        .unwrap();
    child(true)
        .publish(
            "release:iso/main/",
            &change(&["add", "child.sum", &from("a.iso.sha256sum")]),
        )
        .await
        .unwrap();

    // An integration pipeline shares what it built with the pipeline its push starts.
    let integration = |name: &str, part: Option<Shares>| {
        let token = token_of(&signer, 500, |claims| {
            let ci = claims.ci.as_mut().unwrap();
            ci.ref_type = Some(vk_hub_proto::job::RefType::Branch);
            ci.git_ref = "integration/main/fix".into();
            ci.job_name = name.into();
            claims.share = part;
        });
        Artifacts::with_token(&url, &token).unwrap()
    };
    let build = integration("build", None);
    build
        .put(std::slice::from_ref(&out), "pipeline/", &[])
        .await
        .unwrap();
    let what = [t("pipeline/out/")];
    let refused = build.share(&what, None).await.unwrap_err();
    assert!(format!("{refused:#}").contains("issuer"), "{refused:#}");
    let issues = Shares {
        to: vec!["main".into()],
    };
    let issuer = integration("push-commits", Some(issues));
    let elsewhere = issuer.share(&what, Some("release")).await;
    assert!(format!("{:#}", elsewhere.unwrap_err()).contains("release"));
    for no in ["pipeline/", "release:iso/main/", &from("a.iso")] {
        let refused = issuer.share(&[t(no)], None).await.unwrap_err();
        assert!(
            format!("{refused:#}").contains("share takes a path below"),
            "{no}"
        );
    }
    let token = issuer.share(&what, Some("main")).await.unwrap();
    assert!(token.starts_with("vks_"), "{token}");
    let target = |pipeline: u64, share: Option<&str>| {
        let token = token_of(&signer, pipeline, |claims| {
            let ci = claims.ci.as_mut().unwrap();
            ci.ref_type = Some(vk_hub_proto::job::RefType::Branch);
            ci.protected = true;
            ci.source = Some("push".into());
            ci.job_name = "build-iso".into();
            claims.dirs[0].trust = vec![Trust::Promoted];
        });
        let a = Artifacts::with_token(&url, &token).unwrap();
        match share {
            Some(share) => a.with_share(share).unwrap(),
            None => a,
        }
    };
    let none = target(600, None).ls(&t("pipeline/out")).await;
    assert!(none.is_err(), "without the token: {none:?}");
    let publisher = target(600, Some(&token));
    assert_eq!(
        names(publisher.ls(&t("pipeline/out")).await.unwrap()),
        ["a.iso", "a.iso.sha256sum"]
    );
    let promote = change(&["add", "promoted.sum", "pipeline/out/a.iso.sha256sum"]);
    publisher
        .publish("release:iso/main/", &promote)
        .await
        .unwrap();
    publisher
        .get(&t("release:iso/main/promoted.sum"), &got)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&got).unwrap(), b"another");
    // The pipeline can add files of its own, but cannot change what it received.
    publisher
        .put(std::slice::from_ref(&got), "pipeline/mine/", &[])
        .await
        .unwrap();
    let changed = publisher
        .put(std::slice::from_ref(&got), "pipeline/out/a.iso", &[])
        .await;
    assert!(format!("{:#}", changed.unwrap_err()).contains("read-only: pipeline 500 shared it"));
    // Another pipeline that presents the token has every request refused.
    let second = target(601, Some(&token)).ls(&t("pipeline/")).await;
    assert!(format!("{:#}", second.unwrap_err()).contains("another pipeline"));
}

/// A child pipeline reads the files that its parent shared at the same paths, and writes the
/// directory that the parent chose, under `parent/`. It reaches nothing else of the parent's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_pipeline_reads_and_writes_what_its_parent_shares() {
    let dir = scratch("artifact-child-share");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let t = |s: &str| Target::parse(s).unwrap();
    let names = |l: Vec<Listed>| l.into_iter().map(|e| e.name).collect::<Vec<_>>();
    let of = |pipeline: u64, source: Option<&str>| {
        let token = token_of(&signer, pipeline, |claims| {
            let ci = claims.ci.as_mut().unwrap();
            ci.ref_type = Some(vk_hub_proto::job::RefType::Branch);
            ci.source = source.map(str::to_string);
        });
        Artifacts::with_token(&url, &token).unwrap()
    };
    let parent = of(100, Some("push"));
    let file = dir.as_path().join("a.iso");
    std::fs::write(&file, b"the image").unwrap();
    let files = [file.clone()];
    parent.put(&files, "pipeline/iso/", &[]).await.unwrap();
    parent.put(&files, "pipeline/private/", &[]).await.unwrap();

    for no in ["pipeline/", "parent/reports/", "release:iso/main/"] {
        let refused = parent.share_with_children(&[], Some(no)).await.unwrap_err();
        assert!(
            format!("{refused:#}").contains("--write takes a path below pipeline/"),
            "{no}: {refused:#}"
        );
    }
    let token = parent
        .share_with_children(&[t("pipeline/iso/")], Some("pipeline/reports/"))
        .await
        .unwrap();
    let without = of(200, Some("parent_pipeline"));
    let no_token = without.ls(&t("parent/reports")).await.unwrap_err();
    assert!(format!("{no_token:#}").contains(SHARE_VAR), "{no_token:#}");

    let child = |pipeline| {
        of(pipeline, Some("parent_pipeline"))
            .with_share(&token)
            .unwrap()
    };
    let first = child(200);
    assert_eq!(names(first.ls(&t("pipeline/")).await.unwrap()), ["iso"]);
    let got = dir.as_path().join("got");
    first.get(&t("pipeline/iso/a.iso"), &got).await.unwrap();
    assert_eq!(std::fs::read(&got).unwrap(), b"the image");
    let report = dir.as_path().join("unit.xml");
    std::fs::write(&report, b"<passed/>").unwrap();
    let reports = [report.clone()];
    first.put(&reports, "parent/reports/", &[]).await.unwrap();
    // The child pipeline of a retried trigger job, with the same token.
    std::fs::write(&report, b"<again/>").unwrap();
    child(201)
        .put(&reports, "parent/reports/", &[])
        .await
        .unwrap();
    child(201)
        .put(&reports, "parent/reports/old/", &[])
        .await
        .unwrap();
    child(201)
        .rm(&[t("parent/reports/old")], true)
        .await
        .unwrap();
    assert_eq!(
        names(first.ls(&t("parent/reports")).await.unwrap()),
        ["unit.xml"]
    );
    parent
        .get(&t("pipeline/reports/unit.xml"), &got)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&got).unwrap(), b"<again/>");

    let refused = |r: Result<Sent>, says: &str| {
        let why = format!("{:#}", r.unwrap_err());
        assert!(why.contains(says), "{why}");
    };
    refused(
        first.put(&files, "parent/private/", &[]).await,
        "no grant covers",
    );
    refused(
        first.put(&files, "pipeline/iso/", &[]).await,
        "is read-only: pipeline 100 shared it",
    );
    refused(
        first
            .put(&files, "pipeline/mine/", &[t("parent/reports")])
            .await,
        "--base does not take",
    );
    assert!(first.ls(&t("parent/private")).await.is_err());
    assert!(first.ls(&t("parent/")).await.is_err());
    let mixed = first
        .rm(&[t("parent/reports/unit.xml"), t("pipeline/x")], false)
        .await;
    assert!(format!("{:#}", mixed.unwrap_err()).contains("use separate rm commands"));
    let pushed = of(202, Some("push")).with_share(&token).unwrap();
    refused(
        pushed.put(&reports, "parent/reports/", &[]).await,
        "trigger job",
    );
}

/// Forward requests to `upstream` and drop the first reply on each of the first `lose`
/// connections. Return the proxy URL and its connection count.
fn lossy(upstream: &str, lose: usize) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let upstream = upstream.trim_start_matches("http://").to_string();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&taken);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                let Ok((mut client, _)) = l.accept().await else {
                    return;
                };
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let Ok(mut server) = tokio::net::TcpStream::connect(&upstream).await else {
                    continue;
                };
                tokio::spawn(async move {
                    if n >= lose {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                        return;
                    }
                    // The request goes through; once the registry starts answering, it has
                    // acted, and the client hears nothing of it.
                    let (mut from_client, _keep) = client.split();
                    let (mut from_server, mut to_server) = server.split();
                    let mut first = [0u8; 1];
                    tokio::select! {
                        _ = tokio::io::copy(&mut from_client, &mut to_server) => {}
                        _ = from_server.read(&mut first) => {}
                    }
                    let _ = to_server.shutdown().await;
                });
            }
        });
    });
    (format!("http://{addr}"), taken)
}

/// A lost reply fails the command without retrying. The registry creates exactly one
/// export, URL or share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_creation_whose_answer_is_lost_is_not_sent_again() {
    use std::sync::atomic::Ordering;
    use vk_hub_proto::token::Shares;
    let dir = scratch("artifact-lost-answers");
    let (url, signer) = registry(dir.as_path(), PipelineQuotas::default());
    let token = token_of(&signer, 100, |claims| {
        let ci = claims.ci.as_mut().unwrap();
        ci.ref_type = Some(vk_hub_proto::job::RefType::Branch);
        ci.git_ref = "integration/main/fix".into();
        claims.share = Some(Shares {
            to: vec!["main".into()],
        });
    });
    let job = Artifacts::with_token(&url, &token).unwrap();
    let out = dir.as_path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("a.iso"), noise(1 << 16, 5)).unwrap();
    job.put(std::slice::from_ref(&out), "pipeline/", &[])
        .await
        .unwrap();
    let kept = |what: &str| {
        (dir.as_path().join("artifacts").join(what))
            .join(GITLAB)
            .join("7")
    };
    let exports = || {
        std::fs::read_dir(kept("repos/export").join("100"))
            .map(|d| d.count())
            .unwrap_or(0)
    };
    let rows = |what: &str| -> usize {
        let rows = std::fs::read(kept(what).join("100.json")).unwrap();
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&rows).unwrap();
        rows.len()
    };
    let unseen = |e: anyhow::Error| assert!(format!("{e:#}").contains("no answer"), "{e:#}");

    // Each through a proxy that loses the first answer of every connection it could try.
    let (through, taken) = lossy(&url, 8);
    let cut = || Artifacts::with_token(&through, &token).unwrap();
    unseen(cut().seal("pipeline/out", None).await.unwrap_err());
    assert_eq!((exports(), taken.load(Ordering::SeqCst)), (1, 1));
    let id = job.seal("pipeline/out", None).await.unwrap();
    assert_eq!(exports(), 2);
    let export = format!("export:{id}");

    unseen(cut().url(&format!("{export}/"), None).await.unwrap_err());
    assert_eq!((rows("capabilities"), taken.load(Ordering::SeqCst)), (1, 2));

    let out = [Target::parse("pipeline/out").unwrap()];
    unseen(cut().share(&out, None).await.unwrap_err());
    assert_eq!((rows("shares"), taken.load(Ordering::SeqCst)), (1, 3));

    // Revoking every URL is not sent again either: one minted since would go with it.
    assert!(cut().revoke_url(None).await.is_err());
    assert_eq!(taken.load(Ordering::SeqCst), 4);
    assert!(!kept("capabilities").join("100.json").exists());
}

/// An explicit origin overrides the registry's URL. Without either, print the path.
#[test]
fn a_capability_url_is_printed_after_the_origin_asked() {
    use super::CapabilityUrl;
    let minted = |url: Option<&str>| CapabilityUrl {
        path: "/c/vkc_x/".into(),
        url: url.map(str::to_string),
    };
    let named = minted(Some("https://repositories.example/c/vkc_x/"));
    let (flag, env) = (Some("https://flag.example/"), Some("https://env.example"));
    assert_eq!(named.printed(flag, env), "https://flag.example/c/vkc_x/");
    assert_eq!(named.printed(None, env), "https://env.example/c/vkc_x/");
    assert_eq!(named.printed(flag, None), "https://flag.example/c/vkc_x/");
    assert_eq!(
        named.printed(None, None),
        "https://repositories.example/c/vkc_x/"
    );
    assert_eq!(
        minted(None).printed(Some("http://10.0.0.1:5000"), None),
        "http://10.0.0.1:5000/c/vkc_x/"
    );
    assert_eq!(minted(None).printed(None, None), "/c/vkc_x/");
}

/// How a put sent its chunks: the packs, by their chunks, and the chunks put alone.
#[derive(Debug, Default, PartialEq, Eq)]
struct Sending {
    packs: Vec<usize>,
    alone: usize,
}

/// `job`, noting how it sends chunks in `sending`.
fn sending(mut job: Artifacts) -> (Artifacts, Arc<std::sync::Mutex<Sending>>) {
    let seen = Arc::new(std::sync::Mutex::new(Sending::default()));
    let at = Arc::clone(&seen);
    job.hooks.at = Some(Arc::new(move |p| match p {
        Point::Pack(n) => at.lock().unwrap().packs.push(n),
        Point::Put => at.lock().unwrap().alone += 1,
        _ => {}
    }));
    (job, seen)
}

/// A put sends its chunks in packs to a registry that takes them, the chunks too long for
/// one alone, and every chunk alone to a registry taking none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_packs_its_chunks_where_the_registry_takes_packs() {
    use vk_registry::artifacts::Advertised;
    let dir = scratch("artifact-packs");
    let (url, signer, store) = registry_of(dir.as_path(), PipelineQuotas::default());
    let job = || Artifacts::with_token(&url, &token(&signer, 100)).unwrap();
    let put = |seed: u64| {
        let file = dir.as_path().join(format!("{seed}.bin"));
        std::fs::write(&file, noise(4 << 20, seed)).unwrap();
        let (job, seen) = sending(job());
        async move {
            let sent = job.put(&[file], "pipeline/out/", &[]).await.unwrap();
            assert_eq!(sent.uploaded, sent.chunks, "{sent:?}");
            let seen = std::mem::take(&mut *seen.lock().unwrap());
            (sent.chunks, seen)
        }
    };
    let (chunks, seen) = put(1).await;
    assert!(chunks > 16, "{chunks}");
    assert_eq!(seen.alone, 0);
    assert_eq!(seen.packs.iter().sum::<usize>(), chunks);
    assert!(seen.packs.len() < chunks, "{seen:?}");

    // Packs too short for the longest chunks: those go alone.
    store.set_advertised(Advertised {
        pack: 96 << 10,
        ..Advertised::default()
    });
    let (chunks, seen) = put(2).await;
    assert!(seen.alone > 0 && !seen.packs.is_empty(), "{seen:?}");
    assert_eq!(seen.packs.iter().sum::<usize>() + seen.alone, chunks);

    store.set_advertised(Advertised {
        pack: 0,
        ..Advertised::default()
    });
    let (chunks, seen) = put(3).await;
    assert_eq!(
        seen,
        Sending {
            packs: vec![],
            alone: chunks
        }
    );
}

/// A registry that advertised packs but answers that it has no pack route is asked again which
/// chunks it lacks, and gets those alone; the job, and its views, send it no pack again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_sends_chunks_alone_once_packs_are_gone() {
    let dir = scratch("artifact-packs-gone");
    let (url, signer, store) = registry_of(dir.as_path(), PipelineQuotas::default());
    store.set_takes_packs(false);
    let (mut job, seen) = sending(Artifacts::with_token(&url, &token(&signer, 100)).unwrap());
    let file = dir.as_path().join("a.bin");
    let bytes = noise(4 << 20, 1);
    std::fs::write(&file, &bytes).unwrap();
    // One chunk staged by another job of the pipeline once the first probe found it missing:
    // asked again, the registry has it.
    let cut = chunks(&bytes[..], vk_core::cdc::class(bytes.len() as u64)).unwrap();
    let first = cut[0].clone();
    let staging = vk_registry::artifacts::files::Staging {
        gitlab: GITLAB.into(),
        project_id: 7,
        pipeline: 100,
    };
    let noted = job.hooks.at.take().unwrap();
    let staged = std::sync::Once::new();
    let (store_at, bytes_at) = (Arc::clone(&store), bytes.clone());
    job.hooks.at = Some(Arc::new(move |p| {
        if matches!(p, Point::Pack(_)) {
            staged.call_once(|| {
                let at = first.offset as usize..first.offset as usize + first.len;
                let done = store_at.put_chunk(&staging, &first.digest, &bytes_at[at]);
                done.unwrap().unwrap();
            });
        }
        noted(p);
    }));
    let sent = job
        .put(std::slice::from_ref(&file), "pipeline/out/", &[])
        .await
        .unwrap();
    assert_eq!(sent.chunks, cut.len());
    assert_eq!(sent.uploaded, cut.len() - 1, "{sent:?}");
    let once = std::mem::take(&mut *seen.lock().unwrap());
    assert!(!once.packs.is_empty(), "{once:?}");
    assert_eq!(once.alone, cut.len() - 1);
    std::fs::write(&file, noise(4 << 20, 2)).unwrap();
    let sent = job.put(&[file], "pipeline/out/", &[]).await.unwrap();
    let again = std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(
        again,
        Sending {
            packs: vec![],
            alone: sent.chunks
        }
    );
}

/// What a view of the job learns of the registry's packs, the job knows too.
#[test]
fn a_view_shares_that_packs_are_gone() {
    let packs = Packs::default();
    packs.bytes.store(1 << 20, Ordering::Relaxed);
    packs.frames.store(16, Ordering::Relaxed);
    let view = packs.copy();
    assert!(packs.limits().is_some() && view.limits().is_some());
    view.gone.store(true, Ordering::Relaxed);
    assert_eq!((packs.limits(), view.limits()), (None, None));
}

/// The packs sent answer, whatever order they come back in, the first error that is neither a
/// pack lost on the way nor the route gone; else that the route is gone; else the first lost.
#[test]
fn packs_answer_the_error_that_matters() {
    let lost = || Ok(Packed::Lost(anyhow::anyhow!("lost")));
    let failed = || Err(anyhow::anyhow!("failed"));
    let answer = |outcomes: Vec<Result<Packed>>| {
        let mut settled = Settled::default();
        let mut sent = Sent::default();
        settled.note(Ok(Packed::Stored(2, 20)), &mut sent);
        for o in outcomes {
            settled.note(o, &mut sent);
        }
        assert_eq!((sent.uploaded, sent.uploaded_bytes), (2, 20));
        match settled.answer() {
            Ok(()) => "ok".to_string(),
            Err(e) if e.is::<PacksGone>() => "gone".to_string(),
            Err(e) => e.to_string(),
        }
    };
    assert_eq!(answer(vec![]), "ok");
    assert_eq!(answer(vec![lost()]), "lost");
    assert_eq!(answer(vec![lost(), Ok(Packed::Gone)]), "gone");
    assert_eq!(answer(vec![Ok(Packed::Gone), lost()]), "gone");
    assert_eq!(answer(vec![Ok(Packed::Gone), failed()]), "failed");
    assert_eq!(answer(vec![failed(), Ok(Packed::Gone), lost()]), "failed");
}

/// A pack route found gone by another view of the job while packs remain to be sent: they are
/// sent alone instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packs_left_go_alone_once_a_view_finds_the_route_gone() {
    let dir = scratch("artifact-packs-gone-elsewhere");
    let (url, signer, _store) = registry_of(dir.as_path(), PipelineQuotas::default());
    let (mut job, seen) = sending(Artifacts::with_token(&url, &token(&signer, 100)).unwrap());
    let gone = Arc::clone(&job.packs.gone);
    let noted = job.hooks.at.take().unwrap();
    job.hooks.at = Some(Arc::new(move |p| {
        if matches!(p, Point::Pack(_)) {
            gone.store(true, Ordering::Relaxed);
        }
        noted(p);
    }));
    let file = dir.as_path().join("a.bin");
    std::fs::write(&file, noise(4 << 20, 1)).unwrap();
    let sent = job.put(&[file], "pipeline/out/", &[]).await.unwrap();
    assert_eq!(sent.uploaded, sent.chunks, "{sent:?}");
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    assert_eq!(seen.packs.len(), 1, "{seen:?}");
    assert_eq!(seen.alone, sent.chunks);
}

/// A proxy to `url` that cuts, unanswered, every pack of frames sent through it, as a registry
/// without the route may, and passes anything else on, a request a connection; its URL.
async fn cutting_packs(url: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let upstream = upstream_of(url);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mine = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut down, _) = listener.accept().await.unwrap();
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if down.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
                if text.starts_with("post ")
                    && text.contains("/artifacts/pack ")
                    && !text.contains("content-length: 0\r\n")
                {
                    return;
                }
                let mut up = tokio::net::TcpStream::connect(&upstream).await.unwrap();
                head.truncate(head.len() - 2);
                head.extend_from_slice(b"connection: close\r\n\r\n");
                up.write_all(&head).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
            });
        }
    });
    url.replacen(&upstream_of(url), &mine, 1)
}

/// The `host:port` of `url`.
fn upstream_of(url: &str) -> String {
    let rest = url.strip_prefix("http://").unwrap();
    rest.split('/').next().unwrap().to_string()
}

/// A registry without the pack route that cuts packs short rather than answer them is asked
/// whether it takes packs at all, and, told it does not, gets the chunks alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_put_sends_chunks_alone_where_packs_are_cut_short() {
    let dir = scratch("artifact-packs-cut");
    let (url, signer, store) = registry_of(dir.as_path(), PipelineQuotas::default());
    store.set_takes_packs(false);
    let url = cutting_packs(&url).await;
    let (job, seen) = sending(Artifacts::with_token(&url, &token(&signer, 100)).unwrap());
    let file = dir.as_path().join("a.bin");
    std::fs::write(&file, noise(1 << 20, 3)).unwrap();
    let sent = job.put(&[file], "pipeline/out/", &[]).await.unwrap();
    assert_eq!(sent.uploaded, sent.chunks, "{sent:?}");
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    assert!(!seen.packs.is_empty(), "{seen:?}");
    assert_eq!(seen.alone, sent.chunks);
}
