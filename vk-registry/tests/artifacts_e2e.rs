//! The artifact store over real HTTP: a placed job's token uploads chunks, completes a file
//! and reads its pipeline's space or the publication paths it is granted under `/artifacts/`;
//! nothing else reaches the store, by name or by digest, through any ordinary route, in either
//! mode, with any credential, or relayed.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Digest;
use vk_hub_proto::token::{CiClaims, Claims, DirGrant, Grant};
use vk_peer::token::Signer;
use vk_registry::accounts::{Action, EmailUpdate, Scope};
use vk_registry::artifacts::dirs::{Directory, Resolved};
use vk_registry::artifacts::dist::listing::provenance_of;
use vk_registry::artifacts::objects::{
    self, Entry, Kind, MANIFEST, ObjectRef, Provenance, Retention, Source,
};
use vk_registry::artifacts::policy::{PathGlob, PublishRoot};
use vk_registry::artifacts::{Artifacts, ArtifactsSpec};
use vk_registry::config::{AuthMode, OidcSpec};
use vk_registry::lock::LockManager;
use vk_registry::relay::Upstream;
use vk_registry::{Authenticator, ServerConfig, ServerState, Store};

const AUD: &str = "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708";
const GITLAB: &str = "0123456789abcdef0123456789abcdef";

fn tmp(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "vk-registry-artifacts-{tag}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn spawn(state: Arc<ServerState>) -> String {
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
    format!("http://{addr}")
}

fn ci(pipeline: u64) -> CiClaims {
    CiClaims {
        gitlab: GITLAB.into(),
        project_id: 7,
        ref_type: None,
        git_ref: "main".into(),
        sha: Some("ab".repeat(20)),
        before_sha: None,
        protected: false,
        pipeline,
        source: None,
        job_id: 1,
        job_name: "build".into(),
    }
}

/// Grant `space`, `staging` and `publish` so the test relies on store separation.
fn token(signer: &Signer, ci: Option<CiClaims>, dirs: Vec<DirGrant>) -> String {
    token_for(signer, "job:j1", ci, dirs)
}

fn token_for(signer: &Signer, sub: &str, ci: Option<CiClaims>, dirs: Vec<DirGrant>) -> String {
    token_with(signer, sub, ci, dirs, None)
}

/// [`token_for`], with the branches the job may share with.
fn token_with(
    signer: &Signer,
    sub: &str,
    ci: Option<CiClaims>,
    dirs: Vec<DirGrant>,
    share: Option<vk_hub_proto::token::Shares>,
) -> String {
    let now = vk_peer::now_secs();
    let all = |prefix: &str| Grant {
        prefix: prefix.into(),
        read: true,
        write: true,
        lock: true,
    };
    signer
        .sign(Claims {
            images: None,
            share,
            kid: String::new(),
            aud: AUD.into(),
            sub: sub.into(),
            jti: vk_peer::token::new_jti().unwrap(),
            pipeline: None,
            iat: now - 1,
            exp: now + 600,
            grants: vec![all("space"), all("staging"), all("publish")],
            ci,
            dirs,
        })
        .unwrap()
}

/// The maintenance key every store here takes.
const MAINTENANCE_KEY: &str =
    "vkm_1111111111111111111111111111111111111111111111111111111111111111";

/// A file listing [`MAINTENANCE_KEY`], in `dir`.
fn maintenance_keys(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("maintenance-keys");
    std::fs::write(
        &path,
        format!("sha256:{} e2e\n", sha256(MAINTENANCE_KEY.as_bytes())),
    )
    .unwrap();
    path
}

/// With `quota` on each pipeline and project, and on the `qa` top directory of `release`:
/// 30 bytes, 10 of them in `qa/scratch`.
fn artifacts_quota(
    dir: &std::path::Path,
    cap: u64,
    quota: vk_registry::artifacts::quota::PipelineQuotas,
) -> Arc<Artifacts> {
    artifacts_dist(dir, cap, quota, None)
}

/// [`artifacts_quota`] with optional `[dist]` settings.
fn artifacts_dist(
    dir: &std::path::Path,
    cap: u64,
    quota: vk_registry::artifacts::quota::PipelineQuotas,
    dist: Option<vk_registry::artifacts::dist::DistSpec>,
) -> Arc<Artifacts> {
    use vk_registry::artifacts::quota::Quota;
    let bytes = |n| Quota {
        bytes: Some(n),
        entries: None,
    };
    let globs = |l: &[&str]| l.iter().map(|g| PathGlob::parse(g).unwrap()).collect();
    let spec = ArtifactsSpec {
        quota,
        root: dir.join("artifacts"),
        cap,
        publish: vec![PublishRoot {
            name: "release".into(),
            mutable: globs(&["iso/*/latest*", "repo/pool/**", "repo/dists/**"]),
            ordered: globs(&["**/latest*", "repo/dists/**"]),
            create_once: globs(&["delivery/*"]),
            atomic: globs(&["repo"]),
            quota: [
                ("qa".to_string(), bytes(30)),
                ("qa/scratch".to_string(), bytes(10)),
            ]
            .into(),
            ..Default::default()
        }],
        maintenance_keys: Some(maintenance_keys(dir)),
        dist,
    };
    Arc::new(Artifacts::open(&spec, &dir.join("store")).unwrap())
}

/// A shared-secret registry taking tokens, with an artifact store of `cap` bytes.
fn state_with(
    dir: &std::path::Path,
    auth: vk_registry::auth::Auth,
    cap: u64,
) -> (Arc<ServerState>, Signer, Arc<Artifacts>) {
    state_quota(dir, auth, cap, Default::default())
}

/// [`state_with`], with `quota` on each pipeline and project.
fn state_quota(
    dir: &std::path::Path,
    auth: vk_registry::auth::Auth,
    cap: u64,
    quota: vk_registry::artifacts::quota::PipelineQuotas,
) -> (Arc<ServerState>, Signer, Arc<Artifacts>) {
    // A registry opening a store again keeps its signing key.
    let key = dir.join("token-key");
    let signer = if key.exists() {
        Signer::load(&key).unwrap()
    } else {
        Signer::generate(&key).unwrap()
    };
    state_of(dir, signer, artifacts_quota(dir, cap, quota), auth)
}

/// A registry serving `artifacts`, taking the tokens `signer` signs.
fn state_of(
    dir: &std::path::Path,
    signer: Signer,
    artifacts: Arc<Artifacts>,
    auth: vk_registry::auth::Auth,
) -> (Arc<ServerState>, Signer, Arc<Artifacts>) {
    let store = Arc::new(Store::new(dir.join("store")).unwrap());
    store.bind_artifacts(Arc::clone(&artifacts)).unwrap();
    let state = Arc::new(ServerState {
        store,
        upstreams: vec![],
        locks: LockManager::new(),
        auth: Authenticator::Shared(auth),
        tls: None,
        s3: true,
        tokens: Default::default(),
        handover: Default::default(),
    });
    state.tokens.open(AUD, vec![signer.public().clone()], &[]);
    (state, signer, artifacts)
}

/// An open shared-secret registry taking tokens, with an artifact store.
fn open_state(dir: &std::path::Path) -> (Arc<ServerState>, Signer, Arc<Artifacts>) {
    state_with(dir, vk_registry::auth::Auth::None, 1 << 30)
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn space_dir(pipeline: u64) -> Directory {
    Directory::Space {
        gitlab: GITLAB.into(),
        project_id: 7,
        pipeline,
    }
}

/// A completed file's entry `name`, in the set `set`.
fn file_entry(a: &Artifacts, name: &str, file: &str, set: &ObjectRef) -> Entry {
    let object = ObjectRef {
        media_type: MANIFEST.into(),
        digest: file.into(),
        size: 0,
    };
    let (info, _) = a.file(&object).unwrap();
    Entry {
        name: name.into(),
        kind: Kind::File(info),
        object,
        mode: 0o644,
        mtime: 1,
        set: set.clone(),
        owner: None,
        order: None,
        origin: None,
    }
}

/// Make `dir`'s tree the file `file` (a completed file's digest) at each of `names`, and the
/// links `links` (name, target), as a batch would; the record's and the tree's digests.
fn publish_tree(
    a: &Artifacts,
    dir: &Directory,
    names: &[&str],
    file: &str,
    links: &[(&str, &str)],
) -> (String, String) {
    let txn = a.begin(dir).unwrap();
    let sets = txn
        .put_sets(&Provenance {
            published: Some(ci(100)),
            owner: None,
            sources: names
                .iter()
                .chain(links.iter().map(|(n, _)| n))
                .map(|n| (n.to_string(), Source::Writer))
                .collect(),
        })
        .unwrap();
    // Files at `a/b` go into a subtree `a`.
    let mut top: Vec<Entry> = Vec::new();
    let mut subs: std::collections::BTreeMap<&str, Vec<Entry>> = Default::default();
    let set = |n: &str| sets.of(n).unwrap().clone();
    for n in names {
        match n.split_once('/') {
            Some((sub, leaf)) => {
                subs.entry(sub)
                    .or_default()
                    .push(file_entry(a, leaf, file, &set(n)))
            }
            None => top.push(file_entry(a, n, file, &set(n))),
        }
    }
    for (n, target) in links {
        let link = |name: &str| Entry {
            name: name.into(),
            kind: Kind::Link {
                target: target.to_string(),
            },
            object: txn.put_link(target).unwrap(),
            mode: 0o777,
            mtime: 1,
            set: set(n),
            owner: None,
            order: None,
            origin: None,
        };
        match n.split_once('/') {
            Some((sub, leaf)) => subs.entry(sub).or_default().push(link(leaf)),
            None => top.push(link(n)),
        }
    }
    for (sub, entries) in subs {
        let t = txn.put_tree(&objects::tree(entries).unwrap()).unwrap();
        top.push(t.entry(sub, 0o755, 1, set(names[0])));
    }
    let tree = txn.put_tree(&objects::tree(top).unwrap()).unwrap();
    let digest = tree.root().digest.clone();
    let record = txn
        .commit(
            &tree,
            Retention::Expires(vk_peer::now_secs() + 3600),
            None,
            false,
            0,
        )
        .unwrap();
    (record, digest)
}

/// Put `file` (a completed file's digest) at `name` in `dir`'s tree, as a batch would.
fn publish(a: &Artifacts, dir: &Directory, name: &str, file: &str) -> (String, String) {
    publish_tree(a, dir, &[name], file, &[])
}

/// Upload `chunks` for the job `t` and complete the file; its digest.
async fn upload(http: &reqwest::Client, url: &str, t: &str, chunks: &[&[u8]]) -> String {
    let digests: Vec<String> = chunks
        .iter()
        .map(|c| format!("sha256:{}", sha256(c)))
        .collect();
    for (c, d) in chunks.iter().zip(&digests) {
        let r = http
            .put(format!("{url}/artifacts/chunks/{d}"))
            .bearer_auth(t)
            .body(c.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201);
    }
    let r = http
        .post(format!("{url}/artifacts/file"))
        .bearer_auth(t)
        .json(&serde_json::json!({ "chunks": digests }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let done: serde_json::Value = r.json().await.unwrap();
    done["digest"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_uploads_completes_and_reads_its_files() {
    let _ = vk_tls::install_default();
    let dir = tmp("job");
    let (state, signer, artifacts) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    let other_pipeline = token(&signer, Some(ci(101)), Vec::new());

    let parts: [&[u8]; 3] = [b"the first chunk ", b"the second one ", b"and the last"];
    let digests: Vec<String> = parts
        .iter()
        .map(|p| format!("sha256:{}", sha256(p)))
        .collect();
    let probe = |t: &str| {
        http.post(format!("{url}/artifacts/chunks"))
            .bearer_auth(t)
            .json(&serde_json::json!({ "chunks": digests }))
            .send()
    };
    let present: serde_json::Value = probe(&job).await.unwrap().json().await.unwrap();
    assert_eq!(present["present"], serde_json::json!([false, false, false]));
    for (p, d) in parts.iter().zip(&digests).take(2) {
        let r = http
            .put(format!("{url}/artifacts/chunks/{d}"))
            .bearer_auth(&job)
            .body(p.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201);
    }
    // Bytes that do not hash to the digest named are refused.
    let r = http
        .put(format!("{url}/artifacts/chunks/{}", digests[2]))
        .bearer_auth(&job)
        .body(b"something else".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let present: serde_json::Value = probe(&job).await.unwrap().json().await.unwrap();
    assert_eq!(present["present"], serde_json::json!([true, true, false]));
    // Another pipeline's staging holds none of them.
    let present: serde_json::Value = probe(&other_pipeline).await.unwrap().json().await.unwrap();
    assert_eq!(present["present"], serde_json::json!([false, false, false]));

    let complete = |t: &str| {
        http.post(format!("{url}/artifacts/file"))
            .bearer_auth(t)
            .json(&serde_json::json!({ "chunks": digests }))
            .send()
    };
    let r = complete(&job).await.unwrap();
    assert_eq!(r.status(), 409);
    let missing: serde_json::Value = r.json().await.unwrap();
    assert_eq!(missing["missing"], serde_json::json!([digests[2]]));
    http.put(format!("{url}/artifacts/chunks/{}", digests[2]))
        .bearer_auth(&job)
        .body(parts[2].to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(complete(&other_pipeline).await.unwrap().status(), 409);
    let r = complete(&job).await.unwrap();
    assert_eq!(r.status(), 201);
    let done: serde_json::Value = r.json().await.unwrap();
    let whole = parts.concat();
    assert_eq!(done["size"], whole.len());
    assert_eq!(done["sha256"], sha256(&whole));
    let file = done["digest"].as_str().unwrap().to_string();

    let (_, tree) = publish(&artifacts, &space_dir(100), "out.iso", &file);
    let r = http
        .get(format!("{url}/artifacts/dir/space/"))
        .bearer_auth(&job)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let listing: serde_json::Value = r.json().await.unwrap();
    assert_eq!(listing["tree"], tree);
    assert_eq!(listing["entries"][0]["name"], "out.iso");
    assert_eq!(listing["entries"][0]["size"], whole.len());
    let r = http
        .get(format!("{url}/artifacts/dir/space/out.iso"))
        .bearer_auth(&job)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["etag"], format!("\"{file}\""));
    assert_eq!(r.bytes().await.unwrap(), whole);
    // Another pipeline's space is its own, empty.
    let r = http
        .get(format!("{url}/artifacts/dir/space/out.iso"))
        .bearer_auth(&other_pipeline)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    // A publication path needs a grant covering it.
    let top = Directory::Publish {
        root: "release".into(),
        top: "iso".into(),
    };
    publish(&artifacts, &top, "a.iso", &file);
    let granted = token(
        &signer,
        Some(ci(100)),
        vec![DirGrant {
            dir: "release:iso/".into(),
            owned: None,
            via: None,
            trust: Vec::new(),
        }],
    );
    for (t, status) in [(&granted, 200), (&job, 403)] {
        let r = http
            .get(format!("{url}/artifacts/dir/release:iso/a.iso"))
            .bearer_auth(t)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status);
    }
    // A token without the job's identity, or none, gets nothing.
    let bare = token(&signer, None, Vec::new());
    for t in [Some(&bare), None] {
        let mut r = http.get(format!("{url}/artifacts/dir/space/out.iso"));
        if let Some(t) = t {
            r = r.bearer_auth(t);
        }
        assert_eq!(r.send().await.unwrap().status(), 403);
    }
}

/// A pack frame: `bytes` under the digest of `named`.
fn frame(named: &[u8], bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut f = (bytes.len() as u32).to_be_bytes().to_vec();
    f.extend_from_slice(&sha2::Sha256::digest(named));
    f.extend_from_slice(bytes);
    f
}

/// A pack's request to `url` as `job`.
fn pack_request(
    http: &reqwest::Client,
    url: &str,
    job: &str,
    body: Vec<u8>,
) -> reqwest::RequestBuilder {
    http.post(format!("{url}/artifacts/pack"))
        .bearer_auth(job)
        .header("content-length", body.len())
        .body(body)
}

/// A pack stages its chunks: those before a frame it stops at stay staged, and the first
/// frame in order not staged answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pack_stages_its_chunks_in_order() {
    let _ = vk_tls::install_default();
    let dir = tmp("pack");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    let parts: [&[u8]; 4] = [b"one", b"two", b"three", b"four"];
    let digests: Vec<String> = parts
        .iter()
        .map(|p| format!("sha256:{}", sha256(p)))
        .collect();
    let present = || async {
        let (status, json) = probe(&http, &url, &job, &parts, &[]).await;
        assert_eq!(status, 200);
        json["present"].clone()
    };
    let pack = |body: Vec<u8>| pack_request(&http, &url, &job, body).send();
    let r = pack([frame(parts[0], parts[0]), frame(parts[1], parts[1])].concat())
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(r.json::<serde_json::Value>().await.unwrap()["stored"], 2);
    // An empty pack stores nothing; the chunks before a bad frame stay staged.
    assert_eq!(pack(Vec::new()).await.unwrap().status(), 201);
    let r = pack([frame(parts[2], parts[2]), frame(parts[3], b"other")].concat())
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(
        present().await,
        serde_json::json!([true, true, true, false])
    );
    // A truncated frame, a frame head cut short and a zero-length frame are refused.
    let whole = frame(parts[3], parts[3]);
    for bad in [
        whole[..whole.len() - 1].to_vec(),
        whole[..10].to_vec(),
        frame(b"", b""),
    ] {
        assert_eq!(pack(bad).await.unwrap().status(), 400);
    }
    assert_eq!(present().await[3], false);
    // A refused frame answers before a malformed one after it.
    let mut oversized = frame(parts[3], parts[3]);
    oversized[..4].copy_from_slice(&(17u32 << 20).to_be_bytes());
    let r = pack([frame(parts[3], b"other"), oversized.clone()].concat())
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let refusal = r.text().await.unwrap();
    assert!(refusal.contains("DIGEST_INVALID"), "{refusal}");
    let r = pack(oversized).await.unwrap();
    assert_eq!(r.status(), 413);
    assert!(r.text().await.unwrap().contains("TOO_LARGE"));
    // The rest of the file, staged by a pack sent again, completes it.
    let r = pack([frame(parts[2], parts[2]), frame(parts[3], parts[3])].concat())
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let r = http
        .post(format!("{url}/artifacts/file"))
        .bearer_auth(&job)
        .json(&serde_json::json!({ "chunks": digests }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    // Only a POST with its length, and a token with a job's identity.
    let r = http
        .put(format!("{url}/artifacts/pack"))
        .bearer_auth(&job)
        .body(whole.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 405);
    let stream = futures::stream::iter([Ok::<_, std::io::Error>(whole.clone())]);
    let r = http
        .post(format!("{url}/artifacts/pack"))
        .bearer_auth(&job)
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 411);
    let bare = token(&signer, None, Vec::new());
    let r = pack_request(&http, &url, &bare, whole)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
}

/// A pack is at most 64 MiB, of chunks of at most 16 MiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pack_takes_up_to_its_limits() {
    let _ = vk_tls::install_default();
    let dir = tmp("pack-limits");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    let max = vk_registry::artifacts::MAX_PACK;
    let chunk = 16 << 20;
    // Four frames of the longest chunk the pack's limit leaves room for: exactly the limit.
    let frames: Vec<u8> = (0..4u8)
        .flat_map(|i| {
            let bytes = vec![i; max / 4 - 36];
            frame(&bytes, &bytes)
        })
        .collect();
    assert_eq!(frames.len(), max);
    let r = pack_request(&http, &url, &job, frames)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(r.json::<serde_json::Value>().await.unwrap()["stored"], 4);
    // One byte more is refused before its body: sent as a head alone.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = url.strip_prefix("http://").unwrap();
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /artifacts/pack HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {job}\r\n\
             content-length: {}\r\n\r\n",
            max + 1
        );
        s.write_all(head.as_bytes()).await.unwrap();
        let mut answer = vec![0; 12];
        s.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 413");
    }
    let longest = vec![9u8; chunk];
    let r = pack_request(&http, &url, &job, frame(&longest, &longest))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
}

/// A pack passing a quota is refused as a chunk alone would be; sent again where it fits once,
/// it is charged once, and so is a chunk it carries twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pack_is_charged_once() {
    use vk_registry::artifacts::quota::{PipelineQuotas, Quota};
    let _ = vk_tls::install_default();
    let dir = tmp("pack-quota");
    let quotas = PipelineQuotas {
        pipeline: Quota {
            bytes: Some(30),
            entries: None,
        },
        project: Quota::default(),
    };
    let (state, signer, _) = state_quota(&dir, vk_registry::auth::Auth::None, 1 << 30, quotas);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    let parts: [&[u8]; 2] = [b"0123456789", b"abcdefghij"];
    let body = || parts.iter().flat_map(|p| frame(p, p)).collect::<Vec<u8>>();
    for _ in 0..3 {
        let r = pack_request(&http, &url, &job, body())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201);
    }
    let over = b"ABCDEFGHIJK";
    let r = pack_request(&http, &url, &job, [body(), frame(over, over)].concat())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 507);
    let refusal = r.text().await.unwrap();
    assert!(refusal.contains("QUOTA"), "{refusal}");
    // Twice the same chunk, filling the quota to its last byte.
    let twice = b"KLMNOPQRST";
    let r = pack_request(
        &http,
        &url,
        &job,
        [body(), frame(twice, twice), frame(twice, twice)].concat(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
}

/// The same bytes cut another way are the same file to a batch: adding them again where
/// they are is a retry, not a conflict, and other bytes of the same length are a conflict.
/// The probe says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_is_its_bytes_however_cut() {
    let _ = vk_tls::install_default();
    let dir = tmp("recut");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    let one = upload(&http, &url, &job, &[b"build ".as_slice(), b"two"]).await;
    let other = upload(&http, &url, &job, &[b"build two".as_slice()]).await;
    let changed = upload(&http, &url, &job, &[b"build tw0".as_slice()]).await;
    assert_ne!(one, other);
    let r = http
        .post(format!("{url}/artifacts/chunks"))
        .bearer_auth(&job)
        .json(&serde_json::json!({ "chunks": [] }))
        .send()
        .await
        .unwrap();
    let answer: serde_json::Value = r.json().await.unwrap();
    assert_eq!(
        answer,
        serde_json::json!({
            "present": [],
            "any_cut": true,
            "pack": vk_registry::artifacts::MAX_PACK,
            "pack_frames": vk_registry::artifacts::MAX_PACK_FRAMES,
        })
    );
    let add = |file: &str| serde_json::json!([{ "op": "add", "path": "out.iso", "source": format!("file:{file}") }]);
    let (status, done) = post_batch(&http, &url, &job, "space/", add(&one), None).await;
    assert_eq!(
        (status, &done["ops"]),
        (200, &serde_json::json!(["applied"])),
        "{done}"
    );
    let (status, done) = post_batch(&http, &url, &job, "space/", add(&other), None).await;
    assert_eq!(
        (status, &done["ops"]),
        (200, &serde_json::json!(["unchanged"])),
        "{done}"
    );
    let (status, done) = post_batch(&http, &url, &job, "space/", add(&changed), None).await;
    assert_eq!(status, 409, "{done}");
}

/// What the image store's routes answer for names and digests the artifact store holds.
async fn ordinary_routes_see_nothing(
    url: &str,
    http: &reqwest::Client,
    auth: &dyn Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    names: &[&str],
    digests: &[String],
) {
    for name in names {
        for reference in std::iter::once("current".to_string()).chain(digests.iter().cloned()) {
            let r = auth(http.get(format!("{url}/v2/{name}/manifests/{reference}")))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 404, "{name}:{reference}");
        }
        for d in digests {
            let r = auth(http.get(format!("{url}/v2/{name}/blobs/{d}")))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 404, "{name}@{d}");
        }
        let r = auth(http.post(format!("{url}{}", vk_registry::EXISTS_PATH)))
            .query(&[("name", name)])
            .json(&serde_json::json!({ "tags": ["current"] }))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = r.json().await.unwrap();
        assert_eq!(body["present"], serde_json::json!([false]), "{name}");
        let r = auth(http.get(format!("{url}/files/{name}/current")))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404, "/files/{name}");
        // A cross-repository mount from it mounts nothing.
        for d in digests {
            let r = auth(http.post(format!(
                "{url}/v2/space/mounted/blobs/uploads/?mount={d}&from={name}"
            )))
            .send()
            .await
            .unwrap();
            assert_ne!(r.status(), 201, "mount {d} from {name}");
            let r = auth(http.get(format!("{url}/v2/space/mounted/blobs/{d}")))
                .send()
                .await
                .unwrap();
            assert!(matches!(r.status().as_u16(), 403 | 404), "mounted {d}");
        }
    }
    for d in digests {
        let hex = d.strip_prefix("sha256:").unwrap();
        let r = auth(http.get(format!("{url}/files/sha256/{hex}")))
            .send()
            .await
            .unwrap();
        // 403 to a token, whose grants cannot cover the digest repository.
        assert!(
            matches!(r.status().as_u16(), 403 | 404),
            "/files/sha256/{hex}"
        );
    }
}

/// Seed a space and a staged chunk. Return both names and the chunk, file, record and tree digests.
fn seed(a: &Artifacts) -> (Vec<&'static str>, Vec<String>) {
    let staging = vk_registry::artifacts::files::Staging {
        gitlab: GITLAB.into(),
        project_id: 7,
        pipeline: 100,
    };
    let chunk = b"secret bytes of a build".to_vec();
    let chunk_digest = format!("sha256:{}", sha256(&chunk));
    a.put_chunk(&staging, &chunk_digest, &chunk)
        .unwrap()
        .unwrap();
    let file = a
        .complete_file(&staging, std::slice::from_ref(&chunk_digest), &[])
        .unwrap()
        .unwrap();
    let (record, tree) = publish(a, &space_dir(100), "secret", &file.digest);
    let names = vec![
        "space/0123456789abcdef0123456789abcdef/7/100",
        "staging/0123456789abcdef0123456789abcdef/7/100",
    ];
    (names, vec![chunk_digest, file.digest, record, tree])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_ordinary_route_reaches_the_artifact_store() {
    let _ = vk_tls::install_default();
    let dir = tmp("apart");
    let (state, signer, artifacts) = open_state(&dir);
    let (names, digests) = seed(&artifacts);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    ordinary_routes_see_nothing(&url, &http, &|r| r, &names, &digests).await;
    ordinary_routes_see_nothing(&url, &http, &|r| r.bearer_auth(&job), &names, &digests).await;
    // A lock of the same name is the lock service's own, held by nobody.
    let _txn = artifacts.begin(&space_dir(100)).unwrap();
    let r = http
        .post(format!("{url}/lock/status"))
        .query(&[("name", names[0])])
        .bearer_auth(&job)
        .send()
        .await
        .unwrap();
    let held: serde_json::Value = r.json().await.unwrap();
    assert!(!held.to_string().contains("job:"), "{held}");
    drop(_txn);
    // Nor through a registry relaying everything to this one.
    let mirror_dir = tmp("mirror");
    let mirror = Arc::new(ServerState {
        store: Arc::new(Store::new(mirror_dir.join("store")).unwrap()),
        upstreams: vec![Upstream {
            prefix: String::new(),
            base: url.clone(),
            username: None,
            password: None,
            client: reqwest::Client::new(),
        }],
        locks: LockManager::new(),
        auth: Authenticator::Shared(vk_registry::auth::Auth::None),
        tls: None,
        s3: false,
        tokens: Default::default(),
        handover: Default::default(),
    });
    let mirror_url = spawn(mirror);
    ordinary_routes_see_nothing(&mirror_url, &http, &|r| r, &names, &digests).await;
    let r = http
        .get(format!("{mirror_url}/artifacts/dir/space/secret"))
        .bearer_auth(&job)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404, "a relay has no artifact store to serve");
    // A push under the same name lands in the image store and changes nothing here.
    let before = artifacts.current(&space_dir(100)).unwrap();
    let r = http
        .put(format!("{url}/v2/{}/manifests/current", names[0]))
        .header("content-type", "application/vnd.oci.image.index.v1+json")
        .body(r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(artifacts.current(&space_dir(100)).unwrap(), before);
    let r = http
        .get(format!("{url}/artifacts/dir/space/secret"))
        .bearer_auth(&job)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.bytes().await.unwrap().as_ref(),
        b"secret bytes of a build"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accounts_session_or_key_reaches_no_artifact() {
    let _ = vk_tls::install_default();
    let dir = tmp("accounts");
    let secret = dir.join("oidc-secret");
    std::fs::write(&secret, "s3cr3t\n").unwrap();
    let mut cfg = ServerConfig::local("127.0.0.1:5000".parse().unwrap(), dir.join("store"));
    cfg.mode = AuthMode::Accounts;
    cfg.oidc = Some(OidcSpec {
        issuer: "https://login.example".to_string(),
        client_id: "vk-registry".to_string(),
        client_secret_file: secret,
        public_url: "https://registry.example".to_string(),
    });
    cfg.artifacts = Some(ArtifactsSpec {
        root: dir.join("artifacts"),
        cap: 1 << 30,
        publish: vec![PublishRoot {
            name: "release".into(),
            ..Default::default()
        }],
        maintenance_keys: Some(maintenance_keys(&dir)),
        ..Default::default()
    });
    let state = Arc::new(cfg.into_state().unwrap());
    let artifacts = Arc::clone(state.store.artifacts().unwrap());
    let (names, digests) = seed(&artifacts);
    let iso = Directory::Publish {
        root: "release".into(),
        top: "iso".into(),
    };
    publish_tree(
        &artifacts,
        &iso,
        &["main/a.iso", "main/b.iso"],
        &digests[1],
        &[],
    );
    let Authenticator::Accounts { db, .. } = &state.auth else {
        panic!("not accounts mode")
    };
    let admin = db
        .upsert_user("https://login.example", "admin", EmailUpdate::Keep, None)
        .unwrap();
    db.set_admin(&admin.id, true).unwrap();
    let session = db
        .create_session(&admin.id, Duration::from_secs(3600))
        .unwrap();
    let url = spawn(Arc::clone(&state));
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let cookie = format!("__Host-vk_session={session}");
    let auth = |r: reqwest::RequestBuilder| r.header("Cookie", cookie.clone());
    ordinary_routes_see_nothing(&url, &http, &auth, &names, &digests).await;
    // Nor an API key scoped to everything, on the ordinary routes and the S3 view.
    let (_, key) = db
        .create_api_key(
            Some(&admin.id),
            "everything",
            &[Scope {
                action: Action::Write,
                repo_pattern: "*".to_string(),
            }],
            None,
        )
        .unwrap();
    let keyed = |r: reqwest::RequestBuilder| r.bearer_auth(&key);
    ordinary_routes_see_nothing(&url, &http, &keyed, &names, &digests).await;
    s3_sees_nothing(&url, &http, &key, &names).await;
    let r = keyed(http.get(format!("{url}/artifacts/dir/space/secret")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let page = auth(http.get(format!("{url}/browse")))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), 200);
    let page = page.text().await.unwrap();
    assert!(
        !page.contains("space/") && !page.contains("staging/"),
        "{page}"
    );
    let r = auth(http.get(format!("{url}/artifacts/dir/space/secret")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    // A maintenance key is the artifact store's own credential, whatever the mode: it reads
    // publication paths, and nothing else.
    let maintained = |p: &str| {
        http.get(format!("{url}/artifacts/dir/{p}"))
            .bearer_auth(MAINTENANCE_KEY)
            .send()
    };
    assert_eq!(maintained("release:qa/").await.unwrap().status(), 404);
    assert_eq!(maintained("space/secret").await.unwrap().status(), 403);
    let listing: serde_json::Value = maintained("release:iso/main/")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names_in = |l: &serde_json::Value| -> Vec<String> {
        l["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(names_in(&listing), ["a.iso", "b.iso"]);
    let remove = |path: &str| {
        http.post(format!("{url}/artifacts/dir/release:iso/"))
            .bearer_auth(MAINTENANCE_KEY)
            .json(&serde_json::json!({ "ops": [{ "op": "remove", "path": path }] }))
            .send()
    };
    let unknown = |r: reqwest::RequestBuilder| r.bearer_auth(format!("vkm_{}", "2".repeat(64)));
    // Read-only, the registry still answers an unknown key as a bad credential, takes no
    // removal and goes on serving reads.
    state.store.set_read_only(true);
    assert_eq!(
        unknown(http.get(format!("{url}/artifacts/dir/release:iso/")))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        unknown(http.post(format!("{url}/artifacts/dir/release:iso/")))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(remove("main/a.iso").await.unwrap().status(), 503);
    assert_eq!(
        maintained("release:iso/main/a.iso").await.unwrap().status(),
        200
    );
    state.store.set_read_only(false);
    assert_eq!(remove("main/a.iso").await.unwrap().status(), 200);
    let listing: serde_json::Value = maintained("release:iso/main/")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(names_in(&listing), ["b.iso"]);
    let too_large = http
        .post(format!("{url}/artifacts/revoke"))
        .bearer_auth(MAINTENANCE_KEY)
        .body(vec![b' '; 8192])
        .send()
        .await
        .unwrap();
    assert_eq!(too_large.status(), 413);
    // A revoked file reads nowhere, and its listing says so.
    let (status, _) = revoke(
        &http,
        &url,
        MAINTENANCE_KEY,
        &sha256(b"secret bytes of a build"),
    )
    .await;
    assert_eq!(status, 200);
    let gone = maintained("release:iso/main/b.iso").await.unwrap();
    assert_eq!(gone.status(), 410);
    assert_eq!(gone.headers()["cache-control"], "no-cache");
    let listing: serde_json::Value = maintained("release:iso/main/")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listing["entries"][0]["revoked"], true);
    for name in &names {
        let r = http
            .get(format!("{url}/v2/{name}/tags/list"))
            .bearer_auth(MAINTENANCE_KEY)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "{name}");
    }
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Unix seconds as `YYYYMMDDTHHMMSSZ`.
fn amz_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// A GET of `path` (no query) through the S3 view, signed with `key` as sccache signs it.
fn s3_get(client: &reqwest::Client, base: &str, path: &str, key: &str) -> reqwest::RequestBuilder {
    let host = base.trim_start_matches("http://");
    let amz_date = amz_date(vk_peer::now_secs());
    let day = &amz_date[..8];
    let payload = "UNSIGNED-PAYLOAD";
    let canonical = format!(
        "GET\n{path}\n\nhost:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{amz_date}\n\
         \nhost;x-amz-content-sha256;x-amz-date\n{payload}"
    );
    let scope = format!("{day}/us-east-1/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&sha2::Sha256::digest(canonical.as_bytes()))
    );
    let mut k = hmac(format!("AWS4{key}").as_bytes(), day);
    for part in ["us-east-1", "s3", "aws4_request"] {
        k = hmac(&k, part);
    }
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={key}/{scope},SignedHeaders=host;x-amz-content-sha256;\
         x-amz-date,Signature={}",
        hex(&hmac(&k, &to_sign))
    );
    client
        .get(format!("{base}{path}"))
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload)
        .header("authorization", auth)
}

/// What the S3 view answers, under a signature from `key`, for the names the artifact store
/// holds: no object under any of them.
async fn s3_sees_nothing(url: &str, http: &reqwest::Client, key: &str, names: &[&str]) {
    // The S3 view's signing works: a missing object is S3's own 404.
    let r = s3_get(http, url, "/s3/elsewhere/k", key)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    for name in names {
        for leaf in ["current", "blobs", "tags/current"] {
            let path = format!("/s3/{name}/{leaf}");
            let r = s3_get(http, url, &path, key).send().await.unwrap();
            // 400: a key that names the store's layout is refused as such.
            assert!(
                matches!(r.status().as_u16(), 400 | 403 | 404),
                "{path}: {}",
                r.status()
            );
        }
    }
}

/// With every credential an authenticated shared-secret registry takes but a job's — its
/// secret, the S3 view signed with it, a node's token as a proxy lends it — nothing of the
/// artifact store is seen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_credential_but_a_job_s_reaches_the_store() {
    let _ = vk_tls::install_default();
    let dir = tmp("secret");
    let secret = "a-shared-secret";
    let (state, signer, artifacts) = state_with(
        &dir,
        vk_registry::auth::Auth::Bearer {
            token: secret.into(),
        },
        1 << 30,
    );
    let (names, digests) = seed(&artifacts);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let bearer = |t: String| move |r: reqwest::RequestBuilder| r.bearer_auth(&t);
    ordinary_routes_see_nothing(&url, &http, &bearer(secret.into()), &names, &digests).await;
    s3_sees_nothing(&url, &http, secret, &names).await;
    let node = token_for(
        &signer,
        &format!("node:{}", "1".repeat(32)),
        None,
        Vec::new(),
    );
    ordinary_routes_see_nothing(&url, &http, &bearer(node.clone()), &names, &digests).await;
    for t in [secret.to_string(), node] {
        let r = http
            .get(format!("{url}/artifacts/dir/space/secret"))
            .bearer_auth(&t)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
    }
    // The job's own token reads it.
    let job = token(&signer, Some(ci(100)), Vec::new());
    let r = http
        .get(format!("{url}/artifacts/dir/space/secret"))
        .bearer_auth(&job)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

/// A path is decoded as a URL path, `+` kept; one a link resolves to outside the job's grant
/// is refused, though the link is inside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_reads_as_written_and_within_its_grant() {
    let _ = vk_tls::install_default();
    let dir = tmp("paths");
    let (state, signer, artifacts) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    let plus = upload(&http, &url, &job, &[b"plus ".as_slice()]).await;
    let space = upload(&http, &url, &job, &[b"space".as_slice()]).await;
    let txn = artifacts.begin(&space_dir(100)).unwrap();
    let sets = txn
        .put_sets(&Provenance {
            published: Some(ci(100)),
            owner: None,
            sources: [("x".to_string(), Source::Writer)].into(),
        })
        .unwrap();
    let set = sets.of("x").unwrap().clone();
    let tree = objects::tree(vec![
        file_entry(&artifacts, "a+b.deb", &plus, &set),
        file_entry(&artifacts, "a b.deb", &space, &set),
    ])
    .unwrap();
    let tree = txn.put_tree(&tree).unwrap();
    txn.commit(
        &tree,
        Retention::Expires(vk_peer::now_secs() + 60),
        None,
        false,
        0,
    )
    .unwrap();
    let get = |path: &str| {
        http.get(format!("{url}/artifacts/dir/space/{path}"))
            .bearer_auth(&job)
            .send()
    };
    for (path, want) in [
        ("a+b.deb", &b"plus "[..]),
        ("a%2Bb.deb", b"plus "),
        ("a%20b.deb", b"space"),
    ] {
        let r = get(path).await.unwrap();
        assert_eq!(r.status(), 200, "{path}");
        assert_eq!(r.bytes().await.unwrap().as_ref(), want, "{path}");
    }
    for bad in ["a%zzb.deb", "a%2", "%ff"] {
        assert_eq!(get(bad).await.unwrap().status(), 400, "{bad}");
    }

    // `release:iso/qa/` is granted; `qa/escape` leads out of it, `qa/latest` within it.
    let top = Directory::Publish {
        root: "release".into(),
        top: "iso".into(),
    };
    publish_tree(
        &artifacts,
        &top,
        &["qa/a.iso", "secret/b.iso"],
        &plus,
        &[
            ("qa/escape", "../secret/b.iso"),
            ("qa/latest", "a.iso"),
            ("qa/up", ".."),
        ],
    );
    let granted = token(
        &signer,
        Some(ci(100)),
        vec![DirGrant {
            dir: "release:iso/qa/".into(),
            owned: None,
            via: None,
            trust: Vec::new(),
        }],
    );
    for (path, status) in [
        ("qa/a.iso", 200),
        ("qa/latest", 200),
        ("qa/", 200),
        ("qa/escape", 403),
        ("qa/up", 403),
        ("qa/up/secret/b.iso", 403),
        ("qa/../secret/b.iso", 403),
        ("secret/b.iso", 403),
        // A malformed name is 400, granted or not.
        ("qa/a%01.iso", 400),
        ("secret/b%01.iso", 400),
        ("qa//a.iso", 400),
    ] {
        let r = http
            .get(format!("{url}/artifacts/dir/release:iso/{path}"))
            .bearer_auth(&granted)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status, "{path}");
    }
    let r = http
        .get(format!("{url}/artifacts/dir/release:i%01so/qa/a.iso"))
        .bearer_auth(&granted)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

/// Concurrent uploads never take the store past its cap; a chunk it holds already is taken
/// at the cap, since it adds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_share_the_cap() {
    let _ = vk_tls::install_default();
    let dir = tmp("cap");
    let cap = 64 * 1024;
    let (state, signer, artifacts) = state_with(&dir, vk_registry::auth::Auth::None, cap);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    // Incompressible chunks of 6000 bytes, each reserving three blocks: sixteen at once do
    // not fit 64 KiB.
    let noise = |seed: u64| -> Vec<u8> {
        let mut x = seed;
        (0..6000)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 56) as u8
            })
            .collect()
    };
    let chunks: Vec<Vec<u8>> = (1..=16).map(noise).collect();
    let puts = chunks.iter().map(|c| {
        let d = format!("sha256:{}", sha256(c));
        http.put(format!("{url}/artifacts/chunks/{d}"))
            .bearer_auth(&job)
            .body(c.clone())
            .send()
    });
    let statuses: Vec<u16> = futures::future::join_all(puts)
        .await
        .into_iter()
        .map(|r| r.unwrap().status().as_u16())
        .collect();
    assert!(
        statuses.iter().all(|s| matches!(s, 201 | 507)),
        "{statuses:?}"
    );
    assert!(
        statuses.contains(&201) && statuses.contains(&507),
        "{statuses:?}"
    );
    let on_disk: u64 = ["blobs/sha256", "blobs/zstd"]
        .iter()
        .flat_map(|sub| std::fs::read_dir(artifacts.root().join(sub)).unwrap())
        .flat_map(|shard| std::fs::read_dir(shard.unwrap().path()).unwrap())
        .map(|e| {
            use std::os::unix::fs::MetadataExt;
            e.unwrap().metadata().unwrap().blocks() * 512
        })
        .sum();
    assert!(on_disk <= cap, "{on_disk}");
    assert_eq!(artifacts.used(), on_disk);
    // Full: a new chunk is refused, one stored already taken, for another pipeline too.
    let full = token(&signer, Some(ci(101)), Vec::new());
    let stored = chunks
        .iter()
        .zip(&statuses)
        .find(|(_, s)| **s == 201)
        .unwrap()
        .0;
    let refused = noise(99);
    let mut pending = Vec::new();
    while artifacts.used() + 3 * 4096 <= cap {
        pending.push(noise(1000 + pending.len() as u64));
        let c = pending.last().unwrap();
        let r = http
            .put(format!("{url}/artifacts/chunks/sha256:{}", sha256(c)))
            .bearer_auth(&job)
            .body(c.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201);
    }
    for (c, status) in [(&refused, 507), (stored, 201)] {
        let r = http
            .put(format!("{url}/artifacts/chunks/sha256:{}", sha256(c)))
            .bearer_auth(&full)
            .body(c.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status);
    }
}

fn age(path: &std::path::Path, by: Duration) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - by)
        .unwrap();
}

/// A probe that finds a chunk staged restarts its grace: gc leaves it, and takes one idle as
/// long that no probe asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_probe_restarts_a_chunk_s_grace() {
    let _ = vk_tls::install_default();
    let dir = tmp("grace");
    let (state, signer, artifacts) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    let (asked, idle): (&[u8], &[u8]) = (b"a chunk probed for", b"a chunk left alone");
    let digests: Vec<String> = [asked, idle]
        .iter()
        .map(|c| format!("sha256:{}", sha256(c)))
        .collect();
    for (c, d) in [asked, idle].iter().zip(&digests) {
        http.put(format!("{url}/artifacts/chunks/{d}"))
            .bearer_auth(&job)
            .body(c.to_vec())
            .send()
            .await
            .unwrap();
    }
    for d in &digests {
        let hex = d.strip_prefix("sha256:").unwrap();
        age(
            &{
                let zstd = artifacts.store().blob_codec(hex).unwrap().unwrap();
                let pool = artifacts
                    .root()
                    .join(if zstd { "blobs/zstd" } else { "blobs/sha256" });
                assert!(artifacts.store().is_sharded());
                vk_registry::layout::shard_path(&pool, hex)
            },
            Duration::from_secs(3 * 86_400),
        );
    }
    let r = http
        .post(format!("{url}/artifacts/chunks"))
        .bearer_auth(&job)
        .json(&serde_json::json!({ "chunks": [digests[0]] }))
        .send()
        .await
        .unwrap();
    let present: serde_json::Value = r.json().await.unwrap();
    assert_eq!(present["present"], serde_json::json!([true]));
    let day = Duration::from_secs(86_400);
    artifacts.gc(day, day, false).unwrap();
    let hex = |d: &String| d.strip_prefix("sha256:").unwrap().to_string();
    let held = |d: &String| artifacts.store().blob_codec(&hex(d)).unwrap().is_some();
    assert!(held(&digests[0]));
    assert!(!held(&digests[1]));
}

/// While the registry hands over, uploads are refused as retryable and reads go on; taken
/// back, uploads go on too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_wait_out_a_hand_over() {
    let _ = vk_tls::install_default();
    let dir = tmp("handover");
    let (state, signer, artifacts) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), Vec::new());
    let file = upload(&http, &url, &job, &[b"before the hand-over".as_slice()]).await;
    publish(&artifacts, &space_dir(100), "f", &file);
    assert!(artifacts.stop_writes(Duration::from_secs(5)));
    let chunk = b"during the hand-over";
    let d = format!("sha256:{}", sha256(chunk));
    let put = || {
        http.put(format!("{url}/artifacts/chunks/{d}"))
            .bearer_auth(&job)
            .body(chunk.to_vec())
            .send()
    };
    let r = put().await.unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "1");
    assert_eq!(r.headers()["connection"], "close");
    let r = http
        .post(format!("{url}/artifacts/file"))
        .bearer_auth(&job)
        .json(&serde_json::json!({ "chunks": [format!("sha256:{}", sha256(b"before the hand-over"))] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 503);
    let r = http
        .post(format!("{url}/artifacts/dir/space/"))
        .bearer_auth(&job)
        .json(&serde_json::json!({ "ops": [{ "op": "remove", "path": "f" }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(r.headers()["retry-after"], "1");
    let r = http
        .get(format!("{url}/artifacts/dir/space/f"))
        .bearer_auth(&job)
        .send()
        .await
        .unwrap();
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"before the hand-over");
    artifacts.resume_writes();
    assert_eq!(put().await.unwrap().status(), 201);
}

fn dir_grant(dir: &str, owned: Option<u8>) -> DirGrant {
    DirGrant {
        dir: dir.into(),
        owned,
        via: None,
        trust: Vec::new(),
    }
}

/// A job's identity on a confirmed branch.
fn branch_ci(pipeline: u64, branch: &str, protected: bool) -> CiClaims {
    CiClaims {
        ref_type: Some(vk_hub_proto::job::RefType::Branch),
        git_ref: branch.into(),
        protected,
        job_id: pipeline * 10,
        ..ci(pipeline)
    }
}

/// `POST /artifacts/dir/<directory>` of `ops`, conditional on `if_match`: its status and body.
async fn post_batch(
    http: &reqwest::Client,
    url: &str,
    t: &str,
    directory: &str,
    ops: serde_json::Value,
    if_match: Option<&str>,
) -> (u16, serde_json::Value) {
    let mut r = http
        .post(format!("{url}/artifacts/dir/{directory}"))
        .bearer_auth(t)
        .json(&serde_json::json!({ "ops": ops }));
    if let Some(m) = if_match {
        r = r.header("if-match", format!("\"{m}\""));
    }
    let r = r.send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or_default())
}

async fn read(http: &reqwest::Client, url: &str, t: &str, path: &str) -> (u16, Vec<u8>) {
    let r = http
        .get(format!("{url}/artifacts/dir/{path}"))
        .bearer_auth(t)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
}

/// A job publishes what it uploaded in batches, conditionally on the record a batch returned;
/// another pipeline replaces only mutable paths, an older one moves no ordered link back,
/// nobody removes a non-empty directory, and a file is one its pipeline completed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_publishes_batches() {
    let _ = vk_tls::install_default();
    let dir = tmp("batches");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![dir_grant("release:iso/main/", None)];
    let newer = token(&signer, Some(ci(200)), grants.clone());
    let older = token(&signer, Some(ci(100)), grants.clone());
    let v2 = upload(&http, &url, &newer, &[b"build ".as_slice(), b"two"]).await;
    let (status, done) = post_batch(
        &http,
        &url,
        &newer,
        "release:iso/main/",
        serde_json::json!([
            { "op": "add", "path": "v2.iso", "source": format!("file:{v2}") },
            { "op": "link", "path": "latest.iso", "target": "v2.iso" },
            { "op": "add", "path": "logs/v2.log", "source": format!("file:{v2}") },
        ]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(
        done["ops"],
        serde_json::json!(["applied", "applied", "applied"])
    );
    assert_eq!(done["stale"], false);
    let record = done["record"].as_str().unwrap().to_string();
    assert_eq!(
        read(&http, &url, &newer, "release:iso/main/latest.iso").await,
        (200, b"build two".to_vec())
    );
    // An older pipeline lists its build, but `latest.iso` stays the newer one's.
    let v1 = upload(&http, &url, &older, &[b"build one".as_slice()]).await;
    let (status, done) = post_batch(
        &http,
        &url,
        &older,
        "release:iso/main/",
        serde_json::json!([
            { "op": "add", "path": "v1.iso", "source": format!("file:{v1}") },
            { "op": "link", "path": "latest.iso", "target": "v1.iso" },
        ]),
        Some(&record),
    )
    .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["stale"], true);
    assert_eq!(done["ops"], serde_json::json!(["applied", "stale"]));
    let record = done["record"].as_str().unwrap().to_string();
    assert_eq!(
        read(&http, &url, &newer, "release:iso/main/latest.iso")
            .await
            .1,
        b"build two"
    );
    let (_, listing) = read(&http, &url, &older, "release:iso/main/").await;
    let listing: serde_json::Value = serde_json::from_slice(&listing).unwrap();
    let names: Vec<&str> = listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["latest.iso", "logs", "v1.iso", "v2.iso"]);
    // Not another pipeline's file, nor a non-empty directory.
    for (op, code) in [
        (
            serde_json::json!({ "op": "replace", "path": "v2.iso", "source": format!("file:{v1}") }),
            "DENIED",
        ),
        (
            serde_json::json!({ "op": "remove", "path": "logs" }),
            "DENIED",
        ),
        (
            serde_json::json!({ "op": "add", "path": "v2.iso", "source": format!("file:{v1}") }),
            "CONFLICT",
        ),
    ] {
        let (status, body) = post_batch(
            &http,
            &url,
            &older,
            "release:iso/main/",
            serde_json::json!([op]),
            None,
        )
        .await;
        assert_eq!(body["errors"][0]["code"], code, "{op}");
        assert_eq!(body["errors"][0]["op"], 0);
        assert_eq!(status, if code == "DENIED" { 403 } else { 409 });
    }
    // A mismatched record returns 412 and the current digest.
    let (status, body) = post_batch(
        &http,
        &url,
        &newer,
        "release:iso/main/",
        serde_json::json!([{ "op": "remove", "path": "logs/v2.log" }]),
        Some(&format!("sha256:{}", "0".repeat(64))),
    )
    .await;
    assert_eq!(status, 412);
    assert_eq!(body["record"], record);
    // Its own pipeline empties the directory, then removes it.
    let (status, body) = post_batch(
        &http,
        &url,
        &newer,
        "release:iso/main/",
        serde_json::json!([
            { "op": "remove", "path": "logs/v2.log" },
            { "op": "remove", "path": "logs" },
        ]),
        Some(&record),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // Jobs cannot publish another pipeline's completed file or write outside their grants.
    let (status, body) = post_batch(
        &http,
        &url,
        &token(&signer, Some(ci(300)), grants.clone()),
        "release:iso/main/",
        serde_json::json!([{ "op": "add", "path": "v3.iso", "source": format!("file:{v2}") }]),
        None,
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(body["incomplete"], serde_json::json!([v2]), "{body}");
    let (status, _) = post_batch(
        &http,
        &url,
        &newer,
        "release:iso/other/",
        serde_json::json!([{ "op": "add", "path": "x", "source": format!("file:{v2}") }]),
        None,
    )
    .await;
    assert_eq!(status, 403);
    // A job's own space takes batches too.
    let (status, body) = post_batch(
        &http,
        &url,
        &newer,
        "space/out/",
        serde_json::json!([{ "op": "add", "path": "v2.iso", "source": format!("file:{v2}") }]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        read(&http, &url, &newer, "space/out/v2.iso").await,
        (200, b"build two".to_vec())
    );
    // A token without the job's identity publishes nothing.
    let bare = token(&signer, None, Vec::new());
    let (status, _) = post_batch(
        &http,
        &url,
        &bare,
        "release:iso/main/",
        serde_json::json!([{ "op": "remove", "path": "v1.iso" }]),
        None,
    )
    .await;
    assert_eq!(status, 403);
}

/// Maintenance keys can list publication paths and remove non-empty directories, ordered
/// paths, other pipelines' files and create-once entries. They cannot upload content,
/// access spaces or authorize requests outside the artifact routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_maintenance_key_removes_what_no_job_may() {
    let _ = vk_tls::install_default();
    let dir = tmp("maintenance");
    let (state, signer, _) = state_with(
        &dir,
        vk_registry::auth::Auth::Bearer {
            token: "s3cr3t".into(),
        },
        1 << 30,
    );
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(
        &signer,
        Some(ci(100)),
        vec![
            dir_grant("release:iso/main/", None),
            dir_grant("release:delivery/", None),
        ],
    );
    let v1 = upload(&http, &url, &job, &[b"build one".as_slice()]).await;
    for (directory, ops) in [
        (
            "release:iso/main/",
            serde_json::json!([
                { "op": "add", "path": "v1.iso", "source": format!("file:{v1}") },
                { "op": "link", "path": "latest.iso", "target": "v1.iso" },
                { "op": "add", "path": "logs/v1.log", "source": format!("file:{v1}") },
            ]),
        ),
        (
            "release:delivery/",
            serde_json::json!([
                { "op": "add", "path": "1.0/v1.iso", "source": format!("file:{v1}") },
            ]),
        ),
    ] {
        let (status, body) = post_batch(&http, &url, &job, directory, ops, None).await;
        assert_eq!(status, 200, "{body}");
    }
    // Listed whole, with no grant.
    let (status, listing) = read(&http, &url, MAINTENANCE_KEY, "release:iso/main/").await;
    assert_eq!(status, 200);
    let listing: serde_json::Value = serde_json::from_slice(&listing).unwrap();
    assert_eq!(listing["entries"].as_array().unwrap().len(), 3);
    assert_eq!(
        read(&http, &url, MAINTENANCE_KEY, "release:iso/main/latest.iso").await,
        (200, b"build one".to_vec())
    );
    for (directory, path) in [
        ("release:iso/main/", "logs"),
        ("release:iso/main/", "latest.iso"),
        ("release:iso/main/", "v1.iso"),
        ("release:delivery/", "1.0"),
    ] {
        let (status, body) = post_batch(
            &http,
            &url,
            MAINTENANCE_KEY,
            directory,
            serde_json::json!([{ "op": "remove", "path": path }]),
            None,
        )
        .await;
        assert_eq!(status, 200, "{path}: {body}");
        assert_eq!(body["ops"], serde_json::json!(["applied"]), "{path}");
    }
    let (_, listing) = read(&http, &url, MAINTENANCE_KEY, "release:delivery/").await;
    let listing: serde_json::Value = serde_json::from_slice(&listing).unwrap();
    assert_eq!(listing["entries"], serde_json::json!([]));
    // It only removes.
    let (status, _) = post_batch(
        &http,
        &url,
        MAINTENANCE_KEY,
        "release:delivery/",
        serde_json::json!([{ "op": "link", "path": "latest", "target": "1.0" }]),
        None,
    )
    .await;
    assert_eq!(status, 400);
    // Not in a space, nor through the chunk and file routes.
    let (status, _) = post_batch(
        &http,
        &url,
        MAINTENANCE_KEY,
        "space/",
        serde_json::json!([{ "op": "remove", "path": "x" }]),
        None,
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(read(&http, &url, MAINTENANCE_KEY, "space/").await.0, 403);
    let r = http
        .post(format!("{url}/artifacts/chunks"))
        .bearer_auth(MAINTENANCE_KEY)
        .json(&serde_json::json!({ "chunks": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    // An unknown key is refused as any bad credential, and the mode's own secret reaches no
    // artifact.
    let unknown = format!("vkm_{}", "2".repeat(64));
    assert_eq!(
        read(&http, &url, &unknown, "release:delivery/").await.0,
        401
    );
    assert_eq!(
        read(&http, &url, "s3cr3t", "release:delivery/").await.0,
        403
    );
}

/// `POST /artifacts/file` of `chunks`, each staged first: its status and body.
async fn complete(
    http: &reqwest::Client,
    url: &str,
    t: &str,
    chunks: &[&[u8]],
) -> (u16, serde_json::Value) {
    let digests: Vec<String> = chunks
        .iter()
        .map(|c| format!("sha256:{}", sha256(c)))
        .collect();
    for (c, d) in chunks.iter().zip(&digests) {
        let r = http
            .put(format!("{url}/artifacts/chunks/{d}"))
            .bearer_auth(t)
            .body(c.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201);
    }
    let r = http
        .post(format!("{url}/artifacts/file"))
        .bearer_auth(t)
        .json(&serde_json::json!({ "chunks": digests }))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or_default())
}

async fn revoke(http: &reqwest::Client, url: &str, t: &str, sha: &str) -> (u16, serde_json::Value) {
    let r = http
        .post(format!("{url}/artifacts/revoke"))
        .bearer_auth(t)
        .json(&serde_json::json!({ "sha256": sha }))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or_default())
}

/// A maintenance key revokes a file by its sha256: no path, link or space serves it any
/// more, its listing says so, and a registry opening the store again still refuses it. Its
/// chunks only it held complete no new file, one it shares with a readable file does, and
/// neither it nor a file of its own chunks publishes again. A job cannot revoke.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_file_reads_nowhere() {
    let _ = vk_tls::install_default();
    let dir = tmp("revoke");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![dir_grant("release:iso/main/", None)];
    let job = token(&signer, Some(ci(100)), grants.clone());
    let secret: [&[u8]; 2] = [b"a leaked key", b"shared tail"];
    let s = upload(&http, &url, &job, &secret).await;
    let other = upload(&http, &url, &job, &[b"another build", b"shared tail"]).await;
    let ops = serde_json::json!([
        { "op": "add", "path": "s.iso", "source": format!("file:{s}") },
        { "op": "add", "path": "copy/s.iso", "source": format!("file:{s}") },
        { "op": "add", "path": "other.iso", "source": format!("file:{other}") },
        { "op": "link", "path": "latest.iso", "target": "s.iso" },
    ]);
    let (status, body) = post_batch(&http, &url, &job, "release:iso/main/", ops, None).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = post_batch(
        &http,
        &url,
        &job,
        "space/",
        serde_json::json!([{ "op": "add", "path": "s.iso", "source": format!("file:{s}") }]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let paths = [
        "release:iso/main/s.iso",
        "release:iso/main/copy/s.iso",
        "release:iso/main/latest.iso",
        "space/s.iso",
    ];
    for p in paths {
        assert_eq!(read(&http, &url, &job, p).await.0, 200, "{p}");
    }
    let sha = sha256(&secret.concat());
    assert_eq!(revoke(&http, &url, &job, &sha).await.0, 403);
    let (status, body) = revoke(&http, &url, MAINTENANCE_KEY, &sha).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["generation"], 1);
    assert_eq!(body["blocked"], 1, "the chunk only it held");
    let refused = |url: String, job: String| {
        let http = http.clone();
        async move {
            for p in paths {
                let (status, _) = read(&http, &url, &job, p).await;
                assert_eq!(status, 410, "{p}");
                let r = http
                    .head(format!("{url}/artifacts/dir/{p}"))
                    .bearer_auth(&job)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), 410, "{p}");
            }
            assert_eq!(
                read(&http, &url, &job, "release:iso/main/other.iso").await,
                (200, b"another buildshared tail".to_vec())
            );
        }
    };
    refused(url.clone(), job.clone()).await;
    let (_, listing) = read(&http, &url, &job, "release:iso/main/").await;
    let listing: serde_json::Value = serde_json::from_slice(&listing).unwrap();
    let revoked: Vec<(&str, bool)> = listing["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["name"].as_str().unwrap(),
                e["revoked"].as_bool().unwrap_or(false),
            )
        })
        .collect();
    assert_eq!(
        revoked,
        [
            ("copy", false),
            ("latest.iso", false),
            ("other.iso", false),
            ("s.iso", true)
        ]
    );
    // Its own chunk completes nothing, nor the file again; the shared one still does.
    let later = token(&signer, Some(ci(200)), grants.clone());
    let (status, body) = complete(&http, &url, &later, &[b"a leaked key", b"x"]).await;
    assert_eq!(status, 409);
    assert_eq!(body["errors"][0]["code"], "REVOKED", "{body}");
    assert_eq!(complete(&http, &url, &later, &secret).await.0, 409);
    assert_eq!(
        complete(&http, &url, &later, &[b"shared tail", b"x"])
            .await
            .0,
        201
    );
    let (status, body) = post_batch(
        &http,
        &url,
        &job,
        "release:iso/main/",
        serde_json::json!([{ "op": "add", "path": "again.iso", "source": format!("file:{s}") }]),
        None,
    )
    .await;
    assert_eq!(status, 409, "{body}");
    // Again is no change; a malformed sha256 is refused.
    let (status, body) = revoke(&http, &url, MAINTENANCE_KEY, &format!("sha256:{sha}")).await;
    assert_eq!(
        (status, body["generation"].clone(), body["new"].clone()),
        (200, 1.into(), false.into())
    );
    assert_eq!(revoke(&http, &url, MAINTENANCE_KEY, "abc").await.0, 400);
    // A registry opening the store afresh refuses it all the same.
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let job = token(&signer, Some(ci(100)), grants);
    refused(url, job).await;
}

/// An upload past its pipeline's or project's quota, and a batch past its top directory's
/// quota or a subquota, what the history holds included, are 507 `QUOTA`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quotas_refuse_what_would_pass_them() {
    use vk_registry::artifacts::quota::{PipelineQuotas, Quota};
    let _ = vk_tls::install_default();
    let dir = tmp("quota");
    let bytes = |n| Quota {
        bytes: Some(n),
        entries: None,
    };
    let quotas = PipelineQuotas {
        pipeline: bytes(70),
        project: bytes(90),
    };
    let (state, signer, _) = state_quota(&dir, vk_registry::auth::Auth::None, 1 << 30, quotas);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(ci(100)), vec![dir_grant("release:qa/", None)]);
    let add = |path: &str, file: &str| serde_json::json!([{ "op": "add", "path": path, "source": format!("file:{file}") }]);
    let quota_refused = |(status, body): (u16, serde_json::Value)| {
        assert_eq!(status, 507, "{body}");
        assert_eq!(body["errors"][0]["code"], "QUOTA", "{body}");
        body["errors"][0]["message"].as_str().unwrap().to_string()
    };
    let batch = |ops| post_batch(&http, &url, &job, "release:qa/", ops, None);
    let a = upload(&http, &url, &job, &[b"0123456789"]).await;
    let b = upload(&http, &url, &job, &[b"abcdefghij"]).await;
    let c = upload(&http, &url, &job, &[b"ABCDEFGHIJ"]).await;
    assert_eq!(batch(add("scratch/a", &a)).await.0, 200);
    let why = quota_refused(batch(add("scratch/b", &b)).await);
    assert!(
        why.contains("quota exceeded for release:qa/scratch:"),
        "{why}"
    );
    assert_eq!(batch(add("other/b", &b)).await.0, 200);
    // What a removal takes out stays in the history for its window, and counts.
    let removal = serde_json::json!([{ "op": "remove", "path": "scratch/a" }]);
    assert_eq!(batch(removal).await.0, 200);
    let why = quota_refused(batch(add("scratch/c", &c)).await);
    assert!(
        why.contains("release:qa/scratch: 20 bytes, limit 10"),
        "{why}"
    );
    assert_eq!(batch(add("other/c", &c)).await.0, 200);
    let d = upload(&http, &url, &job, &[b"d"]).await;
    let why = quota_refused(batch(add("other/d", &d)).await);
    assert!(why.contains("release:qa: 31 bytes, limit 30"), "{why}");
    // 31 bytes staged and as many completed: a 10-byte chunk passes the pipeline's 70.
    let put = |t: String, chunk: &'static [u8]| {
        let (http, url) = (http.clone(), url.clone());
        async move {
            let r = http
                .put(format!("{url}/artifacts/chunks/sha256:{}", sha256(chunk)))
                .bearer_auth(t)
                .body(chunk)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (status, r.json().await.unwrap_or_default())
        }
    };
    let why = quota_refused(put(job.clone(), b"klmnopqrst").await);
    assert!(why.contains("the pipeline: 72 bytes, limit 70"), "{why}");
    // Another pipeline of the project has the rest of the project's 90.
    let other = token(&signer, Some(ci(200)), Vec::new());
    assert_eq!(
        put(other.clone(), b"0123456789012345678901234").await.0,
        201
    );
    let why = quota_refused(put(other, b"uvwxy").await);
    assert!(why.contains("the project: 92 bytes, limit 90"), "{why}");
}

/// Jobs of many pipelines publishing into one directory at once lose no update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_batches_never_lose_an_update() {
    let _ = vk_tls::install_default();
    let dir = tmp("concurrent");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![dir_grant("release:repo/pool/", None)];
    let mut jobs = Vec::new();
    for p in 1..=12u64 {
        let (http, url) = (http.clone(), url.clone());
        let t = token(&signer, Some(ci(p)), grants.clone());
        jobs.push(tokio::spawn(async move {
            let f = upload(&http, &url, &t, &[format!("package {p}").as_bytes()]).await;
            for n in 0..3 {
                let (status, body) = post_batch(
                    &http,
                    &url,
                    &t,
                    "release:repo/pool/",
                    serde_json::json!([
                        { "op": "add", "path": format!("p{p}/{n}.deb"), "source": format!("file:{f}") },
                    ]),
                    None,
                )
                .await;
                assert_eq!(status, 200, "{body}");
            }
        }));
    }
    for j in jobs {
        j.await.unwrap();
    }
    let reader = token(&signer, Some(ci(1)), grants);
    for p in 1..=12 {
        let (status, listing) =
            read(&http, &url, &reader, &format!("release:repo/pool/p{p}/")).await;
        assert_eq!(status, 200);
        let listing: serde_json::Value = serde_json::from_slice(&listing).unwrap();
        assert_eq!(listing["entries"].as_array().unwrap().len(), 3, "p{p}");
    }
}

/// Two refs own sibling directories of one record through their placeholder grants; links
/// lead across its directories but never above it or outside the grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refs_own_their_directories_and_links_stay_contained() {
    let _ = vk_tls::install_default();
    let dir = tmp("refs");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = |p: u64, branch: &str, ref_: &str| {
        token(
            &signer,
            Some(branch_ci(p, branch, false)),
            vec![
                dir_grant(&format!("release:repo/snapshots/{ref_}/"), Some(3)),
                dir_grant(&format!("release:repo/dists/{ref_}"), Some(3)),
            ],
        )
    };
    let (a, b) = (
        job(1, "feature/a", "feature_a"),
        job(2, "feature/b", "feature_b"),
    );
    for (t, ref_) in [(&a, "feature_a"), (&b, "feature_b")] {
        let f = upload(&http, &url, t, &[format!("Release of {ref_}").as_bytes()]).await;
        let (status, body) = post_batch(
            &http,
            &url,
            t,
            "release:repo/",
            serde_json::json!([
                { "op": "add", "path": format!("snapshots/{ref_}/1/Release"), "source": format!("file:{f}") },
                { "op": "link", "path": format!("dists/{ref_}"), "target": format!("../snapshots/{ref_}/1") },
            ]),
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
    }
    // The link leads across directories of the record.
    let reader = token(&signer, Some(ci(3)), vec![dir_grant("release:repo/", None)]);
    assert_eq!(
        read(&http, &url, &reader, "release:repo/dists/feature_a/Release").await,
        (200, b"Release of feature_a".to_vec())
    );
    // Neither writes in the other's directory, whichever of its grants it uses.
    let f = upload(&http, &url, &b, &[b"intruder".as_slice()]).await;
    let intruder = token(
        &signer,
        Some(branch_ci(2, "feature/b", false)),
        vec![dir_grant("release:repo/snapshots/", None)],
    );
    for t in [&intruder, &b] {
        let (status, body) = post_batch(
            &http,
            &url,
            t,
            "release:repo/snapshots/",
            serde_json::json!([{ "op": "add", "path": "feature_a/2/Release", "source": format!("file:{f}") }]),
            None,
        )
        .await;
        assert_eq!(status, 403, "{body}");
    }
    // A link leading above the record, or into a sibling outside the grants, is refused.
    for target in ["../../..", "../snapshots/feature_b/1"] {
        let (status, body) = post_batch(
            &http,
            &url,
            &a,
            "release:repo/",
            serde_json::json!([{ "op": "link", "path": "dists/feature_a", "target": target }]),
            None,
        )
        .await;
        assert_eq!(status, 403, "{target}: {body}");
    }
}

/// A batch can require the record returned by a read. A competing update invalidates it.
/// The registry rejects multiple digests and oversized bodies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_can_be_conditional_on_what_was_read() {
    let _ = vk_tls::install_default();
    let dir = tmp("read-modify-write");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![dir_grant("release:repo/pool/", None)];
    let t = token(&signer, Some(ci(100)), grants.clone());
    let f = upload(&http, &url, &t, &[b"Packages".as_slice()]).await;
    let add = |path: &str| serde_json::json!([{ "op": "add", "path": path, "source": format!("file:{f}") }]);
    let (status, body) = post_batch(&http, &url, &t, "release:repo/pool/", add("a"), None).await;
    assert_eq!(status, 200, "{body}");
    // Read: the listing and a file both name the record.
    let r = http
        .get(format!("{url}/artifacts/dir/release:repo/pool/"))
        .bearer_auth(&t)
        .send()
        .await
        .unwrap();
    let record = r.headers()["x-vk-record"].to_str().unwrap().to_string();
    let listing: serde_json::Value = r.json().await.unwrap();
    assert_eq!(listing["record"], record);
    assert_eq!(body["record"], record);
    let r = http
        .head(format!("{url}/artifacts/dir/release:repo/pool/a"))
        .bearer_auth(&t)
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["x-vk-record"], record.as_str());
    // Modify on what was read; a competing batch on the same reading then fails.
    let (status, body) = post_batch(
        &http,
        &url,
        &t,
        "release:repo/pool/",
        add("b"),
        Some(&record),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = post_batch(
        &http,
        &url,
        &t,
        "release:repo/pool/",
        add("c"),
        Some(&record),
    )
    .await;
    assert_eq!(status, 412, "{body}");
    assert_ne!(body["record"], record);
    for bad in [format!("\"{record}"), format!("\"{record}\", \"{record}\"")] {
        let r = http
            .post(format!("{url}/artifacts/dir/release:repo/pool/"))
            .bearer_auth(&t)
            .header("if-match", bad.as_str())
            .json(&serde_json::json!({ "ops": add("d") }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{bad}");
    }
    let r = http
        .post(format!("{url}/artifacts/dir/release:repo/pool/"))
        .bearer_auth(&t)
        .body(vec![b' '; (16 << 20) + 1])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    let r = http
        .post(format!("{url}/artifacts/dir/release:repo/pool/"))
        .bearer_auth(&t)
        .body("{\"ops\": [")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

/// A grant of an entry alone reads a file or link there, never a listing below it; and a path
/// leading through a link outside the grants is refused, even when it ends inside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_stay_within_what_the_grants_cover() {
    let _ = vk_tls::install_default();
    let dir = tmp("read-cover");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let writer = token(
        &signer,
        Some(ci(100)),
        vec![dir_grant("release:repo/", None)],
    );
    let f = upload(&http, &url, &writer, &[b"Release".as_slice()]).await;
    let (status, body) = post_batch(
        &http,
        &url,
        &writer,
        "release:repo/",
        serde_json::json!([
            { "op": "add", "path": "a/sub/Release", "source": format!("file:{f}") },
            { "op": "add", "path": "a/Release", "source": format!("file:{f}") },
            { "op": "link", "path": "b/back", "target": "../a/Release" },
            { "op": "link", "path": "a/via", "target": "../b/back" },
        ]),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let exact = token(
        &signer,
        Some(ci(200)),
        vec![
            dir_grant("release:repo/a/sub", None),
            dir_grant("release:repo/a/Release", None),
        ],
    );
    assert_eq!(
        read(&http, &url, &exact, "release:repo/a/sub/").await.0,
        403
    );
    assert_eq!(
        read(&http, &url, &exact, "release:repo/a/Release").await.0,
        200
    );
    let below = token(
        &signer,
        Some(ci(200)),
        vec![dir_grant("release:repo/a/", None)],
    );
    assert_eq!(
        read(&http, &url, &below, "release:repo/a/sub/").await.0,
        200
    );
    // `a/via` ends at `a/Release`, through `b/back`, which the grant does not cover.
    assert_eq!(read(&http, &url, &below, "release:repo/a/via").await.0, 403);
    assert_eq!(
        read(&http, &url, &writer, "release:repo/a/via").await,
        (200, b"Release".to_vec())
    );
}

/// `POST /artifacts/chunks` of `chunks` with `bases`: its status and body.
async fn probe(
    http: &reqwest::Client,
    url: &str,
    t: &str,
    chunks: &[&[u8]],
    bases: &[&str],
) -> (u16, serde_json::Value) {
    let digests: Vec<String> = chunks
        .iter()
        .map(|c| format!("sha256:{}", sha256(c)))
        .collect();
    let r = http
        .post(format!("{url}/artifacts/chunks"))
        .bearer_auth(t)
        .json(&serde_json::json!({ "chunks": digests, "bases": bases }))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    let mut json: serde_json::Value = r.json().await.unwrap_or_default();
    // What the registry does, beside the answer.
    if let Some(o) = json.as_object_mut().filter(|_| status == 200) {
        assert_eq!(o.remove("any_cut"), Some(true.into()));
        assert!(o.remove("pack").is_some() && o.remove("pack_frames").is_some());
    }
    (status, json)
}

/// A probe finds staged chunks and chunks from readable bases. Completion reuses them
/// without an upload and the file publishes normally. Missing paths contribute nothing,
/// inaccessible paths are refused and revoked files contribute no chunks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_base_spares_the_upload_of_what_it_holds() {
    let _ = vk_tls::install_default();
    let dir = tmp("bases");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![dir_grant("release:iso/main/", None)];
    let first = token(&signer, Some(ci(100)), grants.clone());
    let (a, b, c, d): (&[u8], &[u8], &[u8], &[u8]) = (
        b"chunk a of 1.0",
        b"chunk b of 1.0",
        b"chunk c of 1.0",
        b"chunk c of 1.1",
    );
    let old = upload(&http, &url, &first, &[a, b, c]).await;
    let ops = serde_json::json!([{ "op": "add", "path": "product-1.0.iso", "source": format!("file:{old}") }]);
    let (status, body) = post_batch(&http, &url, &first, "release:iso/main/", ops, None).await;
    assert_eq!(status, 200, "{body}");

    let next = token(&signer, Some(ci(200)), grants.clone());
    let base = ["release:iso/main/"];
    assert_eq!(
        probe(&http, &url, &next, &[a, b, d], &[]).await,
        (200, serde_json::json!({ "present": [false, false, false] }))
    );
    assert_eq!(
        probe(&http, &url, &next, &[a, b, d], &base).await,
        (200, serde_json::json!({ "present": [true, true, false] }))
    );
    let file = ["release:iso/main/product-1.0.iso"];
    assert_eq!(
        probe(&http, &url, &next, &[a, d], &file).await.1["present"],
        serde_json::json!([true, false])
    );
    // Nothing there yet holds nothing; outside the grants is refused.
    assert_eq!(
        probe(&http, &url, &next, &[a], &["release:iso/main/feature/"]).await,
        (200, serde_json::json!({ "present": [false] }))
    );
    assert_eq!(
        probe(&http, &url, &next, &[a], &["release:delivery/"])
            .await
            .0,
        403
    );
    let many: Vec<&str> = std::iter::repeat_n("space/", 17).collect();
    assert_eq!(probe(&http, &url, &next, &[a], &many).await.0, 400);

    // Only the changed chunk is uploaded; the rest come from the base.
    let digests: Vec<String> = [a, b, d]
        .iter()
        .map(|c| format!("sha256:{}", sha256(c)))
        .collect();
    let r = http
        .put(format!("{url}/artifacts/chunks/{}", digests[2]))
        .bearer_auth(&next)
        .body(d.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let complete = |t: String, bases: &'static [&'static str]| {
        let (http, url, digests) = (http.clone(), url.clone(), digests.clone());
        async move {
            let r = http
                .post(format!("{url}/artifacts/file"))
                .bearer_auth(&t)
                .json(&serde_json::json!({ "chunks": digests, "bases": bases }))
                .send()
                .await
                .unwrap();
            (
                r.status().as_u16(),
                r.json::<serde_json::Value>().await.unwrap(),
            )
        }
    };
    let (status, body) = complete(next.clone(), &[]).await;
    assert_eq!(status, 409);
    assert_eq!(body["missing"], serde_json::json!(digests[..2]));
    let (status, body) = complete(next.clone(), &["release:iso/main/"]).await;
    assert_eq!(status, 201, "{body}");
    let new = body["digest"].as_str().unwrap().to_string();
    let ops = serde_json::json!([{ "op": "add", "path": "iso/product-1.1.iso", "source": format!("file:{new}") }]);
    let (status, body) = post_batch(&http, &url, &next, "space/", ops, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        read(&http, &url, &next, "space/iso/product-1.1.iso").await,
        (200, [a, b, d].concat())
    );
    // The pipeline's own space is a base too.
    let third = token(&signer, Some(ci(300)), grants.clone());
    assert_eq!(
        probe(&http, &url, &next, &[d], &["space/iso/"]).await.1["present"],
        serde_json::json!([true])
    );
    assert_eq!(
        probe(&http, &url, &third, &[d], &["space/iso/"]).await.1["present"],
        serde_json::json!([false]),
        "another pipeline's space is not"
    );

    // Revoked, the published file is no base any more.
    let sha = sha256(&[a, b, c].concat());
    assert_eq!(revoke(&http, &url, MAINTENANCE_KEY, &sha).await.0, 200);
    assert_eq!(
        probe(&http, &url, &third, &[a, c], &base).await.1["present"],
        serde_json::json!([false, false])
    );
}

/// `POST /artifacts/file` of `chunks` with `bases`, nothing staged first: its status and body.
async fn complete_with(
    http: &reqwest::Client,
    url: &str,
    t: &str,
    chunks: &[&[u8]],
    bases: &[&str],
) -> (u16, serde_json::Value) {
    let digests: Vec<String> = chunks
        .iter()
        .map(|c| format!("sha256:{}", sha256(c)))
        .collect();
    let r = http
        .post(format!("{url}/artifacts/file"))
        .bearer_auth(t)
        .json(&serde_json::json!({ "chunks": digests, "bases": bases }))
        .send()
        .await
        .unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or_default())
}

/// Completion resolves bases again after a probe. After replacement and gc the job
/// uploads the missing chunks. Revoking the base file also makes its chunks missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_base_changed_after_a_probe_supplies_what_it_then_holds() {
    let _ = vk_tls::install_default();
    let dir = tmp("bases-changed");
    let (state, signer, artifacts) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![dir_grant("release:iso/main/", None)];
    let first = token(&signer, Some(ci(100)), grants.clone());
    let base = ["release:iso/main/"];
    let (a, b, c, d): (&[u8], &[u8], &[u8], &[u8]) =
        (b"chunk a", b"chunk b", b"chunk c", b"chunk d");
    let publish = |file: String, op: &'static str| {
        let ops = serde_json::json!([{ "op": op, "path": "product.iso", "source": format!("file:{file}") }]);
        let (http, url, first) = (http.clone(), url.clone(), first.clone());
        async move {
            let (status, body) =
                post_batch(&http, &url, &first, "release:iso/main/", ops, None).await;
            assert_eq!(status, 200, "{body}");
        }
    };
    publish(upload(&http, &url, &first, &[a, b, c]).await, "add").await;

    let next = token(&signer, Some(ci(200)), grants.clone());
    assert_eq!(
        probe(&http, &url, &next, &[a, b, d], &base).await.1["present"],
        serde_json::json!([true, true, false])
    );
    // Replaced by a build holding none of them, and gc run, before the completion.
    publish(upload(&http, &url, &first, &[d]).await, "replace").await;
    let day = Duration::from_secs(86_400);
    artifacts.gc(day, day, false).unwrap();
    let (status, body) = complete_with(&http, &url, &next, &[a, b, d], &base).await;
    assert_eq!(status, 409, "{body}");
    let digest = |c: &[u8]| format!("sha256:{}", sha256(c));
    assert_eq!(body["missing"], serde_json::json!([digest(a), digest(b)]));
    let done = upload(&http, &url, &next, &[a, b, d]).await;
    assert!(done.starts_with("sha256:"));

    // Revoked after a probe found its chunks, the base holds none of them.
    let (x, y): (&[u8], &[u8]) = (b"chunk x", b"chunk y");
    publish(upload(&http, &url, &first, &[x, y]).await, "replace").await;
    let third = token(&signer, Some(ci(300)), grants.clone());
    assert_eq!(
        probe(&http, &url, &third, &[x], &base).await.1["present"],
        serde_json::json!([true])
    );
    let sha = sha256(&[x, y].concat());
    assert_eq!(revoke(&http, &url, MAINTENANCE_KEY, &sha).await.0, 200);
    let (status, body) = complete_with(&http, &url, &third, &[x], &base).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["missing"], serde_json::json!([digest(x)]));
}

/// `POST /artifacts/delegations` of `ask` with token `t`: its status and body.
async fn delegate(
    http: &reqwest::Client,
    url: &str,
    t: &str,
    ask: serde_json::Value,
) -> (u16, serde_json::Value) {
    let r = http
        .post(format!("{url}/artifacts/delegations"))
        .bearer_auth(t)
        .json(&ask)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or_default())
}

/// A client presenting the delegation `handle` with every request.
fn presenting(handle: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-vk-delegation", handle.parse().unwrap());
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

/// A parent pipeline delegates a path of its space and a publication directory it is granted
/// for delegations only. The children of its bridge, the first and the one a retry starts,
/// write both as the parent: into its space, and with its order, so that the late child of an
/// older build moves no head back. A pipeline at another commit, on another ref, or of another
/// project or instance gets nothing from the handle, nor anyone once it is revoked or expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn child_pipelines_write_through_their_parent_s_delegation() {
    let _ = vk_tls::install_default();
    let dir = tmp("delegations");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    // What the hub grants every job of the branch: the builds, through a delegation only.
    let grants = vec![DirGrant {
        via: Some(vk_hub_proto::token::Via::Delegation),
        ..dir_grant("release:iso/main/", None)
    }];
    let job = |ci: CiClaims| token(&signer, Some(ci), grants.clone());
    let main = |pipeline: u64| job(branch_ci(pipeline, "main", false));
    let (parent, first, retried) = (main(100), main(205), main(310));
    let ask = serde_json::json!({ "write": "qa/", "publish": ["release:iso/main/"] });

    // Within the job's grants only, and never through a delegation itself.
    let (status, body) = delegate(
        &http,
        &url,
        &parent,
        serde_json::json!({ "publish": ["release:iso/other/"] }),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = delegate(&http, &url, &parent, serde_json::json!({})).await;
    assert_eq!(status, 400, "{body}");
    let (status, body) = delegate(&http, &url, &job(ci(100)), ask.clone()).await;
    assert_eq!(
        status, 403,
        "a ref kind the token does not vouch for: {body}"
    );
    let (status, made) = delegate(&http, &url, &parent, ask.clone()).await;
    assert_eq!(status, 201, "{made}");
    let handle = made["delegation"].as_str().unwrap().to_string();
    assert!(made["expires"].as_u64().unwrap() > vk_peer::now_secs());
    let through = presenting(&handle);
    let (status, body) = delegate(&through, &url, &first, ask.clone()).await;
    assert_eq!(status, 400, "{body}");

    // The space: the first child writes the delegated path, the retried one replaces it.
    let report = upload(&through, &url, &first, &[b"1 failed".as_slice()]).await;
    let add = |path: &str, file: &str| serde_json::json!([{ "op": "add", "path": path, "source": format!("file:{file}") }]);
    let replace = |path: &str, file: &str| serde_json::json!([{ "op": "replace", "path": path, "source": format!("file:{file}") }]);
    let (status, done) = post_batch(
        &through,
        &url,
        &first,
        "delegated/",
        add("qa/report.txt", &report),
        None,
    )
    .await;
    assert_eq!(status, 200, "{done}");
    let again = upload(&through, &url, &retried, &[b"all passed".as_slice()]).await;
    let (status, done) = post_batch(
        &through,
        &url,
        &retried,
        "delegated/qa/",
        replace("report.txt", &again),
        None,
    )
    .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(
        read(&http, &url, &parent, "space/qa/report.txt").await,
        (200, b"all passed".to_vec())
    );
    assert_eq!(
        read(&through, &url, &first, "delegated/qa/report.txt").await,
        (200, b"all passed".to_vec())
    );
    // Neither child has a space of its own for it, and the path is all they reach.
    assert_eq!(read(&http, &url, &first, "space/").await.0, 404);
    assert_eq!(read(&through, &url, &first, "delegated/").await.0, 403);
    assert_eq!(read(&http, &url, &first, "delegated/qa/").await.0, 403);
    let (status, body) = post_batch(
        &through,
        &url,
        &first,
        "delegated/",
        add("iso/x", &report),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let (status, body) =
        post_batch(&through, &url, &first, "space/", add("x", &report), None).await;
    assert_eq!(status, 400, "{body}");
    // The delegation lends nothing the parent uploaded: not its chunks, to a probe or a
    // completion, nor a file it completed, by its digest.
    let secret: &[u8] = b"the parent's alone";
    let parents = upload(&http, &url, &parent, &[secret]).await;
    let (status, body) = probe(&through, &url, &first, &[secret], &[]).await;
    assert_eq!(
        (status, &body["present"]),
        (200, &serde_json::json!([false]))
    );
    let (status, body) = complete_with(&through, &url, &first, &[secret], &[]).await;
    assert_eq!(status, 409, "{body}");
    assert!(body["missing"].is_array(), "{body}");
    let (status, body) = post_batch(
        &through,
        &url,
        &first,
        "delegated/",
        add("qa/theirs", &parents),
        None,
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["incomplete"], serde_json::json!([parents]));
    // The parent's own jobs do not write through it: they hold the grant for their children.
    let (status, body) = post_batch(
        &through,
        &url,
        &parent,
        "release:iso/main/",
        add("own.iso", &parents),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        read(&through, &url, &parent, "delegated/qa/report.txt")
            .await
            .0,
        403
    );

    // Publication: only through the delegation, as the parent pipeline.
    let v1 = upload(&through, &url, &first, &[b"build 100".as_slice()]).await;
    let publish = |file: &str, name: &str| {
        serde_json::json!([
            { "op": "add", "path": name, "source": format!("file:{file}") },
            { "op": "link", "path": "latest.iso", "target": name },
        ])
    };
    let (status, body) = post_batch(
        &http,
        &url,
        &first,
        "release:iso/main/",
        publish(&v1, "v1.iso"),
        None,
    )
    .await;
    assert_eq!(status, 403, "without the delegation: {body}");
    let (status, done) = post_batch(
        &through,
        &url,
        &first,
        "release:iso/main/",
        publish(&v1, "v1.iso"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(
        read(&http, &url, &first, "release:iso/main/v1.iso").await.0,
        403
    );
    assert_eq!(
        read(&through, &url, &first, "release:iso/main/latest.iso").await,
        (200, b"build 100".to_vec())
    );
    // The retried child replaces what the first added: both are the parent pipeline.
    let fixed = upload(&through, &url, &retried, &[b"build 100, again".as_slice()]).await;
    let (status, done) = post_batch(
        &through,
        &url,
        &retried,
        "release:iso/main/",
        replace("v1.iso", &fixed),
        None,
    )
    .await;
    assert_eq!(status, 200, "{done}");
    // A newer build's child sets the head; the old build's child, run late, is stale.
    let (status, made) = delegate(&http, &url, &main(150), ask.clone()).await;
    assert_eq!(status, 201, "{made}");
    let newer = presenting(made["delegation"].as_str().unwrap());
    let v2 = upload(&newer, &url, &main(400), &[b"build 150".as_slice()]).await;
    let (status, done) = post_batch(
        &newer,
        &url,
        &main(400),
        "release:iso/main/",
        publish(&v2, "v2.iso"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["stale"], false);
    let late = upload(&through, &url, &retried, &[b"build 100, late".as_slice()]).await;
    let (status, done) = post_batch(
        &through,
        &url,
        &retried,
        "release:iso/main/",
        publish(&late, "late.iso"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["ops"], serde_json::json!(["applied", "stale"]));
    assert_eq!(
        read(&through, &url, &first, "release:iso/main/latest.iso").await,
        (200, b"build 150".to_vec())
    );
    // The newer build's child does not replace the older build's file.
    let (status, body) = post_batch(
        &newer,
        &url,
        &main(400),
        "release:iso/main/",
        replace("late.iso", &v2),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");

    // Another commit, ref, project or instance: the handle is worth nothing.
    let strangers = [
        CiClaims {
            sha: Some("cd".repeat(20)),
            ..branch_ci(500, "main", false)
        },
        branch_ci(500, "feature", false),
        CiClaims {
            ref_type: Some(vk_hub_proto::job::RefType::Tag),
            ..branch_ci(500, "main", false)
        },
        CiClaims {
            project_id: 8,
            ..branch_ci(500, "main", false)
        },
        CiClaims {
            gitlab: "f".repeat(32),
            ..branch_ci(500, "main", false)
        },
    ];
    for stranger in strangers {
        let t = job(stranger.clone());
        let got = read(&through, &url, &t, "delegated/qa/report.txt").await.0;
        assert_eq!(got, 403, "{stranger:?}");
        let (status, _) = post_batch(
            &through,
            &url,
            &t,
            "delegated/",
            add("qa/theirs", &report),
            None,
        )
        .await;
        assert_eq!(status, 403, "{stranger:?}");
        let (status, _) = post_batch(
            &through,
            &url,
            &t,
            "release:iso/main/",
            add("theirs.iso", &v1),
            None,
        )
        .await;
        assert_eq!(status, 403, "{stranger:?}");
        let r = through
            .put(format!("{url}/artifacts/chunks/sha256:{}", sha256(b"x")))
            .bearer_auth(&t)
            .body(b"x".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "{stranger:?}");
    }

    // Revoked by the parent alone; expired on its own.
    let revoke = |t: String| {
        let (http, url, handle) = (http.clone(), url.clone(), handle.clone());
        async move {
            let r = http
                .post(format!("{url}/artifacts/delegations/revoke"))
                .bearer_auth(t)
                .json(&serde_json::json!({ "delegation": handle }))
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (
                status,
                r.json::<serde_json::Value>().await.unwrap_or_default(),
            )
        }
    };
    assert_eq!(revoke(first.clone()).await.0, 403);
    assert_eq!(
        revoke(parent.clone()).await,
        (200, serde_json::json!({ "revoked": 1 }))
    );
    assert_eq!(
        revoke(parent.clone()).await,
        (200, serde_json::json!({ "revoked": 0 }))
    );
    assert_eq!(
        read(&through, &url, &first, "delegated/qa/report.txt")
            .await
            .0,
        403
    );
    let (status, _) = post_batch(
        &through,
        &url,
        &first,
        "delegated/",
        add("qa/more", &report),
        None,
    )
    .await;
    assert_eq!(status, 403);
    let (status, made) = delegate(
        &http,
        &url,
        &parent,
        serde_json::json!({ "write": "qa/", "ttl": 1 }),
    )
    .await;
    assert_eq!(status, 201, "{made}");
    let brief = presenting(made["delegation"].as_str().unwrap());
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        read(&brief, &url, &first, "delegated/qa/report.txt")
            .await
            .0,
        403
    );

    // One that writes no path of the space takes no upload, and all go at once.
    let (status, made) = delegate(
        &http,
        &url,
        &parent,
        serde_json::json!({ "publish": ["release:iso/main/"] }),
    )
    .await;
    assert_eq!(status, 201, "{made}");
    let publishing = presenting(made["delegation"].as_str().unwrap());
    let chunk: &[u8] = b"published only";
    let r = publishing
        .put(format!("{url}/artifacts/chunks/sha256:{}", sha256(chunk)))
        .bearer_auth(&first)
        .body(chunk)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(probe(&publishing, &url, &first, &[chunk], &[]).await.0, 403);
    let refused = complete_with(&publishing, &url, &first, &[chunk], &[]).await;
    assert_eq!(refused.0, 403, "{}", refused.1);
    // What it publishes, its job uploads as its own, presenting nothing.
    let own = upload(&http, &url, &first, &[chunk]).await;
    let (status, done) = post_batch(
        &publishing,
        &url,
        &first,
        "release:iso/main/",
        add("own.iso", &own),
        None,
    )
    .await;
    assert_eq!(status, 200, "{done}");
    let all = |t: String, body: serde_json::Value| {
        let (http, url) = (http.clone(), url.clone());
        async move {
            let r = http
                .post(format!("{url}/artifacts/delegations/revoke"))
                .bearer_auth(t)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (
                status,
                r.json::<serde_json::Value>().await.unwrap_or_default(),
            )
        }
    };
    let both = serde_json::json!({ "all": true, "delegation": handle });
    assert_eq!(all(parent.clone(), both).await.0, 400);
    assert_eq!(all(parent.clone(), serde_json::json!({})).await.0, 400);
    // The first child's pipeline holds none; the parent's, the publishing one.
    assert_eq!(
        all(first.clone(), serde_json::json!({ "all": true })).await,
        (200, serde_json::json!({ "revoked": 0 }))
    );
    assert_eq!(
        all(parent.clone(), serde_json::json!({ "all": true })).await,
        (200, serde_json::json!({ "revoked": 1 }))
    );
    let (status, body) = post_batch(
        &publishing,
        &url,
        &first,
        "release:iso/main/",
        add("more.iso", &own),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");
}

/// What children put in their parent's space through a delegation counts against the
/// parent's quota; what they upload for it, against their own, whatever they present.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_upload_is_charged_to_the_job_that_sends_it() {
    use vk_registry::artifacts::quota::{PipelineQuotas, Quota};
    let _ = vk_tls::install_default();
    let dir = tmp("delegated-quota");
    let quotas = PipelineQuotas {
        pipeline: Quota {
            bytes: Some(64),
            entries: None,
        },
        project: Default::default(),
    };
    let (state, signer, _) = state_quota(&dir, vk_registry::auth::Auth::None, 1 << 30, quotas);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = |pipeline: u64| {
        token(
            &signer,
            Some(branch_ci(pipeline, "main", false)),
            Vec::new(),
        )
    };
    let parent = job(100);
    let (status, made) =
        delegate(&http, &url, &parent, serde_json::json!({ "write": "qa/" })).await;
    assert_eq!(status, 201, "{made}");
    let through = presenting(made["delegation"].as_str().unwrap());
    let put = |t: String, chunk: Vec<u8>| {
        let (through, url) = (through.clone(), url.clone());
        async move {
            let r = through
                .put(format!("{url}/artifacts/chunks/sha256:{}", sha256(&chunk)))
                .bearer_auth(t)
                .body(chunk)
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            (
                status,
                r.json::<serde_json::Value>().await.unwrap_or_default(),
            )
        }
    };
    // Even with the delegation, a fourth 20-byte chunk exceeds the child's 64-byte quota.
    for n in 0..3u8 {
        assert_eq!(put(job(300), vec![n; 20]).await.0, 201);
    }
    let (status, body) = put(job(300), vec![3; 20]).await;
    assert_eq!(status, 507, "{body}");
    let why = body["errors"][0]["message"].as_str().unwrap();
    assert!(why.contains("the pipeline: 80 bytes, limit 64"), "{why}");
    // The parent's are untouched by it: ten bytes staged, and room for six files of nine in
    // its space, each uploaded by another child.
    assert_eq!(
        http.put(format!(
            "{url}/artifacts/chunks/sha256:{}",
            sha256(b"0123456789")
        ))
        .bearer_auth(&parent)
        .body(b"0123456789".to_vec())
        .send()
        .await
        .unwrap()
        .status(),
        201
    );
    let add = |n: u64| {
        let (through, url, child) = (through.clone(), url.clone(), job(200 + n));
        async move {
            let file = upload(
                &through,
                &url,
                &child,
                &[format!("report {n:02}").as_bytes()],
            )
            .await;
            let ops = serde_json::json!([{ "op": "add", "path": format!("qa/{n}"), "source": format!("file:{file}") }]);
            post_batch(&through, &url, &child, "delegated/", ops, None).await
        }
    };
    for n in 0..6 {
        let (status, body) = add(n).await;
        assert_eq!(status, 200, "{n}: {body}");
    }
    let (status, body) = add(6).await;
    assert_eq!(status, 507, "{body}");
    assert_eq!(body["errors"][0]["code"], "QUOTA", "{body}");
    let why = body["errors"][0]["message"].as_str().unwrap();
    assert!(why.contains("the pipeline: 73 bytes, limit 64"), "{why}");
}

/// `POST /artifacts/exports` of `ask`: its status and body.
async fn seal(
    http: &reqwest::Client,
    url: &str,
    t: &str,
    ask: serde_json::Value,
) -> (u16, serde_json::Value) {
    let r = http
        .post(format!("{url}/artifacts/exports"))
        .bearer_auth(t)
        .json(&ask)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or_default())
}

/// A job seals a directory of its pipeline's space; its pipeline's jobs read the export, as it
/// was, and publish from it; no other pipeline reads it, and nothing writes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_job_seals_reads_and_publishes_an_export() {
    let _ = vk_tls::install_default();
    let dir = tmp("exports");
    let (state, signer, a) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![dir_grant("release:iso/main/", None)];
    let job = |pipeline: u64| {
        token(
            &signer,
            Some(CiClaims {
                source: Some("push".into()),
                ..branch_ci(pipeline, "main", false)
            }),
            grants.clone(),
        )
    };
    let (build, other) = (job(100), job(200));
    let put = |path: &str, file: &str| serde_json::json!([{ "op": "replace", "path": path, "source": format!("file:{file}") }]);
    let image = upload(&http, &url, &build, &[b"the image".as_slice()]).await;
    let (status, body) =
        post_batch(&http, &url, &build, "space/iso", put("a.iso", &image), None).await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = seal(&http, &url, &build, serde_json::json!({ "path": "none/" })).await;
    assert_eq!(status, 409, "{body}");
    let (status, body) = seal(
        &http,
        &url,
        &build,
        serde_json::json!({ "path": "iso/", "ttl": 30 * 86_400 }),
    )
    .await;
    assert_eq!(status, 403, "an unprotected pipeline's: {body}");
    let (status, sealed) = seal(&http, &url, &build, serde_json::json!({ "path": "iso/" })).await;
    assert_eq!(status, 201, "{sealed}");
    let id = sealed["export"].as_str().unwrap().to_string();
    assert!(sealed["expires"].as_u64().unwrap() > vk_peer::now_secs() + 2 * 86_400);

    // The space moves on; the export does not.
    let rebuilt = upload(&http, &url, &build, &[b"rebuilt since".as_slice()]).await;
    let (status, body) = post_batch(
        &http,
        &url,
        &build,
        "space/iso",
        put("a.iso", &rebuilt),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, bytes) = read(&http, &url, &build, &format!("export:{id}/a.iso")).await;
    assert_eq!((status, bytes.as_slice()), (200, b"the image".as_slice()));
    let (status, listing) = read(&http, &url, &build, &format!("export:{id}/")).await;
    assert_eq!(status, 200);
    let listing: serde_json::Value = serde_json::from_slice(&listing).unwrap();
    assert_eq!(listing["tree"], sealed["tree"]);
    assert_eq!(listing["entries"][0]["name"], "a.iso");
    // Another pipeline finds nothing there, and nothing writes it.
    let (status, _) = read(&http, &url, &other, &format!("export:{id}/a.iso")).await;
    assert_eq!(status, 404);
    let (status, body) = post_batch(
        &http,
        &url,
        &build,
        &format!("export:{id}"),
        put("a.iso", &rebuilt),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");

    // Published from the export, it is what was sealed.
    let from = |path: &str| serde_json::json!([{ "op": "add", "path": path, "source": format!("export:{id}/{path}") }]);
    let (status, body) =
        post_batch(&http, &url, &other, "release:iso/main", from("a.iso"), None).await;
    assert_eq!(status, 409, "another pipeline's export: {body}");
    let (status, body) =
        post_batch(&http, &url, &build, "release:iso/main", from("a.iso"), None).await;
    assert_eq!(status, 200, "{body}");
    let (status, bytes) = read(&http, &url, &build, "release:iso/main/a.iso").await;
    assert_eq!((status, bytes.as_slice()), (200, b"the image".as_slice()));

    // The stored records omit the token's pipeline source, which older releases cannot read.
    let recorded = branch_ci(100, "main", false);
    let export = Directory::Export {
        gitlab: GITLAB.into(),
        project_id: 7,
        pipeline: 100,
        id,
    };
    assert_eq!(a.export(&export).unwrap().unwrap().sealer, recorded);
    let release = Directory::Publish {
        root: "release".into(),
        top: "iso".into(),
    };
    let (_, record) = a.current(&release).unwrap().unwrap();
    let Some((Resolved::File(entry), _)) = a.resolve(&record.current, "main/a.iso").unwrap() else {
        panic!("main/a.iso is not a published file");
    };
    let provenance = provenance_of(&a, &entry.set).unwrap();
    assert_eq!(provenance.published.as_ref(), Some(&recorded));
    let Source::Export { sealer, .. } = &provenance.sources["main/a.iso"] else {
        panic!("{provenance:?}");
    };
    assert_eq!(**sealer, recorded);
}

/// A parent pipeline hands its children a delegation that reads one of its exports: a child
/// presenting it reads the export and publishes from it as itself, where its own grant takes
/// only what a protected pipeline sealed; without the handle, or at another commit, it has
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_pipeline_reads_its_parent_s_export() {
    let _ = vk_tls::install_default();
    let dir = tmp("delegated-exports");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![DirGrant {
        trust: vec![vk_hub_proto::token::Trust::Protected],
        ..dir_grant("release:delivery/", None)
    }];
    let job = |ci: CiClaims| token(&signer, Some(ci), grants.clone());
    let (parent, child) = (
        job(branch_ci(100, "main", true)),
        job(branch_ci(205, "main", true)),
    );
    let elsewhere = job(CiClaims {
        sha: Some("cd".repeat(20)),
        ..branch_ci(206, "main", true)
    });
    let image = upload(&http, &url, &parent, &[b"a candidate".as_slice()]).await;
    let put =
        serde_json::json!([{ "op": "add", "path": "a.iso", "source": format!("file:{image}") }]);
    let (status, body) = post_batch(&http, &url, &parent, "space/out", put, None).await;
    assert_eq!(status, 200, "{body}");
    let ask = serde_json::json!({ "path": "out", "ttl": 30 * 86_400 });
    let (status, sealed) = seal(&http, &url, &parent, ask).await;
    assert_eq!(status, 201, "{sealed}");
    let id = sealed["export"].as_str().unwrap().to_string();
    let ask = serde_json::json!({ "read": [format!("export:{id}")] });
    let (status, made) = delegate(&http, &url, &parent, ask).await;
    assert_eq!(status, 201, "{made}");
    assert_eq!(made["expires"], sealed["expires"], "as long as the export");
    let through = presenting(made["delegation"].as_str().unwrap());

    let path = format!("export:{id}/a.iso");
    let (status, bytes) = read(&through, &url, &child, &path).await;
    assert_eq!((status, bytes.as_slice()), (200, b"a candidate".as_slice()));
    let (status, _) = read(&http, &url, &child, &path).await;
    assert_eq!(status, 404, "without the handle");
    let (status, _) = read(&through, &url, &elsewhere, &path).await;
    assert_eq!(status, 403, "at another commit");
    // It reads, and writes nothing of the parent's.
    let r = through
        .put(format!("{url}/artifacts/chunks/sha256:{}", sha256(b"x")))
        .bearer_auth(&child)
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let add = serde_json::json!([{ "op": "add", "path": "1.0", "source": format!("export:{id}") }]);
    let (status, body) =
        post_batch(&http, &url, &child, "release:delivery", add.clone(), None).await;
    assert_eq!(status, 409, "without the handle: {body}");
    let (status, body) = post_batch(&through, &url, &child, "release:delivery", add, None).await;
    assert_eq!(status, 200, "{body}");
    let (status, bytes) = read(&http, &url, &child, "release:delivery/1.0/a.iso").await;
    assert_eq!((status, bytes.as_slice()), (200, b"a candidate".as_slice()));

    // A capability URL the child mints for what it reads through the delegation lasts no
    // longer than the delegation; one the parent mints for its own export is its own.
    let ask = serde_json::json!({ "source": format!("export:{id}/") });
    let (status, lent) = capability(&through, &url, &child, ask.clone()).await;
    assert_eq!(status, 201, "{lent}");
    let (status, own) = capability(&http, &url, &parent, ask).await;
    assert_eq!(status, 201, "{own}");
    let get = |minted: &serde_json::Value| {
        let at = format!("{url}{}a.iso", minted["path"].as_str().unwrap());
        let http = http.clone();
        async move { http.get(at).send().await.unwrap().status().as_u16() }
    };
    assert_eq!((get(&lent).await, get(&own).await), (200, 200));
    let r = http
        .post(format!("{url}/artifacts/delegations/revoke"))
        .bearer_auth(&parent)
        .json(&serde_json::json!({ "all": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!((get(&lent).await, get(&own).await), (404, 200));
}

/// `POST /artifacts/capabilities` of `ask`: its status and body.
async fn capability(
    http: &reqwest::Client,
    url: &str,
    t: &str,
    ask: serde_json::Value,
) -> (u16, serde_json::Value) {
    let r = http
        .post(format!("{url}/artifacts/capabilities"))
        .bearer_auth(t)
        .json(&ask)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or_default())
}

/// The URL alone grants access to one tree, including links within it, until expiry,
/// revocation by the pipeline or a maintenance key, or directory removal. Even errors
/// forbid caching and referrers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capability_url_reads_one_tree_and_nothing_else() {
    let _ = vk_tls::install_default();
    let dir = tmp("capabilities");
    let (state, signer, artifacts) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let grants = vec![dir_grant("release:iso/main/", None)];
    let job = token(&signer, Some(branch_ci(100, "main", false)), grants.clone());
    let other = token(&signer, Some(branch_ci(200, "main", false)), Vec::new());
    let image = upload(&http, &url, &job, &[b"the image".as_slice()]).await;
    let secret = upload(&http, &url, &job, &[b"a secret".as_slice()]).await;
    let ops = serde_json::json!([
        { "op": "add", "path": "out/a.iso", "source": format!("file:{image}") },
        { "op": "add", "path": "out/sub/b", "source": format!("file:{image}") },
        { "op": "add", "path": "keys/secret", "source": format!("file:{secret}") },
        { "op": "link", "path": "out/latest.iso", "target": "a.iso" },
        { "op": "link", "path": "out/leak", "target": "../keys/secret" },
    ]);
    let (status, body) = post_batch(&http, &url, &job, "space", ops, None).await;
    assert_eq!(status, 200, "{body}");
    // The whole space sealed, so that its `out` holds a link leading out of it.
    let (status, sealed) = seal(&http, &url, &job, serde_json::json!({ "path": "" })).await;
    assert_eq!(status, 201, "{sealed}");
    let id = sealed["export"].as_str().unwrap();
    let source = format!("export:{id}/out/");

    // Only for a directory the job reads, an export or a published one, for a day at most.
    for (who, ask, expected) in [
        (&other, serde_json::json!({ "source": source }), 404),
        (&job, serde_json::json!({ "source": "space/out/" }), 400),
        (
            &job,
            serde_json::json!({ "source": format!("export:{id}/out/a.iso") }),
            409,
        ),
        (
            &job,
            serde_json::json!({ "source": format!("export:{id}/none/") }),
            404,
        ),
        (
            &job,
            serde_json::json!({ "source": "release:other/main/" }),
            403,
        ),
        (
            &job,
            serde_json::json!({ "source": source, "ttl": 86_401 }),
            400,
        ),
    ] {
        let (status, body) = capability(&http, &url, who, ask.clone()).await;
        assert_eq!(status, expected, "{ask}: {body}");
    }
    let before = vk_peer::now_secs();
    let ask = serde_json::json!({ "source": source, "ttl": 6 * 3600 });
    let (status, minted) = capability(&http, &url, &job, ask).await;
    assert_eq!(status, 201, "{minted}");
    let expires = minted["expires"].as_u64().unwrap();
    assert!((before + 6 * 3600..=before + 6 * 3600 + 60).contains(&expires));
    let handle = minted["capability"].as_str().unwrap();
    assert!(minted.get("url").is_none(), "no listener named: {minted}");
    let base = format!("{url}{}", minted["path"].as_str().unwrap());
    assert_eq!(base, format!("{url}/c/{handle}/"));

    // No credential: the URL is one. Files and links inside the tree, and nothing else.
    for (path, expected) in [
        ("a.iso", Some(b"the image".as_slice())),
        ("latest.iso", Some(b"the image".as_slice())),
        ("sub/b", Some(b"the image".as_slice())),
        ("leak", None),
        ("../keys/secret", None),
        ("%2e%2e/keys/secret", None),
        ("sub/../../keys/secret", None),
        ("sub", None),
        ("", None),
        ("none", None),
    ] {
        let r = http.get(format!("{base}{path}")).send().await.unwrap();
        let headers = r.headers().clone();
        assert_eq!(headers["referrer-policy"], "no-referrer", "{path}");
        assert_eq!(headers["cache-control"], "private, no-store", "{path}");
        match expected {
            Some(bytes) => {
                assert_eq!(r.status(), 200, "{path}");
                assert_eq!(headers["x-content-type-options"], "nosniff");
                assert_eq!(r.bytes().await.unwrap().as_ref(), bytes, "{path}");
            }
            None => assert_eq!(r.status(), 404, "{path}"),
        }
    }
    let r = http.head(format!("{base}a.iso")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-length"], "9");
    let r = http.post(format!("{base}a.iso")).send().await.unwrap();
    assert_eq!(r.status(), 405);
    let r = http
        .get(format!("{url}/c/{}x/a.iso", &handle[..handle.len() - 1]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404, "another handle");

    // A published directory, as it stood: what is published since is not read through it.
    let add = |name: &str| serde_json::json!([{ "op": "add", "path": name, "source": format!("export:{id}/out/a.iso") }]);
    let (status, body) =
        post_batch(&http, &url, &job, "release:iso/main", add("1.iso"), None).await;
    assert_eq!(status, 200, "{body}");
    let ask = serde_json::json!({ "source": "release:iso/main/" });
    let (status, published) = capability(&http, &url, &job, ask).await;
    assert_eq!(status, 201, "{published}");
    let published = format!("{url}{}", published["path"].as_str().unwrap());
    let (status, body) =
        post_batch(&http, &url, &job, "release:iso/main", add("2.iso"), None).await;
    assert_eq!(status, 200, "{body}");
    let r = http.get(format!("{published}1.iso")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = http.get(format!("{published}2.iso")).send().await.unwrap();
    assert_eq!(r.status(), 404);

    // Only the minting pipeline can revoke the URL with a job token.
    let revoke = |t: String, body: serde_json::Value| {
        let (http, url) = (http.clone(), url.clone());
        async move {
            let r = http
                .post(format!("{url}/artifacts/capabilities/revoke"))
                .bearer_auth(t)
                .json(&body)
                .send()
                .await
                .unwrap();
            (
                r.status().as_u16(),
                r.json::<serde_json::Value>().await.unwrap_or_default(),
            )
        }
    };
    let (status, _) = revoke(other.clone(), serde_json::json!({ "capability": handle })).await;
    assert_eq!(status, 403);
    let (status, body) = revoke(job.clone(), serde_json::json!({ "capability": handle })).await;
    assert_eq!((status, &body["revoked"]), (200, &serde_json::json!(1)));
    let r = http.get(format!("{base}a.iso")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let r = http.get(format!("{published}1.iso")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let (status, body) = revoke(job.clone(), serde_json::json!({ "all": true })).await;
    assert_eq!((status, &body["revoked"]), (200, &serde_json::json!(1)));
    let r = http.get(format!("{published}1.iso")).send().await.unwrap();
    assert_eq!(r.status(), 404);

    // A maintenance key revokes whichever pipeline's: one by its handle, or all of a
    // pipeline's or a project's.
    let mint = |source: String| {
        let (http, url, job) = (http.clone(), url.clone(), job.clone());
        async move {
            let ask = serde_json::json!({ "source": source });
            let (status, minted) = capability(&http, &url, &job, ask).await;
            assert_eq!(status, 201, "{minted}");
            let handle = minted["capability"].as_str().unwrap().to_string();
            (format!("{url}/c/{handle}/"), handle)
        }
    };
    let status_of = |at: String| {
        let http = http.clone();
        async move { http.get(at).send().await.unwrap().status().as_u16() }
    };
    let ((one, handle), (two, _)) = (mint(source.clone()).await, mint(source.clone()).await);
    let key = MAINTENANCE_KEY.to_string();
    let gitlab = branch_ci(100, "main", false).gitlab;
    let project = branch_ci(100, "main", false).project_id;
    for bad in [
        serde_json::json!({ "all": true }),
        serde_json::json!({ "capability": handle, "project": project }),
        serde_json::json!({ "gitlab": gitlab }),
        serde_json::json!({ "capability": "vkc_x" }),
    ] {
        let (status, body) = revoke(key.clone(), bad.clone()).await;
        assert_eq!(status, 400, "{bad}: {body}");
    }
    let (status, body) = revoke(key.clone(), serde_json::json!({ "capability": handle })).await;
    assert_eq!((status, &body["revoked"]), (200, &serde_json::json!(1)));
    assert_eq!(status_of(format!("{one}a.iso")).await, 404);
    assert_eq!(status_of(format!("{two}a.iso")).await, 200);
    let of = serde_json::json!({ "gitlab": gitlab, "project": project, "pipeline": 200 });
    let (status, body) = revoke(key.clone(), of).await;
    assert_eq!((status, &body["revoked"]), (200, &serde_json::json!(0)));
    let of = serde_json::json!({ "gitlab": gitlab, "project": project });
    let (status, body) = revoke(key.clone(), of).await;
    assert_eq!((status, &body["revoked"]), (200, &serde_json::json!(1)));
    assert_eq!(status_of(format!("{two}a.iso")).await, 404);

    // Removing a file leaves it readable. Removing the directory blocks the URL.
    let (published, _) = mint("release:iso/main/".into()).await;
    let remove = |directory: &'static str, path: &'static str| {
        let (http, url) = (http.clone(), url.clone());
        async move {
            let ops = serde_json::json!([{ "op": "remove", "path": path }]);
            let (status, body) =
                post_batch(&http, &url, MAINTENANCE_KEY, directory, ops, None).await;
            assert_eq!(status, 200, "{path}: {body}");
        }
    };
    remove("release:iso/main/", "2.iso").await;
    assert_eq!(status_of(format!("{published}1.iso")).await, 200);
    assert_eq!(status_of(format!("{published}2.iso")).await, 200);
    remove("release:iso/", "main").await;
    assert_eq!(status_of(format!("{published}1.iso")).await, 404);

    // Whatever the answer, a failure of the registry's own included, it names no cache
    // or referrer to keep the URL.
    let (broken, _) = mint(source.clone()).await;
    let kept = (artifacts.root().join("capabilities"))
        .join(&gitlab)
        .join(project.to_string())
        .join("100.json");
    std::fs::write(&kept, "not the rows").unwrap();
    for (at, expected) in [
        (format!("{broken}a.iso"), 500),
        (format!("{url}/c/vkc_x/a.iso"), 404),
        (format!("{url}/c/"), 404),
    ] {
        let r = http.get(&at).send().await.unwrap();
        assert_eq!(r.status(), expected, "{at}");
        assert_eq!(r.headers()["referrer-policy"], "no-referrer", "{at}");
        assert_eq!(r.headers()["cache-control"], "private, no-store", "{at}");
    }
    let r = http.post(format!("{broken}a.iso")).send().await.unwrap();
    assert_eq!(r.headers()["cache-control"], "private, no-store");
}

/// The issuer job of an integration pipeline shares what the pipeline built. The pipeline that the
/// push to the target branch starts finds the file among its own, and publishes it to a directory
/// that accepts only promoted content. A job that the rule does not name cannot share. A pipeline
/// that no push started, or a second one, receives nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_integration_branch_shares_its_build_with_the_target_s_pipeline() {
    use vk_hub_proto::token::{Shares, Trust};
    let _ = vk_tls::install_default();
    let dir = tmp("shares");
    let (state, signer, _) = open_state(&dir);
    let url = spawn(state);
    let http = reqwest::Client::new();
    let promoted = vec![DirGrant {
        trust: vec![Trust::Promoted],
        ..dir_grant("release:iso/main/", None)
    }];
    let issues = Shares {
        to: vec!["main".into()],
    };
    let integration = |name: &str, part: Option<&Shares>| {
        let ci = CiClaims {
            job_name: name.into(),
            ..branch_ci(100, "integration/main/fix", false)
        };
        token_with(&signer, "job:j1", Some(ci), promoted.clone(), part.cloned())
    };
    let target = |pipeline: u64, name: &str, source: Option<&str>| {
        let ci = CiClaims {
            job_name: name.into(),
            source: source.map(str::to_string),
            ..branch_ci(pipeline, "main", true)
        };
        token_with(&signer, "job:j2", Some(ci), promoted.clone(), None)
    };
    let (build, push) = (
        integration("build", None),
        integration("push-commits", Some(&issues)),
    );
    let image = upload(&http, &url, &build, &[b"the tested image".as_slice()]).await;
    let ops = serde_json::json!([
        { "op": "add", "path": "out/a.iso", "source": format!("file:{image}") },
        { "op": "add", "path": "out/log", "source": format!("file:{image}") },
    ]);
    let (status, body) = post_batch(&http, &url, &build, "space", ops, None).await;
    assert_eq!(status, 200, "{body}");
    let share = |t: &str, body: serde_json::Value| {
        let r = (http.post(format!("{url}/artifacts/shares")))
            .bearer_auth(t)
            .json(&body)
            .send();
        async move {
            let r = r.await.unwrap();
            (
                r.status().as_u16(),
                r.json::<serde_json::Value>().await.unwrap_or_default(),
            )
        }
    };
    let ask = serde_json::json!({ "paths": ["out/a.iso"] });
    // Only the rule's issuer shares, only paths the space has, and only with the rule's branch.
    for (t, body, want) in [
        (&build, ask.clone(), 403),
        (&push, serde_json::json!({ "paths": [] }), 400),
        (&push, serde_json::json!({ "path": "out" }), 400),
        (&push, serde_json::json!({ "paths": ["gone"] }), 409),
        (
            &push,
            serde_json::json!({ "paths": ["out"], "target": "release" }),
            403,
        ),
    ] {
        let (status, answer) = share(t, body.clone()).await;
        assert_eq!(status, want, "{body}: {answer}");
    }
    let (status, issued) = share(&push, ask.clone()).await;
    assert_eq!(status, 201, "{issued}");
    assert_eq!(issued["target"], "main");
    assert!(issued["expires"].as_u64().unwrap() > vk_peer::now_secs());
    let presenting = |share: &serde_json::Value| {
        let mut headers = reqwest::header::HeaderMap::new();
        let token = share["token"].as_str().unwrap();
        headers.insert("x-vk-share", token.parse().unwrap());
        reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .unwrap()
    };
    let receiving = presenting(&issued);
    let publish =
        serde_json::json!([{ "op": "add", "path": "a.iso", "source": "space:out/a.iso" }]);
    // The integration pipeline itself publishes nothing as promoted.
    let (status, body) = post_batch(
        &http,
        &url,
        &push,
        "release:iso/main",
        publish.clone(),
        None,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    // A pipeline that no push started, or whose source is unknown, receives nothing.
    for source in [None, Some("schedule"), Some("parent_pipeline")] {
        let (status, _) = read(
            &receiving,
            &url,
            &target(301, "build-iso", source),
            "space/out/a.iso",
        )
        .await;
        assert_eq!(status, 403, "{source:?}");
    }
    let publisher = target(300, "build-iso", Some("push"));
    let (status, _) = read(&http, &url, &publisher, "space/out/a.iso").await;
    assert_eq!(status, 404, "without the token");
    let (status, bytes) = read(&receiving, &url, &publisher, "space/out/a.iso").await;
    assert_eq!(
        (status, bytes.as_slice()),
        (200, b"the tested image".as_slice())
    );
    let (status, _) = read(&receiving, &url, &publisher, "space/out/log").await;
    assert_eq!(status, 404, "what was not shared");
    // From then on every job of that pipeline reads the file without the token, and none can
    // change it.
    let sibling = target(300, "test", Some("push"));
    let (status, _) = read(&http, &url, &sibling, "space/out/a.iso").await;
    assert_eq!(status, 200);
    let remove = serde_json::json!([{ "op": "remove", "path": "out/a.iso" }]);
    let (status, body) = post_batch(&receiving, &url, &sibling, "space", remove, None).await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = post_batch(
        &receiving,
        &url,
        &publisher,
        "release:iso/main",
        publish,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, bytes) = read(&http, &url, &publisher, "release:iso/main/a.iso").await;
    assert_eq!(
        (status, bytes.as_slice()),
        (200, b"the tested image".as_slice())
    );
    // Another pipeline does not receive it. Its requests that present the token are refused, and
    // the refusal says how to run the command without the shared files.
    let second = target(302, "build-iso", Some("push"));
    let ops = serde_json::json!([{ "op": "remove", "path": "out/a.iso" }]);
    let (status, body) = post_batch(&receiving, &url, &second, "space", ops, None).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.to_string().contains("another pipeline"), "{body}");
    assert!(body.to_string().contains("unset VK_SHARE_TOKEN"), "{body}");
    // A pipeline that has its own file at the shared path receives nothing until it removes that
    // file, by a request without the token.
    let (status, issued) = share(&push, ask).await;
    assert_eq!(status, 201, "{issued}");
    let receiving = presenting(&issued);
    let own = upload(&http, &url, &second, &[b"its own file".as_slice()]).await;
    let ops = serde_json::json!([
        { "op": "add", "path": "out/a.iso", "source": format!("file:{own}") }
    ]);
    let (status, body) = post_batch(&http, &url, &second, "space", ops, None).await;
    assert_eq!(status, 200, "{body}");
    let remove = serde_json::json!([{ "op": "remove", "path": "out/a.iso" }]);
    let (status, body) = post_batch(&receiving, &url, &second, "space", remove.clone(), None).await;
    assert_eq!(status, 409, "{body}");
    assert!(body.to_string().contains("unset VK_SHARE_TOKEN"), "{body}");
    let (status, body) = post_batch(&http, &url, &second, "space", remove, None).await;
    assert_eq!(status, 200, "{body}");
    let (status, bytes) = read(&receiving, &url, &second, "space/out/a.iso").await;
    assert_eq!(
        (status, bytes.as_slice()),
        (200, b"the tested image".as_slice())
    );
}

/// A pipeline shares an image by its name. The pipeline that the push starts receives the image
/// with a request that does nothing else, reads it under the same name, and cannot replace it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pushed_pipeline_receives_an_image_under_its_name() {
    use vk_hub_proto::token::Shares;
    const TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
    let _ = vk_tls::install_default();
    let dir = tmp("shares-images");
    let (state, signer, _) = open_state(&dir);
    let prefix = |pipeline: u64| format!("ci-pipeline/gl/7/{pipeline}");
    let layer = state.store.put_blob(b"a disk").unwrap();
    let repository = format!("{}/images/box", prefix(100));
    state.store.record_blob(&repository, &layer[7..]).unwrap();
    let manifest = serde_json::json!({
        "schemaVersion": 2, "mediaType": TYPE, "layers": [{ "digest": layer, "size": 6 }],
    })
    .to_string();
    for tag in ["job-1", "current"] {
        (state.store)
            .put_manifest(&repository, tag, TYPE, manifest.as_bytes())
            .unwrap();
    }
    let url = spawn(state);
    let http = reqwest::Client::new();
    let now = vk_peer::now_secs();
    let token = |ci: CiClaims, share: Option<Shares>, images: bool| {
        let prefix = prefix(ci.pipeline);
        signer
            .sign(Claims {
                images: images.then(|| prefix.clone()),
                share,
                kid: String::new(),
                aud: AUD.into(),
                sub: "job:j1".into(),
                jti: vk_peer::token::new_jti().unwrap(),
                pipeline: None,
                iat: now - 1,
                exp: now + 600,
                grants: vec![Grant {
                    prefix,
                    read: true,
                    write: true,
                    lock: true,
                }],
                ci: Some(ci),
                dirs: Vec::new(),
            })
            .unwrap()
    };
    let push = |images| {
        let part = Shares {
            to: vec!["main".into()],
        };
        token(
            branch_ci(100, "integration/main/fix", false),
            Some(part),
            images,
        )
    };
    let ask = |t: String| {
        (http.post(format!("{url}/artifacts/shares")))
            .bearer_auth(t)
            .json(&serde_json::json!({ "paths": ["box"] }))
            .send()
    };
    let refused = ask(push(false)).await.unwrap();
    assert_eq!(refused.status(), 409);
    let why = refused.text().await.unwrap();
    assert!(why.contains("ci-pipeline"), "{why}");
    let shared = ask(push(true)).await.unwrap();
    assert_eq!(shared.status(), 201);
    let shared: serde_json::Value = shared.json().await.unwrap();
    let share = shared["token"].as_str().unwrap();
    assert!(share.starts_with("vksi_"));

    let pushed = |images| {
        let ci = CiClaims {
            source: Some("push".into()),
            ..branch_ci(300, "main", true)
        };
        token(ci, None, images)
    };
    let receive = format!("{url}/artifacts/shares/receive");
    let nothing = http.post(&receive).bearer_auth(pushed(true));
    assert_eq!(
        nothing.send().await.unwrap().status(),
        400,
        "no share token"
    );
    let presenting = |r: reqwest::RequestBuilder, images| {
        r.bearer_auth(pushed(images)).header("x-vk-share", share)
    };
    let no_prefix = presenting(http.post(&receive), false).send().await.unwrap();
    assert_eq!(no_prefix.status(), 403);
    let received = presenting(http.post(&receive), true).send().await.unwrap();
    assert_eq!(received.status(), 200);
    let names: serde_json::Value = received.json().await.unwrap();
    assert_eq!(names, serde_json::json!({ "images": ["box"] }));
    let read = presenting(http.get(&receive), true).send().await.unwrap();
    assert_eq!(read.status(), 405);

    // Every job of the pipeline then reads the image without the share token.
    let current = format!("{url}/v2/{}/images/box/manifests/current", prefix(300));
    let read = (http.get(&current).bearer_auth(pushed(true)).send().await).unwrap();
    assert_eq!(read.status(), 200);
    assert_eq!(read.text().await.unwrap(), manifest);
    let blob = format!("{url}/v2/{}/images/box/blobs/{layer}", prefix(300));
    let read = (http.get(&blob).bearer_auth(pushed(true)).send().await).unwrap();
    assert_eq!(read.bytes().await.unwrap().as_ref(), b"a disk");
    let replace = (http.put(&current).bearer_auth(pushed(true)))
        .header("Content-Type", TYPE)
        .body(manifest.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(replace.status(), 403);
    let why = replace.text().await.unwrap();
    assert!(why.contains("cannot change it"), "{why}");

    // Remove the record of the received images, as gc does once it has expired: the answer has the
    // code `SHARE_EXPIRED`. Only a `vk-agent` command is told to unset the variable.
    let record = format!("repos/held/{}/tags/received", prefix(300));
    std::fs::remove_file(dir.join("store").join(record)).unwrap();
    let list = format!("{url}/artifacts/dir/space/");
    for (request, hinted) in [(http.post(&receive), false), (http.get(&list), true)] {
        let expired = presenting(request, true).send().await.unwrap();
        assert_eq!(expired.status(), 403);
        let body: serde_json::Value = expired.json().await.unwrap();
        assert_eq!(body["errors"][0]["code"], "SHARE_EXPIRED", "{body}");
        let why = body["errors"][0]["message"].as_str().unwrap();
        assert_eq!(why.contains("unset VK_SHARE_TOKEN"), hinted, "{why}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `[dist] url`, the registry returns both the capability path and the full URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_minted_capability_names_its_url() {
    let _ = vk_tls::install_default();
    let dir = tmp("capability-url");
    let dist = vk_registry::artifacts::dist::DistSpec {
        url: Some("https://repositories.example".into()),
        ..Default::default()
    };
    let artifacts = artifacts_dist(&dir, 1 << 30, Default::default(), Some(dist));
    let (state, signer, _) = state_of(
        &dir,
        Signer::generate(&dir.join("token-key")).unwrap(),
        artifacts,
        vk_registry::auth::Auth::None,
    );
    let url = spawn(state);
    let http = reqwest::Client::new();
    let job = token(&signer, Some(branch_ci(100, "main", false)), Vec::new());
    let image = upload(&http, &url, &job, &[b"the image".as_slice()]).await;
    let ops = serde_json::json!([
        { "op": "add", "path": "out/a.iso", "source": format!("file:{image}") },
    ]);
    let (status, body) = post_batch(&http, &url, &job, "space", ops, None).await;
    assert_eq!(status, 200, "{body}");
    let (status, sealed) = seal(&http, &url, &job, serde_json::json!({ "path": "out" })).await;
    assert_eq!(status, 201, "{sealed}");
    let source = format!("export:{}/", sealed["export"].as_str().unwrap());
    let (status, minted) =
        capability(&http, &url, &job, serde_json::json!({ "source": source })).await;
    assert_eq!(status, 201, "{minted}");
    let path = minted["path"].as_str().unwrap();
    assert_eq!(
        minted["url"].as_str().unwrap(),
        format!("https://repositories.example{path}")
    );
}
