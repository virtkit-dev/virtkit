//! The distribution listener over real sockets: publication roots served read-only over
//! HTTPS (real TLS) and plain HTTP, admitted by transport, host, root and key alone.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vk_registry::artifacts::dirs::Directory;
use vk_registry::artifacts::dist::stall::Pace;
use vk_registry::artifacts::dist::{
    DIR_INFO, DistSpec, ENTRY_INFO, HostSpec, Limits, MIN_PROGRESS, TREE_HEADER,
};
use vk_registry::artifacts::files::Staging;
use vk_registry::artifacts::objects::{
    self, Entry, Kind, MANIFEST, ObjectRef, Provenance, Retention, Source,
};
use vk_registry::artifacts::policy::{Access, PublishRoot};
use vk_registry::artifacts::{Artifacts, ArtifactsSpec};
use vk_registry::lock::LockManager;
use vk_registry::{Authenticator, ServerState, Store};

const GITLAB: &str = "0123456789abcdef0123456789abcdef";
const TLS_CA: &[u8] = include_bytes!("../src/testdata/tls-ca.pem");
const TLS_CERT: &[u8] = include_bytes!("../src/testdata/tls-cert.pem");
const TLS_KEY: &[u8] = include_bytes!("../src/testdata/tls-key.pem");
const MAINTENANCE_KEY: &str =
    "vkm_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn tmp(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "vk-registry-dist-{tag}-{}-{:?}",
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

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn acceptor() -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let _ = vk_tls::install_default();
    let certs = CertificateDer::pem_slice_iter(TLS_CERT)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(TLS_KEY).unwrap();
    let mut sc = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(sc))
}

/// A served store: its state, the HTTPS and plain listeners' addresses, and the keys.
struct Served {
    a: Arc<Artifacts>,
    state: Arc<ServerState>,
    tls: SocketAddr,
    plain: SocketAddr,
    /// Reads `secret`.
    key: String,
    /// Reads `anon` only.
    other: String,
}

impl Served {
    fn https(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.tls.port())
    }

    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(TLS_CA).unwrap())
            .resolve("localhost", self.tls)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap()
    }
}

fn spawn_dist(state: Arc<ServerState>, tls: Option<tokio_rustls::TlsAcceptor>) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::from_std(listener).unwrap();
            let _ = vk_registry::serve_dist_on(l, state, tls).await;
        });
    });
    addr
}

fn spawn_registry(state: Arc<ServerState>) -> SocketAddr {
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
    addr
}

/// Roots `product` (anonymous, plain HTTP too), `anon` (anonymous), `secret` (a key) and
/// `s3` (anonymous, plain HTTP too), served as `dist` says, `hosts` default unless given.
/// The descriptor limit raised to its ceiling, once: the registries these tests start run
/// until the process ends, each holding its store open, and side by side they outgrow the
/// usual 1024.
fn raise_fd_limit() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `lim` is a valid rlimit for both calls.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
                lim.rlim_cur = lim.rlim_max;
                libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
            }
        }
    });
}

fn serve(tag: &str, adjust: impl FnOnce(&mut DistSpec)) -> Served {
    raise_fd_limit();
    let dir = tmp(tag);
    let new = |scope: Option<&[String]>| {
        vk_registry::artifacts::dist::keys::new_key("e2e", scope).unwrap()
    };
    let (key, key_line) = new(Some(&["secret".to_string()]));
    let (other, other_line) = new(Some(&["anon".to_string()]));
    let keys = dir.join("dist-keys");
    std::fs::write(&keys, format!("{key_line}\n{other_line}\n")).unwrap();
    let maintenance = dir.join("maintenance-keys");
    std::fs::write(
        &maintenance,
        format!("sha256:{} e2e\n", sha256(MAINTENANCE_KEY.as_bytes())),
    )
    .unwrap();
    // Any pipeline may replace what another published.
    let root = |name: &str, access, http| PublishRoot {
        name: name.into(),
        access,
        http,
        mutable: vec![vk_registry::artifacts::policy::PathGlob::parse("**").unwrap()],
        ..Default::default()
    };
    let mut dist = DistSpec {
        addr: Some("127.0.0.1:0".parse().unwrap()),
        http_addr: Some("127.0.0.1:0".parse().unwrap()),
        keys: Some(keys),
        ..Default::default()
    };
    adjust(&mut dist);
    let spec = ArtifactsSpec {
        root: dir.join("artifacts"),
        cap: 1 << 32,
        publish: vec![
            root("product", Access::Anonymous, true),
            root("anon", Access::Anonymous, false),
            root("secret", Access::Key, false),
            root("s3", Access::Anonymous, true),
        ],
        maintenance_keys: Some(maintenance),
        dist: Some(dist),
        ..Default::default()
    };
    let store = Arc::new(Store::new(dir.join("store")).unwrap());
    let a = Arc::new(Artifacts::open(&spec, &dir.join("store")).unwrap());
    store.bind_artifacts(Arc::clone(&a)).unwrap();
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
    let tls = spawn_dist(Arc::clone(&state), Some(acceptor()));
    let plain = spawn_dist(Arc::clone(&state), None);
    Served {
        a,
        state,
        tls,
        plain,
        key,
        other,
    }
}

/// Store a file of `chunks`; its file object's digest.
fn stored(a: &Artifacts, chunks: &[&[u8]]) -> String {
    let staging = Staging {
        gitlab: GITLAB.into(),
        project_id: 7,
        pipeline: 100,
    };
    let digests: Vec<String> = chunks
        .iter()
        .map(|c| {
            let d = format!("sha256:{}", sha256(c));
            a.put_chunk(&staging, &d, c).unwrap().unwrap();
            d
        })
        .collect();
    a.complete_file(&staging, &digests, &[])
        .unwrap()
        .unwrap()
        .digest
}

/// Make `<root>:<top>`'s tree `files` (path, file digest, mtime) and `links` (path,
/// target), paths one or two names deep.
fn publish(
    a: &Artifacts,
    root: &str,
    top: &str,
    files: &[(&str, &str, u64)],
    links: &[(&str, &str)],
) {
    let dir = Directory::Publish {
        root: root.into(),
        top: top.into(),
    };
    let txn = a.begin(&dir).unwrap();
    let sets = txn
        .put_sets(&Provenance {
            published: None,
            owner: None,
            sources: files
                .iter()
                .map(|(n, _, _)| *n)
                .chain(links.iter().map(|(n, _)| *n))
                .map(|n| (n.to_string(), Source::Writer))
                .collect(),
        })
        .unwrap();
    let set = |n: &str| sets.of(n).unwrap().clone();
    let mut top_entries: Vec<Entry> = Vec::new();
    let mut subs: std::collections::BTreeMap<String, Vec<Entry>> = Default::default();
    let mut place = |path: &str, entry: Entry| match path.split_once('/') {
        Some((sub, _)) => subs.entry(sub.to_string()).or_default().push(entry),
        None => top_entries.push(entry),
    };
    for (path, file, mtime) in files {
        let object = ObjectRef {
            media_type: MANIFEST.into(),
            digest: file.to_string(),
            size: 0,
        };
        let (info, _) = a.file(&object).unwrap();
        let name = path.rsplit('/').next().unwrap();
        place(
            path,
            Entry {
                name: name.into(),
                kind: Kind::File(info),
                object,
                mode: 0o644,
                mtime: *mtime,
                set: set(path),
                owner: None,
                order: None,
                origin: None,
            },
        );
    }
    for (path, target) in links {
        let name = path.rsplit('/').next().unwrap();
        place(
            path,
            Entry {
                name: name.into(),
                kind: Kind::Link {
                    target: target.to_string(),
                },
                object: txn.put_link(target).unwrap(),
                mode: 0o777,
                mtime: 1,
                set: set(path),
                owner: None,
                order: None,
                origin: None,
            },
        );
    }
    let any = files.first().map_or_else(|| links[0].0, |f| f.0);
    for (sub, entries) in subs {
        let t = txn.put_tree(&objects::tree(entries).unwrap()).unwrap();
        top_entries.push(t.entry(&sub, 0o755, 1, set(any)));
    }
    let tree = txn.put_tree(&objects::tree(top_entries).unwrap()).unwrap();
    txn.commit(&tree, Retention::Keep, None, false, 0).unwrap();
}

/// Three chunks of 3, 4 and 5 bytes.
const A: [&[u8]; 3] = [b"abc", b"defg", b"hijkl"];
const A_BYTES: &[u8] = b"abcdefghijkl";
const B_BYTES: &[u8] = b"the b file";

/// `product:iso` holds `a.iso`, `d/b.iso`, and links `latest.iso` → `a.iso`, `dl` → `d`,
/// `gone` → `nope`; `secret:iso` and `anon:iso` and `s3:iso` hold `a.iso` too.
fn seeded(tag: &str, adjust: impl FnOnce(&mut DistSpec)) -> Served {
    let s = serve(tag, adjust);
    let a = stored(&s.a, &A);
    let b = stored(&s.a, &[B_BYTES]);
    for root in ["product", "secret", "anon", "s3"] {
        publish(
            &s.a,
            root,
            "iso",
            &[("a.iso", &a, 1_000_000_000), ("d/b.iso", &b, 1_000_000_000)],
            &[("latest.iso", "a.iso"), ("dl", "d"), ("gone", "nope")],
        );
    }
    s
}

/// A raw HTTP/1.1 exchange on plain TCP, for request lines a client library would
/// normalize: the status and the headers, lowercase, and the body.
async fn raw(addr: SocketAddr, request: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(out[..split].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap()[9..12].parse().unwrap();
    let headers = lines
        .map(|l| {
            let (k, v) = l.split_once(':').unwrap();
            (k.trim().to_ascii_lowercase(), v.trim().to_string())
        })
        .collect();
    (status, headers, out[split + 4..].to_vec())
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn get(path: &str, host: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_published_file_is_served_by_name() {
    let s = seeded("file", |_| {});
    let http = s.client();
    let resp = http
        .get(s.https("/product/iso/a.iso"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let h = resp.headers().clone();
    let sha = sha256(A_BYTES);
    for (name, want) in [
        ("content-type", "application/octet-stream"),
        ("content-disposition", "attachment"),
        ("accept-ranges", "bytes"),
        ("x-content-type-options", "nosniff"),
        ("cache-control", "no-cache"),
        ("vary", "Accept"),
        ("content-length", "12"),
        ("last-modified", "Sun, 09 Sep 2001 01:46:40 GMT"),
    ] {
        assert_eq!(h.get(name).unwrap(), want, "{name}");
    }
    assert_eq!(h.get("etag").unwrap(), &format!("\"{sha}\""));
    assert_eq!(h.get("x-vk-sha256").unwrap(), &sha);
    // no HSTS on the listener: a plain-HTTP host must stay reachable over HTTP
    assert!(h.get("strict-transport-security").is_none());
    assert_eq!(resp.bytes().await.unwrap(), A_BYTES);
    // HEAD answers the same headers and no body
    let head = http
        .head(s.https("/product/iso/a.iso"))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 200);
    for name in [
        "etag",
        "content-length",
        "last-modified",
        "cache-control",
        "x-vk-sha256",
    ] {
        assert_eq!(head.headers().get(name), h.get(name), "{name}");
    }
    assert!(head.bytes().await.unwrap().is_empty());
    // and over plain HTTP, for a root that asks for it
    let (status, _, body) = raw(s.plain, &get("/product/iso/a.iso", "localhost")).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
    // a key root's answers are private
    let resp = http
        .get(s.https("/secret/iso/a.iso"))
        .bearer_auth(&s.key)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers().get("cache-control").unwrap(),
        "private, no-cache"
    );
    // the icons are public
    let resp = http.get(s.https("/icons/folder.gif")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-type").unwrap(), "image/gif");
    assert_eq!(
        resp.headers().get("cache-control").unwrap(),
        "public, max-age=86400"
    );
    // a method other than GET and HEAD is not
    let resp = http
        .post(s.https("/product/iso/a.iso"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 405);
    assert_eq!(resp.headers().get("allow").unwrap(), "GET, HEAD");
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    // nor, with a body it never reads, does it offer to keep the connection
    let resp = http
        .post(s.https("/product/iso/a.iso"))
        .body(vec![0u8; 64])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 405);
    assert_eq!(resp.headers().get("connection").unwrap(), "close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_answers_its_target_inside_its_directory() {
    let s = seeded("link", |_| {});
    let http = s.client();
    for (path, want) in [
        ("/product/iso/latest.iso", A_BYTES),
        ("/product/iso/dl/b.iso", B_BYTES),
        ("/product/iso/d/b.iso", B_BYTES),
    ] {
        let resp = http.get(s.https(path)).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{path}");
        assert_eq!(resp.bytes().await.unwrap(), want, "{path}");
    }
    for path in [
        "/product/iso/gone",
        "/product/iso/nothing",
        "/product/other/a.iso",
    ] {
        let resp = http.get(s.https(path)).send().await.unwrap();
        assert_eq!(resp.status(), 404, "{path}");
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_redirects_to_its_slash() {
    let s = seeded("redirect", |_| {});
    let http = s.client();
    for (path, location) in [
        ("/product/iso/d?x=1", "/product/iso/d/?x=1"),
        ("/product/iso/dl", "/product/iso/dl/"),
        ("/product/iso", "/product/iso/"),
        ("/product", "/product/"),
    ] {
        let resp = http.get(s.https(path)).send().await.unwrap();
        assert_eq!(resp.status(), 301, "{path}");
        assert_eq!(resp.headers().get("location").unwrap(), location, "{path}");
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-cache");
    }
    // a file asked as a directory is not one
    let resp = http
        .get(s.https("/product/iso/a.iso/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_names_no_host() {
    let s = seeded("redirect-host", |_| {});
    let (status, headers, _) = raw(s.plain, &get("//product/iso/d", "evil.example")).await;
    assert_eq!(status, 301);
    assert_eq!(header(&headers, "location"), Some("/product/iso/d/"));
    let (status, headers, _) = raw(s.plain, &get("/product/iso/d%20", "evil.example")).await;
    assert_eq!((status, header(&headers, "location")), (404, None));
    let (status, _, _) = raw(s.plain, &get("//evil.example/product/iso/d", "localhost")).await;
    assert_eq!(status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_slashes_are_one() {
    let s = seeded("slashes", |_| {});
    for path in ["/product/iso//d///b.iso", "//product//iso/dl/b.iso"] {
        let (status, _, body) = raw(s.plain, &get(path, "localhost")).await;
        assert_eq!((status, body.as_slice()), (200, B_BYTES), "{path}");
    }
    for (path, status) in [
        ("/product/iso/../iso/a.iso", 400),
        ("/product/iso/%2e%2e/iso/a.iso", 400),
        ("/product/iso/d%2Fb.iso", 400),
        ("/product/iso/./a.iso", 400),
    ] {
        let (got, headers, _) = raw(s.plain, &get(path, "localhost")).await;
        assert_eq!(got, status, "{path}");
        assert_eq!(header(&headers, "cache-control"), Some("no-store"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ranges_and_conditions_over_http() {
    let s = seeded("ranges", |_| {});
    let http = s.client();
    let url = s.https("/product/iso/a.iso");
    let etag = format!("\"{}\"", sha256(A_BYTES));
    let ask = |headers: &[(&str, &str)]| {
        let mut r = http.get(&url);
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.send()
    };
    // ranges inside a chunk, across a boundary, the last byte
    for (range, want, content_range) in [
        ("bytes=0-1", &b"ab"[..], "bytes 0-1/12"),
        ("bytes=2-8", b"cdefghi", "bytes 2-8/12"),
        ("bytes=-1", b"l", "bytes 11-11/12"),
        ("bytes=10-", b"kl", "bytes 10-11/12"),
    ] {
        let resp = ask(&[("range", range)]).await.unwrap();
        assert_eq!(resp.status(), 206, "{range}");
        assert_eq!(resp.headers().get("content-range").unwrap(), content_range);
        assert_eq!(resp.headers().get("etag").unwrap(), etag.as_str());
        assert_eq!(resp.bytes().await.unwrap(), want, "{range}");
    }
    let resp = ask(&[("range", "bytes=12-")]).await.unwrap();
    assert_eq!(resp.status(), 416);
    assert_eq!(resp.headers().get("content-range").unwrap(), "bytes */12");
    assert_eq!(resp.headers().get("cache-control").unwrap(), "no-cache");
    let resp = ask(&[("if-match", "\"other\"")]).await.unwrap();
    assert_eq!(resp.status(), 412);
    let resp = ask(&[("if-none-match", &etag)]).await.unwrap();
    assert_eq!(resp.status(), 304);
    assert_eq!(resp.headers().get("etag").unwrap(), etag.as_str());
    assert!(resp.bytes().await.unwrap().is_empty());
    // by name, a date validates nothing: the whole file
    let future = "Sat, 01 Jan 2050 00:00:00 GMT";
    let resp = ask(&[("if-modified-since", future)]).await.unwrap();
    assert_eq!(resp.status(), 200);
    let resp = ask(&[
        ("range", "bytes=0-0"),
        ("if-range", "Sun, 09 Sep 2001 01:46:40 GMT"),
    ])
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    let resp = ask(&[("range", "bytes=0-0"), ("if-range", &etag)])
        .await
        .unwrap();
    assert_eq!(resp.status(), 206);
}

/// A name replaced by other bytes in the same second: a resume naming the old file's tag
/// gets the new file whole, not a splice of the two.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_across_a_replacement_restarts() {
    let s = seeded("resume", |_| {});
    let http = s.client();
    let old = format!("\"{}\"", sha256(A_BYTES));
    let b = stored(&s.a, &[B_BYTES]);
    // `a.iso` replaced, and `latest.iso` moved to an older file, same dates
    publish(
        &s.a,
        "product",
        "iso",
        &[("a.iso", &b, 1_000_000_000), ("old.iso", &b, 999_999_999)],
        &[("latest.iso", "old.iso")],
    );
    for path in ["/product/iso/a.iso", "/product/iso/latest.iso"] {
        for if_range in [old.as_str(), "Sun, 09 Sep 2001 01:46:40 GMT"] {
            let resp = http
                .get(s.https(path))
                .header("range", "bytes=3-")
                .header("if-range", if_range)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "{path} {if_range}");
            assert_eq!(resp.bytes().await.unwrap(), B_BYTES);
        }
    }
}

/// For a key root, every request is refused alike without the right key, and answers as
/// it would otherwise with it, as a bearer token or a basic-auth password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_representation_is_refused_alike() {
    let s = seeded("refused", |_| {});
    let http = s.client();
    let etag = format!("\"{}\"", sha256(A_BYTES));
    let tree =
        s.a.current(&Directory::Publish {
            root: "secret".into(),
            top: "iso".into(),
        })
        .unwrap()
        .unwrap()
        .1
        .current
        .digest;
    let (pinned_file, pinned_dir) = (
        format!("/secret/iso/@{tree}/a.iso"),
        format!("/secret/iso/@{tree}/"),
    );
    // Path, method, headers, and the status with the right key.
    type Ask<'a> = (&'a str, reqwest::Method, Vec<(&'a str, String)>, u16);
    let asks: Vec<Ask> = vec![
        ("/secret/iso/a.iso", reqwest::Method::GET, vec![], 200),
        ("/secret/iso/a.iso", reqwest::Method::HEAD, vec![], 200),
        (
            "/secret/iso/a.iso",
            reqwest::Method::GET,
            vec![("range", "bytes=0-0".into())],
            206,
        ),
        (
            "/secret/iso/a.iso",
            reqwest::Method::GET,
            vec![("if-none-match", etag.clone())],
            304,
        ),
        ("/secret/iso/latest.iso", reqwest::Method::GET, vec![], 200),
        ("/secret/iso/d", reqwest::Method::GET, vec![], 301),
        ("/secret/iso/d/", reqwest::Method::GET, vec![], 200),
        ("/secret/iso/", reqwest::Method::HEAD, vec![], 200),
        (
            "/secret/iso/",
            reqwest::Method::GET,
            vec![("accept", "application/json".into())],
            200,
        ),
        (
            "/secret/iso/latest.iso",
            reqwest::Method::GET,
            vec![("accept", ENTRY_INFO.into())],
            200,
        ),
        ("/secret/", reqwest::Method::GET, vec![], 200),
        ("/secret", reqwest::Method::GET, vec![], 301),
        ("/secret/iso/missing", reqwest::Method::GET, vec![], 404),
        ("/secret/missing/x", reqwest::Method::GET, vec![], 404),
        (&pinned_file, reqwest::Method::GET, vec![], 200),
        (
            &pinned_dir,
            reqwest::Method::GET,
            vec![("accept", DIR_INFO.into())],
            200,
        ),
        (
            "/secret/iso/",
            reqwest::Method::GET,
            vec![("accept", DIR_INFO.into())],
            200,
        ),
    ];
    let basic = |key: &str| {
        let mut r = String::new();
        let bytes = format!("anyone:{key}").into_bytes();
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for c in bytes.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    r.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    r.push('=');
                }
            }
        }
        format!("Basic {r}")
    };
    for (path, method, headers, status) in &asks {
        let send = |auth: Option<String>| {
            let mut r = http.request(method.clone(), s.https(path));
            for (k, v) in headers {
                r = r.header(*k, v);
            }
            if let Some(a) = auth {
                r = r.header("authorization", a);
            }
            r.send()
        };
        for (auth, want) in [
            (None, 401),
            (Some(format!("Bearer vkp_{}", "0".repeat(64))), 401),
            (Some(format!("Bearer {MAINTENANCE_KEY}")), 401),
            (Some(format!("Bearer {}", s.other)), 403),
        ] {
            let resp = send(auth.clone()).await.unwrap();
            assert_eq!(resp.status(), want, "{method} {path} {auth:?}");
            assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
            assert_eq!(
                resp.headers().get("www-authenticate").is_some(),
                want == 401,
                "{method} {path}"
            );
        }
        for auth in [format!("Bearer {}", s.key), basic(&s.key)] {
            let resp = send(Some(auth)).await.unwrap();
            assert_eq!(resp.status(), *status, "{method} {path}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_http_serves_anonymous_http_roots_only() {
    let s = seeded("plain", |_| {});
    let auth = format!("Authorization: Bearer {}\r\n", s.key);
    for (path, extra, status) in [
        ("/product/iso/a.iso", "", 200),
        ("/anon/iso/a.iso", "", 404),
        ("/secret/iso/a.iso", "", 404),
        ("/secret/iso/a.iso", auth.as_str(), 404),
        ("/secret/", auth.as_str(), 404),
        ("/icons/unknown.gif", "", 200),
    ] {
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Connection: close\r\n\r\n");
        let (got, headers, _) = raw(s.plain, &req).await;
        assert_eq!(got, status, "{path} {extra}");
        assert!(header(&headers, "www-authenticate").is_none());
    }
    let handle = format!("vkc_{GITLAB}_7_100_{}", "ab".repeat(32));
    let (got, headers, _) = raw(s.plain, &get(&format!("/c/{handle}/x"), "localhost")).await;
    assert_eq!(got, 404);
    assert_eq!(header(&headers, "cache-control"), Some("private, no-store"));
    assert_eq!(header(&headers, "referrer-policy"), Some("no-referrer"));
}

/// An alias is admitted as its target, on either transport, with no key, the target's,
/// or another root's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_alias_is_admitted_as_its_target() {
    let roots = [("p", "product"), ("a", "anon"), ("s", "secret")];
    let s = seeded("alias-matrix", |d| {
        d.aliases = roots
            .iter()
            .map(|(from, root)| vk_registry::artifacts::dist::Alias {
                from: from.to_string(),
                root: root.to_string(),
                top: Some("iso".into()),
            })
            .collect();
    });
    let http = s.client();
    let mut statuses = std::collections::BTreeSet::new();
    for (from, root) in roots {
        for key in [None, Some(&s.key), Some(&s.other)] {
            let (via, direct) = (format!("/{from}/a.iso"), format!("/{root}/iso/a.iso"));
            let tls = |path: &str| {
                let mut r = http.get(s.https(path));
                if let Some(k) = key {
                    r = r.bearer_auth(k);
                }
                r.send()
            };
            let want = tls(&direct).await.unwrap().status().as_u16();
            assert_eq!(
                tls(&via).await.unwrap().status().as_u16(),
                want,
                "https {via} {key:?}"
            );
            statuses.insert(want);
            let auth = key.map_or(String::new(), |k| format!("Authorization: Bearer {k}\r\n"));
            let plain = |path: &str| {
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n")
            };
            let want = raw(s.plain, &plain(&direct)).await.0;
            assert_eq!(
                raw(s.plain, &plain(&via)).await.0,
                want,
                "http {via} {key:?}"
            );
            statuses.insert(want);
        }
    }
    assert!(
        statuses.len() > 2,
        "the matrix admits and refuses: {statuses:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_serves_its_roots_only() {
    let s = seeded("hosts", |d| {
        d.hosts = vec![
            HostSpec {
                name: "repositories.example".into(),
                roots: vec!["product".into()],
            },
            HostSpec {
                name: "*".into(),
                roots: vec!["s3".into()],
            },
        ];
    });
    for (host, path, status) in [
        ("repositories.example", "/product/iso/a.iso", 200),
        ("Repositories.Example.:80", "/product/iso/a.iso", 200),
        ("other.example", "/product/iso/a.iso", 404),
        ("repositories.example", "/s3/iso/a.iso", 200),
        ("other.example", "/s3/iso/a.iso", 200),
        ("other.example", "/icons/folder.gif", 200),
    ] {
        let (got, _, _) = raw(s.plain, &get(path, host)).await;
        assert_eq!(got, status, "{host} {path}");
    }
    // the absolute form's authority is the host
    let req = "GET http://repositories.example/product/iso/a.iso HTTP/1.1\r\n\
               Host: other.example\r\nConnection: close\r\n\r\n";
    assert_eq!(raw(s.plain, req).await.0, 200);
    // a request must name one host
    let req = "GET /product/iso/a.iso HTTP/1.1\r\nHost: repositories.example\r\n\
               Host: other.example\r\nConnection: close\r\n\r\n";
    assert_eq!(raw(s.plain, req).await.0, 400);
    // HTTP/1.0 without one sees the `*` entry's roots
    let req = "GET /s3/iso/a.iso HTTP/1.0\r\n\r\n";
    assert_eq!(raw(s.plain, req).await.0, 200);
    let req = "GET /product/iso/a.iso HTTP/1.0\r\n\r\n";
    assert_eq!(raw(s.plain, req).await.0, 404);
}

/// Neither the registry's own listener nor any credential of the registry reads a
/// publication root's files; a root named `s3` is a root on the listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_registry_listener_serves_no_publication_root() {
    let s = seeded("registry", |_| {});
    let registry = spawn_registry(Arc::clone(&s.state));
    for path in [
        "/product/iso/a.iso",
        "/secret/iso/a.iso",
        "/s3/iso/a.iso",
        "/icons/folder.gif",
    ] {
        let (status, _, body) = raw(registry, &get(path, "localhost")).await;
        assert_ne!(status, 200, "{path}");
        assert_ne!(body.as_slice(), A_BYTES, "{path}");
    }
    let (status, _, body) = raw(s.plain, &get("/s3/iso/a.iso", "localhost")).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
}

/// Reuse the store from `s` with shared-secret authentication.
fn with_auth(s: &Served, auth: vk_registry::auth::Auth) -> Arc<ServerState> {
    Arc::new(ServerState {
        store: Arc::clone(&s.state.store),
        upstreams: vec![],
        locks: LockManager::new(),
        auth: Authenticator::Shared(auth),
        tls: None,
        s3: true,
        tokens: Default::default(),
        handover: Default::default(),
    })
}

fn get_as(path: &str, authorization: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {authorization}\r\n\
         Connection: close\r\n\r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_is_off_unless_configured() {
    let s = seeded("public-off", |_| {});
    let registry = spawn_registry(Arc::clone(&s.state));
    let (status, _, body) = raw(registry, &get("/public/anon/iso/a.iso", "localhost")).await;
    assert_eq!(status, 404);
    assert_ne!(body.as_slice(), A_BYTES);
    // With public off, the registry applies its usual authentication to /public.
    let auth = vk_registry::auth::Auth::Bearer {
        token: "t0ken".into(),
    };
    let gated = spawn_registry(with_auth(&s, auth));
    let (status, _, _) = raw(gated, &get("/public/anon/iso/a.iso", "localhost")).await;
    assert_eq!(status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_takes_hosts_but_no_alias() {
    let s = seeded("public-hosts", |d| {
        d.public = true;
        d.hosts = vec![HostSpec {
            name: "repositories.example".into(),
            roots: vec!["anon".into()],
        }];
        d.aliases = vec![vk_registry::artifacts::dist::Alias {
            from: "a".into(),
            root: "anon".into(),
            top: Some("iso".into()),
        }];
    });
    let registry = spawn_registry(Arc::clone(&s.state));
    for (host, path, status) in [
        ("repositories.example", "/public/anon/iso/a.iso", 200),
        ("other.example", "/public/anon/iso/a.iso", 404),
        ("repositories.example", "/public/a/a.iso", 404),
    ] {
        let (got, _, _) = raw(registry, &get(path, host)).await;
        assert_eq!(got, status, "{host} {path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_serves_the_roots_on_the_registry_listener() {
    let s = seeded("public", |d| d.public = true);
    let auth = vk_registry::auth::Auth::Bearer {
        token: "t0ken".into(),
    };
    let registry = spawn_registry(with_auth(&s, auth));
    // Anonymous roots need no credentials.
    let (status, headers, body) = raw(registry, &get("/public/anon/iso/a.iso", "localhost")).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
    assert_eq!(header(&headers, "cache-control"), Some("no-cache"));
    // The registry challenges requests for a key root without the shared secret.
    let (status, headers, _) = raw(registry, &get("/public/secret/iso/a.iso", "localhost")).await;
    assert_eq!(status, 401);
    assert!(header(&headers, "www-authenticate").is_some());
    let (status, headers, body) = raw(
        registry,
        &get_as("/public/secret/iso/a.iso", "Bearer t0ken"),
    )
    .await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
    assert_eq!(header(&headers, "cache-control"), Some("private, no-cache"));
    // Distribution keys work only on the distribution listener.
    let as_key = format!("Bearer {}", s.key);
    let (status, _, _) = raw(registry, &get_as("/public/secret/iso/a.iso", &as_key)).await;
    assert_eq!(status, 401);
    // Redirects, listings and icons keep the /public prefix.
    let (status, headers, _) = raw(registry, &get("/public/anon/iso/d", "localhost")).await;
    assert_eq!(
        (status, header(&headers, "location")),
        (301, Some("/public/anon/iso/d/"))
    );
    let (status, _, body) = raw(registry, &get("/public/anon/iso/", "localhost")).await;
    assert_eq!(status, 200);
    let html = String::from_utf8(body).unwrap();
    assert!(html.contains("Index of /public/anon/iso"), "{html}");
    assert!(html.contains("src=\"/public/icons/folder.gif\""), "{html}");
    let (status, _, _) = raw(registry, &get("/public/icons/folder.gif", "localhost")).await;
    assert_eq!(status, 200);
    let (status, _, body) = raw(registry, &get("/public/anon/", "localhost")).await;
    assert_eq!(status, 200);
    assert!(String::from_utf8(body).unwrap().contains("href=\"iso/\""));
    // /public serves the index, roots and icons. Capabilities keep their own route.
    for path in ["/public/c/x/a.iso", "/public/nope/iso/a.iso"] {
        let (status, _, _) = raw(registry, &get(path, "localhost")).await;
        assert_eq!(status, 404, "{path}");
    }
    // The distribution listener still serves the original paths.
    let (status, _, body) = raw(s.plain, &get("/s3/iso/a.iso", "localhost")).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
}

/// The names an index lists, from its JSON.
fn listed(body: &[u8]) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap();
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_index_lists_the_roots_a_request_reads() {
    let s = seeded("index", |d| d.public = true);
    let auth = vk_registry::auth::Auth::Bearer {
        token: "t0ken".into(),
    };
    let registry = spawn_registry(with_auth(&s, auth));
    let json = ("Accept", "application/json");
    // Anonymous requests see the anonymous roots, and the key root only with the secret.
    let (status, headers, body) = raw(registry, &get_with("/public/", &[json])).await;
    assert_eq!(status, 200);
    assert_eq!(listed(&body), ["anon", "product", "s3"]);
    assert_eq!(header(&headers, "cache-control"), Some("no-cache"));
    let (status, headers, body) = raw(
        registry,
        &get_with("/public/", &[json, ("Authorization", "Bearer t0ken")]),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(listed(&body), ["anon", "product", "s3", "secret"]);
    assert_eq!(header(&headers, "cache-control"), Some("private, no-cache"));
    // Names only: the index reads nothing of the store.
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        v["entries"][0],
        serde_json::json!({"name": "anon", "kind": "dir"})
    );
    // The page links each root under /public, and /public itself redirects to it.
    let (status, _, body) = raw(registry, &get("/public/", "localhost")).await;
    assert_eq!(status, 200);
    let html = String::from_utf8(body).unwrap();
    assert!(html.contains("Index of /public/"), "{html}");
    assert!(html.contains("href=\"anon/\""), "{html}");
    assert!(!html.contains("secret"), "{html}");
    let (status, headers, _) = raw(registry, &get("/public?x=1", "localhost")).await;
    assert_eq!(
        (status, header(&headers, "location")),
        (301, Some("/public/?x=1"))
    );
    // HEAD and conditions apply as to any listing.
    let (_, headers, _) = raw(registry, &get("/public/", "localhost")).await;
    let etag = header(&headers, "etag").unwrap().to_string();
    let (status, _, _) = raw(registry, &get_with("/public/", &[("If-None-Match", &etag)])).await;
    assert_eq!(status, 304);
    let head = "HEAD /public/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let (status, _, body) = raw(registry, head).await;
    assert_eq!((status, body.len()), (200, 0));
    // The distribution listener lists what it would serve: over plain HTTP the `http`
    // roots, over HTTPS the key root only with a key that reads it.
    let as_key = format!("Bearer {}", s.key);
    let (status, headers, body) =
        raw(s.plain, &get_with("/", &[json, ("Authorization", &as_key)])).await;
    assert_eq!(status, 200);
    assert_eq!(listed(&body), ["product", "s3"]);
    assert_eq!(header(&headers, "cache-control"), Some("no-cache"));
    let http = s.client();
    for (key, want, cache) in [
        (None, vec!["anon", "product", "s3"], "no-cache"),
        (Some(&s.other), vec!["anon", "product", "s3"], "no-cache"),
        (
            Some(&s.key),
            vec!["anon", "product", "s3", "secret"],
            "private, no-cache",
        ),
    ] {
        let mut req = http.get(s.https("/")).header("Accept", "application/json");
        if let Some(k) = key {
            req = req.bearer_auth(k);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), 200);
        let h = resp.headers();
        assert_eq!(h["cache-control"], cache, "{key:?}");
        assert_eq!(h["vary"], "Accept");
        assert_eq!(listed(&resp.bytes().await.unwrap()), want);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_index_lists_only_the_roots_a_host_serves() {
    let s = seeded("index-hosts", |d| {
        d.public = true;
        d.hosts = vec![HostSpec {
            name: "repositories.example".into(),
            roots: vec!["anon".into()],
        }];
    });
    let registry = spawn_registry(Arc::clone(&s.state));
    for (host, want) in [
        ("repositories.example", vec!["anon"]),
        ("other.example", vec![]),
    ] {
        let request = format!(
            "GET /public/ HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
             Connection: close\r\n\r\n"
        );
        let (status, _, body) = raw(registry, &request).await;
        assert_eq!(status, 200, "{host}");
        assert_eq!(listed(&body), want, "{host}");
        let (status, _, body) = raw(s.plain, &request.replace("/public/", "/")).await;
        assert_eq!(status, 200, "{host}");
        assert!(listed(&body).is_empty(), "{host}: anon takes no plain HTTP");
    }
}

/// Reuse the store from `s` with a fresh accounts database.
fn with_accounts(s: &Served, tag: &str) -> Arc<ServerState> {
    use vk_registry::config::{AuthMode, OidcSpec};
    let _ = vk_tls::install_default();
    let dir = tmp(tag);
    let secret = dir.join("oidc-secret");
    std::fs::write(&secret, "s3cr3t\n").unwrap();
    let mut cfg =
        vk_registry::ServerConfig::local("127.0.0.1:5000".parse().unwrap(), dir.join("store"));
    cfg.mode = AuthMode::Accounts;
    cfg.oidc = Some(OidcSpec {
        issuer: "https://login.example.com".into(),
        client_id: "vk-registry".into(),
        client_secret_file: secret,
        public_url: "https://registry.internal".into(),
    });
    let accounts = cfg.into_state().unwrap();
    Arc::new(ServerState {
        store: Arc::clone(&s.state.store),
        ..accounts
    })
}

fn get_with(path: &str, headers: &[(&str, &str)]) -> String {
    let mut out = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_reads_key_roots_with_the_accounts_credentials() {
    use vk_registry::accounts::{Action, EmailUpdate, Scope};
    let s = seeded("public-accounts", |d| d.public = true);
    let state = with_accounts(&s, "public-accounts-db");
    let vk_registry::Authenticator::Accounts { db, .. } = &state.auth else {
        unreachable!()
    };
    let user = db
        .upsert_user("https://issuer", "plain", EmailUpdate::Keep, None)
        .unwrap();
    let session = db
        .create_session(&user.id, Duration::from_secs(3600))
        .unwrap();
    let key = |pattern: &str| {
        let scope = Scope {
            action: Action::Read,
            repo_pattern: pattern.into(),
        };
        db.create_api_key(Some(&user.id), pattern, &[scope], None)
            .unwrap()
            .1
    };
    let (root_key, top_key, other_key) = (
        key("publish/secret/*"),
        key("publish/secret/iso"),
        key("publish/anon/*"),
    );
    let registry = spawn_registry(Arc::clone(&state));
    let file = "/public/secret/iso/a.iso";
    let status = |path: &'static str, headers: Vec<(&'static str, String)>| {
        let headers: Vec<(&str, String)> = headers;
        async move {
            let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            raw(registry, &get_with(path, &h)).await
        }
    };
    let cookie = format!("__Host-vk_session={session}");
    let bearer = |k: &str| format!("Bearer {k}");
    // Sessions cover every root. A key for one top directory cannot list its root.
    let (code, _, body) = status(file, vec![("Cookie", cookie.clone())]).await;
    assert_eq!((code, body.as_slice()), (200, A_BYTES));
    for (k, root_listing) in [(&root_key, 200), (&top_key, 404)] {
        let (code, _, body) = status(file, vec![("Authorization", bearer(k))]).await;
        assert_eq!((code, body.as_slice()), (200, A_BYTES));
        let (code, _, _) = status("/public/secret/", vec![("Authorization", bearer(k))]).await;
        assert_eq!(code, root_listing);
    }
    // The index lists a key root for a session and a key that reads the root, not for a
    // key that reads one of its top directories or another root.
    let json = || ("Accept", "application/json".to_string());
    for (credential, secret) in [
        (("Cookie", cookie.clone()), true),
        (("Authorization", bearer(&root_key)), true),
        (("Authorization", bearer(&top_key)), false),
        (("Authorization", bearer(&other_key)), false),
    ] {
        let (code, _, body) = status("/public/", vec![json(), credential.clone()]).await;
        assert_eq!(code, 200);
        let names = listed(&body);
        assert_eq!(
            names.contains(&"secret".to_string()),
            secret,
            "{credential:?}"
        );
        assert!(names.contains(&"anon".to_string()));
    }
    // Out-of-scope roots and sibling directories look absent.
    let (code, _, _) = status(file, vec![("Authorization", bearer(&other_key))]).await;
    assert_eq!(code, 404);
    let (code, _, _) = status(
        "/public/secret/other/x",
        vec![("Authorization", bearer(&top_key))],
    )
    .await;
    assert_eq!(code, 404);
    // Anonymous roots need no credentials.
    let (code, _, body) = status("/public/anon/iso/a.iso", vec![]).await;
    assert_eq!((code, body.as_slice()), (200, A_BYTES));
    // Without credentials, browsers get a login redirect with a return path.
    // Other clients get a challenge.
    let (code, headers, _) = status(file, vec![("Accept", "text/html".into())]).await;
    assert_eq!(code, 302);
    assert_eq!(
        header(&headers, "location"),
        Some("/login?target=%2Fpublic%2Fsecret%2Fiso%2Fa.iso")
    );
    let (code, headers, _) = status(file, vec![]).await;
    assert_eq!(code, 401);
    assert!(
        header(&headers, "www-authenticate")
            .unwrap()
            .starts_with("Basic")
    );
    // Unknown keys count as missing credentials. Hub tokens are forbidden.
    let (code, _, _) = status(file, vec![("Authorization", bearer("vkr_bogus"))]).await;
    assert_eq!(code, 401);
    let (code, _, _) = status(file, vec![("Authorization", bearer("vkt_x"))]).await;
    assert_eq!(code, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_without_a_shared_secret_serves_anonymous_roots_only() {
    let s = seeded("public-open", |d| d.public = true);
    let registry = spawn_registry(Arc::clone(&s.state));
    let (status, _, body) = raw(registry, &get("/public/anon/iso/a.iso", "localhost")).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
    let (status, headers, key_root) =
        raw(registry, &get("/public/secret/iso/a.iso", "localhost")).await;
    assert_eq!(status, 404);
    assert!(header(&headers, "www-authenticate").is_none());
    // The response body also matches a missing root.
    let (_, _, missing) = raw(registry, &get("/public/nope/iso/a.iso", "localhost")).await;
    assert_eq!(key_root, missing);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_takes_basic_ranges_head_snapshots_and_pins() {
    let s = seeded("public-more", |d| d.public = true);
    let auth = vk_registry::auth::Auth::Basic {
        user: "ci".into(),
        pass: "pw".into(),
    };
    let registry = spawn_registry(with_auth(&s, auth));
    // "ci:pw"
    let basic = "Basic Y2k6cHc=";
    let (status, _, body) = raw(registry, &get_as("/public/secret/iso/a.iso", basic)).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
    let (status, _, body) = raw(
        registry,
        &get_with("/public/anon/iso/a.iso", &[("Range", "bytes=3-6")]),
    )
    .await;
    assert_eq!((status, body.as_slice()), (206, &A_BYTES[3..7]));
    let head = "HEAD /public/anon/iso/a.iso HTTP/1.1\r\nHost: localhost\r\n\
                Connection: close\r\n\r\n";
    let (status, headers, body) = raw(registry, head).await;
    assert_eq!(status, 200);
    assert_eq!(header(&headers, "content-length"), Some("12"));
    assert!(body.is_empty());
    // The JSON listing's pinned tree is readable under /public.
    let (status, _, body) = raw(
        registry,
        &get_with("/public/anon/iso/", &[("Accept", "application/json")]),
    )
    .await;
    assert_eq!(status, 200);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let pinned = json["pinned"].as_str().unwrap().to_string();
    assert!(pinned.starts_with("/public/anon/iso/@sha256:"), "{pinned}");
    let (status, _, body) = raw(registry, &get(&format!("{pinned}a.iso"), "localhost")).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
    // Repeated slashes collapse. Even a well-formed capability gets 404 here.
    let (status, _, body) = raw(registry, &get("/public//anon//iso/a.iso", "localhost")).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
    let handle = format!("vkc_{GITLAB}_7_100_{}", "b".repeat(64));
    let (status, _, _) = raw(
        registry,
        &get(&format!("/public/c/{handle}/a.iso"), "localhost"),
    )
    .await;
    assert_eq!(status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_file_is_gone_on_the_listener() {
    let s = seeded("revoked", |_| {});
    s.a.revoke(&sha256(A_BYTES), "e2e").unwrap().unwrap();
    let http = s.client();
    for path in ["/product/iso/a.iso", "/product/iso/latest.iso"] {
        let resp = http.get(s.https(path)).send().await.unwrap();
        assert_eq!(resp.status(), 410, "{path}");
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-cache");
    }
    let resp = http
        .get(s.https("/product/iso/d/b.iso"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

/// A reader that stops reading a large body is disconnected once its connection makes no
/// progress for the stall limit, with what it held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_reader_is_dropped() {
    let s = serve("stall", |_| {});
    let chunk = vec![7u8; 4 << 20];
    let chunks: Vec<&[u8]> = (0..16).map(|_| chunk.as_slice()).collect();
    let big = stored(&s.a, &chunks);
    let total = 16 * chunk.len();
    publish(&s.a, "product", "big", &[("f", &big, 1)], &[]);
    s.a.dist().unwrap().set_limits(Limits {
        pace: Pace {
            stall: Duration::from_secs(1),
            min: MIN_PROGRESS,
        },
        ..Limits::default()
    });
    let mut conn = tokio::net::TcpStream::connect(s.plain).await.unwrap();
    conn.write_all(get("/product/big/f", "localhost").as_bytes())
        .await
        .unwrap();
    // The answer has begun, so its body holds a slot. Read nothing more until the server
    // has given up on the connection, which gives the slot back.
    let head = read_status(&mut conn).await;
    let all = vk_registry::artifacts::dist::BODY_SLOTS;
    until("the body slot was kept", || {
        s.a.hold_body_slots(all, None).is_some()
    })
    .await;
    let (read, got) = read_until_closed(&mut conn, 1 << 20, Duration::ZERO).await;
    assert!(read.is_ok(), "the connection was not closed");
    assert!(head + got < total, "the whole body arrived: {}", head + got);
}

/// A reader that keeps reading, but too little per stall limit, is disconnected too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trickling_reader_is_dropped() {
    let s = serve("trickle", |_| {});
    let chunk = vec![7u8; 4 << 20];
    let chunks: Vec<&[u8]> = (0..16).map(|_| chunk.as_slice()).collect();
    let big = stored(&s.a, &chunks);
    let total = 16 * chunk.len();
    publish(&s.a, "product", "big", &[("f", &big, 1)], &[]);
    s.a.dist().unwrap().set_limits(Limits {
        pace: Pace {
            stall: Duration::from_secs(1),
            min: 4 << 20,
        },
        ..Limits::default()
    });
    let mut conn = tokio::net::TcpStream::connect(s.plain).await.unwrap();
    conn.write_all(get("/product/big/f", "localhost").as_bytes())
        .await
        .unwrap();
    // 64 KiB every 100 ms: progress all along, at a sixth of the pace asked.
    let head = read_status(&mut conn).await;
    let (read, got) = read_until_closed(&mut conn, 64 << 10, Duration::from_millis(100)).await;
    assert!(read.is_ok(), "the connection was not closed");
    assert!(head + got < total, "the whole body arrived: {}", head + got);
}

/// Read the start of `conn`'s answer, checked to be a 200: its length.
async fn read_status(conn: &mut tokio::net::TcpStream) -> usize {
    let mut start = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(60), conn.read_exact(&mut start))
        .await
        .expect("no answer")
        .unwrap();
    assert_eq!(
        &start,
        b"HTTP/1.1 200",
        "{}",
        String::from_utf8_lossy(&start)
    );
    start.len()
}

/// Poll `ready` until it holds, failing with `what` past a minute.
async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while !ready() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Read `conn` until it closes, `size` bytes at a time with `pause` after each read, for 60
/// seconds at most: whether it closed, and the bytes read.
async fn read_until_closed(
    conn: &mut tokio::net::TcpStream,
    size: usize,
    pause: Duration,
) -> (Result<(), tokio::time::error::Elapsed>, usize) {
    let mut got = 0usize;
    let mut buf = vec![0u8; size];
    let read = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match conn.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
            tokio::time::sleep(pause).await;
        }
    })
    .await;
    (read, got)
}

/// Every body slot taken, the next download is turned away at once, while a HEAD and a
/// revalidation, which send no body, still answer. The 503 body distinguishes an
/// immediate body-slot refusal from a read-slot timeout after `READ_WAIT`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodies_take_a_slot_or_are_turned_away() {
    let s = seeded("bodies", |_| {});
    let held =
        s.a.hold_body_slots(vk_registry::artifacts::dist::BODY_SLOTS, None)
            .unwrap();
    let http = s.client();
    let url = s.https("/product/iso/a.iso");
    let resp = http.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers().get("retry-after").unwrap(), "1");
    let said = resp.text().await.unwrap();
    assert!(said.contains(NO_BODY_SLOT), "{said}");
    assert_eq!(http.head(&url).send().await.unwrap().status(), 200);
    let etag = format!("\"{}\"", sha256(A_BYTES));
    let resp = http
        .get(&url)
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 304);
    // Downloads turned away hold no read slot: with more of them at once than there are
    // read slots, a HEAD and a revalidation sent meanwhile still answer at once.
    let turned: Vec<_> = (0..vk_registry::artifacts::dist::READ_SLOTS + 8)
        .map(|_| {
            let (http, url) = (http.clone(), url.clone());
            tokio::spawn(async move {
                let resp = http.get(&url).send().await.unwrap();
                (resp.status(), resp.text().await.unwrap())
            })
        })
        .collect();
    let head = http.head(&url).send();
    let revalidated = http.get(&url).header("if-none-match", &etag).send();
    let (head, revalidated) = tokio::join!(head, revalidated);
    assert_eq!(head.unwrap().status(), 200);
    assert_eq!(revalidated.unwrap().status(), 304);
    for t in turned {
        let (status, said) = t.await.unwrap();
        assert_eq!(status, 503);
        assert!(said.contains(NO_BODY_SLOT), "{said}");
    }
    drop(held);
    assert_eq!(http.get(&url).send().await.unwrap().status(), 200);
}

/// What a download turned away for want of a body slot is told.
const NO_BODY_SLOT: &str = "too many downloads at once";

/// One client address holds at most its share of the body slots: past it, its next download
/// is turned away while another address's is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_holds_its_share_of_the_body_slots() {
    use vk_registry::artifacts::dist::{BODY_SLOTS, BODY_SLOTS_PER_CLIENT_SHARE};
    let s = seeded("share", |_| {});
    let local: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let share = BODY_SLOTS / BODY_SLOTS_PER_CLIENT_SHARE;
    let held = s.a.hold_body_slots(share, Some(local)).unwrap();
    assert!(s.a.hold_body_slots(1, Some(local)).is_none());
    let from = |ip: &str| {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        let addr = s.plain;
        async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(SocketAddr::new(ip, 0)).unwrap();
            let mut conn = socket.connect(addr).await.unwrap();
            conn.write_all(get("/product/iso/a.iso", "localhost").as_bytes())
                .await
                .unwrap();
            let mut out = Vec::new();
            conn.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out[..12]).to_string()
        }
    };
    assert_eq!(from("127.0.0.1").await, "HTTP/1.1 503");
    assert_eq!(from("127.0.0.2").await, "HTTP/1.1 200");
    drop(held);
    assert_eq!(from("127.0.0.1").await, "HTTP/1.1 200");
}

/// A connection refused at the per-client cap is answered as a capability URL's answers
/// are: never stored, no referrer, and no challenge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_connection_keeps_capability_privacy() {
    let s = seeded("refusal", |d| {
        d.max_connections = 4;
        d.max_connections_per_client = 1;
    });
    let _held = tokio::net::TcpStream::connect(s.plain).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (status, headers, _) = raw(s.plain, &get("/product/iso/a.iso", "localhost")).await;
    assert_eq!(status, 503);
    assert_eq!(header(&headers, "cache-control"), Some("private, no-store"));
    assert_eq!(header(&headers, "referrer-policy"), Some("no-referrer"));
    assert!(header(&headers, "www-authenticate").is_none());
}

/// The four-cell rows of an HTML listing: each row's href and its last cell.
fn listed_rows(html: &str) -> Vec<(String, String)> {
    html.lines()
        .filter(|l| l.starts_with("<tr><td"))
        .map(|l| {
            let href = l.split("href=\"").nth(1).unwrap();
            let href = &href[..href.find('"').unwrap()];
            let size = l.rsplit("<td align=\"right\">").next().unwrap();
            let size = size.strip_suffix("</td></tr>").unwrap();
            (href.to_string(), size.to_string())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_is_listed_as_html() {
    let s = seeded("html", |_| {});
    let http = s.client();
    let resp = http.get(s.https("/product/iso/")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let h = resp.headers().clone();
    assert_eq!(h["content-type"], "text/html; charset=utf-8");
    assert_eq!(
        h["content-security-policy"],
        "default-src 'none'; img-src 'self'"
    );
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["vary"], "Accept");
    assert_eq!(h["accept-ranges"], "bytes");
    assert!(h.get("last-modified").is_none());
    let body = resp.bytes().await.unwrap();
    assert_eq!(h["etag"], format!("\"{}\"", sha256(&body)).as_str());
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("<title>Index of /product/iso</title>"));
    // a link shows its target; the dangling one is left out
    assert_eq!(
        listed_rows(&html),
        [
            ("a.iso".to_string(), A_BYTES.len().to_string()),
            ("d/".to_string(), "  - ".to_string()),
            ("dl/".to_string(), "  - ".to_string()),
            ("latest.iso".to_string(), A_BYTES.len().to_string()),
        ]
    );
    assert!(html.contains(">2001-09-09 01:46<"));
    // every href answers relative to the page, and a directory's lists again
    for (href, _) in listed_rows(&html) {
        let resp = http
            .get(s.https(&format!("/product/iso/{href}")))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{href}");
    }
    let sub = http.get(s.https("/product/iso/dl/")).send().await.unwrap();
    let sub = sub.text().await.unwrap();
    assert!(sub.contains("<title>Index of /product/iso/dl</title>"));
    assert_eq!(
        listed_rows(&sub),
        [("b.iso".to_string(), B_BYTES.len().to_string())]
    );
    // the icons a page names
    for icon in ["/icons/folder.gif", "/icons/unknown.gif"] {
        let resp = http.get(s.https(icon)).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["content-type"], "image/gif");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_takes_ranges_and_conditions() {
    let s = seeded("listing-conditions", |_| {});
    let http = s.client();
    let url = s.https("/product/iso/");
    let full = http.get(&url).send().await.unwrap();
    let etag = full.headers()["etag"].to_str().unwrap().to_string();
    let full = full.bytes().await.unwrap();
    let resp = http
        .get(&url)
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 304);
    assert_eq!(resp.headers()["etag"], etag.as_str());
    let resp = http
        .get(&url)
        .header("range", "bytes=0-14")
        .header("if-range", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers()["content-range"],
        format!("bytes 0-14/{}", full.len()).as_str()
    );
    assert_eq!(resp.bytes().await.unwrap(), full.slice(0..15));
    // a date never validates a listing
    let resp = http
        .get(&url)
        .header("if-modified-since", "Fri, 31 Dec 9999 23:59:59 GMT")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // HEAD: the same headers, no body
    let resp = http.head(&url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["etag"], etag.as_str());
    assert_eq!(
        resp.headers()["content-length"],
        full.len().to_string().as_str()
    );
    // JSON is another representation: another tag
    let resp = http
        .get(&url)
        .header("accept", "application/json")
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_ne!(resp.headers()["etag"], etag.as_str());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_is_listed_as_json() {
    let s = seeded("json", |_| {});
    let http = s.client();
    let resp = http
        .get(s.https("/product/iso/"))
        .header("accept", "text/html;q=0.5, application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/json");
    assert!(resp.headers().get("content-security-policy").is_none());
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        (&v["root"], &v["top"], &v["path"]),
        (&"product".into(), &"iso".into(), &"".into())
    );
    let e = v["entries"].as_array().unwrap();
    let names: Vec<&str> = e.iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["a.iso", "d", "dl", "gone", "latest.iso"]);
    assert_eq!(e[0]["kind"], "file");
    assert_eq!(e[0]["size"], A_BYTES.len());
    assert_eq!(e[0]["sha256"], sha256(A_BYTES));
    assert_eq!(e[0]["mtime"], 1_000_000_000);
    assert_eq!(e[0]["date"], "2001-09-09T01:46:40Z");
    assert_eq!(
        e[0]["provenance"],
        serde_json::json!({ "source": "legacy" })
    );
    assert!(e[0].get("mode").is_none());
    assert_eq!(
        (&e[1]["kind"], &e[1]["entries"], &e[1]["size"]),
        (&"dir".into(), &1.into(), &B_BYTES.len().into())
    );
    assert!(e[1].get("provenance").is_none());
    assert_eq!(
        (&e[2]["kind"], &e[2]["target"], &e[2]["resolved"]),
        (&"link".into(), &"d".into(), &"dir".into())
    );
    assert_eq!(
        (&e[3]["dangling"], &e[3]["target"]),
        (&true.into(), &"nope".into())
    );
    assert_eq!(e[4]["resolved"], "file");
    assert_eq!(e[4]["sha256"], sha256(A_BYTES));
    // through a link, the listing names what was asked
    let v: serde_json::Value = http
        .get(s.https("/product/iso/dl/"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["path"], "dl");
    assert_eq!(v["entries"][0]["name"], "b.iso");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_answers_its_own_row() {
    let s = seeded("entry", |_| {});
    let http = s.client();
    let listing: serde_json::Value = http
        .get(s.https("/product/iso/"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for (i, name) in ["a.iso", "d", "dl", "gone", "latest.iso"]
        .iter()
        .enumerate()
    {
        let resp = http
            .get(s.https(&format!("/product/iso/{name}")))
            .header("accept", ENTRY_INFO)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{name}");
        assert_eq!(resp.headers()["content-type"], "application/json");
        assert_eq!(resp.headers()["vary"], "Accept");
        let row: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(row, listing["entries"][i], "{name}");
    }
    // below a link to a directory, and missing names
    let row: serde_json::Value = http
        .get(s.https("/product/iso/dl/b.iso"))
        .header("accept", ENTRY_INFO)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(row["name"], "b.iso");
    assert_eq!(row["provenance"], serde_json::json!({ "source": "legacy" }));
    for path in ["/product/iso/nope", "/product/iso/a.iso/x"] {
        let resp = http
            .get(s.https(path))
            .header("accept", ENTRY_INFO)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{path}");
    }
    // a wildcard never asks for it; on the top it is ignored
    let resp = http
        .get(s.https("/product/iso/a.iso"))
        .header("accept", "*/*")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()["content-type"], "application/octet-stream");
    let resp = http
        .get(s.https("/product/iso"))
        .header("accept", ENTRY_INFO)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 301);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_root_lists_its_tops() {
    let s = seeded("tops", |_| {});
    let a = stored(&s.a, &[b"x"]);
    publish(&s.a, "product", "repo", &[("x", &a, 5)], &[]);
    // a directory without a record is not a top
    std::fs::create_dir_all(s.a.root().join("repos/publish/product/empty")).unwrap();
    let http = s.client();
    let v: serde_json::Value = http
        .get(s.https("/product/"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["entries", "root"]);
    let e = v["entries"].as_array().unwrap();
    let names: Vec<&str> = e.iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["iso", "repo"]);
    assert_eq!(e[1]["kind"], "dir");
    assert_eq!((&e[1]["size"], &e[1]["entries"]), (&1.into(), &1.into()));
    assert!(e[1]["tree"].as_str().unwrap().starts_with("sha256:"));
    assert!(e[1].get("provenance").is_none() && e[1].get("date").is_none());
    let html = http.get(s.https("/product/")).send().await.unwrap();
    let html = html.text().await.unwrap();
    assert_eq!(
        listed_rows(&html)
            .into_iter()
            .map(|(h, _)| h)
            .collect::<Vec<_>>(),
        ["iso/", "repo/"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_past_its_caps_is_refused_but_files_are_served() {
    let s = seeded("caps", |_| {});
    let http = s.client();
    let mut limits = Limits::default();
    limits.listing.entries = 2;
    s.a.dist().unwrap().set_limits(limits);
    for (path, accept) in [
        ("/product/iso/", "text/html"),
        ("/product/iso/", "application/json"),
    ] {
        let resp = http
            .get(s.https(path))
            .header("accept", accept)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 501, "{path} {accept}");
    }
    let resp = http
        .get(s.https("/product/iso/a.iso"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // a root with more tops than a listing shows, counted before any record is read
    let x = stored(&s.a, &[b"x"]);
    for top in ["more", "most"] {
        publish(&s.a, "product", top, &[("x", &x, 5)], &[]);
    }
    let resp = http.get(s.https("/product/")).send().await.unwrap();
    assert_eq!(resp.status(), 501);
    // past the set budget, rows go without provenance and the entry still answers it
    let mut limits = Limits::default();
    limits.listing.sets = 0;
    s.a.dist().unwrap().set_limits(limits);
    let v: serde_json::Value = http
        .get(s.https("/product/iso/"))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["provenance_partial"], true);
    assert!(v["entries"][0].get("provenance").is_none());
    let row: serde_json::Value = http
        .get(s.https("/product/iso/a.iso"))
        .header("accept", ENTRY_INFO)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(row["provenance"], serde_json::json!({ "source": "legacy" }));
    // a body past its cap is refused too
    let mut limits = Limits::default();
    limits.listing.rendered = 100;
    s.a.dist().unwrap().set_limits(limits);
    let resp = http.get(s.https("/product/iso/")).send().await.unwrap();
    assert_eq!(resp.status(), 501);
    // and a listing out of time is turned away for now
    s.a.dist().unwrap().set_limits(Limits {
        resolve: Duration::ZERO,
        ..Limits::default()
    });
    let resp = http.get(s.https("/product/iso/")).send().await.unwrap();
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.headers()["retry-after"], "1");
    let resp = http.get(s.https("/product/")).send().await.unwrap();
    assert_eq!(resp.status(), 503);
}

/// A job of pipeline `pipeline` on branch `branch` of project 7.
fn job(pipeline: u64, branch: &str) -> vk_hub_proto::token::CiClaims {
    vk_hub_proto::token::CiClaims {
        gitlab: GITLAB.into(),
        project_id: 7,
        ref_type: Some(vk_hub_proto::job::RefType::Branch),
        git_ref: branch.into(),
        sha: Some("ab".repeat(20)),
        before_sha: None,
        protected: false,
        pipeline,
        source: None,
        job_id: pipeline * 10,
        job_name: "build".into(),
    }
}

/// `files` (path, bytes) staged by `ci`'s pipeline and published by it into `<root>:<top>`
/// in one batch: the tree it made.
fn publish_as(
    a: &Artifacts,
    root: &str,
    top: &str,
    ci: &vk_hub_proto::token::CiClaims,
    files: &[(&str, &[u8])],
) -> String {
    use vk_registry::artifacts::batch::{Op, Writer};
    let staging = Staging {
        gitlab: ci.gitlab.clone(),
        project_id: ci.project_id,
        pipeline: ci.pipeline,
    };
    let ops: Vec<Op> = files
        .iter()
        .map(|(path, bytes)| {
            let d = format!("sha256:{}", sha256(bytes));
            a.put_chunk(&staging, &d, bytes).unwrap().unwrap();
            let file = a.complete_file(&staging, &[d], &[]).unwrap().unwrap();
            Op::Replace {
                path: path.to_string(),
                source: format!("file:{}", file.digest),
            }
        })
        .collect();
    let grants = [vk_hub_proto::token::DirGrant {
        dir: format!("{root}:{top}/"),
        owned: None,
        via: None,
        trust: Vec::new(),
    }];
    let writer = Writer::Job {
        ci,
        grants: &grants,
        delegation: None,
        receiving: None,
    };
    let dir = Directory::Publish {
        root: root.into(),
        top: top.into(),
    };
    a.apply(&dir, "", &ops, &writer, None)
        .unwrap()
        .unwrap()
        .tree
        .unwrap()
}

async fn dir_info(s: &Served, path: &str) -> (u16, serde_json::Value) {
    let resp = s
        .client()
        .get(s.https(path))
        .header("accept", DIR_INFO)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    if status != 200 {
        return (status, serde_json::Value::Null);
    }
    assert_eq!(resp.headers()["content-type"], DIR_INFO);
    (status, resp.json().await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_tells_its_tree_and_pin() {
    let s = serve("dir-info", |_| {});
    let v1 = publish_as(
        &s.a,
        "product",
        "repo",
        &job(10, "main"),
        &[("dists/Release", b"r1"), ("pool/p", b"p1")],
    );
    let v2 = publish_as(
        &s.a,
        "product",
        "repo",
        &job(20, "dev"),
        &[("dists/Release", b"r2")],
    );
    let (status, info) = dir_info(&s, "/product/repo/dists/").await;
    assert_eq!(status, 200);
    assert_eq!(info["root"], "product");
    assert_eq!(info["top"], "repo");
    assert_eq!(info["path"], "dists");
    assert_eq!(info["tree"], v2.as_str());
    assert_eq!(info["current"], true);
    let pinned = format!("/product/repo/@{v2}/dists/");
    assert_eq!(info["pinned"], pinned.as_str());
    assert!(info.get("published").is_none());
    // the last publication of a ref, superseded or current
    let (status, info) = dir_info(&s, "/product/repo/dists/?ref=main&project=7").await;
    assert_eq!(status, 200);
    let p = &info["published"];
    assert_eq!(p["tree"], v1.as_str());
    assert_eq!(p["current"], false);
    assert_eq!(p["ref"], "refs/heads/main");
    assert_eq!((&p["project_id"], &p["pipeline"]), (&7.into(), &10.into()));
    let remaining = p["remaining"].as_u64().unwrap();
    assert!(
        remaining > 23 * 3600 && remaining <= 24 * 3600,
        "{remaining}"
    );
    assert_eq!(
        p["expires"].as_u64().unwrap(),
        p["superseded"].as_u64().unwrap() + 24 * 3600
    );
    let v1_pin = format!("/product/repo/@{v1}/dists/");
    assert_eq!(p["pinned"], v1_pin.as_str());
    let (status, info) = dir_info(&s, "/product/repo/?ref=refs/heads/dev&project=7").await;
    assert_eq!(status, 200);
    assert_eq!(info["published"]["tree"], v2.as_str());
    assert_eq!(info["published"]["current"], true);
    // no publication of a ref, or the path not a directory in it: no member
    for query in ["ref=other&project=7", "ref=main&project=8"] {
        let (status, info) = dir_info(&s, &format!("/product/repo/?{query}")).await;
        assert_eq!(status, 200);
        assert!(info.get("published").is_none(), "{query}");
    }
    let v3 = publish_as(
        &s.a,
        "product",
        "repo",
        &job(30, "next"),
        &[("next/x", b"x")],
    );
    let (status, info) = dir_info(&s, "/product/repo/next/?ref=main&project=7").await;
    assert_eq!(status, 200);
    assert_eq!(info["tree"], v3.as_str());
    assert!(info.get("published").is_none());
    // a malformed question
    for query in [
        "ref=main",
        "ref=main&project=x",
        "ref=main&project=7&gitlab=no",
    ] {
        let (status, _) = dir_info(&s, &format!("/product/repo/?{query}")).await;
        assert_eq!(status, 400, "{query}");
    }
    // the pinned tree reads as it was, and says so
    let http = s.client();
    let resp = http
        .get(s.https(&format!("{v1_pin}Release")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()[TREE_HEADER], v1.as_str());
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"r1");
    let resp = http
        .get(s.https("/product/repo/dists/Release"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.headers()[TREE_HEADER], v3.as_str());
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"r2");
    let (status, info) = dir_info(&s, &v1_pin).await;
    assert_eq!(status, 200);
    assert_eq!(
        (&info["tree"], &info["current"]),
        (&v1.as_str().into(), &false.into())
    );
    assert!(info["remaining"].as_u64().unwrap() > 0);
    let listed: serde_json::Value = http
        .get(s.https(&v1_pin))
        .header("accept", "application/json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["pinned"], v1_pin.as_str());
    assert_eq!(listed["current"], false);
    assert_eq!(listed["entries"][0]["name"], "Release");
    // the current tree by its digest, and digests it never held or no longer does
    let resp = http
        .get(s.https(&format!("/product/repo/@{v3}/next/x")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let unknown = format!("sha256:{}", "0".repeat(64));
    for path in [
        format!("/product/repo/@{unknown}/dists/Release"),
        format!("/product/iso/@{v1}/dists/Release"),
    ] {
        let resp = http.get(s.https(&path)).send().await.unwrap();
        assert_eq!(resp.status(), 404, "{path}");
        assert!(resp.headers().get(TREE_HEADER).is_none());
    }
    // a redirect under a pin keeps it
    let resp = http
        .get(s.https(&format!("/product/repo/@{v1}/dists")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 301);
    assert_eq!(resp.headers()["location"], v1_pin.as_str());
    assert_eq!(resp.headers()[TREE_HEADER], v1.as_str());
    // the root listing names no tree in a header
    let resp = http.get(s.https("/product/")).send().await.unwrap();
    assert!(resp.headers().get(TREE_HEADER).is_none());
}

/// GET and HEAD name the same tree, for a file, a listing and a directory's description,
/// by name and under a pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_and_head_name_the_same_tree() {
    let s = serve("tree-head", |_| {});
    let v1 = publish_as(&s.a, "product", "repo", &job(10, "main"), &[("d/f", b"1")]);
    let v2 = publish_as(&s.a, "product", "repo", &job(20, "main"), &[("d/f", b"2")]);
    let http = s.client();
    for (path, accept, tree) in [
        ("/product/repo/d/f".to_string(), "*/*", &v2),
        ("/product/repo/d/".into(), "text/html", &v2),
        ("/product/repo/d/".into(), "application/json", &v2),
        ("/product/repo/d/".into(), DIR_INFO, &v2),
        ("/product/repo/d".into(), "*/*", &v2),
        (format!("/product/repo/@{v1}/d/f"), "*/*", &v1),
        (format!("/product/repo/@{v1}/d/"), DIR_INFO, &v1),
    ] {
        let get = http
            .get(s.https(&path))
            .header("accept", accept)
            .send()
            .await
            .unwrap();
        let head = http
            .head(s.https(&path))
            .header("accept", accept)
            .send()
            .await
            .unwrap();
        assert_eq!(get.status(), head.status(), "{path} {accept}");
        assert_eq!(get.headers()[TREE_HEADER], tree.as_str(), "{path} {accept}");
        assert_eq!(
            head.headers().get(TREE_HEADER),
            get.headers().get(TREE_HEADER),
            "{path} {accept}"
        );
        // a superseded tree's description counts its time down: its tag may move between
        if !(accept == DIR_INFO && tree == &v1) {
            assert_eq!(head.headers().get("etag"), get.headers().get("etag"));
        }
    }
}

/// A directory's description takes a range and conditions as a file does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_description_takes_ranges_and_conditions() {
    let s = serve("dir-info-range", |_| {});
    let v1 = publish_as(&s.a, "product", "repo", &job(10, "main"), &[("d/f", b"1")]);
    let http = s.client();
    let url = s.https("/product/repo/d/");
    let ask = |headers: &[(&str, &str)]| {
        let mut r = http.get(&url).header("accept", DIR_INFO);
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.send()
    };
    let whole = ask(&[]).await.unwrap();
    assert_eq!(whole.status(), 200);
    let etag = whole.headers()["etag"].to_str().unwrap().to_string();
    let body = whole.bytes().await.unwrap();
    let resp = ask(&[("range", "bytes=0-0")]).await.unwrap();
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.headers()[TREE_HEADER], v1.as_str());
    assert_eq!(
        resp.headers()["content-range"],
        format!("bytes 0-0/{}", body.len()).as_str()
    );
    assert_eq!(resp.bytes().await.unwrap().as_ref(), &body[..1]);
    let resp = ask(&[("range", "bytes=100000-")]).await.unwrap();
    assert_eq!(resp.status(), 416);
    assert_eq!(
        resp.headers()["content-range"],
        format!("bytes */{}", body.len()).as_str()
    );
    let resp = ask(&[("if-none-match", &etag)]).await.unwrap();
    assert_eq!(resp.status(), 304);
    assert_eq!(resp.headers()[TREE_HEADER], v1.as_str());
    // its ETag is its own, not the listing's
    let listing = http
        .get(&url)
        .header("accept", "application/json")
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(listing.status(), 200);
}

/// A new record invalidates the cached answer. Another ref can supersede the tree,
/// but a no-op retry leaves both refs' pins unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ref_s_tree_follows_the_record() {
    let s = serve("ref-follows", |_| {});
    let dev = publish_as(&s.a, "product", "repo", &job(10, "dev"), &[("d/a", b"a")]);
    let ask = "/product/repo/d/?ref=dev&project=7";
    let (_, info) = dir_info(&s, ask).await;
    assert_eq!(info["published"]["tree"], dev.as_str());
    assert_eq!(info["published"]["current"], true);
    let next = publish_as(&s.a, "product", "repo", &job(20, "next"), &[("d/b", b"b")]);
    let (_, info) = dir_info(&s, ask).await;
    assert_eq!(info["published"]["tree"], dev.as_str());
    assert_eq!(info["published"]["current"], false);
    assert!(info["published"]["remaining"].as_u64().unwrap() > 0);
    // dev's batch again, which `next`'s tree already holds: nothing is written
    let again = publish_as(&s.a, "product", "repo", &job(11, "dev"), &[("d/a", b"a")]);
    assert_eq!(again, next);
    let (_, info) = dir_info(&s, ask).await;
    assert_eq!(info["published"]["tree"], dev.as_str());
    assert_eq!(info["published"]["pipeline"], 10);
    let (_, info) = dir_info(&s, "/product/repo/d/?ref=next&project=7").await;
    assert_eq!(info["published"]["tree"], next.as_str());
    assert_eq!(info["published"]["current"], true);
}

/// A date validates a file only under a URL naming its tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_date_validates_a_pinned_file_only() {
    let s = serve("pinned-dates", |_| {});
    let v1 = publish_as(&s.a, "product", "repo", &job(10, "main"), &[("f", b"one")]);
    let http = s.client();
    let by_name = s.https("/product/repo/f");
    let pinned = s.https(&format!("/product/repo/@{v1}/f"));
    let last_modified = http.get(&pinned).send().await.unwrap().headers()["last-modified"]
        .to_str()
        .unwrap()
        .to_string();
    for (url, ims, ifrange_status) in [(&by_name, 200, 200), (&pinned, 304, 206)] {
        let resp = http
            .get(url)
            .header("if-modified-since", &last_modified)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), ims, "{url}");
        let resp = http
            .get(url)
            .header("range", "bytes=1-")
            .header("if-range", &last_modified)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), ifrange_status, "{url}");
    }
}

/// A repository replaced while a client reads it: its first answer names the tree, and the
/// rest read through the pin are that tree's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pin_reads_one_tree_across_a_swap() {
    let s = serve("swap", |_| {});
    let files = |v: &'static [u8; 2]| -> Vec<(&'static str, &'static [u8])> {
        vec![
            ("dists/stable/Release", v),
            ("dists/stable/Release.gpg", v),
            ("pool/main/p.deb", v),
        ]
    };
    publish_as(&s.a, "product", "repo", &job(10, "main"), &files(b"v1"));
    let http = s.client();
    let resp = http
        .get(s.https("/product/repo/dists/stable/Release"))
        .send()
        .await
        .unwrap();
    let tree = resp.headers()[TREE_HEADER].to_str().unwrap().to_string();
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"v1");
    publish_as(&s.a, "product", "repo", &job(11, "main"), &files(b"v2"));
    for path in ["dists/stable/Release.gpg", "pool/main/p.deb"] {
        let now = http
            .get(s.https(&format!("/product/repo/{path}")))
            .send()
            .await
            .unwrap();
        assert_eq!(now.bytes().await.unwrap().as_ref(), b"v2");
        let then = http
            .get(s.https(&format!("/product/repo/@{tree}/{path}")))
            .send()
            .await
            .unwrap();
        assert_eq!(then.status(), 200);
        assert_eq!(then.bytes().await.unwrap().as_ref(), b"v1");
    }
}

/// While a writer alternates two batches, every answer comes from a tree one of them made,
/// and its bytes are that tree's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_is_seen_whole() {
    let s = serve("whole", |_| {});
    let a = Arc::clone(&s.a);
    let versions: [&[u8]; 2] = [b"even", b"odd"];
    let trees = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let t = publish_as(
        &a,
        "product",
        "repo",
        &job(1, "main"),
        &[
            ("x", versions[0]),
            ("d/y", versions[0]),
            ("d/e/z", versions[0]),
        ],
    );
    trees.lock().unwrap().insert(t, 0usize);
    let writer = {
        let trees = Arc::clone(&trees);
        std::thread::spawn(move || {
            for i in 1..40u64 {
                let v = versions[(i % 2) as usize];
                let t = publish_as(
                    &a,
                    "product",
                    "repo",
                    &job(1 + i, "main"),
                    &[("x", v), ("d/y", v), ("d/e/z", v)],
                );
                trees.lock().unwrap().insert(t, (i % 2) as usize);
            }
        })
    };
    let http = s.client();
    // Read while the writer writes, and some at least however fast it is.
    let mut reads = 0;
    while !writer.is_finished() || reads < 30 {
        reads += 1;
        for path in ["x", "d/y", "d/e/z"] {
            let resp = http
                .get(s.https(&format!("/product/repo/{path}")))
                .send()
                .await
                .unwrap();
            let tree = resp.headers()[TREE_HEADER].to_str().unwrap().to_string();
            let body = resp.bytes().await.unwrap();
            // the writer records a tree once its batch returned: wait for it, not past the
            // writer's end
            let v = loop {
                let done = writer.is_finished();
                if let Some(v) = trees.lock().unwrap().get(&tree) {
                    break *v;
                }
                assert!(!done, "{path} in {tree}, a tree no batch made");
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            assert_eq!(body.as_ref(), versions[v], "{path} in {tree}");
        }
    }
    writer.join().unwrap();
}

/// A capability reading `<root>:<top>`'s current tree whole: its handle.
fn capability(s: &Served, root: &str, top: &str) -> String {
    use vk_registry::artifacts::capabilities::Origin;
    let dir = Directory::Publish {
        root: root.into(),
        top: top.into(),
    };
    let tree = s.a.current(&dir).unwrap().unwrap().1.current;
    let now = vk_peer::now_secs();
    s.a.mint_capability(
        &job(100, "main"),
        (&tree, &format!("{root}:{top}/")),
        (
            Origin::Publish {
                root: root.into(),
                top: top.into(),
                path: String::new(),
            },
            None,
        ),
        Some(3600),
        (now, u64::MAX),
    )
    .unwrap()
    .unwrap()
    .handle
}

fn assert_private(headers: &reqwest::header::HeaderMap, what: &str) {
    assert_eq!(headers["cache-control"], "private, no-store", "{what}");
    assert_eq!(headers["referrer-policy"], "no-referrer", "{what}");
    assert!(headers.get(TREE_HEADER).is_none(), "{what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capability_reads_on_the_listener() {
    let s = seeded("capability", |_| {});
    let handle = capability(&s, "secret", "iso");
    let http = s.client();
    let base = s.https(&format!("/c/{handle}/"));
    // no key: the handle is the credential
    let resp = http.get(format!("{base}a.iso")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_private(resp.headers(), "file");
    let etag = resp.headers()["etag"].to_str().unwrap().to_string();
    assert_eq!(resp.bytes().await.unwrap().as_ref(), A_BYTES);
    let ask = |path: &str, headers: &[(&str, &str)]| {
        let mut r = http.get(format!("{base}{path}"));
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.send()
    };
    let resp = ask("a.iso", &[("range", "bytes=1-2")]).await.unwrap();
    assert_eq!(resp.status(), 206);
    assert_private(resp.headers(), "range");
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"bc");
    for (path, headers, status) in [
        ("a.iso", vec![("if-none-match", etag.as_str())], 304),
        ("a.iso", vec![("range", "bytes=100-")], 416),
        ("latest.iso", vec![], 200),
        ("dl/b.iso", vec![], 200),
        ("nope", vec![], 404),
        ("a.iso/", vec![], 404),
    ] {
        let resp = ask(path, &headers).await.unwrap();
        assert_eq!(resp.status(), status, "{path}");
        assert_private(resp.headers(), path);
    }
    let resp = ask("d", &[]).await.unwrap();
    assert_eq!(resp.status(), 301);
    assert_eq!(
        resp.headers()["location"],
        format!("/c/{handle}/d/").as_str()
    );
    assert_private(resp.headers(), "redirect");
    let resp = http.post(format!("{base}a.iso")).send().await.unwrap();
    assert_eq!(resp.status(), 405);
    assert_private(resp.headers(), "post");
    // listings, which hold no handle and no provenance
    let resp = ask("", &[]).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["vary"], "Accept");
    assert_private(resp.headers(), "listing");
    let html = resp.text().await.unwrap();
    assert!(html.contains("<title>Index of /c/…</title>"));
    assert!(!html.contains(&handle));
    assert_eq!(listed_rows(&html).len(), 4);
    let resp = ask("dl/", &[("accept", "application/json")]).await.unwrap();
    assert_private(resp.headers(), "json");
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        v.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["entries"]
    );
    assert_eq!(v["entries"][0]["name"], "b.iso");
    assert!(v["entries"][0].get("provenance").is_none());
    // no directory or entry information
    let resp = ask("", &[("accept", DIR_INFO)]).await.unwrap();
    assert_eq!(resp.headers()["content-type"], "text/html; charset=utf-8");
    let resp = ask("a.iso", &[("accept", ENTRY_INFO)]).await.unwrap();
    assert_eq!(resp.headers()["content-type"], "application/octet-stream");
    // another handle reads nothing
    let other = format!("{}x", &handle[..handle.len() - 1]);
    let resp = http
        .get(s.https(&format!("/c/{other}/a.iso")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
    assert_private(resp.headers(), "other");
    // never on plain HTTP
    let (status, headers, _) = raw(s.plain, &get(&format!("/c/{handle}/a.iso"), "localhost")).await;
    assert_eq!(status, 404);
    assert_eq!(header(&headers, "cache-control"), Some("private, no-store"));
}

/// Revocation covers named files, pins and capability URLs on both listeners.
/// Listings retain the revoked file's size and sha256.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_reaches_pins_and_capabilities() {
    let s = seeded("revoked-everywhere", |_| {});
    let tree =
        s.a.current(&Directory::Publish {
            root: "product".into(),
            top: "iso".into(),
        })
        .unwrap()
        .unwrap()
        .1
        .current
        .digest;
    let handle = capability(&s, "product", "iso");
    let registry = spawn_registry(Arc::clone(&s.state));
    let sha = sha256(A_BYTES);
    s.a.revoke(&sha, "e2e").unwrap().unwrap();
    let http = s.client();
    for path in [
        format!("/product/iso/@{tree}/a.iso"),
        format!("/product/iso/@{tree}/latest.iso"),
        format!("/c/{handle}/a.iso"),
        format!("/c/{handle}/latest.iso"),
    ] {
        let resp = http.get(s.https(&path)).send().await.unwrap();
        assert_eq!(resp.status(), 410, "{path}");
    }
    let (status, _, _) = raw(registry, &get(&format!("/c/{handle}/a.iso"), "localhost")).await;
    assert_eq!(status, 410);
    for path in [
        "/product/iso/".to_string(),
        format!("/product/iso/@{tree}/"),
    ] {
        let listed: serde_json::Value = http
            .get(s.https(&path))
            .header("accept", "application/json")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let row = listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "a.iso")
            .unwrap();
        assert_eq!(row["revoked"], true, "{path}");
        assert_eq!(row["sha256"], sha.as_str(), "{path}");
        assert_eq!(row["size"], A_BYTES.len(), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capability_reads_files_on_the_registry_listener() {
    let s = seeded("capability-registry", |_| {});
    let handle = capability(&s, "secret", "iso");
    let registry = spawn_registry(Arc::clone(&s.state));
    let url = |path: &str| format!("http://{registry}/c/{handle}/{path}");
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let resp = http.get(url("a.iso")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["accept-ranges"], "bytes");
    assert_eq!(resp.headers()["cache-control"], "private, no-store");
    assert_eq!(resp.bytes().await.unwrap().as_ref(), A_BYTES);
    let resp = http
        .get(url("a.iso"))
        .header("range", "bytes=-3")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"jkl");
    // directories are not listed there, with or without their slash
    for path in ["", "d", "d/", "dl/"] {
        let resp = http.get(url(path)).send().await.unwrap();
        assert_eq!(resp.status(), 404, "{path}");
        assert_eq!(resp.headers()["cache-control"], "private, no-store");
    }
    // the path is read as the listener reads it
    let (status, headers, _) = raw(
        registry,
        &get(&format!("/c/{handle}/%2e%2e/x"), "localhost"),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(header(&headers, "cache-control"), Some("private, no-store"));
    let (status, _, _) = raw(registry, &get(&format!("/c/{handle}//a.iso"), "localhost")).await;
    assert_eq!(status, 200);
    // an answer without a file body keeps its length: only bodies are watched
    let (status, headers, body) =
        raw(registry, &get(&format!("/c/{handle}/missing"), "localhost")).await;
    assert_eq!(status, 404);
    assert_eq!(
        header(&headers, "content-length"),
        Some(body.len().to_string().as_str())
    );
}

/// Body slots of the registry's listener are its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capability_bodies_on_the_registry_take_their_own_slots() {
    let s = seeded("capability-slots", |_| {});
    let handle = capability(&s, "secret", "iso");
    let registry = spawn_registry(Arc::clone(&s.state));
    let _held =
        s.a.hold_body_slots(vk_registry::artifacts::dist::BODY_SLOTS, None)
            .unwrap();
    let http = s.client();
    let resp = http
        .get(s.https(&format!("/c/{handle}/a.iso")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    let (status, _, body) = raw(registry, &get(&format!("/c/{handle}/a.iso"), "localhost")).await;
    assert_eq!((status, body.as_slice()), (200, A_BYTES));
}

/// Dropping a stalled capability download on the registry listener frees its body slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_capability_reader_on_the_registry_is_dropped() {
    let s = serve("capability-stall", |_| {});
    let chunk = vec![7u8; 4 << 20];
    let chunks: Vec<&[u8]> = (0..16).map(|_| chunk.as_slice()).collect();
    let big = stored(&s.a, &chunks);
    let total = 16 * chunk.len();
    publish(&s.a, "secret", "big", &[("f", &big, 1)], &[]);
    let handle = capability(&s, "secret", "big");
    s.a.dist().unwrap().set_limits(Limits {
        pace: Pace {
            stall: Duration::from_secs(1),
            min: MIN_PROGRESS,
        },
        ..Limits::default()
    });
    let registry = spawn_registry(Arc::clone(&s.state));
    let free = s.a.registry_body_slots_free();
    let mut conn = tokio::net::TcpStream::connect(registry).await.unwrap();
    conn.write_all(get(&format!("/c/{handle}/f"), "localhost").as_bytes())
        .await
        .unwrap();
    // Only the watch held with the body slots can cut off a stalled reader on this
    // listener. Stop reading after the status until the slots return. The disconnect
    // proves the slots were held even if a poll would miss that one-second window.
    let head = read_status(&mut conn).await;
    until("the body slots were kept", || {
        s.a.registry_body_slots_free() == free
    })
    .await;
    let (read, got) = read_until_closed(&mut conn, 1 << 20, Duration::ZERO).await;
    assert!(read.is_ok(), "the connection was not closed");
    assert!(head + got < total, "the whole body arrived: {}", head + got);
    // a connection that sent its answer is not held to the pace: idle past the stall
    // limit, it still serves its next request
    let mut conn = tokio::net::TcpStream::connect(registry).await.unwrap();
    let ask = "GET /v2/ HTTP/1.1\r\nHost: localhost\r\n\r\n";
    conn.write_all(ask.as_bytes()).await.unwrap();
    let answer = one_response(&mut conn).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    conn.write_all(ask.as_bytes()).await.unwrap();
    let answer = one_response(&mut conn).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

/// One whole answer, of a known length, read from `conn`.
async fn one_response(conn: &mut tokio::net::TcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().unwrap());
            if got.len() >= end + 4 + len {
                assert_eq!(got.len(), end + 4 + len, "more than one answer");
                return String::from_utf8_lossy(&got).into_owned();
            }
        }
        let n = conn.read(&mut buf).await.unwrap();
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
}
