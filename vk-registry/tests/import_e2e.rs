//! `vk-registry artifact-import` against a served registry: the built binary serves a config
//! with `import_from`, the CLI talks to its import socket, and a job publishes into the same
//! top from another process meanwhile. Exit statuses, the report, busy and cancelled runs, a
//! crash mid-ingest and in the commit, a gc in another process, and the correction
//! procedure's `If-Match`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use sha2::Digest;
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{CiClaims, DirGrant};
use vk_registry::artifacts::batch::{Op, Outcome, Writer};
use vk_registry::artifacts::dirs::{Directory, Resolved};
use vk_registry::artifacts::files::Staging;
use vk_registry::artifacts::objects::Kind;
use vk_registry::artifacts::policy::{PathGlob, PublishRoot};
use vk_registry::artifacts::{Artifacts, ArtifactsSpec};

const BIN: &str = env!("CARGO_BIN_EXE_vk-registry");
const GITLAB: &str = "0123456789abcdef0123456789abcdef";
const MAINTENANCE_KEY: &str =
    "vkm_2222222222222222222222222222222222222222222222222222222222222222";

fn sha256(b: &[u8]) -> String {
    vk_hub_proto::to_hex(&sha2::Sha256::digest(b))
}

fn tmp(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "vk-registry-import-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// Keep the first listener open so the kernel cannot reuse its port for the second.
fn free_ports() -> (u16, u16) {
    let hold = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (a, b) = (hold(), hold());
    let port = |l: &std::net::TcpListener| l.local_addr().unwrap().port();
    (port(&a), port(&b))
}

/// Reproducible pseudorandom bytes that compress poorly.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 56) as u8
        })
        .collect()
}

/// Write `bytes` at `rel` below `root`, world-readable, modified at `mtime`.
fn put(root: &Path, rel: &str, bytes: &[u8], mtime: u64) {
    let p = root.join(rel);
    let mut d = p.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&d).unwrap();
    while d.starts_with(root) {
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        if !d.pop() {
            break;
        }
    }
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(mtime))
        .unwrap();
}

/// A registry's directories and config, served by the built binary.
struct Registry {
    dir: PathBuf,
    config: PathBuf,
    artifacts: PathBuf,
    import: PathBuf,
    url: String,
    /// The plain HTTP distribution listener.
    dist: String,
    hold: PathBuf,
    child: Option<Child>,
}

impl Registry {
    fn new(tag: &str) -> Registry {
        let dir = tmp(tag);
        let (etc, import) = (dir.join("etc"), dir.join("import"));
        for d in [&etc, &import] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let keys = etc.join("maintenance-keys");
        std::fs::write(
            &keys,
            format!("sha256:{} e2e\n", sha256(MAINTENANCE_KEY.as_bytes())),
        )
        .unwrap();
        let (port, dist_port) = free_ports();
        let artifacts = dir.join("artifacts");
        let config = etc.join("registry.toml");
        std::fs::write(
            &config,
            format!(
                "addr = \"127.0.0.1:{port}\"\nroot = {:?}\n\n[artifacts]\nroot = {artifacts:?}\n\
                 cap = \"4G\"\nmaintenance_keys = {keys:?}\nimport_from = [{import:?}]\n\n\
                 [[publish.root]]\nname = \"release\"\nmutable = [\"iso/*/latest*\"]\n\
                 ordered = [\"**/latest*\"]\ncreate_once = [\"delivery/*\"]\n\n\
                 [[publish.root]]\nname = \"product\"\naccess = \"anonymous\"\nhttp = true\n\
                 [[publish.root]]\nname = \"tools\"\naccess = \"anonymous\"\nhttp = true\n\
                 [[publish.root]]\nname = \"repositories\"\naccess = \"anonymous\"\nhttp = true\n\n\
                 [dist]\nhttp_addr = \"127.0.0.1:{dist_port}\"\nhosts = [\n\
                 {{ name = \"repositories.example\", roots = [\"product\", \"tools\", \"repositories\"] }},\n\
                 {{ name = \"old.example\", roots = [\"product\", \"tools\", \"repositories\"] }},\n]\n\n\
                 [[dist.alias]]\nfrom = \"java\"\nto = \"tools/java\"\n\n\
                 [[dist.alias]]\nfrom = \"packages\"\nto = \"tools/packages\"\n",
                dir.join("store")
            ),
        )
        .unwrap();
        Registry {
            hold: dir.join("hold"),
            dir,
            config,
            artifacts,
            import,
            url: format!("http://127.0.0.1:{port}"),
            dist: format!("http://127.0.0.1:{dist_port}"),
            child: None,
        }
    }

    fn socket(&self) -> PathBuf {
        vk_registry::import_socket::socket_path(&self.artifacts)
    }

    /// Serve, and wait for the import socket to take requests.
    fn start(&mut self) {
        let child = Command::new(BIN)
            .args(["serve", "--config"])
            .arg(&self.config)
            .env("VK_REGISTRY_IMPORT_HOLD", &self.hold)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        self.child = Some(child);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let out = self.cli(&["--status"]);
            if out.0 == 0 && out.1.contains("\"serving\":true") {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the registry did not serve: {out:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(["artifact-import", "--config"])
            .arg(&self.config)
            .args(args);
        c
    }

    /// Run the CLI: its exit status, stdout and stderr.
    fn cli(&self, args: &[&str]) -> (i32, String, String) {
        let out = self.command(args).output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into(),
            String::from_utf8_lossy(&out.stderr).into(),
        )
    }

    /// Import `src`, below the import directory, to `to`.
    fn import(&self, src: &str, to: &str, more: &[&str]) -> (i32, String, String) {
        let source = self.import.join(src);
        let mut args = vec!["--source", source.to_str().unwrap(), "--to", to];
        args.extend_from_slice(more);
        self.cli(&args)
    }

    /// The store, opened in this process, as another process opens it.
    fn open(&self) -> Artifacts {
        let spec = ArtifactsSpec {
            root: self.artifacts.clone(),
            cap: 4 << 30,
            publish: vec![PublishRoot {
                name: "release".into(),
                mutable: vec![PathGlob::parse("iso/*/latest*").unwrap()],
                ordered: vec![PathGlob::parse("**/latest*").unwrap()],
                create_once: vec![PathGlob::parse("delivery/*").unwrap()],
                ..Default::default()
            }],
            ..Default::default()
        };
        Artifacts::open(&spec, &self.dir.join("store")).unwrap()
    }

    /// Pause imports between chunks or inside the commit until [`Registry::release`].
    fn hold(&self) {
        std::fs::write(&self.hold, b"").unwrap();
    }

    /// Where the import is held: `ingest` or `commit`.
    fn wait_held(&self) -> String {
        let held = PathBuf::from(format!("{}.held", self.hold.display()));
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(phase) = std::fs::read_to_string(&held)
                && !phase.is_empty()
            {
                return phase;
            }
            assert!(Instant::now() < deadline, "no import was held");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn release(&self) {
        let _ = std::fs::remove_file(&self.hold);
        let _ = std::fs::remove_file(format!("{}.held", self.hold.display()));
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn top(name: &str) -> Directory {
    Directory::Publish {
        root: "release".into(),
        top: name.into(),
    }
}

fn top_of(root: &str, name: &str) -> Directory {
    Directory::Publish {
        root: root.into(),
        top: name.into(),
    }
}

fn job(pipeline: u64) -> CiClaims {
    CiClaims {
        gitlab: GITLAB.into(),
        project_id: 7,
        ref_type: Some(RefType::Branch),
        git_ref: "main".into(),
        sha: Some("ab".repeat(20)),
        before_sha: None,
        protected: true,
        pipeline,
        source: None,
        job_id: pipeline * 10,
        job_name: "build".into(),
    }
}

fn grant(dir: &str, owned: Option<u8>) -> DirGrant {
    DirGrant {
        dir: dir.into(),
        owned,
        via: None,
        trust: Vec::new(),
    }
}

/// Upload `bytes` as job `ci`, cut as the agent cuts: its `file:` source.
fn upload(a: &Artifacts, ci: &CiClaims, bytes: &[u8]) -> String {
    let staging = Staging {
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

fn publish(
    a: &Artifacts,
    ci: &CiClaims,
    grants: &[DirGrant],
    dir: &Directory,
    ops: &[Op],
) -> Vec<Outcome> {
    let w = Writer::Job {
        ci,
        grants,
        delegation: None,
        receiving: None,
    };
    a.apply(dir, "", ops, &w, None)
        .unwrap()
        .unwrap_or_else(|e| panic!("{e:?}"))
        .ops
}

/// Every path of `dir`'s tree with what a reader sees of it: kind, size, sha256, mtime, link
/// target, and whether its set names a publisher.
fn served(a: &Artifacts, dir: &Directory) -> Vec<String> {
    fn below(
        a: &Artifacts,
        tree: &vk_registry::artifacts::objects::ObjectRef,
        at: &str,
        out: &mut Vec<String>,
    ) {
        for e in a.entries(tree).unwrap() {
            let path = if at.is_empty() {
                e.name.clone()
            } else {
                format!("{at}/{}", e.name)
            };
            let published = vk_registry::artifacts::dist::listing::provenance_of(a, &e.set)
                .map(|p| (p.published.is_some(), p.owner.is_some()));
            match &e.kind {
                Kind::Dir(_) => {
                    out.push(format!("{path}/ {} {published:?}", e.mode));
                    below(a, &e.object, &path, out);
                }
                Kind::File(i) => out.push(format!(
                    "{path} {} {} {} {} {published:?}",
                    i.size, i.sha256, e.mtime, e.mode
                )),
                Kind::Link { target } => out.push(format!("{path} -> {target} {published:?}")),
            }
        }
    }
    let mut out = Vec::new();
    if let Some((_, r)) = a.current(dir).unwrap() {
        below(a, &r.current, "", &mut out);
    }
    out
}

/// Every file `dir` serves reads back whole.
fn reads_back(a: &Artifacts, dir: &Directory) {
    let (_, r) = a.current(dir).unwrap().unwrap();
    for line in served(a, dir) {
        let path = line.split(' ').next().unwrap();
        if path.ends_with('/') || line.contains(" -> ") {
            continue;
        }
        let Some((Resolved::File(e), _)) = a.resolve(&r.current, path).unwrap() else {
            panic!("{path} does not resolve");
        };
        let (info, chunks) = a.file(&e.object).unwrap();
        let mut h = sha2::Sha256::new();
        for c in chunks {
            let hex = c.digest.strip_prefix("sha256:").unwrap();
            h.update(a.store().get_blob(hex).unwrap().expect("a chunk is gone"));
        }
        assert_eq!(vk_hub_proto::to_hex(&h.finalize()), info.sha256, "{path}");
    }
}

/// A source tree of each kind of entry.
fn fixture(root: &Path) {
    put(root, "main/a.iso", &noise(12 << 10, 1), 1_600_000_000);
    put(
        root,
        "main/a.iso.sha256sum",
        format!("{}  a.iso\n", sha256(&noise(12 << 10, 1))).as_bytes(),
        1_600_000_001,
    );
    put(root, "main/notes/readme.txt", b"notes", 1_600_000_002);
    std::os::unix::fs::symlink("a.iso", root.join("main/latest.iso")).unwrap();
    put(root, "main/secret", b"private", 1_600_000_003);
    std::fs::set_permissions(
        root.join("main/secret"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
}

/// The CLI's statuses, the report and its refusal, plan before import, busy and status.
#[test]
fn the_cli_drives_the_socket() {
    let mut r = Registry::new("cli");
    fixture(&r.import.join("one"));
    r.start();
    // Usage.
    assert_eq!(
        r.cli(&[
            "--plan",
            "--compare",
            "--source",
            "/x",
            "--to",
            "release:iso/"
        ])
        .0,
        2
    );
    // A plan writes nothing.
    let (code, out, err) = r.import("one", "release:iso/", &["--plan"]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        out.contains("\"main/secret\"") && out.contains("private"),
        "{out}"
    );
    assert!(r.open().current(&top("iso")).unwrap().is_none());
    // The import; its report.
    let report = r.dir.join("report.jsonl");
    let (code, out, err) = r.import(
        "one",
        "release:iso/",
        &["--report", report.to_str().unwrap()],
    );
    assert_eq!(code, 3, "{out}{err}");
    let meta = std::fs::metadata(&report).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&report)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let action = |p: &str| {
        lines
            .iter()
            .find(|l| l["path"] == p)
            .map(|l| l["action"].as_str().unwrap().to_string())
    };
    assert_eq!(action("main/a.iso").as_deref(), Some("added"));
    assert_eq!(action("main/latest.iso").as_deref(), Some("added"));
    assert_eq!(action("main/secret").as_deref(), Some("skipped"));
    // The report is never overwritten.
    let (code, ..) = r.import(
        "one",
        "release:iso/",
        &["--report", report.to_str().unwrap()],
    );
    assert_eq!(code, 1);
    // Excluding what cannot come: complete, nothing more to add.
    let (code, out, err) = r.import("one", "release:iso/", &["--exclude", "main/secret"]);
    assert_eq!(code, 0, "{out}{err}");
    // A version the registry does not speak.
    {
        use std::io::{BufRead, Write};
        let mut s = std::os::unix::net::UnixStream::connect(r.socket()).unwrap();
        s.write_all(b"{\"v\":99,\"op\":\"status\"}\n").unwrap();
        let mut l = String::new();
        std::io::BufReader::new(s).read_line(&mut l).unwrap();
        assert!(l.contains("refused") && l.contains("protocol v1"), "{l}");
    }
    // Busy while another runs; status names it.
    put(&r.import.join("big"), "big.bin", &noise(24 << 20, 2), 1);
    r.hold();
    let source = r.import.join("big");
    let mut first = r
        .command(&["--source", source.to_str().unwrap(), "--to", "release:big/"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    r.wait_held();
    let (code, _, err) = r.import("one", "release:iso/", &[]);
    assert_eq!(code, 4, "{err}");
    assert!(
        err.contains("busy") && err.contains("release:big/"),
        "{err}"
    );
    let (code, out, _) = r.cli(&["--status"]);
    assert_eq!(code, 0);
    assert!(out.contains("release:big/"), "{out}");
    // A client gone cancels its run, which frees the registry.
    first.kill().unwrap();
    first.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while r.cli(&["--status"]).1.contains("release:big/") {
        assert!(Instant::now() < deadline, "the run was not cancelled");
        std::thread::sleep(Duration::from_millis(50));
    }
    r.release();
    assert!(r.open().current(&top("big")).unwrap().is_none());
    let (code, out, err) = r.import("big", "release:big/", &[]);
    assert_eq!(code, 0, "{out}{err}");
    reads_back(&r.open(), &top("big"));
}

/// The registry killed in the middle of a file: the client exits 4, the rerun after a
/// restart ends as an uninterrupted import.
#[test]
fn a_crash_mid_ingest_is_run_again() {
    let mut r = Registry::new("crash");
    fixture(&r.import.join("one"));
    put(
        &r.import.join("one"),
        "main/big.bin",
        &noise(20 << 20, 3),
        5,
    );
    r.start();
    r.hold();
    let source = r.import.join("one");
    let client = r
        .command(&[
            "--source",
            source.to_str().unwrap(),
            "--to",
            "release:crashed/",
            "--exclude",
            "main/secret",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert_eq!(r.wait_held(), "ingest");
    r.kill();
    let out = client.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(4));
    r.release();
    r.start();
    assert!(r.open().current(&top("crashed")).unwrap().is_none());
    let (code, out, err) = r.import("one", "release:crashed/", &["--exclude", "main/secret"]);
    assert_eq!(code, 0, "{out}{err}");
    let (code, out, err) = r.import("one", "release:whole/", &["--exclude", "main/secret"]);
    assert_eq!(code, 0, "{out}{err}");
    let a = r.open();
    assert_eq!(served(&a, &top("crashed")), served(&a, &top("whole")));
    reads_back(&a, &top("crashed"));
}

/// The registry killed inside the commit, holding the directory's lock: the client exits
/// 4, nothing is committed, and the rerun after a restart ends as an uninterrupted import.
#[test]
fn a_crash_inside_the_commit_is_run_again() {
    let mut r = Registry::new("crash-commit");
    // Files of one chunk each, below the smallest class's minimum: the hold catches the run
    // only in its commit.
    fixture(&r.import.join("one"));
    r.start();
    r.hold();
    let source = r.import.join("one");
    let args = ["--exclude", "main/secret"];
    let client = r
        .command(&[
            "--source",
            source.to_str().unwrap(),
            "--to",
            "release:crashed/",
        ])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert_eq!(r.wait_held(), "commit");
    r.kill();
    let out = client.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(4));
    r.release();
    r.start();
    assert!(r.open().current(&top("crashed")).unwrap().is_none());
    let (code, out, err) = r.import("one", "release:crashed/", &args);
    assert_eq!(code, 0, "{out}{err}");
    let (code, out, err) = r.import("one", "release:whole/", &args);
    assert_eq!(code, 0, "{out}{err}");
    let a = r.open();
    assert_eq!(served(&a, &top("crashed")), served(&a, &top("whole")));
    reads_back(&a, &top("crashed"));
}

/// A job publishing into the top from another process while imports run on it: nothing it
/// wrote changes, nothing is lost, the union is served; and a gc in another process during
/// an import takes none of its files.
#[test]
fn imports_beside_a_publisher_and_a_gc() {
    let mut r = Registry::new("beside");
    for i in 0..4 {
        put(
            &r.import.join(format!("s{i}")),
            &format!("main/old-{i}.iso"),
            &noise(200 << 10, 10 + i),
            1,
        );
        put(
            &r.import.join(format!("s{i}")),
            "main/shared.iso",
            b"the import's",
            1,
        );
    }
    r.start();
    let a = r.open();
    let ci = job(100);
    let grants = [grant("release:iso/", None)];
    let stop = std::sync::atomic::AtomicBool::new(false);
    let (first_tx, first_rx) = std::sync::mpsc::channel();
    let mut published = Vec::new();
    std::thread::scope(|s| {
        // Stops the publisher however this scope ends, a failed assertion included.
        struct Stop<'s>(&'s std::sync::atomic::AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let stopping = Stop(&stop);
        let publisher = s.spawn(|| {
            let mut n = 0u64;
            let shared = upload(&a, &ci, b"the job's");
            assert_eq!(
                publish(
                    &a,
                    &ci,
                    &grants,
                    &top("iso"),
                    &[Op::Add {
                        path: "main/shared.iso".into(),
                        source: shared
                    }]
                ),
                [Outcome::Applied]
            );
            first_tx.send(()).unwrap();
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let f = upload(&a, &ci, format!("job file {n}").as_bytes());
                let ops = [
                    Op::Add {
                        path: format!("main/job-{n}.iso"),
                        source: f,
                    },
                    Op::Link {
                        path: "main/latest.iso".into(),
                        target: format!("job-{n}.iso"),
                    },
                ];
                publish(&a, &ci, &grants, &top("iso"), &ops);
                n += 1;
            }
            n
        });
        // The job holds `shared.iso` before any import runs.
        first_rx.recv().unwrap();
        for i in 0..4 {
            let (code, out, err) = r.import(&format!("s{i}"), "release:iso/", &[]);
            assert_eq!(code, 3, "{out}{err}");
            assert!(out.contains("\"holder\":\"job\""), "{out}");
        }
        drop(stopping);
        published.push(publisher.join().unwrap());
    });
    let n = published[0];
    let (_, rec) = a.current(&top("iso")).unwrap().unwrap();
    for i in 0..n {
        let Some((Resolved::File(e), _)) = a
            .resolve(&rec.current, &format!("main/job-{i}.iso"))
            .unwrap()
        else {
            panic!("job-{i} is lost");
        };
        assert_eq!(
            a.file(&e.object).unwrap().0.sha256,
            sha256(format!("job file {i}").as_bytes())
        );
    }
    for i in 0..4 {
        assert!(
            a.resolve(&rec.current, &format!("main/old-{i}.iso"))
                .unwrap()
                .is_some()
        );
    }
    let Some((Resolved::File(e), _)) = a.resolve(&rec.current, "main/shared.iso").unwrap() else {
        panic!("shared.iso is gone");
    };
    assert_eq!(a.file(&e.object).unwrap().0.sha256, sha256(b"the job's"));
    // A gc in another process while an import is mid-file.
    put(&r.import.join("gc"), "big.bin", &noise(20 << 20, 4), 1);
    put(&r.import.join("gc"), "small", b"small", 1);
    r.hold();
    let source = r.import.join("gc");
    let client = r
        .command(&["--source", source.to_str().unwrap(), "--to", "release:gc/"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    r.wait_held();
    let gc = Command::new(BIN)
        .args([
            "gc",
            "--retention-days",
            "0",
            "--grace-days",
            "0",
            "--config",
        ])
        .arg(&r.config)
        .output()
        .unwrap();
    assert!(
        gc.status.success(),
        "{}",
        String::from_utf8_lossy(&gc.stderr)
    );
    r.release();
    let out = client.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    reads_back(&r.open(), &top("gc"));
    reads_back(&r.open(), &top("iso"));
}

/// The correction procedure: what an import added is removed with `If-Match` on the record
/// it committed; a job that claimed the directory since makes that removal fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_correction_loses_to_a_claim_made_since() {
    let _ = vk_tls::install_default();
    let mut r = Registry::new("correction");
    put(&r.import.join("v"), "v/file", b"release file", 1);
    put(&r.import.join("w"), "w/file", b"other file", 1);
    r.start();
    let http = reqwest::Client::new();
    let remove = |path: &str, record: String| {
        http.post(format!("{}/artifacts/dir/release:tools/", r.url))
            .bearer_auth(MAINTENANCE_KEY)
            .header("if-match", format!("\"{record}\""))
            .json(&serde_json::json!({ "ops": [{ "op": "remove", "path": path }] }))
            .send()
    };
    let (code, _, err) = r.import("w", "release:tools/", &[]);
    assert_eq!(code, 0, "{err}");
    let committed = r.open().current(&top("tools")).unwrap().unwrap().0;
    assert!(err.contains(&committed), "{err}");
    // Nothing changed since: the import's own directory goes.
    for path in ["w/file", "w"] {
        let rec = r.open().current(&top("tools")).unwrap().unwrap().0;
        let resp = remove(path, rec).await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }
    let (code, _, err) = r.import("v", "release:tools/", &[]);
    assert_eq!(code, 0, "{err}");
    let imported = r.open().current(&top("tools")).unwrap().unwrap().0;
    // A job claims `v` through a placeholder grant, adding the same file.
    let a = r.open();
    let ci = job(200);
    let f = upload(&a, &ci, b"release file");
    let ops = publish(
        &a,
        &ci,
        &[grant("release:tools/v/", Some(2))],
        &top("tools"),
        &[Op::Add {
            path: "v/file".into(),
            source: f,
        }],
    );
    assert_eq!(ops, [Outcome::Applied]);
    let resp = remove("v/file", imported).await.unwrap();
    assert_eq!(resp.status().as_u16(), 412);
    assert!(a.current(&top("tools")).unwrap().is_some());
}

/// Check old URLs after import on both hosts, including `latest` links, files directly
/// under an alias, a root named after the server, trailing-slash redirects that preserve
/// the alias, listings and a sort query.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_urls_are_answered() {
    let mut r = Registry::new("old-urls");
    let iso = noise(100 << 10, 7);
    let src = r.import.join("old");
    put(
        &src,
        "product/ci-iso/master/product-1.2.iso",
        &iso,
        1_600_000_000,
    );
    std::os::unix::fs::symlink(
        "product-1.2.iso",
        src.join("product/ci-iso/master/latest.iso"),
    )
    .unwrap();
    put(&src, "product/qa/backups/b.wbk", b"backup", 1_600_000_000);
    put(
        &src,
        "product/RDPClient/rdpclient_1.0.tar.gz",
        b"rdp",
        1_600_000_000,
    );
    put(
        &src,
        "java/apache-maven-3.9-bin.tar.gz",
        b"maven",
        1_600_000_000,
    );
    put(&src, "java/tool~1.0.tar.gz", b"a tool", 1_600_000_000);
    put(&src, "packages/pool/a_1.0_amd64.deb", b"deb", 1_600_000_000);
    put(&src, "repositories/iso/x.iso", b"x", 1_600_000_000);
    r.start();
    for (from, to) in [
        ("old/product/ci-iso", "product:ci-iso/"),
        ("old/product/qa", "product:qa/"),
        ("old/product/RDPClient", "product:RDPClient/"),
        ("old/java", "tools:java/"),
        ("old/packages", "tools:packages/"),
        ("old/repositories/iso", "repositories:iso/"),
    ] {
        let (code, out, err) = r.import(from, to, &[]);
        assert_eq!(code, 0, "{from}: {out}{err}");
    }
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let file = |b: &[u8]| format!("sha256 {}", sha256(b));
    let moved = |to: &str| format!("301 {to}");
    let table: Vec<(&str, String)> = vec![
        ("/product/ci-iso/master/latest.iso", file(&iso)),
        ("/product/ci-iso/master/product-1.2.iso", file(&iso)),
        ("/product/qa/backups/b.wbk", file(b"backup")),
        ("/product/RDPClient/rdpclient_1.0.tar.gz", file(b"rdp")),
        ("/java/apache-maven-3.9-bin.tar.gz", file(b"maven")),
        ("/java/tool~1.0.tar.gz", file(b"a tool")),
        ("/java/tool%7E1.0.tar.gz", file(b"a tool")),
        ("/packages/pool/a_1.0_amd64.deb", file(b"deb")),
        ("/repositories/iso/x.iso", file(b"x")),
        ("/product/ci-iso/master", moved("/product/ci-iso/master/")),
        ("/product", moved("/product/")),
        ("/java", moved("/java/")),
        ("//java", moved("/java/")),
        ("/packages/pool", moved("/packages/pool/")),
        (
            "/product/ci-iso/master/?C=N;O=D",
            "listing latest.iso product-1.2.iso".into(),
        ),
        ("/product/", "listing RDPClient ci-iso qa".into()),
        (
            "/java/",
            "listing apache-maven-3.9-bin.tar.gz tool~1.0.tar.gz".into(),
        ),
        ("/nothing/here", "404".into()),
    ];
    for host in ["repositories.example", "old.example"] {
        for (path, want) in &table {
            let resp = http
                .get(format!("{}{path}", r.dist))
                .header("host", host)
                .header("accept", "application/json")
                .send()
                .await
                .unwrap();
            let status = resp.status().as_u16();
            let location = resp
                .headers()
                .get("location")
                .map(|l| l.to_str().unwrap().to_string());
            let body = resp.bytes().await.unwrap();
            let got = match status {
                200 if want.starts_with("listing") => {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let names: Vec<&str> = v["entries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|e| e["name"].as_str().unwrap())
                        .collect();
                    format!("listing {}", names.join(" "))
                }
                200 => file(&body),
                301 => moved(&location.unwrap_or_default()),
                s => s.to_string(),
            };
            assert_eq!(&got, want, "{host} {path}");
        }
    }
    // A tree selector through the alias reads the tree it names.
    let tree = r
        .open()
        .current(&top_of("tools", "java"))
        .unwrap()
        .unwrap()
        .1
        .current
        .digest;
    let resp = http
        .get(format!("{}/java/@{tree}/tool~1.0.tar.gz", r.dist))
        .header("host", "old.example")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"a tool");
    // A host that sees none of the roots, alias included.
    let resp = http
        .get(format!("{}/java/apache-maven-3.9-bin.tar.gz", r.dist))
        .header("host", "elsewhere.example")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 404);
}

/// An import is judged by the store it writes to: under way as a store is displaced, it is
/// answered as done but when that is the artifact store.
#[test]
fn an_import_is_lost_with_the_artifact_store_alone() {
    for (name, code) in [("store", 0), ("artifacts", 1)] {
        let mut r = Registry::new(&format!("displaced-{name}"));
        put(&r.import.join("one"), "a.bin", &noise(1 << 20, 4), 1);
        r.start();
        r.hold();
        let source = r.import.join("one");
        let client = r
            .command(&["--source", source.to_str().unwrap(), "--to", "release:one/"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        r.wait_held();
        let at = r.dir.join(name);
        std::fs::rename(&at, r.dir.join("moved")).unwrap();
        std::fs::create_dir(&at).unwrap();
        r.release();
        let out = client.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{name}: {err}");
    }
}
