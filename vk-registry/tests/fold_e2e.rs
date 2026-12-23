//! `vk-registry fold` and `unfold`, run as the built binary: through a running registry, and
//! without a registry, alone on the store.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod folded;

const BIN: &str = env!("CARGO_BIN_EXE_vk-registry");

/// Two compressed files over 1 MiB that hold the same content. Folded, they take a fraction of
/// their size.
fn files() -> [(&'static str, Vec<u8>); 2] {
    let mut content = Vec::new();
    let mut x = 1u64;
    while content.len() < 1 << 20 {
        x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        write!(content, "{:08x} ", x >> 32).unwrap();
    }
    [("a.gz", 3), ("b.gz", 4)].map(|(name, times)| {
        let mut file = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        for _ in 0..times {
            file.write_all(&content).unwrap();
        }
        (name, file.finish().unwrap())
    })
}

/// The directories of a registry whose `product:top/` holds [`files`], and its config.
struct Site {
    dir: PathBuf,
    dist: std::net::SocketAddr,
    registry: Option<Child>,
    /// The file objects of [`files`].
    objects: Vec<String>,
}

impl Drop for Site {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Site {
    fn new(tag: &str) -> Site {
        Site::new_in(&std::env::temp_dir(), tag)
    }

    fn new_in(parent: &std::path::Path, tag: &str) -> Site {
        let dir = parent.join(format!("vk-registry-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let files = files();
        let files: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, &b[..])).collect();
        let (_, objects) = folded::publish(&dir.join("image"), &dir.join("artifacts"), &files);
        let hex = |o: &str| o.strip_prefix("sha256:").unwrap().to_string();
        let ports = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let [addr, dist] = ports.map(|l| l.local_addr().unwrap());
        let config = format!(
            "addr = \"{addr}\"\nroot = {:?}\n[artifacts]\nroot = {:?}\ncap = \"1G\"\n\
             [[publish.root]]\nname = \"product\"\naccess = \"anonymous\"\nhttp = true\n\
             [dist]\nhttp_addr = \"{dist}\"\n",
            dir.join("image"),
            dir.join("artifacts"),
        );
        std::fs::write(dir.join("config.toml"), config).unwrap();
        Site {
            dir,
            dist,
            registry: None,
            objects: objects.iter().map(|o| hex(&o.digest)).collect(),
        }
    }

    fn socket(&self) -> PathBuf {
        self.dir
            .join("artifacts")
            .join(vk_registry::fold_socket::SOCKET_NAME)
    }

    /// Run `vk-registry <command> --config <config of this site> <args>`. Returns the exit status
    /// and what the command printed.
    fn run(&self, command: &str, args: &[&str]) -> (i32, String) {
        let out = Command::new(BIN)
            .args([command, "--config"])
            .arg(self.dir.join("config.toml"))
            .args(args)
            .output()
            .unwrap();
        let said = [out.stdout, out.stderr].map(|b| String::from_utf8(b).unwrap());
        (out.status.code().unwrap_or(-1), said.concat())
    }

    fn start(&mut self) {
        let registry = Command::new(BIN)
            .args(["serve", "--config"])
            .arg(self.dir.join("config.toml"))
            .env_remove("NOTIFY_SOCKET")
            .stdout(Stdio::null())
            .spawn();
        self.registry = Some(registry.unwrap());
        let patience = Instant::now() + Duration::from_secs(60);
        while std::net::TcpStream::connect(self.dist).is_err() {
            assert!(Instant::now() < patience, "it does not serve");
            std::thread::sleep(Duration::from_millis(20));
        }
        // The registry listens before it accepts fold requests, and answers HTTP requests only once
        // it accepts them.
        self.get("a.gz");
    }

    fn stop(&mut self) {
        if let Some(mut registry) = self.registry.take() {
            let _ = registry.kill();
            let _ = registry.wait();
        }
    }

    /// Where the store holds the blob of sha256 `hex`, if it does.
    fn blob(&self, hex: &str) -> Option<PathBuf> {
        let found = Command::new("find")
            .arg(self.dir.join("artifacts/blobs"))
            .args(["-name", hex])
            .output();
        let found = String::from_utf8(found.unwrap().stdout).unwrap();
        found.lines().next().map(PathBuf::from)
    }

    /// Whether the store holds the chunk whose content is all of `bytes`.
    fn has_chunk(&self, bytes: &[u8]) -> bool {
        self.blob(&folded::sha256(bytes)).is_some()
    }

    fn gc(&self) {
        let (status, said) = self.run("gc", &["--grace-days", "0"]);
        assert_eq!(status, 0, "{said}");
    }

    fn get(&self, name: &str) -> Vec<u8> {
        let mut stream = std::net::TcpStream::connect(self.dist).unwrap();
        let get = format!(
            "GET /product/top/{name} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(get.as_bytes()).unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200 "));
        let head = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        answer.split_off(head)
    }
}

/// The running registry does the work and says what it did, and its readers see no difference.
#[test]
fn a_running_registry_folds_and_unfolds() {
    let mut site = Site::new("fold-served");
    site.start();
    let files = files();
    let check = |site: &Site, kept: bool| {
        site.gc();
        for (name, bytes) in &files {
            assert_eq!(site.has_chunk(bytes), kept, "{name}");
            assert!(site.get(name) == *bytes, "{name}");
        }
    };
    let (status, said) = site.run("fold", &["--all", "--dry-run"]);
    assert_eq!(
        (status, said.matches(": would be folded: ").count()),
        (0, 2),
        "{said}"
    );
    check(&site, true);

    let (status, said) = site.run("fold", &["product:top/", "--json"]);
    assert_eq!(status, 0, "{said}");
    let events: Vec<serde_json::Value> = said
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let paths: Vec<_> = events.iter().filter_map(|e| e["path"].as_str()).collect();
    assert_eq!(paths, ["product:top/a.gz", "product:top/b.gz"]);
    let end = events.last().unwrap();
    assert_eq!(end["summary"]["done"], 2, "{end}");
    let first = events.iter().find(|e| e["event"] == "file").unwrap();
    assert!(first["added"].as_u64().unwrap() < first["frees"].as_u64().unwrap());
    check(&site, false);
    let (status, said) = site.run("fold", &["--all"]);
    assert_eq!(
        (status, said.matches("already folded").count()),
        (0, 2),
        "{said}"
    );

    let (status, said) = site.run("unfold", &["product:top/a.gz"]);
    assert_eq!(
        (status, said.matches(": unfolded").count()),
        (0, 1),
        "{said}"
    );
    let (status, said) = site.run("unfold", &["--all"]);
    assert_eq!(
        (status, said.matches(": unfolded").count()),
        (0, 1),
        "{said}"
    );
    check(&site, true);
    assert_eq!(site.run("fold", &["product:none/"]).0, 1);
    assert_eq!(site.run("fold", &["product"]).0, 2);
    assert_eq!(site.run("fold", &[]).0, 2);
    assert_eq!(site.run("fold", &["--all", "product:top/"]).0, 2);
}

/// With `[artifacts.fold]`, the registry folds by itself the files that are old enough, and no
/// others. While the section is there, neither the registry nor a command working alone unfolds a
/// file.
#[test]
fn a_registry_folds_files_as_they_age() {
    let mut site = Site::new_in(folded::roomy_dir(), "fold-aging");
    let config = site.dir.join("config.toml");
    let without = std::fs::read_to_string(&config).unwrap();
    let with = format!("{without}[artifacts.fold]\nafter = \"1h\"\n");
    // With this age, the registry looks for files to fold every 10 seconds.
    let short = format!("{without}[artifacts.fold]\nafter = \"1s\"\n");
    let files = files();
    let dated = |site: &Site, n: usize| {
        let blob = site.blob(&site.objects[n]).unwrap();
        std::fs::metadata(blob).unwrap().modified().unwrap()
    };
    // Neither file is old enough yet.
    let ahead = std::time::SystemTime::now() + Duration::from_secs(86_400);
    for n in 0..2 {
        let blob = std::fs::File::options()
            .write(true)
            .open(site.blob(&site.objects[n]).unwrap());
        blob.unwrap().set_modified(ahead).unwrap();
    }
    let old = std::time::SystemTime::now() - Duration::from_secs(60);
    let first = std::fs::File::options()
        .write(true)
        .open(site.blob(&site.objects[0]).unwrap());
    first.unwrap().set_modified(old).unwrap();

    std::fs::write(&config, &short).unwrap();
    site.start();
    let read_at = dated(&site, 0);
    let fold = |n: usize| {
        let folds = site.dir.join("artifacts/repos/folds");
        folds.join(&site.objects[n]).join("tags/current")
    };
    let patience = Instant::now() + Duration::from_secs(120);
    while !fold(0).exists() {
        assert!(Instant::now() < patience, "nothing is folded");
        std::thread::sleep(Duration::from_millis(100));
    }
    let (status, said) = site.run("unfold", &["--all"]);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains("remove the [artifacts.fold] section"),
        "{said}"
    );
    assert!(!fold(1).exists());
    site.gc();
    assert!(!site.has_chunk(&files[0].1) && site.has_chunk(&files[1].1));
    for (name, bytes) in &files {
        assert!(site.get(name) == *bytes, "{name}");
    }
    // The reads, the gc and the fold did not reset the file's age.
    assert_eq!(dated(&site, 0), read_at);
    site.stop();

    std::fs::write(&config, &with).unwrap();
    let (status, said) = site.run("unfold", &["--all"]);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains("remove the [artifacts.fold] section"),
        "{said}"
    );
    std::fs::write(&config, &without).unwrap();
    let (status, said) = site.run("unfold", &["--all"]);
    assert_eq!(status, 0, "{said}");
    assert!(site.has_chunk(&files[0].1));
}

/// If whoever reads the output leaves, the command ends without an error message and leaves the
/// rest of the work undone.
#[test]
fn a_reader_that_leaves_ends_the_run() {
    let mut site = Site::new("fold-pipe");
    let unread = |site: &Site, command: &str, args: &[&str]| {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(BIN)
            .args([command, "--config"])
            .arg(site.dir.join("config.toml"))
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();
        let said = String::from_utf8(out.stderr).unwrap();
        assert!(
            !said.contains("panicked") && !said.contains("Broken pipe"),
            "{said}"
        );
        out.status.code()
    };
    assert_eq!(unread(&site, "fold", &["--all"]), Some(4));
    let (_, said) = site.run("fold", &["--all"]);
    assert_eq!(said.matches("already folded").count(), 1, "{said}");
    // The only file was already unfolded when the command saw that its reader had left.
    assert_eq!(unread(&site, "unfold", &["product:top/a.gz"]), Some(0));
    site.start();
    assert_eq!(unread(&site, "fold", &["--all", "--json"]), Some(4));
}

/// With no registry, the command does the work itself, alone on the store. The command is refused
/// while anything has the store open, whether or not something listens on the socket.
#[test]
fn without_a_registry_the_command_folds() {
    use std::os::unix::net::UnixListener;
    let mut site = Site::new("fold-alone");
    let store = vk_registry::Store::new(site.dir.join("artifacts")).unwrap();
    let (status, said) = site.run("fold", &["--all"]);
    assert_eq!(status, 4, "{said}");
    assert!(said.contains("is in use"), "{said}");
    // With `--json`, the reason is in the last event.
    let (status, said) = site.run("fold", &["--all", "--json"]);
    let end: serde_json::Value = serde_json::from_str(&said).unwrap();
    assert_eq!(
        (status, &end["event"], &end["status"]),
        (4, &"end".into(), &"again".into())
    );
    assert!(
        end["reason"].as_str().unwrap().contains("is in use"),
        "{end}"
    );
    // Something listens on the socket, but closes the connection without an answer.
    let listener = UnixListener::bind(site.socket()).unwrap();
    let closes = std::thread::spawn(move || drop(listener.accept().unwrap()));
    let (status, said) = site.run("unfold", &["--all"]);
    assert_eq!(status, 4, "{said}");
    assert!(said.contains("is in use"), "{said}");
    closes.join().unwrap();
    drop(store);

    let socket = site.socket();
    let out = Command::new(BIN)
        .args(["fold", "--all", "--socket"])
        .arg(&socket)
        .output();
    assert_eq!(out.unwrap().status.code(), Some(4));

    let (status, said) = site.run("fold", &["--all"]);
    assert_eq!((status, said.matches(": folded").count()), (0, 2), "{said}");
    site.gc();
    let files = files();
    assert!(files.iter().all(|(_, bytes)| !site.has_chunk(bytes)));
    let (status, said) = site.run("unfold", &["--all"]);
    assert_eq!(
        (status, said.matches(": unfolded").count()),
        (0, 2),
        "{said}"
    );
    site.gc();
    site.start();
    for (name, bytes) in &files {
        assert!(site.get(name) == *bytes, "{name}");
    }
}
