//! Distribution keys (`[dist] keys`) grant read access to publication roots with
//! `key` access. The registry stores each key's SHA-256 hash, name and allowed roots.
//! The reloader rereads the file every few seconds. Removed keys stop working within
//! [`KEYS_STALE`] even if the reloader stalls.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use hyper::HeaderMap;

/// What every distribution key starts with.
pub const KEY_PREFIX: &str = "vkp_";

/// A key set read longer ago than this admits no key.
pub const KEYS_STALE: Duration = Duration::from_secs(30);

/// How often the reloader reads the file.
pub const KEYS_RECHECK: Duration = Duration::from_secs(5);

/// The longest key file read.
const MAX_FILE: u64 = 1 << 20;

/// The roots a key reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    Roots(BTreeSet<String>),
}

impl Scope {
    fn covers(&self, root: &str) -> bool {
        match self {
            Scope::All => true,
            Scope::Roots(r) => r.contains(root),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Key {
    hash: [u8; 32],
    name: String,
    scope: Scope,
}

/// The keys of one reading of the file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySet {
    keys: Vec<Key>,
}

/// What a presented key is for a root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checked<'a> {
    /// No key of the set: 401.
    Unknown,
    /// A key whose scope lacks the root: 403.
    Denied,
    /// The key of that name reads the root.
    Admitted(&'a str),
}

impl KeySet {
    /// The keys `text` lists, one per line, `sha256:<hex> <name> <root>[,<root>…]` or `*`;
    /// blank lines and `#` comments skipped. `known` says whether a root is configured.
    pub fn parse(text: &str, known: &dyn Fn(&str) -> bool) -> Result<KeySet> {
        let mut keys: Vec<Key> = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let n = n + 1;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [hash, name, scope] = fields[..] else {
                bail!("line {n}: expected sha256:<64 hex digits>, a name and the roots it reads");
            };
            let hash = hash
                .strip_prefix("sha256:")
                .and_then(decode_hash)
                .with_context(|| format!("line {n}: expected sha256:<64 hex digits>"))?;
            if !name.bytes().all(|b| b.is_ascii_graphic()) {
                bail!("line {n}: a key's name is printable ASCII without spaces");
            }
            let scope = parse_scope(scope, known).with_context(|| format!("line {n}"))?;
            if keys.iter().any(|k| k.hash == hash) {
                bail!("line {n}: the key {name} is listed twice");
            }
            keys.push(Key {
                hash,
                name: name.to_string(),
                scope,
            });
        }
        Ok(KeySet { keys })
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The names of the keys, in file order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|k| k.name.as_str())
    }

    /// Whether `presented` reads `root`; every key compared in full.
    pub fn check(&self, presented: &str, root: &str) -> Checked<'_> {
        let hash: [u8; 32] = {
            use sha2::Digest;
            sha2::Sha256::digest(presented.as_bytes()).into()
        };
        let mut found = None;
        for k in &self.keys {
            if crate::auth::constant_eq(&k.hash, &hash) && found.is_none() {
                found = Some(k);
            }
        }
        match found {
            None => Checked::Unknown,
            Some(k) if k.scope.covers(root) => Checked::Admitted(&k.name),
            Some(_) => Checked::Denied,
        }
    }
}

fn parse_scope(scope: &str, known: &dyn Fn(&str) -> bool) -> Result<Scope> {
    if scope == "*" {
        return Ok(Scope::All);
    }
    let mut roots = BTreeSet::new();
    for r in scope.split(',') {
        if r == "*" {
            bail!("a scope is * or a list of roots, not both");
        }
        if !known(r) {
            bail!("{r:?} is not a [[publish.root]]");
        }
        roots.insert(r.to_string());
    }
    Ok(Scope::Roots(roots))
}

fn decode_hash(hex: &str) -> Option<[u8; 32]> {
    let digest = format!("sha256:{hex}");
    let raw = crate::digest_hex(&digest)?;
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(raw.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The key file and its last reading.
pub struct Keys {
    path: PathBuf,
    roots: BTreeSet<String>,
    /// The set, and the instant before the file it came from was opened.
    state: RwLock<(Arc<KeySet>, Instant)>,
    /// The last error logged, so one that persists is logged once.
    logged: Mutex<Option<String>>,
}

impl Keys {
    /// Load keys for the configured `roots` from `path`. Errors abort startup.
    /// Later read errors leave the registry running with no keys.
    pub fn load(path: &Path, roots: impl IntoIterator<Item = String>) -> Result<Keys> {
        let roots: BTreeSet<String> = roots.into_iter().collect();
        let observed = Instant::now();
        let set = read(path, &roots)?;
        if let Ok(file) = std::fs::File::open(path) {
            crate::warn_if_file_mode(
                &file,
                path,
                0o022,
                "the [dist] keys file",
                "others may add keys to it — restrict it to 0600 or 0644",
            );
        }
        Ok(Keys {
            path: path.to_path_buf(),
            roots,
            state: RwLock::new((Arc::new(set), observed)),
            logged: Mutex::new(None),
        })
    }

    /// Reread the file synchronously. Clear the set on error so a revoked key
    /// cannot survive a failed reload.
    pub fn refresh(&self) {
        self.refresh_observed(Instant::now());
    }

    /// [`Keys::refresh`] with `observed` recorded before opening the file.
    /// A slow read must count against the set's lifetime.
    fn refresh_observed(&self, observed: Instant) {
        let set = match read(&self.path, &self.roots) {
            Ok(set) => {
                *self.logged.lock().unwrap_or_else(|e| e.into_inner()) = None;
                set
            }
            Err(e) => {
                let e = format!("{e:#}");
                let mut logged = self.logged.lock().unwrap_or_else(|e| e.into_inner());
                if logged.as_deref() != Some(e.as_str()) {
                    eprintln!("vk-registry: dist keys: {e}; no key is accepted until it reads");
                    *logged = Some(e);
                }
                KeySet::default()
            }
        };
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if *state.0 != set {
            let names: Vec<&str> = set.names().collect();
            eprintln!(
                "vk-registry: dist keys: {} keys ({})",
                set.len(),
                names.join(", ")
            );
        }
        *state = (Arc::new(set), observed);
    }

    /// The set, if it was read within [`KEYS_STALE`].
    pub fn fresh(&self) -> Option<Arc<KeySet>> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        (state.1.elapsed() <= KEYS_STALE).then(|| Arc::clone(&state.0))
    }

    /// Reload on a dedicated thread for the life of the process. Catch panics
    /// and wait [`KEYS_RECHECK`] between attempts.
    pub fn spawn_reloader(self: &Arc<Self>) -> Result<()> {
        let keys = Arc::clone(self);
        std::thread::Builder::new()
            .name("dist-keys".into())
            .spawn(move || {
                loop {
                    // First at once: the set read at start may be stale by now.
                    let refreshed =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| keys.refresh()));
                    if refreshed.is_err() {
                        eprintln!("vk-registry: dist keys: a reading panicked");
                    }
                    std::thread::sleep(KEYS_RECHECK);
                }
            })
            .context("starting the dist keys reloader")?;
        Ok(())
    }
}

/// One reading: opened without following a link and without blocking, checked to be a plain
/// file, read whole up to [`MAX_FILE`] and parsed.
fn read(path: &Path, roots: &BTreeSet<String>) -> Result<KeySet> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a plain file", path.display());
    }
    let mut text = String::new();
    file.take(MAX_FILE + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading {}", path.display()))?;
    if text.len() as u64 > MAX_FILE {
        bail!("{} is over {MAX_FILE} bytes", path.display());
    }
    KeySet::parse(&text, &|r| roots.contains(r)).with_context(|| path.display().to_string())
}

/// Generate a key named `name` and its key file entry. A `scope` of `None` grants
/// access to all roots.
pub fn new_key(name: &str, scope: Option<&[String]>) -> Result<(String, String)> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("a key's name is printable ASCII without spaces");
    }
    let scope = match scope {
        None => "*".to_string(),
        Some([]) => bail!("a key reads at least one root"),
        Some(roots) => {
            if roots
                .iter()
                .any(|r| r == "*" || !vk_hub_proto::token::valid_root_name(r))
            {
                bail!("a root is named as in [[publish.root]]");
            }
            roots.join(",")
        }
    };
    let key = format!("{KEY_PREFIX}{}", crate::accounts::random_token(32));
    let line = format!(
        "sha256:{} {name} {scope}",
        crate::sha256_hex_raw(key.as_bytes())
    );
    Ok((key, line))
}

/// Accept one `Authorization` header with `Bearer <key>` or the key as a `Basic`
/// password. Ignore the username. Treat duplicate headers, other schemes and
/// malformed keys as unknown without hashing them.
pub fn presented(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(hyper::header::AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, credential) = value.trim().split_once(' ')?;
    let credential = credential.trim();
    let key = if scheme.eq_ignore_ascii_case("bearer") {
        credential.to_string()
    } else if scheme.eq_ignore_ascii_case("basic") {
        let decoded = crate::auth::base64_decode(credential)?;
        let decoded = String::from_utf8(decoded).ok()?;
        decoded.split_once(':')?.1.to_string()
    } else {
        return None;
    };
    well_formed(&key).then_some(key)
}

fn well_formed(key: &str) -> bool {
    key.strip_prefix(KEY_PREFIX).is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn known(r: &str) -> bool {
        ["product", "private", "docs"].contains(&r)
    }

    fn roots() -> Vec<String> {
        ["product", "private", "docs"].map(String::from).to_vec()
    }

    fn hash_of(key: &str) -> String {
        format!("sha256:{}", crate::sha256_hex_raw(key.as_bytes()))
    }

    fn key(n: u8) -> String {
        format!("{KEY_PREFIX}{}", format!("{n:02x}").repeat(32))
    }

    #[test]
    fn a_keys_file_lists_hashes_names_and_roots() {
        let text = format!(
            "# readers\n\n{} mirror *\n  {} ci product,private  \n",
            hash_of(&key(1)),
            hash_of(&key(2))
        );
        let set = KeySet::parse(&text, &known).unwrap();
        assert_eq!(set.names().collect::<Vec<_>>(), ["mirror", "ci"]);
        assert_eq!(set.check(&key(1), "docs"), Checked::Admitted("mirror"));
        assert_eq!(set.check(&key(2), "private"), Checked::Admitted("ci"));
        assert_eq!(set.check(&key(2), "docs"), Checked::Denied);
        assert_eq!(set.check(&key(3), "docs"), Checked::Unknown);
        let h = hash_of(&key(1));
        for bad in [
            h.to_string(),
            format!("{h} name"),
            format!("{h} name product extra"),
            format!("sha256:{} name *", "a".repeat(63)),
            format!("{} name *", "a".repeat(64)),
            format!("{h} na\u{e9}me *"),
            format!("{h} name *,product"),
            format!("{h} name product,*"),
            format!("{h} name other"),
            format!("{h} name product,"),
            format!("{h} one *\n{h} two product"),
        ] {
            assert!(KeySet::parse(&bad, &known).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_key_is_bearer_or_a_basic_password() {
        use hyper::header::{AUTHORIZATION, HeaderValue};
        let k = key(1);
        let with = |values: &[String]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(AUTHORIZATION, HeaderValue::from_str(v).unwrap());
            }
            presented(&h)
        };
        let basic = |s: &str| format!("Basic {}", base64(s.as_bytes()));
        assert_eq!(with(&[format!("Bearer {k}")]), Some(k.clone()));
        assert_eq!(with(&[format!("bearer  {k} ")]), Some(k.clone()));
        assert_eq!(with(&[basic(&format!("x:{k}"))]), Some(k.clone()));
        assert_eq!(with(&[basic(&format!(":{k}"))]), Some(k.clone()));
        for refused in [
            vec![],
            vec![format!("Bearer {k}"), format!("Bearer {k}")],
            vec![format!("Token {k}")],
            vec![basic(&k)],
            vec![format!("Bearer vkm_{}", "a".repeat(64))],
            vec![format!("Bearer {}", k.to_uppercase())],
            vec![format!("Bearer {k}0")],
            vec!["Bearer".to_string()],
        ] {
            assert_eq!(with(&refused), None, "{refused:?}");
        }
    }

    pub(crate) fn base64(bytes: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= c.len() {
                    out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn a_new_key_matches_its_line() {
        let (k, line) = new_key("mirror", None).unwrap();
        assert!(well_formed(&k), "{k}");
        let set = KeySet::parse(&line, &known).unwrap();
        assert_eq!(set.check(&k, "docs"), Checked::Admitted("mirror"));
        let scoped = ["product".to_string(), "docs".to_string()];
        let (k, line) = new_key("ci", Some(&scoped)).unwrap();
        assert!(line.ends_with(" ci product,docs"), "{line}");
        let set = KeySet::parse(&line, &known).unwrap();
        assert_eq!(set.check(&k, "docs"), Checked::Admitted("ci"));
        assert_eq!(set.check(&k, "private"), Checked::Denied);
        assert!(new_key("two words", None).is_err());
        assert!(new_key("", None).is_err());
        assert!(new_key("x", Some(&[])).is_err());
        assert!(new_key("x", Some(&["*".to_string()])).is_err());
    }

    fn dir(tag: &str) -> PathBuf {
        let d = crate::testtmp::root().join(format!("dist-keys-{tag}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn admits(keys: &Keys, k: &str) -> bool {
        keys.fresh()
            .is_some_and(|s| matches!(s.check(k, "docs"), Checked::Admitted(_)))
    }

    #[test]
    fn a_keys_file_change_takes_effect() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("change");
        let path = d.join("keys");
        let line = |n: u8| format!("{} k{n} *\n", hash_of(&key(n)));
        std::fs::write(&path, line(1)).unwrap();
        assert!(Keys::load(&path, roots()).is_ok());
        assert!(Keys::load(&d.join("missing"), roots()).is_err());
        std::fs::write(d.join("bad"), "garbage\n").unwrap();
        assert!(Keys::load(&d.join("bad"), roots()).is_err());
        let keys = Keys::load(&path, roots()).unwrap();
        assert!(admits(&keys, &key(1)));
        // added
        std::fs::write(&path, line(1) + &line(2)).unwrap();
        keys.refresh();
        assert!(admits(&keys, &key(1)) && admits(&keys, &key(2)));
        // removed
        std::fs::write(&path, line(2)).unwrap();
        keys.refresh();
        assert!(!admits(&keys, &key(1)) && admits(&keys, &key(2)));
        // replaced by a rename
        std::fs::write(d.join("new"), line(3)).unwrap();
        std::fs::rename(d.join("new"), &path).unwrap();
        keys.refresh();
        assert!(!admits(&keys, &key(2)) && admits(&keys, &key(3)));
        // broken, then fixed
        std::fs::write(&path, line(3) + "garbage\n").unwrap();
        keys.refresh();
        assert!(!admits(&keys, &key(3)));
        std::fs::write(&path, line(3)).unwrap();
        keys.refresh();
        assert!(admits(&keys, &key(3)));
        // unreadable, then readable again with its content untouched (unless root reads it)
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        keys.refresh();
        let root = std::fs::read(&path).is_ok();
        assert_eq!(admits(&keys, &key(3)), root);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        keys.refresh();
        assert!(admits(&keys, &key(3)));
        // a symlink, a directory
        std::fs::write(d.join("target"), line(3)).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(d.join("target"), &path).unwrap();
        keys.refresh();
        assert!(!admits(&keys, &key(3)));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        keys.refresh();
        assert!(!admits(&keys, &key(3)));
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, line(3)).unwrap();
        keys.refresh();
        assert!(admits(&keys, &key(3)));
    }

    #[test]
    fn stale_keys_read_nothing() {
        let d = dir("stale");
        let path = d.join("keys");
        let line = |n: u8| format!("{} k{n} *\n", hash_of(&key(n)));
        std::fs::write(&path, line(1)).unwrap();
        let keys = Keys::load(&path, roots()).unwrap();
        assert!(admits(&keys, &key(1)));
        let Some(long_ago) = Instant::now().checked_sub(KEYS_STALE + Duration::from_secs(1)) else {
            return;
        };
        // Simulate a read that outlasts the freshness window. Even a key still
        // listed in the file must fail.
        keys.refresh_observed(long_ago);
        assert!(keys.fresh().is_none());
        assert!(!admits(&keys, &key(1)));
        keys.refresh();
        assert!(admits(&keys, &key(1)));
        // Reread in-place changes even when size and modification time match.
        let meta = std::fs::metadata(&path).unwrap();
        std::fs::write(&path, line(2)).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(meta.modified().unwrap())
            .unwrap();
        keys.refresh();
        assert!(!admits(&keys, &key(1)) && admits(&keys, &key(2)));
    }
}
