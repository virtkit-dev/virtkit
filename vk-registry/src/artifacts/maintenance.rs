//! Maintenance keys (`[artifacts] maintenance_keys`): bearer credentials for an operator's
//! scripts, apart from job tokens and the mode's own credentials. A key reads every
//! publication directory, removes what no job may (non-empty directories, ordered and
//! created-once paths, and other pipelines' entries) and revokes files. The registry holds
//! only each key's sha256.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};
use hyper::HeaderMap;

/// Identifies maintenance keys before the registry checks the mode's own credentials.
pub const KEY_PREFIX: &str = "vkm_";

/// Maximum key file size in bytes.
const MAX_FILE: u64 = 1 << 20;

/// Each accepted key's SHA-256 and the name used in logs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceKeys {
    keys: Vec<([u8; 32], String)>,
}

impl MaintenanceKeys {
    /// Read one `sha256:<hex> [name]` per line from `path`, skipping blank lines and `#`
    /// comments. Reject symlinks and warn if others can write the file and thus add keys.
    pub fn load(path: &Path) -> Result<Self> {
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .with_context(|| format!("opening {}", path.display()))?
        };
        crate::warn_if_file_mode(
            &file,
            path,
            0o022,
            "the maintenance key file",
            "others may add keys to it — restrict it to 0600 or 0644",
        );
        let mut text = String::new();
        file.take(MAX_FILE + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("reading {}", path.display()))?;
        if text.len() as u64 > MAX_FILE {
            bail!("{} is over {MAX_FILE} bytes", path.display());
        }
        Self::parse(&text).with_context(|| path.display().to_string())
    }

    fn parse(text: &str) -> Result<Self> {
        let mut keys = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (hash, name) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let hash = hash
                .strip_prefix("sha256:")
                .and_then(decode_hash)
                .with_context(|| {
                    format!(
                        "line {}: expected sha256:<64 hex digits> and an optional name",
                        n + 1
                    )
                })?;
            let name = name.trim();
            if name.chars().any(char::is_control) {
                bail!("line {}: a key's name is printable", n + 1);
            }
            let name = if name.is_empty() {
                format!("key {}", crate::hex_of(&hash[..4]))
            } else {
                name.to_string()
            };
            keys.push((hash, name));
        }
        Ok(MaintenanceKeys { keys })
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Compare every listed hash in full and return the first matching key's name.
    pub fn check(&self, presented: &str) -> Option<&str> {
        let hash: [u8; 32] = {
            use sha2::Digest;
            sha2::Sha256::digest(presented.as_bytes()).into()
        };
        let mut found = None;
        for (h, name) in &self.keys {
            if crate::auth::constant_eq(h, &hash) && found.is_none() {
                found = Some(name.as_str());
            }
        }
        found
    }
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

/// A new key, and the line naming it `name` in a key file.
pub fn new_key(name: &str) -> Result<(String, String)> {
    if name.chars().any(char::is_control) {
        bail!("a key's name is printable");
    }
    let key = format!("{KEY_PREFIX}{}", crate::accounts::random_token(32));
    let line = format!("sha256:{} {name}", crate::sha256_hex_raw(key.as_bytes()));
    Ok((key, line.trim_end().to_string()))
}

/// The maintenance key a request presents: `Authorization: Bearer vkm_…`.
pub(crate) fn presented(headers: &HeaderMap) -> Option<String> {
    let value = headers
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let (scheme, credential) = value.split_once(' ')?;
    let credential = credential.trim();
    (scheme.eq_ignore_ascii_case("bearer") && credential.starts_with(KEY_PREFIX))
        .then(|| credential.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_lists_hashes_and_names() {
        let (key, line) = new_key("prune").unwrap();
        assert!(key.starts_with(KEY_PREFIX) && key.len() == KEY_PREFIX.len() + 64);
        let (other, other_line) = new_key("").unwrap();
        let keys =
            MaintenanceKeys::parse(&format!("# operators\n\n{line}\n  {other_line}  \n")).unwrap();
        assert_eq!(keys.check(&key), Some("prune"));
        assert!(keys.check(&other).unwrap().starts_with("key "));
        assert_eq!(keys.check("vkm_00"), None);
        assert_eq!(keys.check(&key[..key.len() - 1]), None);
        for bad in [
            "sha256:abc",
            "abcd",
            &format!("sha512:{}", "a".repeat(64)),
            &format!("sha256:{}", "A".repeat(64)),
        ] {
            assert!(MaintenanceKeys::parse(bad).is_err(), "{bad}");
        }
        assert!(MaintenanceKeys::parse("").unwrap().is_empty());
    }

    #[test]
    fn only_a_bearer_maintenance_key_is_presented() {
        let headers = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(hyper::header::AUTHORIZATION, v.parse().unwrap());
            h
        };
        assert_eq!(
            presented(&headers("Bearer vkm_abc")).as_deref(),
            Some("vkm_abc")
        );
        assert_eq!(
            presented(&headers("bearer  vkm_abc ")).as_deref(),
            Some("vkm_abc")
        );
        assert_eq!(presented(&headers("Bearer vkt_abc")), None);
        assert_eq!(presented(&headers("Basic dm1rX2FiYw==")), None);
        assert_eq!(presented(&HeaderMap::new()), None);
    }

    #[test]
    fn a_key_file_is_read_without_following_a_symlink() {
        let dir = crate::testtmp::root().join("maintenance-keys");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (key, line) = new_key("ops").unwrap();
        std::fs::write(dir.join("keys"), format!("{line}\n")).unwrap();
        assert_eq!(
            MaintenanceKeys::load(&dir.join("keys"))
                .unwrap()
                .check(&key),
            Some("ops")
        );
        std::os::unix::fs::symlink(dir.join("keys"), dir.join("alias")).unwrap();
        assert!(MaintenanceKeys::load(&dir.join("alias")).is_err());
        assert!(MaintenanceKeys::load(&dir.join("missing")).is_err());
    }
}
