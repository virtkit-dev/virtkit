//! Reaching the hub: its URL, TLS, enrollment, and the files a peer keeps beside its key.

use std::io::{BufRead, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use vk_hub_proto::{EnrollRequest, ErrorBody};

/// The most a token or a peer's own file is read to.
pub const MAX_INPUT: u64 = 1 << 20;

/// Where `join` reads the enrollment token from.
pub enum TokenSource {
    /// Given on the command line, where other local users can read it in the process list.
    Literal(String),
    Stdin,
    File(PathBuf),
}

impl TokenSource {
    /// Whether the token was given on the command line, where other local users can read it
    /// in the process list: the caller warns.
    pub fn on_command_line(&self) -> bool {
        matches!(self, TokenSource::Literal(_))
    }

    /// The token, one line of text without whitespace.
    pub fn read(&self) -> Result<String> {
        let text = match self {
            TokenSource::Literal(token) => token.clone(),
            // One line, so a token piped from a terminal or a process that keeps its end
            // open is taken without waiting for EOF.
            TokenSource::Stdin => {
                let mut line = String::new();
                std::io::stdin()
                    .lock()
                    .take(MAX_INPUT)
                    .read_line(&mut line)
                    .context("reading the token on stdin")?;
                line
            }
            TokenSource::File(path) => {
                let mut text = String::new();
                std::fs::File::open(path)
                    .and_then(|f| f.take(MAX_INPUT).read_to_string(&mut text))
                    .with_context(|| format!("reading the token from {}", path.display()))?;
                text
            }
        };
        let token = text.trim();
        if token.is_empty() || token.contains(char::is_whitespace) {
            bail!("expected one enrollment token, as `vk-hub token create` prints it");
        }
        Ok(token.to_string())
    }
}

/// Another process holds the state dir's lock.
#[derive(Debug)]
pub struct Locked(pub String);

impl std::fmt::Display for Locked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Locked {}

/// Try to lock `<dir>/<file>` up to `tries` times, 100 ms apart. On contention, [`Locked`]
/// reports `who` as the holder. If the locked file has moved, release its lock and use any
/// remaining tries on the replacement. If the path is missing on reopen, the root cause is
/// an `io::Error` of kind `NotFound`. Dropping the [`vk_fs::LockFile`] releases the lock
/// even if a forked child still has the descriptor open.
pub fn lock_tries(dir: &Path, file: &str, tries: u32, who: &str) -> Result<vk_fs::LockFile> {
    lock_tries_with(dir, file, tries, who, || {
        std::thread::sleep(Duration::from_millis(100))
    })
}

/// [`lock_tries`] calling `wait` between attempts instead of sleeping 100 ms.
pub fn lock_tries_with(
    dir: &Path,
    file: &str,
    tries: u32,
    who: &str,
    mut wait: impl FnMut(),
) -> Result<vk_fs::LockFile> {
    let path = dir.join(file);
    let open = |create| {
        std::fs::File::options()
            .write(true)
            .create(create)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map(vk_fs::LockFile::new)
    };
    let mut file = open(true).with_context(|| format!("opening {}", path.display()))?;
    for attempt in 0..tries {
        // SAFETY: the fd is owned by `file`, which outlives the call; flock returns 0 or -1.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            if is_at(&file, &path)? {
                return Ok(file);
            }
            // Reopen without creating. `join --replace` creates the new lock file before
            // releasing the old lock.
            file = open(false)
                .with_context(|| format!("{} was replaced or removed meanwhile", path.display()))?;
        } else {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::WouldBlock {
                return Err(e).with_context(|| format!("locking {}", path.display()));
            }
        }
        if attempt + 1 < tries {
            wait();
        }
    }
    Err(anyhow::Error::new(Locked(format!(
        "another `{who}` is running on {} — one at a time per state dir",
        dir.display()
    ))))
}

/// Whether `path` still names `file`. Keeping the file open prevents inode reuse.
fn is_at(file: &std::fs::File, path: &Path) -> Result<bool> {
    let opened = file
        .metadata()
        .with_context(|| format!("statting {}", path.display()))?;
    match std::fs::symlink_metadata(path) {
        Ok(now) => Ok((now.dev(), now.ino()) == (opened.dev(), opened.ino())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("statting {}", path.display())),
    }
}

/// The certificates of a PEM bundle, refusing one that holds none.
pub fn roots_from_pem(pem: &[u8], origin: &Path) -> Result<rustls::RootCertStore> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem) {
        let cert =
            cert.with_context(|| format!("reading certificates from {}", origin.display()))?;
        roots
            .add(cert)
            .with_context(|| format!("adding a CA certificate from {}", origin.display()))?;
    }
    if roots.is_empty() {
        bail!("{} holds no certificate", origin.display());
    }
    Ok(roots)
}

/// Verify sessions against the CA copied at `join` alone, if supplied: a private-CA hub
/// must not also be trusted through public roots. Otherwise use the platform verifier,
/// like `vk`'s other HTTPS clients.
pub fn client_tls(ca: Option<&Path>) -> Result<Arc<rustls::ClientConfig>> {
    match ca {
        Some(path) => client_tls_with(Some((&read_nofollow(path)?, path))),
        None => client_tls_with(None),
    }
}

/// [`client_tls`] with the CA's PEM already read, and where from, for messages.
pub fn client_tls_with(ca: Option<(&[u8], &Path)>) -> Result<Arc<rustls::ClientConfig>> {
    // TLS 1.3 only: the auth signs the connection's exporter, which TLS 1.2 ties to the
    // handshake only with the extended master secret (RFC 7627).
    let builder = rustls::ClientConfig::builder_with_provider(vk_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("building the TLS client config")?;
    let config = match ca {
        Some((pem, path)) => builder
            .with_root_certificates(roots_from_pem(pem, path)?)
            .with_no_client_auth(),
        None => {
            use rustls_platform_verifier::BuilderVerifierExt;
            builder
                .with_platform_verifier()
                .context("loading the platform's TLS verifier")?
                .with_no_client_auth()
        }
    };
    Ok(Arc::new(config))
}

/// The hub's URL without a trailing slash, checked: `https`, or `http` to a loopback hub —
/// the hub refuses cleartext off loopback, and a peer should not send its enrollment token
/// that way either — and nothing but scheme, host and port.
pub fn normalize_hub_url(hub: &str) -> Result<String> {
    let url = reqwest::Url::parse(hub).with_context(|| format!("parsing the hub URL {hub:?}"))?;
    let host = url.host_str().context("the hub URL has no host")?;
    let loopback = host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => bail!("{hub}: a hub off loopback is reached over https"),
        other => bail!("{hub}: expected an https URL, not {other}"),
    }
    if url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        bail!("{hub}: give the hub's base URL, scheme://host[:port]");
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// A file of the peer's, up to [`MAX_INPUT`], refusing a symlink in its place. A missing one
/// is an `io::Error` of kind `NotFound` at the root of the chain.
pub fn read_nofollow(path: &Path) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .and_then(|f| f.take(MAX_INPUT).read_to_end(&mut buf))
        .map_err(|e| anyhow::Error::new(e).context(format!("reading {}", path.display())))?;
    Ok(buf)
}

/// [`read_nofollow`] of a file below an open directory.
pub fn read_at(at: &vk_fs::At<'_>) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    at.open()
        .and_then(|f| f.take(MAX_INPUT).read_to_end(&mut buf))
        .map_err(|e| anyhow::Error::new(e).context(format!("reading {}", at.display())))?;
    Ok(buf)
}

pub fn is_not_found(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// `dir`, `0700` — it holds the peer's private key — and [`check_private`].
pub fn create_dir(dir: &Path) -> Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    check_private(dir)
}

/// Check that `dir` is private to this process's effective uid, using [`check_private_to`].
pub fn check_private(dir: &Path) -> Result<()> {
    // SAFETY: `geteuid` reads this process's own id and cannot fail.
    check_private_to(dir, unsafe { libc::geteuid() })
}

/// [`check_private`] of a directory already open.
pub fn check_private_dir(dir: &vk_fs::Dir) -> Result<()> {
    let st = dir
        .stat()
        .with_context(|| format!("statting {}", dir.shown().display()))?;
    // SAFETY: `geteuid` reads this process's own id and cannot fail.
    private_to(dir.shown(), (st.uid, st.mode), unsafe { libc::geteuid() })
}

/// That `dir` is a directory of `uid`'s that nobody else can enter, judged off a descriptor
/// opened without following a symlink. A missing one is an `io::Error` of kind `NotFound` at
/// the root of the chain.
pub fn check_private_to(dir: &Path, uid: u32) -> Result<()> {
    let meta = std::fs::File::from(vk_fs::open_dir_nofollow(dir)?)
        .metadata()
        .with_context(|| format!("statting {}", dir.display()))?;
    private_to(dir, (meta.uid(), meta.mode()), uid)
}

/// That a directory with `owner` and `mode` is `uid`'s and nobody else can enter it.
fn private_to(dir: &Path, (owner, mode): (u32, u32), uid: u32) -> Result<()> {
    if owner != uid || mode & 0o077 != 0 {
        bail!(
            "{} must belong to uid {uid} and be private to it (chmod 700); it is uid {owner} \
             with mode {:o}",
            dir.display(),
            mode & 0o7777
        );
    }
    Ok(())
}

/// `POST` enrollment request `ask` to `<hub><path>` and return the hub's response.
pub async fn enroll<R: serde::de::DeserializeOwned>(
    hub: &str,
    path: &str,
    ca_pem: Option<&[u8]>,
    ask: &EnrollRequest,
) -> Result<R> {
    // TLS 1.3 like the session, and no redirect: the token goes to the hub named and nowhere
    // else.
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_version_min(reqwest::tls::Version::TLS_1_3);
    if let Some(pem) = ca_pem {
        let certs =
            reqwest::Certificate::from_pem_bundle(pem).context("reading the CA certificates")?;
        builder = builder.tls_certs_only(certs);
    }
    let client = builder.build().context("building the HTTPS client")?;
    let url = format!("{hub}{path}");
    let mut resp = client
        .post(&url)
        .json(ask)
        .send()
        .await
        .with_context(|| format!("enrolling with {hub}"))?;
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("reading the hub's answer")? {
        if body.len().saturating_add(chunk.len()) > vk_hub_proto::MAX_MESSAGE {
            bail!(
                "the hub's answer is larger than {} bytes",
                vk_hub_proto::MAX_MESSAGE
            );
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let why = serde_json::from_slice::<ErrorBody>(&body)
            .map(|e| vk_hub_proto::display_safe(&e.error))
            .unwrap_or_else(|_| format!("HTTP {status}"));
        bail!("the hub refused the enrollment: {why}");
    }
    serde_json::from_slice(&body).context("the hub's enrollment answer is malformed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_urls_are_https_or_loopback_http_and_bare() {
        assert_eq!(
            normalize_hub_url("https://hub.example.com/").unwrap(),
            "https://hub.example.com"
        );
        assert_eq!(
            normalize_hub_url("https://hub:8443").unwrap(),
            "https://hub:8443"
        );
        assert_eq!(
            normalize_hub_url("http://127.0.0.1:8443").unwrap(),
            "http://127.0.0.1:8443"
        );
        assert!(normalize_hub_url("http://[::1]:8443").is_ok());
        assert!(normalize_hub_url("http://localhost:8443").is_ok());
        for bad in [
            "http://hub.example.com",
            "ftp://hub",
            "https://hub/v1",
            "https://u@hub",
            "https://:p@hub",
            "https://hub/?x=1",
            "https://hub/#top",
            "hub:8443",
        ] {
            assert!(normalize_hub_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_token_file_holds_exactly_one_token() {
        let dir = std::env::temp_dir().join(format!("vk-peer-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        create_dir(&dir).unwrap();
        let path = dir.join("t");
        std::fs::write(&path, "vkh_abc\n").unwrap();
        assert_eq!(TokenSource::File(path.clone()).read().unwrap(), "vkh_abc");
        for bad in ["", "\n", "vkh_a vkh_b\n"] {
            std::fs::write(&path, bad).unwrap();
            assert!(TokenSource::File(path.clone()).read().is_err(), "{bad:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_ca_bundle_without_a_certificate_is_refused() {
        let err = roots_from_pem(b"not a certificate\n", Path::new("x.pem")).unwrap_err();
        assert!(format!("{err:#}").contains("no certificate"), "{err:#}");
    }
}
