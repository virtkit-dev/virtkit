//! The `vk-registry` server library: a content-addressed OCI-distribution store plus the
//! HTTP server, pull-through relay, build-once lock, and client auth built on it.
//!
//! A minimal implementation of the OCI distribution v2 API — blob existence/upload
//! (chunked + monolithic) and manifest put/get — over a **content-addressed store on the
//! local filesystem**, so every client that points its `[registry]` at this server shares
//! one blob pool (the FastCDC+zstd dedup the client already does, now shared). `vk` links
//! this crate for its in-process `Store`; the `vk-registry` binary runs the server.
//!
//! Meant to run centrally and be shared by many runners: optional TLS (`tls_cert`/
//! `tls_key`) and client auth (a bearer token file, or HTTP Basic) gate it on a shared
//! network, and a loopback deployment can still run open. Install it as a `systemd --user`
//! service with `vk-registry install-service`. See `DESIGN.md` and the `config` module.
//!
//! Store layout under `--root` (default `$XDG_CACHE_HOME/virtkit/registry`):
//!   .layout                         `sharded-v1`; missing in an unsharded store, from
//!                                   before shards, whose blobs and markers are directly
//!                                   in their directories (see [`layout`])
//!   blobs/sha256/<hh>/<hex>         content-addressed blobs (chunks, configs, manifests,
//!                                   any kernel/initrd) — shared by all repos; `<hh>` the
//!                                   first two hex digits of the digest
//!   blobs/zstd/<hh>/<hex>           the same, stored as a zstd frame
//!   repos/<name>/tags/<tag>         file holding the tagged manifest's digest
//!   repos/<name>/manifests/<hex>    sidecar: that manifest's Content-Type
//!   repos/<name>/blobs/<h>/<hex>    empty marker: this blob is a member of this repo,
//!                                   which is what makes a blob read repo-scoped; `<h>`
//!                                   the first hex digit of the digest
//!   uploads/<id>                  upload session or staged request body
//!   uploads/owners/<id>           the repository that upload session was opened for

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::convert::Infallible;
use std::hash::BuildHasherDefault;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::ops::ControlFlow;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use vk_fs::At;

/// The file at `path`, held in its directory, for a test to hand a store.
#[cfg(test)]
pub(crate) fn held_at(path: &Path) -> vk_fs::Held {
    let dir = vk_fs::Dir::open(path.parent().unwrap()).unwrap();
    Arc::new(dir).hold(path.file_name().unwrap())
}

/// A name below a directory, which a test inspects by path.
#[cfg(test)]
pub(crate) trait TestPath {
    fn test_path(&self) -> PathBuf;
}

#[cfg(test)]
impl TestPath for At<'_> {
    fn test_path(&self) -> PathBuf {
        self.base().shown().join(self.rel())
    }
}

#[cfg(test)]
impl TestPath for vk_fs::Held {
    fn test_path(&self) -> PathBuf {
        self.dir().shown().join(self.name())
    }
}

/// Where `at` is, as a path: tests arrange and inspect stores by path.
#[cfg(test)]
pub(crate) fn path_of(at: impl TestPath) -> PathBuf {
    at.test_path()
}
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

/// Define the test `$name` twice, in a module of that name: `sharded`, and `unsharded`, with
/// the stores it makes unsharded as a vk-registry from before shards made them, and its
/// scratch directory apart.
#[cfg(test)]
macro_rules! in_both_layouts {
    ($(#[$meta:meta])* fn $name:ident() $body:block) => {
        mod $name {
            #[allow(unused_imports)]
            use super::*;

            $(#[$meta])*
            #[test]
            fn sharded() $body

            $(#[$meta])*
            #[test]
            fn unsharded() {
                let _unsharded = $crate::layout::NewUnsharded::set();
                $body
            }
        }
    };
}

pub mod accounts;
pub mod admin;
pub mod artifacts;
pub mod auth;
pub(crate) mod browse;
pub mod cachehome;
pub(crate) mod captions;
pub(crate) mod chunks;
pub mod client;
pub mod config;
pub(crate) mod files_put;
pub mod flat;
pub mod flatstore;
pub mod fold_socket;
pub(crate) mod forms;
pub mod handover;
mod held;
pub mod hostlock;
pub(crate) mod html;
pub mod hub;
pub mod hubtoken;
pub mod import_socket;
pub(crate) mod keys;
pub mod layout;
pub(crate) mod local;
pub use layout::shard_path;
pub mod lock;
pub mod migrate;
pub(crate) mod objects;
pub(crate) mod objindex;
pub mod oidc;
pub mod relay;
pub(crate) mod s3;
pub(crate) mod staging;
pub(crate) mod tags;
#[cfg(test)]
mod testtmp;
pub(crate) mod upload;
mod zctx;

pub use client::{ClientAuth, FailInfo, Held, LockClient};
pub use config::{DEFAULT_ADDR, ServerConfig};
pub use objects::valid_plain_file;
pub use s3::admissible_headers as s3_admissible_headers;

/// The client-auth model in force, resolved once at startup from [`config::AuthMode`].
/// One field rather than a shared-secret/accounts pair, so "one or the other, never both"
/// is what the type says instead of what a comment promises.
pub enum Authenticator {
    /// One shared secret for every client (`token_file`/`username`+`password_file`), or
    /// none at all.
    Shared(auth::Auth),
    /// Per-user sessions and scoped API keys — see [`accounts::resolve_principal`].
    /// The OIDC provider comes with the store rather than beside it: it is accounts mode's
    /// only login path, so [`config::ServerConfig::into_state`] can never produce one
    /// without the other.
    Accounts {
        db: Arc<accounts::Db>,
        oidc: Arc<oidc::OidcClient>,
    },
}

impl Authenticator {
    /// The `WWW-Authenticate` value an unauthenticated request is challenged with, `None`
    /// when the server is open.
    fn challenge_value(&self) -> Option<&'static str> {
        match self {
            Authenticator::Shared(auth) => auth.challenge_value(),
            Authenticator::Accounts { .. } => Some(accounts::CHALLENGE),
        }
    }
}

/// Everything a connection handler needs: the content-addressed store, the relay
/// upstreams (empty ⇒ a plain local registry, no mirroring), the build-once lock
/// authority, the client-auth scheme, and the optional TLS acceptor. Cheap to
/// clone-share via `Arc`.
pub struct ServerState {
    pub store: Arc<Store>,
    pub upstreams: Vec<relay::Upstream>,
    pub locks: lock::LockManager,
    pub auth: Authenticator,
    pub tls: Option<tokio_rustls::TlsAcceptor>,
    /// Enable the S3 view of the plain files (`/s3/`).
    pub s3: bool,
    /// The hub tokens taken, once enrolled with `[hub] tokens = true`.
    pub tokens: hubtoken::TokenGate,
    /// The listeners served through, to hand to a release.
    pub handover: handover::Handover,
}

impl ServerState {
    /// Whether a browser reaches this server over TLS — terminated here, or at a proxy,
    /// which is what the configured `public_url` says. It decides `Secure`, and with it
    /// the cookie names: a `__Host-` prefix is honoured only alongside `Secure`, so this
    /// is what both the writer and the reader of a cookie have to agree on. A deployment
    /// constant, deliberately: it must not vary per request, or a cookie set under one
    /// name would be read under the other.
    pub(crate) fn cookies_are_secure(&self) -> bool {
        self.tls.is_some()
            || matches!(
                &self.auth,
                Authenticator::Accounts { oidc, .. } if oidc.public_url().starts_with("https://")
            )
    }
}

/// Whether `method` on `path` writes to the store: what a read-only registry refuses. The
/// lock service, sign-ins, keys and captions (the accounts db, not the store) do not touch
/// it, and the batched exists probe is a read sent as a POST; a tag deleted from the settings
/// pages is a write.
fn is_store_write(method: &Method, path: &str) -> bool {
    match method.as_str() {
        "GET" | "HEAD" | "OPTIONS" => false,
        _ if path.starts_with("/lock/") || path == EXISTS_PATH => false,
        // A read-only registry serves both paths. The receive request itself refuses a share that
        // the pipeline has not received yet.
        _ if path == artifacts::routes::PROBE_PATH || path == artifacts::shares::RECEIVE_PATH => {
            false
        }
        _ => changed(path) != handover::Changed::Accounts,
    }
}

/// What a request on `path` that changes something changes.
fn changed(path: &str) -> handover::Changed {
    use handover::Changed;
    match path {
        "/login" | "/auth/callback" | "/logout" | "/settings/keys" | "/settings/captions" => {
            Changed::Accounts
        }
        _ if path.starts_with("/settings/keys/") => Changed::Accounts,
        _ if path == artifacts::routes::SHARES_PATH => Changed::Both,
        _ if path.starts_with(artifacts::routes::PREFIX) => Changed::Artifacts,
        _ => Changed::Image,
    }
}

/// Whether `method` on `path` may change the store or the accounts db beside it: what a
/// registry ending because its store is displaced refuses, for the client to ask the one started
/// next. With upstreams, a read of an image may, as it fetches what is missing; the batched
/// exists probe does, as it renews the tags found. The lock service refuses for itself.
fn may_change(method: &Method, path: &str, relays: bool) -> bool {
    if path.starts_with("/lock/") {
        return false;
    }
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        || matches!(path, "/login" | "/auth/callback" | "/logout")
        || relays && path.starts_with("/v2/")
}

/// Default content type for a manifest whose Content-Type sidecar is missing.
pub(crate) const DEFAULT_MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// The media types a stored manifest may be *served* as.
///
/// The Content-Type a pusher sends is kept beside the manifest and handed back on a read,
/// and an upstream's is handed back by the relay — both caller-supplied strings, labelling
/// a response from the origin that also serves `/browse` and `/settings/keys` and holds the
/// session cookie. Anyone who may write one repository could therefore have stored bytes
/// served as `text/html` from this origin, which is a script on it. Serving only these four
/// keeps that shut; anything else is served as [`DEFAULT_MANIFEST_TYPE`], and the manifest,
/// blob and error responses set `nosniff`. `relay::MANIFEST_ACCEPT` asks upstream for exactly
/// this set, and a test holds the two together.
pub(crate) const MANIFEST_MEDIA_TYPES: &[&str] = &[
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];

/// Which of [`MANIFEST_MEDIA_TYPES`] a caller-supplied `Content-Type` is, else
/// [`DEFAULT_MANIFEST_TYPE`].
///
/// A media type is matched the way HTTP defines one, not by string equality: parameters are
/// dropped (`…index.v1+json; charset=utf-8` is that index) and the comparison is
/// ASCII-case-insensitive. Exact equality would relabel a spec-legal variant as a
/// *different kind* of manifest — an index served as an image manifest — and the
/// distribution spec tells a client to reject a manifest whose `Content-Type` disagrees
/// with the `mediaType` in its body, so that would turn a lenient push into an unpullable
/// image. The return is always one of the four literals, so the stored label is canonical.
pub(crate) fn manifest_media_type(ctype: &str) -> &'static str {
    known_manifest_media_type(ctype).unwrap_or(DEFAULT_MANIFEST_TYPE)
}

/// Which of [`MANIFEST_MEDIA_TYPES`] `ctype` is, matched as [`manifest_media_type`] matches
/// it, else `None`.
fn known_manifest_media_type(ctype: &str) -> Option<&'static str> {
    let base = ctype.split(';').next().unwrap_or("").trim();
    MANIFEST_MEDIA_TYPES
        .iter()
        .find(|t| t.eq_ignore_ascii_case(base))
        .copied()
}

/// The body every handler in this server returns.
///
/// Boxed rather than `Full<Bytes>`, so one signature covers both shapes a response can
/// take: a small one already in memory (every page, every error, every manifest) and a
/// blob streamed off disk — a layer can be gigabytes, and buffering one per in-flight
/// request is how a registry gets killed by its own cache. Its error type is
/// `io::Error` because that is what a body read off disk can fail with, mid-response.
pub type Body = BoxBody<Bytes, std::io::Error>;

/// A body that is already entirely in memory.
pub(crate) fn body_of(bytes: Bytes) -> Body {
    // `Full`'s error is `Infallible`, so the map is a proof that it never runs, not a
    // conversion.
    Full::new(bytes)
        .map_err(|never: Infallible| match never {})
        .boxed()
}

/// How much of a streamed blob is read per chunk — a default, not a measured optimum:
/// big enough that a multi-GB layer is not millions of wakeups, small enough that the
/// peak per in-flight response is a rounding error next to the layer itself. Also the
/// size of every pooled buffer ([`chunks`]).
const STREAM_CHUNK: usize = 256 * 1024;

/// A body that pulls from a blocking reader — a file, or a zstd decoder over one.
fn stream_body(reader: impl std::io::Read + Send + Sync + 'static, what: &str) -> Body {
    stream_body_with_pool(&chunks::CHUNKS, reader, what)
}

/// Tests supply a private pool to count idle buffers.
fn stream_body_with_pool(
    pool: &'static chunks::ChunkPool,
    reader: impl std::io::Read + Send + Sync + 'static,
    what: &str,
) -> Body {
    // Refcounted, not re-allocated: the label outlives every chunk but is only read on the
    // error path.
    let what: std::sync::Arc<str> = what.into();
    let stream = futures::stream::unfold(Some(reader), move |state| {
        let what = what.clone();
        async move {
            let mut reader = state?;
            // An earlier chunk can still be queued for the client, so each chunk takes its
            // own buffer. The last `Bytes` releases it. An empty or failed read releases it
            // here.
            let read = tokio::task::spawn_blocking(move || {
                let mut chunk = pool.take();
                if chunk.fill(&mut reader)? == 0 {
                    return Ok(None);
                }
                Ok(Some((chunk.into_bytes(), reader)))
            })
            .await;
            // A mid-response error reaches the log as the connection's, where a bad disk and a
            // client hangup look alike — so say which blob it was while that is still known.
            let named = |e: std::io::Error| std::io::Error::new(e.kind(), format!("{what}: {e}"));
            match read {
                Ok(Ok(None)) => None,
                Ok(Ok(Some((chunk, reader)))) => {
                    Some((Ok(hyper::body::Frame::data(chunk)), Some(reader)))
                }
                // Either way the body ends here, so there is no reader left to carry.
                Ok(Err(e)) => Some((Err(named(e)), None)),
                Err(e) => Some((Err(named(std::io::Error::other(e))), None)),
            }
        }
    });
    StreamBody::new(stream).boxed()
}

/// Capability header a cooperating server sets on its `GET /v2/` response, so an
/// auto-mode client knows it may push transparent-zstd (uncompressed-digest) chunks.
/// Absent on any dumb OCI registry.
pub const TRANSPARENT_ZSTD_HEADER: &str = "x-virtkit-transparent-zstd";

/// Detect gzip, zstd, xz, bzip2 and ZIP by magic number to skip recompression.
/// ZIP members are usually compressed. Recompressing sccache's zstd-compressed
/// members saved under 0.1%. ZIPs with uncompressed members may use more disk space.
///
/// A partial signature does not match.
fn has_compressed_magic(head: &[u8]) -> bool {
    head.starts_with(&[0x1f, 0x8b])                                // gzip
        || head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])             // zstd
        || head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) // xz
        || head.starts_with(b"BZh")                                // bzip2
        || head.starts_with(b"PK\x03\x04") // ZIP local file header
}

/// Check the file header with [`has_compressed_magic`], propagating I/O errors.
fn already_compressed(path: &vk_fs::Held) -> Result<bool> {
    use std::io::Read;
    let f = path.open().with_context(|| format!("opening {path}"))?;
    // `read_to_end` on a `take`, not one `read`: a single read may return short even on a
    // longer file, and a truncated header would drop the six-byte xz magic.
    let mut head = Vec::with_capacity(6);
    f.take(6)
        .read_to_end(&mut head)
        .with_context(|| format!("reading the header of {path}"))?;
    Ok(has_compressed_magic(&head))
}

/// zstd `tmp` into a sibling temp file, returning its path — or `None`, having removed it,
/// when the frame did not come out smaller than the `raw_len` bytes it encodes. Streamed
/// both ways: this runs on blobs that can be gigabytes.
fn compress_beside(
    tmp: &vk_fs::Held,
    raw_len: u64,
    frames: StoredFrames,
) -> Result<Option<vk_fs::Held>> {
    // Appended, not `with_extension`, which would replace one: two staged blobs whose
    // names differ only past a dot must not race for the same output file. Kept as an
    // `OsString` — a staged name is a file name, not necessarily UTF-8, and a lossy
    // rewrite would point `out` at a different file than `tmp`.
    // Random past it, so that another process staging under the same name takes another file.
    let mut name = tmp.name().to_os_string();
    name.push(format!(".{}.zst", accounts::random_token(16)));
    let out = tmp.dir().hold(&name);
    let src = tmp.open().with_context(|| format!("opening {tmp}"))?;
    // Buffered: `io::copy` from a raw `File` would feed the encoder 8 KiB at a time for a
    // blob that can be gigabytes (`hash_zstd_frame` reads the other direction the same way).
    let mut src = std::io::BufReader::new(src);
    let dst = out
        .create_new(0o666)
        .with_context(|| format!("creating {out}"))?;
    // The pledged size is what puts the decompressed length in the frame header, which is
    // how a HEAD answers with the canonical Content-Length without decompressing (see
    // `zstd_canonical_len`) — the same reason `zstd_with_size` sets it.
    let mut enc = zctx::store_encoder(dst, raw_len, frames).context("creating the encoder")?;
    let copied = std::io::copy(&mut src, &mut enc).context("zstd-compressing a blob");
    // With no input, zstd can finish an empty frame despite a nonzero pledge.
    let finished = copied.and_then(|n| {
        anyhow::ensure!(
            n == raw_len,
            "the blob is {n} bytes, not the expected {raw_len}"
        );
        zctx::finish(enc).context("finishing the zstd frame")
    });
    let z_len = match finished {
        Ok(f) => f.metadata().context("stat of the compressed blob")?.len(),
        Err(e) => {
            // A half-written frame is of no use to anyone; the error is what the caller
            // acts on, so a failure to unlink it is not worth masking that with.
            let _ = out.unlink();
            return Err(e);
        }
    };
    if z_len < raw_len {
        return Ok(Some(out));
    }
    // It did not pay. Same reasoning as above for the unlink.
    let _ = out.unlink();
    Ok(None)
}

/// zstd-compress `raw`, embedding the decompressed size in the frame header so the
/// registry can report a canonical `Content-Length` on HEAD without decompressing.
/// Transparent-zstd clients push this frame. Stores compress raw blobs with [`StoredFrames`].
pub fn zstd_with_size(raw: &[u8]) -> Result<Vec<u8>> {
    zctx::compress(raw, true).context("zstd-compressing")
}

/// Only shorter chunks record their size in the frame. Moving this threshold changes
/// the digest of affected chunks and breaks deduplication with earlier pushes.
const CHUNK_SIZE_RECORDED_BELOW: usize = 128 << 10;

/// Encode a compressed-digest chunk using the same pool as [`zstd_with_size`].
/// Deduplication by compressed digest depends on stable frame bytes, which
/// `a_chunk_frame_keeps_its_bytes` pins.
pub fn zstd_chunk_frame(raw: &[u8]) -> Result<Vec<u8>> {
    zctx::compress(raw, raw.len() < CHUNK_SIZE_RECORDED_BELOW).context("zstd-compressing")
}

/// Decode concatenated zstd frames from `input`, one compressed block at a time, using
/// the store's context pool. Empty input is an incomplete frame. Legacy pre-1.0 frames
/// are rejected.
pub fn zstd_reader<R: std::io::Read>(input: R) -> std::io::Result<impl std::io::Read> {
    zctx::decoder(input)
}

/// Compression policy for raw blobs in a [`Store`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredFrames {
    /// [`zstd_codec::Level::FastDecode`] favors fast decoding for local VMs, including
    /// those using a loopback cache.
    Local,
    /// [`zstd_codec::Level::Better`] favors smaller frames for remote readers.
    Served,
}

/// The on-disk content-addressed store. Shared by the HTTP handlers below and the
/// in-process build-cache backend (`registry::local`), so both write identical
/// on-disk state. Cheap to clone-share via `Arc`.
pub struct Store {
    /// The root, resolved once: the handle's locks and layout are this directory's,
    /// whatever its path names later.
    root: Arc<vk_fs::Dir>,
    /// Blobs and membership markers sit in shard directories ([`layout`]).
    sharded: bool,
    /// [`layout::LAYOUT_LOCK`] shared, from before the layout was read for as long as this
    /// handle lives: no layout change runs under it.
    _layout: vk_fs::LockFile,
    /// What raw blobs are compressed into ([`Store::with_stored_frames`]).
    stored_frames: StoredFrames,
    /// monotonic upload-id source (unique within this server process)
    next_upload: AtomicU64,
    /// Refuse writes, as a hub managing the registry asked ([`Store::set_read_only`]).
    read_only: std::sync::atomic::AtomicBool,
    /// Connections a server on this store is serving now.
    connections: std::sync::atomic::AtomicUsize,
    /// Retention windows of their own for the tags under prefixes ([`Store::gc`]).
    prefix_windows: std::sync::Mutex<Vec<PrefixWindow>>,
    /// Slots for file puts streaming now ([`Store::file_put_slot`]).
    file_puts: tokio::sync::Semaphore,
    /// Slots for requests on the blocking pool that may wait on the store lock
    /// ([`Store::lock_waiter`]).
    lock_waiters: Arc<tokio::sync::Semaphore>,
    /// The bytes of the file puts streaming now that the filesystem could not set aside for
    /// them, which the free space must still cover.
    pub(crate) unclaimed_puts: std::sync::Mutex<u64>,
    /// Directory listing attempts across all repository walks, including gc, `stats`,
    /// repository listings and lookups ([`Store::repo_dir_reads`]).
    repo_dir_reads: AtomicU64,
    /// The prefixes bound to flat stores ([`Store::bind_flat`]).
    flat: std::sync::RwLock<Arc<flat::Areas>>,
    /// What the flat stores ask before a background eviction
    /// ([`Store::background_evictions_ask`]).
    may_evict: flatstore::MayChange,
    /// The artifact store served beside this one ([`Store::bind_artifacts`]).
    artifacts: std::sync::OnceLock<Arc<artifacts::Artifacts>>,
    /// The time gc passes read ages against, when a test fixed it ([`Store::gc_now`]).
    #[cfg(test)]
    gc_clock: std::sync::Mutex<Option<SystemTime>>,
}

/// File puts a server streams into one store at once: each holds a file's worth of its
/// space, and a connection for as long as the file takes.
pub(crate) const FILE_PUTS: usize = 2;

/// Maximum blocking tasks per store that may wait on its lock. Pushes and probes waiting
/// for an exclusive gc phase could exhaust Tokio's blocking pool (512 threads by default),
/// stalling upload chunks and plain-file reads. Excess requests await a slot without a thread.
pub(crate) const LOCK_WAITERS: usize = 64;

/// A retention window for the tags under a prefix: those of the repositories `prefix` and
/// `prefix/…`, and of the plain files stored as `files/prefix/…`. Under it, a tag is dropped
/// once idle past `window`. A manifest's `org.virtkit.retention=keep` and
/// `org.virtkit.expires` hold as under the store-wide policy when `keep_holds`, and
/// otherwise `keep` never holds and `expires` holds only within the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixWindow {
    pub prefix: String,
    pub window: Duration,
    /// Whether `keep` and `expires` still hold under it: not under a window the registry's
    /// own config sets, since whoever may push there chose the annotations; under one the
    /// hub added, so a hub cannot drop a pinned tag, nor one before its date.
    pub keep_holds: bool,
}

impl From<&config::GcPrefix> for PrefixWindow {
    fn from(p: &config::GcPrefix) -> Self {
        PrefixWindow {
            prefix: p.path.clone(),
            window: Duration::from_secs(p.retention_hours.saturating_mul(3600)),
            keep_holds: false,
        }
    }
}

/// The most specific prefix window in `windows` covering the repository `name`.
pub(crate) fn prefix_window<'a>(
    windows: &'a [PrefixWindow],
    name: &str,
) -> Option<&'a PrefixWindow> {
    use vk_hub_proto::token::under;
    let name = name
        .strip_prefix(vk_hub_proto::token::FILES_REPO)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(name);
    windows
        .iter()
        .filter(|w| under(&w.prefix, name))
        .max_by_key(|w| w.prefix.len())
}

/// A connection counted in [`Store::connections`] until dropped.
struct ConnectionCount<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for ConnectionCount<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A digest-verified blob [`Store::stage_promotion`] has decided the storage form of, ready
/// for [`Store::promote_staged`] to rename into place.
pub(crate) struct StagedBlob {
    /// The file to rename into the store, held in the directory it was staged in.
    install: vk_fs::Held,
    /// The other staged file the decision left behind, to remove.
    discard: Option<vk_fs::Held>,
    /// Whether `install` is a zstd frame rather than the canonical bytes.
    zstd: bool,
}

impl StagedBlob {
    /// Drop the staged files without installing anything — for a caller that gives up
    /// between staging and promoting. `gc` would sweep `uploads/` eventually anyway, so an
    /// unlink that fails is not worth reporting over whatever made the caller give up.
    pub(crate) fn discard(self) {
        let _ = self.install.unlink();
        if let Some(p) = &self.discard {
            let _ = p.unlink();
        }
    }

    /// Remove any compressed copy, preserving the original staged file.
    fn drop_copy(self) {
        if self.discard.is_some() {
            let _ = self.install.unlink();
        }
    }
}

impl Store {
    /// The store at `root`, its layout created if this is the first use — for the write
    /// paths, and for the in-process build cache, whose reads share the root it pushes to.
    /// Looking at a store without bringing one into being is [`Store::open`].
    ///
    /// A new store is sharded; one made before shards stays unsharded ([`layout`]).
    pub fn new(root: PathBuf) -> Result<Self> {
        let dir = vk_fs::Dir::create_all(&root, 0o777)
            .with_context(|| format!("creating {}", root.display()))?;
        Store::new_in(dir)
    }

    /// [`Store::new`] on the directory `root`, already open: whoever checked it hands on the
    /// directory it checked, whatever its path names by now.
    pub fn new_in(root: impl Into<Arc<vk_fs::Dir>>) -> Result<Self> {
        let root = root.into();
        let lock = layout::lock(&root, layout::Access::Shared)?;
        let sharded = layout::initialise(&root)?;
        for sub in ["blobs/sha256", "blobs/zstd", "uploads/owners", "repos"] {
            root.dir_or_create(Path::new(sub), 0o777)
                .with_context(|| format!("creating {}", root.at(sub)))?;
        }
        Ok(Store::at(root, sharded, lock))
    }

    /// Set the compression policy for raw blobs. Defaults to [`StoredFrames::Local`].
    pub fn with_stored_frames(mut self, frames: StoredFrames) -> Self {
        self.stored_frames = frames;
        self
    }

    /// The store at `root` if there is one, creating nothing — for [`status`] and [`gc`],
    /// which look at a store rather than start one. Asking a host what it has cached must
    /// not be what gives it a store: a directory tree conjured by a report is one nothing
    /// will ever write to, under a path the user may only have mistyped. `Ok(None)` when
    /// nothing is there, which the caller reports as the absence it is; a root that cannot
    /// be read at all is an error, since reporting it as absent is the same silence.
    ///
    /// It takes the layout lock all the same, making its file in a store from before it.
    ///
    /// A store is recognized by `blobs/sha256/`, the first directory [`Store::new`] makes
    /// and so one every store has — rather than by `root` being a directory, which any
    /// mistyped `--root` also is, or by `blobs/` alone, which something else may happen to
    /// carry. What the marker decides is whether this store's lockfile is dropped into a
    /// directory that is not one.
    pub fn open(root: &Path) -> Result<Option<Self>> {
        match vk_fs::Dir::open(root) {
            Ok(dir) => Store::open_in(dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("looking for a store at {}", root.display())),
        }
    }

    /// [`Store::open`] on the directory `root`, already open, as [`Store::new_in`] is.
    pub fn open_in(root: impl Into<Arc<vk_fs::Dir>>) -> Result<Option<Self>> {
        Store::open_as(root.into(), layout::Access::Shared)
    }

    /// Like [`Store::open_in`], but alone on the store: this fails with [`layout::Busy`] while
    /// another handle has the store open, and no other handle can open the store until this one is
    /// dropped.
    pub(crate) fn open_alone(root: vk_fs::Dir) -> Result<Option<Self>> {
        Store::open_as(Arc::new(root), layout::Access::Exclusive)
    }

    fn open_as(root: Arc<vk_fs::Dir>, access: layout::Access) -> Result<Option<Self>> {
        let marker = root.at("blobs/sha256");
        match marker.stat() {
            Ok(st) if st.is_dir() => {}
            Ok(st) if st.is_symlink() => {
                bail!("{marker} is a symbolic link, which no directory of a store may be");
            }
            // There but not a directory is not a store either.
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| format!("looking for a store at {marker}"));
            }
        }
        let lock = layout::lock(&root, access)?;
        let Some(found) = layout::settled(&root)? else {
            bail!(
                "{}: the store went while it was opened",
                root.shown().display()
            );
        };
        let sharded = layout::opens_sharded(root.shown(), found)?;
        Ok(Some(Store::at(root, sharded, lock)))
    }

    /// A handle on the store at `root`, laid out as `sharded` says under `lock`, which
    /// [`Store::new`] and [`Store::open`] took before they read the layout.
    fn at(root: Arc<vk_fs::Dir>, sharded: bool, lock: vk_fs::LockFile) -> Self {
        Store {
            root,
            sharded,
            _layout: lock,
            stored_frames: StoredFrames::Local,
            next_upload: AtomicU64::new(0),
            read_only: std::sync::atomic::AtomicBool::new(false),
            connections: std::sync::atomic::AtomicUsize::new(0),
            prefix_windows: std::sync::Mutex::new(Vec::new()),
            file_puts: tokio::sync::Semaphore::new(FILE_PUTS),
            lock_waiters: Arc::new(tokio::sync::Semaphore::new(LOCK_WAITERS)),
            unclaimed_puts: std::sync::Mutex::new(0),
            repo_dir_reads: AtomicU64::new(0),
            flat: std::sync::RwLock::new(Arc::new(flat::Areas::none())),
            may_evict: flatstore::MayChange::default(),
            artifacts: std::sync::OnceLock::new(),
            #[cfg(test)]
            gc_clock: std::sync::Mutex::new(None),
        }
    }

    /// The time a gc pass reads ages against: the clock's, unless a test fixed it.
    fn gc_now(&self) -> SystemTime {
        #[cfg(test)]
        if let Some(at) = *self.gc_clock.lock().unwrap() {
            return at;
        }
        SystemTime::now()
    }

    /// Total and available bytes on the store's filesystem, or `None` if unreadable.
    pub(crate) fn space(&self) -> Option<(u64, u64)> {
        let st = self.root.statvfs().ok()?;
        Some((
            st.f_blocks.saturating_mul(st.f_frsize),
            st.f_bavail.saturating_mul(st.f_frsize),
        ))
    }

    /// A slot for one file put, held while it streams; `None` while all [`FILE_PUTS`] are
    /// taken.
    pub(crate) fn file_put_slot(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.file_puts.try_acquire().ok()
    }

    /// Whether this store's blobs and markers sit in shard directories ([`layout`]).
    pub fn is_sharded(&self) -> bool {
        self.sharded
    }

    /// How the gc holds a pool entry a listing found ([`layout::each_entry`]): its digest
    /// when a lookup reaches it by that, else its name below the pool directory, which
    /// [`Store::pooled_path`] turns back into its path.
    fn pooled_key(entry: &layout::Entry<'_>) -> Hex {
        match entry.found {
            layout::Found::Placed => Hex::of(entry.hex),
            _ => Hex::Other(entry.rel.into()),
        }
    }

    /// The path of the pool entry `key` names ([`Store::pooled_key`]), in `blobs/zstd` or
    /// `blobs/sha256`.
    fn pooled_path(&self, zstd: bool, key: &Hex) -> At<'_> {
        match (zstd, key) {
            (true, Hex::Digest(_)) => self.zstd_blob_path(&key.to_string()),
            (false, Hex::Digest(_)) => self.blob_path(&key.to_string()),
            (true, Hex::Other(rel)) => self.root.join("blobs/zstd").join(&**rel),
            (false, Hex::Other(rel)) => self.root.join("blobs/sha256").join(&**rel),
        }
    }

    /// Every membership marker in a repository's `blobs/` directory `dir`, relative to the
    /// store's root, each handed to `each` with its digest as it is read. A missing `dir`
    /// holds none, and anything not named by a digest is not a marker. `strict`, for an exact
    /// count, a digest-named entry no lookup reaches, or any entry that is not a file nor a
    /// shard, fails it ([`layout::stray`]); otherwise it is left out.
    pub(crate) fn each_marker(
        &self,
        dir: &Path,
        strict: bool,
        mut each: impl FnMut(&str, &layout::Entry<'_>) -> Result<ControlFlow<()>>,
    ) -> Result<()> {
        let Some(dir) = layout::pool_dir(&self.root.at(dir), true)? else {
            return Ok(());
        };
        layout::each_entry(&dir, layout::Pool::Markers, self.sharded, |e| {
            match e.found {
                layout::Found::Placed => each(e.hex, e),
                // A symlink or a directory may stand for markers no listing reads.
                layout::Found::Misplaced | layout::Found::Odd if strict => {
                    Err(layout::stray(e, self.root.shown()))
                }
                _ => Ok(ControlFlow::Continue(())),
            }
        })
    }

    /// Every entry of the pool `sub` (`blobs/sha256` or `blobs/zstd`; missing, empty) the gc
    /// weighs, handed to `each` as it is read with whether a pass may remove it once nothing
    /// marks it and its grace is past: a blob, a write's staging, and in an unsharded store
    /// any other file, as before shards. A sharded store keeps a file it does not know.
    ///
    /// Strict: the gc sweeps against this listing, so anything it cannot read, anything not
    /// a file and any blob no lookup reaches fails it rather than leave the marks short.
    fn each_pooled(
        &self,
        sub: &str,
        mut each: impl FnMut(&layout::Entry<'_>, bool) -> Result<()>,
    ) -> Result<()> {
        let Some(dir) = layout::pool_dir(&self.root.at(sub), true)? else {
            return Ok(());
        };
        layout::each_entry(&dir, layout::Pool::Blobs, self.sharded, |e| {
            match e.found {
                // A name that is not UTF-8 is no file of this store, and has no key to sweep.
                layout::Found::Unknown if e.rel.is_empty() => each(e, false)?,
                layout::Found::Placed | layout::Found::Temp => each(e, true)?,
                layout::Found::Unknown if !self.sharded => each(e, true)?,
                layout::Found::Unknown => {
                    eprintln!(
                        "vk-registry: gc: keeping {}, which is no file of this store",
                        e.at()
                    );
                    each(e, false)?;
                }
                layout::Found::Misplaced | layout::Found::Odd => {
                    return Err(layout::stray(e, self.root.shown())
                        .context("refusing to sweep on marks that would be incomplete"));
                }
            }
            Ok(ControlFlow::Continue(()))
        })
    }

    /// Identity blob: the stored bytes ARE the canonical (digested) bytes.
    fn blob_path(&self, hex: &str) -> At<'_> {
        layout::Pool::Blobs.path(self.root.join("blobs/sha256"), hex, self.sharded)
    }
    /// Where request bodies and relayed blobs are staged as they stream in (bounded memory
    /// — layers can be GBs) before [`Store::stage_promotion`] and [`Store::promote_staged`]
    /// install them. Under the store root, so that rename is atomic.
    pub fn uploads_dir(&self) -> At<'_> {
        self.root.join("uploads")
    }
    /// Transparently-compressed blob: the stored bytes are a zstd frame; the canonical
    /// (digested) bytes are its decompression (hex = sha256 of the decompressed form).
    fn zstd_blob_path(&self, hex: &str) -> At<'_> {
        layout::Pool::Blobs.path(self.root.join("blobs/zstd"), hex, self.sharded)
    }
    /// Locate a blob by digest hex: `(file, stored_as_zstd)`, the file held in its shard so
    /// that what looks at it and what opens it act in one directory. Checks the zstd store
    /// then the identity store. A form that cannot be looked at is not there.
    pub(crate) fn find_blob(&self, hex: &str) -> Option<(vk_fs::Held, bool)> {
        // The public readers (`get_blob`, `has_blob`) take a hex their caller may have read
        // out of a manifest: anything else is no blob, rather than a path to follow.
        if !is_blob_hex(hex) {
            return None;
        }
        if let Ok(Some(z)) = blob_form(&self.zstd_blob_path(hex)) {
            return Some((z, true));
        }
        blob_form(&self.blob_path(hex))
            .ok()
            .flatten()
            .map(|p| (p, false))
    }

    /// Whether a stored form of `hex` satisfies `pred`, given its inode: either, as a write
    /// may have refreshed one and not the other. Only a missing form is absent
    /// ([`Store::locate_blob`]).
    fn any_form(&self, hex: &str, pred: impl Fn(&vk_fs::Stat) -> bool) -> Result<bool> {
        if !is_blob_hex(hex) {
            return Ok(false);
        }
        for path in [self.zstd_blob_path(hex), self.blob_path(hex)] {
            match path.stat() {
                Ok(m) if m.is_file() && pred(&m) => return Ok(true),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("looking at {path}")),
            }
        }
        Ok(false)
    }

    /// Whether `hex` is stored as a zstd frame; `None` if it is not stored. Fails, rather than
    /// answer `None`, on a blob it cannot look at. A use of the blob, as [`Store::has_blob`] is.
    pub fn blob_codec(&self, hex: &str) -> Result<Option<bool>> {
        let found = self.locate_blob(hex)?;
        Ok(found.inspect(|(held, _)| touch(held)).map(|(_, zstd)| zstd))
    }

    /// Blob `hex` as stored, opened, and whether it is a zstd frame; `None` if it is not
    /// stored. For a reader of another crate: it is handed the file, not a name to open.
    /// A use of the blob, as [`Store::has_blob`] is.
    pub fn open_blob(&self, hex: &str) -> Result<Option<(std::fs::File, bool)>> {
        let Some((held, zstd)) = self.locate_blob(hex)? else {
            return Ok(None);
        };
        touch(&held);
        match held.open() {
            Ok(f) => Ok(Some((f, zstd))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("opening {held}")),
        }
    }

    /// [`Store::find_blob`] for a reader that must not take a blob it cannot look at for one
    /// that is not there: only a missing file is absent. A shard that cannot be searched is an
    /// error, which would otherwise hide every blob in it from a gc's marks.
    fn locate_blob(&self, hex: &str) -> Result<Option<(vk_fs::Held, bool)>> {
        if !is_blob_hex(hex) {
            return Ok(None);
        }
        for (path, zstd) in [
            (self.zstd_blob_path(hex), true),
            (self.blob_path(hex), false),
        ] {
            match blob_form(&path) {
                Ok(Some(held)) => return Ok(Some((held, zstd))),
                Ok(None) => {}
                Err(e) => return Err(e).with_context(|| format!("looking at {path}")),
            }
        }
        Ok(None)
    }
    fn upload_path(&self, id: &str) -> At<'_> {
        self.root.join("uploads").join(id)
    }
    /// Where an upload session's repository is recorded. A subdirectory, not a sidecar
    /// beside the session file: `dir_files` walks only the files directly inside a
    /// directory, so `gc` and `stats` keep counting one entry per upload rather than two.
    fn upload_owner_path(&self, id: &str) -> At<'_> {
        self.root.join("uploads").join("owners").join(id)
    }
    fn tag_path(&self, name: &str, tag: &str) -> At<'_> {
        self.root.join("repos").join(name).join("tags").join(tag)
    }
    /// The length of blob `hex` as served, read from a stored zstd frame's header; `None` for
    /// a blob the store does not hold.
    pub(crate) fn blob_len(&self, hex: &str) -> Result<Option<u64>> {
        let Some((path, zstd)) = self.locate_blob(hex)? else {
            return Ok(None);
        };
        let mut f = match path.open() {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("opening {path}")),
        };
        if zstd {
            zstd_canonical_len(&mut f).map(Some)
        } else {
            Ok(Some(
                f.metadata().with_context(|| format!("stat {path}"))?.len(),
            ))
        }
    }

    /// Marker recording that blob `hex` belongs to repository `name`. The store is one
    /// content-addressed pool shared by every repo, so holding a digest is not the same
    /// as being entitled to it: this is the record that says which repos a blob may be
    /// read through.
    fn repo_blob_path(&self, name: &str, hex: &str) -> At<'_> {
        let dir = self.root.join("repos").join(name).join("blobs");
        layout::Pool::Markers.path(dir, hex, self.sharded)
    }

    /// A private staging file under `uploads/` for a request body. A whole blob is
    /// installed by [`Store::stage_promotion`] and [`Store::promote_staged`]; a chunk is
    /// appended to its upload session. One a crash leaves behind is swept with the idle
    /// uploads by [`Store::gc`].
    pub(crate) fn stage_file(&self) -> Result<(vk_fs::Held, std::fs::File)> {
        self.stage_as("", 0o600)
    }

    /// A staging file under `uploads/`, its name `prefix` and one no other file has: a pid says
    /// nothing of a process in another pid namespace sharing the store.
    pub(crate) fn stage_as(&self, prefix: &str, mode: u32) -> Result<(vk_fs::Held, std::fs::File)> {
        let dir = self.uploads()?;
        let path = dir.hold(std::ffi::OsStr::new(&format!(
            "{prefix}{}-{}-{}",
            std::process::id(),
            self.next_upload.fetch_add(1, Ordering::Relaxed),
            accounts::random_token(16),
        )));
        let file = path
            .create_new(mode)
            .with_context(|| format!("creating {path}"))?;
        Ok((path, file))
    }

    /// The directory `at` is in, made if missing (its mode left to the umask) with the
    /// directories above it, and held with `at`'s name in it.
    pub(crate) fn made_parent(&self, at: &At<'_>) -> Result<vk_fs::Held> {
        let rel = at.rel();
        let name = rel
            .file_name()
            .with_context(|| format!("{at} names no file"))?;
        let dir = match rel.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(up) => self
                .root
                .dir_or_create(up, 0o777)
                .with_context(|| format!("creating the directory of {at}"))?
                .into_dir(),
            None => self.root.try_clone()?,
        };
        Ok(Arc::new(dir).hold(name))
    }

    /// Write `data` at `at` through a staging file beside it, its directory made if missing.
    fn atomic_write(&self, at: &At<'_>, data: &[u8]) -> Result<()> {
        write_staged(&self.made_parent(at)?, data)
    }

    /// The file a setting of this server names at `path`, held in its directory, when it is in
    /// this store or its artifact store ([`cachehome::hold_below`]).
    pub(crate) fn configured(
        &self,
        path: &Path,
        make: bool,
    ) -> std::io::Result<Option<vk_fs::Held>> {
        let artifacts = self.artifacts().map(|a| &a.store().root);
        for root in std::iter::once(&self.root).chain(artifacts) {
            if let Some(at) = cachehome::hold_below(root, path, make)? {
                return Ok(Some(at));
            }
        }
        Ok(None)
    }

    /// `uploads/`, made if missing (its mode left to the umask) and held.
    pub(crate) fn uploads(&self) -> Result<Arc<vk_fs::Dir>> {
        let at = self.uploads_dir();
        Ok(self
            .root
            .dir_or_create(at.rel(), 0o777)
            .with_context(|| format!("creating {at}"))?
            .into_dir()
            .into())
    }

    /// Whether `repos/<name>` is a directory: a repository, or a path component above one.
    /// What a plain file's path calls a directory, since a nested repository's name brings
    /// its parents into being as directories.
    pub(crate) fn repo_dir_exists(&self, name: &str) -> bool {
        valid_name(name)
            && self
                .root
                .join("repos")
                .join(name)
                .stat()
                .is_ok_and(|m| m.is_dir())
    }

    /// Refresh a tag's mtime for uses outside [`Store::get_manifest`]. [`Store::gc`] uses
    /// this timestamp for tag retention.
    pub(crate) fn touch_tag(&self, name: &str, tag: &str) {
        if valid_name(name) && valid_tag(tag) {
            touch(&self.tag_path(name, tag));
        }
    }

    /// Reference a stored blob as `name:tag` by writing the shared empty config, both blob
    /// membership records and a single-layer raw-file manifest, as a `/v2/` push does.
    /// `size` is the blob's canonical length; a non-empty `title` becomes the OCI title
    /// annotation. The caller must hold the shared lock across the check and reference.
    /// Returns the manifest digest.
    pub(crate) fn put_raw_file(
        &self,
        name: &str,
        tag: &str,
        layer_hex: &str,
        size: u64,
        title: Option<&str>,
    ) -> Result<String> {
        self.put_raw_file_annotated(name, tag, layer_hex, size, title, &BTreeMap::new())
    }

    /// [`Store::put_raw_file`] with `annotations` on the manifest: a [`Retention`].
    fn put_raw_file_annotated(
        &self,
        name: &str,
        tag: &str,
        layer_hex: &str,
        size: u64,
        title: Option<&str>,
        annotations: &BTreeMap<String, String>,
    ) -> Result<String> {
        let config_digest = self.put_blob(RAW_FILE_EMPTY_CONFIG)?;
        // Record both blobs here: this server received their bytes for this repository.
        // `put_manifest` records only the manifest's membership; a reference alone does not
        // prove that the repository holds the content.
        self.record_blob(name, config_digest.trim_start_matches("sha256:"))?;
        self.record_blob(name, layer_hex)?;
        let mut layer = serde_json::json!({
            "mediaType": RAW_FILE_MEDIA_TYPE,
            "digest": format!("sha256:{layer_hex}"),
            "size": size,
        });
        // An empty title is worse than none.
        if let Some(title) = title.filter(|t| !t.is_empty()) {
            layer["annotations"] = serde_json::json!({
                "org.opencontainers.image.title": title,
            });
        }
        let mut manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": DEFAULT_MANIFEST_TYPE,
            "config": {
                "mediaType": RAW_FILE_CONFIG_MEDIA_TYPE,
                "digest": config_digest,
                "size": RAW_FILE_EMPTY_CONFIG.len(),
            },
            "layers": [layer],
        });
        if !annotations.is_empty() {
            manifest["annotations"] = serde_json::to_value(annotations)?;
        }
        self.put_manifest(
            name,
            tag,
            DEFAULT_MANIFEST_TYPE,
            serde_json::to_vec(&manifest)?.as_slice(),
        )
    }

    /// Store the file at `path`, whose sha256 hex is `sha256`, as one blob, tagged as a raw
    /// file under each `(name, tag)` of `tags` with `annotations` on the manifest — what
    /// `vk registry put` does to a store it reaches on disk. Streamed through a staging file,
    /// so the file is never held in memory, and hashed on the way: one that no longer hashes
    /// to `sha256` is refused before any tag names it. `title` becomes the layer's OCI title.
    pub fn put_file(
        &self,
        tags: &[(&str, &str)],
        path: &Path,
        sha256: &str,
        title: Option<&str>,
        annotations: &BTreeMap<String, String>,
    ) -> Result<()> {
        for (name, tag) in tags {
            if !valid_name(name) || !valid_tag(tag) {
                bail!("{name}:{tag} is not a valid repository and tag");
            }
        }
        // Stage even an existing blob to recheck the file's hash and measure its size.
        let (staging, file) = self.stage_file()?;
        let staged = (|| {
            let mut src =
                std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
            let mut out = Sha256Writer::new(std::io::BufWriter::new(file));
            let size = std::io::copy(&mut src, &mut out)
                .with_context(|| format!("copying {}", path.display()))?;
            std::io::Write::flush(&mut out)?;
            let (_, hex) = out.into_hex();
            if hex != sha256 {
                bail!("{} changed while it was put", path.display());
            }
            Ok::<_, anyhow::Error>((size, self.stage_promotion(&hex, &staging)?))
        })();
        let (size, staged) = match staged {
            Ok(s) => s,
            Err(e) => {
                // Preserve the put error; gc sweeps any staging file left in uploads/.
                let _ = staging.unlink();
                return Err(e);
            }
        };
        let _lock = match self.lock_shared() {
            Ok(lock) => lock,
            Err(e) => {
                staged.discard();
                return Err(e);
            }
        };
        self.promote_staged(sha256, staged)?;
        for (name, tag) in tags {
            self.put_raw_file_annotated(name, tag, sha256, size, title, annotations)?;
        }
        Ok(())
    }

    /// [`Store::put_file`] for a file already staged under `uploads/` ([`Store::stage_file`])
    /// and hashed on the way in to `sha256`, `size` bytes: installed as it is, uncompressed,
    /// with no second copy. The staging file is consumed either way. Returns the manifest
    /// digest every tag names. The tags are written in order, after the blob: one that fails
    /// leaves the blob and the tags before it, which putting the file again completes.
    pub(crate) fn put_staged_file(
        &self,
        tags: &[(&str, &str)],
        staging: &vk_fs::Held,
        sha256: &str,
        size: u64,
        title: Option<&str>,
        annotations: &BTreeMap<String, String>,
    ) -> Result<String> {
        let staged = StagedBlob {
            install: staging.clone(),
            discard: None,
            zstd: false,
        };
        if let Some((name, tag)) = tags.iter().find(|(n, t)| !valid_name(n) || !valid_tag(t)) {
            staged.discard();
            bail!("{name}:{tag} is not a valid repository and tag");
        }
        let _lock = match self.lock_shared() {
            Ok(lock) => lock,
            Err(e) => {
                staged.discard();
                return Err(e);
            }
        };
        self.promote_staged(sha256, staged)?;
        let mut manifest = String::new();
        for (name, tag) in tags {
            manifest = self.put_raw_file_annotated(name, tag, sha256, size, title, annotations)?;
        }
        Ok(manifest)
    }

    /// The raw file tagged `name:tag`; `None` when the tag is absent or is not a raw file.
    /// The read bumps the tag, as a pull does.
    pub fn open_file(&self, name: &str, tag: &str) -> Result<Option<OpenFile>> {
        let Some((_, manifest, _)) = self.get_manifest(name, tag)? else {
            return Ok(None);
        };
        let Some((hex, size)) = raw_file_layer(&manifest) else {
            return Ok(None);
        };
        let title = raw_file_title(&manifest);
        let Some((path, is_zstd)) = self.find_blob(&hex) else {
            bail!("{name}:{tag}: its blob sha256:{hex} is missing");
        };
        let file = path
            .open()
            .with_context(|| format!("opening {}", path.display()))?;
        let reader: Box<dyn std::io::Read + Send> = if is_zstd {
            Box::new(zctx::decoder(file).context("decompressing a stored blob")?)
        } else {
            Box::new(file)
        };
        Ok(Some(OpenFile {
            sha256: hex,
            size,
            title,
            reader,
        }))
    }

    /// Return the tag's manifest hex and mtime without refreshing retention. Listings must not
    /// keep tags alive.
    pub fn tag_target(&self, name: &str, tag: &str) -> Option<(String, SystemTime)> {
        if !valid_name(name) || !valid_tag(tag) {
            return None;
        }
        let path = self.tag_path(name, tag);
        let modified = path.stat().ok()?.modified();
        let digest = path.read_to_string().ok()?;
        Some((tag_hex(&digest)?.to_string(), modified))
    }

    fn manifest_type_path(&self, name: &str, hex: &str) -> At<'_> {
        self.root
            .join("repos")
            .join(name)
            .join("manifests")
            .join(hex)
    }

    /// Refuse writes (`true`) or take them again. What a hub managing the registry asks;
    /// it lasts until the server stops.
    pub fn set_read_only(&self, read_only: bool) {
        self.read_only.store(read_only, Ordering::Relaxed);
    }

    /// Whether writes are refused.
    pub fn read_only(&self) -> bool {
        self.read_only.load(Ordering::Relaxed)
    }

    /// The retention windows [`Store::gc`] applies under prefixes, replacing the previous
    /// ones.
    pub fn set_prefix_windows(&self, windows: Vec<PrefixWindow>) {
        *self
            .prefix_windows
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = windows;
    }

    /// Replace the flat-store bindings under this store's root for the given [`flat::Use`].
    /// An open failure preserves the old bindings and the policies of already open stores.
    /// Requests holding the old bindings can finish there. Unbound stores stay on disk.
    pub fn bind_flat(&self, bindings: Vec<flat::FlatBinding>, usage: flat::Use) -> Result<()> {
        // Serialize serving policy changes with publication across all stores in this process.
        static BINDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _binding = BINDING.lock().unwrap_or_else(|e| e.into_inner());
        let areas = Arc::new(flat::Areas::new(
            &self.root,
            bindings,
            usage,
            &self.may_evict,
        )?);
        *self.flat.write().unwrap_or_else(|e| e.into_inner()) = areas;
        Ok(())
    }

    /// Have the flat stores ask `may` before each background eviction, those bound later
    /// included. Set once.
    pub(crate) fn background_evictions_ask(&self, may: impl Fn() -> bool + Send + Sync + 'static) {
        // Set by the server alone, as it starts to serve.
        self.may_evict.ask(may);
    }

    /// Have the flat stores evict nothing in the background until
    /// [`Store::background_evictions_ask`].
    pub(crate) fn background_evictions_wait(&self) {
        self.may_evict.wait();
    }

    /// Bind the artifact store once for artifact routes and hub gc. Calling
    /// [`Store::gc`] on the image store alone skips the artifact store.
    pub fn bind_artifacts(&self, artifacts: Arc<artifacts::Artifacts>) -> Result<()> {
        self.artifacts
            .set(artifacts)
            .map_err(|_| anyhow::anyhow!("an artifact store is already bound"))
    }

    /// The artifact store [`Store::bind_artifacts`] bound, if any.
    pub fn artifacts(&self) -> Option<&Arc<artifacts::Artifacts>> {
        self.artifacts.get()
    }

    /// A snapshot of the bound prefixes, empty until [`Store::bind_flat`].
    pub fn flat(&self) -> Arc<flat::Areas> {
        Arc::clone(&self.flat.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// The retention windows under prefixes now.
    pub fn prefix_windows(&self) -> Vec<PrefixWindow> {
        self.prefix_windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Connections a server on this store serves now.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }

    /// Count a connection for as long as the returned guard lives.
    fn count_connection(&self) -> ConnectionCount<'_> {
        self.connections.fetch_add(1, Ordering::Relaxed);
        ConnectionCount(&self.connections)
    }

    /// Whether the blob (either form) is present. A hit bumps the blob's mtime: the
    /// caller is about to *reference* it without rewriting it (the dedup fast path),
    /// and that mtime is what the [`Store::gc`] sweep honours.
    pub fn has_blob(&self, hex: &str) -> bool {
        match self.find_blob(hex) {
            Some((path, _)) => {
                touch(&path);
                true
            }
            None => false,
        }
    }

    /// Store raw canonical bytes content-addressed, adaptively compressed (the zstd
    /// form only if the header is unrecognized and zstd saves space). Idempotent: an
    /// existing blob is only touched, and the compression is skipped. Returns the
    /// `sha256:<hex>` digest.
    pub fn put_blob(&self, raw: &[u8]) -> Result<String> {
        let hex = sha256_hex_raw(raw);
        self.put_blob_at(&hex, raw)?;
        Ok(format!("sha256:{hex}"))
    }

    /// [`Store::put_blob`] under an already-known digest hex.
    fn put_blob_at(&self, hex: &str, raw: &[u8]) -> Result<()> {
        if !self.has_blob(hex) {
            if !has_compressed_magic(raw) {
                let z =
                    zctx::compress_stored(raw, self.stored_frames).context("zstd-compressing")?;
                if z.len() < raw.len() {
                    return self.atomic_write(&self.zstd_blob_path(hex), &z);
                }
            }
            self.atomic_write(&self.blob_path(hex), raw)?;
        }
        Ok(())
    }

    /// Work out how a fully-written, digest-verified file will be stored, doing everything that
    /// needs no lock — [`Store::put_blob_at`]'s streaming counterpart, which never holds a
    /// whole blob in memory. [`Store::promote_staged`] installs the result.
    pub(crate) fn stage_promotion(&self, hex: &str, tmp: &vk_fs::Held) -> Result<StagedBlob> {
        let raw_len = tmp.stat().with_context(|| format!("stat {tmp}"))?.size;
        // Racy on purpose — `promote_staged` looks again under the lock. Losing the race
        // only costs a compression pass whose output is then dropped.
        if !self.has_blob(hex)
            && !already_compressed(tmp)?
            && let Some(z) = compress_beside(tmp, raw_len, self.stored_frames)?
        {
            return Ok(StagedBlob {
                install: z,
                discard: Some(tmp.clone()),
                zstd: true,
            });
        }
        Ok(StagedBlob {
            install: tmp.clone(),
            discard: None,
            zstd: false,
        })
    }

    /// Rename a [`Store::stage_promotion`] result into the blob store. Renames and a
    /// `has_blob` check only, so it is safe to hold [`Store::lock_shared`] across it and
    /// the reference that follows. The staged files are consumed either way.
    pub(crate) fn promote_staged(&self, hex: &str, staged: StagedBlob) -> Result<()> {
        let StagedBlob {
            install,
            discard,
            zstd,
        } = staged;
        // Whatever happens to `install`, the other staged file has no further use and the
        // caller acts on the rename, not on the cleanup.
        let drop_discard = || {
            if let Some(p) = &discard {
                let _ = p.unlink();
            }
        };
        if self.has_blob(hex) {
            let _ = install.unlink();
            drop_discard();
            return Ok(());
        }
        let dest = if zstd {
            self.zstd_blob_path(hex)
        } else {
            self.blob_path(hex)
        };
        // The shard made or found, and the rename into it, on one held directory.
        let installed = self
            .made_parent(&dest)
            .context("creating the blob directory")
            .and_then(|dest| {
                install
                    .rename(&dest)
                    .with_context(|| format!("promoting the blob {hex}"))
            });
        if installed.is_err() {
            let _ = install.unlink();
        }
        drop_discard();
        installed
    }

    /// Return a blob's decompressed bytes, or `None` if absent or larger than `cap`.
    /// Bounds gc reads of index children, whose blobs the pusher chooses.
    fn read_blob_capped(&self, hex: &str, cap: usize) -> Result<Option<Vec<u8>>> {
        use std::io::Read;
        let Some((path, is_zstd)) = self.locate_blob(hex)? else {
            return Ok(None);
        };
        let file = path
            .open()
            .with_context(|| format!("opening {}", path.display()))?;
        if !is_zstd
            && file
                .metadata()
                .with_context(|| format!("reading {}", path.display()))?
                .len()
                > cap as u64
        {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        let limit = cap as u64 + 1;
        if is_zstd {
            zctx::decoder(file)
                .context("decompressing a stored blob")?
                .take(limit)
                .read_to_end(&mut bytes)
        } else {
            file.take(limit).read_to_end(&mut bytes)
        }
        .with_context(|| format!("reading {}", path.display()))?;
        Ok((bytes.len() <= cap).then_some(bytes))
    }

    /// The canonical bytes of a blob (decompressing the zstd form), `None` if absent.
    pub fn get_blob(&self, hex: &str) -> Result<Option<Vec<u8>>> {
        let Some((path, is_zstd)) = self.locate_blob(hex)? else {
            return Ok(None);
        };
        let stored = path
            .read()
            .with_context(|| format!("reading {}", path.display()))?;
        if is_zstd {
            return Ok(Some(
                zctx::decode_all(&stored).context("decompressing a stored blob")?,
            ));
        }
        Ok(Some(stored))
    }

    /// Store manifest bytes (content-addressed) + the Content-Type sidecar, and point
    /// the tag at it (a digest reference is already self-describing). Returns the
    /// manifest digest. Refuses a manifest naming any digest that is not
    /// `sha256:<64 lowercase hex>` ([`non_canonical_descriptor`]).
    pub fn put_manifest(
        &self,
        name: &str,
        reference: &str,
        ctype: &str,
        body: &[u8],
    ) -> Result<String> {
        self.write_manifest(name, reference, ctype, body, true)
    }

    /// [`Store::put_manifest`] for a manifest the relay fetched by digest from an upstream,
    /// which is kept byte for byte even when it names a digest in another algorithm (OCI
    /// allows `sha512:`) or in a spelling this store would refuse from a pusher. Refusing it
    /// would break pulling a real upstream image through the relay for no gain: no membership
    /// is recorded from it (the relay records only the blobs it fetched and hashed itself),
    /// the gc mark skips such a digest, and every blob request is held to [`valid_digest`],
    /// so nothing here reads through it; `vk` refuses it on its side before using it.
    pub(crate) fn put_relayed_manifest(
        &self,
        name: &str,
        reference: &str,
        ctype: &str,
        body: &[u8],
    ) -> Result<String> {
        self.write_manifest(name, reference, ctype, body, false)
    }

    fn write_manifest(
        &self,
        name: &str,
        reference: &str,
        ctype: &str,
        body: &[u8],
        canonical_only: bool,
    ) -> Result<String> {
        if !valid_name(name) || !valid_reference(reference) {
            bail!("invalid manifest reference {name}:{reference}");
        }
        let digest = format!("sha256:{}", sha256_hex_raw(body));
        // A digest reference is a claim about the body, so it is checked rather than
        // ignored. Storing under the *computed* digest instead would answer 201 for a
        // manifest the client cannot then fetch under the reference it pushed, and would
        // persist content it never asked to store. Before any write, so a refusal leaves
        // nothing behind — the relay's upstream-manifest caching depends on that too.
        if reference.starts_with("sha256:") && reference != digest {
            bail!("manifest body hashes to {digest}, not the requested {reference}");
        }
        // The gc mark parses every rooted manifest and aborts on one that will not parse, so
        // storing such bytes would stall collection for as long as their tag is read.
        if !is_json_object(body) {
            bail!("manifest body is not a JSON object");
        }
        if canonical_only && let Some(why) = non_canonical_descriptor(body) {
            bail!("refusing the manifest {name}:{reference}: {why}");
        }
        let hex = &digest[7..];
        let dest = self.blob_path(hex);
        match dest.stat() {
            // a re-push is a dedup reference — the usage record the gc grace keys on
            Ok(st) if st.is_file() => touch(&dest),
            Ok(_) => bail!("{dest} is not a file"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.atomic_write(&dest, body)?,
            Err(e) => return Err(e).with_context(|| format!("looking at {dest}")),
        }
        // The sidecar just written *is* this manifest's membership record — its own bytes
        // are ours, so it becomes readable through this repository, and `repo_has_manifest`
        // reads exactly that file. No second marker under `blobs/`: it would double the
        // inode cost and the reported count, and let the two disagree once the gc sweeps
        // one of them.
        //
        // Deliberately nothing for its children: a manifest is the one thing a caller can
        // write without holding the content it names, so inferring membership from a
        // reference would make "write here" mean "read anything whose digest I can name".
        // The children are recorded by whatever actually produced them — an upload, a
        // relay fetch, or an authorized mount in `authorize_and_mount_manifest_blobs`.
        //
        // Normalized on the way in as well as on the way out. Not because the two could
        // otherwise disagree — every reader goes through `get_manifest`, which filters too —
        // but so a caller-supplied string is never what is persisted, and so a future reader
        // that skips the filter still cannot serve one.
        let _writes = self.flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        self.refuse_held(name)?;
        self.atomic_write(
            &self.manifest_type_path(name, hex),
            manifest_media_type(ctype).as_bytes(),
        )?;
        if !reference.starts_with("sha256:") {
            self.atomic_write(&self.tag_path(name, reference), digest.as_bytes())?;
        }
        Ok(digest)
    }

    /// Resolve a tag or digest reference to `(digest, manifest bytes, content type)`,
    /// `None` if absent. A tag hit bumps the tag file's mtime — the "last used"
    /// record [`Store::gc`] keys its tag retention on.
    pub fn get_manifest(
        &self,
        name: &str,
        reference: &str,
    ) -> Result<Option<(String, Vec<u8>, String)>> {
        if !valid_name(name) || !valid_reference(reference) {
            return Ok(None);
        }
        let digest = if reference.starts_with("sha256:") {
            reference.to_string()
        } else if let Some(digest) = self.received_tag(name, reference)? {
            digest
        } else {
            let tag = self.tag_path(name, reference);
            match tag.read_to_string() {
                Ok(d) => {
                    touch(&tag);
                    d.trim().to_string()
                }
                Err(_) => return Ok(None),
            }
        };
        // A tag whose contents are not a digest resolves to nothing: they are joined to paths.
        let Some(hex) = digest_hex(&digest) else {
            return Ok(None);
        };
        let Ok(data) = self.blob_path(hex).read() else {
            return Ok(None);
        };
        // Also filtered on read: a sidecar written before this rule existed still holds
        // whatever it was pushed as.
        //
        // A manifest readable through a repository that was never pushed it — a mounted
        // index child, or the cross-repo clause of `readable_through` — has no sidecar
        // here, and answering `DEFAULT_MANIFEST_TYPE` would hand a client an
        // image-manifest type for a manifest list. The bytes say what they are, so ask
        // them before falling back; the filter keeps that answer honest too.
        let ctype = self
            .manifest_type_path(name, hex)
            .read_to_string()
            .ok()
            .map(|s| s.trim().to_string())
            .or_else(|| declared_media_type(&data))
            .map(|t| manifest_media_type(&t).to_string())
            .unwrap_or_else(|| DEFAULT_MANIFEST_TYPE.to_string());
        Ok(Some((digest, data, ctype)))
    }

    /// Whether each of `tags` resolves in `name`, in order — a manifest `HEAD` for every
    /// tag under one shared lock, without reading a single manifest body. A tag that
    /// resolves is bumped like a `HEAD` hit would bump it: the caller is about to build on
    /// it, which is the use [`Store::gc`]'s tag retention keys on. An invalid tag, like an
    /// invalid name, reads as absent rather than failing the batch: the caller asks about
    /// content keys and only wants to know which ones it can restore.
    pub fn has_manifests(&self, name: &str, tags: &[&str]) -> Result<Vec<bool>> {
        if !valid_name(name) {
            return Ok(vec![false; tags.len()]);
        }
        let _lock = self.lock_shared()?;
        let received = self.received_image(name)?;
        Ok(tags
            .iter()
            .map(|tag| {
                if !valid_reference(tag) || tag.starts_with("sha256:") {
                    return false;
                }
                if received.as_ref().is_some_and(|i| i.answers(tag)) {
                    return true;
                }
                let path = self.tag_path(name, tag);
                let Ok(digest) = path.read_to_string() else {
                    return false;
                };
                // The same checks `get_manifest` makes: a digest, not a path, and a manifest is
                // stored uncompressed, so read the identity blob rather than the zstd form
                // `find_blob` also accepts.
                let present = tag_hex(&digest)
                    .is_some_and(|hex| self.blob_path(hex).is_file().unwrap_or(false));
                if present {
                    touch(&path);
                }
                present
            })
            .collect())
    }

    /// Record that `hex` belongs to repository `name` — an empty marker, so membership
    /// costs one inode per (repo, blob) pair. Idempotent.
    ///
    /// Only ever called for content this registry received or verified: bytes uploaded
    /// into this repository, a blob the relay fetched and hashed for it, a manifest whose
    /// bytes we hold, or a digest an authorized caller mounted. Nothing infers membership
    /// from a manifest merely *naming* a digest — that is the whole point, since a
    /// manifest is the one thing a caller can write without holding the content.
    ///
    /// Public alongside [`Store::repo_has_blob`] so the crate's integration tests can seed
    /// a store the way a push would leave it — `#[doc(hidden)]` because that is the only
    /// caller outside this crate, and a membership *mutator* is not part of the library's
    /// intended surface. `vk-driver` embeds this store as a purely local build cache that
    /// it reads through `Store` directly and never serves, so the sidecar its
    /// `put_manifest` writes is all the membership it has, and all it needs.
    #[doc(hidden)]
    pub fn record_blob(&self, name: &str, hex: &str) -> Result<()> {
        if !valid_name(name) || !is_blob_hex(hex) {
            bail!("cannot record blob {hex} in {name}: invalid name or digest");
        }
        if held::is_held(name) {
            return self.refuse_held(name);
        }
        let path = self.repo_blob_path(name, hex);
        if path.is_file().unwrap_or(false) {
            return Ok(());
        }
        // Created directly rather than through `atomic_write`: there is no content to
        // tear, and a `.tmp.*` left behind in this directory would never be swept — the
        // gc only recognises 64-hex names here.
        let path = self.made_parent(&path)?;
        match path.create_new(0o666) {
            Ok(_) => Ok(()),
            // Another request recorded it first, which is the same outcome.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match path.is_file()? {
                true => Ok(()),
                false => bail!("{path} is not a file"),
            },
            Err(e) => Err(e).with_context(|| format!("recording {}", path.display())),
        }
    }

    /// Whether `name` holds `hex` — one `stat`, and the answer on every read's hot path.
    ///
    /// Public because it is the store's half of the repo-scoping contract: what a caller
    /// may read through a repository is exactly what that repository holds. Out of the
    /// crate, only the tests use it, hence `#[doc(hidden)]`.
    #[doc(hidden)]
    pub fn repo_has_blob(&self, name: &str, hex: &str) -> bool {
        valid_name(name)
            && is_blob_hex(hex)
            && self.repo_blob_path(name, hex).is_file().unwrap_or(false)
    }

    /// Whether `name` holds the manifest `hex`. The `manifests/<hex>` sidecar
    /// [`Store::put_manifest`] already writes per repository *is* this record — a
    /// manifest read by digest is repo-scoped by the same reasoning as a blob read.
    pub(crate) fn repo_has_manifest(&self, name: &str, hex: &str) -> bool {
        valid_name(name)
            && is_blob_hex(hex)
            && self
                .manifest_type_path(name, hex)
                .is_file()
                .unwrap_or(false)
    }

    /// Whether `hex` is held by any repository in `candidates`, stopping at the first.
    /// The caller filters `candidates` to what it may read *before* calling, so this
    /// touches the filesystem only for repositories whose answer it is entitled to.
    pub(crate) fn any_holds(&self, candidates: &[String], hex: &str) -> bool {
        candidates
            .iter()
            .any(|r| self.repo_has_blob(r, hex) || self.repo_has_manifest(r, hex))
    }

    /// Every repository in `tree` with a membership directory (`manifests/` or `blobs/`), in
    /// walk order, each once.
    fn member_repo_names(&self, tree: &RepoTree) -> Vec<String> {
        let repos = Path::new("repos");
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        self.walk_repo_dirs(tree, MEMBER_SUBDIRS, &mut |d| {
            if let Some(name) = repo_of(repos, d)
                && seen.insert(name.clone())
            {
                names.push(name);
            }
            ControlFlow::Continue(())
        });
        names
    }

    /// Whether a repository in `tree` that `readable` accepts holds `hex`, stopping at the
    /// first. Only readable repositories get membership checks, each for the record type
    /// whose directory the walk found.
    fn tree_holds(&self, tree: &RepoTree, hex: &str, readable: &dyn Fn(&str) -> bool) -> bool {
        if !is_blob_hex(hex) {
            return false;
        }
        let repos = Path::new("repos");
        let mut held = false;
        self.walk_repo_dirs(tree, MEMBER_SUBDIRS, &mut |d| {
            let Some(name) = repo_of(repos, d).filter(|n| readable(n)) else {
                return ControlFlow::Continue(());
            };
            held = match d.file_name().and_then(|n| n.to_str()) {
                Some("blobs") => self.repo_has_blob(&name, hex),
                Some("manifests") => self.repo_has_manifest(&name, hex),
                _ => false,
            };
            if held {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        held
    }

    /// Every tag under `repos/<name>/tags`, sorted — shared by the OCI `tags/list`
    /// handler and both `/browse` pages (the repo list calls it once per repository).
    /// Best-effort: an invalid name, an absent repo, an unreadable directory and a
    /// non-UTF-8 entry all just yield fewer tags. No caller is on the pull path, so this
    /// never fails one.
    pub fn list_tags(&self, name: &str) -> Vec<String> {
        if !valid_name(name) {
            return Vec::new();
        }
        let Ok(dir) = self.root.dir(&Path::new("repos").join(name).join("tags")) else {
            return Vec::new();
        };
        let mut tags = names_in(&dir);
        tags.sort();
        tags
    }

    /// Every repository that has a `tags` directory, as its `/`-joined name. The cheap
    /// half of what [`Store::stats`] computes: no blob walk, no manifest parsing — what a
    /// listing needs.
    ///
    /// Filtered through [`valid_name`]: only a name this store could have written itself
    /// is a repository. A directory left in `repos/` by anything else is not one, and
    /// `/browse` renders these, so they do not get to be a row with a link.
    pub(crate) fn repo_names(&self) -> Vec<String> {
        self.repo_dirs("tags")
            .0
            .iter()
            .filter_map(|d| d.parent()?.strip_prefix("repos").ok()?.to_str())
            .filter(|n| valid_name(n))
            .map(str::to_string)
            .collect()
    }

    /// The distinct blobs a manifest occupies on disk — the manifest blob itself, each
    /// config/layer it references, and an index's child manifests and theirs, as the gc mark
    /// walks them — as `(hex, on-disk bytes)`, deduped within the one manifest and sized in
    /// whichever storage form is present. `None` if the manifest blob is gone. Lock-free
    /// best-effort, like the rest of the `/browse` reads: a blob a concurrent gc removes
    /// mid-walk is sized 0 rather than failing the page. The same reference set
    /// [`Store::stats`] sizes.
    fn manifest_ondisk_blobs(&self, hex: &str) -> Option<Vec<(String, u64)>> {
        self.find_blob(hex)?;
        let mut out = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut add = |h: &str| {
            if seen.insert(h.to_string()) {
                let size = self
                    .find_blob(h)
                    .map(|(p, _)| p.metadata().map(|m| m.len()).unwrap_or(0))
                    .unwrap_or(0);
                out.push((h.to_string(), size));
            }
        };
        // Not strict, so the walk cannot fail: what it could not read references nothing.
        let _ = self.walk_manifests(&HashSet::from([hex.to_string()]), false, |m, manifest| {
            add(m);
            for (b, _) in manifest.into_iter().flat_map(|(_, refs)| &refs.blobs) {
                add(b);
            }
            true
        });
        Some(out)
    }

    /// Per-tag and whole-repository on-disk sizes for `tags` (which the caller has already
    /// listed): the returned vector is each tag's own on-disk footprint — its manifest and
    /// the blobs it references, deduped within that tag — aligned to `tags` and `None` for a
    /// tag that does not resolve; the `u64` is the repository total, blobs shared between
    /// tags counted once. Lock-free best-effort, and it reads tag files *without* bumping
    /// their mtime — the "last used" record [`Store::gc`] keys tag retention on, which a
    /// listing must not renew (a resolve through [`Store::get_manifest`] would).
    pub fn repo_size_report(&self, name: &str, tags: &[String]) -> (Vec<Option<u64>>, u64) {
        if !valid_name(name) {
            return (vec![None; tags.len()], 0);
        }
        let mut total_seen: HashSet<String> = HashSet::new();
        let mut total = 0u64;
        let per = tags
            .iter()
            .map(|tag| {
                let digest = self.tag_path(name, tag).read_to_string().ok()?;
                let hex = tag_hex(&digest)?;
                let mut per_tag = 0u64;
                for (h, size) in self.manifest_ondisk_blobs(hex)? {
                    per_tag += size;
                    if total_seen.insert(h) {
                        total += size;
                    }
                }
                Some(per_tag)
            })
            .collect();
        (per, total)
    }

    /// Remove a tag — the manual counterpart to what [`Store::gc`] does on a schedule, for
    /// an admin dropping an entry through `/browse`. Only the tag pointer is unlinked: the
    /// manifest and its blobs are content-addressed and may be shared, so reclaiming them is
    /// left to the gc, which does it under the exclusive lock once nothing roots them. Taken
    /// under the shared lock, so it can never drop a tag out from under a gc mid-sweep (which
    /// holds the lock exclusive). `Ok(false)` if the tag was already gone.
    pub fn delete_tag(&self, name: &str, tag: &str) -> Result<bool> {
        if !valid_name(name) || !valid_tag(tag) {
            bail!("invalid tag reference {name}:{tag}");
        }
        let _lock = self.lock_shared()?;
        let _writes = self.flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        self.refuse_held(name)?;
        let path = self.tag_path(name, tag);
        match path.unlink() {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| format!("removing the tag {}", path.display())),
        }
    }

    /// Remove repository `name` exactly: its tags, manifest and blob membership records, then
    /// the directories that leaves empty. Preserve child repositories and leave unreferenced
    /// blobs for [`Store::gc`]. The exclusive store lock keeps deletion from interrupting a
    /// push's metadata write. Add the tags removed to `tags`, also when it fails part way.
    /// Return `false` if the repository does not exist.
    ///
    /// Resolve entries relative to open directories beneath the store root without following
    /// symlinks. Check every layout entry is a regular file before removing any.
    pub fn delete_repository(&self, name: &str, tags: &mut u64) -> Result<bool> {
        if !valid_name(name) {
            bail!("{name:?} names no repository");
        }
        let _lock = self.lock_exclusive()?;
        self.refuse_held(name)?;
        let Some(repos) = subdir_in(&self.root, "repos")? else {
            return Ok(false);
        };
        let mut chain = vec![repos];
        for c in name.split('/') {
            let parent = chain.last().expect("repos/ is open");
            match subdir_in(parent, c).with_context(|| format!("opening repository {name}"))? {
                Some(fd) => chain.push(fd),
                None => return Ok(false),
            }
        }
        let dir = chain.last().expect("the repository is open");
        // The files of one directory, `at` below the repository, each checked to be a file
        // before any goes.
        let files_in = |fd: &vk_fs::Dir, at: &str, tags: bool| {
            let mut names = Vec::new();
            for n in vk_fs::dir_names(fd.as_fd())? {
                let file = fd.at(&n).stat().is_ok_and(|st| st.is_file());
                if !file {
                    bail!("{name}/{at}/{n:?} is not a file; refusing to delete {name}");
                }
                // A tag holds a digest, which a write torn by a crash may not.
                let tag = tags && tag_record_at(fd.as_fd(), &n);
                names.push((n, tag));
            }
            anyhow::Ok(names)
        };
        // Each layout directory with its files, and, for the markers of a sharded store, its
        // shards with theirs: at most [`layout::Pool::Markers`]' 16 directories open.
        type Files = Vec<(std::ffi::OsString, bool)>;
        type Shards = Vec<(std::ffi::OsString, vk_fs::Dir, Files)>;
        let mut layout: Vec<(&str, vk_fs::Dir, Files, Shards)> = Vec::new();
        for sub in REPO_SUBDIRS {
            let Some(fd) = subdir_in(dir, sub).with_context(|| format!("opening {name}/{sub}"))?
            else {
                continue;
            };
            let mut shards = Vec::new();
            let names = if self.sharded && *sub == "blobs" {
                let mut names = Vec::new();
                for n in vk_fs::dir_names(fd.as_fd())? {
                    let shard = n.to_str().filter(|n| layout::Pool::Markers.is_shard(n));
                    if let Some(shard) = shard
                        && let Some(sfd) = subdir_in(&fd, shard)
                            .with_context(|| format!("opening {name}/{sub}/{shard}"))?
                    {
                        let files = files_in(&sfd, &format!("{sub}/{shard}"), false)?;
                        if let Some((n, _)) = files.iter().find(|(n, _)| {
                            n.to_str()
                                .is_some_and(|n| is_blob_hex(n) && !n.starts_with(shard))
                        }) {
                            bail!(
                                "{name}/{sub}/{shard}/{n:?} is a marker in another digest's \
                                 shard; refusing to delete {name}: {}",
                                layout::repair_hint(self.root.shown())
                            );
                        }
                        shards.push((shard.into(), sfd, files));
                        continue;
                    }
                    if n.to_str().is_some_and(is_blob_hex) {
                        bail!(
                            "{name}/{sub}/{n:?} is a marker outside its shard; refusing to \
                             delete {name}: {}",
                            layout::repair_hint(self.root.shown())
                        );
                    }
                    names.push(n);
                }
                // What is left beside the shards must be files, as in any layout directory.
                let mut files = Vec::new();
                for n in names {
                    let file = fd.at(&n).stat().is_ok_and(|st| st.is_file());
                    if !file {
                        bail!("{name}/{sub}/{n:?} is not a file; refusing to delete {name}");
                    }
                    files.push((n, false));
                }
                files
            } else {
                files_in(&fd, sub, *sub == "tags")?
            };
            layout.push((*sub, fd, names, shards));
        }
        if layout.is_empty() {
            return Ok(false);
        }
        for (sub, fd, names, shards) in &layout {
            for (shard, sfd, files) in shards {
                for (n, _) in files {
                    vk_fs::remove_file_in(sfd.as_fd(), n)
                        .with_context(|| format!("deleting {name}/{sub}/{shard:?}/{n:?}"))?;
                }
                vk_fs::remove_empty_dir_in(fd.as_fd(), shard)
                    .with_context(|| format!("deleting {name}/{sub}/{shard:?}"))?;
            }
            for (n, tag) in names {
                vk_fs::remove_file_in(fd.as_fd(), n)
                    .with_context(|| format!("deleting {name}/{sub}/{n:?}"))?;
                *tags += u64::from(*tag);
            }
            vk_fs::remove_empty_dir_in(dir.as_fd(), std::ffi::OsStr::new(sub))
                .with_context(|| format!("deleting {name}/{sub}"))?;
        }
        for (i, c) in name.rsplit('/').enumerate() {
            let parent = chain[chain.len() - 2 - i].as_fd();
            if !vk_fs::remove_empty_dir_in(parent, std::ffi::OsStr::new(c))
                .with_context(|| format!("removing {c} below repos/"))?
            {
                break;
            }
        }
        Ok(true)
    }

    /// `DELETE /v2/<name>/manifests/<reference>`: delete a tag as [`Store::delete_tag`]
    /// does, or a digest's tags and membership in `name`: its sidecar and any mount marker
    /// for an index child declaring a manifest media type. Other repositories' tags and
    /// membership are untouched.
    ///
    /// Bytes remain for gc, as for a deleted tag. Until then [`readable_through`] serves
    /// the digest as one `name` never held. Returns `Ok(false)` if nothing was dropped.
    ///
    /// [`MANIFEST_WRITES_LOCK`] prevents a concurrent [`Store::put_manifest`] from moving
    /// a matched tag before unlink or losing its re-pushed membership.
    pub fn delete_manifest(&self, name: &str, reference: &str) -> Result<bool> {
        let Some(hex) = reference.strip_prefix("sha256:") else {
            return self.delete_tag(name, reference);
        };
        if !valid_name(name) || !is_blob_hex(hex) {
            bail!("invalid manifest reference {name}@{reference}");
        }
        let _lock = self.lock_shared()?;
        let _writes = self.flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        self.refuse_held(name)?;
        let mut dropped = false;
        let mut remove = |path: &At<'_>| match path.unlink() {
            Ok(()) => {
                dropped = true;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("removing {path}")),
        };
        // Read and removed in the one directory they are listed in.
        let tags = self.root.join("repos").join(name).join("tags");
        match self.root.dir(tags.rel()) {
            Ok(dir) => {
                for tag in names_in(&dir) {
                    let path = dir.at(&tag);
                    if path.read_to_string().is_ok_and(|d| d.trim() == reference) {
                        remove(&path)?;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("opening {tags}")),
        }
        remove(&self.manifest_type_path(name, hex))?;
        // Markers also record layers and configs pushed here; deleting them as manifests
        // would break images that use them. Cap the read because the caller chooses the
        // digest.
        let marker = self.repo_blob_path(name, hex);
        if marker.is_file().unwrap_or(false)
            && self
                .read_blob_capped(hex, MAX_MANIFEST_BYTES)?
                .and_then(|data| declared_media_type(&data))
                .is_some_and(|t| known_manifest_media_type(&t).is_some())
        {
            remove(&marker)?;
        }
        Ok(dropped)
    }

    /// Take the store lock shared — held by every writer/reader across its whole
    /// check→reference window (a local push: first `has_blob` through
    /// `put_manifest`), so a `vk registry gc` holding it *exclusive* can never
    /// delete a blob between a dedup check and the manifest that references it.
    /// Shared holders never block each other. flock is advisory and
    /// filesystem-local. A store root on NFS is
    /// unsupported.
    pub fn lock_shared(&self) -> Result<LockGuard> {
        self.flock(libc::LOCK_SH)
    }

    /// The blocking task owns its [`LOCK_WAITERS`] slot until it finishes, even if the
    /// request is dropped.
    pub(crate) async fn lock_waiter(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.lock_waiters)
            .acquire_owned()
            .await
            .context("the store's lock waiter slots are closed")
    }

    /// Take the store lock exclusive (blocks until all shared holders drop) — the
    /// [`Store::gc`] lock; see [`Store::lock_shared`].
    pub fn lock_exclusive(&self) -> Result<LockGuard> {
        self.flock(libc::LOCK_EX)
    }

    /// Lock the store's file `name` with `op` (`LOCK_SH` or `LOCK_EX`), waiting indefinitely or
    /// up to `wait`'s timeout. Return `None` on timeout.
    fn lock_for(&self, name: &str, op: libc::c_int, wait: Wait) -> Result<Option<LockGuard>> {
        let patience = match wait {
            Wait::Block => return self.flock_at(name, op).map(Some),
            Wait::Try => TRY_PATIENCE,
            Wait::Within(d) => d,
        };
        let deadline = Instant::now() + patience;
        loop {
            match self.flock_at(name, op | libc::LOCK_NB) {
                Ok(lock) => return Ok(Some(lock)),
                Err(e)
                    if e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock) => {}
                Err(e) => return Err(e),
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn flock(&self, op: libc::c_int) -> Result<LockGuard> {
        self.flock_at(STORE_LOCK, op)
    }

    /// Serialize the plain files' path checks and namespace changes across processes.
    /// Acquire before [`Store::lock_shared`], never while holding it.
    pub(crate) fn lock_namespace(&self) -> Result<LockGuard> {
        self.flock_at(".files.lock", libc::LOCK_EX)
    }

    /// Lock the store's file `name` with `op`, opened as [`layout::open_lock`] opens it, and
    /// kept only while its name still binds it ([`layout::still_named`]).
    fn flock_at(&self, name: &str, op: libc::c_int) -> Result<LockGuard> {
        use std::os::unix::io::AsRawFd;
        let at = self.root.at(name);
        let f = layout::open_lock(&self.root, name, vk_fs::Open::new().write().create(0o666))
            .with_context(|| format!("opening {at}"))?;
        // SAFETY: the fd is owned by `f`, which the guard keeps alive; flock returns
        // 0 or -1/errno and, without `LOCK_NB`, blocks until the lock is granted.
        if unsafe { libc::flock(f.as_raw_fd(), op) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("locking {at}"));
        }
        let file = layout::still_named(&self.root, name, vk_fs::LockFile::new(f))?;
        Ok(LockGuard {
            _file: file,
            root: Arc::clone(&self.root),
        })
    }

    /// Take a [`Lease`] on blobs of this store, for a reader that goes on reading them by path
    /// after it lets the store lock go: a lazy disk view over the blob files, which a VM reads
    /// chunk by chunk for as long as it runs. `_held` is the shared lock the reader resolved the
    /// blobs under, and [`Lease::add`] wants it too: a [`Store::gc`] reads the leases under the
    /// exclusive lock, so it sees every blob a reader resolved before it, and a reader that
    /// resolves after it finds the blobs the pass left.
    ///
    /// The directory and the files are as open as the umask lets them be: on a store shared by
    /// a group, every member's gc has to read every member's leases. The directory is sticky,
    /// so none removes another's lease.
    pub fn lease(&self, held: &LockGuard) -> Result<Lease> {
        use std::os::unix::io::AsRawFd;
        static SEQ: AtomicU64 = AtomicU64::new(0);

        held.check(&self.root)?;
        let at = self.root.at(LEASES_DIR);
        let dir: Arc<vk_fs::Dir> = self
            .root
            .dir_or_create(at.rel(), 0o1777)
            .with_context(|| format!("creating {at}"))?
            .into_dir()
            .into();
        // The clock as well as the pid: a process of another pid namespace may share the store.
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = dir.hold(std::ffi::OsStr::new(&format!(
            "{}-{nanos}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )));
        let file = name
            .create_new(0o666)
            .with_context(|| format!("creating {name}"))?;
        // SAFETY: the fd is owned by `file`, which the lease keeps open; the file is new, so
        // nothing else holds it and the call does not wait.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = std::io::Error::last_os_error();
            let _ = name.unlink();
            return Err(e).with_context(|| format!("locking {name}"));
        }
        Ok(Lease {
            file: vk_fs::LockFile::new(file),
            name,
            root: Arc::clone(&self.root),
        })
    }

    /// The blobs the live leases of this store name (see [`Store::lease`]). A lease whose
    /// holder is gone — nobody holds its lock — is removed, but not on a `dry_run`. Read under
    /// the exclusive store lock, and strictly: a lease this misses is a blob a live reader loses.
    fn leased_blobs(&self, dry_run: bool) -> Result<HashSet<String>> {
        use std::io::Read;
        use std::os::unix::io::AsRawFd;

        let mut leased = HashSet::new();
        let Some((dir, names)) = lease_files(&self.root)
            .context("reading the leases of live readers; refusing to sweep without them")?
        else {
            return Ok(leased);
        };
        let dir = Arc::new(dir);
        for name in names {
            let path = dir.hold(&name);
            // Non-blocking until it is known to be a plain file, so a FIFO put in its place
            // cannot hang the pass.
            let file = match path.open() {
                Ok(f) => f,
                // Released since the listing.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "opening {path}; refusing to sweep on leases that would be incomplete"
                        )
                    });
                }
            };
            // SAFETY: the fd is owned by `file`, open for the call; LOCK_NB never waits.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
                // A dry run leaves the stale lease file in place. Release the probe's lock
                // even if a child inherited the descriptor.
                let probe = vk_fs::LockFile::new(file);
                // Nobody holds it: its reader is gone. One this user may not remove (another's,
                // in a store shared by a group) is left for its owner's gc.
                if !dry_run
                    && let Err(e) = path.binds(&*probe).and_then(|bound| match bound {
                        true => path.unlink(),
                        false => Ok(()),
                    })
                {
                    eprintln!("vk-registry: gc: leaving the dead lease {path}: {e}");
                }
                continue;
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::WouldBlock {
                return Err(e).with_context(|| format!("locking {path}"));
            }
            let mut text = String::new();
            file.take(MAX_LEASE_BYTES + 1)
                .read_to_string(&mut text)
                .with_context(|| format!("reading {path}"))?;
            if text.len() as u64 > MAX_LEASE_BYTES {
                bail!(
                    "{path} is larger than a lease may be; refusing to sweep on a lease cut short"
                );
            }
            leased.extend(text.lines().filter(|h| is_blob_hex(h)).map(str::to_string));
        }
        Ok(leased)
    }

    /// Garbage-collect the store, holding the lock exclusive in short spells only (pushers
    /// briefly block; see [`Store::lock_shared`] and [`Store::gc_with`]). Tags idle past `retention` are dropped
    /// (tag mtime = last use), unless their manifest sets a [`Retention`] of its
    /// own — read for every tag, so the mark reads each surviving manifest again. For legacy
    /// build-cache tags and those below [`BUILD_CACHE_GENERATION`], idle retention is capped
    /// at [`STALE_BUILD_CACHE_RETENTION`].
    /// The surviving tags' manifests — plus digest-pinned manifests (a sidecar with
    /// no tag) whose blob is younger than `grace` — root the mark: their manifest,
    /// config and layer blobs are live. Everything else idle past `grace` is swept:
    /// unmarked blobs (the grace window protects multi-request HTTP pushes, whose
    /// HEAD hits bump blob mtimes but which hold no lock across requests), unrooted
    /// manifest sidecars, and stale `uploads/` (an alive push keeps appending, so
    /// its session file stays fresh). Orphaned `.tmp.*` files from a crashed
    /// `atomic_write` age out with the blob sweep. A blob a live [`Lease`] names is
    /// kept however long it has sat unreferenced. `dry_run` reports without removing
    /// anything. [`Store::gc_with`] takes a fuller policy.
    pub fn gc(&self, retention: Duration, grace: Duration, dry_run: bool) -> Result<GcReport> {
        match self.gc_with(&GcPolicy::new(retention, grace, dry_run))? {
            GcOutcome::Done(report) => Ok(report),
            // The policy waits for the lock, so it never finds it busy.
            GcOutcome::Busy => bail!("the store lock is held"),
        }
    }

    /// [`Store::gc`] under `policy`: tags dropped only in its repository and never one with a
    /// kept prefix, by age only when it sets a retention, then by size (see
    /// [`Store::cap_tags`]); every other repository's manifests root the mark, tagged or not.
    /// [`GcOutcome::Busy`] when, within what `policy.wait` allows, the pass cannot have the gc
    /// lock (another gc runs), the shared store lock, or its first exclusive spell: it has done
    /// nothing. A later spell it cannot have leaves the report
    /// [`incomplete`](GcReport::incomplete).
    ///
    /// The store lock is held exclusive only in short spells, so the pushes and pulls of the
    /// builds sharing it wait for one spell at most, not for the whole pass. Everything slow —
    /// reading every tag and manifest, the size phase, the mark, listing the blobs — is done
    /// under the shared lock, which they share. Each spell first brings the mark up to date
    /// with whatever was tagged or pushed since, and works at least 64 items, then more until
    /// half a second is spent; how long a spell holds the lock thus depends on the store: its
    /// disk, and the tags and manifests written since the last spell. A tag the pass would
    /// drop is dropped in a spell where its bytes and mtime still match what was read; a use
    /// between that comparison and the removal, by a get that touches the tag without the
    /// lock, is lost. The tag is removed and its content may be swept. A pull in flight may
    /// fail, and a build pushes the tag again. A kept tag roots its content again.
    /// Each sweep spell checks that the blob is still
    /// unmarked, unleased and idle past the grace window — a push that references a blob has
    /// touched it, so it is fresh — and the sidecars, markers and uploads last, each checked
    /// again too. The report gives the longest spell.
    pub fn gc_with(&self, policy: &GcPolicy) -> Result<GcOutcome> {
        self.gc_between(policy, &|_| {})
    }

    /// [`Store::gc_with`], running `between` before every exclusive spell, outside every lock:
    /// where pushes and builds come in, for a test to come in too.
    fn gc_between(&self, policy: &GcPolicy, between: &dyn Fn(Phase)) -> Result<GcOutcome> {
        if let Some(r) = &policy.repository
            && !valid_name(r)
        {
            bail!("{r:?} names no repository");
        }
        // One gc at a time, so two do not read the whole store side by side.
        let Some(_gc) = self.lock_for(GC_LOCK, libc::LOCK_EX, policy.wait)? else {
            return Ok(GcOutcome::Busy);
        };
        let mut report = GcReport::default();
        let longest = Cell::new(Duration::ZERO);
        let mut plan = {
            let Some(_shared) = self.lock_for(".lock", libc::LOCK_SH, policy.wait)? else {
                return Ok(GcOutcome::Busy);
            };
            // On a thread of its own, which `lower_planning` may slow without slowing the
            // exclusive spells after it: the lowering of a thread's priority is one-way.
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        if let Some(lower) = policy.lower_planning {
                            lower();
                        }
                        let mut planned = GcReport::default();
                        self.gc_plan(policy, &mut planned)
                            .map(|plan| (plan, planned))
                    })
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("the gc's planning panicked")))
            })
            .map(|(plan, planned)| {
                report.bytes_before = planned.bytes_before;
                plan
            })?
        };
        let now = self.gc_now();
        // Idle = mtime older than the window. An unreadable mtime — or one in the
        // future — reads as fresh: never delete on uncertain evidence.
        let idle_at = |at: &At<'_>, window: Duration| {
            at.stat()
                .ok()
                .and_then(|m| now.duration_since(m.modified()).ok())
                .is_some_and(|age| age > window)
        };
        let dry_run = policy.dry_run;
        let remove_at = |at: &At<'_>| -> Result<()> {
            if !dry_run {
                at.unlink().with_context(|| format!("removing {at}"))?;
            }
            Ok(())
        };
        let mut spells = Spells {
            store: self,
            policy,
            longest: &longest,
            between,
            taken: 0,
        };

        // The drops, each only if the tag is still what it was read as.
        let drops = std::mem::take(&mut plan.drops);
        plan.dropping = drops
            .iter()
            .map(|(seen, _)| (seen.path.clone(), (seen.bytes.clone(), seen.mtime)))
            .collect();
        let drops_done =
            spells.run(Phase::Drops, &mut plan, drops, |plan, _, (seen, capped)| {
                plan.dropping.remove(&seen.path);
                let Some((dir, name)) = swept_parent(&self.root.at(&seen.path))? else {
                    return Ok(());
                };
                let tag = dir.at(&name);
                if !seen.unchanged(&tag) {
                    // A read updates the tag's mtime alone. Force the next spell to
                    // rescan the directory and mark the tag's content.
                    if let Some(tags_dir) = seen.path.parent() {
                        plan.dirs.remove(tags_dir);
                    }
                    return Ok(());
                }
                remove_at(&tag)?;
                // On a dry run the tag is still there, and must still read as gone.
                if dry_run {
                    plan.gone_tags.insert(seen.path);
                }
                if capped {
                    report.tags_capped += 1;
                } else {
                    report.tags_dropped += 1;
                }
                Ok(())
            })?;
        if drops_done == Done::Short {
            return Ok(spells.short(report));
        }

        // Remove the tags of the folds whose file nothing reaches. Each spell refreshes the mark
        // first, then checks again that the file is unreached and that the tag has not changed. The
        // blobs of these folds are marked in this pass. The next pass frees them, once the removal
        // of the tag is durable.
        let mut orphans: Vec<String> = (plan.folds.iter())
            .filter(|(_, f)| !f.reached && !f.kept && plan.broken.is_none())
            .map(|(file, _)| file.to_string())
            .collect();
        orphans.sort_unstable();
        let folds_done = spells.run(Phase::Folds, &mut plan, orphans, |plan, _, file| {
            let fold = plan.folds.get(&Hex::of(&file)).filter(|f| !f.reached);
            let Some(fold) = fold.filter(|_| plan.broken.is_none()) else {
                return Ok(());
            };
            let Some((dir, name)) = swept_parent(&self.root.at(&fold.tag.path))? else {
                return Ok(());
            };
            let tag = dir.at(&name);
            if !fold.tag.unchanged(&tag) {
                return Ok(());
            }
            remove_at(&tag)?;
            if dry_run {
                plan.gone_tags.insert(fold.tag.path.clone());
            } else {
                let gone = artifacts::durable::log::Event::Removed(dir.shown().join(&name));
                artifacts::durable::log::event(gone)?;
                artifacts::durable::sync_dir(&dir)?;
            }
            report.folds_dropped += 1;
            Ok(())
        })?;
        if folds_done == Done::Short {
            return Ok(spells.short(report));
        }

        // Sweep both storage forms of unmarked, unleased blobs past the grace window.
        // On a dry run `remove` leaves files in place, so track which blobs would lose
        // their last form. Membership checks also consult the disk for blobs already missing.
        let mut survivors: HashSet<Hex> = HashSet::new();
        let mut swept: HashSet<Hex> = HashSet::new();
        let mut leased_seen: HashSet<Hex> = HashSet::new();
        let candidates = std::mem::take(&mut plan.candidates);
        let swept_all = spells.run(
            Phase::Sweep,
            &mut plan,
            candidates,
            |plan, leased, (zstd, hex)| {
                let name = hex.to_string();
                // Its directory resolved from the root again and held through the checks and
                // the unlink: one a symlink took the place of fails the pass.
                let Some((dir, leaf)) = swept_parent(&self.pooled_path(zstd, &hex))? else {
                    return Ok(());
                };
                let blob = dir.at(&leaf);
                if plan.marked.contains(&hex) || !idle_at(&blob, policy.grace) {
                    if dry_run {
                        survivors.insert(hex);
                    }
                } else if leased.contains(&name) {
                    report.bytes_leased += disk_bytes(&blob);
                    // One blob, however many storage forms it has.
                    if leased_seen.insert(hex.clone()) {
                        report.blobs_leased += 1;
                    }
                    if dry_run {
                        survivors.insert(hex);
                    }
                } else {
                    let bytes = disk_bytes(&blob);
                    match remove_at(&blob) {
                        Ok(()) => {
                            report.bytes_freed += bytes;
                            report.blobs_dropped += 1;
                            if dry_run {
                                swept.insert(hex);
                            }
                        }
                        // Gone since the listing: another pass took it.
                        Err(_) if !blob.exists().unwrap_or(false) => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            },
        )?;
        if swept_all == Done::Short {
            return Ok(spells.short(report));
        }
        // Whether `hex` has no stored form left, or on a dry run would have none.
        // A blob it cannot look at is not gone.
        let gone = |hex: &str| -> Result<bool> {
            let key = Hex::of(hex);
            Ok(
                (dry_run && swept.contains(&key) && !survivors.contains(&key))
                    || self.locate_blob(hex)?.is_none(),
            )
        };

        // Then the sidecars, the membership markers and the uploads. A sidecar is a manifest's
        // membership record: one goes exactly when its manifest blob is gone and nothing marks
        // it. Markers are never roots either: one goes when its blob is gone. Each is listed
        // first, outside every lock, and checked again in its spell.
        let mut last: Vec<Last> = Vec::new();
        for (path, (hex, rooted)) in &plan.sidecars {
            if !rooted && !plan.marked.contains(&Hex::of(hex)) && gone(hex)? {
                last.push(Last::Sidecar(path.clone()));
            }
        }
        // Stream the listing. A directory can hold one marker per chunk for millions of chunks.
        // Markers are never roots: one the listing misses, or cannot reach, stays.
        for dir in self.repo_dirs("blobs").0 {
            // A blob it cannot look at fails the gc; a listing cut short leaves markers.
            let mut unseen = None;
            let listed = self.each_marker(&dir, false, |hex, e| {
                if plan.marked.contains(&Hex::of(hex)) {
                    return Ok(ControlFlow::Continue(()));
                }
                match gone(hex) {
                    Ok(true) => last.push(Last::Marker(dir.join(e.rel), hex.to_string())),
                    Ok(false) => {}
                    Err(e) => {
                        unseen = Some(e);
                        return Ok(ControlFlow::Break(()));
                    }
                }
                Ok(ControlFlow::Continue(()))
            });
            if let Some(e) = unseen {
                return Err(e);
            }
            if let Err(e) = listed {
                eprintln!(
                    "vk-registry: gc: leaving some markers of {}: {e:#}",
                    self.root.at(&dir)
                );
            }
        }
        last.extend(
            self.dir_files(Path::new("uploads"))
                .into_iter()
                .map(Last::Upload),
        );
        last.extend(
            self.dir_files(Path::new("uploads/owners"))
                .into_iter()
                .map(Last::Owner),
        );
        // Remove children before parents so both can disappear in one pass.
        last.extend(self.repo_tree_dirs().into_iter().map(Last::Dir));
        let last_done = spells.run(Phase::Last, &mut plan, last, |plan, _, item| {
            // Each file's directory resolved from the root again and held through its last
            // checks and the unlink; gone with it, the file is gone.
            let held = |rel: &Path| swept_parent(&self.root.at(rel));
            match item {
                Last::Sidecar(rel) => {
                    let Some((hex, rooted)) = plan.sidecars.get(&rel) else {
                        return Ok(());
                    };
                    if *rooted || plan.marked.contains(&Hex::of(hex)) || !gone(hex)? {
                        return Ok(());
                    }
                    let Some((dir, name)) = held(&rel)? else {
                        return Ok(());
                    };
                    let sidecar = dir.at(&name);
                    if !sidecar.exists()? {
                        return Ok(());
                    }
                    remove_at(&sidecar)?;
                    report.manifests_dropped += 1;
                }
                Last::Marker(rel, hex) => {
                    if plan.marked.contains(&Hex::of(&hex)) || !gone(&hex)? {
                        return Ok(());
                    }
                    let Some((dir, name)) = held(&rel)? else {
                        return Ok(());
                    };
                    if !dry_run {
                        remove_at_if_present(&dir.at(&name))?;
                    }
                    report.blob_markers_dropped += 1;
                }
                Last::Upload(rel) => {
                    let Some((dir, name)) = held(&rel)? else {
                        return Ok(());
                    };
                    let upload = dir.at(&name);
                    if !upload.is_file()? || !idle_at(&upload, policy.grace) {
                        return Ok(());
                    }
                    // Locked, and weighed again as it is then: a session idle until now may be
                    // taken up again by a request, which appends without the store lock.
                    let session = match lock_idle_session(&upload)? {
                        IdleUpload::Locked(session) => Some(session),
                        IdleUpload::Taken => return Ok(()),
                        // Another user's: a session, which has its binding first, may be in
                        // use. Any other is a body a crash left, which goes by its age.
                        IdleUpload::Unreadable => {
                            let owner = dir.at("owners").join(&name);
                            if !matches!(owner.exists(), Ok(false))
                                || !idle_at(&upload, policy.grace.max(UNREADABLE_GRACE))
                            {
                                return Ok(());
                            }
                            None
                        }
                    };
                    if !idle_at(&upload, policy.grace) {
                        return Ok(());
                    }
                    if let Some(id) = name.to_str()
                        && !dry_run
                    {
                        // One syscall, not `exists()` then `remove`: the same path resolved
                        // twice is a race, and a binding already gone is success here.
                        remove_at_if_present(&self.upload_owner_path(id))?;
                    }
                    match remove_at(&upload) {
                        Ok(()) => report.uploads_dropped += 1,
                        // Nor may this user unlink it: its owner's gc does.
                        Err(e) if session.is_none() && is_denied(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
                // An owner record whose session is already gone (dropped by an earlier sweep,
                // or by a finish that could not clean up) is not an upload and is not counted
                // as one. Gated on `grace` like every other removal here: `start_upload` writes
                // the binding *before* the session, so a binding with no session may simply be
                // a push that started moments ago, and deleting it would leave a session
                // nothing can finish.
                Last::Owner(rel) => {
                    let Some((dir, name)) = held(&rel)? else {
                        return Ok(());
                    };
                    let owner = dir.at(&name);
                    let orphaned = match name.to_str() {
                        Some(id) => !self.upload_path(id).is_file()?,
                        None => true,
                    };
                    if orphaned && owner.is_file()? && idle_at(&owner, policy.grace) {
                        remove_at(&owner)?;
                    }
                }
                // Writers hold the shared lock from directory creation through the first write.
                // The exclusive lock keeps gc from removing a directory between those steps.
                Last::Dir(dir) if !dry_run => self.remove_repo_dir_if_empty(&dir)?,
                Last::Dir(_) => {}
            }
            Ok(())
        })?;
        if last_done == Done::Short {
            return Ok(spells.short(report));
        }
        Ok(GcOutcome::Done(finish_report(report, &longest)))
    }

    /// Take the store lock exclusive for one spell of [`Store::gc_with`], waiting as `wait`
    /// says, `longest` keeping the longest spell. `None` once that wait is out.
    fn hold_exclusive<'a>(
        &self,
        wait: Wait,
        longest: &'a Cell<Duration>,
    ) -> Result<Option<Spell<'a>>> {
        let Some(lock) = self.lock_for(".lock", libc::LOCK_EX, wait)? else {
            return Ok(None);
        };
        Ok(Some(Spell {
            _lock: lock,
            started: Instant::now(),
            longest,
        }))
    }

    /// The first, slow part of [`Store::gc_with`], under the shared lock: read every tag and
    /// decide which go, by age and then by size; read every sidecar; mark what the roots left
    /// reach; list the blobs nothing marks.
    fn gc_plan(&self, policy: &GcPolicy, report: &mut GcReport) -> Result<GcPlan> {
        let grace = policy.grace;
        let now = self.gc_now();
        let idle = |path: &Path, window: Duration| {
            self.root
                .at(path)
                .stat()
                .ok()
                .and_then(|m| now.duration_since(m.modified()).ok())
                .is_some_and(|age| age > window)
        };
        // Everything the mark roots in is read strictly, and nothing is deleted before all of
        // it is: a root this pass fails to see is a blob it goes on to sweep out from under a
        // live tag. Same reason a manifest that will not parse aborts below — only here the
        // omission would be silent.
        let (tags_dirs, man_dirs) = self.gc_dirs()?;
        // Read only: dead leases are removed under the exclusive lock.
        let leased = self.leased_blobs(true)?;
        // Not idle past the window — a prefix's own when one covers the tag, else the policy's
        // retention — capped at `STALE_BUILD_CACHE_RETENTION` for stale tags when age removal
        // is enabled.
        let retained = |tag: &Path, window: Option<&PrefixWindow>, stale: bool| {
            let window = match (policy.retention, window) {
                (None, _) => return true,
                (Some(_), Some(w)) => w.window,
                (Some(r), None) => r,
            };
            let window = if stale {
                window.min(STALE_BUILD_CACHE_RETENTION)
            } else {
                window
            };
            !idle(tag, window)
        };
        let windows = self.prefix_windows();
        // In any other store, the tag of a fold is an ordinary tag. The gc keeps it because the
        // fold's manifest asks to be kept, and the file keeps its chunks.
        let folding = self.is_artifact_store()?;

        let mut plan = GcPlan::default();
        let mut kept_tags: Vec<KeptTag> = Vec::new();
        for tags_dir in tags_dirs {
            // Stamped as read, for the spells to tell whether to read it again.
            plan.unchanged(&self.root.at(&tags_dir));
            let scoped = self.in_scope(policy, &tags_dir, "tags");
            // A prefix's own window, when one covers this repository.
            let name = tags_dir
                .parent()
                .and_then(|r| r.strip_prefix("repos").ok())
                .and_then(Path::to_str);
            let window = name.and_then(|name| prefix_window(&windows, name));
            let build_cache = name.is_some_and(|n| n.rsplit('/').next() == Some(BUILD_CACHE_REPO));
            let folded = name
                .filter(|_| folding)
                .and_then(artifacts::objects::fold::file_of);
            for tag in self.root_dir_files(&tags_dir)? {
                // Every tag is read, even an idle one: only its manifest can say it is
                // kept, and a kept tag left unrooted would have its blobs swept.
                let seen = SeenTag::read(&self.root.at(&tag), tag)?;
                let stale = build_cache
                    && seen
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .and_then(BuildCacheTag::parse)
                        .is_some_and(|t| t.is_stale());
                let d = &seen.bytes;
                let hex = std::str::from_utf8(d).ok().and_then(tag_hex).unwrap_or("");
                let protected = !scoped
                    || seen
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| {
                            policy
                                .keep_prefixes
                                .iter()
                                .any(|p| n.starts_with(p.as_str()))
                        });
                // This tag may also name an image, or a kind of fold that only a later release
                // knows. It is then an ordinary tag, and its manifest says how long to keep it.
                if let Some(file) = folded
                    && seen.path.file_name() == Some(artifacts::dirs::CURRENT.as_ref())
                    && self.is_fold(hex)?
                {
                    let fold = GcFold {
                        tag: seen,
                        reached: false,
                        kept: protected,
                    };
                    plan.folds.insert(Hex::of(file), fold);
                    continue;
                }
                let mut by_age = false;
                let kept = if protected {
                    true
                } else if !is_blob_hex(hex) {
                    retained(&seen.path, window, stale)
                } else {
                    // A dangling or oversized manifest has no retention to honour; one
                    // that fails to read aborts, as the mark does on an unreadable root,
                    // since it might be the one that keeps this tag.
                    let manifest = self
                        .read_blob_capped(hex, MAX_MANIFEST_BYTES)
                        .with_context(|| {
                            format!(
                                "reading the manifest of the tag {}; refusing to drop a tag \
                                 it might keep. Remove the tag or the blob sha256:{hex}, \
                                 then run the gc again",
                                self.root.at(&seen.path)
                            )
                        })?;
                    let asked = manifest.map_or(Retention::Idle, |m| Retention::of_manifest(&m));
                    match (window, asked) {
                        // Under a prefix's window, `keep` and `expires` hold as store-wide
                        // where the window says so, from age and size alike; elsewhere
                        // `expires` holds only within it, `keep` not at all, and the size phase
                        // may drop the tag as it may any tag only age keeps.
                        (Some(w), Retention::Until(t)) if w.keep_holds => now < t,
                        (Some(w), Retention::Until(t)) => {
                            by_age = true;
                            now < t && retained(&seen.path, Some(w), stale)
                        }
                        (Some(w), Retention::Keep) if w.keep_holds => true,
                        (Some(w), _) => {
                            by_age = true;
                            retained(&seen.path, Some(w), stale)
                        }
                        (None, Retention::Keep) => true,
                        (None, Retention::Until(t)) => now < t,
                        (None, Retention::Idle) => {
                            by_age = true;
                            retained(&seen.path, None, stale)
                        }
                    }
                };
                if !kept {
                    plan.drops.push((seen, false));
                } else if is_blob_hex(hex) {
                    kept_tags.push(KeptTag {
                        hex: hex.to_string(),
                        cappable: by_age,
                        used: seen.mtime,
                        dropped: false,
                        seen: Some(seen),
                    });
                }
            }
        }
        if policy.max_bytes.is_some() || policy.free_bytes.is_some() {
            if !plan.folds.is_empty() {
                bail!(
                    "a gc with a size limit does not support a store with folded files: run the \
                     gc without a size limit"
                );
            }
            self.cap_tags(policy, now, &man_dirs, &mut kept_tags, &leased, report)?;
        }
        let mut roots: HashSet<String> = HashSet::new();
        for t in kept_tags {
            match (t.dropped, t.seen) {
                (true, Some(seen)) => plan.drops.push((seen, true)),
                _ => {
                    roots.insert(t.hex);
                }
            }
        }

        // manifest sidecars: rooted by a surviving tag, or by their own freshness
        // (digest-pinned), or by being another repository's. The rest are *candidates*, not
        // casualties — the removal waits until after the blob sweep, because a sidecar is a
        // manifest's membership record: dropping one whose blob the same pass then decides to
        // keep would make a live manifest permanently unreadable through its repository, with
        // nothing left to rebuild it from. (An index child is exactly that: no tag roots it, so
        // its sidecar is a candidate here, and only the mark finds it live.)
        for man_dir in &man_dirs {
            plan.unchanged(&self.root.at(man_dir));
            let scoped = self.in_scope(policy, man_dir, "manifests");
            for sidecar in self.root_dir_files(man_dir)? {
                let Some(hex) = sidecar.file_name().and_then(|n| n.to_str()) else {
                    bail!(
                        "{} is not named for a manifest digest; refusing to sweep on marks \
                         that would be incomplete",
                        self.root.at(&sidecar)
                    );
                };
                let rooted = roots.contains(hex)
                    // Another repository's manifest is none of this pass's to drop, however
                    // long it has gone untagged: a push by digest alone leaves just that.
                    || !scoped
                    || self.any_form(hex, |blob| !idle_since(now, blob, grace))?;
                if rooted {
                    roots.insert(hex.to_string());
                }
                let hex = hex.to_string();
                plan.sidecars.insert(sidecar, (hex, rooted));
            }
        }

        // mark every blob a root manifest references, through an index's child manifests
        // too. A root that does not parse aborts: sweeping with incomplete marks would delete
        // live data. A child that does not read as a manifest is kept and references nothing
        // (see `walk_manifests`).
        let folded = self.mark_planned(&roots, &mut plan)?;
        #[cfg(test)]
        layout::fire(&self.root, layout::hook::MARKED)?;

        // Read strictly, like the tag and manifest listings above: this listing is what the
        // sweeps delete against, so an unreadable blob directory would leave the membership
        // records without their survivors.
        for (sub, zstd) in [("blobs/sha256", false), ("blobs/zstd", true)] {
            self.each_pooled(sub, |e, sweepable| {
                let hex = Self::pooled_key(e);
                if sweepable && !plan.marked.contains(&hex) {
                    plan.candidates.push((zstd, hex));
                }
                Ok(())
            })?;
        }
        // Check the folds after the listing. A chunk uploaded since the listing is not a candidate,
        // so this pass cannot free it.
        if !folded.is_empty() || plan.broken.is_some() {
            self.mark_folded(folded, &mut plan)?;
            let (hold, marked) = (plan.hold, &plan.marked);
            plan.candidates
                .retain(|(_, hex)| !hold && !marked.contains(hex));
        }
        // This pass frees the chunks of a file that nothing reaches, even if the policy keeps the
        // file's fold. A later commit of the file then relies on this fold, so the fold's tag must
        // be durable.
        for fold in plan.folds.values().filter(|f| f.kept && !f.reached) {
            self.sync_fold_tag(&fold.tag.path)?;
        }
        #[cfg(test)]
        layout::fire(&self.root, layout::hook::PLANNED)?;
        Ok(plan)
    }

    /// The `tags` and `manifests` directories of every repository, refusing a store whose
    /// repositories cannot all be seen.
    fn gc_dirs(&self) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
        let (tags_dirs, tags_unseen) = self.repo_dirs("tags");
        let (man_dirs, man_unseen) = self.repo_dirs("manifests");
        if let Some(p) = tags_unseen.or(man_unseen) {
            bail!(
                "{} is a symlink, unreadable, or nested deeper than {MAX_NAME_SEGMENTS} \
                 repository name components; refusing to sweep on marks that would be \
                 incomplete. Remove it from the store, then run the gc again",
                self.root.at(&p)
            );
        }
        Ok((tags_dirs, man_dirs))
    }

    /// Whether to treat the tag of a fold repository as a fold, when the tag names the manifest
    /// `hex`. True if the manifest is a fold, is missing, or is not a JSON object. False if it is a
    /// JSON object of another type or without a type, or if it is too large.
    fn is_fold(&self, hex: &str) -> Result<bool> {
        match self
            .read_blob_capped(hex, MAX_MANIFEST_BYTES)
            .with_context(|| format!("reading the fold sha256:{hex}"))?
        {
            Some(bytes) => Ok(!artifacts::objects::fold::is_another(&bytes)),
            None => Ok(self.locate_blob(hex)?.is_none()),
        }
    }

    /// Whether this is an artifact store. Only an artifact store has the directory of lock files:
    /// the registry makes sure that this directory exists each time it opens an artifact store. So
    /// the answer does not depend on the configuration.
    fn is_artifact_store(&self) -> Result<bool> {
        let at = self.root.at(artifacts::dirs::DIR_LOCKS);
        match at.stat() {
            Ok(m) => Ok(m.is_dir()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| format!("looking at {at}")),
        }
    }

    /// Mark into `plan` everything that `roots` reach, except the roots that an earlier walk has
    /// already read. This also marks the chunks of the files that have a fold. Only
    /// [`Store::mark_planned`] leaves these chunks out.
    fn mark(&self, roots: &HashSet<String>, plan: &mut GcPlan) -> Result<()> {
        self.mark_to_files(roots, plan, false).map(drop)
    }

    /// Mark into `plan` what `roots` reach, while the pass plans. For a file with a fold, only the
    /// file object is marked, and the file is returned: [`Store::mark_folded`] then marks what else
    /// the file needs. This also marks the blobs of every fold, even if nothing reaches the file of
    /// the fold.
    ///
    /// Only the plan leaves chunks out. If a later spell finds that something now reaches a file,
    /// it marks the file's chunks. The chunks that are still stored then stay until the next pass.
    fn mark_planned(&self, roots: &HashSet<String>, plan: &mut GcPlan) -> Result<HashSet<String>> {
        let files = self.mark_to_files(roots, plan, true)?;
        // A fold names no file. So an object missing from a fold hides no file, and must not set
        // `plan.broken`. The check of the fold reports the missing object.
        let broken = plan.broken.clone();
        let folds: Vec<String> = plan.folds.values().filter_map(GcFold::names).collect();
        self.mark_readable(folds, plan)?;
        plan.broken = broken;
        if let Some(hex) = &plan.broken {
            eprintln!(
                "vk-registry: gc: the manifest sha256:{hex}, which a tag or a directory needs, is \
                 missing or damaged. This gc keeps every fold, and all the chunks of the files \
                 that have a fold. Restore the manifest, or remove what names it, then run the gc \
                 again"
            );
        }
        Ok(files)
    }

    /// [`Store::mark`] for objects that may be damaged. An object that is damaged or is not a
    /// manifest is kept, but nothing that it may name is marked. It does not fail the pass.
    fn mark_readable(
        &self,
        objects: impl IntoIterator<Item = String>,
        plan: &mut GcPlan,
    ) -> Result<()> {
        let mut roots = HashSet::new();
        for hex in objects {
            match self.listed(&hex)? {
                Listed::Nothing | Listed::Damaged => plan.marked.insert(&hex),
                Listed::Absent | Listed::Manifest => {
                    roots.insert(hex);
                }
            }
        }
        self.mark(&roots, plan)
    }

    /// Mark what `files`, which all have a fold, still need: everything except the chunks if the
    /// fold can stand in for them, otherwise everything. Call this after the candidates are listed:
    /// a chunk that is not stored by then is not a candidate.
    fn mark_folded(&self, files: HashSet<String>, plan: &mut GcPlan) -> Result<()> {
        let candidates: HashSet<Hex> = plan.candidates.iter().map(|(_, h)| h.clone()).collect();
        // If a manifest is missing or damaged, the walk may have missed files that only this
        // manifest names. So every file with a fold keeps its chunks.
        let broken = plan.broken.is_some();
        let files = match broken {
            true => plan.folds.keys().map(Hex::to_string).collect(),
            false => files,
        };
        let mut whole: Vec<String> = Vec::new();
        for file in files {
            let Some(fold) = plan.folds.get(&Hex::of(&file)) else {
                whole.push(file);
                continue;
            };
            let named = fold.names().unwrap_or_default();
            let tag = fold.tag.path.clone();
            let checked = self
                .read_stand_in(&file, &named)
                .with_context(|| format!("checking the fold of sha256:{file}"))?;
            let why = match checked {
                Ok(stands_in) => {
                    // Mark all that the file and its fold need. The walk of the folds missed the
                    // objects that were stored after it.
                    stands_in.needs().for_each(|h| plan.marked.insert(h));
                    if broken {
                        whole.push(file);
                        continue;
                    }
                    // Once the chunks are gone, only the fold is left. So read the whole fold
                    // first, but only if there is a chunk to free: normally once per fold.
                    let mut chunks = stands_in.chunks().map(Hex::of);
                    if !chunks.any(|h| candidates.contains(&h) && !plan.marked.contains(&h)) {
                        continue;
                    }
                    let sound = self
                        .check_fold_blobs(&stands_in.fold)
                        .with_context(|| format!("checking the fold of sha256:{file}"))?;
                    match sound {
                        Ok(()) => {
                            self.sync_fold_tag(&tag)?;
                            continue;
                        }
                        Err(why) => why,
                    }
                }
                Err(why) => why,
            };
            if self.has_chunks(&file)? {
                eprintln!(
                    "vk-registry: gc: the fold of the file sha256:{file} cannot replace the chunks \
                     of the file, so the chunks are kept: {why}"
                );
            } else {
                eprintln!(
                    "vk-registry: gc: the file sha256:{file} cannot be read: some of its chunks \
                     are not stored, and its fold is not usable: {why}"
                );
                // The blobs that a missing or damaged object of the fold or of the file names are
                // unknown, and may be needed once this object is restored.
                if self.stored_fold(&named)?.is_err() || self.stored_file(&file)?.is_err() {
                    plan.hold = true;
                }
            }
            whole.push(file);
        }
        if plan.hold {
            eprintln!(
                "vk-registry: gc: this gc frees no blob, because it cannot tell which blobs an \
                 unreadable file needs. Restore the missing or damaged objects, or remove what \
                 names the file, then run the gc again"
            );
        }
        self.mark_readable(whole, plan)
    }

    /// Whether the file object `file` can be read and all its chunks are stored.
    fn has_chunks(&self, file: &str) -> Result<bool> {
        Ok(match self.stored_file(file)? {
            Ok(stored) => {
                let chunks = stored.chunks.iter().filter_map(|c| digest_hex(&c.digest));
                self.first_missing(chunks)?.is_none()
            }
            Err(_) => false,
        })
    }

    /// Like [`Store::mark`]. With `stop`, if a file has a fold, only its file object is marked, and
    /// nothing that this object names. The hex digests of these file objects are returned.
    fn mark_to_files(
        &self,
        roots: &HashSet<String>,
        plan: &mut GcPlan,
        stop: bool,
    ) -> Result<HashSet<String>> {
        let mut left = HashSet::new();
        let fresh: HashSet<String> = roots
            .iter()
            .filter(|r| !plan.walked.contains(&Hex::of(r)))
            .cloned()
            .collect();
        if fresh.is_empty() {
            return Ok(left);
        }
        let (marked, folds) = (&mut plan.marked, &mut plan.folds);
        let mut missing: Vec<String> = Vec::new();
        // Walked only once read: a root whose manifest is missing now — a dangling tag, a
        // sidecar whose blob is gone — is walked again once it is pushed.
        let mut read: HashSet<String> = HashSet::new();
        self.walk_manifests(&fresh, true, |hex, manifest| {
            marked.insert(hex);
            let folded = !folds.is_empty()
                && folds
                    .get_mut(&Hex::of(hex))
                    .map(|f| f.reached = true)
                    .is_some();
            // A damaged manifest may still parse, but no longer list a file that it named.
            let damaged = !folds.is_empty()
                && manifest.is_some_and(|(bytes, _)| sha256_hex_raw(bytes) != hex);
            if let Some((_, refs)) = manifest {
                if folded && stop {
                    left.insert(hex.to_string());
                    return false;
                }
                for (h, _) in &refs.blobs {
                    marked.insert(h);
                }
                if fresh.contains(hex) && !damaged {
                    read.insert(hex.to_string());
                }
            }
            if (manifest.is_none() || damaged) && !folds.is_empty() && !fresh.contains(hex) {
                missing.push(hex.to_string());
            }
            true
        })
        .context("walking the manifests the gc mark keeps")?;
        self.note_missing(missing, plan)?;
        for hex in fresh {
            if read.contains(&hex) {
                plan.unread.remove(&hex);
            } else if !left.contains(&hex) && plan.unread.insert(hex.clone()) {
                // If an earlier walk already found this root missing or damaged, `broken` does not
                // change: the root may be a fold object, and a fold object names no file.
                if !plan.folds.is_empty() {
                    plan.broken.get_or_insert(hex);
                }
            }
        }
        plan.walked.extend(read.iter().map(|h| Hex::of(h)));
        Ok(left)
    }

    /// `missing` holds the objects that a manifest names and that a walk found damaged or could not
    /// read as manifests. Record in `plan` those that are missing or damaged, and those that were
    /// stored after the walk looked for them: the walk has not seen what they name. An undamaged
    /// object that is not a manifest names nothing, so it is not recorded.
    fn note_missing(&self, missing: Vec<String>, plan: &mut GcPlan) -> Result<()> {
        for hex in missing {
            if self.listed(&hex)? != Listed::Nothing {
                plan.broken.get_or_insert_with(|| hex.clone());
                plan.absent.insert(hex);
            }
        }
        Ok(())
    }

    /// Look up the object `hex`, which a tag or another object names.
    fn listed(&self, hex: &str) -> Result<Listed> {
        // An upload may store the object at any time. So look for the object before reading it: the
        // other order could take an object stored in between for one that names nothing.
        let absent = self.locate_blob(hex)?.is_none();
        #[cfg(test)]
        layout::fire(&self.root, layout::hook::LOOKED)?;
        if absent {
            return Ok(Listed::Absent);
        }
        Ok(match self.read_blob_capped(hex, MAX_MANIFEST_BYTES)? {
            Some(bytes) if sha256_hex_raw(&bytes) != hex => Listed::Damaged,
            Some(bytes) if manifest_references(&bytes).is_ok() => Listed::Manifest,
            _ => Listed::Nothing,
        })
    }

    /// Under the exclusive lock, bring `plan`'s mark up to date with what changed since it was
    /// made. New tags, repointed tags and tags kept after a use all root their content.
    /// New or updated sidecars root manifests outside the pass's scope or still within the
    /// grace window. A dry run treats dropped tags as gone.
    fn refresh_mark(&self, policy: &GcPolicy, plan: &mut GcPlan) -> Result<()> {
        let (tags_dirs, man_dirs) = self.gc_dirs()?;
        let mut roots: HashSet<String> = plan.unread.clone();
        // Look again for the missing and damaged objects. An object that is back becomes a root
        // only if it is a manifest, because a root that does not parse fails the pass.
        for hex in std::mem::take(&mut plan.absent) {
            match self.listed(&hex)? {
                Listed::Absent | Listed::Damaged => plan.absent.insert(hex),
                Listed::Manifest => roots.insert(hex),
                Listed::Nothing => false,
            };
        }
        for tags_dir in tags_dirs {
            if plan.unchanged(&self.root.at(&tags_dir)) {
                continue;
            }
            let file = (tags_dir.parent())
                .and_then(|r| r.strip_prefix("repos").ok())
                .and_then(Path::to_str)
                .and_then(artifacts::objects::fold::file_of);
            let fold = file.and_then(|f| plan.folds.get(&Hex::of(f)));
            for tag in self.root_dir_files(&tags_dir)? {
                if plan.gone_tags.contains(&tag) {
                    continue;
                }
                let at = self.root.at(&tag);
                // Still as read, a tag yet to be dropped roots nothing; changed, it is kept.
                if let Some((bytes, mtime)) = plan.dropping.get(&tag)
                    && at.stat().map(|m| m.modified()).ok() == *mtime
                    && at.read().is_ok_and(|b| b == *bytes)
                {
                    continue;
                }
                let bytes = match at.read() {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(e).with_context(|| format!("reading the tag {at}"));
                    }
                };
                // The plan has already marked what this fold needs. The fold may be damaged, and
                // must not become a root then: a root that does not parse fails the pass.
                if fold.is_some_and(|f| f.tag.path == tag && f.tag.bytes == bytes) {
                    continue;
                }
                let hex = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(tag_hex)
                    .unwrap_or("");
                if is_blob_hex(hex) && !plan.walked.contains(&Hex::of(hex)) {
                    roots.insert(hex.to_string());
                }
            }
        }
        for man_dir in &man_dirs {
            if plan.unchanged(&self.root.at(man_dir)) {
                continue;
            }
            let scoped = self.in_scope(policy, man_dir, "manifests");
            for sidecar in self.root_dir_files(man_dir)? {
                let Some(hex) = sidecar.file_name().and_then(|n| n.to_str()) else {
                    bail!(
                        "{} is not named for a manifest digest; refusing to sweep on marks \
                         that would be incomplete",
                        self.root.at(&sidecar)
                    );
                };
                let hex = hex.to_string();
                let entry = plan
                    .sidecars
                    .entry(sidecar)
                    .or_insert_with(|| (hex.clone(), false));
                if entry.1 {
                    continue;
                }
                let now = self.gc_now();
                let rooted =
                    !scoped || self.any_form(&hex, |blob| !idle_since(now, blob, policy.grace))?;
                if rooted {
                    entry.1 = true;
                    roots.insert(hex);
                }
            }
        }
        self.mark(&roots, plan)
    }

    /// Whether `dir`, a repository's `kind` directory (`tags`, `manifests`), is in the
    /// repository `policy` confines the pass to; every one is when it names none.
    fn in_scope(&self, policy: &GcPolicy, dir: &Path, kind: &str) -> bool {
        policy
            .repository
            .as_ref()
            .is_none_or(|r| dir == Path::new("repos").join(r).join(kind))
    }

    /// The size phase of [`Store::gc_with`], after the age phase and before the mark: drop the
    /// tags among `kept` that only age could have dropped, least recently used first, until
    /// the blobs the pass leaves come to at most `policy.max_bytes` and the pass frees at least
    /// `policy.free_bytes`, but never one used within `policy.min_age`. The figures are the
    /// blob files' allocated space on disk, both storage forms. What stays whatever this drops is
    /// counted as staying: the closure of every other tag and of the digest-pinned manifests
    /// the mark roots, leased blobs, and unreferenced blobs still inside the grace window. A
    /// blob shared by several dropped tags frees its bytes only with the last of them. So the
    /// target is one the pass may fall short of; `report` says where it ended. Each manifest is
    /// read once here, whichever tags reach it.
    fn cap_tags(
        &self,
        policy: &GcPolicy,
        now: SystemTime,
        man_dirs: &[PathBuf],
        kept: &mut [KeptTag],
        leased: &HashSet<String>,
        report: &mut GcReport,
    ) -> Result<()> {
        // hex → (bytes on disk, of them the bytes this pass may remove once nothing marks it)
        let mut sizes: HashMap<Hex, (u64, u64)> = HashMap::new();
        for sub in ["blobs/sha256", "blobs/zstd"] {
            self.each_pooled(sub, |entry, sweepable| {
                let blob = entry.at();
                let m = blob.stat().with_context(|| format!("stat-ing {blob}"))?;
                let len = m.blocks.saturating_mul(512);
                let e = sizes.entry(Self::pooled_key(entry)).or_default();
                e.0 = e.0.saturating_add(len);
                let fresh = now
                    .duration_since(m.modified())
                    .ok()
                    .is_none_or(|age| age <= policy.grace);
                if sweepable && !fresh {
                    e.1 = e.1.saturating_add(len);
                }
                Ok(())
            })?;
        }
        let total = sizes.values().fold(0u64, |t, s| t.saturating_add(s.0));

        // What stays whatever this drops: every tag it may not drop, and every manifest the
        // mark roots by its sidecar — a fresh one, the manifest of a tag dropped here included,
        // and another repository's.
        let mut fixed_roots: HashSet<String> = kept
            .iter()
            .filter(|t| !t.cappable)
            .map(|t| t.hex.clone())
            .collect();
        for man_dir in man_dirs {
            let scoped = self.in_scope(policy, man_dir, "manifests");
            for sidecar in self.root_dir_files(man_dir)? {
                let Some(hex) = sidecar.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !scoped || self.any_form(hex, |blob| !idle_since(now, blob, policy.grace))? {
                    fixed_roots.insert(hex.to_string());
                }
            }
        }
        // Every manifest any of them reaches, read once: a manifest's blobs and the manifests
        // it lists (an index's children).
        let mut roots = fixed_roots.clone();
        roots.extend(kept.iter().filter(|t| t.cappable).map(|t| t.hex.clone()));
        let mut graph: HashMap<String, (Vec<Hex>, Vec<String>)> = HashMap::new();
        self.walk_manifests(&roots, true, |hex, manifest| {
            let edges = manifest.map_or_else(Default::default, |(_, r)| {
                (
                    r.blobs.iter().map(|(h, _)| Hex::of(h)).collect(),
                    r.manifests.clone(),
                )
            });
            graph.insert(hex.to_string(), edges);
            true
        })
        .context("walking the manifests the size cap weighs")?;
        let closure_of = |root: &str, into: &mut dyn FnMut(Hex)| {
            let mut seen: HashSet<&str> = HashSet::new();
            let mut pending = vec![root];
            while let Some(hex) = pending.pop() {
                if !seen.insert(hex) {
                    continue;
                }
                into(Hex::of(hex));
                if let Some((blobs, children)) = graph.get(hex) {
                    for b in blobs {
                        into(b.clone());
                    }
                    pending.extend(children.iter().map(String::as_str));
                }
            }
        };
        let mut fixed: HashSet<Hex> = leased.iter().map(|h| Hex::of(h)).collect();
        for root in &fixed_roots {
            closure_of(root, &mut |h| {
                fixed.insert(h);
            });
        }

        // Each droppable tag's closure beyond `fixed`, its blobs numbered so thousands of tags
        // over thousands of chunks each stay small; and how many tags reference each blob.
        let mut ids: HashMap<Hex, usize> = HashMap::new();
        let mut removable: Vec<u64> = Vec::new();
        let mut refs: Vec<u32> = Vec::new();
        let mut order: Vec<usize> = (0..kept.len()).filter(|&i| kept[i].cappable).collect();
        // Least recently used first; an unreadable date last, as the most recent.
        order.sort_by_key(|&i| (kept[i].used.is_none(), kept[i].used));
        let mut closures: Vec<Vec<usize>> = Vec::with_capacity(order.len());
        for &i in &order {
            let mut closure = Vec::new();
            closure_of(&kept[i].hex, &mut |h| {
                if fixed.contains(&h) {
                    return;
                }
                let size = sizes.get(&h).map_or(0, |s| s.1);
                let id = *ids.entry(h).or_insert_with(|| {
                    removable.push(size);
                    refs.push(0);
                    removable.len() - 1
                });
                closure.push(id);
            });
            closure.sort_unstable();
            closure.dedup();
            for &id in &closure {
                refs[id] = refs[id].saturating_add(1);
            }
            closures.push(closure);
        }

        // What the pass leaves before dropping anything here: unreferenced blobs past the grace
        // window go anyway.
        let mut left = total;
        for (hex, &(_, gone)) in &sizes {
            if !fixed.contains(hex) && !ids.contains_key(hex) {
                left = left.saturating_sub(gone);
            }
        }
        // Never a tag used within the grace window either: its manifest's sidecar would root
        // it anyway, freeing nothing.
        let min_age = policy.min_age.max(policy.grace);
        let met = |left: u64| {
            policy.max_bytes.is_none_or(|max| left <= max)
                && policy
                    .free_bytes
                    .is_none_or(|need| total.saturating_sub(left) >= need)
        };
        for (n, &i) in order.iter().enumerate() {
            if met(left) {
                break;
            }
            let recent = kept[i]
                .used
                .is_none_or(|t| now.duration_since(t).unwrap_or_default() < min_age);
            if recent {
                // In use order: every tag after this one is as recent.
                break;
            }
            for &id in &closures[n] {
                refs[id] -= 1;
                if refs[id] == 0 {
                    left = left.saturating_sub(removable[id]);
                }
            }
            kept[i].dropped = true;
        }
        report.bytes_before = Some(total);
        Ok(())
    }

    /// Walk manifests reachable from `roots`, including nested image indexes, once each.
    /// Call `visit(hex, manifest)` for each digest with its bytes and references if it parses,
    /// or `None` otherwise. Shared by gc and size reports to count the references gc keeps.
    ///
    /// Read roots whole, even when first reached as index children. Cap child reads at
    /// [`MAX_MANIFEST_BYTES`]; an unparseable child references nothing. An index can name any
    /// blob its pusher can read, so failing on such children or reading them whole would let
    /// pushers stop collection or exhaust memory. With `strict` (gc), read errors and root
    /// parse errors fail the walk. Reports delete nothing, so they visit those as `None`
    /// and under-report instead.
    fn walk_manifests(
        &self,
        roots: &HashSet<String>,
        strict: bool,
        mut visit: impl FnMut(&str, Option<(&[u8], &ManifestReferences)>) -> bool,
    ) -> Result<()> {
        let mut walked: HashSet<Hex> = HashSet::new();
        let mut pending: Vec<String> = roots.iter().cloned().collect();
        while let Some(hex) = pending.pop() {
            if !walked.insert(Hex::of(&hex)) {
                continue;
            }
            let root = roots.contains(&hex);
            let read = if root {
                self.get_blob(&hex)
            } else {
                self.read_blob_capped(&hex, MAX_MANIFEST_BYTES)
            };
            let bytes = match read {
                Ok(bytes) => bytes,
                Err(e) if strict => return Err(e),
                Err(_) => None,
            };
            let Some(bytes) = bytes else {
                visit(&hex, None); // gone, or a child over a manifest's size
                continue;
            };
            match manifest_references(&bytes) {
                Ok(refs) => {
                    if visit(&hex, Some((&bytes, &refs))) {
                        pending.extend(refs.manifests);
                    }
                }
                Err(e) if strict && root => {
                    return Err(e.context(format!("parsing manifest {hex}")));
                }
                Err(_) => {
                    visit(&hex, None);
                }
            }
        }
        Ok(())
    }

    /// Read-only usage snapshot: on-disk blob totals (both storage forms), in-flight
    /// uploads, and a per-repository breakdown — each repo's tag count, latest tag (by
    /// mtime), and logical size (the blobs its tagged manifests reference, counted once
    /// per repo). `logical_naive` (every reference, no dedup) over `referenced_ondisk`
    /// (the distinct referenced blobs' actual on-disk bytes) is the combined dedup+zstd
    /// packing factor. The size and packing figures cover only the manifests reachable from
    /// tags, through image indexes, walked per repository as the gc mark walks them (so a
    /// manifest tagged in one repository but listed by an index in another is read capped
    /// in the other's walk, which affects only its `logical_bytes`); `total_manifests`
    /// counts every manifest sidecar, tagged or digest-pinned. Taken under the shared lock,
    /// so it never reads a store a gc is mid-sweep on. A manifest it cannot read counts
    /// nothing behind it rather than failing the snapshot.
    pub fn stats(&self) -> Result<StoreStats> {
        let _lock = self.lock_shared()?;
        let mut s = StoreStats::default();

        // physical: every stored blob, split by storage form.
        for (sub, count, bytes) in [
            ("blobs/sha256", &mut s.identity_blobs, &mut s.identity_bytes),
            ("blobs/zstd", &mut s.zstd_blobs, &mut s.zstd_bytes),
        ] {
            // A report: a listing cut short under-reports rather than failing it.
            if let Ok(Some(dir)) = layout::pool_dir(&self.root.at(sub), true) {
                let _ = layout::each_entry(&dir, layout::Pool::Blobs, self.sharded, |e| {
                    if e.found != layout::Found::Odd {
                        *count += 1;
                        *bytes += e.at().stat().map(|m| m.len()).unwrap_or(0);
                    }
                    Ok(ControlFlow::Continue(()))
                });
            }
        }
        for up in self.dir_files(Path::new("uploads")) {
            s.uploads += 1;
            s.upload_bytes += self.root.at(&up).stat().map(|m| m.len()).unwrap_or(0);
        }

        // per-repo content: a repo is a dir under repos/ holding any of its own
        // subdirectories. `blobs/` counts — a pull-through cache serving tag pulls holds
        // membership records and nothing else (a relayed tag manifest is never persisted),
        // and reporting it as no repositories at all would hide every one of those inodes.
        let base = Path::new("repos");
        let mut repo_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        // `stats` reports; it deletes nothing, so an incomplete walk here only
        // under-reports and is not worth failing the command for.
        let (dirs, _unseen) = self.repo_dirs_any(REPO_SUBDIRS);
        for d in dirs {
            if let Some(p) = d.parent() {
                repo_dirs.insert(p.to_path_buf());
            }
        }
        // distinct blobs referenced by any manifest, so `referenced_ondisk` counts each
        // one's real on-disk size once (the manifest blob itself included — it is live too).
        let mut referenced: HashSet<String> = HashSet::new();
        let ondisk = |hex: &str, s: &mut StoreStats, seen: &mut HashSet<String>| {
            if seen.insert(hex.to_string())
                && let Some((path, _)) = self.find_blob(hex)
            {
                s.referenced_ondisk += path.metadata().map(|m| m.len()).unwrap_or(0);
            }
        };
        // If this check fails, the report does not fail: it shows each fold as a separate
        // repository.
        let folding = self.is_artifact_store().unwrap_or(false);
        // The index in `s.repos` of the single entry for all the folds.
        let mut folds_at: Option<usize> = None;
        for repo_dir in repo_dirs {
            let name = repo_dir
                .strip_prefix(base)
                .unwrap_or(repo_dir.as_path())
                .to_string_lossy()
                .into_owned();
            // Each fold has its own repository. The report shows all the folds as one repository.
            // The content of a fold is that of its file, which is already counted in the
            // repositories that name the file. So the blobs of the fold count in
            // `referenced_ondisk`, but not in the logical sizes.
            let folded = folding && artifacts::objects::fold::file_of(&name).is_some();
            let mut r = RepoStat {
                name,
                ..Default::default()
            };
            // Filtered like the membership count below, so a stray `.tmp.*` from a torn
            // write cannot inflate one and not the other.
            r.manifests = self
                .dir_files(&repo_dir.join("manifests"))
                .iter()
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(is_blob_hex)
                })
                .count();
            // A report: a listing cut short under-reports rather than failing it.
            // Every marker it hands over is a plain file.
            let _ = self.each_marker(&repo_dir.join("blobs"), false, |_, _| {
                r.members += 1;
                Ok(ControlFlow::Continue(()))
            });
            // distinct manifests reachable from this repo's tags, and the latest tag.
            let mut manifest_hexes: HashSet<String> = HashSet::new();
            let mut stage_hexes = Vec::new();
            let mut latest: Option<(SystemTime, String)> = None;
            for tag in self.dir_files(&repo_dir.join("tags")) {
                let at = self.root.at(&tag);
                r.tags += 1;
                let stage = r.name.rsplit('/').next() == Some(BUILD_CACHE_REPO)
                    && tag
                        .file_name()
                        .and_then(|n| n.to_str())
                        .and_then(BuildCacheTag::parse)
                        .is_some_and(|t| t.kind == BuildCacheKind::Stage);
                if stage {
                    s.completed_stages += 1;
                }
                if let Ok(digest) = at.read_to_string()
                    && let Some(hex) = tag_hex(&digest).map(str::to_string)
                {
                    if stage {
                        stage_hexes.push(hex.clone());
                    }
                    manifest_hexes.insert(hex);
                }
                if let Some(n) = tag.file_name().and_then(|n| n.to_str()) {
                    let m = at.stat().map_or(SystemTime::UNIX_EPOCH, |m| m.modified());
                    if latest.as_ref().is_none_or(|(t, _)| m > *t) {
                        latest = Some((m, n.to_string()));
                    }
                }
            }
            r.latest_tag = latest.map(|(_, n)| n);
            // Removing a fold leaves its repository empty until the next gc removes it.
            if folded && r.tags + r.manifests + r.members == 0 {
                continue;
            }
            // logical (uncompressed) size of the blobs those manifests reference, through
            // an index's child manifests as the gc mark walks them, deduped within the repo;
            // `logical_naive`/`referenced_ondisk` accumulate globally.
            let mut repo_seen: HashSet<String> = HashSet::new();
            let folded = folded
                && !manifest_hexes.is_empty()
                && manifest_hexes
                    .iter()
                    .all(|h| self.is_fold(h).unwrap_or(false));
            // Not strict, so the walk cannot fail: what it could not read references nothing.
            let _ = self.walk_manifests(&manifest_hexes, false, |hex, manifest| {
                ondisk(hex, &mut s, &mut referenced);
                let Some((bytes, refs)) = manifest else {
                    return true;
                };
                if folded {
                    for (dhex, _) in &refs.blobs {
                        ondisk(dhex, &mut s, &mut referenced);
                    }
                    return true;
                }
                // the manifest blob is in `referenced_ondisk` (above), so its own bytes
                // count toward the logical total too — keeps the packing ratio symmetric.
                s.logical_naive += bytes.len() as u64;
                for (dhex, size) in &refs.blobs {
                    s.logical_naive += size;
                    ondisk(dhex, &mut s, &mut referenced);
                    if repo_seen.insert(dhex.clone()) {
                        r.logical_bytes += size;
                    }
                }
                true
            });
            for hex in stage_hexes {
                if let Ok(Some(bytes)) = self.get_blob(&hex)
                    && let Some(size) = stage_data_size(&bytes)
                    && let Some(total) = s.stage_data_bytes.checked_add(size)
                {
                    s.stage_data_bytes = total;
                    s.sized_stages += 1;
                }
            }
            s.total_tags += r.tags;
            s.total_manifests += r.manifests;
            s.total_members += r.members;
            if folded {
                r.name = artifacts::objects::fold::REPOSITORIES.to_string();
                r.latest_tag = None;
                if let Some(at) = folds_at {
                    let all: &mut RepoStat = &mut s.repos[at];
                    all.tags += r.tags;
                    all.manifests += r.manifests;
                    all.members += r.members;
                    continue;
                }
                folds_at = Some(s.repos.len());
            }
            s.repos.push(r);
        }
        Ok(s)
    }

    /// One kind of layout directory under `repos/`, and the first path the walk could not
    /// see through — see [`Store::repo_dirs_any`] for the walk's rules, for why it stops at
    /// every one of [`REPO_SUBDIRS`], and for what that second element obliges `gc` to do.
    fn repo_dirs(&self, kind: &str) -> (Vec<PathBuf>, Option<PathBuf>) {
        self.repo_dirs_any(&[kind])
    }

    /// Every directory under `repos/` whose name is one of `kinds`, and the first path the
    /// walk could not see through, both relative to the store's root.
    ///
    /// The descent goes by each entry's own type and enters a directory from its parent's
    /// descriptor, so a symlink is never followed — it could point back up its own tree, and `/browse`
    /// reaches this once per page load — and depth-bounded by [`MAX_NAME_SEGMENTS`], the
    /// same bound `valid_name` puts on a name, so no name this store accepted is out of
    /// reach.
    ///
    /// It stops at any of [`REPO_SUBDIRS`], not only at `kinds`: a repository's `blobs/`
    /// holds one marker per member, and descending into it to look for a `tags/` that
    /// cannot be there would cost a `stat` per marker on every gc, `stats` and repository
    /// listing. Stopping there makes this O(repositories).
    fn repo_dirs_any(&self, kinds: &[&str]) -> (Vec<PathBuf>, Option<PathBuf>) {
        let mut out = Vec::new();
        let unseen = self.walk_repo_dirs(&RepoTree::All, kinds, &mut |p| {
            out.push(p.to_path_buf());
            ControlFlow::Continue(())
        });
        (out, unseen)
    }

    /// Collect directories below `repos/` deepest first, as name components relative to it,
    /// including empty ancestors left by interrupted sweeps. Read up to [`MAX_NAME_SEGMENTS`]
    /// name components and include their immediate children. Resolve every name from an open
    /// parent without following symlinks, and skip the contents of layout directories.
    fn repo_tree_dirs(&self) -> Vec<Vec<std::ffi::OsString>> {
        let Ok(Some(root)) = subdir_in(&self.root, "repos") else {
            return Vec::new();
        };
        let mut dirs = Vec::new();
        let mut stack = vec![Vec::new()];
        while let Some(comps) = stack.pop() {
            let Ok(dir) = open_below(root.as_fd(), &comps) else {
                continue;
            };
            let Ok(names) = vk_fs::dir_names(dir.as_fd()) else {
                continue;
            };
            for name in names {
                let Ok(sub) = vk_fs::open_dir_in(dir.as_fd(), &name) else {
                    continue;
                };
                let layout = name.to_str().is_some_and(|n| REPO_SUBDIRS.contains(&n));
                let markers = self.sharded && name == "blobs";
                let mut child = comps.clone();
                child.push(name);
                if !layout && comps.len() < MAX_NAME_SEGMENTS {
                    stack.push(child.clone());
                }
                // A sharded `blobs/` empties only once its shards are gone, one level deeper.
                if markers && let Ok(shards) = vk_fs::dir_names(sub.as_fd()) {
                    for shard in shards {
                        if shard
                            .to_str()
                            .is_some_and(|n| layout::Pool::Markers.is_shard(n))
                            && vk_fs::open_dir_in(sub.as_fd(), &shard).is_ok()
                        {
                            let mut c = child.clone();
                            c.push(shard);
                            dirs.push(c);
                        }
                    }
                }
                dirs.push(child);
            }
        }
        dirs.sort_by_key(|comps| std::cmp::Reverse(comps.len()));
        dirs
    }

    /// Remove the empty directory at `comps` below `repos/`. Skip missing or non-directory
    /// components, symlinks and nonempty directories. Resolve each name from its open parent.
    fn remove_repo_dir_if_empty(&self, comps: &[std::ffi::OsString]) -> Result<()> {
        let Some((name, parents)) = comps.split_last() else {
            return Ok(());
        };
        let Ok(Some(root)) = subdir_in(&self.root, "repos") else {
            return Ok(());
        };
        let Ok(parent) = open_below(root.as_fd(), parents) else {
            return Ok(());
        };
        vk_fs::remove_empty_dir_in(parent.as_fd(), name)?;
        Ok(())
    }

    /// Visit matching layout directories in `tree`, each as its path relative to the store's
    /// root, until `visit` breaks. Return the first path the walk could not inspect before it
    /// stopped (see [`Store::repo_dirs_any`]). Every directory is entered from its parent's
    /// descriptor, never through a symlink.
    fn walk_repo_dirs(
        &self,
        tree: &RepoTree,
        kinds: &[&str],
        visit: &mut dyn FnMut(&Path) -> ControlFlow<()>,
    ) -> Option<PathBuf> {
        let repos = Path::new("repos");
        let (start, start_depth) = match tree {
            RepoTree::All | RepoTree::OutsideFiles => (repos.to_path_buf(), 0usize),
            RepoTree::Files => (repos.join(vk_hub_proto::token::FILES_REPO), 1),
            RepoTree::Under(prefix) => {
                debug_assert!(valid_name(prefix), "{prefix} is no repository path");
                (repos.join(prefix), prefix.split('/').count())
            }
        };
        // Down to where the walk starts, one component at a time: a symlink on the way is
        // reported; a missing or non-directory component means an empty tree.
        let mut dir = Arc::clone(&self.root);
        let mut on_the_way = PathBuf::new();
        for c in start.components() {
            on_the_way.push(c);
            match dir.dir(Path::new(c.as_os_str())) {
                Ok(d) => dir = Arc::new(d),
                Err(e) if vk_fs::is_refused_link(&e) => return Some(on_the_way),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    return None;
                }
                Err(_) => return Some(on_the_way),
            }
        }
        let mut unseen: Option<PathBuf> = None;
        // Each directory waits to be listed as its name in its parent, which stays open
        // meanwhile: as many open as the walk is deep, not as there are pending directories.
        let mut stack: Vec<(Arc<vk_fs::Dir>, Option<std::ffi::OsString>, PathBuf, usize)> =
            vec![(dir, None, start, start_depth)];
        while let Some((parent, name, d, depth)) = stack.pop() {
            self.repo_dir_reads.fetch_add(1, Ordering::Relaxed);
            let dir = match &name {
                None => parent,
                Some(name) => match parent.dir(Path::new(name)) {
                    Ok(dir) => Arc::new(dir),
                    Err(_) => {
                        unseen = unseen.or(Some(d));
                        continue;
                    }
                },
            };
            let entries = match dir.entries() {
                Ok(e) => e,
                Err(_) => {
                    unseen = unseen.or(Some(d));
                    continue;
                }
            };
            for e in entries {
                let Ok(e) = e else {
                    unseen = unseen.or_else(|| Some(d.clone()));
                    continue;
                };
                let p = d.join(e.name());
                if e.kind() == vk_fs::Kind::Symlink {
                    // Not followed, and not silently ignored either: nothing this store
                    // writes is a symlink, so one means the tree is not what gc assumes.
                    unseen = unseen.or(Some(p));
                    continue;
                }
                if e.kind() != vk_fs::Kind::Dir {
                    continue;
                }
                // Every layout dir terminates the descent, not just the ones asked for: a
                // repo path component named like one is unsupported either way (see above),
                // so a sibling is never a repo to descend into. Descending one would also
                // spend the depth budget a full-length name needs — and then report the
                // store's own tree as unseen. It is what keeps this O(repositories) rather
                // than one `stat` per membership marker under `blobs/`.
                let base = e.name().to_str().unwrap_or_default();
                if depth == 0
                    && matches!(tree, RepoTree::OutsideFiles)
                    && base == vk_hub_proto::token::FILES_REPO
                {
                    continue;
                }
                if REPO_SUBDIRS.contains(&base) {
                    if kinds.contains(&base) && visit(&p).is_break() {
                        return unseen;
                    }
                } else if depth < MAX_NAME_SEGMENTS {
                    stack.push((Arc::clone(&dir), Some(e.into_name()), p, depth + 1));
                } else {
                    unseen = unseen.or(Some(p));
                }
            }
        }
        unseen
    }

    /// The files directly inside `dir`, relative to the store's root as `dir` is. A missing
    /// or unreadable `dir` reads as empty; subdirectories and symlinks are skipped.
    pub(crate) fn dir_files(&self, dir: &Path) -> Vec<PathBuf> {
        let Ok(d) = self.root.dir(dir) else {
            return Vec::new();
        };
        d.entries()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.kind() == vk_fs::Kind::File)
            .map(|e| dir.join(e.name()))
            .collect()
    }

    /// [`Store::dir_files`] for the directories [`Store::gc`] decides removals against, where
    /// a listing it could not complete is a set it must not sweep against: an unreadable
    /// `tags/` yields no tags, which unroots every blob that repo's tags reference, and an
    /// unreadable `blobs/sha256` yields no survivors, which unroots every membership record.
    /// The lenient version stays right for `uploads/`, where a missed entry only leaves
    /// something unswept.
    fn root_dir_files(&self, dir: &Path) -> Result<Vec<PathBuf>> {
        let at = self.root.at(dir);
        let d = self
            .root
            .dir(dir)
            .with_context(|| format!("reading {at}"))?;
        let mut out = Vec::new();
        for e in d.entries().with_context(|| format!("reading {at}"))? {
            let e = e.with_context(|| format!("reading an entry of {at}"))?;
            let p = dir.join(e.name());
            if e.kind() != vk_fs::Kind::File {
                bail!(
                    "{} is not a plain file; refusing to sweep on marks that would be incomplete",
                    self.root.at(&p)
                );
            }
            out.push(p);
        }
        Ok(out)
    }

    /// Tests count directory listing attempts to check how lookup cost scales with store size.
    #[doc(hidden)]
    pub fn repo_dir_reads(&self) -> u64 {
        self.repo_dir_reads.load(Ordering::Relaxed)
    }
}

/// Extract the repository name from a layout directory such as `<repos>/<name>/tags`.
/// As in `repo_names`, validate the name before passing it to `accounts::authorize`.
fn repo_of(repos: &Path, dir: &Path) -> Option<String> {
    let name = dir.parent()?.strip_prefix(repos).ok()?.to_str()?;
    valid_name(name).then(|| name.to_string())
}

/// The part of `repos/` a walk covers.
#[derive(Clone, PartialEq, Eq, Debug)]
enum RepoTree {
    All,
    /// Everything but the top-level `files/` tree, the plain files' directories.
    OutsideFiles,
    /// Only the top-level `files/` tree, the repository named `files` included.
    Files,
    /// A valid repository path and all its descendants.
    Under(String),
}

/// The directories a repository keeps its own state in. The walk in
/// [`Store::repo_dirs_any`] stops at these, so they are also the names a repository path
/// component may not have — a pre-existing limitation of this layout, now shared by
/// `blobs` as it always was by `tags` and `manifests`.
const REPO_SUBDIRS: &[&str] = vk_hub_proto::registry::REPOSITORY_LAYOUT;

/// The [`REPO_SUBDIRS`] that hold digest membership records.
const MEMBER_SUBDIRS: &[&str] = &["manifests", "blobs"];

/// Maximum manifest `PUT` body size. Bounds memory and per-digest authorization work
/// under the store lock. Fits [`MAX_MANIFEST_REFERENCES`] layer descriptors of about
/// 160 bytes each.
const MAX_MANIFEST_BYTES: usize = 16 << 20;

/// Maximum distinct digest references per manifest, including the config. Bounds `stat`
/// work per `PUT` (references × readable repositories). Images have tens of layers;
/// task-rs's content-defined cache uses one blob per roughly 1 MiB uncompressed chunk.
/// This allows snapshots of about 64 GiB, twice the required 32 GiB.
const MAX_MANIFEST_REFERENCES: usize = 65536;

/// Ceiling on the tags of one `POST /vk/manifests/exists`.
const MAX_EXISTS_TAGS: usize = 4096;

/// The layer media type of a file stored as one blob under a single-layer manifest — what
/// `/upload`, `/files/` and `/s3/` write, and what `vk registry pull` refuses: a raw file is for
/// fetching, not for booting.
pub const RAW_FILE_MEDIA_TYPE: &str = "application/vnd.virtkit.raw-file";
pub const RAW_FILE_CONFIG_MEDIA_TYPE: &str = "application/vnd.virtkit.raw-file.config.v1+json";

/// Shared empty config: raw files have no build config, but OCI manifests require a
/// config descriptor. Every raw file references this blob, so it is stored only once.
pub const RAW_FILE_EMPTY_CONFIG: &[u8] = b"{}";

/// A writer that hashes the bytes it forwards with sha256.
pub struct Sha256Writer<W> {
    inner: W,
    hasher: Sha256,
}

impl<W> Sha256Writer<W> {
    pub fn new(inner: W) -> Self {
        Sha256Writer {
            inner,
            hasher: Sha256::new(),
        }
    }

    /// The writer back, and the sha256 hex of everything written through it.
    pub fn into_hex(self) -> (W, String) {
        (self.inner, hex_of(&self.hasher.finalize()))
    }
}

impl<W: std::io::Write> std::io::Write for Sha256Writer<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        // `Write::write` returns at most `buf.len()`; `buf.get(..n)` keeps a writer that
        // breaks that contract from panicking here, and the digest check catches it.
        self.hasher.update(buf.get(..n).unwrap_or(buf));
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// A raw file [`Store::open_file`] opened.
pub struct OpenFile {
    /// Its sha256 hex, which is its blob's digest.
    pub sha256: String,
    pub size: u64,
    /// Its layer's title: the file's name, when its writer gave one.
    pub title: Option<String>,
    /// Its bytes.
    pub reader: Box<dyn std::io::Read + Send>,
}

/// The OCI title annotation of a raw-file manifest's layer: the file's name, when its
/// writer gave one.
pub fn raw_file_title(manifest: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(manifest).ok()?;
    v.pointer("/layers/0/annotations/org.opencontainers.image.title")?
        .as_str()
        .map(str::to_string)
}

/// The layer of a raw-file manifest as `(hex, canonical size)`, or `None` for a manifest of
/// any other shape: an image pushed over `/v2/` into a `files/` repository is not a plain
/// file.
pub fn raw_file_layer(manifest: &[u8]) -> Option<(String, u64)> {
    let v: serde_json::Value = serde_json::from_slice(manifest).ok()?;
    let [layer] = v.pointer("/layers")?.as_array()?.as_slice() else {
        return None;
    };
    if layer.pointer("/mediaType")?.as_str()? != RAW_FILE_MEDIA_TYPE {
        return None;
    }
    let hex = layer
        .pointer("/digest")?
        .as_str()?
        .strip_prefix("sha256:")?;
    if !is_blob_hex(hex) {
        return None;
    }
    Some((hex.to_string(), layer.pointer("/size")?.as_u64()?))
}

/// `vk-registry gc`'s default grace window in days: how long an unreferenced blob, a stale
/// upload or an unrooted digest-pinned manifest is kept past its last use.
pub const DEFAULT_GC_GRACE_DAYS: u64 = 1;

/// The manifest annotation that exempts a tag from [`Store::gc`]'s retention window:
/// value [`RETENTION_KEEP`].
pub const RETENTION_ANNOTATION: &str = "org.virtkit.retention";

/// [`RETENTION_ANNOTATION`]'s one value.
pub const RETENTION_KEEP: &str = "keep";

/// The manifest annotation that gives a tag a fixed expiry, in seconds since the Unix
/// epoch: [`Store::gc`] drops the tag past it, used or not, and never before it.
pub const EXPIRES_ANNOTATION: &str = "org.virtkit.expires";

/// Tag retention for [`Store::gc`], set by manifest annotations.
#[derive(Debug, PartialEq, Eq)]
pub enum Retention {
    /// Until it sits unused past the gc's retention window: no annotation.
    Idle,
    /// For good: [`RETENTION_ANNOTATION`].
    Keep,
    /// Until this moment, used or not: [`EXPIRES_ANNOTATION`].
    Until(SystemTime),
}

impl Retention {
    /// The retention a manifest's bytes ask for. [`RETENTION_ANNOTATION`] wins over
    /// [`EXPIRES_ANNOTATION`], whose value must be a plain decimal `u64` (digits only, no
    /// sign or blanks); an expiry past what [`SystemTime`] can hold reads as
    /// [`Retention::Keep`]. A manifest that does not parse, or an annotation that does not,
    /// asks for none: the window applies, as it always has.
    pub fn of_manifest(bytes: &[u8]) -> Retention {
        let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            return Retention::Idle;
        };
        let annotation = |key: &str| {
            manifest
                .get("annotations")
                .and_then(|a| a.get(key))
                .and_then(serde_json::Value::as_str)
        };
        if annotation(RETENTION_ANNOTATION) == Some(RETENTION_KEEP) {
            return Retention::Keep;
        }
        let expiry = annotation(EXPIRES_ANNOTATION)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok());
        match expiry {
            Some(secs) => SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(secs))
                .map_or(Retention::Keep, Retention::Until),
            None => Retention::Idle,
        }
    }
}

/// What a [`Store::gc`] pass removed (or, on a dry run, would remove).
#[derive(Default)]
pub struct GcReport {
    pub tags_dropped: usize,
    pub manifests_dropped: usize,
    pub blobs_dropped: usize,
    /// the space the dropped blobs took on disk (allocated blocks)
    pub bytes_freed: u64,
    pub uploads_dropped: usize,
    /// membership markers removed because the blob they named is gone
    pub blob_markers_dropped: usize,
    /// unreferenced blobs past the grace window kept because a live [`Lease`] names them
    pub blobs_leased: usize,
    /// the space they take on disk (allocated blocks)
    pub bytes_leased: u64,
    /// folds removed because nothing reaches their file; not counted in `tags_dropped`
    pub folds_dropped: usize,
    /// tags dropped by the size phase (see [`GcPolicy::max_bytes`]); not in `tags_dropped`
    pub tags_capped: usize,
    /// with a size phase: the stored bytes of every blob before the pass, and what the pass
    /// leaves by its own count
    pub bytes_before: Option<u64>,
    pub bytes_after: Option<u64>,
    /// the longest the pass held the store lock exclusive, blocking every push and pull
    pub longest_hold: Duration,
    /// a spell could not be had within the policy's wait: what the pass had not reached is
    /// left for the next, stale sidecars and markers included, which only a complete pass removes
    pub incomplete: bool,
}

impl GcReport {
    /// Count what another store's pass dropped and kept in this report too.
    pub(crate) fn add(&mut self, other: &GcReport) {
        self.tags_dropped += other.tags_dropped;
        self.manifests_dropped += other.manifests_dropped;
        self.blobs_dropped += other.blobs_dropped;
        self.bytes_freed += other.bytes_freed;
        self.uploads_dropped += other.uploads_dropped;
        self.blob_markers_dropped += other.blob_markers_dropped;
        self.blobs_leased += other.blobs_leased;
        self.bytes_leased += other.bytes_leased;
        self.folds_dropped += other.folds_dropped;
        self.tags_capped += other.tags_capped;
        self.longest_hold = self.longest_hold.max(other.longest_hold);
        self.incomplete |= other.incomplete;
    }

    /// Removal counts and blob size for the `gc` command and hub log, including dry runs.
    pub(crate) fn dropped(&self, dry_run: bool) -> String {
        let mut dropped = format!(
            "{} {} tag(s), {} manifest(s), {} blob(s) ({:.1} MiB), {} upload(s), \
             {} membership record(s)",
            if dry_run { "would drop" } else { "dropped" },
            self.tags_dropped,
            self.manifests_dropped,
            self.blobs_dropped,
            self.bytes_freed as f64 / f64::from(1u32 << 20),
            self.uploads_dropped,
            self.blob_markers_dropped,
        );
        if self.folds_dropped > 0 {
            dropped.push_str(&format!(", {} fold(s)", self.folds_dropped));
        }
        dropped
    }
}

/// How [`Store::gc_with`] takes the store lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// Wait for every holder to let it go.
    Block,
    /// Give up if it stays held for a few spells' worth, under a second or two.
    Try,
    /// Give up if it stays held this long.
    Within(Duration),
}

/// What a [`Store::gc_with`] pass may drop. [`GcPolicy::new`] is [`Store::gc`]'s: every
/// repository, no size phase, waiting for the lock.
#[derive(Clone, Debug)]
pub struct GcPolicy {
    /// Drop tags idle this long; `None` drops none for their age.
    pub retention: Option<Duration>,
    /// Keep unreferenced blobs, digest-pinned manifests and uploads this long past their
    /// last use.
    pub grace: Duration,
    /// Drop only this repository's tags; every other repository's root the mark. `None`:
    /// every repository's.
    pub repository: Option<String>,
    /// Never drop a tag whose name starts with one of these; it roots the mark.
    pub keep_prefixes: Vec<String>,
    /// Then drop tags by size, least recently used first, until the blobs left take at most
    /// this many bytes on disk...
    pub max_bytes: Option<u64>,
    /// ... and the pass frees at least this many.
    pub free_bytes: Option<u64>,
    /// The size phase drops no tag used more recently than this, nor than `grace`.
    pub min_age: Duration,
    pub dry_run: bool,
    pub wait: Wait,
    /// Run first by the thread that reads the store under the shared lock, the slow part of a
    /// pass: lowering its priority there leaves the exclusive spells after it at the caller's.
    /// The shared lock is then held longer, which delays only those who take it exclusive,
    /// such as the removal of an emptied repository.
    pub lower_planning: Option<fn()>,
}

impl GcPolicy {
    pub fn new(retention: Duration, grace: Duration, dry_run: bool) -> GcPolicy {
        GcPolicy {
            retention: Some(retention),
            grace,
            repository: None,
            keep_prefixes: Vec::new(),
            max_bytes: None,
            free_bytes: None,
            min_age: Duration::ZERO,
            dry_run,
            wait: Wait::Block,
            lower_planning: None,
        }
    }
}

/// What [`Store::gc_with`] did.
pub enum GcOutcome {
    Done(GcReport),
    /// A lock could not be had within the policy's wait before anything was done; see
    /// [`Store::gc_with`].
    Busy,
}

/// A tag a [`Store::gc_with`] pass has kept so far.
struct KeptTag {
    /// The manifest it names.
    hex: String,
    /// Kept for its age alone, so the size phase may drop it.
    cappable: bool,
    /// Its last use; `None` when it cannot be read, which the size phase takes as recent.
    used: Option<SystemTime>,
    dropped: bool,
    /// As it was read, for the drop to check it still is.
    seen: Option<SeenTag>,
}

/// A tag as [`Store::gc_plan`] read it: what the drop checks it still is — not used since,
/// pushed again, nor pointed at another manifest.
struct SeenTag {
    /// Relative to the store's root.
    path: PathBuf,
    bytes: Vec<u8>,
    mtime: Option<SystemTime>,
}

impl SeenTag {
    /// The tag at `at`, which is `path` below the store's root.
    fn read(at: &At<'_>, path: PathBuf) -> Result<SeenTag> {
        let bytes = at.read().with_context(|| format!("reading the tag {at}"))?;
        let mtime = at.stat().map(|m| m.modified()).ok();
        Ok(SeenTag { path, bytes, mtime })
    }

    /// Whether the tag at `at` is still as read.
    fn unchanged(&self, at: &At<'_>) -> bool {
        let mtime = at.stat().map(|m| m.modified()).ok();
        mtime.is_some() && mtime == self.mtime && at.read().is_ok_and(|b| b == self.bytes)
    }
}

/// The fold of a file in an artifact store. `tag` is the fold's tag as [`Store::gc_plan`] read it.
/// Nobody else can publish or remove a fold during the pass, because that takes [`GC_LOCK`], which
/// the pass holds.
struct GcFold {
    tag: SeenTag,
    /// Whether anything marked so far reaches the file. If true, the fold stays. This compares
    /// whole digests, because the hashes of the mark can collide.
    reached: bool,
    /// Whether the policy leaves the fold out of its scope, or protects it. The pass then does not
    /// drop the fold.
    kept: bool,
}

/// What the store holds for an object that a tag or another object names ([`Store::listed`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Listed {
    Absent,
    /// The object is stored and is a manifest. A walk that found the object missing has not seen
    /// what this manifest names.
    Manifest,
    /// The object is stored, but its bytes do not match its digest. What it named is unknown.
    Damaged,
    /// The object is stored, but is not a manifest or is too large for one. It names nothing.
    Nothing,
}

impl GcFold {
    /// The hex of the fold object that the tag names, or `None` if the tag does not hold a digest.
    fn names(&self) -> Option<String> {
        let hex = tag_hex(std::str::from_utf8(&self.tag.bytes).ok()?)?;
        is_blob_hex(hex).then(|| hex.to_string())
    }
}

/// What [`Store::gc_plan`] decided and found, for the exclusive spells of [`Store::gc_with`] to
/// act on and keep up to date.
#[derive(Default)]
struct GcPlan {
    /// The tags to drop, each as read, and whether by size rather than age.
    drops: Vec<(SeenTag, bool)>,
    /// On a dry run, the tags dropped, which are still there.
    gone_tags: HashSet<PathBuf>,
    /// The tags yet to be dropped, as read: no root while they are still so.
    dropping: HashMap<PathBuf, (Vec<u8>, Option<SystemTime>)>,
    /// Every sidecar seen, its manifest, and whether something roots it.
    sidecars: HashMap<PathBuf, (String, bool)>,
    /// The folds of an artifact store, by the hex of the file object. The blobs of a fold are kept
    /// in this pass, but a fold does not keep its file.
    folds: HashMap<Hex, GcFold>,
    /// The first manifest that a walk found missing or damaged, although a tag, a sidecar or
    /// another manifest names it. This pass then cannot tell which files that manifest names. Set
    /// only in a store with folds. An object missing from a fold does not count, because a fold
    /// names no file.
    broken: Option<String>,
    /// Whether the pass frees no blob: neither form of a file is whole, and an object of the file
    /// or of its fold cannot be read. So the blobs that the file needs are unknown.
    hold: bool,
    /// The roots walked and read.
    walked: HashSet<Hex>,
    /// Roots whose manifest was missing when walked, tried again by every spell. In a store with
    /// folds, also the roots whose manifest was damaged.
    unread: HashSet<String>,
    /// In a store with folds: the manifests that another manifest names and that were missing or
    /// damaged during a walk, including the parts of files and folds. Each spell looks for them
    /// again and walks those that are back.
    absent: HashSet<String>,
    /// Every blob that the walks reached, except the chunks that a fold stands in for.
    marked: Marks,
    /// Blob files unmarked at listing time, each with its zstd flag and name.
    candidates: Vec<(bool, Hex)>,
    /// Directory mtime and read time for each `tags` and `manifests` directory.
    /// Keeping a tag scheduled for removal invalidates the directory's entry.
    dirs: HashMap<PathBuf, (SystemTime, SystemTime)>,
}

impl GcPlan {
    /// Whether the `tags` or `manifests` dir `dir` is as it was when last read, so reading it
    /// again would find nothing new — and if not, stamp it as read now. Every tag and sidecar
    /// is written by a rename into its dir, which changes the dir's mtime: an mtime unchanged
    /// since a read that came over a second after it, beyond any timestamp's coarseness, is a
    /// dir nothing was written into since. Touching a tag leaves the dir's mtime unchanged.
    fn unchanged(&mut self, dir: &At<'_>) -> bool {
        let read_at = SystemTime::now();
        let Ok(mtime) = dir.stat().map(|m| m.modified()) else {
            return false;
        };
        if let Some(&(was, at)) = self.dirs.get(dir.rel())
            && was == mtime
            && was + Duration::from_secs(1) < at
        {
            return true;
        }
        self.dirs.insert(dir.rel().to_path_buf(), (mtime, read_at));
        false
    }
}

/// What a spell of [`Store::gc_with`] is for, as a test's hook is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Dropping the tags the plan decided on.
    Drops,
    /// Removing the folds whose file nothing reaches.
    Folds,
    /// Sweeping the blobs nothing marks.
    Sweep,
    /// Removing the sidecars, markers and uploads left without their content.
    Last,
}

/// How far [`Spells::run`] got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Done {
    All,
    /// A spell could not be had: what it had not reached is left.
    Short,
}

/// An item of the last spells of [`Store::gc_with`], each file by its path relative to the
/// store's root.
enum Last {
    Sidecar(PathBuf),
    Marker(PathBuf, String),
    Upload(PathBuf),
    Owner(PathBuf),
    /// Path components relative to `repos/`. Gc removes the directory if empty.
    Dir(Vec<std::ffi::OsString>),
}

/// The exclusive spells of one [`Store::gc_with`] pass.
struct Spells<'a> {
    store: &'a Store,
    policy: &'a GcPolicy,
    longest: &'a Cell<Duration>,
    between: &'a dyn Fn(Phase),
    /// How many it has had so far.
    taken: usize,
}

impl Spells<'_> {
    /// Do `work` on each of `items`, in exclusive spells: before each, a pause for the builds
    /// waiting on the lock (flock queues nobody fairly), the mark brought up to date and the
    /// leases read again; in each, at least [`GC_BATCH`] items, then as many as [`GC_SPELL`]
    /// allows. [`Done::Short`] once a spell cannot be had within the policy's wait.
    fn run<T>(
        &mut self,
        phase: Phase,
        plan: &mut GcPlan,
        items: Vec<T>,
        mut work: impl FnMut(&mut GcPlan, &HashSet<String>, T) -> Result<()>,
    ) -> Result<Done> {
        let mut items = items.into_iter();
        while items.len() > 0 {
            if self.taken > 0 {
                std::thread::sleep(GC_YIELD);
            }
            (self.between)(phase);
            let Some(_spell) = self.store.hold_exclusive(self.policy.wait, self.longest)? else {
                return Ok(Done::Short);
            };
            self.taken += 1;
            self.store.refresh_mark(self.policy, plan)?;
            let leased = self.store.leased_blobs(self.policy.dry_run)?;
            // Timed from here: what the refresh took does not shorten the batch.
            let started = Instant::now();
            let mut done = 0;
            for item in items.by_ref() {
                work(plan, &leased, item)?;
                done += 1;
                if done >= GC_BATCH && started.elapsed() >= GC_SPELL {
                    break;
                }
            }
        }
        Ok(Done::All)
    }

    /// The outcome of a pass cut short at a spell it could not have: [`GcOutcome::Busy`] if it
    /// never had one, so did nothing; else `report`, [`incomplete`](GcReport::incomplete).
    fn short(&self, mut report: GcReport) -> GcOutcome {
        if self.taken == 0 {
            return GcOutcome::Busy;
        }
        report.incomplete = true;
        GcOutcome::Done(finish_report(report, self.longest))
    }
}

/// One exclusive spell of [`Store::gc_with`]: the lock, and how long it has been held.
struct Spell<'a> {
    _lock: LockGuard,
    started: Instant,
    longest: &'a Cell<Duration>,
}

impl Drop for Spell<'_> {
    fn drop(&mut self) {
        self.longest
            .set(self.longest.get().max(self.started.elapsed()));
    }
}

/// How long [`Store::gc_with`] works in one exclusive spell, past bringing its mark up to
/// date, before it lets the builds waiting on the lock in.
#[cfg(not(test))]
const GC_SPELL: Duration = Duration::from_millis(500);
/// A spell of one item each, for the tests to come in between.
#[cfg(test)]
const GC_SPELL: Duration = Duration::ZERO;
/// The least it does in a spell.
#[cfg(not(test))]
const GC_BATCH: usize = 64;
#[cfg(test)]
const GC_BATCH: usize = 1;
/// How long it leaves the lock between two spells.
const GC_YIELD: Duration = Duration::from_millis(20);
/// How long [`Wait::Try`] keeps trying for a lock: a few spells' worth.
#[cfg(not(test))]
const TRY_PATIENCE: Duration = Duration::from_millis(1500);
#[cfg(test)]
const TRY_PATIENCE: Duration = Duration::from_millis(50);
/// Held by the [`Store::gc_with`] pass that runs, so a second one waits or gives up rather than
/// read the whole store alongside it.
pub(crate) const GC_LOCK: &str = ".gc.lock";
/// The store lock: see [`Store::lock_shared`].
pub(crate) const STORE_LOCK: &str = ".lock";
/// Serializes [`Store::put_manifest`]'s sidecar/tag writes with
/// [`Store::delete_manifest`]'s tag reads and unlinks. Index children are mounted before
/// the push acquires this exclusive lock.
const MANIFEST_WRITES_LOCK: &str = ".manifest-writes.lock";

/// `report` with its last figures: what the sweep removed, not what the size phase expected
/// to, and the longest exclusive spell.
fn finish_report(mut report: GcReport, longest: &Cell<Duration>) -> GcReport {
    report.bytes_after = report
        .bytes_before
        .map(|b| b.saturating_sub(report.bytes_freed));
    report.longest_hold = longest.get();
    report
}

/// Where a store keeps its [`Lease`]s, one file each.
const LEASES_DIR: &str = "leases";
/// The most a lease may hold, about a million blobs: what a gc reads of one at most.
const MAX_LEASE_BYTES: u64 = 64 << 20;

/// A reader's claim on blobs it reads by path (see [`Store::lease`]): a file under the store's
/// `leases/` naming one blob per line, locked for as long as this lives. The lock is what a
/// [`Store::gc`] reads, so a reader killed without a destructor releases its lease with its
/// last descriptor, and the next pass removes the file. Dropping it unlinks the file.
pub struct Lease {
    file: vk_fs::LockFile,
    /// The file, in the `leases/` it was made in.
    name: vk_fs::Held,
    /// The store it leases from.
    root: Arc<vk_fs::Dir>,
}

impl Lease {
    /// Add `blobs` (hex digests) to the lease, under the shared store lock they were resolved
    /// under (see [`Store::lease`]). A name that is not a blob digest is skipped.
    pub fn add<'a>(
        &mut self,
        held: &LockGuard,
        blobs: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        use std::io::Write;
        held.check(&self.root)?;
        // Opened by a newline, so a digest an earlier add wrote only part of stays a fragment
        // of its own line, which names no blob, rather than running into this add's first.
        let mut lines = String::from("\n");
        for hex in blobs.into_iter().filter(|h| is_blob_hex(h)) {
            lines.push_str(hex);
            lines.push('\n');
        }
        self.file
            .write_all(lines.as_bytes())
            .with_context(|| format!("writing {}", self.name))?;
        // A gc reads the leases of the directory there is now: one it does not find holds
        // nothing, and the caller has to know.
        let there = self
            .root
            .dir(Path::new(LEASES_DIR))
            .and_then(|dir| Ok(dir.same(self.name.dir())? && self.name.binds(&*self.file)?))
            .with_context(|| format!("looking at {}", self.name))?;
        if !there {
            bail!("{} is no longer where a gc reads leases", self.name);
        }
        Ok(())
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Unlink while locked so gc cannot see the lease as dead first. If unlink fails,
        // dropping the lock lets a later gc retry. A file put at the name since is not this
        // lease.
        if self.name.binds(&*self.file).unwrap_or(false) {
            let _ = self.name.unlink();
        }
    }
}

/// A [`Store::stats`] snapshot: on-disk totals plus a per-repo breakdown.
#[derive(Default)]
pub struct StoreStats {
    pub identity_blobs: usize,
    pub identity_bytes: u64,
    pub zstd_blobs: usize,
    pub zstd_bytes: u64,
    pub uploads: usize,
    pub upload_bytes: u64,
    pub total_tags: usize,
    pub total_manifests: usize,
    /// membership markers across every repo, summed — the inode cost of repo-scoping
    pub total_members: usize,
    /// each tagged manifest plus its config/layer references, summed with no dedup — the
    /// logical (uncompressed) content the store stands in for
    pub logical_naive: u64,
    /// the distinct referenced blobs' actual on-disk bytes (compressed, deduped);
    /// `logical_naive` over this is the combined dedup+zstd packing factor
    pub referenced_ondisk: u64,
    /// Completed-stage tags, including any whose manifest could not be sized.
    pub completed_stages: usize,
    pub sized_stages: usize,
    /// Uncompressed chunk lengths, summed per completed-stage tag without deduplication.
    /// Complete only when `sized_stages == completed_stages`; excludes sparse holes.
    pub stage_data_bytes: u64,
    pub repos: Vec<RepoStat>,
}

/// Instruction snapshots and completed-stage aliases share this repository.
pub const BUILD_CACHE_REPO: &str = "build-cache";

/// Generation encoded in [`BuildCacheTag`] and used to salt root cache keys.
/// Bump it when the key format changes or when changes to chunking, restore, or cache
/// uploads make old snapshots unsafe to reuse. New builds then miss the old keys, and
/// [`Store::gc`] caps their idle retention at [`STALE_BUILD_CACHE_RETENTION`].
pub const BUILD_CACHE_GENERATION: u32 = 7;

/// Idle retention cap for legacy build-cache tags and those below [`BUILD_CACHE_GENERATION`].
/// During a fleet update, older clients can refresh a tag's mtime by looking up its manifest
/// by tag.
pub const STALE_BUILD_CACHE_RETENTION: Duration = Duration::from_secs(3 * 24 * 3600);

/// The kind of cached artifact named by a [`BuildCacheTag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildCacheKind {
    /// An instruction snapshot: `snap`.
    Snap,
    /// A base image's filesystem: `base`.
    Base,
    /// A completed stage's alias for its last snapshot: `stage`.
    Stage,
}

impl BuildCacheKind {
    /// The tag's first word.
    pub const fn label(self) -> &'static str {
        match self {
            BuildCacheKind::Snap => "snap",
            BuildCacheKind::Base => "base",
            BuildCacheKind::Stage => "stage",
        }
    }
}

/// A tag in [`BUILD_CACHE_REPO`], either `<kind>-g<generation>-<hash>` or the legacy
/// `<kind>-<hash>` form.
#[derive(Debug, PartialEq, Eq)]
pub struct BuildCacheTag<'a> {
    /// Cache kind from the tag's first component.
    pub kind: BuildCacheKind,
    /// The generation encoded in the tag, or `None` for the legacy form.
    pub generation: Option<u32>,
    /// The key's hash: 64 lowercase hex digits.
    pub hex: &'a str,
}

impl<'a> BuildCacheTag<'a> {
    /// Parse a `snap`, `base`, or `stage` tag with a 64-digit lowercase hex hash.
    /// An explicit generation must be a positive decimal `u32` without leading zeros.
    pub fn parse(tag: &'a str) -> Option<Self> {
        let (kind, rest) = tag.split_once('-')?;
        let kind = match kind {
            "snap" => BuildCacheKind::Snap,
            "base" => BuildCacheKind::Base,
            "stage" => BuildCacheKind::Stage,
            _ => return None,
        };
        let (generation, hex) = match rest.split_once('-') {
            Some((g, hex)) => {
                let digits = g.strip_prefix('g')?;
                if digits.is_empty()
                    || digits.starts_with('0')
                    || !digits.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                (Some(digits.parse().ok()?), hex)
            }
            None => (None, rest),
        };
        is_blob_hex(hex).then_some(Self {
            kind,
            generation,
            hex,
        })
    }

    /// Whether the generation is absent or below [`BUILD_CACHE_GENERATION`].
    pub fn is_stale(&self) -> bool {
        self.generation.is_none_or(|g| g < BUILD_CACHE_GENERATION)
    }
}

/// Ordinary OCI tag for a completed stage's final snapshot. The alias preserves the hash
/// and optional generation so remote stores can resolve it and apply build-cache retention.
pub fn build_stage_tag(snapshot_tag: &str) -> Option<String> {
    let snap = BuildCacheTag::parse(snapshot_tag).filter(|t| t.kind == BuildCacheKind::Snap)?;
    Some(match snap.generation {
        Some(g) => format!("stage-g{g}-{}", snap.hex),
        None => format!("stage-{}", snap.hex),
    })
}

/// Data represented by a stage image, excluding sparse holes. Descriptor sizes may
/// describe compressed blobs, so use the placement lengths the image is restored with.
fn stage_data_size(manifest: &[u8]) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_slice(manifest).ok()?;
    if v.get("artifactType")?.as_str()? != "application/vnd.wallix.microvm.bundle" {
        return None;
    }
    v.get("layers")?
        .as_array()?
        .iter()
        .try_fold(0u64, |sum, layer| {
            match layer.get("mediaType")?.as_str()? {
                "application/vnd.wallix.microvm.ext4.chunk"
                | "application/vnd.wallix.microvm.ext4.chunk.zstd" => {}
                _ => return None,
            }
            let size = layer
                .get("annotations")?
                .get("vnd.wallix.microvm.chunk.length")?
                .as_str()?
                .parse::<u64>()
                .ok()?;
            sum.checked_add(size)
        })
}

/// One repository's line in a [`StoreStats`].
#[derive(Default)]
pub struct RepoStat {
    pub name: String,
    pub tags: usize,
    pub manifests: usize,
    pub latest_tag: Option<String>,
    /// size of the blobs this repo's tagged manifests reference, deduped within the repo; 0 for
    /// `folds` in an artifact store: the files are counted in the repositories that name them
    pub logical_bytes: u64,
    /// membership markers this repo holds — one inode per blob it may serve, which is the
    /// only on-disk cost repo-scoping adds
    pub members: usize,
}

/// A manifest's referenced descriptors, in order: its config (if any) then each layer,
/// as `(label, descriptor)`. Structural, so it needs no OCI types and tolerates media
/// types it does not know — the one walk [`manifest_references`] and `/browse`'s detail
/// page both read the referenced blobs out of.
pub(crate) fn manifest_descriptors(
    manifest: &serde_json::Value,
) -> Vec<(&'static str, &serde_json::Value)> {
    let mut out = Vec::new();
    if let Some(c) = manifest.pointer("/config") {
        out.push(("config", c));
    }
    if let Some(layers) = manifest.pointer("/layers").and_then(|l| l.as_array()) {
        out.extend(layers.iter().map(|l| ("layer", l)));
    }
    out
}

/// A manifest's own declared `mediaType`, when it declares one. OCI requires the field and
/// Docker's schema 2 has always sent it, so it is the honest answer for a manifest read
/// through a repository that holds no Content-Type sidecar for it. The caller holds it to
/// [`MANIFEST_MEDIA_TYPES`], which is what makes an arbitrary string here harmless.
fn declared_media_type(manifest: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(manifest).ok()?;
    Some(v.pointer("/mediaType")?.as_str()?.to_string())
}

/// A lowercase 64-char sha256 hex — what names a blob on disk, and therefore what may be
/// a membership marker, or the hash half of a content-keyed tag.
fn is_blob_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Store names that pass [`is_blob_hex`] as 32-byte digests. Keep other names verbatim.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Hex {
    Digest([u8; 32]),
    Other(Box<str>),
}

impl Hex {
    fn of(s: &str) -> Hex {
        if !is_blob_hex(s) {
            return Hex::Other(s.into());
        }
        let nibble = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            _ => b - b'a' + 10,
        };
        let mut d = [0u8; 32];
        for (o, [hi, lo]) in d.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
            *o = nibble(*hi) << 4 | nibble(*lo);
        }
        Hex::Digest(d)
    }
}

impl std::fmt::Display for Hex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Hex::Digest(d) => d.iter().try_for_each(|b| write!(f, "{b:02x}")),
            Hex::Other(s) => f.write_str(s),
        }
    }
}

/// The gc mark stores an 8-byte hash per digest and keeps other names whole.
/// A fresh `key` per pass keeps pushers from choosing colliding digests.
/// A collision can spare an unmarked blob for this pass but cannot cause gc
/// to drop a marked blob.
#[derive(Default)]
struct Marks<S = std::hash::RandomState> {
    digests: HashSet<u64, BuildHasherDefault<Keyed>>,
    other: HashSet<Box<str>>,
    key: S,
}

/// Pass through the keyed hashes already stored in [`Marks::digests`].
#[derive(Default)]
struct Keyed(u64);

impl std::hash::Hasher for Keyed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        // `Marks` uses only `write_u64`. Fold in any other input to avoid ignoring it.
        for b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*b);
        }
    }

    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

impl<S: std::hash::BuildHasher> Marks<S> {
    fn insert(&mut self, hex: &str) {
        match Hex::of(hex) {
            Hex::Digest(d) => {
                self.digests.insert(self.key.hash_one(d));
            }
            Hex::Other(s) => {
                self.other.insert(s);
            }
        }
    }

    fn contains(&self, hex: &Hex) -> bool {
        match hex {
            Hex::Digest(d) => self.digests.contains(&self.key.hash_one(d)),
            Hex::Other(s) => self.other.contains(s),
        }
    }
}

/// Every descriptor a manifest names, labeled for an error: its config and layers, an image
/// index's child manifests, and its `subject`. A JSON `null` in place of one names nothing.
fn referenced_descriptors(v: &serde_json::Value) -> Vec<(&'static str, &serde_json::Value)> {
    let mut out = manifest_descriptors(v);
    if let Some(children) = v.pointer("/manifests").and_then(|m| m.as_array()) {
        out.extend(children.iter().map(|m| ("manifest", m)));
    }
    // `subject` is a reference like any other: a referrers manifest that named one and did
    // not mount it would push fine and then 404 on the subject it points at.
    if let Some(subject) = v.pointer("/subject") {
        out.push(("subject", subject));
    }
    out.retain(|(_, d)| !d.is_null());
    out
}

/// Why `manifest` cannot be stored as a pushed manifest: the first descriptor whose digest is
/// not `sha256:<64 lowercase hex>` ([`digest_hex`]), described for the refusal. `None` for a
/// manifest whose every descriptor is canonical, and for bytes that are not JSON, which the
/// caller refuses on their own.
///
/// Refused rather than skipped: a skipped digest is one the membership check never saw, and a
/// client that reads it less strictly than this store does (stripping a repeated `sha256:`,
/// say) would then fetch content from its own cache that the pusher had no claim to.
fn non_canonical_descriptor(manifest: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(manifest).ok()?;
    referenced_descriptors(&v)
        .into_iter()
        .find_map(
            |(label, d)| match d.pointer("/digest").and_then(|d| d.as_str()) {
                Some(digest) if digest_hex(digest).is_some() => None,
                Some(digest) => Some(format!(
                    "the {label} digest {digest:?} is not sha256:<64 lowercase hex>"
                )),
                None => Some(format!("a {label} descriptor has no digest")),
            },
        )
}

/// Every digest a manifest references, tolerantly: its config and layers, *and* an image
/// index's child manifests and its subject. Unlike [`manifest_references`], which fails on
/// bytes that are not JSON so that the gc mark can refuse such a root, this is for recording
/// membership, where an unfamiliar manifest should contribute what it can rather than fail a
/// push.
///
/// Failing open (an empty result for bytes that are not JSON) is deliberate and grants
/// nothing: contributing no digests records no membership, so the only thing readable
/// through the repository afterwards is the manifest's own bytes, which the caller
/// supplied. A digest that is not `sha256:<64 lowercase hex>` never gets here: every
/// manifest write refuses it first ([`non_canonical_descriptor`]), because skipping it would
/// leave it unchecked for clients that read it less strictly than this store does.
fn manifest_child_hexes(manifest: &[u8]) -> Vec<String> {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(manifest) else {
        return Vec::new();
    };
    referenced_descriptors(&v)
        .into_iter()
        .filter_map(|(_, d)| digest_hex(d.pointer("/digest")?.as_str()?))
        .map(str::to_string)
        .collect()
}

/// Whether `body` parses as a JSON object, the least every manifest media type is.
fn is_json_object(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|v| v.is_object())
}

/// What a manifest keeps alive, read structurally so the gc mark needs no OCI types and
/// tolerates media types it doesn't know: its config and every layer (`blobs`, each with
/// its descriptor's `size`, 0 if missing), and an index's child manifests (`manifests`),
/// which the mark walks in turn.
struct ManifestReferences {
    blobs: Vec<(String, u64)>,
    manifests: Vec<String>,
}

fn manifest_references(manifest: &[u8]) -> Result<ManifestReferences> {
    let v: serde_json::Value = serde_json::from_slice(manifest).context("not JSON")?;
    // Only `sha256:<lowercase hex>`, as [`manifest_child_hexes`] reads them: anything else
    // names nothing this store holds, and as a path component it could name anything at all.
    fn hex(d: &serde_json::Value) -> Option<String> {
        digest_hex(d.pointer("/digest")?.as_str()?).map(str::to_string)
    }
    let size = |d: &serde_json::Value| d.pointer("/size").and_then(|s| s.as_u64()).unwrap_or(0);
    let children = v.pointer("/manifests").and_then(|m| m.as_array());
    Ok(ManifestReferences {
        blobs: manifest_descriptors(&v)
            .into_iter()
            .filter_map(|(_, d)| Some((hex(d)?, size(d))))
            .collect(),
        manifests: children.into_iter().flatten().filter_map(hex).collect(),
    })
}

/// How many leases of the store at `root` a live reader holds ([`Store::lease`]): each a
/// reader that may open a blob by its path at any time, which a change of the layout
/// would move.
pub(crate) fn live_leases(root: &vk_fs::Dir) -> Result<usize> {
    use std::os::unix::io::AsRawFd;
    // Only a missing directory is none; a lease released while listed is skipped alone.
    let Some((dir, names)) = lease_files(root)? else {
        return Ok(0);
    };
    crate::migrate::step(root, "listed leases")?;
    let mut live = 0;
    for name in names {
        let path = dir.at(&name);
        let file = match path.open() {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("opening {path}")),
        };
        // SAFETY: the fd is owned by `file`, open for the call; LOCK_NB never waits.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            drop(vk_fs::LockFile::new(file));
            continue;
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::WouldBlock {
            return Err(e).with_context(|| format!("locking {path}"));
        }
        live += 1;
    }
    Ok(live)
}

/// The `leases/` directory of the store at `root`, held, and the name of every file in it;
/// `None` when there is none. Anything else there fails it: a lease this cannot read is a
/// live reader it would miss.
fn lease_files(root: &vk_fs::Dir) -> Result<Option<(vk_fs::Dir, Vec<std::ffi::OsString>)>> {
    let at = root.at(LEASES_DIR);
    let dir = match root.dir(at.rel()) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {at}")),
    };
    let mut names = Vec::new();
    for e in dir.entries().with_context(|| format!("reading {at}"))? {
        let e = e.with_context(|| format!("reading an entry of {at}"))?;
        if e.kind() != vk_fs::Kind::File {
            bail!("{} is not a plain file", dir.at(e.name()));
        }
        names.push(e.into_name());
    }
    Ok(Some((dir, names)))
}

/// Every file of both blob pools of the store at `root`, in either layout.
#[cfg(test)]
pub(crate) fn pooled_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for sub in ["blobs/sha256", "blobs/zstd"] {
        for e in std::fs::read_dir(root.join(sub))
            .into_iter()
            .flatten()
            .flatten()
        {
            let p = e.path();
            if p.is_dir() {
                for f in std::fs::read_dir(&p).into_iter().flatten().flatten() {
                    if f.file_type().is_ok_and(|t| t.is_file()) {
                        out.push(f.path());
                    }
                }
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    out
}

/// A held store lock (see [`Store::lock_shared`]). Dropping the guard releases the lock
/// even if a child inherited the descriptor (see [`vk_fs::LockFile`]).
pub struct LockGuard {
    _file: vk_fs::LockFile,
    /// The store it locks, for a [`Lease`] to check it is added to under its own store's lock.
    root: Arc<vk_fs::Dir>,
}

impl LockGuard {
    /// That this is a lock of `root`: the same directory, whatever handle opened it. A lease
    /// is taken and added to only under its own store's lock, which is what a gc reads its
    /// leases under.
    fn check(&self, root: &vk_fs::Dir) -> Result<()> {
        let same = self
            .root
            .same(root)
            .with_context(|| format!("looking at {}", root.shown().display()))?;
        if !same {
            bail!(
                "a lease of {} under the lock of another directory, {}",
                root.shown().display(),
                self.root.shown().display()
            );
        }
        Ok(())
    }
}

/// Whether `m` was last modified past `window` before `now`. A time in the future reads as
/// fresh: never delete on uncertain evidence.
fn idle_since(now: SystemTime, m: &vk_fs::Stat, window: Duration) -> bool {
    now.duration_since(m.modified())
        .is_ok_and(|age| age > window)
}

/// The space the file at `at` takes on disk, in bytes: its allocated blocks, the figure the
/// gc frees and its size phase weighs. 0 when it cannot be read.
fn disk_bytes(at: &At<'_>) -> u64 {
    at.stat().map_or(0, |m| m.blocks.saturating_mul(512))
}

/// Bump a file's mtime to now — the usage record [`Store::gc`] reads (blob: last
/// written or dedup-referenced; tag: last used). Best-effort: a failed touch only
/// ages the entry early.
fn touch(path: &impl Touch) {
    let _ = path.touch_now();
}

/// A name [`touch`] bumps the file of.
trait Touch {
    fn touch_now(&self) -> std::io::Result<()>;
}

impl Touch for At<'_> {
    fn touch_now(&self) -> std::io::Result<()> {
        self.touch()
    }
}

impl Touch for vk_fs::Held {
    fn touch_now(&self) -> std::io::Result<()> {
        self.touch()
    }
}

/// Connections waiting to be accepted, capped by `net.core.somaxconn`.
/// Runner fleets start parallel chunk pulls across jobs at each pipeline stage.
/// The kernel drops excess SYNs, costing clients a one-second retransmit before
/// reaching the registry. The default backlog (128) overflowed 110 times in one
/// afternoon of CI.
const LISTEN_BACKLOG: u32 = 4096;

/// Bind the registry address with [`LISTEN_BACKLOG`].
fn listen(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    // Match `TcpListener::bind`: allow restarts while old connections are in TIME_WAIT.
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(LISTEN_BACKLOG)
}

/// Run a plain local registry until the process is stopped (no relay upstreams).
/// `addr` is the listen address; `root` is the store directory.
pub async fn serve(addr: SocketAddr, root: PathBuf) -> Result<()> {
    serve_config(ServerConfig::local(addr, root)).await
}

/// Run the registry from a full [`ServerConfig`] (relay upstreams, listen address,
/// store root). Ends with an error naming the path once that of a store served names another
/// directory, or none: whoever started it starts it again on the one there. The requests open
/// then have [`handover::GRACE`]; what blocks past it ends with the process.
pub async fn serve_config(mut cfg: ServerConfig) -> Result<()> {
    // Before this process opens anything of its own. What a registry handing over to this
    // release serves is served on, whatever its path names by now.
    let mut handed = vk_peer::handoff_dirs::Inherited::from_env();
    // Not by path instead: another store may be there, and the update's trial is in the one
    // handed over. The registry handing over, or its supervisor, starts the previous binary.
    if !handed.problems.is_empty() {
        bail!(
            "the stores handed over cannot be served: {}",
            handed.problems.join("; ")
        );
    }
    // Opened once: the stores whose state is read here are the ones served. One not there yet
    // is made when the state is built.
    let mut open = |name: &str, path: &Path, given: Option<Arc<vk_fs::Dir>>| {
        if given.is_some() {
            return Ok(given);
        }
        let taken = (handed.take(name, path))
            .with_context(|| format!("taking {} as handed over", path.display()))?;
        match taken.map_or_else(|| vk_fs::Dir::open(path), Ok) {
            Ok(dir) => Ok(Some(Arc::new(dir))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("opening {}", path.display())),
        }
    };
    let root = open(handover::IMAGE_DIR, &cfg.root, cfg.root_dir.take());
    let artifacts = match &cfg.artifacts {
        Some(a) => open(handover::ARTIFACTS_DIR, &a.root, cfg.artifacts_dir.take()),
        None => Ok(None),
    };
    drop(handed);
    // A registry its hub is updating: the release on trial, or the binary it replaces taking
    // its turn, before anything is bound.
    if let hub::Start::Exec(binary, deadline) = hub::on_start(
        hub::StoreRoot {
            path: &cfg.root,
            open: root.as_ref().ok().and_then(Option::as_ref),
        },
        cfg.artifacts.as_ref().map(|a| hub::StoreRoot {
            path: &a.root,
            open: artifacts.as_ref().ok().and_then(Option::as_ref),
        }),
        vk_peer::now_secs(),
    ) {
        // What a hand-over passed this process goes on to that binary: the sockets, named
        // again, and the descriptors the `VK_REGISTRY_*` variables name, still open. So do the
        // stores as opened here, handed over or not, to a binary that takes them.
        let mut dirs = vk_peer::handoff_dirs::Passing::default();
        if handover::takes(binary.file())?.dirs {
            for (name, dir) in [
                (handover::IMAGE_DIR, root),
                (handover::ARTIFACTS_DIR, artifacts),
            ] {
                if let Ok(Some(dir)) = dir {
                    dirs.add(name, dir)?;
                }
            }
        }
        let env: Vec<_> = std::env::var_os(vk_peer::handoff::ENV)
            .map(|v| (vk_peer::handoff::ENV.into(), v))
            .into_iter()
            .collect();
        return Err(handover::exec_with_dirs(&binary, deadline, env, &dirs));
    }
    cfg.root_dir = root?;
    cfg.artifacts_dir = artifacts?;
    // Not in a hand-over, when the registry handing over may still use the state where it is.
    if let Some(root) = &cfg.root_dir
        && std::env::var_os(vk_peer::handoff::ENV).is_none()
    {
        // For what a `join` under way leaves to be moved.
        let settling = root.clone();
        tokio::task::spawn_blocking(move || drop(hub::settled(&settling))).await?;
        cachehome::adopt_server_state(root, cfg.accounts_db.as_deref());
    }
    hub::check_dir(cfg.root_dir.as_ref(), &cfg.root)?;
    cachehome::note_moved_accounts(
        &cfg.root,
        cfg.root_dir.as_deref(),
        cfg.accounts_db.as_deref(),
    );
    // What a registry handing over to this release passed it: its sockets, its lock table.
    let mut taken = handover::Taken::from_env();
    for problem in &taken.problems {
        eprintln!("vk-registry: {problem}");
    }
    if let Some(why) = &taken.unread {
        // Beside the registry it updates, which then takes everything back and serves on;
        // executed in its place, the release serves with an empty lock table rather than not
        // at all.
        if taken.overlapping() {
            bail!("{why}; the registry this release was to update serves on");
        }
        eprintln!("vk-registry: {why}; the lock table and logins start empty");
    }
    let addr = cfg.addr;
    let facts = cfg.hub_facts();
    let listener = match taken.sockets.take_tcp(handover::SOCKET, addr) {
        Some(Ok(l)) => TcpListener::from_std(l).context("serving the socket handed over")?,
        other => {
            if let Some(Err(e)) = other {
                eprintln!("vk-registry: the socket handed over is not used: {e:#}");
            }
            listen(addr).with_context(|| format!("binding {addr}"))?
        }
    };
    // The distribution listener's sockets, taken or bound like the registry's: a bind
    // failure is fatal, so a release that cannot serve them leaves its predecessor serving.
    let dist = cfg.artifacts.as_ref().and_then(|a| a.dist.clone());
    let mut dist_listeners = Vec::new();
    if let Some(d) = &dist {
        let tls = match &d.tls {
            Some((cert, key)) => Some(config::tls_acceptor(cert, key)?),
            None => None,
        };
        for (name, addr, tls) in [
            (handover::DIST_SOCKET, d.addr, tls),
            (handover::DIST_HTTP_SOCKET, d.http_addr, None),
        ] {
            let Some(addr) = addr else { continue };
            let listener = match taken.sockets.take_tcp(name, addr) {
                Some(Ok(l)) => {
                    TcpListener::from_std(l).context("serving the socket handed over")?
                }
                other => {
                    if let Some(Err(e)) = other {
                        eprintln!("vk-registry: the {name} socket handed over is not used: {e:#}");
                    }
                    listen(addr).with_context(|| format!("binding [dist] {addr}"))?
                }
            };
            dist_listeners.push((name, listener, tls));
        }
    }
    let tls = cfg.build_tls()?;
    // Resolved before `into_state` consumes the config; bound after it, because the
    // listener is only worth having once the db behind it is open.
    let admin_socket = cfg.resolved_admin_socket();
    let beside_db = !matches!(cfg.admin_socket, config::AdminSocket::At(_));
    let import_from = cfg.import.clone();
    let limits = ConnLimits {
        connections: cfg.max_connections,
        per_peer: cfg.max_connections_per_client,
        ..CONN_LIMITS
    };
    let dist_connections = dist.as_ref().map_or(0, |d| d.max_connections);
    raise_nofile_limit(limits.connections + dist_connections * dist_listeners.len());
    let mut state = cfg.into_waiting_state()?;
    state.tls = tls;
    if let Some(carried) = taken.carried.take() {
        carried.restore(&mut state);
    }
    {
        use std::os::fd::AsFd;
        state
            .handover
            .passing
            .add(handover::SOCKET, listener.as_fd())?;
        for (name, listener, _) in &dist_listeners {
            state.handover.passing.add(name, listener.as_fd())?;
        }
    }
    let dirs = &mut state.handover.dirs;
    dirs.add(handover::IMAGE_DIR, state.store.root.clone())?;
    if let Some(a) = state.store.artifacts() {
        dirs.add(handover::ARTIFACTS_DIR, a.store().root.clone())?;
    }
    // Nothing is accepted, on the admin and import sockets either, until the registry serves:
    // a release started beside the one it updates, once told to.
    state.handover.gate.close();
    let state = Arc::new(state);
    // Accounts mode only, and the db the socket administers is the one this server holds —
    // `Authenticator` is what says whether there is one at all.
    if let (Some(path), Authenticator::Accounts { db, .. }) = (admin_socket, &state.auth) {
        // A warning, not a failure: the registry's job is serving the store, and this
        // channel is a convenience for the operator CLI, which still works with the server
        // stopped. Refusing to start over a socket path — a read-only directory, a file
        // somebody left at the name, another process listening there — would let the
        // convenience take the service down, which is the one thing it must not do.
        let at = match beside_db {
            true => Ok(db.beside(config::ADMIN_SOCKET)),
            false => state.store.configured(&path, false),
        };
        let (at, unreachable) = match at {
            Ok(at) => (at, None),
            Err(e) => (None, Some(e)),
        };
        let handed = match &at {
            Some(at) => taken.sockets.take_unix_at(handover::ADMIN_SOCKET, at),
            None => taken.sockets.take_unix(handover::ADMIN_SOCKET, &path),
        };
        let bound = match handed {
            Some(Ok(listener)) => Ok(listener),
            other => {
                if let Some(Err(e)) = other {
                    eprintln!("vk-registry: the admin socket handed over is not used: {e:#}");
                }
                // Binding afresh replaces the socket file the registry beside this release
                // still serves, and keeps should this release not take over.
                if taken.overlapping() {
                    Err(anyhow::anyhow!(
                        "none was handed over, and the registry this release updates holds its path"
                    ))
                } else {
                    match (&at, unreachable) {
                        (Some(at), _) => admin::bind_at(at, admin::SOCKET),
                        (None, Some(e)) => Err(anyhow::Error::from(e)
                            .context(format!("opening the directory of {}", path.display()))),
                        (None, None) => admin::bind(&path),
                    }
                }
            }
        };
        match bound {
            Ok(listener) => {
                use std::os::fd::AsFd;
                eprintln!(
                    "vk-registry: accounts admin socket on {} — `vk-registry accounts` \
                     needs no downtime",
                    path.display()
                );
                let (passing, fd) = (&state.handover.passing, listener.as_fd());
                let added = match &at {
                    Some(at) => passing.add_unix_at(handover::ADMIN_SOCKET, fd, at),
                    None => passing.add_unix(handover::ADMIN_SOCKET, fd, &path),
                };
                if let Err(e) = added {
                    eprintln!("vk-registry: the admin socket is not handed to releases: {e:#}");
                }
                tokio::spawn(admin::serve_admin(
                    listener,
                    db.clone(),
                    state.handover.gate.clone(),
                    displaced_check(&state),
                    {
                        let state = Arc::downgrade(&state);
                        move || {
                            (state.upgrade())
                                .is_some_and(|s| s.change_lost(handover::Changed::Accounts))
                        }
                    },
                ));
            }
            Err(e) => eprintln!(
                "vk-registry: warning: no accounts admin socket: {e:#}; `vk-registry \
                 accounts` will need this server stopped"
            ),
        }
    }
    let (importer, unused_import) = serve_imports(&state, &mut taken, &import_from);
    let folder = serve_folds(&state, &mut taken);
    // A release started beside the registry it updates serves once that one has handed over;
    // until then it holds the sockets and what it was handed, and takes no connection.
    if let Err(e) = tokio::task::spawn_blocking(move || taken.prepared()).await? {
        bail!("{e:#}; the registry this release was to update serves on");
    }
    // From here on: the stores were not this process's to change until then.
    state.handover.serve();
    state.store.background_evictions_ask({
        let displaced = displaced_check(&state);
        move || displaced().is_none()
    });
    // After any wait for a hand-over: the registry handing over keeps its own until then.
    if let Some(keys) = state.store.artifacts().and_then(|a| a.dist()?.keys()) {
        keys.spawn_reloader()?;
    }
    tokio::task::spawn_blocking({
        let state = state.clone();
        move || hub::start(state, facts)
    })
    .await??;
    // Restore any permitted read-only setting from the hub before accepting imports and
    // folds.
    if let Some(i) = &importer {
        i.serving();
    }
    if let Some(f) = &folder {
        f.serving();
        f.fold_as_they_age(displaced_check(&state))?;
    }
    // Handed over, not configured: the socket goes once this release serves, so an update
    // that does not take over leaves the old registry's.
    if let Some(socket) = unused_import {
        let _ = socket.unlink();
    }
    // One loop per socket; the first to end ends the process, as the registry's alone did.
    let mut loops = tokio::task::JoinSet::new();
    for (_, listener, tls) in dist_listeners {
        announce_dist(&listener, &state, tls.is_some());
        loops.spawn(serve_dist_on(listener, state.clone(), tls));
    }
    let main = serve_limited(listener, state.clone(), limits);
    tokio::select! {
        r = main => r,
        Some(r) = loops.join_next() => r.context("the distribution listener stopped")?,
        why = state.handover.left() => bail!(
            "{why}; ending, to be started again on what the path names now"
        ),
    }
}

/// [`ServerState::displaced`] of `state`, for what serves without holding it.
fn displaced_check(
    state: &Arc<ServerState>,
) -> impl Fn() -> Option<String> + Clone + Send + Sync + 'static {
    let state = Arc::downgrade(state);
    move || state.upgrade()?.displaced()
}

/// Serve the import socket when `[artifacts] import_from` is set: taken over from the
/// registry this release updates, else bound afresh unless that one holds it. A failure is a
/// warning. With it unset, the name of a socket handed over, to remove once serving.
fn serve_imports(
    state: &Arc<ServerState>,
    taken: &mut handover::Taken,
    from: &config::ImportFrom,
) -> (Option<Arc<import_socket::Importer>>, Option<vk_fs::Held>) {
    let Some(a) = state.store.artifacts() else {
        return (None, None);
    };
    let at = a.store().root.hold(import_socket::SOCKET_NAME.as_ref());
    // For messages.
    let path = import_socket::socket_path(a.root());
    if from.dirs.is_empty() {
        return match taken.sockets.take_unix_at(handover::IMPORT_SOCKET, &at) {
            Some(Ok(listener)) => {
                drop(listener);
                (None, Some(at))
            }
            _ => (None, None),
        };
    }
    let accounts = match &state.auth {
        Authenticator::Accounts { db, .. } => db.beside(config::ADMIN_SOCKET),
        _ => None,
    };
    let accounts = accounts.as_ref().map(|at| &**at.dir());
    let importer = match import_socket::Importer::open(state.store.clone(), accounts, from) {
        Ok(i) => Arc::new(i),
        Err(e) => {
            eprintln!("vk-registry: warning: no import socket: {e:#}");
            return (None, None);
        }
    };
    let bound = match taken.sockets.take_unix_at(handover::IMPORT_SOCKET, &at) {
        Some(Ok(listener)) => Ok(listener),
        other => {
            if let Some(Err(e)) = other {
                eprintln!("vk-registry: the import socket handed over is not used: {e:#}");
            }
            if taken.overlapping() {
                Err(anyhow::anyhow!(
                    "none was handed over, and the registry this release updates holds its path"
                ))
            } else {
                admin::bind_at(&at, "import socket")
            }
        }
    };
    match bound {
        Ok(listener) => {
            use std::os::fd::AsFd;
            eprintln!(
                "vk-registry: import socket on {} — `vk-registry artifact-import`",
                path.display()
            );
            if let Err(e) =
                state
                    .handover
                    .passing
                    .add_unix_at(handover::IMPORT_SOCKET, listener.as_fd(), &at)
            {
                eprintln!("vk-registry: the import socket is not handed to releases: {e:#}");
            }
            tokio::spawn(import_socket::serve(
                listener,
                importer.clone(),
                state.handover.gate.clone(),
                displaced_check(state),
                {
                    let state = Arc::downgrade(state);
                    move || {
                        (state.upgrade())
                            .is_some_and(|s| s.change_lost(handover::Changed::Artifacts))
                    }
                },
            ));
            (Some(importer), None)
        }
        Err(e) => {
            eprintln!("vk-registry: warning: no import socket: {e:#}");
            (None, None)
        }
    }
}

/// Serve the fold socket of the artifact store, if there is an artifact store. The socket is taken
/// over from the registry that this release updates. If there is no socket to take over, a new one
/// is bound, which fails while another registry still serves the old one. A failure is only a
/// warning: the [`fold_socket::Folder`] returned folds files as they age even without a socket.
fn serve_folds(
    state: &Arc<ServerState>,
    taken: &mut handover::Taken,
) -> Option<Arc<fold_socket::Folder>> {
    use std::os::fd::AsFd;
    let a = state.store.artifacts()?;
    let folder = Arc::new(fold_socket::Folder::new(state.store.clone()));
    let at = a.store().root.hold(fold_socket::SOCKET_NAME.as_ref());
    let bound = match taken.sockets.take_unix_at(handover::FOLD_SOCKET, &at) {
        Some(Ok(listener)) => Ok(listener),
        other => {
            if let Some(Err(e)) = other {
                eprintln!("vk-registry: cannot use the fold socket that was handed over: {e:#}");
            }
            admin::bind_at(&at, "fold socket")
        }
    };
    let listener = match bound {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!(
                "vk-registry: warning: `vk-registry fold` and `unfold` will not work while this \
                 registry runs: cannot serve the fold socket: {e:#}"
            );
            return Some(folder);
        }
    };
    let passing = &state.handover.passing;
    if let Err(e) = passing.add_unix_at(handover::FOLD_SOCKET, listener.as_fd(), &at) {
        eprintln!("vk-registry: cannot hand the fold socket over to a later release: {e:#}");
    }
    tokio::spawn(fold_socket::serve(
        listener,
        folder.clone(),
        state.handover.gate.clone(),
        displaced_check(state),
    ));
    Some(folder)
}

/// Say on stderr what a distribution socket serves.
fn announce_dist(listener: &TcpListener, state: &ServerState, secure: bool) {
    let (Ok(addr), Some(a)) = (listener.local_addr(), state.store.artifacts()) else {
        return;
    };
    let names: Vec<&str> = a
        .publish_roots()
        .filter(|r| secure || (r.access == artifacts::policy::Access::Anonymous && r.http))
        .map(|r| r.name.as_str())
        .collect();
    if secure {
        eprintln!(
            "vk-registry: distributing {} publication root(s) on https://{addr}",
            names.len()
        );
    } else {
        eprintln!(
            "vk-registry: distributing anonymous root(s) ({}) on http://{addr}",
            names.join(", ")
        );
    }
}

/// The line a server announces itself with: the store it serves, whether it mirrors, and
/// the URL to reach it at. Built as a string, and from the facts rather than the state, so
/// a test can hold the scheme to whether there is TLS — this line is what an operator reads
/// to confirm TLS came up, and naming the wrong scheme is worse than naming none.
fn banner(root: &Path, upstreams: usize, tls: bool, addr: SocketAddr) -> String {
    let mode = match upstreams {
        0 => "local".to_string(),
        n => format!("mirror ({n} upstream(s))"),
    };
    format!(
        "vk-registry: serving {} [{mode}] on {}://{addr}",
        root.display(),
        scheme(tls)
    )
}

/// The startup warning for a server with no authentication listening beyond loopback; `None`
/// otherwise.
fn open_server_warning(open: bool, addr: SocketAddr) -> Option<String> {
    // Canonical first: `[::ffff:127.0.0.1]` is loopback, though not as an IPv6 address.
    (open && !addr.ip().to_canonical().is_loopback()).then(|| {
        format!(
            "vk-registry: WARNING: no authentication is configured and {addr} is not loopback: \
             anyone who can reach it may read, push, delete, take build locks and write plain \
             files. Set token_file or username/password_file, or mode = \"accounts\", unless \
             that is intended."
        )
    })
}

/// The URL scheme a server with (or without) TLS is reached over. One place, because every
/// line that prints a virtkit registry's own URL has to agree with the acceptor it has.
fn scheme(tls: bool) -> &'static str {
    if tls { "https" } else { "http" }
}

/// Limits enforced before authentication. Without them, anyone who can reach the port
/// can hold a task and a descriptor indefinitely without sending a request.
#[derive(Clone, Copy)]
struct ConnLimits {
    /// For a TLS client to finish its handshake.
    handshake: Duration,
    /// For a request's headers to arrive whole, counted from when the connection starts
    /// waiting for them: on connect, and again whenever a kept-alive connection goes idle.
    headers: Duration,
    /// Connections served at once; past it, accepting waits for one to close.
    connections: usize,
    /// Connections served at once from one client address; past it, a new one is turned
    /// away as soon as it is accepted, so one host cannot take every slot of `connections`.
    /// An IPv6 client counts by its /64, the block one host is commonly given, and an
    /// IPv4-mapped IPv6 address as the IPv4 address it maps.
    per_peer: usize,
    /// Connections turned away by `per_peer` that are answered 503 at once, each held for at
    /// most `handshake`, twice [`REFUSAL_HEADERS`] and [`REFUSAL_LINGER`]; past it, they are
    /// closed unanswered.
    /// They do not count against `connections`, so this is what bounds their cost.
    refusals: usize,
}

/// The connections a server admits by default (`max_connections`). Each holds a
/// descriptor, so the open-file limit has to be above it; see [`raise_nofile_limit`].
const DEFAULT_MAX_CONNECTIONS: usize = 4096;
/// The connections one client address may hold by default (`max_connections_per_client`).
/// A quarter of the total: a CI host runs a dozen jobs pulling sixteen blobs at a time
/// each, and every one of those requests is a connection of its own over HTTP/1.1.
const DEFAULT_MAX_CONNECTIONS_PER_CLIENT: usize = 1024;

const CONN_LIMITS: ConnLimits = ConnLimits {
    handshake: Duration::from_secs(10),
    headers: Duration::from_secs(30),
    connections: DEFAULT_MAX_CONNECTIONS,
    per_peer: DEFAULT_MAX_CONNECTIONS_PER_CLIENT,
    refusals: 64,
};

/// For a turned-away client to send its request headers before it is closed unanswered.
#[cfg(not(test))]
const REFUSAL_HEADERS: Duration = Duration::from_secs(5);
/// Keep the refusal permit while the test withholds the request headers.
#[cfg(test)]
const REFUSAL_HEADERS: Duration = Duration::from_secs(3600);
/// The `Retry-After` a turned-away request is answered with, in seconds.
const REFUSAL_RETRY_AFTER: &str = "2";
/// How long, and how much, a refused request's body is read after the answer before the
/// connection is closed.
const REFUSAL_LINGER: Duration = Duration::from_secs(2);
const REFUSAL_DRAIN: usize = 64 * 1024;
/// How often a stretch at a connection cap is logged: once on reaching it, then at most
/// once per this long, with the count of what went unlogged.
const CAP_LOG_EVERY: Duration = Duration::from_secs(60);

/// Open connections per client address (see [`peer_key`]).
type PeerCounts = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// The address a client's connections are counted under: its IPv4 address, or its IPv6 /64.
fn peer_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

/// One open connection counted against its client address, uncounted on drop.
struct PeerSlot {
    peers: PeerCounts,
    key: IpAddr,
}

impl PeerSlot {
    /// Count a connection from `ip`, or `None` when it already holds `max`.
    fn acquire(peers: &PeerCounts, ip: IpAddr, max: usize) -> Option<PeerSlot> {
        let key = peer_key(ip);
        let mut map = peers.lock().unwrap_or_else(|e| e.into_inner());
        let open = map.entry(key).or_insert(0);
        if *open >= max {
            if *open == 0 {
                map.remove(&key);
            }
            return None;
        }
        *open += 1;
        Some(PeerSlot {
            peers: peers.clone(),
            key,
        })
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(open) = map.get_mut(&self.key) {
            *open = open.saturating_sub(1);
            if *open == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// Last log time and unlogged refusal count per client address. A busy host repeatedly
/// crosses its cap as connections open and close; logging each crossing would be noisy.
#[derive(Default)]
struct RefusalLog(HashMap<IpAddr, (std::time::Instant, u64)>);

impl RefusalLog {
    /// Count a refusal of `key` at `now`. When it is time to log one, return how many went
    /// unlogged before it.
    fn refused(&mut self, key: IpAddr, now: std::time::Instant) -> Option<u64> {
        if let Some((at, unlogged)) = self.0.get_mut(&key)
            && now.duration_since(*at) < CAP_LOG_EVERY
        {
            *unlogged += 1;
            return None;
        }
        // Addresses not refused for a while are forgotten here, so the map holds only the
        // ones refused within the last `CAP_LOG_EVERY`.
        let before = self.0.remove(&key).map_or(0, |(_, unlogged)| unlogged);
        self.0
            .retain(|_, (at, _)| now.duration_since(*at) < CAP_LOG_EVERY);
        self.0.insert(key, (now, 0));
        Some(before)
    }
}

/// Raise the soft open-file limit to the hard one (at most `fs.nr_open`) and warn when it is
/// still too low for `connections`. Each connection holds a descriptor, and a server out of
/// them fails accepts and store reads alike. The system unit that `install-service --system`
/// prints sets `LimitNOFILE=1048576`, well above the default `max_connections`. The user unit sets
/// no limit, so the registry gets the limits of the user's systemd. A server started by hand gets
/// the shell's soft limit, commonly 1024.
fn raise_nofile_limit(connections: usize) {
    // Store files, the listener, upstream and admin sockets, the directories the artifact store
    // keeps open, beside the connections.
    const HEADROOM: u64 =
        256 + (artifacts::durable::SYNCED_DIRS_MAX + artifacts::durable::SHARDS_HELD) as u64;
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit/setrlimit only read and write the struct passed.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return;
    }
    // An unlimited hard limit (`RLIM_INFINITY`) is no limit the kernel grants: a process may
    // open at most `fs.nr_open` files, and a soft limit above it is refused.
    let ceiling = std::fs::read_to_string("/proc/sys/fs/nr_open")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map_or(lim.rlim_max, |nr_open| lim.rlim_max.min(nr_open));
    if lim.rlim_cur < ceiling {
        let raised = libc::rlimit {
            rlim_cur: ceiling,
            rlim_max: lim.rlim_max,
        };
        // SAFETY: as above.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            lim = raised;
        }
    }
    let needed = (connections as u64).saturating_add(HEADROOM);
    if lim.rlim_cur < needed {
        eprintln!(
            "vk-registry: warning: the open-file limit is {} but max_connections = \
             {connections} needs about {needed}; raise it (LimitNOFILE=, ulimit -n) or lower \
             max_connections",
            lim.rlim_cur
        );
    }
}

/// Serve on an already-bound listener (so the caller can pick an ephemeral port and
/// learn it first). The store is content-addressed and written atomically, so several
/// servers may serve the same `root` concurrently.
pub async fn serve_on(listener: TcpListener, state: Arc<ServerState>) -> Result<()> {
    serve_limited(listener, state, CONN_LIMITS).await
}

/// What one listening socket serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Surface {
    /// The registry: its API, the jobs' artifact routes, capability URLs.
    Registry,
    /// The distribution listener for read-only access to publication roots.
    Dist,
}

/// The TLS acceptor determines whether the socket is secure. Distribution
/// credentials and capability paths require TLS.
pub(crate) struct Served {
    surface: Surface,
    tls: Option<tokio_rustls::TlsAcceptor>,
    /// Connections turned away at the per-address cap, for tests to wait on.
    #[cfg(test)]
    refused: std::sync::atomic::AtomicUsize,
}

impl Served {
    fn secure(&self) -> bool {
        self.tls.is_some()
    }
}

/// Serve the distribution listener on `listener`, over TLS with `tls`, plain HTTP without:
/// what [`serve_config`] does for each `[dist]` socket, for tests.
pub async fn serve_dist_on(
    listener: TcpListener,
    state: Arc<ServerState>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<()> {
    let limits = dist_limits(&state);
    let refusals = Arc::new(tokio::sync::Semaphore::new(limits.refusals));
    let served = Arc::new(Served {
        surface: Surface::Dist,
        tls,
        #[cfg(test)]
        refused: Default::default(),
    });
    serve_refusing(listener, state, limits, refusals, served).await
}

/// The connection limits of the distribution listener: `[dist]`'s caps, the registry's
/// timeouts.
fn dist_limits(state: &ServerState) -> ConnLimits {
    let spec = state
        .store
        .artifacts()
        .and_then(|a| a.dist())
        .map(|d| d.spec());
    ConnLimits {
        connections: spec.map_or(artifacts::dist::DEFAULT_MAX_CONNECTIONS, |s| {
            s.max_connections
        }),
        per_peer: spec.map_or(artifacts::dist::DEFAULT_MAX_CONNECTIONS_PER_CLIENT, |s| {
            s.max_connections_per_client
        }),
        ..CONN_LIMITS
    }
}

/// [`serve_on`] without the lines a server announces itself with: for a process that serves
/// a store to itself, whose user never asked for a server.
pub async fn serve_unannounced_on(listener: TcpListener, state: Arc<ServerState>) -> Result<()> {
    let refusals = Arc::new(tokio::sync::Semaphore::new(CONN_LIMITS.refusals));
    let served = registry_served(&state);
    serve_refusing(listener, state, CONN_LIMITS, refusals, served).await
}

async fn serve_limited(
    listener: TcpListener,
    state: Arc<ServerState>,
    limits: ConnLimits,
) -> Result<()> {
    announce(&listener, &state);
    let refusals = Arc::new(tokio::sync::Semaphore::new(limits.refusals));
    let served = registry_served(&state);
    serve_refusing(listener, state, limits, refusals, served).await
}

/// The registry's own listener: its surface, over the state's TLS.
fn registry_served(state: &ServerState) -> Arc<Served> {
    Arc::new(Served {
        surface: Surface::Registry,
        tls: state.tls.clone(),
        #[cfg(test)]
        refused: Default::default(),
    })
}

/// Say on stderr what is about to be served, and what an operator should know of it.
fn announce(listener: &TcpListener, state: &ServerState) {
    if let Ok(addr) = listener.local_addr() {
        eprintln!(
            "{}",
            banner(
                state.store.root.shown(),
                state.upstreams.len(),
                state.tls.is_some(),
                addr
            )
        );
        let open = matches!(&state.auth, Authenticator::Shared(a) if !a.enabled());
        if let Some(warning) = open_server_warning(open, addr) {
            eprintln!("{warning}");
        }
    }
    if !state.s3 {
        eprintln!("vk-registry: S3 view off (s3 = false): /s3/ answers 404");
    }
}

/// [`serve_limited`] with caller-supplied refusal permits (`limits.refusals`) so tests can
/// observe their use, and without its announcement.
async fn serve_refusing(
    listener: TcpListener,
    state: Arc<ServerState>,
    limits: ConnLimits,
    refusals: Arc<tokio::sync::Semaphore>,
    served: Arc<Served>,
) -> Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.connections));
    let peers = PeerCounts::default();
    let mut refused = RefusalLog::default();
    // When the cap was last logged: once per stretch at it, and at most every
    // `CAP_LOG_EVERY`, as a server near its cap goes over and back all the time.
    let mut full_logged: Option<std::time::Instant> = None;
    loop {
        // Held for the connection's life: at the cap, new clients wait in the kernel's
        // backlog rather than each costing a task here.
        let slot = match slots.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                if full_logged.is_none_or(|t| t.elapsed() >= CAP_LOG_EVERY) {
                    full_logged = Some(Instant::now());
                    eprintln!(
                        "vk-registry: {} connections open (max_connections), new ones wait",
                        limits.connections
                    );
                }
                slots
                    .clone()
                    .acquire_owned()
                    .await
                    .context("connection slots")?
            }
        };
        // A failed accept (out of descriptors, a client that reset before it was accepted) is
        // that one connection's, not the server's: wait a moment and keep serving.
        let (accepted, live) = state.handover.gate.accept(|| listener.accept()).await;
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("vk-registry: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // A streamed response's head is written before its body exists; with Nagle on, a
        // small body then waits for the client's delayed ACK, about 40 ms on Linux. Best
        // effort: without it the connection is only slower.
        let _ = stream.set_nodelay(true);
        let Some(peer_slot) = PeerSlot::acquire(&peers, peer.ip(), limits.per_peer) else {
            drop(slot);
            #[cfg(test)]
            served
                .refused
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let key = peer_key(peer.ip());
            if let Some(unlogged) = refused.refused(key, Instant::now()) {
                let since = match unlogged {
                    0 => String::new(),
                    n => format!(" ({n} turned away since the last notice)"),
                };
                eprintln!(
                    "vk-registry: {} has {} connections open (max_connections_per_client), \
                     new ones are answered 503{since}",
                    match key {
                        IpAddr::V6(_) => format!("{key}/64"),
                        IpAddr::V4(_) => key.to_string(),
                    },
                    limits.per_peer
                );
            }
            // Past `refusals` the client is not even told: it is closed with nothing read.
            if let Ok(permit) = refusals.clone().try_acquire_owned() {
                let state = state.clone();
                let served = served.clone();
                tokio::spawn(async move {
                    let _permit = (permit, live);
                    refuse(stream, &state, limits, &served).await;
                });
            }
            continue;
        };
        let state = state.clone();
        let served = served.clone();
        let client = Some(artifacts::dist::Client(peer_key(peer.ip())));
        tokio::spawn(async move {
            let _slots = (slot, peer_slot, state.store.count_connection(), live);
            let pace = state.store.artifacts().and_then(|a| a.dist()).map_or_else(
                || artifacts::dist::Limits::default().pace,
                |d| d.limits().pace,
            );
            // Beneath TLS, so its records, alerts and shutdown are guarded too.
            match served.surface {
                // Guard writes only while a download holds the watch: see `Watch`.
                Surface::Registry => {
                    let watch = artifacts::dist::stall::Watch::default();
                    let stream =
                        artifacts::dist::stall::Stalled::watching(stream, pace, watch.clone());
                    serve_over(stream, state.clone(), limits, served, client, Some(watch)).await
                }
                Surface::Dist => {
                    let stream = artifacts::dist::stall::Stalled::new(stream, pace);
                    serve_over(stream, state.clone(), limits, served, client, None).await
                }
            }
        });
    }
}

/// Serve one accepted connection from `client` over `served`'s TLS, if it has any.
async fn serve_over<S>(
    stream: S,
    state: Arc<ServerState>,
    limits: ConnLimits,
    served: Arc<Served>,
    client: Option<artifacts::dist::Client>,
    watch: Option<artifacts::dist::stall::Watch>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    match &served.tls {
        Some(acceptor) => {
            match tokio::time::timeout(limits.handshake, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => {
                    let io = TokioIo::new(tls);
                    serve_conn(io, state, limits, served.clone(), client, watch).await
                }
                Ok(Err(e)) => connection_failed(&served, format_args!("TLS handshake error: {e}")),
                Err(_) => connection_failed(&served, format_args!("TLS handshake timed out")),
            }
        }
        None => {
            let io = TokioIo::new(stream);
            serve_conn(io, state, limits, served.clone(), client, watch).await
        }
    }
}

/// Answer one request on a turned-away connection with a 503 and a `Retry-After`, then
/// close it: a client told to come back later can wait, where one whose connection is
/// closed under it cannot tell that from a failure. Nothing is logged: the refusal already
/// was, and a client that hangs up first is one that did not need the answer.
///
/// The 503 carries the server's authentication challenge, as a 401 would: oci-client learns
/// how to authenticate from its first `GET /v2/`, and without a challenge there it sends
/// the requests that follow anonymously.
///
/// Distribution refusals omit the challenge. They and registry refusals for
/// capability URLs forbid caching and suppress the referrer.
async fn refuse(
    stream: tokio::net::TcpStream,
    state: &ServerState,
    limits: ConnLimits,
    served: &Served,
) {
    let (challenge, surface) = match served.surface {
        Surface::Registry => (state.auth.challenge_value(), Surface::Registry),
        Surface::Dist => (None, Surface::Dist),
    };
    match &served.tls {
        Some(acceptor) => {
            if let Ok(Ok(tls)) =
                tokio::time::timeout(limits.handshake, acceptor.accept(stream)).await
            {
                refuse_on(tls, challenge, surface).await;
            }
        }
        None => refuse_on(stream, challenge, surface).await,
    }
}

/// [`refuse`] over any transport.
async fn refuse_on<S>(stream: S, challenge: Option<&'static str>, surface: Surface)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let svc = service_fn(move |req: Request<Incoming>| async move {
        let mut resp = error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "TOOMANYREQUESTS",
            "too many connections from this address; retry later",
        );
        let headers = resp.headers_mut();
        headers.insert(
            hyper::header::RETRY_AFTER,
            hyper::header::HeaderValue::from_static(REFUSAL_RETRY_AFTER),
        );
        if let Some(challenge) = challenge {
            headers.insert(
                hyper::header::WWW_AUTHENTICATE,
                hyper::header::HeaderValue::from_static(challenge),
            );
        }
        if surface == Surface::Dist || artifacts::capabilities::is_path(req.uri().path()) {
            artifacts::capabilities::private(&mut resp);
        }
        Ok::<_, Infallible>(resp)
    });
    let conn = http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(REFUSAL_HEADERS)
        .serve_connection(TokioIo::new(stream), svc)
        .without_shutdown();
    // Bounded as a whole too: the answer is small, but a client that never reads it would
    // otherwise hold the write, and with it the permit, for as long as it likes. Errors are
    // the client's: one that resets instead of reading is one that did not need the answer.
    let Ok(Ok(parts)) = tokio::time::timeout(REFUSAL_HEADERS * 2, conn).await else {
        return;
    };
    // Close the write side, then read what the client still sends — the rest of a refused
    // upload, up to `REFUSAL_DRAIN` — so the close is a FIN after the answer, not a reset
    // over unread bytes that can discard the answer before the client reads it.
    let mut stream = parts.io.into_inner();
    let _ = tokio::time::timeout(REFUSAL_LINGER, async {
        stream.shutdown().await?;
        let (mut left, mut buf) = (REFUSAL_DRAIN, [0u8; 8192]);
        while left > 0 {
            match stream.read(&mut buf).await? {
                0 => break,
                n => left = left.saturating_sub(n),
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
}

/// Serve one HTTP/1 connection over plain TCP or TLS. On [`handover`], finish the current
/// request, even an hours-long transfer, then close. Close idle connections immediately;
/// connections without a request yet close after their first response.
async fn serve_conn<I>(
    io: I,
    state: Arc<ServerState>,
    limits: ConnLimits,
    served: Arc<Served>,
    client: Option<artifacts::dist::Client>,
    watch: Option<artifacts::dist::stall::Watch>,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let gate = state.handover.gate.clone();
    let started = vk_peer::handoff::Started::new();
    let served_by = served.clone();
    let svc = {
        let started = started.clone();
        service_fn(move |mut req: Request<Incoming>| {
            started.mark();
            if let Some(client) = client {
                req.extensions_mut().insert(client);
            }
            if let Some(watch) = &watch {
                req.extensions_mut().insert(watch.clone());
            }
            handle(req, state.clone(), served.clone())
        })
    };
    // hyper requires a timer to enforce the header read timeout.
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.headers)
        .serve_connection(io, svc);
    match gate.serve(conn, started, |c| c.graceful_shutdown()).await {
        // The header timeout also ends every kept-alive connection left idle, so logging it
        // would log every pooled client every 30 s.
        Err(e) if e.is_timeout() => {}
        Err(e) => connection_failed(&served_by, format_args!("connection error: {e}")),
        Ok(()) => {}
    }
}

/// The last time a distribution surface logged a failed connection, and how many it did not
/// log since.
static DIST_FAILURES: Mutex<FailureLog> = Mutex::new(FailureLog {
    logged: None,
    unlogged: 0,
});

/// When failed connections were last logged, and how many went unlogged since.
struct FailureLog {
    logged: Option<Instant>,
    unlogged: u64,
}

impl FailureLog {
    /// Count a failure at `now`: when it is time to log one, how many went unlogged before.
    fn failed(&mut self, now: Instant) -> Option<u64> {
        if self
            .logged
            .is_some_and(|at| now.duration_since(at) < CAP_LOG_EVERY)
        {
            self.unlogged += 1;
            return None;
        }
        self.logged = Some(now);
        Some(std::mem::take(&mut self.unlogged))
    }
}

/// Log a connection's failure: on a distribution surface at most once per [`CAP_LOG_EVERY`],
/// with how many went unlogged since, as any peer there fails its connections at will.
fn connection_failed(served: &Served, what: std::fmt::Arguments<'_>) {
    if served.surface == Surface::Registry {
        eprintln!("vk-registry: {what}");
        return;
    }
    let unlogged = DIST_FAILURES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .failed(Instant::now());
    match unlogged {
        None => {}
        Some(0) => eprintln!("vk-registry: distribution: {what}"),
        Some(n) => eprintln!(
            "vk-registry: distribution: {what} ({n} failed connections unlogged since the \
             last notice)"
        ),
    }
}

/// `POST /vk/manifests/exists?name=<repo>` — the batched form of `HEAD
/// /v2/<repo>/manifests/<tag>`. Body `{"tags":[…]}`, answer `{"present":[…]}` in the same
/// order. Read access to the repository is authorized once for the whole batch, exactly as
/// a tag `HEAD` is (a tag lives in the repository, so it is already scoped); digests are
/// not accepted, since a digest is not. Answers from this store only — a pull-through
/// mirror says what it holds, and never relays.
pub const EXISTS_PATH: &str = "/vk/manifests/exists";

/// Longest `POST /vk/manifests/exists` body read: [`MAX_EXISTS_TAGS`] tags of the
/// longest valid reference, with JSON around them, is well under this.
const MAX_EXISTS_BODY: usize = 1 << 20;

async fn manifests_exist(
    store: &Arc<Store>,
    authz: &Authz<'_>,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    if req.method() != Method::POST {
        return Ok(error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "use POST",
        ));
    }
    let name = query_param(req.uri().query().unwrap_or(""), "name").unwrap_or_default();
    if !valid_name(&name) {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            &name,
        ));
    }
    if let Some(resp) = authorize_or_forbidden(authz, accounts::Action::Read, &name) {
        return Ok(resp);
    }
    #[derive(serde::Deserialize)]
    struct Ask {
        tags: Vec<String>,
    }
    let ask: Ask = match collect_capped(req, MAX_EXISTS_BODY).await {
        Ok(body) => match serde_json::from_slice(&body) {
            Ok(ask) => ask,
            Err(_) => {
                return Ok(error_response(
                    StatusCode::BAD_REQUEST,
                    "UNSUPPORTED",
                    r#"body must be {"tags":[…]}"#,
                ));
            }
        },
        Err(_) => {
            return Ok(error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "UNSUPPORTED",
                "body over the cap",
            ));
        }
    };
    // Bounded: the work is a `stat` per tag under the store lock, which is not something
    // one caller gets an unbounded amount of.
    if ask.tags.len() > MAX_EXISTS_TAGS {
        return Ok(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "UNSUPPORTED",
            &format!("more than {MAX_EXISTS_TAGS} tags"),
        ));
    }
    let present = store_blocking_locked(store, "a manifest probe", move |store| {
        let tags: Vec<&str> = ask.tags.iter().map(String::as_str).collect();
        store.has_manifests(&name, &tags)
    })
    .await?;
    let body = serde_json::json!({ "present": present }).to_string();
    Response::builder()
        .status(StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(body_of(Bytes::from(body)))
        .map_err(Into::into)
}

/// Wrap `route`, turning any internal error into a 500: the error chain goes to stderr, the
/// client gets a bare `INTERNAL` (a handler never fails the connection).
async fn handle(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    served: Arc<Served>,
) -> Result<Response<Body>, Infallible> {
    let displaced = state.displaced();
    if served.surface == Surface::Dist {
        let mount = artifacts::dist::Mount::Listener {
            secure: served.secure(),
        };
        return Ok(artifacts::dist::handle(req, state, mount).await);
    }
    // Kept for the log line; `route` consumes the request.
    let (method, path) = (req.method().clone(), req.uri().path().to_string());
    // The registry receives a share before it handles the request that presents the token, even
    // a read.
    let receives = path.starts_with(artifacts::routes::PREFIX)
        && (req.headers()).contains_key(artifacts::shares::HEADER);
    let has_body = !hyper::body::Body::is_end_stream(req.body());
    let tls = state.tls.is_some();
    let s3 = state.s3 && s3::is_s3_path(&path);
    let refused = displaced
        .filter(|_| receives || may_change(&method, &path, !state.upstreams.is_empty()))
        .map(|_| restarting());
    let routed = if let Some(refused) = refused {
        Ok(refused)
    } else if s3 {
        match s3::admit(req, vk_peer::now_secs()) {
            Ok(req) => route(req, state.clone()).await,
            // Drain a refused body only after signature verification, up to the object cap.
            Err(r) if r.signed && has_body => objects::drain_then(r.req, r.resp, &path).await,
            Err(r) => Ok(r.resp),
        }
    } else {
        route(req, state.clone()).await
    };
    // Again once done: a change that went to a directory the registry started next does not
    // serve is not acknowledged. A share is received even if the request is then refused.
    let done = (routed.as_ref())
        .is_ok_and(|resp| resp.status().is_success() || resp.status().is_redirection());
    let changed_any = receives || (done && may_change(&method, &path, false));
    let what = match receives {
        true => handover::Changed::Both,
        false => changed(&path),
    };
    let routed = if changed_any && state.change_lost(what) {
        Ok(restarting())
    } else {
        routed
    };
    let resp = routed.unwrap_or_else(|e| {
        if accounts::is_handed_over_error(&e) {
            return updating();
        }
        if let Some(reserved) = e.downcast_ref::<held::Reserved>() {
            return error_response(StatusCode::FORBIDDEN, "DENIED", &reserved.to_string());
        }
        let path = artifacts::capabilities::logged(&path);
        eprintln!("vk-registry: {method} {path}: {e:#}");
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL",
            "internal error (details in the server log)",
        )
    });
    let mut resp = if s3 {
        s3::respond(resp, &method, &path).await
    } else {
        resp
    };
    // Whatever a capability URL is answered with, a failure included.
    if artifacts::capabilities::is_path(&path) {
        artifacts::capabilities::private(&mut resp);
    }
    Ok(with_hsts(closing_after_refusal(resp, has_body), tls))
}

/// The answer to a request that needs what this process handed to the release updating the
/// registry: the release serves the client's next connection, which `Connection: close` has it
/// open.
pub(crate) fn updating() -> Response<Body> {
    ask_again(error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "UNAVAILABLE",
        "this registry is updating; retry",
    ))
}

/// The answer to a change asked of a registry whose store is displaced: the one started next
/// takes it.
fn restarting() -> Response<Body> {
    ask_again(error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "UNAVAILABLE",
        "this registry is restarting; retry",
    ))
}

/// `resp`, a 503 for what the release updating the registry now serves, with `Retry-After: 1`
/// and `Connection: close`, for the client to ask again on a new connection, which the release
/// answers.
pub(crate) fn ask_again(mut resp: Response<Body>) -> Response<Body> {
    let headers = resp.headers_mut();
    headers.insert(
        hyper::header::RETRY_AFTER,
        hyper::header::HeaderValue::from_static("1"),
    );
    headers.insert(
        hyper::header::CONNECTION,
        hyper::header::HeaderValue::from_static("close"),
    );
    resp
}

/// `resp`, with `Connection: close` when it refuses a request that came with a body. A
/// refusal can answer before that body is read through, and hyper then drops the connection
/// after writing a head that still offered keep-alive, so a client pools it and sees its
/// next request reset. A refusal that did read the body costs the client a reconnect. A 303
/// is how a form POST that succeeded answers (`forms::see_other`), after reading its body.
pub(crate) fn closing_after_refusal(mut resp: Response<Body>, has_body: bool) -> Response<Body> {
    let status = resp.status();
    if has_body && !(status.is_success() || status == StatusCode::SEE_OTHER) {
        resp.headers_mut().insert(
            hyper::header::CONNECTION,
            hyper::header::HeaderValue::from_static("close"),
        );
    }
    resp
}

/// Whether the browser says another site made this request (`Sec-Fetch-Site`). A browser
/// that predates the header, and every non-browser client, sends none.
fn cross_site(headers: &hyper::HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| !matches!(v, "same-origin" | "none"))
}

/// `resp`, with HSTS when this server terminates TLS: a browser that has seen it uses HTTPS
/// for this host name, on every port, for a year.
fn with_hsts(mut resp: Response<Body>, tls: bool) -> Response<Body> {
    if tls {
        resp.headers_mut().insert(
            hyper::header::STRICT_TRANSPORT_SECURITY,
            hyper::header::HeaderValue::from_static("max-age=31536000"),
        );
    }
    resp
}

/// The answer to a refused hub token: the mode's own challenge, as for any bad credential.
fn token_challenge(auth: &Authenticator) -> Response<Body> {
    match auth {
        Authenticator::Accounts { .. } => accounts::challenge(),
        Authenticator::Shared(auth) => auth.challenge(),
    }
}

async fn route(req: Request<Incoming>, state: Arc<ServerState>) -> Result<Response<Body>> {
    let path = req.uri().path().to_string();

    // OIDC login/callback/logout must be reachable without a principal — gating the
    // sign-in page on being signed in already would make it unreachable. Exempt from
    // the auth gate below, the same way `/lock/` is exempt from `/v2/` routing.
    if matches!(path.as_str(), "/login" | "/auth/callback" | "/logout") {
        return oidc::route(&state, req).await;
    }

    // A capability URL carries its own credential, the handle in its path, and reads the
    // artifact store alone.
    if artifacts::capabilities::is_path(&path) {
        return artifacts::dist::capability(&state.store, req).await;
    }

    // Anonymous roots need no credential, so handle /public before requiring one.
    // With `[dist] public` off, the usual authentication checks apply.
    let serves_public = state
        .store
        .artifacts()
        .and_then(|a| a.dist())
        .is_some_and(|d| d.spec().public);
    if serves_public && artifacts::dist::is_public_path(&path) {
        return serve_public(req, state, &path).await;
    }

    // Client auth on every other path, including the `/v2/` version probe. Returning
    // 401 + WWW-Authenticate on `/v2/` is exactly how OCI clients discover they must
    // authenticate (oci_client's store_auth_if_needed probes `/v2/`): leaving it open
    // (200) makes the client assume no auth is needed and then 401 on the real blob
    // requests. Capability detection (transparent-zstd) authenticates its own `/v2/` probe.
    //
    // Accounts mode resolves a `Principal` instead: authentication only here (is there
    // *anyone* valid) — the `/v2/*` branches below each call `authorize_or_forbidden` once
    // they know the repo name and whether the request reads or writes (see DESIGN.md's
    // "Accounts, OIDC, and scoped API keys").
    let is_browse = is_browse_path(&path);
    // Both browser-facing families, for the answers that differ by *audience* rather than
    // by route: an HTML page and a login redirect for a person, the JSON envelope and a
    // bare 401 for an OCI/CI client.
    let is_human = is_human_path(&path);
    // Browsers attach cookies or Basic credentials to cross-site requests and the machine
    // routes carry no CSRF token, so a cross-site non-GET is refused.
    if !is_human
        && !matches!(req.method(), &Method::GET | &Method::HEAD)
        && cross_site(req.headers())
    {
        return Ok(error_response(
            StatusCode::FORBIDDEN,
            "DENIED",
            "a write to this registry cannot come from another site's page",
        ));
    }

    // A hub token is checked before the mode's own credentials, in either mode: it carries
    // the hub's grants, of which the mode knows nothing. With tokens off it is left to the
    // mode, which refuses it as any credential it does not know.
    let token = match hubtoken::presented(req.headers()) {
        Some(t) => match state.tokens.check(&t, vk_peer::now_secs()) {
            Some(Ok(claims)) => Some(claims),
            Some(Err(why)) => {
                state.tokens.log_refusal(&why);
                return Ok(token_challenge(&state.auth));
            }
            None => None,
        },
        None => None,
    };

    // So is a maintenance key on the artifact routes: the artifact store's own credential.
    let maintenance = match path
        .starts_with(artifacts::routes::PREFIX)
        .then(|| artifacts::maintenance::presented(req.headers()))
        .flatten()
    {
        Some(key) => match artifacts::routes::maintenance_key(&state.store, &key) {
            Some(name) => Some(name),
            None => return Ok(token_challenge(&state.auth)),
        },
        None => None,
    };

    let principal = match &state.auth {
        _ if token.is_some() || maintenance.is_some() => None,
        Authenticator::Accounts { db, .. } => {
            let resolved = match accounts::resolve_principal(db, &req, state.cookies_are_secure()) {
                Ok(p) => p,
                Err(e) if accounts::is_handed_over_error(&e) => return Ok(updating()),
                Err(e) => {
                    eprintln!("vk-registry: resolving a credential: {e:#}");
                    return Ok(if is_human {
                        html::error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            None,
                            None,
                            "Something went wrong",
                            "The server could not check your credentials. Try again shortly.",
                        )
                    } else {
                        error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "INTERNAL",
                            "could not check the request's credentials",
                        )
                    });
                }
            };
            if resolved.is_none() {
                // A browser on a human-facing page is sent to sign in and back to where
                // it started; an API path (`/v2/*`, `/lock/*`) gets the 401 an OCI/CI
                // client already knows how to react to.
                if is_human {
                    return Ok(redirect_to_login(&path));
                }
                return Ok(accounts::challenge());
            }
            resolved
        }
        Authenticator::Shared(auth) => {
            if auth.enabled() && !auth.allows(&req) {
                return Ok(auth.challenge());
            }
            None
        }
    };

    // A hub managing the registry may make it refuse writes for a while; reads go on, as do
    // sign-ins, key management (the accounts db, not the store) and the lock service.
    if state.store.read_only() && is_store_write(req.method(), &path) {
        let mut resp = if is_human {
            html::error(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                None,
                "Read-only for now",
                "The registry takes no writes for now. Try again later.",
            )
        } else {
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "UNAVAILABLE",
                "the registry is read-only for now",
            )
        };
        resp.headers_mut().insert(
            hyper::header::RETRY_AFTER,
            hyper::header::HeaderValue::from_static("60"),
        );
        return Ok(resp);
    }

    if let Some(name) = maintenance {
        return artifacts::routes::maintain(&state.store, name, &path, req).await;
    }

    // Derived from `state.auth`, not from whether a principal happens to be present: in
    // accounts mode a missing one is refused above, and reading its absence as `NoScopes`
    // here would be a path that silently skips every per-repo check.
    let authz = match (&token, &state.auth, &principal) {
        (Some(claims), _, _) => Authz::Token(claims),
        (None, Authenticator::Accounts { .. }, Some(p)) => Authz::Accounts(p),
        (None, Authenticator::Accounts { .. }, None) => return Ok(accounts::challenge()),
        (None, Authenticator::Shared(_), _) => Authz::NoScopes,
    };
    // A token is for machines: the pages are a person's.
    if token.is_some() && is_human {
        return Ok(error_response(
            StatusCode::FORBIDDEN,
            "DENIED",
            "a hub token reaches no page of this registry",
        ));
    }

    if is_browse {
        // `/browse` is part of accounts mode and nothing else. It is the only surface
        // that *enumerates* repository names (there is no `/v2/_catalog` here), so
        // serving it in shared-secret mode — where `Auth::None` is an ordinary local
        // configuration — would hand the store's inventory to anyone who can reach the
        // port. In that mode the route does not exist at all, rather than existing
        // unauthenticated.
        let (Authenticator::Accounts { db, .. }, Some(principal)) = (&state.auth, &principal)
        else {
            // Byte-identical to the catch-all 404 below, deliberately: the other pages
            // here answer a browser with HTML, but this one has to be indistinguishable
            // from any unknown path. An HTML page where a random path gets JSON would
            // tell an unauthenticated caller that `/browse` is a route this server knows,
            // which is the one thing this branch exists not to say.
            return Ok(error_response(StatusCode::NOT_FOUND, "NOT_FOUND", &path));
        };
        // Read-only pages: they answer the two methods a browser reads with and nothing
        // else, like every other route here. A page that carries a session's CSRF secret
        // has no business also answering the verbs that change state.
        if !matches!(req.method(), &Method::GET | &Method::HEAD) {
            return Ok(error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                &path,
            ));
        }
        // The session's CSRF secret, for the sign-out control the page renders. It is
        // session state rather than user state, so it travels beside the principal
        // instead of inside it.
        let csrf = match principal {
            accounts::Principal::Session(_) => {
                let secure = state.cookies_are_secure();
                accounts::session_cookie(req.headers(), secure).and_then(|id| {
                    match db.session_csrf(&id) {
                        Ok(v) => v,
                        // Not worth a 500 on a page that renders fine without it: the
                        // sign-out control is simply left unarmed, and it says so in the
                        // log.
                        Err(e) => {
                            eprintln!("vk-registry: reading a session's CSRF secret: {e:#}");
                            None
                        }
                    }
                })
            }
            accounts::Principal::ApiKey(_) => None,
        };
        // The prefix `is_browse` matched, stripped once here rather than re-derived there.
        let rest = path
            .strip_prefix("/browse")
            .unwrap_or_default()
            .trim_start_matches('/');
        let (db, principal, rest) = (Arc::clone(db), principal.clone(), rest.to_string());
        return blocking(
            &state.store,
            &authz,
            "a /browse page",
            move |store, authz| {
                browse::route(store, &db, &rest, authz, &principal, csrf.as_deref())
            },
        )
        .await;
    }
    if is_settings_path(&path) {
        let (Authenticator::Accounts { db, .. }, Some(p)) = (&state.auth, &principal) else {
            // Byte-identical to the catch-all 404, for the reason the `/browse` branch
            // above gives: in shared-secret mode this route does not exist, rather than
            // existing and saying so.
            return Ok(error_response(StatusCode::NOT_FOUND, "NOT_FOUND", &path));
        };
        if path == "/settings/captions" {
            return captions::route(db, p, state.cookies_are_secure(), req).await;
        }
        if path == "/settings/tags/delete" {
            return tags::route(&state.store, db, p, state.cookies_are_secure(), req).await;
        }
        return keys::route(db, p, state.cookies_are_secure(), req).await;
    }
    if is_upload_path(&path) {
        let (Authenticator::Accounts { db, .. }, Some(p)) = (&state.auth, &principal) else {
            // Byte-identical to the catch-all 404, as its two siblings above are: in
            // shared-secret mode this route does not exist, rather than existing and
            // saying so to an unauthenticated caller.
            return Ok(error_response(StatusCode::NOT_FOUND, "NOT_FOUND", &path));
        };
        return upload::route(&state.store, db, p, state.cookies_are_secure(), req).await;
    }

    // The build-once lock API lives under `/lock/<action>` (all POST), outside the
    // `/v2/` OCI namespace; names are `?name=` params.
    if path.starts_with("/lock/") {
        // After `exp`, a token has no lifetime left for a lease or memo.
        // Reject it as expired even within the allowed clock skew.
        if token.as_ref().is_some_and(|c| c.exp <= vk_peer::now_secs()) {
            return Ok(token_challenge(&state.auth));
        }
        return lock::route(&state.locks, req, token.as_ref()).await;
    }
    // The batched manifest probe, also outside `/v2/`: `vk build` asks about every step
    // of a stage in one request instead of a `HEAD` per step.
    if path == EXISTS_PATH {
        return manifests_exist(&state.store, &authz, req).await;
    }

    // The artifact store, for placed jobs only, whatever the mode.
    if path.starts_with(artifacts::routes::PREFIX) {
        return artifacts::routes::route(&state.store, token.as_ref(), &path, req).await;
    }

    // S3 authorizes each object as the repository `files/<dir>` it lives in. Keep it outside
    // `is_human_path` so a refused client gets S3's 403 `AccessDenied`, not a login redirect.
    if let Some(s3::Admitted(rest)) = req.extensions().get::<s3::Admitted>().cloned() {
        return s3::route(&state, &authz, &rest, req).await;
    }
    if files_put::is_files_path(&path) {
        return files_put::route(&state, &authz, &path, req).await;
    }
    let store = state.store.clone();
    let method = req.method().clone();
    let query = req.uri().query().unwrap_or("").to_string();
    // transparent-zstd negotiation: a PUT body may already be a zstd frame
    // (`Content-Encoding: zstd`), and a GET may accept the stored frame verbatim
    // (`Accept-Encoding: …zstd…`).
    let put_is_zstd = header_has(&req, hyper::header::CONTENT_ENCODING, "zstd");
    let accept_zstd = header_has(&req, hyper::header::ACCEPT_ENCODING, "zstd");

    // GET /v2/ — the API version probe. We also advertise transparent-zstd support
    // so an auto-mode client uploads uncompressed-digest chunks (this store stores
    // them compressed and serves canonical bytes to plain clients).
    if path == "/v2" || path == "/v2/" {
        return Response::builder()
            .status(StatusCode::OK)
            .header("Docker-Distribution-Api-Version", "registry/2.0")
            .header(TRANSPARENT_ZSTD_HEADER, "1")
            .body(body_of(Bytes::from_static(b"{}")))
            .map_err(Into::into);
    }
    let Some(rest) = path.strip_prefix("/v2/") else {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not a v2 path",
        ));
    };

    // <name>/blobs/uploads[/<id>] — checked before the bare /blobs/ form, which it
    // also contains. POST starts a session; PATCH appends; PUT?digest finalizes.
    if let Some(idx) = rest.rfind("/blobs/uploads") {
        let name = &rest[..idx];
        let after = rest[idx + "/blobs/uploads".len()..].trim_matches('/');
        if !valid_name(name) {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "NAME_INVALID",
                name,
            ));
        }
        if let Some(resp) = authorize_or_forbidden(&authz, accounts::Action::Write, name) {
            return Ok(resp);
        }
        return match method {
            Method::POST => start_upload(&store, name),
            // Check the upload ID, repository binding and PUT digest parameter before
            // reading the body. Appending, hashing and compression run on the blocking
            // pool because their cost grows with blob size.
            Method::PATCH => {
                if let Some(refusal) = upload_unknown(&store, name, after) {
                    return Ok(refusal);
                }
                let body = stage_body(&store, req.into_body(), false).await?;
                let (name, id) = (name.to_string(), after.to_string());
                tokio::task::spawn_blocking(move || patch_upload(&store, &name, &id, body))
                    .await
                    .context("joining the upload append task")?
            }
            Method::PUT => {
                if let Err(refusal) = upload_to_finish(&store, name, after, &query) {
                    return Ok(*refusal);
                }
                // The body of an empty session is the whole blob: hash raw bytes on receipt
                // so it needs no second hash pass. A final chunk is hashed with its session,
                // and a zstd upload by the digest of its decoded bytes.
                let whole = store
                    .upload_path(after)
                    .metadata()
                    .is_ok_and(|m| m.is_empty());
                let body = stage_body(&store, req.into_body(), whole && !put_is_zstd).await?;
                let (name, id) = (name.to_string(), after.to_string());
                // Publishing takes the store lock: see `LOCK_WAITERS`.
                let waiter = store.lock_waiter().await?;
                tokio::task::spawn_blocking(move || {
                    let _waiter = waiter;
                    finish_upload(&store, &name, &id, &query, body, put_is_zstd)
                })
                .await
                .context("joining the upload finalization task")?
            }
            _ => Ok(error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "",
            )),
        };
    }

    // <name>/blobs/<digest> — HEAD (exists) / GET (fetch).
    if let Some(idx) = rest.rfind("/blobs/") {
        let name = &rest[..idx];
        let digest = &rest[idx + "/blobs/".len()..];
        if !valid_name(name) || !valid_digest(digest) {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                digest,
            ));
        }
        if let Some(resp) = authorize_or_forbidden(&authz, accounts::Action::Read, name) {
            return Ok(resp);
        }
        let head = method == Method::HEAD;
        return match method {
            Method::GET | Method::HEAD => {
                // Repo-scoped: the digest has to be one this repository holds, or one the
                // caller could fetch from a repository it may read anyway. A digest it
                // merely *knows* is not a key to the whole store.
                let (repo, wanted) = (name.to_string(), digest.to_string());
                let local = blocking(&store, &authz, "a blob read", move |store, authz| {
                    let hex = wanted.trim_start_matches("sha256:");
                    if readable_through(authz, store, &repo, hex) {
                        get_blob(store, &wanted, head, accept_zstd)
                    } else {
                        Ok(error_response(
                            StatusCode::NOT_FOUND,
                            "BLOB_UNKNOWN",
                            &wanted,
                        ))
                    }
                })
                .await?;
                // A blob this repository does not hold falls through to the relay
                // exactly as an absent one does — which is the point: "not a member" and
                // "not here" must be indistinguishable to the caller. The upstream fetch
                // is authorized by the `Read` on `name` checked above, and the relay maps
                // `name` to its own upstream repository, so what comes back belongs to
                // this repository and is recorded as such.
                //
                // A `HEAD` never relays. It is a client's dedup probe before a push, and
                // relaying it answers for the upstream a question the client asked about
                // *this* registry: it would report a blob this store does not hold, the
                // client would skip the upload, and the manifest naming it would then be
                // refused. A puller loses nothing — a 404 here is followed by the `GET`,
                // which does relay.
                if !head && local.status() == StatusCode::NOT_FOUND && !state.upstreams.is_empty() {
                    relay::get_blob(&state, name, digest, accept_zstd).await
                } else {
                    Ok(local)
                }
            }
            _ => Ok(error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "",
            )),
        };
    }

    // <name>/manifests/<tag|digest> — PUT (store) / GET / HEAD / DELETE.
    if let Some(idx) = rest.rfind("/manifests/") {
        let name = &rest[..idx];
        let reference = &rest[idx + "/manifests/".len()..];
        if !valid_name(name) || !valid_reference(reference) {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "NAME_INVALID",
                reference,
            ));
        }
        let action = if matches!(method, Method::PUT | Method::DELETE) {
            accounts::Action::Write
        } else {
            accounts::Action::Read
        };
        if let Some(resp) = authorize_or_forbidden(&authz, action, name) {
            return Ok(resp);
        }
        return match method {
            Method::DELETE => {
                let (repo, reference) = (name.to_string(), reference.to_string());
                store_blocking_locked(&store, "a manifest delete", move |store| {
                    delete_manifest(store, &repo, &reference)
                })
                .await
            }
            Method::PUT => {
                let ctype = req
                    .headers()
                    .get(hyper::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(DEFAULT_MANIFEST_TYPE)
                    .to_string();
                // Capped, because the authorization below is per referenced digest and
                // runs while holding the store lock: an unbounded body would be an
                // unbounded amount of work a single write-scoped caller can ask for.
                match collect_capped(req, MAX_MANIFEST_BYTES).await {
                    // Every digest this manifest names has to be one the caller may
                    // already read; otherwise write access to one repository would be a
                    // way to pull anything whose digest you can guess or overhear.
                    // Checked under the store lock, inside `put_manifest`.
                    Ok(body) => {
                        let (repo, reference) = (name.to_string(), reference.to_string());
                        blocking_locked(&store, &authz, "a manifest push", move |store, authz| {
                            put_manifest(authz, store, &repo, &reference, &ctype, &body)
                        })
                        .await
                    }
                    // A body that failed mid-read lands here too; it gets the same answer
                    // because there is no longer a connection to give it a better one.
                    Err(_) => Ok(error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "MANIFEST_INVALID",
                        reference,
                    )),
                }
            }
            Method::GET | Method::HEAD => {
                let head = method == Method::HEAD;
                // A tag lives in the repository, so it is already scoped; a digest
                // reference is not, and gets the same treatment as a blob — a manifest
                // read by digest is how one would otherwise enumerate another repo's
                // layers.
                let (repo, wanted) = (name.to_string(), reference.to_string());
                let local = blocking(&store, &authz, "a manifest read", move |store, authz| {
                    let scoped = match wanted.strip_prefix("sha256:") {
                        Some(hex) => readable_through(authz, store, &repo, hex),
                        None => true,
                    };
                    if scoped {
                        get_manifest(store, &repo, &wanted, head)
                    } else {
                        Ok(error_response(
                            StatusCode::NOT_FOUND,
                            "MANIFEST_UNKNOWN",
                            &wanted,
                        ))
                    }
                })
                .await?;
                if local.status() == StatusCode::NOT_FOUND && !state.upstreams.is_empty() {
                    relay::get_manifest(&state, name, reference, head).await
                } else {
                    Ok(local)
                }
            }
            _ => Ok(error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "",
            )),
        };
    }

    // <name>/tags/list — best-effort tag listing (not used by the pull path).
    if let Some(name) = rest.strip_suffix("/tags/list")
        && valid_name(name)
    {
        if let Some(resp) = authorize_or_forbidden(&authz, accounts::Action::Read, name) {
            return Ok(resp);
        }
        return list_tags(&store, name);
    }

    Ok(error_response(StatusCode::NOT_FOUND, "NOT_FOUND", &path))
}

/// POST /v2/<name>/blobs/uploads/ — open an upload session (an empty temp file).
fn start_upload(store: &Store, name: &str) -> Result<Response<Body>> {
    // The counter keeps ids unique within a process; the random tail keeps them
    // unguessable, so one client cannot append to another's in-flight upload by
    // enumerating session ids.
    let id = format!(
        "{}-{}-{}",
        std::process::id(),
        store.next_upload.fetch_add(1, Ordering::Relaxed),
        accounts::random_token(16),
    );
    // The binding first, the session second: `upload_is_for` fails closed, so a session
    // file that existed before its binding would be a session nothing could finish — and,
    // worse, the gc's orphaned-binding sweep keys on "a binding whose session is absent".
    // Written with `create_new` so a colliding id is an error rather than an overwrite of
    // somebody else's session, and owner-only from creation.
    //
    // Remember which repository this session was authorized for: the caller is checked
    // against `name` at every step, so a session started in a repo the caller may write
    // must not be finishable into one it may not.
    create_private(store, &store.upload_owner_path(&id), name.as_bytes())
        .context("recording the upload's repository")?;
    create_private(store, &store.upload_path(&id), b"").context("creating the upload file")?;
    accepted_upload(name, &id, 0)
}

/// Whether `id` is an upload session opened for `name`.
///
/// Fails closed: this is the check that keeps a session from being finished into a
/// repository it was not opened in, and an authorization question whose answer on a read
/// error is "yes" is not a check. A binding that cannot be read — absent, unreadable,
/// truncated — therefore means "no", and the client re-POSTs the session, which is what
/// every OCI client already does with a `BLOB_UPLOAD_UNKNOWN`. `start_upload` writes the
/// binding before the session, so there is no window in which a live session has none.
fn upload_is_for(store: &Store, id: &str, name: &str) -> bool {
    owner_is(&store.upload_owner_path(id), name)
}

fn owner_is(owner: &At<'_>, name: &str) -> bool {
    owner
        .read()
        .is_ok_and(|recorded| recorded == name.as_bytes())
}

/// The repository binding of `session`, in the `uploads/` it is held in.
fn owner_of(session: &vk_fs::Held) -> At<'_> {
    session.dir().at("owners").join(session.name())
}

/// What [`lock_upload`] found of an upload session.
enum UploadSession {
    /// The session's file, opened for appending and held under an exclusive `flock` until
    /// it is dropped.
    Held(vk_fs::LockFile, vk_fs::Held),
    /// Another request holds it: a PATCH appending, or a finalization verifying and
    /// promoting it.
    Busy,
    /// Never opened, refused or finished.
    Gone,
}

/// Lock upload session `id`, without waiting: what every write to a session and its
/// finalization go through, so a PATCH cannot change the bytes [`finish_upload`] is
/// verifying or has just promoted.
///
/// Waiting for a large blob to finish would tie up a blocking thread. The protocol
/// orders requests within a session, so finding it locked is a client bug, not a queue.
///
/// The lock is taken on the descriptor, and a descriptor outlives a rename: one opened
/// before the session was promoted would point at the blob it became. So once the lock is
/// held, the descriptor is still the session only if the inode at the session's path is the
/// one it opened; a finished session's path is gone, or names another session.
fn lock_upload(store: &Store, id: &str) -> Result<UploadSession> {
    use std::os::unix::io::AsRawFd;
    let path = match store.upload_path(id).pin_parent() {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(UploadSession::Gone),
        Err(e) => return Err(e).with_context(|| format!("opening the upload {id}")),
    };
    let file = match path.open_with(vk_fs::Open::new().append()) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(UploadSession::Gone),
        Err(e) => return Err(e).with_context(|| format!("opening {path}")),
    };
    #[cfg(test)]
    upload_hooks::opened(id);
    // SAFETY: the fd is owned by `file`, which outlives the lock; flock returns 0 or
    // -1/errno and, with `LOCK_NB`, fails with `EWOULDBLOCK` rather than waiting.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(UploadSession::Busy);
        }
        return Err(e).with_context(|| format!("locking {path}"));
    }
    let file = vk_fs::LockFile::new(file);
    let live = path
        .binds(&*file)
        .with_context(|| format!("reading {path}"))?;
    Ok(if live {
        UploadSession::Held(file, path)
    } else {
        UploadSession::Gone
    })
}

/// How long a body in `uploads/` this user cannot open is left, however short a gc's grace: a
/// request of its owner's may be writing it still.
const UNREADABLE_GRACE: Duration = Duration::from_secs(86_400);

/// What [`lock_idle_session`] found of a file of `uploads/`.
enum IdleUpload {
    Locked(vk_fs::LockFile),
    /// A request holds it, or it is gone.
    Taken,
    /// Another user's, whose lock this one cannot look at.
    Unreadable,
}

/// Whether `e` is a refusal by the file's or its directory's mode.
fn is_denied(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// Lock the file `upload` of `uploads/` for a gc, without waiting: the gc has the store lock,
/// which a finalization waits for with its session locked.
fn lock_idle_session(upload: &At<'_>) -> Result<IdleUpload> {
    use std::os::unix::io::AsRawFd;
    let file = match upload.open() {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(IdleUpload::Taken),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Ok(IdleUpload::Unreadable);
        }
        Err(e) => return Err(e).with_context(|| format!("opening {upload}")),
    };
    // SAFETY: the fd is owned by `file`, open for the call; LOCK_NB never waits.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(IdleUpload::Locked(vk_fs::LockFile::new(file)));
    }
    match std::io::Error::last_os_error() {
        e if e.kind() == std::io::ErrorKind::WouldBlock => Ok(IdleUpload::Taken),
        e => Err(e).with_context(|| format!("locking {upload}")),
    }
}

/// The refusal for a session [`lock_upload`] did not hand over. A busy session is
/// `BLOB_UPLOAD_INVALID`, not `BLOB_UPLOAD_UNKNOWN`: the session exists, and saying it does
/// not would send the client to a fresh one while its first may still be finalized; what it
/// did wrong is overlap two requests on one upload, which the spec's sequential chunks forbid.
fn upload_refused(session: UploadSession, id: &str) -> Response<Body> {
    match session {
        UploadSession::Busy => error_response(
            StatusCode::BAD_REQUEST,
            "BLOB_UPLOAD_INVALID",
            &format!("upload {id} is busy with another request"),
        ),
        _ => error_response(StatusCode::NOT_FOUND, "BLOB_UPLOAD_UNKNOWN", id),
    }
}

/// A hook a test sets on an upload id: when [`lock_upload`] has opened that session, it says
/// so and waits for the test's go before trying the lock, so the test can put a
/// finalization in between.
#[cfg(test)]
mod upload_hooks {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender};

    type Hook = (String, Sender<()>, Receiver<()>);
    static OPENED: Mutex<Vec<Hook>> = Mutex::new(Vec::new());

    pub(super) fn on_opened(id: &str, opened: Sender<()>, go: Receiver<()>) {
        OPENED.lock().unwrap().push((id.to_string(), opened, go));
    }

    pub(super) fn opened(id: &str) {
        let hook = {
            let mut hooks = OPENED.lock().unwrap();
            let i = hooks.iter().position(|(h, _, _)| h == id);
            i.map(|i| hooks.swap_remove(i))
        };
        if let Some((_, opened, go)) = hook {
            let _ = opened.send(());
            let _ = go.recv();
        }
    }
}

/// A PATCH or PUT body staged on disk beside its session. An interruption during receipt
/// leaves the session untouched, so retrying cannot duplicate part of a chunk. On drop,
/// the staging guard attempts to remove the file.
struct StagedBody {
    staging: staging::Staging,
    /// sha256 hex of the body, if it was hashed on the way in.
    sha256: Option<String>,
}

/// Stream the body to disk, hashing it if `hash` is set. An empty body returns `None`,
/// as when a PUT finishes an upload after the last PATCH. The client chooses the chunk
/// size, up to the whole blob, so staging must use bounded memory.
async fn stage_body<B>(store: &Store, body: B, hash: bool) -> Result<Option<StagedBody>>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    use tokio::io::AsyncWriteExt;

    if body.is_end_stream() {
        return Ok(None);
    }
    let (path, file) = store.stage_file()?;
    let staging = staging::Staging::new(path);
    let mut file = tokio::fs::File::from_std(file);
    // Available disk space limits staging. Blob request bodies have no configured byte cap.
    let drained = if hash {
        staging::drain_into(&mut file, body, u64::MAX)
            .await
            .map(|(len, hex)| (len, Some(hex)))
    } else {
        staging::copy_into(&mut file, body, u64::MAX)
            .await
            .map(|len| (len, None))
    };
    // Flush even after a drain error so pending writes finish before cleanup.
    let flushed = file.flush().await;
    drop(file);
    let (len, sha256) = match drained {
        Ok(d) => d,
        Err(staging::DrainError::Failed(e)) => return Err(e.context("receiving an upload")),
        // The saturating byte count cannot exceed u64::MAX.
        Err(staging::DrainError::OverCap) => bail!("an upload body overflowed its byte count"),
    };
    flushed.context("flushing the upload staging file")?;
    // A body of unknown length that yields no data also counts as empty.
    Ok((len > 0).then_some(StagedBody { staging, sha256 }))
}

struct AppendError {
    error: anyhow::Error,
    /// Rollback failed, so the session may contain part of the chunk.
    partial: bool,
}

/// Append under the session lock. On error, attempt to restore the original length
/// before releasing the lock so the client can resend the chunk.
fn append_to_upload(
    session: &mut vk_fs::LockFile,
    src: &mut impl std::io::Read,
) -> std::result::Result<(), AppendError> {
    use std::io::Write;

    let before = session
        .metadata()
        .map_err(|e| AppendError {
            error: anyhow::Error::from(e).context("reading the upload's size"),
            partial: false,
        })?
        .len();
    let mut chunk = chunks::CHUNKS.take();
    let appended = (|| {
        while chunk.fill(src).context("reading the staged chunk")? > 0 {
            session
                .write_all(chunk.as_ref())
                .context("appending to the upload")?;
        }
        Ok(())
    })();
    appended.map_err(|error| AppendError {
        error,
        partial: session.set_len(before).is_err(),
    })
}

/// Append a staged body. If rollback fails, invalidate the session so a retry cannot
/// duplicate bytes from a partial append.
fn append_staged(
    upload: &vk_fs::Held,
    session: &mut vk_fs::LockFile,
    body: &StagedBody,
) -> Result<()> {
    let path = body.staging.path();
    let mut src = path.open().with_context(|| format!("opening {path}"))?;
    append_to_upload(session, &mut src).map_err(|e| {
        if e.partial {
            remove_upload(upload, session);
        }
        e.error
    })
}

/// Remove the upload session `upload`, locked as `session`, and its repository binding, where
/// they were opened: a session promoted has left its binding alone, and one put at its name
/// since keeps its own.
fn remove_upload(upload: &vk_fs::Held, session: &vk_fs::LockFile) {
    if upload.binds(&**session).unwrap_or(false) {
        let _ = upload.unlink();
    }
    if !upload.exists().unwrap_or(true) {
        let _ = owner_of(upload).unlink();
    }
}

/// sha256 hex of the file `path`, streamed.
fn sha256_file(path: &vk_fs::Held) -> Result<String> {
    let mut f = path.open().with_context(|| format!("opening {path}"))?;
    let mut hasher = Sha256::new();
    let mut chunk = chunks::CHUNKS.take();
    while chunk
        .fill(&mut f)
        .with_context(|| format!("reading {path}"))?
        > 0
    {
        hasher.update(&chunk);
    }
    Ok(hex_of(&hasher.finalize()))
}

/// The refusal for a PATCH or PUT naming an upload `name` has no session `id` for. It
/// needs nothing from the request body, so [`route`] answers with it before staging one.
fn upload_unknown(store: &Store, name: &str, id: &str) -> Option<Response<Body>> {
    if !valid_upload_id(id) {
        return Some(error_response(
            StatusCode::BAD_REQUEST,
            "BLOB_UPLOAD_INVALID",
            id,
        ));
    }
    if !upload_is_for(store, id, name) {
        return Some(error_response(
            StatusCode::NOT_FOUND,
            "BLOB_UPLOAD_UNKNOWN",
            id,
        ));
    }
    None
}

/// Return the finalization digest or reject a malformed ID, a missing or malformed
/// query digest, or an ID unbound to the repository.
fn upload_to_finish(
    store: &Store,
    name: &str,
    id: &str,
    query: &str,
) -> std::result::Result<String, Box<Response<Body>>> {
    if !valid_upload_id(id) {
        return Err(Box::new(error_response(
            StatusCode::BAD_REQUEST,
            "BLOB_UPLOAD_INVALID",
            id,
        )));
    }
    let Some(digest) = query_param(query, "digest") else {
        return Err(Box::new(error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            "missing digest",
        )));
    };
    if !valid_digest(&digest) {
        return Err(Box::new(error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            &digest,
        )));
    }
    match upload_unknown(store, name, id) {
        Some(refusal) => Err(Box::new(refusal)),
        None => Ok(digest),
    }
}

/// PATCH /v2/<name>/blobs/uploads/<id> — append a chunk to the session file, under the
/// session's lock ([`lock_upload`]). Runs on the blocking pool: the chunk is copied from
/// its staging file.
fn patch_upload(
    store: &Store,
    name: &str,
    id: &str,
    body: Option<StagedBody>,
) -> Result<Response<Body>> {
    if let Some(refusal) = upload_unknown(store, name, id) {
        return Ok(refusal);
    }
    let (mut f, upload) = match lock_upload(store, id)? {
        UploadSession::Held(f, upload) => (f, upload),
        refused => return Ok(upload_refused(refused, id)),
    };
    if let Some(body) = &body {
        append_staged(&upload, &mut f, body)?;
    }
    let size = f.metadata()?.len();
    accepted_upload(name, id, size)
}

/// PUT /v2/<name>/blobs/uploads/<id>?digest=<d>. Append the final chunk or use the
/// staged body directly for an empty session. Verify the digest of the canonical bytes
/// before installing the blob in the repository that opened the session.
///
/// Store a verified `Content-Encoding: zstd` frame verbatim. For raw uploads, skip
/// recognized compressed formats and keep zstd output only when smaller. A raw upload
/// in a compressed format is already canonical.
///
/// File hashing and compression stream under the session lock on the blocking pool.
/// Hold [`Store::lock_shared`] from the binding recheck through blob installation,
/// membership and session cleanup so `gc` cannot sweep an unreferenced blob in between.
///
/// Hashing, compression and store-lock errors roll back the final chunk for retry.
/// A failed rollback invalidates the session. A failed installation consumes a session
/// that held the blob, but a session whose blob came from the staged body can be retried.
fn finish_upload(
    store: &Store,
    name: &str,
    id: &str,
    query: &str,
    body: Option<StagedBody>,
    body_is_zstd: bool,
) -> Result<Response<Body>> {
    let digest = match upload_to_finish(store, name, id, query) {
        Ok(digest) => digest,
        Err(refusal) => return Ok(*refusal),
    };
    // Sealed from here: held until the session is promoted or dropped, so no PATCH writes
    // between the hash and the rename, nor through a descriptor into the promoted blob.
    // A busy session is refused, not waited for, as a PATCH is (see `lock_upload`): a second
    // finalization of one session would otherwise park a thread for the whole of the first.
    let (mut session, upload) = match lock_upload(store, id)? {
        UploadSession::Held(f, upload) => (f, upload),
        refused => return Ok(upload_refused(refused, id)),
    };
    let hex = digest.trim_start_matches("sha256:").to_string();

    // In an empty session, the staged body is the whole blob. Use it directly and reuse
    // its digest if available. In a nonempty session, the body is the final chunk.
    let before = session
        .metadata()
        .context("reading the upload's size")?
        .len();
    let mut hashed_already = None;
    let mut appended = false;
    // Whether the blob is the session file rather than the staged body.
    let mut in_session = true;
    let whole = match &body {
        Some(staged) if before == 0 => {
            hashed_already = staged.sha256.clone();
            in_session = false;
            staged.staging.path().clone()
        }
        Some(staged) => {
            append_staged(&upload, &mut session, staged).context("appending the final chunk")?;
            appended = true;
            upload.clone()
        }
        None => upload.clone(),
    };
    // Undo the final append before a retry can duplicate it. Invalidate the session
    // if rollback fails.
    let unappend = |session: &vk_fs::LockFile| {
        if appended && session.set_len(before).is_err() {
            remove_upload(&upload, session);
        }
    };

    // Check the digest against the canonical bytes before anything is promoted: the store
    // is content-addressed, so a blob filed under a digest it does not hash to is a lie
    // every later pull repeats. A zstd upload is hashed by streaming its decode
    // ([`hash_zstd_frame`]) rather than reading the canonical form into memory — the frame
    // is client-controlled and expands without bound, so materialising it is a one-request
    // memory exhaustion. A raw upload *is* its canonical form.
    let hashed = if body_is_zstd {
        whole
            .open()
            .with_context(|| format!("opening {whole}"))
            .and_then(|f| hash_zstd_frame(f, &whole))
            .map(|frame| frame.map(|(hex, _)| hex))
    } else if hashed_already.is_some() {
        Ok(hashed_already)
    } else {
        sha256_file(&whole).map(Some)
    };
    let hashed = match hashed {
        Ok(hashed) => hashed,
        Err(e) => {
            unappend(&session);
            return Err(e);
        }
    };
    // A frame this server will not store, or bytes that hash to something else: either way
    // the client's request is wrong, not this server, so it is a 400 rather than a 500 —
    // and the session goes, so a retry cannot append onto a body already found bad.
    if hashed.as_deref() != Some(hex.as_str()) {
        remove_upload(&upload, &session);
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            &format!("the uploaded bytes are not a storable frame hashing to {digest}"),
        ));
    }

    // Choose the storage form before taking the store lock. Keep a verified zstd frame
    // verbatim. For raw bytes, skip compression on recognized formats, including
    // compressed-digest chunks in those formats. Keep zstd output only if it saves space.
    let staged = if body_is_zstd {
        StagedBlob {
            install: whole.clone(),
            discard: None,
            zstd: true,
        }
    } else {
        match store.stage_promotion(&hex, &whole) {
            Ok(staged) => staged,
            Err(e) => {
                unappend(&session);
                return Err(e);
            }
        }
    };
    // shared store lock for the promotion (vs. an exclusive gc); see lock_shared.
    let _lock = match store.lock_shared() {
        Ok(lock) => lock,
        Err(e) => {
            // Remove any compressed copy. The body guard cleans up the request file.
            staged.drop_copy();
            unappend(&session);
            return Err(e);
        }
    };
    // Recheck the binding under the store lock. An intervening idle-session sweep
    // removes both the session and its binding.
    if !owner_is(&owner_of(&upload), name) {
        staged.discard();
        remove_upload(&upload, &session);
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "BLOB_UPLOAD_UNKNOWN",
            id,
        ));
    }
    // Promotion reuses either stored form. Record membership only after the verified
    // blob is installed in the shared store.
    let published = store
        .promote_staged(&hex, staged)
        .and_then(|()| store.record_blob(name, &hex));
    // Promotion consumes its files even when it fails, so a session that held the blob is
    // gone either way. An empty one whose blob was the staged body outlives a failure.
    if published.is_ok() || in_session {
        remove_upload(&upload, &session);
    }
    published?;

    Response::builder()
        .status(StatusCode::CREATED)
        .header("Location", format!("/v2/{name}/blobs/{digest}"))
        .header("Docker-Content-Digest", digest)
        .header(hyper::header::CONTENT_LENGTH, "0")
        .body(body_of(Bytes::new()))
        .map_err(Into::into)
}

/// GET/HEAD /v2/<name>/blobs/<digest>. The digest names the *canonical* bytes. An
/// identity blob is served verbatim. A zstd-stored blob is served verbatim (with
/// `Content-Encoding: zstd`) when the client accepts zstd, else decompressed — so a
/// plain OCI client always gets the canonical bytes and can verify the digest. Both forms
/// carry `Vary: Accept-Encoding` so caches can distinguish them.
pub(crate) fn get_blob(
    store: &Store,
    digest: &str,
    head: bool,
    accept_zstd: bool,
) -> Result<Response<Body>> {
    serve_blob(store, digest, head, Some(accept_zstd), head)
}

/// [`get_blob`], with whether a HEAD counts as a use of the blob left to the caller: a
/// plain file's `HEAD` is an existence check, not a pusher about to reference the blob.
/// Pass `None` for `accept_zstd` to skip encoding negotiation and serve the canonical
/// bytes without `Vary`.
pub(crate) fn serve_blob(
    store: &Store,
    digest: &str,
    head: bool,
    accept_zstd: Option<bool>,
    record_use: bool,
) -> Result<Response<Body>> {
    let hex = digest.trim_start_matches("sha256:");
    let Some((path, is_zstd)) = store.find_blob(hex) else {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "BLOB_UNKNOWN",
            digest,
        ));
    };
    // A HEAD hit is a remote pusher's dedup probe — about to reference this blob
    // without re-uploading it. Record the use for the gc sweep.
    if record_use {
        touch(&path);
    }

    let builder = Response::builder()
        .status(StatusCode::OK)
        .header("Docker-Content-Digest", digest)
        .header(hyper::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(hyper::header::CONTENT_TYPE, "application/octet-stream");

    // The wire length, and what the body has to produce to match it: the stored frame
    // verbatim when the client takes zstd, the canonical bytes otherwise. Both are known
    // without reading the blob — a zstd frame carries its decompressed size in the header
    // — so `Content-Length` is exact on a streamed response, as a HEAD needs it to be.
    let serve_frame = is_zstd && accept_zstd == Some(true);
    let decode = is_zstd && !serve_frame;
    let builder = if serve_frame {
        builder.header(hyper::header::CONTENT_ENCODING, "zstd")
    } else {
        builder
    };
    let builder = if is_zstd && accept_zstd.is_some() {
        builder.header(hyper::header::VARY, "Accept-Encoding")
    } else {
        builder
    };
    // Opened once, and the length taken from that same descriptor rather than from the path again:
    // a `gc` can unlink the stored form, and a re-push can rename a different encoding of the same
    // content over it, between two resolutions of one path. The fd also pins the inode for the
    // whole response — every writer here reaches a blob path by `rename`, never by truncating in
    // place, so an in-flight stream keeps serving what it opened even once `gc` has swept the name.
    let mut file = path
        .open()
        .with_context(|| format!("opening {}", path.display()))?;
    let len = if decode {
        zstd_canonical_len(&mut file)
            .with_context(|| format!("measuring the stored blob {digest}"))?
    } else {
        file.metadata()
            .with_context(|| format!("stat {}", path.display()))?
            .len()
    };
    let builder = builder.header(hyper::header::CONTENT_LENGTH, len.to_string());
    if head {
        return builder.body(body_of(Bytes::new())).map_err(Into::into);
    }

    // Streamed, never read whole: a layer can be gigabytes, and one buffered per
    // in-flight request is how a registry runs its host out of memory. The decode for a
    // client that does not accept zstd runs on the blocking pool as the body streams.
    let body = if decode {
        stream_body(
            zctx::decoder(file).context("opening a stored blob")?,
            digest,
        )
    } else {
        stream_body(file, digest)
    };
    builder.body(body).map_err(Into::into)
}

/// PUT /v2/<name>/manifests/<tag|digest> — store the manifest bytes (content
/// addressed) + its Content-Type sidecar, and point the tag at it (if a tag).
///
/// The membership check on the referenced digests happens here, inside the same shared
/// lock as the write: checking it outside would leave a window for a `gc` to sweep a
/// layer between "the caller may reference this" and the manifest that references it.
fn put_manifest(
    authz: &Authz<'_>,
    store: &Store,
    name: &str,
    reference: &str,
    ctype: &str,
    body: &[u8],
) -> Result<Response<Body>> {
    // A digest reference that does not match the body is the client's error, not this
    // server's, so it is the spec's 400 rather than `handle`'s JSON 500.
    if reference.starts_with("sha256:") && reference != format!("sha256:{}", sha256_hex_raw(body)) {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            &format!("the manifest body does not hash to {reference}"),
        ));
    }
    if !is_json_object(body) {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "MANIFEST_INVALID",
            "the manifest body is not a JSON object",
        ));
    }
    // In every mode, before the membership check, which reads canonical digests only: one
    // it skipped would go unchecked to a client that reads it less strictly.
    if let Some(why) = non_canonical_descriptor(body) {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            &why,
        ));
    }
    // shared store lock for the write (vs. an exclusive gc); see lock_shared.
    let _lock = store.lock_shared()?;
    match authorize_and_mount_manifest_blobs(authz, store, name, body)? {
        Mount::Done => {}
        Mount::Unreadable(hex) => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "MANIFEST_BLOB_UNKNOWN",
                &format!("sha256:{hex}"),
            ));
        }
        Mount::TooManyReferences => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "MANIFEST_INVALID",
                &format!("over {MAX_MANIFEST_REFERENCES} referenced digests"),
            ));
        }
    }
    let digest = store.put_manifest(name, reference, ctype, body)?;
    Response::builder()
        .status(StatusCode::CREATED)
        .header("Location", format!("/v2/{name}/manifests/{digest}"))
        .header("Docker-Content-Digest", &digest)
        .body(body_of(Bytes::new()))
        .map_err(Into::into)
}

/// DELETE /v2/<name>/manifests/<tag|digest>: 202 once dropped, 404 when there was nothing.
/// Never relayed: an upstream's copy is not this registry's to delete.
fn delete_manifest(store: &Store, name: &str, reference: &str) -> Result<Response<Body>> {
    if !store.delete_manifest(name, reference)? {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            reference,
        ));
    }
    Response::builder()
        .status(StatusCode::ACCEPTED)
        .body(body_of(Bytes::new()))
        .map_err(Into::into)
}

/// GET/HEAD /v2/<name>/manifests/<tag|digest>.
pub(crate) fn get_manifest(
    store: &Store,
    name: &str,
    reference: &str,
    head: bool,
) -> Result<Response<Body>> {
    let Some((digest, data, ctype)) = store.get_manifest(name, reference)? else {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "MANIFEST_UNKNOWN",
            reference,
        ));
    };
    let len = data.len();
    Response::builder()
        .status(StatusCode::OK)
        .header("Docker-Content-Digest", &digest)
        .header(hyper::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(hyper::header::CONTENT_TYPE, &ctype)
        .header(hyper::header::CONTENT_LENGTH, len.to_string())
        .body(body_of(if head {
            Bytes::new()
        } else {
            Bytes::from(data)
        }))
        .map_err(Into::into)
}

/// GET /v2/<name>/tags/list.
fn list_tags(store: &Store, name: &str) -> Result<Response<Body>> {
    let tags = store.list_tags(name);
    let body = serde_json::json!({ "name": name, "tags": tags }).to_string();
    Response::builder()
        .status(StatusCode::OK)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(body_of(Bytes::from(body)))
        .map_err(Into::into)
}

/// A 202 Accepted upload-progress response (POST/PATCH), carrying the session
/// Location the client uses for the next request.
fn accepted_upload(name: &str, id: &str, size: u64) -> Result<Response<Body>> {
    let range_end = size.saturating_sub(1);
    Response::builder()
        .status(StatusCode::ACCEPTED)
        .header("Location", format!("/v2/{name}/blobs/uploads/{id}"))
        .header("Range", format!("0-{range_end}"))
        .header("Docker-Upload-UUID", id)
        .header(hyper::header::CONTENT_LENGTH, "0")
        .body(body_of(Bytes::new()))
        .map_err(Into::into)
}

/// An OCI error response: the documented `{ "errors": [ { code, message } ] }` body.
pub(crate) fn error_response(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let body =
        serde_json::json!({ "errors": [ { "code": code, "message": message } ] }).to_string();
    Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "application/json")
        // `message` echoes caller-supplied bytes (a path, a reference) on every `/v2` error,
        // from the origin that also serves `/browse`; one header here covers all of them.
        .header(hyper::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body_of(Bytes::from(body)))
        .expect("building an error response")
}

/// The 401 an unauthenticated protected request gets. `challenge` is the whole
/// `WWW-Authenticate` value, and it is load-bearing rather than decoration: an OCI client
/// that probes `/v2/` and gets a 401 without it concludes no credential is wanted and then
/// fails on the real blob requests (see `route`'s auth gate).
pub(crate) fn unauthorized(challenge: &'static str, message: &str) -> Response<Body> {
    let mut response = error_response(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", message);
    response.headers_mut().insert(
        hyper::header::WWW_AUTHENTICATE,
        hyper::header::HeaderValue::from_static(challenge),
    );
    response
}

/// Which authorization model this request is being served under — built from
/// `ServerState::auth`, so "which model" is never inferred from whether a principal turned
/// up. Passing this rather than an `Option<Principal>` keeps [`authorize_or_forbidden`]
/// from having to read "no principal" as "allow"; in accounts mode a request without one
/// is refused before this is built, and a future path that reached here without one is a
/// refusal rather than a check silently skipped.
pub(crate) enum Authz<'a> {
    /// Shared-secret (or open) mode: the single gate at the top of `route` is the whole
    /// authorization model, and there is nothing per-repo to check.
    NoScopes,
    Accounts(&'a accounts::Principal),
    /// A hub token, in either mode: its grants are the whole of what it may do.
    Token(&'a vk_hub_proto::token::Claims),
}

impl Authz<'_> {
    /// Whether this caller may read `repo`.
    fn may_read(&self, repo: &str) -> bool {
        self.may(accounts::Action::Read, repo)
    }

    /// Whether this caller may do `action` on `repo`.
    fn may(&self, action: accounts::Action, repo: &str) -> bool {
        match self {
            Authz::NoScopes => true,
            Authz::Accounts(p) => accounts::authorize(p, action, repo),
            Authz::Token(claims) => claims.allows_repo(
                repo,
                match action {
                    accounts::Action::Read => vk_hub_proto::token::RepoRight::Read,
                    accounts::Action::Write => vk_hub_proto::token::RepoRight::Write,
                },
            ),
        }
    }
}

/// An [`Authz`] held by value, for work handed to the blocking pool.
enum OwnedAuthz {
    NoScopes,
    Accounts(accounts::Principal),
    Token(Box<vk_hub_proto::token::Claims>),
}

impl OwnedAuthz {
    fn of(authz: &Authz<'_>) -> Self {
        match authz {
            Authz::NoScopes => OwnedAuthz::NoScopes,
            Authz::Accounts(p) => OwnedAuthz::Accounts((*p).clone()),
            Authz::Token(c) => OwnedAuthz::Token(Box::new((*c).clone())),
        }
    }

    fn authz(&self) -> Authz<'_> {
        match self {
            OwnedAuthz::NoScopes => Authz::NoScopes,
            OwnedAuthz::Accounts(p) => Authz::Accounts(p),
            OwnedAuthz::Token(c) => Authz::Token(c),
        }
    }
}

/// Run `f` on the blocking pool with the store and the caller's authorization.
/// Membership lookups, repository walks and store lock waits would otherwise
/// stall other connections on the same Tokio worker. `what` identifies the work
/// if the task panics or runtime shutdown cancels it.
pub(crate) async fn blocking<T, F>(
    store: &Arc<Store>,
    authz: &Authz<'_>,
    what: &'static str,
    f: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&Store, &Authz<'_>) -> Result<T> + Send + 'static,
{
    let owned = OwnedAuthz::of(authz);
    store_blocking(store, what, move |store| f(store, &owned.authz())).await
}

/// [`blocking`] with a [`LOCK_WAITERS`] slot held for the duration of the work.
pub(crate) async fn blocking_locked<T, F>(
    store: &Arc<Store>,
    authz: &Authz<'_>,
    what: &'static str,
    f: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&Store, &Authz<'_>) -> Result<T> + Send + 'static,
{
    let owned = OwnedAuthz::of(authz);
    store_blocking_locked(store, what, move |store| f(store, &owned.authz())).await
}

/// [`blocking`] for work that needs no authorization.
pub(crate) async fn store_blocking<T, F>(store: &Arc<Store>, what: &'static str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&Store) -> Result<T> + Send + 'static,
{
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || f(&store))
        .await
        .with_context(|| format!("{what} did not complete"))?
}

/// [`blocking_locked`] for work that needs no authorization.
pub(crate) async fn store_blocking_locked<T, F>(
    store: &Arc<Store>,
    what: &'static str,
    f: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&Store) -> Result<T> + Send + 'static,
{
    let waiter = store.lock_waiter().await?;
    store_blocking(store, what, move |store| {
        let _waiter = waiter;
        f(store)
    })
    .await
}

/// Whether `hex` may be read through repository `name` by this caller.
///
/// The store is one content-addressed pool, so holding a digest is not an entitlement to
/// it: the blob has to be a member of `name`. The second clause is what keeps that from
/// being needlessly strict — if the caller may read *some* repository that holds the
/// blob, it could fetch the same bytes there, so serving them here discloses nothing new
/// and cross-repo dedup keeps working. In shared-secret mode every repo is readable, so
/// no read is ever refused that was served before.
///
/// Scoped reads check the local blob record first, then the manifest record on a miss.
/// On a miss in both, hub tokens search their granted trees. Accounts search readable
/// repositories only if the blob pool holds the digest (see DESIGN.md).
pub(crate) fn readable_through(authz: &Authz<'_>, store: &Store, name: &str, hex: &str) -> bool {
    // Shared-secret (or open) mode has no per-repo scopes to enforce: every repository is
    // readable, so this is unconditionally true and no read is refused that was not
    // refused before.
    if matches!(authz, Authz::NoScopes) {
        return true;
    }
    if store.repo_has_blob(name, hex) || store.repo_has_manifest(name, hex) {
        return true;
    }
    // A push probes for new blobs before uploading them. Checking the compressed and
    // identity paths rules out an absent digest without searching any repositories.
    // As in `authorize_and_mount_manifest_blobs`, users and API keys can infer pool
    // membership from `HEAD` timing. Hub tokens always search within their grants.
    if !matches!(authz, Authz::Token(_)) && store.find_blob(hex).is_none() {
        return false;
    }
    let readable = |r: &str| r != name && authz.may_read(r);
    lookup_trees(authz)
        .iter()
        .any(|tree| store.tree_holds(tree, hex, &readable))
}

/// Repository trees in cross-repository lookup order.
///
/// A hub token can read each read grant's `<prefix>` and `files/<prefix>` and their
/// descendants ([`vk_hub_proto::token::Grant::allows_repo`]). Searching those trees
/// skips unrelated repositories.
///
/// Account lookups search `files/` last. An image hit skips thousands of plain-file
/// compiler-cache directories. A miss still checks readable repositories there.
fn lookup_trees(authz: &Authz<'_>) -> Vec<RepoTree> {
    let Authz::Token(claims) = authz else {
        return vec![RepoTree::OutsideFiles, RepoTree::Files];
    };
    let read: Vec<&str> = claims
        .grants
        .iter()
        .filter(|g| g.read)
        .map(|g| g.prefix.as_str())
        .collect();
    let roots: Vec<String> = read
        .iter()
        .map(|p| p.to_string())
        .chain(
            read.iter()
                .map(|p| format!("{}/{p}", vk_hub_proto::token::FILES_REPO)),
        )
        // Descendants inherit an invalid root's reserved components or excess depth.
        .filter(|r| valid_name(r))
        .collect();
    // An ancestor covers nested roots. Keep only the first copy of an identical root.
    let mut trees: Vec<RepoTree> = Vec::new();
    for (i, root) in roots.iter().enumerate() {
        let covered = roots
            .iter()
            .enumerate()
            .any(|(j, other)| vk_hub_proto::token::under(other, root) && (other != root || j < i));
        if !covered {
            trees.push(RepoTree::Under(root.clone()));
        }
    }
    trees
}

/// Other readable repositories with membership directories, in [`lookup_trees`] order. A
/// manifest push reuses this list across layers so each digest check probes only readable
/// repositories without walking `repos/` again.
fn readable_repos(authz: &Authz<'_>, store: &Store, name: &str) -> Vec<String> {
    lookup_trees(authz)
        .iter()
        .flat_map(|tree| store.member_repo_names(tree))
        .filter(|r| r != name && authz.may_read(r))
        .collect()
}

/// What [`authorize_and_mount_manifest_blobs`] decided about a manifest's references.
enum Mount {
    /// Every referenced digest was readable by the caller; membership is now recorded in
    /// this repository for the ones that were not already members of it.
    Done,
    /// This digest is readable by the caller nowhere, so the manifest is refused. It is
    /// the first such digest in the manifest's own order, which is the one a client
    /// author reading the error will look for.
    Unreadable(String),
    /// More distinct references than [`MAX_MANIFEST_REFERENCES`], so the manifest is
    /// refused before doing the work: each reference costs a `stat` per repository the
    /// caller may read.
    TooManyReferences,
}

/// Authorize a manifest's references and record, in `name`, the ones it accepts —
/// refusing the whole manifest if the caller cannot already read one of them somewhere.
///
/// This is the check that stops a caller with write access to one repository from naming a
/// digest it learned elsewhere and reading the content back through its own repo. It is
/// also the OCI cross-repo mount, arrived at from the other end: a push whose layers are
/// already in the store and already readable by this caller does not re-upload them.
///
/// Membership granted here is permanent, where the read that justified it was not: later
/// revoking this caller's read scope on the repository a digest was mounted from does not
/// un-mount it. That is deliberate — the caller could have downloaded the bytes and
/// re-uploaded them while it still had the scope, so mounting grants it nothing it could
/// not already have taken. See DESIGN.md.
fn authorize_and_mount_manifest_blobs(
    authz: &Authz<'_>,
    store: &Store,
    name: &str,
    body: &[u8],
) -> Result<Mount> {
    // Manifest order, deduped — so the refusal names the first offending digest as the
    // manifest lists it, not the lexicographically smallest one. Counted before any
    // filesystem work, so the cap bounds the `stat`s below whatever order the digests
    // happen to resolve in — and before the shared-secret shortcut below, so the cap is
    // one rule rather than one that only some deployments get.
    let mut seen = HashSet::new();
    let references: Vec<String> = manifest_child_hexes(body)
        .into_iter()
        .filter(|hex| seen.insert(hex.clone()))
        .collect();
    if references.len() > MAX_MANIFEST_REFERENCES {
        return Ok(Mount::TooManyReferences);
    }
    // Without per-repo scopes there is nothing to authorize, and nothing to record: a
    // reference is not evidence that whoever wrote it holds the content, in this mode as
    // in any other. Pre-seeding membership here would hand a later switch to accounts
    // mode exactly the reference-derived graph the write rule refuses to build.
    if matches!(authz, Authz::NoScopes) {
        return Ok(Mount::Done);
    }
    // Skip the repository walk when the target already holds every reference.
    let mut elsewhere: Option<Vec<String>> = None;
    // See the shortcut below: not taken for a hub token.
    let shortcut = !matches!(authz, Authz::Token(_));
    let mut to_mount = Vec::new();
    for hex in references {
        if store.repo_has_blob(name, &hex) || store.repo_has_manifest(name, &hex) {
            continue;
        }
        // One `stat` settles a digest this store does not hold at all — which is what a
        // caller guessing digests produces — before paying a walk per readable repository.
        // `find_blob` rather than `has_blob`: a probe must not refresh the gc clock on
        // content the caller has no claim to.
        //
        // The two refusals are the same answer, but not the same *latency*: "not here at
        // all" costs two `stat`s where "here but not yours" costs a walk. That is a noisy
        // timing probe for "this store holds D", which is a weaker leak than the ordering
        // is worth — a caller guessing digests would otherwise walk every readable
        // repository per guess. Not for a hub token: it confines a job to its namespaces,
        // and the store's holdings outside them are none of its business, by timing or
        // otherwise. It pays the walk over the repositories its grants make readable for
        // every reference, and `readable_repos` lists those once per manifest.
        if shortcut && store.find_blob(&hex).is_none() {
            return Ok(Mount::Unreadable(hex));
        }
        let elsewhere = elsewhere.get_or_insert_with(|| readable_repos(authz, store, name));
        if !store.any_holds(elsewhere, &hex) {
            return Ok(Mount::Unreadable(hex));
        }
        // Readable elsewhere, so mounting it here grants nothing new.
        to_mount.push(hex);
    }
    for hex in &to_mount {
        store.record_blob(name, hex)?;
    }
    Ok(Mount::Done)
}

/// Enforce [`accounts::authorize`] for `action` on `name`. `Some(response)` ⇒ refuse and
/// return it; `None` ⇒ the caller may proceed.
fn authorize_or_forbidden(
    authz: &Authz<'_>,
    action: accounts::Action,
    name: &str,
) -> Option<Response<Body>> {
    match authz {
        Authz::NoScopes => None,
        _ if authz.may(action, name) => None,
        Authz::Token(_) => Some(error_response(
            StatusCode::FORBIDDEN,
            "DENIED",
            "the hub token grants nothing for this repository/action",
        )),
        Authz::Accounts(_) => Some(accounts::forbidden()),
    }
}

/// The paths a browser hits rather than an OCI/CI client — so an unauthenticated request
/// there is sent to `/login` instead of getting the bare 401 `/v2/*`/`/lock/*` clients
/// expect, and so shared-secret mode can refuse them outright.
fn is_human_path(path: &str) -> bool {
    is_browse_path(path) || is_settings_path(path) || is_upload_path(path)
}

fn is_browse_path(path: &str) -> bool {
    path == "/browse" || path.starts_with("/browse/")
}

fn is_settings_path(path: &str) -> bool {
    path == "/settings/keys"
        || path.starts_with("/settings/keys/")
        || path == "/settings/captions"
        || path == "/settings/tags/delete"
}

fn is_upload_path(path: &str) -> bool {
    path == "/upload"
}

/// Reject hub tokens before serving even anonymous roots under `/public`.
/// Sessions and the shared secret grant access to all roots. API keys need read
/// access for key roots. Without credentials, only anonymous roots are readable.
/// In shared-secret mode with no secret set, clients cannot answer a challenge,
/// so key roots return the same 404 as missing roots.
async fn serve_public(
    req: Request<Incoming>,
    state: Arc<ServerState>,
    path: &str,
) -> Result<Response<Body>> {
    use artifacts::dist::{Mount, Reader};
    if hubtoken::presented(req.headers()).is_some() {
        return Ok(error_response(
            StatusCode::FORBIDDEN,
            "DENIED",
            "a hub token reaches no page of this registry",
        ));
    }
    let (reader, login) = match &state.auth {
        Authenticator::Accounts { db, .. } => {
            let reader = match accounts::resolve_principal(db, &req, state.cookies_are_secure()) {
                Ok(None) => Reader::Nobody,
                Ok(Some(accounts::Principal::Session(_))) => Reader::All,
                Ok(Some(accounts::Principal::ApiKey(key))) => Reader::Scoped(key.scopes),
                Err(e) if accounts::is_handed_over_error(&e) => return Ok(updating()),
                Err(e) => return Err(e.context("resolving a credential")),
            };
            // Send browsers to sign in with a return path. Challenge other clients.
            let login: Box<dyn FnOnce() -> Response<Body> + Send> = if accepts_html(req.headers()) {
                let path = path.to_string();
                Box::new(move || redirect_to_login(&path))
            } else {
                Box::new(accounts::challenge)
            };
            (reader, login)
        }
        Authenticator::Shared(auth) if auth.enabled() => {
            let reader = if auth.allows(&req) {
                Reader::All
            } else {
                Reader::Nobody
            };
            let auth = auth.clone();
            let login: Box<dyn FnOnce() -> Response<Body> + Send> =
                Box::new(move || auth.challenge());
            (reader, login)
        }
        Authenticator::Shared(_) => {
            let login: Box<dyn FnOnce() -> Response<Body> + Send> =
                Box::new(artifacts::dist::not_found);
            (Reader::Nobody, login)
        }
    };
    let mount = Mount::Public { reader, login };
    Ok(artifacts::dist::handle(req, state, mount).await)
}

/// Treat any `Accept` containing `text/html` as browser navigation. Even
/// `text/html;q=0` matches, so the client may get a login redirect instead of a challenge.
fn accepts_html(headers: &hyper::HeaderMap) -> bool {
    headers
        .get_all(hyper::header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.contains("text/html"))
}

/// Send an unauthenticated browser to `/login`, remembering `target` so it lands back
/// where it started once signed in (`oidc::login`'s `?target=` handling).
///
/// The path only, never its query: `oidc::is_safe_redirect_target` is a charset allowlist
/// a `?a=b` would fail anyway, so carrying one through would only produce a target
/// silently replaced by the default. Nothing under `/browse` reads a query; the day one
/// does, both ends move together. Same reason a `/browse/a..b` — which `valid_name`
/// permits and that allowlist does not — lands on `/browse` rather than the page asked
/// for: fail closed, and keep the allowlist the narrower of the two.
fn redirect_to_login(target: &str) -> Response<Body> {
    let url = format!("/login?target={}", percent_encode(target));
    Response::builder()
        .status(StatusCode::FOUND)
        .header(hyper::header::LOCATION, url)
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .body(body_of(Bytes::new()))
        .expect("building a login redirect")
}

/// Collect a body that has a small, known ceiling — a browser form or a manifest, not a
/// blob. The cap
/// is enforced *while* reading, not after: a `Transfer-Encoding: chunked` request
/// declares no length, so a check on the size hint alone would buffer the whole thing
/// first and cap nothing.
pub(crate) async fn collect_capped(req: Request<Incoming>, cap: usize) -> Result<Bytes> {
    http_body_util::Limited::new(req.into_body(), cap)
        .collect()
        .await
        .map(|b| b.to_bytes())
        .map_err(|_| anyhow::anyhow!("request body is over the {cap}-byte cap"))
}

/// Escape the five HTML-significant characters. Every *string* a browser-facing page
/// interpolates goes through this, unconditionally — some of them (repo and tag names) are
/// already restricted by `valid_name`/`valid_reference`, others (manifest JSON fields,
/// identity-provider claims) are not restricted at all, and a page is not the place to be
/// keeping track of which is which. Counts and sizes are rendered as the integers they
/// are.
pub(crate) fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// True if request header `name` lists `needle` (e.g. `Accept-Encoding: zstd`).
/// Substring match — fine for the single token we negotiate.
fn header_has(req: &Request<Incoming>, name: hyper::header::HeaderName, needle: &str) -> bool {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains(needle))
}

/// Directory `name` in the open `dir`, or `None` if there is none. A symlink or any other
/// file there is an error.
fn subdir_in(dir: &vk_fs::Dir, name: &str) -> Result<Option<vk_fs::Dir>> {
    match dir.dir(Path::new(name)) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("{name} is not a directory")),
    }
}

/// Open each component below `root` relative to its parent, refusing symlinks.
fn open_below(
    root: std::os::fd::BorrowedFd<'_>,
    comps: &[std::ffi::OsString],
) -> Result<std::os::fd::OwnedFd> {
    let mut dir = root.try_clone_to_owned()?;
    for name in comps {
        dir = vk_fs::open_dir_in(dir.as_fd(), name)?;
    }
    Ok(dir)
}

/// The names in `dir` that are UTF-8, those that can be read.
fn names_in(dir: &vk_fs::Dir) -> Vec<String> {
    dir.entries()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.into_name().into_string().ok())
        .collect()
}

/// The regular file at `at`, held in its directory, resolved once; `None` when nothing, or
/// something else, is there.
fn blob_form(at: &At<'_>) -> std::io::Result<Option<vk_fs::Held>> {
    let held = match at.pin_parent() {
        Ok(held) => held,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    match held.stat() {
        Ok(m) if m.is_file() => Ok(Some(held)),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// `at`'s directory, resolved from its base now, with `at`'s name in it: for a gc spell's last
/// checks on a file and its removal to act in one directory. `None` when a directory on the
/// way is gone, and with it the file; one that is a symlink or no directory fails the pass,
/// which sweeps nothing through it.
fn swept_parent(at: &At<'_>) -> Result<Option<(vk_fs::Dir, std::ffi::OsString)>> {
    match at.parent() {
        Ok(found) => Ok(Some(found)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| {
            format!("reaching the directory of {at}; refusing to sweep anything through it")
        }),
    }
}

/// Remove `path`, treating "it was not there" as success — one resolution, where an
/// `exists()` test followed by a `remove` would be two and could lose the race between
/// them.
fn remove_at_if_present(at: &At<'_>) -> Result<()> {
    match at.unlink() {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {at}")),
    }
}

/// Create `path` with `data`, failing if it already exists — `create_new` rather than
/// `write`, so a path that is already a file (or a symlink to one) is an error instead of
/// something this server writes through, and the mode is set at creation rather than in a
/// second call with a window in between.
fn create_private(store: &Store, path: &At<'_>, data: &[u8]) -> Result<()> {
    use std::io::Write;

    store
        .made_parent(path)?
        .create_new(0o600)
        .with_context(|| format!("creating {path}"))?
        .write_all(data)
        .with_context(|| format!("writing {path}"))
}

/// Ceiling on the canonical (decompressed) size of a *pushed* blob. A zstd frame is a
/// client-controlled input that expands without bound — tens of KiB of zeros become tens
/// of GB — so the push path will not decompress one that does not declare a size up front,
/// and will not read past the size it declared. Far above any real layer.
const MAX_CANONICAL_BLOB: u64 = 64 << 30;

/// `(sha256 hex, byte count)` of a zstd frame's decompressed content, or `None` if the
/// frame is not one this server will store.
///
/// The content is streamed through the hasher, never materialised: it is the digest that
/// is wanted, and the bytes stored are the frame itself. Refused unless the header declares
/// a content size within [`MAX_CANONICAL_BLOB`] *and* the decode produces exactly that many
/// bytes — the header is what a later `HEAD` answers `Content-Length` from (see
/// [`zstd_canonical_len`]), so a frame whose header and body disagree, or a concatenation
/// of frames whose first header speaks only for itself, would make `HEAD` and `GET`
/// contradict each other about a blob this server had certified.
fn hash_zstd_frame(
    mut f: std::fs::File,
    path: &dyn std::fmt::Display,
) -> Result<Option<(String, u64)>> {
    use std::io::Read;

    let mut head = Vec::with_capacity(ZSTD_HEADER_MAX);
    f.by_ref()
        .take(ZSTD_HEADER_MAX as u64)
        .read_to_end(&mut head)
        .with_context(|| format!("reading the zstd header of {path}"))?;
    let Some(declared) = zstd_frame_len(&head).filter(|n| *n <= MAX_CANONICAL_BLOB) else {
        return Ok(None);
    };
    std::io::Seek::rewind(&mut f).with_context(|| format!("rewinding {path}"))?;

    // Multi-frame, like the `decode_all` the read path serves with, so `total` counts what
    // a reader would actually get.
    let mut dec = zctx::decoder(f).context("starting a zstd decode")?;
    let mut hasher = Sha256::new();
    let mut chunk = chunks::CHUNKS.take();
    let mut total: u64 = 0;
    loop {
        // A malformed frame is invalid client input, not a server fault: `None`, not `Err`.
        let Ok(n) = chunk.fill(&mut dec) else {
            return Ok(None);
        };
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > declared {
            return Ok(None);
        }
        hasher.update(&chunk);
    }
    if total != declared {
        return Ok(None);
    }
    Ok(Some((hex_of(&hasher.finalize()), total)))
}

/// The decompressed length of a zstd frame, read from its header (no full decode);
/// `None` if the frame doesn't record it (see [`zstd_with_size`]).
pub fn zstd_frame_len(frame: &[u8]) -> Option<u64> {
    zstd_codec::content_size(frame).ok().flatten()
}

/// A zstd frame header is at most 18 bytes (4-byte magic + ≤14-byte header), enough
/// for [`zstd_frame_len`] to read the embedded content size.
const ZSTD_HEADER_MAX: usize = 18;

/// Canonical (decompressed) length of a stored zstd blob, read from the frame header
/// alone. Our encoder always records the content size, so the full-decode fallback (for a
/// frame that omits it) is only a correctness backstop — and it counts the decoded bytes
/// through a sink rather than collecting them, so no path here holds a blob in memory.
///
/// `f` is left rewound to the start, so the caller can go on to stream the same
/// descriptor. Only the *first* frame's header is read, while a decoder consumes every
/// concatenated frame; the two agree because every writer of `blobs/zstd` makes them —
/// [`hash_zstd_frame`] refuses an upload whose declared size does not match what the whole
/// decode produced. [`Store::stage_promotion`] checks the byte count against the pledge in
/// `compress_beside`. [`Store::put_blob`] passes the whole slice to `zctx::compress_stored`,
/// which records its length.
fn zstd_canonical_len(f: &mut std::fs::File) -> Result<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut head = Vec::with_capacity(ZSTD_HEADER_MAX);
    f.by_ref()
        .take(ZSTD_HEADER_MAX as u64)
        .read_to_end(&mut head)
        .context("reading a stored blob's zstd header")?;
    f.seek(SeekFrom::Start(0))
        .context("rewinding a stored blob")?;
    if let Some(len) = zstd_frame_len(&head) {
        return Ok(len);
    }
    let counted = std::io::copy(
        &mut zctx::decoder(&mut *f).context("decompressing a stored blob")?,
        &mut std::io::sink(),
    )
    .context("decompressing a stored blob")?;
    f.seek(SeekFrom::Start(0))
        .context("rewinding a stored blob")?;
    Ok(counted)
}

/// Monotonic suffix source for [`atomic_write`] temp files (unique within a process;
/// the pid disambiguates across the concurrent servers sharing a store).
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Whether the file `name` in the open `dir` holds a tag's digest, read without following a
/// symlink.
fn tag_record_at(dir: std::os::fd::BorrowedFd<'_>, name: &std::ffi::OsStr) -> bool {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(name.as_bytes()) else {
        return false;
    };
    // SAFETY: the descriptor is live and the name is NUL-terminated and outlives the call.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is a fresh descriptor this call owns.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut contents = String::new();
    file.take(256).read_to_string(&mut contents).is_ok() && tag_hex(&contents).is_some()
}

/// Write `data` to `path` atomically (temp sibling + rename), so a concurrent reader
/// — or another server sharing this store — never observes a partial file.
fn write_staged(path: &vk_fs::Held, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.dir().hold(std::ffi::OsStr::new(&format!(
        ".tmp.{}.{seq}",
        std::process::id()
    )));
    tmp.create_new(0o666)
        .and_then(|mut f| f.write_all(data))
        .with_context(|| format!("writing {tmp}"))?;
    tmp.rename(path)
        .with_context(|| format!("renaming into {path}"))?;
    Ok(())
}

/// Warn when the open `file`, at `path`, is reachable in a way it should not be — `forbidden`
/// is the mode bits that must be clear (`0o077` for "owner only", `0o022` for "nobody else may
/// write"). A warning, not an error: the operator may have a reason, and refusing to start
/// would be a worse answer than saying so.
pub(crate) fn warn_if_file_mode(
    file: &std::fs::File,
    path: &Path,
    forbidden: u32,
    what: &str,
    advice: &str,
) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = file.metadata() {
        warn_mode(meta.permissions().mode(), path, forbidden, what, advice);
    }
}

/// [`warn_if_file_mode`] for a directory held open.
pub(crate) fn warn_if_dir_mode(dir: &vk_fs::Dir, forbidden: u32, what: &str, advice: &str) {
    if let Ok(st) = dir.stat() {
        warn_mode(st.mode, dir.shown(), forbidden, what, advice);
    }
}

fn warn_mode(mode: u32, path: &Path, forbidden: u32, what: &str, advice: &str) {
    if mode & forbidden != 0 {
        eprintln!(
            "vk-registry: warning: {what} {} has mode {:o}; {advice}",
            path.display(),
            mode & 0o7777
        );
    }
}

/// Lowercase hex of a byte slice.
pub(crate) fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

pub(crate) fn sha256_hex_raw(data: &[u8]) -> String {
    hex_of(&Sha256::digest(data))
}

/// Ceiling on a repository name's `/`-separated components. A name *is* a directory path
/// under `repos/`, so its depth is what [`Store::repo_dirs`]' walk has to descend — and
/// `gc` marks from that walk. Bounding it here, where a name is accepted, is what keeps
/// the walk's own bound unreachable: a name gc could not reach is a name whose blobs it
/// would sweep. Far past any real name (`bundles/appbuilder` is two).
pub(crate) const MAX_NAME_SEGMENTS: usize = vk_hub_proto::registry::MAX_REPOSITORY_COMPONENTS;

/// A repository name: one to [`MAX_NAME_SEGMENTS`] `/`-separated path components, each a
/// non-empty run of `[A-Za-z0-9._-]` and not `.`/`..` — so it never escapes the store dir —
/// in at most 4096 bytes. Shared with `/browse`, whose repo segment is just as untrusted as
/// the OCI API's `<name>`, and with the hub, which checks a name before deleting it.
///
/// A component named like one of a repository's own subdirectories would be
/// indistinguishable from the layout: `repos/a/blobs` would be both a repository and `a`'s
/// membership directory, and the walk in `repo_dirs_any` — which stops at those names —
/// would never reach its tags, so the gc mark would miss its roots and sweep its content.
/// Such a name is refused instead of losing the data.
pub fn valid_name(name: &str) -> bool {
    vk_hub_proto::registry::valid_repository(name)
}

/// `sha256:<64 lowercase hex>` — lowercase as the spec mandates, and as
/// [`sha256_hex_raw`] produces, so a digest that passes here is one the store can
/// actually compare against and find.
fn valid_digest(d: &str) -> bool {
    digest_hex(d).is_some()
}

/// The hex of `digest` when it is exactly `sha256:` and 64 lowercase hex digits, the only
/// spelling under which a digest may name a file. One `sha256:`, not as many as
/// `trim_start_matches` strips, and no other algorithm: whatever passes is a bare file name,
/// so a digest read from a manifest or a peer can be joined onto a directory. Lowercase only,
/// matching [`is_blob_hex`]: blobs are named by lowercase hex on disk, so accepting uppercase
/// would let the read predicate and the write predicate disagree about the same digest.
pub fn digest_hex(digest: &str) -> Option<&str> {
    digest.strip_prefix("sha256:").filter(|h| is_blob_hex(h))
}

/// The manifest hex a tag file's `contents` point at: [`digest_hex`] of them, trimmed, so a
/// repeated `sha256:`, a bare hex or a path names no manifest rather than a file to open.
fn tag_hex(contents: &str) -> Option<&str> {
    digest_hex(contents.trim())
}

/// A manifest reference: a digest, or a single safe tag component. Shared with
/// `/browse`'s manifest-detail page.
pub(crate) fn valid_reference(r: &str) -> bool {
    valid_digest(r) || valid_tag(r)
}

/// Shared with `/upload`, whose tag field must be a tag, not a digest — a digest-shaped
/// value there would silently skip the tag-pointer write ([`Store::put_manifest`]'s
/// digest-reference rule) instead of erroring, which would confuse rather than help.
pub fn valid_tag(t: &str) -> bool {
    !t.is_empty()
        && t != "."
        && t != ".."
        && !t.contains('/')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// An upload id is one this server minted (`<pid>-<n>-<random hex>`): hex digits and
/// dashes, nothing else — no path separator, and no `.`, so an id can never name the
/// `owners/` record that sits in a subdirectory of its own.
fn valid_upload_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Look up a query parameter (percent-decoding the value, since the client encodes
/// the `sha256:` digest's colon as `%3A`).
pub(crate) fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

/// Percent-encode a string for use as one query-parameter value: everything but the
/// unreserved set (`A-Za-z0-9-._~`) becomes `%XX`. Its callers build URLs — the OIDC
/// endpoints, the `?target=` on a login redirect, and vk-driver's guest proxy re-encoding a
/// lock name it mapped — never HTML, so this needs no HTML-escaping counterpart; that is
/// [`html_escape`].
pub fn percent_encode(s: &str) -> String {
    percent_encode_bytes(s.as_bytes())
}

/// [`percent_encode`] for bytes that need not be UTF-8, such as a decoded S3 key.
pub(crate) fn percent_encode_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => write!(out, "%{b:02X}").expect("writing to a String cannot fail"),
        }
    }
    out
}

/// Minimal application/x-www-form-urlencoded decode: `%XX` hex escapes and `+`.
///
/// Bytes throughout, and never a `&str` slice: a byte-length guard is not a char-boundary
/// guard, so slicing `s[i + 1..i + 3]` after checking `i + 3 <= s.len()` panics whenever a
/// `%` is followed by a multi-byte character (`"%€"`). Every caller here feeds it a query
/// string or a form body, which is exactly where an attacker chooses the bytes.
pub fn percent_decode(s: &str) -> String {
    /// One hex digit's value, or `None` — including for a byte that is not one.
    fn hex(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }

    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'%' => {
                let pair = b
                    .get(i + 1)
                    .copied()
                    .and_then(hex)
                    .zip(b.get(i + 2).copied().and_then(hex));
                match pair {
                    Some((h, l)) => {
                        out.push((h << 4) | l);
                        i += 3;
                    }
                    // not an escape after all: the `%` is literal
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `vk registry gc` / `vk-registry gc` — collect `root` and print a one-line summary;
/// see [`Store::gc`] for the retention model. `cmd` is the command the caller was
/// invoked as, so the log lines name the binary the operator actually typed.
pub fn gc(
    cmd: &str,
    root: PathBuf,
    retention: Duration,
    grace: Duration,
    dry_run: bool,
) -> Result<()> {
    gc_to(
        &mut std::io::stdout().lock(),
        cmd,
        root,
        (retention, grace, dry_run),
        Vec::new(),
        config::FlatStores::default(),
    )
}

/// `vk-registry gc`: [`gc`] of the image store of `stores`, with its per-prefix retention
/// windows (`[[gc.prefix]]`), then of its artifact store. For existing `[[flat]]` stores, dry
/// runs report usage and live runs attempt eviction.
pub fn gc_stores(
    cmd: &str,
    stores: config::GcStore,
    policy: (Duration, Duration, bool),
) -> Result<()> {
    gc_stores_to(&mut std::io::stdout().lock(), cmd, stores, policy)
}

fn gc_stores_to(
    out: &mut impl std::io::Write,
    cmd: &str,
    stores: config::GcStore,
    policy: (Duration, Duration, bool),
) -> Result<()> {
    let root = stores.root;
    // Both opened before either is swept: a sweep of one never meets the other, whatever their
    // paths lead to by now.
    let store = Store::open(&root)?;
    let artifacts = match &stores.artifacts {
        Some(at) => Some((at, Store::open(at)?)),
        None => None,
    };
    if let (Some(image), Some((_, Some(artifacts)))) = (&store, &artifacts) {
        artifacts::check_dirs(&image.root, &artifacts.root)?;
    }
    // On stderr and before the sweep, the way `accounts` names its store: the result line
    // names it too, but by then the blobs are gone, and the store can come from a variable the
    // operator did not type on this command.
    eprintln!("{cmd} gc: on the store at {}", root.display());
    gc_store(out, cmd, &root, store, policy, stores.windows, stores.flat)?;
    if let Some((root, store)) = artifacts {
        eprintln!("{cmd} gc: on the artifact store at {}", root.display());
        artifacts::gc_store(out, cmd, root, store, policy)?;
    }
    Ok(())
}

/// [`gc_store`] of the store at `root`, writing its summary to `out` rather than stdout, so a
/// test can read it back.
fn gc_to(
    out: &mut impl std::io::Write,
    cmd: &str,
    root: PathBuf,
    policy: (Duration, Duration, bool),
    windows: Vec<PrefixWindow>,
    flat: config::FlatStores,
) -> Result<()> {
    let store = Store::open(&root)?;
    gc_store(out, cmd, &root, store, policy, windows, flat)
}

/// Collect `store`, open on `root`, if there is one there.
fn gc_store(
    out: &mut impl std::io::Write,
    cmd: &str,
    root: &Path,
    store: Option<Store>,
    (retention, grace, dry_run): (Duration, Duration, bool),
    windows: Vec<PrefixWindow>,
    flat: config::FlatStores,
) -> Result<()> {
    let Some(store) = store else {
        writeln!(
            out,
            "{cmd}: gc {}: no store here, nothing to collect",
            root.display()
        )?;
        return Ok(());
    };
    store.set_prefix_windows(windows);
    let r = store.gc(retention, grace, dry_run)?;
    writeln!(
        out,
        "{cmd}: gc {}: {}",
        store.root.shown().display(),
        r.dropped(dry_run)
    )?;
    writeln!(
        out,
        "{cmd}: gc {}: held the store lock exclusive for {} ms at most",
        store.root.shown().display(),
        r.longest_hold.as_millis()
    )?;
    if r.blobs_leased > 0 {
        writeln!(
            out,
            "{cmd}: gc {}: kept {} leased blob(s) ({:.1} MiB) that running builds read",
            store.root.shown().display(),
            r.blobs_leased,
            r.bytes_leased as f64 / f64::from(1u32 << 20),
        )?;
    }
    let flat = flat.bindings(&store.root);
    if flat.is_empty() {
        return Ok(());
    }
    // Inspection disables background eviction during a dry run.
    let usage = if dry_run {
        flat::Use::Inspect
    } else {
        flat::Use::Collect
    };
    store.bind_flat(flat, usage)?;
    let at = store.root.shown().display();
    if dry_run {
        for a in store.flat().usage() {
            let what = match a.usage {
                Ok(Some(u)) => format!(
                    "{} object(s), {} of its {} cap",
                    u.objects,
                    human_bytes(u.bytes),
                    human_bytes(a.cap)
                ),
                Ok(None) => "not created yet".to_string(),
                Err(e) => format!("{e:#}"),
            };
            writeln!(out, "{cmd}: gc {at}: flat {}: {what}", a.prefix)?;
        }
        return Ok(());
    }
    let mut failed = 0;
    for e in store.flat().evict() {
        let what = match e.outcome {
            Ok(flat::Eviction::Done(r)) => format!(
                "evicted {} object(s) ({}) to fit its {} cap",
                r.evicted,
                human_bytes(r.freed),
                human_bytes(e.cap)
            ),
            Ok(flat::Eviction::Elsewhere) => {
                "another process holds evict.lock (usually vk-registry serve)".to_string()
            }
            Ok(flat::Eviction::Absent) => "not created yet".to_string(),
            Err(e) => {
                failed += 1;
                format!("{e:#}")
            }
        };
        writeln!(out, "{cmd}: gc {at}: flat {}: {what}", e.prefix)?;
    }
    if failed > 0 {
        bail!("{failed} flat store(s) could not be evicted");
    }
    Ok(())
}

/// `vk registry status` / `vk-registry status` — print a read-only usage + content
/// report for the store at `root`: stored bytes, tag references, and a per-repository
/// breakdown; see [`Store::stats`]. `cmd` is the command the caller was invoked as, so
/// the report names the binary the operator actually typed.
pub fn status(cmd: &str, root: PathBuf) -> Result<()> {
    status_with(cmd, root, config::FlatStores::default(), None)
}

/// [`status`] with usage for the configured flat stores. The artifact store at `artifacts` is
/// not reported on, but one that does not open, as one whose sharding was cut short, is an
/// error, as the store at `root` is.
pub fn status_with(
    cmd: &str,
    root: PathBuf,
    flat: config::FlatStores,
    artifacts: Option<&Path>,
) -> Result<()> {
    status_to(&mut std::io::stdout().lock(), cmd, root, flat)?;
    if let Some(at) = artifacts {
        Store::open(at).context("the artifact store")?;
    }
    Ok(())
}

/// Write the [`status_with`] report to `out` so tests can inspect it.
fn status_to(
    out: &mut impl std::io::Write,
    cmd: &str,
    root: PathBuf,
    flat: config::FlatStores,
) -> Result<()> {
    let Some(store) = Store::open(&root)? else {
        // Not an error: a host that has cached nothing has an empty store by definition,
        // and `--root` pointed at the wrong place reads as this too — which is why the
        // path is named rather than the counts printed as zeroes.
        writeln!(out, "{cmd}: {} — no store here", root.display())?;
        return Ok(());
    };
    let s = store.stats()?;
    let blobs = s.identity_blobs + s.zstd_blobs;
    let blob_bytes = s.identity_bytes + s.zstd_bytes;
    writeln!(out, "{cmd}: {}", store.root.shown().display())?;
    writeln!(
        out,
        "  Stored blobs:       {} ({} files)",
        human_bytes(blob_bytes),
        blobs,
    )?;
    writeln!(
        out,
        "  Referenced by tags: {}",
        human_bytes(s.referenced_ondisk)
    )?;
    let unreferenced = blob_bytes.saturating_sub(s.referenced_ondisk);
    writeln!(out, "  No tag references:  {}", human_bytes(unreferenced))?;
    if s.completed_stages > 0 {
        if s.sized_stages == s.completed_stages {
            writeln!(
                out,
                "  Stage data:         {} uncompressed ({} recorded stage snapshots)",
                human_bytes(s.stage_data_bytes),
                s.completed_stages,
            )?;
            writeln!(
                out,
                "                      Shared data counts per stage; empty disk regions are excluded."
            )?;
        } else {
            writeln!(
                out,
                "  Stage data:         unavailable (some stage manifests could not be sized)"
            )?;
        }
    } else if s
        .repos
        .iter()
        .any(|r| r.name.rsplit('/').next() == Some(BUILD_CACHE_REPO) && r.tags > 0)
    {
        writeln!(
            out,
            "  Stage data:         unknown (no completed stages recorded yet)"
        )?;
    }
    if s.uploads > 0 {
        writeln!(
            out,
            "  Uploads in progress: {} ({} files, separate from stored blobs)",
            human_bytes(s.upload_bytes),
            s.uploads,
        )?;
    }
    if !s.repos.is_empty() {
        writeln!(out)?;
        writeln!(out, "  {:<40} {:>5}", "REPOSITORY", "TAGS")?;
        for r in &s.repos {
            writeln!(out, "  {:<40} {:>5}", r.name, r.tags)?;
        }
    } else {
        writeln!(out, "  No repositories.")?;
    }
    let flat = flat.bindings(&store.root);
    if !flat.is_empty() {
        store.bind_flat(flat, flat::Use::Inspect)?;
        writeln!(out)?;
        writeln!(
            out,
            "  {:<40} {:>9} {:>11} {:>11}",
            "FLAT STORE", "OBJECTS", "SIZE", "CAP"
        )?;
        for a in store.flat().usage() {
            let name = format!("files/{}", a.prefix);
            match a.usage {
                Ok(u) => {
                    let u = u.unwrap_or_default();
                    writeln!(
                        out,
                        "  {name:<40} {:>9} {:>11} {:>11}",
                        u.objects,
                        human_bytes(u.bytes),
                        human_bytes(a.cap)
                    )?;
                }
                Err(e) => writeln!(out, "  {name:<40} {e:#}")?,
            }
        }
    }
    if unreferenced > 0 {
        writeln!(out)?;
        writeln!(
            out,
            "  Blobs without tag references may still be protected by GC's grace period."
        )?;
        writeln!(
            out,
            "  Preview cleanup with `{cmd} gc --dry-run` (use the same store root)."
        )?;
    }
    Ok(())
}

/// A byte count in binary units (`B`, `KiB`, ... `PiB`), one decimal past `B`. Shared
/// with `/browse`'s pages.
pub(crate) fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Resolve the default store at `$XDG_CACHE_HOME/virtkit/registry` (else
/// `~/.cache/virtkit/registry`), migrating the legacy store when possible. See [`cachehome`].
pub fn default_root() -> Result<PathBuf> {
    Ok(cachehome::resolve(cachehome::REGISTRY, &[])?.into_path())
}

/// Where [`default_root`] is, changing nothing: for the commands that only look at a store.
pub fn located_default_root() -> Result<PathBuf> {
    Ok(cachehome::locate(cachehome::REGISTRY, &[])?.into_path())
}

/// The unit name both shapes use — the one [`install_service`] writes, and the one an admin
/// installs [`system_unit`]'s output as. Named here because whoever replaces the binary has
/// to point at the same unit to have the new one served, whichever shape it is.
pub const SERVICE_UNIT: &str = "virtkit-registry.service";

/// What a unit needs to know to run `serve`: the arguments it will pass, and what they mean
/// once the config file they may name has been read — read once, so the address a unit is
/// built for and the store it is granted cannot come from two different reads of it.
pub struct UnitFacts {
    /// the config file the unit hands `serve`, which then carries addr/root/TLS/auth
    config: Option<PathBuf>,
    /// where the server will listen
    addr: SocketAddr,
    /// the store it will open — `None` when nothing named one, leaving the per-user default
    /// that a machine-wide unit must not inherit
    root: Option<PathBuf>,
    /// whether the config file turns TLS on
    tls: bool,
    /// the `[artifacts]` store the config file names, outside the image store
    artifacts: Option<PathBuf>,
    /// the ports `[dist]` listens on
    dist_ports: Vec<u16>,
}

impl UnitFacts {
    /// Resolve the arguments a unit will carry. A config file supersedes `--addr`/`--root`
    /// rather than joining them — the file is what an operator edits afterwards, and a
    /// baked-in flag would quietly outrank what they change in it — so the CLI refuses the
    /// two together and only one of them is read here.
    pub fn resolve(config: Option<&Path>, addr: SocketAddr, root: Option<PathBuf>) -> Result<Self> {
        let Some(path) = config else {
            return Ok(UnitFacts {
                config: None,
                addr,
                root,
                tls: false,
                artifacts: None,
                dist_ports: Vec::new(),
            });
        };
        let v = ServerConfig::file_view(path)?;
        Ok(UnitFacts {
            config: Some(path.to_path_buf()),
            // `--addr` and `--config` are mutually exclusive, so the only address that can
            // reach this arm is the file's; the default stands in when it names none.
            addr: v.addr.unwrap_or(addr),
            root: v.root,
            tls: v.tls,
            artifacts: v.artifacts,
            dist_ports: v.dist_ports,
        })
    }

    /// Where the server will listen.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Whether it will serve TLS, so a caller naming its URL names the right scheme.
    pub fn tls(&self) -> bool {
        self.tls
    }

    /// The store something named, or `None` for the per-user default.
    pub fn named_store(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    /// The `[artifacts]` store the config file names, if any.
    pub fn artifact_store(&self) -> Option<&Path> {
        self.artifacts.as_deref()
    }

    /// The store the server will open, the per-user default included — right for a `--user`
    /// unit, which runs as the user whose default that is.
    pub fn store(&self) -> Result<PathBuf> {
        match &self.root {
            Some(r) => Ok(r.clone()),
            None => default_root(),
        }
    }

    /// The `serve` arguments a unit's `ExecStart` passes.
    fn exec_args(&self) -> Result<String> {
        if let Some(cfg) = &self.config {
            return Ok(format!("--config {}", unit_path("the config file", cfg)?));
        }
        Ok(format!(
            "--addr {} --root {}",
            self.addr,
            unit_path("the store", &self.store()?)?
        ))
    }
}

/// A path as one quoted systemd argument. systemd splits `Exec*` and `ReadWritePaths=` on
/// whitespace, unescapes `\` and expands `%` specifiers *inside* the quotes, so a path
/// carrying any of those means something other than itself — and a `"` or a newline ends the
/// argument early, which in a file installed as root is how a store path becomes an extra
/// directive. None of it is worth escaping around: refuse, and say which path it was.
fn unit_path(what: &str, p: &Path) -> Result<String> {
    let s = p.to_string_lossy();
    if let Some(c) = s
        .chars()
        .find(|c| matches!(c, '"' | '\\' | '%' | '\'' | '$') || c.is_control())
    {
        bail!(
            "{what} {} contains {c:?}, which does not survive a systemd unit as itself",
            p.display()
        );
    }
    Ok(format!("\"{s}\""))
}

/// A hardened **system** unit running `serve` as `account`, for the deployment a `--user`
/// unit cannot express: machine-wide, started at boot before anyone logs in, and — when the
/// port needs it — allowed to bind a privileged one.
///
/// Returned rather than installed: writing under `/etc` and owning the store are the
/// admin's, and this binary stays free of any privileged step. The unit it hands back is
/// the point — the server gets at most one capability and can write only its stores and
/// the binary's directory if its account owns it, for a hub's update to replace the binary.
/// `exe` is the installed `vk-registry` the unit should run — the caller's `current_exe`
/// in practice, a parameter so the check below is exercisable.
pub fn system_unit(facts: &UnitFacts, account: &str, exe: &Path) -> Result<String> {
    // The per-user default store is not available to this shape at all: `ProtectHome=`
    // below hides it, and the installer's home is not the service account's anyway. Ask
    // for one rather than emitting a unit that cannot start.
    let store = facts.named_store().context(
        "a --system unit needs a store of its own: pass --root, or --config naming a file \
         that sets `root`",
    )?;
    // Both paths are reached from inside the namespace `ProtectHome=` sets up, where these
    // trees are gone — a binary under one fails to exec, and a store under one silently
    // becomes an empty read-only mount that `Restart=on-failure` then loops on.
    let artifacts = facts.artifact_store();
    let checked = [("the binary", exe), ("the store", store)]
        .into_iter()
        .chain(artifacts.map(|a| ("the artifact store", a)));
    for (what, p) in checked {
        if ["/home/", "/root/", "/run/user/"]
            .iter()
            .any(|d| p.starts_with(d))
        {
            bail!(
                "{what} is at {} — ProtectHome= puts that out of a system unit's reach; \
                 install it outside /home, /root and /run/user",
                p.display()
            );
        }
    }
    // `NotifyAccess=main` hands the server `$NOTIFY_SOCKET`: a hub's update then starts the
    // release beside it and names it the main process once the transfers open have finished
    // (`handover`), where without it the update executes the release and cuts them.
    // A hub's update renames the release over the binary, which `ProtectSystem=strict`
    // would refuse in any directory. Lifting that leaves file permissions in charge: the
    // account still writes the directory only if it owns it, as the update requires.
    let bin_dir = exe
        .parent()
        .with_context(|| format!("the binary {} has no directory", exe.display()))?;
    // `OOMPolicy=continue`: when memory runs out and the kernel kills a process that rebuilds a
    // file, only the requests that wait for that file fail. By default, systemd would stop the
    // whole service.
    // The artifact store is never inside the image store, so it needs a grant of its own.
    let artifacts = match artifacts {
        Some(a) => format!("ReadWritePaths={}\n", unit_path("the artifact store", a)?),
        None => String::new(),
    };
    // Binding below 1024 is the one thing an ordinary account cannot do. Granting the
    // capability only when the port actually needs it keeps the common case at none, and
    // the bounding set stops any other from ever being acquired either way.
    let privileged_port = if std::iter::once(facts.addr().port())
        .chain(facts.dist_ports.iter().copied())
        .any(|p| p < 1024)
    {
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
         CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
    } else {
        "CapabilityBoundingSet=\n"
    };
    Ok(format!(
        "[Unit]\n\
         Description=virtkit OCI registry (shared microVM bundle store)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         ExecStart={exe} serve {args}\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         NotifyAccess=main\n\
         OOMPolicy=continue\n\
         LimitNOFILE=1048576\n\
         \n\
         User={account}\n\
         {privileged_port}\
         NoNewPrivileges=yes\n\
         \n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         ReadWritePaths={store}\n\
         {artifacts}\
         ReadWritePaths={bin_dir}\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         ProtectClock=yes\n\
         ProtectControlGroups=yes\n\
         ProtectHostname=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelTunables=yes\n\
         ProtectProc=invisible\n\
         RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         SystemCallErrorNumber=EPERM\n\
         UMask=0077\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        exe = unit_path("the binary", exe)?,
        args = facts.exec_args()?,
        store = unit_path("the store", store)?,
        bin_dir = unit_path("the binary's directory", bin_dir)?,
    ))
}

/// The `systemd --user` unit running `exe serve`.
fn user_unit(facts: &UnitFacts, exe: &Path) -> Result<String> {
    // Two settings are the same as in [`system_unit`], for the same reasons.
    // `NotifyAccess=main`: an update does not cut the transfers in progress.
    // `OOMPolicy=continue`: the server keeps running when memory runs out and the kernel kills a
    // process that rebuilds a file.
    Ok(format!(
        "[Unit]\n\
         Description=virtkit local OCI registry (shared microVM bundle store)\n\
         After=network.target\n\
         \n\
         [Service]\n\
         ExecStart={exe} serve {args}\n\
         Restart=on-failure\n\
         NotifyAccess=main\n\
         OOMPolicy=continue\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        exe = unit_path("the binary", exe)?,
        args = facts.exec_args()?,
    ))
}

/// Install + start a `systemd --user` unit running `serve`, so the store comes back with
/// the session — and, with `loginctl enable-linger`, without one.
pub fn install_service(facts: &UnitFacts) -> Result<()> {
    let addr = facts.addr();
    let root = facts.store()?;
    let exe = std::env::current_exe().context("locating the virtkit binary")?;
    let cfg_home = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(c) => PathBuf::from(c),
        None => {
            let home = std::env::var_os("HOME").context("HOME is not set")?;
            PathBuf::from(home).join(".config")
        }
    };
    let unit_dir = cfg_home.join("systemd/user");
    std::fs::create_dir_all(&unit_dir)
        .with_context(|| format!("creating {}", unit_dir.display()))?;
    let unit_file = unit_dir.join(SERVICE_UNIT);
    let unit = user_unit(facts, &exe)?;
    std::fs::write(&unit_file, unit).with_context(|| format!("writing {}", unit_file.display()))?;
    println!("virtkit: wrote {}", unit_file.display());

    let run = |args: &[&str]| -> Result<()> {
        let status = std::process::Command::new("systemctl")
            .arg("--user")
            .args(args)
            .status()
            .context("running systemctl --user (is systemd available?)")?;
        if !status.success() {
            bail!("systemctl --user {} failed ({status})", args.join(" "));
        }
        Ok(())
    };
    run(&["daemon-reload"])?;
    run(&["enable", "--now", SERVICE_UNIT])?;
    // The unit may now carry a config file, so the URL and the client snippet both follow
    // whether that file turns TLS on — `insecure` says the registry is plain HTTP, which is
    // the wrong advice, not just an untidy one, for a unit serving TLS.
    let tls = facts.tls();
    println!(
        "virtkit: {SERVICE_UNIT} enabled + started ({}://{addr}, store {})",
        scheme(tls),
        root.display()
    );
    let client_key = if tls {
        "    # ca_file = \"…\"   # when the cert is from a private CA"
    } else {
        "    insecure = true"
    };
    println!(
        "virtkit: point each worktree's [registry] at it:\n\
         \n    [registry]\n    repo = \"{addr}/bundles\"\n{client_key}\n\
         \nvirtkit: for it to run without an active login session: loginctl enable-linger $USER"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hub prefixes must meet the store's repository-name limits.
    #[test]
    fn grant_prefixes_follow_the_names_the_store_takes() {
        assert_eq!(REPO_SUBDIRS, vk_hub_proto::token::RESERVED_COMPONENTS);
        assert_eq!(
            MAX_NAME_SEGMENTS,
            vk_hub_proto::token::MAX_PREFIX_COMPONENTS
        );
    }

    /// Start a server with `limits` on an ephemeral port over a fresh store named `tag`.
    async fn serve_test_limited(tag: &str, limits: ConnLimits) -> (SocketAddr, PathBuf) {
        let (addr, dir, ..) = serve_test_with(tag, limits, auth::Auth::None, None).await;
        (addr, dir)
    }

    /// [`serve_test_limited`] with `auth` and `tls`. Also returns the refusal permits
    /// and the `Served` instance that counts refusals.
    async fn serve_test_with(
        tag: &str,
        limits: ConnLimits,
        auth: auth::Auth,
        tls: Option<tokio_rustls::TlsAcceptor>,
    ) -> (
        SocketAddr,
        PathBuf,
        Arc<tokio::sync::Semaphore>,
        Arc<Served>,
    ) {
        let dir = std::env::temp_dir().join(format!("vk-regserve-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = Arc::new(ServerState {
            store: Arc::new(Store::new(dir.clone()).unwrap()),
            upstreams: Vec::new(),
            locks: lock::LockManager::new(),
            auth: Authenticator::Shared(auth),
            tls,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let refusals = Arc::new(tokio::sync::Semaphore::new(limits.refusals));
        let served = registry_served(&state);
        tokio::spawn(serve_refusing(
            listener,
            state,
            limits,
            refusals.clone(),
            served.clone(),
        ));
        (addr, dir, refusals, served)
    }

    /// Cap tests leave a connection idle to occupy a slot. Give it an hour to time out.
    fn holding_limits(per_peer: usize, refusals: usize) -> ConnLimits {
        ConnLimits {
            handshake: Duration::from_secs(3600),
            headers: Duration::from_secs(3600),
            connections: 4,
            per_peer,
            refusals,
        }
    }

    /// Wait for `served` to have turned `n` connections away.
    async fn refused_reach(served: &Served, n: usize) {
        let refused = || served.refused.load(std::sync::atomic::Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(60), async {
            while refused() < n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} connections refused, not {n}", refused()));
    }

    /// Wait for `permits` to have `n` available, as the server takes and returns them.
    async fn permits_reach(permits: &tokio::sync::Semaphore, n: usize) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while permits.available_permits() != n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} refusal permits, not {n}", permits.available_permits()));
    }

    /// A client that stops mid-header is dropped once the header timeout passes, and the
    /// connection cap holds a second client back until a slot frees. Run alone because
    /// a sibling test's fork can keep the socket open until exec, delaying EOF after
    /// the server frees the slot.
    #[tokio::test]
    async fn a_stalled_client_is_dropped_and_connections_are_capped() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if vk_testchild::rerun_alone(
            "tests::a_stalled_client_is_dropped_and_connections_are_capped",
        ) {
            return;
        }

        let limits = ConnLimits {
            handshake: Duration::from_secs(1),
            headers: Duration::from_secs(1),
            connections: 1,
            per_peer: 16,
            refusals: 4,
        };
        let (addr, dir) = serve_test_limited("limits", limits).await;

        let mut stalled = tokio::net::TcpStream::connect(addr).await.unwrap();
        stalled.write_all(b"GET /v2/ HTTP/1.1\r\n").await.unwrap();
        // The one slot is taken: a second client is not served while the first holds it.
        let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
        second
            .write_all(b"GET /v2/ HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        // The server closes the stalled connection without replying before freeing its slot.
        // Check for EOF first if both reads are ready.
        let closed = tokio::time::timeout(Duration::from_secs(60), async {
            let mut rest = Vec::new();
            tokio::select! {
                biased;
                read = stalled.read_to_end(&mut rest) => read.map(|_| rest),
                _ = second.read(&mut buf) => panic!("a client past the cap was served"),
            }
        })
        .await
        .expect("the stalled client was never dropped")
        .unwrap();
        assert!(closed.is_empty(), "{closed:?}");
        // Closing the stalled client frees the slot for the waiting client.
        let n = tokio::time::timeout(Duration::from_secs(60), second.read(&mut buf))
            .await
            .expect("the waiting client was never served")
            .unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "{:?}", &buf[..n]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A kept-alive connection left idle after a request is closed by the header timeout.
    #[tokio::test]
    async fn an_idle_kept_alive_connection_is_closed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let limits = ConnLimits {
            handshake: Duration::from_secs(1),
            headers: Duration::from_secs(1),
            connections: 4,
            per_peer: 4,
            refusals: 4,
        };
        let (addr, dir) = serve_test_limited("idle", limits).await;

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /v2/ HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        // The response arrives, then the connection stays open until the timeout ends it.
        let all = tokio::time::timeout(Duration::from_secs(60), async {
            let mut all = Vec::new();
            client.read_to_end(&mut all).await.map(|_| all)
        })
        .await
        .expect("the idle connection was never closed")
        .unwrap();
        assert!(all.starts_with(b"HTTP/1.1 200"), "{all:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A capability URL refused at the per-address cap on the registry's listener is answered
    /// as its answers are: never stored, no referrer; another refused path is not.
    #[tokio::test]
    async fn a_capability_url_refused_at_the_cap_stays_private() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let limits = holding_limits(1, 4);
        let (addr, dir, ..) = serve_test_with("capcap", limits, auth::Auth::None, None).await;
        let mut held = tokio::net::TcpStream::connect(addr).await.unwrap();
        held.write_all(b"GET /v2/ HTTP/1.1\r\n").await.unwrap();
        let refused = |path: &'static str| async move {
            let mut over = tokio::net::TcpStream::connect(addr).await.unwrap();
            over.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut all = Vec::new();
            tokio::time::timeout(Duration::from_secs(60), over.read_to_end(&mut all))
                .await
                .expect("a refusal was kept open")
                .unwrap();
            String::from_utf8_lossy(&all).to_ascii_lowercase()
        };
        let answer = refused("/c/vkc_x/a.iso").await;
        assert!(answer.starts_with("http/1.1 503"), "{answer}");
        assert!(
            answer.contains("cache-control: private, no-store"),
            "{answer}"
        );
        assert!(answer.contains("referrer-policy: no-referrer"), "{answer}");
        let answer = refused("/v2/").await;
        assert!(answer.starts_with("http/1.1 503"), "{answer}");
        assert!(!answer.contains("referrer-policy"), "{answer}");
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Past its per-address cap, a client's new connection is answered 503 with a
    /// `Retry-After` and closed, while another address is still served; past the refusals
    /// answered at once, it is closed unanswered.
    #[tokio::test]
    async fn connections_are_capped_per_client_address() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let limits = holding_limits(1, 1);
        let (addr, dir, refusals, _) =
            serve_test_with("perpeer", limits, auth::Auth::None, None).await;

        let mut held = tokio::net::TcpStream::connect(addr).await.unwrap();
        held.write_all(b"GET /v2/ HTTP/1.1\r\n").await.unwrap();
        // Same address, over its cap: told to come back later, its upload left unread
        // without that answer being lost to a reset.
        let mut over = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body = vec![b'x'; 32 * 1024];
        let head = format!(
            "PUT /v2/r/blobs/uploads/u HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        over.write_all(&[head.as_bytes(), &body].concat())
            .await
            .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(60), async {
            let mut all = Vec::new();
            over.read_to_end(&mut all).await.map(|_| all)
        })
        .await
        .expect("a connection past the per-address cap was kept open")
        .unwrap();
        let answer = String::from_utf8_lossy(&answer).to_ascii_lowercase();
        assert!(answer.starts_with("http/1.1 503"), "{answer}");
        assert!(answer.contains("retry-after: 2"), "{answer}");
        assert!(answer.contains("toomanyrequests"), "{answer}");
        assert!(!answer.contains("www-authenticate"), "{answer}");
        drop(over);
        // A refusal still waiting for its request holds the one permit, so the next one
        // over the cap is closed with nothing read or written.
        permits_reach(&refusals, 1).await;
        let _waiting = tokio::net::TcpStream::connect(addr).await.unwrap();
        permits_reach(&refusals, 0).await;
        let mut unanswered = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(60), unanswered.read(&mut buf))
            .await
            .expect("a refusal past the permits was kept open")
            .unwrap();
        assert_eq!(n, 0, "{:?}", &buf[..n]);
        // Another loopback address has its own count.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut other = socket.connect(addr).await.unwrap();
        other
            .write_all(b"GET /v2/ HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(60), other.read(&mut buf))
            .await
            .expect("another address was not served")
            .unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "{:?}", &buf[..n]);
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A refusal over TLS is answered after the handshake, and carries the server's
    /// challenge, so a client probing `/v2/` learns how to authenticate even when turned away.
    #[tokio::test]
    async fn a_refusal_over_tls_carries_the_challenge() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        // The test certificate and key vk-hub's tests use, for `localhost`.
        const TLS_CA: &[u8] = include_bytes!("testdata/tls-ca.pem");
        const TLS_CERT: &[u8] = include_bytes!("testdata/tls-cert.pem");
        const TLS_KEY: &[u8] = include_bytes!("testdata/tls-key.pem");
        let _ = vk_tls::install_default();
        let certs = CertificateDer::pem_slice_iter(TLS_CERT)
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(TLS_KEY).unwrap();
        let sc = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
        let limits = holding_limits(1, 1);
        let basic = auth::Auth::Basic {
            user: "u".into(),
            pass: "p".into(),
        };
        let (addr, dir, ..) = serve_test_with("refuse-tls", limits, basic, Some(acceptor)).await;

        let _held = tokio::net::TcpStream::connect(addr).await.unwrap();
        let client = reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(TLS_CA).unwrap())
            .resolve("localhost", addr)
            .build()
            .unwrap();
        let resp = client
            .get(format!("https://localhost:{}/v2/", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let header = |name| resp.headers().get(name).and_then(|v| v.to_str().ok());
        assert_eq!(header(hyper::header::RETRY_AFTER), Some("2"));
        assert_eq!(
            header(hyper::header::WWW_AUTHENTICATE),
            Some("Basic realm=\"vk-registry\"")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The challenge on a refusal is harmless to a client that already sends credentials:
    /// refused, it gets them through once the address is below its cap again.
    #[tokio::test]
    async fn an_authenticated_client_gets_through_after_a_refusal() {
        let limits = holding_limits(1, 1);
        let basic = auth::Auth::Basic {
            user: "u".into(),
            pass: "p".into(),
        };
        let (addr, dir, refusals, _) = serve_test_with("refuse-basic", limits, basic, None).await;
        let held = tokio::net::TcpStream::connect(addr).await.unwrap();
        let client = reqwest::Client::new();
        let probe = || {
            client
                .get(format!("http://{addr}/v2/"))
                .basic_auth("u", Some("p"))
                .send()
        };
        let resp = probe().await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp.headers().contains_key(hyper::header::WWW_AUTHENTICATE));
        drop((resp, held));
        permits_reach(&refusals, 1).await;
        // The held connection's slot is given back once the server sees it closed.
        let resp = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let resp = probe().await.unwrap();
                if resp.status() != StatusCode::SERVICE_UNAVAILABLE {
                    return resp;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the address stayed over its cap");
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock request turned away past the per-address cap is asked again after the
    /// `Retry-After`, not read as the lock being held.
    #[tokio::test]
    async fn a_lock_request_waits_out_a_refusal() {
        // The lock client is a TLS client: run alone, no other test installed the provider.
        let _ = vk_tls::install_default();
        let limits = holding_limits(1, 1);
        let (addr, dir, _, served) =
            serve_test_with("lock-refused", limits, auth::Auth::None, None).await;
        let held = tokio::net::TcpStream::connect(addr).await.unwrap();
        let client = LockClient::new(
            format!("http://{addr}"),
            ClientAuth::None,
            reqwest::Client::new(),
        );
        let start = Instant::now();
        let acquire = client.acquire("k", Duration::from_secs(30), Duration::ZERO, "me");
        let free = async {
            // Free the slot on refusal so the client can retry after `Retry-After`.
            refused_reach(&served, 1).await;
            drop(held);
        };
        let (got, ()) = tokio::join!(acquire, free);
        assert!(got.unwrap().is_some(), "the lock was not acquired");
        // Only a refusal's `Retry-After` takes this long.
        assert!(
            start.elapsed() >= Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A connection's per-address count is released when it closes, and the entry with it.
    #[test]
    fn peer_slots_count_and_release() {
        let peers = PeerCounts::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let a = PeerSlot::acquire(&peers, ip, 2).unwrap();
        let b = PeerSlot::acquire(&peers, ip, 2).unwrap();
        assert!(PeerSlot::acquire(&peers, ip, 2).is_none());
        assert!(PeerSlot::acquire(&peers, "192.0.2.2".parse().unwrap(), 2).is_some());
        drop(a);
        let c = PeerSlot::acquire(&peers, ip, 2).unwrap();
        assert!(PeerSlot::acquire(&peers, ip, 2).is_none());
        drop((b, c));
        assert!(peers.lock().unwrap().is_empty());
    }

    /// An address's refusals are logged at most once per `CAP_LOG_EVERY`, the next line
    /// counting those in between, however often it crosses its cap meanwhile; an address
    /// not refused for that long is forgotten.
    #[test]
    fn refusals_are_logged_at_most_once_a_period() {
        let t0 = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let mut log = RefusalLog::default();
        assert_eq!(log.refused(a, t0), Some(0));
        assert_eq!(log.refused(a, t0 + Duration::from_secs(1)), None);
        assert_eq!(log.refused(a, t0 + Duration::from_secs(59)), None);
        assert_eq!(log.refused(b, t0 + Duration::from_secs(59)), Some(0));
        assert_eq!(log.refused(a, t0 + CAP_LOG_EVERY), Some(2));
        assert_eq!(log.refused(a, t0 + CAP_LOG_EVERY * 2), Some(0));
        // `b` was last refused more than a period before, so the log no longer holds it.
        assert_eq!(log.0.len(), 1);
    }

    /// A distribution surface's failed connections are logged at most once per
    /// `CAP_LOG_EVERY`, the next line counting those in between.
    #[test]
    fn failed_connections_are_logged_at_most_once_a_period() {
        let t0 = Instant::now();
        let mut log = FailureLog {
            logged: None,
            unlogged: 0,
        };
        assert_eq!(log.failed(t0), Some(0));
        for s in 1..60 {
            assert_eq!(log.failed(t0 + Duration::from_secs(s)), None);
        }
        assert_eq!(log.failed(t0 + CAP_LOG_EVERY), Some(59));
        assert_eq!(log.failed(t0 + CAP_LOG_EVERY * 2), Some(0));
    }

    /// IPv6 clients count by /64, and an IPv4-mapped address as its IPv4 address.
    #[test]
    fn peers_are_keyed_by_ipv4_address_or_ipv6_64() {
        let key = |s: &str| peer_key(s.parse().unwrap());
        assert_eq!(key("192.0.2.1"), key("::ffff:192.0.2.1"));
        assert_ne!(key("192.0.2.1"), key("192.0.2.2"));
        assert_eq!(
            key("2001:db8:1:2::1"),
            key("2001:db8:1:2:ffff:ffff:ffff:ffff")
        );
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2::"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));

        let peers = PeerCounts::default();
        let _a = PeerSlot::acquire(&peers, "2001:db8::1".parse().unwrap(), 1).unwrap();
        assert!(PeerSlot::acquire(&peers, "2001:db8::2".parse().unwrap(), 1).is_none());
    }

    /// The URL a server prints is the URL that reaches it: a TLS-configured server says
    /// `https`, a plain one `http`. The scheme is the only part of the line an operator
    /// cannot check by reading the config, so it has to follow the acceptor rather than
    /// be assumed.
    #[test]
    fn the_banner_names_the_scheme_the_server_actually_speaks() {
        let addr: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let root = Path::new("/srv/vk-registry");
        assert_eq!(
            banner(root, 0, true, addr),
            "vk-registry: serving /srv/vk-registry [local] on https://0.0.0.0:443"
        );
        assert_eq!(
            banner(root, 0, false, addr),
            "vk-registry: serving /srv/vk-registry [local] on http://0.0.0.0:443"
        );
        // and a relay says how many upstreams it fronts, either way
        assert_eq!(
            banner(root, 2, true, addr),
            "vk-registry: serving /srv/vk-registry [mirror (2 upstream(s))] on https://0.0.0.0:443"
        );
        assert_eq!(
            banner(root, 2, false, addr),
            "vk-registry: serving /srv/vk-registry [mirror (2 upstream(s))] on http://0.0.0.0:443"
        );
    }

    #[test]
    fn a_cross_site_request_is_told_apart() {
        let h = |v: Option<&str>| {
            let mut m = hyper::HeaderMap::new();
            if let Some(v) = v {
                m.insert("sec-fetch-site", v.parse().unwrap());
            }
            cross_site(&m)
        };
        assert!(h(Some("cross-site")));
        assert!(h(Some("same-site")));
        assert!(!h(Some("same-origin")));
        assert!(!h(Some("none")));
        assert!(
            !h(None),
            "a client that sends no header is not judged by it"
        );
    }

    /// A TLS server sends HSTS even on internal errors (500) and cross-site rejections (403);
    /// a plain HTTP server never does. The test uses a cleartext connection and no certificate:
    /// `handle` only checks whether TLS is configured.
    #[tokio::test]
    async fn hsts_is_sent_on_every_answer_only_over_tls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn ask(tls: bool, request: &str) -> String {
            let dir = std::env::temp_dir().join(format!(
                "vk-regserve-hsts-{tls}-{}-{}",
                request.len(),
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let store = Store::new(dir.clone()).unwrap();
            // Make opening an upload session fail on the server.
            std::fs::remove_dir_all(dir.join("uploads/owners")).unwrap();
            std::fs::write(dir.join("uploads/owners"), b"").unwrap();
            let acceptor = tls.then(|| {
                let sc = rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_cert_resolver(
                        Arc::new(rustls::server::ResolvesServerCertUsingSni::new()),
                    );
                tokio_rustls::TlsAcceptor::from(Arc::new(sc))
            });
            let state = Arc::new(ServerState {
                store: Arc::new(store),
                upstreams: Vec::new(),
                locks: lock::LockManager::new(),
                auth: Authenticator::Shared(auth::Auth::None),
                tls: acceptor,
                s3: false,
                tokens: Default::default(),
                handover: Default::default(),
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let served = registry_served(&state);
                serve_conn(TokioIo::new(stream), state, CONN_LIMITS, served, None, None).await;
            });
            let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
            conn.write_all(request.as_bytes()).await.unwrap();
            let mut resp = String::new();
            conn.read_to_string(&mut resp).await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            resp.to_ascii_lowercase()
        }

        let probe = "GET /v2/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        let failing = "POST /v2/r/blobs/uploads/ HTTP/1.1\r\nHost: x\r\n\
                       Content-Length: 0\r\nConnection: close\r\n\r\n";
        let cross_site = "DELETE /v2/r/manifests/t HTTP/1.1\r\nHost: x\r\n\
                          Sec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n";
        let hsts = "strict-transport-security: max-age=31536000";
        for (request, status) in [(probe, "200"), (failing, "500"), (cross_site, "403")] {
            let resp = ask(true, request).await;
            assert!(resp.starts_with(&format!("http/1.1 {status}")), "{resp}");
            assert!(resp.contains(hsts), "{resp}");
            let resp = ask(false, request).await;
            assert!(resp.starts_with(&format!("http/1.1 {status}")), "{resp}");
            assert!(!resp.contains("strict-transport-security"), "{resp}");
        }
    }

    /// An open server says so when it is reachable beyond loopback, and only then.
    #[test]
    fn an_open_server_off_loopback_warns() {
        let lan: SocketAddr = "0.0.0.0:5000".parse().unwrap();
        let lo: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert!(open_server_warning(true, lan).is_some_and(|w| w.contains("WARNING")));
        assert!(open_server_warning(true, lo).is_none());
        assert!(open_server_warning(false, lan).is_none());
        for (addr, warns) in [
            ("[::]:5000", true),
            ("[::1]:5000", false),
            ("[::ffff:127.0.0.1]:5000", false),
        ] {
            assert_eq!(
                open_server_warning(true, addr.parse().unwrap()).is_some(),
                warns,
                "{addr}"
            );
        }
    }

    /// Both units set `OOMPolicy=continue`, so that the server keeps running when the kernel kills
    /// one of its child processes for lack of memory.
    #[test]
    fn a_unit_outlives_a_child_out_of_memory() {
        let exe = Path::new("/usr/local/bin/vk-registry");
        let store = Some(PathBuf::from("/srv/vk-registry"));
        let facts = UnitFacts::resolve(None, "127.0.0.1:5000".parse().unwrap(), store).unwrap();
        for unit in [
            user_unit(&facts, exe).unwrap(),
            system_unit(&facts, "vk-registry", exe).unwrap(),
        ] {
            let service = unit.split_once("[Service]\n").unwrap().1;
            let service = service.split_once("[Install]").unwrap().0;
            assert!(service.contains("\nOOMPolicy=continue\n"), "{unit}");
        }
    }

    /// A system unit runs the server as an account of its own, may write only the store,
    /// and is allowed to bind a privileged port only when the port it was given is one —
    /// the capability is what the `--user` unit could never grant, so it must not be
    /// handed out by default either.
    #[test]
    fn a_system_unit_grants_the_port_capability_only_when_the_port_needs_it() {
        let installed = Path::new("/usr/local/bin/vk-registry");
        let facts = |addr: &str| {
            UnitFacts::resolve(
                None,
                addr.parse().unwrap(),
                Some(PathBuf::from("/srv/vk-registry")),
            )
            .unwrap()
        };

        let privileged = system_unit(&facts("0.0.0.0:443"), "vk-registry", installed).unwrap();
        assert!(
            privileged.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE\n")
                && privileged.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"),
            "{privileged}"
        );

        // a high port needs none, and the bounding set is emptied rather than left default
        let plain = system_unit(&facts("127.0.0.1:5000"), "vk-registry", installed).unwrap();
        assert!(!plain.contains("Ambient"), "{plain}");
        assert!(plain.contains("CapabilityBoundingSet=\n"), "{plain}");

        // the account is the one asked for, and the store and the binary's directory, for a
        // hub's update to replace it, are the only writable paths. No `Group=`: the account's
        // own primary group is whatever `useradd` gave it.
        let unit = system_unit(&facts("127.0.0.1:5000"), "registry-svc", installed).unwrap();
        assert!(unit.contains("User=registry-svc\n"), "{unit}");
        assert!(!unit.contains("Group="), "{unit}");
        assert!(unit.contains("ProtectSystem=strict\n"), "{unit}");
        let writable: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("ReadWritePaths="))
            .collect();
        assert_eq!(
            writable,
            ["\"/srv/vk-registry\"", "\"/usr/local/bin\""],
            "{unit}"
        );
        assert!(unit.contains("NoNewPrivileges=yes\n"), "{unit}");
        // machine-wide, so it is up before anyone logs in
        assert!(unit.contains("WantedBy=multi-user.target\n"), "{unit}");
    }

    /// The unit grants exactly the store the server it starts will open. These are two
    /// separate resolutions, and a unit whose `ReadWritePaths` names anything else is one
    /// whose store is read-only at runtime — a restart loop rather than an error.
    #[test]
    fn a_system_units_writable_path_is_the_store_its_own_exec_line_resolves() {
        let installed = Path::new("/usr/local/bin/vk-registry");
        let dir = std::env::temp_dir().join(format!("vk-regserve-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // the flags case: the root in `ExecStart` is the granted one
        let flags = UnitFacts::resolve(None, "0.0.0.0:443".parse().unwrap(), Some("/srv/a".into()))
            .unwrap();
        let unit = system_unit(&flags, "vk-registry", installed).unwrap();
        assert!(unit.contains("--root \"/srv/a\"\n"), "{unit}");
        assert!(unit.contains("ReadWritePaths=\"/srv/a\"\n"), "{unit}");

        // the config case: `ExecStart` names only the file, so the granted path has to be
        // the one that file sets — and the port for the capability comes from it too
        let cfg = dir.join("registry.toml");
        std::fs::write(&cfg, "addr = \"0.0.0.0:443\"\nroot = \"/srv/from-file\"\n").unwrap();
        let configured =
            UnitFacts::resolve(Some(&cfg), "127.0.0.1:5000".parse().unwrap(), None).unwrap();
        let unit = system_unit(&configured, "vk-registry", installed).unwrap();
        assert!(
            unit.contains(&format!("serve --config \"{}\"\n", cfg.display())),
            "{unit}"
        );
        assert!(
            unit.contains("ReadWritePaths=\"/srv/from-file\"\n"),
            "{unit}"
        );
        assert!(
            unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE\n"),
            "{unit}"
        );

        // an `[artifacts]` store lives outside the image store: it is granted on its own
        let with_artifacts = dir.join("artifacts.toml");
        std::fs::write(
            &with_artifacts,
            "root = \"/srv/images\"\n[artifacts]\nroot = \"/srv/artifacts\"\ncap = \"1G\"\n",
        )
        .unwrap();
        let facts = UnitFacts::resolve(
            Some(&with_artifacts),
            "127.0.0.1:5000".parse().unwrap(),
            None,
        )
        .unwrap();
        let unit = system_unit(&facts, "vk-registry", installed).unwrap();
        let writable: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("ReadWritePaths="))
            .collect();
        assert_eq!(
            writable,
            [
                "\"/srv/images\"",
                "\"/srv/artifacts\"",
                "\"/usr/local/bin\""
            ],
            "{unit}"
        );
        // and under a home directory it is as unreachable as the image store
        std::fs::write(
            &with_artifacts,
            "root = \"/srv/images\"\n[artifacts]\nroot = \"/home/x/artifacts\"\ncap = \"1G\"\n",
        )
        .unwrap();
        let facts = UnitFacts::resolve(
            Some(&with_artifacts),
            "127.0.0.1:5000".parse().unwrap(),
            None,
        )
        .unwrap();
        let err = format!(
            "{:#}",
            system_unit(&facts, "vk-registry", installed).unwrap_err()
        );
        assert!(
            err.contains("the artifact store") && err.contains("ProtectHome"),
            "{err}"
        );

        // a distribution listener on a privileged port needs the capability too
        let with_dist = dir.join("dist.toml");
        for (dist, privileged) in [
            ("addr = \"0.0.0.0:443\"", true),
            ("http_addr = \"0.0.0.0:8080\"", false),
        ] {
            std::fs::write(
                &with_dist,
                format!(
                    "addr = \"127.0.0.1:5000\"\nroot = \"/srv/images\"\n\
                     [artifacts]\nroot = \"/srv/artifacts\"\ncap = \"1G\"\n[dist]\n{dist}\n"
                ),
            )
            .unwrap();
            let facts =
                UnitFacts::resolve(Some(&with_dist), "127.0.0.1:5000".parse().unwrap(), None)
                    .unwrap();
            let unit = system_unit(&facts, "vk-registry", installed).unwrap();
            assert_eq!(
                unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE\n"),
                privileged,
                "{unit}"
            );
        }

        // a file naming no store leaves the per-user default, which this shape refuses
        let bare = dir.join("bare.toml");
        std::fs::write(&bare, "addr = \"0.0.0.0:443\"\n").unwrap();
        let bare_facts =
            UnitFacts::resolve(Some(&bare), "127.0.0.1:5000".parse().unwrap(), None).unwrap();
        let err = format!(
            "{:#}",
            system_unit(&bare_facts, "vk-registry", installed).unwrap_err()
        );
        assert!(err.contains("--root") && err.contains("`root`"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store or a binary under a home directory cannot be reached from inside the
    /// namespace `ProtectHome=` sets up, and a path that systemd rewrites -- a `%`
    /// specifier -- or that ends the argument early -- a quote -- is refused rather than
    /// written into a file destined for /etc as root.
    #[test]
    fn a_system_unit_refuses_what_it_cannot_faithfully_describe() {
        let installed = Path::new("/usr/local/bin/vk-registry");
        let port: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let with_root = |r: &str| UnitFacts::resolve(None, port, Some(PathBuf::from(r))).unwrap();

        for home in ["/home/vince/store", "/root/store", "/run/user/1000/store"] {
            let err = format!(
                "{:#}",
                system_unit(&with_root(home), "vk-registry", installed).unwrap_err()
            );
            assert!(err.contains("ProtectHome"), "{home}: {err}");
        }
        // the binary too, not just the store
        let err = format!(
            "{:#}",
            system_unit(
                &with_root("/srv/store"),
                "vk-registry",
                Path::new("/home/vince/bin/vk-registry")
            )
            .unwrap_err()
        );
        assert!(
            err.contains("the binary") && err.contains("ProtectHome"),
            "{err}"
        );

        // and what a unit file would read as something other than the path given
        for bad in [
            "/srv/100%store",
            "/srv/a\"b",
            "/srv/back\\slash",
            "/srv/it's",
        ] {
            let err = format!(
                "{:#}",
                system_unit(&with_root(bad), "vk-registry", installed).unwrap_err()
            );
            assert!(err.contains("systemd unit"), "{bad}: {err}");
        }
    }

    /// What the unit runs: a config file supersedes the flags rather than joining them, so
    /// a baked-in `--addr` cannot outrank the `addr` an operator later edits into the file.
    /// Paths are quoted, since systemd splits `ExecStart` on whitespace.
    #[test]
    fn a_units_exec_args_follow_the_config_file_when_there_is_one() {
        let flags = UnitFacts::resolve(
            None,
            "127.0.0.1:5000".parse().unwrap(),
            Some(PathBuf::from("/srv/a store")),
        )
        .unwrap();
        assert_eq!(
            flags.exec_args().unwrap(),
            "--addr 127.0.0.1:5000 --root \"/srv/a store\""
        );

        let dir = std::env::temp_dir().join(format!("vk-regserve-exec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("config.toml");
        std::fs::write(&cfg, "root = \"/srv/store\"\n").unwrap();
        let configured =
            UnitFacts::resolve(Some(&cfg), "127.0.0.1:5000".parse().unwrap(), None).unwrap();
        assert_eq!(
            configured.exec_args().unwrap(),
            format!("--config \"{}\"", cfg.display())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `status` and `gc` look at a store; they do not bring one into being. A root with no
    /// store — a fresh host, or a `--root`/`root =` that names the wrong path — has to come
    /// back reported and still untouched: a tree conjured by a report is one nothing will
    /// ever write to, and it hides the mistake that produced it. A directory that is not a
    /// store counts as no store, down to not leaving the lockfile in it.
    #[test]
    fn reading_a_store_that_is_not_there_creates_nothing() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // The retention window is zero throughout: on an absent store neither entry point
        // gets as far as collecting anything, and the one present-store leg is a dry run.
        let zero = Duration::from_secs(0);

        assert!(Store::open(&dir).unwrap().is_none());
        status("vk-registry", dir.clone()).unwrap();
        gc("vk-registry", dir.clone(), zero, zero, false).unwrap();
        assert!(!dir.exists(), "{} was created by reading it", dir.display());

        // Someone else's directory, named by a mistyped root: reported as no store, and
        // left exactly as empty as it was.
        std::fs::create_dir_all(&dir).unwrap();
        assert!(Store::open(&dir).unwrap().is_none());
        status("vk-registry", dir.clone()).unwrap();
        gc("vk-registry", dir.clone(), zero, zero, false).unwrap();
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "{} was written to",
            dir.display()
        );

        // A directory that carries a `blobs/` of its own is still not a store, and a marker
        // that is not a directory is not one either.
        std::fs::create_dir_all(dir.join("blobs")).unwrap();
        assert!(Store::open(&dir).unwrap().is_none());
        std::fs::write(dir.join("blobs/sha256"), b"not a store").unwrap();
        assert!(Store::open(&dir).unwrap().is_none());
        std::fs::remove_dir_all(dir.join("blobs")).unwrap();

        // A root that cannot be read at all is an error, not one more absence: reporting it
        // as "no store here" is the silence this distinction exists to remove.
        std::fs::write(dir.join("a-file"), b"").unwrap();
        assert!(Store::open(&dir.join("a-file")).is_err());
        assert!(status("vk-registry", dir.join("a-file")).is_err());
        std::fs::remove_file(dir.join("a-file")).unwrap();

        // A store that is there is opened as usual — the report is skipped for absence,
        // not for being empty.
        let store = Store::new(dir.clone()).unwrap();
        assert!(Store::open(store.root.shown()).unwrap().is_some());
        status("vk-registry", dir.clone()).unwrap();
        gc("vk-registry", dir.clone(), zero, zero, true).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dry run reports flat usage without evicting objects. Live gc evicts over cap.
    /// Status counts a missing area as empty. Neither command creates it.
    #[test]
    fn gc_evicts_and_status_reports_flat_stores() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-flatgc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::new(dir.clone()).unwrap();
        let zero = Duration::from_secs(0);
        let bindings = || config::FlatStores {
            own: vec![
                flat::FlatBinding::new("cc", 1000),
                flat::FlatBinding::new("unused", 1000),
            ],
            hub: false,
        };
        {
            let fs = flatstore::FlatStore::open(&dir.join("flat/cc"), Default::default()).unwrap();
            for k in ["a", "b", "c"] {
                fs.put(k.as_bytes(), &mut &[0u8; 600][..]).unwrap();
            }
        }
        let mut s = Vec::new();
        status_to(&mut s, "vk-registry", dir.clone(), bindings()).unwrap();
        let s = String::from_utf8(s).unwrap();
        assert!(s.contains("FLAT STORE"), "{s}");
        let row = |name: &str| {
            s.lines()
                .find(|l| l.trim_start().starts_with(name))
                .unwrap_or_else(|| panic!("no {name} in {s}"))
                .split_whitespace()
                .skip(1)
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(row("files/cc"), "3 1.8 KiB 1000 B");
        assert_eq!(row("files/unused"), "0 0 B 1000 B");
        assert!(
            !dir.join("flat/unused").exists(),
            "status created the missing flat store"
        );

        let gc = |dry_run: bool| {
            let mut g = Vec::new();
            gc_to(
                &mut g,
                "vk-registry",
                dir.clone(),
                (zero, zero, dry_run),
                Vec::new(),
                bindings(),
            )
            .unwrap();
            String::from_utf8(g).unwrap()
        };
        let g = gc(true);
        assert!(
            g.contains("flat cc: 3 object(s), 1.8 KiB of its 1000 B cap"),
            "{g}"
        );
        assert!(g.contains("flat unused: not created yet"), "{g}");
        let g = gc(false);
        assert!(g.contains("flat cc: evicted 2 object(s)"), "{g}");
        assert!(g.contains("flat unused: not created yet"), "{g}");
        assert!(
            !dir.join("flat/unused").exists(),
            "gc created the missing flat store"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every command-named line in `status`/`gc` output — the prefixes and the cleanup
    /// hint — carries the command the binary was invoked as, so the standalone binary never
    /// points an operator at a `vk registry` command it does not provide.
    #[test]
    fn status_and_gc_name_the_invoking_command() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-cmdname-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // An orphan blob (no tag references it) so `status` reaches the cleanup-hint line.
        let store = Store::new(dir.clone()).unwrap();
        store.put_blob(b"a blob no tag references").unwrap();
        let zero = Duration::from_secs(0);

        let render = |cmd: &str| {
            let mut s = Vec::new();
            status_to(&mut s, cmd, dir.clone(), Default::default()).unwrap();
            let mut g = Vec::new();
            gc_to(
                &mut g,
                cmd,
                dir.clone(),
                (zero, zero, true),
                Vec::new(),
                Default::default(),
            )
            .unwrap();
            (String::from_utf8(s).unwrap(), String::from_utf8(g).unwrap())
        };

        // The standalone binary names itself, in the report prefix, the gc summary, and the
        // cleanup hint — and never the driver's `vk registry` spelling.
        let (s, g) = render("vk-registry");
        assert!(
            g.lines().next().unwrap().ends_with(
                ": would drop 0 tag(s), 0 manifest(s), 1 blob(s) (0.0 MiB), 0 upload(s), \
                 0 membership record(s)"
            ),
            "{g}"
        );
        assert!(s.starts_with("vk-registry:"), "{s}");
        assert!(s.contains("`vk-registry gc --dry-run`"), "{s}");
        assert!(!s.contains("vk registry gc"), "{s}");
        assert!(g.starts_with("vk-registry: gc "), "{g}");

        // The driver's spelling is carried through unchanged.
        let (s, g) = render("vk registry");
        assert!(s.starts_with("vk registry:"), "{s}");
        assert!(s.contains("`vk registry gc --dry-run`"), "{s}");
        assert!(g.starts_with("vk registry: gc "), "{g}");

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// finish_upload stores a compressible raw blob zstd-compressed (smaller, in the
    /// zstd store) and an incompressible one verbatim (identity store), and find_blob
    /// resolves both with the canonical bytes recoverable. Exercises the transparent
    /// adaptive storage without an HTTP round-trip.
    #[test]
    fn adaptive_store_compresses_then_serves_canonical() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        // compressible raw blob -> stored zstd, smaller, canonical decompresses back.
        let raw = vec![7u8; 100_000];
        let digest = format!("sha256:{}", sha256_hex_raw(&raw));
        let hex = digest.trim_start_matches("sha256:");
        open_session(&store, "img", "1-0");
        let resp = finish_upload(
            &store,
            "img",
            "1-0",
            &format!("digest={digest}"),
            &raw,
            false,
        )
        .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let (path, is_zstd) = store.find_blob(hex).expect("blob stored");
        assert!(is_zstd, "a compressible blob should be stored zstd");
        assert!(path.metadata().unwrap().len() < raw.len() as u64);
        assert_eq!(zstd::decode_all(&path.read().unwrap()[..]).unwrap(), raw);

        // incompressible blob -> stored verbatim (identity), no zstd dir entry.
        // a high-entropy splitmix64 stream — zstd cannot shrink it.
        let mut state = 0x9e3779b97f4a7c15u64;
        let rnd: Vec<u8> = (0..50_000)
            .map(|_| {
                state = state.wrapping_add(0x9e3779b97f4a7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
                (z ^ (z >> 31)) as u8
            })
            .collect();
        let rdigest = format!("sha256:{}", sha256_hex_raw(&rnd));
        let rhex = rdigest.trim_start_matches("sha256:");
        open_session(&store, "img", "1-1");
        finish_upload(
            &store,
            "img",
            "1-1",
            &format!("digest={rdigest}"),
            &rnd,
            false,
        )
        .unwrap();
        let (rpath, ris_zstd) = store.find_blob(rhex).expect("blob stored");
        assert!(!ris_zstd, "an incompressible blob should stay identity");
        assert_eq!(rpath.read().unwrap(), rnd);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GC readiness: a dedup hit (has_blob / a second put_blob) bumps the blob's
    /// mtime and a tag hit bumps the tag file's mtime — the usage records the
    /// `Store::gc` retention keys on.
    #[test]
    fn usage_mtimes_bump() {
        use std::time::{Duration, SystemTime};
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcprep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let old = SystemTime::now() - Duration::from_secs(3600);
        let backdate = |p: &Path| {
            std::fs::File::open(p).unwrap().set_modified(old).unwrap();
            assert!(std::fs::metadata(p).unwrap().modified().unwrap() <= old);
        };
        let raw = vec![9u8; 10_000];
        let digest = store.put_blob(&raw).unwrap();
        let hex = digest.trim_start_matches("sha256:");
        let blob = crate::path_of(store.find_blob(hex).unwrap().0);
        backdate(&blob);
        assert!(store.has_blob(hex), "blob just stored");
        assert!(
            blob.metadata().unwrap().modified().unwrap() > old,
            "a dedup hit must bump the blob mtime"
        );

        store
            .put_manifest("repo", "tag1", DEFAULT_MANIFEST_TYPE, b"{}")
            .unwrap();
        let tag = crate::path_of(store.tag_path("repo", "tag1"));
        backdate(&tag);
        assert!(store.get_manifest("repo", "tag1").unwrap().is_some());
        assert!(
            std::fs::metadata(&tag).unwrap().modified().unwrap() > old,
            "a tag hit must bump the tag mtime"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Tag listing is sorted, ignores the digest references a push also records, and
    /// stays best-effort: an unknown repo and a name that could escape the store dir
    /// both come back empty rather than erroring or reading outside `repos/`.
    #[test]
    fn list_tags_sorts_known_tags_and_stays_empty_otherwise() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-tags-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let mut digest = String::new();
        for reference in ["v2", "v1", "latest"] {
            digest = store
                .put_manifest("repo", reference, DEFAULT_MANIFEST_TYPE, b"{}")
                .unwrap();
        }
        // a digest reference is self-describing: it writes no tag file
        store
            .put_manifest("repo", &digest, DEFAULT_MANIFEST_TYPE, b"{}")
            .unwrap();

        assert_eq!(store.list_tags("repo"), ["latest", "v1", "v2"]);
        assert!(store.list_tags("other").is_empty(), "unknown repo");
        assert!(store.list_tags("").is_empty(), "empty name");

        // a directory an unguarded `repos/<name>` join would escape into and read
        let escaped = dir.join("escape-target").join("tags");
        std::fs::create_dir_all(&escaped).unwrap();
        std::fs::write(escaped.join("leaked"), b"").unwrap();
        assert!(
            store.list_tags("../escape-target").is_empty(),
            "a traversing name must never be joined into a store path"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The store is content-addressed and shared by every repository, so a digest a
    /// client names has to be the digest of what it sent.
    #[test]
    fn finishing_an_upload_verifies_the_clients_digest() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-updig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let lie = format!("sha256:{}", "0".repeat(64));

        let res = start_upload(&store, "team-a/app").unwrap();
        let location = res.headers().get("Location").unwrap().to_str().unwrap();
        let id = location.rsplit('/').next().unwrap().to_string();
        let refused = finish_upload(
            &store,
            "team-a/app",
            &id,
            &format!("digest={}", percent_encode(&lie)),
            b"not those bytes",
            false,
        )
        .unwrap();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(store.find_blob(&"0".repeat(64)).is_none());

        // the truthful push still works
        let body = b"the real bytes";
        let digest = format!("sha256:{}", sha256_hex_raw(body));
        let res = start_upload(&store, "team-a/app").unwrap();
        let location = res.headers().get("Location").unwrap().to_str().unwrap();
        let id = location.rsplit('/').next().unwrap().to_string();
        let ok = finish_upload(
            &store,
            "team-a/app",
            &id,
            &format!("digest={}", percent_encode(&digest)),
            body,
            false,
        )
        .unwrap();
        assert_eq!(ok.status(), StatusCode::CREATED);
        assert!(store.has_blob(&sha256_hex_raw(body)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Partial or complete truncation of a staged blob makes compression fail
    /// without leaving a frame behind.
    #[test]
    fn a_blob_of_the_wrong_length_is_not_compressed() {
        let dir = crate::testtmp::root().join("regserve-zlen");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let path = dir.join("blob");
        for len in [0, 1000] {
            std::fs::write(&path, vec![0u8; len]).unwrap();
            assert!(
                compress_beside(&crate::held_at(&path), 4096, StoredFrames::Local).is_err(),
                "{len} bytes"
            );
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "{len} bytes");
        }
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        // Beside it, under a name of its own each time: another process may stage the same.
        let made = [(); 2].map(|()| {
            let z = compress_beside(&crate::held_at(&path), 4096, StoredFrames::Local);
            z.unwrap().unwrap().name().to_os_string()
        });
        assert_ne!(made[0], made[1]);
        for name in made {
            assert!(dir.join(name).is_file());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The final short read overwrites only the start of the full chunk's buffer.
    #[test]
    fn a_zstd_frame_longer_than_a_chunk_is_hashed_whole() {
        let dir = crate::testtmp::root().join("regserve-zhash");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let raw: Vec<u8> = (0..STREAM_CHUNK + 10).map(|i| (i % 251) as u8).collect();
        let path = dir.join("frame");
        std::fs::write(&path, zstd_with_size(&raw).unwrap()).unwrap();
        assert_eq!(
            hash_zstd_frame(std::fs::File::open(&path).unwrap(), &path.display()).unwrap(),
            Some((sha256_hex_raw(&raw), raw.len() as u64))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A transparent-zstd push stores the frame it was sent, verbatim, and only after
    /// checking that the frame decompresses to the digest claimed for it. The frame is
    /// client-controlled and expands without bound, so it is verified by streaming — never
    /// by materialising the canonical bytes — and a frame whose declared content size does
    /// not match what it actually produces is refused, because that size is what a later
    /// `HEAD` answers with.
    #[test]
    fn a_zstd_push_is_verified_by_streaming_and_stored_verbatim() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-zpush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let raw = vec![3u8; 80_000];
        let frame = zstd_with_size(&raw).unwrap();
        let digest = format!("sha256:{}", sha256_hex_raw(&raw));

        // an honest frame: verified, then renamed into the zstd store as-is
        open_session(&store, "img", "aa-0");
        let res = finish_upload(
            &store,
            "img",
            "aa-0",
            &format!("digest={digest}"),
            &frame,
            true,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let (path, is_zstd) = store.find_blob(&hex(&digest)).expect("stored");
        assert!(is_zstd);
        assert_eq!(path.read().unwrap(), frame, "stored verbatim");
        let mut f = path.open().unwrap();
        assert_eq!(zstd_canonical_len(&mut f).unwrap(), raw.len() as u64);

        // a frame that decompresses to something else is refused, and takes its session
        let other = zstd_with_size(&vec![4u8; 80_000]).unwrap();
        open_session(&store, "img", "aa-1");
        let res = finish_upload(
            &store,
            "img",
            "aa-1",
            &format!("digest={digest}"),
            &other,
            true,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(
            !crate::path_of(store.upload_path("aa-1")).exists(),
            "the session is dropped"
        );

        // a body that is not a zstd frame at all is the client's error, not a 500
        open_session(&store, "img", "aa-2");
        let res = finish_upload(
            &store,
            "img",
            "aa-2",
            &format!("digest={digest}"),
            b"not zstd",
            true,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // two frames back to back: `decode_all` (and so a GET) yields both, while the
        // first header — all a HEAD reads — speaks only for the first. Refused, or the
        // two would contradict each other about a blob this server had certified.
        let pair = [frame.clone(), frame.clone()].concat();
        let pair_digest = format!(
            "sha256:{}",
            sha256_hex_raw(&[raw.clone(), raw.clone()].concat())
        );
        assert_eq!(
            zstd_frame_len(&pair),
            Some(raw.len() as u64),
            "the first header only"
        );
        assert_eq!(zstd::decode_all(&pair[..]).unwrap().len(), raw.len() * 2);
        open_session(&store, "img", "aa-4");
        let res = finish_upload(
            &store,
            "img",
            "aa-4",
            &format!("digest={pair_digest}"),
            &pair,
            true,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(!store.has_blob(&hex(&pair_digest)));

        // and a frame that does not declare its content size is not storable either: the
        // header is what `HEAD` reports, so one that says nothing cannot be certified
        let sizeless = zstd_sizeless(&raw);
        assert_eq!(zstd_frame_len(&sizeless), None);
        open_session(&store, "img", "aa-3");
        let res = finish_upload(
            &store,
            "img",
            "aa-3",
            &format!("digest={digest}"),
            &sizeless,
            true,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A body that is not a JSON object is refused before anything is written: the gc mark
    /// parses every rooted manifest and stops on one it cannot.
    #[tokio::test]
    async fn a_manifest_that_is_not_a_json_object_is_refused() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-notjson-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        for body in [&b"not json"[..], b"[]", b"\"a string\""] {
            let res = put_manifest(
                &Authz::NoScopes,
                &store,
                "img",
                "v1",
                DEFAULT_MANIFEST_TYPE,
                body,
            )
            .unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
            let err: serde_json::Value =
                serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(err["errors"][0]["code"], "MANIFEST_INVALID");
            assert!(
                store
                    .put_manifest("img", "v1", DEFAULT_MANIFEST_TYPE, body)
                    .is_err()
            );
        }
        assert!(store.get_manifest("img", "v1").unwrap().is_none());
        assert!(
            !crate::path_of(store.tag_path("img", "v1")).exists(),
            "a refused push leaves no tag"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A manifest naming a digest that is not `sha256:<64 lowercase hex>` — config, layer,
    /// index child or subject — is refused, scoped or not, rather than having that digest
    /// skipped by the membership check. Only the relay keeps such a manifest, as the upstream
    /// wrote it.
    #[tokio::test]
    async fn a_manifest_naming_a_non_canonical_digest_is_refused() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-noncanon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        // Another project's layer: what a doubled prefix would otherwise smuggle past.
        let secret = store.put_blob(b"another project's layer").unwrap();
        let secret_hex = hex(&secret);
        store.record_blob("p/gl/43/app", &secret_hex).unwrap();
        let ok = store.put_blob(b"own config").unwrap();
        store.record_blob("p/gl/42/app", &hex(&ok)).unwrap();

        let layer = |d: &str| serde_json::json!({"mediaType": "x", "digest": d, "size": 1});
        let bad = [
            format!("sha256:{secret}"),
            secret_hex.clone(),
            format!("sha256:{}", secret_hex.to_uppercase()),
            format!("sha256:{}", &secret_hex[..63]),
            "sha256:../../blobs/sha256/x".to_string(),
            format!("sha512:{}", "a".repeat(128)),
            String::new(),
        ];
        let mut bodies: Vec<Vec<u8>> = bad
            .iter()
            .flat_map(|d| {
                [
                    serde_json::json!({"schemaVersion": 2, "config": layer(&ok), "layers": [layer(d)]}),
                    serde_json::json!({"schemaVersion": 2, "config": layer(d), "layers": []}),
                    serde_json::json!({"schemaVersion": 2, "manifests": [layer(d)]}),
                    serde_json::json!({"schemaVersion": 2, "config": layer(&ok), "subject": layer(d)}),
                ]
            })
            .map(|v| serde_json::to_vec(&v).unwrap())
            .collect();
        bodies.push(br#"{"schemaVersion":2,"layers":[{"mediaType":"x","size":1}]}"#.to_vec());

        let c = claims(&[("p/gl/42", "rw")]);
        for body in &bodies {
            for authz in [Authz::NoScopes, Authz::Token(&c)] {
                let res = put_manifest(
                    &authz,
                    &store,
                    "p/gl/42/app",
                    "v1",
                    DEFAULT_MANIFEST_TYPE,
                    body,
                )
                .unwrap();
                assert_eq!(res.status(), StatusCode::BAD_REQUEST);
                let err: serde_json::Value =
                    serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes())
                        .unwrap();
                assert_eq!(err["errors"][0]["code"], "DIGEST_INVALID");
            }
            assert!(
                store
                    .put_manifest("p/gl/42/app", "v1", DEFAULT_MANIFEST_TYPE, body)
                    .is_err()
            );
        }
        assert!(store.get_manifest("p/gl/42/app", "v1").unwrap().is_none());
        assert!(!store.repo_has_blob("p/gl/42/app", &secret_hex));

        // A canonical manifest pushes fine, and the relay keeps an upstream's manifest
        // whatever its digests say.
        let good = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2, "config": layer(&ok), "layers": [], "subject": null,
        }))
        .unwrap();
        let res = put_manifest(
            &Authz::Token(&c),
            &store,
            "p/gl/42/app",
            "v1",
            DEFAULT_MANIFEST_TYPE,
            &good,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let pinned = format!("sha256:{}", sha256_hex_raw(&bodies[0]));
        assert_eq!(
            store
                .put_relayed_manifest("mirror/app", &pinned, DEFAULT_MANIFEST_TYPE, &bodies[0])
                .unwrap(),
            pinned
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tag file's contents name a manifest only when they are a canonical digest: a repeated
    /// `sha256:`, a bare hex, a traversal or an absolute path resolves to nothing through
    /// either public reader, even when a manifest sits where the path would lead.
    #[test]
    fn a_tag_naming_anything_but_a_digest_resolves_to_nothing() {
        let base = std::env::temp_dir().join(format!("vk-regserve-tagfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let store = Store::new(base.join("store")).unwrap();
        let body = br#"{"schemaVersion":2,"layers":[]}"#;
        let digest = store
            .put_manifest("img", "good", DEFAULT_MANIFEST_TYPE, body)
            .unwrap();
        let hex = hex(&digest);
        let outside = base.join("outside");
        std::fs::write(&outside, body).unwrap();
        for (tag, contents) in [
            ("doubled", format!("sha256:{digest}")),
            ("bare", hex.clone()),
            ("traversal", "sha256:../../../outside".to_string()),
            ("absolute", format!("sha256:{}", outside.display())),
            ("bare-absolute", outside.display().to_string()),
        ] {
            std::fs::write(crate::path_of(store.tag_path("img", tag)), &contents).unwrap();
            assert!(
                store.get_manifest("img", tag).unwrap().is_none(),
                "{contents}"
            );
            assert_eq!(
                store.has_manifests("img", &[tag]).unwrap(),
                [false],
                "{contents}"
            );
            assert!(store.tag_target("img", tag).is_none(), "{contents}");
        }
        assert!(store.get_manifest("img", "good").unwrap().is_some());
        assert_eq!(store.has_manifests("img", &["good"]).unwrap(), [true]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// DELETE by tag drops that tag only; by digest, every tag of the repository on it and
    /// its membership, leaving other repositories' tags on the same bytes alone. Nothing to
    /// drop is a 404.
    #[tokio::test]
    async fn deleting_a_manifest_by_tag_or_digest() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-mdel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let body = br#"{"a":1}"#;
        let digest = store
            .put_manifest("img", "v1", DEFAULT_MANIFEST_TYPE, body)
            .unwrap();
        for (repo, tag) in [("img", "v2"), ("img", "keep-other"), ("other", "v1")] {
            let b: &[u8] = if tag == "keep-other" {
                br#"{"b":2}"#
            } else {
                body
            };
            store
                .put_manifest(repo, tag, DEFAULT_MANIFEST_TYPE, b)
                .unwrap();
        }

        let res = delete_manifest(&store, "img", "v1").unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        assert!(store.get_manifest("img", "v1").unwrap().is_none());
        assert!(store.get_manifest("img", "v2").unwrap().is_some());
        let res = delete_manifest(&store, "img", "v1").unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let res = delete_manifest(&store, "img", &digest).unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        assert!(store.get_manifest("img", "v2").unwrap().is_none());
        assert!(!store.repo_has_manifest("img", &digest[7..]));
        assert!(store.get_manifest("img", "keep-other").unwrap().is_some());
        assert!(store.get_manifest("other", "v1").unwrap().is_some());
        assert!(store.repo_has_manifest("other", &digest[7..]));
        let res = delete_manifest(&store, "img", &digest).unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A manifest pushed *by digest* is a claim about its own bytes. Storing it under the
    /// digest they actually hash to would answer 201 for content the client then cannot
    /// fetch under the reference it pushed — and would persist bytes it never asked to
    /// store — so the claim is checked, before anything is written.
    #[test]
    fn a_manifest_pushed_by_digest_must_hash_to_that_digest() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-mdig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let body = manifest_body(&format!("sha256:{}", "a".repeat(64)), &[]);
        let right = format!("sha256:{}", sha256_hex_raw(&body));
        let wrong = format!("sha256:{}", "b".repeat(64));

        let res = put_manifest(
            &Authz::NoScopes,
            &store,
            "img",
            &wrong,
            DEFAULT_MANIFEST_TYPE,
            &body,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(
            !store.has_blob(&hex(&right)),
            "a refused push stores nothing"
        );
        assert!(
            store
                .put_manifest("img", &wrong, DEFAULT_MANIFEST_TYPE, &body)
                .is_err()
        );

        let res = put_manifest(
            &Authz::NoScopes,
            &store,
            "img",
            &right,
            DEFAULT_MANIFEST_TYPE,
            &body,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert!(store.has_blob(&hex(&right)));
        // a tag reference is not a claim about the bytes, so it is stored under the digest
        // they hash to, as before
        let res = put_manifest(
            &Authz::NoScopes,
            &store,
            "img",
            "v1",
            DEFAULT_MANIFEST_TYPE,
            &body,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A request overlapping another on one upload session is refused at once, PATCH and
    /// finalization alike, before it writes a byte; and a PATCH that opened the session before
    /// a finalization promoted it finds it gone, rather than appending to the blob it became
    /// (a zstd session is renamed into the store) or to an unlinked file.
    #[tokio::test]
    async fn a_request_overlapping_another_on_an_upload_is_refused() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        for (id, zstd) in [("aa-ace-1", false), ("aa-ace-2", true)] {
            let raw = format!("the blob of {id}").into_bytes();
            let digest = format!("sha256:{}", sha256_hex_raw(&raw));
            let query = format!("digest={digest}");
            let body = if zstd {
                zstd_with_size(&raw).unwrap()
            } else {
                raw.clone()
            };
            // Most of it by PATCH, the rest with the finalization.
            let (first, last) = body.split_at(body.len() - 4);
            open_session(&store, "img", id);
            assert_eq!(
                patch_upload(&store, "img", id, first).unwrap().status(),
                StatusCode::ACCEPTED
            );
            let upload = crate::path_of(store.upload_path(id));
            let len = std::fs::metadata(&upload).unwrap().len();

            // Another request holds the session: both refused, nothing appended or stored.
            let UploadSession::Held(holder, _) = lock_upload(&store, id).unwrap() else {
                panic!("a live session");
            };
            for res in [
                patch_upload(&store, "img", id, b"overlapping").unwrap(),
                finish_upload(&store, "img", id, &query, last, zstd).unwrap(),
            ] {
                assert_eq!(res.status(), StatusCode::BAD_REQUEST);
                let err: serde_json::Value =
                    serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes())
                        .unwrap();
                assert_eq!(err["errors"][0]["code"], "BLOB_UPLOAD_INVALID");
            }
            assert_eq!(std::fs::metadata(&upload).unwrap().len(), len);
            assert_eq!(upload_files(&store), [id], "the refused bodies are gone");
            assert!(!store.has_blob(&digest[7..]));
            // Model a forked child that keeps the descriptor after the holder releases the session.
            let inherited = holder.try_clone().unwrap();
            drop(holder);

            // A PATCH that opened the session, then a finalization of it, then the PATCH's
            // attempt at the lock.
            let (opened, wait) = std::sync::mpsc::channel();
            let (go, until) = std::sync::mpsc::channel();
            upload_hooks::on_opened(id, opened, until);
            std::thread::scope(|scope| {
                // Drop the sender before joining the racer if an assertion panics.
                let go = go;
                let racer = scope.spawn(|| {
                    patch_upload(&store, "img", id, b"appended late")
                        .unwrap()
                        .status()
                });
                wait.recv().unwrap();
                let done = finish_upload(&store, "img", id, &query, last, zstd).unwrap();
                assert_eq!(done.status(), StatusCode::CREATED);
                go.send(()).unwrap();
                assert_eq!(racer.join().unwrap(), StatusCode::NOT_FOUND);
            });
            drop(inherited);
            let hex = &digest[7..];
            assert_eq!(store.get_blob(hex).unwrap().unwrap(), raw);
            if zstd {
                assert_eq!(
                    std::fs::read(crate::path_of(store.zstd_blob_path(hex))).unwrap(),
                    body
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Stage test bytes like the handler, with `None` for an empty body and an optional hash.
    fn staged_body(store: &Store, bytes: &[u8], hash: bool) -> Option<StagedBody> {
        if bytes.is_empty() {
            return None;
        }
        let (path, mut file) = store.stage_file().unwrap();
        std::io::Write::write_all(&mut file, bytes).unwrap();
        Some(StagedBody {
            staging: staging::Staging::new(path),
            sha256: hash.then(|| sha256_hex_raw(bytes)),
        })
    }

    /// Call [`super::patch_upload`] with a staged request body.
    fn patch_upload(store: &Store, name: &str, id: &str, body: &[u8]) -> Result<Response<Body>> {
        super::patch_upload(store, name, id, staged_body(store, body, false))
    }

    /// Call [`super::finish_upload`] with a staged request body.
    fn finish_upload(
        store: &Store,
        name: &str,
        id: &str,
        query: &str,
        body: &[u8],
        zstd: bool,
    ) -> Result<Response<Body>> {
        super::finish_upload(
            store,
            name,
            id,
            query,
            staged_body(store, body, !zstd),
            zstd,
        )
    }

    /// List session files, staged bodies and compression output directly in `uploads/`.
    fn upload_files(store: &Store) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(crate::path_of(store.uploads_dir()))
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_type().unwrap().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Ordered chunks and a whole PUT produce identical stored bytes and leave no upload
    /// files. The chunked push assembles the session file. The whole PUT uses its staged body.
    #[test]
    fn a_chunked_and_a_whole_upload_store_the_same_blob() {
        let dir = testtmp::root().join("chunked-and-whole");
        let store = Store::new(dir.clone()).unwrap();
        let raw: Vec<u8> = (0..3 * STREAM_CHUNK + 777)
            .map(|i| (i % 13) as u8)
            .collect();
        let digest = format!("sha256:{}", sha256_hex_raw(&raw));
        let query = format!("digest={digest}");
        let stored = |store: &Store| {
            let (path, is_zstd) = store.find_blob(&hex(&digest)).expect("stored");
            assert!(is_zstd, "a compressible blob is stored compressed");
            assert_eq!(store.get_blob(&hex(&digest)).unwrap().unwrap(), raw);
            assert!(store.repo_has_blob("img", &hex(&digest)));
            path.read().unwrap()
        };

        // Three chunks and a tail with the finalization.
        open_session(&store, "img", "aa-1");
        let (mut sent, parts) = (0, [STREAM_CHUNK + 5, 1, STREAM_CHUNK]);
        for len in parts {
            let res = patch_upload(&store, "img", "aa-1", &raw[sent..sent + len]).unwrap();
            sent += len;
            assert_eq!(res.status(), StatusCode::ACCEPTED);
            assert_eq!(res.headers()["Range"], format!("0-{}", sent - 1));
        }
        assert_eq!(upload_files(&store), ["aa-1"], "no staged chunk is left");
        let res = finish_upload(&store, "img", "aa-1", &query, &raw[sent..], false).unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
        assert!(!crate::path_of(store.upload_owner_path("aa-1")).exists());
        let chunked = stored(&store);

        // Repeat the push whole, then by PATCH with an empty PUT. Both reuse the stored blob.
        open_session(&store, "img", "aa-2");
        let res = finish_upload(&store, "img", "aa-2", &query, &raw, false).unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        open_session(&store, "img", "aa-3");
        patch_upload(&store, "img", "aa-3", &raw).unwrap();
        let res = finish_upload(&store, "img", "aa-3", &query, b"", false).unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
        assert_eq!(stored(&store), chunked);

        // Whole into a fresh store: the same stored bytes as the chunked push made.
        let other = Store::new(dir.join("other")).unwrap();
        open_session(&other, "img", "aa-4");
        let res = finish_upload(&other, "img", "aa-4", &query, &raw, false).unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert!(
            upload_files(&other).is_empty(),
            "{:?}",
            upload_files(&other)
        );
        assert_eq!(stored(&other), chunked);
        assert_eq!(
            chunked,
            zctx::compress_stored(&raw, StoredFrames::Local).unwrap()
        );
    }

    #[test]
    fn a_served_store_keeps_smaller_frames() {
        let dir = testtmp::root().join("regstore-small");
        let _ = std::fs::remove_dir_all(&dir);
        let raw: Vec<u8> = (0..20_000u32)
            .flat_map(|i| format!("entry {} of {}\n", i * 7919 % 1009, i % 13).into_bytes())
            .collect();
        let served = Store::new(dir.join("served"))
            .unwrap()
            .with_stored_frames(StoredFrames::Served);
        let local = Store::new(dir.join("local")).unwrap();
        let hex = hex(&served.put_blob(&raw).unwrap());
        local.put_blob(&raw).unwrap();
        let small = std::fs::read(crate::path_of(served.zstd_blob_path(&hex))).unwrap();
        let light = std::fs::read(crate::path_of(local.zstd_blob_path(&hex))).unwrap();
        assert_eq!(
            small,
            zctx::compress_stored(&raw, StoredFrames::Served).unwrap()
        );
        assert!(
            small.len() < light.len(),
            "{} vs {}",
            small.len(),
            light.len()
        );
        assert_eq!(served.get_blob(&hex).unwrap().unwrap(), raw);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The streamed upload stores the same frame as one-shot compression.
    #[test]
    fn an_upload_to_a_served_store_installs_its_stored_frame() {
        let dir = testtmp::root().join("regstore-small-upload");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone())
            .unwrap()
            .with_stored_frames(StoredFrames::Served);
        let raw: Vec<u8> = (0..(STREAM_CHUNK + 777) as u32)
            .flat_map(|i| (i % 1009 * 7919 % 1009).to_le_bytes())
            .collect();
        let digest = format!("sha256:{}", sha256_hex_raw(&raw));
        open_session(&store, "img", "aa-1");
        let res = finish_upload(
            &store,
            "img",
            "aa-1",
            &format!("digest={digest}"),
            &raw,
            false,
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let (path, is_zstd) = store.find_blob(&hex(&digest)).expect("stored");
        assert!(is_zstd);
        assert_eq!(
            path.read().unwrap(),
            zctx::compress_stored(&raw, StoredFrames::Served).unwrap()
        );
        assert_eq!(store.get_blob(&hex(&digest)).unwrap().unwrap(), raw);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A digest mismatch rejects the blob and removes the session, binding and staged body,
    /// whether the hash came from staging or from reading the assembled session.
    #[test]
    fn an_upload_that_does_not_match_its_digest_leaves_nothing() {
        let dir = testtmp::root().join("digest-mismatch");
        let store = Store::new(dir).unwrap();
        let query = format!("digest=sha256:{}", sha256_hex_raw(b"what was promised"));

        open_session(&store, "img", "aa-1");
        let res = finish_upload(&store, "img", "aa-1", &query, b"something else", false).unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        open_session(&store, "img", "aa-2");
        patch_upload(&store, "img", "aa-2", b"something ").unwrap();
        let res = finish_upload(&store, "img", "aa-2", &query, b"else", false).unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
        for id in ["aa-1", "aa-2"] {
            assert!(!crate::path_of(store.upload_owner_path(id)).exists());
        }
        assert!(!store.has_blob(&sha256_hex_raw(b"what was promised")));
    }

    /// An interrupted body leaves no staged file and preserves the session. A partial
    /// append rolls back in this test, and retrying appends the chunk exactly once.
    #[tokio::test]
    async fn a_chunk_that_fails_is_not_left_in_the_session() {
        type Frames = Vec<std::result::Result<hyper::body::Frame<Bytes>, std::io::Error>>;
        let body = |frames: Frames| StreamBody::new(futures::stream::iter(frames));
        let data = |bytes: &'static [u8]| Ok(hyper::body::Frame::data(Bytes::from_static(bytes)));

        let dir = testtmp::root().join("failed-chunk");
        let store = Store::new(dir).unwrap();
        let raw = b"first chunk, second chunk";
        let query = format!("digest=sha256:{}", sha256_hex_raw(raw));
        open_session(&store, "img", "aa-1");
        patch_upload(&store, "img", "aa-1", b"first chunk, ").unwrap();

        // The client goes away in the middle of the second chunk.
        let cut = body(vec![
            data(b"second "),
            Err(std::io::Error::other("the client hung up")),
        ]);
        let err = stage_body(&store, cut, false)
            .await
            .err()
            .expect("a cut body");
        assert!(format!("{err:#}").contains("the client hung up"), "{err:#}");
        assert_eq!(upload_files(&store), ["aa-1"], "the staged half is gone");
        assert_eq!(
            std::fs::read(crate::path_of(store.upload_path("aa-1"))).unwrap(),
            b"first chunk, "
        );

        // Both an empty stream and an empty data frame yield no staged body.
        assert!(
            stage_body(&store, body(vec![]), true)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            stage_body(&store, body(vec![data(b"")]), true)
                .await
                .unwrap()
                .is_none()
        );

        // An append that fails after writing some of the chunk.
        struct Failing(usize);
        impl std::io::Read for Failing {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::Error::other("the disk went away"));
                }
                let n = buf.len().min(self.0);
                buf[..n].fill(b'x');
                self.0 -= n;
                Ok(n)
            }
        }
        let UploadSession::Held(mut session, _) = lock_upload(&store, "aa-1").unwrap() else {
            panic!("a live session");
        };
        let Err(AppendError {
            error: err,
            partial,
        }) = append_to_upload(&mut session, &mut Failing(2 * STREAM_CHUNK))
        else {
            panic!("a failed read");
        };
        assert!(format!("{err:#}").contains("the disk went away"), "{err:#}");
        assert!(!partial, "the session is back to its length");
        drop(session);
        assert_eq!(
            std::fs::read(crate::path_of(store.upload_path("aa-1"))).unwrap(),
            b"first chunk, "
        );

        // The retry hashes the complete chunk during staging and appends it once.
        let again = body(vec![data(b"second "), data(b"chunk")]);
        let staged = stage_body(&store, again, true)
            .await
            .unwrap()
            .expect("a body");
        assert_eq!(
            staged.sha256.as_deref(),
            Some(sha256_hex_raw(b"second chunk").as_str())
        );
        let res = super::finish_upload(&store, "img", "aa-1", &query, Some(staged), false).unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert_eq!(store.get_blob(&sha256_hex_raw(raw)).unwrap().unwrap(), raw);
        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
    }

    /// A gzip header keeps a compressible blob raw. An all-zero blob of the same size uses zstd.
    #[test]
    fn put_blob_stores_an_already_compressed_blob_as_it_is() {
        let dir = testtmp::root().join("compressed-put-blob");
        let store = Store::new(dir).unwrap();
        // A gzip magic number over bytes zstd would shrink.
        let mut gz = vec![0x1f, 0x8b, 0x08, 0x00];
        gz.resize(4096, 0);
        let hex = store
            .put_blob(&gz)
            .unwrap()
            .trim_start_matches("sha256:")
            .to_string();
        assert_eq!(
            std::fs::read(crate::path_of(store.blob_path(&hex))).unwrap(),
            gz
        );
        assert!(!crate::path_of(store.zstd_blob_path(&hex)).exists());

        let plain = vec![0u8; 4096];
        let hex = store
            .put_blob(&plain)
            .unwrap()
            .trim_start_matches("sha256:")
            .to_string();
        assert!(crate::path_of(store.zstd_blob_path(&hex)).exists());
        assert!(!crate::path_of(store.blob_path(&hex)).exists());
        assert_eq!(store.get_blob(&hex).unwrap().unwrap(), plain);
    }

    /// A raw push in a recognized compressed format is stored as it is, without a
    /// compression pass, whether its digest came from staging or from reading the file.
    #[test]
    fn an_already_compressed_upload_is_stored_as_it_is() {
        let dir = testtmp::root().join("compressed-upload");
        let store = Store::new(dir).unwrap();
        for (i, hash) in [true, false].into_iter().enumerate() {
            // A gzip magic number over bytes zstd would shrink.
            let mut raw = vec![0x1f, 0x8b, 0x08, i as u8];
            raw.resize(STREAM_CHUNK + 9, 0);
            let hex = sha256_hex_raw(&raw);
            let id = format!("aa-{i}");
            open_session(&store, "img", &id);
            let res = super::finish_upload(
                &store,
                "img",
                &id,
                &format!("digest=sha256:{hex}"),
                staged_body(&store, &raw, hash),
                false,
            )
            .unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
            assert_eq!(
                std::fs::read(crate::path_of(store.blob_path(&hex))).unwrap(),
                raw
            );
            assert!(!crate::path_of(store.zstd_blob_path(&hex)).exists());
            assert!(
                upload_files(&store).is_empty(),
                "{:?}",
                upload_files(&store)
            );
        }
    }

    /// A store-lock error restores the session and removes staged files. Retrying the PUT succeeds.
    #[test]
    fn a_finalization_that_fails_before_publishing_can_be_sent_again() {
        let dir = testtmp::root().join("unpublished-upload");
        let store = Store::new(dir.clone()).unwrap();
        let raw: Vec<u8> = (0..2 * STREAM_CHUNK).map(|i| (i % 11) as u8).collect();
        let frame = zstd_with_size(&raw).unwrap();
        let hex = sha256_hex_raw(&raw);
        let query = format!("digest=sha256:{hex}");
        // The store lock cannot be opened while a directory has its name.
        let lock = dir.join(".lock");
        let _ = std::fs::remove_file(&lock);

        // A raw and a zstd final chunk onto a session, and a whole blob into an empty one.
        let (cut, zcut) = (100, frame.len() / 2);
        let pushes = [
            ("aa-1", &raw[..cut], &raw[cut..], false),
            ("aa-2", &frame[..zcut], &frame[zcut..], true),
            ("aa-3", &raw[..0], &raw[..], false),
        ];
        for (id, first, _, _) in pushes {
            open_session(&store, "img", id);
            patch_upload(&store, "img", id, first).unwrap();
        }
        for (id, first, last, zstd) in pushes {
            std::fs::create_dir(&lock).unwrap();
            let err = finish_upload(&store, "img", id, &query, last, zstd).unwrap_err();
            assert!(format!("{err:#}").contains(".lock"), "{err:#}");
            assert_eq!(upload_files(&store), ["aa-1", "aa-2", "aa-3"]);
            assert_eq!(
                std::fs::read(crate::path_of(store.upload_path(id))).unwrap(),
                first
            );
            assert!(!store.has_blob(&hex));
            std::fs::remove_dir(&lock).unwrap();
        }
        for (id, _, last, zstd) in pushes {
            let res = finish_upload(&store, "img", id, &query, last, zstd).unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
        }
        assert_eq!(store.get_blob(&hex).unwrap().unwrap(), raw);
        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
    }

    /// A blob that cannot be installed leaves no staged file. A session that held it is
    /// gone with its binding; an empty one, whose blob was the request body, can be
    /// finished again.
    #[test]
    fn a_finalization_that_fails_to_install_leaves_no_staged_file() {
        let dir = testtmp::root().join("uninstalled-upload");
        let store = Store::new(dir).unwrap();
        let raw: Vec<u8> = (0..2 * STREAM_CHUNK).map(|i| (i % 3) as u8).collect();
        let hex = sha256_hex_raw(&raw);
        let query = format!("digest=sha256:{hex}");
        // The compressed blob cannot be renamed onto a directory.
        let blocker = crate::path_of(store.zstd_blob_path(&hex));
        std::fs::create_dir_all(&blocker).unwrap();

        open_session(&store, "img", "aa-1");
        patch_upload(&store, "img", "aa-1", &raw[..100]).unwrap();
        let err = finish_upload(&store, "img", "aa-1", &query, &raw[100..], false).unwrap_err();
        assert!(format!("{err:#}").contains("promoting"), "{err:#}");
        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
        assert!(!crate::path_of(store.upload_owner_path("aa-1")).exists());

        open_session(&store, "img", "aa-2");
        let err = finish_upload(&store, "img", "aa-2", &query, &raw, false).unwrap_err();
        assert!(format!("{err:#}").contains("promoting"), "{err:#}");
        assert_eq!(upload_files(&store), ["aa-2"]);
        assert!(upload_is_for(&store, "aa-2", "img"));
        assert!(!store.repo_has_blob("img", &hex));

        std::fs::remove_dir(&blocker).unwrap();
        let res = finish_upload(&store, "img", "aa-2", &query, &raw, false).unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        assert_eq!(store.get_blob(&hex).unwrap().unwrap(), raw);
        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
    }

    /// Losing the binding during finalization, as in an idle-session sweep, discards the
    /// staged files and prevents publication.
    #[test]
    fn an_upload_unbound_during_its_finalization_is_not_published() {
        let dir = testtmp::root().join("unbound-upload");
        let store = Store::new(dir).unwrap();
        let raw: Vec<u8> = (0..2 * STREAM_CHUNK).map(|i| (i % 5) as u8).collect();
        let hex = sha256_hex_raw(&raw);
        let query = format!("digest=sha256:{hex}");
        let id = "aa-dead-1";
        open_session(&store, "img", id);

        // The finalization has checked the binding once it opens the session.
        let (opened, wait) = std::sync::mpsc::channel();
        let (go, until) = std::sync::mpsc::channel();
        upload_hooks::on_opened(id, opened, until);
        std::thread::scope(|scope| {
            // Drop the sender before joining the racer if an assertion panics.
            let go = go;
            let racer = scope.spawn(|| {
                finish_upload(&store, "img", id, &query, &raw, false)
                    .unwrap()
                    .status()
            });
            wait.recv().unwrap();
            std::fs::remove_file(crate::path_of(store.upload_owner_path(id))).unwrap();
            go.send(()).unwrap();
            assert_eq!(racer.join().unwrap(), StatusCode::NOT_FOUND);
        });
        assert!(!store.has_blob(&hex));
        assert!(!store.repo_has_blob("img", &hex));
        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
    }

    /// `uploads/` replaced while a request holds a session: the request looks for its binding
    /// and cleans up where it opened the session, and a session of that id there now keeps its
    /// own file and binding.
    #[test]
    fn an_upload_is_cleaned_up_where_it_was_opened() {
        let dir = testtmp::root().join("displaced-upload");
        let store = Store::new(dir.clone()).unwrap();
        let (uploads, aside) = (dir.join("uploads"), dir.join("aside"));
        let id = "aa-1";
        open_session(&store, "img", id);
        let UploadSession::Held(session, upload) = lock_upload(&store, id).unwrap() else {
            panic!("the session is free");
        };
        std::fs::rename(&uploads, &aside).unwrap();
        open_session(&store, "other", id);
        assert!(owner_is(&owner_of(&upload), "img"));
        remove_upload(&upload, &session);
        assert!(!aside.join(id).exists());
        assert!(!aside.join("owners").join(id).exists());
        assert!(uploads.join(id).is_file());
        assert!(upload_is_for(&store, id, "other"));
        // Another session at the name itself is not this one's to remove either.
        open_session(&store, "img", "aa-2");
        let UploadSession::Held(session, upload) = lock_upload(&store, "aa-2").unwrap() else {
            panic!("the session is free");
        };
        std::fs::rename(uploads.join("aa-2"), dir.join("first")).unwrap();
        std::fs::write(uploads.join("aa-2"), b"second").unwrap();
        remove_upload(&upload, &session);
        assert_eq!(std::fs::read(uploads.join("aa-2")).unwrap(), b"second");
        assert!(upload_is_for(&store, "aa-2", "img"));
    }

    /// A gc leaves an idle session a request holds, with its binding, and takes it once free.
    #[test]
    fn gc_leaves_an_upload_a_request_holds() {
        let dir = testtmp::root().join("gc-held-upload");
        let store = Store::new(dir.clone()).unwrap();
        let idle = SystemTime::now() - 3 * DAY;
        open_session(&store, "img", "aa-1");
        backdate_all(&dir.join("uploads"), idle);
        let held = lock_upload(&store, "aa-1").unwrap();
        assert!(matches!(held, UploadSession::Held(..)));
        let gc = || store.gc(30 * DAY, DAY, false);
        assert_eq!(gc().unwrap().uploads_dropped, 0);
        assert!(upload_is_for(&store, "aa-1", "img"));
        assert_eq!(upload_files(&store), ["aa-1"]);
        drop(held);
        assert_eq!(gc().unwrap().uploads_dropped, 1);
        assert!(upload_files(&store).is_empty());
        assert!(!dir.join("uploads/owners/aa-1").exists());
    }

    /// A gc takes a body left behind that it may unlink but not open, and leaves a session it
    /// cannot open, which a request may hold, and a recent body, whatever its grace.
    #[test]
    fn gc_takes_another_users_leftover_and_leaves_their_session() {
        // Alone: the user is the process's.
        if vk_testchild::rerun_alone(
            "tests::gc_takes_another_users_leftover_and_leaves_their_session",
        ) {
            return;
        }
        use std::os::unix::fs::{PermissionsExt, chown};
        let dir = testtmp::root().join("gc-unreadable-upload");
        let store = Store::new(dir.clone()).unwrap();
        open_session(&store, "img", "aa-1");
        let (left, _) = store.stage_file().unwrap();
        backdate_all(&dir.join("uploads"), SystemTime::now() - 3 * DAY);
        let (recent, _) = store.stage_file().unwrap();
        let written = SystemTime::now() - DAY / 2;
        let body = std::fs::File::open(dir.join("uploads").join(recent.name())).unwrap();
        body.set_modified(written).unwrap();
        assert!(body.metadata().unwrap().modified().unwrap() < SystemTime::now() - DAY / 3);
        for name in [left.name(), recent.name(), std::ffi::OsStr::new("aa-1")] {
            let mode = std::fs::Permissions::from_mode(0o000);
            std::fs::set_permissions(dir.join("uploads").join(name), mode).unwrap();
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            // A mode stops root at nothing.
            const NOBODY: u32 = 65534;
            let mut all = vec![dir.clone()];
            while let Some(p) = all.pop() {
                chown(&p, Some(NOBODY), None).unwrap();
                if p.is_dir() {
                    all.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
                }
            }
            // SAFETY: seteuid touches no memory.
            assert_eq!(unsafe { libc::seteuid(NOBODY) }, 0);
        }
        let report = store.gc(30 * DAY, Duration::ZERO, false).unwrap();
        assert_eq!(report.uploads_dropped, 1);
        assert!(!left.exists().unwrap());
        assert!(recent.exists().unwrap());
        assert!(store.upload_path("aa-1").is_file().unwrap());
        assert!(upload_is_for(&store, "aa-1", "img"));
    }

    /// Only a file stands for a manifest or a marker already stored: a push onto anything else
    /// at the name fails, and does not say it stored what no reader finds.
    #[test]
    fn a_symlink_is_no_manifest_or_marker_stored_already() {
        let dir = testtmp::root().join("dedup-symlink");
        let store = Store::new(dir.clone()).unwrap();
        let hex = sha256_hex_raw(b"{}");
        let link = |at: PathBuf| {
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink("nowhere", &at).unwrap();
        };
        link(crate::path_of(store.blob_path(&hex)));
        let push = store.put_manifest("img", "latest", DEFAULT_MANIFEST_TYPE, b"{}");
        assert!(format!("{:#}", push.unwrap_err()).contains("is not a file"));
        assert!(store.list_tags("img").is_empty());
        link(crate::path_of(store.repo_blob_path("img", &hex)));
        let marked = store.record_blob("img", &hex);
        assert!(format!("{:#}", marked.unwrap_err()).contains("is not a file"));
    }

    /// An artifact root that leads to the image store by the time `gc` opens it: neither is
    /// swept.
    #[test]
    fn gc_opens_both_stores_before_it_sweeps_either() {
        let base = testtmp::root().join("gc-both");
        let (image, artifacts) = (base.join("image"), base.join("artifacts"));
        let store = Store::new(image.clone()).unwrap();
        let blob = hex(&store.put_blob(b"unreferenced").unwrap());
        backdate_all(&image, SystemTime::now() - 60 * DAY);
        let gc = || {
            let stores = config::GcStore {
                root: image.clone(),
                windows: Vec::new(),
                unapplied: 0,
                flat: config::FlatStores::default(),
                artifacts: Some(artifacts.clone()),
            };
            gc_stores_to(
                &mut Vec::new(),
                "vk-registry",
                stores,
                (30 * DAY, DAY, false),
            )
        };
        std::os::unix::fs::symlink(&image, &artifacts).unwrap();
        let e = gc().unwrap_err();
        assert!(format!("{e:#}").contains("overlaps"), "{e:#}");
        assert!(crate::path_of(store.find_blob(&blob).unwrap().0).is_file());
        std::fs::remove_file(&artifacts).unwrap();
        gc().unwrap();
        assert!(store.find_blob(&blob).is_none());
    }

    /// Concurrent raw and zstd pushes of the same blob all succeed. Verification and any
    /// compression precede the store lock. A publisher that finds the blob reuses it.
    /// Racing renames to the same path install the same canonical content.
    #[test]
    fn concurrent_uploads_of_one_blob_all_succeed() {
        let dir = testtmp::root().join("concurrent-uploads");
        let store = Store::new(dir).unwrap();
        let raw: Vec<u8> = (0..2 * STREAM_CHUNK).map(|i| (i % 7) as u8).collect();
        let frame = zstd_with_size(&raw).unwrap();
        let digest = format!("sha256:{}", sha256_hex_raw(&raw));
        let query = format!("digest={digest}");
        let ids: Vec<String> = (0..8).map(|i| format!("aa-{i}")).collect();
        for id in &ids {
            open_session(&store, "img", id);
        }
        std::thread::scope(|scope| {
            let racers: Vec<_> = ids
                .iter()
                .enumerate()
                .map(|(i, id)| {
                    let (store, query, raw, frame) = (&store, &query, &raw, &frame);
                    scope.spawn(move || match i % 3 {
                        0 => finish_upload(store, "img", id, query, raw, false),
                        1 => finish_upload(store, "img", id, query, frame, true),
                        _ => {
                            patch_upload(store, "img", id, &raw[..100]).unwrap();
                            finish_upload(store, "img", id, query, &raw[100..], false)
                        }
                    })
                })
                .collect();
            for racer in racers {
                assert_eq!(racer.join().unwrap().unwrap().status(), StatusCode::CREATED);
            }
        });
        assert_eq!(store.get_blob(&hex(&digest)).unwrap().unwrap(), raw);
        // The winning upload determines which frame the store keeps.
        let installed = std::fs::read(crate::path_of(store.zstd_blob_path(&hex(&digest)))).unwrap();
        assert!(
            installed == frame
                || installed == zctx::compress_stored(&raw, StoredFrames::Local).unwrap()
        );
        assert!(!crate::path_of(store.blob_path(&hex(&digest))).exists());
        assert!(
            upload_files(&store).is_empty(),
            "{:?}",
            upload_files(&store)
        );
    }

    /// An upload session opened for `name`, the way `start_upload` opens one: the binding
    /// first, then the session. Writing only the session file would leave it unfinishable,
    /// which is what `upload_is_for` failing closed means.
    fn open_session(store: &Store, name: &str, id: &str) {
        create_private(store, &store.upload_owner_path(id), name.as_bytes()).unwrap();
        create_private(store, &store.upload_path(id), b"").unwrap();
    }

    /// `sha256:<hex>` → `<hex>`.
    fn hex(digest: &str) -> String {
        digest.trim_start_matches("sha256:").to_string()
    }

    /// A minimal OCI-shaped manifest body referencing `config` and `layers`
    /// (`sha256:` digests) — the structure `manifest_references` marks from.
    fn manifest_body(config: &str, layers: &[&str]) -> Vec<u8> {
        let layers: Vec<_> = layers
            .iter()
            .map(|d| {
                serde_json::json!({
                    "mediaType": "application/vnd.wallix.microvm.ext4.chunk",
                    "digest": d,
                    "size": 1,
                })
            })
            .collect();
        serde_json::json!({
            "schemaVersion": 2,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config,
                "size": 1,
            },
            "layers": layers,
        })
        .to_string()
        .into_bytes()
    }

    /// Backdate every file under the directory `root` to `t`.
    pub(crate) fn backdate_all(root: &Path, t: SystemTime) {
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    std::fs::File::open(&p).unwrap().set_modified(t).unwrap();
                }
            }
        }
    }

    const DAY: Duration = Duration::from_secs(86_400);

    in_both_layouts! {
    /// gc drops an idle tag and sweeps everything only it referenced (sidecar,
    /// manifest, config and chunk blobs), while a live tag's whole graph survives
    /// even with blob mtimes far past the grace window — reachability, not age,
    /// keeps referenced data. A blob shared by both manifests stays.
    fn gc_sweeps_expired_unreferenced_state_only() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let shared = store.put_blob(&[1u8; 4096]).unwrap();
        let cfg_live = store.put_blob(b"cfg-live").unwrap();
        let cfg_dead = store.put_blob(b"cfg-dead").unwrap();
        let only_live = store.put_blob(&[2u8; 4096]).unwrap();
        let only_dead = store.put_blob(&[3u8; 4096]).unwrap();
        let live_manifest = store
            .put_manifest(
                "repo",
                "live",
                DEFAULT_MANIFEST_TYPE,
                &manifest_body(&cfg_live, &[&shared, &only_live]),
            )
            .unwrap();
        let dead_manifest = store
            .put_manifest(
                "repo",
                "dead",
                DEFAULT_MANIFEST_TYPE,
                &manifest_body(&cfg_dead, &[&shared, &only_dead]),
            )
            .unwrap();

        // age the whole store past retention, then refresh only the live tag.
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.tag_path("repo", "live"));

        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.tags_dropped, 1);
        assert_eq!(report.manifests_dropped, 1);
        // the dead manifest + its config + its exclusive chunk
        assert_eq!(report.blobs_dropped, 3);
        assert!(report.bytes_freed > 0);
        assert_eq!(report.uploads_dropped, 0);

        assert!(store.get_manifest("repo", "live").unwrap().is_some());
        assert!(store.get_manifest("repo", "dead").unwrap().is_none());
        for d in [&shared, &cfg_live, &only_live, &live_manifest] {
            assert!(store.has_blob(&hex(d)), "live data must survive: {d}");
        }
        for d in [&cfg_dead, &only_dead, &dead_manifest] {
            assert!(!store.has_blob(&hex(d)), "dead data must sweep: {d}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    in_both_layouts! {
    /// The sweep counts and removes idle files left by interrupted writes in either blob
    /// directory. Fresh files stay.
    fn gc_sweeps_idle_temporary_files_in_blob_directories() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-gctmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let tmp = |path: PathBuf, name: &str| {
            let path = path.parent().unwrap().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"partial").unwrap();
            path
        };
        let old = [
            tmp(crate::path_of(store.blob_path(&"0".repeat(64))), ".tmp.1.1"),
            tmp(crate::path_of(store.zstd_blob_path(&"0".repeat(64))), ".tmp.1.2"),
        ];
        backdate_all(&dir, SystemTime::now() - DAY * 2);
        let fresh = tmp(crate::path_of(store.blob_path(&"0".repeat(64))), ".tmp.1.3");

        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.blobs_dropped, 2);
        for p in &old {
            assert!(!p.exists(), "{}", p.display());
        }
        assert!(fresh.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    in_both_layouts! {
    /// A leased blob counts once, even when one storage form is idle and the other is still
    /// within the grace window.
    fn gc_counts_a_leased_blob_with_a_fresh_form_once() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-gcforms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let chunk = hex(&store.put_blob(&[9u8; 4096]).unwrap());
        let held = store.lock_shared().unwrap();
        let mut lease = store.lease(&held).unwrap();
        lease.add(&held, [chunk.as_str()]).unwrap();
        drop(held);
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        // put_blob stored the zstd form, now idle; the raw form is fresh.
        let zstd = crate::path_of(store.zstd_blob_path(&chunk));
        let raw = crate::path_of(store.blob_path(&chunk));
        std::fs::create_dir_all(raw.parent().unwrap()).unwrap();
        std::fs::write(&raw, [9u8; 4096]).unwrap();

        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.blobs_leased, 1);
        assert!(raw.exists() && zstd.exists());
        drop(lease);
        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    in_both_layouts! {
    /// A blob a live lease names outlives its tag and the grace window; once the lease is
    /// released, or its holder is gone, the next pass sweeps it. A dry run removes no lease.
    fn gc_keeps_what_a_live_lease_names() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-gclease-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let chunk = store.put_blob(&[7u8; 4096]).unwrap();
        let cfg = store.put_blob(b"cfg-leased").unwrap();
        store
            .put_manifest(
                "repo",
                "t",
                DEFAULT_MANIFEST_TYPE,
                &manifest_body(&cfg, &[&chunk]),
            )
            .unwrap();
        let lease = {
            let held = store.lock_shared().unwrap();
            let mut lease = store.lease(&held).unwrap();
            lease
                .add(&held, [hex(&chunk).as_str(), "not-a-digest"])
                .unwrap();
            lease
        };
        // What a reader killed without a destructor leaves: a lease nobody holds.
        let dead = dir.join(LEASES_DIR).join("1-0-0");
        std::fs::write(&dead, format!("{}\n", hex(&cfg))).unwrap();
        backdate_all(&dir, SystemTime::now() - DAY * 100);

        let dry = store.gc(DAY * 30, DAY, true).unwrap();
        assert_eq!(dry.blobs_leased, 1);
        assert!(dead.exists(), "a dry run removes no lease");
        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.tags_dropped, 1);
        assert_eq!(report.blobs_leased, 1);
        assert!(report.bytes_leased > 0);
        assert!(!dead.exists(), "a dead lease goes");
        assert!(store.has_blob(&hex(&chunk)), "a leased blob stays");
        assert!(!store.has_blob(&hex(&cfg)), "a dead lease protects nothing");

        drop(lease);
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.blobs_leased, 0);
        assert!(
            !store.has_blob(&hex(&chunk)),
            "a released lease protects nothing"
        );
        assert_eq!(std::fs::read_dir(dir.join(LEASES_DIR)).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    /// A digest an add wrote only part of, before failing, does not run into the next add's
    /// first: that one is still leased.
    #[test]
    fn a_torn_add_leaves_the_next_add_whole() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("vk-regserve-torn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let chunk = store.put_blob(&[11u8; 4096]).unwrap();
        let held = store.lock_shared().unwrap();
        let mut lease = store.lease(&held).unwrap();
        lease.file.write_all(&hex(&chunk).as_bytes()[..20]).unwrap();
        lease.add(&held, [hex(&chunk).as_str()]).unwrap();
        drop(held);
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        let report = store.gc(DAY, DAY, true).unwrap();
        assert_eq!(report.blobs_leased, 1);
        drop(lease);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lease is live while any process holds its lock: one a forked child still holds after
    /// the parent let its own descriptor go keeps its blob, and the child's exit frees it.
    #[test]
    fn a_lease_lives_as_long_as_any_holder_of_its_lock() {
        use std::os::unix::io::AsRawFd;
        if vk_testchild::rerun_alone("tests::a_lease_lives_as_long_as_any_holder_of_its_lock") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcfork-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let chunk = store.put_blob(&[8u8; 4096]).unwrap();
        std::fs::create_dir_all(dir.join(LEASES_DIR)).unwrap();
        let path = dir.join(LEASES_DIR).join("forked");
        std::fs::write(&path, format!("{}\n", hex(&chunk))).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: plain syscalls on descriptors this test owns; the child runs only
        // async-signal-safe calls (read, _exit) before it exits.
        let pid = unsafe {
            assert_eq!(
                libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB),
                0
            );
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            let pid = libc::fork();
            if pid == 0 {
                libc::close(fds[1]);
                let mut b = 0u8;
                libc::read(fds[0], (&mut b as *mut u8).cast(), 1);
                libc::_exit(0);
            }
            libc::close(fds[0]);
            pid
        };
        assert!(pid > 0);
        // The parent's descriptor goes; the child's copy of it still holds the lock.
        drop(file);
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.blobs_leased, 1);
        assert!(store.find_blob(&hex(&chunk)).is_some());
        assert!(path.exists(), "a live lease stays");

        // SAFETY: closing the pipe's write end lets the child exit; it is then reaped.
        unsafe {
            libc::close(fds[1]);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.blobs_leased, 0);
        assert!(store.find_blob(&hex(&chunk)).is_none());
        assert!(!path.exists(), "a dead lease goes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The leases are read strictly: an entry that is not a plain file, or a lease that cannot
    /// be read, stops the pass before anything is removed. A lease protects its blob even with
    /// no grace at all.
    #[test]
    fn gc_refuses_leases_it_cannot_read_and_honours_one_without_grace() {
        let dir =
            std::env::temp_dir().join(format!("vk-regserve-gcbadlease-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let chunk = store.put_blob(&[9u8; 4096]).unwrap();
        let other = store.put_blob(&[10u8; 4096]).unwrap();
        let lease = {
            let held = store.lock_shared().unwrap();
            let mut lease = store.lease(&held).unwrap();
            lease.add(&held, [hex(&chunk).as_str()]).unwrap();
            lease
        };

        let odd = dir.join(LEASES_DIR).join("a-dir");
        std::fs::create_dir(&odd).unwrap();
        assert!(store.gc(Duration::ZERO, Duration::ZERO, false).is_err());
        assert!(
            store.find_blob(&hex(&other)).is_some(),
            "nothing was removed"
        );
        std::fs::remove_dir(&odd).unwrap();

        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.join(LEASES_DIR).join("unreadable");
            std::fs::write(&unreadable, b"").unwrap();
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(store.gc(Duration::ZERO, Duration::ZERO, false).is_err());
            assert!(
                store.find_blob(&hex(&other)).is_some(),
                "nothing was removed"
            );
            std::fs::remove_file(&unreadable).unwrap();
        }

        let report = store.gc(Duration::ZERO, Duration::ZERO, false).unwrap();
        assert_eq!(report.blobs_leased, 1);
        assert!(
            store.find_blob(&hex(&chunk)).is_some(),
            "a leased blob stays"
        );
        assert!(store.find_blob(&hex(&other)).is_none());
        drop(lease);
        let _ = std::fs::remove_dir_all(&dir);
    }

    in_both_layouts! {
    /// The grace window: an unreferenced-but-fresh blob (a multi-request HTTP push
    /// in flight) survives the sweep, and a fresh digest-pinned manifest (sidecar,
    /// no tag) roots the old chunks it references. Once everything ages past the
    /// grace window, a second pass sweeps it all. Stale upload sessions age out;
    /// a live one stays.
    fn gc_grace_protects_inflight_pushes_and_digest_pins() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-gcgrace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let chunk = store.put_blob(&[5u8; 4096]).unwrap();
        let inflight = store.put_blob(&[6u8; 4096]).unwrap();
        let body = manifest_body(&format!("sha256:{}", hex(&chunk)), &[&chunk]);
        let pin = format!("sha256:{}", sha256_hex_raw(&body));
        let pinned = store
            .put_manifest("repo", &pin, DEFAULT_MANIFEST_TYPE, &body)
            .unwrap();
        std::fs::write(crate::path_of(store.upload_path("9-0")), b"stale").unwrap();
        std::fs::write(crate::path_of(store.upload_path("9-1")), b"live").unwrap();

        // age everything, then refresh what should count as in-flight: the
        // unreferenced blob, the digest-pinned manifest, one upload session.
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.find_blob(&hex(&inflight)).unwrap().0);
        touch(&store.find_blob(&hex(&pinned)).unwrap().0);
        touch(&store.upload_path("9-1"));

        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.tags_dropped, 0);
        assert_eq!(report.manifests_dropped, 0, "a fresh pin must stay rooted");
        assert_eq!(
            report.blobs_dropped, 0,
            "grace + pin must protect all blobs"
        );
        assert_eq!(report.uploads_dropped, 1);
        assert!(store.has_blob(&hex(&inflight)));
        assert!(
            store.has_blob(&hex(&chunk)),
            "the pin must root its old chunk"
        );
        assert!(!crate::path_of(store.upload_path("9-0")).exists());
        assert!(crate::path_of(store.upload_path("9-1")).exists());

        // has_blob above re-bumped the mtimes — age everything out again and the
        // pin, its chunk, the in-flight blob and the last upload all sweep.
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.manifests_dropped, 1);
        assert_eq!(report.blobs_dropped, 3);
        assert_eq!(report.uploads_dropped, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    /// Manifest annotations override the window: kept tags survive any idleness,
    /// expired tags are dropped regardless of use, and future expiries survive.
    #[test]
    fn gc_honours_a_manifests_retention() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut chunks = HashMap::new();
        for (byte, tag, key, value) in [
            (1, "kept", RETENTION_ANNOTATION, RETENTION_KEEP.to_string()),
            (2, "expired", EXPIRES_ANNOTATION, (now - 60).to_string()),
            (3, "later", EXPIRES_ANNOTATION, (now + 3600).to_string()),
            (4, "idle", "other", "x".to_string()),
        ] {
            let chunk = store.put_blob(&[byte; 4096]).unwrap();
            let mut body: serde_json::Value =
                serde_json::from_slice(&manifest_body(&chunk, &[&chunk])).unwrap();
            body["annotations"] = serde_json::json!({ key: value });
            store
                .put_manifest(
                    "repo",
                    tag,
                    DEFAULT_MANIFEST_TYPE,
                    &serde_json::to_vec(&body).unwrap(),
                )
                .unwrap();
            chunks.insert(tag, chunk);
        }
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.tag_path("repo", "expired"));

        // A dry run counts the annotated drops too, and removes nothing.
        let dry = store.gc(DAY * 30, DAY, true).unwrap();
        assert_eq!(dry.tags_dropped, 2);
        for tag in chunks.keys() {
            assert!(
                crate::path_of(store.tag_path("repo", tag)).exists(),
                "{tag}"
            );
        }

        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.tags_dropped, 2);
        // A dropped tag's blobs are past the grace window, so this same pass sweeps them;
        // probe via paths only, as get_manifest would bump the mtimes.
        for (tag, present) in [
            ("kept", true),
            ("expired", false),
            ("later", true),
            ("idle", false),
        ] {
            assert_eq!(
                crate::path_of(store.tag_path("repo", tag)).exists(),
                present,
                "{tag}"
            );
            assert_eq!(
                store.find_blob(&hex(&chunks[tag])).is_some(),
                present,
                "{tag}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Incompressible bytes, so a blob's stored size is its length.
    fn noise(seed: u8, len: usize) -> Vec<u8> {
        let mut x = (u64::from(seed) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    /// A size-capped policy over `build-cache` that never ages a tag out and keeps `win-` tags.
    fn cap_policy(max_bytes: Option<u64>, dry_run: bool) -> GcPolicy {
        GcPolicy {
            retention: None,
            grace: DAY,
            repository: Some("build-cache".into()),
            keep_prefixes: vec!["win-".into()],
            max_bytes,
            free_bytes: None,
            min_age: DAY,
            dry_run,
            wait: Wait::Block,
            lower_planning: None,
        }
    }

    fn done(outcome: GcOutcome) -> GcReport {
        match outcome {
            GcOutcome::Done(report) => report,
            GcOutcome::Busy => panic!("the store lock was busy"),
        }
    }

    in_both_layouts! {
    /// The size phase drops the least recently used tags of its repository first, frees a chunk
    /// two tags share only with the last of them, and never drops a tag used within its floor,
    /// one a manifest keeps, a kept prefix, or another repository's. A dry run counts what a
    /// real pass does.
    fn gc_caps_the_cache_least_recently_used_first() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-gccap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let chunk = |seed: u8| store.put_blob(&noise(seed, 64 * 1024)).unwrap();
        let shared = chunk(0);
        let mut chunks = HashMap::new();
        let now = SystemTime::now();
        for (seed, repo, tag, days, keep) in [
            (1, "build-cache", "old", 10, false),
            (2, "build-cache", "mid", 5, false),
            (3, "build-cache", "new", 2, false),
            (4, "build-cache", "recent", 0, false),
            (5, "build-cache", "win-layer", 20, false),
            (6, "build-cache", "kept", 20, true),
            (7, "mine", "x", 30, false),
        ] {
            let c = chunk(seed);
            let layers: Vec<&str> = if seed <= 2 {
                vec![&c, &shared]
            } else {
                vec![&c]
            };
            let mut body: serde_json::Value =
                serde_json::from_slice(&manifest_body(&c, &layers)).unwrap();
            if keep {
                body["annotations"] = serde_json::json!({ RETENTION_ANNOTATION: RETENTION_KEEP });
            }
            store
                .put_manifest(
                    repo,
                    tag,
                    DEFAULT_MANIFEST_TYPE,
                    &serde_json::to_vec(&body).unwrap(),
                )
                .unwrap();
            chunks.insert(tag, (repo, c, days));
        }
        backdate_all(&dir, now - DAY * 100);
        for (tag, (repo, _, days)) in &chunks {
            let used = now - DAY * *days - Duration::from_secs(3600);
            let used = if *days == 0 { now } else { used };
            std::fs::File::open(crate::path_of(store.tag_path(repo, tag)))
                .unwrap()
                .set_modified(used)
                .unwrap();
        }
        let present = |tag: &str| {
            let (repo, c, _) = &chunks[tag];
            (
                crate::path_of(store.tag_path(repo, tag)).exists(),
                store.find_blob(&hex(c)).is_some(),
            )
        };

        // Everything it may drop: the three tags older than the floor.
        let all = done(store.gc_with(&cap_policy(Some(0), true)).unwrap());
        assert_eq!(all.tags_capped, 3);
        assert_eq!(all.tags_dropped, 0, "no retention, nothing by age");
        let before = all.bytes_before.unwrap();
        assert!(
            all.bytes_after.unwrap() > 0,
            "what it may not drop stays counted"
        );

        // Just under the current size: the oldest goes, and the chunk it shares stays.
        let dry = done(store.gc_with(&cap_policy(Some(before - 1), true)).unwrap());
        let real = done(store.gc_with(&cap_policy(Some(before - 1), false)).unwrap());
        assert_eq!((dry.tags_capped, real.tags_capped), (1, 1));
        assert_eq!(dry.bytes_after, real.bytes_after);
        assert_eq!(real.bytes_freed, before - real.bytes_after.unwrap());
        assert_eq!(present("old"), (false, false));
        assert_eq!(present("mid"), (true, true));
        assert!(store.find_blob(&hex(&shared)).is_some());

        // Nothing fits: the shared chunk goes with the last tag that held it; the rest stays.
        let real = done(store.gc_with(&cap_policy(Some(0), false)).unwrap());
        assert_eq!(real.tags_capped, 2);
        assert!(store.find_blob(&hex(&shared)).is_none());
        for tag in ["mid", "new"] {
            assert_eq!(present(tag), (false, false), "{tag}");
        }
        for tag in ["recent", "win-layer", "kept", "x"] {
            assert_eq!(present(tag), (true, true), "{tag}");
        }
        assert_eq!(
            real.bytes_after,
            Some(real.bytes_before.unwrap() - real.bytes_freed)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    /// A pass asked to free some space stops once it has; one that may not wait for the lock
    /// finds it held by a reader and does nothing.
    #[test]
    fn gc_frees_what_it_is_asked_for_and_can_give_up_on_the_lock() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcfree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let now = SystemTime::now();
        let mut chunks = Vec::new();
        for (seed, tag, days) in [(1, "a", 9), (2, "b", 8), (3, "c", 7)] {
            let c = store.put_blob(&noise(seed, 64 * 1024)).unwrap();
            store
                .put_manifest(
                    "build-cache",
                    tag,
                    DEFAULT_MANIFEST_TYPE,
                    &manifest_body(&c, &[&c]),
                )
                .unwrap();
            chunks.push((tag, c, days));
        }
        backdate_all(&dir, now - DAY * 100);
        for (tag, _, days) in &chunks {
            std::fs::File::open(crate::path_of(store.tag_path("build-cache", tag)))
                .unwrap()
                .set_modified(now - DAY * *days)
                .unwrap();
        }
        let policy = GcPolicy {
            max_bytes: None,
            free_bytes: Some(1),
            ..cap_policy(None, false)
        };

        let held = store.lock_shared().unwrap();
        let busy = store.gc_with(&GcPolicy {
            wait: Wait::Try,
            ..policy.clone()
        });
        assert!(matches!(busy, Ok(GcOutcome::Busy)));
        drop(held);

        let report = done(store.gc_with(&policy).unwrap());
        assert_eq!(report.tags_capped, 1);
        assert!(report.bytes_freed >= 64 * 1024);
        for (tag, c, _) in &chunks {
            let kept = *tag != "a";
            assert_eq!(
                crate::path_of(store.tag_path("build-cache", tag)).exists(),
                kept,
                "{tag}"
            );
            assert_eq!(store.find_blob(&hex(c)).is_some(), kept, "{tag}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Digests round-trip through their bytes. Other names stay verbatim and distinct
    /// from digests, including in the mark.
    #[test]
    fn a_gc_hex_is_a_digest_s_bytes_or_the_name() {
        let hex = "0123456789abcdef".repeat(4);
        let key = Hex::of(&hex);
        assert!(matches!(key, Hex::Digest(d) if d[0] == 0x01 && d[31] == 0xef));
        assert_eq!(key.to_string(), hex);
        for other in [
            hex.to_uppercase(),
            hex[1..].to_string(),
            format!("{hex}0"),
            "x".into(),
        ] {
            let o = Hex::of(&other);
            assert!(matches!(o, Hex::Other(_)), "{other}");
            assert_eq!(o.to_string(), other);
            assert_ne!(o, key);
        }
        let mut marks: Marks = Marks::default();
        marks.insert(&hex);
        marks.insert("sha512-or-other");
        assert!(marks.contains(&key));
        assert!(marks.contains(&Hex::of("sha512-or-other")));
        assert!(!marks.contains(&Hex::of(&"0".repeat(64))));
        assert!(!marks.contains(&Hex::of(&hex.to_uppercase())));
    }

    /// With a constant hash, marking one digest makes every digest read as marked.
    /// A collision can spare an extra blob but cannot drop a marked one.
    #[test]
    fn a_mark_collision_keeps_never_drops() {
        #[derive(Default)]
        struct Constant;
        impl std::hash::Hasher for Constant {
            fn finish(&self) -> u64 {
                7
            }
            fn write(&mut self, _: &[u8]) {}
        }
        let mut marks: Marks<BuildHasherDefault<Constant>> = Marks::default();
        let marked: Vec<String> = (0..4u8).map(|i| format!("{i:02x}").repeat(32)).collect();
        for hex in &marked {
            marks.insert(hex);
        }
        for hex in &marked {
            assert!(marks.contains(&Hex::of(hex)), "{hex}");
        }
        assert!(marks.contains(&Hex::of(&"ff".repeat(32))));
        // Other names are held whole, so they never collide.
        assert!(!marks.contains(&Hex::of(".tmp.1.1")));
    }

    /// A pass confined to one repository drops only its tags, keeps every other repository's
    /// manifests whether tagged or pushed by digest alone, still honours an annotated expiry
    /// with no retention of its own, refuses a scope that names no repository, and gives up
    /// on a lock a reader holds when told not to wait.
    #[test]
    fn gc_with_confines_its_drops_to_one_repository() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcscope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let put = |repo: &str, tag: &str, seed: u8, annotations: Option<serde_json::Value>| {
            let chunk = store.put_blob(&[seed; 4096]).unwrap();
            let mut body: serde_json::Value =
                serde_json::from_slice(&manifest_body(&chunk, &[&chunk])).unwrap();
            if let Some(a) = annotations {
                body["annotations"] = a;
            }
            let body = serde_json::to_vec(&body).unwrap();
            let tag = if tag == "@" {
                format!("sha256:{}", sha256_hex_raw(&body))
            } else {
                tag.to_string()
            };
            store
                .put_manifest(repo, &tag, DEFAULT_MANIFEST_TYPE, &body)
                .unwrap();
            chunk
        };
        let idle = put("build-cache", "idle", 1, None);
        let expired = put(
            "build-cache",
            "expired",
            2,
            Some(serde_json::json!({ EXPIRES_ANNOTATION: "1" })),
        );
        let other = put("mine", "t", 3, None);
        let pinned = put("mine", "@", 4, None);
        let nested = put("build-cache/x", "t", 5, None);
        let kept = put("build-cache", "win-layer", 6, None);
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        let policy = GcPolicy {
            retention: None,
            grace: Duration::ZERO,
            repository: Some("build-cache".into()),
            keep_prefixes: vec!["win-".into()],
            ..GcPolicy::new(Duration::ZERO, Duration::ZERO, false)
        };

        let held = store.lock_shared().unwrap();
        let busy = store.gc_with(&GcPolicy {
            wait: Wait::Try,
            ..policy.clone()
        });
        assert!(matches!(busy, Ok(GcOutcome::Busy)));
        drop(held);
        for bad in ["./build-cache", "build-cache/", ""] {
            let r = store.gc_with(&GcPolicy {
                repository: Some(bad.into()),
                ..policy.clone()
            });
            assert!(r.is_err(), "{bad:?}");
        }

        let GcOutcome::Done(r) = store.gc_with(&policy).unwrap() else {
            panic!("the lock was free");
        };
        assert_eq!(r.tags_dropped, 1, "only the expired tag, with no retention");
        assert!(store.find_blob(&hex(&expired)).is_none());
        for (what, d) in [
            ("an idle tag with no retention", &idle),
            ("another repository's tag", &other),
            ("another repository's digest push", &pinned),
            ("a nested repository's tag", &nested),
            ("a kept prefix", &kept),
        ] {
            assert!(store.find_blob(&hex(d)).is_some(), "{what} was swept");
        }

        // With a retention, the idle tag goes too, and nothing outside the scope.
        let GcOutcome::Done(r) = store
            .gc_with(&GcPolicy {
                retention: Some(DAY),
                ..policy
            })
            .unwrap()
        else {
            panic!("the lock was free");
        };
        assert_eq!(r.tags_dropped, 1);
        assert!(store.find_blob(&hex(&idle)).is_none());
        for d in [&other, &pinned, &nested, &kept] {
            assert!(store.find_blob(&hex(d)).is_some());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What changes while the pass plans, with no exclusive lock held, is honoured when it acts:
    /// a tag used since keeps the drop it was planned for from happening, and a tag pointed at a
    /// manifest the plan did not mark keeps that manifest's chunks. The longest exclusive spell
    /// is reported.
    #[test]
    fn gc_honours_what_changes_while_it_plans() {
        let dir =
            std::env::temp_dir().join(format!("vk-regserve-gcbetween-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let used = store.put_blob(&[21u8; 4096]).unwrap();
        let repointed = store.put_blob(&[22u8; 4096]).unwrap();
        let orphan = store.put_blob(&[23u8; 4096]).unwrap();
        store
            .put_manifest(
                "repo",
                "used",
                DEFAULT_MANIFEST_TYPE,
                &manifest_body(&used, &[&used]),
            )
            .unwrap();
        // A manifest nothing tags: the plan marks nothing of it.
        let body = manifest_body(&repointed, &[&repointed]);
        let pin = format!("sha256:{}", sha256_hex_raw(&body));
        store
            .put_manifest("repo", &pin, DEFAULT_MANIFEST_TYPE, &body)
            .unwrap();
        store
            .put_manifest(
                "repo",
                "moving",
                DEFAULT_MANIFEST_TYPE,
                &manifest_body(&orphan, &[&orphan]),
            )
            .unwrap();
        backdate_all(&dir, SystemTime::now() - DAY * 100);

        let once = Cell::new(false);
        let between = |_: Phase| {
            if once.replace(true) {
                return;
            }
            // Used since the plan read it.
            touch(&store.tag_path("repo", "used"));
            // Pointed at the old, unmarked manifest, which a tag write alone does not touch.
            let tag = crate::path_of(store.tag_path("repo", "moving"));
            std::fs::write(&tag, &pin).unwrap();
            std::fs::File::open(&tag)
                .unwrap()
                .set_modified(SystemTime::now() - DAY * 100)
                .unwrap();
        };
        let GcOutcome::Done(r) = store
            .gc_between(&GcPolicy::new(DAY * 30, DAY, false), &between)
            .unwrap()
        else {
            panic!("the lock was free");
        };
        assert!(
            crate::path_of(store.tag_path("repo", "used")).exists(),
            "a tag used meanwhile stays"
        );
        assert!(store.find_blob(&hex(&used)).is_some());
        assert!(
            store.find_blob(&hex(&repointed)).is_some(),
            "what a tag names now is kept, though the plan never marked it"
        );
        assert!(
            store.find_blob(&hex(&orphan)).is_none(),
            "what it named before goes"
        );
        assert!(r.longest_hold > Duration::ZERO);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store for the size-phase cases: manifests over incompressible chunks, everything dated
    /// far past any window but what a case dates again.
    struct CapStore {
        dir: PathBuf,
        store: Store,
    }

    impl CapStore {
        fn new(name: &str) -> CapStore {
            let dir =
                crate::testtmp::root().join(format!("vk-regserve-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let store = Store::new(dir.clone()).unwrap();
            CapStore { dir, store }
        }
        fn chunk(&self, seed: u8) -> String {
            self.store.put_blob(&noise(seed, 64 * 1024)).unwrap()
        }
        /// Tag `repo:tag` (a `sha256:` tag pushes by digest) over `layers`, the first its config.
        fn tag(&self, repo: &str, tag: &str, layers: &[&str]) -> String {
            let body = manifest_body(layers[0], layers);
            let tag = if tag == "@" {
                format!("sha256:{}", sha256_hex_raw(&body))
            } else {
                tag.to_string()
            };
            self.store
                .put_manifest(repo, &tag, DEFAULT_MANIFEST_TYPE, &body)
                .unwrap()
        }
        fn age_all(&self) {
            backdate_all(&self.dir, SystemTime::now() - DAY * 100);
        }
        fn used(&self, repo: &str, tag: &str, ago: Duration) {
            self.used_before(repo, tag, SystemTime::now(), ago);
        }
        /// Mark `repo:tag` used `ago` before `at`.
        fn used_before(&self, repo: &str, tag: &str, at: SystemTime, ago: Duration) {
            std::fs::File::open(crate::path_of(self.store.tag_path(repo, tag)))
                .unwrap()
                .set_modified(at - ago)
                .unwrap();
        }
        fn has(&self, digest: &str) -> bool {
            self.store.find_blob(&hex(digest)).is_some()
        }
    }

    impl Drop for CapStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    in_both_layouts! {
    /// What changes between the spells of a pass, one item each under test, is honoured: a
    /// dangling tag's manifest pushed meanwhile keeps its chunk; a tag re-pointed, a manifest
    /// pushed by digest alone and a lease taken before the sweep keep theirs; and what the last
    /// spell would remove, sidecar or marker, is checked again in it.
    fn gc_honours_what_changes_between_its_spells() {
        let c = CapStore::new("gcspells");
        let (dangling, repointed, pinned, leased, gone, redone) = (
            c.chunk(1),
            c.chunk(2),
            c.chunk(3),
            c.chunk(4),
            c.chunk(5),
            c.chunk(6),
        );
        // A tag naming a manifest the store does not have yet.
        let body = manifest_body(&dangling, &[&dangling]);
        let missing = format!("sha256:{}", sha256_hex_raw(&body));
        let tag = crate::path_of(c.store.tag_path("repo", "dangling"));
        std::fs::create_dir_all(tag.parent().unwrap()).unwrap();
        std::fs::write(&tag, &missing).unwrap();
        // Manifests no tag names, over chunks nothing marks.
        let repointed_body = manifest_body(&repointed, &[&repointed]);
        let repointed_manifest = format!("sha256:{}", sha256_hex_raw(&repointed_body));
        c.store.put_blob(&repointed_body).unwrap();
        let pinned_body = manifest_body(&pinned, &[&pinned]);
        // An idle tag the pass drops, whose manifest the last spell finds pushed again.
        let redone_manifest = c.tag("repo", "redone", &[&redone]);
        // Its membership in another repository, which the pass would drop with the blob.
        let marker = crate::path_of(c.store.repo_blob_path("other", &hex(&redone_manifest)));
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(&marker, b"").unwrap();
        c.tag("repo", "moving", &[&gone]);
        c.age_all();
        c.used("repo", "dangling", Duration::ZERO);
        c.used("repo", "moving", Duration::ZERO);

        let lease = std::cell::RefCell::new(None);
        let between = |phase: Phase| match phase {
            Phase::Drops => {
                // Pushed now, as a blob alone: no sidecar, no tag write.
                c.store.put_blob(&body).unwrap();
            }
            Phase::Sweep if lease.borrow().is_none() => {
                let tag = crate::path_of(c.store.tag_path("repo", "moving"));
                std::fs::write(&tag, &repointed_manifest).unwrap();
                c.store
                    .put_manifest(
                        "repo",
                        &format!("sha256:{}", sha256_hex_raw(&pinned_body)),
                        DEFAULT_MANIFEST_TYPE,
                        &pinned_body,
                    )
                    .unwrap();
                let held = c.store.lock_shared().unwrap();
                let mut l = c.store.lease(&held).unwrap();
                l.add(&held, [hex(&leased).as_str()]).unwrap();
                *lease.borrow_mut() = Some(l);
            }
            Phase::Folds | Phase::Sweep => {}
            Phase::Last => {
                if c.store.find_blob(&hex(&redone_manifest)).is_none() {
                    c.tag("repo", "@", &[&redone]);
                }
            }
        };
        let policy = GcPolicy::new(DAY * 30, DAY, false);
        let GcOutcome::Done(r) = c.store.gc_between(&policy, &between).unwrap() else {
            panic!("the lock was free");
        };
        assert!(!r.incomplete);
        assert!(
            c.has(&dangling),
            "a dangling tag's manifest, pushed meanwhile"
        );
        assert!(c.has(&repointed), "what a tag re-pointed meanwhile names");
        assert!(
            c.has(&pinned),
            "what a manifest pushed by digest meanwhile names"
        );
        assert!(
            c.has(&leased) && r.blobs_leased == 1,
            "what a lease taken meanwhile names"
        );
        // A mark only grows within a pass: what the tag named when planned is left to the next.
        assert!(c.has(&gone));
        assert!(
            c.store.find_blob(&hex(&redone_manifest)).is_some()
                && std::fs::read_dir(c.dir.join("repos/repo/manifests"))
                    .unwrap()
                    .flatten()
                    .any(|e| e.file_name() == hex(&redone_manifest).as_str()),
            "a manifest pushed again before the last spell keeps its sidecar"
        );
        assert!(
            marker.exists(),
            "a blob pushed again before the last spell keeps its markers"
        );
        drop(lease);
    }
    }

    in_both_layouts! {
    /// A use before the drop check saves the tag and its content under both age and size
    /// limits, even with an unchanged dir mtime. A dry run reports the same.
    fn gc_keeps_the_content_of_a_tag_used_before_its_drop() {
        for (capped, dry_run) in [(false, false), (true, false), (false, true), (true, true)] {
            let c = CapStore::new("gcused");
            let (layer, idle_layer) = (c.chunk(1), c.chunk(2));
            let child = c.tag("repo", "@", &[&layer]);
            let index = serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{"mediaType": DEFAULT_MANIFEST_TYPE, "digest": child, "size": 1}],
            });
            let index = c
                .store
                .put_manifest(
                    "repo",
                    "used",
                    "application/vnd.oci.image.index.v1+json",
                    index.to_string().as_bytes(),
                )
                .unwrap();
            // Removing the idle tag from the same repo would force a rescan and mask the bug.
            let idle_manifest = c.tag("other", "idle", &[&idle_layer]);
            c.age_all();
            // A dir written within the last second is read again anyway.
            std::fs::File::open(path_of(c.store.tag_path("repo", "used")).parent().unwrap())
                .unwrap()
                .set_modified(SystemTime::now() - DAY * 100)
                .unwrap();
            let between = |phase: Phase| {
                if phase == Phase::Drops {
                    assert_eq!(c.store.has_manifests("repo", &["used"]).unwrap(), [true]);
                }
            };
            let policy = GcPolicy {
                retention: (!capped).then_some(DAY * 30),
                max_bytes: capped.then_some(0),
                ..GcPolicy::new(DAY * 30, DAY, dry_run)
            };
            let GcOutcome::Done(r) = c.store.gc_between(&policy, &between).unwrap() else {
                panic!("the lock was free");
            };
            let case = format!("capped: {capped}, dry run: {dry_run}");
            assert_eq!(
                (r.tags_dropped, r.tags_capped),
                (usize::from(!capped), usize::from(capped)),
                "{case}"
            );
            assert_eq!(
                (r.blobs_dropped, r.manifests_dropped),
                (2, 1),
                "only the idle tag's: {case}"
            );
            for kept in [&index, &child, &layer] {
                assert!(c.has(kept), "{kept} was swept: {case}");
            }
            for idle in [&idle_manifest, &idle_layer] {
                assert_eq!(c.has(idle), dry_run, "{case}");
            }
            let pulled = c.store.get_manifest("repo", "used").unwrap();
            assert_eq!(pulled.unwrap().0, index, "{case}");
        }
    }
    }

    in_both_layouts! {
    /// An idle tag pulled after the pass planned to drop it, before any of its spells, is kept
    /// with everything it names, though a pull leaves its directory's mtime as it was.
    fn gc_keeps_what_a_tag_pulled_before_its_drop_names() {
        // One tag to a spell: pulled before the first of the drops, or between two of them.
        for spell in 1..=3 {
            let c = CapStore::new(&format!("gcpulled{spell}"));
            let tags = [1u8, 2, 3].map(|n| {
                let layer = c.chunk(n);
                let name = format!("t{n}");
                let manifest = c.tag("repo", &name, &[&layer]);
                (name, manifest, layer)
            });
            c.age_all();
            for d in ["repos/repo/tags", "repos/repo/manifests"] {
                std::fs::File::open(c.dir.join(d))
                    .unwrap()
                    .set_modified(SystemTime::now() - DAY * 100)
                    .unwrap();
            }
            let spells = Cell::new(0);
            let pulled = std::cell::RefCell::new(Vec::new());
            let between = |phase: Phase| {
                if phase != Phase::Drops {
                    return;
                }
                spells.set(spells.get() + 1);
                if spells.get() == spell {
                    // Those the drops before this one took are gone.
                    for (name, manifest, layer) in &tags {
                        if let Some((digest, ..)) = c.store.get_manifest("repo", name).unwrap() {
                            assert_eq!(&digest, manifest);
                            pulled.borrow_mut().push((name, layer));
                        }
                    }
                }
            };
            let policy = GcPolicy::new(DAY * 30, DAY, false);
            let GcOutcome::Done(r) = c.store.gc_between(&policy, &between).unwrap() else {
                panic!("the lock was free");
            };
            let dropped = spell - 1;
            assert_eq!((r.tags_dropped, r.blobs_dropped), (dropped, 2 * dropped));
            assert_eq!(pulled.borrow().len(), 3 - dropped);
            for (name, layer) in pulled.borrow().iter() {
                assert!(c.store.get_manifest("repo", name).unwrap().is_some());
                assert!(c.has(layer));
            }
        }
    }
    }

    /// A dry run counts a tag it drops as gone in every later spell, though the tag is still
    /// there and its dir is read again; so it counts the blobs that only that tag named.
    #[test]
    fn a_dry_run_counts_its_dropped_tags_as_gone_throughout() {
        let c = CapStore::new("gcdrygone");
        let old = c.chunk(1);
        c.tag("repo", "old", &[&old]);
        c.age_all();
        let other = c.chunk(2);
        let between = |phase: Phase| {
            if phase == Phase::Sweep {
                // Another tag written: the dir is read again in the next spell.
                c.tag("repo", "new", &[&other]);
            }
        };
        let GcOutcome::Done(r) = c
            .store
            .gc_between(&GcPolicy::new(DAY * 30, DAY, true), &between)
            .unwrap()
        else {
            panic!("the lock was free");
        };
        assert_eq!(r.tags_dropped, 1);
        assert_eq!(r.blobs_dropped, 2, "the dropped tag's manifest and chunk");
        assert!(c.has(&old), "a dry run removes nothing");
    }

    /// Under [`Wait::Try`], a spell that cannot be had within its patience ends the pass
    /// partway: what was done stays done, the rest is left, and the report says so.
    #[test]
    fn a_try_pass_finishes_partway_when_the_lock_stays_held() {
        let c = CapStore::new("gctry");
        let chunks: Vec<String> = (1..=4).map(|seed| c.chunk(seed)).collect();
        for (n, chunk) in chunks.iter().enumerate() {
            c.tag("repo", &format!("t{n}"), &[chunk]);
        }
        c.age_all();
        let held = std::cell::RefCell::new(None);
        let sweeps = Cell::new(0);
        let between = |phase: Phase| {
            if phase == Phase::Sweep {
                sweeps.set(sweeps.get() + 1);
                if sweeps.get() == 2 {
                    *held.borrow_mut() = Some(c.store.lock_shared().unwrap());
                }
            }
        };
        let policy = GcPolicy {
            wait: Wait::Try,
            ..GcPolicy::new(DAY * 30, DAY, false)
        };
        let GcOutcome::Done(r) = c.store.gc_between(&policy, &between).unwrap() else {
            panic!("the first spells were free");
        };
        assert!(r.incomplete);
        assert_eq!(r.tags_dropped, 4);
        assert_eq!(
            r.blobs_dropped, 1,
            "one spell of one blob before the lock was held"
        );
        drop(held);
    }

    /// What the size phase drops a tag for and what it frees: nothing a fresh sidecar, another
    /// repository's manifest — tagged or pushed by digest alone — or a lease keeps, and a chunk
    /// two dropped tags name only once both are gone.
    #[test]
    fn gc_caps_around_what_other_roots_keep() {
        let c = CapStore::new("gccaproots");
        let (fresh, pin, shared, leased, twin) =
            (c.chunk(1), c.chunk(2), c.chunk(3), c.chunk(4), c.chunk(5));
        let fresh_manifest = c.tag("build-cache", "fresh", &[&fresh]);
        c.tag("mine", "@", &[&pin]);
        let child = c.tag("build-cache", "@", &[&shared]);
        c.tag("mine", "m", &[&shared]);
        let index = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{ "mediaType": DEFAULT_MANIFEST_TYPE, "digest": child, "size": 1 }],
        })
        .to_string()
        .into_bytes();
        c.store
            .put_manifest(
                "build-cache",
                "idx",
                "application/vnd.oci.image.index.v1+json",
                &index,
            )
            .unwrap();
        c.tag("build-cache", "leased", &[&leased]);
        c.tag("build-cache", "twin-a", &[&twin]);
        c.tag("build-cache", "twin-b", &[&twin]);
        let lease = {
            let held = c.store.lock_shared().unwrap();
            let mut lease = c.store.lease(&held).unwrap();
            lease.add(&held, [hex(&leased).as_str()]).unwrap();
            lease
        };
        c.age_all();
        touch(&c.store.find_blob(&hex(&fresh_manifest)).unwrap().0);

        let policy = GcPolicy {
            grace: Duration::from_secs(3600),
            min_age: Duration::from_secs(3600),
            ..cap_policy(Some(0), false)
        };
        let r = done(c.store.gc_with(&policy).unwrap());
        assert_eq!(r.tags_capped, 5, "fresh, idx, leased, twin-a, twin-b");
        assert!(c.has(&fresh), "a fresh manifest's sidecar keeps it");
        assert!(c.has(&pin), "another repository's digest push is kept");
        assert!(
            c.has(&shared),
            "an index child another repository tags is kept"
        );
        assert!(
            c.has(&leased) && r.blobs_leased == 1,
            "a leased chunk is kept"
        );
        assert!(
            !c.has(&twin),
            "a chunk two dropped tags named goes with both"
        );
        assert_eq!(
            r.bytes_after,
            Some(r.bytes_before.unwrap() - r.bytes_freed),
            "the sweep says what is left"
        );
        drop(lease);
    }

    in_both_layouts! {
    /// The edges of the size phase: both storage forms of a blob freed and counted, a tag aged
    /// out counted as dropped and not capped, the floor's boundary, an annotated expiry with no
    /// retention, a byte cap and a free target together, and the scope's repository exactly.
    fn gc_size_phase_edges() {
        let c = CapStore::new("gccapedges");
        let (old, both, mid, young, expiring, nested) = (
            c.chunk(1),
            c.chunk(2),
            c.chunk(3),
            c.chunk(4),
            c.chunk(5),
            c.chunk(6),
        );
        c.tag("build-cache", "old", &[&old]);
        c.tag("build-cache", "both", &[&both]);
        c.tag("build-cache", "mid", &[&mid]);
        c.tag("build-cache", "young", &[&young]);
        let mut body: serde_json::Value =
            serde_json::from_slice(&manifest_body(&expiring, &[&expiring])).unwrap();
        body["annotations"] = serde_json::json!({ EXPIRES_ANNOTATION: "1" });
        c.store
            .put_manifest(
                "build-cache",
                "expiring",
                DEFAULT_MANIFEST_TYPE,
                &serde_json::to_vec(&body).unwrap(),
            )
            .unwrap();
        c.tag("build-cache/x", "nested", &[&nested]);
        // `both` stored in both forms as well.
        let zstd = crate::path_of(c.store.zstd_blob_path(&hex(&both)));
        std::fs::create_dir_all(zstd.parent().unwrap()).unwrap();
        std::fs::write(&zstd, vec![1u8; 1000]).unwrap();
        c.age_all();
        // Every pass reads ages at `at`, however long the test takes to get to it.
        let at = SystemTime::now();
        *c.store.gc_clock.lock().unwrap() = Some(at);
        c.used_before("build-cache", "old", at, DAY * 40);
        c.used_before("build-cache", "both", at, DAY * 9);
        c.used_before("build-cache", "mid", at, DAY + Duration::from_secs(60));
        c.used_before("build-cache", "young", at, DAY - Duration::from_secs(60));

        assert!(
            c.store
                .gc_with(&GcPolicy {
                    repository: Some("./build-cache".into()),
                    ..cap_policy(None, true)
                })
                .is_err(),
            "a scope that names no repository is refused"
        );

        // No retention: only the annotated expiry goes.
        let r = done(c.store.gc_with(&cap_policy(None, false)).unwrap());
        assert_eq!((r.tags_dropped, r.tags_capped), (1, 0));
        assert!(!c.has(&expiring) && c.has(&old));

        // Retention takes `old`; a free target the age phase alone does not meet then takes
        // `both`, whose two forms it counts, and stops before `mid`.
        let r = done(
            c.store
                .gc_with(&GcPolicy {
                    retention: Some(DAY * 30),
                    free_bytes: Some(2 * 64 * 1024),
                    ..cap_policy(None, false)
                })
                .unwrap(),
        );
        assert_eq!(
            (r.tags_dropped, r.tags_capped),
            (1, 1),
            "old by age, both by size"
        );
        assert!(!c.has(&old) && !c.has(&both) && c.has(&mid));
        assert!(!crate::path_of(c.store.zstd_blob_path(&hex(&both))).exists());
        assert!(r.bytes_freed >= 2 * 64 * 1024 + 1000, "{}", r.bytes_freed);

        // A cap with a free target already met still caps: `mid`, but not `young`, just inside
        // the floor.
        let r = done(
            c.store
                .gc_with(&GcPolicy {
                    free_bytes: Some(1),
                    ..cap_policy(Some(0), false)
                })
                .unwrap(),
        );
        assert_eq!(r.tags_capped, 1);
        assert!(!c.has(&mid));
        assert!(c.has(&young), "a tag used just inside the floor stays");
        assert!(c.has(&nested), "build-cache/x is another repository");
    }
    }

    /// Idle tags with dangling or oversized manifests, or non-UTF-8 tag files,
    /// follow the retention window and are dropped.
    #[test]
    fn gc_drops_an_idle_tag_without_a_readable_retention() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcnoret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let oversized = store.put_blob(&vec![b' '; MAX_MANIFEST_BYTES + 1]).unwrap();
        let tags: [(&str, Vec<u8>); 3] = [
            (
                "dangling",
                format!("sha256:{}", "ab".repeat(32)).into_bytes(),
            ),
            ("oversized", oversized.into_bytes()),
            ("binary", vec![0xff, 0xfe, 0x00]),
        ];
        for (tag, body) in &tags {
            let path = crate::path_of(store.tag_path("repo", tag));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, body).unwrap();
        }
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.tags_dropped, 3);
        for (tag, _) in &tags {
            assert!(
                !crate::path_of(store.tag_path("repo", tag)).exists(),
                "{tag}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tag whose manifest blob is there but cannot be read aborts the pass and stays,
    /// as does its blob: that manifest might be the one keeping the tag.
    #[test]
    fn gc_aborts_on_an_unreadable_manifest() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcbad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let bad = "cd".repeat(32);
        let blob = crate::path_of(store.zstd_blob_path(&bad));
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, b"not a zstd frame").unwrap();
        let tag = crate::path_of(store.tag_path("repo", "bad"));
        std::fs::create_dir_all(tag.parent().unwrap()).unwrap();
        std::fs::write(&tag, format!("sha256:{bad}")).unwrap();
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        let Err(err) = store.gc(DAY * 30, DAY, false) else {
            panic!("gc must refuse an unreadable manifest");
        };
        assert!(format!("{err:#}").contains("refusing to drop"), "{err:#}");
        assert!(tag.exists());
        assert!(blob.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Keep wins over an expiry, and an expiry that does not parse as a plain `u64` — or
    /// lies past what `SystemTime` holds — never panics.
    #[test]
    fn retention_of_manifest_edge_cases() {
        let of = |annotations: serde_json::Value| {
            Retention::of_manifest(
                &serde_json::to_vec(&serde_json::json!({ "annotations": annotations })).unwrap(),
            )
        };
        assert_eq!(
            of(
                serde_json::json!({ RETENTION_ANNOTATION: RETENTION_KEEP, EXPIRES_ANNOTATION: "1" })
            ),
            Retention::Keep
        );
        assert_eq!(
            of(serde_json::json!({ EXPIRES_ANNOTATION: "60" })),
            Retention::Until(SystemTime::UNIX_EPOCH + Duration::from_secs(60))
        );
        for bad in [" 123", "-1", "+1", "1.5", ""] {
            assert_eq!(
                of(serde_json::json!({ EXPIRES_ANNOTATION: bad })),
                Retention::Idle,
                "{bad:?}"
            );
        }
        assert_eq!(
            of(serde_json::json!({ EXPIRES_ANNOTATION: u64::MAX.to_string() })),
            Retention::Keep
        );
        assert_eq!(Retention::of_manifest(b"not json"), Retention::Idle);
    }

    /// A file put on disk reads back whole under each of its tags, as the raw file
    /// `/files/` serves, and carries the retention it was put with.
    #[test]
    fn a_put_file_reads_back_under_each_tag() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-putfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.join("store")).unwrap();
        let src = dir.join("medium.iso");
        let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &bytes).unwrap();
        let keep = BTreeMap::from([(RETENTION_ANNOTATION.to_string(), RETENTION_KEEP.to_string())]);
        let hex = sha256_hex_raw(&bytes);
        let tags = [("files/sha256", "x"), ("files/iso", "medium.iso")];
        store
            .put_file(&tags, &src, &hex, Some("medium.iso"), &keep)
            .unwrap();
        for (name, tag) in tags {
            let mut f = store.open_file(name, tag).unwrap().unwrap();
            let mut got = Vec::new();
            std::io::Read::read_to_end(&mut f.reader, &mut got).unwrap();
            assert_eq!(
                (f.sha256.as_str(), f.size, f.title.as_deref()),
                (hex.as_str(), bytes.len() as u64, Some("medium.iso"))
            );
            assert_eq!(got, bytes);
            let (_, manifest, _) = store.get_manifest(name, tag).unwrap().unwrap();
            assert_eq!(Retention::of_manifest(&manifest), Retention::Keep);
        }
        assert!(store.open_file("files/iso", "absent").unwrap().is_none());
        // A file that no longer hashes as the caller said is refused, and no tag names it.
        let stale = "0".repeat(64);
        assert!(
            store
                .put_file(&[("files/iso", "stale")], &src, &stale, None, &keep)
                .is_err()
        );
        assert!(store.get_manifest("files/iso", "stale").unwrap().is_none());
        assert!(store.find_blob(&stale).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A staged file is installed as it is under every tag, and consumed even when it is
    /// refused.
    #[test]
    fn a_staged_file_is_installed_or_removed() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-staged-{}", std::process::id()));
        // Left over from an earlier run, if anything; absent is the usual case.
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let stage = |bytes: &[u8]| {
            let (path, mut file) = store.stage_file().unwrap();
            std::io::Write::write_all(&mut file, bytes).unwrap();
            path
        };
        let none = BTreeMap::new();

        let staged = stage(b"medium");
        let hex = sha256_hex_raw(b"medium");
        let tags = [("files/sha256", hex.as_str()), ("files/iso", "m.iso")];
        let manifest = store
            .put_staged_file(&tags, &staged, &hex, 6, Some("m.iso"), &none)
            .unwrap();
        assert!(!staged.exists().unwrap());
        for (name, tag) in tags {
            assert_eq!(store.get_manifest(name, tag).unwrap().unwrap().0, manifest);
            assert_eq!(store.open_file(name, tag).unwrap().unwrap().size, 6);
        }

        let staged = stage(b"other");
        let other = sha256_hex_raw(b"other");
        assert!(
            store
                .put_staged_file(&[("files/iso", "a b")], &staged, &other, 5, None, &none)
                .is_err()
        );
        assert!(!staged.exists().unwrap());
        assert!(store.find_blob(&other).is_none());

        // A tag that cannot be written leaves the blob and the tags before it; putting the
        // file again completes it.
        let blocker = dir.join("repos/files/blocked");
        std::fs::create_dir_all(blocker.parent().unwrap()).unwrap();
        std::fs::write(&blocker, b"").unwrap();
        let tags = [("files/sha256", other.as_str()), ("files/blocked", "o")];
        let staged = stage(b"other");
        assert!(
            store
                .put_staged_file(&tags, &staged, &other, 5, None, &none)
                .is_err()
        );
        assert!(!staged.exists().unwrap());
        assert!(store.find_blob(&other).is_some());
        assert!(
            store
                .get_manifest("files/sha256", &other)
                .unwrap()
                .is_some()
        );
        std::fs::remove_file(&blocker).unwrap();
        let staged = stage(b"other");
        store
            .put_staged_file(&tags, &staged, &other, 5, None, &none)
            .unwrap();
        assert!(store.open_file("files/blocked", "o").unwrap().is_some());

        // Both file put paths must clean up after a failed rename.
        let third = sha256_hex_raw(b"third");
        std::fs::create_dir_all(crate::path_of(store.blob_path(&third))).unwrap();
        let tags = [("files/sha256", third.as_str())];
        let staged = stage(b"third");
        assert!(
            store
                .put_staged_file(&tags, &staged, &third, 5, None, &none)
                .is_err()
        );
        let source = dir.join("third");
        std::fs::write(&source, b"third").unwrap();
        assert!(store.put_file(&tags, &source, &third, None, &none).is_err());
        // A failed rename must also remove the compressed copy.
        let zeros = vec![0u8; 4096];
        let fourth = sha256_hex_raw(&zeros);
        std::fs::create_dir_all(crate::path_of(store.zstd_blob_path(&fourth))).unwrap();
        std::fs::write(&source, &zeros).unwrap();
        let tags = [("files/sha256", fourth.as_str())];
        assert!(
            store
                .put_file(&tags, &source, &fourth, None, &none)
                .is_err()
        );
        let left: Vec<_> = std::fs::read_dir(crate::path_of(store.uploads_dir()))
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_type().unwrap().is_file())
            .map(|e| e.file_name())
            .collect();
        assert!(left.is_empty(), "{left:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    in_both_layouts! {
    /// A dry run reports exactly what the real pass then drops, and removes
    /// nothing itself.
    fn gc_dry_run_removes_nothing() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-gcdry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let cfg = store.put_blob(b"cfg").unwrap();
        let chunk = store.put_blob(&[7u8; 4096]).unwrap();
        store
            .put_manifest(
                "repo",
                "dead",
                DEFAULT_MANIFEST_TYPE,
                &manifest_body(&cfg, &[&chunk]),
            )
            .unwrap();
        std::fs::write(crate::path_of(store.upload_path("3-0")), b"stale").unwrap();
        backdate_all(&dir, SystemTime::now() - DAY * 100);

        let dry = store.gc(DAY * 30, DAY, true).unwrap();
        assert_eq!(dry.tags_dropped, 1);
        assert_eq!(dry.manifests_dropped, 1);
        assert_eq!(dry.blobs_dropped, 3);
        assert_eq!(dry.uploads_dropped, 1);
        // still all present — probe via paths only (has_blob/get_manifest would
        // bump the mtimes the real pass below keys on).
        assert!(crate::path_of(store.tag_path("repo", "dead")).exists());
        assert!(store.find_blob(&hex(&chunk)).is_some());
        assert!(crate::path_of(store.upload_path("3-0")).exists());

        let real = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(real.tags_dropped, dry.tags_dropped);
        assert_eq!(real.manifests_dropped, dry.manifests_dropped);
        assert_eq!(real.blobs_dropped, dry.blobs_dropped);
        assert_eq!(real.bytes_freed, dry.bytes_freed);
        assert_eq!(real.uploads_dropped, dry.uploads_dropped);
        assert!(!crate::path_of(store.tag_path("repo", "dead")).exists());
        assert!(store.find_blob(&hex(&chunk)).is_none());
        assert!(!crate::path_of(store.upload_path("3-0")).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    /// An index may name any blob as a child. One that is not a manifest — a layer, a digest
    /// shaped like a path — neither stops the pass nor is read beyond a manifest's size or
    /// outside the store; what is named and held is kept.
    #[test]
    fn gc_survives_an_index_naming_what_is_not_a_manifest() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcbadidx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        // A layer far over a manifest's size, named as a child manifest.
        let layer = store
            .put_blob(&vec![7u8; MAX_MANIFEST_BYTES + 4096])
            .unwrap();
        let stray = store.put_blob(&[9u8; 4096]).unwrap();
        // A manifest outside the store that keeps `stray`, named by a digest that is a path
        // from `blobs/sha256` to it: following it would keep `stray` alive.
        let outside_name = format!("vk-gc-outside-{}", std::process::id());
        let outside = dir.parent().unwrap().join(&outside_name);
        std::fs::write(&outside, manifest_body(&stray, &[&stray])).unwrap();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [
                {"mediaType": DEFAULT_MANIFEST_TYPE, "digest": layer, "size": 1},
                {"mediaType": DEFAULT_MANIFEST_TYPE, "digest": format!("sha256:../../../{outside_name}"), "size": 1},
            ],
        })
        .to_string()
        .into_bytes();
        // Kept only from an upstream: a pusher's manifest is refused for such a digest.
        store
            .put_relayed_manifest(
                "repo",
                "odd",
                "application/vnd.oci.image.index.v1+json",
                &index,
            )
            .unwrap();

        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.tag_path("repo", "odd"));
        store.gc(DAY * 30, DAY, false).unwrap();
        assert!(
            store.find_blob(&hex(&layer)).is_some(),
            "a named layer is kept"
        );
        assert!(
            store.find_blob(&hex(&stray)).is_none(),
            "the stray is still swept"
        );
        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A rooted image index keeps its child manifests and everything they reference; an
    /// unreferenced blob idle as long is still swept.
    #[test]
    fn gc_marks_through_an_image_index() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcidx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let config = store.put_blob(b"{}").unwrap();
        let layer = store.put_blob(&[8u8; 4096]).unwrap();
        let stray = store.put_blob(&[9u8; 4096]).unwrap();
        let child = store
            .put_manifest(
                "repo",
                &format!(
                    "sha256:{}",
                    sha256_hex_raw(&manifest_body(&config, &[&layer]))
                ),
                DEFAULT_MANIFEST_TYPE,
                &manifest_body(&config, &[&layer]),
            )
            .unwrap();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": DEFAULT_MANIFEST_TYPE,
                "digest": child,
                "size": 1,
            }],
        })
        .to_string()
        .into_bytes();
        let index_digest = store
            .put_manifest(
                "repo",
                "multi",
                "application/vnd.oci.image.index.v1+json",
                &index,
            )
            .unwrap();

        // age everything past retention and grace, then keep only the index's tag live.
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.tag_path("repo", "multi"));

        store.gc(DAY * 30, DAY, false).unwrap();
        for kept in [&index_digest, &child, &config, &layer] {
            assert!(store.find_blob(&hex(kept)).is_some(), "{kept} was swept");
        }
        assert!(
            store.find_blob(&hex(&stray)).is_none(),
            "the stray survived"
        );
        assert!(store.get_manifest("repo", &child).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An index may list another index: the mark, and `status`, follow the nesting down to the
    /// leaf manifest's blobs.
    #[test]
    fn gc_and_stats_follow_an_index_of_an_index() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcnested-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let config = store.put_blob(b"{}").unwrap();
        let layer = store.put_blob(&[8u8; 4096]).unwrap();
        let stray = store.put_blob(&[9u8; 4096]).unwrap();
        let by_digest = |body: &[u8], media: &str| {
            store
                .put_manifest(
                    "repo",
                    &format!("sha256:{}", sha256_hex_raw(body)),
                    media,
                    body,
                )
                .unwrap()
        };
        let index_of = |child: &str| {
            serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{"mediaType": DEFAULT_MANIFEST_TYPE, "digest": child, "size": 1}],
            })
            .to_string()
            .into_bytes()
        };
        let leaf = by_digest(&manifest_body(&config, &[&layer]), DEFAULT_MANIFEST_TYPE);
        let inner = by_digest(&index_of(&leaf), "application/vnd.oci.image.index.v1+json");
        store
            .put_manifest(
                "repo",
                "nested",
                "application/vnd.oci.image.index.v1+json",
                &index_of(&inner),
            )
            .unwrap();

        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.tag_path("repo", "nested"));
        store.gc(DAY * 30, DAY, false).unwrap();
        for kept in [&inner, &leaf, &config, &layer] {
            assert!(store.find_blob(&hex(kept)).is_some(), "{kept} was swept");
        }
        assert!(
            store.find_blob(&hex(&stray)).is_none(),
            "the stray survived"
        );

        let s = store.stats().unwrap();
        assert_eq!(s.referenced_ondisk, s.identity_bytes + s.zstd_bytes);
        assert_eq!(s.repos[0].logical_bytes, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tagged manifest that a tagged index also lists is read as the root it is, however
    /// the mark reaches it first: as a child it would be capped at a manifest's size, and
    /// one larger (stored before that cap, or through the relay) would lose its layers.
    #[test]
    fn gc_reads_a_root_listed_by_an_index_as_a_root() {
        let dir =
            std::env::temp_dir().join(format!("vk-regserve-gcidxroot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let config = store.put_blob(b"{}").unwrap();
        let layer = store.put_blob(&[8u8; 4096]).unwrap();
        let mut big: serde_json::Value =
            serde_json::from_slice(&manifest_body(&config, &[&layer])).unwrap();
        big["annotations"] = serde_json::json!({ "pad": "x".repeat(MAX_MANIFEST_BYTES) });
        let big = big.to_string().into_bytes();
        let child = store
            .put_manifest("repo", "big", DEFAULT_MANIFEST_TYPE, &big)
            .unwrap();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{"mediaType": DEFAULT_MANIFEST_TYPE, "digest": child, "size": 1}],
        })
        .to_string()
        .into_bytes();
        store
            .put_manifest(
                "repo",
                "multi",
                "application/vnd.oci.image.index.v1+json",
                &index,
            )
            .unwrap();

        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.tag_path("repo", "big"));
        touch(&store.tag_path("repo", "multi"));
        // The roots' visiting order follows a randomly seeded HashSet: repeat until the
        // index has, with overwhelming likelihood, come first at least once.
        for _ in 0..16 {
            store.gc(DAY * 30, DAY, false).unwrap();
            assert!(
                store.find_blob(&hex(&layer)).is_some(),
                "the tagged manifest's layer was swept"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A byte-identical digest-pinned re-push refreshes the manifest blob's mtime
    /// (`put_manifest` touches an existing blob), so the grace window keeps the pin
    /// — and everything it references — rooted until the follow-up tag arrives.
    #[test]
    fn gc_repushed_digest_pin_stays_rooted() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcrepush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let cfg = store.put_blob(b"cfg-pin").unwrap();
        let chunk = store.put_blob(&[9u8; 4096]).unwrap();
        let body = manifest_body(&cfg, &[&chunk]);
        let pin = format!("sha256:{}", sha256_hex_raw(&body));
        store
            .put_manifest("repo", &pin, DEFAULT_MANIFEST_TYPE, &body)
            .unwrap();

        // age everything past retention, then re-push the identical pinned
        // manifest — the push-manifests-then-tag flow re-hitting an old store.
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        store
            .put_manifest("repo", &pin, DEFAULT_MANIFEST_TYPE, &body)
            .unwrap();

        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(
            report.manifests_dropped, 0,
            "a fresh re-push must stay rooted"
        );
        assert_eq!(
            report.blobs_dropped, 0,
            "the pin must root its old config and chunk"
        );
        assert!(store.find_blob(&hex(&cfg)).is_some());
        assert!(store.find_blob(&hex(&chunk)).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real mutual exclusion, probed non-blockingly: each `lock_*` call opens the
    /// lock file anew (its own open file description), so guards conflict like
    /// separate processes even within this test. Shared coexists with shared;
    /// exclusive is denied while any shared guard lives and granted once dropped;
    /// shared is denied while exclusive is held (a gc blocks pushes).
    #[test]
    fn store_lock_excludes_writers_from_gc() {
        use std::os::unix::io::AsRawFd;
        let dir = std::env::temp_dir().join(format!("vk-regserve-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        // Probe with a separate open file description and release the lock on return,
        // even if another test's child inherited the descriptor.
        let try_lock = |op: libc::c_int| -> bool {
            let f = vk_fs::LockFile::new(std::fs::File::create(dir.join(".lock")).unwrap());
            // SAFETY: fd valid for f's lifetime; LOCK_NB makes a denial return -1.
            unsafe { libc::flock(f.as_raw_fd(), op | libc::LOCK_NB) == 0 }
        };

        let s1 = store.lock_shared().unwrap();
        let s2 = store.lock_shared().unwrap();
        assert!(try_lock(libc::LOCK_SH), "shared must coexist with shared");
        assert!(
            !try_lock(libc::LOCK_EX),
            "exclusive (gc) must be denied while shared holders live"
        );
        // Model a forked child that keeps s1's descriptor after the guard drops.
        let s1_copy = s1._file.try_clone().unwrap();
        drop(s1);
        assert!(!try_lock(libc::LOCK_EX), "one shared holder still lives");
        drop(s2);
        assert!(try_lock(libc::LOCK_EX), "exclusive acquires once all drop");
        drop(s1_copy);

        let gc = store.lock_exclusive().unwrap();
        assert!(
            !try_lock(libc::LOCK_SH),
            "a pusher must be denied while gc holds exclusive"
        );
        drop(gc);
        assert!(try_lock(libc::LOCK_SH));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Hammer one store from many threads: concurrent `put_blob` of the SAME chunks
    /// (same-name atomic-rename races), interleaved `put_manifest` to one shared tag
    /// plus per-thread tags, and readers resolving tags/blobs throughout. Everything
    /// must succeed, and the final state must be fully consistent: every blob's
    /// canonical bytes intact, every tag resolving to a readable manifest.
    #[test]
    fn concurrent_store_writers_and_readers_stay_consistent() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-conc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        // a small pool of shared payloads so every thread collides on the same blob
        // names (rename races), plus the manifest body each tag points at.
        let payloads: Vec<Vec<u8>> = (0..4u8)
            .map(|i| {
                let mut v = vec![i; 60_000];
                v.extend_from_slice(&[i, 1, 2, 3]);
                v
            })
            .collect();
        let manifest_body = br#"{"schemaVersion":2}"#.to_vec();

        const THREADS: usize = 8;
        const ITERS: usize = 30;
        std::thread::scope(|s| {
            for t in 0..THREADS {
                let store = &store;
                let payloads = &payloads;
                let manifest_body = &manifest_body;
                s.spawn(move || {
                    for i in 0..ITERS {
                        let _lock = store.lock_shared().unwrap();
                        let p = &payloads[(t + i) % payloads.len()];
                        let digest = store.put_blob(p).unwrap();
                        assert!(store.has_blob(digest.trim_start_matches("sha256:")));
                        // everyone fights over "shared"; each thread also owns a tag.
                        store
                            .put_manifest("conc", "shared", DEFAULT_MANIFEST_TYPE, manifest_body)
                            .unwrap();
                        store
                            .put_manifest(
                                "conc",
                                &format!("t{t}"),
                                DEFAULT_MANIFEST_TYPE,
                                manifest_body,
                            )
                            .unwrap();
                        // reader side: whatever the tag resolves to must be readable.
                        let (_d, bytes, _ct) =
                            store.get_manifest("conc", "shared").unwrap().unwrap();
                        assert_eq!(&bytes, manifest_body);
                    }
                });
            }
        });

        // final state: every payload's blob present with intact canonical bytes,
        // every tag resolving, and no leftover atomic-write temp files.
        for p in &payloads {
            let hex = sha256_hex_raw(p);
            assert_eq!(store.get_blob(&hex).unwrap().as_deref(), Some(&p[..]));
        }
        for t in 0..THREADS {
            assert!(
                store
                    .get_manifest("conc", &format!("t{t}"))
                    .unwrap()
                    .is_some()
            );
        }
        let stray_tmp = walkdir_count_tmp(&dir);
        assert_eq!(stray_tmp, 0, "no .tmp.* files may survive the races");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Count `.tmp.*` files (atomic_write temporaries) left anywhere under `root`.
    fn walkdir_count_tmp(root: &Path) -> usize {
        let mut n = 0;
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".tmp."))
                {
                    n += 1;
                }
            }
        }
        n
    }

    #[test]
    fn name_validation_blocks_traversal() {
        assert!(valid_name("bundles/appbuilder"));
        assert!(valid_name("redis"));
        assert!(!valid_name("../etc"));
        assert!(!valid_name("a//b"));
        assert!(!valid_name("a/../b"));
        assert!(!valid_name(""));
        assert!(!valid_name("bad name"));

        // A name is a directory path under `repos/`, and `gc` marks from a walk of that
        // tree — so a name deeper than the walk descends would be a name whose blobs get
        // swept. The bound belongs here, where the name is accepted.
        let segs = |n: usize| vec!["a"; n].join("/");
        assert!(valid_name(&segs(MAX_NAME_SEGMENTS)));
        assert!(!valid_name(&segs(MAX_NAME_SEGMENTS + 1)));
    }

    /// `gc` deletes on the strength of the `repos/` walk and the tag/manifest listings it
    /// roots from, so anything it cannot see there has to abort the sweep, exactly as an
    /// unparseable manifest does. Every case runs a *real* sweep (`dry_run = false`) — a
    /// dry run deletes nothing whatever the walk said, so it could not tell the refusal
    /// from the sweep it is meant to prevent.
    #[test]
    fn gc_refuses_to_sweep_on_roots_it_could_not_read() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcwalk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let raw = vec![7u8; 4096];
        let digest = store.put_blob(&raw).unwrap();
        let hex = digest.trim_start_matches("sha256:").to_string();
        let body = manifest_body(&digest, &[]);
        store
            .put_manifest("app", "v1", DEFAULT_MANIFEST_TYPE, &body)
            .unwrap();
        // a retention window the fresh tag is well inside, so a sweep that sees the tag
        // keeps its blob and one that does not deletes it — the difference under test
        let sweep = |store: &Store| store.gc(DAY, DAY, false);
        let refusal = |store: &Store| match sweep(store) {
            Ok(_) => panic!("gc must refuse roots it could not read"),
            Err(e) => e.to_string(),
        };

        // the ordinary case: a complete walk, and the tag keeps its blob alive
        assert!(
            store.repo_dirs("tags").1.is_none(),
            "a plain store is all seen"
        );
        sweep(&store).expect("an ordinary sweep");
        assert!(store.has_blob(&hex), "a tagged manifest's blob survives");

        // a symlink under `repos/` is not followed, so the walk cannot see through it
        let link = dir.join("repos").join("elsewhere");
        std::os::unix::fs::symlink(dir.join("repos").join("app"), &link).unwrap();
        assert_eq!(
            store.repo_dirs("tags").1.as_deref(),
            Some(Path::new("repos/elsewhere")),
            "the walk names the symlink it would not follow"
        );
        let e = refusal(&store);
        assert!(
            e.contains("refusing to sweep") && e.contains("elsewhere"),
            "{e}"
        );
        assert!(store.has_blob(&hex), "and it deleted nothing");
        std::fs::remove_file(&link).unwrap();

        // a `tags/` directory the walk *reaches* but cannot list: it yields no tags, so
        // without the strict listing the manifest would be unrooted and its blob swept
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tags = dir.join("repos").join("app").join("tags");
            std::fs::set_permissions(&tags, std::fs::Permissions::from_mode(0o000)).unwrap();
            let e = refusal(&store);
            std::fs::set_permissions(&tags, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(e.contains("tags"), "{e}");
            assert!(store.has_blob(&hex), "and it deleted nothing");
        }

        // a `blobs/sha256` the pass cannot list is the same class of blindness, and now a
        // worse one: it decides no blob survived, and the membership and sidecar sweeps that
        // read that answer would drop every record while keeping every blob
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // the membership record a push would have left, which is what the sweeps that
            // read `survivors` would drop
            store.record_blob("app", &hex).unwrap();
            assert!(store.repo_has_blob("app", &hex));

            let pool = dir.join("blobs").join("sha256");
            std::fs::set_permissions(&pool, std::fs::Permissions::from_mode(0o000)).unwrap();
            let e = refusal(&store);
            std::fs::set_permissions(&pool, std::fs::Permissions::from_mode(0o700)).unwrap();
            // Refused at the first manifest it cannot look at, or at the listing.
            assert!(e.contains("blob"), "{e}");
            assert!(store.has_blob(&hex), "and it deleted nothing");
            assert!(
                store.repo_has_blob("app", &hex),
                "nor revoked the membership that makes it readable"
            );
        }

        // and a repository name of the full permitted depth is still swept: the walk's
        // depth bound and `valid_name`'s have to meet exactly, or a name the store accepts
        // is a name gc refuses forever
        let deep = vec!["a"; MAX_NAME_SEGMENTS].join("/");
        assert!(valid_name(&deep));
        store
            .put_manifest(&deep, "v1", DEFAULT_MANIFEST_TYPE, &body)
            .unwrap();
        assert!(
            store.repo_dirs("tags").1.is_none(),
            "a name of the full permitted depth is not past the walk's bound"
        );
        sweep(&store).expect("and it still sweeps");
        assert!(store.has_blob(&hex));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn digest_and_reference_validation() {
        let good = format!("sha256:{}", "a".repeat(64));
        assert!(valid_digest(&good));
        assert!(!valid_digest("sha256:zz"));
        assert!(!valid_digest("md5:abc"));
        assert!(valid_reference(&good));
        assert!(valid_reference("20260627-abc"));
        assert!(!valid_reference("../x"));
        assert!(!valid_reference("a/b"));
    }

    in_both_layouts! {
    /// Membership is recorded for content the registry received, and nothing else. In
    /// particular a manifest records *itself* but not what it references: a reference is
    /// not evidence that whoever wrote it holds the content.
    fn a_blob_is_a_member_only_of_the_repos_that_hold_it() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-member-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let layer = store.put_blob(b"layer bytes").unwrap();
        let hex = layer.trim_start_matches("sha256:").to_string();
        // `put_blob` alone is content, not entitlement: nobody holds it yet.
        assert!(!store.repo_has_blob("team-a/app", &hex));

        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"{layer}","size":11}},"layers":[]}}"#
        );
        let mdigest = store
            .put_manifest(
                "team-a/app",
                "v1",
                DEFAULT_MANIFEST_TYPE,
                manifest.as_bytes(),
            )
            .unwrap();
        let mhex = mdigest.trim_start_matches("sha256:").to_string();

        // The manifest's own bytes are ours, so it is readable through this repo — on the
        // strength of its Content-Type sidecar, which *is* its membership record. There is
        // deliberately no second marker under `blobs/` for it.
        assert!(store.repo_has_manifest("team-a/app", &mhex));
        assert!(!store.repo_has_blob("team-a/app", &mhex));
        assert!(store.any_holds(&["team-a/app".to_string()], &mhex));
        // ... but naming the layer granted nothing. Only an upload, a relay fetch, or an
        // authorized mount does that.
        assert!(!store.repo_has_blob("team-a/app", &hex));
        assert!(!store.repo_has_blob("team-b/app", &hex));

        store.record_blob("team-a/app", &hex).unwrap();
        assert!(store.repo_has_blob("team-a/app", &hex));
        assert!(!store.repo_has_blob("team-b/app", &hex));
        assert!(store.any_holds(&["team-a/app".to_string()], &hex));
        assert!(!store.any_holds(&["team-b/app".to_string()], &hex));

        // and a name nobody pushed to is answered without creating anything for it
        assert!(!store.repo_has_blob("made/up", &hex));
        assert!(!dir.join("repos/made/up").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    in_both_layouts! {
    /// A marker records which repo may read a blob; it must not keep the blob alive, and
    /// it must not outlive it.
    fn gc_sweeps_a_membership_record_whose_blob_is_gone() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-memgc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let layer = store.put_blob(b"collectible").unwrap();
        let hex = layer.trim_start_matches("sha256:").to_string();
        store.record_blob("team-a/app", &hex).unwrap();
        assert!(store.repo_has_blob("team-a/app", &hex));
        backdate_all(&dir, SystemTime::now() - DAY);

        // A dry run reports what a real one would take, records included: it must not
        // read "nothing to sweep" off a blob its own `remove` deliberately left in place.
        let dry = store.gc(Duration::ZERO, Duration::ZERO, true).unwrap();
        assert_eq!(dry.blobs_dropped, 1);
        assert_eq!(dry.blob_markers_dropped, 1);
        assert!(
            store.repo_has_blob("team-a/app", &hex),
            "a dry run removes nothing"
        );

        // Nothing roots the blob — no tag, no manifest — so the sweep takes it, and the
        // record of who could read it goes with it.
        let report = store.gc(Duration::ZERO, Duration::ZERO, false).unwrap();
        assert_eq!(report.blobs_dropped, dry.blobs_dropped);
        assert_eq!(report.blob_markers_dropped, dry.blob_markers_dropped);
        assert!(!store.repo_has_blob("team-a/app", &hex));
        // and the marker did not root it
        assert!(store.find_blob(&hex).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    /// A membership record names content, so it is refused for anything that could not be
    /// content: a bad repository name, or a digest that is not how a blob is named.
    #[test]
    fn recording_a_membership_rejects_an_invalid_name_or_digest() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-memval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let hex = "a".repeat(64);

        assert!(store.record_blob("team-a/app", &hex).is_ok());
        assert!(store.record_blob("../escape", &hex).is_err());
        assert!(store.record_blob("team-a/blobs", &hex).is_err());
        assert!(store.record_blob("", &hex).is_err());
        assert!(store.record_blob("team-a/app", "").is_err());
        assert!(store.record_blob("team-a/app", "../../etc/passwd").is_err());
        assert!(store.record_blob("team-a/app", &"A".repeat(64)).is_err());
        // and a refusal creates nothing
        assert!(!dir.join("repos/../escape").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    in_both_layouts! {
    /// A manifest's Content-Type sidecar is its membership record, so the gc must not drop
    /// one whose bytes the same pass keeps. Only the mark's index traversal finds live
    /// children, so dropping their sidecars before marking would leave them permanently
    /// unreadable through their repository.
    fn gc_keeps_the_membership_of_a_manifest_whose_blob_it_keeps() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-memidx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        // Two per-arch children, pushed by digest, then an index tagged `v1`.
        let mut children = Vec::new();
        for arch in ["amd64", "arm64"] {
            let body = format!(
                r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{}","size":1}},"layers":[],"arch":"{arch}"}}"#,
                "c".repeat(64)
            );
            let digest = store
                .put_manifest(
                    "team-a/app",
                    &format!("sha256:{}", sha256_hex_raw(body.as_bytes())),
                    DEFAULT_MANIFEST_TYPE,
                    body.as_bytes(),
                )
                .unwrap();
            children.push(digest.trim_start_matches("sha256:").to_string());
        }
        let index = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"digest":"sha256:{}","size":1}},{{"digest":"sha256:{}","size":1}}]}}"#,
            children[0], children[1]
        );
        store
            .put_manifest("team-a/app", "v1", DEFAULT_MANIFEST_TYPE, index.as_bytes())
            .unwrap();
        for hex in &children {
            assert!(store.repo_has_manifest("team-a/app", hex));
        }
        // The children's blobs and sidecars idle a day, the tag used at the time gc reads.
        let at = SystemTime::now();
        *store.gc_clock.lock().unwrap() = Some(at);
        backdate_all(&dir, at - DAY);
        std::fs::File::open(crate::path_of(store.tag_path("team-a/app", "v1")))
            .unwrap()
            .set_modified(at)
            .unwrap();

        // A retention window that keeps the tag (so the index is a root and the mark
        // reaches it) with no grace on the blobs (so the children are sweep candidates, and
        // only the mark's walk through the index keeps them).
        store
            .gc(Duration::from_secs(3600), Duration::ZERO, false)
            .unwrap();
        for hex in &children {
            assert!(
                store.repo_has_manifest("team-a/app", hex),
                "a kept child must keep its membership"
            );
            assert!(
                store
                    .get_manifest("team-a/app", &format!("sha256:{hex}"))
                    .unwrap()
                    .is_some()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    in_both_layouts! {
    /// A pull-through cache serving tag pulls holds membership records and nothing else —
    /// a relayed tag manifest is never persisted. `status` has to see that repository, or
    /// it reports no repositories and no records while the inodes pile up.
    fn stats_counts_a_repo_that_holds_only_membership_records() {
        let dir = crate::testtmp::root().join(format!("vk-regserve-memstats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let layer = store.put_blob(b"relayed layer").unwrap();
        let hex = layer.trim_start_matches("sha256:").to_string();
        store.record_blob("cache/app", &hex).unwrap();

        let s = store.stats().unwrap();
        assert_eq!(s.repos.len(), 1, "a records-only repo is still a repo");
        assert_eq!(s.repos[0].name, "cache/app");
        assert_eq!(s.repos[0].tags, 0);
        assert_eq!(s.repos[0].manifests, 0);
        assert_eq!(s.repos[0].members, 1);
        assert_eq!(s.total_members, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
    }

    /// The authorization a manifest `PUT` runs costs a `stat` per (referenced digest,
    /// readable repository) pair, under the store lock, so the reference count is capped:
    /// one write-scoped caller must not be able to ask for unbounded work.
    /// A cache snapshot manifest as task-rs writes it, its config, index and chunks taking
    /// the whole reference cap, fits under the byte cap and passes the count check.
    #[test]
    fn a_snapshot_manifest_at_the_reference_cap_is_accepted_for_its_size() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-snapcap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let principal = accounts::Principal::Session(accounts::User {
            id: "https://issuer\u{1f}sub-1".to_string(),
            oidc_issuer: "https://issuer".to_string(),
            oidc_subject: "sub-1".to_string(),
            email: None,
            display_name: None,
            is_admin: false,
            created_at: SystemTime::UNIX_EPOCH,
            last_login_at: SystemTime::UNIX_EPOCH,
        });
        let authz = Authz::Accounts(&principal);

        // Digest 0 is the config, 1 the index, the rest chunks: all distinct.
        let mut layers = vec![format!(
            r#"{{"mediaType":"application/vnd.wallix.cas.index.v2+zstd","digest":"sha256:{:064x}","size":67108864}}"#,
            1
        )];
        layers.extend((2..MAX_MANIFEST_REFERENCES).map(|i| {
            format!(
                r#"{{"mediaType":"application/vnd.wallix.cas.chunk.v1+zstd","digest":"sha256:{i:064x}","size":4194304}}"#
            )
        }));
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":"application/vnd.wallix.cas.v2","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:{:064x}","size":2}},"layers":[{}],"annotations":{{"org.opencontainers.image.created":"2026-11-16T00:00:00Z"}}}}"#,
            0,
            layers.join(",")
        );
        assert!(
            manifest.len() < MAX_MANIFEST_BYTES,
            "{} bytes",
            manifest.len()
        );
        // Past the count check, refused only because the store holds none of it.
        assert!(matches!(
            authorize_and_mount_manifest_blobs(&authz, &store, "team-a/app", manifest.as_bytes())
                .unwrap(),
            Mount::Unreadable(_)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_manifest_referencing_too_many_digests_is_refused() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-memcap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let principal = accounts::Principal::Session(accounts::User {
            id: "https://issuer\u{1f}sub-1".to_string(),
            oidc_issuer: "https://issuer".to_string(),
            oidc_subject: "sub-1".to_string(),
            email: None,
            display_name: None,
            is_admin: false,
            created_at: SystemTime::UNIX_EPOCH,
            last_login_at: SystemTime::UNIX_EPOCH,
        });
        let authz = Authz::Accounts(&principal);

        let layers: Vec<String> = (0..=MAX_MANIFEST_REFERENCES)
            .map(|i| format!(r#"{{"digest":"sha256:{i:064x}","size":1}}"#))
            .collect();
        let over = format!(r#"{{"schemaVersion":2,"layers":[{}]}}"#, layers.join(","));
        assert!(matches!(
            authorize_and_mount_manifest_blobs(&authz, &store, "team-a/app", over.as_bytes())
                .unwrap(),
            Mount::TooManyReferences
        ));

        // Just inside the cap is refused for the honest reason instead: the store holds
        // none of it, so the first digest is simply not readable anywhere.
        let under = format!(
            r#"{{"schemaVersion":2,"layers":[{}]}}"#,
            layers[..MAX_MANIFEST_REFERENCES].join(",")
        );
        assert!(matches!(
            authorize_and_mount_manifest_blobs(&authz, &store, "team-a/app", under.as_bytes())
                .unwrap(),
            Mount::Unreadable(_)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A repository whose path component collides with the layout would be both a
    /// repository and another repository's membership directory — and the walk that stops
    /// at those names would never reach its tags, so the gc would sweep its content.
    #[test]
    fn a_repo_name_may_not_collide_with_the_layout() {
        for kind in REPO_SUBDIRS {
            assert!(!valid_name(kind), "{kind} is a layout directory");
            assert!(!valid_name(&format!("team-a/{kind}")), "{kind} as a leaf");
            assert!(
                !valid_name(&format!("team-a/{kind}/app")),
                "{kind} in the middle"
            );
            // the name is only refused as a whole component
            assert!(valid_name(&format!("team-a/{kind}-cache")));
        }
        assert!(valid_name("team-a/app"));
    }

    /// A manifest readable through a repository that was never pushed it — a mounted index
    /// child, or the cross-repo clause of `readable_through` — has no Content-Type sidecar
    /// there. Answering the default would call a manifest list an image manifest, so the
    /// bytes' own `mediaType` answers instead.
    #[test]
    fn a_manifest_without_a_sidecar_is_served_the_type_it_declares() {
        let dir =
            std::env::temp_dir().join(format!("vk-regserve-nosidecar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let index_type = "application/vnd.oci.image.index.v1+json";
        let index =
            br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#;
        let digest = store
            .put_manifest("team-a/app", "v1", index_type, index)
            .unwrap();

        // Pushed here, so the sidecar answers.
        let (_, _, ctype) = store.get_manifest("team-a/app", &digest).unwrap().unwrap();
        assert_eq!(ctype, index_type);
        // Readable through a repository that never received it: no sidecar, so the
        // manifest says what it is rather than being mislabelled an image manifest.
        store
            .record_blob("team-b/app", digest.trim_start_matches("sha256:"))
            .unwrap();
        let (_, _, ctype) = store.get_manifest("team-b/app", &digest).unwrap().unwrap();
        assert_eq!(ctype, index_type);

        assert_eq!(declared_media_type(b"not json"), None);
        assert_eq!(declared_media_type(br#"{"mediaType":42}"#), None);

        // And a type outside the allowlist is not served, however it got there. These are
        // uploaded bytes, not a pushed manifest, so nothing vouched for them: a caller who
        // may write one repository must not be able to read JSON back off this origin as
        // `text/html`, nor smuggle a header through a `mediaType`.
        let hostile = br#"{"mediaType":"text/html","layers":[]}"#;
        let hhex = sha256_hex_raw(hostile);
        store.put_blob_at(&hhex, hostile).unwrap();
        store.record_blob("team-a/app", &hhex).unwrap();
        let (_, _, ctype) = store
            .get_manifest("team-a/app", &format!("sha256:{hhex}"))
            .unwrap()
            .unwrap();
        assert_eq!(ctype, DEFAULT_MANIFEST_TYPE);
        // same for a pushed Content-Type, which lands in the sidecar verbatim
        let pushed = store
            .put_manifest("team-a/app", "evil", "text/html", br#"{"layers":[]}"#)
            .unwrap();
        let (_, _, ctype) = store.get_manifest("team-a/app", &pushed).unwrap().unwrap();
        assert_eq!(ctype, DEFAULT_MANIFEST_TYPE);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without per-repo scopes there is nothing to authorize *and* nothing to record: a
    /// reference is not evidence in shared-secret mode either. Recording here would hand a
    /// later switch to accounts mode the reference-derived membership the write rule
    /// refuses to build.
    #[test]
    fn a_manifest_put_without_scopes_records_only_the_manifest() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-noscope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let layer = store.put_blob(b"someone else's layer").unwrap();
        let hex = layer.trim_start_matches("sha256:").to_string();
        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"{layer}","size":20}},"layers":[]}}"#
        );

        // The bytes are in the pool, and the manifest names them — which grants nothing.
        let outcome = authorize_and_mount_manifest_blobs(
            &Authz::NoScopes,
            &store,
            "team-a/app",
            manifest.as_bytes(),
        )
        .unwrap();
        assert!(matches!(outcome, Mount::Done), "nothing to authorize");
        assert!(!store.repo_has_blob("team-a/app", &hex));

        let digest = store
            .put_manifest(
                "team-a/app",
                "v1",
                DEFAULT_MANIFEST_TYPE,
                manifest.as_bytes(),
            )
            .unwrap();
        // Its own bytes, and only those.
        assert!(store.repo_has_manifest("team-a/app", digest.trim_start_matches("sha256:")));
        assert!(!store.repo_has_blob("team-a/app", &hex));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn claims(grants: &[(&str, &str)]) -> vk_hub_proto::token::Claims {
        vk_hub_proto::token::Claims {
            share: None,
            images: None,
            kid: "00112233445566778899aabbccddeeff".into(),
            aud: "00112233445566778899aabbccddeeff".into(),
            sub: "job:j".into(),
            jti: "00112233445566778899aabbccddeeff".into(),
            pipeline: None,
            iat: 1,
            exp: 2,
            grants: grants
                .iter()
                .map(|(prefix, rights)| vk_hub_proto::token::Grant {
                    prefix: (*prefix).into(),
                    read: rights.contains('r'),
                    write: rights.contains('w'),
                    lock: rights.contains('l'),
                })
                .collect(),
            ci: None,
            dirs: Vec::new(),
        }
    }

    /// A token reads and writes only under its grants, plain files included, and mounts
    /// only what it could already read there.
    #[test]
    fn a_token_reaches_only_its_grants() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let c = claims(&[("p/gl/42", "rw"), ("images", "r")]);
        let authz = Authz::Token(&c);
        assert!(authz.may(accounts::Action::Write, "p/gl/42/app"));
        assert!(authz.may(accounts::Action::Read, "files/p/gl/42/x"));
        assert!(authz.may(accounts::Action::Read, "images/debian"));
        assert!(!authz.may(accounts::Action::Write, "images/debian"));
        assert!(!authz.may(accounts::Action::Read, "p/gl/43"));
        assert!(authorize_or_forbidden(&authz, accounts::Action::Write, "other").is_some());

        let layer = store.put_blob(b"another project's layer").unwrap();
        let hex = layer.trim_start_matches("sha256:").to_string();
        store.record_blob("p/gl/43/app", &hex).unwrap();
        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"{layer}","size":23}},"layers":[]}}"#
        );
        let outcome =
            authorize_and_mount_manifest_blobs(&authz, &store, "p/gl/42/app", manifest.as_bytes())
                .unwrap();
        assert!(matches!(outcome, Mount::Unreadable(h) if h == hex));
        store.record_blob("images/debian", &hex).unwrap();
        let outcome =
            authorize_and_mount_manifest_blobs(&authz, &store, "p/gl/42/app", manifest.as_bytes())
                .unwrap();
        assert!(matches!(outcome, Mount::Done));
        assert!(store.repo_has_blob("p/gl/42/app", &hex));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store shaped like a compiler cache over S3: `shards` `files/` directories under
    /// `prefix`, each holding one entry, as `sccache`'s `a/b/c/<key>` layout leaves them.
    fn with_cache_shards(store: &Store, prefix: &str, shards: usize) {
        let entry = store.put_blob(b"a cached object").unwrap();
        for i in 0..shards {
            let shard = format!(
                "files/{prefix}/{:x}/{:x}/{:x}",
                i / 256,
                i / 16 % 16,
                i % 16
            );
            store.record_blob(&shard, &hex(&entry)).unwrap();
        }
    }

    /// An image layer is found without listing cache shards. A digest held only under
    /// `files/` remains readable through another repository the caller can read.
    #[test]
    fn a_cross_repo_lookup_searches_the_files_tree_last() {
        let dir = testtmp::root().join("regserve-files-last");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        const SHARDS: usize = 512;
        with_cache_shards(&store, "team/sccache", SHARDS);
        let c = claims(&[("team", "rw")]);
        let authz = Authz::Token(&c);

        let image = hex(&store.put_blob(b"an image layer").unwrap());
        store.record_blob("team/base", &image).unwrap();
        let before = store.repo_dir_reads();
        assert!(readable_through(&authz, &store, "team/app", &image));
        let reads = store.repo_dir_reads() - before;
        // A token walks its own grants: `repos/team`, `repos/team/base`.
        assert!(reads <= 2, "{reads} directory reads to find an image layer");
        // An account reads `repos/`, `repos/team` and `repos/team/base` before any shard.
        let session = accounts::Principal::Session(accounts::User {
            id: "https://issuer\u{1f}sub-1".to_string(),
            oidc_issuer: "https://issuer".to_string(),
            oidc_subject: "sub-1".to_string(),
            email: None,
            display_name: None,
            is_admin: false,
            created_at: SystemTime::UNIX_EPOCH,
            last_login_at: SystemTime::UNIX_EPOCH,
        });
        let before = store.repo_dir_reads();
        assert!(readable_through(
            &Authz::Accounts(&session),
            &store,
            "team/app",
            &image
        ));
        let reads = store.repo_dir_reads() - before;
        assert!(reads <= 3, "{reads} directory reads to find an image layer");

        let file = hex(&store.put_blob(b"a plain file").unwrap());
        store.record_blob("files/team/iso", &file).unwrap();
        assert!(readable_through(&authz, &store, "team/app", &file));
        assert!(readable_through(&authz, &store, "files/team/other", &file));
        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{file}","size":22}},"layers":[]}}"#
        );
        let outcome =
            authorize_and_mount_manifest_blobs(&authz, &store, "team/app", manifest.as_bytes())
                .unwrap();
        assert!(matches!(outcome, Mount::Done));
        assert!(store.repo_has_blob("team/app", &file));

        // Held only where the caller may not read: refused, from either tree.
        let other = hex(&store.put_blob(b"another team's file").unwrap());
        store.record_blob("files/other/iso", &other).unwrap();
        store.record_blob("other/app", &other).unwrap();
        assert!(!readable_through(&authz, &store, "team/app", &other));
        assert!(!readable_through(&authz, &store, "files/team/iso", &other));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pushing references the target already holds skips the repository walk even in a large store.
    #[test]
    fn a_manifest_push_of_its_own_references_walks_nothing() {
        let dir = testtmp::root().join("regserve-push-own-refs");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        with_cache_shards(&store, "team/sccache", 256);
        let c = claims(&[("team", "rw")]);
        let authz = Authz::Token(&c);
        let config = hex(&store.put_blob(b"a config").unwrap());
        let layer = hex(&store.put_blob(b"a layer").unwrap());
        store.record_blob("team/app", &config).unwrap();
        store.record_blob("team/app", &layer).unwrap();
        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{config}","size":8}},"layers":[{{"digest":"sha256:{layer}","size":7}}]}}"#
        );

        let before = store.repo_dir_reads();
        let outcome =
            authorize_and_mount_manifest_blobs(&authz, &store, "team/app", manifest.as_bytes())
                .unwrap();
        assert!(matches!(outcome, Mount::Done));
        assert_eq!(store.repo_dir_reads(), before);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The cross-repository lookup's edges: a store with no `files/` tree, a manifest held
    /// elsewhere, the repository named `files` itself, a symlinked `files/`, which is not
    /// followed any more than the full walk follows it, and a `files` that is no directory.
    #[test]
    fn a_cross_repo_lookup_handles_tree_edges() {
        let dir = testtmp::root().join("regserve-lookup-edges");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let team = claims(&[("team", "rw")]);
        let team = Authz::Token(&team);

        // No `files/` tree at all: a miss is a plain refusal.
        let absent = "ab".repeat(32);
        assert!(!readable_through(&team, &store, "team/app", &absent));

        // A manifest by digest, held only in another repository's `manifests/`.
        let manifest = store
            .put_manifest("team/base", "v1", DEFAULT_MANIFEST_TYPE, b"{}")
            .unwrap();
        let manifest = manifest.strip_prefix("sha256:").unwrap();
        assert!(readable_through(&team, &store, "team/app", manifest));
        let other = store
            .put_manifest("other/base", "v1", DEFAULT_MANIFEST_TYPE, b"{\"a\":1}")
            .unwrap();
        let other = other.strip_prefix("sha256:").unwrap();
        assert!(!readable_through(&team, &store, "team/app", other));

        // Sessions can read the top-level `files` repository. Hub token grants exclude it.
        let medium = hex(&store.put_blob(b"held by files itself").unwrap());
        store.record_blob("files", &medium).unwrap();
        assert!(!readable_through(&team, &store, "team/app", &medium));
        let session = accounts::Principal::Session(accounts::User {
            id: "https://issuer\u{1f}sub-1".to_string(),
            oidc_issuer: "https://issuer".to_string(),
            oidc_subject: "sub-1".to_string(),
            email: None,
            display_name: None,
            is_admin: false,
            created_at: SystemTime::UNIX_EPOCH,
            last_login_at: SystemTime::UNIX_EPOCH,
        });
        assert!(readable_through(
            &Authz::Accounts(&session),
            &store,
            "team/app",
            &medium
        ));

        // A symlinked `files/` is reported, not followed.
        let held = hex(&store.put_blob(b"behind a symlink").unwrap());
        store.record_blob("elsewhere/team/iso", &held).unwrap();
        let files = dir.join("repos").join("files");
        std::fs::remove_dir_all(&files).unwrap();
        std::os::unix::fs::symlink(dir.join("repos").join("elsewhere"), &files).unwrap();
        assert_eq!(
            store.walk_repo_dirs(&RepoTree::Files, MEMBER_SUBDIRS, &mut |_| {
                ControlFlow::Continue(())
            }),
            Some(PathBuf::from("repos/files"))
        );
        assert!(!readable_through(&team, &store, "team/app", &held));

        // A `files` that is a plain file is an empty tree, not an unseen one.
        std::fs::remove_file(&files).unwrap();
        std::fs::write(&files, b"").unwrap();
        assert_eq!(
            store.walk_repo_dirs(&RepoTree::Files, MEMBER_SUBDIRS, &mut |_| {
                ControlFlow::Continue(())
            }),
            None
        );
        assert!(!readable_through(&team, &store, "team/app", &held));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A miss skips unrelated cache shards. A hit can come from a read grant's root
    /// or any descendant, including repositories under `files/<prefix>`.
    #[test]
    fn a_tokens_lookup_walks_only_its_grants() {
        let dir = testtmp::root().join("regserve-token-trees");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        const SHARDS: usize = 2048;
        with_cache_shards(&store, "ci/sccache", SHARDS);
        let c = claims(&[
            ("p/gl/42", "rw"),
            ("p/gl/42/sub", "r"),
            ("images", "r"),
            ("other", "w"),
            ("images", "r"),
            ("x/blobs", "r"),
        ]);
        let authz = Authz::Token(&c);
        assert_eq!(
            lookup_trees(&authz),
            ["p/gl/42", "images", "files/p/gl/42", "files/images"]
                .map(|r| RepoTree::Under(r.to_string()))
        );
        store
            .record_blob("p/gl/42/app", &hex(&store.put_blob(b"own").unwrap()))
            .unwrap();

        let absent = "ab".repeat(32);
        let cached = hex(&store.put_blob(b"a cached object").unwrap());
        let before = store.repo_dir_reads();
        assert!(!readable_through(&authz, &store, "p/gl/42/app", &absent));
        assert!(!readable_through(&authz, &store, "p/gl/42/app", &cached));
        let reads = store.repo_dir_reads() - before;
        // `p/gl/42` and `p/gl/42/app` per miss; the other roots do not exist.
        assert!(reads <= 4, "{reads} directory reads for two misses");

        let own = hex(&store.put_blob(b"held by the prefix itself").unwrap());
        store.record_blob("images", &own).unwrap();
        assert!(readable_through(&authz, &store, "p/gl/42/app", &own));
        let deep = hex(&store.put_blob(b"held deep below a prefix").unwrap());
        store.record_blob("p/gl/42/sub/deep", &deep).unwrap();
        assert!(readable_through(&authz, &store, "p/gl/42/app", &deep));

        let medium = hex(&store.put_blob(b"an install medium").unwrap());
        store.record_blob("files/images/iso", &medium).unwrap();
        assert!(readable_through(&authz, &store, "p/gl/42/app", &medium));
        let unreadable = hex(&store.put_blob(b"written, not read").unwrap());
        store.record_blob("other/app", &unreadable).unwrap();
        assert!(!readable_through(
            &authz,
            &store,
            "p/gl/42/app",
            &unreadable
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On a local miss, accounts search readable repositories only for stored digests.
    /// Hub tokens search their grants even for absent digests.
    #[test]
    fn an_accounts_miss_on_an_absent_digest_walks_nothing() {
        let dir = testtmp::root().join("regserve-absent-digest");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        with_cache_shards(&store, "ci/sccache", 256);
        let principal = accounts::Principal::Session(accounts::User {
            id: "https://issuer\u{1f}sub-1".to_string(),
            oidc_issuer: "https://issuer".to_string(),
            oidc_subject: "sub-1".to_string(),
            email: None,
            display_name: None,
            is_admin: false,
            created_at: SystemTime::UNIX_EPOCH,
            last_login_at: SystemTime::UNIX_EPOCH,
        });
        let authz = Authz::Accounts(&principal);

        let key = accounts::Principal::ApiKey(accounts::ApiKey {
            id: "hash".to_string(),
            owner_user_id: None,
            name: "ci".to_string(),
            token_prefix: "0123abcd".to_string(),
            scopes: vec![accounts::Scope {
                action: accounts::Action::Read,
                repo_pattern: "team/*".to_string(),
            }],
            created_at: SystemTime::UNIX_EPOCH,
            last_used_at: None,
            expires_at: None,
            revoked_at: None,
        });
        let key = Authz::Accounts(&key);
        let absent = "ab".repeat(32);

        let before = store.repo_dir_reads();
        assert!(!readable_through(&authz, &store, "team/app", &absent));
        assert!(!readable_through(&key, &store, "team/app", &absent));
        assert_eq!(store.repo_dir_reads(), before);

        let cached = hex(&store.put_blob(b"a cached object").unwrap());
        assert!(readable_through(&authz, &store, "team/app", &cached));
        let before = store.repo_dir_reads();
        assert!(!readable_through(&key, &store, "team/app", &cached));
        assert!(store.repo_dir_reads() > before, "refused after a walk");
        let layer = hex(&store.put_blob(b"held, by no repository").unwrap());
        let before = store.repo_dir_reads();
        assert!(!readable_through(&authz, &store, "team/app", &layer));
        assert!(
            store.repo_dir_reads() > before,
            "a held digest is looked for"
        );
        store.record_blob("team/base", &layer).unwrap();
        assert!(readable_through(&key, &store, "team/app", &layer));
        let manifest = store
            .put_manifest("other/base", "v1", DEFAULT_MANIFEST_TYPE, b"{}")
            .unwrap();
        let manifest = manifest.strip_prefix("sha256:").unwrap();
        assert!(readable_through(&authz, &store, "team/app", manifest));
        assert!(!readable_through(&key, &store, "team/app", manifest));

        let c = claims(&[("ci", "r")]);
        let before = store.repo_dir_reads();
        assert!(!readable_through(
            &Authz::Token(&c),
            &store,
            "ci/app",
            &absent
        ));
        assert!(
            store.repo_dir_reads() > before,
            "a hub token walks its grants"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Dropping the request leaves its slot occupied until the blocking task finishes.
    #[tokio::test]
    async fn a_lock_waiter_slot_outlives_its_dropped_request() {
        let dir = testtmp::root().join("regserve-lock-waiters");
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(Store::new(dir.clone()).unwrap());
        let gc = store.lock_exclusive().unwrap();
        let free = || store.lock_waiters.available_permits();

        let push = tokio::spawn({
            let store = Arc::clone(&store);
            async move {
                store_blocking_locked(&store, "a test push", |store| store.lock_shared().map(drop))
                    .await
            }
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while free() == LOCK_WAITERS {
            assert!(
                std::time::Instant::now() < deadline,
                "the push never took a slot"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        push.abort();
        assert!(push.await.unwrap_err().is_cancelled());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(free(), LOCK_WAITERS - 1, "the blocked work keeps its slot");

        drop(gc);
        while free() < LOCK_WAITERS {
            assert!(
                std::time::Instant::now() < deadline,
                "the slot was never released"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The hub's rename of an install medium, with a token reading and writing the `win-media`
    /// prefix: the file's manifest read back by digest, its tags looked up in this store alone
    /// however an upstream answers, the manifest put under a new tag and the old tag dropped.
    #[tokio::test]
    async fn a_hub_token_retags_a_stored_file() {
        let _ = vk_tls::install_default();
        // An upstream tagging everything, which a tag's `HEAD` missing here is relayed to.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let theirs = format!("sha256:{}", "f".repeat(64));
        let said = theirs.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = upstream.accept().await.unwrap();
                let said = said.clone();
                let service = hyper::service::service_fn(move |_req: Request<Incoming>| {
                    let said = said.clone();
                    async move {
                        Response::builder()
                            .header("docker-content-digest", said)
                            .header(hyper::header::CONTENT_TYPE, DEFAULT_MANIFEST_TYPE)
                            .body(http_body_util::Full::new(Bytes::from_static(b"{}")))
                    }
                });
                tokio::spawn(
                    http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service),
                );
            }
        });

        let dir = std::env::temp_dir().join(format!("vk-regserve-retag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(Store::new(dir.join("store")).unwrap());
        let layer = store.put_blob(b"medium bytes").unwrap();
        let ours = store
            .put_raw_file(
                "files/win-media",
                "old.iso",
                layer.trim_start_matches("sha256:"),
                12,
                Some("old.iso"),
            )
            .unwrap();
        let signer = vk_peer::token::Signer::generate(&dir.join("signer")).unwrap();
        let aud = "00112233445566778899aabbccddeeff";
        let state = Arc::new(ServerState {
            store,
            upstreams: vec![relay::Upstream {
                prefix: String::new(),
                base: format!("http://{upstream_addr}"),
                username: None,
                password: None,
                client: reqwest::Client::new(),
            }],
            locks: lock::LockManager::new(),
            auth: Authenticator::Shared(auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        });
        state.tokens.open(aud, vec![signer.public().clone()], &[]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(serve_on(listener, state));

        let now = vk_peer::now_secs();
        let mut c = claims(&[("win-media", "rw")]);
        (c.aud, c.sub, c.iat, c.exp) = (aud.into(), "hub:media".into(), now, now + 600);
        let token = signer.sign(c).unwrap();
        let client = reqwest::Client::new();
        let manifests = format!("{base}/v2/files/win-media/manifests");
        let ask =
            |method: reqwest::Method, url: String| client.request(method, url).bearer_auth(&token);
        let present = |tags: [&str; 2]| {
            let url = format!("{base}{EXISTS_PATH}?name=files/win-media");
            let req = ask(reqwest::Method::POST, url).json(&serde_json::json!({ "tags": tags }));
            async move {
                let resp = req.send().await.unwrap();
                assert_eq!(resp.status(), reqwest::StatusCode::OK);
                let said: serde_json::Value = resp.json().await.unwrap();
                said["present"].clone()
            }
        };

        let got = ask(reqwest::Method::GET, format!("{manifests}/{ours}"))
            .send()
            .await
            .unwrap();
        assert_eq!(got.status(), reqwest::StatusCode::OK);
        let ctype = got.headers()[hyper::header::CONTENT_TYPE].clone();
        let body = got.bytes().await.unwrap();
        assert_eq!(format!("sha256:{}", sha256_hex_raw(&body)), ours);
        // Here, only the old tag; a tag's `HEAD` would have the upstream's word for the new.
        assert_eq!(
            present(["old.iso", "new.iso"]).await,
            serde_json::json!([true, false])
        );
        let head = ask(reqwest::Method::HEAD, format!("{manifests}/new.iso"))
            .send()
            .await
            .unwrap();
        assert_eq!(head.headers()["docker-content-digest"], theirs.as_str());

        let put = ask(reqwest::Method::PUT, format!("{manifests}/new.iso"))
            .header(hyper::header::CONTENT_TYPE, ctype)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(put.status(), reqwest::StatusCode::CREATED);
        assert_eq!(put.headers()["docker-content-digest"], ours.as_str());
        let gone = ask(reqwest::Method::DELETE, format!("{manifests}/old.iso"))
            .send()
            .await
            .unwrap();
        assert_eq!(gone.status(), reqwest::StatusCode::ACCEPTED);
        assert_eq!(
            present(["old.iso", "new.iso"]).await,
            serde_json::json!([false, true])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A prefix's window drops its idle tags well inside the store-wide one, and holds a far
    /// `expires` annotation to itself, and a `keep` too under a window the config sets; under
    /// one the hub added, `keep` and a far `expires` hold, and a past `expires` does not.
    /// Tags elsewhere keep the store's rules.
    #[test]
    fn gc_applies_a_prefix_window() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gcprefix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let keep =
            format!(r#"{{"schemaVersion":2,"annotations":{{"{RETENTION_ANNOTATION}":"keep"}}}}"#);
        let far = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 365 * 86_400;
        let expires =
            format!(r#"{{"schemaVersion":2,"annotations":{{"{EXPIRES_ANNOTATION}":"{far}"}}}}"#);
        let expired =
            format!(r#"{{"schemaVersion":2,"annotations":{{"{EXPIRES_ANNOTATION}":"1"}}}}"#);
        let plain = r#"{"schemaVersion":2}"#;
        for (repo, body) in [
            ("ci-pipeline/gl/1/7/cache", plain),
            ("ci-pipeline/gl/1/7/kept", keep.as_str()),
            ("ci-pipeline/gl/1/7/expires", expires.as_str()),
            ("files/ci-pipeline/gl/1/7/f", plain),
            ("team/cache", plain),
            ("team/kept", keep.as_str()),
            ("team/expires", expires.as_str()),
            ("team/expired", expired.as_str()),
            ("images/debian", plain),
            ("images/kept", keep.as_str()),
        ] {
            store
                .put_manifest(repo, "t", DEFAULT_MANIFEST_TYPE, body.as_bytes())
                .unwrap();
            let tag = dir.join("repos").join(repo).join("tags").join("t");
            let old = SystemTime::now() - Duration::from_secs(3 * 86_400);
            std::fs::File::options()
                .write(true)
                .open(&tag)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        let window = |prefix: &str, keep_holds| PrefixWindow {
            prefix: prefix.into(),
            window: Duration::from_secs(2 * 86_400),
            keep_holds,
        };
        store.set_prefix_windows(vec![window("ci-pipeline", false), window("team", true)]);
        let report = store
            .gc(
                Duration::from_secs(30 * 86_400),
                Duration::from_secs(86_400),
                false,
            )
            .unwrap();
        assert_eq!(report.tags_dropped, 6);
        let tag = |repo: &str| dir.join("repos").join(repo).join("tags/t").exists();
        assert!(!tag("ci-pipeline/gl/1/7/cache"));
        assert!(
            !tag("ci-pipeline/gl/1/7/kept"),
            "keep holds only within the config's window"
        );
        assert!(
            !tag("ci-pipeline/gl/1/7/expires"),
            "expires holds only within the window"
        );
        assert!(!tag("files/ci-pipeline/gl/1/7/f"));
        assert!(!tag("team/cache"));
        assert!(tag("team/kept"), "keep holds under the hub's window");
        assert!(tag("team/expires"), "so does a far expires");
        assert!(!tag("team/expired"), "but not a past one");
        assert!(tag("images/debian"));
        assert!(tag("images/kept"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    in_both_layouts! {
    /// Gc prunes empty ancestors below `repos/` and preserves live repositories.
    /// A dry run preserves every directory.
    fn gc_removes_the_directories_it_empties() {
        let dir = testtmp::root().join("gc-empty-dirs");
        let store = Store::new(dir.clone()).unwrap();
        for repo in ["ci/gl/1/7/cache", "files/ci/gl/1/7/f", "ci/gl/live"] {
            let blob = store.put_blob(repo.as_bytes()).unwrap();
            store.record_blob(repo, &hex(&blob)).unwrap();
            let body = format!(r#"{{"schemaVersion":2,"annotations":{{"r":"{repo}"}}}}"#);
            store
                .put_manifest(repo, "t", DEFAULT_MANIFEST_TYPE, body.as_bytes())
                .unwrap();
        }
        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.tag_path("ci/gl/live", "t"));
        let repos = dir.join("repos");

        let dry = store.gc(DAY * 30, DAY, true).unwrap();
        assert_eq!(dry.tags_dropped, 2);
        assert!(
            repos.join("ci/gl/1/7/cache/tags").is_dir(),
            "a dry run removes nothing"
        );

        let report = store.gc(DAY * 30, DAY, false).unwrap();
        assert_eq!(report.tags_dropped, 2);
        for gone in ["ci/gl/1", "files"] {
            assert!(!repos.join(gone).exists(), "{gone} is left behind");
        }
        assert!(repos.join("ci/gl/live/tags/t").is_file());
        assert!(repos.is_dir());
        // An interrupted sweep can leave an empty tags directory or only its empty ancestors.
        std::fs::create_dir_all(repos.join("old/tags")).unwrap();
        std::fs::create_dir_all(repos.join("cut/short/here")).unwrap();
        store.gc(DAY * 30, DAY, false).unwrap();
        assert!(!repos.join("old").exists());
        assert!(
            !repos.join("cut").exists(),
            "an interrupted pass's directories are left"
        );
        assert!(repos.join("ci/gl/live/tags/t").is_file());
        // A symlink can replace a directory after gc checks the repository tree. Pruning must
        // refuse it even if the replaced directory is `repos/` itself.
        let outside = dir.join("outside");
        std::fs::create_dir_all(outside.join("empty/tags")).unwrap();
        std::fs::create_dir_all(repos.join("swap/empty/tags")).unwrap();
        let found = store.repo_tree_dirs();
        assert_eq!(found.len(), 3 + 5, "{found:?}");
        std::fs::rename(repos.join("swap"), dir.join("swapped")).unwrap();
        std::os::unix::fs::symlink(&outside, repos.join("swap")).unwrap();
        for comps in &found {
            store.remove_repo_dir_if_empty(comps).unwrap();
        }
        assert!(outside.join("empty/tags").is_dir());
        std::fs::remove_file(repos.join("swap")).unwrap();
        std::fs::rename(&repos, dir.join("real-repos")).unwrap();
        std::os::unix::fs::symlink(dir.join("outside/empty"), &repos).unwrap();
        assert!(store.repo_tree_dirs().is_empty());
        store.remove_repo_dir_if_empty(&["tags".into()]).unwrap();
        assert!(outside.join("empty/tags").is_dir());
    }
    }

    /// In a sharded pool, gc sweeps an idle staging file wherever it is, keeps what is no file
    /// of the store, and refuses to sweep at all, dry or not, on a digest outside its shard,
    /// which no lookup finds; a repository delete refuses a marker outside its shard.
    #[test]
    fn gc_and_delete_refuse_what_the_layout_does_not_place() {
        let dir = testtmp::root().join("gc-misplaced");
        let store = Store::new(dir.clone()).unwrap();
        assert!(store.is_sharded());
        let unused = hex(&store.put_blob(b"unused").unwrap());
        let pool = dir.join("blobs/sha256");
        let (idle, unknown) = (pool.join(".tmp.9.1"), pool.join("notes"));
        std::fs::write(&idle, b"partial").unwrap();
        std::fs::write(&unknown, b"x").unwrap();
        backdate_all(&dir, SystemTime::now() - DAY * 2);
        let fresh = pool.join(".tmp.9.2");
        std::fs::write(&fresh, b"partial").unwrap();
        let misplaced = pool.join(sha256_hex_raw(b"misplaced"));
        std::fs::write(&misplaced, b"misplaced").unwrap();
        for dry_run in [true, false] {
            let Err(err) = store.gc(DAY, DAY, dry_run) else {
                panic!("gc swept on incomplete marks");
            };
            assert!(
                format!("{err:#}").contains("not where the store's layout puts it"),
                "{err:#}"
            );
        }
        assert!(
            store.find_blob(&unused).is_some() && idle.exists(),
            "refused before"
        );

        std::fs::remove_file(&misplaced).unwrap();
        let report = store.gc(DAY, DAY, false).unwrap();
        assert_eq!(
            report.blobs_dropped, 2,
            "the unused blob and the idle staging file"
        );
        assert!(store.find_blob(&unused).is_none() && !idle.exists());
        assert!(fresh.exists() && unknown.exists());

        let blob = hex(&store.put_blob(b"held").unwrap());
        store.record_blob("app", &blob).unwrap();
        let marker = crate::path_of(store.repo_blob_path("app", &blob));
        let out = dir.join("repos/app/blobs").join(&blob);
        std::fs::rename(&marker, &out).unwrap();
        let err = store.delete_repository("app", &mut 0).unwrap_err();
        assert!(format!("{err:#}").contains("outside its shard"), "{err:#}");
        assert!(out.exists());
    }

    /// A shard gc lists but cannot search hides no manifest from its marks: the gc fails
    /// rather than sweep the layers that manifest holds.
    #[test]
    fn gc_fails_on_a_manifest_it_cannot_look_at() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // permissions bind no root
        }
        use std::os::unix::fs::PermissionsExt;
        let dir = testtmp::root().join("gc-unsearchable");
        let store = Store::new(dir.clone()).unwrap();
        let layer = store.put_blob(b"layer").unwrap();
        let body = format!(
            r#"{{"schemaVersion":2,"layers":[{{"mediaType":"x","size":5,"digest":"{layer}"}}]}}"#
        );
        let manifest = store
            .put_manifest("app", "t", DEFAULT_MANIFEST_TYPE, body.as_bytes())
            .unwrap();
        let shard = crate::path_of(store.find_blob(&hex(&manifest)).unwrap().0);
        let shard = shard.parent().unwrap();
        assert_ne!(
            Some(shard),
            crate::path_of(store.find_blob(&hex(&layer)).unwrap().0).parent()
        );
        backdate_all(&dir, SystemTime::now() - DAY * 400);
        let mode = |m: u32| std::fs::set_permissions(shard, std::fs::Permissions::from_mode(m));
        mode(0o600).unwrap();
        // The tag within its retention, the layer past its grace.
        let swept = store.gc(DAY * 1000, DAY, false);
        mode(0o755).unwrap();
        assert!(swept.is_err(), "gc swept without the manifest's marks");
        assert!(store.find_blob(&hex(&layer)).is_some());
        store.gc(DAY * 1000, DAY, false).unwrap();
        assert!(
            store.find_blob(&hex(&layer)).is_some(),
            "the manifest holds it"
        );

        // A manifest pushed by digest alone, fresh, roots its layers just as well.
        let pinned = format!(
            r#"{{"schemaVersion":2,"layers":[{{"mediaType":"x","size":5,"digest":"{layer}"}}],"annotations":{{"p":"1"}}}}"#
        );
        let digest = format!("sha256:{}", sha256_hex_raw(pinned.as_bytes()));
        store
            .put_manifest("app", &digest, DEFAULT_MANIFEST_TYPE, pinned.as_bytes())
            .unwrap();
        store.delete_tag("app", "t").unwrap();
        let shard = crate::path_of(store.find_blob(&hex(&digest)).unwrap().0);
        let shard = shard.parent().unwrap().to_path_buf();
        let mode = |m: u32| std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(m));
        mode(0o600).unwrap();
        let swept = store.gc(DAY * 1000, DAY, false);
        mode(0o755).unwrap();
        assert!(
            swept.is_err(),
            "gc swept without the pinned manifest's marks"
        );
        assert!(store.find_blob(&hex(&layer)).is_some());

        // The marker of a blob nothing references, which it cannot look at, fails the gc and
        // stays.
        let lone = hex(&store.put_blob(b"lone").unwrap());
        store.record_blob("app", &lone).unwrap();
        backdate_all(&dir, SystemTime::now() - DAY * 400);
        let shard = crate::path_of(store.find_blob(&lone).unwrap().0);
        let shard = shard.parent().unwrap().to_path_buf();
        std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o600)).unwrap();
        let swept = store.gc(DAY * 1000, DAY, false);
        std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            swept.is_err(),
            "gc took a blob it could not look at for gone"
        );
        assert!(store.repo_has_blob("app", &lone));
    }

    in_both_layouts! {
    /// Deletion prunes empty directories and preserves child repositories. Gc reclaims
    /// the deleted repository's unreferenced blobs after their grace period.
    fn a_deleted_repository_goes_and_gc_frees_its_blobs() {
        let dir = testtmp::root().join("delete-repository");
        let store = Store::new(dir.clone()).unwrap();
        let mut blobs = Vec::new();
        let delete = |name: &str| {
            let mut tags = 0;
            store
                .delete_repository(name, &mut tags)
                .map(|found| found.then_some(tags))
        };
        for (repo, tags) in [
            ("x/a", &["t1", "t2", ".tmp.7.1"][..]),
            ("x/a/b", &["t"][..]),
            ("x/ab", &["t"][..]),
        ] {
            let blob = store.put_blob(repo.as_bytes()).unwrap();
            store.record_blob(repo, &hex(&blob)).unwrap();
            blobs.push(blob);
            for tag in tags {
                let body = format!(r#"{{"schemaVersion":2,"annotations":{{"r":"{repo}"}}}}"#);
                store
                    .put_manifest(repo, tag, DEFAULT_MANIFEST_TYPE, body.as_bytes())
                    .unwrap();
            }
        }
        let repos = dir.join("repos");
        // A write torn by a crash holds no digest and is not counted; the tag .tmp.7.1 is,
        // whatever its name.
        std::fs::write(repos.join("x/a/tags/.tmp.9.3"), "sha256:12").unwrap();
        assert_eq!(delete("x/a").unwrap(), Some(3));
        for sub in REPO_SUBDIRS {
            assert!(!repos.join("x/a").join(sub).exists(), "x/a/{sub} is left");
        }
        assert!(store.get_manifest("x/a/b", "t").unwrap().is_some());
        assert!(store.get_manifest("x/ab", "t").unwrap().is_some());
        assert_eq!(delete("x/a").unwrap(), None);
        assert_eq!(delete("nowhere").unwrap(), None);
        assert!(delete("../x").is_err());
        assert!(delete("x/tags").is_err());
        assert_eq!(delete("x/ab").unwrap(), Some(1));

        backdate_all(&dir, SystemTime::now() - DAY * 100);
        touch(&store.tag_path("x/a/b", "t"));
        touch(&store.find_blob(&hex(&blobs[1])).unwrap().0);
        store.gc(DAY * 30, DAY, false).unwrap();
        assert!(!store.has_blob(&hex(&blobs[0])), "x/a's blob is left");
        assert!(store.has_blob(&hex(&blobs[1])));

        assert_eq!(delete("x/a/b").unwrap(), Some(1));
        assert!(!repos.join("x").exists(), "empty directories are left");
        assert!(repos.is_dir());
    }
    }

    /// A symlink anywhere on the way, `repos/` included, refuses the delete and nothing it
    /// leads to goes. So does anything but files in the layout, before anything is removed.
    #[test]
    fn a_repository_delete_stays_inside_the_store() {
        let dir = testtmp::root().join("delete-repository-confined");
        let outside = testtmp::root().join("delete-repository-outside");
        let store = Store::new(dir.clone()).unwrap();
        let delete = |name: &str| store.delete_repository(name, &mut 0);
        for name in ["a/b", "c"] {
            store
                .put_manifest(name, "t", DEFAULT_MANIFEST_TYPE, b"{}")
                .unwrap();
        }
        std::fs::create_dir_all(outside.join("tags")).unwrap();
        std::fs::write(outside.join("tags/t"), "keep").unwrap();
        let repos = dir.join("repos");
        std::os::unix::fs::symlink(&outside, repos.join("link")).unwrap();
        assert!(delete("link").is_err());
        assert!(outside.join("tags/t").is_file());

        std::fs::rename(&repos, dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), &repos).unwrap();
        assert!(delete("c").is_err(), "a linked repos/ is followed");
        assert!(dir.join("real/c/tags/t").is_file());
        std::fs::remove_file(&repos).unwrap();
        std::fs::rename(dir.join("real"), &repos).unwrap();

        std::fs::create_dir(repos.join("a/b/tags/nested")).unwrap();
        assert!(delete("a/b").is_err());
        assert!(
            repos.join("a/b/tags/t").is_file(),
            "removed before refusing"
        );
        assert!(
            repos.join("a/b/manifests").is_dir(),
            "removed before refusing"
        );
        std::fs::remove_dir(repos.join("a/b/tags/nested")).unwrap();
        std::os::unix::fs::symlink(outside.join("tags/t"), repos.join("a/b/tags/u")).unwrap();
        assert!(delete("a/b").is_err());
        assert!(outside.join("tags/t").is_file());
    }

    /// A 6-hour prefix window drops a tag idle for 7 hours and keeps one idle for 5; tags
    /// outside the prefix follow the store-wide window.
    #[test]
    fn gc_applies_a_prefix_window_of_hours() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-gchours-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        for (repo, hours) in [("ci/old", 7), ("ci/new", 5), ("images/old", 7)] {
            store
                .put_manifest(repo, "t", DEFAULT_MANIFEST_TYPE, br#"{"schemaVersion":2}"#)
                .unwrap();
            let tag = dir.join("repos").join(repo).join("tags").join("t");
            std::fs::File::options()
                .write(true)
                .open(&tag)
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(hours * 3600))
                .unwrap();
        }
        store.set_prefix_windows(vec![PrefixWindow {
            prefix: "ci".into(),
            window: Duration::from_secs(6 * 3600),
            keep_holds: true,
        }]);
        let report = store
            .gc(
                Duration::from_secs(7 * 86_400),
                Duration::from_secs(86_400),
                false,
            )
            .unwrap();
        assert_eq!(report.tags_dropped, 1);
        let tag = |repo: &str| dir.join("repos").join(repo).join("tags/t").exists();
        assert!(!tag("ci/old"));
        assert!(tag("ci/new"));
        assert!(tag("images/old"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Under a [`GcPolicy`], a prefix's window replaces the policy's retention while age
    /// removal is on, and does nothing when it is off; the size phase may drop a tag a window
    /// governs, `keep` or not, as it may any tag only age keeps, but never one kept elsewhere
    /// or under a window the hub set, where `keep` holds.
    #[test]
    fn a_prefix_window_applies_under_a_gc_policy_and_its_size_phase() {
        let dir =
            std::env::temp_dir().join(format!("vk-regserve-gcprefixpol-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        let keep =
            format!(r#"{{"schemaVersion":2,"annotations":{{"{RETENTION_ANNOTATION}":"keep"}}}}"#);
        let plain = r#"{"schemaVersion":2}"#;
        let put = |repo: &str, body: &str, days: u64| {
            store
                .put_manifest(repo, "t", DEFAULT_MANIFEST_TYPE, body.as_bytes())
                .unwrap();
            let tag = dir.join("repos").join(repo).join("tags").join("t");
            let old = SystemTime::now() - Duration::from_secs(days * 86_400);
            std::fs::File::options()
                .write(true)
                .open(&tag)
                .unwrap()
                .set_modified(old)
                .unwrap();
        };
        let tag = |repo: &str| dir.join("repos").join(repo).join("tags/t").exists();
        store.set_prefix_windows(vec![
            PrefixWindow {
                prefix: "ci-pipeline".into(),
                window: Duration::from_secs(2 * 86_400),
                keep_holds: false,
            },
            PrefixWindow {
                prefix: "hubbed".into(),
                window: Duration::from_secs(2 * 86_400),
                keep_holds: true,
            },
        ]);
        let policy = |retention: Option<Duration>, max_bytes: Option<u64>| GcPolicy {
            retention,
            grace: Duration::from_secs(86_400),
            repository: None,
            keep_prefixes: Vec::new(),
            max_bytes,
            free_bytes: None,
            min_age: Duration::from_secs(86_400),
            dry_run: false,
            wait: Wait::Block,
            lower_planning: None,
        };

        put("ci-pipeline/gl/1/7/aged", plain, 3);
        // Age removal off: the window drops nothing.
        let report = done(store.gc_with(&policy(None, None)).unwrap());
        assert_eq!(report.tags_dropped, 0);
        assert!(tag("ci-pipeline/gl/1/7/aged"));
        // On: the window, not the policy's 30 days, decides.
        let report = done(
            store
                .gc_with(&policy(Some(Duration::from_secs(30 * 86_400)), None))
                .unwrap(),
        );
        assert_eq!(report.tags_dropped, 1);
        assert!(!tag("ci-pipeline/gl/1/7/aged"));

        // The size phase: a `keep` under the config's window may go; one under the hub's
        // window, or outside any, stays.
        put("ci-pipeline/gl/1/8/kept", keep.as_str(), 3);
        put("hubbed/kept", keep.as_str(), 3);
        put("images/kept", keep.as_str(), 3);
        let report = done(store.gc_with(&policy(None, Some(0))).unwrap());
        assert_eq!(report.tags_capped, 1);
        assert!(!tag("ci-pipeline/gl/1/8/kept"));
        assert!(tag("hubbed/kept"));
        assert!(tag("images/kept"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_most_specific_prefix_window_wins() {
        let w = |prefix: &str, days: u64| PrefixWindow {
            prefix: prefix.into(),
            window: Duration::from_secs(days),
            keep_holds: false,
        };
        let windows = [w("p", 1), w("p/gl/42", 9)];
        let found = |name: &str| prefix_window(&windows, name).map(|w| w.window.as_secs());
        assert_eq!(found("p/gl/42/app"), Some(9));
        assert_eq!(found("p/gl/4"), Some(1));
        assert_eq!(found("files/p/x"), Some(1));
        assert_eq!(found("px"), None);
    }

    /// A read that fails part-way ends the body as an error, naming the blob — not as a
    /// short but successful one, which would hand a client a truncated blob under a
    /// `Content-Length` that says otherwise. The failed read returns its buffer.
    #[tokio::test]
    async fn a_stream_that_fails_part_way_ends_as_an_error() {
        /// Yields one full chunk, then fails.
        struct Flaky(bool);
        impl std::io::Read for Flaky {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, false) {
                    buf.fill(b'x');
                    return Ok(buf.len());
                }
                Err(std::io::Error::other("the disk went away"))
            }
        }

        static POOL: chunks::ChunkPool = chunks::ChunkPool::new();

        let mut body = stream_body_with_pool(&POOL, Flaky(true), "sha256:beef");
        let first = body
            .frame()
            .await
            .expect("a frame")
            .expect("the first chunk must arrive")
            .into_data()
            .unwrap();
        assert_eq!(first.len(), STREAM_CHUNK);

        let err = body
            .frame()
            .await
            .expect("the body must not simply end")
            .expect_err("a failed read must end the body as an error");
        let shown = err.to_string();
        assert!(
            shown.contains("sha256:beef") && shown.contains("the disk went away"),
            "the error must name the blob and the cause, got {shown}"
        );
        assert_eq!(POOL.idle_count(), 1, "the buffer of the failed read");
        drop(first);
        assert_eq!(POOL.idle_count(), 2);
    }

    /// Short reads and interruptions still produce full chunks until the final partial
    /// chunk. The empty EOF read returns its buffer while the data chunks still hold
    /// theirs. Dropping those chunks returns the rest. A second pass through the same
    /// buffers exposes none of the first's bytes.
    #[tokio::test]
    async fn a_stream_of_short_reads_fills_whole_chunks_from_the_pool() {
        /// Every third call returns `Interrupted`. Other calls read at most 1000 bytes.
        struct Short(std::io::Cursor<Vec<u8>>, usize);
        impl std::io::Read for Short {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.1 += 1;
                if self.1.is_multiple_of(3) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let n = buf.len().min(1000);
                self.0.read(&mut buf[..n])
            }
        }
        static POOL: chunks::ChunkPool = chunks::ChunkPool::new();

        let bytes: Vec<u8> = (0..2 * STREAM_CHUNK + 4567)
            .map(|i| (i % 251) as u8)
            .collect();
        async fn read(bytes: &[u8]) -> Vec<Bytes> {
            let reader = Short(std::io::Cursor::new(bytes.to_vec()), 0);
            let mut body = stream_body_with_pool(&POOL, reader, "sha256:beef");
            let mut chunks = Vec::new();
            while let Some(frame) = body.frame().await {
                chunks.push(frame.unwrap().into_data().unwrap());
            }
            chunks
        }

        let chunks = read(&bytes).await;
        let sizes: Vec<usize> = chunks.iter().map(Bytes::len).collect();
        assert_eq!(sizes, [STREAM_CHUNK, STREAM_CHUNK, 4567]);
        assert_eq!(chunks.concat(), bytes);
        assert_eq!(POOL.idle_count(), 1, "the buffer that met the end is back");
        drop(chunks);
        assert_eq!(POOL.idle_count(), 4);

        let other: Vec<u8> = bytes
            .iter()
            .rev()
            .take(STREAM_CHUNK + 10)
            .copied()
            .collect();
        let chunks = read(&other).await;
        assert_eq!(chunks.concat(), other);
        assert_eq!(
            POOL.idle_count(),
            2,
            "two of the four are out, none was added"
        );
        drop(chunks);
        assert_eq!(POOL.idle_count(), 4);
    }

    /// A reader whose length is an exact multiple of the chunk ends on the empty read,
    /// neither one chunk short nor with a trailing empty frame.
    #[tokio::test]
    async fn a_stream_of_whole_chunks_ends_cleanly() {
        let reader = std::io::Cursor::new(vec![b'x'; 2 * STREAM_CHUNK]);
        let body = stream_body(reader, "sha256:beef");
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected.len(), 2 * STREAM_CHUNK);
        assert!(collected.iter().all(|b| *b == b'x'));
    }

    /// Every magic `already_compressed` claims to recognize, and the two shapes that must
    /// not be mistaken for one: a file too short to carry a magic, and bytes that merely
    /// start like one.
    #[test]
    fn already_compressed_knows_each_container_magic() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-magic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let probe = |name: &str, head: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, head).unwrap();
            already_compressed(&crate::held_at(&p)).unwrap()
        };
        for (name, magic) in [
            ("gz", &[0x1f, 0x8b, 0x08, 0x00][..]),
            ("zst", &[0x28, 0xb5, 0x2f, 0xfd][..]),
            ("xz", &[0xfd, b'7', b'z', b'X', b'Z', 0x00][..]),
            ("bz2", b"BZh9"),
            ("zip", b"PK\x03\x04"),
        ] {
            let mut bytes = magic.to_vec();
            bytes.extend(std::iter::repeat_n(0u8, 64));
            assert!(probe(name, &bytes), "{name} magic not recognized");
        }
        // The xz magic is six bytes, so a five-byte prefix of it is not one.
        assert!(!probe("short-xz", &[0xfd, b'7', b'z', b'X', b'Z']));
        // An empty ZIP starts with the end-of-central-directory record.
        assert!(!probe("zip-eocd", b"PK\x05\x06\0\0\0\0\0\0\0\0"));
        assert!(!probe("empty", b""));
        assert!(!probe("tar", b"./PaxHeaders"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What a promoted blob costs on disk is decided on its bytes: one that is already a
    /// compressed container is stored as-is, and one that is not — an image config, an
    /// attestation, a `tar` layer with no compression — is kept as a zstd frame. Either
    /// way the digest still addresses the canonical bytes, so a pull gets back exactly
    /// what upstream served.
    #[test]
    fn a_promoted_blob_is_compressed_only_when_that_shrinks_it() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-promote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        std::fs::create_dir_all(crate::path_of(store.uploads_dir())).unwrap();

        let promote = |name: &str, raw: &[u8]| {
            let hex = sha256_hex_raw(raw);
            let tmp = crate::path_of(store.uploads_dir()).join(name);
            std::fs::write(&tmp, raw).unwrap();
            let staged = store.stage_promotion(&hex, &crate::held_at(&tmp)).unwrap();
            store.promote_staged(&hex, staged).unwrap();
            assert!(
                !tmp.exists(),
                "{name}: the staged file outlived the promote"
            );
            // whatever the storage form, the blob reads back byte-identical
            assert_eq!(
                store.get_blob(&hex).unwrap().as_deref(),
                Some(raw),
                "{name}"
            );
            hex
        };

        // an image config: compressible, so it is kept compressed and takes less room
        let config = br#"{"architecture":"amd64","os":"linux","config":{"Env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"Cmd":["/bin/sh"]},"rootfs":{"type":"layers","diff_ids":[]}}"#.repeat(8);
        let hex = promote("config", &config);
        assert!(
            crate::path_of(store.zstd_blob_path(&hex)).is_file(),
            "not stored compressed"
        );
        assert!(
            std::fs::metadata(crate::path_of(store.zstd_blob_path(&hex)))
                .unwrap()
                .len()
                < config.len() as u64
        );
        // The frame carries its decompressed size, which is what lets a HEAD answer with
        // the canonical Content-Length without decompressing. Nothing else would fail if a
        // later edit dropped `set_pledged_src_size`/`include_contentsize`.
        assert_eq!(
            zstd_canonical_len(
                &mut std::fs::File::open(crate::path_of(store.zstd_blob_path(&hex))).unwrap()
            )
            .unwrap(),
            config.len() as u64
        );

        // a gzip layer: already a compressed container, so it is never re-compressed
        let gz = {
            let mut v = vec![0x1f, 0x8b, 0x08, 0x00];
            v.extend(std::iter::repeat_n(b'x', 4096));
            v
        };
        let hex = promote("layer.tgz", &gz);
        assert!(
            crate::path_of(store.blob_path(&hex)).is_file()
                && !crate::path_of(store.zstd_blob_path(&hex)).is_file(),
            "an already-compressed layer was re-compressed"
        );

        // incompressible bytes that carry no compressed-container magic: the pass runs,
        // does not pay, and identity storage is kept rather than a frame that is bigger.
        // Chained SHA-256 output avoids patterns that zstd could compress accidentally.
        let noise: Vec<u8> = {
            let mut out = Vec::with_capacity(8192);
            let mut block = [0u8; 32];
            while out.len() < 8192 {
                block = sha2::Sha256::digest(block).into();
                out.extend_from_slice(&block);
            }
            out
        };
        let hex = promote("noise", &noise);
        assert!(
            crate::path_of(store.blob_path(&hex)).is_file()
                && !crate::path_of(store.zstd_blob_path(&hex)).is_file(),
            "a frame that did not shrink was kept"
        );

        // a digest already held: the staged file is dropped, nothing is rewritten
        let hex = sha256_hex_raw(&config);
        let tmp = crate::path_of(store.uploads_dir()).join("again");
        std::fs::write(&tmp, &config).unwrap();
        let staged = store.stage_promotion(&hex, &crate::held_at(&tmp)).unwrap();
        store.promote_staged(&hex, staged).unwrap();
        assert!(!tmp.exists());
        assert!(
            !crate::path_of(store.blob_path(&hex)).is_file(),
            "stored a second copy"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `repo_dirs` stops at a repository's own subdirectories: descending into `blobs/`
    /// would cost a `stat` per membership marker on every gc, `stats` and listing.
    #[test]
    fn the_repo_walk_does_not_descend_into_membership_markers() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let manifest = format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{}","size":0}},"layers":[]}}"#,
            "0".repeat(64)
        );
        store
            .put_manifest(
                "team-a/app",
                "v1",
                DEFAULT_MANIFEST_TYPE,
                manifest.as_bytes(),
            )
            .unwrap();
        for i in 0..40u32 {
            store
                .record_blob("team-a/app", &format!("{i:064x}"))
                .unwrap();
        }

        // The markers are not repositories, and do not multiply the walk's answers.
        assert_eq!(store.repo_dirs("tags").0.len(), 1);
        assert_eq!(store.repo_dirs("manifests").0.len(), 1);
        assert_eq!(store.repo_dirs("blobs").0.len(), 1);
        // and the markers change no reported count
        let s = store.stats().unwrap();
        assert_eq!(s.repos.len(), 1);
        assert_eq!(s.total_manifests, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_blob_hex_is_lowercase_sha256() {
        assert!(is_blob_hex(&"a".repeat(64)));
        assert!(is_blob_hex(&"0123456789abcdef".repeat(4)));
        assert!(
            !is_blob_hex(&"A".repeat(64)),
            "uppercase is not how we name blobs"
        );
        assert!(!is_blob_hex(&"a".repeat(63)));
        assert!(!is_blob_hex(&"a".repeat(65)));
        assert!(!is_blob_hex(""));
        assert!(!is_blob_hex(&"g".repeat(64)));
        assert!(!is_blob_hex(&".".repeat(64)));
    }

    /// A manifest's Content-Type comes from whoever pushed it, and comes back out of `/v2`
    /// on this origin — the one that serves `/browse` and holds the session cookie. Anyone
    /// who may push must not be able to have stored bytes labelled `text/html`.
    #[test]
    fn a_manifest_is_served_only_as_a_manifest_type() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-mtype-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        // A standard type is kept as pushed.
        let index_type = "application/vnd.oci.image.index.v1+json";
        let good = br#"{"schemaVersion":2,"manifests":[]}"#;
        let digest = store
            .put_manifest("team-a/app", "v1", index_type, good)
            .unwrap();
        let (_, _, ctype) = store.get_manifest("team-a/app", "v1").unwrap().unwrap();
        assert_eq!(ctype, index_type);

        // A different body, so this one's sidecar is its own file rather than the one above.
        let evil = br#"{"schemaVersion":2,"layers":[]}"#;
        let evil_digest = store
            .put_manifest("team-a/app", "evil", "text/html", evil)
            .unwrap();
        let evil_hex = evil_digest.trim_start_matches("sha256:");
        // On disk, checked directly: a caller-supplied string is never what is persisted,
        // which the read filter below cannot tell us.
        assert_eq!(
            std::fs::read_to_string(crate::path_of(
                store.manifest_type_path("team-a/app", evil_hex)
            ))
            .unwrap()
            .trim(),
            DEFAULT_MANIFEST_TYPE
        );
        let (_, _, ctype) = store.get_manifest("team-a/app", "evil").unwrap().unwrap();
        assert_eq!(ctype, DEFAULT_MANIFEST_TYPE);

        // And on read, so a sidecar written before this rule — or by anything that skips
        // the write filter — is covered too.
        let hex = digest.trim_start_matches("sha256:");
        std::fs::write(
            crate::path_of(store.manifest_type_path("team-a/app", hex)),
            "text/html",
        )
        .unwrap();
        let (_, _, ctype) = store.get_manifest("team-a/app", "v1").unwrap().unwrap();
        assert_eq!(ctype, DEFAULT_MANIFEST_TYPE);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A media type is not a string: parameters and case are part of how HTTP spells one,
    /// and treating a spec-legal variant as unrecognized would relabel an index as an image
    /// manifest — a manifest the distribution spec tells a client to reject.
    #[test]
    fn a_manifest_media_type_is_matched_as_a_media_type() {
        let index = "application/vnd.oci.image.index.v1+json";
        for spelling in [
            index,
            "application/vnd.oci.image.index.v1+json; charset=utf-8",
            "APPLICATION/VND.OCI.IMAGE.INDEX.V1+JSON",
            "  application/vnd.oci.image.index.v1+json  ",
        ] {
            assert_eq!(manifest_media_type(spelling), index, "{spelling}");
        }
        // and everything else is the default, whatever it tries
        for bad in [
            "text/html",
            "text/html; x=application/vnd.oci.image.index.v1+json",
            "application/vnd.oci.image.index.v1+json.evil",
            "",
            ";",
        ] {
            assert_eq!(manifest_media_type(bad), DEFAULT_MANIFEST_TYPE, "{bad}");
        }
        // every listed type maps to itself, so a stored label is always canonical
        for t in MANIFEST_MEDIA_TYPES {
            assert_eq!(manifest_media_type(t), *t);
        }
    }

    /// An upload id names a file under `uploads/`, so it must not be able to name anything
    /// else — and it carries a random hex tail, so hex digits are part of the alphabet.
    #[test]
    fn upload_id_validation() {
        assert!(valid_upload_id("12345-7"));
        assert!(valid_upload_id("12345-7-0f1e2d3c4b5a69788796a5b4c3d2e1f0"));
        assert!(!valid_upload_id("../escape"));
        assert!(!valid_upload_id("a/b"));
        assert!(!valid_upload_id(""));
        // no `/` and no `.`, so an id can name nothing but a session file — not the
        // `owners/` subdirectory beside them, and not a relay `.relay-*` staging file
        assert!(!valid_upload_id("12345-7.repo"));
        assert!(!valid_upload_id("owners"));
        assert!(!valid_upload_id("nothex-zz"));
        assert!(!valid_upload_id(&"a".repeat(129)));
    }

    #[test]
    fn zstd_frame_len_reads_embedded_content_size() {
        // the shared encoder embeds the canonical length in the frame header,
        // so HEAD can read it without decompressing.
        let raw = vec![7u8; 50_000];
        let frame = zstd_with_size(&raw).unwrap();
        assert_eq!(zstd_frame_len(&frame), Some(50_000));
        assert_eq!(zstd::decode_all(&frame[..]).unwrap(), raw);
        assert_eq!(zstd_frame_len(&zstd_sizeless(&raw)), None);
    }

    /// A chunk frame decodes with the C library and records its size only below the
    /// threshold, after sized and unsized writes.
    #[test]
    fn a_chunk_frame_records_its_size_below_the_threshold() {
        use std::io::Read;
        let edge = CHUNK_SIZE_RECORDED_BELOW;
        for (len, seed) in [
            (0, 41),
            (edge + 1, 42),
            (1, 43),
            (edge, 44),
            (edge - 1, 45),
            (16 << 20, 46),
            (70_000, 47),
            (5 << 20, 48),
        ] {
            let raw = zctx::tests::sample(len, seed);
            let frame = zstd_chunk_frame(&raw).unwrap();
            let back = zstd::decode_all(&frame[..]).unwrap();
            assert!(back == raw, "{} bytes back from {len}", back.len());
            assert_eq!(
                zstd_frame_len(&frame),
                (len < edge).then_some(len as u64),
                "{len} bytes"
            );
            let mut back = Vec::new();
            zstd_reader(&frame[..])
                .unwrap()
                .read_to_end(&mut back)
                .unwrap();
            assert_eq!(back, raw, "{len} bytes");
        }
    }

    /// Chunk and sized frames keep their bytes: a chunk's digest is its deduplication key,
    /// so a codec change that moves them makes pushes upload chunks again.
    #[test]
    fn a_chunk_frame_keeps_its_bytes() {
        let edge = CHUNK_SIZE_RECORDED_BELOW;
        for (len, seed, chunk, sized) in [
            (
                0,
                61,
                "6fb8543883dafcc2ed0934866b8b3f775231f5b0933add08bf502e9e84944cbd",
                "6fb8543883dafcc2ed0934866b8b3f775231f5b0933add08bf502e9e84944cbd",
            ),
            (
                1,
                62,
                "416511807cacd19f9167f15b910bef4dcd62543f4866dfd3d91bc6aac56764d4",
                "416511807cacd19f9167f15b910bef4dcd62543f4866dfd3d91bc6aac56764d4",
            ),
            (
                edge - 1,
                63,
                "23b3a5247c8871aaa9158336c26a49ab0828b91ee136353dc918c09e1124e24a",
                "23b3a5247c8871aaa9158336c26a49ab0828b91ee136353dc918c09e1124e24a",
            ),
            (
                edge,
                64,
                "0f905bf5b32844bf83a18fcf317c0c282f2afa9f83498b3b4d913d7f6cbb3595",
                "cd5449bfe48b02e2e4326558a471960e4e99b864c3a47bf29974999a271b3de3",
            ),
            (
                300_000,
                65,
                "4916a64d2973787d59573445aa0d6940585a4451921fe996dfbfb4daaf67981d",
                "8d8907e9b0fffbcd917cdea77f826217dab711e219252781e532b5aa7e6afd21",
            ),
        ] {
            let raw = zctx::tests::sample(len, seed);
            let digest = |frame: Vec<u8>| sha256_hex_raw(&frame);
            assert_eq!(
                digest(zstd_chunk_frame(&raw).unwrap()),
                chunk,
                "{len} bytes"
            );
            assert_eq!(digest(zstd_with_size(&raw).unwrap()), sized, "{len} bytes");
        }
    }

    /// A zstd frame whose header declares no content size.
    fn zstd_sizeless(raw: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.include_contentsize(false).unwrap();
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    /// An upload is finishable only in the repository it was started in: otherwise a
    /// caller who may write one repo could push into another by starting there and
    /// finishing here.
    #[test]
    fn an_upload_session_belongs_to_the_repo_it_was_opened_for() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-upown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let res = start_upload(&store, "team-a/app").unwrap();
        let location = res.headers().get("Location").unwrap().to_str().unwrap();
        let id = location.rsplit('/').next().unwrap().to_string();
        assert!(valid_upload_id(&id), "{id}");
        assert!(
            id.len() > "12345-7".len(),
            "the id carries a random tail: {id}"
        );

        assert!(upload_is_for(&store, &id, "team-a/app"));
        assert!(!upload_is_for(&store, &id, "team-b/app"));

        // and the wrong repo cannot append to it
        let denied = patch_upload(&store, "team-b/app", &id, b"bytes").unwrap();
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
        let ok = patch_upload(&store, "team-a/app", &id, b"bytes").unwrap();
        assert_eq!(ok.status(), StatusCode::ACCEPTED);

        // nor finish it — the check is on the finish as much as on the append, and with a
        // correct digest, so it is the binding being tested and nothing else
        let digest = format!("sha256:{}", sha256_hex_raw(b"bytes"));
        let denied = finish_upload(
            &store,
            "team-b/app",
            &id,
            &format!("digest={digest}"),
            b"",
            false,
        )
        .unwrap();
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
        assert!(
            !store.has_blob(&hex(&digest)),
            "a finish into the wrong repo stores nothing"
        );
        assert_eq!(
            upload_files(&store),
            [id.as_str()],
            "no refused body is left"
        );
        let ok = finish_upload(
            &store,
            "team-a/app",
            &id,
            &format!("digest={digest}"),
            b"",
            false,
        )
        .unwrap();
        assert_eq!(ok.status(), StatusCode::CREATED);
        assert!(store.has_blob(&hex(&digest)));

        // a binding that cannot be read is not a licence: `upload_is_for` fails closed, so
        // a session whose record is gone is unfinishable rather than finishable anywhere
        let res = start_upload(&store, "team-a/app").unwrap();
        let id = res
            .headers()
            .get("Location")
            .unwrap()
            .to_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        std::fs::remove_file(crate::path_of(store.upload_owner_path(&id))).unwrap();
        assert!(!upload_is_for(&store, &id, "team-a/app"));
        assert_eq!(
            patch_upload(&store, "team-a/app", &id, b"x")
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The record binding an upload to its repository must not read as an upload itself:
    /// `stats` would double-count every push in flight and `gc` would report twice the
    /// uploads it dropped.
    #[test]
    fn an_uploads_owner_record_is_not_counted_as_an_upload() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-upcount-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let res = start_upload(&store, "team-a/app").unwrap();
        let location = res.headers().get("Location").unwrap().to_str().unwrap();
        let id = location.rsplit('/').next().unwrap().to_string();
        assert!(crate::path_of(store.upload_owner_path(&id)).is_file());

        let s = store.stats().unwrap();
        assert_eq!(s.uploads, 1, "one session in flight, not two");

        // and dropping the abandoned session takes its record with it, counted once
        let report = store.gc(Duration::ZERO, Duration::ZERO, false).unwrap();
        assert_eq!(report.uploads_dropped, 1);
        assert!(!crate::path_of(store.upload_owner_path(&id)).exists());
        assert_eq!(store.stats().unwrap().uploads, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn percent_decode_handles_digest_colon() {
        assert_eq!(percent_decode("sha256%3Aabc"), "sha256:abc");
        assert_eq!(percent_decode("a+b"), "a b");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("trailing%"), "trailing%");
        assert_eq!(percent_decode("%e2%82%ac"), "\u{20ac}");

        // A byte-length guard is not a char boundary: a `%` before a multi-byte character
        // used to be sliced as a `&str` and panic. Query strings and form bodies come from
        // the caller, so this is a request away.
        assert_eq!(percent_decode("%\u{20ac}"), "%\u{20ac}");
        assert_eq!(percent_decode("%e\u{20ac}"), "%e\u{20ac}");
        assert_eq!(percent_decode("csrf=%\u{1f600}"), "csrf=%\u{1f600}");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(percent_decode("%4"), "%4");
    }

    #[test]
    fn query_param_extracts_and_decodes() {
        assert_eq!(
            query_param("digest=sha256%3Adead", "digest").as_deref(),
            Some("sha256:dead")
        );
        assert_eq!(query_param("a=1&digest=x", "digest").as_deref(), Some("x"));
        assert_eq!(query_param("a=1", "digest"), None);
    }

    #[test]
    fn sha256_hex_raw_matches_known_vector() {
        assert_eq!(
            sha256_hex_raw(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn human_bytes_scales_binary_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(1 << 30), "1.0 GiB");
    }

    /// The repository total dedups a blob shared between two tags, while each per-tag figure
    /// counts that tag's whole footprint — so the per-tag figures overcount the total by
    /// exactly the shared blob, and the total is every distinct blob once.
    #[test]
    fn repo_size_report_dedups_shared_blobs_across_tags() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-dedup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        // Tiny, so every blob is stored uncompressed and its on-disk size is its byte length.
        let shared = b"the layer both tags reference".as_slice();
        let (cfg_a, cfg_b) = (b"config a".as_slice(), b"config bee is longer".as_slice());
        let dshared = store.put_blob(shared).unwrap();
        let (dca, dcb) = (
            store.put_blob(cfg_a).unwrap(),
            store.put_blob(cfg_b).unwrap(),
        );
        let manifest = |cfg: &str, cfg_len: usize| {
            serde_json::to_vec(&serde_json::json!({
                "mediaType": DEFAULT_MANIFEST_TYPE,
                "config": {"digest": cfg, "size": cfg_len},
                "layers": [{"digest": dshared, "size": shared.len()}],
            }))
            .unwrap()
        };
        let (ma, mb) = (manifest(&dca, cfg_a.len()), manifest(&dcb, cfg_b.len()));
        store
            .put_manifest("repo", "a", DEFAULT_MANIFEST_TYPE, &ma)
            .unwrap();
        store
            .put_manifest("repo", "b", DEFAULT_MANIFEST_TYPE, &mb)
            .unwrap();

        let (per, total) = store.repo_size_report("repo", &["a".into(), "b".into()]);
        let (pa, pb) = (per[0].unwrap(), per[1].unwrap());
        assert_eq!(pa, (ma.len() + cfg_a.len() + shared.len()) as u64);
        assert_eq!(pb, (mb.len() + cfg_b.len() + shared.len()) as u64);
        // Distinct blobs once: both manifests, both configs, the shared layer a single time.
        let distinct = ma.len() + mb.len() + cfg_a.len() + cfg_b.len() + shared.len();
        assert_eq!(total, distinct as u64);
        // The per-tag figures overcount the total by exactly the once-shared layer.
        assert_eq!(pa + pb - total, shared.len() as u64);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sizing a repository must not renew gc retention: `repo_size_report` reads the tag
    /// files without bumping their mtime, unlike a resolve through `get_manifest`.
    #[test]
    fn repo_size_report_does_not_bump_tag_mtime() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-mtime-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        store
            .put_manifest("repo", "v1", DEFAULT_MANIFEST_TYPE, b"{}")
            .unwrap();

        let tag = crate::path_of(store.tag_path("repo", "v1"));
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        std::fs::File::open(&tag)
            .unwrap()
            .set_modified(old)
            .unwrap();

        store.repo_size_report("repo", &["v1".into()]);
        assert_eq!(std::fs::metadata(&tag).unwrap().modified().unwrap(), old);

        // A resolve, by contrast, does touch it — so the report above genuinely differs.
        store.get_manifest("repo", "v1").unwrap();
        assert!(std::fs::metadata(&tag).unwrap().modified().unwrap() > old);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// stats() over a store with one repo and one manifest reachable from two tags: the
    /// manifest is counted once (both tags resolve to it), logical_naive sums the manifest
    /// plus its config and layers, and referenced_ondisk sums each distinct blob's real
    /// (compressed) size, strictly below the raw content since the layers are stored zstd.
    #[test]
    fn stats_reports_packing_and_repo() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-stats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        // distinct, highly-compressible blobs (stored zstd, so on-disk << raw).
        let cfg = vec![3u8; 1_000];
        let a = vec![1u8; 40_000];
        let b = vec![2u8; 60_000];
        let dc = store.put_blob(&cfg).unwrap();
        let da = store.put_blob(&a).unwrap();
        let db = store.put_blob(&b).unwrap();
        let manifest = format!(
            r#"{{"config":{{"digest":"{dc}","size":{}}},
                 "layers":[{{"digest":"{da}","size":{}}},
                           {{"digest":"{db}","size":{}}}]}}"#,
            cfg.len(),
            a.len(),
            b.len(),
        );
        // one manifest under two tags — both resolve to the same digest.
        store
            .put_manifest(
                "bundles/app",
                "v1",
                DEFAULT_MANIFEST_TYPE,
                manifest.as_bytes(),
            )
            .unwrap();
        store
            .put_manifest(
                "bundles/app",
                "v2",
                DEFAULT_MANIFEST_TYPE,
                manifest.as_bytes(),
            )
            .unwrap();

        let s = store.stats().unwrap();
        let raw = (cfg.len() + a.len() + b.len()) as u64;
        assert_eq!(s.repos.len(), 1);
        assert_eq!(s.repos[0].name, "bundles/app");
        assert_eq!(s.repos[0].tags, 2);
        assert_eq!(s.total_manifests, 1);
        // the manifest counts once (deduped across the two tags): its own bytes plus
        // config + both layers. the per-repo SIZE covers only what it references.
        assert_eq!(s.logical_naive, raw + manifest.len() as u64);
        assert_eq!(s.repos[0].logical_bytes, raw);
        // on disk: the three distinct blobs (compressed) + the manifest, each once.
        assert!(s.referenced_ondisk > 0 && s.referenced_ondisk < raw);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tagged image index's child manifests, and what they reference, count as referenced
    /// in `status` and on `/browse`, as the gc mark keeps them: nothing the gc would keep is
    /// reported as reclaimable.
    #[test]
    fn stats_counts_an_index_child_as_referenced() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-statsidx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let config = store.put_blob(b"{}").unwrap();
        let layer = store.put_blob(&[8u8; 4096]).unwrap();
        let body = manifest_body(&config, &[&layer]);
        let child = store
            .put_manifest(
                "repo",
                &format!("sha256:{}", sha256_hex_raw(&body)),
                DEFAULT_MANIFEST_TYPE,
                &body,
            )
            .unwrap();
        let index = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{"mediaType": DEFAULT_MANIFEST_TYPE, "digest": child, "size": body.len()}],
        })
        .to_string()
        .into_bytes();
        store
            .put_manifest(
                "repo",
                "multi",
                "application/vnd.oci.image.index.v1+json",
                &index,
            )
            .unwrap();

        let s = store.stats().unwrap();
        assert_eq!(s.referenced_ondisk, s.identity_bytes + s.zstd_bytes);
        assert_eq!(s.logical_naive, (index.len() + body.len() + 1 + 1) as u64);
        assert_eq!(s.repos[0].logical_bytes, 2);
        let (per, total) = store.repo_size_report("repo", &["multi".into()]);
        assert_eq!(per, vec![Some(total)]);
        assert_eq!(total, s.referenced_ondisk);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `status` sizes only what the gc mark would keep: a digest that is not
    /// `sha256:<lowercase hex>` — uppercase, or shaped like a path out of the store — names
    /// nothing here and counts for nothing.
    #[test]
    fn stats_ignores_a_digest_that_names_no_blob() {
        let dir = std::env::temp_dir().join(format!("vk-regserve-statsodd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();

        let layer = store.put_blob(&[8u8; 4096]).unwrap();
        // A file outside the store a path-shaped digest leads to.
        let outside_name = format!("vk-stats-outside-{}", std::process::id());
        let outside = dir.parent().unwrap().join(&outside_name);
        std::fs::write(&outside, [5u8; 8192]).unwrap();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "config": {"digest": format!("sha256:../../../{outside_name}"), "size": 1000},
            "layers": [
                {"digest": layer, "size": 1},
                {"digest": layer.to_uppercase().replace("SHA256:", "sha256:"), "size": 2000},
            ],
        })
        .to_string()
        .into_bytes();
        // Kept only from an upstream: a pusher's manifest is refused for such digests.
        store
            .put_relayed_manifest("repo", "odd", DEFAULT_MANIFEST_TYPE, &manifest)
            .unwrap();

        let s = store.stats().unwrap();
        assert_eq!(s.repos[0].logical_bytes, 1);
        assert_eq!(s.logical_naive, manifest.len() as u64 + 1);
        assert_eq!(s.referenced_ondisk, s.identity_bytes + s.zstd_bytes);

        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_cache_tags_parse_strictly() {
        let hex = "a".repeat(64);
        let tag = |s: &str| BuildCacheTag::parse(s).map(|t| (t.kind, t.generation));
        assert_eq!(
            tag(&format!("snap-g7-{hex}")),
            Some((BuildCacheKind::Snap, Some(7)))
        );
        assert_eq!(
            tag(&format!("base-g12-{hex}")),
            Some((BuildCacheKind::Base, Some(12)))
        );
        assert_eq!(
            tag(&format!("stage-{hex}")),
            Some((BuildCacheKind::Stage, None))
        );
        for other in [
            format!("snap-g07-{hex}"),
            format!("snap-g-{hex}"),
            format!("snap-7-{hex}"),
            format!("snap-g7x-{hex}"),
            format!("snap-g99999999999-{hex}"),
            format!("snap-g7-{}", "A".repeat(64)),
            format!("snap-g7-{}", "a".repeat(63)),
            format!("win-{hex}"),
            format!("snap-g7-{hex}-x"),
            "snap-latest".to_string(),
        ] {
            assert_eq!(tag(&other), None, "{other}");
        }

        let stale = |s: &str| BuildCacheTag::parse(s).unwrap().is_stale();
        let g = BUILD_CACHE_GENERATION;
        assert!(stale(&format!("snap-{hex}")));
        assert!(stale(&format!("snap-g{}-{hex}", g - 1)));
        assert!(!stale(&format!("snap-g{g}-{hex}")));
        assert!(!stale(&format!("snap-g{}-{hex}", g + 1)));

        assert_eq!(
            build_stage_tag(&format!("snap-g{g}-{hex}")),
            Some(format!("stage-g{g}-{hex}"))
        );
        assert_eq!(
            build_stage_tag(&format!("snap-{hex}")),
            Some(format!("stage-{hex}"))
        );
        assert_eq!(build_stage_tag(&format!("base-g{g}-{hex}")), None);
    }

    /// The idle cap applies to legacy and older-generation tags under both store and prefix
    /// windows. Recent and explicitly kept tags survive. Current and future generations,
    /// ordinary tags, and matching names outside a build cache retain their usual windows.
    #[test]
    fn gc_drops_an_older_cache_generation_soon_after_its_last_use() {
        let dir = std::env::temp_dir().join(format!("vk-stale-gen-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        // A hub's CI cache: under a prefix window as long as the retention.
        store.set_prefix_windows(vec![PrefixWindow {
            prefix: "ci-build".into(),
            window: 14 * DAY,
            keep_holds: true,
        }]);
        let g = BUILD_CACHE_GENERATION;
        let key = |i: u32| format!("{i:064x}");
        let cache = "team/build-cache";
        let ci = "ci-build/x/build-cache";
        let tags = [
            (cache, format!("snap-g{}-{}", g - 1, key(1)), 4, false),
            (cache, format!("stage-{}", key(2)), 4, false),
            (cache, format!("base-{}", key(3)), 4, false),
            (cache, format!("snap-g{}-{}", g - 1, key(4)), 1, true),
            (cache, format!("snap-g{g}-{}", key(5)), 4, true),
            (cache, format!("snap-g{}-{}", g + 1, key(6)), 4, true),
            (cache, "v1".to_string(), 4, true),
            ("team/images", format!("snap-{}", key(7)), 4, true),
            (cache, format!("snap-{}", key(8)), 4, false),
            (ci, format!("snap-g{}-{}", g - 1, key(10)), 4, false),
            (ci, format!("snap-g{g}-{}", key(11)), 4, true),
            (cache, format!("base-g{}-{}", g - 1, key(12)), 4, true),
        ];
        let kept = serde_json::to_vec(&serde_json::json!({
            "annotations": { RETENTION_ANNOTATION: RETENTION_KEEP }
        }))
        .unwrap();
        for (repo, tag, _, _) in &tags {
            let body: &[u8] = if tag.ends_with(&key(12)) {
                &kept
            } else {
                b"{}"
            };
            store
                .put_manifest(repo, tag, DEFAULT_MANIFEST_TYPE, body)
                .unwrap();
        }
        let now = SystemTime::now();
        backdate_all(&dir, now - 30 * DAY);
        for (repo, tag, idle_days, _) in &tags {
            let path = dir.join("repos").join(repo).join("tags").join(tag);
            std::fs::File::open(path)
                .unwrap()
                .set_modified(now - *idle_days * DAY)
                .unwrap();
        }

        let report = store.gc(14 * DAY, DAY, false).unwrap();
        for (repo, tag, _, kept) in &tags {
            let path = dir.join("repos").join(repo).join("tags").join(tag);
            assert_eq!(path.exists(), *kept, "{repo}:{tag}");
        }
        assert_eq!(report.tags_dropped, 5);

        // A retention shorter than the stale window still wins.
        let store = Store::new(dir.clone()).unwrap();
        let tag = format!("snap-g{}-{}", g - 1, key(13));
        store
            .put_manifest(cache, &tag, DEFAULT_MANIFEST_TYPE, b"{}")
            .unwrap();
        let path = dir.join("repos").join(cache).join("tags").join(&tag);
        std::fs::File::open(&path)
            .unwrap()
            .set_modified(now - 2 * DAY)
            .unwrap();
        store.gc(DAY, DAY, false).unwrap();
        assert!(!path.exists());

        // With age removal off, nothing goes by age, however stale.
        let store = Store::new(dir.clone()).unwrap();
        let tag = format!("snap-{}", key(9));
        store
            .put_manifest(cache, &tag, DEFAULT_MANIFEST_TYPE, b"{}")
            .unwrap();
        let path = dir.join("repos").join(cache).join("tags").join(&tag);
        std::fs::File::open(&path)
            .unwrap()
            .set_modified(now - 20 * DAY)
            .unwrap();
        store
            .gc_with(&GcPolicy {
                retention: None,
                ..GcPolicy::new(DAY, DAY, false)
            })
            .unwrap();
        assert!(path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stats_counts_uncompressed_data_per_completed_stage() {
        let dir = std::env::temp_dir().join(format!("vk-stage-stats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        // One compressed blob occupies two positions in each image. Both placements
        // count, and two completed stages count the image twice, even if it is identical.
        let digest = store.put_blob(&[1; 100]).unwrap();
        let layer = serde_json::json!({
            "mediaType": "application/vnd.wallix.microvm.ext4.chunk.zstd",
            "digest": digest, "size": 7,
            "annotations": {"vnd.wallix.microvm.chunk.length": "100"}
        });
        let body = serde_json::to_vec(&serde_json::json!({
            "artifactType": "application/vnd.wallix.microvm.bundle",
            "layers": [layer.clone(), layer]
        }))
        .unwrap();
        for i in 0..3 {
            let snap = format!("snap-{i:064x}");
            store
                .put_manifest(BUILD_CACHE_REPO, &snap, DEFAULT_MANIFEST_TYPE, &body)
                .unwrap();
            if i > 0 {
                store
                    .put_manifest(
                        BUILD_CACHE_REPO,
                        &build_stage_tag(&snap).unwrap(),
                        DEFAULT_MANIFEST_TYPE,
                        &body,
                    )
                    .unwrap();
            }
        }
        let s = store.stats().unwrap();
        assert_eq!(s.total_tags, 5);
        assert_eq!(s.completed_stages, 2);
        assert_eq!(s.sized_stages, 2);
        assert_eq!(s.stage_data_bytes, 400);

        let stage_tag =
            build_stage_tag(&format!("snap-g{BUILD_CACHE_GENERATION}-{:064x}", 4)).unwrap();
        assert!(stage_tag.starts_with("stage-g"), "{stage_tag}");
        for name in ["team/build-cache", "ordinary-images"] {
            store
                .put_manifest(name, &stage_tag, DEFAULT_MANIFEST_TYPE, &body)
                .unwrap();
        }
        let s = store.stats().unwrap();
        assert_eq!(s.completed_stages, 3);
        assert_eq!(s.stage_data_bytes, 600);

        // An unreadable stage remains in the count, so status cannot call a partial
        // sum the total. An ordinary instruction tag never contributed to it.
        let tag = build_stage_tag(&format!("snap-{:064x}", 3)).unwrap();
        store
            .put_manifest(BUILD_CACHE_REPO, &tag, DEFAULT_MANIFEST_TYPE, b"{}")
            .unwrap();
        let s = store.stats().unwrap();
        assert_eq!(s.completed_stages, 4);
        assert_eq!(s.sized_stages, 3);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stage_data_size_requires_uncompressed_lengths() {
        let mut manifest = serde_json::json!({
            "artifactType": "application/vnd.wallix.microvm.bundle", "layers": []
        });
        let size = |v: &serde_json::Value| stage_data_size(&serde_json::to_vec(v).unwrap());
        assert_eq!(size(&manifest), Some(0));
        manifest["layers"] = serde_json::json!([{
            "mediaType": "application/vnd.wallix.microvm.ext4.chunk",
            "size": 42,
            "annotations": {"vnd.wallix.microvm.chunk.length": "100"}
        }]);
        assert_eq!(size(&manifest), Some(100));
        for length in [serde_json::Value::Null, serde_json::json!("bad")] {
            manifest["layers"][0]["annotations"]["vnd.wallix.microvm.chunk.length"] = length;
            assert_eq!(size(&manifest), None);
        }
        manifest["layers"][0]["annotations"]["vnd.wallix.microvm.chunk.length"] =
            serde_json::json!(u64::MAX.to_string());
        let layer = manifest["layers"][0].clone();
        manifest["layers"] = serde_json::json!([layer.clone(), layer]);
        assert_eq!(size(&manifest), None);
        assert_eq!(stage_data_size(b"not json"), None);
        assert!(build_stage_tag("snap-not-a-hash").is_none());
        assert!(build_stage_tag(&format!("base-{:064x}", 1)).is_none());
    }

    /// What a read-only registry refuses: what writes the store, and nothing else.
    #[test]
    fn store_writes_are_told_apart() {
        let post = Method::POST;
        for write in [
            "/v2/r/blobs/uploads/",
            "/v2/r/manifests/latest",
            "/settings/tags/delete",
            "/upload",
            "/files/d/f",
            "/s3/b/k",
        ] {
            assert!(is_store_write(&post, write), "{write}");
        }
        assert!(is_store_write(&Method::DELETE, "/v2/r/manifests/sha256:00"));
        for not in [
            "/lock/k",
            EXISTS_PATH,
            "/login",
            "/logout",
            "/settings/keys",
            "/settings/keys/1/revoke",
            "/settings/captions",
        ] {
            assert!(!is_store_write(&post, not), "{not}");
        }
        assert!(!is_store_write(&Method::GET, "/settings/tags/delete"));
        assert!(!is_store_write(
            &Method::POST,
            artifacts::routes::PROBE_PATH
        ));
        assert!(is_store_write(&Method::POST, "/artifacts/file"));
        assert!(!is_store_write(&Method::HEAD, "/files/d/f"));
    }

    /// A lease is of the directory it was taken in: added to under a lock any handle on that
    /// directory took, refused under the lock of the store put at its path since, and removed
    /// where it was made.
    #[test]
    fn a_lease_stays_with_the_directory_it_was_taken_in() {
        let dir = testtmp::root().join("lease-identity");
        let aside = testtmp::root().join("lease-identity-aside");
        for d in [&dir, &aside] {
            let _ = std::fs::remove_dir_all(d);
        }
        let first = Store::new(dir.clone()).unwrap();
        let chunk = hex(&first.put_blob(b"leased").unwrap());
        let mut lease = first.lease(&first.lock_shared().unwrap()).unwrap();
        // As each lazy restore of a build opens the store again.
        let again = Store::new(dir.clone()).unwrap();
        lease
            .add(&again.lock_shared().unwrap(), [chunk.as_str()])
            .unwrap();
        assert!(first.leased_blobs(true).unwrap().contains(&chunk));

        std::fs::rename(&dir, &aside).unwrap();
        let other = Store::new(dir.clone()).unwrap();
        let held = other.lock_shared().unwrap();
        for refused in [
            lease.add(&held, [chunk.as_str()]),
            first.lease(&held).map(drop),
        ] {
            let err = format!("{:#}", refused.expect_err("another directory's lock"));
            assert!(err.contains("the lock of another directory"), "{err}");
        }
        drop(held);
        // The names the lease has in its directory, given to files of the other store.
        let names: Vec<_> = std::fs::read_dir(aside.join(LEASES_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1);
        let decoy = dir.join(LEASES_DIR).join(&names[0]);
        std::fs::create_dir(dir.join(LEASES_DIR)).unwrap();
        std::fs::write(&decoy, b"decoy").unwrap();
        assert_eq!(live_leases(&first.root).unwrap(), 1);
        assert!(first.leased_blobs(false).unwrap().contains(&chunk));
        drop(lease);
        assert_eq!(
            std::fs::read_dir(aside.join(LEASES_DIR)).unwrap().count(),
            0
        );
        assert_eq!(std::fs::read(&decoy).unwrap(), b"decoy");
        for d in [&dir, &aside] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A lease whose directory or file is no longer where a gc reads leases protects nothing:
    /// adding to it fails, and what is at its name since is not removed for it.
    #[test]
    fn a_lease_displaced_in_its_store_is_refused() {
        let dir = testtmp::root().join("lease-displaced");
        let store = Store::new(dir.clone()).unwrap();
        let chunk = hex(&store.put_blob(b"leased").unwrap());
        let leases = dir.join(LEASES_DIR);
        let refused = |lease: &mut Lease| {
            let held = store.lock_shared().unwrap();
            let e = lease.add(&held, [chunk.as_str()]).unwrap_err();
            assert!(format!("{e:#}").contains("no longer where"), "{e:#}");
        };
        let mut lease = store.lease(&store.lock_shared().unwrap()).unwrap();
        let at = leases.join(lease.name.name());
        let put_another = || std::fs::write(&at, b"another's").unwrap();
        std::fs::rename(&at, dir.join("file")).unwrap();
        put_another();
        refused(&mut lease);
        drop(lease);
        assert_eq!(std::fs::read(&at).unwrap(), b"another's");

        let mut lease = store.lease(&store.lock_shared().unwrap()).unwrap();
        std::fs::rename(&leases, dir.join("aside")).unwrap();
        std::fs::create_dir(&leases).unwrap();
        refused(&mut lease);
    }

    /// `leases/` turned into a symlink: no lease is made or looked for through it, and a gc
    /// that cannot read the leases sweeps nothing.
    #[test]
    fn leases_are_not_reached_through_a_symlink() {
        let dir = testtmp::root().join("lease-link");
        let outside = testtmp::root().join("lease-link-outside");
        for d in [&dir, &outside] {
            let _ = std::fs::remove_dir_all(d);
        }
        let store = Store::new(dir.clone()).unwrap();
        let blob = hex(&store.put_blob(b"unreferenced").unwrap());
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("1-0-0"), b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join(LEASES_DIR)).unwrap();
        *store.gc_clock.lock().unwrap() = Some(SystemTime::now() + 2 * DAY);
        for refused in [
            store.lease(&store.lock_shared().unwrap()).map(drop),
            live_leases(&store.root).map(drop),
            store.gc(DAY, DAY, false).map(drop),
        ] {
            let err = format!("{:#}", refused.expect_err("through a symlink"));
            assert!(err.contains("symbolic link"), "{err}");
        }
        assert!(store.blob_codec(&blob).unwrap().is_some());
        let left: Vec<_> = std::fs::read_dir(&outside)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, ["1-0-0"]);
        for d in [&dir, &outside] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A blob shard swapped for a symlink once a gc pass has planned, to a directory holding
    /// a file named by a blob the pass would sweep and a staging file: nothing is removed
    /// through the link, and the pass fails naming it. The swap runs on the thread the pass
    /// planned on, through the hooks the store's root carries.
    #[test]
    fn gc_sweeps_nothing_through_a_shard_swapped_for_a_symlink() {
        let dir = testtmp::root().join("gc-shard-link");
        let outside = testtmp::root().join("gc-shard-link-outside");
        let aside = testtmp::root().join("gc-shard-link-aside");
        for d in [&dir, &outside, &aside] {
            let _ = std::fs::remove_dir_all(d);
        }
        std::fs::create_dir_all(&dir).unwrap();
        let hooks = vk_fs::Hooks::new();
        let root = vk_fs::Dir::open(&dir).unwrap().with_hooks(hooks.clone());
        let store = Store::new_in(root).unwrap();
        assert!(store.is_sharded());
        let blob = hex(&store.put_blob(b"unreferenced").unwrap());
        let pool = match store.blob_codec(&blob).unwrap() {
            Some(true) => "blobs/zstd",
            _ => "blobs/sha256",
        };
        let shard = dir.join(pool).join(&blob[..2]);
        let staging = ".tmp.1.2";
        std::fs::write(shard.join(staging), b"staging").unwrap();
        // Both idle past the grace window, as the pass reads them.
        *store.gc_clock.lock().unwrap() = Some(SystemTime::now() + 2 * DAY);

        let planner = Arc::new(Mutex::new(None));
        hooks.once(layout::hook::PLANNED, {
            let (shard, outside, aside, blob) =
                (shard.clone(), outside.clone(), aside.clone(), blob.clone());
            let planner = Arc::clone(&planner);
            move || {
                *planner.lock().unwrap() = Some(std::thread::current().id());
                std::fs::rename(&shard, &aside)?;
                std::fs::create_dir(&outside)?;
                std::fs::write(outside.join(&blob), b"outside")?;
                std::fs::write(outside.join(staging), b"outside staging")?;
                std::os::unix::fs::symlink(&outside, &shard)
            }
        });
        let Err(err) = store.gc(DAY, DAY, false) else {
            panic!("the gc swept through the link");
        };
        let err = format!("{err:#}");
        assert!(err.contains(&shard.display().to_string()), "{err}");
        assert!(err.contains("symbolic link"), "{err}");
        let planned_on = planner.lock().unwrap().expect("the hook ran");
        assert_ne!(planned_on, std::thread::current().id());
        assert_eq!(std::fs::read(outside.join(&blob)).unwrap(), b"outside");
        assert_eq!(
            std::fs::read(outside.join(staging)).unwrap(),
            b"outside staging"
        );
        assert!(aside.join(&blob).is_file() && aside.join(staging).is_file());
        for d in [&dir, &outside, &aside] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
