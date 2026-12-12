//! Artifact uploads and publication by placed jobs, and publication maintenance by operators.
//! See `DESIGN.md` for the HTTP API.

use std::collections::VecDeque;
use std::io::Read;
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
use hyper::body::Incoming;
use hyper::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, ETAG};
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use vk_hub_proto::token::{CiClaims, Claims};

use super::Artifacts;
use super::bases::{ChunkSet, MAX_BASE_CHUNKS, MAX_BASES};
use super::batch::{MAX_OPS, Op, Outcome, Refused as BatchRefused, Writer};
use super::dirs::{Directory, Resolved, Walk, names};
use super::files::{MAX_CHUNK, Refused, Staging};
use super::objects::{Chunk, Kind};
use crate::{Body, body_of, collect_capped, digest_hex, error_response};

pub const PREFIX: &str = "/artifacts/";

/// The probe, a read sent as a `POST`.
pub const PROBE_PATH: &str = "/artifacts/chunks";

/// The most chunks one probe or file names.
pub const MAX_CHUNKS: usize = 1 << 18;

/// The longest probe or file body: [`MAX_CHUNKS`] digests with JSON around them.
const MAX_LIST_BODY: usize = 24 << 20;

/// The longest batch body: [`MAX_OPS`] operations of long paths and sources.
const MAX_BATCH_BODY: usize = 16 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchBody {
    ops: Vec<Op>,
}

/// The header naming the record a read was served from, for a batch's `If-Match`.
pub const RECORD_HEADER: &str = "x-vk-record";

/// Chunk bodies held in memory at once.
pub(super) const CHUNK_UPLOADS: usize = 8;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkList {
    chunks: Vec<String>,
    /// Paths the job may read, as `space/<path>` or `<root>:<top>/<path>`, whose chunks
    /// count as present.
    #[serde(default)]
    bases: Vec<String>,
}

fn json(status: StatusCode, value: &impl Serialize) -> Result<Response<Body>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-cache")
        .header("x-content-type-options", "nosniff")
        .body(body_of(Bytes::from(serde_json::to_vec(value)?)))
        .map_err(Into::into)
}

fn denied(message: &str) -> Response<Body> {
    error_response(StatusCode::FORBIDDEN, "DENIED", message)
}

fn not_found() -> Response<Body> {
    error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "no such artifact path")
}

/// A request body as it arrived.
enum Received {
    Whole(Bytes),
    /// Longer than the route takes.
    TooLarge,
    /// Cut short, or unreadable.
    Broken,
}

/// The body of `req`, if it is at most `cap` bytes.
async fn receive(req: Request<Incoming>, cap: usize) -> Received {
    use http_body_util::BodyExt;
    match http_body_util::Limited::new(req.into_body(), cap)
        .collect()
        .await
    {
        Ok(b) => Received::Whole(b.to_bytes()),
        Err(e) if e.is::<http_body_util::LengthLimitError>() => Received::TooLarge,
        Err(_) => Received::Broken,
    }
}

fn too_large(what: &str) -> Response<Body> {
    error_response(StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE", what)
}

pub(crate) async fn route(
    store: &crate::Store,
    token: Option<&Claims>,
    path: &str,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let Some(artifacts) = store.artifacts().cloned() else {
        return Ok(not_found());
    };
    let Some(ci) = token.and_then(|c| c.ci.clone()) else {
        return Ok(denied("the artifact routes take a placed job's token"));
    };
    let dirs: Vec<_> = token.map(|c| c.dirs.clone()).unwrap_or_default();
    let staging = Staging {
        gitlab: ci.gitlab.clone(),
        project_id: ci.project_id,
        pipeline: ci.pipeline,
    };
    let method = req.method().clone();
    if path == REVOKE_PATH {
        return Ok(denied("only a maintenance key revokes a file"));
    }
    if let Some(digest) = path.strip_prefix("/artifacts/chunks/") {
        if method != Method::PUT {
            return Ok(not_allowed());
        }
        return put_chunk(artifacts, staging, digest.to_string(), req).await;
    }
    if path == PROBE_PATH || path == "/artifacts/file" {
        if method != Method::POST {
            return Ok(not_allowed());
        }
        let list: Option<ChunkList> = match receive(req, MAX_LIST_BODY).await {
            Received::Whole(b) => serde_json::from_slice(&b).ok(),
            Received::TooLarge => return Ok(too_large("too many chunks in one request")),
            Received::Broken => None,
        };
        let Some(list) = list else {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "expected {\"chunks\": [\"sha256:…\", …]}",
            ));
        };
        if list.chunks.len() > MAX_CHUNKS {
            return Ok(too_large("too many chunks in one request"));
        }
        if list.bases.len() > MAX_BASES {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                &format!("at most {MAX_BASES} bases"),
            ));
        }
        if path == PROBE_PATH {
            let present = blocking(&artifacts, "probing chunks", move |a| {
                Ok(match base_sets(a, &ci, &dirs, &list.bases)? {
                    Ok(bases) => Ok(a.present(&staging, &list.chunks, &bases)?),
                    Err(refused) => Err(refused),
                })
            })
            .await?;
            return match present {
                Ok(present) => json(StatusCode::OK, &serde_json::json!({ "present": present })),
                Err(refused) => Ok(refused),
            };
        }
        let done = blocking(&artifacts, "completing a file", move |a| {
            Ok(match base_sets(a, &ci, &dirs, &list.bases)? {
                Ok(bases) => Ok(a.complete_file(&staging, &list.chunks, &bases)?),
                Err(refused) => Err(refused),
            })
        })
        .await?;
        let done = match done {
            Ok(done) => done,
            Err(refused) => return Ok(refused),
        };
        return match done {
            Ok(c) => json(
                StatusCode::CREATED,
                &serde_json::json!({
                    "digest": c.digest,
                    "size": c.info.size,
                    "sha256": c.info.sha256,
                }),
            ),
            Err(Refused::Missing(missing)) => json(
                StatusCode::CONFLICT,
                &serde_json::json!({ "missing": missing }),
            ),
            Err(Refused::Revoked(chunks)) => json(
                StatusCode::CONFLICT,
                &serde_json::json!({
                    "errors": [{ "code": "REVOKED", "message": "the file, or chunks of it only revoked files held, is revoked" }],
                    "revoked": chunks,
                }),
            ),
            Err(r) => Ok(refused(r)),
        };
    }
    if let Some(rest) = path.strip_prefix("/artifacts/dir/") {
        if !matches!(method, Method::GET | Method::HEAD | Method::POST) {
            return Ok(not_allowed());
        }
        let Some(rest) = path_decode(rest) else {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "NAME_INVALID",
                "not a path",
            ));
        };
        if method == Method::POST {
            return batch(artifacts, Who::Job { ci, dirs }, &rest, req).await;
        }
        if !well_formed(&rest) {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "NAME_INVALID",
                "not a path",
            ));
        }
        let Some(within) = directory_of(&ci, &dirs, &rest) else {
            return Ok(denied("no grant covers this path"));
        };
        let head = method == Method::HEAD;
        return blocking(&artifacts, "reading an artifact path", move |a| {
            read(a, &within, head)
        })
        .await;
    }
    Ok(not_found())
}

/// Return the key's name or `None`. The caller rejects unknown keys before checking
/// the mode's credentials or the registry's read-only status.
pub(crate) fn maintenance_key(store: &crate::Store, key: &str) -> Option<String> {
    let name = store.artifacts()?.maintenance_key(key).map(str::to_string);
    if name.is_none() {
        eprintln!("vk-registry: artifacts: refused an unknown maintenance key");
    }
    name
}

/// The artifact routes, for a request presenting the maintenance key named `name`, which
/// [`maintenance_key`] found: reads of publication paths, batches removing from them, and
/// revocations.
pub(crate) async fn maintain(
    store: &crate::Store,
    name: String,
    path: &str,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let Some(artifacts) = store.artifacts().cloned() else {
        return Ok(not_found());
    };
    let method = req.method().clone();
    if path == REVOKE_PATH {
        if method != Method::POST {
            return Ok(not_allowed());
        }
        return revoke(artifacts, name, req).await;
    }
    let Some(rest) = path.strip_prefix("/artifacts/dir/") else {
        return Ok(denied(
            "a maintenance key reads and removes publication paths, and revokes files",
        ));
    };
    if !matches!(method, Method::GET | Method::HEAD | Method::POST) {
        return Ok(not_allowed());
    }
    let Some(rest) = path_decode(rest) else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            "not a path",
        ));
    };
    if method == Method::POST {
        return batch(artifacts, Who::Maintenance(name), &rest, req).await;
    }
    let Some((dir @ Directory::Publish { .. }, path)) = target_of(None, &rest) else {
        return Ok(denied(
            "a maintenance key reads and removes publication paths",
        ));
    };
    let within = Within {
        dir,
        path,
        granted: Vec::new(),
        all: true,
    };
    let head = method == Method::HEAD;
    blocking(&artifacts, "reading an artifact path", move |a| {
        read(a, &within, head)
    })
    .await
}

/// The route a maintenance key revokes a file by.
pub const REVOKE_PATH: &str = "/artifacts/revoke";

/// A revocation's body: one sha256, with room to spare.
const MAX_REVOKE_BODY: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    sha256: String,
}

/// `POST /artifacts/revoke` `{"sha256"}`: revoke a file, for maintenance key `name`.
async fn revoke(
    artifacts: Arc<Artifacts>,
    name: String,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let body = match receive(req, MAX_REVOKE_BODY).await {
        Received::Whole(b) => serde_json::from_slice::<RevokeBody>(&b).ok(),
        Received::TooLarge => {
            return Ok(too_large(&format!(
                "a revocation's body is at most {MAX_REVOKE_BODY} bytes"
            )));
        }
        Received::Broken => None,
    };
    let Some(sha256) = body
        .as_ref()
        .and_then(|b| super::revoke::parse_sha256(&b.sha256))
        .map(str::to_string)
    else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "expected {\"sha256\": \"<the whole file's sha256, hex>\"}",
        ));
    };
    let done = blocking(&artifacts, "revoking a file", move |a| {
        a.revoke(&sha256, &name).map(|r| r.map(|r| (sha256, r)))
    })
    .await;
    match done {
        Ok(Ok((sha256, r))) => json(
            StatusCode::OK,
            &serde_json::json!({
                "sha256": sha256,
                "generation": r.generation,
                "blocked": r.blocked,
                "new": r.new,
            }),
        ),
        Ok(Err(r)) => Ok(refused(r.into())),
        Err(e) if super::objects::TooLarge::of(&e).is_some() => Ok(error_response(
            StatusCode::CONFLICT,
            "TOO_LARGE",
            &format!("{e:#}"),
        )),
        Err(e) => Err(e),
    }
}

/// Who sends a batch.
enum Who {
    /// A placed job, with its directory grants.
    Job {
        ci: CiClaims,
        dirs: Vec<vk_hub_proto::token::DirGrant>,
    },
    /// A maintenance key, by its name.
    Maintenance(String),
}

/// `POST /artifacts/dir/<directory>`: apply the batch of the body to `rest`, `space/<path>`
/// or `<root>:<top>/<path>`, its operations' paths relative to it.
async fn batch(
    artifacts: Arc<Artifacts>,
    who: Who,
    rest: &str,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let ci = match &who {
        Who::Job { ci, .. } => Some(ci),
        Who::Maintenance(_) => None,
    };
    if ci.is_none() && (rest == "space" || rest.starts_with("space/")) {
        return Ok(denied(
            "a maintenance key reads and removes publication paths",
        ));
    }
    let Some((dir, base)) = target_of(ci, rest) else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            "expected space/<path> or <root>:<top>/<path>",
        ));
    };
    let if_match = match req.headers().get(hyper::header::IF_MATCH) {
        None => None,
        Some(v) => match v.to_str().ok().and_then(record_condition) {
            Some(d) => Some(d.to_string()),
            None => {
                return Ok(error_response(
                    StatusCode::BAD_REQUEST,
                    "BAD_REQUEST",
                    "If-Match names one record's digest, as \"sha256:…\"",
                ));
            }
        },
    };
    let body = match receive(req, MAX_BATCH_BODY).await {
        Received::Whole(b) => serde_json::from_slice::<BatchBody>(&b).ok(),
        Received::TooLarge => {
            return Ok(too_large(&format!(
                "a batch's body is at most {MAX_BATCH_BODY} bytes"
            )));
        }
        Received::Broken => None,
    };
    let Some(body) = body else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            &format!(
                "expected {{\"ops\": [...]}}, at most {MAX_OPS} of add, replace, link and remove"
            ),
        ));
    };
    let rest = rest.to_string();
    let done = blocking(&artifacts, "applying a batch", move |a| {
        let writer = match &who {
            Who::Job { ci, dirs } => Writer::Job { ci, grants: dirs },
            Who::Maintenance(_) => Writer::Maintenance,
        };
        let done = a.apply(&dir, &base, &body.ops, &writer, if_match.as_deref())?;
        if let (Who::Maintenance(name), Ok(d)) = (&who, &done)
            && d.ops.contains(&Outcome::Applied)
        {
            let removed: Vec<&str> = body
                .ops
                .iter()
                .zip(&d.ops)
                .filter(|(_, o)| **o == Outcome::Applied)
                .map(|(op, _)| op.path())
                .collect();
            eprintln!(
                "vk-registry: artifacts maintenance {name:?}: removed from {rest}: {removed:?}"
            );
        }
        Ok(done)
    })
    .await?;
    let op_error = |status: StatusCode, code: &str, op: Option<usize>, reason: &str| {
        json(
            status,
            &serde_json::json!({ "errors": [{ "code": code, "message": reason, "op": op }] }),
        )
    };
    match done {
        Ok(d) => {
            let mut resp = json(
                StatusCode::OK,
                &serde_json::json!({
                    "record": d.record,
                    "tree": d.tree,
                    "stale": d.stale,
                    "ops": d.ops,
                }),
            )?;
            if let Some(r) = &d.record {
                resp.headers_mut().insert(ETAG, format!("\"{r}\"").parse()?);
            }
            Ok(resp)
        }
        Err(BatchRefused::Invalid { op, reason }) => {
            op_error(StatusCode::BAD_REQUEST, "BAD_REQUEST", op, &reason)
        }
        Err(BatchRefused::Denied { op, reason }) => {
            op_error(StatusCode::FORBIDDEN, "DENIED", Some(op), &reason)
        }
        Err(BatchRefused::Conflict { op, reason }) => {
            op_error(StatusCode::CONFLICT, "CONFLICT", Some(op), &reason)
        }
        Err(BatchRefused::TooLarge(reason)) => {
            op_error(StatusCode::CONFLICT, "TOO_LARGE", None, &reason)
        }
        Err(BatchRefused::Missing(missing)) => json(
            StatusCode::CONFLICT,
            &serde_json::json!({ "missing": missing }),
        ),
        Err(BatchRefused::Incomplete(files)) => json(
            StatusCode::CONFLICT,
            &serde_json::json!({ "incomplete": files }),
        ),
        Err(BatchRefused::Changed { current }) => json(
            StatusCode::PRECONDITION_FAILED,
            &serde_json::json!({ "record": current }),
        ),
        Err(BatchRefused::Quota(reason)) => Ok(refused(Refused::Quota(reason))),
        Err(BatchRefused::Full) => Ok(refused(Refused::Full)),
        Err(BatchRefused::HandingOver) => Ok(refused(Refused::HandingOver)),
    }
}

/// The record digest an `If-Match` value names: one digest, quoted as an entity tag or bare.
fn record_condition(v: &str) -> Option<&str> {
    let v = v.trim();
    let d = match v.strip_prefix('"') {
        Some(quoted) => quoted.strip_suffix('"')?,
        None => v,
    };
    digest_hex(d).is_some().then_some(d)
}

/// The directory `rest` (`space/<path>` or `<root>:<top>/<path>`) names, the job `ci`'s own
/// space for the former, and the path within it. A space is nothing without a job.
fn target_of(ci: Option<&CiClaims>, rest: &str) -> Option<(Directory, String)> {
    if let Some(inner) = rest
        .strip_prefix("space/")
        .or((rest == "space").then_some(""))
    {
        let ci = ci?;
        let dir = Directory::Space {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        };
        return Some((dir, inner.to_string()));
    }
    let (root, path) = rest.split_once(':')?;
    let wanted = names(path).ok()?;
    let (top, inner) = wanted.split_first()?;
    let dir = Directory::Publish {
        root: root.to_string(),
        top: top.clone(),
    };
    Some((dir, inner.join("/")))
}

fn not_allowed() -> Response<Body> {
    error_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "UNSUPPORTED",
        "method not allowed here",
    )
}

fn refused(r: Refused) -> Response<Body> {
    match r {
        Refused::Digest => error_response(
            StatusCode::BAD_REQUEST,
            "DIGEST_INVALID",
            "the bytes do not hash to the digest named",
        ),
        Refused::TooLarge => error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "TOO_LARGE",
            "a chunk is at most 16 MiB",
        ),
        Refused::Full => error_response(
            StatusCode::INSUFFICIENT_STORAGE,
            "FULL",
            "the artifact store is full",
        ),
        Refused::HandingOver => crate::ask_again(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            "the registry is handing over; retry",
        )),
        Refused::Missing(_) => error_response(StatusCode::CONFLICT, "MISSING", "chunks missing"),
        Refused::Revoked(_) => error_response(StatusCode::CONFLICT, "REVOKED", "revoked"),
        Refused::Quota(reason) => error_response(
            StatusCode::INSUFFICIENT_STORAGE,
            "QUOTA",
            &format!("over {reason}"),
        ),
    }
}

/// Run `f` on the blocking pool with one of the artifact store's lock waiter slots.
async fn blocking<T: Send + 'static>(
    artifacts: &Arc<Artifacts>,
    what: &'static str,
    f: impl FnOnce(&Arc<Artifacts>) -> Result<T> + Send + 'static,
) -> Result<T> {
    let waiter = artifacts.store.lock_waiter().await?;
    let a = Arc::clone(artifacts);
    tokio::task::spawn_blocking(move || {
        let _waiter = waiter;
        f(&a)
    })
    .await
    .with_context(|| format!("{what} did not complete"))?
}

async fn put_chunk(
    artifacts: Arc<Artifacts>,
    staging: Staging,
    digest: String,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    if digest_hex(&digest).is_none() {
        return Ok(refused(Refused::Digest));
    }
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    match declared {
        None => {
            return Ok(error_response(
                StatusCode::LENGTH_REQUIRED,
                "LENGTH_REQUIRED",
                "a chunk comes with its Content-Length",
            ));
        }
        Some(n) if n > MAX_CHUNK as u64 => return Ok(refused(Refused::TooLarge)),
        Some(_) => {}
    }
    if artifacts.handing_over() {
        return Ok(refused(Refused::HandingOver));
    }
    let _slot = artifacts
        .uploads
        .acquire()
        .await
        .context("the chunk upload slots are closed")?;
    let Ok(raw) = collect_capped(req, MAX_CHUNK).await else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "the chunk's body did not arrive whole",
        ));
    };
    let done = blocking(&artifacts, "storing a chunk", move |a| {
        a.put_chunk(&staging, &digest, &raw)
    })
    .await?;
    Ok(match done {
        Ok(()) => Response::builder()
            .status(StatusCode::CREATED)
            .body(body_of(Bytes::new()))?,
        Err(r) => refused(r),
    })
}

/// `s` with its `%XX` escapes decoded, `+` kept as it is, as a URL path decodes; `None` for
/// a broken escape or bytes that are not UTF-8.
fn path_decode(s: &str) -> Option<String> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let h = hex(*b.get(i + 1)?)?;
            let l = hex(*b.get(i + 2)?)?;
            out.push((h << 4) | l);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A directory a job reads, the path asked for within it, and which paths of it the job's
/// grants cover: a path a link resolves to must be one of them too.
struct Within {
    dir: Directory,
    path: String,
    /// The granted paths below the directory, as names, `*` for any, and whether each covers
    /// what is below it; empty for a space, which the job reads whole.
    granted: Vec<(Vec<String>, bool)>,
    /// Whether every path of the directory is read: a maintenance key's.
    all: bool,
}

impl Within {
    /// Whether `names`, a path within the directory, is one the job may read.
    fn covers(&self, names: &[String]) -> bool {
        matches!(self.dir, Directory::Space { .. })
            || self.all
            || self.granted.iter().any(|(granted, below)| {
                (names.len() == granted.len() || (*below && names.len() > granted.len()))
                    && granted.iter().zip(names).all(|(g, n)| g == "*" || g == n)
            })
    }

    /// Whether the job may read `names` and everything below it, as a listing shows it: a
    /// grant of the named entry alone does not list a directory there.
    fn covers_below(&self, names: &[String]) -> bool {
        matches!(self.dir, Directory::Space { .. })
            || self.all
            || self.granted.iter().any(|(granted, below)| {
                *below
                    && names.len() >= granted.len()
                    && granted.iter().zip(names).all(|(g, n)| g == "*" || g == n)
            })
    }
}

/// Whether every name in `rest` is valid: the path after its first segment and, in a
/// `<root>:<top>` segment, the top. A malformed path is 400 before any grant is checked.
fn well_formed(rest: &str) -> bool {
    let (head, path) = rest.split_once('/').unwrap_or((rest, ""));
    head.split_once(':')
        .is_none_or(|(_, top)| super::objects::valid_name(top))
        && names(path).is_ok()
}

/// The directory `rest` (`space/<path>` or `<root>:<top>/<path>`) is in, and the path within
/// it, if the job may read it: its own pipeline's space, or a publication path one of its own
/// grants (not a delegation's) covers.
fn directory_of(
    ci: &CiClaims,
    dirs: &[vk_hub_proto::token::DirGrant],
    rest: &str,
) -> Option<Within> {
    let (dir, path) = target_of(Some(ci), rest)?;
    let Directory::Publish { root, top } = &dir else {
        return Some(Within {
            dir,
            path,
            granted: Vec::new(),
            all: false,
        });
    };
    let granted: Vec<(Vec<String>, bool)> = dirs
        .iter()
        .filter(|g| g.via.is_none() && g.publishable())
        .filter_map(|g| {
            let (groot, gpath) = g.dir.split_once(':')?;
            let below = gpath.ends_with('/');
            let names: Vec<String> = gpath
                .trim_end_matches('/')
                .split('/')
                .map(str::to_string)
                .collect();
            let (gtop, ginner) = names.split_first()?;
            (groot == root && (gtop == "*" || gtop == top)).then(|| (ginner.to_vec(), below))
        })
        .collect();
    let inner = names(&path).ok()?;
    let within = Within {
        dir,
        path,
        granted,
        all: false,
    };
    within.covers(&inner).then_some(within)
}

#[derive(Serialize)]
struct Listed {
    name: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    /// A revoked file is listed, never read.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    revoked: bool,
    mode: String,
    mtime: u64,
}

/// What [`locate`] finds: the record digest a path was read from and what it leads to,
/// `None` when it names nothing, or the answer refusing it.
type Located = std::result::Result<Option<(String, Resolved)>, Response<Body>>;

/// What `within` leads to, if the job may read it. The caller holds the store lock shared.
fn locate(a: &Artifacts, within: &Within) -> Result<Located> {
    // A name no directory can have reads as one with nothing in it.
    if within.dir.repository().is_err() {
        return Ok(Ok(None));
    }
    if names(&within.path).is_err() {
        return Ok(Err(error_response(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            "not a path",
        )));
    }
    let Some((record_digest, record)) = a.current(&within.dir)? else {
        return Ok(Ok(None));
    };
    // Every link followed on the way, and where the path leads, within what the job reads.
    let (walk, links) = a.walk_links(&record.current, &within.path)?;
    let Walk::Found(resolved, names) = walk else {
        return Ok(Ok(None));
    };
    if !within.covers(&names) || links.iter().any(|l| !within.covers(l)) {
        return Ok(Err(denied("this path leads outside what the grant covers")));
    }
    if matches!(resolved, Resolved::Dir(_)) && !within.covers_below(&names) {
        return Ok(Err(denied(
            "the grant covers this entry, not what is below it",
        )));
    }
    Ok(Ok(Some((record_digest, resolved))))
}

/// The chunk sets of `bases`, paths job `ci` with directory grants `dirs` reads: none for one
/// that names nothing, `Err` with the answer refusing one it may not read, or one too large.
fn base_sets(
    a: &Arc<Artifacts>,
    ci: &CiClaims,
    dirs: &[vk_hub_proto::token::DirGrant],
    bases: &[String],
) -> Result<std::result::Result<Vec<Arc<ChunkSet>>, Response<Body>>> {
    let mut sets = Vec::with_capacity(bases.len());
    let _shared = a.store.lock_shared()?;
    for base in bases {
        let Some(within) = directory_of(ci, dirs, base) else {
            return Ok(Err(denied(&format!("no grant covers the base {base:?}"))));
        };
        let resolved = match locate(a, &within)? {
            Ok(Some((_, resolved))) => resolved,
            Ok(None) => continue,
            Err(refused) => return Ok(Err(refused)),
        };
        match a.base_chunks(&resolved)? {
            Some(set) => sets.push(set),
            None => {
                return Ok(Err(too_large(&format!(
                    "the base {base:?} holds more than {MAX_BASE_CHUNKS} chunks"
                ))));
            }
        }
    }
    Ok(Ok(sets))
}

fn read(a: &Arc<Artifacts>, within: &Within, head: bool) -> Result<Response<Body>> {
    // Resolved under the store lock shared, and a file's chunks leased before it is let go:
    // a gc that replaces or expires the tree meanwhile leaves the stream its chunks.
    let shared = a.store.lock_shared()?;
    let (record_digest, resolved) = match locate(a, within)? {
        Ok(Some((record, resolved))) => (record, resolved),
        Ok(None) => return Ok(not_found()),
        Err(refused) => return Ok(refused),
    };
    match resolved {
        Resolved::Dir(tree) => {
            let revocations = a.revocations()?;
            let entries: Vec<Listed> = a
                .entries(&tree)?
                .into_iter()
                .map(|e| {
                    let (kind, size, sha256, target) = match e.kind {
                        Kind::File(i) => ("file", Some(i.size), Some(i.sha256), None),
                        Kind::Link { target } => ("link", None, None, Some(target)),
                        Kind::Dir(t) => ("dir", Some(t.size), None, None),
                    };
                    Listed {
                        name: e.name,
                        kind,
                        size,
                        revoked: sha256.as_deref().is_some_and(|s| revocations.revoked(s)),
                        sha256,
                        target,
                        mode: format!("{:o}", e.mode),
                        mtime: e.mtime,
                    }
                })
                .collect();
            let listing = serde_json::to_vec(&serde_json::json!({
                "record": record_digest,
                "tree": tree.digest,
                "entries": entries,
            }))?;
            // Of the listing as served: its record, and which entries are revoked, change
            // with no change of its tree.
            let etag = format!("\"sha256:{}\"", crate::sha256_hex_raw(&listing));
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .header(ETAG, etag)
                .header(CACHE_CONTROL, "no-cache")
                .header("x-content-type-options", "nosniff")
                .header(RECORD_HEADER, &record_digest)
                .body(body_of(Bytes::from(listing)))?)
        }
        Resolved::File(entry) => {
            let Some((info, chunks)) = a.readable_file(&entry.object)? else {
                // Revalidated like the file it replaces, so no cache keeps serving either.
                let mut gone = error_response(StatusCode::GONE, "REVOKED", "this file is revoked");
                gone.headers_mut().insert(
                    CACHE_CONTROL,
                    hyper::header::HeaderValue::from_static("no-cache"),
                );
                return Ok(gone);
            };
            let builder = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .header(CONTENT_DISPOSITION, "attachment")
                .header(CONTENT_LENGTH, info.size)
                .header(ETAG, format!("\"{}\"", entry.object.digest))
                .header(CACHE_CONTROL, "no-cache")
                .header("x-content-type-options", "nosniff")
                .header("x-vk-sha256", &info.sha256)
                .header(RECORD_HEADER, &record_digest);
            if head {
                return Ok(builder.body(body_of(Bytes::new()))?);
            }
            let reader = ChunkReader::open(a, &shared, chunks)?;
            drop(shared);
            Ok(builder.body(crate::stream_body(reader, "an artifact file"))?)
        }
    }
}

/// A file's bytes, read a chunk at a time from the store at `artifacts`, its chunks leased
/// for as long as it reads them.
pub(crate) struct ChunkReader {
    artifacts: Arc<Artifacts>,
    chunks: VecDeque<Chunk>,
    current: std::io::Cursor<Vec<u8>>,
    _lease: crate::Lease,
}

impl ChunkReader {
    /// A reader of `chunks`, leased under `held`, the store lock shared they were resolved
    /// under; refused if one is gone already.
    pub(crate) fn open(
        artifacts: &Arc<Artifacts>,
        held: &crate::LockGuard,
        chunks: Vec<Chunk>,
    ) -> Result<Self> {
        let hexes: Vec<&str> = chunks
            .iter()
            .map(|c| digest_hex(&c.digest).context("a chunk's digest"))
            .collect::<Result<_>>()?;
        if let Some(gone) = hexes
            .iter()
            .find(|h| artifacts.store.find_blob(h).is_none())
        {
            anyhow::bail!("the chunk sha256:{gone} of a published file is missing");
        }
        let mut lease = artifacts.store.lease(held)?;
        lease.add(held, hexes)?;
        Ok(ChunkReader {
            artifacts: Arc::clone(artifacts),
            chunks: chunks.into(),
            current: std::io::Cursor::new(Vec::new()),
            _lease: lease,
        })
    }
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let n = self.current.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            let Some(next) = self.chunks.pop_front() else {
                return Ok(0);
            };
            let hex = digest_hex(&next.digest).unwrap_or_default();
            let raw = self
                .artifacts
                .store
                .get_blob(hex)
                .map_err(std::io::Error::other)?
                .ok_or_else(|| {
                    std::io::Error::other(format!("the chunk {} is gone", next.digest))
                })?;
            if raw.len() as u64 != next.size {
                return Err(std::io::Error::other(format!(
                    "the chunk {} is not its recorded size",
                    next.digest
                )));
            }
            self.current = std::io::Cursor::new(raw);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::artifacts::dirs::tests::{file, open, publish};
    use crate::artifacts::objects::{self, Provenance, Retention, Source};

    /// A gc that takes a file's tree away while it streams leaves the stream its chunks; once
    /// the stream ends, the next gc takes them.
    #[test]
    fn a_stream_keeps_its_chunks_through_a_gc() {
        let a = Arc::new(open("stream"));
        let dir = publish("iso");
        let txn = a.begin(&dir).unwrap();
        let set = txn
            .put_sets(&Provenance {
                published: None,
                owner: None,
                sources: [("f".to_string(), Source::Legacy)].into(),
            })
            .unwrap()
            .of("f")
            .unwrap()
            .clone();
        drop(txn);
        let bytes = b"a file read while its tree goes".to_vec();
        let f = file(&a, "f", &bytes, &set);
        let commit = |entries| {
            let txn = a.begin(&dir).unwrap();
            let tree = txn.put_tree(&objects::tree(entries).unwrap()).unwrap();
            txn.commit(&tree, Retention::Keep, None, false, 0).unwrap();
        };
        commit(vec![f.clone()]);
        let (_, chunks) = a.file(&f.object).unwrap();
        let mut reader = {
            let shared = a.store.lock_shared().unwrap();
            ChunkReader::open(&a, &shared, chunks.clone()).unwrap()
        };
        let mut first = [0u8; 4];
        reader.read_exact(&mut first).unwrap();
        // The tree goes, and everything idles past the grace.
        commit(Vec::new());
        let past = std::time::SystemTime::now() - Duration::from_secs(86_400);
        for c in &chunks {
            let (path, _) = a.store.find_blob(digest_hex(&c.digest).unwrap()).unwrap();
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(past)
                .unwrap();
        }
        let gone = |a: &Artifacts| {
            chunks
                .iter()
                .filter(|c| a.store.find_blob(digest_hex(&c.digest).unwrap()).is_none())
                .count()
        };
        a.gc(Duration::ZERO, Duration::from_secs(60), false)
            .unwrap();
        assert_eq!(gone(&a), 0, "leased");
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        assert_eq!([&first[..], &rest].concat(), bytes);
        drop(reader);
        a.gc(Duration::ZERO, Duration::from_secs(60), false)
            .unwrap();
        assert_eq!(gone(&a), chunks.len());
    }

    /// `If-Match` names one record, quoted or bare, nothing else.
    #[test]
    fn a_condition_names_one_record() {
        let d = format!("sha256:{}", "a".repeat(64));
        for ok in [format!("\"{d}\""), d.clone(), format!(" \"{d}\" ")] {
            assert_eq!(record_condition(&ok), Some(d.as_str()), "{ok}");
        }
        for bad in [
            format!("\"{d}"),
            format!("{d}\""),
            format!("\"\"{d}\"\""),
            format!("W/\"{d}\""),
            format!("\"{d}\", \"{d}\""),
            "*".to_string(),
            "\"\"".to_string(),
        ] {
            assert_eq!(record_condition(&bad), None, "{bad}");
        }
    }
}
