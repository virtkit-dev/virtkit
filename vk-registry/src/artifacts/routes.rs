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
use super::capabilities;
use super::delegations::{self, Delegation};
use super::dirs::{Directory, Resolved, Walk, names};
use super::exports;
use super::files::{MAX_CHUNK, Refused, Staging};
use super::objects::{Chunk, Entry, Kind};
use super::pack;
use super::shares;
use super::uploads;
use crate::{Body, body_of, digest_hex, error_response};

pub const PREFIX: &str = "/artifacts/";

/// The probe, a read sent as a `POST`.
pub const PROBE_PATH: &str = "/artifacts/chunks";

/// Where a job completes a file from its chunks.
const FILE_PATH: &str = "/artifacts/file";

/// Where a job uploads chunks several at a time: see [`super::pack`].
pub const PACK_PATH: &str = "/artifacts/pack";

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

/// Stage the chunks of a pack ([`PACK_PATH`]), each as [`put_chunk`] would: 201
/// `{"stored": <frames>}`, or the answer of the first frame in frame order not stored, as
/// [`pack::read`] says. A refused chunk answers as a `PUT` of it would, a store that failed
/// 500, a malformed frame 400, a stalled body 408, and a frame past [`pack::MAX_FRAMES`] 413.
async fn put_pack(
    artifacts: Arc<Artifacts>,
    staging: Staging,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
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
                "a pack comes with its Content-Length",
            ));
        }
        Some(n) if n > pack::MAX_PACK as u64 => return Ok(too_large("a pack this long")),
        Some(_) => {}
    }
    if artifacts.handing_over() {
        return Ok(refused(Refused::HandingOver));
    }
    let mut body = http_body_util::Limited::new(req.into_body(), pack::MAX_PACK);
    let store = |digest: String, chunk: Bytes, held: uploads::Held| {
        let (artifacts, staging) = (Arc::clone(&artifacts), staging.clone());
        // One value, the bytes dropped before what holds them, as for a chunk alone.
        let upload = (chunk, held);
        async move {
            blocking(&artifacts, "storing a chunk", move |a| {
                let done = a.put_chunk(&staging, &digest, &upload.0);
                drop(upload);
                done
            })
            .await
        }
    };
    let packed = pack::read(&artifacts.uploads, &mut body, uploads::IDLE, store).await;
    Ok(match packed.stop {
        None => {
            return json(
                StatusCode::CREATED,
                &serde_json::json!({ "stored": packed.stored }),
            );
        }
        Some((_, pack::Stop::Refused(r))) => refused(r),
        Some((_, pack::Stop::Failed(e))) => return Err(e),
        Some((_, pack::Stop::Broken(broken))) => broken_body(broken, "the pack"),
        Some((_, pack::Stop::Empty)) => error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "a pack's frame holds at least a byte",
        ),
        Some((_, pack::Stop::TooLarge)) => refused(Refused::TooLarge),
        Some((_, pack::Stop::TooMany)) => {
            too_large(&format!("a pack of more than {} chunks", pack::MAX_FRAMES))
        }
    })
}

/// What answers a body that did not arrive whole.
fn broken_body(broken: uploads::Broken, what: &str) -> Response<Body> {
    match broken {
        uploads::Broken::Idle => error_response(
            StatusCode::REQUEST_TIMEOUT,
            "TIMEOUT",
            &format!("{what} sent nothing for {} s", uploads::IDLE.as_secs()),
        ),
        uploads::Broken::Short | uploads::Broken::Long => error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            &format!("{what} did not arrive whole"),
        ),
    }
}

fn too_large(what: &str) -> Response<Body> {
    error_response(StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE", what)
}

pub(crate) async fn route(
    store: &Arc<crate::Store>,
    token: Option<&Claims>,
    path: &str,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let Some(artifacts) = store.artifacts().cloned() else {
        return Ok(not_found());
    };
    let Some(mut ci) = token.and_then(|c| c.ci.clone()) else {
        return Ok(denied("the artifact routes take a placed job's token"));
    };
    // Exports and publications record this identity. Older releases cannot read a record that
    // includes the source.
    let source = ci.source.take();
    let dirs: Vec<_> = token.map(|c| c.dirs.clone()).unwrap_or_default();
    let images = (token.and_then(|c| c.images.clone())).map(|p| (Arc::clone(store), p));
    let method = req.method().clone();
    if path == REVOKE_PATH {
        return Ok(denied("only a maintenance key revokes a file"));
    }
    // The delegation the job presents, checked against its token before anything else.
    let delegation = match req.headers().get(delegations::HEADER) {
        None => None,
        Some(v) => {
            let handle = v.to_str().unwrap_or_default().to_string();
            let job = ci.clone();
            let found = blocking(&artifacts, "reading a delegation", move |a| {
                a.delegation(&handle, &job, vk_peer::now_secs())
            })
            .await?;
            match found {
                Ok(d) => Some(d),
                Err(r) => return Ok(delegation_refused(r)),
            }
        }
    };
    let in_parent = (path.strip_prefix("/artifacts/dir/"))
        .and_then(path_decode)
        .filter(|rest| below(PARENT, rest));
    // Receive the share once the delegation is checked, before the request is handled, even a
    // read.
    if let Some(v) = req.headers().get(shares::HEADER) {
        let token = v.to_str().unwrap_or_default().to_string();
        let job = ci.clone();
        // Receiving a share writes to the store, even when the request is a read, so a read-only
        // registry cannot do it.
        let writes = !store.read_only();
        let images = images.clone();
        let received = blocking(&artifacts, "receiving a share", move |a| {
            let now = vk_peer::now_secs();
            let from = (&job, source.as_deref());
            a.receive(&token, from, images_of(&images), (now, writes))
        })
        .await?;
        if let Err(r) = received {
            // Every request that presents the token is refused, even one that uses none of the
            // shared files, such as the removal of a file at a shared path: the message says how to
            // run the command without the token. The message leaves this out for a request that only
            // receives the share, which comes from a node and not from a `vk-agent` command, and
            // for a path below parent/, which needs the token.
            let hint = |why: String| match path == shares::RECEIVE_PATH || in_parent.is_some() {
                true => why,
                false => format!(
                    "{why}. To run this command without the shared files, unset VK_SHARE_TOKEN"
                ),
            };
            return Ok(share_refused(match r {
                shares::Refused::Invalid(why) => shares::Refused::Invalid(hint(why)),
                shares::Refused::Denied(why) => shares::Refused::Denied(hint(why)),
                shares::Refused::Expired(why) => shares::Refused::Expired(hint(why)),
                shares::Refused::Conflict(why) => shares::Refused::Conflict(hint(why)),
                r => r,
            }));
        }
    }
    // A path below parent/ needs a live share. Each request checks it, and a batch checks it again
    // when it writes.
    let delegation = match in_parent {
        Some(_) => {
            let Some(v) = req.headers().get(shares::HEADER) else {
                return Ok(denied(&format!(
                    "a path below parent/ needs the share token of the parent pipeline, in the {} \
                     header",
                    shares::HEADER
                )));
            };
            let token = v.to_str().unwrap_or_default().to_string();
            let job = ci.clone();
            let lent = blocking(&artifacts, "reading a share", move |a| {
                a.lent(&token, &job, vk_peer::now_secs())
            })
            .await?;
            match lent {
                Ok(d) => Some(d),
                Err(r) => return Ok(share_refused(r)),
            }
        }
        None => delegation,
    };
    if path == shares::RECEIVE_PATH {
        if method != Method::POST {
            return Ok(not_allowed());
        }
        if !req.headers().contains_key(shares::HEADER) {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                &format!(
                    "this request receives a share: send the share token in the {} header",
                    shares::HEADER
                ),
            ));
        }
        let names = blocking(&artifacts, "reading the images received", move |_| {
            shares::received(images_of(&images), vk_peer::now_secs())
        })
        .await?;
        return json(StatusCode::OK, &serde_json::json!({ "images": names }));
    }
    if path == SHARES_PATH {
        if method != Method::POST {
            return Ok(not_allowed());
        }
        if delegation.is_some() {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "a job can share only files of its own pipeline: send this request without a \
                 delegation",
            ));
        }
        let claimed = token.and_then(|c| c.share.clone());
        return share(artifacts, ci, (claimed, images), req).await;
    }
    if path == DELEGATIONS_PATH || path == UNDELEGATE_PATH {
        if method != Method::POST {
            return Ok(not_allowed());
        }
        if delegation.is_some() {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "a delegation is created and revoked by its own pipeline, presenting none",
            ));
        }
        return delegations_route(artifacts, ci, dirs, path == UNDELEGATE_PATH, req).await;
    }
    if path == CAPABILITIES_PATH || path == UNCAPABILITY_PATH {
        if method != Method::POST {
            return Ok(not_allowed());
        }
        let revoke = path == UNCAPABILITY_PATH;
        return capabilities_route(artifacts, ci, dirs, delegation, revoke, req).await;
    }
    if path == EXPORTS_PATH {
        if method != Method::POST {
            return Ok(not_allowed());
        }
        if delegation.is_some() {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "a job seals a path of its own pipeline's space, presenting no delegation",
            ));
        }
        return seal(artifacts, ci, req).await;
    }
    // What a job uploads and completes is its own pipeline's, whatever it presents: the
    // parent's staging area is no child's to read, probe or fill. A batch through the
    // delegation then adds the files to the parent's space.
    let staging = Staging {
        gitlab: ci.gitlab.clone(),
        project_id: ci.project_id,
        pipeline: ci.pipeline,
    };
    let uploads = path.starts_with("/artifacts/chunks/")
        || path == PROBE_PATH
        || path == FILE_PATH
        || path == PACK_PATH;
    if uploads && delegation.as_ref().is_some_and(|d| d.write.is_none()) {
        return Ok(denied(
            "this delegation writes no path of its pipeline's space: it takes no upload",
        ));
    }
    if path == PACK_PATH {
        if !artifacts.takes_packs() {
            // A route that is not there, answered once the body is read, so that the client
            // reads the answer rather than a connection cut while it sends.
            use http_body_util::BodyExt;
            let mut body = req.into_body();
            while let Some(Ok(_)) = body.frame().await {}
            return Ok(not_found());
        }
        if method != Method::POST {
            return Ok(not_allowed());
        }
        return put_pack(artifacts, staging, req).await;
    }
    if let Some(digest) = path.strip_prefix("/artifacts/chunks/") {
        if method != Method::PUT {
            return Ok(not_allowed());
        }
        return put_chunk(artifacts, staging, digest.to_string(), req).await;
    }
    if path == PROBE_PATH || path == FILE_PATH {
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
                let with = delegation.as_ref();
                Ok(match base_sets(a, &ci, &dirs, with, &list.bases)? {
                    Ok(bases) => Ok(a.present(&staging, &list.chunks, &bases)?),
                    Err(refused) => Err(refused),
                })
            })
            .await?;
            return match present {
                Ok(present) => {
                    let mut answer = serde_json::json!({ "present": present });
                    let advertised = artifacts.advertised();
                    if advertised.any_cut {
                        answer["any_cut"] = true.into();
                    }
                    if advertised.pack > 0 {
                        answer["pack"] = advertised.pack.into();
                        answer["pack_frames"] = pack::MAX_FRAMES.into();
                    }
                    json(StatusCode::OK, &answer)
                }
                Err(refused) => Ok(refused),
            };
        }
        let done = blocking(&artifacts, "completing a file", move |a| {
            let with = delegation.as_ref();
            Ok(match base_sets(a, &ci, &dirs, with, &list.bases)? {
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
            // A batch through a delegation writes as the parent pipeline: the job's own space
            // takes none.
            if delegation.is_some() && (rest == "space" || rest.starts_with("space/")) {
                return Ok(error_response(
                    StatusCode::BAD_REQUEST,
                    "BAD_REQUEST",
                    "a delegation writes delegated/<path> or a publication directory, not \
                     the job's own space",
                ));
            }
            let who = Who::Job {
                ci,
                dirs,
                delegation: delegation.map(Box::new),
            };
            return batch(artifacts, who, &rest, req).await;
        }
        if !well_formed(&rest) {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "NAME_INVALID",
                "not a path",
            ));
        }
        let Some(within) = directory_of(&ci, &dirs, delegation.as_ref(), &rest) else {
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
/// revocations, of files and of capability URLs.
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
    if path == UNCAPABILITY_PATH {
        if method != Method::POST {
            return Ok(not_allowed());
        }
        return revoke_capabilities(artifacts, name, req).await;
    }
    let Some(rest) = path.strip_prefix("/artifacts/dir/") else {
        return Ok(denied(
            "a maintenance key reads and removes publication paths, and revokes files and \
             capability URLs",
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
    let Some((dir @ Directory::Publish { .. }, path)) = target_of(None, None, &rest) else {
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
    /// A placed job, with its directory grants, and the delegation it presents, if any.
    Job {
        ci: CiClaims,
        dirs: Vec<vk_hub_proto::token::DirGrant>,
        delegation: Option<Box<Delegation>>,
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
    let (ci, delegation) = match &who {
        Who::Job { ci, delegation, .. } => (Some(ci), delegation.as_deref()),
        Who::Maintenance(_) => (None, None),
    };
    let in_space = |name: &str| below(name, rest);
    if ci.is_none() && (in_space("space") || in_space(DELEGATED) || in_space(PARENT)) {
        return Ok(denied(
            "a maintenance key reads and removes publication paths",
        ));
    }
    if in_space(DELEGATED) && delegation.is_none() {
        return Ok(denied(&format!(
            "delegated/ is written with a delegation, in {}",
            delegations::HEADER
        )));
    }
    let Some((dir, base)) = target_of(ci, delegation, rest) else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "NAME_INVALID",
            "expected space/<path>, parent/<path>, delegated/<path> or <root>:<top>/<path>",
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
        // Which delegation a job wrote through is on record nowhere else.
        if let Who::Job {
            ci,
            delegation: Some(d),
            ..
        } = &who
            && d.writes(&dir)
        {
            eprintln!(
                "vk-registry: artifacts: job {} of pipeline {} (project {}) writes {rest} as \
                 pipeline {} through delegation {}",
                ci.job_id,
                ci.pipeline,
                ci.project_id,
                d.pipeline,
                d.named()
            );
        }
        let writer = match &who {
            Who::Job {
                ci,
                dirs,
                delegation,
            } => Writer::Job {
                ci,
                grants: dirs,
                delegation: delegation.as_deref(),
                receiving: None,
            },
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

/// The first name of the paths a delegation reaches in its parent pipeline's space.
const DELEGATED: &str = "delegated";

/// The first name of the path that a share lets a child pipeline write in its parent's space.
const PARENT: &str = "parent";

/// Whether `rest` is the directory `name`, or a path below it.
fn below(name: &str, rest: &str) -> bool {
    (rest.strip_prefix(name)).is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// What an export's paths start with, its ID after it: `export:<id>/<path>`.
const EXPORT: &str = "export";

/// Resolve `rest` to a directory and relative path. Job paths use `space/<path>` for
/// the job's own space. `parent/<path>`, with a share, and `delegated/<path>`, with a delegation,
/// are in the parent's space.
/// `export:<id>/<path>` selects the parent's export if the delegation grants access,
/// otherwise the job's own pipeline's export. `<root>:<top>/<path>` names a publication path.
fn target_of(
    ci: Option<&CiClaims>,
    delegation: Option<&Delegation>,
    rest: &str,
) -> Option<(Directory, String)> {
    if let Some(name) = [PARENT, DELEGATED].iter().find(|name| below(name, rest)) {
        let inner = rest[name.len()..].strip_prefix('/').unwrap_or_default();
        return Some((delegation?.space(), inner.to_string()));
    }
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
    if root == EXPORT {
        // The parent's, where the delegation reads it; else the job's own pipeline's.
        let of = match delegation.filter(|d| d.reads(top)) {
            Some(d) => d.parent(),
            None => {
                let ci = ci?;
                super::objects::DirOwner {
                    gitlab: ci.gitlab.clone(),
                    project_id: ci.project_id,
                    pipeline: ci.pipeline,
                }
            }
        };
        let dir = Directory::Export {
            gitlab: of.gitlab,
            project_id: of.project_id,
            pipeline: of.pipeline,
            id: top.clone(),
        };
        return Some((dir, inner.join("/")));
    }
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

/// Where a job seals a path of its pipeline's space.
pub const EXPORTS_PATH: &str = "/artifacts/exports";

/// A seal's body: one path, with room to spare.
const MAX_SEAL_BODY: usize = 64 << 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealBody {
    #[serde(default)]
    path: String,
    #[serde(default)]
    ttl: Option<u64>,
}

/// `POST /artifacts/exports` `{"path", "ttl"}` → 201 `{"export", "tree", "expires"}`: seal a
/// directory of the space of job `ci`'s pipeline.
async fn seal(
    artifacts: Arc<Artifacts>,
    ci: CiClaims,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let body = match receive(req, MAX_SEAL_BODY).await {
        Received::Whole(b) => serde_json::from_slice::<SealBody>(&b).ok(),
        Received::TooLarge => {
            return Ok(too_large(&format!(
                "a seal's body is at most {MAX_SEAL_BODY} bytes"
            )));
        }
        Received::Broken => None,
    };
    let Some(body) = body else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "expected {\"path\": \"<directory of the space>\", \"ttl\": <seconds>}, the \
             ttl optional",
        ));
    };
    let done = blocking(&artifacts, "sealing an export", move |a| {
        let done = a.seal(&ci, &body.path, body.ttl)?;
        if let Ok(sealed) = &done {
            eprintln!(
                "vk-registry: artifacts: job {} of pipeline {} (project {}) sealed {:?} as \
                 export {} until {}",
                ci.job_id, ci.pipeline, ci.project_id, body.path, sealed.id, sealed.expires
            );
        }
        Ok(done)
    })
    .await?;
    let conflict = |code: &str, why: &str| error_response(StatusCode::CONFLICT, code, why);
    Ok(match done {
        Ok(sealed) => json(
            StatusCode::CREATED,
            &serde_json::json!({
                "export": sealed.id,
                "tree": sealed.tree,
                "expires": sealed.expires,
            }),
        )?,
        Err(exports::Refused::Invalid(why)) => {
            error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", &why)
        }
        Err(exports::Refused::Denied(why)) => denied(&why),
        Err(exports::Refused::Conflict(why)) => conflict("CONFLICT", &why),
        Err(exports::Refused::TooMany) => conflict(
            "TOO_MANY",
            &format!(
                "the pipeline holds {} live exports",
                exports::MAX_PER_PIPELINE
            ),
        ),
        Err(exports::Refused::Quota(reason)) => refused(Refused::Quota(reason)),
        Err(exports::Refused::Full) => refused(Refused::Full),
        Err(exports::Refused::HandingOver) => refused(Refused::HandingOver),
    })
}

/// The path a job posts to in order to share paths of its pipeline's space.
pub const SHARES_PATH: &str = "/artifacts/shares";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareBody {
    /// The paths to share, from the top of the space.
    paths: Vec<String>,
    /// The branch to share with. It may be left out if the job may share with one branch only.
    #[serde(default)]
    target: Option<String>,
    /// Share with the child pipelines instead of a branch.
    #[serde(default)]
    children: bool,
    /// The path of the space that the child pipelines can write.
    #[serde(default)]
    write: Option<String>,
}

fn share_refused(r: shares::Refused) -> Response<Body> {
    let conflict = |code: &str, why: &str| error_response(StatusCode::CONFLICT, code, why);
    match r {
        shares::Refused::Invalid(why) => {
            error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", &why)
        }
        shares::Refused::Denied(why) => denied(&why),
        shares::Refused::Expired(why) => {
            error_response(StatusCode::FORBIDDEN, shares::EXPIRED, &why)
        }
        shares::Refused::Conflict(why) => conflict("CONFLICT", &why),
        shares::Refused::TooMany => conflict(
            "TOO_MANY",
            &format!(
                "the pipeline already has {} live shares, the maximum",
                shares::MAX_PER_PIPELINE
            ),
        ),
        shares::Refused::Quota(why) => refused(Refused::Quota(why)),
        shares::Refused::Full => refused(Refused::Full),
        shares::Refused::HandingOver => refused(Refused::HandingOver),
        shares::Refused::ReadOnly => crate::ask_again(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            "the registry is read-only for now, so the pipeline cannot receive the share yet",
        )),
    }
}

/// Where the images of a job's pipeline are, from the job's token.
fn images_of(claimed: &Option<(Arc<crate::Store>, String)>) -> Option<shares::Images<'_>> {
    (claimed.as_ref()).map(|(store, prefix)| shares::Images { store, prefix })
}

/// `POST /artifacts/shares` `{"paths", "target"}` → 201 `{"token", "target", "expires"}`:
/// share paths of the space of job `ci`'s pipeline. `claimed` comes from the job's token and
/// lists the branches the job may share with. With `{"paths", "children": true, "write"}`, share
/// the paths with the child pipelines of this pipeline, and let them write the path `write`:
/// `target` is then null in the answer.
async fn share(
    artifacts: Arc<Artifacts>,
    ci: CiClaims,
    (claimed, images): (
        Option<vk_hub_proto::token::Shares>,
        Option<(Arc<crate::Store>, String)>,
    ),
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let body = match receive(req, MAX_DELEGATION_BODY).await {
        Received::Whole(b) => serde_json::from_slice::<ShareBody>(&b).ok(),
        Received::TooLarge => return Ok(too_large("the body of the share request is too large")),
        Received::Broken => None,
    };
    let fits = |b: &ShareBody| match b.children {
        true => b.target.is_none(),
        false => b.write.is_none(),
    };
    let Some(body) = body.filter(fits) else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "expected {\"paths\": [\"<path of the space>\"], \"target\": \"<branch>\"}, or \
             {\"paths\": [\"<path of the space>\"], \"children\": true, \"write\": \"<path of \
             the space>\"}. \"target\" can be left out if the job may share with one branch only. \
             \"write\" can be left out if the child pipelines do not write in the space",
        ));
    };
    let shared = blocking(&artifacts, "sharing paths", move |a| {
        let images = images_of(&images);
        let shared = if body.children {
            a.share_with_children(&ci, (&body.paths, body.write.as_deref()), images)?
        } else {
            let what = (body.paths.as_slice(), body.target.as_deref());
            a.share(&ci, claimed.as_ref(), what, images)?
        };
        if let Ok(s) = &shared {
            let with = match (&s.target, &body.write) {
                (Some(branch), _) => format!("{branch:?}"),
                (None, None) => "its child pipelines".to_string(),
                (None, Some(path)) => format!("its child pipelines, which can write {path:?}"),
            };
            eprintln!(
                "vk-registry: artifacts: job {} of pipeline {} (project {}, ref {:?}) shared \
                 {:?} with {with}, until {}",
                ci.job_id, ci.pipeline, ci.project_id, ci.git_ref, body.paths, s.expires
            );
        }
        Ok(shared)
    })
    .await?;
    match shared {
        Ok(s) => json(
            StatusCode::CREATED,
            &serde_json::json!({ "token": s.token, "target": s.target, "expires": s.expires }),
        ),
        Err(r) => Ok(share_refused(r)),
    }
}

/// Where a job mints a capability, and where it revokes one.
pub const CAPABILITIES_PATH: &str = "/artifacts/capabilities";
pub const UNCAPABILITY_PATH: &str = "/artifacts/capabilities/revoke";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilityBody {
    /// `export:<id>/<path>` or `<root>:<top>/<path>`: a directory the job reads.
    source: String,
    #[serde(default)]
    ttl: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UncapabilityBody {
    #[serde(default)]
    capability: Option<String>,
    #[serde(default)]
    all: bool,
}

fn capability_refused(r: capabilities::Refused) -> Response<Body> {
    match r {
        capabilities::Refused::Invalid(why) => {
            error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", &why)
        }
        capabilities::Refused::Denied(why) => denied(&why),
        capabilities::Refused::TooMany => error_response(
            StatusCode::CONFLICT,
            "TOO_MANY",
            &format!(
                "the pipeline holds {} live capabilities: revoke one, or all of them",
                capabilities::MAX_PER_PIPELINE
            ),
        ),
        capabilities::Refused::HandingOver => refused(Refused::HandingOver),
    }
}

/// `POST /artifacts/capabilities` `{"source", "ttl"}` → 201 `{"capability", "path",
/// "expires"}`: a capability reading the directory `source` names, as it stands, which job
/// `ci` reads wholly, through its grants `dirs` or what it presents. With
/// `revoke`, `POST /artifacts/capabilities/revoke` `{"capability"}` or `{"all": true}` →
/// `{"revoked"}`, how many, instead.
async fn capabilities_route(
    artifacts: Arc<Artifacts>,
    ci: CiClaims,
    dirs: Vec<vk_hub_proto::token::DirGrant>,
    delegation: Option<Delegation>,
    revoke: bool,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let body = match receive(req, MAX_DELEGATION_BODY).await {
        Received::Whole(b) => b,
        Received::TooLarge => return Ok(too_large("a capability request's body is too large")),
        Received::Broken => Bytes::new(),
    };
    if revoke {
        let body = match serde_json::from_slice::<UncapabilityBody>(&body) {
            Ok(b) if b.capability.is_some() != b.all => b,
            _ => {
                return Ok(error_response(
                    StatusCode::BAD_REQUEST,
                    "BAD_REQUEST",
                    "expected {\"capability\": \"vkc_…\"} or {\"all\": true}",
                ));
            }
        };
        let done = blocking(&artifacts, "revoking a capability", move |a| {
            a.revoke_capabilities(body.capability.as_deref(), &ci, vk_peer::now_secs())
        })
        .await?;
        return match done {
            Ok(revoked) => json(StatusCode::OK, &serde_json::json!({ "revoked": revoked })),
            Err(r) => Ok(capability_refused(r)),
        };
    }
    let Ok(ask) = serde_json::from_slice::<CapabilityBody>(&body) else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "expected {\"source\": \"export:<id>/<path>\" or \"<root>:<top>/<path>\", \
             \"ttl\": <seconds>}",
        ));
    };
    let Some(within) = directory_of(&ci, &dirs, delegation.as_ref(), &ask.source) else {
        return Ok(denied("no grant covers this path"));
    };
    let origin = match &within.dir {
        Directory::Space { .. } => {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "a capability reads an export or a publication directory: seal the space's path",
            ));
        }
        Directory::Export { pipeline, id, .. } => capabilities::Origin::Export {
            pipeline: *pipeline,
            id: id.clone(),
        },
        Directory::Publish { root, top } => capabilities::Origin::Publish {
            root: root.clone(),
            top: top.clone(),
            path: within.path.clone(),
        },
    };
    // What the job reads of it on its own, the delegation left out: where that is not the
    // same directory, the capability hangs on the delegation.
    let alone = directory_of(&ci, &dirs, None, &ask.source).filter(|w| w.dir == within.dir);
    let minted = blocking(&artifacts, "minting a capability", move |a| {
        // The time first, and a publication directory read between two batches: a batch
        // superseding this tree takes its own time once it holds the lock, so no earlier,
        // and the directory's history keeps the tree a day from then.
        let now = vk_peer::now_secs();
        let tree = {
            let _between = match &within.dir {
                Directory::Export { .. } => None,
                dir => Some(a.between_changes(dir)?),
            };
            let _shared = a.store.lock_shared()?;
            match locate(a, &within)? {
                Ok(Some((_, Resolved::Dir(tree)))) => tree,
                Ok(Some((_, Resolved::File(_)))) => {
                    return Ok(Err(error_response(
                        StatusCode::CONFLICT,
                        "CONFLICT",
                        "a capability reads a directory: this path names a file",
                    )));
                }
                Ok(None) => return Ok(Err(not_found())),
                Err(refused) => return Ok(Err(refused)),
            }
        };
        let until = match &within.dir {
            Directory::Export { .. } => match a.export(&within.dir)? {
                Some(e) => e.expires,
                None => return Ok(Err(not_found())),
            },
            _ => now.saturating_add(capabilities::MAX_TTL),
        };
        // Only a job that needs the delegation to read this tree ties its capability
        // to the delegation's expiry and revocation.
        let own = match &alone {
            Some(alone) => {
                let _shared = a.store.lock_shared()?;
                matches!(locate(a, alone)?, Ok(Some((_, Resolved::Dir(t)))) if t == tree)
            }
            None => false,
        };
        let lent = delegation.as_ref().filter(|_| !own);
        let until = lent.map_or(until, |d| until.min(d.expires));
        let lent = lent.map(|d| capabilities::Lent {
            pipeline: d.pipeline,
            key: d.key().to_string(),
        });
        let minted = a.mint_capability(
            &ci,
            (&tree, &ask.source),
            (origin, lent),
            ask.ttl,
            (now, until),
        )?;
        if let Ok(m) = &minted {
            eprintln!(
                "vk-registry: artifacts: job {} of pipeline {} (project {}) minted a \
                 capability reading {:?}, tree {}, until {}",
                ci.job_id, ci.pipeline, ci.project_id, ask.source, tree.digest, m.expires
            );
        }
        Ok(Ok(minted))
    })
    .await?;
    match minted {
        Ok(Ok(m)) => {
            let path = format!("{}{}/", capabilities::PREFIX, m.handle);
            let mut answer = serde_json::json!({
                "capability": m.handle,
                "path": path,
                "expires": m.expires,
            });
            // Include the full URL when the operator sets `[dist] url`.
            if let Some(url) = artifacts.dist().and_then(|d| d.spec().url.as_deref()) {
                answer["url"] = format!("{url}{path}").into();
            }
            json(StatusCode::CREATED, &answer)
        }
        Ok(Err(r)) => Ok(capability_refused(r)),
        Err(refused) => Ok(refused),
    }
}

/// The body a maintenance key revokes capabilities with: the one a handle names, or every
/// one of a pipeline, or of a project.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeCapabilitiesBody {
    #[serde(default)]
    capability: Option<String>,
    #[serde(default)]
    gitlab: Option<String>,
    #[serde(default)]
    project: Option<u64>,
    #[serde(default)]
    pipeline: Option<u64>,
}

/// `POST /artifacts/capabilities/revoke` `{"capability"}` or `{"gitlab", "project",
/// "pipeline"}`, the pipeline optional → `{"revoked"}`, how many: for maintenance key `name`,
/// whichever pipeline minted them.
async fn revoke_capabilities(
    artifacts: Arc<Artifacts>,
    name: String,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let body = match receive(req, MAX_DELEGATION_BODY).await {
        Received::Whole(b) => serde_json::from_slice::<RevokeCapabilitiesBody>(&b).ok(),
        Received::TooLarge => return Ok(too_large("a capability request's body is too large")),
        Received::Broken => None,
    };
    let whose = match body {
        Some(RevokeCapabilitiesBody {
            capability: Some(handle),
            gitlab: None,
            project: None,
            pipeline: None,
        }) => Some(capabilities::Whose::Handle(handle)),
        Some(RevokeCapabilitiesBody {
            capability: None,
            gitlab: Some(gitlab),
            project: Some(project_id),
            pipeline,
        }) => Some(capabilities::Whose::Project {
            gitlab,
            project_id,
            pipeline,
        }),
        _ => None,
    };
    let Some(whose) = whose else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "expected {\"capability\": \"vkc_…\"} or {\"gitlab\": \"<enrollment ID>\", \
             \"project\": <ID>, \"pipeline\": <ID>}, the pipeline optional",
        ));
    };
    let done = blocking(&artifacts, "revoking capabilities", move |a| {
        let done = a.revoke_capabilities_of(&whose, vk_peer::now_secs())?;
        if let Ok(revoked) = &done {
            let of = match &whose {
                capabilities::Whose::Handle(_) => "one by its handle".to_string(),
                capabilities::Whose::Project {
                    gitlab,
                    project_id,
                    pipeline,
                } => match pipeline {
                    Some(p) => format!("those of pipeline {p} (project {project_id} of {gitlab})"),
                    None => format!("those of project {project_id} of {gitlab}"),
                },
            };
            eprintln!(
                "vk-registry: artifacts: maintenance key {name:?} revoked capabilities, {of}: \
                 {revoked} live"
            );
        }
        Ok(done)
    })
    .await?;
    match done {
        Ok(revoked) => json(StatusCode::OK, &serde_json::json!({ "revoked": revoked })),
        Err(r) => Ok(capability_refused(r)),
    }
}

/// Where a job creates a delegation of its pipeline, and where it revokes one.
pub const DELEGATIONS_PATH: &str = "/artifacts/delegations";
pub const UNDELEGATE_PATH: &str = "/artifacts/delegations/revoke";

/// A delegation request's body: a few paths, with room to spare.
const MAX_DELEGATION_BODY: usize = 64 << 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UndelegateBody {
    #[serde(default)]
    delegation: Option<String>,
    #[serde(default)]
    all: bool,
}

fn delegation_refused(r: delegations::Refused) -> Response<Body> {
    match r {
        delegations::Refused::Invalid(why) => {
            error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", &why)
        }
        delegations::Refused::Denied(why) => denied(&why),
        delegations::Refused::TooMany => error_response(
            StatusCode::CONFLICT,
            "TOO_MANY",
            &format!(
                "the pipeline holds {} live delegations: revoke one, or all of them",
                delegations::MAX_PER_PIPELINE
            ),
        ),
        delegations::Refused::HandingOver => refused(Refused::HandingOver),
    }
}

/// `POST /artifacts/delegations` `{"write", "publish", "read", "ttl"}` → 201 `{"delegation",
/// "expires"}`: a delegation of job `ci`'s pipeline, within its grants `dirs`. With `revoke`,
/// `POST /artifacts/delegations/revoke` `{"delegation"}` or `{"all": true}` → `{"revoked"}`,
/// how many, instead.
async fn delegations_route(
    artifacts: Arc<Artifacts>,
    ci: CiClaims,
    dirs: Vec<vk_hub_proto::token::DirGrant>,
    revoke: bool,
    req: Request<Incoming>,
) -> Result<Response<Body>> {
    let body = match receive(req, MAX_DELEGATION_BODY).await {
        Received::Whole(b) => b,
        Received::TooLarge => {
            return Ok(too_large(&format!(
                "a delegation request's body is at most {MAX_DELEGATION_BODY} bytes"
            )));
        }
        Received::Broken => Bytes::new(),
    };
    if revoke {
        let body = match serde_json::from_slice::<UndelegateBody>(&body) {
            Ok(b) if b.delegation.is_some() != b.all => b,
            _ => {
                return Ok(error_response(
                    StatusCode::BAD_REQUEST,
                    "BAD_REQUEST",
                    "expected {\"delegation\": \"vkd_…\"} or {\"all\": true}",
                ));
            }
        };
        let done = blocking(&artifacts, "revoking a delegation", move |a| {
            let which = match &body.delegation {
                Some(handle) => delegations::Revoking::One(handle),
                None => delegations::Revoking::All,
            };
            let done = a.undelegate(which, &ci)?;
            if let Ok(n @ 1..) = done {
                eprintln!(
                    "vk-registry: artifacts: job {} of pipeline {} (project {}) revoked {n} \
                     of its delegations",
                    ci.job_id, ci.pipeline, ci.project_id
                );
            }
            Ok(done)
        })
        .await?;
        return match done {
            Ok(revoked) => json(StatusCode::OK, &serde_json::json!({ "revoked": revoked })),
            Err(r) => Ok(delegation_refused(r)),
        };
    }
    let Ok(ask) = serde_json::from_slice::<delegations::Ask>(&body) else {
        return Ok(error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "expected {\"write\": \"<path>\", \"publish\": [\"<root>:<top>/<path>\", …], \
             \"read\": [\"export:<id>\", …], \"ttl\": <seconds>}, each optional",
        ));
    };
    let done = blocking(&artifacts, "creating a delegation", move |a| {
        let done = a.delegate(&ci, &dirs, &ask)?;
        if let Ok(created) = &done {
            eprintln!(
                "vk-registry: artifacts: job {} of pipeline {} (project {}) delegated write \
                 {:?}, publish {:?} and read {:?} until {}",
                ci.job_id,
                ci.pipeline,
                ci.project_id,
                ask.write.as_deref().unwrap_or_default(),
                ask.publish,
                ask.read,
                created.expires
            );
        }
        Ok(done)
    })
    .await?;
    match done {
        Ok(created) => json(
            StatusCode::CREATED,
            &serde_json::json!({ "delegation": created.handle, "expires": created.expires }),
        ),
        Err(r) => Ok(delegation_refused(r)),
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
    // At most MAX_CHUNK, checked above.
    let len = declared.unwrap_or_default() as usize;
    put_chunk_body(artifacts, staging, digest, len, req.into_body()).await
}

/// [`put_chunk`] of the `len` bytes `body` sends.
async fn put_chunk_body<B>(
    artifacts: Arc<Artifacts>,
    staging: Staging,
    digest: String,
    len: usize,
    mut body: B,
) -> Result<Response<Body>>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    if artifacts.handing_over() {
        return Ok(refused(Refused::HandingOver));
    }
    // Held until the store is done with the bytes, even past a client gone.
    let held = artifacts.uploads.hold(len).await?;
    let raw = match uploads::read_exact(&mut body, len, uploads::IDLE).await {
        Ok(raw) => raw,
        Err(broken) => return Ok(broken_body(broken, "the chunk's body")),
    };
    // In the chunk's turn, as the frames of packs are, kept until the store is done.
    let turn = artifacts.uploads.turn(&digest).lock_owned().await;
    // One value, the bytes dropped before the turn and what holds them, however the closure
    // ends: once the slot is free, so is the turn.
    let upload = (raw, turn, held);
    let done = blocking(&artifacts, "storing a chunk", move |a| {
        let done = a.put_chunk(&staging, &digest, &upload.0);
        drop(upload);
        done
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
pub(crate) fn path_decode(s: &str) -> Option<String> {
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
    /// what is below it.
    granted: Vec<(Vec<String>, bool)>,
    /// Whether every path of the directory is read: a job's own space, or a maintenance
    /// key's read.
    all: bool,
}

impl Within {
    /// Whether `names`, a path within the directory, is one the job may read.
    fn covers(&self, names: &[String]) -> bool {
        self.all
            || self.granted.iter().any(|(granted, below)| {
                (names.len() == granted.len() || (*below && names.len() > granted.len()))
                    && granted.iter().zip(names).all(|(g, n)| g == "*" || g == n)
            })
    }

    /// Whether the job may read `names` and everything below it, as a listing shows it: a
    /// grant of the named entry alone does not list a directory there.
    fn covers_below(&self, names: &[String]) -> bool {
        self.all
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

/// The directory `rest` (`space/<path>`, `parent/<path>`, `delegated/<path>`,
/// `export:<id>/<path>` or `<root>:<top>/<path>`) is in, and the path within it, if the job may
/// read it: its own pipeline's space or exports; an export of its parent the delegation it presents
/// reads; the path of its parent's space that this delegation or a share lets it write; or a publication path one of its own
/// grants covers, or, presenting a delegation, one a grant held for delegations covers within
/// the directories the delegation names.
fn directory_of(
    ci: &CiClaims,
    dirs: &[vk_hub_proto::token::DirGrant],
    delegation: Option<&Delegation>,
    rest: &str,
) -> Option<Within> {
    let (dir, path) = target_of(Some(ci), delegation, rest)?;
    let inner = names(&path).ok()?;
    let Directory::Publish { root, top } = &dir else {
        let delegated = below(DELEGATED, rest) || below(PARENT, rest);
        let within = Within {
            dir,
            path,
            granted: match delegated {
                true => delegation?.write_path().into_iter().collect(),
                false => Vec::new(),
            },
            all: !delegated,
        };
        return within.covers(&inner).then_some(within);
    };
    let publish = delegation.map(|d| d.publish_paths(root));
    let mut granted: Vec<(Vec<String>, bool)> = Vec::new();
    for g in dirs.iter().filter(|g| g.publishable()) {
        let Some((groot, gpath)) = g.dir.split_once(':') else {
            continue;
        };
        if groot != root {
            continue;
        }
        let names: Vec<String> = (gpath.trim_end_matches('/').split('/'))
            .map(str::to_string)
            .collect();
        let whole = (names, gpath.ends_with('/'));
        // Its own grants whole; with a delegation, every grant within what that names.
        let mut covered = match &publish {
            Some(publish) => delegations::narrowed(&whole, publish),
            None => Vec::new(),
        };
        if g.via.is_none() {
            covered.push(whole);
        }
        for (names, below) in covered {
            if let Some((gtop, ginner)) = names.split_first()
                && (gtop == "*" || gtop == top)
            {
                granted.push((ginner.to_vec(), below));
            }
        }
    }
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

/// The chunk sets of `bases`, paths job `ci` with directory grants `dirs` reads, with what
/// it presents: none for one
/// that names nothing, `Err` with the answer refusing one it may not read, or one too large.
fn base_sets(
    a: &Arc<Artifacts>,
    ci: &CiClaims,
    dirs: &[vk_hub_proto::token::DirGrant],
    delegation: Option<&Delegation>,
    bases: &[String],
) -> Result<std::result::Result<Vec<Arc<ChunkSet>>, Response<Body>>> {
    let mut sets = Vec::with_capacity(bases.len());
    let _shared = a.store.lock_shared()?;
    for base in bases {
        let Some(within) = directory_of(ci, dirs, delegation, base) else {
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
        Resolved::File(entry) => serve_file(a, shared, &entry, head, Some(&record_digest)),
    }
}

/// The file `entry` names, or its head alone, read under `shared`, the store lock shared it
/// was resolved under; `record` is the directory record it was read from, when the reader is
/// told.
fn serve_file(
    a: &Arc<Artifacts>,
    shared: crate::LockGuard,
    entry: &Entry,
    head: bool,
    record: Option<&str>,
) -> Result<Response<Body>> {
    let Some((info, chunks)) = a.readable_file(&entry.object)? else {
        // Revalidated like the file it replaces, so no cache keeps serving either.
        let mut gone = error_response(StatusCode::GONE, "REVOKED", "this file is revoked");
        gone.headers_mut().insert(
            CACHE_CONTROL,
            hyper::header::HeaderValue::from_static("no-cache"),
        );
        return Ok(gone);
    };
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_DISPOSITION, "attachment")
        .header(CONTENT_LENGTH, info.size)
        .header(ETAG, format!("\"{}\"", entry.object.digest))
        .header(CACHE_CONTROL, "no-cache")
        .header("x-content-type-options", "nosniff")
        .header("x-vk-sha256", &info.sha256);
    if let Some(record) = record {
        builder = builder.header(RECORD_HEADER, record);
    }
    if head {
        return Ok(builder.body(body_of(Bytes::new()))?);
    }
    let reader = ChunkReader::open_range(a, &shared, chunks, 0, info.size)?;
    drop(shared);
    Ok(builder.body(crate::stream_body(reader, "an artifact file"))?)
}

/// A file's bytes, read a chunk at a time from the store at `artifacts`, its chunks leased
/// for the reader's lifetime. Stream each blob from disk, decompressing as needed.
/// Fail on early EOF or extra bytes at a chunk boundary. A range ending inside
/// a chunk leaves the rest unchecked.
pub(crate) struct ChunkReader {
    artifacts: Arc<Artifacts>,
    /// The chunks still to open, as recorded: digest and size, nothing read yet.
    chunks: VecDeque<Chunk>,
    /// The chunk being read, and what is left of it by its recorded size.
    current: Option<(Box<dyn Read + Send + Sync>, u64, String)>,
    /// Bytes to skip in the first chunk to reach the range start.
    skip: u64,
    /// Bytes still to hand out.
    left: u64,
    _lease: crate::Lease,
    /// Whatever else must live as long as the body, such as the slots it was admitted on.
    _held: Option<Box<dyn Send + Sync>>,
}

impl ChunkReader {
    /// A reader of `chunks`, leased under `held`, the store lock shared they were resolved
    /// under; refused if one is gone already.
    #[cfg(test)]
    pub(crate) fn open(
        artifacts: &Arc<Artifacts>,
        held: &crate::LockGuard,
        chunks: Vec<Chunk>,
    ) -> Result<Self> {
        let size = chunks.iter().map(|c| c.size).sum();
        Self::open_range(artifacts, held, chunks, 0, size)
    }

    /// Read `len` bytes from offset `start`. For a nonempty range, lease only the
    /// chunks it spans under the shared store lock `held`.
    pub(crate) fn open_range(
        artifacts: &Arc<Artifacts>,
        held: &crate::LockGuard,
        chunks: Vec<Chunk>,
        start: u64,
        len: u64,
    ) -> Result<Self> {
        let end = start.saturating_add(len);
        let mut at = 0u64;
        let mut skip = 0;
        let mut touched = VecDeque::new();
        for c in chunks {
            let next = at.saturating_add(c.size);
            if next > start && at < end {
                if touched.is_empty() {
                    skip = start - at;
                }
                touched.push_back(c);
            }
            at = next;
        }
        let hexes: Vec<&str> = touched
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
            chunks: touched,
            current: None,
            skip,
            left: len,
            _lease: lease,
            _held: None,
        })
    }

    /// Keep `held` alive until the reader is dropped.
    pub(crate) fn holding(mut self, held: impl Send + Sync + 'static) -> Self {
        self._held = Some(Box::new(held));
        self
    }

    /// Open the next chunk's blob, positioned past the bytes to skip.
    fn next_chunk(&mut self) -> std::io::Result<bool> {
        let Some(next) = self.chunks.pop_front() else {
            return Ok(false);
        };
        let gone = || std::io::Error::other(format!("the chunk {} is gone", next.digest));
        let hex = digest_hex(&next.digest).ok_or_else(gone)?;
        let (path, zstd) = self.artifacts.store.find_blob(hex).ok_or_else(gone)?;
        let file = path.open()?;
        let mut reader: Box<dyn Read + Send + Sync> = if zstd {
            Box::new(crate::zctx::decoder(file)?)
        } else {
            Box::new(file)
        };
        let skip = std::mem::take(&mut self.skip);
        let skipped = std::io::copy(&mut (&mut reader).take(skip), &mut std::io::sink())?;
        if skipped != skip {
            return Err(short(&next.digest));
        }
        self.current = Some((reader, next.size - skip, next.digest));
        Ok(true)
    }
}

fn short(digest: &str) -> std::io::Error {
    std::io::Error::other(format!(
        "the chunk {digest} is shorter than its recorded size"
    ))
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.left == 0 || buf.is_empty() {
                return Ok(0);
            }
            let Some((reader, remaining, digest)) = &mut self.current else {
                if !self.next_chunk()? {
                    return Ok(0);
                }
                continue;
            };
            let want = (buf.len() as u64).min(*remaining).min(self.left) as usize;
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                return Err(short(digest));
            }
            *remaining -= n as u64;
            self.left -= n as u64;
            if *remaining == 0 {
                // Check for extra bytes now. A caller that knows the body length
                // may never read again.
                let mut one = [0u8; 1];
                if reader.read(&mut one)? != 0 {
                    return Err(std::io::Error::other(format!(
                        "the chunk {digest} is longer than its recorded size"
                    )));
                }
                self.current = None;
            }
            return Ok(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::artifacts::dirs::tests::{file, open, publish};
    use crate::artifacts::objects::{self, Provenance, Retention, Source};

    /// An upload holds a slot and its share of the budget from before it reads its body until
    /// the store is done with the bytes, and gives them back however it ends: stored, cut
    /// short, stalled, or dropped while it reads or while the store has the bytes, as for a
    /// client gone.
    #[tokio::test(start_paused = true)]
    async fn an_upload_holds_its_share_until_done() {
        use crate::artifacts::uploads::tests::{Fed, polled};
        use crate::artifacts::uploads::{IDLE, WORK, units};
        let a = Arc::new(open("upload-held"));
        let full = a.uploads.free();
        let chunk = Bytes::from(vec![7u8; 100 << 10]);
        let holding = (full.0 - 1, full.1 - units(chunk.len()) as usize);
        let digest = format!("sha256:{}", crate::sha256_hex_raw(&chunk));
        let staging = Staging {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline: 1,
        };
        assert_eq!(full.0, WORK);
        let put = |body: Fed| {
            let (a, staging, digest) = (Arc::clone(&a), staging.clone(), digest.clone());
            tokio::spawn(put_chunk_body(a, staging, digest, chunk.len(), body))
        };
        // A body sending its first piece, then waited on for the next.
        let started = || async {
            let (tx, body) = Fed::new();
            let polls = Arc::clone(&body.polls);
            tx.send(chunk.slice(..10)).unwrap();
            let task = put(body);
            tokio::time::timeout(10 * IDLE, polled(&polls, 2))
                .await
                .expect("the upload reads its body");
            assert_eq!(a.uploads.free(), holding);
            (tx, task)
        };

        let (tx, task) = started().await;
        for piece in chunk[10..].chunks(30 << 10) {
            tx.send(Bytes::copy_from_slice(piece)).unwrap();
        }
        drop(tx);
        assert_eq!(task.await.unwrap().unwrap().status(), StatusCode::CREATED);
        assert_eq!(a.uploads.free(), full);
        assert_eq!(
            a.staged(&staging, std::slice::from_ref(&digest)).unwrap(),
            [true]
        );

        let (tx, task) = started().await;
        drop(tx);
        let r = task.await.unwrap().unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(a.uploads.free(), full);

        let (tx, task) = started().await;
        tokio::time::advance(IDLE - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        assert_eq!(a.uploads.free(), holding);
        tokio::time::advance(Duration::from_secs(2)).await;
        let r = task.await.unwrap().unwrap();
        assert_eq!(r.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(a.uploads.free(), full);
        drop(tx);

        let (tx, task) = started().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(a.uploads.free(), full);
        drop(tx);

        // Dropped once the store has the bytes, waiting to write: held until it is done.
        let (tx, task) = started().await;
        let (locked, release) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        let writes = {
            let a = Arc::clone(&a);
            std::thread::spawn(move || {
                let _writes = a.writes.lock().unwrap();
                locked.0.send(()).unwrap();
                release.1.recv().unwrap();
            })
        };
        locked.1.recv().unwrap();
        let before = Arc::strong_count(&a);
        tx.send(chunk.slice(10..)).unwrap();
        drop(tx);
        // The store's own reference.
        let give_up = std::time::Instant::now() + Duration::from_secs(60);
        while Arc::strong_count(&a) <= before {
            assert!(
                std::time::Instant::now() < give_up,
                "the store never had the bytes"
            );
            tokio::task::yield_now().await;
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(a.uploads.free(), holding);
        let turn = a.uploads.turn(&digest);
        assert!(turn.try_lock().is_err(), "the store keeps the chunk's turn");
        release.0.send(()).unwrap();
        writes.join().unwrap();
        let give_up = std::time::Instant::now() + Duration::from_secs(60);
        while a.uploads.free() != full {
            assert!(
                std::time::Instant::now() < give_up,
                "the store kept what it held"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(turn.try_lock().is_ok());
    }

    /// After gc removes the tree, each reader keeps its chunks leased until it
    /// drops. The next gc collects any chunks no other reader holds.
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
        let size = bytes.len() as u64;
        let mut tail = {
            let shared = a.store.lock_shared().unwrap();
            ChunkReader::open_range(&a, &shared, chunks.clone(), size - 2, 2).unwrap()
        };
        // The tree goes, and everything idles past the grace.
        commit(Vec::new());
        let past = std::time::SystemTime::now() - Duration::from_secs(86_400);
        for c in &chunks {
            let path = crate::path_of(a.store.find_blob(digest_hex(&c.digest).unwrap()).unwrap().0);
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
        assert_eq!(gone(&a), chunks.len() - 1, "the range's chunk is leased");
        let mut last = Vec::new();
        tail.read_to_end(&mut last).unwrap();
        assert_eq!(last, bytes[bytes.len() - 2..]);
        drop(tail);
        a.gc(Duration::ZERO, Duration::from_secs(60), false)
            .unwrap();
        assert_eq!(gone(&a), chunks.len());
    }

    /// Store `bytes` in four-byte chunks and return the chunk list.
    fn chunked(a: &Arc<Artifacts>, bytes: &[u8]) -> Vec<Chunk> {
        let (_, digest) = crate::artifacts::dirs::tests::store_file(a, bytes).unwrap();
        let (_, chunks) = a
            .file(&objects::ObjectRef {
                digest,
                size: 0,
                media_type: objects::MANIFEST.into(),
            })
            .unwrap();
        chunks
    }

    /// The chunks a lease holds, by digest.
    fn leased(a: &Artifacts, chunks: &[Chunk]) -> Vec<bool> {
        let marks = a.store.leased_blobs(true).unwrap();
        chunks
            .iter()
            .map(|c| marks.contains(digest_hex(&c.digest).unwrap()))
            .collect()
    }

    /// A range reads its bytes and leases the chunks they are in, and only those.
    #[test]
    fn a_range_reads_and_leases_only_its_chunks() {
        let a = Arc::new(open("range"));
        let bytes = b"0123456789ab";
        let chunks = chunked(&a, bytes);
        assert_eq!(chunks.len(), 3);
        for (start, len, held) in [
            (1u64, 2u64, [true, false, false]),
            (3, 2, [true, true, false]),
            (11, 1, [false, false, true]),
            (0, 12, [true, true, true]),
        ] {
            let shared = a.store.lock_shared().unwrap();
            let mut reader =
                ChunkReader::open_range(&a, &shared, chunks.clone(), start, len).unwrap();
            drop(shared);
            assert_eq!(leased(&a, &chunks), held, "{start}+{len}");
            let mut got = Vec::new();
            reader.read_to_end(&mut got).unwrap();
            let (s, e) = (start as usize, (start + len) as usize);
            assert_eq!(got, bytes[s..e], "{start}+{len}");
            drop(reader);
            assert_eq!(leased(&a, &chunks), [false; 3]);
        }
    }

    /// A truncated or oversized blob on disk fails the stream.
    #[test]
    fn a_stream_reads_chunks_from_disk() {
        let a = Arc::new(open("from-disk"));
        let bytes = b"0123456789ab";
        let chunks = chunked(&a, bytes);
        let blob = |i: usize| {
            crate::path_of(
                a.store
                    .find_blob(digest_hex(&chunks[i].digest).unwrap())
                    .unwrap()
                    .0,
            )
        };
        let read = || {
            let shared = a.store.lock_shared().unwrap();
            let mut reader = ChunkReader::open(&a, &shared, chunks.clone()).unwrap();
            drop(shared);
            let mut got = Vec::new();
            reader.read_to_end(&mut got).map(|_| got)
        };
        assert_eq!(read().unwrap(), bytes);
        // Truncate the middle chunk before opening the next reader.
        std::fs::write(blob(1), b"45").unwrap();
        let err = read().unwrap_err();
        assert!(err.to_string().contains("shorter"), "{err}");
        // Extend the same chunk.
        std::fs::write(blob(1), b"456789").unwrap();
        let err = read().unwrap_err();
        assert!(err.to_string().contains("longer"), "{err}");
        // An oversized final chunk must fail even with an exact-length read.
        std::fs::write(blob(1), b"4567").unwrap();
        std::fs::write(blob(2), b"89abc").unwrap();
        let err = read().unwrap_err();
        assert!(err.to_string().contains("longer"), "{err}");
        let shared = a.store.lock_shared().unwrap();
        let mut reader = ChunkReader::open(&a, &shared, chunks.clone()).unwrap();
        drop(shared);
        let mut exact = vec![0u8; bytes.len()];
        let err = reader.read_exact(&mut exact).unwrap_err();
        assert!(err.to_string().contains("longer"), "{err}");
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
