//! The hub's client API: how a job producer — `vk-gitlab` first, `vk submit` later — asks
//! for capacity, reserves it, submits jobs and follows them. HTTP/1.1 and JSON over TLS 1.3 on
//! the hub's node listener, versioned by its `/v1/` paths under the same rule as enrollment:
//! once released, a path's bodies only gain optional fields. Both sides ignore fields they do
//! not know, so a hub that predates a field drops it unseen: a relay learns what the hub acts
//! on from its session's [`PROTOCOL`](crate::gitlab::PROTOCOL) version.
//!
//! Every request carries an API key as `authorization: Bearer <key>` ([`AUTHORIZATION`]); the
//! key is the principal its jobs are recorded under, and the hub's policy for it decides the
//! pools it may use and the largest envelope it may ask for. A [`gitlab`](crate::gitlab) relay
//! carries no key: it signs each request with its enrolled key instead, its ID, the time and
//! its signature over [`client_request_message`] in the [`RELAY_HEADER`],
//! [`TIME_HEADER`](crate::TIME_HEADER) and [`SIGNATURE_HEADER`](crate::SIGNATURE_HEADER)
//! headers, and is the principal of its jobs. A request that creates something
//! carries a client-generated `request_id` ([`valid_id`](crate::valid_id)). Reusing the ID
//! returns the original answer without creating another reservation or job, so the client
//! can retry after losing an answer. Failed requests return [`ClientError`].
//!
//! A client may also name its instance in [`INSTANCE_HEADER`] on every request, and describe
//! it with a [`ClientHello`] at start and about every minute, so the hub can tell apart the
//! daemons sharing one key. Both are optional: a hub records a request without the header,
//! or with a malformed one, under its key alone, and a hub that predates [`CLIENTS_PATH`]
//! ignores the header and answers a hello with a plain 404.
//!
//! | Request | Body | Answer |
//! |---|---|---|
//! | `POST` [`CAPACITY_PATH`] | [`CapacityRequest`] | 200 [`Capacity`] |
//! | `POST` [`RESERVATIONS_PATH`] | [`ReservationRequest`] | 201 [`ReservationGrant`], or 202 [`ReservationTicket`] when queued |
//! | `GET` [`TICKETS_PATH`]`/<ticket>?wait=<secs>` | — | 201 [`ReservationGrant`], or 202 [`ReservationTicket`] while queued |
//! | `DELETE` [`TICKETS_PATH`]`/<ticket>` | — | 204 |
//! | `POST` [`RESERVATIONS_PATH`]`/<id>/claim` | — | 204 |
//! | `POST` [`RESERVATIONS_PATH`]`/<admission>/outcome` | [`OutcomeRequest`] | 204 |
//! | `POST` [`RESERVATIONS_PATH`]`/<id>/renew` | [`RenewRequest`] | 200 [`ReservationGrant`] |
//! | `DELETE` [`RESERVATIONS_PATH`]`/<id>` | — | 204 |
//! | `POST` [`JOBS_PATH`] | [`JobSubmission`] | 201 [`JobView`] |
//! | `GET` [`JOBS_PATH`]`/<id>?after=<revision>&wait=<secs>` | — | 200 [`JobView`] |
//! | `GET` [`JOBS_PATH`]`/<id>/output?offset=<n>&wait=<secs>` | — | 200 the output's bytes |
//! | `POST` [`JOBS_PATH`]`/<id>/cancel` | [`CancelRequest`] | 202 [`JobView`] |
//! | `POST` [`JOBS_PATH`]`/<id>/settle` | — | 204 |
//! | `POST` [`CLIENTS_PATH`] | [`ClientHello`] | 204 |
//! | `GET` [`METRICS_PATH`] | — | 200 the fleet's metrics, in Prometheus' text format |
//!
//! A relay at version [`CONNECTION`](crate::gitlab::CONNECTION) sends its requests unsigned
//! on the HTTP/2 connection its session authenticates, and never long-polls there.
//!
//! `wait` on the `GET`s, and `wait_secs` in a [`CapacityRequest`], make a request
//! long-poll for at most that many seconds, capped at [`MAX_WAIT_SECS`]: a ticket returns
//! once it is granted, a job view once its revision passes `after`, output once there are
//! bytes past `offset` or the output is complete, capacity once its revision passes `after`.
//! A long poll that times out answers as a plain request would.

use serde::{Deserialize, Serialize};

pub use crate::dispatch::CancelMode;
use crate::job::{Envelope, JobResult, JobSpec};
use crate::{Channel, SHA256_LEN, channel_part, is_false, part};

pub const CAPACITY_PATH: &str = "/v1/capacity";
/// Followed by `/<id>` for one reservation.
pub const RESERVATIONS_PATH: &str = "/v1/reservations";
/// Followed by `/<ticket>` for one queued reservation request.
pub const TICKETS_PATH: &str = "/v1/reservations/tickets";
/// Followed by `/<id>` for one job.
pub const JOBS_PATH: &str = "/v1/jobs";
pub const CLIENTS_PATH: &str = "/v1/clients";
/// For Prometheus to scrape, with a key of scope `metrics`.
pub const METRICS_PATH: &str = "/v1/metrics";

/// The header an API key rides in, as `Bearer <key>`.
pub const AUTHORIZATION: &str = "authorization";

/// The header carrying the ID of the relay that signed a request.
pub const RELAY_HEADER: &str = "vk-relay";

/// The header naming the client instance a request comes from ([`valid_instance`]).
pub const INSTANCE_HEADER: &str = "vk-client-instance";

/// The longest instance name, in bytes ([`valid_instance`]).
pub const MAX_INSTANCE_LEN: usize = 64;

/// The most runners one [`ClientHello`] lists.
pub const MAX_CLIENT_RUNNERS: usize = 64;

/// On an output answer: the offset of its first byte.
pub const OUTPUT_OFFSET_HEADER: &str = "vk-output-offset";
/// On an output answer, and a 416 for an offset past the end: the output's length so far.
pub const OUTPUT_LENGTH_HEADER: &str = "vk-output-length";
/// On an output answer: `true` once the job has ended and the answer reaches the end of its
/// output — nothing more will follow.
pub const OUTPUT_COMPLETE_HEADER: &str = "vk-output-complete";

/// The longest a request long-polls.
pub const MAX_WAIT_SECS: u32 = 60;

/// The most bytes one output answer carries.
pub const MAX_OUTPUT_READ: usize = 1 << 20;

/// Where a producer wants work to run: its pool and the envelope one job takes. An API key
/// names a pool or a node as `#node#<node ID>`. A relay omits the pool because its runner's
/// lane selects where work runs; the hub ignores any pool it supplies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pool: String,
    /// Pre-0.112 node labels: rejected for API keys, ignored for relays. Pools select nodes.
    /// Always write `labels`, even when empty: the hub identifies retries by canonical
    /// JSON, which must match requests recorded by earlier hubs.
    #[serde(rename = "labels", default)]
    pub legacy_labels: Vec<String>,
    pub envelope: Envelope,
}

/// `POST` [`CAPACITY_PATH`]: is there room for this placement?
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityRequest {
    /// The relay runner asking, by its inventory name: a relay names one of its verified
    /// runners, an API key names none. The hub refuses a request whose runner breaks that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    pub placement: Placement,
    /// Wait for a revision past this one; `None` answers at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u64>,
    #[serde(default)]
    pub wait_secs: u32,
}

/// The hub's estimate of how many jobs of a placement its ready nodes could take now: their
/// latest heartbeats, less the reservations and starting jobs those do not show yet.
/// Advisory: only a reservation holds anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    /// Moves whenever `fits` does.
    pub revision: u64,
    pub fits: u32,
}

/// `POST` [`RESERVATIONS_PATH`]: set one envelope aside on a node of the placement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationRequest {
    /// As in [`CapacityRequest::runner`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    /// Wait in the hub's queue instead of failing when nothing fits: the hub answers with a
    /// [`ReservationTicket`] unless it grants at once.
    #[serde(default, skip_serializing_if = "is_false")]
    pub queue: bool,
    pub request_id: String,
    pub placement: Placement,
    /// At most [`MAX_LEASE_SECS`](crate::dispatch::MAX_LEASE_SECS).
    pub lease_secs: u32,
    /// How long the hub may spend finding a node that accepts before it answers
    /// [`ErrorCode::NoCapacity`].
    #[serde(default)]
    pub wait_secs: u32,
}

/// A reservation a node holds for the client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationGrant {
    /// The admission a grant counts against ([`valid_id`](crate::valid_id)): named by the
    /// job submitted on it, and settled by an [`OutcomeRequest`]. `None` on a renew's answer,
    /// and from a hub that predates admissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<String>,
    pub reservation: String,
    pub node: String,
    pub envelope: Envelope,
    /// The lease the node granted. It runs on the node's clock from when the node accepted,
    /// so a client counts it from when it sent its request.
    pub lease_secs: u32,
}

/// A reservation request waiting in the hub's queue, polled and cancelled at
/// [`TICKETS_PATH`]`/<ticket>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationTicket {
    /// The ticket's ID ([`valid_id`](crate::valid_id)), chosen by the hub.
    pub ticket: String,
}

/// What came of an admission's grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionOutcome {
    /// GitLab handed out a job, now submitted under the admission.
    Job,
    /// GitLab had no job for the runner.
    Empty,
    /// Asking GitLab failed.
    Error,
    /// The relay gave the grant back without asking GitLab.
    Released,
}

/// `POST` [`RESERVATIONS_PATH`]`/<admission>/outcome`: settle an admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeRequest {
    /// The admission settled; the hub refuses a body whose ID differs from the path's.
    pub admission: String,
    pub outcome: AdmissionOutcome,
}

/// `POST` [`RESERVATIONS_PATH`]`/<id>/renew`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewRequest {
    pub lease_secs: u32,
}

/// `POST` [`JOBS_PATH`]: run a job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSubmission {
    /// As in [`CapacityRequest::runner`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    /// The admission of the grant the job was taken under ([`ReservationGrant::admission`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<String>,
    pub request_id: String,
    pub placement: Placement,
    /// A reservation of the client's to start the job on. When it is gone, the hub places
    /// the job afresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation: Option<String>,
    /// How long the job may wait to be placed before it ends as
    /// [`FailureClass::NoCapacity`](crate::job::FailureClass::NoCapacity).
    pub place_within_secs: u32,
    pub spec: JobSpec,
}

/// A job as the hub knows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobView {
    pub id: String,
    /// Moves with every change below but the output's length.
    pub revision: u64,
    pub state: JobState,
    /// The node it is placed on, once it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The stage it is in while running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// How much output the hub holds.
    pub output_len: u64,
    /// The cancellation asked for, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<CancelMode>,
    /// Present once finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<JobResult>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Waiting to be placed.
    Queued,
    /// Sent to its node, not yet accepted.
    Starting,
    Running,
    /// Ended, its [`JobResult`] known — a hub that lost the job's node past its grace, or
    /// lost the job before it started, ends it as
    /// [`FailureClass::Lost`](crate::job::FailureClass::Lost).
    Finished,
    #[serde(other)]
    Other,
}

/// `POST` [`JOBS_PATH`]`/<id>/cancel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelRequest {
    pub mode: CancelMode,
}

/// `POST` [`CLIENTS_PATH`]: what one instance of a client is. Informational: the hub shows
/// it, and decides nothing on it. Its strings are shown cut to
/// [`MAX_DISPLAY`](crate::MAX_DISPLAY); a longer one is not an error.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    /// The instance's name, as its requests carry it in [`INSTANCE_HEADER`]; a hello whose
    /// name fails [`valid_instance`] is refused.
    pub instance: String,
    /// The client program, such as `vk-gitlab`.
    pub program: String,
    pub version: String,
    pub hostname: String,
    /// How many jobs the instance runs at once, when it has such a limit: gitlab-runner's
    /// global `concurrent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrent: Option<u32>,
    /// At most [`MAX_CLIENT_RUNNERS`]; a hello with more is refused.
    #[serde(default)]
    pub runners: Vec<ClientRunner>,
}

/// One runner a [`ClientHello`] reports: where the instance takes jobs from and the pool it
/// sends them to. Never a credential. Labels an older client lists are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRunner {
    pub name: String,
    /// The server it takes jobs from, without credentials, query or fragment.
    pub url: String,
    pub pool: String,
    /// How many of its jobs run at once, when limited: the runner's `limit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// What a relay signs to make a client API request: its ID, the request's method and its path
/// with the query, the sha256 of its body (of no bytes when it has none), the time, and the
/// channel it arrives on. A signature makes that one request, on that one connection, near
/// that time: a hub takes it within [`DOWNLOAD_SKEW_SECS`](crate::DOWNLOAD_SKEW_SECS).
pub fn client_request_message(
    relay_id: &str,
    method: &str,
    path_and_query: &str,
    body_sha256: &[u8; SHA256_LEN],
    at: u64,
    channel: Channel<'_>,
) -> Vec<u8> {
    let mut m = b"vk-fleet client-request v1\0".to_vec();
    part(&mut m, relay_id.as_bytes());
    part(&mut m, method.as_bytes());
    part(&mut m, path_and_query.as_bytes());
    part(&mut m, body_sha256);
    m.extend_from_slice(&at.to_be_bytes());
    channel_part(&mut m, channel);
    m
}

/// Whether `s` may name a client instance: 1 to [`MAX_INSTANCE_LEN`] bytes, each an ASCII
/// letter, digit, `.`, `_` or `-`, the first a letter or digit.
pub fn valid_instance(s: &str) -> bool {
    (1..=MAX_INSTANCE_LEN).contains(&s.len())
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Any failed client request's body: [`ErrorBody`](crate::ErrorBody)'s `error`, and a code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientError {
    pub error: String,
    pub code: ErrorCode,
    /// When to try again, for [`ErrorCode::NoCapacity`] and [`ErrorCode::Unavailable`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u32>,
    /// The hub's UI page where an operator decides on the job's project or server, for
    /// [`ErrorCode::ApprovalPending`] and [`ErrorCode::ProjectRejected`].
    /// Absent when the hub serves no UI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// 401: no key, or not one the hub knows: expired or revoked.
    Unauthorized,
    /// 403: the key's policy does not allow this pool, envelope or job.
    Forbidden,
    /// 404.
    NotFound,
    /// 400: a body that does not parse, or a malformed ID.
    Invalid,
    /// 409: a `request_id` used before with another body.
    Conflict,
    /// 503: no node accepted within `wait_secs`.
    NoCapacity,
    /// 410: the reservation lapsed, was released, or its node was lost.
    ReservationGone,
    /// 413: a job spec over [`MAX_JOB_SPEC`](crate::job::MAX_JOB_SPEC).
    TooLarge,
    /// 503: the hub cannot serve this now; retry after the delay.
    Unavailable,
    /// 500.
    Internal,
    /// 403: the job's GitLab project, or its server, waits for an operator's approval. Not
    /// retryable: approval is a human step.
    ApprovalPending,
    /// 403: an operator rejected the job's GitLab project, or its server.
    ProjectRejected,
    /// A code from a later hub.
    #[serde(other)]
    Other,
}

impl ErrorCode {
    /// Whether the same request may succeed later.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            ErrorCode::NoCapacity | ErrorCode::Unavailable | ErrorCode::Internal
        )
    }
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;
    use serde_json::json;

    use super::*;
    use crate::job::FailureClass;

    fn round_trip<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(value: &T) {
        let json = serde_json::to_string(value).unwrap();
        assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), value, "{json}");
    }

    fn placement() -> Placement {
        Placement {
            pool: "ci".into(),
            legacy_labels: vec![],
            envelope: Envelope {
                mem_mib: 16384,
                cpus: 8,
                disk_bytes: 16 << 30,
            },
        }
    }

    fn hello() -> ClientHello {
        ClientHello {
            instance: "s_0123456789ab".into(),
            program: "vk-gitlab".into(),
            version: "0.91.1".into(),
            hostname: "ci-1".into(),
            concurrent: Some(4),
            runners: vec![ClientRunner {
                name: "docker".into(),
                url: "https://gitlab.example.com".into(),
                pool: "ci".into(),
                limit: Some(2),
            }],
        }
    }

    #[test]
    fn every_body_round_trips() {
        round_trip(&CapacityRequest {
            runner: Some("ci".into()),
            placement: placement(),
            after: Some(7),
            wait_secs: 30,
        });
        round_trip(&Capacity {
            revision: 8,
            fits: 3,
        });
        round_trip(&ReservationRequest {
            runner: Some("ci".into()),
            queue: true,
            request_id: "1".repeat(32),
            placement: placement(),
            lease_secs: 90,
            wait_secs: 10,
        });
        round_trip(&ReservationGrant {
            admission: Some("a".repeat(32)),
            reservation: "a".repeat(32),
            node: "c".repeat(32),
            envelope: placement().envelope,
            lease_secs: 90,
        });
        round_trip(&ReservationTicket {
            ticket: "b".repeat(32),
        });
        for outcome in [
            AdmissionOutcome::Job,
            AdmissionOutcome::Empty,
            AdmissionOutcome::Error,
            AdmissionOutcome::Released,
        ] {
            round_trip(&OutcomeRequest {
                admission: "a".repeat(32),
                outcome,
            });
        }
        round_trip(&RenewRequest { lease_secs: 90 });
        round_trip(&JobSubmission {
            runner: Some("ci".into()),
            admission: Some("a".repeat(32)),
            request_id: "2".repeat(32),
            placement: placement(),
            reservation: Some("a".repeat(32)),
            place_within_secs: 300,
            spec: JobSpec::GitlabCi(crate::job::tests::ci_job()),
        });
        round_trip(&JobView {
            id: "b".repeat(32),
            revision: 4,
            state: JobState::Finished,
            node: Some("c".repeat(32)),
            stage: None,
            output_len: 8192,
            cancel: Some(CancelMode::Immediate),
            result: Some(JobResult {
                failure: Some(FailureClass::Lost),
                exit_code: None,
                message: Some("node lost".into()),
                output_len: 8192,
                artifacts: vec![],
                usage: None,
                events: Vec::new(),
                egress: None,
            }),
        });
        round_trip(&CancelRequest {
            mode: CancelMode::Graceful,
        });
        round_trip(&hello());
        round_trip(&ClientError {
            error: "no node took it".into(),
            code: ErrorCode::NoCapacity,
            retry_after_secs: Some(5),
            approval_url: None,
        });
        round_trip(&ClientError {
            error: "pending".into(),
            code: ErrorCode::ApprovalPending,
            retry_after_secs: None,
            approval_url: Some("https://hub.example.com/gitlab/main/projects/12".into()),
        });
    }

    #[test]
    fn bodies_keep_their_wire_shape() {
        let request = ReservationRequest {
            runner: None,
            queue: false,
            request_id: "1".repeat(32),
            placement: placement(),
            lease_secs: 90,
            wait_secs: 10,
        };
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({
                "request_id": "1".repeat(32),
                "placement": {
                    "pool": "ci",
                    "labels": [],
                    "envelope": {"mem_mib": 16384, "cpus": 8, "disk_bytes": 16u64 << 30},
                },
                "lease_secs": 90,
                "wait_secs": 10,
            })
        );
        // Byte for byte what a hub before 0.112 recorded, for its requests to replay.
        assert_eq!(
            serde_json::to_string(&placement()).unwrap(),
            r#"{"pool":"ci","labels":[],"envelope":{"mem_mib":16384,"cpus":8,"disk_bytes":17179869184}}"#
        );
        let relay = Placement {
            pool: String::new(),
            ..placement()
        };
        assert_eq!(
            serde_json::to_string(&relay).unwrap(),
            r#"{"labels":[],"envelope":{"mem_mib":16384,"cpus":8,"disk_bytes":17179869184}}"#
        );
        let view = JobView {
            id: "b".repeat(32),
            revision: 2,
            state: JobState::Running,
            node: Some("c".repeat(32)),
            stage: Some("step_script".into()),
            output_len: 10,
            cancel: None,
            result: None,
        };
        assert_eq!(
            serde_json::to_value(view).unwrap(),
            json!({
                "id": "b".repeat(32),
                "revision": 2,
                "state": "running",
                "node": "c".repeat(32),
                "stage": "step_script",
                "output_len": 10,
            })
        );
        let error = ClientError {
            error: "gone".into(),
            code: ErrorCode::ReservationGone,
            retry_after_secs: None,
            approval_url: None,
        };
        assert_eq!(
            serde_json::to_value(error).unwrap(),
            json!({"error": "gone", "code": "reservation_gone"})
        );
        let error = ClientError {
            error: "pending".into(),
            code: ErrorCode::ApprovalPending,
            retry_after_secs: None,
            approval_url: Some("https://hub.example.com/gitlab/main/projects/12".into()),
        };
        assert_eq!(
            serde_json::to_value(error).unwrap(),
            json!({
                "error": "pending",
                "code": "approval_pending",
                "approval_url": "https://hub.example.com/gitlab/main/projects/12",
            })
        );
        assert_eq!(
            serde_json::to_value(hello()).unwrap(),
            json!({
                "instance": "s_0123456789ab",
                "program": "vk-gitlab",
                "version": "0.91.1",
                "hostname": "ci-1",
                "concurrent": 4,
                "runners": [{
                    "name": "docker",
                    "url": "https://gitlab.example.com",
                    "pool": "ci",
                    "limit": 2,
                }],
            })
        );
        let mut bare = hello();
        bare.concurrent = None;
        bare.runners[0].limit = None;
        let bare = serde_json::to_value(bare).unwrap();
        assert!(bare.get("concurrent").is_none(), "{bare}");
        assert!(bare["runners"][0].get("limit").is_none(), "{bare}");
    }

    #[test]
    fn a_client_error_reads_as_an_error_body_and_unknown_codes_as_other() {
        let body: crate::ErrorBody =
            serde_json::from_value(json!({"error": "nope", "code": "forbidden"})).unwrap();
        assert_eq!(body.error, "nope");
        let error: ClientError =
            serde_json::from_value(json!({"error": "later", "code": "quota_exceeded"})).unwrap();
        assert_eq!(error.code, ErrorCode::Other);
        assert_eq!(error.approval_url, None);
        assert!(!error.code.is_retryable());
        assert!(ErrorCode::NoCapacity.is_retryable());
        for (code, wire) in [
            (ErrorCode::ApprovalPending, "approval_pending"),
            (ErrorCode::ProjectRejected, "project_rejected"),
        ] {
            assert_eq!(serde_json::to_value(code).unwrap(), json!(wire));
            assert_eq!(
                serde_json::from_value::<ErrorCode>(json!(wire)).unwrap(),
                code
            );
            assert!(!code.is_retryable());
        }
    }

    #[test]
    fn requests_read_without_their_optional_fields() {
        let request: CapacityRequest = serde_json::from_value(json!({
            "placement": {"pool": "ci", "envelope": {"mem_mib": 1, "cpus": 1, "disk_bytes": 1}},
        }))
        .unwrap();
        assert_eq!(request.after, None);
        assert!(request.placement.legacy_labels.is_empty());
        // An older producer's labels are read, for the hub to refuse or ignore.
        let request: CapacityRequest = serde_json::from_value(json!({
            "placement": {"pool": "ci", "labels": ["big"],
                          "envelope": {"mem_mib": 1, "cpus": 1, "disk_bytes": 1}},
        }))
        .unwrap();
        assert_eq!(request.placement.legacy_labels, ["big"]);
        // A relay's placement names no pool, and writes none.
        let request: CapacityRequest = serde_json::from_value(json!({
            "placement": {"envelope": {"mem_mib": 1, "cpus": 1, "disk_bytes": 1}},
        }))
        .unwrap();
        assert!(request.placement.pool.is_empty());
        let wire = serde_json::to_value(&request.placement).unwrap();
        assert!(wire.get("pool").is_none(), "{wire}");
        let state: JobState = serde_json::from_value(json!("suspended")).unwrap();
        assert_eq!(state, JobState::Other);
        let hello: ClientHello = serde_json::from_value(json!({
            "instance": "s_0123456789ab",
            "program": "vk-gitlab",
            "version": "0.91.1",
            "hostname": "ci-1",
        }))
        .unwrap();
        assert_eq!(hello.concurrent, None);
        assert!(hello.runners.is_empty());
        // Ignore older clients' runner labels.
        let runner: ClientRunner = serde_json::from_value(json!({
            "name": "docker", "url": "https://gitlab.example.com", "pool": "ci",
            "labels": ["large-memory"],
        }))
        .unwrap();
        assert_eq!(runner.limit, None);
    }

    /// The exact bytes a relay signs: a change here breaks every signature between a relay
    /// and a hub of different builds.
    #[test]
    fn a_signed_request_keeps_its_bytes() {
        assert_eq!(RELAY_HEADER, "vk-relay");
        let sha = *b"0123456789abcdef0123456789ABCDEF";
        let head: &[u8] = b"vk-fleet client-request v1\0\
              \0\0\0\0\0\0\0\x01r\
              \0\0\0\0\0\0\0\x04POST\
              \0\0\0\0\0\0\0\x0c/v1/jobs?a=1\
              \0\0\0\0\0\0\0\x200123456789abcdef0123456789ABCDEF\
              \0\0\0\0\0\0\x01\x02";
        assert_eq!(
            client_request_message(
                "r",
                "POST",
                "/v1/jobs?a=1",
                &sha,
                0x0102,
                Channel::Plaintext
            ),
            [head, b"\0\0\0\0\0\0\0\x09plaintext"].concat()
        );
        assert_eq!(
            client_request_message(
                "r",
                "POST",
                "/v1/jobs?a=1",
                &sha,
                0x0102,
                Channel::Tls(&[b'Z'; crate::TLS_EXPORTER_LEN])
            ),
            [
                head,
                b"\0\0\0\0\0\0\0\x0ctls-exporter\0\0\0\0\0\0\0\x20",
                b"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
            ]
            .concat()
        );
    }

    #[test]
    fn a_signed_request_is_labelled_and_bound() {
        let sha = [7; SHA256_LEN];
        let sign = |id: &str, method: &str, path: &str, at| {
            client_request_message(id, method, path, &sha, at, Channel::Plaintext)
        };
        let base = sign("r", "POST", "/v1/jobs", 5);
        for other in [
            sign("s", "POST", "/v1/jobs", 5),
            sign("r", "GET", "/v1/jobs", 5),
            sign("r", "POST", "/v1/jobs?x", 5),
            sign("r", "POST", "/v1/jobs", 6),
            client_request_message(
                "r",
                "POST",
                "/v1/jobs",
                &[8; SHA256_LEN],
                5,
                Channel::Plaintext,
            ),
            client_request_message(
                "r",
                "POST",
                "/v1/jobs",
                &sha,
                5,
                Channel::Tls(&[1; crate::TLS_EXPORTER_LEN]),
            ),
        ] {
            assert_ne!(other, base);
        }
        assert!(base.starts_with(b"vk-fleet client-request v1\0"));
    }

    #[test]
    fn instance_names_are_short_and_plain() {
        for good in [
            "s_0123456789ab",
            "r_AbC",
            "ci-1.example",
            &"a".repeat(MAX_INSTANCE_LEN),
        ] {
            assert!(valid_instance(good), "{good}");
        }
        for bad in [
            "",
            &"a".repeat(MAX_INSTANCE_LEN + 1),
            "a b",
            "a/b",
            "é",
            "a\n",
            ".",
            "..",
            "-x",
            "_x",
        ] {
            assert!(!valid_instance(bad), "{bad:?}");
        }
    }
}
