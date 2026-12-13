//! What a hub and a node exchange from protocol version [`JOBS`](crate::JOBS) to place jobs:
//! [`HubJobMsg`] inside [`HubMsg::Job`](crate::HubMsg::Job) one way, [`NodeJobMsg`] inside
//! [`NodeMsg::Job`](crate::NodeMsg::Job) the other.
//!
//! **Reservations.** The hub offers a node an [`Envelope`] for a lease ([`HubJobMsg::Offer`]);
//! the node decides through its admission ledger, at once, without queueing behind other
//! asks, and answers [`NodeJobMsg::OfferReply`]. A lease is a duration counted on the node's
//! own monotonic clock from the moment it accepts; no wall-clock time crosses the wire. The
//! hub extends it with [`HubJobMsg::Renew`] and gives it back with [`HubJobMsg::Release`];
//! the node reports each lease's end with [`NodeJobMsg::Lease`], including expiry without
//! renewal. A job started on a reservation takes it over: the ledger entry
//! becomes the job's, sized to what the job turns out to need.
//!
//! **Jobs.** [`HubJobMsg::Start`] hands the node a job, which it journals before answering
//! [`NodeJobMsg::Job`] `accepted`, so a start redelivered after a reconnect is recognized by
//! its ID. Output goes up as [`NodeJobMsg::Output`] chunks at byte offsets; the hub acks the
//! offset it has stored durably ([`HubJobMsg::OutputAck`]) and the node keeps everything
//! past the last ack, resending it from there in the next session. The node sends the
//! [`JobResult`] once the job's output is all acked, and repeats it until the hub answers
//! [`HubJobMsg::Recorded`]. [`HubJobMsg::Cancel`] stops a job.
//! From version [`LIVE_EGRESS`](crate::LIVE_EGRESS) the node also sends a running job's egress
//! report as it changes ([`NodeJobMsg::Egress`]).
//!
//! **Reconnects.** A session at version [`JOBS`](crate::JOBS) opens, after the report, with
//! [`NodeJobMsg::Held`]: every reservation and job the node holds. The hub releases a
//! reservation it no longer wants, cancels a job it has given up on, and answers each job's
//! output with the offset it stored, from which the node resends.

use serde::{Deserialize, Serialize};

use crate::egress::{EgressReport, HubEgress};
use crate::job::{Envelope, JobResult, JobSpec};

/// The longest lease a node grants; a longer ask is cut to it.
pub const MAX_LEASE_SECS: u32 = 600;

/// The most output bytes one [`NodeJobMsg::Output`] carries, before base64.
pub const MAX_OUTPUT_CHUNK: usize = 256 * 1024;

/// The maximum unacked output in bytes. At this limit, the node waits for an ack before
/// sending more.
pub const OUTPUT_WINDOW: u64 = 4 << 20;

/// Hub → node, from version [`JOBS`](crate::JOBS).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HubJobMsg {
    /// Set `envelope` aside for `lease_secs`. Answered with [`NodeJobMsg::OfferReply`].
    Offer {
        /// The reservation's ID, the hub's ([`valid_id`](crate::valid_id)).
        reservation: String,
        envelope: Envelope,
        lease_secs: u32,
    },
    /// Extend a lease to `lease_secs` from now, on the node's clock. Answered with
    /// [`NodeJobMsg::Lease`].
    Renew {
        reservation: String,
        lease_secs: u32,
    },
    /// Give a reservation back. Answered with [`NodeJobMsg::Lease`] `gone`.
    Release { reservation: String },
    /// Run a job. Answered with [`NodeJobMsg::Job`].
    Start(Box<JobStart>),
    /// The hub has stored this job's output durably up to `offset`.
    OutputAck { job: String, offset: u64 },
    /// Stop a job.
    Cancel { job: String, mode: CancelMode },
    /// The hub has stored this job's result; the node stops repeating it and may drop the
    /// job's output.
    Recorded { job: String },
}

/// A job for a node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStart {
    /// The job's ID, the hub's ([`valid_id`](crate::valid_id)).
    pub job: String,
    /// The reservation the job takes over; `None` for a job placed without one, which the
    /// node admits like any other ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation: Option<String>,
    /// What the hub placed the job for. The node sizes the job by its own rules, from the
    /// spec; a job needing more than this waits for the rest in the ledger, and one needing
    /// less hands the difference back.
    pub envelope: Envelope,
    pub spec: JobSpec,
    /// The job's registry access, when the hub minted a token for the node's registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<JobRegistry>,
    /// The hub's egress layer for the job, resolved from its rules; `None` when the hub imposes
    /// none, and the job runs under its node's cap and its own narrowing alone. Sent only to a
    /// node announcing [`Inventory::egress_rules`](crate::Inventory::egress_rules): an older one
    /// would ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<HubEgress>,
}

/// A job's registry access: a token for one registry, and what the node needs to route
/// the job's content, since the token is opaque to it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRegistry {
    /// The registry's ID, the token's `aud`.
    pub registry_id: String,
    /// The token, `vkt_…`: a secret, never logged nor shown to the guest.
    pub token: String,
    /// The token's `exp`, seconds since the epoch.
    pub expires_at: u64,
    /// The token's grants, for the job's `VK_REGISTRY_NAMESPACES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<crate::token::Grant>,
    /// The repository the job's CI caches go to, the `ci-cache` namespace's for it: an
    /// absolute path on the registry. `None` when no such namespace selects the job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_repo: Option<String>,
    /// The prefix of the job's pipeline namespace (`ci-pipeline`), when one selects it: an
    /// absolute path on the registry. The node resolves the job's `pipeline/build/<name>`
    /// images to `<prefix>/builds/<name>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline_prefix: Option<String>,
    /// The job's areas: on its guest registry proxy, `job/<alias>` stands for the area's
    /// prefix. Sent only to a node announcing
    /// [`Inventory::registry_areas`](crate::Inventory::registry_areas).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub areas: Vec<Area>,
    /// The prefix the job's builds cache under, the `ci-build` namespace's for it: layers at
    /// `<prefix>/build-cache`, with the job's token. Sent only to a node announcing
    /// [`Inventory::job_build_cache`](crate::Inventory::job_build_cache); `None` when no such
    /// namespace gives the job one, and the node then builds with the cache off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_prefix: Option<String>,
    /// A separate token for fetching Windows install media by digest from the same registry,
    /// granting read on [`MEDIA_PREFIX`]. Never lent to the guest, whose proxy injects
    /// [`JobRegistry::token`] alone. Sent only to a node announcing
    /// [`Inventory::job_media`](crate::Inventory::job_media).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaToken>,
    /// The token's directory grants. Older nodes skip this field and strictly decode
    /// [`JobRegistry::grants`]. Sending directory grants requires
    /// [`Inventory::dir_grants`](crate::Inventory::dir_grants).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dirs: Vec<crate::token::DirGrant>,
    /// The pipeline's artifact space, `space/<gitlab>/<project id>/<pipeline id>`.
    /// The hub sends it only when the token identifies the job, the registry serves
    /// artifacts, and the node advertises both
    /// [`Inventory::dir_grants`](crate::Inventory::dir_grants) and
    /// [`Inventory::artifact_space`](crate::Inventory::artifact_space).
    /// The guest reaches `/artifacts/` through its registry proxy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    /// The hub's artifact registry, when it is not the node's own, or when the job's
    /// directory grants do not fit [`JobRegistry::token`] with its other grants: the guest's
    /// `/artifacts/` requests go there, with the token it carries, and [`JobRegistry::token`]
    /// then holds no directory grant. Sent only to a node announcing
    /// [`Inventory::artifact_registry`](crate::Inventory::artifact_registry).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<ArtifactRegistry>,
}

/// The registry holding the job's pipeline space and publication directories, with
/// a separate token for them. The node's image token then carries no directory grants.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRegistry {
    /// The registry's ID, the token's `aud`.
    pub registry_id: String,
    /// Where the node reaches it, `http(s)://host[:port]`.
    pub origin: String,
    /// The CA, PEM, its TLS certificate chains to; `None` for the system's roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// The token, `vkt_…`, carrying the job's identity and directory grants and no other
    /// grant: a secret, never logged nor shown to the guest.
    pub token: String,
    /// The token's `exp`, seconds since the epoch.
    pub expires_at: u64,
}

impl std::fmt::Debug for ArtifactRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArtifactRegistry")
            .field("registry_id", &self.registry_id)
            .field("origin", &self.origin)
            .field("ca_pem_len", &self.ca_pem.as_ref().map(String::len))
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The grant prefix of a [`MediaToken`]: read on it covers the repository `files/sha256`, where
/// `vk registry put` tags every file it puts by its sha256, and, as for any grant, the image
/// repositories at and under `sha256`.
pub const MEDIA_PREFIX: &str = "sha256";

/// A token reading the registry's files by digest ([`MEDIA_PREFIX`]), with its expiry.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaToken {
    /// The token, `vkt_…`: a secret, never logged nor shown to the guest.
    pub token: String,
    /// The token's `exp`, seconds since the epoch.
    pub expires_at: u64,
}

impl std::fmt::Debug for MediaToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaToken")
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// An alias a job reaches one of its prefixes by, whatever its project or protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Area {
    /// One repository name component.
    pub alias: String,
    /// The prefix it stands for, a grant's.
    pub prefix: String,
}

impl std::fmt::Debug for JobRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobRegistry")
            .field("registry_id", &self.registry_id)
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("grants", &self.grants)
            .field("cache_repo", &self.cache_repo)
            .field("pipeline_prefix", &self.pipeline_prefix)
            .field("areas", &self.areas)
            .field("build_prefix", &self.build_prefix)
            .field("media", &self.media)
            .field("dirs", &self.dirs)
            .field("space", &self.space)
            .field("artifacts", &self.artifacts)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelMode {
    /// GitLab's `canceling`: stop the running step, run `after_script`, then end the job as
    /// canceled. Caches and artifacts are not archived.
    Graceful,
    /// Stop the job's processes and VM now; nothing more of it runs or uploads.
    Immediate,
    /// A mode from a later peer; a receiver treats it as [`CancelMode::Immediate`].
    #[serde(other)]
    Other,
}

/// Node → hub, from version [`JOBS`](crate::JOBS).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NodeJobMsg {
    /// Every reservation and job the node holds, sent once per session after its report.
    Held(Held),
    /// The node's answer to [`HubJobMsg::Offer`].
    OfferReply {
        reservation: String,
        reply: OfferReply,
    },
    /// Where a lease stands: after a renew or a release, and when it lapses or is taken
    /// over by a job.
    Lease {
        reservation: String,
        state: LeaseState,
    },
    /// Where a job stands: after a start, and at each stage.
    Job { job: String, state: RunState },
    /// The job's output from `offset`, base64. Offsets count bytes of the output as the job's
    /// readers see it: masked, with section markers, cut at the trace limit.
    Output {
        job: String,
        offset: u64,
        data: String,
    },
    /// How the job ended; repeated until [`HubJobMsg::Recorded`].
    Result { job: String, result: JobResult },
    /// The egress of a job still running, as recorded so far: a cumulative snapshot, sent
    /// when it changes and again after a reconnect. The result carries the last, with the
    /// highest revision. From version [`LIVE_EGRESS`](crate::LIVE_EGRESS).
    Egress { job: String, report: EgressReport },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub reservations: Vec<HeldReservation>,
    pub jobs: Vec<HeldJob>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldReservation {
    pub reservation: String,
    pub envelope: Envelope,
    pub remaining_secs: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldJob {
    pub job: String,
    pub state: RunState,
    /// The output's length so far.
    pub output_len: u64,
    /// Whether the job has ended and its result is waiting for [`HubJobMsg::Recorded`].
    pub finished: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OfferReply {
    /// Set aside for `lease_secs`, at most [`MAX_LEASE_SECS`].
    Accepted { lease_secs: u32 },
    Refused {
        reason: Refusal,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}

/// Why a node refused an offer or a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// Not enough memory left in the ledger's budget or on the host.
    Memory,
    Disk,
    Cpus,
    /// Draining, drained, quarantined or in maintenance.
    NotReady,
    /// The node's configuration does not take this kind of job or this envelope.
    Policy,
    /// The reservation a job names is not held: expired, released or never granted.
    NoReservation,
    /// The job's spec could not be read.
    Invalid,
    /// The node already runs or holds as many placed jobs and reservations as the hub's
    /// concurrency ceiling allows. A hub older than this reason reads it as [`Refusal::Other`].
    Ceiling,
    /// The host runs a gitlab-runner of its own with the vk executor, so it takes no placed
    /// work at all ([`crate::PlacedIntake::runner`]). Read as [`Refusal::Other`] by a hub older
    /// than this reason.
    Runner,
    /// The node already runs or holds as many placed jobs and reservations as its own
    /// `[executor.schedule] max_concurrency` allows ([`crate::PlacedIntake::limit`]). Read as
    /// [`Refusal::Other`] by a hub older than this reason.
    Concurrency,
    /// A reason from a later node.
    #[serde(other)]
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LeaseState {
    Held { remaining_secs: u32 },
    Gone { why: LeaseEnd },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseEnd {
    /// Nobody renewed it in time.
    Expired,
    Released,
    /// A job took it over.
    Started,
    /// The node does not know it: never granted, or ended before a restart.
    Unknown,
    #[serde(other)]
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RunState {
    /// Journaled; admission and preparation under way.
    Accepted,
    /// Not taken; the job ran nowhere and the hub may place it elsewhere.
    Refused {
        reason: Refusal,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    /// In `stage`, named as gitlab-runner names its build stages: `prepare_executor`,
    /// `get_sources`, `restore_cache`, `download_artifacts`, `step_<name>`, `after_script`,
    /// `archive_cache`, `upload_artifacts_on_success` and so on, doing `activity` when the
    /// node can tell. A hub older than `activity` reads the stage alone.
    Running {
        stage: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        activity: Option<Activity>,
        /// The size of the job's VM, once its preparation has sized it. A hub older than it
        /// reads the stage alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guest: Option<GuestSize>,
    },
    /// Ended; the result follows in [`NodeJobMsg::Result`].
    Finished,
}

/// The size a node gave a job's VM: what the job asked for, within the node's ceilings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestSize {
    pub cpus: u32,
    pub mem_mib: u64,
}

/// What a job's stage is doing, as far as the node can tell: preparing, building or pulling an
/// image, or waiting while another job on the node builds or pulls the same one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Activity {
    /// Building `image`: the job's own, or one of its services'.
    Building { image: String },
    /// Pulling `image` into the node's cache.
    Pulling { image: String },
    /// Waiting for `holder` — another job, when the node can say which — to finish building
    /// (`building`) or pulling `image`, which this job then uses too.
    Waiting {
        image: String,
        building: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        holder: Option<String>,
    },
    /// An activity from a later node.
    #[serde(other)]
    Other,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::job::{ArtifactOutcome, FailureClass, UploadState};
    use crate::{HubMsg, NodeMsg};

    fn envelope() -> Envelope {
        Envelope {
            mem_mib: 8192,
            cpus: 4,
            disk_bytes: 8 << 30,
        }
    }

    fn id(c: &str) -> String {
        c.repeat(32)
    }

    fn hub_messages() -> Vec<HubJobMsg> {
        vec![
            HubJobMsg::Offer {
                reservation: id("a"),
                envelope: envelope(),
                lease_secs: 90,
            },
            HubJobMsg::Renew {
                reservation: id("a"),
                lease_secs: 90,
            },
            HubJobMsg::Release {
                reservation: id("a"),
            },
            HubJobMsg::Start(Box::new(JobStart {
                job: id("b"),
                reservation: Some(id("a")),
                envelope: envelope(),
                spec: JobSpec::GitlabCi(crate::job::tests::ci_job()),
                registry: None,
                egress: None,
            })),
            HubJobMsg::OutputAck {
                job: id("b"),
                offset: 4096,
            },
            HubJobMsg::Cancel {
                job: id("b"),
                mode: CancelMode::Graceful,
            },
            HubJobMsg::Recorded { job: id("b") },
        ]
    }

    fn node_messages() -> Vec<NodeJobMsg> {
        vec![
            NodeJobMsg::Held(Held {
                reservations: vec![HeldReservation {
                    reservation: id("a"),
                    envelope: envelope(),
                    remaining_secs: 30,
                }],
                jobs: vec![HeldJob {
                    job: id("b"),
                    state: RunState::Running {
                        stage: "step_script".into(),
                        activity: None,
                        guest: None,
                    },
                    output_len: 8192,
                    finished: false,
                }],
            }),
            NodeJobMsg::OfferReply {
                reservation: id("a"),
                reply: OfferReply::Accepted { lease_secs: 90 },
            },
            NodeJobMsg::OfferReply {
                reservation: id("c"),
                reply: OfferReply::Refused {
                    reason: Refusal::Memory,
                    message: Some("6 GiB of 8 left".into()),
                },
            },
            NodeJobMsg::Lease {
                reservation: id("a"),
                state: LeaseState::Gone {
                    why: LeaseEnd::Started,
                },
            },
            NodeJobMsg::Job {
                job: id("b"),
                state: RunState::Accepted,
            },
            NodeJobMsg::Output {
                job: id("b"),
                offset: 0,
                data: crate::to_base64(b"$ cargo test\n"),
            },
            NodeJobMsg::Result {
                job: id("b"),
                result: JobResult {
                    failure: Some(FailureClass::Script),
                    exit_code: Some(101),
                    message: None,
                    output_len: 8192,
                    artifacts: vec![ArtifactOutcome {
                        name: "artifacts".into(),
                        artifact_type: "archive".into(),
                        state: UploadState::Skipped,
                    }],
                    usage: None,
                    events: Vec::new(),
                    egress: None,
                },
            },
            NodeJobMsg::Egress {
                job: id("b"),
                report: crate::egress::EgressReport {
                    revision: 3,
                    ..Default::default()
                },
            },
        ]
    }

    #[test]
    fn every_job_message_round_trips_in_the_session() {
        for msg in hub_messages() {
            let wrapped = HubMsg::Job(msg);
            let json = serde_json::to_string(&wrapped).unwrap();
            assert!(json.len() < crate::MAX_MESSAGE);
            assert_eq!(
                serde_json::from_str::<HubMsg>(&json).unwrap(),
                wrapped,
                "{json}"
            );
        }
        for msg in node_messages() {
            let wrapped = NodeMsg::Job(msg);
            let json = serde_json::to_string(&wrapped).unwrap();
            assert_eq!(
                serde_json::from_str::<NodeMsg>(&json).unwrap(),
                wrapped,
                "{json}"
            );
        }
    }

    #[test]
    fn job_messages_keep_their_wire_shape() {
        let offer = HubMsg::Job(hub_messages().remove(0));
        assert_eq!(
            serde_json::to_value(offer).unwrap(),
            json!({
                "type": "job",
                "kind": "offer",
                "reservation": id("a"),
                "envelope": {"mem_mib": 8192, "cpus": 4, "disk_bytes": 8u64 << 30},
                "lease_secs": 90,
            })
        );
        let refused = NodeMsg::Job(node_messages().remove(2));
        assert_eq!(
            serde_json::to_value(refused).unwrap(),
            json!({
                "type": "job",
                "kind": "offer_reply",
                "reservation": id("c"),
                "reply": {"state": "refused", "reason": "memory", "message": "6 GiB of 8 left"},
            })
        );
        let output = NodeMsg::Job(node_messages().remove(5));
        assert_eq!(
            serde_json::to_value(output).unwrap(),
            json!({
                "type": "job",
                "kind": "output",
                "job": id("b"),
                "offset": 0,
                "data": "JCBjYXJnbyB0ZXN0Cg==",
            })
        );
        let result = NodeMsg::Job(node_messages().remove(6));
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            json!({
                "type": "job",
                "kind": "result",
                "job": id("b"),
                "result": {
                    "failure": "script",
                    "exit_code": 101,
                    "output_len": 8192,
                    "artifacts": [{"name": "artifacts", "artifact_type": "archive", "state": "skipped"}],
                },
            })
        );
        let egress = NodeMsg::Job(node_messages().remove(7));
        assert_eq!(
            serde_json::to_value(egress).unwrap(),
            json!({
                "type": "job",
                "kind": "egress",
                "job": id("b"),
                "report": {"revision": 3},
            })
        );
        let start = serde_json::to_value(HubMsg::Job(hub_messages().remove(3))).unwrap();
        assert_eq!(start["kind"], "start");
        assert_eq!(start["spec"]["kind"], "gitlab_ci");
        assert!(start.get("registry").is_none());
        assert!(start.get("egress").is_none());
        let access = JobRegistry {
            registry_id: id("r"),
            token: "vkt_x.y".into(),
            expires_at: 1_700_000_000,
            grants: vec![crate::token::Grant {
                prefix: "ci-cache/gl/42/protected".into(),
                read: true,
                write: true,
                lock: false,
            }],
            cache_repo: Some("ci-cache/gl/42/protected".into()),
            pipeline_prefix: Some("ci-pipeline/gl/42/7".into()),
            areas: vec![],
            build_prefix: Some("ci-build/gl/42/protected/all".into()),
            media: Some(MediaToken {
                token: "vkt_m.n".into(),
                expires_at: 1_700_000_000,
            }),
            dirs: Vec::new(),
            space: None,
            artifacts: None,
        };
        let wire = json!({
            "registry_id": id("r"),
            "token": "vkt_x.y",
            "expires_at": 1_700_000_000,
            "grants": [{"prefix": "ci-cache/gl/42/protected", "read": true, "write": true}],
            "cache_repo": "ci-cache/gl/42/protected",
            "pipeline_prefix": "ci-pipeline/gl/42/7",
            "build_prefix": "ci-build/gl/42/protected/all",
            "media": {"token": "vkt_m.n", "expires_at": 1_700_000_000},
        });
        assert_eq!(serde_json::to_value(&access).unwrap(), wire);
        assert_eq!(serde_json::from_value::<JobRegistry>(wire).unwrap(), access);
        let bare = json!({"registry_id": id("r"), "token": "t", "expires_at": 1});
        let read: JobRegistry = serde_json::from_value(bare.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), bare);
        assert!(!format!("{access:?}").contains("vkt_"));
        // What the media token reads: the file store's by-digest repository, and the image
        // repositories under the same prefix.
        let media = crate::token::Grant {
            prefix: MEDIA_PREFIX.into(),
            read: true,
            write: false,
            lock: false,
        };
        assert!(crate::token::valid_prefix(MEDIA_PREFIX));
        assert!(media.allows_repo("files/sha256", crate::token::RepoRight::Read));
        assert!(!media.allows_repo("files/sha256", crate::token::RepoRight::Write));
        assert!(!media.allows_repo("files/win-media", crate::token::RepoRight::Read));
        assert!(media.allows_repo("sha256", crate::token::RepoRight::Read));
    }

    #[test]
    fn an_older_node_decodes_a_start_granting_directories() {
        /// [`JobStart`] as a node predating directory grants decodes it, field for field.
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        enum PriorJobMsg {
            Start(Box<PriorStart>),
        }
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct PriorStart {
            job: String,
            #[serde(default)]
            reservation: Option<String>,
            envelope: Envelope,
            spec: JobSpec,
            #[serde(default)]
            registry: Option<PriorRegistry>,
            #[serde(default)]
            egress: Option<HubEgress>,
        }
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct PriorRegistry {
            registry_id: String,
            token: String,
            expires_at: u64,
            #[serde(default)]
            grants: Vec<crate::token::Grant>,
            #[serde(default)]
            cache_repo: Option<String>,
            #[serde(default)]
            pipeline_prefix: Option<String>,
            #[serde(default)]
            areas: Vec<Area>,
            #[serde(default)]
            build_prefix: Option<String>,
            #[serde(default)]
            media: Option<MediaToken>,
        }
        let HubJobMsg::Start(mut start) = hub_messages().remove(3) else {
            panic!("not a start")
        };
        let dir = crate::token::DirGrant {
            dir: "release:ci/main/".into(),
            owned: Some(2),
            via: Some(crate::token::Via::Delegation),
            trust: vec![crate::token::Trust::Protected],
        };
        start.registry = Some(JobRegistry {
            registry_id: id("r"),
            token: "vkt_x.y".into(),
            expires_at: 1,
            grants: vec![crate::token::Grant {
                prefix: "p/gl/42".into(),
                read: true,
                ..crate::token::Grant::default()
            }],
            cache_repo: None,
            pipeline_prefix: None,
            areas: vec![],
            build_prefix: None,
            media: None,
            dirs: vec![dir.clone()],
            space: None,
            artifacts: None,
        });
        let wire = serde_json::to_value(HubMsg::Job(HubJobMsg::Start(start.clone()))).unwrap();
        assert_eq!(wire["registry"]["dirs"][0]["dir"], "release:ci/main/");
        let PriorJobMsg::Start(prior) = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!((&prior.job, &prior.spec), (&start.job, &start.spec));
        let registry = prior.registry.unwrap();
        assert_eq!(registry.grants, start.registry.as_ref().unwrap().grants);
        let HubMsg::Job(HubJobMsg::Start(read)) = serde_json::from_value(wire).unwrap() else {
            panic!("not a start")
        };
        assert_eq!(read.registry.unwrap().dirs, [dir]);
    }

    /// The hub's egress layer, pinned: a start without one reads as today's, and a phase of a
    /// kind from a later hub reads as one the node must refuse, never as unrestricted.
    #[test]
    fn a_start_carries_the_hubs_egress_layer() {
        use crate::egress::{DryRunRule, HubEgress, HubPhase};
        let HubJobMsg::Start(start) = hub_messages().remove(3) else {
            panic!("not a start")
        };
        let layer = HubEgress {
            rules: vec!["wab".into(), "wab-branches".into()],
            run: HubPhase::Allow {
                names: vec!["corp.example.com".into()],
                ips: vec!["10.10.140.49/32".into()],
            },
            build: HubPhase::Unrestricted,
            dry_run: vec![DryRunRule {
                rule: "wab-release".into(),
                run: HubPhase::Allow {
                    names: vec![],
                    ips: vec![],
                },
                build: HubPhase::Unrestricted,
            }],
        };
        let with = JobStart {
            egress: Some(layer.clone()),
            ..*start.clone()
        };
        let wire = serde_json::to_value(&with).unwrap();
        assert_eq!(
            wire["egress"],
            json!({
                "rules": ["wab", "wab-branches"],
                "run": {"kind": "allow", "names": ["corp.example.com"], "ips": ["10.10.140.49/32"]},
                "build": {"kind": "unrestricted"},
                "dry_run": [{
                    "rule": "wab-release",
                    "run": {"kind": "allow", "names": [], "ips": []},
                    "build": {"kind": "unrestricted"},
                }],
            })
        );
        assert_eq!(serde_json::from_value::<JobStart>(wire).unwrap(), with);
        assert_eq!(layer.check(), Ok(()));

        let mut old = serde_json::to_value(&*start).unwrap();
        assert_eq!(
            serde_json::from_value::<JobStart>(old.clone()).unwrap(),
            *start
        );
        old["egress"] = json!({"run": {"kind": "unrestricted"}, "build": {"kind": "quota"}});
        let later = serde_json::from_value::<JobStart>(old)
            .unwrap()
            .egress
            .unwrap();
        assert_eq!(later.build, HubPhase::Other);
        assert!(later.check().is_err());
    }

    #[test]
    fn reasons_and_ends_from_a_later_node_read_as_other() {
        let reply: OfferReply =
            serde_json::from_value(json!({"state": "refused", "reason": "gpu"})).unwrap();
        assert_eq!(
            reply,
            OfferReply::Refused {
                reason: Refusal::Other,
                message: None
            }
        );
        let end: LeaseEnd = serde_json::from_value(json!("preempted")).unwrap();
        assert_eq!(end, LeaseEnd::Other);
    }

    /// `ceiling`, `runner` and `concurrency` came after the first nodes: a hub that knows them
    /// reads them, and one that does not reads them as any later reason, `other`.
    #[test]
    fn later_refusals_read_as_themselves_and_as_other_before_them() {
        #[derive(Debug, PartialEq, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Before {
            Memory,
            #[serde(other)]
            Other,
        }
        for (reason, name) in [
            (Refusal::Ceiling, "ceiling"),
            (Refusal::Runner, "runner"),
            (Refusal::Concurrency, "concurrency"),
        ] {
            let refused = OfferReply::Refused {
                reason,
                message: None,
            };
            let wire = serde_json::to_value(&refused).unwrap();
            assert_eq!(wire, json!({"state": "refused", "reason": name}));
            assert_eq!(serde_json::from_value::<OfferReply>(wire).unwrap(), refused);
            assert_eq!(
                serde_json::from_value::<Before>(json!(name)).unwrap(),
                Before::Other
            );
        }
    }

    #[test]
    fn a_cancel_mode_from_a_later_peer_reads_as_other() {
        let mode: CancelMode = serde_json::from_value(json!("abort")).unwrap();
        assert_eq!(mode, CancelMode::Other);
    }

    #[test]
    fn an_output_chunk_fits_a_message() {
        let data = crate::to_base64(&vec![0xff; MAX_OUTPUT_CHUNK]);
        let msg = NodeMsg::Job(NodeJobMsg::Output {
            job: id("b"),
            offset: u64::MAX,
            data,
        });
        assert!(serde_json::to_string(&msg).unwrap().len() < crate::MAX_MESSAGE);
    }

    /// A stage's activity, as a node writes it and an older hub ignores it.
    #[test]
    fn an_activity_rides_its_stage() {
        let state = RunState::Running {
            stage: "prepare_executor".into(),
            activity: Some(Activity::Waiting {
                image: "docker/wab/Dockerfile#builder".into(),
                building: true,
                holder: Some("https://gitlab.example.com/g/p/-/jobs/1".into()),
            }),
            guest: Some(GuestSize {
                cpus: 8,
                mem_mib: 16384,
            }),
        };
        let value = serde_json::to_value(&state).unwrap();
        assert_eq!(
            value,
            json!({
                "state": "running",
                "stage": "prepare_executor",
                "activity": {
                    "kind": "waiting",
                    "image": "docker/wab/Dockerfile#builder",
                    "building": true,
                    "holder": "https://gitlab.example.com/g/p/-/jobs/1",
                },
                "guest": {"cpus": 8, "mem_mib": 16384},
            })
        );
        assert_eq!(serde_json::from_value::<RunState>(value).unwrap(), state);
        // A stage without one reads as before, and an activity from a later node as Other.
        let bare: RunState =
            serde_json::from_value(json!({"state": "running", "stage": "step_script"})).unwrap();
        assert_eq!(
            bare,
            RunState::Running {
                stage: "step_script".into(),
                activity: None,
                guest: None
            }
        );
        let later: Activity = serde_json::from_value(json!({"kind": "compiling"})).unwrap();
        assert_eq!(later, Activity::Other);
    }
}
