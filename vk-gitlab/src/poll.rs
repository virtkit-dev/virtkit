//! The poll loop: per configured runner, take jobs from GitLab only once the fleet has room
//! for them, hand them to the hub, and report their output and outcome back. The order is
//! `docs/gitlab-dispatch.md`, "Job flow"; the GitLab side is a port of the
//! job-taking half of gitlab-runner's `commands/multi.go` and of
//! `commands/health_helper.go`.
//!
//! Each runner runs `request_concurrency` request loops. A loop queues at the hub without
//! a local slot, then takes a slot and claims its grant before asking GitLab for a job.
//! It renews the reservation while the request is out; a request in flight is never aborted.
//! The relay reports whether the grant found a job, found none, failed, or was given up,
//! retrying a report the hub did not take until it does or no longer knows the admission.
//! An empty answer gives the slot and reservation back, so an idle loop holds neither. The
//! loops of a runner start at most one request per `check_interval` between them, as
//! gitlab-runner feeds each runner once per interval — except right after a job arrives
//! (unless `strict_check_interval`).
//!
//! A job is submitted on its reservation and committed to GitLab (`state=running`, the
//! second phase of `two_phase_job_commit`) once a node accepted it; one that cannot be
//! placed is failed as `runner_system_failure` without being committed. Its output is
//! copied byte for byte from the hub into the trace — the node masks and cuts it — and its
//! result is mapped onto GitLab's failure reasons before the job is settled with the hub.
//!
//! Each job is recorded in its runner's state file from the moment it is taken until it is
//! settled. On start, the recorded jobs of every runner resume before any runner requests a
//! job: they run whether or not `concurrent` and `limit` leave them a slot. New loops can
//! queue, but can fetch a job only after taking a slot.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::Instant;
use vk_hub_proto::client::AdmissionOutcome;
use vk_hub_proto::stamp;

use crate::api::{
    ClientOptions, GitLabClient, Info, JobCredentials, RetryPolicy, UpdateJobInfo, UpdateState,
};
use crate::backoff::{Backoff, hex, random_bytes};
use crate::config::{Config, RunnerConfig};
use crate::dispatch::{
    CancelMode, DispatchError, Dispatcher, ErrorKind, FailureClass, HubJobState, JobResult,
    JobSpec, JobView, QueueAnswer, Reservation, Submission,
};
use crate::failure::{FailureReason, FailureReasonMapper, JobState};
use crate::job::Job;
use crate::relay::Enrollment;
use crate::runners::{Change, Runners};
use crate::secret::Secret;
use crate::session::Status;
use crate::spec::{self, SpecContext};
use crate::state::{JobRecord, Phase, StateFile};
use crate::trace::{JobTrace, TraceSettings};
use vk_hub_proto::gitlab::RunnerState;

/// gitlab-runner's `ExitCodeUnsupportedOptions`.
const EXIT_CODE_UNSUPPORTED_OPTIONS: i32 = 3;
const UNHEALTHY_BACKOFF_INITIAL: Duration = Duration::from_secs(30);

const ANSI_BOLD_RED: &str = "\x1b[31;1m";
const ANSI_RESET: &str = "\x1b[0;m";

/// An error line as gitlab-runner's build logger writes one, stamped at `stamped_at`, if given.
fn error_line(msg: &str, stamped_at: Option<SystemTime>) -> Vec<u8> {
    let line = format!("{ANSI_BOLD_RED}ERROR: {msg}{ANSI_RESET}\n");
    match stamped_at {
        Some(now) => stamp::own_lines(line.as_bytes(), now),
        None => line.into_bytes(),
    }
}

/// A hub `request_id`: 16 random bytes, hex.
fn new_request_id() -> String {
    hex(&random_bytes::<16>())
}

/// Stops the poll loop. Dropping it aborts the loop and its running jobs, as
/// [`abort`](Self::abort) does.
#[derive(Debug)]
pub struct ShutdownHandle {
    stop: watch::Sender<bool>,
    abort: watch::Sender<bool>,
    /// Set by [`stop`](Self::stop) and [`abort`](Self::abort), not by
    /// [`stop_requests`](Self::stop_requests).
    stopping: AtomicBool,
    /// Set once every request loop has ended.
    requests_ended: watch::Receiver<bool>,
    /// Jobs GitLab handed out that no state file holds yet.
    unrecorded: watch::Receiver<usize>,
}

/// What the loop and its jobs watch.
#[derive(Debug, Clone)]
pub struct Shutdown {
    stop: watch::Receiver<bool>,
    abort: watch::Receiver<bool>,
    requests_ended: Arc<watch::Sender<bool>>,
    unrecorded: Arc<watch::Sender<usize>>,
}

impl ShutdownHandle {
    pub fn new() -> (Self, Shutdown) {
        let (stop_tx, stop) = watch::channel(false);
        let (abort_tx, abort) = watch::channel(false);
        let (ended_tx, requests_ended) = watch::channel(false);
        let (unrecorded_tx, unrecorded) = watch::channel(0);
        (
            Self {
                stop: stop_tx,
                abort: abort_tx,
                stopping: AtomicBool::new(false),
                requests_ended,
                unrecorded,
            },
            Shutdown {
                stop,
                abort,
                requests_ended: Arc::new(ended_tx),
                unrecorded: Arc::new(unrecorded_tx),
            },
        )
    }

    /// Requests no more jobs; running jobs carry on, and the loop ends with them.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.stop.send_replace(true);
    }

    /// Requests no more jobs, to restart the relay on another binary rather than to stop it:
    /// it does not set [`stopping`](Self::stopping). The loop still ends once its running jobs do.
    pub fn stop_requests(&self) {
        self.stop.send_replace(true);
    }

    /// Whether the relay is stopping: [`stop`](Self::stop) or [`abort`](Self::abort) was
    /// called.
    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Waits, after [`stop`](Self::stop) or [`stop_requests`](Self::stop_requests), until every
    /// request loop has ended and every job they took is in its runner's state file or has
    /// ended: every job the relay holds then survives a restart.
    pub async fn requests_ended(&self) {
        let (mut ended, mut unrecorded) = (self.requests_ended.clone(), self.unrecorded.clone());
        // An error only once the loop is gone, which ends its requests and jobs too.
        let _ = ended.wait_for(|v| *v).await;
        let _ = unrecorded.wait_for(|n| *n == 0).await;
    }

    /// Requests no more jobs and aborts the running ones, reporting them as interrupted.
    pub fn abort(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.stop.send_replace(true);
        self.abort.send_replace(true);
    }
}

async fn wait_true(rx: &mut watch::Receiver<bool>) {
    // A dropped sender means the handle is gone: treat it as set.
    let _ = rx.wait_for(|v| *v).await;
}

/// What ends a runner's job requests: the relay's stop, or the runner's removal.
struct Stop {
    relay: watch::Receiver<bool>,
    runner: watch::Receiver<bool>,
}

impl Stop {
    fn new<D>(shared: &Shared<D>, runner: &Runner) -> Self {
        Self {
            relay: shared.shutdown.stop.clone(),
            runner: runner.stop.subscribe(),
        }
    }

    async fn wait(&mut self) {
        tokio::select! {
            () = wait_true(&mut self.relay) => {}
            () = wait_true(&mut self.runner) => {}
        }
    }

    fn stopped(&self) -> bool {
        *self.relay.borrow() || *self.runner.borrow()
    }
}

impl Shutdown {
    /// Whether job requests were stopped, by [`ShutdownHandle::stop`],
    /// [`stop_requests`](ShutdownHandle::stop_requests) or [`abort`](ShutdownHandle::abort).
    fn requests_stopped(&self) -> bool {
        *self.stop.borrow()
    }
}

/// The hub-side timings of `docs/gitlab-dispatch.md`, as vk-gitlab sets them.
#[derive(Debug, Clone)]
pub struct HubTimings {
    /// A reservation's lease, renewed every third of it while a job request is out.
    pub lease: Duration,
    /// The longest a wait for a ticket's grant, a job's next view or more of its output
    /// lasts without a notice from the hub, before it fetches anyway.
    pub wait: Duration,
    /// How long the hub may take to place a job whose reservation was lost.
    pub place_within: Duration,
    /// The pause after a hub call failed without saying when to retry.
    pub retry_pause: Duration,
    /// How long a job aborted by GitLab, or by the runner's shutdown, is followed until the
    /// hub reports it ended.
    pub settle_wait: Duration,
}

impl Default for HubTimings {
    fn default() -> Self {
        Self {
            lease: Duration::from_secs(90),
            wait: Duration::from_secs(60),
            place_within: Duration::from_secs(300),
            retry_pause: Duration::from_secs(1),
            settle_wait: Duration::from_secs(300),
        }
    }
}

/// Settings of the loop that are not in the configuration file.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// Base timings of each job's log reporter; the runner's retry limit overrides its.
    pub trace: TraceSettings,
    pub retry: RetryPolicy,
    pub hub: HubTimings,
    /// How often a running job's acknowledged trace offset is written to the state file at
    /// most; a resumed job whose offset lags is corrected by GitLab's 416.
    pub trace_offset_interval: Duration,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            trace: TraceSettings::default(),
            retry: RetryPolicy::default(),
            hub: HubTimings::default(),
            trace_offset_interval: Duration::from_secs(10),
        }
    }
}

/// The longest pause between retries of a hub call that keeps failing.
const HUB_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Paces the retries of a hub call that keeps failing: the hub's `retry_after`, else a
/// backoff from `retry_pause` up to [`HUB_ERROR_BACKOFF_MAX`]. A relay the hub refuses is an
/// error, not a warning: nothing works until it is enrolled again.
struct HubErrors {
    backoff: Backoff,
}

impl HubErrors {
    fn new(hub: &HubTimings) -> Self {
        Self {
            backoff: Backoff::new(
                hub.retry_pause,
                HUB_ERROR_BACKOFF_MAX.max(hub.retry_pause),
                2.0,
                true,
            ),
        }
    }

    fn ok(&mut self) {
        self.backoff.reset();
    }

    /// Logs `e` and returns how long to wait before trying again.
    fn failed(&mut self, hub_job: &str, what: &str, e: &DispatchError) -> Duration {
        if matches!(e.kind, ErrorKind::Unauthorized | ErrorKind::Forbidden) {
            log::error!(hub_job = hub_job, error = e.to_string().as_str(); "{what} failed: the hub refuses this relay");
        } else {
            log::warn!(hub_job = hub_job, error = e.to_string().as_str(); "{what} failed");
        }
        self.pause(e)
    }

    /// Returns the retry delay after `e` without logging.
    fn pause(&mut self, e: &DispatchError) -> Duration {
        e.retry_after.unwrap_or_else(|| self.backoff.next_delay())
    }
}

/// The most admission outcomes a runner keeps for the hub; past it, the oldest is dropped,
/// and the hub reclaims its admission once a heartbeat no longer lists it.
const MAX_PENDING_OUTCOMES: usize = vk_hub_proto::gitlab::MAX_ADMISSIONS;

/// The admission outcomes a runner has yet to get to the hub, oldest first, at most one per
/// admission: its latest, which is what the hub must end up with. Held in memory, across
/// sessions; a restarted relay reconciles its admissions through its heartbeats instead.
#[derive(Default)]
struct Outcomes {
    pending: Mutex<std::collections::VecDeque<(String, AdmissionOutcome)>>,
    added: Notify,
}

impl Outcomes {
    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::VecDeque<(String, AdmissionOutcome)>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues `outcome` for admission `id`, in place of one still queued for it.
    fn push(&self, runner: &str, id: &str, outcome: AdmissionOutcome) {
        let mut pending = self.lock();
        if let Some(slot) = pending.iter_mut().find(|(a, _)| a == id) {
            slot.1 = outcome;
        } else {
            if pending.len() >= MAX_PENDING_OUTCOMES
                && let Some((dropped, _)) = pending.pop_front()
            {
                log::warn!(runner = runner, admission = dropped.as_str(); "Too many admission outcomes the hub has not taken; dropping the oldest");
            }
            pending.push_back((id.to_owned(), outcome));
        }
        drop(pending);
        self.added.notify_one();
    }

    /// Forgets `delivered` unless a later outcome replaced it meanwhile.
    fn delivered(&self, delivered: &(String, AdmissionOutcome)) {
        let mut pending = self.lock();
        if let Some(at) = pending.iter().position(|p| p == delivered) {
            pending.remove(at);
        }
    }

    /// Moves `failed` behind the others, so one the hub keeps refusing holds none up.
    fn requeue(&self, failed: &(String, AdmissionOutcome)) {
        let mut pending = self.lock();
        if let Some(at) = pending.iter().position(|p| p == failed)
            && let Some(p) = pending.remove(at)
        {
            pending.push_back(p);
        }
    }

    /// Whether every outcome reached the hub, or was given up.
    fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

/// Delivers `runner`'s admission outcomes to the hub, oldest first, until the task is
/// aborted: each until the hub takes it, answers that it knows no such admission (404,
/// 410), refuses it as conflicting with the admission's state (409), or refuses it as
/// malformed. A failure is retried after a backoff.
async fn deliver_outcomes<D: Dispatcher>(shared: Arc<Shared<D>>, runner: Arc<Runner>) {
    let name = runner.cfg.name.as_str();
    let hub = &shared.options.hub;
    let mut backoff = Backoff::new(
        hub.retry_pause,
        HUB_ERROR_BACKOFF_MAX.max(hub.retry_pause),
        2.0,
        true,
    );
    loop {
        let next = runner.outcomes.lock().front().cloned();
        let Some(next) = next else {
            runner.outcomes.added.notified().await;
            continue;
        };
        let (id, outcome) = (next.0.as_str(), next.1);
        match shared.dispatcher.outcome(id, outcome).await {
            Ok(()) => {
                backoff.reset();
                runner.outcomes.delivered(&next);
            }
            Err(e) if matches!(e.kind, ErrorKind::NotFound | ErrorKind::ReservationGone) => {
                log::info!(runner = name, admission = id, error = e.to_string().as_str(); "The hub no longer knows the admission; its outcome is dropped");
                runner.outcomes.delivered(&next);
            }
            Err(e) if e.kind == ErrorKind::Conflict => {
                log::warn!(runner = name, admission = id, error = e.to_string().as_str(); "The hub refused the admission outcome as conflicting with its state; dropping it");
                runner.outcomes.delivered(&next);
            }
            Err(e) if e.kind == ErrorKind::Invalid => {
                log::error!(runner = name, admission = id, error = e.to_string().as_str(); "The hub refused the admission outcome as malformed; dropping it");
                runner.outcomes.delivered(&next);
            }
            Err(e) => {
                log::warn!(runner = name, admission = id, error = e.to_string().as_str(); "Reporting the admission outcome failed; reporting it again");
                runner.outcomes.requeue(&next);
                tokio::time::sleep(e.retry_after.unwrap_or_else(|| backoff.next_delay())).await;
            }
        }
    }
}

/// Port of gitlab-runner's `healthHelper`, for one runner.
struct Health {
    failures: u32,
    limit: u32,
    interval: Duration,
    backoff: Backoff,
    disabled_until: Option<Instant>,
}

impl Health {
    fn new(cfg: &RunnerConfig) -> Self {
        let interval = cfg.unhealthy_interval();
        Self {
            failures: 0,
            limit: cfg.unhealthy_requests_limit(),
            interval,
            backoff: Backoff::new(UNHEALTHY_BACKOFF_INITIAL, interval, 2.0, true),
            disabled_until: None,
        }
    }

    /// `None` when the runner may request now, else how long to wait.
    fn check(&mut self, runner: &str) -> Option<Duration> {
        if self.failures < self.limit || self.interval.is_zero() {
            return None;
        }
        if let Some(until) = self.disabled_until {
            let now = Instant::now();
            if now < until {
                return Some(until - now);
            }
        }
        log::warn!(
            runner = runner,
            unhealthy_requests = self.failures,
            unhealthy_requests_limit = self.limit,
            unhealthy_attempt = self.backoff.attempt();
            "Runner is not healthy, but check for a new job will be forced!"
        );
        self.failures = self.limit.saturating_sub(1);
        None
    }

    fn mark(&mut self, healthy: bool, runner: &str) {
        if healthy {
            self.failures = 0;
            self.backoff.reset();
            self.disabled_until = None;
            return;
        }
        self.failures = self.failures.saturating_add(1);
        let now = Instant::now();
        if self.failures < self.limit || self.disabled_until.is_some_and(|u| now < u) {
            return;
        }
        if self.interval.is_zero() {
            return;
        }
        let pause = self.backoff.next_delay();
        self.disabled_until = Some(now + pause);
        log::warn!(
            runner = runner,
            unhealthy_requests = self.failures,
            unhealthy_requests_limit = self.limit,
            disabled_for_s = pause.as_secs_f64();
            "Runner is not healthy and will be disabled for a while"
        );
    }
}

/// State shared by every runner.
struct Shared<D> {
    dispatcher: Arc<D>,
    /// The enrolled hub URL, used when a job refusal has no UI link.
    hub: String,
    /// The server's status the hub sent, and what the runners are doing.
    status: Arc<Status>,
    concurrent: Arc<Semaphore>,
    /// Signalled when a job ends, freeing a slot.
    job_done: Notify,
    running_jobs: AtomicUsize,
    shutdown: Shutdown,
    options: RunOptions,
}

impl<D> Shared<D> {
    /// Runs a hub call to its end, or, once the runner aborts its jobs, for at most
    /// `settle_wait` more: a hub that does not answer must not hold the shutdown up.
    async fn bounded<T>(
        &self,
        call: impl Future<Output = Result<T, DispatchError>>,
    ) -> Result<T, DispatchError> {
        let mut call = std::pin::pin!(call);
        let mut abort = self.shutdown.abort.clone();
        tokio::select! {
            r = &mut call => return r,
            () = wait_true(&mut abort) => {}
        }
        tokio::time::timeout(self.options.hub.settle_wait, call)
            .await
            .unwrap_or_else(|_| {
                Err(DispatchError::new(
                    ErrorKind::Transport,
                    "the hub did not answer before the shutdown deadline",
                ))
            })
    }
}

struct Runner {
    cfg: RunnerConfig,
    client: Arc<GitLabClient>,
    check_interval: Duration,
    limit: Option<Arc<Semaphore>>,
    health: Mutex<Health>,
    /// When the next request may start: the runner's share of `check_interval`.
    next_poll: Mutex<Instant>,
    /// The jobs this runner has taken and not yet settled.
    state: Arc<StateFile>,
    /// The runner ID `/runners/verify` returned (the spec's `job.runner_id`).
    runner_id: AtomicU64,
    /// Where the runner's state is reported.
    status: Arc<Status>,
    /// The GitLab server's URL, as configured: jobs' `CI_SERVER_URL`.
    server_url: String,
    /// The CA bundle GitLab is verified against, passed to jobs (`CI_SERVER_TLS_CA_FILE`).
    server_ca_pem: Option<String>,
    /// What came of its admissions, on the way to the hub.
    outcomes: Outcomes,
    /// Set when the runner is removed: its job requests end.
    stop: watch::Sender<bool>,
    /// Set once its job requests have ended, or when it makes none.
    requests_ended: watch::Sender<bool>,
}

impl Runner {
    /// Claims the next request start; returns how long to wait for it.
    fn claim_poll(&self) -> Duration {
        let now = Instant::now();
        let Ok(mut next) = self.next_poll.lock() else {
            return self.check_interval;
        };
        let start = (*next).max(now);
        *next = start + self.check_interval;
        start - now
    }

    /// Lets the next request start at once.
    fn poll_now(&self) {
        if let Ok(mut next) = self.next_poll.lock() {
            *next = Instant::now();
        }
    }

    /// Checks the token with GitLab (`/runners/verify`), recording the runner's ID and
    /// warning ahead of the token's expiry.
    async fn verify(&self) -> Verified {
        let name = self.cfg.name.as_str();
        let verified = match self.client.verify().await {
            Ok(Some(v)) => {
                self.runner_id
                    .store(u64::try_from(v.id).unwrap_or(0), Ordering::Relaxed);
                if let Some(at) = &v.token_expires_at {
                    warn_token_expiry(name, at, std::time::SystemTime::now());
                }
                Verified::Valid
            }
            Ok(None) => Verified::Refused,
            Err(e) => {
                log::warn!(runner = name, error = e.to_string().as_str(); "Verifying the runner failed; trying again later");
                Verified::Unknown
            }
        };
        self.status.set_spki(self.client.spki_sha256());
        let runner_id = self.runner_id.load(Ordering::Relaxed);
        self.status.runner(name, |r| {
            r.last_answer = self.client.last_answer();
            if verified != Verified::Unknown {
                r.runner.verified = verified == Verified::Valid;
            }
            r.runner.runner_id = (runner_id > 0).then_some(runner_id);
            if verified == Verified::Refused {
                r.state = RunnerState::TokenRefused;
                r.message = Some("GitLab refuses the runner's token".to_owned());
            } else if r.state == RunnerState::TokenRefused {
                r.state = RunnerState::Polling;
                r.message = None;
            }
        });
        verified
    }

    /// Queues what came of admission `id` for the hub; [`deliver_outcomes`] sends it.
    fn report_outcome(&self, id: &str, outcome: AdmissionOutcome) {
        self.outcomes.push(&self.cfg.name, id, outcome);
    }

    /// Reports what the runner is doing.
    fn report(&self, state: RunnerState, message: Option<String>) {
        self.status.runner(&self.cfg.name, |r| {
            r.state = state;
            r.message = message;
        });
    }

    /// The runner ID for a job's spec (`CI_RUNNER_ID`); verified again while unknown, and 0
    /// if it still is.
    async fn runner_id(&self) -> u64 {
        match self.runner_id.load(Ordering::Relaxed) {
            0 => {
                self.verify().await;
                self.runner_id.load(Ordering::Relaxed)
            }
            id => id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verified {
    Valid,
    Refused,
    Unknown,
}

/// How long ahead of a runner token's expiry vk-gitlab starts warning about it.
const TOKEN_EXPIRY_WARNING: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How often a running runner's token is verified again, for the expiry warning.
const REVERIFY_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// The longest wait between verifies GitLab gave no answer to.
const UNVERIFIED_RETRY_MAX: Duration = Duration::from_secs(5 * 60);

/// Verifies the runner's token every [`REVERIFY_INTERVAL`] until the loop stops, and sooner,
/// backing off up to [`UNVERIFIED_RETRY_MAX`], while GitLab gave no answer: the hub refuses an
/// unverified runner's requests. `last` is how the latest verify went.
async fn reverify<D>(shared: Arc<Shared<D>>, runner: Arc<Runner>, mut last: Verified) {
    let mut stop = Stop::new(&shared, &runner);
    let mut retry = Backoff::new(
        runner.check_interval.min(UNVERIFIED_RETRY_MAX),
        UNVERIFIED_RETRY_MAX,
        2.0,
        true,
    );
    loop {
        let wait = if last == Verified::Unknown {
            retry.next_delay()
        } else {
            retry.reset();
            REVERIFY_INTERVAL
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = stop.wait() => return,
        }
        last = runner.verify().await;
        if last == Verified::Refused {
            log::error!(runner = runner.cfg.name.as_str(); "GitLab refuses the runner's token");
        }
    }
}

/// Warns when the runner token expires within [`TOKEN_EXPIRY_WARNING`] or has expired:
/// vk-gitlab does not rotate tokens, and GitLab refuses an expired one. `at` is GitLab's
/// `token_expires_at` (RFC 3339, UTC); GitLab sends year 1 for a token that never expires.
fn warn_token_expiry(runner: &str, at: &str, now: std::time::SystemTime) {
    let Some(expires) = parse_utc(at) else {
        return;
    };
    let Ok(now) = now.duration_since(std::time::UNIX_EPOCH) else {
        return;
    };
    let now = now.as_secs() as i64;
    if expires <= now {
        log::error!(runner = runner, token_expires_at = at; "The runner token has expired; replace it");
    } else if expires - now <= TOKEN_EXPIRY_WARNING.as_secs() as i64 {
        log::warn!(runner = runner, token_expires_at = at; "The runner token expires soon; replace it before then");
    }
}

/// Seconds since the Unix epoch of an RFC 3339 UTC time (`2026-10-16T13:25:59Z`, fractions
/// ignored); `None` for anything else, and for year 1 and earlier.
fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return None;
    }
    if b[16] != b':' || !s.ends_with('Z') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if y <= 1 || !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// The runner's identity as sent to GitLab.
pub fn runner_info() -> Info {
    Info::this_runner()
}

/// Builds the API client for one configured runner of the GitLab server at `url`.
pub fn client_for(
    url: &str,
    cfg: &RunnerConfig,
    system_id: &str,
    info: Info,
    retry: RetryPolicy,
) -> Result<GitLabClient> {
    GitLabClient::new(ClientOptions {
        url: url.to_owned(),
        token: cfg.token().clone(),
        tls_ca_file: cfg.tls_ca_file.clone(),
        tls_cert_file: cfg.tls_cert_file.clone(),
        tls_key_file: cfg.tls_key_file.clone(),
        system_id: system_id.to_owned(),
        info,
        retry,
    })
    .with_context(|| format!("runner {:?}", cfg.name))
}

/// Open and validate every runner's state before reporting held jobs to the hub.
pub struct PreparedState {
    status: Arc<Status>,
    relay_id: String,
    files: Vec<(String, StateFile)>,
    runners: Option<(Arc<Runners>, mpsc::UnboundedReceiver<Change>)>,
}

impl PreparedState {
    /// Take runners added and removed at run time from `changes`, as `runners` makes them.
    pub fn with_runners(
        mut self,
        runners: Arc<Runners>,
        changes: mpsc::UnboundedReceiver<Change>,
    ) -> Self {
        self.runners = Some((runners, changes));
        self
    }
}

pub fn prepare_state(
    config: &Config,
    relay_id: &str,
    status: Arc<Status>,
) -> Result<PreparedState> {
    let state_dir = config
        .state_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(crate::config::DEFAULT_STATE_DIR));
    let mut files = Vec::with_capacity(config.runners.len());
    for runner in &config.runners {
        let file = open_state(&state_dir, &runner.name, relay_id)?;
        let records = file.records();
        status.runner(&runner.name, |r| {
            r.jobs = u32::try_from(records.len()).unwrap_or(u32::MAX);
            r.job_admissions = records.iter().filter_map(|j| j.admission.clone()).collect();
        });
        files.push((runner.name.clone(), file));
    }
    warn_unowned_state_files(&state_dir, &config.runners);
    Ok(PreparedState {
        status,
        relay_id: relay_id.to_owned(),
        files,
        runners: None,
    })
}

/// Runner `name`'s state file in `state_dir`, checked to be the relay's.
fn open_state(state_dir: &std::path::Path, name: &str, relay_id: &str) -> Result<StateFile> {
    let file = StateFile::open(&state_dir.join(format!("{name}.json")))?;
    check_relay(&file, relay_id)?;
    Ok(file)
}

/// Polls every configured runner until `shutdown` stops it and the running jobs end, its jobs
/// submitted as the relay `relay` enrolled. A runner asks GitLab for jobs only while `status`
/// says the hub approved the server; the jobs it already holds run either way. Runners the hub
/// adds start as they come; one it removes stops asking for jobs, and goes once its jobs end.
pub async fn run<D: Dispatcher>(
    config: &Config,
    system_id: &str,
    relay: &Enrollment,
    prepared: PreparedState,
    dispatcher: Arc<D>,
    options: RunOptions,
    shutdown: Shutdown,
) -> Result<()> {
    let PreparedState {
        status,
        relay_id,
        files,
        runners: control,
    } = prepared;
    if relay_id != relay.relay_id
        || files.len() != config.runners.len()
        || files
            .iter()
            .zip(&config.runners)
            .any(|((name, _), cfg)| name != &cfg.name)
    {
        anyhow::bail!("prepared runner state does not match the configuration");
    }
    let shared = Arc::new(Shared {
        dispatcher,
        hub: relay.hub.clone(),
        status: Arc::clone(&status),
        concurrent: Arc::new(Semaphore::new(config.concurrent)),
        job_done: Notify::new(),
        running_jobs: AtomicUsize::new(0),
        shutdown,
        options,
    });
    let state_dir = config
        .state_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from(crate::config::DEFAULT_STATE_DIR));
    // Every runner is built before any loop starts: a bad one fails the whole run.
    let mut runners = Vec::with_capacity(config.runners.len());
    for (cfg, (_, state)) in config.runners.iter().zip(files) {
        runners.push(build_runner(config, system_id, &shared, cfg, state)?);
    }
    let (registry, mut changes) = match control {
        Some((registry, changes)) => (Some(registry), Some(changes)),
        None => (None, None),
    };
    // Every runner's outcomes, its resumed jobs' included, reach the hub until the loop ends.
    let mut delivering = tokio::task::JoinSet::new();
    let mut delivery = std::collections::HashMap::new();
    for runner in &runners {
        let task = delivering.spawn(deliver_outcomes(Arc::clone(&shared), Arc::clone(runner)));
        delivery.insert(runner.cfg.name.clone(), task);
    }
    let mut delivered = runners.clone();
    // Every runner but those removed already, which a removal can find.
    let mut by_name: std::collections::HashMap<String, Arc<Runner>> = runners
        .iter()
        .filter(|r| !r.cfg.hub.as_ref().is_some_and(|h| h.removed))
        .map(|r| (r.cfg.name.clone(), Arc::clone(r)))
        .collect();
    // Jobs from before a restart come first, every runner's: they are taken already, and
    // hold their slots ahead of any new request.
    let mut requesting = Vec::with_capacity(runners.len());
    let mut draining = tokio::task::JoinSet::new();
    for runner in runners {
        let name = runner.cfg.name.as_str();
        // A refused token stops the runner's requests; any other failure is retried until
        // GitLab answers. Its recorded jobs resume either way: their job tokens are their own.
        let verified = runner.verify().await;
        let refused = verified == Verified::Refused;
        if refused {
            log::error!(runner = name; "GitLab refuses the runner's token; the runner requests no jobs");
        }
        for rec in runner.state.records() {
            log::info!(runner = name, job = rec.gitlab_job, phase = format!("{:?}", rec.phase).as_str(); "Resuming a job from the state file");
            let mut running = RunningJob::new(Arc::clone(&shared), acquire_slots(&shared, &runner));
            let (shared2, runner2) = (Arc::clone(&shared), Arc::clone(&runner));
            tokio::spawn(async move {
                let resumed = drive(&shared2, &runner2, rec, true);
                running.hold_slots_while(&runner2, resumed).await;
            });
        }
        if runner.cfg.hub.as_ref().is_some_and(|h| h.removed) {
            // Removed: it resumes its jobs, and goes once they end.
            runner.requests_ended.send_replace(true);
            if let Some(registry) = &registry {
                draining.spawn(drain(Arc::clone(&shared), runner, Arc::clone(registry)));
            }
        } else if refused {
            runner.requests_ended.send_replace(true);
        } else {
            requesting.push((runner, verified));
        }
    }
    let mut workers = tokio::task::JoinSet::new();
    for (runner, verified) in requesting {
        workers.spawn(request(Arc::clone(&shared), runner, verified));
    }
    let mut stop = shared.shutdown.stop.clone();
    loop {
        if shared.shutdown.requests_stopped() && workers.is_empty() {
            break;
        }
        tokio::select! {
            Some(_) = workers.join_next(), if !workers.is_empty() => {}
            Some(drained) = draining.join_next(), if !draining.is_empty() => {
                // Gone: its outcomes delivered, nothing of it is kept.
                if let Ok(Some(name)) = drained {
                    if let Some(task) = delivery.remove(&name) {
                        task.abort();
                    }
                    delivered.retain(|r| r.cfg.name != name);
                }
            }
            () = wait_true(&mut stop), if !*stop.borrow() => {}
            change = next_change(&mut changes) => match change {
                Some(Change::Start(cfg)) => {
                    if shared.shutdown.requests_stopped() {
                        // Its file is kept: the next start runs it.
                        continue;
                    }
                    let built = open_state(&state_dir, &cfg.name, &relay_id)
                        .and_then(|state| build_runner(config, system_id, &shared, &cfg, state));
                    let runner = match built {
                        Ok(r) => r,
                        Err(e) => {
                            log::error!(runner = cfg.name.as_str(), error = format!("{e:#}").as_str(); "Starting the runner added on the hub failed; it starts with the relay's next start");
                            continue;
                        }
                    };
                    let task = delivering.spawn(deliver_outcomes(Arc::clone(&shared), Arc::clone(&runner)));
                    delivery.insert(cfg.name.clone(), task);
                    delivered.push(Arc::clone(&runner));
                    by_name.insert(cfg.name.clone(), Arc::clone(&runner));
                    // Verified as it was added.
                    workers.spawn(request(Arc::clone(&shared), runner, Verified::Valid));
                }
                Some(Change::Remove(name)) => {
                    let Some(runner) = by_name.remove(&name) else {
                        continue;
                    };
                    runner.stop.send_replace(true);
                    if let Some(registry) = &registry {
                        draining.spawn(drain(Arc::clone(&shared), runner, Arc::clone(registry)));
                    }
                }
                None => changes = None,
            },
        }
    }
    shared.shutdown.requests_ended.send_replace(true);
    log::info!(jobs = shared.running_jobs.load(Ordering::SeqCst); "Stopped requesting jobs; waiting for running jobs");
    loop {
        let done = shared.job_done.notified();
        if shared.running_jobs.load(Ordering::SeqCst) == 0 {
            break;
        }
        done.await;
    }
    // A removed runner whose last job just ended goes now; any other, on the next start.
    let _ = tokio::time::timeout(shared.options.hub.retry_pause, async {
        while draining.join_next().await.is_some() {}
    })
    .await;
    draining.abort_all();
    // The outcomes still on their way get the shutdown's grace; any left, the hub reclaims
    // from the next session's heartbeats.
    let flushed = tokio::time::timeout(shared.options.hub.settle_wait, async {
        while delivered.iter().any(|r| !r.outcomes.is_empty()) {
            tokio::time::sleep(shared.options.hub.retry_pause).await;
        }
    })
    .await;
    if flushed.is_err() {
        log::warn!("Stopped with admission outcomes the hub has not taken");
    }
    delivering.abort_all();
    Ok(())
}

/// The next change to the runners, or never once there are none to come.
async fn next_change(changes: &mut Option<mpsc::UnboundedReceiver<Change>>) -> Option<Change> {
    match changes {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Runner `cfg`, its jobs in `state`, ready to start.
fn build_runner<D>(
    config: &Config,
    system_id: &str,
    shared: &Shared<D>,
    cfg: &RunnerConfig,
    state: StateFile,
) -> Result<Arc<Runner>> {
    let client = client_for(
        config.gitlab_url(),
        cfg,
        system_id,
        runner_info(),
        shared.options.retry.clone(),
    )?;
    let server_ca_pem = match &cfg.tls_ca_file {
        Some(f) => Some(
            std::fs::read_to_string(f)
                .with_context(|| format!("runner {:?}: reading {}", cfg.name, f.display()))?,
        ),
        None => None,
    };
    Ok(Arc::new(Runner {
        cfg: cfg.clone(),
        client: Arc::new(client),
        check_interval: config.runner_check_interval(cfg),
        limit: (cfg.limit > 0).then(|| Arc::new(Semaphore::new(cfg.limit))),
        health: Mutex::new(Health::new(cfg)),
        next_poll: Mutex::new(Instant::now()),
        state: Arc::new(state),
        // A runner added on the hub has its ID from its file, until a verify gives one.
        runner_id: AtomicU64::new(cfg.hub.as_ref().map_or(0, |h| h.runner_id)),
        status: Arc::clone(&shared.status),
        server_url: config.gitlab_url().to_owned(),
        server_ca_pem,
        outcomes: Outcomes::default(),
        stop: watch::channel(false).0,
        requests_ended: watch::channel(false).0,
    }))
}

/// Run `runner`'s request loops, and its token's daily verify, until it is stopped or
/// removed. `verified` is how its latest verify went.
async fn request<D: Dispatcher>(shared: Arc<Shared<D>>, runner: Arc<Runner>, verified: Verified) {
    let cfg = &runner.cfg;
    log::info!(
        runner = cfg.name.as_str(),
        token = cfg.token().short().as_str(),
        url = runner.server_url.as_str(),
        request_concurrency = cfg.request_concurrency();
        "Starting runner"
    );
    let mut loops = tokio::task::JoinSet::new();
    for _ in 0..cfg.request_concurrency() {
        loops.spawn(request_loop(Arc::clone(&shared), Arc::clone(&runner)));
    }
    loops.spawn(reverify(Arc::clone(&shared), Arc::clone(&runner), verified));
    while loops.join_next().await.is_some() {}
    runner.requests_ended.send_replace(true);
}

/// Once removed `runner`'s job requests have ended, its state file holds no job and its
/// admission outcomes reached the hub (or the shutdown's grace ran out), have `registry`
/// delete its files. Its name once gone.
async fn drain<D>(
    shared: Arc<Shared<D>>,
    runner: Arc<Runner>,
    registry: Arc<Runners>,
) -> Option<String> {
    let _ = runner.requests_ended.subscribe().wait_for(|e| *e).await;
    let mut unrecorded = shared.shutdown.unrecorded.subscribe();
    loop {
        let done = shared.job_done.notified();
        if runner.state.is_empty() && *unrecorded.borrow_and_update() == 0 {
            break;
        }
        tokio::select! {
            () = done => {}
            _ = unrecorded.changed() => {}
            () = tokio::time::sleep(DRAIN_CHECK) => {}
        }
    }
    let _ = tokio::time::timeout(shared.options.hub.settle_wait, async {
        while !runner.outcomes.is_empty() {
            tokio::time::sleep(shared.options.hub.retry_pause).await;
        }
    })
    .await;
    registry
        .drained(&runner.cfg.name)
        .then(|| runner.cfg.name.clone())
}

/// How often a removed runner's state file is checked for its last job, besides each job's
/// end.
const DRAIN_CHECK: Duration = Duration::from_secs(5);

/// Refuses a state file whose jobs were submitted as another relay, or by a vk-gitlab from
/// before relays: the hub scopes jobs to the relay that submitted them, so this one could
/// neither follow nor settle them. Without jobs, the file takes this relay.
fn check_relay(state: &StateFile, relay_id: &str) -> Result<()> {
    let jobs = state.records().len();
    match state.relay() {
        Some(r) if r == relay_id => Ok(()),
        _ if jobs > 0 => anyhow::bail!(
            "{}: {jobs} job(s) were submitted as another relay, or by a vk-gitlab from before \
             relays, which this relay cannot reach. Run the previous one until they end (stop \
             the daemon with SIGTERM and let it drain), or remove the file to give them up: \
             GitLab then times them out, and their hub jobs stay unsettled",
            state.path().display()
        ),
        _ => state.set_relay(relay_id),
    }
}

/// Warns about state files no configured runner owns: their jobs are not resumed. A runner
/// without a `name` is named after its token, so a new token orphans its file.
fn warn_unowned_state_files(dir: &std::path::Path, runners: &[RunnerConfig]) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file = entry.file_name();
        let Some(name) = file.to_str().and_then(|f| f.strip_suffix(".json")) else {
            continue;
        };
        if name.starts_with('.') || runners.iter().any(|r| r.name == name) {
            continue;
        }
        log::warn!(state_file = entry.path().display().to_string().as_str(); "No configured runner owns this state file; its jobs are not resumed (a runner renamed, or named after a token that changed?)");
    }
}

/// The slots a job holds while it runs.
struct Slots {
    _concurrent: OwnedSemaphorePermit,
    _limit: Option<OwnedSemaphorePermit>,
}

/// A running job: its slots, and its count in `running_jobs`. Dropped when the job's task
/// ends, panicking or not, so shutdown never waits on a job that is gone.
struct RunningJob<D> {
    shared: Arc<Shared<D>>,
    slots: Option<Slots>,
}

impl<D> RunningJob<D> {
    fn new(shared: Arc<Shared<D>>, slots: Option<Slots>) -> Self {
        shared.running_jobs.fetch_add(1, Ordering::SeqCst);
        Self { shared, slots }
    }

    /// Runs a resumed job immediately and acquires its slots when available. Pending
    /// acquisitions take priority over new requests, restoring `concurrent` and `limit`
    /// as jobs end.
    async fn hold_slots_while(&mut self, runner: &Runner, job: impl Future<Output = ()>) {
        let mut job = std::pin::pin!(job);
        if self.slots.is_none() {
            tokio::select! {
                () = &mut job => return,
                slots = wait_slots(&self.shared, runner) => self.slots = slots,
            }
        }
        job.await;
    }
}

impl<D> Drop for RunningJob<D> {
    fn drop(&mut self) {
        self.shared.running_jobs.fetch_sub(1, Ordering::SeqCst);
        self.shared.job_done.notify_waiters();
    }
}

/// Waits for a job's slots, in line with other waiters: a request loop's
/// [`acquire_slots`] gets none while one waits.
async fn wait_slots<D>(shared: &Shared<D>, runner: &Runner) -> Option<Slots> {
    let limit = match &runner.limit {
        Some(sem) => Some(Arc::clone(sem).acquire_owned().await.ok()?),
        None => None,
    };
    let concurrent = Arc::clone(&shared.concurrent).acquire_owned().await.ok()?;
    Some(Slots {
        _concurrent: concurrent,
        _limit: limit,
    })
}

fn acquire_slots<D>(shared: &Shared<D>, runner: &Runner) -> Option<Slots> {
    let limit = match &runner.limit {
        Some(sem) => Some(Arc::clone(sem).try_acquire_owned().ok()?),
        None => None,
    };
    let concurrent = Arc::clone(&shared.concurrent).try_acquire_owned().ok()?;
    Some(Slots {
        _concurrent: concurrent,
        _limit: limit,
    })
}

/// A reservation the loop holds, and when its lease was last (re)started — counted from
/// when the request was sent, so the loop always believes the lease ends before the node
/// does.
struct Held {
    reservation: Reservation,
    since: Instant,
    /// When to try again after a failed renewal; the lease still counts from `since`.
    retry_at: Option<Instant>,
}

impl Held {
    fn renew_at(&self) -> Instant {
        self.retry_at
            .unwrap_or(self.since + self.reservation.lease / 3)
    }

    fn expired(&self) -> bool {
        Instant::now() >= self.since + self.reservation.lease
    }
}

/// Runs `fut` to completion, renewing `held`'s lease every third of it meanwhile. A lease
/// the hub reports gone, or one that ran out, leaves `held` empty; `fut` is never cut short,
/// nor held up by a renewal.
async fn keep_alive<D: Dispatcher, F: Future>(
    shared: &Shared<D>,
    runner: &str,
    held: &mut Option<Held>,
    fut: F,
) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    loop {
        tokio::select! {
            out = &mut fut => return out,
            () = renew_when_due(shared, runner, held) => {}
        }
    }
}

/// Renews `held`'s lease once it is due; never returns while there is none.
async fn renew_when_due<D: Dispatcher>(shared: &Shared<D>, runner: &str, held: &mut Option<Held>) {
    let Some(h) = held.as_mut() else {
        return std::future::pending().await;
    };
    tokio::time::sleep_until(h.renew_at()).await;
    let sent = Instant::now();
    let gone = match shared
        .dispatcher
        .renew(&h.reservation.id, shared.options.hub.lease)
        .await
    {
        Ok(lease) => {
            h.reservation.lease = lease;
            h.since = sent;
            h.retry_at = None;
            false
        }
        Err(e) if e.kind == ErrorKind::ReservationGone => {
            log::warn!(runner = runner, reservation = h.reservation.id.as_str(); "Reservation gone");
            true
        }
        Err(e) => {
            log::warn!(runner = runner, reservation = h.reservation.id.as_str(), error = e.to_string().as_str(); "Renewing the reservation failed");
            let lease_end = h.since + h.reservation.lease;
            h.retry_at = Some((Instant::now() + shared.options.hub.retry_pause).min(lease_end));
            h.expired()
        }
    };
    if gone {
        *held = None;
    }
}

async fn release<D: Dispatcher>(shared: &Shared<D>, held: Option<Held>) {
    if let Some(h) = held
        && let Err(e) = shared
            .bounded(shared.dispatcher.release(&h.reservation.id))
            .await
    {
        log::warn!(reservation = h.reservation.id.as_str(), error = e.to_string().as_str(); "Releasing the reservation failed");
    }
}

/// Returns `held`'s admission unused, and releases its reservation.
async fn give_back<D: Dispatcher>(shared: &Shared<D>, runner: &Runner, held: Option<Held>) {
    if let Some(id) = held
        .as_ref()
        .and_then(|h| h.reservation.admission.as_deref())
    {
        runner.report_outcome(id, AdmissionOutcome::Released);
    }
    release(shared, held).await;
}

/// Gives up ticket `id`, logging a failure: the hub drops a ticket nobody polls.
async fn cancel_ticket<D: Dispatcher>(shared: &Shared<D>, id: &str) {
    if let Err(e) = shared.bounded(shared.dispatcher.cancel_ticket(id)).await {
        log::warn!(ticket = id, error = e.to_string().as_str(); "Cancelling the ticket failed");
    }
}

fn pause_for(e: &DispatchError, fallback: Duration) -> Duration {
    e.retry_after.unwrap_or(fallback)
}

async fn request_loop<D: Dispatcher>(shared: Arc<Shared<D>>, runner: Arc<Runner>) {
    // A request whose queueing got no answer: the hub may hold its ticket, which only its ID
    // finds again.
    let mut unanswered: Option<String> = None;
    request_until_stopped(&shared, &runner, &mut unanswered).await;
    if let Some(request_id) = unanswered {
        forsake_request(&shared, &runner, &request_id).await;
    }
}

/// Finds the ticket or grant the hub may hold for queue request `request_id`, whose answer
/// never came, and gives it up, bounded during shutdown.
async fn forsake_request<D: Dispatcher>(shared: &Shared<D>, runner: &Runner, request_id: &str) {
    let name = runner.cfg.name.as_str();
    let hub = &shared.options.hub;
    let placement = runner.cfg.placement();
    let cleanup = async {
        match shared
            .dispatcher
            .queue(name, request_id, &placement, hub.lease, hub.wait)
            .await
        {
            Ok(QueueAnswer::Ticket(id)) => {
                if let Err(e) = shared.dispatcher.cancel_ticket(&id).await {
                    log::warn!(ticket = id.as_str(), error = e.to_string().as_str(); "Cancelling the ticket failed");
                }
            }
            Ok(QueueAnswer::Grant(grant)) => {
                if let Some(id) = &grant.admission {
                    runner.report_outcome(id, AdmissionOutcome::Released);
                }
                if let Err(e) = shared.dispatcher.release(&grant.id).await {
                    log::warn!(reservation = grant.id.as_str(), error = e.to_string().as_str(); "Releasing the reservation failed");
                }
            }
            Err(e) => {
                log::warn!(runner = name, error = e.to_string().as_str(); "Could not recover the ticket during shutdown")
            }
        }
    };
    if tokio::time::timeout(hub.settle_wait, cleanup)
        .await
        .is_err()
    {
        log::warn!(runner = name; "Timed out cancelling the ticket during shutdown");
    }
}

/// Requests jobs for `runner` until it is stopped, leaving in `unanswered` a queue request
/// the hub may hold a ticket for.
async fn request_until_stopped<D: Dispatcher>(
    shared: &Arc<Shared<D>>,
    runner: &Arc<Runner>,
    unanswered: &mut Option<String>,
) {
    let shared = Arc::clone(shared);
    let runner = Arc::clone(runner);
    let mut stop = Stop::new(&shared, &runner);
    let name = runner.cfg.name.clone();
    let placement = runner.cfg.placement();
    let hub = shared.options.hub.clone();
    loop {
        if stop.stopped() {
            return;
        }
        // Only a server the hub approved is asked for jobs: the hub refuses the others'.
        if !shared.status.approved() {
            runner.report(RunnerState::ServerPending, None);
            tokio::select! {
                () = shared.status.wait_approved() => {}
                () = stop.wait() => return,
            }
            continue;
        }
        // Nor is a runner until the hub has its inventory listing it verified.
        if !shared.status.told_verified(&name) {
            let verified = shared
                .status
                .runner_status(&name)
                .is_some_and(|r| r.runner.verified);
            if !verified {
                runner.report(
                    RunnerState::Unhealthy,
                    Some("GitLab has not verified the runner's token yet".to_owned()),
                );
            }
            tokio::select! {
                () = shared.status.wait_told_verified(&name) => {}
                () = stop.wait() => return,
            }
            continue;
        }
        let health_wait = runner.health.lock().ok().and_then(|mut h| h.check(&name));
        if let Some(wait) = health_wait {
            runner.report(
                RunnerState::Unhealthy,
                Some("GitLab has been failing its job requests".to_owned()),
            );
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = stop.wait() => return,
            }
            continue;
        }
        let pace = runner.claim_poll();
        if !pace.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(pace) => {}
                () = stop.wait() => return,
            }
        }
        runner.report(RunnerState::WaitingCapacity, None);
        let request_id = unanswered.take().unwrap_or_else(new_request_id);
        let queued = tokio::select! {
            r = shared.dispatcher.queue(&name, &request_id, &placement, hub.lease, hub.wait) => r,
            () = stop.wait() => {
                // The hub may have queued the request before its answer reached us.
                *unanswered = Some(request_id);
                return;
            },
        };
        // Then the ticket, polled until it is granted. A poll that got no answer is tried
        // again: the hub keeps a ticket queued for as long as it is polled.
        let mut answer = queued;
        let mut ticket: Option<String> = None;
        let mut poll_errors = Backoff::new(
            hub.retry_pause,
            HUB_ERROR_BACKOFF_MAX.max(hub.retry_pause),
            2.0,
            true,
        );
        let granted = loop {
            let id = match answer {
                Ok(QueueAnswer::Grant(reservation)) => break Ok(reservation),
                Ok(QueueAnswer::Ticket(id)) => id,
                Err(e) => match ticket.take() {
                    Some(id)
                        if matches!(
                            e.kind,
                            ErrorKind::Transport | ErrorKind::Unavailable | ErrorKind::Internal
                        ) =>
                    {
                        let pause = e.retry_after.unwrap_or_else(|| poll_errors.next_delay());
                        log::warn!(runner = name.as_str(), ticket = id.as_str(), error = e.to_string().as_str(); "Polling the ticket failed; polling it again");
                        tokio::select! {
                            () = tokio::time::sleep(pause) => {}
                            () = stop.wait() => {
                                cancel_ticket(&shared, &id).await;
                                return;
                            }
                        }
                        id
                    }
                    Some(id) => {
                        // A ticket the hub still knows is given up; one it lost needs nothing.
                        if !matches!(e.kind, ErrorKind::NotFound | ErrorKind::ReservationGone) {
                            cancel_ticket(&shared, &id).await;
                        }
                        break Err(e);
                    }
                    None => {
                        if matches!(
                            e.kind,
                            ErrorKind::Transport | ErrorKind::Unavailable | ErrorKind::Internal
                        ) {
                            *unanswered = Some(request_id.clone());
                        }
                        break Err(e);
                    }
                },
            };
            answer = tokio::select! {
                r = shared.dispatcher.poll_ticket(&id, hub.wait) => r,
                () = stop.wait() => {
                    cancel_ticket(&shared, &id).await;
                    return;
                },
            };
            if answer.is_ok() {
                poll_errors.reset();
            }
            ticket = Some(id);
        };
        let mut held = match granted {
            Ok(reservation) => Some(Held {
                since: reservation.sent,
                reservation,
                retry_at: None,
            }),
            Err(e) => {
                if e.kind == ErrorKind::Forbidden {
                    // The hub refuses the runner itself (its identity, its server's approval):
                    // shown on the hub, where the operator can act on it.
                    log::warn!(runner = name.as_str(), error = e.to_string().as_str(); "The hub refuses the runner's reservations");
                    runner.report(
                        RunnerState::Unhealthy,
                        Some(format!(
                            "the hub refuses the runner's reservations: {}",
                            e.message
                        )),
                    );
                } else {
                    log::info!(runner = name.as_str(), error = e.to_string().as_str(); "No reservation");
                }
                tokio::select! {
                    () = tokio::time::sleep(pause_for(&e, runner.check_interval)) => {}
                    () = stop.wait() => return,
                }
                continue;
            }
        };
        let admission = held.as_ref().and_then(|h| h.reservation.admission.clone());
        if admission.is_none() {
            log::warn!(runner = name.as_str(); "Hub grant has no admission ID");
            give_back(&shared, &runner, held).await;
            tokio::select! {
                () = tokio::time::sleep(runner.check_interval) => {}
                () = stop.wait() => return,
            }
            continue;
        }
        // Then the slot, which another loop may have taken meanwhile.
        let Some(slots) = acquire_slots(&shared, &runner) else {
            log::warn!(runner = name.as_str(); "Local slots disagree with the hub grant");
            give_back(&shared, &runner, held).await;
            tokio::select! {
                () = tokio::time::sleep(runner.check_interval) => {}
                () = stop.wait() => return,
            }
            continue;
        };
        if stop.stopped() {
            give_back(&shared, &runner, held).await;
            return;
        }
        // The server may have lost its approval meanwhile.
        if !shared.status.approved() {
            drop(slots);
            give_back(&shared, &runner, held).await;
            continue;
        }
        // Listed as requested before it is claimed: the hub reclaims a claimed admission
        // that a heartbeat after the claim leaves out.
        shared.status.runner(&name, |r| {
            r.requests = r.requests.saturating_add(1);
            if let Some(id) = &admission {
                r.request_admissions.push(id.clone());
            }
        });
        if let Some(h) = &held
            && let Err(e) = shared
                .bounded(shared.dispatcher.claim(&h.reservation.id))
                .await
        {
            log::warn!(runner = name.as_str(), error = e.to_string().as_str(); "Claiming the grant failed");
            shared.status.runner(&name, |r| {
                r.requests = r.requests.saturating_sub(1);
                if let Some(id) = &admission {
                    r.request_admissions.retain(|a| a != id);
                }
            });
            drop(slots);
            give_back(&shared, &runner, held).await;
            continue;
        }
        // Then the job request, under the reservation. Never aborted: GitLab may already
        // have assigned the job.
        runner.report(RunnerState::Polling, None);
        let result = keep_alive(&shared, &name, &mut held, runner.client.request_job()).await;
        shared.status.runner(&name, |r| {
            r.requests = r.requests.saturating_sub(1);
            r.last_answer = runner.client.last_answer();
            if let Some(id) = &admission {
                r.request_admissions.retain(|a| a != id);
                if result.job.is_some() {
                    r.pending_job_admissions.push(id.clone());
                }
            }
        });
        // A key GitLab rotated shows on the hub without waiting for the next verify.
        shared.status.set_spki(runner.client.spki_sha256());
        if let Ok(mut h) = runner.health.lock() {
            h.mark(result.healthy, &name);
        }
        let Some(job) = result.job else {
            if let Some(id) = &admission {
                let outcome = if result.empty {
                    AdmissionOutcome::Empty
                } else {
                    AdmissionOutcome::Error
                };
                runner.report_outcome(id, outcome);
            }
            // Nothing to do: the slot and the reservation go back until the next request.
            drop(slots);
            release(&shared, held).await;
            continue;
        };
        let reservation = held
            .take()
            .filter(|h| !h.expired())
            .map(|h| h.reservation.id);
        let running = RunningJob::new(Arc::clone(&shared), Some(slots));
        let runner2 = Arc::clone(&runner);
        // Counted before the loop can end, so requests_ended waits for its record.
        let unrecorded = Unrecorded::new(&shared.shutdown);
        tokio::spawn(async move {
            run_job(
                &running.shared,
                &runner2,
                job,
                reservation,
                admission,
                unrecorded,
            )
            .await;
            drop(running);
        });
        if !runner.cfg.strict_check_interval {
            runner.poll_now();
        }
    }
}

/// Fails a job that was never committed: nothing ran, the trace holds only `msg`.
async fn fail_uncommitted(
    runner: &Runner,
    trace_settings: &TraceSettings,
    creds: &JobCredentials,
    mapper: FailureReasonMapper,
    msg: &str,
    reason: FailureReason,
    exit_code: i32,
) {
    log::error!(runner = runner.cfg.name.as_str(), job = creds.id, error = msg; "Failing the job");
    let trace = JobTrace::start(
        Arc::clone(&runner.client),
        creds.clone(),
        Some(mapper),
        trace_settings.clone(),
    );
    trace.write(&error_line(
        msg,
        trace_settings.timestamps.then(SystemTime::now),
    ));
    if let Err(e) = trace.fail(reason, exit_code).await {
        log::error!(job = creds.id, error = e.to_string().as_str(); "Could not report the job's final state");
    }
}

/// Why the job cannot run on the fleet, before it is submitted.
fn refusal(job: &Job) -> Option<(String, FailureReason, i32)> {
    if let Some(msg) = job.unsupported_options() {
        // gitlab-runner's own check and outcome for executor options it does not know.
        return Some((
            msg,
            FailureReason::runner_system_failure(),
            EXIT_CODE_UNSUPPORTED_OPTIONS,
        ));
    }
    let configuration = FailureReason::new(FailureReason::CONFIGURATION_ERROR);
    if !job.secrets.is_empty() {
        return Some((
            "Job failed: external secrets are not supported by this runner".to_owned(),
            configuration,
            0,
        ));
    }
    if job.run.is_some() {
        return Some((
            "Job failed: the `run` keyword (CI steps) is not supported by this runner".to_owned(),
            configuration,
            0,
        ));
    }
    None
}

/// What became of a submitted job once it is accepted or over.
enum Placed {
    Accepted(JobView),
    /// Ended before a node accepted it (not placed in time, or the hub lost it).
    Unplaced(JobView),
    /// The hub reported neither placement nor completion in time; cancellation is still needed.
    TimedOut(JobView),
    /// The runner aborted its jobs first; the job as last seen.
    Interrupted(JobView),
}

/// Follows a submitted job until a node accepts it or it ends. The hub ends a job it could
/// not place within `place_within`; a hub that says nothing for that long and one more
/// `wait` times it out ([`Placed::TimedOut`]).
async fn wait_until_placed<D: Dispatcher>(shared: &Shared<D>, mut view: JobView) -> Placed {
    let mut abort = shared.shutdown.abort.clone();
    let hub = &shared.options.hub;
    let deadline = Instant::now() + hub.place_within + hub.wait;
    let mut errors = HubErrors::new(hub);
    loop {
        match view.state {
            HubJobState::Running => return Placed::Accepted(view),
            HubJobState::Finished => {
                // Without output or a result, nothing is known to have run.
                let ran = view.output_len > 0
                    || view.result.as_ref().is_some_and(|r| {
                        !matches!(
                            r.failure,
                            Some(FailureClass::NoCapacity | FailureClass::Lost)
                        )
                    });
                return if ran {
                    Placed::Accepted(view)
                } else {
                    Placed::Unplaced(view)
                };
            }
            HubJobState::Queued | HubJobState::Starting | HubJobState::Other => {}
        }
        if Instant::now() >= deadline {
            log::error!(hub_job = view.id.as_str(); "The hub did not report the job placed in time");
            return Placed::TimedOut(view);
        }
        let next = tokio::select! {
            v = shared.dispatcher.job(&view.id, Some(view.revision), hub.wait) => v,
            () = tokio::time::sleep_until(deadline) => continue,
            () = wait_true(&mut abort) => return Placed::Interrupted(view),
        };
        match next {
            Ok(v) => {
                errors.ok();
                view = v;
            }
            Err(e) if e.kind == ErrorKind::NotFound => {
                view.state = HubJobState::Finished;
                view.result = Some(lost(e.message, 0));
            }
            Err(e) => {
                let pause = errors.failed(&view.id, "Reading the job from the hub", &e);
                tokio::select! {
                    () = tokio::time::sleep(pause) => {}
                    () = wait_true(&mut abort) => return Placed::Interrupted(view),
                }
            }
        }
    }
}

/// Copies output from the hub into the trace until the hub reports it complete.
/// The read offset tracks the hub's output, even beyond the trace's ceiling.
async fn pump_output<D: Dispatcher>(
    shared: &Shared<D>,
    id: &str,
    trace: &JobTrace<GitLabClient>,
) -> Result<(), DispatchError> {
    let hub = &shared.options.hub;
    let mut offset = trace.len() as u64;
    let mut errors = HubErrors::new(hub);
    loop {
        match shared.dispatcher.output(id, offset, hub.wait).await {
            Ok(chunk) => {
                errors.ok();
                if chunk.offset > offset {
                    return Err(DispatchError::new(
                        ErrorKind::Other,
                        format!("the output skipped from {offset} to {}", chunk.offset),
                    ));
                }
                let end = chunk.offset.saturating_add(chunk.data.len() as u64);
                if end < offset {
                    return Err(DispatchError::new(
                        ErrorKind::Other,
                        format!("the output ends at {end}, before {offset}"),
                    ));
                }
                // Bytes before our offset were copied already.
                let skip = usize::try_from(offset - chunk.offset).unwrap_or(usize::MAX);
                let new = chunk.data.get(skip..).unwrap_or_default();
                trace.write(new);
                offset = end;
                if chunk.complete {
                    return Ok(());
                }
            }
            // The output is shorter than what was copied: it cannot be followed any more.
            Err(e) if matches!(e.kind, ErrorKind::NotFound | ErrorKind::OutputRange { .. }) => {
                return Err(e);
            }
            Err(e) => {
                tokio::time::sleep(errors.failed(id, "Reading the job's output", &e)).await;
            }
        }
    }
}

/// Settles the job with the hub; true if settled or no longer known to the hub. Retries
/// failures with backoff, including unfinished jobs (409). A malformed settle or a relay
/// that stops taking jobs leaves the job recorded for settlement on the next start.
async fn settle<D: Dispatcher>(shared: &Shared<D>, id: &str) -> bool {
    let mut stop = shared.shutdown.stop.clone();
    let mut errors = HubErrors::new(&shared.options.hub);
    // Back off waits for running jobs separately from failures.
    let mut conflicts = HubErrors::new(&shared.options.hub);
    let mut waited = false;
    loop {
        let e = match shared.bounded(shared.dispatcher.settle(id)).await {
            Ok(()) => return true,
            Err(e) if e.kind == ErrorKind::NotFound => return true,
            Err(e) => e,
        };
        if e.kind == ErrorKind::Invalid {
            log::error!(hub_job = id, error = e.to_string().as_str(); "The settle is malformed; not sending it again, the job stays recorded");
            return false;
        }
        let pause = if e.kind == ErrorKind::Conflict {
            // The job runs on, as its node has yet to act on a cancel: not a failure.
            let level = if waited {
                log::Level::Debug
            } else {
                log::Level::Info
            };
            waited = true;
            log::log!(level, hub_job = id, error = e.to_string().as_str(); "The hub has not finished the job; settling it again later");
            conflicts.pause(&e)
        } else {
            errors.failed(id, "Settling the job with the hub", &e)
        };
        tokio::select! {
            biased;
            // Stop immediately if job requests have already stopped.
            () = wait_true(&mut stop) => {
                log::warn!(hub_job = id, error = e.to_string().as_str(); "The relay stops taking jobs before the hub settled the job; the next start settles it");
                return false;
            }
            () = tokio::time::sleep(pause) => {}
        }
    }
}

/// Whether `mode` is stronger than `than`. Immediate overrides graceful; the protocol
/// treats `Other` as immediate.
fn stronger(mode: CancelMode, than: Option<CancelMode>) -> bool {
    match than {
        None => true,
        Some(CancelMode::Graceful) => mode != CancelMode::Graceful,
        Some(CancelMode::Immediate | CancelMode::Other) => false,
    }
}

/// Delivers the strongest cancel in `wanted`, retrying failures with backoff until accepted,
/// missing (404), or malformed (400). A stronger request replaces the pending call or wait.
/// The hub retains accepted cancels, forwards them to the node, and accepts duplicates as
/// no-ops. Ends when the job is missing, or nothing remains to send and `wanted`'s sender is
/// gone. The caller drops it when the job no longer needs canceling.
async fn deliver_cancel<D: Dispatcher>(
    shared: &Shared<D>,
    id: &str,
    mut wanted: watch::Receiver<Option<CancelMode>>,
) {
    let mut errors = HubErrors::new(&shared.options.hub);
    let mut sent = None;
    loop {
        let want = *wanted.borrow_and_update();
        let Some(mode) = want.filter(|m| stronger(*m, sent)) else {
            if wanted.changed().await.is_err() {
                return;
            }
            continue;
        };
        let answer = tokio::select! {
            r = shared.bounded(shared.dispatcher.cancel(id, mode)) => r,
            () = stronger_asked(&mut wanted, mode) => continue,
        };
        match answer {
            Ok(_) => {
                errors.ok();
                sent = Some(mode);
            }
            Err(e) if e.kind == ErrorKind::NotFound => {
                log::info!(hub_job = id, error = e.to_string().as_str(); "The hub no longer has the job; it is not canceled");
                return;
            }
            Err(e) if e.kind == ErrorKind::Invalid => {
                // Not sent again; a stronger one still is.
                log::error!(hub_job = id, error = e.to_string().as_str(); "The cancel is malformed; not sending it again");
                sent = Some(mode);
            }
            Err(e) => {
                let pause = errors.failed(id, "Canceling the job", &e);
                tokio::select! {
                    () = tokio::time::sleep(pause) => {}
                    () = stronger_asked(&mut wanted, mode) => {}
                }
            }
        }
    }
}

/// Resolves once `wanted` asks for a cancel stronger than `mode`; never once its sender is
/// gone.
async fn stronger_asked(wanted: &mut watch::Receiver<Option<CancelMode>>, mode: CancelMode) {
    loop {
        if wanted.changed().await.is_err() {
            return std::future::pending().await;
        }
        if wanted.borrow().is_some_and(|m| stronger(m, Some(mode))) {
            return;
        }
    }
}

/// Runs `main` to its end, with `side` making progress alongside until either ends.
async fn alongside<T>(main: impl Future<Output = T>, side: impl Future<Output = ()>) -> T {
    let mut main = std::pin::pin!(main);
    tokio::select! {
        // `main` first: its result wins when both are ready.
        biased;
        t = &mut main => return t,
        () = side => {}
    }
    main.await
}

/// Runs `main` while canceling the hub job `id` with `mode`, as [`deliver_cancel`] does,
/// until `main` ends.
async fn while_canceling<D: Dispatcher, T>(
    shared: &Shared<D>,
    id: &str,
    mode: CancelMode,
    main: impl Future<Output = T>,
) -> T {
    let (_want, wanted) = watch::channel(Some(mode));
    alongside(main, deliver_cancel(shared, id, wanted)).await
}

/// Follows a job until the hub reports it over, for at most `settle_wait`, then settles it;
/// true once it is settled, or the hub has it no more.
async fn settle_when_over<D: Dispatcher>(shared: &Shared<D>, view: JobView) -> bool {
    let hub = &shared.options.hub;
    let id = view.id.clone();
    let over = tokio::time::timeout(hub.settle_wait, async {
        let mut view = view;
        let mut errors = HubErrors::new(hub);
        while view.state != HubJobState::Finished {
            match shared
                .dispatcher
                .job(&view.id, Some(view.revision), hub.wait)
                .await
            {
                Ok(v) => {
                    errors.ok();
                    view = v;
                }
                Err(e) if e.kind == ErrorKind::NotFound => return false,
                Err(e) => {
                    let pause = errors.failed(&view.id, "Reading the job from the hub", &e);
                    tokio::time::sleep(pause).await;
                }
            }
        }
        true
    })
    .await;
    // Attempt settlement even if unfinished; retries wait for the job to end.
    over == Ok(false) || settle(shared, &id).await
}

/// The job's outcome reached GitLab, or GitLab ended it: recorded as reported until the hub
/// settles it, which `settle` (once the job is over) does.
async fn report_then_settle(runner: &Runner, gitlab_job: i64, settle: impl Future<Output = bool>) {
    record(runner, "reported", move |s| {
        s.update(gitlab_job, |r| {
            r.phase = Phase::Reported;
            r.spec = None;
        })
    })
    .await;
    if settle.await {
        record(runner, "settled", move |s| s.remove(gitlab_job)).await;
    }
}

fn lost(message: String, output_len: u64) -> JobResult {
    JobResult {
        failure: Some(FailureClass::Lost),
        exit_code: None,
        message: Some(message),
        output_len,
        artifacts: Vec::new(),
        usage: None,
        events: Vec::new(),
        egress: None,
    }
}

/// Writes a state change off the async workers (each write is synced), logging rather than
/// failing the job when the file cannot be written: the job carries on, only a restart
/// would lose it.
async fn record(
    runner: &Runner,
    what: &str,
    change: impl FnOnce(&StateFile) -> Result<()> + Send + 'static,
) -> bool {
    let state = Arc::clone(&runner.state);
    let result = tokio::task::spawn_blocking(move || change(&state))
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")));
    let records = runner.state.records();
    let jobs = records.len();
    runner.status.runner(&runner.cfg.name, |r| {
        r.jobs = u32::try_from(jobs).unwrap_or(u32::MAX);
        r.job_admissions = records.iter().filter_map(|j| j.admission.clone()).collect();
    });
    if let Err(e) = &result {
        log::error!(runner = runner.cfg.name.as_str(), state_file = runner.state.path().display().to_string().as_str(), error = format!("{e:#}").as_str(); "Could not record the job ({what})");
    }
    result.is_ok()
}

/// A job GitLab handed out, counted in [`Shutdown::unrecorded`] until its state file holds it
/// or it has ended.
struct Unrecorded(Option<Arc<watch::Sender<usize>>>);

impl Unrecorded {
    fn new(shutdown: &Shutdown) -> Self {
        shutdown
            .unrecorded
            .send_modify(|n| *n = n.saturating_add(1));
        Self(Some(Arc::clone(&shutdown.unrecorded)))
    }

    /// Its state file holds it.
    fn recorded(&mut self) {
        if let Some(count) = self.0.take() {
            count.send_modify(|n| *n = n.saturating_sub(1));
        }
    }
}

impl Drop for Unrecorded {
    fn drop(&mut self) {
        self.recorded();
    }
}

/// A received job: refused here, or recorded and handed to [`drive`]. `unrecorded` counts it
/// until it is recorded or ends.
async fn run_job<D: Dispatcher>(
    shared: &Shared<D>,
    runner: &Runner,
    job: Box<Job>,
    reservation: Option<String>,
    admission: Option<String>,
    mut unrecorded: Unrecorded,
) {
    let creds = JobCredentials {
        id: job.id,
        token: job.token.clone(),
    };
    log::info!(
        runner = runner.cfg.name.as_str(),
        runner_uuid = job.runner_info.uuid.as_str(),
        job = job.id,
        pipeline_id = job.job_info.pipeline_id,
        project = job.job_info.project_id,
        project_full_path = job.job_info.project_full_path.as_str(),
        repo_url = job.repo_clean_url().as_str(),
        time_in_queue_seconds = job.job_info.time_in_queue_seconds,
        reservation = reservation.as_deref().unwrap_or("");
        "Received a job"
    );
    if let Some((msg, reason, exit_code)) = refusal(&job) {
        if let Some(id) = &admission {
            runner.report_outcome(id, AdmissionOutcome::Empty);
            shared.status.runner(&runner.cfg.name, |r| {
                r.pending_job_admissions.retain(|a| a != id)
            });
        }
        if let Some(r) = &reservation {
            let _ = shared.bounded(shared.dispatcher.release(r)).await;
        }
        let mapper = FailureReasonMapper::new(&job.features.failure_reasons);
        let settings = trace_settings(shared, runner, job.debug_mode_enabled(), job.timestamps());
        fail_uncommitted(runner, &settings, &creds, mapper, &msg, reason, exit_code).await;
        return;
    }
    let translated = spec::translate(
        &job,
        &SpecContext {
            server_url: runner.server_url.clone(),
            server_ca_pem: runner.server_ca_pem.clone(),
            runner_id: runner.runner_id().await,
            output_limit: runner.cfg.output_limit_bytes() as u64,
            short_token: runner.cfg.token().short(),
        },
    );
    for w in &translated.warnings {
        log::warn!(job = job.id, warning = w.as_str(); "Translating the job");
    }
    let mut rec = JobRecord {
        gitlab_job: job.id,
        job_token: job.token.expose().to_owned(),
        request_id: new_request_id(),
        runner: Some(runner.cfg.name.clone()),
        reservation,
        admission: admission.clone(),
        place_within_secs: u32::try_from(shared.options.hub.place_within.as_secs())
            .unwrap_or(u32::MAX),
        hub_job: None,
        phase: Phase::Taken,
        trace_offset: 0,
        failure_reasons: job
            .features
            .failure_reasons
            .iter()
            .map(|r| r.0.clone())
            .collect(),
        debug_trace: job.debug_mode_enabled(),
        timestamps: job.timestamps(),
        placement: runner.cfg.placement(),
        spec: Some(JobSpec::GitlabCi(translated.job)),
    };
    let put = rec.clone();
    // Unrecorded, it holds an update back until it ends, even if a later record succeeds.
    if record(runner, "taken", move |s| s.put(put)).await {
        unrecorded.recorded();
    }
    // Save first so a restart during lookup can resume a recorded job without a source.
    // Ask GitLab because a pipeline can override CI_PIPELINE_SOURCE.
    if let Some(source) = runner
        .client
        .pipeline_source(&creds, job.job_info.pipeline_id)
        .await
        && let Some(JobSpec::GitlabCi(ci)) = &mut rec.spec
    {
        ci.job.pipeline_source = Some(source);
        let put = rec.clone();
        record(runner, "sourced", move |s| s.put(put)).await;
    }
    if let Some(id) = &admission
        && runner
            .state
            .records()
            .iter()
            .any(|j| j.admission.as_ref() == Some(id))
    {
        runner.status.runner(&runner.cfg.name, |r| {
            r.pending_job_admissions.retain(|a| a != id)
        });
    }
    if let Some(id) = &admission {
        runner.report_outcome(id, AdmissionOutcome::Job);
    }
    drive(shared, runner, rec, false).await;
    if let Some(id) = &admission {
        runner.status.runner(&runner.cfg.name, |r| {
            r.pending_job_admissions.retain(|a| a != id);
        });
    }
}

fn trace_settings<D>(
    shared: &Shared<D>,
    runner: &Runner,
    debug_trace: bool,
    timestamps: bool,
) -> TraceSettings {
    TraceSettings {
        output_limit: runner.cfg.output_limit_bytes(),
        final_update_retry_limit: runner.cfg.final_update_retry_limit(),
        debug_trace,
        timestamps,
        ..shared.options.trace.clone()
    }
}

/// Resubmits a recorded job with its original body: the same `request_id` returns the
/// same job only if the body matches. `Err(None)` means the runner aborted its jobs first.
async fn submit_recorded<D: Dispatcher>(
    shared: &Shared<D>,
    rec: &JobRecord,
    spec: JobSpec,
) -> Result<JobView, Option<DispatchError>> {
    let mut abort = shared.shutdown.abort.clone();
    let submission = Submission {
        request_id: rec.request_id.clone(),
        runner: rec.runner.clone(),
        admission: rec.admission.clone(),
        placement: rec.placement.clone(),
        reservation: rec.reservation.clone(),
        place_within: Duration::from_secs(u64::from(rec.place_within_secs)),
        gitlab_job: rec.gitlab_job,
        spec,
    };
    tokio::select! {
        r = shared.dispatcher.submit(submission) => r.map_err(Some),
        () = wait_true(&mut abort) => Err(None),
    }
}

/// The failed job's trace names its project, the approval page and what to do.
/// Without a UI link (older hub or no UI), it uses the enrolled hub URL.
/// A server refusal reads as a project refusal: a relay polling only an approved
/// server meets it only in a race with an operator.
fn not_approved(hub: &str, e: &DispatchError, spec: Option<&JobSpec>) -> String {
    let project = match spec {
        Some(JobSpec::GitlabCi(ci)) => {
            format!("project {} (ID {})", ci.job.project_path, ci.job.project_id)
        }
        None => "this job's project".to_owned(),
    };
    let rejected = e.kind == ErrorKind::ProjectRejected;
    match &e.approval_url {
        Some(url) if rejected => format!(
            "{project} was rejected on the fleet hub: {url}\nAn operator can approve it there, \
             then retry this job."
        ),
        Some(url) => format!(
            "{project} is waiting for approval on the fleet hub: {url}\nRetry this job once \
             an operator has approved it there."
        ),
        None if rejected => format!(
            "{project} was rejected on the fleet hub {hub}.\nAn operator can approve it there \
             (GitLab), then retry this job."
        ),
        None => format!(
            "{project} is waiting for approval on the fleet hub {hub}.\nRetry this job once \
             an operator has approved it (GitLab > Pending)."
        ),
    }
}

/// Whether a failed submission may have reached the hub all the same.
fn outcome_unknown(e: &Option<DispatchError>) -> bool {
    e.as_ref().is_none_or(|e| {
        matches!(
            e.kind,
            ErrorKind::Transport | ErrorKind::Unavailable | ErrorKind::Internal
        )
    })
}

/// Drives a recorded job through submission, placement, commit, output, final state and
/// settlement, starting at its recorded phase. Also resumes jobs after a daemon restart.
async fn drive<D: Dispatcher>(
    shared: &Shared<D>,
    runner: &Runner,
    mut rec: JobRecord,
    resumed: bool,
) {
    let gitlab_job = rec.gitlab_job;
    let creds = JobCredentials {
        id: gitlab_job,
        token: Secret::new(rec.job_token.clone()),
    };
    let reasons: Vec<FailureReason> = rec
        .failure_reasons
        .iter()
        .map(|r| FailureReason::new(r.clone()))
        .collect();
    let mapper = FailureReasonMapper::new(&reasons);
    let settings = trace_settings(shared, runner, rec.debug_trace, rec.timestamps);
    let fail = |msg: String, reason: FailureReason| {
        let (mapper, settings, creds) = (mapper.clone(), settings.clone(), creds.clone());
        async move {
            fail_uncommitted(runner, &settings, &creds, mapper, &msg, reason, 0).await;
        }
    };
    let drop_record = |what: &'static str| async move {
        record(runner, what, move |s| s.remove(gitlab_job)).await;
    };
    // A record dropped before the hub had its job: its admission found none after all.
    let drop_unsubmitted = |what: &'static str| {
        if let Some(id) = &rec.admission {
            runner.report_outcome(id, AdmissionOutcome::Empty);
        }
        drop_record(what)
    };

    match rec.phase {
        Phase::Reported => {
            // Only the settle is left; a job the hub has not finished is canceled first.
            let Some(id) = rec.hub_job.clone() else {
                drop_unsubmitted("settled").await;
                return;
            };
            match current_view(shared, &id).await {
                Err(Aborted) => {}
                Ok(None) => drop_record("settled").await,
                Ok(Some(v)) => {
                    let finished = v.state == HubJobState::Finished;
                    let settled = settle_when_over(shared, v);
                    let settled = if finished {
                        settled.await
                    } else {
                        while_canceling(shared, &id, CancelMode::Immediate, settled).await
                    };
                    if settled {
                        drop_record("settled").await;
                    }
                }
            }
            return;
        }
        Phase::Abandoned => {
            // Failed in GitLab already: the submission again only learns the hub job, if
            // the first one made it, to cancel and settle it.
            let Some(spec) = rec.spec.take() else {
                drop_unsubmitted("dropped").await;
                return;
            };
            match submit_recorded(shared, &rec, spec).await {
                Ok(v) => {
                    log::warn!(job = gitlab_job, hub_job = v.id.as_str(); "Canceling the hub job of a job failed in GitLab");
                    // Reported before the cancel: a restart from here cancels and settles
                    // the hub job instead of dropping a record without a spec.
                    rec.hub_job = Some(v.id.clone());
                    rec.phase = Phase::Reported;
                    let put = rec.clone();
                    record(runner, "reported", move |s| s.put(put)).await;
                    let id = v.id.clone();
                    let settled = settle_when_over(shared, v);
                    if while_canceling(shared, &id, CancelMode::Immediate, settled).await {
                        drop_record("settled").await;
                    }
                }
                Err(e) if outcome_unknown(&e) => {
                    log::warn!(job = gitlab_job; "The hub did not answer the submission again; the next start tries once more");
                }
                Err(_) => drop_unsubmitted("dropped").await,
            }
            return;
        }
        Phase::Taken | Phase::Submitted | Phase::Committed => {}
    }

    // Submission: again, with the same request_id and body, after a restart.
    let view = if rec.phase == Phase::Taken {
        let Some(spec) = rec.spec.clone() else {
            fail(
                "Job failed (system failure): the job's spec was lost".to_owned(),
                FailureReason::runner_system_failure(),
            )
            .await;
            drop_unsubmitted("dropped").await;
            return;
        };
        match submit_recorded(shared, &rec, spec).await {
            Ok(v) => {
                rec.hub_job = Some(v.id.clone());
                rec.phase = Phase::Submitted;
                rec.spec = None;
                let put = rec.clone();
                record(runner, "submitted", move |s| s.put(put)).await;
                v
            }
            Err(e) => {
                let unknown = outcome_unknown(&e);
                if unknown {
                    // The hub may have the job: kept, so the next start learns it and ends it.
                    rec.phase = Phase::Abandoned;
                    let put = rec.clone();
                    record(runner, "abandoned", move |s| s.put(put)).await;
                }
                if let Some(r) = &rec.reservation {
                    let _ = shared.bounded(shared.dispatcher.release(r)).await;
                }
                match e {
                    None => {
                        fail(
                            "Job failed: aborted: the runner is shutting down".to_owned(),
                            FailureReason::new(FailureReason::RUNNER_INTERRUPTED),
                        )
                        .await;
                    }
                    Some(e)
                        if matches!(
                            e.kind,
                            ErrorKind::ApprovalPending | ErrorKind::ProjectRejected
                        ) =>
                    {
                        log::warn!(job = gitlab_job, error = e.message.as_str(); "The hub refused the job until an operator approves its project");
                        fail(
                            not_approved(&shared.hub, &e, rec.spec.as_ref()),
                            FailureReason::new(FailureReason::CONFIGURATION_ERROR),
                        )
                        .await;
                    }
                    Some(e) => {
                        fail(
                            format!(
                                "Job failed (system failure): the fleet did not take the job: {}",
                                e.message
                            ),
                            FailureReason::runner_system_failure(),
                        )
                        .await;
                    }
                }
                if unknown {
                    log::warn!(job = gitlab_job; "The hub's answer to the submission is unknown; the next start cancels the job it may have");
                } else {
                    drop_unsubmitted("dropped").await;
                }
                return;
            }
        }
    } else {
        let Some(id) = rec.hub_job.clone() else {
            drop_unsubmitted("dropped").await;
            return;
        };
        match current_view(shared, &id).await {
            Ok(Some(v)) => v,
            Err(Aborted) => {
                // Still in the state file: the next start resumes it.
                log::warn!(job = gitlab_job, hub_job = id.as_str(); "Aborted before the hub answered; the job is left for the next start");
                return;
            }
            Ok(None) => {
                // The hub has no such job (any more): its outcome is unknown. GitLab
                // holds the trace sent so far; a 416 moves the offset past it.
                if rec.phase == Phase::Committed {
                    let trace = JobTrace::start(
                        Arc::clone(&runner.client),
                        creds.clone(),
                        Some(mapper.clone()),
                        settings.clone(),
                    );
                    if let Err(e) = trace.fail(FailureReason::from(FailureClass::Lost), 0).await {
                        log::error!(job = gitlab_job, error = e.to_string().as_str(); "Could not report the job's final state");
                    }
                } else {
                    fail(
                        "Job failed (system failure): the fleet lost the job".to_owned(),
                        FailureReason::runner_system_failure(),
                    )
                    .await;
                }
                drop_record("dropped").await;
                return;
            }
        }
    };
    let hub_id = view.id.clone();

    let mut cancel = None;
    let view = if rec.phase == Phase::Committed {
        view
    } else {
        let view = match wait_until_placed(shared, view).await {
            Placed::Accepted(v) => v,
            Placed::Unplaced(v) => {
                let why = v
                    .result
                    .as_ref()
                    .and_then(|r| r.message.clone())
                    .unwrap_or_else(|| "no node took it in time".to_owned());
                fail(
                    format!(
                        "Job failed (system failure): the fleet could not place the job: {why}"
                    ),
                    FailureReason::runner_system_failure(),
                )
                .await;
                report_then_settle(runner, gitlab_job, settle(shared, &hub_id)).await;
                return;
            }
            Placed::TimedOut(v) => {
                let failed = async {
                    fail(
                        "Job failed (system failure): the fleet could not place the job: \
                         the hub did not report it placed in time"
                            .to_owned(),
                        FailureReason::runner_system_failure(),
                    )
                    .await;
                    report_then_settle(runner, gitlab_job, settle_when_over(shared, v)).await;
                };
                while_canceling(shared, &hub_id, CancelMode::Immediate, failed).await;
                return;
            }
            Placed::Interrupted(v) => {
                let failed = async {
                    fail(
                        "Job failed: aborted: the runner is shutting down".to_owned(),
                        FailureReason::new(FailureReason::RUNNER_INTERRUPTED),
                    )
                    .await;
                    report_then_settle(runner, gitlab_job, settle_when_over(shared, v)).await;
                };
                while_canceling(shared, &hub_id, CancelMode::Immediate, failed).await;
                return;
            }
        };
        // The commit: the job is ours, and running.
        let update = runner
            .client
            .update_job(&creds, &UpdateJobInfo::new(gitlab_job, JobState::Running))
            .await;
        if update.state == UpdateState::Abort {
            log::warn!(job = gitlab_job, hub_job = hub_id.as_str(); "GitLab refused the job's commit; canceling it");
            let reported = report_then_settle(runner, gitlab_job, settle_when_over(shared, view));
            while_canceling(shared, &hub_id, CancelMode::Immediate, reported).await;
            return;
        }
        rec.phase = Phase::Committed;
        record(runner, "committed", move |s| {
            s.update(gitlab_job, |r| r.phase = Phase::Committed)
        })
        .await;
        if update.cancel_requested {
            log::info!(job = gitlab_job; "GitLab requested the job to be canceled");
            cancel = Some(CancelMode::Graceful);
        }
        log::info!(job = gitlab_job, hub_job = hub_id.as_str(), node = view.node.as_deref().unwrap_or(""); "Job committed");
        view
    };
    follow(shared, runner, rec, view, mapper, resumed, cancel).await;
}

/// The runner aborted its jobs.
struct Aborted;

/// The hub's view of `id` now; `None` when the hub does not have it. Retried until the hub
/// answers or the runner aborts its jobs.
async fn current_view<D: Dispatcher>(
    shared: &Shared<D>,
    id: &str,
) -> Result<Option<JobView>, Aborted> {
    let mut abort = shared.shutdown.abort.clone();
    let mut errors = HubErrors::new(&shared.options.hub);
    loop {
        let read = tokio::select! {
            r = shared.dispatcher.job(id, None, Duration::ZERO) => r,
            () = wait_true(&mut abort) => return Err(Aborted),
        };
        match read {
            Ok(v) => return Ok(Some(v)),
            Err(e) if e.kind == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                let pause = errors.failed(id, "Reading the job from the hub", &e);
                tokio::select! {
                    () = tokio::time::sleep(pause) => {}
                    () = wait_true(&mut abort) => return Err(Aborted),
                }
            }
        }
    }
}

/// Reads the hub's output from 0 up to `upto`: the part of the trace GitLab already holds,
/// which the checksum still covers.
async fn prefill<D: Dispatcher>(
    shared: &Shared<D>,
    id: &str,
    upto: u64,
) -> Result<Vec<u8>, DispatchError> {
    let mut out = Vec::new();
    while (out.len() as u64) < upto {
        let chunk = shared
            .dispatcher
            .output(id, out.len() as u64, Duration::ZERO)
            .await?;
        if chunk.data.is_empty() {
            break;
        }
        let room = usize::try_from(upto)
            .unwrap_or(usize::MAX)
            .saturating_sub(out.len());
        out.extend_from_slice(&chunk.data[..chunk.data.len().min(room)]);
    }
    Ok(out)
}

/// A committed job: its output copied into the trace, GitLab's cancel and abort relayed,
/// its outcome reported, and the job settled. `cancel` is a cancel GitLab asked for already.
async fn follow<D: Dispatcher>(
    shared: &Shared<D>,
    runner: &Runner,
    mut rec: JobRecord,
    view: JobView,
    mapper: FailureReasonMapper,
    resumed: bool,
    cancel: Option<CancelMode>,
) {
    let gitlab_job = rec.gitlab_job;
    let hub_id = view.id.clone();
    let creds = JobCredentials {
        id: gitlab_job,
        token: Secret::new(rec.job_token.clone()),
    };
    // A resumed trace starts with what GitLab holds, and continues from GitLab's offset.
    let prefix = if resumed && rec.trace_offset > 0 {
        match prefill(shared, &hub_id, rec.trace_offset).await {
            Ok(p) => p,
            Err(e) => {
                log::warn!(job = gitlab_job, error = e.to_string().as_str(); "Could not read back the trace; sending it again");
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    let trace = JobTrace::resume(
        Arc::clone(&runner.client),
        creds,
        Some(mapper),
        trace_settings(shared, runner, rec.debug_trace, rec.timestamps),
        &prefix,
    );
    if resumed {
        log::info!(job = gitlab_job, hub_job = hub_id.as_str(), trace_offset = prefix.len(); "Resumed the job");
    }
    let mut remote = trace.remote_requests();
    let mut abort = shared.shutdown.abort.clone();
    let hub = shared.options.hub.clone();
    let mut view = view;
    let mut interrupted = false;
    let mut aborted_by_gitlab = false;
    let mut remote_open = true;
    let mut output_done = false;
    // When the job's view may be read again, after a failed read.
    let mut view_at = Instant::now();
    let mut view_errors = HubErrors::new(&hub);
    // Set on the runner's abort: how long the hub gets to report the job ended.
    let mut abort_deadline: Option<Instant> = None;
    // The trace offset is written at most every `trace_offset_interval`.
    let mut offset_saved = Instant::now();
    let save_offset = |sent: u64| {
        record(runner, "trace offset", move |s| {
            s.update(gitlab_job, |r| r.trace_offset = sent)
        })
    };
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut pump = std::pin::pin!(pump_output(shared, &hub_id, &trace));
    // The job view's long poll outlives the loop's other wake-ups (the tick, output, GitLab's
    // answers): made anew in each turn, it would be dropped mid-request every second, and
    // with it the connection it held. After a failed read it waits for `view_at` first.
    let (job_id, wait) = (&hub_id, hub.wait);
    let poll_view = |after: u64, at: Instant| async move {
        tokio::time::sleep_until(at).await;
        shared.dispatcher.job(job_id, Some(after), wait).await
    };
    // Boxed instead of `pin!` so the future can be dropped when the loop ends.
    let mut view_poll = Box::pin(poll_view(view.revision, view_at));
    // The strongest cancel asked for, delivered alongside the rest of the job until it lands.
    let (want_cancel, wanted) = watch::channel(cancel);
    let ask_cancel = |mode| {
        want_cancel.send_if_modified(|w| {
            let more = stronger(mode, *w);
            if more {
                *w = Some(mode);
            }
            more
        })
    };
    let mut cancel_call = std::pin::pin!(deliver_cancel(shared, &hub_id, wanted));
    let mut cancel_ended = false;
    loop {
        if output_done && view.state == HubJobState::Finished {
            break;
        }
        tokio::select! {
            r = &mut pump, if !output_done => {
                output_done = true;
                if let Err(e) = r {
                    log::error!(job = gitlab_job, error = e.to_string().as_str(); "The hub lost the job's output");
                    if view.state != HubJobState::Finished {
                        ask_cancel(CancelMode::Immediate);
                    }
                    view.state = HubJobState::Finished;
                    view.result.get_or_insert(lost(e.message, trace.len() as u64));
                }
            }
            v = &mut view_poll, if view.state != HubJobState::Finished => {
                match v {
                    Ok(v) => {
                        view_errors.ok();
                        view = v;
                    }
                    Err(e) if e.kind == ErrorKind::NotFound => {
                        view.state = HubJobState::Finished;
                        view.result = Some(lost(e.message, trace.len() as u64));
                    }
                    Err(e) => {
                        view_at = Instant::now() + view_errors.failed(&hub_id, "Reading the job from the hub", &e);
                    }
                }
                view_poll.set(poll_view(view.revision, view_at));
            }
            changed = remote.changed(), if remote_open => {
                if changed.is_err() {
                    remote_open = false;
                    continue;
                }
                let r = *remote.borrow_and_update();
                if r.abort {
                    aborted_by_gitlab = true;
                    break;
                }
                if r.cancel && ask_cancel(CancelMode::Graceful) {
                    log::info!(job = gitlab_job; "GitLab requested the job to be canceled");
                }
            }
            () = &mut cancel_call, if !cancel_ended => cancel_ended = true,
            _ = tick.tick() => {
                let sent = trace.sent() as u64;
                if sent != rec.trace_offset && offset_saved.elapsed() >= shared.options.trace_offset_interval {
                    rec.trace_offset = sent;
                    offset_saved = Instant::now();
                    save_offset(sent).await;
                }
            }
            () = wait_true(&mut abort), if !interrupted => {
                interrupted = true;
                abort_deadline = Some(Instant::now() + hub.settle_wait);
                ask_cancel(CancelMode::Immediate);
            }
            () = sleep_until(abort_deadline) => {
                log::warn!(job = gitlab_job, hub_job = hub_id.as_str(); "The hub did not report the aborted job ended; reporting it interrupted");
                break;
            }
        }
    }
    // An in-flight read would otherwise hold its connection through the reporting below.
    drop(view_poll);

    if aborted_by_gitlab {
        // GitLab ended the job: stop it now and write nothing more.
        log::warn!(job = gitlab_job; "GitLab ended the job; canceling it");
        ask_cancel(CancelMode::Immediate);
    }
    // An immediate cancel goes on alongside the reporting and the settle until it lands; a
    // graceful one is moot once the job finished.
    let cancel_left = !cancel_ended && *want_cancel.borrow() == Some(CancelMode::Immediate);
    let cancel_call = async {
        if cancel_left {
            cancel_call.as_mut().await;
        }
    };
    if aborted_by_gitlab {
        let reported = async {
            trace.finish().await;
            report_then_settle(runner, gitlab_job, settle_when_over(shared, view)).await;
        };
        alongside(reported, cancel_call).await;
        return;
    }

    let result = view
        .result
        .clone()
        .unwrap_or_else(|| lost("the hub gave no result".to_owned(), trace.len() as u64));
    let reported = async {
        let reported = if interrupted {
            trace
                .fail(FailureReason::new(FailureReason::RUNNER_INTERRUPTED), 0)
                .await
        } else {
            match result.failure {
                None => trace.success().await,
                Some(class) => {
                    trace
                        .fail(FailureReason::from(class), result.exit_code.unwrap_or(0))
                        .await
                }
            }
        };
        match reported {
            Ok(()) => {
                // Unfinished only once the abort's deadline passed: the hub would refuse the
                // settle, which the next start makes.
                let settled =
                    async { view.state == HubJobState::Finished && settle(shared, &hub_id).await };
                report_then_settle(runner, gitlab_job, settled).await;
            }
            // Not settled: the hub keeps the output, and a restarted daemon reports it again.
            Err(e) => {
                log::error!(job = gitlab_job, error = e.to_string().as_str(); "Could not report the job's final state");
                let sent = trace.sent() as u64;
                if sent != rec.trace_offset {
                    save_offset(sent).await;
                }
            }
        }
    };
    alongside(reported, cancel_call).await;
    log::info!(job = gitlab_job, runner = runner.cfg.name.as_str(); "Job finished");
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether `fut` completes within a few milliseconds.
    async fn completes(fut: impl std::future::Future<Output = ()>) -> bool {
        tokio::time::timeout(Duration::from_millis(20), fut)
            .await
            .is_ok()
    }

    /// The requests end only once the loops have ended and no job they took is unrecorded; a
    /// job recorded then dropped counts down once.
    #[tokio::test]
    async fn requests_end_once_every_job_taken_is_recorded() {
        let (handle, shutdown) = ShutdownHandle::new();
        assert!(!completes(handle.requests_ended()).await, "loops still run");
        let mut recorded = Unrecorded::new(&shutdown);
        let unrecorded = Unrecorded::new(&shutdown);
        shutdown.requests_ended.send_replace(true);
        recorded.recorded();
        drop(recorded);
        assert_eq!(*handle.unrecorded.borrow(), 1);
        assert!(
            !completes(handle.requests_ended()).await,
            "a job unrecorded"
        );
        drop(unrecorded);
        assert!(completes(handle.requests_ended()).await);
    }

    /// Stopping the requests is not stopping the relay; a stop or an abort after it is.
    #[test]
    fn only_stop_and_abort_count_as_stopping() {
        let (handle, shutdown) = ShutdownHandle::new();
        handle.stop_requests();
        assert!(shutdown.requests_stopped());
        assert!(!handle.stopping());
        handle.stop();
        assert!(handle.stopping());
        let (handle, shutdown) = ShutdownHandle::new();
        handle.abort();
        assert!(handle.stopping() && shutdown.requests_stopped());
    }

    #[test]
    fn token_expiry_times() {
        assert_eq!(parse_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc("2000-02-29T23:59:59Z"), Some(951_868_799));
        assert_eq!(parse_utc("2026-10-09T12:00:00.123Z"), Some(1_791_547_200));
        assert_eq!(parse_utc("2684-10-16T13:25:59Z"), Some(22_556_669_159));
        // GitLab's "never expires".
        assert_eq!(parse_utc("0001-01-01T00:00:00Z"), None);
        assert_eq!(parse_utc("2026-10-09T12:00:00+02:00"), None);
        assert_eq!(parse_utc("2026-13-09T12:00:00Z"), None);
        assert_eq!(parse_utc(""), None);
    }

    #[test]
    fn error_lines_match_gitlab_runner() {
        assert_eq!(
            error_line("Job failed: exit code 1", None),
            b"\x1b[31;1mERROR: Job failed: exit code 1\x1b[0;m\n"
        );
        // Stamped as the logger's own lines, each line of a message on its own.
        let at = std::time::UNIX_EPOCH + Duration::from_micros(1_791_547_843_123_456);
        assert_eq!(
            String::from_utf8(error_line("one\ntwo", Some(at))).unwrap(),
            "2026-10-09T12:10:43.123456Z 00O \x1b[31;1mERROR: one\n\
             2026-10-09T12:10:43.123456Z 00O two\x1b[0;m\n"
        );
    }

    #[test]
    fn an_immediate_cancel_overrides_a_graceful_one() {
        use CancelMode::{Graceful, Immediate, Other};
        assert!(stronger(Graceful, None));
        assert!(stronger(Immediate, None));
        assert!(stronger(Immediate, Some(Graceful)));
        assert!(!stronger(Graceful, Some(Graceful)));
        assert!(!stronger(Graceful, Some(Immediate)));
        assert!(!stronger(Immediate, Some(Immediate)));
        assert!(!stronger(Graceful, Some(Other)));
        assert!(!stronger(Immediate, Some(Other)));
    }

    // The behaviour of gitlab-runner's commands/health_helper.go: unhealthy after the
    // limit, a forced check once the pause is over.
    #[tokio::test(start_paused = true)]
    async fn health_disables_then_forces_a_check() {
        let cfg: RunnerConfig = {
            let c = Config::parse(
                "[gitlab]\nurl = \"https://g\"\n[[runners]]\ntoken = \"t\"\nunhealthy_interval = 120\n",
                std::path::Path::new("/"),
            )
            .unwrap();
            c.runners[0].clone()
        };
        let mut h = Health::new(&cfg);
        for _ in 0..2 {
            h.mark(false, "r");
            assert!(h.check("r").is_none());
        }
        h.mark(false, "r");
        let wait = h.check("r").expect("disabled after three failures");
        assert!(
            wait >= Duration::from_secs(30) && wait <= Duration::from_secs(120),
            "{wait:?}"
        );
        tokio::time::advance(wait).await;
        assert!(
            h.check("r").is_none(),
            "a check is forced once the pause is over"
        );
        assert_eq!(h.failures, 2);
        h.mark(true, "r");
        assert_eq!(h.failures, 0);
        assert!(h.disabled_until.is_none());
    }
}
