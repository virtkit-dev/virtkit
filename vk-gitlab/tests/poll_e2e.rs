//! The whole runner against a fake GitLab and the fake hub, in the order of
//! docs/gitlab-dispatch.md: capacity, reservation, job request, submission, commit once a
//! node accepted, output from the hub, final state, settle. Each scenario runs twice: with
//! the fake hub in process, and behind its HTTP API through the real hub client.

mod support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::gl::{
    Harness, RUNNER_ID, TOKEN, Via, eventually, job_json, runner_toml, server_status, within,
};
use vk_gitlab::dispatch::{CancelMode, DispatchError, ErrorKind, FailureClass, FakeCall};
use vk_gitlab::trace::TraceBuffer;
use vk_hub_proto::gitlab::{RunnerState, ServerState};
use vk_hub_proto::job::JobSpec;

/// Each scenario, in process and over HTTP.
macro_rules! both {
    ($($name:ident),* $(,)?) => {
        mod direct {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() { super::$name(super::Via::Direct).await })*
        }
        mod http {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() { super::$name(super::Via::Http).await })*
        }
    };
}

both!(
    job_runs_and_reports,
    the_pipeline_source_comes_from_gitlab_not_the_variables,
    no_capacity_no_requests,
    empty_answers_give_the_reservation_back,
    reservation_lost_during_the_request,
    gitlab_cancel_is_graceful_and_reported,
    gitlab_abort_cancels_now_and_writes_nothing_more,
    a_cancel_refused_as_malformed_is_not_sent_again,
    an_immediate_cancel_replaces_a_graceful_one_mid_call,
    a_graceful_cancel_not_taken_ends_with_the_job,
    failure_classes_reach_gitlab_mapped,
    unsupported_jobs_fail_before_submission,
    a_job_the_hub_refuses_is_a_system_failure,
    a_job_not_placed_in_time_is_failed_uncommitted,
    concurrent_bounds_running_jobs,
    shutdown_abort_interrupts_running_jobs,
    an_idle_runner_leaves_the_slot_to_another,
    limit_bounds_a_runners_jobs,
    failing_renewals_do_not_stretch_the_lease,
    stop_lets_a_running_job_finish,
    requests_end_for_an_update_while_jobs_run_on,
    an_unhealthy_runner_backs_off,
    strict_check_interval_paces_requests_after_a_job,
    output_the_hub_lost_fails_the_job,
    abort_reports_a_job_the_hub_never_ends,
    a_runner_not_verified_asks_for_no_job_until_a_verify_succeeds,
    a_running_jobs_view_poll_outlives_the_tick,
    gitlab_is_asked_only_while_the_hub_approves_its_server,
    a_job_of_a_project_not_approved_fails_pointing_at_the_hub,
    a_runner_added_on_the_hub_runs_and_goes_once_removed_and_drained,
);

async fn job_runs_and_reports(via: Via) {
    // A lease no loaded machine outlasts between the reservation and the submission, which
    // this test expects on it.
    let mut h = Harness::unstarted(2, via).await;
    h.options.hub.lease = Duration::from_secs(10);
    h.daemon = h.spawn_daemon();
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(5));
    let (hub_id, sub) = within("a submitted job", h.hub.wait_for_job(1)).await;
    // Reserved before the job was requested, submitted on that reservation.
    let calls = h.hub.calls();
    let FakeCall::Reserve(reservation) = calls[0].clone() else {
        panic!("{calls:?}")
    };
    assert_eq!(sub.reservation.as_deref(), Some(reservation.as_str()));
    assert_eq!(sub.runner.as_deref(), Some("r1"));
    let runners = h.hub.runners();
    assert!(
        !runners.is_empty() && runners.iter().all(|r| r == "r1"),
        "{runners:?}"
    );
    assert!(sub.placement.pool.is_empty());
    assert!(sub.placement.legacy_labels.is_empty());
    assert_eq!(sub.placement.envelope.mem_mib, 8192);
    assert_eq!(sub.request_id.len(), 32);
    let JobSpec::GitlabCi(spec) = &sub.spec;
    assert_eq!(spec.server_url, h.fake.url);
    assert_eq!(spec.token, "jt-5");
    assert_eq!(
        spec.job.runner_id, RUNNER_ID as u64,
        "the ID /runners/verify returned"
    );
    assert_eq!(spec.sources.repo_url, "https://gitlab.example.com/g/p.git");
    assert_eq!(spec.job.pipeline_source, None, "GitLab did not tell it");
    // Not committed until a node accepts it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!h.committed(5), "committed before a node accepted the job");
    h.hub.accept(&hub_id);
    eventually("the commit", || h.committed(5)).await;
    assert_eq!(h.updates(5)[0]["state"], "running");

    // The node's output, masked by the node, is copied byte for byte.
    let out1 = "Running on node-1\nhello [MASKED]\n";
    let out2 = "\u{fffd} bytes as the node cut them\n";
    h.hub.push_output(&hub_id, out1.as_bytes());
    eventually("the first output in the trace", || h.gl.log(5) == out1).await;
    h.hub.push_output(&hub_id, out2.as_bytes());
    h.hub.finish(&hub_id, None, None);
    let fin = h.final_update(5).await;
    assert_eq!(fin["state"], "success");
    let log = h.gl.log(5);
    assert_eq!(log, format!("{out1}{out2}"));
    let mut b = TraceBuffer::new(usize::MAX);
    b.write(log.as_bytes());
    assert_eq!(fin["output"]["checksum"], b.checksum());
    assert_eq!(fin["output"]["bytesize"], log.len());
    within("the settle", h.hub.wait_for_call(FakeCall::Settle(hub_id))).await;
    h.stop().await;
}

async fn the_pipeline_source_comes_from_gitlab_not_the_variables(via: Via) {
    let h = Harness::start(1, via).await;
    h.hub.set_slots("r1", 1);
    let mut job = job_json(5);
    job["job_info"]["pipeline_id"] = 9.into();
    job["variables"] = serde_json::json!([{"key": "CI_PIPELINE_SOURCE", "value": "schedule"}]);
    h.gl.current_jobs.lock().unwrap().insert(
        "jt-5".into(),
        r#"{"id": 5, "ref": "main", "pipeline": {"id": 9, "source": "push"}}"#.into(),
    );
    h.gl.push_job(job);
    let (_, sub) = within("a submitted job", h.hub.wait_for_job(1)).await;
    let JobSpec::GitlabCi(spec) = &sub.spec;
    assert_eq!(spec.job.pipeline_source.as_deref(), Some("push"));
    h.stop().await;
}

async fn no_capacity_no_requests(via: Via) {
    let h = Harness::start(2, via).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(h.fake.requests_to("/api/v4/jobs/request").is_empty());
    assert!(h.hub.calls().is_empty(), "no reservation without capacity");
    h.hub.set_slots("r1", 1);
    eventually("a job request once capacity appears", || {
        !h.fake.requests_to("/api/v4/jobs/request").is_empty()
    })
    .await;
    let hub = h.stop().await;
    assert!(hub.reservations().is_empty(), "released on shutdown");
}

/// Renewals the hub was asked for.
fn renews(hub: &vk_gitlab::dispatch::FakeDispatcher) -> usize {
    hub.calls()
        .iter()
        .filter(|c| matches!(c, FakeCall::Renew(_)))
        .count()
}

async fn empty_answers_give_the_reservation_back(via: Via) {
    let mut h = Harness::unstarted(2, via).await;
    // Hold reply n until the hub has seen at least n renewals in total.
    let hub = h.hub.clone();
    *h.gl.request_hold.lock().unwrap() = Some(Arc::new(move |n| renews(&hub) >= n));
    let started = Instant::now();
    h.daemon = h.spawn_daemon();
    h.hub.set_slots("r1", 1);
    eventually("three job requests", || h.job_requests() >= 3).await;
    // Each request had its own reservation, renewed while the request was out, and released
    // once GitLab answered with nothing.
    eventually("the third release", || {
        h.count_calls(|c| matches!(c, FakeCall::Release(_))) >= 3
    })
    .await;
    let calls = h.hub.calls();
    let reserves = h.count_calls(|c| matches!(c, FakeCall::Reserve(_)));
    let renews = h.count_calls(|c| matches!(c, FakeCall::Renew(_)));
    assert!(reserves >= 3, "{calls:?}");
    assert!(renews >= 3, "renewed every third of the lease: {calls:?}");
    // Idle requests are paced by check_interval (1 s): the nth starts n - 1 s in at the
    // earliest.
    for (n, r) in h
        .fake
        .requests_to("/api/v4/jobs/request")
        .iter()
        .enumerate()
    {
        let at = r.at.duration_since(started);
        assert!(
            at >= Duration::from_secs(n as u64),
            "request {} at {at:?}",
            n + 1
        );
    }
    let hub = h.stop().await;
    assert!(hub.reservations().is_empty(), "released on shutdown");
}

async fn reservation_lost_during_the_request(via: Via) {
    let mut h = Harness::unstarted(2, via).await;
    // Allow time under load to drop the reservation before its lease expires.
    let lease = Duration::from_secs(3);
    h.options.hub.lease = lease;
    h.daemon = h.spawn_daemon();
    // Wait a full lease after refusing renewals so the reservation expires even if the
    // runner never sees a refusal.
    let lost_at: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let lost = Arc::clone(&lost_at);
    *h.gl.request_hold.lock().unwrap() = Some(Arc::new(move |_| {
        lost.lock().unwrap().is_some_and(|at| at.elapsed() >= lease)
    }));
    h.gl.push_job(job_json(6));
    h.hub.set_slots("r1", 1);
    let mut r = None;
    eventually("a reservation", || {
        r = h.hub.reservations().into_iter().next();
        r.is_some()
    })
    .await;
    let r = r.unwrap();
    // No renewal succeeds from here, as none does once the reservation is dropped.
    let gone = DispatchError::new(ErrorKind::ReservationGone, "reservation gone");
    h.hub.refuse_renew(Some(gone));
    *lost_at.lock().unwrap() = Some(Instant::now());
    h.hub.drop_reservation(&r);
    let (hub_id, sub) = within("a submitted job", h.hub.wait_for_job(1)).await;
    h.hub.refuse_renew(None);
    assert_eq!(
        sub.reservation, None,
        "a lost reservation is not submitted on"
    );
    // The fake hub's tickets name their admissions; the in-process fake, its reservations.
    let admission = match &h.http_hub {
        Some(hub) => hub.first_ticket().unwrap(),
        None => r.clone(),
    };
    assert_eq!(
        sub.admission,
        Some(admission),
        "the job keeps its claimed admission after lease loss"
    );
    assert_eq!(sub.place_within, Duration::from_secs(1));
    // The hub found no node within place_within.
    h.hub.finish(&hub_id, Some(FailureClass::NoCapacity), None);
    assert_eq!(
        h.final_update(6).await["failure_reason"],
        "runner_system_failure"
    );
    h.stop().await;
}

async fn gitlab_cancel_is_graceful_and_reported(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(7));
    let (hub_id, _) = h.accepted_job(1).await;
    h.hub.push_output(&hub_id, b"working\n");
    eventually("output", || !h.gl.log(7).is_empty()).await;
    h.gl.set_status(7, "canceling");
    within(
        "a graceful cancel",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id.clone(), CancelMode::Graceful)),
    )
    .await;
    h.gl.clear_status(7);
    h.hub.push_output(&hub_id, b"running after_script\n");
    h.hub.finish(&hub_id, Some(FailureClass::Canceled), None);
    let fin = h.final_update(7).await;
    assert_eq!(fin["state"], "failed");
    // GitLab keeps the job canceled; `job_canceled` is not a reason it knows.
    assert_eq!(fin["failure_reason"], "unknown_failure");
    assert_eq!(h.gl.log(7), "working\nrunning after_script\n");
    assert!(
        !h.hub
            .calls()
            .contains(&FakeCall::Cancel(hub_id, CancelMode::Immediate))
    );
    h.stop().await;
}

async fn gitlab_abort_cancels_now_and_writes_nothing_more(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(8));
    let (hub_id, _) = h.accepted_job(1).await;
    h.gl.set_status(8, "canceled");
    h.hub.push_output(&hub_id, b"x\n");
    within(
        "an immediate cancel",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id.clone(), CancelMode::Immediate)),
    )
    .await;
    h.hub.finish(&hub_id, Some(FailureClass::Canceled), None);
    within("the settle", h.hub.wait_for_call(FakeCall::Settle(hub_id))).await;
    assert!(
        h.updates(8).iter().all(|b| b["state"] == "running"),
        "no final state after GitLab ended the job"
    );
    h.stop().await;
}

/// Cancels of job `hub_id` the hub was asked for.
fn cancels(h: &Harness, hub_id: &str) -> usize {
    h.hub
        .calls()
        .iter()
        .filter(|c| matches!(c, FakeCall::Cancel(id, _) if id == hub_id))
        .count()
}

async fn a_cancel_refused_as_malformed_is_not_sent_again(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(41));
    let (hub_id, _) = h.accepted_job(1).await;
    h.hub
        .refuse_cancels([DispatchError::new(ErrorKind::Invalid, "malformed")]);
    h.gl.set_status(41, "canceling");
    within(
        "a graceful cancel",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id.clone(), CancelMode::Graceful)),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(cancels(&h, &hub_id), 1);
    // An immediate one is still sent.
    h.gl.set_status(41, "canceled");
    h.hub.push_output(&hub_id, b"x\n");
    within(
        "an immediate cancel",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id.clone(), CancelMode::Immediate)),
    )
    .await;
    h.hub.finish(&hub_id, Some(FailureClass::Canceled), None);
    within("the settle", h.hub.wait_for_call(FakeCall::Settle(hub_id))).await;
    h.stop().await;
}

async fn an_immediate_cancel_replaces_a_graceful_one_mid_call(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(42));
    let (hub_id, _) = h.accepted_job(1).await;
    h.hub.hold_cancels(true);
    h.gl.set_status(42, "canceling");
    within(
        "a graceful cancel",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id.clone(), CancelMode::Graceful)),
    )
    .await;
    // GitLab ends the job while the graceful cancel is unanswered.
    h.gl.set_status(42, "canceled");
    h.hub.push_output(&hub_id, b"x\n");
    within(
        "an immediate cancel",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id.clone(), CancelMode::Immediate)),
    )
    .await;
    h.hub.hold_cancels(false);
    h.hub.finish(&hub_id, Some(FailureClass::Canceled), None);
    within("the settle", h.hub.wait_for_call(FakeCall::Settle(hub_id))).await;
    h.stop().await;
}

async fn a_graceful_cancel_not_taken_ends_with_the_job(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(43));
    let (hub_id, _) = h.accepted_job(1).await;
    h.hub.refuse_cancels(
        std::iter::repeat_with(|| DispatchError::new(ErrorKind::Unavailable, "busy")).take(1000),
    );
    h.gl.set_status(43, "canceling");
    eventually("a graceful cancel retried", || cancels(&h, &hub_id) >= 2).await;
    h.gl.clear_status(43);
    h.hub.finish(&hub_id, None, None);
    assert_eq!(h.final_update(43).await["state"], "success");
    within(
        "the settle",
        h.hub.wait_for_call(FakeCall::Settle(hub_id.clone())),
    )
    .await;
    let sent = cancels(&h, &hub_id);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(cancels(&h, &hub_id), sent, "no cancel once the job ended");
    h.stop().await;
}

async fn failure_classes_reach_gitlab_mapped(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(9));
    let (hub_id, _) = h.accepted_job(1).await;
    h.hub
        .finish(&hub_id, Some(FailureClass::ImagePull), Some(2));
    let fin = h.final_update(9).await;
    assert_eq!(fin["state"], "failed");
    // `image_pull_failure` is not in this GitLab's list: its older equivalent.
    assert_eq!(fin["failure_reason"], "runner_system_failure");
    assert_eq!(fin["exit_code"], 2);
    h.stop().await;
}

async fn unsupported_jobs_fail_before_submission(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    let mut job = job_json(10);
    job["image"] =
        serde_json::json!({"name": "alpine", "executor_opts": {"docker": {"blammo": 1}}});
    h.gl.push_job(job);
    let fin = h.final_update(10).await;
    assert_eq!(fin["state"], "failed");
    assert_eq!(fin["failure_reason"], "runner_system_failure");
    assert_eq!(fin["exit_code"], 3);
    assert!(
        h.gl.log(10)
            .contains("Unsupported \"image\" options [blammo]")
    );
    assert!(!h.committed(10));

    let mut job = job_json(11);
    job["secrets"] = serde_json::json!({"K": {"vault": {"path": "p"}}});
    h.gl.push_job(job);
    let fin = h.final_update(11).await;
    // runner_configuration_error, mapped for a GitLab that does not know it
    assert_eq!(fin["failure_reason"], "script_failure");
    let log = h.gl.log(11);
    assert!(log.contains("external secrets are not supported"));
    // The runner's own line is stamped as gitlab-runner stamps it.
    assert_eq!(log.get(26..45), Some("Z 00O \x1b[31;1mERROR:"), "{log:?}");

    let mut job = job_json(12);
    job["run"] = serde_json::json!("[{\"name\":\"s\",\"script\":\"true\"}]");
    job["variables"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"key": "FF_TIMESTAMPS", "value": "false"}));
    h.gl.push_job(job);
    let fin = h.final_update(12).await;
    assert_eq!(fin["failure_reason"], "script_failure");
    assert!(h.gl.log(12).starts_with("\x1b[31;1mERROR: "));
    assert!(
        !h.hub
            .calls()
            .iter()
            .any(|c| matches!(c, FakeCall::Submit { .. }))
    );
    h.stop().await;
}

async fn a_job_the_hub_refuses_is_a_system_failure(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.hub
        .refuse_submit(DispatchError::new(ErrorKind::TooLarge, "spec over 512 KiB"));
    h.gl.push_job(job_json(13));
    let fin = h.final_update(13).await;
    assert_eq!(fin["state"], "failed");
    assert_eq!(fin["failure_reason"], "runner_system_failure");
    assert!(
        h.gl.log(13)
            .contains("the fleet did not take the job: spec over 512 KiB")
    );
    assert!(!h.committed(13));
    h.stop().await;
}

async fn a_job_not_placed_in_time_is_failed_uncommitted(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(14));
    let (hub_id, _) = within("a submitted job", h.hub.wait_for_job(1)).await;
    h.hub.finish(&hub_id, Some(FailureClass::NoCapacity), None);
    let fin = h.final_update(14).await;
    assert_eq!(fin["state"], "failed");
    assert_eq!(fin["failure_reason"], "runner_system_failure");
    assert!(!h.committed(14));
    assert!(h.gl.log(14).contains("could not place the job"));
    within("the settle", h.hub.wait_for_call(FakeCall::Settle(hub_id))).await;
    h.stop().await;
}

async fn concurrent_bounds_running_jobs(via: Via) {
    let h = Harness::start(1, via).await;
    h.hub.set_slots("r1", 5);
    h.gl.push_job(job_json(15));
    h.gl.push_job(job_json(16));
    let (first, _) = h.accepted_job(1).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        h.fake.requests_to("/api/v4/jobs/request").len(),
        1,
        "concurrent = 1 holds the next request back"
    );
    h.hub.finish(&first, None, None);
    let (second, sub) = h.accepted_job(2).await;
    assert_eq!(sub.gitlab_job, 16);
    h.hub.finish(&second, None, None);
    h.final_update(16).await;
    h.stop().await;
}

async fn shutdown_abort_interrupts_running_jobs(via: Via) {
    let mut h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(17));
    let (hub_id, _) = h.accepted_job(1).await;
    h.daemon.stop_handle().abort();
    within(
        "an immediate cancel on shutdown",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id.clone(), CancelMode::Immediate)),
    )
    .await;
    h.hub.finish(&hub_id, Some(FailureClass::Canceled), None);
    let fin = h.final_update(17).await;
    assert_eq!(fin["state"], "failed");
    assert_eq!(fin["failure_reason"], "runner_interrupted");
    h.daemon.join().await;
}

async fn an_idle_runner_leaves_the_slot_to_another(via: Via) {
    // One slot over two runners: the idle one must not keep it.
    let h = Harness::start_with(
        1,
        via,
        runner_toml("r1", TOKEN, "") + &runner_toml("r2", "glrt-other-token", ""),
    )
    .await;
    h.hub.set_slots("r1", 5);
    h.hub.set_slots("r2", 5);
    h.gl.push_job_for("glrt-other-token", job_json(20));
    let (hub_id, sub) = h.accepted_job(1).await;
    assert_eq!(sub.gitlab_job, 20);
    h.hub.finish(&hub_id, None, None);
    assert_eq!(h.final_update(20).await["state"], "success");
    h.stop().await;
}

async fn limit_bounds_a_runners_jobs(via: Via) {
    let h = Harness::start_with(
        5,
        via,
        runner_toml("r1", TOKEN, "limit = 1\nrequest_concurrency = 2\n"),
    )
    .await;
    h.hub.set_slots("r1", 5);
    h.gl.push_job(job_json(21));
    h.gl.push_job(job_json(22));
    let (first, _) = h.accepted_job(1).await;
    let reqs = h.job_requests();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        h.job_requests(),
        reqs,
        "limit = 1 holds the next request back"
    );
    h.hub.finish(&first, None, None);
    let (second, sub) = h.accepted_job(2).await;
    assert_eq!(sub.gitlab_job, 22);
    h.hub.finish(&second, None, None);
    h.final_update(22).await;
    h.stop().await;
}

async fn failing_renewals_do_not_stretch_the_lease(via: Via) {
    let mut h = Harness::unstarted(2, via).await;
    // Renewals fail and retry every retry_pause until expiry. Hold the reply for a full
    // lease from request arrival (after the grant) and at least two renewal attempts.
    let lease = Duration::from_secs(3);
    h.options.hub.lease = lease;
    h.daemon = h.spawn_daemon();
    *h.gl.request_delay.lock().unwrap() = Some(lease);
    let hub = h.hub.clone();
    *h.gl.request_hold.lock().unwrap() = Some(Arc::new(move |_| renews(&hub) >= 2));
    h.hub
        .refuse_renew(Some(DispatchError::new(ErrorKind::Unavailable, "hub down")));
    h.gl.push_job(job_json(23));
    h.hub.set_slots("r1", 2);
    let (hub_id, sub) = within("a submitted job", h.hub.wait_for_job(1)).await;
    assert_eq!(
        sub.reservation, None,
        "a lease that ran out is not submitted on"
    );
    assert!(h.count_calls(|c| matches!(c, FakeCall::Renew(_))) >= 2);
    h.hub.refuse_renew(None);
    h.hub.accept(&hub_id);
    h.hub.finish(&hub_id, None, None);
    h.final_update(23).await;
    h.stop().await;
}

async fn stop_lets_a_running_job_finish(via: Via) {
    let mut h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(24));
    let (hub_id, _) = h.accepted_job(1).await;
    h.daemon.stop_handle().stop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(h.daemon.is_running(), "returned with a job running");
    h.hub.push_output(&hub_id, b"done\n");
    h.hub.finish(&hub_id, None, None);
    assert_eq!(h.final_update(24).await["state"], "success");
    h.daemon.join().await;
    assert_eq!(h.gl.log(24), "done\n");
    assert!(h.hub.calls().contains(&FakeCall::Settle(hub_id)));
    assert!(h.hub.reservations().is_empty());
    assert_eq!(
        h.count_calls(|c| matches!(c, FakeCall::Cancel(..))),
        0,
        "a stop cancels nothing"
    );
}

/// An update ends job requests while the running job continues; `stopping()` stays false.
async fn requests_end_for_an_update_while_jobs_run_on(via: Via) {
    let mut h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(25));
    let (hub_id, _) = h.accepted_job(1).await;
    let handle = h.daemon.stop_handle();
    handle.stop_requests();
    within("the job requests to end", handle.requests_ended()).await;
    let requests = h.job_requests();
    assert!(!handle.stopping());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(h.daemon.is_running(), "returned with a job running");
    h.hub.push_output(&hub_id, b"done\n");
    h.hub.finish(&hub_id, None, None);
    assert_eq!(h.final_update(25).await["state"], "success");
    h.daemon.join().await;
    assert_eq!(h.job_requests(), requests, "asked GitLab for a job after");
    assert_eq!(
        h.count_calls(|c| matches!(c, FakeCall::Cancel(..))),
        0,
        "an update cancels nothing"
    );
}

async fn an_unhealthy_runner_backs_off(via: Via) {
    let h = Harness::start_with(
        2,
        via,
        runner_toml("r1", TOKEN, "unhealthy_requests_limit = 2\n"),
    )
    .await;
    h.gl.forbidden.lock().unwrap().insert(TOKEN.to_owned());
    h.hub.set_slots("r1", 1);
    eventually("two refused requests", || h.job_requests() >= 2).await;
    let second = h.fake.requests_to("/api/v4/jobs/request")[1].at;
    // The 30 s backoff starts on the second refusal. Measuring from request arrival
    // is conservative.
    tokio::time::sleep(Duration::from_millis(3000)).await;
    let requests = h.job_requests();
    if second.elapsed() < Duration::from_secs(30) {
        assert_eq!(requests, 2);
    }
    let hub = h.stop().await;
    assert!(hub.reservations().is_empty());
}

/// Measures from just before daemon startup to the second job request at the fake GitLab.
/// One request loop serves two waiting jobs with `extra` in the runner's configuration.
async fn second_request_after(via: Via, extra: &str) -> Duration {
    let mut h = Harness::unstarted(5, via).await;
    h.runners = runner_toml("r1", TOKEN, extra);
    // Make jobs and capacity available before the first poll.
    h.gl.push_job(job_json(25));
    h.gl.push_job(job_json(26));
    h.hub.set_slots("r1", 5);
    // Start the clock before the runner can claim its first polling turn.
    let started = Instant::now();
    h.daemon = h.spawn_daemon();
    eventually("the second request", || h.job_requests() >= 2).await;
    let at = h.fake.requests_to("/api/v4/jobs/request")[1]
        .at
        .duration_since(started);
    let mut daemon = h.daemon;
    daemon.stop_handle().abort();
    daemon.join().await;
    at
}

async fn strict_check_interval_paces_requests_after_a_job(via: Via) {
    // Strict polling keeps the check interval after a job, as after an empty response.
    let at = second_request_after(via, "check_interval = 2\nstrict_check_interval = true\n").await;
    assert!(at >= Duration::from_secs(2), "{at:?}");
    // A non-strict runner polls again after a job. Its next scheduled turn is an hour away.
    second_request_after(via, "check_interval = 3600\n").await;
}

async fn output_the_hub_lost_fails_the_job(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(27));
    let (hub_id, _) = h.accepted_job(1).await;
    h.hub.push_output(&hub_id, b"0123456789\n");
    eventually("the output", || !h.gl.log(27).is_empty()).await;
    // Shorter than what was copied: the offset is out of range.
    h.hub.truncate_output(&hub_id, 3);
    let fin = h.final_update(27).await;
    assert_eq!(fin["state"], "failed");
    assert_eq!(fin["failure_reason"], "runner_system_failure");
    // The node is told to stop the job it can no longer report.
    within(
        "an immediate cancel",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id, CancelMode::Immediate)),
    )
    .await;
    h.stop().await;
}

async fn abort_reports_a_job_the_hub_never_ends(via: Via) {
    let mut h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(28));
    let (hub_id, _) = h.accepted_job(1).await;
    h.daemon.stop_handle().abort();
    within(
        "an immediate cancel on shutdown",
        h.hub
            .wait_for_call(FakeCall::Cancel(hub_id, CancelMode::Immediate)),
    )
    .await;
    // The node never reports the job ended: after settle_wait it is interrupted anyway.
    let fin = h.final_update(28).await;
    assert_eq!(fin["failure_reason"], "runner_interrupted");
    h.daemon.join().await;
}

async fn a_runner_not_verified_asks_for_no_job_until_a_verify_succeeds(via: Via) {
    let mut h = Harness::unstarted(2, via).await;
    *h.gl.verify_failures.lock().unwrap() = 1;
    h.daemon = h.spawn_daemon();
    h.hub.set_slots("r1", 1);
    let status = h.daemon.status.clone().unwrap();
    // The hub would refuse it: neither GitLab nor the hub is asked.
    eventually("the runner reported unverified", || {
        status
            .runner_status("r1")
            .is_some_and(|r| r.state == RunnerState::Unhealthy && !r.runner.verified)
    })
    .await;
    assert_eq!(h.count_calls(|c| matches!(c, FakeCall::Reserve(..))), 0);
    assert_eq!(h.job_requests(), 0);
    // Verified again without waiting for a job, which it could not get.
    h.gl.push_job(job_json(29));
    let (hub_id, sub) = h.accepted_job(1).await;
    let JobSpec::GitlabCi(spec) = &sub.spec;
    assert_eq!(spec.job.runner_id, RUNNER_ID as u64);
    assert_eq!(h.fake.requests_to("/api/v4/runners/verify").len(), 2);
    h.hub.finish(&hub_id, None, None);
    h.final_update(29).await;
    h.stop().await;
}

async fn a_running_jobs_view_poll_outlives_the_tick(via: Via) {
    let mut h = Harness::unstarted(2, via).await;
    h.options.hub.wait = Duration::from_secs(5);
    h.daemon = h.spawn_daemon();
    h.hub.set_slots("r1", 1);
    h.gl.push_job(job_json(40));
    let (hub_id, _) = h.accepted_job(1).await;
    let started = Instant::now();
    let reads = h.hub.view_reads(&hub_id);
    // Three ticks of the follow loop, within one long poll.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let more = h.hub.view_reads(&hub_id) - reads;
    // The read in flight may end and the next start; each later one waits out its 5 s.
    let elapsed = started.elapsed();
    let bound = 1 + elapsed.as_secs() / 5;
    assert!(
        more as u64 <= bound,
        "{more} reads of the job's view in {elapsed:?}"
    );
    h.hub.finish(&hub_id, None, None);
    assert_eq!(h.final_update(40).await["state"], "success");
    h.stop().await;
}

async fn gitlab_is_asked_only_while_the_hub_approves_its_server(via: Via) {
    let mut h = Harness::unstarted(2, via).await;
    h.server = ServerState::Pending;
    h.daemon = h.spawn_daemon();
    h.hub.set_slots("r1", 1);
    let status = h.daemon.status.clone().unwrap();
    eventually("verified", || {
        status
            .runner_status("r1")
            .is_some_and(|r| r.runner.verified && r.runner.runner_id == Some(RUNNER_ID as u64))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(h.job_requests(), 0, "a pending server is not polled");
    assert_eq!(
        h.count_calls(|c| matches!(c, FakeCall::Reserve(..))),
        0,
        "nor is capacity reserved for it"
    );
    assert_eq!(
        status.runner_status("r1").unwrap().state,
        RunnerState::ServerPending
    );
    status.set_server(Some(server_status(ServerState::Approved)));
    eventually("a job request", || h.job_requests() > 0).await;
    eventually("polling reported", || {
        status.runner_status("r1").unwrap().state == RunnerState::Polling
    })
    .await;
    for state in [ServerState::Rejected, ServerState::Rebound] {
        status.set_server(Some(server_status(state)));
        // A request in flight finishes, then the loop waits for an approval; none follows.
        eventually("the runner reported its server pending", || {
            status.runner_status("r1").unwrap().state == RunnerState::ServerPending
        })
        .await;
        let requests = h.job_requests();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(h.job_requests(), requests, "{state:?}: no more requests");
    }
    // A job taken meanwhile would still run: only new requests wait.
    h.stop().await;
}

async fn a_job_of_a_project_not_approved_fails_pointing_at_the_hub(via: Via) {
    let h = Harness::start(2, via).await;
    h.hub.set_slots("r1", 2);
    let page = "https://ui.example.com:8444/gitlab/gl/projects/12";
    for (id, kind, url, said) in [
        (
            60,
            ErrorKind::ApprovalPending,
            None,
            "is waiting for approval on the fleet hub https://hub.example.com.".to_owned(),
        ),
        (
            61,
            ErrorKind::ProjectRejected,
            None,
            "was rejected on the fleet hub https://hub.example.com.".to_owned(),
        ),
        // A hub serving a UI links the project's page there instead of the hub as enrolled.
        (
            62,
            ErrorKind::ApprovalPending,
            Some(page),
            format!("is waiting for approval on the fleet hub: {page}\n"),
        ),
        (
            63,
            ErrorKind::ProjectRejected,
            Some(page),
            format!("was rejected on the fleet hub: {page}\n"),
        ),
    ] {
        h.hub.refuse_submit(DispatchError {
            approval_url: url.map(str::to_owned),
            ..DispatchError::new(kind, "refused")
        });
        let mut job = job_json(id);
        job["job_info"]["project_id"] = 12.into();
        job["features"]["failure_reasons"]
            .as_array_mut()
            .unwrap()
            .push("runner_configuration_error".into());
        h.gl.push_job(job);
        let fin = h.final_update(id).await;
        assert_eq!(fin["state"], "failed");
        assert_eq!(
            fin["failure_reason"], "runner_configuration_error",
            "{kind:?}"
        );
        let log = h.gl.log(id);
        assert!(
            log.contains(&format!("ERROR: project g/p (ID 12) {said}")),
            "{log}"
        );
        assert!(log.contains("operator"), "{log}");
        assert!(!h.committed(id));
        eventually("the job dropped", || {
            vk_gitlab::state::StateFile::read(&h.state_dir.join("r1.json"))
                .unwrap()
                .is_empty()
        })
        .await;
    }
    // Refused once each, not resubmitted.
    assert_eq!(h.count_calls(|c| matches!(c, FakeCall::Submit { .. })), 4);
    h.stop().await;
}

/// A runner added on the hub takes jobs at once. Removed, it asks for no more, while its job
/// runs to the end, across a restart; then its files go, and its name.
async fn a_runner_added_on_the_hub_runs_and_goes_once_removed_and_drained(via: Via) {
    use vk_hub_proto::gitlab::RunnerToken;
    let mut h = Harness::unstarted(2, via).await;
    h.runners = "[hub]\nallow = [\"runners\"]\n".to_owned();
    h.daemon = h.spawn_daemon();
    h.hub.set_slots("r1", 1);
    let added_by = "c".repeat(32);
    let placement = vk_hub_proto::gitlab::RunnerPlacement {
        envelope: vk_gitlab::dispatch::Envelope {
            mem_mib: 8192,
            cpus: 4,
            disk_bytes: 10 << 30,
        },
    };
    let runners = h.daemon.runners.clone().unwrap();
    let id = runners
        .add(
            &added_by,
            "r1",
            &RunnerToken::new(TOKEN),
            &placement,
            None,
            1,
        )
        .await
        .unwrap();
    assert_eq!(id, RUNNER_ID as u64);
    h.gl.push_job(job_json(40));
    let (hub_id, sub) = h.accepted_job(1).await;
    assert_eq!(sub.runner.as_deref(), Some("r1"));

    runners.remove("r1", id, &added_by).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let requests = h.job_requests();
    h.gl.push_job(job_json(41));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        h.job_requests(),
        requests,
        "a removed runner asked for a job"
    );
    let file = h.state_dir.join("runners/r1.toml");
    assert!(file.exists(), "gone with a job running");

    // A restart resumes the job, and asks for none.
    h.daemon.kill();
    h.daemon = h.spawn_daemon();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        h.job_requests(),
        requests,
        "a removed runner asked for a job"
    );
    let status = h.daemon.status.clone().unwrap();
    assert!(status.inventory().runners.iter().any(|r| r.name == "r1"));
    h.hub.push_output(&hub_id, b"done\n");
    h.hub.finish(&hub_id, None, None);
    assert_eq!(h.final_update(40).await["state"], "success");
    eventually("the removed runner's files to go", || {
        !file.exists() && !h.state_dir.join("r1.json").exists()
    })
    .await;
    eventually("the removed runner to go from the inventory", || {
        status.inventory().runners.is_empty()
    })
    .await;
    h.stop().await;
}
