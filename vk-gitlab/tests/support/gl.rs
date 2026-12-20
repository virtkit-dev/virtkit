//! GitLab's side of an end-to-end test, and a harness running the daemon against it with
//! the fake hub — in process, or behind the fake hub's HTTP API through the real client.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vk_gitlab::config::Config;
use vk_gitlab::dispatch::{FakeCall, FakeDispatcher, Submission};
use vk_gitlab::hub::{HubClient, HubRetry, Link};
use vk_gitlab::poll::{self, HubTimings, RunOptions, ShutdownHandle};
use vk_gitlab::relay::{self, Enrollment};
use vk_gitlab::runners::{self, Runners};
use vk_gitlab::session::{self, Status};
use vk_gitlab::trace::TraceSettings;
use vk_gitlab::update::Updater;
use vk_hub_proto::gitlab::{ServerState, ServerStatus};

use super::fakehub::{FakeHub, TEST_RELAY_ID};
use super::{FakeGitLab, Recorded, Reply, TEST_SYSTEM_ID, Until};

/// The runner ID the fake GitLab's `/runners/verify` answers.
pub const RUNNER_ID: i64 = 77;
/// The hub's URL as the daemon names it in a job's trace.
pub const TEST_HUB: &str = "https://hub.example.com";
/// The token of the default runner, `r1`.
pub const TOKEN: &str = "glrt-test-token";

/// What a job request waits for, given its number.
pub type RequestHold = Arc<dyn Fn(usize) -> bool + Send + Sync>;

/// GitLab: jobs to hand out per runner token, the `Job-Status` of each job, and each job's
/// log as the patches assembled it — a patch must start where the log ends (or at 0, a
/// reset), else it is answered 416 with the log's length, as GitLab does.
#[derive(Default)]
pub struct Gl {
    pub queues: Mutex<HashMap<String, VecDeque<String>>>,
    /// Runner tokens whose job requests are answered 403.
    pub forbidden: Mutex<HashSet<String>>,
    /// How many `/runners/verify` requests to answer 400 first.
    pub verify_failures: Mutex<u32>,
    /// Whether `/runners/verify` refuses the token (403).
    pub verify_refused: Mutex<bool>,
    pub status: Mutex<HashMap<i64, String>>,
    pub logs: Mutex<HashMap<i64, Vec<u8>>>,
    /// How long each job request waits before it is answered.
    pub request_delay: Mutex<Option<Duration>>,
    /// What the `n`th job request (from 1) waits for before it is answered, past any delay.
    pub request_hold: Mutex<Option<RequestHold>>,
    /// Job requests received.
    pub job_requests: std::sync::atomic::AtomicUsize,
    /// Response bodies for `GET /api/v4/job`, keyed by job token. Unknown tokens get 401.
    pub current_jobs: Mutex<HashMap<String, String>>,
}

impl Gl {
    pub fn handler(self: &Arc<Self>) -> impl Fn(&Recorded) -> Reply + Send + Sync + 'static {
        let gl = Arc::clone(self);
        move |r: &Recorded| {
            if r.path == "/api/v4/runners/verify" {
                let mut failures = gl.verify_failures.lock().unwrap();
                if *failures > 0 {
                    *failures -= 1;
                    return Reply::status(400);
                }
                if *gl.verify_refused.lock().unwrap() {
                    return Reply::status(403);
                }
                return Reply::status(200).json(&format!(r#"{{"id": {RUNNER_ID}}}"#));
            }
            if r.path == "/api/v4/jobs/request" {
                let n = 1 + gl
                    .job_requests
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let token = r.json()["token"].as_str().unwrap_or_default().to_owned();
                if gl.forbidden.lock().unwrap().contains(&token) {
                    return Reply::status(403);
                }
                let next = gl
                    .queues
                    .lock()
                    .unwrap()
                    .get_mut(&token)
                    .and_then(VecDeque::pop_front);
                let reply = match next {
                    Some(job) => Reply::status(201).json(&job),
                    None => Reply::status(204),
                };
                let reply = match *gl.request_delay.lock().unwrap() {
                    Some(d) => reply.after(d),
                    None => reply,
                };
                return match gl.request_hold.lock().unwrap().clone() {
                    Some(hold) => reply.until(Until(Arc::new(move || hold(n)))),
                    None => reply,
                };
            }
            if r.path == "/api/v4/job" {
                return match gl.current_jobs.lock().unwrap().get(r.header("job-token")) {
                    Some(body) => Reply::status(200).json(body),
                    None => Reply::status(401),
                };
            }
            let Some(rest) = r.path.strip_prefix("/api/v4/jobs/") else {
                return Reply::status(404);
            };
            let (id, is_trace) = match rest.strip_suffix("/trace") {
                Some(id) => (id, true),
                None => (rest, false),
            };
            let Ok(id) = id.parse::<i64>() else {
                return Reply::status(404);
            };
            let status = gl.status.lock().unwrap().get(&id).cloned();
            let reply = if is_trace {
                let start: usize = r
                    .header("content-range")
                    .split('-')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut logs = gl.logs.lock().unwrap();
                let log = logs.entry(id).or_default();
                if start != 0 && start != log.len() {
                    return Reply::status(416).header("Range", &format!("0-{}", log.len()));
                }
                log.truncate(start);
                log.extend_from_slice(&r.body);
                Reply::status(202)
            } else {
                Reply::status(200)
            };
            match status {
                Some(s) => reply.header("Job-Status", &s),
                None => reply,
            }
        }
    }

    pub fn push_job(&self, job: serde_json::Value) {
        self.push_job_for(TOKEN, job);
    }

    pub fn push_job_for(&self, token: &str, job: serde_json::Value) {
        self.queues
            .lock()
            .unwrap()
            .entry(token.to_owned())
            .or_default()
            .push_back(job.to_string());
    }

    pub fn set_status(&self, id: i64, status: &str) {
        self.status.lock().unwrap().insert(id, status.to_owned());
    }

    pub fn clear_status(&self, id: i64) {
        self.status.lock().unwrap().remove(&id);
    }

    pub fn log(&self, id: i64) -> String {
        String::from_utf8_lossy(self.logs.lock().unwrap().get(&id).map_or(&[][..], |v| v))
            .into_owned()
    }
}

/// A job whose GitLab knows `runner_interrupted`, but not `job_canceled` (no GitLab does),
/// `image_pull_failure` or `runner_configuration_error`.
pub fn job_json(id: i64) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "token": format!("jt-{id}"),
        "job_info": {"name": "build", "project_full_path": "g/p"},
        "git_info": {"repo_url": "https://gitlab-ci-token:jt@gitlab.example.com/g/p.git", "ref": "main"},
        "runner_info": {"timeout": 3600},
        "variables": [{"key": "SECRET", "value": "s3cr3t", "masked": true}],
        "steps": [{"name": "script", "script": ["true"], "timeout": 3600, "when": "on_success"}],
        "features": {"failure_reasons": [
            "script_failure", "runner_system_failure", "job_execution_timeout",
            "runner_interrupted"
        ]}
    })
}

/// The directory every [`temp_dir`] of this test process is in.
static SCRATCH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Create a private directory with mkdtemp(3) on first use to avoid PID-reuse collisions.
/// Clean it up on normal process exit, including after test failures.
fn scratch() -> &'static Path {
    extern "C" fn remove_scratch() {
        use std::io::Write as _;
        if let Some(dir) = SCRATCH.get()
            && let Err(err) = std::fs::remove_dir_all(dir)
        {
            // Not eprintln!: a panic cannot unwind out of this callback.
            let _ = writeln!(std::io::stderr(), "cannot remove {}: {err}", dir.display());
        }
    }
    SCRATCH.get_or_init(|| {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let template = std::env::temp_dir().join("vk-gitlab-test-XXXXXX");
        let mut template = std::ffi::CString::new(template.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        // SAFETY: `template` is a NUL-terminated buffer mkdtemp rewrites in place.
        let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        assert!(
            !made.is_null(),
            "mkdtemp: {}",
            std::io::Error::last_os_error()
        );
        template.pop();
        let dir = PathBuf::from(std::ffi::OsString::from_vec(template));
        // SAFETY: atexit(3) only records the function, which takes no arguments.
        if unsafe { libc::atexit(remove_scratch) } != 0 {
            let _ = std::fs::remove_dir(&dir); // just made, still empty
            panic!("atexit: cannot register the removal of {}", dir.display());
        }
        dir
    })
}

/// Create a private directory named for `what` and a process-local sequence number.
pub fn temp_dir(what: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = scratch().join(format!("{what}-{n}"));
    // A state directory must be private; failing if it exists, it is this call's alone.
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&dir)
        .unwrap();
    dir
}

pub fn options() -> RunOptions {
    RunOptions {
        trace: TraceSettings {
            update_interval: Duration::from_millis(50),
            force_send_interval: Duration::from_millis(100),
            ..Default::default()
        },
        retry: Default::default(),
        hub: HubTimings {
            lease: Duration::from_millis(300),
            wait: Duration::from_millis(200),
            place_within: Duration::from_secs(1),
            retry_pause: Duration::from_millis(50),
            settle_wait: Duration::from_secs(2),
        },
        trace_offset_interval: Duration::from_millis(200),
    }
}

/// How the daemon reaches the fake hub.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// The fake dispatcher, in process.
    Direct,
    /// The fake hub's HTTP API, through the real hub client.
    Http,
}

/// The daemon, on a runtime of its own so a test can kill it outright.
pub struct Daemon {
    /// What its session with the hub would set: the server's status.
    pub status: Option<Arc<Status>>,
    /// Its runners, as the hub adds and removes them.
    pub runners: Option<Arc<Runners>>,
    rt: Option<tokio::runtime::Runtime>,
    handle: Option<ShutdownHandle>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

impl Daemon {
    /// Kills the daemon mid-flight, as a crash would: nothing more runs. The runtime goes
    /// first, its state file writes included, so the dropped handle aborts nothing.
    pub fn kill(&mut self) {
        self.task.take();
        if let Some(rt) = self.rt.take() {
            tokio::task::block_in_place(|| rt.shutdown_timeout(Duration::from_secs(10)));
        }
        self.handle.take();
    }

    /// Waits for the daemon's loop to return, and returns what it did.
    pub async fn exit(&mut self) -> anyhow::Result<()> {
        let task = self.task.take().expect("a running daemon");
        within("the daemon to exit", task).await.unwrap()
    }

    pub fn stop_handle(&self) -> &ShutdownHandle {
        self.handle.as_ref().unwrap()
    }

    /// Whether the daemon's loop is still running.
    pub fn is_running(&self) -> bool {
        self.task.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Stops the daemon and waits for it.
    pub async fn stop(&mut self) {
        if let Some(h) = &self.handle {
            h.stop();
        }
        self.join().await;
    }

    pub async fn join(&mut self) {
        if let Some(task) = self.task.take() {
            within("the daemon to stop", task).await.unwrap().unwrap();
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

pub struct Harness {
    pub gl: Arc<Gl>,
    pub fake: FakeGitLab,
    pub hub: FakeDispatcher,
    pub http_hub: Option<FakeHub>,
    pub state_dir: PathBuf,
    pub concurrent: usize,
    /// The `[[runners]]` tables.
    pub runners: String,
    pub via: Via,
    pub options: RunOptions,
    /// The state of the server's status the daemon starts with: approved unless set.
    pub server: ServerState,
    pub daemon: Daemon,
}

/// A `[[runners]]` table; `extra` is appended to it.
pub fn runner_toml(name: &str, token: &str, extra: &str) -> String {
    format!(
        "[[runners]]\nname = \"{name}\"\ntoken = \"{token}\"\nenvelope = {{ mem = \"8G\", cpus = 4, disk = \"10G\" }}\n{extra}"
    )
}

impl Harness {
    /// One runner, `r1`.
    pub async fn start(concurrent: usize, via: Via) -> Harness {
        Self::start_with(concurrent, via, runner_toml("r1", TOKEN, "")).await
    }

    /// `runners` are the `[[runners]]` tables, all against the one fake GitLab.
    pub async fn start_with(concurrent: usize, via: Via, runners: String) -> Harness {
        let mut h = Self::unstarted(concurrent, via).await;
        h.runners = runners;
        h.daemon = h.spawn_daemon();
        h
    }

    /// The fakes and the state directory, without the daemon yet.
    pub async fn unstarted(concurrent: usize, via: Via) -> Harness {
        let gl = Arc::new(Gl::default());
        let fake = FakeGitLab::start(gl.handler()).await;
        let hub = FakeDispatcher::new();
        let http_hub = match via {
            Via::Direct => None,
            Via::Http => Some(FakeHub::start(hub.clone()).await),
        };
        let state_dir = temp_dir("state");
        if let Some(hub) = &http_hub {
            // Enrolled as `vk-gitlab join` enrolls it.
            let token = vk_peer::net::TokenSource::Literal("vkh_test".to_owned());
            let id = relay::join(&state_dir, &hub.url, &token, None, false)
                .await
                .unwrap();
            assert_eq!(id, TEST_RELAY_ID);
        }
        let runners = runner_toml("r1", TOKEN, "");
        Harness {
            gl,
            fake,
            hub,
            http_hub,
            state_dir,
            concurrent,
            runners,
            via,
            options: options(),
            server: ServerState::Approved,
            daemon: Daemon {
                status: None,
                runners: None,
                rt: None,
                handle: None,
                task: None,
            },
        }
    }

    pub fn config(&self) -> Config {
        Config::parse(
            &format!(
                "concurrent = {}\ncheck_interval = 1\nstate_dir = \"{}\"\n\
                 [gitlab]\nurl = \"{}\"\n{}",
                self.concurrent,
                self.state_dir.display(),
                self.fake.url,
                self.runners
            ),
            Path::new("/"),
        )
        .unwrap()
    }

    /// Starts the daemon (again, after a kill: it resumes from the state file).
    pub fn spawn_daemon(&self) -> Daemon {
        let mut cfg = self.config();
        cfg.runners.extend(runners::load(&cfg).unwrap());
        let status = Status::new(&cfg, TEST_SYSTEM_ID, "test-host");
        status.set_server(Some(server_status(self.server)));
        let status2 = Arc::clone(&status);
        let (registry, changes) = Runners::new(&cfg, TEST_SYSTEM_ID, Arc::clone(&status));
        let registry2 = Arc::clone(&registry);
        let relay = Enrollment {
            hub: TEST_HUB.to_owned(),
            relay_id: TEST_RELAY_ID.to_owned(),
            ca: false,
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        // Standing in for the session, which sends the hub the inventory as it changes.
        let sending = Arc::clone(&status);
        rt.spawn(async move {
            loop {
                sending.sent(&sending.inventory());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let (handle, shutdown) = ShutdownHandle::new();
        let options = self.options.clone();
        let task = match self.via {
            Via::Direct => {
                let d = Arc::new(self.hub.clone());
                rt.spawn(async move {
                    let prepared = poll::prepare_state(&cfg, &relay.relay_id, status2)?
                        .with_runners(registry2, changes);
                    poll::run(&cfg, TEST_SYSTEM_ID, &relay, prepared, d, options, shutdown).await
                })
            }
            Via::Http => {
                let state_dir = self.state_dir.clone();
                rt.spawn(async move {
                    let (link, _session) =
                        hold_session(&state_dir, &cfg, &status2, Arc::clone(&registry2));
                    let d = Arc::new(HubClient::new(link, quick_retry()));
                    let prepared = poll::prepare_state(&cfg, &relay.relay_id, status2)?
                        .with_runners(registry2, changes);
                    poll::run(&cfg, TEST_SYSTEM_ID, &relay, prepared, d, options, shutdown).await
                })
            }
        };
        Daemon {
            status: Some(status),
            runners: Some(registry),
            rt: Some(rt),
            handle: Some(handle),
            task: Some(task),
        }
    }

    pub fn updates(&self, id: i64) -> Vec<serde_json::Value> {
        self.fake
            .requests_to(&format!("/api/v4/jobs/{id}"))
            .iter()
            .map(Recorded::json)
            .collect()
    }

    pub fn job_requests(&self) -> usize {
        self.fake.requests_to("/api/v4/jobs/request").len()
    }

    pub fn count_calls(&self, f: impl Fn(&FakeCall) -> bool) -> usize {
        self.hub.calls().iter().filter(|c| f(c)).count()
    }

    pub fn committed(&self, id: i64) -> bool {
        self.updates(id).iter().any(|b| b["state"] == "running")
    }

    pub async fn final_update(&self, id: i64) -> serde_json::Value {
        let mut fin = None;
        eventually(&format!("the final update of job {id}"), || {
            fin = self
                .updates(id)
                .into_iter()
                .find(|b| b["state"] != "running");
            fin.is_some()
        })
        .await;
        fin.unwrap()
    }

    /// Waits for the `n`th submitted job, and has the node accept it.
    pub async fn accepted_job(&self, n: usize) -> (String, Submission) {
        let (id, sub) = within("a submitted job", self.hub.wait_for_job(n)).await;
        self.hub.accept(&id);
        let gitlab_id = sub.gitlab_job;
        eventually("the commit", || self.committed(gitlab_id)).await;
        (id, sub)
    }

    pub async fn stop(mut self) -> FakeDispatcher {
        self.daemon.stop().await;
        let _ = std::fs::remove_dir_all(&self.state_dir);
        self.hub.clone()
    }
}

/// Retries quick enough for a test.
pub fn quick_retry() -> HubRetry {
    HubRetry {
        max_attempts: 5,
        backoff_min: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
    }
}

/// Holds the session of the relay enrolled in `state_dir`, as `cfg` configures it, on the
/// current runtime; returns the link its client sends on, and the session's task.
pub fn hold_session(
    state_dir: &Path,
    cfg: &Config,
    status: &Arc<Status>,
    registry: Arc<Runners>,
) -> (Arc<Link>, tokio::task::JoinHandle<()>) {
    let relay = Arc::new(relay::open(state_dir).unwrap());
    let (handle, _shutdown) = ShutdownHandle::new();
    let updater = Updater::open(
        state_dir,
        Arc::clone(&relay),
        cfg.hub.clone(),
        Arc::clone(status),
        Arc::new(handle),
        registry,
    )
    .unwrap();
    let link = Link::new();
    let session = tokio::spawn(session::hold(
        relay,
        Arc::clone(status),
        updater,
        Arc::clone(&link),
    ));
    (link, session)
}

/// A client of the hub for the relay of `h`, its session held meanwhile.
pub fn client(h: &Harness, retry: HubRetry) -> (HubClient, tokio::task::JoinHandle<()>) {
    let cfg = h.config();
    let status = Status::new(&cfg, TEST_SYSTEM_ID, "test-host");
    let (registry, _changes) = Runners::new(&cfg, TEST_SYSTEM_ID, Arc::clone(&status));
    let (link, session) = hold_session(&h.state_dir, &cfg, &status, registry);
    (HubClient::new(link, retry), session)
}

/// The server's status as the hub would send it.
pub fn server_status(state: ServerState) -> ServerStatus {
    ServerStatus {
        state,
        url: "https://gitlab.example.com".to_owned(),
        name: (state == ServerState::Approved).then(|| "gl".to_owned()),
    }
}

pub async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), fut)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}
