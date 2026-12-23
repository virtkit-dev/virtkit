//! `vk-agent snapshot SERVICE --offline --as pipeline/NAME` in a CI job: the disk of one of its
//! services, published in the job's pipeline under that name. Three processes take part:
//!
//! - the guest asks over the host command channel, as `vk-agent build` does
//!   ([`crate::guestbuild`]);
//! - the channel's wrapper checks the request and passes it to the supervisor ([`serve`]);
//! - the job's supervisor powers the guest off and publishes the disk ([`Captures`]): the VMM is
//!   its child, and it holds the layers the disk stands on. It runs one capture at a time, and
//!   none beside a build of the job.
//!
//! The service stays down. When only the publication failed, its disk is kept for another
//! request. See `docs/disk-images-design.md`.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ExitCode};
use std::sync::{Arc, mpsc};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::sync::oneshot;
use vk_disk::qcow2::ChunkDirs;

use crate::config::Config;
use crate::jobctx::JobCtx;
use crate::servicecapture::Capture;

/// In the job's directory: where its supervisor takes a [`CaptureRequest`], and answers with an
/// [`Answer`].
const SOCKET: &str = "capture.sock";

/// How long the supervisor waits for the request of a connection. [`serve`] sends it at once, but
/// may be held up on a loaded node.
const REQUEST_WAIT: Duration = Duration::from_secs(30);

/// What became of a request.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Answer {
    /// The reference published. The service is down.
    Published(String),
    /// Why not; the service is as it was.
    Refused(String),
    /// Why not; the service is down.
    Failed(String),
}

/// `vk snapshot` as a VM's `vk-agent snapshot` sends it.
#[derive(clap::Parser, Debug)]
#[command(
    name = "vk",
    bin_name = "vk",
    about = "the `vk snapshot` request a VM's `vk-agent snapshot` sends"
)]
struct SnapshotCli {
    #[command(subcommand)]
    cmd: SnapshotCmd,
}

#[derive(clap::Subcommand, Debug)]
enum SnapshotCmd {
    /// Power off a service of the job and publish its disk in the pipeline
    Snapshot {
        /// The service, as the compose file names it
        service: String,
        /// Power the service off and save its disk alone
        #[arg(long, required = true)]
        offline: bool,
        /// The capture's name in the pipeline: pipeline/NAME, or NAME alone
        #[arg(long = "as", value_name = "pipeline/NAME")]
        name: String,
    },
}

/// What a VM's `vk-agent snapshot` asked for ([`request`]).
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureRequest {
    pub service: String,
    /// Its name under `pipeline/`.
    pub name: String,
}

/// [`crate::vm::service_exec`]'s reading of `argv`, `vk snapshot …`: the request, or the exit
/// status with the reason already on stderr.
pub fn request(argv: &[String]) -> Result<CaptureRequest, ExitCode> {
    use clap::Parser;
    let refuse = |why: String| {
        eprintln!("vk: {why}");
        ExitCode::from(2)
    };
    let SnapshotCmd::Snapshot { service, name, .. } = match SnapshotCli::try_parse_from(argv) {
        Ok(p) => p.cmd,
        Err(e) => {
            // Usage or help text, for the guest's stderr; the exit status says the rest.
            let _ = e.print();
            return Err(ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(2)));
        }
    };
    let Some(name) = crate::pipeline::name_given(&name).map(str::to_string) else {
        return Err(refuse(format!(
            "invalid name {name:?} for --as: want pipeline/NAME or NAME, NAME being {}",
            crate::pipeline::NAME_RULE
        )));
    };
    // It becomes part of a path in the job's directory.
    let mut parts = Path::new(&service).components();
    if !matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(refuse(format!("invalid service name {service:?}")));
    }
    Ok(CaptureRequest { service, name })
}

/// `vk service-exec <dir> --allow build [--config <file>] -- vk snapshot …`: have the supervisor
/// of the CI job in `dir` capture the service `req` names, and print the reference to it, alone,
/// on stdout. Exit 2 when refused, the service left as it was, 1 when the capture failed.
pub fn serve(dir: &Path, config: Option<&Path>, req: &CaptureRequest) -> ExitCode {
    let ctx = match crate::guestbuild::admit(dir, config) {
        Ok(ctx) => ctx,
        Err(denied) => {
            eprintln!("vk: {:#}", denied.why());
            return ExitCode::from(2);
        }
    };
    eprintln!("virtkit: capturing {}", req.service);
    let (why, code) = match ask(&ctx.job_dir, req) {
        Ok(Answer::Published(image)) => {
            println!("{image}");
            return ExitCode::SUCCESS;
        }
        Ok(Answer::Refused(why)) => (why, 2),
        Ok(Answer::Failed(why)) => (why, 1),
        Err(e) => (format!("{e:#}"), 1),
    };
    eprintln!("vk: {}: {why}", req.service);
    ExitCode::from(code)
}

/// The supervisor's answer to `req`, for the job in `job_dir`: a refusal when it takes no
/// requests, an error when the connection closes without an answer, as when it exits.
fn ask(job_dir: &Path, req: &CaptureRequest) -> Result<Answer> {
    let mut to = match vk_core::unixpath::connect(&job_dir.join(SOCKET)) {
        Ok(to) => to,
        Err(e) => {
            return Ok(Answer::Refused(format!(
                "this job takes no captures: {e:#}"
            )));
        }
    };
    to.write_all(&serde_json::to_vec(req)?)?;
    to.shutdown(std::net::Shutdown::Write)?;
    let mut answer = Vec::new();
    to.read_to_end(&mut answer)
        .context("waiting for the supervisor")?;
    if answer.is_empty() {
        bail!("the job's supervisor ended without an answer");
    }
    serde_json::from_slice(&answer).context("reading the supervisor's answer")
}

fn service_dir(job_dir: &Path, service: &str) -> PathBuf {
    job_dir.join(format!("svc-{service}"))
}

/// An installed system among the job's services. Not all can be captured: [`Capture::of`]
/// refuses Windows, a TPM and Secure Boot.
pub struct Service {
    pub name: String,
    /// Its VMM, a child of the supervisor.
    pub pid: u32,
    pub cpus: u32,
    pub mem: String,
    /// What its disk's layers are read from.
    pub chunk_dirs: ChunkDirs,
}

/// The captures of a job's services, for its supervisor: [`Captures::step`] regularly, and
/// [`Captures::end`] before the job's directory goes. A service stays among the supervisor's
/// children until its capture is about to stop it.
#[derive(Default)]
pub struct Captures {
    listener: Option<UnixListener>,
    pub services: Vec<Service>,
    /// Those powered off cleanly whose disk could not be published.
    unpublished: Vec<(Service, Capture)>,
    at: Step,
}

/// Where the one capture at a time is.
#[derive(Default)]
enum Step {
    #[default]
    Idle,
    /// Reading a request and claiming its name.
    Checking(JoinHandle<Option<(UnixStream, CaptureRequest, Claim)>>),
    Capturing {
        /// Dropped before the VM has ended, it gives the capture up and the VM's power is cut.
        go: Option<oneshot::Sender<()>>,
        /// Disconnected once the VM has ended.
        vm: mpsc::Receiver<()>,
        /// Returns a service to add to [`Captures::unpublished`].
        thread: JoinHandle<Option<(Service, Capture)>>,
    },
}

/// Where [`Captures::find`] found a service.
enum Found {
    /// Its index in [`Captures::services`], and its VMM's among the supervisor's children.
    Running {
        service: usize,
        child: usize,
        capture: Capture,
    },
    /// Its index in [`Captures::unpublished`].
    Unpublished(usize),
}

/// A name nothing else of the job publishes while it is held.
pub type Claim = Box<dyn std::any::Any + Send>;

/// The work of a capture, in its steps.
pub trait Work: Clone + Send + 'static {
    /// Claim `name` for a capture, unless the job already published it.
    fn claim(&self, name: &str) -> Result<Claim>;
    /// Power `vm` off and check that it left its disks whole, unless `ended` comes first.
    fn stop(&self, service: &Service, vm: &mut Child, ended: oneshot::Receiver<()>) -> Result<()>;
    /// Publish the disk of `service` as `name`, with `capture`: the reference.
    fn publish(&self, service: &Service, name: &str, capture: &Capture) -> Result<String>;
}

/// A service's VMM. Dropping it cuts its power if it still runs: its disk is not published then.
struct Vm {
    child: Child,
    _ended: mpsc::Sender<()>,
}

impl Drop for Vm {
    fn drop(&mut self) {
        crate::shutdown::cut_power(&mut self.child);
    }
}

impl Captures {
    /// Take requests for the services of the job in `job_dir`.
    pub fn listen(&mut self, job_dir: &Path) -> Result<()> {
        let listener = vk_fs::bind_private_any_length(&job_dir.join(SOCKET))?;
        listener.set_nonblocking(true)?;
        self.listener = Some(listener);
        Ok(())
    }

    /// Go on with the capture in progress, or start the next one asked for. `children` are the
    /// supervisor's, found running just before: the service to stop is taken out of them.
    pub fn step(&mut self, job_dir: &Path, children: &mut Vec<Child>, work: &impl Work) {
        self.at = match std::mem::take(&mut self.at) {
            Step::Idle => self.next(work),
            Step::Checking(thread) if thread.is_finished() => match thread.join() {
                Ok(Some((to, req, claim))) => self.stop(job_dir, children, work, to, req, claim),
                _ => Step::Idle,
            },
            Step::Capturing { thread, .. } if thread.is_finished() => {
                if let Ok(Some(kept)) = thread.join() {
                    self.unpublished.push(kept);
                }
                Step::Idle
            }
            going => going,
        };
    }

    fn next(&mut self, work: &impl Work) -> Step {
        let from = match self.listener.as_ref().map(UnixListener::accept) {
            None => return Step::Idle,
            Some(Ok((from, _))) => from,
            Some(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => return Step::Idle,
            Some(Err(e)) => {
                eprintln!("virtkit: warning: no more captures of this job's services: {e}");
                self.listener = None;
                return Step::Idle;
            }
        };
        let work = work.clone();
        let check = move || {
            let mut from = from;
            let checked = read_request(&mut from).and_then(|req| {
                let claim = work.claim(&req.name)?;
                Ok((req, claim))
            });
            match checked {
                Ok((req, claim)) => Some((from, req, claim)),
                Err(e) => {
                    reply(&mut from, &Answer::Refused(format!("{e:#}")));
                    None
                }
            }
        };
        // If the thread cannot start, the connection closes without an answer: [`ask`] fails.
        Builder::new()
            .name("capture-check".into())
            .spawn(check)
            .map_or(Step::Idle, Step::Checking)
    }

    /// Start the capture `req` asks for, whose answer goes to `to`. `claim` is held until its
    /// end, even when who asked goes away first.
    fn stop(
        &mut self,
        job_dir: &Path,
        children: &mut Vec<Child>,
        work: &impl Work,
        mut to: UnixStream,
        req: CaptureRequest,
        claim: Claim,
    ) -> Step {
        let found = match self.find(job_dir, children, &req.service) {
            Ok(found) => found,
            Err(e) => {
                reply(&mut to, &Answer::Refused(format!("{e:#}")));
                return Step::Idle;
            }
        };
        let (go, ended) = oneshot::channel();
        let (vm_ended, vm) = mpsc::channel();
        let (hand, handed) = mpsc::channel::<(Service, Capture, Option<Vm>, UnixStream)>();
        let work = work.clone();
        let run = move || {
            let (service, capture, vm, mut to) = handed.recv().ok()?;
            let stopped = match vm {
                // The VM has ended once this arm is done with it, before anything reads its disk.
                Some(mut vm) => work.stop(&service, &mut vm.child, ended),
                None => Ok(()),
            };
            let (answer, off) = match stopped {
                Err(e) => (Answer::Failed(format!("{e:#}")), false),
                Ok(()) => match work.publish(&service, &req.name, &capture) {
                    Ok(image) => (Answer::Published(image), false),
                    Err(e) => {
                        // Refused if only `current` could not be moved: the job has the name.
                        let kept = "the service is off and its disk kept: ask again to publish it, \
                                    under another name if this one is refused";
                        (Answer::Failed(format!("{e:#}; {kept}")), true)
                    }
                },
            };
            drop(claim);
            println!("virtkit: capture of service {}: {answer:?}", service.name);
            reply(&mut to, &answer);
            off.then_some((service, capture))
        };
        // The service is only taken once there is a thread to take it.
        let thread = match Builder::new().name("capture".into()).spawn(run) {
            Ok(thread) => thread,
            Err(e) => {
                reply(&mut to, &Answer::Refused(format!("starting a thread: {e}")));
                return Step::Idle;
            }
        };
        let (service, capture, vm_taken) = match found {
            Found::Running {
                service,
                child,
                capture,
            } => {
                let vm = Vm {
                    child: children.swap_remove(child),
                    _ended: vm_ended,
                };
                (self.services.swap_remove(service), capture, Some(vm))
            }
            Found::Unpublished(at) => {
                let (service, capture) = self.unpublished.swap_remove(at);
                (service, capture, None)
            }
        };
        let _ = hand.send((service, capture, vm_taken, to));
        Step::Capturing {
            go: Some(go),
            vm,
            thread,
        }
    }

    /// The service `name`, whose VMM is one of `children` or whose disk is still to publish,
    /// unless it cannot be captured.
    fn find(&self, job_dir: &Path, children: &[Child], name: &str) -> Result<Found> {
        if let Some(at) = self.unpublished.iter().position(|(s, _)| s.name == name) {
            return Ok(Found::Unpublished(at));
        }
        let dir = service_dir(job_dir, name);
        let bundle = crate::vm::windows_bundle_dir(job_dir, name);
        let Some(at) = self.services.iter().position(|s| s.name == name) else {
            if bundle.is_dir() {
                bail!("it is stopped: it was captured already, or did not power off cleanly");
            } else if dir.is_dir() {
                bail!("only a system installed from an ISO can be captured");
            }
            bail!("this job has no such service");
        };
        if !dir.join(crate::vm::PROVISIONED).exists() {
            bail!("it is still starting");
        }
        let service = &self.services[at];
        let child = children
            .iter()
            .position(|c| c.id() == service.pid)
            .context("it is no longer running")?;
        Ok(Found::Running {
            service: at,
            child,
            capture: Capture::of(&bundle, service.cpus, &service.mem)?,
        })
    }

    /// The job is ending: take no more requests, and give up on a service being stopped. A
    /// publication under way goes on as long as this process does: its disk is whole, and
    /// nothing names it in the registry before its last chunk is there.
    pub fn give_up(&mut self) {
        self.listener = None;
        if let Step::Capturing { go, .. } = &mut self.at {
            drop(go.take());
        }
    }

    /// [`Captures::give_up`], and wait for the end of the VM being captured.
    pub fn end(&mut self) {
        self.give_up();
        if let Step::Capturing { vm, .. } = std::mem::take(&mut self.at) {
            // Nothing is ever sent: this returns once the VM's end disconnects it.
            let _ = vm.recv();
        }
    }
}

fn read_request(from: &mut UnixStream) -> Result<CaptureRequest> {
    from.set_nonblocking(false)?;
    from.set_read_timeout(Some(REQUEST_WAIT))?;
    let mut bytes = Vec::new();
    from.take(1 << 16)
        .read_to_end(&mut bytes)
        .context("waiting for the request")?;
    serde_json::from_slice(&bytes).context("reading the request")
}

/// Send `answer` on `to`. It fits in the socket's buffer, so this does not wait for a reader. Who
/// asked may be gone: the capture stands without them.
fn reply(to: &mut UnixStream, answer: &Answer) {
    if let Ok(bytes) = serde_json::to_vec(answer) {
        let _ = to.write_all(&bytes);
    }
}

/// [`Work`] in a job, for its supervisor.
#[derive(Clone)]
pub struct InJob {
    job_dir: PathBuf,
    /// The job's context, with the node's configuration loaded anew at each call.
    ctx: Arc<dyn Fn() -> Result<JobCtx> + Send + Sync>,
}

impl InJob {
    pub fn new(ctx: &JobCtx) -> InJob {
        let config = ctx.cfg.source.clone();
        InJob {
            job_dir: ctx.job_dir.clone(),
            ctx: Arc::new(move || {
                JobCtx::new(Config::load(config.as_deref(), crate::node::layer::lay)?)
            }),
        }
    }
}

impl Work for InJob {
    fn claim(&self, name: &str) -> Result<Claim> {
        let lock = crate::guestbuild::claim(&(self.ctx)()?, name)
            .map_err(crate::guestbuild::Denied::why)?;
        Ok(Box::new(vk_fs::LockFile::new(lock)))
    }

    fn stop(&self, service: &Service, vm: &mut Child, ended: oneshot::Receiver<()>) -> Result<()> {
        crate::servicecapture::power_off_service(
            vm,
            &service_dir(&self.job_dir, &service.name),
            async {
                let _ = ended.await;
            },
        )
    }

    fn publish(&self, service: &Service, name: &str, capture: &Capture) -> Result<String> {
        let ctx = (self.ctx)()?;
        let published = crate::pipeline::publish(
            &ctx.cfg,
            ctx.job_registry.as_ref(),
            &ctx.job_id,
            name,
            crate::registry::Pushed::Disk {
                disk: &service_dir(&self.job_dir, &service.name).join("disk0.qcow2"),
                dirs: &service.chunk_dirs,
                meta: &serde_json::to_value(capture)?,
            },
        )?;
        Ok(published.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    fn asked(args: &[&str]) -> Result<CaptureRequest, ExitCode> {
        let words = ["vk", "snapshot"].iter().chain(args);
        request(&words.map(|w| w.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn a_request_names_a_service_and_a_capture() {
        for name in ["lab", "pipeline/lab"] {
            let req = asked(&["--offline", "--as", name, "--", "appliance"]).unwrap();
            assert_eq!(
                (req.service.as_str(), req.name.as_str()),
                ("appliance", "lab")
            );
        }
        for bad in [
            &["--as", "lab", "appliance"][..],
            &["--offline", "appliance"],
            &["--offline", "--as", "lab"],
            &["--offline", "--as", "Lab", "appliance"],
            &["--offline", "--as", "a/b", "appliance"],
            &["--offline", "--as", "tags", "appliance"],
            &["--offline", "--as", "pipeline/build/lab", "appliance"],
            &["--offline", "--as", "lab", ""],
            &["--offline", "--as", "lab", ".."],
            &["--offline", "--as", "lab", "../other"],
            &["--offline", "--as", "lab", "/etc"],
            &["--offline", "--as", "lab", "--config", "x", "appliance"],
        ] {
            assert!(asked(bad).is_err(), "{bad:?}");
        }
    }

    /// A job with the ready service `appliance`, installed from an ISO, whose VMM `sh -c script`
    /// stands for.
    struct Job {
        dir: vk_testtmp::Scratch,
        captures: Captures,
        children: Vec<Child>,
    }

    impl Job {
        /// `$READY` gives `script` the path of the marker of a ready service, made here unless
        /// `script` mentions it.
        fn new(tag: &str, script: &str) -> Job {
            let dir = vk_testtmp::Scratch::dir(tag);
            let path: &Path = &dir;
            let (svc, bundle) = (service_dir(path, "appliance"), path.join("win-appliance"));
            for made in [&svc, &bundle, &service_dir(path, "web")] {
                std::fs::create_dir_all(made).unwrap();
            }
            let record = serde_json::json!({
                "version": 1, "key": "d".repeat(64), "shell": [], "env": [], "workdir": null,
                "linux": true, "bios": true,
            });
            std::fs::write(bundle.join("layer.json"), record.to_string()).unwrap();
            let ready = svc.join(crate::vm::PROVISIONED);
            if !script.contains("$READY") {
                std::fs::write(&ready, "").unwrap();
            }
            let child = std::process::Command::new("sh")
                .args(["-c", script])
                .env("READY", &ready)
                .spawn()
                .unwrap();
            let mut captures = Captures::default();
            captures.services.push(Service {
                name: "appliance".into(),
                pid: child.id(),
                cpus: 2,
                mem: "4G".into(),
                chunk_dirs: ChunkDirs::default(),
            });
            captures.listen(path).unwrap();
            Job {
                dir,
                captures,
                children: vec![child],
            }
        }

        /// Ask for `service` as `name` from another thread, as the channel's wrapper does.
        fn ask(&self, service: &str, name: &str) -> std::thread::JoinHandle<Result<Answer>> {
            let dir = self.dir.to_path_buf();
            let (service, name) = (service.into(), name.into());
            std::thread::spawn(move || ask(&dir, &CaptureRequest { service, name }))
        }

        /// Step the supervisor, with `work`, until `done`.
        fn until(&mut self, work: &impl Work, done: impl Fn(&Job) -> bool) {
            let late = std::time::Instant::now() + Duration::from_secs(30);
            while !done(self) {
                assert!(std::time::Instant::now() < late, "nothing came of it");
                self.captures.step(&self.dir, &mut self.children, work);
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn answer(&mut self, service: &str, work: &impl Work) -> Answer {
            let asked = self.ask(service, "lab");
            self.until(work, |_| asked.is_finished());
            asked.join().unwrap().unwrap()
        }

        /// The service still runs, among the supervisor's children.
        fn runs(&mut self) -> bool {
            self.captures.services.len() == 1
                && self.children.len() == 1
                && self.children[0].try_wait().unwrap().is_none()
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            self.captures.end();
            for child in &mut self.children {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    /// Stops a VMM at once, and publishes nothing before `release`.
    #[derive(Clone)]
    struct Fake {
        taken: bool,
        /// The guest ignores its power button.
        deaf: bool,
        /// It ends without a clean power-off.
        unclean: bool,
        /// Publications to fail first.
        failing: Arc<AtomicUsize>,
        release: Arc<AtomicBool>,
        published: Arc<AtomicUsize>,
        /// The claims held.
        claimed: Arc<AtomicUsize>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                taken: false,
                deaf: false,
                unclean: false,
                failing: Arc::default(),
                release: Arc::new(AtomicBool::new(true)),
                published: Arc::default(),
                claimed: Arc::default(),
            }
        }
    }

    struct Held(Arc<AtomicUsize>);

    impl Drop for Held {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl Work for Fake {
        fn claim(&self, name: &str) -> Result<Claim> {
            assert_eq!(name, "lab");
            if self.taken {
                bail!("a job publishes a name once");
            }
            self.claimed.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Held(self.claimed.clone())))
        }

        fn stop(
            &self,
            service: &Service,
            vm: &mut Child,
            ended: oneshot::Receiver<()>,
        ) -> Result<()> {
            assert_eq!(service.pid, vm.id());
            if self.deaf {
                let _ = ended.blocking_recv();
                bail!("the job is ending");
            }
            vm.kill()?;
            vm.wait()?;
            if self.unclean {
                bail!("not cleanly");
            }
            Ok(())
        }

        fn publish(&self, _: &Service, name: &str, capture: &Capture) -> Result<String> {
            assert_eq!((capture.cpus, capture.mem.as_str()), (2, "4G"));
            while !self.release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            if self.failing.load(Ordering::SeqCst) > 0 {
                self.failing.fetch_sub(1, Ordering::SeqCst);
                bail!("the registry is away");
            }
            self.published.fetch_add(1, Ordering::SeqCst);
            Ok(format!("pipeline/{name}:job-7"))
        }
    }

    fn refused(answer: &Answer, why: &str) {
        assert!(
            matches!(answer, Answer::Refused(w) if w.contains(why)),
            "{answer:?}"
        );
    }

    #[test]
    fn a_service_is_captured_once_and_leaves_the_supervisor() {
        let mut job = Job::new("vk-capture-once", "exec sleep 600");
        let work = Fake::new();
        let answer = job.answer("appliance", &work);
        assert_eq!(answer, Answer::Published("pipeline/lab:job-7".into()));
        assert!(job.children.is_empty() && job.captures.services.is_empty());
        refused(&job.answer("appliance", &work), "it is stopped");
        assert_eq!(work.published.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn what_cannot_be_captured_is_refused_and_still_runs() {
        let mut job = Job::new("vk-capture-refused", "exec sleep 600");
        let work = Fake::new();
        let bundle = job.dir.join("win-appliance/layer.json");
        let ready = service_dir(&job.dir, "appliance").join(crate::vm::PROVISIONED);
        refused(&job.answer("db", &work), "no such service");
        refused(
            &job.answer("web", &work),
            "only a system installed from an ISO",
        );
        std::fs::remove_file(&ready).unwrap();
        refused(&job.answer("appliance", &work), "still starting");
        std::fs::write(&ready, "").unwrap();
        let record = std::fs::read(&bundle).unwrap();
        std::fs::write(&bundle, "{}").unwrap();
        refused(&job.answer("appliance", &work), "");
        std::fs::write(&bundle, record).unwrap();
        let taken = Fake {
            taken: true,
            ..work.clone()
        };
        refused(&job.answer("appliance", &taken), "publishes a name once");
        // A request cut short, and none at all.
        for sent in [&b"{\"service\":"[..], b""] {
            let mut to = UnixStream::connect(job.dir.join(SOCKET)).unwrap();
            to.write_all(sent).unwrap();
            drop(to);
        }
        assert!(job.runs());
        assert_eq!(work.claimed.load(Ordering::SeqCst), 0);
        assert_eq!(
            job.answer("appliance", &work),
            Answer::Published("pipeline/lab:job-7".into())
        );
    }

    /// A registry that fails after the power-off costs the publication, not the service's state:
    /// the next request publishes the disk, claiming its name again, and only then is it done.
    #[test]
    fn a_disk_that_could_not_be_published_is_kept_for_the_next_request() {
        let mut job = Job::new("vk-capture-unpublished", "exec sleep 600");
        let work = Fake::new();
        work.failing.store(2, Ordering::SeqCst);
        for _ in 0..2 {
            let answer = job.answer("appliance", &work);
            assert!(
                matches!(&answer, Answer::Failed(why)
                    if why.contains("the registry is away") && why.contains("ask again")),
                "{answer:?}"
            );
            assert!(job.children.is_empty());
            assert_eq!(work.claimed.load(Ordering::SeqCst), 0);
        }
        let taken = Fake {
            taken: true,
            ..work.clone()
        };
        refused(&job.answer("appliance", &taken), "publishes a name once");
        assert_eq!(
            job.answer("appliance", &work),
            Answer::Published("pipeline/lab:job-7".into())
        );
        refused(&job.answer("appliance", &work), "it is stopped");
        assert_eq!(work.published.load(Ordering::SeqCst), 1);
    }

    /// A guest that does not power off cleanly leaves nothing to publish later.
    #[test]
    fn a_failed_power_off_keeps_no_disk() {
        let mut job = Job::new("vk-capture-unclean", "exec sleep 600");
        let work = Fake {
            unclean: true,
            ..Fake::new()
        };
        assert_eq!(
            job.answer("appliance", &work),
            Answer::Failed("not cleanly".into())
        );
        refused(&job.answer("appliance", &work), "it is stopped");
        assert_eq!(work.published.load(Ordering::SeqCst), 0);
    }

    /// The work of a real job: the names a build could not take are refused, a claim keeps the
    /// job's builds out, and the disk of a guest that powers off is published with its machine.
    #[test]
    fn a_job_publishes_the_disk_of_its_service_once() {
        // Ready once it answers its power button.
        let mut job = Job::new(
            "vk-capture-in-job",
            "trap 'exit 0' TERM; : > \"$READY\"; while :; do sleep 0.05; done",
        );
        let dir = job.dir.to_path_buf();
        let svc = service_dir(&dir, "appliance");
        let base = dir.join("base.raw");
        std::fs::write(&base, vec![7u8; 100 << 10]).unwrap();
        vk_disk::qcow2::create_overlay(&svc.join("disk0.qcow2"), &base).unwrap();
        std::fs::write(svc.join("console.vmm.log"), "").unwrap();
        let registry = crate::registry::testutil::served_store(&dir.join("store"));
        let work = {
            let (dir, registry) = (dir.clone(), registry.clone());
            InJob {
                job_dir: dir.clone(),
                ctx: Arc::new(move || {
                    let cfg = Config {
                        state_dir: Some(dir.join("state")),
                        registry: Some(registry.clone()),
                        ..Config::default()
                    };
                    let mut ctx = JobCtx::new_for_job(cfg, "7".into())?;
                    ctx.job_dir = dir.clone();
                    ctx.job_registry = Some(serde_json::from_value(serde_json::json!({
                        "registry_id": "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708",
                        "token": "vkt_x.y",
                        "expires_at": u64::MAX,
                        "pipeline_prefix": "ci-pipeline/gl/42/7",
                    }))?);
                    Ok(ctx)
                }),
            }
        };

        for (name, why) in [("tags", "invalid"), (&"a".repeat(250), "does not fit")] {
            let e = work.claim(name).err().unwrap();
            assert!(format!("{e:#}").contains(why), "{e:#}");
        }
        let claim = work.claim("lab").unwrap();
        let opened = vk_fs::open_dir(&dir).unwrap();
        let build = || crate::guestbuild::lock(opened.as_fd(), Duration::ZERO);
        let e = build().unwrap_err().why();
        assert!(format!("{e:#}").contains("one at a time"), "{e:#}");
        drop(claim);
        drop(vk_fs::LockFile::new(build().unwrap()));

        let ready = svc.join(crate::vm::PROVISIONED);
        job.until(&work, |_| ready.exists());
        let Answer::Published(image) = job.answer("appliance", &work) else {
            panic!("not published");
        };
        let digest = image.strip_prefix("pipeline/lab:job-7@").unwrap();
        let rg = crate::config::Registry {
            repo: format!("{}/ci-pipeline/gl/42/7/images", registry.repo),
            ..registry
        };
        let meta = crate::registry::fetch_bundle(&rg, "lab", digest)
            .unwrap()
            .unwrap()
            .meta;
        let capture = Capture::parse(meta.unwrap()).unwrap();
        assert_eq!((capture.cpus, capture.mem.as_str()), (2, "4G"));
        refused(&job.answer("appliance", &work), "publishes a name once");
    }

    /// Who asked goes away mid-capture: the name stays claimed, and the next request waits for
    /// that capture's end.
    #[test]
    fn a_capture_outlives_its_request_and_holds_the_next() {
        let mut job = Job::new("vk-capture-alone", "exec sleep 600");
        let work = Fake::new();
        work.release.store(false, Ordering::SeqCst);
        let mut gone = UnixStream::connect(job.dir.join(SOCKET)).unwrap();
        gone.write_all(br#"{"service":"appliance","name":"lab"}"#)
            .unwrap();
        drop(gone);
        job.until(&work, |job| {
            matches!(job.captures.at, Step::Capturing { .. })
        });
        let next = job.ask("appliance", "lab");
        for _ in 0..20 {
            job.captures.step(&job.dir, &mut job.children, &work);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!next.is_finished());
        assert_eq!(work.claimed.load(Ordering::SeqCst), 1);
        work.release.store(true, Ordering::SeqCst);
        job.until(&work, |_| next.is_finished());
        refused(&next.join().unwrap().unwrap(), "it is stopped");
        assert_eq!(work.published.load(Ordering::SeqCst), 1);
    }

    /// The job ends while a guest ignores its power button: the VMM goes with it, nothing is
    /// published and who asked is told.
    #[test]
    fn a_job_that_ends_takes_the_vm_being_captured_with_it() {
        let mut job = Job::new("vk-capture-ended", "exec sleep 600");
        let work = Fake {
            deaf: true,
            ..Fake::new()
        };
        let pid = i32::try_from(job.children[0].id()).unwrap();
        let vmm = crate::held::Held::open(pid).unwrap().unwrap();
        let asked = job.ask("appliance", "lab");
        job.until(&work, |job| {
            matches!(job.captures.at, Step::Capturing { .. })
        });
        assert!(!vmm.exited());
        job.captures.end();
        assert!(vmm.exited());
        assert_eq!(
            asked.join().unwrap().unwrap(),
            Answer::Failed("the job is ending".into())
        );
        assert_eq!(work.published.load(Ordering::SeqCst), 0);
        let req = CaptureRequest {
            service: "appliance".into(),
            name: "lab".into(),
        };
        // Too late: refused, as before the supervisor listens.
        refused(&ask(&job.dir, &req).unwrap(), "takes no captures");
    }
}
