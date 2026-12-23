//! `vk-agent snapshot SERVICE --offline --as pipeline/NAME` in a CI job: the disk of one of its
//! services, published in the job's pipeline under that name. Three processes take part:
//!
//! - the guest asks over the host command channel, as `vk-agent build` does
//!   ([`crate::guestbuild`]);
//! - the channel's wrapper checks the request and passes it to the supervisor ([`serve`]);
//! - the job's supervisor, whose child the service's VMM is and which holds what its disk stands
//!   on, powers the guest off and publishes the disk ([`Captures`]), one capture at a time and
//!   none beside a build of the job.
//!
//! The service stays down. See `docs/disk-images-design.md`.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ExitCode};
use std::sync::mpsc;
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

/// How long the supervisor waits for the request of a connection, which [`serve`] sends at once.
const REQUEST_WAIT: Duration = Duration::from_secs(1);

/// What became of a request.
#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Answer {
    /// The reference published. The service is down.
    Published(String),
    /// Why not; the service still runs.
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
            "invalid name {name:?} for --as: want pipeline/NAME, NAME being one repository name \
             component (lowercase letters, digits, `.`, `_`, `-`) other than `tags`, \
             `manifests`, `blobs`"
        )));
    };
    // It names a directory of the job's.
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
/// on stdout. Exit 2 when refused, the service still running, 1 when the capture failed.
pub fn serve(dir: &Path, config: Option<&Path>, req: &CaptureRequest) -> ExitCode {
    let ctx = match crate::guestbuild::admit(dir, config) {
        Ok(ctx) => ctx,
        Err(denied) => return denied.report(),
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

/// The supervisor's answer to `req`, for the job in `job_dir`. It ends the connection if it
/// goes first.
fn ask(job_dir: &Path, req: &CaptureRequest) -> Result<Answer> {
    let mut to =
        vk_core::unixpath::connect(&job_dir.join(SOCKET)).context("this job takes no captures")?;
    to.write_all(&serde_json::to_vec(req)?)?;
    to.shutdown(std::net::Shutdown::Write)?;
    let mut answer = Vec::new();
    to.read_to_end(&mut answer)
        .context("waiting for the supervisor")?;
    if answer.is_empty() {
        bail!("the job's supervisor ended the capture");
    }
    serde_json::from_slice(&answer).context("reading the supervisor's answer")
}

fn service_dir(job_dir: &Path, service: &str) -> PathBuf {
    job_dir.join(format!("svc-{service}"))
}

/// A service installed from an ISO, which a capture can be asked of.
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
        /// Dropped, it gives the capture up, until the VM has ended, and cuts its power.
        go: Option<oneshot::Sender<()>>,
        /// Disconnected once the VM has ended.
        vm: mpsc::Receiver<()>,
        thread: JoinHandle<()>,
    },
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

/// A service's VMM, whose power is cut if it still runs once a capture is done with it: its
/// disks are not read then.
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
            Step::Capturing { thread, .. } if thread.is_finished() => Step::Idle,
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
        // Without a thread the connection closes, which tells who asked.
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
        let (at, capture) = match self.find(job_dir, &req.service) {
            Ok(found) => found,
            Err(e) => {
                reply(&mut to, &Answer::Refused(format!("{e:#}")));
                return Step::Idle;
            }
        };
        let pid = self.services[at].pid;
        let Some(child) = children.iter().position(|c| c.id() == pid) else {
            return Step::Idle;
        };
        let (go, ended) = oneshot::channel();
        let (vm_ended, vm) = mpsc::channel();
        let (hand, handed) = mpsc::channel::<(Service, Vm)>();
        let work = work.clone();
        let run = move || {
            let Ok((service, mut vm)) = handed.recv() else {
                return;
            };
            let stopped = work.stop(&service, &mut vm.child, ended);
            drop(vm);
            let published = stopped.and_then(|()| work.publish(&service, &req.name, &capture));
            let answer = match published {
                Ok(image) => Answer::Published(image),
                Err(e) => Answer::Failed(format!("{e:#}")),
            };
            drop(claim);
            println!("virtkit: capture of service {}: {answer:?}", service.name);
            reply(&mut to, &answer);
        };
        // The service is only taken once there is a thread to take it.
        let Ok(thread) = Builder::new().name("capture".into()).spawn(run) else {
            return Step::Idle;
        };
        let _ = hand.send((
            self.services.swap_remove(at),
            Vm {
                child: children.swap_remove(child),
                _ended: vm_ended,
            },
        ));
        Step::Capturing {
            go: Some(go),
            vm,
            thread,
        }
    }

    /// The service `name`, and what to publish its disk with, unless it cannot be captured.
    fn find(&self, job_dir: &Path, name: &str) -> Result<(usize, Capture)> {
        let dir = service_dir(job_dir, name);
        let bundle = crate::vm::windows_bundle_dir(job_dir, name);
        let Some(at) = self.services.iter().position(|s| s.name == name) else {
            if bundle.is_dir() {
                bail!("it is stopped: a capture was made of it, or failed");
            } else if dir.is_dir() {
                bail!("only a system installed from an ISO can be captured");
            }
            bail!("this job has no such service");
        };
        if !dir.join(crate::vm::PROVISIONED).exists() {
            bail!("it is still starting");
        }
        let service = &self.services[at];
        Ok((at, Capture::of(&bundle, service.cpus, &service.mem)?))
    }

    /// The job is ending: take no more requests, and give up on a service being stopped. A disk
    /// being published goes on as long as this process does: it is whole, and nothing names it
    /// before its last chunk is there.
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
            // Only its disconnection, which the end of the VM makes.
            let _ = vm.recv();
        }
    }
}

fn read_request(from: &mut UnixStream) -> Result<CaptureRequest> {
    from.set_nonblocking(false)?;
    from.set_read_timeout(Some(REQUEST_WAIT))?;
    let mut bytes = Vec::new();
    from.take(1 << 16).read_to_end(&mut bytes)?;
    serde_json::from_slice(&bytes).context("reading the request")
}

/// Answer on `to`, whose buffer holds the whole of it. Who asked may be gone: the capture stands
/// without them.
fn reply(to: &mut UnixStream, answer: &Answer) {
    if let Ok(bytes) = serde_json::to_vec(answer) {
        let _ = to.write_all(&bytes);
    }
}

/// [`Work`] in a job, for its supervisor.
#[derive(Clone)]
pub struct InJob {
    /// The node's configuration file.
    config: Option<PathBuf>,
    job_dir: PathBuf,
}

impl InJob {
    pub fn new(ctx: &JobCtx) -> InJob {
        InJob {
            config: ctx.cfg.source.clone(),
            job_dir: ctx.job_dir.clone(),
        }
    }

    fn ctx(&self) -> Result<JobCtx> {
        JobCtx::new(Config::load(
            self.config.as_deref(),
            crate::node::layer::lay,
        )?)
    }
}

impl Work for InJob {
    fn claim(&self, name: &str) -> Result<Claim> {
        use crate::guestbuild::Denied::{Failed, Refused};
        let lock = crate::guestbuild::claim(&self.ctx()?, name)
            .map_err(|(Refused(why) | Failed(why))| why)?;
        Ok(Box::new(lock))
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
        let ctx = self.ctx()?;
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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    fn asked(args: &[&str]) -> Result<CaptureRequest, ExitCode> {
        let words = ["vk", "snapshot"].iter().chain(args);
        request(&words.map(|w| w.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn a_request_names_a_service_and_a_capture() {
        for name in ["lab", "pipeline/lab"] {
            let req = asked(&["--offline", "--as", name, "--", "bastion"]).unwrap();
            assert_eq!(
                (req.service.as_str(), req.name.as_str()),
                ("bastion", "lab")
            );
        }
        for bad in [
            &["--as", "lab", "bastion"][..],
            &["--offline", "bastion"],
            &["--offline", "--as", "lab"],
            &["--offline", "--as", "Lab", "bastion"],
            &["--offline", "--as", "a/b", "bastion"],
            &["--offline", "--as", "tags", "bastion"],
            &["--offline", "--as", "lab", ""],
            &["--offline", "--as", "lab", ".."],
            &["--offline", "--as", "lab", "../other"],
            &["--offline", "--as", "lab", "/etc"],
            &["--offline", "--as", "lab", "--config", "x", "bastion"],
        ] {
            assert!(asked(bad).is_err(), "{bad:?}");
        }
    }

    /// A job with the ready service `bastion`, installed from an ISO, whose VMM `sh -c script`
    /// stands for.
    struct Job {
        dir: vk_testtmp::Scratch,
        captures: Captures,
        children: Vec<Child>,
    }

    impl Job {
        fn new(tag: &str, script: &str) -> Job {
            let dir = vk_testtmp::Scratch::dir(tag);
            let path: &Path = &dir;
            let (svc, bundle) = (service_dir(path, "bastion"), path.join("win-bastion"));
            for made in [&svc, &bundle, &service_dir(path, "web")] {
                std::fs::create_dir_all(made).unwrap();
            }
            let record = serde_json::json!({
                "version": 1, "key": "d".repeat(64), "shell": [], "env": [], "workdir": null,
                "linux": true, "bios": true,
            });
            std::fs::write(bundle.join("layer.json"), record.to_string()).unwrap();
            std::fs::write(svc.join(crate::vm::PROVISIONED), "").unwrap();
            let child = std::process::Command::new("sh")
                .args(["-c", script])
                .spawn()
                .unwrap();
            let mut captures = Captures::default();
            captures.services.push(Service {
                name: "bastion".into(),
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
        fn until(&mut self, work: &Fake, done: impl Fn(&Job) -> bool) {
            let late = std::time::Instant::now() + Duration::from_secs(30);
            while !done(self) {
                assert!(std::time::Instant::now() < late, "nothing came of it");
                self.captures.step(&self.dir, &mut self.children, work);
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn answer(&mut self, service: &str, work: &Fake) -> Answer {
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
        deaf: bool,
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
            Ok(())
        }

        fn publish(&self, _: &Service, name: &str, capture: &Capture) -> Result<String> {
            assert_eq!((capture.cpus, capture.mem.as_str()), (2, "4G"));
            while !self.release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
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
        let answer = job.answer("bastion", &work);
        assert_eq!(answer, Answer::Published("pipeline/lab:job-7".into()));
        assert!(job.children.is_empty() && job.captures.services.is_empty());
        refused(&job.answer("bastion", &work), "it is stopped");
        assert_eq!(work.published.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn what_cannot_be_captured_is_refused_and_still_runs() {
        let mut job = Job::new("vk-capture-refused", "exec sleep 600");
        let work = Fake::new();
        let bundle = job.dir.join("win-bastion/layer.json");
        let ready = service_dir(&job.dir, "bastion").join(crate::vm::PROVISIONED);
        refused(&job.answer("db", &work), "no such service");
        refused(
            &job.answer("web", &work),
            "only a system installed from an ISO",
        );
        std::fs::remove_file(&ready).unwrap();
        refused(&job.answer("bastion", &work), "still starting");
        std::fs::write(&ready, "").unwrap();
        let record = std::fs::read(&bundle).unwrap();
        std::fs::write(&bundle, "{}").unwrap();
        refused(&job.answer("bastion", &work), "");
        std::fs::write(&bundle, record).unwrap();
        let taken = Fake {
            taken: true,
            ..work.clone()
        };
        refused(&job.answer("bastion", &taken), "publishes a name once");
        // A request cut short, and none at all.
        for sent in [&b"{\"service\":"[..], b""] {
            let mut to = UnixStream::connect(job.dir.join(SOCKET)).unwrap();
            to.write_all(sent).unwrap();
            drop(to);
        }
        assert!(job.runs());
        assert_eq!(work.claimed.load(Ordering::SeqCst), 0);
        assert_eq!(
            job.answer("bastion", &work),
            Answer::Published("pipeline/lab:job-7".into())
        );
    }

    /// Who asked goes away mid-capture: the name stays claimed, and the next request waits for
    /// that capture's end.
    #[test]
    fn a_capture_outlives_its_request_and_holds_the_next() {
        let mut job = Job::new("vk-capture-alone", "exec sleep 600");
        let work = Fake::new();
        work.release.store(false, Ordering::SeqCst);
        let mut gone = UnixStream::connect(job.dir.join(SOCKET)).unwrap();
        gone.write_all(br#"{"service":"bastion","name":"lab"}"#)
            .unwrap();
        drop(gone);
        job.until(&work, |job| {
            matches!(job.captures.at, Step::Capturing { .. })
        });
        let next = job.ask("bastion", "lab");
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
        let asked = job.ask("bastion", "lab");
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
            service: "bastion".into(),
            name: "lab".into(),
        };
        assert!(ask(&job.dir, &req).is_err());
    }
}
