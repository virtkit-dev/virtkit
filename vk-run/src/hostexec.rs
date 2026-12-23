//! The host command channel of a VM: `vk-agent serve` on the guest's host-exec port, every
//! request forced through `vk service-exec`, which allows only the forms it was given — an
//! exec into one of the VM's services, an image build, a service's capture — and the log it
//! keeps of them.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// The requests a VM's host command channel allows, passed to its wrapper as trusted
/// arguments (`vk service-exec <dir> --allow exec,build -- …`). The channel is served when
/// at least one is allowed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostForms {
    /// `vk-agent exec --service`: an exec into one of the VM's services.
    pub exec: bool,
    /// `vk-agent build`: an image built from a context the guest sends; `vk-agent snapshot`: the
    /// disk of one of the VM's services. Both are published in the job's pipeline.
    pub build: bool,
}

impl HostForms {
    /// Exec-only default for wrappers invoked without `--allow` by serves started before
    /// the vk binary was updated.
    pub const EXEC: Self = Self {
        exec: true,
        build: false,
    };

    pub fn any(self) -> bool {
        self.exec || self.build
    }
}

impl std::fmt::Display for HostForms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let forms = [(self.exec, "exec"), (self.build, "build")];
        let names: Vec<&str> = forms.iter().filter(|f| f.0).map(|f| f.1).collect();
        f.write_str(&names.join(","))
    }
}

impl std::str::FromStr for HostForms {
    type Err = String;

    /// A comma-separated list of `exec` and `build`, at least one.
    fn from_str(s: &str) -> Result<Self, String> {
        let mut forms = Self::default();
        for form in s.split(',') {
            match form {
                "exec" => forms.exec = true,
                "build" => forms.build = true,
                _ => return Err(format!("unknown form {form:?}: expected exec or build")),
            }
        }
        Ok(forms)
    }
}

/// How many of a VM's `vk exec --service` its host runs at once: each is a host `vk` (and a
/// pty with `-t`), outside the VM's own limits. One past it is refused.
pub const SERVICE_EXEC_MAX_CONCURRENT: u32 = 4;

/// Log bytes kept for service exec or --host-exec; the rest are dropped.
/// The guest controls request volume and therefore log volume.
pub const SERVE_LOG_MAX: u64 = 1 << 20;

/// Build `vk service-exec <dir> --allow <forms> [--config <file>] --` to restrict host
/// requests to `forms`: `vk exec --service` into `svc-<name>` services under `dir`, `vk
/// build` with the config at `config`. Guest arguments follow `--`; `dir` is absolute because
/// the serve may run elsewhere. Resolve this vk's path now: a `vk update` during the VM's
/// lifetime replaces that binary, so later requests run the updated version with these
/// arguments.
pub fn service_exec_command(
    dir: &Path,
    forms: HostForms,
    config: Option<&Path>,
) -> Result<(PathBuf, Vec<String>)> {
    let exe = std::env::current_exe().context("finding the vk binary")?;
    let dir = std::path::absolute(dir).with_context(|| format!("resolving {}", dir.display()))?;
    let dir = dir
        .to_str()
        .with_context(|| format!("{} is not valid UTF-8", dir.display()))?;
    let mut args = vec![
        "service-exec".to_string(),
        dir.into(),
        "--allow".into(),
        forms.to_string(),
    ];
    if let Some(config) = config {
        let config = std::path::absolute(config)
            .with_context(|| format!("resolving {}", config.display()))?;
        let config = config
            .to_str()
            .with_context(|| format!("{} is not valid UTF-8", config.display()))?;
        args.extend(["--config".to_string(), config.to_string()]);
    }
    args.push("--".into());
    Ok((exe, args))
}

/// Pipe serve output to a thread that keeps at most `max` bytes in `log`; the guest controls
/// output volume. The thread ends when every write end closes.
pub fn capped_log_pipe(log: std::fs::File, max: u64) -> Result<std::io::PipeWriter> {
    let (log_read, log_write) = std::io::pipe().context("creating a log pipe")?;
    std::thread::spawn(move || {
        if let Err(e) = copy_capped(log_read, log, max) {
            eprintln!("virtkit: a serve log: {e}");
        }
    });
    Ok(log_write)
}

/// Serve the host command channel of the VM whose vsock socket is `vsock` with `vk-agent
/// serve`, every command forced through `vk service-exec <dir> --allow <forms> -- …` (the
/// guest's argv only after the `--`), which allows `forms` and nothing else: `exec` is
/// `vk exec --service` into the `svc-<name>` services under `dir` — a CI job's dir, or a
/// `vk run --compose`'s. It runs in `dir` as the serve's user, whatever directory or user the
/// guest asks for, in the foreground of its session, at most [`SERVICE_EXEC_MAX_CONCURRENT`]
/// at once. Its log is `dir/service-exec.log`, at most [`SERVE_LOG_MAX`] bytes of it.
pub fn spawn_service_exec_serve_at(
    vsock: &Path,
    dir: &Path,
    agent: &Path,
    forms: HostForms,
    config: Option<&Path>,
) -> Result<std::process::Child> {
    let (exe, wrapper_args) = service_exec_command(dir, forms, config)?;
    let listen = crate::vmm::hybrid_socket(vsock, crate::run::HOST_EXEC_PORT);
    let mut cmd = Command::new(agent);
    cmd.arg("-s")
        .arg(&listen)
        .arg("serve")
        .arg("--exec-wrapper")
        .arg(&exe);
    for arg in wrapper_args {
        cmd.arg("--exec-wrapper-arg").arg(arg);
    }
    let log_path = dir.join("service-exec.log");
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("opening {}", log_path.display()))?;
    let log_write = capped_log_pipe(log, SERVE_LOG_MAX)?;
    cmd.arg("--max-concurrent")
        .arg(SERVICE_EXEC_MAX_CONCURRENT.to_string())
        .arg("--no-background")
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(log_write.try_clone()?)
        .stderr(log_write);
    crate::spawn::spawn_tied(cmd).context("spawning the service exec channel")
}

/// Copy `from` to `to` until end of file, keeping the first `max` bytes and a line saying the
/// rest was dropped; what follows is read and discarded, so the writer never blocks on it.
fn copy_capped(mut from: impl Read, mut to: impl std::io::Write, max: u64) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let mut room = max;
    let mut capped = false;
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if capped {
            continue;
        }
        let take = n.min(usize::try_from(room).unwrap_or(usize::MAX));
        to.write_all(buf.get(..take).unwrap_or_default())?;
        room = room.saturating_sub(take as u64);
        if take < n {
            to.write_all(b"\n[log capped: the rest is dropped]\n")?;
            capped = true;
        }
    }
}

/// Poll the held child (exact — no /proc parsing, no pid-reuse race) until it
/// exits or `timeout` passes.
pub fn wait_child_gone(child: &mut std::process::Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The service exec log keeps its first bytes and says it dropped the rest, reading
    /// everything so the serve never blocks on it.
    #[test]
    fn the_service_exec_log_is_capped() {
        let mut out = Vec::new();
        copy_capped(&b"0123456789"[..], &mut out, 4).unwrap();
        assert_eq!(out, b"0123\n[log capped: the rest is dropped]\n");
        let mut out = Vec::new();
        copy_capped(&b"0123"[..], &mut out, 4).unwrap();
        assert_eq!(out, b"0123");
    }
}
