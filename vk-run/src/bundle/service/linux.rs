//! Provision a [`crate::iso`] service as root through vk-agent ([`crate::diskagent`]).
//!
//! Wait for [`crate::diskagent::Network`] to assign the address at each boot, even without
//! DHCP. Store secrets under `/run/secrets` so they disappear on reboot.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::START_TIMEOUT;
use crate::compose::{Cmd, Secret};
use crate::diskagent::Agent;

/// Pass a compose `command` list directly or split a string as Docker does. If absent,
/// run the image's recorded `CMD` with `/bin/sh -c`.
pub fn argv(command: Option<Cmd>, recorded: Option<String>) -> Result<Option<Vec<String>>> {
    let argv = match (command, recorded) {
        (Some(command), _) => command.into_argv()?,
        (None, Some(line)) => crate::bundle::build::LINUX_SHELL
            .map(String::from)
            .into_iter()
            .chain([line])
            .collect(),
        (None, None) => Vec::new(),
    };
    Ok(Some(argv).filter(|argv| !argv.is_empty()))
}

/// Provisioning for one service start.
pub struct Provisioning<'a> {
    /// names the service in messages
    pub label: &'a str,
    /// the service's runtime dir
    pub dir: &'a Path,
    pub argv: Option<&'a [String]>,
    pub workdir: Option<&'a str>,
    pub env: &'a [(String, String)],
    pub secrets: &'a [Secret],
}

impl Provisioning<'_> {
    /// Wait for the agent and network, then provision the guest and write output to `log`
    /// at `log_path`. `running` reports whether the guest is still up.
    pub fn run(
        &self,
        log: &mut std::fs::File,
        log_path: &Path,
        running: &mut dyn FnMut() -> bool,
    ) -> Result<()> {
        let label = self.label;
        let console = self.dir.join(crate::run::CONSOLE_LOG);
        let secrets = self
            .secrets
            .iter()
            .map(|secret| {
                let content = std::fs::read(&secret.file)
                    .with_context(|| format!("{label}: reading {}", secret.file.display()))?;
                Ok((secret.target.clone(), content))
            })
            .collect::<Result<Vec<_>>>()?;
        let addr = crate::diskagent::addr(self.dir);
        let agent = Agent::connect(addr, START_TIMEOUT, label, running)
            .with_context(|| format!("{label}: see {}", console.display()))?;
        agent.wait_network().context(label.to_string())?;
        agent.put_secrets(&secrets).context(label.to_string())?;
        let Some(argv) = self.argv else {
            return Ok(());
        };
        let code = agent
            .run(argv, self.env, self.workdir, log)
            .with_context(|| format!("{label}: its provisioning; see {}", console.display()))?;
        log.flush()?;
        match code {
            0 => Ok(()),
            code => bail!(
                "{label}: its provisioning exited {code}\n{}",
                crate::run::tail(log_path, 20)
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    use futures::{SinkExt, StreamExt};
    use vk_core::addr::SocketAddr;
    use vk_core::messages::{CmdExec, CmdResult, Fd, Message, Status};

    use super::*;

    /// Fake vk-agent that runs commands on the host with `/run` under the runtime directory.
    struct FakeGuest {
        dir: crate::testtmp::Scratch,
        /// Arguments of each command, in execution order.
        ran: Arc<Mutex<Vec<String>>>,
        /// `None` once dropped.
        rt: Option<tokio::runtime::Runtime>,
    }

    impl Drop for FakeGuest {
        fn drop(&mut self) {
            if let Some(rt) = self.rt.take() {
                rt.shutdown_background();
            }
        }
    }

    impl FakeGuest {
        fn new(name: &str) -> FakeGuest {
            let dir = crate::testtmp::Scratch::dir(name);
            let run = dir.join("run");
            std::fs::create_dir_all(&run).unwrap();
            let SocketAddr::VsockAuto { path, port } = crate::diskagent::addr(&dir) else {
                panic!("the agent is dialled over vsock");
            };
            let socket = SocketAddr::Unix(vk_core::net::hybrid_socket(&path, port));
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let listeners = {
                let _in = rt.enter();
                vk_core::net::listen(&socket).unwrap()
            };
            let ran = Arc::new(Mutex::new(Vec::new()));
            let log = ran.clone();
            rt.spawn(async move {
                loop {
                    let (mut stream, mut sink) = listeners.accept().await.unwrap();
                    // The client may have stopped waiting for a reply.
                    let _ = match stream.next().await {
                        Some(Ok(Message::CmdStatus)) => {
                            let status = Status::default();
                            sink.send(Message::RespStatus { status }).await
                        }
                        Some(Ok(Message::CmdExec(cmd))) => {
                            let _ = sink.send(Message::StartOK).await;
                            let mut stdin = Vec::new();
                            while let Some(Ok(Message::Data { msg, .. })) = stream.next().await {
                                stdin.extend_from_slice(&msg);
                            }
                            let (msg, code) = execute(cmd, &stdin, &run, &log);
                            let fd = Fd::Stdout;
                            let _ = sink.send(Message::Data { fd, msg }).await;
                            let done = CmdResult { code, signal: None };
                            sink.send(Message::ExecDone(done)).await
                        }
                        _ => Ok(()),
                    };
                }
            });
            FakeGuest {
                dir,
                ran,
                rt: Some(rt),
            }
        }

        fn provision(&self, command: &str, secrets: &[Secret]) -> Result<String> {
            let log_path = self.dir.join("provision.log");
            let mut log = std::fs::File::create(&log_path).unwrap();
            let argv = ["/bin/sh", "-c", command].map(String::from);
            let env = [("SITE".to_string(), "paris".to_string())];
            Provisioning {
                label: "service old",
                dir: &self.dir,
                argv: Some(&argv),
                workdir: Some("/"),
                env: &env,
                secrets,
            }
            .run(&mut log, &log_path, &mut || true)?;
            Ok(std::fs::read_to_string(&log_path).unwrap())
        }

        fn mode(&self, path: &str) -> u32 {
            let meta = std::fs::metadata(self.dir.join(path)).unwrap();
            meta.permissions().mode() & 0o7777
        }
    }

    /// Run `cmd` and return its output and exit code.
    fn execute(
        cmd: CmdExec,
        stdin: &[u8],
        run: &Path,
        log: &Mutex<Vec<String>>,
    ) -> (bytes::Bytes, Option<i32>) {
        log.lock().unwrap().push(cmd.args.join(" "));
        let root = format!("{}/", run.display());
        let mut child = std::process::Command::new(&cmd.name)
            .args(cmd.args.iter().map(|arg| arg.replace("/run/", &root)))
            .envs(cmd.env.iter().filter_map(|var| var.split_once('=')))
            // The host may keep its tools elsewhere.
            .env("PATH", std::env::var_os("PATH").unwrap())
            .current_dir(cmd.dir.as_deref().unwrap_or("/"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // A command need not read its stdin.
        let _ = child.stdin.take().unwrap().write_all(stdin);
        let ended = child.wait_with_output().unwrap();
        (ended.stdout.into(), ended.status.code())
    }

    #[test]
    fn a_provisioning_waits_for_the_network_then_finds_its_secrets() {
        let guest = FakeGuest::new("winsvc-linux");
        std::fs::write(guest.dir.join("run/vk-network"), "").unwrap();
        let file = guest.dir.join("pw.txt");
        std::fs::write(&file, "s3cret").unwrap();
        // The system or a previous start may have left a secrets directory.
        std::fs::create_dir(guest.dir.join("run/secrets")).unwrap();
        std::fs::write(guest.dir.join("run/secrets/stale"), "").unwrap();
        let secrets = ["join", "key"].map(|target| Secret {
            target: target.into(),
            file: file.clone(),
        });
        let said = guest
            .provision("cat /run/secrets/join; echo \" in $SITE\"", &secrets)
            .unwrap();
        assert_eq!(said, "s3cret in paris\n");
        assert_eq!(guest.mode("run/secrets"), 0o700);
        for name in ["join", "key"] {
            assert_eq!(guest.mode(&format!("run/secrets/{name}")), 0o400);
        }
        assert!(!guest.dir.join("run/secrets/stale").exists());
        let ran = guest.ran.lock().unwrap();
        let at = |what: &str| ran.iter().position(|line| line.contains(what)).unwrap();
        assert_eq!(at("vk-network.service"), 0, "{ran:?}");
        assert!(at("mkdir -m 700") < at("/run/secrets/join 400"), "{ran:?}");
        assert_eq!(at("in $SITE"), ran.len() - 1, "{ran:?}");
    }

    #[test]
    fn a_provisioning_that_fails_fails_the_start() {
        let guest = FakeGuest::new("winsvc-linux-fail");
        // Network failure prevents copying secrets into the guest and running the command.
        std::fs::write(guest.dir.join("run/vk-network.failed"), "the cause\n").unwrap();
        let file = guest.dir.join("pw.txt");
        std::fs::write(&file, "s3cret").unwrap();
        let secret = Secret {
            target: "join".into(),
            file,
        };
        let err = format!("{:#}", guest.provision("exit 0", &[secret]).unwrap_err());
        assert!(
            err.starts_with("service old: ") && err.contains("the cause"),
            "{err}"
        );
        assert_eq!(guest.ran.lock().unwrap().len(), 1);
        assert!(!guest.dir.join("run/secrets").exists());

        std::fs::remove_file(guest.dir.join("run/vk-network.failed")).unwrap();
        std::fs::write(guest.dir.join("run/vk-network"), "").unwrap();
        let err = guest.provision("echo no licence; exit 3", &[]).unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("exited 3") && err.contains("no licence"),
            "{err}"
        );
    }

    #[test]
    fn a_health_check_runs_with_the_environment_and_directory_it_is_given() {
        let guest = FakeGuest::new("winsvc-linux-health");
        let target = crate::health::Target::Agent {
            addr: crate::diskagent::addr(&guest.dir),
            user: None,
            env: vec!["PORT=8080".into()],
            dir: Some(guest.dir.to_str().unwrap().into()),
        };
        std::fs::write(guest.dir.join("8080"), "").unwrap();
        for (test, code) in [("test -e \"$PORT\"", 0), ("test -e absent", 1)] {
            let test = crate::compose::HealthTest::Shell(test.into());
            let limit = std::time::Duration::from_secs(60);
            assert_eq!(
                crate::health::probe(&target, &test, limit).unwrap(),
                code,
                "{test:?}"
            );
        }
    }
}
