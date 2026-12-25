//! Waiting for a VM that was asked to reboot until its guest runs again.
//!
//! The guest accepts the request before it shuts down, and its agent can still answer during the
//! shutdown. A VM binds its control socket at each boot, so a new bind of that socket tells
//! that the VM restarted. Only then does an answer from the agent come from the new boot.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, bail};
use vk_core::addr::SocketAddr;

use crate::console::{SocketId, socket_id};
use crate::vms::{AgentWait, Deadline, await_agent};

/// How often to look whether the VM restarted.
const POLL: Duration = Duration::from_millis(100);

/// How long one connection attempt to qemu-ga lasts before the VM is checked again.
const GUEST_AGENT_PROBE: Duration = Duration::from_secs(5);

/// The boot a VM is on, recorded before asking it to reboot.
pub struct Boot {
    control: PathBuf,
    id: Option<SocketId>,
}

impl Boot {
    /// The current boot of the VM whose control socket is `control`.
    pub fn current(control: &Path) -> Self {
        Self {
            control: control.to_path_buf(),
            id: socket_id(control),
        }
    }

    /// Whether the VM has started a later boot.
    pub fn is_over(&self) -> bool {
        socket_id(&self.control).is_some_and(|now| Some(now) != self.id)
    }
}

/// The time limit passed to [`await_agent`] under [`Deadline::NEVER`]. `Duration::MAX` would
/// overflow when added to the current time.
const NO_LIMIT: Duration = Duration::from_secs(u32::MAX as u64);

/// What answers once the guest has booted.
pub enum Guest {
    VkAgent(SocketAddr),
    /// qemu-ga, on this socket.
    GuestAgent(PathBuf),
    /// Nothing is known to answer: the wait ends when the VM restarts.
    Silent,
}

/// How the wait ended for a VM that restarted.
#[derive(Debug, PartialEq, Eq)]
pub enum Back {
    /// The guest's agent answered.
    Answered,
    /// The VM restarted. Whether its guest has booted is unknown.
    Restarted,
    /// The VM restarted, then ended.
    Ended,
}

/// Wait until the VM leaves `boot` and `guest` answers. `still_up` returns `Ok(false)` once the
/// VM has ended, or an error that says how it ended.
pub async fn wait(
    boot: &Boot,
    guest: &Guest,
    deadline: Deadline,
    mut still_up: impl FnMut() -> Result<bool>,
) -> Result<Back> {
    while !boot.is_over() {
        if !still_up()? {
            bail!("the VM ended instead of rebooting");
        }
        if deadline.passed() {
            bail!("the VM has not restarted yet");
        }
        tokio::time::sleep(deadline.cap(POLL)).await;
    }
    let late =
        |e: String| anyhow::anyhow!("the guest restarted, but its agent does not answer yet ({e})");
    match guest {
        Guest::Silent => Ok(Back::Restarted),
        Guest::VkAgent(addr) => {
            let left = deadline.cap(NO_LIMIT);
            match await_agent(addr, left, || std::future::ready(still_up())).await? {
                AgentWait::Answered => Ok(Back::Answered),
                AgentWait::Ended => Ok(Back::Ended),
                AgentWait::TimedOut(e) => Err(late(e)),
            }
        }
        Guest::GuestAgent(socket) => loop {
            let probe = {
                let socket = socket.clone();
                let within = deadline.cap(GUEST_AGENT_PROBE);
                crate::manager::on_thread(move || {
                    crate::qga::Client::connect(&socket, within).map(drop)
                })
            };
            let Err(e) = probe.await? else {
                return Ok(Back::Answered);
            };
            if !still_up()? {
                return Ok(Back::Ended);
            }
            if deadline.passed() {
                return Err(late(format!("{e:#}")));
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// Replace the control socket as the VM's next boot does. Keep every listener until the end of
    /// the test: a bound socket keeps its inode number from being used again for the next one.
    fn restart(control: &Path) -> UnixListener {
        let _ = std::fs::remove_file(control);
        UnixListener::bind(control).unwrap()
    }

    /// Serve status requests on `socket` as vk-agent does.
    fn agent(socket: &Path) -> tokio::task::JoinHandle<()> {
        let addr = SocketAddr::Unix(socket.to_path_buf());
        tokio::spawn(async move {
            let _ = vk_core::exec::server::run_server(
                &addr,
                None,
                None,
                vec![],
                vec![],
                vk_core::exec::server::Limits::default(),
            )
            .await;
        })
    }

    /// The agent of the old boot answers during the shutdown: that must not end the wait.
    #[tokio::test]
    async fn an_agent_that_answers_before_the_restart_does_not_end_the_wait() {
        let t = crate::testutil::scratch("reboot-old-agent");
        let (control, exec) = (t.0.join("vmm.sock"), t.0.join("exec.sock"));
        let _old = restart(&control);
        let boot = Boot::current(&control);
        let _agent = agent(&exec);
        let guest = Guest::VkAgent(SocketAddr::Unix(exec));
        let mut next = None;
        let mut checks = 0;
        let back = wait(&boot, &guest, Deadline::in_secs(60), || {
            checks += 1;
            if checks == 3 {
                next = Some(restart(&control));
            }
            Ok(true)
        })
        .await
        .unwrap();
        assert_eq!(back, Back::Answered);
        assert!(checks >= 3, "returned before the restart");
        drop(next);
    }

    #[tokio::test]
    async fn a_guest_without_an_agent_is_back_once_its_vm_restarts() {
        let t = crate::testutil::scratch("reboot-silent");
        let control = t.0.join("vmm.sock");
        let _old = restart(&control);
        let boot = Boot::current(&control);
        let _next = restart(&control);
        let back = wait(&boot, &Guest::Silent, Deadline::in_secs(60), || Ok(true)).await;
        assert_eq!(back.unwrap(), Back::Restarted);
    }

    #[tokio::test]
    async fn a_guest_with_qemu_ga_is_back_once_qemu_ga_answers() {
        let t = crate::testutil::scratch("reboot-qga");
        let (control, agent) = (t.0.join("vmm.sock"), t.0.join("qga.sock"));
        let _old = restart(&control);
        let boot = Boot::current(&control);
        let _next = restart(&control);
        crate::qga::testutil::agent_socket(&agent, crate::qga::testutil::synced);
        let guest = Guest::GuestAgent(agent);
        let back = wait(&boot, &guest, Deadline::in_secs(60), || Ok(true)).await;
        assert_eq!(back.unwrap(), Back::Answered);
    }

    #[tokio::test]
    async fn a_guest_that_does_not_restart_is_an_error() {
        let t = crate::testutil::scratch("reboot-none");
        let control = t.0.join("vmm.sock");
        let _old = restart(&control);
        let boot = Boot::current(&control);
        let fails = async |deadline, up| {
            let failed = wait(&boot, &Guest::Silent, deadline, || Ok(up)).await;
            failed.unwrap_err().to_string()
        };
        let off = fails(Deadline::in_secs(60), false).await;
        assert!(off.contains("ended instead of rebooting"), "{off}");
        let late = fails(Deadline::in_secs(0), true).await;
        assert!(late.contains("has not restarted yet"), "{late}");
    }

    #[tokio::test]
    async fn a_restarted_guest_that_does_not_answer_is_an_error_unless_its_vm_ended() {
        let t = crate::testutil::scratch("reboot-mute");
        let control = t.0.join("vmm.sock");
        let _old = restart(&control);
        let boot = Boot::current(&control);
        let _next = restart(&control);
        let absent = t.0.join("absent.sock");
        for guest in [
            Guest::VkAgent(SocketAddr::Unix(absent.clone())),
            Guest::GuestAgent(absent),
        ] {
            let late = wait(&boot, &guest, Deadline::in_secs(0), || Ok(true)).await;
            let late = late.unwrap_err().to_string();
            assert!(late.contains("does not answer yet"), "{late}");
            let ended = wait(&boot, &guest, Deadline::in_secs(0), || Ok(false)).await;
            assert_eq!(ended.unwrap(), Back::Ended);
        }
    }
}
