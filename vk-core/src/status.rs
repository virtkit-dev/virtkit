use crate::addr::SocketAddr;
use crate::net::connect;
use futures::{SinkExt, StreamExt};
use std::time::Duration;

use super::messages::{HandoffState, Message, Status};

/// Where this guest's `init: image` handoff stands, for the exec server's status answers:
/// set once, by the agent's serve, on a guest whose PID 1 hands over.
static HANDOFF: std::sync::OnceLock<Box<dyn Fn() -> HandoffState + Send + Sync>> =
    std::sync::OnceLock::new();

/// Report `source()`'s handoff state in every status answer from now on.
pub fn report_handoff(source: impl Fn() -> HandoffState + Send + Sync + 'static) {
    if HANDOFF.set(Box::new(source)).is_err() {
        log::warn!("the handoff state source is already set");
    }
}

/// The handoff state to answer a status request with; `None` when nothing reports one.
pub(crate) fn current_handoff() -> Option<HandoffState> {
    HANDOFF.get().map(|source| source())
}

/// Whether this guest is shutting down for a reboot, for the exec server's status answers.
static REBOOTING: std::sync::OnceLock<fn() -> bool> = std::sync::OnceLock::new();

/// Report whether the guest is rebooting, as `source` says, in every status answer from now on.
pub fn report_rebooting(source: fn() -> bool) {
    if REBOOTING.set(source).is_err() {
        log::warn!("the reboot state source is already set");
    }
}

pub(crate) fn currently_rebooting() -> bool {
    REBOOTING.get().is_some_and(|source| source())
}

pub async fn get_status(socket: &SocketAddr) -> Result<Status, Box<dyn std::error::Error>> {
    // bounded: the watchdog (and `vk-agent status`) must detect a stuck server,
    // not hang on it
    get_status_within(socket, Duration::from_secs(10)).await
}

/// How long one boot-readiness probe may take before the poll gives up on it and asks
/// again. A probe that reaches the VMM before the guest agent listens does not fail: the
/// libkrun vsock muxer accepts the host connection, the guest refuses it, and the muxer only
/// closes the host side when its reaper drops the proxy 5 s later. Waiting on that answer
/// costs every boot with an early probe those 5 s; a healthy agent answers in milliseconds.
pub const BOOT_PROBE_BUDGET: Duration = Duration::from_millis(500);

/// [`get_status`] under a caller-chosen budget, for readiness polls that retry anyway.
pub async fn get_status_within(
    socket: &SocketAddr,
    budget: Duration,
) -> Result<Status, Box<dyn std::error::Error>> {
    match tokio::time::timeout(budget, get_status_inner(socket)).await {
        Ok(result) => result,
        Err(_) => Err(format!("status request not answered within {budget:?}").into()),
    }
}

async fn get_status_inner(socket: &SocketAddr) -> Result<Status, Box<dyn std::error::Error>> {
    let (mut stream, mut sink) = connect(socket).await?;

    sink.send(Message::CmdStatus).await?;

    let Some(response) = stream.next().await else {
        return Err("no value".into());
    };

    match response? {
        Message::RespStatus { status } => Ok(status),
        _ => Err("invalid response".into()),
    }
}

/// How long [`raw_data`], or a caller probing the same way, waits for the agent's status.
pub const RAW_PROBE_BUDGET: Duration = Duration::from_secs(2);

/// Check for [`crate::messages::RAW_DATA_PROTOCOL`] or later in one status round trip
/// on a separate connection. If the probe fails or exceeds [`RAW_PROBE_BUDGET`],
/// warn and fall back to slower MessagePack framing.
pub async fn raw_data(socket: &SocketAddr) -> bool {
    match get_status_within(socket, RAW_PROBE_BUDGET).await {
        Ok(status) => status.serves_raw(),
        Err(e) => {
            log::warn!("asking {socket} for its protocol: {e}; using the older, slower framing");
            false
        }
    }
}
