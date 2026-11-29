//! Every heartbeat interval, `vk-hub serve` samples its host with [`vk_peer::host`], including
//! I/O for the device holding its state. [`crate::usage`] and the usage history identify these
//! samples by [`Source::hub`]. The first heartbeat tick after [`INVENTORY_EVERY`] elapses
//! refreshes the CPU, memory and NIC inventory.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::server::Hub;
use crate::usage::{Gauges, Source};

/// The ID the hub's own host goes by, in the usage history and the metrics.
pub(crate) const ID: &str = "hub";

/// How often the hub reads its host's CPUs, memory and NICs again.
const INVENTORY_EVERY: Duration = Duration::from_secs(60);

/// What the hub knows of its own host, and a change counter for the pages charting it.
pub(crate) struct Own {
    host: Mutex<Option<OwnHost>>,
    changes: watch::Sender<u64>,
}

impl Default for Own {
    fn default() -> Self {
        Own {
            host: Mutex::default(),
            changes: watch::Sender::new(0),
        }
    }
}

/// The hub's host as last read.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct OwnHost {
    pub(crate) hostname: String,
    pub(crate) host: vk_hub_proto::Host,
    /// The device holding the hub's state, `major:minor`; `None` on tmpfs or unreadable.
    pub(crate) device: Option<String>,
}

impl Own {
    /// The hub's host as last read; `None` until the sampler first reads it, and in a hub
    /// that does not sample it.
    pub(crate) fn host(&self) -> Option<OwnHost> {
        self.lock().clone()
    }

    pub(crate) fn set_host(&self, host: OwnHost) {
        *self.lock() = Some(host);
    }

    /// Wake on the next sample of the hub's host.
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn changed(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// A panic while it was held leaves the host whole, as it is replaced whole.
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<OwnHost>> {
        self.host.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Record the hub's host `usage` and available memory, taken now.
pub(crate) fn record(hub: &Hub, mut usage: vk_hub_proto::Usage, mem_available_mib: Option<u64>) {
    crate::store::bound_usage(&mut usage);
    let source = Source::hub();
    let gauges = Gauges {
        mem_available_mib,
        admission: None,
    };
    if let Some(sample) = (hub.usage).record(&source, usage, gauges, Instant::now(), hub.heartbeat)
        && let Some(history) = &hub.history
    {
        history.add(&source, &sample, crate::history::now_ms());
    }
    hub.own.changed();
}

/// Sample the hub's host every heartbeat interval, the device holding `data_dir` as its
/// disk, until the process ends.
pub async fn sample(hub: Arc<Hub>, data_dir: PathBuf) {
    let mut every = tokio::time::interval(hub.heartbeat);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut inventoried: Option<Instant> = None;
    let mut disks = BTreeSet::new();
    loop {
        every.tick().await;
        let host = match inventoried.is_none_or(|t| t.elapsed() >= INVENTORY_EVERY) {
            true => {
                inventoried = Some(Instant::now());
                let dir = data_dir.clone();
                match tokio::task::spawn_blocking(move || own_host(&dir)).await {
                    Ok(host) => Some(host),
                    Err(e) => {
                        eprintln!("vk-hub: reading the hub's host: {e}");
                        None
                    }
                }
            }
            false => None,
        };
        if let Some(host) = host {
            disks = (host.device.as_deref().and_then(device_of))
                .into_iter()
                .collect();
            hub.usage.hardware(
                &Source::hub(),
                host.host.cpus,
                host.host.mem_total_mib,
                host.host.nics.as_deref(),
            );
            hub.own.set_host(host);
        }
        let read = disks.clone();
        let counters = tokio::task::spawn_blocking(move || {
            (
                vk_peer::host::usage(&read),
                vk_peer::host::mem_available_mib(),
            )
        })
        .await;
        match counters {
            Ok((Some(usage), mem)) => record(&hub, usage, mem),
            // No boot ID or boot clock: nothing to place the counters in.
            Ok((None, _)) => {}
            Err(e) => eprintln!("vk-hub: reading the hub's host: {e}"),
        }
    }
}

/// The hub's host now, the device holding `data_dir` as its disk.
fn own_host(data_dir: &Path) -> OwnHost {
    OwnHost {
        hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|h| h.trim().to_string())
            .unwrap_or_default(),
        host: vk_peer::host::host(),
        device: vk_peer::host::device(data_dir).map(|(major, minor)| format!("{major}:{minor}")),
    }
}

/// `(major, minor)` of a `major:minor` device.
fn device_of(device: &str) -> Option<(u32, u32)> {
    let (major, minor) = device.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_reads_back_as_its_numbers() {
        assert_eq!(device_of("8:1"), Some((8, 1)));
        assert_eq!(device_of("259:12"), Some((259, 12)));
        assert_eq!(device_of("8"), None);
        assert_eq!(device_of("a:1"), None);
    }
}
