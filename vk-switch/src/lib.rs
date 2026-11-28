//! The userspace network a run's or a job's microVMs share (`switch`): an L2 switch between
//! their ports and the gateway that answers ARP and DHCP, hands their off-subnet flows to
//! ipstack to re-originate through the host's sockets, enforces `[egress]` and serves
//! `registry.vk` through the guests' registry proxy; and the egress records it writes, read
//! back as a job's or a run's report (`egress_report`).

pub mod egress_report;
pub mod switch;

// Reachable as `crate::prio` and so on, as in vk-driver.
use vk_host::{outrelay, prio, spawn};
#[cfg(test)]
use vk_image::oci;
use vk_image::regproxy;
#[cfg(test)]
use vk_testtmp as testtmp;
