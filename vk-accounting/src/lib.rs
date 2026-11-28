//! What `vk`'s work costs the host and where it may run: CPU, memory and disk usage of a
//! phase or a process tree, NUMA placement, admission of CI jobs against the host's memory and
//! disk, the shared checkout cache and the external sites jobs reach, a run's timing
//! breakdown, and a job's recorded atop samples read back as a report or walked in a panel.

pub mod admit;
pub mod atop_report;
pub mod atop_view;
pub mod atoplog;
pub mod checkout;
pub mod numa;
pub mod sites;
pub mod timing;
pub mod usage;
