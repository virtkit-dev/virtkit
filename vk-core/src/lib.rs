//! Shared host↔guest library: the wire protocol (`messages`, `framing`, `addr`, `net`,
//! `status`, `fleetctl`), the formats both sides speak (`atop`, `oomkills`, `cdc`), and the
//! runtime helpers both the driver (`vk`) and the guest agent (`vk-agent`) build on
//! (`exec`, `forward`, `pty`, `dockerignore`, `copyglob`, `unixpath`). Deliberately free of
//! guest-only concerns (init/ssh/tap/…) so the host links none of that.

pub mod addr;
pub mod atop;
pub mod cdc;
pub mod copyglob;
pub mod dockerignore;
pub mod exec;
pub mod fleetctl;
pub mod forward;
pub mod framing;
pub mod fsprobe;
pub mod guest_build;
pub mod messages;
pub mod net;
pub mod oomkills;
pub mod pipeline_artifacts;
pub mod pty;
pub mod reclaim;
pub mod runcfg;
pub mod service_exec;
pub mod status;
pub mod unixpath;
