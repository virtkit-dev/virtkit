//! The lower layer of `vk`'s host driver: what needs nothing of its configuration, images
//! or runs. Helper subprocesses tied to `vk`, the `--detach` fork and the priority of a
//! build's work; the blocking bridge into async code; terminal panels and cleanup on signals;
//! output that cannot panic, quiet status notes, and plain progress with its heartbeat; the
//! shared cache lock protocol, state-file permissions and scratch files; the `vk exec` and VMM
//! control socket clients; reading guest console and VMM logs, a job's activity for the hub
//! and its identity; and the host facts and policies a run consults (WSL, host-command
//! policies).

pub mod activity;
pub mod blockrt;
pub mod cachelock;
pub mod consolelog;
pub mod detach;
pub mod exec;
pub mod hostpolicy;
pub mod jobevents;
pub mod jobid;
pub mod outrelay;
pub mod prio;
pub mod progress;
pub mod quiet;
pub mod scratch;
pub mod shell;
pub mod spawn;
pub mod statefile;
pub mod task;
pub mod term;
pub mod termclean;
pub mod vmmctl;
pub mod wsl;
