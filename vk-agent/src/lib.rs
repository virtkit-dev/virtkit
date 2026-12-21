//! Guest-only agent code: PID 1 bring-up (`init`), the block-device mount syscalls
//! (`diskmount`), a CI job's archives (`archive`), fs freeze/thaw (`fsfreeze`), VM shutdown
//! (`poweroff`), a CI job's files in its pipeline's artifact space (`artifact`), dropping
//! the kernel's caches for the host (`dropcaches`), the writable layer's high-water mark
//! (`fsmark`), the guest's peak memory demand
//! (`memmark`), the OOM kills the guest kernel made (`oomkills`), whether a CI job has its
//! gitlab-runner (`tools`), the line the marks publish (`mark`), the run's environment for login
//! shells (`runenv`), guest statistics in atop's
//! parseable format (`atop`, with the exited tasks `taskstats` reports), networking
//! (`netcfg`), temporary `/etc` files for `RUN` (`stepetc`), the build context
//! a CI job's `vk-agent build` sends its host (`guestbuild`) and the
//! embedded SSH server (`ssh`/`sftp`, feature `ssh`). The shared host↔guest
//! protocol and runtime helpers live in the `vk-core` crate.

pub mod archive;
pub mod artifact;
pub mod atop;
pub mod button;
pub mod ctlfs;
pub mod diskmount;
pub mod dropcaches;
pub mod fsfreeze;
pub mod fsmark;
pub mod guestbuild;
pub mod handoff;
pub mod init;
pub(crate) mod mark;
pub mod memmark;
pub mod modprobe;
pub mod netcfg;
pub mod oomkills;
pub mod poweroff;
pub mod reclaim;
pub mod runenv;
#[cfg(feature = "ssh")]
pub mod sftp;
#[cfg(feature = "ssh")]
pub mod ssh;
mod stepetc;
pub mod taskstats;
#[cfg(test)]
mod testtmp;
pub mod tools;
