//! The host's side of agents in a guest that `vk` did not put there: qemu-ga, the agent of a
//! Windows guest and of some Linux appliances, with the boot child's socket relay that shares
//! its port, and `vk exec`, `vk cp` and the evaluation lifetime through it; and the forward of
//! the user's ssh-agent, filtered to chosen keys from `~/.ssh/config`, that a guest's ssh client
//! reaches.

pub mod hostfile;
pub mod qga;
pub mod relay;
pub mod shexec;
pub mod sshagent;
pub mod sshconf;
pub mod wineval;
pub mod winexec;
