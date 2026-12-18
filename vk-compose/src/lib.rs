//! The compose model `vk` boots: the services, volumes, secrets and boot axes a compose file
//! declares, with its `x-virtkit` extensions, `.env` interpolation and `env_file`s
//! (`compose`); and the healthchecks a service's guest is polled with, over its vk-agent or a
//! Windows guest's qemu-ga (`health`).

pub mod compose;
pub mod health;

// Reachable as `crate::vmm` and so on, as in vk-driver.
use vk_disk::{ext4, qcow2};
use vk_guest::{qga, winexec};
#[cfg(test)]
use vk_host::scratch;
use vk_vmm::{display, fullvm, guestexec, net, shutdown, vmm};
