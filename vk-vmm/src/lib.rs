//! The microVM runtime below `vk`'s runs, builds and jobs: the hypervisor-independent VM spec
//! and the VMM command it becomes (`vmm`), the libkrun boot child that runs it
//! (`libkrun_sys`), with its descriptor-pressure watcher (`fdpressure`); the boot disks and
//! the preinit initramfs an image's own kernel boots from (`bootdisk`, `fullvm`); tap
//! networking, the CI pool's leases and a Windows guest's static address (`net`, `wintap`);
//! and the commands the host runs in a guest over its agent's exec channel (`guestexec`),
//! stopping it (`shutdown`) and asking it what the OOM killer ended (`oomkills`); and the
//! host USB devices a guest takes over (`usb`).

pub mod bootdisk;
pub mod display;
pub mod fdpressure;
pub mod fullvm;
pub mod guestexec;
pub mod kmods;
pub mod libkrun_sys;
pub mod net;
pub mod oomkills;
pub mod shutdown;
pub mod usb;
pub mod vmm;
pub mod wintap;

// Reachable as `crate::config` and so on, as in vk-driver.
use vk_accounting::{numa, usage};
use vk_config::config;
use vk_disk::{cpio, diskimg, ext4_read, gpt, initramfs, qcow2};
#[cfg(test)]
use vk_guest::sshagent;
use vk_guest::{qga, relay, winexec};
use vk_host::{detach, quiet, spawn, task, vmmctl};
use vk_switch::switch;
#[cfg(test)]
use vk_testchild as testchild;
