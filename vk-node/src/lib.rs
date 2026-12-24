//! `vk node` and the GitLab executor's jobs above the runs: joining a hub and holding its
//! session, its placed jobs, tools and updates (`node`), the job context and the job VM a
//! CI job runs in (`jobctx`, `vm`), the runner's concurrency (`schedule`), its stages
//! (`executor`), the images a job's guest builds (`guestbuild`) and the services it captures
//! (`guestcapture`), a job's recorded statistics
//! (`atop`, `vmmthreads`), the VMs `vk workloads` lists (`workloads`), and the checks of the
//! executor's own setup (`cicheck`).

pub mod atop;
pub mod cicheck;
pub mod executor;
pub mod guestbuild;
pub mod guestcapture;
pub mod jobctx;
pub mod node;
pub mod schedule;
pub mod vm;
pub mod vmmthreads;
pub mod workloads;

// Reachable as `crate::run` and so on, as in vk-driver.
use vk_accounting::{admit, atop_report, atoplog, checkout, numa, sites, usage};
use vk_compose::compose;
use vk_config::{config, registry_access};
#[cfg(test)]
use vk_disk::ext4;
use vk_disk::{ext4_read, initramfs, qcow2};
#[cfg(test)]
use vk_guest::qga;
use vk_host::{activity, cachelock, exec, hostpolicy, jobevents, prio, spawn};
#[cfg(test)]
use vk_image::oci;
use vk_image::{image, pipeline, registry, regproxy, space};
use vk_peer::release_key;
#[cfg(test)]
use vk_run::testutil;
use vk_run::{
    build, check, devlist, devstate, embed, ensure, held, hostexec, names, run, servicecapture,
    services, sshclient, uefi, units, vms, winbuild, wincache, winiso, winsvc,
};
use vk_switch::{egress_report, switch};
#[cfg(test)]
use vk_testchild as testchild;
#[cfg(test)]
use vk_testtmp as testtmp;
use vk_vmm::{fullvm, guestexec, net, oomkills, shutdown, vmm};
