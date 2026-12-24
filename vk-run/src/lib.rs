//! The runs, builds and VM registry below `vk dev` and `vk node`: `vk run` and the compose
//! services it boots (`run`, `units`, `services`, `manager`, `ensure`), image builds from a
//! Dockerfile (`build`), Windows and UEFI guests (`uefi`, `winbuild`, `winiso`, `wincache`,
//! `winsvc`, `snapshot`, `console`), the registry of running VMs and the names they go by
//! (`vms`, `vmstate`, `vmlist`, `names`, `publish`), the processes a stop holds while it
//! signals them and waits (`held`), the filters and columns `vk list` and
//! `vk dev list` share (`namematch`, `columns`), what `vk dev` keeps of an environment that
//! the runs and the registry read back (`devlist`, `devstate`), the host checks (`check`), the
//! embedded guest assets (`embed`), the background gc a run starts (`autogc`), and the
//! version a run records as its creator (`version`).

pub mod atop_attach;
pub mod autogc;
pub mod build;
pub mod capture;
pub mod check;
pub mod columns;
pub mod console;
pub mod devendpoints;
pub mod devlist;
pub mod devstate;
pub mod diskagent;
pub mod dockerhash;
pub mod embed;
pub mod ensure;
pub mod guestcp;
pub mod guesttrim;
pub mod held;
pub mod hostexec;
pub mod iso;
pub mod manager;
pub mod mkoci;
pub mod namematch;
pub mod names;
pub mod ova;
pub mod publish;
pub mod regen;
pub mod run;
pub mod rundirs;
pub mod runuser;
pub mod servicecapture;
pub mod services;
pub mod snapshot;
pub mod sshclient;
#[cfg(any(test, feature = "test-util"))]
pub mod testutil;
pub mod uefi;
pub mod units;
pub mod version;
pub mod vmlist;
pub mod vms;
pub mod vmstate;
pub mod winbuild;
pub mod wincache;
pub mod winiso;
pub mod winsvc;

// Reachable as `crate::config` and so on, as in vk-driver.
use vk_accounting::{atop_view, numa, timing, usage};
use vk_compose::{compose, health};
use vk_config::config;
#[cfg(test)]
use vk_config::registry_access;
use vk_disk::{ext4, ext4_read, initramfs, qcow2, vmdk};
use vk_guest::{qga, shexec, sshagent, sshconf, wineval, winexec};
use vk_host::{
    blockrt, cachelock, consolelog, detach, exec, hostpolicy, prio, quiet, scratch, shell, spawn,
    statefile, task, term, termclean, vmmctl, wsl,
};
use vk_image::{
    cachedest, files, image, oci, pipeline, registry, regproxy, sharedcache, source, space,
};
use vk_switch::{egress_report, switch};
#[cfg(test)]
use vk_testchild as testchild;
#[cfg(test)]
use vk_testtmp as testtmp;
use vk_vmm::{
    bootdisk, fullvm, guestexec, kmods, libkrun_sys, net, oomkills, shutdown, usb, vmm, wintap,
};
