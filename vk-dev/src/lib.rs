//! `vk dev` and the host cleanup above the runs: the environments a workspace's
//! `.virtkit/config.toml` describes, brought up, attached to and torn down through `vk run`
//! (`dev`), `vk gc` over the image caches, checkouts and state the runs leave (`gc`), the
//! table and selection `vk clean` offers over both (`clean`), what killed builds and tasks
//! leave behind (`leftovers`), the stale registry entries and names `vk stop --tidy` removes
//! (`tidy`), and the toolchain a workspace pins for its guests (`toolchain`).

pub mod clean;
pub mod dev;
pub mod gc;
pub mod leftovers;
pub mod tidy;
pub mod toolchain;

// Reachable as `crate::run` and so on, as in vk-driver.
use vk_accounting::{checkout, usage};
use vk_compose::compose;
use vk_config::config;
use vk_disk::ext4;
use vk_guest::sshagent;
use vk_host::{detach, exec, hostpolicy, quiet, shell, spawn, statefile, term, termclean, wsl};
#[cfg(test)]
use vk_image::regproxy;
use vk_image::{image, sharedcache};
#[cfg(test)]
use vk_run::testutil;
use vk_run::{
    autogc, build, check, devendpoints, devlist, devstate, embed, names, publish, run, rundirs,
    sshclient, uefi, version, vms, vmstate, wincache,
};
use vk_switch::switch;
#[cfg(test)]
use vk_testchild as testchild;
#[cfg(test)]
use vk_testtmp as testtmp;
use vk_vmm::{guestexec, shutdown, vmm};
