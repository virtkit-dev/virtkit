//! Images and where they come from: the bundles `vk` keeps in a registry or store of its own
//! (`registry`, `files`, `local`, `pipeline`), the image cache on this host (`image`), pulls of
//! OCI images with no docker (`oci`, `source`, `dockerimg`), where a build caches
//! (`cachedest`), the registry proxy a guest reaches at `registry.vk` (`regproxy`), and the
//! shared caches it lends (`sharedcache`).

pub mod cachedest;
pub mod dockerimg;
pub mod files;
pub mod image;
pub mod local;
pub mod oci;
pub mod pipeline;
pub mod registry;
pub mod regproxy;
pub mod sharedcache;
pub mod source;
pub mod space;

// Reachable as `crate::config` and so on, as in vk-driver.
use vk_accounting::{admit, usage};
use vk_config::{config, registry_access};
use vk_disk::{ext4, qcow2};
use vk_host::{activity, blockrt, cachelock, quiet, scratch, spawn, task, termclean};
#[cfg(test)]
use vk_testtmp as testtmp;
