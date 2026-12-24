//! Bundles: the disks and settings of an installed system, booted by its own firmware or kernel.
//! `build` makes one from a Dockerfile, on a base layer `install` leaves in the cache from pinned
//! `media`. `cache` keeps the layers and shares them through the registry. `service` runs a bundle
//! as a compose service.

pub mod build;
pub mod cache;
pub mod install;
pub mod media;
pub mod service;
