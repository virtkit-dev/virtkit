//! `vk`'s host configuration: the one TOML file it reads (`config`), and the node's own access
//! to the registry its fleet hub names, which a loaded config carries (`registry_access`).

pub mod config;
pub mod registry_access;
