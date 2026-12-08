//! Creator version recorded by runs and dev environments.

use std::sync::OnceLock;

static OWN_VERSION: OnceLock<&'static str> = OnceLock::new();

/// Record the binary's release and build-time commit string. The first call wins.
pub fn set_own_version(version: &'static str) {
    let _ = OWN_VERSION.set(version);
}

/// Return the `vk --version` string, or `vk <release>` until the binary sets its version.
pub fn own_version() -> String {
    let version = OWN_VERSION.get().copied();
    format!("vk {}", version.unwrap_or(env!("CARGO_PKG_VERSION")))
}
