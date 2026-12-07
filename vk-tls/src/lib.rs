//! Shared rustls [`CryptoProvider`] for TLS clients and servers. ring supplies the
//! cipher suites, signatures and classical key exchange. On supported CPUs, the
//! provider prefers graviola's hybrid post-quantum group X25519MLKEM768.
//!
//! Graviola asserts its CPU requirements on first use. Check the features visible to
//! the process once, since a VM can mask features of its host. Only graviola's
//! X25519MLKEM768 is linked: its P-256 and P-384 code would add over 1 MiB.

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;

/// Whether [`provider`] adds graviola's hybrid key exchange to ring's provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Graviola,
    Ring,
}

/// The backend for this CPU.
pub fn backend() -> Backend {
    static BACKEND: OnceLock<Backend> = OnceLock::new();
    *BACKEND.get_or_init(|| {
        if graviola_runs() {
            Backend::Graviola
        } else {
            Backend::Ring
        }
    })
}

/// Graviola's x86-64 check omits features a VM can mask. Its bignum and curve
/// code, including X25519, uses BMI2 (`mulx`). The ML-KEM rejection sampler
/// needs SSSE3, SSE4.1, POPCNT and BMI2 (`pext`).
#[cfg(target_arch = "x86_64")]
fn graviola_runs() -> bool {
    graviola::util::is_cpu_supported()
        && std::arch::is_x86_feature_detected!("bmi2")
        && std::arch::is_x86_feature_detected!("ssse3")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("popcnt")
}

#[cfg(target_arch = "aarch64")]
fn graviola_runs() -> bool {
    graviola::util::is_cpu_supported()
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn graviola_runs() -> bool {
    false
}

/// The provider of [`backend`].
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(provider_for(backend())))
        .clone()
}

/// Build a provider for the requested backend. On x86-64 and AArch64, callers
/// must check that [`backend`] returns [`Backend::Graviola`] before running
/// graviola's cryptography. Missing CPU features can cause a panic on first
/// use. Other architectures always return ring.
pub fn provider_for(backend: Backend) -> CryptoProvider {
    let mut provider = ring();
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if backend == Backend::Graviola {
        provider.kx_groups.push(rustls_graviola::kx::X25519MLKEM768);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = backend;
    // A hybrid client also sends an X25519 share. Preferring it after X25519MLKEM768
    // lets peers without ML-KEM use that share without a retry.
    provider.kx_groups.sort_by_key(|group| match group.name() {
        rustls::NamedGroup::X25519MLKEM768 => 0,
        rustls::NamedGroup::X25519 => 1,
        _ => 2,
    });
    provider
}

/// ring's provider. Newer rustls deprecates it because it lacks post-quantum key
/// exchange, which [`provider_for`] adds on CPUs that run graviola.
#[allow(deprecated)]
fn ring() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Install the process default for reqwest and oci-client. Repeated calls return the
/// same result. If another provider was installed first, return it in `Err`.
pub fn install_default() -> Result<(), Arc<CryptoProvider>> {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    let ours =
        *INSTALLED.get_or_init(|| CryptoProvider::install_default((*provider()).clone()).is_ok());
    match ours {
        true => Ok(()),
        false => Err(CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(provider)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group_names(provider: &CryptoProvider) -> Vec<rustls::NamedGroup> {
        provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect()
    }

    // Elsewhere both backends are ring, which has no hybrid group.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn graviola_prefers_the_hybrid_then_its_classical_share() {
        let names = group_names(&provider_for(Backend::Graviola));
        assert_eq!(
            names[..2],
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519
            ]
        );
    }

    #[test]
    fn installing_twice_is_fine() {
        install_default().unwrap();
        install_default().unwrap();
        let installed = CryptoProvider::get_default().unwrap();
        assert_eq!(group_names(installed), group_names(&provider()));
    }
}
