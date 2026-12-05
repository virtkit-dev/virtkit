//! Shared rustls [`CryptoProvider`] for TLS clients and servers. On supported CPUs,
//! graviola prefers the hybrid post-quantum group X25519MLKEM768. Other CPUs use ring
//! for classical key exchange.
//!
//! Graviola asserts its CPU requirements on first use. Check the features visible to
//! the process once, since a VM can mask features of its host.

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;

/// Which implementation [`provider`] picked.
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
    let mut provider = match backend {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        Backend::Graviola => graviola_provider(),
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        Backend::Graviola => ring(),
        Backend::Ring => ring(),
    };
    // Graviola lists P-384 ahead of X25519. Prefer the classical share a hybrid client
    // already sends, so a peer without ML-KEM can use it without a retry.
    provider.kx_groups.sort_by_key(|group| match group.name() {
        rustls::NamedGroup::X25519MLKEM768 => 0,
        rustls::NamedGroup::X25519 => 1,
        _ => 2,
    });
    provider
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn graviola_provider() -> CryptoProvider {
    use rustls::pki_types::SignatureVerificationAlgorithm;
    use webpki::ring::{
        RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS, RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    };

    // Some RSA PKCS#1 certificate signatures omit the AlgorithmIdentifier's NULL
    // parameters. Graviola accepts only the explicit NULL. Extend chain verification
    // with ring's equivalents while preserving graviola's TLS signature schemes.
    static CERT_ALGORITHMS: OnceLock<Vec<&'static dyn SignatureVerificationAlgorithm>> =
        OnceLock::new();
    let mut provider = rustls_graviola::default_provider();
    let algorithms = &mut provider.signature_verification_algorithms;
    algorithms.all = CERT_ALGORITHMS.get_or_init(|| {
        let mut all = algorithms.all.to_vec();
        all.extend([
            RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ]);
        all
    });
    provider
}

/// Fallback for CPUs that cannot run graviola. Newer rustls deprecates ring's
/// default provider because it lacks post-quantum key exchange.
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
