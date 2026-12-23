//! What a peer of `vk-hub` needs to join it and hold a session with it: an ed25519 identity,
//! enrollment with a single-use token, the TLS connection and the handshake every peer opens
//! its session with, host usage counters and NICs, release keys, and trial self-update
//! helpers. `vk node`, `vk-registry` and `vk-gitlab` each manage their own state and
//! exchange peer-specific messages after the handshake.

pub mod handoff;
pub mod handoff_dirs;
pub mod host;
pub mod identity;
pub mod net;
pub mod notify;
pub mod release_key;
pub mod session;
#[cfg(test)]
mod testtmp;
pub mod token;
pub mod trial;
pub mod update;

use std::time::Duration;

use anyhow::{Result, anyhow};

/// Seconds since the Unix epoch, which command expiries count in.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(buf)
        .map_err(|_| anyhow!("the system random number generator failed"))
}

/// `d` plus up to a quarter more, so a fleet that lost its hub together does not redial it
/// in lockstep.
pub fn jittered(d: Duration) -> Duration {
    let mut b = [0u8; 2];
    let spread = fill_random(&mut b)
        .map(|()| u32::from(u16::from_le_bytes(b)))
        .unwrap_or(0);
    d + d / 4 * spread / u32::from(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_stays_within_a_quarter() {
        for _ in 0..100 {
            let d = jittered(Duration::from_secs(8));
            assert!(
                d >= Duration::from_secs(8) && d <= Duration::from_secs(10),
                "{d:?}"
            );
        }
    }
}
