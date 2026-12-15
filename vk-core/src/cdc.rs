//! Pipeline artifacts use FastCDC v2020 at 1/4/16 MiB, like other chunked registry content.
//! `vk-agent artifact put` and registry imports must produce identical chunks and file
//! objects for the same bytes.

use std::io::Read;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// Minimum, average and maximum chunk sizes in bytes. The last chunk may be shorter.
pub const MIN: usize = 1 << 20;
pub const AVG: usize = 4 << 20;
pub const MAX: usize = 16 << 20;

/// A chunk's stream offset, bytes and digest.
pub struct Cut<'a> {
    pub offset: u64,
    pub data: &'a [u8],
    /// `sha256:<hex>`.
    pub digest: String,
}

/// Call `each` on successive chunks of `reader`, stopping and returning its first error.
/// An empty stream yields no chunks.
pub fn cut(reader: impl Read, mut each: impl FnMut(Cut<'_>) -> Result<()>) -> Result<()> {
    for c in fastcdc::v2020::StreamCDC::new(reader, MIN, AVG, MAX) {
        let c = c.context("reading the file")?;
        each(Cut {
            offset: c.offset,
            data: &c.data,
            digest: format!("sha256:{}", hex(&Sha256::digest(&c.data))),
        })?;
    }
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 56) as u8
            })
            .collect()
    }

    /// Chunk boundaries must match FastCDC v2020 at the registry's sizes regardless of read size.
    #[test]
    fn chunks_are_fastcdc_at_the_registry_s_sizes() {
        let data = noise(40 << 20, 7);
        let mut got = Vec::new();
        cut(&data[..], |c| {
            got.push((c.offset, c.data.len(), c.digest));
            Ok(())
        })
        .unwrap();
        let want: Vec<(u64, usize, String)> = fastcdc::v2020::FastCDC::new(&data, MIN, AVG, MAX)
            .map(|c| {
                let bytes = &data[c.offset..c.offset + c.length];
                (
                    c.offset as u64,
                    c.length,
                    format!("sha256:{}", hex(&Sha256::digest(bytes))),
                )
            })
            .collect();
        assert!(want.len() > 2);
        assert_eq!(got, want);
        let mut none = 0;
        cut(&[][..], |_| {
            none += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(none, 0);
        let mut small = Vec::new();
        cut(&b"x"[..], |c| {
            small.push(c.data.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(small, vec![b"x".to_vec()]);
    }

    #[test]
    fn an_error_from_the_callback_stops_the_cut() {
        let data = noise(20 << 20, 3);
        let mut seen = 0;
        let r = cut(&data[..], |_| {
            seen += 1;
            anyhow::bail!("stop")
        });
        assert!(r.is_err());
        assert_eq!(seen, 1);
    }
}
