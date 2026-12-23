//! Pipeline artifacts use FastCDC v2020 at a size class chosen by the file's length.
//! `vk-agent artifact put` and registry imports cut the same bytes at the same class
//! identically. A registry advertising `any_cut` takes any cut: it compares files by size and
//! SHA-256. An older one compares file objects, so agents cut every file at [`LEGACY`] there.
//!
//! Smaller chunks deduplicate better between versions of the same artifact, but each costs
//! a descriptor in the file object, a store blob and a request. A class's average is the
//! smallest that keeps a file near [`TARGET_CHUNKS`] chunks, between 64 KiB and 4 MiB; its
//! minimum and maximum are a quarter of it and four times it.

use std::io::Read;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

/// FastCDC's minimum, average and maximum chunk sizes in bytes. The last chunk may be
/// shorter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Class {
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}

impl Class {
    const fn of(avg: usize) -> Class {
        Class {
            min: avg / 4,
            avg,
            max: avg * 4,
        }
    }
}

/// The classes, smallest first.
pub const CLASSES: [Class; 4] = [
    Class::of(64 << 10),
    Class::of(256 << 10),
    Class::of(1 << 20),
    Class::of(4 << 20),
];

/// The largest class.
pub const LARGEST: Class = CLASSES[CLASSES.len() - 1];

/// The one class before classes existed: every file cut at it names the same file object
/// as an older agent's.
pub const LEGACY: Class = LARGEST;

/// The chunk count a class aims at, a target and not a limit: a file up to 64 GiB holds about
/// this many chunks or fewer on average, depending on its content, a larger one about its size
/// over 4 MiB. 16,384 chunk descriptors take about 2 MiB of file object, in parts.
pub const TARGET_CHUNKS: u64 = 1 << 14;

/// The class of a file of `size` bytes: the smallest whose average reaches
/// `size / TARGET_CHUNKS`. 64 KiB up to 1 GiB, 256 KiB to 4 GiB, 1 MiB to 16 GiB, then 4 MiB.
pub fn class(size: u64) -> Class {
    CLASSES
        .into_iter()
        .find(|c| size <= c.avg as u64 * TARGET_CHUNKS)
        .unwrap_or(LARGEST)
}

/// The classes worth trying for a file of `size` bytes, [`class`] first: from 80% to 125% of
/// a class boundary, within a factor of 5/4 of it either side, the class across it too, since
/// an earlier version on the other side was cut with that one.
pub fn candidates(size: u64) -> Vec<Class> {
    let own = class(size);
    let mut out = vec![own];
    let i = CLASSES.iter().position(|c| *c == own).unwrap_or(0);
    let bound = |c: &Class| u128::from(c.avg as u64 * TARGET_CHUNKS);
    let size = u128::from(size);
    if i + 1 < CLASSES.len() && size * 5 > bound(&CLASSES[i]) * 4 {
        out.push(CLASSES[i + 1]);
    } else if i > 0 && size * 4 <= bound(&CLASSES[i - 1]) * 5 {
        out.push(CLASSES[i - 1]);
    }
    out
}

/// A chunk's stream offset, bytes and digest.
pub struct Cut<'a> {
    pub offset: u64,
    pub data: &'a [u8],
    /// `sha256:<hex>`.
    pub digest: String,
}

/// Call `each` on successive chunks of `reader` cut at `class`, stopping and returning its
/// first error. An empty stream yields no chunks.
pub fn cut(
    reader: impl Read,
    class: Class,
    mut each: impl FnMut(Cut<'_>) -> Result<()>,
) -> Result<()> {
    for c in fastcdc::v2020::StreamCDC::new(reader, class.min, class.avg, class.max) {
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

    /// Chunk boundaries must match FastCDC v2020 at the class's sizes regardless of read size.
    #[test]
    fn chunks_are_fastcdc_at_the_class_s_sizes() {
        for class in [CLASSES[0], LARGEST] {
            fastcdc_at(class);
        }
    }

    fn fastcdc_at(class: Class) {
        let Class { min, avg, max } = class;
        let data = noise(40 << 20, 7);
        let mut got = Vec::new();
        cut(&data[..], class, |c| {
            got.push((c.offset, c.data.len(), c.digest));
            Ok(())
        })
        .unwrap();
        let want: Vec<(u64, usize, String)> = fastcdc::v2020::FastCDC::new(&data, min, avg, max)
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
        cut(&[][..], class, |_| {
            none += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(none, 0);
        let mut small = Vec::new();
        cut(&b"x"[..], class, |c| {
            small.push(c.data.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(small, vec![b"x".to_vec()]);
    }

    #[test]
    fn classes_follow_the_file_s_size() {
        const K: usize = 1 << 10;
        const G: u64 = 1 << 30;
        let avg = |size| class(size).avg;
        assert_eq!(avg(0), 64 * K);
        assert_eq!(avg(G), 64 * K);
        assert_eq!(avg(G + 1), 256 * K);
        assert_eq!(avg(4 * G), 256 * K);
        assert_eq!(avg(16 * G), 1024 * K);
        assert_eq!(avg(16 * G + 1), 4096 * K);
        assert_eq!(avg(u64::MAX), 4096 * K);
        // The sizes every file was cut at before classes: changing them breaks old registries.
        assert_eq!(
            LEGACY,
            Class {
                min: 1 << 20,
                avg: 4 << 20,
                max: 16 << 20
            }
        );
        let avgs = |size| candidates(size).iter().map(|c| c.avg).collect::<Vec<_>>();
        // 80% of 1 GiB is 858,993,459.2 bytes; 125% is 1,342,177,280.
        assert_eq!(avgs(858_993_459), [64 * K]);
        assert_eq!(avgs(858_993_460), [64 * K, 256 * K]);
        assert_eq!(avgs(G), [64 * K, 256 * K]);
        assert_eq!(avgs(G + 1), [256 * K, 64 * K]);
        assert_eq!(avgs(G * 5 / 4), [256 * K, 64 * K]);
        assert_eq!(avgs(G * 5 / 4 + 1), [256 * K]);
        assert_eq!(avgs(4 * G * 4 / 5), [256 * K]);
        assert_eq!(avgs(4 * G * 4 / 5 + 1), [256 * K, 1024 * K]);
        assert_eq!(avgs(64 * G), [4096 * K]);
        assert_eq!(avgs(16 * G + 1), [4096 * K, 1024 * K]);
        assert_eq!(avgs(20 * G + 1), [4096 * K]);
    }

    #[test]
    fn an_error_from_the_callback_stops_the_cut() {
        let data = noise(20 << 20, 3);
        let mut seen = 0;
        let r = cut(&data[..], LARGEST, |_| {
            seen += 1;
            anyhow::bail!("stop")
        });
        assert!(r.is_err());
        assert_eq!(seen, 1);
    }
}
