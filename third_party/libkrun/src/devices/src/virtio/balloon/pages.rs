//! The pages a guest puts in its balloon: the 4 KiB page frame numbers of an inflate buffer,
//! as the runs of guest-physical memory the host discards (virtio 1.2 § 5.5.6).

/// A balloon PFN is a guest-physical address shifted by 12, whatever the guest's page size.
pub(crate) const PFN_SHIFT: u32 = 12;

/// The little-endian 32-bit PFNs in `bytes`; a trailing partial entry is ignored.
pub(crate) fn pfns(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&entry| u32::from_le_bytes(entry))
}

/// The runs `[start, end)` of guest-physical memory that `pfns` cover, sorted and merged.
///
/// PFN 0 is never taken. virtio-win's balloon driver for 64-bit Windows wrote 64-bit PFNs
/// until 2026 (kvm-guest-drivers-windows#1663), which read as 32-bit ones are each real PFN
/// followed by a 0: dropping 0 reads both layouts right, at the cost of one page no guest
/// balloons anyway (x86 firmware keeps it).
pub(crate) fn runs(pfns: impl IntoIterator<Item = u32>) -> Vec<(u64, u64)> {
    let mut pfns: Vec<u32> = pfns.into_iter().filter(|&pfn| pfn != 0).collect();
    pfns.sort_unstable();
    pfns.dedup();
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for pfn in pfns {
        let start = u64::from(pfn) << PFN_SHIFT;
        let end = start + (1 << PFN_SHIFT);
        match runs.last_mut() {
            Some(last) if last.1 == start => last.1 = end,
            _ => runs.push((start, end)),
        }
    }
    runs
}

/// The part of `[start, end)` made of whole host pages of `page_size` (a power of two), if any:
/// a host page the run only partly covers still holds guest pages in use.
pub(crate) fn host_aligned(start: u64, end: u64, page_size: u64) -> Option<(u64, u64)> {
    let mask = page_size - 1;
    let start = start.checked_add(mask)? & !mask;
    let end = end & !mask;
    (start < end).then_some((start, end))
}

/// The parts of `[start, end)` inside each of `regions` (`(start, len)`), in their order.
pub(crate) fn clip(
    start: u64,
    end: u64,
    regions: impl IntoIterator<Item = (u64, u64)>,
) -> impl Iterator<Item = (u64, u64)> {
    regions.into_iter().filter_map(move |(base, len)| {
        let lo = start.max(base);
        let hi = end.min(base.saturating_add(len));
        (lo < hi).then_some((lo, hi))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: u64 = 4096;

    fn le(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    #[test]
    fn contiguous_pfns_merge_whatever_their_order() {
        let bytes = le(&[7, 5, 6, 9, 6]);
        assert_eq!(runs(pfns(&bytes)), vec![(5 * P, 8 * P), (9 * P, 10 * P)]);
    }

    #[test]
    fn a_trailing_partial_entry_is_ignored() {
        let mut bytes = le(&[3]);
        bytes.extend_from_slice(&[1, 2]);
        assert_eq!(pfns(&bytes).collect::<Vec<_>>(), vec![3]);
    }

    #[test]
    fn pfn_zero_is_never_discarded() {
        assert_eq!(runs([0, 1]), vec![(P, 2 * P)]);
        assert!(runs([0, 0]).is_empty());
    }

    #[test]
    fn legacy_64_bit_pfns_read_as_their_real_pages() {
        // What virtio-win wrote before switching to 32-bit PFNs: each entry 8 bytes wide.
        let bytes: Vec<u8> = [0x1234u64, 0x1235, 0x2000]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        assert_eq!(
            runs(pfns(&bytes)),
            vec![(0x1234 * P, 0x1236 * P), (0x2000 * P, 0x2001 * P)]
        );
    }

    #[test]
    fn high_pfns_do_not_overflow() {
        assert_eq!(
            runs([u32::MAX]),
            vec![(u64::from(u32::MAX) * P, (u64::from(u32::MAX) + 1) * P)]
        );
    }

    #[test]
    fn only_whole_host_pages_are_kept() {
        let big = 16 * 1024;
        assert_eq!(host_aligned(P, 9 * P, P), Some((P, 9 * P)));
        assert_eq!(host_aligned(P, 9 * P, big), Some((4 * P, 8 * P)));
        assert_eq!(host_aligned(P, 7 * P, big), None);
        assert_eq!(host_aligned(5 * P, 7 * P, big), None);
        assert_eq!(host_aligned(u64::MAX - 1, u64::MAX, big), None);
    }

    #[test]
    fn runs_are_clipped_to_guest_memory() {
        let regions = [(0, 0xc000_0000), (0x1_0000_0000, 0x4000_0000)];
        let clipped: Vec<_> = clip(0xbfff_f000, 0x1_0000_2000, regions).collect();
        assert_eq!(
            clipped,
            vec![(0xbfff_f000, 0xc000_0000), (0x1_0000_0000, 0x1_0000_2000)]
        );
        assert_eq!(clip(0xd000_0000, 0xd000_1000, regions).count(), 0);
    }
}
