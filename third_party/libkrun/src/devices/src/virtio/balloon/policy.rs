//! How big the balloon of a guest that does not report its free pages should be, judged from
//! the memory statistics it reports every [`SAMPLE_PERIOD`]: the guest keeps a reserve of
//! available memory, and gives the rest back.
//!
//! The balloon grows once the guest has had more than twice its reserve available for a few
//! samples running, a step per sample once the guest has reached the last target, until the
//! guest is down to one and a half times its reserve. The guest gets all its memory back when it
//! falls under its reserve or stops reporting, and the balloon no longer grows for a while: a
//! guest that eats into its reserve is often still allocating, faster than samples come in, and
//! giving memory back piecemeal leaves it paging meanwhile. All sizes are in 4 KiB balloon pages,
//! as `num_pages` and `actual` count them.

use std::time::{Duration, Instant};

/// How often the guest is asked for its memory statistics.
pub(crate) const SAMPLE_PERIOD: Duration = Duration::from_secs(1);

const MIB: u64 = 256; // balloon pages

/// Targets are whole multiples of this: virtio-win gives memory back one inflation step (at most
/// 1024 pages) at a time, so a finer target would leave it short and grow back.
const GRAIN: u64 = 4 * MIB;

/// The most the balloon grows by per sample.
const MAX_STEP: u64 = 128 * MIB;

/// Consecutive samples with memory to spare before the balloon grows.
const SPARE_SAMPLES: u32 = 3;

/// How long after the guest ran short the balloon does not grow. Memory taken back from a guest
/// that needs it again soon costs it more than the host gains.
const COOLDOWN: Duration = Duration::from_secs(120);

/// Samples requested without an answer before the guest gets all its memory back. A live Windows
/// guest on a loaded host has left more than 5 s between two reports. Emptying the balloon costs
/// the host all the memory it had reclaimed, so this allows about twice that.
const LOST_SAMPLES: u32 = 10;

/// The same for a guest whose last sample was near its reserve: it is likely too short of memory
/// to answer.
const LOST_SAMPLES_SHORT: u32 = 3;

/// Memory statistics tags (virtio 1.2 § 5.5.6.3).
const TAG_MEMFREE: u16 = 4;
const TAG_AVAIL: u16 = 6;

/// What a statistics buffer says the guest has available, in bytes: the smaller of its free and
/// available memory, as whichever it reports. virtio-win reports Windows' available pages (free,
/// zeroed and standby lists) as free, and adds half the system cache to that as available, so
/// its free memory is what counts. Linux reports MemFree, never more than MemAvailable and near
/// nothing once its page cache is warm, so a Linux guest without free page reporting is rarely
/// ballooned; available counts only for a guest that reports no free memory. `None` when the
/// buffer has neither, or only values the guest marks as unknown (all ones, as virtio-win fills
/// a buffer it failed to gather).
pub(crate) fn available(stats: &[u8]) -> Option<u64> {
    stats
        .as_chunks::<10>()
        .0
        .iter()
        .filter_map(|&[t0, t1, v0, v1, v2, v3, v4, v5, v6, v7]| {
            let tag = u16::from_le_bytes([t0, t1]);
            let value = u64::from_le_bytes([v0, v1, v2, v3, v4, v5, v6, v7]);
            (matches!(tag, TAG_MEMFREE | TAG_AVAIL) && value != u64::MAX).then_some(value)
        })
        .min()
}

/// The balloon's sizing for a guest of `ram` bytes.
pub(crate) struct Policy {
    /// The guest's RAM, in balloon pages.
    ram: u64,
    /// The available memory the guest keeps: an eighth of its RAM, within 512 MiB to 2 GiB, and
    /// never more than half of it.
    reserve: u64,
    target: u64,
    spare_samples: u32,
    /// Growing the balloon, until the guest is down to the settling point.
    inflating: bool,
    missed_samples: u32,
    /// The last sample was within a quarter of the reserve above it.
    near_reserve: bool,
    cooldown_until: Option<Instant>,
}

impl Policy {
    pub(crate) fn new(ram: u64) -> Self {
        let ram = ram >> super::pages::PFN_SHIFT;
        Self {
            ram,
            reserve: (ram / 8).clamp(512 * MIB, 2048 * MIB).min(ram / 2),
            target: 0,
            spare_samples: 0,
            inflating: false,
            missed_samples: 0,
            near_reserve: false,
            cooldown_until: None,
        }
    }

    /// Carry on from a snapshot, which asked the guest for `target` pages.
    pub(crate) fn resume(&mut self, target: u32) {
        self.target = u64::from(target);
    }

    /// The balloon's size now asked of the guest.
    #[cfg(test)]
    fn target(&self) -> u32 {
        self.target as u32
    }

    /// The largest balloon: the guest keeps a quarter of its RAM.
    fn cap(&self) -> u64 {
        round_down(self.ram - self.ram / 4)
    }

    /// The guest is frozen: the samples it left unanswered so far do not count.
    pub(crate) fn paused(&mut self) {
        self.missed_samples = 0;
    }

    /// A sample is asked for. Returns the new target when too many went unanswered.
    pub(crate) fn requested(&mut self, now: Instant) -> Option<u32> {
        self.missed_samples = self.missed_samples.saturating_add(1);
        let lost = if self.near_reserve {
            LOST_SAMPLES_SHORT
        } else {
            LOST_SAMPLES
        };
        if self.missed_samples < lost {
            return None;
        }
        self.release(now)
    }

    /// The guest reported `available` bytes with `actual` pages in its balloon. Returns the new
    /// target when it changes.
    pub(crate) fn sampled(&mut self, now: Instant, actual: u32, available: u64) -> Option<u32> {
        self.missed_samples = 0;
        let actual = u64::from(actual);
        let available = available >> super::pages::PFN_SHIFT;
        let reserve = self.reserve;
        let settle = reserve + reserve / 2;

        self.near_reserve = available < reserve + reserve / 4;
        if available < reserve {
            return self.release(now);
        }

        // Growth starts once the guest has had more than twice its reserve for a few samples,
        // and goes on down to the settling point.
        if available > 2 * reserve {
            self.spare_samples = self.spare_samples.saturating_add(1);
            self.inflating |= self.spare_samples >= SPARE_SAMPLES;
        } else {
            self.spare_samples = 0;
        }
        if available < settle + GRAIN {
            self.inflating = false;
        }
        let cooling = self.cooldown_until.is_some_and(|until| now < until);
        let reached = actual.abs_diff(self.target) < GRAIN;
        if !self.inflating || cooling || !reached {
            return None;
        }
        let step = round_down((available - settle).min(MAX_STEP));
        let target = (self.target + step).min(self.cap());
        (target > self.target).then(|| {
            self.target = target;
            target as u32
        })
    }

    /// Give the guest all its memory back, holding growth back for a while.
    fn release(&mut self, now: Instant) -> Option<u32> {
        self.spare_samples = 0;
        self.inflating = false;
        if self.target == 0 {
            return None;
        }
        self.cooldown_until = Some(now + COOLDOWN);
        self.target = 0;
        Some(0)
    }
}

fn round_down(pages: u64) -> u64 {
    pages / GRAIN * GRAIN
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;
    const MIB_BYTES: u64 = 1 << 20;

    fn stats(entries: &[(u16, u64)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|(tag, value)| {
                let mut entry = tag.to_le_bytes().to_vec();
                entry.extend_from_slice(&value.to_le_bytes());
                entry
            })
            .collect()
    }

    /// A 4 GiB guest: a 512 MiB reserve, settling at 768 MiB available.
    fn guest() -> (Policy, Instant) {
        (Policy::new(4 * GIB), Instant::now())
    }

    /// Sample until the target stops growing, the guest following it at once and its available
    /// memory going down by as much. Returns the target.
    fn inflate(policy: &mut Policy, now: &mut Instant, mut available: u64) -> u64 {
        let mut quiet = 0;
        while quiet < 10 {
            let actual = policy.target();
            *now += SAMPLE_PERIOD;
            match policy.sampled(*now, actual, available) {
                Some(target) => {
                    assert!(target > actual);
                    available -= u64::from(target - actual) * 4096;
                    quiet = 0;
                }
                None => quiet += 1,
            }
        }
        u64::from(policy.target()) * 4096
    }

    #[test]
    fn available_is_the_smaller_of_free_and_available() {
        let windows = stats(&[(0, 5), (4, 3 * GIB), (5, 4 * GIB), (6, 3 * GIB + GIB / 2)]);
        assert_eq!(available(&windows), Some(3 * GIB));
        assert_eq!(available(&stats(&[(6, GIB)])), Some(GIB));
        assert_eq!(available(&stats(&[(5, GIB)])), None);
        // A buffer virtio-win failed to fill, or has not filled yet.
        assert_eq!(available(&[0xff; 100]), None);
        assert_eq!(available(&stats(&[(4, u64::MAX), (6, GIB)])), Some(GIB));
        assert_eq!(available(&[]), None);
    }

    #[test]
    fn an_idle_guest_is_ballooned_down_to_its_reserve_slowly() {
        let (mut policy, mut now) = guest();
        // Nothing before a few samples with memory to spare.
        for _ in 1..SPARE_SAMPLES {
            now += SAMPLE_PERIOD;
            assert_eq!(policy.sampled(now, 0, 3 * GIB), None);
        }
        now += SAMPLE_PERIOD;
        assert_eq!(policy.sampled(now, 0, 3 * GIB), Some(128 * 256));
        // Nor before the guest has reached the target.
        now += SAMPLE_PERIOD;
        assert_eq!(policy.sampled(now, 1024, 3 * GIB), None);

        let (mut policy, mut now) = guest();
        let ballooned = inflate(&mut policy, &mut now, 3 * GIB);
        let left = 3 * GIB - ballooned;
        assert!((768 * MIB_BYTES..772 * MIB_BYTES).contains(&left), "{left}");
    }

    #[test]
    fn the_balloon_leaves_the_guest_a_quarter_of_its_ram() {
        let (mut policy, mut now) = guest();
        assert_eq!(inflate(&mut policy, &mut now, 16 * GIB), 3 * GIB);
    }

    #[test]
    fn a_guest_running_short_gets_everything_back_and_keeps_it_a_while() {
        let (mut policy, mut now) = guest();
        inflate(&mut policy, &mut now, 3 * GIB);
        let actual = policy.target();
        // Within the band: nothing moves.
        now += SAMPLE_PERIOD;
        assert_eq!(policy.sampled(now, actual, 512 * MIB_BYTES), None);
        // One sample under the reserve is enough.
        now += SAMPLE_PERIOD;
        let short = now;
        assert_eq!(policy.sampled(now, actual, 511 * MIB_BYTES), Some(0));
        // The same again, before the guest has deflated.
        now += SAMPLE_PERIOD;
        assert_eq!(policy.sampled(now, actual, 511 * MIB_BYTES), None);
        // No growth during the cooldown, however much is spare.
        while now + SAMPLE_PERIOD < short + COOLDOWN {
            now += SAMPLE_PERIOD;
            assert_eq!(policy.sampled(now, 0, 3 * GIB), None);
        }
        now += SAMPLE_PERIOD;
        assert!(policy.sampled(now, 0, 3 * GIB).unwrap() > 0);
    }

    #[test]
    fn a_guest_short_while_inflating_gets_everything_back() {
        let (mut policy, mut now) = guest();
        for _ in 0..SPARE_SAMPLES {
            now += SAMPLE_PERIOD;
            policy.sampled(now, 0, 3 * GIB);
        }
        assert!(policy.target() > 0);
        // It took 64 MiB of the 128 asked, and ran short.
        now += SAMPLE_PERIOD;
        assert_eq!(policy.sampled(now, 64 * 256, 500 * MIB_BYTES), Some(0));
    }

    #[test]
    fn a_guest_silent_near_its_reserve_gets_everything_back_sooner() {
        for (available, lost) in [
            (639 * MIB_BYTES, LOST_SAMPLES_SHORT),
            (640 * MIB_BYTES, LOST_SAMPLES),
        ] {
            let (mut policy, mut now) = guest();
            inflate(&mut policy, &mut now, 3 * GIB);
            now += SAMPLE_PERIOD;
            assert_eq!(policy.sampled(now, policy.target(), available), None);
            for _ in 1..lost {
                now += SAMPLE_PERIOD;
                assert_eq!(policy.requested(now), None, "{available}");
            }
            now += SAMPLE_PERIOD;
            assert_eq!(policy.requested(now), Some(0), "{available}");
        }
    }

    #[test]
    fn a_guest_that_stops_reporting_gets_everything_back() {
        let (mut policy, mut now) = guest();
        inflate(&mut policy, &mut now, 3 * GIB);
        for _ in 1..LOST_SAMPLES {
            now += SAMPLE_PERIOD;
            assert_eq!(policy.requested(now), None);
        }
        now += SAMPLE_PERIOD;
        assert_eq!(policy.requested(now), Some(0));
        assert_eq!(policy.requested(now), None);

        // An answer in time resets the count.
        let (mut policy, mut now) = guest();
        inflate(&mut policy, &mut now, 3 * GIB);
        for _ in 0..3 * LOST_SAMPLES {
            now += SAMPLE_PERIOD;
            assert_eq!(policy.requested(now), None);
            assert_eq!(policy.sampled(now, policy.target(), GIB), None);
        }
    }

    #[test]
    fn a_paused_guest_keeps_its_balloon() {
        let (mut policy, mut now) = guest();
        let target = inflate(&mut policy, &mut now, 3 * GIB);
        for _ in 0..3 * LOST_SAMPLES {
            for _ in 1..LOST_SAMPLES {
                now += SAMPLE_PERIOD;
                assert_eq!(policy.requested(now), None);
            }
            policy.paused();
        }
        assert_eq!(u64::from(policy.target()) * 4096, target);
    }

    #[test]
    fn a_guest_holding_more_than_asked_is_not_asked_for_more() {
        let (mut policy, mut now) = guest();
        for _ in 0..SPARE_SAMPLES {
            now += SAMPLE_PERIOD;
            policy.sampled(now, 0, 3 * GIB);
        }
        let target = policy.target();
        // The guest overshot: growth waits until it is back within a grain of the target.
        for _ in 0..10 {
            now += SAMPLE_PERIOD;
            assert_eq!(
                policy.sampled(now, target + 2 * GRAIN as u32, 3 * GIB),
                None
            );
        }
        now += SAMPLE_PERIOD;
        assert!(policy.sampled(now, target, 3 * GIB).unwrap() > target);
    }

    #[test]
    fn a_tiny_guest_is_never_ballooned() {
        for ram in [0, 256 * MIB_BYTES, 512 * MIB_BYTES] {
            let mut policy = Policy::new(ram);
            let mut now = Instant::now();
            for _ in 0..10 {
                now += SAMPLE_PERIOD;
                assert_eq!(policy.sampled(now, 0, ram), None, "{ram}");
            }
            assert_eq!(policy.requested(now), None);
        }
    }

    #[test]
    fn a_small_guest_is_left_alone() {
        // A 1 GiB guest keeps half of it available: the balloon only grows past 1 GiB spare.
        let mut policy = Policy::new(GIB);
        let mut now = Instant::now();
        for _ in 0..10 {
            now += SAMPLE_PERIOD;
            assert_eq!(policy.sampled(now, 0, GIB - 1), None);
        }
    }
}
