use std::sync::Arc;
use std::time::{Duration, Instant};

use super::store::{MINUTES, QUARTERS, SIX_HOURS, Tier};
use super::*;
use crate::usage::{Cpu, Disk, Nic, Stall};

/// The start of a six-hour period, in milliseconds since the epoch.
const T0: u64 = 360 * 1000 * MINUTE_MS;
const GRACE: Duration = Duration::from_secs(20);

/// A joined sample spanning `secs` seconds: CPU half busy on 4 CPUs, 1 MiB/s read and
/// received, 8 GiB of 16 in use, 2 jobs running and 1 waiting.
fn sample(secs: u64) -> Sample {
    Sample {
        at: Instant::now(),
        joined: true,
        span: Duration::from_secs(secs),
        cpu: Some(Cpu {
            busy: 0.5,
            steal: 0.0,
            iowait: 0.25,
        }),
        stall: Some(Stall {
            cpu_some: 0.1,
            ..Stall::default()
        }),
        disks: Box::new([Disk {
            device: "259:0".into(),
            read_bytes_per_s: 1_048_576.0,
            write_bytes_per_s: 0.0,
            reads_per_s: 10.0,
            writes_per_s: 0.0,
            busy: 0.2,
        }]),
        nics: Box::new([Nic {
            name: "eno1".into(),
            rx_bytes_per_s: 1_048_576.0,
            tx_bytes_per_s: 1000.0,
            drops_per_s: 0.0,
            errors_per_s: 0.0,
            speed_mbps: Some(1000),
        }]),
        mem_available_mib: Some(8192),
        mem_total_mib: Some(16_384),
        cpus: Some(4),
        admission: Some(vk_hub_proto::Admission {
            committed_mib: 4096,
            budget_mib: Some(12_288),
            running: 2,
            waiting: 1,
            committed_cpus: None,
            cpu_budget: None,
        }),
        storage: None,
        health: None,
        relay: None,
    }
}

/// A history whose queue holds `queue` minutes, from [`T0`], and the end the minutes leave by.
fn history(queue: usize) -> (Arc<History>, Receiver<Batch>) {
    History::queued(Store::memory(), T0, queue).unwrap()
}

/// Write every minute queued.
fn drain(history: &History, batches: &Receiver<Batch>) {
    for batch in batches.try_iter() {
        history.store().write(&batch).unwrap();
    }
}

/// A node `n`'s minute buckets from `from` before `to`, by minute after [`T0`].
fn minutes(history: &History, node: &str, from: u32, to: u32) -> Vec<(u32, Bucket)> {
    let t0 = minute_of(T0);
    let read = history.store().read(node, &MINUTES, t0 + from, t0 + to);
    read.unwrap()
        .into_iter()
        .map(|(m, b)| (m - t0, b))
        .collect()
}

#[test]
fn a_sample_across_a_minute_is_shared_in_proportion() {
    let (history, batches) = history(8);
    // 15 s ending 5 s into the second minute: 10 s in the first.
    history.add(&Source::node("n"), &sample(15), T0 + MINUTE_MS + 5000);
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let [(0, first), (1, second)] = &minutes(&history, "n", 0, 3)[..] else {
        panic!("{:?}", minutes(&history, "n", 0, 3));
    };
    let cpu = first.cpu.unwrap();
    assert_eq!(
        (cpu.ms, cpu.total, cpu.busy, cpu.iowait),
        (10_000, 40_000, 20_000, 10_000)
    );
    assert_eq!((cpu.peak, cpu.peak_minute), (5000, 5000));
    assert_eq!(second.cpu.unwrap().total, 20_000);
    assert_eq!(first.stall.unwrap().us[0], 1_000_000);
    assert_eq!(first.stall.unwrap().peak_minute, 1000);
    let disk = &first.disks[0];
    assert_eq!(
        (disk.read_bytes, disk.reads, disk.busy_ms),
        (10 << 20, 100, 2000)
    );
    assert_eq!(second.disks[0].read_bytes, 5 << 20);
    assert_eq!(disk.peak_minute, 2000);
    let nic = &first.nics[0];
    assert_eq!((nic.rx_bytes, nic.tx_bytes), (10 << 20, 10_000));
    assert_eq!((nic.peak_minute_rx, nic.speed_mbps), (1 << 20, Some(1000)));
    let mem = first.mem.unwrap();
    assert_eq!(
        (mem.ms, mem.used, mem.least_available, mem.most_used),
        (10_000, 8192 * 10_000, 8192, 8192)
    );
    assert_eq!((first.ms, second.ms), (10_000, 5000));
    assert_eq!(mem.total, 16_384 * 10_000);
    let a = first.admission.unwrap();
    assert_eq!((a.running, a.waiting, a.most_waiting), (20_000, 10_000, 1));
    // Commitment against the budget, while it is known.
    assert_eq!(
        (a.committed_in_budget, a.cpus_in_budget),
        (4096 * 10_000, 0)
    );
    assert_eq!(a.budget.unwrap().sum, 12_288 * 10_000);
    assert!(a.cpus_committed.is_none());
    assert_eq!((first.cpus, first.mem_total_mib), (Some(4), Some(16_384)));
}

#[test]
fn a_sample_without_rates_or_reaching_a_closed_minute_counts_only_after_it() {
    let (history, batches) = history(8);
    let mut first = sample(5);
    first.joined = false;
    first.span = Duration::ZERO;
    history.add(&Source::node("n"), &first, T0 + 5000);
    history.add(&Source::node("n"), &sample(10), T0 + 15_000);
    // Its first 5 s fall before the history started.
    history.add(&Source::node("m"), &sample(10), T0 + 5000);
    history.close(T0 + MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    // Arrives after the first minute closed: only its part in the second counts.
    history.add(&Source::node("n"), &sample(10), T0 + MINUTE_MS + 4000);
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let covered = |node| -> Vec<(u32, u64)> {
        minutes(&history, node, 0, 3)
            .into_iter()
            .map(|(m, b)| (m, b.cpu.unwrap().ms))
            .collect()
    };
    assert_eq!(covered("n"), [(0, 10_000), (1, 4000)]);
    assert_eq!(covered("m"), [(0, 5000)]);
}

#[test]
fn samples_arriving_together_follow_on_from_each_other() {
    let (history, batches) = history(8);
    // Taken 5 s apart by the node, received together just before the minute's end, then one
    // received on time.
    history.add(&Source::node("n"), &sample(5), T0 + 55_000);
    history.add(&Source::node("n"), &sample(5), T0 + 55_000);
    history.add(&Source::node("n"), &sample(5), T0 + 65_000);
    // Long after: placed before its receipt again.
    history.add(&Source::node("n"), &sample(5), T0 + 90_000);
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let covered: Vec<(u32, u64)> = minutes(&history, "n", 0, 3)
        .into_iter()
        .map(|(m, b)| (m, b.cpu.unwrap().ms))
        .collect();
    assert_eq!(covered, [(0, 10_000), (1, 10_000)]);
}

#[test]
fn a_sample_split_at_a_minute_keeps_its_whole_volume() {
    let (history, batches) = history(8);
    // One read in 4 s, 2 s on each side of the minute.
    let mut one = sample(4);
    one.disks[0].reads_per_s = 0.25;
    history.add(&Source::node("n"), &one, T0 + MINUTE_MS + 2000);
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let reads: Vec<u64> = minutes(&history, "n", 0, 3)
        .iter()
        .map(|(_, b)| b.disks[0].reads)
        .collect();
    assert_eq!(reads.iter().sum::<u64>(), 1, "{reads:?}");
}

#[test]
fn each_closed_minute_is_one_batch_of_every_node() {
    let (history, batches) = history(8);
    for at in [20_000, 40_000, 60_000, 80_000] {
        history.add(&Source::node("a"), &sample(20), T0 + at);
        history.add(&Source::node("b"), &sample(20), T0 + at);
    }
    // The second minute is not closed yet.
    history.close(T0 + MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    let queued: Vec<Batch> = batches.try_iter().collect();
    let [batch] = &queued[..] else {
        panic!("{queued:?}");
    };
    assert_eq!(batch.minute, minute_of(T0));
    let mut ids: Vec<&str> = batch.rows.iter().map(|(s, _)| s.id.as_str()).collect();
    ids.sort();
    assert_eq!(ids, ["a", "b"]);
    assert!(
        batch
            .rows
            .iter()
            .all(|(_, b)| b.cpu.unwrap().ms == MINUTE_MS)
    );
    // A minute with no samples still goes, so the file keeps time.
    history.close(T0 + 5 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    let queued: Vec<(u32, usize)> = batches
        .try_iter()
        .map(|b| (b.minute - minute_of(T0), b.rows.len()))
        .collect();
    assert_eq!(queued, [(1, 2), (4, 0)]);
}

#[test]
fn a_full_queue_drops_a_minute_as_a_gap() {
    let (history, batches) = history(1);
    for minute in 0..3 {
        history.add(
            &Source::node("n"),
            &sample(20),
            T0 + minute * MINUTE_MS + 30_000,
        );
        history.close(T0 + (minute + 1) * MINUTE_MS + 20_000, GRACE);
    }
    drain(&history, &batches);
    history.add(&Source::node("n"), &sample(20), T0 + 3 * MINUTE_MS + 30_000);
    history.close(T0 + 4 * MINUTE_MS + 20_000, GRACE);
    drain(&history, &batches);
    let kept: Vec<u32> = minutes(&history, "n", 0, 4)
        .into_iter()
        .map(|(m, _)| m)
        .collect();
    assert_eq!(kept, [0, 3]);
}

#[test]
fn minutes_are_kept_two_days() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    let row = |minute| Batch {
        minute,
        rows: vec![(Source::node("n"), Bucket::default())],
        ..Batch::default()
    };
    store.write(&row(t0)).unwrap();
    store.write(&row(t0 + 1)).unwrap();
    let kept = |store: &Store| -> Vec<u32> {
        let read = store.read("n", &MINUTES, t0, t0 + 3 * 24 * 60).unwrap();
        read.into_iter().map(|(m, _)| m - t0).collect()
    };
    store.write(&row(t0 + MINUTES.keep - 1)).unwrap();
    assert_eq!(kept(&store), [0, 1, MINUTES.keep - 1]);
    store.write(&row(t0 + MINUTES.keep)).unwrap();
    assert_eq!(kept(&store), [1, MINUTES.keep - 1, MINUTES.keep]);
}

#[test]
fn a_bucket_round_trips_its_row() {
    let mut bucket = Bucket::default();
    bucket.add(&sample(5), 0, 5000);
    let mut other = sample(5);
    other.admission.as_mut().unwrap().committed_cpus = Some(3);
    other.nics[0].speed_mbps = None;
    bucket.add(&other, 0, 3000);
    // A link speed no longer known is unknown at the period's end.
    assert_eq!(bucket.nics[0].speed_mbps, None);
    bucket.close_minute();
    let row = bucket.encode();
    assert_eq!(Bucket::decode(&row), Some(bucket.clone()));
    let mut standing = bucket.clone();
    standing.standing = Some(bucket::Standing {
        pools: Some(vec!["linux".into(), "big".into()]),
        ms: 60_000,
        known_ms: 60_000,
        eligible_ms: 0,
        core_ms: 240_000,
        eligible_core_ms: 20_000,
    });
    assert_eq!(Bucket::decode(&standing.encode()), Some(standing.clone()));
    let parts = [bucket.clone(), standing.clone()];
    assert_eq!(
        Bucket::decode_parts(&Bucket::encode_parts(&parts)),
        Some(parts.to_vec())
    );
    assert_eq!(Bucket::decode_parts(&row), Some(vec![bucket.clone()]));
    assert_eq!(Bucket::decode(&[]), None);
    assert_eq!(Bucket::decode(&row[..row.len() - 1]), None);
    let mut later = row.clone();
    later[0] = 2;
    assert_eq!(Bucket::decode(&later), None);
    assert_eq!(
        Bucket::decode(&Bucket::default().encode()),
        Some(Bucket::default())
    );
}

/// Node `node`'s buckets of `tier` from minute `from` after [`T0`] before `to`.
fn read(store: &Store, node: &str, tier: &Tier, from: u32, to: u32) -> Vec<(u32, Bucket)> {
    let t0 = minute_of(T0);
    let read = store.read(node, tier, t0 + from, t0 + to);
    read.unwrap()
        .into_iter()
        .map(|(m, b)| (m - t0, b))
        .collect()
}

/// A minute's bucket of `secs` of [`sample`]s, its CPU busy `busy`, on `cpus` CPUs.
fn minute(secs: u64, busy: f32, cpus: u32) -> Bucket {
    let mut s = sample(secs);
    s.cpu.as_mut().unwrap().busy = busy;
    s.cpus = Some(cpus);
    let mut bucket = Bucket::default();
    bucket.add(&s, 0, secs * 1000);
    bucket.close_minute();
    bucket
}

/// Write node `a`'s and `b`'s minutes after [`T0`] from `from` before `to`, each with its own
/// coverage and load, and with a NIC on `a` from minute 400.
fn write_minutes(store: &Store, from: u32, to: u32) {
    for m in from..to {
        let mut a = minute(60 - u64::from(m % 7), (m % 10) as f32 / 10.0, 4);
        if m < 400 {
            a.nics.clear();
        }
        let b = minute(30, 0.25, 16);
        let rows = match m % 5 {
            // A gap in `b`.
            0 => vec![(Source::node("a"), a)],
            _ => vec![(Source::node("a"), a), (Source::node("b"), b)],
        };
        store
            .write(&Batch {
                minute: minute_of(T0) + m,
                rows,
                ..Batch::default()
            })
            .unwrap();
    }
}

/// The sum of `buckets`.
fn sum<'a>(buckets: impl IntoIterator<Item = &'a Bucket>) -> Bucket {
    let mut sum = Bucket::default();
    for b in buckets {
        sum.absorb(b);
    }
    sum
}

#[test]
fn a_coarser_bucket_is_the_sum_of_its_finer_ones() {
    let store = Store::memory();
    write_minutes(&store, 0, 721);
    for node in ["a", "b"] {
        let minutes = read(&store, node, &MINUTES, 0, 721);
        let quarters = read(&store, node, &QUARTERS, 0, 721);
        // Each quarter of the first twelve hours is filled; the minute after them is not one.
        assert_eq!(quarters.len(), 48, "{node}");
        for (start, quarter) in &quarters {
            let of = minutes.iter().filter(|(m, _)| m / 15 == start / 15);
            assert_eq!(*quarter, sum(of.map(|(_, b)| b)), "{node} {start}");
        }
        let six = read(&store, node, &SIX_HOURS, 0, 721);
        assert_eq!(six.iter().map(|(m, _)| *m).collect::<Vec<_>>(), [0, 360]);
        for (start, six) in &six {
            let of = quarters.iter().filter(|(m, _)| m / 360 == start / 360);
            assert_eq!(*six, sum(of.map(|(_, b)| b)), "{node} {start}");
        }
        // The two six-hour buckets hold the same twelve hours as the minutes.
        let all = sum(six.iter().map(|(_, b)| b));
        let minutes = sum(minutes.iter().filter(|(m, _)| *m < 720).map(|(_, b)| b));
        assert_eq!(all, minutes, "{node}");
    }
    let a = sum(read(&store, "a", &SIX_HOURS, 0, 721).iter().map(|(_, b)| b));
    let cpu = a.cpu.unwrap();
    assert_eq!(cpu.peak_minute, 9000);
    assert_eq!(a.nics.len(), 1);
    let b = sum(read(&store, "b", &SIX_HOURS, 0, 721).iter().map(|(_, b)| b));
    // A minute in five missing.
    assert_eq!(b.cpu.unwrap().ms, 576 * 30_000);
}

#[test]
fn history_keeps_two_days_of_minutes_30_of_quarters_and_two_years_of_six_hours() {
    let store = Store::memory();
    write_minutes(&store, 0, 361);
    let kept = |tier: &Tier| -> Vec<u32> {
        let read = read(&store, "a", tier, 0, 3 * 360);
        read.into_iter().map(|(m, _)| m).collect()
    };
    assert_eq!(kept(&MINUTES).len(), 361);
    assert_eq!(kept(&QUARTERS).len(), 24);
    assert_eq!(kept(&SIX_HOURS), [0]);
    let at = |minute: u32| Batch {
        minute: minute_of(T0) + minute,
        rows: Vec::new(),
        ..Batch::default()
    };
    store.write(&at(MINUTES.keep + 359)).unwrap();
    assert_eq!(kept(&MINUTES), [360]);
    store.write(&at(MINUTES.keep + 360)).unwrap();
    assert!(kept(&MINUTES).is_empty());
    store.write(&at(QUARTERS.keep + 344)).unwrap();
    // The quarter of minute 360 was filled from it before it expired.
    assert_eq!(kept(&QUARTERS), [345, 360]);
    // A row goes once its period's end is older than its tier keeps.
    store.write(&at(SIX_HOURS.keep + 358)).unwrap();
    assert_eq!(kept(&SIX_HOURS), [0, 360]);
    store.write(&at(SIX_HOURS.keep + 359)).unwrap();
    assert_eq!(kept(&SIX_HOURS), [360]);
    // The node's number goes with its last row.
    assert_eq!(store.nodes().unwrap(), ["a", "b"]);
    store.write(&at(SIX_HOURS.keep + 721)).unwrap();
    assert!(store.nodes().unwrap().is_empty());
}

#[test]
fn a_restart_fills_what_a_stop_left_and_filling_again_changes_nothing() {
    let path = crate::testtmp::root().join("history-restart.db");
    let store = Store::open(&path).unwrap();
    // Stopped ten minutes into the second quarter.
    write_minutes(&store, 0, 25);
    assert_eq!(read(&store, "a", &QUARTERS, 0, 30).len(), 1);
    drop(store);
    // Back two minutes after that quarter's end.
    let history = History::start(Store::open(&path).unwrap(), T0 + 32 * MINUTE_MS).unwrap();
    let store = history.store();
    let quarters = read(store, "a", &QUARTERS, 0, 30);
    assert_eq!(
        quarters.iter().map(|(m, _)| *m).collect::<Vec<_>>(),
        [0, 15]
    );
    let minutes = read(store, "a", &MINUTES, 15, 30);
    assert_eq!(quarters[1].1, sum(minutes.iter().map(|(_, b)| b)));
    // Filled again from scratch, every row is the same.
    store.forget_filled();
    store.catch_up(minute_of(T0) + 32).unwrap();
    assert_eq!(read(store, "a", &QUARTERS, 0, 30), quarters);
    // Six hours later, the first six hours hold the minutes before the stop and after.
    write_minutes(store, 32, 361);
    let six = read(store, "a", &SIX_HOURS, 0, 360);
    let minutes = read(store, "a", &MINUTES, 0, 360);
    assert_eq!(six[0].1, sum(minutes.iter().map(|(_, b)| b)));
    let covered: u64 = minutes.iter().map(|(_, b)| b.cpu.unwrap().ms).sum();
    assert_eq!(six[0].1.cpu.unwrap().ms, covered);
    // The minutes of the stop are missing.
    assert_eq!(minutes.len(), 360 - 7);
}

#[test]
fn a_hardware_change_leaves_the_history_before_it() {
    let store = Store::memory();
    let row = |m: u32, cpus: u32, total: u64| Batch {
        minute: minute_of(T0) + m,
        rows: vec![(Source::node("n"), {
            let mut b = minute(60, 0.5, cpus);
            b.mem_total_mib = Some(total);
            b
        })],
        ..Batch::default()
    };
    for m in 0..15 {
        let (cpus, total) = if m < 10 { (4, 16_384) } else { (8, 32_768) };
        store.write(&row(m, cpus, total)).unwrap();
    }
    store.write(&row(15, 8, 32_768)).unwrap();
    let minutes = read(&store, "n", &MINUTES, 0, 15);
    assert_eq!(minutes[9].1.cpus, Some(4));
    assert_eq!(minutes[10].1.cpus, Some(8));
    let [(0, quarter)] = &read(&store, "n", &QUARTERS, 0, 15)[..] else {
        panic!();
    };
    // Its capacity is that at its end; its CPU time is each minute's own.
    assert_eq!(
        (quarter.cpus, quarter.mem_total_mib),
        (Some(8), Some(32_768))
    );
    let cpu = quarter.cpu.unwrap();
    assert_eq!(cpu.total, (10 * 4 + 5 * 8) * 60_000);
    assert_eq!(cpu.busy * 2, cpu.total);
}

#[test]
fn a_coarser_bucket_keeps_every_device_seen() {
    let store = Store::memory();
    let nic = |name: String| crate::history::bucket::Nic {
        name,
        ms: 60_000,
        rx_bytes: 1000,
        ..Default::default()
    };
    let with = |names: std::ops::Range<u32>| Bucket {
        nics: names.map(|i| nic(format!("eth{i}"))).collect(),
        ..Bucket::default()
    };
    let row = |m: u32, b: Bucket| Batch {
        minute: minute_of(T0) + m,
        rows: vec![(Source::node("n"), b)],
        ..Batch::default()
    };
    store.write(&row(0, with(0..8))).unwrap();
    store.write(&row(1, with(1..9))).unwrap();
    store.write(&row(15, Bucket::default())).unwrap();
    let [(0, quarter)] = &read(&store, "n", &QUARTERS, 0, 15)[..] else {
        panic!();
    };
    assert_eq!(quarter.nics.len(), 9);
    let ninth = quarter.nics.iter().find(|n| n.name == "eth8").unwrap();
    assert_eq!(ninth.rx_bytes, 1000);
    assert_eq!(Bucket::decode(&quarter.encode()).as_ref(), Some(quarter));
}

#[test]
fn a_long_stop_fills_the_periods_its_minutes_began() {
    let store = Store::memory();
    // Stopped ten minutes into a quarter, back three days later.
    write_minutes(&store, 0, 10);
    store.catch_up(minute_of(T0) + 3 * 24 * 60).unwrap();
    assert!(read(&store, "a", &MINUTES, 0, 10).is_empty());
    let [(0, quarter)] = &read(&store, "a", &QUARTERS, 0, 15)[..] else {
        panic!();
    };
    assert_eq!(
        quarter.cpu.unwrap().ms,
        (0..10).map(|m| 60_000 - (m % 7) * 1000).sum::<u64>()
    );
    let [(0, six)] = &read(&store, "a", &SIX_HOURS, 0, 360)[..] else {
        panic!();
    };
    assert_eq!(six, quarter);
}

/// [`History::start`] on the file at `path` at `now_ms`, with no thread holding the file.
fn restarted(path: &std::path::Path, now_ms: u64) -> Arc<History> {
    let store = Store::open(path).unwrap();
    store.catch_up(minute_of(now_ms)).unwrap();
    History::queued(store, now_ms, 8).unwrap().0
}

#[test]
fn a_written_minute_is_final_after_a_restart_too() {
    let path = crate::testtmp::root().join("history-final.db");
    let store = Store::open(&path).unwrap();
    write_minutes(&store, 0, 10);
    drop(store);
    // Back after the quarter's end, which fills it, and stopped again at once.
    let history = restarted(&path, T0 + 16 * MINUTE_MS);
    let quarter = read(history.store(), "a", &QUARTERS, 0, 15);
    assert_eq!(quarter.len(), 1);
    drop(history);
    // The clock went back into that quarter.
    let history = restarted(&path, T0 + 5 * MINUTE_MS);
    assert_eq!(history.lock().first, minute_of(T0) + 15);
    let store = history.store();
    for m in [5, 12] {
        let batch = Batch {
            minute: minute_of(T0) + m,
            rows: vec![(Source::node("a"), minute(60, 1.0, 64))],
            ..Batch::default()
        };
        store.write(&batch).unwrap();
    }
    assert_eq!(read(store, "a", &QUARTERS, 0, 15), quarter);
    assert_eq!(read(store, "a", &MINUTES, 5, 6)[0].1.cpus, Some(4));
    assert!(read(store, "a", &MINUTES, 12, 13).is_empty());
}

#[test]
fn an_unreadable_row_holds_its_period_back_until_it_reads_or_expires() {
    let store = Store::memory();
    write_minutes(&store, 0, 3);
    store.write_row(minute_of(T0) + 3, "a", &[9, 9]);
    let row = |m: u32| Batch {
        minute: minute_of(T0) + m,
        rows: vec![(Source::node("b"), minute(60, 0.5, 4))],
        ..Batch::default()
    };
    store.write(&row(15)).unwrap();
    store.write(&row(16)).unwrap();
    assert!(read(&store, "a", &QUARTERS, 0, 15).is_empty());
    // The minutes after it are kept, and filled in once it reads.
    assert_eq!(read(&store, "b", &MINUTES, 15, 17).len(), 2);
    store.write_row(minute_of(T0) + 3, "a", &minute(60, 0.5, 4).encode());
    store.write(&row(30)).unwrap();
    assert_eq!(read(&store, "a", &QUARTERS, 0, 15).len(), 1);
    let [(15, b)] = &read(&store, "b", &QUARTERS, 15, 30)[..] else {
        panic!();
    };
    assert_eq!(b.cpu.unwrap().ms, 2 * 60_000);

    // Unreadable for good: filled without it when its minutes are due to go, and the other
    // tiers' rows go on time meanwhile.
    let store = Store::memory();
    write_minutes(&store, 0, 3);
    store.write_row(minute_of(T0) + 3, "a", &[9, 9]);
    store.write(&row(MINUTES.keep - 1)).unwrap();
    assert!(read(&store, "a", &QUARTERS, 0, 15).is_empty());
    store.write(&row(MINUTES.keep + 14)).unwrap();
    let [(0, a)] = &read(&store, "a", &QUARTERS, 0, 15)[..] else {
        panic!();
    };
    assert_eq!(a.cpu.unwrap().ms, 60_000 + 59_000 + 58_000);
    assert!(read(&store, "a", &MINUTES, 0, 15).is_empty());
    assert_eq!(read(&store, "b", &QUARTERS, 0, MINUTES.keep).len(), 2);
}

#[test]
fn intervals_never_overlap_however_they_arrive() {
    let (history, batches) = history(8);
    history.add(&Source::node("n"), &sample(5), T0 + 50_000);
    // Three taken 5 s apart, received together.
    for _ in 0..3 {
        history.add(&Source::node("n"), &sample(5), T0 + 55_000);
    }
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let covered: u64 = minutes(&history, "n", 0, 3)
        .iter()
        .map(|(_, b)| b.cpu.unwrap().ms)
        .sum();
    assert_eq!(covered, 15_000);
}

/// The history file's backend, counting the bytes written to it.
#[derive(Debug)]
struct Counted {
    file: redb::backends::FileBackend,
    written: Arc<std::sync::atomic::AtomicU64>,
}

impl redb::StorageBackend for Counted {
    fn len(&self) -> Result<u64, redb::BackendError> {
        self.file.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), redb::BackendError> {
        self.file.read(offset, out)
    }

    fn set_len(&self, len: u64) -> Result<(), redb::BackendError> {
        self.file.set_len(len)
    }

    fn sync_data(&self) -> Result<(), redb::BackendError> {
        self.file.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), redb::BackendError> {
        self.written
            .fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.file.write(offset, data)
    }
}

/// A pseudo-random number in `0..n`, from `seed`.
fn noise(seed: &mut u64, n: u64) -> u64 {
    *seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    (*seed >> 33) % n.max(1)
}

/// A heartbeat's sample of node number `node`: a busy CI host with one or two disks and NICs.
fn realistic(node: usize, seed: &mut u64) -> Sample {
    let mut s = sample(5);
    s.cpus = Some([8, 16, 32, 64][node % 4]);
    s.cpu = Some(Cpu {
        busy: noise(seed, 1000) as f32 / 1000.0,
        steal: noise(seed, 20) as f32 / 1000.0,
        iowait: noise(seed, 50) as f32 / 1000.0,
    });
    s.stall = Some(Stall {
        cpu_some: noise(seed, 300) as f32 / 1000.0,
        memory_some: noise(seed, 30) as f32 / 1000.0,
        memory_full: noise(seed, 10) as f32 / 1000.0,
        io_some: noise(seed, 100) as f32 / 1000.0,
        io_full: noise(seed, 50) as f32 / 1000.0,
    });
    let disk = |device: &str, seed: &mut u64| Disk {
        device: device.into(),
        read_bytes_per_s: noise(seed, 200 << 20) as f32,
        write_bytes_per_s: noise(seed, 100 << 20) as f32,
        reads_per_s: noise(seed, 5000) as f32,
        writes_per_s: noise(seed, 3000) as f32,
        busy: noise(seed, 1000) as f32 / 1000.0,
    };
    let nic = |name: &str, seed: &mut u64| Nic {
        name: name.into(),
        rx_bytes_per_s: noise(seed, 100 << 20) as f32,
        tx_bytes_per_s: noise(seed, 20 << 20) as f32,
        drops_per_s: noise(seed, 3) as f32,
        errors_per_s: 0.0,
        speed_mbps: Some(10_000),
    };
    let two = node.is_multiple_of(3);
    s.disks = if two {
        Box::new([disk("259:0", seed), disk("259:3", seed)])
    } else {
        Box::new([disk("259:0", seed)])
    };
    s.nics = if two {
        Box::new([nic("eno1", seed), nic("eno2", seed)])
    } else {
        Box::new([nic("eno1", seed)])
    };
    s.mem_total_mib = Some(64 * 1024);
    s.mem_available_mib = Some(8 * 1024 + noise(seed, 48 * 1024));
    s.admission = Some(vk_hub_proto::Admission {
        committed_mib: noise(seed, 48 * 1024),
        budget_mib: Some(56 * 1024),
        running: noise(seed, 8) as u32,
        waiting: noise(seed, 4) as u32,
        committed_cpus: Some(noise(seed, 32) as u32),
        cpu_budget: Some(48),
    });
    s
}

/// Node number `node`'s minute: twelve heartbeats' samples.
fn realistic_minute(node: usize, seed: &mut u64) -> Bucket {
    let mut b = Bucket::default();
    for _ in 0..12 {
        b.add(&realistic(node, seed), 0, 5000);
    }
    b.close_minute();
    b
}

/// 200 nodes' history replayed at steady state: two years of six-hour periods, 30 days of
/// quarters and two days of minutes in the file, then twelve hours of heartbeats through the
/// minutes' closing, the coarser tiers' filling and expiry. Prints the file's size and the
/// bytes written per minute. `VK_HUB_REPLAY_HOURS` sets the hours replayed.
#[test]
#[ignore = "a benchmark: run with --ignored --nocapture"]
fn replay_200_nodes() {
    use std::sync::atomic::{AtomicU64, Ordering};

    const NODES: usize = 200;
    let hours: u32 = std::env::var("VK_HUB_REPLAY_HOURS")
        .ok()
        .and_then(|h| h.parse().ok())
        .unwrap_or(12);
    let path = crate::testtmp::root().join("history-replay.db");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let written = Arc::new(AtomicU64::new(0));
    let store = Store::with_backend(Counted {
        file: redb::backends::FileBackend::new(file),
        written: written.clone(),
    });
    let ids: Vec<String> = (0..NODES).map(|n| format!("{n:032x}")).collect();
    let mut seed = 1;
    // Now, at the start of a six-hour period.
    let t0 = minute_of(now_ms()) / 360 * 360;
    let start_ms = u64::from(t0) * MINUTE_MS;
    let started = Instant::now();
    // Each tier full, of realistic sums: a quarter of 15 minutes, six hours of 24 quarters.
    for (tier, minutes, quarters) in [(&SIX_HOURS, 15, 24), (&QUARTERS, 15, 1), (&MINUTES, 1, 1)] {
        for p in 0..tier.keep / tier.minutes {
            let start = t0 - tier.keep + p * tier.minutes;
            let rows: Vec<(Source, Bucket)> = (ids.iter().enumerate())
                .map(|(n, id)| {
                    let mut quarter = Bucket::default();
                    for _ in 0..minutes {
                        quarter.absorb(&realistic_minute(n, &mut seed));
                    }
                    let mut sum = Bucket::default();
                    for _ in 0..quarters {
                        sum.absorb(&quarter);
                    }
                    (Source::node(id), sum)
                })
                .collect();
            store.prefill(tier, start, &rows);
        }
    }
    let size = || std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let mib = |b: u64| b as f64 / f64::from(1 << 20);
    eprintln!(
        "prefilled {NODES} nodes in {:.0?}: {:.1} MiB, {:.2} MiB a node",
        started.elapsed(),
        mib(size()),
        mib(size()) / NODES as f64
    );

    let (history, batches) = History::queued(store, start_ms, 8).unwrap();
    let before = written.load(Ordering::Relaxed);
    let started = Instant::now();
    let mut slowest = Duration::ZERO;
    let minutes = hours * 60;
    for m in 0..u64::from(minutes) {
        for beat in 1..=12 {
            let at = start_ms + m * MINUTE_MS + beat * 5000;
            for (n, id) in ids.iter().enumerate() {
                history.add(&Source::node(id), &realistic(n, &mut seed), at);
            }
        }
        history.close(
            start_ms + (m + 1) * MINUTE_MS + GRACE.as_millis() as u64,
            GRACE,
        );
        for batch in batches.try_iter() {
            let write = Instant::now();
            history.store().write(&batch).unwrap();
            slowest = slowest.max(write.elapsed());
        }
    }
    let per_minute = (written.load(Ordering::Relaxed) - before) / u64::from(minutes);
    eprintln!(
        "replayed {hours} h in {:.0?}: {:.2} MiB written a minute, slowest minute {slowest:.0?}; \
         file {:.1} MiB, {:.2} MiB a node",
        started.elapsed(),
        mib(per_minute),
        mib(size()),
        mib(size()) / NODES as f64
    );
    let now = t0 + minutes;
    for (name, tier, span) in [
        ("24h", &MINUTES, 24 * 60),
        ("30d", &QUARTERS, 30 * 24 * 60),
        ("1y", &SIX_HOURS, 365 * 24 * 60),
    ] {
        let read = Instant::now();
        let rows = history
            .store()
            .range(&Source::node(&ids[7]), tier, now - span, now)
            .unwrap();
        eprintln!("read {name}: {} rows in {:.1?}", rows.len(), read.elapsed());
    }
}

#[test]
fn each_closed_minute_records_where_each_enrolled_node_stood_at_its_end() {
    let (history, batches) = history(8);
    let t0 = minute_of(T0);
    let enrolled = |pools: &[&str], cpus, eligible| Enrolled {
        pools: pools.iter().map(|p| p.to_string()).collect(),
        cpus,
        eligible,
        since_ms: 0,
    };
    history.stand(
        t0,
        HashMap::from([
            ("ready".to_string(), enrolled(&["linux"], Some(4), true)),
            (
                "drained".to_string(),
                enrolled(&["linux", "big"], Some(4), false),
            ),
            ("silent".to_string(), enrolled(&[], Some(8), true)),
            ("new".to_string(), enrolled(&[], None, true)),
            // Enrolled 15 s before the minute's end, and silent.
            (
                "late".to_string(),
                Enrolled {
                    since_ms: T0 + 45_000,
                    ..enrolled(&[], Some(2), true)
                },
            ),
        ]),
    );
    // Moved to another pool by the end of the second minute; the third was never read.
    history.stand(
        t0 + 1,
        HashMap::from([("ready".to_string(), enrolled(&["windows"], Some(4), true))]),
    );
    for at in [
        20_000, 40_000, 60_000, 80_000, 100_000, 120_000, 140_000, 160_000, 180_000,
    ] {
        history.add(&Source::node("ready"), &sample(20), T0 + at);
    }
    for at in [20_000, 40_000, 60_000] {
        history.add(&Source::node("drained"), &sample(20), T0 + at);
        // Removed: its usage counts, it stands nowhere.
        history.add(&Source::node("gone"), &sample(20), T0 + at);
    }
    history.close(T0 + 3 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let standing = |node| -> Vec<(u32, Option<bucket::Standing>)> {
        let rows = minutes(&history, node, 0, 3).into_iter();
        rows.map(|(m, b)| (m, b.standing)).collect()
    };
    let of = |pools: &[&str], ms, cpus: Option<u64>, eligible: bool, eligible_core_ms| {
        Some(bucket::Standing {
            pools: Some(pools.iter().map(|p| p.to_string()).collect()),
            ms,
            known_ms: if cpus.is_some() { ms } else { 0 },
            eligible_ms: if eligible { ms } else { 0 },
            core_ms: ms * cpus.unwrap_or(0),
            eligible_core_ms,
        })
    };
    assert_eq!(
        standing("ready"),
        [
            (0, of(&["linux"], MINUTE_MS, Some(4), true, 240_000)),
            (1, of(&["windows"], MINUTE_MS, Some(4), true, 240_000)),
            (2, None),
        ]
    );
    assert_eq!(
        standing("drained"),
        [(0, of(&["linux", "big"], MINUTE_MS, Some(4), false, 0))]
    );
    let silent = minutes(&history, "silent", 0, 3);
    let [(0, row)] = &silent[..] else {
        panic!("{silent:?}");
    };
    assert!(!row.measured());
    assert_eq!(row.standing, of(&[], MINUTE_MS, Some(8), true, 0));
    assert_eq!(standing("new"), [(0, of(&[], MINUTE_MS, None, true, 0))]);
    assert_eq!(standing("late"), [(0, of(&[], 15_000, Some(2), true, 0))]);
    assert!(standing("gone").iter().all(|(_, s)| s.is_none()));
}

/// A minute of [`minute`] standing in `pools`, half busy on 4 CPUs.
fn in_pools(pools: &[&str]) -> Bucket {
    Bucket {
        standing: Some(bucket::Standing {
            pools: Some(pools.iter().map(|p| p.to_string()).collect()),
            ms: MINUTE_MS,
            ..Default::default()
        }),
        ..minute(60, 0.5, 4)
    }
}

#[test]
fn a_longer_period_keeps_each_set_of_pools_apart() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    // Busy in `linux` for ten minutes, idle in `windows` for five; once in no recorded pool.
    for m in 0..15 {
        let mut b = in_pools(if m < 10 { &["linux"] } else { &["windows"] });
        if m >= 10 {
            b.cpu.as_mut().unwrap().busy = 0;
            b.mem.as_mut().unwrap().least_available = 1;
        }
        if m == 3 {
            b.standing = None;
        }
        store
            .write(&Batch {
                minute: t0 + m,
                rows: vec![(Source::node("n"), b)],
                ..Batch::default()
            })
            .unwrap();
    }
    store
        .write(&Batch {
            minute: t0 + 15,
            rows: vec![],
            ..Batch::default()
        })
        .unwrap();
    let parts = store.parts("n", &QUARTERS, t0);
    let summary: Vec<_> = parts
        .iter()
        .map(|p| {
            let s = p.standing.as_ref().map(|s| (s.pools.clone(), s.ms));
            (s, p.cpu.unwrap().busy, p.mem.unwrap().least_available)
        })
        .collect();
    let half = 2 * MINUTE_MS;
    assert_eq!(
        summary,
        [
            (
                Some((Some(vec!["linux".to_string()]), 9 * MINUTE_MS)),
                9 * half,
                8192
            ),
            (None, half, 8192),
            (
                Some((Some(vec!["windows".to_string()]), 5 * MINUTE_MS)),
                0,
                1
            ),
        ]
    );
    // The node's own range reads them whole.
    let [(0, whole)] = &read(&store, "n", &QUARTERS, 0, 15)[..] else {
        panic!();
    };
    assert_eq!(whole.cpu.unwrap().busy, 10 * half);
    assert_eq!(whole.standing.as_ref().unwrap().pools, None);
}

#[test]
fn a_longer_period_keeps_at_most_so_many_sets_of_pools_apart() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    let sets = bucket::MAX_STANDINGS + 2;
    for m in 0..15u32 {
        let pool = format!("p{}", m as usize % sets);
        store
            .write(&Batch {
                minute: t0 + m,
                rows: vec![(Source::node("n"), in_pools(&[&pool]))],
                ..Batch::default()
            })
            .unwrap();
    }
    store
        .write(&Batch {
            minute: t0 + 15,
            rows: vec![],
            ..Batch::default()
        })
        .unwrap();
    let kept: Vec<_> = store
        .parts("n", &QUARTERS, t0)
        .iter()
        .map(|p| {
            let s = p.standing.as_ref().unwrap();
            (s.pools.clone(), s.ms / MINUTE_MS)
        })
        .collect();
    // p0 to p4 twice, p5 to p7 once; p8 and p9 in no pool's, never in p7's.
    let mut want: Vec<_> = (0..bucket::MAX_STANDINGS)
        .map(|i| (Some(vec![format!("p{i}")]), if i < 5 { 2 } else { 1 }))
        .collect();
    want.push((None, 2));
    assert_eq!(kept, want);
    // A row naming a pool no node can be in does not read.
    let mut bad = in_pools(&["linux"]);
    bad.standing.as_mut().unwrap().pools = Some(vec!["a b".into()]);
    assert_eq!(Bucket::decode(&bad.encode()), None);
}

#[test]
fn a_node_stands_eligible_unless_its_state_runner_or_acquisition_keeps_placed_work_off() {
    use vk_hub_proto::{Acquisition, DesiredState, NodeState, Report};
    let row = |state, acquisition, desired: Option<Acquisition>| crate::store::NodeRow {
        pools: vec!["p".into()],
        report: Some(Report {
            state,
            acquisition,
            ..Report::default()
        }),
        desired: desired.map(|acquisition| DesiredState {
            generation: 1,
            ceiling: None,
            acquisition,
            egress: None,
            settings: Default::default(),
        }),
        ..crate::store::NodeRow::default()
    };
    let eligible =
        |state, acquisition, desired| Enrolled::of(&row(state, acquisition, desired)).eligible;
    assert!(eligible(None, None, None));
    assert!(eligible(
        Some(NodeState::Ready),
        Some(Acquisition::Run),
        None
    ));
    for state in [
        NodeState::Draining,
        NodeState::Drained,
        NodeState::Maintenance,
        NodeState::Validating,
        NodeState::Quarantined,
    ] {
        assert!(!eligible(Some(state), None, None));
    }
    assert!(!eligible(None, Some(Acquisition::Stop), None));
    assert!(!eligible(None, None, Some(Acquisition::Stop)));
    // What the node applied counts over what the hub asked of it.
    assert!(eligible(
        None,
        Some(Acquisition::Run),
        Some(Acquisition::Stop)
    ));
    // Running a gitlab-runner of its own, it takes no placed work.
    let mut own = row(None, None, None);
    own.report.as_mut().unwrap().placed = Some(vk_hub_proto::PlacedIntake {
        runner: Some("gitlab".into()),
        ..Default::default()
    });
    assert!(!Enrolled::of(&own).eligible);
    let mut late = row(None, None, None);
    late.enrolled_at = 7;
    assert_eq!(Enrolled::of(&late).since_ms, 7000);
    assert_eq!(Enrolled::of(&late).pools, ["p"]);
    // A node that could not count its CPUs has no known count.
    late.inventory = Some(vk_hub_proto::Inventory::default());
    assert_eq!(Enrolled::of(&late).cpus, None);
}

#[test]
fn the_open_minutes_read_as_they_would_close() {
    let (history, _batches) = history(8);
    let t0 = minute_of(T0);
    let enrolled = |pools: &[&str]| Enrolled {
        pools: pools.iter().map(|p| p.to_string()).collect(),
        cpus: Some(4),
        eligible: true,
        since_ms: 0,
    };
    history.add(&Source::node("n"), &sample(20), T0 + 20_000);
    history.add(&Source::node("n"), &sample(20), T0 + 70_000);
    // Read at the first minute's end, before the node moved.
    history.stand(t0, HashMap::from([("n".to_string(), enrolled(&["a"]))]));
    let now = HashMap::from([
        ("n".to_string(), enrolled(&["b"])),
        ("silent".to_string(), enrolled(&[])),
    ]);
    let rows: Vec<_> = history
        .open_rows(&now, T0 + 90_000)
        .into_iter()
        .map(|(m, id, b)| {
            let s = b.standing.unwrap();
            (m - t0, id, b.cpu.map(|c| c.ms), s.pools.unwrap(), s.ms)
        })
        .collect();
    let pools = |p: &[&str]| p.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    assert_eq!(
        rows,
        [
            (0, "n".to_string(), Some(30_000), pools(&["a"]), MINUTE_MS),
            (1, "n".to_string(), Some(10_000), pools(&["b"]), 30_000),
            (1, "silent".to_string(), None, pools(&[]), 30_000),
        ]
    );
}

#[test]
fn a_node_back_in_its_first_pools_keeps_its_latest_cpu_count() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    for m in 0..16 {
        let mut b = in_pools(if (5..10).contains(&m) { &["b"] } else { &["a"] });
        b.cpus = Some(if m >= 10 { 16 } else { 8 });
        store
            .write(&Batch {
                minute: t0 + m,
                rows: vec![(Source::node("n"), b)],
                ..Batch::default()
            })
            .unwrap();
    }
    assert_eq!(store.parts("n", &QUARTERS, t0).len(), 2);
    let [(0, whole)] = &read(&store, "n", &QUARTERS, 0, 15)[..] else {
        panic!();
    };
    assert_eq!(whole.cpus, Some(16));
}

#[test]
fn a_purged_node_leaves_no_row_and_the_others_stay() {
    let store = Store::memory();
    write_minutes(&store, 0, 16);
    let quarters = |node| read(&store, node, &QUARTERS, 0, 15).len();
    assert_eq!((quarters("a"), quarters("b")), (1, 1));
    let writes = store.writes();
    assert!(store.purge(&Source::node("b")).unwrap());
    assert!(store.writes() > writes);
    assert_eq!(store.nodes().unwrap(), ["a"]);
    assert!(read(&store, "b", &MINUTES, 0, 16).is_empty());
    assert_eq!(read(&store, "a", &MINUTES, 0, 16).len(), 16);
    assert_eq!((quarters("a"), quarters("b")), (1, 0));
    assert!(!store.purge(&Source::node("b")).unwrap());
}

/// Registries use the node history tiers and rollups. A registry and node with the same ID
/// have distinct row numbers. Fleet totals and node lists exclude registries.
#[test]
fn a_registry_s_rows_roll_up_apart_from_the_fleet_s() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    let registry = Source::registry("n");
    for m in 0..16 {
        store
            .write(&Batch {
                minute: t0 + m,
                rows: vec![
                    (Source::node("n"), minute(60, 1.0, 8)),
                    (registry.clone(), minute(60, 0.5, 2)),
                ],
                ..Batch::default()
            })
            .unwrap();
    }
    let busy = |rows: &[(u32, u32, Bucket)]| {
        let c = rows[0].2.cpu.unwrap();
        (rows.len(), bucket::ratio(c.busy, c.total))
    };
    let quarters = store.range(&registry, &QUARTERS, t0, t0 + 15).unwrap();
    assert_eq!(busy(&quarters), (1, 0.5));
    assert_eq!(quarters[0].1, QUARTERS.minutes);
    let node = store
        .range(&Source::node("n"), &QUARTERS, t0, t0 + 15)
        .unwrap();
    assert_eq!(busy(&node), (1, 1.0));
    assert_eq!(store.nodes().unwrap(), ["n"]);
    let mut scanned = Vec::new();
    (store.scan(&QUARTERS, t0, t0 + 15, |_, _, row| {
        if let store::Row::Node(id, b) = row {
            scanned.push((id.to_string(), b.cpus));
        }
    }))
    .unwrap();
    assert_eq!(scanned, [("n".to_string(), Some(8))]);
    assert!(store.purge(&registry).unwrap());
    assert!(
        store
            .range(&registry, &MINUTES, t0, t0 + 16)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .range(&Source::node("n"), &MINUTES, t0, t0 + 16)
            .unwrap()
            .len(),
        16
    );
    assert!(!store.purge(&registry).unwrap());
}

/// A registry's samples close with the nodes' minutes, but are not among the fleet's open
/// minutes.
#[test]
fn a_registry_s_open_minutes_are_not_the_fleet_s() {
    let (history, batches) = history(8);
    let registry = Source::registry("r");
    history.add(&Source::node("n"), &sample(20), T0 + 20_000);
    history.add(&registry, &sample(20), T0 + 20_000);
    let open = history.open_rows(&HashMap::new(), T0 + 30_000);
    assert_eq!(
        open.iter()
            .map(|(_, id, _)| id.as_str())
            .collect::<Vec<_>>(),
        ["n"]
    );
    history.close(T0 + MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let t0 = minute_of(T0);
    assert_eq!(
        history
            .store()
            .range(&registry, &MINUTES, t0, t0 + 1)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(history.removed(|_| false).unwrap(), ["n"]);
}

/// A registry's store sample spanning `secs` seconds, with `free` GiB of 100 available,
/// `connections` of 10 open, two uploads and one lock, and no host counters.
fn store_sample(secs: u64, free: u64, connections: u32) -> Sample {
    Sample {
        cpu: None,
        stall: None,
        disks: Box::default(),
        nics: Box::default(),
        mem_available_mib: None,
        mem_total_mib: None,
        cpus: None,
        admission: None,
        storage: Some(crate::usage::Storage {
            free_bytes: Some(free << 30),
            size_bytes: 100 << 30,
            connections,
            max_connections: 10,
            uploads: 2,
            locks: 1,
        }),
        ..sample(secs)
    }
}

/// Rollups keep weighted gauges, extrema and their limits. Empty minutes remain gaps.
#[test]
fn a_registry_s_store_rolls_up_with_its_extremes_and_limits() {
    let (history, batches) = history(32);
    let registry = Source::registry("r");
    // Minute 0: 40 s with 50 GiB free and 2 connections, 20 s with 30 GiB free and 8.
    history.add_gauges(&registry, &store_sample(20, 50, 2), T0 + 20_000);
    history.add_gauges(&registry, &store_sample(20, 50, 2), T0 + 40_000);
    history.add_gauges(&registry, &store_sample(20, 30, 8), T0 + 60_000);
    let (first, open) = history.open_gauges(&[registry.clone(), Source::registry("none")]);
    assert_eq!(first, minute_of(T0));
    assert_eq!((open[0].len(), open[1].len()), (1, 0));
    history.close(T0 + 3 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let t0 = minute_of(T0);
    let rows = history
        .store()
        .range(&registry, &MINUTES, t0, t0 + 3)
        .unwrap();
    let starts: Vec<u32> = rows.iter().map(|(m, _, _)| m - t0).collect();
    assert_eq!(starts, [0]);
    let b = &rows[0].2;
    // Store samples keep their own time, apart from the host's, and alone measure the
    // registry, not its host.
    assert_eq!(b.ms, 0);
    assert!(b.measured() && !b.host_measured());
    let s = b.storage.unwrap();
    assert_eq!(s.ms, 60_000);
    assert_eq!(
        (s.free.ms, s.free.sum),
        (60_000, (50 * 1024 * 40_000) + (30 * 1024 * 20_000))
    );
    assert_eq!((s.size.ms, s.size.sum), (60_000, 100 * 1024 * 60_000));
    assert_eq!((s.least_free, s.least_free_of), (30 << 30, 100 << 30));
    assert_eq!(s.connections, 2 * 40_000 + 8 * 20_000);
    assert_eq!(s.max_connections, 10 * 60_000);
    assert_eq!(
        (s.most_connections, s.most_uploads, s.most_locks),
        (8, 2, 1)
    );
    assert_eq!((s.peak_connections, s.peak_limit), (8, 10));

    history.close(T0 + 16 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let quarter = history
        .store()
        .range(&registry, &QUARTERS, t0, t0 + 15)
        .unwrap();
    let [(_, 15, q)] = &quarter[..] else {
        panic!("{quarter:?}");
    };
    let qs = q.storage.unwrap();
    assert_eq!(
        (qs.ms, qs.least_free, qs.peak_connections, qs.peak_limit),
        (60_000, 30 << 30, 8, 10)
    );
}

/// A store minute closed but not written yet is still read with the open ones, until the file
/// has it; one dropped from a full queue is a gap.
#[test]
fn a_closed_store_minute_is_read_until_it_is_written() {
    let (history, batches) = history(1);
    let registry = Source::registry("r");
    let t0 = minute_of(T0);
    history.add_gauges(&registry, &store_sample(20, 50, 2), T0 + 30_000);
    history.add_gauges(&registry, &store_sample(20, 50, 2), T0 + MINUTE_MS + 30_000);
    history.close(T0 + MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    let (from, held) = history.open_gauges(std::slice::from_ref(&registry));
    let minutes: Vec<u32> = held[0].iter().map(|(m, _)| m - t0).collect();
    assert_eq!((from - t0, minutes), (0, vec![0, 1]));
    for batch in batches.try_iter() {
        history.write(batch).unwrap();
    }
    let (from, held) = history.open_gauges(std::slice::from_ref(&registry));
    let minutes: Vec<u32> = held[0].iter().map(|(m, _)| m - t0).collect();
    assert_eq!((from - t0, minutes), (1, vec![1]));
    // The queue holds one minute: the second of two closing at once is dropped, and not held.
    history.add_gauges(
        &registry,
        &store_sample(20, 50, 2),
        T0 + 2 * MINUTE_MS + 30_000,
    );
    history.close(T0 + 3 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    let (from, held) = history.open_gauges(std::slice::from_ref(&registry));
    let minutes: Vec<u32> = held[0].iter().map(|(m, _)| m - t0).collect();
    assert_eq!((from - t0, minutes), (1, vec![1]));
}

/// Missing host counters leave their interval open across store heartbeats. Each stream
/// resumes independently.
#[test]
fn a_registry_s_store_samples_and_counters_keep_their_own_spans() {
    let (history, batches) = history(32);
    let registry = Source::registry("r");
    let counters = |secs| Sample {
        storage: None,
        ..sample(secs)
    };
    history.add(&registry, &counters(10), T0 + 10_000);
    // Three heartbeats with store gauges alone, then counters again, spanning the 40 s since
    // the last.
    for at in [20_000, 30_000, 40_000] {
        history.add_gauges(&registry, &store_sample(10, 50, 1), T0 + at);
    }
    history.add(&registry, &counters(40), T0 + 50_000);
    history.add_gauges(&registry, &store_sample(10, 50, 1), T0 + 50_000);
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let t0 = minute_of(T0);
    let rows = (history.store())
        .range(&registry, &MINUTES, t0, t0 + 2)
        .unwrap();
    let [(_, 1, b)] = &rows[..] else {
        panic!("{rows:?}");
    };
    assert!(b.host_measured());
    // The counters cover 0..50 s, the store 10..50 s: nothing past the last receipt.
    assert_eq!(b.cpu.unwrap().ms, 50_000);
    assert_eq!(b.ms, 50_000);
    assert_eq!(b.storage.unwrap().ms, 40_000);
    // The store sample after the counters, which says nothing of the host's size, keeps it.
    assert_eq!((b.cpus, b.mem_total_mib), (Some(4), Some(16_384)));
}

/// The hub times each store sample from heartbeat receipts, so its interval ends at receipt.
#[test]
fn a_registry_s_store_sample_ends_at_its_receipt() {
    let (history, batches) = history(32);
    let registry = Source::registry("r");
    history.add_gauges(&registry, &store_sample(10, 50, 1), T0 + 50_000);
    // Received 15 s later, as a new session's first timed one.
    history.add_gauges(&registry, &store_sample(10, 50, 1), T0 + 65_000);
    history.close(T0 + 3 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let t0 = minute_of(T0);
    let rows = (history.store())
        .range(&registry, &MINUTES, t0, t0 + 2)
        .unwrap();
    let ms: Vec<_> = (rows.iter())
        .map(|(m, _, b)| (m - t0, b.storage.unwrap().ms))
        .collect();
    assert_eq!(ms, [(0, 15_000), (1, 5000)]);
}

/// Registry fields round-trip after the fields older readers consume.
#[test]
fn a_registry_s_store_families_round_trip_past_older_readers() {
    let mut b = minute(60, 0.5, 2);
    b.add(&store_sample(10, 20, 3), 0, 10_000);
    let row = b.encode();
    assert_eq!(Bucket::decode(&row).as_ref(), Some(&b));
    let without = Bucket {
        storage: None,
        ..b.clone()
    };
    let older = without.encode();
    // Both flag sets occupy two bytes. The rest of the old prefix is identical.
    assert_eq!(row[0], older[0]);
    assert_eq!(row[3..older.len()], older[3..]);
    assert!(row.len() > older.len());
    assert_eq!(Bucket::decode(&older), Some(without));
}

/// vCPUs paired with CPUs come last and flagged, so a reader before them reads the rest.
#[test]
fn vcpus_per_core_round_trip_past_older_readers() {
    let mut b = minute(60, 0.5, 2);
    let mut committed = sample(10);
    committed.admission.as_mut().unwrap().committed_cpus = Some(3);
    b.add(&committed, 0, 10_000);
    assert!(b.admission.unwrap().per_core.is_some());
    let row = b.encode();
    assert_eq!(Bucket::decode(&row).as_ref(), Some(&b));
    let mut without = b.clone();
    without.admission.as_mut().unwrap().per_core = None;
    let older = without.encode();
    assert_eq!(row[3..older.len()], older[3..]);
    // An older reader ignores the flag it does not know and the bytes after its fields.
    let mut unflagged = row.clone();
    unflagged[2] &= !(1 << 5);
    assert_eq!(Bucket::decode(&unflagged), Some(without));
}

/// Free space the registry could not read leaves a gap, not a zero; what it read is rounded
/// down to whole MiB for the mean and the least alike, so the mean is never below the least.
/// The peak keeps the limit of its own sample.
#[test]
fn a_registry_s_unread_free_space_is_a_gap() {
    let with = |free: Option<u64>, connections, limit| Sample {
        storage: Some(crate::usage::Storage {
            free_bytes: free,
            size_bytes: 0,
            connections,
            max_connections: limit,
            uploads: 0,
            locks: 0,
        }),
        ..sample(10)
    };
    let mut b = Bucket::default();
    b.add(&with(None, 1, 10), 0, 10_000);
    let s = b.storage.unwrap();
    assert_eq!((s.ms, s.free.ms, s.least_free), (10_000, 0, 0));
    // 1.5 MiB, then 2.75 MiB free; 3 of 4 open, then 6 of 10.
    let mut later = Bucket::default();
    later.add(&with(Some(3 << 19), 3, 4), 0, 10_000);
    later.add(&with(Some(11 << 18), 6, 10), 10_000, 20_000);
    b.absorb(&later);
    let s = b.storage.unwrap();
    assert_eq!((s.ms, s.free.ms), (30_000, 20_000));
    assert_eq!(s.least_free, 1 << 20);
    let mean = bucket::ratio(s.free.sum, s.free.ms) * (1u64 << 20) as f64;
    assert!(mean >= s.least_free as f64, "{mean}");
    assert_eq!((s.peak_connections, s.peak_limit), (3, 4));
    assert_eq!(s.peak_occupancy(), Some(0.75));
    // An earlier bucket with nothing read does not take the least from one that read some.
    let mut gap = Bucket::default();
    gap.add(&with(None, 0, 0), 0, 10_000);
    gap.absorb(&later);
    assert_eq!(gap.storage.unwrap().least_free, 1 << 20);
}

#[test]
fn a_purged_node_s_minutes_closed_before_are_not_written_after() {
    let (history, batches) = history(8);
    history.add(&Source::node("gone"), &sample(20), T0 + 20_000);
    history.add(&Source::node("kept"), &sample(20), T0 + 20_000);
    history.close(T0 + MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    // Its last minutes, closed and still open.
    history.add(&Source::node("gone"), &sample(20), T0 + MINUTE_MS + 20_000);
    assert_eq!(history.removed(|id| id == "kept").unwrap(), ["gone"]);
    assert!(history.purge(&Source::node("gone")).unwrap());
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    for batch in batches.try_iter() {
        history.write(batch).unwrap();
    }
    assert_eq!(history.store().nodes().unwrap(), ["kept"]);
    assert_eq!(history.removed(|_| false).unwrap(), ["kept"]);
    assert!(!history.purge(&Source::node("gone")).unwrap());
}

/// Work of lane `lane` that may go to `pools`, a request's if `request`.
fn work(lane: &str, pools: &[&str], request: bool) -> Work {
    Work {
        lane: lane.to_string(),
        scope: if pools.is_empty() {
            Scope::Any
        } else {
            Scope::Pools
        },
        pools: pools.iter().map(|p| p.to_string()).collect(),
        request,
    }
}

/// The waits on file of `tier` from minute `from` before `to` after [`T0`], by start after
/// it.
fn waits_of(store: &Store, tier: &Tier, from: u32, to: u32) -> Vec<(u32, u32, Waits)> {
    let t0 = minute_of(T0);
    let mut out = Vec::new();
    (store.scan_waits(tier, t0 + from, t0 + to, |start, len, w| {
        out.push((start - t0, len, w.clone()));
    }))
    .unwrap();
    out
}

#[test]
fn a_job_waiting_three_minutes_waits_a_minute_in_each() {
    let (history, batches) = history(8);
    let job = work("runner/gl/42", &["ci"], false);
    let request = work("default", &[], true);
    let old = work("key/old", &[], false);
    let waiter = |id: &str, work: &Work, reason, waited_ms| Waiter {
        id: id.to_string(),
        work: work.clone(),
        reason,
        waited: Duration::from_millis(waited_ms),
    };
    // The first count counts no time: queued long before, it waits from then on.
    let base = Instant::now();
    history.waiting(
        base,
        T0,
        &[
            waiter("old", &old, Reason::Turn, 600_000),
            waiter("job", &job, Reason::Memory, 0),
        ],
        &[],
    );
    // Counted every 7 s. The job lacks memory as of the count at 98 s, vCPUs as of the next,
    // and is placed at 180 s, counted at 182 s. A request waits at a limit, then is offered
    // to a node from 150 s on, and its client stops waiting at 161 s: the node's acceptance
    // after counts no more. The old job is gone by the second count.
    for n in 1..=26 {
        let at = n * 7_000;
        let mut waiting = vec![];
        if at < 180_000 {
            let reason = if at <= 98_000 {
                Reason::Memory
            } else {
                Reason::Cpus
            };
            waiting.push(waiter("job", &job, reason, at));
        }
        let reason = match at < 150_000 {
            true => Reason::Limit,
            false => Reason::Starting,
        };
        waiting.push(waiter("request", &request, reason, at));
        let end = |id: &str, placed, ms| Ended {
            id: id.to_string(),
            work: None,
            placed,
            waited: Duration::from_millis(ms),
            at: base + Duration::from_millis(ms),
        };
        let ended = match at {
            161_000 => vec![end("request", false, 161_000)],
            182_000 => vec![end("job", true, 180_000), end("request", true, 181_000)],
            _ => vec![],
        };
        let now = base + Duration::from_millis(at);
        history.waiting(now, T0 + at, &waiting, &ended);
    }
    history.close(T0 + 4 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let read = waits_of(history.store(), &MINUTES, 0, 4);
    let of = |w: &Waits, lane: &str| -> waits::Kinds {
        (w.lanes.iter())
            .find(|l| l.lane.as_deref() == Some(lane))
            .map(|l| l.kinds.clone())
            .unwrap_or_default()
    };
    let minutes: Vec<_> = (read.iter())
        .map(|(m, _, w)| {
            let k = of(w, "runner/gl/42").jobs;
            let r = of(w, "default").requests;
            let starting = r.ms[Reason::Starting as usize];
            (*m, k.ms[0], k.ms[1], r.ms[4], starting)
        })
        .collect();
    // Each interval counts toward the previous sample's reason. The request starts accruing
    // Starting time at the offer.
    assert_eq!(
        minutes,
        [
            (0, 60_000, 0, 60_000, 0),
            (1, 45_000, 15_000, 60_000, 0),
            (2, 0, 60_000, 34_000, 26_000),
            (3, 0, 0, 0, 2_000),
        ]
    );
    // Its pools are kept with it; its wait ended once, in the minute it was counted.
    let last = &read[3].2;
    let lane = last.lanes.iter().find(|l| l.pools == ["ci"]).unwrap();
    assert_eq!((lane.kinds.jobs.placed, lane.kinds.jobs.timed_out), (1, 0));
    assert_eq!(lane.kinds.jobs.longest_ms, 180_000);
    // Each minute counts time spent waiting. Only the final minute records the full duration.
    assert_eq!(lane.kinds.jobs.ended_ms(), Some((180_000.0, 180_000)));
    let waiting = of(&read[2].2, "runner/gl/42").jobs;
    assert_eq!((waiting.ended_ms(), waiting.ms[1]), (None, 60_000));
    let requests = of(&read[2].2, "default").requests;
    assert_eq!((requests.placed, requests.timed_out), (0, 1));
    assert_eq!(requests.ended_ms(), Some((161_000.0, 161_000)));
    assert_eq!(of(&read[3].2, "default").requests.ended_count(), 0);
    let old = of(&read[0].2, "key/old").jobs;
    assert_eq!((old.ms[5], old.longest_ms), (7_000, 600_000));
}

#[test]
fn work_offered_stays_counted_where_it_waited_when_its_lane_moves() {
    let (history, batches) = history(8);
    let before = work("default", &["a"], false);
    let after = work("default", &["b"], false);
    let waiter = |work: &Work, reason, waited_ms| Waiter {
        id: "job".to_string(),
        work: work.clone(),
        reason,
        waited: Duration::from_millis(waited_ms),
    };
    // Counted every 7 s: lacking memory in pool a, offered to a node of it from 21 s on, its
    // lane moved to pool b from 28 s on, and placed at 40 s, counted at 42 s.
    let base = Instant::now();
    for n in 0..=6u64 {
        let at = n * 7_000;
        let waiting = match at {
            0..21_000 => vec![waiter(&before, Reason::Memory, at)],
            21_000 => vec![waiter(&before, Reason::Starting, at)],
            28_000..42_000 => vec![waiter(&after, Reason::Starting, at)],
            _ => vec![],
        };
        let ended = match at {
            42_000 => vec![Ended {
                id: "job".to_string(),
                work: None,
                placed: true,
                waited: Duration::from_millis(40_000),
                at: base + Duration::from_millis(40_000),
            }],
            _ => vec![],
        };
        history.waiting(base + Duration::from_millis(at), T0 + at, &waiting, &ended);
    }
    history.close(T0 + MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let read = waits_of(history.store(), &MINUTES, 0, 1);
    let lanes = &read[0].2.lanes;
    assert!(lanes.iter().all(|l| l.pools != ["b"]), "{lanes:?}");
    let jobs = &lanes.iter().find(|l| l.pools == ["a"]).unwrap().kinds.jobs;
    let ms = |r: Reason| jobs.ms[r as usize];
    assert_eq!((ms(Reason::Memory), ms(Reason::Starting)), (21_000, 19_000));
    assert_eq!((jobs.placed, jobs.longest_ms), (1, 40_000));
}

#[test]
fn the_waits_since_start_only_grow_and_sum_the_minutes() {
    let (history, batches) = history(8);
    let job = work("runner/gl/42", &["ci"], false);
    let base = Instant::now();
    let mut last = waits::Totals::default();
    // Counted every 7 s: lacking memory, then waiting its turn, then placed after 130 s.
    for n in 0..=20u64 {
        let at = n * 7_000;
        let (waiting, ended) = match at < 133_000 {
            true => {
                let reason = if at < 70_000 {
                    Reason::Memory
                } else {
                    Reason::Turn
                };
                let waiter = Waiter {
                    id: "job".to_string(),
                    work: job.clone(),
                    reason,
                    waited: Duration::from_millis(at),
                };
                (vec![waiter], vec![])
            }
            false => {
                let end = Ended {
                    id: "job".to_string(),
                    work: None,
                    placed: true,
                    waited: Duration::from_secs(130),
                    at: base + Duration::from_secs(130),
                };
                (vec![], vec![end])
            }
        };
        history.waiting(base + Duration::from_millis(at), T0 + at, &waiting, &ended);
        let totals = history.wait_totals();
        for (now, before) in totals.waits.lanes.iter().zip(&last.waits.lanes) {
            assert_eq!(now.lane, before.lane);
            let (k, b) = (&now.kinds.jobs, &before.kinds.jobs);
            assert!(k.ms.iter().zip(b.ms).all(|(k, b)| *k >= b));
            assert!(k.waited.iter().zip(b.waited).all(|(k, b)| *k >= b));
            assert!(k.placed >= b.placed && k.timed_out >= b.timed_out);
        }
        last = totals;
    }
    history.close(T0 + 4 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let mut minutes = Waits::default();
    for (_, _, w) in waits_of(history.store(), &MINUTES, 0, 4) {
        minutes.absorb(&w);
    }
    let [lane] = &last.waits.lanes[..] else {
        panic!("{last:?}");
    };
    let mut k = lane.kinds.jobs.clone();
    assert_eq!(k.ms[Reason::Memory as usize], 70_000);
    assert_eq!(k.ms[Reason::Turn as usize], 60_000);
    assert_eq!((k.placed, k.ended_count()), (1, 1));
    assert_eq!(
        (k.exact, k.exact_ms, k.longest_ended_ms),
        (1, 130_000, 130_000)
    );
    // The minutes keep the longest wait as well.
    k.longest_ms = minutes.lanes[0].kinds.jobs.longest_ms;
    assert_eq!(k, minutes.lanes[0].kinds.jobs);
}

#[test]
fn the_waits_since_start_go_by_the_monotonic_clock() {
    let (history, _batches) = history(8);
    let job = work("default", &[], false);
    let waiter = Waiter {
        id: "job".to_string(),
        work: job.clone(),
        reason: Reason::Memory,
        waited: Duration::ZERO,
    };
    let base = Instant::now();
    history.waiting(base, T0, std::slice::from_ref(&waiter), &[]);
    // The wall clock steps an hour forward between two counts 7 s apart.
    let next = base + Duration::from_secs(7);
    history.waiting(next, T0 + 3_607_000, &[waiter], &[]);
    let totals = history.wait_totals();
    assert_eq!(
        totals.waits.lanes[0].kinds.jobs.ms[Reason::Memory as usize],
        7_000
    );
}

#[test]
fn the_queues_count_each_pool_s_waiting_work_and_age_its_oldest() {
    let (history, _batches) = history(8);
    let waiter = |id: &str, pools: &[&str], request: bool, secs: u64| Waiter {
        id: id.to_string(),
        work: work("default", pools, request),
        reason: Reason::Memory,
        waited: Duration::from_secs(secs),
    };
    let base = Instant::now();
    let end = |id: &str| Ended {
        id: id.to_string(),
        work: None,
        placed: true,
        waited: Duration::from_secs(1),
        at: base,
    };
    history.waiting(
        base,
        T0,
        &[
            waiter("a", &["big", "big", "linux"], false, 30),
            waiter("b", &["linux"], false, 50),
            waiter("c", &["big"], true, 20),
            // Ended, though still listed.
            waiter("d", &["big"], false, 99),
        ],
        &[end("d")],
    );
    let later = base + Duration::from_secs(10);
    let q = |count, oldest_ms| Queue { count, oldest_ms };
    assert_eq!(history.queues(None, later), (q(2, 60_000), q(1, 30_000)));
    assert_eq!(
        history.queues(Some("big"), later),
        (q(1, 40_000), q(1, 30_000))
    );
    assert_eq!(
        history.queues(Some("linux"), later),
        (q(2, 60_000), q(0, 0))
    );
    // A pool no longer waited for has none.
    history.waiting(
        later,
        T0 + 10_000,
        &[waiter("b", &["linux"], false, 60)],
        &[],
    );
    assert_eq!(history.queues(Some("big"), later), (q(0, 0), q(0, 0)));
    assert_eq!(history.queues(None, later), (q(1, 60_000), q(0, 0)));
}

#[test]
fn the_waits_since_start_count_a_long_gap_whole() {
    let (history, _batches) = history(8);
    let job = work("default", &[], false);
    let waiter = |waited_ms| Waiter {
        id: "job".to_string(),
        work: job.clone(),
        reason: Reason::Memory,
        waited: Duration::from_millis(waited_ms),
    };
    let base = Instant::now();
    history.waiting(base, T0, &[waiter(0)], &[]);
    // Counted again 12 minutes on: the minutes kept open hold the last 7 of them alone.
    let gap = 12 * MINUTE_MS;
    let end = Ended {
        id: "job".to_string(),
        work: None,
        placed: true,
        waited: Duration::from_millis(gap),
        at: base + Duration::from_millis(gap),
    };
    history.waiting(base + Duration::from_millis(gap), T0 + gap, &[], &[end]);
    let totals = history.wait_totals();
    let jobs = &totals.waits.lanes[0].kinds.jobs;
    assert_eq!((jobs.ms[Reason::Memory as usize], jobs.placed), (gap, 1));
    let mut open = Waits::default();
    for (_, w) in history.open_waits() {
        open.absorb(&w);
    }
    assert_eq!(
        open.lanes[0].kinds.jobs.ms[Reason::Memory as usize],
        7 * MINUTE_MS
    );
}

#[test]
fn a_coarser_period_s_waits_are_the_sum_of_its_minutes() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    let (mut sum, mut all) = (Waits::default(), Waits::default());
    for m in 0..16 {
        let mut waits = Waits::default();
        // A lane of its own each minute, and a shared one.
        let own = waits.entry(&format!("key/{m}"), Scope::Any, &[]);
        own.jobs.ms[0] = 1000 * u64::from(m);
        own.jobs.ended(u64::from(m) * 20_000, m % 3 != 0);
        let shared = waits.entry("default", Scope::Pools, &["ci".to_string()]);
        shared.requests.ms[5] = 60_000;
        shared.jobs.longest_ms = u64::from(m) * 1000;
        if m < 15 {
            sum.absorb(&waits);
        }
        all.absorb(&waits);
        store
            .write(&Batch {
                minute: t0 + m,
                waits,
                ..Batch::default()
            })
            .unwrap();
    }
    let quarters = waits_of(&store, &QUARTERS, 0, 15);
    assert_eq!(quarters, [(0, 15, sum.clone())]);
    let total = |w: &Waits| -> (u64, u64, u64) {
        let k = w.lanes.iter().fold(waits::Kinds::default(), |mut a, l| {
            a.absorb(&l.kinds);
            a
        });
        (
            k.jobs.ms[0],
            k.requests.ms[5],
            k.jobs.placed + k.jobs.timed_out,
        )
    };
    assert_eq!(
        total(&sum),
        ((0..15).map(|m| 1000 * m).sum(), 15 * 60_000, 15)
    );
    // The minutes expire; their quarter stays, and their six-hour period sums them all.
    store.catch_up(t0 + MINUTES.keep + 60).unwrap();
    assert!(waits_of(&store, &MINUTES, 0, 15).is_empty());
    assert_eq!(waits_of(&store, &QUARTERS, 0, 15), [(0, 15, sum)]);
    assert_eq!(waits_of(&store, &SIX_HOURS, 0, 360), [(0, 360, all)]);
}

#[test]
fn a_wall_clock_going_back_counts_no_time_twice_and_loses_no_end() {
    let (history, batches) = history(8);
    let job = work("default", &[], false);
    let waiter = |waited_ms| Waiter {
        id: "job".to_string(),
        work: job.clone(),
        reason: Reason::Memory,
        waited: Duration::from_millis(waited_ms),
    };
    let base = Instant::now();
    let at = |ms: u64| base + Duration::from_millis(ms);
    history.waiting(at(0), T0 + 20_000, &[waiter(0)], &[]);
    history.waiting(at(1_000), T0 + 10_000, &[waiter(1_000)], &[]);
    // Never counted waiting: where it waited comes with its end.
    let expired = Ended {
        id: "other".to_string(),
        work: Some(work("key/k", &[], false)),
        placed: false,
        waited: Duration::ZERO,
        at: at(2_000),
    };
    history.waiting(at(2_000), T0 + 30_000, &[waiter(2_000)], &[expired]);
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let read = waits_of(history.store(), &MINUTES, 0, 1);
    let lanes = &read[0].2.lanes;
    let ms = |lane: &str| lanes.iter().find(|l| l.lane.as_deref() == Some(lane));
    assert_eq!(ms("default").unwrap().kinds.jobs.ms[0], 10_000);
    assert_eq!(ms("key/k").unwrap().kinds.jobs.timed_out, 1);
}

/// A CI job of `project`'s job `job`, ended on a node of `pools`, reserving 1000 MiB and
/// peaking at `peak_pct` percent of it.
fn ended(project: &str, job: &str, pools: &[&str], peak_pct: u64) -> sizing::Finished {
    sizing::Finished {
        class: sizing::Class {
            server: "gitlab.example.com".into(),
            project: project.to_string(),
            job: job.to_string(),
        },
        pools: pools.iter().map(|p| p.to_string()).collect(),
        reserved_mib: 1000,
        cpus: 2,
        ms: 60_000,
        covered_ms: 60_000,
        end_ms: T0,
        peak: Some(sizing::Peak {
            peak_mib: peak_pct * 10,
            mean_mib: peak_pct * 5,
            ratio: peak_pct * 10,
            class: sizing::PEAKS.partition_point(|&p| peak_pct > p),
        }),
    }
}

/// Every class's sizes over days `from` to `to` of `history`, in pool `pool` or any.
fn sizes_of(
    history: &History,
    pool: Option<&str>,
    from: u32,
    to: u32,
) -> Vec<(sizing::Class, sizing::Sizes)> {
    history.sizing(pool, from, to).unwrap().classes.clone()
}

/// A CI job of `acme/web`'s `build`, reserving 2 GiB on 4 vCPUs.
fn build_job() -> vk_hub_proto::Workload {
    vk_hub_proto::Workload {
        id: "ab".repeat(8),
        kind: vk_hub_proto::WorkloadKind::CiJob,
        state_dir: "/var/lib/vk/jobs/7".into(),
        label: None,
        project: Some("acme/web".into()),
        job_name: Some("build".into()),
        job_id: Some("7".into()),
        workspace: None,
        environment: None,
        pid: Some(7),
        cpus: Some(4),
        mem_reserved_mib: Some(2048),
        started_at: None,
        ssh_alias: None,
        guest_workspace: None,
        job_url: None,
        name: None,
    }
}

#[test]
fn a_job_listed_measured_and_gone_is_recorded_once_in_its_node_s_pools_then() {
    let (history, batches) = history(8);
    let t0 = minute_of(T0);
    let day = t0 / store::DAY;
    let job = build_job();
    let enrolled = |pools: &[&str]| Enrolled {
        pools: pools.iter().map(|p| p.to_string()).collect(),
        cpus: Some(8),
        eligible: true,
        since_ms: 0,
    };
    history.stand(t0, HashMap::from([("n".to_string(), enrolled(&["linux"]))]));
    history.listed("n", std::slice::from_ref(&job), true, T0 + 10_000);
    let measured = |mib: u64| vk_hub_proto::MemMeasured {
        every_secs: 30,
        bytes: BTreeMap::from([(job.id.clone(), mib << 20)]),
    };
    for (s, mib) in [(10, 1024), (40, 1536), (70, 512)] {
        let m = measured(mib);
        history.heartbeat("n", &m.bytes, Some(&m), T0 + s * 1000);
    }
    history.listed("n", &[], true, T0 + 75_000);
    history.listed("n", &[], true, T0 + 80_000);
    // Moved to another pool after: the job counts in the one it ended in.
    history.stand(
        t0 + 1,
        HashMap::from([("n".to_string(), enrolled(&["big"]))]),
    );
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let read = sizes_of(&history, None, day, day + 1);
    let [(class, s)] = &read[..] else {
        panic!("{read:?}");
    };
    assert_eq!(
        (class.project.as_str(), class.job.as_str()),
        ("acme/web", "build")
    );
    assert_eq!(
        (s.jobs, s.measured, s.reserved_mib, s.cpus),
        (1, 1, 2048, 4)
    );
    assert_eq!((s.peak_max_mib, s.ratio_max), (1536, 750));
    assert_eq!((s.ms, s.covered_ms), (60_000, 60_000));
    assert_eq!(sizes_of(&history, Some("linux"), day, day + 1), read);
    assert!(sizes_of(&history, Some("big"), day, day + 1).is_empty());
    assert_eq!(history.sizing(None, day, day + 1).unwrap().pools, ["linux"]);
}

#[test]
fn a_purged_node_s_jobs_leave_job_sizing_written_or_not() {
    let (history, batches) = history(8);
    let t0 = minute_of(T0);
    let day = t0 / store::DAY;
    let written = Batch {
        minute: t0,
        jobs: ["gone", "kept"]
            .map(|node| (node.to_string(), ended("acme/web", node, &[], 50)))
            .into(),
        ..Batch::default()
    };
    history.store().write(&written).unwrap();
    // One ended and not yet written, one followed.
    history.listed("gone", &[build_job()], true, T0 + MINUTE_MS + 1000);
    history.listed("gone", &[], true, T0 + MINUTE_MS + 2000);
    let next = vk_hub_proto::Workload {
        pid: Some(8),
        ..build_job()
    };
    history.listed("gone", &[next], true, T0 + MINUTE_MS + 3000);
    history.purge(&Source::node("gone")).unwrap();
    history.listed("gone", &[], true, T0 + MINUTE_MS + 4000);
    history.close(T0 + 3 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let read = sizes_of(&history, None, day, day + 1);
    let jobs: Vec<&str> = read.iter().map(|(c, _)| c.job.as_str()).collect();
    assert_eq!(jobs, ["kept"]);
}

#[test]
fn a_node_s_day_keeps_a_row_per_class_and_pools_up_to_the_most_then_sums_the_rest() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    let day = t0 / store::DAY;
    let on = |job: sizing::Finished| ("n".to_string(), job);
    let mut jobs = vec![
        on(ended("acme/web", "test", &["linux"], 50)),
        on(ended("acme/web", "test", &["linux"], 70)),
        // Its own row: other pools.
        on(ended("acme/web", "test", &["big", "linux"], 90)),
        // Another node's.
        ("m".to_string(), ended("acme/web", "test", &["linux"], 20)),
    ];
    for i in 0..sizing::MAX_CLASSES + 1 {
        jobs.push(on(ended("acme/many", &format!("job {i}"), &["linux"], 10)));
    }
    let batch = Batch {
        minute: t0,
        jobs,
        ..Batch::default()
    };
    store.write(&batch).unwrap();
    // A class with a row keeps adding to it; a new one goes to the rest.
    let batch = Batch {
        minute: t0 + 1,
        jobs: vec![
            on(ended("acme/web", "test", &["linux"], 30)),
            on(ended("acme/new", "lint", &["linux"], 20)),
        ],
        ..Batch::default()
    };
    store.write(&batch).unwrap();
    let mut rows = Vec::new();
    store
        .sizes(day, day + 1, |pools, class, s| rows.push((pools, class, s)))
        .unwrap();
    // The node's rows and the other node's one.
    assert_eq!(rows.len(), sizing::MAX_CLASSES + 2);
    let row = |pools: &[&str], project: &str, job: &str| {
        let found =
            (rows.iter()).filter(|(p, c, _)| p == pools && c.project == project && c.job == job);
        found.map(|(_, _, s)| s.clone()).collect::<Vec<_>>()
    };
    let test = row(&["linux"], "acme/web", "test");
    assert_eq!(test.len(), 2, "one a node");
    assert!(test.iter().any(|s| (s.jobs, s.peak_max_mib) == (3, 700)));
    assert_eq!(row(&["big", "linux"], "acme/web", "test")[0].jobs, 1);
    // The rows left went to 254 of the many; the other 3 and the new class are the rest.
    let rest = &row(&[], "", "")[0];
    assert_eq!((rest.jobs, rest.peak_max_mib), (4, 200));
    // Read by class, whatever the node and pools.
    let history = History::queued(store, T0, 8).unwrap().0;
    let read = sizes_of(&history, None, day, day + 1);
    let all = &read.iter().find(|(c, _)| c.job == "test").unwrap().1;
    assert_eq!((all.jobs, all.peak_max_mib), (5, 900));
    let big = sizes_of(&history, Some("big"), day, day + 1);
    assert_eq!(big.len(), 1);
    assert_eq!(big[0].1.jobs, 1);
}

#[test]
fn job_sizes_are_kept_30_days() {
    let store = Store::memory();
    let day = minute_of(T0) / store::DAY;
    for d in [day, day + 1] {
        store
            .write(&Batch {
                minute: d * store::DAY,
                jobs: vec![(
                    "n".to_string(),
                    sizing::Finished {
                        end_ms: u64::from(d * store::DAY) * MINUTE_MS,
                        ..ended("acme/web", "test", &[], 50)
                    },
                )],
                ..Batch::default()
            })
            .unwrap();
    }
    let days = |store: &Store| {
        let mut rows = 0;
        store.sizes(0, u32::MAX, |_, _, _| rows += 1).unwrap();
        rows
    };
    // The last minute of the 30th day: both are kept.
    store
        .catch_up((day + sizing::KEEP_DAYS) * store::DAY)
        .unwrap();
    assert_eq!(days(&store), 2);
    // A minute later, the first goes.
    store
        .catch_up((day + sizing::KEEP_DAYS) * store::DAY + 1)
        .unwrap();
    assert_eq!(days(&store), 1);
}

#[test]
fn a_job_counts_on_the_day_it_was_last_seen_running() {
    let store = Store::memory();
    let day = minute_of(T0) / store::DAY;
    // Its end seen two days on, after its node was away.
    let late = sizing::Finished {
        end_ms: T0,
        ..ended("acme/web", "test", &[], 50)
    };
    let batch = Batch {
        minute: (day + 2) * store::DAY,
        jobs: vec![("n".to_string(), late)],
        ..Batch::default()
    };
    store.write(&batch).unwrap();
    let mut days = Vec::new();
    store.sizes(0, u32::MAX, |_, _, _| days.push(())).unwrap();
    let mut on = 0;
    store.sizes(day, day + 1, |_, _, s| on += s.jobs).unwrap();
    assert_eq!((days.len(), on), (1, 1));
}

/// The writer's lag is the wait of the oldest minute queued; a minute the full queue turns
/// away, or whose write fails, counts as dropped; a written one leaves the queue.
#[test]
fn the_writer_s_lag_and_dropped_minutes_are_counted() {
    let (history, batches) = history(1);
    let status = || history.writer().status(Instant::now());
    assert_eq!(status(), crate::health::Writer::default());
    history.add(&Source::node("n"), &sample(15), T0 + 30_000);
    // Two minutes close: one is queued, the other dropped.
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    let s = status();
    assert_eq!((s.queued, s.dropped), (1, 1));
    std::thread::sleep(Duration::from_millis(5));
    assert!(history.writer().status(Instant::now()).lag >= Duration::from_millis(5));
    for batch in batches.try_iter() {
        history.write(batch).unwrap();
    }
    let s = status();
    assert_eq!((s.queued, s.lag, s.dropped), (0, Duration::ZERO, 1));
    drop(batches);
    // The thread gone: every minute closed is dropped.
    history.close(T0 + 3 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    assert_eq!((status().queued, status().dropped), (0, 2));
}

/// Over `secs` seconds, 10 jobs requests each take at most 5 ms and two return server
/// errors. The sample includes four placement passes, `rss_mib` MiB resident, `lag_ms` of
/// writer lag and one dropped minute.
fn health_sample(secs: u64, rss_mib: u64, lag_ms: u64) -> Sample {
    let mut counted = crate::health::Snapshot::default();
    counted.requests[1][0] = 10;
    counted.errors[1] = 2;
    counted.passes[0] = 4;
    counted.refused[0] = 1;
    Sample {
        cpu: None,
        stall: None,
        disks: Box::default(),
        nics: Box::default(),
        mem_available_mib: None,
        mem_total_mib: None,
        cpus: None,
        admission: None,
        health: Some(crate::usage::Health {
            cpu_ms: Some(secs * 100),
            rss_bytes: Some(rss_mib << 20),
            mem_limit_bytes: None,
            storage: Some(crate::health::Storage {
                db_bytes: Some(4 << 20),
                history_bytes: Some(8 << 20),
                free_bytes: Some(rss_mib << 30),
                size_bytes: Some(100 << 30),
            }),
            sessions: [3, 1, 0],
            permits: [crate::health::Permits { used: 2, limit: 8 }; crate::health::POOLS],
            counted,
            lag_ms,
            dropped: 1,
        }),
        ..sample(secs)
    }
}

/// The hub's health is kept under its own source as a registry's store is: gauges weighted by
/// time with their extremes, counts summed, and its minutes read back from the file and still
/// open alike; a longer period sums its minutes.
#[test]
fn the_hub_s_health_is_kept_minute_by_minute() {
    let (history, batches) = history(32);
    let hub = Source::hub();
    // Minute 0: 30 s at 100 MiB, 30 s at 300 MiB; minute 1: 60 s at 200 MiB.
    history.add_gauges(&hub, &health_sample(30, 100, 10), T0 + 30_000);
    history.add_gauges(&hub, &health_sample(30, 300, 500), T0 + 60_000);
    history.add_gauges(&hub, &health_sample(60, 200, 20), T0 + 120_000);
    let (_, open) = history.open_gauges(std::slice::from_ref(&hub));
    assert_eq!(open[0].len(), 2);
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let t0 = minute_of(T0);
    let rows = history.range(&hub, &MINUTES, t0, t0 + 2).unwrap();
    let [(m0, 1, first), (m1, 1, second)] = &rows[..] else {
        panic!("{rows:?}");
    };
    assert_eq!((*m0, *m1), (t0, t0 + 1));
    assert_eq!(&open[0][0].1, first);
    let h = first.health.as_ref().unwrap();
    assert_eq!(h.ms, 60_000);
    assert_eq!((h.cpu.ms, h.cpu.sum), (60_000, 6000));
    assert_eq!(h.rss.sum / h.rss.ms, 200);
    assert_eq!(h.most_rss, 300 << 20);
    assert_eq!(h.least_free, 100 << 30);
    assert_eq!(h.db.sum / h.db.ms, 4 << 10);
    assert_eq!(h.sessions[0] / h.ms, 3);
    assert_eq!((h.most_permits[0], h.limits[0]), (2, 8));
    assert_eq!(
        (h.requests[1][0], h.errors[1], h.passes[0], h.refused[0]),
        (20, 4, 8, 2)
    );
    assert_eq!((h.most_lag_ms, h.dropped), (500, 2));
    assert!(first.measured() && !first.host_measured());
    let mut both = first.clone();
    both.absorb(second);
    let h = both.health.unwrap();
    assert_eq!(
        (h.ms, h.requests[1][0], h.most_lag_ms, h.most_rss),
        (120_000, 30, 500, 300 << 20)
    );
    assert_eq!(h.least_free, 100 << 30);
    assert_eq!(Bucket::decode(&first.encode()).as_ref(), Some(first));
}

/// A relay's load over `secs` seconds: `jobs` unsettled of 4 allowed, one request open of a
/// limit `poll_limit`, if known, two requests and one job waiting on the hub, the oldest for
/// `wait` seconds.
fn relay_sample(secs: u64, jobs: u32, poll_limit: Option<u32>, wait: u64) -> Sample {
    Sample {
        cpu: None,
        stall: None,
        disks: Box::default(),
        nics: Box::default(),
        mem_available_mib: None,
        mem_total_mib: None,
        cpus: None,
        admission: None,
        relay: Some(crate::usage::RelayLoad {
            jobs,
            concurrent: Some(4),
            polls: 1,
            poll_limit,
            waiting: 2,
            queued: 1,
            oldest_wait_secs: Some(wait),
        }),
        ..sample(secs)
    }
}

/// Open and stored relay buckets agree on weighted counts, peaks and time with known limits.
/// Longer ranges combine their minutes. Relay fields follow the older row payload.
#[test]
fn a_relay_s_load_is_kept_minute_by_minute() {
    let (history, batches) = history(32);
    let relay = Source::relay("r");
    // The request limit is unknown for half the first minute and zero throughout the second.
    history.add_gauges(&relay, &relay_sample(30, 1, Some(2), 5), T0 + 30_000);
    history.add_gauges(&relay, &relay_sample(30, 3, None, 40), T0 + 60_000);
    history.add_gauges(&relay, &relay_sample(60, 2, Some(0), 10), T0 + 120_000);
    let (_, open) = history.open_gauges(std::slice::from_ref(&relay));
    assert_eq!(open[0].len(), 2);
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let t0 = minute_of(T0);
    let rows = history.range(&relay, &MINUTES, t0, t0 + 2).unwrap();
    let [(_, 1, first), (_, 1, second)] = &rows[..] else {
        panic!("{rows:?}");
    };
    assert_eq!(&open[0][0].1, first);
    let r = first.relay.unwrap();
    assert_eq!((r.ms, r.jobs / r.ms, r.most_jobs), (60_000, 2, 3));
    assert_eq!(
        (r.concurrent.ms, r.concurrent.sum / r.concurrent.ms),
        (60_000, 4)
    );
    assert_eq!(
        (r.poll_limit.ms, r.poll_limit.sum / r.poll_limit.ms),
        (30_000, 2)
    );
    assert_eq!(
        (r.waiting / r.ms, r.queued / r.ms, r.most_wait_secs),
        (2, 1, 40)
    );
    assert!(first.gauged() && !first.host_measured());
    let mut both = first.clone();
    both.absorb(second);
    let r = both.relay.unwrap();
    assert_eq!((r.ms, r.most_jobs, r.most_wait_secs), (120_000, 3, 40));
    // The zero limit for an empty runner list adds 60 seconds of known time to the denominator.
    assert_eq!((r.poll_limit.ms, r.poll_limit.sum), (90_000, 60_000));
    let row = first.encode();
    assert_eq!(Bucket::decode(&row).as_ref(), Some(first));
    let without = Bucket {
        relay: None,
        ..first.clone()
    };
    let older = without.encode();
    assert_eq!(row[3..older.len()], older[3..]);
    assert_eq!(Bucket::decode(&older), Some(without));
}

/// Load received every 250.5 ms, back to back on the hub's clock, covers every millisecond:
/// spans not whole milliseconds leave no gaps between them.
#[test]
fn a_relay_s_frequent_load_covers_its_minutes_whole() {
    let (history, batches) = history(32);
    let relay = Source::relay("r");
    let mut load = relay_sample(0, 1, Some(2), 5);
    load.span = Duration::from_micros(250_500);
    for k in 1..=500 {
        history.add_gauges(&relay, &load, T0 + k * 2505 / 10);
    }
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let t0 = minute_of(T0);
    let rows = history.range(&relay, &MINUTES, t0, t0 + 2).unwrap();
    let ms: Vec<_> = rows.iter().map(|(_, _, b)| b.relay.unwrap().ms).collect();
    assert_eq!(ms, [MINUTE_MS, MINUTE_MS]);
}

/// An older hub can compact host rows before a later hub rolls up the same periods' relay load.
#[test]
fn a_relay_s_load_outlasts_a_hub_that_keeps_none() {
    let store = Store::memory();
    let relay = Source::relay("r");
    let t0 = minute_of(T0);
    for m in 0..10 {
        let load = bucket::RelayLoad {
            ms: 60_000,
            jobs: 2 * 60_000,
            most_jobs: 2,
            ..bucket::RelayLoad::default()
        };
        let bucket = Bucket {
            relay: Some(load),
            ..minute(60, 0.5, 4)
        };
        let rows = vec![(relay.clone(), bucket)];
        let batch = Batch {
            minute: t0 + m,
            rows,
            ..Batch::default()
        };
        store.write(&batch).unwrap();
    }
    let check = |tier: &Tier, len: u32| {
        let rows = store.range(&relay, tier, t0, t0 + len).unwrap();
        let [(start, minutes, b)] = &rows[..] else {
            panic!("{rows:?}");
        };
        assert_eq!((*start, *minutes), (t0, len));
        assert_eq!(b.cpu.unwrap().ms, 600_000);
        let r = b.relay.unwrap();
        assert_eq!((r.ms, r.jobs / r.ms, r.most_jobs), (600_000, 2, 2));
    };
    // Simulate a downgrade and upgrade at day 3, then again at day 40 after quarter-hour rows expire.
    store.catch_up_without_relays(t0 + 3 * 24 * 60);
    // Host data has reached the six-hour tier. Relay data is still in minute rows.
    let rows = store.range(&relay, &SIX_HOURS, t0, t0 + 360).unwrap();
    let (six, minutes): (Vec<_>, Vec<_>) = rows.iter().partition(|(_, len, _)| *len == 360);
    let [(_, _, six)] = &six[..] else {
        panic!("{rows:?}");
    };
    assert_eq!((six.cpu.unwrap().ms, six.relay), (600_000, None));
    assert_eq!(minutes.len(), 10);
    assert!(
        minutes
            .iter()
            .all(|(_, _, b)| b.relay.is_some() && b.cpu.is_none())
    );
    store.catch_up(t0 + 3 * 24 * 60).unwrap();
    check(&QUARTERS, 15);
    check(&SIX_HOURS, 360);
    store.catch_up_without_relays(t0 + 40 * 24 * 60);
    store.catch_up(t0 + 40 * 24 * 60).unwrap();
    assert!(
        store
            .range(&relay, &QUARTERS, t0, t0 + 15)
            .unwrap()
            .is_empty()
    );
    check(&SIX_HOURS, 360);
}

/// Relay roll-ups can pass host roll-ups held back by an unreadable row. A clock moved back
/// behind them writes no minute the relay roll-up has already passed.
#[test]
fn a_clock_moved_back_writes_no_relay_minute_already_rolled_up() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    write_minutes(&store, 0, 10);
    store.write_row(t0 + 3, "a", &[9, 9]);
    store.catch_up(t0 + 40).unwrap();
    assert!(read(&store, "a", &QUARTERS, 0, 15).is_empty());
    assert_eq!(store.next_minute().unwrap(), Some(t0 + 30));
    let relay = Source::relay("r");
    let bucket = Bucket {
        relay: Some(bucket::RelayLoad {
            ms: 60_000,
            ..bucket::RelayLoad::default()
        }),
        ..Bucket::default()
    };
    store
        .write(&Batch {
            minute: t0 + 20,
            rows: vec![(relay.clone(), bucket)],
            ..Batch::default()
        })
        .unwrap();
    let rows = store.range(&relay, &MINUTES, t0, t0 + 40).unwrap();
    assert!(rows.is_empty(), "{rows:?}");
}

/// After a downgrade and upgrade, legacy minutes and rollups still contribute to wait
/// counts. Only rows with the extension contribute exact durations.
#[test]
fn wait_lengths_outlast_a_hub_that_keeps_none() {
    let store = Store::memory();
    let t0 = minute_of(T0);
    let write = |m: u32, ms: u64| {
        let mut waits = Waits::default();
        waits
            .entry("default", waits::Scope::Any, &[])
            .jobs
            .ended(ms, true);
        let batch = Batch {
            minute: t0 + m,
            waits,
            ..Batch::default()
        };
        store.write(&batch).unwrap();
    };
    write(0, 10_000);
    write(1, 30_000);
    waits::as_0_122(|| {
        write(2, 50_000);
        let rows = waits_of(&store, &MINUTES, 0, 2);
        assert_eq!(rows.len(), 2);
        store.catch_up(t0 + 15).unwrap();
        write(15, 70_000);
    });
    write(16, 90_000);
    store.catch_up(t0 + 30).unwrap();
    let kind = |rows: &[(u32, u32, Waits)]| {
        let mut k = waits::Kind::default();
        for (_, _, w) in rows {
            k.absorb(&w.lanes[0].kinds.jobs);
        }
        k
    };
    let first = kind(&waits_of(&store, &QUARTERS, 0, 15));
    assert_eq!(
        (first.ended_count(), first.exact, first.ended_ms()),
        (3, 0, None)
    );
    let second = kind(&waits_of(&store, &QUARTERS, 15, 30));
    assert_eq!((second.ended_count(), second.exact), (2, 1));
    assert_eq!((second.exact_ms, second.longest_ended_ms), (90_000, 90_000));
    // All durations are known in the first full quarter after the upgrade.
    write(30, 20_000);
    write(31, 40_000);
    store.catch_up(t0 + 45).unwrap();
    let third = kind(&waits_of(&store, &QUARTERS, 30, 45));
    assert_eq!(third.ended_ms(), Some((30_000.0, 40_000)));
}
