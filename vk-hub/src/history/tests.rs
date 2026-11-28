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
    history.add("n", &sample(15), T0 + MINUTE_MS + 5000);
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
    let a = first.admission.unwrap();
    assert_eq!((a.running, a.waiting, a.most_waiting), (20_000, 10_000, 1));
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
    history.add("n", &first, T0 + 5000);
    history.add("n", &sample(10), T0 + 15_000);
    // Its first 5 s fall before the history started.
    history.add("m", &sample(10), T0 + 5000);
    history.close(T0 + MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    // Arrives after the first minute closed: only its part in the second counts.
    history.add("n", &sample(10), T0 + MINUTE_MS + 4000);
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
    history.add("n", &sample(5), T0 + 55_000);
    history.add("n", &sample(5), T0 + 55_000);
    history.add("n", &sample(5), T0 + 65_000);
    // Long after: placed before its receipt again.
    history.add("n", &sample(5), T0 + 90_000);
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
    history.add("n", &one, T0 + MINUTE_MS + 2000);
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
        history.add("a", &sample(20), T0 + at);
        history.add("b", &sample(20), T0 + at);
    }
    // The second minute is not closed yet.
    history.close(T0 + MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    let queued: Vec<Batch> = batches.try_iter().collect();
    let [batch] = &queued[..] else {
        panic!("{queued:?}");
    };
    assert_eq!(batch.minute, minute_of(T0));
    let mut ids: Vec<&str> = batch.rows.iter().map(|(id, _)| id.as_str()).collect();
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
        history.add("n", &sample(20), T0 + minute * MINUTE_MS + 30_000);
        history.close(T0 + (minute + 1) * MINUTE_MS + 20_000, GRACE);
    }
    drain(&history, &batches);
    history.add("n", &sample(20), T0 + 3 * MINUTE_MS + 30_000);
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
        rows: vec![("n".to_string(), Bucket::default())],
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
            0 => vec![("a".to_string(), a)],
            _ => vec![("a".to_string(), a), ("b".to_string(), b)],
        };
        store
            .write(&Batch {
                minute: minute_of(T0) + m,
                rows,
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
    assert_eq!(store.nodes(), ["a", "b"]);
    store.write(&at(SIX_HOURS.keep + 721)).unwrap();
    assert!(store.nodes().is_empty());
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
        rows: vec![("n".to_string(), {
            let mut b = minute(60, 0.5, cpus);
            b.mem_total_mib = Some(total);
            b
        })],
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
        rows: vec![("n".to_string(), b)],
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
            rows: vec![("a".to_string(), minute(60, 1.0, 64))],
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
        rows: vec![("b".to_string(), minute(60, 0.5, 4))],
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
    history.add("n", &sample(5), T0 + 50_000);
    // Three taken 5 s apart, received together.
    for _ in 0..3 {
        history.add("n", &sample(5), T0 + 55_000);
    }
    history.close(T0 + 2 * MINUTE_MS + GRACE.as_millis() as u64, GRACE);
    drain(&history, &batches);
    let covered: u64 = minutes(&history, "n", 0, 3)
        .iter()
        .map(|(_, b)| b.cpu.unwrap().ms)
        .sum();
    assert_eq!(covered, 15_000);
}
