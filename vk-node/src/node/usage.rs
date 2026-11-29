//! The heartbeat's usage counters and the inventory's NICs: the host's CPU ticks, pressure
//! stall totals, its job storage's I/O and its device-backed NICs' traffic, read from `/proc`
//! and `/sys`. Rates are the hub's to derive. A family this host cannot read is left out
//! rather than failing the heartbeat.

use std::collections::BTreeSet;
use std::path::Path;

use vk_hub_proto::{
    CpuTicks, DiskCounters, MAX_NICS, MAX_USAGE_DISKS, Nic, NicCounters, Pressure, Usage,
};

const NET: &str = "/sys/class/net";

/// The host's counters now, for the block devices in `disks` (`(major, minor)`). `None`
/// without a boot ID or boot clock: counters that cannot be placed in a boot do not compare.
/// NIC counters are `None` without sysfs, as [`nics`] is: which NICs are device-backed is
/// then unknown.
pub(super) fn usage(disks: &BTreeSet<(u32, u32)>) -> Option<Usage> {
    let boot_id = read("/proc/sys/kernel/random/boot_id")?.trim().to_string();
    if boot_id.is_empty() {
        return None;
    }
    Some(Usage {
        boot_id,
        boottime_ms: boottime_ms()?,
        cpu: read("/proc/stat").and_then(|t| cpu_ticks(&t)),
        pressure: read_pressure(),
        disks: read("/proc/diskstats").map(|t| disk_counters(&t, disks)),
        nics: std::fs::read_dir(NET)
            .is_ok()
            .then(|| read("/proc/net/dev").map(|t| nic_counters(&t, is_device_backed)))
            .flatten(),
    })
}

/// The host's system-wide pressure stall totals; `None` when a PSI file is unreadable.
fn read_pressure() -> Option<Pressure> {
    pressure(
        &read("/proc/pressure/cpu")?,
        &read("/proc/pressure/memory")?,
        &read("/proc/pressure/io")?,
    )
}

/// The device-backed NICs, sorted by name, at most [`MAX_NICS`]; `None` without sysfs.
pub(super) fn nics() -> Option<Vec<Nic>> {
    let mut names: Vec<String> = std::fs::read_dir(NET)
        .ok()?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|name| is_device_backed(name))
        .collect();
    names.sort();
    names.truncate(MAX_NICS);
    Some(
        names
            .into_iter()
            .map(|name| Nic {
                speed_mbps: link_speed(&name),
                name,
            })
            .collect(),
    )
}

/// Whether the interface `name` is backed by a device, physical or virtio: not a bridge, veth,
/// tunnel or loopback.
fn is_device_backed(name: &str) -> bool {
    !name.contains('/') && Path::new(NET).join(name).join("device").exists()
}

/// The link speed in Mb/s; `None` without carrier, or when the driver does not say (`speed`
/// unreadable, `-1` or zero). Some drivers keep the last speed after the link goes down.
fn link_speed(name: &str) -> Option<u32> {
    let dir = Path::new(NET).join(name);
    if read(dir.join("carrier"))?.trim() != "1" {
        return None;
    }
    read(dir.join("speed"))?
        .trim()
        .parse::<i64>()
        .ok()
        .and_then(|s| u32::try_from(s).ok())
        .filter(|&s| s > 0)
}

/// `CLOCK_BOOTTIME` in milliseconds.
fn boottime_ms() -> Option<u64> {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: a successful clock_gettime initializes the timespec; on failure we return before
    // assume_init.
    let ts = unsafe {
        if libc::clock_gettime(libc::CLOCK_BOOTTIME, ts.as_mut_ptr()) != 0 {
            return None;
        }
        ts.assume_init()
    };
    let secs = u64::try_from(ts.tv_sec).ok()?;
    let ms = u64::try_from(ts.tv_nsec).ok()? / 1_000_000;
    secs.checked_mul(1000)?.checked_add(ms)
}

fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// The aggregate `cpu` line of `/proc/stat`. A trailing column an older kernel lacks reads as
/// zero.
fn cpu_ticks(stat: &str) -> Option<CpuTicks> {
    let line = stat.lines().find_map(|l| l.strip_prefix("cpu "))?;
    let f = line
        .split_whitespace()
        .map(|v| v.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    if f.len() < 4 {
        return None;
    }
    let at = |i: usize| f.get(i).copied().unwrap_or(0);
    Some(CpuTicks {
        user: at(0),
        nice: at(1),
        system: at(2),
        idle: at(3),
        iowait: at(4),
        irq: at(5),
        softirq: at(6),
        steal: at(7),
        guest: at(8),
        guest_nice: at(9),
    })
}

/// The `total=` stall times of `/proc/pressure/{cpu,memory,io}`; `None` when one this needs is
/// missing or malformed.
fn pressure(cpu: &str, memory: &str, io: &str) -> Option<Pressure> {
    Some(Pressure {
        cpu_some_us: stall_total(cpu, "some")?,
        memory_some_us: stall_total(memory, "some")?,
        memory_full_us: stall_total(memory, "full")?,
        io_some_us: stall_total(io, "some")?,
        io_full_us: stall_total(io, "full")?,
    })
}

/// `total=` of a pressure file's `kind` line: `some avg10=0.00 avg60=0.00 avg300=0.00 total=0`.
fn stall_total(text: &str, kind: &str) -> Option<u64> {
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix(kind)?.strip_prefix(' '))?;
    line.split_whitespace()
        .find_map(|f| f.strip_prefix("total="))?
        .parse()
        .ok()
}

/// The `/proc/diskstats` lines of the devices in `wanted`, in the file's order, at most
/// [`MAX_USAGE_DISKS`]. Matched on the device number alone: a partition has its own line.
fn disk_counters(diskstats: &str, wanted: &BTreeSet<(u32, u32)>) -> Vec<DiskCounters> {
    diskstats
        .lines()
        .filter_map(|line| {
            // major minor name, then the counters: the same columns in 14-, 18- and 20-field
            // rows
            let f: Vec<&str> = line.split_whitespace().collect();
            let major: u32 = f.first()?.parse().ok()?;
            let minor: u32 = f.get(1)?.parse().ok()?;
            if !wanted.contains(&(major, minor)) {
                return None;
            }
            let at = |i: usize| f.get(i)?.parse::<u64>().ok();
            Some(DiskCounters {
                device: format!("{major}:{minor}"),
                reads: at(3)?,
                read_sectors: at(5)?,
                writes: at(7)?,
                write_sectors: at(9)?,
                io_ms: at(12)?,
            })
        })
        .take(MAX_USAGE_DISKS)
        .collect()
}

/// The `/proc/net/dev` counters of the interfaces `device_backed` accepts, sorted by name, at
/// most [`MAX_NICS`]: the same filter, order and cap as [`nics`].
fn nic_counters(netdev: &str, device_backed: impl Fn(&str) -> bool) -> Vec<NicCounters> {
    let mut nics: Vec<NicCounters> = netdev
        .lines()
        .filter_map(|line| {
            // The two header lines have no `name:`.
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name.is_empty() || !device_backed(name) {
                return None;
            }
            let f: Vec<&str> = rest.split_whitespace().collect();
            let at = |i: usize| f.get(i)?.parse::<u64>().ok();
            Some(NicCounters {
                name: name.to_string(),
                rx_bytes: at(0)?,
                rx_packets: at(1)?,
                rx_errors: at(2)?,
                rx_drops: at(3)?,
                tx_bytes: at(8)?,
                tx_packets: at(9)?,
                tx_errors: at(10)?,
                tx_drops: at(11)?,
            })
        })
        .collect();
    nics.sort_by(|a, b| a.name.cmp(&b.name));
    nics.truncate(MAX_NICS);
    nics
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_ticks_are_the_aggregate_line() {
        let stat = "cpu  10 20 30 40 50 60 70 80 90 100\n\
                    cpu0 1 2 3 4 5 6 7 8 9 10\nctxt 5\n";
        assert_eq!(
            cpu_ticks(stat),
            Some(CpuTicks {
                user: 10,
                nice: 20,
                system: 30,
                idle: 40,
                iowait: 50,
                irq: 60,
                softirq: 70,
                steal: 80,
                guest: 90,
                guest_nice: 100,
            })
        );
        // Trailing columns an older kernel lacks read as zero.
        let old = cpu_ticks("cpu  1 2 3 4 5 6 7\n").unwrap();
        assert_eq!((old.softirq, old.steal, old.guest_nice), (7, 0, 0));
        assert_eq!(cpu_ticks("cpu  1 2 3\n"), None);
        assert_eq!(cpu_ticks("cpu  1 2 x 4\n"), None);
        assert_eq!(cpu_ticks("cpu0 1 2 3 4\n"), None);
    }

    #[test]
    fn pressure_is_each_files_total() {
        let cpu = "some avg10=1.00 avg60=0.50 avg300=0.10 total=111\n\
                   full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        let memory = "some avg10=0.00 avg60=0.00 avg300=0.00 total=222\n\
                      full avg10=0.00 avg60=0.00 avg300=0.00 total=333\n";
        let io = "some avg10=0.00 avg60=0.00 avg300=0.00 total=444\n\
                  full avg10=0.00 avg60=0.00 avg300=0.00 total=555\n";
        assert_eq!(
            pressure(cpu, memory, io),
            Some(Pressure {
                cpu_some_us: 111,
                memory_some_us: 222,
                memory_full_us: 333,
                io_some_us: 444,
                io_full_us: 555,
            })
        );
        // An older kernel's cpu file has no `full` line; only `some` is read.
        let cpu = "some avg10=0.00 avg60=0.00 avg300=0.00 total=7\n";
        assert_eq!(pressure(cpu, memory, io).unwrap().cpu_some_us, 7);
        assert_eq!(pressure(cpu, "", io), None);
    }

    #[test]
    fn disk_counters_are_the_wanted_devices_only() {
        let diskstats = "\
 259       0 nvme0n1 100 1 2000 50 300 2 4000 60 0 70 110 0 0 0 0 0 0
 259       1 nvme0n1p1 10 0 200 5 30 0 400 6 0 7 11 0 0 0 0
   8       0 sda 1 0 8 0 2 0 16 0 0 3 3
   8      17 sdb1 5 0 40 1 6 0 48 1 0 9 2
";
        // Rows of 20, 18 and 14 fields, as kernels since 5.5, since 4.18 and before write them.
        let wanted = BTreeSet::from([(259, 0), (259, 1), (8, 0), (8, 17), (9, 9)]);
        assert_eq!(
            disk_counters(diskstats, &wanted),
            vec![
                DiskCounters {
                    device: "259:0".into(),
                    reads: 100,
                    read_sectors: 2000,
                    writes: 300,
                    write_sectors: 4000,
                    io_ms: 70,
                },
                DiskCounters {
                    device: "259:1".into(),
                    reads: 10,
                    read_sectors: 200,
                    writes: 30,
                    write_sectors: 400,
                    io_ms: 7,
                },
                DiskCounters {
                    device: "8:0".into(),
                    reads: 1,
                    read_sectors: 8,
                    writes: 2,
                    write_sectors: 16,
                    io_ms: 3,
                },
                DiskCounters {
                    device: "8:17".into(),
                    reads: 5,
                    read_sectors: 40,
                    writes: 6,
                    write_sectors: 48,
                    io_ms: 9,
                },
            ]
        );
        assert!(disk_counters(diskstats, &BTreeSet::new()).is_empty());
        let many = (0..40)
            .map(|m| format!("8 {m} sd{m} 1 0 8 0 2 0 16 0 0 3 3\n"))
            .collect::<String>();
        let all = (0..40).map(|m| (8, m)).collect();
        assert_eq!(disk_counters(&many, &all).len(), MAX_USAGE_DISKS);
    }

    #[test]
    fn nic_counters_are_the_device_backed_interfaces() {
        let netdev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0
  eno2: 1000 10 1 2 0 0 0 3 2000 20 4 5 0 0 0 0
  eno1: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0
docker0: 9 9 9 9 0 0 0 0 9 9 9 9 0 0 0 0
";
        let nics = nic_counters(netdev, |n| n.starts_with("eno"));
        assert_eq!(
            nics.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["eno1", "eno2"]
        );
        assert_eq!(
            nics[1],
            NicCounters {
                name: "eno2".into(),
                rx_bytes: 1000,
                rx_packets: 10,
                rx_errors: 1,
                rx_drops: 2,
                tx_bytes: 2000,
                tx_packets: 20,
                tx_errors: 4,
                tx_drops: 5,
            }
        );
        let many = (0..20)
            .map(|i| format!("eth{i:02}: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n"))
            .collect::<String>();
        let kept = nic_counters(&many, |_| true);
        assert_eq!(kept.len(), MAX_NICS);
        assert_eq!(kept[0].name, "eth00");
    }

    /// Any Linux host has a boot ID, a boot clock and a `/proc/stat` CPU line; every other
    /// family may be missing.
    #[test]
    fn this_hosts_usage_reads() {
        let usage = usage(&BTreeSet::new()).unwrap();
        assert!(usage.cpu.is_some());
        assert!(usage.disks.unwrap_or_default().is_empty());
        assert!(usage.nics.unwrap_or_default().len() <= MAX_NICS);
        assert!(nics().unwrap_or_default().len() <= MAX_NICS);
    }
}
