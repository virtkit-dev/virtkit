//! The guest run user and its virtio-fs id maps.
//!
//! Without `CAP_SETUID` or `CAP_SETGID`, the VMM rejects file creation if the corresponding
//! guest id is nonzero and differs from the host user's. An image with `USER 1000` may
//! therefore read a bind but fail to create files in it.
//!
//! The 1:1 uid and gid maps let the run user create files as the host user.
//! The reverse maps give the run user ownership of host-owned files for guest
//! permission checks. Other ids pass through unchanged. A guest process with
//! the host user's ids still passes the VMM's checks and sees the run user as owner.

use std::path::Path;

/// A share's virtio-fs uid and gid maps (`map:guest:host:1` entries); empty is no map.
pub type IdMaps = (Vec<String>, Vec<String>);

/// Resolve a `name`'s uid and primary gid from a `/etc/passwd` blob
/// (`name:passwd:uid:gid:…` per line). A non-UTF-8 line, or a name-matching line whose uid/gid
/// fields are absent or unparseable, is skipped and the scan continues. None if none resolves.
fn passwd_lookup(passwd: &[u8], name: &str) -> Option<(u32, u32)> {
    for line in passwd.split(|&b| b == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let f: Vec<&str> = line.split(':').collect();
        if f.first() == Some(&name)
            && let (Some(uid), Some(gid)) = (f.get(2), f.get(3))
            && let (Ok(uid), Ok(gid)) = (uid.parse(), gid.parse())
        {
            return Some((uid, gid));
        }
    }
    None
}

/// Resolve a `name`'s gid from an `/etc/group` blob (`name:passwd:gid:…` per line). Lines are
/// skipped on non-UTF-8 or an unparseable gid, like `passwd_lookup`. None if none resolves.
fn group_lookup(group: &[u8], name: &str) -> Option<u32> {
    for line in group.split(|&b| b == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let f: Vec<&str> = line.split(':').collect();
        if f.first() == Some(&name)
            && let Some(gid) = f.get(2)
            && let Ok(gid) = gid.parse()
        {
            return Some(gid);
        }
    }
    None
}

/// The primary gid of `uid` from an `/etc/passwd` blob; None if no line resolves.
fn passwd_gid_of_uid(passwd: &[u8], uid: u32) -> Option<u32> {
    passwd.split(|&b| b == b'\n').find_map(|line| {
        let f: Vec<&str> = std::str::from_utf8(line).ok()?.split(':').collect();
        if f.get(2)?.parse::<u32>().ok()? != uid {
            return None;
        }
        f.get(3)?.parse().ok()
    })
}

/// Limit reads of `/etc/passwd` and `/etc/group` from user-supplied images.
/// Each file is typically a few KiB.
const MAX_ACCOUNT_FILE_BYTES: u64 = 4 << 20;

/// Resolve a Docker `User` (`name`, `uid`, `name:group`, `uid:gid` or mixed forms) for
/// a share. Read names from `/etc/passwd` and `/etc/group` without mounting `rootfs`
/// (raw ext4 or qcow2). Like the guest agent and `docker run --user <uid>`, a bare uid
/// takes its passwd entry's primary gid or 0 if absent. An explicit `:group` overrides it.
///
/// An empty user or uid 0 needs no uid map and returns `Ok(None)` regardless of group.
/// `Err` identifies the failed lookup or unreadable image without guessing an id.
pub fn guest_run_user_ids(user: &str, rootfs: Option<&Path>) -> Result<Option<(u32, u32)>, String> {
    let (user_part, group_part) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };
    if user_part.is_empty() || user_part == "root" || user_part.parse::<u32>() == Ok(0) {
        return Ok(None);
    }
    // Opened at most once, and only when a lookup needs it. A file the image lacks is `None`.
    let mut reader = None;
    let mut read_rootfs = |path: &str| -> Result<Option<Vec<u8>>, String> {
        let rootfs = rootfs.ok_or("the image's root filesystem cannot be read here")?;
        let r = match &mut reader {
            Some(r) => r,
            None => reader.insert(
                vk_disk::ext4_read::Ext4Reader::open(rootfs)
                    .map_err(|e| format!("cannot read {}: {e:#}", rootfs.display()))?,
            ),
        };
        let unreadable = |e: anyhow::Error| format!("cannot read the image's {path}: {e:#}");
        if r.lookup_followed(path).map_err(unreadable)?.is_none() {
            return Ok(None);
        }
        r.read_file(path, MAX_ACCOUNT_FILE_BYTES)
            .map(Some)
            .map_err(unreadable)
    };
    let (uid, passwd_gid) = match user_part.parse::<u32>() {
        Ok(uid) => (uid, None),
        Err(_) => {
            let (uid, gid) = read_rootfs("/etc/passwd")?
                .and_then(|p| passwd_lookup(&p, user_part))
                .ok_or_else(|| format!("user {user_part:?} is not in the image's /etc/passwd"))?;
            if uid == 0 {
                return Ok(None);
            }
            (uid, Some(gid))
        }
    };
    let gid = match (group_part, passwd_gid) {
        (Some(group), _) => match group.parse::<u32>() {
            Ok(g) => g,
            Err(_) => read_rootfs("/etc/group")?
                .and_then(|g| group_lookup(&g, group))
                .ok_or_else(|| format!("group {group:?} is not in the image's /etc/group"))?,
        },
        (None, Some(gid)) => gid,
        (None, None) => read_rootfs("/etc/passwd")?
            .and_then(|p| passwd_gid_of_uid(&p, uid))
            .unwrap_or(0),
    };
    Ok(Some((uid, gid)))
}

/// A nonzero numeric uid needs no image lookup.
fn numeric_uid(user: &str) -> Option<u32> {
    let uid = user.split(':').next()?.parse::<u32>().ok()?;
    (uid != 0).then_some(uid)
}

/// Map the guest run user's uid and gid 1:1 to the host `owner`'s. The VMM accepts each
/// id unchanged if it is 0 or matches the owner's. `None` (root or unresolved) leaves both
/// unmapped, so the guest sees the host's ownership.
pub fn share_id_maps(ids: Option<(u32, u32)>, owner: (u32, u32)) -> IdMaps {
    let axis = |guest: u32, host: u32| {
        if guest != 0 && guest != host {
            vec![format!("map:{guest}:{host}:1")]
        } else {
            Vec::new()
        }
    };
    match ids {
        Some((uid, gid)) => (axis(uid, owner.0), axis(gid, owner.1)),
        None => (Vec::new(), Vec::new()),
    }
}

/// Map the run user to the host user on `vk run` and compose directory binds and `--workdir`.
/// A privileged VMM creates files as each guest user, as Docker does, and needs no maps.
/// With `--ram`, `rootfs` is `None` and names cannot resolve. Warn on lookup failures
/// because the VMM may refuse file creation.
pub fn bind_id_maps(run_user: &str, rootfs: Option<&Path>) -> IdMaps {
    let status = std::fs::read_to_string("/proc/self/status").ok();
    // SAFETY: geteuid, getuid and getgid always succeed.
    if vmm_switches_ids(status.as_deref(), unsafe { libc::geteuid() }) {
        return (Vec::new(), Vec::new());
    }
    // SAFETY: as above.
    let host = unsafe { (libc::getuid(), libc::getgid()) };
    match guest_run_user_ids(run_user, rootfs) {
        Ok(ids) => share_id_maps(ids, host),
        // Keep the numeric uid map. Without CAP_SETGID, only gid 0 or the host gid passes.
        Err(e) => match numeric_uid(run_user) {
            Some(uid) => {
                eprintln!(
                    "virtkit: warning: the group of run user {run_user:?} is unknown ({e}); its \
                     writes to shared directories may be refused unless that group is 0 or {}: \
                     set it as user {uid}:<gid>",
                    host.1
                );
                (share_id_maps(Some((uid, 0)), host).0, Vec::new())
            }
            None => {
                eprintln!(
                    "virtkit: warning: run user {run_user:?} does not resolve ({e}); its \
                     writes to shared directories may be refused"
                );
                (Vec::new(), Vec::new())
            }
        },
    }
}

/// `CAP_SETGID` (6) and `CAP_SETUID` (7), the capabilities the VMM's virtio-fs server checks.
const SET_IDS: u64 = (1 << 6) | (1 << 7);

/// Check both [`SET_IDS`] in `/proc/self/status` (`CapEff`). The VMM re-execs this binary
/// and is expected to retain capabilities from root, the file or the ambient set.
/// If `CapEff` is unavailable, assume only root can switch ids.
fn vmm_switches_ids(status: Option<&str>, euid: u32) -> bool {
    match status.and_then(parse_cap_eff) {
        Some(caps) => caps & SET_IDS == SET_IDS,
        None => euid == 0,
    }
}

fn parse_cap_eff(status: &str) -> Option<u64> {
    let hex = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    u64::from_str_radix(hex.trim(), 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_lookup_resolves_uid_and_primary_gid() {
        let passwd = b"root:x:0:0:root:/root:/bin/sh\ndev:x:1000:1001:dev:/home/dev:/bin/bash\n";
        assert_eq!(passwd_lookup(passwd, "dev"), Some((1000, 1001)));
        assert_eq!(passwd_lookup(passwd, "root"), Some((0, 0)));
        assert_eq!(passwd_lookup(passwd, "nobody"), None);
        // A bad uid must not hide a later valid entry for the same name.
        let dup = b"dev:x:bogus:1001:::\ndev:x:1000:1001:::\n";
        assert_eq!(passwd_lookup(dup, "dev"), Some((1000, 1001)));
    }

    #[test]
    fn group_lookup_resolves_gid() {
        let group = b"root:x:0:\nstaff:x:50:dev\ndev:x:1001:\n";
        assert_eq!(group_lookup(group, "staff"), Some(50));
        assert_eq!(group_lookup(group, "dev"), Some(1001));
        assert_eq!(group_lookup(group, "nogroup"), None);
    }

    #[test]
    fn passwd_gid_of_uid_resolves_primary_gid() {
        let passwd = b"root:x:0:0:::\nbad:x:x:5:::\ndev:x:1000:100:::\n";
        assert_eq!(passwd_gid_of_uid(passwd, 1000), Some(100));
        assert_eq!(passwd_gid_of_uid(passwd, 0), Some(0));
        assert_eq!(passwd_gid_of_uid(passwd, 2000), None);
    }

    #[test]
    fn run_user_ids_numeric_and_root_branches() {
        let ids = |user| guest_run_user_ids(user, None);
        // A numeric uid:gid needs no image.
        assert_eq!(ids("1000:2000"), Ok(Some((1000, 2000))));
        // Root needs no image, regardless of group.
        for root in ["", "root", "0", "0:0", "0:1000", "root:staff"] {
            assert_eq!(ids(root), Ok(None), "{root:?}");
        }
        // Names and a bare uid's primary gid require an image lookup.
        for user in ["1000", "dev", "1000:staff", "dev:2000"] {
            assert!(ids(user).is_err(), "{user:?}");
        }
        let unreadable = Some(Path::new("/nonexistent/rootfs.ext4"));
        assert!(guest_run_user_ids("1000", unreadable).is_err());
        assert!(guest_run_user_ids("dev", unreadable).is_err());
        // A failed group lookup leaves a nonzero numeric uid usable.
        assert_eq!(numeric_uid("1000:staff"), Some(1000));
        assert_eq!(numeric_uid("0"), None);
        assert_eq!(numeric_uid("dev"), None);
    }

    #[test]
    fn run_user_ids_resolves_names_against_a_real_rootfs() {
        // A throwaway ext4 image carrying just /etc/passwd and /etc/group.
        let dir = crate::testtmp::Scratch::dir("vk-runuser-ids");
        let src = dir.join("src");
        std::fs::create_dir_all(src.join("etc")).unwrap();
        std::fs::write(
            src.join("etc/passwd"),
            b"root:x:0:0:root:/root:/bin/sh\ndev:x:1000:1001:dev:/home/dev:/bin/bash\n",
        )
        .unwrap();
        std::fs::write(src.join("etc/group"), b"dev:x:1001:\nstaff:x:50:dev\n").unwrap();
        let img = dir.join("rootfs.ext4");
        crate::ext4::build_from_dir(&src, &img).unwrap();
        let ids = |user| guest_run_user_ids(user, Some(&img));

        // Plain name → uid + primary gid from /etc/passwd.
        assert_eq!(ids("dev"), Ok(Some((1000, 1001))));
        // Numeric uid → its passwd entry's primary gid.
        assert_eq!(ids("1000"), Ok(Some((1000, 1001))));
        // uid:group-name → uid kept, gid resolved from /etc/group.
        assert_eq!(ids("1000:staff"), Ok(Some((1000, 50))));
        // name:group-name → both halves resolved.
        assert_eq!(ids("dev:staff"), Ok(Some((1000, 50))));
        // root by name, with a group → still root.
        assert_eq!(ids("root:staff"), Ok(None));
        // A uid the image does not list → gid 0, as the guest agent runs it.
        assert_eq!(ids("2000"), Ok(Some((2000, 0))));
        // Unknown user or group → an error naming it.
        assert!(ids("nobody").unwrap_err().contains("nobody"));
        assert!(ids("dev:nogroup").unwrap_err().contains("nogroup"));
    }

    #[test]
    fn share_id_maps_direction_and_no_map() {
        // Both 1:1 maps must list the guest id before the owner's.
        assert_eq!(
            share_id_maps(Some((1000, 2000)), (5000, 6000)),
            (
                vec!["map:1000:5000:1".to_string()],
                vec!["map:2000:6000:1".to_string()],
            )
        );
        // Root or an unresolved user keeps the original host ownership.
        assert_eq!(share_id_maps(None, (5000, 6000)), (Vec::new(), Vec::new()));
        // Matching ids and gid 0 need no map.
        assert_eq!(
            share_id_maps(Some((1000, 1000)), (1000, 1000)),
            (Vec::new(), Vec::new())
        );
        assert_eq!(
            share_id_maps(Some((1000, 0)), (5000, 6000)),
            (vec!["map:1000:5000:1".to_string()], Vec::new())
        );
    }

    #[test]
    fn vmm_switches_ids_from_caps_else_root() {
        let with = |caps: &str| format!("Name:\tvk\nCapEff:\t{caps}\n");
        assert!(vmm_switches_ids(Some(&with("00000000000000c0")), 1000));
        assert!(vmm_switches_ids(Some(&with("000001ffffffffff")), 0));
        // Even root needs both capabilities.
        assert!(!vmm_switches_ids(Some(&with("0000000000000080")), 1000));
        assert!(!vmm_switches_ids(Some(&with("0000000000000000")), 0));
        // Without CapEff, assume only root has both.
        assert!(vmm_switches_ids(None, 0));
        assert!(!vmm_switches_ids(None, 1000));
        assert!(!vmm_switches_ids(Some("Name:\tvk\n"), 1000));
    }
}
