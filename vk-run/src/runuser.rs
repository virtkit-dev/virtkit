//! virtio-fs ID maps let the guest's run user write to a share as its host owner.

use std::path::Path;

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

/// Limit reads of `/etc/passwd` and `/etc/group` from user-supplied images.
/// Each file is typically a few KiB.
const MAX_ACCOUNT_FILE_BYTES: u64 = 4 << 20;

/// Resolve Docker `User` forms `name`, `uid`, `name:group` and `uid:gid`. Either part
/// can be a name. A numeric uid doubles as the default gid. A named user takes both ids
/// from `/etc/passwd`. An explicit group overrides the gid by number or `/etc/group`
/// lookup. Both files are read from `rootfs` (raw ext4 or qcow2) without mounting it.
///
/// Return `None` for an empty string, bare `root` or `0` (uid 0 already writes as the
/// host user), or a failed lookup. Never guess an id.
pub fn guest_run_user_ids(user: &str, rootfs: &Path) -> Option<(u32, u32)> {
    let user = user.trim();
    if user.is_empty() || user == "root" || user == "0" {
        return None;
    }
    let (user_part, group_part) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };
    let read_rootfs = |path: &str| -> Option<Vec<u8>> {
        vk_disk::ext4_read::Ext4Reader::open(rootfs)
            .ok()?
            .read_file(path, MAX_ACCOUNT_FILE_BYTES)
            .ok()
    };
    let (uid, mut gid) = match user_part.parse::<u32>() {
        Ok(uid) => (uid, uid),
        Err(_) => passwd_lookup(&read_rootfs("/etc/passwd")?, user_part)?,
    };
    if let Some(group) = group_part {
        gid = match group.parse::<u32>() {
            Ok(g) => g,
            Err(_) => group_lookup(&read_rootfs("/etc/group")?, group)?,
        };
    }
    Some((uid, gid))
}

/// Map the guest run user's uid and gid 1:1 to the host `owner`'s ids over virtio-fs.
/// When [`guest_run_user_ids`] returns `None`, both maps are empty and the guest sees
/// the original host ownership.
pub fn share_id_maps(
    run_user: &str,
    rootfs: &Path,
    owner: (u32, u32),
) -> (Vec<String>, Vec<String>) {
    match guest_run_user_ids(run_user, rootfs) {
        Some((guid, ggid)) => (
            vec![format!("map:{guid}:{}:1", owner.0)],
            vec![format!("map:{ggid}:{}:1", owner.1)],
        ),
        None => (Vec::new(), Vec::new()),
    }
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
    fn run_user_ids_numeric_and_root_branches() {
        let no_rootfs = Path::new("/nonexistent/runner.ext4");
        assert_eq!(guest_run_user_ids("1000", no_rootfs), Some((1000, 1000)));
        assert_eq!(
            guest_run_user_ids("1000:2000", no_rootfs),
            Some((1000, 2000))
        );
        assert_eq!(guest_run_user_ids("", no_rootfs), None);
        assert_eq!(guest_run_user_ids("root", no_rootfs), None);
        assert_eq!(guest_run_user_ids("0", no_rootfs), None);
        // Without a readable rootfs, a user or group name yields no map. Never map
        // every guest user to the host owner.
        assert_eq!(guest_run_user_ids("dev", no_rootfs), None);
        assert_eq!(guest_run_user_ids("1000:staff", no_rootfs), None);
        assert_eq!(guest_run_user_ids("dev:2000", no_rootfs), None);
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

        // Plain name → uid + primary gid from /etc/passwd.
        assert_eq!(guest_run_user_ids("dev", &img), Some((1000, 1001)));
        // uid:group-name → uid kept, gid resolved from /etc/group.
        assert_eq!(guest_run_user_ids("1000:staff", &img), Some((1000, 50)));
        // name:group-name → both halves resolved.
        assert_eq!(guest_run_user_ids("dev:staff", &img), Some((1000, 50)));
        // Unknown name → no map.
        assert_eq!(guest_run_user_ids("nobody", &img), None);
    }

    #[test]
    fn share_id_maps_direction_and_no_map() {
        let no_rootfs = Path::new("/nonexistent/runner.ext4");
        // Both 1:1 maps must put the guest id first and the host owner's id second.
        assert_eq!(
            share_id_maps("1000:2000", no_rootfs, (5000, 6000)),
            (
                vec!["map:1000:5000:1".to_string()],
                vec!["map:2000:6000:1".to_string()],
            )
        );
        // Bare `root` and an unresolved name both preserve host ownership.
        assert_eq!(
            share_id_maps("root", no_rootfs, (5000, 6000)),
            (Vec::new(), Vec::new())
        );
        assert_eq!(
            share_id_maps("dev", no_rootfs, (5000, 6000)),
            (Vec::new(), Vec::new())
        );
    }
}
