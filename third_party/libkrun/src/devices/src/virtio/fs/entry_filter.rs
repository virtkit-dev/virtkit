// Hiding entries of a read-only share from the guest (local patch, see VENDOR.md).

use std::collections::HashMap;
use std::ffi::OsStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::fuse;

/// Whether the guest sees an entry, given its path relative to the root of the share and whether
/// it is a directory. The share asks about a path only when it shows the parent directory.
pub type EntryFilter = Arc<dyn Fn(&Path, bool) -> bool + Send + Sync>;

/// An [`EntryFilter`], with the paths of the directories that the guest has looked up: requests
/// name a directory by its inode.
pub(super) struct Filtered {
    shows: EntryFilter,
    dirs: Mutex<HashMap<u64, Dir>>,
}

struct Dir {
    path: PathBuf,
    /// The lookups that the guest has not forgotten yet.
    lookups: u64,
}

impl Filtered {
    pub(super) fn new(shows: EntryFilter) -> Self {
        Filtered {
            shows,
            dirs: Mutex::default(),
        }
    }

    /// The path of the directory `inode`, or `None` if the guest does not hold it.
    pub(super) fn dir(&self, inode: u64) -> Option<PathBuf> {
        if inode == fuse::ROOT_ID {
            return Some(PathBuf::new());
        }
        self.dirs
            .lock()
            .unwrap()
            .get(&inode)
            .map(|d| d.path.clone())
    }

    pub(super) fn shows(&self, path: &Path, is_dir: bool) -> bool {
        (self.shows)(path, is_dir)
    }

    /// Count a lookup of the directory `inode`, found at `path`.
    pub(super) fn looked_up(&self, inode: u64, path: PathBuf) {
        let mut dirs = self.dirs.lock().unwrap();
        let lookups = dirs.get(&inode).map_or(0, |d| d.lookups) + 1;
        // The host may have renamed the directory since the last lookup.
        dirs.insert(inode, Dir { path, lookups });
    }

    /// The guest holds no directory any more.
    pub(super) fn forget_all(&self) {
        self.dirs.lock().unwrap().clear();
    }

    pub(super) fn forget(&self, inode: u64, count: u64) {
        let mut dirs = self.dirs.lock().unwrap();
        if let Some(dir) = dirs.get_mut(&inode) {
            dir.lookups = dir.lookups.saturating_sub(count);
            if dir.lookups == 0 {
                dirs.remove(&inode);
            }
        }
    }
}

#[cfg(unix)]
pub(super) fn child(dir: &Path, name: &[u8]) -> PathBuf {
    dir.join(OsStr::from_bytes(name))
}

#[cfg(not(unix))]
pub(super) fn child(dir: &Path, name: &[u8]) -> PathBuf {
    dir.join(OsStr::new(&*String::from_utf8_lossy(name)))
}
