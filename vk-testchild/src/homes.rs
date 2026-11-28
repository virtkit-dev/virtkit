//! XDG homes of a test's own.

use std::path::{Path, PathBuf};

use crate::env_guard;

/// Points `XDG_STATE_HOME`, `XDG_DATA_HOME` and `XDG_CACHE_HOME` at directories of the test's
/// own, so what resolves under them is empty and private. Holds [`env_guard`] until the
/// original environment has been restored, and removes the directories after.
pub struct Homes {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    // Dropped after `drop` has put the variables back: the directory, then the guard.
    dir: Dir,
    _env: std::sync::MutexGuard<'static, ()>,
}

/// A directory removed on drop.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Homes {
    /// Homes under a fresh directory named for `tag`. The tag is not unique across modules,
    /// and tests in one binary share a pid, so a counter keeps two of them apart.
    pub fn new(tag: &str) -> Homes {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let env = env_guard();
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("vk-homes-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = Dir(dir);
        let vars = ["XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"];
        let saved = vars.map(|v| (v, std::env::var_os(v))).to_vec();
        for v in vars {
            // SAFETY: serialized by env_guard, put back on drop.
            unsafe { std::env::set_var(v, dir.0.join(v)) };
        }
        Homes {
            saved,
            dir,
            _env: env,
        }
    }

    /// The directory the homes are under, each named for its variable.
    pub fn dir(&self) -> &Path {
        &self.dir.0
    }
}

impl Drop for Homes {
    fn drop(&mut self) {
        for (v, val) in &self.saved {
            // SAFETY: still under env_guard, which is released after this.
            match val {
                Some(val) => unsafe { std::env::set_var(v, val) },
                None => unsafe { std::env::remove_var(v) },
            }
        }
    }
}
