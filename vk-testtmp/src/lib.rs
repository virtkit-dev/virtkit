//! Private test fixtures under the system temp directory. Scoped fixtures are removed on
//! drop. The process cleans up its scratch directory on normal exit, even after test failures.

use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Create the process's private directory on first use. mkdtemp(3) avoids PID-reuse collisions.
pub fn root() -> &'static Path {
    ROOT.get_or_init(|| {
        let template = std::env::temp_dir().join("vk-test-XXXXXX");
        let mut template = std::ffi::CString::new(template.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        // SAFETY: `template` is a NUL-terminated buffer mkdtemp rewrites in place.
        let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        assert!(
            !made.is_null(),
            "mkdtemp: {}",
            std::io::Error::last_os_error()
        );
        template.pop();
        let dir = PathBuf::from(std::ffi::OsString::from_vec(template));
        // SAFETY: atexit(3) only records the function, which takes no arguments.
        if unsafe { libc::atexit(remove_root) } != 0 {
            let _ = std::fs::remove_dir(&dir); // just made, still empty
            panic!("atexit: cannot register the removal of {}", dir.display());
        }
        dir
    })
}

extern "C" fn remove_root() {
    use std::io::Write as _;
    if let Some(dir) = ROOT.get()
        && let Err(err) = std::fs::remove_dir_all(dir)
    {
        // Not eprintln!: a panic cannot unwind out of this callback.
        let _ = writeln!(std::io::stderr(), "cannot remove {}: {err}", dir.display());
    }
}

/// Create `path` and any missing parents. Request mode `0755` so even umask `0002` leaves
/// group write access off. The code under test can reject group-writable directories.
pub fn create_dir_all(path: impl AsRef<Path>) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
}

/// Remove this path and its contents on drop.
#[derive(Debug)]
pub struct Scratch(PathBuf);

impl Scratch {
    /// Create an empty directory under [`root`] with mode `0755` subject to the umask.
    /// Panics if the name already exists.
    pub fn dir(name: impl AsRef<Path>) -> Scratch {
        // Create the guard only after creation succeeds so a collision leaves the existing tree alone.
        let dir = root().join(name);
        std::fs::DirBuilder::new().mode(0o755).create(&dir).unwrap();
        Scratch(dir)
    }

    /// Guard a path under [`root`] that the test will create.
    pub fn path(name: impl AsRef<Path>) -> Scratch {
        Scratch(root().join(name))
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // The exit handler retries cleanup of anything left under the root.
        match std::fs::symlink_metadata(&self.0) {
            Ok(meta) if meta.is_dir() => {
                let _ = std::fs::remove_dir_all(&self.0);
            }
            Ok(_) => {
                let _ = std::fs::remove_file(&self.0);
            }
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_already_taken_leaves_the_other_tree_alone() {
        let first = Scratch::dir("taken");
        std::fs::write(first.join("sentinel"), b"").unwrap();
        assert!(std::panic::catch_unwind(|| Scratch::dir("taken")).is_err());
        assert!(first.join("sentinel").exists());
    }

    #[test]
    fn only_the_owner_can_write_the_directories() {
        // The umask applies to the whole process, so run this test in a process of its own.
        if vk_testchild::rerun_alone("tests::only_the_owner_can_write_the_directories") {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: umask only replaces this process's file mode creation mask.
        unsafe { libc::umask(0o002) };
        let dir = Scratch::dir("modes");
        create_dir_all(dir.join("a/b")).unwrap();
        for made in [dir.to_path_buf(), dir.join("a"), dir.join("a/b")] {
            let mode = std::fs::metadata(&made).unwrap().permissions().mode();
            assert_eq!(mode & 0o022, 0, "{}", made.display());
        }
    }
}
