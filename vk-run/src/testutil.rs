//! The fixtures the tests of the runs, the VM registry and `vk dev` share: a scratch directory
//! that removes itself, isolated VM lookups, and a stand-in for a registered VM's `vk run`.

use std::path::{Path, PathBuf};

pub struct TmpDir(pub PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// A directory of this test's own: the tag is not unique across modules (two of them
/// use `"cache"`), and tests in one binary share a pid, so a counter keeps two of them
/// from working in — and dropping — the same directory.
pub fn scratch(tag: &str) -> TmpDir {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vk-dev-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TmpDir(dir)
}

pub use vk_testchild::{
    child_marker, child_test, env_guard, in_child, mark_child, ran_alone, rerun_alone, runs_only,
};

/// Isolates VM lookups with an empty name index and registry: [`vk_testchild::Homes`],
/// which can name a state dir in that index.
pub struct Homes(vk_testchild::Homes);

impl Homes {
    pub fn new(tag: &str) -> Homes {
        Homes(vk_testchild::Homes::new(tag))
    }

    pub fn dir(&self) -> &Path {
        self.0.dir()
    }

    /// Name `state` `name` in this index.
    pub fn name(&self, state: &Path, name: &str) {
        crate::names::Index::open()
            .unwrap()
            .claim_exact(state, name)
            .unwrap();
    }
}

/// Stand-in for a registered VM's `vk run`, keeping stop signals out of the test process.
/// Its process group is killed on drop or test process death.
pub struct StandIn(vk_testchild::Kept);

impl StandIn {
    pub fn spawn() -> Self {
        Self(vk_testchild::Kept::spawn(
            std::process::Command::new("sleep").arg("600"),
        ))
    }

    /// A stand-in holding `dir`'s lock for as long as it runs; one that `ignores_term`
    /// outlasts any stop.
    pub fn locking(dir: &Path, ignores_term: bool) -> Self {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::CommandExt;
        let dir = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("600");
        // SAFETY: only `signal`, `open` and `flock` run between fork and exec, all
        // async-signal-safe. The descriptor is left open across the exec, so the lock lasts
        // as long as the `sleep`; an ignored signal stays ignored across it, so the stand-in
        // ignores a stop from the moment it exists.
        unsafe {
            cmd.pre_exec(move || {
                if ignores_term && libc::signal(libc::SIGTERM, libc::SIG_IGN) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
                let fd = libc::open(dir.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
                if fd < 0 || libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Self(vk_testchild::Kept::spawn(&mut cmd))
    }

    pub fn id(&self) -> u32 {
        self.0.id()
    }

    /// How it exited, once it has.
    pub fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.0.try_wait().unwrap()
    }

    pub fn alive(&mut self) -> bool {
        self.try_wait().is_none()
    }

    /// SIGKILL it, as a test ends one that ignores its stop.
    pub fn kill(&mut self) {
        self.0.kill().unwrap();
    }
}

/// Have a child lock the open directory `dir`, wait for it to exit and return its pid.
/// As with `--detach`, the surviving process keeps the lock through the shared open file
/// description while `/proc/locks` still names the process that took it.
pub fn lock_from_exited_child(dir: &std::fs::File) -> i32 {
    use std::os::unix::io::AsRawFd;
    use std::os::unix::process::CommandExt;
    let fd = dir.as_raw_fd();
    let mut cmd = std::process::Command::new("true");
    // SAFETY: only `flock`, async-signal-safe, runs between fork and exec, on a descriptor
    // the child inherited and the exec closes again.
    unsafe {
        cmd.pre_exec(move || {
            if libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let pid = i32::try_from(child.id()).unwrap();
    assert!(child.wait().unwrap().success());
    pid
}
