//! Rerunning one test in a child process of its own, and the marker that keeps a child
//! branch from running anywhere else.

use std::path::Path;

/// Coordinates environment changes with child spawns that take this guard. A concurrent
/// environment read during `set_var` is unsafe. Inherited flocks need no serialization
/// because `vk_fs::LockFile` explicitly unlocks them. Recover poison so a panic in one
/// test does not fail later tests.
pub fn env_guard() -> std::sync::MutexGuard<'static, ()> {
    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ENV.lock().unwrap_or_else(|e| e.into_inner())
}

/// Set by [`mark_child`] to `<pid>:<test>`: the process that spawned the child, and
/// the one test the child was spawned to run.
const CHILD_OF: &str = "VK_TEST_CHILD_OF";

/// Mark `cmd` for [`child_marker`]. The caller must pass `--exact` with `name`.
pub fn mark_child<'a>(
    cmd: &'a mut std::process::Command,
    name: &str,
) -> &'a mut std::process::Command {
    cmd.env(CHILD_OF, format!("{}:{name}", std::process::id()))
}

/// Prepare a marked child to run only `name`.
pub fn child_test(name: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", name, "--nocapture"]);
    mark_child(&mut cmd, name);
    cmd
}

/// Return `None` if `var` is unset. Otherwise require the parent PID and exact test
/// filter recorded by [`mark_child`] before returning its value. An inherited marker
/// could lower the shared harness's descriptor limit or trigger real garbage collection.
pub fn child_marker(var: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(var)?;
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // SAFETY: getppid has no preconditions and cannot fail.
    let parent = unsafe { libc::getppid() };
    let of = std::env::var(CHILD_OF).ok();
    assert!(
        marked(args.get(1..).unwrap_or_default(), of.as_deref(), parent),
        "{var} is set, but this is not the child process a test spawned for it \
         ({CHILD_OF}={of:?}, parent pid {parent}, args {args:?}): unset {var}"
    );
    Some(value)
}

/// Check the parent PID and test arguments against the `<pid>:<test>` marker.
fn marked(args: &[std::ffi::OsString], of: Option<&str>, parent: libc::pid_t) -> bool {
    of.and_then(|of| of.split_once(':'))
        .is_some_and(|(pid, name)| pid.parse() == Ok(parent) && runs_only(args, name))
}

/// Check the arguments after the executable for `--exact` and a single filter, `name`.
/// A separate option value counts as another filter.
pub fn runs_only(args: &[std::ffi::OsString], name: &str) -> bool {
    let mut filters = args
        .iter()
        .filter(|a| !a.as_encoded_bytes().starts_with(b"-"));
    args.iter().any(|a| a == "--exact")
        && filters.next().is_some_and(|f| f == name)
        && filters.next().is_none()
}

/// Rerun test `name` in its own process with `XDG_DATA_HOME` under `dir` and `var` set to
/// `dir`, which the child reads with [`child_marker`].
pub fn in_child(name: &str, var: &str, dir: &Path) {
    let _guard = env_guard();
    let output = child_test(name)
        .env(var, dir)
        .env("XDG_DATA_HOME", dir.join("data"))
        .output()
        .unwrap();
    ran_alone(name, &output);
}

/// Rerun `name` in its own process. Returns `false` in the child so it runs the test
/// body. In the parent, returns `true` after the test passes or panics on failure.
///
/// Use this when closing a descriptor must release a lock immediately. A flock belongs
/// to the open file description. Between fork and exec, a sibling test's child can
/// keep the lock alive through its inherited descriptor.
pub fn rerun_alone(name: &str) -> bool {
    const ALONE: &str = "VK_TEST_ALONE";
    if child_marker(ALONE).is_some() {
        return false;
    }
    let output = {
        let _guard = env_guard();
        child_test(name).env(ALONE, "1").output().unwrap()
    };
    ran_alone(name, &output);
    true
}

/// Redirect stdout and stderr to `/dev/full` while `f` runs, then restore both streams.
/// `/dev/full` simulates a full disk by refusing every write.
/// Redirection affects the whole process. Call this only in a child that runs one test
/// ([`rerun_alone`]).
pub fn with_full_output<T>(f: impl FnOnce() -> T) -> T {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    /// Puts the streams back, even if `f` panics.
    struct Saved([(libc::c_int, OwnedFd); 2]);
    impl Drop for Saved {
        fn drop(&mut self) {
            for (fd, saved) in &self.0 {
                // SAFETY: both descriptors are open.
                if unsafe { libc::dup2(saved.as_raw_fd(), *fd) } < 0 {
                    // The rest of the test would run without its output.
                    std::process::abort();
                }
            }
        }
    }
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let saved = Saved([libc::STDOUT_FILENO, libc::STDERR_FILENO].map(|fd| {
        // SAFETY: `fd` is open, and the duplicate is owned here alone.
        unsafe {
            let dup = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
            assert!(dup >= 0, "{}", std::io::Error::last_os_error());
            (fd, OwnedFd::from_raw_fd(dup))
        }
    }));
    for (fd, _) in &saved.0 {
        // SAFETY: both descriptors are open.
        assert!(unsafe { libc::dup2(full.as_raw_fd(), *fd) } >= 0);
    }
    f()
}

/// Require a successful run of one test. A filter matching no tests also exits 0.
pub fn ran_alone(name: &str, output: &std::process::Output) {
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("1 passed"),
        "{name} did not run: {output:?}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A harmless child branch, for [`an_inherited_or_shared_marker_is_refused`].
    #[test]
    fn marker_probe() {
        if child_marker("VK_TEST_MARKER_PROBE").is_some() {
            println!("probed");
        }
    }

    #[test]
    fn a_marked_child_runs_its_one_test_only() {
        let args = |a: &[&str]| {
            a.iter()
                .map(Into::into)
                .collect::<Vec<std::ffi::OsString>>()
        };
        let of = Some("7:m::t");
        assert!(marked(&args(&["--exact", "m::t", "--nocapture"]), of, 7));
        assert!(
            !marked(&args(&["--exact", "m::t"]), of, 8),
            "another parent"
        );
        assert!(!marked(&args(&["--exact", "m::t"]), None, 7), "no stamp");
        assert!(!marked(&args(&["m::t"]), of, 7), "a prefix filter");
        assert!(
            !marked(&args(&["--exact", "m::t", "m::u"]), of, 7),
            "a second filter"
        );
        assert!(!marked(&args(&["--exact", "m::u"]), of, 7), "another test");
        assert!(!marked(&args(&["--exact", "m::t", "--skip", "m"]), of, 7));
    }

    #[test]
    fn an_inherited_or_shared_marker_is_refused() {
        const PROBE: &str = "marker::tests::marker_probe";
        let _guard = env_guard();
        let output = child_test(PROBE)
            .env("VK_TEST_MARKER_PROBE", "1")
            .output()
            .unwrap();
        ran_alone(PROBE, &output);
        assert!(String::from_utf8_lossy(&output.stdout).contains("probed"));
        let refused = |output: std::process::Output| {
            assert!(!output.status.success(), "{output:?}");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(!stdout.contains("probed"), "{output:?}");
            // The panic message, on stderr under `--nocapture`.
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("VK_TEST_MARKER_PROBE is set, but"),
                "{output:?}"
            );
        };
        refused(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", PROBE, "--nocapture"])
                .env("VK_TEST_MARKER_PROBE", "1")
                .env_remove(CHILD_OF)
                .output()
                .unwrap(),
        );
        refused(
            child_test(PROBE)
                .arg("marker::tests::a_marked_child_runs_its_one_test_only")
                .env("VK_TEST_MARKER_PROBE", "1")
                .output()
                .unwrap(),
        );
    }
}
