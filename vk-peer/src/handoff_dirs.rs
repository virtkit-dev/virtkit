//! Handing open directories to the next binary, beside the sockets of [`crate::handoff`]: the
//! release works in the directories the program had open, whatever their paths name by the time
//! it starts.
//!
//! - The program registers each directory in a [`Passing`], with the path its configuration
//!   gives it. A release executed in its place inherits them while [`Passing::inheritable`]
//!   says so; one started beside it, by being named in what
//!   [`spawn_with`](crate::update::spawn_with) keeps.
//! - The release takes what [`ENV`] names as it starts ([`Inherited::from_env`]): a directory
//!   inherited, and the one its entry identifies, is used in place of the path it was
//!   configured under ([`Inherited::take`]), and is close-on-exec again.
//!
//! [`ENV`] ends with the version of its format, so a release that names it reads it: one that
//! does not opens its directories by their paths, and is not handed any.

use std::ffi::OsString;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use vk_fs::{Dir, Named};

use crate::handoff::{inherited, set_cloexec, valid_name};

/// The environment variable naming the directories handed over: `name=fd:dev:ino:path`,
/// comma-separated, the path in hex.
pub const ENV: &str = "VK_HANDED_DIRS_1";

/// The most directories handed over.
const MAX_DIRS: usize = 16;

/// The directories a program hands over, each as a name and the path it is configured under,
/// which [`Dir::shown`] is.
#[derive(Default)]
pub struct Passing {
    dirs: Vec<(String, Arc<Dir>)>,
}

impl Passing {
    /// Hand over `dir` as `name`.
    pub fn add(&mut self, name: &str, dir: Arc<Dir>) -> Result<()> {
        if !valid_name(name) || self.dirs.iter().any(|(n, _)| n == name) {
            bail!("{name:?} cannot name a directory handed over");
        }
        if self.dirs.len() >= MAX_DIRS {
            bail!("at most {MAX_DIRS} directories are handed over");
        }
        self.dirs.push((name.to_string(), dir));
        Ok(())
    }

    /// The directories, in the order added.
    pub fn dirs(&self) -> impl Iterator<Item = &Arc<Dir>> {
        self.dirs.iter().map(|(_, d)| d)
    }

    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty()
    }

    /// The environment entry naming them, for the release.
    pub fn env(&self) -> Result<(OsString, OsString)> {
        let mut entries = Vec::new();
        for (name, dir) in &self.dirs {
            let shown = dir.shown();
            let st = (dir.stat()).with_context(|| format!("looking at {}", shown.display()))?;
            entries.push(format!(
                "{name}={}:{}:{}:{}",
                dir.as_raw_fd(),
                st.dev,
                st.ino,
                vk_hub_proto::to_hex(shown.as_os_str().as_bytes())
            ));
        }
        Ok((ENV.into(), entries.join(",").into()))
    }

    /// Their descriptors, for [`spawn_with`](crate::update::spawn_with) to keep.
    pub fn fds(&self) -> Vec<RawFd> {
        self.dirs.iter().map(|(_, d)| d.as_raw_fd()).collect()
    }

    /// Make them survive an `exec` until the [`Inheritable`] drops, for when it failed.
    /// Meanwhile any child the program starts inherits them too: hold it only around the exec.
    pub fn inheritable(&self) -> Result<Inheritable<'_>> {
        let made = Inheritable(self);
        for (name, dir) in &self.dirs {
            set_cloexec(dir.as_raw_fd(), false)
                .with_context(|| format!("handing the {name} directory over"))?;
        }
        Ok(made)
    }
}

/// Directories ready to survive an `exec`: close-on-exec again once dropped.
pub struct Inheritable<'a>(&'a Passing);

impl Drop for Inheritable<'_> {
    fn drop(&mut self) {
        for (_, dir) in &self.0.dirs {
            // Best effort: one left inheritable leaks only into a child the program starts.
            let _ = set_cloexec(dir.as_raw_fd(), true);
        }
    }
}

/// The directories the previous binary handed over, by name, until taken.
#[derive(Default)]
pub struct Inherited {
    dirs: Vec<(String, Dir)>,
    /// What was wrong with [`ENV`]: a program that finds any does not start, as what it would
    /// open by path may not be what it was handed.
    pub problems: Vec<String>,
}

/// Whether [`Inherited::from_env`] has run: the descriptors are owned once.
static TAKEN: AtomicBool = AtomicBool::new(false);

impl Inherited {
    /// The directories [`ENV`] names, as [`crate::handoff::Inherited::from_env`] takes sockets:
    /// the first call only, and before the program opens a descriptor without close-on-exec. A
    /// number is taken only if it is a directory inherited, of the device and inode its entry
    /// gives, and only the first time it is named; one refused is left as it is.
    pub fn from_env() -> Self {
        if TAKEN.swap(true, Ordering::SeqCst) {
            return Self::default();
        }
        match std::env::var(ENV) {
            Ok(value) => Self::parse(&value),
            // None handed over: the program opens its own.
            Err(std::env::VarError::NotPresent) => Self::default(),
            Err(std::env::VarError::NotUnicode(_)) => Self {
                problems: vec![format!("{ENV} is not UTF-8; no directory is taken from it")],
                ..Self::default()
            },
        }
    }

    fn parse(value: &str) -> Self {
        let mut taken = Self::default();
        for (i, entry) in value.split(',').filter(|e| !e.is_empty()).enumerate() {
            if i >= MAX_DIRS {
                taken
                    .problems
                    .push(format!("{ENV} names more than {MAX_DIRS} directories"));
                break;
            }
            let Some((name, fd, id, path)) = fields(entry) else {
                taken.problems.push(format!(
                    "{ENV}: {entry:?} is not name=descriptor:device:inode:path"
                ));
                continue;
            };
            if (taken.dirs.iter()).any(|(n, d)| n == name || d.as_raw_fd() == fd) {
                taken
                    .problems
                    .push(format!("{ENV} names {name} or descriptor {fd} twice"));
                continue;
            }
            match directory(fd, id).and_then(|()| inherited(fd)) {
                Ok(()) => {
                    // SAFETY: it is open and was inherited, not opened close-on-exec by this
                    // process: nothing here owns it but what the previous binary passed for
                    // this to take, once.
                    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                    match Dir::from_fd(fd, path) {
                        Ok(dir) => taken.dirs.push((name.to_string(), dir)),
                        Err(e) => taken.problems.push(format!("{ENV}: {name}: {e}")),
                    }
                }
                Err(e) => taken
                    .problems
                    .push(format!("{ENV}: {name} (descriptor {fd}): {e:#}")),
            }
        }
        taken
    }

    /// Take the directory handed over as `name`, if it was for `path`, whatever `path` names
    /// now, or is what `path` names. `None`, the directory closed, if it is neither: the
    /// program is configured for another.
    pub fn take(&mut self, name: &str, path: &Path) -> std::io::Result<Option<Dir>> {
        let Some(i) = self.dirs.iter().position(|(n, _)| n == name) else {
            return Ok(None);
        };
        let (_, dir) = self.dirs.remove(i);
        if dir.shown() == path {
            return Ok(Some(dir));
        }
        match dir.names(path) {
            Named::Here => {
                let fd = dir.as_fd().try_clone_to_owned()?;
                Dir::from_fd(fd, path.to_path_buf()).map(Some)
            }
            Named::Unknown(e) => Err(e),
            Named::Elsewhere | Named::Gone => Ok(None),
        }
    }
}

/// An entry's name, descriptor, device and inode, and path.
fn fields(entry: &str) -> Option<(&str, RawFd, (u64, u64), PathBuf)> {
    let (name, rest) = entry.split_once('=')?;
    let mut parts = rest.split(':');
    let mut next = || parts.next();
    let fd = next()?.parse::<RawFd>().ok()?;
    let id = (next()?.parse().ok()?, next()?.parse().ok()?);
    let path = unhex(next()?)?;
    (next().is_none() && valid_name(name) && fd > 2 && !path.is_empty())
        .then(|| (name, fd, id, PathBuf::from(OsString::from_vec(path))))
}

fn unhex(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.as_bytes();
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    hex.chunks(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).ok()?, 16).ok())
        .collect()
}

/// That `fd` is an open directory, the one of device and inode `id`.
fn directory(fd: RawFd, id: (u64, u64)) -> Result<()> {
    // SAFETY: fstat writes only into the zeroed buffer; an fd not open fails with EBADF.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error()).context("it is not open");
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
        bail!("it is not a directory");
    }
    if (st.st_dev, st.st_ino) != id {
        bail!("it is another directory than the one handed over");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `tag`'s directories `a` and `b`, each holding a file that says which it is.
    fn dirs(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("vk-peer-dirs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for name in ["a", "b"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("which"), name).unwrap();
        }
        let (a, b) = (root.join("a"), root.join("b"));
        (root, a, b)
    }

    fn passing(dirs: &[(&str, &Path)]) -> Passing {
        let mut passing = Passing::default();
        for (name, path) in dirs {
            let dir = Arc::new(Dir::open(path).unwrap());
            passing.add(name, dir).unwrap();
        }
        passing
    }

    /// What a release takes from `passing`: the same entries, each on a duplicate standing in
    /// for the descriptor an exec keeps, since `passing` still owns its own.
    fn inherit(passing: &Passing) -> Inherited {
        let (_, value) = passing.env().unwrap();
        let value: Vec<String> = value
            .to_str()
            .unwrap()
            .split(',')
            .map(|e| {
                let (name, rest) = e.split_once('=').unwrap();
                let (fd, rest) = rest.split_once(':').unwrap();
                // SAFETY: `fd` is open, owned by `passing`; the `Inherited` that takes the
                // duplicate owns it.
                let dup = unsafe { libc::dup(fd.parse().unwrap()) };
                assert!(dup > 2);
                format!("{name}={dup}:{rest}")
            })
            .collect();
        Inherited::parse(&value.join(","))
    }

    fn which(dir: &Dir) -> String {
        dir.at("which").read_to_string().unwrap()
    }

    /// Whether `fd` would survive an exec.
    fn survives(fd: RawFd) -> bool {
        inherited(fd).is_ok()
    }

    /// Whether this process runs only this test, `name` in this module: it reruns itself in a
    /// process of its own otherwise, as it leaves descriptors a child started meanwhile by
    /// another test would inherit.
    fn alone(name: &str) -> bool {
        !vk_testchild::rerun_alone(&format!("handoff_dirs::tests::{name}"))
    }

    /// The directory handed over is the one taken, wherever it was moved and whatever its path
    /// names since, and no later child inherits it.
    #[test]
    fn a_directory_replaced_at_its_path_is_still_the_one_taken() {
        if !alone("a_directory_replaced_at_its_path_is_still_the_one_taken") {
            return;
        }
        let (root, a, b) = dirs("replaced");
        let passing = passing(&[("image", &a), ("artifacts", &b)]);
        let mut taken = inherit(&passing);
        assert!(taken.problems.is_empty(), "{:?}", taken.problems);
        std::fs::rename(&a, root.join("moved")).unwrap();
        std::fs::rename(&b, &a).unwrap();
        let dir = taken.take("image", &a).unwrap().unwrap();
        assert_eq!(which(&dir), "a");
        assert_eq!(dir.shown(), a);
        assert!(!survives(dir.as_raw_fd()));
        assert!(taken.take("image", &a).unwrap().is_none());
        // Configured elsewhere now: not taken, unless that is what the new path names.
        let moved = taken.take("artifacts", &root.join("moved"));
        assert!(moved.unwrap().is_none());
        let mut taken = inherit(&passing);
        let found = taken.take("artifacts", &a).unwrap().unwrap();
        assert_eq!(which(&found), "b");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn directories_survive_an_exec_only_while_it_is_tried() {
        if !alone("directories_survive_an_exec_only_while_it_is_tried") {
            return;
        }
        let (root, a, b) = dirs("inheritable");
        let passing = passing(&[("image", &a), ("artifacts", &b)]);
        let all = |want: bool| passing.fds().iter().all(|fd| survives(*fd) == want);
        assert!(all(false));
        let inheritable = passing.inheritable().unwrap();
        assert!(all(true));
        drop(inheritable);
        assert!(all(false));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A number the variable names is taken only if it is the directory handed over, inherited
    /// and named once; one refused stays open.
    #[test]
    fn what_was_not_handed_over_is_not_taken() {
        if !alone("what_was_not_handed_over_is_not_taken") {
            return;
        }
        let (root, a, b) = dirs("refused");
        let (own, other) = (Dir::open(&a).unwrap(), Dir::open(&b).unwrap());
        let st = own.stat().unwrap();
        let file = std::fs::File::open(a.join("which")).unwrap();
        // SAFETY: both are open; the duplicates are closed with the process.
        let (dup, wrong) = unsafe { (libc::dup(own.as_raw_fd()), libc::dup(other.as_raw_fd())) };
        let hex = vk_hub_proto::to_hex(a.as_os_str().as_bytes());
        let id = format!("{}:{}", st.dev, st.ino);
        let taken = Inherited::parse(&format!(
            "own={}:{id}:{hex},file={}:{id}:{hex},wrong={wrong}:{id}:{hex},gone=99999:{id}:{hex},\
             ok={dup}:{id}:{hex},ok={wrong}:{id}:{hex},again={dup}:{id}:{hex},low=1:{id}:{hex},\
             odd={wrong}:{id}:{hex}0,short={wrong}:{id},more={wrong}:{id}:{hex}:1,no",
            own.as_raw_fd(),
            file.as_raw_fd()
        ));
        let problems = taken.problems.join("\n");
        for want in [
            "own (descriptor",
            "close-on-exec",
            "file (descriptor",
            "not a directory",
            "wrong (descriptor",
            "another directory",
            "gone (descriptor",
            "not open",
            "names ok or descriptor",
            "names again or descriptor",
            "\"low=",
            "\"odd=",
            "\"short=",
            "\"more=",
            "\"no\"",
        ] {
            assert!(problems.contains(want), "{want}: {problems}");
        }
        let left: Vec<_> = taken.dirs.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(left, ["ok"]);
        drop(taken);
        assert_eq!(which(&own), "a");
        assert_eq!(which(&other), "b");
        assert!(survives(wrong), "left open");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_name_is_handed_over_once() {
        let (root, a, b) = dirs("names");
        let mut passing = passing(&[("image", &a)]);
        let b = Arc::new(Dir::open(&b).unwrap());
        assert!(passing.add("image", Arc::clone(&b)).is_err());
        assert!(passing.add("Not A Name", b).is_err());
        assert_eq!(passing.fds().len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }
}
