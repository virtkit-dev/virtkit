//! Host files copied from a guest. The guest may have write access to the destination
//! directory, for example through a shared project directory.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{ErrorKind, Seek};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use vk_fs::{Dir, Held, Open};

/// Host destination for a file copied from a guest.
pub enum Destination {
    /// The guest file's name in a user-specified directory. Write only regular files
    /// because the guest may have planted a symlink or FIFO there.
    Named(Held),
    /// The path the user typed. Its links are followed, and it can be a device.
    Typed(PathBuf),
}

impl Destination {
    /// Use `path` as given or, for a directory, hold it and use `name` inside it.
    /// Replacing the directory at `path` cannot redirect the copy.
    pub fn new(path: &Path, name: &str) -> Destination {
        match Dir::open(path) {
            Ok(dir) => Destination::Named(Arc::new(dir).hold(OsStr::new(name))),
            Err(_) => Destination::Typed(path.to_path_buf()),
        }
    }

    /// Empty the file, or create it with `mode`, less the umask.
    pub fn create(&self, mode: u32) -> Result<Output> {
        let shown = match self {
            Destination::Named(held) => held.to_string(),
            Destination::Typed(path) => path.display().to_string(),
        };
        let creating = format!("creating {shown}");
        let (file, made) = self.open(mode).context(creating.clone())?;
        let mut out = Output { file, made, shown };
        out.restart().context(creating)?;
        Ok(out)
    }

    /// Return the writable file and, on exclusive creation, its name for cleanup.
    fn open(&self, mode: u32) -> std::io::Result<(File, Option<Held>)> {
        match self {
            Destination::Named(held) => match held.create_new(mode) {
                Ok(file) => Ok((file, Some(held.clone()))),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    Ok((held.open_with(Open::new().write())?, None))
                }
                Err(e) => Err(e),
            },
            Destination::Typed(path) => {
                let bytes = path.as_os_str().as_bytes();
                let name = bytes
                    .iter()
                    .rposition(|&b| b == b'/')
                    .map_or(0, |at| at + 1);
                let (parent, name) = bytes.split_at(name);
                let parent = if parent.is_empty() { b"." } else { parent };
                let new = Dir::open(Path::new(OsStr::from_bytes(parent))).and_then(|dir| {
                    let held = Arc::new(dir).hold(OsStr::from_bytes(name));
                    Ok((held.create_new(mode)?, Some(held)))
                });
                // Open the typed path directly to follow links and report any path error.
                new.or_else(|_| {
                    let file = File::options()
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .mode(mode)
                        .open(path)?;
                    Ok((file, None))
                })
            }
        }
    }
}

/// An open [`Destination`]. End with [`Output::settle`].
pub struct Output {
    pub file: File,
    /// The name reserved by exclusive creation, if any.
    made: Option<Held>,
    shown: String,
}

impl Output {
    /// Truncate and rewind regular files. Return `false` for other outputs, such as pipes.
    pub fn restart(&mut self) -> std::io::Result<bool> {
        if !self.file.metadata()?.is_file() {
            return Ok(false);
        }
        self.file.set_len(0)?;
        self.file.rewind()?;
        Ok(true)
    }

    /// Flush a regular file, since a network filesystem can report a full disk only then.
    /// On failure, try to remove a newly created file. Report any remaining output
    /// as incomplete.
    pub fn settle<T>(self, copied: Result<T>) -> Result<T> {
        let flush = || {
            if self.file.metadata()?.is_file() {
                self.file.sync_all()?;
            }
            std::io::Result::Ok(())
        };
        let copied = copied.and_then(|out| flush().context("saving the file").map(|()| out));
        copied.map_err(|e| {
            // Anyone able to replace the file between binds and unlink can remove it too.
            let removed = self.made.is_some_and(|name| {
                name.binds(&self.file).unwrap_or(false) && name.unlink().is_ok()
            });
            if removed {
                e
            } else {
                e.context(format!("{} is incomplete", self.shown))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::qga::testutil::TempDir;

    fn write(to: &Destination, bytes: &[u8]) -> Result<()> {
        let mut out = to.create(0o600)?;
        let copied = out.file.write_all(bytes);
        out.settle(copied.map_err(Into::into))
    }

    /// Fail a copy to `to` after its first bytes, and return the error.
    fn fail(to: &Destination) -> String {
        let mut out = to.create(0o600).unwrap();
        out.file.write_all(b"half").unwrap();
        let lost = out.settle::<()>(Err(anyhow::anyhow!("lost")));
        format!("{:#}", lost.unwrap_err())
    }

    #[test]
    fn what_is_planted_at_a_name_is_not_written() {
        let dir = TempDir::new("hostfile-planted");
        let (shared, victim) = (dir.0.join("shared"), dir.0.join("victim"));
        std::fs::create_dir(&shared).unwrap();
        std::fs::write(&victim, b"kept").unwrap();
        // A guest can plant a link after destination lookup, once the copy starts.
        let to = Destination::new(&shared, "out");
        let out = shared.join("out");
        for target in [&victim, &dir.0.join("missing")] {
            symlink(target, &out).unwrap();
            let err = format!("{:#}", write(&to, b"new").unwrap_err());
            assert!(err.contains("is a symbolic link"), "{err}");
            std::fs::remove_file(&out).unwrap();
        }
        assert_eq!(std::fs::read(&victim).unwrap(), b"kept");
        assert!(!dir.0.join("missing").exists());

        let made = std::process::Command::new("mkfifo").arg(&out).status();
        assert!(made.unwrap().success());
        // A blocking open would hang without a reader. Reject the FIFO either way.
        assert!(write(&to, b"new").is_err());
        let _reader = File::options().read(true).write(true).open(&out).unwrap();
        let err = format!("{:#}", write(&to, b"new").unwrap_err());
        assert!(err.contains("is not a regular file"), "{err}");
    }

    #[test]
    fn a_directory_is_held_from_its_lookup() {
        let dir = TempDir::new("hostfile-held");
        let (shared, moved, other) = (
            dir.0.join("shared"),
            dir.0.join("moved"),
            dir.0.join("other"),
        );
        std::fs::create_dir(&shared).unwrap();
        std::fs::create_dir(&other).unwrap();
        let to = Destination::new(&shared, "out");
        std::fs::rename(&shared, &moved).unwrap();
        symlink(&other, &shared).unwrap();
        write(&to, b"new").unwrap();
        assert_eq!(std::fs::read(moved.join("out")).unwrap(), b"new");
        assert!(!other.join("out").exists());
    }

    #[test]
    fn a_typed_path_follows_links() {
        let dir = TempDir::new("hostfile-typed");
        let (target, link) = (dir.0.join("target"), dir.0.join("link"));
        symlink(&target, &link).unwrap();
        let to = Destination::new(&link, "unused");
        for bytes in [&b"longer"[..], b"new"] {
            write(&to, bytes).unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), bytes);
        }
        write(&Destination::new(Path::new("/dev/null"), "unused"), b"new").unwrap();
        // A path that names a directory creates no file.
        let missing = dir.0.join("missing/");
        assert!(write(&Destination::new(&missing, "unused"), b"new").is_err());
        assert!(!dir.0.join("missing").exists());
    }

    #[test]
    fn a_failed_copy_removes_only_the_file_it_created() {
        let dir = TempDir::new("hostfile-failed");
        let out = dir.0.join("out");
        for to in [
            Destination::new(&dir.0, "out"),
            Destination::new(&out, "out"),
        ] {
            assert_eq!(fail(&to), "lost");
            assert!(!out.exists());

            std::fs::write(&out, b"longer than that").unwrap();
            assert_eq!(fail(&to), format!("{} is incomplete: lost", out.display()));
            assert_eq!(std::fs::read(&out).unwrap(), b"half");
            std::fs::remove_file(&out).unwrap();

            // Another file has taken the name of the one created.
            let output = to.create(0o600).unwrap();
            std::fs::rename(&out, dir.0.join("moved")).unwrap();
            std::fs::write(&out, b"other").unwrap();
            assert!(output.settle::<()>(Err(anyhow::anyhow!("lost"))).is_err());
            assert_eq!(std::fs::read(&out).unwrap(), b"other");
            std::fs::remove_file(&out).unwrap();
        }
    }
}
