//! As in Docker, a build guest supplies `/etc/hosts` and `/etc/resolv.conf` during `RUN`.
//! [`enter`] sets the image's files aside. [`leave`] restores them before a snapshot or `COPY`.
//!
//! - In an edited file, replace the first intact block vk added with any image text it
//!   displaced. Edits to vk's own lines stay. Keep overwrites, removals and replacements.
//! - If the image supplied the file, restore its text in exact copies or moves to other
//!   regular files directly under `/etc`.
//! - In-place writes through an image symlink reach only regular files on the image's
//!   filesystem. Discard writes to other targets such as the guest's `/run`. Keep the
//!   link unless the step removed or replaced it.
//! - Apply owner and mode changes to the image's original regular file when restoring it.
//!
//! The step can see the saved files in `/.virtkit-etc`. If the image lacks `/etc`,
//! `RUN mkdir -p /etc` finds vk's temporary directory and leaves none.

use std::fs;
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Holds the image's files during a step. It is on the image's own filesystem so that a rename
/// preserves them whole (symlinks, times, attributes).
const ASIDE: &str = ".virtkit-etc";

/// In [`ASIDE`]: vk created `/etc`.
const MADE: &str = "made";

const FILES: [&str; 2] = ["hosts", "resolv.conf"];

/// The paths of one file.
struct Paths {
    /// In `/etc`.
    live: PathBuf,
    /// The image's file during the step.
    image: PathBuf,
    /// The text of the image's file, if it has one.
    text: PathBuf,
    /// The part of vk's version that is not the image's text: what it adds, or all of it when
    /// it hides the image's.
    added: PathBuf,
    /// A hard link to vk's file. It tells a write to that file from a replacement: while it
    /// exists, no new file can get the same inode.
    ours: PathBuf,
    /// vk's version. Without this record, [`leave`] has nothing to undo.
    written: PathBuf,
}

impl Paths {
    fn new(root: &Path, name: &str) -> Self {
        let aside = |suffix: &str| root.join(ASIDE).join(format!("{name}{suffix}"));
        Paths {
            live: root.join("etc").join(name),
            image: aside(""),
            text: aside(".text"),
            added: aside(".added"),
            ours: aside(".ours"),
            written: aside(".written"),
        }
    }
}

/// Whether [`enter`] has not been undone in `root`.
pub(crate) fn entered(root: &Path) -> bool {
    fs::symlink_metadata(root.join(ASIDE)).is_ok()
}

/// Put vk's files in `root/etc`, creating it if missing. `content` returns vk's version of a
/// file given the image's text, or `None` for nothing to write. Best effort: a step can run
/// without them.
pub(crate) fn enter(root: &Path, content: impl Fn(&str, &str) -> Option<String>) -> Result<()> {
    // A step that ended without its `leave`.
    leave(root, &[])?;
    let aside = root.join(ASIDE);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&aside)
        .with_context(|| format!("creating /{ASIDE}"))?;
    let etc = fs::symlink_metadata(root.join("etc"));
    if etc.is_err_and(|e| e.kind() == ErrorKind::NotFound) {
        fs::write(aside.join(MADE), "").with_context(|| format!("creating /{ASIDE}/{MADE}"))?;
        crate::init::ensure_etc(root);
    }
    for name in FILES {
        if let Err(e) = enter_file(root, name, &content) {
            log::warn!("vk-agent: writing /etc/{name} for the step failed: {e}");
        }
    }
    Ok(())
}

fn enter_file(
    root: &Path,
    name: &str,
    content: impl Fn(&str, &str) -> Option<String>,
) -> io::Result<()> {
    let p = Paths::new(root, name);
    let exists = match fs::symlink_metadata(&p.live) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let image = image_file(root, &p.live);
    let bytes = match &image {
        Some(_) => Some(fs::read(&p.live)?),
        None => None,
    };
    let text = (bytes.as_deref()).map_or("", |b| std::str::from_utf8(b).unwrap_or_default());
    let Some(new) = content(name, text) else {
        return Ok(());
    };
    if image.is_some() && new == text {
        return Ok(());
    }
    if let Some(bytes) = &bytes {
        fs::write(&p.text, bytes)?;
    }
    fs::write(&p.added, new.strip_prefix(text).unwrap_or(&new))?;
    fs::write(&p.written, &new)?;
    let put = || -> io::Result<()> {
        if exists {
            fs::rename(&p.live, &p.image)?;
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&p.live)?;
        fs::hard_link(&p.live, &p.ours)?;
        f.write_all(new.as_bytes())?;
        if let Some(m) = &image {
            std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid()))?;
        }
        // Last: a chown clears bits, and the umask applies to `mode` above.
        let mode = image.as_ref().map_or(0o644, |m| m.mode() & 0o7777);
        f.set_permissions(fs::Permissions::from_mode(mode))
    };
    put().inspect_err(|_| {
        // Best effort: `leave` retries, unless the image's file is back in place.
        let restored = if fs::symlink_metadata(&p.image).is_ok() {
            fs::rename(&p.image, &p.live)
        } else if exists {
            Ok(())
        } else {
            fs::remove_file(&p.live).or_else(ignore_missing)
        };
        if restored.is_ok() {
            let _ = fs::remove_file(&p.written);
        }
    })
}

/// The metadata of the image's regular file at `path`, or of the one it links to. A link can
/// lead to another filesystem, such as the `/run` of this guest: that is not the image's.
fn image_file(root: &Path, path: &Path) -> Option<fs::Metadata> {
    let m = fs::metadata(path).ok()?;
    (m.is_file() && m.dev() == fs::metadata(root).ok()?.dev()).then_some(m)
}

/// Undo [`enter`], keeping what the step changed (see the module docs). `stubs` are the
/// mountpoints vk created in the guest: with nothing else in it, an `/etc` vk created goes too.
pub(crate) fn leave(root: &Path, stubs: &[PathBuf]) -> Result<()> {
    if !entered(root) {
        return Ok(());
    }
    for name in FILES {
        leave_file(root, name).with_context(|| format!("putting back the image's /etc/{name}"))?;
    }
    let aside = root.join(ASIDE);
    if aside.join(MADE).exists() {
        remove_made_etc(root, stubs);
    }
    fs::remove_dir_all(&aside).with_context(|| format!("removing /{ASIDE}"))
}

/// Remove the `/etc` vk created, unless the step gave it content, an owner or a mode.
fn remove_made_etc(root: &Path, stubs: &[PathBuf]) {
    let mut stubs: Vec<_> = stubs.iter().filter(|p| p.starts_with("/etc")).collect();
    // A child before its parent.
    stubs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for stub in stubs {
        let path = root.join(stub.strip_prefix("/").unwrap_or(stub));
        match fs::symlink_metadata(&path) {
            // Fails if the step put something there.
            Ok(m) if m.is_dir() => drop(fs::remove_dir(&path)),
            Ok(m) if m.is_file() && m.len() == 0 => drop(fs::remove_file(&path)),
            _ => {}
        }
    }
    let etc = root.join("etc");
    if let (Ok(m), Ok(vk)) = (
        fs::symlink_metadata(&etc),
        fs::symlink_metadata(root.join(ASIDE)),
    ) && m.is_dir()
        && (m.uid(), m.gid(), m.mode() & 0o7777) == (vk.uid(), vk.gid(), 0o755)
    {
        // Fails if it has content.
        let _ = fs::remove_dir(&etc);
    }
}

fn leave_file(root: &Path, name: &str) -> io::Result<()> {
    let p = Paths::new(root, name);
    let Some(written) = read_if_any(&p.written)? else {
        return Ok(());
    };
    let text = read_if_any(&p.text)?;
    if let Some(text) = &text {
        restore_copies(&root.join("etc"), &written, text)?;
    }
    match fs::symlink_metadata(&p.live) {
        Ok(m) if m.is_file() => leave_live(root, &p, &m, &written, &text.unwrap_or_default())?,
        // Replaced with something else, or removed.
        Ok(_) => {}
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
        Err(e) => return Err(e),
    }
    // Done with this file, should the other one fail and `leave` run again.
    fs::remove_file(&p.written)
}

fn leave_live(
    root: &Path,
    p: &Paths,
    now: &fs::Metadata,
    written: &[u8],
    text: &[u8],
) -> io::Result<()> {
    let content = fs::read(&p.live)?;
    let image = fs::symlink_metadata(&p.image).ok();
    if content == written {
        let Some(image) = image else {
            return fs::remove_file(&p.live);
        };
        if image.is_file()
            && (image.uid(), image.gid(), image.mode()) != (now.uid(), now.gid(), now.mode())
        {
            std::os::unix::fs::lchown(&p.image, Some(now.uid()), Some(now.gid()))?;
            fs::set_permissions(&p.image, fs::Permissions::from_mode(now.mode() & 0o7777))?;
        }
        return fs::rename(&p.image, &p.live);
    }
    let added = fs::read(&p.added)?;
    // vk's version either shows the image's text and adds to it, or hides it.
    let stood_for = if added == written { text } else { b"" };
    let kept = replace_block(&content, &added, stood_for);
    let in_place =
        fs::symlink_metadata(&p.ours).is_ok_and(|m| (m.dev(), m.ino()) == (now.dev(), now.ino()));
    if in_place && image.is_some_and(|m| m.is_symlink()) {
        // Without vk's file, the step would have written through the image's link.
        fs::rename(&p.image, &p.live)?;
        if image_file(root, &p.live).is_some() {
            fs::write(&p.live, kept.unwrap_or(content))?;
        }
        return Ok(());
    }
    match kept {
        // In place, to keep the owner and mode the step sees.
        Some(kept) => fs::write(&p.live, kept),
        None => Ok(()),
    }
}

/// Restore the image's text in exact copies of vk's file directly under `etc`.
/// A process the step left running may remove a file during the scan.
fn restore_copies(etc: &Path, written: &[u8], text: &[u8]) -> io::Result<()> {
    let entries = match fs::read_dir(etc) {
        Ok(entries) => entries,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let m = match entry.metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            m => m?,
        };
        if FILES.iter().all(|f| entry.file_name() != *f)
            && m.is_file()
            && m.len() == written.len() as u64
            && read_if_any(&path)?.is_some_and(|content| content == written)
        {
            // Without creating the file.
            match fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)
            {
                Ok(mut f) => f.write_all(text)?,
                Err(e) => ignore_missing(e)?,
            }
        }
    }
    Ok(())
}

/// `content` with the first `block` that starts a line replaced with `with`, or `None` if it
/// has none. A line of `with` or before it stays apart from what follows.
fn replace_block(content: &[u8], block: &[u8], with: &[u8]) -> Option<Vec<u8>> {
    let at = (0..content.len()).find(|&i| {
        content[i..].starts_with(block)
            && (i == 0 || content[i - 1] == b'\n' || block.starts_with(b"\n"))
    })?;
    let mut out = [&content[..at], with].concat();
    let rest = &content[at + block.len()..];
    if !out.is_empty() && !out.ends_with(b"\n") && !rest.is_empty() {
        out.push(b'\n');
    }
    out.extend_from_slice(rest);
    Some(out)
}

fn read_if_any(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(content) => Ok(Some(content)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn ignore_missing(e: io::Error) -> io::Result<()> {
    match e.kind() {
        ErrorKind::NotFound => Ok(()),
        _ => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const DNS: &str = "nameserver 10.0.2.3\n";

    /// vk's hosts extends the image's; its resolv.conf hides it.
    fn vks(name: &str, image: &str) -> Option<String> {
        Some(match name {
            "hosts" => format!("{image}127.0.1.1\tvm\n"),
            _ => DNS.to_string(),
        })
    }

    fn ls(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// An image with `hosts` and `resolv.conf`, and its `/etc`.
    fn image(name: &str) -> (vk_testtmp::Scratch, std::path::PathBuf) {
        let root = vk_testtmp::Scratch::dir(format!("step-etc-{name}"));
        let etc = root.join("etc");
        fs::create_dir(&etc).unwrap();
        fs::write(etc.join("hosts"), "10.0.0.1\tdb\n").unwrap();
        fs::write(etc.join("resolv.conf"), "nameserver 192.0.2.1\n").unwrap();
        (root, etc)
    }

    #[test]
    fn an_untouched_step_leaves_the_images_files_as_they_were() {
        let (root, etc) = image("untouched");
        let hosts = etc.join("hosts");
        fs::set_permissions(&hosts, fs::Permissions::from_mode(0o640)).unwrap();
        let id = |p: &Path| {
            let m = fs::symlink_metadata(p).unwrap();
            (m.ino(), m.mode(), m.mtime(), m.mtime_nsec())
        };
        let before = id(&hosts);
        // Twice: a later step, in this guest or in one resumed from a snapshot.
        for _ in 0..2 {
            enter(&root, vks).unwrap();
            let seen = fs::read_to_string(&hosts).unwrap();
            assert_eq!(seen, "10.0.0.1\tdb\n127.0.1.1\tvm\n");
            assert_eq!(fs::metadata(&hosts).unwrap().mode() & 0o7777, 0o640);
            assert_eq!(fs::read_to_string(etc.join("resolv.conf")).unwrap(), DNS);
            leave(&root, &[]).unwrap();
            assert_eq!(id(&hosts), before);
            assert_eq!(fs::read_to_string(&hosts).unwrap(), "10.0.0.1\tdb\n");
            let resolv = fs::read_to_string(etc.join("resolv.conf")).unwrap();
            assert_eq!(resolv, "nameserver 192.0.2.1\n");
            assert_eq!(ls(&root), ["etc"]);
        }
        // Without an `enter`, there is nothing to undo.
        leave(&root, &[]).unwrap();
        assert_eq!(id(&hosts), before);
    }

    #[test]
    fn a_missing_etc_or_file_is_missing_again() {
        let root = vk_testtmp::Scratch::dir("step-etc-missing");
        enter(&root, vks).unwrap();
        let etc = root.join("etc");
        assert_eq!(ls(&etc), FILES);
        fs::write(etc.join("passwd"), "").unwrap();
        leave(&root, &[]).unwrap();
        assert_eq!(ls(&etc), ["passwd"]);
        enter(&root, vks).unwrap();
        leave(&root, &[]).unwrap();
        assert_eq!(ls(&etc), ["passwd"]);
    }

    /// The image's resolv.conf can link to what a service would write: the step gets a real
    /// file, and the link and its target are not touched.
    #[test]
    fn a_symlink_is_put_back() {
        let (root, etc) = image("symlink");
        let link = etc.join("resolv.conf");
        fs::remove_file(&link).unwrap();
        for target in ["../run/stub", "hosts"] {
            symlink(target, &link).unwrap();
            enter(&root, vks).unwrap();
            assert!(fs::symlink_metadata(&link).unwrap().is_file());
            leave(&root, &[]).unwrap();
            assert_eq!(fs::read_link(&link).unwrap(), Path::new(target));
            fs::remove_file(&link).unwrap();
        }
        assert_eq!(
            fs::read_to_string(etc.join("hosts")).unwrap(),
            "10.0.0.1\tdb\n"
        );
    }

    #[test]
    fn what_a_step_did_to_the_files_is_kept() {
        let (root, etc) = image("changed");
        let (hosts, resolv) = (etc.join("hosts"), etc.join("resolv.conf"));
        let read = |p: &Path| fs::read_to_string(p).unwrap();
        let append = |p: &Path, text: &str| fs::write(p, read(p) + text).unwrap();
        let step = |run: &dyn Fn()| {
            enter(&root, vks).unwrap();
            run();
            leave(&root, &[]).unwrap();
        };
        // Appended: vk's lines go, the image's stay.
        step(&|| {
            append(&hosts, "10.0.0.2\tweb\n");
            append(&resolv, "options ndots:1\n");
        });
        assert_eq!(read(&hosts), "10.0.0.1\tdb\n10.0.0.2\tweb\n");
        assert_eq!(read(&resolv), "nameserver 192.0.2.1\noptions ndots:1\n");
        // Overwritten, or replaced with another file.
        step(&|| {
            fs::write(&hosts, "10.0.0.3\tnew\n").unwrap();
            fs::write(etc.join("tmp"), "nameserver 192.0.2.2\n").unwrap();
            fs::rename(etc.join("tmp"), &resolv).unwrap();
        });
        assert_eq!(read(&hosts), "10.0.0.3\tnew\n");
        assert_eq!(read(&resolv), "nameserver 192.0.2.2\n");
        // Edited around vk's text, then in it.
        step(&|| {
            fs::write(&hosts, format!("# top\n{}# end\n", read(&hosts))).unwrap();
            fs::write(&resolv, format!("# top\n{}", read(&resolv))).unwrap();
        });
        assert_eq!(read(&hosts), "# top\n10.0.0.3\tnew\n# end\n");
        assert_eq!(read(&resolv), "# top\nnameserver 192.0.2.2\n");
        step(&|| fs::write(&hosts, read(&hosts).replace("vm", "vm vm2")).unwrap());
        assert_eq!(
            read(&hosts),
            "# top\n10.0.0.3\tnew\n# end\n127.0.1.1\tvm vm2\n"
        );
        // Moved aside, or copied: the image's text, not vk's.
        step(&|| {
            fs::copy(&hosts, etc.join("hosts.bak")).unwrap();
            fs::rename(&resolv, etc.join("orig")).unwrap();
        });
        assert_eq!(read(&etc.join("hosts.bak")), read(&hosts));
        assert_eq!(read(&etc.join("orig")), "# top\nnameserver 192.0.2.2\n");
        assert!(!resolv.exists());
        fs::remove_file(etc.join("hosts.bak")).unwrap();
        fs::rename(etc.join("orig"), &resolv).unwrap();
        // A new mode.
        step(&|| fs::set_permissions(&resolv, fs::Permissions::from_mode(0o600)).unwrap());
        assert_eq!(read(&resolv), "# top\nnameserver 192.0.2.2\n");
        assert_eq!(fs::metadata(&resolv).unwrap().mode() & 0o7777, 0o600);
        // Linked, removed.
        step(&|| {
            fs::remove_file(&hosts).unwrap();
            fs::remove_file(&resolv).unwrap();
            symlink("/run/resolv.conf", &resolv).unwrap();
        });
        assert_eq!(ls(&etc), ["resolv.conf"]);
        assert!(fs::symlink_metadata(&resolv).unwrap().is_symlink());
        // Appended to a file the image lacks: only the step's text ships.
        step(&|| append(&hosts, "10.0.0.4\tx\n"));
        assert_eq!(read(&hosts), "10.0.0.4\tx\n");
        step(&|| fs::remove_dir_all(&etc).unwrap());
        assert!(ls(&root).is_empty());
    }

    /// A link to a file of the image: the step sees its text and edits reach it.
    #[test]
    fn edits_go_through_a_symlink_to_an_image_file() {
        let (root, etc) = image("through-link");
        fs::create_dir(root.join("usr")).unwrap();
        let hosts = etc.join("hosts");
        fs::rename(&hosts, root.join("usr/hosts")).unwrap();
        symlink("../usr/hosts", &hosts).unwrap();
        enter(&root, vks).unwrap();
        let seen = fs::read_to_string(&hosts).unwrap();
        assert_eq!(seen, "10.0.0.1\tdb\n127.0.1.1\tvm\n");
        fs::write(&hosts, seen + "10.0.0.2\tweb\n").unwrap();
        leave(&root, &[]).unwrap();
        assert_eq!(fs::read_link(&hosts).unwrap(), Path::new("../usr/hosts"));
        let target = fs::read_to_string(root.join("usr/hosts")).unwrap();
        assert_eq!(target, "10.0.0.1\tdb\n10.0.0.2\tweb\n");
    }

    /// A write to the path of an image's symlink leaves the link and reaches its target only if
    /// that is a file of the image. A replacement of the link is kept.
    #[test]
    fn a_write_does_not_replace_a_symlink() {
        let (root, etc) = image("write-link");
        let link = etc.join("resolv.conf");
        let append = |text: &str| {
            let mut f = fs::OpenOptions::new().append(true).open(&link).unwrap();
            f.write_all(text.as_bytes()).unwrap();
        };
        let overwrite = || fs::write(&link, "nameserver 192.0.2.9\n").unwrap();
        let replace = || {
            fs::remove_file(&link).unwrap();
            overwrite();
        };
        let rename = || {
            fs::write(etc.join("tmp"), format!("{DNS}options a\n")).unwrap();
            fs::rename(etc.join("tmp"), &link).unwrap();
        };
        // `/proc` stands for a target on another filesystem of the guest, such as `/run`.
        for target in ["../run/stub", "/proc/version", "../stub"] {
            let step = |run: &dyn Fn()| {
                fs::write(root.join("stub"), "nameserver 192.0.2.1\n").unwrap();
                let _ = fs::remove_file(&link);
                symlink(target, &link).unwrap();
                enter(&root, vks).unwrap();
                run();
                leave(&root, &[]).unwrap();
                fs::read_to_string(root.join("stub")).unwrap()
            };
            let ours = target == "../stub";
            let untouched = "nameserver 192.0.2.1\n";

            let stub = step(&overwrite);
            assert_eq!(fs::read_link(&link).unwrap(), Path::new(target));
            let written = "nameserver 192.0.2.9\n";
            assert_eq!(stub, if ours { written } else { untouched });

            let stub = step(&|| append("options a\n"));
            assert_eq!(fs::read_link(&link).unwrap(), Path::new(target));
            let appended = "nameserver 192.0.2.1\noptions a\n";
            assert_eq!(stub, if ours { appended } else { untouched });

            assert_eq!(step(&replace), untouched);
            assert!(fs::symlink_metadata(&link).unwrap().is_file());
            assert_eq!(fs::read_to_string(&link).unwrap(), written);

            assert_eq!(step(&rename), untouched);
            assert!(fs::symlink_metadata(&link).unwrap().is_file());
            let kept = if ours { appended } else { "options a\n" };
            assert_eq!(fs::read_to_string(&link).unwrap(), kept);
            assert!(!root.join("run").exists());
        }
    }

    /// Remove a temporary `/etc` with only mount stubs. Keep it across steps if
    /// the step adds content, replaces it with a symlink or changes its mode.
    #[test]
    fn an_etc_the_step_made_its_own_stays() {
        let root = vk_testtmp::Scratch::dir("step-etc-made");
        let etc = root.join("etc");
        let stubs = ["/etc/app", "/etc/app/conf", "/srv"].map(PathBuf::from);
        let step = |run: &dyn Fn()| {
            enter(&root, vks).unwrap();
            run();
            leave(&root, &stubs).unwrap();
        };
        step(&|| {
            fs::create_dir(etc.join("app")).unwrap();
            fs::write(etc.join("app/conf"), "").unwrap();
        });
        assert!(ls(&root).is_empty());
        // Filled by one step and emptied by the next one.
        step(&|| fs::write(etc.join("x"), "").unwrap());
        step(&|| fs::remove_file(etc.join("x")).unwrap());
        assert!(etc.is_dir() && ls(&etc).is_empty());
        fs::remove_dir(&etc).unwrap();
        // Replaced with a symlink.
        step(&|| {
            fs::remove_dir_all(&etc).unwrap();
            fs::create_dir_all(root.join("usr/etc")).unwrap();
            symlink("usr/etc", &etc).unwrap();
        });
        step(&|| {});
        assert_eq!(fs::read_link(&etc).unwrap(), Path::new("usr/etc"));
        assert!(ls(&etc).is_empty());
        fs::remove_file(&etc).unwrap();
        step(&|| fs::set_permissions(&etc, fs::Permissions::from_mode(0o700)).unwrap());
        assert!(etc.is_dir());
    }

    /// An appended line stays apart from an unterminated last one.
    #[test]
    fn text_is_appended_after_an_unterminated_line() {
        let (root, etc) = image("unterminated");
        let resolv = etc.join("resolv.conf");
        fs::write(&resolv, "search a").unwrap();
        enter(&root, vks).unwrap();
        fs::write(&resolv, format!("{DNS}search b\n")).unwrap();
        leave(&root, &[]).unwrap();
        assert_eq!(fs::read_to_string(&resolv).unwrap(), "search a\nsearch b\n");
    }

    /// The next `enter` first undoes one that was never left.
    #[test]
    fn a_step_cut_short_loses_nothing() {
        let (root, etc) = image("cut-short");
        enter(&root, vks).unwrap();
        assert!(entered(&root));
        enter(&root, vks).unwrap();
        leave(&root, &[]).unwrap();
        assert!(!entered(&root));
        let hosts = fs::read_to_string(etc.join("hosts")).unwrap();
        assert_eq!(hosts, "10.0.0.1\tdb\n");
    }

    /// What vk does not write for, or cannot, stays as it is.
    #[test]
    fn a_file_vk_does_not_write_is_left_alone() {
        let (root, etc) = image("skipped");
        fs::remove_file(etc.join("hosts")).unwrap();
        fs::create_dir(etc.join("hosts")).unwrap();
        let only_hosts = |name: &str, image: &str| (name == "hosts").then(|| image.to_string());
        enter(&root, only_hosts).unwrap();
        assert!(etc.join("hosts").is_dir());
        fs::write(etc.join("resolv.conf"), DNS).unwrap();
        leave(&root, &[]).unwrap();
        assert!(etc.join("hosts").is_dir());
        assert_eq!(fs::read_to_string(etc.join("resolv.conf")).unwrap(), DNS);
        // A dangling /etc link: nothing can be written.
        let root = vk_testtmp::Scratch::dir("step-etc-dangling");
        symlink("missing", root.join("etc")).unwrap();
        enter(&root, vks).unwrap();
        leave(&root, &[]).unwrap();
        assert_eq!(ls(&root), ["etc"]);
    }
}
