//! The sources of a Dockerfile `COPY`/`ADD` below the build context or source stage: `..` and
//! the symlinked directories on a source's path resolved under it, as BuildKit resolves them.
//! Shared by the host, which keys a `COPY` on the files a source names, and the guest agent,
//! which copies them.

use std::path::{Component, Path, PathBuf};

/// `src` taken relative to a root and cleaned lexically, as BuildKit cleans a source: `.`
/// dropped, `..` resolved, never above the root, a leading `/` meaning the root. Empty for the
/// root itself.
pub fn clean(src: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in src.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            _ => out.push(c),
        }
    }
    out.join("/")
}

/// A source `src` below `root`, as the copy reads it: [`clean`]ed, its directories resolved
/// with [`resolve_beneath`]. A final symlink is the source itself, unless `src` ends with `/`
/// or `/.`, which resolves it too.
pub fn resolve_source(root: &Path, src: &str) -> std::io::Result<PathBuf> {
    let rel = clean(src);
    let comps: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    let follow = src.ends_with('/') || src.ends_with("/.");
    match comps.split_last() {
        None => Ok(root.to_path_buf()),
        Some((last, dirs)) if !follow => Ok(resolve_beneath(root, dirs)?.join(last)),
        Some(_) => resolve_beneath(root, &comps),
    }
}

/// `root` joined with `comps`, each symlink among them replaced by its target, as containerd's
/// `fs.RootPath` resolves a path: an absolute target counts from `root` and `..` stops there.
/// A component that does not exist, or is below a file, is kept as spelled.
pub fn resolve_beneath(root: &Path, comps: &[&str]) -> std::io::Result<PathBuf> {
    // The same bound as Linux's MAXSYMLINKS.
    const MAX_LINKS: usize = 40;
    let mut resolved: Vec<std::ffi::OsString> = Vec::new();
    let mut pending: std::collections::VecDeque<std::ffi::OsString> =
        comps.iter().map(std::ffi::OsString::from).collect();
    let mut links = 0;
    while let Some(comp) = pending.pop_front() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            continue;
        }
        let path: PathBuf = std::iter::once(root.as_os_str())
            .chain(resolved.iter().map(|c| c.as_os_str()))
            .chain(std::iter::once(comp.as_os_str()))
            .collect();
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
                }
                let target = std::fs::read_link(&path)?;
                if target.is_absolute() {
                    resolved.clear();
                }
                for c in target.components().rev() {
                    if let Component::Normal(_) | Component::ParentDir = c {
                        pending.push_front(c.as_os_str().to_os_string());
                    }
                }
            }
            Ok(_) => resolved.push(comp),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ENOTDIR) =>
            {
                resolved.push(comp)
            }
            Err(e) => return Err(e),
        }
    }
    let mut out = root.to_path_buf();
    out.extend(resolved);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vk-copyglob-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for f in ["etc/ssh/sshd_config", "a/x/c", "a/y/c"] {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, f).unwrap();
        }
        d
    }

    #[test]
    fn clean_stays_under_the_root() {
        assert_eq!(clean("*/../x"), "x");
        assert_eq!(clean("/a/./b/../../../c/"), "c");
        assert_eq!(clean("."), "");
    }

    /// A source resolves its directories' symlinks under the root; a final symlink
    /// stays the source unless spelled with a trailing `/` or `/.`.
    #[test]
    fn resolve_source_stays_under_the_root() {
        use std::os::unix::fs::symlink;
        let d = tree("literal");
        symlink("/a", d.join("abs")).unwrap();
        symlink("../../../etc", d.join("a/up")).unwrap();
        let res = |s: &str| resolve_source(&d, s).unwrap();
        assert_eq!(res("abs/x/c"), d.join("a/x/c"));
        assert_eq!(res("a/up/ssh"), d.join("etc/ssh"));
        assert_eq!(res("../../abs/y"), d.join("a/y"));
        assert_eq!(res("abs"), d.join("abs"));
        assert_eq!(res("abs/"), d.join("a"));
        assert_eq!(res("a/up/."), d.join("etc"));
        assert_eq!(res("."), d);
        assert_eq!(res("/"), d);
        assert_eq!(res("abs/absent/f"), d.join("a/absent/f"));
        symlink("loop", d.join("loop")).unwrap();
        assert!(resolve_source(&d, "loop/f").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
