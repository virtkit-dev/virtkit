//! Open each source path with one `openat2` using its full path relative to the anchor
//! opened at startup. Never follow symlinks or cross mounts. Report each skipped entry
//! with its reason.

use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::super::objects::{self, MAX_DEPTH};
use super::super::policy::PathGlob;

/// A file's identity and what changes with its content: device, inode, mode, size, and
/// modification and change times in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

impl Stat {
    fn of(st: &libc::stat) -> Stat {
        let ns = |s: i64, n: i64| i128::from(s) * 1_000_000_000 + i128::from(n);
        Stat {
            dev: st.st_dev,
            ino: st.st_ino,
            mode: st.st_mode,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime_ns: ns(st.st_mtime, st.st_mtime_nsec),
            ctime_ns: ns(st.st_ctime, st.st_ctime_nsec),
        }
    }

    fn kind(&self) -> u32 {
        self.mode & libc::S_IFMT
    }

    /// Seconds since the epoch, a time before it read as 0.
    pub fn mtime(&self) -> u64 {
        u64::try_from(self.mtime_ns.div_euclid(1_000_000_000)).unwrap_or(0)
    }

    /// Whether everyone may read it, and for a directory search it.
    fn public(&self) -> bool {
        match self.kind() {
            libc::S_IFDIR => self.mode & 0o005 == 0o005,
            _ => self.mode & 0o004 != 0,
        }
    }

    pub fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

/// A directory imports may read, opened once when the registry starts: every import reads
/// beneath this descriptor, so nothing done to the path afterwards moves it.
pub(crate) struct Anchor {
    pub path: PathBuf,
    fd: OwnedFd,
    stat: Stat,
}

impl Anchor {
    /// Open `path`, an absolute directory, as an anchor.
    pub fn open(path: &Path) -> Result<Anchor> {
        let c = CString::new(path.as_os_str().as_encoded_bytes())
            .with_context(|| format!("{}: a path with a NUL", path.display()))?;
        // SAFETY: `c` is a NUL-terminated path; the call returns a new descriptor or -1.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("opening {}", path.display()));
        }
        // SAFETY: just opened, owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let stat = fstat(fd.as_raw_fd()).with_context(|| path.display().to_string())?;
        Ok(Anchor {
            path: path.to_path_buf(),
            fd,
            stat,
        })
    }

    /// The directory's filesystem identity: its device and inode.
    pub fn identity(&self) -> (u64, u64) {
        self.stat.identity()
    }

    /// `rel`, names below the anchor, opened with `flags`: beneath the anchor, no symlink
    /// followed, no mount crossed.
    pub fn open_beneath(&self, rel: &[String], flags: i32) -> std::io::Result<OwnedFd> {
        let path = if rel.is_empty() {
            ".".to_string()
        } else {
            rel.join("/")
        };
        openat2(self.fd.as_raw_fd(), &path, flags)
    }
}

/// `openat2(2)` of `path` below `dir`, resolved beneath it with no symlink, magic link or
/// mount crossing.
fn openat2(dir: RawFd, path: &str, flags: i32) -> std::io::Result<OwnedFd> {
    let c = CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: a zeroed `open_how` is a valid value, every field then set.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = u64::try_from(flags | libc::O_CLOEXEC).unwrap_or(0);
    how.resolve = libc::RESOLVE_BENEATH
        | libc::RESOLVE_NO_SYMLINKS
        | libc::RESOLVE_NO_MAGICLINKS
        | libc::RESOLVE_NO_XDEV;
    // SAFETY: `c` is NUL-terminated and `how` a valid `open_how` of the size passed; the
    // call returns a new descriptor or -1.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            c.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = RawFd::try_from(fd).map_err(|_| std::io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: just opened, owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: RawFd) -> std::io::Result<Stat> {
    // SAFETY: a zeroed stat is a valid value for fstat to overwrite.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes only into `st`.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Stat::of(&st))
}

/// What `name` in the directory `dir` is, not following a symlink.
fn fstatat(dir: RawFd, name: &CString) -> std::io::Result<Stat> {
    // SAFETY: a zeroed stat is a valid value for fstatat to overwrite.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `name` is NUL-terminated; fstatat writes only into `st`.
    if unsafe { libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Stat::of(&st))
}

/// The names in the open directory `dir`, `.` and `..` left out, as bytes.
fn list(dir: &OwnedFd) -> std::io::Result<Vec<Vec<u8>>> {
    // SAFETY: dup returns a new descriptor or -1.
    let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `dup` is ours; on success the stream owns it, closed by closedir.
    let stream = unsafe { libc::fdopendir(dup) };
    if stream.is_null() {
        let e = std::io::Error::last_os_error();
        // SAFETY: still ours, the stream not made.
        unsafe { libc::close(dup) };
        return Err(e);
    }
    let mut names = Vec::new();
    let result = loop {
        // SAFETY: errno is thread-local; cleared to tell the end from an error.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `stream` is open; the entry is valid until the next readdir.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let e = std::io::Error::last_os_error();
            break match e.raw_os_error() {
                Some(0) | None => Ok(()),
                _ => Err(e),
            };
        }
        // SAFETY: `d_name` is a NUL-terminated name within the entry.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    };
    // SAFETY: opened above, closed once.
    unsafe { libc::closedir(stream) };
    result.map(|()| {
        names.sort();
        names
    })
}

/// Why a path of the source is not imported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Skip {
    /// Not readable by everyone (a directory: not searchable by everyone).
    Private,
    /// A fifo, socket or device.
    Special,
    /// Another filesystem mounted there.
    Mount,
    /// A store, or the registry's configuration or accounts.
    Protected,
    /// A name a tree cannot hold.
    Name,
    /// A directory that cannot be listed, or a file that cannot be read.
    Unreadable(String),
    /// Deeper than a tree nests.
    Depth,
    /// Modified more recently than `min_age` ago.
    Young,
    /// An absolute or invalid link text.
    Link,
    /// A file of more chunks than a file holds.
    TooLarge,
    /// Changed between the scan and its reading, or since the plan.
    Changed,
    /// Revoked, or holding a revoked file's chunks.
    Revoked,
    /// A link whose target is a path of the source this run does not bring.
    TargetMissing,
}

impl Skip {
    pub fn reason(&self) -> String {
        match self {
            Skip::Private => "private".into(),
            Skip::Special => "special".into(),
            Skip::Mount => "mount".into(),
            Skip::Protected => "protected".into(),
            Skip::Name => "name".into(),
            Skip::Unreadable(e) => format!("unreadable: {e}"),
            Skip::Depth => "depth".into(),
            Skip::Young => "young".into(),
            Skip::Link => "link".into(),
            Skip::TooLarge => "too-large".into(),
            Skip::Changed => "changed".into(),
            Skip::Revoked => "revoked".into(),
            Skip::TargetMissing => "target-missing".into(),
        }
    }
}

/// What a path of the source is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ItemKind {
    File,
    Dir,
    Link(String),
}

/// One path of the source.
#[derive(Clone, Debug)]
pub(crate) struct Item {
    /// Its names below the source.
    pub rel: Vec<String>,
    /// Its path for a report, as the bytes allow: a name that is not UTF-8 is shown lossily.
    pub shown: String,
    pub kind: ItemKind,
    pub stat: Stat,
    /// Why it is not imported, if it is not: for a directory, the whole subtree.
    pub skip: Option<Skip>,
}

impl Item {
    /// Entry mode: the permission bits.
    pub fn mode(&self) -> u32 {
        self.stat.mode & 0o777
    }
}

/// How many entries of a directory a scan classifies between two checks of its stop.
const STOP_EVERY: usize = 4096;

/// How a scan reads the source.
pub(crate) struct ScanOptions<'a> {
    /// Names from the anchor to the source.
    pub to_source: &'a [String],
    /// Names from the top's root to where the source's content goes.
    pub dest: &'a [String],
    pub exclude: &'a [PathGlob],
    pub include_private: bool,
    /// Files modified after this, in seconds since the epoch, are young.
    pub young_after: Option<u64>,
    /// Identities no import reads: the stores, the configuration, the accounts.
    pub protected: &'a [(u64, u64)],
    /// Whether the run stops: checked before each directory is read, and every
    /// [`STOP_EVERY`] entries of one.
    pub stopped: &'a dyn Fn() -> bool,
}

/// The source's paths, parents before what they hold, the source itself left out.
pub(crate) struct Scan {
    pub items: Vec<Item>,
    /// The source directory's own metadata.
    pub root: Stat,
    /// How many paths `exclude` left out.
    pub excluded: usize,
}

/// Whether a tree can hold an entry `names` long from the top's root (a directory counted
/// as an empty one): a tree is one deeper than its deepest entry ([`objects::tree`]), so a
/// file or link at depth `n` makes the top `n` deep, an empty directory `n + 1`.
pub(crate) fn fits_depth(names: usize, dir: bool) -> bool {
    let depth = names.saturating_add(usize::from(dir));
    u32::try_from(depth).is_ok_and(|d| d <= MAX_DEPTH)
}

/// Check the directories from the anchor down to the source, the source included, then
/// read everything below it.
pub(crate) fn scan(anchor: &Anchor, o: &ScanOptions<'_>) -> Result<Scan> {
    let mut at: Vec<String> = Vec::new();
    let mut root = anchor.stat;
    for depth in 0..=o.to_source.len() {
        if depth > 0 {
            at.push(o.to_source[depth - 1].clone());
        }
        let fd = anchor
            .open_beneath(&at, libc::O_RDONLY | libc::O_DIRECTORY)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::EXDEV) => anyhow::anyhow!("{}: a mount point", shown(anchor, &at)),
                Some(libc::ELOOP) => anyhow::anyhow!("{}: a symlink", shown(anchor, &at)),
                _ => anyhow::anyhow!("{}: {e}", shown(anchor, &at)),
            })?;
        let st = fstat(fd.as_raw_fd())?;
        if st.dev != anchor.stat.dev {
            bail!("{}: a mount point", shown(anchor, &at));
        }
        if o.protected.contains(&st.identity()) {
            bail!("{}: the registry's own", shown(anchor, &at));
        }
        if !o.include_private && !st.public() {
            bail!(
                "{}: not readable and searchable by everyone (--include-private brings it)",
                shown(anchor, &at)
            );
        }
        root = st;
    }
    let mut s = Scan {
        items: Vec::new(),
        root,
        excluded: 0,
    };
    walk(anchor, o, &mut Vec::new(), &mut s)?;
    Ok(s)
}

fn shown(anchor: &Anchor, rel: &[String]) -> String {
    let mut p = anchor.path.clone();
    p.extend(rel);
    p.display().to_string()
}

/// Read the directory `rel` below the source, opened afresh beneath the anchor, and what it
/// holds.
fn walk(anchor: &Anchor, o: &ScanOptions<'_>, rel: &mut Vec<String>, s: &mut Scan) -> Result<()> {
    if (o.stopped)() {
        bail!("stopped");
    }
    let full: Vec<String> = o.to_source.iter().chain(rel.iter()).cloned().collect();
    // The source itself is never skipped: what fails it fails the scan.
    let source = rel.is_empty();
    let dir = match anchor.open_beneath(&full, libc::O_RDONLY | libc::O_DIRECTORY) {
        Ok(d) => d,
        Err(e) if source => bail!("{}: {e}", shown(anchor, &full)),
        Err(e) => {
            mark_dir(s, rel, open_skip(&e));
            return Ok(());
        }
    };
    let st = fstat(dir.as_raw_fd())?;
    // What the listing above found, or the check of the source, must be what was opened.
    let found = match source {
        true => Some(s.root.identity()),
        false => s
            .items
            .iter()
            .rev()
            .find(|i| i.rel == *rel)
            .map(|i| i.stat.identity()),
    };
    if found.is_some_and(|id| id != st.identity()) {
        if source {
            bail!("{}: replaced while read", shown(anchor, &full));
        }
        mark_dir(s, rel, Skip::Changed);
        return Ok(());
    }
    let names = match list(&dir) {
        Ok(n) => n,
        Err(e) if source => bail!("{}: {e}", shown(anchor, &full)),
        Err(e) => {
            mark_dir(s, rel, Skip::Unreadable(e.to_string()));
            return Ok(());
        }
    };
    for (i, raw) in names.into_iter().enumerate() {
        if i % STOP_EVERY == STOP_EVERY - 1 && (o.stopped)() {
            bail!("stopped");
        }
        let name = String::from_utf8(raw.clone()).ok();
        let shown_rel = |n: &str| {
            let mut p = rel.join("/");
            if !p.is_empty() {
                p.push('/');
            }
            p.push_str(n);
            p
        };
        let shown_name = name
            .clone()
            .unwrap_or_else(|| String::from_utf8_lossy(&raw).into_owned());
        let c = CString::new(raw).context("a name with a NUL")?;
        let st = match fstatat(dir.as_raw_fd(), &c) {
            Ok(st) => st,
            // Gone since the listing: as if it had never been.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => bail!("{}: {e}", shown_rel(&shown_name)),
        };
        let Some(name) = name.filter(|n| objects::valid_name(n)) else {
            s.items.push(Item {
                rel: rel.iter().cloned().chain([shown_name.clone()]).collect(),
                shown: shown_rel(&shown_name),
                kind: kind_of(&st),
                stat: st,
                skip: Some(Skip::Name),
            });
            continue;
        };
        rel.push(name);
        let dest: Vec<&str> = o
            .dest
            .iter()
            .chain(rel.iter())
            .map(String::as_str)
            .collect();
        if o.exclude.iter().any(|g| g.matches(&dest)) {
            s.excluded += 1;
            rel.pop();
            continue;
        }
        let kind = kind_of(&st);
        let mut item = Item {
            rel: rel.clone(),
            shown: rel.join("/"),
            kind: kind.clone(),
            stat: st,
            skip: None,
        };
        let names = dest.len();
        item.skip = match st.kind() {
            libc::S_IFDIR | libc::S_IFREG | libc::S_IFLNK => None,
            _ => Some(Skip::Special),
        };
        if item.skip.is_none() {
            item.skip = if st.dev != anchor.stat.dev {
                Some(Skip::Mount)
            } else if o.protected.contains(&st.identity()) {
                Some(Skip::Protected)
            } else if !matches!(kind, ItemKind::Link(_)) && !o.include_private && !st.public() {
                Some(Skip::Private)
            } else if !fits_depth(names, kind == ItemKind::Dir) {
                Some(Skip::Depth)
            } else if kind == ItemKind::File && o.young_after.is_some_and(|t| st.mtime() > t) {
                Some(Skip::Young)
            } else {
                None
            };
        }
        if item.skip.is_none() && matches!(kind, ItemKind::Link(_)) {
            match read_link(anchor, o.to_source, rel) {
                Ok(Some(target)) => item.kind = ItemKind::Link(target),
                Ok(None) => item.skip = Some(Skip::Link),
                Err(e) => item.skip = Some(open_skip(&e)),
            }
        }
        let descend = item.skip.is_none() && item.kind == ItemKind::Dir;
        s.items.push(item);
        if descend {
            walk(anchor, o, rel, s)?;
        }
        rel.pop();
    }
    Ok(())
}

/// The directory `rel`, below the source, skipped for `why`, with what the scan read of it:
/// none of it is imported.
fn mark_dir(s: &mut Scan, rel: &[String], why: Skip) {
    if let Some(item) = s.items.iter_mut().rev().find(|i| i.rel == rel) {
        item.skip = Some(why);
    }
}

fn open_skip(e: &std::io::Error) -> Skip {
    match e.raw_os_error() {
        Some(libc::EXDEV) => Skip::Mount,
        Some(libc::ELOOP | libc::ENOENT | libc::ENOTDIR) => Skip::Changed,
        _ => Skip::Unreadable(e.to_string()),
    }
}

fn kind_of(st: &Stat) -> ItemKind {
    match st.kind() {
        libc::S_IFDIR => ItemKind::Dir,
        libc::S_IFLNK => ItemKind::Link(String::new()),
        _ => ItemKind::File,
    }
}

/// The text of the link `rel` below the source, read through its own descriptor; `None` for
/// one no tree holds: absolute, or not names and `..`.
fn read_link(
    anchor: &Anchor,
    to_source: &[String],
    rel: &[String],
) -> std::io::Result<Option<String>> {
    let full: Vec<String> = to_source.iter().chain(rel.iter()).cloned().collect();
    let fd = anchor.open_beneath(&full, libc::O_PATH | libc::O_NOFOLLOW)?;
    let mut buf = vec![0u8; objects::MAX_TARGET + 1];
    // SAFETY: `buf` is writable for its length; an empty path reads the link `fd` is.
    let n = unsafe {
        libc::readlinkat(
            fd.as_raw_fd(),
            c"".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).map_err(|_| std::io::Error::last_os_error())?;
    buf.truncate(n);
    Ok(String::from_utf8(buf)
        .ok()
        .filter(|t| !t.starts_with('/') && objects::valid_target(t)))
}

/// A file of the source, opened beneath the anchor to be read, and checked to be the one the
/// scan found.
pub(crate) struct Opened {
    file: std::fs::File,
    at_open: Stat,
}

impl Opened {
    /// Open the file `rel` below the source, which the scan found as `scanned`: `Err` with
    /// why it is skipped, should it not be a regular file of the same identity, size and
    /// times.
    pub fn open(
        anchor: &Anchor,
        to_source: &[String],
        rel: &[String],
        scanned: &Stat,
    ) -> std::result::Result<Opened, Skip> {
        let full: Vec<String> = to_source.iter().chain(rel.iter()).cloned().collect();
        let fd = anchor
            .open_beneath(
                &full,
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY,
            )
            .map_err(|e| open_skip(&e))?;
        let st = fstat(fd.as_raw_fd()).map_err(|e| Skip::Unreadable(e.to_string()))?;
        if st.kind() != libc::S_IFREG || st != *scanned {
            return Err(Skip::Changed);
        }
        Ok(Opened {
            file: std::fs::File::from(fd),
            at_open: st,
        })
    }

    /// Whether the file's metadata still matches the stat taken at open.
    pub fn unchanged(&self) -> bool {
        fstat(self.file.as_raw_fd()).is_ok_and(|st| st == self.at_open)
    }
}

impl Read for Opened {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn tmp(tag: &str) -> PathBuf {
        let p = crate::testtmp::root().join(format!("import-source-{tag}"));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn mode(p: &Path, m: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    }

    fn opts<'a>(to_source: &'a [String], exclude: &'a [PathGlob]) -> ScanOptions<'a> {
        ScanOptions {
            to_source,
            dest: &[],
            exclude,
            include_private: false,
            young_after: None,
            protected: &[],
            stopped: &|| false,
        }
    }

    fn found(s: &Scan) -> Vec<(String, Option<String>)> {
        s.items
            .iter()
            .map(|i| (i.shown.clone(), i.skip.as_ref().map(Skip::reason)))
            .collect()
    }

    /// Each kind of entry is read or skipped as the classification says.
    #[test]
    fn entries_are_classified() {
        let d = tmp("classify");
        let src = d.join("src");
        std::fs::create_dir_all(src.join("sub/empty")).unwrap();
        std::fs::write(src.join("a.iso"), b"iso").unwrap();
        std::fs::write(src.join("sub/private"), b"secret").unwrap();
        mode(&src.join("sub/private"), 0o600);
        std::os::unix::fs::symlink("a.iso", src.join("latest")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.join("abs")).unwrap();
        std::os::unix::fs::symlink("a//b", src.join("bad")).unwrap();
        // SAFETY: `c` is a NUL-terminated path.
        let c = CString::new(src.join("fifo").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        std::fs::write(src.join("ctl\u{1}name"), b"x").unwrap();
        let anchor = Anchor::open(&d).unwrap();
        let to = vec!["src".to_string()];
        let s = scan(&anchor, &opts(&to, &[])).unwrap();
        let mut got = found(&s);
        got.sort();
        let r = |p: &str, why: Option<&str>| (p.to_string(), why.map(str::to_string));
        assert_eq!(
            got,
            vec![
                r("a.iso", None),
                r("abs", Some("link")),
                r("bad", Some("link")),
                r("ctl\u{1}name", Some("name")),
                r("fifo", Some("special")),
                r("latest", None),
                r("sub", None),
                r("sub/empty", None),
                r("sub/private", Some("private")),
            ]
        );
        let link = s.items.iter().find(|i| i.shown == "latest").unwrap();
        assert_eq!(link.kind, ItemKind::Link("a.iso".into()));
        let s = scan(
            &anchor,
            &ScanOptions {
                include_private: true,
                ..opts(&to, &[])
            },
        )
        .unwrap();
        assert!(found(&s).contains(&r("sub/private", None)));
    }

    /// A mount point is never crossed: as the source, it refuses the scan; below it, it is
    /// skipped. A host mounting nothing below `/dev` leaves nothing to check.
    #[test]
    fn a_mount_point_is_not_crossed() {
        use std::os::unix::fs::MetadataExt;
        let root = Path::new("/dev");
        let Ok(dev) = std::fs::metadata(root) else {
            return;
        };
        let mount = std::fs::read_dir(root)
            .into_iter()
            .flatten()
            .flatten()
            .find(|e| {
                e.file_type().is_ok_and(|t| t.is_dir())
                    && e.metadata().is_ok_and(|m| m.dev() != dev.dev())
            })
            .and_then(|e| e.file_name().into_string().ok());
        let Some(mount) = mount else {
            eprintln!("nothing mounted below /dev: not checked");
            return;
        };
        let anchor = Anchor::open(root).unwrap();
        let to = [mount.clone()];
        let err = scan(
            &anchor,
            &ScanOptions {
                include_private: true,
                ..opts(&to, &[])
            },
        )
        .err()
        .expect("a source on another filesystem");
        assert!(format!("{err:#}").contains("a mount point"), "{err:#}");
        let s = scan(
            &anchor,
            &ScanOptions {
                include_private: true,
                ..opts(&[], &[])
            },
        )
        .unwrap();
        assert!(
            found(&s).contains(&(mount.clone(), Some("mount".to_string()))),
            "{mount}: {:?}",
            found(&s)
        );
    }

    /// Nothing is read through a symlink, above the anchor, or from a private directory on
    /// the way down; excluded paths are as if absent.
    #[test]
    fn reads_stay_beneath_the_anchor() {
        let d = tmp("beneath");
        let src = d.join("anchor/src");
        std::fs::create_dir_all(src.join("pending/x")).unwrap();
        std::fs::write(src.join("pending/x/f"), b"f").unwrap();
        std::fs::write(src.join("kept"), b"k").unwrap();
        std::fs::create_dir_all(d.join("outside")).unwrap();
        std::os::unix::fs::symlink(d.join("outside"), d.join("anchor/via")).unwrap();
        let anchor = Anchor::open(&d.join("anchor")).unwrap();
        for bad in [vec!["via".to_string()], vec!["..".to_string()]] {
            assert!(scan(&anchor, &opts(&bad, &[])).is_err(), "{bad:?}");
        }
        let excluded = [PathGlob::parse("pending").unwrap()];
        let to = vec!["src".to_string()];
        let s = scan(&anchor, &opts(&to, &excluded)).unwrap();
        assert_eq!(found(&s), vec![("kept".to_string(), None)]);
        assert_eq!(s.excluded, 1);
        mode(&src, 0o700);
        let refused = scan(&anchor, &opts(&to, &[]));
        mode(&src, 0o755);
        assert!(format!("{:#}", refused.err().unwrap()).contains("everyone"));
        // A store inside the source is never read.
        let protected = [fstat(
            anchor
                .open_beneath(&["src".into(), "pending".into()], libc::O_PATH)
                .unwrap()
                .as_raw_fd(),
        )
        .unwrap()
        .identity()];
        let s = scan(
            &anchor,
            &ScanOptions {
                protected: &protected,
                ..opts(&to, &[])
            },
        )
        .unwrap();
        assert!(found(&s).contains(&("pending".to_string(), Some("protected".to_string()))));
        assert!(!found(&s).iter().any(|(p, _)| p.starts_with("pending/")));
    }

    /// A directory renamed away while the scan reads, a component turned into a symlink, is
    /// never followed.
    #[test]
    fn a_rename_racing_the_walk_is_not_followed() {
        let d = tmp("race");
        let src = d.join("src");
        std::fs::create_dir_all(src.join("dir")).unwrap();
        std::fs::write(src.join("dir/f"), b"f").unwrap();
        std::fs::create_dir_all(d.join("elsewhere")).unwrap();
        std::fs::write(d.join("elsewhere/secret"), b"s").unwrap();
        let anchor = Anchor::open(&src).unwrap();
        let s = scan(&anchor, &opts(&[], &[])).unwrap();
        let f = s.items.iter().find(|i| i.shown == "dir/f").unwrap();
        // The directory becomes a link to elsewhere before the file is opened.
        std::fs::rename(src.join("dir"), d.join("moved")).unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), src.join("dir")).unwrap();
        assert_eq!(
            Opened::open(&anchor, &[], &f.rel, &f.stat).err(),
            Some(Skip::Changed)
        );
        let s = scan(&anchor, &opts(&[], &[])).unwrap();
        assert!(!found(&s).iter().any(|(p, _)| p.contains("secret")));
    }

    /// A file that changes once the scan found it is not read as it was.
    #[test]
    fn a_changed_file_is_skipped() {
        let d = tmp("changed");
        std::fs::write(d.join("f"), b"one").unwrap();
        let anchor = Anchor::open(&d).unwrap();
        let s = scan(&anchor, &opts(&[], &[])).unwrap();
        let f = &s.items[0];
        let mut o = Opened::open(&anchor, &[], &f.rel, &f.stat).unwrap();
        assert!(o.unchanged());
        std::fs::write(d.join("f"), b"three").unwrap();
        let mut all = Vec::new();
        o.read_to_end(&mut all).unwrap();
        assert!(!o.unchanged());
        assert_eq!(
            Opened::open(&anchor, &[], &f.rel, &f.stat).err(),
            Some(Skip::Changed)
        );
    }

    /// The last depth a tree takes, for a file and for an empty directory.
    #[test]
    fn depth_is_the_tree_s() {
        let max = MAX_DEPTH as usize;
        assert!(fits_depth(max, false));
        assert!(!fits_depth(max + 1, false));
        assert!(fits_depth(max - 1, true));
        assert!(!fits_depth(max, true));
        // As the store builds them.
        let set = super::super::super::objects::ObjectRef {
            media_type: objects::MANIFEST.into(),
            digest: format!("sha256:{}", "0".repeat(64)),
            size: 0,
        };
        let mut tree = objects::tree(Vec::new()).unwrap();
        for depth in 1..max {
            tree = objects::tree(vec![tree.entry("d", 0o755, 0, set.clone())]).unwrap();
            assert_eq!(tree.totals.depth as usize, depth + 1);
            assert_eq!(fits_depth(depth, true), depth < max);
        }
    }

    /// `min_age` skips files modified since.
    #[test]
    fn young_files_wait() {
        let d = tmp("young");
        std::fs::write(d.join("new"), b"n").unwrap();
        let anchor = Anchor::open(&d).unwrap();
        let s = scan(
            &anchor,
            &ScanOptions {
                young_after: Some(vk_peer::now_secs() - 3600),
                ..opts(&[], &[])
            },
        )
        .unwrap();
        assert_eq!(
            found(&s),
            vec![("new".to_string(), Some("young".to_string()))]
        );
    }
}
