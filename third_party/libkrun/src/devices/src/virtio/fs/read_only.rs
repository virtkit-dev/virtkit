// Read-only wrapper for PassthroughFs, which can also hide entries (local patch, see VENDOR.md).
//
// Delegates all read-only FUSE operations to the inner PassthroughFs and
// rejects all mutating operations with EROFS (read-only filesystem).
//
// IMPORTANT: When adding new methods to the FileSystem trait, review this
// wrapper to ensure mutating operations are explicitly blocked with EROFS.
// Unoverridden methods fall back to the trait defaults (which return ENOSYS),
// so the wrapper fails closed -- but new methods should still be explicitly
// handled here for correct error semantics.
#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
use std::ffi::{CStr, CString};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::time::Duration;

#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;

use super::entry_filter::{EntryFilter, Filtered, child};
use super::filesystem::{
    Context, DirEntry, Entry, Extensions, FileSystem, FsOptions, GetxattrReply, ListxattrReply,
    OpenOptions, SetattrValid, ZeroCopyReader, ZeroCopyWriter,
};
use super::fuse;
use super::inode_alloc::InodeAllocator;
use super::passthrough::{self, PassthroughFs};
#[cfg(target_os = "windows")]
use super::windows::fs_utils;
use crate::virtio::bindings;
use crate::virtio::linux_errno;

type Inode = u64;
type Handle = u64;

fn read_only_open_flags(flags: u32) -> io::Result<u32> {
    let f = flags as i32;
    #[cfg(not(target_os = "windows"))]
    let o_accmode = libc::O_ACCMODE;
    #[cfg(target_os = "windows")]
    let o_accmode = fs_utils::O_ACCMODE;
    if f & o_accmode != libc::O_RDONLY {
        return Err(linux_errno::erofs());
    }
    if f & libc::O_TRUNC != 0 {
        return Err(linux_errno::erofs());
    }
    #[cfg(target_os = "linux")]
    if f & libc::O_TMPFILE != 0 {
        return Err(linux_errno::erofs());
    }

    Ok((flags & !(o_accmode as u32)) | (libc::O_RDONLY as u32))
}

pub struct PassthroughFsRo {
    inner: PassthroughFs,
    filter: Option<Filtered>,
}

/// The bits of a mode that hold the file type, and their value for a directory.
const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
/// `d_type` of a directory, and of an entry whose type the filesystem does not tell.
const DT_DIR: u32 = 4;
const DT_UNKNOWN: u32 = 0;

fn is_dir(entry: &Entry) -> bool {
    let mode: u32 = entry.attr.st_mode as _;
    mode & S_IFMT == S_IFDIR
}

impl PassthroughFsRo {
    pub fn new(
        cfg: passthrough::Config,
        inode_alloc: Arc<InodeAllocator>,
        filter: Option<EntryFilter>,
    ) -> io::Result<Self> {
        Ok(Self {
            inner: PassthroughFs::new(cfg, inode_alloc)?,
            filter: filter.map(Filtered::new),
        })
    }

    /// Whether the guest sees `entry`, listed in the directory `parent` whose path is `dir`.
    fn shows_listed(
        &self,
        filter: &Filtered,
        ctx: Context,
        parent: Inode,
        dir: &Path,
        entry: &DirEntry,
    ) -> bool {
        if entry.name == b"." || entry.name == b".." {
            return true;
        }
        let is_dir = match entry.type_ {
            DT_UNKNOWN => {
                let found = CString::new(entry.name)
                    .map_err(io::Error::from)
                    .and_then(|name| self.inner.lookup(ctx, parent, &name));
                found.is_ok_and(|found| {
                    if found.inode != 0 {
                        self.inner.forget(ctx, found.inode, 1);
                    }
                    is_dir(&found)
                })
            }
            kind => kind == DT_DIR,
        };
        filter.shows(&child(dir, entry.name), is_dir)
    }

    /// Call `list` with `offset`, then again from where it stopped as long as the filter hides
    /// every entry that `list` returned: the guest takes an empty reply for the end of the
    /// directory.
    fn list_shown(
        &self,
        mut offset: u64,
        mut list: impl FnMut(u64, &mut Listing) -> io::Result<()>,
    ) -> io::Result<()> {
        loop {
            let mut listing = Listing::default();
            list(offset, &mut listing)?;
            match listing.last_hidden {
                Some(next) if !listing.any_shown => offset = next,
                _ => return Ok(()),
            }
        }
    }
}

/// What one read of a directory has returned so far.
#[derive(Default)]
struct Listing {
    any_shown: bool,
    /// The offset after the last hidden entry.
    last_hidden: Option<u64>,
}

impl Listing {
    /// Skip an entry whose successor is at `next`. The result tells the caller to go on.
    fn hide(&mut self, next: u64) -> io::Result<usize> {
        self.last_hidden = Some(next);
        Ok(1)
    }
}

impl FileSystem for PassthroughFsRo {
    type Inode = Inode;
    type Handle = Handle;

    // --- Delegated read-only operations ---

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        let opts = self.inner.init(capable)?;
        // Strip WRITEBACK_CACHE to prevent the guest kernel from buffering writes.
        Ok(opts & !FsOptions::WRITEBACK_CACHE)
    }

    fn destroy(&self) {
        self.inner.destroy();
        if let Some(filter) = &self.filter {
            filter.forget_all();
        }
    }

    fn lookup(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        let entry = self.inner.lookup(ctx, parent, name)?;
        // Inode 0 is a name that does not exist, which the guest may cache.
        let Some(filter) = self.filter.as_ref().filter(|_| entry.inode != 0) else {
            return Ok(entry);
        };
        let is_dir = is_dir(&entry);
        match filter.dir(parent).map(|dir| child(&dir, name.to_bytes())) {
            Some(path) if filter.shows(&path, is_dir) => {
                if is_dir {
                    filter.looked_up(entry.inode, path);
                }
                Ok(entry)
            }
            _ => {
                self.inner.forget(ctx, entry.inode, 1);
                Err(linux_errno::enoent())
            }
        }
    }

    fn forget(&self, ctx: Context, inode: Inode, count: u64) {
        if let Some(filter) = &self.filter {
            filter.forget(inode, count);
        }
        self.inner.forget(ctx, inode, count)
    }

    fn batch_forget(&self, ctx: Context, requests: Vec<(Inode, u64)>) {
        if let Some(filter) = &self.filter {
            for (inode, count) in &requests {
                filter.forget(*inode, *count);
            }
        }
        self.inner.batch_forget(ctx, requests)
    }

    fn getattr(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Option<Handle>,
    ) -> io::Result<(bindings::stat64, Duration)> {
        self.inner.getattr(ctx, inode, handle)
    }

    fn readlink(&self, ctx: Context, inode: Inode) -> io::Result<Vec<u8>> {
        self.inner.readlink(ctx, inode)
    }

    fn open(
        &self,
        ctx: Context,
        inode: Inode,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        let ro_flags = read_only_open_flags(flags)?;
        self.inner.open(ctx, inode, kill_priv, ro_flags)
    }

    fn read<W: io::Write + ZeroCopyWriter>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        w: W,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        flags: u32,
    ) -> io::Result<usize> {
        self.inner
            .read(ctx, inode, handle, w, size, offset, lock_owner, flags)
    }

    fn flush(&self, ctx: Context, inode: Inode, handle: Handle, lock_owner: u64) -> io::Result<()> {
        self.inner.flush(ctx, inode, handle, lock_owner)
    }

    fn fsync(&self, ctx: Context, inode: Inode, datasync: bool, handle: Handle) -> io::Result<()> {
        self.inner.fsync(ctx, inode, datasync, handle)
    }

    fn release(
        &self,
        ctx: Context,
        inode: Inode,
        flags: u32,
        handle: Handle,
        flush: bool,
        flock_release: bool,
        lock_owner: Option<u64>,
    ) -> io::Result<()> {
        self.inner
            .release(ctx, inode, flags, handle, flush, flock_release, lock_owner)
    }

    fn statfs(&self, ctx: Context, inode: Inode) -> io::Result<bindings::statvfs64> {
        let mut st = self.inner.statfs(ctx, inode)?;
        #[cfg(not(target_os = "windows"))]
        let st_rdonly = libc::ST_RDONLY;
        #[cfg(target_os = "windows")]
        let st_rdonly = fs_utils::ST_RDONLY;
        st.f_flag |= st_rdonly;
        Ok(st)
    }

    fn getxattr(
        &self,
        ctx: Context,
        inode: Inode,
        name: &CStr,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        self.inner.getxattr(ctx, inode, name, size)
    }

    fn listxattr(&self, ctx: Context, inode: Inode, size: u32) -> io::Result<ListxattrReply> {
        self.inner.listxattr(ctx, inode, size)
    }

    fn opendir(
        &self,
        ctx: Context,
        inode: Inode,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        let f = flags as i32;
        #[cfg(not(target_os = "windows"))]
        let o_accmode = libc::O_ACCMODE;
        #[cfg(target_os = "windows")]
        let o_accmode = fs_utils::O_ACCMODE;
        if f & o_accmode != libc::O_RDONLY {
            return Err(linux_errno::erofs());
        }
        // Force O_RDONLY on the underlying call.
        let ro_flags = (flags & !(o_accmode as u32)) | (libc::O_RDONLY as u32);
        self.inner.opendir(ctx, inode, ro_flags)
    }

    fn readdir<F>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry) -> io::Result<usize>,
    {
        let Some(filter) = &self.filter else {
            return self
                .inner
                .readdir(ctx, inode, handle, size, offset, add_entry);
        };
        let dir = filter.dir(inode).ok_or_else(linux_errno::enoent)?;
        self.list_shown(offset, |offset, listing| {
            self.inner
                .readdir(ctx, inode, handle, size, offset, |entry| {
                    if !self.shows_listed(filter, ctx, inode, &dir, &entry) {
                        return listing.hide(entry.offset);
                    }
                    listing.any_shown = true;
                    add_entry(entry)
                })
        })
    }

    fn readdirplus<F>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry, Entry) -> io::Result<usize>,
    {
        let Some(filter) = &self.filter else {
            return self
                .inner
                .readdirplus(ctx, inode, handle, size, offset, add_entry);
        };
        let dir = filter.dir(inode).ok_or_else(linux_errno::enoent)?;
        self.list_shown(offset, |offset, listing| {
            self.inner
                .readdirplus(ctx, inode, handle, size, offset, |listed, entry| {
                    // Inode 0 is an entry listed without a lookup, `.` and `..` among them.
                    let shown = match entry.inode {
                        0 => self.shows_listed(filter, ctx, inode, &dir, &listed),
                        _ => filter.shows(&child(&dir, listed.name), is_dir(&entry)),
                    };
                    if !shown {
                        if entry.inode != 0 {
                            self.inner.forget(ctx, entry.inode, 1);
                        }
                        return listing.hide(listed.offset);
                    }
                    listing.any_shown = true;
                    // Before `add_entry`, which forgets an entry that does not fit in the reply.
                    if entry.inode != 0 && is_dir(&entry) {
                        filter.looked_up(entry.inode, child(&dir, listed.name));
                    }
                    add_entry(listed, entry)
                })
        })
    }

    fn fsyncdir(
        &self,
        ctx: Context,
        inode: Inode,
        datasync: bool,
        handle: Handle,
    ) -> io::Result<()> {
        self.inner.fsyncdir(ctx, inode, datasync, handle)
    }

    fn releasedir(&self, ctx: Context, inode: Inode, flags: u32, handle: Handle) -> io::Result<()> {
        self.inner.releasedir(ctx, inode, flags, handle)
    }

    fn access(&self, ctx: Context, inode: Inode, mask: u32) -> io::Result<()> {
        #[cfg(not(target_os = "windows"))]
        let w_ok = libc::W_OK;
        #[cfg(target_os = "windows")]
        let w_ok = fs_utils::W_OK;
        if mask & (w_ok as u32) != 0 {
            return Err(linux_errno::erofs());
        }
        self.inner.access(ctx, inode, mask)
    }

    fn lseek(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        self.inner.lseek(ctx, inode, handle, offset, whence)
    }

    fn setupmapping(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        foffset: u64,
        len: u64,
        flags: u64,
        moffset: u64,
        host_shm_base: u64,
        shm_size: u64,
        #[cfg(target_os = "macos")] map_sender: &Option<Sender<WorkerMessage>>,
    ) -> io::Result<()> {
        // Reject writable mappings.
        if (flags & fuse::SetupmappingFlags::WRITE.bits()) != 0 {
            return Err(linux_errno::erofs());
        }
        self.inner.setupmapping(
            ctx,
            inode,
            handle,
            foffset,
            len,
            flags,
            moffset,
            host_shm_base,
            shm_size,
            #[cfg(target_os = "macos")]
            map_sender,
        )
    }

    fn removemapping(
        &self,
        ctx: Context,
        requests: Vec<fuse::RemovemappingOne>,
        host_shm_base: u64,
        shm_size: u64,
        #[cfg(target_os = "macos")] map_sender: &Option<Sender<WorkerMessage>>,
    ) -> io::Result<()> {
        // On macOS the inner removemapping is what releases the host mmap and its window
        // entry, and the next SETUPMAPPING maps afresh rather than in place: keeping the
        // mapping would leak it, so delegate.
        #[cfg(target_os = "macos")]
        {
            self.inner
                .removemapping(ctx, requests, host_shm_base, shm_size, map_sender)
        }
        // On Linux a read-only share keeps its DAX mappings in place. Tearing one down is an
        // mmap over the window and a KVM invalidation of that span, and the guest reclaims a
        // range for nearly every small file it reads once its window is full — tens of
        // thousands of calls over a source tree, none of which buys anything here: the mapping
        // is a read-only view of a file the guest may read anyway, the next SETUPMAPPING
        // replaces it in place (MAP_FIXED), and the file cannot be written through it. Only
        // the request's bounds are still checked, so a malformed batch is refused as before.
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (ctx, host_shm_base);
            for req in &requests {
                if req
                    .moffset
                    .checked_add(req.len)
                    .is_none_or(|end| end > shm_size)
                {
                    return Err(linux_errno::einval());
                }
            }
            Ok(())
        }
    }

    fn ioctl(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        flags: u32,
        cmd: u32,
        arg: u64,
        in_size: u32,
        out_size: u32,
        exit_code: &Arc<AtomicI32>,
    ) -> io::Result<Vec<u8>> {
        self.inner.ioctl(
            ctx, inode, handle, flags, cmd, arg, in_size, out_size, exit_code,
        )
    }

    // --- Write operations rejected with EROFS ---

    fn setattr(
        &self,
        _ctx: Context,
        _inode: Inode,
        _attr: bindings::stat64,
        _handle: Option<Handle>,
        _valid: SetattrValid,
    ) -> io::Result<(bindings::stat64, Duration)> {
        Err(linux_errno::erofs())
    }

    fn symlink(
        &self,
        _ctx: Context,
        _linkname: &CStr,
        _parent: Inode,
        _name: &CStr,
        _extensions: Extensions,
    ) -> io::Result<Entry> {
        Err(linux_errno::erofs())
    }

    fn mknod(
        &self,
        _ctx: Context,
        _inode: Inode,
        _name: &CStr,
        _mode: u32,
        _rdev: u32,
        _umask: u32,
        _extensions: Extensions,
    ) -> io::Result<Entry> {
        Err(linux_errno::erofs())
    }

    fn mkdir(
        &self,
        _ctx: Context,
        _parent: Inode,
        _name: &CStr,
        _mode: u32,
        _umask: u32,
        _extensions: Extensions,
    ) -> io::Result<Entry> {
        Err(linux_errno::erofs())
    }

    fn unlink(&self, _ctx: Context, _parent: Inode, _name: &CStr) -> io::Result<()> {
        Err(linux_errno::erofs())
    }

    fn rmdir(&self, _ctx: Context, _parent: Inode, _name: &CStr) -> io::Result<()> {
        Err(linux_errno::erofs())
    }

    fn rename(
        &self,
        _ctx: Context,
        _olddir: Inode,
        _oldname: &CStr,
        _newdir: Inode,
        _newname: &CStr,
        _flags: u32,
    ) -> io::Result<()> {
        Err(linux_errno::erofs())
    }

    fn link(
        &self,
        _ctx: Context,
        _inode: Inode,
        _newparent: Inode,
        _newname: &CStr,
    ) -> io::Result<Entry> {
        Err(linux_errno::erofs())
    }

    fn create(
        &self,
        _ctx: Context,
        _parent: Inode,
        _name: &CStr,
        _mode: u32,
        _kill_priv: bool,
        _flags: u32,
        _umask: u32,
        _extensions: Extensions,
    ) -> io::Result<(Entry, Option<Handle>, OpenOptions)> {
        Err(linux_errno::erofs())
    }

    fn write<R: io::Read + ZeroCopyReader>(
        &self,
        _ctx: Context,
        _inode: Inode,
        _handle: Handle,
        _r: R,
        _size: u32,
        _offset: u64,
        _lock_owner: Option<u64>,
        _delayed_write: bool,
        _kill_priv: bool,
        _flags: u32,
    ) -> io::Result<usize> {
        Err(linux_errno::erofs())
    }

    fn fallocate(
        &self,
        _ctx: Context,
        _inode: Inode,
        _handle: Handle,
        _mode: u32,
        _offset: u64,
        _length: u64,
    ) -> io::Result<()> {
        Err(linux_errno::erofs())
    }

    fn setxattr(
        &self,
        _ctx: Context,
        _inode: Inode,
        _name: &CStr,
        _value: &[u8],
        _flags: u32,
    ) -> io::Result<()> {
        Err(linux_errno::erofs())
    }

    fn removexattr(&self, _ctx: Context, _inode: Inode, _name: &CStr) -> io::Result<()> {
        Err(linux_errno::erofs())
    }

    fn copyfilerange(
        &self,
        _ctx: Context,
        _inode_in: Inode,
        _handle_in: Handle,
        _offset_in: u64,
        _inode_out: Inode,
        _handle_out: Handle,
        _offset_out: u64,
        _len: u64,
        _flags: u64,
    ) -> io::Result<usize> {
        Err(linux_errno::erofs())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "windows")]
    use super::super::windows::fs_utils;
    use super::linux_errno;
    use super::read_only_open_flags;

    #[test]
    fn read_only_open_flags_allow_append() {
        let flags = (libc::O_RDONLY | libc::O_APPEND) as u32;
        let ro_flags = read_only_open_flags(flags).unwrap();

        #[cfg(not(target_os = "windows"))]
        let o_accmode = libc::O_ACCMODE;
        #[cfg(target_os = "windows")]
        let o_accmode = fs_utils::O_ACCMODE;
        assert_eq!((ro_flags as i32) & o_accmode, libc::O_RDONLY);
        assert_ne!((ro_flags as i32) & libc::O_APPEND, 0);
    }

    #[test]
    fn read_only_open_flags_reject_write_access() {
        let err = read_only_open_flags(libc::O_WRONLY as u32).unwrap_err();

        assert_eq!(err.raw_os_error(), linux_errno::erofs().raw_os_error());
    }

    #[test]
    fn read_only_open_flags_reject_truncate() {
        let err = read_only_open_flags((libc::O_RDONLY | libc::O_TRUNC) as u32).unwrap_err();

        assert_eq!(err.raw_os_error(), linux_errno::erofs().raw_os_error());
    }

    /// REMOVEMAPPING on a read-only share leaves the DAX mapping in place — the window still
    /// reads the file afterwards — while a request past the window is still refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn removemapping_keeps_the_mapping_but_checks_bounds() {
        use super::super::filesystem::{Context, FileSystem, FsOptions};
        use super::super::fuse;
        use super::super::inode_alloc::InodeAllocator;
        use super::super::passthrough::Config;
        use super::PassthroughFsRo;
        use std::sync::Arc;

        let root = std::env::temp_dir().join(format!("vk-ro-dax-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let page = 4096usize;
        std::fs::write(root.join("f"), vec![0x5Au8; page]).unwrap();
        let cfg = Config {
            root_dir: root.to_str().unwrap().to_string(),
            ..Default::default()
        };
        let fs = PassthroughFsRo::new(cfg, Arc::new(InodeAllocator::new()), None).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let ctx = Context {
            uid: 0,
            gid: 0,
            pid: 0,
        };
        let entry = fs.lookup(ctx, fuse::ROOT_ID, c"f").unwrap();
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(!std::ptr::eq(base, libc::MAP_FAILED));
        fs.setupmapping(
            ctx,
            entry.inode,
            u64::MAX,
            0,
            page as u64,
            0,
            0,
            base as u64,
            page as u64,
        )
        .unwrap();
        assert_eq!(
            unsafe { *(base as *const u8) },
            0x5A,
            "the window maps the file"
        );
        let one = |moffset, len| vec![fuse::RemovemappingOne { moffset, len }];
        fs.removemapping(ctx, one(0, page as u64), base as u64, page as u64)
            .unwrap();
        assert_eq!(
            unsafe { *(base as *const u8) },
            0x5A,
            "the mapping stays: no PROT_NONE remap"
        );
        let err = fs
            .removemapping(ctx, one(0, page as u64 + 1), base as u64, page as u64)
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        unsafe { libc::munmap(base, page) };
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A share that hides `*.secret` files and the directory `private`.
    #[cfg(target_os = "linux")]
    fn filtered(name: &str) -> (super::PassthroughFsRo, std::path::PathBuf) {
        use super::super::filesystem::{FileSystem, FsOptions};
        let root = std::env::temp_dir().join(format!("vk-ro-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["src/private", "private", "src/deep"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for file in ["a", "b.secret", "src/a", "src/b.secret", "private/a"] {
            std::fs::write(root.join(file), file).unwrap();
        }
        let cfg = super::passthrough::Config {
            root_dir: root.to_str().unwrap().to_string(),
            ..Default::default()
        };
        let filter = |path: &std::path::Path, is_dir: bool| {
            !(is_dir && path == std::path::Path::new("private"))
                && path.extension() != Some("secret".as_ref())
        };
        let alloc = std::sync::Arc::new(super::InodeAllocator::new());
        let fs = super::PassthroughFsRo::new(cfg, alloc, Some(std::sync::Arc::new(filter)));
        let fs = fs.unwrap();
        fs.init(FsOptions::empty()).unwrap();
        (fs, root)
    }

    #[cfg(target_os = "linux")]
    const CTX: super::Context = super::Context {
        uid: 0,
        gid: 0,
        pid: 0,
    };

    /// Every name in the directory `inode`, listed as a guest does with replies of `size` bytes,
    /// both with and without the attributes.
    #[cfg(target_os = "linux")]
    fn names(fs: &super::PassthroughFsRo, inode: u64, size: u32) -> Vec<String> {
        use super::super::filesystem::FileSystem;
        let (handle, _) = fs.opendir(CTX, inode, libc::O_RDONLY as u32).unwrap();
        let handle = handle.unwrap();
        let mut both = [false, true].map(|plus| {
            let (mut out, mut offset) = (Vec::new(), 0);
            loop {
                let before = offset;
                let mut add = |entry: super::DirEntry| {
                    offset = entry.offset;
                    out.push(String::from_utf8(entry.name.to_vec()).unwrap());
                    Ok(1)
                };
                if plus {
                    fs.readdirplus(CTX, inode, handle, size, before, |entry, found| {
                        if found.inode != 0 {
                            fs.forget(CTX, found.inode, 1);
                        }
                        add(entry)
                    })
                } else {
                    fs.readdir(CTX, inode, handle, size, before, add)
                }
                .unwrap();
                if offset == before {
                    break;
                }
            }
            out.retain(|name| name != "." && name != "..");
            out.sort();
            out
        });
        assert_eq!(both[0], both[1]);
        std::mem::take(&mut both[0])
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_filter_hides_entries_from_lookups_and_listings() {
        use super::super::filesystem::FileSystem;
        use super::super::fuse::ROOT_ID;
        let (fs, root) = filtered("filter");
        let errno = |r: std::io::Result<super::Entry>| r.err().and_then(|e| e.raw_os_error());
        let secret = || fs.inner.lookup(CTX, ROOT_ID, c"b.secret").unwrap().inode;
        let held = secret();
        assert_eq!(names(&fs, ROOT_ID, 4096), ["a", "src"]);
        assert_eq!(
            errno(fs.lookup(CTX, ROOT_ID, c"b.secret")),
            Some(libc::ENOENT)
        );
        assert_eq!(
            errno(fs.lookup(CTX, ROOT_ID, c"private")),
            Some(libc::ENOENT)
        );
        // Hiding the file has released it each time: once forgotten here too, it gets a new inode.
        fs.inner.forget(CTX, held, 1);
        assert_ne!(secret(), held);
        // The filter gets the path from the root of the share: only the top `private` is hidden.
        let src = fs.lookup(CTX, ROOT_ID, c"src").unwrap().inode;
        assert_eq!(names(&fs, src, 4096), ["a", "deep", "private"]);
        assert_eq!(errno(fs.lookup(CTX, src, c"b.secret")), Some(libc::ENOENT));
        assert!(fs.lookup(CTX, src, c"private").is_ok());
        // A forgotten directory is no longer tracked.
        let filter = fs.filter.as_ref().unwrap();
        assert!(filter.dir(src).is_some());
        fs.forget(CTX, src, 1);
        assert!(filter.dir(src).is_none());
        let src = fs.lookup(CTX, ROOT_ID, c"src").unwrap().inode;
        fs.destroy();
        assert!(filter.dir(src).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The guest would stop at an empty reply.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_run_of_hidden_entries_does_not_end_the_listing() {
        use super::super::fuse::ROOT_ID;
        let (fs, root) = filtered("filter-run");
        for i in 0..300 {
            std::fs::write(root.join(format!("{i:03}.secret")), "").unwrap();
        }
        for i in 0..20 {
            std::fs::write(root.join(format!("{i:03}")), "").unwrap();
        }
        // Room for a few entries in each read.
        assert_eq!(names(&fs, ROOT_ID, 128).len(), 22);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
