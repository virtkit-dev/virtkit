# Vendored libkrun 2.0 (development branch)

Source: https://github.com/libkrun/libkrun (formerly `containers/libkrun`)
Revision: `97a914ee06210fa2553b2ab75493bf6e8888910e` (`main`, version 2.0.0-dev), plus
upstream PR #875 (modern virtio-pci transport and the PCI host bridge in ACPI) at `cfb03d6`
(base `e66cad1`), its eight commits cherry-picked onto that revision.

vk-driver drives it through the 2.0 Rust API (`src/libkrun_sys.rs`). It replaced a
stable-1.19.x tree (`9a8fedc` with PR #728) whose patches are carried forward below, or listed
under "Not carried from the 1.19 tree". Only the Rust sources are vendored: `Cargo.toml`,
`Cargo.lock`, `LICENSE` and `src/`. It is its own cargo workspace, excluded from the root
virtkit workspace.

## Local patches

`src/libkrun/src/api/device_builders.rs` + `src/devices/src/virtio/net/` — add
`NetDevice::new_tap_fd` for an already attached tap. The backend owns a shared descriptor
through activation instead of reopening the device name, so vk can reject attachment
errors before boot and retain the queue across guest resets. The name-based API remains
available to other callers.

`Cargo.toml` (workspace) — drop the `init/init-blob` and `bindings/*` members, which are not
vendored and depend on the `ffier` git crate, and the `examples/gtk_display` and
`init/init-binary` excludes, which are not vendored either. Exclude `src/display` and
`src/input` from the members: they stay reachable as optional path dependencies of the
`gpu`/`input`/`vhost-user` features, but as members a plain workspace build or clippy would
run their bindgen.

`src/libkrun/Cargo.toml` + `src/devices/Cargo.toml` — drop the `ffier`/`ffier-builtins` git
dependencies: Cargo locks optional dependencies too, so they would fetch a git repository
into an offline, reproducible build. `devices`' `ffi` feature stays, empty, and `libkrun`'s
keeps its non-ffier members (`serde_json`, `devices/ffi`), so the code they gate still parses
as a known cfg; nothing enables them, and enabling them no longer builds. `crate-type` is
`lib` only.

`src/libkrun/build.rs` — drop the `cdylib` soname link arguments (no cdylib is built).

`src/{devices,hvf,libkrun,utils}/Cargo.toml` — newer dependencies than upstream's. `devices` and
`utils` use `bitflags` 2 instead of 1: their flag types derive the traits that `bitflags` 1 provided
by itself. `devices`, `hvf` and `libkrun` use `libloading` 0.9 instead of 0.8. `devices`, `libkrun`
and `utils` use `nix` 0.32 instead of 0.30: on Unix, the vsock proxies keep the `OwnedFd` that
`accept` now returns. vk does not build SEV, TDX, Nitro or vhost-user, so the dependencies of
these features alone keep upstream's versions.

`src/devices/src/virtio/fs/linux/passthrough.rs` — `statx` through the raw syscall
(`mod statx_compat`): libc no longer exports its musl `statx` struct, function and `STATX_*`
constants, and virtkit builds for `x86_64-unknown-linux-musl`. This tree's own `Cargo.lock`
pins libc 0.2.183; the patch is for the root workspace's lock (0.2.189 when vendored), which
builds this tree (vk-driver links it). `struct statx` is fixed by the kernel UAPI, so the
module mirrors it and calls `SYS_statx`; behaviour, including the returned `stx_mnt_id`, is
unchanged; a const assertion pins the struct at the UAPI's 256 bytes.

`src/devices/src/virtio/fs/{linux/passthrough.rs,single_file.rs}` — `statx` falls back to
`fstat64` and the `mnt_id` line of `/proc/self/fdinfo/<fd>` once `statx` fails with `ENOSYS`
(before Linux 4.11) or `EPERM` (a seccomp filter), remembered for the process (`statx_or`).
`SingleFileFs::stat_at` falls back the same way, to `fstatat`. Without it the root inode cannot
be looked up and every request on a virtio-fs volume, a single-file one included, fails on
those hosts. Covered by `fstat_and_fdinfo_read_what_statx_reads` and
`single_file::tests::fstatat_reads_what_statx_reads`.

`src/devices/src/virtio/descriptor_utils.rs` — clamp the final descriptor in
`DescriptorChainConsumer::consume`, forward-ported from the 1.19 tree. Its contract is that
the slices handed to the callback total `<= count`, but it pushed the last descriptor whole,
so a vectored disk read (`Writer::write_from_at`) filled past `count` into guest memory the
driver never asked for. Covered by `write_from_at_must_not_overread_past_count`.

`src/devices/src/virtio/descriptor_utils.rs` — `split_at` inside a descriptor leaves the
head its first bytes. Both halves got the bytes after the split point, so a reply header
sharing a descriptor with its payload was written over the payload's start.
Covered by `split_inside_a_descriptor_keeps_the_head`.

### virtio-fs passthrough (forward-ported from the 1.19 tree)

`src/libkrun/src/vmm/linux/virtiofs_test.rs` + `src/devices/src/virtio/fs/worker.rs` —
opt-in x86_64 Linux regression hook for `tests/virtiofs-full-ring-e2e.sh`.
`VK_TEST_VIRTIOFS_ENQUEUE_PC` takes the hexadecimal guest address of
`virtio_fs_enqueue_req`. Hardware execution breakpoints observe entry and return;
an actual `-ENOSPC` return is logged and that vCPU sleeps for 200 ms, after enqueue
has released the ring lock but before its caller handles the error. Large chains
(at least 256 descriptors) get a 20 ms service delay to make the ring fill. Guest
instructions and return values are untouched. With the variable absent, neither
breakpoints nor delays are enabled. This is test-only: it takes over the guest's
hardware debug registers, requires a non-preemptible kernel and stable text addresses,
and fails on nested enqueue calls or unexpected debug exits. The Rust probe pins listings
away from the effective IRQ CPUs and the runner refuses to pass without an observed refusal.

`src/devices/src/virtio/fs/{linux,macos}/passthrough.rs` — share options the passthrough
`Config` did not carry (`no_sync` on both hosts, the rest on Linux): `negative_timeout` (a
missed lookup answers a zero-inode entry with that validity instead of ENOENT, so the guest
caches the miss; zero, the default, keeps the error),
`no_sync` (FLUSH, FSYNC and FSYNCDIR answer ENOSYS, which the FUSE client takes as "never
again" for the mount; on macOS the errno goes through `linux_error`, since the host's ENOSYS
is not Linux's) and `dax_inode_min` (per-inode DAX by size: INIT takes `HAS_INODE_DAX`
when the guest offers it, a `dax=inode` mount, and entries of regular files at or above the
floor carry `ATTR_DAX`, added to `fuse.rs`). Defaults leave behaviour unchanged.

`src/devices/src/virtio/fs/{linux,macos}/passthrough.rs` — `do_open` on a directory under
`CachePolicy::Always` replies `FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE`: `fuse_dir_open` drops the
readdir cache on every `opendir` without `FOPEN_KEEP_CACHE`, so every directory was re-read on
every pass over the tree. On Linux a `CachePolicy::Always` share also serves directories
without `opendir`: INIT takes `ZERO_MESSAGE_OPENDIR` and `opendir` answers ENOSYS, which sets
`fc->no_opendir`; READDIR, READDIRPLUS and FSYNCDIR then arrive without a handle and go
through a descriptor opened from the inode for that request. `auto`/`never` keep `opendir`.

`src/devices/src/virtio/fs/linux/passthrough.rs` — `setupmapping` serves a DAX window from an
fd already open on the inode (matched by inode and access mode), reopening through
`/proc/self/fd` only when none is. The guest passes `fh = u64::MAX` with every DAX mapping, and
a reopen re-derives access from the inode's current mode: a file opened writable then chmod'd
0444 (git's temp pack, rewritten in place on an incremental fetch) could no longer be mapped
writable, turning in-place writes into EACCES or SIGBUS. `removemapping` merges the adjacent
ranges of a batch into one mmap (`merge_mappings`).

`src/devices/src/virtio/fs/read_only.rs` — on Linux, REMOVEMAPPING on a read-only share keeps
the DAX mapping in place, bounds still checked: a guest reading a source tree reclaims a range
for nearly every file once its window is full, each costing an mmap and a KVM invalidation,
and a kept read-only mapping is replaced by the next SETUPMAPPING (MAP_FIXED). On macOS it
still delegates: there the inner removemapping releases the host mmap, and the next
SETUPMAPPING maps afresh, so a kept mapping would leak.

`src/devices/src/virtio/fs/server.rs` — READDIRPLUS forgets an entry that did not fit the
reply. Its lookup took an inode reference the guest never counted, so no FORGET released it
and the O_PATH fd stayed open for the life of the mount (362 pinned inodes on a 37k-entry
tree). Upstream virtiofsd does the same.

`src/devices/src/virtio/fs/linux/passthrough.rs` — READDIRPLUS lists `.` and `..` with a
zero node id, which a guest takes as an entry without attributes, instead of looking them
up. The guest counts no
lookup for these two, so each listing pinned the directory and its parent for the life of the
mount, and `..` of a share's root handed the guest a node for the host directory above it.
The filter meant to skip them compared NUL-terminated names against names already stripped.

Covered by the passthrough `negative_lookup_*`, `no_sync_*`, `setupmapping_*`,
`removemapping_*` and `lookup_marks_large_regular_files_for_dax` tests,
`removemapping_keeps_the_mapping_but_checks_bounds`,
`readdirplus_forgets_the_entry_that_did_not_fit`,
`readdirplus_does_not_look_up_the_dot_entries`, and `unknown_ioctl_returns_enotty` (the
1.19 tree's guard on an ENOTTY reply 2.0 already gives).

Not carried over: the 1.19 tree's `Reader/Writer::from_volatile_slices` constructors and
public `filesystem`/`read_only` modules, which only virtkit's removed vhost-user daemon used.

### Directory-entry names (forward-ported from the 1.19 tree)

`src/devices/src/virtio/fs/server.rs` — a directory-entry name from the guest must be exactly
one component. `LOOKUP`, `MKNOD`, `MKDIR`, `SYMLINK` (its new name, not the target), `UNLINK`,
`RMDIR`, `RENAME`/`RENAME2` (both names), `LINK` and `CREATE` answer `EINVAL` for an empty name,
`.`, `..` or one containing `/`, before any filesystem sees it. The passthrough engines
resolve names with `*at()` against the parent's `O_PATH` descriptor and relied on the guest
kernel never sending such a name, so a guest kernel that did — and a job can bring its own —
walked out of the share to anything the VMM's user can read or write. Upstream virtiofsd
refuses the same names (`validate_path_component`). In the server, so the in-process engines
and their read-only, id-mapped and `AugmentFs` wrappers all get it. Unix hosts only: the
Windows engine joins names onto a `PathBuf`, where `\` and drive prefixes are separators
too. LOOKUP and RENAME tests drive the refusal through the server and check that only single
components reach the filesystem. Search for `entry_name`.

### Single-file shares (forward-ported from the 1.19 tree)

`src/devices/src/virtio/fs/{single_file.rs (new),mod.rs,worker.rs}` — on Linux, a share whose
root is a regular file serves that file alone, never its parent directory (a single-file bind
mount, which `vk run -v host-file:guest-file` asks for). `SingleFileFs` exposes a root
directory holding the one file, read-only or read-write as the share is; a guest create or
rename stages vk-named scratch files in the host parent directory, reclaimed on drop. It has
no `AugmentFs` wrapper or virtual entries. Elsewhere a file root still fails in
`PassthroughFs::new`. The 1.19 tree's public `single_file` module is private here. Covered by
`single_file::tests`.

### Id-mapped shares (forward-ported from the 1.19 tree)

`src/devices/src/virtio/fs/{idmap.rs (new),mod.rs,worker.rs,device.rs}` — UID/GID mapping for
virtio-fs shares. `idmap` parses virtiofsd-compatible `--uid-map`/`--gid-map` rules (`map:`,
`squash-guest:`, `forbid-guest:`, …) and `IdMapFs` applies them at the `FileSystem` boundary,
wrapped inside `AugmentFs` when a map is set (`Fs::set_id_maps`). virtkit squashes a CI job's
checkout share onto the host runner user with it, so a non-root job can write it. A share with
no map and no hidden mode bits (`Fs::set_hidden_mode`, below) has no `IdMapFs` wrapper and is
served exactly as upstream. A mapped share does not offer `FUSE_ALLOW_IDMAP` (2.0 offers it
under `LinuxComplete`, 1.19 always): with it the guest kernel sends `FUSE_INVALID_UIDGID` for
every request but the creating ones, which the soft map would translate, or let past
`forbid-guest`, in place of the caller's ids. The 1.19 tree's public
`IdMap`/`IdMapFs`/`IdTable` re-exports are not carried. Covered by `idmap::tests` and
`a_mapped_share_never_offers_allow_idmap`. A single-file share ignores the maps.

`Fs::set_hidden_mode` leaves permission bits out of the modes the guest reads from the host
tree. `IdMapFs` clears these bits, so it also wraps a share that has hidden bits but no map. A
share with hidden bits and no map can still offer `FUSE_ALLOW_IDMAP`, because `IdMapFs`
translates no ids there. Symlinks and virtual entries keep their modes. A single-file share
ignores `set_hidden_mode`. The 1.19 tree has no such setting. virtkit uses `set_hidden_mode`
to hide the group and other write bits of the files in a build context. Covered by
`idmap::tests::{hidden_mode_bits,a_share_without_maps_hides_mode_bits}` and
`a_share_is_wrapped_for_a_map_or_hidden_bits`.

### Hide entries in a read-only directory share

`src/devices/src/virtio/fs/{entry_filter.rs (new),read_only.rs,mod.rs,worker.rs,device.rs}`,
`src/libkrun/src/api/device_builders.rs` — `Fs::set_entry_filter` selects which entries the guest
can see. Only read-only directory shares accept a filter. Other shares fail to activate with one.
`PassthroughFsRo` returns ENOENT for hidden entries and omits them from directory listings.
Requests identify directories by inode, so `PassthroughFsRo` keeps each directory's path for the
filter while the guest holds the directory. virtkit uses the filter to hide files excluded by
`.dockerignore`. Neither the 1.19 tree nor upstream provides this filter. Covered by
`read_only::tests::{a_filter_hides_entries_from_lookups_and_listings,
a_run_of_hidden_entries_does_not_end_the_listing}` and
`worker::tests::only_a_read_only_directory_share_takes_a_filter`.

### Share-option setters

`src/devices/src/virtio/fs/device.rs` — `Fs::passthrough_config_mut` lets the API configure
a host-backed share before activation without adding parameters to `Fs::new`.

`src/libkrun/src/api/{device_builders.rs,mod.rs}` — `FsDevice` setters for the share options
the 1.19 tree's `krun_add_virtiofs7` carried: `set_id_maps`, `set_cache` (policy,
entry/attr/negative validity; `FsCachePolicy` re-exports the passthrough `CachePolicy`),
`set_xattr`, `set_writeback`, `set_no_sync` (not on Windows) and `set_dax_inode_min` (Linux
only; `set_cache`'s negative validity is ignored elsewhere). With upstream's
`set_dax_window_size` and `new_read_only` they cover every `krun_add_virtiofs7` argument.
Two differ from 1.19: the passthrough setters refuse a null share with `InvalidParam`, where
1.19 dropped the options, and `set_dax_inode_min(Some(0))` marks every regular file, where
1.19 took a floor of 0 as off. Rust-only (no `ffier` export). Additive: a device built
without them behaves as upstream's. Covered by `fs_option_tests`.
`set_hidden_mode` is described under "Id-mapped shares".

### virtio-blk (forward-ported from the 1.19 tree)

`src/devices/Cargo.toml` — imago is virtkit's vendored `third_party/imago` (0.2.4 plus its
local patches, see its VENDOR.md), by path, still `sync` + `vm-memory`. The lazy chunk storage
below adds `zstd-codec` and `zstd-codec-cpu`, `lru` (until now a macOS-only dependency) and
`maybe-async` (`is_sync`); the block device tests write their chunks with `zstd`.

`src/devices/src/virtio/block/{device.rs,file_traits.rs}` — serve reads from read-only raw disks
out of an `mmap` of the image (`DiskMmap`) instead of a `pread` per request: such an image
(a build stage's `COPY --from` source, a read-only root) is immutable and its block offset is
its file offset. qcow2 and `direct_io` keep the imago path; a failed `mmap` falls back to it,
and so does every disk off Unix hosts.

`src/devices/src/virtio/block/{device.rs,worker.rs}` + `src/devices/src/virtio/{queue.rs,mod.rs}`
— the worker batches up to `IO_PARALLELISM` requests. It handles a lone request itself and
shares larger batches with up to `IO_PARALLELISM - 1` helpers, started on demand and joined
at shutdown. A `DetachedChain` carries the descriptor chain without its guest-memory borrow.
Helpers reattach it to the shared guest-memory handle. imago's `readv` and `writev` take
`&self`, so requests can run concurrently under the image's `RwLock`. Write-zeroes and
dirty-control commands take the write lock. The worker signals once if any request in the
batch completed and the guest requested notification.

`src/devices/src/virtio/block/{device.rs,worker.rs}` + `src/libkrun/src/api/device_builders.rs` —
track guest-written clusters and drain them on demand, so virtkit's build backend captures only
a checkpoint's delta. With `BlockDevice::set_dirty_control_socket` bound, the worker records
every write, discard and write-zeroes in a per-disk `DirtyRanges` (64 KiB clusters), and
`Block::spawn_dirty_control` serves `b'D'` (flush, then reply the written and discarded ranges
since the last drain: `u32 count` then `count × (u64 offset, u64 len)`, little-endian) and
`b'F'` (flush only). Consumed by virtkit's `VmSession::drain_dirty` and `flush_disk`. Unix
hosts only: elsewhere the socket is ignored with a warning. The setter is Rust-only (no
`ffier` export).

`src/devices/src/virtio/block/device.rs` + `src/libkrun/src/api/device_builders.rs` —
`VmmExitObserver for Block` flushes a write-back cache on a clean power-off, and `BlockDevice`
registers it: the VMM `_exit`s, so without it imago's cached metadata could stay unwritten and
the image end truncated (an L2 entry past EOF). If the flush fails or the disk has already
failed, `Vmm::stop` changes exit status 0 to 1 because the guest can no longer receive the
error. A guest reset keeps its exit code so the supervisor reboots the VM.

`src/devices/src/virtio/block/{lazy_chunk_storage.rs (new),device.rs,mod.rs}` — read a cached
build-stage image lazily out of its compressed chunks. A `.vk_ro_img` manifest (written by
vk-driver's `registry.rs`, layout documented on the module) lists the content-addressed chunks
tiling an image and the local directory holding them; `LazyChunkStorage` is a read-only
`imago::Storage` that reads and decodes missing chunks outside the cache lock. Concurrent
reads of the same missing chunk share the result. On a miss, the device streams zstd chunks
through a reusable state of the `zstd-codec` decoder virtkit uses (built by `zstd-codec-cpu`,
which picks the loops for the running CPU; keep their versions in step with virtkit's
`Cargo.toml`) or reads raw chunks directly. Both paths reuse evicted buffers when one fits.
Both process-wide pools limit idle counts and bytes. The device rejects manifests with any
other codec, or an empty chunk, at open. Reads within one chunk or gap go
directly to the guest buffers. For reads crossing a chunk boundary, each request thread
reuses a buffer up to 4 MiB and uses a temporary buffer for larger reads. The device opens a
manifest directly as `DiskFormat::VkLazyChunks` (= 3). In a qcow2 backing chain,
`LazyAwareOpenGate` opens `*.vk_ro_img` as lazy storage at any depth. The host chooses the
extension. Checking it prevents guest-written magic bytes from designating a manifest that
names a host directory.

A disk with neither option set, and no manifest in its chain, behaves as upstream's except for
the batched requests behind the `RwLock`, the mmap reads of a read-only raw image and the
flush of a write-back cache on power-off, which every disk gets. Covered by
`block::device::tests` (mmap, concurrency, backing chains), `block::device::dirty_tests` and
`block::lazy_chunk_storage::tests`.

`src/devices/src/virtio/block/lazy_chunk_storage.rs` — a chunk is zstd-decoded no further
than one byte past the decompressed length its `.vk_ro_img` entry claims, then refused if it
does not come to exactly that length: a frame that inflates beyond it (the chunks come from a
registry anyone with push access fills) is no longer held whole in memory first. Forward-ported
from the 1.19 tree. Raw chunks use the same bound. Search for `chunk.length as usize + 1`. An
empty zstd blob is an incomplete frame, as the C library's decoder reported.

`src/devices/src/virtio/block/lazy_chunk_storage.rs` — under a store root, a chunk is looked
for in its shard (`blobs/<codec>/<hh>/<hex>`, `<hh>` the digest's first two hex digits), then
directly in its codec directory, as a store from before shards keeps it, then in its shard
again: sharding a store moves a chunk from the second name to the first, maybe between the
two looks, under a VM reading it. The manifest format is unchanged; a reader from before this
patch finds no chunk of a sharded store. A look failing other than with `ENOENT` fails the
read, and so does a symlink on the way to the chunk. The lookup and the format's constants are
in virtkit's `vk-ro-img`, a path dependency of the `blk` feature shared with virtkit's own
reader of the format. New in this tree. Covered by
`store_root_layout_picks_the_right_subdirectory_per_codec`,
`a_chunk_sharded_between_two_looks_is_found`, `a_shard_that_cannot_be_read_is_no_miss` and
`a_shard_that_is_a_symlink_is_no_miss`.

`src/devices/src/virtio/block/{lazy_chunk_storage.rs,device.rs}` +
`src/libkrun/src/api/device_builders.rs` — the directory a `.vk_ro_img` reads its chunks from is
opened once, with the disk, and every look for a chunk starts from that descriptor: a chunk's
digest is not checked, so another directory put at the path must not be read.
`BlockDevice::set_chunk_dirs` (Rust API only) hands over directories already open, by the path
of the view, in place of the paths the manifests give; `BlockDevice::chunk_dirs` returns them, and
`BlockDevice::open` makes the device without a VM.
A view over a missing directory now
fails the disk's open. `vk-fs`, below `vk-ro-img`, builds for Linux only, so `blk` does too. New
in this tree. Covered by `chunks_come_from_the_directory_attached_to`,
`a_chain_reads_the_chunk_directories_handed_over` and
`a_view_over_a_missing_cache_is_refused_when_opened`.

`src/devices/src/virtio/block/{device.rs,worker.rs}` — a write-zeroes records the partial
clusters at its ends as written, not only its whole clusters as holes. The 1.19 tree recorded
it as a discard, which rounds inward, so the zeroed bytes of a partial head or tail cluster
reached neither set and a checkpoint kept that cluster's old contents. New in this tree.
Covered by `a_partial_cluster_write_zeroes_reads_its_edges_whole`.

`src/devices/src/virtio/block/{device.rs,worker.rs}` — `DirtyRanges` records I/O errors on
guest writes, write-zeroes and flushes, and on host flushes during DRAIN or FLUSH. A guest
writer can miss a writeback error on a full host filesystem if it never calls fsync.
Earlier builds could then cache an incomplete stage. After such an error, or on a failed disk,
every DRAIN returns `LOST_WRITE_REPLY` (`u32::MAX`) in place of both range blocks.
Virtkit's `VmSession::drain_dirty` reports `LostGuestWrite`. A failed discard leaves the
tracker unchanged because the guest has freed those blocks. New in this tree. Covered by
`a_failed_write_fails_every_later_drain` and `a_lost_write_is_marked_by_each_failing_request`.

`src/devices/src/virtio/block/device.rs` — a disk tracks dirty clusters only when it has a
dirty-control socket it could bind. The 1.19 tree recorded every write of every disk into
sets nothing but that socket drains, so a disk without one grew them for the life of the VM,
up to one entry per 64 KiB of distinct disk written. New in this tree.

`src/devices/src/virtio/block/worker.rs` — a read, write, discard or write-zeroes whose byte
range does not fit the disk answers IOERR before it reaches imago or the dirty tracker. The
1.19 tree multiplied the guest's sector unchecked, wrapping in release builds and panicking
the worker in debug ones, and recorded writes past the end as dirty. New in this tree.

`src/devices/src/virtio/block/worker.rs` — the worker skips requests with no writable status
byte and returns a used length of 0. The vendored upstream subtracted the status byte from
a read's writable length, which could underflow and panic in debug builds. Writes could
reach disk without reporting their outcome. Upstream's later rework (54d4cd5cb71c) handles
these requests the same way. Covered by `a_request_without_a_status_byte_is_not_run`.

`src/devices/src/virtio/block/worker.rs` + `src/devices/src/virtio/descriptor_utils.rs` —
`Writer::split_last_byte` reserves the chain's last writable byte for virtio-blk status
without allocating. The vendored upstream appended status after the data, leaving the
status byte untouched on a failed read or a disk ID shorter than its buffer. The error
overwrote the first data byte on a failed read. Upstream also splits off the last byte
in 54d4cd5cb71c. Covered by `the_status_is_the_last_writable_byte` and
`split_last_byte_skips_empty_descriptors`.

`src/devices/src/virtio/block/worker.rs` — the used length counts returned data or device ID
bytes plus the status byte when present. The vendored version omitted status and counted
write payloads read from the guest. Upstream commit 54d4cd5cb71c includes status but still
counts write payloads. Linux, viostor, OVMF, SeaBIOS, FreeBSD and NetBSD ignore the length.
`block::worker::tests` checks the used-ring lengths.

`src/devices/src/virtio/block/worker.rs` — every dequeued chain gets a used entry. If any
writable buffer lies outside guest memory or there is no status byte, the device writes
nothing and reports a used length of 0. Otherwise an unreadable header or a readable buffer
outside guest memory gets IOERR in the last writable byte. The vendored version dropped
requests with unreadable headers or out-of-bounds buffers. Upstream's later rework
(54d4cd5cb71c) handles these chains the same way. `block::worker::tests` covers both buffer
cases in `a_chain_outside_guest_memory_is_returned` and short headers in lone and batched
requests.

`src/devices/src/virtio/block/{device.rs,worker.rs}` + `src/devices/src/virtio/file_traits.rs`
— a panic in request handling, imago or chunk storage fails the disk. The worker and helpers
keep running. The panicking request and later requests, including GET_ID, report IOERR if
there is a writable status byte. Later requests skip the image because a panicking writer
may have left its metadata or cache inconsistent. Requests already in flight can finish.

A request that panics under the image lock marks the disk failed before unlocking.
Dirty-control and VMM-exit flushes check for failure under the write lock. A poisoned image
lock also fails the disk. On a failed disk, a dirty-control drain replies `LOST_WRITE_REPLY`
(see above) and a flush replies 1. Worker teardown skips the flush and retains the image for
the life of the process so imago cannot flush it on drop. Activation reuses the open image,
preserving failure across guest resets. Previously a request panic could strand
the guest waiting on a dead worker or abort the VMM if it poisoned a write-back disk's image
lock.
New in this tree. Covered by `a_panicking_lone_request_fails_the_disk`,
`a_panicking_request_on_a_helper_fails_the_disk`,
`a_panicking_request_on_the_worker_thread_fails_the_disk`,
`a_poisoned_image_lock_fails_the_disk`, `a_panic_holding_the_image_fails_the_disk`,
`a_failed_disk_stays_failed_across_a_reset` and `a_poisoned_image_is_skipped_without_panicking`.

`src/devices/src/virtio/block/worker.rs` — unknown request types, discards with any flags,
and write-zeroes requests with flags other than `UNMAP` return `VIRTIO_BLK_S_UNSUPP`
without modifying the disk. Virtio requires this status for unsupported flags. Both the
vendored revision and upstream main at the time of this patch returned IOERR for unknown
types and ignored unsupported flags. Linux and viostor send discards with no flags.
Covered by `unsupported_requests_and_flags_are_refused`.

`src/devices/src/virtio/block/device.rs` — the dirty-control socket is owner-only (0600) and
waits at most 5 s on a connection's command byte or reply, since connections are served one at
a time. The mode is set after the bind, so the caller still puts the socket in a private
directory. The 1.19 tree left it at the process umask and blocked on a stalled client. New in
this tree.

`src/devices/src/virtio/block/device.rs` — a `DiskFormat::VkLazyChunks` disk is read-only
whatever the caller asks: its manifest opens read-only and the guest sees `VIRTIO_BLK_F_RO`,
where the 1.19 tree offered a writable disk whose every write failed. New in this tree.

### virtio-net (forward-ported from the 1.19 tree)

`src/devices/src/virtio/net/{mod.rs,device.rs}` + `src/libkrun/src/api/device_builders.rs` — a
configurable link MTU. `VirtioNetConfig` gains the `mtu` field at offset 10; `Net::new` takes an
`Option<u16>` (`Net::set_mtu` sets it later) and advertises `VIRTIO_NET_F_MTU` only when one is
set. `NetDevice::set_mtu` validates it against `MIN_MTU..=MAX_MTU` (68..=65535, the ceiling
being what still fits `MAX_BUFFER_SIZE` once the virtio-net and ethernet headers are counted,
tied by a static assertion). Used by virtkit for switch NICs on a 65500-byte link.

`src/devices/src/virtio/net/{device.rs,worker/unix.rs}` + `src/devices/src/virtio/queue.rs` —
`VIRTIO_NET_F_MRG_RXBUF` on a NIC with an MTU, so one frame may span several descriptor chains:
without it the driver sizes every buffer for the largest frame (17-page chains at MTU 65500,
56 per 1024-descriptor ring). `write_frame_to_chains` takes whole chains until they hold the
frame before writing, so a frame without room yet is retried with the queue untouched; the
count goes in `num_buffers` of the first header. `Queue::add_used` is split into `write_used`
+ `publish_used` so a frame's chains reach the used ring before the index naming them moves,
and `enable_notification_at` arms a refill notification at an observed available index (it
keeps upstream's bus-master check).

`src/devices/src/virtio/net/{backend.rs,tap.rs,unixgram.rs,worker/unix.rs}` — the unix
`NetBackend` trait replaces `try_finish_write` with `flush_frames`: `write_frame` may batch
frames, and the worker flushes after draining the transmit queue and on a writable socket.
The Windows backend and worker remain upstream's; setting an MTU on Windows does not enable
mergeable receive buffers.

`src/devices/src/virtio/net/unixstream/{mod.rs,unix.rs}` — the unix network-proxy backend is
virtkit's rewrite (the Windows one stays upstream's). Reads go through a 128 KiB buffer so one
`recv` collects several queued frames; buffered bytes and the saved payload length survive
`NothingRead`; payloads of 8 KiB or more read straight into the caller's buffer when nothing is
buffered; EOF and oversized lengths fail the read. Writes are staged: `write_frame` copies the
length-prefixed frame and returns, `flush_frames` sends the batch (up to 256 KiB or 256
frames), a short send only advances the start of what is left, and frames of 16 KiB or more
skip staging when nothing is staged ahead of them.

Covered by `virtio::net::device::tests`, `virtio::net::worker::unix::tests` (their interrupt
checks now count through a test `InterruptHandler`, upstream having dropped the status word),
`virtio::queue::tests` and the socket-pair tests in `unixstream::unix`.

`src/devices/src/virtio/net/worker/unix.rs` — a TX chain holding no more than the virtio-net
header (short, or all write-only) is returned used without a frame. Upstream and the 1.19
tree handed it to the backend, whose `write_frame` asserts on it, so a guest could panic the
net worker. Covered by `a_header_only_transmit_chain_is_returned_without_a_frame`.

`src/devices/src/virtio/net/worker/unix.rs`, `unixstream/unix.rs` — once the backend's peer
hangs up or a send finds it gone, the worker says so once, then returns the guest's TX chains
used without sending them. Since frames are staged (above), a dead peer left the batch pending:
every turn failed to flush it before taking a chain, logged an error and retried at once, never
seeing the stop event. Upstream span too, silently, with a partial write pending. A flush that
fails for another reason now waits for the next event. Covered by
`a_gone_backend_drops_what_the_guest_sends`,
`a_worker_whose_backend_hung_up_returns_chains_and_stops` and `a_failing_flush_does_not_spin`.

`src/devices/src/virtio/net/tap.rs` — unless the driver negotiated `VIRTIO_NET_F_CSUM`, the
tap backend zeroes the virtio-net header of each frame the guest sends. The tap is opened
with `IFF_VNET_HDR`, so the host kernel trusts that header's checksum and GSO fields whatever
was negotiated, and a hostile guest's `csum_start` reached the IPv4 fragmentation read fixed
upstream in Linux `6785011f8b16`. Covered by `header_is_cleared_without_tx_offloads` and
`header_is_kept_with_tx_offloads`.

`src/devices/src/virtio/net/{device.rs,backend.rs,tap.rs,worker/{mod.rs,unix.rs}}` — virtio-net
resets on unix hosts. The worker thread stops on an eventfd of the device's and returns its
backend, which the device keeps for the next activation: opened once, because an `*Fd`
backend owns its descriptor (a second open would take a closed or reused number) and a
unixstream backend holds the rest of a frame it was sending or receiving; a frame the worker
itself held is dropped. The next driver's features go to the kept backend through
`NetBackend::set_vnet_features`, which a tap answers with `TUNSETOFFLOAD`; a backend that
refuses them stays kept. Windows' virtio-net driver resets its device as it starts and again
when another virtio function makes it start over (a virtio-rng); refused, it left the guest
without network. The Windows backend and worker remain upstream's and still refuse. Covered
by `a_reset_keeps_the_backend_for_the_next_activation`,
`a_kept_backend_survives_a_failed_offload_change` and `a_lost_backend_is_not_opened_again`.

### virtio-vsock (forward-ported from the 1.19 tree)

`src/devices/src/virtio/vsock/{proxy.rs,unix_proxy/{mod.rs,unix.rs}}` — on Unix, a closed
connection gives its socket to the muxer update so it closes as soon as polling stops.
The reaper keeps the proxy ID reserved for 5 s. Keeping the socket that long too could
exhaust the VMM's descriptors during a burst of guest commands such as virtio-fs cache
trims. A connection with queued writes still gets time to drain. Upstream already removes
not-yet-connected proxies immediately. Windows `release` remains upstream's.

`src/devices/src/virtio/vsock/{muxer.rs,mod.rs}` — `UnixProxy::new` failure (host `socket()`
under fd or memory exhaustion) resets the guest's connect instead of panicking the device
thread, poisoning the queue mutex and wedging the VM's whole vsock. The muxer RX queue grows
from 256 to 1024 slots; a full queue drops host->guest packets, including a connect's
`OP_RESPONSE`.

`src/devices/src/virtio/vsock/unix_proxy/unix.rs` — send only the `len` bytes specified
in the guest stream packet's header to the host Unix socket. Upstream sent the entire
descriptor, including any bytes beyond the payload.

`src/devices/src/virtio/vsock/unix_proxy/unix.rs` — resume a Unix proxy on a guest credit
update only if it was waiting for credit. Upstream marked even closed proxies as connected
and resumed polling their sockets for input.

`src/devices/src/virtio/vsock/unix_proxy/unix.rs` — hand the Unix proxy to the reaper
on host EOF. Upstream reset the guest connection and stopped polling the socket. Without
a hang-up event, the proxy and socket could stay open until the VM stopped.

`src/devices/src/virtio/vsock/{muxer_rxq.rs,timesync.rs,unix_proxy/mod.rs,tsi_stream/mod.rs,
tsi_dgram/{unix.rs,windows.rs}}` — initialize every header field when writing a packet to a
guest RX buffer. These buffers can retain stale values. Upstream left `flags` unset on data
packets and on the following control packets, which also retained other fields.

- `OP_REQUEST` and `OP_RESPONSE` retained `fwd_cnt`.
- Credit packets retained `len`.
- TSI responses and time-sync packets retained `buf_alloc` and `fwd_cnt`.

Linux updates peer credit from each packet, so a stale `fwd_cnt` could skew the guest's credit.

`src/devices/src/virtio/vsock/{unix_proxy/{mod.rs,unix.rs,windows.rs},mod.rs,muxer.rs,
muxer_thread.rs}` — use nonblocking sends to host Unix sockets on Unix hosts. Upstream's
blocking `send` let one slow reader, such as a paused `vk publish` client, stall the device
thread and every vsock connection in the VM. On Windows, `do_shutdown` now returns the
required update, but `send` still blocks.

Queue unsent guest data per connection and retry when the socket becomes writable. Credit
only bytes the socket accepts. The advertised window (`CONN_TX_BUF_SIZE`) drops from 8 MiB
to 1 MiB for all connections, including TSI, and bounds the queue. Reset the connection if
the unsent data would exceed that limit, a packet exceeds its buffer or the host peer is
gone. The queue limit relies on the accurate credit updates described above.

Send a credit update after each quarter window. Upstream waited for half the guest's buffer,
which deadlocked guests with buffers larger than twice the window. TSI stream proxies
(`tsi_stream/{unix.rs,windows.rs}`) and the Windows Unix proxy still use that threshold,
so guest buffers over 2 MiB can stall them. Virtkit uses none of these proxies.

Drain the queue before completing a guest send shutdown or resetting on host EOF. Full
guest shutdown starts the reaper's 5 s timeout. Stop polling for input when the guest stops
reading because a socket shut for reading reports readable and returns EOF.

Both the muxer thread and the device thread (via `locked_update`) update polling before
unlocking the proxy so a stale change cannot overwrite a newer one. Apply the rest of the
update after unlocking the proxy map because it may remove the proxy. Ignore events the
proxy no longer polls for and guest shutdowns after reset. See `unix_proxy::unix::tests`.

`src/devices/src/virtio/vsock/{muxer.rs,muxer_thread.rs}` — log "deferring proxy removal"
and "immediately removing proxy" at debug. Upstream logs once per closed connection at
info on the device thread and warn on the muxer thread. The `vk publish` VM probe alone
triggered a warning every 5 s.

### Guest PMU (forward-ported from the 1.19 tree)

`src/cpuid/src/transformer/{mod.rs,intel.rs}` + `src/libkrun/src/vmm/{resources.rs,
linux/vstate.rs,builder.rs}` + `src/libkrun/src/api/vmm_builder.rs` — `VmmBuilder::pmu(true)`
keeps CPUID leaf 0xA as KVM reports it instead of zeroing it (`VmSpec::with_pmu_enabled`,
carried by `VcpuConfig::pmu_enabled`), so KVM's vPMU backs in-guest `perf` hardware events.
Off by default, as upstream: host counters widen the side-channel surface. Used by `vk run --pmu`.

With the switch off, the VM's vPMU is also turned off at VM level
(`KVM_CAP_PMU_CAPABILITY` / `KVM_PMU_CAP_DISABLE`, before any vCPU exists), and on AMD the AMD
transformer clears `PERFCTR_CORE` (0x80000001 ECX bit 23) and zeroes PerfMonV2 (0x80000022,
which 2.0 no longer hides by clamping the largest extended leaf), as Intel's leaf 0xA is: CPUID
alone hid the PMU only on Intel. A host KVM without the capability (Linux < 5.18, or its vPMU
off already) is left as it is. The SEV/TDX builds do not turn the vPMU off. Covered by
`test_update_perf_mon_entry` and `without_a_pmu_amd_hides_its_core_counters`.

### ACPI power-off, power button and reset (forward-ported from the 1.19 tree)

`src/arch/src/x86_64/{acpi.rs,layout.rs}` + `src/arch/Cargo.toml` — with ACPI enabled, the
tables describe fixed hardware instead of a HW-reduced platform. The FADT carries the PM1 event
and control blocks at `ACPI_PM_BASE` (0x600), the SCI on `SCI_GSI` (9), the reset register
(0x60C, value 1), `SLP_BUTTON` and `RESET_REG_SUP`, and points at a 64-byte-aligned FACS.
The DSDT defines `\_S5`; the MADT's interrupt source override sets the SCI to edge/high,
matching its irqfd. No SMI command port. The PM timer is added for UEFI firmware, and a GPE0
block for VM snapshots, declared only when the VM has a generation ID (both under "UEFI
firmware and Windows guests" below). arch's `zerocopy` enables `derive` for the override
structure, which `acpi_tables` lacks. Covered by `x86_64::acpi::tests`.

`src/devices/src/legacy/{acpi_pm.rs (new),mod.rs}` + `src/libkrun/src/vmm/{builder.rs,
device_manager/legacy.rs}` — the `AcpiPm` PIO device serves that block. An S5 write to PM1a_CNT
fires the Vmm exit event for power-off; writing the reset value to the reset register fires
it for reset. The host's shutdown eventfd latches PWRBTN_STS and raises the SCI (an irqfd on
GSI 9, reserved by the MMIO and PCI IRQ allocators) so the guest's fixed-feature power button
driver runs an orderly shutdown. `VmmBuilder::shutdown_support(true)` also creates that
eventfd on x86_64 Linux, and `VmmHandle::shutdown` writes it. Building with shutdown support
on x86_64 Linux requires `acpi(true)`; otherwise shutdown would do nothing.
Covered by `acpi_pm::tests`.

The fixed-hardware FADT is built on every x86_64 host, but `AcpiPm` and the SCI irqfd exist on
Linux only: a Windows (WHP) guest with ACPI on is told about a PM1 block, SCI and reset
register nothing serves, so its S5 power-off goes nowhere. virtkit only boots Linux hosts.
2.0's other table choices stay: no `IAPC_VGA_NOT_PRESENT`, MADT `PCAT_COMPAT` clear, and no
Local APIC NMI entry. `0xcf9` (PCI reset control) is not served, as in the 1.19 tree.

`src/libkrun/src/vmm/{mod.rs,linux/vstate.rs}` + `src/devices/src/legacy/i8042.rs` — a guest
reset (triple fault, `KVM_SYSTEM_EVENT_RESET`, the i8042 `0xFE` command or the ACPI reset
register) exits with `KRUN_EXIT_GUEST_RESET` (154) instead of 0, so a supervisor can tell a reboot
from a power-off and relaunch the VM; a shared `reset_flag` carries the distinction for the
device-driven paths. `linux/vstate.rs` is shared, so aarch64 Linux's triple fault and PSCI
`SYSTEM_RESET` exit 154 too. A reset outranks a guest-set exit code, and a guest kernel panic
under `reboot=k panic=-1` is a reset: a supervisor that relaunches on 154 relaunches a panicking
guest. `src/libkrun/src/api/mod.rs` re-exports `KRUN_EXIT_GUEST_RESET` for a supervisor to
match on.

### virtio-pci parity with the 1.19 tree (on top of PR #875)

`src/devices/src/virtio/{msix.rs (new),mod.rs,pci.rs}` + `src/devices/src/legacy/{gsi.rs (new),
mod.rs}` + `src/libkrun/src/vmm/device_manager/kvm/pci.rs` — MSI-X for the PR #875 transport,
which only had INTx. An MSI-X capability closes the capability list, with a two-vector table at
BAR0 0x4000 and its PBA at 0x5000 (device config is now bounded to 0x1000 bytes). The common
config keeps the vectors the driver picks, an unknown one reading back as NO_VECTOR; once MSI-X
is enabled an interrupt goes to the driver's vectors (a queue event to every distinct vector a
queue is mapped to, the device not naming the queue) and never to INTx; enabling MSI-X
deasserts an INTx left pending, and a device reset drops pending PBA bits. Only naturally
aligned 4- and 8-byte table and PBA accesses reach the MSI-X state; others read all ones.
`MsixConfig` and `GsiRoutes` are the 1.19 tree's: each vector has an eventfd registered as a
KVM irqfd on its own MSI GSI above the IOAPIC pins, and a message write re-commits the full
`KVM_SET_GSI_ROUTING` table (default IOAPIC/PIC routes plus the MSI ones). Routes stay
installed while the function is masked (a masked signal goes to the PBA, replayed on unmask);
only disabling MSI-X removes them, since KVM resolves a deferred irqfd injection's route late
and would drop it. Each queue's notification register gets an ioeventfd on the queue eventfd,
so a kick no longer traps to the VMM thread; when the guest relocates BAR0 the transport tells
the VMM (`on_bar0_moved`), which moves the ioeventfds with it, so none is left to swallow writes
at the old address. They stay armed while the guest turns memory decoding off (the trapping path
then answers nothing). Re-enabling bus mastering on a live device wakes every ready queue: a kick
that came through the ioeventfd while it was off was read by a worker that could pop nothing. A
device that refused its reset is not woken. A kernel that clears bus mastering at shutdown without
resetting the device (as before a kexec) leaves it live: its old rings are woken when the next
kernel sets bus mastering, until that kernel resets it.

`src/arch/src/x86_64/{layout.rs,mod.rs,acpi.rs}` + `src/libkrun/src/vmm/{device_manager/shm.rs,
builder.rs}` + `src/devices/src/virtio/pci.rs` — shared-memory regions (virtio-fs DAX windows)
over virtio-pci. Regions are carved from a fixed span (`SHM_MEM_START`, 64 GiB at 64 GiB) that
the DSDT declares as a 64-bit window of the PCI host bridge, each with a power-of-two size of at
least 2 MiB and a base aligned to it, so a BAR describes it exactly. A guest whose RAM reaches
the span fails to boot (`ShmCreate(OutOfSpace)`) if it asks for a window on virtio-pci;
vk-driver keeps that from happening: it gives a guest with more than `DAX_MAX_GUEST_MIB` of RAM
no windows, and drops windows past `DAX_TOTAL_MAX`. The transport pins BAR2/BAR3 (64-bit,
prefetchable memory) on the region, answering size probes, and describes it with a
`VIRTIO_PCI_CAP_SHARED_MEMORY_CFG` capability (`virtio_pci_cap64`, region id 0); only virtio-fs
may carry a region. The builder's refusal of shared memory over PCI now applies to the GPU
region only.

The fixed span is for virtio-pci only: on virtio-mmio, regions keep upstream's page-aligned
placement above the guest's RAM, unbounded, and the GPU region (MMIO-only) with them. The DSDT
declares the span only if guest RAM stays below it and the guest boots without the
paravirtual BIOS. Covered by `shm::tests` and
`the_shm_window_is_declared_only_when_the_guest_has_one`.

`src/libkrun/src/vmm/device_manager/kvm/pci.rs` + `src/devices/src/virtio/pci.rs` — devices
beyond the INTx range (GSIs 5–23 except 8 for the RTC, 9 for the SCI, and 14 and 15 with the
IDE controller) use MSI-X alone.
They get interrupt pin 0, line 0xff and no `_PRT` entry. Bus 0 limits the count to 31 devices.

`src/arch/src/x86_64/acpi.rs` — `_PRT` uses 0xFFFF for all functions of a slot
(ACPI 6.5 § 6.2.13). Windows 7 requires this wildcard. With a specific function number,
viostor found no INTx interrupt on first boot, before MSI-X setup, and Windows stopped
with INACCESSIBLE_BOOT_DEVICE (0x7B). Each routed slot has one function on INTA.
Linux compares only the slot. The DSDT test checks the wildcard.

Covered by the `virtio::pci::tests` (`msix_*`, `with_msix_enabled_*`, `without_msix_*`,
`queue_notify_ioevents_*`, `a_shared_memory_region_*`, `a_device_without_intx_*`,
`bus_master_reenable_*`), the `virtio::msix` tests
(masked-function routes: `function_mask_keeps_routes_only_disable_clears_them`,
`function_mask_defers_route_updates_and_replays_pending`) and the `legacy::gsi` tests.

### Interrupt trigger mode

`src/arch/src/x86_64/acpi.rs` — the DSDT declares virtio-mmio interrupts edge-triggered.
Each one is a one-shot KVM irqfd pulse with no resample fd; declared level (upstream), the
IOAPIC drops a pulse that arrives while the previous one awaits its EOI, and a busy guest then
waits forever on I/O that already completed. Covered by
`virtio_mmio_interrupts_are_edge_triggered`.

`src/devices/src/virtio/{pci.rs,device.rs}` — a reset the device cannot perform (vsock
implements none, nor net on a Windows host) reads back as done. Linux's virtio-pci driver
polls the status until it reads 0 after writing 0 (`vp_modern_set_status`), which recent kernels
do to every device at reboot and power-off, so the guest hung there and never reached its ACPI
reset or S5. The transport drops its own state as for a reset, but the device stays failed
underneath, its workers running, and the status reads 0 from then on (hiding FAILED): a later
re-initialization gets no further than its first write and gives up (Linux at FEATURES_OK)
rather than activating it twice. vk relaunches the VM on a reset, so nothing reuses the rings. A
FAILED the driver wrote itself is now cleared by a reset, as the spec has it, instead of making
a resettable device look like one that cannot reset. Covered by
`a_reset_the_device_cannot_do_still_reads_back_as_done` and
`a_driver_written_failed_is_cleared_by_a_reset`. The balloon now resets (see below).

### virtio-balloon inflation and sizing

`src/devices/src/virtio/balloon/{device.rs,event_handler.rs,mod.rs,pages.rs (new),policy.rs
(new),ticker.rs (new)}` + `src/libkrun/src/vmm/{mod.rs,builder.rs}` +
`src/libkrun/src/api/device_builders.rs` — the balloon discards the guest RAM behind the 4 KiB
PFNs on the inflate queue. Inflation and free page reporting discard only whole host pages
within `AttachContext::ram_ranges`. This excludes firmware (at its configured address on x86_64,
below RAM on aarch64), shared-memory windows and, on Unix, the kernel bundle mapped without
ownership. Free page reports outside guest memory no longer cause a panic.

On Linux, `MADV_REMOVE` punches holes in shared file-backed RAM (vhost-user's memfd) and
`MADV_DONTNEED` discards the rest. Failed discards are logged and excluded from the byte count.
With transparent huge pages enabled, khugepaged can collapse a partly ballooned 2 MiB extent
again, reducing the memory the host reclaims.

Inflation skips PFN 0. Until 2026, virtio-win's driver for 64-bit Windows sent 64-bit PFNs
(kvm-guest-drivers-windows#1663). Read as 32-bit entries, each PFN was followed by a zero.

The device reads at most 1 MiB per inflate or statistics buffer. It warns only if another
readable descriptor follows that limit. It accepts the driver's writes to `actual`. A reset
clears both counts. Snapshots store `num_pages` and `actual` unless both are zero. Older builds
can restore only snapshots with no saved balloon state. Covered by the `balloon::{pages,device}`
tests and `ram_is_the_owned_regions_below_shared_memory_but_the_firmware`.

virtio-win waits at most 1 s for the device to return a buffer, then goes on. Its deflation
overwrites the PFN table shared with the inflation still queued, and frees the pages before it
notifies the device, so discarding a stale inflation would destroy memory Windows uses. The
driver's worker thread writes `actual` after each inflation or deflation, an exit handled under
the device lock. The device serves the inflate queue in that write as well as on its
notification, and holds the lock from reading the PFNs until it has discarded the pages. The
driver therefore cannot reach a deflation while one of its inflations is queued or half served,
however late the event loop runs. (On removal the driver deflates in a loop with a single write
at the end, but its last inflation was followed by one.)

As a second check, an inflation followed by another buffer on either queue is returned without
discarding, which only leaves memory unreclaimed. It covers a write of `actual` that could not
serve the queue: bus mastering off, or a snapshot from a build that did not. Linux waits for
each buffer and is unaffected.

What remains exposed is a driver that frees ballooned pages before it queues the deflation,
without having written `actual` since inflating them. Linux does not, nor does virtio-win since
it gained virtio 1.0 support in 2016 (no older one drives this device). QEMU discards in queue
order with neither check. Covered by `an_inflation_is_over_once_the_driver_writes_actual`,
`a_write_of_actual_with_a_deflation_waiting_discards_nothing`,
`a_deflation_waiting_keeps_the_inflation_before_it_from_discarding` and
`only_the_last_of_several_inflations_waiting_is_discarded`.

On Linux hosts, `BalloonDevice::size_from_guest_stats` enables sizing for drivers such as
virtio-win that negotiate the statistics queue without free page reporting. A 1 s timerfd on the
device's event loop returns the held buffer to request a fresh sample. The device ignores the
first sample after activation because virtio-win sends an empty buffer and a snapshot may replay
one already read. `policy.rs` uses subsequent samples with usable memory statistics to preserve
a reserve for the guest. It raises the target gradually. One sample under the reserve sets it to
zero, and it stays there for two minutes. Each change triggers a configuration interrupt. While
`actual` differs from the target, the device repeats the interrupt on ticks 1, 2, 4, …, 64, then
every 64 ticks. Ten ticks without a usable sample set the target to zero, or three when the last
one was less than a quarter of the reserve above it. A tick with `Vmm::paused_flag` set clears
the missed sample count. Covered by the `balloon::{policy,device}` tests.

Ballooned pages count against Windows' commit limit, which the statistics do not include. A
guest whose pagefile cannot grow refuses a large allocation while plenty of memory looks
available, so the policy does not release the balloon.

Without `size_from_guest_stats` the device never asks for statistics or raises the target. vk
calls it only for an explicit reclaim policy, because of that limit and because returned memory
refaults 4 KiB at a time, at about 20 MB/s where the host is itself a VM. A balloon a snapshot
restores inflated into a device without sizing gets a target of zero and a configuration
interrupt when the event loop first runs. That is after `VirtioPciTransport::restore_state`,
which refuses a device not in the snapshot's state, and after the interrupt controllers are
restored. Covered by `a_balloon_restored_inflated_but_not_sized_is_released`.

### No split irqchip with virtio-pci

`src/libkrun/src/{vmm/builder.rs,api/vmm_builder.rs}` — the split irqchip and virtio-pci MSI-X
cannot share KVM's GSI routing table. Under a split irqchip KVM rejects the in-kernel IOAPIC and
PIC entries every `GsiRoutes` commit includes, so its MSI-X routes never install, and the
userspace IOAPIC's own full-table commits would drop them anyway. `VmmBuilder::build` refuses the
combination, with `PciRequiresKernelIrqchip` as the backstop in `build_microvm`. vk never enables
the split irqchip; the check guards libkrun's own API. Covered by
`pci_with_the_split_irqchip_is_refused`.

### virtio-fs stall check

`src/devices/src/virtio/{fs/worker.rs,queue.rs}` — every 10s, busy or idle, a virtio-fs worker
checks its queues for a notification that went missing, from rings that held work and did not
move since the previous check: chains the driver made available and the worker never popped (a
kick it did not see), and, with `VIRTIO_F_EVENT_IDX`, completions published past the
`used_event` the driver last wrote (an interrupt it did not get). A deadline rather than an idle
timeout, because under `EVENT_IDX` the completions after a lost interrupt raise none either,
while the guest's other submissions keep the worker busy. Either left a guest request blocked:
a CI job sat 3 hours in a `READDIR` on an overlay's virtio-fs lower layer, freed within seconds
by one more `readdir`. The worker logs the ring indices as a `virtio-fs <share>: … suspected
lost kick` or `… suspected lost interrupt` warning in the VMM log, then serves the chains or
signals again. Each warning also gives the transport's interrupt state: for virtio-pci MSI-X
enabled and function mask, per vector its mask, PBA bit, GSI and whether its route is installed,
the vectors the driver mapped and the ISR; for virtio-mmio its interrupt status. A stall that
comes back at the same positions, the recovery not getting through, is logged at debug level
until the ring moves. A `used_event` of 0 behind published entries is a stall of its own:
Linux (since 5.13) writes 0 there when it disables callbacks and its last consumed index when it
turns them back on, and virtio-fs keeps them off only while it drains the ring, so a ring left
there is a driver that stopped draining, or one whose interrupt was lost right after its index
wrapped to 0. Neither tells the device how many completions are unconsumed. The worker logs `…
callbacks off or index wrapped, suspected lost interrupt` and signals again; a driver with nothing
new ignores it. A guest whose vCPUs stay descheduled for 10-20s mid-drain warns the same way, as it
already does with callbacks on.
A ring whose `next_used` wrapped to exactly 0 reads as fresh, so callbacks left off right there,
once per 65536 completions, still go undetected. While bus mastering is off neither ring is read.
An idle share costs one wakeup per 10s. Covered by
`stall_check_reads_unpopped_chains_and_unconsumed_completions`,
`after_a_lost_interrupt_later_completions_ask_for_none`,
`a_used_event_of_zero_reads_as_callbacks_off`, `stall_check_reads_nothing_with_bus_mastering_off`,
`a_stall_needs_two_checks_on_an_unmoved_ring`, `a_moving_ring_never_stalls`,
`an_idle_ring_never_stalls`, `callbacks_left_off_behind_completions_are_a_stall`,
`more_chains_pending_than_the_queue_holds_are_not_a_lost_kick`,
`a_stall_the_recovery_does_not_clear_is_warned_once` and
`describe_names_masks_pending_bits_and_routes`.

### virtio-fs request polling

`src/devices/src/virtio/fs/worker.rs` — a worker that served its request ring watches it for
a while before asking the guest for a kick and sleeping: up to 100 µs on an x86-64 Linux
host whose CPUID advertises a hypervisor and that has more than one CPU, not at all
elsewhere. A hypervisor may hide that bit; `VK_VIRTIOFS_POLL_US` in the VMM's environment
sets the longest window instead, in microseconds (at most 1000, 0 for none). A guest sending
one request on the reply to the last pays a kick for each that finds the worker asleep: a VM
exit, tens of microseconds under nested virtualization, and a wakeup of the worker. On such
a host, 100 µs took a create/write/unlink microbenchmark from 35s to 28s over three runs
each: a create from 533 to 461 µs, a 4 KiB write from 815 to 595 µs, an unlink from 275 to
202 µs. The worker's CPU rose from a quarter of a core to nearly a whole one for the length
of the burst, the VMM's total per operation staying level as the vCPUs' halt polling fell.
The window adapts: a kick that even the longest window would have missed halves it, down to
closed, and one it would have caught restores it, as does a request caught while watching. A
kick is timed when the worker handles it, late by the worker's own wakeup, so a closed window
opens for a try every 16 kicks; a kick whose request was already served is ignored. The
worker watches an empty ring for at most 1ms after a kick: past that it sleeps as soon as the
ring is empty, so watching adds at most that to what the hiprio queue and the stop request
wait behind a busy ring. Linux only; the stall check's recovery never polls.
`fs_nested_poll_window()` (`src/libkrun/src/api/`) tells the embedder when the host was
found virtual and its workers poll for it, for vk to say so at boot.
Covered by `the_poll_window_closes_on_far_kicks_and_reopens_on_a_near_one` and
`a_poll_window_of_zero_stays_closed`.

### virtio-fs flush on close

`src/devices/src/virtio/fs/linux/passthrough.rs` + `fuse.rs` — an OPEN reply carries
`FOPEN_NOFLUSH` for an open that can only read (`O_RDONLY` without `O_TRUNC`) a regular file
on ext2/3/4, XFS, btrfs or tmpfs, so a guest that knows the flag (Linux 5.16) sends no FLUSH
for the closes of that descriptor; the RELEASE of the last one stays. The FLUSH handler
closes a duplicate of the host descriptor, which reaches no filesystem code where regular
files have no flush of their own. Every other filesystem keeps its FLUSH, the network and
stacked ones among them, where a close reports write errors or reaches another filesystem's
flush. The answer is kept with the inode, not decided for the share as declining FLUSH would
be (a `no_sync` share still does): a filesystem mounted under the share later gets its own.
A file of the root's mount takes the root's answer, asked once; one of another mount costs a
`statfs` at its first such open. Write opens keep FLUSH too: with the flag the guest also
skips, on close, writing out what it holds for the file and reporting a failed write-out,
which is what brings a shared mapping's changes to the host when its descriptor closes. That
also means a read-only descriptor's close no longer writes out what another descriptor's
mapping dirtied: the writer's own close, its unmapping and the guest's periodic write-out
still do. The guest ignores the flag on a share with the writeback cache. Read-only, 1516
opens of a tree sent no FLUSH, for one each before.
Covered by `only_regular_files_on_filesystems_without_a_flush_close_idle`,
`a_read_only_open_skips_flush_where_the_host_close_is_idle` and
`a_share_that_declines_flush_never_asks_to_skip_it`.

### virtio-fs held-inode count

`src/devices/src/virtio/fs/linux/passthrough.rs` + `src/libkrun/src/api/{device_builders.rs,
mod.rs}` — `fs_held_inodes()` counts inodes looked up and not forgotten across all shares
in the process, plus each share's root. Each holds an `O_PATH` fd. The guest forgets an inode
when it leaves its dentry and inode caches, so a long-lived guest with spare memory can
exhaust `RLIMIT_NOFILE`. The count lets virtkit request cache drops before that.
Covered by `held_inodes_follow_lookups_forgets_and_teardown`.

### virtio-fs descriptor starvation

`src/devices/src/virtio/fs/{fd_pressure.rs,mod.rs,worker.rs,linux/passthrough.rs}` +
`src/libkrun/src/api/{device_builders.rs,mod.rs}` — under a low `RLIMIT_NOFILE`, walks of
large trees no longer silently truncate directory listings. With a reclaimer, requests can
wait for the guest to forget inodes.

- READDIRPLUS lists an entry it cannot look up (out of descriptors, or gone) with inode 0,
  which the guest takes as an entry without attributes and looks up when it needs one.
  Failing the request instead ended the guest's `getdents` early (busybox `find` and `ls`
  ignore that error) and leaked the references of the entries already looked up for the
  reply. The guest's subsequent LOOKUP can wait for a descriptor. If it fails, the
  walker reports the error.
- A lookup of a new inode past three quarters of the soft limit (held inodes across the
  process) fails with `EMFILE`, leaving the rest to open files, to the directories a
  handle-less READDIR opens, and to the VMM. Lookups that finish a create, mkdir, mknod,
  symlink or link are not capped.
- An embedder can wait in `fs_wait_starved()` to ask the guest to drop its caches when
  descriptors run out. LOOKUP, OPEN, OPENDIR and handle-less READDIR and READDIRPLUS wake
  the reclaimer if they run out of descriptors before changing anything. The worker can
  defer up to 64 such requests. It keeps both queues running so the guest can send FORGET
  on one and flush data on the other during a cache drop (`sync()` sends SYNCFS).
- When `fs_released_inodes()` advances, the worker retries deferred requests before new
  ones so they get first use of descriptors freed by FORGET. It also retries every 10 ms
  in case other descriptors have closed. The counter tracks inode descriptors released
  across the process since startup, even if new lookups bring the held count back up.
- Each inode release restarts the 5 s wait. A FUSE INTERRUPT leaves it unchanged. After
  5 s without a release, a request still short of descriptors returns the last descriptor
  error (`EMFILE` or `ENFILE`). New requests that run out of descriptors then fail immediately
  for 30 s or until an inode is released, whichever comes first. Without a reclaimer,
  they always fail immediately.

Covered by `a_share_past_its_cap_lists_every_entry_and_refuses_lookups`,
`a_share_out_of_descriptors_lists_every_entry` (in a child under a soft limit of 128),
`a_deferred_request_waits_while_inodes_are_released`,
`giving_up_lasts_until_its_time_or_a_released_inode` and virtkit's
`tests/virtiofs-fd-limit-e2e.sh`.

### Per-request allocations

`src/devices/src/virtio/{descriptor_utils.rs,file_traits.rs}` — a transfer that fits the
chain's first descriptor hands that one slice to its consumer instead of collecting a list,
and a positional read or write of one non-empty slice is a plain `pread64`/`pwrite64`
rather than a vectored call through an allocated `iovec` array. An empty slice stays
vectored: `pread64` on a directory fails where `preadv64` reads nothing.
Covered by `write_from_at_must_not_overread_past_count`.

`src/devices/src/virtio/fs/linux/passthrough.rs` — a directory read reuses its thread's
`getdents64` buffer, kept only up to 64 KiB.
Covered by `readdir_at_eof_does_not_replay_the_cached_buffer`.

`src/devices/src/virtio/fs/{server.rs,augment_fs.rs,linux/passthrough.rs}` — a request's
variable part is decoded on the worker's stack when it fits 512 bytes, an inode is reopened
through a `/proc/self/fd` name formatted on the stack, and the virtual-entry overlay looks a
name up without copying it into a key.

`src/devices/src/virtio/descriptor_utils.rs` — the descriptor lists of `Reader` and
`Writer` return to a per-thread pool when dropped, so a worker parsing one chain after
another reuses them; splitting a list draws from the same pool. The pool keeps four lists,
none longer than 1024 descriptors.

### zstd-compressed kernel images

`src/libkrun/src/vmm/builder.rs` + `src/libkrun/Cargo.toml` — a zstd-compressed kernel image
(`KernelFormat::ImageZstd`) is decoded with `zstd-codec` (through `zstd-codec-cpu`) instead of
the `zstd` crate, which this workspace now links only into the block device tests.

### Not carried from the 1.19 tree

- Initrd placement below 4 GiB: upstream in 2.0.
- `IRQ_MAX` 23: upstream. The MP table's routing of all 24 IOAPIC pins is not carried: the MP
  table only matters with `acpi=off`, which vk never sets.
- The early 16550 COM1 console in `builder.rs`: superseded by `VmmBuilder::add_serial_console`.
- The legacy PCI host bridge, virtio-pci INTx transport and per-slot allocation: PR #875.
- `krun_disable_balloon`: 2.0 attaches no implicit balloon; vk adds one when it wants it.
- The `krun_*` C entry points (`krun_add_virtiofs*`, `krun_set_pmu`, `krun_set_block_dirty_socket`,
  …): replaced by the Rust builder setters above.
- The VM name for the 15-byte `comm` (`krun_start_enter` reading `VIRTKIT_VM_NAME`): vk-driver
  sets it itself.

### Building off Linux x86_64

`src/devices/src/virtio/{mod.rs,device.rs}` — the virtio-pci transport builds on Linux x86_64
only, where the VMM attaches it: it depends on the KVM-only MSI-X state and GSI routing, and the
macOS build stopped compiling once they came in. Its bus-master gate is gated with it.

### Tests on current KVM

`src/arch/src/x86_64/linux/regs.rs` — `test_setup_sregs` gives its vCPU KVM's supported CPUID
before setting long-mode sregs: KVM refuses `EFER.LME` (`EINVAL`) on a vCPU whose CPUID lacks
long mode, as a fresh vCPU's does, so the test failed where the VMM itself works.

`src/libkrun/src/vmm/linux/vstate.rs` — `test_vcpu_kick` gives the kick's signal handler up
to 60 s to run instead of ten 100 ms polls, which a loaded host could outlast.

`src/devices/src/legacy/x86_64/cmos.rs` — in test builds only, the periodic ticker records the
generation and first deadline it last started counting for (`IrqState::armed`), so
`a_rate_change_restarts_the_period` checks the restarted period against the clock rather than
timing the next edge.

### Indirect descriptors

`src/devices/src/virtio/queue.rs` — follow `VIRTQ_DESC_F_INDIRECT` at the head of a chain
or after direct descriptors. No device offers `VIRTIO_RING_F_INDIRECT_DESC`, but the Windows
viosock driver posts indirect buffers anyway. Rejecting all its receive buffers kept vsock
connections from reaching the guest.

The queue rejects tables with an invalid length or first entry. A bad later entry or a
nested table ends the walk. The queue logs the first refusal as a warning and subsequent
refusals at debug level. The `test_indirect_*` tests cover both chain layouts.

### Queues outside guest memory

`src/devices/src/virtio/{device.rs,queue.rs}` — the transport activates a device only when
`Queue::is_valid` accepts each ready queue, and closes the others: they read as empty. Reading a
ring outside guest memory otherwise panicked the VMM. A refused device reads as FAILED until the
driver resets it. `is_valid` now accepts a ring that ends where guest memory does, and rejects
one that spans a hole. Covered by `a_device_with_a_ring_outside_guest_memory_is_not_activated`,
`a_queue_left_disabled_is_empty_wherever_its_rings_are` and `test_queue_validation`.

### KVM internal errors

`src/libkrun/src/vmm/linux/vstate.rs` — on `KVM_EXIT_INTERNAL_ERROR`, libkrun logs the
vCPU ID, suberror and data words. Suberror 1 means KVM could not emulate an instruction.
On x86_64, libkrun also logs `rip`, the `cs` selector and base, `cr0`, `cr3` and `efer`,
or the read error for each unavailable register set.
`internal_error_detail_bounds_the_data_words` checks that the log respects both `ndata`
and the data buffer length.

### UEFI firmware and Windows guests

`src/devices/src/legacy/acpi_pm.rs` + `src/arch/src/x86_64/acpi.rs` — the ACPI PM timer: a
free-running 32-bit counter at 3.579545 MHz at `ACPI_PM_BASE + 8` (0x608), declared in the FADT
(`PM_TMR_BLK`, `X_PM_TMR_BLK`, `TMR_VAL_EXT`). UEFI firmware's delays poll it (edk2's
`AcpiTimerLib`), and Windows calibrates against it. Covered by
`the_pm_timer_counts_at_3_58_mhz` and the FADT test.

`src/devices/src/pci.rs` + `src/libkrun/src/vmm/device_manager/kvm/pci.rs` — a host bridge at
00:00.0 (`PciHostBridge`, 8086:0d57, class 06/00/00, cloud-hypervisor's IDs). OVMF's CloudHv
platform library identifies the platform by that function's device ID and stops in a dead
loop on any other, or none; with it, `CLOUDHV.fd` (cloud-hypervisor's edk2 build, booted as a
PVH ELF) reaches its boot manager. Covered by
`the_host_bridge_identifies_itself_and_ignores_config_writes`.

`src/arch/src/x86_64/{layout.rs,acpi.rs}` + `src/libkrun/src/vmm/{builder.rs,
device_manager/kvm/pci.rs}` — the 32-bit hole starts at 3 GiB (1 GiB, as cloud-hypervisor lays
it out) instead of 3.25 GiB. CloudHv firmware reassigns PCI BARs from 3 GiB up, where
they landed on guest RAM (which reached 3.25 GiB) or, past it, on addresses nothing routed. The
range 3 GiB–3.25 GiB is now a second BAR window (`PCI_MMIO32_LOW_*`), declared in the host
bridge's `_CRS`, and virtio-mmio devices start above it (`MMIO_DEVICES_START`). Covered by
`the_host_bridge_declares_the_low_bar_window`.

`src/devices/src/legacy/x86_64/cmos.rs` — an MC146818 RTC on every host; upstream emulated it
only on Windows hosts and served plain NVRAM elsewhere. Time fields read the host clock plus a
guest-set offset. Register B selects BCD or binary and 12- or 24-hour mode; its SET bit holds
the clock during field writes. Register A shows an update in progress in each second's last
244 µs, C reads the periodic interrupt's flags (below) and D reads valid-RAM-and-time. edk2's
`PcRtc` reported "Device Error" against plain NVRAM and stopped the boot; Windows also reads and
sets the clock through it. Memory-size bytes remain read-only. Covered by the tests in that file.

The same file raises the RTC periodic interrupt on IRQ 8 through an irqfd (`rtc_evt`) created
in `device_manager/legacy.rs` and registered on GSI 8 in `vmm/builder.rs`. With register B's
PIE set, it ticks at the period register A selects. Reading register C returns IRQF|PF and
clears the flags; unacknowledged ticks raise no further edge. Clearing PIE clears IRQF; the
ticker sleeps while PIE is clear or register A selects no period. Snapshots omit register C's
flags; restore parks the ticker until `vmm/mod.rs` has restored the irqchip. Without an HPET,
Windows 10's HAL needs it as its clock timer; without ticks its installer bug-checked with
`HAL_INITIALIZATION_FAILED` (0x5C, 0x110) before any output. The alarm and update-ended
interrupts remain unimplemented. Covered by the periodic-interrupt tests in that file.

`src/arch/src/x86_64/layout.rs` + `src/libkrun/src/vmm/{builder.rs,device_manager/kvm/{mmio.rs,
pci.rs}}` — both virtio IRQ allocators use `next_virtio_gsi` to skip `RTC_GSI` (8) and
`SCI_GSI` (9). The fourth INTx function gets GSI 10. Covered by
`the_virtio_gsis_skip_the_rtc_and_the_sci`.

On Windows Server 2008 R2, the virtio drivers stayed on INTx. When the fourth function's
driver started, Windows reprogrammed pin 8 for level-triggered, active-low INTx. Without
an HPET, the HAL relied on the RTC tick. Losing it left every vCPU halted with no pending
interrupts. Guests using MSI-X left INTx unwired, hiding the conflict.

Earlier snapshots retain a `_PRT` that routes the fourth function to GSI 8 and functions
5–17 one GSI below their new assignments. The eighteenth function had GSI 23 and now has
no INTx route. Affected INTx guests had already hung, so the snapshot version is unchanged.

`src/devices/src/virtio/pci.rs` — enabling a queue copies its size from `queue_size`, which
resets to the maximum. edk2 leaves that register unchanged; the queue itself started at size 0,
so requests remained pending, none could be popped and the block worker spun. Linux always
writes the size, hiding the fault. Covered by
`a_queue_enabled_without_a_size_write_keeps_the_maximum_size`.

`src/arch/src/x86_64/acpi.rs` — the XSDT lists the FACS as well as the FADT pointing at it. edk2's
CloudHv platform rebuilds the tables from the XSDT entries (plus the FADT's DSDT); a FACS it never
saw makes its table driver zero the FADT's `FIRMWARE_CTRL`, and Windows stops on
`ACPI_BIOS_ERROR (0x11, 3)`. Linux logs the FACS twice and is otherwise unaffected. Covered by
`setup_acpi_places_an_aligned_facs` and `setup_acpi_adds_mcfg_to_xsdt`.

`src/devices/src/virtio/console/device.rs` — reopening a running port is a no-op. Its queues
move into its I/O threads on first open and keep running after a guest close. A second open
found no queues and panicked the VMM ("port rx queue should exist"); Windows' qemu-ga closes
and reopens its port. Covered by `a_port_the_guest_closes_and_reopens_keeps_running`.

`src/arch/src/x86_64/acpi.rs` — the DSDT declares COM1 and COM2 only. COM3 and COM4 are still
emulated (as sinks) but share COM1's and COM2's ISA IRQs, and Windows marks every port of a
shared pair as conflicting (code 12), COM1 — the EMS console — included. QEMU declares the same
two. Covered by `dsdt_declares_only_com1_and_com2`.

`src/devices/src/virtio/pci.rs` — every virtio function has QEMU's subsystem IDs, `1AF4:1100`,
instead of `1AF4:0040 + type`. virtio-win's INFs list `SUBSYS_11001AF4` hardware IDs; Windows
binds its drivers through the generic ID anyway, but Windows Setup only installs onto a disk
whose controller matches an exact hardware ID of the driver it was given, and refused a
virtio-blk disk ("Windows needs the driver for device Red Hat VirtIO SCSI controller").
Linux takes a modern device's type from its device ID and ignores the subsystem. Covered by
`advertises_modern_virtio_identity_and_capabilities`.

`src/arch/src/x86_64/linux/hyperv.rs` + `src/libkrun/src/{api/vmm_builder.rs,vmm/resources.rs,
vmm/linux/vstate.rs}` — `VmmBuilder::hyperv(true)` presents KVM's Hyper-V enlightenments: the
leaves `KVM_GET_SUPPORTED_HV_CPUID` recommends take 0x40000000 and KVM's own leaves move to
0x40000100, the SynIC is enabled per vCPU (`KVM_CAP_HYPERV_SYNIC2`; without it the synthetic
timers are hidden), and the guest crash MSRs, the extended hypercalls and the synthetic debugger
(leaves 0x40000080–0x40000082 and its feature bit, as QEMU without `hv-syndbg`) stay hidden. A
KVM built without Hyper-V emulation (`CONFIG_KVM_HYPERV` off, an option since Linux 6.8) fails
`KVM_GET_SUPPORTED_HV_CPUID`: the guest then keeps the plain KVM CPUID, with a warning. The vCPU
loop accepts `KVM_EXIT_HYPERV`: a SynIC exit needs nothing without VMBus, a hypercall left to
userspace gets `HV_STATUS_INVALID_HYPERCALL_CODE`. `KVM_CAP_HYPERV_ENFORCE_CPUID` stays off, so
the hidden features remain reachable to a guest that ignores CPUID; Windows follows CPUID, and
every `KVM_EXIT_HYPERV` is answered. Windows then enables its SynIC on every vCPU and takes the
reference TSC page, synthetic timers and the TLB-flush/IPI hypercalls. Covered by the merge tests
in `hyperv.rs` and, against the host's KVM, `test_configure_vcpu_with_hyperv` in `vstate.rs`.

`src/libkrun/src/vmm/linux/vstate.rs` — `int1` on an AMD host that is itself a VM. An AMD
processor delivers the #DB of an `int1` (ICEBP) past SVM's #DB intercept; under Hyper-V's nested
SVM (WSL2, Azure) KVM gets it as an intercepted #DB with RIP still on the `int1`, injects it
there, and the guest executes the `int1` again, forever (a user-mode `int1` in a Linux guest
loops the same way; Intel hosts, nested or not, are fine). Windows' PatchGuard runs a check that
single-steps an `int1` now and then, and the guest stops answering: a Windows 11 restored from a
snapshot hung 14 to 16 minutes later every time, as it reached the check its snapshot had
scheduled. For a guest with the Hyper-V enlightenments (Windows) on a host found to have the
fault, or as `KRUN_INT1_WORKAROUND` (`1`, `0`) says, each vCPU sets
`KVM_SET_GUEST_DEBUG` (`ENABLE | USE_HW_BP`, no breakpoints of its own) so the guest's #DB exits
come to the VMM (`KVM_EXIT_DEBUG`); `Vcpu::step_over_int1` reads the byte at the exit's PC
through the guest's page tables (not `KVM_TRANSLATE`, a supervisor access that SMAP refuses on a
user page), moves RIP past it if it is an `int1`, sets DR6 from the exit as KVM does when it
delivers a #DB itself, and injects the #DB (`KVM_GUESTDBG_INJECT_DB`). The guest's own hardware
breakpoints are off while it is on (KVM loads the host's DR7, 0). Whether the host has the fault
is probed once per process (`probe_int1`): a throwaway one-page VM runs `int1` in real mode
under a #DB handler that reports the return address on an I/O port, the `int1` itself on a
faulty host, past it elsewhere; a bare AMD or Intel host keeps the guest's breakpoints. Should
the probe fail, an AMD host with the hypervisor bit is taken to have the fault, as before.
`the_int1_probe_answers` runs it against the host's KVM. Checked with a program that
runs `int1` and the PatchGuard sequence (`popf` setting TF, `mov ss`, `int1`) in a Linux guest:
the same traps at the same addresses as on the host, where it looped without this.
Limits: an `int1` behind a prefix (`66 f1`), or outside long mode, is not recognized and still
loops; a single-step trap that lands on an `int1` is not told from the `int1`'s own #DB (on the
faulty host both come with RIP on it), so the `int1` is stepped over unrun. KVM's own
single-step over an NMI window (SVM without vNMI) is no longer absorbed while this is on, so
the guest may get a stray single-step trap if an NMI arrives during another's IRET. A #DB KVM
refuses to queue beside a pending exception (`EBUSY`) is dropped rather than ending the VM.
The page walk is covered by `the_int1_page_walk_follows_the_guest_tables`.

`src/arch/src/x86_64/{acpi.rs,layout.rs,mod.rs}` + `src/devices/src/legacy/x86_64/pvpanic.rs` +
`src/libkrun/src/{api/vmm_builder.rs,vmm/*}` — the ACPI devices a Windows guest expects:
- pvpanic, for every x86_64 guest with ACPI: QEMU's ISA device at port 0x505 (`QEMU0001` in the
  DSDT); a guest's write of PANICKED / CRASH_LOADED is logged. virtio-win's driver binds it
  ("QEMU PVPanic Device").
- `VmmBuilder::vm_generation_id`: Microsoft's VM generation ID, the 16 bytes at
  `VMGENID_ADDR` (the last page of the reserved window below 1 MiB, past the tables) behind a
  `VGEN` device (`QEMUVGID`, `_CID "VM_Gen_Counter"`, `ADDR`); Windows binds its "Hyper-V
  Generation Counter". The caller keeps the ID across boots of one disk.
- The Windows platform (`setup_acpi`'s `windows_platform`, set with the Hyper-V
  enlightenments) shapes the DSDT for Windows:
  - processor objects (`ACPI0007`, `_UID` = MADT id), which Windows binds its processor driver
    to. Not for others: a Linux kernel without cpufreq warns about each.
  - no PS/2 keyboard (`KBD0`, PNP0303). Windows' i8042prt resets the keyboard and our i8042
    answers with an ACK but no self-test result, so every boot waited out a timeout of about
    ten seconds. A headless Windows has no use for the keyboard and resets through the FADT
    reset register. qemu-ga now answers 15.5 s after `vk run` on average over 50 boots,
    instead of 22 s.

Covered by the DSDT and `setup_acpi` tests in `acpi.rs` and the pvpanic test.

`src/libkrun/src/{api/vmm_builder.rs,vmm/builder.rs,vmm/mod.rs,vmm/linux/vstate.rs}` —
`VmmHandle::pause`/`resume` on Linux/KVM, which upstream implements on macOS only (Linux
returned `FeatureDisabled`). The same `VmCtl` channel reaches the event loop, which sends
`Pause`/`Resume` to every vCPU and waits for each to answer: the vCPU's kick signal sets
`immediate_exit`, so `KVM_RUN` completes a pending I/O and returns, and the thread parks.
`VmCtl::Pause`/`Resume` carry a reply channel, so `pause`/`resume` return the outcome rather
than once the request is queued (macOS too). If a vCPU fails to answer, those that did are
switched back, so the VM stays as it was; a vCPU that exits meanwhile leaves its code for the
`exit_evt` handler. A paused vCPU now answers a second `Pause` instead of leaving it
unanswered. The guest's clock is the TSC, which runs on, so a Windows guest's time is right on
resume. On x86_64, each pausing vCPU calls `KVM_KVMCLOCK_CTRL` (upstream's TODO) and
ignores `EINVAL` if the guest hasn't enabled kvmclock. QEMU issues the same ioctl on
resume. The notification keeps Linux from reporting false soft lockups and RCU stalls
on resume. An idle vCPU reported an RCU stall after a one-minute pause. Covered by
`test_vcpu_pause_resume` and `test_kvmclock_ctrl_needs_the_guests_kvmclock` in `vstate.rs`
and `pause_and_resume_return_the_event_loops_answer` in `vmm_builder.rs`.

`src/arch/src/x86_64/linux/{hyperv.rs,msr.rs}` + `src/libkrun/{Cargo.toml,src/vmm/mod.rs,
src/vmm/linux/vstate.rs}` — the CPU half of a snapshot, behind a `snapshot` feature (serde,
and kvm-bindings' `serde`). `Vmm::save_cpu_state` / `restore_cpu_state` take and put back, on
a paused VM, every vCPU's state and the VM's in-kernel state (PIT, PIC, IOAPIC, kvmclock) as
a serializable `CpuState`, through the vCPU threads (`VcpuEvent::SaveState` /
`RestoreState`; a running vCPU refuses), with the drain of stale answers and the `Exited`
handling of pause and resume (`exchange_vcpus`, which also reports a vCPU's
`VcpuResponse::Error`). It uses the save/restore code inherited from Firecracker, which
nothing called, with these changes: the MSRs it keeps add the Hyper-V ones (`SNAPSHOT_MSRS`,
restored after the others and in their order: guest OS ID before the hypercall page, SynIC
control before its pages, timer configurations before counts) and a few a modern guest sets
(XSS, ARCH_CAPABILITIES, TSX_CTRL, UMWAIT_CONTROL, KVM poll control); an MSR this KVM refuses
is skipped at save rather than tripping an assert, and one refused at restore is an error that
names it. The saved kvmclock drops `KVM_CLOCK_REALTIME` and `KVM_CLOCK_HOST_TSC` as well as
`TSC_STABLE` (which `KVM_SET_CLOCK` refuses): with REALTIME, which Linux 5.16+ reports, the
restore would move the clock on by the host time since the snapshot, so the guest's clock
resumes where the snapshot froze it, whatever the host kernel; the caller sets the guest's
time after a restore. A vCPU's saved CPUID is the one KVM runs it with (`KVM_GET_CPUID2`), not
the one it was configured with, so a snapshot of a restored VM keeps the CPUID its guest has
been running with, wherever it was restored. Covered by tests that move a vCPU's state into a
fresh vCPU through JSON, plain and with Hyper-V (skipped where KVM has no Hyper-V, as in a
nested dev VM), one that restores the VM state, and one of `exchange_vcpus`'s error path.

`src/devices/{Cargo.toml,src/virtio/{device.rs,pci.rs,console/device.rs}}` — the virtio half of
a snapshot. `VirtioPciTransport::save_state` keeps the device type and what the driver wrote
(BAR0, command, MSI-X table and control, status, acked features, configuration vector, each
queue's size, vector and ring addresses; the transport now keeps the queues' setup when
activation hands them to the device) plus the device's own words (`VirtioDevice::save_state`,
empty by default). `restore_state` refuses another device type or queue count, writes it all
again in a fresh transport through the same register handlers, in a driver's order, so every
side effect (BAR routing, MSI-X routes, activation) happens as it did, and fails unless the
transport then saves the state it was given. Each queue resumes at the index its used ring
holds in the restored memory, so a request taken but not finished is taken again (idempotent
for a disk, a duplicate frame for a NIC), and every ready queue is kicked and the guest
interrupted once. The console's state is the ports the guest started, which a restore starts
again (the start loop moved into `Console::start_ports`). Serializable behind a `snapshot`
feature. Covered by a round trip through a fresh transport and the refusals in `pci.rs`. A
device reset drops the features the driver acked, as the spec has it: a device reset and not
yet set up again (Windows' virtio-rng between the firmware's ExitBootServices and its driver)
saved them and restored without, so its snapshot did not restore. Covered by
`a_transport_snapshotted_after_a_reset_restores`.

`src/libkrun/src/vmm/linux/vstate.rs` — no CET for the guest: `hide_cet` clears shadow stacks
and IBT from CPUID leaf 7 and CET's user and supervisor XSAVE components from leaf 0xD
subleaf 1, before the CPUID is set. Linux 6.18 gives a guest CET, and a snapshot does not carry
all of a CET guest's live state: on a 6.18 WSL2 host, Windows Servers restored from a snapshot
came back on a user shadow-stack pointer of 0 (PAGE_FAULT_IN_NONPAGED_AREA at the next
exception, writing to address -8), and saving `KVM_REG_GUEST_SSP` and the CET MSRs too only
led to a double fault and a triple fault two minutes later. A restore keeps the CPUID its
snapshot was taken with: one taken before this patch keeps CET. The TDX and SEV paths, which do
not snapshot, keep KVM's CPUID. Covered by `the_guest_is_given_no_cet` and, against the host's
KVM, `a_configured_vcpu_runs_without_cet`.

`src/arch/src/x86_64/{acpi.rs,layout.rs}` + `src/devices/src/legacy/{acpi_pm.rs,i8042.rs,
mod.rs,x86_64/{cmos.rs,serial.rs}}` + `src/libkrun/{Cargo.toml,src/api/vmm_builder.rs,
src/vmm/{builder.rs,mod.rs,resources.rs,snapshot.rs,device_manager/kvm/pci.rs}}` +
`src/devices/src/virtio/pci.rs` — VM snapshots. `VmmHandle::snapshot(dir)` (a
`VmCtl::Snapshot` with a reply channel, as `pause`) pauses the VM and writes into `dir`
(created 0700, its files 0600) `state.json` — the CPU state, the legacy devices' (CMOS NVRAM,
clock offset and a time being set, the UARTs', i8042's and ACPI PM's registers, the PM
timer's count), every virtio-pci transport's in registration order (the PCI host manager now
keeps them typed) — and a memory image, the RAM regions in a sparse file whose zero pages are
holes. The VM stays paused; `VmmHandle::quit` (`VmCtl::Quit`) ends it as a power-off does,
devices flushing on the way out. The commit is atomic: the image is written under a new name
(`memory-<nonce>`) and synced, then `state.json.tmp`, which names it, is synced and renamed
over `state.json`, the directory synced, and only then the previous image removed; a snapshot
that fails at any point leaves the previous one whole. `state.json` also records the
kvm-bindings release (whose serialized structs the CPU state is) and the host CPU (CPUID
vendor, family/model/stepping and feature leaves), and a restore refuses a snapshot of
another version, kvm-bindings or CPU model: a snapshot restores on the same host model only.
Restore also accepts kvm-bindings releases listed in `SAME_LAYOUT` because they serialize
CPU state identically.
`VmmBuilder::restore_from(dir)` builds the VM as usual, then, with its vCPUs started paused,
loads the memory (reading data extents, clearing what the build itself wrote where the image
has holes), restores the legacy devices (refusing another serial port count) and the
transports, then the CPU state, and only then kicks the virtio queues and interrupts the guest
(`kick_restored`, split from `restore_state` so no interrupt is raised before the interrupt
controllers are back); a failed restore is `StartMicrovmError::Restore`. The VM must be built
as the snapshotted one was. A restore reads the image in rather than mapping it privately
over the RAM: Windows touches its working set at once, and faulting it in lazily made it
slower to its first commands.

The VM generation ID changes on a restore, as Microsoft's spec requires of a VM brought back
to an earlier point (an Active Directory domain controller relies on it against USN
rollback): the restored RAM holds the snapshot's ID, which the restore overwrites with the one
the VM is configured with, and a restore refuses a snapshot whose guest has an ID unless it
is given one (and one without unless not). It then notifies the guest as QEMU's vmgenid
does: the `AcpiPm` device gains a GPE0 block at `ACPI_PM_BASE + 0x10` (GPE0_STS, then
GPE0_EN, 2 bytes each, byte-addressable, status write-1-to-clear), declared in the FADT
(`GPE0_BLK`, `GPE0_BLK_LEN` 4, `X_GPE0_BLK`) and the DSDT
(`Scope (\_GPE) { Method (_E05) { Notify (\_SB.VGEN, 0x80) } }`, GPE 5 as QEMU) only when
the VM has a generation ID; after resuming, the restore latches GPE 5 and raises the SCI if
the guest enabled it, as the power button does. Covered by byte-level tests of the FADT
fields and the AML in `acpi.rs`, of the GPE registers in `acpi_pm.rs`, round trips of the
serial port, i8042 and ACPI PM state, and tests of the memory image, the atomic commit and
the refusals in `snapshot.rs`.

`src/devices/src/virtio/{mod.rs,block/worker.rs,net/worker/unix.rs,console/{process_rx.rs,
process_tx.rs}}` + `src/libkrun/src/vmm/mod.rs` — a snapshot quiesces the devices: one
process-wide gate (`device_writes` / `quiesce_devices`) that the virtio-blk worker holds
around a queue pass, the virtio-net worker around each wakeup's events and the console ports
around writing input and publishing completions, and that a snapshot takes exclusively before
it reads the devices' state and the guest's memory, so no batch or frame lands halfway
through the dump. A snapshot waits up to 10 s for it, then fails rather than stall. virtio-rng
and virtio-balloon run on the VMM's event loop, which the snapshot itself occupies. A snapshot
refuses a VM with any other virtio device (vsock, virtio-fs, GPU, input, vhost-user: their
threads write guest memory ungated) or with virtio-mmio devices, which it does not save.
Checked by snapshotting a Windows guest while it downloads and writes files: after the
restore every file matches its logged hash and the guest carries on.

`src/arch/{Cargo.toml,src/x86_64/{mod.rs,layout.rs,acpi.rs}}` + `src/smbios/src/{lib.rs,table.rs}` +
`src/libkrun/src/{api/vmm_builder.rs,vmm/{builder,mod,resources}.rs}` — the Windows platform
gets SMBIOS 3.0 tables (BIOS and system information, OEM strings, from the `smbios` crate the
aarch64 side already uses) at `SMBIOS_START` (0xF0000), where edk2's CloudHv firmware's
SmbiosPlatformDxe looks for them, as cloud-hypervisor writes them; the ACPI tables now end below
that address. Windows reports a vendor and model (`Libkrun`, `libkrun Virtual Machine`) and
`SMBIOSPresent` instead of finding no SMBIOS at all; `VmmBuilder::add_smbios_oem_string` reaches
it too. `krun-smbios` becomes an unconditional dependency of `krun-arch` (it was non-Windows
only), and `smbios::Error` derives `PartialEq` for the arch error type.
`VmmBuilder::system_uuid` gives the system information a UUID (RFC 4122 byte order in, SMBIOS's
little-endian first three fields out: `smbios::setup_smbios_with_system`,
`SystemInfo::with_uuid`), nil otherwise; Windows reports it as
`Win32_ComputerSystemProduct.UUID`. `VmmBuilder::system_serial` gives the system
information a serial number (`SystemInfo::with_serial_number`). An x86_64 guest given a system
UUID or a serial number gets the tables even if it is not a Windows guest. Linux booted without
EFI finds them by scanning 0xF0000–0xFFFFF. Tables that would reach the VM generation ID are
refused. Covered by `smbios_tables_are_written_for_windows_or_a_system_identity`,
`smbios_tables_that_do_not_fit_are_refused` and `a_system_serial_is_checked`.

`src/devices/src/legacy/x86_64/flash.rs` + `src/libkrun/src/vmm/{builder.rs,resources.rs,
snapshot.rs}` + `src/libkrun/src/api/vmm_builder.rs` + `src/arch/src/x86_64/layout.rs` — a UEFI
variable store flash: `VmmBuilder::uefi_vars(path)` maps a CFI flash device over the file at
`UEFI_VARS_FLASH_START` (0xFFC00000, below the TSS KVM keeps under 4 GiB), where vk's CloudHv
firmware build looks for its variable store. The device implements the part of Intel's command
set edk2's QEMU flash driver uses (byte program, block erase, read/clear status, read array) and
answers its probe as a writable flash; programs and erases go straight to the file, synced when
the firmware ends them with the read array command, so the firmware's UEFI variables persist
across boots. Every access traps: the variable driver reads the store once and works from its
cache. A snapshot keeps the device's mode and status in its `state.json`, and a restore refuses a
VM that has no flash where the snapshot had one, or the reverse; its contents are the file's,
which the embedder keeps with the snapshot like the disks. Covered by tests replaying edk2's
probe and its program and erase sequences.

`src/devices/src/legacy/x86_64/{uefi_vars.rs,fw_cfg.rs}` + `src/devices/Cargo.toml` +
`src/arch/src/x86_64/layout.rs` + `src/libkrun/{Cargo.toml,src/vmm/{builder.rs,snapshot.rs}}` —
the UEFI variables on the host (`uefi-vars` feature), in place of the flash above for a machine
that boots: virtkit's `vk-uefi-vars` (a path dependency on the crate in virtkit's workspace, as
`vk-tpm` is; a change to its dependencies needs `cargo update -p vk-uefi-vars` here) keeps the
variables in the same store file and checks authenticated writes, and the firmware's variable
driver is edk2's client of such a service (VirtMmCommunicationDxe, as for QEMU's
`uefi-vars-x64`). The device serves edk2's `QemuUefiVars.h` register interface at
`UEFI_VARS_START` (0xFED50000, a page): magic, reset, and DMA transfers of the firmware's 64 KiB
MM communication buffer, answered in place before the command's status reads back. Its reset
clears only the transfer state, as QEMU's soft reset: the page stays mapped at run time, and a
reboot is a new VMM anyway. A command that changed a non-volatile variable has the store file
replaced (written whole to a private temporary file, synced, renamed over it) first; if that
fails, that command fails, and the next one tries again. The firmware finds the device through
QEMU's fw_cfg, here its traditional I/O ports only (selector 0x510, data 0x511, no DMA) with one
file, `etc/hardware-info` (a HardwareInfoTypeQemuUefiVars entry giving the address). A snapshot
keeps the service's phase, volatile variables, policies and locks (`UefiVarsState`), its
non-volatile variables being the file's; a snapshot taken with the flash has none, and restores
with the flash, whose firmware its memory holds. Covered by vk-uefi-vars' tests, a fw_cfg
directory test, `a_reset_clears_the_transfer_and_leaves_the_service` and
`only_the_change_fails_for_an_unwritable_store`.

`src/devices/src/legacy/x86_64/tpm.rs` + `src/devices/Cargo.toml` + `src/arch/src/x86_64/{acpi.rs,
layout.rs,mod.rs}` + `src/libkrun/src/vmm/{builder.rs,resources.rs,snapshot.rs,mod.rs}` +
`src/libkrun/src/api/vmm_builder.rs` — a TPM 2.0 (`tpm` feature): virtkit's `vk-tpm` engine (a
path dependency on the crate in virtkit's workspace, `../../vk-tpm` from this directory: one copy
of the engine for both workspaces, and no C or OpenSSL; this workspace's `Cargo.lock` locks its
dependencies too, so a change to them needs `cargo update -p vk-tpm` here), behind the TCG CRB
interface at `TPM_CRB_START` (0xFED40000), as QEMU presents swtpm, so the host needs no swtpm.
`VmmBuilder::tpm_state(path)` attaches it, with its permanent state in `path` (written after
every command that changes it and before the guest sees the response, owner-only, through a
synced rename; only a missing file is a new TPM, manufactured on first use with its RSA 2048 and
P-256 endorsement keys persistent at 0x81010001 and 0x81010002, without certificates; one that
cannot be read, is empty, or is not a `vk-tpm` state fails the TPM rather than replace it, and a
libtpms state, from the engine this device ran before, is named as such: there is no
migration). A TPM whose state cannot be written answers TPM_RC_FAILURE from then on. The ACPI tables declare it: an MSFT0101 device in the DSDT and a TPM2
table (revision 4, start method 7, no log area: the firmware gives Windows its event log through
the EFI TCG2 protocol). Commands run on the vCPU that starts them, and only once the driver holds
locality 0 and has made the interface ready, as on QEMU. A snapshot keeps the CRB registers and
buffer and the TPM's permanent and volatile state, so it is whole without the file; a restore
starts the TPM on them, writing the permanent state to `path` for the machine's next start. A
restore refuses a VM without the TPM the snapshot has (a build without the feature included), or
with one it has not. Covered by tests driving the CRB registers through TPM2_Startup,
TPM2_GetRandom, PCR extend and read, and a secret sealed, loaded and unsealed, through a snapshot
round trip and a power cycle; by tests of the state file (a foreign or unwritable one); and by ACPI
tests. The TPM device has a `_DSM` modelled on QEMU's, which Windows' TPM driver evaluates and
otherwise fails on (event 15, STATUS_OBJECT_NAME_NOT_FOUND, `Get-Tpm` then errors): TCG Physical
Presence 1.3 with nothing pending and the requests that would queue an operation not
implemented, and the memory clear interface, accepted as a no-op (a guest reboot relaunches the
VMM, with zeroed RAM). Windows Server 2025 then reports the TPM present, ready and owned.

`src/devices/src/legacy/x86_64/serial.rs` — a test buffer is written as a byte string, as the
pinned clippy requires (`byte_char_slices`).

### USB host device passthrough

`src/devices/src/usb/{mod.rs,xhci.rs,xhci_pci.rs,usbfs.rs}` (new) + `src/devices/src/lib.rs` +
`src/libkrun/src/{api/{device_builders.rs,mod.rs},vmm/{mod.rs,device_manager/kvm/pci.rs}}` —
host USB devices for a guest, QEMU's `-device qemu-xhci -device usb-host`. `UsbController`
(API) puts one xHCI function on the PCI bus (`PciHostManager::register_xhci`, allocated like
a virtio function: device slot, BAR0 slot, INTx GSI while they last, MSI GSIs) with QEMU's
`1b36:000d` IDs, class 0c/03/30 and an MSI-X capability on the existing `MsixConfig` (vector
0 is interrupter 0); INTx serves a driver that leaves MSI-X off. The controller (`xhci.rs`)
implements xHCI 1.0 with 32-byte contexts, one interrupter, a one-segment event ring (events
are held while it is full), four USB 2 and four USB 3 root ports, no hubs behind them and no
streams. A doorbell hands each TD to the port's `UsbDevice`, several per bulk or interrupt
endpoint at once; completions come back on the device's thread and post events in ring
order. Stop Endpoint cancels newest first and completes once every transfer is back, so data
a transfer had already received is delivered rather than lost; a failed transfer halts its
endpoint and calls back what was queued behind it. Isochronous endpoints configure, and
their transfers fail without halting. `usbfs.rs` is the device: `/dev/bus/usb/BBB/DDD`
opened read-write, the host's drivers disconnected and the interfaces claimed, one worker
thread that submits URBs and reaps them on `POLLOUT`, with SET_CONFIGURATION, SET_INTERFACE,
CLEAR_FEATURE(ENDPOINT_HALT) and the port reset going through their usbfs ioctls. Queued
bulk URBs carry `USBDEVFS_URB_BULK_CONTINUATION`, so the kernel cancels them when an earlier
one fails. Only ioctls of Linux 4.4 are used; speed and active configuration come from
sysfs. A disconnect (`POLLERR`/`POLLHUP`, or `ENODEV` reaping) fails the transfers in flight
and unplugs the port; there is no hot-plug. VMs with a controller cannot save or restore snapshots.
Linux x86_64 only, like the PCI bus. Covered by the `usb::xhci`, `usb::xhci_pci` and
`usb::usbfs` tests and by virtkit’s `tests/usb-passthrough-e2e.sh`.

### Page-aligned initrd

`src/arch/src/x86_64/mod.rs` — the initrd is loaded at a page-aligned address, below the top of
low RAM. Linux frees its pages once it is unpacked, and `free_init_pages` prints a WARNING with
a stack trace on every boot when the start is not on a page boundary.

### Paravirtual BIOS

`src/devices/src/legacy/x86_64/pvbios.rs (new)` + `src/devices/src/legacy/{mod.rs,x86_64/mod.rs}` +
`src/devices/src/virtio/block/device.rs` + `src/libkrun/src/api/{payload.rs,vmm_builder.rs,
device_builders.rs}` + `src/libkrun/src/vmm/{builder.rs,resources.rs,mod.rs,linux/vstate.rs}` — `Payload::pv_bios()`
boots guests that require an MBR, including Windows versions without UEFI support and Windows
installations configured for BIOS boot. No BIOS image is needed. Before the first vCPU runs,
the VMM writes the IVT, the BDA and a few hundred bytes of real-mode code. The stub occupies
a 1 KiB option ROM (55h AAh, size, zero checksum) at 0xC0000, the PC video BIOS address.
NT 5 calls int 10h in virtual-8086 mode with the IVT, BDA, system BIOS and detected
option ROMs mapped. The stub would be unreachable in conventional memory.

The e820 map reserves 0x9F000 to 1 MiB. The reset vector just below 4 GiB jumps past the ROM
header. The stub programs the 8259s (vectors 08h/70h, only IRQ 0 unmasked), starts the PIT
at 18.2 Hz and enables interrupts. For disk boot it jumps to 0x7C00, where the VMM loaded
the first MBR with boot code. DL holds the boot drive. Disks are numbered from 80h in attach
order. At boot the VMM sets the BDA tick count to the ticks since midnight UTC. Each
int 08h increments the count and calls int 1Ch. SETUPLDR waits for ticks with interrupts on.

For interrupts 10h–1Ah the stub pushes a tagged vector number and the registers, then writes
the frame's linear address to port 0xB00. The VMM ignores untagged frames, such as those from
an OS's x86 emulator. It handles tagged calls and writes back the registers and flags.
int 15h answers e820, E801h and 88h from the memory layout. int 10h sends teletype output to
COM1. int 1Ah returns the host's UTC time. VBE calls fail and the keyboard reports no keys.
The PCI BIOS installation check (int 1Ah B101h) reports configuration mechanism #1
and bus 0 as the last bus. All other B1h functions return 81h.
Without the check, NTDETECT reports no PCI. Windows Server 2003's HAL then returns
no PCI configuration through HalGetBusData, so scsiport finds no adapters.

ACPI is required. The OS finds the tables through the RSDP at 0xE0000 and discovers PCI
devices through ACPI. The BIOS removes the FACS from the XSDT (only edk2 needs it there)
and points the RSDP at the RSDT in the 0x9F000 page. It sets the FADT's 32-bit FIRMWARE_CTRL
and DSDT fields to prevent ACPI_BIOS_ERROR (0xA5, 0x11, 0x3) on Windows.

The BIOS sets PCAT_COMPAT in the MADT and uses QEMU's level-triggered, active-high source
overrides for the SCI and the non-legacy ISA-range GSIs that the DSDT's `_PRT` assigns to PCI
functions. If the expanded MADT fits below the EBDA, it moves to the RSDT's page. Otherwise
the VMM warns and omits the extra overrides. Windows 7's HAL needs PCAT_COMPAT to avoid
MISMATCHED_HAL (0x79, 6) and a level-triggered SCI to avoid ACPI_BIOS_ERROR (0xA5, 0x10008).

`src/libkrun/src/vmm/linux/vstate.rs` forwards boot code writes to the port only in real mode
(CR0.PE clear). If `KVM_GET_SREGS` fails, it drops the write. This keeps a protected-mode OS
and the Windows HAL's x86 emulator out of the VMM's frame parser. The check provides no
security boundary because a guest kernel can return to real mode at
will (an AP's startup trampoline, a mode switch); until the handover the handlers are guest
input like any device's and are kept memory-safe and bounded (an EDD call moves at most 127
blocks). The boundary is the handover: the BIOS turns off for good when a virtio-blk device it
serves activates or the guest takes over either IDE drive. This normally follows the last
boot-code call, but an IDE probe during boot can trigger handover early. An OS that
drops back to real mode later finds nothing there either. Its disks and view of guest memory
are dropped at the next call after that, if one comes, on that vCPU's thread (a write-back disk
flushes there). When vk relaunches the VM after a reset, the new VMM boots through the BIOS again.

In-place reboot requires `spec.reboot`. vk stops rebooting after three consecutive boots that each
end in a reset in under 10 seconds.

For hard disks, int 13h shares each virtio-blk device's image, cache and dirty tracker through
`Block::bios_disk`. Writes to read-only disks return "write protected". As with virtqueue
requests, a panic marks the disk failed and subsequent I/O returns errors.

The 80x25 text screen at 0xB8000 uses plain RAM. Direct writes bypass int 10h, hiding
bootmgr's menus and errors such as a missing winload. Each BIOS call reads the screen from
the BIOS's guest memory mapping and sends changed, nonblank rows to COM1 as `vga: <text>`
(ASCII only). Mirroring stops at handover.

Snapshots (`vmm/{mod.rs,snapshot.rs}`) require the BIOS to be off. The `bios` flag records
whether the VM booted through the BIOS and defaults to false for older UEFI snapshots.
The BIOS adds a page below 4 GiB to the memory layout, so restore rejects a mismatch and
leaves the BIOS off.

`Payload::pv_bios_cdroms(&[path, …])` boots the first of up to two ISOs via El Torito.
The boot record at sector 17 points to the catalog. Its initial entry must specify a bootable
image without emulation (Windows' `etfsboot.com`). The BIOS loads it at the specified segment
(default 07C0h) and starts it with DL = E0h, SeaBIOS's first CD drive. int 13h serves E0h
read-only in 2048-byte sectors via EDD (41h, 42h, 48h) and reports El Torito status (4Bh).
Hard disks start at 80h. The builder opens each ISO once, read-only. Only the first IDE drive
shares its image with the BIOS. The BIOS drops its handle with the disks.

`src/devices/src/{atapi.rs,ide.rs} (new)` + `src/devices/src/lib.rs` +
`src/devices/src/legacy/x86_64/pvbios.rs` + `src/libkrun/src/api/{payload.rs,vmm_builder.rs}` +
`src/libkrun/src/vmm/{builder.rs,resources.rs,device_manager/kvm/{pci.rs,mmio.rs}}` +
`src/arch/src/x86_64/{layout.rs,acpi.rs}` — With ISOs in `pv_bios_cdroms`, the builder adds a
legacy IDE controller supported by Windows' built-in `atapi.sys` since XP. The boot CD is the
primary ATAPI master (1F0h–1F7h, 3F6h, ISA IRQ 14). The optional second CD is the secondary
master (170h–177h, 376h, IRQ 15). Each drive uses an irqfd. An empty channel's ports read 0.

The configuration-only PCI function uses PIIX3 IDs (QEMU's `piix3-ide`) and class 01/01/80.
It is device 31, after the virtio devices' slots. Both IDETIM decode bits (41h, 43h)
start enabled as a BIOS would leave them. Windows' `intelide.sys` skips disabled channels.
Windows also needs I/O windows for both channels in the host bridge's `_CRS` to assign them
resources (`arch/src/x86_64/acpi.rs`, `PciHostInfo::legacy_ide`). Each control block gets
a two-port window (3F6h–3F7h, 376h–377h). Linux's `acpi_pci_root_validate_resources`
drops windows with identical start and end addresses. That leaves the control block BARs
unclaimed and prevents `ata_piix` from binding. Without IDE the tables stay unchanged.

PIIX bus-master DMA (programming interface 80h) speeds up Windows Setup's 4 KiB CD reads
(see `ide.rs`). The host bridge's `_CRS` declares BAR4's fixed I/O window at C000h.
The PCI command register is read-only. IDENTIFY PACKET DEVICE advertises multiword DMA
modes 0–2. DMA PACKET transfers use the bus master's PRD table. As on a PIIX, a table
longer than the data leaves the bus master active. A short table stalls a PIIX. Here it
fails the command immediately (ERR, ABRT, bus-master error, ABORTED COMMAND sense).
ATA also accepts PIO PACKET, resets, diagnostics and a few no-ops. CHECK POWER
MODE reports active. Other commands abort, with the ATAPI signature for IDENTIFY DEVICE.

MMC (`atapi.rs`) supports TEST UNIT READY, REQUEST SENSE, INQUIRY, READ CAPACITY, READ(10)/(12),
READ TOC (formats 0 and 1), GET CONFIGURATION, polled GET EVENT STATUS NOTIFICATION, READ DISC
INFORMATION, MODE SENSE(10) pages 01h and 2Ah, and MECHANISM STATUS. SEEK(10), SYNCHRONIZE
CACHE and tray and speed commands are no-ops. Other commands, including writes, fail with
ILLEGAL REQUEST. The packet byte count limit sets the chunk size.

Windows booted from CD may lack a virtio-blk driver, so IDENTIFY PACKET DEVICE, PACKET
or a software reset of a populated IDE channel disables the BIOS. With IDE present,
`next_virtio_gsi` skips GSIs 14 and 15 for virtio and the VM cannot save or restore snapshots.

Covered by tests of the boot selection, CHS and extended disk calls, the
e820 map, the ACPI tables, the handover, the text screen, El Torito's boot and CD calls, and the
IDE drive's signature, identify, packet phases, chunking, sense, slave, nIEN, resets and
bus-master DMA.

`src/devices/src/legacy/x86_64/vga.rs (new)` +
`src/devices/src/legacy/{mod.rs,x86_64/mod.rs,x86_64/pvbios.rs}` +
`src/libkrun/src/api/{payload.rs,vmm_builder.rs}` +
`src/libkrun/src/vmm/{builder.rs,mod.rs,resources.rs}`
— `Payload::with_vga()` enables VGA I/O ports 3B0h–3DFh without a display. Only paravirtual
BIOS payloads accept it. VGA is off by default. Video memory stays in plain RAM.

The ports stay active for the VM's lifetime because pre-Vista Windows initializes video
through vga.sys after BIOS handover. The driver reads back the graphics controller and
sequencer registers. If the probe fails, Server 2003 text-mode setup stops with a video
error. VMs with VGA cannot save or restore snapshots because snapshots omit the registers.

Every register retains guest writes. Bit 0 of miscellaneous output
selects the active CRTC and input status 1 ports. Reading input status 1 toggles retrace
and resets the attribute controller's flip-flop. The DAC stores six bits per color component
and cycles through red, green and blue. Its state reads 3 after a read index and 0 after a
write index. A word access spans two consecutive byte ports.

Covered by `vga_sys_finds_a_vga`, the other `vga` tests,
`the_vga_registers_are_attached_only_when_wanted`, `only_a_bios_payload_takes_the_vga` and
`a_vm_with_the_vga_takes_no_snapshot`.

`src/arch/src/x86_64/acpi.rs` + `src/libkrun/src/vmm/mod.rs` — Like QEMU, the host bridge uses
a DWord descriptor for every guest's BAR window below 4 GiB. BIOS guests get no 64-bit
shared-memory window. Windows Server 2003's acpi.sys rejects QWord descriptors with
ACPI_BIOS_ERROR (0xA5, 0x14). Covered by `the_bar_window_below_4_gib_is_a_dword_one`.

`src/arch/src/x86_64/acpi.rs` + `src/libkrun/src/api/{payload.rs,vmm_builder.rs}` +
`src/libkrun/src/vmm/{builder.rs,mod.rs,resources.rs,device_manager/kvm/pci.rs}` —
`Payload::with_legacy_isa()` accepts only BIOS payloads. With PCI enabled, it puts COM1 and
COM2 under `PCI0`, as behind a PC's ISA bridge, and adds I/O windows (2F8h–2FFh, 3F8h–3FFh)
to `PCI0`'s `_CRS`. By default the ports sit beside `PCI0`. Windows Server 2003's IRQ
arbiter routes every ACPI device's interrupt through the PCI routing interface it receives
when `PCI0` starts. With COM1 beside `PCI0`, the arbiter calls through NULL (bugcheck 0x7E
in acpi.sys). Covered by `the_com_ports_sit_under_the_bridge_only_with_legacy_isa` and
`only_a_bios_payload_takes_the_legacy_isa_layout`.

`src/arch/src/x86_64/{msr.rs,linux/msr.rs}` + `src/libkrun/src/vmm/linux/vstate.rs` — vCPUs that
boot firmware, paravirtual BIOS included, start with the fast-string bit of IA32_MISC_ENABLE set,
as after a power-on. KVM clears it and only the direct kernel boot set it. Without it Linux 6.1
hangs early: it drops ERMS, keeps FSRM, and its `memmove` then runs away on copies shorter than
32 bytes. Covered by `firmware_vcpus_get_fast_strings_and_keep_the_other_misc_enable_bits`.

### Display

`src/devices/src/bochs_display.rs (new)` + `src/devices/src/{lib.rs,display/edid.rs}` +
`src/libkrun/src/{api/{device_builders.rs,mod.rs},vmm/{linux/vstate.rs,
device_manager/kvm/{framebuffer.rs (new),mod.rs,pci.rs}}}` — On Linux x86_64, `DisplayDevice`
emulates QEMU's `bochs-display` PCI device (ID `1234:1111`, class `03/80/00`). The device has no
legacy VGA ports, VGA BIOS or interrupt.

BAR0 exposes video memory through a prefetchable 32-bit window. Its size is a power of two and at
least 16 MiB. BAR2 occupies 4 KiB. It exposes the EDID at offset 0, the DISPI registers at `0x500`
and QEMU's extended registers at `0x600`. DISPI reports ID `0xB0C5` and the video memory size in
64 KiB units. The extended registers report their size and the framebuffer byte order. This layout
follows QEMU's `hw/display/bochs-display.c`.

The EDID advertises the configured resolution as the preferred mode for edk2's QemuVideoDxe and
Linux's bochs-drm. The EDID pixel clock field holds at most 655.35 MHz. If a resolution needs a
faster clock at 60 Hz, the EDID advertises a lower refresh rate.

The VMM allocates anonymous host memory for the framebuffer. `Vm::take_mem_slot` reserves a KVM
memory slot. The VMM maps the framebuffer at BAR0 so the guest can draw directly. The mapping
requires PCI memory decoding and a nonzero BAR0 address. Probing BAR0 removes the mapping.
When the guest moves BAR0, the VMM recreates the slot and preserves the pixels.
If KVM fails to remove the slot, the VMM keeps the host memory allocated.

BAR0 initially occupies an aligned range near the top of the PCI BAR window. BAR2 uses the
display's device slot. `DisplayHandle` lets the host read the current display mode and copy pixels.
VMs with a display cannot save or restore snapshots.

Covered by the `bochs_display` and `framebuffer` tests,
`the_pixel_clock_stays_within_its_field`, `framebuffer_bars_do_not_overlap`,
`a_display_precludes_snapshots` and `test_vm_memory_init`.

### Display: dirty tracking

`src/libkrun/src/{api/device_builders.rs,vmm/device_manager/kvm/framebuffer.rs}` — KVM tracks
guest writes to framebuffer memory with `KVM_MEM_LOG_DIRTY_PAGES`. `DisplayHandle::written` reads
and resets the dirty log with `KVM_GET_DIRTY_LOG`. The bitmap identifies the 4 KiB pages the guest
wrote. Moving or unmapping BAR0 discards the old slot's dirty log. `DisplayHandle::written` returns
`false` on the first call, after a mapping change or if the log cannot be read. A VNC server
must then read the entire frame. With a reliable bitmap and an unchanged display mode, the server
can read just the lines that overlap dirty pages. Covered by the `framebuffer` tests.

### USB keyboard and tablet

`src/devices/src/usb/{hid.rs (new),mod.rs}` + `src/libkrun/src/api/{device_builders.rs,mod.rs}`
— `UsbController::add_input` attaches a full-speed USB boot keyboard and tablet to the xHCI
controller. The method returns a `UsbInput` with a handle for each device. The host uses these
handles to send input to the guest. The keyboard reports modifiers separately from the six slots
for other keys. Holding more than six non-modifier keys sets all six slots to `ErrorRollOver`.
The tablet reports three buttons, absolute X and Y coordinates from zero through `TABLET_MAX`,
and relative wheel movement.

Each device handles control requests and completes interrupt IN transfers on a separate worker
thread. The worker ends when the controller drops the device. The device discards reports until the
guest configures it. When the guest changes the configuration from zero to one, the device reports
any held keys or buttons and any pointer position other than `(0, 0)`. Selecting configuration 1
again preserves unread reports.

Each device queues up to 256 reports. For consecutive pointer moves without button changes or
wheel movement, the tablet queues only the last position. When the queue is full, the newest
report replaces the last queued report. A nonzero `SET_IDLE` duration makes the device repeat
unchanged reports. A duration of zero disables repetition. Both devices stall unsupported
requests. The `usb::hid` tests cover both devices.

### Attaching IDE CD drives

`src/libkrun/src/{api/{vmm_builder.rs,payload.rs,mod.rs},vmm/{builder.rs,resources.rs,
device_manager/kvm/pci.rs}}` — `VmmBuilder::cdroms` attaches up to two read-only ISO images. The
first drive is the primary IDE master. The second is the secondary IDE master. The paravirtual
BIOS boots from disk unless the caller uses `Payload::pv_bios_cdroms`. That method boots the first
ISO and accepts an optional second ISO. Do not combine the two methods. Both require x86_64 Linux
with ACPI and PCI enabled.

The IDE controller always occupies PCI device 31 (`CDROM_PCI_DEVICE`), so firmware boot entries
such as `PciRoot(0)/Pci(0x1F,0)/Ata(Primary,Master,0)` remain valid when other devices change. edk2
drives the CDs through IdeControllerDxe and AtaAtapiPassThru.
