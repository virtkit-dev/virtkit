//! What the two readers of a `.vk_ro_img` lazy image view share: the constants of the manifest
//! format, and the lookup of a chunk below the cache directory a view is attached to.
//!
//! One reader is `vk-disk`, on the host; the other is the block device of the vendored libkrun,
//! for a guest. Both check a chunk's decoded length, not its digest, so the directory the
//! chunks come from has to stay the one the view was made over: it is opened once, when a
//! reader attaches to it ([`ChunkDirs::open`]), and every look for a chunk ([`Chunks::open`])
//! starts from that descriptor, whatever the directory's path names by then.
//!
//! Reading a manifest opens nothing: each reader parses it, then attaches.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vk_fs::Dir;

/// The first bytes of a manifest.
pub const MAGIC: &[u8; 8] = b"VKROIMG1";
/// The extension a manifest must carry, without the leading dot. libkrun takes a file for one
/// by this alone, never by its magic, so a guest-writable image cannot be promoted into one.
pub const EXT: &str = "vk_ro_img";

/// A chunk stored as a zstd frame.
pub const CODEC_ZSTD: u8 = 0;
/// A chunk stored as its own bytes.
pub const CODEC_RAW: u8 = 1;

/// Chunks directly in the cache directory: the layout older releases wrote.
pub const LAYOUT_FLAT: u8 = 0;
/// Chunks under a store root, in `blobs/zstd/` or `blobs/sha256/` by codec: in the shard
/// directory named by the digest's first two hex digits (`<hh>/<hex>`), or directly in the
/// codec directory in a store from before shards. Readers up to virtkit 0.141.x know only the
/// unsharded name: the manifest is the same, but they find no chunk of a sharded store.
pub const LAYOUT_STORE_ROOT: u8 = 1;

/// The chunks of a view, below the directory it is attached to.
#[derive(Clone, Debug)]
pub struct Chunks {
    dir: Arc<Dir>,
    layout: u8,
}

impl Chunks {
    /// The chunks laid out as `layout` in `dir`.
    pub fn new(dir: Arc<Dir>, layout: u8) -> Chunks {
        Chunks { dir, layout }
    }

    /// Open the chunk `digest`, stored as `codec`: under a store root in its shard, else at its
    /// unsharded name. Sharding a store moves a chunk from the second name to the first, maybe
    /// between the two looks, so a miss at both looks in the shard again. It does so by
    /// exchanging the codec directory for a sharded one, so each look resolves that directory
    /// anew from the one held. Only a missing file is a miss: a symlink on the way, or any
    /// other error, is the answer. The name of the last look comes with it, for messages.
    pub fn open(&self, codec: u8, digest: &[u8; 32]) -> (PathBuf, io::Result<File>) {
        let tries: &[bool] = match self.layout {
            LAYOUT_STORE_ROOT => &[true, false, true],
            _ => &[false],
        };
        let mut looked = None;
        for &sharded in tries {
            let at = self.dir.at(self.name(codec, digest, sharded));
            let opened = at.open();
            let missed = matches!(&opened, Err(e) if e.kind() == io::ErrorKind::NotFound);
            let opened = match missed {
                true => self.missed().and(opened),
                false => opened,
            };
            looked = Some((self.dir.shown().join(at.rel()), opened));
            if !missed {
                break;
            }
        }
        looked.unwrap_or_else(|| (PathBuf::new(), Err(io::ErrorKind::NotFound.into())))
    }

    /// Run the hooks set at [`hook::MISSED`].
    #[cfg(any(test, feature = "test-util"))]
    fn missed(&self) -> io::Result<()> {
        self.dir.hooks().fire(hook::MISSED).map(drop)
    }

    #[cfg(not(any(test, feature = "test-util")))]
    #[inline(always)]
    fn missed(&self) -> io::Result<()> {
        Ok(())
    }

    /// The name of a chunk below the directory.
    fn name(&self, codec: u8, digest: &[u8; 32], sharded: bool) -> PathBuf {
        let hex = hex(digest);
        if self.layout != LAYOUT_STORE_ROOT {
            return PathBuf::from(hex);
        }
        let mut name = PathBuf::with_capacity("blobs/sha256/00/".len() + hex.len());
        name.push(match codec {
            CODEC_ZSTD => "blobs/zstd",
            _ => "blobs/sha256",
        });
        if sharded {
            name.push(&hex[..2]);
        }
        name.push(hex);
        name
    }
}

/// The hex form of `digest`, which names a chunk's file.
pub fn hex(digest: &[u8; 32]) -> String {
    let digit = |d: u8| char::from_digit(u32::from(d), 16).unwrap_or('0');
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push(digit(b >> 4));
        hex.push(digit(b & 0xf));
    }
    hex
}

/// The points at which a look for a chunk runs the hooks its directory carries, besides those
/// of [`vk_fs::dir::hook`].
#[cfg(any(test, feature = "test-util"))]
pub mod hook {
    /// A look found no file.
    pub const MISSED: &str = "vk-ro-img.missed";
}

/// Cache directories held open for the views over them, by the path of each view. What a view
/// is read from is then the directory whoever made it worked in; the path the manifest gives
/// is a label.
#[derive(Clone, Debug, Default)]
pub struct ChunkDirs(Vec<(PathBuf, Arc<Dir>)>);

impl ChunkDirs {
    /// Have `view` read from `dir`, instead of what was given for it before. A directory held
    /// here already is not held twice.
    pub fn insert(&mut self, view: &Path, dir: Arc<Dir>) {
        let view = key(view);
        self.0.retain(|(v, _)| *v != view);
        // Where they cannot be compared, two descriptors do as well.
        let held = self
            .0
            .iter()
            .find(|(_, held)| Arc::ptr_eq(held, &dir) || held.same_mount(&dir).unwrap_or(false))
            .map(|(_, held)| Arc::clone(held));
        self.0.push((view, held.unwrap_or(dir)));
    }

    /// The directory held for `view`: by its path, else for the same file under another one, as
    /// a disk may name it through an alias of its directory.
    pub fn get(&self, view: &Path) -> Option<&Arc<Dir>> {
        let named = key(view);
        let by_path = self.0.iter().find(|(v, _)| *v == named);
        by_path.or_else(|| self.alias(view)).map(|(_, dir)| dir)
    }

    /// What is held for the file at `view`, under another path.
    fn alias(&self, view: &Path) -> Option<&(PathBuf, Arc<Dir>)> {
        use std::os::unix::fs::MetadataExt;
        if self.0.is_empty() {
            return None;
        }
        let file = |path: &Path| std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
        let there = file(view)?;
        self.0.iter().find(|(v, _)| file(v) == Some(there))
    }

    /// The directories held for `views`, each under the path given here.
    pub fn only(&self, views: impl IntoIterator<Item = PathBuf>) -> ChunkDirs {
        let mut dirs = ChunkDirs::default();
        for view in views {
            if let Some(dir) = self.get(&view) {
                dirs.insert(&view, Arc::clone(dir));
            }
        }
        dirs
    }

    /// Forget the views below `dir`.
    pub fn remove_below(&mut self, dir: &Path) {
        let dir = key(dir);
        self.0.retain(|(view, _)| !view.starts_with(&dir));
    }

    /// The directory to read `view` from: the one held for it, else the one at `cache_dir`, the
    /// path its manifest gives, opened now.
    pub fn open(&self, view: &Path, cache_dir: &Path) -> io::Result<Arc<Dir>> {
        match self.get(view) {
            Some(dir) => Ok(Arc::clone(dir)),
            None => Dir::open(cache_dir).map(Arc::new).map_err(|e| {
                let at = cache_dir.display();
                io::Error::new(e.kind(), format!("opening the chunk cache {at}: {e}"))
            }),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each view and the directory held for it.
    pub fn iter(&self) -> impl Iterator<Item = (&Path, &Arc<Dir>)> {
        self.0.iter().map(|(view, dir)| (view.as_path(), dir))
    }
}

/// A view's path as an overlay over it records it: absolute, from the current directory when it
/// is not, no symlink resolved.
fn key(view: &Path) -> PathBuf {
    std::path::absolute(view).unwrap_or_else(|_| view.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;
    use vk_testtmp::Scratch;

    const DIGEST: [u8; 32] = [0xab; 32];

    fn read(chunks: &Chunks, codec: u8) -> io::Result<String> {
        let mut text = String::new();
        chunks.open(codec, &DIGEST).1?.read_to_string(&mut text)?;
        Ok(text)
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn attach(root: &Path, layout: u8) -> Chunks {
        Chunks::new(Arc::new(Dir::open(root).unwrap()), layout)
    }

    #[test]
    fn a_chunk_is_named_by_layout_codec_and_shard() {
        let hex = hex(&DIGEST);
        assert_eq!(hex, "ab".repeat(32));
        for (codec, dir) in [(CODEC_ZSTD, "blobs/zstd"), (CODEC_RAW, "blobs/sha256")] {
            for (layout, name) in [
                (LAYOUT_FLAT, hex.clone()),
                (LAYOUT_STORE_ROOT, format!("{dir}/{hex}")),
                (LAYOUT_STORE_ROOT, format!("{dir}/ab/{hex}")),
            ] {
                let tmp = Scratch::dir("vk-ro-img-names");
                write(&tmp.join(&name), "chunk");
                let (path, file) = attach(&tmp, layout).open(codec, &DIGEST);
                assert_eq!(path, tmp.join(&name));
                file.unwrap();
            }
        }
    }

    /// `migrate-layout` exchanges the codec directory for the sharded one it made: a look that
    /// began before finds the chunk after, which a codec directory held open would not.
    #[test]
    fn a_pool_exchanged_between_two_looks_is_found() {
        let tmp = Scratch::dir("vk-ro-img-exchanged");
        let hex = hex(&DIGEST);
        let pool = tmp.join("blobs/sha256");
        let sharded = tmp.join("blobs/sha256.sharded");
        write(&pool.join(&hex), "chunk");
        write(&sharded.join("ab").join(&hex), "chunk");
        let misses = Arc::new(Mutex::new(0));
        let hooks = vk_fs::Hooks::new();
        let (root, seen) = (Dir::open(&tmp).unwrap(), Arc::clone(&misses));
        hooks.on(hook::MISSED, move || {
            let mut seen = seen.lock().unwrap();
            *seen += 1;
            if *seen == 1 {
                root.at("blobs/sha256")
                    .exchange(&root.at("blobs/sha256.sharded"))?;
            }
            Ok(())
        });
        let dir = Dir::open(&tmp).unwrap().with_hooks(hooks);
        let chunks = Chunks::new(Arc::new(dir), LAYOUT_STORE_ROOT);
        assert_eq!(read(&chunks, CODEC_RAW).unwrap(), "chunk");
        // In the shard before the exchange, at the unsharded name after it.
        assert_eq!(*misses.lock().unwrap(), 2);
        assert!(!pool.join(&hex).exists());
    }

    #[test]
    fn chunks_come_from_the_directory_attached_to() {
        let tmp = Scratch::dir("vk-ro-img-moved");
        let name = format!("blobs/zstd/ab/{}", hex(&DIGEST));
        write(&tmp.join("cache").join(&name), "chunk");
        let chunks = attach(&tmp.join("cache"), LAYOUT_STORE_ROOT);
        std::fs::rename(tmp.join("cache"), tmp.join("away")).unwrap();
        write(&tmp.join("cache").join(&name), "decoy");
        assert_eq!(read(&chunks, CODEC_ZSTD).unwrap(), "chunk");
    }

    /// Of a pool, a shard and a chunk, even one the unsharded name would be found after.
    #[test]
    fn a_symlink_on_the_way_is_an_error_not_a_miss() {
        let hex = hex(&DIGEST);
        for link in ["blobs", "blobs/sha256", "blobs/sha256/ab"] {
            let tmp = Scratch::dir("vk-ro-img-linked");
            write(&tmp.join("outside/sha256/ab").join(&hex), "outside");
            write(&tmp.join("outside/ab").join(&hex), "outside");
            write(&tmp.join("outside").join(&hex), "outside");
            let root = tmp.join("root");
            if link == "blobs/sha256/ab" {
                write(&root.join("blobs/sha256").join(&hex), "unsharded");
            }
            std::fs::create_dir_all(root.join(link).parent().unwrap()).unwrap();
            symlink(tmp.join("outside"), root.join(link)).unwrap();
            let err = read(&attach(&root, LAYOUT_STORE_ROOT), CODEC_RAW).unwrap_err();
            assert!(vk_fs::is_refused_link(&err), "{link}: {err}");
        }
    }

    #[test]
    fn a_view_is_read_from_the_directory_held_for_it() {
        let tmp = Scratch::dir("vk-ro-img-dirs");
        let (cache, away) = (tmp.join("cache"), tmp.join("away"));
        std::fs::create_dir(&cache).unwrap();
        let held = Arc::new(Dir::open(&cache).unwrap());
        let mut dirs = ChunkDirs::default();
        dirs.insert(Path::new("/a.vk_ro_img"), Arc::clone(&held));
        // Another descriptor of the same directory adds none.
        dirs.insert(
            Path::new("/b.vk_ro_img"),
            Arc::new(Dir::open(&cache).unwrap()),
        );
        assert!(dirs.iter().all(|(_, dir)| Arc::ptr_eq(dir, &held)));
        std::fs::rename(&cache, &away).unwrap();
        std::fs::create_dir(&cache).unwrap();
        for (view, at) in [
            ("/a.vk_ro_img", &away),
            ("/b.vk_ro_img", &away),
            ("/c.vk_ro_img", &cache),
        ] {
            let dir = dirs.open(Path::new(view), &cache).unwrap();
            assert!(dir.same(&Dir::open(at).unwrap()).unwrap(), "{view}");
        }
        // The last directory given for a view is the one.
        let now = Arc::new(Dir::open(&cache).unwrap());
        dirs.insert(Path::new("/a.vk_ro_img"), Arc::clone(&now));
        assert!(Arc::ptr_eq(
            dirs.get(Path::new("/a.vk_ro_img")).unwrap(),
            &now
        ));
        assert_eq!(dirs.iter().count(), 2);
        dirs.remove_below(Path::new("/a.vk_ro_img"));
        assert!(dirs.get(Path::new("/a.vk_ro_img")).is_none());
        assert!(dirs.get(Path::new("/b.vk_ro_img")).is_some());
        dirs.insert(Path::new("relative.vk_ro_img"), now);
        let absolute = std::env::current_dir().unwrap().join("relative.vk_ro_img");
        assert!(dirs.get(&absolute).is_some());

        let gone = dirs.open(Path::new("/d.vk_ro_img"), &tmp.join("none"));
        let err = gone.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("none"), "{err}");
    }

    /// A disk may name a view through an alias of the directory it is in. What is held for it
    /// is found by either name, and what is held for the views of some disks is taken alone.
    #[test]
    fn a_view_named_through_an_alias_is_the_one_held() {
        let tmp = Scratch::dir("vk-ro-img-alias");
        let (layers, alias) = (tmp.join("layers"), tmp.join("alias"));
        std::fs::create_dir(&layers).unwrap();
        symlink(&layers, &alias).unwrap();
        for view in ["a", "b", "c"] {
            write(&layers.join(view), view);
        }
        let open = |name: &str| {
            std::fs::create_dir(tmp.join(name)).unwrap();
            Arc::new(Dir::open(&tmp.join(name)).unwrap())
        };
        let (of_a, of_b) = (open("of-a"), open("of-b"));
        let mut dirs = ChunkDirs::default();
        dirs.insert(&layers.join("a"), Arc::clone(&of_a));
        dirs.insert(&alias.join("b"), Arc::clone(&of_b));
        for at in [&layers, &alias] {
            assert!(Arc::ptr_eq(dirs.get(&at.join("a")).unwrap(), &of_a));
            assert!(Arc::ptr_eq(dirs.get(&at.join("b")).unwrap(), &of_b));
            assert!(dirs.get(&at.join("c")).is_none());
        }
        // Under the name asked for.
        let only = dirs.only([alias.join("a"), layers.join("c")]);
        let only: Vec<_> = only.iter().map(|(view, _)| view.to_path_buf()).collect();
        assert_eq!(only, [alias.join("a")]);
    }
}
