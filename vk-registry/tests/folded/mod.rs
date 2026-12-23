//! Published files for tests, among them a file whose chunks are gone, which a registry must
//! rebuild from its fold.
#![allow(dead_code)] // each test binary uses only some of these functions

use std::io::Write;
use std::path::Path;
use std::process::Command;

use vk_registry::Store;
use vk_registry::artifacts::dirs::Directory;
use vk_registry::artifacts::files::Staging;
use vk_registry::artifacts::objects::fold::{self, Engine, Span};
use vk_registry::artifacts::objects::{
    self, Entry, Kind, MANIFEST, ObjectRef, Provenance, Retention, Source,
};
use vk_registry::artifacts::{Artifacts, ArtifactsSpec};

pub fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Publish `files` as `product:top/` in the artifact store at `artifacts`, beside the image store
/// at `image`. Each file is a name and its bytes, given in the order of the names, and is stored as
/// one chunk. Returns the artifact store and the file objects.
pub fn publish(
    image: &Path,
    artifacts: &Path,
    files: &[(&str, &[u8])],
) -> (Artifacts, Vec<ObjectRef>) {
    Store::new(image.to_path_buf()).unwrap();
    let spec = ArtifactsSpec {
        root: artifacts.to_path_buf(),
        cap: 1 << 30,
        ..Default::default()
    };
    let a = Artifacts::open(&spec, image).unwrap();
    let staging = Staging {
        gitlab: "0123456789abcdef0123456789abcdef".into(),
        project_id: 7,
        pipeline: 100,
    };
    let stored = |bytes: &[u8]| {
        let chunk = format!("sha256:{}", sha256(bytes));
        a.put_chunk(&staging, &chunk, bytes).unwrap().unwrap();
        let made = a.complete_file(&staging, &[chunk], &[]);
        ObjectRef {
            media_type: MANIFEST.into(),
            digest: made.unwrap().unwrap().digest,
            size: 0,
        }
    };
    let objects: Vec<ObjectRef> = files.iter().map(|(_, bytes)| stored(bytes)).collect();
    let txn = a
        .begin(&Directory::Publish {
            root: "product".into(),
            top: "top".into(),
        })
        .unwrap();
    let written = files.iter().map(|(n, _)| (n.to_string(), Source::Writer));
    let sets = txn.put_sets(&Provenance {
        published: None,
        owner: None,
        sources: written.collect(),
    });
    let sets = sets.unwrap();
    let entry = |(name, object): (&str, &ObjectRef)| Entry {
        name: name.into(),
        kind: Kind::File(a.file(object).unwrap().0),
        object: object.clone(),
        mode: 0o644,
        mtime: 0,
        set: sets.of(name).unwrap().clone(),
        owner: None,
        order: None,
        origin: None,
    };
    let entries = files.iter().map(|(n, _)| *n).zip(&objects).map(entry);
    let tree = txn
        .put_tree(&objects::tree(entries.collect()).unwrap())
        .unwrap();
    txn.commit(&tree, Retention::Keep, None, false, 0).unwrap();
    (a, objects)
}

/// A gzip file that is large enough to be given a fold.
pub fn gzip() -> Vec<u8> {
    let mut file = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    // The content compresses little, so that the gzip file is larger than 1 MiB: a file of 1 MiB or
    // less is given no fold.
    let mut x = 1u64;
    for _ in 0..300_000 {
        x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        write!(file, "{:08x} ", x >> 32).unwrap();
    }
    let bytes = file.finish().unwrap();
    assert!(bytes.len() > 1 << 20);
    bytes
}

/// [`publish`] a gzip file as `product:top/f.gz`, fold the file and remove its chunk. Returns the
/// bytes of the file.
pub fn publish_folded(image: &Path, artifacts: &Path) -> Vec<u8> {
    let bytes = gzip();
    let (a, objects) = publish(image, artifacts, &[("f.gz", &bytes)]);
    let object = &objects[0];

    let mut change = a.change_fold(&object.digest).unwrap().unwrap();
    let d = vk_bitfold::decompose(&bytes, &Default::default());
    let lengths: Vec<u64> = d.leaves.iter().map(|l| l.len() as u64).collect();
    let recipe = fold::recipe_blob(&lengths, &d.recipe.to_bytes().unwrap()).unwrap();
    let mut put = |b: &[u8]| change.put(b).unwrap().unwrap();
    let span = Span::Folded {
        recipe: put(&recipe),
        engine: Engine::current(),
        leaves: d.leaves.concat().chunks(1 << 20).map(&mut put).collect(),
        output: a.file(object).unwrap().0,
    };
    change.publish(vec![span], &|| true).unwrap().unwrap();
    drop(change);
    // Remove the file's chunk, as a gc would.
    let gone = Command::new("find")
        .arg(artifacts.join("blobs"))
        .args(["-name", &sha256(&bytes), "-print", "-delete"])
        .output()
        .unwrap();
    assert!(gone.status.success() && !gone.stdout.is_empty());
    bytes
}

/// A directory on a disk with several GiB free: without them, the registry folds nothing by itself.
/// A `/tmp` in memory may have less.
pub fn roomy_dir() -> &'static Path {
    let dir = Path::new("/var/tmp");
    let path = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: an all-zero `statvfs` is valid.
    let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` ends with a zero byte, and `fs` is valid for writes.
    assert_eq!(unsafe { libc::statvfs(path.as_ptr(), &mut fs) }, 0);
    let free = fs.f_bavail as u64 * fs.f_frsize as u64;
    assert!(
        free > 6 << 30,
        "this test needs 6 GiB free in {}, which has {} MiB",
        dir.display(),
        free >> 20
    );
    dir
}
