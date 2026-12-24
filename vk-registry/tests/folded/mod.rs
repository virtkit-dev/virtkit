//! Publishes a file and removes its chunks, so that a registry has to rebuild the file from its
//! fold.

use std::io::Write;
use std::path::Path;
use std::process::Command;

use vk_registry::artifacts::dirs::Directory;
use vk_registry::artifacts::files::Staging;
use vk_registry::artifacts::objects::fold::{self, Engine, Span};
use vk_registry::artifacts::objects::{
    self, Entry, Kind, MANIFEST, ObjectRef, Provenance, Retention, Source,
};
use vk_registry::artifacts::{Artifacts, ArtifactsSpec};
use vk_registry::{Store, Wait};

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Publish a gzip file as `product:top/f.gz` in the artifact store at `artifacts`, which goes with
/// the image store at `image`. Then fold the file and remove its only chunk. Returns the file's
/// bytes.
pub fn publish_folded(image: &Path, artifacts: &Path) -> Vec<u8> {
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
    let chunk = format!("sha256:{}", sha256(&bytes));
    a.put_chunk(&staging, &chunk, &bytes).unwrap().unwrap();
    let made = a.complete_file(&staging, std::slice::from_ref(&chunk), &[]);
    let object = ObjectRef {
        media_type: MANIFEST.into(),
        digest: made.unwrap().unwrap().digest,
        size: 0,
    };
    let txn = a
        .begin(&Directory::Publish {
            root: "product".into(),
            top: "top".into(),
        })
        .unwrap();
    let sets = txn.put_sets(&Provenance {
        published: None,
        owner: None,
        sources: [("f.gz".to_string(), Source::Writer)].into(),
    });
    let entry = Entry {
        name: "f.gz".into(),
        kind: Kind::File(a.file(&object).unwrap().0),
        object: object.clone(),
        mode: 0o644,
        mtime: 0,
        set: sets.unwrap().of("f.gz").unwrap().clone(),
        owner: None,
        order: None,
        origin: None,
    };
    let tree = txn.put_tree(&objects::tree(vec![entry]).unwrap()).unwrap();
    txn.commit(&tree, Retention::Keep, None, false, 0).unwrap();

    let mut change = a.change_fold(&object.digest).unwrap().unwrap();
    let d = vk_bitfold::decompose(&bytes, &Default::default());
    let lengths: Vec<u64> = d.leaves.iter().map(|l| l.len() as u64).collect();
    let recipe = fold::recipe_blob(&lengths, &d.recipe.to_bytes().unwrap()).unwrap();
    let mut put = |b: &[u8]| change.put(b).unwrap().unwrap();
    let span = Span::Folded {
        recipe: put(&recipe),
        engine: Engine::current(),
        leaves: d.leaves.concat().chunks(1 << 20).map(&mut put).collect(),
        output: change.info().clone(),
    };
    change.publish(vec![span], Wait::Try).unwrap().unwrap();
    drop(change);
    // Remove the file's chunk, as a gc would.
    let gone = Command::new("find")
        .arg(artifacts.join("blobs"))
        .args(["-name", &chunk["sha256:".len()..], "-print", "-delete"])
        .output()
        .unwrap();
    assert!(gone.status.success() && !gone.stdout.is_empty());
    bytes
}
