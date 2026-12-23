//! `vk-testkit artifact-seed --config <registry.toml> --root <root> --top <top> --pipeline <n>
//! --ref <branch> --project <n> <manifest> <dir>` publishes one batch to `<root>:<top>`
//! as a job on the given branch and pipeline. It prints the resulting tree and fails
//! on a refused or stale batch. Each manifest line specifies `add <path>`, `replace <path>`,
//! `link <path> <target>` or `remove <path>`. Add and replace read `<dir>/<path>`.
//!
//! The helper writes directly to the artifact store configured in `<registry.toml>`.
//! It must be the only writer. The registry tracks usage and quotas in memory, so
//! suspend job writes, gc and hand-over. The registry reads the directory record
//! from disk on each request and serves the new batch immediately.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{CiClaims, DirGrant};
use vk_registry::artifacts::Artifacts;
use vk_registry::artifacts::batch::{Op, Writer};
use vk_registry::artifacts::dirs::Directory;
use vk_registry::artifacts::files::Staging;

/// The GitLab instance the seeded publications name.
const GITLAB: &str = "0123456789abcdef0123456789abcdef";
/// Chunks a file is staged in.
const CHUNK: usize = 4 << 20;

pub struct Seed<'a> {
    pub config: &'a Path,
    pub root: &'a str,
    pub top: &'a str,
    pub pipeline: u64,
    pub branch: &'a str,
    pub project: u64,
    pub manifest: &'a Path,
    pub dir: &'a Path,
}

pub fn run(s: &Seed) -> Result<u8> {
    let cfg = vk_registry::ServerConfig::load(s.config, None, None)?;
    let spec = cfg.artifacts.context("the config sets no [artifacts]")?;
    let a = Artifacts::open(&spec, &cfg.root)?;
    let ci = CiClaims {
        gitlab: GITLAB.into(),
        project_id: s.project,
        ref_type: Some(RefType::Branch),
        git_ref: s.branch.into(),
        sha: Some(format!("{:040x}", s.pipeline)),
        before_sha: None,
        protected: false,
        pipeline: s.pipeline,
        source: None,
        job_id: s.pipeline * 10,
        job_name: "seed".into(),
    };
    let staging = Staging {
        gitlab: GITLAB.into(),
        project_id: s.project,
        pipeline: s.pipeline,
    };
    let manifest = std::fs::read_to_string(s.manifest)
        .with_context(|| format!("reading {}", s.manifest.display()))?;
    let mut ops = Vec::new();
    for line in manifest.lines().filter(|l| !l.trim().is_empty()) {
        let words: Vec<&str> = line.split_whitespace().collect();
        ops.push(match words[..] {
            ["add", path] => Op::Add {
                path: path.into(),
                source: stage(&a, &staging, &s.dir.join(path))?,
            },
            ["replace", path] => Op::Replace {
                path: path.into(),
                source: stage(&a, &staging, &s.dir.join(path))?,
            },
            ["link", path, target] => Op::Link {
                path: path.into(),
                target: target.into(),
            },
            ["remove", path] => Op::Remove { path: path.into() },
            _ => bail!("{line:?}: not add, replace, link or remove"),
        });
    }
    let grants = [DirGrant {
        dir: format!("{}:{}/", s.root, s.top),
        owned: None,
        via: None,
        trust: Vec::new(),
    }];
    let writer = Writer::Job {
        ci: &ci,
        grants: &grants,
        delegation: None,
        receiving: None,
    };
    let dir = Directory::Publish {
        root: s.root.into(),
        top: s.top.into(),
    };
    let done = match a.apply(&dir, "", &ops, &writer, None)? {
        Ok(done) => done,
        Err(refused) => bail!("the batch was refused: {refused:?}"),
    };
    if done.stale {
        bail!("the batch was stale: a later pipeline published there");
    }
    let tree = done.tree.context("the batch names no tree")?;
    writeln!(std::io::stdout(), "{tree}")?;
    Ok(0)
}

/// Stage `path`'s bytes and complete them as a file: its source in a batch.
fn stage(a: &Artifacts, staging: &Staging, path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let mut digests = Vec::new();
    // An empty file is one empty chunk.
    let chunks: Vec<&[u8]> = if bytes.is_empty() {
        vec![&[]]
    } else {
        bytes.chunks(CHUNK).collect()
    };
    for c in chunks {
        let digest = format!("sha256:{}", hex(&Sha256::digest(c)));
        if let Err(r) = a.put_chunk(staging, &digest, c)? {
            bail!("{}: a chunk was refused: {r:?}", path.display());
        }
        digests.push(digest);
    }
    match a.complete_file(staging, &digests, &[])? {
        Ok(done) => Ok(format!("file:{}", done.digest)),
        Err(r) => bail!("{}: the file was refused: {r:?}", path.display()),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_publishes_one_batch_and_refuses_a_stale_one() {
        let work = std::env::temp_dir().join(format!("vk-testkit-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(work.join("files/d")).unwrap();
        let config = work.join("registry.toml");
        std::fs::write(
            &config,
            format!(
                "root = {:?}\n[artifacts]\nroot = {:?}\ncap = \"1G\"\n\
                 [[publish.root]]\nname = \"product\"\nmutable = [\"repo/**\"]\n\
                 ordered = [\"repo/latest\"]\n",
                work.join("images"),
                work.join("artifacts"),
            ),
        )
        .unwrap();
        std::fs::write(work.join("files/d/a"), b"a").unwrap();
        std::fs::write(work.join("files/empty"), b"").unwrap();
        let manifest = work.join("manifest");
        std::fs::write(&manifest, "add d/a\nadd empty\nlink latest d/a\n").unwrap();
        let seed = |pipeline| {
            run(&Seed {
                config: &config,
                root: "product",
                top: "repo",
                pipeline,
                branch: "main",
                project: 7,
                manifest: &manifest,
                dir: &work.join("files"),
            })
        };
        assert_eq!(seed(10).unwrap(), 0);
        let cfg = vk_registry::ServerConfig::load(&config, None, None).unwrap();
        let a = Artifacts::open(cfg.artifacts.as_ref().unwrap(), &cfg.root).unwrap();
        let dir = Directory::Publish {
            root: "product".into(),
            top: "repo".into(),
        };
        let (_, record) = a.current(&dir).unwrap().unwrap();
        assert!(matches!(
            record.published,
            vk_registry::artifacts::objects::Stamp::By(ref p) if p.pipeline == 10
        ));
        // an older pipeline moving an ordered link is stale
        std::fs::write(&manifest, "link latest empty\n").unwrap();
        let err = seed(9).unwrap_err();
        assert!(format!("{err:#}").contains("stale"), "{err:#}");
        let _ = std::fs::remove_dir_all(&work);
    }
}
