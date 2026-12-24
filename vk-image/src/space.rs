//! The node reads `pipeline/<path>` files for a hub-placed job with the job's own token,
//! giving it the same access as `vk-agent cp`.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use reqwest::header::HeaderValue;
use vk_hub_proto::dispatch::JobRegistry;

use crate::config::Config;
use crate::pipeline::PIPELINE_REF;
use crate::registry::{turned_away, with_anyhow_retry};
use crate::regproxy::ProxyCfg;

/// Names a file's sha256 in the registry's answer.
const SHA256: &str = "x-vk-sha256";

/// The files of a job's pipeline.
#[derive(Clone)]
pub struct Space {
    client: reqwest::Client,
    /// The registry's base URL.
    base: String,
    token: HeaderValue,
    /// The share the job presents (`VK_SHARE_TOKEN`).
    share: Option<HeaderValue>,
}

impl Space {
    /// The files of the pipeline of the job whose registry access is `job`, `share` being the
    /// token it presents.
    pub fn of(cfg: &Config, job: Option<&JobRegistry>, share: Option<&str>) -> Result<Space> {
        let job = job
            .filter(|j| j.space.is_some())
            .context("the hub gave this job no pipeline files")?;
        let rg = (cfg.registry.as_ref()).context("a pipeline's files need a [registry]")?;
        let proxy = ProxyCfg::for_job(rg, Some(&job.token))?.with_space(true);
        // Trusted as the guest's own requests are.
        let proxy = match &job.artifacts {
            Some(a) => proxy.with_artifact_registry(&a.origin, a.ca_pem.as_deref(), &a.token)?,
            None => proxy,
        };
        let (client, base, token) = proxy.artifacts().context("no artifact registry")?;
        let secret = |value: &str| -> Result<HeaderValue> {
            let mut value = HeaderValue::from_str(value).context("not a token")?;
            value.set_sensitive(true);
            Ok(value)
        };
        Ok(Space {
            client,
            base,
            token: secret(&format!("Bearer {token}"))?,
            share: share.map(secret).transpose()?,
        })
    }

    /// The sha256 of the file `path` as it is now.
    pub fn sha256(&self, path: &str) -> Result<String> {
        let url = self.url(path)?;
        // Use GET for the error body on refusal. On success only the headers matter.
        crate::blockrt::block_on(with_anyhow_retry("reading a pipeline's file", || async {
            Ok(self.get(path, &url).await?.1)
        }))
    }

    /// Replace `dest` with the file at `path` and return the open file.
    /// The digest must still match `sha256`.
    pub fn fetch(&self, path: &str, sha256: &str, dest: &Path) -> Result<std::fs::File> {
        let url = self.url(path)?;
        let mut written = None;
        vk_fs::write_atomic_streamed(dest, 0o644, true, |out| {
            written = Some(out.try_clone()?);
            crate::blockrt::block_on(with_anyhow_retry("fetching a pipeline's file", || {
                self.download(path, &url, sha256, out.try_clone())
            }))
        })?;
        written.context("nothing was written")
    }

    async fn download(
        &self,
        path: &str,
        url: &str,
        sha256: &str,
        out: std::io::Result<std::fs::File>,
    ) -> Result<()> {
        // Discard any partial download from the previous attempt.
        let mut out = out?;
        out.set_len(0)?;
        std::io::Seek::rewind(&mut out)?;
        let (mut resp, now) = self.get(path, url).await?;
        if now != sha256 {
            bail!(
                "{PIPELINE_REF}{path} changed since this job first used it: sha256 {now}, not {sha256}"
            );
        }
        let mut hashing = vk_registry::Sha256Writer::new(std::io::BufWriter::new(out));
        while let Some(bytes) = resp.chunk().await? {
            hashing.write_all(&bytes)?;
        }
        hashing.flush()?;
        let (_, got) = hashing.into_hex();
        if got != sha256 {
            bail!("{PIPELINE_REF}{path}: fetched sha256 {got}, expected {sha256}");
        }
        Ok(())
    }

    /// The answer holding the file at `url`, `path` in the pipeline, and the file's sha256.
    async fn get(&self, path: &str, url: &str) -> Result<(reqwest::Response, String)> {
        let mut req = (self.client.get(url)).header(reqwest::header::AUTHORIZATION, &self.token);
        if let Some(share) = &self.share {
            req = req.header(vk_registry::artifacts::shares::HEADER, share);
        }
        let resp = turned_away(req.send().await?)?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            bail!("{PIPELINE_REF}{path}: no such file in this pipeline");
        }
        if !status.is_success() {
            match crate::registry::refusal(resp).await {
                Some(why) => bail!("{PIPELINE_REF}{path}: {why} ({status})"),
                None => bail!("{PIPELINE_REF}{path}: the registry answered {status}"),
            }
        }
        let sha256 = (resp.headers().get(SHA256))
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
            .with_context(|| format!("{PIPELINE_REF}{path} is a directory, not a file"))?;
        Ok((resp, sha256))
    }

    fn url(&self, path: &str) -> Result<String> {
        let names = path.split('/');
        if (names.clone()).any(|n| matches!(n, "" | "." | "..")) {
            bail!("{PIPELINE_REF}{path}: not the path of a file");
        }
        let mut url = reqwest::Url::parse(&self.base).context("the artifact registry's URL")?;
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("{}: not a base URL", self.base))?
            .pop_if_empty()
            .extend(["artifacts", "dir", "space"])
            .extend(names);
        Ok(url.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vk_hub_proto::token::{CiClaims, Claims};
    use vk_registry::artifacts::batch::{Op, Writer};
    use vk_registry::artifacts::dirs::Directory;
    use vk_registry::artifacts::files::Staging;
    use vk_registry::artifacts::{Artifacts, ArtifactsSpec};

    const GITLAB: &str = "0123456789abcdef0123456789abcdef";
    fn sha256(bytes: &[u8]) -> String {
        use sha2::Digest;
        (sha2::Sha256::digest(bytes).iter())
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    const AUD: &str = "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708";

    fn ci(pipeline: u64) -> CiClaims {
        CiClaims {
            gitlab: GITLAB.into(),
            project_id: 42,
            ref_type: None,
            git_ref: "main".into(),
            sha: None,
            before_sha: None,
            protected: false,
            pipeline,
            source: None,
            job_id: pipeline * 10,
            job_name: "build".into(),
        }
    }

    /// Put `bytes` at `path` among the files of `pipeline`.
    fn put(a: &Artifacts, pipeline: u64, path: &str, bytes: &[u8]) {
        let staging = Staging {
            gitlab: GITLAB.into(),
            project_id: 42,
            pipeline,
        };
        let digest = format!("sha256:{}", sha256(bytes));
        a.put_chunk(&staging, &digest, bytes).unwrap().unwrap();
        let file = a.complete_file(&staging, &[digest], &[]).unwrap().unwrap();
        let dir = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 42,
            pipeline,
        };
        let ops = [Op::Replace {
            path: path.into(),
            source: format!("file:{}", file.digest),
        }];
        let writer = Writer::Job {
            ci: &ci(pipeline),
            grants: &[],
            delegation: None,
            receiving: None,
        };
        a.apply(&dir, "", &ops, &writer, None).unwrap().unwrap();
    }

    /// A node reads the files of the job's own pipeline alone, and none but the bytes the job
    /// first saw there.
    #[test]
    fn a_node_reads_the_files_of_the_job_s_pipeline() {
        let _ = vk_tls::install_default();
        let dir = crate::testtmp::root().join("pipeline-space");
        let store = std::sync::Arc::new(vk_registry::Store::new(dir.join("store")).unwrap());
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 30,
            ..ArtifactsSpec::default()
        };
        let a = std::sync::Arc::new(Artifacts::open(&spec, &dir.join("store")).unwrap());
        store.bind_artifacts(a.clone()).unwrap();
        let state = std::sync::Arc::new(vk_registry::ServerState {
            store,
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        });
        let signer = vk_peer::token::Signer::generate(&dir.join("key")).unwrap();
        state.tokens.open(AUD, vec![signer.public().clone()], &[]);
        let host = crate::registry::testutil::spawn_registry(state);
        let cfg: Config =
            toml::from_str(&format!("[registry]\nrepo = \"{host}\"\ninsecure = true")).unwrap();
        let job = |pipeline: u64| {
            let now = vk_peer::now_secs();
            let claims = Claims {
                kid: String::new(),
                aud: AUD.into(),
                sub: "job:j".into(),
                jti: vk_peer::token::new_jti().unwrap(),
                pipeline: None,
                iat: now - 1,
                exp: now + 600,
                grants: Vec::new(),
                ci: Some(ci(pipeline)),
                dirs: Vec::new(),
                share: None,
                images: None,
            };
            JobRegistry {
                registry_id: AUD.into(),
                token: signer.sign(claims).unwrap(),
                expires_at: now + 600,
                grants: Vec::new(),
                cache_repo: None,
                pipeline_prefix: None,
                areas: vec![],
                build_prefix: None,
                media: None,
                dirs: Vec::new(),
                space: Some(format!("space/{GITLAB}/42/{pipeline}")),
                artifacts: None,
            }
        };
        let of = |job: &JobRegistry| Space::of(&cfg, Some(job), None).unwrap();
        let refusal = |r: Result<String>| format!("{:#}", r.unwrap_err());

        put(&a, 1, "iso/a b#1.iso", b"one");
        let space = of(&job(1));
        let one = space.sha256("iso/a b#1.iso").unwrap();
        assert_eq!(one, sha256(b"one"));
        let dest = dir.join("got");
        let file = space.fetch("iso/a b#1.iso", &one, &dest).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 3);
        assert_eq!(std::fs::read(&dest).unwrap(), b"one");

        assert!(refusal(space.sha256("iso")).contains("is a directory"));
        assert!(refusal(space.sha256("iso/b.iso")).contains("no such file in this pipeline"));
        for bad in ["", "iso/", "../x", "iso//a"] {
            assert!(refusal(space.sha256(bad)).contains("not the path"), "{bad}");
        }
        assert!(refusal(of(&job(2)).sha256("iso/a b#1.iso")).contains("no such file"));

        put(&a, 1, "iso/a b#1.iso", b"two");
        let changed = space.fetch("iso/a b#1.iso", &one, &dest).unwrap_err();
        assert!(
            format!("{changed:#}").contains("changed since"),
            "{changed:#}"
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"one");

        let none = JobRegistry {
            space: None,
            ..job(1)
        };
        assert!(Space::of(&cfg, Some(&none), None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
