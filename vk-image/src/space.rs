//! The files of a placed job's pipeline (`pipeline/<path>`), read by the node with the job's own
//! token: the node reads what `vk-agent cp` can read in the job, and nothing else.

use std::io::Write;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use vk_hub_proto::dispatch::JobRegistry;
use vk_registry::artifacts::shares;

use crate::config::Config;
use crate::pipeline::PIPELINE_REF;
use crate::registry::{Refusal, turned_away, with_anyhow_retry};
use crate::regproxy::ProxyCfg;

/// The header in which the registry gives a file's SHA-256.
const SHA256: &str = "x-vk-sha256";

/// How long the registry may send nothing before a download fails. Other jobs that install from
/// the same file may be waiting for this download.
const IDLE: Duration = Duration::from_secs(120);

/// The files of a job's pipeline.
#[derive(Clone)]
pub struct Space {
    client: reqwest::Client,
    /// The registry's base URL.
    base: String,
    /// The `Authorization` header.
    token: HeaderValue,
    /// The token in `VK_SHARE_TOKEN`, for files shared by another pipeline.
    share: Option<HeaderValue>,
}

impl Space {
    /// The files of the pipeline of the job whose registry access is `job`. `share` is the job's
    /// share token, if it has one.
    pub fn of(cfg: &Config, job: Option<&JobRegistry>, share: Option<&str>) -> Result<Space> {
        let job = job.filter(|j| j.space.is_some()).with_context(|| {
            format!(
                "only a job placed by a hub with an artifact registry can use the files of its \
                 pipeline ({PIPELINE_REF}<path>)"
            )
        })?;
        let rg =
            (cfg.registry.as_ref()).context("pipeline files need a [registry] on this node")?;
        let proxy = ProxyCfg::for_job(rg, Some(&job.token))?.with_space(true);
        // The same address, token and CA as for the requests of the job's guest.
        let proxy = match &job.artifacts {
            Some(a) => proxy.with_artifact_registry(&a.origin, a.ca_pem.as_deref(), &a.token)?,
            None => proxy,
        };
        let (client, base, token) = proxy
            .artifacts()
            .context("this node's registry access does not cover the files of a pipeline")?;
        let secret = |what: &str, value: &str| -> Result<HeaderValue> {
            let mut value =
                HeaderValue::from_str(value).with_context(|| format!("{what} is malformed"))?;
            value.set_sensitive(true);
            Ok(value)
        };
        Ok(Space {
            client,
            base,
            token: secret("the job's registry token", &format!("Bearer {token}"))?,
            share: (share.map(|share| secret("the share token in VK_SHARE_TOKEN", share)))
                .transpose()?,
        })
    }

    /// The current SHA-256 of the file `path`. If the pipeline has no such file, receive the share
    /// in `VK_SHARE_TOKEN`, if any, and look again. The pipeline then keeps the shared files: later
    /// requests need no share token.
    pub fn sha256(&self, path: &str) -> Result<String> {
        let look = || async {
            // GET rather than HEAD: the reason for a refusal is in the body. Otherwise only the
            // headers are read.
            with_anyhow_retry("reading a pipeline file", || self.get(path)).await
        };
        crate::blockrt::block_on(async {
            let found = match (look().await?, &self.share) {
                (None, Some(share)) => {
                    with_anyhow_retry("receiving the files shared with the pipeline", || {
                        self.receive(share)
                    })
                    .await
                    .context(
                        "no such file in this pipeline, and the files that VK_SHARE_TOKEN shares \
                         with it cannot be received",
                    )?;
                    look().await?
                }
                (found, _) => found,
            };
            found.map(|(_, sha256)| sha256).context(NO_FILE)
        })
        .with_context(|| format!("{PIPELINE_REF}{path}"))
    }

    /// Download the file `path` to a writer made by `new`, and return this writer. A retry starts
    /// again with a new writer. Fail if the file is larger than `limit` bytes, or if the registry
    /// says that its SHA-256 is no longer `sha256`. The caller checks the SHA-256 of the bytes.
    pub fn fetch<W: Write + Send>(
        &self,
        path: &str,
        sha256: &str,
        limit: u64,
        new: impl Fn() -> Result<W> + Sync,
    ) -> Result<W> {
        let download = || self.download(path, sha256, limit, &new);
        crate::blockrt::block_on(with_anyhow_retry("fetching a pipeline file", download))
            .with_context(|| format!("{PIPELINE_REF}{path}"))
    }

    async fn download<W: Write>(
        &self,
        path: &str,
        sha256: &str,
        limit: u64,
        new: impl Fn() -> Result<W>,
    ) -> Result<W> {
        let (mut resp, now) = self.get(path).await?.context(NO_FILE)?;
        if now != sha256 {
            bail!(
                "the file changed since this job first read it: its sha256 was {sha256} and is \
                 now {now}: retry the job to use the new file"
            );
        }
        let check = |size: u64| match size > limit {
            true => bail!(
                "the file is larger than {}, the largest install medium that vk downloads",
                crate::usage::fmt_compact(limit)
            ),
            false => Ok(()),
        };
        check(resp.content_length().unwrap_or(0))?;
        // `block_on` drives this download on a dedicated thread, so writes can block here.
        let mut out = new()?;
        let mut got = 0u64;
        while let Some(bytes) = in_time(resp.chunk()).await?? {
            got = got.saturating_add(bytes.len() as u64);
            check(got)?;
            out.write_all(&bytes).context("writing it")?;
        }
        Ok(out)
    }

    /// The registry's answer for the file `path`, its body still to read, and the file's SHA-256.
    /// `None` if the pipeline has no such file.
    async fn get(&self, path: &str) -> Result<Option<(reqwest::Response, String)>> {
        let req = (self.client.get(self.url(path)?)).header(AUTHORIZATION, &self.token);
        let resp = turned_away(in_time(req.send()).await??)?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(refused(status, resp).await);
        }
        let sha256 = (resp.headers().get(SHA256))
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_ascii_lowercase)
            .context("this is a directory, not a file")?;
        Ok(Some((resp, sha256)))
    }

    /// Receive the share whose token is `share` for the job's pipeline. Repeating it is safe.
    async fn receive(&self, share: &HeaderValue) -> Result<()> {
        let url = format!(
            "{}{}",
            self.base.trim_end_matches('/'),
            shares::RECEIVE_PATH
        );
        let req = (self.client.post(url))
            .header(AUTHORIZATION, &self.token)
            .header(shares::HEADER, share);
        // No time limit: for a share that contains large images, the registry can work for minutes
        // before it answers.
        let resp = turned_away(req.send().await?)?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            bail!("the registry cannot receive shares: it needs vk-registry 0.143 or later");
        }
        if !status.is_success() {
            return Err(refused(status, resp).await);
        }
        Ok(())
    }

    fn url(&self, path: &str) -> Result<reqwest::Url> {
        let names = path.split('/');
        if (names.clone()).any(|n| matches!(n, "" | "." | "..")) {
            bail!("this path does not name a file of the pipeline");
        }
        let mut url = reqwest::Url::parse(&self.base).context("the artifact registry's URL")?;
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("{}: not a base URL", self.base))?
            .pop_if_empty()
            .extend(["artifacts", "dir", "space"])
            .extend(names);
        Ok(url)
    }
}

const NO_FILE: &str = "no such file in this pipeline";

/// Fail if `answer` takes longer than [`IDLE`].
async fn in_time<F: Future>(answer: F) -> Result<F::Output> {
    tokio::time::timeout(IDLE, answer)
        .await
        .with_context(|| format!("the registry sent nothing for {} s", IDLE.as_secs()))
}

/// The error for a request that the registry refused.
async fn refused(status: StatusCode, resp: reqwest::Response) -> anyhow::Error {
    match Refusal::of(resp).await {
        Some(why) => anyhow::anyhow!("{} ({status})", why.message),
        None => anyhow::anyhow!("the registry answered {status}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vk_hub_proto::job::RefType;
    use vk_hub_proto::token::{CiClaims, Claims, Shares};
    use vk_registry::artifacts::batch::{Op, Writer};
    use vk_registry::artifacts::dirs::Directory;
    use vk_registry::artifacts::files::Staging;
    use vk_registry::artifacts::{Artifacts, ArtifactsSpec};

    const GITLAB: &str = "0123456789abcdef0123456789abcdef";
    const AUD: &str = "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708";

    fn sha256(bytes: &[u8]) -> String {
        use sha2::Digest;
        (sha2::Sha256::digest(bytes).iter())
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A job of the pipeline that a push to the protected branch `main` started.
    fn ci(pipeline: u64) -> CiClaims {
        CiClaims {
            gitlab: GITLAB.into(),
            project_id: 42,
            ref_type: Some(RefType::Branch),
            git_ref: "main".into(),
            sha: Some("ab".repeat(20)),
            protected: true,
            pipeline,
            source: Some("push".into()),
            job_id: pipeline * 10,
            job_name: "build".into(),
            ..CiClaims::default()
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

    /// The node reads only the files of the job's pipeline, including the files that another
    /// pipeline shared with it. It refuses to download a file that changed after the node read the
    /// file's digest.
    #[test]
    fn the_node_reads_the_files_of_the_job_s_pipeline() {
        // The artifact store holds hundreds of directories open, and the registry served here runs
        // until the process exits. In the process of the other tests, this could use up the file
        // descriptors.
        const NAME: &str = "space::tests::the_node_reads_the_files_of_the_job_s_pipeline";
        if vk_testchild::rerun_alone(NAME) {
            return;
        }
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
        let with_share = |pipeline: u64, share: Option<&str>| {
            Space::of(&cfg, Some(&job(pipeline)), share).unwrap()
        };
        let of = |pipeline: u64| with_share(pipeline, None);
        let refusal = |r: Result<String>| format!("{:#}", r.unwrap_err());
        let fetch = |space: &Space, path: &str, sha256: &str, limit: u64| {
            (space.fetch(path, sha256, limit, || Ok(Vec::new()))).map_err(|e| format!("{e:#}"))
        };

        put(&a, 1, "iso/a b#1.iso", b"one");
        let space = of(1);
        let one = space.sha256("iso/a b#1.iso").unwrap();
        assert_eq!(one, sha256(b"one"));
        assert_eq!(fetch(&space, "iso/a b#1.iso", &one, 3).unwrap(), b"one");
        let large = fetch(&space, "iso/a b#1.iso", &one, 2).unwrap_err();
        assert!(
            large.starts_with("pipeline/iso/a b#1.iso: the file is larger than 2B"),
            "{large}"
        );

        assert_eq!(
            refusal(space.sha256("iso")),
            "pipeline/iso: this is a directory, not a file"
        );
        assert_eq!(
            refusal(space.sha256("iso/b.iso")),
            "pipeline/iso/b.iso: no such file in this pipeline"
        );
        for bad in ["", "iso/", "../x", "iso//a"] {
            assert_eq!(
                refusal(space.sha256(bad)),
                format!("pipeline/{bad}: this path does not name a file of the pipeline")
            );
        }
        assert!(refusal(of(2).sha256("iso/a b#1.iso")).contains("no such file"));

        put(&a, 1, "iso/a b#1.iso", b"two");
        let changed = fetch(&space, "iso/a b#1.iso", &one, 3).unwrap_err();
        assert!(changed.contains("changed since"), "{changed}");

        // The node receives the share when the file is missing. The pipeline then keeps the file:
        // reading it again needs no share token.
        let issuer = CiClaims {
            git_ref: "integration/main/fix".into(),
            protected: false,
            source: None,
            ..ci(1)
        };
        let to = Shares {
            to: vec!["main".into()],
        };
        let paths = ["iso/".to_string()];
        let token = (a.share(&issuer, Some(&to), (&paths, None), None).unwrap())
            .unwrap()
            .token;
        let shared = with_share(3, Some(&token)).sha256("iso/a b#1.iso").unwrap();
        assert_eq!(shared, sha256(b"two"));
        assert_eq!(fetch(&of(3), "iso/a b#1.iso", &shared, 3).unwrap(), b"two");
        // Only one pipeline can receive the share. Another pipeline that presents the token can
        // still read its own files.
        let late = with_share(4, Some(&token));
        let refused = refusal(late.sha256("iso/a b#1.iso"));
        for want in [
            "pipeline/iso/a b#1.iso: no such file in this pipeline",
            "VK_SHARE_TOKEN",
            "another pipeline",
        ] {
            assert!(refused.contains(want), "{refused}");
        }
        assert!(
            !refused.contains("unset"),
            "advice for a command: {refused}"
        );
        put(&a, 4, "own.iso", b"own");
        assert_eq!(late.sha256("own.iso").unwrap(), sha256(b"own"));

        let none = JobRegistry {
            space: None,
            ..job(1)
        };
        assert!(Space::of(&cfg, Some(&none), None).is_err());
    }
}
