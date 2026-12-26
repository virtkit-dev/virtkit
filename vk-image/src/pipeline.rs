//! A hub-placed job's pipeline scope: the images the pipeline's jobs made, built ones and
//! captured services alike, and those another pipeline shared with it ([`receive`]), named
//! `pipeline/<name>[:job-<id>][@sha256:…]`. They live in the
//! pipeline namespace the hub named in the job's start ([`JobRegistry::pipeline_prefix`]) under
//! `<prefix>/images/<name>`; [`refuse_direct`] refuses references written straight into it.
//! See `docs/pipeline-images-design.md` and `docs/disk-images-design.md`.

use std::path::Path;

use anyhow::{Context, Result, bail};
use vk_hub_proto::dispatch::JobRegistry;

use crate::config::Config;
use crate::image::ResolvedImage;

/// What a pipeline's images are named by.
pub const PIPELINE_REF: &str = "pipeline/";

/// The repository holding a pipeline's images, one per name, below its prefix.
const IMAGES: &str = "images";

/// What releases up to 0.142 put before a name, as `pipeline/build/<name>`, and where they
/// published the image, in place of [`IMAGES`]. Read, never written.
const FORMER: &str = "build/";
const FORMER_IMAGES: &str = "builds";

/// The tag of the image last published under a name.
const CURRENT: &str = "current";

/// `pipeline/<name>[:job-<id>][@sha256:…]`.
#[derive(Debug, PartialEq, Eq)]
pub struct PipelineRef {
    pub name: String,
    /// The producer job, from `:job-<id>`.
    pub job: Option<String>,
    pub digest: Option<String>,
    /// Written in the [`FORMER`] form.
    pub former: bool,
}

impl PipelineRef {
    /// Parse `image`; `None` when it does not start with [`PIPELINE_REF`].
    pub fn parse(image: &str) -> Result<Option<PipelineRef>> {
        let Some(spec) = image.strip_prefix(PIPELINE_REF) else {
            return Ok(None);
        };
        let (rest, digest) = match spec.split_once('@') {
            // Lowercase only, as OCI writes digests: the registry's is compared to it as a string.
            Some((rest, d)) => match crate::image::parse_digest(d) {
                Some(d) => (rest, Some(d)),
                None => {
                    bail!("invalid pipeline image digest {d:?} (want sha256:<64 lowercase hex>)")
                }
            },
            None => (spec, None),
        };
        let (name, job) = match rest.split_once(':') {
            Some((name, tag)) => match tag.strip_prefix("job-").filter(|id| job_id_ok(id)) {
                Some(id) => (name, Some(id.to_string())),
                None => bail!("invalid pipeline image tag {tag:?} (want job-<job id>)"),
            },
            None => (rest, None),
        };
        let (name, former) = match name.strip_prefix(FORMER) {
            Some(name) => (name, true),
            None => (name, false),
        };
        if !valid_name(name) {
            bail!("invalid pipeline image name {name:?} (want {NAME_RULE})");
        }
        Ok(Some(PipelineRef {
            name: name.to_string(),
            job,
            digest,
            former,
        }))
    }

    /// The tag it resolves by: the producer's, else [`CURRENT`].
    fn tag(&self) -> String {
        match &self.job {
            Some(id) => job_tag(id),
            None => CURRENT.to_string(),
        }
    }
}

impl std::fmt::Display for PipelineRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let former = if self.former { FORMER } else { "" };
        write!(f, "{PIPELINE_REF}{former}{}", self.name)?;
        if let Some(id) = &self.job {
            write!(f, ":job-{id}")?;
        }
        if let Some(d) = &self.digest {
            write!(f, "@{d}")?;
        }
        Ok(())
    }
}

/// The [`valid_name`] rules for error messages.
pub const NAME_RULE: &str = "one repository name component (lowercase letters, digits, `.`, \
     `_`, `-`) of at most 255 bytes, other than `tags`, `manifests` and `blobs`";

/// Check the final component of a pipeline image's repository name. The registry reserves
/// [`RESERVED_COMPONENTS`](vk_hub_proto::token::RESERVED_COMPONENTS) for its own directories.
/// [`images`] checks the length of the full path, including the pipeline prefix.
pub fn valid_name(name: &str) -> bool {
    use vk_hub_proto::token::{MAX_PREFIX_LEN, RESERVED_COMPONENTS, valid_component};
    name.len() <= MAX_PREFIX_LEN && valid_component(name) && !RESERVED_COMPONENTS.contains(&name)
}

/// The NAME a build or a capture is given, `--as pipeline/NAME` or `--as NAME`; `None` unless it
/// is a [`valid_name`].
pub fn name_given(as_name: &str) -> Option<&str> {
    let name = as_name.strip_prefix(PIPELINE_REF).unwrap_or(as_name);
    valid_name(name).then_some(name)
}

/// GitLab job IDs are numbers, written without leading zeros so one job has one tag.
fn job_id_ok(id: &str) -> bool {
    (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit()) && !id.starts_with('0')
}

fn job_tag(id: &str) -> String {
    format!("job-{id}")
}

/// The pipeline prefix the hub gave the job, checked against the repository grammar.
fn prefix(job: Option<&JobRegistry>) -> Result<&str> {
    let Some(prefix) = job.and_then(|j| j.pipeline_prefix.as_deref()) else {
        bail!(
            "{PIPELINE_REF} images need a job the hub placed with a pipeline namespace; this job \
             has none"
        );
    };
    checked(prefix)
}

/// `prefix`, refused unless it is in the repository grammar.
fn checked(prefix: &str) -> Result<&str> {
    if !vk_hub_proto::token::valid_prefix(prefix) {
        bail!("the hub named {prefix:?} for the job's pipeline namespace, not a repository name");
    }
    Ok(prefix)
}

/// The node's `[registry]` at `<prefix>/<dir>`, with `token` in place of its credential when
/// given. `<prefix>/<dir>/<name>` must pass [`vk_hub_proto::token::servable_prefix`].
fn images(
    cfg: &Config,
    prefix: &str,
    dir: &str,
    name: &str,
    token: Option<crate::config::JobToken>,
) -> Result<crate::config::Registry> {
    if !vk_hub_proto::token::servable_prefix(&format!("{prefix}/{dir}/{name}")) {
        bail!(
            "pipeline image name {name:?} does not fit under this pipeline's namespace {prefix}: \
             a repository name has at most {} bytes and {} components",
            vk_hub_proto::token::MAX_PREFIX_LEN,
            vk_hub_proto::token::MAX_PREFIX_COMPONENTS
        );
    }
    scoped(cfg, &format!("{prefix}/{dir}"), token)
}

/// The node's `[registry]` at `path`, with `token` in place of its credential when given.
fn scoped(
    cfg: &Config,
    path: &str,
    token: Option<crate::config::JobToken>,
) -> Result<crate::config::Registry> {
    let rg = cfg
        .registry
        .as_ref()
        .with_context(|| format!("{PIPELINE_REF} images need a [registry] on this node"))?;
    crate::registry::at_path(rg, path, token)
        .with_context(|| format!("{PIPELINE_REF} images need a remote [registry] on this node"))
}

/// Receive, for the job's pipeline, the share whose token is `token`, and return the names of the
/// received images. Call this before looking for an image of the pipeline. Repeating it is safe.
/// If the pipeline received the share but the images or the files have expired since, return no
/// name: the pipeline's other images can still be used.
pub fn receive(cfg: &Config, job: Option<&JobRegistry>, token: &str) -> Result<Vec<String>> {
    let access = job.map(|j| crate::config::JobToken::of(j).required());
    let registry = scoped(cfg, prefix(job)?, access)?;
    crate::registry::receive_share(&registry, token)
        .context("receiving the images that VK_SHARE_TOKEN shares with this pipeline")
}

/// Resolve a job's or one of its services' image: `pipeline/…` in the job's pipeline
/// namespace, anything else through [`crate::image::resolve_ref`] once [`refuse_direct`] has
/// let it through. `job` is the registry access in the job's start.
pub fn resolve_ref(
    cfg: &Config,
    state_dir: &Path,
    job: Option<&JobRegistry>,
    image: &str,
) -> Result<ResolvedImage> {
    if let Some(r) = PipelineRef::parse(image)? {
        return resolve_found(cfg, state_dir, &r, find(cfg, job, &r, None)?);
    }
    refuse_direct(cfg, job, image)?;
    crate::image::resolve_ref(cfg, state_dir, image)
}

/// The built image `r`, as `found` ([`find`]), pulled with the job's token.
pub fn resolve_found(
    cfg: &Config,
    state_dir: &Path,
    r: &PipelineRef,
    found: Found,
) -> Result<ResolvedImage> {
    if found.capture.is_some() {
        bail!("image {r}: a captured service only boots as a service of a job's compose file");
    }
    crate::registry::resolve_bundle(cfg, state_dir, &found.registry, &r.name, found.digest)
        .with_context(|| format!("image {r}"))
}

/// What a [`PipelineRef`] names in the job's pipeline.
pub struct Found {
    /// Where its tag was found.
    pub registry: crate::config::Registry,
    /// Its manifest's.
    pub digest: String,
    /// What a captured service was published with; `None` for a built image.
    pub capture: Option<serde_json::Value>,
}

/// Find `r` in the job's pipeline, always by tag: reading a tag is what dates its last use.
/// A ref in the [`FORMER`] form is looked up in [`IMAGES`], then in [`FORMER_IMAGES`].
/// With `pinned`, a digest an earlier call found, the result is that digest even if the tag has
/// moved, read through the repository that has the tag now.
pub fn find(
    cfg: &Config,
    job: Option<&JobRegistry>,
    r: &PipelineRef,
    pinned: Option<&str>,
) -> Result<Found> {
    let tagged = |dir: &str| -> Result<Option<(crate::config::Registry, String)>> {
        let registry = pull_registry(cfg, job, dir, &r.name)?;
        let digest = crate::registry::tag_digest_of(&registry, &r.name, &r.tag())
            .with_context(|| format!("image {r}"))?;
        Ok(digest.map(|digest| (registry, digest)))
    };
    let mut found = tagged(IMAGES)?;
    if r.former {
        // The call that found the pinned digest has warned already.
        if pinned.is_none() {
            eprintln!(
                "virtkit: warning: image {r}: {PIPELINE_REF}{FORMER} is deprecated; once every \
                 node of the fleet is upgraded, use {PIPELINE_REF} instead"
            );
        }
        if found.is_none() {
            found = tagged(FORMER_IMAGES)?;
        }
    }
    let (registry, tagged) = found.with_context(|| {
        let why = format!("image {r} is not in this pipeline: it expired or was never published");
        match &r.job {
            Some(id) => format!("{why}; rerun job {id}, which publishes it"),
            None => why,
        }
    })?;
    let digest = pinned.map_or(tagged, str::to_string);
    if let Some(want) = r.digest.as_ref().filter(|want| **want != digest) {
        bail!("image {r}: {} is {digest}, not {want}", r.tag());
    }
    let bundle = crate::registry::fetch_bundle(&registry, &r.name, &digest)
        .with_context(|| format!("image {r}"))?
        .with_context(|| format!("image {r}: {digest} is no longer in the registry"))?;
    Ok(Found {
        registry,
        digest,
        capture: bundle.meta,
    })
}

/// For pulls from `<dir>/<name>`, use the job token scoped by the hub to this pipeline,
/// as [`publication`] does. The token is required: past its expiry the pull fails, rather
/// than reach the pipeline namespace with any of the node's own credentials.
fn pull_registry(
    cfg: &Config,
    job: Option<&JobRegistry>,
    dir: &str,
    name: &str,
) -> Result<crate::config::Registry> {
    let prefix = prefix(job)?;
    images(
        cfg,
        prefix,
        dir,
        name,
        job.map(|j| crate::config::JobToken::of(j).required()),
    )
}

/// Refuse `image` when one of the node's credentials would pull it from a repository in the
/// pipeline namespace, by tag or by digest: a job reaches pipeline images through
/// `pipeline/` alone, which stays inside its own pipeline.
///
/// The node does not know the namespace's path template, so it cannot tell which components
/// name a pipeline. It refuses everything under `[registry] pipeline_root`, the path's root as
/// the operator gives it (`ci-pipeline` by default), whether or not the job has a pipeline, and
/// for a job that has one, everything under its prefix's first component too. That is more
/// than the namespace when an operator's path shares its root with other repositories.
pub fn refuse_direct(cfg: &Config, job: Option<&JobRegistry>, image: &str) -> Result<()> {
    let root = cfg
        .registry
        .as_ref()
        .map_or("ci-pipeline", |rg| rg.pipeline_root());
    let first = match job.and_then(|j| j.pipeline_prefix.as_deref()) {
        Some(prefix) => {
            let prefix = checked(prefix)?;
            Some(prefix.split_once('/').map_or(prefix, |(first, _)| first))
        }
        None => None,
    };
    let Some(repo) = lent_repository(cfg, image) else {
        return Ok(());
    };
    for root in std::iter::once(root).chain(first) {
        if vk_hub_proto::token::under(root, &repo) {
            bail!(
                "image {image}: {repo} is in the pipeline namespace ({root}/); name the \
                 pipeline's images as {PIPELINE_REF}<name>"
            );
        }
    }
    Ok(())
}

/// The repository path `image` is pulled from, when that is on the host of the section whose
/// credential the pull sends: `[registry]` for `virtkit/`, the `[docker]` repo or mirror for
/// what they route. A ref nothing routes is held to `[registry]`'s host, where the namespace
/// lives; the relay it is offered first files it under its origin's name, outside any
/// namespace. `None` for a local bundle and a pull from any other host.
fn lent_repository(cfg: &Config, image: &str) -> Option<String> {
    use crate::dockerimg::Via;
    let registry = cfg
        .registry
        .as_ref()
        .filter(|rg| rg.local_root().is_none())
        .map(|rg| Via {
            repo: &rg.repo,
            insecure: rg.insecure,
        });
    let (full, via) = match image.split_once('/') {
        Some(("local", _)) => return None,
        Some(("virtkit", rest)) => {
            let via = registry?;
            let (name, _) = crate::image::parse_ref(rest).ok()?;
            (format!("{}/{name}", via.repo), via)
        }
        // Without a `[docker]` repo, `docker/<name>` is a one-component Docker Hub name.
        Some(("docker", rest)) => {
            let dk = cfg.docker.as_ref()?;
            let via = Via {
                repo: dk.repo.as_deref()?,
                insecure: dk.insecure,
            };
            let (name, _) = crate::image::parse_ref(rest).ok()?;
            (format!("{}/{name}", via.repo), via)
        }
        _ => match crate::dockerimg::routed_repository(cfg, image) {
            (full, Some(via)) => (full, via),
            (full, None) => (full, registry?),
        },
    };
    let (host, path) = host_and_path(&full, via.insecure)?;
    let (lender, _) = host_and_path(via.repo, via.insecure)?;
    (host == lender).then(|| path.to_string())
}

/// `[<scheme>://]<host>[:<port>][/<path>]` as its host, lowercased and without the default
/// port of the scheme `insecure` picks (`:80` for HTTP, `:443` for HTTPS), and its path.
fn host_and_path(repo: &str, insecure: bool) -> Option<(String, &str)> {
    let repo = repo
        .strip_prefix("https://")
        .or_else(|| repo.strip_prefix("http://"))
        .unwrap_or(repo);
    let (authority, path) = repo.split_once('/').unwrap_or((repo, ""));
    if authority.is_empty() {
        return None;
    }
    let default = if insecure { "80" } else { "443" };
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port == default => host,
        _ => authority,
    };
    Some((host.to_ascii_lowercase(), path.trim_matches('/')))
}

/// Publish `what` as `name` in the job `job_id`'s pipeline: pushed with the job's token, tagged
/// `job-<job id>`, then `current` moved onto it. Refused when the job already published `name`.
/// Returns the full reference to it, `pipeline/<name>:job-<job id>@<digest>`.
pub fn publish(
    cfg: &Config,
    job: Option<&JobRegistry>,
    job_id: &str,
    name: &str,
    what: crate::registry::Pushed<'_>,
) -> Result<PipelineRef> {
    let rg = publication(cfg, job, job_id, name)?;
    let digest = crate::registry::push_once_then_tag(&rg, what, name, &job_tag(job_id), CURRENT)
        .with_context(|| format!("publishing {PIPELINE_REF}{name}:{}", job_tag(job_id)))?;
    Ok(PipelineRef {
        name: name.to_string(),
        job: Some(job_id.to_string()),
        digest: Some(digest),
        former: false,
    })
}

/// Refuse, before anything is made, what [`publish`] would: a job without a pipeline
/// namespace or a live token, and a name the job already published. `Ok(Err(why))` when
/// refused, `Err` when the registry could not say.
pub fn check_publishable(
    cfg: &Config,
    job: Option<&JobRegistry>,
    job_id: &str,
    name: &str,
) -> Result<Result<()>> {
    let rg = match publication(cfg, job, job_id, name) {
        Ok(rg) => rg,
        Err(why) => return Ok(Err(why)),
    };
    let tag = job_tag(job_id);
    Ok(match crate::registry::tag_digest_of(&rg, name, &tag)? {
        Some(digest) => Err(anyhow::anyhow!(
            "this job already published {PIPELINE_REF}{name}:{tag} ({digest}); a job publishes a name once"
        )),
        None => Ok(()),
    })
}

/// Where the job `job_id` publishes `name`: its pipeline's `images/` with its token.
fn publication(
    cfg: &Config,
    job: Option<&JobRegistry>,
    job_id: &str,
    name: &str,
) -> Result<crate::config::Registry> {
    if !valid_name(name) {
        bail!("invalid pipeline image name {name:?} (want {NAME_RULE})");
    }
    if !job_id_ok(job_id) {
        bail!("invalid job id {job_id:?} for a pipeline image tag");
    }
    let prefix = prefix(job)?;
    let token = job
        .filter(|j| vk_peer::now_secs() < j.expires_at)
        .map(|j| crate::config::JobToken::of(j).required())
        .context("the job's registry token has expired")?;
    images(cfg, prefix, IMAGES, name, Some(token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Pushed;

    fn job(prefix: Option<&str>) -> JobRegistry {
        JobRegistry {
            registry_id: "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708".into(),
            token: "vkt_x.y".into(),
            expires_at: u64::MAX,
            grants: Vec::new(),
            cache_repo: None,
            pipeline_prefix: prefix.map(str::to_string),
            areas: vec![],
            build_prefix: None,
            media: None,
            dirs: Vec::new(),
            space: None,
            artifacts: None,
        }
    }

    fn cfg(toml: &str) -> Config {
        toml::from_str(toml).unwrap()
    }

    /// The error a resolution ends in, `{:#}`-formatted.
    fn refusal(r: Result<ResolvedImage>) -> String {
        match r {
            Ok(_) => panic!("resolved"),
            Err(e) => format!("{e:#}"),
        }
    }

    const D: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn parsed(image: &str) -> PipelineRef {
        PipelineRef::parse(image).unwrap().unwrap()
    }

    #[test]
    fn pipeline_refs_parse_in_every_form() {
        for image in ["pipelines/runner", "virtkit/runner", "runner"] {
            assert_eq!(PipelineRef::parse(image).unwrap(), None, "{image}");
        }
        let r = parsed("pipeline/runner");
        assert_eq!(
            (r.name.as_str(), r.job.as_deref(), r.digest.as_deref()),
            ("runner", None, None)
        );
        assert_eq!(r.tag(), "current");
        let r = parsed("pipeline/runner:job-1234");
        assert_eq!(r.job.as_deref(), Some("1234"));
        assert_eq!(r.tag(), "job-1234");
        let r = parsed(&format!("pipeline/runner:job-1234@{D}"));
        assert_eq!(
            (r.job.as_deref(), r.digest.as_deref()),
            (Some("1234"), Some(D))
        );
        assert_eq!(r.to_string(), format!("pipeline/runner:job-1234@{D}"));
        let r = parsed(&format!("pipeline/my_img.v2@{D}"));
        assert_eq!(
            (r.tag().as_str(), r.digest.as_deref()),
            ("current", Some(D))
        );
    }

    #[test]
    fn bad_pipeline_refs_are_refused() {
        for bad in [
            "",
            "Runner",
            "a/b",
            "../x",
            "-x",
            "x-",
            "tags",
            "manifests:job-1",
            &"n".repeat(256),
            "runner:latest",
            "runner:current",
            "runner:job-",
            "runner:job-12a",
            "runner:job-123456789012345678901",
            "runner:job-0",
            "runner:job-0123",
            "runner@sha256:abc",
            "runner@md5:0123",
            &format!("runner:job-1@{D}0"),
            &format!("runner@{D}@{D}"),
            &format!(
                "runner@{}",
                D.to_ascii_uppercase().replacen("SHA256", "sha256", 1)
            ),
            &format!("runner@{}F", &D[..D.len() - 1]),
        ] {
            let image = format!("{PIPELINE_REF}{bad}");
            assert!(PipelineRef::parse(&image).is_err(), "{image:?}");
        }
    }

    #[test]
    fn pipeline_refs_need_a_pipeline_prefix() {
        let c = cfg("[registry]\nrepo = \"reg.example/team\"\n");
        let dir = std::env::temp_dir();
        for job in [None, Some(job(None))] {
            let msg = refusal(resolve_ref(&c, &dir, job.as_ref(), "pipeline/runner"));
            assert!(msg.contains("pipeline namespace"), "{msg}");
        }
        let bad = job(Some("../x"));
        let msg = refusal(resolve_ref(&c, &dir, Some(&bad), "pipeline/runner"));
        assert!(msg.contains("not a repository name"), "{msg}");
        let err = publish_build(&c, None, "7", "runner", &dir).unwrap_err();
        assert!(format!("{err:#}").contains("pipeline namespace"), "{err:#}");
        let err = check_publishable(&c, Some(&job(None)), "7", "runner")
            .unwrap()
            .unwrap_err();
        assert!(format!("{err:#}").contains("pipeline namespace"), "{err:#}");
    }

    /// The form of earlier releases, in the same grammar.
    #[test]
    fn the_former_form_of_a_ref_still_parses() {
        for tail in ["", ":job-7", &format!(":job-7@{D}")] {
            let image = format!("pipeline/build/runner{tail}");
            let r = parsed(&image);
            assert_eq!((r.name.as_str(), r.former), ("runner", true), "{image}");
            assert_eq!(r.to_string(), image);
        }
        // An image named `build`.
        let r = parsed("pipeline/build:job-7");
        assert_eq!((r.name.as_str(), r.former), ("build", false));
        for bad in ["", "a/b", "build/x", "tags", "Runner", "runner:latest"] {
            let image = format!("pipeline/build/{bad}");
            assert!(PipelineRef::parse(&image).is_err(), "{image:?}");
        }
    }

    /// `pipeline/build/<name>` names an image this release published, else one an earlier
    /// release did; `pipeline/<name>` never the latter.
    #[test]
    fn the_former_form_reaches_images_of_both_releases() {
        let dir = tmpdir("former");
        let c = Config {
            registry: Some(crate::registry::testutil::served_store(&dir.join("store"))),
            ..Default::default()
        };
        let state = dir.join("state");
        let own = job(Some("ci-pipeline/gl/42/7"));
        let rootfs = |image: &str| {
            let ResolvedImage::Disk { rootfs, .. } =
                resolve_ref(&c, &state, Some(&own), image).unwrap();
            std::fs::read(rootfs).unwrap()[0]
        };
        // As a job on a node of an earlier release publishes.
        let builds = pull_registry(&c, Some(&own), FORMER_IMAGES, "runner").unwrap();
        let old = bundle(&dir, 1);
        let old = Pushed::Bundle(&old);
        let digest =
            crate::registry::push_once_then_tag(&builds, old, "runner", "job-11", CURRENT).unwrap();
        for tail in ["", ":job-11", &format!(":job-11@{digest}")] {
            assert_eq!(rootfs(&format!("pipeline/build/runner{tail}")), 1, "{tail}");
        }
        let msg = refusal(resolve_ref(&c, &state, Some(&own), "pipeline/runner"));
        assert!(msg.contains("not in this pipeline"), "{msg}");
        let missing = "pipeline/build/runner:job-99";
        let msg = refusal(resolve_ref(&c, &state, Some(&own), missing));
        assert!(
            msg.contains(missing) && msg.contains("rerun job 99"),
            "{msg}"
        );

        publish_build(&c, Some(&own), "12", "runner", &bundle(&dir, 2)).unwrap();
        for tail in ["", ":job-12"] {
            assert_eq!(rootfs(&format!("pipeline/build/runner{tail}")), 2, "{tail}");
        }
        assert_eq!(rootfs("pipeline/build/runner:job-11"), 1);
        // Each with the registry that holds it.
        for (image, repo) in [
            ("pipeline/build/runner", "ci-pipeline/gl/42/7/images"),
            ("pipeline/build/runner:job-11", "ci-pipeline/gl/42/7/builds"),
        ] {
            let found = find(&c, Some(&own), &parsed(image), None).unwrap();
            assert!(found.registry.repo.ends_with(repo), "{image}");
        }
        // Found in `builds/`, then pinned while `images/` got a later one: still the first.
        let r = parsed("pipeline/build/runner");
        let found = find(&c, Some(&own), &r, Some(&digest)).unwrap();
        assert_eq!(found.digest, digest);
        let ResolvedImage::Disk { rootfs, .. } =
            resolve_found(&c, &dir.join("another-node"), &r, found).unwrap();
        assert_eq!(std::fs::read(rootfs).unwrap(), vec![1u8; 100_000]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a tag `images/` does not have is looked up in `builds/`: a registry that refuses
    /// the first lookup ends the resolution, with its answer.
    #[test]
    fn a_refused_lookup_does_not_fall_back_to_the_former_repository() {
        let (addr, asked) = crate::registry::testutil::serve_manifest_status(401);
        let c = cfg(&format!("[registry]\nrepo = \"{addr}\"\ninsecure = true\n"));
        let own = job(Some("ci-pipeline/gl/42/7"));
        let former = parsed("pipeline/build/runner:job-11");
        let e = find(&c, Some(&own), &former, None).err().unwrap();
        assert!(format!("{e:#}").contains("Not authorized"), "{e:#}");
        let asked = asked.lock().unwrap();
        assert!(asked.iter().any(|r| r.contains("/images/")), "{asked:?}");
        assert!(!asked.iter().any(|r| r.contains("/builds/")), "{asked:?}");
    }

    #[test]
    fn direct_refs_into_the_pipeline_namespace_are_refused() {
        let own = job(Some("ci-pipeline/gl/42/7"));
        let refused =
            |c: &Config, j: Option<&JobRegistry>, image: &str| refuse_direct(c, j, image).is_err();
        // The node's registry repo inside the namespace: every `virtkit/` name lands there.
        let inside = cfg("[registry]\nrepo = \"reg.example:5000/ci-pipeline/gl/42/7/images\"\n");
        assert!(refused(&inside, Some(&own), "virtkit/runner:current"));
        assert!(refused(&inside, Some(&own), &format!("virtkit/runner@{D}")));
        // Under a host-only repo, the namespace root itself is a refused repository.
        let host = cfg("[registry]\nrepo = \"reg.example:5000\"\n");
        assert!(refused(&host, Some(&own), "virtkit/ci-pipeline"));
        assert!(!refused(&host, Some(&own), "virtkit/ci-pipeline2"));
        assert!(!refused(&host, Some(&own), "virtkit/runner"));
        // A raw ref naming the registry: own pipeline, another one, by tag or digest.
        for image in [
            "reg.example:5000/ci-pipeline/gl/42/7/images/runner:current".to_string(),
            "REG.example:5000/ci-pipeline/gl/43/9/images/runner".to_string(),
            format!("reg.example:5000/ci-pipeline/gl/42/8/images/runner:job-1@{D}"),
        ] {
            assert!(refused(&host, Some(&own), &image), "{image}");
        }
        assert!(!refused(
            &host,
            Some(&own),
            "reg.example:5000/images/runner:1"
        ));
        assert!(!refused(
            &host,
            Some(&own),
            "other.example/ci-pipeline/gl/42/7/x"
        ));
        assert!(!refused(&host, Some(&own), "local/default"));
        // A bare name the [docker] repo routes onto the registry.
        let routed = cfg("[registry]\nrepo = \"reg.example:5000/team\"\n\
             [docker]\nrepo = \"reg.example:5000\"\n");
        assert!(refused(
            &routed,
            Some(&own),
            "ci-pipeline/gl/43/9/images/runner"
        ));
        assert!(refused(&routed, Some(&own), "docker/ci-pipeline"));
        assert!(!refused(&routed, Some(&own), "alpine:3"));
        // A prefix's first component is refused beside `pipeline_root`.
        let custom = job(Some("pipelines/gl/42/7"));
        assert!(refused(
            &host,
            Some(&custom),
            "reg.example:5000/pipelines/gl/1/2/x"
        ));
        assert!(refused(
            &host,
            Some(&custom),
            "reg.example:5000/ci-pipeline/gl/1/2/x"
        ));
        // An operator's path, named by `pipeline_root`, is refused to every job, one without a
        // pipeline prefix included.
        let rooted =
            cfg("[registry]\nrepo = \"reg.example:5000\"\npipeline_root = \"org/pipelines\"\n");
        for j in [None, Some(job(None)), Some(own.clone())] {
            assert!(refused(
                &rooted,
                j.as_ref(),
                "reg.example:5000/org/pipelines/gl/1/2/images/x"
            ));
            assert!(!refused(
                &rooted,
                j.as_ref(),
                "reg.example:5000/org/other/x"
            ));
        }
        assert!(!refused(
            &rooted,
            None,
            "reg.example:5000/ci-pipeline/gl/1/2/x"
        ));
        // No prefix: the default path's root.
        assert!(refused(
            &host,
            None,
            "reg.example:5000/ci-pipeline/gl/1/2/x"
        ));
        assert!(refused(
            &host,
            Some(&job(None)),
            "reg.example:5000/ci-pipeline/gl/1/2/x"
        ));
        // `pipeline/` is the way in.
        assert!(!refused(&host, Some(&own), "pipeline/runner"));
        // A prefix outside the repository grammar refuses every image.
        for bad in ["../x", "Ci-pipeline/gl/1/2", "/ci-pipeline", ""] {
            assert!(refused(&host, Some(&job(Some(bad))), "alpine:3"), "{bad:?}");
        }
    }

    /// The host compared is that of the section whose credential the pull sends, `[registry]`
    /// or not, its default port implied.
    #[test]
    fn refusal_follows_the_credential_a_pull_sends() {
        let own = job(Some("ci-pipeline/gl/42/7"));
        let refused = |c: &Config, image: &str| refuse_direct(c, Some(&own), image).is_err();
        // `[docker] repo` on the registry's host, no `[registry]`.
        let docker = cfg("[docker]\nrepo = \"reg.example:5000\"\n");
        assert!(refused(&docker, "ci-pipeline/gl/43/9/images/runner"));
        assert!(refused(&docker, "docker/ci-pipeline"));
        assert!(refused(
            &docker,
            "reg.example:5000/ci-pipeline/gl/43/9/images/runner"
        ));
        assert!(!refused(&docker, "alpine:3"));
        assert!(!refused(&docker, "virtkit/ci-pipeline"));
        // A pull nothing routes, from the `[docker]` host: no credential goes with it.
        let team = cfg("[docker]\nrepo = \"reg.example:5000/team\"\n");
        assert!(!refused(
            &team,
            "reg.example:5000/ci-pipeline/gl/43/9/images/runner"
        ));
        // `[docker.mirror] repo` on that host, for a Docker Hub name.
        let mirror = cfg("[docker.mirror]\nrepo = \"reg.example:5000\"\n");
        assert!(refused(&mirror, "ci-pipeline/gl/43/9/images/runner"));
        assert!(refused(
            &mirror,
            "docker.io/ci-pipeline/gl/43/9/images/runner"
        ));
        assert!(!refused(&mirror, "alpine:3"));
        let hub = cfg("[docker.mirror]\nrepo = \"reg.example:5000/hub\"\n");
        assert!(!refused(&hub, "ci-pipeline/gl/43/9/images/runner"));
        // An explicit default port is the same host, for the section's scheme.
        let tls = cfg("[registry]\nrepo = \"reg.example\"\n");
        assert!(refused(
            &tls,
            "reg.example:443/ci-pipeline/gl/43/9/images/runner"
        ));
        assert!(!refused(
            &tls,
            "reg.example:80/ci-pipeline/gl/43/9/images/runner"
        ));
        let tls = cfg("[registry]\nrepo = \"reg.example:443/team\"\n");
        assert!(refused(
            &tls,
            "reg.example/ci-pipeline/gl/43/9/images/runner"
        ));
        let http = cfg("[registry]\nrepo = \"reg.example\"\ninsecure = true\n");
        assert!(refused(
            &http,
            "reg.example:80/ci-pipeline/gl/43/9/images/runner"
        ));
        assert!(!refused(
            &http,
            "reg.example:443/ci-pipeline/gl/43/9/images/runner"
        ));
        let docker = cfg("[docker]\nrepo = \"reg.example:443\"\n");
        assert!(refused(&docker, "ci-pipeline/gl/43/9/images/runner"));
        assert!(refused(&docker, "docker/ci-pipeline"));
    }

    /// A bundle as `vk build` leaves one, with `seed` making its content its own.
    fn bundle(dir: &Path, seed: u8) -> std::path::PathBuf {
        let b = dir.join(format!("bundle-{seed}"));
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("boot.kind"), "generic-disk").unwrap();
        std::fs::write(b.join("runner.ext4"), vec![seed; 100_000]).unwrap();
        b
    }

    fn publish_build(
        cfg: &Config,
        job: Option<&JobRegistry>,
        job_id: &str,
        name: &str,
        dir: &Path,
    ) -> Result<PipelineRef> {
        publish(cfg, job, job_id, name, Pushed::Bundle(dir))
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let p = crate::testtmp::root().join(format!("vk-pipeline-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    const IMAGES_REPO: &str = "ci-pipeline/gl/42/7/images/runner";

    fn tag_file(store: &Path, tag: &str) -> std::path::PathBuf {
        store.join("repos").join(IMAGES_REPO).join("tags").join(tag)
    }

    /// Published under the job's tag, then `current`; once per job and name.
    #[test]
    fn a_job_publishes_a_name_once() {
        let dir = tmpdir("publish");
        let store = dir.join("store");
        let c = Config {
            registry: Some(crate::registry::testutil::served_store(&store)),
            ..Default::default()
        };
        let own = job(Some("ci-pipeline/gl/42/7"));
        check_publishable(&c, Some(&own), "11", "runner")
            .unwrap()
            .unwrap();
        let r1 = publish_build(&c, Some(&own), "11", "runner", &bundle(&dir, 1)).unwrap();
        let d1 = r1.digest.clone().unwrap();
        assert_eq!(r1.to_string(), format!("pipeline/runner:job-11@{d1}"));
        assert_eq!(
            std::fs::read_to_string(tag_file(&store, "job-11")).unwrap(),
            d1
        );
        assert_eq!(
            std::fs::read_to_string(tag_file(&store, "current")).unwrap(),
            d1
        );

        // A job publishes a name once, refused before a build as at the push.
        let err = check_publishable(&c, Some(&own), "11", "runner")
            .unwrap()
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("publishes a name once"),
            "{err:#}"
        );
        check_publishable(&c, Some(&own), "11", "other")
            .unwrap()
            .unwrap();
        // A registry that does not answer is a failure, not a refusal.
        let down = cfg("[registry]\nrepo = \"127.0.0.1:1/team\"\ninsecure = true\n");
        assert!(check_publishable(&down, Some(&own), "11", "runner").is_err());
        let err = publish_build(&c, Some(&own), "11", "runner", &bundle(&dir, 2)).unwrap_err();
        assert!(format!("{err:#}").contains("already exists"), "{err:#}");
        assert_eq!(
            std::fs::read_to_string(tag_file(&store, "current")).unwrap(),
            d1
        );

        let d2 = publish_build(&c, Some(&own), "12", "runner", &bundle(&dir, 2))
            .unwrap()
            .digest
            .unwrap();
        assert_ne!(d1, d2);
        assert_eq!(
            std::fs::read_to_string(tag_file(&store, "current")).unwrap(),
            d2
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Resolved by tag in the pipeline, the tag dated on every resolution, cached or not.
    #[test]
    fn a_published_image_resolves_in_its_pipeline() {
        let dir = tmpdir("resolve");
        let store = dir.join("store");
        let c = Config {
            registry: Some(crate::registry::testutil::served_store(&store)),
            ..Default::default()
        };
        let state = dir.join("state");
        let own = job(Some("ci-pipeline/gl/42/7"));
        let d1 = publish_build(&c, Some(&own), "11", "runner", &bundle(&dir, 1))
            .unwrap()
            .digest
            .unwrap();
        let d2 = publish_build(&c, Some(&own), "12", "runner", &bundle(&dir, 2))
            .unwrap()
            .digest
            .unwrap();

        let rootfs = |image: &str| {
            let ResolvedImage::Disk { rootfs, .. } =
                resolve_ref(&c, &state, Some(&own), image).unwrap();
            std::fs::read(rootfs).unwrap()
        };
        assert_eq!(rootfs("pipeline/runner"), vec![2u8; 100_000]);
        assert_eq!(rootfs("pipeline/runner:job-11"), vec![1u8; 100_000]);
        assert_eq!(
            rootfs(&format!("pipeline/runner:job-11@{d1}")),
            vec![1u8; 100_000]
        );

        // Cached now, and still the tag is read.
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1 << 30);
        let set_old = || {
            std::fs::File::options()
                .write(true)
                .open(tag_file(&store, "job-11"))
                .unwrap()
                .set_modified(old)
                .unwrap()
        };
        set_old();
        rootfs("pipeline/runner:job-11");
        let mtime = || {
            std::fs::metadata(tag_file(&store, "job-11"))
                .unwrap()
                .modified()
                .unwrap()
        };
        assert!(mtime() > old, "a cached image's tag is read");
        set_old();
        rootfs(&format!("pipeline/runner:job-11@{d1}"));
        assert!(
            mtime() > old,
            "a digest-pinned image is resolved by its tag"
        );

        // The digest must be the tag's.
        let pinned = format!("pipeline/runner:job-11@{d2}");
        let msg = refusal(resolve_ref(&c, &state, Some(&own), &pinned));
        assert!(msg.contains(&format!("not {d2}")), "{msg}");

        // Missing: named, with the producer to rerun when the ref carries it.
        let msg = refusal(resolve_ref(
            &c,
            &state,
            Some(&own),
            "pipeline/runner:job-99",
        ));
        assert!(
            msg.contains("pipeline/runner:job-99") && msg.contains("rerun job 99"),
            "{msg}"
        );
        let msg = refusal(resolve_ref(&c, &state, Some(&own), "pipeline/other"));
        assert!(
            msg.contains("pipeline/other") && !msg.contains("rerun"),
            "{msg}"
        );

        // Another pipeline's job resolves in its own namespace only.
        let other = job(Some("ci-pipeline/gl/42/8"));
        assert!(resolve_ref(&c, &state, Some(&other), "pipeline/runner").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The whole contents of the disk, readable without the image it stands on. It shares its
    /// name with the pipeline's builds: the last published is `current`.
    #[test]
    fn a_captured_disk_is_published_whole() {
        let dir = tmpdir("capture");
        let c = Config {
            registry: Some(crate::registry::testutil::served_store(&dir.join("store"))),
            ..Default::default()
        };
        let own = job(Some("ci-pipeline/gl/42/7"));
        // The service's own overlay, empty as after a run that wrote nothing, over its image.
        let (base, disk) = (dir.join("base.raw"), dir.join("disk0.qcow2"));
        let bytes: Vec<u8> = (0..4u32 << 20).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&base, &bytes).unwrap();
        crate::qcow2::create_overlay(&disk, &base).unwrap();
        let meta = serde_json::json!({"cpus": 4});
        let publish_as = |id: &str, name: &str| {
            let what = Pushed::Disk {
                disk: &disk,
                dirs: &Default::default(),
                meta: &meta,
            };
            publish(&c, Some(&own), id, name, what)
        };
        let publish_disk = |id: &str| publish_as(id, "runner");
        // Under the names a build may take.
        let long = "n".repeat(255);
        for (bad, why) in [
            ("tags", "invalid pipeline image name"),
            (&long, "does not fit"),
        ] {
            let e = publish_as("11", bad).unwrap_err();
            assert!(format!("{e:#}").contains(why), "{e:#}");
        }
        let built = publish_build(&c, Some(&own), "11", "runner", &bundle(&dir, 1)).unwrap();
        let clash = publish_disk("11").unwrap_err();
        assert!(format!("{clash:#}").contains("already exists"), "{clash:#}");
        let r = publish_disk("12").unwrap();
        let digest = r.digest.clone().unwrap();
        assert_eq!(r.to_string(), format!("pipeline/runner:job-12@{digest}"));

        std::fs::remove_file(&base).unwrap();
        let resolve = |image: &str, pinned| find(&c, Some(&own), &parsed(image), pinned);
        for image in ["pipeline/runner", "pipeline/runner:job-12", &r.to_string()] {
            let found = resolve(image, None).unwrap();
            assert_eq!(
                (&found.digest, found.capture.as_ref()),
                (&digest, Some(&meta)),
                "{image}"
            );
            let msg = refusal(resolve_ref(&c, &dir.join("state"), Some(&own), image));
            assert!(msg.contains("a captured service only boots"), "{msg}");
        }
        assert!(resolve(&built.to_string(), None).unwrap().capture.is_none());
        for (image, why) in [
            ("pipeline/runner:job-13".to_string(), "rerun job 13"),
            ("pipeline/other".to_string(), "not in this pipeline"),
            (format!("pipeline/runner@{D}"), "not sha256:0123"),
        ] {
            let e = resolve(&image, None).err().unwrap();
            assert!(format!("{e:#}").contains(why), "{image}: {e:#}");
        }
        let other = job(Some("ci-pipeline/gl/42/8"));
        assert!(find(&c, Some(&other), &parsed("pipeline/runner"), None).is_err());
        // Another job's capture takes `current`; a job that resolved it keeps the first.
        std::fs::write(&base, vec![9u8; bytes.len()]).unwrap();
        let newer = publish_disk("13").unwrap().digest.unwrap();
        std::fs::remove_file(&base).unwrap();
        let current = resolve("pipeline/runner", None).unwrap();
        assert_eq!(current.digest, newer);
        let kept = resolve("pipeline/runner", Some(&digest)).unwrap();
        assert_eq!(kept.digest, digest);
        let pulled = dir.join("pulled");
        assert!(
            crate::registry::try_pull_ext4(&current.registry, "runner", "job-12", &pulled, "x")
                .unwrap()
                .is_some()
        );
        assert!(std::fs::read(&pulled).unwrap() == bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The job's tag goes first: a `current` that cannot move leaves the job's tag in place
    /// and fails the publication.
    #[test]
    fn the_job_tag_is_written_before_current() {
        let dir = tmpdir("order");
        let store = dir.join("store");
        let c = Config {
            registry: Some(crate::registry::testutil::served_store(&store)),
            ..Default::default()
        };
        // A directory where the `current` tag file goes, so the store cannot write it.
        std::fs::create_dir_all(tag_file(&store, "current").join("blocker")).unwrap();
        let own = job(Some("ci-pipeline/gl/42/7"));
        assert!(publish_build(&c, Some(&own), "11", "runner", &bundle(&dir, 1)).is_err());
        assert!(tag_file(&store, "job-11").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Configs for two servers sharing a store. Each accepts only one bearer token: the
    /// first the job's, the second the node's. Both configs carry the node's token as their
    /// `[registry]` credential.
    fn token_gated(dir: &Path) -> (Config, Config) {
        let store = std::sync::Arc::new(vk_registry::Store::new(dir.join("store")).unwrap());
        let node_token = dir.join("node-token");
        std::fs::write(&node_token, "node-secret").unwrap();
        let gated = |token: &str| {
            let auth = vk_registry::auth::Auth::Bearer {
                token: token.into(),
            };
            let url = crate::registry::testutil::serve_store(store.clone(), auth);
            Config {
                registry: Some(crate::config::Registry::for_share(
                    url,
                    true,
                    None,
                    String::new(),
                    None,
                    Some(node_token.clone()),
                    None,
                )),
                ..Default::default()
            }
        };
        (gated(&job(None).token), gated("node-secret"))
    }

    /// Every request of a publication, the push and both tags, carries
    /// `Authorization: Bearer <job token>` in place of the node's credential.
    #[test]
    fn publication_sends_the_job_token() {
        let dir = tmpdir("job-token");
        let (for_job, for_node) = token_gated(&dir);
        let own = job(Some("ci-pipeline/gl/42/7"));
        let d = publish_build(&for_job, Some(&own), "11", "runner", &bundle(&dir, 1)).unwrap();
        for tag in ["job-11", "current"] {
            let held = std::fs::read_to_string(tag_file(&dir.join("store"), tag)).unwrap();
            assert_eq!(Some(held), d.digest.clone(), "{tag}");
        }
        assert!(publish_build(&for_node, Some(&own), "12", "runner", &bundle(&dir, 2)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Resolution uses the job's token, as publication does; the node's credential needs
    /// no read access to the pipeline namespace. After token expiry, it fails, even for a node
    /// whose own credential could read it. Separate state directories prevent resolutions from
    /// sharing cached images.
    #[test]
    fn resolution_sends_the_job_token() {
        let dir = tmpdir("job-token-pull");
        let (for_job, for_node) = token_gated(&dir);
        let own = job(Some("ci-pipeline/gl/42/7"));
        let d = publish_build(&for_job, Some(&own), "11", "runner", &bundle(&dir, 1))
            .unwrap()
            .digest
            .unwrap();
        let pinned = format!("pipeline/runner:job-11@{d}");
        assert!(resolve_ref(&for_node, &dir.join("s1"), Some(&own), &pinned).is_err());
        resolve_ref(&for_job, &dir.join("s2"), Some(&own), &pinned).unwrap();
        let expired = JobRegistry {
            expires_at: 0,
            ..job(Some("ci-pipeline/gl/42/7"))
        };
        assert!(resolve_ref(&for_job, &dir.join("s3"), Some(&expired), &pinned).is_err());
        let e = resolve_ref(&for_node, &dir.join("s4"), Some(&expired), &pinned)
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("token has expired"), "{e:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publication_checks_its_name_job_and_token() {
        let c = cfg("[registry]\nrepo = \"reg.example/team\"\n");
        let dir = std::env::temp_dir();
        let own = job(Some("ci-pipeline/gl/42/7"));
        assert!(valid_name("files") && valid_name(&"n".repeat(255)));
        let long = "n".repeat(256);
        for bad in [
            "",
            "a/b",
            "Up",
            "x:y",
            "tags",
            "manifests",
            "blobs",
            long.as_str(),
        ] {
            let err = publish_build(&c, Some(&own), "7", bad, &dir).unwrap_err();
            assert!(format!("{err:#}").contains(NAME_RULE), "{bad:?}: {err:#}");
        }
        // Valid alone, too long under the pipeline's namespace.
        let long = "n".repeat(255);
        let err = publish_build(&c, Some(&own), "7", &long, &dir).unwrap_err();
        assert!(format!("{err:#}").contains("does not fit"), "{err:#}");
        for form in [PIPELINE_REF, "pipeline/build/"] {
            let image = format!("{form}{long}");
            let err = refusal(resolve_ref(&c, &dir, Some(&own), &image));
            assert!(err.contains("does not fit"), "{err}");
        }
        // The limits themselves: 255 bytes and 16 components with `/images/<name>`.
        let prefix = "ci-pipeline/gl/42/7";
        let fits = "n".repeat(255 - format!("{prefix}/{IMAGES}/").len());
        assert!(images(&c, prefix, IMAGES, &fits, None).is_ok());
        assert!(images(&c, prefix, IMAGES, &format!("{fits}n"), None).is_err());
        assert!(images(&c, &["a"; 14].join("/"), IMAGES, "n", None).is_ok());
        assert!(images(&c, &["a"; 15].join("/"), IMAGES, "n", None).is_err());
        for bad in ["", "dev", "7a", "-7", "0", "07"] {
            assert!(
                publish_build(&c, Some(&own), bad, "runner", &dir).is_err(),
                "{bad:?}"
            );
        }
        let expired = JobRegistry {
            expires_at: 0,
            ..own
        };
        let err = publish_build(&c, Some(&expired), "7", "runner", &dir).unwrap_err();
        assert!(format!("{err:#}").contains("expired"), "{err:#}");
        let err = publish_build(&c, None, "7", "runner", &dir).unwrap_err();
        assert!(format!("{err:#}").contains("pipeline namespace"), "{err:#}");
    }

    /// A pipeline finds a shared image once it has received the share. Another pipeline is refused,
    /// with the registry's reason. Once the image has expired, the pipeline that received it can
    /// publish and find its own images, even one with the same name.
    #[test]
    fn shared_images_are_received_before_they_are_looked_for() {
        use vk_hub_proto::job::RefType;
        use vk_hub_proto::token::{CiClaims, Claims, Grant, Shares};
        use vk_registry::artifacts::{Artifacts, ArtifactsSpec, shares::Images};

        // The artifact store holds hundreds of directories open, and the registry served here runs
        // until the process exits. In the process of the other tests, this could use up the file
        // descriptors.
        const NAME: &str = "pipeline::tests::shared_images_are_received_before_they_are_looked_for";
        if vk_testchild::rerun_alone(NAME) {
            return;
        }
        let _ = vk_tls::install_default();
        let dir = vk_testtmp::root().join("pipeline-share");
        let store = std::sync::Arc::new(vk_registry::Store::new(dir.join("store")).unwrap());
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 30,
            ..ArtifactsSpec::default()
        };
        let artifacts = std::sync::Arc::new(Artifacts::open(&spec, &dir.join("store")).unwrap());
        store.bind_artifacts(artifacts.clone()).unwrap();
        let state = std::sync::Arc::new(vk_registry::ServerState {
            store: store.clone(),
            upstreams: vec![],
            locks: vk_registry::lock::LockManager::new(),
            auth: vk_registry::Authenticator::Shared(vk_registry::auth::Auth::None),
            tls: None,
            s3: false,
            tokens: Default::default(),
            handover: Default::default(),
        });
        let signer = vk_peer::token::Signer::generate(&dir.join("key")).unwrap();
        let aud = "9c2f4e1a7b3d5e60f1a2b3c4d5e6f708";
        state.tokens.open(aud, vec![signer.public().clone()], &[]);
        let url = crate::registry::testutil::spawn_registry(state);
        let cfg = cfg(&format!("[registry]\nrepo = \"{url}\"\ninsecure = true"));

        let prefix = |pipeline: u64| format!("ci-pipeline/gl/42/{pipeline}");
        let ci = |pipeline: u64, git_ref: &str, source: Option<&str>| CiClaims {
            gitlab: "0".repeat(32),
            project_id: 42,
            ref_type: Some(RefType::Branch),
            git_ref: git_ref.into(),
            sha: Some("ab".repeat(20)),
            protected: true,
            pipeline,
            source: source.map(str::to_string),
            job_id: pipeline * 10,
            job_name: "test".into(),
            ..CiClaims::default()
        };
        let target = |pipeline: u64| {
            let now = vk_peer::now_secs();
            let claims = Claims {
                kid: String::new(),
                aud: aud.into(),
                sub: "job:j".into(),
                jti: vk_peer::token::new_jti().unwrap(),
                pipeline: None,
                iat: now - 1,
                exp: now + 600,
                grants: vec![Grant {
                    prefix: prefix(pipeline),
                    read: true,
                    write: true,
                    lock: false,
                }],
                ci: Some(ci(pipeline, "main", Some("push"))),
                dirs: Vec::new(),
                share: None,
                images: Some(prefix(pipeline)),
            };
            JobRegistry {
                token: signer.sign(claims).unwrap(),
                ..job(Some(&prefix(pipeline)))
            }
        };

        let body = br#"{"schemaVersion":2,"layers":[]}"#;
        let kind = "application/vnd.oci.image.manifest.v1+json";
        let made = (store.put_manifest(&format!("{}/images/box", prefix(1)), CURRENT, kind, body))
            .unwrap();
        let from = Images {
            store: &store,
            prefix: &prefix(1),
        };
        let to = Shares {
            to: vec!["main".into()],
            ..Shares::default()
        };
        let paths = ["box".to_string()];
        let shared = artifacts
            .share(
                &ci(1, "integration/main/fix", None),
                Some(&to),
                (&paths, None),
                Some(from),
            )
            .unwrap()
            .unwrap();

        let first = target(2);
        let found = |job: &JobRegistry| {
            let rg = pull_registry(&cfg, Some(job), IMAGES, "box").unwrap();
            crate::registry::tag_digest_of(&rg, "box", CURRENT).unwrap()
        };
        assert_eq!(found(&first), None);
        for _ in 0..2 {
            let names = receive(&cfg, Some(&first), &shared.token).unwrap();
            assert_eq!(names, ["box"]);
        }
        assert_eq!(found(&first), Some(made.clone()));
        let why = receive(&cfg, Some(&target(3)), &shared.token).unwrap_err();
        assert!(format!("{why:#}").contains("another pipeline"), "{why:#}");
        let own = || publish_build(&cfg, Some(&first), "20", "box", &bundle(&dir, 1));
        let refused = own().unwrap_err();
        assert!(
            format!("{refused:#}").contains("cannot change it"),
            "{refused:#}"
        );

        // Remove the record of the received images, as gc does once it has expired.
        let record = format!("store/repos/held/{}/tags/received", prefix(2));
        std::fs::remove_file(dir.join(record)).unwrap();
        let none: [&str; 0] = [];
        assert_eq!(
            receive(&cfg, Some(&first), &shared.token).unwrap(),
            none,
            "expired"
        );
        assert_eq!(found(&first), None);
        let published = own().unwrap().digest;
        assert_eq!(found(&first), published);
        assert_eq!(receive(&cfg, Some(&first), &shared.token).unwrap(), none);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
