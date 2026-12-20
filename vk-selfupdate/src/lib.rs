//! Replace a running virtkit binary with a published GitHub release build.
//!
//! A release ships each host tool as one static asset next to the `sha256sum` sidecar
//! CI generates for it, and the tools carry what they need inside them — so an update is
//! a single file: download it, check it against the published digest, and rename it over
//! the running binary. The rename is atomic and leaves the live process untouched (it
//! keeps the old inode; only the directory entry moves), so an update never interrupts
//! work already in flight — and a long-lived server goes on serving the old build until
//! it is restarted.
//!
//! Nothing is written before the user confirms the version they are moving to, and the
//! replacement only happens once the download hashes to the digest published beside it
//! and the new binary reports its own version when run. Both gates are integrity checks
//! against one release rather than proof of who published it: they catch a corrupted or
//! truncated transfer and a build that cannot run here, which is why the tag a release is
//! looked up by has to be trusted in its own right — see `release_tag`. [`Tool::check`]
//! stops after resolving the release, making it a read-only query for what is available.
//!
//! Which binary is replaced is the caller's [`Tool`]. The repository releases are looked
//! up in is deliberately not part of it: both gates are satisfied by any release that is
//! internally consistent, so a caller able to name the publisher could point an update at
//! a repository of its own and have it install cleanly. [`artifacts_in`] does take a
//! [`Repository`], for a caller whose configuration is already trusted to name the publisher
//! — `vk-hub`, whose operator sets where its releases come from.

use std::cmp::Ordering;
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures::StreamExt;
use indicatif::{HumanBytes, ProgressBar, ProgressStyle};
use sha2::{Digest, Sha256};

/// The repository releases are published from.
const REPO: &str = "virtkit-dev/virtkit";
/// GitHub's REST API root. Threaded through as an argument rather than read from this
/// constant at each call site, so the tests can aim the same code at a local server.
const API: &str = "https://api.github.com";
/// Mode to install with when the binary being replaced has none to copy.
const INSTALL_MODE: u32 = 0o755;
/// A sidecar is one `sha256sum` line, and a release JSON a few kilobytes of it. Reading
/// an unbounded body into memory to find out it is neither is how a hostile mirror
/// exhausts the host's RAM.
const MAX_SIDECAR: usize = 4096;
const MAX_RELEASE_JSON: usize = 1024 * 1024;
/// The largest asset a release can plausibly ship — the binaries are tens of megabytes.
/// The download's own length check is relative to what the release announced, so without
/// a ceiling on that number a release claiming half a terabyte would be honoured.
const MAX_ASSET: u64 = 512 * 1024 * 1024;
/// Toolchain user agent: no individual `Tool` is being replaced, so no tool name and
/// version are available.
const TOOLCHAIN_AGENT: &str = concat!("vk-toolchain/", env!("CARGO_PKG_VERSION"));
/// Connect and per-read timeouts. `--check` is meant for cron and login banners, so a
/// black-holed endpoint has to fail instead of hanging forever; a per-read deadline
/// bounds a stalled connection without capping how long a large download may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The binary an update replaces.
#[derive(Clone, Copy, Debug)]
pub struct Tool {
    /// Its name: the release asset it ships as, and the word its own output uses (both
    /// the message about it and the `<name> update` command line that produced it). A
    /// plain file name — it is also the download's own, beside the binary being replaced.
    pub name: &'static str,
    /// The version it was built as — the *caller's* `CARGO_PKG_VERSION`, which is what a
    /// release's tag is compared against to decide whether installing it moves forward.
    pub version: &'static str,
}

/// What [`Tool::update`] did, for a caller with something to add afterwards: the binary on
/// disk changing is not the same as the change taking effect.
#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    /// the release is the version already installed; nothing was written
    AlreadyCurrent,
    /// the user declined at the confirmation prompt; nothing was written
    Declined,
    /// the release build is now the binary on disk
    Installed,
}

/// The subset of GitHub's release JSON we read.
#[derive(serde::Deserialize)]
struct ApiRelease {
    tag_name: String,
    assets: Vec<ApiAsset>,
}

#[derive(serde::Deserialize)]
struct ApiAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

/// A release's asset for one tool, resolved and ready to fetch.
#[derive(Debug)]
struct Target {
    tag: String,
    url: String,
    /// download URL of the asset's `sha256sum` sidecar
    digest_url: String,
    size: u64,
}

/// How a release relates to the version this binary was built as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// the release is the version already installed
    Same,
    /// strictly newer — the only case `--check` reports as an update waiting
    Newer,
    /// a different version that is not newer: an older release — installable, which is
    /// what naming one on the command line is for — or a tag carrying no version to
    /// order at all, which [`smoke_test`] then refuses because the build cannot
    /// report the tag's own name as its version.
    Other,
}

/// A tag name checked to be safe in the API URL's path. Naming a release goes through
/// [`release_tag`], the only constructor, so no later caller can route an unchecked
/// string into the URL.
#[derive(Debug, PartialEq, Eq)]
struct ReleaseTag(String);

impl std::fmt::Display for ReleaseTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where releases are looked up: the root of a GitHub REST API — github.com's, or a GitHub
/// Enterprise Server's — and a repository on it, `owner/name`. Whoever names it names the
/// publisher, since both gates pass for any release consistent with itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repository {
    api: String,
    name: String,
}

impl Repository {
    /// The repository virtkit's releases are published from, on github.com.
    pub fn virtkit() -> Self {
        Self::virtkit_at(API)
    }

    /// virtkit's repository on the API at `api` rather than github.com's.
    fn virtkit_at(api: &str) -> Self {
        Repository {
            api: api.to_string(),
            name: REPO.to_string(),
        }
    }

    /// Repository `name` (`owner/repo`) at an `http(s)://` API root with no trailing slash.
    /// The caller chooses the allowed schemes; assets must use the API's scheme.
    /// Both parts are checked to prevent retargeting the URL: `name` is two segments of
    /// `[A-Za-z0-9._-]`, neither starting with `.`, and `api` has no query, fragment or
    /// credentials.
    pub fn new(api: &str, name: &str) -> Result<Self> {
        let segment = |s: &str| {
            !s.is_empty()
                && !s.starts_with('.')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        if !name
            .split_once('/')
            .is_some_and(|(o, r)| segment(o) && segment(r))
        {
            bail!("{name:?} is not a repository: expected owner/name");
        }
        let rest = api
            .strip_prefix("https://")
            .or_else(|| api.strip_prefix("http://"));
        let shaped = rest.is_some_and(|r| {
            !r.is_empty()
                && !r.ends_with('/')
                && !r.starts_with('/')
                && !r.contains(['?', '#', '@', '\\'])
                && !r.chars().any(|c| c.is_whitespace() || c.is_control())
        });
        if !shaped {
            bail!("{api:?} is not an API root: expected http(s)://host[/path], no trailing slash");
        }
        Ok(Repository {
            api: api.to_string(),
            name: name.to_string(),
        })
    }

    /// The API root.
    pub fn api(&self) -> &str {
        &self.api
    }

    /// `owner/repo`.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// What both entry points resolve before deciding anything: the binary they would
/// replace, the release on offer, and how the two relate.
struct Plan {
    exe: PathBuf,
    client: reqwest::Client,
    target: Target,
    step: Step,
}

impl Tool {
    /// Move this binary to `tag`'s release build, or to the latest release when no tag is
    /// given. Prompts before replacing it unless `assume_yes`; the [`Outcome`] says whether
    /// anything was written.
    pub async fn update(&self, tag: Option<&str>, assume_yes: bool) -> Result<Outcome> {
        let plan = self.plan(API, tag).await?;
        if plan.step == Step::Same {
            println!(
                "{} is already at {} ({})",
                self.name,
                self.version,
                plan.exe.display()
            );
            return Ok(Outcome::AlreadyCurrent);
        }
        // The download lands in the installed binary's own directory, so publishing it is
        // a rename on the same filesystem rather than a copy.
        let dir = plan
            .exe
            .parent()
            .with_context(|| format!("{} has no parent directory", plan.exe.display()))?;

        // The pre-confirmation summary is interactive framing, so it goes to stderr with
        // the prompt (which is unreadable without it) and leaves stdout to the outcome.
        let aside = match plan.step {
            // An upgrade is the expected case and needs no aside; `Same` returned above.
            Step::Newer | Step::Same => "",
            Step::Other => " — not a newer release",
        };
        eprintln!(
            "{} {} -> {} ({}){aside}",
            self.name,
            self.version,
            plan.target.tag,
            HumanBytes(plan.target.size)
        );
        eprintln!("  replacing {}", plan.exe.display());
        if !assume_yes && !self.confirm()? {
            eprintln!("update cancelled");
            return Ok(Outcome::Declined);
        }

        self.install(&plan.client, &plan.target, &plan.exe, dir)
            .await?;
        println!("{} updated to {}", self.name, plan.target.tag);
        Ok(Outcome::Installed)
    }

    /// Report how the release `tag` names — or the latest one when no tag is given —
    /// compares to this binary, without downloading it. Returns true only for a strictly
    /// newer release, which the caller turns into the exit code a script can branch on.
    pub async fn check(&self, tag: Option<&str>) -> Result<bool> {
        let plan = self.plan(API, tag).await?;
        // An explicit tag is whatever the user named; only the default is "the latest".
        let label = match tag {
            Some(_) => "release",
            None => "latest release",
        };
        let found = &plan.target.tag;
        println!("{} {} ({})", self.name, self.version, plan.exe.display());
        match plan.step {
            Step::Same => {
                println!("  {label} {found} — up to date");
                Ok(false)
            }
            Step::Newer => {
                // Name the version in the hint, so the line works as-is for a release the
                // user asked about by name.
                let hint = match tag {
                    Some(_) => format!("{} update {found}", self.name),
                    None => format!("{} update", self.name),
                };
                println!(
                    "  {label} {found} available ({}) — run `{hint}` to install it",
                    HumanBytes(plan.target.size)
                );
                Ok(true)
            }
            // Not an update: exit 0, so a `--check` in cron or a login banner stays quiet
            // about a release older than the build in place, and about a tag whose version
            // cannot be ordered against it.
            Step::Other => {
                println!("  {label} {found} is not newer than this build");
                Ok(false)
            }
        }
    }

    /// Resolve the release `tag` names — or the latest published one — and work out what
    /// installing it would do to this binary.
    async fn plan(&self, api: &str, tag: Option<&str>) -> Result<Plan> {
        let exe = std::env::current_exe()
            .with_context(|| format!("locating the running {} binary", self.name))?;
        let client = self.http_client()?;
        let target = self.resolve(&client, api, tag).await?;
        let step = step(self.version, &target.tag);
        Ok(Plan {
            exe,
            client,
            target,
            step,
        })
    }

    /// An HTTP client identifying itself as this tool at this version.
    fn http_client(&self) -> Result<reqwest::Client> {
        client(&format!("{}/{}", self.name, self.version))
    }

    /// Resolve a release — `tag`'s, or the latest published one — to this tool's asset.
    async fn resolve(
        &self,
        client: &reqwest::Client,
        api: &str,
        tag: Option<&str>,
    ) -> Result<Target> {
        let release = fetch_release(client, &Repository::virtkit_at(api), tag).await?;
        let (asset, digest) = assets_of(&release, self.name, api)?;
        Ok(Target {
            tag: release.tag_name.clone(),
            url: asset.browser_download_url.clone(),
            digest_url: digest.browser_download_url.clone(),
            size: asset.size,
        })
    }

    /// Make `target`'s release build the binary at `exe`. Every failure — a bad download, a
    /// gate it does not pass, a rename that cannot happen — leaves `exe` as it was and
    /// nothing extra in `dir`.
    async fn install(
        &self,
        client: &reqwest::Client,
        target: &Target,
        exe: &Path,
        dir: &Path,
    ) -> Result<()> {
        // `current_exe` is the on-disk *pathname*, not the `/proc/self/exe` magic link (see
        // `spawn::self_exe` in vk-driver): once the file this process was loaded from is
        // unlinked, the kernel reports it as `…/vk (deleted)`, and renaming onto that would
        // install a binary nobody runs while reporting success. Checked before the download,
        // so a pointless 40-megabyte transfer is not how the user finds out.
        if !exe.is_file() {
            bail!(
                "{} is gone — {name} was replaced while this ran; rerun {name} update",
                exe.display(),
                name = self.name,
            );
        }
        // A dotfile beside the installed binary: same filesystem as `exe`, so publishing it
        // is a rename. The pid keeps two updates running at once off each other's file.
        //
        // That path is re-resolved by the exec, the rename and the cleanup rather than held
        // as an fd, which `rust.md` says to treat as a TOCTOU bug until argued otherwise:
        // winning the race needs write access to `dir`, and whoever has that can replace
        // the binary outright without going near this code.
        let tmp = dir.join(self.tmp_name());
        // Created here rather than inside `download`, so the cleanup below covers exactly the
        // window in which this file is ours: a path that already exists is refused untouched,
        // leaving the file for the user the error tells to remove it.
        let file = create_tmp(&tmp, dir, &format!("{} update", self.name))?;
        let outcome = match self
            .download(client, target, file, &tmp, mode_of(exe))
            .await
        {
            Ok(()) => publish(&tmp, exe, dir),
            Err(e) => Err(e),
        };
        if outcome.is_err() {
            // Best-effort: an unverified or unpublished binary must not be left lying next
            // to the installed one, but the original error is what the user needs to see.
            let _ = fs::remove_file(&tmp);
        }
        outcome
    }

    /// The dotfile this process downloads into, beside the binary it is replacing.
    fn tmp_name(&self) -> String {
        format!(".{}-update.{}", self.name, std::process::id())
    }

    /// Download `target` into `tmp` and put it through both gates: it must hash to the
    /// digest published beside it, and report its own version when run. Returns with `tmp`
    /// verified, executable and durable — ready to be renamed into place.
    async fn download(
        &self,
        client: &reqwest::Client,
        target: &Target,
        mut file: fs::File,
        tmp: &Path,
        mode: u32,
    ) -> Result<()> {
        let want = self.digest(client, target).await?;
        let resp = client
            .get(&target.url)
            .send()
            .await
            .with_context(|| format!("downloading {}", target.url))?
            .error_for_status()
            .with_context(|| format!("downloading {}", target.url))?;
        let bar = progress(target.size);
        let got = stream_asset(
            resp,
            &mut file,
            tmp,
            &target.url,
            Limit::Announced(target.size),
            &bar,
        )
        .await;
        // Cleared whether or not the body arrived, so a failure's message is not printed
        // under a stalled progress bar.
        bar.finish_and_clear();
        let got = got?;

        if got.as_slice() != want {
            let shown = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
            bail!(
                "{} does not match the published digest (got {}, want {})",
                target.url,
                shown(&got),
                shown(&want)
            );
        }
        // Made executable here rather than at creation: `open(2)` masks its mode argument
        // with the umask, so asking for 0755 there installs a 0700 binary under `umask 077`.
        // `fchmod` through the open fd, so there is no path to re-resolve.
        file.set_permissions(fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting the mode on {}", tmp.display()))?;
        // `sync_all`, not `flush`: `File`'s flush is a no-op, so without this a host crash
        // just after the rename could leave a truncated binary behind — and for `vk` that
        // is the tool that would otherwise repair it.
        file.sync_all()
            .with_context(|| format!("flushing {} to disk", tmp.display()))?;
        // Closed before the exec below, not merely at the end of scope: `execve` refuses a
        // file any process still holds open for writing (ETXTBSY).
        drop(file);

        // Before the rename, so a binary that fails this never becomes the installed one.
        smoke_test(self.name, tmp, version_of(&target.tag))
    }

    /// This tool's expected sha256, from the sidecar CI publishes beside its asset.
    async fn digest(&self, client: &reqwest::Client, target: &Target) -> Result<[u8; 32]> {
        digest_at(client, &target.digest_url, self.name).await
    }

    /// Ask on stderr, read the answer on stdin. Anything but an explicit yes declines,
    /// and without a terminal to ask at there is no implicit yes — `--yes` is how a
    /// script opts in.
    fn confirm(&self) -> Result<bool> {
        if !std::io::stdin().is_terminal() {
            bail!(
                "{name} update needs a terminal to confirm at; pass --yes to update unattended",
                name = self.name
            );
        }
        eprint!("proceed? [y/N] ");
        std::io::stderr().flush().context("writing the prompt")?;
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .context("reading the answer")?;
        Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
    }
}

/// Confirm that `path`, a download of tool `name` (which only names it in the error), runs
/// on this host and reports `version` as a whitespace-separated token of its `--version`
/// output: a digest proves a transfer was faithful, not that the release is usable here (a
/// foreign architecture hashes fine and cannot exec). It executes `path`: call it only on a
/// file already checked against its digest, with every write handle to it closed (a file
/// still open for writing fails with ETXTBSY). Public so a caller that obtains a release
/// some other way than [`Tool::update`] can hold it to the same gate before installing it.
/// A `--version` that runs past [`VERSION_TIMEOUT`] is killed, with whatever it started, and
/// fails the test.
pub fn smoke_test(name: &str, path: &Path, version: &str) -> Result<()> {
    check_version_output(
        name,
        path,
        version,
        run_version(|| std::process::Command::new(path), std::thread::sleep),
    )
}

/// Run [`smoke_test`] on the open `file`, even if `path` has changed, so the caller tests
/// the same file whose digest it checked.
pub fn smoke_test_file(name: &str, file: &fs::File, path: &Path, version: &str) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let fd = file.as_raw_fd();
    let run = || {
        // The child's own descriptor table: `/proc/self` there is the child.
        let mut cmd = std::process::Command::new(format!("/proc/self/fd/{fd}"));
        cmd.arg0(path);
        // SAFETY: `fcntl` is async-signal-safe and touches no memory. It clears close-on-exec
        // on the child's copy of the descriptor alone, so the exec can name it, and a script's
        // interpreter open it.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        cmd
    };
    check_version_output(name, path, version, run_version(run, std::thread::sleep))
}

/// Check `path`'s `--version` output, `out`, against [`smoke_test`]'s requirements.
fn check_version_output(
    name: &str,
    path: &Path,
    version: &str,
    out: std::io::Result<std::process::Output>,
) -> Result<()> {
    let out = out.map_err(|e| {
        // Which errno this is decides what went wrong, and the causes are nothing alike:
        // a release built for another architecture (ENOEXEC), a file some process still
        // holds open for writing (ETXTBSY, and `run_version` has already waited it out),
        // a host with no room left to fork (EAGAIN). Only the first two name a cause worth
        // reporting — offering one for the rest buries the errno under a wrong answer.
        let hint = match e.raw_os_error() {
            Some(libc::ENOEXEC) => " (is the release built for this architecture?)",
            Some(libc::ETXTBSY) => " (something is still holding the download open for writing)",
            _ => "",
        };
        anyhow::Error::new(e).context(format!("running {} --version{hint}", path.display()))
    })?;
    // Non-UTF-8 output is not a version string: fall through to the error below with
    // it empty rather than mangling the bytes to report them.
    let reported = std::str::from_utf8(&out.stdout).unwrap_or_default();
    // A whole token, not a substring: `vk --version` prints `vk-driver <version> (<hash>)`,
    // and `contains` would let a binary reporting `0.30.0` satisfy a request for `0.3`.
    let named = reported.split_whitespace().any(|t| t == version);
    if !out.status.success() || !named {
        bail!(
            "the downloaded {name} did not report version {version} ({}, output: {})",
            out.status,
            reported.trim()
        );
    }
    Ok(())
}

/// The API endpoint for a release: the one `tag` names, or the latest published one.
fn api_url(repo: &Repository, tag: Option<&ReleaseTag>) -> String {
    let Repository { api, name } = repo;
    match tag {
        Some(t) => format!("{api}/repos/{name}/releases/tags/{t}"),
        None => format!("{api}/repos/{name}/releases/latest"),
    }
}

/// A throttled API response, told apart from a plain refusal: unauthenticated calls get
/// 60 an hour per IP, which a per-minute `--check` or a whole NATed office runs through,
/// and reporting that as a missing release sends the user hunting the wrong problem.
/// GitHub answers 429, or 403 with the remaining quota at zero.
fn rate_limited(resp: &reqwest::Response) -> bool {
    let headers = resp.headers();
    let exhausted = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "0");
    // Either signal on a 403: the hourly limit zeroes the quota header, while the
    // secondary (burst) limit leaves it alone and answers with `retry-after`.
    resp.status() == 429
        || (resp.status() == 403 && (exhausted || headers.contains_key("retry-after")))
}

/// The named asset of a release, or an error naming what the release does carry.
fn pick<'a>(assets: &'a [ApiAsset], name: &str) -> Result<&'a ApiAsset> {
    assets.iter().find(|a| a.name == name).with_context(|| {
        let names: Vec<&str> = assets.iter().map(|a| a.name.as_str()).collect();
        format!(
            "the release has no {name} asset (it has: {})",
            names.join(", ")
        )
    })
}

/// Fetch a release from the API: the one `tag` names, or the latest published one.
async fn fetch_release(
    client: &reqwest::Client,
    repo: &Repository,
    tag: Option<&str>,
) -> Result<ApiRelease> {
    // The user's tag crosses the trust boundary once, here; the checked form is what
    // both the URL and the error message below are built from.
    let tag = tag.map(release_tag).transpose()?;
    let url = api_url(repo, tag.as_ref());
    let name = &repo.name;
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .with_context(|| format!("querying {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        if rate_limited(&resp) {
            bail!(
                "GitHub's API rate limit is exhausted for this host (HTTP {status}) — retry later"
            );
        }
        // 404 on the tags endpoint is the common case: a version that was never
        // released, or spelled differently than the tag.
        match &tag {
            Some(t) => bail!("no release {t} in {name} (HTTP {status})"),
            None => bail!("no latest release in {name} (HTTP {status})"),
        }
    }
    let body = bounded_body(resp, MAX_RELEASE_JSON, &url).await?;
    let release: ApiRelease = serde_json::from_slice(&body)
        .with_context(|| format!("parsing the release JSON from {url}"))?;
    // The tag goes straight into the confirmation prompt the user answers, so it may not
    // carry the control bytes that would let it rewrite the line around the question.
    if release.tag_name.chars().any(char::is_control) {
        bail!("the release's tag name is not printable");
    }
    Ok(release)
}

/// A release's `name` asset and the sidecar published beside it, checked to be a plausible
/// pair to install from.
fn assets_of<'a>(
    release: &'a ApiRelease,
    name: &str,
    api: &str,
) -> Result<(&'a ApiAsset, &'a ApiAsset)> {
    let asset = pick(&release.assets, name)?;
    let digest = pick(&release.assets, &format!("{name}.sha256"))?;
    if asset.size > MAX_ASSET {
        bail!(
            "the release's {name} asset is {} — larger than a {name} build can be",
            HumanBytes(asset.size),
        );
    }
    // The release told us where its assets live; require them on the scheme the API was
    // itself reached over, so a response cannot quietly move the transfer to cleartext —
    // the sidecar would move with it, leaving the digest gate none the wiser. `client`
    // refuses a redirect that would do the same.
    let scheme = format!("{}://", api.split_once("://").map_or("https", |(s, _)| s));
    for a in [asset, digest] {
        if !a.browser_download_url.starts_with(&scheme) {
            bail!("the release's {} asset is not served over {scheme}", a.name);
        }
    }
    Ok((asset, digest))
}

/// The sha256 `url`'s sidecar publishes for `name`.
async fn digest_at(client: &reqwest::Client, url: &str, name: &str) -> Result<[u8; 32]> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?
        .error_for_status()
        .with_context(|| format!("downloading {url}"))?;
    let body = bounded_body(resp, MAX_SIDECAR, url).await?;
    let text = std::str::from_utf8(&body).with_context(|| format!("{url} is not text"))?;
    parse_digest(text, name).with_context(|| format!("parsing the digest from {url}"))
}

/// One artifact of a release: where the release serves it, and what it has to hash to.
///
/// [`artifacts`] resolves these for a caller pinning a whole toolchain rather than
/// replacing one running binary — `vk toolchain`, which records them in a lock file and
/// fetches them later, possibly from a mirror and possibly on another host.
#[derive(Clone, Debug)]
pub struct Artifact {
    pub name: String,
    pub url: String,
    /// the digest published beside it, as the hex its sidecar carries
    pub sha256: String,
}

/// The resolved release version, requested artifacts it publishes, and missing names.
///
/// Which of those two lists is an error is the caller's to decide — a name the user typed
/// is a mistake to report, while a default set is "whatever this release ships".
#[derive(Debug)]
pub struct Resolved {
    /// the release's own version, without the tag's `v`, so a caller that asked for the
    /// latest learns which it got
    pub version: String,
    pub artifacts: Vec<Artifact>,
    /// names this release publishes no asset for at all
    pub missing: Vec<String>,
}

/// Resolve the release `version` names — or the latest published one — down to `names`,
/// each with the digest its sidecar publishes.
///
/// Nothing is downloaded but the sidecars: the assets themselves are fetched later, by
/// [`fetch`], against the digests recorded here.
pub async fn artifacts(
    client: &reqwest::Client,
    version: Option<&str>,
    names: &[&str],
) -> Result<Resolved> {
    artifacts_in(client, &Repository::virtkit(), version, names).await
}

/// [`artifacts`] with a configurable API root for local-server tests, like [`Tool::plan`].
#[cfg(test)]
async fn artifacts_at(
    client: &reqwest::Client,
    api: &str,
    version: Option<&str>,
    names: &[&str],
) -> Result<Resolved> {
    artifacts_in(client, &Repository::virtkit_at(api), version, names).await
}

/// [`artifacts`] from `repo` rather than virtkit's own repository.
pub async fn artifacts_in(
    client: &reqwest::Client,
    repo: &Repository,
    version: Option<&str>,
    names: &[&str],
) -> Result<Resolved> {
    let api = repo.api.as_str();
    let release = fetch_release(client, repo, version).await?;
    let has = |name: &str| release.assets.iter().any(|a| a.name == name);
    let mut artifacts = Vec::with_capacity(names.len());
    let mut missing = Vec::new();
    for name in names {
        // Both absent means the artifact is missing. An incomplete pair is a broken
        // release; `assets_of` reports the missing half.
        if !has(name) && !has(&format!("{name}.sha256")) {
            missing.push((*name).to_string());
            continue;
        }
        let (asset, sidecar) = assets_of(&release, name, api)?;
        let digest = digest_at(client, &sidecar.browser_download_url, name).await?;
        artifacts.push(Artifact {
            name: (*name).to_string(),
            url: asset.browser_download_url.clone(),
            sha256: digest.iter().map(|b| format!("{b:02x}")).collect(),
        });
    }
    Ok(Resolved {
        version: version_of(&release.tag_name).to_string(),
        artifacts,
        missing,
    })
}

/// The client the toolchain entry points take. One for a whole install rather than one per
/// artifact: five artifacts off the same host are five TLS handshakes otherwise.
pub fn toolchain_client() -> Result<reqwest::Client> {
    client(TOOLCHAIN_AGENT)
}

/// Download `url` into `dest`, requiring it to hash to `sha256` — the digest the caller
/// already holds, rather than one fetched beside the bytes, which is what makes this
/// usable against a mirror. Published atomically with `mode`, so `dest` never exists
/// holding a partial or unverified file, and a failure leaves nothing behind. So does
/// dropping the future, as a timeout around it does.
pub async fn fetch(
    client: &reqwest::Client,
    url: &str,
    sha256: &str,
    dest: &Path,
    mode: u32,
) -> Result<()> {
    let want = parse_sha256(sha256).with_context(|| format!("{sha256:?} is not a sha256"))?;
    let dir = dest
        .parent()
        .with_context(|| format!("{} has no parent directory", dest.display()))?;
    // Beside the destination, so publishing it is a rename on the same filesystem; the pid
    // keeps two fetches of the same artifact off each other's file. Built by pushing the
    // components rather than through a `String`, so a name that is not UTF-8 keeps its
    // bytes instead of being replaced.
    let mut name = std::ffi::OsString::from(".");
    name.push(dest.file_name().unwrap_or_default());
    name.push(format!(".{}.tmp", std::process::id()));
    let tmp = dir.join(name);
    // Armed only once the file is ours: one already at the path is refused untouched.
    let file = create_tmp(&tmp, dir, "download")?;
    let mut unpublished = Unpublished(Some(&tmp));
    fetch_into(client, url, &want, file, &tmp, mode).await?;
    publish(&tmp, dest, dir)?;
    unpublished.0 = None;
    Ok(())
}

/// Remove an unpublished download's temporary file on drop, including after an error or
/// cancellation, so unverified bytes do not remain beside the artifact. Cleanup is best
/// effort to preserve the original error.
struct Unpublished<'a>(Option<&'a Path>);

impl Drop for Unpublished<'_> {
    fn drop(&mut self) {
        if let Some(tmp) = self.0 {
            let _ = fs::remove_file(tmp);
        }
    }
}

/// The body of [`fetch`]: `tmp` downloaded, verified, given `mode` and flushed, ready to be
/// published. Its cleanup is left to the caller.
async fn fetch_into(
    client: &reqwest::Client,
    url: &str,
    want: &[u8; 32],
    mut file: fs::File,
    tmp: &Path,
    mode: u32,
) -> Result<()> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?
        .error_for_status()
        .with_context(|| format!("downloading {url}"))?;
    // No release JSON to announce a length here, so a response that announces none — or
    // more than a release can ship — is held to the ceiling instead: an endless one must
    // not fill the cache's filesystem.
    let limit = match resp.content_length() {
        Some(n) if n <= MAX_ASSET => Limit::Announced(n),
        _ => Limit::Ceiling(MAX_ASSET),
    };
    let bar = progress(limit.bytes());
    let got = stream_asset(resp, &mut file, tmp, url, limit, &bar).await;
    bar.finish_and_clear();
    let got = got?;
    if got.as_slice() != want {
        let shown = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        bail!(
            "{url} does not match the locked digest (got {}, want {})",
            shown(&got),
            shown(want)
        );
    }
    // Through the open fd, as in `download`: `open(2)` masks its mode with the umask, so
    // asking for it at creation would install a 0700 file under `umask 077`.
    file.set_permissions(fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting the mode on {}", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("flushing {} to disk", tmp.display()))?;
    Ok(())
}

/// An HTTP client identifying itself as `user_agent` — GitHub's API rejects requests without
/// a `User-Agent` — with the connect and per-read timeouts every download here has. It
/// follows redirects up to reqwest's default limit, never one from https to anything else. It
/// honours the `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` environment, as reqwest does.
pub fn client(user_agent: &str) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(user_agent.to_string())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .redirect(reqwest::redirect::Policy::custom(
            |a| match redirect_refusal(a.previous(), a.url()) {
                Some(why) => a.error(why),
                None => reqwest::redirect::Policy::default().redirect(a),
            },
        ))
        .build()
        .context("building the HTTP client")
}

/// The reason to refuse a redirect from `previous` to `next`, if any.
/// reqwest's default policy follows https to http; once a request has been over https,
/// every hop after it must be too.
fn redirect_refusal(previous: &[reqwest::Url], next: &reqwest::Url) -> Option<&'static str> {
    (next.scheme() != "https" && previous.iter().any(|u| u.scheme() == "https"))
        .then_some("redirected from https to cleartext")
}

/// Create the file a download lands in, refusing to reuse anything already at that path:
/// 0600 while the contents are unverified — nothing else may execute this file before the
/// digest gate has passed — and `create_new`, so a symlink or a file planted here is
/// refused rather than written through. `what` names the operation a leftover came from,
/// since the error is what tells the user it is theirs to remove.
fn create_tmp(tmp: &Path, dir: &Path, what: &str) -> Result<fs::File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => anyhow!(
                "{} already exists — an interrupted {what} left it behind, and nothing here \
                 reuses it; it is safe to remove",
                tmp.display(),
            ),
            _ => anyhow::Error::new(e).context(format!(
                "creating {} (is {} writable?)",
                tmp.display(),
                dir.display()
            )),
        })
}

/// Swap the verified download in as `exe`, and make the swap durable: the directory
/// fsync is what keeps a host crash from leaving the entry pointing at nothing.
///
/// Public because it is the same publish `vk toolchain` needs for the lock file it writes.
pub fn publish(tmp: &Path, exe: &Path, dir: &Path) -> Result<()> {
    fs::rename(tmp, exe)
        .with_context(|| format!("installing {} as {}", tmp.display(), exe.display()))?;
    // Best-effort, as in vk-driver's `vms::record_in`: the rename itself already succeeded,
    // and a host that cannot fsync its bin directory is no reason to report a failed update.
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// The mode to install with: whatever the binary being replaced carries, so an install
/// deliberately narrowed (a group-only 0750 `vk`) keeps its permissions instead of
/// being widened by an update. [`INSTALL_MODE`] when there is nothing to read.
fn mode_of(exe: &Path) -> u32 {
    fs::metadata(exe)
        // 0o777, not 0o7777: set-user-ID and set-group-ID are not carried onto bytes
        // that just arrived over the network, whatever the old binary was marked with.
        // The owner-execute bit is forced on so the result is always runnable — the
        // smoke test would otherwise fail on a mode it chose itself, blaming the release.
        .map(|m| (m.permissions().mode() & 0o777) | 0o100)
        .unwrap_or(INSTALL_MODE)
}

/// How many bytes a download may write before it is refused; the ceiling used when no
/// length was announced.
#[derive(Clone, Copy)]
enum Limit {
    /// the length the release announced for this asset
    Announced(u64),
    /// nothing announced one: the largest asset a release can ship
    Ceiling(u64),
}

impl Limit {
    fn bytes(self) -> u64 {
        match self {
            Limit::Announced(n) | Limit::Ceiling(n) => n,
        }
    }
}

/// Write the asset's body into `file`, hashing it on the way past, and return the hash.
async fn stream_asset(
    resp: reqwest::Response,
    file: &mut fs::File,
    tmp: &Path,
    url: &str,
    limit: Limit,
    bar: &ProgressBar,
) -> Result<sha2::digest::Output<Sha256>> {
    let mut hasher = Sha256::new();
    let mut stream = resp.bytes_stream();
    let mut written = 0u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("downloading {url}"))?;
        // Stop at the length the release announced: the digest can only be checked once
        // the whole body is down, and until then an endless response would fill the
        // filesystem the installed binary lives on.
        written = written.saturating_add(chunk.len() as u64);
        if written > limit.bytes() {
            match limit {
                Limit::Announced(n) => {
                    bail!("{url} is longer than the {n} bytes the release announced")
                }
                Limit::Ceiling(n) => bail!("{url} is longer than the {n} bytes an artifact may be"),
            }
        }
        hasher.update(&chunk);
        file.write_all(&chunk)
            .with_context(|| format!("writing {}", tmp.display()))?;
        bar.inc(chunk.len() as u64);
    }
    Ok(hasher.finalize())
}

/// Read a response body into memory, refusing one bigger than `max`: finding out that a
/// body is not what it claims to be must not cost the host its RAM.
async fn bounded_body(resp: reqwest::Response, max: usize, url: &str) -> Result<Vec<u8>> {
    let mut body: Vec<u8> = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("reading {url}"))?;
        body.extend_from_slice(&chunk);
        if body.len() > max {
            bail!("{url} is larger than {max} bytes");
        }
    }
    Ok(body)
}

/// Time limit for `--version`.
pub const VERSION_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum `--version` output read; a version line is a few dozen bytes.
const MAX_VERSION_OUTPUT: u64 = 64 * 1024;

/// Run `--version`, retrying ETXTBSY because a concurrent fork can keep the download's
/// write descriptor open until exec. Call `wait` with the delay between attempts and
/// return the last error if the file stays busy.
fn run_version(
    command: impl Fn() -> std::process::Command,
    mut wait: impl FnMut(Duration),
) -> std::io::Result<std::process::Output> {
    // Ten looks 20ms apart — 180ms of waiting before a busy file is reported as busy.
    const ATTEMPTS: u32 = 10;
    const WAIT: Duration = Duration::from_millis(20);
    let run = || {
        let mut cmd = command();
        cmd.arg("--version");
        output_within(cmd, VERSION_TIMEOUT)
    };
    for _ in 1..ATTEMPTS {
        match run() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => wait(WAIT),
            r => return r,
        }
    }
    // The last look is the verdict, whichever way it goes.
    run()
}

/// Run `cmd` in a process group of its own, for its exit status and the start of its
/// stdout; past `timeout`, the group is killed and the run fails as `TimedOut`. Its output
/// counts as ended when the process has exited and nothing it started still holds stdout.
fn output_within(
    cmd: std::process::Command,
    timeout: Duration,
) -> std::io::Result<std::process::Output> {
    let deadline = std::time::Instant::now() + timeout;
    spawn_grouped(cmd)?.finish(deadline, timeout)
}

/// A process group leader and the stdout collected by its reader thread.
struct Grouped {
    child: std::process::Child,
    stdout: std::sync::mpsc::Receiver<Vec<u8>>,
}

/// Start `cmd` in its own process group and collect its stdout on a reader thread.
fn spawn_grouped(mut cmd: std::process::Command) -> std::io::Result<Grouped> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()?;
    let stdout = child.stdout.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(stdout) = stdout {
            // A read error ends the output as far as it got: the verdict is the caller's.
            let _ = stdout.take(MAX_VERSION_OUTPUT).read_to_end(&mut out);
        }
        let _ = tx.send(out);
    });
    Ok(Grouped { child, stdout: rx })
}

impl Grouped {
    /// Wait for the child and its stdout until `deadline`. Report `timeout` in the error.
    fn finish(
        self,
        deadline: std::time::Instant,
        timeout: Duration,
    ) -> std::io::Result<std::process::Output> {
        let Grouped {
            mut child,
            stdout: rx,
        } = self;
        // Leave the leader unreaped until the final wait so its group ID cannot be reused
        // before a timeout kills the group.
        let exited = |child: &std::process::Child| -> std::io::Result<bool> {
            // SAFETY: `siginfo_t` is plain data, for `waitid` to fill.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
            // SAFETY: `info` outlives the call; WNOWAIT leaves the child to be reaped by `wait`.
            if unsafe { libc::waitid(libc::P_PID, child.id(), &mut info, flags) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `waitid` filled `info`, or left it zeroed when the child has not exited.
            Ok(unsafe { info.si_pid() } != 0)
        };
        let give_up = |child: &mut std::process::Child| {
            if let Ok(pgid) = i32::try_from(child.id()) {
                // SAFETY: a kill of the process group `process_group(0)` made, its leader not
                // yet reaped.
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
            }
            let _ = child.wait();
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("did not finish within {}s", timeout.as_secs()),
            )
        };
        while !exited(&child)? {
            if std::time::Instant::now() >= deadline {
                return Err(give_up(&mut child));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let Ok(stdout) = rx.recv_timeout(left) else {
            return Err(give_up(&mut child));
        };
        let status = child.wait()?;
        Ok(std::process::Output {
            status,
            stdout,
            stderr: Vec::new(),
        })
    }
}

/// A download bar on stderr, or a silent one when stderr is not a terminal (so a
/// log or a CI job does not collect thousands of redraws).
fn progress(total: u64) -> ProgressBar {
    if !std::io::stderr().is_terminal() {
        return ProgressBar::hidden();
    }
    let bar = ProgressBar::new(total);
    if let Ok(style) = ProgressStyle::with_template(
        "  downloading [{bar:30}] {bytes}/{total_bytes} {bytes_per_sec} {eta}",
    ) {
        bar.set_style(style.progress_chars("=> "));
    }
    bar
}

/// The version a release tag carries (`v0.29.0` -> `0.29.0`), for comparison
/// against the caller's own `CARGO_PKG_VERSION`.
fn version_of(tag: &str) -> &str {
    tag.strip_prefix('v').unwrap_or(tag)
}

/// What installing `tag` would do to a binary built as `current`.
fn step(current: &str, tag: &str) -> Step {
    let candidate = version_of(tag);
    match compare(candidate, current) {
        Some(Ordering::Equal) => Step::Same,
        Some(Ordering::Greater) => Step::Newer,
        Some(Ordering::Less) => Step::Other,
        // Nothing to order against: the same string is still the same release, and
        // anything else is not an update waiting.
        None if candidate == current => Step::Same,
        None => Step::Other,
    }
}

/// Order two `MAJOR.MINOR.PATCH` versions field by field. `None` when either side is
/// not all numeric fields — a prerelease suffix or a name like `nightly` has no
/// ordering against a release version, and inventing one is how a downgrade ends up
/// announced as an update.
fn compare(a: &str, b: &str) -> Option<Ordering> {
    let fields =
        |v: &str| -> Option<Vec<u64>> { v.split('.').map(|f| f.parse::<u64>().ok()).collect() };
    Some(fields(a)?.cmp(&fields(b)?))
}

/// The published tag for a user-given version: releases are tagged `v<version>`, so
/// accept `0.29.0` as well as `v0.29.0`; a tag of another shape passes through.
///
/// Restricted to tag-shaped tokens because this lands in the API URL's path, where the
/// URL parser resolves `..` segments: a `/` in it would silently retarget the query at
/// another repository's releases, and both of this crate's gates would then pass —
/// that release's sidecar matches its own asset, and its binary reports its own
/// version. So the tag is the trust boundary, and it is checked here.
fn release_tag(arg: &str) -> Result<ReleaseTag> {
    let shaped = !arg.is_empty()
        && !arg.starts_with('.')
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
    if !shaped {
        bail!("{arg:?} is not a version or a tag name");
    }
    Ok(ReleaseTag(
        if arg.starts_with(|c: char| c.is_ascii_digit()) {
            format!("v{arg}")
        } else {
            arg.to_string()
        },
    ))
}

/// The digest of `name` in `sha256sum` output (`<hex>  <name>` lines), as the raw
/// bytes to compare a download's own hash against.
fn parse_digest(text: &str, name: &str) -> Result<[u8; 32]> {
    for line in text.lines() {
        let Some((sum, file)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        // sha256sum marks a binary-mode read with a single `*` before the name.
        let file = file.trim();
        if file.strip_prefix('*').unwrap_or(file) != name {
            continue;
        }
        return parse_sha256(sum).with_context(|| format!("{sum:?} is not a sha256"));
    }
    bail!("no {name} line in the sidecar")
}

/// 64 hex digits as the 32 bytes they encode (as vk-driver's `ensure::parse_uuid` does
/// for a UUID). The length and alphabet are checked first, so the slicing below is in
/// bounds and on ASCII boundaries. Public so `vk toolchain` and downloads use the same
/// digest validation.
pub fn parse_sha256(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::SocketAddr;

    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;

    use super::*;

    /// The tool under test, at the version [`FAKE_VK`] reports.
    const VK: Tool = Tool {
        name: "vk",
        version: "0.30.0",
    };
    /// A second tool in the same release, so what the asset name comes from is tested
    /// rather than assumed.
    const REGISTRY: Tool = Tool {
        name: "vk-registry",
        version: "0.30.0",
    };

    // A user-given version reaches the API as the tag CI publishes (`v<version>`),
    // whichever of the two forms they typed; other tag shapes pass through.
    #[test]
    fn release_tag_normalizes_a_bare_version() {
        assert_eq!(release_tag("0.29.0").unwrap().to_string(), "v0.29.0");
        assert_eq!(release_tag("v0.29.0").unwrap().to_string(), "v0.29.0");
        assert_eq!(release_tag("nightly").unwrap().to_string(), "nightly");
        assert_eq!(version_of("v0.29.0"), "0.29.0");
        assert_eq!(version_of("0.29.0"), "0.29.0");
    }

    // The tag lands in the API URL's path, so a `/` in it must never reach the URL: the
    // parser resolves `..` segments, and a retargeted query would be answered by a
    // release whose own digest and own version self-check both pass.
    #[test]
    fn release_tag_refuses_anything_that_could_retarget_the_url() {
        for bad in [
            "v0.1.0/../../../../../evil-owner/evil-repo/releases/latest",
            "../../evil-owner/evil-repo/releases/latest",
            "..",
            ".",
            "v1%2f..%2fx",
            "v1?per_page=1",
            "v1#frag",
            "v1 2",
            "",
        ] {
            assert!(release_tag(bad).is_err(), "{bad:?} must be refused");
        }
        // and the shapes that are allowed still build the endpoint they should. Only a
        // `ReleaseTag` can be passed here, so this is the whole surface reaching the URL.
        assert_eq!(
            api_url(
                &Repository::virtkit(),
                Some(&release_tag("0.29.0").unwrap())
            ),
            "https://api.github.com/repos/virtkit-dev/virtkit/releases/tags/v0.29.0"
        );
        assert_eq!(
            api_url(&Repository::virtkit(), None),
            "https://api.github.com/repos/virtkit-dev/virtkit/releases/latest"
        );
    }

    // Like the tag, a caller-supplied repository must not retarget the API URL.
    #[test]
    fn a_repository_is_an_api_root_and_owner_name() {
        let r = Repository::new("https://ghe.example/api/v3", "ops/virtkit").unwrap();
        assert_eq!(
            api_url(&r, Some(&release_tag("0.29.0").unwrap())),
            "https://ghe.example/api/v3/repos/ops/virtkit/releases/tags/v0.29.0"
        );
        for (api, name) in [
            ("https://api.github.com", "virtkit"),
            ("https://api.github.com", "a/b/c"),
            ("https://api.github.com", "../b"),
            ("https://api.github.com", "a/.."),
            ("https://api.github.com", "a/b?x"),
            ("https://api.github.com/", "a/b"),
            ("https://u@api.github.com", "a/b"),
            ("https://api.github.com?x", "a/b"),
            ("ftp://api.github.com", "a/b"),
            ("https://", "a/b"),
            ("https://api.github.com", "a /b"),
            ("https://api.github.com", "a/b%2f"),
            ("https://api.git hub.com", "a/b"),
            ("https://api.github.com\\x", "a/b"),
            ("https:///x", "a/b"),
            ("https://api.github.com\n", "a/b"),
        ] {
            assert!(Repository::new(api, name).is_err(), "{api:?} {name:?}");
        }
        assert!(Repository::new("http://127.0.0.1:8080", "a/b").is_ok());
        assert!(Repository::new("https://api.github.com", "o/r.js_x-1").is_ok());
    }

    // Only a strictly newer release is an update. A lower tag, and a tag with no version
    // to order at all, stay installable but are never reported as one waiting —
    // otherwise a build made after the last release nags about downgrading forever.
    #[test]
    fn only_a_newer_release_counts_as_an_update() {
        assert_eq!(step("0.29.0", "v0.30.0"), Step::Newer);
        assert_eq!(step("0.29.0", "v0.29.1"), Step::Newer);
        assert_eq!(step("0.29.0", "v1.0.0"), Step::Newer);
        assert_eq!(step("0.29.0", "v0.29.0"), Step::Same);
        assert_eq!(step("0.29.0", "0.29.0"), Step::Same);
        // ordered, not string-compared, so a differently written same version agrees
        assert_eq!(step("0.29.0", "v0.29.00"), Step::Same);
        assert_eq!(step("0.29.0", "nightly"), Step::Other);
        assert_eq!(step("nightly", "nightly"), Step::Same);
        // a version-bumped build looking at the last published tag: not an update
        assert_eq!(step("0.30.0", "v0.29.0"), Step::Other);
        assert_eq!(step("0.29.0", "v0.28.9"), Step::Other);
        // numeric fields, not string order: 0.9.0 -> 0.10.0 is forward
        assert_eq!(step("0.9.0", "v0.10.0"), Step::Newer);
        assert_eq!(step("0.10.0", "v0.9.0"), Step::Other);
        // nothing to order against
        assert_eq!(step("0.29.0", "nightly"), Step::Other);
        assert_eq!(step("0.29.0", "v0.30.0-rc1"), Step::Other);
    }

    // The sidecar is `sha256sum` output: pick the line for our asset, and refuse
    // anything that is not a sha256 rather than comparing against junk.
    #[test]
    fn digest_comes_from_the_asset_line() {
        let sum = "45c51f7d53eb22416c49c79a5dcccf94b9e0e110ba88b3ee7bbe22f98d0cd31d";
        let want = parse_sha256(sum).unwrap();
        assert_eq!(parse_digest(&format!("{sum}  vk\n"), "vk").unwrap(), want);
        // binary-mode marker, and a multi-file sidecar: the right line still wins
        let many = format!("0{}  vk-agent\n{sum} *vk\n", &sum[1..]);
        assert_eq!(parse_digest(&many, "vk").unwrap(), want);
        // `vk-agent` must not satisfy a request for `vk`, and neither must a name that
        // only differs from it by more of the marker we strip
        assert!(parse_digest(&format!("{sum}  vk-agent\n"), "vk").is_err());
        assert!(parse_digest(&format!("{sum} **vk\n"), "vk").is_err());
        assert!(parse_digest("not-a-hash  vk\n", "vk").is_err());
        assert!(parse_digest("", "vk").is_err());
        // 64 hex digits and nothing else, decoded with leading zero bytes kept
        assert!(parse_sha256(&sum[..63]).is_none());
        assert!(parse_sha256(&format!("{sum}0")).is_none());
        assert_eq!(parse_sha256(&"00".repeat(32)).unwrap(), [0u8; 32]);
        assert_eq!(parse_sha256(&"0f".repeat(32)).unwrap(), [0x0f; 32]);
    }

    // Both assets must be present; the error names what the release does carry.
    #[test]
    fn asset_pick_reports_what_is_there() {
        let assets = vec![
            ApiAsset {
                name: "vk".to_string(),
                browser_download_url: "https://example/vk".to_string(),
                size: 42,
            },
            ApiAsset {
                name: "vmlinux".to_string(),
                browser_download_url: "https://example/vmlinux".to_string(),
                size: 7,
            },
        ];
        assert_eq!(pick(&assets, "vk").unwrap().size, 42);
        let err = pick(&assets, "vk.sha256").err().unwrap().to_string();
        assert!(
            err.contains("no vk.sha256 asset") && err.contains("vmlinux"),
            "{err}"
        );
    }

    /// A stand-in for a release's binary: a script, so the smoke test can really run it.
    /// Its sha256 is hardcoded below rather than computed, so these tests pin the bytes
    /// the verify path has to arrive at instead of agreeing with themselves.
    const FAKE_VK: &str = "#!/bin/sh\necho \"vk 0.30.0 (test)\"\n";
    /// sha256 of [`FAKE_VK`]. Its first byte is zero, so a decode that drops a leading
    /// zero byte fails these tests instead of passing them.
    const FAKE_SUM: &str = "00252a75589c39789f64cc0d8ef5019eb9a991e14da2c09c2374488b711036c8";
    /// The same shape, reporting a version the release does not claim: the payload for
    /// the case where the digest gate passes and the smoke test must not.
    const WRONG_VK: &str = "#!/bin/sh\necho \"vk 0.1.0 (test)\"\n";
    const WRONG_SUM: &str = "036afa9f714743da7f15f9374e97046a0320149b7e58e516b21a1b73248ba560";
    /// The only tag the fake release server knows about.
    const FAKE_TAG: &str = "v0.30.0";

    /// How the fake release server should misbehave, so each gate is exercised against
    /// the real code path rather than a stub. Which one is in play is the first segment
    /// of the URL, so every case shares one server.
    #[derive(Clone, Copy, PartialEq)]
    enum Fault {
        None,
        /// an asset body that is not what the sidecar promises
        WrongBody,
        /// more bytes than the release announced
        Oversized,
        /// a body that matches its sidecar but is not the version asked for
        WrongVersion,
        /// the asset request fails
        AssetError,
        /// the sidecar request fails
        SidecarError,
        /// the sidecar is far too big to be one `sha256sum` line
        HugeSidecar,
        /// the API is out of quota
        RateLimited,
    }

    impl Fault {
        fn segment(self) -> &'static str {
            match self {
                Fault::None => "ok",
                Fault::WrongBody => "wrong-body",
                Fault::Oversized => "oversized",
                Fault::WrongVersion => "wrong-version",
                Fault::AssetError => "asset-error",
                Fault::SidecarError => "sidecar-error",
                Fault::HugeSidecar => "huge-sidecar",
                Fault::RateLimited => "rate-limited",
            }
        }

        fn from_segment(s: &str) -> Option<Fault> {
            Some(match s {
                "ok" => Fault::None,
                "wrong-body" => Fault::WrongBody,
                "oversized" => Fault::Oversized,
                "wrong-version" => Fault::WrongVersion,
                "asset-error" => Fault::AssetError,
                "sidecar-error" => Fault::SidecarError,
                "huge-sidecar" => Fault::HugeSidecar,
                "rate-limited" => Fault::RateLimited,
                _ => return None,
            })
        }
    }

    /// The asset body the server serves, and the length the release announces for it.
    /// The two agree except under `Oversized`, where the point is that they must not
    /// and the download has to stop at the announced length.
    fn body_of(fault: Fault) -> (Vec<u8>, u64) {
        match fault {
            Fault::WrongBody => (b"not the published bytes".to_vec(), FAKE_VK.len() as u64),
            Fault::Oversized => (FAKE_VK.repeat(4).into_bytes(), FAKE_VK.len() as u64),
            Fault::WrongVersion => (WRONG_VK.as_bytes().to_vec(), WRONG_VK.len() as u64),
            _ => (FAKE_VK.as_bytes().to_vec(), FAKE_VK.len() as u64),
        }
    }

    fn reply(code: u16, body: Vec<u8>) -> Response<Full<Bytes>> {
        Response::builder()
            .status(code)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }

    /// Serve GitHub's release API and the assets of both tools, for the one tag we
    /// publish, under `/<fault>/…` so a single server covers every case.
    fn serve(addr: SocketAddr, path: &str, user_agent: &str) -> Response<Full<Bytes>> {
        let not_found = || reply(404, br#"{"message":"Not Found"}"#.to_vec());
        let Some((seg, rest)) = path.trim_start_matches('/').split_once('/') else {
            return not_found();
        };
        let Some(fault) = Fault::from_segment(seg) else {
            return not_found();
        };
        // Echoed back rather than recorded, so the assertion needs no state shared with
        // the tests running against this one server at the same time.
        if rest == "user-agent" {
            return reply(200, user_agent.as_bytes().to_vec());
        }
        if rest == "redirect" {
            return Response::builder()
                .status(302)
                .header(hyper::header::LOCATION, format!("/{seg}/user-agent"))
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        let (body, size) = body_of(fault);
        // Both tools share one stand-in body, so a single sidecar with a line for each
        // covers them both. A release publishes one single-line sidecar per binary;
        // `parse_digest` picks its own line either way.
        let sidecar = |sum: &str| format!("{sum}  {}\n{sum}  {}\n", VK.name, REGISTRY.name);
        let latest = format!("repos/{REPO}/releases/latest");
        let tagged = format!("repos/{REPO}/releases/tags/{FAKE_TAG}");
        if rest == latest || rest == tagged {
            if fault == Fault::RateLimited {
                return Response::builder()
                    .status(403)
                    .header("x-ratelimit-remaining", "0")
                    .body(Full::new(Bytes::from_static(b"rate limit exceeded")))
                    .unwrap();
            }
            let sidecar_size = sidecar(FAKE_SUM).len();
            let asset = |name: &str| {
                format!(
                    r#"{{"name":"{name}","browser_download_url":"http://{addr}/{seg}/{name}","size":{size}}},
                       {{"name":"{name}.sha256","browser_download_url":"http://{addr}/{seg}/{name}.sha256","size":{sidecar_size}}}"#
                )
            };
            let json = format!(
                r#"{{"tag_name":"{FAKE_TAG}","assets":[{},{}]}}"#,
                asset(VK.name),
                asset(REGISTRY.name)
            );
            return reply(200, json.into_bytes());
        }
        match rest.strip_suffix(".sha256") {
            // A sidecar for a tool this release does not carry is missing whichever fault is
            // in play, so the arms below never answer for an asset that is not there.
            Some(name) if name != VK.name && name != REGISTRY.name => not_found(),
            Some(_) if fault == Fault::SidecarError => reply(500, b"boom".to_vec()),
            Some(_) if fault == Fault::HugeSidecar => {
                reply(200, sidecar(FAKE_SUM).repeat(4096).into_bytes())
            }
            Some(_) if fault == Fault::WrongVersion => reply(200, sidecar(WRONG_SUM).into_bytes()),
            Some(_) => reply(200, sidecar(FAKE_SUM).into_bytes()),
            None if rest == VK.name || rest == REGISTRY.name => {
                if fault == Fault::AssetError {
                    reply(500, b"boom".to_vec())
                } else {
                    reply(200, body)
                }
            }
            _ => not_found(),
        }
    }

    /// The API root to hand `resolve` for a given fault, starting the one fake release
    /// server on first use. Its own thread + current-thread runtime, like vk-driver's
    /// fake `regproxy` upstream, so the accept loop never competes with a test's runtime
    /// threads.
    fn release_api(fault: Fault) -> String {
        static ADDR: std::sync::OnceLock<SocketAddr> = std::sync::OnceLock::new();
        let addr = ADDR.get_or_init(|| {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    loop {
                        let Ok((stream, _)) = listener.accept().await else {
                            break;
                        };
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| async move {
                                let ua = req
                                    .headers()
                                    .get(hyper::header::USER_AGENT)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or_default()
                                    .to_owned();
                                Ok::<_, Infallible>(serve(addr, req.uri().path(), &ua))
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                });
            });
            addr
        });
        format!("http://{addr}/{}", fault.segment())
    }

    /// The very client the entry points use, so its configuration is on the tested path.
    fn test_client() -> reqwest::Client {
        // reqwest (rustls-no-provider) needs a crypto provider before a client builds;
        // each binary's `main` installs it for real runs.
        let _ = vk_tls::install_default();
        VK.http_client().unwrap()
    }

    /// A scratch directory holding a stand-in for the installed binary at `mode`, removed
    /// however the test ends — a failed assertion must not leak it.
    ///
    /// Beside the test binary itself (so, under `target/`) rather than in `/tmp`: the smoke
    /// test execs the download from this directory, and a host that mounts `/tmp` `noexec`
    /// would fail every test here for a reason that has nothing to do with the code. Not
    /// `OUT_DIR`, since this crate has no build script to set it.
    struct Scratch {
        dir: PathBuf,
        exe: PathBuf,
    }

    impl Scratch {
        /// Named after the tool, the test and the pid, so two suites on the same host never
        /// share a path and pull each other's tree out mid-run. Removed first all the same,
        /// so a recycled pid starts clean instead of on an older run's leftovers.
        fn new(tool: &Tool, name: &str, mode: u32) -> Scratch {
            let here = std::env::current_exe().unwrap();
            let dir = here.parent().unwrap().join(format!(
                "selfupdate-{}-{name}-{}",
                tool.name,
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let exe = dir.join(tool.name);
            // A test may run this inode later. Keep its write descriptor out of concurrent forks.
            vk_fs::write_executable(&exe, b"the binary being replaced", mode).unwrap();
            Scratch { dir, exe }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            // Restore traversal first: `a_rename_that_fails…` locks a subdirectory down.
            for e in fs::read_dir(&self.dir).into_iter().flatten().flatten() {
                if e.path().is_dir() {
                    let _ = fs::set_permissions(e.path(), fs::Permissions::from_mode(0o700));
                }
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// The temp downloads `tool` left behind in `dir`, which must always be none.
    fn leftovers(tool: &Tool, dir: &Path) -> Vec<String> {
        let prefix = format!(".{}-update.", tool.name);
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(&prefix))
            .collect()
    }

    /// Model a fork that inherited the download's write descriptor. A separate holder
    /// keeps the file busy through the first attempt without passing the descriptor to
    /// children of parallel tests. Releasing it during the retry wait must allow exec.
    #[test]
    fn the_smoke_test_waits_out_a_binary_something_still_holds_open() {
        use std::io::{BufRead, Write};
        let s = Scratch::new(&VK, "busy", 0o755);
        vk_fs::write_executable(&s.exe, FAKE_VK.as_bytes(), 0o755).unwrap();

        // The shell signals when the file is open. Send a newline so `read` succeeds and
        // the shell's exit status confirms it reached the release point.
        let mut holder = std::process::Command::new("/bin/sh")
            .args(["-c", "exec 3>>\"$0\"; echo held; read _"])
            .arg(&s.exe)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = String::new();
        std::io::BufReader::new(holder.stdout.take().unwrap())
            .read_line(&mut said)
            .unwrap();
        assert_eq!(said, "held\n");
        let mut holder = Some(holder);
        let mut waits = Vec::new();
        // Reap the holder on the first ETXTBSY so the next attempt can run the file.
        let wait = |delay| {
            waits.push(delay);
            if let Some(mut holder) = holder.take() {
                holder.stdin.take().unwrap().write_all(b"\n").unwrap();
                assert!(holder.wait().unwrap().success());
            }
        };
        let out = run_version(|| std::process::Command::new(&s.exe), wait);
        check_version_output(VK.name, &s.exe, "0.30.0", out).unwrap();
        assert_eq!(
            waits,
            [Duration::from_millis(20)],
            "one wait, after a busy look"
        );

        // A permanently busy file must report ETXTBSY after ten attempts and nine waits.
        let _held = OpenOptions::new().write(true).open(&s.exe).unwrap();
        let mut waits = Vec::new();
        let out = run_version(
            || std::process::Command::new(&s.exe),
            |delay| waits.push(delay),
        );
        let err = check_version_output(VK.name, &s.exe, "0.30.0", out).unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>()
                .and_then(|e| e.raw_os_error()),
            Some(libc::ETXTBSY),
            "{err:#}"
        );
        assert_eq!(waits, [Duration::from_millis(20); 9]);
    }

    /// A `--version` that hangs, or leaves something holding its output open, is killed
    /// with all it started and fails rather than holding the caller.
    #[test]
    fn a_version_that_hangs_is_killed_with_what_it_started() {
        use std::io::BufRead;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::process::CommandExt;
        let s = Scratch::new(&VK, "hangs", 0o755);
        // Each script reports the sleeper's PID on fd 3. The second leaves stdout open
        // in a background child after the shell exits. `finish` must time out before
        // the sleeper exits on its own.
        const SLEEPER: Duration = Duration::from_secs(3600);
        for script in [
            "#!/bin/sh\necho $$ >&3\nexec sleep 3600 3>&-\n",
            "#!/bin/sh\necho vk 0.30.0\nsleep 3600 3>&- &\necho $! >&3\n",
        ] {
            vk_fs::write_executable(&s.exe, script.as_bytes(), 0o755).unwrap();
            let (ready_r, ready_w) = std::io::pipe().unwrap();
            let fd = ready_w.as_raw_fd();
            let mut cmd = std::process::Command::new(&s.exe);
            cmd.arg("--version");
            // SAFETY: dup2 and fcntl are async-signal-safe; they give the child the pipe as
            // fd 3, without close-on-exec — which a dup2 onto itself would leave set.
            unsafe {
                cmd.pre_exec(move || {
                    let moved = if fd == 3 {
                        libc::fcntl(fd, libc::F_SETFD, 0) == 0
                    } else {
                        libc::dup2(fd, 3) == 3
                    };
                    if moved {
                        Ok(())
                    } else {
                        Err(std::io::Error::last_os_error())
                    }
                });
            }
            let running = spawn_grouped(cmd).unwrap();
            drop(ready_w);
            let mut said = String::new();
            std::io::BufReader::new(ready_r)
                .read_line(&mut said)
                .unwrap();
            let pid: i32 = said.trim().parse().unwrap();
            // A pidfd keeps identifying this sleeper after it exits and its PID can be reused.
            // SAFETY: pidfd_open of a pid, into a fresh descriptor.
            let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            assert!(pidfd >= 0, "{}", std::io::Error::last_os_error());
            // SAFETY: a fresh descriptor owned by nothing else.
            let pidfd = unsafe { OwnedFd::from_raw_fd(i32::try_from(pidfd).unwrap()) };
            // Start the timeout after the sleeper reports its PID.
            let started = std::time::Instant::now();
            let timeout = Duration::from_millis(500);
            let err = running.finish(started + timeout, timeout).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{err}");
            assert!(started.elapsed() < SLEEPER);
            // Poll the pidfd for exit. A 30 s sleeper could mask a missed kill.
            let mut poll = libc::pollfd {
                fd: pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            loop {
                // SAFETY: poll reads and writes the one local pollfd.
                match unsafe { libc::poll(&mut poll, 1, 60_000) } {
                    n if n >= 0 => {
                        assert_eq!(n, 1, "the sleeper outlived the timeout");
                        break;
                    }
                    _ => {
                        let e = std::io::Error::last_os_error();
                        assert_eq!(e.kind(), std::io::ErrorKind::Interrupted, "{e}");
                    }
                }
            }
        }
    }

    /// The open file is what runs, whatever its path names by then.
    #[test]
    fn the_smoke_test_of_an_open_file_runs_that_file() {
        let s = Scratch::new(&VK, "open", 0o755);
        vk_fs::write_executable(&s.exe, FAKE_VK.as_bytes(), 0o755).unwrap();
        let file = fs::File::open(&s.exe).unwrap();
        let moved = s.dir.join("moved");
        fs::rename(&s.exe, &moved).unwrap();
        vk_fs::write_executable(&s.exe, WRONG_VK.as_bytes(), 0o755).unwrap();
        smoke_test_file(VK.name, &file, &s.exe, "0.30.0").unwrap();
        assert!(smoke_test(VK.name, &s.exe, "0.30.0").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn install_publishes_a_download_that_passes_both_gates() {
        let client = test_client();
        let target = VK
            .resolve(&client, &release_api(Fault::None), None)
            .await
            .unwrap();
        assert_eq!(target.tag, FAKE_TAG);
        assert_eq!(target.size, FAKE_VK.len() as u64);

        // 0750 rather than the 0755 default: an install deliberately narrowed keeps its
        // mode instead of being widened, and the umask does not get to decide it either.
        let s = Scratch::new(&VK, "ok", 0o750);
        VK.install(&client, &target, &s.exe, &s.dir).await.unwrap();
        assert_eq!(fs::read_to_string(&s.exe).unwrap(), FAKE_VK);
        assert_eq!(
            fs::metadata(&s.exe).unwrap().permissions().mode() & 0o7777,
            0o750
        );
        assert_eq!(leftovers(&VK, &s.dir), Vec::<String>::new());
    }

    // Which asset of a release an update installs, which digest line it is checked
    // against, and what the download is called on the way in all come from the tool —
    // so a second tool in the same release installs its own binary, not `vk`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_second_tool_installs_its_own_asset() {
        let client = test_client();
        let target = REGISTRY
            .resolve(&client, &release_api(Fault::None), None)
            .await
            .unwrap();
        assert!(target.url.ends_with("/vk-registry"), "{}", target.url);
        assert!(
            target.digest_url.ends_with("/vk-registry.sha256"),
            "{}",
            target.digest_url
        );
        assert_eq!(
            REGISTRY.tmp_name(),
            format!(".vk-registry-update.{}", std::process::id())
        );

        let s = Scratch::new(&REGISTRY, "ok", 0o755);
        REGISTRY
            .install(&client, &target, &s.exe, &s.dir)
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&s.exe).unwrap(), FAKE_VK);
        assert_eq!(leftovers(&REGISTRY, &s.dir), Vec::<String>::new());

        // and a release that does not carry it at all is named as such, rather than
        // falling back to another tool's asset
        let err = format!(
            "{:#}",
            Tool {
                name: "vk-agent",
                version: "0.30.0"
            }
            .resolve(&client, &release_api(Fault::None), None)
            .await
            .expect_err("not in this release")
        );
        assert!(err.contains("no vk-agent asset"), "{err}");
    }

    // GitHub answers nothing without a `User-Agent`, and it is built from the tool too, so
    // each binary identifies itself instead of every update looking like a `vk` one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn each_tool_identifies_itself_to_the_api() {
        // `test_client` installs the crypto provider a client needs to build, so it has to
        // come before the second tool's.
        let vk_client = test_client();
        let clients = [(VK, vk_client), (REGISTRY, REGISTRY.http_client().unwrap())];
        let api = release_api(Fault::None);
        for (tool, client) in clients {
            let seen = client
                .get(format!("{api}/user-agent"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert_eq!(seen, format!("{}/{}", tool.name, tool.version));
        }
    }

    // A redirect is followed while it stays on the scheme it started on, or moves up to
    // https; once a request has been over https, no hop may leave it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_redirect_never_leaves_https() {
        let resp = test_client()
            .get(format!("{}/redirect", release_api(Fault::None)))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.text().await.unwrap(),
            format!("{}/{}", VK.name, VK.version)
        );

        let url = |s: &str| reqwest::Url::parse(s).unwrap();
        let (http, https) = (url("http://a.example/x"), url("https://a.example/x"));
        assert_eq!(redirect_refusal(std::slice::from_ref(&http), &http), None);
        assert_eq!(redirect_refusal(std::slice::from_ref(&http), &https), None);
        assert_eq!(redirect_refusal(std::slice::from_ref(&https), &https), None);
        assert!(redirect_refusal(std::slice::from_ref(&https), &http).is_some());
        assert!(redirect_refusal(&[https.clone(), https.clone()], &http).is_some());
        assert!(redirect_refusal(&[http.clone(), https], &http).is_some());
    }

    // The point of the whole crate: a download that fails either gate never becomes the
    // installed binary, and nothing unverified is left next to it. One directory for all
    // of the cases, so a failure to clean up surfaces as the next one refusing to create
    // its temp file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_download_that_fails_a_gate_never_becomes_the_binary() {
        let client = test_client();
        let s = Scratch::new(&VK, "gates", 0o755);
        let before = fs::read(&s.exe).unwrap();
        for (fault, want) in [
            (Fault::WrongBody, "does not match the published digest"),
            (Fault::Oversized, "longer than the"),
            (Fault::WrongVersion, "did not report version 0.30.0"),
            (Fault::AssetError, "500"),
            (Fault::SidecarError, "500"),
            (Fault::HugeSidecar, "is larger than"),
        ] {
            let target = VK
                .resolve(&client, &release_api(fault), None)
                .await
                .unwrap();
            let err = format!(
                "{:#}",
                VK.install(&client, &target, &s.exe, &s.dir)
                    .await
                    .expect_err("a failed gate must not install")
            );
            assert!(err.contains(want), "expected {want:?}, got {err:?}");
            assert_eq!(
                fs::read(&s.exe).unwrap(),
                before,
                "{want}: exe was replaced"
            );
            assert_eq!(
                leftovers(&VK, &s.dir),
                Vec::<String>::new(),
                "{want}: left a temp"
            );
        }
    }

    // The binary being replaced has to still be there. `current_exe` hands back a
    // `…/vk (deleted)` pathname once it is not, and renaming onto that would report
    // success while installing something nobody runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn install_refuses_when_the_binary_it_would_replace_is_gone() {
        let client = test_client();
        let target = VK
            .resolve(&client, &release_api(Fault::None), None)
            .await
            .unwrap();
        let s = Scratch::new(&VK, "gone", 0o755);
        fs::remove_file(&s.exe).unwrap();
        let err = format!(
            "{:#}",
            VK.install(&client, &target, &s.exe, &s.dir)
                .await
                .expect_err("nothing to replace")
        );
        assert!(err.contains("is gone"), "{err}");
        // refused before anything was downloaded, so there is nothing to clean up
        assert_eq!(leftovers(&VK, &s.dir), Vec::<String>::new());
    }

    // The other half of the cleanup guarantee: a verified download whose rename cannot
    // happen is removed too, rather than left executable beside the binary. `exe` sits in
    // a directory of its own, made unwritable after it is populated, so the download
    // lands in `dir` as usual and only the rename is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rename_that_cannot_happen_leaves_no_temp_behind() {
        // Root ignores the directory mode, so there would be no failure to observe.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let client = test_client();
        let target = VK
            .resolve(&client, &release_api(Fault::None), None)
            .await
            .unwrap();
        let s = Scratch::new(&VK, "rename", 0o755);
        let locked = s.dir.join("locked");
        fs::create_dir(&locked).unwrap();
        let exe = locked.join("vk");
        fs::write(&exe, b"the binary being replaced").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();

        let err = format!(
            "{:#}",
            VK.install(&client, &target, &exe, &s.dir)
                .await
                .expect_err("the rename must fail")
        );
        assert!(err.contains("installing"), "{err}");
        assert_eq!(leftovers(&VK, &s.dir), Vec::<String>::new());
    }

    // A temp file already at the path is someone else's: refuse it, and — since the error
    // tells the user to remove it — leave it there to be removed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_leftover_temp_is_reported_and_not_touched() {
        let client = test_client();
        let target = VK
            .resolve(&client, &release_api(Fault::None), None)
            .await
            .unwrap();
        let s = Scratch::new(&VK, "leftover", 0o755);
        let tmp = s.dir.join(VK.tmp_name());
        fs::write(&tmp, b"a previous run's").unwrap();

        let err = format!(
            "{:#}",
            VK.install(&client, &target, &s.exe, &s.dir)
                .await
                .expect_err("must not reuse it")
        );
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(fs::read(&tmp).unwrap(), b"a previous run's");
    }

    // The mode is copied from the binary being replaced, minus the bits that must not
    // follow bytes off the network.
    #[test]
    fn the_install_mode_comes_from_the_binary_being_replaced() {
        let s = Scratch::new(&VK, "mode", 0o4751);
        assert_eq!(
            mode_of(&s.exe),
            0o751,
            "set-user-ID must not be carried over"
        );
        // whatever it copies, the result has to be something the smoke test can run
        fs::set_permissions(&s.exe, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(mode_of(&s.exe), 0o744);
        assert_eq!(mode_of(&s.dir.join("absent")), INSTALL_MODE);
    }

    // `artifacts` is the toolchain half: every name asked for resolves to the digest its
    // sidecar publishes, and a name this release does not carry comes back as missing
    // rather than taking the whole resolution down — the caller decides which that is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn artifacts_resolve_to_their_sidecars_and_report_what_a_release_lacks() {
        let client = test_client();
        let names = ["vk", "vmlinux", REGISTRY.name];
        let resolved = artifacts_at(&client, &release_api(Fault::None), None, &names)
            .await
            .unwrap();
        assert_eq!(resolved.version, "0.30.0");
        // the fake release publishes two tools and no kernel
        assert_eq!(resolved.missing, vec!["vmlinux".to_string()]);
        assert_eq!(
            resolved
                .artifacts
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            vec![VK.name, REGISTRY.name]
        );
        for a in &resolved.artifacts {
            assert!(a.url.ends_with(&format!("/{}", a.name)), "{}", a.url);
            assert_eq!(a.sha256, FAKE_SUM);
        }
        // A release with an asset but no sidecar for it is broken, not lacking it.
        let err = format!(
            "{:#}",
            artifacts_at(&client, &release_api(Fault::None), None, &["vk.sha256"])
                .await
                .expect_err("no vk.sha256.sha256 is published")
        );
        assert!(err.contains("no vk.sha256.sha256 asset"), "{err}");
    }

    // `fetch` is the gate every mirror download passes: the caller's digest decides, the
    // mode is the one asked for, and a body that is not it leaves nothing at all behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_publishes_only_a_body_matching_the_callers_digest() {
        let client = test_client();
        let s = Scratch::new(&VK, "fetch", 0o755);
        let temps = |dir: &Path| -> Vec<String> {
            fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".tmp"))
                .collect()
        };

        // The kernel's 0644 rather than a binary's 0755, so the mode is the caller's and
        // not something this function decides.
        let dest = s.dir.join("vmlinux");
        let url = format!("{}/{}", release_api(Fault::None), VK.name);
        fetch(&client, &url, FAKE_SUM, &dest, 0o644).await.unwrap();
        assert_eq!(fs::read_to_string(&dest).unwrap(), FAKE_VK);
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // A mirror serving other bytes under the same name is refused, and `dest` is
        // never the half-written file it served.
        let missed = s.dir.join("mirrored");
        let wrong = format!("{}/{}", release_api(Fault::WrongBody), VK.name);
        let err = format!(
            "{:#}",
            fetch(&client, &wrong, FAKE_SUM, &missed, 0o755)
                .await
                .expect_err("the body is not the locked one")
        );
        assert!(err.contains("does not match the locked digest"), "{err}");
        assert!(!missed.exists(), "a failed fetch left {}", missed.display());
        assert_eq!(temps(&s.dir), Vec::<String>::new());

        // And a digest that is not one is refused before anything is downloaded.
        assert!(
            fetch(&client, &url, "not-a-digest", &missed, 0o755)
                .await
                .is_err()
        );
    }

    // A caller's timeout drops the future mid-download: the partial body must not stay
    // beside the artifact, since nothing would ever remove it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fetch_dropped_mid_download_leaves_no_temp_behind() {
        use std::io::Read;

        let client = test_client();
        let s = Scratch::new(&VK, "dropped", 0o755);
        // Announces more than it sends, then stalls until the client goes away.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let _ = conn.read(&mut [0u8; 4096]);
            conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\npartial")
                .unwrap();
            let _ = conn.read_to_end(&mut Vec::new());
        });

        let dest = s.dir.join("vmlinux");
        let tmp = s.dir.join(format!(".vmlinux.{}.tmp", std::process::id()));
        let url = format!("http://{addr}/vmlinux");
        // Boxed rather than pinned on the stack, so the `drop` below ends the future itself.
        let mut fetching = Box::pin(fetch(&client, &url, FAKE_SUM, &dest, 0o644));
        // Driven until the partial body is on disk, then abandoned.
        let started = std::time::Instant::now();
        while fs::metadata(&tmp).map_or(true, |m| m.len() == 0) {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "nothing was written"
            );
            tokio::select! {
                r = &mut fetching => panic!("the stalled fetch ended: {r:?}"),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
        drop(fetching);
        assert!(!tmp.exists(), "{} was left behind", tmp.display());
        assert!(!dest.exists());
    }

    // A tag that was never released and an exhausted API quota are different problems:
    // reporting the second as the first sends the user hunting a typo.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolve_separates_a_missing_release_from_a_rate_limit() {
        let client = test_client();

        let err = format!(
            "{:#}",
            VK.resolve(&client, &release_api(Fault::None), Some("0.28.0"))
                .await
                .expect_err("no such tag")
        );
        assert!(err.contains("no release v0.28.0"), "{err}");

        let err = format!(
            "{:#}",
            VK.resolve(&client, &release_api(Fault::RateLimited), None)
                .await
                .expect_err("out of quota")
        );
        assert!(err.contains("rate limit is exhausted"), "{err}");
    }
}
