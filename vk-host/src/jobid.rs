//! Who the current job is, as the locks it holds and the build failures it records name it.

/// The current job's identity for lock-holder reporting: its GitLab job URL (clickable) when
/// the executor exported one, else the job id, else the pid — never empty. Shared by both
/// the image pull lock and the vk-registry build-once lock so a waiter names who holds it.
pub fn job_identity() -> String {
    if let Ok(url) = std::env::var("CUSTOM_ENV_CI_JOB_URL")
        && !url.is_empty()
    {
        return url;
    }
    if let Ok(id) = std::env::var("CUSTOM_ENV_CI_JOB_ID")
        && !id.is_empty()
    {
        return format!("job {id}");
    }
    format!("pid {}", std::process::id())
}

/// The current pipeline's identity, scoping a build-failure memo (see
/// `registry::report_build_failure`/`check_build_failure`) to "this pipeline" — a restart
/// always gets a new id, so a fresh attempt is never blocked by an earlier run's failure.
/// `None` outside GitLab CI (no `CUSTOM_ENV_CI_PIPELINE_ID`), which keeps the whole feature
/// inert for local `vk build`/`vk run`: every local invocation always retries.
pub fn pipeline_identity() -> Option<String> {
    std::env::var("CUSTOM_ENV_CI_PIPELINE_ID")
        .ok()
        .filter(|id| !id.is_empty())
}
