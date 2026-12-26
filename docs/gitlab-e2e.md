# GitLab end to end

`tests/gitlab-e2e.sh` tests `vk-gitlab` against a real GitLab CE and fleet on one host: GitLab
in a vk microVM, then `vk-hub` (TLS, with a CA made for the run), a `vk-registry` for caches,
one `vk node run` enrolled in pool `e2e`, and `vk-gitlab run`, enrolled as a
relay with `vk-gitlab join`. The hub approves the GitLab server as `e2e` and the test project
beforehand. The registry joins the hub with `[hub] tokens = true`, and the node gives each job
its own registry token (`guest_credential = "job"`);
`E2E_TOKENS=0` runs the fleet without tokens instead, the node's own credential carrying the
caches. Each scenario pushes a branch with its own `.gitlab-ci.yml` and checks the outcome
through GitLab's API.

It is not part of the release gate: `tests/release-e2e.sh` lists it as not run unless
`E2E_GITLAB=1` is set or the script is named on its command line.

```bash
./build.sh --fast                                 # dist/vk, vk-hub, vk-registry, vk-gitlab
tests/gitlab-e2e.sh                               # every scenario
tests/gitlab-e2e.sh --scenario cache,cancel --keep
tests/gitlab-e2e.sh --stop-gitlab                 # stop a GitLab left up by --keep
```

- **Binaries.** The node runs `--vk` (default `$VK`, else `dist/vk`); `vk-hub`, `vk-registry`
  and `vk-gitlab` default to the ones beside it, and `--vk-hub`, `--vk-registry` and
  `--vk-gitlab` override each. Without a `vk-registry` the `cache`, `registry`,
  `pipeline_build`, `pipeline_capture`, `pipeline_iso`, `build_cache`, `pipeline_artifacts`,
  `child_pipeline_artifacts` and `share` scenarios are skipped. With `E2E_TOKENS=0`, only
  `cache` runs among these. GitLab boots with the `vk` on `PATH`, else `--vk` (`--vk-boot`).
- **Scenarios.** `basic`, `scripts` (before/after_script), `variables` (masked, file),
  `exit_codes` (`allow_failure: exit_codes`), `artifacts` (upload, exclude, dependency
  download), `cache` (miss then hit across two pipelines), `registry` (a job's token through
  `registry.vk`: its pipeline's namespace takes a push and a lock, `images` refuses both),
  `pipeline_build` (`vk-agent build` in one job, the image booted by later jobs of its
  pipeline by full reference and as `pipeline/runner`; a second build of the name, a
  symlink in the context or as the Dockerfile, a direct reference into the pipeline
  namespace and the image from another pipeline refused),
  `pipeline_capture` (only with `E2E_CAPTURE_DIR`, a directory whose Dockerfile installs a Linux
  system with `FROM iso:`: `vk-agent snapshot` of that service in one job, which goes on without
  it, and the captured disk booted as `pipeline/box` by a later job; a second capture, a
  container service and the capture from another pipeline refused),
  `pipeline_iso` (only with `E2E_CAPTURE_DIR`, whose Dockerfile must name its ISO by URL: a job
  downloads this ISO, changes it so that its digest is not approved on the node, and uploads it to
  the pipeline; a later job installs its service with `FROM iso:pipeline/iso/box.iso`; the job
  fails in a pipeline without this file),
  `build_cache` (the hub's `ci-build` replaced by one isolating a branch; a `vk-agent build`
  image built once for two pipelines of another branch and apart for the isolated one, each
  scope's layers in the registry, each job's token reading and locking its own scope's and
  refused the other's),
  `pipeline_artifacts` (`vk-agent cp` uploads a deterministic ISO, then
  a copy changed in one place, which uploads one or two chunks; a later job of the pipeline
  lists, downloads and verifies the ISO, then removes the files and checks that the
  pipeline space is empty. It publishes the ISO from the sealed export to the directory
  granted to the project's branches and checks the published copy. Publication to
  another branch's directory fails. The job checks the format of the distribution
  listener's HTTPS URL for the export. Its trace must contain no capability handle),
  `child_pipeline_artifacts` (`vk-agent share --to child` shares a file, an image and a directory
  that the child pipeline can write. The trigger job passes the token to the child pipeline. The
  jobs of the child pipeline read the file, run the image and write a report to `parent/qa/`. They
  cannot change the shared file, use any other path of the parent pipeline, or use a forged token.
  A job of the parent pipeline reads the report. The scenario then retries the trigger job, which
  starts another child pipeline with the same token, and reads the report of that pipeline),
  `share` (an integration branch builds an ISO and an image. Its `push-commits` job shares both
  and passes the token to the target branch with `git push -o ci.variable=VK_SHARE_TOKEN=…`. The
  scenario protects both branches.
  The pipeline this push starts finds the ISO at the same path and publishes it to a directory
  that accepts only promoted content. That pipeline cannot change the ISO, nor publish a copy of it
  to that directory. It runs a job in the image as `pipeline/runner`, and cannot build another
  image with this name. The build job cannot share files, and `push-commits` cannot share them with
  another branch. A pipeline started by the API on the same branch receives neither the ISO nor
  the image.
  The scenario masks the
  temporary project access token used for the push and revokes it afterwards. Where
  GitLab supports the setting, the project requires at least the Maintainer role to
  set pipeline variables),
  `services`, `timeout`, `cancel`, `restart` (vk-gitlab killed with SIGKILL mid-job, then
  resumed). All but `restart` run concurrently; `restart` runs alone after them.
- **GitLab.** `gitlab/gitlab-ce`, pinned by digest in `tests/gitlab/images.env` (which says
  how to bump it), boots with its own `/assets/init-container` as the command of a detached
  `vk run` under vk-agent. Its three volumes are `:disk` qcow2 files under
  `~/.cache/vk-gitlab-e2e/gitlab-<digest>/` (`VK_GITLAB_E2E_CACHE`), where the instance — root
  token, project, variables — is kept across runs; `--reset-gitlab` discards it. GitLab
  listens on the host's own address, since the job VMs' egress refuses loopback, on a port
  chosen once per instance; `GL_HOST` overrides the address.
- **Timings.** About 11 minutes cold (GitLab up and seeded in 5–6, image conversion
  included), 9 from the cached instance (GitLab in 3–4: vk rebuilds the boot rootfs, then
  `gitlab-ctl reconfigure` runs), and 5 against a GitLab still up from `--keep`, which is
  reused at once. `GL_BOOT_TIMEOUT` (1500 s) bounds GitLab's boot.
- **Resources.** KVM; `curl`, `jq`, `git`, `openssl`, `ss`, `ip`, `shuf`; access to Docker
  Hub. About 9 GiB of free memory — GitLab's VM 6 GiB (`GL_MEM`, with `GL_CPUS` 4), each job
  VM 1 GiB, up to four at once — and 15 GiB of disk for the GitLab image and its state.
- **Evidence.** Everything lands in `target/e2e/<timestamp>/` (`--run-dir`, which must be
  absent or empty): `logs/` (GitLab console, hub, node, registry, vk-gitlab at debug level,
  one log per scenario), `jobs/` (each job's JSON and trace), and the components' configs.
  The run prints a result table and exits non-zero when a scenario fails.
