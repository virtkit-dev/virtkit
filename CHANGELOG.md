# Changelog

All notable changes to virtkit will be documented in this file.

## [Unreleased]

## [0.146.1] - 2026-12-30

### Fixed

- **A guest no longer mistakes a truncated reply for a complete one.** If the server connection fails
  after the guest has finished sending, the guest now receives a TCP reset instead of a normal end
  of stream.
- **Guest TCP transfers recover faster after packet loss.** The switch resends lost data before new
  data. It also accepts all the data that fits in the receive window it advertised.
- **Downloads no longer stall** when a guest that has finished sending acknowledges data with
  additional TCP flags.

## [0.146.0] - 2026-12-30

### Added

- **UEFI bundles can have a display, shown over VNC.** Set `"display": true` in `vm.json` or
  `x-virtkit.display: true` in compose, then connect a VNC client to `vnc.sock` in the run
  directory. To choose a resolution and also accept TCP connections on `127.0.0.1:5901`, set
  `x-virtkit.display` to `{ resolution: 1920x1080, listen: 5901 }`.
- **`vk vnc` connects a VNC client to a VM's display**, through a local TCP port
  (`--listen 5901`) or through stdin and stdout.
- **Boot a VM from an ISO image.** Attach up to two read-only CDs with `"cdroms"` in
  `vm.json` or `x-virtkit.cdroms` on a persistent compose service. Set `boot: cdrom`
  to boot from the first CD at each start.

### Changed

- **`x-virtkit.persistent` replaces `x-virtkit.machine`** in compose files. Set it to `true`
  to keep a bundle service's VM and disks across starts. The old name still works.
- Rust toolchain upgraded to 1.101.0.
- Guest TCP uploads use less host CPU.
- After a guest closes its side of a TCP connection, the server now has 15 minutes to send more
  data before the connection ends, instead of one minute or less.

### Fixed

- **Fleet nodes free cache space early when a disk that holds a cache is nearly full**, even if
  the job directories are on another disk or in RAM. Below `[gc] min_free` (by default 10% of
  the filesystem, at most 20 GiB), the node removes unused images first, then host checkouts,
  then Windows and ISO builds. It keeps entries in use, and entries used within the last
  10 minutes or within the configured idle time if that is shorter. Set `min_free = "none"` to
  turn this off.
- **`vk` continues removing idle images and host checkouts even when it cannot write to its
  log**, for example because the log and the cache share a full disk.
- **Canceling a CI job while its VM starts no longer leaves a helper process running
  indefinitely.**
- **`vk dev` and `vk run --shared-cache` no longer suggest running
  `vk-registry migrate-layout` for older shared caches.** You can keep using caches
  created before `vk` 0.142.0 without migrating them.

## [0.145.0] - 2026-12-26

### Security

- **By default, an unprotected branch can no longer share files or images with a protected branch.**
  Previously, `vk-agent share --to BRANCH` required only the target branch to be protected in
  GitLab. Now both branches must be protected or both must be unprotected. Share rules no longer
  require `protected = true`. Before you upgrade:
  - Set `protected = true` on every subject or route that has a grant with `trust = ["promoted"]`,
    unless unprotected branches may publish there.
  - If a target branch is protected, protect its source branches too (for example,
    `integration/main/*`). Skip this step if you plan to set `protection = "any"` as described
    below.

  Upgrade the hub first, then the artifact registry and the nodes. If a target branch has yet to
  receive files or images shared before the upgrade, share them again. The upgraded registry
  rejects those pending shares. See
  [docs/registry-hub.md](docs/registry-hub.md#tokens).
- **CI jobs now store persistent service disks outside the checkout.** Previously, if a service
  used `persist_root`, a disk or symlink committed under `.virtkit/roots/` could make its VM read
  files outside the checkout. It could also make vk overwrite or delete files on the node. Each
  node now stores the disks in the job's directory and removes them when the job ends. Upgrade the
  nodes.

### Added

- **A share rule can allow sharing between protected and unprotected branches.** Protecting a
  branch against deletion in GitLab also gives its pipelines access to protected CI/CD variables.
  If you protect a branch only against deletion, set `protection = "any"` in the share rule to
  receive files and images from an unprotected branch. Upgrade the hub and the artifact registry
  first. See [docs/registry-hub.md](docs/registry-hub.md#tokens).
- **A compose service can have a system UUID and a serial number.** On x86_64 hosts, set
  `x-virtkit.smbios: true` for software that uses these values to identify the machine, such as
  a license checker. With `persist_root`, the UUID stays the same across restarts. Without
  `persist_root`, each start gets a new UUID. To set the values yourself, use
  `smbios: { uuid: <UUID>, serial: <text> }`.

### Changed

- **Build steps can no longer see files excluded by `.dockerignore`.** This also applies to
  `--build-context` directories. `RUN --mount=type=bind` used to expose excluded files even though
  changing those files did not rerun the step. After the update, a step that bind-mounts a context
  with at least one `.dockerignore` pattern runs again, along with the steps that follow it.
- **`COPY`, `ADD` and `RUN --mount=type=bind` now fail if `.dockerignore` hides a source named
  explicitly**, as in Docker. When `secrets` was excluded, `COPY secrets` could silently copy
  nothing and `COPY secrets/key` could still copy the key. Wildcards still skip excluded files.
  When building a bootable Linux image, `COPY a b /dest/` now fails if either source is excluded.

### Fixed

- **`RUN --mount=type=bind,source=link` runs again when the target of the symlink `link` changes.**
  The cache already tracked the symlink, but missed changes to the target's contents.
- **`vk run` reruns the command after `systemctl reboot`.** In a systemd guest, the command
  or another process can request the reboot. `vk run` waits for the VM to restart, just as
  it does with `/run/vk/bin/vk-agent reboot` and `vk reboot`. Previously, `vk run` could stop
  the VM before the reboot began.
- **`.dockerignore` patterns now work as in Docker.** After `**`, `!dir` re-includes `dir` and
  all its contents. Previously, the files stayed excluded. Paths are normalised, so `!./conf`
  means the same as `!conf`. `dir/**` excludes the contents of `dir` and leaves `dir` in place.
  Patterns support character classes such as `[a-z]` and backslash escapes. Write `\[` for a
  literal `[`. A `#` starts a comment only at the start of a line. A malformed pattern such as
  `a[` stops the build.

## [0.144.0] - 2026-12-25

### Added

- **`vk-registry fold` stores published ZIP and gzip files decompressed**, so that successive
  versions share what they have in common; a gc frees the space once its grace period has passed.
  Readers get the same files. Nothing is folded unless you ask for it, and `--dry-run` shows how
  much space you would save. **Releases up to 0.143 cannot read folded files**: before a
  downgrade, run `vk-registry unfold --all` until it exits 0. While a file is folded, a registry
  refuses an update from its hub to such a release. See
  [docs/artifact-folding.md](docs/artifact-folding.md).
- **The registry can fold published files by itself.** With `[artifacts.fold]` in its
  configuration, it folds each file 48 hours after its publication, or after the time you set with
  `after`. It works in the background and leaves room for uploads. Run a gc regularly: only a gc
  frees the space. Remove the section before a downgrade, and before you run `vk-registry unfold`.

### Changed

- **The systemd units from `vk-registry install-service` now set `OOMPolicy=continue`.** If memory
  runs out and the kernel kills a process that the registry started, systemd no longer stops the
  registry. To update a unit installed earlier, run `install-service` again with the same options.
  With `--system`, the command only prints the unit: install the printed unit as you did the first
  time. Or add `OOMPolicy=continue` to the `[Service]` section of the unit, then run
  `systemctl daemon-reload` (`systemctl --user daemon-reload` for a user unit).
- **`vk reboot`, `vk service reboot` and `vk dev service reboot` wait until the VM is back.** They
  return once the guest's agent answers again, and fail if the agent does not answer in time. For a
  guest without vk-agent, `vk reboot` returns once the VM has restarted. The service commands do the
  same for a machine (`x-virtkit.machine`) without vk-agent. `vk reboot` waits for 180 seconds by
  default; set another limit with `--timeout`.

### Fixed

- **`vk run` runs its command again after `vk reboot`.** When a clean reboot ended the command,
  `vk run` stopped the VM as if the command had finished. `vk run` also runs the command again if
  the command itself requested the reboot, except with `systemctl reboot`: use
  `/run/vk/bin/vk-agent reboot` instead.
- **`COPY . /` copies the files that `.dockerignore` re-includes after `*`.** With `*`
  followed by `!conf`, `COPY . /` copied nothing, and a change to `conf` did not trigger a
  rebuild. Steps that bind-mount the whole context also missed changes to `conf`.
- **After a restart of the hub, the dashboard no longer shows every pool in red.** The menu of
  nodes beside each pool shows a node as `reconnecting` for up to 2 minutes, then as `unreachable`
  if the node has not reconnected.

## [0.143.0] - 2026-12-24

### Added

- **`vk build` can install Linux from an ISO.** Use `FROM iso:` to automate the
  installation. Rebuilds can reuse the installed system and each `RUN` and `COPY`
  layer. The system boots its own kernel through BIOS or UEFI and supports
  `vk exec` without a preinstalled guest agent.
- **`FROM iso:` and `FROM winiso:` accept HTTP(S) URLs.** vk prefers a registry
  copy and caches downloads after verifying the digest.
- **`vk run --net` assigns `FROM iso:` guests an address at every boot, even without
  DHCP.** Without a tap, vk also adds a default route and a name server if missing.
- **Compose services can run `FROM iso:` bundles.** Any provisioning command must
  succeed as root before the service is ready.
- **CI jobs can build Linux compose services from an ISO** with `FROM iso:`.
- **`vk cp` copies files as root to and from Linux guests running vk-agent.**
- **`vk snapshot --offline` powers a bundle VM off and saves its disks as a new bundle.** It also
  works for Linux guests running vk-agent.
- **`vk-agent snapshot SERVICE --offline --as pipeline/NAME` captures a `FROM iso:` service in a
  CI job.** Later jobs of the pipeline run it with `image: pipeline/NAME` in their compose file.
  The service is powered off; the job goes on.
- **A CI service can install from an ISO that an earlier job uploaded** with `vk-agent cp`: write
  `FROM iso:pipeline/PATH` in its Dockerfile. `FROM winiso:`, `--drivers=` and
  `--serial-rng-drivers=` also accept `pipeline/PATH`. Give no digest: vk reads it from the
  registry. These files need no approval in `[executor] windows_media`.
- **`vk-agent share` can share images.** For example,
  `vk-agent share --to main pipeline/appliance pipeline/iso/` shares the image `appliance` and the
  files below `pipeline/iso/`. Jobs of the pipeline that receives the image run it with
  `image: pipeline/appliance`. This pipeline cannot replace the image. Images and files must be in
  the same registry, and the path of the hub's `ci-pipeline` namespace must contain `{gitlab}`,
  `{project_id}` and `{pipeline_id}`. The registry now reserves the repositories below `held/`:
  clients cannot write there.
- **`vk-agent share --to child` shares files and images with child pipelines.** Any job can do
  this, without a rule in the hub. The trigger job passes the token to the child pipeline as
  `VK_SHARE_TOKEN` in its `variables:`. Up to 16 child pipelines can receive the same share. With
  `--write pipeline/PATH/`, their jobs can also write to this directory of the parent pipeline,
  under the name `parent/PATH/`. Upgrade the hub, the relays, the artifact registry and the nodes
  first.
- **The Fleet dashboard lists each pool's nodes in a menu** that leads to their usage. A pool
  turns red when one of its nodes is unreachable or quarantined, and orange when one is
  draining, drained or full.

### Changed

- **Use `vk-agent cp`, `ls` and `rm` with `pipeline/<path>` for pipeline files.** For example,
  `vk-agent cp product.iso pipeline/iso/` uploads an ISO. `cp` can download several sources, and
  refuses two files with the same name.
  **Existing jobs must change:** `vk-agent artifact put`, `get`, `ls` and `rm` are removed, and
  `artifact seal` and `publish` now need `pipeline/<path>` for pipeline files.
  Nodes not yet upgraded do not support the new forms: upgrade all the nodes together, along with
  the CI files.
- **`vk-agent build` names its images `pipeline/NAME`** instead of `pipeline/build/NAME`. The
  old name still works, with a warning. Nodes on an earlier release cannot boot images built by
  this one: during a fleet upgrade, retry such a job once its node is upgraded.
- **`vk-agent share --to BRANCH pipeline/PATH…` replaces `vk-agent artifact handoff`.** It prints
  a token to pass to the push: `git push -o ci.variable=VK_SHARE_TOKEN=…`. Every job of the
  pipeline this push starts finds the files under the same `pipeline/PATH`. The jobs cannot
  change the files, but can publish them to a directory granted with `trust = ["promoted"]`.
  There is no export to seal and no base commit to name.
  **Existing jobs must change:** `artifact handoff` and `handoff:` paths are removed. Tickets
  already issued stop working once the registry is upgraded. Upgrade the relays, the hub, the
  artifact registry and the nodes before using `share`. You can then delete the unused
  `handoffs/` directory below the artifact store's `root`. If you go back to an earlier
  registry release, jobs can change the files their pipeline received.
- **A `share` rule replaces the `handoff` rule in the hub's `[[subject]]` tables.** For example,
  `share = { from = "integration/{target}/*", issuer = "push-commits" }` lets the job
  `push-commits` of the branch `integration/main/fix` share files with the pipeline of `main`.
  There is no `publishers` list: every job of the receiving pipeline can read the files.
  **Before upgrading the artifact registry or the nodes, remove every `handoff` rule** from
  `hub.toml` and from the stored subjects. Otherwise, once the registry or the nodes are
  upgraded, the earlier hub does not start the jobs named by these rules: they stay queued. The
  new hub does not start if `hub.toml` has a `handoff` rule. Add the `share` rules after
  upgrading the hub: an earlier hub does not start if `hub.toml` has a `share` rule.
- **`vk-agent share --to child` replaces `vk-agent artifact delegate`.** A child pipeline finds
  the shared files under `pipeline/`, so it no longer needs an export or `--read`. It writes to the
  parent pipeline under `parent/PATH` instead of `delegated:PATH`. It publishes with its own
  grants: it can no longer publish as the parent pipeline, as `--publish` allowed.
  **Existing jobs must change:** `artifact delegate` and `delegated:` paths are removed, and the
  `VK_ARTIFACT_DELEGATION` variable is ignored. A share has these limits:
  - A pipeline can have 16 live shares, instead of 64 delegations. Several child pipelines can
    receive the same share.
  - A child pipeline can receive only one share. If it used delegations from several jobs, make
    one share with a `--write` path that covers them all.
  - Only a pipeline started by a trigger job can receive the share. Manual, scheduled and API
    pipelines cannot.
  - `--ttl`, `--revoke` and `--revoke-all` have no replacement: child pipelines can write to the
    parent pipeline until the share expires, up to 3 days later.
- **The hub no longer accepts grants with `via = "delegation"`.** Give child pipelines grants of
  their own to publish, or let them write to the parent pipeline with `share --to child --write`.
  **Before upgrading the artifact registry or the nodes, remove these grants completely** from
  `hub.toml` and from the stored subjects. Do not remove only `via`: the job itself could then use
  the grant. If you leave them, the earlier hub does not start the jobs that have them once the
  registry or the nodes are upgraded: they stay queued. The new hub does not start if `hub.toml`
  has such a grant, and ignores those in stored subjects.
  Once the registry is upgraded, delegations already created stop working, and so do the URLs
  created through them with `artifact url`. You can then delete the unused `delegations/`
  directory below the artifact store's `root`.
- **A publication root can be named `handoff` or `delegated`.** These names are no longer reserved.
- **Checkouts made under umask 002 and 022 now share the build cache.** Git does not record the
  group and other write bits of a file, so they depend on the umask of the checkout. A build now
  hides these bits on the files of its context and of the contexts given with `--build-context`
  or `additional_contexts`, for `COPY`, `ADD` and `RUN --mount=type=bind`. Cache entries built
  from a checkout made under umask 022 stay valid. A file that `ADD` unpacks keeps the mode it
  has in the archive.
  **Some Dockerfiles must change:** if the image needs a group- or world-writable file from the
  context, set its mode with `--chmod`, or with `chmod` in a `RUN`. The build warns when `COPY`
  or `ADD` removes the world-writable bit of a file or directory. There is no warning if the root
  of the context is itself world-writable, or for files that a `RUN` copies from a bind mount.

### Fixed

- **`vk-agent build --as` explains why it rejects the three reserved image names**
  `tags`, `manifests` and `blobs` before contacting the registry.
- **`ADD <url>` sends `User-Agent: virtkit/<version>`.** Without this header,
  sites such as fedorapeople.org returned HTML instead of the file.
- **A build context can be a symlink to a directory.** `COPY`, `ADD` and bind mounts failed when
  the context given with `--context` was such a symlink. With `--build-context` or
  `additional_contexts`, `COPY --from=NAME . /` used the cached layer even after a file had
  changed.
- **`ADD` gives mode 0755 to the directories that an archive does not list.** An archive can
  contain the file `a/b` without listing the directory `a/`. The mode of such a directory
  depended on the umask of vk, so two hosts could build different images. Layers that are
  already in the build cache keep the modes they were built with.
- **`ADD <url>` hides credentials.** Build progress and errors omit the URL's
  user, password and query string.
- **`vk-agent ls` and `cp` say why the registry refuses a path**, instead of only
  `403 Forbidden`.
- **A build fails if it cannot read `.dockerignore`**, for example because it is not
  UTF-8. It used to copy the files it excludes. A byte order mark is accepted.
- **`vk exec` preserves trailing output** even if the client is slow or a
  signal kills the command. Guests need this release's agent.
- **A Windows build, or a bundle VM or compose service that powers itself off, now fails**
  if the host cannot save the last disk writes, for example when its disk is full.
- **`vk cp` refuses symlinks at the guest file's name in a host directory.**
  A guest sharing that directory could otherwise overwrite another host file.
- **`vk cp` removes or flags partial copies from a guest.** It tries to remove new
  host files and reports any remaining partial file as incomplete.
- **`vk snapshot` works on a VM run without `--name` or `--state-dir`.** It failed and
  deleted the only copy of the VM's disks. A snapshot that fails once the VM is ending is
  now kept.
- **Windows builds warn when they cannot read the build cache**, for example because access is
  denied. They used to rebuild its layers without saying so.
- **A CI service with `image: pipeline/NAME` keeps the image found when its job was prepared**,
  even if another job publishes that name before the service boots.
- **A build stops and says why when the build cache fails to serve its base image.** It used
  to pull the image from its own registry again.
- **CI jobs now fail early when Windows services request settings they previously ignored**,
  such as `x-virtkit.reclaim` or `x-virtkit.nested`. Remove those settings.
- Updated the packet parser behind VM networking for two flaws in functions vk does not call
  (RUSTSEC-2026-0720, RUSTSEC-2026-0721).

## [0.142.1] - 2026-12-23

### Changed

- **`vk-hub` rollouts now favor the least busy nodes.** Each wave, including the
  canary wave, can depart from the planned order to update connected nodes with
  fewer CI jobs first. Automatic updates to the target release also go to the
  node with the fewest jobs.
- **While a rollout runs, the hub favors updated nodes for new jobs** so the others
  can drain sooner. This preference excludes no node. A node awaiting its update
  ranks ahead of an updated node whose load is more than 0.25 higher.

## [0.142.0] - 2026-12-23

### Added

- **`vk exec` runs commands as root in Linux bundles with qemu-guest-agent.** It supports
  `--env`, `--dir` and `--background`.

### Changed

- **A registry batch adding a file where the same bytes already are, however they were
  cut, is a retry** instead of a conflict: the entry stays as it is, unless the batch claims
  it for its ref. An import finds such a file present.
- **New registry and `vk` local stores spread their blobs over subdirectories**, so a
  large store stays within the entries an ext4 directory holds. A store from before keeps
  its layout and is served as it is. A release up to 0.141.x finds no blob of a new store:
  upgrade every binary sharing a store first. A `vk` up to 0.141.x used afterwards on a local
  cache of this release leaves blobs outside its subdirectories: `vk gc` then says so and skips
  that cache, until it is removed for `vk` to fill again. A store whose layout is unknown or
  being changed refuses to open instead of waiting or guessing.
- **A registry or `vk` local store never moves to another directory** put at its path while
  it is open, and refuses a store directory below its root that is a symbolic link, one an
  `accounts_db` or `admin_socket` kept in the store goes through included.
- **`vk-registry serve` exits with an error when a store's path is replaced or removed**
  under it, for its supervisor to start it again on what is there now. An upload or other
  write to that store under way then is answered 503, to be retried.
- **`vk-registry migrate-layout` shards an existing store**, offline and for good, after
  every `vk-registry` and `vk` using it is upgraded and stopped; `--repair` puts back what
  a sharded store holds outside its shards. `serve` names it for an unsharded store. It
  refuses `vk`'s own local cache, which stays as it is.
- **`store_layout = "sharded-v1"` in a registry's config file** makes it refuse to serve an
  unsharded image or artifact store, and makes releases 0.43.0 to 0.141.x refuse the config.
  A registry or node using a sharded store refuses a hub update to a release older than
  0.142.0, `allow_downgrade` or not; a registry also rolls back such a release still on
  trial when it restarts with a sharded store configured.
- **Chunks `vk` pulls for lazy images are kept in subdirectories** of the pulled-chunk
  cache; those a `vk` from before pulled are read where they are, and swept with the rest.
  A node whose job or Windows chunk cache holds such subdirectories refuses a hub update
  to a release older than 0.142.0, whose lazy images would not find their chunks, and,
  restarting during a trial, rolls back such a release when any store it uses is sharded.
- **A cache of pulled chunks below which a directory is a symbolic link is refused**, by
  pulls and by cleanups, for service images and Windows layers alike; the link may still be
  the cache's root, or that of a part of the Windows cache.
- **A Windows build refuses a symbolic link in place of a cached layer, install or medium**, or
  of a file of one, as the sweep of that cache does. A part of the cache can still be a link.
- **Artifact uploads can deduplicate better between builds.** `vk-agent artifact put` cuts
  most files into smaller chunks than before, so a small change in a rebuilt file can cost
  less to upload and store. Against a registry older than this release it cuts files as
  before.
- **`vk-agent artifact put` uploads chunks in packs of about 16 MiB** to a registry that
  takes them (`POST /artifacts/pack`), instead of one request per chunk. Against an older
  registry, or one whose pack route is gone, it uploads chunk by chunk.
- **A VM on a lazy image keeps reading the cache it was started from** when another directory
  takes the cache's path meanwhile, and refuses to read its chunks through a symlink. What a
  build exports or pushes of such an image is read from that same cache.
- **The registry takes more small artifact chunk uploads at once, and gives up one that
  stalls.** It bounds the memory chunk uploads hold by their sizes rather than their number;
  an upload whose body sends nothing for 30 seconds once the registry is reading it is
  answered 408.
- **Lazy images read their chunks from a local store whose blobs are sharded** into
  subdirectories, as from a store from before; a store sharded under a running VM stays
  readable. A lazy image naming a chunk layout this release does not know is refused instead
  of read as another.
- **Guests that boot their own init or entrypoint use their own login profiles.** By default,
  vk no longer restores unset image or run variables, merges the image `PATH` or restores the
  SSH session's `PATH` at login. Set `x-virtkit.login_env: all` or `vk run --login-env all` to
  keep the previous behaviour, or list the variables to restore. `vk exec` and guests using
  the default init are unchanged.
- Update the guest kernel to Linux 6.18.71 LTS.

### Fixed

- **A `vk-registry join --replace` during an update's trial decides that update only once it
  is done.** Meanwhile the hub could have the release confirmed, or the update failed with
  the deadline to reach the hub dropped, though a failed `join` puts the enrollment back.
  Now the release waits, and is confirmed if its enrollment is back; it serves on past its
  deadline, not installed, if the enrollment was replaced or removed. An update a restart
  interrupted there no longer has the registry refuse every other one.
- **A `vk-registry join` or `leave` waits for another under way.** Of two `join --replace` at
  once, the second could report success for an enrollment lost once the hub refused the first.
- **A registry started while `join --replace` runs waits for it, 40 seconds at most**, before
  it serves. It served without what the hub had last asked for: an upload it took then could
  not be found later.
- **`vk-registry accounts` never makes an accounts database.** Run as a registry starting for
  the first time after an upgrade moved it, it could make an empty one in its place and list
  no users.
- **`vk-registry join --replace` says to restart `serve`**, which keeps to its previous hub until
  then, instead of that it reports to the new one within a minute.
- **`vk-registry gc` caps the flat stores as the hub of the store it sweeps asked**, also when
  another store took its path as it started.
- **Sweeping the Windows cache keeps the chunks every scope's layers read** when the
  `registry` links of several scopes lead to one directory. The sweep of one took those only
  another's layers read.
- **A Windows cache with many idle entries is swept under a low limit on open files.** The
  sweep ran out of descriptors and removed nothing, each time.
- **A `local/` image kept in one of `vk`'s own caches stays while it is used**, also when `[local]
  dir` names that cache through a link. A cleanup could remove it under the VM.
- **`vk gc` cleans the chunks of the image cache whose images it cleaned**, also when another
  directory takes the cache's place meanwhile.
- **A service of `vk run` started again after its image's cache was replaced is refused**
  instead of booted from what is there now with the settings of the image it had.
- **A failed or killed pull of a `virtkit/` image no longer keeps its disk space.** What it had
  pulled stayed until the same image was pulled again. The cleanups, `vk gc` included, now take
  it as they do other images'.
- **Linux disks boot through the paravirtual BIOS.** This fixes an early boot hang with
  kernels such as Debian 12's in bundles with `"firmware": "bios"`.
- **Windows builds fail if the host kills the VM during shutdown.** For example, if the host
  runs out of memory, vk leaves the potentially incomplete step out of the cache.
- **The guest agent takes commands over vsock only from the host.** Guests using their own
  kernel could load `vsock_loopback`, letting local users run commands as root through the agent.
- **`vk export iso` keeps files executable.** Rock Ridge modes made every file read-only data, so
  a guest could not run a program from the ISO.
- **Low guest memory no longer causes `/sbin/init` or a shell to run instead of the
  service.** A guest with too little memory to unpack its boot archive could lose the
  boot config containing the service's command, environment and user.
- **The guest agent's SSH server fixes denial-of-service vulnerabilities.** Unauthenticated
  clients could exhaust its CPU with repeated key exchanges or costly finite-field
  Diffie-Hellman groups. The server no longer offers groups 15 to 18, so only
  clients restricted to them lose access. A limit of 1024 simultaneous channels per
  connection prevents unbounded memory growth from opening channels.

## [0.141.2] - 2026-12-23

### Fixed

- **A registry import labels a file too large for one file object as an index.** It
  labelled it a manifest, so the tree misdescribed the file, and an import racing a job that
  published the same file meanwhile reported a conflict.
- **An artifact chunk upload the registry acknowledged survives a power cut**, also when
  it was a retry or renewed an expired upload. A power cut could lose it.
- **A build restores a cached stage pushed to a registry whose store it reads directly.**
  The stage's chunks were taken for other than the zstd frames they are, and the VM on it
  failed to read its disk.
- **A build whose local cache is replaced or emptied while it runs caches no broken stage.**
  The stages it cached after that named chunks only the old cache had, and failed to restore.
- **A damaged lazy image is refused with an error** instead of ending `vk` with a panic or
  an attempt to allocate more memory than there is. One whose chunks overlap is refused too,
  before any of it is written.
- **Sweeping the Windows cache removes no layer when it cannot read what a layer it keeps
  stands on.** A read error on a disk passed for a disk standing on none.
- **A `vk gc` during a build's last cache pushes, also one in the background, no longer
  takes chunks they read.** The push then failed, and its stage was not cached.
- **Cleaning up pulled images keeps every chunk when an image's chunk list cannot be read**,
  and says so, instead of removing chunks that image may still need.
- **`image_cache_idle_secs = 0` no longer evicts an image as soon as it is pulled**, which
  failed the job or run that pulled it. A resolved image is referenced before any sweep can
  take it.
- **Windows builds in containers sharing one cache each make a layer apart.** Two at one layer
  whose processes had the same number shared a directory, and could cache the layer without
  its disk.
- **A Windows build that fails to finish an install no longer removes it from under the cached
  layers made on it.** Of two builds of one install at once, the one that failed could leave
  the other's layers without their disk.
- **A cached Windows install whose disk is missing or damaged is removed by the build that
  finds it**, unless cached layers stand on it. That build fails, and the next one installs
  Windows again. Every build failed on it.
- **A sweep of the Windows cache no longer takes layers a `vk run` VM stands on.** On a host
  running CI too, layers idle for `windows_cache_idle_secs` were reclaimed under the running VM,
  which then failed to read its disk or to boot again.
- **Cleaning up after a job never removes a Windows cache made since** under the name of the
  job's own.
- **`vk-registry` and `vk-gitlab` never take a release their hub sent for the installed
  binary**, also when `join --replace` moved the enrollment that release came with to another
  place. The next update would then have replaced that release instead of the installed binary.
- **A `vk-registry join --replace` no longer moves aside an enrollment another one made since
  it started.** The other could report success for an enrollment the registry would not use.
- **A registry started while `join --replace` runs finds its enrollment afterwards** when it
  is still kept inside the default store. It stayed without its hub until restarted.
- **Two pulls or builds of one image wait for each other also when they reach the cache by
  two paths**, such as a symlinked state directory. One could remove the image the other had
  just finished. While a `vk` up to 0.141.1 still pulls into the same cache, give both its
  absolute path, through no symlink: by another they do not wait for each other.
- **Two stages of a Dockerfile with one name stay apart**, be it given twice or `stage0`
  where the first stage has none. A `COPY --from` of one could read the other's files, and
  what it built was cached: such stages, and what is made from them, are built again.
- **sccache 0.22 starts on a cache reached through the guest's registry proxy.** The proxy
  dropped the length of what it answered, which this sccache requires: its server failed to
  start once the cache held anything.

## [0.141.1] - 2026-12-22

### Fixed

- **A VM no longer fills the disk with logs if its network process dies.** Guest traffic
  could trigger a loop that logged tens of gigabytes in minutes. The error is now
  logged once and the guest's traffic is dropped.
- **Fleet nodes reclaim their idle Windows build cache without waiting for another Windows
  build.** Nodes remove layers, installs, media and failed builds' logs after `[executor]
  windows_cache_idle_secs` of inactivity (7 days by default). This includes layers built with
  `vk build` as the node's user. Rebuild bundles that lose their layers, or raise the limit
  to keep them longer. For jobs that run less often, raise the limit or cache their layers
  in a registry to avoid reinstalling Windows on every run.

## [0.141.0] - 2026-12-22

### Added

- **Name a compose project without a primary VM.** `vk run --compose FILE --name NAME`
  (or `--detach`) starts just the services. List, stop or start the project as `NAME` or a
  single service as `NAME/SERVICE`. With `--name` or `--state-dir`, the run has its own
  persistent roots and overlays. With `--detach` alone, they stay in `.virtkit/` beside the
  compose file, where the project's next run finds them. No project needs a placeholder
  VM to be remembered.
- **Compose services can keep a machine across restarts.** Set `x-virtkit: { machine: true }`
  on a service whose `image:` is a UEFI or BIOS bundle. A Home Assistant OS appliance or
  Windows desktop keeps its disks and identity, can use USB devices and a tap network, and
  can start, stop and restart independently.
- **`vk exec` reports when qemu-ga identifies a non-Windows bundle guest** and skips the
  Windows commands.
- **`vk console NAME/SERVICE`** attaches to the serial console of a compose service that boots
  a UEFI or BIOS bundle.
- **Compose named volumes.** A compose file's top-level `volumes:` declares volumes its
  services mount as `name:/path`, one service at a time. On first use, vk copies the image
  directory into a new disk sized with `x-virtkit: { size: 20G }`. `name:` shares a host
  volume across projects. `external: true` requires an existing host volume.
  With `--name`, `--state-dir` or a detached primary VM, a run keeps its own project
  volumes, and `vk delete` removes them when it removes the state directory. Otherwise
  they stay in `.virtkit/` beside the compose file.
- **Windows guests can return unused memory to the host.** With `"balloon": true` and
  virtio-win's balloon driver, opt in with `"reclaim": "auto"` in `vm.json`,
  `vk run --reclaim auto` or `x-virtkit.reclaim`. The guest keeps a reserve based on its RAM
  and gets memory back when it runs low. It needs a pagefile that can grow, or large
  allocations fail while the balloon is inflated, and gets memory back slowly if the host is
  itself a VM. A `reclaim` other than `off` that you already set in one of these places opts in
  too. By default such guests keep their RAM, as before, and `[executor.vm] reclaim` does not
  opt CI services in.
- **`vk build` can now warm the cache for a single target.** Omit `--out`, `--disk`
  and `--tag` to cache steps for a later `vk build` or `vk run -f`, as with multiple
  targets. With the cache set to `none`, all builds require an output, including
  multi-target and `--compose` builds.

### Changed

- **`vk run` no longer wraps an image's command in a shell.** For shell builtins, use
  `-- sh -c 'exit 3'` instead of `-- exit 3`. Without an entrypoint, `-- 'exit 3'` also
  works. Entrypoint scripts need a `#!` line. If the program or working directory is
  missing, `vk run` reports the guest's startup error and names any missing directory.
- **A relative `WORKDIR` is resolved from the previous one**, or from the base image's, as
  `docker build` does: `WORKDIR /a` then `WORKDIR b` is now `/a/b`, where `vk build` used
  `/b`. Write an absolute path if a Dockerfile relied on that.
- **An exec-form `RUN` no longer needs a shell.** As in Docker, `vk build` starts
  `RUN ["program", "arg"]` directly, with `ENV` and `ARG` in its environment, as `USER`
  in `WORKDIR`. It works in `FROM scratch` and distroless stages. No shell splits or
  expands the arguments: use `["sh", "-c", "…"]` for `$VAR` and globs. A program that
  cannot start fails the step with the guest's reason. Stages with an exec-form `RUN`
  rebuild once.
- **`vk build` honours Dockerfile quotes, escapes and `# escape=`.** This applies to
  `ENV`, `LABEL`, `ARG` defaults, `WORKDIR`, `USER`, `COPY`/`ADD` paths and `EXPOSE`.
  `ENV X="a \"b\""` sets `a "b"`. Single quotes keep `$` literal. By default, an unquoted
  `\` escapes the next character, so `C:\tools` becomes `C:tools`. Without `# escape=`,
  Windows builds reject an unquoted `\` in `ENV`, `WORKDIR` and `COPY` unless it escapes
  a quote, `$`, whitespace or another `\`. Start the file with ``# escape=` `` or write `/`.
  `ENV` and `LABEL` now accept `NAME value`. `--build-arg` skips the matching `ARG` default. A
  malformed `ENV` or `LABEL`, an unterminated quote or `${` fails the build. Stages whose
  values change rebuild once.
- **Small guests use less RAM for virtio-fs DAX windows.** Two default windows took 256
  MiB from a 512M service and kept a 256M guest from booting. Default windows now split
  at most four times the guest's RAM. A size set with `--dax`, `x-virtkit.dax` or
  `[executor.vm] dax` is honoured up to 16 times the RAM in total; `vk` warns when it
  reduces it or lowers a file-size floor. If a window would shrink below 64M, the share
  runs without DAX. Rereading a file larger than its window is slow: a 1G guest with one
  share now has a 4G window instead of 8G. `--dax 8G` restores the former size.
- **`${state}/volumes` is reserved for compose named volumes.** Move `[dev.mounts]` sources
  and custom disks out of it.
- **`ARG A=1 B=2` declares both variables**, as `docker build` does, even before the first
  `FROM`. Previously `A` took the value `1 B=2`. Quote defaults containing spaces
  (`ARG A="x y"`) or escape the spaces.
- Update the guest kernel to Linux 6.18.70 LTS.

### Fixed

- **A guest can no longer crash its VM's `vk` process with a virtio queue outside its
  memory.** The device now stays failed until the guest resets it.
- **`vk build` creates `WORKDIR` directories and missing parents**, as `docker build`
  does. The active `USER` owns new directories. `vk run` can start the image's command
  there even if no later instruction uses the directory. A directory under `/tmp`, `/run`
  or `/dev` is not kept in the image: the build and the run each mount their own there.
  The image records the path with `.` and `..` resolved. Stages with a `WORKDIR` get a new
  hash and rebuild once.
- **A `RUN --mount` no longer removes an empty directory of the image it was mounted
  over** once the step ends. Only a mount target the build itself created is removed.
  Layers that an older `vk` cached for a shell-form `RUN --mount` still lack the directory.
  To rebuild them, change the `RUN` or an earlier instruction of its stage.
- **`vk run` supports images without a shell**, including `FROM scratch` and distroless
  images. Like `docker run`, it runs the entrypoint with CMD or trailing arguments
  directly in the image's environment. Without an entrypoint, a multi-argument trailing
  command runs directly and a single argument runs as a shell one-liner. With no
  command, the boot-info probe still needs a shell.
- **`vk run` no longer retries indefinitely** when a command repeatedly loses its guest
  shortly after startup.
- **The guest logs `RUN` environment entries by name only.** `vk build` no longer
  puts `ENV` and `ARG` exports in the logged command. A shell-form `RUN` starts
  `/bin/sh` regardless of `PATH` and accepts names the shell reserves or cannot
  export. Invalid environment names and values fail the build before the step runs.
- **Images without `/etc`, such as `FROM scratch` ones, have DNS** and a `localhost` entry
  in `vk run` and in `RUN` steps.
- **`vk` now tries to clean up cached images after you shorten a stage.** If the last
  remaining step was cached midway through a longer stage, `vk` tries to remove
  `/.virtkit-ephemeral` and the empty `/proc`, `/sys`, `/dev`, `/run` and `/tmp` directories
  it created for the build.
- **A built image no longer ships the `/etc/hosts` and `/etc/resolv.conf` that `vk` writes
  for its `RUN` steps.** As in Docker, it keeps the base image's or has none. It also keeps
  what a `RUN` writes to them, including any of `vk`'s own lines the `RUN` changed. Layers
  that an older `vk` cached still hold `vk`'s files until they are rebuilt.
- **Empty `disk` volumes inherit the files, owner and mode of the image directory they
  cover**, like new Docker volumes. Non-root processes keep the write access those
  permissions allow. A copy error, such as a full disk, aborts boot. If the disk is
  empty or the copy is marked incomplete, the next boot
  retries failed or interrupted copies.
- **Concurrent runs can safely create the same `disk` volume.** A power loss
  during creation no longer leaves an unmountable disk. `vk` rejects `size=0`
  and guest paths containing commas or whitespace for `disk` volumes.
- **`vk publish ensure --service` names the service if its agent fails to respond.**
  Previously, the error said no VM answered for the run.
- **Non-root image users can write to directory binds and `--workdir`.** With rootless
  `vk`, the run user of a service or `vk run` (`user:`, else the image's `USER`) sees
  the host user's files as its own and creates files as the user running `vk`.
- **A `disk` volume is mounted by one guest at a time.** A VM or service naming a `disk`
  volume another guest has mounted fails to start until that guest's VM exits (on SMB, and on
  filesystems without locks, `vk` only warns that it cannot lock the disk), instead of
  corrupting the volume's filesystem.
- **Compose runs refuse to start with a persistent root or overlay locked by another guest**
  to prevent disk corruption. If locking is unavailable, `vk` warns and continues.
- **`vk list` shows a Windows compose service's boot memory.** With no memory setting in
  the compose file, it uses the bundle's setting or 4G instead of assuming 1G.
- **Registry gc keeps an expired tag, its manifest and its layers** if a pull uses the
  tag before gc makes its final check for removal.
- **`vk-registry serve` keeps a configured `accounts_db` in the default store.** Starting
  with 0.117.0, `serve` could move the store's `accounts` or `hub` directory to
  `$XDG_DATA_HOME/virtkit/registry-server` (normally `~/.local/share/virtkit/registry-server`)
  and start with an empty database. `serve` reports any other database at the same relative
  path there. To recover the original, stop the server and set aside the database at
  `accounts_db`. Only that database holds accounts created since the move. Move everything
  in `registry-server/accounts` or `registry-server/hub` back to the matching directory in
  the store, then remove the empty source directory.
- **UEFI guests no longer hang with a blank console** when `vk` was built without
  firmware and `VIRTKIT_UEFI_FIRMWARE` supplies it.
- **`vk run --detach`** reports whether it started a VM or just compose services.
- **`vk stop` and run teardown now stop unresponsive VMs.** A guest could keep running
  for a minute alongside its replacement on the same disk. CI service VMs now stop with
  their job.
- **A compose primary with `persist_root` or an `overlay,persist` volume** is asked to power
  off when its run ends, as one with a disk volume is.
- **`vk node run` now locks the new state directory when `vk node join --replace` moves
  the old one aside.** Previously, another node or `join --replace` could use the same
  state concurrently. Startup retries until it gets the lock and fails if the lock
  stays busy for about ten seconds.
- **Windows build cache cleanup warns and skips a cache if it cannot list its layers,
  settled bases or installs.** A dangling link to an unmounted disk can hide a layer
  that still needs a base that looks idle.
- **A Windows build or job fails if it cannot identify the cache entries its disk depends
  on**, instead of leaving that disk's base for a cleanup to remove.
- **`vk-registry join --replace` keeps pending updates out of the new enrollment’s state.**
  The new enrollment could previously retry or roll back the old update. The update now
  fails. The registry reports the failure if the original hub link is still open.
  Restart `serve` to use the new enrollment. Until then the original link keeps reporting
  to its hub and refuses further updates.
- **`vk stop NAME/SERVICE` explains why it killed a guest**. It distinguishes an
  unreachable agent, common during boot, from a guest that took too long to power off.
- **vk rejects guests with too little memory before they time out** and reports the
  minimum for vk's kernel, about 50M with the release agent. Other kernels may need less,
  so vk only warns.
- **A second Ctrl-C skips the wait for compose guests to power off**, up to three minutes
  for Windows or other bundle guests that ignore the power button. During service startup,
  it also stops VMs that could previously outlive the run.
- **Ctrl-C gives guests time to save pending writes.** If any guest keeps a named volume,
  another writable disk or a persistent root, foreground `vk run` shuts down the services
  and any persistent primary. Compose runs without a primary always shut down their services.
  A persistent primary still booting gets three seconds to answer. After the command exits,
  the first Ctrl-C only reports shutdown.
- **Stopping a run cancels service builds**, including those requested by `vk start NAME/SERVICE`.
  The run waits up to five seconds for a build still pulling its base image or waiting for
  another run to build the same image.
- **Build progress shows exec-form `RUN` as a JSON array** so arguments containing spaces
  stay distinct.

## [0.140.1] - 2026-12-21

### Fixed

- **`vk-hub update` now waits up to 10 minutes for the hub to stage a release**, as
  `vk-hub release add` does. On slow disks the command could time out after 30 seconds
  with "reading the admin reply: Resource temporarily unavailable" while the update
  continued.

## [0.140.0] - 2026-12-20

### Added

- **`vk clean` can remove runs in your own `--state-dir`.** For runs that `vk delete`
  only forgets, the table numbers those at rest with only a recipe and other recognized
  run files. Deletion discards disk changes and a UEFI bundle's machine and identity.
  Running the original command or script creates the VM
  afresh. A directory holding anything else is listed as `kept:` with the file that keeps
  it. `vk delete` still only forgets these runs.
- **`vk clean --regenerable [--older-than 7d] [--yes]`** skips the table and removes
  runs at rest that the original command can recreate. It keeps UEFI bundles' machines.
  Use `--yes` to run it unattended from a timer.
- **`FROM winiso:` adds partial support for `--edition="Windows Server 2003"`.** Use
  `--product-key` and virtio-win 0.1.141 for `--drivers`. Only text-mode setup is known to
  complete. Server 2003 lacks the PowerShell required for build steps, `vk exec` and
  `vk run` with a tap or as a compose service. These VMs cannot take snapshots
  ([details](docs/windows.md#windows-server-2003-partial)).

### Changed

- **Windows Setup reads ISO images faster.** Windows Server 2008 R2 installs in about
  17 minutes instead of 21.
- **Registry gc uses about a tenth as much memory on large stores without a size cap.**
  With 4 million blobs, a quarter unreferenced, peak memory fell from 1.2 GiB to 107 MiB.

## [0.139.0] - 2026-12-18

### Added

- **A UEFI bundle can be its own machine.** With `"persistent": true` in its `vm.json`,
  `vk run` writes the bundle's disks themselves instead of copy-on-write overlays beside the
  run, so they stay as compact as the guest keeps them and a guest's trims give the space back.
  A second run of the bundle is refused while one runs. Overlays a `--state-dir` run kept
  from before are merged into the disks at the next start.
- **A bundle can boot through a paravirtual BIOS.** `"firmware": "bios"` in its `vm.json`
  boots the first disk's MBR, for `vk run`, compose services and `vk snapshot`. Such a
  bundle has no UEFI variable store, Secure Boot or TPM, and `vm.json` refuses them.
- **`FROM winiso:` installs Windows Server 2008 R2.** Pass `--edition`, virtio-win 0.1.208
  as `--drivers` and 0.1.141 as `--serial-rng-drivers`. The paravirtual BIOS switches off
  when Windows takes over the disk or CD drive. `RUN`, `vk run` and `vk exec` support
  PowerShell 2.0.
- **`vk pause` and `vk resume` now cover Linux VMs and compose services.** Both commands
  act on a registered run's primary VM and all its running services. `vk pause NAME/SERVICE`
  pauses one service. A paused VM can now shut down or reboot cleanly without a manual
  `vk resume`. `vk snapshot` still requires a Windows bundle VM.

### Fixed

- **Trimming a guest's qcow2 disk gives the space back to the host.** The clusters a guest
  discards (`fstrim`, a filesystem mounted with `discard`) leave the image file instead of
  staying allocated in it.
- **Starting a fourth virtio device no longer freezes guests that use line interrupts.**
  The device shared the real-time clock's interrupt, stopping the guest's clock.

## [0.138.0] - 2026-12-17

### Added

- **Route publications by ref, job name and pipeline source.** In a `[[subject]]`,
  the first matching `[[subject.route]]` sets the grants and handoff rule. For
  example, skip integration branches, publish schedules under `scheduled/`, give
  named branches their own directories and use `others/` for the rest.
  A handoff route can omit `protected = true`. Redemption still requires a
  protected branch. Subjects and routes use the source from GitLab's API because
  a pipeline variable can override `CI_PIPELINE_SOURCE`. Test a source with
  `vk-hub subjects explain --source`. Jobs can read their grants in
  `VK_PUBLISH_DIRS` and the source in `VK_PIPELINE_SOURCE`.
  See [docs/registry-hub.md](docs/registry-hub.md#tokens).

### Changed

- **Filter directory subjects by ref or job name on unprotected refs.**
  With `ref_type = "branch"`, an exact name matches one branch and
  `ci-iso/{branch}/` preserves its name in the path. GitLab controls who can
  push to the branch. Set `protected = true` to require a protected ref.
  Handoffs still require named, protected target branches.
  See [docs/registry-hub.md](docs/registry-hub.md#tokens).

## [0.137.0] - 2026-12-17

### Added

- **Manage directory subjects without restarting the hub.** `vk-hub subjects`
  saves named `[[subject]]` tables in the hub database. The hub audits changes
  and applies stored subjects after those in `hub.toml`. Use `explain` to
  preview a job's directory grants.
  In **Storage → Directory subjects**, you can also view subjects and test a job.
  Operators can add, edit and remove stored subjects there.
  See [docs/registry-hub.md](docs/registry-hub.md#tokens).

## [0.136.2] - 2026-12-16

### Added

- **`/public/` and the distribution listener's `/` list the publication roots.** The
  index names the roots visible to the host that the request can read, in HTML or JSON.
  Key roots appear only for a credential that reads the whole root. Previously both paths returned 404. See
  [docs/artifact-distribution.md](docs/artifact-distribution.md#on-the-registrys-listener).

## [0.136.1] - 2026-12-16

### Added

- **Serve publication roots under `/public/` on the registry's own listener.**
  Set `public = true` in `[dist]` to reuse the registry's address and certificate.
  Anyone can read anonymous roots. Key roots accept a signed-in session, an API key
  with read access to `publish/<root>[/<top>]` or the shared secret. In accounts mode,
  browsers can sign in and return to the requested path. Distribution keys still
  work only on the distribution listener.
  You can set `public` alone in `[dist]`. Older releases reject it. See
  [docs/artifact-distribution.md](docs/artifact-distribution.md#on-the-registrys-listener).

## [0.136.0] - 2026-12-16

### Added

- **Keep existing file server URLs with `[[dist.alias]]`.** For example, `from = "java"`
  and `to = "tools/java"` serve `/tools/java/<path>` at `/java/<path>`. The target's
  host, access and key rules apply. Older releases reject this table. See
  [docs/artifact-distribution.md](docs/artifact-distribution.md#aliases).
- **`vk-registry artifact-import` adds a directory of the registry's host to a publication
  root.** With `[artifacts] import_from` naming the directories it may read, the running
  registry imports one into `<root>:<top>/[<path>/]`, through a socket in its artifact root
  only its own user and root reach. Existing entries stay intact. Listings mark imports
  as `source: legacy` and show the job if an identity mapping matches. The registry checks
  adjacent checksum files by default. Use `--report` for per-path results. Enabling
  `import_from` requires a restart. Registries running as root refuse imports.
  See [docs/artifact-import.md](docs/artifact-import.md).
- **`vk-hub gitlabs list` shows each GitLab instance's enrollment ID.** Re-enrolling under the
  same name or URL assigns a fresh ID.
- **The hub's `[[subject]]` tables configure publication grants.** Operators can grant them by
  instance and project, filter by ref kind, protection, ref or job name, and choose paths by
  product or branch; a path that cannot name a stored directory grants nothing. Granted jobs
  wait for a compatible node that reaches the registry serving pipeline artifacts.
- **Pipelines can publish exactly what they built.** A job can seal a directory as an
  immutable export. Later jobs read and publish `export:<id>/<path>` even if the space
  changes. Exports count against the pipeline's quota until they expire, after 3 days by
  default or up to 30 on protected refs. Grants with `trust` accept only sealed content.
  With `protected`, the sealing job must run on a protected ref. Let live exports
  expire before rolling the
  registry back: an earlier release counts none in a quota.
- **`vk-agent artifact` can seal, publish and hand off a pipeline's output.** `seal`
  prints the export ID. `publish <dir> add|replace|link|remove …` updates a granted directory
  in one batch from `export:<id>/<path>`, the space, a delegated path or `handoff:<path>`.
  `url` prints a capability URL path for machines without tokens. `handoff export:<id> --base <sha>`
  prints a ticket to pass to the target pipeline in `VK_HANDOFF`. `delegate --read export:<id>`
  lets child pipelines read the export. `ls` and `get` accept `export:` and `handoff:` paths.
  If the registry's reply is lost, `seal`, `url` and `handoff` fail without retrying.
  Upgrade the nodes and artifact registry before using these commands.
- **An integration branch can hand what it built to the protected branch it pushes to.**
  The designated job passes a ticket for its pipeline's sealed export with the push.
  A publisher in the pipeline that push starts can use `handoff:<path>` in directories
  with `trust = ["promoted"]`. The push must match the ticket's base and commit.
  Only the first pipeline to redeem the ticket can reuse it.
- **The hub's `[[subject]]` tables state handoff rules.** A subject of protected branches
  names the source refs (`from`, with `{target}` for the target branch), the job that
  issues tickets (`issuer`) and the target jobs that redeem them (`publishers`). Each
  job's token tells the artifact registry what the job may do. Jobs wait for a node
  and registry with handoff support. Upgrade the artifact registry and nodes first,
  then the hub, before adding rules.
- **A job can hand a machine with no token a URL to an artifact directory.** The URL serves
  files from an export or published directory the job can read, as they stood when it
  created the URL. Links stay within the directory. Access lasts up to 24 hours while
  the source and any required delegation remain valid. The minting pipeline or an
  operator with a maintenance key can revoke the URL.
- **Child pipelines can read and publish their parent's exports.** A delegation may name
  exports for children to read. Read-only delegations can outlive the parent's space,
  up to the last export's expiry. Children can publish from these exports or from the
  delegated path in the parent's space (`delegated:<path>`). In roots outside the
  delegation's publication list, the registry now accepts batches under the child's
  own grants, pipeline identity and order.
- **Child pipelines can write into their parent's artifact space.** A job runs
  `vk-agent artifact delegate --write <path>` and passes the handle it prints to a child
  pipeline as `VK_ARTIFACT_DELEGATION`; the child's jobs then read and write
  `delegated:<path>`. What they add is the parent pipeline's, in its space and quota and with
  its order, while what they upload is charged to their own pipeline, as any upload is.
  `--publish` hands over publication directories within the job's grants, those granted
  `via = "delegation"` included; `--ttl` shortens a delegation's life, `--revoke` and
  `--revoke-all` end it. Only other pipelines on the parent's project, ref and commit can
  use a handle. Upgrade the artifact registry and the nodes first: a job granted a directory
  `via = "delegation"` waits for them, and any other job using these commands fails on an
  older node. A publication root can no longer be named `file`, `space`, `export`,
  `delegated` or `handoff`. The registry rejects these names in `[[publish.root]]`.
  The hub rejects `[[subject]]` grants that use them as roots, directly or through
  `{product}`. Rename affected roots before upgrading.
- **A fleet keeps its pipeline artifacts in one registry.** The hub's `[artifacts] registry`
  names it, and jobs reach it whichever registry their node uses for images. Unset,
  the hub keeps to the first registry it found alone serving pipeline artifacts; with
  several, name one, as granted jobs wait otherwise. Nodes of an earlier release reach it only
  where it is their own registry. Remove `[artifacts]` from the hub's config before
  downgrading the hub.
- **Registry operators can serve publication roots read-only to apt, wget or a browser.**
  `[dist]` opens an HTTPS listener and, for anonymous roots with `http = true`, a plain HTTP
  one, with their own connection caps and host names (`hosts`). A root is `access = "key"` by
  default: it is read with a distribution key from `vk-registry dist-key` that names it,
  listed in the `[dist] keys` file, which is read again every few seconds. Files are served
  with ranges and `ETag` revalidation, links resolved inside their directory. Directories
  are listed as HTML pages scrapers read, or as JSON with sizes, digests and who published
  each file from which ref; `/<root>/` lists its top directories. A tree replaced within the
  last day stays readable under `/<root>/<top>/@sha256:<tree>/`, every answer naming its
  tree in `x-vk-tree`, and a directory tells the tree a ref's last publication made current.
  Both listeners support range requests on capability URLs. On the registry's listener, an
  encoded dot segment or slash in their path now returns 400. The HTTPS distribution
  listener also lists directories. With `[dist] url`, `vk-agent artifact url` prints the
  listener's URL. `examples/apt/apt-retry.sh` reruns apt once when a repository is replaced
  mid-run. See
  [docs/artifact-distribution.md](docs/artifact-distribution.md). Remove `[dist]`, `access`
  and `http` before downgrading.
- **Registry operators can give pipeline artifacts a separate, size-limited store.**
  `[artifacts]` names its root and cap, and registry gc collects it alongside images;
  `install-service --system` lets the service write it. Remove it and every
  `[[publish.root]]` before downgrading.
- **Placed jobs share and publish pipeline artifacts through the registry API.** They can stage
  chunks, complete files, read their pipeline's space and granted paths, and batch adds,
  replacements, links and removals, optionally against the directory version they read.
  Batches apply in full unless a newer pipeline last set an ordered path the batch replaces
  or links. Such a stale batch runs only its adds, which can still claim existing entries.
  In an atomic top directory it changes nothing. A pipeline can change only its own entries
  outside paths the root
  makes mutable, and a branch keeps the directories its grants resolved to. A job's guest
  reaches them through its registry proxy, and `VK_ARTIFACTS` names its pipeline's space.
- **Registry operators name the publication roots that take writes.** Each `[[publish.root]]`
  says which paths any writer may change, which change only in pipeline order, which are
  created once, and which top directories change whole.
- **Registry operators can prune published artifacts with maintenance keys.** These keys can
  read publication directories and remove non-empty directories, ordered paths and create-once
  versions.
- **Pipeline artifacts support storage quotas.** Operators can limit bytes and entries per
  pipeline, project, publication directory and subdirectory. Publication quotas include
  retained history.
- **CI jobs can share pipeline artifacts with `vk-agent artifact`.** Jobs can upload,
  download, list and remove files in the space named by `VK_ARTIFACTS`. Uploads reuse
  recently staged chunks and chunks from readable files or directories named with `--base`.
  Downloads verify each file's SHA-256.
- **Artifact uploads can reuse the chunks of readable files and directories.** A job names
  bases, such as the last published build, and uploads only the chunks they lack. Revoked
  files contribute none.
- **Registry operators can revoke a leaked artifact by SHA-256.** Revocation withdraws the file
  from current and retained directory versions while keeping other files available.

## [0.135.0] - 2026-12-16

### Added

- **`vk run --usb DEVICE` passes a host USB device to the guest.** The guest drives a
  Zigbee stick, a USB-serial adapter or a Bluetooth dongle with its own driver, on an xHCI
  controller; the host needs no driver for it. Name the device by ID (`10c4:ea60`), port
  path (`1-2`) or bus and address (`1/4`); compose services use `x-virtkit.usb` and UEFI
  bundles a `"usb"` list in `vm.json`. vk's own kernel drives CP210x, FTDI, CH341, PL2303
  and CDC-ACM devices; for others, boot a kernel with the driver (an image's own, a kernel
  file, a boot disk or a UEFI bundle). Isochronous devices (audio, video) are not supported.

- **Guests can partition, encrypt and install to disks or open existing installations
  without `--kernel image`.** vk's kernel supports `cryptsetup` (LUKS2), `lvm`, `mdadm`
  and `qemu-nbd`. It loads the device mapper, MD RAID, btrfs, FAT, ISO 9660, UDF and
  squashfs on demand. For NBD, run `/dev/vk-modprobe nbd` before `qemu-nbd`.

- **A Linux UEFI bundle gives its idle memory back with `"balloon": true` in `vm.json`.**
  The machine gets a virtio-balloon with free-page reporting, and a guest that runs qemu-ga
  (with `guest-exec` and `guest-file-*` allowed) also has its idle file cache trimmed as
  vk's own guests do: `vk` writes its vk-agent to a tmpfs of the guest and starts the trimmer
  there, again after each reboot. `"reclaim"` in `vm.json`, `vk run --reclaim` and
  `x-virtkit.reclaim` set the policy. Snapshots keep that policy. Use `off` for the
  balloon alone. Windows guests and bundles without the setting are unchanged.

### Changed

- **vk's guest kernel loads features on first use.** WireGuard, the bridge, veth, macvlan
  and macvtap, TUN/TAP, packet sockets, connection tracking and NAT, nf_tables,
  iptables tables, matches and targets, arptables, conntrack's netlink interface and
  FTP helper, NFLOG, NFQUEUE, some tc qdiscs and classifiers, erofs, autofs, binfmt_misc,
  the crypto API's AES-NI ciphers and `AF_ALG` now load as modules. No configuration is
  needed. First use takes a few extra milliseconds. The `nf_conntrack` sysctls appear
  only after connection tracking loads. KVM loads at boot in a `--nested` guest.
  Outside `vk build`, vk normally mounts the modules at `/lib/modules/$(uname -r)` for
  the image's `modprobe` and udev. The kernel is smaller, and guests still cannot load
  their own code into it.
- **vk now rejects the kernel arguments `loadpin.enforce` and `loadpin.exclude`.**
  vk reserves these settings so its kernel can use LoadPin to load only its own modules.
  Compose's `x-virtkit.kernel_args` and the CLI's `--kernel-arg` still come last, in that order.

### Fixed

- **`vk list` and the NAS package exclude mapped file cache from VM memory usage.**
  Reading large files through a shared folder could make a VM appear to use more
  memory than it was assigned.
- **vk no longer prints "still waiting for Windows" for non-Windows UEFI guests on DHCP
  taps.** The message could repeat for minutes. vk resets the tap address only if the
  guest agent reports Windows.
- **Walking a shared directory under a low file descriptor limit could fail even when
  the guest could free cached files.** The VMM now closes finished agent connections
  promptly so it can keep asking the guest to free those files.
- **The hub's Egress page keeps each view's count in sync with its rows** when a job
  reports or an operator acknowledges a row during a refresh.
- **The hub returns 413 when an enrollment request declares a body over the size limit.**
  Slow uploads could previously time out with 408.

## [0.134.0] - 2026-12-16

### Changed

- **Guest transfers are faster.** This includes ports published by `vk publish` or
  `vk run`, `vk exec` input and output, build `RUN` steps, and job caches and artifacts.
  VMs started by older versions of `vk` still work with the existing transfer format.

### Fixed

- **Published ports now relay half-closes in both directions.** After the service
  finishes its reply, clients can keep uploading. The connection closes after
  5 minutes without new client data or progress writing it to the service.
- **`vk exec` now shows prompts without waiting for a newline.** Previously,
  prompts could stay buffered until the next line or command exit.
- **Published ports now release sockets when clients disconnect first.** Previously,
  those sockets stayed open until the VM stopped, so long-running VMs could hit
  the open-file limit.
- **A client that stops reading from a published port no longer stalls other
  connections.** Pausing a video player could stall every published port, `vk exec`
  and the publisher's liveness check for as long as it stayed paused.

## [0.133.3] - 2026-12-15

### Added

- **The hidden `vk image-digest IMAGE` command prints the digest `vk build` uses for `FROM IMAGE`.**
- **The hidden `vk image-cache list|remove` command lists the base images
  `vk build` caches locally and lets you remove them to free disk space.**
- **`vk publish ensure` tracks traffic per port.** Each publisher records bytes sent and
  received in `publish/NAME.bytes` under the run's state directory.
- **`vk gc --json` prints one JSON object.** It reports counts, bytes reclaimed or
  projected, and reasons by category, plus what was kept and free space before and after.
- **`vk run --image-command` runs the image's ENTRYPOINT and CMD** in place of
  the default boot probe, as in `docker run`. Omit the trailing command to run
  a service such as a web app until it exits or you stop the VM. Works with
  existing images and `-f` builds.

### Fixed

- **Large `--volume` directory listings no longer stop early without warning.**
  A low open-file limit (4096 on some NAS systems) could silently cut a listing short.
  At the share's inode cap, vk can ask the guest to drop caches. File accesses can wait
  for descriptors to become available. If the guest keeps too many files in use,
  listings still include every name and tools such as `find` report "too many open
  files" (`EMFILE`) for files vk cannot open.
- **`vk run --primary` now handles program names with spaces as Docker does.**
  Without an entrypoint, vk used to interpret a single exec-form CMD element
  as a shell command line.
- **Guests on x86_64 no longer print a kernel WARNING with a stack trace at boot.**

## [0.133.2] - 2026-12-15

### Fixed

- **Disk image operations now stop on errors while locating data in raw images.**
  Previously, flattening, converting or pushing an image to a build cache or registry could
  silently replace the remaining data with zeros.
- **Cached builds no longer fill the disk on filesystems without reflinks, such as ext4.**
  Each cached step copied the stage's whole, growing disk image, which could fill the host
  disk during a long stage. A step with a cached parent now copies only the disk image
  metadata and the data it needs to upload.
- **`vk stop NAME` and `vk delete -f NAME` stop runs started with `--detach`.** Previously
  they reported "held by another run" and left the VM running.
- **`vk check` and `vk run` explain `/dev/kvm` permission failures.** They suggest joining
  the device's group only when its permissions could help. If the current session lacks a
  group you already belong to, they suggest logging in again or using `newgrp`. Other
  diagnostics show the device's owner, group and mode when available.

## [0.133.1] - 2026-12-14

### Changed

- `vk`, its guest agent, `vk-registry`, `vk-hub` and `vk-gitlab` now use rsalloc,
  a Rust port of mimalloc, in place of jemalloc on musl.
- `vk clean` hides IMAGES when no VM has boot images and lists unused caches below the table.
- **Select items in `vk clean` on one line and press Enter to review.** Numbers or ranges
  such as `1-3` select VMs for deletion, `2 r` resets boot images and `c` collects unused
  caches. Review the names and space to reclaim before confirming.
  Use Left, Right, Home, End and Ctrl-U to edit the line, even after a rejected selection.

### Fixed

- **Stopping runs and resetting nodes work on Linux kernels before 5.3.** Previously,
  `vk stop` failed and a reset could remove job directories still in use. If the node
  cannot inspect a potential job process or one of its own releases, reset fails before
  cleanup and the node stays drained.
- **Deleting runs and clearing caches work on Linux kernels before 4.11.** Kernels before
  5.8 now also leave bind mounts untouched during directory removal or handover.
- **`vk gc` and CI host checkouts work on Linux kernels before 4.11.** Previously,
  `vk gc` counted each path as a separate filesystem and host checkouts failed.
  Outside tmpfs, idle cleanup keeps checkouts without a creation time because a
  replacement directory can inherit the same inode.
- **Host checkout cleanup no longer reaches into mounts inside a checkout.** Previously,
  when idle cleanup could not walk a checkout, or when an untrusted checkout was re-cloned,
  it was removed by path, which could empty a bind mount inside it. Such a checkout is now
  kept and reported, and a re-clone that cannot remove it fails.
- **Directory and single-file volumes work on Linux kernels before 4.11.** Previously,
  every guest access to a directory mounted with `--volume` failed with "Connection refused".
  Single-file mounts also failed.

## [0.133.0] - 2026-12-14

### Added

- **`vk clean` tidies a host interactively.** It lists the host's VMs by size, with their
  boot images, when each was last used and whether its workspace is gone, plus the caches
  nothing uses. Pick stopped VMs to delete or reset and whether to collect the caches,
  review the total, and confirm.
- **`vk clean --stale` removes stale dev environments host-wide**: those whose workspace is
  gone or that hold no record of an environment boot, such as a throwaway task's leftovers.
  It previews and asks; `--yes` skips the question and `--dry-run` only previews. It
  replaces `vk dev gc --all-stale`, which still works.

### Changed

- **`vk dev prune` is now `vk dev reset`**, matching `vk reset`. `prune` still works.
- **`vk dev gc` is no longer listed in `vk dev --help`** but still works: use
  `vk dev delete` for this workspace's environments and `vk clean --stale` for stale ones.

### Fixed

- **The local web UI no longer offers to start or remove a dev environment that is starting
  or stopping.** It treats one on its way up or down as in use, as `vk` does.
- **`vk` no longer removes a state directory while a VM runs inside it.** When a VM this
  `vk` starts has its `--state-dir` inside an environment's or run's state directory, a
  build's scratch or a launch directory, `vk delete` (of a VM or one of its services),
  `vk reset`, `vk dev gc` and `vk gc` refuse to remove or reset that directory while the VM
  runs, a run, build or task that ends leaves it in place, and the VM does not start while
  one of them is working on it. Below a `--state-dir` of your own, this applies once `vk`
  has run on that directory. A VM started by an earlier `vk`, or below your directory before
  that, is checked for only once, before `vk delete`, `vk dev gc` or a reset removes a
  directory.
- **`vk dev gc` no longer removes an environment deleted and recreated after it was
  listed.** It removes only the directories it listed.
- **`vk dev delete` no longer deletes an environment made again in the same place while it
  asked.** It deletes only the directory it resolved, and refuses one made or replaced
  since, or one it could not inspect.
- **`vk dev gc --all-stale` no longer removes a stale environment's directory that also
  holds a run's state.** Like `vk delete`, it leaves such a directory in place.
- **`vk dev gc --all-stale` no longer removes an environment whose workspace it cannot
  look up**, such as one on a share that refuses access. Only a workspace confirmed missing
  makes an environment stale.
- **`vk clean --stale` and `vk dev gc --all-stale` no longer remove an environment whose
  boot failed.** It counts as stale only once its workspace is gone. An environment whose
  VM never started, or for which `vk` warned it could not record the boot, still counts
  as stale.

## [0.132.2] - 2026-12-13

### Changed

- **The Media page sorts media and catalog entries by name.**

### Fixed

- **The Media catalog shows progress and results live again.** In 0.132.1, some browsers
  required a page reload.

## [0.132.1] - 2026-12-13

### Added

- **French Windows Server evaluation media and Dockerfile examples.** The hub's Media page
  offers fr-fr evaluation ISOs for 2012, 2016, 2019 and 2022. Each catalog entry shows a
  `FROM winiso:` stage for Windows or a `--drivers` option for virtio-win.

### Fixed

- **ISOs added from the catalog appear in the Media page's list** without a reload.
- **Windows Server 2016 installs from Microsoft's English and French ISOs**. Setup no
  longer fails to boot with a missing `winload.efi`. The next fresh install of each
  release rebuilds its medium once.

## [0.132.0] - 2026-12-12

### Added

- **Windows Server 2012 and 2012 R2 guests.** To install either release from Microsoft's ISO
  with `FROM winiso:`, specify `--edition` and use virtio-win 0.1.208. The build flags
  test-signed drivers from 0.1.217 and later and reports Windows Server 2008 R2 editions
  as unsupported.
- **Windows install media from the hub's catalog.** Operators can add Windows Server 2012
  to 2025 evaluation ISOs and matching virtio-win drivers to a registry from the Media page.
  The page lists their repository paths in each registry.
  The hub downloads and verifies each ISO and records the source and licence of new media.
  Operators can track progress and errors live and cancel the run.

### Fixed

- **Windows builds stop before booting a nearly empty disk if WinPE powers off.**
  Check `--edition` and `--drivers`. If the serial console shows no report of a
  missing install medium, also check `--product-key`.

## [0.131.2] - 2026-12-11

### Fixed

- **Hub charts keep the selected point when live updates also refresh navigation counts.**
  In 0.131.1, the legend still reset to the latest values on these updates.

## [0.131.1] - 2026-12-11

### Fixed

- **Hub charts keep keyboard focus across live updates.** The legend keeps showing values
  for the selected time if that time still appears on the chart.

## [0.131.0] - 2026-12-11

### Changed

- **The GitLab executor refuses a job's compose service with `x-virtkit: { kernel: <path> }`.**
  The path names a file on the node, and the executor ignored it before.
- **The GitLab executor rejects non-default `x-virtkit.kernel` values on Windows build
  services.** Windows guests have no Linux kernel. The executor previously ignored
  image-based kernel selections.
- **Relative `x-virtkit.kernel` paths now resolve from the compose file's directory**, like
  host volume paths. Previously they resolved from vk's working directory.
- **UEFI bundles reject non-default kernel selections.** This includes `--kernel image`,
  `--kernel <path>`, `--kernel-path` and `--kernel-from`. A services-only compose run
  also rejects CLI image kernels. Earlier versions silently ignored these selections
  through `--kernel` and `--kernel-path`.
- **`--boot-cmdline` rejects more reserved kernel parameters**, including `console`, `pci`,
  `psi`, `net.ifnames` and `biosdevname`. Each token, including an `ip=` or `nfsaddrs=`
  setting, must contain only printable ASCII and no double quotes.

### Added

- **Choose a kernel from an image with several installed.**
  Use `vk run --kernel-path /boot/vmlinuz-<release>` to boot it with modules from
  `/lib/modules/<release>`. Compose services, including those on the GitLab executor,
  accept `x-virtkit: { kernel: { path: ... } }`.
- **Boot a kernel from another image.** Use `vk run --kernel-from IMAGE` or a compose
  service's `x-virtkit: { kernel: { from: IMAGE } }` to boot, for example, Alpine with
  a Debian kernel. Add `--kernel-path` or `path` to select a kernel within IMAGE. GitLab
  resolves a service's kernel image under the same registry rules as its service image.
- **Pass extra arguments to the guest kernel.** Use `vk run --kernel-arg vsyscall=xonly`,
  a compose service's `x-virtkit: { kernel_args: [...] }`, or `MICROVM_KERNEL_ARGS` for a
  GitLab job VM. vk rejects its reserved arguments and refuses a guest command line longer
  than the 2047 bytes the kernel reads, which it used to truncate silently.
- **Hub chart legends show the mean, highest peak or lowest low over the displayed range.**
  Reference lines and series without measurements omit this statistic.

### Fixed

- **Dashboard chart legends open below the plot.** Selecting a point shows its details
  in the legend without a duplicate tooltip.
- **A compose service with `x-virtkit: { kernel: image }` now runs its command.**
- **A compose service with `x-virtkit: { kernel: <path> }` now boots that kernel file.**
  Previously, only the primary honored the path. Other services used the run's kernel.

## [0.130.0] - 2026-12-11

### Changed

- **`vk-registry gc` and `vk gc` cap idle retention at 3 days for legacy and
  older-generation build-cache tags.** New tags and the keys printed by `vk docker-hash`
  include the cache generation, for example `snap-g7-<hash>`.

### Added

- **Inspect individual points on hub charts.** Hover, tap or drag across a plot to mark
  the nearest point with a vertical line and see its time and values. With the chart
  focused, use Left and Right to step through points or *Escape* to restore the latest values.

### Fixed

- **The hub now charts I/O for the disks holding a node's state, images, data
  and caches**, even when the job directories and host checkouts are on tmpfs.
- **Images with several kernels can boot.** With `--kernel image`, vk prefers the release
  named by `/boot/vmlinuz` or `/vmlinuz`. Without a matching link, vk uses the newest
  kernel with a modules directory if version ordering is unambiguous. Both `--init image`
  and `--init entrypoint` also work with vk's own kernel.
- **`--kernel image` boots kernels older than Linux 5.0, such as Ubuntu 18.04's 4.15,
  which reset at boot.**
- **vk refuses shared directories before boot when it cannot find virtio-fs support in the
  image kernel.** This covers `--workdir`, `--atop`, directory shares from `--volume` or
  compose, and build contexts. Linux added virtio-fs in 5.4.
- **`FROM scratch` build stages now have 32 GiB of headroom, up from 8 GiB.** The extra
  space lets `COPY --from` copy large root filesystems that previously failed with
  “No space left on device”.
- **Builds fail when the host cannot store what a step wrote to a stage's root
  filesystem.** A full host filesystem could previously leave data missing from both the
  built image and the build cache. The next build regenerates layers from the old cache
  generation.

## [0.129.1] - 2026-12-10

### Fixed

- **Images now pull with plain tar layers labelled as gzip or vice versa,** as with
  Docker.
- **Old images published only in Docker's schema 1 format now pull.** For example,
  `vk run docker.io/library/mysql:5.7.12 -- mysqld --version` prints the guest's MySQL version.
- **Literal `COPY` and `ADD` sources with `..` or directory symlinks stay inside the
  build context or source stage.**
- **`COPY` and `ADD` support wildcard sources in the build context and `--from` stages.**
  Use `*`, `?` or `[...]` in any path component. For example,
  `COPY etc/ssh/ssh_host_* /etc/ssh/` copies every match. An unmatched pattern copies nothing.
  To copy a name containing a literal wildcard, use a bracket class, as in `arr[[]0].txt`
  for `arr[0].txt`.
- **CentOS 6 and other images with an old glibc now run.** Programs that use legacy
  vsyscalls previously segfaulted (exit 139) under `vk run` and in build steps.

## [0.129.0] - 2026-12-09

### Added

- **Shell completion for bash, zsh and fish.** `vk completion --install` enables it for
  new shells. `vk completion SHELL` prints the script. The installed `vk` completes
  commands, flags, enum values and paths. It suggests VM names, `NAME/SERVICE` and pids
  from `vk list` according to the command. For example, `vk stop` skips stopped VMs.
  Zsh and fish show the state, image and project for VM references when available.
  `--service` completes the compose services of the VM on the line. `vk dev` completes
  workspace tasks, endpoints, environments and compose services.

## [0.128.0] - 2026-12-08

### Added

- **`vk dev ls`** is an alias for `vk dev list`.
- **Both listings accept names and globs.** `vk list app virtkit` selects either name.
  Use `'app*'` for a glob or specify `--name` and `--glob` explicitly. On `vk dev list`,
  those flags select environments. Positional names and globs can also select workspace
  services. `--service a,b` selects those service rows and requires workspace scope on
  `vk dev list`. `vk list --workspace DIR` selects a project, including descendants with `-r`.
- `--state` (alias `--status`) narrows either listing to `running`, `stopped`, `never-booted`,
  `starting` or `stopping`. `vk dev list` also accepts `not-built`. `--running` selects
  running VMs, `--stopped` includes never-booted state, and `--active` includes VMs that
  are running, starting or stopping.
- **`vk dev delete`** (aliases `rm`, `remove`) deletes the current environment by default.
  Name environments or compose services to select other targets in the workspace.
  Like `vk delete`, it previews the deletion and asks for confirmation unless given
  `-y`/`--yes` or `-f`/`--force`.

### Changed

- **`vk delete` and `vk dev gc` estimate freed disk space** from the space the deleted
  files occupied on disk. Holes in sparse images count as zero.
- **`vk delete` previews a dev environment's disk usage** by category, including persistent
  storage, boot images and unfinished builds.
- **`vk list` shows PID, uptime, memory and image for running compose services.** These
  fields previously showed `-`. Restart VMs launched by older versions of `vk` to see them.
- `vk list`, `vk dev list`, `vk dev storage list` and `vk dev gc` show sizes in the same
  compact format as `vk delete` (`10.5G`, `780M`, `64K`). This replaces forms such as `10.5 GiB`.
- **`vk dev list` shows `starting` and `stopping` in the table and JSON**, as `vk list`
  does. Previously it reported `running`, `stopped` or `never-booted` during transitions.
- **`vk list --running` selects rows with STATUS `running`.** Use `--active` for the
  previous behavior, which also includes starting and stopping VMs.
- **Both listings default to NAME, STATUS, PID, MEM, ON_DISK and CREATED_BY.** `vk list`
  adds WORKSPACE (formerly PROJECT). `vk dev list` adds FLAGS when a row is flagged.
  `--columns` selects columns in order, `+COL` adds a column, and `all` selects every
  available column. `vk list --published` adds the host ports.
- ON_DISK reports allocated space, including for sparse images.
  LAST_BOOT replaces UPTIME and also shows when a stopped VM last booted, if known.
  CREATED_BY identifies the `vk` that started the run.
- `vk list --detail` and `vk dev list --detail` use the same record format, with labels
  such as STATE_DIR, EXEC_ADDRESS, IP and MEM_USED. Records for existing VMs include
  ON_DISK, CREATED_BY and ENV. Primary records also include LAST_BOOT. An environment
  declared but never built shows only its declaration details.
- Update the guest kernel to Linux 6.18.67 LTS.

### Fixed

- Failed builds now clean up partial images alongside their other temporary files when
  the build scratch directory is beside the output. The next export to the same output
  also removes any `.tmp` file left by an earlier `vk`.
- **Ctrl-C, SIGTERM or SIGQUIT can now stop running build steps.** The build has ten
  seconds to unwind. If it gets stuck, or no build has registered for cancellation,
  `vk` attempts to remove registered scratch directories and exits with the signal.
  Steps already committed to the cache stay there. A second signal can end the process
  immediately. Interrupted tasks also attempt to remove their throwaway VM state.
- `vk gc` now removes build scratch directories, partial images and throwaway task VMs
  left after a forced shutdown. It reports them as "unfinished builds".
- **`vk delete` removes dev environments left by an interrupted task or first boot.**
  Previously they reappeared in `vk list`. Deletion removes directories directly under
  their dev or run state base, except dev directories that also hold a run recipe.
  In those directories and in a `--state-dir` elsewhere, only the registered name,
  `run.json` and `.virtkit-last.json` are removed.

## [0.127.1] - 2026-12-07

### Changed

- Compared with 0.127.0, `vk` shrank from 75.8 to 69.3 MB, `vk-hub` from 29.5 to 25.9 MB,
  `vk-registry` from 13.8 to 10.8 MB and `vk-gitlab` from 11.7 to 8.8 MB.

### Fixed

- Fixed two security issues in JSON handling. Invalid JSON could pass validation in some
  cases, and parsing untrusted JSON could cause a crash (RUSTSEC-2026-0649, RUSTSEC-2026-0650).

## [0.127.0] - 2026-12-07

### Changed

- TLS clients and servers in `vk`, `vk-registry`, `vk-hub` and `vk-gitlab` prefer
  X25519MLKEM768, a hybrid post-quantum key exchange, on x86-64 CPUs from about Intel
  Broadwell or AMD Zen on (AVX2, BMI2, ADX, AES-NI, SSE4.1…) and on AArch64 CPUs with
  the crypto extensions. Other CPUs keep classical key exchange. X25519 remains
  available to peers without hybrid support.
- A safe Rust decoder now reads zstd-compressed image chunks, registry blobs, kernels and
  modules, `.tar.zst` sources of `ADD`, CI caches, atop recordings and the hub's job data.
  Legacy pre-1.0 frame formats are no longer supported. Image chunk benchmarks measured
  throughput and median decoder memory. The Rust decoder was about 10% slower
  than the C library, with about half the memory.
- After upgrading, the first push to a plain OCI registry may upload some chunks again.
  Until all hosts upgrade, they can produce different compressed digests for the same
  chunk. Pushes still reuse existing blobs when the digest mapping is cached or the
  registry uses uncompressed digests. `vk`, `vk-registry` and the hub now use a Rust
  zstd encoder, and the shipped binaries no longer contain the C zstd library. Image
  chunks compress about as fast as before. The hub can still read existing job data
  and dictionaries.
- In VM disk-image benchmarks, chunks compressed by local builds and caches decode about
  1.8 times as fast on first read and take about 8% more space than before. For the same
  raw uploads, `vk-registry` saves about 8% in size at the cost of about 8% slower decoding
  and potentially more CPU on upload. Earlier releases can read the new blobs. Existing
  blobs keep their stored form.

### Fixed

- `vk` rejects cached images with an unsupported chunk format as soon as it opens them.
  This prevents corrupt exports and read errors in the VM.
- `vk` rejects pulls and restores of images with unsupported chunk formats, such as those
  from a newer `vk`. This prevents zero-filled gaps in the restored disk.
- `vk-hub` no longer crashes when fetching a release with OIDC sign-in disabled.

## [0.126.0] - 2026-12-03

### Added

- In a `vk dev` primary, `vk dev endpoints --from-host` shows host addresses, URLs and
  publication status. A dev server in the guest can print the URL to open in the host's
  browser.
  `vk check --feature dev-guest-endpoints` reports support.

### Changed

- Update the guest kernel to Linux 6.18.66 LTS.

## [0.125.5] - 2026-12-02

### Changed

- A guest closing a file it opened read-only on a shared directory sends the host one
  request less when the host keeps the file on ext4, XFS, btrfs or tmpfs.

## [0.125.4] - 2026-12-02

### Changed

- On an x86-64 Linux host that is itself a virtual machine with more than one CPU, small
  file operations on shared directories take about a fifth less time in our measurements,
  for more host CPU while the guest does file I/O: `vk` briefly watches for the guest's next
  request instead of sleeping at once. `vk run` and CI job logs say so at start.
  `VK_VIRTIOFS_POLL_US` sets the longest it watches, in microseconds (at most 1000), on any
  Linux host; 0 turns it off.

## [0.125.3] - 2026-12-02

### Changed

- `vk build` and `vk run` allocate fewer temporary buffers when preparing disk images
  and serving guest I/O on shared directories.

### Fixed

- Listing a shared directory no longer gives the guest a handle on the directory above
  the share, nor keeps the listed directories open on the host.

## [0.125.2] - 2026-12-01

### Changed

- Placement waits now show *Starting* for work offered to a node or starting there.
  *No eligible node* includes jobs their lane no longer allows. *Job limits* includes
  work awaiting capacity policy activation. *Placement waits by lane* shows what held
  jobs back longest.
- Hover, tap or focus a dashboard chart to see its legend over the plot. Select *Legends*
  in the toolbar to keep all legends visible. The browser remembers your choice.

### Removed

- Removed the dashboard's wait reasons chart. For lanes where job wait time was recorded,
  *Placement waits by lane* still shows which reason accounted for the most waiting time.

## [0.125.1] - 2026-12-01

### Changed

- The *Updates* page states briefly how many members need the new version and the update order.
- Dashboard tiles have shorter titles. Job and runner wait tiles show the mean wait first
  when available, alongside the longest measured wait and any timeouts. If no waits ended
  in the selected range, the tiles show how many jobs or runner requests are waiting now.

## [0.125.0] - 2026-12-01

### Added

- `vk-hub fleet-update` updates the hub, GitLab relays, registries and nodes in order to
  the newest `MAJOR.MINOR.PATCH` version the hub holds. Each group must return on that
  version or newer before the next starts. The plan survives restarts, waits for offline
  peers and pauses on command failure. Operators can pause, resume or abort it. Running
  and paused plans block competing updates, rollouts and target changes.
- The Updates page shows progress by phase and what blocks an update. Operators can start
  an update to the newest held `MAJOR.MINOR.PATCH` version, pause it, resume it or abort it.

### Changed

- When a rollout uses one canary per hardware profile, the next pending node of that profile
  replaces a skipped canary. This applies to manual and automatic rollouts. Rollouts and
  automatic updates verify success from the node's current session.
- Before each wave, a rollout rechecks successful updates; a node removed from the hub since
  counts as failed. It skips nodes that have since moved to the release version or newer.
- The Fleet dashboard’s left menu moves to a toolbar above the charts, alongside the time range.
- Dashboard and usage charts have shorter titles, individual frames, and one legend row per series.
  Hover over or focus a title to read its note. The dashboard shows reserved job vCPUs per core
  alongside the reported limit per core.

## [0.124.0] - 2026-11-30

### Changed

- The Fleet dashboard's Compute view labels range means, compares job reservations with
  reported budgets, and shows the lowest available memory on any node. Its coverage chart
  shows the share of enrolled node-time reported. The current reporting count stays visible
  when usage history is unavailable. Expand *Job sizing* to see its separate time window.
- The Storage view identifies the registry nearest its connection limit and shows the
  latest garbage collection outcome. Its 0–100 % chart shows the highest share of the
  connection limit used in each interval. A separate chart tracks open connections,
  uploads and locks.
- The Relays view shows total job and request slots when all reporting relays have known
  limits. It shows the oldest active placement wait and distinguishes runner failures from
  missing reports. Charts show peak queued jobs and runner requests separately and display
  wait ages in seconds, minutes or hours.
- The Hub view separates current service health from recent API activity and shows the
  process's cgroup memory ceiling. Charts show peak sampled peer counts and permit use,
  with the latest limits listed separately. Hover over the total request rate for counts
  by route class. Failures and refusals are counted per interval, so a single event remains
  visible on long ranges.
- The Fleet dashboard's Storage, Relays and Hub views show host CPU, memory, disk I/O and
  network traffic beneath each instance's service charts, with a link to its Usage page.
  Host usage stays visible even when the service has no reports.
- Host CPU, host memory, disk I/O and network traffic charts label means and extremes.
  Disk titles list known roles before the device number. Memory charts show physical
  capacity when known. Network charts show link speed below the plot so traffic sets the
  scale. Both disk and network charts say when the host reports no devices.
- The Fleet dashboard's Compute view shows how many jobs and runner requests finished waiting
  for placement, with their mean and longest wait. These replace job-hours and the percentile
  bucket in the tile summary. Charts show wait durations and each reason's share of job waiting
  time. The lane table lists the most job timeouts first, then the longest known completed job
  waits. Older waits still count when their durations are unknown.
- Usage and dashboard charts show fractional counts such as 0.4, use whole-number count
  ticks and plot percentages from 0 to 100 %. Solid averages, dotted peak lines and dashed
  grey reference lines match their legends. Red and amber mark problems. Empty charts
  display a message.

## [0.123.0] - 2026-11-30

### Added

- The GitLab relay list links to CPU, memory, state disk and network charts for the same
  time ranges as nodes. The hub exports relay and registry host metrics to Prometheus.
  Grafana charts relay hosts in the Relays row. Older relays omit host usage and older hubs
  ignore it.
- The Fleet dashboard's Relays view shows reporting GitLab relays, unsettled jobs and job
  requests against configured limits, the longest hub wait, and runners reporting failures or
  refused tokens. With usage history, it charts each relay's load and waits over the last hour
  or longer ranges.
- Prometheus reports each GitLab relay's load, limits, hub waits and runner counts by state.
  Grafana charts unsettled jobs and open requests against their limits, waiting work and its
  oldest wait, and unhealthy or token-refused runners for the selected relays.

### Changed

- The Fleet dashboard lists its views to the left of the charts. Narrow windows keep the
  links in a row above the charts.

### Fixed

- The Grafana dashboard’s new *Scrape job* and *Instance* selectors prevent query errors
  and double counting when scrapes of the same hub have distinct job and instance pairs.

## [0.122.2] - 2026-11-30

### Changed

- The release gate finishes sooner: its checks reuse the cached build image, the unit tests
  run as parallel jobs and the end-to-end suites share one build of their test helper.

### Fixed

- The hub no longer answers a relay's job submission 503 "admission is being updated" while
  it records the same admission's outcome. Most submissions on a busy hub were refused once,
  retried a second later, and counted as API server errors on the Hub view.

## [0.122.1] - 2026-11-30

### Changed

- The release gate runs its end-to-end tests as four parallel suites, so a release is
  checked sooner and a flaky suite can be re-run alone. One flaky unit test is fixed.

## [0.122.0] - 2026-11-30

### Added

- The hub's Usage tab charts registry CPU, memory, store disk and network activity over the
  same ranges as a node, from the last hour onward. Registries report these metrics starting
  with this release.
- Administration → Hub charts the hub host's CPU, memory, disk and network over the same
  ranges as a node, from the last hour onward. Prometheus exposes these metrics alongside
  registry host metrics.
- The hub exports health metrics to Prometheus. They cover process CPU and memory, database
  sizes and free space, peer sessions, connection and request limits and refusals, client API
  request rates, latency and server errors, placement pass duration, and usage history writer
  lag and drops. The Grafana dashboard charts them in a new Hub row.
- The hub exposes registry host CPU, memory, disk and network usage in Prometheus.
  The Grafana dashboard's Registries row charts usage for any selection of registries, including all.
- The Fleet dashboard's Hub view shows process CPU and memory, free space for hub state,
  connection and request limit use, and recent client API latency and errors. With usage
  history, it charts these measures, peer sessions, request rates, placement times and
  history writer lag over the last hour or a longer range.
- The hub's Fleet dashboard has Compute and Storage views. Storage shows how many registries
  are reporting, the least free space, the highest connection load, the latest gc, and changes
  in image and flat-store bytes since counts at least a day earlier. Live charts show each
  registry's free space, blob storage, connections, uploads, locks and bytes freed by gc over
  the last hour or a longer range. Older registries also report free space and connections.
- Prometheus reports registry filesystem space, stored and tag-referenced blob bytes,
  counts of blobs, tags and manifests, flat-store usage, totals and limits, open connections
  and their limit, uploads, locks and the latest non-dry gc. Grafana's Registries row charts
  space, load and results from that gc.
- Operators can delete a repository or empty a flat store with `vk-hub registries delete`.
  The registry page asks for confirmation, including for flat stores under *Job access*.
  Repository deletion removes tags and leaves unused blobs for gc. An emptied flat store
  stays available. The registry needs this release or later and `delete` in `[hub] allow`.
  Remove `delete` before rolling the registry back to 0.121.0. Delete history survives that
  rollback, and the registry retains outstanding outcomes across a hub rollback.

### Changed

- Update the guest kernel to Linux 6.18.65 LTS.
- Rust toolchain upgraded to 1.100.1.
- The hub's registry page groups reported repositories by storage area and project.
  Expand a row to see which repositories contribute to its tag count and referenced size.
  The page hides confirmed-empty repositories. Operators can delete the listed members
  of a group in one command after confirming their names.
- The registry Overview shows write mode, GC schedules and flat stores alongside hub requests,
  and the running version beside updates. Operators can schedule GC in minutes or hours or
  run it once without changing the schedule.
- The fleet web UI opens on the Dashboard, including after sign-in. The Compute tab lists
  nodes at `/nodes`.

### Fixed

- Nodes with restricted CPU affinity report all online host CPUs to the hub and use that
  count for their vCPU budget and VM size limit.
- Registry gc removes empty repository directories. Repositories whose last tag expired
  disappear from the registry browser.
- Updated the elliptic-curve library behind `vk`'s SSH keys for a scalar multiplication bug
  in its AVX-512 backend (RUSTSEC-2026-0620).

## [0.121.0] - 2026-11-29

### Added

- The hub's storage-area form shows the shortest cleanup window the registry takes for the
  area, when its config sets one, and warns when the area's is shorter, so it would not be
  applied. Registries running this release or later report it.
- The hub's Job access tab shows how long each storage area's idle tags are kept: the area's
  own window, the registry's, or the store-wide one, and flags a window not applied yet.
- A storage area's cleanup after inactivity can be set in hours as well as days, in the hub's
  form and with `vk-hub namespaces add --retention 6h`, and a registry's `[[gc.prefix]]` takes
  `retention_hours`. The registry's gc drops tags idle past the window, so short windows want
  a frequent gc schedule. Registries before this release round the window up to whole days,
  as the hub's Cleanup column then shows, and take it in hours once upgraded.

### Changed

- The hub's Fleet section opens on Dashboard, its first tab. Old Utilization links
  redirect to Dashboard. Compute keeps its address.
- A registry enrolled with the hub no longer holds the cleanup windows the hub sets, on
  storage areas and for scheduled or one-off gc, to a 7-day minimum unless its config sets
  `[hub] min_retention_days`; its `[[gc.prefix]]` windows still bound the areas under them.
  To keep that minimum, set `[hub] min_retention_days = 7` before restarting the upgraded
  registry, which applies the windows the hub last set as it starts. The registry also
  refuses a gc grace of 0 days, as the hub does.
- The hub's gc commands and forms default to a 7-day retention instead of 30. Schedules
  already set keep their retention.

### Fixed

- `vk dev task -q` no longer prints `#0 FAILED` when a cache miss triggers a fallback
  build. Quiet builds omit concurrency and host-memory settings from their failure logs.
- Long text can wrap in the hub's tables, and a GitLab server's certificate key breaks across
  lines. The Lanes, relays and storage-area tables scroll horizontally within their cards when
  names still do not fit.

## [0.120.0] - 2026-11-29

### Added

- Operators adding a runner in the hub can choose where its jobs run and which projects it
  accepts. The hub applies the lane when the relay reports the runner's GitLab ID. The VM
  envelope, job limit and request concurrency are collapsed under “VM and requests”.
- A node's page on the hub has a *Usage* tab showing how its CPU, memory, job storage and
  network use and its running and waiting jobs changed over the last hour, 24 hours, 7 days,
  30 days or year, with the busiest minute and the most memory in use beside the averages.
  Nodes running this release or later report it.
- The hub keeps each node's usage for up to two years, a removed node's too.
- The hub keeps up to two years of how long CI jobs and runners' requests waited to be placed,
  and why: the resource the nodes lacked, a job limit, or their turn.
- The hub's *Fleet → Utilization* page shows CPU, memory, job storage and network use,
  running and waiting jobs, and how much of the nodes' time was reported, for the whole fleet
  or one pool, over the same ranges as a node's *Usage* tab.
- The *Utilization* page compares the nodes, each leading to its *Usage* tab over the same
  range.
- The *Utilization* page charts placement wait time by reason beside CPU use, with the time
  waited for capacity, the 95th percentile of the waits that ended, and waits by lane.
- Operators can purge a removed node's usage history, taking it out of the fleet's figures.
- The *Utilization* page compares the memory CI jobs reserved with what they held on the host,
  by project and job, over the last 7 or 30 days, for the whole fleet or one pool.
- Prometheus can scrape the fleet's resource usage, job admission and placement waits from the
  hub, with an API key of the new `metrics` scope.
- A Grafana dashboard of the fleet's usage and placement waits can be downloaded from the
  *Utilization* page.

### Changed

- The hub's lane editor shows eligible nodes above separate tables for pools and individual
  nodes. Each table shows which nodes belong to which pools. The project list appears only
  for lanes restricted to selected projects.
- The *Lanes* and runner pages show which resource is holding up waiting work: memory, vCPUs,
  job storage or node job limits. A job that reaches its placement deadline gives it in its
  error.

### Fixed

- Compose services run as their configured `USER`, including `user:group`. Images without
  `setpriv` previously ran services as root. With `setpriv` present, a `user:group` value or
  a BusyBox `setpriv` without user-switching support (as in `prom/prometheus`) could prevent
  startup. Set `user: root` for services that relied on root access, for example to write to
  a host share. An unknown user or group name prevents the service from starting.

## [0.118.3] - 2026-11-29

### Changed

- Dev builds (`./dev.sh`, `./build.sh --fast`) compile every dependency at `opt-level = 3`
  without debuginfo, so tests that hash, compress or parse run at release speed.
  Workspace crates keep the dev opt-level.
- `./dev.sh` refuses `--target` values other than `x86_64-unknown-linux-musl`.
- A release `./build.sh` compiles in `target/release-build`, apart from the sccache-backed
  `target/` that `./dev.sh` and `./build.sh --fast` share. The first release build after
  upgrading starts from scratch.
- `vk-driver` is split into library crates (`vk-run`, `vk-node`, `vk-dev` and eleven lower
  layers), which sccache can cache across checkouts. An edit rebuilds only the crates above
  it. `vk` behaves the same.

## [0.118.2] - 2026-11-28

### Fixed

- `vk dev task` can run in an ephemeral VM before the first `vk dev` environment
  starts, including from a commit hook.

## [0.118.1] - 2026-11-28

### Added

- Add, change and remove a registry's storage areas from its *Job access* tab on the hub, with
  the same paths, aliases and access rules as `vk-hub namespaces add`.
- On *Job access*, storage areas outside *Managed by CI* show flat-store caps, reported usage
  and refusals. Operators can bind, resize and unbind a store from the area's row.
- A registry's *Job access* tab offers a storage area prefilled for sccache and shows
  the environment variables jobs need to use it.

### Fixed

- Direct `/files/` uploads to size-capped cache directories now return 405 instead of 400
  for otherwise valid file names over 128 characters. The error directs callers to S3.
- Other `vk` processes, including `vk gc`, can enforce their own limits on the
  `sccache` shared cache even when a process serves it with `[gc] sccache_max = "none"`.

## [0.118.0] - 2026-11-27

### Added

- `vk-registry` serves uploaded files and sccache objects at `/files/<dir>/<name>`.
  Use `GET` to download a file, `HEAD` to check it, and `DELETE` to remove its name.
  Files stored with `vk registry put` are also available at `/files/sha256/<hex>`.
  Downloads support a single byte range here and over S3. Git can clone an uploaded
  repository over dumb HTTP. CI jobs can use `/files/` and `job/<alias>` through `registry.vk`.
- **Cache directories can have a size cap.** To cap an sccache bucket, add a `[[flat]]`
  table with `prefix = "sccache"` and `cap = "200G"`. The registry evicts the least recently
  used entries when the bucket exceeds its cap. Use S3 to read or write entries and
  `/files/` to read or delete them. These routes stop serving earlier tags under the
  prefix. Their usual retention rules still apply.
- See each flat store's object count, size and cap in `vk-registry status --config` and on
  the hub. Both `vk-registry gc --config` and hub-run gc evict objects from stores over cap.
- The `sccache` shared cache used by `vk dev`, `vk run --shared-cache` and `dev.sh`
  dependency builds has its own size limit. `[gc] sccache_max` defaults to 10% of the
  cache filesystem, up to 50G. Entries cached as tags before the upgrade produce misses.
- Bind, resize or unbind flat stores without restarting the registry. Use the registry's
  page or `vk-hub registries flat <id> set <prefix> --cap 200G` to bind or resize a store.
  Enable `flat` in the registry's `[hub] allow`. Local `[[flat]]` bindings take precedence
  over overlapping hub requests.

### Changed

- Remove `webdav` from the registry config. `vk-registry` warns at startup and ignores
  the key. A later release will reject it.
- The hub no longer shows whether a registry serves WebDAV.

### Removed

- **`vk-registry` no longer serves WebDAV (`/dav/`).**
  - sccache's cache moves to its S3 backend on the same files: replace
    `SCCACHE_WEBDAV_ENDPOINT=<registry>/dav/files/<dir>` with
    `SCCACHE_ENDPOINT=<registry>/s3`, `SCCACHE_BUCKET=<dir>` and `SCCACHE_REGION=auto`
    (the endpoint's path below the bucket goes in `SCCACHE_S3_KEY_PREFIX`), and give the
    registry's bearer token or key as both `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`
    (a shared username and password cannot sign S3 requests). In a CI
    job behind `registry.vk`, set `SCCACHE_ENDPOINT=$VK_REGISTRY/s3`, `SCCACHE_BUCKET=job`,
    `SCCACHE_S3_KEY_PREFIX=<alias>`, `SCCACHE_REGION=auto` and
    `SCCACHE_S3_NO_CREDENTIALS=true` instead. Cached entries carry over.
  - Fetch or delete a file at `/files/<dir>/<name>` with the same credentials and grants.
    Use `DELETE` to remove the name. `/files/sha256/<hex>` reads a file tagged with its
    own digest. WebDAV did not create that tag automatically.
  - To write one name, use `PUT /s3/<dir>/<name>`. To tag the file by digest as well,
    use `vk registry put --dir <dir>` or `PUT /files/<dir>/<name>`.
  - Listings, `MKCOL` and the read-only `/dav/repos/` view have no replacement: `/v2/` and
    `/browse` cover the store's repositories.

## [0.117.1] - 2026-11-26

### Changed

- `vk-registry` stores ZIP uploads as received, saving compression and decompression work
  on sccache writes and reads.
- The `vk-registry` web UI stores gzip, zstd, xz, bzip2 and ZIP uploads as received,
  matching streamed pushes.

## [0.117.0] - 2026-11-26

### Added

- Commit hooks can use `vk dev task -q` to suppress progress notes while keeping check output
  and diagnostics visible.
- **sccache can share the registry's WebDAV cache over S3.** Set
  `SCCACHE_ENDPOINT=https://<registry>/s3` and use the registry credential for both
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. `/s3/<bucket>/<key>` reads and writes
  the same objects as `/dav/files/<bucket>/<key>`. Writes use a single request. Listings,
  multipart, bucket operations, conditional requests, partial writes and compressed or
  aws-chunked uploads return `NotImplemented`. S3 defaults on even with `webdav = false`.
  Set `s3 = false` to disable it.
- **CI jobs can use sccache's S3 backend through `registry.vk`.** The proxy supplies the
  job token and resolves `job/<alias>` as it does for WebDAV. Set
  `SCCACHE_ENDPOINT=$VK_REGISTRY/s3`, `SCCACHE_REGION=auto` and
  `SCCACHE_S3_NO_CREDENTIALS=true`.
- CI jobs find their aliases in `VK_REGISTRY_CACHES` too, the new name of
  `VK_REGISTRY_AREAS`, which keeps its value.
- The hub shows whether each registry serves sccache's S3 cache, next to WebDAV.
- `vk dev` environments can share caches across repositories and worktrees:
  `[dev.cache] shared = ["task-cache"]` lets the guest reach one, without a credential, at
  `http://registry.vk/job/task-cache`, as a CI job does, so a project's task cache settings
  work unchanged in both, build-once locks included. `vk gc` collects the cache like the
  build cache.
- `vk dev` environments can share sccache objects through a shared cache, with the
  settings a CI job uses: endpoint `http://registry.vk/s3`, bucket `job`, the cache's name
  as key prefix and no AWS credentials. `vk gc` collects unused objects with the rest.
- `vk run --shared-cache <name>` lets a script share caches with your `vk dev`
  environments that list the same `[dev.cache] shared` names. `vk check --feature
  shared-cache` reports whether a `vk` supports it.

### Changed

- `vk-registry` finds blobs held by other image repositories faster when the registry
  also hosts a WebDAV compiler cache.
- `vk-registry` answers requests from users and API keys faster when a blob or
  digest-addressed manifest is absent from the registry.
- `vk-registry` logs how long each hub-run garbage collection took and what it removed,
  would remove in a dry run, or why it failed.
- The image caches, Windows build cache and default store shared by builds and
  `vk-registry` now use `$XDG_CACHE_HOME/virtkit` (normally `~/.cache/virtkit`). On
  first use, `vk` moves the ones an older release left in `~/.local/share/virtkit` and
  leaves a link at the old path; one on another filesystem stays there, linked from the new
  path rather than copied. It follows a cache you relocated and linked, and leaves the
  cache locations in its configuration where they are. A `vk-registry` serving the default
  store keeps its accounts and hub enrollment in `~/.local/share/virtkit/registry-server`,
  and moves there the ones an older release kept in the store.
- **Security: the guest registry proxy (`vk run --registry-proxy`, `[registry] proxy_guests`)
  now serves only the user running `vk`.** It listened on a loopback port, through which any
  user of the host could use the registry credential it lends guests.
- The guest registry proxy no longer passes on the headers that describe one connection
  (`Keep-Alive`, `TE`, `Upgrade` and the like, and any header `Connection` names), in
  requests or in responses.
- Concurrent `vk build` runs on one host that share a local build cache now build a stage
  once: the others wait for it, showing who builds it, then restore the result. Previously
  only builds sharing a `vk-registry` cache did.

### Fixed

- CI jobs checking for blobs in `vk-registry` now search only their own namespaces.
  Scanning thousands of unrelated WebDAV cache directories could saturate the registry
  and cause uploads to time out.
- `vk-registry` can keep reading other connections, including active uploads, during slow
  image lookups or while a push waits on garbage collection.

## [0.116.1] - 2026-11-24

### Fixed

- Guest disk requests without room for a completion status are rejected. Previously,
  writes could reach disk without reporting success or failure.
- Guests now receive an error when a disk read fails on the host. Previously, a failed read
  could appear to succeed.
- Completed guest disk requests report how many bytes the device returned, including any
  status byte, as virtio requires. Common guests ignore this count.
- Malformed guest disk requests now complete, reporting an I/O error when possible.
  Guests could previously wait indefinitely for these requests.
- If a guest disk request panics, that request and later requests on the same disk fail with
  an I/O error. Later writes never reach the disk. Previously the guest could wait indefinitely
  or the VM could abort.
- Guests now receive an unsupported status for unknown disk commands or unsupported flags.
- A restore summary no longer counts a chunk the image repeats as cached; repeats are
  reported separately.
- Registry push and restore summaries no longer call the chunks of every image "ext4
  chunks".
- Updated the packet parser behind VM networking for an out-of-bounds read on crafted IPv6
  packets (RUSTSEC-2026-0596).

## [0.116.0] - 2026-11-24

### Changed

- Image restores download compressed chunks as the registry stores them and keep them
  compressed in the local cache.
- Image restores from a registry can use multiple cores and cancel the remaining downloads
  when a chunk fails.
- An image restore downloads each repeated chunk only once, and concurrent restores in one
  process no longer download a shared chunk twice.
- Guest disk requests use less host CPU per request when issued one at a time.
- Batched guest disk requests use less host CPU per request.
- Guest reads from a lazily restored image can proceed while another chunk is being
  decompressed.
- Decompressing chunks of a lazily restored image uses less host CPU and allocates less memory.
- Guest reads of already decompressed data from a lazily restored image use less host CPU.
- Writing lazily restored images to disk for exports, persistent disks, or `--debug` checks
  uses less host CPU and allocates less memory.

### Fixed

- If a `[registry]` or build cache CA file fails PEM parsing or contains no certificates,
  vk refuses to send requests to that registry.
- HTTP caches in front of `vk-registry` can now distinguish compressed and decoded
  responses for the same blob.

## [0.115.0] - 2026-11-23

### Added

- `vk build` now warns when a Windows image's evaluation or activation grace period is
  close to expiring or has expired.
- `# vk: activate=online` activates Windows at the start of a build stage and waits if
  Windows is already activating. On subsequent builds, the stage can renew a Windows
  Server evaluation on the same install every 30 days without `--reinstall`.
- `vk dev list` shows stable workspace-based names. `vk run --name` sets an explicit
  name. Runs with `--state-dir` or `--detach` get a name from what they boot.
  Services-only compose runs stay unnamed. `vk stop` and the other VM commands take a
  name.
- `vk start NAME` and `vk restart NAME` boot a dev environment from its workspace or
  replay a saved run in the background. Use `NAME/SERVICE` to start, stop or restart one
  compose service. `vk dev service down` accepts `--timeout`.
- `vk delete` (aliases `rm`, `remove`) removes a stopped VM's name and deletes state that
  `vk` recognizes as its own. It preserves other files in user-supplied run directories.
  Use `--dry-run` to preview or `-y` or `-f` to confirm without a terminal.
- `vk rename` changes a VM's name, and `vk ls` lists VMs.
- `vk stop` takes several REFs and signals every VM before waiting for any.
- `vk stop --force` retries shutdown for 5 seconds before cutting guest power.
  `vk stop --kill` cuts power immediately. Both options apply to whole VMs.
- `vk reset` removes a stopped dev environment's boot images or persistent data by name.
- `vk dev start` boots a stopped environment without building images or reuses a running one.
  If a build is needed, it exits 3 unless another target failed for a different reason.
  `vk dev restart` stops the environment, then starts it. `vk dev down` is `vk dev stop`.
- `vk dev up`, `start`, `stop` and `restart` take compose service names
  (`vk dev stop db redis`), this workspace's environment names or `ENV/SERVICE`. Use
  `--service` or `--name` when a name is both.
- `$VIRTKIT_WORKSPACE` names the `vk dev` workspace. A `vk dev` command that needs a
  workspace and has none exits 5.
- In `vk dev list --json`, `deletable` tells whether `vk delete` recognizes the state
  directory as belonging to the environment.
- `vk list` shows VMs that are `starting` or `stopping`. If a whole-VM stop times out or
  is interrupted while the run is still alive, `stopping!` marks it and vk suggests how
  to retry. While a VM is starting, vk refuses stop, restart, delete and service start.
- `vk list --problems` shows overdue stops (`!`) and VMs with stale records (`*`,
  `stale_record` in JSON).
- `vk stop --tidy` repairs stale records. On a terminal, it asks before killing a run whose
  stop timed out or was interrupted.
- `vk list --detail` (`-d`) shows records for running and stopped primaries. A compose
  service gets its own record when listed without its primary.
- The hub shows a VM's name before its workload description (`staging — /src/app (dev)`).
  A dev environment listed with an absolute state directory keeps its current or last hub
  action across renames.

### Changed

- **`vk list` shows running and stopped VMs, grouped by project.** Dev environments,
  named runs and compose services each get a row. A service appears when its manager
  reports it active or its console log records a start. Filter by `--running`, `--stopped`
  or `--kind`. Use the first column to select a VM, including `NAME/SERVICE` with `list`,
  `exec`, `cp`, `logs`, `ping` and `publish`.
- **`vk list --json` and `--field` use the new row format.** JSON has one object per
  row. Replace `guest_ip` with `ip`, `label` with `image` and `project_dir` with `project`.
- **A directory names exactly one project's VMs.** `vk list`, `stop`, `reboot`, `pause` and
  `resume` take the VMs of the directories below it only with `--recursive` (`-r`). A bare
  word is a VM name: write `./dir` for a directory.
- **`vk stop --timeout` bounds the whole command, not each VM.** It stays 210 seconds by
  default; `--timeout 0` waits as long as it takes.
- `vk start` and `vk restart` build missing images only with `--build`. They exit 3
  when at least one target needs a build and no target failed for another reason.
- `vk dev stop NAME`, `vk dev gc NAME` and `vk dev prune NAME` refuse VMs outside the
  selected workspace (exit 2). `stop` also accepts compose service names. Across
  workspaces, use `vk stop` to stop a VM, `vk delete` to remove a stopped VM or
  `vk reset` to prune a stopped dev environment. `vk dev gc --all-stale` searches
  the whole host and takes no names.
- The hub can remove a stopped environment whose workspace is gone when `vk delete`
  recognizes its state directory. Stop and Remove still target the confirmed environment
  if its name changes. Stop leaves runs started inside that directory alone. Use
  `vk dev gc --all-stale` for environments that never booted.
- **`vk dev list` now requires a workspace.** It lists declared environments, including
  those without state, and their secondary compose services (`services` in JSON). An
  environment without state has `status: "not-built"` and `name: null` in JSON. Unreadable
  config or compose files and invalid service names fail the listing (exit 2).
  WORKSPACE shows the shortest unique path suffix. Use `--wide` for full paths or `--all`
  from anywhere for the previous host-wide state inventory (`--all --json` for scripts).
  The hub uses `--all`.
- **`vk list REF` now defaults to the table even for one running VM.** Use
  `vk list --detail REF` for its record.
- `vk list`, `vk dev list` and VM lookups by name or pid leave saved state untouched.
  `vk start`, `stop`, `restart` and `delete` clean up stale run records for their targets.
- **`vk status` is now `vk ping`.** The old name still works.
- **`vk publish --via` is now `--service`.** `--via` still works.
- `vk paths` labels the image cache root `data dir` and shows the dev and run state
  directories, VM name index and runs ledger.
- `vk-registry` uses less CPU serving blobs.
- `vk-registry` and the local `vk build` cache allocate less memory per blob.
- `vk-registry` refuses a push to an unknown upload without reading its body.
- `vk-registry` no longer holds a pushed blob in memory and stays responsive while
  finishing a large one.
- Image and build-cache pushes read and compress their data while uploading.

### Fixed

- `vk dev up` can finish setting up a running environment after the process that started it
  exits.
- `vk-registry` no longer reports a blob upload as busy just because the previous chunk
  finished while a child process held the upload file open.
- `vk-registry` no longer stores a blob compressed if its staged file changed length
  while being stored.
- Image and build-cache pushes report disk read errors instead of hanging.
- `vk node`, `vk tune` and `vk-gitlab` can reuse their state directory as soon as the
  previous holder releases it.
- `vk dev` keeps its `auto` endpoint address when a child inherits a port check or
  `vk dev doctor` checks the port concurrently. If the check itself fails, `vk dev`
  reports the error.
- `vk dev` no longer reports an environment as booting after the previous command finishes.
- `vk gc --dry-run` checks for active image pulls without taking the pull lock.
- `vk node` no longer intermittently omits a newly installed CI tool's version when a job
  starts during extraction.
- `vk` handles long replies from a UEFI guest's QEMU guest agent more efficiently and
  drops oversized replies even when the final fragment crosses the 32 MiB limit.
- Time spent sending a request to a UEFI guest's QEMU guest agent now counts toward its
  reply timeout.
- GitLab relays receive the hub's reason for refusing a session and a clean close when
  the hub hands over.
- Released grants and grants past their claim deadline no longer count toward the hub's
  active queue limits for capacity requests.
- `vk-gitlab` no longer waits 30 seconds for a request queued just as the hub connection
  stops accepting requests.
- A parallel `vk build` no longer waits up to two extra seconds to start the next stage
  when the last running stage finishes during a memory check.
- `vk gc --dry-run`, `vk reset --dry-run` and `vk dev prune --dry-run` no longer remove
  stale VM records.
- `vk dev prune` and `vk reset` no longer remove other VMs' stale records when the
  prompt is declined or there is no terminal to ask on.
- A request to a UEFI guest's QEMU guest agent now times out when the guest stops reading
  it, instead of blocking every later request for good. Later requests go through once the
  agent responds again.
- A guest that stops reading its serial console input no longer keeps a new `vk console`
  from taking the console over.
- `vk dev prune` and `vk reset` now check again before removal for VMs that started
  under the environment's state directory.
- A VM command frees its slot on a capped exec channel before the client receives its
  exit status.

## [0.114.0] - 2026-11-20

### Added

- **Boot from a raw root image (experimental).** `vk run --root-image DISK` uses an ext4
  or btrfs disk as the root with `--init image|entrypoint` or `--kernel image`. For btrfs,
  use `--kernel image` with btrfs built in or available as a module.
- **Boot a persistent disk with its own kernel (experimental).** `vk run --boot-disk DISK
  --init image|entrypoint` selects the newest matching kernel and initrd in the GPT disk's
  ext2 `/boot` on every boot, including guest reboots. The image's init or entrypoint
  starts only if `/boot` exposes the root of that partition.
  With `--boot-cmdline root=…`, a Debian initramfs-tools initrd with a merged `/usr`
  can mount the root before handoff, including LVM on LUKS unlocked with a key file
  on `/boot`. Boot fails if the initrd requests `drop_capabilities=`.
- **Linux `vk build` now runs `ADD`.** Earlier builds could succeed with `ADD` files missing.
  HTTP(S) downloads apply the stage's configured egress allowlists, including a placed job's
  hub allowlist.
  Each request checks the host before DNS, including on redirects, and connects directly over
  IPv4. Loopback and link-local addresses are blocked. `--build-net none` disables downloads.
  `--checksum=sha256:…` verifies a single URL and allows a verified cached copy to work offline.
  The download's SHA-256 identifies its cached copy and contributes to the build key. With a
  destination ending in `/`, the file takes its name from the URL's last path segment. Its
  default mode is 0600.

  `ADD` detects tar archives by their contents after applying wildcards and `.dockerignore`.
  It unpacks local archives (plain, gzip, bzip2, xz or zstd) unless `--unpack=false`.
  Downloaded archives need `--unpack=true`. Other sources follow `COPY` rules.

  Compared with Docker, unpacked entries take root ownership or `--chown`, and source
  timestamps are lost. Each build fetches unpinned URLs again, leaving image freshness
  unknown. `ADD` rejects archives containing device nodes or FIFOs, source patterns matching
  both archives and directories or symlinks, Git sources, `--from`, `--keep-git-dir` and
  `--exclude`. Windows builds reject `ADD`.

  Downloads and staged archives stay in `$XDG_CACHE_HOME/virtkit/add` (by default
  `~/.cache/virtkit/add`) without automatic eviction. Placed CI jobs use their own egress
  record for this cache. Job egress reports omit `ADD` downloads.
- **`vk run --quiet` (`-q`) hides pull, build, boot and service progress**, including the
  build dashboard, timing and resource usage. Guest output, warnings and errors still print.
  A failed build prints the end of its log. `--ssh` still prints the SSH command,
  `--audit-egress` the egress summary, and `--detach` the PID.

## [0.113.1] - 2026-11-20

### Changed

- **Dev environments created by an older `vk` now follow `freshness`.** Their guest agent
  comes from that release. This applies to `vk dev up`, `code`, `service up`, `exec` and
  `shell` in the primary guest, and tasks that need the environment. `ask` offers a restart
  and reuses with a note if declined or without a terminal. `reuse` attaches with a note,
  `refresh` restarts, and `require-current` refuses attachment and suggests `vk dev refresh`.

### Fixed

- **Taking over a half-readied dev environment keeps its creator.** A `vk dev` that finishes
  readying an environment another `vk` booted records that `vk` as its creator, not itself,
  so `freshness` and `vk dev status` still see an older guest agent. This holds for boots by
  this release onward; one by an earlier `vk` is recorded with no creator.
- **`vk build` preserves whitespace across Dockerfile continuations.** A quoted word split
  across lines stays whole. A changed instruction can miss the build cache once. Blank
  lines inside a continuation are skipped, and a doubled escape token (`\\`) ends the line.
  `vk build` and the hub's tools page read `# escape=`, `# syntax=` and `# check=` only
  at the start of the file, ignoring key case and spacing around `=`. A blank line,
  ordinary comment or instruction ends the directives. A comment above `` # escape=` ``
  therefore leaves the default `\` in effect. A repeated directive or an escape other
  than `\` or `` ` `` is an error. One leading byte-order mark is ignored.
- **Guest exec requests log only environment variable names.** Values passed through
  `vk exec --env` stay out of the request log.
- **`vk build` supports Linux `RUN` heredocs.** `RUN <<EOF` executes the body as a shell
  script. `RUN cat > f <<'EOF'` passes the body to `cat`, fixing the empty file produced
  by earlier versions. Both forms require `/bin/sh -c`, whether set by `SHELL`, inherited
  from an earlier stage or base image config, or left at the default. `SHELL` takes its
  arguments literally. The build rejects heredocs on `COPY`, `ADD` and `ONBUILD`, standalone
  heredoc scripts starting with `#!`, and all heredocs in Windows builds. Progress, step
  errors and `--print-plan` identify the step by its opening command. The guest's logged
  exec request omits the body. The hub ignores stage declarations and hints inside heredocs.
- **`vk build` rejects unknown Dockerfile instructions**, including misspelt keywords.
  As in Docker, `<<- EOF` and `cat<<EOF` do not open a heredoc. An unknown instruction
  in the intended body now stops the build. Previously the build could succeed with the
  intended file missing.
- **`vk build` fails when a `RUN` or `COPY` process dies from a signal**, including an
  out-of-memory kill. The guest command's status is 128 + the signal number. A missing
  status also fails the step. Earlier builds could cache and export a partial layer.
  The next build rebuilds layers from the old cache generation.
- **A build step fails if a mount cannot be removed.** This prevents a leftover
  `RUN --mount` or `COPY --from` mount from diverting the next step's writes from its
  image layer.
- **Builds retry failed steps after a guest OOM kill.** If a `RUN` or `COPY` fails and
  virtkit detects a new OOM kill in the guest, the next build retries the step.

## [0.113.0] - 2026-11-18

### Added

- **Pass arguments to the image's init.** `x-virtkit.init_argv` (or `vk run --init-argv`)
  sets the program and arguments that `init: image` hands PID 1 to.
- **Boot the image's init on a read-only root.** `x-virtkit.root: ro` (or
  `vk run --root ro`) hands `init: image` a read-only `/`, as a real boot does. It stays
  read-only until the image remounts it, which systemd does from a `/` line in its fstab.
  Until then, systemd's first-boot presets cannot enable units.
- **Prepare the machine before its init starts.** `x-virtkit.prepare` (or
  `vk run --prepare`) runs a command to completion, on a writable root and with
  `vk exec` available, before `init: image` hands PID 1 over. A failing command leaves
  the guest up for inspection, without its init. `vk status` reports where the handoff
  stands.

### Changed

- Update the guest kernel to Linux 6.18.64 LTS.

## [0.112.5] - 2026-11-17

### Fixed

- **Give idle file cache back to the host with `--init image` and `--init entrypoint`.**
  These guests now honor `--reclaim` and `x-virtkit.reclaim`.
- **Return freed guest memory to the host with `--kernel image`.** The guest loads
  the balloon driver at boot when the image kernel supplies it as a module.
- **Return more idle guest memory to the host.** Guests running systemd services or
  containers can now trim file cache those workloads haven't used recently, including
  cache left behind after they exit.
- **Setting `reclaim` to a size or share leaves the guest's `/sys/fs/cgroup` unchanged.**
  In guests with swap, trimming asks the kernel to spare anonymous pages when it supports
  that option.

## [0.112.4] - 2026-11-17

### Changed

- Update the Rust dependencies to their latest compatible releases, among them
  `rsa` 0.10.0, the first stable release fixed for RUSTSEC-2023-0071 (Marvin;
  vk ran its release candidate, which already carried the fix), `rustls-webpki`,
  `russh` and `redb`.

## [0.112.3] - 2026-11-17

### Fixed

- **Fix boot panics with `--kernel image`.** Boot modules now load in dependency
  order from the image's `modules.dep`, replacing the fixed order. This fixes
  Debian bookworm kernels 6.1.0-55 and later, where `virtio` needs `virtio_ring`
  but was loaded first ([#11](https://github.com/virtkit-dev/virtkit/issues/11)).

## [0.112.2] - 2026-11-17

### Fixed

- **Limit CPU and memory use when restoring cached images on many-core hosts.**
  Unpacking an image layer or reassembling a cached bundle now uses at most 16
  workers per operation, matching the limit for caching images.

## [0.112.1] - 2026-11-16

### Changed

- Update the guest kernel to Linux 6.18.63 LTS.

### Fixed

- **The registry accepts larger task-rs cache snapshots.** The limits are now
  65,536 digests and 16 MiB per manifest. With one blob per roughly 1 MiB
  uncompressed chunk, snapshots of about 64 GiB fit; those above about 4 GiB
  previously failed with `MANIFEST_INVALID` "over 4096 referenced digests".
  A job's `registry.vk` retries manifest uploads up to 16 MiB. Update the nodes
  and the registries where caches are saved.

## [0.112.0] - 2026-11-14

### Changed

- **The GitLab pages hide completed runner commands unless the added runner still needs a
  lane.** Pending and failed commands remain visible. A completed add stays visible only
  while the relay still has that runner without a lane.

### Removed

- **Node labels no longer control placement; use pools and lanes.** Unmatched labels left
  runner jobs waiting with only "no fitting node" as an explanation. Node and runner config
  labels are now ignored, with a startup warning to remove them. The `--label` option of
  `vk-hub relays runners add`, the Labels fields of the add-runner and headroom forms, and
  labels in the runner, headroom and `vk-hub nodes` tables are removed. Update the hub first;
  relays and nodes then update in any order, the hub ignoring the labels of older ones. API
  key requests and new headroom entries with labels are rejected. On upgrade, existing
  headroom entries keep their pools; label removal is audited.

### Fixed

- **Long-lived Linux VMs reclaim cached shared files before reaching the host's descriptor
  limit.** Those files can accumulate until further opens fail with "Too many open files".
  vk asks the guest to drop caches, at the cost of rebuilding them on later access.
  This requires a reachable guest agent and does not guarantee a limit on open files.

## [0.111.0] - 2026-11-13

### Added

- **The nodes table shows each node's pools.** `vk-hub nodes` and the web UI's nodes table
  gain a POOLS column (`-` for a node in no pool).

- **The hub warns when changes leave runner lanes without nodes.** `vk-hub nodes pools`
  and node pages name the affected runner lanes, and the hub logs them. Lane edits that do
  so warn before confirmation.

### Changed

- **A lane selects the pools and nodes its runner's work runs on.** The relay's pool no
  longer controls placement, and an empty runner selection gets no work. On upgrade, empty
  runner lanes select their relays' last reported pools, if any. Existing lane `nodes` are
  read as `pools`; selected nodes no longer need to belong to the relay's pool.

- **The lane form shows where its work runs.** It lists pools and nodes in one place with the
  nodes the selection resolves to, and asks before saving a runner lane that selects nothing.
  The Lanes table, runner rows and project pages show the nodes a lane's work can go to.

- **The hub logs who changes a node's pools**, including the assigned pools or removal
  from every pool, as it does for quarantine and concurrency ceiling changes.

- Rust toolchain upgraded to 1.100.0.

### Removed

- **A GitLab runner no longer names a pool**; its lane on the hub selects where its work runs.
  `[[runners]]`, `vk-hub relays runners add` and the add-runner form drop the pool; a `pool`
  left in a `vk-gitlab` config is ignored with a warning. Upgrade the hub first: this
  `vk-gitlab` needs a hub of this release, and the hub adds runners only to updated relays.

## [0.110.2] - 2026-11-11

### Fixed

- **GitLab artifact names, paths and exclusions expand variables.** `paths: [src/${REPORT}.xml]`
  now uploads the file it names, from the job's variables and those its steps set through
  `$GITLAB_ENV`. An expression beyond `$NAME`, `${NAME}`, `${#NAME}` and the `-`, `+`
  operators is kept as written, with a warning in the job log.

## [0.110.1] - 2026-11-11

### Fixed

- **Node names fit the hub's jobs list.** A wider node column truncates long names like
  branches, favoring the endings that distinguish nodes. Hover to see the full name.

## [0.110.0] - 2026-11-11

### Added

- **Windows jobs can fetch approved install media without a remote build cache registry.**
  The node fetches missing media from its registry's file store with a read-only credential
  the hub gives each job and keeps from its guest. Media outside the build context must be
  approved in `[executor] windows_media`. If a fetch is needed and neither credential is
  available, the build reports what is missing.

- **Rename install media after upload.** `vk-hub media rename` and a Rename form on a medium's
  page in the web UI change the name it is listed and stored under, on the hub and on each
  registry holding it. The hub reports failures and keeps those registries listed under their
  old names; renaming again retries them. A failed rename may have partly changed registry tags.

## [0.109.0] - 2026-11-11

### Added

- **The fleet hub can set nodes' Windows build settings**: which install media placed jobs'
  Windows builds may use (`executor.windows_media`) and how long unused Windows build caches
  are kept (`executor.windows_cache_idle_secs`), fleet-wide or per node. A node's own config
  still wins.

- **`vk-registry` takes large files in one request.** `PUT /files/<dir>/<name>` stores a
  multi-gigabyte file as `vk registry put --dir` does, optionally checked against an expected
  sha256 and with annotations. A registry streams two at a time, and refuses one its store
  has no room for before it starts.

- **Upload Windows install media through the fleet hub.** `vk-hub media add <iso>` streams an
  ISO to the fleet's registry for Windows builds and approves it for jobs. `vk-hub media`
  lists and edits its description, source and licence.

- **Manage install media from the hub's web UI.** A Media tab shows what each medium installs,
  when its licence must be renewed and whether jobs may use it; operators upload, describe,
  approve and remove media from the browser.

- **Remove a node from the hub's web UI.** A node's page offers *Remove* in its danger zone,
  as `vk-hub nodes remove` does, after asking to confirm.

- **The hub shows each node's address and service account.** `vk-hub nodes` and the web UI
  list the IP a node's latest session came from, which follows a host with a dynamic address,
  and the account its `vk node run` runs as. The account needs a node at this version.

### Changed

- **Host checkouts use the CI tools' git.** With `host_checkout`, the clone uses an executable
  `git` from `[executor] tools_dir`, falling back to PATH. Once installed, tools built at the
  hub's request are the enrolled default, so nodes need no separate host git. Nodes requiring
  signed releases use that default only in job VMs.

## [0.108.4] - 2026-11-11

### Fixed

- **A build sees its context as root's, as under Docker.** `COPY` and `RUN --mount` from the
  build context, or from a named build context, used to show the owners of the host checkout,
  so the image and the stage key depended on the uid of the user who checked it out: hosts
  whose runner user had another uid shared no stage cache, and a cache namespaced on
  `DOCKER_STAGE_HASH` split per host. Stages that read the context rebuild once.

## [0.108.3] - 2026-11-10

### Fixed

- **A service or job booting its image's own kernel (`kernel: image`) no longer needs
  decompressors on the host.** gzip, xz and zstd kernels boot without them, fixing Debian
  kernel boots on nodes without xz-utils. lz4 and bzip2 kernels are rejected with an error
  naming the format.

## [0.108.2] - 2026-11-10

### Fixed

- **A fleet job larger than its reservation no longer starves on its node.** While it waits
  for the rest of its size, the node turns down new reservations instead of letting smaller
  jobs take the room it waits for.

## [0.108.1] - 2026-11-09

### Fixed

- **vk-hub's built-in CI tools build to the same bytes on every node.** Each build's git
  binaries used to differ, so nodes building the same definition reported different checksums
  for them.

## [0.108.0] - 2026-11-08

### Added

- **Registry storage areas can grant fleet nodes access.** `vk-hub namespaces add --grant`
  takes `nodes`, every node, or `node <id>`, one node, beside the job rules, on areas whose
  path has no placeholders; `*` still means every job only. Nodes get no access unless granted.
  The registry's access tab lists these rules by node.
- **Removing a fleet node revokes its registry access.** Registries managed by the hub refuse
  the removed node's tokens as soon as they hear of the removal, also after they restart.
- **vk-hub issues fleet nodes their own registry access.** A node granted access to the
  hub-managed registry it uses gets a token for it when it connects, renewed before it expires
  and replaced when the registry or the node's grants change; one no longer granted anything
  is told to drop it.
- **Fleet nodes keep the registry access the hub issues them.** A restarted node, and any
  `vk` run on it, has it while it is valid even with the hub unreachable; it goes when the hub
  withdraws it, the node joins again or is removed, or the hub names another registry.
- **Fleet nodes reach the hub-managed registry with the access the hub issues them.** A node
  with no registry credential of its own uses it for `virtkit/` bundles, `vk registry pull`,
  the Docker relay, caches and build locks, and for a placed job's image pulls once the job's
  token has expired; access that has expired is reported rather than replaced by anonymous
  requests. A job's pipeline images and caches still need the job's own token, and fail once it
  has expired.
- **`vk build` on a fleet node pulls private base images from the hub-managed registry.** Base
  images on that registry are pulled with the node's access, or with a placed job's token for
  the job's builds, and a build cache naming that registry without a credential of its own uses
  it too; images on other registries are still pulled anonymously.
- **`vk run` on a fleet node builds from private base images on the hub-managed registry.**
  Compose service builds and `-f` boots pull such bases with the node's access, as `vk build`
  does.
- **Jobs from a fleet node's own gitlab-runner can reach the hub-managed registry.** A storage
  area's `--grant` takes `guests` for them, within what the node itself is granted; such jobs
  then reach the registry at `registry.vk` with that access only, never the node's own. Jobs the
  hub places keep their own token alone. Nothing is granted unless an area says so.
- **vk-hub comes with the CI tools nodes need.** The hub holds a reproducible definition of a
  static git (with `git submodule`) and git-lfs of its own, labelled with their versions, which
  nodes build to hand their jobs; it declares the hosts its build reaches, `cache.nixos.org` and
  GitHub's. It has no gitlab-runner, which jobs the hub places never run: a fleet whose nodes run their
  own gitlab-runner adds a definition that includes it. `./update-ci-tools.sh` re-pins it.
- **Fleet nodes give their jobs the CI tools the hub installed.** A node whose config names no
  tools directory hands its jobs the tools it last built for the hub, once it has built any.
- **vk-hub keeps its nodes on the CI tools it names.** The new `tools` setting, fleet-wide
  or per node, names the tools nodes should have: the hub's own by default, a definition it
  holds, or `none`. The hub has every node that lacks them build them, so a new node's jobs get
  git with no operator step. A failed build is shown on the node and tried again after 5
  minutes, then 30 minutes, 2 hours and 6 hours; after that it waits for `vk-hub nodes tools`,
  which now asks for the setting's tools by default.
- **`vk build` stages can declare the network their `RUN` steps need.** A `# vk:
  allow-name=… allow-ip=…` line above a stage's `FROM` holds its steps to those hosts, on top of
  whatever the build allows; `--build-net declared` gives a stage that declares nothing no
  network at all. CI job builds honor it too. A build that was refused any host ends by
  listing them.
- **Fleet nodes build CI tools with only the network their definition declares.** Each stage
  reaches the hosts its Dockerfile declares, within the node's `[egress.build]`, and nothing if
  it declares none. The node keeps what the build contacted and was refused, and a failed build
  names the hosts it was refused.
- **Operators download and add CI tools from vk-hub's web UI.** The Updates page offers each
  tools definition the hub holds, the built-in one included, as a download, and takes a new
  one as an uploaded tar or gzipped tar of its build context, checked and labelled as
  `vk-hub tools add` does.
- **Fleet nodes never give jobs CI tools that changed after they were installed.** A node
  records a checksum of every file of the tools it installs and checks them before each job
  that would get them; a job whose tools changed fails before it starts. The node reports the
  checksums, whether its tools are still intact, and what their build contacted and was
  refused. `vk-hub nodes` and the audit log flag a node whose tools changed, which the hub has
  build them anew, and one whose tools hold other files than other nodes built from the same
  definition. Tools installed by an earlier `vk` are rebuilt to record their checksums.
- **vk-hub's web UI shows CI tools in full.** Each tools definition has a page: the settings
  and nodes that use it, the network each stage of its build declares, each node's build and
  whether its tools are intact, what the build reached and was refused, and the files nodes
  installed, with those that differ between nodes flagged. A node's page shows its tools, their
  check and its automatic build with its next attempt; operators build a failed build's tools
  again from there, and remove a definition no setting names, after confirming.

## [0.107.1] - 2026-11-08

### Fixed

- **A VM on a tap can no longer pass checksum or segmentation offload requests to the host
  kernel.** A guest could otherwise reach host-kernel bugs in that path, such as the IPv4
  fragmentation flaw fixed in Linux 7.3 and backported to 7.2 and the longterm kernels; patching
  the host kernel is still recommended.

## [0.107.0] - 2026-11-07

### Added

- **vk-hub manages node settings from the CLI and web UI.** Use `vk-hub settings set` and
  `unset`, or the web UI's Settings page, to set capacity, VM sizing and a hub-managed registry
  fleet-wide or per node, with per-node settings
  winning over the fleet's; a value of the wrong type or out of bounds is refused at once.
- **vk-hub shows what each node's settings come to.** A node's page lists each setting's value
  and whether it comes from the node's config file, the hub, the host's size or a default, the
  hub's settings it refused, the release keys it trusts (flagged when it has keys but does not
  require signed updates), its automatic update and its vCPUs in use; `vk-hub nodes` shows the vCPUs
  too.
- **A registry's CA reaches the nodes it is named to.** `vk-hub registries set-url --ca`
  takes the CA a registry's certificate chains to, and nodes the hub names the registry to
  trust it with no config of their own.
- **vk-hub keeps its nodes on a target release.** `vk-hub release target` sets the `vk` the
  fleet should run: setting it rolls it out to the nodes running an older version, and from then
  on a node that falls behind, such as one that just joined, is updated on its own once it is
  ready. Nodes on a newer version, with their own gitlab-runner, or whose keys would refuse the
  release are left alone, a node running a pre-release or development build is shown as not
  updated automatically, and a node whose update failed waits for an operator's `--retry`. The
  target must be signed by one of `[nodes] release_keys` when the hub sets any, and cannot be
  deleted while it is the target. The web UI's Updates page shows the target and each node's
  status, and lets operators set or clear the target and resume its updates.
- **A fleet node's jobs have a network with no config of its own.** Unless its config file
  sets `[net] mode`, a node enrolled with a hub gives its jobs the per-job switch, held to its
  own `[egress]` and the hub's egress rules, so they can reach the registry proxy and run
  services. The hub cannot change this; a node that wants its jobs offline sets `mode = "none"`.
- **A fleet node checks update signatures with no config of its own.** The release keys in the
  hub's `[nodes] release_keys` are pinned on each node when it joins, and from then on it
  requires updates signed by one of them, as it would with the keys in its own config, which
  still win; `[node] require_signed = false` in its config makes a signature optional, as it
  does for those keys. Nothing the hub says later changes them. The node reports which keys it
  trusts, where they come from and whether it requires a signature.
- **A fleet node can use the registry its hub names.** With no `[registry]` in its config, the
  node takes the hub's, CA included, and holds no registry credential of its own: its jobs'
  guests reach the registry with the token the hub gives each job, and so do the node's own
  pulls of the job's images.
- **CI jobs can wait for vCPUs as they wait for memory.** With `[executor.schedule]
  cpu_overcommit` set, a job waits while the vCPUs of the jobs' guests and their services would
  pass that many per CPU of the host, and `vk tune` asks the runner for no more jobs than that
  leaves room for, though always at least one. A fleet node does this at 2 unless its config or
  hub says otherwise, and vk-hub stops placing jobs on it past that.
- **A fleet node takes settings from its hub.** Capacity and VM sizing settings and the
  registry may come from the hub; anything the node's own config file sets still wins, and
  every `vk` on the node uses the result. The node refuses anything else the hub sends and
  reports each setting's value and where it comes from. `vk node run` restarts itself in
  place when they change.
- **vk-hub namespaces can keep chosen branches' and tags' caches apart.** A namespace path may
  hold the new `{scope}`, which is `all` for most jobs, so the namespace stays per project
  and protection; `vk-hub namespaces add … --isolate <glob>` gives the refs it matches a scope
  each, which no other ref's job reaches. The path's leading fixed part is reserved: no other
  namespace may reach it, so grants cannot add up across scopes.
- **vk-hub adds a `ci-build` namespace for build caches,** one per project, protection and
  isolated ref, kept 14 days, to every registry taking tokens, existing ones included unless a
  namespace already uses that name or root.
- **`[jobs] require_job_build_cache` in hub.toml** places jobs only on nodes that cache their
  builds by project, protection and scope; `vk-hub nodes` says why another takes none.

### Changed

- **`pipeline/build/` images are pulled with the job's token,** as they are published, even
  when the node has its own registry credential. That credential needs no read access to
  the pipeline namespace; pulls use it when the job's token expires.
- **Nodes that lend guests the job's registry token and have no registry credential
  now use that token to pull placed jobs' images,** replacing anonymous pulls; once the token
  has expired, they pull anonymously again.
- **vk-hub places jobs only where a node's memory is free now as well as within its budget,**
  keeping 15 % of the node's RAM spare, as `vk tune` does.
- **A fleet node needs no memory budget or vCPU ceiling in its config.** Unless its config or
  hub sets them, its jobs' memory is budgeted at the host's RAM less the smaller of 4 GiB and
  10 %, and a job may ask for up to all of the host's CPUs; the default job VM keeps 4 vCPUs
  and 4 GiB, less on a smaller host. `vk tune` works on such a node with no config.
- **A node keeps each placed job's builds to its project, protection and scope.** Built
  images, layers, build locks and Windows builds are cached under the job's `ci-build` prefix
  with its token, or not at all, no longer in `[build] cache_registry`, and what the node
  built for one scope is not found by another. A node whose guests' registry proxy lends its
  own credential (`proxy_guests` without `guest_credential = "job"`) keeps the old behaviour.
  A placed job's Windows build takes install media from outside its build context only when
  `[executor] windows_media` lists them. Placed jobs build with the cache off, and say why,
  when the hub is older (upgrade it first), mints no tokens for the node's `[registry]`, or
  has no `ci-build` namespace there because another namespace held that name or root, or
  when the node's `[registry]` is missing or local.
- **vk-hub validates namespace paths for every job.** Paths that could exceed the registry's
  limits with a job's identifiers are rejected when stored, instead of leaving that job
  without access.
- **vk-hub rejects unusable registry paths.** Namespace paths and operator token grants
  are rejected when stored or minted if they exceed 16 components or contain `tags`,
  `manifests` or `blobs` as a component. GitLab instances cannot use those names either.
  These paths were already refused by the registry.
- **While a fleet is upgraded, hosts of this release and earlier ones may each build the same
  cached layer once** instead of waiting for each other's build.

### Fixed

- **GitLab jobs without `MICROVM_CPUS` or `MICROVM_MEM` respect
  `[executor.vm] max_cpus` and `max_mem`.** Previously, they used `cpus` and `mem` even
  when those exceeded the ceilings.
- **vk-hub counts accepted jobs until a later heartbeat reports them.** Previously, they
  stopped counting against memory and vCPUs before the node reported them, allowing offers
  the node would refuse.
- **A vk-hub rollout no longer sends an older release to a node updated by hand meanwhile.**
  A node that has reached the release's version or a newer one since the rollout started is
  skipped when its wave comes, instead of refusing the update and pausing or aborting the
  rollout, or being downgraded.
- **A vk-gitlab relay whose session vk-hub ends is told why.** A relay superseded by a newer
  session, removed or refused could previously see its connection fail instead of reading the
  hub's reason.

## [0.106.1] - 2026-11-06

### Fixed

- **Security: vk-registry refuses a pushed manifest that names anything but a lowercase sha256
  digest.** A manifest or index whose config, layers, child manifests or subject name another
  digest, `sha512:` included, is refused with `DIGEST_INVALID` instead of being stored.
  Manifests the pull-through relay fetches from an upstream are kept as they come.
- **Security: `vk` checks every digest a bundle pulled from a registry names before using it.**
  A `MICROVM_IMAGE`, build-cache entry or Windows layer whose manifest names anything but a
  lowercase `sha256:` digest now fails to restore, with an error naming it, instead of being
  assembled from whatever the node's local cache holds under that name.
- **Security: a blob stored by vk-registry always matches its digest.** A chunk sent to a blob
  upload while the upload was being completed could change the stored blob after its digest
  was checked. Such a chunk is now refused, and the upload completes with the bytes it
  verified.

## [0.106.0] - 2026-11-05

### Added

- **A GitLab relay holds one HTTP/2 connection to vk-hub.** The relay's session and its requests
  share it, and the session authenticates them. The hub tells the relay when its reservations
  and jobs change and the relay fetches them, so no request is held open waiting. API-key
  clients, nodes, registries and relays of earlier releases stay on HTTP/1.1, as before.

### Changed

- **vk-hub's GitLab server pages show each relay with its runners.** Runner tables fit the
  page, with scheduling details folded under each runner. A runner without a lane says its
  jobs are refused. Operators add and remove runners there; the Overview's relays link there.
- **vk-gitlab needs a hub of this release: upgrade the hub first.** Against an older hub it
  logs that the hub must be upgraded and takes no jobs from GitLab until it is.

### Fixed

- **Faster small reads from vk-registry.** Clients reading many small objects over one
  connection, such as a build cache fetching entries, no longer wait about 40 ms extra
  per read.
- **Faster small reads through a node's registry proxy.** A job reading many small objects
  from the registry, such as a build cache, no longer waits about 40 ms extra per read.

## [0.105.1] - 2026-11-05

### Fixed

- **No reservation refused at relay start.** A vk-gitlab runner asked the hub for capacity
  before its inventory told the hub GitLab had verified it, so the hub refused it once with
  "not verified with GitLab" and the runner showed *unhealthy* for a check interval. A runner
  now waits until the hub has its verified inventory, which goes out without coalescing.
- **A runner GitLab did not answer at start is verified again.** A verify that got no answer
  was retried only on the runner's next job, which the hub refused it, and otherwise a day
  later. It is now retried, backing off up to five minutes.

## [0.105.0] - 2026-11-05

### Added

- **Boot a pipeline's own images.** On a fleet, a job or service image
  `pipeline/build/<name>[:job-<id>][@sha256:…]` boots the image published under that name in
  the job's pipeline: `job-<id>`'s, or the latest. A missing image fails naming the producer
  job to rerun. Naming the pipeline namespace's images directly is refused for every job;
  `[registry] pipeline_root` (default `ci-pipeline`) says where that namespace lives.
- **Build a pipeline image from a job.** On a fleet, `vk-agent build [-f FILE] [--target
  STAGE] [--build-arg NAME=VALUE]… --as NAME CONTEXT` builds an image on the host
  from a context produced by the job and publishes it in the job's pipeline, printing the
  `pipeline/build/NAME:job-<id>@sha256:…` reference a later job boots. `[executor]
  guest_build` turns it off; it is off by default on a node whose registry proxy lends guests
  its own credential. `guest_build_max_context` and `guest_build_max_entries` cap a context.

## [0.104.0] - 2026-11-04

### Added

- **Add and remove vk-gitlab runners from the hub.** A relay with `runners` in `[hub] allow`
  accepts hub runners alongside configured runners and may start with none of its own. It
  checks each token with GitLab before starting the runner and keeps it in a private file
  under its state directory. Removed runners stop requesting jobs and leave after their
  running jobs finish.
- **`vk-hub relays runners add|remove`.** Add a runner created in GitLab to a relay, from a
  token file or stdin, with its pool, labels, envelope and limits; or remove one added this way.
  The hub passes the token on to the relay without keeping it. `vk-hub relays show` tells each
  runner's source and how each runner command ended.
- **Add and remove runners from GitLab's Overview.** Operators add runners from eligible
  relays' rows and remove runners added on the hub from their rows. Relay rows show the latest
  runner change's outcome. New runners without a lane show that their jobs are refused until
  one is added.

### Fixed

- **A slow DNS resolver no longer cuts peers off the hub.** `vk node`, `vk-registry` and
  `vk-gitlab` look the hub's name up at most once a minute, and keep reaching it at its last
  known addresses while the resolver fails.
- vk-hub: pages left open during an update reload when they reconnect, so
  menus and headers match the live content.

## [0.103.0] - 2026-11-04

### Changed

- **Capacity lanes replace tenants and project placement rules (breaking).** Each GitLab
  runner, each API key given one, and the other API keys together are a lane with its own
  weight, slot limit, allowed nodes, and projects with optional branch filters. A lane's nodes
  apply when room is granted, before GitLab hands a job over. On first start the hub converts
  its policy once and keeps the original; placement rules it cannot express hold the converted
  policy until an operator sets it again. `capacity-policy set` still accepts the earlier format
  for this release.
- **Lanes page.** *Capacity* is now *Lanes* (`/lanes`; old links redirect). Each lane shows the
  slots it holds and its waiting work, and is edited on its own: map a runner, add an API key
  lane, change weight, max slots, nodes, projects and branches, or unmap it. Production headroom
  is edited there too. A converted policy that is not active yet is activated from the page.
- **Live scheduling view.** The Lanes page shows live what waits at each scheduling step and why,
  each waiting lane's slots against its weight, and the scheduler's last pick.
- **Queued jobs follow lane changes.** A queued job whose runner is unmapped, or whose project or
  branch its lane no longer allows, waits until allowed again or its deadline.
- **Navigation regrouped.** *Nodes* is now *Fleet*. GitLab's first tab, *Overview*, shows the
  servers, then the relays (formerly *GitLab adapters*; `/relays` redirects there) and the
  runners waiting for their server. On a server's page, operators edit or map each runner's lane
  from its row.
- **Action confirmations point to the right place.** They say where the result appears
  instead of "below", which pointed away from them at the bottom of the window.
- **Update phase on the Updates page.** While a rollout updates a node, its row and the
  rollout's table say whether it is draining (with the VMs left), downloading or validating.

## [0.102.4] - 2026-11-04

### Changed

- Update the guest kernel to Linux 6.18.60 LTS.

### Fixed

- **A job no longer hangs on its shared checkout when a burst of file accesses fills the
  VM's request queue.** If the queue emptied before a refused request was queued for retry,
  the job stalled until something else used the share or it timed out. Refused requests
  are now always resent once the queue has room.
- **A job blocked on its shared checkout recovers in more cases.** Another missed
  notification of a host reply is now detected: the request completes within about
  20 seconds instead of blocking the job until it times out, and the job reports a
  virtio-fs stall.

## [0.102.3] - 2026-11-03

### Changed

- **Confirmations stay in view.** Questions show at the bottom of the window, wherever the
  button was, with a Cancel button.
- **Updates page at `/updates`.** The old `/operations` links redirect there.
- **Updates page regrouped.** Fetch sits with the release list; upload opens from a button.
  The hub, GitLab adapters, registries and nodes show their versions and last updates in
  matching tables, and a rollout starts under the nodes.
- **Rollouts tab.** The rollout history moved to a tab of its own. The Updates page
  shows only rollouts in progress.

## [0.102.2] - 2026-11-03

### Changed

- **Fetch all programs at once.** The Updates page fetches every program's release from
  GitHub in one go.
- **Shorter release list.** The Updates page shows the ten newest releases, with a link to
  the rest.

### Fixed

- **The hub accepts vk-hub and vk-gitlab releases.** Uploading or fetching either was
  always refused.

## [0.102.1] - 2026-11-03

### Changed

- **Plainer web UI text.** The hub's web UI explains pages, settings, errors and
  confirmations in shorter, more direct sentences.

### Fixed

- **A changed `${localEnv:…}` value no longer restarts a dev environment just because the
  same text also appears elsewhere in its config**, such as in a path or an image tag.
  `vk dev up` and `vk dev status` now judge the change only by where the value is actually
  used, so one used in `exec-env` still applies to new sessions without a restart.
  Environments booted by an earlier vk get this from their next boot.

## [0.102.0] - 2026-11-02

### Added

- **Versions on the web UI.** The top bar shows vk-hub's version beside its name, and the
  Storage list shows each registry's version.
- **vk-registry releases from GitHub.** `vk-hub release fetch --program vk-registry` fetches a
  release's `vk-registry`, and the Updates page uploads or fetches releases of either program.
- **Registry update policy checked before sending.** `vk-hub registries update`
  refuses an update the registry's last inventory says it would refuse: `update` missing from
  its `[hub] allow`, or an unsigned release for one that requires signatures.
- **Update registries from the web UI.** The Updates page shows each registry's version,
  update permissions and last update live. Update forms on this page and each registry's
  page require confirmation.
- **vk-gitlab releases on the hub.** The hub holds `vk-gitlab` releases as it does `vk` and
  `vk-registry` ones: `vk-hub release add|fetch --program vk-gitlab` and the Updates page's
  upload and fetch. `vk release-key sign --program vk-gitlab` signs one.
- **Update GitLab adapters from the hub.** A vk-gitlab whose `[hub] allow` lists `update`
  installs a `vk-gitlab` release the hub holds, from the Updates page's GitLab adapters section
  or `vk-hub relays update <id> --release <sha256>`. It finishes the job requests it has out,
  then restarts on the release with its running jobs untouched, and rolls back if the release
  does not come back. `[hub] release_keys` makes it require releases signed with `vk
  release-key sign --program vk-gitlab`. `vk-hub relays show` lists the updates issued and how
  each ended.
- **Update the hub in place.** With `[update] allow = true`, the Updates page's Hub section or
  `vk-hub update --release <prefix>` updates the hub to a `vk-hub` release it holds (`vk-hub
  release add|fetch --program vk-hub`) without refusing a connection: clients wait the few
  seconds it takes, no queued job is lost, live pages reconnect, web UI sign-ins under way
  finish and pending confirmations can be answered after the update. A release that does not
  come up is rolled back by the hub's supervisor restarting `vk-hub serve`. `vk release-key
  sign --program vk-hub` signs releases for `[update] release_keys`. An update is refused
  while a release or tools are being added, uploaded or fetched, and those are refused while
  it runs. See `docs/fleet-prototype.md`, "Updating the hub".
- **Update a registry without refusing a connection.** Hub-driven updates preserve build
  locks and pending sign-ins while continuing to accept connections. Under systemd, open blob
  uploads and downloads finish on the previous version, for at most `[hub]
  update_drain_minutes` (60 by default); elsewhere they are cut after five seconds.
  `install-service`'s units now set `NotifyAccess=main`: reinstall them for transfers to
  survive an update. See `docs/registry-hub.md`, "Updates".

### Fixed

- **A registry update waiting for a long garbage collection no longer rolls back.** The
  release's two minutes to reach the hub start once the collection under way is done.
- **A registry stopped while installing an update finishes the install.** On its next start
  it installs the release instead of rolling it back, also when updating from 0.101.0.
- **A registry reconnects to its hub after its hub state stops parsing.** It moves the file
  to `<root>/hub/state.json.unreadable` and starts afresh, without manual removal.
  Hub-set read-only mode, token keys and retention windows apply only after the hub resends
  its desired state. A command whose outcome the hub has not stored may run again, and any
  update trial is dropped.
- **A registry's update no longer fails when the registry reconnects before its old
  connection closes.**
- **A release or tools download rides out a hub update or restart.** Nodes, registries and
  GitLab adapters retry a download from the hub that could not connect, was cut off or was
  answered busy, for up to two minutes without progress, and resume it where it stopped
  instead of starting over; the file is still checked against its digest.
- **A registry certificate that fails verification is reported at once.** A pull or push no
  longer retries it three times over 14 seconds first; this includes a certificate expired or
  not yet valid by the host's clock.
- **Registry transfers ride out a registry update or restart.** A pull or push whose registry
  refuses connections or cuts them is retried for up to 90 seconds, rather than three times
  over 14 seconds. A registry that cannot be reached is waited for once: for a minute
  afterwards, a build's further requests to it that cannot connect fail at once, so the build
  falls back to building locally sooner.
- **Pulling an OCI image rides out a registry restart.** Image and config downloads retry
  refused or cut connections rather than failing.
- **CI caches survive a registry restart.** A fleet job's cache download and upload wait for
  a registry that is restarting or busy, for up to a few minutes, rather than skipping the
  cache at once. A registry that stays unavailable, or stops answering, is not waited for
  again by that step's other caches.
- **A job's registry proxy rides out a registry restart.** A request through `registry.vk`
  that gets no answer or is turned away busy — a pull, a manifest or file push, an upload
  started — is retried as `vk`'s own registry transfers are, rather than failing at once with
  502. A guest whose registry stays down waits through those retries, up to a few minutes,
  then gets the registry's last answer if it was turned away, or a 502. Interrupted blob and
  manifest pulls by digest resume where they stopped.
  Upload chunks and ends, deletions, new directories, lock requests and bodies over 4 MiB are
  still sent once.
- **GitLab cancels reach the node across a hub restart.** A GitLab adapter keeps asking the
  hub to cancel a job GitLab canceled, gracefully or not, until the hub takes it, rather than
  giving up after about 15 seconds and leaving the job running on its node until the
  adapter's next restart; GitLab's trace and updates go on meanwhile.
- **Finished GitLab jobs are closed on the hub across its restart.** The GitLab adapter
  retries telling the hub that a job's outcome reached GitLab until accepted, instead of
  giving up after about 15 seconds and leaving the job open until the adapter restarts.
  A canceled job still stopping on its node is closed once it ends.
- **Repeated web UI confirmations say they were already answered.** Retrying after a lost
  reply now reports that the question was answered, rather than answered or expired.
  A confirmation refused because its target changed remains answerable once the original
  state is restored.
- **Web UI actions ride out a hub restart.** Buttons and forms report when the hub is
  unreachable during a restart, update or proxy failure, and retry for up to a minute before
  offering a retry button. Actions clicked meanwhile follow in order. Release uploads are
  not retried.

## [0.101.0] - 2026-11-01

### Added

- **Set a node's pools from its page.** The steering panel shows the pools a node is in, and
  operators replace them there, comma- or space-separated; an empty field takes the node out
  of every pool. A node is in at most 256 pools, from the page or `vk-hub nodes pools`.

### Changed

- **Pick a runner's nodes and pools from checkboxes.** The tenant page offers the hub's nodes
  by hostname, and pools with their node counts, instead of text boxes for node IDs and
  pools; a pool no node is in yet can still be typed. A placement rule on a project's page
  picks its nodes and pools the same way. Pages and confirmation questions name a runner's or
  rule's nodes by hostname, not by ID.

## [0.100.0] - 2026-10-31

### Added

- **Restrict a relay runner to selected nodes or pools.** Its capacity mapping accepts
  optional `nodes` and `pools`; requests and jobs use listed nodes or nodes in listed pools,
  least loaded first. Set these per runner on the tenant page and see current matching nodes.
  The GitLab server's page also shows the restrictions beside each runner.

### Changed

- **The hub's web UI groups its pages into sections.** The top bar shows Nodes (compute,
  storage, GitLab adapters, updates), GitLab (the servers, then a tab per server with its
  projects and runners), Capacity, Jobs, Egress and Administration (API keys, users, audit),
  with the current section's tabs below it, counting what waits for an operator. Connections is
  split among these pages, and the capacity policy has a section of its own. Old addresses
  redirect, so links in existing job traces still work.
- **Edit the hub's capacity policy through forms.** Tenant pages set weight and cap,
  list projects, map runners and remove tenants. Pick projects and runners the hub knows,
  or enter their instance and ID. Project pages list projects for tenants and add or remove
  placement rules individually. The policy page sets the fallback tenant, API keys' tenants,
  scheduling and headroom; its JSON editor for the whole policy stays folded away. Each
  change but adding a tenant still asks first, now saying what it changes. Projects listed
  before the hub has seen them have their own pages.

## [0.99.0] - 2026-10-29

### Breaking

- **The hub takes new work only from relay runners mapped to a capacity tenant, over session
  protocol 2**: each request names its runner, which must be verified with GitLab and mapped
  by its runner ID. Upgrade the hub, map the runners on its web UI or with
  `vk-hub capacity-policy set`, then upgrade the relays. An older `vk-gitlab` keeps its
  session with an upgraded hub and finishes and settles the jobs it holds, but gets no new
  work; a job it took from GitLab and had not yet submitted fails. Connections marks a relay
  that must be upgraded. An upgraded `vk-gitlab` is refused by an older hub: it asks GitLab
  for no jobs, logs that the hub must be upgraded and dials again about every minute.
- **API-key reservations share the fleet's capacity with GitLab runners**: each is charged
  to the capacity tenant the policy's `clients` maps the key to, or else to its `fallback`
  tenant, and waits its turn when that tenant uses more than others.
- **`vk-gitlab` refuses a configuration with `concurrent` or a runner's `request_concurrency`
  above 128, or more than 64 runners.** The hub ends the session of a relay that reports more
  runners or a larger `request_concurrency`.
- **New relay jobs require a project listed for their runner's tenant** in the capacity
  policy. Production runners also require a pipeline of one of the project's production
  branches.

### Added

- **The hub shares the fleet's capacity among GitLab runners.** A runner's job requests wait
  in the hub's queue, holding no slot under `concurrent` or `limit`, and the hub hands room
  to the tenant using the least, within each relay's `concurrent` and each runner's `limit`.
  A runner that finds no job backs off, and by default one runner at a time, fleet-wide, asks
  GitLab without having taken a job in the last minute (`probe_limit` and `busy_secs` in the
  capacity policy). Capacity a runner is using to ask GitLab stays counted across hub and
  relay restarts until the relay reports what came of it or no longer lists it. The client
  API gains queued reservations (`queue: true`), their tickets at
  `/v1/reservations/tickets/<ticket>`, and `POST /v1/reservations/<id>/claim` and
  `/v1/reservations/<admission>/outcome`.
- **Capacity tenants share the fleet by `weight` up to a `cap`, and production runners go
  first.** The hub hands room to the tenant using the least for its weight and holds a tenant
  at its cap of requests and jobs; a tenant's unused share goes to the others. Production
  runners' requests and jobs go before normal ones, normal work getting a turn after
  `production_probe_burst` production discovery polls since its last grant, and first after a
  hub restart. The policy's `headroom` entries, at most 64, reserve fleet capacity for
  production work.
- **A GitLab project's jobs can be restricted to some nodes or node pools**, all of them or
  those whose ref matches a glob, through `placement_rules` in the capacity policy (at most 64
  rules, each of at most 256 nodes and 256 pools). Rules match the ref the relay reports for
  the job. A job waits for a node its rules allow, giving back a reservation elsewhere, and
  ends saying why if none takes it in time; a runner of its own, whose pool holds the allowed nodes, keeps
  its reservations where its jobs may go.
- **A relay job whose project leaves its tenant's list before it is placed waits** until the
  project is listed again, or ends at its deadline saying the project is no longer listed.
- **The hub's capacity policy is set from its web UI or `vk-hub capacity-policy show|set`.**
  Connections lists the tenants; operators add one there, edit a tenant and its runner mappings
  on its page, a project's production branches and placement rules on the project's, or the
  whole policy. The UI lists what a change changes and asks first, except to add a tenant. Every
  change is audited and, but for adding a tenant, refused if the policy changed since it was
  shown. Connections also shows each runner's tenant and class, its requests waiting, offered
  and held, its jobs, its demand and backoff, and what it waits for; and each API key's
  principal ID. See `docs/capacity-arbitration.md`.

### Fixed

- **GitLab jobs refused pending project approval link to the project's page on the hub's web UI**,
  where an operator can approve it, instead of the hub's node address. Hubs without a web UI
  and older hubs still show the address given to `vk-gitlab join`.

## [0.98.0] - 2026-10-28

### Added

- **The hub's Connections page lists the approved GitLab projects**: *Approved projects* shows,
  by instance, when and by whom each was approved, with buttons for operators to reject or
  forget them. Rejecting or forgetting an approved project now asks for confirmation first.
- **Each GitLab project has a page on the hub**: linked from Connections' lists and from its
  jobs' pages, it shows the project's approval, its first refused job and how many were refused,
  and links to its jobs and observed traffic. Operators decide on the project there too.

## [0.97.0] - 2026-10-26

### Added

- **`vk-registry` deletes manifests**: `DELETE /v2/<name>/manifests/<tag|digest>`, with write
  access, removes the tag, or by digest every tag on it and the manifest itself from that
  repository, answering 202; the gc reclaims the space once nothing else uses it. It used to
  answer 405.
- **Jobs reach their storage areas by a fixed alias**: `vk-hub namespaces add … --alias
  task-cache` gives a namespace an alias. On `registry.vk`, `job/task-cache` resolves to its
  path for the job under `/v2/`, `/dav/files/` and in lock names. Tools use the same path
  across projects and protection levels. `VK_REGISTRY_AREAS` lists the job's aliases with
  their rights. Namespace paths may no longer start with `job`; existing paths under `job`
  disable aliases until moved. Nodes before this release get no aliases.
- **The job history's length can be set on the hub's Jobs page**: the count is audited,
  applies at once and wins over `job_history` until cleared; a lower count is trimmed in the
  background.

### Changed

- **The job history keeps 100,000 jobs by default**, up from 10,000: the database of an upgraded
  hub that sets no `job_history` can grow about tenfold.
- **The Jobs page's summary covers every matching job**, not the newest 10,000. A page of a
  100,000-job history renders in tens of milliseconds; for a few seconds after the hub starts,
  the page says it is still reading the history.
- **Restricted egress answers reverse lookups of the addresses an allowed name resolved to.**
  A job allowed `corp.example.com` that resolves `git.corp.example.com` can look up its
  address while it stays pinned for the VM under a name every layer allows, without
  `NXDOMAIN` or a blocked-lookup record. Other reverse lookups remain refused, including
  addresses reachable only through `allow_ip`.
- **Guests' lookups of `localhost` and `invalid` names are answered on the host**: well-formed
  names under `localhost` resolve to the loopback addresses and those under `invalid` to
  `NXDOMAIN`, under any egress policy, without reaching the host's resolver or showing as
  blocked lookups.
- **The hub's web UI omits a project's GitLab instance when it is the hub's only one**:
  the Egress and job pages show `acme/web` when `gl` is the only instance, and `acme/web [gl]`
  otherwise, replacing `acme/web on gl`. Egress rules and storage areas' access rules use
  the same labels (`Projects under wab/`, `Projects under wab/ [gl]`). With several
  instances, rules bound to none show `[every server]`.
- **The Egress page's Observed traffic hides projects with no reported jobs**,
  such as those of API keys from before the hub bound keys to GitLab.
- **The hub stores kept job output and job specs compressed**: kept output takes about 8 times
  less room in its database, and job specs about 40 times less. Earlier data is compressed in
  the background after upgrade; freed space is reused, but the database file does not shrink.
  Downgrading past this release prevents the hub from showing kept output or reading job specs.
- **`kept_output_total` counts the kept output of jobs that did not fail as stored,
  compressed**, so the default 1 GiB holds about 8 times more of it. `kept_output` and
  `kept_failure_output` still bound each job's output as it reads, uncompressed.

### Fixed

- **`vk dev code` picks up where it left off after the host sleeps**: the guest SSH server no
  longer hangs up on a command run without a tty when its connection drops, as sshd does not.
  The VS Code server its bootstrap leaves running now survives, and the reconnecting window
  finds its terminals and extensions where it left them. A session on a tty is still hung up
  on.
- **The guest registry proxy forwards request bodies for every method**. The registry
  rejects `MKCOL` bodies with 415; previously, the proxy dropped them and the registry
  created the collection as if no body had been sent.

## [0.96.0] - 2026-10-25

### Added

- **The hub enrolls GitLab relays**: `vk-hub token create --kind gitlab` issues their token,
  `vk-hub relays` lists them with their GitLab server and runners, and `relays show|remove`
  inspects or revokes one. A GitLab server a relay reports is pending until an operator
  approves it under a name, with `vk-hub gitlabs pending` and `gitlabs approve <url> --name
  <name>`; a server's instance cannot be removed while a relay is bound to it.
- **GitLab servers can be rejected and GitLab projects approved on the hub**: `vk-hub gitlabs
  reject|forget <url>` refuses a server's relays or takes that back, and `vk-hub gitlabs
  projects` lists, approves, rejects and forgets an instance's projects by ID, all audited.
- **`vk-gitlab join` enrolls a `vk-gitlab` with a hub as a relay**, with a token from `vk-hub
  token create --kind gitlab`, and `vk-gitlab leave` forgets the hub; both are refused while
  its runners hold jobs.
- **Operators add and remove GitLab servers on the hub's Connections page**, as `vk-hub gitlabs
  add` and `remove` do; a server is removed only once no relay is bound to it.
- **The Connections page's GitLab tab shows the relays and their runners**, live: each relay's
  reach, server and its approval, the certificate digest it reports, and each runner's
  placement, state and load. Operators remove a relay there.
- **The Connections page lists the GitLab servers and projects waiting for approval**, counted
  on its link, and the rejected ones: operators approve a server under a name, reject it or
  forget its rejection, and approve, reject or forget an instance's projects, ticked together.
- **Operators add a GitLab relay from the Connections page**: its token is shown once, with the
  `vk-gitlab join` command that redeems it.
- **An enrolled `vk-gitlab` reports to its hub** its GitLab server, with the digest of its
  certificate's key to check before approving it, and each runner's GitLab ID, placement and
  state, and asks GitLab for jobs only while the hub approves the server.

### Changed

- **Breaking: the hub takes GitLab jobs only from enrolled relays, and only of approved
  projects.** A relay signs its requests with its own key; an API key's GitLab jobs are
  refused. The first job of a project the hub has not approved fails, its trace naming the hub
  to ask, and lists the project as pending (`vk-hub gitlabs pending`), until an operator
  approves it with `vk-hub gitlabs projects approve`; a rejected project's jobs fail too.
  Registry tokens and egress rules follow the GitLab server the relay is bound to. To upgrade,
  drain each `vk-gitlab`, upgrade, move its runners' URL to `[gitlab] url`, drop `[hub]`, then
  enroll it: `vk-hub token create --kind gitlab | vk-gitlab join <hub-url> --token -`.
- **Breaking: a `vk-gitlab` takes jobs from one GitLab server**, named by `[gitlab] url` in its
  config; its runners no longer take a `url` each. A daemon serving two GitLab servers becomes
  two, each with its own config and state directory.

### Removed

- **GitLab-bound API keys**: `vk-hub keys create --gitlab/--projects` and the Runner keys on
  the Connections page's GitLab tab are gone. At its first start the hub approves every project
  a bound key listed, revoked and expired keys included, or its job history names, for every
  relay of that GitLab server, and revokes and removes the bound keys, all audited; GitLab
  servers, egress rules and registry namespaces carry over unchanged. Check the approved
  projects with `vk-hub gitlabs projects list` after upgrading.
- **`vk-gitlab`'s `[hub]` table and its API key**: it reaches the hub as the relay `vk-gitlab
  join` enrolled, and no longer sends hellos. It refuses to start on a state file still holding
  jobs from before, so drain it before upgrading.

## [0.95.1] - 2026-10-24

### Fixed

- **The hub's Connections page shows a GitLab server's runner keys and the instances using
  them on its GitLab tab**, with their state, last contact, jobs and revoke button, revoked
  keys included; its Other API clients tab shows only the keys bound to no server.
- **An instance seen through a revoked or expired key no longer looks live on the hub's
  Connections page**: it is marked with its key's state, and left out once the same client
  shows under the key that replaced it.
- **The hub's Connections page spaces its API keys and Instances apart for operators**, as
  it does for viewers.

## [0.95.0] - 2026-10-24

### Added

- **`[[gc.prefix]]` sets an idle retention window per repository prefix** (repositories and
  the files under `/dav/files/<prefix>/`). `keep` and `expires` annotations hold only within
  it. `vk-registry gc --config` applies it too.
- **A hub allowed `gc` may set retention windows on prefixes**: it may lengthen a registry's
  own window, and set windows on other prefixes no shorter than `min_retention_days` nor than
  the registry's own window covering it. `keep` and `expires` annotations hold under a window
  the hub sets on another prefix.
- **`[hub] tokens = true` lets a registry accept the tokens its hub signs**, as a bearer or a
  Basic password. A token reaches only the repositories, files and locks its grants cover,
  and none of the web pages; a job's tokens hold at most 256 locks at once.
- **`vk-hub gitlabs` names the GitLab instances the hub takes jobs from**; `vk-hub keys create
  --gitlab NAME [--projects ID:PATH,…]` limits a jobs key to that instance's jobs and those
  projects.
- **`vk-hub namespaces` declares, per registry, which jobs may read, write or lock under which
  path prefix**, by GitLab instance, project, ref and protection.
- **`vk-hub egress` holds the hub's egress rules**: by GitLab instance, project, ref and
  protection, what jobs may reach in their run and build phases, enforced or in dry-run, with a
  Fallback rule for the jobs no other rule selects. `vk-hub egress resolve` prints what a job
  would get, and fails when such a job would fail on rules too large to send.
- **`[jobs] egress_rules = true` in `hub.toml` holds placed jobs to the hub's egress rules**,
  their project and ref counting only under a key bound to their GitLab instance. Such jobs go
  only to nodes that enforce the rules; a node that does not says so. A job's page and `vk-hub
  jobs show` name the rules it ran under. Nodes that can enforce it get the Fallback rule for
  their gitlab-runner's jobs.
- **What the hub's egress rules refused names those rules**, on the Egress page's Blocked rows,
  a job's Network access and `vk-hub jobs show`: the rules the job ran under, or the dry-run
  rule that would have refused it.
- **`vk-hub registries set-url` and `vk-hub token create --kind registry --url` tell the hub
  which URL nodes reach a registry at.**
- **Registries with `[hub] tokens = true` get the hub's token-signing keys**, and `vk-hub
  token-keys rotate` rolls them without breaking tokens in flight. `max_job_token_secs` in
  `hub.toml` caps a token's lifetime.
- **Jobs from a bound key get a registry token scoped to their namespaces**, on nodes whose
  registry the hub knows; `vk-hub registries token` mints one for automation and tests.
- **Fleet jobs keep their caches in the registry repository the hub assigns**, with a token
  scoped to the job, so an unprotected job's caches can no longer overwrite a protected
  job's. Their existing caches miss once.
- **`[registry] guest_credential = "job"`** makes `registry.vk` lend each fleet job its own
  scoped token instead of the node's credential. A job without one, a gitlab-runner job on
  that node included, gets no registry access through it.
- **Fleet jobs under `guest_credential = "job"` take build locks and share files through
  `registry.vk`**, within their namespaces. `VK_REGISTRY` and `VK_REGISTRY_NAMESPACES` tell a
  job where the registry is and what it may do there.

- **The hub's Registries page says whether jobs get access to each registry**: off, set up
  with its count of storage areas, setup needed and why, or between signing keys. Each
  registry shows its address; version, mode and ID move to its own page.
- **A registry's page in the hub has Job access and Settings tabs**: its storage areas with
  who may read and publish there in plain words, what keeps their cleanup from applying, and
  its address and signing keys.
- **The hub's Clients page is now Connections, opening on the GitLab servers**: each one's
  runner keys, the projects they may submit and the nearest key expiry, and a warning for a
  jobs key bound to no server, whose jobs get no registry access. The API keys and their
  instances are its Other API clients tab.
- **A fleet job's page shows its registry access**: rights per storage area in plain words,
  with token details folded away, or the reason it got none and where to fix it.
- **Nodes report each placed job's egress to the hub with its result**: what was refused, or
  flagged under dry-run, in the build phase as in the run phase, by VM and by the setting that
  refused it, what the job reached, the egress variables that failed it or that a setting
  above them leaves nothing of, and the bytes moved.
  A job's build-phase contacts and refusals are recorded whether or not audit is on.
- **A fleet job's page shows its network access**: the egress variables that failed it, or that
  a setting above them leaves nothing of, what was blocked or would have been under dry-run, by
  phase and VM, with the setting that decided it and where to change it, what the job reached,
  and whether its node recorded everything. A job whose node sent no report says so rather than
  showing no traffic.
- **The hub's Jobs page has a Network column**: whether a job had an egress declaration
  refused or warned of, destinations blocked or that dry-run would block, or none, and whether
  it was reported at all.
- **`vk-hub jobs show` sums up a job's egress**: what was refused or blocked, where to change
  it, and whether its node recorded everything.
- **The hub's web UI has an Egress page**: what jobs were blocked, would be blocked under
  dry-run, or declared amiss — an invalid entry, which failed them, or one a setting above
  leaves nothing of — by destination and project, with how
  many jobs and attempts and which setting refused it; filtered by project, layer, phase or
  job. Each row lists its latest jobs and where to allow it. The navigation counts the new
  rows, and the page names the nodes whose jobs cannot appear because they do not report.
- **Operators triage the Egress page**: acknowledge a row until a later job repeats it, and
  mute a project's rows for 7 days, 30 days or indefinitely, with a reason, keeping them
  listed under Muted. Each is recorded in the audit log.
- **A fleet job's Network column and Network access link to its rows on the Egress page.**
- **Nodes report a placed job's egress while it runs, not only with its result**, to a hub at
  this version; an older hub still gets it once the job ends.
- **A running fleet job's egress shows while it runs**: its page and the Jobs page's Network
  column follow its node's reports. A job that ends without its result, its node having lost
  its driver or the hub having ended it, keeps what was reported, marked incomplete.
- **The Egress page and its navigation count update live**: rows and counts follow what jobs
  report, a running job's within 30 seconds, and other operators' triage, without resetting
  the filter.
- **The Egress page has an Observed traffic tab**: what each project's jobs reached, and what
  they reached that a dry-run allowlist would have blocked, by destination and phase, with how
  many jobs, the days and refs it was used on and its latest job, filtered by phase and by
  protected or unprotected refs, beside the project's blocked rows for the same destination.
  Each project says how many of its jobs reported each phase completely, and how many sent no
  report; it updates live.
- **The Egress page has a Rules tab**: the hub's egress rules, each with the jobs it applies to
  in plain words, what its run and build phases allow, its mode and the jobs placed under it in
  the last 7 days, the Fallback apart. It says when rules are off that saved rules restrict
  nothing, and warns when they are on with no enforced Fallback.
- **Operators add, change and remove egress rules on the Rules tab, through Preview → Save**:
  the jobs a rule applies to chosen as the namespaces page words them, each phase explicitly
  unrestricted, limited to listed domains and IP ranges, or allowed none. A preview shows the
  recent jobs whose access changes, where the rule replaces the Fallback, and the observed
  destinations it would block, or that there is not enough evidence to tell. Save carries the
  change as previewed, and is refused once the rules have changed since.
- **The Egress page's Test a job tab says what a job would get, and why**: for a recent job, or
  a GitLab instance, project, ref and protection, with a node and a destination if wanted, each
  layer apart — the hub's rules enforced, the dry-run candidates and whether the Fallback
  applies, the job's own and its services' lists from its spec — then the result per phase and
  VM, allowed only where every layer allows it, and which layer decides the destination. A
  recent job shows the rules it was dispatched under beside those that apply now.
- **Observed traffic compares each destination with the hub's rules as saved now**, ref by ref:
  which rules and entries allow it, or that it falls outside them. Rule entries no contact of
  the jobs they apply to matched in 30 days show *No observed use in 30 days* on Observed
  traffic, the Rules tab and the rule's page, with their last use, how many of those jobs
  reported the phase completely, and the caution that no reported use does not prove an entry
  unnecessary. Nothing is removed automatically.
- **The hub shows each node's own egress caps**: Test a job evaluates the node's cap in each
  phase, a dry-run one included, and names a job's declared entries it or the hub's rules leave
  nothing of; the Rules tab lists each node's caps, and it and Observed traffic name the cap
  entries no job the hub placed used in 30 days while held to them, with their coverage and the
  caution that other workloads on the node may use them.
- **The Rules tab and a rule's page update live**, as rules, jobs' reports and nodes' caps
  change, without resetting a form being filled in.
- **The Rules tab walks an operator from rules off to enforced**, step by step, each with how
  it stands: reports collected, an enforced and unrestricted Fallback saved, `[jobs]
  egress_rules = true`, project rules in dry-run with their would-block jobs, rules enforced, and
  the Fallback narrowed last.
- **Operators propose a hub egress rule from what a hub rule refused**: a Blocked row, a job's
  Network access or an Observed traffic destination outside the rules opens the rule editor
  prefilled with the exact destination and phase, for a rule that applies to the project or a
  new rule for exactly that project, saved only through Preview → Save. A refusal by a node's
  cap or a job's own restrictions proposes nothing and says why. Once saved, the Blocked row
  reads *Allow saved, awaiting confirmation*, then *Allowed by current policy* once a later
  job reaches the destination; a job refused it again under the new rules reopens the row.
- **Nodes enforce the egress rules a hub sends with a placed job**, in the run and build
  phases, beside the node's own `[egress]` and `[egress.build]` and the job's and its
  services' `MICROVM_*EGRESS_ALLOW_*`, a destination passing each; the node's dry-run never
  relaxes the hub's rules. The trace names the rules applied and each phase's lists, setting by setting,
  and lists what the hub's rules blocked apart. A rule in dry-run blocks nothing and reports
  what it would block, in the build phase too, by name. A node whose `[net] mode` is `tap` or
  `pool` takes no job the rules restrict, and a Windows image does not build under rules that
  restrict the build phase.
- **`vk node` reports its own `[egress]` and `[egress.build]` caps to its hub**, as it holds
  jobs to them: `[egress]` counts only under `[net] mode = "switch"`, and `[egress] dry_run`
  is reported with it. A list of more than 256 entries is reported as too large to show. Each
  placed job's egress report names the caps each phase was held to, as its executor read them
  when it started: a node edited since it last reported its caps holds its jobs to the new ones.
- **Nodes hold the jobs their own gitlab-runner runs to the hub's Fallback egress rule**, as
  the hub last sent it: a job keeps the one it started under to its end.
- **The hub's Audit page leaves jobs out by default** and filters by category (people's
  actions, hub and nodes, jobs, everything), by person — every web session of one identity
  together — and by text, as well as by node or registry. Clicking who did something narrows
  to them; each filtered view is a link of its own.

### Changed

- **A CI service's own `MICROVM_EGRESS_ALLOW_*` no longer replaces the job's for its VM**: the
  service is held to both, so it can no longer reach what the job's lists leave out. A service
  that declares none is held to the job's, as before.
- **A CI job's or a service's `MICROVM_EGRESS_ALLOW_*` or `MICROVM_BUILD_EGRESS_ALLOW_*` entry
  outside the node's `[egress]` or `[egress.build]` no longer fails the job.** Every list is
  checked as the job runs, so such an entry reaches only what the node's lists allow too; the
  trace warns of one they leave nothing of. An invalid entry still fails the job.
- **A CI job listing only one of `MICROVM_EGRESS_ALLOW_NAME` and `MICROVM_EGRESS_ALLOW_IP`
  allows none of the other**, as `[egress]` reads it, where it used to keep what the node's
  cap allowed of it: with names alone, a job reaches only the addresses they resolve to. The
  same goes for `MICROVM_BUILD_EGRESS_ALLOW_*`.

### Fixed

- **A failed build recorded by one pipeline no longer clears another pipeline's record** of
  the same build, so its jobs still fail fast. The registry keeps at most 10,000 such
  records, dropping the oldest first.
- **A fleet job's cache upload no longer follows a `Location` on another origin**, which would
  have sent the node's registry credential there.
- **A fleet job's caches no longer fail on a node whose `[registry] repo` names its scheme**
  (`https://host/prefix`), as the guest registry proxy already reads it.
- **A job resolving ever more allowed names no longer grows its switch's memory without
  bound.** The addresses its lookups opened are capped, the soonest to expire closed first;
  a closed one is refused until resolved again.
- **Under an egress allowlist, an allowed name's lookup opens only the addresses it resolves
  to**, directly or through its aliases, not every address a DNS answer carries.
- **A guest's DNS lookups through the switch no longer get a reply meant for another
  query**: one carrying the wrong id is dropped, and the answer waited for.
- **`vk-hub`'s audit log no longer loses how a fleet job ended**, or who canceled it, when
  the job is settled or changes again before the hub has recorded it.

## [0.94.1] - 2026-10-22

### Fixed

- **`vk dev` detects compose changes since boot**: added, removed or changed services and
  top-level entries now require a restart in `vk dev status` and `vk dev plan --diff`.
  The next `vk dev up`, `exec`, `shell` or `code` applies its freshness policy. Comments,
  formatting and the top-level `version` do not count. Environments booted by an earlier
  vk gain this check on their next boot.

## [0.94.0] - 2026-10-22

### Added

- **`vk gc --dry-run`** reports what a pass would reclaim without removing anything, and
  `vk gc` now prints one summary in place of its per-cache lines: the space each kind of
  cache freed, what it kept and why, and the free space before and after.
- **`vk gc` collects the local build cache**: entries unused for 14 days, then the least
  recently used until it fits 10% of its filesystem, at most 50 GiB, never one used in the
  last day or read by a running build. `[gc] build_cache_retention_days` and
  `build_cache_max` (`"20%"`, `"80G"`, `"none"`) change that; a `vk` release older than the
  `[gc]` table refuses a config that has it. A CI host that wants its local build cache kept
  whole sets both to `0` and `"none"`. Builds that keep the cache busy for a minute leave the
  rest to the next pass. `vk gc` also reports what the toolchain cache holds.
- **`vk gc` removes the scratch dirs of runs killed by a signal**, once they have sat
  unchanged for an hour.
- **`vk run` (but not of a UEFI bundle), `vk build`, `vk export`, `vk registry pull` and a
  booting `vk dev` start a `vk gc` pass in the background** at most once a day, logging to
  `gc.log` in the data dir; it reads the build cache at the lowest priority, and keeps the
  command's wherever builds or boots may wait on it. When that disk has less than 10% free
  (at most 20 GiB) they start one at once and say so; it then also takes images unused for
  10 minutes, the least recently used build-cache entries and run images unused for a day,
  until the space is back, and backs off for an hour when it cannot get there. `[gc] auto`,
  `interval_hours` and `min_free` change that; `VK_GC_AUTO=0` turns it off for one command.
  A manual `vk gc` waits up to a minute for a background pass to finish.
- **`vk gc --all-unused`** ignores the configured retention and idle windows, taking
  everything nothing uses now, short of what was used in the last 10 minutes or, in the
  build cache, dev environments and run state dirs, the last hour.
- **`vk gc` removes the boot images of `vk dev` environments stopped for 14 days**, as
  `vk dev prune --images` would; their persistent storage, identity and keys stay, and the
  next `vk dev up` rebuilds the images and says why. An environment whose config has a
  `hooks.create` is left and named, since that hook would run again on its persistent
  storage, unless `[gc] dev_images_with_create_hook = true`. `[gc] dev_image_idle_days`
  changes the window, `0` turns it off. An environment last run by an older `vk` is left
  until it runs once more.
- **`vk gc` removes the root image a `vk run -f … --state-dir` built** once no run has used
  that state dir for 14 days (`[gc] run_image_idle_days`, `0` turns it off), and only while
  it is still the file that run built. Nothing else in the directory is touched, and the next
  run there builds the image again. Only dirs a run of this release built into are known to
  it.

### Changed

- **`vk registry gc`, `vk-registry gc` and a hub-run gc report the space they free as the
  space it took on disk**, its allocated blocks, rather than the files' lengths.
- **Pushes and pulls no longer wait for a whole registry gc.** A gc holds the store to
  itself only in short spells, under a second on a large store where it used to take over
  half a minute; `vk registry gc` and `vk-registry gc` print the longest of them.

### Fixed

- **A registry gc no longer deletes the cached stages a running build is reading** from the
  local build cache, however long the build runs; it used to take them once their tags were
  dropped and a day had passed. Builds by older `vk` releases are not covered.
- **Signing in to vk-hub's web UI through an OIDC provider works in Chromium.** The "Sign in
  with" button was a form that `/auth/login` redirects to the provider, and Chromium's
  `form-action 'self'` check blocked that redirect; it is now a link.

## [0.93.2] - 2026-10-21

### Added

- **Releases publish `vk-bare.sha256`**, the digest of `vk` before its payload is appended,
  which the reproducible-build recipe in `build-info.txt` checks.

### Changed

- **`vk` carries its guest kernel, vk-agent and UEFI firmware as a checksummed payload
  appended after linking.** `vk check` reports a damaged or cut-short payload, and a damaged
  blob fails the run instead of falling back to `/usr/local/lib/vk`. Strip `dist/vk-bare`,
  never the assembled `dist/vk`, which would drop the payload.

## [0.93.1] - 2026-10-21

### Changed

- **A node reset evicts the node's idle cached images by default**, so it frees the disk they
  occupy. `vk-hub nodes reset --keep-images` and the node page's "Keep cached images" box opt
  out; `--images` is still accepted. A reset that keeps them is audited as `reset, images kept`.
- Rust toolchain upgraded to 1.99.1.

### Fixed

- **A job or hub offer short of disk evicts pulled and built images nobody is using** on the
  job dirs' filesystem, least recently used first and regardless of `image_cache_idle_secs`,
  when that frees enough for it to fit. Images used in the last 10 minutes (or
  `image_cache_idle_secs`, if shorter) stay, and a job keeps the images its last run booted,
  its services' included. Such images used to stay until idle for the whole window, while the
  node refused the hub's offers or the job waited.

## [0.93.0] - 2026-10-17

### Added

- **`vk-agent serve --vk-wrapper PROGRAM`** gives commands named exactly `vk` a separate
  program and policy alongside `--exec-wrapper`. They run only in the foreground, with
  the default environment allowlist and a separate concurrency cap
  (`--vk-wrapper-max-concurrent`).

### Changed

- **Breaking:** guests reach their compose services with `vk-agent exec --service NAME --
  CMD`, which takes `vk exec`'s flags, and with `vk-agent service`. A script that runs
  `vk exec --service` or `vk service` in a guest with no `vk` of its own, such as a CI job's
  or a compose primary's command, must call `vk-agent` now. A full `vk` in the guest, the
  image's own or one mounted there, no longer hands `vk exec --service` to the run's
  services: it reaches only the VMs that `vk` runs itself. The guest kernel command line
  says `VIRTKIT_SERVICE_EXEC=1` where it said `VIRTKIT_VK_CMD=1`.
- **Compose service exec works in a `vk dev` environment with `[dev.host]` host commands**,
  and in a `vk run --compose` primary with `--host-exec-wrapper`: `vk-agent exec --service`
  runs into this environment's services, and every other command goes to the host policy
  as before. The policy no longer receives a request named `vk`, and such a run's
  `--state-dir` must be out of the guest's reach, as without host commands;
  `vk run --no-service-exec` keeps the old channel, and `vk dev` has no such switch. The
  `--host-exec` serve log now keeps its first 1 MiB, like service exec's.
- **Breaking:** `vk dev` now rejects mounts naming `vk run`'s state entries, including
  `${state}/atop`, `${state}/svc-*` and `${state}/root.qcow2`, regardless of ASCII case.
  It also rejects non-ASCII names. Rename such managed storage.

### Fixed

- **Compose environments boot with managed storage in their state directory**, such as
  a persistent VS Code server, in both `vk dev` and `vk run --compose`. These shares no
  longer trigger the check against accessing another VM's services. With service exec on,
  `vk run` still refuses writable shares of its own state entries and `vk dev`'s: service
  directories, the root image, sockets and logs, `egress.json`, the host-exec wrapper.
- **Breaking:** with service exec on, `vk run` now refuses previously accepted `disk` or
  `socket` volumes at those entries, and paths into the state directory, including its
  own path, that pass through a name below a writable share: the guest could repoint
  that name once booted.

## [0.92.1] - 2026-10-16

### Changed

- **The hub's audit log records who changed what, not every step of a job.** A job's
  submission, cancel, refusal by a node, an end the hub decided (lost, no capacity) and a
  system or image pull failure are audited; its placement, start, other results and settling
  are on its page in the job history.
- **The web UI's audit page names nodes and registries.** An event no longer repeats the actor
  the who column shows, and names each node or registry, linked to its page.

### Fixed

- **GitLab artifacts support sparse files.** Uploads fill holes with zeros, as
  gitlab-runner uploads them, instead of failing the job after its script passes.
  Caches also restore sparse files with their holes as zeros.

## [0.92.0] - 2026-10-16

### Added

- **CI jobs save a host-side thread snapshot when their VM stops** in `vmm-threads.txt`
  beside the job's statistics log, showing what each thread was blocked on when a job timed out.
- **vk-gitlab tells the hub which host it runs on, its version and its runners** (name,
  GitLab URL, pool, labels), at start and every minute, so the hub can tell apart the daemons
  sharing one API key. Runner tokens and the API key are never sent, and a hub too old to take
  this is left alone.
- **The hub's web UI has a Clients page** listing every API key — scopes, pools, expiry,
  when last heard from — and the vk-gitlab daemons using each: host, version, runners, whether
  connected, and the reservations and jobs each holds. A key's job count opens the job history
  filtered to that key (`/jobs?key=<key ID>`, the ID being the key's SHA-256); the filter shows
  the key by name and drops with one click. Operators create keys there, each shown once with
  the vk-gitlab config that uses it, and revoke or remove them once confirmed.
- **The guest kernel supports `process_vm_readv` and `process_vm_writev`.**

### Fixed

- **`vk-hub keys create` reports a size ending in a non-ASCII character as invalid** instead
  of crashing.

## [0.91.1] - 2026-10-15

### Changed

- **The hub's audit log no longer records capacity reservations**, which an idle runner
  takes before every GitLab poll. The audit line for a job's start still names its
  reservation.

## [0.91.0] - 2026-10-14

### Added

- **The guest kernel supports Landlock.** Unprivileged processes in a VM can sandbox
  themselves and their children, e.g. restrict a build command to the files it declares.
- **`vk run --allow-name SUFFIX` and `--allow-ip CIDR[:PORT]` hold the booted guest's egress
  to an allowlist**, as `vk dev`'s `egress = "restricted"` does, and `--egress-restrict`
  alone cuts it off. They need `--net` or `--compose`, and bind the compose services too.
- **`vk-hub rollout delete <id>` removes an ended rollout** from the hub once none of its
  updates is still under way; its audit lines stay. The operations page offers the same for an
  ended rollout that updated no node.

### Changed

- **IPv6 egress allowlist entries are rejected with an IPv6 error**, instead of a bad
  port or address error.
- **`--build-allow-name` and `--build-allow-ip` check their entries as `vk run --allow-*`
  does**, naming the flag at fault: a name is a bare DNS suffix, never a URL, a pattern, a
  port or a trailing dot.
- **Every other egress allowlist refuses a name that is not a bare DNS suffix**: the
  executor's `[egress]` and `[egress.build]` caps, a job's (or its services')
  `MICROVM_EGRESS_ALLOW_*` and `MICROVM_BUILD_EGRESS_ALLOW_*`, an egress file and
  `vk switch --allow-name`, each naming the key, variable or flag at fault. Such a name used
  to match nothing. **An executor config holding a bad `[egress]` or `[egress.build]` entry,
  name or IP, now fails the jobs that use it, whatever `net.mode`**, until it is corrected.
- **The vk-hub web UI shows times on a 24-hour clock** whatever the browser's locale, instead
  of AM/PM in locales that use it.
- The pinned guest kernel is bumped to 6.18.56.

## [0.90.0] - 2026-10-14

### Added

- **Pushed manifests can control tag retention.** `org.virtkit.retention=keep` keeps
  their tags indefinitely; `org.virtkit.expires=<unix seconds>` expires them at that
  time, even if still in use. Both `vk-registry gc` and `vk registry gc` honour these
  annotations.
- **`vk registry put` and `vk registry get` keep plain files in the build cache registry**, in
  `vk-registry`'s `files/` area: each file is stored once, by digest (`sha256:<hex>`, served
  over WebDAV at `/dav/files/sha256/<hex>`) and, with `--dir`, by name (`<dir>/<name>`).
  `--keep` keeps a file however long it goes unused, `--ttl <duration>` drops it that long
  after the put, used or not. Putting a file again sets its retention anew, under its digest
  too, so a put without `--keep` ends a keep someone else set on the same bytes. `get`
  checks each file against its digest. The registry is `--cache-registry`, else
  `[build] cache_registry`, else this host's builtin store: a `vk-registry` server or a store
  on disk.
- **A `FROM winiso:<file>@sha256:<hex>` stage fetches missing install and driver ISOs from
  the build cache registry.** Upload them once with `vk registry put` instead of keeping
  copies on every build host or in the repository. Windows builds accept `--cache-registry`
  and `--cache-insecure`, but reject `--cache-registry` naming a store on disk.
- **Hosts sharing a build cache registry install Windows once between them.** A Windows
  build's install and each `RUN`/`COPY` layer go to the build cache registry server
  (`[build] cache_registry`), and another host takes a layer it lacks from there instead of
  installing Windows again. It downloads only the layers it builds on or boots; if one has
  left the registry, the build restarts without registry layers. While one host makes a
  layer, the others wait for up to three hours. Builds without a
  registry server keep their layers on the host, as before. The registry holds each
  install's Administrator password in clear: restrict pull access to `build-cache`.
- **CI jobs run Windows services.** A `compose:` service with a Windows `build:` Dockerfile
  builds during prepare, reusing cached layers shared between hosts when a build cache
  registry is configured. It boots beside the Linux job VM on the job's LAN and runs its
  provisioning (`CMD`) before the script starts. Raise gitlab-runner's `prepare_exec_timeout`
  to cover a first install. After each Windows build a CI host reclaims the entries of its
  Windows build cache no build or job used for `[executor] windows_cache_idle_secs` (7 days
  by default): an install reclaimed means installing Windows again, and a bundle `vk build`
  wrote on that host stops booting once its layers are reclaimed.
- **Localized Windows media install.** Setup runs in the medium's own language instead of
  en-US, and a generalized image keeps it. Hosts install Windows again once, as the install
  medium changed.
- **Retail Windows media install.** ISOs that carry `install.esd` instead of `install.wim`
  install too.
- **`FROM winiso:` accepts `--product-key=<key>`** for retail and volume media that require one.
  Windows retains the key in every layer and bundle built on the install, including those in
  the build cache registry.
- **A Windows build's `RUN --network=default` follows `--build-allow-ip`/`--build-allow-name`**
  (`[egress.build]` in CI), as a Linux build's does.
- **Jobs report unusual events, and vk-hub shows them.** A job's trace and its result sent
  to vk-hub carry what the node saw go wrong on the machine while the job ran; the first kind
  is a virtio-fs stall the VMM detected and retried (see Fixed). vk-hub shows them in the jobs
  table, on the job's page and in `vk-hub jobs`, and can filter on them. Older nodes report
  none, and an older hub ignores them.

### Changed

- **Compose files accept YAML merge keys.** `<<: *base` merges an anchor defined elsewhere
  in a service. A number written with a leading zero, such as `00.5`, or too large for 64
  bits is now kept as written.
- **A CI job's memory admission counts its services**, Linux and Windows: each one's
  `x-virtkit.mem`, else a Windows Dockerfile's `# vk: mem=`, else the default. On a host
  with a budget and `net.mode = "switch"`, a `compose:` job's admission runs after its host
  checkout, which holds its services.

### Fixed

- **Windows installs stalled in Setup fail after 20 minutes** instead of waiting for the
  two-hour timeout. The error names likely causes: an edition name absent from the ISO,
  a refused product key, or virtio drivers that do not match this Windows.
- **Two builds installing the same Windows base at once on one host both work.** The one
  that finished second went on with a wrong Administrator password.
- **A virtio-fs request whose notification went missing no longer blocks its guest for good.**
  A CI job sat for hours in a directory read on its checkout's virtio-fs layer, waiting on a
  request the VMM had either not noticed or answered without the guest being told. Every 10
  seconds the VMM now checks each virtio-fs queue that held work and did not move since the
  previous check, and serves the requests it had not noticed or notifies the guest again of
  answers it has not picked up: such a request now waits 10 to 20 seconds. The first time it
  detects a stall at a given point, it logs a warning in the VMM log, and the job reports it
  among its events (see Added).
- **A VM no longer loses virtio-pci interrupts or stalls requests when its driver masks MSI-X
  or disables bus mastering.** Masking removed interrupt routes and dropped signals delivered
  afterward; requests queued with bus mastering off could stall until the next request.

## [0.89.0] - 2026-10-13

### Added

- **`vk-agent serve --max-concurrent N`** runs at most N commands at once and refuses one
  more, rather than queueing it; a background command counts until it exits.
- **vk-hub tells a job building its image from one waiting for another job's build.** A job
  that prepares reads "preparing" rather than "running: prepare_executor" in the jobs table, on
  its page and in `vk-hub jobs`, whatever its node, older ones included. While it prepares, its
  node reports what preparing does — building or pulling an image, or waiting for the job
  that builds or pulls the same one — and the hub shows it as the job's state ("building
  image", "waiting for build") and in full on its page, the job holding the image linked.
- **Job preparation is timed separately from the run.** The jobs table, job page,
  `vk-hub jobs` (PREP column) and `vk-hub jobs show` ("prepared in" line) show preparation
  time, including admission, the image and VM boot. Run time and its median no longer
  include preparation. Jobs already past preparation when the hub is upgraded keep a
  combined time.
- **A job's branch shows the commit it ran: on hover in the jobs table, on its page, and in
  `vk-hub jobs show`.**
- **`vk release-key sign --program vk-registry`** signs a `vk-registry` release, for
  `vk-hub release add --program vk-registry --signature`.
- **A vk-hub can manage registries** (experimental). `vk-registry join <hub> --token -`
  enrolls a registry with a token from `vk-hub token create --kind registry`; its mode,
  database, keys and UI stay as they are, and it serves whether the hub is reachable or not.
  The hub lists each registry's version, store space and usage, connections and last gc
  (`vk-hub registries`, the web UI's Registries page), and may make it read-only, schedule
  or run its gc, or update it to a `vk-registry` release it holds, on trial and rolled back
  when the release does not reach the hub — only what the registry's `[hub] allow` lists, and
  gc never with windows shorter than its `[hub] min_retention_days` (7) and `min_grace_days`
  (1). An update needs `vk-registry serve` run under a supervisor that restarts it: a release
  that cannot reach the hub is ended, and the previous binary takes over only when started
  again; `vk-registry install-service --system`'s unit lets an update replace the binary when
  the service's account owns its directory. `vk-registry leave` undoes it. See
  `docs/registry-hub.md`.
- **`vk-hub release add --program vk-registry`** holds `vk-registry` releases beside `vk` ones.
- **A CI job, or a `vk run --compose` primary, runs commands in its compose services with
  `vk exec --service`**, from inside its own VM: `vk exec --service db -- psql -c 'select 1'`
  runs in the `db` service, its output and exit status back in the caller. The image needs
  no `vk` of its own, and an image's own `vk` does the same. Only that command, into the
  VM's own services, is allowed — but as any user of the service, root included, and with
  that service's network access. On by default; `[executor] guest_service_exec = false`
  turns it off for CI jobs, and `vk run --no-service-exec` for a run, whose `--state-dir`
  must otherwise be out of the guest's reach. Compose primaries also support
  `vk service up|down|reboot|status` without `vk` in the image, through the same service
  manager as `/run/vk/services`.

### Changed

- **A host-command wrapper now runs in the run's working directory, not in the one the guest
  asked for** (`vk run --host-exec-wrapper`, a `vk dev` `[dev.host] wrapper`, `vk-agent serve
  --exec-wrapper`). That directory reaches it as `$VK_EXEC_DIR`: a wrapper that relied on
  starting in it must check and enter `$VK_EXEC_DIR` itself.
- **A `vk run --compose` run whose `--state-dir` the guest can write — under `--workdir`, or
  in or holding a read-write volume — now fails to start**, since its primary can run
  commands in its services; pass `--no-service-exec`, or another `--state-dir`.

### Fixed

- **Windows 10 guests install.** Their installer stopped immediately after loading with no
  console output, then timed out. Windows 11 and Windows Server were not affected.
- **A host command a guest asks for through a wrapper (`vk run --host-exec-wrapper`, `vk dev`
  host commands, `vk-agent serve --exec-wrapper`) no longer runs the wrapper as the user, in
  the directory, or with the `TERM` the guest names.** The wrapper runs as the host user in
  the run's working directory; the directory the guest asked for reaches it as
  `$VK_EXEC_DIR`, for it to check before entering it.
- **A command a guest runs on its host (`vk run --host-exec`) no longer occasionally loses
  its exit status ("stream interrupted unexpectedly").**
- **A running job's size is its VM's, once its node has sized it.** The jobs table and job
  page showed the reservation vk-gitlab asked for, which is not the VM the job gets; they now
  show "-" until the job's preparation sizes the VM, and the size the node gave it from then
  on, in `vk-hub jobs show` too.
- **A host checkout no longer fails on a branch named under a deleted one** (`a/b` after `a`
  was deleted, or the reverse) when a runner reuses its checkout.
- **vk-hub's jobs table no longer jumps around on live updates.** A job, project or branch
  name too long for its column is shortened in the middle, keeping its end, and is shown
  whole on hover.

## [0.88.0] - 2026-10-11

### Added

- **Windows guests get a hardware random-number generator, as Linux guests do.** A Windows
  guest restored from a snapshot taken before this release restores without one.

### Fixed

- **BitLocker with a TPM finds the memory-overwrite-request variable it expects** in a Windows
  guest, which logged event 24629 without it.
- **Windows can update its Secure Boot databases.** Windows' Secure Boot update task stopped
  the guest with bug check 0x1E when it wrote dbx; the update now applies. vk keeps and checks
  a Windows guest's UEFI variables itself, as a physical machine's firmware does out of the
  operating system's reach: PK, KEK, db and dbx change only through updates signed by the keys
  above them, and the guest's kernel can no longer rewrite them. Machines keep their variable
  files, and snapshots taken before restore as they did.
- **Ending a Windows guest that ignores shutdown no longer corrupts its kept disk.** When a guest
  did not power off within its grace (`vk stop`, a compose service, a build step's guest) or was
  hard-reset (`vk reboot` without an agent), vk cut its power, which could corrupt a disk kept
  with `--state-dir` so badly that the guest no longer booted. vk now has the VM write out its
  disks before it ends, and cuts the power only if it is still running 10 seconds later. A
  Linux guest's hard reset ends the same way.
- **Windows guests stop within the time vk gives them.** `vk run` of a Windows bundle now gives
  the guest three minutes to shut down, as a Windows compose service has, where it had a Linux
  guest's one minute, too short for a domain controller; and vk asks a guest that ignores the
  first request to shut down after 10 seconds rather than 20. `vk stop` waits 210 seconds by
  default (was 90) before it reports a run as stuck. A Windows guest left behind by a vk that
  crashed is ended after 11 minutes rather than 70 seconds.
- **Windows guests no longer hang on an AMD host that is itself a virtual machine** (WSL2,
  Hyper-V, Azure): Windows stopped answering at a random time, a restored Windows 11 about a
  quarter of an hour after its restore. On the hosts vk finds to have this fault, the guest's
  hardware breakpoints are off.
- **A `vk run` whose output is closed stops its guests.** Piped into a reader that went away
  (`vk run … | head`, a `while read` loop that ended), a run now powers its guests off and
  ends, as `vk stop` would, where a compose run froze with its guests still running and
  `vk stop` could not end it. Its error output, if still open, keeps the run's last messages.
- **A guest restored from a snapshot restarts from its disks.** Restarting it (from Windows,
  or `vk reboot`) resumed the snapshot's memory again, over disks that had moved on since: the
  guest hung, and its file system risked corruption. A restart now boots it afresh.
- **A Windows guest snapshotted early in its boot restores.** A snapshot taken while Windows
  was starting, as of a guest stuck in a boot loop, failed to restore.
- **A Windows install no longer hangs for hours without its guest agent.** On a loaded host
  the agent's install could fail at the first logon; the install now retries it on its next
  boot. Cached Windows installs are rebuilt once.
- **Windows guests wait out a slow host disk instead of failing their I/O.** A Windows guest
  now waits over four minutes for a disk write, where on a slow or overloaded host disk it gave
  up after a minute, and BitLocker encryption could then crash Windows. Cached Windows installs
  are rebuilt once.
- **A Windows guest's agent comes back after a slow boot.** On a busy boot the guest agent
  could fail to start and stay down until the next restart, so vk waited out its timeout on a
  guest that was up. Windows images now give services longer to start and start the agent again
  when it failed. Cached Windows installs are rebuilt once.
- **A Windows guest restored from its snapshot no longer crashes on a Linux 6.18 host** (WSL2's
  kernel today), where it stopped with PAGE_FAULT_IN_NONPAGED_AREA within a minute. Guests no
  longer get CET (hardware-enforced stack protection). Snapshots taken before this release still
  crash on such a host: take them again.

## [0.87.0] - 2026-10-10

### Added

- **A node's concurrency ceiling caps the jobs the hub places on it.** `vk-hub nodes ceiling`
  and the web UI's *Max concurrent jobs* also cap placed jobs and reservations, letting operators
  bring a node in gradually or spare a shared service such as the registry. The capacity
  `vk-gitlab` sees shrinks to match, and the node also enforces the ceiling. Lowering it leaves
  running jobs alone. The node's own `[executor.schedule] max_concurrency` caps them too, as it
  caps its runner's jobs; a node's page shows placed jobs against whichever binds.
- **`vk-hub`'s web UI shows virtkit's logo as its browser tab icon.**
- **`vk-hub` sends a job back to a node that already built its image, while that node is
  lightly loaded.** A job whose image is built from its repository (`image: dockerfile:…` or
  `compose:…`) goes to a node that ran a job of the same project with that image within the
  node's image idle time (`image_cache_idle_secs`, 30 minutes by default), and boots there in
  seconds rather than spending a minute or two rebuilding it — but only while that node's load,
  with the job, stays below 0.7 per CPU (`image_affinity_max_load` in `hub.toml`, `0` to turn
  it off) and is at most 0.25 per CPU above the least loaded node's
  (`image_affinity_max_extra_load`). Busier, jobs keep going to the least loaded node. The hub
  remembers which node built what across a restart. Nodes now tell the hub their image idle
  time; with an older `vk` the hub assumes 30 minutes, and never prefers a node that reports
  no load average.
- **`vk-hub` retains recent successful and canceled jobs' output.** Once settled, these jobs
  keep the last 1 MiB of their logs (`kept_output` in `hub.toml`, `"0"` to keep none), shown on
  their pages and by `vk-hub jobs show`, as for failed jobs. The total is limited to 1 GiB
  (`kept_output_total`), with the oldest retained output evicted first. Failed jobs' retained
  output is exempt from this limit and eviction.
- **`vk-hub` keeps the end of a failed job's output.** When `vk-gitlab` settles a failed job
  — a script failure, a system failure, a lost node… — the hub keeps the last 256 KiB of its
  log, masked on the node, for as long as it keeps the job (`kept_failure_output` in
  `hub.toml`, `"0"` to keep none). Unsettled jobs retain no log beyond 30 days after finishing.
  A failed job's page shows that log, readable without GitLab by every signed-in session,
  including viewers. `vk-hub jobs show <id>` prints the same.
- **Set `[node] runner = "none"` for fleet hosts running only the hub's jobs.** Such a node
  drains, resets and updates like one whose gitlab-runner it supervises — no `--force`, no
  refused resets, no "the runner may still take jobs" notes — and is included in rollouts.
  Left unset, the mode is `"none"` on a host that shows no gitlab-runner and `"external"`
  otherwise, so runner hosts `vk node` can see keep their behaviour. `vk node run`,
  `vk node join` and `vk node service install` refuse `"none"` on a host that runs a
  gitlab-runner with the vk executor. `vk check` on a node and the node's page show the mode,
  and `vk-hub nodes` notes a node that runs none. A hub older than this release sees such a
  node as having an external runner.
- **`vk-hub`'s web UI shows each job's log, live while it runs.** Every result on the Jobs page
  links to the job's page. It shows the available log's tail, follows new lines while the job
  runs, and shows the final result. Output scrolls to the end unless you scroll up to read.
  Once its producer settles a job that did not fail, the page shows the end the hub keeps of
  its log, then, once that is evicted, says the log is gone and links to the job on GitLab when
  a web link is available. The log uses GitLab's style: a dark background, numbered lines, the
  output's colours and bold text, and job details on the right.
- **A running job's run time ticks in `vk-hub`'s web UI.** On the Jobs page and a job's page it
  advances each second between the hub's updates.
- **`vk-hub`'s Jobs page filters by job name, branch and pipeline.** The name and branch
  match any part, ignoring the case of ASCII letters; each row shows its branch and pipeline,
  the pipeline linked to GitLab, and clicking a job's name, branch or pipeline narrows the page
  to it. Filters apply as you change them, and the address bar follows them, so a filtered view
  can be bookmarked or shared and the back button returns to the one before.
- **`vk-hub` holds CI tools definitions and has nodes build them.** `vk-hub tools add <dir>
  --version <label>` takes a build context — a Dockerfile whose `tools` stage holds static `git` and
  any other tools, such as `git-lfs` — packed so that the same tree is the same definition; `vk-hub
  tools list` and `remove` manage them. `vk-hub nodes tools <id> --tools <sha256>`, or `--all`, asks
  nodes to build one and give its tools to their jobs, skipping nodes too old to. `vk-hub nodes`, a
  node's page and the operations page show each node's tools and how its last build went, with the
  end of a failed build's output.
- **`vk node` builds the CI tools its hub names, and gives them to jobs.** It builds the
  definition with `vk build` in microVMs, without reading or filling its build cache, checks
  that `git` is there and statically linked, and installs the tools as
  `<state_dir>/tools/current`: once the first build is done, as `vk-hub nodes` shows, set
  `[executor] tools_dir` to that path. Jobs that start afterwards get them, running jobs keep
  theirs, and the previous tools are kept; a failed build changes nothing. `vk node run` warns,
  and `vk check --feature gitlab` notes, when the tools are installed but `tools_dir` names
  another directory.
- **Operators manage OIDC sign-in grants from `vk-hub`'s Users page.** It lists each grant,
  who made it and when, and the access other users get. Operators grant, change and revoke
  roles as with `vk-hub accounts`, with confirmation before lowering or revoking a grant.
  The page refuses to demote or revoke the last operator grant;
  `vk-hub ui login --role operator` remains the way back in.
- **`[oidc] default_role = "viewer"` gives a read-only view to everyone the provider signs in.**
  Anyone no grant admits, `*` included, signs in to `vk-hub`'s web UI as a viewer instead of
  being refused. `"operator"` is refused. `vk-hub accounts` lists the default role, and
  removing it ends, at the hub's next start, the sessions that only it admitted.
- **Operators enroll nodes from `vk-hub`'s web UI.** The nodes page issues single-use
  enrollment tokens, like `vk-hub token create`, valid for an hour, ten minutes, a day or
  seven days. Each token appears once with a `vk node join` command using the hub's node
  address: `addr`'s port and, when it binds every address, the UI's hostname.
- **`vk node join --user NAME --service`, as root, moves a host onto a hub in one command.**
  `--user` creates the user when there is none, adds it to `/dev/kvm`'s group, hands it the
  state dir and what is already in it, checks it can read the config, and enrolls as it;
  `--service` then installs and starts `vk-node.service`, stopping a running one first.
  `--user` checks the user as `vk node service install` does (see Fixed).
- **`vk node join --replace` re-enrolls a host as a new node.** After reading the token and
  passing checks, it preserves the old identity in `<state_dir>/node.replaced-<time>` and
  prints the old node ID for `vk-hub nodes remove`.
- **Experimental: `vk-hub` places jobs for automation.** `vk-hub keys` issues, lists and
  revokes API keys — hashed at rest, expiring, bound to pools and a largest envelope — and
  `vk-hub nodes pools` puts nodes in the pools jobs name. A key's holder asks the hub for room,
  reserves it on a node and has jobs run there through the client API on the hub's node
  listener; the hub stores each job's output before acknowledging it, fails a job whose node
  stays unreachable, and keeps records and output across its own restart. `vk-hub jobs` lists
  the jobs placed. Hosts whose `vk` does not speak fleet protocol version 3 are monitored and
  steered but offered no jobs. The hub places each reservation and job on its least loaded node
  — by its share of the jobs it can hold, the CPUs they take and its load average — so
  concurrent builds, and their registry traffic, spread across hosts.
- **Experimental: fleet nodes run GitLab jobs placed by the hub.** `vk node run` reserves
  memory and disk from the executor's job budget, then runs jobs in microVMs with the same
  image, checkout, services, egress and sizing as `vk gitlab`. Jobs use gitlab-runner's stages
  and step scripts, keep caches in the node's registry, transfer artifacts to and from GitLab,
  and stream masked, timestamped traces to the hub (none with `FF_TIMESTAMPS: "false"`). Jobs
  survive `vk node run` restarts outside `vk node service`. With its result, a node reports the
  job's wall-clock time, its VM's CPU time and peak memory, and the guest's vCPUs and memory;
  the hub's client API shows them on the job. The hub keeps the records of the newest 10,000
  jobs it placed (`job_history` in `hub.toml`), and answers 410 to a retried create whose job
  it has dropped. `vk-hub jobs` shows how long each job ran and the most memory it used. The
  web UI's Jobs page shows job history and resource usage, with node, project and result
  filters, success rate and median run time. Like the nodes page, the newest page of each
  filter updates live: new jobs appear at the top, and running jobs show stage changes and
  results. Each node's page links to its jobs. A host runs its own gitlab-runner with the vk
  executor or the hub's jobs, never both: a node that finds such a runner when it starts —
  managed by the node, gitlab-runner's systemd unit, or the config `[node] runner_config` names
  — takes none of the hub's jobs, and the hub offers it nothing and says why on the node's page
  and under `vk-hub nodes`.
- `[node] labels` declares the labels the hub may place GitLab jobs by.
- **`vk-hub`'s web UI links the jobs it placed to their GitLab pages.** A node's workloads,
  local mode's VMs and the jobs on the Jobs page open the job on GitLab in a new tab. A
  job of a host's own gitlab-runner stays plain text: its variables could point the link
  anywhere.
- **Experimental: `vk-gitlab` runs GitLab jobs on a fleet.** A new binary, published with each
  release: `vk-gitlab run` takes jobs from GitLab as one or more runners, the way gitlab-runner
  19.5 does, and has `vk-hub` (configured in `[hub]`) run each on a node of the runner's pool.
  It asks GitLab for a job only once the fleet has room for it, reports the job's log and
  outcome to GitLab, and picks its jobs up again after a restart. Its errors for jobs it
  cannot run use the node's timestamp format unless `FF_TIMESTAMPS` is false.
  `vk-gitlab verify` checks each configured runner's token.

### Changed

- **`vk-registry`'s pages use `vk-hub`'s theme.** The browse, upload and API-key pages, and
  its error pages, get the hub's top bar, light and dark colours, tables and controls. Their
  tab icon is the registry's own, so its tabs stand apart from the hub's.
- **An unset `[node] runner` follows what the host shows.** It is `"external"` where a
  gitlab-runner shows — its systemd unit, unmasked, or a `gitlab-runner` on systemd's `PATH` —
  and `"none"` otherwise. A host whose runner `vk node` cannot see, such as one in a container,
  must set `[node] runner = "external"`.
- **Build logs off a terminal no longer go quiet during long phases.** In a CI job's log, or
  with `VIRTKIT_PROGRESS=plain`, a build says every 10 seconds what it is still doing and for
  how long: a step with no output, restoring cached stages (with how much has been restored),
  waiting on another runner's build of the same stage, a stage first in line for host memory,
  finishing a stage, exporting the image. A wait on another job's pull or build of the same
  image says so too.
- **`vk check --feature gitlab` requires a `gitlab-runner` in `[executor] tools_dir` only where
  one runs on the host** — one `vk node` manages, or one on systemd's `PATH`. Jobs a hub places
  need only `git` there.
- **`vk-hub`'s web UI is restyled.** The top bar marks the current page and shows your
  identity and role. Coloured badges show node, job and rollout states. Tables keep their
  headers visible and align figures. Light and dark themes follow the browser's preference,
  and pages fit narrow windows.
- **Node pages in `vk-hub` explain the current state and available actions.** The steering
  panel groups job intake, maintenance and a danger zone, shows the current state in plain
  language, and offers only applicable actions, each with a short explanation.
- **Drain and quarantine on a fleet node with an external runner are now accepted** instead of
  being refused. The node says its runner may still take jobs, and reports `drained` once every
  vk executor job already admitted is over. A reset is still refused there.
- **`vk-hub`'s web UI shows times in the browser's own time zone, with how long ago they
  were** (`11:52 · 5 min ago`), the exact UTC time on hover; without JavaScript, the UTC time
  shows as before.

### Fixed

- **Builds killed with their job no longer leave their scratch behind for good.** A job
  stopped while it built or pulled its image — the node service restarted, the job cancelled,
  the node taken out of its pool — left the image's half-built copy, often tens of GiB, until a
  later job happened to build a different image, eating the jobs' disk and skewing where the
  hub placed work. `vk node` now reclaims what dead builds left when it starts and every ten
  minutes, as do each job's cleanup, a node reset and `vk gc`, and says how much it freed. A
  build still running is never touched, nor what another user's builds left.
- **A build stopped with SIGTERM or Ctrl-C removes its scratch on the way out.** `vk build`,
  `vk run`'s image builds and pulls, and those of a CI job no longer leave their working files
  for a later sweep when cancelled, wherever the signal would otherwise have ended them on the
  spot.
- **Images no job uses leave a node even when every job hits the cache.** Built and pulled job
  images idle past `image_cache_idle_secs` (30 minutes by default) were evicted only when a job
  needed an image the node did not have, or by `vk gc`, so a node whose jobs all reused theirs
  kept every old one on the jobs' disk. `vk node` now evicts them when it starts and every ten
  minutes, as does each job's cleanup, and says how many went and how much space they held.
  An image a job or VM is using is never evicted.
- **Guests give their processes an open-file hard limit of 524288, as systemd does.** Under
  virtkit's own init they kept the kernel's 4096, so a `vk` run inside a guest, such as a
  dev VM in an interactive box or a nested CI job, ran out of descriptors serving a source
  tree to its own guest, where builds such as cargo's then failed with "Too many open files".
  The soft limit stays at 1024.
- **`vk-registry` admits more connections, and asks clients past its per-host cap to come
  back.** It serves 4096 connections at once and 1024 from one client address by default,
  up from 1024 and 256; `max_connections` and `max_connections_per_client` in its config
  file set them. A connection past the per-address cap is answered 503 with `Retry-After`
  rather than closed, and the cap is logged at most once a minute per address. `serve`
  raises its open-file limit as far as allowed and warns when that is below
  `max_connections`. Update `vk` on runner hosts as well: earlier versions fail at once on
  that 503, where they retried a closed connection a few times.
- **Registry pulls and pushes wait out a busy registry instead of failing the CI job.** When
  the registry turns a request away — answering 503 or 429, as `vk-registry` does past its
  per-host connection cap, or closing the connection before answering — `vk` retries with
  growing, randomized delays for up to three minutes, with a note at most every 10 seconds,
  where it gave up after three retries over 14 seconds. A missing blob, a refused login or a
  digest mismatch still fails at once.
- **The vk executor's host checkout logs in English on every host.** It ran `git` in the
  host's locale, so a job's log read in French on a host set to `fr_FR`; host `git` now runs
  with `LC_ALL=C`.
- **`vk node service install` refuses a node user other than the one CI jobs run as.** It
  refuses when the vk executor's files belong to another user, or gitlab-runner runs it as
  another, naming the user the node must run as; `--ignore-ci-user` goes ahead anyway.
  `vk node run` says so once instead of repeating permission errors. A gitlab-runner whose
  package was removed no longer counts.
- **`allow_failure: exit_codes` works with the vk executor.** `vk gitlab run` reports a
  failing script's exit code through `BUILD_EXIT_CODE_FILE`, so gitlab-runner shows the job's
  real exit code.
- **A provider's application portal can start a `vk-hub` OIDC sign-in.** `/auth/login`
  accepts another site's page when the browser navigates the tab itself, so registering it
  as the application's login URL, as Trustelem's portal does, no longer ends on a refusal
  page; an image, a frame or a script's request is still refused.

## [0.86.1] - 2026-10-08

### Added

- **Login shells inherit the image and run environment**, including multi-line values and
  the image's `PATH`. `vk-agent env --export`, `--print0`, and `--exec` make that environment
  available to other guest processes. Login identity variables are excluded, as are `PATH`
  and loader variables when the caller is not the run user.

### Changed

- **Runtime environment values stay off the guest root disk.** Older converted images'
  environment files remain readable for compatibility. Custom login hooks that read
  `/etc/virtkit/env` can be removed after upgrading to this release.
- **Legacy `systemd` bundles are no longer supported.** Rebuild bundles with `vk build`;
  use compose `init: image` or `init: entrypoint` for images that start their own init.

### Fixed

- **`vk run` preserves multi-line environment values in commands and login shells.**
  Variables containing a NUL byte are rejected.
- **Plain image and RAM boots honor the image's `USER`**, as Dockerfile and compose boots do.

## [0.86.0] - 2026-10-07

### Added

- **`vk build` builds Windows images from Microsoft's ISO.** A Dockerfile stage `FROM
  winiso:<iso>@sha256:<digest> --drivers=<virtio-win.iso>@sha256:<digest>
  [--edition=<name>]` installs Windows unattended under vk, without AHCI emulation or another
  VMM: vk builds a FAT32 install disk whose WinPE loads the virtio drivers (in a Linux helper
  VM, cached by the ISOs), installs onto a virtio disk (40 GB by default), puts virtio-win and
  qemu-ga in, waits out the first boots' servicing, turns on the serial console, turns off
  automatic repair, files the lab network as Private and gives the Administrator a random
  password. The install takes about 20 minutes and is cached; the first build also needs the
  network (the helper VM installs its tools) and about 15 GB of disk for the cache. Without
  `--edition` the ISO's first image installs, taken to be Windows Server 2025. Each later
  `RUN` and `COPY` is a cached qcow2 layer made through qemu-ga; a shell-form `RUN` is
  `<SHELL> <text>` as Docker runs it on Windows (`cmd /S /C` by default), exit code 3010 or
  1641 restarts the guest (`--reboot=auto|always|never`), `ENV` also becomes a machine
  variable, `WORKDIR` (created as in Docker) and `SHELL` apply; `USER` (steps run as SYSTEM),
  `ARG`, `ADD` and `COPY --from` are refused. A step has no network unless its `RUN` says
  `--network=default` (a domain controller's promotion wants one; `--build-net none` refuses
  it). `CMD` is recorded in the bundle as the image's provisioning, the command a compose service
  runs at each start; `ENTRYPOINT` is refused.
  `--out <dir>` writes a bundle `vk run` boots, with the password in `admin-password`; every
  image built on the same cached install shares that password. Another Windows Dockerfile can
  start `FROM` that bundle's directory and reuses its cached layers; this works only on the machine whose build cache made the bundle.
  `# vk: disk=60G` above a `winiso:` stage's `FROM` sizes the install (20G or more; changing
  it installs Windows again), and `# vk: generalize=on` ends the stage with sysprep, so each
  copy boots with its own name and SID (generalizing again an image built from a generalized
  one runs sysprep again, which Windows allows only a limited number of times); every step
  first waits for Windows to finish setting itself up. Windows 11 installs too
  (`--edition="Windows 11 Enterprise Evaluation"`, about 70 minutes; the edition must name
  Windows 10 or 11, or the ISO installs as a server and Setup stops at its TPM check): WinPE
  sets Microsoft's `LabConfig` keys so Setup skips its TPM and Secure Boot checks. Windows now
  sees SMBIOS tables and a system UUID per machine.
  `examples/windows` builds labs this way: an Active Directory lab (`tests/windows-ad-e2e.sh`),
  an IIS server with a Linux client, two forests with a trust, a red forest administering a
  production one, and an RDP session to a standalone server (`tests/windows-rdp-e2e.sh`).
- **Windows evaluation images warn as they near their end.** For a bundle that is not
  generalized, `vk build` asks Windows at the target's last step how long its evaluation or
  activation grace lasts and records it in the bundle; `vk run`, compose services and `FROM`
  the bundle warn from 30 days before an evaluation ends, or 3 days before an unactivated
  image's activation grace does. `vk build --reinstall` installs a build's `FROM winiso:`
  stages again under new cache keys; the old install stays cached, so bundles built on it keep
  working.
- **Windows machines keep their UEFI variables and can have Secure Boot and a TPM 2.0.** The
  firmware's variable store is a flash device backed by `uefi-vars.fd` in the run directory,
  kept with the machine's disks and carried by `vk snapshot`, so boot entries and keys survive a
  reboot and a new run. Built images do not carry the build guest's variables: each machine
  starts from the firmware's template. `# vk: firmware=uefi-secboot` in a Windows stage, or
  `"secure_boot": true` in a bundle's `vm.json`, starts each machine with Microsoft's Secure Boot
  keys enrolled. **Secure Boot is experimental:** a variable write Windows authenticates at run
  time (e.g. its Secure Boot update task writing db or dbx) is known to crash the guest
  (bug check 0x1E in the firmware's runtime services; root cause under investigation). It only
  guards the boot chain below the kernel: without SMM the guest's kernel can rewrite the
  variable store directly, replacing PK, KEK, db or dbx or turning Secure Boot off for good.
  `# vk: tpm=on`, or `"tpm": true`, gives each machine a TPM 2.0 of its own, built into `vk`
  (no swtpm on the host), its state in `tpm-state` beside the disks, carried by snapshots;
  BitLocker and Windows 11's checks see a ready, owned TPM. Build steps run without one.
  `examples/windows/win11.Dockerfile` makes a member (with a TPM and Secure Boot) that joins the
  lab's domain.
- **`vk snapshot` saves a running Windows VM, and `vk run` starts it again from there.**
  `vk snapshot <pid> --out <dir>` writes a bundle holding the VM's memory (a sparse image),
  its CPU and device state and its disks as they were, and ends the VM; `vk run <dir>` (with
  `--net` if it was on the network) restores it instead of booting, on fresh overlays each
  time, so one snapshot serves any number of runs. `--out` must be on the run's filesystem
  (the disks are hard-linked, not copied), and a snapshot depends on the bundle it was taken
  from (and that one's own base, for a snapshot of a snapshot): moving or deleting it breaks
  the snapshot. The restored guest carries on where it was, without rebooting, under a new VM
  generation ID (so a domain controller knows it is a copy), and its clock is set to the
  host's through qemu-ga (Kerberos may fail until it is). A Windows Server 2025
  guest snapshots in about 4 s and answers again 2.6 s after `vk run`. A whole compose run
  works the same way: `vk snapshot --run-dir <state dir> --out <dir>` pauses every Windows
  service of the run, then saves each into `<dir>/<service>`, and `vk run --compose …
  --from-snapshot <dir>` resumes each from there, skipping its provisioning (the lab's
  Linux services boot as usual): the AD lab of `examples/windows` (a DC, two joined
  members and two Linux jobs) is back in 8 s, Kerberos working.
- **`vk pause` and `vk resume`.** A running UEFI guest (a `vk run` of a bundle) can be frozen
  in place and run again: its vCPUs stop at an instruction boundary, memory and devices kept,
  and its clock is right on resume. Linux guests and Windows compose services cannot be paused
  (yet).
- **Compose `healthcheck` and `depends_on` conditions.** A service's `healthcheck` (`test` as
  `["CMD", …]`, `["CMD-SHELL", "…"]` or a string, with `interval`, `timeout`, `retries` and
  `start_period`, Docker's defaults otherwise or for a zero; `disable: true` or `["NONE"]` for
  none; `start_interval` ignored) runs in its guest, through vk-agent in a Linux one (as the
  service's `user`) and qemu-ga in a Windows one. A service whose `depends_on` names a
  dependency with `condition: service_healthy` starts once that dependency's check passes,
  probed once per start of the dependency, and with `service_completed_successfully` once that
  dependency's guest has ended successfully (a job; for a Linux guest, its service's exit code
  is 0); `service_started` keeps meaning start order alone. An unknown condition, `required:
  false`, or waiting for the health of a service without a healthcheck is refused when the file
  is read; `restart:` is ignored.
- **Compose `secrets:`.** A top-level secret with a `file:` source is given to each service
  that lists it (by name, or `{source, target}`), as Docker places it: a Linux guest reads it at
  `/run/secrets/<target>` through a read-only bind, a Windows guest gets a copy at
  `C:\ProgramData\Docker\secrets\<target>`, readable by SYSTEM and administrators only,
  before its provisioning runs. The target is a plain file name: an absolute target is
  refused, as are `uid`, `gid` and `mode`, an `environment:` source, and secrets in a GitLab CI
  job.
- **Compose services can be Windows machines.** A service whose `image:` is a path to a
  bundle (`image: ./dc-out`) boots it as a UEFI guest on the run's LAN, at the address its
  service name resolves to. Each start is a new machine (fresh disk overlays, a new VM
  generation ID) and is up once its provisioning has run: the compose `command:` (a Windows
  command line), else the image's `CMD`, run as SYSTEM with `VK_HOSTNAME`, `VK_IP`,
  `VK_PREFIX` and `VK_GATEWAY` set ahead of the service's `environment:`, which can override
  them. Its exit code 3010 or 1641 restarts Windows and runs it again, so a script that
  renames the machine or joins a domain finishes after the restart; a service that
  `depends_on` it starts after that. Stopping the run, `vk service stop` and `vk service
  restart` press the guest's power button and give it three minutes to power off (a domain
  controller is slow to). The guest gets 2 vCPUs and 4G unless `vm.json`, `x-virtkit.cpus`/
  `mem` or `--service-cpus`/`--service-mem` say otherwise; volumes, `entrypoint`, `user`,
  every other `x-virtkit` key but `tap` and `--service-nics` above 1 are refused, and a Windows service
  is a sibling only (not `--primary`, not in CI jobs). `vk exec <state-dir> --service <name>`
  runs a command in one, through its qemu-ga, as for a `vk run` of a bundle (`--tty`, `--user`
  and `--clear-env` are refused), and `vk cp --target <state-dir> --service <name>` copies a
  file in or out of one. A Ctrl-C stops a services-only run's Windows guests with their power
  button, during their starts too, where a second Ctrl-C ends `vk` at once. In a foreground
  run with a primary VM, Ctrl-C kills every guest at once; `vk stop` powers them off. A SIGTERM, or a `--detach` run's Ctrl-C, during the services' starts (Linux
  ones too) now goes through the run's teardown instead of ending it at once; the exit code is
  unchanged (130 or 143).
- **Windows guests can sit on a host network through a tap.** `vk run --tap` on a bundle and
  `x-virtkit: { tap: … }` on a Windows compose service work as for a Linux guest: the tap is
  the first NIC, checked the same way at each start. A static `ip` is set through qemu-ga
  once Windows has started, so the guest has no address on the tap until then; without one
  Windows asks the tap LAN's DHCP, turned back on should a kept disk hold an earlier static
  address. A compose service also gets the other services' names in
  its hosts file. The switch no longer hands a tap guest's port a router or DNS server, so
  Windows keeps one default route, through the tap. A snapshot restores only on the tap,
  MAC and address it was taken with.
- **`vk run` boots a UEFI guest, such as an installed Windows Server, from a local bundle.**
  A directory holding `vm.json` (`{"firmware": "uefi", "cpus": 2, "mem": "4G", "disks":
  ["disk.qcow2"]}`) and its named disks boots with embedded UEFI firmware and no vk-agent.
  The firmware is edk2's OvmfPkg/CloudHv, embedded in released vk; a local build embeds
  `dist/CLOUDHV.fd` from `./build-firmware.sh`, and `VIRTKIT_UEFI_FIRMWARE` selects another.
  Each disk gets a copy-on-write overlay in the run's directory: the bundle is never written,
  and `--state-dir` retains the guest's disk across runs. `--net` gives the guest a DHCP lease
  on the run's LAN; `--cpus`/`--mem` override the bundle's values. Flags that need vk-agent
  (a command, `--volume`, `--env`, `--ssh`, ...) are refused. Every run appears in
  `vk list`; `vk reboot` hard-resets it. `vk stop` (or Ctrl-C) presses the ACPI power button
  and waits up to a minute for power-off, asking the guest's qemu-ga to shut down after 20
  seconds; a second Ctrl-C kills it immediately. The guest's qemu-ga answers on `qga.sock` in
  the run's directory, across guest reboots; its clients share it request by request, so a
  `vk exec`, a Windows service's start and its other clients run side by side, and a client
  whose answer takes over 30 seconds loses its connection (a `vk exec` following a command
  reconnects and picks its output up where it was). The guest gets KVM's Hyper-V
  enlightenments (reference TSC page, synthetic
  timers, TLB-flush and IPI hypercalls), ACPI processor objects, a pvpanic device (as every
  VM now has: a guest crash is logged to the run's `console.vmm.log`) and a VM generation ID
  kept with the disk overlays, so a Windows domain controller tells a fresh copy of the
  bundle from a reboot. `vk exec` runs a command in the guest through its qemu-ga, as SYSTEM,
  streaming its output and exiting with its code (`--env`, `--dir` and `--background`
  apply); `vk cp` copies one file in or out, the guest side a file's full path (`vk cp
  setup.ps1 :C:/vk/setup.ps1`). `vk console` attaches to the guest's serial console, where
  Windows serves its Special Administration Console (SAC), when qemu-ga does not answer.
  Keystrokes are paced, as SAC drops fast input. The console survives guest reboots; one
  console attaches at a time (the newest wins).

### Changed

- **Compose services start side by side.** `vk run --compose` used to start its services one
  after another, each waiting for the one before it to be up; it now starts every service as
  soon as the services it `depends_on` have started (and, with a condition, are healthy or
  have completed), as Docker Compose does. A Windows service is up once its provisioning has
  run, so the members of a lab now join their domains at the same time instead of in turn.
  The first service that fails stops them all. Every independent service boots at once, so
  several Windows guests each take longer to start than one alone.
- **`vk build` refuses Dockerfile flags it does not honour.** A `FROM` flag other than
  `--platform` and `--kernel`, or a `RUN` flag other than `--mount`, `--network` and
  `--security`, now fails the build instead of being ignored, as does a stray word after
  `FROM <image> [AS <name>]`. `--platform` and `--kernel` after the image now apply, as they
  do before it.

### Fixed

- **`vk run --state-dir` accepts a relative path.** A run from a Dockerfile or an image
  with a relative `--state-dir` failed at boot (`Backing file "/proc/self/fd/./rel/root.qcow2":
  No such file or directory`): its disk overlay named the backing image relative to the
  current directory. The state dir is now made absolute, and overlays name their backing
  images by absolute path.

## [0.85.0] - 2026-10-07

### Added

- **`vk tune` can edit a runner config you own.** A gitlab-runner that runs as your own user
  no longer needs `vk-runnerctl`: name its config as `[node] runner_config` and `vk tune` sets
  `concurrent` there itself, touching nothing else in the file.
- **Experimental: `vk-hub` steers its hosts.** `vk-hub nodes ceiling <id> <n|none>` caps how
  many jobs a host's runner accepts, `nodes stop` and `resume` stop and resume job acquisition,
  `nodes drain` and `undrain` empty a host and bring it back, and `nodes quarantine`
  keeps a host out of work until `nodes release`. A host that is offline gets what changed
  when it reconnects. `vk-hub nodes` shows what the hub asked beside what each host reports,
  which hosts have not caught up, and what a host says it cannot do; `vk-hub audit` lists
  every operator action and what the hosts made of it. Steering needs this release on both
  sides: a hub of 0.84.0 or earlier only monitors, and the hub refuses to steer hosts still on
  0.84.0 or earlier until their `vk` is updated. After a downgrade to 0.84.0 or earlier and
  upgrade back, or a restore from a backup predating a host's steering, the hub keeps that
  host's last applied ceiling and acquisition stop.
- **Experimental: a fleet node applies its hub's concurrency ceiling.** `vk node run` sets
  the runner's concurrency itself every half minute — the smallest of the hub's ceiling, the
  host's own estimate and `max_concurrency` — and keeps what the hub asked across restarts
  and while the hub is unreachable. `vk tune` stands aside while `vk node run` is up, and
  otherwise applies the ceiling the node last received.
- **Experimental: `[node] runner = "managed"` lets the hub stop a host taking jobs.** The
  node runs gitlab-runner itself and restarts it if it dies. The hub can then stop and resume
  acquisition, drain the node — it reports `drained` once the runner has finished its jobs and
  nothing is left admitted or running — and quarantine it until an operator releases it; a
  drained node released from a quarantine stays drained. Stopping lets running jobs finish,
  and gitlab-runner cannot be resumed while it does, so a resume meanwhile starts a new runner
  once the old one has exited. A runner left behind by a `vk node run` that was killed is
  picked up rather than started twice. Under systemd, run the node with `KillMode=mixed`, so
  stopping the unit lets jobs finish. An external runner refuses a drain and a quarantine.
- **Experimental: steer a host from its page in the `vk-hub` web UI.** An operator can set or
  lift a host's ceiling, stop and resume it taking jobs, drain and undrain it, and quarantine
  and release it, each recorded in the audit log under the operator's session. The page shows
  what the hub asked beside what the host reports, drain progress, what the host says it
  cannot do, and its latest command outcomes. A viewer gets no actions, and a
  host still on 0.84.0 or earlier is shown as monitored only.
- **Experimental: `vk-hub` holds `vk` releases for its hosts.** `vk-hub release add <file>
  --version <v>` keeps a `vk` binary on the hub, `release list` and `release remove` show and
  delete them, and `vk-hub nodes update <id> --release <sha256>` asks a host to update to one.
  The hub hands a release only to an enrolled host that is updating to it, and `vk-hub audit`
  shows each step of a host's update as the host reports it.
- **Experimental: a fleet node updates `vk` when its hub asks.** It drains, downloads and
  checks the release, and runs it on trial: the new `vk` must pass `vk check`, the optional
  `[node] validate` command (`validate_timeout_secs`) and reach the hub again before it is
  installed. A release that fails, crashes three times at start, or has not passed within its
  deadline is rolled back to the previous `vk`, and the host returns to the state it was in
  either way. A host whose runner is external updates only when forced, and a host goes back
  to an older `vk` only when its own `[node] allow_downgrade` says it may, and never to one
  older than 0.85.0, the first release that takes part in the trial. Each host reports the
  sha256 of the `vk` it runs.
- **Experimental: signed `vk` releases for a fleet.** `vk release-key generate` makes a
  signing key and `vk release-key sign` signs a binary, on a machine of your choosing rather
  than the hub; `vk-hub release add --signature` passes the signature on. A host with
  `[node] release_keys` updates only to a release one of those keys signed
  (`require_signed = false` makes that optional), and refuses one whose signature does not
  verify either way.
- **Experimental: `vk-hub rollout` updates a fleet a wave at a time.** `rollout create
  --release <sha256>` updates the chosen hosts in batches (`--batch`), optionally one host of
  each hardware profile first (`--canary-per-profile`), each wave only once the last one's
  hosts are updated and back in the state they were in. A failed host pauses the rollout until
  `rollout resume`, and too many (`--max-failures`) abort it; `rollout status`, `pause` and
  `abort` follow and steer it, and a restarted hub carries on where it stopped. A host gets
  `--drain-timeout` to drain and `--node-timeout` to update after that. Hosts with an
  external runner are left out unless `--force`, and hosts on 0.84.0 or earlier are left out.
- **Experimental: the `vk-hub` web UI shows releases and rollouts.** An operations page lists
  the releases the hub holds and each rollout's progress, host by host, as it goes; an
  operator can pause, resume and abort a rollout there. The nodes table, in the UI and in
  `vk-hub nodes`, shows a host updating and a host whose last update was rolled back, and a
  host's page shows its update and the sha256 of the `vk` it runs.
- **Experimental: `vk-hub nodes reset` clears a host.** The host drains, stops whatever its
  past jobs left running, removes their job directories and its idle host checkouts — its
  cached images too with `--images` — checks itself as an update does, and returns to the state
  it was in; a host that fails the check stays drained. An operator can reset a host from its
  page in the web UI, which asks again first. A reset needs `[node] runner = "managed"`.
- **Experimental: `vk node service install` runs a fleet node under systemd.** It writes and
  starts `vk-node.service`: as root, a system unit running as root or the account named by
  `--user`, such as `gitlab-runner`; otherwise a user unit with lingering so the node runs
  without a login. The unit uses the command's binary and config. A stop, including host
  shutdown, waits for a managed runner's jobs (`--stop-timeout`, an hour by default).
  The unit restarts the node after a failure but not
  forever; a node that fails takes its runner's jobs with it. Reinstalling rewrites the unit
  and restarts a running node; `vk node service uninstall` removes the unit and preserves the
  enrollment.
- **Experimental: sign in to the `vk-hub` web UI through your identity provider.** An
  `[oidc]` table in `hub.toml` names the provider, as `vk-registry`'s does; register
  `<ui_url>/auth/callback` with it. Who may sign in is granted at runtime:
  `vk-hub accounts grant <email> --role operator|viewer` gives an address a role,
  `vk-hub accounts grant '*' --role viewer` lets anyone the provider signs in view, and
  everyone else is refused. `vk-hub accounts revoke` takes a grant back and ends the sessions it
  no longer allows; `vk-hub accounts` lists the grants. Grants, revokes and sign-ins are
  audited, refused sign-ins and those only `*` admits at a bounded rate, and
  `vk-hub ui sessions` names who signed in. Sign-in links from `vk-hub ui login` keep working.

- **Experimental: add releases and start rollouts from the `vk-hub` web UI.** An operator's
  `/operations` uploads a `vk` binary, with its version and optionally a release key's
  signature, held through the same checks as `vk-hub release add`; and starts a rollout of a
  held release to all nodes or chosen ones, after confirming the nodes and waves it shows.
  Both are audited under the operator's session.
- **Experimental: `vk-hub release fetch [<version>|latest]` downloads a published release.**
  The hub holds the release's `vk` once it matches the sha256 published beside it, unsigned;
  `/operations` offers the same, and shows the latest version available. `release_repository`
  in `hub.toml` names another repository, or `"none"` turns fetching off.
- **A VM can sit directly on a host network through a tap.** `vk run --tap NAME` (with
  `--tap-mac`, `--tap-ip`, `--tap-gw` and `--tap-dns`), or `x-virtkit: { tap: … }` on a
  compose service, puts the guest's first interface on a tap you create and bridge, so it
  keeps a MAC and an address of its own on that LAN, or asks its DHCP. A compose guest on a
  tap still reaches the other services by name. A tap that is missing, not the user's or
  held by another VM fails the run before boot. Without a MAC, the guest's default one is
  derived from the host and the tap name, so the same tap name on two hosts on one LAN does
  not collide. `vk check --feature tap` reports support.

### Changed

- Rust toolchain upgraded to 1.99.0.

### Fixed

- **`vk update` no longer hangs on a release whose `--version` does not return**: it is
  killed, with anything it started, after 30 seconds, and the update fails.
- **Security: `vk update`, `vk-registry update` and `vk toolchain` no longer follow a
  redirect from https to http**: the download fails instead of continuing in cleartext.

## [0.84.0] - 2026-10-05

### Changed

- **VMs boot on libkrun 2.0.** The embedded VMM moves from libkrun 1.19 to the 2.0
  development branch. Guests see the same devices — virtio-pci with MSI-X, virtio-fs shares
  with DAX, the switch NICs, vsock, ACPI power-off, power button and reset — and `vk`
  behaves as before.

### Fixed

- **A VM without `--pmu` now has no PMU on AMD hosts either.** It used to be hidden only on
  Intel; on AMD the guest could still read the host's performance counters.
- Jobs under an egress allowlist (enforced or audited) no longer report a spurious `egress
  denied (dns) an unparsable question` at boot.

### Removed

- **Breaking: the cloud-hypervisor backend is removed.** Every VM boots on the embedded
  libkrun VMM and `vk` needs no external VMM binary, so guests libkrun cannot boot (e.g.
  Windows) are no longer supported. `VIRTKIT_VMM=cloud-hypervisor`, the config's
  `vmm = "cloud-hypervisor"` and its `cloud_hypervisor`, `[build] cloud_hypervisor` and
  `virtiofsd` keys are ignored with a warning; drop them. The `--cloud-hypervisor` option
  of `vk run` and `vk build`, the bundled `vk virtiofsd` daemon and the `virtiofsd` and
  `libkrun` build features are removed, and a `vsock-mux://` address is refused: use
  `vsock-auto://`. Upgrade with no cloud-hypervisor jobs in flight.

## [0.83.0] - 2026-10-05

### Added

- **Experimental: `vk-hub`, a hub for a fleet of `vk` hosts.** `vk-hub serve --config
  hub.toml` accepts hosts that enroll with a single-use token from `vk-hub token create`,
  and keeps what each one reports about itself. `vk-hub nodes` lists them: whether each is
  connected, when it was last seen, its `vk` version, CPUs and memory, and the memory its CI
  jobs have committed against the budget; `vk-hub nodes remove` takes one out of the fleet.
- **Experimental, hidden from `vk --help`: `vk node join` and `vk node run` make a host a
  member of a fleet.** `vk node join https://hub --token -` enrolls the host with a `vk-hub`
  once, reading the token on stdin (or `--token-file`), and refuses while `vk check` fails
  on KVM, the VMM or the guest kernel; `--ca` pins the hub's CA. `vk node run` then reports
  the host to the hub — hardware, the job and checkout filesystems, versions and the
  gitlab-runner's concurrency — reconnects on its own whenever the hub is unreachable, and
  exits once the hub has removed the node. `[node] jobs_speed` and `checkouts_speed`
  declare how fast those filesystems are. Hubs and nodes of different releases work
  together from this release on.
- **Experimental: `vk-hub` shows what each host is running.** Every host reports its CI
  jobs, `vk dev` environments and pinned `vk run`s: what each belongs to (project and job,
  workspace and environment, image), its vCPUs, the memory reserved for it and the memory it
  holds now, and when it started. `vk-hub workloads` lists them — `--node` takes a host's ID
  or name — a host's page shows them live, and the nodes table counts them. `[node]
  workload_mem_secs` sets how often their memory is measured.
- **Experimental: `vk-hub` has a web UI.** With `ui_addr` in its config, `vk-hub serve`
  also serves live pages listing the fleet, each host's inventory and VMs, and the audit
  log. The UI needs TLS (`ui_tls_cert`/`ui_tls_key`, else the node listener's pair) unless
  `ui_addr` is loopback, and `ui_url`, the address browsers reach it at, when `ui_addr` is
  a wildcard. `vk-hub ui login` prints a single-use link that signs a browser in for 12
  hours; `vk-hub ui sessions` and `logout` list and end sessions.

### Changed

- `vk-hub local sessions` prints one line per session, and nothing when there are none;
  `vk-hub local logout <id>` fails when there is no such session.

### Fixed

- After `vk-registry` refuses a request with a body, such as an unauthorized blob upload,
  the client's next request no longer fails with a connection reset.

## [0.82.0] - 2026-10-04

### Added

- **Experimental: `vk-hub local`, a web UI for the VMs on your machine.** View your pinned
  `vk run`s, dev environments and CI jobs with their memory usage, kept up to date as VMs
  start and stop, and a page per VM with its console's tail, its atop summary when it records
  one, and the egress its switch recorded. A page lists every dev environment, stopped ones
  too. Stop and reboot a pinned run; stop a dev environment, start a stopped one again or
  remove a stale one. Each action is confirmed before anything is lost and recorded in the
  hub's audit log. The hub runs as you and opens a single-use sign-in link in your browser.
  It keeps state under `~/.local/state/virtkit/hub-local` and serves on loopback at a new
  random `vk-….localhost` address each time it starts; sessions end on restart. `vk-hub local
  login` prints another link; `vk-hub local sessions` and `logout` list and end sessions. A
  sign-in link is an operator's, who can act on the VMs, unless `vk-hub local login --role
  viewer` prints one that can only look. Published with each release, with its `.sha256`, and
  locked by `vk toolchain lock` with the other binaries.

### Fixed

- **`vk logs -n` reads only the end of a long console, and never holds a whole line.** It read
  the console from its start, so on one grown over days every call took longer, and a guest
  writing without newlines made it hold the entire console as one line. The last lines are
  now read back from the end, in bounded pieces, as `vk logs -f` already read new ones.

## [0.81.0] - 2026-10-02

### Added

- **`vk tune` honours a concurrency ceiling.** `[executor.schedule] max_concurrency` caps what
  it asks for, and works without a `mem_budget` too.

### Changed

- **`vk-registry` logs who changes the registry from its web pages.** Deleting a tag, minting
  or revoking an API key, setting a caption or uploading a file writes a
  `vk-registry: accounts web:` line naming the session's identity, as the admin socket's
  `accounts admin:` lines name its peer.
- The guest kernel no longer lets unprivileged processes use eBPF; root can turn it back on
  with `sysctl kernel.unprivileged_bpf_disabled=0`.
- **An OCI image pull keeps downloaded layers on disk, not in memory.** They sit next to the
  output: a large image needs free disk there (up to four layers plus the flattened image)
  rather than RAM.
- `vk-registry` sends `Strict-Transport-Security` (one year) when it terminates TLS itself;
  browsers then use HTTPS for that host name on every port. Behind a proxy, set it there.
- `vk-registry` warns at startup when it serves without authentication on an address other
  than loopback.
- `vk tune`'s report line names the estimate and the ceiling ahead of the figures behind them.

### Fixed

- **Security: a `host_checkout` tree a guest could write is no longer reused.** With
  `checkout_overlay = false` a job's guest could rewrite the checkout's `.git` config and have
  the next job's host `git` run its commands; such a tree is now re-cloned. A tree shared
  before upgrading carries no record of it, so with `checkout_overlay = false` empty the
  checkout root (`checkout_dir`, by default `<state_dir>/checkouts`) once after upgrading.
- A pull-through `vk-registry` gives up on an upstream that stops responding (10 s to
  connect, 60 s for a manifest or token request, 60 s without data for a blob) and refuses
  an upstream manifest over 4 MiB, the limit a pushed manifest already has, or a token
  response over 64 KiB.
- **Security: `vk-registry` rejects browser writes from another site** to `/v2/`,
  `/lock/` or WebDAV, with session or Basic credentials or without credentials on an
  open server.
- **Security: `accounts grant-admin` no longer finds a user by an email their identity
  provider marked unverified**; such an email is not stored, and one stored at an earlier
  sign-in is forgotten. The command also prints the issuer and subject of the user it
  promoted.
- **Security: the build cache no longer stores a base image under a digest it does not
  have.** A FROM image's tag moved during a build could put the new image in the shared
  cache under the old digest, where a build pinned to that digest would pick it up.
- **Security: a build's COPY or bind-mount source can no longer make the host read files
  outside the build context.** A `..` in a source stops at the context root, as with
  BuildKit, and a symlinked directory leading out of the context counts as empty.
- **Security: a guest can no longer put terminal escape sequences into `vk atop --summary` or
  job logs** through its host, disk or network interface names or an OOM-killed process's
  name. Such characters are shown as `.`; an OOM record whose process name holds them is
  dropped.
- **A guest can no longer exhaust the host's sockets through its network**: a job's network
  carries at most 8192 connections at once and 256 DNS lookups in flight; past that, new
  connections stall or are reset and lookups are dropped for the guest to retry.
- **Security: the build cache no longer serves a snapshot built with a different
  `--build-arg` value.** A RUN step was reused across builds that passed different values
  for an ARG it did not name on its command line, although its scripts could read that
  value. The cache-key version is bumped, so the first build after upgrading starts cold.
- **Security: a pull or build no longer waits forever on an image lock another local user
  holds**; it fails, naming that user's uid, or saying the holder does not answer.
- **Security: the guest's SFTP server hands the logged-in user only files and directories it
  created**, and no longer changes ownership or modes through a symlink another guest
  process planted.
- **Security: the build cache no longer serves a COPY snapshot whose sources differed only in
  modes, ownership or symlinks**, such as a setuid bit or a planted link. A COPY keeps its
  sources' owner and modes in the image unless it sets `--chown`/`--chmod`, so runners whose
  checkouts are owned by different users, or made under different umasks, no longer share
  such COPY cache hits.
- **Security: a `vk-registry` relay no longer sends an upstream's password in clear.** An
  upstream with a password must be `https://` (or loopback), and a token realm the upstream
  names gets its credentials only over HTTPS (or loopback).
- **Security: a `host_checkout` tree is no longer shared between projects.** Checkouts were
  kept per folded project name, so two projects whose names folded together shared one, and
  the second project's guest could read the first's objects. They are now kept per project
  id, and one whose remote is another project's is re-cloned; existing checkouts are re-cloned
  once, and the old ones are reclaimed after the idle window.
- **Security: a guest can no longer exhaust host threads and ssh-agent connections through
  `--ssh-host` agent forwarding.** The key-filtering proxy relays at most 32 connections at
  once and closes any beyond that.
- **Security: a guest can no longer exhaust host ssh-agent connections through unfiltered
  agent forwarding** (`--ssh-agent`, `[executor.auth] ssh_agent`). The forward relays at most
  32 connections at once and closes any beyond that.
- **A guest-written disk image can no longer crash the host's `vk` or make it allocate
  gigabytes** when `vk` reads the image (for a `FROM --kernel=image` stage, or a job's
  `/etc/passwd`): its geometry, links and extents are now checked, and every file read
  from it — kernel and modules after decompression included — has a size cap.
- **A bundle in a registry can no longer make `vk` allocate unbounded memory when it pulls
  it**: blob sizes, chunk placement and decompressed chunk lengths are checked against the
  bundle's manifest and fixed caps; a kernel or initrd is streamed to disk, at most 1 GiB.
- **Security: a VM on a job's network can no longer pose as another VM or as the gateway**
  (by its MAC, or in ARP) to intercept their traffic.
- **Security: `vk-registry` no longer lets a client hold a connection open without sending
  a request.** Request headers must arrive within 30 seconds, also on an idle kept-alive
  connection; a TLS handshake must finish within 10 seconds; at most 1024 connections, 256
  per client address (an IPv6 /64), are served at once.
- **Security: a guest can no longer reach host files outside a shared directory.** On both
  backends, the virtio-fs server now rejects names such as `..` and paths containing `/`.
  A guest using its own kernel, which a job can supply, could previously use these names
  to read host files outside the share with the VM's host-user permissions, or write them
  through a writable share.
- **Security: the guest registry proxy (`vk run --registry-proxy`, `[registry] proxy_guests`)
  no longer lends the runner's credential to paths outside `/v2/`.** A request target such
  as `/v2/../lock/acquire` passed the check and reached the registry's lock API once
  resolved. A path carrying an encoded `/` or `\` (`%2F`, `%5C`) is now refused too.
- **Security: `vk run --registry-proxy https://… --insecure` is refused**, even when
  `--insecure` is intended for the image pull. This prevents sending the registry credential
  over TLS without certificate checks. As elsewhere, `--insecure` means plain HTTP;
  use `--ca` for a private CA.
- **Security: a guest can no longer exhaust the host's `vk` through its service control
  channel.** A request is capped at 64 KiB, a guest holds at most 16 control connections at
  once and an idle one is dropped after 60 seconds, and `vk list` and `vk dev` no longer
  share those connections with the guest. A unit's `logs` reads the last 2 MiB of its console.
- **Security: a guest's answer to `vk`'s status probes (CI jobs and build stages) is capped
  at 1 MiB.** A larger answer is discarded rather than held in the host's `vk`.
- **Security: a guest can no longer leave its own egress allowlist by sending from `0.0.0.0`**,
  which put the traffic under the network's default allowlist instead. Nor can it reach IPv6
  hosts during an egress dry run.
- **Security: a service's own `MICROVM_EGRESS_ALLOW_*` now holds on all of its NICs.**
  Traffic from its second or later NIC (`x-virtkit.nics`) got the job's egress policy instead.
- **Security: a build's stage guests get a private session directory.** It was created at a
  predictable name in the shared temp dir and reused as found, so another local user could
  plant it and take over the guest's exec channel and console log.
- **Security: a VM without network (`net.mode = "none"`, the default) no longer offers
  libkrun's transparent socket impersonation (TSI).** A guest kernel with the TSI patches,
  which a job can bring, could open, connect and listen on sockets on the host, past the
  switch and every egress policy.
- **Security: a guest can no longer reach the host's loopback or link-local addresses**,
  such as services bound to `127.0.0.1` or a cloud's metadata endpoint at `169.254.169.254`,
  whatever the egress policy allows. Some TCP connections and all UDP traffic could reach
  them before.
- **`vk-registry gc` collects a store that holds a tagged image index**, such as a
  multi-arch image pulled through the relay. It used to refuse the whole pass; it now keeps
  the index's per-platform manifests and their layers.
- **`vk-registry status` counts an image index's per-platform manifests and their layers as
  referenced by tags**, as `gc` keeps them, instead of reporting them as having no tag
  references. The per-tag sizes on `/browse` include them too.
- **Security: `vk-registry` keeps internal error details in the server log.** HTTP 500
  responses no longer expose error chains containing store paths and upstream URLs.
- **`vk-registry` refuses a manifest push whose body is not a JSON object** (400
  `MANIFEST_INVALID`), so one can no longer stop garbage collection for as long as its tag
  is read.
- **Security: a `vk-registry` lock client can no longer renew or release a lock another
  client holds.** The owner token a lock is granted with was guessable from any other.
- **A `vk-registry` lock request with an enormous `ttl` no longer takes down the lock API
  until restart.** Leases and waits are now capped at 24 hours.
- **Cleaning up a GitLab job whose supervisor had died no longer risks stopping another
  job's microVM** that reused its process id, when one job id is a prefix of the other
  (such as 12 and 123).
- **`vk run --state-dir` no longer fails with "state-dir … is in use" when a `vk list` or
  `vk stop` runs at the moment it starts.**
- `vk-registry`'s lock API no longer drops the connection when a lock name in the query
  string has a `%` in front of a non-ASCII character.

## [0.80.0] - 2026-09-30

### Added

- **GitLab jobs warn when they have no `gitlab-runner`.** With `[executor] tools_dir` set,
  a job whose image and share both lack an executable `gitlab-runner` says so in its log
  during prepare, with the reason: the share cannot be mounted or read, is empty, or has no
  executable `gitlab-runner`. Without one, artifacts, caches and dotenv reports are not
  transferred; until now the only sign was gitlab-runner's own "Missing gitlab-runner"
  lines.
- **`vk dev` can hold an environment's egress to an allowlist.** `[dev.network] egress =
  "restricted"` with `allow-name` (DNS suffixes) and `allow-ip` (IPv4 CIDRs, optionally
  port-scoped) lets the guest and its compose services reach only those; any other name
  resolves to nothing (compose service names still resolve) and any other address is
  refused, an empty list denying everything. Image pulls and build steps are unaffected.
  An edit to the lists applies to a running environment when `vk dev up` attaches to it,
  without a restart and even under `freshness = "reuse"`: names removed stop resolving,
  and new connections to their addresses (unless a still-allowed name resolved to them) or
  to removed ranges are refused within about a second; connections already open stay open.
- **Job recordings show where a hung process's threads are waiting.** Each multi-threaded
  process gets its non-running threads counted by kernel wait channel, recorded when the
  count changes. A process that did some work and then goes five minutes with its threads in
  the same set of wait channels, under 10% of a CPU and no disk I/O, is reported as stalled,
  however its pollers shift the counts, and the guest records every thread's kernel stack
  once. `vk atop --summary` lists such processes in a new `stalled` section, and `--json`
  gives each process `threads`, `threads_running`, `wchans` and `wchans_since`, plus `stacks`
  in the sample holding the dump.

### Changed

- `vk check --feature gitlab` fails when `[executor] tools_dir` has no executable
  `gitlab-runner` a job can reach: jobs would pass without transferring artifacts, caches
  or dotenv reports.
- **Finished job recordings are stored compressed.** Once a job's VM is gone its `atop.log`
  becomes `atop.log.zst`, about twenty times smaller; a log a crashed runner left behind is
  compressed by a later day's first job, unless it is over 512 MiB. `vk atop` reads both,
  and `zstdcat atop.log.zst` gives back the text for `grep` and `awk`.
- The pinned guest kernel is bumped to 6.18.54.

### Fixed

- **`vk atop` keeps the end of a very long recording, not its start.** A job log over
  256 MiB used to be read only up to that size, which left out exactly the hang. Now its
  newest 256 MiB of samples are kept: `--summary` and the job's trace account say that their
  figures cover only those, `--json` streams the same samples, and `--view --follow` starts
  at the log's last 256 MiB of samples, where a process's wait channels read as unknown until
  the guest next records them. Stalled processes are still judged over the whole log, so a
  hang that began earlier is reported.
- **Restricted egress no longer forwards reverse (PTR) or malformed DNS queries to the
  host's resolver.** Under an egress allowlist, a reverse lookup is held to `allow_name`
  like any other name and resolves to `NXDOMAIN` outside it, and a query the gateway
  cannot read (a compressed name, a label with a dot or a byte outside letters, digits,
  `-` and `_`) is answered `REFUSED`, so a guest can no longer smuggle data out through
  the queries it sends. A query that is forwarded is rebuilt from its question, keeping
  only its id, the RD, AD and CD flags and a bare EDNS record, so no other header bit,
  record or EDNS option reaches the resolver, and a DNS update, notify or other non-query
  is refused. In dry-run all of these still resolve, and are listed
  among the would-be denials. Under any policy, a reverse lookup of an address on the
  guests' own network is answered by the gateway itself — with the service names at that
  address, else `NXDOMAIN` — and a query with several questions is `REFUSED`.
- **A GitLab runner whose `[executor] tools_dir` or `[executor.share] dir` is a symlink
  now shares its target with jobs.** Jobs saw an empty directory: with an empty tools
  directory, artifacts, caches and dotenv reports were not uploaded, and the job still
  passed. The link is followed when each job starts, so re-pointing it takes effect from
  the next job. Every directory and link on the path, and in the link's target, must sit
  where no one but the `vk` user or root can replace it: in a directory writable by no one
  else, or a sticky one where the entry is owned by them. The directory it leads to may
  neither lie in nor hold a directory jobs can write (a read-write `[executor.share]`, host
  checkouts, the atop archive); nothing above the link or its target may lie in one.
  Otherwise the job fails, and so does `vk check`, naming the offending path. This also
  applies to a root that is not a link: a `tools_dir` or share dir that others could
  replace, or inside or holding such a directory, now fails the job where it used to be
  served.
- **A non-executable `gitlab-runner` in a GitLab job image no longer keeps the
  `[executor] tools_dir` one off the job's PATH**, and a non-executable one in the share is
  no longer linked.

## [0.79.3] - 2026-09-28

### Fixed

- **`vk dev refresh` and `vk dev` restarts preserve environments restarted by another
  command during the rebuild.** They stop only the environment selected for restart,
  reuse a replacement when it matches the configuration, and report a mismatch otherwise.
  A `vk dev` waiting for another command's boot also keeps waiting when the environment
  is up but its owning process cannot be identified.
- **`vk dev refresh` reuses an environment whose boot it waited for** when that boot
  started the environment from the same configuration and images known to match the
  sources. Otherwise it restarts as before.

## [0.79.2] - 2026-09-28

### Fixed

- **`vk dev` recognises a run already holding an environment on hosts with many file
  locks.** `vk dev up` and `vk dev exec` could try to boot a second one and fail with
  "state-dir … is in use by a live run", a boot being waited on could be reported as ended,
  and `vk dev code` could start a second reconciliation.
- **An environment whose `vk dev up` failed after booting can be used again.** When
  publishing an endpoint, `hooks.create` or `hooks.start` fails, or the `vk dev` readying
  the environment is killed, the VM stays up without being ready; the next `vk dev` command
  used to wait five minutes for that boot to finish and then fail. It now takes the
  environment over and runs those steps again, with `--no-wait` too. If the configuration
  has since changed in a way that needs a restart, the freshness policy decides instead, as
  for any running environment. `vk dev status` says when the environment is being readied,
  or was left not ready and why.
- **`vk dev` checks freshness after waiting for another boot.** Previously, it attached
  once the environment was ready, even when the configuration required a restart or the
  command was `vk dev refresh`. It now applies the same freshness policy as on arrival,
  and `vk dev refresh` restarts it. A restart fails if another boot takes over with an
  incompatible configuration. An unreadable boot record produces an error with stop
  instructions; `vk dev refresh` restarts the environment.
- **Stopping a VM lets its processes exit.** On guests booted with virtkit's own init (no
  `--init image` or `--init entrypoint`), stopping or rebooting now sends SIGTERM to the
  commands started with `vk run`, `vk exec` or `vk dev exec`, and to the daemons they
  launched, and waits up to 10 seconds for them to exit before a compose service gets its
  own stop. Previously they were cut off, so a database started that way ran crash recovery
  on its next boot.
- **Stopping a VM lets the command it boots with exit.** When `vk stop` or `vk dev stop`
  ends a `vk run` or `vk dev` VM with a writable disk, the command it booted with now gets
  SIGTERM from the guest's shutdown, whatever its init. Previously it was killed as the stop
  closed its session.
- **Power off and reboot work with non-root images.** `vk stop`, `vk dev stop` and
  the end of `vk run` now request poweroff as root instead of the image's user, avoiding
  a minute's wait followed by a VM kill. `vk reboot` now reboots instead of reporting
  success while leaving the VM running. Previously, non-systemd guests also sent SIGTERM
  to that user's processes. Running `vk-agent poweroff` or `reboot` as a non-root user
  in the guest now fails.
- **Compose services resolve the primary by name.** Siblings can reach a `vk dev` or
  `vk run --primary` VM by service name and hostname, like any other service. A non-service
  primary answers to `vm`. Previously, proxies needed its address because its name did not
  resolve.
- **CI services resolve the job VM.** A `services:` VM reaches the job as `build`, the
  alias GitLab's docker executor gives the job container on a per-build network, or by
  `[executor.vm] hostname`.

## [0.79.1] - 2026-09-27

### Fixed

- **`vk run` exits with the guest command's status.** A command that exits 7 makes `vk run`
  exit 7, and one killed by a signal ends `vk run` with that signal, as `vk exec` already
  did. It used to exit 1 whatever the command's status, and print an error line for it, which
  it no longer does. With `--require-cached`, exit 3 can now also be the command's own status
  rather than a cache miss.
- **A crashing guest command no longer dumps core on the host.** `vk exec` and `vk dev task`
  die of the command's signal, but a guest segfault or abort leaves no core file or coredump
  record behind for `vk`. `vk dev task` now also dies of a guest's SIGTERM instead of exiting
  143.

## [0.79.0] - 2026-09-26

### Fixed

- **Commands run with `ssh -t` into a VM get a terminal.** Zed's remote terminal now
  shows its shell prompt instead of sitting blank.
- **`--user user:group` resolves a group with a long member list.** It used to fail with
  "Numerical result out of range".
- **The terminal of an SSH session or `vk exec --tty` belongs to the user it runs as.**
  `GPG_TTY=$(tty)` pinentry, `screen` and `script` can reopen it by name.
- **An SSH session still starts when the VM cannot provide a terminal.** OpenSSH clients
  run it without one, as against sshd.
- **Commands run over SSH reach the shell byte for byte.** A file name that is not valid
  UTF-8 in `ssh <vm> <command>` is no longer rewritten to `�`.
- **An SSH terminal into a VM takes the client's terminal settings.** Its interrupt and
  erase keys, echo and line handling follow the client, as with sshd.
- **Signals sent over SSH reach the command in the VM.** A client's interrupt or terminate
  request now reaches the process group of what it ran, as with sshd.
- **An SSH terminal resized before its shell starts opens at the new size.** It used to
  keep the size of the pty request until the next resize.
- **A `vk exec` whose client disconnects can no longer kill an unrelated process.**
- **A `vk exec --tty` whose client disconnects is hung up as a terminal would be**, as
  over SSH: its processes get SIGHUP, and SIGKILL only if they are still there 5 seconds
  later. They used to be killed outright.
- **`vk exec --tty` takes the local terminal's settings.** Its interrupt and erase keys,
  echo and UTF-8 line editing follow the terminal it runs from, as over SSH. The agent
  protocol version is now 3: rebuild the VM image, and restart VMs a previous `vk` started
  before running `vk exec --tty` in them.
- **`--user <uid>` works in images without a user database.** A uid runs as-is, with
  group 0, when the guest has no `/etc/passwd` or its lookup service is unavailable, as it
  already did for a uid the database does not list.

## [0.78.0] - 2026-09-25

### Added

- **`vk-registry` serves its store over WebDAV under `/dav/`.** `/dav/repos/` is a
  read-only view of every repository the credential may read, and `/dav/files/` is a
  plain-file area any WebDAV client can write to. Point `SCCACHE_WEBDAV_ENDPOINT` at
  `https://<registry>/dav/files/<dir>` and every runner's jobs share one compiler cache over
  the registry's existing TLS and credentials. In accounts mode, grant a writer
  `write:files/<dir>/*` and give other pipelines a key with `read:files/<dir>/*`: they get
  the hits without writing. Cached files expire with `vk-registry gc` like any other tag.
  WebDAV is on by default; set `webdav = false` in the server config to turn it off.

## [0.77.2] - 2026-09-25

### Fixed

- **Long state directories work under libkrun.** Compose services keep their sockets one
  directory below their environment. With a long home directory, as on WSL, `vk dev up`
  rejected services with "state directory … is 92 bytes long"; `vk run --state-dir` rejected
  long paths too. `vk exec` and `vk connect` can reach these sockets, but tools that connect
  by pathname cannot. Cloud Hypervisor still rejects paths too long for its sockets.
- **`service up` waits for the service to answer.** A `vk dev exec --service` straight after
  it no longer fails with "No such file or directory". A service that does not answer within
  the boot timeout fails the command with its console tail and is left running. A service
  that runs to completion and powers its guest off first counts as started.
- **`vk dev exec --service` and `vk dev shell --service` wait for a service that is still
  booting**, for instance right after `vk dev up`, instead of failing. A stopped service
  still fails at once, now saying how to start it.
- **Stopping a VM or compose service while it reboots powers it off** instead of killing it,
  immediately or after a minute's wait. For `vk run`, this requires virtkit's own init.
  If stopping a service requires killing it, the stop reports why.

## [0.77.1] - 2026-09-23

### Added

- **`vk dev shell --service NAME`** opens a login shell in a running compose service, as
  `vk dev exec --service` already runs a command in one.

### Changed

- **`vk dev gc` with no name removes this workspace's environment**, as `vk dev stop` stops
  it, instead of failing. It still previews what goes and asks first; `--yes` skips the prompt.
  Named and `--all-stale` runs are unchanged and need no config.

### Fixed

- With the state directory behind a symlink, such as a `~/.local/state` on another disk,
  `vk dev exec`, `shell`, `status`, `plan --diff` and a joining `vk dev up` no longer see a
  running dev environment as down, and a joining `up` no longer hangs on a finished boot.

## [0.77.0] - 2026-09-23

### Added

- **Dry-run the run-phase egress allowlist.** `[egress] dry_run = true` reports the flows
  the allowlist would block without blocking them, so an allowlist can be rolled out and
  watched first. A job can turn it on with `MICROVM_EGRESS_DRY_RUN` when the host sets no
  run-phase allowlist of its own. Pair it with `audit = true` to see both allowed and denied
  traffic.
- **CI jobs wait for disk space as well as memory.** Jobs running at once could fill the
  filesystem holding the runner's job dirs and fail every job on it. A job now waits to boot,
  saying so in its trace, until that filesystem has room for what it needed on recent runs
  alongside what the jobs already running there still need; a job with the filesystem to
  itself never waits for disk. **On by default**, with or without a memory budget. A job this
  host has no history of is expected to need **8 GiB**, or the whole filesystem if smaller, so
  a host whose job dirs sit on a small filesystem runs fewer jobs at once until each has run.
  `[executor.schedule] disk_admission = false` turns it off; `disk_default` sets that 8 GiB,
  and one set larger than the filesystem fails those jobs at once.
- **CI jobs report how much disk their job dir took.** A job's trace line on what it has used
  lately and `vk gitlab usage` now show the most its dir on the host has held.

### Changed

- CI egress-denied trace blocks now name the reporting stage, e.g.
  `egress blocked by the allowlist [after_script]:`, so refusals from a background
  process across stages no longer look like duplicate reports.

### Fixed

- **A CI job on a full disk fails with a message saying so**, naming the directory the job
  dirs are made in and what its filesystem ran out of (space, inodes or quota), instead of an
  unexplained "supervisor exited during boot (exit status: 101)".
- A CI job whose runner's job-dir filesystem fills while it runs is no longer torn down the
  first time its supervisor, network switch or port forwards have a line to log.
- A CI job whose `image:` pins a digest no longer shows that digest twice in the trace line
  naming the image it boots.

## [0.76.1] - 2026-09-21

### Fixed

- **SSH sessions set `SHELL`.** Scripts that read it, including editor bootstraps, no
  longer fall back to `sh` or warn that it is unset.
- **SSH sessions keep a command's stderr out of its stdout.** A command run over SSH
  without a terminal sent both streams to the client as one, so a tool speaking a binary
  protocol over the connection — Zed's remote server, for one — saw its own log lines
  mixed into the data it was reading and stopped responding. Each stream now arrives on
  its own, as it does with a stock SSH server, and plain text output is unchanged.
- A CI checkout seeded into guest RAM kept symlinks byte for byte. A link target holding
  `//` or `/./` was rewritten to its normalized form on the way in, so the job's tree started
  out with those links reported modified by git.

## [0.76.0] - 2026-09-21

### Added

- **A CI job's checkout is served from guest RAM.** With `[executor] checkout_overlay`, the
  whole checkout now starts in the job's memory instead of being fetched from the host one file
  at a time, so a build tool hashing its inputs, a scanner, or git reads the tree without the
  per-file cost that ran to about 20 s per pass over a 100k-file tree. The checkout counts
  against `checkout_overlay_size`, so size that for the repository; `[executor] checkout_tmpfs =
  false` goes back to reading files from the host on demand.
- `vk run --workdir-cache ephemeral` trades write durability for speed on a `--workdir`
  share whose files are the guest's alone during the run and are read only after the VM
  exits. Not for a workdir the host edits while the run is in flight.

### Changed

- CI jobs whose checkout is thrown away after the run are faster: write-heavy builds no
  longer wait on the host to durably store files that the job discards when it ends.

## [0.75.0] - 2026-09-21

### Added

- **`vk dev prune NAME` prunes an environment by name, host-wide.** It takes the name
  from `vk dev list` to reach environments in other, moved or deleted workspaces,
  which config-only pruning could not reach.

### Changed

- **Guest TCP connections through the shared network recover from loss selectively.**
  The gateway negotiates timestamps (RFC 7323) and selective acknowledgment
  (RFC 2018/6675) with guests, acknowledges data on arrival instead of on host
  reads, and reports the ranges it holds, so a sender retransmits only what is
  missing.
- **Guest downloads avoid unnecessary tiny TCP packets when timestamps are enabled.**

## [0.74.0] - 2026-09-20

### Added

- **`vk dev prune` reclaims an environment's local boot images without deleting its
  identity.** Select `--storage` to reset persistent data inside its state directory,
  or `--all` for both. It previews the paths and asks before deleting; `--dry-run`
  previews only and `--yes` confirms noninteractively. Stop the environment first.
- **`vk dev stop NAME` stops an environment by name, host-wide.** It takes the name
  `vk dev list` shows, so it reaches an environment in another workspace, or one whose
  workspace is gone — neither of which the config-only `vk dev stop` could stop before.

### Changed

- **Guest network links now support jumbo packets (MTU 65500).** Larger packets reduce
  per-packet overhead during bulk transfers. Both VM backends use the same MTU, with no
  configuration needed inside the guest.
- **Downloads can use the guest's jumbo link.** Downloads from external services can now
  reach guests in larger packets.
- **Jumbo networking uses receive memory more efficiently with libkrun.** Small packets
  no longer require a full jumbo-sized receive buffer.
- **Network reads can receive several packets at once with libkrun.** Invalid packet
  lengths and closed network streams now return errors instead of panicking or spinning.
- **The shared network handles packet bursts in batches.** Queued traffic is sent promptly
  without waiting for more packets to arrive.
- **Guest uploads use less CPU when sending small packets with libkrun.**
- **Guest downloads use less host CPU.**
- **Jobs with many short network connections use less host memory.**
- **Delivering queued network traffic to guests uses less host CPU.**

### Fixed

- **Guest downloads respect smaller network MTUs.** Guests configured with a smaller
  MTU no longer receive oversized TCP segments.
- **A guest upload arrives whole.** A guest that closed a connection the moment it had sent
  everything could leave the receiving end hundreds of kilobytes short, with no error on
  either side and no sign of it in the traffic figures. The switch now hands over every byte
  it acknowledged before it reports a transfer finished.
- **VM shutdown gives pending uploads up to five seconds to finish.** Runs and CI jobs
  wait for accepted guest uploads before stopping their shared network, reducing truncated
  transfers when the receiving end is slow.
- **Commands run correctly with `vk run --source docker` when the image has no
  `ENTRYPOINT`, instead of failing with exit code 127.**
- **Guest connections recover sooner from lost packets** once their response time has
  been measured, while still allowing busy guests time to answer before disconnecting.

## [0.73.3] - 2026-09-19

### Fixed

- **Improve bulk network transfers between guests and external services.**

## [0.73.2] - 2026-09-19

### Fixed

- **A build-cache transfer no longer fails on one dropped connection to the registry.**
  A pull or push request whose connection could not be made, timed out, or was cut short
  under the response (`pulling blob …: Operation timed out`) is now retried a few times,
  seconds apart, before it fails. A registry answer — not found, unauthorized — is still
  final at once, and a cache lookup that could not reach the registry is retried rather
  than read as a miss.
- **The registry handles larger bursts of connections from runners,** reducing connection
  delays when many jobs start together.

## [0.73.1] - 2026-09-18

### Fixed

- **Guests can again resolve names that only the host's VPN or Tailscale resolver knows.**
  Lookups now query the host's resolver first, with its public resolvers as fallbacks.
  Bypassing the host's resolver had caused VPN- or Tailscale-only names to return not found.

## [0.73.0] - 2026-09-17

### Added

- **`vk-registry` browse pages now show how much disk each repository uses.** A
  repository's page lists the stored size of every tag and a total for the repository.
- **An admin can now delete a tag from a `vk-registry` repository's browse page.** Deleting
  a tag removes it from the repository; the disk it used is freed later by `vk-registry gc`.

### Fixed

- **A guest's DNS lookups no longer fail when the host's resolver is slow or overloaded.**
  A dropped or delayed reply used to surface inside the guest as a failed lookup — enough to
  break a CI job that resolves many names at once, such as a `yarn` or `npm` install. Lookups
  are now retried and spread across every resolver the host has.
- **`vk-registry status` and `vk-registry gc` now name the `vk-registry` command in their
  output.** The standalone binary previously printed a cleanup hint for a `vk registry`
  command it does not provide.

### Changed

- The pinned guest kernel is bumped to 6.18.52.

## [0.72.0] - 2026-09-15

### Added

- **Every VM on a multi-socket host is now placed on one memory node.** A `vk run`
  session, each build stage guest, each compose service and each CI job boots on the node
  with the most room left that it fits on, its vCPUs pinned there and its memory kept on
  that node — spilling onto another node rather than failing when it runs short. A VM too
  large for any one node is spread evenly across them all, and VMs that start close together,
  such as a build's parallel stages, are balanced across the nodes rather than all landing on
  the same one. `[numa] mode` turns placement off or spreads every VM across all nodes;
  `vk run --numa off|auto|interleave|N` decides for one VM. Single-node hosts, which are
  most of them, are unaffected.

- **`vk list` and `vk dev list` show live host memory usage beside the VM's configured
  memory.** The detailed VM record adds `MEM USED`, and JSON output includes
  `mem_used_bytes` for scripts.

## [0.71.0] - 2026-09-14

### Changed

- **A CI job's checkout no longer costs a host round trip per file on every pass over the
  tree.** Behind the overlay the host tree cannot change while the job runs, so the guest now
  keeps every path, attribute, miss and directory listing it has read for the whole job instead
  of asking again every few seconds. Tools that walk the tree repeatedly — `git status`, a build's dependency
  check, a linter — pay for the walk once. The same is available to `vk run` and compose
  volumes shared read-only with the new `immutable` option (`:ro,immutable`,
  `:overlay,immutable`), for a tree the host will not touch while the VM runs. An immutable share
  reports no extended attributes, eliminating three quarters of the round trips on a first
  pass over a checkout and making that walk two to three times faster.

## [0.70.1] - 2026-09-14

### Fixed

- **A build stage that derives from another (`FROM <stage>`) no longer rebuilds its whole image
  the first time it is pushed to a shared cache, and completed stages are recorded again.** A
  freshly pushed stage could not be found in the cache, so anything built on it was rebuilt from
  scratch.

## [0.70.0] - 2026-09-13

### Changed

- **A VM's uploads are no longer paced by a 16 KiB window.** The switch let a VM send only that
  much before pausing for the far end, so a large upload advanced one batch per round trip. It
  now allows 64 KiB, the most TCP carries without window scaling.

### Fixed

- **A VM that stops reading for a few minutes no longer loses the connection.** A VM with no room
  left for incoming data was treated as a VM that had gone away, and its connection was reset. The
  switch now waits for the VM to make room, however long it takes, and picks the transfer back up.

- **A connection a VM leaves idle is no longer dropped out from under it.** A pooled or
  interactive connection — an open shell, a kept-alive HTTP connection — that sits quiet is now
  held for fifteen minutes before the switch reclaims it, well past any real idle.

- **A connection a VM closes now ends at the far end straight away.** The other side waited
  seconds for an end of transfer the VM had already sent — dead time for a server that reads
  until end of input.

- **A VM's upload is no longer cut short when the VM closes the connection.** Data the VM had sent
  and the switch had taken was thrown away as the connection ended, so the far end saw a truncated
  transfer — tens of megabytes of a large upload.

- **Data a VM sends together with its close is no longer lost.** The last bytes of an upload
  that travelled in the same packet as the end of transfer were dropped, and that packet went
  unanswered, so the VM kept resending it until it gave up.

- **A VM that closes only its sending side still gets the far end's answer.** The switch closed
  the connection in both directions as soon as the VM finished sending, so a server's reply to a
  request sent that way never arrived.

- **A VM sending faster than the far end accepts can no longer grow the switch's memory without
  bound.** Whatever a VM sent was buffered in the switch, however slowly the other end of the
  connection took it. A connection now buffers a fixed amount and makes the VM wait once it is
  full, the way a real network would.

- **A VM's upload no longer stalls when its packets reach the switch out of order.** Everything the
  VM had sent behind a missing packet was thrown away and had to be sent again, and the VM had to
  discover the loss from its own timer. The switch now keeps what arrived early, says at once what
  it is missing, and hands on the whole run once the gap closes.

- **`vk switch` no longer hangs on exit while a VM still has a connection open.** Tearing down a
  connection as the switch was stopping could wedge it, and the switch then never exited.

- **A connection the far end closes right after its last data now ends in the guest too.**
  The close was dropped when data was still on its way to the VM, so the application sat
  waiting for more of a transfer that was already complete.

- **A stalled download into a VM now recovers, or fails, on its own.** Lost traffic to a VM was
  only resent while the VM was talking back, so a transfer that stalled with the VM waiting for
  data stayed stalled. Whatever is missing is now resent on its own schedule, and the connection
  fails if it cannot be delivered.

- **A guest connection whose far end dies now fails quickly instead of hanging.** When the
  remote end of a connection a VM had open was reset or went away, the VM was told nothing
  and its application sat there until its own timeout — half an hour of a stalled CI job in
  the worst case. The connection now fails in the guest the way it would on a real network.

- **`vk atop` groups unnamed short-lived tasks into one `(exited, unnamed)` row.**
  This replaces blank rows that undercounted processor time for tasks that exited before
  they could be identified.

## [0.69.0] - 2026-09-13

### Added

- **DAX defaults to regular files of at least 1M** (`dax=inode`). Smaller files use the
  guest page cache as without DAX, avoiding mapping overhead that does not benefit small
  source files. `vk run --dax`, `x-virtkit.dax` and `[executor.vm] dax` accept
  `<size>:always` for the previous behaviour and `<size>:inode=<min>` to change the floor.

### Changed

- **Reading many small files from a read-only share is faster**, including `:overlay`
  volumes and the executor's host checkout. This removes a per-file host cost that could
  dominate file-heavy jobs on large trees.

### Fixed

- **A job's first git command no longer re-hashes the whole checkout.** The host writes the
  checkout as the user vk runs as and the guest sees it, through the share's id-map, as the
  job user; git took the owner mismatch on every index entry as a possible modification and
  re-read the entire tree over virtio-fs (13s and 6s of CPU per job on a 30k-file
  repository). The checkout's config now sets `core.checkStat = minimal`, so the guest's git
  compares mtime and size only.
- **A stalled network transfer inside a guest now fails fast instead of hanging for the rest
  of the job.** When the host was briefly overloaded a guest download could wedge and never
  recover — a `cargo` fetch stuck at 0 bytes was the usual symptom. It now errors out
  promptly and the application reconnects.
- **`host_checkout` jobs no longer stall on the guest's first git command**, such as
  `git status` or `git checkout`.

## [0.68.0] - 2026-09-11

### Changed

- **`vk registry status` separates disk usage from completed stages' uncompressed data.**
  Stage totals include builder stages and exclude intermediate instruction checkpoints and
  empty disk regions. Stages become identifiable as they are built or restored; existing
  caches without that information show an unknown total. The report also offers a cleanup
  preview, with simpler repository rows and no internal record counts.
- **The GitLab executor's host config moved under one `[executor]` table.** `[vm]`, `[guest]`,
  `[share]`, `[auth]` and `[schedule]` are now `[executor.vm]`, `[executor.guest]`,
  `[executor.share]`, `[executor.auth]` and `[executor.schedule]`; the former `[gitlab]` keys
  live directly under `[executor]`, where `dir` is now `tools_dir`. Nothing under `[executor]`
  is read by `vk run` or `vk build`. A config still carrying any old top-level key is refused
  at load, naming where it moved. Guest-stats recording (`[executor] atop`) is now on by
  default even without an `[executor]` table.
- **A CI job's guest is named `vk` by default, not `runner`.** Set `[executor.vm] hostname`
  to keep the old name.
- **`vk config` omits the `[executor]` section when nothing configures it.** A host that only
  runs `vk run`/`vk dev` was shown a page of GitLab-executor defaults; now the section is left
  out (with a one-line note) until the config sets an `[executor…]` key. `vk config --example`
  still shows every executor option.
- **Auto-managed persistent backings follow the run's durable state directory.** A
  `persist_root` root or `overlay,persist` upper is kept under the state dir when the run pins
  one — `vk dev`, or `vk run --state-dir` — at `<state-dir>/roots|overlays/`, so it lives out
  of the workspace and out of the guest's view. A run without a durable state dir (plain
  `vk run`, the GitLab executor) keeps them beside the compose file under `.virtkit/`, no longer
  nesting a second `.virtkit` when the compose file is itself `.virtkit/compose.yaml`. After
  upgrading, move an existing backing to the new location, or let the ones that reset when
  their image changes recreate from scratch.
- **`vk dev list` measures each environment's on-disk size by default.** The `ON DISK` column
  was blank unless you passed `--sizes`; it is now filled in, and `--no-sizes` skips the walk.
  The `--sizes` flag is removed — a script still passing it now errors.

### Removed

- **The `[services]` config section is gone.** Its `store_dir` stopped being consulted once
  CI service images moved to the job's image cache; a config that still sets it now fails to
  load — delete the section.

### Fixed

- **Ctrl-C and Ctrl-Z work while a `--detach` run (or a `vk dev` boot) is still building or
  booting.** Ctrl-Z did nothing before and Ctrl-C only forced the run down indirectly; now
  Ctrl-C ends it and Ctrl-Z suspends it like any foreground job. During the build a Ctrl-C
  takes the run and its helper processes down together; once the run is booting the guest it
  routes through the same graceful teardown as `vk stop`. Once the guest is up the terminal is
  freed and the VM keeps running in the background.
- **A build killed mid-step no longer leaves a directory behind in `$TMPDIR`.** Each build
  step's VM keeps its sockets and logs there; a build ended by Ctrl-C or a kill left that
  directory in place, and they accumulated. The next build removes any left by a build that
  is no longer running.
- **A guest's default user gets its passwd `HOME`, as `docker run` does.** A rootful guest's
  `HOME` is now `/root` rather than the inherited `/`, and a non-root image `USER` gets its home
  directory the same way. An `ENV HOME`, or a run's `HOME`, still wins — unless it is `/` or
  empty, which is indistinguishable from the kernel's inherited value and is replaced too.

## [0.67.0] - 2026-09-10

### Added

- **`vk dev code --reset-server` starts the guest's VS Code server over.** It stops the
  server, empties its data directory in the guest — installed server, extensions, machine
  settings, caches — and forgets the reconciliation, then opens the editor as usual;
  Remote-SSH installs the server again and `[dev.editor.vscode]` is applied afresh. The
  environment keeps running. `vk dev editor reset` does the same without opening an editor.

### Changed

- **`vk build` shares the host's CPUs out among the stages it runs at once.** Every stage
  guest used to get the host's full CPU count (capped at 16), so six stages building
  together on a 12-core host ran 72 vCPUs on 12 cores — costly, since idle vCPUs still make
  the host work, the more so under nested virtualization (WSL2, a VM host), and a build of
  many small stages ran measurably faster with fewer vCPUs each. Unset, `[build] cpus` now
  gives each stage the host's CPUs shared among the stages running at once, between 2 and 4:
  4 when it boots alone, 2 beside five others on a 12-CPU host. `# vk: cpus=` or
  `--stage-cpus` pins a stage that needs more, and a set `[build] cpus` still goes to every
  stage as-is. The build's opening line reports `cpus=2..4 (shared)` for the new default.

### Fixed

- **`vk build` resumes a rebuild from the newest cached step, not the first miss.** Under
  the default `--build-cache auto`, editing a step late in a stage used to re-run the whole
  stage from its base; a rebuild now restarts at the last unchanged step and re-runs only
  the tail after it, regardless of which earlier steps are cached. `--build-cache
  instructions` and `layers` are unaffected.
- **`scp`/`sftp` into a VM no longer fails after a complete copy.**
- **Copying files into a VM with bare `scp`/`sftp` now works** — including VS Code
  Remote-SSH installing its server on a guest without `wget`/`curl`. `vk run --ssh-client`
  now requires `scp` and `sftp` on the host alongside `ssh`.
- **A client that vanishes mid-session no longer leaves its shell, command, transfer or
  port forward running in the guest.** Such a session could once linger forever when the
  guest still had output to send; its shell or command is now hung up on as sshd does, and
  killed if it ignores that.
- **A terminal resize can no longer land on another session's terminal.** A resize that
  arrived after its shell had ended was applied to whatever had since taken its terminal's
  place.
- **`vk dev exec`, `shell`, `code`, `service up` and `task` no longer announce that the
  environment is already running.** That note is `vk dev up`'s answer; ahead of a command's
  own output it read like an error.
- **`vk dev code` installs extensions in BusyBox guests.** Probe `setsid -w`; when unavailable,
  install in the current session.

## [0.66.0] - 2026-09-08

### Added

- **`vk dev` forwards your SSH agent to a whitelist of keys and pre-configures matching
  hosts.** Name the identities under `[dev.ssh]` and the hosts they reach; git and ssh to
  those hosts then work in shell and Remote-SSH sessions alike. No private keys or `~/.ssh`
  enter the guest — only the agent socket is forwarded.

### Fixed

- **`vk service` keeps working after an internal service-manager error**, instead of failing
  every later command until the environment is restarted.
- **`vk service` says to restart the environment when its control plane is unresponsive**,
  instead of printing only a bare connection error.
- **`--ssh-host` writes the guest `~/.ssh/config` into the session user's home.** It went to
  root's home before, so with `--ssh-user` the stanzas never reached the user that ssh ran as.
- **A microVM's vsock control plane survives host memory pressure.** Under heavy swapping the
  VMM could drop a control connection's handshake, or permanently wedge a VM's vsock until it
  was restarted; both are hardened.
- **Writing in place to a read-only-mode file on a shared directory no longer fails with
  "Permission denied"** when a program holds the file open for writing. `git pull` into a
  worktree on a share hit this — it rewrites the header of its read-only temporary pack — and
  now succeeds.
- **`vk dev code` works the first time Windows VS Code bootstraps its CLI from WSL2**, instead
  of failing with a commit-hash parse error when `code --version` opens with a download line.
- **`vk dev code` no longer rejects a Windows VS Code from WSL2 over a "missing" Remote-SSH
  extension** that `code --list-extensions` cannot see from the WSL side even when it is
  installed; it warns that it cannot verify the extension and continues.

### Removed

- **`[dev.host] ssh-agent` is gone**, replaced by `[dev.ssh]`, which forwards a whitelisted
  agent rather than the whole one and writes a matching guest `~/.ssh/config`.

## [0.65.0] - 2026-09-08

### Added

- **`vk check` diagnoses a WSL2 host that cannot boot microVMs.** Where it used to report
  only that `/dev/kvm` was missing or inaccessible, it now says which part of a WSL2 setup is
  not in place — nested virtualization off on the Windows side, the KVM module not loaded, or
  the device not open to this user — and prints the steps that remain, including the
  `/etc/wsl.conf` boot command that keeps them across a `wsl --shutdown`.
  `vk check --fix` asks for confirmation, then applies the suggested repairs it can automate.

- **`vk dev code` opens the workspace in Windows VS Code from WSL2** over Remote-SSH.
- **`vk dev ssh-config --windows` prints the Windows SSH host block** that `vk dev code`
  writes, for a Windows client set up by hand, without writing anything.
- **`vk dev code` names the one Windows setting Remote-SSH needs** — the
  `remote.SSH.remotePlatform` entry — so it stops asking which platform the environment runs.

### Changed

- **`vk check` groups unconfigured features in one closing line.** Unconfigured
  `[docker]`, `[registry]` and `[share]` sections no longer get individual results.
  The networking line clarifies that the setting applies to CI job VMs, avoiding the
  implication that the host cannot provide guest networking.

### Fixed

- **A guest name lookup fails at once when the host's resolver does not answer**, instead of
  hanging until the guest gives up, and the switch log names the upstream and why it failed.

- **`vk dev shell` opens the user's own shell, not a bare `/bin/sh`.** It used to land in dash
  on most images — a `$` prompt with no history or arrow-key editing — because it could not
  see the shell configured for the user. It now uses that shell (bash where that is the
  user's), falling back to `/bin/sh` only when none is set.

## [0.64.1] - 2026-09-08

### Changed

- **A LAN that fails to come up now reports why.** Its underlying error is shown instead of
  only a timeout.

### Fixed

- **An ephemeral `vk dev task` VM boots whatever the workspace, environment and task are
  called.** Together those names could push the VM's socket paths past what a unix socket
  path holds, and the run died with "the switch did not bind …". State directory names are
  now fitted to that limit, and a host whose state directory base leaves no room for one is
  told to point `XDG_STATE_HOME` somewhere shorter.

- **Reject state directories too long for VM sockets before building the image.**
  `vk run --state-dir` reports paths exceeding the 90-byte directory limit for unix sockets,
  avoiding a VM startup failure after the build.

## [0.64.0] - 2026-09-07

### Added

- **`vk dev` runs a project's development environment from `.virtkit/config.toml`.** The
  tracked file names the source — a compose service, an image or a Dockerfile target — and
  the sizing (`cpus`, `mem`, `nested` for a guest that boots microVMs of its own), mounts,
  session environment, endpoints, hooks, editor settings and host integration that go with
  it; `.virtkit/local.toml` and `.virtkit/local.env` layer a machine's overrides,
  and every key in either file is checked, with its line. Named `[environments.<name>]`
  tables describe further environments with state of their own. `vk dev init` writes a first
  config from a `devcontainer.json`, a compose file, a Dockerfile or a stock image, headed by
  a `#:schema` line an editor completes and checks against (`vk dev schema` prints it).
  `vk dev plan [--explain|--diff]` says what the files resolve to on this host and how that
  differs from what is running, and `vk dev doctor` whether this host can run it, without
  doing any of it. `plan` redacts environment values and build arguments unless
  `--show-secrets`, and nothing a host supplies through `${localEnv:…}` is recorded or printed.

- **`up`, `shell`, `exec`, `code`, `ssh`, `status`, `logs`, `refresh` and `stop` are the core
  commands.** Each brings the environment up when it needs one, or joins a boot in progress; an
  environment counts as ready once its endpoints are published and its `create` and `start`
  hooks have succeeded. `freshness` — `ask`, `reuse`, `refresh` or `require-current`, or
  `--freshness` for one invocation — decides what to do with an environment booted from an
  older configuration; a change only new sessions pick up applies without a restart, and
  `status` and `plan --diff` name what each difference takes. `vk dev refresh` rebuilds beside
  the running environment and restarts into the result (`--dry-run` previews). Commands run
  as the config's user with its `exec-env`, exit status reproduced and diagnostics on stderr;
  SSH sessions, the editor's server included, see the same variables. Ctrl-C interrupts the
  command, not the environment.

- **`init`, `create` and `start` hooks run at fixed points.** `init` on the host before
  every attempt, `create` in the guest once per environment it is set up for — again after a
  refresh that rebuilt the image or a storage reset — and `start` on every fresh boot. A hook
  is a shell string, an argv list, a table with `run`, `dir`, `timeout` and `required`, or a
  group of named hooks run in turn; a required hook that fails leaves no record of success, so
  the next `up` runs it again.

- **Services, endpoints and durable data.** `vk dev service up|down|reboot|status` controls
  the environment's compose services from the host, and `vk dev build` fills the build cache
  ahead of a start. `[dev.endpoints.<name>]` with `address = "auto"` gets a loopback address
  of the environment's own — one block per environment, an octet per service, coordinated
  across environments and stable across restarts; `vk dev endpoints [--primary|--service NAME]
  [--json]` lists them and `vk dev open <name>` opens one. `vk dev storage list [--sizes]`
  names every `disk` volume, managed directory and editor store with its owner and backing;
  `vk dev storage reset <service>:<guest>[:overlay]` is the only thing that destroys any of
  it, and stops the owner first.

- **`vk dev code` reconciles the VS Code server** with `[dev.editor.vscode]` after Remote-SSH
  installs it. A detached operation applies extensions, settings and the project's
  `reconcile` command without blocking the editor. Follow it with `vk dev editor status [--json]`,
  `log` and `retry`. Insiders and the other channels work; `--editor` accepts a path.

- **`vk dev task <name> [-- args…]`** runs a project command under its `[dev.tasks.<name>]`
  policy: `reuse` a running environment, `require` one, `ephemeral` in a throwaway VM, or
  `reuse-or-ephemeral`. `env` adds variables; ephemeral tasks can use `checkout = "overlay"`
  to keep writes off the tree. `cached-only` loads the task's or project's build environment
  from the build cache, building the named `fallback` target on a miss.

- **`vk dev list [--sizes]` and `vk dev gc`** work from any directory and cover all environment
  state on the host, flagging deleted checkouts and leaked throwaway runs. `gc` previews
  removal and refuses environments that are running or booting.

- **`[dev.host] git-gui = true`** lets the guest open the host's `gitk` and `git gui` on the
  checkout. vk permits only these commands, checks every option against an allowlist of
  revision options, requires a directory inside the workspace and rebuilds the environment
  from the host account.

- **`vk toolchain` pins the team's release.** `lock` writes the release and each published
  artifact's checksum and URLs to `.virtkit/toolchain.lock`. `install` populates a verified
  per-version cache usable offline without changing the `vk` on PATH. `export` provides
  paths and checksums to scripts and image builds; `status` compares them with `this vk`.
  A host without virtkit bootstraps with
  `curl -fsSL https://github.com/virtkit-dev/virtkit/releases/latest/download/install.sh | sh`,
  which installs the release a checkout pins.

### Fixed

- **A signal-killed guest command now fails the run.** `vk run` and `vk dev up` reported a
  guest command killed by a signal as success; they now fail, as they already did for a
  non-zero exit.

- **A host without KVM is refused up front.** `vk run` and a job's preparation now stop
  with the `vk check` diagnosis — `/dev/kvm` missing, or not accessible — before pulling an
  image, instead of the VMM aborting during boot.

## [0.63.1] - 2026-09-07

### Fixed

- **GitLab jobs using a `dockerfile:` image boot again.** Since 0.48.0 every job whose
  `MICROVM_IMAGE` (or a service's image) was a `dockerfile:` build failed preparation
  with `image file missing`.

## [0.63.0] - 2026-09-06

### Added

- **Virtio-fs directory shares use the host page cache.** Guests no longer cache a shared
  tree once per VM, miss host-side content edits, or re-read files on reopening them.
  `vk run --dax`, a service's `x-virtkit.dax` and the executor's `[vm] dax` set the window
  size (8G per share by default) or turn it `off`. Each guest supports 64G of windows;
  further shares work without DAX. Requires the built-in VMM.

## [0.62.0] - 2026-09-06

### Added

- **Idle guests give their file cache back to the host.** A VM that read a few gigabytes used
  to hold that memory for good, duplicated in the host's page cache or, on a busy host, its
  swap. A guest that is not under memory pressure now returns the file cache it has stopped
  using and keeps what it is still re-reading — on an 8G dev VM holding 5G of cache, the VMM's
  host footprint fell from 7.7G to 1.3G. `vk run --reclaim`, a service's `x-virtkit.reclaim`
  and the executor's `[vm] reclaim` default to `auto` and also take `off`, or a size or share
  of RAM to keep cached.

## [0.61.0] - 2026-09-05

### Added

- Volume mode `:socket` forwards a host unix socket to the guest path for `-v` and compose
  `volumes:`. It is implied when the host path is a socket, and `,optional` skips an absent
  socket. Only bytes cross, so the guest never learns the host path, but it receives every
  capability the socket grants. A forwarded Docker socket is host-root-equivalent.
- Report guest OOM kills in build-stage completion output, CI traces, `vk run`, and
  `vk status`. Each report identifies the victims, their anonymous RSS, kill time, and the
  setting that raises the guest's memory limit. This explains memory-related signal 9 exits.
- `vk logs [DIR]` shows a VM's console log, distinguishing kernel, vk-agent and guest
  output. Filter by severity or source, read a compose sibling's console, or follow new
  lines live. Logs remain readable after the VM exits.
- Boot failure reports show agent and kernel problems before the last twenty console lines.
- `vk list PID` selects a VM by pid, the way `vk stop` does. A selector that matches nothing
  now names the pid or directory it looked for instead of saying only that nothing is
  running, and `vk list`, `vk stop` and `vk reboot` refuse an empty argument rather than
  taking it for every VM.

### Changed

- Guest-agent console output is now uncoloured
  `HH:MM:SS [LEVEL] message`, keeping `console.log` and service logs free of
  terminal escapes.
- Under libkrun, `--net` interfaces now come from the VMM instead of an in-guest relay.
  eth0 is available at kernel boot, so an `--init image` guest joins the LAN before its
  init runs. `VIRTKIT_VMM=cloud-hypervisor` is unchanged.
- A guest that runs its own DHCP client on eth0 now gets the address `vk` assigned it,
  instead of whatever the LAN's pool handed out first. Compose services and a guest's
  extra interfaces already behaved this way.
- `vk list PID|DIR` that names exactly one VM prints that VM's full record instead of a
  one-row table: every `--json` field as `KEY  value` lines, then each compose service with
  its state and addresses and each published port.
- `vk list --field` rejects multiple names in one flag and advises repeating the flag.
  Previously, they were treated as one path, printing `null`, an unknown-field error for
  a name containing a space, or nothing when no VM was running.
- `vk publish` and `vk publish ensure` take `--via` for the compose sibling that dials,
  named after the `via` key `vk publish list --json` reports for the publishers `ensure`
  keeps. `--service` goes on working as an alias and is not going away.
- `vk list --json` and `vk publish list --json` no longer put a `confirmed` flag on every
  published port, nor a `service` of `null`. A port whose publisher could not be checked
  carries `"unconfirmed": true`, and the compose sibling that dials is now named `via`,
  present only when there is one. A script reading `confirmed` or `service` must read
  `unconfirmed` or `via`; through `vk list --field`, either old name now reads `null`.
- `vk list`'s table is narrower by default: EXEC ADDRESS is gone, `$HOME` in PROJECT is
  written `~`, and SERVICES names three services and counts the rest (`db, redis, web, +4`).
  `vk list --wide` (`-w`) is the old table, and `--json` still reports every field.

## [0.60.0] - 2026-09-04

### Added

- `vk list --json` reports more about each VM: the VMM backend and its process id, the
  cpus and memory it booted with, whether nested virtualization is on, and its eth0 address
  on the `--net` LAN. A field is `null` when the VM was started by an older `vk`, or has no
  such thing (no `--net`).
- `vk list --json` reports the path of a VM's `--atop` recording as `atop_log` (`null`
  without `--atop`).
- `vk list --field FIELD` prints the named fields of each VM, one line per VM and
  tab-separated, bare, so a script can read `guest_ip` or `services.0.ip` without jq. With
  `--json`, the objects hold only those fields.
- `vk list` shows the ports `vk publish ensure` holds open on the host for each VM: a
  PUBLISHED column of `listen->to` mappings (`@service` when a compose sibling dials,
  `(unconfirmed)` when the publisher could not be checked), and a `published` array in
  `--json` with each publisher's name, addresses, service, pid and whether it was
  confirmed alive.

### Changed

- `vk list` shows a compose VM's running services in their own SERVICES column instead of
  appending them to its name as `app (+db, redis)`.
- A VM's project directory — shown in `vk list` and used by `vk list DIR`, `vk exec`,
  `vk stop` and `vk reboot` — now comes from `--workspace`, then `--workdir`, then the
  `vk run` launch directory, so a VM booted by a script from elsewhere lists under its
  checkout.
- Release artifacts are now built from a Nix-pinned toolchain instead of an Alpine image:
  every input behind a release is locked to content-addressed sources that stay
  rebuildable indefinitely, where Alpine's package archive let pinned versions vanish. The
  artifact hashes are re-baselined once as a result.
- Each release is now attested: the binaries are rebuilt from scratch in a virtkit microVM
  and must match the release build byte-for-byte before it is published.
- Rust toolchain upgraded to 1.98.1.
- The pinned guest kernel is bumped to 6.18.49.
- `vk list --json` now lists every declared compose service of a VM, each with its `state`
  (`running`/`stopped`) and LAN `ip`, instead of only the running ones; both are `null` when
  the VM cannot be queried or does not report the service. The text view still names only
  the running services.

## [0.51.0] - 2026-09-04

### Added

- In-guest reboot now brings the guest back on the same disks instead of ending the VM.
  `vk reboot` reboots a running VM through the guest (or power-cycles it with `--force`);
  `vk service reboot NAME` does the same for services. `vk run` re-runs its command after
  the guest returns.
- Stopping a VM now shuts down even a hung guest or one whose agent is unresponsive, via
  an ACPI power button, instead of cutting its power.
- Compose services can keep state across restarts. `x-virtkit: persist_root: true` makes a
  service's root filesystem persistent — it survives reboot, restart and `down`/`up`, and
  is rebuilt from the image only when the image changes. An `overlay` volume can likewise
  be made persistent with `overlay,persist[,size=SIZE]`: the host tree stays read-only
  underneath while the service's writes to it are kept on disk instead of in RAM, and are
  reset when the image or the host tree changes. Both work the same whether the service
  is the run's primary or a sibling; the state lives under `.virtkit/` next to the compose
  file (add it to `.gitignore`).

## [0.50.0] - 2026-09-03

### Fixed

- Compose services now shut down cleanly on `vk service down`, restart, and the end of a run.
  The guest has up to a minute to power off while systemd stops its units or a plain service
  handles SIGTERM. A `disk` volume retains its final writes and remounts with a clean
  filesystem.
- `vk run` now powers off its VM when its command ends or `vk stop` stops it if it has a
  writable `disk` volume or `--disk` image. Runs backed only by the throwaway root or shared
  host directories still end immediately, preserving one-shot exit speed.
- `vk stop` now shuts down every VM gracefully, matching Ctrl-C instead of terminating the
  run and its VMs immediately.
- New `disk` volumes use a journal, so they mount consistently without a filesystem check
  if the host process or machine stops unexpectedly. Existing volumes keep their format.
- A file bound into a VM on its own (a single-file volume) now receives the guest's writes
  as they happen, like a directory does. The guest used to buffer them, so a VM that was
  killed rather than powered off could lose the last writes to, say, a bound config file.

## [0.49.0] - 2026-09-02

### Changed

- `vk list` now shows only the compose services a VM is actually running, not every
  declared one — idle on-demand services drop out of both the NAME column and `--json`.

### Fixed

- Compose services configured with `x-virtkit: { kernel: image }` or `init: image` start
  again. Since 0.48.0, their space-efficient images were read as plain filesystems, so
  startup failed with `not an ext4 image (bad magic)`.

## [0.48.0] - 2026-09-02

### Added

- A guest can have more than one NIC. `x-virtkit: { nics: N }` on a compose service, or
  `vk run --nics N` for the primary VM, adds `eth1` upward alongside `eth0`, each with its
  own address on the shared LAN — enough to develop against an appliance that segregates
  services across interfaces. `eth0` keeps the default route and stays the address a
  service name resolves to; the extra interfaces are addressed but routeless. Up to 8 per
  guest, overridable for one run with `--service-nics NAME=N`. `vk check --feature nics`
  gates on it.

### Changed

- Images stored for a run occupy space in proportion to their contents instead of exposing
  the full filesystem size. `vk build --out` remains unchanged.
- New `disk` volumes store only the formatted filesystem at first and grow as the guest
  writes instead of consuming their full declared size up front. Raw volumes created by
  older vk versions remain compatible.

### Fixed

- A guest with networking now reports ready as soon as its agent listens instead of about
  5 s later. Every `vk run --net`, compose service and build-stage boot loses that wait,
  which on a cold build of many stages added up to minutes.
- Exporting a fully cached build stage is much faster: a 7 GiB dev-VM root image that took
  33 s is now bounded by disk write speed.
- `vk run --compose --primary` and `vk build --compose --out` no longer re-export a target
  whose image is already up to date: a dev VM restarted on unchanged sources boots in a few
  seconds instead of rewriting its 7 GiB root image first. An interrupted rebuild also never
  leaves a stale image looking up to date.
- Compose builds now build an identical stage once across services, even when unrelated
  build arguments differ. Later services reuse it, shown as `SHARED` in the build output.

## [0.47.0] - 2026-09-01

### Fixed

- A failed cache upload no longer lets later builds restore an image assembled from
  stale data.
- Concurrent stages built from the same parent no longer race with its cache upload and
  later restore an image that was never built.
- Forking a cache-restored stage no longer makes the first build after an edit spend over
  a minute in `flushing cache`; it now finishes in seconds.
- Exporting or cache-pushing a stage restored from the build cache no longer takes time
  proportional to the disk size: a warm export of an Alpine stage on a 32 GiB disk takes
  0.2s instead of 13s, and the file it writes is sparser.
- Committing a stage to the cache and exporting it now cost what the stage holds rather
  than what its disk could hold: once the guest has trimmed its filesystem, a stage holding
  30 MiB on a 32 GiB disk no longer walks 32 GiB.
- Cache publication after guest shutdown now carries only the shutdown's changes instead of
  rescanning the stage. A stage that wrote 800 MiB publishes in 0.3s instead of 14s.

## [0.46.0] - 2026-09-01

### Added

- `vk check --min-version 0.45` exits non-zero when this `vk` is older, letting scripts
  gate on a release rather than a feature name. It accepts a `v` prefix and an omitted
  patch field (`v0.45`, `0.45`); a `vk` too old to recognize the flag rejects it. Used
  alone, it skips config and all other checks; with `--feature`, it checks both.
- Compose files can use `${VK_WORKSPACE}`, `${VK_STATE_DIR}`, `${VK_SELF}` (the running
  `vk`), `${VK_UID}` and `${VK_GID}` without a generated `.env`. These reserved values
  come from the local `vk run` or `vk build`; environment and `.env` definitions are
  rejected, and CI job compose files cannot access them.
- `vk run --workspace DIR` and `vk build --workspace` / `--state-dir` with `--compose`
  select the workspace and state directory. Runs need not start in the project directory,
  and prebuilds resolve the same paths as the boot they prepare.
- Compose services can load environment variables from `env_file:` using a path, list,
  or optional `{path, required: false}` entry. Later files override earlier ones, and
  `environment:` takes precedence, so projects need not duplicate file-based settings.
- `vk stop` accepts the pid `vk list` prints or a launch directory, so a VM can be
  selected directly when several share a launch directory or the caller is elsewhere.
  An argument that is only digits is read as a pid, so a directory named that way now
  needs a `./` in front of it.
- An optional bind mount such as `${HOME}/.gitconfig:/root/.gitconfig:ro,optional`
  (also supported by `vk run -v`) is skipped when its source does not exist. Sources vk
  cannot examine and dangling symlinks still fail the boot.
- `vk run --ssh-client` creates a ready-to-use key, `ssh-config`, and `ssh` shim in the
  run's state directory. Connect with `vk ssh <state-dir>`, with
  `ssh -F <state-dir>/ssh-config <alias>`, or by putting
  `<state-dir>/bin` first on PATH for a program that spawns bare `ssh` (VS Code's
  Remote-SSH, Emacs's TRAMP); `vk ssh-config <state-dir>` prints the stanza. `--ssh-alias`
  names the host, and a state directory the guest could write is refused.
- `vk publish ensure <state-dir> --name web --listen … --to …` keeps a port published
  without an open terminal and returns once the address is bound. Repeating the command is
  a no-op; `vk publish list` and `vk publish stop` inspect and end publishers, which also
  stop with their VM. Conflicting names are refused, while an address already in use exits
  4 so callers can try another.

### Fixed

- Resizing a terminal or multiplexer pane no longer joins build steps, output, and
  timing rows into one line during reflow.
- Starting an agent no longer changes the process-wide umask while making its control socket
  private, so files created concurrently keep their intended permissions. An overlong control
  socket path is rejected before publishing an endpoint clients cannot reach through that
  path. Its parent must permit creating a directory; a shared non-sticky parent may retain an
  empty private directory.
- A `vk-registry` `admin_socket` can now use the full Unix-socket path length instead of
  reserving space for staging. Its parent must permit creating a directory; a shared
  non-sticky parent may retain an empty private directory.
- `vk run` now rejects an unshareable `--workdir`, `--volume`, or compose `volumes:` host
  path before boot and identifies the path, instead of mounting a share that fails every
  guest access. Missing paths, directory symlinks, and paths that are neither files nor
  directories are rejected; `disk` backing files are still created on first use.
- `vk run` now applies `[build] cache_registry` and its credentials to Dockerfile and
  compose-service builds, so they restore from the same cache as `vk build`.
  `--cache-registry` still takes precedence, and `cache_registry = "none"` disables caching.

### Changed

- `vk list` names Dockerfile boots by the built file, such as
  `.devcontainer/Dockerfile`, and appends a named target stage. Previously,
  every default-target build appeared as `-f (last stage)`.
- A build now gets out of the way of whatever else the machine is doing. Its stage VMs, the
  helpers serving them, and the stage work `vk` itself does run at a lower CPU priority
  (`nice` +10) and in the lowest ordinary I/O class, so a build in the background no longer
  costs the desktop its responsiveness. `[build] nice` tunes the CPU part — `0` leaves it
  alone — and `[build] ionice` the I/O part, which only bites where the host's block
  scheduler honours a priority (BFQ, mq-deadline); `nice = 0` with `ionice = "none"` is the
  old behaviour exactly. A `vk run` guest and a CI job's VM stay at full priority.
- A `--ssh` run reports ready only after its SSH server accepts connections, so clients can
  connect as soon as `vk run --detach` returns. If SSH never starts, the boot fails with the
  guest's console log instead of leaving an unreachable VM.

## [0.45.0] - 2026-08-30

### Added

- A host configured against a vk-registry now pulls job images through it by default. A
  reference no `[docker]` routing claims is looked up on that registry under the
  registry it comes from — `alpine:3` as `<vk-registry>/docker.io/library/alpine:3`,
  `ghcr.io/o/i` as `<vk-registry>/ghcr.io/o/i` — so a fleet pulls each layer over the
  WAN once and every later runner reads it over the LAN.
- `[docker]` and `[docker.mirror]` accept a `token_file`, so a job image can be pulled
  through a registry gated by a bearer token — a `vk-registry` in `mode = "accounts"`,
  whose API keys are exactly that and which has no shared password to configure instead.
  It supersedes `username`/`password_file` when both are set, as `[registry] token_file`
  does, and `vk check` reports a token file that is unreadable or empty rather than
  leaving it to fail the first pull.
- An admin can give a repository a one-line caption on its page, saying what it
  holds. Everyone who can read the repository sees it, and emptying the box
  removes it. Repositories `vk` recognizes, such as its build cache, still
  describe themselves when no caption is set.

- A Dockerfile stage can size its own build guest: `# vk: mem=8G cpus=16` above its
  `FROM` gives that stage a bigger (or smaller) guest than `[build] mem` / `[build]
  cpus` gives the rest, so a build no longer has to size every stage for its heaviest
  one. It rides a comment, so the file still builds with `docker build`, and the size
  never enters a cache key — tuning a stage throws no cache away.
  `--stage-mem NAME=SIZE` and `--stage-cpus NAME=N` provide per-run overrides.
  A stage asking for more than the host can give one stage is held to what fits and
  warned about, so a later out-of-memory kill inside that guest can be read back to the
  size it did not get.

- Builds now report each stage's peak guest memory as the stage finishes and in the final
  timing breakdown, to size `# vk: mem=` hints against.

### Changed

- A parallel build now waits for the host to have room for a stage's guest before
  booting it, instead of committing whatever `[build] jobs` allows and leaving the OOM
  killer to pick which stage dies. A build narrows while a job VM, a desktop or a second
  build holds the host and widens again when they let go; stages waiting are started
  oldest first. Set `[build] no_mem_gate` to retain jobs-only admission.
- A build with no `[build] jobs` set now derives how many stages it runs at once from
  the memory the host *has* rather than the memory free at the moment it starts, so
  the same build runs the same width whatever else was open when it began. With stages
  sized individually it is how many of them fit, smallest first, rather than a division
  by one size — and never more stages than the build has to run.
- A registry no longer holds a whole layer in memory while serving it, so concurrent
  pulls of large images stop risking the host's memory.
- A registry now stores a relayed blob compressed whenever that makes it smaller,
  instead of always keeping it at the size it arrived at. Image configs,
  attestations and uncompressed `tar` layers stop costing full size in a cache
  that keeps them for a fleet. Pulls return the same bytes as before.
- `vk-registry status` and `vk-registry gc` take `--root`/`--config` from
  `VK_REGISTRY_ROOT`/`VK_REGISTRY_CONFIG` when the flag is not given, so one exported
  variable now points every store command at the served registry rather than at the
  shared per-user store — which, on a host that also runs `vk`, is `vk`'s own. Two
  consequences on a host where one of these is already exported: an inherited
  `VK_REGISTRY_ROOT` outranks the `root` in a `--config` typed by hand, and a
  `VK_REGISTRY_CONFIG` pointing at a file that cannot be read is now an error instead of
  being ignored. `gc` names the selected store before sweeping it.
- The API-key form at `/settings/keys` no longer offers a **write** scope to a
  session that cannot create one. Such a session used to pick it, submit, and get
  the form back cleared with a refusal; it now sees `read` alone, with a line
  saying who can create a write-scoped key.

### Fixed

- `vk publish --to tcp://<name>:<port>` reaches a target that listens on only one of
  the name's addresses. Only the first address the name resolved to was dialed, so a
  service bound to IPv4 on a host that also has an IPv6 address — `localhost` on any
  dual-stack machine — was never reached; every address now gets a turn, each under a
  10s connect timeout rather than the OS's minutes-long SYN retry schedule.
- `vk exec` without `--tty` ends when the command it ran ends, the way it already does
  with one. A command that left behind a process still holding its output — a daemon, or
  a background job it never waited for — never gave back an exit code, and the session
  stayed open for as long as that process lived.
- `vk exec --tty` ends when the command it ran ends. A command that left behind a
  process still holding the terminal — a daemon, or anything that survives the hangup
  sent when the shell exits — kept the session open, so exiting the shell gave back no
  prompt and the terminal answered nothing but echoed keystrokes, until the `vk` process
  was killed from elsewhere.
- `vk check` judges a `[registry]` credential the way a pull does. It now reports a
  `token_file` that is unreadable or empty, which used to pass and then fail the
  first request, and stops reporting a `password_file` that a `token_file`
  supersedes and nothing reads.
- The credential proxy that lends a job the runner's registry login now sends a
  bearer token when `[registry]` is configured with one. It only ever knew about
  the Basic pair, so a job proxied to a registry gated by an API key was handed no
  credential at all and got a 401.
- `vk build`'s live progress dashboard survives a terminal resize. Resizing the
  window mid-build used to make the pinned block walk up the screen and overwrite
  the build log above it, and left its separator rule at the old width.
- `vk build` reports progress on a terminal that sets no `TERM`. Such a build
  printed nothing at all — no dashboard, and no per-step log either.
- A `vkr_…` API key now works with ordinary OCI clients against a registry in `mode =
  "accounts"`. The key is accepted as a plain password, so `docker login <registry>`
  (any username, the key as the password), `oras -u` and `[build]
  cache_username`/`cache_password_file` all authenticate; before, such a client was
  turned away whatever key it was given. Browser sign-in is unchanged.
- The build cache's page in a registry's browser names the command that actually
  sweeps that registry, and says what a tag there is in one line. It told the
  reader to run `vk registry gc`, which reclaims a store on whichever host it is
  typed on rather than the server's.

## [0.44.0] - 2026-08-27

### Changed

- **Breaking:** the accounts database moved to redb's v3 file format. A file
  created by 0.43.0 is refused (`Manual upgrade required. Expected file format
  version 3, but file is version 2`) rather than converted: delete
  `<root>/accounts/accounts.db`, start `serve` once in `mode = "accounts"` to
  recreate it, then re-grant admin and re-issue API keys. Sessions do not
  survive either, so everyone signs in again.

- `vk-registry accounts` no longer hides where its store comes from.
  `--config`, `--root`, `--accounts-db` and `--admin-socket` are listed by
  `vk-registry accounts --help` instead of only inside each subcommand's own
  help, and they work on either side of the subcommand name, so
  `accounts --config FILE list-users` and `accounts list-users --config FILE`
  both do the same thing. `--config`, `--root` and `--admin-socket` can also be
  set once as `VK_REGISTRY_CONFIG`, `VK_REGISTRY_ROOT` or
  `VK_REGISTRY_ADMIN_SOCKET`, so an `accounts` command need not name the store
  every time — a machine usually serves one registry from one config file.
  Only `accounts` reads them; `serve`, `status`, `gc` and `install-service`
  still take their `--root`/`--config` on the command line. `--accounts-db`
  has no variable, and now overrides `--root`/`--config` instead of refusing
  to sit beside them.

## [0.43.0] - 2026-08-27

### Added

- `vk-registry` can be configured with `mode = "accounts"` to authenticate each
  request as a particular person, or as a named, scoped, revocable API key,
  instead of as whoever holds the one shared secret. Accounts live in an
  owner-only directory under the store (`accounts_db` to put the file
  elsewhere); the file holds no password and no usable copy of any key or
  session.

- People sign in to a registry in accounts mode through the same identity
  provider they use everywhere else: point `[oidc]` at it and `vk-registry` runs
  the sign-in itself, so nobody is handed a shared token to keep. There is no
  separate account to create — the first sign-in makes one.

- A registry in accounts mode has pages to look at: what it holds, each
  repository's tags, and what one image is made of, with links to download the
  parts. A tag that is a content key rather than a name someone chose says what
  kind of entry it is, and the build cache's own repository says so once — so
  its listing reads as something other than a wall of hashes. Read-only, and only for a signed-in person or a machine holding an API
  key — a registry left on the older shared-secret setting does not serve them
  at all.

- An API key now reaches only the repositories it was given. Each key names what
  it may do and where — read or write, one repository, or everything under a
  prefix — and a request outside that is refused, over the registry API and on
  the pages alike; the pages simply do not show what a key cannot reach. People
  create and revoke their own keys from a page in the registry. What a person may
  do stays deliberately coarse for now: anyone the identity provider will sign in
  can read every repository, and pushing needs an administrator — who is also the
  only one who can hand out a key that writes.

- A file can be put into a registry from a browser: sign in, name a
  repository and a tag, choose a file. It goes into the same store
  everything else does, so it can be fetched back through the registry's
  normal interface, and a file the registry already holds costs no extra
  space however many names it is given. Up to just under 64 MiB, and uploading needs
  an administrator, as pushing does.

- A registry in accounts mode can be administered from the command line, on
  the machine that holds it: see who has signed in, make someone an
  administrator or stop them being one, sign somebody out of every session
  they have open, and list, create or revoke API keys. Signing out is what
  taking an administrator's rights away needs beside it — a browser already
  signed in otherwise keeps working until its session runs out on its own.
  This is how the first administrator is appointed, since there is
  deliberately no way to do it over the network. It works with the registry
  running — it asks the server, over a private socket on that machine that
  nothing off the machine can reach — and with it stopped, so appointing an
  administrator or pulling a key costs no downtime. A key created this way
  can be left attached to nobody, which is what CI wants: a key tied to a
  person keeps working with whatever it was given even after that person's
  own access is taken away, so naming an owner buys nothing and misleads
  anyone auditing later. Such a key can only be revoked from this same
  command line, which is why that command line no longer needs the registry
  down.

- The private channel that command line uses is named when the registry
  starts, and nothing on the machine can reach it but the account the registry
  runs as and root. `admin_socket` puts it somewhere else, and
  `admin_socket = false` binds none — the command line then needs the registry
  stopped, as it once always did.

### Changed

- `vk-registry serve --help` now documents the `--config` file: every key it
  accepts and what each one does, plus two complete examples to copy — one with
  a shared secret, one with accounts and sign-in through an identity provider.

- The build cache is legible from the outside now. Its repository is called
  `build-cache` rather than `dfcache`, and its tags say what they are: an
  instruction snapshot is `snap-<hash>` and a base image's filesystem is
  `base-<hash>`, where before a snapshot was a bare hash and only base entries
  were prefixed. `vk docker-hash` prints the new form, and so does
  `$DOCKER_STAGE_HASH` inside a build. This is a cache-format change, so the
  first build after upgrading is a cold one; nothing looks at the old `dfcache`
  repository again and `gc` frees everything it held, though the emptied entry
  stays in the listings until you delete it from the store.

- `vk-registry` now refuses to start on a config file it does not fully
  understand — a setting it does not recognise, at the top level or inside an
  `[[upstream]]`, and an authentication setting the chosen mode would ignore.
  Any of them used to be dropped in silence, which for a misspelt `mode` meant
  serving with the authentication the file was written to replace. `serve`,
  `status`, `gc` and `install-service` all read the file, so all four report
  the bad setting.

### Fixed

- `vk-registry` no longer drops a connection when a request's query string or form
  body has a `%` in front of a non-ASCII character. Signing out from a page with
  such a body was enough to trigger it.

- **Breaking.** In a registry with accounts, an API key limited to certain
  repositories can no longer read the others' content — before, it could, once it
  learned the right identifier. A key is now served only what its own
  repositories hold, or what it could have fetched from another repository it may
  read anyway, so sharing identical content between repositories still costs
  nothing. Registries on the older shared-secret setting keep serving every
  repository to every client, as they did.

  Two things to do. An existing store's layers are not reachable under the new
  rules — a tag still resolves, but pulling what it points at fails — so start
  from an empty store, or push into it again. And a push that names content the
  registry does not hold is now refused, so it has to send its pieces first.

- A repository name may no longer have `blobs`, `tags` or `manifests` as one of
  its path components; such a name is indistinguishable from how the store lays
  itself out on disk, and content pushed under one could be collected as
  unreferenced. Rename before upgrading if you have one.

- `vk-registry` now refuses a manifest larger than 4 MiB, or one referencing more
  than 4096 distinct pieces of content. Both are far above any real image, and
  both apply however the registry authenticates.

- `vk registry status` and `vk-registry status` report how many pieces of content
  each repository holds, and `gc` says how many of those records it dropped.

- `vk-registry` now checks that a pushed layer or manifest really is the content
  its digest names, and refuses the push when it is not. A client can no longer
  claim a piece of content it did not send.

- An upload to `vk-registry` now stays in the repository it was started in, so it
  cannot be finished somewhere the client was not allowed to start one.

- `vk-registry` no longer echoes back an arbitrary content type for a stored
  manifest. It serves one of the four standard manifest types, whatever a client
  or an upstream labelled it, so nobody who can push to a registry can get the
  browser to treat stored bytes as a page from it.

- `vk push` no longer fails when the registry turns out not to hold a piece of
  content the push skipped uploading — it re-sends the image rather than giving
  up. This could happen when housekeeping ran on the registry mid-push.

- `vk registry gc` and `vk-registry gc` no longer delete images that are still in
  use when part of the store is not readable, or holds something they did not
  write. They now name the offending path and stop, having deleted nothing; the
  fix is to remove that path from the store and run the gc again. Repository
  names are capped at 16 `/`-separated parts, far past any real name.

## [0.42.0] - 2026-08-25

### Fixed

- `vk build --debug` now checks the filesystem of the cached stages a build
  actually loads. It used to check a separate copy unpacked just for the
  check, so a fault in the form a normal build loads went unnoticed.

- A `vk build` could have the files it was working on deleted by another `vk`
  starting up beside it, or refuse to start because it picked the same working
  directory as one already running — most often when the build runs inside a
  container writing to a shared output directory. Concurrent builds now keep
  out of each other's way there whether or not they can see each other.

- **A `vk build` stage could lose bytes the guest had already written.** Two
  writes landing close together in the same region of a stage's disk could
  race, and one of them was dropped — a file the guest wrote whole came back
  with a hole in the middle of it. The same could happen between a write and the
  zeroing of a neighbouring range of the disk. It surfaced later and at random:
  an unreadable file in the built image, a stage that would not boot, a kernel or
  module the next stage could not load. Stages cached by an affected `vk` may
  hold what it lost, so they are no longer used: the first build after upgrading
  rebuilds them once.

- **A `vk build` stage built on top of a cached one could come out corrupted.** A
  stage restored from the build cache was read back correctly, but a stage built on
  top of that restored stage saw the parts it had not rewritten itself as garbage or
  zeroes — filesystem errors and unreadable files in the built image, or a stage with
  no filesystem at all. Stages cached by an affected `vk` may hold corrupted content,
  so they are no longer used: the first build after upgrading rebuilds them once, no
  manual cache wipe needed.

- A CI job step that failed part-way through could leave the command it was
  running alive inside the guest, still holding the connection open. A step
  now always closes off the guest's input on its way out, however it ends.

- A cached build stage could be removed by `vk gc` while a job that had
  already resolved it — a later service build, or a service already running
  from it — was still using it, failing the job. It now stays in place for as
  long as the job is using it.

## [0.41.0] - 2026-08-22

### Added

- A build stage that fails once now stays failed for the rest of the CI
  pipeline: other jobs/retries needing the same content-key fail fast instead
  of repeating the same build.

### Changed

- `vk build` output now gets an ext4 journal by default, since it often
  outlives the build (e.g. reattached via `vk run --disk`) and a journal-less
  image can't recover from an unclean shutdown. The opt-out flag is renamed
  from `--journal` to `--no-journal` (`[build] journal` to `[build] no_journal`).

- **`vk build` restores cached stage images lazily instead of decompressing them
  upfront.** A cached base or instruction snapshot now decompresses only the
  parts a stage's steps actually read, so builds with many cached intermediate
  stages spend far less time on "restoring cached image."

- The instruction cache is now versioned: upgrading to a `vk` whose cache format
  or semantics changed treats every entry from an older version as a miss
  instead of restoring it, so a cache-affecting fix takes effect immediately.
  No manual cache wipe needed — the next build on each cache-key just rebuilds
  once, and the orphaned old entries are reclaimed by the existing idle GC.

### Fixed

- A `build:` unit's or docker-tier pull's `.tmp` scratch dir could leak
  forever when it failed — nothing removed it, and idle GC never reclaimed
  it either. A failed build/pull now cleans up its own scratch; `vk gc`
  (and every later build/pull) also sweeps any `.tmp` orphan left over from
  an older, hard-killed one.

- **A build stage's cache could be corrupted by a concurrent build of the
  same instruction.** A cache push could resolve its unchanged parent bytes
  through a shared, mutable reference that a racing build had since
  overwritten, silently splicing that other build's content in. A push now
  only ever reuses bytes from the exact parent it started from.

## [0.40.0] - 2026-08-21

### Changed

- **Guest disk reads and writes to the same image now run concurrently instead of
  queuing one at a time.** A batch of up to 8 in-flight virtio-blk requests dispatches
  across threads rather than serializing each one's full device latency, so a
  disk-backed image no longer pays every request's latency back-to-back.

### Fixed

- **A restarted compose sibling became unreachable by its peers.** Its own reboot
  deleted the network switch's routing socket to it along with its own stale
  control sockets, and the switch never redials a path a sibling's restart erased.

- **A guest disk write that failed partway through could silently corrupt later,
  unrelated reads.** A qcow2 write that allocated a new cluster but then failed to
  write into it left that cluster looking like valid, allocated storage holding
  whatever bytes happened to already be there — invisible to the guest until a
  later read or checkpoint exposed it as unrelated corruption. Suspected root
  cause of a corruption incident on a `vk build` guest.

## [0.39.0] - 2026-08-20

### Added

- **`vk publish` exposes a port on a guest's network to the host.** Accepts connections
  and relays each one, over the same control channel `vk exec`/`vk status` already
  use, to an address the target guest can reach — a compose sibling's own hostname
  included, resolved by that guest's own DNS. Works against whatever the VM is
  already running.

- **`vk check --feature publish` asks a `vk` whether it can run `vk publish`.**

### Fixed

- **A compose sibling started again after `vk service down`.** Its previous boot's
  vsock control-socket files were left behind, so the next `vk service up` failed to
  bind them — the guest itself booted fine, but `vk` never saw it come up, reporting
  the service stopped indefinitely.

- **Cached build stages restore concurrently instead of one at a time.** Build concurrency
  is sized from host memory to bound concurrent guest builds, but that same cap also
  throttled already-cached stages — serializing cheap cache restores to it and delaying the
  real, memory-heavy builds queued up behind them.

## [0.38.0] - 2026-08-20

### Added

- **Persistent volumes with full POSIX ownership.** A `host:guest:disk` volume (compose or
  `vk run -v`) is a whole ext4 filesystem in a host file, attached as a real block device
  instead of shared over virtiofs — so the guest gets full POSIX semantics (arbitrary `chown`,
  device nodes, sockets) that virtiofs's host-side ownership mapping does not allow, and the
  content survives across boots. The backing file is created and formatted the first time it
  is used (sparse; `size=` sets its capacity, default 64 GiB) and reused as-is afterwards.

### Fixed

- **An env-file value's quotes are stripped like docker compose's, not kept like docker's.**
  `--env-file` (`vk run`) and the compose `.env` both took a value fully raw, so a `.env`
  written for both paths — e.g. `TASK_TEMP_DIR='/workdir/.task/builder_$BUILDER_TAG'`, deferring
  `$VAR` expansion to a guest-side consumer — landed quote-wrapped and no longer absolute under
  `vk`, though compose's own `env_file:` already strips a matching pair. Both now strip one
  matching leading/trailing `'`/`"` pair the same way; a bare `--env` flag is untouched since the
  shell already de-quoted it.
- **A compose service's overlay volume now overlays.** Declaring `:overlay` on a
  compose sibling service's volume silently mounted it as a plain virtiofs
  share instead — only the primary's own volumes got the tmpfs-backed overlay.
- **A compose sibling's single-file volume bind now lands as a file.** A
  `host:guest` bind whose host side is a regular file mounted the share
  directly at `guest` for a sibling unit, turning it into a directory instead
  of the bound file — only the primary's own single-file binds got the hidden
  mount + symlink that makes the guest path a real file.

## [0.37.0] - 2026-08-19

### Added

- **A compose group whose primary is a full VM.** A primary that hands PID 1 to the image
  itself — `--init image` / `--init entrypoint`, or the matching `x-virtkit: { init: … }`
  marker — came up with no `/run/vk/services`, so nothing inside a systemd guest could read
  a sibling service's state or start and stop one, and asking for the pair on the command
  line was refused outright. Both now work: the control files are there, they outlive the
  handoff to the image's own init, and a full-VM primary drives its siblings with the same
  plain shell writes as any other primary.

### Changed

- **An image's entrypoint booted as PID 1 runs as the image's `USER`.** `--init entrypoint` ran
  it as root while the same image booted as a compose service ran it as its declared user; one
  image now comes up as the same user either way. An entrypoint that goes on to exec an init
  still needs root — declare `user: root` to keep it — and an image whose passwd has no entry for
  the USER, or no `setpriv` that can make the drop (busybox's takes neither `--reuid` nor
  `--regid`), says so and stays root rather than failing from PID 1. Note that a dropped
  entrypoint spends the fallback to the image's init: PID 1 is `setpriv` by then, so an
  entrypoint it cannot start is terminal.

- **A command run against a guest booted from the image itself runs as the image's `USER`.**
  Reading the USER for the entrypoint axis also gives a pulled image's `-- <command>` and its
  ssh sessions the same user a converted image's already had, so a guest that boots the image's
  own kernel or init (`--kernel image`, `--init image`, `--init entrypoint`) no longer runs it
  as root where the default path would not.

- **A guest's `/run` looks like a real system's.** It is root-owned and no longer
  world-writable, and can no longer grow to half the VM's memory. A process running as a
  non-root user that wrote a socket or pid file straight into `/run` — rather than into its
  own directory there, which still works — now needs that directory, as it would on any
  distribution.

### Fixed

- **A service built from a Dockerfile waits for its ports.** `EXPOSE` was recorded nowhere, so a
  compose or CI service built from a Dockerfile counted as ready the moment its guest booted, and
  a job could connect before it was listening — while the same image pulled from a registry
  waited for the ports its config declares. A built image now carries the ports its Dockerfile
  exposes, inherited from its base image and added to by each stage's own `EXPOSE`. A Dockerfile
  exposing a port its service never listens on therefore never reports ready: a CI job fails to
  prepare after `[vm] boot_timeout_secs`, and locally the service stays unreachable to `vk exec
  --service` — exactly as a pulled image declaring the same already did. A service image already
  built keeps the old behaviour until something makes it rebuild.

- **A compose primary that is not root can drive its siblings.** `/run/vk/services/<svc>/ctl`
  was root's, so a primary running as the image's `USER` — which is now what `--init entrypoint`
  boots as, and what a served command runs as — got `permission denied` writing `start`/`stop`
  and could not control the group it was brought up with. The control nodes belong to the run's
  own user now; `ctl` stays write-only to it, and the states and logs stay readable by everyone
  in the guest.

- **A VM that hands PID 1 to the image comes up on the network.** With `--net`, such a guest
  reached its own init or entrypoint with `eth0` unaddressed, so an appliance that configures
  itself from the running interface had nothing to read and failed outright. The address the
  run assigned is now in place before the image takes over; an image that runs its own DHCP
  client later still lands on it.

- **A VM that hands PID 1 to the image comes up with a name.** Such a guest booted nameless:
  an entrypoint that prepares the machine read the kernel's `(none)` where it expected the
  guest's name, and a declared `hostname:` never reached it at all. The name — and the
  matching self-entry in `/etc/hosts` — is now in place before the image takes over; an
  image that ships its own `/etc/hostname` still wins.

- **A build's base image is resolved once per invocation.** Every calculation of where a build
  lands — addressing a service, building it, answering `vk list --stale` — asked the registry
  again for the base image's digest: several anonymous requests, against the registries that
  rate-limit exactly those. And because a lookup that failed was not treated like one that
  answered, a single timeout could leave two calculations disagreeing about where a build
  belonged — after which that service was rebuilt from scratch on every start and reported
  stale for good, however untouched its sources. One lookup per base now, and every
  calculation agrees on it.

- **A CI service built from the repo boots that build's image, with its own settings.** A
  compose service the job builds came up with none of the environment, user or working
  directory its image declares: one declaring no `command:` ran a shell instead of its image's
  command, and one asking for `init: entrypoint` was refused for declaring no entrypoint when
  it had one. It could also boot a different build of the service than the one the job had just
  made, or fail to find any, when a registry was slow to answer. Both the image and its
  settings now come from the build the job ran.

- **A service built on its first `vk service up` boots the image that build produced.** A
  service a profile excludes is built only when it is first brought up; if anything in its
  build context had changed since the run started, the boot still went looking for the image
  the older sources would have produced — so it failed to find one, or came up on a stale
  image while the fresh build sat unused.

- **A guest's network interface survives being taken down and back up.** Bringing the link
  down from inside the guest — `ifdown`/`ifup`, NetworkManager, a DHCP client restart —
  used to cost it the interface for the rest of the run; it now comes back on its own once
  the link is back up.

## [0.36.0] - 2026-08-18

### Added

- **`[vm] nested`: CI jobs that boot microVMs of their own.** A GitLab job could not nest —
  the job VM masked VMX/SVM and a compose file asking to nest was refused, with nothing a
  runner admin could turn on instead. The runner config now carries the switch, so a fleet
  that builds or tests virtkit itself can run `vk` inside its job. Off by default, and it
  is the grant that also unlocks a `compose:` fleet's `x-virtkit: { nested: true }`, so the
  nesting guest can be a sibling rather than the primary; ungranted, that marker stays
  refused and no job variable can ask for it. A runner that sets the grant on a host
  without `kvm_intel.nested` / `kvm_amd.nested` is told so by `vk check --feature gitlab`
  and again when a job prepares, rather than handing the job a guest that cannot nest. On
  the cloud-hypervisor backend a job nests whenever the host allows it, setting or no
  setting.

- **`vk run --init entrypoint`: the image's own entrypoint as PID 1.** An image whose
  entrypoint prepares the machine and only then starts the real init now gets that step
  run: `--init image` hands PID 1 straight to `/sbin/init`, so the preparation was skipped
  in silence and the guest came up with none of the services the entrypoint would have
  assembled. The new axis execs the image's ENTRYPOINT+CMD as PID 1 instead, so the
  entrypoint hands PID 1 on when it execs the real init. It runs as root, being PID 1, and a
  trailing `-- <command>` runs on its own rather than wrapped in that entrypoint. A compose
  service picks the axis per service with `x-virtkit: { init: entrypoint }`, and
  `--init image` is unchanged.

- **`vk check --feature entrypoint`: ask a `vk` whether it can boot an image's entrypoint as
  PID 1.** Reading `--init`'s help answered this only by eye; the probe answers with an exit
  code, so a script can gate on it, and a `vk` too old to have the axis rejects the feature
  name outright. It names every `--init` axis the build supports and reports the agent that
  execs the entrypoint. Named-only — it says something about the build rather than the host,
  so `vk check` on its own does not print it.

### Changed

- **The help reads as a summary.** Every command and flag now leads with a one-line
  summary, so `vk --help` fits on a screen and `vk run -h` is a scannable list grouped
  under headings (guest, network, compose, SSH, build, …) instead of a wall of paragraphs.
  The detail moved to `--help`, so nothing is lost — and help now wraps at the terminal
  width instead of breaking mid-word. A few flags that shipped with no help text at all
  now have some. `vk-registry` and `vk-agent` read the same way.

- **A refused `--state-dir` names the run holding it.** Starting a second `vk run` on a
  state directory a live run already owns reported only the path — and since that run
  prints its build and boot progress to the terminal that started it, there was no way to
  tell a VM about to come up from one wedged mid-build, nor to find it and stop it. The
  refusal now carries the owning process and how long it has been running.

### Fixed

- **A `vk-registry serve --addr` you pass is the address it listens on.** With a `--config`
  file that set `addr`, the file won and the flag was ignored without a word — while
  `--root` worked the other way round, so the same command line honoured one flag and
  dropped the other. An address passed on the command line now wins, and the file supplies
  it for the runs that pass none.

## [0.35.0] - 2026-08-14

### Added

- **`vk run --nested`: microVMs inside a microVM.** The guest gets VMX/SVM and its own
  `/dev/kvm`, so `vk` runs inside a `vk` guest — build and boot images from a VM instead of
  only compiling them there. Needs nested virtualization enabled on the host
  (`kvm_intel.nested` / `kvm_amd.nested`), which the flag checks before pulling or building
  rather than leaving a guest whose `/dev/kvm` never appears. The guest kernel also carries
  what KVM needs to give those VMs an in-kernel interrupt controller, so qemu and friends
  boot in there too, not just `vk` inside `vk`. Off by default (nesting is for trusted
  guests); on the cloud-hypervisor backend a guest nests whenever the host allows it, flag
  or no flag.

- **A compose service can nest on its own.** `x-virtkit: { nested: true }` gives one service
  its own `/dev/kvm`, so a fleet can hold a builder that nests beside ordinary services that
  do not — honored the same whether the service runs as the `--primary` VM or as a
  background sibling. A host that disallows nesting refuses the boot. CI fleets cannot ask
  for it: a job-authored compose file reaching host KVM is the runner's decision, not a
  job's.

- **`vk-registry update`.** Upgrade the registry server in place from its GitHub releases —
  the latest by default, or the version you name — with the same checks `vk update` makes:
  it shows what it will install and asks first (`--yes` for unattended use). A server
  already running keeps serving the build it started as, so the command names the restart
  that puts the new one in service. `--check` reports whether a newer release is available
  without installing it, exiting 1 when there is one.
- **`vk-registry install-service --config`.** The unit it writes can now read the same
  config file `serve` does, instead of carrying an address and store baked in at install
  time — so editing that file is enough to move the server, and what the command reports
  about the one it started follows the TLS the file turns on.
- **`vk-registry install-service --system` prints a machine-wide unit.** The unit it
  installs is a `systemd --user` one, which runs as whoever installed it and cannot bind a
  port below 1024. The printed unit is for a server shared by every runner: an unprivileged
  account of its own, the store as its only writable path, and permission to bind a
  privileged port only when the port it was given is one. Install it with your own `sudo`;
  `vk-registry` itself still asks for no privilege anywhere.

### Changed

- **`vk registry status`/`gc` follow the store you configured.** They report on and sweep
  the store your configuration puts the build cache in (`[build] cache_registry`) instead
  of always the built-in default, so `gc` reclaims the store this host actually fills —
  including one you moved to another disk. When the cache is kept on a `vk-registry`
  server they refuse and ask for a `--root` in this filesystem, since the store is on that
  host. `vk paths` names the same store and says which setting placed it there.
  `vk-registry status`/`gc` take the same `--config` as the server, so they act on the
  store it was configured with.

### Fixed

- **A `vk-registry` serving TLS says `https` when it starts.** It announced its own URL as
  `http://` whichever scheme it was serving, so the line that confirms TLS came up reported
  the opposite.
- **Asking about a registry store no longer creates one.** `vk registry status` and
  `vk registry gc` (and `vk-registry status` / `vk-registry gc`) left a store directory tree
  behind at whatever path they were pointed at — including the default one, on hosts that
  had never used a registry. They now report an absent store as absent and write nothing,
  so a mistyped `--root` is visible instead of silently materialized.

## [0.34.0] - 2026-08-14

### Added

- **A build says how wide it is allowed to run.** Before the first stage starts it reports
  how many stages it may build at once, whether that came from your configuration or from
  the host's free memory, and the size of one stage's guest — so a build squeezed onto a
  loaded runner is told apart from one that simply had nothing to run in parallel.

### Changed

- **`--build-jobs 0` is refused instead of quietly meaning one.** It and `[build] jobs = 0`
  now fail, naming the offending value, rather than building one stage at a time and
  reporting that as the concurrency you configured.

### Fixed

- **A build caching to a registry (`--cache-registry`) restores its cached stages all at
  once.** They came back one at a time however many were ready, so a job that was entirely
  cache hits took as long as its restores added up to.
- **A base image can no longer be cached under another base image's name.** Two stages
  fetching their base images at the same time could store one image's filesystem under the
  other's cache key, so every later build starting from that image restored the wrong
  filesystem. Only builds caching to a registry were affected.
- **Two pulls fetching the same chunk at once no longer poison the image cache.** They could
  leave a partial chunk cached under its digest, and every later pull trusted it — so the
  image failed to unpack, or unpacked with corrupt bytes in it, on every run until that entry
  aged out. A cached chunk is now always the whole chunk, and one left behind by a killed pull
  is reclaimed instead of occupying the cache for good.

## [0.33.0] - 2026-08-13

### Added

- **A detached VM can shut itself down when left unused.**
  `vk run --detach --inactivity-timeout SECS` keeps accepting `vk exec` commands after its
  startup command finishes, then powers off once none has run for the chosen interval (`0`
  keeps it alive until stopped), so a VM left behind stops holding memory.
- **Every CI job now records what happened inside its VM.** The job's guest samples its own
  CPUs, memory, paging, pressure, disks, network and processes every 10 seconds and leaves the
  samples in `<state_dir>/atop/<date>/<job>/atop.log`. It is the text format `atop -P` prints,
  so existing atop parsers — or plain `grep`/`awk` — read it, and the account of a job survives
  the microVM that is destroyed when the job ends. On by default; `[gitlab] atop = false` turns
  it off and `atop_interval_secs` changes the resolution. See the
  [GitLab CI guide](docs/gitlab-ci.md#resource-usage).
- **A job's recorded statistics are kept for two weeks.** Each day of recordings older than
  `[gitlab] atop_retention_days` is dropped whole, so the archive stays bounded on a runner
  nobody visits. Anything else left in it by hand is never touched.
- **`vk atop` finds a recorded job's log.** Give it a job id, or any part of a job's name, and
  get the newest run of it — or hand it the path a job's trace printed, which reads on any
  machine, runner or not. It prints the path alone, so it composes with whatever reads logs
  (`less $(vk atop 42137)`).
- **`vk atop --summary` accounts a recorded job.** Instead of a few hundred lines per
  interval it prints the job: how long its guest ran, what it did with its processors and
  memory, what it moved over its disks and network, where it was held up waiting for a
  resource, the shape of it over time, and which of its processes the time went to. A figure
  the guest's kernel could not measure reads as `-` rather than as zero, and a log torn off by
  a VM that died is reported as far as it goes.
- **`vk atop --json` writes a recorded job's samples as JSON lines.** One object per
  sample, in the log's own units, for anything that would rather compute over a job than read
  it (`… --json | jq`). A figure the guest's kernel could not measure is `null`, never a zero.
- **`vk atop --view` walks a recorded job, and `--follow` watches one as it runs.** A
  full-screen panel of one sample at a time, walked with the arrow keys, sorted by cpu, memory
  or disk, filtered to the commands you are looking for, and switchable between a sample's
  activity and each process's whole-job totals. `--follow` picks up samples as the running job's
  guest commits them and holds still whenever you step back to read one.
- **`vk atop` watches a running VM.** Run it beside a `vk run` VM (or name the VM's
  directory) and its guest starts being sampled on the spot — nothing had to be asked for at
  boot, and the VM carries on running. On a terminal the panel opens on the recording as it
  grows; `--summary` records until Ctrl-C and then accounts what happened, and with no
  terminal to draw a panel on it records the same way and says where the recording is. That
  recording stays on the host afterwards, for `vk atop <path>` to read back with any of the
  flags above, and each new watch of a VM replaces the last one's. `--interval` sets the
  cadence (5 seconds by default).
- **`vk run --atop` records a dev VM from boot.** The very recording a CI job's guest makes,
  for a VM booted by hand: one sample every 5 seconds (`--atop=SECS` to change), covering the
  boot itself and landing in the run's `--state-dir`, at a path printed as it boots. `vk atop`
  beside that VM reads its own recording rather than starting a second one, and `--summary`,
  `--json` and `--view` all work on it while the VM runs — or long after it stopped, handed
  the path printed at boot.
- **A job's short-lived processes are now recorded too.** The guest asks its kernel to report
  every task as it exits, so the commands a job forks in their thousands — a compiler per file, a
  process per test — appear in the log with the whole of what each one used, where before they
  came and went between two samples and were never seen at all. `--summary` folds them into one
  row per command with the number of runs and how many failed (`cc1plus ×1184 (2 failed)`), and
  the panel marks them `E`. A dead process has only the name its kernel kept, not the arguments
  it was given, and a guest churning faster than the records can be read says so on its console.
- **Every job's trace now ends with what its guest did.** The account that `vk atop
  --summary` prints — the processor time and where it went, the memory held, the disks and
  network, the pressure that held the guest up, and the processes the time went to — is written
  into the trace itself, inside a section the GitLab UI shows folded. Reading a slow or failed
  job no longer starts with finding the runner it ran on. Nothing to report means no section,
  and it can be turned off with the recording (`[gitlab] atop = false`).

### Changed

- **Caching a built stage is several times faster.** Storing an image — the tail of every
  stage a build does not restore from cache, and of every publish — used a single core no
  matter how many the host had. It now runs across all of them: on a 12-core host,
  snapshotting a ~4.7 GiB image into the cache drops from about two minutes to under half
  a minute. Nothing about the stored result changes, so existing caches keep deduplicating
  against it.

### Fixed

- **A guest dialling an address the network cannot carry now fails at once.** A connection to
  documentation, loopback, link-local, multicast or broadcast space appeared to connect and
  then died on the first read seconds later, because the switch answered the guest before
  trying the destination. Such a dial is now refused as it is opened, the way any unreachable
  address behaves. Reaching the host's own LAN is unaffected.
- **A compose unit's image is reused again on hosts whose `blkid` is busybox's.** Its
  freshness is decided by the filesystem UUID stamped in the image, but reading that back
  went through `blkid`, which on a musl/busybox host answers in its own format and reports
  success — so the UUID never matched, every unit rebuilt from scratch on each run, and no
  build cache could help. The UUID is now read from the image itself.
- **A corrupt run-config sidecar fails the push instead of vanishing.** A bundle whose
  `runner.ext4.json` no longer parsed was published without it, so the image booted
  without its `Env`/`User` and nothing pointed at why. Pushing such a bundle is now an
  error naming the sidecar; a bundle without one is unaffected.
- **A bundle can be published to a local store.** `vk registry push` and `vk build --tag`
  failed outright whenever the configured registry was a store directory rather than a
  server, complaining that the path was not a valid image reference — while builds could
  already share their images through such a store. Both now write straight into the store.
- **A build log off a terminal now says how long each step took.** Every finished step
  reported `0.0s` whenever the output was not a terminal — a git hook, a CI log, a streamed
  service build — so the durations were missing from exactly the places they get read after
  the fact, and a slow build gave no clue which step it was spent in. They now carry each
  step's real run time, as the live dashboard already did.

## [0.32.0] - 2026-08-11

### Added

- **A CI job now reports how full it filled its writable layer.** Where a job builds on an
  in-guest overlay above its checkout, everything it writes under `CI_PROJECT_DIR` is RAM
  capped at that layer's size — a wall that fails the job for want of space while every disk
  on the host sits empty and the `written` figure beside it says it wrote nothing at all. The
  job's usage line, the "most this job has used lately" line and `vk gitlab usage` now carry
  the high-water mark against that capacity (`overlay 15.9 GiB of 16.0 GiB`), so a job running
  out of room is visible before it fails and `MICROVM_MEM` can be raised on evidence rather
  than on a guess. A job whose checkout is mounted read-write has no such layer and reports
  none, as does one on a guest too old to be asked.
- **The writable layer a CI job builds on is now sized by the runner, and larger by default.**
  `[gitlab] checkout_overlay_size` says how much of a job's VM memory that layer may take —
  `"80%"` by default, where the kernel's own tmpfs default left it at half. That older figure is
  the one that protects a general-purpose machine's services from an unevictable tmpfs, which a
  one-shot job guest has none of, and it fails builds the VM had the memory for. Raising it costs
  nothing below the cap and reserves no extra host memory, so the jobs it changes are the ones
  that were already running out of room. Set `"50%"` for the previous behaviour, or an absolute
  `"12G"`.
- **A raw disk image can be exported for VMware.** `vk export vmdk disk.raw` packages a
  bootable raw disk (e.g. a `vk build --disk` artifact) as a streamOptimized VMDK — the
  compressed subformat vSphere's OVF/OVA import streams — natively, with no qemu-img.
  `vk export ova` wraps that VMDK in a one-file OVA appliance (OVF descriptor + SHA256
  manifest) ESXi/vCenter import directly, with `--name`, `--cpus`, `--mem`, `--guest-os`
  and `--firmware bios|efi` describing the VM — no ovftool, no vSphere in the build.
- **An auto-install ISO can be built natively.** `vk export iso` packages a staged
  directory tree as a bootable ISO 9660 image — Rock Ridge names, an El Torito catalog
  with BIOS and/or UEFI entries (`--bios-boot`/`--efi-boot`, boot info table included),
  and an optional `--hybrid-mbr` making the same file USB-writable — the medium for an
  unattended image-based installer, with no xorriso on the host. See
  [the appliance guide](docs/appliance.md) for the recipe.
- **Compose services can size their own guests.** A service declares its vCPUs and RAM with
  `x-virtkit: { cpus:, mem: }` in the compose file (default 2 vCPUs / 1G as before), and
  `vk run --service-cpus`/`--service-mem NAME=VALUE` override it per run. In CI, a
  `compose:` fleet's services follow the same marker, clamped to the host `[vm]
  max_cpus`/`max_mem` ceilings exactly like a job's own `MICROVM_CPUS`/`MICROVM_MEM`.
- **A runner's memory budget can follow the size of the host.** `[schedule] mem_budget` now
  takes a percentage such as `"50%"` as well as an exact `"48G"`, so one configuration leaves
  the same proportional headroom on runners with different amounts of RAM.
- **Unused GitLab host checkouts are reclaimed.** A checkout no job has wanted for the cache
  window is removed before the next one is taken, and `vk gc` now sweeps checkouts alongside
  image bases — so a RAM-backed `checkout_dir` no longer fills up with the repositories of
  jobs that have moved on. A checkout a job is using is never removed, by either sweep, and
  a `checkout_dir` shared with another executor keeps virtkit's trees in a directory of their
  own, so the sweep never considers anything else there. Checkouts an earlier release left
  directly in such a shared directory stay put for the operator to remove, and are cloned afresh
  once; those under the default root keep working and join the sweep once a job has used them
  again. Set `[gitlab] checkout_cache_idle_secs` to keep checkouts longer than image bases where
  clones are expensive.

### Changed

- **Runner concurrency now follows host memory too.** `vk tune` limits new slots by what the
  host still has available after keeping 15% of its RAM free, as well as by the guest memory
  budget. A large RAM-backed repository checkout or a service sharing the box therefore lowers
  concurrency by what it actually occupies, instead of needing a guessed fixed reserve inside
  `[schedule] mem_budget`.

### Fixed

- **Freed guest memory returns to the host from every VM, under either VMM.** `[vm] balloon =
  false` was ignored by the default backend, and conversely under cloud-hypervisor only the CI
  job VM had a balloon at all — compose service, build, and `vk run` VMs held their peak memory
  until poweroff, so a service that had finished its busy phase still counted against the jobs
  sharing the host. All of them now balloon, and the setting is honored whichever VMM is
  configured.

## [0.31.0] - 2026-07-30

### Added

- **A runner can cap the memory its jobs boot at once.** Set `[schedule] mem_budget` and each
  CI job claims the guest RAM it needs before booting, waiting its turn when the host is full
  instead of pushing it into the OOM killer — which until now picked a VM to kill and failed
  that job mid-stage. Jobs go in oldest-first, a waiting job says so in its trace, and one that
  waits past `wait_timeout_secs` fails as a system failure, so a job that asks to be retried
  can land on another runner. A job asking for more memory than the whole budget is clamped to
  it, as it already is to `[vm] max_mem`. Unset, nothing changes: every job starts as soon as
  gitlab-runner hands it over.
- **A busy runner can stop taking work instead of overcommitting.** `vk tune`, run from a
  timer, works out how many jobs this host can hold and leaves the figure for `vk-runnerctl`
  — a new, deliberately tiny binary, the only part of virtkit that runs as root — to write
  into gitlab-runner's `concurrent`. Jobs beyond it stay pending in GitLab rather than
  occupying a slot on a full host, and the runner's capacity follows the load instead of
  being guessed once. `vk-runnerctl` takes no arguments and no paths, so granting it root
  grants nothing else; see the GitLab CI guide for the timer and sudoers forms.
- **A runner can schedule on what jobs really use, not what they ask for.** With
  `[schedule] from_history`, a job is admitted against what runs of that same job have
  actually been using instead of a declared size it almost never reaches, so a host holds far
  more jobs for the same memory. Changing a job's `MICROVM_MEM` starts its history again. The
  guest still gets every byte it declares; only the host's bookkeeping changes, and only when
  you turn it on. Every job trace now ends with what that job has been using and over how many
  runs either way, so a host can be sized from it before deciding to reserve that way.
- **Builds, runs and CI jobs report what they used.** A build and a `vk run` now end with the
  CPU time, the peak memory, and the disk and network traffic they cost the host, and a CI job
  trace ends with the same for the microVM its stages ran in — a ceiling on the CPU, memory and
  disk, and what the guests pulled through the network — to size `[build] mem`/`--mem`/
  `MICROVM_MEM` and `[build] cpus`/`--cpus`/`MICROVM_CPUS` from what the work costs rather than
  by guess. Where several guests run at once — concurrent build stages, a compose fleet — the
  report gives both what they held together and the largest single process.
- **`vk gitlab usage` sizes a project.** One command lists every job this runner remembers for
  a project — what each has been peaking at, the runs behind it, the disk and network it
  moves, and what its next run would reserve — closing with what they would all reserve at
  once against the host's `[schedule] mem_budget`. A job can print its own project's report
  into its trace with `MICROVM_USAGE_REPORT: "1"`, so a project can be sized from the GitLab
  UI without a shell on the runner.
- **Every CI job trace says what that job reaches out to.** A job reports the external names
  its guests have resolved — not just this run's, but everything the job has contacted since
  its egress policy was last changed, so a nightly step's host is on the list even in a
  pipeline that did not run one. That list is the `[egress] allow_name` the job needs, without
  turning anything on first; narrowing the allowlist starts it again, since names reached under
  looser rules say nothing about the job under the new ones. Audit mode keeps its own job: the
  per-run counts, and the IPs a job dialed with no name behind them. The list lives under the
  runner's state dir, readable only by the user the runner runs as, and can be deleted at any
  time — a job then starts collecting again.

## [0.30.0] - 2026-07-26

### Added

- **`vk update`.** Upgrade `vk` in place from its GitHub releases — the latest by
  default, or the version you name. It shows what it will install and asks first
  (`--yes` for unattended use), and VMs already running keep going. `--check` reports
  whether a newer release is available without installing it, exiting 1 when there is
  one.
- **Build steps can read from an external image.** `COPY --from=<image>` and
  `RUN --mount=…,from=<image>` now work in a build: a step reads files straight out of any
  image you name, with no stage to declare for it. Each such image is fetched once per
  build, and a build rereads it when the tag moves. A build stage may no longer be named
  `scratch`, since `--from=scratch` always means the empty base a writable `RUN --mount`
  gets — a stage by that name could never be read from.
- **Extra build contexts.** `--build-context <name>=<dir>`, on `vk build` and on a `vk run -f`,
  lets a build read files from a directory outside the Dockerfile's own context:
  `COPY --from=<name>` or `RUN --mount=…,from=<name>` reads that host directory, so a project
  no longer has to copy outside files in before every build. The directory is read-only to the
  build, and a build rereads it when the files it copies change. A `.dockerignore` in it decides
  what a `COPY` from it takes, exactly as it does for the Dockerfile's own context. A name only
  takes effect when the Dockerfile has no stage of that name, so declaring one can never change
  what an existing Dockerfile means. A CI job gets the same thing from its `dockerfile:` image —
  `?buildcontext=<name>=<dir>` names an extra directory from the job's own checkout — and a
  compose service declares its own with `build.additional_contexts` (directories, resolved
  against the compose file like `build.context`; compose's remote forms are refused).

### Fixed

- **A cached build no longer keeps scratch mountpoints a cold build drops.** Building on a
  base that ships no `/proc`, `/sys`, `/dev`, `/run` or `/tmp` — `FROM scratch` and the
  minimal images — left those mountpoints in the artifact whenever a build reused the
  cache, and they then persisted into everything built on top; the same went for a bind
  target a build step created, on any base. Entries an earlier `vk` already cached keep
  the old contents until the step is rebuilt.

## [0.29.0] - 2026-07-24

### Added

- **`RUN --mount=type=tmpfs` in builds.** A build step can now mount a fresh
  RAM-backed scratch at the target for its duration (with an optional `size=`
  cap); the contents are discarded afterwards and never enter the committed layer.

### Fixed

- Guest DNS no longer breaks when the host's `resolv.conf` separates `nameserver`
  from its address with a tab (or any whitespace) instead of a single space.
- A `USER` given as `user:group`, `uid:gid`, a mixed name/id, or a bare numeric id
  now resolves like Docker's, instead of only the bare-name form working.
- A `COPY` with a relative destination now lands under the active `WORKDIR`, as
  Docker does, instead of at the image root.

## [0.28.0] - 2026-07-24

### Added

- **`vk run --pmu`.** Expose the guest PMU (libkrun backend): CPUID leaf 0xA is left as
  KVM reports it instead of zeroed, so in-guest `perf` gets hardware counters (cycles,
  instructions) via KVM's vPMU. Off by default and deliberately opt-in: host performance
  counters are a side-channel surface, so enable it only for trusted guests (a dev VM),
  never untrusted CI jobs. Needs `kvm.enable_pmu=Y` on the host; the cloud-hypervisor
  backend has no equivalent and warns.

## [0.27.0] - 2026-07-23

### Added

- **`vk list` and `vk stop`.** A `vk run --state-dir` now registers its VM, so `vk list` shows
  the running VMs (pid, uptime, name, the directory each was launched from, and its exec
  address) and `vk stop` brings one down by that directory (or `--all`) — no more grepping the
  process table to find and kill a background VM. `vk list --json` feeds scripts.
- **`vk list --stale`.** Reports, per running VM, whether its root image still matches the
  working tree — whether a fresh `vk run` would rebuild it; for a compose run the verdict
  covers the `build:` services' images too, so a service's Dockerfile drift flags the
  workload. Opt-in: it resolves base image digests (network I/O), so plain `vk list` stays
  offline.
- **`vk status --stale`.** Prints a single `fresh` / `stale` / `unknown` word for the VM
  launched from the current directory (or a given `DIR`), so a script can check image
  freshness with a plain string compare — no JSON parsing needed.
- **Compose services in `vk list` and `vk exec`.** A compose run's declared sibling services
  (running or startable on demand) now show up in `vk list` (`app (+db, redis)`, and as a
  `services` array under `--json`), and `vk exec --service NAME` runs a command in a named
  running service instead of the primary.

### Changed

- **`vk status` selects a VM by directory.** Now an everyday command that, like `vk list`/`vk
  stop`, probes the VM launched from the current directory (or a given `DIR`); a raw agent
  address still works for tooling that already knows the socket. Previously it was hidden and
  only accepted a hand-built `vsock-auto://…` address.
- **`vk exec` selects a VM by directory, and takes the command after `--`.** Like
  `vk status`/`vk list`/`vk stop`, the optional leading target is a directory resolved
  through the VM registry (default: the current directory); a raw `scheme://…` agent
  address still dials directly. The command is now the trailing `-- …` group
  (`vk exec -- ls -la`) — breaking: previously it followed a mandatory raw address,
  no `--` needed.

### Fixed

- **Single-file bind: reading a bound file immediately after an atomic-rename replace.** A
  guest that rewrote a bound file (temp + rename) and then re-read it right away could see a
  stale length or a transient "not found" until a one-second cache window elapsed. The
  single-file mount now disables entry/attr caching (it serves one file — caching bought
  nothing), so a read straight after the replace always resolves the current file.

## [0.26.0] - 2026-07-23

### Added

- **Direct-IP egress is now audited.** Egress to a hardcoded IP never touches the switch's
  resolver, so it left no trace in the egress audit, which recorded only resolved domain names.
  Direct dials are now recorded and printed as a separate "external IPs/ports contacted (audit)"
  block on every surface (`vk run`, `vk build`, and the GitLab executor).

### Fixed

- **A dead egress backend now fails fast instead of hanging the guest.** The switch dialed a
  flow's real destination without a timeout, so an unreachable backend stalled the guest for
  roughly two minutes on the OS default SYN retries. The dial is now bounded (10s), degrading a
  dead backend to a prompt connection error.
- **Single-file binds no longer corrupt shrinking rewrites.** A single-file bind now implements
  `readdirplus` (it advertised `DO_READDIRPLUS` but never implemented it, so `ls` on the mount
  failed with ENOSYS) and supports atomic-rename writers via `create`/`rename`/`unlink`. A
  guest-created temp is backed by a fresh host file under a vk-controlled name in the bound
  file's directory, so the rename onto the target is atomic while a pre-existing sibling still
  can never be opened (single-file read isolation is preserved). Previously writers could not
  create their temp and fell back to a non-truncating in-place rewrite, leaving a stale tail when
  the new content was shorter — silent corruption of e.g. `~/.claude.json`.

## [0.25.0] - 2026-07-23

### Added

- **Overlay mode for `vk run -v` volumes.** `-v HOST:GUEST:overlay` shares the host directory
  read-only and layers a RAM-backed overlay on top guest-side, so the guest reads the host
  tree but every write stays in the guest and never reaches the host — the same isolation CI's
  `checkout_overlay` already gives, now on a plain `vk run` (e.g. a pre-commit hook that checks
  the tree without being able to mutate it).
- **Inline comments in the `MICROVM_EGRESS_*` lists.** A `#` in an egress job variable begins
  an end-of-line comment, so a YAML block-scalar allowlist can annotate each entry inline
  (`crates.io   # Rust registry`) instead of duplicating the entries in a separate comment.

### Changed

- **Faster builds that probe many missing paths.** virtio-fs now caches negative lookups, so
  guest tools that walk include or `PATH` directories no longer pay a host round-trip for each
  nonexistent path.
- **Faster unlink-heavy build phases.** Removing a file no longer triggers a redundant
  per-file timestamp flush to the host, cutting 30-40% off unlink-heavy phases.

### Fixed

- **Clean journal on power-off.** The guest now freezes its root filesystem (FIFREEZE) before
  `reboot`, checkpointing the ext4 journal and clearing its needs-recovery flag on disk.
  Previously power-off only `sync`ed, so a journaled root (an OCI/docker-image boot) was left
  with a dirty journal and the next mount of a persisted or checkpointed disk ran journal
  recovery.
- **Exported images now carry their content-freshness UUID.** `vk build --out`, `vk build
  --compose` and `vk run --compose --primary` stamp the exported ext4's UUID with
  `fingerprint([stage_key])` (as a build-tier unit already was), so `vk fingerprint` matches a
  freshly built image. Previously only the build-tier/`ensure` path stamped it; the plain
  export left the flattened base/cache UUID, so a freshness check against an exported image
  (e.g. a dev-VM staleness probe on `root.ext4`) always reported stale.

## [0.24.0] - 2026-07-22

### Added

- **Separate build/run egress allowlists for CI.** `[egress]` now governs the run phase (the
  booted job guest and its service VMs) and a new `[egress.build]` governs the build phase (a
  git-defined image / compose `build:` service's `RUN` steps) — previously the build ran with
  unrestricted egress. A CI job may only *narrow* either cap via `MICROVM_EGRESS_ALLOW_IP` /
  `MICROVM_EGRESS_ALLOW_NAME` (run) and `MICROVM_BUILD_EGRESS_ALLOW_IP` /
  `MICROVM_BUILD_EGRESS_ALLOW_NAME` (build), never widen; set them at the GitLab group/project
  level and override per job.
- **Per-service egress.** A `services:` entry (or compose sibling) can set its own
  `MICROVM_EGRESS_ALLOW_IP` / `MICROVM_EGRESS_ALLOW_NAME` in its `variables:` to get an egress
  allowlist distinct from the primary — e.g. a database service pinned to no external egress
  (`MICROVM_EGRESS_ALLOW_NAME: ""`) while the job keeps its own. It narrows the host `[egress]`
  cap like any other request; a service that sets nothing shares the run policy. The switch
  now enforces egress per source VM, with DNS pins scoped per source so one service's
  resolution never admits another's connection.
- **`allowlist = []` now denies everything.** An explicit empty allow list means "nothing
  allowed"; leaving a list absent keeps it unrestricted (unchanged). A phase is unrestricted
  only when both its lists are absent.
- **Egress audit mode**: the switch records every external domain a guest resolves and prints
  a "domains contacted" summary, letting a job observe its egress — with or without an
  allowlist — to discover the allowlist it needs. Enable it in CI with `[egress] audit` /
  `[egress.build] audit` (or the `MICROVM_EGRESS_AUDIT` / `MICROVM_BUILD_EGRESS_AUDIT` job
  variables), or on the command line with `vk run --audit-egress` for the booted guest and
  `--build-audit-egress` (on `vk run` and `vk build`) for a build's `RUN` steps.

## [0.23.0] - 2026-07-22

### Added

- GitLab jobs whose egress the switch blocked now see each refused destination reported in
  the job trace, so a script that fails for lack of network access shows why instead of
  failing silently.

### Changed

- Boot and concurrent-lock progress lines now name the image ref being booted and the operation
  (pull vs build) with a human-readable image or service name, instead of a bare `build` literal
  and a build fingerprint.
- Registry pull progress now names the stage, base image, or bundle being fetched instead of
  only the content-addressed cache digest.
- The job trace no longer echoes git's own fetch/clone transfer summary for the host checkout;
  virtkit's `host checkout of <sha>` line stands in for it.
- The host checkout no longer spills git's orphan-commit warning ("leaving N commits behind")
  into the job trace when it moves to a force-pushed ref.

### Fixed

- GitLab jobs no longer start their script before the declared `services:` are ready: a service
  that is slow or fails to boot now fails the job's prepare stage with a named error instead of
  surfacing as an opaque connection failure once the script first reaches it.
- A `services:` container now counts as ready only once it accepts connections on the ports its
  image exposes, not merely once its guest has booted, so a job no longer races a service that
  is still initializing.
- Compose service VMs on a switch subnet other than the default can now reach off-subnet hosts;
  they were booted without a gateway and fell back to an off-link default route that failed to
  install.
- Guest processes that use POSIX shared memory (Python `multiprocessing`, redis-py's shm locks)
  no longer fail on a missing `/dev/shm`; the guest mounts a tmpfs there at boot.

## [0.22.0] - 2026-07-22

### Added

- The config file is now looked up along a standard chain — the first of `--config <path>`
  (a new global flag), `$VIRTKIT_CONFIG`, `~/.config/virtkit/config.toml`,
  `/etc/virtkit/config.toml` wins — so a rootless user gets a real config location
  instead of needing the environment variable.
- `vk config` prints the effective configuration (the defaults merged with the loaded
  file) as TOML, naming which file it came from; `vk config --example` prints an
  annotated template to start from, and `vk config --path` prints the resolved path.
  `vk check` now also reports the config file in use.
- `vk paths` prints the effective host paths — config file, state dir, image cache,
  registry store — where each value comes from, and how to override it.
- `[gitlab] checkout_overlay` (default on): jobs build the `host_checkout` tree on an
  in-guest overlay — the virtio-fs share becomes the read-only lower layer, all writes go
  to a guest tmpfs — so metadata-heavy builds run at guest-native speed instead of paying a
  synchronous virtio-fs round-trip per file operation. The read-only export also means the
  guest can no longer modify the host checkout. Build writes now count against guest RAM
  (capped at half the VM memory); raise `MICROVM_MEM` for jobs with large build trees.

### Changed

- A top-level `vmm` config key selects the VMM backend (`libkrun` or `cloud-hypervisor`),
  so a host need not set `VIRTKIT_VMM` in every environment; the environment variable still
  overrides the key when set.
- `vk run --console-serial` replaces the `VIRTKIT_CONSOLE_SERIAL` environment variable for
  keeping `console=ttyS0` with a BYO stock kernel whose virtio-console is modular.
- Build-guest tuning moved from environment variables to the `[build]` config section:
  `jobs`, `cpus`, `mem`, and `cache_checkpoint_secs` replace `VIRTKIT_BUILD_JOBS`,
  `VIRTKIT_BUILD_CPUS`, `VIRTKIT_BUILD_MEM`, and `VIRTKIT_BUILD_CACHE_CHECKPOINT_SECS`
  (which are no longer read). `vk build --build-jobs` still overrides `jobs`.
- `vk run --cloud-hypervisor` now defaults to the `cloud_hypervisor` binary set in the
  config (matching `vk build`), instead of ignoring it and always using `cloud-hypervisor`
  from `PATH`.
- `vk --help` now shows only the everyday commands (`run`, `build`, `exec`, `gc`,
  `check`) plus usage examples; `vk help-all` lists the advanced/plumbing commands.
- The host image-cache sweep is now `vk gc` (was `vk cache gc`).
- `vk check` no longer checks the CI-executor features (`gitlab`, `services`) by
  default; name them with `--feature` to check them.

### Fixed

- `[gitlab] host_checkout` jobs whose image runs as a non-root user no longer fail with
  `Permission denied` under `/builds`. (The map shipped in 0.21.0 did not actually work for
  a non-root job.)
- A guest connection to an egress-denied destination now fails immediately with
  `ECONNREFUSED` instead of stalling until the guest's own read timeout.
- Reverse-DNS (PTR) lookups from a guest are now forwarded to the upstream resolver
  instead of being refused with `NXDOMAIN`, so tools that reverse-resolve an
  already-permitted peer no longer stall or emit log noise.

## [0.21.0] - 2026-07-21

### Added

- `[registry]` and `[build]` gained `token_file`/`cache_token_file`: a static bearer token
  to authenticate to a registry gated by `Auth::Bearer` (takes precedence over Basic when
  set). The driver's registry client (oci_client, raw-HTTP push/probe, and the `/lock/`
  client) previously spoke only Basic, so it could not authenticate to a bearer-gated
  vk-registry at all.
- libkrun's built-in virtio-fs now supports UID/GID mapping (`krun_add_virtiofs4` with
  `uid_map`/`gid_map`, virtiofsd `--uid-map`/`--gid-map`-compatible spec strings;
  `krun_add_virtiofs3` delegates with none). The soft-idmap engine that the bundled
  `vk virtiofsd` used moved into the shared fs device crate so both backends use it.

### Fixed

- The build-once `/lock/` client authenticates with the cache registry's credentials now,
  not just a bearer token — and the driver builds it with those credentials instead of
  tokenless. Against an auth-gated registry the lock API previously `401`'d, so runners
  never serialized fleet-wide and each rebuilt the same image independently. `LockClient`
  takes a `ClientAuth` (None / Basic / Bearer).
- `[gitlab] host_checkout` jobs whose image runs as a non-root user no longer fail with
  `Permission denied` under `/builds`. The checked-out sources are shared into the guest
  with a virtio-fs map that squashes every guest id onto the host user vk runs as (the
  `0700` checkout's owner), so the job reads and writes the tree as its owner whatever the
  image's user — without the host having to resolve that user's id before boot.
- Authenticated `vk-registry` now challenges the `GET /v2/` version probe (401 +
  `WWW-Authenticate`) instead of answering it 200. An OCI client (oci_client's
  `store_auth_if_needed`) probes `/v2/` to discover whether it must authenticate; a 200
  made it assume anonymous access and then 401 on the actual blob requests — so build-cache
  pushes to an auth-gated registry silently failed ("not cached"). vk-driver's
  transparent-zstd capability probe now authenticates its own `/v2/` request to match.
- `vk build`'s live dashboard no longer garbles (a stranded progress line, a duplicated
  header/rule, a large blank gap) when a `RUN` step prints a carriage-return progress bar
  (a `foo\rbar…` line with no newline): the current frame now updates one pinned line in
  place. Most visible on a terminal that is not tall or wide enough.

## [0.20.0] - 2026-07-21

### Added

- `[docker.mirror]`: a Docker Hub pull-through mirror, the equivalent of Docker's
  `registry-mirrors`. Bare docker-hub names and explicit `docker.io/…` refs in a job's
  `image:` are fetched through the configured mirror (with the `library/` prefix added for
  official images) and, unlike Docker, with NO direct-to-Hub fallback — so an `image:` job
  needs no direct Docker Hub egress. Only Docker Hub is routed; other registries are
  untouched. The mirror carries its own optional auth
  (`ca_file`/`username`/`password_file`/`insecure`), independent of `[docker]`.
- `vk run -t`/`--tty`: allocate a pty for the trailing command and wire it to the local
  terminal, so it runs interactively (`docker run -t`).
- Concurrent-pull diagnostics: when a prepare waits on the local pull/build lock, the
  "waiting for a concurrent pull" message now names the holding job (its `CI_JOB_URL`, else
  job id/pid), served by the holder over the lock's own abstract socket — so a stuck build is
  traceable to the job that owns it.
- The cross-runner `vk-registry` build-once lock records the same job identity as its holder,
  and a runner waiting on a contended stage now shows "waiting for a concurrent build (held by
  …)" — so a build blocked behind a peer names the job that holds it.

### Changed

- `[docker].repo` is now optional: `[docker]` may be empty or carry only a `[docker.mirror]`.
  The `docker/<name>` MICROVM_IMAGE form and bare `image:` names route through `repo` when
  set; with no repo, `docker/<name>` is pulled directly, while a bare `image:` Hub ref goes
  through `[docker.mirror]` if configured (else direct).

### Fixed

- `vk run <image> <command>` now runs the command under the image's `ENTRYPOINT` and in its
  `WORKDIR`, as `docker run` does — previously the entrypoint was dropped and the command ran
  from `/`.

## [0.19.0] - 2026-07-20

### Added

- `[build]` gained `cache_ca_file`, `cache_username` and `cache_password_file`: the shared
  instruction-cache registry (`cache_registry`) can now be a remote vk-registry gated by TLS
  (a private/self-signed CA) and HTTP Basic auth. This is also what the build-once `/lock/`
  uses, so a central authenticated vk-registry gives cross-runner build-cache sharing and a
  fleet-wide build lock. Previously the cache client was anonymous over the system roots.

### Changed

- A `dockerfile:` image's build context now defaults to the Dockerfile's own directory (like
  `docker build <dir>`) instead of the repo root, so a Dockerfile outside the repo root finds
  its `COPY` sources and `.dockerignore`. Add `?context=<dir>` to the image ref to override it
  (e.g. `?context=.` for the previous repo-root context).
- The GitLab executor's `dockerfile:` image ref takes an `?arg=<NAME>=<VALUE>` parameter
  (repeatable) supplying a `--build-arg` — e.g. `dockerfile:<path>?context=.&arg=UID=1000#<stage>`.
  It replaces the `MICROVM_BUILD_ARG_<NAME>` job variables, which are no longer read.

## [0.18.0] - 2026-07-20

### Added

- `[gitlab] checkout_dir` overrides where the `host_checkout` mode clones a job's sources on
  the host (default `<state_dir>/checkouts`), so a runner can keep the checkout and the job's
  writes on a RAM-backed tmpfs instead of the state disk.

## [0.17.0] - 2026-07-20

### Added

- `vk cache gc [--idle-secs N]` reclaims the host image cache on demand: evicts materialized
  bases (`<state_dir>/{registry,docker}`) idle past the threshold (`0` = every base no VM is
  using) and drops registry chunks no cached bundle still references. Reclaim otherwise runs
  after each pull, so this is for a cron or manual sweep on an idle runner.
- `vk build --tag <name>:<tag>` builds the target and publishes it as a bootable bundle
  to the `[registry]` repo, pulled by the executor with `MICROVM_IMAGE: virtkit/<name>:<tag>`.
  The rootfs is byte-clean — the image's Env/User ride the bundle config and are applied at
  boot (the embedded agent rides a preinit initramfs, the model `vk run -f` uses) — so its
  chunks dedup against `--cache-registry`: co-located, publishing writes only the manifest.
  The native-bundle prefix is `virtkit/` (was `registry/`), distinct from the `docker/` OCI path.
- The GitLab executor can boot the job's image built from the project's own git sources:
  `MICROVM_IMAGE: dockerfile:<path>[#<stage>]` builds that Dockerfile stage and boots it,
  taking `--build-arg`s from `MICROVM_BUILD_ARG_<NAME>` job variables. Built images are cached
  and shared across jobs and runners. It requires the new `[gitlab] host_checkout` mode (off by
  default), which checks the sources out on the host and shares them into the job over a
  filesystem mount, keeping the git credential out of the guest.
- The GitLab executor can also boot a whole fleet from a compose file in the git sources:
  `MICROVM_IMAGE: compose:<file>#<primary>` builds/pulls every service the file describes,
  boots `<primary>` as the job VM and the rest as siblings on the job network, resolvable by
  alias — so a job's image, its services, and their wiring live in one file. `MICROVM_PROFILE`
  selects optional services. Same `host_checkout` requirement as `dockerfile:`.
- CI `services:` accept the `virtkit/<name>[:tag]` prefix: a service sourced from a
  `[registry]` bundle is pulled (CDC+zstd dedup) and booted on the same clean-image unit
  path as an OCI service (agent initramfs + embedded kernel applying the bundle config).
  Generic-disk bundles only; a `virtkit/` service without a `[registry]` config is a clear error.
- New `vk-registry` binary: a standalone OCI-distribution server backed by the same
  content-addressed store `vk` uses, meant to run centrally and be shared by every
  runner. `vk-registry serve` (plus `gc`/`status`/`install-service`) replaces the old
  `vk registry serve`.
- `vk-registry` is a **pull-through mirror**: configure `[[upstream]]` entries (routed
  by repo-name prefix) and it relays images from upstream registries, caching only
  digest-addressed content (`@sha256:…` manifests and all blobs); tags are relayed live.
  Upstream credentials stay in `vk-registry`, so its clients never see them.
- `vk-registry` serves a **build-once lock** at `/lock/{acquire,renew,release,status}`
  (all POST; names as `?name=` params): a leased, heartbeat-renewed, release-if-owner lock
  so many runners building the same content-key build it once and the rest wait then pull.
  Acquiring several names at once is **atomic all-or-nothing** (with blocker reporting),
  for a step that builds several images together — the `ci-lock-mgr.sh` model, without Redis.
- `vk-registry` supports **TLS** (`tls_cert`/`tls_key`) and **client auth** (a bearer
  token file, or HTTP Basic), so it can be exposed on a shared network.
- `vk` image builds now take that **build-once lock** per stage when the instruction
  cache is a remote `vk-registry`: peers building the same stage wait and pull the result
  instead of rebuilding it. A no-op for the default local (on-disk) cache.
- Credential-injecting registry proxy: the guest reaches a registry credential-free at
  `registry.vk` and `vk` adds the credential on the way to the upstream, so the job never
  holds the secret. Opt in per VM with `vk run --registry-proxy <url>` (needs `--net`), or
  runner-wide for executor jobs with `[registry] proxy_guests = true` (uses the runner's
  `[registry]` credentials). Bodies stream, so large layers pass through without buffering.

### Removed

- `vk registry serve` and `vk registry install-service` — serving a store over HTTP now
  lives in the `vk-registry` binary. `vk` still uses its local filesystem store
  in-process by default (no daemon), and keeps `registry push`/`pull`/`inspect`/`status`/`gc`.

### Changed

- `vk run --compose` now reuses the same host image cache as CI: `image:` services are
  downloaded once and `build:` services are built once, then shared across runs (and runners)
  instead of copied per run. The cache lives in your user data dir, so a rootless dev needs no
  system-wide state directory. `vk cache gc` reclaims it alongside the other cached images.
- The deduped registry chunk store (`<state_dir>/registry/chunks/`) is now bounded: a pull
  records the chunk digests it used in the bundle's `chunks.list`, and the GC drops any chunk
  no remaining cached bundle references. Its lifetime tracks the (idle-evicted) bundles, so
  the compressed tier no longer grows without limit.
- Materialized image bases (`<state_dir>/{registry,docker}/…/runner.ext4`) are now kept by
  **reference count + idle timeout** rather than `keep = N` versions: a base is pinned by a
  shared advisory lock while any VM overlays it (the kernel drops it if the job crashes), and
  evicted once idle longer than `image_cache_idle_secs` (default 1800 / 30 min). This bounds
  disk to the active working set — the compressed chunk store is the durable tier, the full
  ext4 is transient and re-materialized on demand. The `[registry]`/`[docker]` `keep` field
  is **removed**; a config that sets it must drop it.
- CI `services:` now resolve their `image:` through the same digest-keyed cache the job's
  own image uses and boot a CoW overlay over the shared read-only rootfs, instead of a
  second per-service image store (with its own copy, UUID stamp and lock). A job image and
  a service naming the same ref share one cache entry. A service image ref resolves exactly
  like a job image (direct pull by default, `[docker]` proxy routing when configured).
  `[services] store_dir` is retained for config compatibility but no longer consulted.
- The GitLab executor now honours the job's standard `image:` (CI_JOB_IMAGE) — no
  `MICROVM_IMAGE` needed (`services:` was already supported). `image:` is booted directly.
  `MICROVM_IMAGE` stays as the explicit override for the `local/`/`virtkit/` sources; a job
  with no image boots `local/default`.
- Image references are now pulled **directly** from whatever registry they name, by default
  and with no allowlist — the microVM boundary is the security model, so the image source is
  not gated. The `[docker]` section becomes an OPTIONAL registry proxy: it *routes* bare
  docker-hub-style names through a shared pull-through cache (with its credentials) while a
  ref that names its own registry is still pulled directly; it never refuses an image. This
  applies uniformly to a job's `image:`, `MICROVM_IMAGE: docker/<ref>`, and `services:`.
- The GitLab executor's `MICROVM_IMAGE: docker/<name>` now boots the image **directly**:
  the native OCI client pulls it, the embedded vk-agent is injected as PID 1 and the
  embedded kernel boots it — the same path `vk run --source oci` uses. Registry auth is a
  slim `[docker]` section (repo/ca_file/username/password_file/insecure), replacing
  `[convert]`. Job `.gitlab-ci.yml` files are unchanged (`docker/<ref>` is repurposed).
- A kernel-less bundle (generic-disk `local`/`virtkit`/`docker` image) now boots vk's
  **embedded** kernel instead of a configured `generic_kernel` file, so the host needs no
  separate `vmlinux`. `generic_kernel` is dropped from `[local]`/`[registry]`, and a bundle
  that ships its own kernel still boots it.
- The `docker/` OCI-direct path now flattens a **byte-clean** rootfs and carries the image's
  Config (Env/User/WorkingDir/Entrypoint/Cmd) in a `runner.ext4.json` sidecar the boot
  applies — the same model bundles and OCI `services:` use — instead of baking
  `/etc/virtkit/{env,user}` into the ext4 (which also dropped WorkingDir/Entrypoint/Cmd). The
  cache key is the image digest alone (no agent fingerprint), since the agent rides the boot
  initramfs rather than the rootfs.
- The pinned guest kernel is bumped to 6.18.39.

## [0.16.0] - 2026-07-15

### Added

- `vk registry status [--root DIR]` reports a store's usage and content: on-disk size
  (zstd + identity blobs), a per-repository breakdown (tags, latest tag, logical size),
  the combined dedup+zstd packing factor (logical content ÷ bytes on disk), and the bytes
  held in blobs no tag references. Read-only.

### Fixed

- A static-addressed guest (the default build/RUN net) no longer hands off to the job
  before its vsock bridge is forwarding: the agent waits for the gateway to answer ARP
  after setting the address. Previously the job's first DNS query could hit a not-yet-live
  bridge and fail name resolution outright (getaddrinfo exhausting its retries).

## [0.15.0] - 2026-07-15

### Added

- `vk build --disk <path>` attaches a caller-owned raw disk read-write to the target
  stage's RUN guests as `/dev/vdb` (sources shift to `vdc`+); its writes are the artifact,
  so a RUN can partition it, mkfs and install a bootloader. Pairs with `FROM --kernel=image`
  (a kernel that can drive block devices). `--out` is optional when `--disk` is given — the
  disk is then the sole output, no rootfs ext4 is exported.
- `vk build`: `FROM --kernel=image <base>` runs that stage's RUN steps on the base image's
  own kernel (the preinit boot `vk run --kernel image` uses) instead of vk's minimal
  embedded build kernel — so a RUN can partition disks, `mkfs.btrfs`, use device-mapper,
  etc. The base must already carry a kernel (install it in a prior stage and `FROM` it);
  toggling the flag busts the stage's cache.
- `vk run --disk HOST[:ro]` (repeatable) attaches a raw host disk image to the guest as
  a block device, ordered after any rootfs disk. The guest reads/writes it directly — no
  virtiofs — so it can partition, mkfs and install into a disk image, e.g. assemble a
  bootable VM image. `:ro` marks the disk read-only.

## [0.14.0] - 2026-07-14

### Added

- `vk exec <addr> [--user U] [--dir D] [-t] -- <cmd>` runs a command in a live guest
  over its agent exec channel — an interactive shell or a one-shot command, with stdio (or a
  pty under `-t`) streamed and the command's exit status reproduced as `vk`'s own. It reuses
  the same client the in-guest agent embeds, so a host reaches a running VM with `vk` alone,
  no separate `vk-agent` binary.

### Changed

- `vk build --compose` now builds the services `vk run --compose` would boot — the
  profile-enabled set (profiled-down services excluded) plus every `image:` service — instead
  of every declared service. So a cache-warming prebuild matches what the boot needs, and a
  profiled-down service is left for its first on-demand `vk service up`. New `--primary <name>`
  / `--profile <name>` scope the build to the same set the matching `vk run --compose` boots.
- `vk connect` and `vk status` now take the address as a positional argument instead of the
  `--to <addr>` flag (`vk connect <addr>`, `vk status <addr>`), matching `vk exec`. The
  `run --ssh` ProxyCommand hint is emitted in the new form.

## [0.13.0] - 2026-07-13

### Added

- `vk status --to <addr>` probes a running guest's agent: it round-trips the status
  request over the exec channel and prints the reply, or exits non-zero if the agent does
  not answer. A liveness check that exercises the agent protocol — stronger than a socket
  stat — so external tooling can ask "is this VM up?" with `vk` alone, no separate agent
  binary.
- `vk build` mirrors build progress into the terminal title so the tab tracks the running
  counts and current step at a glance, restoring the terminal's original title when it
  exits. Set `VIRTKIT_NO_TITLE` (to any value) to suppress it.
- `vk service up|down|status <name>` controls the run's compose services from inside the
  guest, over the vsock control plane. `up` builds a service's image on first use — build
  progress streams live to the terminal — then boots it, so a profiled-down service can be
  brought up on demand instead of built up front with the rest.

### Changed

- `vk run --compose --primary` now builds the primary VM's image in the same pass as its
  sibling services. Stages they share (a common base Dockerfile) build or restore once
  for the whole set instead of once for the primary and again for the siblings, so a warm
  boot no longer pays the shared work twice.
- `vk run --compose` now builds only the services it starts — the profile-enabled set (or a
  `--primary`'s dependency closure) plus the primary — instead of every declared service. A
  profiled-down `build:` service is still provisioned (addressable, reservable) but its image
  builds on demand at its first `vk service up`; `image:` services are still pulled up front,
  as they cannot be built on demand. Declare `depends_on` for any service a `--primary` needs
  booted at start-up, so it lands in the eager set.

### Fixed

- `vk run --kernel image` now boots modular distro kernels that ship **compressed**
  modules: fullvm decompresses `.ko.xz` / `.ko.zst` / `.ko.gz` when assembling the preinit
  initramfs, instead of skipping them and coming up with no virtio-blk / vsock. Previously
  only uncompressed `.ko` (older Debian) worked; a stock Debian 13 kernel loaded 0 modules
  and never reached the agent.

## [0.12.0] - 2026-07-13

### Added

- `vk run` can boot a container image on its own kernel and hand PID 1 to the image's
  own init/systemd instead of virtkit's pinned kernel and agent: `--kernel image` boots
  the image's `/boot/vmlinuz` (with its modules), `--kernel <path>` boots a supplied
  kernel, and `--init image` runs the image's `/sbin/init`. The `image` axes read the
  image's disk, so they need a disk-backed boot and are incompatible with `--ram`.
- A compose service can choose these per service with an `x-virtkit: { init:, kernel: }`
  marker, honored the same whether the service runs as the `--primary` VM or as a
  background sibling.

## [0.11.0] - 2026-07-12

### Added

- `vk build` now builds several targets in one pass: repeat `--target`, or pass
  `--compose <file>` to build every service a compose file declares. Targets that share a
  Dockerfile build their common stages once and run the rest concurrently over a single
  job pool (bounded by host RAM). With `--out` each image exports to `<out>/<name>.ext4`;
  with none, the build only warms the instruction cache — handy for pre-warming before a
  `vk run`.
- `vk run --compose` now builds its services concurrently instead of one after another,
  in a single build over one job pool. Services sharing a Dockerfile build their common
  stages once; the live dashboard shows every service's stages together.
- Each `vk run` VM now shows a readable process name in `ps`/`top` — `vk:<stage>` for
  a Dockerfile boot, `vk:<image>` for an image, and `vk:<service>` for each compose
  service — instead of the generic `libkrun VM`. `--vm-name` overrides it with a template
  where `{name}` expands to the stage, image, or service name.
- `vk build` and `vk run` now print a timing breakdown when they finish, showing where
  the time went — planning, base pulls, cache pull/push, running instructions, image
  export, and (for `run`) source pull, boot-media assembly, boot, and command exec.
  Build phases are broken down per stage, and the header reports both wall-clock and
  summed busy time so a parallel build reads differently from one bottlenecked on a
  single stage.
- Guests can now bring up WireGuard tunnels in-guest — the pinned kernel every guest
  boots ships with `CONFIG_WIREGUARD` enabled.

### Fixed

- `vk build` no longer appears frozen after a stage's last step. A stage's final cache
  snapshot now uploads to the registry in the background like every other layer, so the
  build moves straight on to the next stage instead of stalling on that upload, and a
  spinner covers the brief guest shutdown that remains.
- `vk build` on the libkrun backend no longer re-chunks the whole stage image at every
  instruction, which made a long stage's cache checkpoints slow down quadratically. Each
  checkpoint again pushes only the instruction's delta, as the cloud-hypervisor backend
  already did.
- `vk build` on the libkrun backend no longer risks a corrupt stage image. The guest's
  disk cache is now flushed to the host image before the image is read back, so a stage
  is no longer left with unflushed writes that failed a later export or cache reuse with
  "failed to fill whole buffer".

## [0.10.0] - 2026-07-10

### Added

- `vk run --compose` now interpolates `$VAR`, `${VAR}` and `${VAR:-default}` in the
  compose file, docker-compose style, from the process environment layered over a
  sibling `.env` (process env wins; `$$` is a literal `$`). Interpolation runs on the
  parsed YAML values (never keys), so it covers every field uniformly. An unset
  variable with no default is a hard error rather than a silent empty value, so a
  mistyped path or image tag fails the boot loudly. This keeps machine-specific values
  (a repo path, a uid) out of the committed compose file.
- A `volumes:` entry is split on newlines into multiple bind specs, so a single
  `${VAR}` entry can inject a variable-length list of mounts — including conditional
  ones — from one host-built variable; an empty value (e.g. `${VAR:-}` unset)
  contributes no mounts.
- `vk run -v HOST:GUEST` now supports **single-file bind mounts**: when `HOST` is a
  regular file, that file is bound live read-write at `GUEST` instead of requiring a
  wrapper directory. The share exposes only that one file — a guest cannot reach its
  host siblings — and works on both the libkrun and cloud-hypervisor backends.

### Changed

- `vk run`'s flag selecting a compose service as the primary VM is renamed from
  `--service` to `--primary`, naming the role it fills: the foreground VM whose
  lifecycle the run follows, as opposed to the background sibling services.

- `vk build` now discards a stage's freed blocks (`fstrim`) just before each cache
  checkpoint, so a file created *and* deleted within one instruction interval is
  released back to holes and never enters the cached delta or the exported image —
  only live data is chunked and pushed. Built into the agent (FITRIM), so it works
  on any guest image.

### Fixed

- `vk build` / `vk run -f` no longer expands `$VAR`/`${VAR}` inside a `RUN`'s command
  itself. As Docker does, the command is left to the guest shell, with the in-scope
  `ARG` and `ENV` supplied through its environment — so a shell variable such as a
  `${opt}` loop index is no longer silently blanked. A `RUN`'s `--mount` fields still
  interpolate. This unblocks Dockerfiles whose `RUN` steps use shell variables.
- `vk build` no longer caches a corrupt ext4 for stages with large writes. The
  O(delta) checkpoint trusted libkrun's block dirty-tracking to list the changed
  clusters, but that side-channel drops writes (gigabytes, in `COPY`-heavy stages),
  so a checkpoint reused stale parent chunks for the dropped clusters and cached an
  image that failed with EUCLEAN on a later boot. The delta now comes from the qcow2
  overlay's allocation map (authoritative — a cluster can't be written without being
  allocated), which captures dropped writes and in-place rewrites alike; chunk dedup
  still avoids re-uploading unchanged data. A `--debug` check verifies the pulled-back
  reassembly (not just the frozen source, which is always consistent and so could
  never expose an incomplete delta). The unreliable block dirty-tracking this replaced
  — a large patch to vendored libkrun — has been removed; the guest freeze already
  flushes the overlay to its backing file, which is all the allocation-map read needs.

## [0.9.0] - 2026-07-09

### Added

- `vk run --host-exec` now makes the in-guest `vk-agent` client available at
  `/run/vk/bin/vk-agent`, so guest tooling can invoke the host-exec channel
  without relying on the image to ship the binary.
- `vk build` now supports `RUN --mount=type=bind,from=scratch,rw,target=…`, giving a
  step an empty, writable, disk-backed scratch directory at the target — handy for a
  step that writes more transient data than the RAM-backed `/tmp` holds. The scratch
  is discarded after the step and never enters the image, matching BuildKit, so the
  same Dockerfile builds under both. One such mount per step. As a virtkit extension
  (BuildKit rejects these on bind mounts), `uid=`/`gid=`/`mode=` set the scratch root's
  owner and mode so a non-root `RUN` can write to it.
- `vk build --build-tmp-tmpfs` uses a RAM tmpfs for each stage guest's `/tmp`
  instead of the default disk-backed scratch. `/tmp` is disk-backed by default so a
  step that writes a lot of transient data there (e.g. unpacking a big toolchain) is
  bounded by disk rather than half the guest's RAM; this flag reverts to the smaller,
  RAM-bound tmpfs. Also settable as `tmp_tmpfs` in the `[build]` config table.
- `vk build --build-cache <mode>` selects how aggressively the instruction cache
  is populated: `layers` caches only each stage's final snapshot, `instructions`
  caches every RUN/COPY, and `auto` (the default) caches stage boundaries plus
  intermediate snapshots only past a work threshold. `layers`/`auto` speed up
  builds of long stages by committing far fewer snapshots. Also settable as
  `build_cache` in the `[build]` config table.

### Changed

- `vk push` now compresses image chunks at a faster zstd level, speeding up
  pushes at the cost of slightly larger uploads and registry storage.
- `vk build` now sizes each parallel build guest to the host CPU count (capped
  at 16) and 4G of RAM by default, giving heavy stages more compile/link
  parallelism; override per guest with `VIRTKIT_BUILD_CPUS` / `VIRTKIT_BUILD_MEM`.

### Fixed

- `vk run` now boots the primary as its built image's `USER` (or a `--primary`
  service's compose `user:`); both primary paths were dropping it, so the guest
  agent gets a default run user again — without it the host-exec socket was left
  root-owned and unreachable by a non-root login.
- When a host directory is shared into the guest, parent directories created for
  the mount point are now owned by the same user as the shared directory (not
  root), so git and similar tools no longer reject the path.
- `vk build` no longer leaves stale separator lines in the TTY dashboard when
  build commands print long, wrapped output.

## [0.8.0] - 2026-07-07

### Added

- `vk run --detach` runs the build and boot in the foreground — so Ctrl-C aborts
  them cleanly instead of orphaning a half-started VM — then detaches once the
  guest is ready, freeing the terminal while the microVM keeps running.
  `--detach-log PATH` captures the backgrounded VM's output (default: discard).

### Changed

- `vk build` now always builds in a microVM (the embedded libkrun by default):
  the `--microvm` flag is gone, and `--cloud-hypervisor` is required only when
  `VIRTKIT_VMM=cloud-hypervisor` selects that backend.
- `vk build` on the microVM backend now builds independent stages in parallel
  over the Dockerfile's dependency graph, so multi-stage builds finish faster.
  Concurrency defaults to a job count bounded by available host RAM;
  `--build-jobs N` (or `VIRTKIT_BUILD_JOBS`) overrides it, and `--build-jobs 1`
  forces a sequential build.
- `vk build` now shows a live progress overview in a terminal — a pinned
  dashboard with a line per build step and each command's output attributed to
  its stage — falling back to plain log lines off a terminal or with
  `VIRTKIT_PROGRESS=plain`.
- `vk build` writes its temporary build scratch next to the output file instead
  of a RAM-backed temp dir, so large builds no longer risk running out of
  memory-backed space; scratch left behind by a crashed or killed build is
  cleaned up automatically on the next build.
- `vk run -f` writes its temporary launch scratch under the cache directory
  (`~/.cache/virtkit`) instead of a RAM-backed temp dir, so large builds no
  longer risk running out of memory-backed space; `--state-dir` still picks a
  caller-chosen location.

### Fixed

- `vk build` steps that write large amounts of transient data to `/tmp` (for
  example unpacking a big toolchain) no longer fail with "no space left on
  device" when the guest has ample disk free.
- `vk build` now rejects a multi-stage `COPY --from` (or `RUN --mount=…,from`)
  that reads from a `/tmp` path up front, with a message pointing at a
  persistent source path, instead of failing deep in the build with a cryptic
  "No such file".
- `vk build` now busts the layer cache when a file bind-mounted into a step
  (`RUN --mount=type=bind`) from the build context changes; previously editing
  such a file left the cached layer in place and the step was not rerun.

## [0.7.0] - 2026-07-04

### Added

- `vsock-auto://<vsock.sock>:<port>` addresses: one host→guest connect address
  that works on both VMM backends — the client picks the best path at connect
  time. `run --ssh` prints its ProxyCommand in this form, so attaching to a VM
  no longer depends on which backend booted it.
- `vk run --state-dir DIR` pins the run's sockets and console log to a stable
  directory (created/reused, never removed, forced to mode 0700 — it exposes the
  VM's control sockets) instead of a fresh temp dir, so external tooling can
  attach to the running VM: `vk-agent -s vsock-auto://DIR/vsock.sock:4444 exec`.
- `vk run -v/--volume HOST:GUEST[:ro]` bind-mounts extra host dirs into the
  primary (beyond `--workdir`), with the same semantics as a `--service`
  primary's compose volumes — persistent state (a dev VM's `~/.vscode-server`,
  credentials dirs) lives on the host while the VM stays throwaway.
- `vk run --symlink SRC:DST` creates in-guest symlinks after the mounts — the
  single-file share escape hatch (virtiofs shares directories only); a dangling
  `SRC` is skipped.
- `vk run --env KEY=VALUE` / `--env-file FILE` add environment to the guest:
  applied to the run command and to everything spawned in the VM. The effective
  env is also materialized to `/etc/virtkit/env` in the guest on every boot, so
  an image's profile.d snippet can restore it in login shells.
- `vk run --host-exec` serves host commands to the guest at `/run/vk/host.sock`
  (over vsock): guest tooling runs `vk-agent -s /run/vk/host.sock exec -- CMD`
  on the host with no transport knowledge. Without `--host-exec-wrapper` the
  guest can run any host command as the host user; `--host-exec-wrapper` forces
  every command through an allowlist program (`--host-exec-env` passes chosen
  client env globs through to it).
- `--require-cached` on `vk build` and `vk run`: the build may restore stages
  from the instruction cache but must not execute anything — a cache miss
  aborts with exit code 3, so scripts can branch cached-vs-cold without paying
  for a build.
- `vk run --ssh-user NAME` picks the `--ssh` login user (default stays root —
  the only user every image is guaranteed to have); a dev image's unprivileged
  user keeps shared-tree ownership coherent.

### Changed

- Under libkrun, the host→guest sockets (the exec channel, `--ssh`) now live at
  `<vsock.sock>_<port>` instead of the base `vsock.sock` path; tooling that
  dialed the base path directly should switch to a `vsock-auto://` address.
- The in-guest compose control filesystem moved its mountpoint one level down,
  from `/run/vk` to `/run/vk/services` — every visible path
  (`/run/vk/services/<name>/{state,ctl,log,error}`) is unchanged, and `/run/vk`
  is now a plain directory with room for the run's other endpoints.

## [0.6.0] - 2026-07-04

### Added

- `vk run --compose <file>` boots the file's services (a docker-compose subset;
  built from their `build:` stage or pulled from their `image:` ref into clean
  images, config supplied at boot) as sibling microVMs on the run's LAN,
  reachable by name — no readiness wait, retry the first connect. `--profile`
  gates profiled services. Three shapes: alongside an image/`-f` run; as the
  primary itself with `--service NAME` (like `docker compose run`, entrypoint
  and volumes applied); or alone — compose up, services only, held until
  ctrl-c.
- The primary VM controls its compose services through `/run/vk`:
  `services/<name>/{state,ctl,log,error}` — `echo restart > ctl` blocks until
  done, plain reads report state and console tails. No client binary needed.
- `vk run --ssh` serves SSH into the guest with no sshd in the image, and
  prints a ready-to-paste ssh command (keys from `--ssh-key` or your standard
  `~/.ssh` identities); VS Code Remote-SSH works out of the box.

### Changed

- The GitLab executor boots a job's `services:` as sibling microVMs on the
  per-job network instead of docker containers inside the job VM: job images no
  longer need docker, and registry credentials never enter a guest. The
  `[services]` config replaces `registry_proxy`/`port`/`ready_timeout_secs` with
  an optional `store_dir`.

### Removed

- The `vk fleet` command and the in-guest `virtctl` client. `vk run --compose`
  covers the workload with run's lifecycle: images materialize per run (warm
  through the instruction cache) instead of a named on-disk store, everything
  dies with the run, and the `/run/vk` control filesystem replaces virtctl.

### Fixed

- `vk run IMG -- cmd arg ...` preserves each argument as typed (docker-run
  semantics) instead of joining them with spaces, so quoting and shell
  metacharacters in an argument no longer leak; use `-- sh -c '...'` for shell
  features.

## [0.5.0] - 2026-07-03

### Added

- `vk check` verifies the host is usable by the current user — `/dev/kvm`
  access, the VMM backend, the guest kernel/agent, and each configured
  feature's host prerequisites; `--feature` checks specific features.
- **Built-in libkrun VMM, on by default** — no external hypervisor binary is
  needed. Cloud Hypervisor remains available (`VIRTKIT_VMM=cloud-hypervisor`).
- **Self-contained `vk`**: the guest kernel and `vk-agent` are embedded into the
  binary — a single file boots OCI images.
- **Build caching works out of the box**: microVM builds cache to a builtin local
  store by default, so a repeat build restores instead of rebuilding.
  `--cache-registry` selects a registry, a store directory, or `none`.
- Registry destinations can be a local store directory, accessed in-process and
  interchangeable with a `vk registry serve` on the same root.
- `vk registry gc` prunes idle tags and unreferenced blobs from a store.
- `run --cpus host` matches the host CPU count.
- Build-time network policy on `build` and `run -f`: `--build-net none` cuts the
  `RUN` steps off the network, and `--build-allow-ip CIDR[:PORT]` /
  `--build-allow-name SUFFIX` restrict their egress to an allowlist. The booted
  guest's `--net` is unaffected.
- `-f` is repeatable on `build`, `run` and `docker-hash`: the Dockerfiles merge
  into one stage namespace, so a `FROM` or `COPY --from` in one file can name a
  stage declared in another. `--context` is repeatable too, pairing with each
  `-f` in order.

### Changed

- Images boot from a native ext4 disk by default; the in-RAM cpio boot moves
  behind `--ram` (replacing `--disk`) and the cpio bundle format is retired.
- `vk virtiofsd` is reimplemented on the vendored libkrun fs engine; nothing in
  the tree links C libraries anymore.
- `run` streams its boot media instead of materialising launch temp files; an
  aborted boot no longer leaves a rootfs behind.
- The pinned guest kernel is bumped to 6.18.37.
- The guest kernel source falls back to the PGP-signed upstream git tag, verified
  against a vendored signing key, when the kernel.org CDN is unavailable.

### Fixed

- the run-stage shell is picked by probing the booted guest for bash, so
  bash-less images (alpine, distroless) run correctly.
- a `--ram` boot refuses an initramfs that cannot unpack in `--mem`, naming the
  required size.
- a stage consuming another via `COPY --from` or `RUN --mount=from` rebuilds
  when the source stage changes, instead of restoring a stale cached snapshot.
- `COPY --from=<stage>` with an absolute source copies the stage's path, not
  the host's.
- the fleet boots its units and the dev VM with the selected VMM backend
  (libkrun by default) instead of always Cloud Hypervisor.

## [0.4.0] - 2026-07-02

### Changed

- **Breaking:** the binaries are renamed — the host driver ships as `vk` (crate
  `vk-driver`) and the guest agent as `vk-agent`; the default install tree moves
  from `/usr/local/lib/virtkit/` to `/usr/local/lib/vk/`. The `VIRTKIT_*`
  host↔guest env-var protocol and the `/etc/virtkit`, `/var/lib/virtkit` and
  `$XDG_DATA_HOME/virtkit` runtime/state paths are a wire contract and are
  unchanged.
- Shared host↔guest code (the wire protocol, the exec/pty/forward helpers and
  the `.dockerignore` matcher) moved into a new `vk-core` crate; `vk` no longer
  depends on the agent crate, so guest-only code (the SSH stack, …) can never
  reach the host binary.
- Single `ring` crypto backend (aws-lc-rs dropped) plus thin LTO and one codegen
  unit on the release profile shrink the stripped binaries: `vk` 16.20 →
  11.85 MiB (-26.9%), `vk-agent` 6.58 → 5.62 MiB (-14.7%).
- The shipped guest `vmlinux` is stripped of its unloaded ELF symbol tables
  (~4.5 MB smaller; kallsyms keeps panic/oops backtraces symbolized).
- Rust toolchain upgraded to 1.96.1.

### Removed

- **Breaking:** the agent no longer creates the in-guest `/usr/local/bin/virtctl`
  convenience symlink at boot; expose the fleet control client explicitly with
  `fleet --vm-symlink /usr/local/bin/vk-agent:/usr/local/bin/virtctl`.

## [0.3.0] - 2026-06-30

### Added

- **microVM Dockerfile builder** (`virtkit build`): builds a bootable ext4 from a
  Dockerfile with no buildkit and no docker — each `RUN` runs in a Cloud Hypervisor guest,
  with a content-addressed instruction cache.
- **`virtkit run` boots a Dockerfile target or an image**: `-f <Dockerfile>` builds and
  boots a target; `--source oci|docker|auto` picks an image's rootfs. The command inherits
  the image environment, with `--workdir` for a shared cwd and `--net` for egress.
- **SSH-agent forwarding into guests**: host keys are relayed over vsock and never enter
  the guest — jobs via `[auth] ssh_agent`, `run` via `--ssh-agent` / `--ssh-host`.
- **Port-scoped egress** allowlist rules (`CIDR:port`).
- **`build.sh --use-virtkit`** builds virtkit with itself, and **`--bootstrap-check`**
  asserts the result is byte-for-byte identical to the Docker build.

### Changed

- **Breaking:** the `launch` subcommand is renamed to `run`.
- CoW overlays are created with an in-tree qcow2 writer instead of `qemu-img` (dropping
  that dependency).
- `virtkit docker-hash` now prints each stage's instruction-cache key.

### Removed

- **Breaking:** the buildkit-based `virtkit build` and its flags, superseded by the
  microVM builder above.

## [0.2.1] - 2026-06-28

### Added

- **`virtkit registry inspect <name>[:tag|@digest]`**: check a bundle exists in the
  `[registry]` repo without pulling it — prints the manifest digest and exits 0, or
  exits non-zero if absent. The CI build's already-built check, replacing
  `docker manifest inspect`.
- **Per-job egress narrowing** (`MICROVM_EGRESS_ALLOW_NAME` job variable): a gitlab
  job may restrict its switch egress to a subset of the host `[egress] allow_name`
  cap. The cap stays host-only, so a job can drop down to least privilege but never
  widen its egress; a requested name outside the cap fails the job.
- **`virtkit build --push-bundle <name>:<tag>`**: build a Dockerfile target and push
  the resulting ext4 straight to the `[registry]` as a bundle, in one process — no
  kept ext4 and no separate `registry push`. The fused buildkit → bundle path: the
  ext4 is materialized only transiently (point `TMPDIR` at tmpfs to keep it in RAM)
  and removed after the upload. A push failure fails the build.
- **`virtkit build --conf <virtkit.conf>`**: build a target declared in a project
  manifest with no external driver. The TOML manifest holds `dockerfiles`, a
  `[build_args]` table, and `[targets.<name>]` entries (`stage` + a `version`
  template); virtkit computes the stage hash (byte-for-byte matching the existing
  pipeline) and renders the tag from `{name}`/`{hash}`/`{ARG[<name>]}` tokens
  (`{ARG[debversion]}` → the effective `debversion` build-arg value), with optional
  bash-style strip transforms on `{ARG[...]}` — `%%<sep>*`/`%<sep>*` (before the
  first/last `sep`) and `##*<sep>`/`#*<sep>` (after the last/first `sep`), e.g.
  `{ARG[debversion]%%-*}` → the distro codename. It then
  push-bundles it to the `[registry]` (default), pushes an OCI image with
  `--push <ref>` (service images), loads it into the local container daemon with
  `--load` (the local-dev / docker-mode path), or writes a local ext4 with `--out`.
  `--conf --versions` lists every target's `<name> <version>` (the build's
  already-built / out.env source).
- **`virtkit build --load`**: build a Dockerfile target and load it straight into the
  local container daemon (buildkit `type=docker` streamed to `<cli> load`, no kept
  ext4/registry) — a normal local image, tagged by the `--conf` version (else
  `--name`). The loader is `docker`, overridable via `VIRTKIT_CONTAINER_CLI`.

## [0.2.0] - 2026-06-27

### Added

- **Per-job `switch` networking for the gitlab executor** (`net.mode = "switch"`):
  each job runs on its own userspace switch over vsock instead of a host tap — no
  host privileges and no virtio-net device. The in-guest agent bridges eth0 over
  vsock and takes a static address; the switch is spawned on `prepare` and torn
  down on `cleanup`.
- **DNS-pinned egress allowlist** for the switch (`virtkit switch --allow-ip
  <CIDR>` / `--allow-name <suffix>`, and the executor `[egress]` section): names
  outside the allowlist are refused (NXDOMAIN) and the A-records of allowed names
  are pinned for their TTL, so a guest can only reach a static allowed CIDR or a
  freshly resolved allowed name. Transparent; the default is unrestricted.
- **`virtkit build --push <registry>/<name>:<tag>`**: build a Dockerfile target and
  push it to a registry as an OCI image (no docker).
- **Embedded local OCI registry** (`virtkit registry serve` / `install-service`):
  a minimal v2 server over a content-addressed store, so dev worktrees share one
  bundle pool with no docker. Single musl-static binary.
- **Fleet bundle sharing** (`virtkit fleet --registry <repo>` / `--registry-serve
  <dir>`): build each unit's ext4 once and pull/push it across worktrees keyed by
  its content fingerprint; `--registry-serve` starts an inline ephemeral server
  over a shared store with no daemon. Best-effort — a registry failure never fails
  the build.
- **Transparent-zstd chunks** (`[registry] transparent_zstd`): chunks addressed by
  the *uncompressed* digest with the registry storing them zstd and negotiating
  `Content-Encoding` on the wire — compression-level-independent dedup, still
  OCI-interoperable. Auto-negotiated: used against a cooperating registry
  (virtkit's `regserve`, which advertises support on `/v2/`), with the
  compressed-digest layers as the fallback any dumb OCI registry stores compactly.

### Changed

- The bundle push compresses and uploads chunks concurrently (streaming, bounded),
  and caches each raw chunk's blob digest (`$XDG_CACHE_HOME/virtkit/chunkmap`) so a
  re-push skips recompressing unchanged chunks.

### Fixed

- File-capability xattrs (e.g. `/usr/bin/ping`'s `security.capability`) are
  preserved through the OCI layer flatten — they were dropped when the merger
  re-emitted the rootfs tar, leaving `ping` without `cap_net_raw`.

## [0.1.10] - 2026-06-27

### Fixed

- `read_boot_kind` trims the `boot.kind` marker before matching, so a marker
  written with a trailing newline (e.g. via `echo`) is read as the intended boot
  flavour instead of falling back to the systemd default.
- The guest agent writes `/etc/resolv.conf` from `VIRTKIT_VM_DNS` for every net
  mode, not only the vsock-bridge path. A guest on the kernel `ip=` (tap/pool) net
  previously got no resolver; it now gets one `nameserver` line per comma-separated
  entry.

## [0.1.9] - 2026-06-26

### Added

- Generic (`docker/`) converted guests now capture the image's `Config.User` and
  `Config.Env` into `/etc/virtkit/{user,env}` (which `docker export` drops), like
  the systemd path. The serve-mode agent restores the env and drops each stage to
  the image USER, so a plain image booted via `docker/<image>` runs exactly like
  `docker run` — as its USER, with its env — with no bespoke bootable variant.

### Changed

- Renamed the guest run-user env var `CMDRUNNER_DEFAULT_RUN_USER` →
  `VIRTKIT_DEFAULT_RUN_USER` (a leftover from the cmdrunner era).

## [0.1.8] - 2026-06-26

### Added

- New `[gitlab]` config section with a `dir` of static CI tool binaries (e.g.
  `git`, `git-lfs`, `gitlab-runner`) that the GitLab executor shares **read-only
  over virtio-fs** into every job VM. The in-guest agent links each tool onto the
  guest PATH (`/usr/local/bin`), skipping any the job image already provides
  (per-image opt-out, checked in-guest). Dynamic: the binaries stay on the host
  and are baked into no bundle, so updating them needs no re-conversion
  (`VIRTKIT_TOOLS=tag:mountpoint` drives the in-guest mount + link).
- `virtkit build --local-out <dir>` exports the target stage's rootfs to a host
  directory (buildctl `type=local`) instead of building an ext4 — e.g. to extract
  a built static binary from a scratch-final stage. `--out` and `--local-out` are
  mutually exclusive.

## [0.1.7] - 2026-06-25

### Added

- Native OCI bundle registry: `virtkit registry push <dir> <name>:<tag>` and `virtkit
  registry pull <name>[:tag|@sha256:…]` push/pull guest bundles (`runner.ext4` +
  `boot.kind` [+ `vmlinuz` + `initrd.img`]) straight to/from an OCI registry — no
  `oras`, no docker. `runner.ext4` is split with content-defined chunking (FastCDC) and
  each chunk is zstd-compressed and stored as its own blob keyed by the sha256 of the
  compressed bytes, so bundles that share data share blobs: pushes skip blobs the
  registry already has, and pulls skip chunks already in a local content-addressed
  cache. A new `[registry]` config section (registry repo allowlist + auth/TLS) gates it.
- New `local/` source for guest bundles baked on the host filesystem, configured by a
  new `[local]` section (`dir`, defaulting to `<state_dir>/images`, + `generic_kernel`).
  Each `<dir>/<name>/` is a bundle resolved straight from disk (no fetch).
- `MICROVM_IMAGE` is now fully prefix-based (the prefix names the source, split on the
  first `/`): `local/<name>` (a `[local]` bundle), `registry/<name>[:tag|@sha256:…]` (a
  `[registry]` bundle, pulled+cached like `[convert]` caches conversions), or
  `docker/<name>[:tag|@sha256:…]` (an on-demand `[convert]` conversion). Unset =
  `local/default`.

### Changed

- The default guest bundle now boots as a generic, agent-served disk guest
  (virtkit-agent is PID 1 on the ext4 root and serves the exec channel over vsock)
  instead of a self-booting systemd image. The run stage falls back to POSIX `sh`
  only for cpio/OCI guests; disk guests keep the configured `run_command` (bash).
- **Breaking:** the `MICROVM_IMAGE: default` keyword AND the single `[image]` config
  section are both removed. The builtin bundle is replaced by the `[local]` source: a
  default guest is now the `local/default` bundle (selected by leaving `MICROVM_IMAGE`
  unset, or explicitly). A bare `<name>` is no longer a registry image — registry
  bundles now require the explicit `registry/` prefix.

## [0.1.6] - 2026-06-24

### Changed

- `virtkit build`/`mkext-oci`: the flattened rootfs is now streamed straight into the
  ext4 builder over an OS pipe instead of being written to an intermediate rootfs tar
  and read back. For a large image (the dev VM is ~8 GB / 200k+ entries) this drops a
  multi-GB write+read pass.
- The rootless buildkit daemon root now lives under `XDG_CACHE_HOME` (`~/.cache/virtkit-buildkit`)
  instead of `XDG_DATA_HOME` (`~/.local/share`). It holds a purely regenerable, GC-bounded
  build cache, so it belongs under the cache hierarchy and can be reclaimed by cache-clearing
  tools.

## [0.1.5] - 2026-06-24

### Added

- `virtkit build`: build a bootable ext4 straight from a Dockerfile target with no
  docker or podman in the image path. It drives a rootless `buildkitd` (launched
  automatically — a native user-namespace unshare, falling back to `podman unshare`
  on AppArmor-restricted hosts) to an OCI archive, then flattens it to ext4. The
  output's UUID is a content fingerprint of the resolved stage tag plus injected
  files, so an unchanged rebuild is a fast no-op. Supports `--build-arg`, `--add-host`,
  `--label`, `--inject`, `--env-file`, `--free-gib` and `--force`.
- `virtkit mkext-oci`: flatten a local OCI image archive (the tar `buildctl --output
  type=oci` produces) into a bootable ext4, extracting the image config
  (Env/User/Entrypoint/Cmd) into `/etc/virtkit/{env,user,cmd}`. Replaces the
  `podman load → create → export → mkext-tar` chain.
- `fleet` can build each unit's ext4 in-process via the `virtkit build` machinery
  instead of shelling out to the `build-{service,vm}-image.sh` scripts: `--build-dockerfile`,
  `--build-context`, `--build-arg`, `--build-add-host`, `--build-free-gib`, per-unit
  `--unit-target NAME=STAGE`, `--unit-inject NAME=H:G:M`, `--unit-env-file NAME=PATH`,
  `--unit-free-gib NAME=N` and `--agent`. Units without a recipe keep the build-script path.
- `fleet --service NAME:EXT4:IP/CIDR:CID:autostart`: the `autostart` unit flag boots the
  service at fleet start.
- `virtkit-agent serve --exec-wrapper`: gate which commands the agent may execute, with
  the inherited environment filtered to an allowlist.

### Fixed

- OCI layer flattening now preserves hard/symlink targets longer than 100 bytes (the tar
  header field limit), which previously truncated long targets (e.g. uv's deep tool
  hardlinks) and made flattening fail.

## [0.1.4] - 2026-06-23

### Added

- `fleet --vm-ssh-key PUBKEY`: authorise an SSH public key for the dev VM (repeatable).
  Keys are passed inline on the kernel cmdline (`VIRTKIT_SSH_KEYS`), not via a file on
  disk; `fleet` rejects keys that are not in OpenSSH `type base64 [comment]` format.

### Changed

- **Breaking:** renamed the dev VM from "builder" to "vm" throughout — every `fleet
  --builder*` flag is now `--vm*` (`--builder` → `--vm`, `--builder-share` →
  `--vm-share`, `--builder-symlink`, `--builder-uid-map`, `--builder-gid-map`). Update
  invocations accordingly.
- `fleet --vm-name` is now optional; when omitted the VM hostname is derived from the
  ext4 filename stem (was a fixed `builder` default). The name is validated as a
  hostname (`[A-Za-z0-9-]`).
- `virtkit-agent ssh-serve`: replaced `--authorized-keys <file>` with a repeatable
  `--authorized-key <key>` taking inline OpenSSH keys; `init` decodes them from the
  `VIRTKIT_SSH_KEYS` cmdline parameter, so no `authorized_keys` file is read from disk.

## [0.1.3] - 2026-06-23

### Added

- `virtkit fingerprint <ext4> <parts>...`: new subcommand for build scripts to check
  freshness and compute the content UUID without reimplementing the algorithm.

### Changed

- Staleness check and fingerprint recipe moved from `ensure`/`fleet` into the build
  scripts; build scripts call `virtkit fingerprint` and own the UUID comparison.
- `fleet --agent` flag removed — build scripts no longer need to be told the agent
  binary path; they hash their own inputs directly.

## [0.1.2] - 2026-06-22

### Added

- `fleet --builder-share HOST:GUEST[:ro]`: share arbitrary host directories into the
  builder VM via virtiofs (repeatable).
- `fleet --builder-symlink SRC:DEST`: create guest symlinks after virtiofs mounts,
  driven by `VIRTKIT_SYMLINKS` on the kernel cmdline (repeatable).
- `fleet --builder-uid-map` / `--builder-gid-map`: per-share UID/GID translation for
  extra builder shares using virtiofsd's `soft_idmap` (PassthroughFs) mechanism.

### Changed

- ext4 images built from a tar archive now embed a 4 MiB JBD2 journal (inode 8),
  enabling crash recovery when the image is mounted read-write via a CoW overlay.
- `virtkit-agent` service mode (`VIRTKIT_MODE=service`) now forks the entrypoint
  instead of exec-ing it, keeping the agent as PID 1 to reap orphaned processes.
  `VIRTKIT_SERVE=1` optionally starts the vsock exec server alongside the service.

## [0.1.1] - 2026-06-22

### Changed

- Switch to jemalloc as the default allocator on musl targets (same approach as ripgrep).
- Bump `oci-client` 0.15 → 0.17, `sha2` 0.10 → 0.11, `toml` 0 → 1.
- `virtiofsd`: raise `RLIMIT_NOFILE` to 1 000 000 at startup to avoid exhaustion under large file trees.

## [0.1.0] - 2026-06-19

### Added

- Initial codebase: `virtkit` (host driver) and `virtkit-agent` (guest PID 1 / exec server).
- Rootless microVM fleet over Cloud Hypervisor — no tap devices, bridges, or `CAP_NET_ADMIN`.
- Userspace L2 network switch with ARP, DHCP, DNS gateway, and transparent TCP/UDP egress via `ipstack` over `vsock`.
- OCI/Docker image pull and conversion to bootable ext4 + initramfs bundles (`convert`, `oci-pull`, `mkext-tar`, `mkext`).
- Content-addressed ext4 images: filesystem UUID fingerprints build inputs for cheap staleness checks.
- GitLab custom executor lifecycle (`gitlab config / prepare / run / cleanup`) with per-job throwaway VMs and a tap pool.
- Dev fleet orchestrator (`fleet`) — builder + service VMs on a shared `*.lan` network; `virtctl` control client.
- In-VM agent: systemd-less guest init (`init`), vsock exec server (`serve`), and SSH `ProxyCommand` bridge (`connect`).
- Bundled vhost-user virtio-fs daemon (`virtiofsd`).
- Guest kernel build pipeline (`build-kernel.sh`, `update-kernel.sh`; vanilla Linux with vendored config fragment).
- Reproducible static-musl binaries from a digest-pinned Alpine devcontainer (`build.sh`, `update.sh`).

[Unreleased]: https://github.com/virtkit-dev/virtkit/compare/v0.146.1...HEAD
[0.146.1]: https://github.com/virtkit-dev/virtkit/compare/v0.146.0...v0.146.1
[0.146.0]: https://github.com/virtkit-dev/virtkit/compare/v0.145.0...v0.146.0
[0.145.0]: https://github.com/virtkit-dev/virtkit/compare/v0.144.0...v0.145.0
[0.144.0]: https://github.com/virtkit-dev/virtkit/compare/v0.143.0...v0.144.0
[0.143.0]: https://github.com/virtkit-dev/virtkit/compare/v0.142.1...v0.143.0
[0.142.1]: https://github.com/virtkit-dev/virtkit/compare/v0.142.0...v0.142.1
[0.142.0]: https://github.com/virtkit-dev/virtkit/compare/v0.141.2...v0.142.0
[0.141.2]: https://github.com/virtkit-dev/virtkit/compare/v0.141.1...v0.141.2
[0.141.1]: https://github.com/virtkit-dev/virtkit/compare/v0.141.0...v0.141.1
[0.141.0]: https://github.com/virtkit-dev/virtkit/compare/v0.140.1...v0.141.0
[0.140.1]: https://github.com/virtkit-dev/virtkit/compare/v0.140.0...v0.140.1
[0.140.0]: https://github.com/virtkit-dev/virtkit/compare/v0.139.0...v0.140.0
[0.139.0]: https://github.com/virtkit-dev/virtkit/compare/v0.138.0...v0.139.0
[0.138.0]: https://github.com/virtkit-dev/virtkit/compare/v0.137.0...v0.138.0
[0.137.0]: https://github.com/virtkit-dev/virtkit/compare/v0.136.2...v0.137.0
[0.136.2]: https://github.com/virtkit-dev/virtkit/compare/v0.136.1...v0.136.2
[0.136.1]: https://github.com/virtkit-dev/virtkit/compare/v0.136.0...v0.136.1
[0.136.0]: https://github.com/virtkit-dev/virtkit/compare/v0.135.0...v0.136.0
[0.135.0]: https://github.com/virtkit-dev/virtkit/compare/v0.134.0...v0.135.0
[0.134.0]: https://github.com/virtkit-dev/virtkit/compare/v0.133.3...v0.134.0
[0.133.3]: https://github.com/virtkit-dev/virtkit/compare/v0.133.2...v0.133.3
[0.133.2]: https://github.com/virtkit-dev/virtkit/compare/v0.133.1...v0.133.2
[0.133.1]: https://github.com/virtkit-dev/virtkit/compare/v0.133.0...v0.133.1
[0.133.0]: https://github.com/virtkit-dev/virtkit/compare/v0.132.2...v0.133.0
[0.132.2]: https://github.com/virtkit-dev/virtkit/compare/v0.132.1...v0.132.2
[0.132.1]: https://github.com/virtkit-dev/virtkit/compare/v0.132.0...v0.132.1
[0.132.0]: https://github.com/virtkit-dev/virtkit/compare/v0.131.2...v0.132.0
[0.131.2]: https://github.com/virtkit-dev/virtkit/compare/v0.131.1...v0.131.2
[0.131.1]: https://github.com/virtkit-dev/virtkit/compare/v0.131.0...v0.131.1
[0.131.0]: https://github.com/virtkit-dev/virtkit/compare/v0.130.0...v0.131.0
[0.130.0]: https://github.com/virtkit-dev/virtkit/compare/v0.129.1...v0.130.0
[0.129.1]: https://github.com/virtkit-dev/virtkit/compare/v0.129.0...v0.129.1
[0.129.0]: https://github.com/virtkit-dev/virtkit/compare/v0.128.0...v0.129.0
[0.128.0]: https://github.com/virtkit-dev/virtkit/compare/v0.127.1...v0.128.0
[0.127.1]: https://github.com/virtkit-dev/virtkit/compare/v0.127.0...v0.127.1
[0.127.0]: https://github.com/virtkit-dev/virtkit/compare/v0.126.0...v0.127.0
[0.126.0]: https://github.com/virtkit-dev/virtkit/compare/v0.125.5...v0.126.0
[0.125.5]: https://github.com/virtkit-dev/virtkit/compare/v0.125.4...v0.125.5
[0.125.4]: https://github.com/virtkit-dev/virtkit/compare/v0.125.3...v0.125.4
[0.125.3]: https://github.com/virtkit-dev/virtkit/compare/v0.125.2...v0.125.3
[0.125.2]: https://github.com/virtkit-dev/virtkit/compare/v0.125.1...v0.125.2
[0.125.1]: https://github.com/virtkit-dev/virtkit/compare/v0.125.0...v0.125.1
[0.125.0]: https://github.com/virtkit-dev/virtkit/compare/v0.124.0...v0.125.0
[0.124.0]: https://github.com/virtkit-dev/virtkit/compare/v0.123.0...v0.124.0
[0.123.0]: https://github.com/virtkit-dev/virtkit/compare/v0.122.2...v0.123.0
[0.122.2]: https://github.com/virtkit-dev/virtkit/compare/v0.122.1...v0.122.2
[0.122.1]: https://github.com/virtkit-dev/virtkit/compare/v0.122.0...v0.122.1
[0.122.0]: https://github.com/virtkit-dev/virtkit/compare/v0.121.0...v0.122.0
[0.121.0]: https://github.com/virtkit-dev/virtkit/compare/v0.120.0...v0.121.0
[0.120.0]: https://github.com/virtkit-dev/virtkit/compare/v0.118.3...v0.120.0
[0.118.3]: https://github.com/virtkit-dev/virtkit/compare/v0.118.2...v0.118.3
[0.118.2]: https://github.com/virtkit-dev/virtkit/compare/v0.118.1...v0.118.2
[0.118.1]: https://github.com/virtkit-dev/virtkit/compare/v0.118.0...v0.118.1
[0.118.0]: https://github.com/virtkit-dev/virtkit/compare/v0.117.1...v0.118.0
[0.117.1]: https://github.com/virtkit-dev/virtkit/compare/v0.117.0...v0.117.1
[0.117.0]: https://github.com/virtkit-dev/virtkit/compare/v0.116.1...v0.117.0
[0.116.1]: https://github.com/virtkit-dev/virtkit/compare/v0.116.0...v0.116.1
[0.116.0]: https://github.com/virtkit-dev/virtkit/compare/v0.115.0...v0.116.0
[0.115.0]: https://github.com/virtkit-dev/virtkit/compare/v0.114.0...v0.115.0
[0.114.0]: https://github.com/virtkit-dev/virtkit/compare/v0.113.1...v0.114.0
[0.113.1]: https://github.com/virtkit-dev/virtkit/compare/v0.113.0...v0.113.1
[0.113.0]: https://github.com/virtkit-dev/virtkit/compare/v0.112.5...v0.113.0
[0.112.5]: https://github.com/virtkit-dev/virtkit/compare/v0.112.4...v0.112.5
[0.112.4]: https://github.com/virtkit-dev/virtkit/compare/v0.112.3...v0.112.4
[0.112.3]: https://github.com/virtkit-dev/virtkit/compare/v0.112.2...v0.112.3
[0.112.2]: https://github.com/virtkit-dev/virtkit/compare/v0.112.1...v0.112.2
[0.112.1]: https://github.com/virtkit-dev/virtkit/compare/v0.112.0...v0.112.1
[0.112.0]: https://github.com/virtkit-dev/virtkit/compare/v0.111.0...v0.112.0
[0.111.0]: https://github.com/virtkit-dev/virtkit/compare/v0.110.2...v0.111.0
[0.110.2]: https://github.com/virtkit-dev/virtkit/compare/v0.110.1...v0.110.2
[0.110.1]: https://github.com/virtkit-dev/virtkit/compare/v0.110.0...v0.110.1
[0.110.0]: https://github.com/virtkit-dev/virtkit/compare/v0.109.0...v0.110.0
[0.109.0]: https://github.com/virtkit-dev/virtkit/compare/v0.108.4...v0.109.0
[0.108.4]: https://github.com/virtkit-dev/virtkit/compare/v0.108.3...v0.108.4
[0.108.3]: https://github.com/virtkit-dev/virtkit/compare/v0.108.2...v0.108.3
[0.108.2]: https://github.com/virtkit-dev/virtkit/compare/v0.108.1...v0.108.2
[0.108.1]: https://github.com/virtkit-dev/virtkit/compare/v0.108.0...v0.108.1
[0.108.0]: https://github.com/virtkit-dev/virtkit/compare/v0.107.1...v0.108.0
[0.107.1]: https://github.com/virtkit-dev/virtkit/compare/v0.107.0...v0.107.1
[0.107.0]: https://github.com/virtkit-dev/virtkit/compare/v0.106.1...v0.107.0
[0.106.1]: https://github.com/virtkit-dev/virtkit/compare/v0.106.0...v0.106.1
[0.106.0]: https://github.com/virtkit-dev/virtkit/compare/v0.105.1...v0.106.0
[0.105.1]: https://github.com/virtkit-dev/virtkit/compare/v0.105.0...v0.105.1
[0.105.0]: https://github.com/virtkit-dev/virtkit/compare/v0.104.0...v0.105.0
[0.104.0]: https://github.com/virtkit-dev/virtkit/compare/v0.103.0...v0.104.0
[0.103.0]: https://github.com/virtkit-dev/virtkit/compare/v0.102.4...v0.103.0
[0.102.4]: https://github.com/virtkit-dev/virtkit/compare/v0.102.3...v0.102.4
[0.102.3]: https://github.com/virtkit-dev/virtkit/compare/v0.102.2...v0.102.3
[0.102.2]: https://github.com/virtkit-dev/virtkit/compare/v0.102.1...v0.102.2
[0.102.1]: https://github.com/virtkit-dev/virtkit/compare/v0.102.0...v0.102.1
[0.102.0]: https://github.com/virtkit-dev/virtkit/compare/v0.101.0...v0.102.0
[0.101.0]: https://github.com/virtkit-dev/virtkit/compare/v0.100.0...v0.101.0
[0.100.0]: https://github.com/virtkit-dev/virtkit/compare/v0.99.0...v0.100.0
[0.99.0]: https://github.com/virtkit-dev/virtkit/compare/v0.98.0...v0.99.0
[0.98.0]: https://github.com/virtkit-dev/virtkit/compare/v0.97.0...v0.98.0
[0.97.0]: https://github.com/virtkit-dev/virtkit/compare/v0.96.0...v0.97.0
[0.96.0]: https://github.com/virtkit-dev/virtkit/compare/v0.95.1...v0.96.0
[0.95.1]: https://github.com/virtkit-dev/virtkit/compare/v0.95.0...v0.95.1
[0.95.0]: https://github.com/virtkit-dev/virtkit/compare/v0.94.1...v0.95.0
[0.94.1]: https://github.com/virtkit-dev/virtkit/compare/v0.94.0...v0.94.1
[0.94.0]: https://github.com/virtkit-dev/virtkit/compare/v0.93.2...v0.94.0
[0.93.2]: https://github.com/virtkit-dev/virtkit/compare/v0.93.1...v0.93.2
[0.93.1]: https://github.com/virtkit-dev/virtkit/compare/v0.93.0...v0.93.1
[0.93.0]: https://github.com/virtkit-dev/virtkit/compare/v0.92.1...v0.93.0
[0.92.1]: https://github.com/virtkit-dev/virtkit/compare/v0.92.0...v0.92.1
[0.92.0]: https://github.com/virtkit-dev/virtkit/compare/v0.91.1...v0.92.0
[0.91.1]: https://github.com/virtkit-dev/virtkit/compare/v0.91.0...v0.91.1
[0.91.0]: https://github.com/virtkit-dev/virtkit/compare/v0.90.0...v0.91.0
[0.90.0]: https://github.com/virtkit-dev/virtkit/compare/v0.89.0...v0.90.0
[0.89.0]: https://github.com/virtkit-dev/virtkit/compare/v0.88.0...v0.89.0
[0.88.0]: https://github.com/virtkit-dev/virtkit/compare/v0.87.0...v0.88.0
[0.87.0]: https://github.com/virtkit-dev/virtkit/compare/v0.86.1...v0.87.0
[0.86.1]: https://github.com/virtkit-dev/virtkit/compare/v0.86.0...v0.86.1
[0.86.0]: https://github.com/virtkit-dev/virtkit/compare/v0.85.0...v0.86.0
[0.85.0]: https://github.com/virtkit-dev/virtkit/compare/v0.84.0...v0.85.0
[0.84.0]: https://github.com/virtkit-dev/virtkit/compare/v0.83.0...v0.84.0
[0.83.0]: https://github.com/virtkit-dev/virtkit/compare/v0.82.0...v0.83.0
[0.82.0]: https://github.com/virtkit-dev/virtkit/compare/v0.81.0...v0.82.0
[0.81.0]: https://github.com/virtkit-dev/virtkit/compare/v0.80.0...v0.81.0
[0.80.0]: https://github.com/virtkit-dev/virtkit/compare/v0.79.3...v0.80.0
[0.79.3]: https://github.com/virtkit-dev/virtkit/compare/v0.79.2...v0.79.3
[0.79.2]: https://github.com/virtkit-dev/virtkit/compare/v0.79.1...v0.79.2
[0.79.1]: https://github.com/virtkit-dev/virtkit/compare/v0.79.0...v0.79.1
[0.79.0]: https://github.com/virtkit-dev/virtkit/compare/v0.78.0...v0.79.0
[0.78.0]: https://github.com/virtkit-dev/virtkit/compare/v0.77.2...v0.78.0
[0.77.2]: https://github.com/virtkit-dev/virtkit/compare/v0.77.1...v0.77.2
[0.77.1]: https://github.com/virtkit-dev/virtkit/compare/v0.77.0...v0.77.1
[0.77.0]: https://github.com/virtkit-dev/virtkit/compare/v0.76.1...v0.77.0
[0.76.1]: https://github.com/virtkit-dev/virtkit/compare/v0.76.0...v0.76.1
[0.76.0]: https://github.com/virtkit-dev/virtkit/compare/v0.75.0...v0.76.0
[0.75.0]: https://github.com/virtkit-dev/virtkit/compare/v0.74.0...v0.75.0
[0.74.0]: https://github.com/virtkit-dev/virtkit/compare/v0.73.3...v0.74.0
[0.73.3]: https://github.com/virtkit-dev/virtkit/compare/v0.73.2...v0.73.3
[0.73.2]: https://github.com/virtkit-dev/virtkit/compare/v0.73.1...v0.73.2
[0.73.1]: https://github.com/virtkit-dev/virtkit/compare/v0.73.0...v0.73.1
[0.73.0]: https://github.com/virtkit-dev/virtkit/compare/v0.72.0...v0.73.0
[0.72.0]: https://github.com/virtkit-dev/virtkit/compare/v0.71.0...v0.72.0
[0.71.0]: https://github.com/virtkit-dev/virtkit/compare/v0.70.1...v0.71.0
[0.70.1]: https://github.com/virtkit-dev/virtkit/compare/v0.70.0...v0.70.1
[0.70.0]: https://github.com/virtkit-dev/virtkit/compare/v0.69.0...v0.70.0
[0.69.0]: https://github.com/virtkit-dev/virtkit/compare/v0.68.0...v0.69.0
[0.68.0]: https://github.com/virtkit-dev/virtkit/compare/v0.67.0...v0.68.0
[0.67.0]: https://github.com/virtkit-dev/virtkit/compare/v0.66.0...v0.67.0
[0.66.0]: https://github.com/virtkit-dev/virtkit/compare/v0.65.0...v0.66.0
[0.65.0]: https://github.com/virtkit-dev/virtkit/compare/v0.64.1...v0.65.0
[0.64.1]: https://github.com/virtkit-dev/virtkit/compare/v0.64.0...v0.64.1
[0.64.0]: https://github.com/virtkit-dev/virtkit/compare/v0.63.1...v0.64.0
[0.63.1]: https://github.com/virtkit-dev/virtkit/compare/v0.63.0...v0.63.1
[0.63.0]: https://github.com/virtkit-dev/virtkit/compare/v0.62.0...v0.63.0
[0.62.0]: https://github.com/virtkit-dev/virtkit/compare/v0.61.0...v0.62.0
[0.61.0]: https://github.com/virtkit-dev/virtkit/compare/v0.60.0...v0.61.0
[0.60.0]: https://github.com/virtkit-dev/virtkit/compare/v0.51.0...v0.60.0
[0.51.0]: https://github.com/virtkit-dev/virtkit/compare/v0.50.0...v0.51.0
[0.50.0]: https://github.com/virtkit-dev/virtkit/compare/v0.49.0...v0.50.0
[0.49.0]: https://github.com/virtkit-dev/virtkit/compare/v0.48.0...v0.49.0
[0.48.0]: https://github.com/virtkit-dev/virtkit/compare/v0.47.0...v0.48.0
[0.47.0]: https://github.com/virtkit-dev/virtkit/compare/v0.46.0...v0.47.0
[0.46.0]: https://github.com/virtkit-dev/virtkit/compare/v0.45.0...v0.46.0
[0.45.0]: https://github.com/virtkit-dev/virtkit/compare/v0.44.0...v0.45.0
[0.44.0]: https://github.com/virtkit-dev/virtkit/compare/v0.43.0...v0.44.0
[0.43.0]: https://github.com/virtkit-dev/virtkit/compare/v0.42.0...v0.43.0
[0.42.0]: https://github.com/virtkit-dev/virtkit/compare/v0.41.0...v0.42.0
[0.41.0]: https://github.com/virtkit-dev/virtkit/compare/v0.40.0...v0.41.0
[0.40.0]: https://github.com/virtkit-dev/virtkit/compare/v0.39.0...v0.40.0
[0.39.0]: https://github.com/virtkit-dev/virtkit/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/virtkit-dev/virtkit/compare/v0.37.0...v0.38.0
[0.37.0]: https://github.com/virtkit-dev/virtkit/compare/v0.36.0...v0.37.0
[0.36.0]: https://github.com/virtkit-dev/virtkit/compare/v0.35.0...v0.36.0
[0.35.0]: https://github.com/virtkit-dev/virtkit/compare/v0.34.0...v0.35.0
[0.34.0]: https://github.com/virtkit-dev/virtkit/compare/v0.33.0...v0.34.0
[0.33.0]: https://github.com/virtkit-dev/virtkit/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/virtkit-dev/virtkit/compare/v0.31.0...v0.32.0
[0.31.0]: https://github.com/virtkit-dev/virtkit/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/virtkit-dev/virtkit/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/virtkit-dev/virtkit/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/virtkit-dev/virtkit/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/virtkit-dev/virtkit/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/virtkit-dev/virtkit/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/virtkit-dev/virtkit/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/virtkit-dev/virtkit/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/virtkit-dev/virtkit/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/virtkit-dev/virtkit/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/virtkit-dev/virtkit/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/virtkit-dev/virtkit/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/virtkit-dev/virtkit/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/virtkit-dev/virtkit/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/virtkit-dev/virtkit/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/virtkit-dev/virtkit/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/virtkit-dev/virtkit/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/virtkit-dev/virtkit/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/virtkit-dev/virtkit/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/virtkit-dev/virtkit/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/virtkit-dev/virtkit/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/virtkit-dev/virtkit/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/virtkit-dev/virtkit/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/virtkit-dev/virtkit/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/virtkit-dev/virtkit/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/virtkit-dev/virtkit/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/virtkit-dev/virtkit/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/virtkit-dev/virtkit/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/virtkit-dev/virtkit/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/virtkit-dev/virtkit/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/virtkit-dev/virtkit/compare/v0.1.10...v0.2.0
[0.1.10]: https://github.com/virtkit-dev/virtkit/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/virtkit-dev/virtkit/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/virtkit-dev/virtkit/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/virtkit-dev/virtkit/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/virtkit-dev/virtkit/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/virtkit-dev/virtkit/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/virtkit-dev/virtkit/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/virtkit-dev/virtkit/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/virtkit-dev/virtkit/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/virtkit-dev/virtkit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/virtkit-dev/virtkit/releases/tag/v0.1.0
