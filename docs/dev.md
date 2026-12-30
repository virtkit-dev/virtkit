# Project development environments

`vk dev` runs a project's development environment in microVMs, using a tracked
`.virtkit/config.toml`. The same configuration drives command execution, interactive
shells, VS Code, services, published ports, lifecycle hooks and project tasks.
The environment stays running between commands; each worktree and named environment
has its own state and identity.

This guide covers setup, daily use and the configuration reference, with examples of a development VM and on-demand services. For the underlying compose dialect,
see [Run compose services](../README.md#run-compose-services). The machine-wide
virtkit config is a separate file: `--dev-config` selects a project config,
whereas `--config` selects virtkit's host configuration.

## Contents

- [Quick start](#quick-start)
- [Configuration and local overrides](#configuration-and-local-overrides)
- [Images, builds and resources](#images-builds-and-resources)
- [Daily workflow and freshness](#daily-workflow-and-freshness)
- [Compose services and endpoints](#compose-services-and-endpoints)
- [Workspace, mounts and storage](#workspace-mounts-and-storage)
- [VS Code and SSH](#vs-code-and-ssh)
- [Lifecycle hooks](#lifecycle-hooks)
- [Project tasks](#project-tasks)
- [Host integration](#host-integration)
- [Importing a devcontainer](#importing-a-devcontainer)
- [Troubleshooting](#troubleshooting)
- [Command reference](#command-reference)

## Quick start

Install `vk` following the [installation instructions](../README.md#install).
You need an x86-64 Linux host and read/write access to `/dev/kvm`. Pulling images
requires network access. Using an installed `vk` does not require Docker.

From a trusted project checkout:

```sh
vk dev init
vk dev plan
vk dev doctor
vk dev shell
```

`init` validates an existing config, including its local overrides. Otherwise it
looks for a devcontainer definition, a root compose file, then a Dockerfile;
without any of these it writes a stock-image template. It reports what it
translated and what needs attention. A draft requiring an essential decision is
still written, but the command exits 1. Review and complete it before booting.
Importing runs no hooks, downloads nothing and boots nothing.

To start explicitly from an image:

```sh
vk dev init --from image --image docker.io/library/debian:13
```

A minimal standalone config is:

```toml
schema = 1

[requires]
min-version = "0.64.0"

[dev]
image = "docker.io/library/debian:13"
workspace = "/workdir"
user = "root"
```

This gives you the image's tools and the checkout at `/workdir`. Add your project's
toolchain to a Dockerfile or use an image that already contains it.

```sh
vk dev exec -- sh -lc 'pwd; ls'
vk dev status
vk dev stop
```

Exiting a shell or finishing an `exec` command leaves the environment up.
`stop` shuts it down while retaining its state for the next start.

## Configuration and local overrides

Keep the shared environment in version control and personal values beside it:

| File | Purpose |
| --- | --- |
| `.virtkit/config.toml` | Tracked project configuration; requires `schema = 1`. |
| `.virtkit/local.toml` | Machine-specific overrides, in the same shape. |
| `.virtkit/local.env` | Optional `KEY=value` data for `${localEnv:NAME}`. |
| `.virtkit/toolchain.lock` | Optional tracked pin for the team's virtkit release and artifacts. |

Add `.virtkit/local.toml` and `.virtkit/local.env` to the project's `.gitignore`.
Also ignore any additional personal env files or disk images you place in the
checkout. `init` does not manage your local files.

Commands discover the config by walking toward the current Git checkout's root,
stopping at its `.git` boundary. You can address a checkout from elsewhere:

```sh
vk dev --workspace /path/to/project status
vk dev --dev-config /path/to/project/.virtkit/config.toml plan
vk dev --environment hook plan
```

`[dev]` is the default environment. Additional `[environments.NAME]` tables are
independent configurations: they inherit nothing from `[dev]`, including its
user, mounts and environment variables.

### Layering

Local tables merge recursively; scalars and arrays replace the tracked values.
An empty array clears a list. Named mounts, endpoints and tasks accept
`enabled = false`. Only `local.toml` accepts top-level `remove` and `env-files`:

```toml
# .virtkit/local.toml
remove = ["dev.host.git-gui"]
env-files = [".virtkit/private.env"]

[dev]
cpus = 4
mem = "8G"
profiles = []

[dev.mounts.gitconfig]
enabled = false
```

`remove` drops dotted paths before the other overrides apply. Extra env-file paths
are relative to the workspace and must stay within it. They are read after
`local.env`, with later files overriding earlier ones. The process environment
has precedence over all of these files. An exported empty value is still a value;
it does not fall back to the file or substitution default.

Env files are data, not shell scripts: shell commands and variable references in
them are not evaluated. Loading `local.env` does not inject every entry into the
guest; reference the values you need in the config.

### Substitutions and environment

Supported substitutions in expanded values such as mount paths, build arguments
and environment values are:

| Expression | Value |
| --- | --- |
| `~`, `${HOME}` | Host user's home directory (`~` at the start of a path). |
| `${workspace}` | Host workspace directory. |
| `${state}` | This worktree/environment's state directory. |
| `${VK_UID}`, `${VK_GID}` | Host user's numeric IDs. |
| `${localEnv:NAME}` | Process environment, then local env files; required if no default. |
| `${localEnv:NAME:default}` | Same lookup with a fallback; `${localEnv:NAME:}` permits absence. |

Other `${…}` names are rejected. Compose files have their own interpolation
syntax and reserved `${VK_WORKSPACE}`, `${VK_STATE_DIR}` and `${VK_SELF}` names;
see [Compose interpolation](../README.md#environment-and-interpolation).

Use `exec-env` for development sessions and guest lifecycle hooks, and
`container-env` for the guest's processes at boot:

```toml
[dev.exec-env]
PROJECT_TOKEN = "${localEnv:PROJECT_TOKEN:}"
BUILD_MODE = "debug"

[dev.container-env]
LANG = "C.UTF-8"
```

`vk dev plan` redacts environment values and build arguments by default, including
in `--explain` output. `--show-secrets` reveals them. Keep secrets in local files
or the process environment rather than the tracked config.

### Validation and version requirements

Unknown configuration keys and unsupported values produce errors. Hook groups
are the exception to ordinary key checking: arbitrary member names are allowed,
so a misspelled `run` can look like a group member.

`init` adds a `#:schema` directive for editor completion and validation. The
[JSON Schema](schema/virtkit-config.schema.json) is also available from
`vk dev schema`. Use `[requires].min-version` for the compatibility floor and
`[requires].features` for feature names understood by `vk check --feature`.

A toolchain lock pins the team's chosen release independently of that floor:
`vk toolchain lock` writes it, `vk toolchain install` downloads its artifacts to
a versioned cache, and `vk toolchain status` reports the pin and installation.
Installing a locked toolchain does not replace the `vk` on `PATH`; scripts can
use `vk toolchain export` to obtain its paths.

## Images, builds and resources

Each environment selects exactly one of `image`, `build` or `compose`.
A compose source also requires `service`, naming the primary VM you work in.

For a project Dockerfile, replace the image source with:

```toml
[dev]
workspace = "/workdir"
user = "dev"
cpus = "host"
mem = "8G"
nested = "auto"

[dev.build]
context = "."
dockerfile = "Dockerfile"
target = "dev"

[dev.build.args]
DEVUSER_UID = "${VK_UID}"
DEVUSER_GID = "${VK_GID}"
```

The context is relative to the workspace; the Dockerfile is relative to that
context and defaults to `Dockerfile`. Omitting `target` selects the final stage.
The image must provide the configured user. Pass UID/GID build arguments only
when your Dockerfile consumes them to create the development user.

`cpus` accepts a positive integer or `"host"`. `mem` uses sizes such as `8G`.
When unset for compose, they inherit the primary service's `x-virtkit` settings,
then virtkit's defaults. `nested = true` requires nested virtualization and
fails if the host cannot provide it; `"auto"` uses it when available. The default
is off. Use it when the guest itself needs to boot microVMs.

### Build cache

```toml
[dev.cache]
registry = "http://127.0.0.1:5000"
insecure = true
```

The registry setting accepts a cache reference, local directory or `none`.
`insecure` permits a plain HTTP registry. For one invocation, override these with
`--cache-registry REF|DIR|none` and `--cache-insecure`.

```sh
vk dev build
vk dev build --service runner
```

These build into the cache without starting or stopping the development
environment. `cached-only = true` is available for a `build` source: it requires
a cache hit unless `fallback = { target = "smaller-stage" }` names a stage to
build on a miss. The fallback responds to a cache miss, not a failed guest boot
or command. An ephemeral task whose environment has no cache registry uses the
calling environment's, but never its shared caches. See [Project tasks](#project-tasks) for an example.

### Shared caches

```toml
[dev.cache]
shared = ["task-cache"]
```

`shared` lets the guest's tools share their outputs with your other environments
that list the same name: other repositories, other worktrees of this one, ephemeral
tasks. Each name is a shared cache, which the guest reaches without a credential at
`http://registry.vk/job/<name>`. The guest's environment names what it was given,
as a CI job's does, and nothing else may set these variables while shared caches
are on:

```sh
VK_REGISTRY=http://registry.vk
VK_REGISTRY_CACHES=task-cache=rwl
VK_REGISTRY_AREAS=task-cache=rwl   # the same, under its older name
```

A [task](https://github.com/wallix/task-rs) cache declared as
`vk: http://registry.vk/job/task-cache` therefore works unchanged in CI and in a
development environment. Its build-once locks are shared too: a task two
environments need at once can be built by one while the other waits, then restores
the result.

A shared cache also holds plain files, which [sccache](https://github.com/mozilla/sccache)
reads and writes through its S3 backend at `http://registry.vk/s3/job/<name>/…`.
As in CI, use `job` as the bucket and the cache's name as the key prefix. For one
named `sccache`, in `.virtkit/local.toml`:

```toml
[dev.cache]
shared = ["task-cache", "sccache"]

[dev.exec-env]
SCCACHE_ENDPOINT = "http://registry.vk/s3"   # $VK_REGISTRY/s3
SCCACHE_BUCKET = "job"
SCCACHE_S3_KEY_PREFIX = "sccache"
SCCACHE_REGION = "auto"
SCCACHE_S3_NO_CREDENTIALS = "true"
SCCACHE_S3_USE_SSL = "false"
RUSTC_WRAPPER = "sccache"
```

By default, sccache skips incremental builds. In Cargo's dev profile these
include workspace crates and path dependencies. Set
`SCCACHE_ALLOW_INCREMENTAL = "cache"` (sccache 0.20+) so a fresh checkout or
worktree can reuse their builds. A hit leaves local incremental state untouched,
so the next edit can take longer to build. If a rustc incremental compilation
bug produces a bad rlib, the cache shares it too. Rebuild with
`SCCACHE_RECACHE=1`. Setting `CARGO_INCREMENTAL=0` also allows caching, but
each edit then rebuilds the whole crate.

The proxy supplies the registry credential, so the guest needs no AWS keys. Each
shared cache the environment names serves object `GET`, `HEAD` and single-request `PUT`;
listings, bucket operations, deletion, copies, multipart uploads and conditional,
partial or compressed writes are refused. `vk` sets none of sccache's variables:
routing builds through it (`RUSTC_WRAPPER`, or `CC="sccache cc"`) is the project's
choice. CI scripts that set these variables from `VK_REGISTRY` and
`VK_REGISTRY_CACHES` give a development environment sharing the same cache the
same settings.

Shared caches are off by default and belong in `.virtkit/local.toml`, since they
are a choice about this machine. Each environment asks for its own: one under
`[environments.<name>]` gets none from `[dev]`, so a pre-commit environment needs
its own `[environments.<name>.cache] shared`, and an ephemeral task gets those of
the environment it runs. Changing them takes effect at the next restart. A shared
cache's name is one repository name component — lowercase letters and digits, separated by
`.`, `_`, `__` or hyphens — of at most 251 bytes, and not `blobs`, `manifests` or
`tags`.

A script that boots its own VM reaches the same caches with `vk run --shared-cache
<name>`, repeated for each. A plain run needs `--net`; a `--compose` run needs a
primary, whose network the compose file provides. The flag excludes
`--registry-proxy`. `vk check --feature shared-cache` reports whether a `vk` has it.

Shared caches live in a store of their own, `$XDG_CACHE_HOME/virtkit/shared-cache`
(else `~/.cache/virtkit/shared-cache`; shown by `vk paths`), apart from the build
cache that `registry` above selects, which may never be the same directory. `vk`
makes it private to your user and marks it as the shared cache store, and refuses
to serve or collect it otherwise: open to other users, a
symbolic link, or a directory holding something else. `vk gc` collects it under the
build cache's limits, each store held to them on its own: tags unused for 14 days,
then the least recently used until it fits its cap, when they are old enough to go
(`[gc] build_cache_retention_days` and `build_cache_max`). `vk registry status
--root` and `vk registry gc --root` inspect and reclaim it by hand.

The `sccache` shared cache keeps one file per object under `flat/dev+sccache/` in
the shared cache store. A miss skips the tag lookup. `[gc] sccache_max` defaults
to 10% of the cache filesystem, up to 50G, separate from the build cache limit
for other shared caches.

A `vk` serving `sccache` checks the limit in the background. `vk gc` can evict
when the area's eviction lock is free. The process holding the lock applies its
own limit. With `sccache_max = "none"`, `vk` leaves the lock to a capped process.
When usage exceeds the limit, eviction targets 90% of the limit, oldest recorded use
first. A hit can refresh an object's timestamp once it is at least an hour old.

A lookup for an object cached only as a tag returns a miss. The old tags remain
subject to ordinary tag collection. `vk registry status --root` and
`vk registry gc --root` cover the registry's tags and blobs. Use `vk gc` to
reclaim space in the flat store.

A guest reaches the shared caches its environment names and nothing else: no other
repository's name, lock name or S3 object path, and nothing of the build cache or of any
registry credential on the host — the proxy authenticates for it. Everything inside
a shared cache is shared: an environment can read and replace what another wrote
there. The proxy confines names, not content: a guest that knows a digest can read
it whichever cache it was pushed to. So share caches only between environments you
trust alike. The shared caches are the whole environment's, not its primary's alone:
every service of a compose environment whose traffic goes through its network
reaches them at the same address, though only the primary's environment names them.
An environment that routes its primary through a tap device cannot use them.

## Daily workflow and freshness

```sh
vk dev up
vk dev shell
vk dev exec -- make test
vk dev exec -t -- sh
vk dev exec --dir /workdir/subproject -- make test
vk dev exec --user root -- id
```

`up` builds and boots in the foreground, then returns once the environment is
ready. Concurrent callers join an in-flight boot; `up --no-wait` fails promptly
instead. Use `up` for the first boot. `start` reuses a running environment or boots it
without building images. If the boot needs a build, it exits 3 and attempts to restore
the previous boot record.
`stop` (also `down`) powers off the environment and its services and keeps its state.
`restart` runs `stop`, then `start`. Primary `exec`, `shell` and `code` bring the
environment up when needed.
Commands use the configured user and `exec-env`; a host working directory inside
the checkout maps to its corresponding guest directory. `--dir` overrides that
mapping. `exec` passes arguments directly and reproduces the command's exit
status; use `sh -lc '…'` explicitly for shell syntax.

A matching running environment is reused. When its recorded configuration differs
from the current plan in a way that requires a restart, or its recorded creator is an
older `vk`, `freshness` controls the next attachment. The guest agent comes from the
release that booted it. If the creator is unknown, only the configuration matters.

| Policy | Behavior |
| --- | --- |
| `ask` (default) | Offer refresh on a terminal; declining or having no terminal reuses with a note. |
| `reuse` | Reuse the recorded environment and report differences. |
| `refresh` | Rebuild and replace the environment. |
| `require-current` | Fail with the differences and the command to reconcile them. |

Override the project policy for an invocation with `--freshness POLICY`.
Inspect a change before applying it:

```sh
vk dev status
vk dev plan --diff
vk dev refresh --dry-run
vk dev refresh
```

The diff classifies changes as requiring a new session, a host-side step, a
restart or an image rebuild. It compares the resolved plan with the boot record;
it is not a watcher of every file in the build context. For a compose source, the
record fingerprints each service and top-level entry as read at boot, before
interpolation. Adding, removing or editing one requires a restart: the running
services use the definitions read at boot. Comments, formatting, the obsolete
top-level `version` and values supplied only by `.env`, the environment or an
`env_file` do not count. Use `refresh` after
changing Dockerfile contents or when you explicitly want a rebuild even though
the configuration still matches.

`refresh` unconditionally rebuilds and restarts without confirmation. The build
runs while the current environment remains available; a failed build leaves it
running. The restart interrupts existing sessions. Durable data follows the
storage rules below. The one exception: a `refresh` that waited for another
`vk dev`'s boot keeps it when that boot started the environment from this
configuration and from images all known to match the sources.

## Compose services and endpoints

A project can combine a primary development service with database dependencies
and profiled test appliances. Give each appliance its own disk and published
ports, and use a separate environment for pre-commit checks so checking a commit
does not start the whole LAN.

Here is a smaller version of that pattern. Save this as `.virtkit/compose.yaml`;
the example assumes a project Dockerfile with `dev` and `runner` stages:

```yaml
services:
  devcontainer:
    build:
      context: ..
      dockerfile: Dockerfile
      target: dev
    entrypoint: []
    command: sleep infinity
    depends_on:
      - redis
    volumes:
      - ${VK_WORKSPACE}:/workdir
      - ${VK_SELF}:/usr/local/bin/vk:ro
  redis:
    image: docker.io/library/redis:7
  runner:
    build:
      context: ..
      dockerfile: Dockerfile
      target: runner
    profiles:
      - runner
    volumes:
      - ${VK_WORKSPACE}:/workdir:ro
      - ${VK_WORKSPACE}/.virtkit/runner-data.qcow2:/var/lib/runner:disk
```

Select the primary and describe a runner endpoint in `.virtkit/config.toml`:

```toml
schema = 1

[dev]
compose = ".virtkit/compose.yaml"
service = "devcontainer"
workspace = "/workdir"
user = "dev"

[dev.endpoints."runner.https"]
service = "runner"
target = 443
host-port = 8443
address = "auto"
scheme = "https"
path = "/ui"
```

The compose build context is relative to the compose file. Dependencies start
with the primary; profiled services remain on demand unless selected through
`[dev].profiles`. Services, the primary included, resolve each other over the
shared LAN by service name and hostname. The runner image in this example must
provide its own server on port 443; declaring an endpoint does not install or
start an application.

Inside the primary, `vk-agent exec --service NAME -- CMD` runs a command in one
of its services, as in `vk run --compose`. A full `vk` in the guest, such as one
the compose file mounts for nested use, keeps `vk exec --service` for the VMs it
runs itself.
The host allows only that form, into this environment's services. With
`[dev.host]` host commands the channel serves both: a request named `vk` goes to
service exec, and every other command to the host policy, which never sees it.

```sh
vk dev service status
vk dev up runner
vk dev endpoints --service runner
vk dev open runner.https
vk dev exec --service runner --user root -- id
vk dev shell --service runner
vk dev logs --service runner -f
vk dev service reboot runner
vk dev stop runner cache
vk dev start runner
```

`up`, `start`, `stop` (`down`) and `restart` take names: the compose services of the
environment, an environment of this workspace as `vk list` names it (`app-test`), or
`ENV/SERVICE`, a service of that environment's own compose file. The primary's own
service name is the environment. A name that is both a service and an environment is
refused until `--service NAME` or `--name NAME` says which; a name given twice is acted
on once. These commands refuse VMs outside the workspace. Use `vk stop NAME`, `vk start NAME`
or `vk restart NAME` for any VM. `vk dev service up NAME` and `vk dev service down NAME`
remain available. A target lookup error exits 2 before any target runs. Once targets
resolve, a command exits 3 if every failure requires a build, or 1 for any other failure.

For a sibling service, `up NAME` runs `up` on its environment first, even if it is already
running, so the freshness policy applies. It creates a new environment if needed, builds
the service on first use and returns once its agent answers. `start NAME` requires a prior
environment boot and an already built service image. Stopping a sibling leaves its
environment running. Stopping the primary stops the environment. `service reboot` restarts the
guest in place without rebuilding its image, and returns once the guest's agent answers. It fails
if the agent does not answer within 3 minutes, or within 48 minutes for a service that boots a
bundle. If the service has `x-virtkit.persistent` enabled and the guest does not run vk-agent,
`service reboot` returns as soon as the VM restarts. Other service commands do not boot the environment. Service `exec` and `shell`
require a running service and wait if it is still booting.
They do not inherit the primary's user, workspace directory
or `exec-env`; the shell runs as the service's default user, and `exec` takes
`--user` and `--dir` when needed.

### Endpoint fields

| Field | Meaning |
| --- | --- |
| `target` | Required guest TCP port. |
| `service` | Compose service; omit for the primary. |
| `host-port` | Host port; defaults to `target`. |
| `address` | `auto` (default) for stable loopback allocation, or an explicit address. |
| `scheme`, `path` | URL components for `vk dev open`; `scheme` is required to open a URL. |
| `required` | Default false; when true, readiness requires publication. |
| `enabled` | Default true; false disables the declaration. |

Automatic allocation gives each environment a loopback block and each service
its own address, allowing multiple worktrees to use the same port numbers.
Addresses are retained with environment state. Use an unprivileged host port,
such as 8443 for guest port 443, unless the host permits low-port binding.

`vk dev endpoints` reads existing allocations and publication state without
allocating or booting. `--primary`, `--service NAME` and `--json` filter or format
the output. `vk dev open NAME --print` prints the URL; without `--print`, it uses
`xdg-open` when available and prints otherwise. It does not start the service.

Inside the primary, `vk dev endpoints --from-host` lists the host addresses, URLs and
publication status of the environment's recorded endpoints. It accepts `--primary`,
`--service NAME` and `--json` and needs no config or workspace in the guest. A dev
server can print the URL to open in the host's browser or link to a runner's published
web UI.

The run's service manager answers over its control port, even without compose services.
Each call reads the host's saved declarations, loopback allocation and publisher records.
Edits to the guest-writable workspace config take effect in the listing when the host
records them. A matching publisher record must name the endpoint, listen on its declared
address and forward through the primary to its target. Publication status reflects
service publication and withdrawal between calls. It can include a matching publisher
whose liveness the host could not confirm.

An older manager drops the request. Older boots without compose services have no
manager. On the host, `vk check --feature dev-guest-endpoints` checks the binary used
for the next boot. Once it supports the feature, `vk dev refresh` restarts the
environment with it.

```sh
vk dev endpoints --from-host --json \
  | jq -r '.[] | select(.name == "runner.https" and .published) | .url'
```

Development egress defaults to unrestricted: the guest reaches what the host reaches,
its LAN and VPN included. To hold it to an allowlist instead:

```toml
[dev.network]
egress = "restricted"
allow-name = ["debian.org", "gitlab.example.com", "anthropic.com"]
allow-ip = ["192.0.2.10/32:22"]
```

`allow-name` entries are DNS suffixes, dot-anchored: `debian.org` also allows
`deb.debian.org`. A name outside them resolves to nothing, and the guest may reach the
addresses an allowed name resolved to. Compose service names still resolve, and so do
reverse (PTR) lookups of the environment's own addresses, and of the addresses an allowed
name resolved to, while they stay pinned for the VM under a name every layer allows. Other
reverse lookups are names like any other, so they resolve to nothing unless listed; listing
`in-addr.arpa` or `ip6.arpa` reopens them as a way to carry data out in the names queried.
A query the gateway cannot parse is refused, and one it forwards is rebuilt from its
question, keeping only its id, the RD, AD and CD flags and a bare EDNS record.
`allow-ip` takes IPv4 CIDRs, each optionally scoped to one port, for destinations dialed
by address; IPv6 is refused. With both lists empty, nothing is allowed. The allowlists
are an error without `egress = "restricted"`.

The environment's own switch enforces this, so it binds its compose services as well.
It does not govern the host: image pulls, and the `RUN` steps of a `build` source, go out
as before. SSH, `vk dev code` and `exec` reach the guest over vsock and need no entry,
but what runs inside does — a VS Code server download, for one, needs
`update.code.visualstudio.com` and `vscode.download.prss.microsoft.com`.

Editing `allow-name` or `allow-ip` needs no restart. `plan --diff` calls it host-side,
and the next `vk dev up` (or any command that attaches) hands the new lists to the
running switch, which holds the guest to them within a second: a name taken off the list
stops resolving, and new connections to the addresses it had resolved to are refused,
even before their TTL, unless a name still listed resolved to the same address; so are
new connections to a range taken off `allow-ip`. Connections already open stay open.
Turning the restriction on or off is a different switch, so that one is a restart — under
`freshness = "reuse"`, the environment keeps its restriction on or off as it booted until
`vk dev refresh`, while edits to the lists still apply on attach.

The restriction is a project default, not a sandbox the checkout enforces: a
`.virtkit/local.toml` can widen the lists, or lift it with `remove = ["dev.network"]`.

## Workspace, mounts and storage

`workspace` names the guest path for the host checkout. Normal development
sessions write through to the host files. Linked Git worktrees receive the Git
metadata mapping needed to use the checkout from the guest.

The guest sees its own changes to the checkout at once, as it does a file the host
creates and a directory listing. A name it has looked up, with its size and times,
it keeps for up to 5 seconds without asking the host: for that long, a file removed
or replaced on the host can still open in the guest, with its old contents, and a
file grown in place can read cut at its old size. So a tool that decides from what
is on disk, such as a task runner's up-to-date check, can miss a host change made in
the last 5 seconds: wait that long, or make the change from the guest. Directory
mounts behave the same; a single-file mount asks the host on every lookup. The
cache saves host lookups on repeated passes over the tree, such as `git status` or a
build's dependency check.

Additional mounts are named entries:

```toml
[dev.mounts.gitconfig]
source = "~/.gitconfig"
to = "/home/dev/.gitconfig"
read-only = true
optional = true

[dev.mounts.package-cache]
source = "${state}/package-cache"
to = "/home/dev/.cache/project"
```

A mount requires `source` and `to`. It is writable by default; `read-only = true`
prevents guest writes through that mount. `optional = true` skips an absent
source. Directories under `${state}` are managed storage, created at boot and
kept across refreshes. Use individual data directories there, not the entire
state directory. Mounts cannot name reserved entries, regardless of ASCII
case, including dot names, `svc-*`, `vsock.sock*`, `root.qcow2`, `bin`,
`atop`, `publish`, `roots`, `overlays`, `volumes`, `dev.json`, `egress.json`,
`not-ready`, logs and SSH client files. Non-ASCII names are also forbidden.

### Data lifetime

| Storage | Lifetime |
| --- | --- |
| Host checkout and ordinary bind mounts | Host files; guest writes persist independently of VM lifetime. |
| Compose `disk` volume | Durable service data, retained across refreshes until explicitly reset. |
| Compose named volume | Stored with the environment and retained across image changes until reset. |
| Compose named volume with `name:` or `external: true` | Shared across projects on the host. vk never removes it. |
| `${state}` managed directory | Retained across stop/start and refresh; removed with its environment state. |
| Persistent VS Code server | Managed editor data retained across refreshes. |
| Compose persistent root or persistent overlay | Bound to the image generation; recreated when its image changes. |
| Ephemeral task checkout overlay | Writes discarded when the task VM is removed. |

See [Compose volumes](../README.md#volumes-and-persistent-state) for disk and root
configuration. The inventory comes from these declarations; there is no second
storage configuration to maintain.

```sh
vk dev storage list --sizes
vk dev storage list --json
vk dev storage reset 'runner:/var/lib/runner'
```

Use the exact item name printed by `list`. Reset destroys a durable item's data,
with its owner stopped first; `--yes` authorizes stopping and removal without a
prompt. The next start recreates the item and seeds a disk from the image's mount
path. Reset refuses disks locked by a guest, host volumes shared across projects,
image-generation storage owned by refresh, and the editor's server storage, which
`vk dev code --reset-server` starts over instead.

### Environment state and cleanup

State is stored under `$XDG_STATE_HOME/virtkit/dev`, falling back to
`~/.local/state/virtkit/dev`. Separate worktrees and environment names have
separate state, SSH identities and endpoint allocations.

To reclaim data while keeping an environment's identity, stop it and reset it:

```sh
vk dev stop
vk dev reset --dry-run              # preview local boot images (the default)
vk dev reset                        # remove those images, after confirmation
vk dev reset --storage              # remove persistent data inside the state directory
vk dev reset --all --yes            # images and storage, without asking
vk dev --environment integration reset --all --dry-run
```

`reset` (formerly `prune`, still accepted) uses this workspace's configuration,
including `--workspace`, `--dev-config` and `--environment`. It requires the
environment to be stopped, even for a dry run.
The default, also spelled `--images`, removes local materialized boot images and
disposable boot media for the primary and services. `--storage` instead removes
persistent roots, overlays and project volumes (including old services), declared disk backings
inside state, configured managed directories and managed editor data. Their contents
are lost. `--images --storage` and `--all` select both categories.

```sh
vk dev reset NAME --all             # reset another environment of this workspace, by name
```

For `NAME`, use the environment name from `vk list` or `vk dev list`, or its state
directory's name. `vk dev reset NAME` takes an environment of this workspace only; `vk reset
NAME` takes one of any workspace, without a workspace config. Reset uses the storage
recorded at the last boot, even if the workspace has moved or changed. `vk reset NAME`
accepts the same options and requires a readable dev identity with no run recipe beside it.
Resetting an environment booted by a `vk` from before this was recorded removes its
images, fixed roots, overlays, project volumes and editor storage, but a disk backing left loose
in the state directory cannot be identified by name; reset it from its workspace, or
boot it once to record it.

Every deletion previews its paths. The confirmation defaults to no; without a
terminal, `--yes` is required. `--dry-run` removes nothing even with `--yes`.
Refusing confirmation exits nonzero; an empty selection succeeds. Reset locks the
environment and its service state directories through removal, and checks again for a
running VM with its own state directory under the environment before deleting. The next
start recreates the missing data and reruns the creation hook if one is configured.

A VM this `vk` starts with its `--state-dir` inside an environment's or run's state
directory, a build's scratch or a launch directory holds that directory: while the VM
runs, `vk delete`, `vk dev gc` and `vk gc` do not remove it and no reset touches it, and the
VM does not start while one of them is working on it. Outside vk's own state directories,
the directory held is the nearest one at or above its `--state-dir` that `vk` has run on.
A VM started by an earlier `vk`, or below a directory before `vk` first ran on it, is
checked for only once, before `vk delete`, `vk dev gc` or a reset removes a directory.

`vk gc` does the images part on its own for environments stopped for 14 days
(`[gc] dev_image_idle_days`; `0` turns it off), dated by when their VM last ran. It skips an
environment whose storage was not recorded or that an older `vk` last ran, and one whose
config has a creation hook, since its next start runs that hook again on its persistent
storage; it names them all. `[gc] dev_images_with_create_hook = true` takes those too, for
hooks that are idempotent. The next `up` rebuilds the images and says why.

Reset retains the environment identity, SSH keys, endpoint allocations and logs.
External backings and ordinary host bind mounts are retained, as are the shared
image/build caches. Use `vk gc` for unused shared caches and `vk dev storage reset`
for intentional deletion of an individual external durable backing. Arbitrary data
from removed mount declarations is not inferred; `vk dev delete` removes the whole
environment state when it is no longer needed.

Builds and tasks clean up on Ctrl-C, SIGTERM or SIGQUIT. Previously cached steps remain
available. After SIGKILL, an OOM kill or a power cut, `vk gc` reports leftovers in unlocked
state directories as "unfinished builds". It removes abandoned build scratch immediately.
It removes partial images, dead parents' boot notes and marked throwaway task environments
once their file or directory modification time is at least 10 minutes old.

```sh
vk dev list                         # this workspace's environments
vk dev list --all                   # host-wide state, from anywhere
vk dev list --json
vk dev list runner 'ad-*'           # match environment or service names and globs
vk dev list --all 'app-wt*'         # match across workspaces (--name and --glob select environments)
vk dev list --active                # running, starting or stopping (also --running, --stopped, --state=...)
vk clean --stale                    # host-wide: stopped, workspace gone or never booted
vk dev delete                       # this environment: lists what goes, asks first
vk dev rm ENVIRONMENT_NAME -y       # another of this workspace, without asking
```

`vk dev delete` (aliases `rm`, `remove`) defaults to the current environment and accepts
environment and compose service names from this workspace. The primary service selects
the whole environment. Stop the environment before deleting a secondary service.
As with `vk delete`, review and confirm at the prompt, preview with `-n`/`--dry-run`,
or skip the prompt with `-y`/`--yes`. `-f`/`--force` skips the prompt and stops a
running environment selected for deletion.

`list` shows declared environments and secondary compose services, followed by recorded
environments this workspace no longer declares. A running manager supplies service
status. A previously booted service reads `unknown` if the manager is unreachable and
`stopped` if its environment is down. An environment without state reads `not built`.
Its name is `-` in the table and `null` in JSON. An unreadable config or compose file,
an invalid service name, or a missing primary service fails the listing
(exit 2). `list --all` works from anywhere without a project config. `delete NAME`, like
`stop NAME` and `reset NAME`, reads the config and rejects a VM outside this workspace
(exit 2). `vk delete NAME` can remove a stopped recorded dev environment from any
workspace, even if the workspace directory is gone. At first boot, an environment gets a stable name
from its workspace directory, with `-ENV` appended for environments other than `dev`.
Collisions add `-2`, `-3`, and so on. Older environments use their directory names until
a boot or `vk stop --tidy` claims a stable name. Use `vk rename` to change an environment's
name, then use it with `vk start`, `vk stop`, `vk delete` and other VM commands. `vk list` shows the
environment's active and previously started compose services under `NAME/SERVICE`. The state
directory's name also works, including any leading `.` or `-`
(e.g. `app-3f9c0d1e2a4b5c6d`, shown as `dir_name` in `vk dev list --json`). A task's leftover
state uses only its directory name, and records no workspace: `vk clean --stale`
removes it once stopped.
For a stopped environment, `vk delete NAME` removes its directory whole, booted or not,
unless the directory also holds a run recipe. If `NAME` identifies two different directories,
use the other name of the environment you want. The `MEM` column
shows what a running environment's VM holds on the host now over the size it
booted with (`1.2G/8G`), the same figure `vk list` reports; a stopped
environment reads `-`, and `mem_used_bytes` in `--json` is null for it.
`vk clean --stale` selects, host-wide, stopped state whose workspace is gone or
which holds no record of an environment boot, including leftovers from throwaway tasks.
It does not select every stopped development environment.

Without `--yes`, `vk clean --stale` asks on a terminal; without a terminal it only
lists what would be removed. It deletes state directories, including managed data inside
them. It does not delete external disk backings merely because the environment
referenced them. Reset durable external data explicitly before discarding its
configuration if you no longer need it.

## VS Code and SSH

Install a local VS Code-compatible editor and its Remote-SSH extension, then:

```sh
vk dev code
vk dev editor status
vk dev editor log
```

`code` finds `code`, `code-insiders`, `codium`, `vscodium` or `code-oss` on `PATH`,
in that order; `--editor BIN` chooses explicitly. It boots the environment and
opens the workspace over the run's own SSH setup, without modifying your SSH
identities or using your personal keys for the connection.

Under WSL2, a VS Code found under `/mnt/<drive>/` is a Windows one: its Remote-SSH
runs on Windows and reads `%USERPROFILE%\.ssh\config`, which knows nothing of the
distro's setup. For that case `code` also writes `%USERPROFILE%\.ssh\vk\<alias>.conf`,
a host block whose `ProxyCommand` re-enters the distro through `wsl.exe`, next to
`<alias>.key`, a copy of the run's managed key — Windows OpenSSH cannot read a key
at a Linux path. `%USERPROFILE%\.ssh` has to exist already, because the copy inherits
its permissions. The host block is rewritten on every launch and the key refreshed
only when it changed, and `Include vk/*.conf` is added once at the top of
`%USERPROFILE%\.ssh\config`. `vk dev ssh-config --windows` prints the same block
without writing anything. Remote-SSH asks which platform a host it has not seen runs
and waits for the answer before installing its server;
`"remote.SSH.remotePlatform": { "vk-*": "linux" }` in the Windows VS Code user
settings answers it once for every environment, and `code` says so while it is missing.

```toml
[dev.editor.vscode]
state = "persistent"
home = "/home/dev"
extensions = ["rust-lang.rust-analyzer"]
reconcile = ["/workdir/scripts/editor-setup.sh"]

[dev.editor.vscode.settings]
"editor.formatOnSave" = true
```

`state` defaults to `persistent`; `ephemeral` ties editor storage to the
environment generation. `home` defaults to `/root` for root or `/home/<user>`.
For an image or build source, persistent mode supplies managed server storage;
do not also mount the same guest directory. For a compose source, declare the
server mount explicitly:

```toml
[dev.mounts.vscode-server]
source = "${state}/vscode-server"
to = "/home/dev/.vscode-server"
```

After Remote-SSH installs the guest server, a detached reconciliation installs
configured extensions, applies settings while preserving unrelated preferences,
and runs `reconcile` in the guest. Project reconciliation scripts can use
`VK_VSCODE_CLI` to address the installed server CLI. Reconciliation is separate
from VM readiness: check its status and log if the editor opens before extensions
are ready. `vk dev editor retry [--editor BIN]` retries in the foreground; the
environment must be up and the editor connected or connecting.

`vk dev code --reset-server` starts the guest's server over: it stops the server,
empties its data directory in the guest (`~/.vscode-server` for a stable build, the
channel's own directory otherwise — installed server, extensions, machine settings and
caches), forgets the reconciliation, and opens the editor. Remote-SSH
installs the server again when the window connects, and the reconciliation applies
`[dev.editor.vscode]` afresh. It works whatever holds the directory — vk's managed
storage, a mount you declared, or the environment itself. The environment keeps
running: nothing else in the guest is touched, `hooks.create` does not run again, and
windows already attached lose their server and reconnect. A reconciliation already
running must finish first; the command does not wait for it. `vk dev editor reset
[--editor BIN]` does the same without opening an editor; the environment must be up.

For other SSH clients and editors:

```sh
vk dev up
vk dev ssh
vk dev ssh -- uname -a
vk dev ssh-config
```

`ssh` does not boot the environment. `ssh-config` prints the run's stanza for an
editor, rsync or an `Include` in your own SSH config. It refers to keys and sockets
in the state directory, so removing that state invalidates it. Use `shell` when
you want an interactive session that also starts the environment.

With `x-virtkit.init: image` or `entrypoint`, the image's profiles control the login environment.
Set `x-virtkit.login_env` to `all` or a list of names to restore image and environment variables
at login. Include `PATH` to restore the SSH session's override. Run `vk dev refresh` to apply
changes.

## Lifecycle hooks

| Hook | Where and when |
| --- | --- |
| `init` | Host workspace, before a build or start attempt. |
| `create` | Guest, once per materialized environment generation. |
| `start` | Guest, each actual boot; not on reuse of a running environment. |

Guest hooks use the configured user, workspace and `exec-env`. `create` runs before
`start`. A successful required `create` is stamped for its generation; a failed
one is not. Recreating an image or its writable storage can create a new generation,
so `create` does not mean once forever for a checkout.

```toml
[dev.hooks]
init = ["./scripts/prepare-host.sh"]
create = { run = ["./scripts/setup.sh"], timeout = "10m" }
start = { run = "./scripts/start-dev.sh", cwd = "/workdir", required = true }
```

A hook may be a shell string, a direct argv array, a table with `run`, `cwd`,
`timeout` and `required`, or a table of named hooks. Named members execute
sequentially in name order, not in parallel. The default working directory is
the workspace. Timeouts accept seconds, `s`, `m` or `h`, for example `90s` or `10m`.
A required failure fails the operation. `required = false` reports the failure
and continues; a best-effort `create` is stamped even if it fails.

There is no attach hook. Put editor setup in `editor.vscode.reconcile` and ordinary
project commands in tasks. Review host `init` commands before running a newly
cloned config: they execute as your host user.

## Project tasks

Tasks declare a command and how it obtains an environment:

```toml
[dev.tasks.test]
run = ["make", "test"]
policy = "require"

[dev.tasks.test.env]
TEST_MODE = "local"
```

```sh
vk dev task test -- VERBOSE=1
```

Arguments after `--` are appended to the task command, and its exit status is
returned to the caller. An argv list avoids shell interpretation; a shell string
is also accepted. Tasks run from the guest workspace, with their `env` added to
the selected environment's `exec-env`.

| `policy` | Placement |
| --- | --- |
| `reuse` | Attach to an already running environment; fail if absent. |
| `require` | Bring up the selected environment first and leave it running. |
| `ephemeral` | Boot a throwaway VM for this command and tear it down afterwards. |
| `reuse-or-ephemeral` (default) | Use a running environment if available, otherwise a throwaway VM. |

`environment` defaults to `dev`. `reuse` may name a different environment for the
two reusing policies, allowing a small standalone fallback when the full
development environment is absent. `checkout` defaults to `shared`, which writes
through to the host checkout.

### Isolated pre-commit checks

For pre-commit checks, use a cached development build if it exists, otherwise
build a smaller checking stage, and discard file normalization performed by the
checks.

```toml
[dev.tasks.pre-commit]
run = ["./scripts/pre-commit"]
environment = "hook"
policy = "ephemeral"
checkout = "overlay"

[environments.hook]
build = { context = ".", dockerfile = "Dockerfile", target = "dev" }
cached-only = true
fallback = { target = "precommit" }
workspace = "/workdir"
user = "dev"

[environments.hook.exec-env]
PRE_COMMIT_ISOLATED = "1"

[environments.hook.mounts.gitconfig]
source = "~/.gitconfig"
to = "/home/dev/.gitconfig"
read-only = true
optional = true
```

The Dockerfile must supply both stages and the script must exist in the project.
A host hook or wrapper can invoke it with:

```sh
vk dev task -q pre-commit -- "$@"
```

`-q` suppresses task placement and reuse notes, plus pull, build and boot progress for an
ephemeral VM. Check output, warnings and errors still print. A failed build prints the end
of its log.

If the same script is the guest task, make its guest path run the checks directly
rather than dispatching itself into `vk dev` again. An environment flag such as
`PRE_COMMIT_ISOLATED` can distinguish that path.

`checkout = "overlay"` requires `policy = "ephemeral"`; configurations that could
attach to a shared running VM are rejected. The checkout gets a tmpfs overlay,
so its writes disappear with the VM. This does not make additional writable host
mounts disposable; declare those separately and read-only where appropriate.
Ephemeral tasks boot no service LAN and publish no endpoints. Use a standalone
image or build environment for them, and `require` when a task needs the normal
service environment.

## Host integration

Host integration is off by default:

```toml
[dev.host]
git-gui = true
```

`git-gui` enables the built-in policy for running `gitk` and `git gui` on the host
against the mapped workspace, with argument and environment filtering.

For other host commands, `wrapper` names a project dispatcher relative to the
workspace and `wrapper-env` lists environment-variable patterns it accepts. It runs in
the workspace; the directory the guest asked to run in reaches it as `$VK_EXEC_DIR`,
for it to check before entering it.
`git-gui` and a custom `wrapper` cannot both be configured; a custom dispatcher
can call `vk host-policy git-gui` itself. That reads `$VK_EXEC_DIR` relative to its own
working directory, so call it before changing directory, or unset `VK_EXEC_DIR` once you
have entered it.
When the environment has compose services, a command named `vk` never reaches the
policy or dispatcher: it is the primary's `vk-agent exec --service`, which the host
confines to this environment's services.

These are explicit host capabilities. A strict config schema does not sandbox a
host hook or custom dispatcher, and a writable host mount lets guest code modify
that data. Keep the shared config's mounts and host commands reviewable.

### SSH agent forwarding

A present `[dev.ssh]` forwards the host SSH agent into the guest and writes a
matching guest `~/.ssh/config`:

```toml
[dev.ssh]
keys = ["work"]

[dev.ssh.host."gitlab.example.com"]
user = "git"
key = "work"
```

Only the agent socket crosses into the guest — no private keys and no `~/.ssh`.
List `keys` (and/or a host's `key`) to restrict which identities the agent offers;
with none listed, the whole agent is forwarded. The whitelist is the union of
`keys` and every host's `key`, and each token is a key comment, a `SHA256:…`
fingerprint (as `ssh-add -l` prints), or a `.pub` path or `~/.ssh` basename.

The generated config sets `IdentityAgent` on `Host *` and on each listed host, so
`git` and `ssh` authenticate in both shell sessions and Remote-SSH / `vk dev ssh`
sessions (where `SSH_AUTH_SOCK` is not set). `IdentityAgent` needs an **OpenSSH**
client in the image; busybox and dropbear ignore it, though exec-session
forwarding through `SSH_AUTH_SOCK` still works with them.

Forwarding needs a running host agent — check with `ssh-add -l` — and takes effect
on the next boot, so run `vk dev refresh` after enabling it.

## Importing a devcontainer

```sh
vk dev init --from devcontainer
vk dev init --from compose
vk dev init --from dockerfile
```

These produce a starting config from the project's existing files. An existing
config is not silently overwritten: `--force` replaces the tracked config while
preserving its local files. Review the import report before using the result.

The importer translates supported sources, session settings, mounts, editor
settings and lifecycle commands. The main hook mapping is:

| Devcontainer field | virtkit field |
| --- | --- |
| `initializeCommand` | `dev.hooks.init` |
| `postCreateCommand` | `dev.hooks.create` |
| `postStartCommand` | `dev.hooks.start` |

Dev Container Features are not installed automatically; bake them into the image
or Dockerfile. Fold `onCreateCommand` and `updateContentCommand` into `create`
as appropriate. Move editor work from `postAttachCommand` to
`editor.vscode.reconcile`. Docker privilege and capability settings do not carry
over as equivalent microVM settings. Review ports as named endpoints and any
reported source/service/stage decisions rather than treating the import as full
devcontainer compatibility.

## Troubleshooting

Start with read-only diagnostics:

```sh
vk dev doctor
vk dev plan --explain
vk dev status --json
vk dev plan --diff
vk dev logs -n 100
```

`doctor` checks version/feature requirements, KVM and the VMM, external tools,
source and mount paths, endpoint ports, state access and referenced host variables.
It exits 1 when a check fails. `plan --format shell` shows the underlying run
shape for inspection, not a complete script to execute.

| Symptom | Next step |
| --- | --- |
| Workspace search found no config (exit 5) | Run `init` at the checkout root, `cd` into the project, pass `--workspace DIR` or set `VIRTKIT_WORKSPACE=DIR`. |
| Unknown key or invalid source combination | Check the error's file location, local overrides and schema; select one source. |
| Missing `${localEnv:NAME}` | Export it, add it to `local.env`, or declare an intentional default. |
| Wrong files or permissions in the guest | Inspect `workspace`, mount paths, the image's user and UID/GID build arguments. |
| Environment is out of date | Inspect `plan --diff`; use `refresh` to rebuild and restart. |
| Upgrade causes guest protocol/image incompatibility | Refresh the environment so its guest components match the current `vk`. |
| Runner endpoint is unpublished | Check `service status`, start the service, then inspect `endpoints` and `doctor`. |
| Editor opens without extensions | Inspect `editor status` and `editor log`, then `editor retry` with the editor connected. |
| Editor stuck on "Copying VS Code Server to host with scp" | Add GNU `wget` or `curl` to the image—BusyBox's `wget` rejects Remote-SSH's flags—then run `refresh`. |
| "The remote host does not meet the prerequisites for running VS Code Server", or extension installs fail with "Signature verification failed with 'ENOENT'" | The image has no FHS loader or libraries for the prebuilt glibc binaries Remote-SSH installs (Nix images in particular). Provide `/lib64/ld-linux-x86-64.so.2`, `/usr/lib64/libstdc++.so.6`, and libssl/libcrypto on the loader's search path, then run `refresh`; this repo's `.devcontainer/Dockerfile` does it with nix-ld. |
| Startup hook fails | Read its output and guest logs; fix the command, user or working directory before retrying. |
| Pre-commit overlay is refused | Pair `checkout = "overlay"` with `policy = "ephemeral"`. |
| Disk use keeps growing | Inspect `storage list --sizes` and `list --all`; reset or GC only data you intend to discard. |

Logs remain readable after exit. Filter with `--kernel`, `--agent`, `--guest` or
`--level warn`, and follow with `-f`. Use `--service NAME` for a service console.

## Command reference

All project commands accept `--workspace DIR`, `--dev-config FILE`,
`--environment NAME`, `--freshness POLICY`, `--cache-registry REF|DIR|none` and
`--cache-insecure` as global `vk dev` options. `--workspace` overrides `$VIRTKIT_WORKSPACE`.
With neither, `--dev-config` locates the workspace if supplied. Otherwise, a command that
needs a workspace searches from the current directory and exits 5 if it finds no config.
Use `vk dev COMMAND --help` for individual options.

| Command | Purpose |
| --- | --- |
| `init` | Import or validate a config; `--from`, `--image`, `--force`. |
| `up [NAME…]` | Ensure the environment, or named services or environments, are up, building what is needed; `--no-wait`. |
| `start [NAME…]` | Boot from what is already built (exit 3 when a build is needed). |
| `restart [NAME…]` | `stop`, then `start`. |
| `exec -- ARG…` | Run a command; `--dir`, `--user`, `--service`, `-t`. |
| `shell` | Boot if needed and open an interactive shell; `--service` opens one in a running service. |
| `code` | Boot if needed and open VS Code; `--editor`. |
| `editor status`, `editor log`, `editor retry`, `editor reset` | Follow or retry editor reconciliation, or start the server over, without booting. |
| `build` | Build the primary or `--service NAME` into cache. |
| `service up/down/reboot NAME`, `service status [NAME]` | Start, stop or reboot a compose service, or show its status. |
| `endpoints` | Show publication state; `--primary`, `--service`, `--json`; `--from-host` in the primary. |
| `open NAME` | Open an endpoint URL, or `--print` it. |
| `task NAME -- ARG…` | Run a declared project task. |
| `ssh -- ARG…`, `ssh-config` | Connect through or print the run's SSH setup; `--windows` for a Windows client. |
| `refresh` | Rebuild and restart; `--dry-run` only reports changes. |
| `status` | Running state and configuration match; `--json`. |
| `logs` | Read or follow primary/service console output. |
| `doctor` | Check the host and resolved requirements. |
| `plan` | Inspect the resolved config; `--explain`, `--diff`, `--format`, `--show-secrets`. |
| `stop [NAME…]`, `down` | Stop the environment and publishers, or named services or environments of this workspace; `--timeout SECONDS`. |
| `storage list`, `storage reset NAME` | Inspect storage or destroy a durable item's data. |
| `reset [NAME]` | Remove local boot images or select `--storage` / `--all`; `--dry-run`, `--yes`. `NAME` selects a stopped environment in this workspace. Use `vk reset NAME` for a stopped dev environment with a valid identity and no run recipe in any workspace. |
| `list`, `ls` | List this workspace's environments and secondary compose services. The default columns are NAME, STATUS, PID, MEM, ON_DISK and CREATED_BY, plus FLAGS when a row is flagged. Use `--columns` to select columns, `+workspace,+last_boot` to append them, or `all` to show every column. `--detail` shows a record per environment, or per service when its environment row is hidden, in the same format as `vk list --detail`. Use `--all` for host-wide state, `--wide` for full paths in WORKSPACE, `--no-sizes` to skip disk usage, or `--json` for JSON. |
| `delete [NAME…]`, `rm`, `remove` | Delete the current environment or named environments and services in this workspace. Like `vk delete`, it previews the deletion and asks for confirmation. Use `-y` to confirm or `-n` to preview only. `-f` stops a running environment before deleting it and implies `-y`. Stop the environment before deleting an individual service. From any workspace, [`vk delete NAME`](../README.md#manage-vms) removes a stopped environment's directory if it is directly under the dev state base and contains no run recipe, and [`vk clean --stale`](../README.md#manage-vms) the stale ones host-wide. |
| `schema` | Print the configuration JSON Schema. |
