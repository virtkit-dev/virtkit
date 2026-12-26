# A registry the hub manages (design)

Status: **in progress**. Implemented: migration steps 1 (registration and monitoring), 2 in
part (gc schedule and windows, read-only, the `gc` command, repository and flat store
deletes; not `delete-tag`) and 3 in part (an update on trial to a release the hub holds, one registry at a time; rollouts do not cover registries yet) and 4 in part (namespaces
and job tokens, 4a and 4b; see [its own section](#step-4-namespaces-and-job-tokens)). The rest
is proposed. Builds on [the fleet design](fleet-design.md).

A `vk-registry` enrolls with the hub as a node does and keeps a session open for monitoring
and control. In **managed** mode it keeps no database: besides content it stores only its enrollment and a
cache of what the hub sent, and every identity, key, scope, caption and policy comes from the
hub.

## Goals

- **One place to operate the fleet.** A registry's health, usage, gc and version show on the
  hub beside its nodes, and are changed there, with the same audit log and roles.
- **One identity layer.** People sign in once, on the hub; an API key is issued once, on the
  hub; a job's registry access is the hub's decision. `fleet-design.md` already wants the hub
  and the registry to share identities; this makes the hub the owner.
- **A registry is content and nothing else.** Losing its disk loses blobs, which a rebuild
  or a re-push restores. Nothing on it is the only copy of a decision.
- **Jobs are isolated by the hub.** The registry is one deduplicated store holding
  compartmented references. Which projects and refs may read, write or lock under which
  namespace is the hub's policy; the registry enforces the result and knows nothing of
  projects.
- **No trust in the hub beyond what the registry's config grants.** With hub tokens off,
  every registry request a job causes, the guest's through the credential proxy included,
  carries the node's own `[registry]` credential, and a job's `registry_credentials` from
  GitLab only mask its output. With hub tokens on, the hub mints each placed job a scoped
  token beside the registry's own credentials; in managed mode it issues every one. The
  registry's operator opts into either in its config; every other operation is typed and
  bounded by the registry's own config.

Out of scope: replicas, or a registry serving several hubs. Which content is trusted, and who
may sign it, belongs to [the trust model](trust-model.md): a namespace's write grant never
makes an image trusted.

## Modes

`mode` keeps its two values and gains a third. Configuration still rejects settings of another
mode, so a registry cannot end up half-managed.

| Mode | Who authenticates | State besides content |
|---|---|---|
| `shared-secret` | one token or one Basic pair | none |
| `accounts` | OIDC sessions, `vkr_` API keys, admins on the socket | `accounts/accounts.db` |
| `managed` | the hub: its tokens, and keys and sessions it vouches for | the enrollment, and a cache of what the hub sent |

`managed` replaces `accounts` for a registry in a fleet; `accounts` stays for one operated
on its own. `shared-secret` stays for local use.

## Enrollment

Same shape as a node's, so the hub's token issuance, pinning and audit are reused:

```sh
vk-hub token create --kind registry | ssh reg-1 vk-registry join https://hub.example.com --token -
```

- `join` generates an ed25519 identity under `<root>/hub/`, signs the token with it, and
  sends its hostname, for display only.
- Its public URL, which tokens and sign-in need, is not the registry's to claim: the operator
  binds it to the token (`vk-hub token create --kind registry --url
  https://reg-1.example.com`), and the hub refuses a URL another registry holds. Both come
  with hub tokens (migration step 4).
- The hub pins the key and answers with the registry's ID, which tokens name as `aud`. The
  registry gets the hub's **token-signing public keys** (several, for rotation) over the
  authenticated session, not at enrollment: they are what it checks tokens against, and a
  later change arrives the same way, signed by a key it already trusts.
- A token is issued for one kind. A node token cannot enroll a registry, nor the reverse, so
  the hub never mistakes one for the other.
- `vk-hub registries remove <id>` revokes the key and ends the session. `join --replace`
  re-enrolls, keeping the old identity aside as `vk node join --replace` does.

## Session

The registry dials the hub over WebSocket on TLS, as nodes do: it needs no inbound port
for control, and the hub never reaches into it. The handshake is the node's: version ranges,
a signature over the hub's challenge bound to the TLS connection, an incarnation ID. The
messages are their own (`RegistryMsg`, `HubRegistryMsg` in `vk-hub-proto`), since a registry
has no jobs, runner or admission.

**Registry → hub**

- inventory, when it changes: version, listen address and TLS, mode, the S3 view,
  upstreams, store filesystem and size, a hash of its effective config, what `[hub] allow`
  lists and whether updates must be signed; later, as an optional field, TLS certificate
  expiry;
- a report, when it changes: the desired state it applied and what it refused, its gc
  schedule and last gc, its last eight non-dry gc runs (even an unreported run can
  age out), the update under way;
- a heartbeat every few seconds: connections against `max_connections`, uploads in flight,
  locks held, the store's free space; later, as optional fields, requests and bytes in and
  out and relay traffic to upstreams;
- usage, every ten minutes and after a scheduled or hub-requested gc: stored and referenced
  bytes, tags and size per repository, and objects and size per flat store, as in
  `vk-registry status`. Separate flags identify unreadable flat stores and lists truncated
  at the reporting limit. Counts have millisecond timestamps. The registry queues up to
  eight unsent counts and drops the oldest on overflow. Stage data is planned as an optional
  field;
- outcomes: each command's result, until the hub acknowledges it; the last gc's rides in the
  report.

**Hub → registry**

- desired state, with a generation: the registry applies the newest one, and again after a
  restart, as nodes do:
  - retention and grace windows, and when gc runs (a schedule, or never); later (step 4),
    a retention per namespace prefix, within what the registry's config allows, sent only
    to a registry whose `[hub] allow` lists `gc`, which takes it only then;
  - whether writes are accepted (read-only for maintenance: a client's pushes, uploads and
    deletions are refused, but the pull-through relay still caches what a read fetches);
  - the token-signing keys, the revocation list, and the key table (see below);
  - each repository's caption;
- commands, journaled before they run so each runs at most once, with an ID and an expiry:
  - `gc [--dry-run]`, deleting a repository, and deleting a flat store's objects;
  - `update` to a release, run on trial and rolled back as a node's is. As for a node, that
    needs `vk-registry serve` under a supervisor that restarts it (systemd, say): a release
    that cannot reach the hub in time is ended by its alarm, and only a restart brings the
    previous binary back to roll it back.

The registry's config controls the listener, TLS, store root, upstreams and connection
limits. The hub only narrows what the config allows. The config lists what the hub may set
or send (`[hub] allow = ["read-only", "gc", "update", "flat", "delete"]`); anything
else is refused. gc deletes
too, since retention decides when an idle tag stops being a root: the hub and the registry
both refuse a retention or grace of 0 days, and the registry holds the hub's gc windows to
floors of its own: `min_grace_days`, default 1, and `[hub] min_retention_days`, none unless
set, for a registry that does not trust the hub with short retention (prefix windows: see
*Retention by prefix*). Neither floor bounds a manifest annotated with its own retention or
expiry, since any account with push rights sets those.

**Losing the hub does not stop the registry.** It keeps serving content, checking tokens
against the keys it pinned and the key table and revocation list it last received, and runs gc
on the schedule it last applied. What stops is new sign-ins and new tokens, which come from the
hub (see *Availability*).

## Authentication without a database

### Machines and jobs: hub-issued tokens

The registry becomes an OCI resource server: an unauthenticated request gets the standard
challenge

```text
WWW-Authenticate: Bearer realm="https://hub.example.com/v1/registry/token",service="9c2f4e1a7b3d5e60f1a2b3c4d5e6f708",scope="repository:d/wab-master/build-cache:pull,push"
```

and the client asks the hub's token endpoint for a short-lived token, presenting what it
holds and sending `service` back, which becomes the token's `aud`. This is the Docker/OCI
token flow: `oci-client`, `docker`, `podman`, `skopeo` and `crane` follow it as they are.
vk's own clients do not: the raw-HTTP requests in `vk-driver/src/registry.rs` (among them
`push_blob_zstd`, `detect_transparent_zstd`'s `/v2/` probe, `exists_batch`), the lock client
(`vk-registry/src/client.rs`) and the guest credential proxy (`vk-driver/src/regproxy.rs`)
send a static Basic or bearer credential and must learn to fetch and renew a token. Jobs and
nodes need none of that: the hub hands them their tokens over the session they already hold,
and they present them as that static bearer ([4a](#4a-tokens-for-placed-jobs),
[4d](#4d-node-tokens)).

| Client | Presents to the hub | Gets |
|---|---|---|
| a placed job | nothing: its node gets the job's token with the job; the guest reaches the registry through the credential proxy, which injects that token, never the node's own | the job's namespaces, until the job's timeout plus a margin (see [step 4](#step-4-namespaces-and-job-tokens)) |
| a node outside a job (`vk build` and its tools, image pulls and relays, `vk registry pull`, jobs gitlab-runner gives it) | nothing: the hub pushes the node its token over the node's session, and renews it (see [4d](#4d-node-tokens)) | what the registry's namespaces grant nodes, none by default, 1 hour |
| automation (task-rs outside the fleet, release scripts) | a hub API key, as Basic | the key's scopes, 15 minutes |
| a person's CLI (`docker login`, `vk registry push`) | a hub session token (`vk hub login`, proposed in `fleet-design.md`) | the person's scopes, 15 minutes |

The registry checks each token locally: signature against the pinned keys, `aud` is its own
registry ID, `exp` with a small skew, `jti` not in the revocation list, `sub` not among the
revoked subjects (a removed node, [4d](#4d-node-tokens)), and the requested action against the
scopes. No request waits on the hub.

### Keys presented directly

Some clients cannot follow the token flow: an `sccache` on `/s3/`, `curl`. For them the
hub sends a **key table** in desired state: per hub API key allowed to talk to this registry,
`sha256(secret)`, owner, name, scopes and expiry, no secret. The registry checks a bearer or Basic key
against it in memory, as `accounts.db`'s `api_keys` does today. It is a cache of the hub's
state, written atomically as one file, read at start, and replaced wholesale by the next
generation: nothing the registry writes, nothing to back up.

### People in the browser

The registry keeps its UI — `/browse`, `/upload`, `/settings/keys` — and serves it itself.
In `accounts` mode nothing changes. In `managed` mode only signing in moves to the hub:

1. an unauthenticated browser request redirects to the hub's
   `/registry/login?registry=9c2f4e1a7b3d5e60f1a2b3c4d5e6f708`;
2. the hub signs the person in with its own OIDC session, and redirects back with a one-time,
   one-minute token for this registry naming the user and their scopes;
3. the registry turns it into a session cookie it signs itself: an HMAC over user, scopes and
   expiry, under a key held in memory and regenerated at each start.

Sessions need no table: a restart signs everyone out, logout clears the cookie, and the
revocation list carries users to cut off before their cookie expires. `/settings/keys` lists
the person's hub keys for this registry, which the key table's entries name by owner, and
links to the hub to create or revoke one.

### Scopes

One rule set, on the hub: a person's grants, an API key's scopes, a job's namespaces. The
registry enforces them, now for every credential; it never decides who gets which.

Credentials that exist today keep their semantics: an API key's scope is still an exact
repository or an explicit `prefix/*` subtree, and `write` implies `read`. A hub token
carries prefix grants instead, cut at a path component as `prefix/*` is: `images` covers
`images/app` but not `images2`. A prefix grant covers every kind of reference under its
prefix alike: repositories, plain files under `/files/` and `/s3/` (as `files/<dir>`),
and locks and failure memos, whose names take the form `<prefix>:<key>` (see
[step 4](#step-4-namespaces-and-job-tokens)). Converting existing keys to prefix grants, if
ever, belongs to the import into managed mode.

Today any authenticated principal may use the lock API on any name; a token principal may
lock only under a prefix it holds `lock` on. The registry challenges a lock request with
`scope="registry:lock:<prefix>"`, and a client asks for that scope. The hub grants it in job
tokens from their namespaces, in node tokens, in tokens minted for an API key given `lock`
(automation takes locks), and in the key table for such keys.

A browser session lasts eight hours from sign-in, as today's do, and keeps the scopes it was
signed in with: a grant changed on the hub applies at the next sign-in, and only the
revocation list ends a session sooner.

That closes the gap `fleet-design.md` names: today every authenticated session reads every
repository. Under the hub, a person's scopes are their grants, so a submitted job's image check
means something.

## What moves where

| Today (`accounts`) | Managed |
|---|---|
| `users` | the hub's users, from its OIDC sign-in |
| `sessions` | stateless signed cookies |
| `api_keys` | hub API keys, sent as the key table; `vkr_` keys imported once (see below) |
| admins, on the Unix socket | hub roles: operator for gc, read-only, captions, enrollment tokens (the Registries page issues one), deletions and updates |
| `repo_captions` | the hub's, sent in desired state |
| `vk-registry gc` by cron | gc scheduled in desired state, its reports on the hub |
| failure memos and locks | unchanged for now: in memory on the registry, under the `lock` grant. They move to the hub later, as a step of their own after managed mode |

Hub keys must support `vkr_` keys. `vk-hub/src/store/keys.rs` knows only the `jobs` and
`capacity` scopes, with no repository globs. A key records its creator but has no owning
user, which a person's key needs. Its lifetime is capped at a year (`MAX_KEY_TTL`), while
a `vkr_` key may never expire: import must cap their lifetime or lift the cap for imported
keys. The hub keeps at most 256 keys, revoked ones included (`MAX_KEYS`).
`Db::api_key` accepts only keys starting `vkk_`, so a `vkr_` key would never match.

The admin socket goes: it serves accounts only, beside `accounts.db`. On the host,
`vk-registry status` and `vk-registry gc` keep working, since they open the store directly.
Leaving managed mode, when the hub is gone for good, is a config change back to
`mode = "accounts"` on the archived `accounts.db`; `vk-registry leave` forgets the hub. That
db is as of the import: users, keys and captions created on the hub since are not in it.

## On the hub

- Open **Fleet → Storage** and select a registry. Its **Overview** shows connection state,
  version, disk space, active connections and uploads, the last gc report and commands. It lists
  usage by flat store and groups the largest repositories by storage area and project.
  The write, gc and flat-store controls show reported state, pending hub requests and
  refusals. A requested flat store shows as active once a count started after the registry
  saved the request confirms the binding and its settings. Operators can change the
  write mode, request flat stores and schedule gc at intervals of 10 minutes or longer.
  A one-off run preserves the schedule. The update control shows the reported version.
- `vk-hub registries` (the list), `vk-hub registries show|remove`, `vk-hub registries
  read-only|gc-schedule|flat|gc|update`.
- Rollouts cover registries: `vk-hub release` holds `vk-registry` binaries as it holds `vk`,
  signed by the same off-hub key (`vk release-key sign --program vk-registry`). A registry
  whose `[hub] release_keys` names any key requires a signature by one of them (unless
  `require_signed = false`); one that names none takes unsigned releases. It
  refuses a downgrade unless its config allows it.
- Nodes' `[build] cache_registry` can name a registry by ID; the hub turns it into the URL
  bound at enrollment, and the node's tokens name that ID as `aud`.
- The audit log records enrollment, every command and every desired-state change, as for
  nodes, and every token issued to a person or an API key, never the token.

## Availability

The hub becomes a dependency of registry *authentication*, not of registry *serving*:

- tokens already issued work until they expire: a placed job's until its timeout plus a
  margin, at most `max_job_token_secs`, so a running job survives a partition as it does
  today; a node's own after an hour, also across a restart of the node; others after 15
  minutes;
- API keys presented directly keep working from the cached key table;
- browser sessions already open keep working until they expire or the registry restarts;
- new tokens and new sign-ins wait for the hub.

A node's token is renewed about 15 minutes before it expires, so a hub outage under 15
minutes costs the node nothing; a longer one stops what the node does with its own token once
that expires — image pulls, builds, the build cache — until its session is back, and the node
then says its registry credential expired rather than trying anonymously.

## Security

- With hub tokens on (and in managed mode, for every credential), whoever holds the hub's
  token-signing key reads and writes every repository. That is the trust the mode asks for,
  and nothing more follows from it: deletion (gc, repository and flat store deletes;
  `delete-tag` once it exists) and updates are off unless `[hub] allow` lists them, gc's
  windows never go below the registry's floors (set `[hub] min_retention_days` to bound
  retention, subject to the 3-day idle cap for legacy and older-generation build-cache tags
  in `vk-registry/DESIGN.md`), and, when `[hub] release_keys` names any key, updates install
  only releases
  signed by a key the hub does not hold. The hub's own refusal of 0-day windows does not count here: a compromised
  hub skips it.
- The registry takes the hub's token-signing keys, first ones and rotated ones, only from the
  authenticated session; a stolen enrollment token is useless after first use.
- The key table carries hashes only. A registry's disk holds no secret but its own identity
  key and its TLS key.
- A registry never runs anything but typed commands; there is no shell, as for nodes.
- One signing key serves all registries, so a token names its registry's ID as `aud`, and
  another registry refuses it.
- A registry that allows `update` with no `[hub] release_keys` trusts the hub with its binary:
  the hub can then install any release it holds, signed or not.

## Migration

Each release is opt-in on the registry and reversible by its operator on the registry host
alone. Client changes are listed below.

| Step | What the operator does | What changes for clients | Undo |
|---|---|---|---|
| 1. Registration and monitoring | `vk-hub token create --kind registry`, then `vk-registry join` on the registry host | nothing: same URL, same mode, same keys, same UI | `vk-registry leave`, then restart `serve`; the registry runs as before. `vk-hub registries remove <id>` drops it from the hub |
| 2. Steering | list `read-only` and `gc` in `[hub] allow`; set a gc schedule on the hub, and drop `vk-registry gc` from cron | nothing, unless the hub makes the registry read-only | drop them from `[hub] allow`, restart `serve`, and put the cron entry back; what the hub asked is no longer applied |
| 3. Updates | list `update` in `[hub] allow` and keys in `[hub] release_keys`; run `serve` under a supervisor that restarts it, from a binary in a directory the service user can write (either of `install-service`'s units: the `--system` one lets its account write the binary's directory when it owns it); sign `vk-registry` releases (`vk release-key sign --program vk-registry`) and add them to the hub | the registry hands over to the new version, refusing no connection; under `install-service`'s units the transfers open finish first (`[hub] update_drain_minutes`), elsewhere they are cut | drop `update` from `[hub] allow` and restart `serve`. A release that fails its trial is rolled back on its own; to go back after one succeeded, reinstall the previous binary, kept as `<root>/hub/releases/<sha256>` until the next update or `leave`; one older than 0.142.0 cannot read a sharded store, and one older than 0.144.0 cannot read [folded files](artifact-folding.md#before-a-downgrade). Before reinstalling a release older than 0.143.0, wait for running CI jobs to finish: that release refuses their tokens, so they would lose access to the registry's caches, images and artifacts. If the trial of 0.143.0 fails, the CI jobs started during the trial lose this access too |
| 4. Hub tokens | define namespaces on the hub; `[hub] tokens = true` on the registry, `gc` in its `[hub] allow` for the hub's per-prefix windows, and, if `[hub] min_retention_days` exceeds 2 days, `[[gc.prefix]] path = "ci-pipeline", retention_days = 2` set locally; `[registry] guest_credential = "job"` on nodes; for nodes ([4d](#4d-node-tokens)): grant nodes the prefixes they use (`--grant r:nodes`), and their own runner's jobs what they need (`--grant r:guests`), then name the registry to nodes from the hub and drop their local `[registry]` and its credential | jobs reach the registry with tokens scoped to their namespaces, guests through `registry.vk` including locks and files; nodes the hub names the registry to, with tokens of their own; other clients and their credentials keep working | `tokens = false`; nodes back to `guest_credential = "node"`, and to a local `[registry]` with a credential |
| 5. Managed mode | `vk-hub registries import`, then `mode = "managed"` | people sign in through the hub; imported `vkr_` keys keep working, and new keys come from the hub | restore `mode = "accounts"`: `accounts.db` is archived, not deleted, but holds nothing created on the hub since the import |
| 6. Locks on the hub | to be designed | — | — |

The reference below covers step 1 and the implemented parts of steps 2 and 3.
`delete-tag` (step 2) and rollouts across registries (step 3) remain proposed. Step 4 is partly implemented ([its own
section](#step-4-namespaces-and-job-tokens)), steps 5 and 6 are proposed; steps 1 to 3 do not
depend on them, so a registry may stay at step 3.

Step 4 runs in `accounts` or `shared-secret` mode, next to that mode's credentials. The
registry keeps its `Basic` challenge, so `docker login` goes on with a `vkr_` key; a job's
token, and one an admin mints, is presented unprompted, as a bearer or as a Basic password.
The challenge naming the hub comes with step 5.

In step 5, `vk-hub registries import 9c2f4e1a7b3d5e60f1a2b3c4d5e6f708 accounts.db` turns users
into hub users (matched on OIDC issuer and subject), keeps API keys working by importing their
hashes and scopes as hub keys (once hub keys can hold them; see *What moves where*), and moves
captions to the hub; then the registry restarts in `managed` and `accounts.db` is archived.

## Steps 1 to 3: reference

Enrollment works in both `shared-secret` and `accounts` modes without changing the
registry's database, keys, UI or serving when the hub is unreachable. The hub lists it on
its **Registries** page and through `vk-hub registries`.

**Enrolling.**

```sh
vk-hub token create --kind registry | ssh reg-1 vk-registry join https://hub.example.com --token - [--ca FILE] [--config FILE]
```

A token is issued for a node or for a registry (`--kind`, a node by default), and enrolls
nothing else: the registry has `POST /v1/registry/enroll`, a table of pinned keys of its own,
and its session at `GET /v1/registry/session`, so neither kind of peer is ever taken for the
other. `join` resolves the store root as `status` does (`--root`, `VK_REGISTRY_ROOT`, the
`root` in `--config`, the shared store) and creates `<root>/hub/` (mode `0700`) with the
registry's ed25519 key, the hub's URL, its CA bundle when given, and the registry ID the hub
assigns; it prints the ID. `--replace` enrolls an enrolled registry again, as a new one, the
old enrollment moved aside and put back if the new one fails. A `join` or `leave` waits for
another under way on the store, and a `serve` starting meanwhile waits for it, 40 s at most,
before it takes a request. A `serve` running unenrolled
picks up a first enrollment within a minute, and one started later connects at start; after
`--replace`, restart `serve`. Until then the original link stays with its hub, fails any
pending update and refuses further updates; a release on trial is not confirmed while
`--replace` is at work, and is once a new enrollment that failed put the old one back. It saves state in the directory moved aside
beside `hub/`. Remove `hub.replaced-<time>` only after the restart.

`vk-registry leave` deletes `hub/`. For the default store this directory normally lives
under `$XDG_DATA_HOME/virtkit/registry-server`. Other stores use `<root>/hub/`.
A running `serve` stops reporting within a few heartbeats. Restart it to use another
enrollment. The hub lists the registry as disconnected until `vk-hub registries remove <id>`.
Operators can also issue a registry token from the web UI's Registries page.

The session opens with the handshake every peer shares (hello, challenge, auth bound to the
TLS connection), then speaks `vk_hub_proto::registry`'s messages, version 1, or 2 between a
hub and a registry that both have deletes. `vk node` and
`vk-registry` share the client side in the `vk-peer` crate. The hub ends a session with a
`Refused` message when the registry was removed or a newer session took over; a registry the
hub no longer knows stops dialing and says to `leave` and `join` again.

**Monitoring.** The registry sends its inventory (version and binary sha256, listen address
and TLS, mode, the S3 view, upstream prefixes, store filesystem size, config hash,
`[hub] allow` list and signature requirement for updates) on connect and when it changes.
Heartbeats follow the hub's interval and report open connections, the connection limit,
uploads in flight, build-once locks held and free space. After each gc and every 10 minutes,
the registry reports `status` figures and its 256 largest repositories. A separate report
covers applied state and work in progress. The hub keeps the latest of each for
`vk-hub registries`, `vk-hub registries show <id>`, `/registries` and `/registry/<id>`.

**Steering.** Desired state carries, each optional, with a generation; the registry applies
the newest one, and again after a restart:

- `read_only` (`vk-hub registries read-only <id> on|off|default`): refuse writes — pushes,
  uploads, plain-file writes, deletions — after authentication, with 503 and `Retry-After`, while
  reads, sign-ins, key and caption management, the lock service and the pull-through relay's
  caching go on;
- `gc` (`vk-hub registries gc-schedule <id> --every 1d [--retention-days 7] [--grace-days 1]
  | --off`, at most every 10 minutes): the registry runs gc itself on that schedule, as
  `vk-registry gc` does. It refuses windows below its floors (`[hub] min_retention_days`,
  none unless set, and `min_grace_days`, 1). gc drops only tags already idle past their
  window when it runs, so a storage area's window of hours wants gc as often, as `--every 1h`;
- `flat` binds prefixes below `files/` to flat stores. Set the cap, eviction target and
  durability with `vk-hub registries flat <id> set <prefix> --cap 200G [--evict-to-percent 90]
  [--durable]`. Remove a binding with `vk-hub registries flat <id> remove <prefix>`.
  Operators can bind or unbind a prefix on the registry overview. For a non-CI area's fixed
  prefix, use its *Job access* row. See `vk-registry/DESIGN.md`, “Flat stores”.

  To set a binding, the registry must advertise `flat` and list it in `[hub] allow`.
  Older registries omit the capability. Removal needs neither support nor permission.
  Hub prefixes must be distinct and cannot nest. Local `[[flat]]` bindings take precedence.
  For a valid, permitted list, the registry reports overlapping requests and binds the rest.

  Changes take effect while serving. Eviction normally checks the cap once a second and
  backs off for 30 seconds after an eviction error. Unbinding leaves files on disk.
  Requests that already hold a store finish on it.

  An omitted `flat` field, as sent by older hubs, keeps the last valid request. An empty list
  clears all hub bindings. The registry refuses an invalid list in full and keeps the last
  valid request. If a store cannot open, the previous bindings stay active and the registry
  reports every requested prefix as refused. It retries before each ten-minute usage count.
  At startup, an open failure stops `serve`, as it does for `[[flat]]`.
  `vk-registry status --config` and `gc --config` read the same saved request as `serve`.

Commands are `gc` (`vk-hub registries gc <id> [--retention-days N] [--grace-days N]
[--dry-run]`, under the same floors), deletes and `update`, each journaled by the registry so one
redelivered after a reconnect is answered with its outcome rather than run again, and one a
restart interrupted is reported failed. The registry applies a desired-state field or runs a
command according to its local policy. Token keys and revocations require `[hub] tokens`.
Prefix retention requires `gc`. A request for read-only mode, gc, updates, flat stores or
deletes without the corresponding entry in `[hub] allow` is
refused, and reported as refused. An enrolled registry with no `[hub]` table is watched and
nothing more.

**Deletes.** `vk-hub registries delete <id> --repository <name>` removes the repository's
tags and its manifest and blob membership records. Child repositories stay intact. Gc can
reclaim unused blobs after their grace period expires. Deletion refuses symlinks along the
repository path and checks that every entry in its tags, manifests and blobs directories is a
regular file before removing any.

`vk-hub registries delete <id> --flat <prefix>` empties the flat store at `files/<prefix>`
and keeps its binding. The registry page asks operators to confirm deletes from *Flat stores*,
*Repositories*, or a flat store's *Job access* row. Job access offers deletion for a reported
store at the area's exact prefix. The overview shows delete buttons only for complete, valid
names in the ranked count. A count with totals alone provides no names to delete.

The hub groups repositories by storage area and by GitLab instance and project when the
area's path template contains those placeholders. It checks placeholder formats and strips
`files/` before matching file repositories against the template. If several areas match,
prefer the most fixed components, then the most components overall. Unmatched repositories
are grouped by the first component of the original name. A group delete lists the full names
that fit in one command. Changing that list requires fresh confirmation.
The registry reports up to its 256 largest repositories with tags or data and indicates when
there are more. After upgrading an older hub, wait for a fresh report before deleting from
the overview.

The registry must advertise delete support and list `delete` in `[hub] allow`. The hub
refuses to issue a delete otherwise and withholds pending deletes from older registries
that cannot read them. One command accepts up to 256 repository names totaling at most
256 KiB. The registry reports tags or objects removed and, for flat stores, bytes freed.
These counts include removals completed before a failure.

The registry journals deletes in `<root>/hub/deletes.json`. A registry rollback can rewrite
`state.json` without losing replay protection for deletes. The journal omits target lists,
though a failure message can name repositories that failed. The hub stops resending a
delete after its first acknowledgment.

The registry accepts up to 64 deletes at a time, counting both running deletes and those
awaiting a reply to their final outcome. This lets the registry report all their removal
counts before sending the corresponding outcomes. If an accepted delete has no final
outcome after a day, the hub shows its outcome as unknown. The hub still records a late
outcome while it retains the command. Once the command ages out, the hub replies that it
has forgotten it. Either reply ends reporting of that outcome and its counts.

Before rolling a registry back to 0.121.0, remove `delete` from its `[hub] allow` list.
That release rejects the setting at startup. It preserves the rest of the registry state and
leaves `deletes.json` intact for the next upgrade. Pending deletes can expire while the hub
withholds them from the older registry. An older hub can still manage its other commands,
but cannot list or send deletes. On a version 1 session the registry withholds delete
acknowledgments. It retains outstanding outcomes and counts until an upgraded hub records
the outcome or replies that it has forgotten the command.

**Updates.** `vk-hub release add <file> --version V --program vk-registry [--signature FILE]`
holds a `vk-registry` binary as `vk-hub` holds `vk` ones; nodes never update to it, nor
registries to a `vk`. `vk release-key sign --program vk-registry` signs one: its message
differs from a `vk` release's, so neither signature verifies as the other. The web UI's Updates
page (`/updates`) adds one too, uploaded or fetched from GitHub, as `vk-hub release fetch
--program vk-registry` does.
`vk-hub registries update <id> --release <sha256 prefix>` sends it, as does the web UI's
Updates page or the registry's page, once the operator confirms it. The hub refuses it first
when the registry's inventory says it would: its `[hub] allow` lacks `update`, or it takes only
signed releases and this one is not. The registry:

1. refuses it if another update is under way, if its version is older than its own (unless
   `[hub] allow_downgrade`), if its signature does not verify against `[hub] release_keys`
   when signatures are required (by default, once keys are listed), or if the installed
   binary — the one `serve` last started from outside `<root>/hub/` — is not in a directory
   its user can write; whatever `allow_downgrade` says, a registry whose image or artifact
   store is sharded refuses a release older than 0.142.0, which would find none of its blobs, and
   a registry whose artifact store has [folded files](artifact-folding.md), or whose configuration
   has an `[artifacts.fold]` section, refuses a release older than 0.144.0, which can read neither;
2. downloads it from `/v1/registry/releases/<sha256>` under its own signature, checks its
   digest and size, and its `--version`;
3. keeps the running binary under `<root>/hub/releases/`, waits for a gc under way, records a
   trial, and hands over to the release, `alarm(2)` armed in it past a two-minute deadline
   (below); last, once nothing is served here any more, it checks the release again against
   the stores the config file names then, and on a refusal takes everything back and undoes
   the trial;
4. the release, once in session with the hub, records confirmation, then installs itself
   over the installed binary's path by rename and reports the update done; a registry stopped
   in between finishes the install on its next start, unless the release cannot read a store
   its config names then.

The hand-over refuses no connection: the registry stops accepting, and its listening sockets
— the registry's and the accounts admin socket — pass to the release, new connections waiting
in their backlog meanwhile. With them go what only one process may hold: the accounts db,
closed for the release to open; the build-once lock table, its leases and failure records;
the OIDC logins under way; and the hub session. The table and logins hold owner tokens and
PKCE verifiers, so they travel through a memory file the release inherits, never the disk. A
request this process can no longer serve meanwhile — a lock change, an accounts lookup — is
answered 503 with `Retry-After: 1` and `Connection: close`, which the release answers on the
next connection. Artifact uploads get the same response. The registry waits up to 30 seconds
for active artifact writes to finish, then aborts the update if any remain. The directories
its stores are open on pass too, so a release that takes them serves the same stores,
whatever their paths name by the time it starts, and then ends as any registry does whose
store's path names another directory: with an error, for its supervisor to start it there.
What happens next depends on how `serve`
runs.

- **Under systemd** (`$NOTIFY_SOCKET` set: `install-service`'s units have `NotifyAccess=main`),
  the release starts beside the registry, takes the sockets and handed state, reports ready,
  and waits for permission to serve. If it is not ready within a minute, it is ended and the
  registry takes everything back and resumes serving. The registry remains the unit's main
  process while finishing open requests, including hours-long blob uploads and downloads, for
  at most `[hub] update_drain_minutes` (60 by default, 1 to 1440). It then names the release
  the main process (`MAINPID=`), waits for the manager to read it, and exits. If the release
  ends meanwhile, the registry exits with a failure so systemd restarts it. Connections
  accepted before hand-over receive their response and close; only those outlasting the
  drain are cut. Each process counts its own connections against `max_connections`. The
  release refuses further updates until the registry exits. Pending sign-ins finish on the
  release; a sign-in whose code the registry exchanged during hand-over must start again.
- **Otherwise** (an older unit, a container, a shell), the registry gives the requests open five
  seconds, then executes the release in its place with the sockets. Those still open are cut. A
  download that waits for the registry to rebuild its file gets a 503 and can be tried again.

A release from before this hand-over is executed in the registry's place, handed nothing, and
binds its socket afresh: the update drops open connections and refuses new ones until it
serves, as these updates did before.

Until then the installed binary is left as it is. Run `serve` under a supervisor that restarts
it (`vk-registry install-service`), from a binary in a directory its user can write: the
user unit as is, or the `--system` unit, which lets its account write the binary's directory
(an account owning it, such as `/opt/vk-registry/`, rather than a shared `/usr/local/bin`). A
release that crashes or hangs is restarted as the
previous binary, which hands over again up to three starts, then takes the registry back and
reports the update rolled back; at once if the release cannot read a store the config names then:
the release is older than 0.142.0 and the store is sharded, or the release is older than 0.144.0 and
the store has folded files.

## Step 4: namespaces and job tokens

Status: 4a, 4b and 4d are implemented (see *Step 4: reference*); 4c is proposed. This
step covers GitLab jobs, tokens an admin mints for automation and tests, and nodes' own
tokens (4d). Tokens for API keys and people's tokens come later on the same keys, format and
checks.

### Namespaces

The registry is one deduplicated store of blobs with compartmented references on top. A
**namespace** is a path prefix on one registry together with who may read, write or lock
under it. The hub holds namespaces per registry, in its database, and manages them with
`vk-hub namespaces` and on the Registries page. Every change goes in the audit log.

```text
namespace images       path = "images"                                    retention = default
  read        *
  write       gitlab gl, projects "infra/images", protected
namespace project      path = "p/{gitlab}/{project_id}"
  read write lock      own project, protected
  read                 own project, unprotected
namespace project-dev  path = "p/{gitlab}/{project_id}/dev"
  read write lock      own project
namespace wab          path = "wab"
  read write lock      gitlab gl, projects "wab/**", protected
  read                 gitlab gl, projects "wab/**"
namespace ci-cache     path = "ci-cache/{gitlab}/{project_id}/{protection}"
  read write           own project
namespace ci-pipeline  path = "ci-pipeline/{gitlab}/{project_id}/{pipeline_id}"  retention = 2d
  read write lock      own project, own pipeline
namespace ci-build     path = "ci-build/{gitlab}/{project_id}/{protection}/{scope}"  retention = 14d
  read write lock      own project
```

- **What a prefix covers.** A namespace's path covers every kind of reference beneath it,
  cut at a path component (`images` does not cover `images2`):
  - repositories `<path>` and `<path>/…`;
  - plain files `/files/<path>/…` and `/s3/<path>/…`, which the registry treats as the
    repositories `files/<path>/…`;
  - lock and failure-memo names `<path>:<key>`.
- **Subjects** select a job by project (`*`, `projects <path glob>`, or `project-id <n>`),
  by ref (a glob), or by protection (`protected`, `unprotected`). Project paths and IDs
  repeat across GitLab instances, so `projects` and `project-id` need `gitlab <name>` too.
  `own project` and `own pipeline` match any job: the path's template does the scoping, so
  a namespace granting either must have `{gitlab}` and `{project_id}` or `{pipeline_id}` in
  its path, which the hub checks when it stores the namespace. Granting `write` or `lock` by
  ref name requires `protected` as well: anyone who can push to a project can create a
  branch with any name.
- **Templates** are filled from the job's claims when its token is minted, from identifiers
  only, so two namespaces never collide:
  - `{gitlab}`, the name the hub gave the job's GitLab instance (see *Trust*);
  - `{project_id}` and `{pipeline_id}`, GitLab's numeric IDs;
  - `{protection}`, which is `protected` or `unprotected`;
  - `{scope}`, `all` unless the job's ref matches one of the namespace's isolated refs
    (`--isolate <glob>`), which then gets a scope of its own: `ref-`, the ref slugged to at
    most 32 characters, `-` and 32 hex digits of the SHA-256 of `<branch|tag>:<ref>`. Scopes
    are siblings, so no grant on one covers another. A job whose ref matches but whose kind
    GitLab did not name, or a job without a ref, fills no `{scope}` path in a namespace that
    isolates refs ([build caches](build-cache-design.md)).

  The hub checks a path at its longest filling against the registry's names (255
  characters, 16 components, none named `tags`, `manifests` or `blobs`), so no job's filling
  is refused for its length. A path cannot start with `held/`, where the registry records
  [shared images](../vk-registry/DESIGN.md#shared-images).

  Project paths select jobs but never name a namespace: they are not unique across GitLab
  instances, and a project's path changes when it is renamed or moved.
- **Grants add up.** A namespace nested in another adds grants on its subtree and never
  removes any. A job's grants are the union of every namespace that selects it.
- **There is no catch-all.** A token reaches only declared namespaces. A path outside every
  namespace is reachable only by the registry's own credentials and the hub's admins.
- **Deduplication stays global.** The same content pushed into two namespaces is stored once.
  A blob is served only through a repository the caller may read (`readable_through`).
  vk-registry has no `?mount=` blob mount. The manifest-reference mount requires read on
  another repository holding the blob; `shared-secret` mode records no membership, so it
  mounts nothing. That mount looks for the blob in the whole store before it walks the
  repositories the caller may read (`lib.rs`, `authorize_and_mount_manifest_blobs`). Both
  refusals look the same but take different times, which tells a caller whether the store
  holds a digest. For a token principal the registry skips the whole-store
  lookup, so the answer and its timing depend only on what the token may read; a token
  guessing digests then pays a walk per guess, bounded by `MAX_MANIFEST_REFERENCES` per
  manifest.
- **Sharing is explicit.** Build-once works between the jobs that share a namespace: a lock
  and the image it guards live in the same namespace. Two projects share builds only through
  a namespace both may write and lock in. The same content built in two namespaces is built
  twice and stored once.
- **Retention.** A namespace with a `retention`, in hours or days, has its tags dropped by
  gc once they sit idle longer than that; a pull or a re-push counts as use, as it does
  for every tag. The window is a gc
  window on the static part of the namespace's path, before its first placeholder, which
  the registry also knows on its own (see *Retention by prefix* below), and the hub sends it
  in desired state, in days rounded up and, when not whole days, in hours. For a registry that
  does not report support for hours, GC uses the window rounded up to whole days. The hub
  shows that window in the Cleanup column and resends the exact window after an upgrade. An
  older hub reads an area's window of hours as whole days, rounded up, and keeps only those
  when it rewrites the area. The hub refuses a retention on a
  path with a fixed component after a
  placeholder, or whose static part reaches another namespace asking for a different window.
  Under a window the registry's own config sets, a manifest's `org.virtkit.retention=keep` is
  ignored and an `org.virtkit.expires` later than the window is cut to it, since any job with
  write access chooses those annotations. Under a window the hub sets, both hold, so a hub
  cannot drop pinned tags.
- **The default set.** The hub starts with `ci-cache`, `ci-pipeline` and `ci-build` as above;
  the operator may change their paths and grants, within `ci-build`'s checks, and declares the
  rest. These three names are roles: the node stores a job's caches, pipeline content and
  build caches in the repositories they resolve to (see 4a, 4c and
  [build caches](build-cache-design.md)).

**Trust.** A job's claims (project ID and path, ref, protection, pipeline) are vk-gitlab's,
submitted by the relay it enrolled as ([design](gitlab-relay-enrollment.md)), and the hub does
not check them with GitLab. Each of them is a separate field of the job, so the hub bounds the
relay, not the fields one by one:

- The hub knows each GitLab instance it takes jobs from, by URL, under a short name it gives
  it (`vk-hub gitlabs add|approve|list|remove`). A relay is bound to the server its first
  inventory names, and the hub refuses its jobs whose `server_url` is not that server's, and
  every job of a server not approved.
- A project's jobs are accepted once an operator approved it for its instance, by ID; its path
  is recorded from its jobs.
- Protection and pipeline ID are trusted as vk-gitlab asserts them. A relay is trusted for
  the approved projects of its instance.

A compromised relay thus reaches only the namespaces of its instance's approved projects,
though within them it can claim protection.

### Tokens

- **Format.** A token is `vkt_<claims>.<signature>`: both parts base64url, the claims JSON,
  the signature ed25519 over the claims. There is no JWT library and no algorithm choice, and
  clients treat the token as opaque. The claims:
  - `kid`, the signing key;
  - `aud`, the registry ID;
  - `sub`, `job:<hub job id>`, or the admin who minted it;
  - `jti`;
  - `pipeline`, optional, as `<gitlab>/<pipeline id>`, with the instance's hub-given name;
  - `iat` and `exp`;
  - `grants`, a list of prefixes, each with its subset of `read`, `write` and `lock`.
  - `ci`, optional, contains the hub enrollment ID (`gitlab`), `project_id`, `ref`, `sha`,
    `before_sha`, `pipeline`, `job_id` and `job_name`. `ref_type` requires relay
    confirmation. Omitted `protected` means false. Commits are full hashes, omitted when
    unknown. `source` is what started the pipeline, e.g. `push` or `parent_pipeline`. The
    relay reads it from GitLab's API, so pipeline variables cannot change it. The hub omits
    `source` if the relay does not report one or the registry does not advertise
    `pipeline_sources`. The hub also omits `push` if GitLab does not report whether the ref is
    protected.
  - `dirs`, optional, lists `<root>:<path>` publication grants, each with `owned`, the number
    of path names making the entry a ref placeholder resolved to, when one did. They require
    `ci` with a commit;
  - `share`, optional, lists in `to` the branches the job may share its pipeline's files and
    images with. It requires `ci` with a commit on a relay-confirmed branch, and a registry
    advertising `shares`. The optional `any_protection` field lists targets in `to` that can
    receive the share even if their protection differs from the source branch's protection.
    The registry must advertise `shares_any_protection` to accept this field;
  - `images`, optional, gives the `ci-pipeline` image prefix of the job's pipeline. The hub
    adds it only when the namespace's path contains `{gitlab}`, `{project_id}` and
    `{pipeline_id}`, so that no other pipeline has the same prefix, and when the job can read
    and write there. It requires `ci`. The hub adds it only to the token for a registry that
    stores both the images and the pipeline's files, and only if this registry advertises
    `shares_images`.

  `ci` and `dirs` require a registry advertising `job_claims`.
- **Directory grants.** The hub config's `[[subject]]` tables grant directories of
  publication roots (`vk-hub/src/dirs.rs`). A subject matches an enrollment ID and a project
  ID or path glob. Optional filters are `ref_type`, `protected`, `refs`, `jobs` (job names
  may contain spaces) and `source` (pipeline sources such as `push`, `schedule`, `web` and
  `api`). Ref and job name globs match independently of `protected`. GitLab controls who
  can push to a branch. Set `protected` to filter by the status the relay reports.

  The relay uses the job token to read the source from GitLab's API because a pipeline
  variable can override `CI_PIPELINE_SOURCE`. If the subject or any route filters by source,
  the subject skips jobs with an unknown source, for example when the relay is too old or
  GitLab is unreachable.

  `{product}` expands once
  per configured product. `{branch}` preserves the branch name and `{ref_}` replaces `/` with
  `_`. Both require a relay-confirmed branch, at most one per template, and the grant records
  the entry it resolved to (`owned`). A grant covers what the job itself publishes. To let child
  pipelines write files of their parent pipeline, no grant is needed: use
  [`vk-agent share --to child --write`](../vk-registry/DESIGN.md#shares-with-child-pipelines).
  Nodes receive directory grants in `JobRegistry.dirs`, separately from `grants`.
  A job with directory grants waits for a node that can reach the artifact registry (below).
  It fails with a configuration error if its identity does not fit in a token, or if a token
  that contains only these grants exceeds the size limit.

  At startup the hub and registry reject `file`, `space` and `export` as root names, including
  products used in `{product}:`. These names remain valid below a root (`reports:qa/{product}/`).
  Before upgrading, rename any such root in `[[subject]]` and `[[publish.root]]` and move
  its contents on the registry.

  Before 0.143, a grant with `via = "delegation"` could be used only by a child pipeline to which
  the parent gave a delegation (`vk-agent artifact delegate`). Shares with child pipelines replace
  delegations. To upgrade:

  1. Remove every grant with `via` from `hub.toml` and from the stored subjects, and restart the
     hub. Remove the whole grant, not only `via`: without it, the job itself could use the grant.
     If a subject then has no grant and no share rule, remove the subject.
     If you leave such grants, the earlier hub does not start the jobs that have them once the
     artifact registry or the nodes are upgraded: they stay queued.
  2. Upgrade the artifact registry, the nodes and the relays, then the hub. The upgraded hub does
     not start if `hub.toml` still has a grant with `via`. It ignores these grants in stored
     subjects and keeps the others.
  3. In the CI files, use `share --to child`. If the child pipelines must publish, give their jobs
     grants of their own.

  The upgraded registry ignores these grants in the tokens of jobs already running. These jobs
  keep their other rights. Delegations that jobs created before the upgrade no longer work.
- **Routes.** A subject can replace `grant` and `share` with up to 32 ordered
  `[[subject.route]]` tables. Each route can narrow the subject's filters with `ref_type`,
  `protected`, `refs`, `jobs` and `source`. Omitted filters leave the subject's conditions
  in force. A route cannot contradict the subject's `ref_type` or `protected`. A route
  without filters must come last.

  For jobs that match the subject, the first matching route supplies the grants. An empty
  `grant` list stops the search too. If no route matches, the subject grants no directories.
  Grants from other subjects still apply. The share rules of all routes apply, whichever route
  the job takes.

  ```toml
  [[subject]]
  gitlab = "<enrollment ID>"
  project = 14
  ref_type = "branch"
  products = ["bastion", "accessmanager"]

  [[subject.route]]                # these publish nothing, not even under others/
  refs = ["mr/**", "integration/**"]

  [[subject.route]]
  source = ["schedule"]
  grant = [{ dir = "{product}:ci-iso/scheduled/" }, { dir = "{product}:ci-doc/scheduled/{ref_}/" }]

  [[subject.route]]
  refs = ["master", "wab-*"]
  grant = [{ dir = "{product}:ci-iso/{branch}/" }, { dir = "{product}:ci-doc/{branch}/" }]
  share = { from = "integration/{target}/*", issuer = "integration-push-commits" }

  [[subject.route]]                # every other branch
  grant = [{ dir = "{product}:ci-iso/others/" }, { dir = "{product}:ci-doc/others/{ref_}/" }]
  ```

  A route with a share rule needs `ref_type = "branch"` and `refs`, either on the route or
  inherited from the subject. If the route or subject sets `protected`, both branches must match
  that setting. The rule matches jobs by branch (`from`) and job name (`issuer`), regardless of
  which route grants the job access to directories. In the example, `integration-push-commits` on
  `integration/master/fix` can share files with the pipeline on `master` even though the route
  for integration branches grants no directories.

  The node sets two variables that override job variables of the same name.

  - `VK_PUBLISH_DIRS` lists the job's publication grants as a JSON array in token format.
    Each grant has `dir` and may include `owned` and `trust`. The array is `[]` without
    a pipeline space or grants.
  - `VK_PIPELINE_SOURCE` gives every job the source the relay obtained from GitLab, or an
    empty string if unknown.

- **Stored subjects.** Use `vk-hub subjects` to manage named subjects in the hub
  database without restarting the hub (`vk-hub/src/dir_subjects.rs`).
  `set <name> --file <path|->` accepts one `[[subject]]` table or just its keys.
  `check --file <path|->` validates the same input offline. Use `-` for stdin.
  `show <name>` prints a `[[subject]]` table and `remove <name>` deletes a stored
  subject. `list` shows subjects in placement order.

  The hub checks stored subjects as it checks `hub.toml` subjects. Each stored
  subject and each of its routes can have up to 64 entries apiece in `refs`, `jobs`
  and `source`. The subject can list up to 64 `products` and
  occupy up to 16 KiB as JSON. The hub stores up to 256 subjects in addition to
  those in `hub.toml`. Each change to stored subjects advances their generation
  and creates an audit entry. Changes to `hub.toml` leave the generation alone.
  On `set` and `remove`, `--expect <generation>` requires an exact match.

  In the hub UI, viewers and operators can open **Fleet → Storage → Directory
  subjects** to inspect each subject's TOML and **Test a job**. Operators can
  add, edit and remove stored subjects. The hub checks the generation on every
  save and removal.

  Each placement pass takes a snapshot for issuing tokens. It applies subjects
  in file order from `hub.toml`, then stored subjects in name order. Changes apply
  on the next pass. Issued tokens keep their directories until they expire.
  For jobs with directory grants or a right to share, the token audit entry
  includes the stored subjects' generation when it is nonzero.

  `explain --gitlab <name> [--project <path>] [--project-id <n>] --ref <ref>
  [--ref-type branch|tag] [--protected] --job <name> [--source <source>]` shows matching
  subjects, each selected route, grants, owned entries, overlaps and the combined grants
  and branches to share with. Supply a project path, an ID or both. `explain` checks the size
  of a sample token with no other grants. Placement checks the actual job
  identity and token size. The registry still defines its own publication roots.
- **Share rules.** A `[[subject]]` can let the pipelines of other branches share files with the
  branches listed in `refs`. When a job pushes its commit to a target branch, the pipeline
  started by that push receives the [share](../vk-registry/DESIGN.md#shares).

  ```toml
  [[subject]]
  gitlab = "<enrollment ID>"
  project = "group/product"
  ref_type = "branch"
  protected = true
  refs = ["main", "release-*"]
  share = { from = "integration/{target}/*", issuer = "push-commits" }
  grant = [{ dir = "product:ci-iso/{branch}/", trust = ["promoted"] }]
  ```

  A subject with a share rule must set `ref_type = "branch"` and `refs`. Directory grants are
  optional. `from` matches source refs. It may contain `{target}` once, with no `*` before
  it. The target must match `refs`. For example, `integration/release-2/fix` shares with
  `release-2`. Without `{target}`, each matching source can share with every other branch
  named literally in `refs`.

  `issuer` matches the name of the job that shares the files. A matching job in the subject's
  project, on a relay-confirmed branch matching `from`, gets its target branches in
  `share.to`. A token can list at most 8 branches. Exceeding this limit or the token size limit
  fails the job with a configuration error. The job cannot share with another branch if GitLab
  does not report whether the source branch is protected. Anyone who can push can choose branch
  and job names. Only the pipeline started by the push to the target branch can receive the files.

  **By default, the source and target branches must have the same protection in GitLab.**
  Anyone who can push to an unprotected branch controls what its jobs build. The pushed commit
  does not prove that the jobs built the shared files from that commit. If `main` is protected,
  protect `integration/main/*` too.

  If the subject or route sets `protected`, the hub allows only source branches that match that
  setting. Otherwise, the rule allows both protected and unprotected sources. The registry checks
  for a mismatch when the target pipeline requests the share. If the branches differ, the registry
  refuses the request.

  Protecting a branch against deletion in GitLab also gives its pipelines access to protected
  CI/CD variables. If you protect a target branch only against deletion, you can let unprotected
  branches share with that target by setting `protection = "any"` in the share rule.

  ```toml
  [[subject]]
  gitlab = "<enrollment ID>"
  project = "group/product"
  ref_type = "branch"
  refs = ["dev-*"]
  share = { from = "integration/{target}/*", issuer = "push-commits", protection = "any" }
  ```

  The exception applies only to targets that match the rule's `refs`. A stricter rule for the
  same target does not override the exception. The hub rejects `protection = "any"` if the
  subject or route sets `protected`.

  Do not use this exception for branches that publish releases or share with release branches.
  Anyone who can push to the source branch controls what its jobs build. A grant with
  `trust = ["promoted"]` accepts files shared from an unprotected branch. A grant with
  `trust = ["protected"]` rejects the received path. However, the grant accepts a new export
  or share that a job on the protected target branch makes from those files.

  Jobs that issue shares under this rule wait until the artifact registry supports
  `protection = "any"`. If you remove the setting, existing shares keep the exception until
  they expire three days after creation.

  Up to 0.144, the target branch had to be protected, and the source branch did not. To upgrade:

  1. Set `protected = true` on every subject or route that has a grant with `trust = ["promoted"]`,
     unless unprotected branches may publish there. Otherwise, as soon as the artifact registry is
     upgraded, an unprotected branch that matches `refs` can receive files from another unprotected
     branch, and publish them under this grant.
  2. For each protected target, protect the source branches unless you plan to set
     `protection = "any"`. Until you enable the exception, the upgraded registry blocks shares
     from unprotected branches to protected targets.
  3. Upgrade the hub first, then the artifact registry and the nodes. An older hub reports a
     branch as unprotected when GitLab omits its protection status. On an unprotected branch,
     an older node skips receiving the share when a job needs a shared image or a compose
     service installs from a shared file.
  4. To share between unprotected branches, remove `protected = true` from the subject or the route
     that has the share rule. Upgrade both the hub and the registry before you remove
     `protected = true` or add `protection`. Keep `protected = true` wherever step 1 requires it.
     An older hub rejects `protection` and requires `protected = true` for share rules.
     An older registry lets unprotected branches share with protected targets.

  If you shared files or images with another branch before the upgrade and the target pipeline
  has yet to receive them, share them again. The upgraded registry rejects those pending shares.

  Every job of the receiving pipeline can read the files. Any of its jobs with a grant on a
  directory can publish them there.

  A job that a share rule names as `issuer` waits for a node that reaches the artifact registry
  (below) and announces `artifact_shares`, and for the registry to announce `shares` in its
  current session. Other jobs run meanwhile. On nodes with two tokens, the artifact registry's
  token carries `share` with the directory grants. The jobs of the receiving pipeline do not
  wait: on a node older than 0.143, they do not find the files or the images.

  Releases 0.136 to 0.142 had `handoff` rules instead of share rules. To upgrade from one of
  these releases:

  1. Remove every `handoff` rule from `hub.toml` and from the stored subjects, and restart the
     hub. Otherwise, once the artifact registry or the nodes are upgraded, the earlier hub does
     not start the jobs that these rules name as `issuer` or in `publishers`: they stay queued.
  2. Upgrade the artifact registry, the nodes and the relays, then the hub. The upgraded hub
     does not start if `hub.toml` still has a `handoff` rule. It ignores the `handoff` rules
     left in stored subjects and keeps the directory grants of these subjects.
  3. Add the share rules. An earlier hub does not start if `hub.toml` has a share rule.

  The upgraded registry ignores the `handoff` rights in the tokens of jobs already running.
  These jobs keep their other rights. With a relay older than 0.138, the registry refuses to
  give the files to the receiving pipeline, because the relay does not report that a push
  started this pipeline.

  Before going back to an earlier hub or artifact registry, remove the share rules from
  `hub.toml` and from the stored subjects. An earlier hub cannot read a subject that has a
  share rule. An earlier registry refuses the whole token of a job that may share files.

  A grant with `trust = ["protected"]` accepts only exports sealed by a job on a protected ref,
  and shared files when the job that shared them ran on a protected ref. A grant with
  `trust = ["promoted"]` accepts only files that the publishing pipeline received from a share.
  What a child pipeline received from its parent (`vk-agent share --to child`) is not accepted.
  When a job shares under a share rule, the registry gives the files and images only to a pipeline
  that a push started, at the shared commit.
  The relay reads from GitLab's API what started the pipeline. If the relay cannot tell, the
  pipeline receives nothing.
  The push passes the share token as a pipeline variable. Restrict GitLab's *Minimum role
  to use pipeline variables* to users allowed to push to the target branch.
  This setting also applies to `git push -o ci.variable=…`.
- **The artifact registry.** Every job's pipeline space and publication directories are in
  one registry, whichever registry its node uses for images, so the jobs of a pipeline meet in
  one store:

  ```toml
  [artifacts]
  registry = "<registry ID>"   # vk-hub registries list
  ```

  Without a configured ID, the hub chooses a registry only when exactly one accepts
  tokens at a bound URL and has announced `artifacts`. The hub records and audits its
  choice. If a second candidate appears or the chosen registry stops serving artifacts,
  granted jobs wait, even if another registry is now the only candidate. Switching stores
  would leave running pipelines without their earlier jobs' files.

  Removing the registry clears the choice. A configured ID replaces it once that registry
  enrolls. With several candidates, name one. To switch registries, stop new pipelines or
  let running pipelines finish first. Their spaces stay in the old store. Set
  `[artifacts] registry` and restart the hub. Remove `[artifacts]` before downgrading
  the hub because earlier releases reject the table.

  Upgrade the registry first and the hub last. Even without `[[subject]]` grants,
  the hub includes valid job identities (`ci`) in tokens for registries advertising
  `job_claims`. Older registries reject these tokens. A job gets a pipeline space
  when its node reaches the artifact registry and its token carries `ci`. The
  registry's `[artifacts] quota` and `cap` apply. See the
  [upgrade order, sandbox and migration guide](artifact-import.md#moving-a-file-servers-tree-to-publication-roots).

  The node must announce `job_tokens`, `dir_grants` and `artifact_space` in its current
  session. The artifact registry must announce `job_claims` and `artifacts` in its current
  session and have applied a signing key.

  If the node uses a different image registry, that registry must also have applied a
  signing key. The node must announce `artifact_registry`. Both the hub and the node
  require HTTPS for a different artifact registry unless its address is `localhost` or a
  loopback IP, to keep tokens from crossing hosts in cleartext. Older nodes without
  `artifact_registry` can use only their own registry for artifacts. Elsewhere their jobs
  get no space or directory grants.

  With separate registries, the image token carries no directory grants. The job start
  includes `JobRegistry.artifacts` with the artifact registry's ID, URL, CA and a second
  token. It has the same subject and expiry and carries the job's identity and directory
  grants only. The job page shows both token IDs. The node forwards the guest's
  `/artifacts/` requests with that token and sends everything else to its own registry.

  Each token is held to the size limit alone. Where a job's directory grants and its other
  grants for the artifact registry do not fit one token, a node of that registry gets them
  in two as well, if it announces `artifact_registry`; one that does not is passed over.
  Directory grants that fit no token of their own fail the job, whichever node it would have
  gone to.

- **Signing keys.** The hub keeps them under `<data_dir>/token-keys/`, each with a `kid`.
  `vk-hub token-keys rotate` adds a new key and publishes it; with a fleet root pinned, a
  registry accepts the new key only once it has a root certificate
  ([the trust model](trust-model.md)). The hub signs a registry's tokens with the new key
  only once that registry reports a generation that includes it, and with the old key until
  then. The old key stays published until the longest token it signed has expired, then goes.
- **Distribution.** The public keys reach registries as an optional `token_keys` field of
  desired state, which the hub fills in when it sends. A rotation bumps every registry's
  generation. The registry keeps the keys with the rest of its applied state in
  `<root>/hub/state.json` and restores them before it serves, so a restart does not wait for
  the hub.
- **Checks.** The registry checks a token against those keys in memory, with no request to
  the hub:
  - its `kid` is known and its signature verifies;
  - `aud` is the registry's own ID;
  - `exp` has not passed, allowing 60 seconds of skew;
  - its `sub` is not a revoked subject, as a removed node's ([4d](#4d-node-tokens));
  - the request falls under a grant.

  A revocation list by `jti` comes later; until then a job's token is valid until it expires.
- **Opting in.** The registry turns tokens on with `[hub] tokens = true` and announces it in
  its inventory; the hub mints tokens only for registries that do. The registry takes a
  `vkt_` token as a bearer or as a Basic password. In `accounts` mode it is checked as a
  token, before `vkr_` keys; in `shared-secret` mode, beside the shared secret.
- **Which registry.** A node reports its `[registry]` URL in its inventory. The hub matches it
  against the URL bound to each registry at enrollment
  (`vk-hub token create --kind registry --url …`; `vk-hub registries set-url` for registries
  already enrolled). A node whose registry is unknown, or does not take tokens, gets jobs
  without a token.
- **Minted by an admin.** `vk-hub registries token <id> --grant <prefix>=<rwl> [--pipeline
  <p>] [--ttl <d>]` mints a token for automation and tests. Its `sub` names the admin, not a
  job, and it carries a `pipeline` claim only when given one.
- **Minted for the hub's own writes.** Uploading an install medium
  ([fleet design](fleet-design.md#install-media)), the hub mints itself a token with `sub`
  `hub:media`, for the target registry alone, granting write on the prefixes of the two
  repositories the medium is tagged in (`[<path>/]files/sha256` and `[<path>/]files/win-media`;
  without a path, `sha256` and `win-media`), for at most 12 hours, and streams the file to the
  registry's file put (`PUT /files/<dir>/<name>`, vk-registry's `DESIGN.md`), over https or
  plain http on loopback only. It needs no `[hub] allow` value: it is an ordinary write the
  hub could already mint a token for.
- **Audit.** The hub logs every token it issues, by `jti`, job or admin, registry and grants,
  never the token itself. The token is not stored with the job: the spec on the hub stays
  redacted.

### 4a: tokens for placed jobs

- **Minting.** `place()` mints the token when it places a job and sends it in `JobStart` as
  an optional field. The token is opaque to the node, so the field also carries what the node
  needs to route:
  - the registry ID, the token and its expiry;
  - the grants, as in the token, for discovery (4b);
  - the repositories the `ci-cache` and `ci-pipeline` namespaces resolve to for this job,
    when they select it.

  Namespace paths are absolute paths on the registry: the repository prefix of the node's
  `[registry] repo` does not apply to them.
- **Job claims.** For registries advertising `job_claims` in their current session,
  `ci.gitlab` identifies the relay's enrolled instance. If the job's identity fails
  validation, the hub omits `ci`.
- **Lifetime.** It lasts the job's timeout plus 15 minutes, for the caches and artifacts
  stored after the last step, up to the hub config's `max_job_token_secs` (86400, 24 hours,
  by default). A job allowed to run longer loses registry access once the cap passes.
  - There is no renewal, so a running job survives a hub partition as it does today.
  - The guest never sees the token, and the node drops it when the job ends. A copy taken
    from the node stays valid until it expires.
- **On the node.**
  - `[registry] guest_credential = "job" | "node"` chooses what the guest's credential
    proxy injects. The default is `"node"`, which is today's behaviour. `"job-or-node"`
    ([4d](#4d-node-tokens)) is `"job"` for placed jobs and lends jobs a local gitlab-runner
    gives the node its guest token.
  - With `"job"`, the guest proxy runs for every job, whatever `proxy_guests` says. A job
    that arrives without a token gets a proxy that answers every request with 403. It never
    falls back to the node's credential.
- **The CI cache.** It moves to the repository `JobStart` names for `ci-cache` and is stored
  with the job's token, under `"node"` too. Protection becomes part of the repository path,
  so an unprotected job cannot overwrite a protected cache. The tag is the sha256 of the key
  alone. Existing caches miss once. A start without a token names no cache repository. A
  job whose start names none keeps today's caches (`ci-cache/<host>/<project>`, with the
  node's credential); only under `"job"` does it run without caches, with a warning in its
  trace.
- **Unchanged in this step.** These keep the node's credential: image pulls and relays
  (a `pipeline/` pull uses the job's token, as its publication does),
  `vk build`'s build cache, and the build-once locks and failure memos `vk` takes around a
  build. Under `"job"`, a node without its own credential uses the placed job's token for image
  pulls, relays and locks; this includes nodes using the registry their hub names
  ([fleet design](fleet-design.md#hub-settings)). Pulling a job's image with a read token for
  its namespace (`images` for most) is
  the next step, as `fleet-design.md` intends. Nodes' own tokens
  ([4d](#4d-node-tokens)) cover these outside a job, and after a job's token expired.

### 4b: registry access from inside a job

- **The proxy.** When it injects a job token, the credential proxy forwards `/lock/`,
  `/files/` and `/s3/` as well as `/v2/`. With the node's credential it keeps refusing anything
  outside `/v2/`, since that credential is not scoped. The proxy filters no namespace
  itself: the registry enforces the token. A job whose token reaches its pipeline's artifact
  space (`JobRegistry.space`, sent only to a node announcing `artifact_space`) also gets
  `/artifacts/`, with GET, HEAD, PUT and POST, at the hub's artifact registry: the node's own,
  or the one `JobRegistry.artifacts` names, with that token and nothing else.
  - It sets no response timeout of its own: `/lock/acquire` long-polls for up to an hour by
    default, and a blob or file transfer takes as long as it takes.
- **Locks for a token principal.**
  - Every name in a request to any `/lock/` endpoint must be `<prefix>:<key>` under a
    prefix the token holds `lock` on.
  - `x-vk-lock-pipeline` must be absent or equal the token's `pipeline` claim; when absent,
    the registry takes the claim. A token without the claim may take locks, but
    `/lock/fail` and `/lock/fail-status` answer it 403.
  - In-job tools leave `x-vk-lock-pipeline` out. The claim is `<gitlab>/<pipeline id>`,
    while today's clients send a bare `CI_PIPELINE_ID` (`jobctx::pipeline_identity`), so a
    header they set would be refused.
  - Failure memos are keyed by name and pipeline, for every caller: a record under pipeline
    B leaves pipeline A's. With both checks a job neither records nor clears another
    pipeline's memos.
  - The tokens of one subject (a job) hold at most 256 live locks together. An acquire that
    would take more is answered 429 at once rather than waiting, so a job cannot grow the
    lock table every acquire scans.
  - Nothing a token starts outlives it: the registry cuts an acquire's wait, a lease and a
    memo's TTL to the token's remaining lifetime, and checks the token's expiry again before
    it grants a lock someone waited for. Without a token, a wait or a lease can run up to 24
    hours.
  - Releasing and renewing still need the owner token the registry minted, as today.
- **Areas.** A namespace may have an `alias` (`vk-hub namespaces add … --alias task-cache`),
  one repository name component, unique on the registry. On the proxy, `job/<alias>` stands
  for the namespace's path as filled for the job, so a tool names one fixed path whatever its
  project or protection, and protected and unprotected jobs stay apart when the path has
  `{protection}`:

  ```text
  namespace task-cache  path = "task-cache/{gitlab}/{project_id}/{protection}"  alias = task-cache
    read write lock     own project
  ```

  - The proxy maps `job/<alias>` at the start of an OCI path (`/v2/job/<alias>/…`), a plain
    file's (`/files/job/<alias>/…`, `/s3/job/<alias>/…`) and a lock name's path part
    (`name=job/<alias>/…:<key>`, decoded as the registry decodes it). The mapped URL goes
    through the proxy's checks again. Any other path is forwarded as it is; `job/…` naming no
    alias of the job is refused with 403 and not forwarded.
  - No other query parameter is mapped: an OCI cross-repository mount's `from=job/<alias>/…`
    reaches the registry as it is.
  - Only requests are mapped. The registry answers with real names, an upload's `Location`
    among them, which the proxy forwards unchanged, so a client continues on the real path.
  - No namespace's path may start with `job`. The hub refuses an alias while one stored
    before that rule has such a path, and gives no job any alias until it moves.
  - The hub sends a job's areas (`JobRegistry.areas`) only to a node announcing
    `registry_areas`; on an older node `job/…` reaches the registry unmapped, which refuses it
    unless a grant covers that path.
- **Discovery.** The node gives every job using `"job"` these variables:
  - `VK_REGISTRY=http://registry.vk`;
  - `VK_REGISTRY_NAMESPACES`, the job's prefixes with their rights, e.g.
    `p/gl/42=rwl images=r ci-pipeline/gl/42/1234=rwl`;
  - `VK_REGISTRY_CACHES`, the job's aliases with the rights on their prefix, e.g.
    `task-cache=rwl`;
  - `VK_REGISTRY_AREAS`, the same under its older name;
  - `VK_ARTIFACTS`, the job's pipeline space, `space/<gitlab>/<project id>/<pipeline id>`,
    when it has one, where `vk-agent cp`, `ls`, `rm` and `artifact` work
    ([GitLab CI](gitlab-ci.md#pipeline-files)).
- **In-job tools.** task-rs takes `vk: http://registry.vk/job/task-cache` as its cache:
  entries under the alias and lock names `job/task-cache/<namespace>:<key>`. For sccache,
  set `SCCACHE_ENDPOINT=$VK_REGISTRY/s3 SCCACHE_BUCKET=job SCCACHE_S3_KEY_PREFIX=<alias>
  SCCACHE_REGION=auto SCCACHE_S3_NO_CREDENTIALS=true`. `auto` supplies the required region.
  The proxy supplies the credential.
  On the registry, bind the alias's namespace to a flat store, so its many small entries are
  plain files under one size cap rather than tags: for a namespace whose path is
  `sccache/{gitlab}/{project_id}/{protection}`, add `[[flat]] prefix = "sccache"` with a
  `cap` to the registry's config and restart it, or, with `flat` in its `[hub] allow`,
  run `vk-hub registries flat <id> set sccache --cap 200G` or enter `200G` and select
  *Bind a flat store* on the area's *Job access* row. All projects then share that cap,
  each under its own path. Entries cached before are not carried over.
- **Build caches.** A job's builds cache per project, protection and scope in `ci-build`, and
  a namespace may give chosen refs a scope of their own: see the
  [build caches design](build-cache-design.md).

### 4c: pipeline caches and captures

- **The namespace.** `ci-pipeline` gives every job of a pipeline read, write and lock on its
  own prefix. Jobs of the pipeline pass content to one another through it, and the first job
  to need something builds it once while the others wait for it. Inside it, the layout is
  fixed, so the node finds its way without asking the hub:
  - `<prefix>/cache`, the pipeline's caches, one tag per key;
  - `<prefix>/images/<name>`, the images a job built from its own context
    ([the pipeline images design](pipeline-images-design.md)) and the services it captured
    ([the disk images design](disk-images-design.md), §3), each tagged `job-<job id>` by the
    job that made it and `current` for the last one published.
- **Caches from `.gitlab-ci.yml`.** A cache whose key starts with `vk-pipeline/` goes to
  `<prefix>/cache` instead of `ci-cache`, tagged with the sha256 of the rest of the key.
  `policy`, `when` and `fallback_keys` behave as for other caches, and a job may mix both
  kinds. Under gitlab-runner, off the fleet, the same entry is an ordinary cache, so a
  pipeline keeps working there.
- **Captures.** `vk-agent snapshot <service> --offline --as pipeline/<name>` pushes to
  `<prefix>/images/<name>` with the job's token. In a later job's compose services,
  `pipeline/<name>` names `current`, the last build or capture published under the name. The
  disk images design covers capture and publication;
  this step gives them a namespace and a credential.
- **From inside the guest.** The same namespace is reachable through `$VK_REGISTRY`, as OCI
  content, files or locks, for tools that want more than one archive per key.
- **Compared with GitLab artifacts.**
  - Content is deduplicated against everything in the registry.
  - It travels between the fleet and its registry, not through GitLab.
  - GitLab's artifact size limit does not apply.
  - Locks come with it.
  - Its use does not follow `needs:` or `dependencies:`.

  Artifacts stay for what GitLab must hold: reports, downloads, `expire_in`.
- **Lifetime.** The hub does not see when a pipeline ends, so expiry is by time: the
  namespace's retention, 2 days idle by default. A job that uses a capture or a cache keeps
  it alive. The hub sends that window to the registry, which refuses it if its
  `[hub] min_retention_days` is longer. Such a registry sets it in its own config,
  `[[gc.prefix]] path = "ci-pipeline", retention_days = 2`, a prefix that must follow the
  namespace's path if the operator changes it; the hub may then only lengthen it.
- **Without the hub.** A job the hub did not place has no pipeline namespace and no token for
  one: the node offers it neither `vk-agent build` nor `vk-agent snapshot`, and refuses
  `pipeline/<name>`.

### 4d: node tokens

Status: implemented (see *Step 4: reference*): node and guest grants, revoked subjects, the
hub's delivery and renewal of node and guest tokens, nodes keeping them, the requests `vk`
makes of the registry carrying them, and the guest proxy lending the guest token. A node
using the registry its hub names holds no credential of its own
([fleet design](fleet-design.md#hub-settings)), so outside a placed job it reaches the
registry as nobody: `vk build` and its tools build, `vk registry pull`, `virtkit/` bundles,
the Docker relay, a job gitlab-runner gives it, and a pull after a job's token expired. This
step gives each such node a token of its own, so that `[registry] token_file` and its shared
secret can go.

- **Grants.** Namespaces grant nodes as they grant jobs, with two subjects of their own:
  `nodes`, every node, and `node <id>`, one node by the ID it enrolled under. `*` keeps
  selecting every *job*, never a node.
  - A node grant goes only on a namespace whose path is literal, without placeholders, and
    that reaches no root a namespace reserves for its scopes: a node has no project, pipeline
    or protection to fill one with.
  - A node's grants are the union of every namespace granting it, as a job's are.
  - None by default. Naming a registry to a node says where it is and which CA to trust, not
    what the node may read there; the operator grants each prefix nodes use:

    ```sh
    vk-hub namespaces add REG images --path images --grant r:nodes
    vk-hub namespaces add REG docker --path docker.io --grant r:nodes
    vk-hub namespaces add REG warm-cache --path build-cache --grant rwl:nodes
    ```

    A relay's prefix (`docker.io`) and wherever bundles live are granted like any other.
    Write and lock on a shared cache trust every node granted them to fill it.
- **The token.** Same format, keys and checks as a job's: `sub` is `node:<id>`, `aud` the
  registry, `exp` an hour after `iat`, a fresh `jti`, the node's grants, and no `pipeline`.
  The `sub` prefix tells node from job: no new claim, which older registries would refuse.
  With `lock` a node takes, renews and releases locks; without a pipeline it records no
  failure memo, and does not try to.
- **Delivery.** The hub pushes the token over the node's session, in a message of its own,
  to a node whose protocol version takes it: the registry's ID and URL, what the token is
  bound to, its expiry, and the token, or an explicit clear when the node is to hold none.
  It is not a hub setting: settings are kept, reported and shown, and a token must be none
  of those. The hub mints one when the node connects, once it knows which registry the node
  uses and that registry has applied a signing key; renews it about 45 minutes in, with
  jitter; and mints again when the registry the node uses, its URL or the node's grants
  change.
- **Removal.** Removing a node records, in the same write, its subject `node:<id>` as
  revoked in the desired state of every registry taking tokens, and the hub sends it. A
  registry refuses every token of a revoked subject, keeps the revocation with the rest of
  its applied state across a restart, and drops it once no token for that subject can be
  live: after the longest any token lives (a week) and the skew. Minting for a node and removing it are serialized, so
  no token is minted after the removal commits. A registry cut off from the hub honors the
  removal only once it gets it: until then a token taken before stays valid until it
  expires, an hour at most. The hub mints node tokens only for a registry announcing it
  honors revoked subjects.
- **On the node.** The node keeps its token in `<state_dir>/node/registry-access.json`
  (`0600`, written whole by rename), bound to its enrollment, the registry's ID and URL and
  the CA it trusts there, so a restarted node, or a `vk` command run on it, uses it while
  it is valid, the hub unreachable or not. Once it expires the node says so and refuses,
  rather than reaching the registry anonymously. It goes on removal, a new `join`, or a
  change of registry; a renewed token reaches commands, relays and locks already running.
  Which credential a request carries:

  | Request | Credential |
  |---|---|
  | anything outside a placed job | the node's own `[registry]` credential if it has one; else its token |
  | an ordinary image pull for a placed job, the node holding no credential of its own | the job's token; the node's once the job's expired |
  | the job's pipeline content, CI cache and build cache | the job's token only; expired, it is an error |
  | a placed job's guest | the job's token only; none or expired, refused |
  | a guest of a job gitlab-runner gives the node | a guest token, below |

  A job token's refusal (403) is never retried with the node's token: only expiry falls back,
  and only for ordinary image pulls.
- **Guests of gitlab-runner jobs.** A credential proxy grants its guest everything the
  credential it injects may do, so it never injects the node's token. The hub mints a second
  token beside it, same `sub`, its own `jti`, whose grants are the node's narrowed to what
  namespaces grant guests, with a third subject, `guests` (`--grant r:guests`), none by
  default: where a guest grant's prefix and a node grant's lie one under the other, the deeper
  prefix gets the rights both hold. It is shared runner access, not a project's: nothing a
  guest controls fills it. The hub sends it with the node's token, renewed with it, and none
  when namespaces grant guests nothing. The node lends it with `guest_credential =
  "job-or-node"`, which the hub names to every node taking tokens of its own (`"job"` to older
  ones): a placed job's guest gets the job's token only, none or expired refused; a
  gitlab-runner job's guest gets the guest token through `registry.vk`, on the paths a job's
  token reaches (`/v2/`, `/lock/`, `/files/`, `/s3/`), read again for each request so a
  renewal reaches a running job, and a proxy refusing everything while the node holds none. `"job"`
  keeps refusing a job without a token. Removing the node revokes both.

  ```sh
  vk-hub namespaces add REG warm-cache --path build-cache --grant rwl:nodes --grant rw:guests
  ```
- **Compatibility.** A hub sends node tokens only to nodes that take them, and mints them
  only for registries that honor revoked subjects; an older registry keeps serving jobs' and
  its own credentials. A node with an older hub keeps today's behavior, and uses a token it
  still holds until it expires. No fallback to a shared secret.

The steps, each its own change: node grants on namespaces; revoked subjects in registries'
desired state; delivery and renewal on the hub; the node keeping its token; one resolver
choosing the credential for each kind of request, with renewal reaching long-lived clients;
build and image paths carrying it; the guest token for gitlab-runner jobs; and end-to-end
tests in `tests/fleet-registry-e2e.sh`.

### Retention by prefix

A gc window on a prefix is the registry's own setting first, so it works with or without a
hub:

```toml
[[gc.prefix]]
path = "ci-pipeline"
retention_days = 2   # or retention_hours = 48
```

- A prefix sets the idle window for tags beneath it. GC caps that window at 3 days for
  legacy and older-generation build-cache tags. A locally configured window can be shorter
  than `[hub] min_retention_days`. That floor applies only to hub windows when configured.
- The hub may set a window on a prefix from a namespace's `retention`, and sends it only to
  a registry whose `[hub] allow` lists `gc`; the registry takes hub windows only then. The
  hub may lengthen a window the config sets, never shorten it (a shorter one leaves it in
  place), and on any other prefix its window must be no shorter than
  `[hub] min_retention_days`, when set, nor than the closest config window covering that
  prefix, or it is refused. A `[[gc.prefix]]` window of more than a day on `images`, or a
  `[hub] min_retention_days` above a day, thus keeps a compromised hub from expiring the
  `images` namespace in a day.
- Without a window of its own, a prefix takes the closest window covering it, else the
  store-wide one.

### Implementation order

1. Failure memos keyed by name and pipeline. It stands alone and fixes today's API too.
2. The token codec in a crate shared by the hub and the registry: claims, grants, minting
   and checking. It reuses the ed25519 verification vk-registry already links through
   vk-peer.
3. The hub:
   - GitLab instances, and jobs keys bound to one with their ceilings, refusing a bound
     key's jobs outside them;
   - signing keys, with rotation that waits for registries;
   - namespaces: store, templates, CLI and page;
   - the admin mint, and the audit of issued tokens.
4. The protocol:
   - `token_keys` and per-prefix retention in `DesiredState`;
   - `tokens` in the registry's inventory;
   - the `[registry]` URL in the node's inventory;
   - the URL bound at registry enrollment, and `set-url`.
5. The registry's checks:
   - `[hub] tokens` and the token principal;
   - grants on `/v2/`, plain files and `/lock/`;
   - the pipeline check, and locks and memos bounded by the token's lifetime;
   - no whole-store lookup when mounting for a token;
   - retention by prefix in gc, from `[[gc.prefix]]`, and from the hub when `[hub] allow`
     lists `gc`, within the floors.
6. Minting in `place()`, and `JobStart`'s field: token, grants and cache repositories.
7. The node: `guest_credential`, and the CI cache in the repository `JobStart` names, with
   the job's token.
8. The proxy forwarding `/lock/` and plain files under a job token, and the two variables
   (4b).
9. `vk-pipeline/` cache keys, and captures under `images/` with the job's token (4c).
10. End-to-end tests in `tests/gitlab/fleet.sh`:
    - a guest push outside its grants is refused;
    - a lock outside its prefixes is refused;
    - a failure memo for another pipeline is refused, and does not clear that pipeline's;
    - a proxy holding the node's credential still refuses `/lock/`;
    - a pipeline cache is shared between two jobs of one pipeline and not with another
      pipeline;
    - a job whose project ID and path disagree with its key's ceiling is refused.

## Step 4: reference

The hub's side of step 4; the registry's is in
[vk-registry's design](../vk-registry/DESIGN.md).

**GitLab instances.** `vk-hub gitlabs add <name> <url>`, `gitlabs list` and
`gitlabs remove <name>` keep the instances the hub takes jobs from, by a name of lowercase
letters, digits and `-`, which namespaces call `{gitlab}`. A URL is normalized (lowercase
scheme and host, no default port, no trailing `/`) and names one instance; an instance a
relay is bound to is not removed, and a removed instance's name is not reused while the egress
records of its projects remain. `gitlabs list` shows each enrollment's ID. Re-enrolling under
the same name or URL assigns a fresh ID. Only relays can submit GitLab jobs, and only for
approved projects on their server ([Placed jobs](fleet-prototype.md#placed-jobs)).

**Namespaces.** `vk-hub namespaces list|show <registry> [<name>]`, `namespaces add <registry>
<name> --path <template> [--retention <n>h|<n>d] [--isolate <glob>] [--isolate …] --grant
<rights>:<subject> [--grant …]` (adding an existing name replaces it) and `namespaces remove
<registry> <name>`, audited under the registry. A registry holds at most 64 namespaces, a
token's grants. A path is a repository name whose components may be `{gitlab}`,
`{project_id}`, `{pipeline_id}`, `{protection}` or `{scope}` whole; it starts with a fixed
component. `--isolate` needs `{scope}` in the path, and a namespace takes at most 32 of them;
an older CLI replacing a namespace keeps its isolated refs. A namespace whose path holds
`{scope}` reserves its root, its path's leading fixed components: the hub refuses any other
namespace whose path could, at some filling, lie above, at or under it, since grants add up
and would reach the scopes there. A namespace stored before keeps its place; only a new or
changed one is refused, naming the conflict. Tokens are not revoked, so one minted before the
change keeps its grants until it expires; `namespaces add` says so. Rights are some of `r`,
`w`, `l`. A subject selects nodes or jobs. `nodes` selects every node, `node <id>` the node
enrolled under that ID, and `guests` the jobs nodes run for their own gitlab-runner, within
what their node is granted ([4d](#4d-node-tokens)): these go only on a path without
placeholders, none by default, and a hub that does not know them ignores them, never taking
them for grants to jobs. Any other subject selects jobs, comma-separated terms that must all
hold:

| Term | Selects |
|---|---|
| `*` | any job, never a node |
| `own project`, `own pipeline` | any job, the path naming its own through `{gitlab}` and `{project_id}` or `{pipeline_id}`, which the hub checks |
| `gitlab <name>` | jobs from that instance |
| `projects <glob>`, `project-id <n>` | that project, beside `gitlab <name>`: `*` stays within a path component, `**` crosses them |
| `ref <glob>` | that ref; with `w` or `l`, only beside `protected` |
| `protected`, `unprotected` | that protection |

A retention (an hour to 3650 days; `--retention-days <n>` sets it in days too) covers the path's leading fixed components, so the path has no
fixed component after a placeholder, and it is refused where it would reach into another
namespace asking for another window. A registry that first takes tokens gets `ci-cache`
(`ci-cache/{gitlab}/{project_id}/{protection}`, `rw:own project`) and `ci-pipeline`
(`ci-pipeline/{gitlab}/{project_id}/{pipeline_id}`, `rwl:own project, own pipeline`, 2 days)
and `ci-build` (`ci-build/{gitlab}/{project_id}/{protection}/{scope}`, `rwl:own project`, 14
days), once; their names are the roles that name a job's cache repository, pipeline prefix and
build prefix. A registry seeded before `ci-build` was a default gets it once on its own,
unless a namespace holds its name or root. A `ci-build` path must hold `{gitlab}`,
`{project_id}`, `{protection}` and `{scope}`, and its grants select only `own project`; its
prefix reaches a job as `build_prefix` only on a node announcing `job_build_cache`
([build caches](build-cache-design.md)). A node announcing `job_media` gets a second token with
each placed job, granting read on the `sha256` prefix, including `files/sha256`. Its grant
comes from no namespace. It shares the job token's subject and lifetime, so subject revocation
affects both. A window below the registry's `min_retention_days`, when it sets one,
such as `ci-pipeline`'s 2 days, takes effect only on a registry whose `[[gc.prefix]]` allows
it: the hub may only lengthen a registry's own window.

**Registry URLs.** `vk-hub token create --kind registry --url <url>` binds the enrolling
registry to the URL its clients reach it at; `vk-hub registries set-url <id> <url>|--none`
changes it, with `--ca <file>` the PEM CA its certificate chains to there, which the hub gives
the nodes its `registry` setting names the registry to (without, they check it against their
system roots; unbinding drops it), and `registries show` prints it with whether the registry
takes tokens. A URL is
`http(s)://host[:port]`, and one host and port belong to one registry whatever the scheme. A
URL another registry took before the token was spent is not bound, and the audit log says so.

**Signing keys.** The hub keeps them in `<data_dir>/token-keys/` (`0700`, each key `0600`),
creating the first when a registry first takes tokens. `vk-hub token-keys list` and
`token-keys rotate`. A registry with `[hub] tokens = true` gets every key in its desired
state, and its namespaces' retention windows when gc is in its `[hub] allow`. A new key signs
a registry's tokens once the registry reports applying the generation that first carried it;
a superseded key is retired, its file removed, once it has signed for no registry for longer
than any token lives (7 days and the skew), at the next sync or the hourly sweep: a registry
that has not applied the newer key keeps the older one in use. `max_job_token_secs` in `hub.toml` (60 to
604800, 86400 by default) caps a token's lifetime.

**Minting.** A job of a relay still enrolled and bound to an approved server, placed on a node whose inventory names a registry
URL the hub binds and says it uses job tokens, on a registry that takes tokens and applied a
key, gets a token: its grants from that registry's namespaces, `sub` `job:<id>`, `pipeline`
`<gitlab>/<pipeline id>` when the job names a pipeline, living its timeout plus 15 minutes up
to `max_job_token_secs`. Anything missing, the job goes without. Each issue is audited under
the registry by jti, job and node, never the token, which the hub stores nowhere. `vk-hub
registries token <id> --grant <prefix>=<rights> [--grant …] [--pipeline <gitlab>/<id>] [--ttl
1h]` mints one for automation and tests, audited the same way.

**Revoked subjects.** Removing a node (`vk-hub nodes remove`) records `node:<id>` as revoked
in the same write, and sends the hub's revoked subjects to every registry that takes tokens
and announces it refuses them, in its desired state; the registry keeps them with the rest of
its applied state. The hub drops a subject a week and the skew after revoking it, the longest
any token lives, and sends the shorter list.

**Node tokens.** In a session at protocol version 7, once the node's inventory names a
registry URL the hub binds, the hub sends the node its own access: the registry's ID and URL,
the SHA-256 of the CA it names the registry with, and a token with `sub` `node:<id>`, the
node's grants from that registry's namespaces, no `pipeline`, living an hour. It mints one only
for a registry that takes tokens, announces it refuses revoked subjects and has applied a
signing key, and when something grants the node; otherwise it sends an explicit clear, except
while the registry has yet to apply a key, when the node keeps what it holds. It renews the
token 40 to 50 minutes after minting it, mints again when the registry's URL or CA or the
node's grants change, and looks again every 5 minutes. Minting reads the node's row under the
lock its removal takes, so none is minted once the removal commits. Each issue is logged by
jti, never the token, and audited under the registry unless it renews the same access; so is
a clear withdrawing access the session granted.

A node keeps what it was sent in `<state_dir>/node/registry-access.json` (`0600`, replaced by
rename) with its hub and node ID, and drops it on a clear, a new `join`, a refusal saying it
was removed, or a change of the registry the hub's settings name. A config whose `[registry]`
comes from those settings, never one the file sets, reads it again whenever it changed, and
only for that registry's URL and the CA the settings pin; once expired, it is an error, not
an anonymous request.

Each request `vk` makes of the registry — bundles, `vk registry pull`, the Docker relay, the
CI cache, build locks and failure memos, and `vk build`'s base images on its host — picks its
credential again: a job's token while
live; past its expiry, an error for the job's own content (`pipeline/` images, its CI
and build caches), the next one for anything else; then the section's own `token_file` or
Basic pair; then the node's token. A refusal of the job's token is final. A lock held across a
renewal is renewed and released with the new token; a memo is never recorded with the node's,
which names no pipeline. The guest proxy `proxy_guests` runs lends the section's own credential
only, never the node's token. A base image on another host, and a direct pull after the relay
declined, go anonymously. A build cache (`[build] cache_registry`, `--cache-registry`) at the
registry's origin naming no credential of its own takes the node's token and the registry's CA;
its own credential, or any other destination, is left as configured. The tools build keeps its
`--cache-registry none` and reads the node's token as any other `vk` on the host does.

**Web UI.** `/registries` lists each registry's name, bound address, connection status, free
storage and job access: *off* (no `[hub] tokens`), *Setup needed* (no bound address or applied
signing key), *Updating signing keys* (a newer key exists; the applied key still signs), or
*Configured* with a storage-area count. The UI calls namespaces storage areas. Version, mode
and ID are on the registry's page.

A registry's page has three tabs. *Overview* (`/registry/<id>`) is what it reports and what
the hub asks of it. *Job access* (`?tab=access`) lists its storage areas, each with who may
read and who may publish there in plain words ("Projects under wab/ [gl], protected branches and
tags only · can coordinate builds"), rules for nodes after those for jobs ("Every node",
"Node build-01"). The instance is omitted while it is the hub's only one;
rules bound to none show `[every server]` while it has several. The areas kept for CI, `ci-cache`,
`ci-pipeline` and `ci-build`, are folded under *Managed by CI*. It says when cleanup after inactivity
does not apply, because the registry's `[hub] allow` lacks `gc` or the registry refused a
window, and links to the registry's audit log. Operators choose *Add a storage area* to enter
its name, path, alias, cleanup window in hours or days, access rules and refs to keep apart. Adds and edits use
the syntax and checks of `namespaces add`. Each non-CI area's *Edit* link opens the forms to
change or remove it. CI areas can only be managed from the CLI.

The forms post to `/registry/<id>/areas`. Removal requires confirmation. A change or removal
must match the revision shown on the page. The registry's audit log records each successful
operation under the session's principal.

For areas outside *Managed by CI*, the *Flat store* column uses the path up to its first
placeholder, such as `sccache` for `sccache/{gitlab}/{project_id}/{protection}`. It shows
the hub's requested binding and cap at that prefix, or the parent binding that covers it.
The row includes the registry's last reported usage when available and flags pending or
refused bindings. A store reported at or above the prefix without a current hub binding
may come from the registry's `[[flat]]` or an earlier binding. Otherwise the row shows
*none*, with an explanation if the path lacks a fixed prefix or stores below it prevent
a binding there.

Operators can bind a free prefix or resize or unbind an exact hub binding from the row.
The row uses the same registry action as *Flat stores* on the overview, where operators
can enter a prefix directly. If the area has an alias and a job access rule, its row shows
`job/<alias>`. If jobs can also write there, the row shows sccache settings when a reported
or requested flat store covers the area. It omits the settings if the registry refused the
current request for that store. If the settings would otherwise appear but the registry
reports S3 is off, the row shows a warning instead.

When `sccache` is free as both a name and an alias, operators can open the sccache preset
(`?tab=access&preset=sccache`). It fills in `sccache` for both, sets the path to
`sccache/{gitlab}/{project_id}/{protection}` and the access rule to `rw:own project`, and shows
the job environment variables. To cap the cache, bind a flat store from the saved area's row
when the prefix is available and the registry supports and permits `flat` in `[hub] allow`.
For a local binding, set `prefix = "sccache"` and a `cap` in a `[[flat]]` table and restart
the registry.

*Settings* (`?tab=settings`) shows the configured registry URL. For each signing key sent to
a registry that accepts hub tokens, it shows whether the key signs its tokens, is applied,
awaits being applied, or was replaced and is kept while its tokens may be live.

## Open questions

- **Key table size.** Bounded by the hub's 256 keys today; a fleet with per-project keys in the
  thousands would rather have the registry ask the hub per unknown key and cache the answer.
- **Several registries.** A pull-through cache per site would want the same management; does
  one hub token name several registries (`aud` a list), or one per registry as proposed?
- **Child pipelines.** A child pipeline receives images of its parent only from a share
  (`vk-agent share --to child`). It has no direct access to its parent's `ci-pipeline` namespace:
  GitLab does not say in a job's payload which pipeline is the parent, so the job's token cannot
  name it.
- **Locks on the hub.** Decided in principle, not designed: the build-once lock service moves to
  the hub after managed mode, which would let a lock span registries. The open part is how a
  lock outlives a hub restart.
