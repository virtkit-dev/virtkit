# vk-registry design

`vk-registry` is a central OCI Distribution server for virtkit runners. It provides these
services behind one listener:

- a content-addressed OCI store shared by all runners;
- a pull-through cache for upstream registries;
- a leased lock service that coordinates build-once work across runners;
- plain files for build caches such as `sccache` (over S3) and for install media and other
  artifacts (`/files/`), backed by the same blob pool; and
- optionally, a separate store for the files a pipeline's jobs share and publish
  (`/artifacts/`, see "Pipeline artifacts").

The server is intended to run on a dedicated host or as a user service. Local virtkit use
does not require it: `vk` uses the same `Store` implementation directly for its default
on-disk build cache.

The design favors a single authoritative process and a local filesystem over external
coordination services. Writes and garbage collection are coordinated on that host, and
individual file publications are atomic. Multi-replica operation is explicitly out of
scope.

## Architecture

The `vk-registry` crate contains both the reusable store library and the server binary.
The library provides the store, OCI routes, pull-through relay, build lock service, plain
files, and authentication. In accounts mode it also provides OIDC login, browser, upload, and local
administration surfaces.

The binary provides `serve`, `status`, `gc`, `install-service`, `accounts`, and `update`.
`vk-driver` depends on the library only for `Store`; it does not run the HTTP server in
process.

One `ServerState` owns the store, upstream configuration, lock manager, authenticator,
and optional TLS acceptor. Request handlers share it through `Arc`.

## Content store

The store is content-addressed by the SHA-256 digest of the canonical, uncompressed bytes.
Repository names and tags are metadata over that shared blob pool.

```text
<root>/
  .layout                       "sharded-v1": the layout below (see "Store layout")
  .layout.lock                  held shared by every open store, exclusive to change the layout
                                or to fold or unfold files with no registry running
  blobs/sha256/<hh>/<hex>       canonical bytes
  blobs/zstd/<hh>/<hex>         zstd frame of the canonical bytes
  repos/<name>/tags/<tag>       manifest digest referenced by the tag
  repos/<name>/manifests/<hex>  manifest media type and repository membership
  repos/<name>/blobs/<h>/<hex>  blob membership marker
  uploads/<id>                  in-progress upload, or a request body being staged
  uploads/owners/<id>           repository that opened the upload
  flat/<prefix, / as +>/        a flat store bound with [[flat]] (see "Flat stores")
  .fold-tried                   artifact store: files not folded, and why (see "Background folding")
  accounts/accounts.db          account data when accounts mode is enabled
                                (for the default store, see "The default store")
```

Plain files use the same pool: each object is a tag on a raw-file manifest in a `files/`
repository, with its bytes stored as a blob. See "Plain files". The objects under a prefix
bound with `[[flat]]` are the exception: they are files in a flat store of their own.

The `sha256` and `zstd` directories are two physical encodings of the same logical
namespace. A digest always identifies the uncompressed bytes. Deduplication is therefore
independent of whether a client or the server performed compression.

Writes are staged under the store root, verified, and renamed into place. Staging and
destination paths are on the same filesystem, so the rename is atomic. Store operations
also use an advisory lock so the in-process `vk` cache, `vk-registry`, `status`, and `gc`
can safely share a root.

### Store layout

`<hh>` and `<h>` are the first two and the first hex digit of the digest: 256 shards per
blob pool keep a pool of tens of millions of blobs far below the entries an ext4 directory
holds without `large_dir`, and 16 per repository keep the markers of a large repository
apart. A store without `.layout` is unsharded, as every vk-registry and vk up to 0.141.x
made it: its blobs and markers are directly in their directories. It is served as it is;
a new store is sharded. `.layout` is read strictly: a value this binary does not know, or
`migrating-v1` left by a layout change cut short, keeps the store from opening rather than
read it as another layout.

Opening a store takes `.layout.lock` shared, without waiting, for as long as the handle
lives; a user who may only read the store takes it on the file opened read-only. A store
whose layout is changing does not open. The first opens of a new root record its layout
under the store lock, so they agree on it.

A store handle resolves its root once and works through that descriptor: its layout file,
its lock files, its blobs, tags, markers and upload sessions, and the artifact store's
records are opened relative to it, none through a symlink, so a root renamed or replaced
under a handle leaves what the handle reads and writes in the directory it opened. A staged
body is held in the `uploads/` it was made in and renamed from there into its shard. A
directory below the root that is a symlink is refused. A lock is kept only if, once taken,
its name still binds the file locked: a lock file replaced meanwhile is reported, not
silently held apart from the store's other users. A listing (the catalog, tag lists,
statistics, the gc) enters each directory from the one above it. The gc keeps what it
plans to remove as names below the root, and in the exclusive spell that removes one
resolves its directory from the root again, keeps it through the last checks and the
unlink, and fails rather than remove anything through a directory that became a symlink.
A lease is made, extended and removed in the `leases/` of the directory its lock was taken
in, whichever handle took the lock; one offered another directory's lock is refused, and the
build that asked restores in full instead. Each flat area is opened below the store's
directory and worked through its own; the handles of a process share one instance per area,
told by the directory it is and not by a path. The accounts db, its socket, the import
socket and what `hub/` holds are opened below that directory too when kept in the store, and
`serve` moves the default store's state out of the directory it goes on to serve. The
artifact store checks, on the directories opened, that neither store is in the other, and
syncs the directories its root is in by going up from it. An update's trial is
the one in the `hub/` of the store `serve` opened, which it does first, its releases and
state there wherever that store is moved; a release must read both the stores open and those
at their paths. The registry hands those directories to the release with its sockets, and
the release serves them whatever their paths name by then, going by path only where its
config names another store or the hand-over is from or to a release that knows no such
thing; one that cannot take a directory it was handed does not start. The registry does not
start a release that would look for its trial elsewhere, its config naming another image
store by then, and an update whose enrollment was replaced meanwhile fails, leaving the new
one alone; a release already on trial, its enrollment replaced or removed, serves on past its
deadline, uninstalled, until the next start. While neither can be told, as a `join --replace`
that may yet put the enrollment back is under way, the release is not confirmed and its
deadline holds.

For an unsharded store, `vk-registry serve` prints the store path and suggests running
`vk-registry migrate-layout`. `serve` prints no hint for `vk`'s default local build cache,
which `migrate-layout` refuses. `vk` prints no hint when it serves shared caches.

`serve` ends, with an error naming the path, once the path of either store names another
directory than the one it serves, or none, for its supervisor to start it again on what is
there. It looks at each request, and before an import, an accounts change from the admin
socket, a hub's command, a gc and a background eviction, not on a timer; a path that cannot
be looked at is no reason to end. What found it changes nothing: a write, a sign-in, a
`POST /vk/manifests/exists`, a read an upstream may fill or one that presents a share
token is answered 503 with `Retry-After: 1`, another read from the directory served, and no
lock is granted, renewed or released any more. The requests open then have five seconds to
finish there. A write, or a read with a share token, is looked at again once done, and answered
the same 503 if the store or accounts db it went to was displaced meanwhile: best effort, as
the path may be replaced just after. One that went elsewhere, as an API key minted in a db
outside the store displaced, is answered as done; one made through the admin socket is
looked at the same way, and answered as an error. A registry handing over to a
release does not end for it, which the release does once it serves, but answers such a write
503 too. No flat area evicts in the background, and no socket is answered, before `serve`
serves.

`store_layout = "sharded-v1"` in the config file serves only sharded stores: an unsharded
image or `[artifacts]` store is refused before either is opened, and again as opened, and
releases 0.43.0 to 0.141.x refuse the key itself, so they cannot serve a sharded store they
would misread. An
update from the hub refuses a release older than 0.142.0 to a registry whose stores are
sharded, as a node does for a sharded `vk` cache store. It also refuses a release older than
0.144.0 to a registry whose artifact store has [folded files](#folds), or whose configuration has an
`[artifacts.fold]` section. Only the running binary itself is taken whatever its version, as it
replaces nothing. The registry checks the release again
against its config file just before the release starts, once nothing is served any more,
and takes everything back on a refusal; restarting during a trial, it checks the release
against the stores its config names then, and rolls back one that cannot read them.

Every listing of a pool, for gc, quota, revocation or statistics, follows the layout. In a
sharded pool, gc sweeps a `.tmp.*` staging file past its grace period, keeps and reports
any other file it does not know, and refuses to sweep at all on a digest outside its
shard, which no lookup would find: what holds the store's bytes is never left uncounted.
Lazy images name a chunk by the store root and the digest, so their manifests are the same
in either layout; readers before this release find no chunk of a sharded store.

`vk-registry migrate-layout --root DIR` (or `--config FILE`, for its image and artifact
stores) shards an unsharded store offline, for good. The order is: upgrade every
vk-registry and vk using the store, back it up, stop them all, then run it as the store's
owner. It refuses a store in use (its layout, gc or store lock held), one a live lease
reads (a `vk` build or a VM's lazy image), one whose registry has an update under way or on
trial, one another user owns, an artifact store named without its registry's `--config`,
and `vk`'s own local cache, which it never changes: an unsharded one stays so, a new one
being sharded, and as a config's image store either is checked and left as it is,
beside its artifact store; it checks every store it was given, including that each
directory to shard holds only plain files and no tree of a change, before it marks any.
Each directory, a pool or a repository's markers, is rebuilt beside itself as
`<name>+sharding` by hard links, then exchanged with it in one
`renameat2(RENAME_EXCHANGE)`, and the old tree of links removed once each of its files is
found in the new one: the directory never gains an entry, a blob is at one of its two names
at every point, and a lazy image reading it meanwhile finds it. `+` is in no repository
name, so no repository is taken for a tree of a change. Shards get the mode and group of
their directory, setgid included, those a repair or a resumed run makes too. A file of
other bytes where a blob goes is refused, never replaced; one of the same bytes is taken
for a run before's. `.layout` says `migrating-v1` from the first change to the last; a run
cut short is finished by the next, and the store opens only then. A store of the same run
already sharded meanwhile gets back into its shards what a release from before wrote to it
since. Every root is opened, and locked, before any is changed, and all of a run is below the
directories opened. A run that finds the path of one naming another directory marks no
further store, finishes those marked in the directories it opened, and then fails naming the
path; `--repair` finishes and fails alike. Both trees of an exchange are held throughout and
their names, from the root down, checked before it, after it and before each file of the
old tree goes; a pool is checked again before the store is recorded sharded: a name bound to
anything else stops the run at once, the store still marked. Going back is restoring
the backup, or, for a cache, removing it. `--repair` puts
back into its shard each blob and marker a sharded store holds outside it, once every copy
of one digest agrees: gc refuses to sweep past such a blob, a repository delete past such a
marker, and each names the command.

Repository path components named `tags`, `manifests`, or `blobs` are rejected. Those names
are structural delimiters in the layout; accepting them would make repository discovery
and garbage collection ambiguous.

## OCI Distribution API

The server implements the subset of OCI Distribution v2 required by virtkit and ordinary
OCI clients:

- registry capability probing through `GET /v2/`;
- blob `GET` and `HEAD`;
- monolithic and chunked blob uploads;
- manifest `GET`, `HEAD`, `PUT` and `DELETE`; and
- tag listing.

A manifest `DELETE` takes write access, as a `PUT` does, and answers 202, or 404 when there
is nothing to drop. By tag it drops that tag; by digest, every tag of the repository on that
digest and the manifest's membership there, including the marker a mount left for an index
child that declares its media type. Tags and membership in other repositories are
untouched, and the bytes wait for the gc, as for a tag deleted from `/browse`. Until then a
read by digest is answered as for any digest the repository does not hold: in accounts mode
only to a caller who may read another repository holding it, and in shared-secret or open
mode, where repositories are not scoped, to anyone. Deleting a child of an index still tagged
in the repository can leave that index unpullable through it in accounts mode.

A `DELETE` is never relayed upstream: an upstream's copy is not this registry's to delete. A
reference this registry holds no copy of answers 404 to a `DELETE` though a `GET` relays it,
and a deleted digest a read can no longer reach here is fetched and cached again on that
read.

An upload is bound to the repository that opened it. Finishing an upload recomputes the
digest and rejects a mismatch, so a caller cannot claim content it did not send or finish
an authorized upload in a different repository.

Nonempty PATCH and PUT bodies stream to separate files under `uploads/`. An interrupted
request leaves the session intact, so the client can resend the chunk. A nonempty PUT to
an empty session uses the staged file directly and can reuse the digest computed during
receipt for a raw body.

The blocking pool handles appends, compression and any remaining hashing in bounded
memory under the session lock. Garbage collection can sweep an idle session during this
work. Before publishing, the handler takes the shared store lock, rechecks the repository
binding, installs the blob if absent, records membership and cleans up the session.
Hashing, compression and store-lock errors roll back the final chunk for retry. A failed
rollback invalidates the session. A failed installation attempts to remove the staged files.

The blocking pool handles blob and manifest reads with their membership checks, manifest
pushes and deletes, batched manifest probes, storage of relayed manifests, `/browse` pages,
manual upload storage, admin tag deletion and plain-file downloads. A slow repository lookup
or a store lock wait leaves the runtime worker free to read other connections.

Each store limits work that may wait on its lock to 64 blocking tasks. The limit covers
manifest pushes, deletes and probes, relayed manifest storage, manual upload storage,
admin tag deletion, upload finalization, relayed blob promotion, plain-file promotion and
deletion, and file puts. Other lock waiters await a slot without occupying a thread,
leaving blocking threads available for upload chunks and plain-file reads during `gc`. Each
task keeps its slot until it finishes, even if the request is dropped. Upload-session
bookkeeping and OCI tag listings run on the runtime and take no store lock. A tag listing
reads and sorts the entries in one repository's tags directory.

A request for a session the repository does not have is refused before its body is read.

Manifest uploads are limited to 16 MiB and 65,536 distinct digest references. At task-rs's
1 MiB average chunk size, this allows cache snapshots of about 64 GiB uncompressed. The
limits bound memory use and authorization work under the store lock.

Only recognized OCI and Docker manifest media types are served as such. Parameters are
removed and matching is case-insensitive. Unrecognized types are served as
`application/vnd.oci.image.manifest.v1+json`. Manifest, blob, and error responses include
`X-Content-Type-Options: nosniff`; a writer cannot use a manifest media type to serve active
content from the browser application's origin.

### Transparent zstd uploads

`GET /v2/` advertises `x-virtkit-transparent-zstd`. A client that recognizes the header may
send a zstd frame with `Content-Encoding: zstd` while retaining the digest of the
uncompressed bytes.

The frame must include its decompressed size. This lets the server answer `HEAD` with the
canonical content length without decompressing the blob. The server stores the frame
verbatim and either serves it to an aware client or decompresses it for an ordinary OCI
client. Compression is adaptive: content that does not shrink is stored and uploaded in
canonical form. The server skips compression for raw uploads with gzip, zstd, xz or bzip2
headers or a ZIP local file header. Clients that do not see the capability header use
standard identity uploads.

Serving is symmetric. A blob `GET` reads the stored file a chunk at a time at the client's
pace, decoding a stored frame on the way out for a client that cannot take zstd, so no
response holds a whole layer in memory.

## Pull-through relay

Each request checks the local store first. On a miss, the server selects an upstream by
longest-prefix match against the repository name. The selected prefix is removed before the
request is sent upstream.

For example, `docker.io/library/alpine` matches the `docker.io` upstream and requests
`library/alpine` from Docker Hub.

```toml
[[upstream]]
prefix = "docker.io"
url = "https://registry-1.docker.io"

[[upstream]]
prefix = "ghcr.io"
url = "https://ghcr.io"
```

An omitted prefix is a catch-all. Upstreams may specify Basic credentials, sent only over
`https://` (or loopback), and an additional CA certificate. Bearer challenges from upstream
registries are handled by the OCI client.

| Request | Behavior on a local miss | Persisted locally |
|---|---|---|
| `GET` blob by digest | fetch, hash, and stream | yes |
| `HEAD` blob by digest | return the local result | no relay |
| `GET`/`HEAD` manifest by digest | fetch and verify | yes |
| `GET`/`HEAD` manifest by tag | resolve and relay | no |

Only explicitly digest-addressed content is persistent. Tags are mutable and are resolved
upstream on every request.

Relayed blobs stream into a temporary file with bounded memory. The server hashes the bytes
as they arrive, verifies the requested digest, and promotes the file only after successful
verification. Promotion applies the same adaptive choice as an upload — compressed when that
shrinks the bytes, identity otherwise — decided before the store lock is taken.
Digest-addressed manifests follow the normal manifest write path without creating a tag,
except that they are kept as the upstream wrote them even when a descriptor names a digest
that is not `sha256:<64 lowercase hex>` (OCI allows other algorithms). Nothing in the store
reads through such a digest, and `vk` refuses it before using it.

Blob `HEAD` deliberately describes local storage rather than upstream availability. This
supports the push deduplication protocol: `vk push` skips an upload after a successful
`HEAD`, so relaying an upstream hit would cause the client to omit content this store does
not own. On a cold pull-through repository, `HEAD` may therefore return 404 while the
corresponding `GET` succeeds and warms the cache.

## Repository-scoped content

The blob pool is global, but knowledge of a digest is not authorization to read its bytes.
Accounts mode records repository membership explicitly:

```text
repos/<name>/blobs/<h>/<hex>      (repos/<name>/blobs/<hex> in an unsharded store)
repos/<name>/manifests/<hex>
```

Membership is created only when the registry has verified possession for that repository:

- a completed upload whose bytes match the requested digest;
- a relayed blob fetched and verified for the repository;
- a stored manifest; or
- a cross-repository mount validated during manifest upload.

A manifest reference alone does not establish membership. A caller can submit a manifest
without possessing the blobs it names, so inferring membership from references would turn
write access into a digest-enumeration read primitive.

A blob or digest-addressed manifest is readable through a repository when that repository
has a membership record, or when the principal may read another repository that has one.
The second rule preserves cross-repository deduplication without disclosing bytes the
principal could not already fetch. The common pull path is one membership lookup; only a
miss searches the repositories the principal may read, the `files/` tree last, so a digest
an image repository holds is found without listing the plain files' directories. A manifest
`PUT` lists readable repositories only if a reference needs a cross-repository check. For a
hub token, the search is limited to `<prefix>` and `files/<prefix>` for each read grant.
For users and API keys, one blob-pool lookup skips the search if the digest is absent.
A read-scoped API key can use `HEAD` timing to distinguish this miss from a digest held
only in unreadable repositories. Hub tokens search their granted trees in either case.

A manifest `PUT` naming a digest that is not `sha256:<64 lowercase hex>` — config, layer,
index child or subject — is refused with `DIGEST_INVALID`, in every mode, rather than having
that digest skipped by the check. Otherwise it succeeds only if every referenced digest is
already readable by the caller. Accepted references receive membership in the target repository. Validation and
write run under the same store lock, preventing `gc` from removing a referenced blob
between them. Image indexes are traversed when establishing membership, including their
child manifest digests.

The explicit OCI cross-repository blob mount endpoint is not implemented. A client that
requests it receives a normal upload session and may fall back to uploading. `vk push`
already obtains the useful deduplication behavior through blob `HEAD` followed by membership
creation at manifest `PUT`.

Stores created before membership records were introduced are not migrated automatically.
They must be repopulated by pushing the content again. Reconstructing membership from old
manifests would violate the authorization rule above.

Shared-secret mode treats every repository as readable and bypasses membership checks, so
existing unscoped deployments retain their behavior.

## Authentication and authorization

The server has two mutually exclusive authentication modes. Configuration parsing rejects
unknown keys and rejects account settings in shared-secret mode, preventing a misspelled or
misplaced setting from silently selecting a weaker model.

Credentials on a non-loopback listener require TLS. Plain HTTP remains available on
loopback.

### Shared-secret mode

Shared-secret mode is the default. It supports one bearer token, one Basic username and
password, or no authentication. It is suitable for a trusted CI environment and local use,
but does not provide per-user identity or repository scopes.

### Accounts mode

Accounts mode separates human and machine credentials:

- humans authenticate through OIDC and receive a session cookie;
- machines authenticate with scoped API keys; and
- operators manage administrators and system keys through a local Unix socket, or directly
  through the accounts database while the server is stopped.

The account database is a `redb` file at `<root>/accounts/accounts.db` by default (for the
default store, see "The default store"). `redb` is
pure Rust and fits the project's static-musl build. The containing directory is created with
mode `0700`; protecting only the file would not prevent replacement by a user who can write
its parent directory.

```text
users         (issuer, subject) -> profile, admin flag, timestamps
sessions      sha256(cookie)    -> user, CSRF secret, timestamps
api_keys      sha256(token)     -> owner, name, prefix, scopes, timestamps
repo_captions repository name   -> one-line caption
```

Session IDs and API-key secrets are never stored directly. User identity is the OIDC
`(issuer, subject)` pair; email is display and operator-selection metadata, not identity.
Claims and captions are bounded, stripped of control characters where appropriate, and
escaped when rendered.

An API-key scope contains an action (`read` or `write`) and a repository glob such as
`team-a/*`. Invalid repository patterns are rejected when the key is created. An
Authorization header takes precedence over a session cookie, so each request resolves to at
most one principal.

Authorization rules are intentionally small:

- every authenticated session may read every repository;
- only an administrator session may write;
- an API key may perform an action only when one of its scopes matches the repository; and
- any authenticated principal may use the lock API.

OCI and browser routes authorize before accessing repository content. A browser request for
a repository the principal cannot read returns 404 rather than revealing its existence with
403.

API-key lookup rejects expired and revoked keys. `last_used_at` is updated at most once per
minute with eventual durability so blob traffic does not force an fsync. Expired sessions
are removed when presented; abandoned expired sessions are not swept periodically.

API-key permissions are self-contained. Demoting an administrator does not revoke keys the
administrator previously created, and changing a user's privileges does not alter an owned
key. Operators must revoke those keys separately. System keys have no owner and can only be
revoked through the operator CLI.

## OIDC and browser sessions

OIDC uses the Authorization Code flow with discovery, PKCE S256, and UserInfo. The server is
a confidential client and holds a client secret. Provider discovery is lazy and cached for
the process lifetime, allowing OCI traffic to continue when the identity provider is
temporarily unavailable at startup.

```toml
mode = "accounts"

[oidc]
issuer = "https://login.example.com"
client_id = "vk-registry"
client_secret_file = "/etc/vk-registry/oidc-secret"
public_url = "https://registry.example.com"
```

The login routes are `GET /login`, `GET /auth/callback`, and `POST /logout`. They exist only
in accounts mode. Human-facing unauthenticated requests redirect to login; OCI, lock, and
unknown API requests receive an authentication challenge.

The login flow enforces the following properties:

- `state` is single-use, expires after five minutes, and is bound to the initiating browser
  with an HTTP-only cookie;
- PKCE binds the authorization code to the initiating login;
- discovery must report the configured issuer;
- every discovered endpoint must use HTTPS, except loopback HTTP;
- redirect targets are restricted to safe local `/browse` paths;
- sessions have a fixed eight-hour lifetime rather than sliding expiration; and
- logout is a CSRF-protected POST that deletes the server-side session.

Session and login cookies use `HttpOnly`, `SameSite=Lax`, and `Secure` when the public
connection uses HTTPS. Secure deployments use `__Host-` cookie names. Cookie lookup accepts
only the name appropriate to the deployment, so switching between HTTP and HTTPS invalidates
existing sessions and in-flight logins.

Identity claims come from UserInfo over the access token obtained by the authenticated token
exchange. The ID token is not used as an identity source. Any identity accepted by the
configured provider can sign in; deployments that require tenant isolation must configure a
tenant-specific issuer.

## Browser and manual upload surfaces

Accounts mode exposes a small HTML interface:

| Route | Access | Purpose |
|---|---|---|
| `/browse` | authenticated, scope-filtered | list readable repositories |
| `/browse/<name>` | repository read | list tags |
| `/browse/<name>/manifests/<reference>` | repository read | inspect a manifest |
| `/upload` | administrator session | upload one raw file |
| `/settings/keys` | session | manage the caller's API keys |

Shared-secret mode returns 404 for `/browse`; an unauthenticated local registry must not
accidentally expose a repository catalog. Browser pages use `Cache-Control: no-store`, a
`default-src 'none'` content security policy, `nosniff`, and a no-referrer policy.

Downloads use the normal `/v2/` blob routes and therefore pass through the same
authorization checks. Digest-like values from manifest JSON are validated before becoming
links.

Manual upload stores a file as one blob plus a single-layer OCI manifest tagged with the
requested repository and tag. The layer uses `application/vnd.virtkit.raw-file`; the
original filename is stored as a bounded OCI title annotation. Identical content
deduplicates through the normal store.

A manually uploaded file is not a bootable virtkit bundle. `vk registry pull` expects a
`BundleConfig` and virtkit chunk layers and rejects the raw-file manifest shape.

The browser upload request is capped at 64 MiB and buffers the file in memory. Larger
content must use an OCI client such as `vk registry push`, which streams uploads. The
multipart parser requires the CSRF token, repository, and tag before the file part so
unauthorized requests are rejected before a large body is accepted.

Repository captions are administrator-editable, one-line plain text stored in the accounts
database. They are not garbage-collected with repository content; deleting and later
recreating a repository restores its previous caption unless an administrator cleared it.

### Streamed file puts

`PUT /files/<dir>/<name>` stores one file streamed whole, as `vk registry put --dir <dir>`
stores it: one blob, tagged `files/sha256:<sha256>` and `files/<dir>:<name>` on a raw-file
manifest whose layer is titled `<name>`. With `?under=<path>`, both repositories are under
`<path>/`, where a client whose registry repository is `<path>` (`vk registry put` with
`--cache-registry <host>/<path>`) finds them. The writer needs write on both repositories;
`<dir>` may not be `sha256`, repository names are at most 255 characters and the tag at most
128. A chunked body is refused with 411; a request with neither `Content-Length` nor a
chunked body is an empty file. Optional headers: `vk-sha256`, the digest the bytes must hash
to; `vk-retention: keep`, which marks both tags `keep` (see "Retention by prefix" for where
that is ignored); `vk-annotations`, a base64url JSON object of strings (at most 16 KiB
decoded) for the manifest, retention annotations excepted. The answer, `201` with `{sha256,
size, manifest}`, comes once both tags are written.

The route is checked like any other write: authentication first, then write on both
repositories, once, when the request arrives. A registry with no authentication takes file
puts from anyone who reaches it. Everything but the body's length and digest is checked
before the body is read, so a request refused for it stages nothing.

The body streams to a staging file under `uploads/`, hashed on the way, and is installed
uncompressed, by choice: compressing would cost a second pass over gigabytes. Nothing is
tagged unless every declared byte arrived and, when `vk-sha256` is given, the bytes hash to
it; a body cut short, refused or silent for five minutes (408) leaves no staging file. A
failure while the tags are written can leave the blob and the digest tag; putting the file
again completes it.

Each registry process streams two puts into a store at once and answers a third 503 with
`Retry-After`. A slow client keeps its slot as long as no gap between frames reaches five
minutes. A put that would leave less than 1 GiB free on the store's filesystem is refused
with 507 before its body is read. Its staging file is then given the whole declared size
on disk (`fallocate`), so other writes cannot take the space it was admitted for, and the
put is refused if the claim leaves less than 1 GiB. Where the filesystem cannot preallocate, the put's size counts
against the free space of the process's next puts until it ends; another process serving
the store, during a handover, does not see it. The 1 GiB is checked, not reserved: other
writes can still fill the store, causing a put to fail while streaming or writing its tags.
Registries advertise the route to their hub in their inventory.

### Plain-file reads and deletions

`GET`, `HEAD` and `DELETE` on `/files/<dir>/<name>` act on the object `files/<dir>:<name>` as
`/s3/` serves it (see "Plain files" for the rules both follow, except that `<name>` may be any
tag a file put writes, `tags` included, and a leaf as long as a component may be): a file put
there, `/files/sha256/<sha256>` for one by digest, which serves only a file whose bytes hash to
that digest, or an object written over S3. A read needs `Read` on the repository the path
resolves to, a deletion `Write` there; a caller holding the action on neither the path's own
name nor its parent's is 403 before anything is looked up, and an object it may not read is
otherwise 404. A read answers as "Plain files" describes, with `Accept-Ranges: bytes`; a `GET`'s
single byte range (`bytes=<first>-[<last>]`, `bytes=-<n>`) is served as a 206, one starting past
the end is 416, and several ranges, an `If-Range` or a malformed one get the whole object; a
`HEAD` always describes the whole object. A stored zstd frame is decoded from its start up to
the range. Every request's body is read through before the answer. `DELETE` drops only that tag
(204, 404 when absent): the file stays reachable by digest and under any other name until gc
expires them; a directory or a tag that is not a raw file is 409. Preconditions are not
evaluated: a read ignores `If-None-Match` and `If-Modified-Since`, and is 501 with `If-Match` or
`If-Unmodified-Since`; a `DELETE` with any of the four is 501. Queries are ignored, git's dumb HTTP probe `info/refs?service=…` among them,
except `under=`, which is a put's and refused with 400.

## Build-once lock service

The registry process is the authority for leased locks. No Redis or shared filesystem lock
is involved in the request path. Locks are process-local: restarting the server releases all
leases, unless it hands its table to the release that updates it.

Locks are keyed by content fingerprint. A lease defaults to 30 seconds and clients renew it
periodically. An expired lease is reclaimed automatically. Only the opaque owner token
returned by the server can renew or release a lease.

All lock operations use `POST` and repeat names as `?name=` parameters:

| Endpoint | Required input | Result |
|---|---|---|
| `/lock/acquire` | `ttl`, `wait`, `X-Vk-Lock-Holder` | owner token or blockers |
| `/lock/renew` | `ttl`, `X-Vk-Lock-Owner` | renewed count and granted ttl |
| `/lock/release` | `X-Vk-Lock-Owner` | released count |
| `/lock/status` | names | current holders |
| `/lock/fail` | `ttl`, `X-Vk-Lock-Pipeline`, reason body | records a failed build |
| `/lock/fail-status` | `X-Vk-Lock-Pipeline` | recent matching failure |

Lease `ttl` and `acquire` long-poll `wait` are capped at 24 hours.

Acquiring multiple names is atomic and all-or-nothing under one mutex. A batch cannot
deadlock through inconsistent client lock ordering, and all names share one owner token.
Contended acquisition long-polls until the names become available or the wait expires.

Failure records are separate from mutual exclusion. They let jobs in the same pipeline avoid
repeating an expensive build that a peer has already shown to fail. Records are keyed by
name and pipeline ID, so one pipeline's record never replaces another's. They default to six
hours, are capped at 24 hours, and hold at most 4 KiB of reason text. Beyond 10,000 records,
the oldest is evicted first. A new pipeline ID always gets a fresh build attempt.

A [hub token](#hub-tokens) may name only locks its grants cover with `lock`, as
`<prefix>:<key>`; one name outside them refuses the request. It acts as the token's own
pipeline: an `X-Vk-Lock-Pipeline` naming another is refused, an absent one is the token's,
and a token naming no pipeline records and reads no failure. Nothing it starts outlives it:
the wait and a record's ttl are cut to the token's remaining lifetime, and a lease, granted
after a wait or renewed, ends by the token's expiry. The tokens of one subject (a job) hold
at most 256 live locks together: an acquire that would take more is answered 429 at once,
without waiting. A token past its expiry, though within the skew it is otherwise taken with,
is refused here with the mode's challenge.

### The default store

Without an explicit root, `vk-registry` shares `vk`'s default build store at
`$XDG_CACHE_HOME/virtkit/registry` (normally `~/.cache/virtkit/registry`). `--root` and the
config's `root` override it; `status`, `gc` and the commands that read the accounts database
also take `VK_REGISTRY_ROOT`. Releases through 0.116 kept the store at
`$XDG_DATA_HOME/virtkit/registry`.

`serve` and `install-service` migrate the legacy store when they resolve the default.
Resolving `vk`'s image-cache root also migrates `docker/` and `build/`. On the same
filesystem, `renameat2(RENAME_EXCHANGE)` swaps the directory with a symlink to its new
path. Without exchange support, migration renames the directory before creating the
link, and a migration interrupted in between creates it next time. Older binaries can use
the old path once the link exists. A migration that fails leaves the store where it is,
and it is used there.

Across filesystems, nothing is copied: the old directory stays, and the new path links to
it. If the old path is a user symlink, the new path links to its target. If both paths hold
separate directories, migration keeps both, uses the new one and warns. Selecting an
explicit root, reporting status and collecting garbage do not migrate the store.

Set an explicit root for content that must survive cache cleanup. A server using the
default store, including through an alias, keeps its accounts database and hub enrollment
under `$XDG_DATA_HOME/virtkit/registry-server/{accounts,hub}`. `serve` moves there, by one
rename, either one an older release kept inside the store, when its user owns the store
and no other process holds the accounts database or changes the enrollment; otherwise the server uses it where it
is, and a note says where to move it while no server runs. If `accounts_db` points inside
either directory in the store, `serve` leaves that directory in place and reports any
other database at the same relative path under `registry-server`.

### Locks of a local store

A local store has no daemon. A process that serves one in-process would be a lock authority
of its own, next to every other process of the host doing the same. A lock manager made
host-shared for a store root instead acts as one authority with the others made so. For each
name it leases, it also holds a host lock: an abstract Unix socket, shared by the processes
of one network namespace, named after the resolved store root and the lock name. It stays
bound while the lease lives and is closed when the lease is released or lapses, or when the
process dies, once no child holds a copy of it. A `vk build` caching into a local store
takes the same host lock directly around a stage, with no lease, so it and such a manager
exclude each other on a name. The `vk-registry` server keeps its process-local table, even
over the same store.

- A batch is still all-or-nothing: a name another process holds unbinds what the batch had
  bound, and the acquire tries again within 250 ms until its wait is over.
- `/lock/status` and the blockers of a refused acquire name another process's holder by
  asking it over the socket. The holders asked share what is left of the acquire's wait, or
  250 ms when less is, and one second for a status request. A holder that says nothing by
  then is named `another process`.
- A lapsed lease is removed when it lapses, not at the next request, since other processes
  wait on its socket.
- A lease lasts at most 5 minutes, and a manager holds at most 256 at once, answering 429
  past them: no token bounds the clients of an in-process server.
- The socket namespace has no permissions. A name bound by another user's process, or that
  three queries in a row cannot connect to, is not waited for: the lease is granted and
  excludes that manager's own clients only, as when the name cannot be bound at all. A
  switch between a refused connection and a full backlog restarts the count because
  the name may have changed hands. Before granting the lease, the manager checks
  again and waits if a holder under its own uid accepts the connection. A
  holder that connects and names no one is waited for. Sharing is an optimisation, never a
  reason to hang or fail.
- The store root is created when missing, so that every process resolves it to one name.
- Failure records are not shared between processes, and a host-shared manager refuses to
  hand its table over: the sockets would not follow.

## Batched manifest probe

`POST /vk/manifests/exists?name=<repo>` with body `{"tags": [...]}` answers
`{"present": [...]}`, one boolean per tag in the order asked. It is the batched form of
`HEAD /v2/<repo>/manifests/<tag>`: `vk build` asks about every step of a stage at once to
find the newest snapshot it can resume from, instead of a request per step.

Read access to the repository is authorized once for the batch, as a tag `HEAD` is. Only
tags are accepted — a digest is not scoped to a repository, and is refused as absent. A tag
that resolves has its last-used time bumped, as a `HEAD` hit does. The answer comes from
this server's store alone; a pull-through mirror reports what it holds and does not relay.
At most 4096 tags per request. A client that receives 404 or 405 is talking to a registry
without the endpoint and falls back to one `HEAD` per tag.

The normal build-once sequence for content key `K` is:

1. Check the cache and return on a hit.
2. Check for a recent failure in the same pipeline.
3. Acquire the lease for `K` and start a heartbeat.
4. Check the cache again; another runner may have populated it while this runner waited.
5. Build and push on a miss, or record the failure.
6. Release the lease.

## Plain files (`/files/`, `/s3/`)

A plain file is a named object over the pool. A path's directories are a repository under
`files/` and its leaf a tag on a single-layer raw-file manifest, the shape `/upload` and a
file put write: `sccache/a/b/abcdef` is the tag `abcdef` of the repository
`files/sccache/a/b`, and its bytes are the layer blob. An object therefore dedups,
compresses and is collected like any other content, and is reachable over `/v2/` and
`/browse` under that name. `/files/<path>` reads and deletes it ("Plain-file reads and
deletions"), `PUT /files/<dir>/<name>` stores a file under two tags ("Streamed file puts"),
and `/s3/<bucket>/<key>` reads and writes it as one S3 object (below). Directories are
implicit: there is no listing and no way to create or remove one.

File grants use the same repository names as `/v2/`. An S3 `PUT` needs `Write` on the
parent repository. `PUT /files/` also needs `Write` on the digest repository,
`files/sha256` by default. A writer scoped to one directory can therefore store a single
name over S3.

Before lookup, `GET` and `HEAD` check `Read`, and `DELETE` checks `Write`, on the path's
repository name or its parent. If neither grants the action, the registry returns 403.
After lookup, an unreadable object appears absent even to `DELETE`, which also needs
`Write` on the resolved repository. An S3 `PUT` onto a directory or a non-file tag, or
below a tag, reveals the conflict even when the writer cannot read that name.

The example key belongs to `files/sccache/a/b`. Both `write:files/sccache/*` and
`read:files/sccache/*` cover `files/sccache` and its descendants. An exact `files/sccache`
grant covers only objects directly in that repository. The registry treats `sccache` as
an ordinary directory.

Every component obeys the OCI name rules — `[A-Za-z0-9._-]`, at most 16 components counting
`files`, the directories and the leaf, with `tags`, `manifests` and `blobs` reserved — for
S3 keys. For `/files/` reads and deletions, only the directories count toward the repository
depth limit. The leaf is a tag and may use any of those three names.

S3 requests and `/files/` reads and deletions split on raw `/` before decoding `%XX` in
each component as UTF-8. `+` stays literal. Invalid names return 400, including decoded
separators, `.`, `..`, empty components, components over 255 bytes, control characters,
malformed escapes and invalid UTF-8. `PUT /files/` validates the literal path and limits
the repository name to 255 bytes and the tag to 128.

A non-file tag, such as an image pushed into `files/` over `/v2/`, is absent to file reads.
An S3 `PUT` or a `/files/` `DELETE` returns 409 there. `PUT /files/` can replace it.
When credentials are required, an unauthenticated client gets a 401 challenge at `/files/`
and 403 `AccessDenied` at an enabled S3 object route. Neither redirects to login.

A read serves the layer as `application/octet-stream` with `nosniff` and
`Content-Disposition: attachment`. A directory, a missing path or an object with a trailing
`/` returns 404 on file lookup. `Last-Modified` reports the tag's mtime before the read.
A successful `GET` refreshes that time for gc if the tag is more than an hour old.
`HEAD` leaves both the tag and the layer blob untouched.

An S3 `PUT` hashes the body as it streams to `uploads/`. Under the shared store lock, it
promotes the blob and tags its manifest, creating missing parents and leaving replaced
content for gc. A bucket alone, a directory, a trailing `/`, a path below a tag or a
non-file tag cannot be an upload target.

The object handler drains refused requests and `DELETE` bodies up to 4 GiB. A declared
`Content-Length` over that cap returns 413 immediately. A streamed body returns 413 when
it crosses the cap. Earlier checks, including authentication, can refuse a request
without draining it. Unread request bytes can cause a reset that hides the status from
the client. A read-only key can fetch cache entries and gets 403 on the sccache probe
write. Give write access only to trusted pipelines, such as protected branches. Give
other pipelines read-only keys and use separate directories for separate trust levels.

S3 promotion and `/files/` deletion run their final path checks and namespace changes
under both a process-local lock and the store's cross-process namespace lock. An S3
`PUT` rechecks after staging, so competing S3 writes cannot make one path both a
directory and an object. `/v2/` pushes and `PUT /files/` take no namespace lock.
Reads, S3 promotion and deletion run on the blocking pool.

### Lifecycle

An object is a tag, so `gc` expires it as it expires every tag: dropped once idle past the
applicable retention window, subject to manifest keep and expiry annotations and
`[[gc.prefix]]` rules. See "Retention by prefix" and "Garbage collection and reporting".
GC sweeps unreferenced blobs after the grace window. S3 writes no retention annotations.
`vk registry put --keep|--ttl` does.

Like `/upload` and `/v2/` pushes, file puts take no namespace lock. A file put can create
a tag with the same name as a directory. File lookup finds the directory first. A `PUT`
sets the tag's mtime. A successful `GET` refreshes it after more than an hour, so hits
from read-only pipelines also keep an entry alive. There is no write-time quota per cache
directory. Replacement and deletion reclaim blob space only when gc sweeps the bytes.
GC removes staging files left by crashed uploads with other idle files in `uploads/`.

### Flat stores (`[[flat]]`)

Tags suit small collections of long-lived files. Compiler caches write many small entries
once and often look up missing keys. As tags, each entry costs about five files. Misses
leave negative dentries, writes take the namespace lock, and `gc` walks the entries without
enforcing a size cap. A `[[flat]]` table gives a directory below `files/` its own flat store.

```toml
[[flat]]
prefix = "sccache"   # files/sccache/…, the S3 bucket sccache
cap = "200G"         # required; evict least recently used objects above this cap
evict_to = 0.9       # evict down to this share of cap [default: 0.9]
durable = false      # sync each object before acknowledging it [default: false]
```

A prefix has at most 14 lowercase repository components. Prefixes cannot overlap or start
with `sha256` or `files` as a component. Each object occupies one file under
`<root>/flat/<prefix with / as +>/`, named by the SHA-256 of its key. The store preserves
the uploaded bytes, including sccache's compression.

Each serving process has one in-memory index per store. It loads the 256 shards on demand
and tracks changes with inotify. An indexed miss needs no lookup of the absent name.
Reads, writes and deletes take no cross-process lock.

When usage exceeds the cap, the process holding `evict.lock` evicts the least recently used
objects in the background, aiming for `evict_to` times the cap. A hit attempts to refresh
the object's mtime when it is at least an hour old. Without `durable`, power loss can leave
a partial object. sccache can detect a corrupt entry and treat it as a miss. The registry
opens every bound store at startup and fails if any cannot be opened. A hub with `flat` in
the registry's `[hub] allow` may bind more prefixes while it serves, resize them and unbind
them (see "Management by a hub"): a store whose prefix stays bound keeps its instance and
index, and a store that fails to open leaves the bindings as they were.

The key is the decoded path below `files/`. These routes use the flat store for keys
strictly below its prefix (`<prefix>/<anything>`):

- S3 supports `GET`, `HEAD` and `PUT`. `/files/` supports `GET`, `HEAD` and `DELETE`.
  Each route keeps its path and request checks. S3 uploads have the same body limit and
  `x-amz-content-sha256` check as tagged uploads. A `PUT` replaces the whole object.
  The last upload published wins.
- Reads and deletes return 403 before lookup if neither the key nor its parent grants the
  requested action. After admission, a read or delete returns 404 without `Read` on the
  parent. Deletion also requires `Write` there and returns 403 to a reader without it.
  S3 `PUT` requires `Write` on the parent.
- Reads retain the tagged routes' download headers and single-range handling. Flat
  responses omit `Last-Modified`, `ETag` and `Docker-Content-Digest`. The file's mtime
  records use. A `HEAD` hit can refresh it too.
- Flat keys have no directories. `a/b` and `a/b/c` can both be objects. A trailing slash
  returns 404 on a read, 409 `InvalidRequest` on S3 `PUT`, and 400 `NAME_INVALID` on a
  direct `/files/` upload.
- Direct `PUT /files/` returns 405 with `Allow: GET, HEAD, DELETE` for valid flat object
  paths, including file names over 128 characters. A successful upload writes a digest
  tag and returns the manifest digest. Uploads with `?under=` still use tags.
- `/files/sha256/<hex>`, `/v2/`, `/browse` and tag GC do not see flat objects. Below a
  bound prefix, S3 and `/files/` look only in the flat store. Existing tags retain their
  GC policy. Unbinding leaves the flat store on disk for the operator to remove.

## S3 view for sccache (`/s3/`)

sccache's S3 backend (OpenDAL's path-style `s3` service) can read, stat and write cache
objects at `/s3/<bucket>/<key>` with `GET`, `HEAD` and single-request `PUT`. Each object is
a tag in the plain-file store, visible to `/browse` and gc. Read it at
`/files/<bucket>/<key>`, or with `vk registry get` when its name is a valid CLI reference.
A read by digest also checks that the layer matches the digest tag. S3 `GET` and `HEAD`
both support a single byte range. `/files/` supports ranges on `GET`. An unsatisfiable
S3 range returns 416 `InvalidRange`. S3 defaults on. Set `s3 = false` to disable it.

The service root, bucket operations, other methods and nonempty queries (listings, presigned
URLs, multipart and sub-resources) return 501 `NotImplemented`. So do `Content-MD5`,
streaming payloads (`STREAMING-…`), a `Content-Encoding` other than `identity` (`aws-chunked`
included), `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`,
`Content-Range`, and `x-amz-*` headers other than `x-amz-date` and `x-amz-content-sha256`.
The store ignores preconditions, writes whole objects verbatim and keeps no content coding
to return on a read. After verifying the signature, S3 admission drains a refused
upload's body as the plain-file handler
does, with the same 413 past the object cap.

Only SigV4 requires `x-amz-content-sha256`. Other than a `STREAMING-…` marker, a value must
be one `UNSIGNED-PAYLOAD` or lowercase SHA-256 digest, or the request returns 400. Signature
checks run first, so an unsigned `x-amz-*` header on a signed request returns 403
`AccessDenied`. A `PUT` creates missing parent directories, including the bucket. A missing
key returns 404 `NoSuchKey`, a cache miss for sccache.

**Credentials.** Set both `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` to the registry
credential (an API key, hub token or shared bearer). The registry uses the access key as the
secret to verify the SigV4 header signature (`AWS4-HMAC-SHA256`). It stores no separate S3
secret and keeps API keys hashed.

Sign `host`, `x-amz-date` and every `x-amz-*` header, including the required
`x-amz-content-sha256`. The scope must name the `s3` service. The region can be any nonempty
sequence of ASCII letters, digits and hyphens. The date must be within 15 minutes of the
server clock. A `PUT` that supplies a SHA-256 in place of `UNSIGNED-PAYLOAD` must match it
before publication. A mismatch returns 400 `XAmzContentSHA256Mismatch`.

The registry strips cookies and serves a signed request as one carrying
`Authorization: Bearer <access key>`: the credential is checked as on any route, then the
object's grants as "Plain files" describes them, including
`write:files/<bucket>/*` and hub grants. Requests without `Authorization` get the anonymous
permissions. Bearer or Basic credentials on unsigned requests are checked the same way.
For example, sccache can use `SCCACHE_S3_NO_CREDENTIALS=true` with a proxy that injects the
job's bearer token. Shared Basic credentials cannot serve as access keys. A shared bearer
containing a comma cannot sign because commas separate the SigV4 authorization fields.

Use TLS to protect the `Authorization` header. It contains the access key in clear text,
so anyone who obtains it can sign another request. S3 tooling treats access key IDs as
public. Client debug logs (`SCCACHE_LOG=debug`) and proxies may record the credential.
The registry returns S3 XML errors. When authentication is enabled, a rejected credential or
a failed grant check before lookup returns 403 `AccessDenied`, which sccache reports at
startup or as a read-only cache. A read allowed to look up a path returns 404 `NoSuchKey`
if the resolved object is inaccessible.

## Accounts administration

`vk-registry accounts` manages users, sessions, administrators, and API keys. The command
prefers the running server's Unix admin socket and falls back to opening the database
directly when no server is listening. `redb` holds the database exclusively, so direct
access is available only while the server is stopped.

The CLI never creates a missing database. A bad selector fails instead of producing an
empty database and a misleading result. Every operation prints the socket or database it
actually reached.

Each selector can come from its command-line flag or the corresponding
`VK_REGISTRY_ROOT`, `VK_REGISTRY_CONFIG`, or `VK_REGISTRY_ADMIN_SOCKET` variable; an
explicit flag wins over its own variable. Root and socket selectors then override values
read from the selected config file. This means, for example, that an inherited
`VK_REGISTRY_ROOT` still overrides the root in an explicitly named `--config` file.

`--accounts-db` overrides every other database selector and intentionally has no
environment variable. An explicitly selected admin socket identifies the server to
administer; in that case the local database path is only the fallback. With no selector,
the CLI uses the default shared store.

Users are selected by email using ASCII case-insensitive comparison. Only an email the
provider has not marked unverified (`email_verified: false`) is stored, and one marked so at
a later sign-in clears the stored value; a provider that sends no `email_verified` at all is
taken at its word, so selecting by email is only as sound as the provider's own checks. A
user promoted while their email stood keeps `is_admin` once it is cleared. The commands
print the issuer and subject of the user they act on. If more than one issuer has asserted
the same email, the command requires `--issuer`. API keys are selected by the full hash
identifier printed by `list-keys`.

The administration channel is not HTTP and is never part of the public route table. By
default, the socket is `admin.sock` beside the accounts database. It is published with mode
`0600` by binding it inside a private staging directory and atomically renaming it into
place. Each connection must also pass `SO_PEERCRED`: only the server's UID or root is
accepted.

The protocol is one versioned JSON request and response per connection, framed by
half-close. Request and response sizes are bounded. Separate wire types prevent database
row changes from implicitly changing the administration protocol. Mutations are logged with
the peer UID and PID; key creation logs the key ID and scopes but never the token.

A live socket is never replaced. A stale socket may be replaced, but a non-socket path is
left untouched. Failure to bind the admin socket logs a warning without taking down the OCI
service; an operator can still stop the server and use direct database access.

## Garbage collection and reporting

`status` reports stored blob bytes split by whether tags reference them, with in-progress
uploads counted separately. A blob counts as referenced when the `gc` mark would reach it
from a tag, image indexes included. The repository table lists tag counts. Bytes without
tag references are not a prediction of what `gc` will reclaim: its retention and grace
windows still apply.

`Stage data` is the uncompressed data in recorded completed build stages, including builder
stages but excluding intermediate instruction checkpoints. It sums the chunk placement
lengths per stage tag: shared chunks count again for each stage and each placement, while
sparse holes, config metadata, and unused disk capacity are excluded. This is not a sum of
guest file lengths; filesystem metadata and padding within stored chunks count as data.
Missing size metadata makes the total unavailable rather than silently partial.

When `vk build` completes or restores a cacheable stage, it tags the immutable snapshot
manifest in `build-cache` as `stage-g<N>-<hash>` (legacy form `stage-<hash>`). A pending
upload must succeed before the alias is written. These aliases count as tags and add no
image data. Their retention follows the build-cache policy below. Stage sizes cover only
stages built or restored with this tracking, since the snapshots themselves do not record
stage boundaries. Status reports the stage data size as unknown when the store has a
nonempty build-cache repository but no recorded stage tags across its build caches.

`gc` holds the store lock exclusive only in short spells, so pushes and pulls wait for one spell
at most, not for a whole pass over a large store. One gc runs at a time, serialized by
`.gc.lock` in the store root. It reads every tag and manifest, decides what to drop and marks
what stays under the shared lock, alongside pushes and pulls. It then works in exclusive
spells. It first drops the tags. In an artifact store, it then removes the tags of the
[folds](#folds-and-gc) whose file nothing reaches. The blob sweep comes next, and last the sidecars,
membership markers and uploads.
Each spell first brings the mark up to date with whatever was tagged or pushed since, then
re-checks every item it works: a tag is dropped only if its bytes and mtime are as read, a
blob only if still unmarked, unleased and idle. That refresh is the primary safeguard; a
push's touch of the blobs it references, which puts them inside the grace window, is the
backup. A spell works at least 64 items, then more until half a second is spent, so how long
it holds the lock depends on the store's disk and on what was written since the last spell.
Unless the gc waits for good, a spell that cannot have the lock within its wait (about a second
and a half under `Wait::Try`) ends the pass partway: what it had not reached, stale sidecars
and markers included, waits for the next complete pass.

`gc` marks each reachable digest with a 64-bit hash. A fresh secret key per pass keeps
pushers from choosing colliding digests. A collision can keep an unmarked blob for that
pass. It can never cause `gc` to drop a marked blob.

`gc` streams blob directories. Without a size cap, a pass over millions of chunks uses
about 16 bytes per marked blob and up to a few hundred bytes per blob or membership
marker it may drop. During planning, `max_bytes` or `free_bytes` also requires the size
of every blob and the tag graph.

`gc` applies two windows:

- retention controls when idle tags stop being roots; and
- grace protects recent unreferenced blobs, digest-pinned manifests, and uploads. A request
  body that `gc` cannot open, another user's, is kept for a day at least.

In repositories whose last path component is `build-cache`, GC caps the idle window at
3 days for `snap`, `base`, and `stage` tags with an older or absent generation (for
example, `snap-g6-<hash>` or `snap-<hash>` for a generation 7 registry). The cap also
applies to prefix windows. During a rollout, an older client can refresh a tag's mtime by
looking up its manifest by tag. The annotation rules below apply to store-wide and
hub-added prefix windows. A locally configured prefix window ignores `keep` and can
expire a tag before its `expires` time.

A manifest can set its own tags' retention through annotations, which the pusher chooses:
`org.virtkit.retention=keep` keeps a tag however long it sits idle, and
`org.virtkit.expires=<seconds since the epoch>` drops it once that time passes, used or not.
A manifest without either, with one that does not parse, or one that is missing or
oversized, takes the window. One that is there but cannot be read aborts the pass, since it
might be the one keeping the tag: remove the tag or its blob to unwedge gc. The policy
follows the manifest, so every tag on it shares it, and re-tagging a manifest whose
annotations differ is how a pusher changes it (`vk registry put --keep|--ttl` does). An
expired tag's blobs go as any unreferenced blob does, after the grace window.

A reader that goes on reading blobs by path after it lets the store lock go — the lazy disk
views `vk build` boots its cached stages from — leases them: a file under `leases/` naming one
blob per line, written under the shared lock it found them under and locked for as long as the
reader lives. `gc` reads the leases under its exclusive lock and keeps every blob a live one
names, however long it has sat unreferenced; a lease nobody holds is its dead reader's, and
`gc` removes it. A `vk` older than leases takes none, so its builds are protected by the grace
window alone. Leases are as open as the umask allows, so on a store a group shares each member's
`gc` reads the others'. Like the store lock, they rest on `flock`: a store on a filesystem whose
locks do not reach every reader and collector (NFS, some FUSE and virtiofs setups) is not
protected by them.

Membership markers are not roots. After sweeping blobs, `gc` removes markers and manifest
sidecars whose content no longer exists. Repository traversal does not follow symlinks and
is bounded by the same repository-depth limit enforced on writes.

The mark phase follows a rooted OCI image index into its child manifests, through any
nesting, and keeps everything they reference. Each child manifest is visited once, so an
index that lists itself or forms a cycle still terminates. A root manifest it cannot parse
aborts the pass before deleting anything. A child that does not read as a manifest — a layer
an index names, or anything larger than a manifest may be — is kept and references nothing,
so no push can stop collection.

Plain files are tags and blobs under `files/` and need no pass of their own:
`gc` and `status` treat them as the repositories they are.

Flat stores (`[[flat]]`) have separate usage totals and eviction. For an existing registry,
`status --config` lists each configured prefix's object count, size and cap. It opens only
existing areas and counts a missing area as empty. Opening an area for inspection reaps
abandoned uploads without evicting objects.

After collecting repositories, `gc --config` attempts an eviction pass on each existing flat
store. A pass evicts objects when the store is over cap and reaps abandoned uploads even
below cap. The command reports stores left to another process and fails on eviction errors.
A running `serve` normally holds `evict.lock` and checks the cap at one-second intervals.
A dry run reports flat usage or counting errors and skips flat eviction. A root supplied by
`--root` or `VK_REGISTRY_ROOT` disables the config's `[[flat]]` bindings and `[[gc.prefix]]`
windows.

Hub-requested and scheduled gc also attempt flat eviction. When repository gc succeeds,
the hub's report includes the bytes freed by flat eviction and any flat eviction errors.
The registry sends up to 64 flat stores in `Usage.flat`. Older hubs ignore the field.

## Management by a hub

A registry may enroll with a `vk-hub` (`vk-registry join`), which then sees its inventory,
load and usage and, within what `[hub] allow` lists, makes it read-only, schedules and runs
its gc, binds prefixes to flat stores beside `[[flat]]`, which wins for any prefix it binds,
above or below, deletes a repository or a flat store's objects, and updates it on trial. The registry's authentication and its accounts database are
not involved: the session is an outbound WebSocket to the hub, authenticated with the
registry's own ed25519 key, and everything kept for it is under `<root>/hub/` (for the default
store, see "The default store"). Read-only is
enforced after authentication: every write a client asks for — pushes, uploads, deletions,
including a tag deleted from the settings pages — is answered 503, while keys and captions,
which live in the accounts database, and the lock service go on. The pull-through relay is
the exception: a read it relays still caches the digest-addressed blob or manifest it
fetched, so a read-only store still grows by what clients pull through it. See
[`docs/registry-hub.md`](../docs/registry-hub.md).

### Hub tokens

With `[hub] tokens = true`, an enrolled registry also takes the tokens its hub signs for
placed jobs, in either mode, beside the mode's own credentials. A token comes as a bearer,
or as the password of a Basic pair, and is told apart by its `vkt_` prefix. The registry
checks it in memory against the keys the hub last sent in its desired state, kept in
`<root>/hub/state.json` and taken again at start before the first connection: signed by a
known key, for this registry's ID, not expired beyond a minute of skew. A desired state that
sends no keys keeps the previous ones. The desired state also lists revoked subjects, as
`node:<id>` for a node the hub removed: a token whose `sub` is one is refused whatever it
says, now and after a restart, until the hub drops it from the list once none of its tokens
can be live; a desired state with no list keeps the previous one, as does one listing more than
4096. The registry announces this in its inventory, and the hub sends such lists only to a
registry that does. A bad token is a 401 with the mode's challenge, and
its refusal is logged, a line a minute at most. With tokens on, a shared secret starting with
`vkt_` is refused at start, since it would be taken for a token.

Once the hub answers that it no longer knows the registry (revoked, or not enrolled), the
registry drops the keys, in memory and in `state.json`, and refuses every token. A `vk-registry
leave` under a running `serve` does the same, noticed at the next heartbeat or redial: within
five minutes.

A token is answered by its grants alone: path prefixes with read, write and lock rights. A
prefix covers the repositories at and under it and the plain files under `/files/<prefix>/`
and `/s3/<prefix>/`; the pages, uploads and settings are refused to a token. Mounting a
manifest's references for a token skips the store-wide existence check, so neither the
answer nor its timing says whether the store holds a digest outside the token's grants.

Tokens confine only on a registry that refuses requests without credentials. On an open one
(shared-secret mode with no secret), a token's grants limit nothing more than sending no
credential does.

### Retention by prefix

`[[gc.prefix]]` gives the tags under a prefix (`path`, `path/…` and `files/path/…`) an idle
window of their own, `retention_days` or `retention_hours`, below the hub's floors if need be, since the operator
set it; the most specific prefix wins. Under such a window `org.virtkit.retention=keep` is
ignored and `org.virtkit.expires` holds only within it, since whoever may push there chose
them. `vk-registry gc --config` applies the configured windows to the store that config
names. A window replaces the store-wide retention while a pass removes tags by age at all,
and a tag it governs is one the size limit may drop, as any tag only age keeps. With gc in
`[hub] allow`, the hub may lengthen a configured window, and set windows on other prefixes no
shorter than the closest configured window covering them nor, when set, than
`[hub] min_retention_days`. A shorter window on a configured prefix leaves the configured one
in place; one below these floors elsewhere is refused and reported as `prefix-retention`. Under
a window the hub set, `keep` and `expires` hold as they do store-wide, against the size limit
too: a hub cannot drop a tag pinned there, nor one before its date.

## Guest credential proxy

With `vk run --registry-proxy` or `[registry] proxy_guests = true`, the host starts a
reverse proxy that injects a registry credential: the one `vk run` was given, or the
runner's — a bearer token when `token_file` names one, else the Basic pair, the precedence
every other `[registry]` client applies. The guest accesses it without credentials at
`registry.vk` through a sentinel address handled by the userspace network switch.

The proxy listens on a Unix socket rather than a port, and serves only processes of the user
running `vk`: the host's other users cannot borrow the credential through it. The proxy and
the switch each require the uid at the other end of a connection to be their own. Neither
accepts the kernel's overflow uid (`/proc/sys/kernel/overflowuid`, 65534 by default), which
stands for every user a user namespace cannot name: a `vk` running as that uid starts no
proxy. Large layers stream in both directions without being buffered; a request the proxy
can send again is held for that up to 16 MiB. The feature is opt-in and requires guest
networking.

The runner's credential is not scoped, so the proxy lends it for `/v2/` only. Under
`[registry] guest_credential = "job"` it lends a hub-placed job's own token instead, whose
grants this registry enforces ([Hub tokens](#hub-tokens)), and forwards `/lock/`, `/files/`
and `/s3/` too; under `/files/` only GET, HEAD, PUT and DELETE pass, so no MOVE or COPY names
the proxy in its `Destination`. A job the hub gave its pipeline's space (`VK_ARTIFACTS`)
reaches `/artifacts/` as well, with GET, HEAD, PUT and POST ([Pipeline
artifacts](#pipeline-artifacts)). A job without a token,
a gitlab-runner job included, gets a proxy that refuses everything.

A `vk dev` environment with `[dev.cache] shared` gets a proxy over its shared caches instead:
a local store of their own (`$XDG_CACHE_HOME/virtkit/shared-cache`), private to its user and
marked as the shared cache store, which each run serves in-process on a loopback port, behind
a bearer token made for that run and with [host-shared locks](#locks-of-a-local-store). Each
shared cache is an area: its name `<alias>` is the prefix `dev/<alias>`, the same for every
environment using the store. The token is not scoped, so the proxy does the confining: it
forwards the ping, the manifests and blobs of repositories under an area's prefix, S3 object
`GET`, `HEAD` and single-request `PUT` under one,
with the headers the [S3 view](#s3-view-for-sccache-s3) admits, and `/lock/acquire`, `renew`
and `release` whose every name is under one — by alias (`job/<alias>`) or by real name — and
refuses the rest. That confines names only: a shared-secret credential reads any blob or
manifest of a store by digest, whichever area it was pushed to, which is why the shared cache
store is never the build cache's store nor a registry server, but a store holding nothing
else.

## Connection limits

Every limit below applies before authentication, so a client that connects and sends
nothing cannot hold a task and a descriptor indefinitely: 10 s to finish a TLS handshake,
30 s for a request's headers to arrive (on connect, and again whenever a kept-alive
connection goes idle).

- **`max_connections`** (default 4096) is how many connections are served at once. Past it,
  the server stops accepting until one closes, and new clients wait in the listen backlog
  (4096).
- **`max_connections_per_client`** (default 1024) is how many of those one client address
  may hold: an IPv4 address, or an IPv6 /64, the block one host is commonly given. Without
  it, one busy host — a CI runner whose jobs all start pulling at once — could take every
  slot and leave the other runners waiting in the backlog. A connection past it is
  answered `503` with `Retry-After: 2`, the server's `WWW-Authenticate` challenge (a client
  probing `/v2/` learns from it how to authenticate) and an OCI `TOOMANYREQUESTS` error,
  then closed once up to 64 KiB of an unread request body is drained. At most 64 such
  answers are pending at once, each bounded by the handshake timeout and 12 s; past that, a
  turned-away connection is closed unanswered. The cap is logged at most once a minute per
  address, with the count turned away since the last line. Behind a TLS-terminating
  reverse proxy every client is the proxy's address: set it equal to `max_connections`
  there.

The server speaks HTTP/1.1 only, so every request in flight is a connection. `vk` fetches
or uploads up to 16 blobs at once per pull or push, so a host running N of them at once
holds up to 16·N connections; size `max_connections_per_client` to the busiest host and
`max_connections` to the fleet. `vk` waits out a `503`, a `429`, or a connection closed
before any answer for up to three minutes, with jittered exponential backoff; clients
before that change retried a closed connection three times over 14 s and fail on a `503`
at once. Build-lock requests (`/lock/`) are turned away like any other; the lock client
waits out a `503` too, an acquire for its own wait or at least 30 s, a renewal for up to
half the lease. Its release, holder and failure-memo calls do not: they are best effort, and
a refused release leaves the lock held until its lease runs out.

Each connection holds a file descriptor, beside the store files being read and written.
`serve` raises its soft open-file limit to the hard limit (at most `fs.nr_open`) and warns
when that is still below its connections, `max_connections` and the distribution
listeners', plus 832: 256 for store files and sockets, and for the artifact store 64
directories and the 512 blob shards it keeps open. It stops keeping shards open past a
quarter of the limit, and syncs a shard's entry again at each use instead. The system unit that
`install-service --system` prints sets `LimitNOFILE=1048576`. The user unit does not set a limit, so
the registry gets the limits of the user's systemd. A server started by hand gets the shell's
limits.

## Pipeline artifacts

The files a pipeline's jobs share and publish live in a content store of their own, beside
the image store:

```toml
[artifacts]
root = "/srv/vk-registry/artifacts"   # required; neither the image store's root, nor in it, nor holding it
cap = "2T"                            # required; uploads past it are refused

[artifacts.fold]                      # optional: fold published files as they age
after = "48h"                         # default
```

The artifact store uses the image store's layout (blobs, `repos/<name>/tags/`) and gc.
Hub gc and `vk-registry gc --config` use the same retention and grace periods for both
stores. Prefix windows apply only to images. The server checks for overlapping roots at
startup, and the CLI checks before either sweep. Hub gc uses the binding between stores.
For HTTP requests, `/v2/`, `/files/`, `/s3/`,
`/browse`, the exists probe, mounts and the lock service all work on the image store alone,
and the artifact store is bound to it only for the `/artifacts/` routes, and `/c/` for
[capability URLs](#capability-urls), to find. The hub
names one registry that says in its hub inventory (`artifacts`) that it serves the store,
publication batches included, as its artifact registry: every job's artifact token is for
it, whichever registry the job's node uses for images
([registry-hub](../docs/registry-hub.md#tokens)). An explicit `--root`
(or `VK_REGISTRY_ROOT`) makes `vk-registry gc` collect the store it names alone.

Before a downgrade or hand-over, check that the target registry accepts the configuration.
Version 0.131.1 and earlier cannot serve the artifact store. Remove `[artifacts]` and
`[[publish.root]]` before downgrading to them. For versions that support artifacts, remove
any keys they reject in those tables, such as `maintenance_keys` or `quota`.

Older registries can still run `vk-registry gc --root <artifact root>` on an unsharded
store; a sharded one they refuse to sweep. This preserves everything reachable from
retained directories. Expired history stays reachable until
the current registry compacts it.

The ignored test `the_previous_release_gc_keeps_every_reachable_object` checks the
0.131.1 binary in `target/previous-release/` against its published SHA-256. It simulates
60 idle days by aging files in an unsharded store written by the current registry. The old collector
must preserve the publication graph and, after compaction, reclaim objects reachable
only from expired history.

The cap counts blob allocation on disk. Each new blob reserves its length rounded up to the
filesystem's blocks (at least 4 KiB), plus one block, and is charged what it takes once
written, even when a later step of its write fails; a blob already present costs nothing.
Reservations and usage share one counter, so concurrent writes never pass the cap together,
and a write whose blob took more than it reserved, past the cap, is refused. Chunk uploads
and file completions reserve before they take the store lock shared; a directory transaction
reserves for each group of objects while it holds it, a batch for all of them at its commit,
and a batch refused as full is retried once, its locks let go, when the store is due to be
counted again (below).
Compacting a history (below) may pass the cap by the few objects it writes: it is how a full
store frees space. The registry counts blobs at startup under the exclusive store lock.
Before refusing a reservation outside the store lock, it recounts if the gc stamp changed
or the count is over an hour old. An incomplete recount leaves the previous count intact.

### Objects and directories

A directory is a repository of the artifact store whose tag `current` names its record:
`space/<gitlab>/<project>/<pipeline>` for a pipeline's space, `publish/<root>/<top>` for a top
directory of a publication root, `export/<gitlab>/<project>/<pipeline>/<id>` for an
[export](#exports). A root or top directory's name is a single repository name
component (letters, digits, `.`, `_` and `-`; not `.`, `..`, `tags`, `manifests` or `blobs`,
which would hide its record from gc); a hub grant whose expansion yields another grants
nothing. The hub rejects such product names and the registry rejects such root names. The
registry writes OCI manifests and indexes, so the gc mark walks them. Each serialized metadata
object, including provenance, is limited to 1 MiB, so one directory level holds at most a few
million entries (fewer with long names): a change past that is refused. GC follows children up
to 16 MiB.

| Object | Shape |
|---|---|
| file | manifest, `artifactType` `application/vnd.virtkit.file.v1`, its chunks as layers in order, size and sha256 annotated. When the manifest exceeds 1 MiB, an index lists its parts |
| link | manifest, `…link.v1`, no layers, `org.virtkit.link.target` a relative path |
| set | manifest, `…set.v1`, whose config is the provenance of what one batch added: the publishing job, the pipeline owning the entries, and each entry's source, each source once and each path by index; every entry of a subtree a batch copies is the batch's, at its new path. A tree entry, or a publication directory's record, names the ref owning it separately, when a placeholder grant resolved to it. A batch whose provenance passes 1 MiB is split across sets |
| tree | index, `…tree.v1`: one descriptor per entry sorted by name (name, mode, mtime, set, size, and the owning ref, the order and, for a copied subtree, the tree it was copied from and the copy made of it, where set, in annotations), then the sets they name; size, entry count and depth (at most 32) of everything below annotated. Past 1 MiB it is an index of shards packed to up to 512 KiB, each a name range with its own sets and totals |
| record | index, `…dir.v1`: the current tree first, then history shards (`…history.v1`) of the trees superseded within 24 hours, each annotated with its oldest and newest; `org.virtkit.retention=keep` or `org.virtkit.expires`, and a space's or an export's owning pipeline, an export's sealer, or the ref owning a whole publication directory. The current tree, and each tree in a history shard, carries the stamp of who made it current (`org.virtkit.published`, below) |

A change to a sharded tree rewrites only the shards it touches: existing name ranges are
kept, a shard grown past 1 MiB splits into shards of up to 512 KiB, and an emptied one goes.
Superseding a tree drops history shards wholly past the window, rewrites the one crossing it,
and appends to the newest; a clock gone back counts as the newest tree's time, so the history
stays in order. Before collection, hub gc and `vk-registry gc --config` compact publication
history under each directory's lock, even for idle directories. Dry runs skip compaction.
`vk-registry gc --root` also skips compaction but collects objects an earlier compaction
left unreachable.

Links resolve relative to their containing directory, including intermediate components.
Resolution stops after eight links or at an attempt to climb above the root. Publication
records retain history. Spaces do not, and one whose `expires` has passed is absent at once:
reads and writes find nothing there before gc removes it.

### Folds

A **fold** is a second form of a file: the decompressed content of the file, and the recipe that
turns this content back into the exact file. Trees, histories and exports go on naming the file
object, which does not change. The tag `current` of the repository `folds/<hex>` names the fold,
where `<hex>` is the sha256 of the file object. Directories, staging areas and the revocation list
are under other top-level names. If a file has a sound fold, gc frees the chunks of the file that
nothing else needs ([Folds and gc](#folds-and-gc)).

| Object | Shape |
|---|---|
| fold | manifest, `…fold.v1`, `org.virtkit.retention=keep`, annotated with the digest of its file object (`org.virtkit.fold.file`) and the file's `org.virtkit.size` and `org.virtkit.sha256`. Its layers are the blobs of its spans, in the file's order. Past 1 MiB, the fold is an index with the same annotations. The index lists parts (`…fold.part.v1`), and the layers of these parts follow each other: a span may continue in the next part |

A span is a contiguous range of the file's bytes. Together the spans cover the file exactly. Raw
and folded spans may come in any number and order. The first layer of
a span has the annotation `org.virtkit.fold.span`, which says what the span is. The span ends before
the next layer that has this annotation, or at the last layer:

- `raw`: consecutive whole chunks of the file object. The first layer also gives the span's length
  (`org.virtkit.size`) and where the span starts in the first of these chunks
  (`org.virtkit.fold.skip`). The span ends in the last of these chunks.
- `folded`: a recipe blob (`…fold.recipe.v1`), then the leaf blobs that the span is rebuilt from
  (`…fold.leaf.v1`). The first layer also gives the span's `org.virtkit.size` and
  `org.virtkit.sha256`, and the engine and recipe version that the rebuild needs
  (`org.virtkit.fold.engine`, `org.virtkit.fold.recipe_version`). A reader refuses an engine it does
  not have without reading the recipe.

The engine names its own leaves by index. A leaf may have any length, and may be empty. The leaves
are joined end to end, then cut into leaf blobs, so a leaf blob may hold part of a leaf or several
leaves. The recipe blob therefore starts with the lengths of the leaves: their count, then the
length of each in order, 64-bit little endian. The engine's recipe is the rest. The lengths add up
to the sizes of the span's leaf blobs.

A release never writes a fold over its own limits, and reads every fold within them. This release
has the limits below. A later release may raise a limit but never lower it, because a store may
already hold a fold of that size.

| What | At most |
|---|---|
| file | 1 GiB |
| leaf blob | 16 MiB, and at least 1 byte |
| leaf blobs of a fold, in total | 1 GiB |
| recipe blob, one per folded span | 64 MiB, and at least the 8 bytes of the count |
| recipe blobs of a fold, in total | 1 GiB |
| chunk of a raw span | 16 MiB. The first and last chunks of the span have at least 1 byte |
| blobs that the spans of a fold name, counted each time | 524,288 |
| parts of a fold | 256 |

A reader ignores the annotations it does not know. A change in how a span is rebuilt therefore
needs a new span kind, a new engine or recipe version, or a new media type: a reader refuses those
it does not know. Before a release writes folds that are over the old limits or that use one of
these additions, an earlier release must already be able to read them. Otherwise a rollback leaves
files that cannot be read.

Every blob a rebuild needs is a layer of the manifest or of a part. So a gc that knows nothing of
folds keeps all these blobs.

### Durable writes

Writers hold an exclusive `flock` under `dirlocks/` for the directory and a shared store
lock. They sync each new object before renaming it into place without replacement, then
sync its directory. They sync existing objects again in case a crash interrupted that step.
Before publishing the record, writers check and touch everything the tree adds so gc gives
it a fresh grace period. This covers sets and their provenance, files, parts, chunks, links,
subtrees and shards. If some chunks of a file are missing, the file is still accepted if it has a
complete [fold](#folds-and-gc) whose engine this release knows. Writers check that the fold's
objects and blobs are stored, but do not touch them: gc keeps them as long as something names the
file. Without such a fold, the commit is refused, and the error names the first missing chunk.

Writers stage and sync the tag in `uploads/` so a crash leaves no second tag in `tags/`.
After renaming it, they sync both directories. A retry syncs the existing tag before
returning. At startup the registry syncs the store root and every ancestor it can open.
Acknowledged writes survive power loss. A crash before the tag rename leaves unreferenced
objects for gc to collect after the grace window.

During [hand-over](../docs/registry-hub.md), the old process continues serving reads and
returns 503 with `Retry-After: 1` for new artifact writes. Hand-over fails if active writes
do not finish within 30 seconds.

### Publishing and removing a fold

While a fold is published or removed, a lease protects these from gc: the file, the fold that the
file already has, and every blob stored for the change.

A change of the fold's tag takes `.gc.lock` first, then the store lock shared. A gc holds `.gc.lock`
for its whole run, so only this gc can change a fold meanwhile: it removes the folds of the files
that nothing reaches ([Folds and gc](#folds-and-gc)). If a gc is running, the blobs already stored
for the change are kept, and the change waits until the gc ends or the caller gives up. The caller
can reserve space under the cap for the whole change before the first blob is written. If the store
is full, the change is then refused before it has written anything.

A fold is published only if all of this holds:

- the file has no fold. A fold is never replaced. If the registry stopped before the new tag was
  synced, a later gc could free the old fold's blobs, and a power cut could then bring back the old
  tag. If the tag does not hold a digest, publishing fails, but the fold can be removed. If the tag
  cannot be read at all, the fold can neither be published nor removed;
- the file is not revoked;
- the spans cover the file exactly;
- each blob of the fold is stored, has the size that the fold gives, and is synced;
- each recipe blob matches the leaf blobs of its span;
- the fold's own objects read back from the store.

These checks do not prove that the fold rebuilds the file. Whoever publishes a fold must first
rebuild the file from the stored blobs, and compare the size and digest of the result with those of
the original. This rebuild has lower limits than a
[rebuild for a reader](#rebuilding-a-folded-file): 5 minutes for the whole file, and 5 minutes of
CPU time and 3 GiB of address space for each child process. A reader on a somewhat slower or busier
machine can then still rebuild the file. The rebuilt copy is not kept.

Once all the checks pass, the tag is renamed into place and its directory is synced.

Before a fold is removed, every chunk of the file is read back, checked against its digest and
synced. The tag is then removed and its directory synced. After a crash at any point, the file can
therefore be read from its chunks or rebuilt from its fold.

If a sync fails after the tag has changed, the error says that the change was made but may not
survive a power cut. To make the change durable, make the same change again. If the change was a
publish, the second publish syncs the tag, then answers that the file already has a fold.

A file of 1 MiB or less gets no fold. It may be a checksum file, and an import reads the chunks of
such a file directly.

`vk-registry status --root <artifact store>` shows all the folds as one repository, `folds`. The
sizes of stored and referenced blobs include the blobs of the folds. The logical size of a folded
file counts in each repository that names the file, and not again under `folds`. A repository below
`folds/` with a tag that names something other than a fold is shown like any other repository.

### Folds and gc

Gc of an artifact store frees the chunks of a file that has a sound fold. The fold is then the only
form of the file.

**Which folds count.** While it plans, gc checks the fold of each file that something reaches. The
fold can stand in for the file's chunks if:

- the objects of the fold and of the file match their digests;
- the fold is a fold of that file and covers it;
- this release has every engine that the fold names;
- every blob of the fold is stored, and matches its size and digest.

Gc reads the blobs only if the file still has a chunk to free, normally once per fold. It then syncs
the blobs, the fold's objects and the fold's tag before it frees the chunks. Gc does not rebuild the
file to check the fold. Whoever published the fold did that first. If a check fails, gc says why and
keeps the chunks. If gc cannot tell whether a blob is stored, or cannot read it, the pass fails.

If a check fails and some chunks are not stored, the file cannot be read. If the reason is a missing
or damaged object of the file or of the fold, gc cannot tell which blobs the file needs. It then
frees no blob at all until the object is restored or nothing names the file any more.

**What gc keeps.**

- The file object, its parts and its config are kept as long as something reaches the file.
- A chunk of the file is kept if a raw span of a tagged fold names it, or if another file that has
  no sound fold names it.
- The blobs of every tagged fold are kept for the pass, even if nothing reaches the fold's file. Gc
  finds these blobs in the fold's objects. So if an object of the fold is missing or damaged, and
  the file's chunks are all stored, gc may free the blobs that only this object names.
- If a file is published while gc runs, its chunks that are still stored stay until the next pass.
- If a manifest that a tag or a directory needs is missing or damaged, gc keeps every fold, and all
  the chunks of the files that have a fold. Gc cannot tell which files this manifest names, and the
  manifest may come back before the pass ends. Each spell looks again for every such manifest. If a
  manifest is back, the spell marks what it names.

**When a fold is removed.** The tag of a fold does not keep the file. Retention and the grace window
do not apply to this tag: the fold stays as long as something reaches its file. If nothing reaches
the file, gc removes the tag of the fold, in separate spells after the tag drops. Each spell first
refreshes the mark. Before each removal, gc checks that the file is still unreached and that the tag
has not changed. The blobs of the fold stay marked in this pass. The next pass frees them, once the
removal of the tag is on disk. To tell whether a file is reached, gc compares whole digests, not the
hashes of the mark, which can collide.

A gc with a size limit, which vk uses for its own caches, refuses a store with folded files.

If the tag `current` of a repository below `folds/` names something else, an image for example, gc
treats this tag like any other tag. If the manifest that the tag names is missing or is not a JSON
object, gc still treats the tag as the tag of a fold.

**Which stores.** These rules apply to artifact stores only. A store is an artifact store if it has
the directory `dirlocks/`. Every release with artifacts makes and syncs this directory when it opens
an artifact store, and an image store never has it. The marker is in the store and not in the
configuration, so `gc --root`, `gc --config` and the hub's gc all behave the same. In a store
without this directory, folds are ordinary tags whose manifests ask to be kept, and gc keeps both
forms of every file. A release that does not know folds does the same.

The ignored test `the_release_before_folds_collects_around_them` checks this with the 0.143.0 binary
in `target/previous-release/`, for both layouts. Files whose chunks this release has already freed
stay whole in their folds, but 0.143.0 cannot serve them.

### Rebuilding a folded file

A file is always rebuilt whole. The registry reads every blob of the fold and checks its size and
digest. It copies the raw spans, and the engine rebuilds the folded ones. The registry then checks
the size and sha256 of each folded span, and of the whole file.

The output is a file without a name on the store's filesystem, so nothing else can open it and
nothing is left of it after a crash. If the filesystem does not support files without a name, the
registry creates the file with a name and removes the name at once. A crash in between leaves an
empty file, which gc removes.

The output is synced before it is used. If the kernel failed to write some of the output, the sync
reports the failure and the rebuild fails. Without the sync, later reads could return other bytes.

On a damaged recipe, the engine may crash, take more memory than its limits allow, or never end. The
engine therefore runs in a child process, one for each folded span. The child is the registry's own
binary, run with a hidden subcommand that does not start the async runtime. The registry itself
reads the store and writes the output. The child receives the recipe and the leaves through a
socket, and sends the rebuilt bytes back through the same socket.

| The child | |
|---|---|
| has open | only its socket, `/dev/null` and a pipe for its error messages, even while a hand-over makes other descriptors of the registry inheritable |
| address space | 4 GiB |
| CPU time | 10 minutes, then the kernel ends it with `SIGXCPU`, which nothing else sends |
| files it may write, core dumps | none |
| environment | empty |
| priority | a nice value 10 above the registry's, 19 at most |
| when memory runs out | the first to be killed (`oom_score_adj` 1000) |

When memory runs out and the kernel kills the child, only the requests that wait for this file
should fail. Under systemd and under Kubernetes, this requires a setting. Without it, the registry
stops too:

- Under systemd, the unit must set `OOMPolicy=continue`, as the units from `install-service` do. By
  default, systemd stops the whole service.
- Under Kubernetes, on nodes with cgroup v2, the kubelet must set `singleProcessOOMKill: true`. By
  default, the kernel kills the whole container when the container reaches its memory limit. If you
  cannot change the kubelet, give the container a memory limit that leaves 4 GiB for each rebuild
  that can run at the same time.

The rebuild of a whole file may take 10 minutes, including the time each child takes to read what it
is sent. The registry kills a child when that time is up, and when the rebuild is stopped or fails.

The registry waits for each child by its pid. It never waits for whichever child ends first: during
a hand-over, the registry has another child, the new release, whose exit status must be left for the
service manager to read.

If the registry dies, the kernel kills the child. The kernel does so when the thread that started
the child ends, even if the registry is still running. A single thread, which lasts as long as the
registry's process, therefore starts every child.

A child holds the leaves and the output of its span in memory at the same time. In measurements, a
ZIP of 160 MiB takes 0.4 GiB of memory and 14 seconds. A single stream of 1000 MiB, about the
largest that a fold may hold, takes a minute and a half and 3.3 GiB, which is nearly all of the
child's address space. A fold with such a stream cannot be published, because the check before
publishing allows only 3 GiB.

The engine is linked at a fixed commit. The build fails if the engine's recipe version is not the
version that folds name: a release with another recipe version could not rebuild the files folded so
far.

### Taking a file apart

To fold a file, the registry first needs the file's decompressed content and the recipe. A child
process finds both. It is confined like the child that [rebuilds a file](#rebuilding-a-folded-file),
and for the same reasons. The child receives the file through its socket, decompresses the gzip
streams and the ZIP entries that it finds, and sends back the recipe and the leaves.

The child does not look for compressed streams inside the content of a gzip stream or of a ZIP
entry, even an entry stored without compression. Decompressing these inner streams takes longer, and
it saved no space on the files measured.

The registry writes the answer to a file without a name. It checks that the answer has the length
that the child announced, and that the recipe and the leaves are within the limits of a fold. It
does not trust the answer beyond that: a fold may be published only after the file has been rebuilt
from it.

### Folding and unfolding a file

Folding a file has these steps:

1. Leave the file as it is if it already has a fold, if it is revoked, if it is too small or too
   large, or if it does not start like a ZIP or a gzip file.
2. Take a lease on the file's objects and chunks, and have a child process [take the file
   apart](#taking-a-file-apart). The registry checks the SHA-256 of the file while it sends the file
   to the child. The child's answer goes to a temporary file, which counts in the same room as the
   rebuilt copies.
3. Cut the leaves into blobs, with the smallest class of the
   [content-defined chunking](../vk-core/src/cdc.rs). Each leaf of 16 KiB or more is cut by itself.
   The smaller leaves between two such leaves are put end to end and cut together. So two versions
   of an archive share their members of 16 KiB or more, even if the members are in another order.
   Smaller members are shared only where their neighbours are the same too. The class does not
   depend on the size of the file, so two versions of different sizes are cut in the same way.
4. Compare two amounts of disk space: what the fold adds to the store, and the chunks of the file
   that the fold does not use. If the first amount is over 80% of the second, leave the file as it
   is. The second amount is the most that a gc can free: a gc keeps a chunk that another file also
   uses. Nothing has been stored at this point.
5. Reserve room under the cap for all the new blobs, then store them. The room that a gc will free
   later is not deducted.
6. Check that the fold [rebuilds the file](#publishing-and-removing-a-fold).
7. Publish the fold, after waiting for any running gc to end.

To unfold a file, the registry first checks whether the file has a fold. If it has none, the
registry only syncs the directory where the tag of the fold would be, because an earlier unfolding
may have crashed before this sync.

If all the chunks of the file are stored, the registry removes the fold, even if the fold is
damaged. Otherwise it reserves room for the missing chunks, rebuilds the file as for a reader, and
cuts the rebuilt file into the chunks that the file object lists. It stores the missing chunks, each
checked against its digest, then removes the fold. A revoked file can be unfolded too, because an
older release may have to read the store.

The work can stop or crash at any point, and the file stays whole. The file is read from its chunks
until the fold is published, and from its chunks or its fold until the fold is removed. The next try
uses the blobs that are already stored. If there is no next try, a gc frees the blobs that nothing
needs.

If the child runs out of time, the file is left as it is, and the caller is told that another try is
likely to fail in the same way. If something other than the registry kills the child, the caller is
told to try again, because the file may not be the cause.

A gc of a release without folds removes a file that nothing names any more, but leaves the fold of
that file. There is then no file left to unfold. A gc of this release removes such a fold.

| | |
|---|---|
| size of a file that is folded | over 1 MiB, at most 256 MiB |
| the child that takes a file apart | 4 GiB of address space, 10 minutes of elapsed time and of CPU time |
| all the work on one file, waits included | 1 hour |

The memory of the child that takes a file apart sets the largest size. A file of 256 MiB that holds
488 MiB of content took 4.0 GiB of address space as one gzip stream, and 1.8 GiB as a ZIP of members
of 8 MiB. A gzip file of 343 MiB exceeded the limit.

### The `fold` and `unfold` commands

`vk-registry fold` and `unfold` ([docs/artifact-folding.md](../docs/artifact-folding.md)) connect to
`<artifacts root>/.fold.sock`. Every registry that has an artifact store serves this socket. Its
mode, the check of the peer and the hand-over to a new release are the same as for the
[import socket](#import). The registry does the work because it holds the count of the store's bytes
and gives the rebuilds their turns. It does one run at a time. If a client disconnects, the registry
stops the client's run: it drops the work on the current file, and the files already done stay done.

A socket that does not answer does not prove that no registry runs. In that case the command opens
the store itself, and holds `.layout.lock` exclusive until the command ends. Every other process
that has the store open holds this lock shared. So the command is refused while a registry or a gc
has the store open, and a registry or a gc is refused while the command runs.

A run takes the files one by one, and takes each file object once, even if it has several names. An
error on one file does not stop the run. `fold` stops when the store or the disk is full, because
the next files would need room too. `unfold` goes on, because a smaller file may still fit.

`unfold --all` finds the folds by listing their tags, and fails if it cannot read an entry. It lists
the tags again at the end, and succeeds only if no fold is left.

### Background folding

With `[artifacts.fold]`, a thread of the registry folds the files of the current trees once they are
`after` old. The thread starts once the registry serves. It makes a pass every hour, or every
`after` if that is shorter, but waits at least 10 seconds between two passes.

A file's age counts from the time of its file object's blob. A commit sets that time, unless the
directory already had the same entry for the file, with the same provenance set. So the age starts
over when the file is named at another path, or by another job. It also starts over when the file is
uploaded again, because its object is written again. A read, a gc, a lease and a fold do not change
that time.

An idle pass reads one tag per publication directory. For each directory, the process remembers the
record it had and when its next file is due. A pass walks a directory again only if the record has
changed or if that file is due. The process also remembers the files that need no other look. If a
pass walks any directory, it lists the folds once. A directory that cannot be read is logged once
and skipped.

The tries that did not lead to a fold are recorded in `.fold-tried`, for the next process: the file
object, the reason, the time and the number of tries.

- A try is written before its child starts, so a file that takes the registry down is not tried for
  ever.
- A file that can never be folded is not tried again.
- A file that is too slow, or whose child is killed or never ended, is tried three times.
- A file that is not worth folding is tried again once another file of its directory is folded,
  within the same three tries.
- A plain restart during a fold counts as a try, because it looks the same as a crash. An update
  does not count as a try.
- Tries are forgotten 30 days after the last one, except for the files that can never be folded. A
  file that is not worth folding gets its three tries back, but still waits for another file of its
  directory.
- `.fold-tried` holds 20,000 entries at most. It also holds what background work added since the
  last gc.
- If `.fold-tried` is damaged or cannot be read, the registry logs this and forgets the tries. It
  also forgets them if a release that folds in another way wrote the file.

A pass ends when a child is killed, or when the host has no memory, process or descriptor for a
child. A host in trouble then costs one file a try per pass, not every file. The files with the
fewest tries go first, and among them the oldest. So a file whose child is killed each time holds
back no other file.

Background work leaves room for others, and counts that room as uploads do. Under the cap, it leaves
a tenth of the cap. On the disk, it leaves three things: what is reserved, the free space that the
rebuilt copies always leave, and all the space that these copies may still take. Without the third,
background work could fill the disk until folded files cannot be served. Between two gcs, background
work adds a tenth of the cap at most. It evicts no copy that was asked for within the last hour.

A file that finds no room is put off: from then on, it comes after the files that were not put off,
and after those that were put off earlier.
The pass goes on with the files of at most half its size. Each file refused halves this limit again,
so a lack of room costs a few children, whatever the number of files. The limit
stays for the next passes, until a gc has run or the store holds less. If the disk or the room for
the copies was too small, the limit also ends after a day. For background work, the
store is counted again only after a gc, before anything more is added.

A pass also ends when the work on one file takes more than an hour, because the readers that kept
this work waiting would keep the next files waiting too.

A pass and a run of the command exclude each other. A run first takes its slot. A pass that sees the
slot taken stops its child and ends. A pass also ends when the registry becomes read-only, is
displaced or hands over. A fold that is cut short in this way does not count as a try. The pass
counts as a write to the store until it has recorded that, so a hand-over waits for it.

### Reading a folded file

A read uses the file's chunks if all the chunks that the range touches are stored. Otherwise the
registry rebuilds the file from its fold. A revoked file is refused before the registry looks at its
chunks or its fold. The registry checks again after a rebuild that the file is not revoked. A
`HEAD`, 304 or 416 rebuilds nothing.

If chunks are missing and no fold can replace them, the answer is a 500. The log names the
missing chunk and says why the fold is of no use: there is none, or it needs an engine that this
release does not have, for example. If the file has no fold, the registry finds this out before the
reader asks for a turn, so the reader neither waits nor is told to try again. When the registry has
found a chunk missing and then finds no fold, it looks for the chunks again, because the file may
have been unfolded meanwhile.

The registry takes the shared store lock once to find the file, to choose between its chunks and its
fold, and to lease the blobs that the read or the rebuild needs. Then the request waits for the
rebuild with no lock, no read slot and no thread. The answer starts once the whole file is rebuilt
and checked, so a failed rebuild is an error status and never a body cut short. The
lease belongs to the rebuild, not to the request: the fold may be removed, and a gc may run, before
the rebuild ends.

All requests for a file that is being rebuilt wait for the same rebuild. If they all leave, a
rebuild under way goes on, still charged to the request that began it. A rebuild that still waits
for its turn is dropped.

The registry keeps the rebuilt copy, as a file without a name, so that the file can be read again.
It finds the copy by the file's SHA-256, in memory only: processes never share copies, and a restart
loses them.

The limits below differ for jobs and maintenance keys, which use the artifact routes, and for
readers of the distribution surfaces: the [distribution listener](#distribution), `/public/` and
[capability URLs](#capability-urls). The room is what the copies may take, in bytes and in files.

| Per process | |
|---|---|
| copies | 4 GiB and 64 files, including the copies being made and those still being read |
| space left free on the filesystem | 1 GiB |
| rebuilds at once | 2, at most 1 of them for the distribution surfaces |
| rebuilds waiting, for jobs and maintenance keys | 256 |
| rebuilds waiting, for the distribution surfaces | 4, at most 2 of them per client address |
| time a request waits for a rebuild | 14 minutes |

The registry takes the room for a copy before the rebuild starts. To make room, it evicts the copies
that have been unused the longest. It never evicts a copy that is being read.

A job or a maintenance key waits for its turn and for room, with no limit per client address. The
jobs of a CI node share one address, and an agent gives up after a few refusals in a row. A job gets
its room together with its turn, and holds no room while it waits. Jobs are served in the order they
asked.

A job or a maintenance key that reads a rebuilt copy must keep the [pace](#distribution) that the
distribution listener asks for, because the copy takes room. If it falls behind, the registry drops
the connection. Reading a file from its chunks has no such limit.

A job that lacks room holds back the jobs after it, so that smaller files do not take the room it
waits for. It does not hold back a rebuild that already has its room, because the job may be waiting
for that very room. The registry looks for room again every 200 ms, because readers may have ended.
If the filesystem would have too little space for a job even without any copy, only something
outside the registry can free enough space. The job then holds back no other reader.

No reader waits for the work of [folding or unfolding](#folding-and-unfolding-a-file) a file: taking
the file apart, and rebuilding it. Only one such piece of work runs at a time, so a reader can have
the other turn. It starts only while no reader waits for a rebuild. A job that waits for space on
the filesystem also counts as a reader that waits. Once this work has its turn, it fails at once if
there is no room for its temporary file, or if a job is known to lack room.

A job or a maintenance key gets a 507 at once for a file that is too large for the room or for the
filesystem. On the distribution surfaces, the answer for such a file is a 500.

A request waits at most 14 minutes because the virtual switch of a job's guest resets a connection
on which the guest has sent nothing for 15 minutes.

Readers of the distribution surfaces wait for a turn within the limits above. They take their room
when they ask. Without a place to wait or without room, they are refused. The limits below ensure
that they cannot take the turns or the room of jobs and maintenance keys:

- Together, these readers hold at most half of the room, even in copies made for jobs.
- The other half is for jobs. If the filesystem has too little space for what jobs have not used of
  their half, these readers get no new copy.
- One client address holds at most half of the readers' half: 1 GiB and 16 files. This counts the
  copies being made for that address and those it reads, because it may read as slowly as the
  listener allows. Behind a reverse proxy, all clients share this limit.

A reader who is refused evicts no copy. The limits are the same for readers with a distribution key
and readers without a key.

Except for a file that is too large, a request past any of these limits gets a 503. A request also
gets a 503 if the filesystem fills up during the rebuild. So does a request that waits for the
rebuild of another request, if that rebuild does not start because the file was unfolded meanwhile.
A request that needs a rebuild also gets a 503 when a hand-over stops the rebuilds.

`Retry-After` is 1 second on the artifact routes. On the distribution surfaces, it is 10 seconds,
about what a rebuild takes, if the request lacked a turn or room, waited too long, or met a full
filesystem. It is 1 second if the request lacked body slots, if the file was unfolded, or if a
hand-over stopped the rebuild.

On the distribution surfaces, a rebuild takes as many body slots as reading the whole file from its
chunks, and takes them before it asks for its turn. Reading a copy that exists takes only the slots
of the range.

Before the registry executes another program in its own process, it stops its rebuilds and waits up
to 10 seconds for them to end, because the new program would not know their child processes. It
stops them during the 5 seconds that the open requests have to end, so that the requests that wait
for a rebuild get their 503. A release that cannot take over the sockets is executed without these
5 seconds, so a request that waits for a rebuild may be cut before it gets its 503.

A rebuild may take more than 10 seconds to stop, for example if it is stuck on a disk. The registry
then executes the program anyway. The kernel first ends the threads of the registry, so a thread
stuck on a disk delays the new program. If a child is left, the kernel kills it, but the new program
does not reap it.

If the new release runs beside the old process, the rebuilds are not stopped. The old process
finishes its open requests, for at most `[hub] update_drain_minutes`. Each process has its own
copies and limits, so together they may use twice the room and run twice the rebuilds. Once the
release serves, the old process drops the copies that nobody reads. It drops a copy that is being
read when its last reader ends.

### Chunks, files and reads (`/artifacts/`)

Only a placed job's [hub token](#hub-tokens) carrying its identity (`ci`) reaches these routes,
and a maintenance key the reads, removals and revocations below; a token without it, a session, an API key
and the shared secret are 403, in either mode. A
read-only registry refuses their writes as it refuses the image store's.

| Route | Does |
|---|---|
| `PUT /artifacts/chunks/<digest>` | store a chunk of at most 16 MiB (`Content-Length` required) and stage it for the job's pipeline |
| `POST /artifacts/pack` | store and stage several chunks, below: 201 `{"stored": <count>}` |
| `POST /artifacts/chunks` | `{"chunks": [...], "bases": [...]}` → `{"present": [...], "any_cut": true, "pack": <bytes>, "pack_frames": <count>}`, for the pipeline's staging area and the bases |
| `POST /artifacts/file` | `{"chunks": [...], "bases": [...]}` → 201 `{"digest", "size", "sha256"}`, or 409 `{"missing": [...]}` |
| `GET`/`HEAD /artifacts/dir/space/<path>` | the pipeline's own space |
| `GET`/`HEAD /artifacts/dir/<root>:<top>/<path>` | a publication path one of the token's own directory grants covers |
| `POST /artifacts/dir/space/<path>`, `POST /artifacts/dir/<root>:<top>/<path>` | `{"ops": [...]}` → `{"record", "tree", "stale", "ops"}`: a batch, below |
| `POST /artifacts/revoke` | `{"sha256"}` → `{"sha256", "generation", "blocked", "new"}`: a maintenance key revokes a file, below |
| `POST /artifacts/exports` | `{"path", "ttl"}` → 201 `{"export", "tree", "expires"}`: seal a directory of the job's pipeline's space, below |
| `GET`/`HEAD /artifacts/dir/export:<id>/<path>` | an export of the job's pipeline |
| `POST /artifacts/capabilities` | `{"source", "ttl"}` → 201 `{"capability", "path", "expires"[, "url"]}`: a capability URL reading a directory the job reads, below |
| `POST /artifacts/capabilities/revoke` | `{"capability"}` or `{"all": true}` → `{"revoked": <count>}`; a maintenance key's `{"capability"}` or `{"gitlab", "project", "pipeline"}`, below |
| `GET`/`HEAD /c/<handle>/<path>` | The handle grants access to a file in its tree. `GET` supports a single byte range |
| `POST /artifacts/shares` | `{"paths", "target"}` → 201 `{"token", "target", "expires"}`: share paths of the job's pipeline's space with a pipeline of the branch `target`, below. With `{"paths", "children": true, "write"}`, share them with the child pipelines instead: `target` is null in the answer |
| `GET`/`HEAD`/`POST /artifacts/dir/parent/<path>` | with `x-vk-share`, the path of the parent pipeline's space that the share lets the child pipelines write |

Probe and file lists hold at most 262,144 chunks, in a body of at most 24 MiB, and a batch
body is at most 16 MiB whatever its operation count; past either, 413.

**Staging.** A chunk must hash to its digest. The registry skips compression for recognized
compressed formats and otherwise uses zstd only if it saves space. Each chunk is stored
durably with a membership marker in `staging/<gitlab>/<project>/<pipeline>` and refused with
507 if the reservation exceeds the cap or 507 `QUOTA` if staging exceeds the pipeline or
project quota (below). A stored chunk reserves zero bytes, but even that reservation can
fail if the store is already over its cap. A chunk staged already, or whose marker is
renewed, is answered only once its marker is synced, whichever writer made it. A probe
checks only the pipeline's unexpired staging markers and the named bases. It holds the
shared store lock through lookup and refresh so gc cannot intervene. It restarts each
present chunk's grace period and reports the chunk missing if the refresh fails.

**Upload memory.** Before reading a chunk's body an upload waits for one of 32 slots and for
its share of a 256 MiB budget: the chunk's length, for the body as read, and the longest
zstd frame it may compress to, a little over its length, for the buffer of the copy the
store may compress, each in 64 KiB units begun. It holds both until the store is done with
the bytes, even after the client has gone. The budget leaves out what any request holds,
the connection's buffers and the request's own state, and the compressor's own state, one
for each store thread. A body that sends no byte for 30 s once its upload holds its share
is answered 408, and what it held is freed; the wait for a slot or the budget does not
count, as the client is not the one late.

**Packs.** A pack's body is a sequence of frames, each a big-endian `u32` length, the
chunk's raw 32-byte SHA-256 and that many bytes: at most 64 MiB in all (`Content-Length`
required, 411 without it, 413 past it), at most 4,096 frames, each of 1 byte to 16 MiB.
The probe's answer advertises the limits as `pack` and `pack_frames`; an agent seeing none
uploads chunk by chunk, and one answered 404 or 405 on the route asks again which chunks are
missing and puts those alone. Once one pack is answered so, the agent sends no pack again
until it exits, from any view of the job, retries included. Packs that only failed on the way, which a registry without the route may
cause by cutting a pack short unanswered, are followed by a pack of no frame: a 404 or 405
to it means the same. The agent fills a pack with up to 16 MiB of frames, heads
included, short of the advertised limits; a chunk whose frame alone is longer goes in a pack
of its own, of up to 16 MiB and 36 bytes, and one whose frame passes the advertised `pack`
is put alone. A pack waits for one of 4 reader slots and 1 MiB of the
upload budget, for what it holds of its body past the chunk it reads, before reading any of
it. Each frame is then staged as a `PUT` of the chunk would be, waiting for its own slot and
share of the budget before its bytes are read, up to 16 frames of a pack at once so that
their syncs overlap. Every chunk started is waited for. The first frame in frame order not
staged answers: a refusal as that `PUT` would, a storage failure 500, a zero-length,
truncated or stalled frame 400 or 408, a chunk over 16 MiB 413 `TOO_LARGE`, and a frame
past the 4,096th 413. The rest of a body still whole is read and dropped before the answer,
which a client still sending would otherwise miss. The frames before it are staged, and
some after it may be; a pack sent
again stages what it lacked, and charges nothing again for what is staged. Frames of the
same chunk in one pack are staged one after another, so the chunk is charged once. An empty
pack stages nothing.

**File identity.** A file is its size and SHA-256, however it was cut into chunks: a batch
adding a file where the same bytes are already (below) is a retry, and an import racing a job
finds them present. The probe's answer says so with `any_cut: true`. A registry before this
compared file objects, so the same bytes cut another way conflicted: an agent that does not
see `any_cut` cuts as agents did then.

**Chunk sizes.** The registry takes any cut of at most 16 MiB a chunk. Agents and imports cut
with FastCDC at a class chosen by the file's size (`vk_core::cdc`): an average of 64 KiB up to
1 GiB, 256 KiB up to 4 GiB, 1 MiB up to 16 GiB and 4 MiB beyond, with a minimum of a quarter
and a maximum of four times the average. A class aims at about 16,384 chunks a file on
average, a target rather than a limit: the count depends on the content, and a file past
64 GiB averages more, up to the 262,144 a file takes. 16,384 chunk descriptors make about
2 MiB of file object, stored as parts of at most 1 MiB, an object's limit. From 80% to 125% of a class boundary, an agent also cuts the file at the class across
it and keeps the cut leaving fewer bytes to upload, so a version on the other side still
deduplicates; an import cuts at the file's own class only. The same bytes can therefore make
different file objects, which compare equal (above). An agent that does not see `any_cut`
cuts every file at the 4 MiB class.

**Bases.** A probe or completion may name up to 16 bases (`bases`, else 400), each a path
the job reads as `GET` would (`space/<path>`, `export:<id>/<path>`, `<root>:<top>/<path>`): one
it may not read is 403, one naming nothing holds nothing. A base holds the chunks of every
file below it, or of the file it names, excluding revoked files and blocked chunks. More than
1,048,576 distinct chunks in one base returns 413: about 64 GiB of distinct content cut at
64 KiB, 4 TiB at 4 MiB, so a base names the earlier build itself rather than the directory of
every build. The registry caches sets in memory by tree or file digest and revocation
generation. It evicts the oldest sets first to stay within about four million chunks and 1,024
sets. Concurrent requests share the computation for each cached set.

**Completion.** Each chunk must be staged for the caller or available from a named
base at completion time. Before staging or reading any chunks, the registry reserves
pipeline and project quota for the file and each distinct chunk it must stage from a
base. Under the shared store lock it checks each such chunk against current revocations,
stages it and charges it like an upload.

The registry reads the chunks in order without a lock to compute the file's size and
SHA-256. Under the shared store lock it rechecks the chunks and revocations, stores the
file durably and records completion in `completed/<gitlab>/<project>/<pipeline>`, which
publication requires. A revoked file or a blocked chunk returns 409 `REVOKED` with the
blocked digests in `revoked`. GC may reclaim unreferenced files and chunks after the
grace period and remove a completion record with its file.

**Reads.** A path is percent-decoded as a URL path (`+` is kept); a malformed escape or name
is 400. If the path resolves, the grants must cover the target and every link followed
or the registry returns 403. A grant naming an entry (no trailing `/`) reads a file or link
there, never a listing: a directory is listed only under a grant covering what is below it.
A directory path answers a JSON listing (`record`, `tree`, and each entry's name, kind, size,
sha256, link target, mode and mtime, and `revoked` for a revoked file). Its `ETag` is the
SHA-256 of the listing because the record and revocations can change without changing
the tree. A revoked file returns 410 `REVOKED`. Other files stream as attachments one
chunk at a time, with the file object's digest as `ETag` and the whole file's SHA-256
in `x-vk-sha256`. Listings and files carry `Cache-Control: no-cache`. Both name the
directory's record in
`x-vk-record`, for a batch's `If-Match`. The file's chunks are leased for the whole response,
so gc cannot remove them. If a chunk is not stored, the file is [read from its
fold](#reading-a-folded-file). The registry streams each blob from disk, decompressing it
as needed. A chunk size mismatch fails the response.

### Batches

A batch applies 1 to 4096 operations in order under one directory lock. Paths are relative to
the directory in the URL. The registry commits the whole batch or none of it, except for
adds in a stale batch (below).

| Op | Does |
|---|---|
| `{"op": "add", "path", "source"}` | adds a file or subtree. Adding a file of the same bytes, however cut, or an unchanged copy of the same subtree returns `unchanged` and leaves the entry as it is, unless the grant claims ownership for the ref. Different content conflicts. |
| `{"op": "replace", "path", "source"}` | replaces a file or link with a file, or adds it |
| `{"op": "link", "path", "target"}` | creates or moves a link |
| `{"op": "remove", "path"}` | removes a file, link or empty directory; one already gone is unchanged |

A source is `file:<digest>`, a file with a current completion in the job's pipeline
(see below, otherwise 409 `{"incomplete": [...]}` lists all files the job must
complete), every chunk of
which is still staged (else 409 `{"missing": [...]}`), or `space:<path>`, read from one
reading of the job's space, a subtree only if none of its links leads out of it, or
`export:<id>/<path>`, a file or subtree of a live [export](#exports) of the job's pipeline
(else 409), each export read once. A file that is revoked, or holds a chunk a revocation blocked,
is 409. Operations
never follow links in their paths; missing directories are created. `If-Match: "<record>"`
accepts one digest from `x-vk-record`, quoted or bare (otherwise 400). A mismatch returns
412 `{"record"}`. Without `If-Match`, the registry applies the batch to the current record.
The response reports each outcome (`applied`, `unchanged`, `stale`, `withheld`) and sets
`ETag` to the record digest if a record exists. An unchanged batch syncs the current record
before replying so retries are durable. A refusal is 400,
403 or 409, with the index of the operation that caused it, if one did (`errors[0].op`); a
directory level past what its tree can index 409 `TOO_LARGE`; a full store 507, once a store
counted again since a gc elsewhere refuses it too; a quota 507 `QUOTA`, naming it (below); a
hand-over 503 with `Retry-After: 1`.

**Spaces.** Jobs can write to their pipeline's space without grants or policies. Each change
resets the seven-day lifetime. Unchanged batches leave it alone. Expired spaces disappear
immediately (above). Spaces keep no history.

**Publication directories.** Every path must lie within one of the token's own directory
grants. A grant with `via`, from a hub before 0.143, gives no access. A grant naming an entry (no
trailing `/`) covers a file or link
there, never a subtree added there nor anything below it. A grant with `trust` accepts
no `file:` source and no link. It accepts only an export or a path the pipeline received as a
[share](#shares), named by its place in the space (`space:<path>`). With `protected`, a job
of a protected ref must have sealed or shared it. With `promoted`, it must have been received
as a share with the pipeline that a push started. If a grant without `trust` also covers the path,
that grant accepts any source.
Within that:

- An entry is its pipeline's: a file or link outside the root's `mutable` paths is replaced or
  removed only by the pipeline whose set added it. Removing a non-empty directory, an ordered
  path or anything created once needs a maintenance key (below).
- Adding identical content, a file of the same bytes however cut, is a retry. Replacing it
  or setting the same link still requires the usual permissions. Claiming an existing entry
  through a placeholder grant (below) counts as a change.
- A subtree added is the batch's throughout: every entry under it takes the batch's set, at its
  new path, and on ordered paths its writer's order. What came from an export is recorded in
  the set for each entry, with the export's ID, tree and sealing job as named in its token.
  What came from a share also records the hash of the share token, the pipeline that shared it
  and the pipeline that received it.
  These records determine whether the grant's `trust` applies and survive once the export is
  gone.
- Ordered paths carry the order of the pipeline that last set them, its ID, even to what they
  held. A replace or link
  from an older pipeline is `stale`; a batch holding one applies only its adds, `withheld` the
  rest, and in an `atomic` top directory lands nothing at all.
- At or under a `create_once` path that existed before the batch, only an add of what is
  there already goes through, as a retry.
- A grant whose path a ref placeholder filled (`owned`) records the job's ref (instance,
  project, `refs/heads/…`, protection) on the entry it resolved to, or on the record when that
  is the top directory, the first time it writes there. Writes at or under an entry another ref
  owns are refused, through any grant; a protected ref takes over what an unprotected one
  created, through the grant resolving to it.
- A new link's target is relative to its parent and must stay within the top directory and
  the job's grants. The registry rejects links that escape the final tree. If a link resolves,
  it checks the destination and every link followed against the grants. Later batches need
  not recheck existing links that pass through changed paths. Reads check each link anew.

**Stamps.** Each top directory records the job whose batch made its tree current.
The `org.virtkit.published` annotation follows the tree into history. It identifies the
GitLab instance, project, branch (`refs/heads/…`) or tag (`refs/tags/…`), commit if known,
pipeline and job. Maintenance writes, stale or remove-only batches and jobs without a
confirmed ref kind record `null`. A claim that preserves the tree keeps its stamp.
A no-op retry writes nothing.

A missing stamp means the origin is unknown. The registry omits stamps over 512 bytes
and retries without stamps if a shard or record would exceed 1 MiB or the storage cap.
Shard boundaries depend on the unstamped size. Older releases can read these records
and drop stamps on rewrite.

A stamp identifies the batch that produced the tree, even if the publisher lost the
reply after commit. The publisher must ensure the tree is consistent for that ref.
For example, a repository batch must name every pool file its indexes list, even
unchanged files. A `replace` with identical bytes changes nothing. Omitting a file
can leave another ref's replacement in the stamped tree.

### Exports

`POST /artifacts/exports` `{"path": "<directory>", "ttl": <seconds>}` seals a directory
in the job's pipeline space. Use `""` for the whole space. The export gets a random ID
and its own directory referencing the original tree without copying it. Later jobs can
test and publish that tree even if the space changes. Batches cannot write an export
(403). Sealing a file, a missing path or a subtree with a link leading outside it returns
409.

The default lifetime is 3 days. Any job can request less. Only jobs on protected refs
can request longer (403 otherwise), up to 30 days (400 beyond that). gc keeps everything
a live export reaches. Like a space, an export disappears at expiry. Its record names
the pipeline and the sealing job's token identity (`org.virtkit.export.sealer`).

Each live export counts against pipeline and project quotas in addition to the original
space (507 `QUOTA`). A pipeline can hold 64 live exports (409 `TOO_MANY`). One of 256
shared locks serializes seals for each pipeline. Let live exports expire before rolling
back the registry. Earlier releases omit exports from quota checks, so pipelines can
exceed their quotas by the amount sealed.

The pipeline's jobs can read the entire export at `dir/export:<id>/<path>` and use it
as a batch source or a base. With its own token alone, a job in another pipeline finds
nothing under that ID.

### Shares

An integration pipeline builds and tests a commit, then pushes it to another branch.
With a share, the pipeline that this push starts receives files and images of the integration
pipeline. It finds the files at the same paths of its own space, and the images under the same
names. A pipeline can also share with its [child pipelines](#shares-with-child-pipelines).

The hub's [share rules](../docs/registry-hub.md) in `[[subject]]` decide which branches a
job may share with. The job's token lists them in `share.to`.

- **Sharing.** `POST /artifacts/shares` `{"paths": ["<path>"], "target": "<branch>"}` takes 1 to
  64 distinct paths of the job's pipeline's space (400 otherwise). The job must run on a
  confirmed branch at a known commit, and `share.to` must list the target (403
  otherwise). `target` may be left out if `share.to` lists one branch. A path that does not
  exist, is a link or goes through a link is 409. A directory may contain links that stay
  within it. A path can also be the name of an image ([below](#shared-images)).

  The registry seals these paths alone in an [export](#exports) that lasts 3 days, so later
  changes to the space do not affect the share. The response holds the share token,
  `vks_<gitlab>_<project>_<pipeline>_<64 hex digits>`. For each share, the registry keeps the
  export and its tree, the ref and commit of the pipeline, the job that shared and the
  target. A pipeline can have 16 live shares (409 `TOO_MANY`). The registry checks which job
  shares, not whether the tests passed: the pipeline must run that job after its tests. The
  job passes the token to the push (`git push -o ci.variable=VK_SHARE_TOKEN=…`).
- **Receiving.** A job presents the token in `x-vk-share`, on any `/artifacts/` request. The
  registry checks the job's own token, then receives the share for the
  job's pipeline, then handles the request, even a read. A malformed share token is 400. The
  registry returns 403 unless the job belongs to the same GitLab instance and project and runs
  at the shared commit on the confirmed target branch in a pipeline started by a push (`push`).
  The relay reads the pipeline source from GitLab's API, so pipeline variables cannot change it.

  If only one branch is protected, the registry returns 403 unless the issuing job's token
  lists the target in `share.any_protection`. The hub lists targets of matching rules with
  `protection = "any"` in this field. The hub sends the field only to registries that advertise
  `shares_any_protection`. Older registries reject the entire token.
  The registry reads each branch's protection status from the corresponding job token.
  If GitLab omits the source branch's status, the hub denies permission to share. If the target's
  protection status is unknown, the hub omits `push` from the target job's token, and the pipeline
  receives nothing. For each share between branches, the registry records whether the source branch
  was protected and whether `any_protection` listed the target. Later rule changes leave existing
  shares intact.

  Releases through 0.144 did not record source protection. They delivered shares between
  branches only to protected targets, regardless of source protection. The upgraded registry
  refuses pending shares between branches from those releases. After a rollback, the older
  registry also refuses pending shares between branches from newer releases.

  Receiving takes up to five durable steps, one request at a time for each pipeline. The pipeline
  records which share it chose. The share records which pipeline receives it. If the share
  contains images, the registry adds them to the pipeline's images. If the share contains files,
  one batch then adds the paths to the space and records where they came from. For a share that
  contains images, the registry then records in `receipts/` that the pipeline received the share.
  If a request is interrupted, the next one that presents the token finishes the work. A pipeline
  receives a single share, and a share goes to a single pipeline. If the pipeline chose another
  share before, the refused share can still go to another pipeline.

  Once the pipeline has received the share, its jobs can present the token until the space
  expires, even after the share itself has expired. Once both have expired, a request that
  presents the token is 403. For a share that contains images, see [below](#shared-images). A
  read-only registry accepts the token of a share already received, and answers 503 for one still
  to be received. Any other pipeline that presents the token gets 403, including a child pipeline
  that inherits the variable: it needs a share made for child pipelines.

  If the space already holds other content at a shared path, receiving the share is 409 until
  a job removes that content. The removal must not present the token: it would get the same 409.

  A refused share refuses the request that presents its token, even if this request uses none
  of the shared files. The same request without the token goes through.
- **Received files.** The jobs of the pipeline read the received paths like the rest of the
  space, with or without the token. An operation on a received path, on anything below it or on
  a directory above it is 403, even if it would write the same content. Jobs can write other
  paths. An older registry does not enforce this: after a rollback, jobs can change the received
  files, and the first write to the space drops the record of what was received.
- **Publishing.** A batch names a received path as `space:<path>`. Each entry it adds from that
  path or from below it records the promotion, and the integration job that shared the files as
  the export's sealer. A grant trusting `promoted` accepts the entry. A grant trusting only
  `protected` accepts it if the sharing job ran on a protected branch. Three things are not
  promoted: a copy elsewhere in the space, a directory that also holds other files, and a new
  export sealed by the receiving pipeline.

`promoted` means that the job named by the rule shared the files, and that GitLab accepted a
push of the integration pipeline's commit to the target branch. The target may be unprotected if
the integration branch is unprotected too. With `protection = "any"`, the branches can also
differ in protection. Set `protected = true` in the subject to grant the directory to
protected branches only. The integration pipeline must test the files before sharing them.
Use GitLab's *Minimum role to use pipeline variables* to restrict `VK_SHARE_TOKEN` to users
who can push to the target branch.

#### Shares with child pipelines

Any job on a confirmed branch or tag at a known commit can share with the child pipelines of its
pipeline: `share.to` does not matter. It sends `{"paths": ["<path>"], "children": true}`, without a
`target`. Everything above applies, with these differences:

- **Token.** It starts with `vksc_`, or with `vksci_` if the share contains images. The prefix tells
  a node that only a pipeline started by a trigger job can receive the share.
- **Receiving pipelines.** The registry returns 403 unless the job's pipeline has the source
  `parent_pipeline` and runs on the ref and commit of the pipeline that shared, protected or not.
  The source does not name the parent: any pipeline that meets these conditions and has the token
  can receive the share. Up to 16 pipelines can, because each retry of a trigger job starts another
  pipeline with the same variables. A 17th gets 403, but can still receive another share. The
  pipeline that made the share cannot receive it.
- **No promotion.** A grant that trusts only `promoted` refuses what a child pipeline publishes from
  the received paths, even if the parent received them from a promoted share. A grant that trusts
  `protected` accepts it if the job that shared ran on a protected ref.
- **Writing to the parent.** `"write": "<path>"` names a path of the parent's space. A `/` at the end
  makes it a directory with everything below it. `paths` may then be empty. A job whose pipeline has
  received the share names this path `parent/<path>`, and presents the token in `x-vk-share`. It
  reads and writes there as the parent pipeline, in its quota. The rest of the parent's space is
  403, even through a link, and so is a change to what the parent itself received.

  The files that the job uploads to write there are staged for the job's own pipeline, and count
  against its quota. A `file:` source names a file that the job's own pipeline completed. The job
  cannot read, probe or complete what the parent staged. The entries it adds belong to the parent,
  so any other child pipeline that received the share can replace them. Their provenance names the
  job that wrote them. For each batch, the registry logs this job, its pipeline, the first 8 hex
  digits of the share token's SHA-256 and the job that shared. Outside `parent/`, the job writes as
  its own pipeline.

  A share with `write` expires no later than the parent's space was due to expire when the job
  shared: child pipelines cannot extend the life of the space after this time. Each request on
  `parent/` needs a live share, even once the child pipeline has received the share. A batch checks
  this again once it has the lock of the parent's space: a batch whose body arrives after the share
  has expired is 403 and changes nothing.

  If a share contains neither files nor images, nothing in the pipeline's space or in the image
  store shows that the pipeline received it. The registry then records this in `receipts/`, as it
  does for a share that contains images, and keeps the record for a year. The jobs of the pipeline
  can present the token during that time, even after the share has expired.

#### Shared images

A path of a share can be the name of an image that the pipeline published: the name `box` stands
for the repository `<prefix>/images/box`. `<prefix>` is the path of the hub's `ci-pipeline`
namespace for this pipeline, which the hub signs as `images` in the job's token. The hub signs it
only for the registry that holds both the images and the files.

- **Sharing.** The registry shares the image that the tag `current` points to at that time. The
  following requests are refused:
  - 400: the name is also that of a file or directory of the space;
  - 409: the pipeline received the image from another pipeline, the image is an index of several
    images, the tag `current` is missing, or the registry no longer has every blob of the image;
  - 409: the name is not in the space, and the job's token has no `images`.

  The token of a share that contains images starts with `vksi_` instead of `vks_`.
- **Receiving.** The registry receives the images before the files. It adds all the images in one
  durable write. If the files are then refused, it removes the images again. The token of the
  receiving job must also have `images` (403 otherwise). If the pipeline already has its own image
  under one of the names, receiving the share is 409.

  `POST /artifacts/shares/receive`, with the share token in `x-vk-share`, receives a share and does
  nothing else. The response lists the images that the pipeline received:
  200 `{"images": ["<name>"]}`. In a pipeline started by a push to a branch, or by a
  trigger job for a share with child pipelines, a node sends this request before it looks for an
  image of the pipeline, and before a job builds or captures an image. The prefix `vksi_` or
  `vksci_` tells the node that the share contains images.
- **Received images.** In the receiving pipeline, `<prefix>/images/<name>` has two tags: `current`,
  and the `job-<id>` of the job that built the image. A request that writes or deletes a manifest or
  a tag of this repository is 403, whoever sends it. The images last 7 days. When a request
  presents the share token, the registry keeps the images for 7 days from that moment. It does so
  at most once a day. If the registry cannot write the new expiry, it logs the error and still
  handles the request.
- **Expired shares.** Once the received images or files have expired, a request that presents the
  token is 403, with the code `SHARE_EXPIRED` for the pipeline that received the share. The node
  then goes on, and the pipeline can still build and run its own images. If only the files have
  expired, the pipeline can still use the received images until they expire, but the registry no
  longer extends their lifetime.

  For a pipeline that never received the share, the code is `DENIED`, and the node fails the job, or
  the `vk-agent build` or `snapshot` command that needed the share. To tell the two cases apart, the
  registry records in `receipts/` that the pipeline received the share. It keeps this record for a
  year. After that, the code is `DENIED` for every pipeline.
- **Storage.** The registry records shared and received images under `held/<prefix>`, as OCI
  indexes that contain their expiry. The tag `share-<key>` lists the images of one share and
  expires with this share. The tag `received` lists the images that the pipeline received. gc keeps
  the images of an index until the index expires, whatever the retention windows say. Only the
  registry writes under `held/`. A token, a namespace or a `[[gc.prefix]]` cannot name `held/`, and
  a write from any client is 403.
- **Updates.** Before it shares an image, the registry syncs each blob of the image to disk. Before
  a pipeline receives an image, the registry syncs its record of each blob. This can take minutes
  for a large image. When the registry hands over to an update, it stops this work and answers 503.
  A retry starts the work again. The registry writes the index last, so a request that stopped has
  shared or added no image. If the stopped request was receiving a share, the share stays reserved
  for its pipeline, and this pipeline can receive no other share.

After a rollback to a registry release without shared images, the received images are gone, and
jobs can publish other images under their names. That registry answers 404 to
`/artifacts/shares/receive`. The node then prints a warning and goes on without the shared images.

The registry keeps shares under `shares/` in the artifact store, in one file for each pipeline
that shares, with the hash of each token instead of the token. It keeps the share chosen by
each receiving pipeline in the same way, under `receipts/`. It replaces these files whole,
under one of 256 locks that the files share. gc removes expired shares and receipts. If a share
holds a field that this release does not know, the field may be a restriction added by a later
release: no pipeline can receive the share, and the registry keeps it unchanged until it
expires.

### Capability URLs

A machine that holds no job token, such as a hypervisor fetching an ISO or an appliance under
test, reads through a URL a job hands it. `POST /artifacts/capabilities`
`{"source": "export:<id>/<path>" | "<root>:<top>/<path>", "ttl": <seconds>}` mints a
capability for a directory the job reads wholly, as `GET` on `dir/` decides it (403 otherwise,
404 for a path naming nothing, 409 for a file). A space's path is 400: its trees are kept by
nothing once replaced, so a job seals it first.

The capability names the tree at mint time. Later changes to the directory don't change
that tree. `ttl` defaults to one hour and must be between 1 and 86,400 seconds (400
otherwise). The registry caps the lifetime at the export's expiry or the 24 hours of
publication history. The response
includes the handle, `vkc_<gitlab>_<project>_<pipeline>_<64 hex digits>`, and `path`,
`/c/<handle>/`. Append `path` to the registry URL the machine uses. With `[dist] url`,
the response also includes `url`, the distribution listener's address followed by `path`.

Each read requires a live export or a publication path that still resolves to a directory.
Removing a published file leaves it
readable through the URL unless the file is [revoked](#revocation). Removing the directory
blocks access, but recreating it can restore access to the original tree. Revoke the
capability to withdraw access permanently.

`GET` or `HEAD` on `/c/<handle>/<path>` takes no credential and answers with the file `path`
names in that tree. Both listeners honour `ETag` and date conditions because file contents
at that URL are immutable. `GET` supports one byte range. The handle is the raw segment
immediately after `/c/`. Only the path after the handle collapses repeated slashes and
decodes each segment separately. A decoded `.`, `..` or encoded slash returns 400.
Links stay within the tree. Escaping links and unknown, expired or revoked handles return
404. Other methods return 405. A revoked file returns 410.

The registry returns 404 for directories with or without a trailing slash. Over HTTPS the
[distribution listener](#distribution) redirects `/c/<handle>/dir` to its trailing-slash
URL and lists directories as HTML or JSON without provenance. Its plain HTTP listener
serves no capabilities. Every response, including errors and connection-limit refusals,
sets `Referrer-Policy: no-referrer` and `Cache-Control: private, no-store`. Pages show
the handle as `…`. Error logs use `/c/…/<path>` for well-formed handles and `/c/…` otherwise.

Malformed handles require no lookup. Both listeners share 32 read slots. A request waits
up to 5 seconds total for a slot and a store lock waiter. The registry has 64 separate
body slots, weighted as on the distribution listener, with a quarter per client address.
A read timeout returns 503. A shortage of body slots returns 503 immediately. While a
body holds these slots, a blocked write starts a 60-second timer. The connection must
write 64 KiB or complete a flush before the deadline to avoid a timeout.

Handles are kept hashed, one file a pipeline under `capabilities/` of the artifact store,
replaced whole under one of 256 locks the files share; gc drops the expired ones, and a row
holding a field this release does not know reads nothing. A pipeline holds 256 live ones
(409 `TOO_MANY`) and revokes one, or all of them, at `capabilities/revoke`; another
pipeline's job is 403. A [maintenance key](#maintenance-keys) revokes whichever pipeline's
there: `{"capability": "<handle>"}`, or `{"gitlab": "<enrollment ID>", "project": <ID>,
"pipeline": <ID>}` for all of a pipeline's, or of a project's without `pipeline`. A
revocation is durable before it is answered.

The handle names the instance's enrollment ID, the project and the pipeline beside its 32
random bytes, and it is in the URL's path: a proxy fronting the registry writes it to its
access log, which then holds credentials until they expire.

The registry also serves this route behind any proxy in front of it.

### Maintenance keys

Pruning scripts use a maintenance key issued for the artifact store.

```toml
[artifacts]
maintenance_keys = "/etc/vk-registry/maintenance-keys"   # sha256:<hex> [name], one per line
```

`vk-registry maintenance-key [name]` prints the key (`vkm_` and 64 hex digits) on stdout
and its entry (`sha256:<hex> [name]`) on stderr. Store only the hash and optional name.
Add the entry to enable the key or remove it to retire the key. Restart the registry after
either change. The store reads the file at startup, refuses symlinks and warns if others
can write it. Send the key as `Authorization: Bearer` on `/artifacts/` only. The registry
returns 401 for an unknown key before checking the mode's credentials or refusing writes
in read-only mode. The key grants no access to other routes.

A maintenance key can read every publication directory, listings included, revoke
[capability URLs](#capability-urls), and submit batches
of `remove` operations to the directories (else 400, or 403 for a space or the chunk and file routes). It
can remove non-empty directories, ordered paths, create-once entries and entries owned by
other pipelines or refs. It cannot access pipeline spaces or upload content. Removed entries
remain in publication history for up to 24 hours. Each removal is logged with the key's name
once its batch succeeded; a batch that failed after its change reached disk is not.

### Revocation

Removing a path changes the current directory. Revoking a whole-file SHA-256 withdraws that
file from current and retained trees throughout the artifact store: a maintenance key's
`POST /artifacts/revoke {"sha256": "<hex>"}` (a body past 4 KiB is 413) adds it to the store's
revocation list (`revocations`, its tag `current`), and each revocation raises the list's
generation.

A revoked file remains visible in listings with `revoked: true`. Reading it by any path, link,
space or superseded tree returns 410 `REVOKED`, with `Cache-Control: no-cache` as the file had;
everything beside it is still served. Completion returns 409 `REVOKED` for a revoked file or a
blocked chunk. A batch naming such a file as a source returns 409 `CONFLICT`; a subtree it
copies is published as it is, and reads refuse what in it is revoked.

Each permanent entry blocks chunks from every known layout of the revoked file, except
those shared with an unrevoked file in a current or retained tree. The survey includes
pipeline completions, even unpublished ones. It leaves gc timestamps untouched and skips
completions whose file object or parts gc has collected.

The registry holds the exclusive store lock from the survey through the tag update.
Batches, completions and gc see either the old list or the new one. If the survey detects
a hand-over between directories or projects, it stops and returns 503.

The list is a permanent index (`org.virtkit.retention=keep`). Each revocation spans one
or more manifests whose configs list the blocked chunks. GC keeps the configs without
following those digests, so unreferenced chunks remain collectible. The index fits a few
thousand pieces. Further revocations return 409 `TOO_LARGE`.

The registry syncs the objects before publishing the tag. A retry syncs the existing tag
before replying and leaves the list unchanged. Operators can revoke a SHA-256 before
the file arrives. Revocation metadata may exceed the store cap.

### Publication roots

A publication root takes writes only once the config names it, with its policies:

```toml
[[publish.root]]
name = "release"                      # the root directory grants name: release:<top>/…
mutable = ["iso/*/latest*", "repo/pool/**", "repo/dists/**", "repo/dists-snapshots/*/**/latest"]
ordered = ["**/latest*", "repo/dists/**"]
create_once = ["delivery/*"]
atomic = ["repo"]
quota = { iso = "2T", repo = "500G", qa = "1T", "qa/scratch" = "200G", "*" = "200G" }
```

Each pattern is a path from the root, its top directory first; `*` stands for any run of
characters within a name and `**` for any number of names, none included. `atomic` lists top
directories. A root cannot be named `file`, `space` or `export`: these names mean something else in
a path written `<root>:<top>/…`.

### Quotas

Quotas limit logical bytes (file sizes), entries (files, links and directories), or both.
Specify a size such as `"2T"` or a table such as `{ bytes = "2T", entries = 1000000 }`.
An empty quota is invalid. For staging and completion, “the last day” includes the current
hour and the preceding 24 full hours.

```toml
[artifacts]
quota = { pipeline = "100G", project = { bytes = "1T", entries = 5000000 } }
```

| Scope | Charged usage |
|---|---|
| Pipeline | its live space, its live exports, and the chunks it staged and the files it completed within the last day |
| Project | all its pipelines' charged usage |
| Publication directory (top directory of a root) | its current tree and retained history |
| Subdirectory (a subquota) | its part of the publication directory's current tree and history |

A pipeline pays separately for staged chunks, completed files and files in its space.
Uploading, completing and adding a file to the space can cost three times its size.
Repeated chunks cost less because staging counts each chunk once.

`*` gives each top directory without an explicit quota its own limit. Filling one leaves the
others unaffected. A subquota such as `"qa/scratch"` limits that path within the top
directory's quota. The path can contain up to 32 names including the top directory.

A write that increases an exceeded limit returns 507 `QUOTA`, as `quota exceeded for
<scope>: <usage>, limit <limit>`, the scope `the pipeline`, `the project` or `<root>:<path>`.
A write that leaves that dimension unchanged or reduces it may proceed, and a maintenance
key's removals pass every limit. Removing a published file usually leaves its charge in
history until the retention window expires: each change records, with the tree it supersedes,
what that tree held that its successor does not.

- **Publication directories** are checked under the directory's lock, which every batch there
  takes, so concurrent batches cannot overspend. A batch writes nothing until it is admitted:
  its objects are kept in memory, where its own reads find them, and written at its commit.
- **Pipelines and projects** are counted in the serving registry's memory, under one lock. A
  chunk upload, a file completion, a seal or a space batch holds what it adds against both
  before it writes, and settles it once committed, a space batch under its directory's lock. A hold lasts
  as long as its write: one settled late still settles, and a space batch keeps what the space
  held counted though the space expire meanwhile. A chunk several uploads stage at once is
  charged once, and so is a file completed again; a completion holds the whole file's length,
  counting each occurrence of a chunk, plus one staging charge per distinct chunk it
  needs from a base. It reserves both before staging or reading any chunk. A quota
  refusal costs nothing. A later failure incurs no file charge, but chunks already
  staged stay charged. Retries pay no second file charge while the completion record
  counts, even at the limit, but must cover any new staging. Quotas do not meter
  repeated hashing. A marker counts for 24 hours after the hour it was written. One
  made at 10:20 counts until 11:00 the next day. Past that, the probe reports
  the chunk missing and a batch refuses it as missing, and a file as incomplete (409), so
  it is staged or completed, and charged, anew. Renewing a marker is serialized, so two
  uploads never both charge it.
- **Counts** are read from the store, under that lock, the first time a project needs them
  (spaces' and exports' records, staging and completion markers' times and their chunks' and
  files' lengths), and again after a gc or a write that failed and may have landed; holds outlive a
  reading. A restart drops the holds with the writes they belonged to.

History recorded before these counts, or before a subquota was configured, counts as empty
until it leaves the 24-hour window: for at most a day after an upgrade or a new subquota, a
directory's retained history is understated.

### Import

`vk-registry artifact-import` connects to `<artifacts root>/.import.sock`
(`docs/artifact-import.md`). The registry opens the `[artifacts] import_from` directories
once at startup. The socket uses the accounts admin socket's mode (`0600`), peer UID
check (registry user or root) and handover. A registry running as root refuses imports.
One import or plan runs at a time on its own threads. A disconnect or a 30 s stall
writing or queueing an event requests cancellation during the scan or before commit.

An import adds a directory of the registry's host to a publication directory, for content
published before CI published natively. It is strictly additive: it adds entries at absent
paths and nothing else. Every entry in the tree before a run is in the tree after it with the
same name, kind, mode, mtime, set, owner, order and origin, and a file or link keeps its
object. Ancestor directories get new tree objects and totals. Conflicts leave existing
entries intact. To correct an import, use a maintenance key to remove the added entries,
then rerun the import.

The registry opens the anchor directory once at startup. Each `openat2` uses the full
relative path beneath that anchor without following symlinks or magic links or crossing
mounts. Imports accept only regular files, directories and links. By default, everyone
must be able to read each file and to read and search every directory from the anchor
down. The scan skips invalid names, paths beyond the tree's depth limit, the registry's
stores, configuration and accounts directories, and files younger than the minimum age.
A single pass uses the same chunker as `vk-agent cp`, at the file's own class, so
identical bytes yield the chunks and file object an agent makes at that class; an agent may
have cut them at another (above), which compares equal all the same. The import skips files whose identity, size or times
change between the scan and the end of the read.

The import checks every path prefix from the top's root without following links. It adds
missing entries and descends into existing directories. Files count as present if their
sizes match (`compare` also checks SHA-256), links if their targets match. Other entries
conflict, as do paths below files or links and paths at or below copied subtrees or
existing created-once paths, including the top itself. The commit looks every path up again:
a file a job added meanwhile is present if it holds the same bytes, however cut, and a path
that became a copy or created-once meanwhile conflicts.

Links must be valid, relative and stay inside the top when a reader follows them in the
resulting tree. A missing target skipped by the import also excludes the link. A target
absent from both trees leaves a dangling link. The import adds new created-once directories
in full or skips them entirely. It refuses destinations below a missing created-once
directory.

An import looks for regular files named `*.sha256sum`, `*.sha256` or `SHA256SUMS`
beside or above each addition in the candidate tree. A checksum file must fit in
1 MiB and contain at least one nonempty line. Each nonempty line must be newline-
terminated `sha256sum` output naming a path in or below the file's directory. The
import strips one leading `./`.

The import checks a line if it adds the checksum file or any entry it encounters
while resolving the path. It follows links and compares the file's SHA-256. A
mismatch, a directory or a missing target whose path exists in the source fails
the check. If neither tree supplies the path, the import reports an orphan and
ignores the line.

A failure withholds the bundle's additions for this run. The bundle includes the
checksum file, the files and links its lines name or traverse, and each adjacent
`.sig` file. Bundles that share a member merge.

An empty, oversized, malformed or unterminated checksum file is unrecognized.
If the import adds it or a file or link it may name, it withholds the bundle.
Possible names include `<name>` for `<name>.sha256sum` or `<name>.sha256`, paths
recoverable from the lines and paths matching a truncated final name. With no
name to go on, the import covers all files and links below that directory.

The import caches each checksum file by digest and reads new ones before locking
the directory. It checks the limits before ingestion and again at commit. More
than 16,384 checksum files or more than 16 MiB to read cause refusal, even for
a plan. An exception matches the path on a recognized line, or the checksum file
itself or its stem for an unrecognized file. A run can skip verification entirely.
The import does not verify signatures, apt indexes or MD5 files.

A run whose adds, at the sizes the scan found, would pass a quota of the top fails before it
stores anything, a plan with it.

Files are stored before any directory lock. Each chunk and file object is written by one
guarded write: reserved against the cap, refused once the registry hands over or a hub makes
it read-only, under the store lock shared, and recorded in the run's lease files, which every
gc reads. The commit attempt then takes the directory's lock, looks every path up again,
drops what can no longer stand until nothing more drops (a parent gone, a revoked file, a
link whose target was dropped, a failing checksum's bundle, the rest of an incomplete
created-once directory), builds the
tree as a batch does, holds it to the top's quotas and commits it with history, its owners
unchanged and no stamp. Imported entries have no owner and every source is `legacy`.

An external script can derive a JSON Lines mapping from old pipelines. Each line gives
a file's path from the root, its SHA-256 and the job that built it (project, ref kind
and name, commit, protection, pipeline, job ID and name). The run supplies the GitLab
instance. A malformed line, incomplete identity or duplicate path invalidates the mapping.

For each added file whose SHA-256 matches, the import records the mapped job as publisher,
grouping entries by job. A mismatch skips the file (`identity-mismatch`). Other paths
in the selected top with no file to add get `identity-unused`. Listings show the job
alongside `source: legacy`. The mapping grants no ownership, sets no order and supplies
no stamp. Existing entries keep their identity.

A commit has one retry. A cap refusal triggers a recount if gc ran or the count expired.
If the retry is for a missing object, the object the store
lost since it was written is stored again once. A run that adds nothing commits nothing.

### Distribution

`[dist]` gives apt, wget, browsers and mirroring scripts read-only access to publication
roots on separate sockets in the registry process. `addr` serves HTTPS with the
`[dist]` certificate or the registry's. `http_addr` serves plain HTTP. Each listener
has its own connection limits. Both sockets (`dist`, `dist-http`) pass to the next
process with the registry socket. By default the registry socket serves no publication
roots by name and applies its usual authentication to `/public/` requests.

Set `public = true` in `[dist]` to serve the same paths under `/public/` on the registry
socket, even without `addr` or `http_addr`. The registry's transport settings apply
regardless of the root's `http` flag. Redirects, listing headings, icons
(`/public/icons/`) and `pinned` paths keep the prefix. Aliases do not apply, and
`/public/c/…` cannot redeem a capability. File downloads share the registry's body
slots and stall guard with capability downloads.

The registry rejects hub tokens with 403 throughout `/public/`. Distribution keys
grant no access here. Anonymous roots need no credentials. For key roots the
registry checks its own credentials.

- In accounts mode, a session can read every repository. An API key needs read
  access to `publish/<root>` to list the root's top directories or to
  `publish/<root>/<top>` to read one. As in `/browse`, an out-of-scope key gets 404.
  Without a valid credential, requests with `text/html` in `Accept` go to `/login`
  with the requested path as the return target. Other clients get a 401 challenge.
- In shared-secret mode, the secret grants access to all roots. A missing or
  incorrect secret gets a 401 challenge. If no secret is configured, key roots
  return the same 404 as missing roots.

```toml
[dist]
addr = "0.0.0.0:443"
http_addr = "0.0.0.0:80"
hosts = [{ name = "repositories.example", roots = ["product"] }, { name = "*", roots = ["*"] }]
keys = "/etc/vk-registry/dist-keys"

[[publish.root]]
name = "product"
access = "anonymous"   # or "key", the default
http = true            # also on http_addr; anonymous roots only
```

For `[[dist.alias]] from = "java", to = "tools/java"`, the listener replaces the first
non-empty path segment if it decodes to `java`. It checks the original path's length,
then parses the rewritten path and applies the same length, name and access checks as
for a direct request to `tools/java`. An alias grants no additional access. Aliases cannot
chain or be shadowed by writers because `from` cannot be a root and `to` must start with
one. The listener rebuilds the alias from path names for trailing-slash redirects and
HTML listing titles and headings.

For publication roots the listener processes GET and HEAD in order.

1. Split the raw path on `/`, drop empty segments and percent-decode each name
   separately. Paths over 32 KiB return 414. Invalid tree names, including `.`, `..`,
   encoded slashes and control characters, return 400 without normalization.
2. Check only the transport, normalized host (absolute-form authority or `Host`),
   root and key. The host sees the union of its own `hosts` entry and `*`.
   Hidden and missing roots both return 404. Plain HTTP ignores credentials and
   serves only anonymous roots with `http = true`. HTTPS accepts anonymous reads
   or requires a distribution key covering the root. Missing or unknown keys get
   401 with a `Basic` challenge. A key for other roots gets 403.
3. Under the shared store lock, read the directory record once, follow links within
   the top directory as `/artifacts/` does, evaluate file conditions and lease the
   chunks the response needs.
4. Release the lock and serve the result.

A full download returns `200` with an `application/octet-stream` attachment, the whole
file's sha256 as a strong `ETag` and in `x-vk-sha256`, its mtime as `Last-Modified`,
and `Accept-Ranges: bytes`. A single satisfiable range returns `206`, one past EOF
`416`. A failed `If-Match` returns `412`, a matching `If-None-Match` returns `304`.
Copies preserve mtimes, names can change twice in a second and links can move to older
files. To avoid a false `304` or a spliced download, named files ignore `If-Modified-Since`,
`If-Unmodified-Since` and dates in `If-Range`. A revoked file returns `410`. A
directory without its trailing `/` is `301` to the request's own path encoded again, never
to another host, with its query intact. With the slash, the registry reads rows under
the store lock. JSON requires an explicit `application/json` in `Accept`. HTML takes the
`q` of the most specific match among `text/html`, `text/*` and `*/*`. The highest positive
`q` wins, with ties going to JSON. HTML is the fallback if neither qualifies.

Scrapers rely on one four-cell `<tr>` per line. The first cell starts with an `<img>`
(`/icons/folder.gif` for directories), the second with the entry's `<a>`. Directories
show `-` for size. Each `href` is relative, percent-encoded outside `[A-Za-z0-9._~+-]`,
with a trailing `/` for directories. Links resolve from the requested path so hops
already taken count as they do for a `GET`. Only JSON shows dangling links.

JSON adds file hashes (SHA-256), directory entry counts and the publishing job, ref
and source (written, exported or promoted). It omits export IDs, hashes of share tokens and
the sealer's claims. The registry parses one set at a time, up to 256 sets per listing.
It omits provenance for later sets and flags `provenance_partial`. Below the top
directory, `Accept: application/vnd.virtkit.entry+json` on a path without a trailing
`/` returns one row. The lookup follows links in the parent path and preserves the
final entry.

The registry scans one shard at a time. Listings allow 65,536 entries, 4 MiB of
names and link targets, 1,024 links and a 16 MiB body. Exceeding a limit returns
`501`, logged at most once a minute. Exhausting the 10-second resolution budget
returns `503`. After rendering, the registry evaluates ranges and conditions as for
files, using the body's SHA-256 as the `ETag`. HTML responses carry a
`Content-Security-Policy` allowing only same-origin images and
`Referrer-Policy: no-referrer`.

`/` (`/public/` on the registry socket) lists the names of the roots visible to the
request's host that it can read, from the configuration alone: it reads nothing of the
store, so no root's size or state slows or refuses it. It challenges for no credential: a
key root is listed for a distribution key, session, API key or shared secret that reads the
root, and left out otherwise. Listing a key root makes the answer `private, no-cache`.

`/<root>/` lists top directories with a record. The scan counts candidate directories
against the 65,536 limit before checking records. Each record is read independently,
so the listing can span multiple snapshots. Answers of an
anonymous root are `Cache-Control: no-cache`, a key root's `private, no-cache`, so a
revocation or a removal takes effect through any cache. Icons cache for one day.
Other responses use `no-store`.
Every answer carries `x-content-type-options: nosniff`, none carries HSTS.

Use `/<root>/<top>/@sha256:<hex>/…` to select the current tree or one superseded within
24 hours. Only the literal selector counts. `%40sha256…` is a name. The replacing batch
samples the clock under the directory lock. If the clock moves backwards, history uses
the latest supersession time as a lower bound.

Scan history newest first, one shard at a time. Stop at the first matching digest or
the first shard entirely outside the window. The cache holds up to 1,024 entries keyed
by directory, record digest and query. Each hit is checked for expiry. Evict the least
recently used miss first to protect scan progress, then the least recently used entry.
If the resolution budget runs out, return `503`. A retry for the same record resumes at
the next unread shard while the cache retains its place. Unknown and expired digests
return `404`.

Pinned files have immutable bytes, so `If-Modified-Since`, `If-Unmodified-Since` and
dates in `If-Range` apply. Responses from a tree under `/<root>/<top>/` (`200`, `206`,
`301`, `304`, `410`, `412`, `416`) include `x-vk-tree`. Pin subsequent reads to the first
response's tree to keep the repository consistent across publications.

A directory asked with `Accept: application/vnd.virtkit.dir+json` answers its own
description instead of a listing: `root`, `top`, `path`, the tree read (`tree`, `current`),
`pinned`, the path-absolute URL of the directory under that tree, and, for a superseded
tree, when it was superseded, when it expires and the seconds remaining by the server's
clock. With `?ref=<ref>&project=<id>[&gitlab=<instance>]` it adds `published`: the tree the
last publication of that ref made current, by the stamps, if it is still served and holds
the asked directory, with its pin, expiry and who published it. The scan goes from the
current tree back through the history and stops at the first tree stamped by that ref, or
at the first of unknown origin, which may hide a newer one: then there is no `published`,
never an older tree. A `ref` not under `refs/heads/` or `refs/tags/` is a branch; a `ref`
without a decimal `project`, or longer than a stamp can hold (512 bytes), is 400.

Keys are 256 random bits, `vkp_` and 64 hex digits, made by `vk-registry dist-key`; the
keys file lists the sha256 of each with a name and the roots it reads, or `*`. A key is
presented as a bearer token or as the password of basic authentication, the user ignored. The
file is read again every 5 seconds by a thread of its own; a file that cannot be read or
parsed leaves no key admitted until it can, and a key set not read again for 30 seconds
admits nothing (503), so a key removed is refused within 30 seconds at most. No other
credential of the registry reads a root here, and a distribution key works nowhere else.

What a reader costs is bounded apart from the connection caps. A read waits at most 5
seconds, together, for one of 32 read slots and one of the store's lock waiters, and is
503 past that; it holds both while it resolves, the read slot alone while it renders and
hashes a listing, and neither while it sends. A body takes one of 256
body slots, and one more per 16384 chunks it leases, at once or 503: a `HEAD`, `304` or
refusal takes none. One IPv4 address or IPv6 /64 can hold at most a quarter of the
slots, and each body's weight is capped at that share. One HTTP client therefore
cannot exhaust the slots shared with HTTPS. Once a write blocks, the connection has
60 seconds to transfer 64 KiB or finish flushing. Timeout releases the body, leases
and slots. There is no overall time limit. Each
active body holds its chunk list, one lease, one open blob and, for a compressed chunk, one
streaming decoder of about 5.5 MiB: at the defaults, with the 64 body slots of capability
and `/public/` reads on the registry's listener, file bodies hold about 1.8 GiB at most.
Nothing is logged per request; errors are, with a capability's handle left out. A failed
connection (a TLS handshake that fails or times out, a malformed request, a reader cut) is
logged once a minute at most, with the count of those not logged.

## Operational constraints and deferred work

- The lock manager and accounts database assume one server process. Multi-replica operation
  requires a distributed lock implementation and a replicated account store.
- Pull-through cache eviction is retention-based; there is no size-capped LRU policy.
- `files/` entries expire through `gc`'s store-wide retention unless their manifest keeps or
  expires them, or `[[gc.prefix]]` sets a window; only a `[[flat]]` store has a size cap (see
  "Lifecycle" and "Flat stores").
- Pipeline and project quota holds live in the serving registry's memory, not in a database, which suits the one
  serving process a hand-over drains.
- Retention annotations are trusted from any account with push rights: a pusher can keep its
  tags past the operator's window, and image repositories have no quota.
- Outside `[[flat]]` prefixes, every `files/` directory is a repository. `sccache` shards
  keys as `a/b/c/<key>`, so one
  cache directory grows to up to 4096 repositories and the path components above them, and
  each entry costs about five files — the tag, the manifest sidecar, the layer's membership
  marker and the pool's manifest and layer blobs, the last two shared with identical
  entries. An account's `/v2/` membership lookup (`readable_through`) can reach those
  directories on a miss for a digest the store holds. `/browse`, `status` and `gc` also
  visit them. A hub token
  searches only its granted trees, including `files/<prefix>`.
- The `files/` area trusts its writers: a stored compiler-cache entry is linked into every
  project computing the same key, so write access belongs to trusted pipelines only (see
  "Plain files").
- The store directory must be writable only by trusted local users. A request reaches a
  tag, blob or marker, and the gc and listings reach every file, through the root's
  descriptor, refusing a symlink at any component; what still goes by path is listed under
  "Store layout".
- Chunk boundaries are client-defined. Clients using different chunkers share the blob pool
  but may not deduplicate the same artifact effectively.
- Expired sessions are removed when presented, not by a periodic sweep.
- Sessions are read-all with administrator-only write. Per-user session scopes are not
  implemented.
- The server has no durable request audit log. Administrative changes are logged to stderr:
  `accounts admin: <peer>:` identifies the admin socket peer; `accounts web: <identity>:`
  identifies the session for browse and settings changes (tag deletion, API key minting and
  revocation, captions, uploads). Writes through `/v2/`, `/files/` and `/s3/`, including tag removal
  and replacement, are not audited.
- OIDC trusts platform roots only and caches discovery until restart.
