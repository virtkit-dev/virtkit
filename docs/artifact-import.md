# Importing a directory into a publication root

Use `vk-registry artifact-import` to migrate files from an older file server to a
publication root. The running registry reads a directory on its host and adds only
missing entries. Existing entries from CI jobs and earlier imports keep their content,
mode, mtime, owner and order. The report lists conflicts at occupied paths.

## Enabling it

```toml
[artifacts]
root = "/srv/vk-registry/artifacts"
cap = "4T"
import_from = ["/srv/import"]   # directories an import may read; unset: no import
```

- Each entry is an absolute directory that exists. It may not be, hold or lie inside the
  image store, the artifact store, the config file's directory or the accounts db's
  directory. Keep it and its parents writable by root or the service account only. The
  world-readable filter starts at the entry: one under a private parent still publishes
  what is world-readable below it.
- The registry opens each entry once at start and reads every import beneath that
  descriptor. A change to the path or a new mount there takes a restart to be seen.
- With it set, the registry serves `<artifacts root>/.import.sock` (`0600`). Only its own
  user and root may connect. **Setting it takes a restart**, not an overlapping update: the
  release has no socket handed over and may not bind beside the registry it updates. A
  release whose config drops `import_from` removes the socket once it serves.
- **A registry running as root refuses imports.** Root can bypass file permissions.
  Run the registry as its service account, as `install-service` does. Keep the default
  world-readable filter unless you intend to import private files. Do not grant
  `CAP_DAC_READ_SEARCH` or `CAP_DAC_OVERRIDE`. The registry does not check for these
  capabilities. Keys outside the stores and config directory rely on file permissions
  alone. Keep them private to their owner. For the installed unit, mount or copy the
  source read-only outside `/home` where the unit's namespace can see it.

## Running it

```sh
vk-registry artifact-import --config /etc/vk-registry/registry.toml \
    --source /srv/import/product/iso --to product:iso/ \
    --min-age 1d --report /var/tmp/iso-import.jsonl
```

| Option | Effect |
| --- | --- |
| `--config FILE` or `--socket PATH` | the registry: its config file, whose artifact root holds the socket, or the socket itself |
| `--source DIR` | the directory to import: absolute, at or below an `import_from` directory, no `..` |
| `--to ROOT:TOP/[PATH/]` | where its content goes |
| `--exclude GLOB` | leave out the paths inside the top matching it; repeatable |
| `--min-age DURATION` | leave files modified more recently for a later run (`90s`, `30m`, `12h`, `1d`) |
| `--include-private` | also bring files only their owner may read, and what is under directories not everyone may search |
| `--compare` | read a file the registry holds at the same size, and tell same from other bytes |
| `--accept-mismatch GLOB` | do not check the checksum lines naming a path inside the top matching it, nor an unrecognized checksum file it matches or that is named after a path it matches |
| `--no-verify` | check no checksum file |
| `--identity FILE --gitlab ID` | the job that built each file (below) |
| `--jobs N` | files read and stored at once (default 4, at most 16) |
| `--plan` | classify only: read no file, write nothing; fails when what it would add, at the sizes scanned, passes a quota of the directory (checksums unchecked: it may count more than the run adds) |
| `--report FILE` | every path's outcome, one JSON object a line; created `0600`, never over an existing file |
| `--status` | whether an import runs, and with what parameters |

Only one import or plan runs at a time. The CLI prints all reported entries except
`added`, `add` and `present` on stdout. Progress, outcome and counts go to stderr.
The registry checks quotas against scanned sizes before storing anything and checks
again at commit.

| Exit | Meaning |
| --- | --- |
| 0 | complete, even with young files, dangling links, orphan checksums or unused identities |
| 3 | incomplete, including any `stamp-unknown` or `not-durable` result |
| 1 | failed or refused (quota, cap, bad request) |
| 2 | usage |
| 4 | not now or interrupted: busy, starting, read-only, handing over, cancelled, connection lost; run it again |

Reruns add only missing entries. Disconnecting the client requests cancellation.
Once the commit starts, cancellation cannot interrupt it. An update, crash or switch
to read-only mode that stops the run before commit leaves the tree unchanged.
Garbage collection reclaims unreferenced files unless a rerun uses them first.

`not-durable` means the registry serves the new record but a crash may lose it.
Rerun the import. Even if nothing needs adding, the registry syncs the current record.

With `--report`, the CLI writes a final line when it receives the run's `status`.
The `summary`, when available, can include the top's resulting `record` and `tree`.
`committed` tells you whether this run committed that record or found it current.

## What it reads

Only regular files, directories and symbolic links, beneath an `import_from` directory,
never through a symbolic link or across a mount. By default a file must be readable by
everyone and every directory down to it readable and searchable by everyone. Skipped, and
reported: other file types, names a publication tree cannot hold, paths nested deeper than a
tree, the stores and the configuration directories, a file that changes while read, and
files younger than `--min-age`.

## The report

| Action | Exit | Meaning |
| --- | --- | --- |
| `added` (`add` in a plan) | 0 | brought |
| `present` | 0 | the registry holds the same: same size, or with `--compare` the same sha256; a link of the same target |
| `dangling` | 0 | a link brought whose target exists nowhere yet |
| `sums-orphan` | 0 | a checksum line naming nothing |
| `identity-unused` | 0 | a mapping in this top has no matching file to add or plan. A hash mismatch gets `identity-mismatch` instead |
| `skipped` (`young`) | 0 | for a later run |
| `conflict` | 3 | something else is there: `holder` says whose (`job`, `legacy`, or `frozen` for a copied subtree or a created-once path) |
| `skipped` (other `reason`) | 3 | not readable as an import reads |
| `skipped` (`link`) | 3 | an absolute link, or one whose target is not names and `..` |
| `link-out` | 3 | a link leaving its top, or looping |
| `incomplete-unit` | 3 | part of a created-once directory the run cannot bring whole |
| `withheld` | 3 | held back with a failing checksum line (`reason`: `sha256sum`), or with a checksum file that is not `sha256sum` output (`sums-unrecognized`); `file` names it |
| `identity-mismatch` | 3 | not the bytes the identity mapping names |
| `stamp-unknown` | 3 | the commit could not keep the directory's last publication by ref |
| `not-durable` | 3 | committed and served, not yet safe from a crash: run it again |

Links must be relative and stay inside their top when followed. A missing target leaves
a dangling link unless the run dropped that target, in which case it skips the link.
Use `--exclude` for expected conflicts such as a `latest*` link a job has moved.

## Checksum files

By default the registry checks `*.sha256sum`, `*.sha256` and `SHA256SUMS` beside
or above proposed additions. It accepts `sha256sum` output up to 1 MiB. A failed
check withholds additions in the same bundle, including the checksum file, the files
its lines name, links along the way and each member's `.sig` file. Bundles that share
a member count as one. The registry does not verify signatures, apt indexes or md5 files.

Empty files, files over 1 MiB and files with malformed or unterminated lines are
unrecognized. Examples include `\r\n` endings, BSD's `SHA256 (name) = …` and comments.
If the run adds an unrecognized checksum file or something it may name, the registry
withholds additions in its bundle. This covers links and their targets as well as

- `<name>` for `<name>.sha256sum` or `<name>.sha256`
- paths the registry can extract from the lines
- paths matching a partial name on an unterminated last line
- all proposed files and links under that directory if neither the contents nor the
  filename identifies a path.

A missing chunk in an existing checksum file fails the run. A partial file may still
be in progress. Retry on a quiescent copy or use `--accept-mismatch`.

The registry allows at most 16384 checksum files totalling at most 16 MiB per check.
Files over 1 MiB count toward the file limit only and go unread by the checksum parser.
The registry checks both limits before ingest, even for a plan, and again at commit.
If the check fails, import one directory at a time or pass `--no-verify`.

## Identity

`--identity` names a JSON-lines file, one object a file, as a script derived from the old
pipelines:

```json
{"path":"iso/main/product-1.2.iso","sha256":"…","project_id":42,"ref_type":"branch","ref":"main","sha":"<40 hex>","protected":true,"pipeline":123,"job_id":456,"job_name":"build-iso"}
```

`path` starts with the top directory under the publication root. For a new file whose
SHA-256 matches, listings show the mapped job beside `source: legacy`. The mapping
confers no ownership, order or stamp. Existing entries keep their identity.

## Imported entries beside jobs

- A job's later `add` of the same bytes at the same path is unchanged; of other bytes, on a
  path that is not `mutable`, a conflict for the job. On a `mutable` path its `replace`,
  `link` or `remove` takes the entry.
- An imported entry has no order: no job is stale against it.
- An import commit carries no stamp: a lookup by ref passes over it to the tree the ref last
  published, while that tree is in the directory's history. Do not import into a directory
  consumers read by ref pin unless its history is needed.
- A job cannot remove an imported entry on an ordered path: only a maintenance key does.
- Repositories (`atomic` tops) are best not imported: they refill from native publication.

## Correcting an import

A maintenance key can remove even a job's entry. Check each removal against the record
you inspected.

1. Read the directory with the maintenance key: the answer names its `record` and `tree`.
2. For each file and link to remove, read its entry info on the listener under that tree
   (`/<root>/<top>/@<tree>/<path>`, `Accept: application/vnd.virtkit.entry+json`) and
   require `"source":"legacy"` on the entry itself (for a link, the link's, not its
   target's).
3. One `remove` batch with `If-Match: <record>` naming those files and links: a publication
   in between fails it with 412 instead of being caught by it. More than 4096 take several
   batches, each from a fresh read and fresh checks.
4. Directories are left in place: nothing served says who made one. The exception is a
   directory the import's report lists as `added`, removed with `If-Match` on the record
   that import committed (the `record` of its report's last line, with `committed`): any
   change to the top since, such as a job claiming the directory for its ref, fails it with
   412, and then the directory stays.

Then run the import again. Removal is not withdrawal: the replaced tree stays readable by
digest for 24 h; revoke a file that must disappear at once, knowing that a revocation is by
content and withdraws the same bytes everywhere in the store. Under a created-once path the
unit to remove is the whole directory: removing one file leaves a frozen directory no import
completes. A created-once top, its record, and a created-once directory once the top changed
after its import or without its report, cannot be corrected, only revoked: import into them
only from a verified copy, check such an import right after it ran, and keep the reports.

## Moving a file server's tree to publication roots

Keep the old server as the reference until readers switch. Have CI publish to both
servers and import only the history readers still need. Moving the old host names
to the distribution listener does not require a complete import.

### 1. Upgrade, then try it on a sandbox

Stage the release on the hub. Upgrade the artifact registry with `vk-hub registries
update`, then a canary node, the remaining nodes, the relays and finally the hub.
Wait for queued jobs to finish before relying on `{branch}` grants. Jobs submitted
before the relay and hub upgrades lack the required branch confirmation.

Two changes affect the fleet even without `[[subject]]` grants. The upgraded hub
includes valid job identities in tokens for registries that advertise `job_claims`.
Older registries reject tokens with these claims. Jobs get a pipeline space when
the node can reach the artifact registry and the token carries the job's identity.
The registry's `[artifacts] quota` and `cap` apply.

Configure the sandbox on the hub first to prevent automatic registry selection.

```toml
# registry
[artifacts]
root = "/srv/vk-registry/artifacts"
cap = "200G"
quota = { pipeline = "50G", project = "200G" }
maintenance_keys = "/etc/vk-registry/maintenance-keys"

[[publish.root]]
name = "sandbox"
access = "key"
mutable = ["iso/*/latest*"]
ordered = ["**/latest*"]
quota = { "*" = "50G" }

[dist]
addr = "192.0.2.10:443"
url = "https://next.repositories.example"
hosts = [{ name = "next.repositories.example", roots = ["sandbox"] }]
keys = "/etc/vk-registry/dist-keys"
```

```toml
# hub
[artifacts]
registry = "<registry ID>"

[[subject]]
gitlab = "<enrollment ID>"
project = 4242
ref_type = "branch"
grant = [{ dir = "sandbox:iso/others/" }]

[[subject]]
gitlab = "<enrollment ID>"
project = 4242
ref_type = "branch"
protected = true
refs = ["main"]
grant = [{ dir = "sandbox:iso/{branch}/" }]
```

Replace the ID placeholders. Keep the registry's TLS pair, `[hub]` settings and token
signing key, and ensure the nodes supply job tokens. For an installed system service,
create the artifact directory with the service account as owner. Reinstall the unit
printed by `install-service --system` before restarting.

After each step, check that an unrelated project's ordinary pipeline still runs as
before. Publish from a test project and read the result with a distribution key.
Update the registry during a publishing pipeline. Import a small copy of the old
tree into `sandbox:iso/others/` while a job publishes there.

### 2. Dual publication

Configure the production roots and subjects. Have each publishing job upload to the
old server and publish to the registry. While the old server is authoritative, a
registry failure can leave the pipeline green. **Require registry publication before
the switch.** Readers on the distribution listener cannot see uploads to the old
server alone.

### 3. Imports

Import from an idle copy or snapshot that only root or the registry's service account
can modify. Reads stay beneath the configured directory, but moving entries during
an import can invalidate the checks for world-readable files and directories. If
others can rearrange the tree, everything in it must be safe to publish. The import
cannot distinguish hard links to files elsewhere on the same filesystem or detect
what a bind mount exposes at the `import_from` directory itself.

Set `import_from` and restart the registry. For each directory, run `--plan`, review
the report, import and review the new report. Start with static inputs and deliveries,
then import as much CI history as readers need. Let native publication repopulate
repositories. For files directly under an old URL prefix, import into a top directory
such as `--to tools:java/` and preserve the old URLs with an
[alias](artifact-distribution.md#aliases).

Import each top directory separately. Use `--exclude` for active upload directories,
links jobs move and names old pipelines removed. Skip directories that stage another
top's files.

```sh
for d in /srv/files/product/*/; do
  top=$(basename "$d")
  case $top in staging|staging-test) continue ;; esac
  vk-registry artifact-import --config /etc/vk-registry/registry.toml \
    --source "$d" --to "product:$top/" --min-age 1d \
    --exclude 'pending-integration' --exclude 'pending-integration/**' \
    --report "/var/tmp/import-$top.jsonl"
done
```

### 4. The host switch

Switch only after mandatory native publication covers the files and ref pins readers
use. For each ref, query the directory with `?ref=&project=` and check that the
response includes a `published` tree.

1. Add the old names to `[dist] hosts` and list the roots each serves. `"*"` also
   exposes future roots. Configure the aliases and include every name in the certificate.
2. Keep plain HTTP on a separate host name from the registry API, which sends HSTS.
   `http = true` exposes every top in an anonymous root over plain HTTP.
3. Test readers' URLs with `curl --resolve <name>:443:<listener>` (and `:80`) and
   with the readers' own tools.
4. Move SSH clients to another name for the old server before changing DNS.
   Keep publishing to both servers.

### Rollback

| Phase | Rollback |
| --- | --- |
| dual publication, imports | Stop using native publication while readers still use the old server. Keep imports off the listener or [remove eligible entries](#correcting-an-import) with a maintenance key. |
| host switch | Restore the old DNS records. Dual publication kept the old server current. Keep a registry host name for readers using tree selectors, ref pins, JSON listings or alias-only paths. |
| after updates to the old server stop | No rollback. Stop updates only once the switch has proved stable. |
| sandbox | Let pipelines using spaces finish. Remove the subjects and restart the hub, then remove `[dist]`, `[[publish.root]]` and `[artifacts]` from the registry. |
| the release | Remove `import_from` and `[[dist.alias]]` before reverting to a release that rejects them. Authorize the registry downgrade with `[hub] allow_downgrade`. Stored data needs no conversion. |
