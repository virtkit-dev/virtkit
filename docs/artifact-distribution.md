# Distributing publication roots

With an `[artifacts]` store, enable `[dist]` to give apt, wget, curl, browsers and
mirroring scripts read-only access to publication roots. The distribution listeners
are separate from the registry API. Files [GitLab CI jobs publish](gitlab-ci.md#pipeline-artifacts)
are available at `/<root>/<top>/<path>`.

## Configuration

```toml
[dist]
addr = "0.0.0.0:443"                       # HTTPS, every root
http_addr = "0.0.0.0:80"                   # plain HTTP, anonymous roots with http = true
tls_cert = "/etc/vk-registry/dist.pem"     # default: the top-level tls_cert
tls_key = "/etc/vk-registry/dist.key"      # default: the top-level tls_key
hosts = [
  { name = "repositories.example", roots = ["product"] },
  { name = "*", roots = ["*"] },
]
keys = "/etc/vk-registry/dist-keys"
url = "https://repositories.example"       # the HTTPS listener's address, for capability URLs
max_connections = 256
max_connections_per_client = 64

[[publish.root]]
name = "product"
access = "anonymous"   # or "key", the default
http = true            # also over plain HTTP; anonymous roots only
```

- Set `addr`, `http_addr` or both. Each address must be distinct from the others,
  including the registry's own `addr`. HTTPS uses the certificate and key from `[dist]`
  or falls back to the registry's pair.
- Each host sees the union of its own `hosts` entry and the `*` entry. A root of `*`
  means all roots. Without `hosts`, every host sees every root. Use `*`, a lowercase
  DNS name or a canonical IP address (IPv6 without brackets). Hidden roots and missing
  paths both return 404.

  Clients choose the host, so `hosts` controls routing alone. For plain HTTP, list only
  the names readers use. Otherwise a web page can use DNS rebinding to read anonymous
  roots through its own host name. HTTPS checks the name against the certificate.
  Key-protected roots also require a key.
- `access = "key"` (the default) serves a root over HTTPS to a distribution key naming it;
  `access = "anonymous"` to anyone. `http = true` also serves an anonymous root over plain
  HTTP. Plain HTTP never takes a credential.
- Set `url` to the HTTPS address readers use, `https://host[:port]`. Jobs then receive
  the full capability URL. `vk-agent artifact url` prints it unless `--origin` or
  `VK_ARTIFACT_ORIGIN` overrides it.
- With `[dist]`, no publication root may be named `c` or `icons`: the listener answers
  those paths itself.
- `access` and `http` are inert without `[dist]`. Releases before this one refuse `[dist]`,
  `access` and `http`: remove them before going back to one.

The listeners start with the registry and pass to its successor on update. Restart or
update the registry to load a changed certificate. If you add a port below 1024 to
`[dist]` after installing the system unit, rerun `install-service --system` to grant
permission to bind it.

**HSTS.** Use a separate host name for plain HTTP. The registry's HTTPS API sends
`Strict-Transport-Security` even though the distribution listener omits it. Browsers
and wget can remember that policy and upgrade HTTP requests on the same host to HTTPS.

## Keys

```sh
vk-registry dist-key mirror --root product --root docs > mirror.key
vk-registry dist-key everything --all-roots > all.key
```

Each prints the key (`vkp_` and 64 hex digits) on stdout and, on stderr, its line for the
keys file: `sha256:<hex> <name> <root>[,<root>…]`, or `*` for every root. The registry keeps
only the hash. The file allows `#` comments and blank lines, and should be readable by the
service only.

Replace the keys file by renaming a new file over it. The registry reloads it every
5 seconds. An unreadable or invalid file prevents startup. A failed reload makes
key-protected roots return 401 until a reload succeeds. If the key set is over
30 seconds old, those roots return 503. Removing a key takes effect within 30 seconds
and leaves active downloads running.

A reader presents a key as a bearer token or as the password of basic authentication, any
user name:

```sh
curl -H "Authorization: Bearer $(cat mirror.key)" https://repositories.example/docs/manual/x.pdf
wget --user mirror --password "$(cat mirror.key)" https://repositories.example/docs/manual/x.pdf
```

No other credential of the registry (a hub token, an API key, a maintenance key) reads a root
here, and a distribution key reads nothing anywhere else.

## On the registry's listener

Set `public = true` in `[dist]` to serve publication roots under `/public/` without
a second address, port or certificate. Older releases reject `public`.

```toml
[dist]
public = true          # alone, or alongside addr or http_addr
```

`https://<registry>/public/<root>/<top>/<path>` serves the same files, HTML and JSON
listings and snapshots as `/<root>/<top>/<path>` on the distribution listener.
Both support byte ranges and conditional requests.

The registry's HTTP or HTTPS settings apply regardless of the root's `http` flag.
If you set `hosts`, include the registry's host name or `*` to avoid a 404 for
every root on that host.

**Anonymous roots** ignore credentials except for hub tokens, which get 403 on
every `/public/` path.

For **key roots**, use the registry's credentials. Distribution keys grant no access
here.

- **Accounts mode.** A signed-in OIDC session can read every root. Give an API key
  `read` on `publish/<root>/*` for the whole root or `publish/<root>/<top>` for one
  top directory without the root listing. A valid key outside its scope gets 404
  to hide the root's existence. Without a valid credential, requests with `text/html`
  in `Accept` go to `/login` with the requested path as the return target. Other
  clients get 401.
- **Shared-secret mode.** The shared secret grants access to every root. A missing
  or incorrect secret gets 401. If the registry has no secret configured, it serves
  only anonymous roots and returns 404 for key roots.

```sh
curl -u me:"$API_KEY" -fO https://registry.example/public/product/iso/product-1.1.iso
```

Aliases do not apply under `/public/`. Capability URLs stay at `/c/<handle>/`.

`/public/` lists the names of the roots the request can read, as HTML or as JSON
(`{"entries": [{"name": "<root>", "kind": "dir"}, …]}`): the anonymous roots for anyone,
a key root only for a credential that reads the whole root, not just one of its top
directories. It asks for no credential itself, so a browser that is not signed in sees the
anonymous roots only.
The distribution listener's `/` lists its roots the same way: over plain HTTP the
anonymous `http` roots, over HTTPS the key roots only for a distribution key that reads
them.

## Aliases

Use an alias to keep a URL like `/java/apache-maven-3.9-bin.tar.gz` or to serve one
directory under two prefixes. Publish the files in a top directory such as `tools:java/`
and make the old first segment an alias for it.

```toml
[[dist.alias]]
from = "java"          # a URL's first segment
to   = "tools/java"    # <root> or <root>/<top>
```

`/java/<path>` is then answered as `/tools/java/<path>`, and `/java/` lists that directory.

- Choose a unique root name for `from`. It cannot match a `[[publish.root]]`, `c` or
  `icons`. Set `to` to a configured root, optionally followed by one top name. You can
  configure up to 64 aliases.
- The path length limit applies to both the original and rewritten paths. The listener
  parses the rewritten path as a direct request to the target. **The target's rules
  apply** to hosts, `access`, `http` and keys. An alias grants no additional access
  and needs no `hosts` entry for `from`.
- A redirect for a missing slash and an HTML page's title keep the alias's name; listings
  use relative links, so they work under it. A tree selector (`/java/@sha256:<hex>/…`), the
  `x-vk-tree` header and a directory's description name the target as it is.
- `/c/…` and `/icons/…` are never aliased; aliases do not exist on the registry's own
  listener.
- Aliases are read at start; changing them takes a restart or an update. Releases before
  this one refuse `[[dist.alias]]`.

## What is served

- A file: its bytes as a download (`application/octet-stream`, `Content-Disposition:
  attachment`), with the whole file's sha256 as `ETag` and `x-vk-sha256`, its mtime as
  `Last-Modified`. One byte range per request (`Range: bytes=…`), `If-Match`,
  `If-None-Match` and `If-Range` with the `ETag` are honoured. Dates are not validators by
  name: two files of one name can share an mtime, so `If-Modified-Since` and a date in
  `If-Range` answer the whole current file.
- A link: what it resolves to, inside its top directory; never a redirect.
- A directory without a trailing `/` redirects to the path with `/` (`301`).
- With the slash, the default listing is HTML. For scrapers and grep, the four-column
  table has one entry per line in byte order. Every `href` is relative. Directory
  links end in `/`. HTML shows each link as the file or directory it resolves to.
  Only JSON lists dangling links.
- Request JSON with `Accept: application/json`. Rows include `name`, `kind` (`file`,
  `dir`, `link`) and, where applicable, `size`, `mtime`, `date`, `sha256` for files,
  `entries` for directories and `revoked` for revoked files. Links include `target`
  and either `resolved` or `dangling`.
  File and link `provenance` identifies the publishing GitLab project, ref, commit,
  pipeline and job, and whether the content was written, exported or promoted. An
  [imported](artifact-import.md) entry has `"source": "legacy"`, plus the job an identity
  mapping named, if any. A link's provenance is its own row's, not its target's.
  Listings read at most 256 sets and report `"provenance_partial": true` beyond
  that limit. For one row, request the entry's path below the top directory
  without a trailing `/` and send `Accept: application/vnd.virtkit.entry+json`.
- Listings support ranges and conditions like files. The `ETag` is the body's SHA-256.
- `/<root>/` lists top directories with a published tree. JSON includes each size,
  entry count and current tree digest.
- Use `/<root>/<top>/@sha256:<hex>/<path>` to read the current tree or one replaced
  within the last 24 hours, measured from the replacing batch's timestamp. Responses
  from a tree identify it in `x-vk-tree`. Pin subsequent requests to the first response's
  tree to avoid mixing repository versions. Pinned file URLs serve immutable bytes and
  support date conditions. Directory descriptions ignore dates because `remaining`
  counts down. Removing a path leaves it readable in retained trees, by digest or
  through `published`, until they expire. Revoke a file to withdraw it immediately.
- Request `Accept: application/vnd.virtkit.dir+json` for a directory's `tree`, `current`
  status and `pinned` path. Add `?ref=<branch or refs/…>&project=<id>` to request
  `published`. Include `&gitlab=<instance>` to distinguish GitLab instances. The registry
  reports the ref's latest publication only if the tree is still available and contains
  the directory. Superseded trees include an expiry. If a pin is required and `published`
  is absent, fail the request. A publication identifies the ref whose batch produced
  the tree. Include every file the repository indexes list, even unchanged files, so
  another ref's replacements cannot persist. An identical batch leaves the pin in place, and
  a job that needs the exact tree it published uses the `tree` its batch answered.
- Over HTTPS, a job's capability URL (`/c/<handle>/…`) serves files as above and lists
  directories without provenance. Pages display `…` for the handle. Every response sets
  `Cache-Control: private, no-store` and `Referrer-Policy: no-referrer`.
- A directory past 65,536 entries, 4 MiB of names, 1,024 links, or a 16 MiB page is not
  listed (`501`). Link targets count toward the 4 MiB limit. Files remain readable by
  name. A listing returns `503` if it exhausts its 10-second resolution budget.
- A revoked file returns `410` but stays in listings. JSON includes its size, the
  `sha256` used for revocation and `revoked`.
- Repeated `/` in a path count as one; `.`, `..` and an encoded `/` are refused (400).

## apt repositories

A batch publishes pool files, indexes and link updates together. Each response comes
from one tree, but apt can fetch `Release` from one tree and `Release.gpg` or a pool
file from the next. If verification fails, apt refuses the unverified package.
Retrying can resolve the mismatch. Pin the tree to keep all requests on one version.

Publish the repository in one `atomic` top directory. This example allows pool files
and suite links to change and orders updates to `repo/dists/**` and `**/latest*`.

```toml
[[publish.root]]
name = "product"
access = "anonymous"
http = true
mutable = ["repo/pool/**", "repo/dists/**", "repo/dists-snapshots/*/**/latest"]
ordered = ["**/latest*", "repo/dists/**"]
atomic = ["repo"]
```

Include **every** indexed pool file in the batch, even unchanged files. Otherwise
another branch's replacement can persist in the published tree. On unordered paths,
`replace` with the same object changes nothing. Check that the batch was not `stale`.

**Unpinned.** Use a normal mirror source line and run apt through
[`examples/apt/apt-retry.sh`](../examples/apt/apt-retry.sh). If `apt-get update` or
the requested command fails, the wrapper retries both once. Each attempt uses a fresh
archive directory.

```sh
echo 'deb [signed-by=/etc/apt/keyrings/product.gpg] http://repositories.example/product/repo bookworm/main main' \
    > /etc/apt/sources.list.d/product.list
apt-retry.sh install -y hello
```

apt requests `InRelease` first. A repository with only a detached `Release.gpg`
returns 404 for that request. For unpinned files, `If-Modified-Since` and a date in
`If-Range` return the whole current file, so apt downloads the small `Release` again.

**Pinned.** To require a branch's latest publication for an image build, query the
directory, validate the response and put the tree digest in the source line. Use HTTPS
for both requests. The signature authenticates `Release` alone. Over HTTP an on-path
attacker could serve an older, validly signed tree at the requested URL.

```sh
origin=repositories.example
info=$(curl -fsS --get -H 'Accept: application/vnd.virtkit.dir+json' \
    --data-urlencode "ref=refs/heads/$BRANCH" --data-urlencode "project=$PROJECT_ID" \
    "https://$origin/product/repo/")
tree=$(printf %s "$info" | jq -er --arg ref "refs/heads/$BRANCH" --argjson project "$PROJECT_ID" \
    '.published | select(.ref == $ref and .project_id == $project)
                | select(.current or .remaining > 3600) | .tree') &&
printf %s "$tree" | grep -Eqx 'sha256:[0-9a-f]{64}' || {
    echo "no publication of $BRANCH can be pinned for an hour more" >&2
    exit 1; }
printf 'deb [signed-by=/etc/apt/keyrings/product.gpg] https://%s/product/repo/@%s bookworm/main main\n' \
    "$origin" "$tree" > /etc/apt/sources.list.d/product.list
```

Use a fresh archive directory for pinned runs too. apt accepts a cached `.deb` by
name and size alone. If the registry serves several GitLab instances, add `gitlab=<id>`
to the query and check `.gitlab`.

Pinning the current tree (top-level `.tree`) keeps requests consistent, but that tree
may contain a pool file another branch replaced. To pin the exact tree a job published,
pass the `tree` from its batch response to later jobs in the pipeline.

## Caching

Anonymous roots send `Cache-Control: no-cache` and key-protected roots send
`Cache-Control: private, no-cache`. Caches must revalidate each time, including for
`410`, `412` and `416`, so revocations and removed paths or keys take effect.
Other refusals and errors use `no-store`.

## Limits

Each listener waits for a free `max_connections` slot before accepting a connection.
Above `max_connections_per_client` per IPv4 address or IPv6 /64, it returns 503 with
`Retry-After` or closes the connection if all refusal slots are busy.

A read has 5 seconds to get a read slot and a store lock waiter. A download must get
its body slots immediately, within the client's quarter of the total. Either limit
returns 503. Once a write blocks, the connection must make 64 KiB of progress in
60 seconds (about 1 KiB/s) or finish flushing. Otherwise the registry disconnects it.
There is no overall download deadline.
