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
  pipeline and job, and whether the content was written, exported or promoted.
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
