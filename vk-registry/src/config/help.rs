//! The `--config` file's key reference, rendered for `vk-registry serve --help`.
//!
//! Operator prose, but it lives beside the parser rather than in the binary for one
//! reason: it is generated from [`KEYS`], and the test below holds that table against the
//! field names `serde` will actually accept — in both directions. A key added to the
//! config without a line here fails the build's tests, and so does a line here naming a
//! key the parser would reject. This is the format's only complete reference, so "the
//! code is the reference" would otherwise leave operators reading `config.rs`.

use std::fmt::Write as _;
use std::sync::LazyLock;

/// Which table of the config file a key belongs to. Also its heading, and how the test
/// picks the field set to check a key against.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Table {
    /// the file's top level
    Top,
    /// `[oidc]`
    Oidc,
    /// `[[upstream]]`, repeatable
    Upstream,
    /// `[hub]`
    Hub,
    /// `[[gc.prefix]]`, repeatable
    GcPrefix,
    /// `[[flat]]`, repeatable
    Flat,
    /// `[artifacts]`
    Artifacts,
    /// `[artifacts.fold]`
    ArtifactsFold,
    /// `[[publish.root]]`, repeatable
    PublishRoot,
    /// `[dist]`
    Dist,
    /// `[dist] hosts` entries
    DistHost,
    /// `[[dist.alias]]`, repeatable
    DistAlias,
}

/// One config-file key: where it lives, what it is called, and what it does. The order
/// here is the order it prints in, grouped by table.
struct Key {
    table: Table,
    name: &'static str,
    help: &'static str,
}

/// Every key the config file accepts. Kept in the parser's own order per table so a
/// reader comparing this against `FileConfig` sees the same sequence.
const KEYS: &[Key] = &[
    Key {
        table: Table::Top,
        name: "addr",
        help: "listen address; --addr wins [default: 127.0.0.1:5000]",
    },
    Key {
        table: Table::Top,
        name: "root",
        help: "store directory; --root wins [default: the shared store]",
    },
    Key {
        table: Table::Top,
        name: "tls_cert",
        help: "PEM certificate chain; with tls_key, serves HTTPS\n\
               (required once auth is configured on a non-loopback address)",
    },
    Key {
        table: Table::Top,
        name: "tls_key",
        help: "its PEM private key; set both or neither",
    },
    Key {
        table: Table::Top,
        name: "token_file",
        help: "file holding the one bearer token every client sends",
    },
    Key {
        table: Table::Top,
        name: "username",
        help: "HTTP Basic user, as an alternative to token_file",
    },
    Key {
        table: Table::Top,
        name: "password_file",
        help: "file holding that user's password",
    },
    Key {
        table: Table::Top,
        name: "mode",
        help: "\"shared-secret\" (default) or \"accounts\"",
    },
    Key {
        table: Table::Top,
        name: "accounts_db",
        help: "accounts database, in accounts mode only\n\
               [default: <root>/accounts/accounts.db; for the default root,\n\
               $XDG_DATA_HOME/virtkit/registry-server/accounts/accounts.db]",
    },
    Key {
        table: Table::Top,
        name: "admin_socket",
        help: "local socket the `accounts` CLI uses so it needs no\n\
               downtime; false binds none, in accounts mode only\n\
               [default: admin.sock beside accounts_db]",
    },
    Key {
        table: Table::Top,
        name: "webdav",
        help: "ignored, with a warning: the WebDAV view (/dav/) was removed",
    },
    Key {
        table: Table::Top,
        name: "s3",
        help: "serve /s3/<bucket>/<key> for sccache over the registry's plain files; false disables the S3 route [default: true]",
    },
    Key {
        table: Table::Top,
        name: "max_connections",
        help: "connections served at once, each holding a file\n\
               descriptor; past it, new ones wait [default: 4096]",
    },
    Key {
        table: Table::Top,
        name: "max_connections_per_client",
        help: "connections from one client address (IPv6: /64);\n\
               past it, new ones are answered 503; behind a reverse\n\
               proxy, set it to max_connections [default: 1024]",
    },
    Key {
        table: Table::Top,
        name: "store_layout",
        help: "\"sharded-v1\": serve only if the store and the\n\
               [artifacts] store are sharded (or new); releases\n\
               0.43.0 to 0.141.x refuse the key, so cannot serve them",
    },
    Key {
        table: Table::Top,
        name: "oidc",
        help: "the [oidc] table below; required in accounts mode",
    },
    Key {
        table: Table::Top,
        name: "upstream",
        help: "the [[upstream]] tables below; none = no relay",
    },
    Key {
        table: Table::Top,
        name: "hub",
        help: "the [hub] table below: what a vk-hub this registry\n\
               joined (`vk-registry join`) may do to it",
    },
    Key {
        table: Table::Top,
        name: "gc",
        help: "the [[gc.prefix]] tables below; none = one store-wide\n\
               retention window",
    },
    Key {
        table: Table::Top,
        name: "flat",
        help: "the [[flat]] tables below; none = every plain file\n\
               is a tag",
    },
    Key {
        table: Table::Top,
        name: "artifacts",
        help: "the [artifacts] table below; none = no pipeline\n\
               artifact store",
    },
    Key {
        table: Table::Top,
        name: "publish",
        help: "the [[publish.root]] tables below; none = no\n\
               publication root takes writes",
    },
    Key {
        table: Table::Top,
        name: "dist",
        help: "the [dist] table below; none = publication roots\n\
               are served to jobs only",
    },
    Key {
        table: Table::Oidc,
        name: "issuer",
        help: "the provider's issuer URL; discovery is fetched from it",
    },
    Key {
        table: Table::Oidc,
        name: "client_id",
        help: "this server's client id at that provider",
    },
    Key {
        table: Table::Oidc,
        name: "client_secret_file",
        help: "file holding its client secret",
    },
    Key {
        table: Table::Oidc,
        name: "public_url",
        help: "this server's own base URL, for the redirect URI",
    },
    Key {
        table: Table::Upstream,
        name: "prefix",
        help: "repo-name prefix, longest match wins; omitted = catch-all",
    },
    Key {
        table: Table::Upstream,
        name: "url",
        help: "the upstream's base URL",
    },
    Key {
        table: Table::Upstream,
        name: "username",
        help: "HTTP Basic user for the upstream, if it wants one",
    },
    Key {
        table: Table::Upstream,
        name: "password_file",
        help: "file holding that password, sent only over https:// (or loopback)",
    },
    Key {
        table: Table::Upstream,
        name: "ca_file",
        help: "extra PEM CA certificate for the upstream's TLS",
    },
    Key {
        table: Table::Hub,
        name: "allow",
        help: "what the hub may do: \"read-only\" (refuse writes),\n\
               \"gc\" (schedule and run gc), \"update\" (install a\n\
               release it holds; run serve under a supervisor that\n\
               restarts it, as a release that cannot reach the hub\n\
               is ended), \"flat\" (bind prefixes to flat stores\n\
               besides [[flat]]), \"delete\" (delete a repository, or\n\
               a flat store's objects) [default: nothing, only watch]",
    },
    Key {
        table: Table::Hub,
        name: "release_keys",
        help: "ed25519 public keys, base64 (`vk release-key\n\
               generate`), an update must be signed by one of\n\
               (`vk release-key sign --program vk-registry`)",
    },
    Key {
        table: Table::Hub,
        name: "require_signed",
        help: "refuse unsigned updates [default: true with\n\
               release_keys, else false]",
    },
    Key {
        table: Table::Hub,
        name: "allow_downgrade",
        help: "let an update install an older version\n\
               [default: false]",
    },
    Key {
        table: Table::Hub,
        name: "min_retention_days",
        help: "the shortest retention the hub may schedule or run\n\
               gc with, or set on a prefix the config does not\n\
               list [default: none]",
    },
    Key {
        table: Table::Hub,
        name: "min_grace_days",
        help: "the same floor for gc's grace window; a grace of 0\n\
               is refused whatever it says [default: 1]",
    },
    Key {
        table: Table::Hub,
        name: "tokens",
        help: "also take the registry tokens the hub signs for its\n\
               jobs, each limited to its grants; on a registry\n\
               with no secret they confine nothing [default: false]",
    },
    Key {
        table: Table::Hub,
        name: "update_drain_minutes",
        help: "how long, under systemd, the registry serves the\n\
               transfers open when an update hands over to the\n\
               release beside it, 1 to 1440 [default: 60]",
    },
    Key {
        table: Table::GcPrefix,
        name: "path",
        help: "a repository prefix: its repositories, path/…, and\n\
               the files under /files/path/",
    },
    Key {
        table: Table::GcPrefix,
        name: "retention_days",
        help: "drop their tags once idle this long, below the hub's\n\
               floors if need be; keep and expires annotations\n\
               hold only within it (a window the hub sets on\n\
               another prefix leaves them holding)",
    },
    Key {
        table: Table::GcPrefix,
        name: "retention_hours",
        help: "the same window in hours, instead of retention_days",
    },
    Key {
        table: Table::Flat,
        name: "prefix",
        help: "a directory below files/ (an S3 bucket, or bucket/\n\
               prefix): /s3/ and /files/ keep its objects in a\n\
               flat store, <root>/flat/<prefix, / as +>, not as tags",
    },
    Key {
        table: Table::Flat,
        name: "cap",
        help: "required size cap in bytes or with a binary suffix such as \"50G\"\n\
               evict least recently used objects above the cap",
    },
    Key {
        table: Table::Flat,
        name: "evict_to",
        help: "evict down to this share of cap, 0 to 1 [default: 0.9]",
    },
    Key {
        table: Table::Flat,
        name: "durable",
        help: "sync each object before acknowledging it, so power\n\
               loss cannot leave it partial [default: false]",
    },
    Key {
        table: Table::Artifacts,
        name: "root",
        help: "required directory of the pipeline artifact store,\n\
               apart from the image store's root",
    },
    Key {
        table: Table::Artifacts,
        name: "cap",
        help: "required size cap in bytes or with a binary suffix such as \"2T\"\n\
               refuse uploads above the cap",
    },
    Key {
        table: Table::Artifacts,
        name: "maintenance_keys",
        help: "file of maintenance key hashes, one `sha256:<hex> [name]`\n\
               per line (`vk-registry maintenance-key` makes one); a\n\
               key reads and prunes publications and revokes files;\n\
               restart after editing",
    },
    Key {
        table: Table::Artifacts,
        name: "quota",
        help: "{ pipeline = ..., project = ... }: what each pipeline\n\
               (its space, its live exports, and the chunks it staged\n\
               and files it completed in the last day, by the hour)\n\
               and each project (all its live pipelines) may hold; a\n\
               quota is a size such as \"50G\", or { bytes = ...,\n\
               entries = N } [default: none]",
    },
    Key {
        table: Table::Artifacts,
        name: "import_from",
        help: "absolute directories `vk-registry artifact-import` may\n\
               read, apart from the stores, the config's and the\n\
               accounts db's directories; opened once at start, so\n\
               setting it takes a restart; enables the socket\n\
               <root>/.import.sock [default: none, no import]",
    },
    Key {
        table: Table::Artifacts,
        name: "fold",
        help: "table, below: with it, the registry folds published ZIP\n\
               and gzip files by itself once they are old enough. A\n\
               folded file is stored decompressed, so that versions\n\
               share what they have in common [default: no table, only\n\
               `vk-registry fold` folds files]",
    },
    Key {
        table: Table::ArtifactsFold,
        name: "after",
        help: "how long after its publication a file is folded, such as\n\
               \"90m\", \"48h\" or \"7d\" [default: 48h]. While this table\n\
               is there, even empty, `vk-registry unfold` is refused",
    },
    Key {
        table: Table::PublishRoot,
        name: "name",
        help: "required root name, as directory grants name it",
    },
    Key {
        table: Table::PublishRoot,
        name: "mutable",
        help: "path globs from the root (`*` within a name, `**` for\n\
               any names) any allowed writer may replace, link or\n\
               remove; other files change only by their pipeline",
    },
    Key {
        table: Table::PublishRoot,
        name: "ordered",
        help: "path globs set in pipeline order: an older pipeline's\n\
               replace or link is skipped, and jobs cannot remove them",
    },
    Key {
        table: Table::PublishRoot,
        name: "create_once",
        help: "path globs added once, whole; only maintenance can\n\
               remove an existing one or its contents",
    },
    Key {
        table: Table::PublishRoot,
        name: "atomic",
        help: "top directories where a batch skipped for its order\n\
               lands nothing at all",
    },
    Key {
        table: Table::PublishRoot,
        name: "quota",
        help: "{ \"<top>\" = ..., \"<top>/<path>\" = ..., \"*\" = ... }:\n\
               what each top directory may hold, its history\n\
               included; a path below one caps that path inside it;\n\
               `*` is each other top directory's [default: none]",
    },
    Key {
        table: Table::PublishRoot,
        name: "access",
        help: "who reads it on the [dist] listener: \"key\", a\n\
               distribution key naming it, over HTTPS, or\n\
               \"anonymous\", anyone [default: \"key\"]",
    },
    Key {
        table: Table::PublishRoot,
        name: "http",
        help: "also serve it on [dist] http_addr, plain HTTP;\n\
               anonymous roots only [default: false]",
    },
    Key {
        table: Table::Dist,
        name: "addr",
        help: "the HTTPS listener's address, for every root",
    },
    Key {
        table: Table::Dist,
        name: "http_addr",
        help: "the plain HTTP listener's address, for anonymous\n\
               roots with http = true only",
    },
    Key {
        table: Table::Dist,
        name: "tls_cert",
        help: "PEM certificate chain of the HTTPS listener\n\
               [default: the top-level tls_cert]",
    },
    Key {
        table: Table::Dist,
        name: "tls_key",
        help: "PEM private key of the HTTPS listener\n\
               [default: the top-level tls_key]",
    },
    Key {
        table: Table::Dist,
        name: "url",
        help: "https://host[:port] capability URLs are printed\n\
               with; needs addr [default: none, a path]",
    },
    Key {
        table: Table::Dist,
        name: "hosts",
        help: "[{ name, roots }, ...]: the roots requests naming\n\
               each host see, `*` for any host or every root;\n\
               a host sees its own and `*`'s\n\
               [default: [{ name = \"*\", roots = [\"*\"] }]]",
    },
    Key {
        table: Table::Dist,
        name: "keys",
        help: "file of distribution keys, one per line:\n\
               `sha256:<hex> <name> <root>[,<root>...]` or `... *`,\n\
               read again every few seconds; `vk-registry\n\
               dist-key` makes one [default: none, no key]",
    },
    Key {
        table: Table::Dist,
        name: "public",
        help: "serve the roots on the registry's own listener too,\n\
               under /public/: an anonymous root to anyone, a key\n\
               root to a session, an API key reading\n\
               publish/<root>[/<top>] or the shared secret\n\
               [default: false]",
    },
    Key {
        table: Table::Dist,
        name: "max_connections",
        help: "connections each listener serves at once\n\
               [default: 256]",
    },
    Key {
        table: Table::Dist,
        name: "max_connections_per_client",
        help: "of those, from one client address [default: 64]",
    },
    Key {
        table: Table::DistHost,
        name: "name",
        help: "`*`, a lowercase DNS name, or an IP address",
    },
    Key {
        table: Table::DistHost,
        name: "roots",
        help: "the publication roots it sees, or [\"*\"] for all",
    },
    Key {
        table: Table::Dist,
        name: "alias",
        help: "the [[dist.alias]] tables below; without them,\n\
               publication URLs start with a root name",
    },
    Key {
        table: Table::DistAlias,
        name: "from",
        help: "required first path segment answered as `to`: a root\n\
               name no root, alias, `c` or `icons` takes",
    },
    Key {
        table: Table::DistAlias,
        name: "to",
        help: "required `<root>` or `<root>/<top>` it stands for;\n\
               hosts, access and keys are the target's",
    },
];

/// A shared-secret deployment, TLS terminated here, relaying what it does not hold.
/// Printed verbatim and parsed by the test, so it is an example that loads.
const EXAMPLE_SHARED: &str = "\
addr = \"0.0.0.0:5000\"
root = \"/srv/vk-registry\"
tls_cert = \"/etc/vk-registry/fullchain.pem\"
tls_key = \"/etc/vk-registry/privkey.pem\"
token_file = \"/etc/vk-registry/token\"

[[upstream]]
prefix = \"docker.io\"
url = \"https://registry-1.docker.io\"
username = \"ci\"
password_file = \"/etc/vk-registry/upstream-password\"
ca_file = \"/etc/vk-registry/upstream-ca.pem\"
";

/// The accounts model: people sign in through the identity provider, machines use
/// scoped API keys (`vk-registry accounts`). Also printed verbatim and parsed.
const EXAMPLE_ACCOUNTS: &str = "\
addr = \"0.0.0.0:5000\"
root = \"/srv/vk-registry\"
tls_cert = \"/etc/vk-registry/fullchain.pem\"
tls_key = \"/etc/vk-registry/privkey.pem\"
mode = \"accounts\"
accounts_db = \"/srv/vk-registry/accounts/accounts.db\"

[oidc]
issuer = \"https://id.example.com\"
client_id = \"vk-registry\"
client_secret_file = \"/etc/vk-registry/oidc-secret\"
public_url = \"https://registry.example.com\"
";

/// The `--config` reference, as `serve --help`'s trailing section.
///
/// Built rather than written out so [`KEYS`] stays the only place a key is named, behind
/// a `LazyLock` so the rendered text can be handed to `clap` as a `&'static str`; the cost
/// is one small `String` per process. The examples go in unindented so they can be pasted
/// straight into a file, with lines short enough that `clap`'s wrapping leaves them alone.
pub fn config_file_help() -> &'static str {
    static HELP: LazyLock<String> = LazyLock::new(render);
    &HELP
}

fn render() -> String {
    let mut out = String::from(
        "Config file (--config), TOML. Every top-level key is optional — with no config \
         file at all, `serve` listens on 127.0.0.1:5000, serves the shared store over \
         plain HTTP, authenticates nobody, and relays nothing. The keys inside [oidc] \
         are all required once that table is written; an [[upstream]] needs only url.\n",
    );
    // One column across all three tables, so the reference reads as one list rather than
    // three differently-indented ones. `fmt::Write` into a `String` cannot fail, which is
    // why every `write!` below discards its result.
    let width = KEYS.iter().map(|k| k.name.len()).max().unwrap_or(0);
    for (table, heading) in [
        (Table::Top, "Top-level keys:"),
        (
            Table::Oidc,
            "[oidc] — the login provider, required in accounts mode:",
        ),
        (
            Table::Upstream,
            "[[upstream]] — repeat one table per upstream registry:",
        ),
        (
            Table::Hub,
            "[hub] — what a vk-hub managing this registry may do:",
        ),
        (
            Table::GcPrefix,
            "[[gc.prefix]] — a retention window of its own under a prefix:",
        ),
        (
            Table::Flat,
            "[[flat]] — a cache directory kept in a flat store, such as sccache's:",
        ),
        (
            Table::Artifacts,
            "[artifacts] — the store of the files pipelines share and publish:",
        ),
        (
            Table::ArtifactsFold,
            "[artifacts.fold] — folding published files as they age:",
        ),
        (
            Table::PublishRoot,
            "[[publish.root]] — a publication root taking writes, and its policies:",
        ),
        (
            Table::Dist,
            "[dist] — the listener serving publication roots read-only:",
        ),
        (Table::DistHost, "[dist] hosts — each entry:"),
        (
            Table::DistAlias,
            "[[dist.alias]] — a published directory under another first segment:",
        ),
    ] {
        let _ = writeln!(out, "\n{heading}");
        for key in KEYS.iter().filter(|k| k.table == table) {
            // A multi-line `help` continues under the description column, not under the
            // key: the second line is the rest of a sentence, not another key.
            let mut lines = key.help.lines();
            let first = lines.next().unwrap_or("");
            let _ = writeln!(out, "  {:width$}  {first}", key.name);
            for cont in lines {
                let _ = writeln!(out, "  {:width$}  {cont}", "");
            }
        }
    }
    let _ = write!(
        out,
        "\nA shared-secret server that also relays:\n\n{EXAMPLE_SHARED}\
         \nOr with accounts and OIDC login instead of a shared secret \
         (mutually exclusive with token_file/username/password_file):\n\n{EXAMPLE_ACCOUNTS}"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::super::{
        FileArtifacts, FileConfig, FileDist, FileDistAlias, FileDistHost, FileFlat, FileFold,
        FileGcPrefix, FileHub, FileOidc, FilePublishRoot, FileUpstream,
    };
    use super::*;

    /// The field names a table will accept, taken from the parser itself: with
    /// `deny_unknown_fields`, `serde`'s error for an unknown key names every known one.
    /// Reading them out of the error rather than repeating them here is the point — a
    /// list repeated in the test would drift with the documentation, not against it.
    fn accepted(err: &str) -> Vec<String> {
        // Two fields read "expected `a` or `b`", more "expected one of `a`, `b`, …".
        let (_, list) = err
            .split_once("expected one of ")
            .or_else(|| err.split_once("expected "))
            .filter(|(_, list)| list.contains('`'))
            .unwrap_or_else(|| {
                panic!(
                    "no field list in the unknown-field error, so this test proves nothing: {err}"
                )
            });
        list.replace(" or ", ",")
            .split(',')
            .map(|f| f.trim().trim_matches('`').to_string())
            .filter(|f| !f.is_empty())
            .collect()
    }

    fn documented(table: Table) -> Vec<String> {
        KEYS.iter()
            .filter(|k| k.table == table)
            .map(|k| k.name.to_string())
            .collect()
    }

    /// Every key the config file accepts is documented, and every key documented is one
    /// it accepts — the second half is what catches a typo in the reference, which would
    /// otherwise send an operator to write a key the server refuses to start on.
    #[test]
    fn the_key_reference_matches_what_the_parser_accepts() {
        let top = toml::from_str::<FileConfig>("nope = 1\n").map(|_| ());
        let oidc = toml::from_str::<FileOidc>("nope = 1\n").map(|_| ());
        let upstream = toml::from_str::<FileUpstream>("nope = 1\n").map(|_| ());
        let hub = toml::from_str::<FileHub>("nope = 1\n").map(|_| ());
        let gc_prefix = toml::from_str::<FileGcPrefix>("nope = 1\n").map(|_| ());
        let flat = toml::from_str::<FileFlat>("nope = 1\n").map(|_| ());
        let artifacts = toml::from_str::<FileArtifacts>("nope = 1\n").map(|_| ());
        let fold = toml::from_str::<FileFold>("nope = 1\n").map(|_| ());
        let publish_root = toml::from_str::<FilePublishRoot>("nope = 1\n").map(|_| ());
        let dist = toml::from_str::<FileDist>("nope = 1\n").map(|_| ());
        let dist_host = toml::from_str::<FileDistHost>("nope = 1\n").map(|_| ());
        let dist_alias = toml::from_str::<FileDistAlias>("nope = 1\n").map(|_| ());
        for (table, err) in [
            (Table::Top, top.unwrap_err()),
            (Table::Oidc, oidc.unwrap_err()),
            (Table::Upstream, upstream.unwrap_err()),
            (Table::Hub, hub.unwrap_err()),
            (Table::GcPrefix, gc_prefix.unwrap_err()),
            (Table::Flat, flat.unwrap_err()),
            (Table::Artifacts, artifacts.unwrap_err()),
            (Table::ArtifactsFold, fold.unwrap_err()),
            (Table::PublishRoot, publish_root.unwrap_err()),
            (Table::Dist, dist.unwrap_err()),
            (Table::DistHost, dist_host.unwrap_err()),
            (Table::DistAlias, dist_alias.unwrap_err()),
        ] {
            let mut accepted = accepted(&err.to_string());
            let mut documented = documented(table);
            assert!(!accepted.is_empty(), "{err}");
            accepted.sort();
            documented.sort();
            assert_eq!(documented, accepted, "in {err}");
        }
    }

    /// Every `help` continuation line is indented by `render` alone, so a key that carries
    /// its own indentation inside the string prints further right than all the others. The
    /// `\n\` form is what strips it; this is what catches forgetting it.
    #[test]
    fn no_key_carries_its_own_indentation() {
        for key in KEYS {
            for line in key.help.lines() {
                assert!(
                    !line.starts_with(' '),
                    "{}: {line:?} — continue the string with `\\n\\`, not literal spaces",
                    key.name
                );
            }
        }
    }

    /// The examples are configs, not prose: they parse, and they parse as the tables they
    /// claim to be. A `serve --help` example an operator cannot paste is worse than none.
    #[test]
    fn both_examples_parse_and_are_printed_verbatim() {
        for example in [EXAMPLE_SHARED, EXAMPLE_ACCOUNTS] {
            toml::from_str::<FileConfig>(example)
                .unwrap_or_else(|e| panic!("example does not parse: {e}\n{example}"));
            // Printed unindented and unwrapped, so what parsed above is what is shown.
            assert!(config_file_help().contains(example), "{example}");
        }
    }

    /// Both examples have to be configs the server would actually start on, not just TOML
    /// it can parse: the auth keys' mutual exclusions are `load`'s check, and refusing
    /// credentials in cleartext is `into_state`'s. An example that trips either is an
    /// example nobody can use.
    #[test]
    fn both_examples_are_configs_the_server_would_start_on() {
        let dir = std::env::temp_dir().join(format!("vk-reg-help-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, example) in [
            ("shared.toml", EXAMPLE_SHARED),
            ("accounts.toml", EXAMPLE_ACCOUNTS),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, example).unwrap();
            let cfg = super::super::ServerConfig::load(&path, None, None)
                .unwrap_or_else(|e| panic!("{name} does not load: {e:#}"));
            // Checked without a store or a socket: an example that binds a routable
            // address with credentials in play and no TLS is one the server refuses,
            // whatever the parser makes of it.
            cfg.check_no_cleartext_creds()
                .unwrap_or_else(|e| panic!("{name} would not start: {e:#}"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
