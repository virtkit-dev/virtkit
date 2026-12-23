//! `vk-registry` — the standalone central OCI-distribution daemon.
//!
//! One server, shared by every CI runner, backing a content-addressed + CDC-dedup
//! store: runners (and the `task` build cache) push a built image/bundle once and
//! everyone else pulls it. It also fronts upstream registries as a pull-through
//! cache and coordinates build-once via a lock API. See `DESIGN.md`.
//!
//! This binary is the serving front end; the store and its helpers live in the
//! `vk_registry` library, which `vk` also links for its in-process build cache.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use vk_registry::artifacts::folding::run::{Op, Params as FoldParams};
use vk_selfupdate::{Outcome, Tool};

/// The `accounts` subcommand's implementation. A module of this binary rather than
/// of the library: its whole contract is printing operator prose on stdout, which is no
/// part of the store API `vk-driver` links.
mod accounts_cli;

// Like vk-driver, use rsalloc on musl. This long-lived server makes many small allocations.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: rsalloc::RsAlloc = rsalloc::RsAlloc;

/// Central OCI-distribution server: build-once dedup, pull-through relay, build lock
#[derive(Parser)]
#[command(
    name = "vk-registry",
    version,
    after_help = "The `serve`/`install-service` --config file's keys are documented in \
                  `vk-registry serve --help`."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the registry over HTTP, backed by a content-addressed store
    ///
    /// With no upstreams configured it is a plain local OCI server; configure `[[upstream]]` in
    /// the config file to make it a pull-through mirror.
    ///
    /// Every config-file key is listed at the end of this help, with two examples.
    #[command(
        after_help = "Every --config key is listed by `vk-registry serve --help`.",
        after_long_help = vk_registry::config::config_file_help()
    )]
    Serve {
        /// Listen address [default: the `addr` in --config, else 127.0.0.1:5000]
        #[arg(long)]
        addr: Option<SocketAddr>,
        /// Store directory [default: the `root` in --config, else the shared virtkit store]
        ///
        /// The shared store at $XDG_CACHE_HOME/virtkit/registry is a cache. Set an explicit
        /// root for content that must survive cache cleanup. The shared store's server keeps
        /// its accounts and hub enrollment under $XDG_DATA_HOME/virtkit/registry-server.
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// TOML config file with `[[upstream]]` relay entries, addr/root, TLS and auth
        ///
        /// Its keys are documented below.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Write the unit that runs `serve`
    ///
    /// Installs and starts a `systemd --user` one, or with `--system` prints a machine-wide one
    /// for an admin to install. The `--user` unit runs as you, on a port you can bind, and
    /// comes back with your session (or without one, after `loginctl enable-linger`). The
    /// `--system` unit runs as an unprivileged account of its own, may write only the store
    /// (and the binary's directory, which a hub's update needs the account to own),
    /// and is allowed to bind a privileged port only when the port is one — it is printed, not
    /// installed, because creating that account and writing under /etc are the admin's step, so
    /// nothing here needs root.
    InstallService {
        /// Listen address to bake into the unit
        ///
        /// A --config file is where a unit's addr belongs, so the two cannot be combined.
        #[arg(long, default_value_t = vk_registry::DEFAULT_ADDR, conflicts_with = "config")]
        addr: SocketAddr,
        /// Store directory to bake into the unit [default: the shared virtkit store]
        ///
        /// The shared store is $XDG_CACHE_HOME/virtkit/registry, which a --system unit cannot
        /// use — that shape needs this flag, or a --config that sets `root`.
        #[arg(long, conflicts_with = "config", value_name = "DIR")]
        root: Option<PathBuf>,
        /// The `serve` config file the unit should read
        ///
        /// It carries addr/root/TLS/auth, so passing it together with --addr or --root is an
        /// error.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Print a hardened machine-wide unit on stdout rather than installing a --user one
        #[arg(long)]
        system: bool,
        /// The account a --system unit runs as; it has to exist and own the store
        #[arg(
            long,
            default_value = "vk-registry",
            requires = "system",
            value_name = "NAME"
        )]
        service_user: String,
    },
    /// Enroll this registry with a vk-hub, which then watches it and may steer it
    ///
    /// Generates the registry's key under <store>/hub/ and enrolls it with a single-use token
    /// from `vk-hub token create --kind registry`. Nothing about how the registry serves
    /// changes: its mode, database, keys and UI stay as they are, and it serves whether the hub
    /// is reachable or not. A running `serve` connects within a minute; after --replace, restart
    /// it. The hub may only do what the config's `[hub] allow` lists. `vk-registry leave` undoes
    /// it.
    Join {
        /// The hub's URL: https, or http to a hub on loopback
        hub: String,
        /// The token; prefer --token - (read on stdin) or --token-file
        #[arg(long, conflicts_with = "token_file")]
        token: Option<String>,
        /// A file holding the token
        #[arg(long, value_name = "FILE")]
        token_file: Option<PathBuf>,
        /// Verify the hub against this CA bundle alone, not the system's roots
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        /// Enroll again, as a new registry, though this one is enrolled
        #[arg(long)]
        replace: bool,
        /// Store directory [default: VK_REGISTRY_ROOT, then --config, then the shared store]
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// The `serve` config file to take the store root from
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Forget the hub this registry is enrolled with
    ///
    /// Deletes <store>/hub/. A running `serve` reports to the hub until it restarts; the hub
    /// keeps the registry, disconnected, until `vk-hub registries remove`.
    Leave {
        /// Store directory [default: VK_REGISTRY_ROOT, then --config, then the shared store]
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// The `serve` config file to take the store root from
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Report the store's usage and content
    ///
    /// Stored bytes, space referenced by tags, uncompressed data in recorded completed
    /// stages, and each repository's tag count. Read-only — it creates no store.
    Status {
        /// Store directory [default: VK_REGISTRY_ROOT, then --config, then the shared store]
        ///
        /// The shared store is $XDG_CACHE_HOME/virtkit/registry — where `vk` keeps its own
        /// build cache unless `[build] cache_registry` sends it elsewhere.
        /// `VK_REGISTRY_ROOT` supplies this flag when it is not typed, and ranks where the
        /// flag does: an inherited one outranks the `root` in a --config typed by hand.
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// The `serve` config file to take the store root from
        ///
        /// Reporting then covers the store the server actually uses. `VK_REGISTRY_CONFIG`
        /// supplies this flag when it is not typed, and a file it names that cannot be read
        /// is an error rather than a quiet fall back to the default store.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Garbage-collect the store
    ///
    /// Drops tags idle past the retention window, then sweeps unreferenced blobs and stale
    /// uploads (both after a grace window). A tag whose manifest is annotated
    /// `org.virtkit.retention=keep` is not dropped for age, except under a `[[gc.prefix]]`
    /// window, and one annotated
    /// `org.virtkit.expires=<unix seconds>` is dropped once that time passes, used or not.
    /// In a `build-cache` repository, `vk` cache tags of an older cache generation go after
    /// 3 idle days when that is shorter.
    Gc {
        /// Store directory [default: VK_REGISTRY_ROOT, then --config, then the shared store]
        ///
        /// The shared store is $XDG_CACHE_HOME/virtkit/registry — where `vk` keeps its own
        /// build cache unless `[build] cache_registry` sends it elsewhere.
        /// `VK_REGISTRY_ROOT` supplies this flag when it is not typed, and ranks where the
        /// flag does: an inherited one outranks the `root` in a --config typed by hand.
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// The `serve` config file to take the store root from
        ///
        /// The sweep then covers the store the server actually uses. `VK_REGISTRY_CONFIG`
        /// supplies this flag when it is not typed, and a file it names that cannot be read
        /// is an error rather than a quiet fall back to the default store.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Drop tags unused for more than this many days
        ///
        /// A tag whose manifest keeps or expires it (`org.virtkit.retention`,
        /// `org.virtkit.expires`) follows that instead.
        #[arg(long, default_value_t = 30, value_name = "DAYS")]
        retention_days: u64,
        /// Keep unreferenced blobs and stale uploads this many days past their last use
        ///
        /// The window protects in-flight multi-request pushes.
        #[arg(long, default_value_t = vk_registry::DEFAULT_GC_GRACE_DAYS, value_name = "DAYS")]
        grace_days: u64,
        /// Report what would be removed without removing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Shard a store's blob directories, offline and for good
    ///
    /// Moves each blob and membership marker of an unsharded store into the shard of its
    /// directory named by its digest's first hex digits, so a large store stays within the
    /// entries a directory holds. There is no way back: releases up to 0.141.x find no blob of
    /// a sharded store. Upgrade every vk-registry and vk using the store first, back it up,
    /// stop them all, then run this as the store's owner. To go back, restore the backup, or
    /// for a cache, remove it and let it fill again. A run cut short is finished by the next;
    /// until then the store does not open. vk's own local cache is left as it is: a new one is
    /// sharded already. With --repair, it puts back into its shard each blob and marker a
    /// sharded store holds outside it: gc refuses to sweep past such a blob, a repository
    /// delete past such a marker.
    #[command(group(clap::ArgGroup::new("store").required(true).args(["root", "config"])))]
    MigrateLayout {
        /// The store to change
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// The `serve` config file whose stores to change: its `root` and `[artifacts] root`
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Put back in place what a sharded store holds outside its shards
        #[arg(long)]
        repair: bool,
    },
    /// Import a directory of this host into a publication directory of the running registry
    ///
    /// Strictly additive: adds what the destination lacks and changes nothing that is
    /// there. The registry reads the source itself, beneath a directory its `[artifacts]
    /// import_from` names, through `<artifacts root>/.import.sock`; run this as its service
    /// account or root. Every path's outcome goes to --report, one JSON object a line; those
    /// that leave something unserved are printed too. Exit: 0 complete; 3 incomplete (the
    /// report says what); 1 failed or refused; 2 usage; 4 not now or interrupted (busy,
    /// starting, read-only, handing over, cancelled, connection lost): run it again.
    #[command(group(clap::ArgGroup::new("at").required(true).args(["config", "socket"])))]
    ArtifactImport {
        /// The `serve` config file of the registry: its socket is in its artifact root
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// The import socket itself
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// Say whether an import runs, and with what parameters
        #[arg(long, conflicts_with_all = ["source", "to", "plan"])]
        status: bool,
        /// The directory to import: absolute, at or below an `import_from` directory
        #[arg(long, value_name = "DIR", required_unless_present = "status")]
        source: Option<PathBuf>,
        /// Where its content goes: `<root>:<top>/[<path>/]`
        #[arg(long, value_name = "DEST", required_unless_present = "status")]
        to: Option<String>,
        /// Leave out paths of the top, from its root, matching this glob; repeatable
        #[arg(long, value_name = "GLOB")]
        exclude: Vec<String>,
        /// Leave younger files for a later run: `90s`, `30m`, `12h`, `1d`
        #[arg(long, value_name = "DURATION", value_parser = parse_age)]
        min_age: Option<u64>,
        /// Bring what only its owner may read too
        #[arg(long)]
        include_private: bool,
        /// Read a file the registry holds at the same size, and tell same from other bytes
        #[arg(long, conflicts_with = "plan")]
        compare: bool,
        /// Do not check the checksum lines naming a path matching this glob; repeatable
        #[arg(long, value_name = "GLOB")]
        accept_mismatch: Vec<String>,
        /// Check no checksum file
        #[arg(long)]
        no_verify: bool,
        /// JSON lines naming the job that built each file (docs/artifact-import.md)
        #[arg(long, value_name = "FILE", requires = "gitlab")]
        identity: Option<PathBuf>,
        /// The enrollment ID of the GitLab instance the identity's jobs ran on
        #[arg(long, value_name = "ID", requires = "identity")]
        gitlab: Option<String>,
        /// Files read and stored at once [default: 4, at most 16]
        #[arg(long, value_name = "N")]
        jobs: Option<usize>,
        /// Classify only: read no file body, write nothing
        #[arg(long)]
        plan: bool,
        /// Write every path's outcome here; the file must not exist
        #[arg(long, value_name = "FILE")]
        report: Option<PathBuf>,
    },
    /// Store published files decompressed, so that their versions share content
    ///
    /// Works on ZIP and gzip files over 1 MiB and up to 256 MiB. Readers still get exactly the same
    /// file. A gc then frees the space, once its grace period has passed. A file is left as it is
    /// if folding it would save too little. The running registry does the work. If no registry
    /// runs, this command does the work itself. If the command is interrupted, run it again.
    ///
    /// The disk needs free space for the decompressed content of one file, plus 1 GiB.
    ///
    /// vk-registry 0.143 and older cannot read folded files: run `unfold --all` before you install
    /// an older release.
    ///
    /// Exit status: 0 complete; 1 failed; 2 wrong usage; 3 some files failed, or the store or the
    /// disk is full; 4 not possible now, run the command again.
    Fold {
        #[command(flatten)]
        what: FoldArgs,
        /// Say how much space folding would save, without changing anything
        #[arg(long)]
        dry_run: bool,
    },
    /// Store folded files again as they were before `fold`
    ///
    /// Before you install an older release, run `unfold --all` until it exits 0.
    ///
    /// The store needs free room for the full size of every file whose compressed form a gc has
    /// freed. The disk also needs free space for a temporary copy of one file, plus 1 GiB. A gc
    /// frees the decompressed form once its grace period has passed: until then, the store holds
    /// both forms. The exit statuses are the same as for `fold`.
    Unfold {
        #[command(flatten)]
        what: FoldArgs,
    },
    /// Replace this `vk-registry` with a GitHub release build
    ///
    /// Installs the latest release, or the VERSION given. Prints what it is about to install
    /// and asks before touching anything; the download is checked against the digest published
    /// beside it and must report its own version before it replaces the running binary. Needs
    /// write access to the directory `vk-registry` is installed in. A server already running
    /// keeps serving the build it started as, so restart its unit to pick this one up.
    /// `--check` only reports what is available, downloading nothing. Exit: 0 up to date,
    /// installed, or declined at the prompt; 1 a newer release is available (`--check`); 2 the
    /// update or check itself failed.
    Update {
        /// release to install, `0.33.0` or `v0.33.0` (default: the latest release)
        ///
        /// An older version downgrades, which `--check` does not report as an update available.
        version: Option<String>,
        /// skip the confirmation prompt (for unattended use)
        #[arg(short = 'y', long, conflicts_with = "check")]
        yes: bool,
        /// report whether a newer release is available and exit
        ///
        /// Downloads nothing, installs nothing (exit 1 when a newer release exists).
        #[arg(long)]
        check: bool,
    },
    /// Manage users and API keys in `mode = "accounts"` (see DESIGN.md)
    ///
    /// Works with the registry running — through its local admin socket — and with it
    /// stopped, by opening the accounts db directly; only one process can hold that file
    /// at a time. Either way there is no HTTP route for any of this, by design: an
    /// operator on the machine holding the accounts is the trust level it assumes.
    Accounts {
        #[command(flatten)]
        store: StoreArgs,
        #[command(subcommand)]
        cmd: AccountsCmd,
    },
    /// Make a maintenance key for the `[artifacts]` store
    ///
    /// Prints the key on stdout and, on stderr, its hash line: add that line to the file
    /// `[artifacts] maintenance_keys` names and restart `serve`. To retire the key, remove its
    /// line and restart `serve`. The registry keeps only the key's sha256. A key reads every
    /// publication directory, removes anything in one and revokes files, and is meant for the
    /// scripts that prune them.
    MaintenanceKey {
        /// Name the registry logs the key's uses under
        #[arg(default_value = "")]
        name: String,
    },
    /// Make a distribution key reading publication roots on the `[dist]` listener
    ///
    /// Prints the key on stdout and, on stderr, its line for the file `[dist] keys` names:
    /// append it there. The registry reads that file again every few seconds, so adding or
    /// removing a line takes effect without a restart. The registry keeps only the key's
    /// sha256. A reader presents the key as a bearer token or as the password of basic
    /// authentication, the user ignored.
    DistKey {
        /// Name the key is listed under
        name: String,
        /// A publication root the key reads; repeat for several
        #[arg(
            long = "root",
            required_unless_present = "all_roots",
            conflicts_with = "all_roots"
        )]
        roots: Vec<String>,
        /// Read every publication root, those configured later included
        #[arg(long)]
        all_roots: bool,
    },
    /// Rebuild part of a file from its fold. The registry runs this command itself
    #[command(name = vk_registry::artifacts::rebuild::worker::SUBCOMMAND, hide = true)]
    RebuildSpan,
    /// Take a file apart to fold it. The registry runs this command itself
    #[command(name = vk_registry::artifacts::rebuild::decompose::SUBCOMMAND, hide = true)]
    DecomposeFile,
}

/// The arguments that `fold` and `unfold` share.
#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("at").required(true).args(["config", "socket"])))]
struct FoldArgs {
    /// The `serve` config file of the registry
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// The socket `.fold.sock` of a running registry, in the registry's artifact root
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Work on every published file or, for `unfold`, on every folded file
    #[arg(long, conflicts_with = "targets")]
    all: bool,
    /// Print one JSON object per line
    #[arg(long)]
    json: bool,
    /// A published file, or a directory for all the files below it: `<root>:<top>/[<path>]`
    #[arg(value_name = "TARGET", required_unless_present = "all")]
    targets: Vec<String>,
}

/// Which accounts a subcommand works on, and how it reaches them. The db is an explicit
/// `--accounts-db`, else the `serve` config's (`--config`), else
/// `<root>/accounts/accounts.db` under the resolved store root (for the default store, the
/// data dir's: see `cachehome::server_dir`); the running server holding
/// it is `--admin-socket`, else the config's `admin_socket` — or, when `--accounts-db` names
/// a db outright, neither — else the socket beside that db.
///
/// `--root`, `--config` and `--admin-socket` also read `VK_REGISTRY_ROOT` /
/// `VK_REGISTRY_CONFIG` / `VK_REGISTRY_ADMIN_SOCKET` ([`StoreArgs::resolved`]), each ranking
/// exactly where its own flag does — save that `--accounts-db` drops an inherited
/// `VK_REGISTRY_ADMIN_SOCKET`, the way it drops the config file's — under that flag typed on
/// the command line, over the config file. Which is unchanged *across* selectors, so an
/// inherited `VK_REGISTRY_ROOT`
/// still outranks the `root` in a `--config` typed by hand — the stderr line naming the
/// store each subcommand reached is what shows which won. `--accounts-db` has no variable
/// because it outranks every other selector: inherited, it would decide the db against both
/// a `--root` and a `--config` typed by hand.
///
/// Declared once on `accounts` and `global`, so every one of these flags is listed by
/// `vk-registry accounts --help` — where somebody looking for `--config` looks first — and
/// is accepted on either side of the subcommand name: ahead of it as a setting for the whole
/// command, after it as one for that subcommand. Given on both sides, the one after the
/// subcommand name wins.
#[derive(clap::Args)]
struct StoreArgs {
    /// Store directory [default: VK_REGISTRY_ROOT, then --config, then the shared store]
    ///
    /// `VK_REGISTRY_ROOT` supplies this flag when it is not typed.
    #[arg(long, global = true, value_name = "DIR")]
    root: Option<PathBuf>,
    /// The `serve` config file to take root/accounts_db/admin_socket from
    ///
    /// A registry is usually served from one config file for the life of the machine, so
    /// naming it on every subcommand is the wrong unit of work: set `VK_REGISTRY_CONFIG`
    /// once, in a login profile or /etc/environment, and every store-reading subcommand
    /// finds the same store the server did. It is the operator's CLI that reads it, not
    /// `serve` — a unit's `Environment=` would not reach an operator's shell anyway, and a
    /// server picking its store out of the environment is how one ends up serving the
    /// wrong one.
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    // `--accounts-db` refusing `--root`/`--config` only worked while every selector was
    // typed, so it wins quietly instead — the way --config wins over the default root.
    /// Accounts db [default: --config's accounts_db, else <root>/accounts/accounts.db]
    ///
    /// For the default root, the default is under $XDG_DATA_HOME/virtkit/registry-server.
    ///
    /// The one selector with no environment variable of its own: it outranks the others, so
    /// a path left in the environment would decide the db against a --config typed by hand.
    #[arg(long, global = true, value_name = "FILE")]
    accounts_db: Option<PathBuf>,
    /// Admin socket of the running server [default: admin.sock beside the accounts db]
    ///
    /// Where to reach a server that holds the db. Nothing listening there is not an
    /// error: the db is then opened directly. Naming one picks the *server*, so it is that
    /// server's accounts an operation lands in — check the server each subcommand reports.
    /// `VK_REGISTRY_ADMIN_SOCKET` sets it without the flag, and then the choice is not one
    /// the invocation made: that reported server is the only place it shows. Which is why
    /// an --accounts-db drops it — only the flag says that server was meant.
    #[arg(long, global = true, value_name = "FILE")]
    admin_socket: Option<PathBuf>,
}

/// A `VK_REGISTRY_*` value as a path, an empty one counting as unset.
///
/// Read here rather than through clap's `env`, which takes `VK_REGISTRY_ROOT=` as a value
/// and then refuses every `accounts` invocation for want of one — not even a `--root` typed
/// on the command line gets a look in. `Environment=VK_REGISTRY_CONFIG=` in a unit, or
/// `VK_REGISTRY_CONFIG="$UNSET"` in a profile, is how that happens by accident. Reading a
/// variable by hand is how `vk` takes `$VIRTKIT_CONFIG`; the emptiness filter is the
/// `XDG_CONFIG_HOME` handling in `lib.rs`.
///
/// Takes the value rather than the variable's name so the emptiness rule can be tested
/// without writing to the process environment.
fn env_path(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
    value.filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// `--root` and `--config` with `VK_REGISTRY_ROOT` / `VK_REGISTRY_CONFIG` filling in whichever of
/// the two was not typed. Returned in declaration order, `(root, config)`.
fn selectors_with_env(
    root: Option<PathBuf>,
    config: Option<PathBuf>,
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    (
        root.or_else(|| env_path(env("VK_REGISTRY_ROOT"))),
        config.or_else(|| env_path(env("VK_REGISTRY_CONFIG"))),
    )
}

/// The store `status` and `gc` work on: the flags above the config file above the shared default
/// ([`ServerConfig::root_of`](vk_registry::ServerConfig::root_of)), with the variables standing in
/// for a flag not typed.
fn store_root(
    root: Option<PathBuf>,
    config: Option<PathBuf>,
    env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf> {
    let (root, config) = selectors_with_env(root, config, env);
    vk_registry::ServerConfig::root_of(config.as_deref(), root)
}

impl StoreArgs {
    /// The flags as given, with `VK_REGISTRY_*` filling in the three that have a variable.
    fn resolved(self) -> Self {
        self.with_env(|name| std::env::var_os(name))
    }

    /// The fallback itself, taking the lookup so both the variable names and the precedence
    /// are testable without writing to the process environment. `--accounts-db` is not among
    /// them: it has no variable.
    fn with_env(self, env: impl Fn(&str) -> Option<std::ffi::OsString>) -> Self {
        let db_named = self.accounts_db.is_some();
        let (root, config) = selectors_with_env(self.root, self.config, &env);
        StoreArgs {
            root,
            config,
            accounts_db: self.accounts_db,
            // Dropped once `--accounts-db` names a db outright, the rule `socket_config`
            // applies to the config file's socket and for the same reason: that socket is a
            // server holding some other db, and inherited it is not even a choice this
            // invocation made. Only a typed `--admin-socket` says that is what was meant.
            admin_socket: self.admin_socket.or_else(|| {
                (!db_named)
                    .then(|| env_path(env("VK_REGISTRY_ADMIN_SOCKET")))
                    .flatten()
            }),
        }
    }

    /// The config file to take the admin socket from — none once `--accounts-db` names a db
    /// outright, because the file's own `admin_socket` is a server holding the file's db,
    /// not the one named here. An `--admin-socket` overrides both either way.
    fn socket_config(&self) -> Option<&Path> {
        if self.accounts_db.is_some() {
            None
        } else {
            self.config.as_deref()
        }
    }
}

#[derive(Subcommand)]
enum AccountsCmd {
    /// List every known user
    ListUsers,
    /// Grant a user admin (write access to every repo)
    GrantAdmin {
        /// The user's OIDC email claim
        email: String,
        /// Which provider's user, when one email matches more than one
        #[arg(long, value_name = "URL")]
        issuer: Option<String>,
    },
    /// Revoke a user's admin
    ///
    /// Sessions they already hold keep working until they expire on their own — a session's
    /// TTL is absolute. `accounts revoke-sessions` is what ends them.
    RevokeAdmin {
        /// The user's OIDC email claim
        email: String,
        /// Which provider's user, when one email matches more than one
        #[arg(long, value_name = "URL")]
        issuer: Option<String>,
    },
    /// Sign a user out of every session they have open
    ///
    /// The companion to `revoke-admin`: that leaves whatever their browser already holds
    /// working until it expires on its own. Through a running server this takes effect on
    /// the next request.
    RevokeSessions {
        /// The user's OIDC email claim
        email: String,
        /// Which provider's user, when one email matches more than one
        #[arg(long, value_name = "URL")]
        issuer: Option<String>,
    },
    /// List API keys — every key, or one user's
    ListKeys {
        /// Only this user's keys
        #[arg(long, value_name = "EMAIL")]
        owner_email: Option<String>,
        /// Which provider's user, when one email matches more than one
        ///
        /// Only means anything alongside --owner-email, and is refused without it: on its
        /// own it reads as a filter and would silently list every key instead.
        #[arg(long, value_name = "URL", requires = "owner_email")]
        issuer: Option<String>,
    },
    /// Revoke an API key by id (see `list-keys`)
    ///
    /// Reports failure for an id that is unknown *or* already revoked — it does not
    /// distinguish the two.
    RevokeKey {
        /// The key's id, as `list-keys` prints it
        id: String,
    },
    /// Create a scoped API key, printed once
    CreateKey {
        /// The key owner's email [default: a system key, owned by no one]
        ///
        /// CI usually wants a system key rather than one tied to a person who may
        /// leave or have their own admin status revoked later.
        #[arg(long, value_name = "EMAIL")]
        owner_email: Option<String>,
        /// Which provider's user, when one email matches more than one
        ///
        /// Only means anything alongside --owner-email, and is refused without it.
        #[arg(long, value_name = "URL", requires = "owner_email")]
        issuer: Option<String>,
        /// A short label for the key
        #[arg(long)]
        name: String,
        /// ACTION:repo_pattern, e.g. write:team-a/* — repeat for more than one
        #[arg(long = "scope", value_name = "ACTION:PATTERN", required = true)]
        scopes: Vec<String>,
        /// Expire the key after this many days [default: never]
        #[arg(long, value_name = "DAYS")]
        expires_days: Option<u64>,
    },
}

/// How a `StoreArgs` reaches the accounts: over the admin socket of a running server when
/// one answers there, else by opening the db itself. Also the label naming that store, for
/// the messages that report on it.
///
/// The socket first, because the alternative fails outright while a server is up: redb
/// holds the file exclusively. A socket nobody answers is the ordinary case (no server
/// running) and falls through silently; one that refuses *this* user does not — falling
/// through would only fail again on the db, with a worse explanation than the real one.
///
/// **Which accounts get touched is the socket's answer, not the store selector's.** Left to
/// default, the socket is derived from the resolved db, so the two agree by construction.
/// Named instead — `--admin-socket`, `VK_REGISTRY_ADMIN_SOCKET`, or `admin_socket` in the
/// config file, the last two only while no `--accounts-db` names a db — it is a choice of
/// *server*, and no handshake carries that server's own db
/// path back for comparison: if it holds a different one, that is the db the operation lands
/// in and `--root` picks only the fallback. Deliberate when it is the flag, merely inherited
/// when it is the variable — which is why every subcommand announces on stderr which server
/// or which db it reached, before doing anything to it.
fn open_accounts_ops(store: &StoreArgs) -> Result<(Box<dyn accounts_cli::AccountsOps>, String)> {
    let db_path = vk_registry::ServerConfig::accounts_db_of(
        store.config.as_deref(),
        store.root.clone(),
        store.accounts_db.clone(),
    )?;
    // Derived from the resolved db, so an `--accounts-db` is not honoured on one path and
    // dropped on the other — which is what `socket_config` is for. See the caveat above for
    // a socket named outright.
    let socket = vk_registry::ServerConfig::admin_socket_of(
        store.socket_config(),
        &db_path,
        store.admin_socket.clone(),
    )?;
    let mut probed = None;
    if let Some(path) = &socket {
        match vk_registry::admin::Client::connect(path) {
            Ok(client) => {
                let origin = format!("the running server at {}", path.display());
                // On stderr, and on both paths: stdout carries the listing and
                // `create-key`'s token, and an operator has to be able to see which server
                // a grant landed in — especially when a named socket, not the store
                // selector, is what chose it.
                eprintln!("vk-registry accounts: through {origin}");
                return Ok((Box::new(client), origin));
            }
            // Nothing is listening: no server, or one configured with `admin_socket =
            // false`. The db is then this process's to open.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                probed = Some(path.clone());
            }
            // Named, because this is the one the socket's `0600` and its peer-uid check
            // produce, and the fix is a different user rather than a different path.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(anyhow::Error::new(e).context(format!(
                    "connecting to the admin socket at {} — run as the user vk-registry \
                     runs as, or as root",
                    path.display()
                )));
            }
            // Anything else speaks for itself: a path too long for `sun_path`, a component
            // that is not a directory, a descriptor table that is full. Advising a uid
            // change for those would send an operator after the wrong thing.
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!(
                    "connecting to the admin socket at {}",
                    path.display()
                )));
            }
        }
    }
    // `probed` is `Some` for every socket that was dialled and did not answer, and every
    // other outcome returned above — so `None` here means there was no socket to dial.
    let db = open_accounts_db(&db_path).map_err(|e| match probed {
        // The db refused *and* nothing was listening: say where a server's socket was
        // looked for, since a server running without one is the case that lands here.
        Some(socket) => e.context(format!(
            "no admin socket answered at {}, so the db itself was tried",
            socket.display()
        )),
        // No socket resolved at all. `admin_socket_of` says `None` both for
        // `admin_socket = false` and for a config that is not accounts mode, and cannot
        // tell the caller which — so name both rather than advise removing a setting the
        // file may not contain.
        None => e.context(
            "no admin socket is configured for this store — `admin_socket = false`, or a \
             config that is not mode = \"accounts\" — so the db itself was tried",
        ),
    })?;
    let origin = format!("the accounts db at {}", db_path.display());
    eprintln!("vk-registry accounts: on {origin}");
    Ok((Box::new(db), origin))
}

/// The accounts db at `path` — the one a `StoreArgs` resolved to — opened only if it is
/// already there.
///
/// Never creates one: a mistyped `--root` would otherwise leave an empty db behind and
/// every subcommand would then report truthfully about the wrong file — "no users yet"
/// for a registry that has plenty. `serve` is what brings an accounts db into being.
fn open_accounts_db(path: &Path) -> Result<vk_registry::accounts::Db> {
    vk_registry::accounts::Db::open_existing(path)?.with_context(|| {
        format!(
            "no accounts db at {} — check --root/--config/--accounts-db (or \
             VK_REGISTRY_ROOT/VK_REGISTRY_CONFIG), or start the server once in \
             mode = \"accounts\" to create it",
            path.display()
        )
    })
}

/// This binary as `update` replaces it: the release asset `vk-registry` ships as, and
/// the version this build was made from.
const TOOL: Tool = Tool {
    name: "vk-registry",
    version: env!("CARGO_PKG_VERSION"),
};

vk_hub_proto::version_mark!("vk-registry");

/// Resolve an optional `--root` to a store directory, defaulting to the shared
/// virtkit store location.
fn resolve_root(root: Option<PathBuf>) -> Result<PathBuf> {
    root.map(Ok).unwrap_or_else(vk_registry::default_root)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // The registry runs `rebuild-span` and `decompose-file` as child processes with limited
    // resources. These commands do not start the async runtime, whose threads would use part of
    // these resources.
    match cli.cmd {
        Cmd::RebuildSpan => vk_registry::artifacts::rebuild::worker::serve(),
        Cmd::DecomposeFile => vk_registry::artifacts::rebuild::decompose::serve(),
        _ => start(cli),
    }
}

#[tokio::main]
async fn start(cli: Cli) -> ExitCode {
    if vk_tls::install_default().is_err() {
        eprintln!("vk-registry: warning: using the previously installed TLS provider");
    }
    // `update` reads no store and owns its own exit codes, so it is handled before the
    // dispatch below rather than inside it.
    if let Cmd::Update {
        version,
        yes,
        check,
    } = &cli.cmd
    {
        return update(version.as_deref(), *yes, *check).await;
    }
    if let Cmd::ArtifactImport { .. } = &cli.cmd {
        return ExitCode::from(artifact_import(cli.cmd).await);
    }
    match cli.cmd {
        Cmd::Fold { what, dry_run } => {
            let op = if dry_run { Op::Plan } else { Op::Fold };
            return ExitCode::from(fold(what, op).await);
        }
        Cmd::Unfold { what } => return ExitCode::from(fold(what, Op::Unfold).await),
        _ => {}
    }
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e, 1),
    }
}

/// `--min-age`: seconds, or a number of `s`, `m`, `h` or `d`.
fn parse_age(s: &str) -> Result<u64, String> {
    let (n, unit) = match s.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&s[..i], c),
        _ => (s, 's'),
    };
    let unit = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return Err(format!("{s:?}: a duration such as 90s, 30m, 12h or 1d")),
    };
    n.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .ok_or_else(|| format!("{s:?}: a duration such as 90s, 30m, 12h or 1d"))
}

/// Run `vk-registry fold` or `unfold`. Returns the exit status.
async fn fold(what: FoldArgs, op: Op) -> u8 {
    use vk_registry::fold_socket::{At, check, command};
    let at = match (what.socket, what.config) {
        (Some(socket), _) => At::Socket(socket),
        (None, Some(config)) => At::Config(config),
        (None, None) => return vk_registry::import_socket::exit::USAGE,
    };
    let params = FoldParams {
        op,
        targets: what.targets,
        all: what.all,
    };
    if let Err(e) = check(&params) {
        eprintln!("vk-registry: {e:#}");
        return vk_registry::import_socket::exit::USAGE;
    }
    command(at, params, what.json).await
}

/// `vk-registry artifact-import`, to its exit status.
async fn artifact_import(cmd: Cmd) -> u8 {
    use vk_registry::import_socket::{self, Params, Wire, exit};
    let Cmd::ArtifactImport {
        config,
        socket,
        status,
        source,
        to,
        exclude,
        min_age,
        include_private,
        compare,
        accept_mismatch,
        no_verify,
        identity,
        gitlab,
        jobs,
        plan,
        report,
    } = cmd
    else {
        return exit::USAGE;
    };
    let failed = |e: anyhow::Error| {
        eprintln!("vk-registry: artifact-import: {e:#}");
        exit::FAILED
    };
    let socket = match (socket, config) {
        (Some(s), _) => s,
        (None, Some(c)) => match vk_registry::ServerConfig::file_view(&c) {
            Ok(v) => match v.artifacts {
                Some(root) => import_socket::socket_path(&root),
                None => return failed(anyhow::anyhow!("{} has no [artifacts] store", c.display())),
            },
            Err(e) => return failed(e),
        },
        (None, None) => return exit::USAGE,
    };
    let wire = if status {
        Wire {
            v: import_socket::PROTOCOL_VERSION,
            op: "status".into(),
            params: None,
        }
    } else {
        let identity = match identity {
            Some(p) => match std::fs::read_to_string(&p) {
                Ok(m) => Some(m),
                Err(e) => return failed(anyhow::Error::new(e).context(p.display().to_string())),
            },
            None => None,
        };
        Wire {
            v: import_socket::PROTOCOL_VERSION,
            op: if plan { "plan" } else { "import" }.into(),
            params: Some(Params {
                source: source.unwrap_or_default(),
                to: to.unwrap_or_default(),
                exclude,
                min_age: min_age.unwrap_or(0),
                include_private,
                compare,
                accept_mismatch,
                no_verify,
                identity,
                gitlab,
                jobs,
            }),
        }
    };
    let report = match report.map(|p| import_socket::create_report(&p)).transpose() {
        Ok(r) => r,
        Err(e) => return failed(e),
    };
    import_socket::request(&socket, &wire, report).await
}

fn fail(e: &anyhow::Error, code: u8) -> ExitCode {
    eprintln!("vk-registry: {e:#}");
    ExitCode::from(code)
}

async fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Serve { addr, root, config } => {
            let cfg = match config {
                Some(path) => vk_registry::ServerConfig::load(&path, addr, root)?,
                // A proxy can expose even the default loopback listener to remote readers.
                None => vk_registry::ServerConfig::served(
                    addr.unwrap_or(vk_registry::DEFAULT_ADDR),
                    resolve_root(root)?,
                ),
            };
            let Err(e) = vk_registry::serve_config(cfg).await else {
                return Ok(());
            };
            // At once: leaving the runtime waits for whatever still runs on its threads, a
            // collection or a transfer cut included.
            eprintln!("vk-registry: {e:#}");
            std::process::exit(1);
        }
        Cmd::InstallService {
            addr,
            root,
            config,
            system,
            service_user,
        } => {
            let facts = vk_registry::UnitFacts::resolve(config.as_deref(), addr, root)?;
            if !system {
                return vk_registry::install_service(&facts);
            }
            // The unit goes to stdout so it can be piped or reviewed; what to do with it
            // goes to stderr, so a pipe carries only the unit.
            let exe = std::env::current_exe().context("locating the vk-registry binary")?;
            print!("{}", vk_registry::system_unit(&facts, &service_user, &exe)?);
            let unit = vk_registry::SERVICE_UNIT;
            // `install -d` rather than `chown -R`: on a fresh host there is nothing to own
            // yet, and `ReadWritePaths=` on a path that does not exist fails the unit's
            // namespace setup rather than reporting a missing directory. No `--shell`, since
            // `nologin` is at a different place on each distribution and `--system` accounts
            // get a non-login one anyway.
            let store = facts.named_store().unwrap_or(Path::new("")).display();
            eprintln!("vk-registry: the account it runs as has to exist and own the stores:");
            eprintln!("\n    sudo useradd --system --no-create-home {service_user}");
            eprintln!("    sudo install -d -o {service_user} -m 0750 {store}");
            if let Some(artifacts) = facts.artifact_store() {
                eprintln!(
                    "    sudo install -d -o {service_user} -m 0750 {}",
                    artifacts.display()
                );
            }
            eprintln!("\nvk-registry: then install the unit above as root:");
            eprintln!(
                "\n    vk-registry install-service --system{} | \\",
                match &config {
                    Some(c) => format!(" --config {}", c.display()),
                    None => format!(" --root {store}"),
                }
            );
            eprintln!("      sudo tee /etc/systemd/system/{unit}");
            eprintln!("    sudo systemctl daemon-reload && sudo systemctl enable --now {unit}");
            eprintln!(
                "\nvk-registry: for a hub to update it, {service_user} has to own the binary's \
                 directory, {}",
                exe.parent().unwrap_or(Path::new("")).display()
            );
            Ok(())
        }
        // Both resolve their store through `store_root`, which is where the order is: it
        // reaches the one the server uses, and it is `accounts`' order too, so an operator
        // who exported a `VK_REGISTRY_*` once does not have to know which subcommand this is.
        Cmd::Join {
            hub,
            token,
            token_file,
            ca,
            replace,
            root,
            config,
        } => {
            let root = store_root(root, config, |name| std::env::var_os(name))?;
            let token = match (token, token_file) {
                (Some(t), _) if t == "-" => vk_peer::net::TokenSource::Stdin,
                (Some(t), _) => vk_peer::net::TokenSource::Literal(t),
                (None, Some(f)) => vk_peer::net::TokenSource::File(f),
                (None, None) => {
                    anyhow::bail!("pass the token: --token - to read it on stdin, or --token-file")
                }
            };
            let joined =
                vk_registry::hub::join(&root, &hub, &token, ca.as_deref(), replace).await?;
            println!("{}", joined.registry_id);
            eprintln!("vk-registry: {}", enrolled(&joined, &root));
            Ok(())
        }
        Cmd::Leave { root, config } => {
            let root = store_root(root, config, |name| std::env::var_os(name))?;
            if vk_registry::hub::leave(&root)? {
                eprintln!(
                    "vk-registry: left the hub; restart `serve` to stop reporting to it, and \
                     `vk-hub registries remove` the registry there"
                );
            } else {
                eprintln!("vk-registry: {} is not enrolled with a hub", root.display());
            }
            Ok(())
        }
        Cmd::MigrateLayout {
            root,
            config,
            repair,
        } => {
            // Only the store typed: one a variable names as well may be another.
            for var in ["VK_REGISTRY_ROOT", "VK_REGISTRY_CONFIG"] {
                if std::env::var_os(var).is_some() {
                    anyhow::bail!("{var} is set: unset it, so the store changed is the one typed");
                }
            }
            use vk_registry::migrate::Root;
            let roots = match (root, config) {
                (Some(root), _) => vec![Root::alone(root)],
                // The artifact store with its registry's image store, whose update state is its.
                (None, Some(config)) => {
                    let store = vk_registry::ServerConfig::gc_store_of(Some(&config), None)?;
                    let artifacts = store.artifacts.map(|path| Root {
                        path,
                        registry: Some(store.root.clone()),
                    });
                    std::iter::once(Root::alone(store.root))
                        .chain(artifacts)
                        .collect()
                }
                (None, None) => unreachable!("clap requires one"),
            };
            // Where vk's own cache is not to be told, the store may be it.
            let builtin = vk_registry::located_default_root()
                .context("locating vk's own local cache, which this refuses")?;
            let sel = vk_registry::migrate::Selected {
                roots: &roots,
                builtin: &builtin,
            };
            let changed = if repair {
                vk_registry::migrate::repair(&sel)?
            } else {
                vk_registry::migrate::migrate(&sel)?
            };
            for c in changed {
                match (c.already, repair) {
                    _ if c.kept => {
                        println!("{}: vk's own local cache, left as it is", c.root.display())
                    }
                    _ if c.unsharded => {
                        println!("{}: unsharded, nothing out of place", c.root.display())
                    }
                    (true, _) if c.files > 0 => println!(
                        "{}: sharded already, {} file(s) put back into their shards",
                        c.root.display(),
                        c.files
                    ),
                    (true, _) => println!("{}: sharded already", c.root.display()),
                    (false, false) => println!(
                        "{}: sharded, {} file(s) moved into their shards",
                        c.root.display(),
                        c.files
                    ),
                    (false, true) => println!(
                        "{}: {} file(s) put back into their shards",
                        c.root.display(),
                        c.files
                    ),
                }
            }
            Ok(())
        }
        Cmd::Status { root, config } => {
            let (root, config) = selectors_with_env(root, config, |name| std::env::var_os(name));
            let (root, flat, artifacts) =
                vk_registry::ServerConfig::status_store_of(config.as_deref(), root)?;
            vk_registry::status_with("vk-registry", root, flat, artifacts.as_deref())
        }
        Cmd::Gc {
            root,
            config,
            retention_days,
            grace_days,
            dry_run,
        } => {
            let (root, config) = selectors_with_env(root, config, |name| std::env::var_os(name));
            // Use serve's `[[flat]]` bindings and `[[gc.prefix]]` retention windows only
            // when the config supplies the root.
            let stores = vk_registry::ServerConfig::gc_store_of(config.as_deref(), root)?;
            if let (Some(config), unapplied @ 1..) = (&config, stores.unapplied) {
                eprintln!(
                    "vk-registry gc: note: the {unapplied} [[gc.prefix]] window(s) of {} are \
                     not applied: --root (or VK_REGISTRY_ROOT) names another store",
                    config.display()
                );
            }
            let days = |d: u64| Duration::from_secs(d * 86_400);
            let policy = (days(retention_days), days(grace_days), dry_run);
            vk_registry::gc_stores("vk-registry", stores, policy)
        }
        // These six are handled before this dispatch.
        Cmd::Update { .. } => unreachable!("update is handled in `start`"),
        Cmd::ArtifactImport { .. } => unreachable!("artifact-import is handled in `start`"),
        Cmd::Fold { .. } => unreachable!("fold is handled in `start`"),
        Cmd::Unfold { .. } => unreachable!("unfold is handled in `start`"),
        Cmd::RebuildSpan => unreachable!("rebuild-span is handled in `main`"),
        Cmd::DecomposeFile => unreachable!("decompose-file is handled in `main`"),
        Cmd::Accounts { store, cmd } => run_accounts(store, cmd),
        Cmd::MaintenanceKey { name } => {
            let (key, line) = vk_registry::artifacts::maintenance::new_key(&name)?;
            println!("{key}");
            eprintln!("vk-registry: add this line to the [artifacts] maintenance_keys file:");
            eprintln!("{line}");
            Ok(())
        }
        Cmd::DistKey {
            name,
            roots,
            all_roots,
        } => {
            let scope = (!all_roots).then_some(roots.as_slice());
            let (key, line) = vk_registry::artifacts::dist::keys::new_key(&name, scope)?;
            println!("{key}");
            eprintln!("vk-registry: add this line to the [dist] keys file:");
            eprintln!("{line}");
            Ok(())
        }
    }
}

/// What `join` tells of the store at `root`, enrolled as `joined`: when `serve` reports to its
/// hub.
fn enrolled(joined: &vk_registry::hub::Joined, root: &Path) -> String {
    let (id, root) = (&joined.registry_id, root.display());
    let serves = match joined.replaced {
        true => format!(
            "restart `serve` on {root}, which goes on under the previous enrollment until then"
        ),
        false => format!("`serve` on {root} reports to the hub within a minute"),
    };
    format!("enrolled as registry {id}; {serves}. The hub may do only what [hub] allow lists.")
}

fn run_accounts(store: StoreArgs, cmd: AccountsCmd) -> Result<()> {
    let store = store.resolved();
    match cmd {
        AccountsCmd::ListUsers => {
            let (ops, origin) = open_accounts_ops(&store)?;
            accounts_cli::list_users(ops.as_ref(), &origin)
        }
        AccountsCmd::GrantAdmin { email, issuer } => {
            let (ops, _) = open_accounts_ops(&store)?;
            accounts_cli::set_admin(ops.as_ref(), &email, issuer.as_deref(), true)
        }
        AccountsCmd::RevokeAdmin { email, issuer } => {
            let (ops, _) = open_accounts_ops(&store)?;
            accounts_cli::set_admin(ops.as_ref(), &email, issuer.as_deref(), false)
        }
        AccountsCmd::RevokeSessions { email, issuer } => {
            let (ops, _) = open_accounts_ops(&store)?;
            accounts_cli::revoke_sessions(ops.as_ref(), &email, issuer.as_deref())
        }
        AccountsCmd::ListKeys {
            owner_email,
            issuer,
        } => {
            let (ops, _) = open_accounts_ops(&store)?;
            accounts_cli::list_keys(ops.as_ref(), owner_email.as_deref(), issuer.as_deref())
        }
        AccountsCmd::RevokeKey { id } => {
            let (ops, _) = open_accounts_ops(&store)?;
            accounts_cli::revoke_key(ops.as_ref(), &id)
        }
        AccountsCmd::CreateKey {
            owner_email,
            issuer,
            name,
            scopes,
            expires_days,
        } => {
            // Parsed and validated before the db is touched, so a mistyped --scope or
            // --name is a usage error rather than something that surfaces after a lock is
            // taken. `validate_key_input` is the whole of what the store will check, so
            // nothing is left to fail late.
            let scopes = scopes
                .iter()
                .map(|s| accounts_cli::parse_scope(s))
                .collect::<Result<Vec<_>>>()?;
            vk_registry::accounts::validate_key_input(&name, &scopes)?;
            let (ops, _) = open_accounts_ops(&store)?;
            accounts_cli::create_key(
                ops.as_ref(),
                owner_email.as_deref(),
                issuer.as_deref(),
                &name,
                &scopes,
                expires_days,
            )
        }
    }
}

/// `vk-registry update`: install a release build over this binary, or report what is
/// available with `--check`. Errors exit 2 throughout, leaving 1 to mean `--check` found
/// a newer release — so a script can branch on "an update is available" without reading
/// it as failure.
async fn update(version: Option<&str>, yes: bool, check: bool) -> ExitCode {
    if check {
        return match TOOL.check(version).await {
            Ok(false) => ExitCode::SUCCESS,
            Ok(true) => ExitCode::from(1),
            Err(e) => fail(&e, 2),
        };
    }
    match TOOL.update(version, yes).await {
        Ok(Outcome::Installed) => {
            restart_hint();
            ExitCode::SUCCESS
        }
        // Up to date or declined: nothing was written, so there is nothing to restart.
        // Named rather than caught, so a fourth outcome has to be decided here too.
        Ok(Outcome::AlreadyCurrent | Outcome::Declined) => ExitCode::SUCCESS,
        Err(e) => fail(&e, 2),
    }
}

/// What the probe below can come back with: the unit is serving, nothing is, or systemd
/// could not be asked at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Serving {
    Unit,
    Nothing,
    Unknown,
}

/// `systemctl --user is-active`'s verdict: 0 the unit is serving, 3 it is stopped, 4 there
/// is no such unit — the last two are answers, and both mean there is nothing to restart.
/// Anything else is not an answer: no systemd to ask, no `systemctl` to ask it with, or a
/// probe killed before it replied.
fn serving(asked: std::io::Result<std::process::ExitStatus>) -> Serving {
    match asked.map(|s| s.code()) {
        Ok(Some(0)) => Serving::Unit,
        Ok(Some(3 | 4)) => Serving::Nothing,
        _ => Serving::Unknown,
    }
}

/// Name the restart a running server needs. The install is a rename, so a `serve` already
/// under way holds the inode it started from and goes on answering from the old build —
/// which is the point (an update never interrupts a pull), but leaves the operator with a
/// step to take.
fn restart_hint() {
    let unit = vk_registry::SERVICE_UNIT;
    // A probe, so systemctl's own diagnostics stay out of an update's output: asked without
    // a user bus to reach — under `sudo`, from cron, inside a container — it reports failing
    // to connect on stderr.
    let ask = |scope: &str| {
        serving(
            std::process::Command::new("systemctl")
                .args([scope, "is-active", "--quiet", unit])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
        )
    };
    // Both scopes, because both shapes exist: `install-service --system` installs the unit
    // machine-wide and the plain form installs it per-user, and the machine-wide one — the
    // server every runner depends on — is the one an update most has to name.
    let mut unanswered = false;
    for (scope, restart) in [
        ("--system", format!("sudo systemctl restart {unit}")),
        ("--user", format!("systemctl --user restart {unit}")),
    ] {
        match ask(scope) {
            // The unit runs the binary that installed it, which need not be the one just
            // replaced — so name the restart without promising it picks this build up.
            Serving::Unit => {
                println!(
                    "vk-registry: {unit} is still serving the build it started as — restart \
                     it if it runs this binary:"
                );
                println!("    {restart}");
                return;
            }
            Serving::Nothing => {}
            Serving::Unknown => unanswered = true,
        }
    }
    // Neither scope said a unit is serving, and at least one could not say anything at all —
    // a server may well be running where systemd could not be asked about it, so say what an
    // update needs without naming a unit that was never checked.
    if unanswered {
        println!(
            "vk-registry: a server already running keeps serving the previous build until it \
             is restarted"
        );
    }
}

#[cfg(test)]
mod tests {
    use vk_registry::accounts::EmailUpdate;

    use super::*;

    // `vk-registry update` CLI shape: the version is an optional positional (absent =
    // latest), `-y` is a flag rather than the version, and `--check` (which installs
    // nothing) cannot be combined with the flag that skips the install prompt.
    #[test]
    fn update_cli_takes_optional_version_and_yes() {
        let cli = Cli::try_parse_from(["vk-registry", "update"]).unwrap();
        let Cmd::Update {
            version,
            yes,
            check,
        } = cli.cmd
        else {
            panic!("expected Cmd::Update")
        };
        assert_eq!(version, None);
        assert!(!yes && !check);

        let cli = Cli::try_parse_from(["vk-registry", "update", "-y", "v0.33.0"]).unwrap();
        let Cmd::Update { version, yes, .. } = cli.cmd else {
            panic!("expected Cmd::Update")
        };
        assert_eq!(version.as_deref(), Some("v0.33.0"));
        assert!(yes);

        let cli = Cli::try_parse_from(["vk-registry", "update", "--check", "0.33.0"]).unwrap();
        let Cmd::Update { version, check, .. } = cli.cmd else {
            panic!("expected Cmd::Update")
        };
        assert_eq!(version.as_deref(), Some("0.33.0"));
        assert!(check);

        assert!(Cli::try_parse_from(["vk-registry", "update", "--check", "--yes"]).is_err());
    }

    // `install-service`'s two shapes: a config file replaces the flags it would otherwise
    // bake in, so asking for both is refused rather than one of them being dropped from a
    // unit that still claims to describe the other; and the account only a system unit has
    // cannot be named without asking for that shape.
    #[test]
    fn install_service_refuses_a_config_beside_the_flags_it_replaces() {
        let ok = |args: &[&str]| Cli::try_parse_from(args).is_ok();
        assert!(ok(&["vk-registry", "install-service"]));
        assert!(ok(&["vk-registry", "install-service", "--root", "/srv/s"]));
        assert!(ok(&[
            "vk-registry",
            "install-service",
            "--config",
            "/etc/r.toml"
        ]));
        assert!(ok(&[
            "vk-registry",
            "install-service",
            "--system",
            "--root",
            "/srv/s"
        ]));

        // a config file plus a flag it supersedes
        assert!(!ok(&[
            "vk-registry",
            "install-service",
            "--config",
            "/etc/r.toml",
            "--root",
            "/srv/s"
        ]));
        assert!(!ok(&[
            "vk-registry",
            "install-service",
            "--config",
            "/etc/r.toml",
            "--addr",
            "0.0.0.0:443"
        ]));
        // the service account is meaningless without --system, and a defaulted one does
        // not trip the requirement
        assert!(!ok(&[
            "vk-registry",
            "install-service",
            "--service-user",
            "svc"
        ]));
    }

    // The unit is named only for the one code that says it is serving. A probe that came
    // back with no answer at all must not be read as "nothing to restart": a server may be
    // running where systemd could not be asked about it.
    #[test]
    fn only_a_unit_that_answers_that_it_runs_is_named() {
        use std::os::unix::process::ExitStatusExt;
        // `from_raw` takes a wait status, where the exit code is the second byte.
        let exited = |code: i32| Ok(std::process::ExitStatus::from_raw(code << 8));
        assert_eq!(serving(exited(0)), Serving::Unit);
        // stopped, and no such unit: both answer that nothing is serving
        assert_eq!(serving(exited(3)), Serving::Nothing);
        assert_eq!(serving(exited(4)), Serving::Nothing);
        // no user bus to ask over, killed mid-probe, and no `systemctl` to run at all
        assert_eq!(serving(exited(1)), Serving::Unknown);
        assert_eq!(
            serving(Ok(std::process::ExitStatus::from_raw(libc::SIGKILL))),
            Serving::Unknown
        );
        assert_eq!(
            serving(Err(std::io::Error::from(std::io::ErrorKind::NotFound))),
            Serving::Unknown
        );
    }

    // The `accounts` subcommands' shape: a store selector on `accounts` itself, taken on
    // either side of the subcommand name, `--scope` required and repeatable, and
    // `--accounts-db` outranking the flags it replaces.
    #[test]
    fn accounts_store_flags_are_global_and_a_scope_is_required() {
        let parse = |args: &[&str]| Cli::try_parse_from(args);

        // Declared on `accounts`, so each parses ahead of the subcommand name — the
        // placement an operator reaches for once `accounts --help` is where they are listed
        // — as well as after it.
        type Pick = fn(&StoreArgs) -> Option<&PathBuf>;
        for (flag, value, pick) in [
            ("--root", "/srv/store", (|s| s.root.as_ref()) as Pick),
            ("--config", "/etc/reg.toml", |s| s.config.as_ref()),
            ("--accounts-db", "/srv/a.db", |s| s.accounts_db.as_ref()),
            ("--admin-socket", "/run/vkr/admin.sock", |s| {
                s.admin_socket.as_ref()
            }),
        ] {
            let cli = parse(&["vk-registry", "accounts", flag, value, "list-users"])
                .unwrap_or_else(|e| panic!("{flag} must parse ahead of the subcommand: {e}"));
            let Cmd::Accounts { store, .. } = cli.cmd else {
                panic!("expected accounts list-users")
            };
            assert_eq!(
                pick(&store).map(PathBuf::as_path),
                Some(Path::new(value)),
                "{flag} ahead of the subcommand name"
            );
        }

        // On both sides the one after the name wins. Worth pinning: clap settles it by
        // occurrence count, so nothing in the declaration says which way it goes.
        let cli = parse(&[
            "vk-registry",
            "accounts",
            "--root",
            "/srv/outer",
            "list-users",
            "--root",
            "/srv/inner",
        ])
        .expect("the same flag on both sides is an override, not a conflict");
        let Cmd::Accounts { store, .. } = cli.cmd else {
            panic!("expected accounts")
        };
        assert_eq!(store.root.as_deref(), Some(Path::new("/srv/inner")));

        // `global` reaches down from `accounts`, not up: the top level takes no store flag,
        // and `serve`'s own `--root` is still `serve`'s.
        assert!(
            parse(&[
                "vk-registry",
                "--root",
                "/srv/store",
                "accounts",
                "list-users"
            ])
            .is_err(),
            "a store flag ahead of `accounts` must not parse"
        );
        let cli = parse(&["vk-registry", "serve", "--root", "/srv/store"])
            .expect("serve keeps its own --root");
        let Cmd::Serve { root, .. } = cli.cmd else {
            panic!("expected serve")
        };
        assert_eq!(root.as_deref(), Some(Path::new("/srv/store")));

        let cli = parse(&[
            "vk-registry",
            "accounts",
            "grant-admin",
            "a@b.c",
            "--root",
            "/srv/store",
        ])
        .expect("grant-admin takes an email and a store");
        match cli.cmd {
            Cmd::Accounts {
                store,
                cmd: AccountsCmd::GrantAdmin { email, .. },
            } => {
                assert_eq!(email, "a@b.c");
                assert_eq!(store.root.as_deref(), Some(Path::new("/srv/store")));
            }
            _ => panic!("expected accounts grant-admin"),
        }

        // `--issuer` narrows `--owner-email`; on its own it would read as a filter and
        // silently list every key, so clap refuses the combination outright
        assert!(
            parse(&[
                "vk-registry",
                "accounts",
                "list-keys",
                "--issuer",
                "https://idp",
                "--root",
                "/srv/store",
            ])
            .is_err(),
            "--issuer without --owner-email must be a usage error"
        );
        assert!(
            parse(&[
                "vk-registry",
                "accounts",
                "list-keys",
                "--owner-email",
                "a@b.c",
                "--issuer",
                "https://idp",
                "--root",
                "/srv/store",
            ])
            .is_ok(),
            "together they are the disambiguating pair"
        );

        // --scope is required, and repeats
        assert!(
            parse(&[
                "vk-registry",
                "accounts",
                "create-key",
                "--owner-email",
                "a@b.c",
                "--name",
                "ci"
            ])
            .is_err(),
            "create-key without --scope must not parse"
        );
        let cli = parse(&[
            "vk-registry",
            "accounts",
            "create-key",
            "--owner-email",
            "a@b.c",
            "--name",
            "ci",
            "--scope",
            "read:*",
            "--scope",
            "write:team-a/*",
        ])
        .expect("--scope repeats");
        match cli.cmd {
            Cmd::Accounts {
                cmd: AccountsCmd::CreateKey { scopes, .. },
                ..
            } => assert_eq!(scopes, vec!["read:*", "write:team-a/*"]),
            _ => panic!("expected accounts create-key"),
        }

        // --issuer narrows an email, so it means nothing without one
        assert!(
            parse(&[
                "vk-registry",
                "accounts",
                "create-key",
                "--issuer",
                "https://idp",
                "--name",
                "ci",
                "--scope",
                "read:*"
            ])
            .is_err(),
            "--issuer without --owner-email must be refused, not ignored"
        );
        assert!(
            parse(&[
                "vk-registry",
                "accounts",
                "list-keys",
                "--issuer",
                "https://idp"
            ])
            .is_err(),
            "--issuer without --owner-email must be refused, not ignored"
        );
        // an ownerless key is what create-key mints with no --owner-email
        let cli = parse(&[
            "vk-registry",
            "accounts",
            "create-key",
            "--name",
            "system-ci",
            "--scope",
            "read:*",
        ])
        .expect("--owner-email is optional");
        match cli.cmd {
            Cmd::Accounts {
                cmd: AccountsCmd::CreateKey { owner_email, .. },
                ..
            } => assert_eq!(owner_email, None),
            _ => panic!("expected accounts create-key"),
        }

        // The db selector outranks the flags it supersedes rather than refusing them: a
        // `VK_REGISTRY_CONFIG` in the environment counts as a `--config`, so refusing would
        // make this flag unusable for anyone who set that up.
        let cli = parse(&[
            "vk-registry",
            "accounts",
            "list-users",
            "--accounts-db",
            "/srv/a.db",
            "--root",
            "/srv/store",
        ])
        .expect("--accounts-db beside --root is an override, not a conflict");
        let Cmd::Accounts { store, .. } = cli.cmd else {
            panic!("expected accounts")
        };
        assert_eq!(
            vk_registry::ServerConfig::accounts_db_of(
                store.config.as_deref(),
                store.root.clone(),
                store.accounts_db.clone(),
            )
            .unwrap(),
            PathBuf::from("/srv/a.db"),
            "the db named outright is the one used"
        );

        // `--admin-socket` names where a *running* server is reached, so unlike
        // `--accounts-db` it complements the store selector rather than replacing it: the
        // db is still what the fallback opens.
        let cli = parse(&[
            "vk-registry",
            "accounts",
            "list-users",
            "--root",
            "/srv/store",
            "--admin-socket",
            "/run/vkr/admin.sock",
        ])
        .expect("--admin-socket sits beside a store selector");
        match cli.cmd {
            Cmd::Accounts {
                store,
                cmd: AccountsCmd::ListUsers,
            } => {
                assert_eq!(store.root.as_deref(), Some(Path::new("/srv/store")));
                assert_eq!(
                    store.admin_socket.as_deref(),
                    Some(Path::new("/run/vkr/admin.sock"))
                );
            }
            _ => panic!("expected accounts list-users"),
        }
    }

    // The three selectors that read the environment, and the one that deliberately does
    // not. Pinned on the two pieces that carry the rule rather than through the process
    // environment: `std::env::set_var` is unsafe in edition 2024 and racy under a threaded
    // harness, and the emptiness rule is the half that an accident trips.
    #[test]
    fn store_flags_take_the_environment_below_the_command_line() {
        use std::ffi::OsString;

        // The three variables, and nothing else: a lookup of any other name is the wiring
        // going wrong, so it fails the test rather than returning `None` quietly.
        let env = |name: &str| match name {
            "VK_REGISTRY_ROOT" => Some(OsString::from("/srv/env")),
            "VK_REGISTRY_CONFIG" => Some(OsString::from("/etc/env.toml")),
            "VK_REGISTRY_ADMIN_SOCKET" => Some(OsString::from("/run/env.sock")),
            other => panic!("read an unexpected variable: {other}"),
        };

        // nothing typed: each of the three is filled in, and `--accounts-db` stays unset
        let store = store_unset().with_env(env);
        assert_eq!(store.root.as_deref(), Some(Path::new("/srv/env")));
        assert_eq!(store.config.as_deref(), Some(Path::new("/etc/env.toml")));
        assert_eq!(
            store.admin_socket.as_deref(),
            Some(Path::new("/run/env.sock"))
        );
        assert_eq!(store.accounts_db, None, "no variable names the db");

        // all three typed: the environment fills in nothing
        let store = StoreArgs {
            root: Some(PathBuf::from("/srv/typed")),
            config: Some(PathBuf::from("/etc/typed.toml")),
            accounts_db: None,
            admin_socket: Some(PathBuf::from("/run/typed.sock")),
        }
        .with_env(env);
        assert_eq!(store.root.as_deref(), Some(Path::new("/srv/typed")));
        assert_eq!(store.config.as_deref(), Some(Path::new("/etc/typed.toml")));
        assert_eq!(
            store.admin_socket.as_deref(),
            Some(Path::new("/run/typed.sock"))
        );

        // an empty value is unset: `Environment=VK_REGISTRY_CONFIG=` must not brick the CLI
        let store = store_unset().with_env(|_| Some(OsString::new()));
        assert_eq!(store.root, None);
        assert_eq!(store.config, None);
        assert_eq!(store.admin_socket, None);

        // a db named outright drops an *inherited* socket — that server holds some other db
        let store = StoreArgs {
            accounts_db: Some(PathBuf::from("/srv/a.db")),
            ..store_unset()
        }
        .with_env(env);
        assert_eq!(store.accounts_db.as_deref(), Some(Path::new("/srv/a.db")));
        assert_eq!(store.admin_socket, None);
        assert_eq!(store.root.as_deref(), Some(Path::new("/srv/env")));

        // but a typed one is what says that server was meant
        let store = StoreArgs {
            accounts_db: Some(PathBuf::from("/srv/a.db")),
            admin_socket: Some(PathBuf::from("/run/typed.sock")),
            ..store_unset()
        }
        .with_env(env);
        assert_eq!(
            store.admin_socket.as_deref(),
            Some(Path::new("/run/typed.sock"))
        );
    }

    // `status` and `gc` reach a store through the same two variables `accounts` does, but their
    // flags are their own, so the two paths can drift apart. Exercised through `store_root`, the
    // whole of what those two arms delegate to, because the flags are only half of it: what a
    // missed variable costs is not an error but the shared default, which on a host that also runs
    // `vk` is `vk`'s own store — a real one to report on and a real one to sweep.
    #[test]
    fn status_and_gc_take_the_environment_below_the_command_line() {
        use std::ffi::OsString;

        let dir = std::env::temp_dir().join(format!("vk-regcli-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("registry.toml");
        std::fs::write(&file, "root = \"/srv/file\"\n").unwrap();
        let file = file.to_str().unwrap();

        // The two variables these read, and nothing else — an admin socket is not theirs
        // to take, so reaching for one is the wiring going wrong. An empty value stands for
        // an unset variable, which is what `env_path` makes of it.
        let env = |root: &str, config: &str| {
            let (root, config) = (OsString::from(root), OsString::from(config));
            move |name: &str| match name {
                "VK_REGISTRY_ROOT" => Some(root.clone()),
                "VK_REGISTRY_CONFIG" => Some(config.clone()),
                other => panic!("read an unexpected variable: {other}"),
            }
        };
        let root_of = |root: Option<&str>, config: Option<&str>, env| {
            store_root(root.map(PathBuf::from), config.map(PathBuf::from), env)
        };

        // nothing typed: the variables stand in, and `VK_REGISTRY_ROOT` outranks the file
        // the other one names, exactly as a typed `--root` would
        assert_eq!(
            root_of(None, None, env("/srv/env", file)).unwrap(),
            Path::new("/srv/env")
        );
        // typed: the variable fills in nothing
        assert_eq!(
            root_of(Some("/srv/typed"), None, env("/srv/env", file)).unwrap(),
            Path::new("/srv/typed")
        );
        // only `VK_REGISTRY_CONFIG` exported: the store is the one that file names
        assert_eq!(
            root_of(None, None, env("", file)).unwrap(),
            Path::new("/srv/file")
        );
        // An inherited root retains the same precedence as an explicit `--root`.
        assert_eq!(
            root_of(None, Some(file), env("/srv/env", "")).unwrap(),
            Path::new("/srv/env")
        );
        // both empty is both unset, and nothing is left but the shared default
        assert_eq!(
            root_of(None, None, env("", "")).unwrap(),
            vk_registry::located_default_root().unwrap()
        );
        // a config file inherited from the environment still has to be readable: silently
        // falling back to the default store is the behaviour this replaced
        let absent = dir.join("absent.toml");
        assert!(root_of(None, None, env("", absent.to_str().unwrap())).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    // A db named outright is the whole selector: the config file's `admin_socket` names a
    // server holding the *file's* db, so dialling it would land the operation elsewhere.
    #[test]
    fn a_db_named_outright_does_not_take_the_configs_socket() {
        let store = StoreArgs {
            config: Some(PathBuf::from("/etc/reg.toml")),
            ..store_at(Path::new("/srv/store"))
        };
        assert_eq!(store.socket_config(), Some(Path::new("/etc/reg.toml")));

        let store = StoreArgs {
            accounts_db: Some(PathBuf::from("/srv/a.db")),
            ..store
        };
        assert_eq!(store.socket_config(), None);
    }

    /// `migrate-layout` changes exactly the store typed: by `--root` or `--config`, never
    /// both, never neither.
    #[test]
    fn migrate_layout_takes_one_store() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("vk-registry").chain(args.iter().copied()))
        };
        assert!(parse(&["migrate-layout"]).is_err());
        assert!(parse(&["migrate-layout", "--root", "/s", "--config", "/c"]).is_err());
        let Cmd::MigrateLayout { root, repair, .. } =
            parse(&["migrate-layout", "--root", "/s", "--repair"])
                .unwrap()
                .cmd
        else {
            panic!("expected Cmd::MigrateLayout")
        };
        assert_eq!((root.as_deref(), repair), (Some(Path::new("/s")), true));
        assert!(parse(&["migrate-layout", "--config", "/c"]).is_ok());
    }

    // The page an operator looking for `--config` lands on. Declaring the flags on
    // `accounts` is what puts them on it — `global` is what also carries them past the
    // subcommand name, which the placement test above is what pins.
    #[test]
    fn accounts_help_lists_the_store_flags() {
        let cmd = <Cli as clap::CommandFactory>::command();
        let accounts = cmd
            .find_subcommand("accounts")
            .expect("accounts must exist");
        for long in ["root", "config", "accounts-db", "admin-socket"] {
            assert!(
                accounts.get_arguments().any(|a| a.get_long() == Some(long)),
                "`accounts --help` must list --{long}"
            );
        }
    }

    // `status`/`gc` take the same `--config` `serve` does: the store to report on is the
    // one the server was configured with, and naming that file is how they are told.
    #[test]
    fn status_and_gc_take_the_serve_config() {
        use std::path::Path;

        let cli = Cli::try_parse_from(["vk-registry", "status", "--config", "/etc/reg.toml"])
            .expect("status must accept --config");
        let Cmd::Status { root, config } = cli.cmd else {
            panic!("expected Cmd::Status")
        };
        assert_eq!(root, None);
        assert_eq!(config.as_deref(), Some(Path::new("/etc/reg.toml")));

        let cli = Cli::try_parse_from(["vk-registry", "gc", "--config", "/etc/reg.toml"])
            .expect("gc must accept --config");
        let Cmd::Gc { root, config, .. } = cli.cmd else {
            panic!("expected Cmd::Gc")
        };
        assert_eq!(root, None);
        assert_eq!(config.as_deref(), Some(Path::new("/etc/reg.toml")));
    }

    // `--addr`'s `[default: …]` is prose, not clap's own line: with no clap default there
    // is nothing keeping it in step with the address `serve` really falls back to.
    #[test]
    fn serve_addr_help_names_the_built_in_default() {
        let cmd = <Cli as clap::CommandFactory>::command();
        let help = cmd
            .find_subcommand("serve")
            .expect("serve must exist")
            .get_arguments()
            .find(|a| a.get_long() == Some("addr"))
            .expect("serve must take --addr")
            .get_help()
            .expect("--addr must carry help")
            .to_string();
        assert!(
            help.contains(&vk_registry::DEFAULT_ADDR.to_string()),
            "{help}"
        );
    }

    // `-h` is a summary: a short line per command, per flag and per possible value, with
    // the detail in the doc comment's second paragraph (which clap shows as `--help`). A
    // one-paragraph doc comment is both, so it lands in `-h` in full — this is what
    // catches that. It also catches the opposite slip, an entry with no help at all.
    // Short is not the same as one rendered line: clap appends `[default: …]` and
    // `[possible values: …]`, and lays wide groups out on a second line regardless.
    // Mirrors `vk-driver`'s test of the same name.
    #[test]
    fn help_summaries_stay_short() {
        // The same budget as `vk`'s copy of this test: an 80-column terminal plus a
        // little slack (the longest entry here is 81).
        const LIMIT: usize = 84;

        // Every `-h` entry of `cmd` and, recursively, of its subcommands: the command's
        // own about, each argument's help, and each possible value's help.
        fn collect(path: &str, cmd: &clap::Command, out: &mut Vec<(String, Option<usize>)>) {
            out.push((format!("{path} about"), summary_len(cmd.get_about())));
            for arg in cmd.get_arguments() {
                let name = match arg.get_long() {
                    Some(long) => format!("--{long}"),
                    None => format!("<{}>", arg.get_id()),
                };
                out.push((format!("{path} {name}"), summary_len(arg.get_help())));
                // A bool flag carries synthetic true/false values clap never prints;
                // only an arg that takes a value gets a `[possible values: …]` line.
                let is_bool_flag = matches!(
                    arg.get_action(),
                    clap::ArgAction::SetTrue | clap::ArgAction::SetFalse
                );
                if !is_bool_flag {
                    for value in arg.get_possible_values() {
                        let what = format!("{path} {name}={}", value.get_name());
                        out.push((what, summary_len(value.get_help())));
                    }
                }
            }
            for sub in cmd.get_subcommands() {
                collect(&format!("{path} {}", sub.get_name()), sub, out);
            }
        }
        fn summary_len(text: Option<&clap::builder::StyledStr>) -> Option<usize> {
            Some(text?.to_string().chars().count())
        }

        let mut entries = Vec::new();
        collect(
            "vk-registry",
            &<Cli as clap::CommandFactory>::command(),
            &mut entries,
        );
        let bad: Vec<_> = entries
            .into_iter()
            .filter_map(|(what, len)| match len {
                Some(len) if len > LIMIT => Some(format!("{what}: {len} chars")),
                None => Some(format!("{what}: no help")),
                Some(_) => None,
            })
            .collect();
        assert!(
            bad.is_empty(),
            "help entries over {LIMIT} chars or missing:\n  {}",
            bad.join("\n  ")
        );
    }

    /// A `StoreArgs` with nothing given — what a bare `accounts` subcommand parses to.
    fn store_unset() -> StoreArgs {
        StoreArgs {
            root: None,
            config: None,
            accounts_db: None,
            admin_socket: None,
        }
    }

    /// A `StoreArgs` naming a store directory and nothing else — what every case below
    /// varies from.
    fn store_at(dir: &Path) -> StoreArgs {
        StoreArgs {
            root: Some(dir.to_path_buf()),
            config: None,
            accounts_db: None,
            admin_socket: None,
        }
    }

    /// The error of an `open_accounts_ops` that had to fail — the `Box<dyn AccountsOps>` in
    /// the `Ok` arm is not `Debug`, so `unwrap_err` cannot report it.
    fn err_of(r: Result<(Box<dyn accounts_cli::AccountsOps>, String)>) -> String {
        match r {
            Ok((_, origin)) => panic!("expected a failure, reached {origin}"),
            Err(e) => format!("{e:#}"),
        }
    }

    /// A store root with a real accounts db in it, at the path `StoreArgs` resolves.
    fn seeded_store(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("vk-registry-ops-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = vk_registry::config::default_accounts_db(&dir);
        // Opened and dropped: the file has to exist, and nothing may still hold it.
        drop(vk_registry::accounts::Db::open(&db).unwrap());
        dir
    }

    /// With no server running, the accounts are this process's to open — and the origin
    /// names the db, because a mistyped `--root` reports truthfully about the wrong file
    /// and the store named is what gives that away.
    #[test]
    fn ops_fall_back_to_the_db_when_nothing_answers() {
        let dir = seeded_store("fallback");
        let db_path = vk_registry::config::default_accounts_db(&dir);

        let (ops, origin) = open_accounts_ops(&store_at(&dir)).unwrap();
        assert_eq!(origin, format!("the accounts db at {}", db_path.display()));
        assert!(ops.list_users().unwrap().is_empty());
        drop(ops);

        // A socket file with nobody behind it — what a killed server leaves — is the same
        // case, not an error.
        let socket = vk_registry::config::default_admin_socket(&db_path);
        drop(vk_registry::admin::bind(&socket).unwrap());
        assert!(socket.exists(), "the file outlives the listener");
        let (ops, origin) = open_accounts_ops(&store_at(&dir)).unwrap();
        assert!(origin.contains("the accounts db at"), "{origin}");
        drop(ops);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With a server holding the db, the socket is what answers — the whole point, since
    /// the db cannot be opened at all while it is held.
    #[test]
    fn ops_reach_a_running_server_over_its_socket() {
        let dir = seeded_store("held");
        let db_path = vk_registry::config::default_accounts_db(&dir);
        let socket = vk_registry::config::default_admin_socket(&db_path);
        let db = std::sync::Arc::new(vk_registry::accounts::Db::open(&db_path).unwrap());
        db.upsert_user(
            "https://issuer",
            "sub-1",
            EmailUpdate::Set("a@example.com"),
            None,
        )
        .unwrap();
        let listener = vk_registry::admin::bind(&socket).unwrap();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(vk_registry::admin::serve_admin(
                listener,
                db,
                Default::default(),
                || None,
                || false,
            ));
        });

        let (ops, origin) = open_accounts_ops(&store_at(&dir)).unwrap();
        assert_eq!(
            origin,
            format!("the running server at {}", socket.display())
        );
        assert_eq!(ops.list_users().unwrap().len(), 1, "over the wire");
        drop(ops);

        // `--admin-socket` reaches the same one by name.
        let mut store = store_at(&dir);
        store.admin_socket = Some(socket.clone());
        let (ops, origin) = open_accounts_ops(&store).unwrap();
        assert_eq!(
            origin,
            format!("the running server at {}", socket.display())
        );
        drop(ops);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A socket that cannot be reached for a reason that is not "nobody is listening" is
    /// reported as itself, rather than as the uid advice that only fits `PermissionDenied`
    /// — a path over `sun_path` used to send an operator after `sudo`.
    #[test]
    fn a_socket_that_cannot_be_dialled_is_not_reported_as_a_uid_problem() {
        let dir = seeded_store("badsock");
        let mut store = store_at(&dir);
        store.admin_socket = Some(dir.join("s".repeat(200)));

        let err = err_of(open_accounts_ops(&store));
        assert!(err.contains("connecting to the admin socket at"), "{err}");
        assert!(!err.contains("as root"), "the wrong advice: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `serve` running on the enrollment replaced keeps to it: only a first one is taken up.
    #[test]
    fn a_replaced_enrollment_asks_for_a_restart() {
        for replaced in [false, true] {
            let joined = vk_registry::hub::Joined {
                registry_id: "1".repeat(32),
                replaced,
            };
            let said = enrolled(&joined, Path::new("/srv/registry"));
            assert_eq!(said.contains("restart `serve`"), replaced, "{said}");
            assert_eq!(said.contains("within a minute"), !replaced, "{said}");
        }
    }

    /// Neither path available: the error has to name both, since "stop the server" and
    /// "check --root" are opposite fixes and only the pair says which.
    #[test]
    fn a_missing_db_and_a_missing_socket_name_both() {
        let dir = std::env::temp_dir().join(format!("vk-registry-ops-none-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let err = err_of(open_accounts_ops(&store_at(&dir)));
        assert!(err.contains("no admin socket answered at"), "{err}");
        assert!(err.contains("no accounts db at"), "{err}");
    }

    /// A config that resolves no socket at all: the db is tried, and the failure says the
    /// socket was never in play without claiming which of the two reasons it was — the
    /// resolution cannot tell them apart, and advising the removal of a key the file does
    /// not contain would send an operator after nothing.
    #[test]
    fn no_socket_configured_is_said_without_guessing_why() {
        let dir = std::env::temp_dir().join(format!("vk-registry-ops-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, body: String| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p
        };
        let root = dir.join("store");
        for (name, body) in [
            (
                "off.toml",
                format!("mode = \"accounts\"\nadmin_socket = false\nroot = {root:?}\n"),
            ),
            // Not accounts mode, and saying nothing about the socket at all.
            (
                "shared.toml",
                format!("password_file = \"/etc/vkr.pw\"\nroot = {root:?}\n"),
            ),
        ] {
            let cfg = write(name, body);
            let store = StoreArgs {
                root: None,
                config: Some(cfg),
                accounts_db: None,
                admin_socket: None,
            };
            let err = err_of(open_accounts_ops(&store));
            assert!(
                err.contains("no admin socket is configured"),
                "{name}: {err}"
            );
            assert!(err.contains("no accounts db at"), "{name}: {err}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
