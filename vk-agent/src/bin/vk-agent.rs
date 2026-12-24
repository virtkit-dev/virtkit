#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: rsalloc::RsAlloc = rsalloc::RsAlloc;

use clap::{Parser, Subcommand};
use log::{LevelFilter, error, info};
use simplelog::{ColorChoice, Config, TermLogger, TerminalMode, WriteLogger};
use std::fs::File;
use std::path::PathBuf;
use std::time::Duration;
use vk_core::addr::SocketAddr;
use vk_core::exec::client::{Stdin, client_run_cmd, client_run_tty};
use vk_core::exec::server::{VkRoute, run_server_routed};
use vk_core::messages::RunMode;
use vk_core::messages::{CmdExec, CmdResult, Tty};
use vk_core::net::connect;
use vk_core::status::get_status;

/// Talk to, or be, the virtkit guest agent — exec, forward, network, PID 1
#[derive(Debug, Parser)] // requires `derive` feature
#[command(name = "vk-agent", version)]
struct Cli {
    /// Socket address: a unix socket path, or a systemd://, vsock*:// or tcp:// URL
    ///
    /// systemd:// is socket activation (serve only); vsock://[cid:]port; vsock-auto://path:port
    /// is a VMM's per-port socket for a guest port (connect only). tcp://host:port carries raw
    /// bytes only — a forward end, `connect` or `ssh-serve` — and the agent protocol refuses it.
    /// Required, except by `exec --service`, `build` and `snapshot`, which default to the host
    /// command channel, and `artifact`, which uses the guest registry proxy.
    #[arg(short, long, value_name = "ADDR")]
    socket: Option<SocketAddr>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum ArtifactCmd {
    /// Hand child pipelines a part of what this pipeline writes or sealed
    ///
    /// It prints a handle: pass it to a child pipeline as VK_ARTIFACT_DELEGATION. Its jobs name the
    /// delegated path of this pipeline's files `delegated:<path>` in cp, ls and rm, and
    /// what they write there is this pipeline's: in its space and quota, with its order. They
    /// read the exports named with --read as `export:<id>/<path>`. Only jobs of another
    /// pipeline of this pipeline's project, ref and commit can use it. It ends when the space
    /// would, as that stands when it is created, or with --read alone when the last of the
    /// exports does, unless --ttl, --revoke or --revoke-all ends it sooner.
    #[command(arg_required_else_help = true)]
    Delegate {
        /// A path to write, pipeline/<path>: a directory and all below it with a trailing `/`
        #[arg(long, value_name = "PATH")]
        write: Option<String>,
        /// A publication directory within this job's grants, <root>:<top>/<path> (repeatable)
        #[arg(long, value_name = "DIR")]
        publish: Vec<String>,
        /// An export of this pipeline to read, export:<id> (repeatable)
        #[arg(long, value_name = "EXPORT")]
        read: Vec<String>,
        /// How long it lasts: <n>s, <n>m, <n>h or <n>d [default: as the space, or its exports]
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        /// Revoke a delegation this pipeline created instead
        #[arg(long, value_name = "HANDLE", conflicts_with_all = ["write", "publish", "read", "ttl"])]
        revoke: Option<String>,
        /// Revoke every delegation this pipeline created instead
        #[arg(long, conflicts_with_all = ["write", "publish", "read", "ttl", "revoke"])]
        revoke_all: bool,
    },
    /// Seal a directory of the pipeline's space as an export, and print its ID
    ///
    /// The export holds the directory as it is now, whatever the space becomes: later jobs
    /// read and publish it as `export:<id>/<path>`, and child pipelines through a delegation
    /// that reads it. It lasts 3 days, counted in the pipeline's quota; a protected pipeline
    /// may ask for up to 30 days.
    Seal {
        /// How long it lasts: <n>s, <n>m, <n>h or <n>d [default: 3d]
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        /// The directory to seal: by default, all the pipeline's files
        #[arg(default_value = "pipeline/")]
        path: String,
    },
    /// Change a publication directory this job is granted, in one batch
    ///
    /// CHANGES are `add NAME SOURCE`, `replace NAME SOURCE`, `link NAME TARGET` and
    /// `remove NAME`, in any number: all land, or none, but where a newer pipeline already
    /// set an ordered path, which skips changes and says so. NAME is relative to DIR. SOURCE is
    /// a file or directory of the pipeline (`pipeline/<path>`), of an export
    /// (`export:<id>/<path>`) or of a delegated path (`delegated:<path>`). A job handed a
    /// delegation presents it: it then publishes what the delegation covers as its parent
    /// pipeline.
    #[command(arg_required_else_help = true)]
    Publish {
        /// The publication directory, <root>:<top>/<path>
        dir: String,
        /// The changes
        #[arg(required = true, num_args = 1.., allow_hyphen_values = true)]
        changes: Vec<String>,
    },
    /// Print a URL path a machine with no token reads a directory through
    ///
    /// SOURCE is an export (`export:<id>/<path>`) or a publication directory this job
    /// reads. The URL serves that directory's files as they are now, to whoever holds it, for
    /// an hour or --ttl, 24 hours at most and never longer than an export lasts, nor than a
    /// delegation it was read through. It prints `/c/<handle>/` after --origin,
    /// $VK_ARTIFACT_ORIGIN or the registry's distribution listener address, the first one
    /// set, or that path alone: append a file's path. The URL is a secret: capture it into a
    /// variable, and keep it out of the job's log.
    #[command(arg_required_else_help = true)]
    Url {
        /// How long it lasts: <n>s, <n>m, <n>h or <n>d [default: 1h]
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        /// Address to print it under [default: $VK_ARTIFACT_ORIGIN, else the listener's]
        #[arg(long, value_name = "URL")]
        origin: Option<String>,
        /// Revoke a URL this pipeline minted instead
        #[arg(long, conflicts_with_all = ["ttl", "origin"])]
        revoke: bool,
        /// The directory, or with --revoke the URL
        source: String,
    },
    /// Removed: use `vk-agent cp`, `ls` and `rm`
    #[command(name = "put", aliases = ["get", "ls", "rm"], hide = true, disable_help_flag = true)]
    Removed {
        /// Ignored
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<std::ffi::OsString>,
    },
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run a command on the agent at --socket, or in a compose service with --service
    #[command(arg_required_else_help = true)]
    Exec {
        /// Log this client's protocol activity to this file
        #[arg(long, value_name = "PATH")]
        debug_log: Option<PathBuf>,

        /// Run it in this compose service of the VM, through its host
        ///
        /// The VM's host runs it with `vk exec --service NAME`, over the host command channel
        /// (--socket, default /run/vk/host.sock), into this VM's own services only: a CI job
        /// VM's, a `vk run --compose` primary's, a `vk dev` environment's.
        #[arg(long, value_name = "NAME", conflicts_with = "debug_log")]
        service: Option<String>,

        /// Background mode: no stdio, do not wait for the command to exit
        #[arg(short, long)]
        background: bool,

        /// Start the remote process with an empty environment
        #[arg(long)]
        clear_env: bool,

        /// Add an environment variable, syntax KEY=value (repeatable)
        #[arg(long, value_name = "KEY=VALUE")]
        env: Vec<String>,

        /// Working directory for the remote process (default: the agent's own)
        #[arg(long)]
        dir: Option<String>,

        /// Allocate a pty on the remote side and run interactively
        ///
        /// Requires the local stdin/stdout to be a terminal (with --service, ignored without
        /// one); incompatible with --background.
        #[arg(short = 't', long)]
        tty: bool,

        /// Run the remote process as this Unix user (drops uid/gid/groups)
        #[arg(long, value_name = "NAME")]
        user: Option<String>,

        /// Command to run
        cmd: String,

        /// Arguments for the command
        args: Vec<String>,
    },
    /// Copy files between this CI job and its pipeline
    ///
    /// `pipeline/<path>` names a file or a directory every job of the pipeline reads and writes;
    /// any other path is a local file, except `parent/<path>` and the forms with a `:`, listed
    /// below. Write `./a:b`, `./pipeline/x` or `./parent/x` for a local file with such a name. One
    /// side is in the pipeline, the other local.
    ///
    /// If DEST is a directory or ends in `/`, each source is copied into it under its own name.
    /// Directories, or several sources, copied to the pipeline always go into DEST. To copy
    /// several sources from the pipeline, DEST must be a directory or end in `/`. Two sources
    /// with the same name are refused, unless both are directories: their files are merged.
    ///
    /// To the pipeline: each file replaces what its path held, and nothing else is removed. A
    /// symlink or special file inside a directory refuses the copy. Only the chunks the registry
    /// lacks are sent: those neither this pipeline sent lately nor a base holds. Files go in
    /// batches of up to 4096 operations and 16 MiB of metadata, each landing whole or not at all.
    ///
    /// From the pipeline: each file's SHA-256 is checked before it replaces a local one. Revoked
    /// files in a directory are skipped.
    ///
    /// For CI jobs a fleet hub placed where the registry serves pipeline artifacts
    /// (`VK_ARTIFACTS` set). `<root>:<top>/<path>` names a publication directory the job's grants
    /// let it read. In a child pipeline, `parent/<path>` names the path of the parent pipeline that
    /// `vk-agent share --to child --write` lets this pipeline write, and `delegated:<path>` a path
    /// of the parent pipeline that the delegation in `VK_ARTIFACT_DELEGATION` covers.
    #[command(arg_required_else_help = true)]
    Cp {
        /// A path the job reads whose chunks need no upload (repeatable, at most 16)
        #[arg(long = "base", value_name = "PATH")]
        base: Vec<String>,
        /// The files and directories to copy
        #[arg(required = true, num_args = 1.., value_name = "SOURCE")]
        sources: Vec<String>,
        /// Where to
        dest: String,
    },
    /// List a directory of the pipeline's files, or show a file
    Ls {
        /// Print the registry's JSON listing of a directory
        #[arg(long)]
        json: bool,
        /// The path
        #[arg(default_value = "pipeline/")]
        path: String,
    },
    /// Remove files, links or empty directories of the pipeline, in one batch
    ///
    /// One batch holds at most 4096 operations, counting each entry a recursive removal
    /// removes; a larger removal is refused. With -r, a change to the pipeline's files while
    /// they are read refuses the removal.
    #[command(arg_required_else_help = true)]
    Rm {
        /// Remove directories and everything they hold
        #[arg(short, long)]
        recursive: bool,
        /// The paths to remove, pipeline/<path>
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Share files and images with another pipeline, and print a share token
    ///
    /// The files and images are shared as they are now. To share an image that this pipeline
    /// built or captured (`vk-agent build` or `snapshot`), give its name, `pipeline/NAME`.
    ///
    /// The new pipeline finds the files at the same `pipeline/<path>`, and the images under the
    /// same `pipeline/NAME`. Its jobs can read and publish the files, but cannot change the files
    /// or the images. It receives them when one of its jobs runs `vk-agent cp`, `ls`, `rm`,
    /// `share` or `artifact`. If the share contains images, it also receives them when a job or a
    /// service runs an image named `pipeline/NAME`, or when a job runs `vk-agent build` or
    /// `snapshot`. This must happen within 3 days of `vk-agent share`.
    ///
    /// To share with the pipeline that a push starts, push this pipeline's commit to the protected
    /// branch and pass the token to the push: `git push -o ci.variable=VK_SHARE_TOKEN=<token>`. No
    /// other pipeline can receive the share. The hub needs a share rule that names this job as
    /// `issuer` and accepts its branch.
    ///
    /// To share with child pipelines, use `--to child` and pass the token as `VK_SHARE_TOKEN` in
    /// the `variables:` of the trigger job. Any job can do this, without a rule in the hub. Up to
    /// 16 child pipelines on this pipeline's ref and commit can receive the share.
    /// `--write pipeline/<path>` also lets their jobs write to that path of this pipeline, which
    /// they call `parent/<path>`. The share then expires no later than the files of this pipeline
    /// were due to expire when the job ran `share`.
    ///
    /// The token is a secret: capture it into a variable, and keep it out of the job's log.
    ///
    /// In the new pipeline, `vk-agent` sends VK_SHARE_TOKEN with each command on the pipeline's
    /// files. If the files cannot be received, for example because the share has expired, these
    /// commands fail. Run them with `env -u VK_SHARE_TOKEN` to do without the shared files.
    #[command(arg_required_else_help = true)]
    Share {
        /// Protected branch to push to, or `child` [default: the only branch the hub allows]
        #[arg(long, value_name = "BRANCH|child")]
        to: Option<String>,
        /// With `--to child`, a path that child pipelines can write, pipeline/<path>
        ///
        /// End the path of a directory with `/`: child pipelines can then write everything below
        /// it. You can use --write without naming any file or image to share.
        #[arg(long, value_name = "PATH")]
        write: Option<String>,
        /// The files and directories to share, pipeline/<path>, and the images, pipeline/NAME
        #[arg(required_unless_present = "write")]
        paths: Vec<String>,
    },
    /// Seal, publish and delegate the files of this CI job's pipeline
    #[command(subcommand, arg_required_else_help = true)]
    Artifact(ArtifactCmd),
    /// Build an image on the VM's host from a context here and print its reference
    ///
    /// For a CI job a fleet hub placed with a pipeline namespace. The context, less what its
    /// .dockerignore excludes, and the Dockerfile go to the host over its command channel
    /// (--socket, default /run/vk/host.sock), which builds them as a `dockerfile:` image and
    /// publishes the image in the job's pipeline. The build's output goes to stderr; stdout is
    /// one line, `pipeline/NAME:job-<id>@sha256:…`, for a later job's MICROVM_IMAGE.
    /// The context holds regular files and directories only.
    #[command(arg_required_else_help = true)]
    Build {
        /// The Dockerfile, which may lie outside the context [default: CONTEXT/Dockerfile]
        #[arg(short = 'f', long = "file", value_name = "FILE")]
        file: Option<PathBuf>,
        /// The stage to build [default: the last]
        #[arg(long, value_name = "STAGE")]
        target: Option<String>,
        /// A build argument, NAME=VALUE (repeatable)
        #[arg(long = "build-arg", value_name = "NAME=VALUE")]
        build_arg: Vec<String>,
        /// The image's name in the pipeline: pipeline/NAME, or NAME alone
        #[arg(long = "as", value_name = "pipeline/NAME")]
        name: String,
        /// The build context directory
        context: PathBuf,
    },
    /// Capture a compose service of a CI job for later jobs of its pipeline
    ///
    /// Later jobs start a service from it with `image: pipeline/NAME` in their compose file, or
    /// with the full reference printed on stdout. For systems installed from an ISO (`FROM
    /// iso:`). The service is powered off and stays so. Exit status 2: refused, the service left
    /// as it was.
    Snapshot {
        /// The service, as the compose file names it
        service: String,
        /// Power the service off and save its disk alone, the only way in a CI job
        #[arg(long, required = true)]
        offline: bool,
        /// The capture's name in the pipeline: pipeline/NAME, or NAME alone
        #[arg(long = "as", value_name = "pipeline/NAME")]
        name: String,
    },
    /// Serve the exec channel on --socket
    Serve {
        /// Log at debug level instead of info
        #[arg(short, long)]
        debug: bool,
        /// Exit after this long without an exec; 0 = never
        ///
        /// The window runs from the last exec that finished, or from startup when none has.
        /// A status probe does not reset it, and an exec still running holds it open.
        #[arg(short, long, value_name = "SECS")]
        inactivity_timeout: Option<u64>,
        /// Force every exec through this program (like SSH's ForceCommand)
        ///
        /// It receives the requested command line as its arguments and decides what to run. Use
        /// it to enforce an allowlist. It runs as serve's own user, in serve's working
        /// directory, whatever the client asks; the client's --dir reaches it as $VK_EXEC_DIR
        /// (empty when none), for it to check before entering it. Omitted = run commands
        /// directly.
        #[arg(long, value_name = "PROGRAM")]
        exec_wrapper: Option<PathBuf>,
        /// Allow these client-supplied environment variables through to --exec-wrapper
        ///
        /// Repeatable; shell-style `*`/`?` globs, e.g. `LC_*`. LANG, LANGUAGE, LC_*, TZ are
        /// always allowed; everything else the client sends is dropped so it cannot subvert the
        /// wrapper (e.g. LD_PRELOAD).
        #[arg(long, requires = "exec_wrapper", value_name = "GLOB")]
        exec_wrapper_env: Vec<String>,
        /// Give --exec-wrapper this argument first, before the requested command line
        ///
        /// Repeatable, in order. Nothing the client sends comes before these.
        #[arg(
            long,
            requires = "exec_wrapper",
            value_name = "ARG",
            allow_hyphen_values = true
        )]
        exec_wrapper_arg: Vec<String>,
        /// Force a command named exactly `vk` through this program instead of --exec-wrapper
        ///
        /// It gets the default client environment allowlist only, never --exec-wrapper-env
        /// (so a terminal's TERM is dropped), and runs in the foreground only. Every other
        /// command still goes through --exec-wrapper; --max-concurrent counts both together.
        #[arg(long, requires = "exec_wrapper", value_name = "PROGRAM")]
        vk_wrapper: Option<PathBuf>,
        /// Give --vk-wrapper this argument first, before the requested command line
        ///
        /// Repeatable, in order. Nothing the client sends comes before these; the requested
        /// command line follows them, `vk` included.
        #[arg(
            long,
            requires = "vk_wrapper",
            value_name = "ARG",
            allow_hyphen_values = true
        )]
        vk_wrapper_arg: Vec<String>,
        /// Run at most this many --vk-wrapper commands at once, within --max-concurrent
        ///
        /// One more is refused, not queued. Omitted = no cap of its own.
        #[arg(long, requires = "vk_wrapper", value_name = "N")]
        vk_wrapper_max_concurrent: Option<std::num::NonZeroUsize>,
        /// Run at most this many commands at once; one more is refused, not queued
        ///
        /// A background command counts until it exits. Status probes are never refused.
        /// Omitted = no cap.
        #[arg(long, value_name = "N")]
        max_concurrent: Option<std::num::NonZeroUsize>,
        /// Refuse background commands: each runs only as long as its session
        #[arg(long)]
        no_background: bool,
        /// The descriptor of `vk-agent init`'s handoff link, to report over (internal)
        #[arg(long, value_name = "FD", hide = true)]
        handoff_fd: Option<i32>,
    },
    /// Probe the agent at --socket and print its status reply
    Status,
    /// Forward a local listener to the --socket target, splicing raw bytes
    ///
    /// Opaque — no virtkit-agent protocol. E.g. expose a guest-local TCP port that tunnels over
    /// vsock to a host-mediated service.
    Forward {
        /// Local address to listen on: tcp://host:port, a unix path, or vsock://[cid:]port
        #[arg(long, value_name = "ADDR")]
        listen: SocketAddr,
        /// For a unix `--listen`, give the bound socket to this `user[:group]`
        ///
        /// A numeric id or a guest passwd/group name, so a non-root client can open it. Ignored
        /// for tcp/vsock listeners.
        #[arg(long, value_name = "USER[:GROUP]")]
        chown: Option<String>,
    },
    /// Splice stdin/stdout to the --socket target, raw bytes — an SSH `ProxyCommand`
    ///
    /// The stdio sibling of `forward`, with no virtkit-agent protocol. Tunnels ssh to a guest
    /// sshd reached over the VMM's per-port vsock socket, so VS Code Remote-SSH attaches to the
    /// microVM with no guest network: `ProxyCommand vk-agent -s vsock-auto://…/vsock.sock:2222
    /// connect`.
    Connect,
    /// Run an SSH server (russh) on --socket, so the image needs no sshd
    ///
    /// Pubkey auth, pty/shell + exec, so a stock ssh client (hence VS Code Remote-SSH) reaches
    /// the guest over vsock. Pair with `connect` as the host ProxyCommand.
    #[cfg(feature = "ssh")]
    SshServe {
        /// public key to accept (OpenSSH format: type base64 [comment]), repeatable
        #[arg(long = "authorized-key", value_name = "PUBKEY")]
        authorized_keys: Vec<String>,

        /// run sessions as this Unix user (default: the SSH login username)
        #[arg(long, value_name = "NAME")]
        user: Option<String>,
    },
    /// PID 1 for systemd-less guests
    ///
    /// Sets up the rootfs (API mounts, hostname, DNS) then forks and supervises a `serve` agent
    /// on --socket. The guest's IP/route comes from the kernel `ip=` cmdline param, not here.
    Init {
        /// Idle seconds before the serve agent (hence the VM) exits; 0 = never
        #[arg(short, long, value_name = "SECS")]
        inactivity_timeout: Option<u64>,
    },
}

fn main() {
    // Check argv[0] before PID 1 because the helper can be PID 1 in a new namespace
    // (`unshare -pf modprobe …`). Use args_os so init can receive unknown kernel
    // arguments without panicking on invalid UTF-8.
    if std::env::args_os()
        .next()
        .is_some_and(|argv0| vk_agent::modprobe::invoked_as_helper(&argv0))
    {
        std::process::exit(vk_agent::modprobe::main(std::env::args_os()));
    }
    // As rdinit or the preinit initramfs's /init, the agent gets unknown dotless bare
    // kernel arguments in argv. Enter init directly so `--kernel-arg reboot` cannot
    // select a subcommand. Read the vsock address from the kernel command line.
    if std::process::id() == 1 {
        init_main(vk_agent::init::socket_from_cmdline(), None);
        return;
    }
    // The compose control filesystem (no --socket: it dials the manager over
    // vsock itself); handled before clap since init forks it with plain args.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("ctlfs") {
        let mountpoint = args
            .get(2)
            .cloned()
            .unwrap_or_else(|| "/run/vk/services".into());
        // uid:gid to attribute the nodes to, as init resolved them from the image's USER.
        // Absent (both) means root — init always passes both, and a hand-run `ctlfs
        // <mountpoint>` wants root. Anything else — unparsable, or only one of the pair —
        // is a caller bug: defaulting it to root would hand back the very control plane
        // the run cannot write.
        let ids = match (args.get(3), args.get(4)) {
            (None, None) => (0, 0),
            (Some(uid), Some(gid)) => {
                let parse = |s: &str| {
                    s.parse::<u32>().unwrap_or_else(|_| {
                        eprintln!("vk-agent ctlfs: {s:?} is not a uid/gid");
                        std::process::exit(1);
                    })
                };
                (parse(uid), parse(gid))
            }
            _ => {
                eprintln!("vk-agent ctlfs: uid and gid must both be given, or neither");
                std::process::exit(1);
            }
        };
        if let Err(e) = vk_agent::ctlfs::run(std::path::Path::new(&mountpoint), ids) {
            eprintln!("vk-agent ctlfs: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    // Local fs freeze/thaw, no socket: the host runs `vk-agent fsfreeze -f|-u
    // <mountpoint>` in the guest over the exec channel to quiesce the root fs for a
    // consistent snapshot. Built in (vs util-linux) so it works on any guest; handled
    // before clap since it takes no --socket.
    let mut argv = std::env::args();
    if argv.nth(1).as_deref() == Some("fsfreeze") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::fsfreeze::main(&rest));
    }
    // Clean shutdown / reboot (no socket): the host runs `vk-agent poweroff` (or `reboot`) in
    // the guest before it would otherwise kill the VMM, so the filesystems reach disk intact.
    if let Some(action) = match std::env::args().nth(1).as_deref() {
        Some("poweroff") => Some(vk_agent::poweroff::Action::PowerOff),
        Some("reboot") => Some(vk_agent::poweroff::Action::Reboot),
        _ => None,
    } {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::poweroff::main(action, &rest));
    }
    // Local free-block discard (no socket): the host runs `vk-agent fstrim <mountpoint>` in
    // the guest before a checkpoint so the snapshot's allocation map lists only live data.
    if std::env::args().nth(1).as_deref() == Some("fstrim") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::fsfreeze::trim_main(&rest));
    }
    // Guest cache reclamation (no socket), for the host to run when shares hold too many
    // VMM descriptors: `vk-agent drop-caches dentries|all`.
    if std::env::args().nth(1).as_deref() == Some("drop-caches") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::dropcaches::main(&rest));
    }
    // The writable layer's high-water mark (no socket): the host runs `vk-agent fsmark` in the
    // guest at the end of a job to read how full the overlay tmpfs its writes land on ever got
    // — guest RAM, which no host counter sees.
    if std::env::args().nth(1).as_deref() == Some("fsmark") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::fsmark::main(&rest));
    }
    // A CI job's caches and artifacts (no socket): the host runs `vk-agent archive` to stream a
    // tar of what they select out of the job's tree, and `vk-agent extract` to unpack one in.
    match std::env::args().nth(1).as_deref() {
        Some("archive") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            std::process::exit(vk_agent::archive::archive_main(&rest));
        }
        Some("extract") => {
            let rest: Vec<String> = std::env::args().skip(2).collect();
            std::process::exit(vk_agent::archive::extract_main(&rest));
        }
        _ => {}
    }
    // Peak guest memory without a socket, read by the host before stage teardown.
    if std::env::args().nth(1).as_deref() == Some("memmark") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::memmark::main(&rest));
    }
    // Expose recorded OOM kills to the host without opening a socket.
    if std::env::args().nth(1).as_deref() == Some("oomkills") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::oomkills::main(&rest));
    }
    // The idle page-cache trimmer (no socket): init forks `vk-agent reclaim <spec>` at boot
    // when the cmdline asks for it, and it gives file cache this guest stopped using back to
    // the host whenever the guest is not under memory pressure.
    if std::env::args().nth(1).as_deref() == Some("reclaim") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        install_console_logger(LevelFilter::Info); // its reports land beside init's own lines
        std::process::exit(vk_agent::reclaim::main(&rest));
    }
    // Report why the CI tools share left this guest without gitlab-runner, for the job trace.
    if std::env::args().nth(1).as_deref() == Some("tools") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::tools::main(&rest));
    }
    // The compose services of a `vk run --compose` primary or a `vk dev` environment (no
    // socket): `vk-agent service up|down|reboot|status [NAME]`, answered by the service manager.
    if std::env::args().nth(1).as_deref() == Some("service") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(guest_service(&rest));
    }
    // The run's environment (no socket), for login shells and anything else the agent did not
    // start: `vk-agent env --export|--print0|--exec`.
    if std::env::args().nth(1).as_deref() == Some("env") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::runenv::main(&rest));
    }
    // The guest statistics sampler (no socket): init forks `vk-agent atop <dir>
    // <interval_secs>` at boot when the cmdline asks for it, and it appends atop-parseable
    // samples of this guest's /proc to the host archive share until SIGUSR2.
    if std::env::args().nth(1).as_deref() == Some("atop") {
        let rest: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(vk_agent::atop::main(&rest));
    }
    // Local block-device mount/unmount (no socket): the host attaches a source stage's
    // ext4 read-only and runs `vk-agent mount|umount …` in the guest to read it.
    if matches!(
        std::env::args().nth(1).as_deref(),
        Some("mount")
            | Some("umount")
            | Some("copy")
            | Some("mkdir")
            | Some("step-etc")
            | Some("cleanup")
            | Some("cleanup-pending")
    ) {
        let rest: Vec<String> = std::env::args().skip(1).collect();
        std::process::exit(vk_agent::diskmount::main(&rest));
    }
    let cli_args = Cli::parse();
    if let Commands::Exec {
        service: Some(_), ..
    } = &cli_args.command
    {
        // SAFETY: isatty on the inherited stdio fds.
        let terminal = unsafe { libc::isatty(0) } == 1 && unsafe { libc::isatty(1) } == 1;
        if let Some((argv, tty)) = service_exec_request(&cli_args.command, terminal) {
            std::process::exit(service_exec(cli_args.socket, argv, tty));
        }
    }
    if let Commands::Cp { .. }
    | Commands::Ls { .. }
    | Commands::Rm { .. }
    | Commands::Share { .. }
    | Commands::Artifact(_) = cli_args.command
    {
        std::process::exit(pipeline_files(cli_args.command));
    }
    if let Commands::Build {
        file,
        target,
        build_arg,
        name,
        context,
    } = cli_args.command
    {
        let req = vk_agent::guestbuild::Request::new(file, target, &build_arg, name, context);
        std::process::exit(guest_build(cli_args.socket, req));
    }
    if let Commands::Snapshot { service, name, .. } = cli_args.command {
        let argv = ["vk", "snapshot", "--offline", "--as", &name, "--", &service];
        null_stdin();
        let argv = argv.map(String::from).to_vec();
        std::process::exit(match pipeline_host(cli_args.socket, "snapshot") {
            Some(socket) => ask_pipeline_host(socket, argv),
            // Refused: the service still runs.
            None => 2,
        });
    }
    let Some(socket) = cli_args.socket else {
        <Cli as clap::CommandFactory>::command()
            .error(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--socket is required",
            )
            .exit()
    };
    // PID 1 init is synchronous (it forks + reaps): handle it before any tokio
    // runtime exists. Every other subcommand runs on a runtime.
    if let Commands::Init { inactivity_timeout } = cli_args.command {
        init_main(socket, inactivity_timeout);
        return;
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("building the tokio runtime")
        .block_on(async_main(socket, cli_args.command));
}

/// The host command channel a guest reaches its host through.
const HOST_SOCK: &str = "/run/vk/host.sock";

/// Build the host request for `vk-agent exec --service` and its pty flag. The channel accepts
/// only `vk exec --service NAME … -- CMD…`; the host routes on the leading `vk`. A `-t` holds
/// only on a local `terminal`, as for a plain exec, so the host allocates no pty for a pipe.
/// Return `None` for any other command.
fn service_exec_request(command: &Commands, terminal: bool) -> Option<(Vec<String>, bool)> {
    let Commands::Exec {
        service: Some(service),
        background,
        clear_env,
        env,
        dir,
        tty,
        user,
        cmd,
        args,
        debug_log: _,
    } = command
    else {
        return None;
    };
    let tty = *tty && terminal;
    let mut argv = ["vk", "exec", "--service", service]
        .map(String::from)
        .to_vec();
    for (set, flag) in [
        (*background, "--background"),
        (tty, "--tty"),
        (*clear_env, "--clear-env"),
    ] {
        if set {
            argv.push(flag.to_string());
        }
    }
    for (flag, value) in [("--user", user), ("--dir", dir)] {
        if let Some(value) = value {
            argv.extend([flag.to_string(), value.clone()]);
        }
    }
    for e in env {
        argv.extend(["--env".to_string(), e.clone()]);
    }
    argv.push("--".to_string());
    argv.push(cmd.clone());
    argv.extend(args.iter().cloned());
    Some((argv, tty))
}

/// Why `vk-agent exec --service` without --socket cannot reach the host command channel.
const NO_HOST_CHANNEL: &str = "this VM has no host command channel: `exec --service` is for CI \
                               jobs, `vk run --compose` primaries and `vk dev` environments \
                               with compose services";

/// Why `cmdline` forbids service exec over the default host command channel, or `None`
/// when allowed. Distinguish a vk guest without service exec from a non-vk guest with no
/// host command channel.
fn no_default_service_exec(cmdline: &str) -> Option<&'static str> {
    match vk_core::service_exec::from_cmdline(cmdline) {
        Some(true) => None,
        Some(false) => Some(vk_core::service_exec::NO_SERVICE_EXEC),
        None => Some(NO_HOST_CHANNEL),
    }
}

/// `vk-agent exec --service`: `argv` run by the VM's host over its host command channel at
/// `socket`, by default [`HOST_SOCK`] once the kernel command line says the host serves it.
/// Its exit status, or 1 when the host cannot be reached.
fn service_exec(socket: Option<SocketAddr>, argv: Vec<String>, tty: bool) -> i32 {
    let default = socket.is_none();
    if default {
        let why = match std::fs::read_to_string("/proc/cmdline") {
            Ok(cmdline) => no_default_service_exec(&cmdline).map(str::to_string),
            Err(e) => Some(format!("reading /proc/cmdline: {e}")),
        };
        if let Some(why) = why {
            eprintln!("vk-agent: {why}");
            return 1;
        }
    }
    // Service exec on, yet no socket: the init's forward to the host never started.
    if default && std::fs::symlink_metadata(HOST_SOCK).is_err() {
        eprintln!(
            "vk-agent: the host command channel {HOST_SOCK} is missing: its forward did not \
             start (see the boot log)"
        );
        return 1;
    }
    let socket = socket.unwrap_or_else(|| SocketAddr::Unix(HOST_SOCK.into()));
    let mut argv = argv.into_iter();
    let name = argv.next().unwrap_or_default();
    // A pty only when asked for on a terminal (it merges stderr into stdout).
    let tty = tty.then(Tty::local);
    let ran = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building the tokio runtime")
        .block_on(execute(
            socket,
            name,
            argv.collect(),
            false,
            Vec::new(),
            RunMode::Interactive,
            None,
            tty,
            None,
        ));
    match ran {
        Ok(result) => {
            if let Some(code) = result.code {
                return code;
            }
            if let Some(signal) = result.signal {
                // SAFETY: re-raise the command's terminating signal on this process.
                unsafe { libc::kill(std::process::id() as i32, signal) };
                return 128 + signal;
            }
            0
        }
        Err(e) => {
            eprintln!("vk-agent: {e:#}");
            1
        }
    }
}

/// `vk-agent cp`, `ls`, `rm` and `artifact`: the exit code.
fn pipeline_files(cmd: Commands) -> i32 {
    use vk_agent::artifact::{Artifacts, Target};
    let parsed = |paths: &[String]| -> anyhow::Result<Vec<Target>> {
        paths.iter().map(|p| Target::parse(p)).collect()
    };
    let run = async {
        let artifacts = Artifacts::from_env()?;
        let cmd = match cmd {
            Commands::Cp {
                base,
                sources,
                dest,
            } => {
                if let Some(sent) = artifacts.cp(&sources, &dest, &parsed(&base)?).await? {
                    eprintln!(
                        "vk-agent: copied {} file(s), {} bytes: uploaded {} of {} chunks, {} bytes",
                        sent.files, sent.bytes, sent.uploaded, sent.chunks, sent.uploaded_bytes
                    );
                }
                return Ok(());
            }
            Commands::Ls { json, path } => {
                let t = Target::parse(&path)?;
                if json {
                    println!("{}", artifacts.ls_json(&t).await?);
                } else {
                    for e in artifacts.ls(&t).await? {
                        println!("{}", e.line());
                    }
                }
                return Ok(());
            }
            Commands::Rm { recursive, paths } => {
                artifacts.rm(&parsed(&paths)?, recursive).await?;
                return Ok(());
            }
            Commands::Share { to, write, paths } => {
                let paths = parsed(&paths)?;
                let token = match (to.as_deref(), write.as_deref()) {
                    (Some("child"), write) => artifacts.share_with_children(&paths, write).await?,
                    (_, Some(_)) => anyhow::bail!("--write needs --to child"),
                    (to, None) => artifacts.share(&paths, to).await?,
                };
                println!("{token}");
                return Ok(());
            }
            Commands::Artifact(cmd) => cmd,
            _ => unreachable!("not a command on the pipeline's files"),
        };
        match cmd {
            ArtifactCmd::Removed { .. } => anyhow::bail!(
                "`artifact put`, `get`, `ls` and `rm` are gone: use `vk-agent cp`, `ls` and \
                 `rm`, and name the pipeline's files pipeline/<path>"
            ),
            ArtifactCmd::Delegate {
                revoke: Some(handle),
                ..
            } => {
                if artifacts.undelegate(Some(&handle)).await? == 0 {
                    eprintln!("vk-agent: the delegation was gone already");
                }
            }
            ArtifactCmd::Delegate {
                revoke_all: true, ..
            } => {
                let revoked = artifacts.undelegate(None).await?;
                eprintln!("vk-agent: {revoked} delegations revoked");
            }
            ArtifactCmd::Delegate {
                write,
                publish,
                read,
                ttl,
                revoke: None,
                revoke_all: false,
            } => {
                let ttl = ttl
                    .as_deref()
                    .map(vk_agent::artifact::parse_ttl)
                    .transpose()?;
                let handle = artifacts
                    .delegate(write.as_deref(), (&publish, &read), ttl)
                    .await?;
                println!("{handle}");
            }
            ArtifactCmd::Seal { ttl, path } => {
                let ttl = ttl
                    .as_deref()
                    .map(vk_agent::artifact::parse_ttl)
                    .transpose()?;
                println!("{}", artifacts.seal(&path, ttl).await?);
            }
            ArtifactCmd::Publish { dir, changes } => {
                let changes = vk_agent::artifact::Change::parse(&changes)?;
                let done = artifacts.publish(&dir, &changes).await?;
                eprintln!(
                    "vk-agent: published to {dir}: {} applied, {} unchanged",
                    done.applied, done.unchanged
                );
                if done.skipped > 0 {
                    eprintln!(
                        "vk-agent: {} left as a newer pipeline set them",
                        done.skipped
                    );
                }
            }
            ArtifactCmd::Url {
                revoke: true,
                source,
                ..
            } => {
                if artifacts.revoke_url(Some(&source)).await? == 0 {
                    eprintln!("vk-agent: the URL was gone already");
                }
            }
            ArtifactCmd::Url {
                ttl,
                origin,
                revoke: false,
                source,
            } => {
                let ttl = ttl
                    .as_deref()
                    .map(vk_agent::artifact::parse_ttl)
                    .transpose()?;
                let minted = artifacts.url(&source, ttl).await?;
                let env = std::env::var("VK_ARTIFACT_ORIGIN").ok();
                println!("{}", minted.printed(origin.as_deref(), env.as_deref()));
            }
        }
        anyhow::Ok(())
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("vk-agent: building the tokio runtime: {e}");
            return 1;
        }
    };
    match rt.block_on(run) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("vk-agent: {e:#}");
            1
        }
    }
}

/// `vk-agent build`: `req` sent to the VM's host over its host command channel at `socket`,
/// by default [`HOST_SOCK`], with its context streamed on the request's stdin. The host's exit
/// status, or 1 when the context cannot be read or the host reached.
fn guest_build(socket: Option<SocketAddr>, req: vk_agent::guestbuild::Request) -> i32 {
    // Everything the context holds is checked before the host is asked.
    let entries = match vk_agent::guestbuild::entries(&req.context) {
        Ok(entries) => entries,
        Err(e) => {
            eprintln!("vk-agent: {e:#}");
            return 1;
        }
    };
    let Some(socket) = pipeline_host(socket, "build") else {
        return 1;
    };
    // The tar is the request's stdin: written to a pipe that stands in for fd 0, which the
    // exec client forwards, from a thread of its own.
    let (read, write) = match std::io::pipe() {
        Ok(pipe) => pipe,
        Err(e) => {
            eprintln!("vk-agent: creating the context pipe: {e}");
            return 1;
        }
    };
    // SAFETY: dup2(2) onto fd 0, which this process reads only through the exec client.
    if unsafe { libc::dup2(std::os::fd::AsRawFd::as_raw_fd(&read), 0) } < 0 {
        eprintln!(
            "vk-agent: sending the context: {}",
            std::io::Error::last_os_error()
        );
        return 1;
    }
    drop(read);
    let (sent_tx, sent) = std::sync::mpsc::channel();
    let (context, dockerfile) = (req.context.clone(), req.dockerfile.clone());
    std::thread::spawn(move || {
        let r = vk_agent::guestbuild::write_tar(&context, &entries, &dockerfile, write);
        // The receiver may be gone: the host answered already.
        let _ = sent_tx.send(r);
    });
    let code = ask_pipeline_host(socket, req.argv);
    // Why the context stopped short, when it did and the host failed for it. Closing the
    // pipe's read end first ends a write the host stopped reading, which would otherwise hold
    // the writer until the timeout; that write's broken pipe says nothing the host did not.
    if code != 0 {
        null_stdin();
        if let Ok(Err(e)) = sent.recv_timeout(Duration::from_secs(1))
            && !broken_pipe(&e)
        {
            eprintln!("vk-agent: {e:#}");
        }
    }
    code
}

/// Put /dev/null on fd 0, once nothing here reads it.
fn null_stdin() {
    // SAFETY: open(2) and dup2(2) onto fd 0, which only the exec client reads.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if null >= 0 {
            libc::dup2(null, 0);
            libc::close(null);
        }
    }
}

/// The host command channel `verb` goes through: `socket`, or this VM's own. Says so when it has
/// none.
fn pipeline_host(socket: Option<SocketAddr>, verb: &str) -> Option<SocketAddr> {
    if socket.is_none() && std::fs::symlink_metadata(HOST_SOCK).is_err() {
        eprintln!(
            "vk-agent: this VM has no host command channel {HOST_SOCK}: `{verb}` is for CI jobs a \
             fleet hub placed with a pipeline namespace, on a node with `[executor] guest_build`"
        );
        return None;
    }
    Some(socket.unwrap_or_else(|| SocketAddr::Unix(HOST_SOCK.into())))
}

/// Have the host at `socket` run `argv`, a request to publish in the job's pipeline, with this
/// process's stdio. The host's exit status, or 1 when it cannot be reached.
fn ask_pipeline_host(socket: SocketAddr, argv: Vec<String>) -> i32 {
    let mut argv = argv.into_iter();
    let name = argv.next().unwrap_or_default();
    let ran = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building the tokio runtime")
        .block_on(execute(
            socket,
            name,
            argv.collect(),
            false,
            Vec::new(),
            RunMode::Interactive,
            None,
            None,
            None,
        ));
    match ran {
        Ok(result) => match (result.code, result.signal) {
            (Some(code), _) => code,
            (None, Some(signal)) => 128 + signal,
            (None, None) => 0,
        },
        Err(e) => {
            eprintln!("vk-agent: {e:#}");
            1
        }
    }
}

/// Whether `e` comes from writing to a pipe whose reader is gone.
fn broken_pipe(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
    })
}

/// `vk-agent service OP [NAME]`: the service manager's answer to `args`.
fn guest_service(args: &[String]) -> i32 {
    use vk_core::fleetctl::{Client, NoManager, SERVICE_USAGE, ServiceOp};
    let Some(op) = ServiceOp::parse(args) else {
        eprintln!("{SERVICE_USAGE}");
        return 2;
    };
    let reply = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("building the tokio runtime")
        .block_on(op.run(&mut Client::new()));
    match reply {
        Ok(reply) => {
            reply.print();
            if reply.ok { 0 } else { 1 }
        }
        Err(e) if e.downcast_ref::<NoManager>().is_some() => {
            eprintln!(
                "vk-agent: {e:#}\nvk-agent: `service` needs a service manager, which a `vk run \
                 --compose` primary has; a CI job's services are fixed for the job"
            );
            1
        }
        Err(e) => {
            eprintln!("vk-agent: {e:#}");
            1
        }
    }
}

/// Configure logging for PID 1 and the long-running `serve`, `forward` and `ssh-serve`
/// subcommands. They write to stdout: the guest console is captured in the host's
/// `console.log`, while the host-side `--host-exec` server writes to a dedicated log.
///
/// The default format starts with `HH:MM:SS [LEVEL] ` in UTC. Debug records then add the
/// thread ID and module. Force uncoloured output because the guest console is a terminal but
/// its output is consumed as a file. Keep this prefix stable for `console.log` consumers.
fn install_console_logger(level: LevelFilter) {
    // Initialization fails only if another logger is already registered. Each process calls
    // this once; PID 1 should keep running if that invariant breaks.
    TermLogger::init(
        level,
        Config::default(),
        TerminalMode::Stdout,
        ColorChoice::Never,
    )
    .ok();
}

fn init_main(socket: SocketAddr, inactivity_timeout: Option<u64>) {
    install_console_logger(LevelFilter::Info);
    // Zero (no watchdog) is resolved inside run_init, together with the kernel-cmdline
    // fallback it takes precedence over: filtering it here would instead let the cmdline win.
    if let Err(e) = vk_agent::init::run_init(&socket, inactivity_timeout) {
        error!("init: {e:#}");
        std::process::exit(1);
    }
}

async fn async_main(socket: SocketAddr, command: Commands) {
    match command {
        Commands::Exec {
            debug_log,
            service: _,
            cmd,
            args,
            clear_env,
            env,
            background,
            dir,
            tty,
            user,
        } => {
            if let Some(log_path) = debug_log {
                let _ = WriteLogger::init(
                    LevelFilter::Debug,
                    Config::default(),
                    File::create(log_path).unwrap(),
                );
            }
            // the server silently skips entries without '=': reject them up front
            if let Some(bad) = env.iter().find(|e| !e.contains('=')) {
                eprintln!("error: invalid --env '{bad}' (expected KEY=value)");
                std::process::exit(2);
            }
            let mode = if background {
                RunMode::Background
            } else {
                RunMode::Interactive
            };
            let tty = if tty {
                if background {
                    eprintln!("error: --tty is incompatible with --background");
                    std::process::exit(2);
                }
                if unsafe { libc::isatty(0) } != 1 || unsafe { libc::isatty(1) } != 1 {
                    eprintln!("error: --tty requires stdin and stdout to be a terminal");
                    std::process::exit(2);
                }
                Some(Tty::local())
            } else {
                None
            };
            match execute(socket, cmd, args, clear_env, env, mode, dir, tty, user).await {
                Ok(p) => {
                    if let Some(code) = p.code {
                        std::process::exit(code)
                    }
                    if let Some(signal) = p.signal {
                        info!("killing self with signal {signal}");
                        unsafe {
                            libc::kill(std::process::id() as i32, signal);
                        };
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
        }
        Commands::Status => {
            match get_status(&socket).await {
                Ok(status) => println!("got status: {status}"),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1)
                }
            };
        }
        Commands::Serve {
            debug,
            inactivity_timeout,
            exec_wrapper,
            exec_wrapper_env,
            exec_wrapper_arg,
            vk_wrapper,
            vk_wrapper_arg,
            vk_wrapper_max_concurrent,
            max_concurrent,
            no_background,
            handoff_fd,
        } => {
            let log_level = if debug {
                LevelFilter::Debug
            } else {
                LevelFilter::Info
            };
            install_console_logger(log_level);
            if let Some(fd) = handoff_fd
                && let Err(e) = vk_agent::handoff::serve(fd)
            {
                error!("serve: {e:#}");
            }
            // run_server_routed reads a zero timeout as no timeout, so it needs no filtering here.
            let duration = inactivity_timeout.map(Duration::from_secs);
            if let Err(e) = run_server_routed(
                &socket,
                duration,
                exec_wrapper,
                exec_wrapper_env,
                exec_wrapper_arg,
                vk_wrapper.map(|path| VkRoute {
                    path,
                    args: vk_wrapper_arg,
                    max_concurrent: vk_wrapper_max_concurrent,
                }),
                vk_core::exec::server::Limits {
                    max_concurrent,
                    background: !no_background,
                    ..Default::default()
                },
            )
            .await
            {
                error!("run_server_routed: {e}");
                std::process::exit(1)
            };
        }
        Commands::Forward { listen, chown } => {
            install_console_logger(LevelFilter::Info);
            let chown = match chown.as_deref().map(vk_agent::diskmount::parse_chown) {
                Some(Ok(ids)) => Some(ids),
                Some(Err(e)) => {
                    error!("forward: --chown: {e:#}");
                    std::process::exit(1)
                }
                None => None,
            };
            if let Err(e) = vk_core::forward::run_forward(&listen, &socket, chown, None).await {
                error!("forward: {e:#}");
                std::process::exit(1)
            }
        }
        Commands::Connect => {
            // stdout carries the raw SSH byte stream — never init a logger on it.
            // Errors go to stderr, which ssh surfaces to the user as ProxyCommand
            // output.
            if let Err(e) = vk_core::forward::run_connect(&socket).await {
                eprintln!("connect: {e:#}");
                std::process::exit(1)
            }
        }
        #[cfg(feature = "ssh")]
        Commands::SshServe {
            authorized_keys,
            user,
        } => {
            install_console_logger(LevelFilter::Info);
            let keys = vk_agent::ssh::parse_authorized_keys(authorized_keys.as_slice());
            if let Err(e) = vk_agent::ssh::run_ssh_server(&socket, &keys, user).await {
                error!("ssh-serve: {e:#}");
                std::process::exit(1)
            }
        }
        // handled synchronously in main(), before the runtime is built
        Commands::Init { .. }
        | Commands::Build { .. }
        | Commands::Snapshot { .. }
        | Commands::Cp { .. }
        | Commands::Ls { .. }
        | Commands::Rm { .. }
        | Commands::Share { .. }
        | Commands::Artifact(_) => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute(
    socket: SocketAddr,
    cmd: String,
    args: Vec<String>,
    clear_env: bool,
    env: Vec<String>,
    mode: RunMode,
    dir: Option<String>,
    tty: Option<Tty>,
    user: Option<String>,
) -> Result<CmdResult, anyhow::Error> {
    let raw = vk_core::status::raw_data(&socket).await;
    let (stream, sink) = connect(&socket).await?;

    info!("Connected to {socket}");

    let exec = CmdExec {
        name: cmd,
        args,
        clear_env,
        env,
        mode,
        dir,
        tty,
        user,
        raw,
    };
    if exec.tty.is_some() {
        client_run_tty(stream, sink, exec).await
    } else {
        client_run_cmd(stream, sink, exec, Stdin::Forward).await
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, NO_HOST_CHANNEL, no_default_service_exec, service_exec_request};

    /// `exec --service` asks the host for the service exec form, `vk exec --service`, `vk`
    /// first, its flags before the `--` and the command after it, a `-t` in the command
    /// left there; a plain exec asks nothing of it.
    #[test]
    fn exec_service_asks_the_host_for_the_service_exec_form() {
        use clap::Parser;
        let asked = |a: &[&str]| {
            let cli = Cli::try_parse_from(a).unwrap();
            service_exec_request(&cli.command, true)
                .map(|(argv, tty)| (argv, tty, cli.socket.is_none()))
        };
        let (argv, tty, default_socket) = asked(&[
            "vk-agent",
            "exec",
            "--service",
            "db",
            "-t",
            "--user",
            "pg",
            "--env",
            "A=1",
            "--",
            "ls",
            "-t",
        ])
        .unwrap();
        assert_eq!(
            argv,
            [
                "vk",
                "exec",
                "--service",
                "db",
                "--tty",
                "--user",
                "pg",
                "--env",
                "A=1",
                "--",
                "ls",
                "-t"
            ]
        );
        assert!(tty);
        assert!(default_socket);
        // Without a local terminal, `-t` asks the host for no pty either.
        let cli =
            Cli::try_parse_from(["vk-agent", "exec", "--service", "db", "-t", "--", "ls"]).unwrap();
        assert_eq!(
            service_exec_request(&cli.command, false),
            Some((
                ["vk", "exec", "--service", "db", "--", "ls"]
                    .map(String::from)
                    .to_vec(),
                false
            ))
        );
        let (argv, tty, _) = asked(&["vk-agent", "exec", "--service", "db", "--", "-x"]).unwrap();
        assert_eq!(argv, ["vk", "exec", "--service", "db", "--", "-x"]);
        assert!(!tty);
        let (_, _, default_socket) = asked(&[
            "vk-agent",
            "-s",
            "/tmp/h.sock",
            "exec",
            "--service",
            "db",
            "--",
            "true",
        ])
        .unwrap();
        assert!(!default_socket);
        assert_eq!(
            asked(&["vk-agent", "-s", "/tmp/a.sock", "exec", "true"]),
            None
        );
        // --debug-log is not taken with --service.
        assert!(
            Cli::try_parse_from([
                "vk-agent",
                "exec",
                "--service",
                "db",
                "--debug-log",
                "/tmp/log",
                "--",
                "true",
            ])
            .is_err()
        );
    }

    /// `build` takes the Dockerfile, stage, build arguments and name as flags and the context
    /// as its one positional, and asks the host for `vk build` with all but the paths.
    #[test]
    fn build_asks_the_host_for_vk_build() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "vk-agent",
            "build",
            "-f",
            "docker/runner.Dockerfile",
            "--target",
            "runner",
            "--build-arg",
            "VERSION=1",
            "--as",
            "runner",
            "./out",
        ])
        .unwrap();
        let super::Commands::Build {
            file,
            target,
            build_arg,
            name,
            context,
        } = cli.command
        else {
            panic!("expected build")
        };
        let req = vk_agent::guestbuild::Request::new(file, target, &build_arg, name, context);
        assert_eq!(
            req.argv,
            [
                "vk",
                "build",
                "--target",
                "runner",
                "--build-arg",
                "VERSION=1",
                "--as",
                "runner"
            ]
        );
        assert_eq!(
            req.dockerfile,
            std::path::Path::new("docker/runner.Dockerfile")
        );
        assert!(cli.socket.is_none());
        for bad in [
            &["vk-agent", "build", "./out"][..],
            &["vk-agent", "build", "--as", "runner"],
            &["vk-agent", "build", "--as", "runner", "a", "b"],
        ] {
            assert!(Cli::try_parse_from(bad).is_err(), "{bad:?}");
        }
    }

    /// The `artifact` subcommands that `cp`, `ls` and `rm` replace still parse, whatever their
    /// arguments, so that a job using them is told what to use.
    #[test]
    fn removed_artifact_commands_are_recognized() {
        use clap::Parser;
        for args in [
            &["put", "--base", "release:iso/main/", "a.iso", "iso/"][..],
            &["get", "iso/a.iso", "."],
            &["ls", "--json", "iso/"],
            &["ls"],
            &["rm", "-r", "iso/"],
            &["put", "--help"],
        ] {
            let cli = Cli::try_parse_from(["vk-agent", "artifact"].iter().chain(args)).unwrap();
            assert!(
                matches!(
                    cli.command,
                    super::Commands::Artifact(super::ArtifactCmd::Removed { .. })
                ),
                "{args:?}"
            );
        }
    }

    /// Without --socket, `exec --service` dials the host command channel only when the kernel
    /// command line says the host serves this VM's services, `VIRTKIT_SERVICE_EXEC=1`; a vk
    /// guest without it is told why, anything else that it has no channel.
    #[test]
    fn exec_service_needs_service_exec_on_the_cmdline() {
        assert_eq!(
            no_default_service_exec("VIRTKIT_VSOCK_PORT=4444 VIRTKIT_SERVICE_EXEC=1"),
            None
        );
        assert_eq!(
            no_default_service_exec("VIRTKIT_VSOCK_PORT=4444 VIRTKIT_HOST_EXEC_PORT=1100"),
            Some(vk_core::service_exec::NO_SERVICE_EXEC)
        );
        assert_eq!(
            no_default_service_exec("VIRTKIT_SERVICE_EXEC=0"),
            Some(vk_core::service_exec::NO_SERVICE_EXEC)
        );
        assert_eq!(
            no_default_service_exec("root=/dev/sda1 quiet"),
            Some(NO_HOST_CHANNEL)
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
        // little slack (the longest entry here is 79).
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
            "vk-agent",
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
}
