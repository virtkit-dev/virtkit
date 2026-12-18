//! The shell sources the output of `VK_COMPLETE=<shell> vk` and calls `vk` on each TAB.
//! VM and workspace lookups suppress diagnostics. A failed lookup omits candidates
//! from that source.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use clap::{Arg, Command, ValueEnum as _};
use clap_complete::engine::{
    ArgValueCompleter, CompletionCandidate, PathCompleter, ValueCompleter,
};
use serde_json::Value;

use crate::dev::{config, plan};
use vk_run::vms;

/// Answer a completion request and exit, when `VK_COMPLETE` asks for one.
pub fn complete<F: Fn() -> Command>(cli: F) {
    clap_complete::CompleteEnv::with_factory(|| attach(cli().name("vk").bin_name("vk"), ""))
        .var("VK_COMPLETE")
        .complete();
}

/// The shells `vk completion` knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Shell {
    /// ~/.bashrc
    Bash,
    /// $ZDOTDIR/.zshrc, ~/.zshrc by default
    Zsh,
    /// $XDG_CONFIG_HOME/fish/completions/vk.fish, under ~/.config by default
    Fish,
}

/// The comment `--install` writes above the line in bash and zsh startup files.
const MARKER: &str = "# vk shell completion";

impl Shell {
    fn name(self) -> String {
        (self.to_possible_value())
            .map(|v| v.get_name().to_string())
            .unwrap_or_default()
    }

    /// Read the shell name from the basename of `$SHELL`.
    fn from_env() -> Result<Shell> {
        let shell = std::env::var_os("SHELL").unwrap_or_default();
        let name = Path::new(&shell).file_name().unwrap_or_default();
        Shell::value_variants()
            .iter()
            .copied()
            .find(|s| name == OsStr::new(&s.name()))
            .with_context(|| {
                format!(
                    "$SHELL is {:?}: name the shell (bash, zsh or fish)",
                    shell.to_string_lossy()
                )
            })
    }

    /// Load registration from the `vk` on PATH when the shell sources this line.
    /// For fish this is the entire completion file.
    fn line(self) -> &'static str {
        match self {
            Shell::Bash => "command -v vk >/dev/null && source <(VK_COMPLETE=bash vk)",
            // `compdef` is compinit's: without it the script cannot register.
            Shell::Zsh => {
                "(( $+functions[compdef] && $+commands[vk] )) && source <(VK_COMPLETE=zsh vk)"
            }
            Shell::Fish => "VK_COMPLETE=fish vk | source",
        }
    }

    /// The startup file `--install` writes to, reading the environment through `var`.
    fn startup_file(self, var: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf> {
        let set = |name| var(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let home = || set("HOME").context("$HOME is not set");
        Ok(match self {
            Shell::Bash => home()?.join(".bashrc"),
            Shell::Zsh => set("ZDOTDIR").map_or_else(home, Ok)?.join(".zshrc"),
            Shell::Fish => set("XDG_CONFIG_HOME")
                .map_or_else(|| home().map(|h| h.join(".config")), Ok)?
                .join("fish/completions/vk.fish"),
        })
    }
}

/// `vk completion [SHELL] [--install]`: the script to source, or what `--install` did.
pub fn command(shell: Option<Shell>, install: bool) -> Result<String> {
    let shell = shell.map_or_else(Shell::from_env, Ok)?;
    if !install {
        return script(shell);
    }
    install_into(shell, &shell.startup_file(|v| std::env::var_os(v))?)
}

/// Add `shell`'s completion line to `file`, unless it, or an edited form of it, is there.
/// The file is locked from the read to the append, so concurrent runs add it once.
fn install_into(shell: Shell, file: &Path) -> Result<String> {
    use std::io::{Read as _, Write as _};
    let line = shell.line();
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(file)
        .with_context(|| format!("opening {}", file.display()))?;
    f.lock()
        .with_context(|| format!("locking {}", file.display()))?;
    let mut old = Vec::new();
    f.read_to_end(&mut old)
        .with_context(|| format!("reading {}", file.display()))?;
    let lines = || old.split(|b| *b == b'\n').map(<[u8]>::trim_ascii);
    let mut out = if lines().any(|l| l == line.as_bytes()) {
        format!("already in {}\n", file.display())
    } else if lines().any(|l| {
        l == MARKER.as_bytes()
            || l.windows(b"VK_COMPLETE=".len())
                .any(|w| w == b"VK_COMPLETE=")
    }) {
        format!("already in {} (edited): left as it is\n", file.display())
    } else if shell == Shell::Fish && !old.is_empty() {
        bail!(
            "{} exists and is not vk's: remove it, or put `{line}` in it",
            file.display()
        );
    } else {
        let mut text = match old.last() {
            None => String::new(),
            Some(b'\n') => "\n".to_string(),
            Some(_) => "\n\n".to_string(),
        };
        if shell != Shell::Fish {
            text.push_str(MARKER);
            text.push('\n');
        }
        text.push_str(line);
        text.push('\n');
        f.write_all(text.as_bytes())
            .with_context(|| format!("writing {}", file.display()))?;
        format!(
            "added to {}: new {} shells complete vk\n",
            file.display(),
            shell.name()
        )
    };
    if shell == Shell::Zsh {
        out.push_str("note: it needs compinit to have run earlier in .zshrc\n");
    }
    Ok(out)
}

/// Generate a script that invokes `vk` by name, even when this binary ran by path.
fn script(shell: Shell) -> Result<String> {
    let completer: &dyn clap_complete::env::EnvCompleter = match shell {
        Shell::Bash => &clap_complete::env::Bash,
        Shell::Zsh => &clap_complete::env::Zsh,
        Shell::Fish => &clap_complete::env::Fish,
    };
    let mut buf = Vec::new();
    completer.write_registration("VK_COMPLETE", "vk", "vk", "vk", &mut buf)?;
    String::from_utf8(buf).context("the completion script is not UTF-8")
}

/// Attach argument completers recursively. `path` holds the space-separated subcommand names.
fn attach(cmd: Command, path: &str) -> Command {
    let cmd = cmd.mut_args(|a| match completer_for(path, &a) {
        Some(c) => a.add(c),
        None => a,
    });
    let path = path.to_string();
    cmd.mut_subcommands(move |sub| {
        let sub_path = match path.as_str() {
            "" => sub.get_name().to_string(),
            p => format!("{p} {}", sub.get_name()),
        };
        attach(sub, &sub_path)
    })
}

fn completer(
    f: impl Fn(&OsStr) -> Vec<CompletionCandidate> + Send + Sync + 'static,
) -> Option<ArgValueCompleter> {
    Some(ArgValueCompleter::new(f))
}

fn completer_for(path: &str, a: &Arg) -> Option<ArgValueCompleter> {
    let id = a.get_id().as_str();
    let dev = match path {
        "dev" => "",
        p => match p.strip_prefix("dev ") {
            Some(dev) => dev,
            None => return top_completer(path, id, a),
        },
    };
    let owned = dev.to_string();
    let want = move || dev_want(&owned, &line_args());
    match (dev, id) {
        (_, "environment") => completer(dev_environments),
        ("task", "name") => completer(dev_tasks),
        ("open", "name") => completer(dev_endpoints),
        (s, "name") if s.starts_with("service ") => completer(move |c| dev_services(c, want())),
        (_, "service" | "services") => completer(move |c| dev_services(c, want())),
        ("list", "words") => completer(|c| dev_targets(c, Want::Any)),
        ("list" | "reset", "name") | ("gc", "names") | (_, "vms") => {
            completer(move |c| dev_vms(c, want()))
        }
        (_, "names") => completer(move |c| dev_targets(c, want())),
        _ => None,
    }
}

/// Outside `vk dev`: VM references, shown as `REF`, and the compose service they name.
fn top_completer(path: &str, id: &str, a: &Arg) -> Option<ArgValueCompleter> {
    let verb = path.split(' ').next().unwrap_or_default();
    if a.get_value_names().is_some_and(|v| v == ["REF"]) {
        return completer(vm_ref(verb));
    }
    match id {
        "service" | "via" if a.get_action().takes_values() => {
            // `vk logs` can read a stopped service's saved console. `vk list` includes it too.
            let want = match verb {
                "logs" | "list" => Want::Any,
                _ => Want::Live,
            };
            completer(move |c| vm_services(c, want, &line_args()))
        }
        _ => None,
    }
}

/// Which environments and services `vk dev <dev>` acts on, given the words on the line.
fn dev_want(dev: &str, args: &[OsString]) -> Want {
    match dev {
        "stop" | "service down" | "service reboot" => Want::Live,
        "delete" if has_flag(args, "--force", 'f') => Want::Any,
        "start" | "delete" | "gc" | "reset" | "service up" => Want::AtRest,
        // `exec` and `shell` bring the environment up first.
        _ => Want::Any,
    }
}

/// Which VMs a command acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    /// running, starting, stopping, or a live primary's service with unknown state
    Live,
    /// stopped, or never booted
    AtRest,
    Any,
}

impl Want {
    fn admits(self, status: &str) -> bool {
        match self {
            Want::Live => is_live(status),
            Want::AtRest => matches!(status, "stopped" | "never booted"),
            Want::Any => true,
        }
    }
}

/// A live primary's service has status `-` when no unit state is available.
fn is_live(status: &str) -> bool {
    matches!(status, "running" | "starting" | "stopping" | "-")
}

/// Which `vk list` rows a `vk <verb> REF` can act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Refs {
    want: Want,
    /// whether it takes a compose service, `NAME/SERVICE`
    services: bool,
    /// the only kind of VM it takes, when it takes one kind
    kind: Option<&'static str>,
}

/// The verbs whose REF must be live; [`refs_of`] names the others it narrows.
const LIVE_VERBS: &[&str] = &[
    "stop",
    "exec",
    "ping",
    "publish",
    "console",
    "cp",
    "ssh",
    "ssh-config",
    "vnc",
];
const LIVE_PRIMARY_VERBS: &[&str] = &["reboot", "pause", "resume", "snapshot"];

/// What `vk <verb> REF` takes, given the words on the line.
fn refs_of(verb: &str, args: &[OsString]) -> Refs {
    let refs = |want, services, kind| Refs {
        want,
        services,
        kind,
    };
    match verb {
        v if LIVE_VERBS.contains(&v) => refs(Want::Live, true, None),
        v if LIVE_PRIMARY_VERBS.contains(&v) => refs(Want::Live, false, None),
        // `--force` deletes running VMs too.
        "delete" if has_flag(args, "--force", 'f') => refs(Want::Any, true, None),
        "delete" | "start" => refs(Want::AtRest, true, None),
        // the stopped dev environment to rebuild
        "reset" => refs(Want::AtRest, false, Some("dev")),
        "rename" => refs(Want::Any, false, None),
        _ => refs(Want::Any, true, None),
    }
}

/// What `vk <verb> REF` completes to: the `vk list` rows it can act on, by name and by pid,
/// or a directory.
fn vm_ref(verb: &str) -> impl Fn(&OsStr) -> Vec<CompletionCandidate> + Send + Sync + 'static {
    let verb = verb.to_string();
    move |current: &OsStr| {
        let Some(word) = current.to_str() else {
            return PathCompleter::dir().complete(current);
        };
        if ["/", "./", "../", "~"].iter().any(|p| word.starts_with(p))
            || word == "."
            || word == ".."
        {
            return PathCompleter::dir().complete(current);
        }
        let found = ref_items(&vm_rows(), word, refs_of(&verb, &line_args()));
        if found.is_empty() && !word.is_empty() {
            // A bare word may also be a project directory below the current one.
            return PathCompleter::dir().complete(current);
        }
        (found.into_iter())
            .map(|(value, help)| CompletionCandidate::new(value).help(Some(help.into())))
            .collect()
    }
}

/// Match eligible VM names by prefix. A leading digit also matches the managing
/// `vk run` pid or `PID/SERVICE`. Live rows come first, in list order within each group.
fn ref_items(rows: &[Value], word: &str, want: Refs) -> Vec<(String, String)> {
    let by_pid = word.starts_with(|c: char| c.is_ascii_digit());
    // `vk list` puts each primary's services right after it.
    let mut primary_pid = None;
    let mut out: Vec<(bool, String, String)> = Vec::new();
    for r in rows {
        let (Some(name), Some(kind)) = (r["name"].as_str(), r["kind"].as_str()) else {
            continue;
        };
        let status = r["status"].as_str().unwrap_or_default();
        let is_service = kind == "service";
        if !is_service {
            primary_pid = r["pid"].as_u64();
        }
        if !want.want.admits(status)
            || (is_service && !want.services)
            || want.kind.is_some_and(|k| k != kind)
        {
            continue;
        }
        let mut help = vec![status.to_string()];
        help.extend(r["image"].as_str().map(str::to_string));
        help.extend(json_path(&r["project"]).map(|p| tilde(&p)));
        let at_rest = !is_live(status);
        if name.starts_with(word) {
            out.push((at_rest, name.to_string(), help.join(" · ")));
        }
        if !by_pid {
            continue;
        }
        // PID/SERVICE uses the primary's managing pid. The service row holds its VMM's pid.
        let pid = match is_service {
            false => r["pid"].as_u64().map(|p| p.to_string()),
            true => (primary_pid.zip(name.split_once('/')))
                .map(|(pid, (_, service))| format!("{pid}/{service}")),
        };
        // An unnamed primary is listed by its pid already.
        if let Some(pid) = pid.filter(|p| p.starts_with(word) && p != name) {
            let help = format!("{name} · {}", help.join(" · "));
            out.push((at_rest, pid, help));
        }
    }
    out.sort_by_key(|(at_rest, ..)| *at_rest);
    out.into_iter().map(|(_, v, h)| (v, h)).collect()
}

/// The compose services of the VMs on the line, by name or pid, or of every VM when none
/// is, for `--service`: the part after `NAME/` of the service rows `want` admits.
fn vm_services(current: &OsStr, want: Want, args: &[OsString]) -> Vec<CompletionCandidate> {
    candidates(current, service_items_of(&vm_rows(), want, args))
}

fn service_items_of(
    rows: &[Value],
    want: Want,
    args: &[OsString],
) -> Vec<(String, Option<String>)> {
    let on_line = |name: &str, pid: &Option<String>| {
        args.iter()
            .any(|a| a == name || pid.as_ref().is_some_and(|p| a == p.as_str()))
    };
    // Each service with its primary's name and pid: `vk list` puts a primary's services
    // right after it. Once a VM is on the line, only its services are offered, even if
    // none of them is in the wanted state.
    let mut primary_pid = None;
    let mut named = false;
    let mut services: Vec<(&str, Option<String>, &str, &str)> = Vec::new();
    for r in rows {
        if r["kind"] != "service" {
            primary_pid = r["pid"].as_u64().map(|p| p.to_string());
            named |= r["name"].as_str().is_some_and(|n| on_line(n, &primary_pid));
            continue;
        }
        let Some((parent, service)) = r["name"].as_str().and_then(|n| n.split_once('/')) else {
            continue;
        };
        let status = r["status"].as_str().unwrap_or_default();
        if want.admits(status) {
            services.push((parent, primary_pid.clone(), service, status));
        }
    }
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for (parent, pid, service, status) in services {
        if (named && !on_line(parent, &pid)) || out.iter().any(|(s, _)| s == service) {
            continue;
        }
        out.push((service.to_string(), Some(format!("{parent} · {status}"))));
    }
    out
}

/// Per-operation socket timeout when querying a service manager. If the query fails,
/// the VM list falls back to declared services with a boot record.
const UNIT_TIMEOUT: Duration = Duration::from_millis(300);

/// `vk list --json --no-sizes`: the names and states the REF commands read.
fn vm_rows() -> Vec<Value> {
    silence_stderr();
    let opts = vms::ListOpts {
        json: true,
        sizes: false,
        unit_timeout: Some(UNIT_TIMEOUT),
        ..Default::default()
    };
    (vms::list_report(opts).ok())
        .and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default()
}

/// A path `vk list --json` gives, as a string or, when it is not UTF-8, as its bytes.
fn json_path(v: &Value) -> Option<PathBuf> {
    if v.is_null() {
        return None;
    }
    vk_run::names::os_string::deserialize::<PathBuf, _>(v.clone()).ok()
}

/// `$HOME/x` as `~/x`.
fn tilde(path: &Path) -> String {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    match home.as_ref().map(|h| path.strip_prefix(h)) {
        Some(Ok(rest)) if rest.as_os_str().is_empty() => "~".into(),
        Some(Ok(rest)) => format!("~/{}", rest.display()),
        _ => path.display().to_string(),
    }
}

/// The words of the line being completed, as clap_complete passes them after `--`.
fn line_args() -> Vec<OsString> {
    let mut args = std::env::args_os().skip_while(|a| a != "--");
    args.next();
    args.collect()
}

/// The value of the last `--flag VALUE` or `--flag=VALUE` among `args`, when not empty.
fn flag(args: &[OsString], name: &str) -> Option<OsString> {
    use std::os::unix::ffi::OsStrExt as _;
    let eq = format!("{name}=");
    let value = args.iter().enumerate().rev().find_map(|(i, a)| {
        match a.as_bytes().strip_prefix(eq.as_bytes()) {
            Some(v) => Some(OsStr::from_bytes(v).to_owned()),
            None => (a == name).then(|| args.get(i + 1).cloned()).flatten(),
        }
    })?;
    (!value.is_empty()).then_some(value)
}

/// A path typed on the line, with a leading `~` the shell has not expanded yet: completion
/// sees the words as typed.
fn home_path(word: OsString) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    match (word.as_bytes(), home) {
        (b"~", Some(home)) => home.into(),
        ([b'~', b'/', rest @ ..], Some(home)) => Path::new(&home).join(OsStr::from_bytes(rest)),
        _ => word.into(),
    }
}

/// Whether `args` hold `long`, or `short` alone or among other short flags (`-fy`).
fn has_flag(args: &[OsString], long: &str, short: char) -> bool {
    args.iter().any(|a| {
        a == long
            || a.to_str().is_some_and(|a| {
                a.strip_prefix('-').is_some_and(|s| {
                    !s.starts_with('-')
                        && s.chars().all(|c| c.is_ascii_alphabetic())
                        && s.contains(short)
                })
            })
    })
}

/// The workspace config `vk dev` would read from `cwd`, given the `--workspace` and
/// `--dev-config` among `args`.
fn dev_config_in(cwd: &Path, args: &[OsString]) -> Option<config::Loaded> {
    let workspace = config::chosen_workspace(
        flag(args, "--workspace").map(home_path),
        std::env::var_os(config::WORKSPACE_ENV),
    );
    let dev_config = flag(args, "--dev-config").map(home_path);
    let files = config::discover(cwd, workspace.as_deref(), dev_config.as_deref()).ok()?;
    config::load(files).ok()
}

/// The workspace config of the line being completed.
fn dev_config() -> Option<config::Loaded> {
    silence_stderr();
    dev_config_in(&std::env::current_dir().ok()?, &line_args())
}

/// The environment the line being completed works in.
fn dev_environment(args: &[OsString]) -> String {
    (flag(args, "--environment").and_then(|e| e.into_string().ok())).unwrap_or_else(|| "dev".into())
}

fn candidates(
    current: &OsStr,
    items: impl IntoIterator<Item = (String, Option<String>)>,
) -> Vec<CompletionCandidate> {
    let word = current.to_str().unwrap_or_default();
    items
        .into_iter()
        .filter(|(value, _)| value.starts_with(word))
        .map(|(value, help)| CompletionCandidate::new(value).help(help.map(Into::into)))
        .collect()
}

/// `text` on one line, shortened: zsh and fish read one candidate per line.
fn one_line(text: &str) -> String {
    const MAX: usize = 60;
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(MAX) {
        Some((end, _)) => format!("{}…", &line[..end]),
        None => line,
    }
}

fn dev_environments(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(loaded) = dev_config() else {
        return Vec::new();
    };
    let dev = loaded.schema.dev.iter().map(|_| "dev".to_string());
    let others = loaded.schema.environments.keys().cloned();
    candidates(current, dev.chain(others).map(|e| (e, None)))
}

/// Enabled tasks and their commands, when configured.
fn task_items(loaded: &config::Loaded, environment: &str) -> Vec<(String, Option<String>)> {
    let Ok(env) = loaded.environment(environment) else {
        return Vec::new();
    };
    (env.tasks.iter())
        .filter(|(_, t)| t.enabled)
        .map(|(name, t)| {
            let help = t.run.as_ref().map(|run| match run {
                config::Command::Shell(s) => one_line(s),
                config::Command::Argv(argv) => one_line(&argv.join(" ")),
            });
            (name.clone(), help)
        })
        .collect()
}

fn dev_tasks(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(loaded) = dev_config() else {
        return Vec::new();
    };
    candidates(current, task_items(&loaded, &dev_environment(&line_args())))
}

fn dev_endpoints(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(loaded) = dev_config() else {
        return Vec::new();
    };
    let Ok(env) = loaded.environment(&dev_environment(&line_args())) else {
        return Vec::new();
    };
    let endpoints = (env.endpoints.iter())
        .filter(|(_, e)| e.enabled && e.scheme.is_some())
        .map(|(name, e)| {
            let mut help = e.scheme.clone().unwrap_or_default();
            if let Some(port) = e.target {
                help.push_str(&format!(" · port {port}"));
            }
            if let Some(service) = &e.service {
                help.push_str(&format!(" · {service}"));
            }
            (name.clone(), Some(one_line(&help)))
        });
    candidates(current, endpoints)
}

/// VM name from `vk list`, workspace environment name, and status.
type DevVm = (String, String, String);

/// Workspace VMs and the selected environment's declared secondary services.
/// A service without a matching status row defaults to `stopped`.
fn dev_inventory() -> (Vec<DevVm>, Vec<(String, String)>) {
    let Some(loaded) = dev_config() else {
        return Default::default();
    };
    let Ok(workspace) = std::fs::canonicalize(&loaded.files.workspace) else {
        return Default::default();
    };
    let env = dev_environment(&line_args());
    let rows = vm_rows();
    let path_is = |v: &Value, want: &Path| json_path(v).is_some_and(|p| vms::canonical(&p) == want);
    let vms: Vec<DevVm> = (rows.iter())
        .filter(|r| r["kind"] == "dev" && path_is(&r["project"], &workspace))
        .filter_map(|r| {
            let name = r["name"].as_str()?.to_string();
            let environment = r["environment"].as_str().unwrap_or_default().to_string();
            let status = r["status"].as_str().unwrap_or_default().to_string();
            Some((name, environment, status))
        })
        .collect();
    // The primary is the row on the environment's state dir, whatever it is named.
    let state_dir = plan::derived_state_dir(&workspace, &env).map(|d| vms::canonical(&d));
    let primary = (rows.iter())
        .filter(|r| r["kind"] == "dev")
        .find(|r| {
            state_dir
                .as_ref()
                .is_ok_and(|d| path_is(&r["state_dir"], d))
        })
        .and_then(|r| r["name"].as_str());
    let status_of = |service: &str| {
        let row = format!("{}/{service}", primary?);
        let row = rows.iter().find(|r| r["name"].as_str() == Some(&row))?;
        Some(row["status"].as_str()?.to_string())
    };
    // Only this environment's compose file is read; a broken one means no services.
    let declared = crate::devcli::declared_environment(&loaded, &workspace, env);
    let services = (declared.map(|d| d.services).unwrap_or_default().into_iter())
        .map(|s| {
            let status = status_of(&s).unwrap_or_else(|| "stopped".into());
            (s, status)
        })
        .collect();
    (vms, services)
}

fn service_items(services: Vec<(String, String)>, want: Want) -> Vec<(String, Option<String>)> {
    (services.into_iter())
        .filter(|(_, status)| want.admits(status))
        .map(|(s, status)| (s, Some(format!("service · {status}"))))
        .collect()
}

fn vm_items(vms: Vec<DevVm>, want: Want) -> Vec<(String, Option<String>)> {
    (vms.into_iter())
        .filter(|(.., status)| want.admits(status))
        .map(|(name, env, status)| (name, Some(format!("{env} · {status}"))))
        .collect()
}

fn dev_services(current: &OsStr, want: Want) -> Vec<CompletionCandidate> {
    candidates(current, service_items(dev_inventory().1, want))
}

fn dev_vms(current: &OsStr, want: Want) -> Vec<CompletionCandidate> {
    candidates(current, vm_items(dev_inventory().0, want))
}

/// What `vk dev up`, `start`, `stop`, `restart`, `delete` and `list` take by name: the
/// environment's compose services, or this workspace's environments.
fn dev_targets(current: &OsStr, want: Want) -> Vec<CompletionCandidate> {
    let (vms, services) = dev_inventory();
    let items = service_items(services, want);
    candidates(current, items.into_iter().chain(vm_items(vms, want)))
}

/// Warnings from reading the VMs and the config are noise in the middle of a command line.
fn silence_stderr() {
    // SAFETY: plain fd calls on a descriptor this function opened and closes.
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if null >= 0 {
            libc::dup2(null, 2);
            libc::close(null);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cli() -> Command {
        attach(<crate::Cli as clap::CommandFactory>::command(), "")
    }

    fn completes(cmd: &Command, path: &[&str], id: &str) -> bool {
        let sub = path.iter().fold(cmd, |c, n| c.find_subcommand(n).unwrap());
        let arg = sub.get_arguments().find(|a| a.get_id() == id).unwrap();
        arg.get::<ArgValueCompleter>().is_some()
    }

    fn args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn vm_and_dev_args_complete() {
        let cmd = cli();
        assert!(completes(&cmd, &["stop"], "targets"));
        assert!(completes(&cmd, &["exec"], "target"));
        assert!(completes(&cmd, &["exec"], "service"));
        assert!(completes(&cmd, &["logs"], "service"));
        assert!(completes(&cmd, &["cp"], "target"));
        assert!(completes(&cmd, &["dev"], "environment"));
        assert!(completes(&cmd, &["dev", "task"], "name"));
        assert!(completes(&cmd, &["dev", "open"], "name"));
        assert!(completes(&cmd, &["dev", "exec"], "service"));
        assert!(completes(&cmd, &["dev", "stop"], "names"));
        assert!(completes(&cmd, &["dev", "service", "up"], "name"));
        assert!(!completes(&cmd, &["run"], "target"));
    }

    #[test]
    fn every_ref_completes() {
        fn walk(cmd: &Command, path: &str) {
            for a in cmd.get_arguments() {
                if a.get_value_names().is_some_and(|v| v == ["REF"]) {
                    assert!(
                        a.get::<ArgValueCompleter>().is_some(),
                        "{path} {}",
                        a.get_id()
                    );
                }
            }
            // `vk dev`'s REFs are images, not VMs.
            for sub in cmd.get_subcommands().filter(|s| s.get_name() != "dev") {
                walk(sub, &format!("{path} {}", sub.get_name()));
            }
        }
        walk(&cli(), "vk");
    }

    #[test]
    fn ref_verbs_are_commands() {
        let cmd = cli();
        let verbs = LIVE_VERBS.iter().chain(LIVE_PRIMARY_VERBS);
        for verb in verbs.chain(&["start", "delete", "reset", "rename"]) {
            assert!(
                cmd.get_subcommands().any(|c| c.get_name() == *verb),
                "{verb}"
            );
        }
    }

    #[test]
    fn refs_follow_the_verb() {
        let none = args(&[]);
        assert_eq!(refs_of("ping", &none).want, Want::Live);
        assert_eq!(refs_of("delete", &none).want, Want::AtRest);
        assert_eq!(refs_of("delete", &args(&["-f"])).want, Want::Any);
        assert_eq!(refs_of("delete", &args(&["-yf"])).want, Want::Any);
        assert_eq!(refs_of("delete", &args(&["--force"])).want, Want::Any);
        assert_eq!(refs_of("delete", &args(&["--format"])).want, Want::AtRest);
        let reset = refs_of("reset", &none);
        assert_eq!((reset.want, reset.kind), (Want::AtRest, Some("dev")));
        assert!(!refs_of("reboot", &none).services);
        assert_eq!(dev_want("exec", &none), Want::Any);
        assert_eq!(dev_want("delete", &none), Want::AtRest);
        assert_eq!(dev_want("delete", &args(&["--force"])), Want::Any);
    }

    fn rows() -> Vec<Value> {
        json!([
            {"name": "web", "kind": "run", "status": "running", "pid": 4242,
             "parent": null, "image": "alpine", "project": "/w/web"},
            {"name": "web/db", "kind": "service", "status": "running", "pid": 5151,
             "parent": "web", "project": "/w/web"},
            {"name": "9front", "kind": "run", "status": "stopped", "pid": null,
             "parent": null, "project": null},
            {"name": "app", "kind": "dev", "status": "stopped", "pid": null,
             "parent": null, "project": {"bytes": [47, 119, 47, 255]}},
            {"name": "api", "kind": "dev", "status": "running", "pid": 77,
             "parent": null, "project": "/w/api"},
            {"name": "4300", "kind": "run", "status": "running", "pid": 4300,
             "parent": null, "project": "/w/anon"},
            {"name": "4300/db", "kind": "service", "status": "-", "pid": null,
             "parent": "4300", "project": "/w/anon"},
            {"name": "web", "kind": "run", "status": "stopped", "pid": null,
             "parent": null, "project": "/w/other"},
            {"name": "web/cache", "kind": "service", "status": "stopped", "pid": null,
             "parent": "web", "project": "/w/other"},
        ])
        .as_array()
        .unwrap()
        .clone()
    }

    fn values(items: Vec<(String, String)>) -> Vec<String> {
        items.into_iter().map(|(v, _)| v).collect()
    }

    #[test]
    fn ref_items_filter_and_order() {
        let rows = rows();
        let any = refs_of("list", &[]);
        // live first, each group in list order
        assert_eq!(
            values(ref_items(&rows, "", any)),
            [
                "web",
                "web/db",
                "api",
                "4300",
                "4300/db",
                "9front",
                "app",
                "web",
                "web/cache"
            ]
        );
        let live = refs_of("stop", &[]);
        assert_eq!(
            values(ref_items(&rows, "", live)),
            ["web", "web/db", "api", "4300", "4300/db"]
        );
        let primaries = refs_of("reboot", &[]);
        assert_eq!(values(ref_items(&rows, "w", primaries)), ["web"]);
        let reset = refs_of("reset", &[]);
        assert_eq!(values(ref_items(&rows, "", reset)), ["app"]);
        // a non-UTF-8 project still shows
        assert!(ref_items(&rows, "app", reset)[0].1.contains("/w/"));
    }

    #[test]
    fn ref_items_by_pid() {
        let rows = rows();
        let any = refs_of("list", &[]);
        // A service is named by its own primary's pid, never its VMM's nor that of another
        // primary of the same name; an unnamed primary is offered once.
        assert_eq!(
            values(ref_items(&rows, "4", any)),
            ["4242", "4242/db", "4300", "4300/db"]
        );
        assert!(ref_items(&rows, "5", any).is_empty());
        // Names starting with a digit still complete.
        assert_eq!(values(ref_items(&rows, "9", any)), ["9front"]);
        let (_, help) = &ref_items(&rows, "42", any)[0];
        assert!(help.starts_with("web · running · alpine"), "{help}");
    }

    #[test]
    fn services_follow_the_line() {
        let rows = rows();
        let items = |want, words: &[&str]| -> Vec<String> {
            service_items_of(&rows, want, &args(words))
                .into_iter()
                .map(|(s, _)| s)
                .collect()
        };
        assert_eq!(items(Want::Live, &[]), ["db"]);
        assert_eq!(items(Want::Live, &["exec", "web"]), ["db"]);
        assert_eq!(items(Want::Any, &[]), ["db", "cache"]);
        assert_eq!(items(Want::Any, &["exec", "web"]), ["db", "cache"]);
        // a primary on the line by its pid
        assert_eq!(items(Want::Any, &["exec", "4242"]), ["db"]);
        assert_eq!(items(Want::AtRest, &[]), ["cache"]);
        // a VM on the line with no service in that state: none, not every VM's
        assert!(items(Want::AtRest, &["exec", "api"]).is_empty());
    }

    #[test]
    fn flag_reads_the_line() {
        let a = args(&["dev", "--environment", "ci", "--environment=qa", "task", ""]);
        assert_eq!(flag(&a, "--environment"), Some("qa".into()));
        let a = args(&["dev", "--environment=qa", "--environment", "ci"]);
        assert_eq!(flag(&a, "--environment"), Some("ci".into()));
        // the word being completed: no value yet
        assert_eq!(
            flag(&args(&["dev", "--environment", ""]), "--environment"),
            None
        );
        assert_eq!(
            flag(&args(&["dev", "--environment"]), "--environment"),
            None
        );
        assert_eq!(flag(&args(&["dev"]), "--environment"), None);
        use std::os::unix::ffi::OsStrExt as _;
        let odd = OsStr::from_bytes(b"--workspace=/w/\xff").to_owned();
        assert_eq!(flag(&[odd], "--workspace").unwrap().as_bytes(), b"/w/\xff");
    }

    #[test]
    fn home_path_expands_tilde() {
        let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
            return;
        };
        assert_eq!(home_path("~".into()), Path::new(&home));
        assert_eq!(home_path("~/ws".into()), Path::new(&home).join("ws"));
        assert_eq!(home_path("~ws".into()), Path::new("~ws"));
        assert_eq!(home_path("/ws".into()), Path::new("/ws"));
    }

    /// The keys the completers read are those `vk list --json` writes.
    #[test]
    fn list_rows_carry_the_keys_read() {
        use vk_run::vmlist::{Kind, Known, STOPPED, rows};
        let known = Known {
            name: "app".into(),
            dir: "/s/app".into(),
            kind: Kind::Dev,
            status: STOPPED,
            attention: None,
            stale_record: false,
            last: None,
            project: Some("/w/app".into()),
            environment: Some("dev".into()),
        };
        let row = serde_json::to_value(rows(&[], &[known], 0)).unwrap()[0].clone();
        let keys = [
            "name",
            "kind",
            "status",
            "parent",
            "pid",
            "image",
            "project",
            "environment",
            "state_dir",
        ];
        for key in keys {
            assert!(row.get(key).is_some(), "{key}");
        }
        assert_eq!(row["kind"], "dev");
        assert_eq!(json_path(&row["state_dir"]).unwrap(), Path::new("/s/app"));
    }

    #[test]
    fn help_stays_on_one_line() {
        assert_eq!(
            one_line("set -e\n  make\n  make test\n"),
            "set -e make make test"
        );
        let long = "é".repeat(80);
        assert_eq!(one_line(&long).chars().count(), 61);
    }

    #[test]
    fn tilde_abbreviates_home() {
        let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
            return;
        };
        let home = PathBuf::from(home);
        assert_eq!(tilde(&home), "~");
        assert_eq!(tilde(&home.join("p")), "~/p");
        assert_eq!(tilde(Path::new("/nowhere/p")), "/nowhere/p");
    }

    #[test]
    fn startup_files() {
        let env = |pairs: &'static [(&str, &str)]| {
            move |v: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == v)
                    .map(|(_, x)| OsString::from(*x))
            }
        };
        let home = env(&[("HOME", "/h")]);
        assert_eq!(
            Shell::Bash.startup_file(home).unwrap(),
            Path::new("/h/.bashrc")
        );
        assert_eq!(
            Shell::Zsh.startup_file(home).unwrap(),
            Path::new("/h/.zshrc")
        );
        assert_eq!(
            Shell::Fish.startup_file(home).unwrap(),
            Path::new("/h/.config/fish/completions/vk.fish")
        );
        let set = env(&[("HOME", "/h"), ("ZDOTDIR", "/z"), ("XDG_CONFIG_HOME", "/x")]);
        assert_eq!(
            Shell::Zsh.startup_file(set).unwrap(),
            Path::new("/z/.zshrc")
        );
        assert_eq!(
            Shell::Fish.startup_file(set).unwrap(),
            Path::new("/x/fish/completions/vk.fish")
        );
        assert!(Shell::Bash.startup_file(env(&[("HOME", "")])).is_err());
        assert_eq!(Shell::Zsh.name(), "zsh");
    }

    #[test]
    fn install_adds_the_line_once() {
        let tmp = crate::testutil::scratch("completion");
        let rc = tmp.0.join(".bashrc");
        std::fs::write(&rc, "alias ll='ls -l'").unwrap();
        assert!(install_into(Shell::Bash, &rc).unwrap().starts_with("added"));
        assert!(
            install_into(Shell::Bash, &rc)
                .unwrap()
                .starts_with("already")
        );
        let text = std::fs::read_to_string(&rc).unwrap();
        assert_eq!(
            text,
            format!("alias ll='ls -l'\n\n{MARKER}\n{}\n", Shell::Bash.line())
        );

        // An edited line counts as installed.
        std::fs::write(&rc, "source <(VK_COMPLETE=bash ~/bin/vk)\n").unwrap();
        assert!(install_into(Shell::Bash, &rc).unwrap().contains("(edited)"));

        // a new file, in a directory that does not exist yet, ending in a newline
        let zshrc = tmp.0.join("zdot/.zshrc");
        assert!(
            install_into(Shell::Zsh, &zshrc)
                .unwrap()
                .contains("compinit")
        );
        assert_eq!(
            std::fs::read_to_string(&zshrc).unwrap(),
            format!("{MARKER}\n{}\n", Shell::Zsh.line())
        );
        let ended = tmp.0.join("ended");
        std::fs::write(&ended, "x\n").unwrap();
        install_into(Shell::Bash, &ended).unwrap();
        assert!(
            std::fs::read_to_string(&ended)
                .unwrap()
                .starts_with("x\n\n#")
        );

        // what cannot be read is an error
        let dir = tmp.0.join("dir");
        std::fs::create_dir(&dir).unwrap();
        assert!(install_into(Shell::Bash, &dir).is_err());

        let fish = tmp.0.join("fish/completions/vk.fish");
        install_into(Shell::Fish, &fish).unwrap();
        assert_eq!(
            std::fs::read_to_string(&fish).unwrap(),
            "VK_COMPLETE=fish vk | source\n"
        );
        assert!(
            install_into(Shell::Fish, &fish)
                .unwrap()
                .starts_with("already")
        );
        std::fs::write(&fish, "complete -c vk -f\n").unwrap();
        assert!(install_into(Shell::Fish, &fish).is_err());
    }

    #[test]
    fn script_calls_back_vk_on_path() {
        for shell in Shell::value_variants() {
            let script = script(*shell).unwrap();
            assert!(script.contains("VK_COMPLETE"), "{shell:?}");
        }
    }

    #[test]
    fn engine_completes_values() {
        let names = |line: &[&str]| -> Vec<String> {
            let words: Vec<OsString> = line.iter().map(OsString::from).collect();
            let index = words.len() - 1;
            clap_complete::engine::complete(&mut cli(), words, index, None)
                .unwrap()
                .into_iter()
                .map(|c| c.get_value().to_string_lossy().into_owned())
                .filter(|v| !v.starts_with('-'))
                .collect()
        };
        assert_eq!(names(&["vk", "completion", ""]), ["bash", "zsh", "fish"]);
        assert_eq!(names(&["vk", "completion", "z"]), ["zsh"]);
    }

    #[test]
    fn tasks_of_a_workspace() {
        let tmp = crate::testutil::scratch("completion-tasks");
        std::fs::create_dir_all(tmp.0.join(".virtkit")).unwrap();
        std::fs::write(
            tmp.0.join(config::CONFIG_FILE),
            "schema = 1\n[dev]\nimage = \"x\"\n\
             [dev.tasks.build]\nrun = \"\"\"\nset -e\nmake\n\"\"\"\n\
             [dev.tasks.test]\nrun = [\"make\", \"test\"]\n",
        )
        .unwrap();
        let ws = format!("--workspace={}", tmp.0.display());
        let loaded = dev_config_in(Path::new("/"), &args(&["dev", &ws, "task", ""])).unwrap();
        assert_eq!(
            task_items(&loaded, "dev"),
            [
                ("build".to_string(), Some("set -e make".to_string())),
                ("test".to_string(), Some("make test".to_string())),
            ]
        );
        assert!(task_items(&loaded, "nope").is_empty());
    }
}
