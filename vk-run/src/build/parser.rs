//! Dockerfile → instruction stream.
//!
//! `vk_hub_proto::dockerfile` splits instruction lines for both this parser and the hub's
//! definition reader using BuildKit's continuation and parser directive rules. The parser
//! models FROM, RUN, COPY, ARG, ENV, WORKDIR, USER, LABEL, ENTRYPOINT and CMD. For other
//! known instructions, `Other` preserves the uppercase name and trimmed arguments for the
//! planner and executor. The parser rejects unknown keywords. A standalone `RUN <<EOF`
//! supplies a script. A command such as `RUN cat > f <<'EOF'` receives the body on stdin.
//! The parser rejects `#!` scripts and heredocs on COPY, ADD and ONBUILD. The build
//! rejects RUN heredocs on Windows or
//! under a nondefault SHELL. The surveyed images use neither ADD nor ONBUILD, so the
//! parser leaves both unimplemented (see the feature survey).

use anyhow::{Context, Result, bail};
use vk_hub_proto::dockerfile::{
    DEFAULT_ESCAPE, HINT_PREFIX, Heredoc, escape_token, heredoc_word, logical_lines,
};

/// A parsed Dockerfile: its instruction stream in source order.
#[derive(Debug, Clone)]
pub struct Dockerfile {
    pub instructions: Vec<Instruction>,
    /// The `# escape=` token, which the build needs to process the words kept raw here.
    pub escape: char,
    /// Whether an `# escape=` directive chose `escape`, even to restate the default.
    pub escape_declared: bool,
}

/// One instruction. `Other` stores recognised but unmodelled instructions.
/// ENV and LABEL pairs, ARG defaults, WORKDIR, USER and COPY/ADD paths retain Dockerfile
/// quoting and escapes for [`super::interp::process_word`]. JSON arrays are decoded first.
#[derive(Debug, Clone, PartialEq)]
pub enum Instruction {
    From(From),
    Run(Run),
    Copy(Copy),
    Arg {
        name: String,
        default: Option<String>,
    },
    Env(Vec<(String, String)>),
    Workdir(String),
    User(String),
    Label(Vec<(String, String)>),
    Entrypoint(Cmdline),
    Cmd(Cmdline),
    Other {
        name: String,
        args: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct From {
    pub image: String,
    pub as_name: Option<String>,
    pub platform: Option<String>,
    /// `FROM --kernel=image`: run this stage's RUN steps on the kernel in its base image
    /// (the preinit boot `vk run --kernel image` uses), not vk's embedded build kernel — so
    /// a RUN can partition disks, mkfs.btrfs, etc. The base must already carry a kernel.
    pub image_kernel: bool,
    /// Unmodelled `(name, value)` flags: before the image, as Docker
    /// writes them, or between the image and `AS`, where a long `FROM winiso:` or `iso:` puts
    /// its flags on continuation lines. A build of a bundle reads them; an image build refuses
    /// them. Not in the image build's cache key: a flag it starts honouring moves to a field of
    /// its own, keyed by `canonical()`.
    pub extra_flags: Vec<(String, String)>,
    /// How big a guest this stage's RUN steps want, from a `# vk:` line above its `FROM`.
    /// Sizing only: it never reaches a cache key, so the same stage built at 2G and at 8G
    /// is the same stage.
    pub guest: GuestHint,
}

/// What a `# vk: mem=8G cpus=16` line above a `FROM` asks for: this stage's build guest,
/// sized against the `[build] mem` / `[build] cpus` every other stage gets.
///
/// It rides a comment rather than the `FROM` line so the Dockerfile still builds with
/// `docker build`, and so the sizing cannot reach the instruction stream that cache keys
/// are computed from — a stage's identity is what it produces, which a guest size does not
/// change. Unset fields keep the build-wide default.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct GuestHint {
    /// Guest RAM, in the `[build] mem` grammar (`8G`, `512M`, bare MiB).
    pub mem: Option<String>,
    /// Guest vCPUs.
    pub cpus: Option<u32>,
    /// The directives of a Windows or `iso:` stage ([`WINDOWS_HINTS`]) as written. Each build
    /// rejects those it does not support.
    pub windows: Vec<(String, String)>,
    /// The egress this stage's RUN steps declare they need (`allow-ip=`, `allow-name=`);
    /// `None` where the stage declares none.
    pub egress: Option<StageEgress>,
}

/// What a stage's `# vk: allow-ip=… allow-name=…` lines declare its RUN steps reach: the
/// union of every value given, as `--build-allow-ip` / `--build-allow-name` read them. A stage
/// that declares any is held to it on top of the build's own policy, and an empty value
/// declares nothing more, so `allow-name=` alone declares no network at all. Like the sizing,
/// it never reaches a cache key: a stage restored from the cache ran under whatever it
/// declared then.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StageEgress {
    pub ips: Vec<String>,
    pub names: Vec<String>,
}

/// The `# vk:` keys only a Windows stage reads, except `disk` and `firmware`, which an `iso:`
/// stage reads too.
const WINDOWS_HINTS: [&str; 8] = [
    "disk",
    "firmware",
    "tpm",
    "hyperv",
    "generalize",
    "activate",
    "warm",
    "qga",
];

/// The `# vk:` keys declaring a stage's egress, each a comma-separated list.
const ALLOW_IP: &str = "allow-ip";
const ALLOW_NAME: &str = "allow-name";

#[derive(Debug, Clone, PartialEq)]
pub struct Run {
    pub cmd: Cmdline,
    pub mounts: Vec<Mount>,
    pub network: Option<String>,
    pub security: Option<String>,
    /// Unmodelled `(name, value)` flags (a Windows build's
    /// `--reboot` and `--timeout`). A Linux build refuses them. Not in the Linux cache key:
    /// a flag the Linux build starts honouring moves to a field of its own, keyed by
    /// `canonical()`.
    pub extra_flags: Vec<(String, String)>,
    /// Opening command after RUN flags, used for progress and diagnostics. The cache key
    /// includes `cmd` and this field's presence, which selects the heredoc wrapper.
    pub heredoc: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Copy {
    pub sources: Vec<String>,
    pub dest: String,
    /// Whether the paths came from a JSON array. Not in the cache key.
    pub json: bool,
    /// `--from=<stage|image>` (a build stage by name/index, or an external image).
    pub from: Option<String>,
    pub chown: Option<String>,
    pub chmod: Option<String>,
    pub link: bool,
    /// Set for `ADD`, which can download URLs and unpack archives.
    pub add: Option<Add>,
    /// Names of flags without a dedicated field.
    pub extra_flags: Vec<String>,
}

/// `ADD` flags and staging state beyond those shared with `COPY`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Add {
    /// `--checksum=sha256:<hex>` pins a single URL source.
    pub checksum: Option<String>,
    /// `--unpack[=bool]` defaults to unpacking local archives and copying remote ones.
    pub unpack: Option<bool>,
    /// Named context for staged sources. The build sets this when it keys the step.
    pub staged: Option<String>,
}

/// A `RUN --mount=…` entry (we keep the raw key/values; the executor interprets them).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Mount {
    pub typ: String,
    pub from: Option<String>,
    pub source: Option<String>,
    pub target: Option<String>,
    pub readonly: bool,
    /// `rw`/`readwrite`: the BuildKit spelling that requests a writable mount. A `from=scratch`
    /// mount is an ephemeral disk-backed scratch and is always writable (that is its purpose), so
    /// `rw` is accepted there but not required; on a stage/context mount — a read-only view of
    /// committed bytes — `rw` is rejected rather than silently ignored.
    pub rw: bool,
    /// `uid=`/`gid=`/`mode=` for a `from=scratch` scratch's root dir (owner, group, octal
    /// mode). A virtkit extension — BuildKit rejects these on `type=bind` mounts — that lets a
    /// non-root `RUN` write to the scratch. Unset = the ext4 default `root:root 0755`. Kept as
    /// raw strings (interpolated like the other fields); parsed by the executor.
    pub uid: Option<String>,
    pub gid: Option<String>,
    pub mode: Option<String>,
    /// `size=` for a `type=tmpfs` mount (a tmpfs `size=` value: `1g`, `512m`, a byte count).
    /// Ignored on other mount types. Unset = the kernel default (½ RAM). Raw string,
    /// interpolated like the other fields; parsed by the executor.
    pub size: Option<String>,
}

/// Shell form (`RUN foo`) vs exec form (`RUN ["foo","bar"]`, a JSON array).
#[derive(Debug, Clone, PartialEq)]
pub enum Cmdline {
    Shell(String),
    Exec(Vec<String>),
}

/// Parse a Dockerfile's text into its instruction stream.
pub fn parse(src: &str) -> Result<Dockerfile> {
    let (logical, trailing) = logical_lines(src).map_err(anyhow::Error::msg)?;
    let declared = escape_token(src).map_err(anyhow::Error::msg)?;
    let escape = declared.unwrap_or(DEFAULT_ESCAPE);
    let mut instructions = Vec::new();
    for line in logical {
        let mut parsed = parse_instruction(&line.text, escape)?;
        let instr = parsed.first_mut().context("internal: no instruction")?;
        if !line.heredocs.is_empty() {
            attach_heredocs(instr, &line.heredocs)?;
        }
        if !line.hints.is_empty() {
            let hint = parse_guest_hints(&line.hints)?;
            match instr {
                Instruction::From(f) => f.guest = hint,
                // A hint can only be about a stage; reject it elsewhere instead of ignoring it.
                other => bail!(
                    "`# {HINT_PREFIX}` is about a stage, so it must precede a FROM; this one \
                     precedes {}",
                    keyword_of(other)
                ),
            }
        }
        instructions.append(&mut parsed);
    }
    if !trailing.is_empty() {
        bail!("`# {HINT_PREFIX}` at the end of the file is about no stage");
    }
    Ok(Dockerfile {
        instructions,
        escape,
        escape_declared: declared.is_some(),
    })
}

/// The keyword a parsed instruction came from, for diagnostics.
pub fn keyword_of(instr: &Instruction) -> &str {
    match instr {
        Instruction::From(_) => "FROM",
        Instruction::Run(_) => "RUN",
        Instruction::Copy(c) if c.add.is_some() => "ADD",
        Instruction::Copy(_) => "COPY",
        Instruction::Arg { .. } => "ARG",
        Instruction::Env(_) => "ENV",
        Instruction::Workdir(_) => "WORKDIR",
        Instruction::User(_) => "USER",
        Instruction::Label(_) => "LABEL",
        Instruction::Entrypoint(_) => "ENTRYPOINT",
        Instruction::Cmd(_) => "CMD",
        Instruction::Other { name, .. } => name,
    }
}

/// Merge the `# vk:` lines above an instruction, rejecting duplicate keys.
fn parse_guest_hints(lines: &[String]) -> Result<GuestHint> {
    let mut hint = GuestHint::default();
    for line in lines {
        for field in line.split_whitespace() {
            let (key, value) = field
                .split_once('=')
                .with_context(|| format!("`# {HINT_PREFIX} {field}`: expected key=value"))?;
            match key {
                "mem" => {
                    if hint.mem.is_some() {
                        bail!("`# {HINT_PREFIX}`: mem given twice");
                    }
                    // Validated here so a typo fails the plan, not the boot half a build in.
                    crate::run::parse_mem_mib(value)
                        .filter(|&m| m > 0)
                        .with_context(|| {
                            format!("`# {HINT_PREFIX} mem={value}`: expected a size like 8G, 512M")
                        })?;
                    hint.mem = Some(value.to_string());
                }
                "cpus" => {
                    if hint.cpus.is_some() {
                        bail!("`# {HINT_PREFIX}`: cpus given twice");
                    }
                    let n: u32 = value.parse().ok().filter(|&n| n >= 1).with_context(|| {
                        format!("`# {HINT_PREFIX} cpus={value}`: expected a count of 1 or more")
                    })?;
                    hint.cpus = Some(n);
                }
                ALLOW_IP | ALLOW_NAME => {
                    let egress = hint.egress.get_or_insert_with(StageEgress::default);
                    let list = if key == ALLOW_IP {
                        &mut egress.ips
                    } else {
                        &mut egress.names
                    };
                    list.extend(
                        value
                            .split(',')
                            .filter(|v| !v.is_empty())
                            .map(str::to_string),
                    );
                }
                key if WINDOWS_HINTS.contains(&key) => {
                    if hint.windows.iter().any(|(k, _)| k == key) {
                        bail!("`# {HINT_PREFIX}`: {key} given twice");
                    }
                    hint.windows.push((key.to_string(), value.to_string()));
                }
                _ => bail!(
                    "`# {HINT_PREFIX}`: unknown key {key:?} (want mem, cpus, {ALLOW_IP}, \
                     {ALLOW_NAME}, or for a bundle {})",
                    WINDOWS_HINTS.join(", ")
                ),
            }
        }
    }
    // Checked as the flags are, so a bad entry fails the plan rather than the stage's boot.
    if let Some(egress) = &hint.egress {
        crate::switch::check_allowlist(
            &egress.ips,
            &egress.names,
            &format!("`# {HINT_PREFIX} {ALLOW_IP}`"),
            &format!("`# {HINT_PREFIX} {ALLOW_NAME}`"),
        )?;
    }
    Ok(hint)
}

/// Match BuildKit's `dispatchRun`. A standalone heredoc supplies the shell script.
/// Otherwise append each body and terminator for the shell to read as a redirection.
fn attach_heredocs(instr: &mut Instruction, docs: &[Heredoc]) -> Result<()> {
    let Instruction::Run(run) = instr else {
        let keyword = keyword_of(instr);
        if keyword == "ONBUILD" {
            bail!("a heredoc on ONBUILD is not supported");
        }
        bail!("a heredoc on {keyword} is not supported; write the file in a RUN instead");
    };
    let Cmdline::Shell(cmd) = &run.cmd else {
        bail!("a heredoc needs RUN's shell form, not its exec form");
    };
    // As buildkit's `MustParseHeredoc`, which takes a word that does not lex for none.
    let alone = matches!(heredoc_word(cmd), Ok(Some(_)));
    let script = match docs {
        [doc] if alone => {
            let body = if doc.chomp {
                doc.content
                    .split_inclusive('\n')
                    .map(|l| l.trim_start_matches('\t'))
                    .collect()
            } else {
                doc.content.clone()
            };
            if body.starts_with("#!") {
                bail!("a RUN heredoc starting with #! is not supported; run the interpreter on it");
            }
            body
        }
        _ => {
            let mut s = cmd.clone();
            for doc in docs {
                s.push('\n');
                s.push_str(&doc.content);
                s.push_str(&doc.name);
            }
            s
        }
    };
    run.heredoc = Some(cmd.clone());
    run.cmd = Cmdline::Shell(script);
    Ok(())
}

/// Match `<KEYWORD> <rest>` case-insensitively on the keyword. `ARG` yields one instruction
/// per variable. Other keywords yield one instruction each.
fn parse_instruction(line: &str, escape: char) -> Result<Vec<Instruction>> {
    let (kw, rest) = match line.split_once(char::is_whitespace) {
        Some((k, r)) => (k, r.trim()),
        None => (line, ""),
    };
    Ok(vec![match kw.to_ascii_uppercase().as_str() {
        "FROM" => Instruction::From(parse_from(rest)?),
        "RUN" => Instruction::Run(parse_run(rest)?),
        "COPY" => Instruction::Copy(parse_copy_as(rest, "COPY", escape)?),
        "ADD" => Instruction::Copy(parse_add(rest, escape)?),
        "ARG" => return parse_arg(rest, escape),
        "ENV" => Instruction::Env(parse_kv(rest, "ENV", escape)?),
        "LABEL" => Instruction::Label(parse_kv(rest, "LABEL", escape)?),
        "WORKDIR" => Instruction::Workdir(rest.to_string()),
        "USER" => Instruction::User(rest.to_string()),
        "ENTRYPOINT" => Instruction::Entrypoint(parse_cmdline(rest)),
        "CMD" => Instruction::Cmd(parse_cmdline(rest)),
        other if UNMODELLED.contains(&other) => Instruction::Other {
            name: other.to_string(),
            args: rest.to_string(),
        },
        _ => bail!("unknown instruction: {kw}"),
    }])
}

/// Known instructions passed to each build as [`Instruction::Other`]. Builds handle
/// instructions such as EXPOSE and Windows SHELL and reject or skip the rest.
const UNMODELLED: [&str; 7] = [
    "EXPOSE",
    "HEALTHCHECK",
    "MAINTAINER",
    "ONBUILD",
    "SHELL",
    "STOPSIGNAL",
    "VOLUME",
];

fn parse_from(rest: &str) -> Result<From> {
    // [--flag=value ...] <image> [--flag=value ...] [AS <name>]
    let (mut flags, words) = split_flags(rest)?;
    let mut it = words.into_iter().peekable();
    let image = it.next().context_msg("FROM needs an image")?;
    while let Some(tok) = it.next_if(|w| w.starts_with("--")) {
        flags.push(flag_kv(&tok)?);
    }
    let as_name = match it.next_if(|w| w.eq_ignore_ascii_case("as")) {
        Some(_) => Some(it.next().context_msg("FROM ... AS needs a stage name")?),
        None => None,
    };
    if let Some(w) = it.next() {
        bail!("FROM: unexpected `{w}` after `FROM <image> [AS <name>]`; use --flag=value");
    }
    if image.is_empty() {
        bail!("FROM needs an image");
    }
    let mut platform = None;
    // `--kernel=image`: run this stage's RUNs on the base image's own kernel (the preinit
    // boot). Mirrors the `vk run --kernel image` CLI. Only `image` is accepted for now.
    let mut image_kernel = false;
    let mut extra_flags = Vec::new();
    for (k, v) in flags {
        match k.as_str() {
            // For `iso:`, `--kernel` names a path in the ISO, checked with the stage's source.
            "kernel" if image.starts_with(crate::iso::SCHEME) => extra_flags.push((k, v)),
            // Docker rejects a repeated flag. Any other valid --kernel sets image_kernel.
            "platform" if platform.is_some() => bail!("FROM: --platform given twice"),
            "kernel" if image_kernel => bail!("FROM: --kernel given twice"),
            "platform" => platform = Some(v),
            "kernel" if v.eq_ignore_ascii_case("image") => image_kernel = true,
            "kernel" => bail!("FROM --kernel: expected `image`, got {v:?}"),
            _ => extra_flags.push((k, v)),
        }
    }
    Ok(From {
        image,
        as_name,
        platform,
        image_kernel,
        extra_flags,
        guest: GuestHint::default(),
    })
}

fn parse_run(rest: &str) -> Result<Run> {
    let (flags, _words) = split_flags(rest)?;
    let mut mounts = Vec::new();
    let mut network = None;
    let mut security = None;
    let mut extra_flags = Vec::new();
    for (k, v) in &flags {
        match k.as_str() {
            "mount" => mounts.push(parse_mount(v)),
            "network" => network = Some(v.clone()),
            "security" => security = Some(v.clone()),
            _ => extra_flags.push((k.clone(), v.clone())),
        }
    }
    // the command is everything after the leading flags, verbatim (shell form) or a
    // JSON array (exec form).
    let cmd = parse_cmdline(strip_leading_flags(rest));
    if matches!(&cmd, Cmdline::Exec(argv) if argv.is_empty()) {
        bail!("RUN []: the exec form names no program");
    }
    Ok(Run {
        cmd,
        mounts,
        network,
        security,
        extra_flags,
        heredoc: None,
    })
}

/// Parse shared `COPY` syntax and use `keyword` in the missing-operand error.
fn parse_copy_as(rest: &str, keyword: &str, escape: char) -> Result<Copy> {
    let (flags, _) = split_flags(rest)?;
    let mut from = None;
    let mut chown = None;
    let mut chmod = None;
    let mut link = false;
    let mut extra_flags = Vec::new();
    for (k, v) in flags {
        match k.as_str() {
            "from" => from = Some(v),
            "chown" => chown = Some(v),
            "chmod" => chmod = Some(v),
            "link" => link = true,
            _ => extra_flags.push(k),
        }
    }
    // exec (JSON-array) form: COPY ["src", ..., "dest"]
    let after = strip_leading_flags(rest);
    let array = if after.trim_start().starts_with('[') {
        parse_json_array(after.trim())
    } else {
        None
    };
    let json = array.is_some();
    let mut paths = array.unwrap_or_else(|| raw_words(after, escape));
    if paths.len() < 2 {
        // `rest` can hold a URL with credentials.
        if keyword == "ADD" {
            bail!("ADD needs at least one source and a dest");
        }
        bail!("{keyword} needs at least one source and a dest ({rest:?})");
    }
    let dest = paths.pop().unwrap();
    Ok(Copy {
        sources: paths,
        dest,
        json,
        from,
        chown,
        chmod,
        link,
        add: None,
        extra_flags,
    })
}

/// `ADD [--chown] [--chmod] [--link] [--checksum=sha256:…] [--unpack[=bool]] <src>… <dest>`.
/// Local archives unpack by default. URLs download. Git sources, `--from`, `--keep-git-dir`
/// and `--exclude` are unsupported.
fn parse_add(rest: &str, escape: char) -> Result<Copy> {
    let (flags, _) = split_flags(rest)?;
    let mut add = Add::default();
    for (k, v) in &flags {
        match k.as_str() {
            "checksum" => add.checksum = Some(v.clone()),
            "unpack" => {
                add.unpack = match v.as_str() {
                    "" | "true" => Some(true),
                    "false" => Some(false),
                    other => bail!("ADD --unpack={other}: expected true or false"),
                }
            }
            "chown" | "chmod" | "link" => {}
            "from" => bail!("ADD does not take --from; use COPY --from"),
            other => bail!("ADD --{other} is not supported"),
        }
    }
    let mut copy = parse_copy_as(rest, "ADD", escape)?;
    // Validate literal sources now. `add::key` repeats the check after variable expansion.
    let literal = copy
        .sources
        .iter()
        .map(|s| super::interp::literal_word(s, escape))
        .collect::<Result<Option<Vec<_>>>>()?;
    if let Some(sources) = literal {
        check_add_sources(&sources, add.checksum.as_deref())?;
    }
    copy.add = Some(add);
    Ok(copy)
}

/// Reject Git sources and require exactly one URL when `--checksum` is set.
pub fn check_add_sources(sources: &[String], checksum: Option<&str>) -> Result<()> {
    if let Some(git) = sources.iter().find(|s| is_git_source(s)) {
        bail!(
            "ADD {}: a git source is not supported; clone it in a RUN instead",
            super::add::shown_source(git)
        );
    }
    if let Some(sum) = checksum {
        if sources.len() > 1 {
            bail!("ADD --checksum={sum} applies to one source, and this ADD has several");
        }
        if !sources.iter().any(|s| is_url(s)) {
            bail!("ADD --checksum={sum} applies to a URL source, and this ADD has none");
        }
    }
    Ok(())
}

pub fn is_url(src: &str) -> bool {
    src.starts_with("http://") || src.starts_with("https://")
}

/// Git remotes use `git@`, `git://` or an HTTP(S) path ending in `.git` before `#ref`.
fn is_git_source(src: &str) -> bool {
    let bare = src.split('#').next().unwrap_or(src);
    src.starts_with("git@")
        || src.starts_with("git://")
        || (is_url(src) && bare.trim_end_matches('/').ends_with(".git"))
}

/// `type=bind,from=builder,source=/a,target=/b,ro` → a [`Mount`].
fn parse_mount(spec: &str) -> Mount {
    let mut m = Mount::default();
    for part in spec.split(',') {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        match k.trim() {
            "type" => m.typ = v.trim().to_string(),
            "from" => m.from = Some(v.trim().to_string()),
            "source" | "src" => m.source = Some(v.trim().to_string()),
            "target" | "dst" | "destination" => m.target = Some(v.trim().to_string()),
            "ro" | "readonly" => m.readonly = true,
            "rw" | "readwrite" => m.rw = true,
            "uid" => m.uid = Some(v.trim().to_string()),
            "gid" => m.gid = Some(v.trim().to_string()),
            "mode" => m.mode = Some(v.trim().to_string()),
            "size" => m.size = Some(v.trim().to_string()),
            _ => {}
        }
    }
    if m.typ.is_empty() {
        m.typ = "bind".into();
    }
    m
}

fn parse_cmdline(rest: &str) -> Cmdline {
    let t = rest.trim();
    if t.starts_with('[')
        && let Some(v) = parse_json_array(t)
    {
        return Cmdline::Exec(v);
    }
    Cmdline::Shell(t.to_string())
}

/// Parse leading `--key=value` flags off the front; return (flags, remaining words).
fn split_flags(rest: &str) -> Result<(Vec<Flag>, Vec<String>)> {
    let mut flags = Vec::new();
    let mut words = Vec::new();
    let mut seen_nonflag = false;
    for tok in tokenize(rest) {
        if !seen_nonflag && tok.starts_with("--") {
            flags.push(flag_kv(&tok)?);
        } else {
            seen_nonflag = true;
            words.push(tok);
        }
    }
    Ok((flags, words))
}

/// A flag as `(name, value)`.
type Flag = (String, String);

/// A `--name[=value]` token as `(name, value)`; a bare `--name` has an empty value.
fn flag_kv(tok: &str) -> Result<Flag> {
    let kv = tok.strip_prefix("--").unwrap_or(tok);
    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
    if k.is_empty() {
        bail!("`{tok}`: a flag needs a name");
    }
    Ok((k.to_string(), v.to_string()))
}

/// The substring after the leading `--flag` tokens (for verbatim command bodies).
fn strip_leading_flags(rest: &str) -> &str {
    let mut s = rest.trim_start();
    while s.starts_with("--") {
        // one flag token ends at the first whitespace outside quotes, as `tokenize` splits
        let mut quote = None;
        let end = s
            .char_indices()
            .find(|&(_, c)| match quote {
                Some(q) => {
                    if c == q {
                        quote = None;
                    }
                    false
                }
                None if c == '"' || c == '\'' => {
                    quote = Some(c);
                    false
                }
                None => c.is_whitespace(),
            })
            .map_or(s.len(), |(i, _)| i);
        s = s[end..].trim_start();
    }
    s
}

/// Whitespace tokenizer that keeps quoted spans together (single + double quotes).
fn tokenize(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut any = false;
    for c in s.chars() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                    any = true;
                } else if c.is_whitespace() {
                    if any {
                        out.push(std::mem::take(&mut cur));
                        any = false;
                    }
                } else {
                    cur.push(c);
                    any = true;
                }
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// `k=v k2="v 2"` pairs, or the legacy single `KEY value` form (ENV/LABEL), as written.
fn parse_kv(rest: &str, keyword: &str, escape: char) -> Result<Vec<(String, String)>> {
    let words = raw_words(rest, escape);
    let Some(first) = words.first() else {
        bail!("{keyword} needs at least one name=value pair");
    };
    // legacy `ENV KEY rest of line`: no `=` in the first word
    if !first.contains('=') {
        return match rest.split_once(char::is_whitespace) {
            Some((k, v)) => Ok(vec![(k.to_string(), v.trim_start().to_string())]),
            None => bail!("{keyword} {rest}: needs a value"),
        };
    }
    words
        .into_iter()
        .map(|word| match word.split_once('=') {
            Some(("", _)) => bail!("{keyword} {word}: the name is empty"),
            Some((k, v)) => Ok((k.to_string(), v.to_string())),
            None => bail!("{keyword} {word}: expected name=value"),
        })
        .collect()
}

/// `ARG <name>[=<default>]...`, in order: a default can use the variables before it.
fn parse_arg(rest: &str, escape: char) -> Result<Vec<Instruction>> {
    let words = raw_words(rest, escape);
    if words.is_empty() {
        bail!("ARG needs at least one name");
    }
    words
        .into_iter()
        .map(|word| match word.split_once('=') {
            Some(("", _)) => bail!("ARG {word}: the name is empty"),
            Some((name, default)) => Ok(Instruction::Arg {
                name: name.to_string(),
                default: Some(default.to_string()),
            }),
            None => Ok(Instruction::Arg {
                name: word,
                default: None,
            }),
        })
        .collect()
}

/// Split at unquoted whitespace, retaining quotes and escapes as BuildKit does for ENV,
/// LABEL and ARG. Outside single quotes, `escape` keeps the next character in the word; at the
/// end it stays for the lexer to drop. Inside single quotes it is literal. vk also uses this
/// split for COPY/ADD so quoted paths can contain spaces. BuildKit splits those paths at any
/// whitespace outside JSON arrays.
fn raw_words(s: &str, escape: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    // whether a word is open: a quoted empty word, `""`, counts
    let mut open = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if quote.is_none() && c.is_whitespace() {
            if open {
                out.push(std::mem::take(&mut cur));
                open = false;
            }
            continue;
        }
        if c == escape && quote != Some('\'') {
            open = true;
            cur.push(c);
            cur.extend(chars.next());
            continue;
        }
        open = true;
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => quote = Some(c),
            _ => {}
        }
        cur.push(c);
    }
    if open {
        out.push(cur);
    }
    out
}

fn parse_json_array(s: &str) -> Option<Vec<String>> {
    serde_json::from_str::<Vec<String>>(s).ok()
}

/// Small helper so `Option::context_msg` reads like anyhow's `.context` on results.
trait ContextMsg<T> {
    fn context_msg(self, msg: &'static str) -> Result<T>;
}
impl<T> ContextMsg<T> for Option<T> {
    fn context_msg(self, msg: &'static str) -> Result<T> {
        self.ok_or_else(|| anyhow::anyhow!(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vk_comment_carries_a_windows_stage_s_directives() {
        let df = parse("# vk: cpus=4 disk=60G generalize=on\nFROM base AS g\n").unwrap();
        let Instruction::From(f) = &df.instructions[0] else {
            unreachable!()
        };
        assert_eq!(f.guest.cpus, Some(4));
        assert_eq!(
            f.guest.windows,
            vec![
                ("disk".to_string(), "60G".to_string()),
                ("generalize".to_string(), "on".to_string())
            ]
        );
        let df = parse("# vk: activate=online\nFROM base\n").unwrap();
        let Instruction::From(f) = &df.instructions[0] else {
            unreachable!()
        };
        assert_eq!(
            f.guest.windows,
            vec![("activate".to_string(), "online".to_string())]
        );
        assert!(parse("# vk: disk=1G disk=2G\nFROM x\n").is_err());
        assert!(parse("# vk: colour=blue\nFROM x\n").is_err());
    }

    #[test]
    fn from_keeps_the_flags_it_does_not_model_before_or_after_the_image() {
        let df = parse(
            "FROM winiso:./ws2025.iso@sha256:abc \\\n\
             \x20   --edition=\"Windows Server 2025 Standard Evaluation\" \\\n\
             \x20   --drivers=./virtio-win.iso@sha256:def AS base\n\
             FROM --platform=windows/amd64 --tpm=on base AS next\n",
        )
        .unwrap();
        let Instruction::From(f) = &df.instructions[0] else {
            unreachable!()
        };
        assert_eq!(f.image, "winiso:./ws2025.iso@sha256:abc");
        assert_eq!(f.as_name.as_deref(), Some("base"));
        assert_eq!(
            f.extra_flags,
            vec![
                (
                    "edition".to_string(),
                    "Windows Server 2025 Standard Evaluation".to_string()
                ),
                (
                    "drivers".to_string(),
                    "./virtio-win.iso@sha256:def".to_string()
                ),
            ]
        );
        let Instruction::From(f) = &df.instructions[1] else {
            unreachable!()
        };
        assert_eq!(f.platform.as_deref(), Some("windows/amd64"));
        assert_eq!(f.extra_flags, vec![("tpm".to_string(), "on".to_string())]);
        assert_eq!(f.as_name.as_deref(), Some("next"));
    }

    #[test]
    fn from_honours_a_modelled_flag_after_the_image() {
        let Instruction::From(f) =
            parse_instruction("FROM base --kernel=image --platform=linux/arm64 AS x", '\\')
                .unwrap()
                .remove(0)
        else {
            unreachable!()
        };
        assert!(f.image_kernel);
        assert_eq!(f.platform.as_deref(), Some("linux/arm64"));
        assert!(f.extra_flags.is_empty());
        assert_eq!(f.as_name.as_deref(), Some("x"));
    }

    #[test]
    fn from_rejects_a_stray_word_or_a_nameless_flag() {
        for bad in [
            "FROM base x",
            "FROM base AS x y",
            "FROM base AS",
            "FROM -- base",
            "FROM base -- AS x",
        ] {
            assert!(parse_instruction(bad, '\\').is_err(), "{bad}");
        }
    }

    #[test]
    fn from_rejects_a_repeated_modelled_flag() {
        for bad in [
            "FROM --platform=linux/amd64 base --platform=linux/arm64",
            "FROM --kernel=image base --kernel=image",
        ] {
            let err = parse_instruction(bad, '\\').unwrap_err().to_string();
            assert!(err.contains("given twice"), "{bad}: {err}");
        }
    }

    fn run_of(src: &str) -> String {
        let df = parse(src).unwrap();
        let [Instruction::From(_), Instruction::Run(r), rest @ ..] = df.instructions.as_slice()
        else {
            panic!("{:?}", df.instructions)
        };
        assert!(
            rest.iter().all(|i| matches!(i, Instruction::Cmd(_))),
            "{rest:?}"
        );
        let Cmdline::Shell(s) = &r.cmd else {
            panic!("{:?}", r.cmd)
        };
        s.clone()
    }

    #[test]
    fn a_run_heredoc_feeds_its_body_to_the_command() {
        // The heredoc body is handed to the shell with the command; none of its lines
        // becomes an instruction, comments and blank lines included.
        let src = "FROM x\nRUN cat > /f <<'C'\n# not a comment\n\nFROM y\nC\nCMD z\n";
        assert_eq!(run_of(src), "cat > /f <<'C'\n# not a comment\n\nFROM y\nC");
        // two heredocs on one line, read in order; a continuation before them
        let src = "FROM x\nRUN cat <<A > /a && \\\n  cat <<\"B\" > /b\na\nA\nb\nB\n";
        assert_eq!(
            run_of(src),
            "cat <<A > /a &&   cat <<\"B\" > /b\na\nA\nb\nB"
        );
        // `<< EOF` with a space; CRLF bodies kept as written
        let src = "FROM x\nRUN cat > /f << EOF\r\nx\r\nEOF\r\nCMD y\n";
        assert_eq!(run_of(src), "cat > /f << EOF\nx\r\nEOF");
        // a command after the heredoc reads the body on stdin: the RUN is not the heredoc alone
        assert_eq!(
            run_of("FROM x\nRUN <<EOF cat\nx\nEOF\n"),
            "<<EOF cat\nx\nEOF"
        );
        // <<- ends on a tab-indented terminator; the shell strips the body's tabs
        let src = "FROM x\nRUN cat <<-E > /f\n\tx\n\tE\n";
        assert_eq!(run_of(src), "cat <<-E > /f\n\tx\nE");
    }

    #[test]
    fn a_run_made_of_a_heredoc_alone_runs_its_body() {
        assert_eq!(
            run_of("FROM x\nRUN <<EOF\nset -e\necho a\nEOF\nCMD y\n"),
            "set -e\necho a\n"
        );
        assert_eq!(run_of("FROM x\nRUN <<-EOF\n\techo a\n\tEOF\n"), "echo a\n");
        // flags do not count: past them, a heredoc alone is a script, a command is not
        assert_eq!(
            run_of("FROM x\nRUN --network=none <<EOF\necho a\nEOF\n"),
            "echo a\n"
        );
        assert_eq!(
            run_of("FROM x\nRUN --mount=type=cache,target=/c cat <<EOF\nb\nEOF\n"),
            "cat <<EOF\nb\nEOF"
        );
        // what the progress line shows is the opener, not the body
        let df = parse("FROM x\nRUN <<EOF\nsecret\nEOF\n").unwrap();
        let Instruction::Run(r) = &df.instructions[1] else {
            unreachable!()
        };
        assert_eq!(r.heredoc.as_deref(), Some("<<EOF"));
    }

    #[test]
    fn add_is_a_copy_that_downloads_and_unpacks() {
        let add = |src: &str| -> Result<Copy> {
            match parse(&format!("FROM x\n{src}\n"))?.instructions.remove(1) {
                Instruction::Copy(c) => Ok(c),
                other => panic!("{other:?}"),
            }
        };
        let c = add("ADD --chown=1:1 --link a.tgz https://x.org/b /d/").unwrap();
        assert_eq!(c.sources, ["a.tgz", "https://x.org/b"]);
        assert_eq!(c.dest, "/d/");
        assert_eq!(c.chown.as_deref(), Some("1:1"));
        assert!(c.link);
        assert_eq!(c.add, Some(Add::default()));
        assert_eq!(keyword_of(&Instruction::Copy(c)), "ADD");
        let sum = format!("sha256:{}", "a".repeat(64));
        let c = add(&format!(
            "ADD --checksum={sum} --unpack=false https://x.org/b /b"
        ))
        .unwrap();
        let a = c.add.unwrap();
        assert_eq!(
            (a.checksum.as_deref(), a.unpack),
            (Some(sum.as_str()), Some(false))
        );
        for (src, want) in [
            ("ADD --from=s /a /b", "use COPY --from"),
            (
                "ADD --keep-git-dir https://x.org/r.git /r",
                "--keep-git-dir is not supported",
            ),
            ("ADD https://x.org/r.git /r", "git source"),
            ("ADD git@github.com:o/r /r", "git source"),
            ("ADD --unpack=maybe a /b", "expected true or false"),
            ("ADD --checksum=sha256:00 a /b", "has none"),
            (
                "ADD --checksum=sha256:00 https://x/a https://x/b /d/",
                "has several",
            ),
            ("ADD a", "ADD needs at least one source"),
            (
                "ADD https://u:pw@h/f?sig=pw",
                "ADD needs at least one source",
            ),
            (
                "ADD https://u:pw@h/r.git#pw /r",
                "ADD https://h/r.git: a git",
            ),
            ("ADD git://u:pw@h/r /r", "ADD git://h/r: a git"),
            ("ADD git@h:o/r /r", "ADD git@h:o/r: a git"),
            ("ADD https://u:pw@h/f?x=${V /x", "https://h/f: missing '}'"),
            (
                r#"ADD ["https://u:it's-pw@h/f", "/x"]"#,
                "https://h/f: unterminated",
            ),
        ] {
            let err = format!("{:#}", add(src).unwrap_err());
            assert!(err.contains(want) && !err.contains("pw"), "{src}: {err}");
        }
    }

    #[test]
    fn a_heredoc_vk_cannot_run_is_refused() {
        for (src, want) in [
            (
                "FROM x\nRUN cat <<EOF\nno end\n",
                "unterminated heredoc <<EOF",
            ),
            ("FROM x\nCOPY <<EOF /f\nx\nEOF\n", "heredoc on COPY"),
            (
                "FROM x\nONBUILD RUN <<EOF\nENV A=B\nEOF\n",
                "heredoc on ONBUILD",
            ),
            // As in BuildKit, none opens a heredoc. The unclosed quote fails lexing.
            ("FROM x\nRUN cat <<'EOF\nx\n", "unknown instruction: x"),
            (
                "FROM x\nRUN cat > /f <<- EOF\npayload\nEOF\n",
                "unknown instruction: payload",
            ),
            (
                "FROM x\nRUN cat<<EOF >/f\npayload\nEOF\n",
                "unknown instruction: payload",
            ),
            ("# escape=x\nFROM x\n", "invalid escape token"),
            ("FROM x\nRUN <<EOF\n#!/usr/bin/python3\nEOF\n", "#!"),
        ] {
            let err = format!("{:#}", parse(src).unwrap_err());
            assert!(err.contains(want), "{src:?}: {err}");
        }
        // `<<` that is no heredoc word leaves the following lines alone
        assert_eq!(
            run_of("FROM x\nRUN echo $((1<<2))\nCMD y\n"),
            "echo $((1<<2))"
        );
        assert_eq!(run_of("FROM x\nRUN echo '<<EOF'\nCMD y\n"), "echo '<<EOF'");
    }

    #[test]
    fn run_keeps_the_flags_it_does_not_model_and_the_command_after_them() {
        let Instruction::Run(r) = parse_instruction(
            "RUN --reboot=never --timeout=30m --network=none echo hi",
            '\\',
        )
        .unwrap()
        .remove(0) else {
            unreachable!()
        };
        assert_eq!(
            r.extra_flags,
            vec![
                ("reboot".to_string(), "never".to_string()),
                ("timeout".to_string(), "30m".to_string()),
            ]
        );
        assert_eq!(r.network.as_deref(), Some("none"));
        assert_eq!(r.cmd, Cmdline::Shell("echo hi".into()));
        // a quoted value with a space is one flag, not the start of the command
        let Instruction::Run(r) =
            parse_instruction("RUN --timeout=\"30 m\" --network=none echo hi", '\\')
                .unwrap()
                .remove(0)
        else {
            unreachable!()
        };
        assert_eq!(
            r.extra_flags,
            vec![("timeout".to_string(), "30 m".to_string())]
        );
        assert_eq!(r.cmd, Cmdline::Shell("echo hi".into()));
        assert!(parse_instruction("RUN -- echo hi", '\\').is_err());
        // an exec form names its program; CMD may be empty
        for run in ["RUN []", "RUN [ ]", "RUN --network=none []"] {
            let err = parse_instruction(run, '\\').unwrap_err();
            assert!(format!("{err:#}").contains("names no program"), "{run}");
        }
        assert!(parse_instruction("CMD []", '\\').is_ok());
    }

    #[test]
    fn a_vk_comment_sizes_the_stage_it_precedes() {
        let df = parse(
            "FROM alpine AS small\n\
             RUN a\n\
             # vk: mem=8G cpus=16\n\
             # an ordinary comment between the two\n\
             # vk: \n\
             FROM alpine AS big\n\
             RUN b\n",
        )
        .unwrap();
        let guest = |i: usize| match &df.instructions[i] {
            Instruction::From(f) => f.guest.clone(),
            other => panic!("expected FROM, got {other:?}"),
        };
        // The hint lands on the FROM below it, not the one above, and prose between the two
        // does not break the association (nor does an empty `# vk:`, which asks nothing).
        assert_eq!(guest(0), GuestHint::default());
        assert_eq!(
            guest(2),
            GuestHint {
                mem: Some("8G".into()),
                cpus: Some(16),
                windows: Vec::new(),
                egress: None,
            }
        );
        // One key per line reads better for a stage that sets both; they fold together.
        let df = parse("# vk: cpus=2\n# vk: mem=512M\nFROM alpine\n").unwrap();
        let Instruction::From(f) = &df.instructions[0] else {
            unreachable!()
        };
        assert_eq!(f.guest.cpus, Some(2));
        assert_eq!(f.guest.mem.as_deref(), Some("512M"));
    }

    #[test]
    fn a_sizing_hint_that_sizes_nothing_is_an_error() {
        // Silently dropping any of these leaves a stage running at a size nobody chose,
        // which is the failure this whole hint exists to avoid.
        let err = |src: &str| parse(src).unwrap_err().to_string();
        assert!(err("# vk: mem=8G\nRUN a\n").contains("must precede a FROM"),);
        assert!(err("FROM alpine\n# vk: mem=8G\n").contains("about no stage"));
        assert!(err("# vk: ram=8G\nFROM alpine\n").contains("unknown key"));
        assert!(err("# vk: mem\nFROM alpine\n").contains("expected key=value"));
        assert!(err("# vk: mem=lots\nFROM alpine\n").contains("expected a size"));
        assert!(err("# vk: mem=0\nFROM alpine\n").contains("expected a size"));
        assert!(err("# vk: cpus=0\nFROM alpine\n").contains("1 or more"));
        assert!(err("# vk: mem=1G mem=2G\nFROM alpine\n").contains("mem given twice"));
        // Everything else stays a comment, including a `# vk:` inside a continuation, which
        // buildkit skips as part of the instruction being joined.
        assert!(parse("# vklike: mem=8G\nFROM alpine\n").is_ok());
        assert!(parse("RUN a \\\n  # vk: mem=8G\n  && b\nFROM alpine\n").is_ok());
    }

    /// The hub shows what a CI tools definition declares with its own reading of the hints;
    /// it reads them as this parser does, the hub's built-in definition included.
    #[test]
    fn the_hub_reads_declared_egress_as_the_build_does() {
        /// A stage's `AS` name, and its declared addresses and names.
        type Declared = (Option<String>, Option<(Vec<String>, Vec<String>)>);
        let builtin = include_str!("../../../vk-hub/ci-tools/Dockerfile");
        for src in vk_hub_proto::definition::SAMPLES.iter().chain([&builtin]) {
            let ours: Vec<Declared> = parse(src)
                .unwrap()
                .instructions
                .into_iter()
                .filter_map(|i| match i {
                    Instruction::From(f) => {
                        Some((f.as_name, f.guest.egress.map(|e| (e.ips, e.names))))
                    }
                    _ => None,
                })
                .collect();
            let hubs: Vec<Declared> = vk_hub_proto::definition::declared_egress(src)
                .unwrap()
                .into_iter()
                .enumerate()
                .map(|(n, s)| {
                    let name = (s.name != n.to_string()).then_some(s.name);
                    (name, s.egress.map(|e| (e.ips, e.names)))
                })
                .collect();
            assert_eq!(ours, hubs, "{src}");
        }
    }

    #[test]
    fn a_stage_declares_the_egress_its_steps_need() {
        let df = parse(
            "FROM alpine AS offline\n\
             # vk: allow-name=cache.nixos.org,github.com mem=2G\n\
             # vk: allow-ip=10.0.0.0/8:443 allow-name=codeload.github.com\n\
             FROM alpine AS online\n\
             # vk: allow-name=\n\
             FROM alpine AS sealed\n",
        )
        .unwrap();
        let egress = |i: usize| match &df.instructions[i] {
            Instruction::From(f) => f.guest.egress.clone(),
            other => panic!("expected FROM, got {other:?}"),
        };
        assert_eq!(egress(0), None);
        assert_eq!(
            egress(1),
            Some(StageEgress {
                ips: vec!["10.0.0.0/8:443".into()],
                names: vec![
                    "cache.nixos.org".into(),
                    "github.com".into(),
                    "codeload.github.com".into()
                ],
            })
        );
        // Declared, and empty: no network at all.
        assert_eq!(egress(2), Some(StageEgress::default()));
        let err = |src: &str| format!("{:#}", parse(src).unwrap_err());
        assert!(err("# vk: allow-name=https://x.org\nFROM a\n").contains("allow-name"));
        assert!(err("# vk: allow-ip=nope\nFROM a\n").contains("allow-ip"));
    }

    #[test]
    fn a_hint_is_recognised_by_case_and_commented_out_by_a_second_hash() {
        // A second `#` disables a hint, including malformed hint-like prose.
        assert!(parse("## vk: mem=lots of it\nFROM alpine\n").is_ok());
        let df = parse("## vk: mem=8G\nFROM alpine\n").unwrap();
        let Instruction::From(f) = &df.instructions[0] else {
            unreachable!()
        };
        assert_eq!(
            f.guest,
            GuestHint::default(),
            "a commented-out hint asks nothing"
        );
        // The prefix matches whatever the case, like every instruction keyword: a `# VK:`
        // taken for prose is the silent miss this hint exists to avoid.
        for src in [
            "# VK: mem=8G\nFROM alpine\n",
            "#   Vk:mem=8G\nFROM alpine\n",
        ] {
            let df = parse(src).unwrap();
            let Instruction::From(f) = &df.instructions[0] else {
                unreachable!()
            };
            assert_eq!(f.guest.mem.as_deref(), Some("8G"), "{src:?}");
        }
    }

    #[test]
    fn a_bad_parser_directive_fails_the_parse() {
        let err = format!("{:#}", parse("# escape=x\nFROM scratch\n").unwrap_err());
        assert!(err.contains("parser directive on line 1"), "{err}");
    }

    #[test]
    fn line_continuation_joins_across_comments() {
        let df = parse("RUN echo a \\\n  # a comment in the middle\n  && echo b\n").unwrap();
        assert_eq!(df.instructions.len(), 1);
        let Instruction::Run(r) = &df.instructions[0] else {
            panic!("expected RUN, got {:?}", df.instructions[0])
        };
        assert_eq!(r.cmd, Cmdline::Shell("echo a   && echo b".into()));
    }

    #[test]
    fn escape_directive_switches_continuation_char() {
        let df = parse("# escape=`\nRUN echo a `\n  echo b\n").unwrap();
        let Instruction::Run(r) = &df.instructions[0] else {
            panic!()
        };
        assert_eq!(r.cmd, Cmdline::Shell("echo a   echo b".into()));
    }

    #[test]
    fn multistage_from_as_and_base() {
        let df = parse("FROM debian AS base\nFROM base\n").unwrap();
        assert_eq!(
            df.instructions[0],
            Instruction::From(From {
                image: "debian".into(),
                as_name: Some("base".into()),
                platform: None,
                image_kernel: false,
                extra_flags: Vec::new(),
                guest: GuestHint::default(),
            })
        );
        assert_eq!(
            df.instructions[1],
            Instruction::From(From {
                image: "base".into(),
                as_name: None,
                platform: None,
                image_kernel: false,
                extra_flags: Vec::new(),
                guest: GuestHint::default(),
            })
        );
    }

    #[test]
    fn from_kernel_image_flag() {
        let df = parse("FROM --kernel=image base AS disk\n").unwrap();
        assert_eq!(
            df.instructions[0],
            Instruction::From(From {
                image: "base".into(),
                as_name: Some("disk".into()),
                platform: None,
                image_kernel: true,
                extra_flags: Vec::new(),
                guest: GuestHint::default(),
            })
        );
        // without AS, and composing with --platform
        let df = parse("FROM --platform=linux/amd64 --kernel=image base\n").unwrap();
        let Instruction::From(f) = &df.instructions[0] else {
            panic!("expected FROM");
        };
        assert!(f.image_kernel && f.as_name.is_none() && f.platform.is_some());
        // default: no flag → embedded kernel
        let df = parse("FROM base AS x\n").unwrap();
        let Instruction::From(f) = &df.instructions[0] else {
            panic!("expected FROM");
        };
        assert!(!f.image_kernel);
        // a bad --kernel value is an error
        assert!(parse("FROM --kernel=host base\n").is_err());
    }

    #[test]
    fn run_mount_bind_from_stage() {
        let df = parse("RUN --mount=type=bind,from=builder,source=/o,target=/i make\n").unwrap();
        let Instruction::Run(r) = &df.instructions[0] else {
            panic!()
        };
        assert_eq!(r.mounts.len(), 1);
        assert_eq!(
            r.mounts[0],
            Mount {
                typ: "bind".into(),
                from: Some("builder".into()),
                source: Some("/o".into()),
                target: Some("/i".into()),
                readonly: false,
                rw: false,
                uid: None,
                gid: None,
                mode: None,
                size: None,
            }
        );
        assert_eq!(r.cmd, Cmdline::Shell("make".into()));
    }

    #[test]
    fn run_mount_scratch_rw_uid_gid_mode() {
        let df = parse(
            "RUN --mount=type=bind,from=scratch,target=/s,rw,uid=1000,gid=1001,mode=0700 build\n",
        )
        .unwrap();
        let Instruction::Run(r) = &df.instructions[0] else {
            panic!()
        };
        assert_eq!(
            r.mounts[0],
            Mount {
                typ: "bind".into(),
                from: Some("scratch".into()),
                source: None,
                target: Some("/s".into()),
                readonly: false,
                rw: true,
                uid: Some("1000".into()),
                gid: Some("1001".into()),
                mode: Some("0700".into()),
                size: None,
            }
        );
        // `readwrite` is an accepted spelling of `rw`.
        let df = parse("RUN --mount=type=bind,from=scratch,target=/s,readwrite build\n").unwrap();
        let Instruction::Run(r) = &df.instructions[0] else {
            panic!()
        };
        assert!(r.mounts[0].rw);
    }

    #[test]
    fn run_mount_tmpfs_captures_size() {
        let df = parse("RUN --mount=type=tmpfs,target=/cache,size=1g build\n").unwrap();
        let Instruction::Run(r) = &df.instructions[0] else {
            panic!()
        };
        assert_eq!(
            r.mounts[0],
            Mount {
                typ: "tmpfs".into(),
                target: Some("/cache".into()),
                size: Some("1g".into()),
                ..Mount::default()
            }
        );
        // Sizeless tmpfs: no size, no from/source.
        let df = parse("RUN --mount=type=tmpfs,target=/t x\n").unwrap();
        let Instruction::Run(r) = &df.instructions[0] else {
            panic!()
        };
        assert_eq!(r.mounts[0].typ, "tmpfs");
        assert_eq!(r.mounts[0].target.as_deref(), Some("/t"));
        assert_eq!(r.mounts[0].size, None);
        assert_eq!(r.mounts[0].from, None);
    }

    #[test]
    fn copy_flags_and_exec_form() {
        let df = parse("COPY --from=build --chown=1000:1000 --link /src /dst\n").unwrap();
        let Instruction::Copy(c) = &df.instructions[0] else {
            panic!()
        };
        assert_eq!(c.from.as_deref(), Some("build"));
        assert_eq!(c.chown.as_deref(), Some("1000:1000"));
        assert!(c.link);
        assert_eq!(c.sources, vec!["/src".to_string()]);
        assert_eq!(c.dest, "/dst");

        let df = parse("COPY [\"a b\", \"c\"]\n").unwrap();
        let Instruction::Copy(c) = &df.instructions[0] else {
            panic!()
        };
        assert_eq!(c.sources, vec!["a b".to_string()]);
        assert_eq!(c.dest, "c");
    }

    #[test]
    fn run_exec_form_and_cmdline() {
        let df = parse("RUN [\"/bin/sh\", \"-c\", \"echo hi\"]\n").unwrap();
        let Instruction::Run(r) = &df.instructions[0] else {
            panic!()
        };
        assert_eq!(
            r.cmd,
            Cmdline::Exec(vec!["/bin/sh".into(), "-c".into(), "echo hi".into()])
        );
    }

    #[test]
    fn an_unknown_instruction_is_refused_and_an_unmodelled_one_kept() {
        let err = format!("{:#}", parse("FROM x\nRNU make\n").unwrap_err());
        assert!(err.contains("unknown instruction: RNU"), "{err}");
        for kw in UNMODELLED {
            let df = parse(&format!("FROM x\n{} a\n", kw.to_ascii_lowercase())).unwrap();
            assert_eq!(keyword_of(&df.instructions[1]), kw);
        }
    }

    #[test]
    fn env_and_label_keep_their_words_as_written() {
        let df = parse("ENV X=\"a \\\"b\\\"\" Y='c d'\nLABEL k v w\nARG A=\"x y\"\n").unwrap();
        assert_eq!(
            df.instructions[0],
            Instruction::Env(vec![
                ("X".into(), r#""a \"b\"""#.into()),
                ("Y".into(), "'c d'".into())
            ])
        );
        assert_eq!(
            df.instructions[1],
            Instruction::Label(vec![("k".into(), "v w".into())])
        );
        assert_eq!(
            df.instructions[2],
            Instruction::Arg {
                name: "A".into(),
                default: Some(r#""x y""#.into())
            }
        );
        for (src, want) in [
            ("ENV\n", "at least one"),
            ("ENV X\n", "needs a value"),
            ("ENV A=1 B\n", "expected name=value"),
            ("LABEL =v\n", "the name is empty"),
            ("ARG\n", "at least one name"),
            ("ARG A =1\n", "the name is empty"),
        ] {
            let err = format!("{:#}", parse(src).unwrap_err());
            assert!(err.contains(want), "{src}: {err}");
        }
    }

    #[test]
    fn arg_yields_one_instruction_per_word() {
        let df = parse("ARG A=1 B=\"x y\" C D=\\\n  E=a\\ b\n").unwrap();
        let want = [
            ("A", Some("1")),
            ("B", Some(r#""x y""#)),
            ("C", None),
            ("D", Some("")),
            ("E", Some(r"a\ b")),
        ]
        .map(|(name, default)| Instruction::Arg {
            name: name.into(),
            default: default.map(str::to_string),
        });
        assert_eq!(df.instructions, want);
    }

    #[test]
    fn arg_env_and_unmodelled_kept_verbatim() {
        let df = parse("ARG debversion=bookworm-20231120\nENV A=1 B=2\nEXPOSE 8080\n").unwrap();
        assert_eq!(
            df.instructions[0],
            Instruction::Arg {
                name: "debversion".into(),
                default: Some("bookworm-20231120".into())
            }
        );
        assert_eq!(
            df.instructions[1],
            Instruction::Env(vec![("A".into(), "1".into()), ("B".into(), "2".into())])
        );
        assert_eq!(
            df.instructions[2],
            Instruction::Other {
                name: "EXPOSE".into(),
                args: "8080".into()
            }
        );
    }
}
