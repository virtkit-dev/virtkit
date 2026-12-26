//! Build layers on an installed Linux system ([`crate::iso`]). On a cache miss, each `RUN`
//! or `COPY` boots an overlay, runs as root through [`crate::diskagent`] and shuts down.
//! The layer uses the same cache as Windows steps.
//!
//! The bundle records `ENV` and stores `CMD` as a `/bin/sh` line. `ENV` applies to later
//! `RUN` steps without changing the installed system. Only `RUN --network=default` gets
//! a network. It runs even if the wait for a default route times out.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use vk_core::dockerignore::Ignore;

use super::{
    AGENT_TIMEOUT, Install, Layer, Stage, Steps, copy_sources, disk_size, first_line, network_mode,
    shell, spawn_step_switch,
};
use crate::build::parser::{self, Cmdline, Instruction};
use crate::build::{add, hex};
use crate::diskagent::Agent;
use crate::vmm::Disk;

/// Default shell for shell-form `RUN`, as in Docker on Linux.
pub const DEFAULT_SHELL: [&str; 2] = ["/bin/sh", "-c"];

/// Reject unsupported directives and instructions before booting this Linux stage.
pub fn check_stage(stage: &Stage, context: &Path, no_network: bool) -> Result<()> {
    let from = &stage.from;
    if from.guest.egress.is_some() {
        bail!("`# vk: allow-ip` and `allow-name` do not apply to an iso: build yet");
    }
    let installs = matches!(stage.install(context)?, Some(Install::Linux(_)));
    for (key, value) in &from.guest.windows {
        match key.as_str() {
            "disk" | "firmware" if !installs => {
                bail!("`# vk: {key}` applies to the iso: stage only")
            }
            "disk" => {
                disk_size(value)?;
            }
            // Checked with the stage's source.
            "firmware" => {}
            _ => bail!("`# vk: {key}` does not apply to an iso: build"),
        }
    }
    if !installs && let Some((name, _)) = from.extra_flags.first() {
        bail!(
            "FROM {}: --{name} applies to an iso: stage only",
            crate::bundle::media::shown_spec(&from.image)
        );
    }
    let mut shell_form = true;
    for instruction in &stage.body {
        match instruction {
            Instruction::Run(run) => {
                if !run.mounts.is_empty() || run.security.is_some() {
                    bail!("RUN --mount and --security do not apply to an iso: build");
                }
                if let Some((name, _)) = run.extra_flags.first() {
                    bail!("RUN --{name}: an iso: build takes --network only");
                }
                if let Some(opener) = &run.heredoc
                    && !shell_form
                {
                    bail!("RUN {opener}: a heredoc needs SHELL [\"/bin/sh\", \"-c\"]");
                }
                if network_mode(run)? && no_network {
                    bail!("RUN --network=default: --build-net none forbids it");
                }
            }
            Instruction::Copy(copy) => {
                if copy.add.is_some() {
                    bail!("ADD is not supported in an iso: build");
                }
                if copy.from.is_some() {
                    bail!("COPY --from is not supported in an iso: build yet");
                }
                if copy.chown.is_some() || copy.chmod.is_some() || copy.link {
                    bail!("COPY --chown, --chmod and --link are not supported in an iso: build");
                }
                if let Some(name) = copy.extra_flags.first() {
                    bail!("COPY --{name} is not supported in an iso: build");
                }
                copy_files(copy, context)?;
            }
            Instruction::Other { name, args } if name == "SHELL" => {
                shell_form = shell(args)? == DEFAULT_SHELL;
            }
            Instruction::Env(_) | Instruction::Workdir(_) | Instruction::Cmd(_) => {}
            Instruction::User(user) => {
                bail!("USER {user}: an iso: build runs every step as root")
            }
            Instruction::Entrypoint(_) => {
                bail!("ENTRYPOINT: the installed system starts itself; CMD alone is recorded")
            }
            other => bail!(
                "{} is not supported in an iso: build",
                parser::keyword_of(other)
            ),
        }
    }
    Ok(())
}

/// Apply `stage` to `layer`, using `label` for progress and `context` for `COPY` sources.
pub fn apply(
    layer: &mut Layer,
    stage: &Stage,
    label: &str,
    context: &Path,
    steps: &Steps,
) -> Result<()> {
    for (n, instruction) in stage.body.iter().enumerate() {
        let what = format!("[{label} {}/{}]", n + 1, stage.body.len());
        match instruction {
            Instruction::Env(pairs) => {
                for (k, v) in pairs {
                    layer.env.retain(|(name, _)| name != k);
                    layer.env.push((k.clone(), v.clone()));
                }
            }
            Instruction::Workdir(dir) => {
                // A step can create only one `WORKDIR`. Save any pending directory first.
                save_workdir(layer, label, steps)?;
                layer.workdir = Some(absolute(dir, layer.workdir.as_deref()));
                layer.unmade_workdir = true;
            }
            Instruction::Other { name, args } if name == "SHELL" => layer.shell = shell(args)?,
            Instruction::Run(run) => run_step(layer, run, &what, steps)?,
            Instruction::Copy(copy) => copy_step(layer, copy, &what, context, steps)?,
            Instruction::Cmd(cmd) => layer.provision = provision(&layer.shell, cmd),
            // Refused by `check_stage`.
            _ => {}
        }
    }
    save_workdir(layer, label, steps)
}

/// Give a pending `WORKDIR` its own step if no other step created it.
fn save_workdir(layer: &mut Layer, label: &str, steps: &Steps) -> Result<()> {
    if layer.unmade_workdir {
        eprintln!("virtkit: [{label}] saving WORKDIR");
        step(layer, "SAVE", steps, false, |_, _| Ok(()))?;
    }
    Ok(())
}

fn run_step(layer: &mut Layer, run: &parser::Run, what: &str, steps: &Steps) -> Result<()> {
    // `check_stage` cannot see the inherited shell.
    if let Some(opener) = &run.heredoc
        && layer.shell != DEFAULT_SHELL
    {
        bail!("RUN {opener}: a heredoc needs SHELL [\"/bin/sh\", \"-c\"]");
    }
    let network = network_mode(run)?;
    let argv = argv(&layer.shell, &run.cmd);
    let shown = match (&run.heredoc, &run.cmd) {
        (Some(opener), _) => opener.clone(),
        (None, Cmdline::Shell(text)) => first_line(text).to_string(),
        (None, Cmdline::Exec(argv)) => format!("{argv:?}"),
    };
    eprintln!("virtkit: {what} RUN {shown}");
    let material = format!(
        "SH-RUN\0{argv:?}\0{network}\0{:?}\0{:?}",
        layer.env, layer.workdir
    );
    step(layer, &material, steps, network, |guest, l| {
        let mut out = std::io::stderr().lock();
        let ran = guest.run(&argv, &l.env, l.workdir.as_deref(), &mut out);
        match ran.map_err(|e| not_run(e, &shown))? {
            0 => Ok(()),
            code => bail!("RUN {shown} exited {code}"),
        }
    })
}

/// Identify the `RUN` that failed to start or returned no exit code.
fn not_run(e: anyhow::Error, shown: &str) -> anyhow::Error {
    let context = if crate::guestexec::is_start_failure(&e) {
        format!("RUN {shown}")
    } else {
        format!(
            "RUN {shown}: it was cut off; a step cannot restart or power off the guest, nor stop \
             vk-agent"
        )
    };
    e.context(context)
}

/// Pass shell forms as the last argument to `shell` and exec forms unchanged for `RUN` and `CMD`.
fn argv(shell: &[String], cmd: &Cmdline) -> Vec<String> {
    match cmd {
        Cmdline::Shell(text) => [shell, std::slice::from_ref(text)].concat(),
        Cmdline::Exec(argv) => argv.clone(),
    }
}

/// Record `CMD` as a `/bin/sh` command line. As in Docker, `CMD []` clears it.
fn provision(shell: &[String], cmd: &Cmdline) -> Option<String> {
    let line = match cmd {
        Cmdline::Shell(text) if shell == DEFAULT_SHELL => text.clone(),
        cmd => argv(shell, cmd)
            .iter()
            .enumerate()
            .map(|(n, arg)| sh_quote(arg, n == 0))
            .collect::<Vec<_>>()
            .join(" "),
    };
    Some(line).filter(|line| !line.is_empty())
}

/// Quote `arg` as one `/bin/sh` word. Quote the first word unless it is a path, since it
/// could be a shell keyword.
fn sh_quote(arg: &str, first: bool) -> String {
    // Without `=`, which would make the first word an assignment.
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_./:@%+,".contains(&b);
    if !arg.is_empty() && arg.bytes().all(plain) && (!first || arg.contains('/')) {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

/// A file a `COPY` writes.
#[derive(Debug, PartialEq)]
struct Target {
    path: String,
    source: PathBuf,
    mode: u32,
    /// SHA-256, in hex
    digest: String,
}

/// Hashes what is read through it.
struct Hashed<R>(R, Sha256);

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.0.read(buf)?;
        self.1.update(&buf[..read]);
        Ok(read)
    }
}

fn copy_step(
    layer: &mut Layer,
    copy: &parser::Copy,
    what: &str,
    context: &Path,
    steps: &Steps,
) -> Result<()> {
    let (targets, material) = copy_plan(copy, context, layer.workdir.as_deref())?;
    eprintln!(
        "virtkit: {what} COPY {} -> {}",
        shown_sources(copy),
        copy.dest
    );
    step(layer, &material, steps, false, |guest, _| {
        send(&targets, |target, file| {
            guest.put(&target.path, target.mode, file)
        })
    })
}

fn shown_sources(copy: &parser::Copy) -> String {
    let shown: Vec<_> = copy.sources.iter().map(|s| add::shown_source(s)).collect();
    shown.join(" ")
}

/// Send `targets` through `put`. The cache key must describe the bytes actually sent.
fn send(
    targets: &[Target],
    mut put: impl FnMut(&Target, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    for target in targets {
        let source = target.source.display();
        let file =
            std::fs::File::open(&target.source).with_context(|| format!("reading {source}"))?;
        let mut file = Hashed(file, Sha256::new());
        put(target, &mut file).with_context(|| format!("COPY to {}", target.path))?;
        if hex(&file.1.finalize()) != target.digest {
            bail!("{source} changed during the build");
        }
    }
    Ok(())
}

/// Return the files left after `.dockerignore` filtering, in source order,
/// and whether to treat the destination as a directory.
fn copy_files(copy: &parser::Copy, context: &Path) -> Result<(Vec<(String, PathBuf)>, bool)> {
    let root = context
        .canonicalize()
        .with_context(|| format!("build context {}", context.display()))?;
    let ignored = Ignore::load(&root)?;
    let mut into_dir = copy.dest.ends_with('/')
        || matches!(copy.dest.rsplit('/').next(), Some("." | ".."))
        || copy.sources.len() > 1;
    let mut files = Vec::new();
    for source in &copy.sources {
        let (found, is_dir) = copy_sources(&root, std::slice::from_ref(source), Some(&ignored))?;
        into_dir |= is_dir;
        files.extend(found);
    }
    if files.is_empty() {
        bail!("COPY {}: no file to copy", shown_sources(copy));
    }
    Ok((files, into_dir))
}

/// Plan the `COPY` and include each target path, mode and content digest in the cache key.
fn copy_plan(
    copy: &parser::Copy,
    context: &Path,
    workdir: Option<&str>,
) -> Result<(Vec<Target>, String)> {
    let (files, into_dir) = copy_files(copy, context)?;
    let base = absolute(&copy.dest, workdir);
    // As in Docker, the last source to name a file wins.
    let files: BTreeMap<String, PathBuf> = files
        .into_iter()
        .map(|(rel, source)| match into_dir {
            true => (absolute(&rel, Some(&base)), source),
            false => (base.clone(), source),
        })
        .collect();
    let mut material = format!("SH-COPY\0{base}\0{into_dir}");
    let mut targets = Vec::new();
    for (path, source) in files {
        let mode = file_mode(&source)?;
        let digest = crate::bundle::media::sha256_file(&source)?;
        material.push_str(&format!("\0{path}\0{mode:o}\0{digest}"));
        targets.push(Target {
            path,
            source,
            mode,
            digest,
        });
    }
    Ok((targets, material))
}

/// Keep only whether the source is executable, as Git does, so checkouts with different
/// umasks can share cached layers.
fn file_mode(path: &Path) -> Result<u32> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(kept_mode(&meta))
}

/// `0755` for an executable file of the build context, else `0644`.
pub fn kept_mode(meta: &std::fs::Metadata) -> u32 {
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
    if mode & 0o111 != 0 { 0o755 } else { 0o644 }
}

/// `path` made absolute against the stage's `WORKDIR` (or `/`), `.` and `..` resolved.
fn absolute(path: &str, workdir: Option<&str>) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let base = workdir.filter(|_| !path.starts_with('/')).unwrap_or("");
    for part in base.split('/').chain(path.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Look up `material` on `layer` with [`super::cached_step`]. On a miss, boot an overlay,
/// create any pending `WORKDIR`, wait for a default route if networking is enabled,
/// run `act` and shut down.
fn step(
    layer: &mut Layer,
    material: &str,
    steps: &Steps,
    network: bool,
    act: impl FnOnce(&Agent, &Layer) -> Result<()>,
) -> Result<()> {
    super::cached_step(layer, material, steps, |layer, work, disk| {
        // Declared before the guest, so it outlives it.
        let (_switch, nics) = spawn_step_switch(work, steps, network)?;
        let mut vm = crate::uefi::Guest::boot_with(
            work,
            "vk-build",
            vec![Disk::overlay(disk.to_path_buf())],
            steps.cpus,
            steps.mem,
            nics,
            steps.refs.chunk_dirs(),
            layer.bios.then(Default::default),
            crate::uefi::Agent::VkAgent,
        )?;
        let guest = Agent::of(&mut vm, "build step", AGENT_TIMEOUT)?;
        if let Some(dir) = layer.workdir.as_deref().filter(|_| layer.unmade_workdir) {
            let mkdir = ["mkdir", "-p", "--", dir].map(String::from);
            if guest.run(&mkdir, &[], None, &mut std::io::stderr().lock())? != 0 {
                bail!("WORKDIR {dir}: creating it in the guest failed");
            }
        }
        // The agent can answer before the guest requests an address.
        if network && !guest.wait_route()? {
            eprintln!(
                "virtkit: warning: the guest got no default route by DHCP; running the step \
                 without it"
            );
        }
        act(&guest, layer)?;
        vm.shutdown_checked()?;
        Ok(None)
    })
}

#[cfg(test)]
mod tests {
    use super::super::stages;
    use super::*;

    const ISO: &str = "FROM iso:a.iso@sha256:39ede51524a38ee6cb0045036b10fe0e90b291b144ddc583e7ba09ab5a709020 --kernel=/k --initrd=/i AS base\n";

    fn parsed(text: &str) -> Vec<Stage> {
        stages(parser::parse(text).unwrap()).unwrap()
    }

    fn sh() -> Vec<String> {
        DEFAULT_SHELL.map(String::from).to_vec()
    }

    #[test]
    fn what_an_iso_build_does_not_do_is_refused_before_it_boots() {
        let ctx = crate::testtmp::Scratch::dir("linux-check");
        std::fs::write(ctx.join("a"), "").unwrap();
        let check = |text: &str| check_stage(&parsed(text)[0], &ctx, false);
        for (body, want) in [
            ("USER admin\n", "every step as root"),
            ("ARG V\n", "ARG is not supported"),
            ("ADD a.tar /\n", "ADD is not supported"),
            ("COPY --from=other a /\n", "COPY --from"),
            ("COPY --chown=a a /\n", "--chown"),
            ("COPY --exclude=*.md a /\n", "COPY --exclude"),
            ("COPY a missing /\n", "COPY missing: not found"),
            ("COPY *.sh /\n", "COPY *.sh: not found"),
            ("RUN --reboot=never a\n", "RUN --reboot"),
            ("RUN --mount=type=cache,target=/c a\n", "--mount"),
            ("RUN --network=host a\n", "--network=host"),
            ("SHELL []\n", "non-empty JSON array"),
            (
                "SHELL [\"/bin/bash\", \"-c\"]\nRUN <<EOF\necho a\nEOF\n",
                "a heredoc needs SHELL",
            ),
            ("ENTRYPOINT [\"a\"]\n", "CMD alone"),
            ("EXPOSE 443\n", "EXPOSE is not supported"),
        ] {
            let err = format!("{:#}", check(&format!("{ISO}{body}")).unwrap_err());
            assert!(err.contains(want), "{body}: {err}");
        }
        for (line, want) in [
            ("tpm=on", "`# vk: tpm` does not apply"),
            ("generalize=on", "`# vk: generalize` does not apply"),
            ("firmware=uefi-secboot", "expected bios or uefi"),
            ("disk=10G", "at least 20G"),
        ] {
            let err = format!("{:#}", check(&format!("# vk: {line}\n{ISO}")).unwrap_err());
            assert!(err.contains(want), "{line}: {err}");
        }
        check(&format!(
            "# vk: disk=60G firmware=bios cpus=2 mem=4G\n{ISO}ENV A=1\nWORKDIR /srv\nCOPY a .\n\
             RUN --network=default a\nRUN <<EOF\necho a\nEOF\nCMD [\"a\"]\n"
        ))
        .unwrap();
        // On the stage that installs only.
        let stages = parsed(&format!("{ISO}# vk: firmware=bios\nFROM base\n"));
        let err = check_stage(&stages[1], &ctx, false).unwrap_err();
        assert!(err.to_string().contains("the iso: stage only"), "{err}");
        let networked = parsed(&format!("{ISO}RUN --network=default a\n"));
        assert!(check_stage(&networked[0], &ctx, true).is_err());
    }

    #[test]
    fn a_shell_form_is_the_shells_last_argument_and_cmd_a_sh_line() {
        let text = Cmdline::Shell("echo \"$A\" | cat".into());
        let exec = Cmdline::Exec(["/bin/a", "it's", "b c", ""].map(String::from).to_vec());
        assert_eq!(argv(&sh(), &text), ["/bin/sh", "-c", "echo \"$A\" | cat"]);
        assert_eq!(argv(&sh(), &exec), ["/bin/a", "it's", "b c", ""]);
        assert_eq!(
            provision(&sh(), &text).as_deref(),
            Some("echo \"$A\" | cat")
        );
        assert_eq!(
            provision(&sh(), &exec).as_deref(),
            Some(r"/bin/a 'it'\''s' 'b c' ''")
        );
        for (first, want) in [("MODE=/a", "'MODE=/a' b"), ("if", "'if' b")] {
            let exec = Cmdline::Exec([first, "b"].map(String::from).to_vec());
            assert_eq!(provision(&sh(), &exec).as_deref(), Some(want));
        }
        let bash = ["/bin/bash", "-ec"].map(String::from);
        assert_eq!(
            provision(&bash, &text).as_deref(),
            Some("/bin/bash -ec 'echo \"$A\" | cat'")
        );
        assert_eq!(provision(&sh(), &Cmdline::Exec(Vec::new())), None);
    }

    #[test]
    fn a_path_is_resolved_against_the_working_directory() {
        for (path, workdir, want) in [
            ("a", None, "/a"),
            ("a/./b", Some("/srv"), "/srv/a/b"),
            ("../a", Some("/srv/app"), "/srv/a"),
            ("/etc//x/", Some("/srv"), "/etc/x"),
            ("../../..", Some("/srv"), "/"),
            (".", Some("/srv"), "/srv"),
        ] {
            assert_eq!(absolute(path, workdir), want, "{path} in {workdir:?}");
        }
    }

    #[test]
    fn a_copy_is_keyed_by_its_files_and_whether_they_are_executable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vk-linux-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("conf/sub")).unwrap();
        std::fs::write(dir.join("run.sh"), "x").unwrap();
        std::fs::write(dir.join("conf/sub/a.json"), "{}").unwrap();
        let chmod = |mode| {
            std::fs::set_permissions(dir.join("run.sh"), PermissionsExt::from_mode(mode)).unwrap()
        };
        let plan = |line: &str| {
            let stages = parsed(&format!("{ISO}{line}\n"));
            let Instruction::Copy(copy) = &stages[0].body[0] else {
                unreachable!()
            };
            let (targets, material) = copy_plan(copy, &dir, Some("/srv")).unwrap();
            let targets: Vec<_> = targets.into_iter().map(|t| (t.path, t.mode)).collect();
            (targets, material)
        };
        chmod(0o644);
        let (targets, plain) = plan("COPY run.sh /usr/local/bin/setup");
        assert_eq!(targets, [("/usr/local/bin/setup".to_string(), 0o644)]);
        chmod(0o664);
        assert_eq!(plan("COPY run.sh /usr/local/bin/setup").1, plain);
        chmod(0o755);
        let (targets, executable) = plan("COPY run.sh /usr/local/bin/setup");
        assert_eq!(targets, [("/usr/local/bin/setup".to_string(), 0o755)]);
        assert_ne!(executable, plain);
        std::fs::write(dir.join("run.sh"), "y").unwrap();
        assert_ne!(plan("COPY run.sh /usr/local/bin/setup").1, executable);
        std::fs::create_dir(dir.join("empty")).unwrap();
        let stages = parsed(&format!("{ISO}COPY empty /srv/\n"));
        let Instruction::Copy(copy) = &stages[0].body[0] else {
            unreachable!()
        };
        let err = copy_plan(copy, &dir, None).unwrap_err().to_string();
        assert!(err.contains("no file to copy"), "{err}");
        let before = plan("COPY conf /etc/app").1;
        std::fs::write(dir.join("conf/.env"), "secret").unwrap();
        std::fs::write(dir.join(".dockerignore"), "**/.env\n").unwrap();
        assert_eq!(plan("COPY conf /etc/app").1, before);
        for (line, want) in [
            ("COPY run.sh .", "/srv/run.sh"),
            ("COPY run.sh /opt/", "/opt/run.sh"),
            ("COPY conf /etc/app", "/etc/app/sub/a.json"),
        ] {
            assert_eq!(plan(line).0[0].0, want, "{line}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A build context holding `files` (path, content) and `links` (path, target).
    fn context(
        name: &str,
        files: &[(&str, &str)],
        links: &[(&str, &str)],
    ) -> crate::testtmp::Scratch {
        let ctx = crate::testtmp::Scratch::dir(name);
        for (path, content) in files {
            let path = ctx.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        for (path, target) in links {
            let path = ctx.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(target, path).unwrap();
        }
        ctx
    }

    fn plan(ctx: &Path, line: &str) -> Result<Vec<Target>> {
        let stages = parsed(&format!("{ISO}{line}\n"));
        let Instruction::Copy(copy) = &stages[0].body[0] else {
            unreachable!()
        };
        Ok(copy_plan(copy, ctx, None)?.0)
    }

    /// The path and content of each file `line` copies.
    fn copied(ctx: &Path, line: &str) -> Vec<(String, String)> {
        let targets = plan(ctx, line).unwrap_or_else(|e| panic!("{line}: {e:#}"));
        let content = |t: &Target| std::fs::read_to_string(&t.source).unwrap();
        targets
            .iter()
            .map(|t| (t.path.clone(), content(t)))
            .collect()
    }

    fn pairs(of: &[(&str, &str)]) -> Vec<(String, String)> {
        of.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn the_last_source_to_name_a_file_wins() {
        let ctx = context(
            "linux-sources",
            &[
                ("common/app.conf", "common"),
                ("common/base.conf", "base"),
                ("acme/app.conf", "acme"),
                ("a", "a"),
                ("b", "b"),
                (".dockerignore", "b\n"),
            ],
            &[],
        );
        for (line, app) in [
            ("COPY common/ acme/ /etc/app/", "acme"),
            ("COPY acme/ common/ /etc/app/", "common"),
        ] {
            let want = [("/etc/app/app.conf", app), ("/etc/app/base.conf", "base")];
            assert_eq!(copied(&ctx, line), pairs(&want), "{line}");
        }
        let err = plan(&ctx, "COPY a b /dest").unwrap_err().to_string();
        assert_eq!(err, "COPY b: .dockerignore excludes this source");
    }

    #[test]
    fn an_ignored_entry_is_not_even_resolved() {
        let ctx = context(
            "linux-ignored",
            &[
                ("app/main", "main"),
                ("app/logs/today", "log"),
                ("app/logs/keep/me", "kept"),
                ("conf/plain", "plain"),
                ("shared/env", "secret"),
                (
                    ".dockerignore",
                    "**/.env\n**/.venv\nresult\napp/logs\n!app/logs/keep\n",
                ),
            ],
            &[
                ("conf/.env", "../shared/env"),
                ("app/linked", "../conf/plain"),
                ("app/.venv/lib64", "lib"),
                ("app/.venv/lib/python", "/usr/bin/python3"),
                ("app/result", "/nix/store/absent"),
                ("result", "/nix/store/absent"),
            ],
        );
        // `result` alone does not match `app/result`.
        let err = format!("{:#}", plan(&ctx, "COPY app /srv/").unwrap_err());
        assert!(err.contains("app/result"), "{err}");
        std::fs::remove_file(ctx.join("app/result")).unwrap();
        let app = [
            ("/srv/linked", "plain"),
            ("/srv/logs/keep/me", "kept"),
            ("/srv/main", "main"),
        ];
        assert_eq!(copied(&ctx, "COPY app /srv/"), pairs(&app));
        assert_eq!(
            copied(&ctx, "COPY conf /srv/"),
            pairs(&[("/srv/plain", "plain")])
        );
        assert_eq!(
            copied(&ctx, "COPY ./app/logs /srv/"),
            pairs(&[("/srv/keep/me", "kept")])
        );
        // The whole context, whose own name no pattern matches.
        let all = copied(&ctx, "COPY . /srv/");
        let paths: Vec<_> = all.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/srv/.dockerignore",
                "/srv/app/linked",
                "/srv/app/logs/keep/me",
                "/srv/app/main",
                "/srv/conf/plain",
                "/srv/shared/env",
            ]
        );
        for line in ["COPY result /srv/", "COPY conf/.env /srv/"] {
            let err = plan(&ctx, line).unwrap_err().to_string();
            assert!(err.contains("excludes this source"), "{line}: {err}");
        }
        std::fs::write(ctx.join(".dockerignore"), "*\n!conf\n").unwrap();
        // `.dockerignore` includes the link but excludes its target.
        for (line, want) in [
            ("COPY conf /srv/", ".env: a symlink to a file"),
            ("COPY conf/.env /srv/", "leads to what"),
        ] {
            let err = format!("{:#}", plan(&ctx, line).unwrap_err());
            assert!(err.contains(want), "{line}: {err}");
        }
        std::fs::remove_file(ctx.join("conf/.env")).unwrap();
        let conf = pairs(&[("/srv/conf/plain", "plain")]);
        assert_eq!(copied(&ctx, "COPY . /srv/"), conf);
        std::fs::write(ctx.join(".dockerignore"), "*\n!conf\n!open\n").unwrap();
        std::os::unix::fs::symlink("shared", ctx.join("open")).unwrap();
        let err = format!("{:#}", plan(&ctx, "COPY open conf /srv/").unwrap_err());
        assert!(err.contains("COPY open: leads to what"), "{err}");
    }

    #[test]
    fn a_symlink_to_a_file_is_copied_as_the_file_under_its_own_name() {
        let ctx = context(
            "linux-links",
            &[("real/file", "content")],
            &[
                ("link", "real/file"),
                ("dir", "real"),
                ("tree/up", "../real"),
            ],
        );
        let named = |line| copied(&ctx, line);
        assert_eq!(named("COPY link /srv/"), pairs(&[("/srv/link", "content")]));
        assert_eq!(named("COPY dir /srv/"), pairs(&[("/srv/file", "content")]));
        let err = format!("{:#}", plan(&ctx, "COPY tree /srv/").unwrap_err());
        assert!(err.contains("a symlink to a directory"), "{err}");
    }

    #[test]
    fn a_file_changed_after_it_was_keyed_fails_the_copy() {
        let ctx = context("linux-changed", &[("a", "a"), ("b", "b")], &[]);
        let targets = plan(&ctx, "COPY a b /srv/").unwrap();
        let sent = |change: bool| {
            let mut sent = Vec::new();
            let result = send(&targets, |target, file| {
                let mut content = String::new();
                file.read_to_string(&mut content)?;
                sent.push((target.path.clone(), content));
                // Sending `a` changes `b` after its digest was computed.
                if change {
                    std::fs::write(ctx.join("b"), "changed")?;
                }
                Ok(())
            });
            (result, sent)
        };
        let (result, all) = sent(false);
        result.unwrap();
        assert_eq!(all, pairs(&[("/srv/a", "a"), ("/srv/b", "b")]));
        let err = sent(true).0.unwrap_err().to_string();
        assert!(err.ends_with("/b changed during the build"), "{err}");
    }

    #[test]
    fn a_run_that_loses_the_guest_is_named() {
        use crate::guestexec::StartFailure;
        let lost = not_run(anyhow::anyhow!("connection to the VM lost"), "reboot");
        let lost = format!("{lost:#}");
        assert!(lost.starts_with("RUN reboot: it was cut off"), "{lost}");
        assert!(lost.ends_with(": connection to the VM lost"), "{lost}");
        let absent = vk_core::exec::client::RunCmdError::StartFailed("not found".into());
        let absent = not_run(StartFailure::from_client(absent.into(), "x"), "[\"x\"]");
        assert_eq!(
            format!("{absent:#}"),
            "RUN [\"x\"]: starting x in the VM: not found"
        );
    }
}
