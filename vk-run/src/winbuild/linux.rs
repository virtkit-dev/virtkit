//! Build layers on an installed Linux system ([`crate::iso`]). On a cache miss, each `RUN`
//! or `COPY` boots an overlay, runs as root through [`crate::diskagent`] and shuts down.
//! The layer uses the same cache as Windows steps.
//!
//! The bundle records `ENV`. It applies to later `RUN` steps without changing the system.
//! Only `RUN --network=default` gets a network. The bundle stores `CMD` as a `/bin/sh` line.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use vk_core::dockerignore::Ignore;

use super::{
    AGENT_TIMEOUT, Install, Layer, Stage, Steps, copy_sources, disk_size, first_line, network_mode,
    shell, spawn_step_switch,
};
use crate::build::hex;
use crate::build::parser::{self, Cmdline, Instruction};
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
            from.image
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

/// Apply the instructions of `stage`, named `label`, to `layer`, with the files `COPY` names in
/// `context`.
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
    // `check_stage` does not know the shell of the stage this one builds on.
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
        match guest.run(&argv, &l.env, l.workdir.as_deref(), &mut out)? {
            0 => Ok(()),
            code => bail!("RUN {shown} exited {code}"),
        }
    })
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
        copy.sources.join(" "),
        copy.dest
    );
    step(layer, &material, steps, false, |guest, _| {
        for target in &targets {
            let source = target.source.display();
            let file =
                std::fs::File::open(&target.source).with_context(|| format!("reading {source}"))?;
            let mut file = Hashed(file, Sha256::new());
            guest
                .put(&target.path, target.mode, &mut file)
                .with_context(|| format!("COPY to {}", target.path))?;
            // The cache key must describe the bytes actually sent to the guest.
            if hex(&file.1.finalize()) != target.digest {
                bail!("{source} changed during the build");
            }
        }
        Ok(())
    })
}

/// Plan the `COPY` and include each target path, mode and content digest in the cache key.
fn copy_plan(
    copy: &parser::Copy,
    context: &Path,
    workdir: Option<&str>,
) -> Result<(Vec<Target>, String)> {
    let (mut files, has_dir) = copy_sources(context, &copy.sources)?;
    let ignored = Ignore::load(&context.canonicalize()?);
    files.retain(|(_, path)| !ignored.excluded(path, ignored.parent_excluded(path)));
    if files.is_empty() {
        bail!("COPY {}: no file to copy", copy.sources.join(" "));
    }
    let into_dir = copy.dest.ends_with('/')
        || matches!(copy.dest.rsplit('/').next(), Some("." | ".."))
        || files.len() > 1
        || has_dir;
    let base = absolute(&copy.dest, workdir);
    let mut material = format!("SH-COPY\0{base}\0{into_dir}");
    let mut targets = Vec::new();
    for (rel, source) in files {
        let path = if into_dir {
            absolute(&rel, Some(&base))
        } else {
            base.clone()
        };
        let mode = file_mode(&source)?;
        let digest = crate::winiso::sha256_file(&source)?;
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

/// Use [`super::cached_step`] to look up `material` on `layer`. On a miss, boot an overlay
/// with the requested network, create any pending `WORKDIR`, apply `act` and shut down.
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
        let check = |text: &str| check_stage(&parsed(text)[0], Path::new("/ctx"), false);
        for (body, want) in [
            ("USER admin\n", "every step as root"),
            ("ARG V\n", "ARG is not supported"),
            ("ADD a.tar /\n", "ADD is not supported"),
            ("COPY --from=other a /\n", "COPY --from"),
            ("COPY --chown=a a /\n", "--chown"),
            ("COPY --exclude=*.md a /\n", "COPY --exclude"),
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
        let err = check_stage(&stages[1], Path::new("/ctx"), false).unwrap_err();
        assert!(err.to_string().contains("the iso: stage only"), "{err}");
        let networked = parsed(&format!("{ISO}RUN --network=default a\n"));
        assert!(check_stage(&networked[0], Path::new("/ctx"), true).is_err());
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
}
