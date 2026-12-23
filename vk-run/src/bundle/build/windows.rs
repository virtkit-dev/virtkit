//! The steps of a Windows stage, through qemu-ga ([`crate::winexec`]). `ENV`, `WORKDIR` and `SHELL`
//! shape the `RUN` steps after them. `# vk: disk=` sizes a `winiso:` stage's install,
//! `# vk: generalize=on` ends the stage with sysprep, `# vk: activate=online` starts it by
//! activating Windows, and `# vk: firmware=uefi-secboot` enrolls Microsoft's Secure Boot keys.
//!
//! As Docker does on Windows, a shell-form `RUN` is the program line `<SHELL> <text>` (by
//! default `cmd /S /C <text>`), and runs as qemu-ga does, as SYSTEM. Its exit code 3010 or 1641
//! asks for a restart (`--reboot=auto`); `--reboot=always|never` overrides. A step has no
//! network unless its `RUN` says `--network=default`. `CMD` is the image's provisioning, which
//! the bundle records; `ENTRYPOINT` is refused.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use super::{
    AGENT_TIMEOUT, Layer, Stage, Steps, SwitchGuard, copy_sources, disk_size, first_line, flag,
    layer_record, network_mode, remote_step, shell, step, step_key,
};
use crate::build::parser::{self, Cmdline, Instruction};
use crate::bundle::cache::Lookup;
use crate::qga::Client;
use crate::vmm::Disk;

/// The shell of a shell-form `RUN`, as Docker's on Windows.
pub(super) const DEFAULT_SHELL: [&str; 3] = ["cmd", "/S", "/C"];

/// How long sysprep has to generalize the image and power the guest off.
const SYSPREP_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// The step's Windows licensing result ([`crate::wineval::Evaluation`]), stored in its layer
/// directory.
pub(super) const EVALUATION: &str = "evaluation.json";

/// Refuse what `stage` asks for that a Windows build does not do, before anything boots.
pub(super) fn check_stage(stage: &Stage, context: &Path, no_network: bool) -> Result<()> {
    let from = &stage.from;
    if from.guest.egress.is_some() {
        bail!("`# vk: allow-ip` and `allow-name` do not apply to a Windows build yet");
    }
    let winiso =
        crate::winiso::Source::of_stage(&from.image, &from.extra_flags, context)?.is_some();
    let generalize = stage.directive("generalize") == Some("on");
    for (key, value) in &from.guest.windows {
        match key.as_str() {
            "disk" if !winiso => bail!("`# vk: disk` sizes a winiso: stage's install only"),
            "disk" => {
                disk_size(value)?;
            }
            "generalize" if !matches!(value.as_str(), "on" | "off") => {
                bail!("`# vk: generalize={value}`: expected on or off")
            }
            "generalize" => {}
            "activate" if !matches!(value.as_str(), "online" | "off") => {
                bail!("`# vk: activate={value}`: expected online or off")
            }
            "activate" if value == "online" && no_network => {
                bail!("`# vk: activate=online`: --build-net none forbids it")
            }
            // Sysprep would discard the activation it follows.
            "activate" if value == "online" && generalize => {
                bail!("`# vk: activate=online` does not apply to a stage that says generalize=on")
            }
            "activate" => {}
            "firmware" if !matches!(value.as_str(), "uefi" | "uefi-secboot") => {
                bail!("`# vk: firmware={value}`: expected uefi or uefi-secboot")
            }
            "firmware" => {}
            "tpm" if !matches!(value.as_str(), "on" | "off") => {
                bail!("`# vk: tpm={value}`: expected on or off")
            }
            "tpm" => {}
            // Parsed for the Windows build, which does not act on them yet.
            _ => bail!("`# vk: {key}` is not supported yet"),
        }
    }
    if !winiso && let Some((name, _)) = from.extra_flags.first() {
        bail!(
            "FROM {}: --{name} applies to a winiso: stage only",
            crate::bundle::media::shown_spec(&from.image)
        );
    }
    for instruction in &stage.body {
        match instruction {
            Instruction::Run(run) => {
                reboot_mode(run)?;
                if network_mode(run)? && no_network {
                    bail!("RUN --network=default: --build-net none forbids it");
                }
            }
            Instruction::Copy(copy) => {
                if copy.add.is_some() {
                    bail!("ADD is not supported in a Windows build");
                }
                if copy.from.is_some() {
                    bail!("COPY --from is not supported in a Windows build yet");
                }
                if copy.chown.is_some() || copy.chmod.is_some() || copy.link {
                    bail!("COPY --chown, --chmod and --link do not apply to a Windows build");
                }
            }
            Instruction::Other { name, args } if name == "SHELL" => {
                shell(args)?;
            }
            Instruction::Other { name, .. } if name == "ONBUILD" => {
                bail!("{name} is not supported in a Windows build")
            }
            Instruction::Arg { name, .. } => {
                bail!("ARG {name}: a Windows build takes no build arguments")
            }
            Instruction::User(user) => {
                bail!("USER {user}: a Windows build runs every step as SYSTEM, through qemu-ga")
            }
            Instruction::Entrypoint(_) => {
                bail!("ENTRYPOINT: a Windows image provisions with CMD alone")
            }
            _ => {}
        }
    }
    Ok(())
}

/// A `RUN`'s `--reboot` (`auto` by default), refusing the flags a Windows build does not take.
fn reboot_mode(run: &parser::Run) -> Result<&str> {
    if !run.mounts.is_empty() || run.security.is_some() {
        bail!("RUN --mount and --security do not apply to a Windows build");
    }
    // Its command line is a batch file's line, which a heredoc's newlines would end.
    if run.heredoc.is_some() {
        bail!("RUN heredocs are not supported in a Windows build");
    }
    if let Some((name, _)) = run.extra_flags.iter().find(|(k, _)| k != "reboot") {
        bail!("RUN --{name}: a Windows build takes --reboot only");
    }
    if run.extra_flags.len() > 1 {
        bail!("RUN --reboot given twice");
    }
    match flag(&run.extra_flags, "reboot").unwrap_or("auto") {
        reboot @ ("auto" | "always" | "never") => Ok(reboot),
        reboot => bail!("RUN --reboot={reboot}: expected auto, always or never"),
    }
}

/// Whether a `RUN` that exited `code` restarts the guest, under its `--reboot`; `None` when it
/// failed.
fn wants_restart(reboot: &str, code: i32) -> Option<bool> {
    match (reboot, code) {
        ("always", 0) | ("auto", 3010 | 1641) => Some(true),
        (_, 0) => Some(false),
        _ => None,
    }
}

/// Build the layers of `stage` on `layer`. The last step of the `target` stage also asks Windows
/// how long it keeps working (see [`crate::wineval`]).
pub(super) fn apply(
    layer: &mut Layer,
    stage: &Stage,
    label: &str,
    context: &Path,
    target: bool,
    steps: &Steps,
) -> Result<()> {
    machine_directives(stage, layer)?;
    // A generalized image carries no clock of its own: each machine starts a new grace.
    let generalized = stage.directive("generalize") == Some("on");
    let last = (target && !generalized).then(|| last_step(&stage.body));
    if stage.directive("activate") == Some("online") {
        eprintln!("virtkit: [{label}] activate (online)");
        // Record licensing here in case a later stage adds no layer of its own.
        let steps = &Steps {
            evaluation: true,
            ..*steps
        };
        activate_step(layer, steps, crate::vms::unix_now(), |layer, material| {
            step(layer, material, steps, true, |ga, _, _| {
                let allowlist = !matches!(steps.net, crate::build::BuildNet::All);
                crate::wineval::activate(ga, allowlist)
            })
        })?;
    }
    for (n, instruction) in stage.body.iter().enumerate() {
        let what = format!("[{label} {}/{}]", n + 1, stage.body.len());
        let steps = &Steps {
            evaluation: last == Some(n),
            ..*steps
        };
        match instruction {
            Instruction::Env(pairs) => {
                for (k, v) in pairs {
                    layer.env.retain(|(name, _)| !name.eq_ignore_ascii_case(k));
                    layer.env.push((k.clone(), v.clone()));
                    layer.unsaved_env.push((k.clone(), v.clone()));
                }
            }
            Instruction::Workdir(dir) => {
                layer.workdir = Some(absolute(dir, layer.workdir.as_deref()));
                layer.unmade_workdir = true;
            }
            Instruction::Other { name, args } if name == "SHELL" => layer.shell = shell(args)?,
            Instruction::Run(run) => run_step(layer, run, &what, steps)?,
            Instruction::Copy(copy) => copy_step(layer, copy, &what, context, steps)?,
            Instruction::Cmd(cmd) => layer.provision = provision(&layer.shell, cmd),
            // Recorded by the image's run config in a later step; nothing to build.
            _ => {}
        }
    }
    if generalized {
        // Its step also makes the stage's last ENV and WORKDIR. Generalizing an image built
        // FROM a generalized one runs sysprep again, which Windows allows a limited number of
        // times (its rearm count).
        eprintln!("virtkit: [{label}] generalize (sysprep)");
        // The key includes the answer and password: each bundle supplies its own password,
        // so different passwords produce different layers.
        let answer = generalize_answer(&layer.password);
        step(
            layer,
            &format!("GENERALIZE\0{answer}"),
            steps,
            false,
            |ga, _, vm| generalize(ga, &answer, vm),
        )?;
        layer.generalized = true;
    } else if !layer.unsaved_env.is_empty() || layer.unmade_workdir {
        // As Docker keeps a stage's last ENV and WORKDIR in its image.
        eprintln!("virtkit: [{label}] saving ENV and WORKDIR");
        let steps = &Steps {
            evaluation: last == Some(stage.body.len()),
            ..*steps
        };
        step(layer, "SAVE", steps, false, |_, _, _| Ok(()))?;
    }
    Ok(())
}

/// Builds that first activate an evaluation here restart its clock and invalidate later layers
/// at each new period.
const ACTIVATE_PERIOD: u64 = 30 * 24 * 60 * 60;

/// Two prior periods cover a full period of failed renewals. A 180-day Server evaluation
/// first activated in either period still has more than 90 days left.
const ACTIVATE_FALLBACK_PERIODS: u64 = 2;

/// Cache material for the activation step in the current [`ACTIVATE_PERIOD`]. The parent key
/// staggers renewals across installs and gives hosts building the same parent the same phase.
fn activate_material(parent: &str, now: u64) -> String {
    // Use the first eight hex digits of the SHA-256 layer key, or zero if they cannot be read.
    let phase = parent
        .get(..8)
        .and_then(|head| u64::from_str_radix(head, 16).ok())
        .unwrap_or(0)
        % ACTIVATE_PERIOD;
    format!("ACTIVATE\0online\0{}", (now + phase) / ACTIVATE_PERIOD)
}

/// Try the current activation layer first on every build. If making it fails, even at guest
/// boot, warn with the cause and try the newest cached activation from the previous
/// [`ACTIVATE_FALLBACK_PERIODS`] periods. This lets builds continue through activation outages.
fn activate_step(
    layer: &mut Layer,
    steps: &Steps,
    now: u64,
    attempt: impl FnOnce(&mut Layer, &str) -> Result<()>,
) -> Result<()> {
    let Err(e) = attempt(layer, &activate_material(&layer.key, now)) else {
        return Ok(());
    };
    let Some(previous) = (1..=ACTIVATE_FALLBACK_PERIODS)
        .map(|back| activate_material(&layer.key, now.saturating_sub(back * ACTIVATE_PERIOD)))
        .find(|material| has_step(layer, material, steps))
    else {
        return Err(e);
    };
    eprintln!("virtkit: warning: {e:#}; building on a previous activation instead");
    step(layer, &previous, steps, true, |_, _, _| {
        bail!("the previous activation is gone from the cache")
    })
}

/// Look for the step on `layer` locally and, when pulls are enabled, in the shared cache.
fn has_step(layer: &Layer, material: &str, steps: &Steps) -> bool {
    let key = step_key(layer, material);
    let here = crate::bundle::cache::has(&steps.cache.join("layers").join(&key), "complete");
    // One that cannot be read cannot be built on, here or in the registry.
    let Ok(here) = here else {
        return false;
    };
    here || steps.pull
        && steps
            .registry
            .is_some_and(|rg| matches!(remote_step(rg, &key), Lookup::Found(_)))
}

/// Which of `body`'s instructions makes a stage's last layer: its last `RUN` or `COPY`, or
/// `body.len()` for the step saving an `ENV` or `WORKDIR` after it.
fn last_step(body: &[Instruction]) -> usize {
    let saved = |i: &Instruction| matches!(i, Instruction::Env(_) | Instruction::Workdir(_));
    match body
        .iter()
        .rposition(|i| matches!(i, Instruction::Run(_) | Instruction::Copy(_)))
    {
        Some(n) if !body[n..].iter().any(saved) => n,
        _ => body.len(),
    }
}

/// The evaluation a step recorded in its layer directory `dir`; none if it recorded none.
pub(super) fn read_evaluation(dir: &Path) -> crate::wineval::Evaluation {
    crate::bundle::cache::read(dir, EVALUATION)
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// The evaluation the bundle at `dir` records; none if it records none.
pub(super) fn bundle_evaluation(dir: &Path) -> crate::wineval::Evaluation {
    layer_record(dir)
        .and_then(|record| serde_json::from_value(record).ok())
        .unwrap_or_default()
}

/// Warn, as `what`, when the bundle at `dir` records an evaluation past or near its end.
pub fn warn_evaluation(dir: &Path, what: &str) {
    if let Some(warning) = bundle_evaluation(dir).warning(crate::vms::unix_now()) {
        eprintln!("virtkit: warning: {what}: {warning}");
    }
}

/// Apply `stage`'s machine directives (`firmware`, `tpm`) to `layer`.
/// Stages built on this layer inherit them.
fn machine_directives(stage: &Stage, layer: &mut Layer) -> Result<()> {
    let firmware = stage.directive("firmware");
    let tpm = stage.directive("tpm");
    if layer.bios {
        // A BIOS machine has neither UEFI variables nor a TPM.
        if let Some(firmware) = firmware {
            bail!("# vk: firmware={firmware}: the layer boots through a BIOS");
        }
        if tpm == Some("on") {
            bail!("# vk: tpm=on: a layer that boots through a BIOS has no TPM");
        }
    }
    if let Some(firmware) = firmware {
        layer.secure_boot = firmware == "uefi-secboot";
    }
    if let Some(tpm) = tpm {
        layer.tpm = tpm == "on";
    }
    Ok(())
}

/// Where a generalize step writes its answer file, as [`SYSPREP`] names it. The next step on the
/// generalized layer deletes it (see [`make_step`]), as it holds the Administrator password; a
/// bundle of the generalized layer itself still has it.
const GENERALIZE_ANSWER: &str = r"C:\vk\generalize.xml";

/// Generalize the image and power off; its next boot runs [`GENERALIZE_XML`].
const SYSPREP: &str = r"C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown /quiet /unattend:C:\vk\generalize.xml";

/// [`GENERALIZE_XML`] with the Administrator password `password`.
fn generalize_answer(password: &str) -> String {
    GENERALIZE_XML.replace("@PASSWORD@", &crate::winiso::xml_escape(password))
}

/// Write the answer file `answer` through `ga`, start sysprep and wait for it to power `vm` off.
fn generalize(ga: &mut Client, answer: &str, vm: &mut crate::uefi::Guest) -> Result<()> {
    crate::winexec::put(ga, GENERALIZE_ANSWER, answer.as_bytes())?;
    // Sysprep powers the guest off when it is done; nothing to wait for but that.
    crate::winexec::exec_command_line(ga, SYSPREP, &[], None, true, &mut std::io::sink())?;
    if !vm.wait_poweroff(SYSPREP_TIMEOUT)? {
        bail!(
            "sysprep did not power the guest off within {}s",
            SYSPREP_TIMEOUT.as_secs()
        );
    }
    Ok(())
}

/// The answer file a generalized image's first boot runs: a fresh computer name, no OOBE
/// pages, the image's Administrator password (`@PASSWORD@`).
const GENERALIZE_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>*</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <UserAccounts>
        <AdministratorPassword><Value>@PASSWORD@</Value><PlainText>true</PlainText></AdministratorPassword>
      </UserAccounts>
      <OOBE><HideEULAPage>true</HideEULAPage><ProtectYourPC>3</ProtectYourPC><SkipMachineOOBE>true</SkipMachineOOBE></OOBE>
    </component>
  </settings>
</unattend>
"#;

fn run_step(layer: &mut Layer, run: &parser::Run, what: &str, steps: &Steps) -> Result<()> {
    let reboot = reboot_mode(run)?;
    let network = network_mode(run)?;
    let line = command_line(&layer.shell, &run.cmd);
    eprintln!("virtkit: {what} RUN {}", first_line(&line));
    let material = run_material(layer, &line, reboot, network);
    step(layer, &material, steps, network, |ga, l, vm| {
        let code = crate::winexec::exec_command_line(
            ga,
            &line,
            &l.env,
            l.workdir.as_deref(),
            false,
            &mut std::io::stderr().lock(),
        )?;
        let Some(restart) = wants_restart(reboot, code) else {
            bail!("RUN {} exited {code}", first_line(&line));
        };
        if restart {
            eprintln!("virtkit: {what} restarting the guest");
            restart_guest(ga, code, vm)?;
        }
        Ok(())
    })
}

/// A `RUN` step's material: its command line, flags, and the `ENV` and `WORKDIR` it runs with.
fn run_material(layer: &Layer, line: &str, reboot: &str, network: bool) -> String {
    format!(
        "RUN\0{line}\0{reboot}\0{network}\0{:?}\0{:?}",
        layer.env, layer.workdir
    )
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
    step(layer, &material, steps, false, |ga, _, _| {
        make_dirs(ga, targets.iter().map(|(t, _)| t.as_str()))?;
        for (target, path) in &targets {
            let file =
                std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
            crate::winexec::write_from(ga, target, file)?;
        }
        Ok(())
    })
}

/// The Windows command line `cmd` is: a shell form after `shell`, as Docker runs it on
/// Windows, or the exec form's arguments quoted.
pub fn command_line(shell: &[String], cmd: &Cmdline) -> String {
    let quoted = |args: &[String]| {
        args.iter()
            .map(|a| crate::winexec::quote_arg(a))
            .collect::<Vec<_>>()
            .join(" ")
    };
    match cmd {
        Cmdline::Shell(text) => format!("{} {text}", quoted(shell)),
        Cmdline::Exec(argv) => quoted(argv),
    }
}

/// The provisioning a `CMD` records: its command line, or none for `CMD []`, which clears it
/// as in Docker.
fn provision(shell: &[String], cmd: &Cmdline) -> Option<String> {
    Some(command_line(shell, cmd)).filter(|line| !line.is_empty())
}

/// `path` made absolute against the stage's `WORKDIR` (or `C:\`): one with a drive or a UNC
/// path stays, one with a leading `\` or `/` is rooted at `C:`.
fn absolute(path: &str, workdir: Option<&str>) -> String {
    let path = path.replace('/', "\\");
    if path.as_bytes().get(1) == Some(&b':') || path.starts_with("\\\\") {
        path
    } else if path.starts_with('\\') {
        format!("C:{path}")
    } else {
        format!("{}\\{path}", workdir.unwrap_or("C:").trim_end_matches('\\'))
    }
}

/// Whether a `COPY` destination names a directory: a trailing separator, or `.` or `..`.
fn names_dir(dest: &str) -> bool {
    dest.ends_with('\\') || matches!(dest.rsplit('\\').next(), Some("." | ".."))
}

/// What a `COPY` writes: each source file's guest path and host path, and the step's material,
/// which names every target and digest, as the files are hashed a piece at a time.
fn copy_plan(
    copy: &parser::Copy,
    context: &Path,
    workdir: Option<&str>,
) -> Result<(Vec<(String, PathBuf)>, String)> {
    let (files, has_dir) = copy_sources(context, &copy.sources)?;
    let dest = copy.dest.replace('/', "\\");
    let into_dir = names_dir(&dest) || files.len() > 1 || has_dir;
    let base = absolute(&dest, workdir);
    let mut material = format!("COPY\0{base}\0{into_dir}");
    let mut targets = Vec::new();
    for (rel, path) in files {
        let target = copy_target(&base, &rel, into_dir);
        let digest = crate::bundle::media::sha256_file(&path)?;
        material.push_str(&format!("\0{target}\0{digest}"));
        targets.push((target, path));
    }
    Ok((targets, material))
}

/// Where the file `rel` of a `COPY` to the absolute `base` lands, `.` and `..` resolved.
fn copy_target(base: &str, rel: &str, into_dir: bool) -> String {
    let path = if into_dir {
        format!("{base}\\{}", rel.replace('/', "\\"))
    } else {
        base.to_string()
    };
    // The root, `C:` or `\\server\share`, stays; `..` goes no higher.
    let parts: Vec<&str> = path.split('\\').collect();
    let root_len = if path.starts_with("\\\\") { 4 } else { 1 };
    let (root, rest) = parts.split_at(root_len.min(parts.len()));
    let mut out: Vec<&str> = Vec::new();
    for part in rest {
        match *part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            part => out.push(part),
        }
    }
    format!("{}\\{}", root.join("\\"), out.join("\\"))
}

/// `s` as a PowerShell single-quoted string; PowerShell takes the typographic single quotes
/// for quotes too.
fn ps_quote(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// A PowerShell line creating the directory `dir`, as `mkdir -p` would.
fn mkdir_line(dir: &str) -> String {
    format!(
        "New-Item -ItemType Directory -Force -Path {} | Out-Null",
        ps_quote(dir)
    )
}

/// Create the directories `files` go into, in one command.
fn make_dirs<'a>(ga: &mut Client, files: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut dirs: Vec<&str> = files
        .filter_map(|f| f.rsplit_once('\\').map(|(d, _)| d))
        .collect();
    dirs.sort();
    dirs.dedup();
    if dirs.is_empty() {
        return Ok(());
    }
    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    for dir in &dirs {
        script.push_str(&mkdir_line(dir));
        script.push('\n');
    }
    match crate::winexec::powershell(ga, &script, "COPY")? {
        0 => Ok(()),
        code => bail!("creating {} in the guest failed ({code})", dirs.join(", ")),
    }
}

/// Restart the guest in place, after a step that exited `code`, and wait for its agent.
fn restart_guest(ga: &mut Client, code: i32, guest: &mut crate::uefi::Guest) -> Result<()> {
    crate::winexec::restart(ga, code, &mut || guest.running())?;
    let socket = guest.agent_socket();
    *ga = Client::connect_while(&socket, AGENT_TIMEOUT, "build step", &mut || {
        guest.running()
    })
    .context("qemu-ga did not come back after the restart")?;
    Ok(())
}

/// Boot the cached `layer` without a network to query Windows' licensing and record the answer
/// in its directory `dir`. Later builds reuse it: the answer is a date.
pub(super) fn evaluate_cached(layer: &Layer, dir: &Path, steps: &Steps) -> Result<()> {
    let entry = crate::bundle::cache::open_entry(dir)?
        .with_context(|| format!("{} is gone from the Windows build cache", dir.display()))?;
    let scratch = steps.refs.scratch(dir)?;
    let work = scratch.make_dir("run")?;
    let disk = scratch.path().join(crate::bundle::cache::BUILT_DISK);
    crate::qcow2::create_new_overlay(&disk, &layer.disk)?;
    let evaluation = make_step(layer, &work, &disk, steps, false, |_, _, _| Ok(()));
    // Best effort: the next attempt at this key clears a leftover (see [`super::clear_attempts`]).
    scratch.remove();
    if let Some(evaluation) = evaluation? {
        let evaluation = serde_json::to_string(&evaluation)?;
        crate::bundle::cache::replace(&entry, EVALUATION, evaluation.as_bytes())?;
    }
    Ok(())
}

/// [`step`]'s guest: boot `disk` with `work` as its run directory and, given `network`, on a
/// switch of its own as `vk run --net` has; make the variables `ENV` set and the directory
/// `WORKDIR` named since the last step, apply `act`, and power off. Returns what Windows said
/// of its licensing when `steps` asks for it.
pub(super) fn make_step(
    layer: &Layer,
    work: &Path,
    disk: &Path,
    steps: &Steps,
    network: bool,
    act: impl FnOnce(&mut Client, &Layer, &mut crate::uefi::Guest) -> Result<()>,
) -> Result<Option<crate::wineval::Evaluation>> {
    if layer.nt5 {
        bail!(
            "a Windows Server 2003 layer takes no build step (RUN, COPY, ENV, WORKDIR): vk \
             waits for Windows through PowerShell, which Server 2003 lacks"
        );
    }
    // Declared before the guest, so it outlives it.
    let mut switch = SwitchGuard(None);
    let mut nics = Vec::new();
    if network {
        let vsock = work.join("vsock.sock");
        let (allow_ip, allow_name, restrict) = steps.net.switch_policy();
        let spawn = crate::run::spawn_vm_switch(
            &vsock,
            work,
            crate::run::NET_VSOCK_PORT,
            allow_ip,
            allow_name,
            &[],
            &[],
            &[],
            &[],
            &[],
            None,
            None,
            None,
            None,
            restrict,
            steps.net.cap(),
            None,
            None,
            crate::prio::Prio::Normal,
        );
        let (child, attach) = match tokio::runtime::Handle::try_current() {
            Ok(rt) => rt.block_on(spawn),
            Err(_) => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .context("starting a runtime to spawn the step's switch")?
                .block_on(spawn),
        }?;
        switch.0 = Some(child);
        nics = attach.nics;
    }
    if layer.secure_boot {
        crate::uefi::seed_secure_boot(work)?;
    }
    let mut vm = crate::uefi::Guest::boot(
        work,
        "vk-build",
        vec![Disk::overlay(disk.to_path_buf())],
        steps.cpus,
        steps.mem,
        nics,
        steps.refs.chunk_dirs(),
        layer.bios.then(|| crate::uefi::BiosMedia {
            nt5: layer.nt5,
            ..Default::default()
        }),
    )?;
    let mut ga = setup_complete(&mut vm)?;
    if layer.generalized {
        // Best effort: the answer file only matters for the password it holds.
        let _ = crate::winexec::cmd(&mut ga, &["del", "/f", "/q", GENERALIZE_ANSWER]);
    }
    let workdir = layer.workdir.as_deref().filter(|_| layer.unmade_workdir);
    if let Some(script) = prepare_script(&layer.unsaved_env, workdir) {
        match crate::winexec::powershell(&mut ga, &script, "ENV/WORKDIR")? {
            0 => {}
            code => bail!("saving ENV and WORKDIR failed ({code})"),
        }
    }
    act(&mut ga, layer, &mut vm)?;
    let evaluation = if steps.evaluation {
        eprintln!("virtkit:   reading Windows' licensing");
        crate::wineval::query(&mut ga)
    } else {
        None
    };
    drop(ga);
    vm.shutdown()?;
    Ok(evaluation)
}

/// [`crate::uefi::wait_started`] for a step's guest `vm`, within [`AGENT_TIMEOUT`].
fn setup_complete(vm: &mut crate::uefi::Guest) -> Result<Client> {
    let (socket, console) = (vm.agent_socket(), vm.console());
    crate::uefi::wait_started(&socket, &console, AGENT_TIMEOUT, "build step", &mut || {
        vm.running()
    })
}

/// The PowerShell making `vars` machine-wide environment variables, as Docker persists `ENV` in
/// the image, and creating `workdir`, as Docker does a `WORKDIR`; `None` when there is neither.
fn prepare_script(vars: &[(String, String)], workdir: Option<&str>) -> Option<String> {
    if vars.is_empty() && workdir.is_none() {
        return None;
    }
    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    for (k, v) in vars {
        script.push_str(&format!(
            "[Environment]::SetEnvironmentVariable({}, {}, 'Machine')\n",
            ps_quote(k),
            ps_quote(v)
        ));
    }
    if let Some(dir) = workdir {
        script.push_str(&mkdir_line(dir));
        script.push('\n');
    }
    Some(script)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::build::Refs;
    use crate::bundle::build::tests::{WINISO, layer, parsed, refusal, scratch};

    #[test]
    fn sysprep_reads_the_answer_file_a_generalize_step_writes() {
        assert!(SYSPREP.ends_with(&format!("/unattend:{GENERALIZE_ANSWER}")));
    }

    #[test]
    fn run_takes_reboot_and_network_only() {
        let reboot = |text: &str| {
            let stages = parsed(&format!("FROM x\n{text}\n"));
            let Instruction::Run(run) = &stages[0].body[0] else {
                unreachable!()
            };
            reboot_mode(run).map(str::to_string)
        };
        assert_eq!(reboot("RUN a").unwrap(), "auto");
        assert_eq!(reboot("RUN --reboot=never a").unwrap(), "never");
        assert!(reboot("RUN --reboot=sometimes a").is_err());
        assert!(reboot("RUN --reboot=never --reboot=always a").is_err());
        assert!(reboot("RUN --timeout=5m a").is_err());
        assert!(reboot("RUN --mount=type=cache,target=/c a").is_err());
        assert!(reboot("RUN --security=insecure a").is_err());
        let network = |text: &str| {
            let stages = parsed(&format!("FROM x\n{text}\n"));
            let Instruction::Run(run) = &stages[0].body[0] else {
                unreachable!()
            };
            network_mode(run)
        };
        assert!(!network("RUN a").unwrap());
        assert!(!network("RUN --network=none a").unwrap());
        assert!(network("RUN --network=default --reboot=never a").unwrap());
        assert!(network("RUN --network=host a").is_err());
    }

    #[test]
    fn a_run_restarts_on_its_exit_code_as_reboot_says() {
        assert_eq!(wants_restart("auto", 0), Some(false));
        assert_eq!(wants_restart("auto", 3010), Some(true));
        assert_eq!(wants_restart("auto", 1641), Some(true));
        assert_eq!(wants_restart("always", 0), Some(true));
        assert_eq!(wants_restart("never", 0), Some(false));
        assert_eq!(wants_restart("never", 3010), None);
        assert_eq!(wants_restart("always", 3010), None);
        assert_eq!(wants_restart("auto", 1), None);
    }

    #[test]
    fn what_a_windows_build_does_not_do_is_refused_before_it_boots() {
        let refused = [
            ("USER admin\n", "runs every step as SYSTEM"),
            ("ARG V\n", "takes no build arguments"),
            ("ADD a.zip C:/\n", "ADD is not supported"),
            ("ADD a.zip C:\\tools\n", "ADD is not supported"),
            ("COPY --from=other a C:/\n", "COPY --from"),
            ("COPY --chown=a a C:/\n", "--chown"),
            ("COPY ${SRC} C:/\n", "variable substitution"),
            ("ENV P=$PATH\n", "variable substitution"),
            ("WORKDIR $HOME\n", "variable substitution"),
            ("ENV ${K}=v\n", "variable substitution"),
            ("SHELL []\n", "non-empty JSON array"),
            ("RUN --network=host a\n", "--network=host"),
            ("ENTRYPOINT [\"a\"]\n", "provisions with CMD alone"),
            (
                "RUN <<EOF\necho a\nEOF\n",
                "heredocs are not supported in a Windows build",
            ),
        ];
        for (body, want) in refused {
            let err = refusal(&format!("{WINISO}{body}"));
            assert!(err.contains(want), "{body}: {err}");
        }
        // Single quotes keep `$` literal.
        let quoted = parsed(&format!(
            "# escape=`\n{WINISO}ENV P=\"C:\\a b\" Q='$X'\nWORKDIR \"C:/x y\"\n"
        ));
        assert_eq!(
            quoted[0].body,
            [
                Instruction::Env(vec![
                    ("P".into(), r"C:\a b".into()),
                    ("Q".into(), "$X".into())
                ]),
                Instruction::Workdir("C:/x y".into())
            ]
        );
        let directives = [
            ("hyperv=on", "`# vk: hyperv` is not supported yet"),
            ("tpm=yes", "expected on or off"),
            ("generalize=yes", "expected on or off"),
            ("activate=on", "expected online or off"),
            (
                "activate=online generalize=on",
                "does not apply to a stage that says generalize=on",
            ),
            ("firmware=bios", "expected uefi or uefi-secboot"),
            ("disk=10G", "at least 20G"),
            ("disk=lots", "at least 20G"),
        ];
        for (line, want) in directives {
            let err = refusal(&format!("# vk: {line}\n{WINISO}"));
            assert!(err.contains(want), "{line}: {err}");
        }
        let err = refusal("# vk: disk=60G\nFROM base\n");
        assert!(err.contains("a winiso: stage's install only"), "{err}");
        let sized = parsed(&format!("# vk: disk=60G generalize=on\n{WINISO}"));
        check_stage(&sized[0], Path::new("/ctx"), false).unwrap();
        for firmware in ["uefi", "uefi-secboot"] {
            let stage = parsed(&format!("# vk: firmware={firmware}\n{WINISO}"));
            check_stage(&stage[0], Path::new("/ctx"), false).unwrap();
        }
        // A TPM is the image's machines', kept by the stages built on it until one says off.
        let mut built = layer();
        for (directives, tpm) in [
            ("# vk: tpm=on\n", true),
            ("", true),
            ("# vk: tpm=off\n", false),
        ] {
            let stage = parsed(&format!("{directives}{WINISO}"));
            check_stage(&stage[0], Path::new("/ctx"), false).unwrap();
            machine_directives(&stage[0], &mut built).unwrap();
            assert_eq!(built.tpm, tpm, "{directives}");
        }
        built.bios = true;
        for directives in ["# vk: tpm=on\n", "# vk: firmware=uefi-secboot\n"] {
            let stage = parsed(&format!("{directives}{WINISO}"));
            assert!(
                machine_directives(&stage[0], &mut built).is_err(),
                "{directives}"
            );
        }
        machine_directives(&parsed(&format!("# vk: tpm=off\n{WINISO}"))[0], &mut built).unwrap();
        assert_eq!(disk_size("60G").unwrap(), 60 << 30);
        let err = refusal("FROM base --drivers=x\n");
        assert!(
            err.contains("--drivers applies to a winiso: stage only"),
            "{err}"
        );
        let ok = parsed(&format!(
            "{WINISO}ENV A=1 B=cost$\nWORKDIR C:/app\nSHELL [\"powershell\", \"-Command\"]\n\
             RUN --reboot=always a\nCOPY a b C:/app/\nLABEL x=y\n"
        ));
        check_stage(&ok[0], Path::new("/ctx"), false).unwrap();
        // --build-net none leaves a step no network to ask for.
        let networked = parsed(&format!("{WINISO}RUN --network=default a\n"));
        check_stage(&networked[0], Path::new("/ctx"), false).unwrap();
        let err = check_stage(&networked[0], Path::new("/ctx"), true).unwrap_err();
        assert!(
            format!("{err:#}").contains("--build-net none forbids it"),
            "{err:#}"
        );
        let unactivated = parsed(&format!("# vk: activate=off generalize=on\n{WINISO}"));
        check_stage(&unactivated[0], Path::new("/ctx"), true).unwrap();
        let activated = parsed(&format!("# vk: activate=online\n{WINISO}"));
        check_stage(&activated[0], Path::new("/ctx"), false).unwrap();
        let err = check_stage(&activated[0], Path::new("/ctx"), true).unwrap_err();
        assert!(
            format!("{err:#}").contains("--build-net none forbids it"),
            "{err:#}"
        );
        let offline = parsed(&format!("{WINISO}RUN --network=none a\nRUN a\n"));
        check_stage(&offline[0], Path::new("/ctx"), true).unwrap();
    }

    #[test]
    fn a_command_line_is_the_shell_and_its_text_or_the_arguments_quoted() {
        let shell: Vec<String> = DEFAULT_SHELL.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            command_line(&shell, &Cmdline::Shell("echo a & echo b".into())),
            "cmd /S /C echo a & echo b"
        );
        assert_eq!(
            command_line(&shell, &Cmdline::Exec(vec!["a b".into(), "c".into()])),
            "\"a b\" c"
        );
    }

    #[test]
    fn cmd_is_recorded_as_a_command_line_and_cmd_empty_clears_it() {
        let cmd = |text: &str| {
            let stages = parsed(&format!("FROM x\n{text}\n"));
            let Instruction::Cmd(cmd) = &stages[0].body[0] else {
                unreachable!()
            };
            cmd.clone()
        };
        let powershell = vec!["powershell".to_string(), "-Command".to_string()];
        assert_eq!(
            provision(&powershell, &cmd("CMD a b")).as_deref(),
            Some("powershell -Command a b")
        );
        // MSVCRT quoting: a blank quotes the argument, a quote is escaped.
        assert_eq!(
            provision(&powershell, &cmd(r#"CMD ["setup.cmd", "a \"b\" c"]"#)).as_deref(),
            Some(r#"setup.cmd "a \"b\" c""#)
        );
        assert_eq!(provision(&powershell, &cmd("CMD []")), None);
    }

    /// A Server 2003 layer refuses a step before it boots anything.
    #[test]
    fn a_server_2003_layer_takes_no_step() {
        let refs = Refs::default();
        let steps = Steps {
            cpus: 2,
            mem: "4G",
            cache: Path::new("/nonexistent"),
            registry: None,
            pull: true,
            net: &crate::build::BuildNet::All,
            refs: &refs,
            evaluation: true,
        };
        let nt5 = Layer {
            bios: true,
            nt5: true,
            ..layer()
        };
        let dir = Path::new("/nonexistent");
        let err = make_step(&nt5, dir, dir, &steps, false, |_, _, _| Ok(())).unwrap_err();
        assert!(err.to_string().contains("takes no build step"), "{err}");
    }

    #[test]
    fn relative_paths_land_under_the_workdir() {
        assert_eq!(absolute("C:\\vk\\a", Some("D:\\x")), "C:\\vk\\a");
        assert_eq!(absolute("a.txt", Some("C:\\app\\")), "C:\\app\\a.txt");
        assert_eq!(absolute("a.txt", None), "C:\\a.txt");
        assert_eq!(absolute("/app/a.txt", Some("D:\\x")), "C:\\app\\a.txt");
        assert_eq!(absolute("\\app", None), "C:\\app");
        assert_eq!(absolute("sub/dir", Some("C:\\app")), "C:\\app\\sub\\dir");
        assert_eq!(absolute("\\\\srv\\share", None), "\\\\srv\\share");
    }

    #[test]
    fn a_copy_lands_in_a_directory_or_on_its_destination() {
        assert!(names_dir("C:\\app\\") && names_dir(".") && names_dir("x\\.."));
        assert!(!names_dir("C:\\app\\a.txt"));
        assert_eq!(
            copy_target("C:\\app\\", "sub/b.ps1", true),
            "C:\\app\\sub\\b.ps1"
        );
        assert_eq!(
            copy_target("C:\\app\\a.ps1", "x.ps1", false),
            "C:\\app\\a.ps1"
        );
        assert_eq!(copy_target("C:\\work\\..\\..", "a.txt", true), "C:\\a.txt");
        assert_eq!(
            copy_target("\\\\srv\\share\\.\\x\\..", "a.txt", true),
            "\\\\srv\\share\\a.txt"
        );
    }

    #[test]
    fn a_step_key_covers_what_env_and_workdir_left_it_to_make() {
        let base = layer();
        let key = step_key(&base, "COPY\0x");
        assert_eq!(key, step_key(&base, "COPY\0x"));
        assert_ne!(key, step_key(&base, "COPY\0y"));
        let mut env = layer();
        env.unsaved_env.push(("A".into(), "1".into()));
        assert_ne!(key, step_key(&env, "COPY\0x"));
        let mut workdir = layer();
        workdir.workdir = Some("C:\\app".into());
        // A workdir made by an earlier step is in the material of the steps that use it.
        assert_eq!(key, step_key(&workdir, "COPY\0x"));
        workdir.unmade_workdir = true;
        assert_ne!(key, step_key(&workdir, "COPY\0x"));
        // Network access changes the step's cache material.
        assert_ne!(
            run_material(&base, "a", "auto", true),
            run_material(&base, "a", "auto", false)
        );
    }

    #[test]
    fn env_and_workdir_are_made_with_their_quotes_doubled() {
        assert_eq!(prepare_script(&[], None), None);
        let script = prepare_script(&[("A".into(), "it's".into())], Some("C:\\a'b")).unwrap();
        assert_eq!(
            script,
            "$ErrorActionPreference = 'Stop'\n\
             [Environment]::SetEnvironmentVariable('A', 'it''s', 'Machine')\n\
             New-Item -ItemType Directory -Force -Path 'C:\\a''b' | Out-Null\n"
        );
        assert_eq!(ps_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
    }

    #[test]
    fn the_copy_key_covers_where_each_file_lands() {
        let ctx = scratch("copykey");
        std::fs::write(ctx.join("a.txt"), "a").unwrap();
        let plan = |dest: &str, workdir: Option<&str>| {
            let copy = parser::Copy {
                sources: vec!["a.txt".into()],
                dest: dest.into(),
                json: false,
                from: None,
                chown: None,
                chmod: None,
                link: false,
                add: None,
                extra_flags: Vec::new(),
            };
            let (targets, material) = copy_plan(&copy, &ctx, workdir).unwrap();
            let targets: Vec<String> = targets.into_iter().map(|(t, _)| t).collect();
            (targets, material)
        };
        // `C:/app` and `C:/app/` make different layers: a file `app`, or `app\a.txt`.
        let (file, file_key) = plan("C:/app", None);
        let (dir, dir_key) = plan("C:/app/", None);
        assert_eq!(file, vec!["C:\\app"]);
        assert_eq!(dir, vec!["C:\\app\\a.txt"]);
        assert_ne!(file_key, dir_key);
        let (here, here_key) = plan(".", Some("C:\\work"));
        assert_eq!(here, vec!["C:\\work\\a.txt"]);
        assert_ne!(here_key, plan(".", Some("C:\\other")).1);
        std::fs::write(ctx.join("a.txt"), "b").unwrap();
        assert_ne!(dir_key, plan("C:/app/", None).1);
        let _ = std::fs::remove_dir_all(&ctx);
    }

    #[test]
    fn the_last_step_is_the_last_run_or_copy_or_the_save_after_it() {
        let last = |text: &str| last_step(&parsed(text)[0].body);
        assert_eq!(last("FROM b\nRUN a\nCOPY x C:/\nCMD c\n"), 1);
        assert_eq!(last("FROM b\nRUN a\nENV A=1\nRUN b\n"), 2);
        assert_eq!(last("FROM b\nRUN a\nWORKDIR C:/w\n"), 2);
        assert_eq!(last("FROM b\nENV A=1\n"), 1);
        assert_eq!(last("FROM b\nCMD c\n"), 1);
    }

    #[test]
    fn a_stage_activates_anew_each_period_and_falls_back_on_the_previous_activation() {
        let period = ACTIVATE_PERIOD;
        let plain = "0".repeat(64);
        assert_eq!(
            activate_material(&plain, 5 * period),
            activate_material(&plain, 6 * period - 1)
        );
        assert_ne!(
            activate_material(&plain, 6 * period - 1),
            activate_material(&plain, 6 * period)
        );
        // Another parent renews at another time: this one an hour (0xe10 seconds) earlier.
        let shifted = format!("00000e10{}", "0".repeat(56));
        assert_eq!(
            activate_material(&shifted, 6 * period - 3600),
            activate_material(&plain, 6 * period)
        );
        assert_ne!(
            activate_material(&shifted, 6 * period - 3601),
            activate_material(&shifted, 6 * period - 3600)
        );

        let root = scratch("activate");
        let cache = root.join("cache");
        let mut parent = layer();
        parent.key = plain.clone();
        let parent_dir = cache.join("layers").join(&parent.key);
        parent.disk = parent_dir.join("disk.qcow2");
        std::fs::create_dir_all(&parent_dir).unwrap();
        std::fs::write(&parent.disk, vec![0; 1 << 20]).unwrap();
        std::fs::write(parent_dir.join("complete"), "").unwrap();
        let seed = |now: u64| {
            let key = step_key(&parent, &activate_material(&parent.key, now));
            let dir = cache.join("layers").join(&key);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("disk.qcow2"), vec![0; 1 << 20]).unwrap();
            std::fs::write(dir.join("complete"), "").unwrap();
            std::fs::write(dir.join(EVALUATION), "{}").unwrap();
            key
        };
        let refs = Refs::default();
        let steps = Steps {
            cpus: 2,
            mem: "4G",
            cache: &cache,
            registry: None,
            pull: true,
            net: &crate::build::BuildNet::All,
            refs: &refs,
            evaluation: true,
        };
        let now = 10 * period;
        let unreachable = |_: &mut Layer, _: &str| -> Result<()> { bail!("no servers") };

        // With no cached activation, return the renewal error.
        let mut built = parent.clone();
        let err = activate_step(&mut built, &steps, now, unreachable).unwrap_err();
        assert!(format!("{err:#}").contains("no servers"), "{err:#}");
        // An activation three periods old is too old to build on.
        seed(now - 3 * period);
        assert!(activate_step(&mut built, &steps, now, unreachable).is_err());
        assert_eq!(built.key, parent.key);
        // Two periods cover a full period of failed renewals.
        let older = seed(now - 2 * period);
        activate_step(&mut built, &steps, now, unreachable).unwrap();
        assert_eq!(built.key, older);
        // Prefer the newer fallback.
        let mut built = parent.clone();
        let previous = seed(now - period);
        activate_step(&mut built, &steps, now, unreachable).unwrap();
        assert_eq!(built.key, previous);
        // A current cache hit needs no fallback.
        let current = seed(now);
        assert_ne!(current, previous);
        let mut built = parent.clone();
        activate_step(&mut built, &steps, now, |layer, material| {
            step(layer, material, &steps, true, |_, _, _| bail!("not cached"))
        })
        .unwrap();
        assert_eq!(built.key, current);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn has_step_finds_a_layer_the_build_cache_holds() {
        let root = scratch("has-step");
        let cache = root.join("cache");
        std::fs::create_dir_all(cache.join("layers")).unwrap();
        let rg = crate::config::Registry::for_share(
            root.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let mut parent = layer();
        parent.key = "0".repeat(64);
        let refs = Refs::default();
        let mut steps = Steps {
            cpus: 2,
            mem: "4G",
            cache: &cache,
            registry: Some(&rg),
            pull: true,
            net: &crate::build::BuildNet::All,
            refs: &refs,
            evaluation: true,
        };
        let material = activate_material(&parent.key, 0);
        assert!(!has_step(&parent, &material, &steps));

        let raw = root.join("base.raw");
        std::fs::write(&raw, vec![0; 1 << 20]).unwrap();
        let disk = root.join("disk.qcow2");
        crate::qcow2::create_overlay(&disk, &raw).unwrap();
        let key = step_key(&parent, &material);
        crate::bundle::cache::push(
            &rg,
            &key,
            &disk,
            &Default::default(),
            None,
            serde_json::json!({"password": "pa"}),
        )
        .unwrap();
        assert!(has_step(&parent, &material, &steps));
        // A build that does not pull layers cannot build on it.
        steps.pull = false;
        assert!(!has_step(&parent, &material, &steps));
        // Nor on one here through a link.
        let here = cache.join("layers").join(&key);
        std::fs::create_dir_all(&here).unwrap();
        std::os::unix::fs::symlink(&raw, here.join("complete")).unwrap();
        assert!(!has_step(&parent, &material, &steps));
        std::fs::remove_file(here.join("complete")).unwrap();
        std::fs::write(here.join("complete"), b"").unwrap();
        assert!(has_step(&parent, &material, &steps));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_generalize_answer_carries_the_password_escaped_and_keys_the_step() {
        let answer = generalize_answer("a&<b");
        assert!(answer.contains("<Value>a&amp;&lt;b</Value>"), "{answer}");
        // The install's own languages stay: a localized Windows has no en-US to switch to.
        assert!(!answer.contains("en-US"), "{answer}");
        let key = |password: &str| {
            step_key(
                &layer(),
                &format!("GENERALIZE\0{}", generalize_answer(password)),
            )
        };
        assert_ne!(key("one"), key("two"));
        assert_eq!(key("one"), key("one"));
    }
}
