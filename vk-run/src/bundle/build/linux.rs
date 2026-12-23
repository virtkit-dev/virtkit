//! Linux stages installed from an ISO ([`crate::iso`]).

use std::path::Path;

use anyhow::{Result, bail};

use super::{Install, Stage, disk_size};
use crate::build::parser;

/// Default shell for shell-form `RUN`, as in Docker on Linux.
pub const DEFAULT_SHELL: [&str; 2] = ["/bin/sh", "-c"];

/// Reject unsupported directives and instructions before booting this Linux stage.
pub fn check_stage(stage: &Stage, context: &Path, _no_network: bool) -> Result<()> {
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
    if let Some(instruction) = stage.body.first() {
        bail!(
            "{} is not supported in an iso: build yet",
            parser::keyword_of(instruction)
        );
    }
    Ok(())
}

/// `0755` for an executable file of the build context, else `0644`: as Git does, so checkouts
/// with different umasks share the cache.
pub fn kept_mode(meta: &std::fs::Metadata) -> u32 {
    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
    if mode & 0o111 != 0 { 0o755 } else { 0o644 }
}

#[cfg(test)]
mod tests {
    use super::super::stages;
    use super::*;

    const ISO: &str = "FROM iso:a.iso@sha256:39ede51524a38ee6cb0045036b10fe0e90b291b144ddc583e7ba09ab5a709020 --kernel=/k --initrd=/i AS base\n";

    #[test]
    fn what_an_iso_build_does_not_do_is_refused_before_it_boots() {
        let check = |text: &str, n: usize| {
            let stages = stages(parser::parse(text).unwrap()).unwrap();
            check_stage(&stages[n], Path::new("/ctx"), false)
        };
        for (line, want) in [
            ("tpm=on", "`# vk: tpm` does not apply"),
            ("generalize=on", "`# vk: generalize` does not apply"),
            ("firmware=uefi-secboot", "expected bios or uefi"),
            ("disk=10G", "at least 20G"),
        ] {
            let err = format!(
                "{:#}",
                check(&format!("# vk: {line}\n{ISO}"), 0).unwrap_err()
            );
            assert!(err.contains(want), "{line}: {err}");
        }
        let machine = "# vk: disk=60G firmware=bios cpus=2 mem=4G\n";
        check(&format!("{machine}{ISO}"), 0).unwrap();
        // On the stage that installs only.
        let derived = format!("{ISO}# vk: firmware=bios\nFROM base\n");
        let err = check(&derived, 1).unwrap_err();
        assert!(err.to_string().contains("the iso: stage only"), "{err}");
        let err = check(&format!("{ISO}RUN a\n"), 0).unwrap_err();
        assert!(err.to_string().contains("RUN is not supported"), "{err}");
    }
}
