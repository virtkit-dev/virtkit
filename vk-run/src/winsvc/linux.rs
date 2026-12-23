//! Provision a [`crate::iso`] service as root through vk-agent ([`crate::diskagent`]).
//!
//! Wait for [`crate::diskagent::Network`] to assign the address at each boot, even without
//! DHCP. Store secrets under `/run/secrets` so they disappear on reboot.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::START_TIMEOUT;
use crate::compose::{Cmd, Secret};
use crate::diskagent::Agent;

/// Pass a compose `command` list directly or split a string as Docker does. If absent,
/// run the image's recorded `CMD` with `/bin/sh -c`.
pub fn argv(command: Option<Cmd>, recorded: Option<String>) -> Result<Option<Vec<String>>> {
    let argv = match (command, recorded) {
        (Some(command), _) => command.into_argv()?,
        (None, Some(line)) => crate::winbuild::LINUX_SHELL
            .map(String::from)
            .into_iter()
            .chain([line])
            .collect(),
        (None, None) => Vec::new(),
    };
    Ok(Some(argv).filter(|argv| !argv.is_empty()))
}

/// What one start's provisioning runs in the guest.
pub struct Provisioning<'a> {
    /// names the service in messages
    pub label: &'a str,
    /// the service's runtime dir
    pub dir: &'a Path,
    pub argv: Option<&'a [String]>,
    pub workdir: Option<&'a str>,
    pub env: &'a [(String, String)],
    pub secrets: &'a [Secret],
}

impl Provisioning<'_> {
    /// Wait for the agent and network, then provision the guest and write output to `log`
    /// at `log_path`. `running` reports whether the guest is still up.
    pub fn run(
        &self,
        log: &mut std::fs::File,
        log_path: &Path,
        running: &mut dyn FnMut() -> bool,
    ) -> Result<()> {
        let label = self.label;
        let console = self.dir.join(crate::run::CONSOLE_LOG);
        let secrets = self
            .secrets
            .iter()
            .map(|secret| {
                let content = std::fs::read(&secret.file)
                    .with_context(|| format!("{label}: reading {}", secret.file.display()))?;
                Ok((secret.target.clone(), content))
            })
            .collect::<Result<Vec<_>>>()?;
        let addr = crate::diskagent::addr(self.dir);
        let agent = Agent::connect(addr, START_TIMEOUT, label, running)
            .with_context(|| format!("{label}: see {}", console.display()))?;
        agent.wait_network().context(label.to_string())?;
        agent.put_secrets(&secrets).context(label.to_string())?;
        let Some(argv) = self.argv else {
            return Ok(());
        };
        let code = agent
            .run(argv, self.env, self.workdir, log)
            .with_context(|| format!("{label}: its provisioning; see {}", console.display()))?;
        log.flush()?;
        match code {
            0 => Ok(()),
            code => bail!(
                "{label}: its provisioning exited {code}\n{}",
                crate::run::tail(log_path, 20)
            ),
        }
    }
}
