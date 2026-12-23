//! Run vk-agent in a Linux guest that boots from a bundle's disk.
//!
//! A `FROM iso:` installer calls [`FINISH`] to install the systemd launcher ([`UNIT`]).
//! At each boot a small read-only disk ([`disk`]) triggers the unit and supplies its
//! [`start_script`] and agent. The agent defaults to vk's own and answers over vsock.
//! The script also schedules [`Network`] setup if requested.

use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use futures::SinkExt;
use vk_core::addr::SocketAddr;
use vk_core::messages::{CmdExec, Message, RunMode};

use crate::guestexec::{GUEST_ROOT, OutputSink};
use crate::vmm::{Disk, VsockPort};

/// The unit that starts the agent in the guest.
const UNIT: &str = include_str!("diskagent/vk-agent.service");

/// Install [`UNIT`] in the new system and report success at the end of installation.
const FINISH: &str = include_str!("diskagent/finish.sh");

/// Report the reason for an installation failure.
const FAIL: &str = include_str!("diskagent/fail.sh");

/// Console line [`FINISH`] writes after a successful install.
pub const INSTALLED: &str = "virtkit: the installation is complete";

/// Console line [`FAIL`] writes, up to the reason the installation failed.
pub const FAILED: &str = "virtkit: the installation failed: ";

/// Sets up a [`Network`] in the guest.
const NETWORK: &str = include_str!("diskagent/network.sh");

/// The agent disk's volume label, which [`UNIT`] waits for.
const LABEL: &str = "VKAGENT";

/// The agent disk, in the run directory.
pub const DISK: &str = "vk-agent.iso";

/// The vsock port the agent serves, as in vk's other guests.
const PORT: u32 = crate::units::VSOCK_PORT;

/// The directory of [`TOOLS`], in the installer's initrd and on its `--seed` disk.
pub const TOOLS_DIR: &str = "vk";

/// What vk gives an installer: paths, modes and contents.
pub const TOOLS: [(&str, u32, &str); 3] = [
    ("vk/finish", 0o755, FINISH),
    ("vk/fail", 0o755, FAIL),
    ("vk/vk-agent.service", 0o644, UNIT),
];

/// [`TOOLS`] as a cpio archive, which the kernel unpacks over the initrd it follows.
pub fn tools_archive() -> Result<Vec<u8>> {
    let mut cpio = vk_disk::cpio::CpioWriter::new(Vec::new());
    cpio.dirs_for(TOOLS[0].0, 0o755)?;
    for (path, mode, content) in TOOLS {
        cpio.file_bytes(path, mode, content.as_bytes())?;
    }
    Ok(cpio.finish()?)
}

/// The guest's switch address, assigned even if it never requests a lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    /// Use the switch as gateway and name server unless a host tap is present.
    pub gateway: Option<Ipv4Addr>,
}

/// Run `network` setup in a separate unit so the agent can answer while the guest
/// configures its network. Failures go to the `vk-network.service` journal, or to
/// `/run/vk-network.failed` if the unit could not be created.
/// Without `network`, remove only vk's previous name server before starting the agent.
fn start_script(network: Option<&Network>) -> String {
    let mut script = "#!/bin/sh\n".to_string();
    if let Some(Network {
        addr,
        prefix,
        gateway,
    }) = network
    {
        // Support systemd 219. `--no-block` came later and `-p After=` needs 233.
        let mac = vk_core::net::mac_for_ip(*addr);
        let gateway = gateway.map_or("none".to_string(), |ip| ip.to_string());
        // On restart, retry setup only if it never finished and the unit is not loaded.
        script.push_str(&format!(
            "rm -f /run/vk-network.failed\n\
             [ -e /run/vk-network ] ||\n\
             \tsystemctl show -p LoadState vk-network.service | grep -q =loaded ||\n\
             \terror=$(systemd-run --quiet --unit=vk-network \\\n\
             \t\t/run/vk-agent/network {mac} {addr}/{prefix} {gateway} 2>&1) ||\n\
             \tprintf 'systemd-run: %s\\n' \"$error\" | tee /run/vk-network.failed >&2\n"
        ));
    } else {
        script.push_str("/run/vk-agent/network\n");
    }
    script.push_str(&format!(
        "exec /run/vk-agent/vk-agent --socket vsock://{PORT} serve\n"
    ));
    script
}

/// Write the agent disk in `work` with the guest's `network` settings. Use `agent` if
/// supplied or vk's own agent otherwise.
pub fn disk(work: &Path, agent: Option<&Path>, network: Option<&Network>) -> Result<Disk> {
    use std::os::unix::fs::OpenOptionsExt;

    let agent = crate::guesttrim::Agent::load(agent)?;
    // A user-supplied run directory may already contain an `agent` directory.
    let tree = work.join(format!("agent-{}", crate::scratch::random_nonce()?));
    std::fs::create_dir(&tree).with_context(|| format!("creating {}", tree.display()))?;
    let start = start_script(network);
    for (name, content) in [
        ("vk-agent", agent.bytes()),
        ("start", start.as_bytes()),
        ("network", NETWORK.as_bytes()),
    ] {
        let path = tree.join(name);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&path)
            .and_then(|mut f| f.write_all(content))
            .with_context(|| format!("writing {}", path.display()))?;
    }
    let iso = work.join(DISK);
    vk_disk::iso9660::write_iso(&tree, &iso, LABEL, &Default::default())?;
    // Only the disk is read from here on.
    let _ = std::fs::remove_dir_all(&tree);
    Ok(Disk::raw(iso, true))
}

fn vsock(work: &Path) -> PathBuf {
    work.join("vsock.sock")
}

/// The agent's vsock port for the guest running in `work`.
pub fn vsock_port(work: &Path) -> VsockPort {
    VsockPort::exec(&vsock(work), PORT)
}

/// The address of that agent.
pub fn addr(work: &Path) -> SocketAddr {
    crate::vmm::exec_addr(&vsock(work), PORT)
}

/// Use the agent disk in `work` to identify guests with vk-agent.
/// The socket may still be missing early in boot.
pub fn addr_if_any(work: &Path) -> Option<SocketAddr> {
    work.join(DISK).exists().then(|| addr(work))
}

/// Ask the guest at `addr` to power off without waiting for shutdown to finish.
pub async fn power_off(addr: &SocketAddr) -> Result<()> {
    match systemctl(addr, "poweroff").await? {
        Asked::Accepted => Ok(()),
        Asked::CutOff => bail!("systemctl poweroff was cut off"),
    }
}

/// Ask the guest at `addr` to reboot without waiting for the restart to finish. Shutdown stops
/// vk-agent and its commands, so a `systemctl` cut off after it started counts as accepted.
pub async fn reboot(addr: &SocketAddr) -> Result<()> {
    systemctl(addr, "reboot").await.map(drop)
}

/// How a `systemctl` that started in the guest ended, unless it failed.
enum Asked {
    Accepted,
    /// A signal killed it, or the connection to vk-agent was lost first.
    CutOff,
}

async fn systemctl(addr: &SocketAddr, verb: &str) -> Result<Asked> {
    let ask = async {
        let (mut stream, mut sink) = vk_core::net::connect(addr)
            .await
            .context("connecting to vk-agent")?;
        sink.send(Message::CmdExec(CmdExec {
            name: "systemctl".into(),
            args: ["--no-block", verb].map(String::from).to_vec(),
            env: Vec::new(),
            clear_env: false,
            mode: RunMode::Interactive,
            dir: None,
            tty: None,
            user: None,
            raw: false,
        }))
        .await?;
        match crate::guestexec::next(&mut stream).await? {
            Message::StartOK => {}
            Message::StartErr { msg } => bail!("starting systemctl: {msg}"),
            other => bail!("unexpected reply to exec: {other:?}"),
        }
        loop {
            match crate::guestexec::next(&mut stream).await {
                Ok(Message::ExecDone(ended)) => match ended.code {
                    Some(0) => return Ok(Asked::Accepted),
                    Some(code) => bail!("systemctl {verb} exited {code}"),
                    None => return Ok(Asked::CutOff),
                },
                Ok(_) => {}
                Err(_) => return Ok(Asked::CutOff),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), ask)
        .await
        .context("vk-agent did not answer")?
}

/// How long [`ROUTE`] waits for a default route.
const ROUTE_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// Some DHCP clients configure DNS after the default route.
const NAME_SERVER_TIMEOUT: Duration = Duration::from_secs(10);

/// `sh -c ROUTE vk <seconds> <seconds>` waits for a default route, then a DNS server.
/// Only the route timeout fails the check.
const ROUTE: &str = r#"
has_route() {
	while read -r _ dest _ _ _ _ _ mask _; do
		[ "$dest$mask" != 0000000000000000 ] || return 0
	done </proc/net/route
	return 1
}
wait_for() {
	left=$1
	until "$2"; do
		[ "$left" -gt 0 ] || return 1
		left=$((left - 1))
		sleep 1
	done
}
has_server() {
	grep -q '^nameserver' /etc/resolv.conf 2>/dev/null
}
wait_for "$1" has_route || exit 1
wait_for "$2" has_server || :"#;

/// Time allowed for the guest's own network setup followed by [`Network`] configuration.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Wait for `network.sh` to finish with `sh -c NETWORK_UP vk <seconds>`.
const NETWORK_UP: &str = r#"
for try in $(seq "$1"); do
	[ ! -e /run/vk-network ] || exit 0
	if [ -e /run/vk-network.failed ]; then
		cat /run/vk-network.failed
		exit 1
	fi
	if systemctl is-failed --quiet vk-network.service; then
		journalctl --no-pager -o cat -n 20 -u vk-network.service
		exit 1
	fi
	sleep 1
done
if ! systemctl is-active --quiet network.target; then
	echo "network.target is not reached yet; waiting for:"
	systemctl list-jobs --no-pager --no-legend
fi
echo "vk-network.service has not finished:"
journalctl --no-pager -o cat -n 20 -u vk-network.service
exit 1"#;

/// Root-only directory for service secrets on tmpfs.
const SECRETS_DIR: &str = "/run/secrets";

/// `sh -c CREATE vk <path> <mode>` creates the parent directories and file,
/// then reads the first bytes from stdin.
const CREATE: &str = r#"umask 022
if [ -d "$1" ]; then
	echo "it is a directory: a destination that ends with / copies into it"
	exit 1
fi
mkdir -p "${1%/*}/" && rm -f "$1" && umask 077 && { chmod "$2" "$1" && cat; } >>"$1""#;

/// Keep only the tail of guest output to bound host memory use.
#[derive(Default)]
struct Tail(Vec<u8>);

impl Tail {
    const KEPT: usize = 16 << 10;
}

impl Write for Tail {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(bytes);
        self.0.drain(..self.0.len().saturating_sub(Tail::KEPT));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A guest can answer and then hang. Allow enough time for vk's longest check, [`NETWORK_UP`].
const CHECK_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Runs commands as root through the vk-agent of a guest.
pub struct Agent {
    addr: SocketAddr,
    rt: tokio::runtime::Runtime,
}

impl Agent {
    /// Wait up to `timeout` for the booting `guest`'s agent. Use `label` in progress messages.
    pub fn of(guest: &mut crate::uefi::Guest, label: &str, timeout: Duration) -> Result<Agent> {
        let (addr, console) = (guest.vk_agent(), guest.console());
        Agent::connect(addr, timeout, label, &mut || guest.running())
            .with_context(|| format!("see {}", console.display()))
    }

    /// Wait up to `timeout` for the agent at `addr` while the guest is `running`.
    /// Use `label` in progress messages.
    pub fn connect(
        addr: SocketAddr,
        timeout: Duration,
        label: &str,
        running: &mut dyn FnMut() -> bool,
    ) -> Result<Agent> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("starting a runtime for vk-agent's connections")?;
        let end = Instant::now() + timeout;
        let mut progress = crate::qga::Progress::new(label);
        loop {
            progress.tick();
            let probe =
                vk_core::status::get_status_within(&addr, vk_core::status::BOOT_PROBE_BUDGET);
            let Err(e) = rt.block_on(probe) else {
                return Ok(Agent { addr, rt });
            };
            if !running() {
                bail!("the guest powered off while starting");
            }
            if Instant::now() >= end {
                bail!("vk-agent did not answer within {}s: {e}", timeout.as_secs());
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Run `command` with `stdin` and stream output to `out`. Return its exit code or 128
    /// plus the signal number. Fail if it takes longer than `limit`.
    fn exec(
        &self,
        command: &[String],
        env: Vec<String>,
        dir: Option<&str>,
        stdin: Vec<u8>,
        limit: Option<Duration>,
        out: &mut dyn Write,
    ) -> Result<i32> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let sink = OutputSink::Routed(std::sync::Arc::new(move |_, bytes| {
            // The receiver lives until the command has ended.
            let _ = tx.send(bytes.to_vec());
        }));
        let ended = self.rt.block_on(async {
            let run = crate::guestexec::exec_in(
                &self.addr,
                command,
                env,
                dir.map(str::to_string),
                stdin,
                Some(GUEST_ROOT.to_string()),
                &sink,
                None,
            );
            tokio::pin!(run);
            let late = tokio::time::sleep(limit.unwrap_or(Duration::MAX));
            tokio::pin!(late);
            loop {
                tokio::select! {
                    ended = &mut run => break ended,
                    () = &mut late, if limit.is_some() => {
                        bail!("the guest did not run a command to its end in time")
                    }
                    Some(bytes) = rx.recv() => {
                        out.write_all(&bytes)?;
                        out.flush()?;
                    }
                }
            }
        })?;
        while let Ok(bytes) = rx.try_recv() {
            out.write_all(&bytes)?;
        }
        out.flush()?;
        match (ended.code, ended.signal) {
            (Some(code), _) => Ok(code),
            (None, Some(signal)) => Ok(128 + signal),
            (None, None) => bail!("vk-agent named no exit code"),
        }
    }

    /// Run the `/bin/sh` program `script` with `args`, for vk's own housekeeping.
    fn check(&self, script: &str, args: &[&str], stdin: Vec<u8>) -> Result<()> {
        let mut command = ["/bin/sh", "-c", script, "vk"].map(String::from).to_vec();
        command.extend(args.iter().map(|a| a.to_string()));
        let mut said = Tail::default();
        match self.exec(
            &command,
            Vec::new(),
            None,
            stdin,
            Some(CHECK_TIMEOUT),
            &mut said,
        )? {
            0 => Ok(()),
            _ => bail!("in the guest: {}", String::from_utf8_lossy(&said.0).trim()),
        }
    }

    /// Return the last 16 KiB of output from `/bin/sh` regardless of exit code.
    pub fn answer(&self, script: &str) -> Result<String> {
        let command = ["/bin/sh", "-c", script].map(String::from);
        let mut said = Tail::default();
        let limit = Some(CHECK_TIMEOUT);
        self.exec(&command, Vec::new(), None, Vec::new(), limit, &mut said)?;
        Ok(String::from_utf8_lossy(&said.0).into_owned())
    }

    /// Run `argv` in `dir` with `env`, stream output to `out` and return the exit code.
    pub fn run(
        &self,
        argv: &[String],
        env: &[(String, String)],
        dir: Option<&str>,
        out: &mut dyn Write,
    ) -> Result<i32> {
        let env = crate::shexec::environment(env);
        self.exec(argv, env, dir, Vec::new(), None, out)
    }

    /// Return `false` if the guest gets no default route within [`ROUTE_TIMEOUT`].
    pub fn wait_route(&self) -> Result<bool> {
        let [route, server] =
            [ROUTE_TIMEOUT, NAME_SERVER_TIMEOUT].map(|limit| limit.as_secs().to_string());
        let command = ["/bin/sh", "-c", ROUTE, "vk", &route, &server].map(String::from);
        let mut said = Tail::default();
        let limit = Some(CHECK_TIMEOUT);
        let code = self
            .exec(&command, Vec::new(), None, Vec::new(), limit, &mut said)
            .context("waiting for the guest's network")?;
        Ok(code == 0)
    }

    /// Wait until the guest has the address its [`Network`] gives it.
    pub fn wait_network(&self) -> Result<()> {
        let seconds = NETWORK_TIMEOUT.as_secs().to_string();
        self.check(NETWORK_UP, &[&seconds], Vec::new())
            .context("the guest's network is not set up")
    }

    /// Write `secrets` (name, content) to a fresh [`SECRETS_DIR`], readable by root alone.
    pub fn put_secrets(&self, secrets: &[(String, Vec<u8>)]) -> Result<()> {
        if secrets.is_empty() {
            return Ok(());
        }
        const MAKE: &str = r#"rm -rf "$1" && mkdir -m 700 "$1""#;
        self.check(MAKE, &[SECRETS_DIR], Vec::new())
            .with_context(|| format!("creating {SECRETS_DIR}"))?;
        for (name, content) in secrets {
            self.put(
                &format!("{SECRETS_DIR}/{name}"),
                0o400,
                &mut content.as_slice(),
            )?;
        }
        Ok(())
    }

    /// Copy `src` to `path` in the guest, creating parent directories and setting mode `mode`.
    pub fn put(&self, path: &str, mode: u32, src: &mut dyn Read) -> Result<()> {
        /// How much of a file is held in memory at once.
        const PIECE: u64 = 16 << 20;
        let mode = format!("{mode:o}");
        // A `COPY` may send thousands of files. Those smaller than `PIECE` need one command.
        let args = [path, &mode];
        let (mut script, mut args) = (CREATE, &args[..]);
        loop {
            let mut piece = Vec::new();
            src.take(PIECE).read_to_end(&mut piece)?;
            let last = (piece.len() as u64) < PIECE;
            self.check(script, args, piece)
                .with_context(|| format!("writing {path}"))?;
            if last {
                return Ok(());
            }
            (script, args) = (r#"cat >>"$1""#, &args[..1]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names the hook, the unit and the disk agree on.
    #[test]
    fn the_unit_is_wanted_by_the_disk_and_serves_the_port_vk_dials() {
        assert!(UNIT.contains(&format!("/dev/disk/by-label/{LABEL} ")));
        assert!(UNIT.contains("ExecStart=/run/vk-agent/start\n"));
        assert!(UNIT.contains("\nConditionVirtualization=vm\n"));
        let device = format!(r"dev-disk-by\x2dlabel-{LABEL}.device");
        assert!(UNIT.contains(&format!("WantedBy={device} multi-user.target\n")));
        // The shell reads two backslashes as one.
        assert!(FINISH.contains(&format!("enable \"{}\"", device.replace('\\', r"\\"))));
        assert!(FINISH.contains(INSTALLED));
        assert!(FAIL.contains(FAILED));
    }

    #[test]
    fn a_guests_message_is_held_by_its_end() {
        let mut said = Tail::default();
        said.write_all(&vec![b'a'; 3 * Tail::KEPT]).unwrap();
        said.write_all(b"end").unwrap();
        assert_eq!(said.0.len(), Tail::KEPT);
        assert!(said.0.ends_with(b"aend"));
    }

    #[test]
    fn a_file_is_created_with_its_directory_mode_and_first_bytes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testtmp::Scratch::dir("diskagent-create");
        let create = |path: &Path, mode: &str, bytes: &[u8]| {
            let mut sh = std::process::Command::new("sh")
                .args(["-c", CREATE, "vk"])
                .arg(path)
                .arg(mode)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // A refused file is not read.
            let _ = sh.stdin.take().unwrap().write_all(bytes);
            let ended = sh.wait_with_output().unwrap();
            let said = String::from_utf8(ended.stdout).unwrap();
            (ended.status.success(), said)
        };
        let path = dir.join("a/b/file");
        assert!(create(&path, "755", b"one").0);
        assert!(create(&path, "644", b"two").0);
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o644);
        // A link is replaced, not written through.
        let link = dir.join("a/link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(create(&link, "644", b"").0);
        assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        let (created, said) = create(&dir.join("a/b"), "644", b"x");
        assert!(!created && said.contains("it is a directory"), "{said}");
    }

    #[test]
    fn a_network_is_up_once_it_has_a_default_route() {
        let dir = crate::testtmp::Scratch::dir("diskagent-route");
        let (routes, resolv) = (dir.join("route"), dir.join("resolv.conf"));
        let script = ROUTE
            .replace("/proc/net/route", routes.to_str().unwrap())
            .replace("/etc/resolv.conf", resolv.to_str().unwrap());
        let up = || {
            std::process::Command::new("sh")
                .args(["-c", &script, "vk", "0", "0"])
                .status()
                .unwrap()
                .success()
        };
        let head =
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n";
        let lan = "eth0\t007FA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0  \n";
        // Half of the addresses, as VPNs route them.
        let half = "tun0\t00000000\t017FA8C0\t0003\t0\t0\t0\t00000080\t0\t0\t0  \n";
        let default = "eth0\t00000000\t017FA8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0  \n";
        for (table, want) in [
            (head.to_string(), false),
            (format!("{head}{lan}{half}"), false),
            (format!("{head}{lan}{default}"), true),
        ] {
            std::fs::write(&routes, &table).unwrap();
            assert_eq!(up(), want, "{table}");
        }
        std::fs::write(&resolv, "nameserver 192.168.127.1\n").unwrap();
        assert!(up());
    }

    #[test]
    fn the_agent_starts_with_or_without_a_network() {
        let serve = "exec /run/vk-agent/vk-agent --socket vsock://4444 serve\n";
        let script = start_script(None);
        assert_eq!(script, format!("#!/bin/sh\n/run/vk-agent/network\n{serve}"));
        let mut network = Network {
            addr: Ipv4Addr::new(192, 168, 127, 2),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 127, 1)),
        };
        let script = start_script(Some(&network));
        assert!(script.ends_with(serve), "{script}");
        let setup = "/run/vk-agent/network 52:54:00:a8:7f:02 192.168.127.2/24 192.168.127.1 ";
        assert!(script.contains(setup), "{script}");
        network.gateway = None;
        let script = start_script(Some(&network));
        assert!(script.contains(" 192.168.127.2/24 none "), "{script}");
        for script in [script.as_str(), NETWORK, NETWORK_UP] {
            let parsed = std::process::Command::new("sh")
                .args(["-n", "-c", script])
                .status()
                .unwrap();
            assert!(parsed.success(), "{script}");
        }
        // Setup and the wait loop must agree on the completion marker.
        assert!(
            NETWORK.contains(">/run/vk-network\n") && NETWORK_UP.contains("-e /run/vk-network ")
        );
    }

    #[test]
    fn a_network_that_is_not_set_up_is_reported_with_its_cause() {
        let guest = FakeGuest::new("diskagent-up");
        std::fs::create_dir(guest.0.join("run/vk-agent")).unwrap();
        guest.stub("run/vk-agent/vk-agent", "");
        guest.stub("bin/journalctl", "echo journal of $7");
        guest.stub(
            "bin/systemctl",
            r#"case "$*" in
"show -p LoadState vk-network.service") echo "LoadState=$(cat load)" ;;
"is-failed --quiet vk-network.service") [ -e unit-failed ] ;;
"is-active --quiet network.target") [ -e target-reached ] ;;
"list-jobs "*) echo "12 wait-online.service start running" ;;
esac"#,
        );
        guest.stub(
            "bin/systemd-run",
            "[ ! -e refused ] || { echo 'Unknown assignment' >&2; exit 1; }",
        );
        let network = Network {
            addr: Ipv4Addr::new(192, 168, 127, 2),
            prefix: 24,
            gateway: None,
        };
        let start = || {
            guest.write("log", "");
            assert!(guest.sh(&start_script(Some(&network)), &[]).0);
            let log = guest.read("log");
            assert!(log.ends_with("vk-agent --socket vsock://4444 serve\n"));
            log.contains("systemd-run ")
        };
        let up = |tries: &str| guest.sh(NETWORK_UP, &[tries]);

        // A systemd-run failure is visible immediately and still lets the agent start.
        guest.write("load", "not-found");
        guest.write("refused", "");
        assert!(start());
        let reason = "systemd-run: Unknown assignment\n".to_string();
        assert_eq!(up("1"), (false, reason));

        // Restart clears the error and retries unless the unit is already loaded.
        std::fs::remove_file(guest.0.join("refused")).unwrap();
        assert!(start());
        assert!(!guest.0.join("run/vk-network.failed").exists());
        guest.write("load", "loaded");
        assert!(!start());

        // On timeout, report network.target only if the guest has yet to reach it.
        let journal = "vk-network.service has not finished:\njournal of vk-network.service\n";
        let (ok, said) = up("0");
        assert!(!ok && said.ends_with(journal), "{said}");
        assert!(said.starts_with("network.target is not reached yet"));
        assert!(said.contains("wait-online.service"), "{said}");
        guest.write("target-reached", "");
        assert_eq!(up("0"), (false, journal.to_string()));

        guest.write("unit-failed", "");
        let failed = "journal of vk-network.service\n".to_string();
        assert_eq!(up("1"), (false, failed));
        guest.write("run/vk-network", "");
        assert_eq!(up("1"), (true, String::new()));
        assert!(!start());
    }

    /// Private `/sys`, `/etc` and `/run` for [`NETWORK`]. Stubs log commands that
    /// would change the host.
    struct FakeGuest(crate::testtmp::Scratch);

    impl FakeGuest {
        const MAC: &str = "52:54:00:a8:7f:02";
        const RESOLV: &str = "etc/resolv.conf";
        const UPSTREAM: &str = "run/systemd/resolve/resolv.conf";

        fn new(name: &str) -> FakeGuest {
            let guest = FakeGuest(crate::testtmp::Scratch::dir(name));
            for dir in ["bin", "etc", "run/systemd/resolve"] {
                std::fs::create_dir_all(guest.0.join(dir)).unwrap();
            }
            // `ip` stores vk's address and route in `addr.<card>` and `route`, separate
            // from the guest's `own-route`. Each line in `flushes` simulates the network
            // manager removing both. Each line in `jobs` keeps network.target pending
            // for one poll.
            const IP: &str = r#"case "$*" in
"address replace "*) echo "    inet $3 scope global $5" >"addr.$5" ;;
"route replace default via "*) echo "default via $5 dev $7" >route ;;
"-4 route show default") cat route own-route 2>/dev/null ;;
"-4 address show dev "*)
	if [ -s flushes ]; then
		sed 1d flushes >left && mv left flushes
		rm -f "addr.$5" route
	fi
	[ ! -e "addr.$5" ] || cat "addr.$5" ;;
esac"#;
            const SYSTEMCTL: &str = r#"case "$*" in
"show -p Job network.target")
	if [ -s jobs ]; then
		sed 1d jobs >left && mv left jobs
		echo Job=12
	fi ;;
"is-active --quiet NetworkManager") [ -e networkmanager ] ;;
esac"#;
            guest.stub("bin/ip", IP);
            guest.stub("bin/systemctl", SYSTEMCTL);
            guest.stub("bin/udevadm", "");
            guest.stub("bin/nm-online", "");
            guest.card("lo", "00:00:00:00:00:00", false);
            guest.card("eth0", "52:54:00:00:00:01", true);
            guest.card("eth1", FakeGuest::MAC, true);
            // A VLAN takes the MAC of its card.
            guest.card("eth1.5", FakeGuest::MAC, false);
            guest
        }

        /// Create the command `path`, which logs its name and arguments, then runs `does`.
        fn stub(&self, path: &str, does: &str) {
            let at = self.0.display();
            let path = self.0.join(path);
            let command = path.file_name().unwrap().display();
            let stub = format!("#!/bin/sh\ncd '{at}'\necho \"{command} $*\" >>log\n{does}\n");
            // Write the stub in a child so another test's fork can't inherit a writable
            // descriptor and make execution fail with ETXTBSY.
            let written = std::process::Command::new("sh")
                .args(["-c", r#"printf %s "$2" >"$1" && chmod 755 "$1""#, "sh"])
                .arg(&path)
                .arg(&stub)
                .status()
                .unwrap();
            assert!(written.success());
        }

        /// Run `script` with the fake guest's `/run`. Return success and stdout.
        fn sh(&self, script: &str, args: &[&str]) -> (bool, String) {
            let at = self.0.display();
            let path = std::env::var("PATH").unwrap();
            let ran = std::process::Command::new("sh")
                .args(["-c", &script.replace("/run/", &format!("{at}/run/")), "vk"])
                .args(args)
                .env("PATH", format!("{at}/bin:{path}"))
                .output()
                .unwrap();
            let said = String::from_utf8(ran.stdout).unwrap();
            (ran.status.success(), said)
        }

        fn card(&self, name: &str, mac: &str, device: bool) {
            let dir = format!("sys/class/net/{name}");
            std::fs::create_dir_all(self.0.join(&dir)).unwrap();
            self.write(&format!("{dir}/address"), &format!("{mac}\n"));
            if device {
                self.write(&format!("{dir}/device"), "");
            }
        }

        fn write(&self, path: &str, content: &str) {
            std::fs::write(self.0.join(path), content).unwrap();
        }

        /// The content of `path`, empty if it does not exist.
        fn read(&self, path: &str) -> String {
            std::fs::read_to_string(self.0.join(path)).unwrap_or_default()
        }

        /// Boot with `args` for [`NETWORK`]. Return whether it succeeded and the commands it ran.
        fn boot(&self, args: &[&str]) -> (bool, String) {
            for path in ["log", "route", "addr.eth1", "addr.br0", "run/vk-network"] {
                let _ = std::fs::remove_file(self.0.join(path));
            }
            let at = self.0.display();
            let mut script = NETWORK.to_string();
            for (own, test) in [
                ("sleep 1", format!("echo sleep >>'{at}/log'")),
                ("left=300\n", "left=3\n".into()),
                ("tries=60\n", "tries=5\n".into()),
            ] {
                assert!(script.contains(own), "{own}");
                script = script.replace(own, &test);
            }
            for root in [
                "/sys/class/",
                "/etc/resolv.conf",
                "/run/systemd/",
                "/run/vk-network",
            ] {
                assert!(script.contains(root), "{root}");
                script = script.replace(root, &format!("{at}{root}"));
            }
            let path = std::env::var("PATH").unwrap();
            let status = std::process::Command::new("sh")
                .args(["-c", &script, "network"])
                .args(args)
                .env("PATH", format!("{at}/bin:{path}"))
                .status()
                .unwrap();
            let done = self.0.join("run/vk-network").exists();
            assert_eq!(done, status.success() && !args.is_empty());
            (status.success(), self.read("log"))
        }

        fn boot_with(&self, gateway: &str) -> String {
            let (ok, log) = self.boot(&[FakeGuest::MAC, "192.168.127.2/24", gateway]);
            assert!(ok, "{log}");
            log
        }
    }

    const GATEWAY: &str = "192.168.127.1";

    #[test]
    fn the_card_with_the_mac_gets_the_address_and_a_missing_route() {
        let guest = FakeGuest::new("diskagent-card");
        let log = guest.boot_with(GATEWAY);
        assert!(log.contains("ip link set eth1 up\n"), "{log}");
        assert!(guest.read("addr.eth1").contains("inet 192.168.127.2/24 "));
        assert_eq!(guest.read("route"), "default via 192.168.127.1 dev eth1\n");
        for other in ["lo", "eth0", "eth1.5"] {
            assert!(!log.contains(&format!(" {other} ")), "{log}");
        }

        // With a tap, vk adds neither a default route nor a name server.
        let log = guest.boot_with("none");
        assert!(!log.contains("route"), "{log}");
        assert_eq!(guest.read(FakeGuest::RESOLV), "");

        // The bridge holds the addresses of its port.
        guest.card("br0", FakeGuest::MAC, false);
        std::os::unix::fs::symlink("../br0", guest.0.join("sys/class/net/eth1/master")).unwrap();
        let log = guest.boot_with(GATEWAY);
        assert!(
            log.contains("ip link set eth1 up\nip link set br0 up\n"),
            "{log}"
        );
        assert!(guest.read("addr.br0").contains("inet 192.168.127.2/24 "));
        assert_eq!(guest.read("addr.eth1"), "");
        assert_eq!(guest.read("route"), "default via 192.168.127.1 dev br0\n");

        let (ok, log) = guest.boot(&["52:54:00:00:00:09", "192.168.127.2/24", GATEWAY]);
        assert!(!ok && !log.contains("ip "), "{log}");
    }

    #[test]
    fn the_address_outlasts_the_guests_own_network_setup() {
        let guest = FakeGuest::new("diskagent-settle");
        // Skip nm-online when NetworkManager is inactive.
        assert!(!guest.boot_with(GATEWAY).contains("nm-online"));

        guest.write("jobs", "1\n2\n");
        guest.write("networkmanager", "");
        guest.write("flushes", "1\n2\n");
        let log = guest.boot_with(GATEWAY);
        let waiting = "systemctl show -p Job network.target\nsleep\n".repeat(2);
        let reached = "systemctl show -p Job network.target\nudevadm ";
        assert!(log.starts_with(&format!("{waiting}{reached}")), "{log}");
        let waited = log.find("nm-online -s -q -t 60\n").unwrap();
        assert!(waited < log.find("ip ").unwrap(), "{log}");
        // Restore both the address and the route after each flush.
        assert_eq!(log.matches("ip address replace ").count(), 3, "{log}");
        assert_eq!(log.matches("ip route replace ").count(), 3, "{log}");
        assert!(guest.read("addr.eth1").contains("192.168.127.2/24"));

        // Every wait ends.
        guest.write("jobs", &"1\n".repeat(20));
        guest.write("flushes", &"1\n".repeat(20));
        let (ok, log) = guest.boot(&[FakeGuest::MAC, "192.168.127.2/24", GATEWAY]);
        assert!(!ok);
        assert_eq!(log.matches("show -p Job").count(), 4, "{log}");
        assert_eq!(log.matches("ip address replace ").count(), 5, "{log}");
    }

    #[test]
    fn a_default_route_and_a_name_server_of_the_guests_own_stay() {
        let guest = FakeGuest::new("diskagent-own");
        let own = "search lan\nnameserver 10.0.0.53";
        guest.write(FakeGuest::RESOLV, own);
        guest.write("own-route", "default via 10.0.0.1 dev eth0\n");
        let log = guest.boot_with(GATEWAY);
        assert!(!log.contains("route replace"), "{log}");
        assert_eq!(guest.read(FakeGuest::RESOLV), own);
    }

    #[test]
    fn the_name_server_is_replaced_at_each_boot() {
        let guest = FakeGuest::new("diskagent-resolv");
        let mark = "# added by vk, which replaces it at each boot\n";
        // Cover a missing final newline, a final newline and a missing file.
        for (before, own) in [
            ("search lan", "search lan\n"),
            ("search lan\n", "search lan\n"),
        ] {
            guest.write(FakeGuest::RESOLV, before);
            for gateway in [GATEWAY, GATEWAY, "192.168.231.1"] {
                guest.boot_with(gateway);
                let want = format!("{own}{mark}nameserver {gateway}\n");
                assert_eq!(guest.read(FakeGuest::RESOLV), want);
            }
            // Remove vk's old name server if this boot has no switch or uses a tap.
            assert_eq!(guest.boot(&[]), (true, String::new()));
            assert_eq!(guest.read(FakeGuest::RESOLV), own);
            guest.boot_with(GATEWAY);
            guest.boot_with("none");
            assert_eq!(guest.read(FakeGuest::RESOLV), own);
            // Nor does it outlive a failed setup.
            guest.boot_with(GATEWAY);
            assert!(
                !guest
                    .boot(&["52:54:00:00:00:09", "192.168.127.2/24", GATEWAY])
                    .0
            );
            assert_eq!(guest.read(FakeGuest::RESOLV), own);
        }
        std::fs::remove_file(guest.0.join(FakeGuest::RESOLV)).unwrap();
        assert!(guest.boot(&[]).0);
        assert!(!guest.0.join(FakeGuest::RESOLV).exists());
        guest.boot_with(GATEWAY);
        let want = format!("{mark}nameserver {GATEWAY}\n");
        assert_eq!(guest.read(FakeGuest::RESOLV), want);
    }

    #[test]
    fn systemd_resolved_gets_the_name_server_it_lacks() {
        let guest = FakeGuest::new("diskagent-resolved");
        let stub = "nameserver 127.0.0.53\noptions edns0 trust-ad\n";
        let config = "run/systemd/resolved.conf.d/vk.conf";
        let restart = "systemctl restart systemd-resolved\n";
        guest.write(FakeGuest::RESOLV, stub);
        guest.write(FakeGuest::UPSTREAM, "nameserver 192.168.127.1\n");
        assert!(!guest.boot_with(GATEWAY).contains(restart));
        assert!(!guest.0.join(config).exists());

        guest.write(FakeGuest::UPSTREAM, "# No DNS servers known.\n");
        assert!(guest.boot_with(GATEWAY).contains(restart));
        assert!(
            guest
                .read(config)
                .starts_with("[Resolve]\nDNS=192.168.127.1\n")
        );
        assert_eq!(guest.read(FakeGuest::RESOLV), stub);
    }

    /// A directory for a test, with [`TOOLS`] that write to its `console` and read its `mounts`.
    fn installer(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("vk")).unwrap();
        for (path, _, content) in TOOLS {
            let content = content
                .replace("/dev/ttyS0", &format!("{}/console", dir.display()))
                .replace("/proc/mounts", &format!("{}/mounts", dir.display()));
            std::fs::write(dir.join(path), content).unwrap();
        }
        dir
    }

    #[test]
    fn finish_installs_the_unit_in_a_system_it_finds_whole() {
        let dir = installer("finish");
        let at = dir.display();
        let root = dir.join("target");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        let run = |options: &str, args: &[&str]| {
            let mounts = format!(
                "dev / ramfs ro 0 0\n/dev/vdb /cdrom iso9660 ro 0 0\n\
                 dev {at}/target2 ext4 ro 0 0\n/dev/vda1 {at}/target/var btrfs {options} 0 0\n"
            );
            std::fs::write(dir.join("mounts"), mounts).unwrap();
            let status = std::process::Command::new("sh")
                .arg(dir.join("vk/finish"))
                .args(args)
                .status()
                .unwrap();
            let console = std::fs::read_to_string(dir.join("console")).unwrap();
            let line = console.lines().last().unwrap_or_default().to_string();
            assert_eq!(status.success(), line == INSTALLED, "{line}");
            line
        };
        let root = root.to_str().unwrap();
        for (options, args, want) in [
            ("rw", &[][..], "name the root"),
            ("rw", &["/absent"], "no installed system at /absent"),
            ("ro,relatime", &[root], "read-only file system: "),
        ] {
            let line = run(options, args);
            assert!(line.starts_with(FAILED) && line.contains(want), "{line}");
        }
        let units = dir.join("target/etc/systemd/system");
        assert!(!units.exists());
        assert_eq!(run("rw,errors=remount-ro", &[root]), INSTALLED);
        // Again, as a root with a slash at its end.
        assert_eq!(run("rw", &[&format!("{root}/")]), INSTALLED);
        for wants in [
            r"dev-disk-by\x2dlabel-VKAGENT.device.wants",
            "multi-user.target.wants",
        ] {
            let wanted = units.join(wants).join("vk-agent.service");
            assert_eq!(std::fs::read_to_string(wanted).unwrap(), UNIT, "{wants}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Debian installer's hooks of `examples/iso/debian`.
    #[test]
    fn the_debian_example_reports_what_failed_and_calls_finish_otherwise() {
        const LATE_COMMAND: &str = include_str!(
            "../../examples/iso/debian/d-i/usr/lib/finish-install.d/06zz-late-command"
        );
        const FINISH_HOOK: &str =
            include_str!("../../examples/iso/debian/d-i/usr/lib/finish-install.d/94zz-finish");
        let dir = installer("debian");
        let at = dir.display();
        let console = dir.join("console");
        let note = dir.join("late-command");
        // `at` may itself be under /tmp.
        let here = |script: &str| {
            script
                .replace("/tmp/", &format!("{at}/"))
                .replace("/vk/", &format!("sh {at}/vk/"))
        };
        let sh = |script: &str, value: &str| {
            let _ = std::fs::remove_file(&console);
            let ran = std::process::Command::new("sh")
                .args(["-c", script])
                .env("VALUE", value)
                .output()
                .unwrap();
            let said = std::fs::read_to_string(&console).unwrap_or_default();
            (ran, said.trim().to_string())
        };

        // The wrapper preserves the command's output and exit status and records that status.
        let debconf = r#"db_get() { RET=$VALUE; }; db_set() { printf %s "$2"; }"#;
        let hook = here(LATE_COMMAND).replace(". /usr/share/debconf/confmodule", debconf);
        for (late, printed, code) in [
            ("echo a ; echo 'b;c' ;", "a\nb;c\n", 0),
            ("echo a; exit 3", "a\n", 3),
            ("false", "", 1),
            ("echo a # note", "a\n", 0),
        ] {
            let wrapped = String::from_utf8(sh(&hook, late).0.stdout).unwrap();
            assert_eq!(std::fs::read_to_string(&note).unwrap(), "unfinished\n");
            let (ran, said) = sh(&wrapped, "");
            assert_eq!(ran.stdout, printed.as_bytes(), "{wrapped}");
            assert_eq!(ran.status.code(), Some(code), "{wrapped}");
            let noted = std::fs::read_to_string(&note).unwrap();
            assert_eq!(noted, format!("{code}\n"));
            let failed = format!("{FAILED}preseed/late_command exited {code}");
            assert_eq!(said, if code == 0 { "" } else { &failed }, "{late}");
        }
        std::fs::remove_file(&note).unwrap();
        assert!(sh(&hook, "").0.stdout.is_empty() && !note.exists());

        let hook = here(FINISH_HOOK)
            .replace("chroot /target dpkg --audit", r#"printf %s "$VALUE""#)
            .replace("finish /target", &format!("finish {at}/target"));
        std::fs::create_dir_all(dir.join("target/etc")).unwrap();
        std::fs::write(dir.join("mounts"), "").unwrap();
        for (late, audit, want) in [
            (Some("unfinished\n"), "", "late_command: unfinished"),
            (Some("2\n"), "", "late_command: 2"),
            (
                Some("0\n"),
                "half\nconfigured: a\n",
                "dpkg --audit: half configured: a",
            ),
            (Some("0\n"), "", INSTALLED),
            (None, "", INSTALLED),
        ] {
            let _ = std::fs::remove_file(&note);
            if let Some(late) = late {
                std::fs::write(&note, late).unwrap();
            }
            let (ran, said) = sh(&hook, audit);
            assert_eq!(ran.status.success(), want == INSTALLED, "{said}");
            assert!(said.ends_with(want), "{said}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_archive_and_the_disk_hold_the_launcher_and_the_agent() {
        let archive = tools_archive().unwrap();
        assert_eq!(archive.len() % 4, 0);
        for (path, _, content) in TOOLS {
            for part in [path, content] {
                assert!(
                    archive.windows(part.len()).any(|w| w == part.as_bytes()),
                    "{path}"
                );
            }
        }
        let dir = std::env::temp_dir().join(format!("vk-agentdisk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bin"), b"the agent").unwrap();
        // Preserve the user's existing `agent` directory across restarts.
        std::fs::create_dir(dir.join("agent")).unwrap();
        std::fs::write(dir.join("agent/notes"), "").unwrap();
        // Twice, as when a machine starts again in its run directory.
        for _ in 0..2 {
            let disk = disk(&dir, Some(&dir.join("bin")), None).unwrap();
            assert!(disk.readonly);
        }
        assert!(dir.join("agent/notes").exists());
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            3,
            "bin, agent, vk-agent.iso"
        );
        assert!(addr_if_any(&dir).is_some());
        assert!(addr_if_any(&dir.join("other")).is_none());
        let iso = std::fs::File::open(dir.join(DISK)).unwrap();
        let image = vk_disk::isoread::IsoImage::open(iso).unwrap();
        let agent = image.read("/vk-agent", 1 << 20).unwrap();
        assert_eq!(agent.as_deref(), Some(&b"the agent"[..]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
