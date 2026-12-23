//! Run vk-agent in a Linux guest that boots from a bundle's disk.
//!
//! A `FROM iso:` installer calls [`FINISH`] to install just the systemd launcher ([`UNIT`]).
//! At each boot a small read-only disk ([`disk`]) triggers the unit and supplies the agent.
//! By default the guest runs vk's own agent. As in other guests, it
//! answers over vsock. The disk also supplies the unit's [`start_script`], which schedules
//! address configuration when given a [`Network`].

use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use vk_core::addr::SocketAddr;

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

/// Start the agent and schedule network setup after `network.target` so udev can rename
/// the interface while it is down. Setup failures appear in the `vk-network.service`
/// journal and leave the agent running.
fn start_script(network: Option<&Network>) -> String {
    let mut script = "#!/bin/sh\n".to_string();
    if let Some(Network {
        addr,
        prefix,
        gateway,
    }) = network
    {
        let mac = vk_core::net::mac_for_ip(*addr);
        let gateway = gateway.map_or("none".to_string(), |ip| ip.to_string());
        script.push_str(&format!(
            "[ -e /run/vk-network ] || systemd-run --quiet --no-block --unit=vk-network \\\n\
             \t-p After=network.target /run/vk-agent/network {mac} {addr}/{prefix} {gateway}\n"
        ));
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
    systemctl(addr, "poweroff").await
}

/// Ask the guest at `addr` to reboot without waiting for the restart to finish.
pub async fn reboot(addr: &SocketAddr) -> Result<()> {
    systemctl(addr, "reboot").await
}

async fn systemctl(addr: &SocketAddr, verb: &str) -> Result<()> {
    let command = ["systemctl", "--no-block", verb].map(String::from);
    let quiet = OutputSink::Routed(std::sync::Arc::new(|_, _| {}));
    let ask = crate::guestexec::exec_command(addr, &command, Vec::new(), None, &quiet);
    let ended = tokio::time::timeout(Duration::from_secs(10), ask)
        .await
        .context("vk-agent did not answer")??;
    match ended.code {
        Some(0) => Ok(()),
        code => bail!("systemctl {verb} failed ({code:?})"),
    }
}

/// Time allowed for the guest's own network setup followed by [`Network`] configuration.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Wait for `network.sh` to finish with `sh -c NETWORK_UP vk <seconds>`.
const NETWORK_UP: &str = r#"
for try in $(seq "$1"); do
	[ ! -e /run/vk-network ] || exit 0
	if systemctl is-failed --quiet vk-network.service; then
		journalctl --no-pager -o cat -n 20 -u vk-network.service
		exit 1
	fi
	sleep 1
done
echo "network.target is not reached yet; waiting for:"
systemctl list-jobs --no-pager --no-legend
exit 1"#;

/// Root-only directory for service secrets on tmpfs.
const SECRETS_DIR: &str = "/run/secrets";

/// Write a new empty file: `sh -c CREATE vk <path>`, its directory made.
const CREATE: &str = r#"umask 022
if [ -d "$1" ]; then
	echo "it is a directory: a destination that ends with / copies into it"
	exit 1
fi
mkdir -p "${1%/*}/" && rm -f "$1" && : >"$1""#;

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

/// How long one of vk's own commands may take, the longest being [`NETWORK_UP`]: a guest may
/// answer and then hang.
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
        self.check(CREATE, &[path], Vec::new())
            .with_context(|| format!("creating {path}"))?;
        loop {
            let mut piece = Vec::new();
            src.take(PIECE).read_to_end(&mut piece)?;
            if piece.is_empty() {
                break;
            }
            self.check(r#"cat >>"$1""#, &[path], piece)
                .with_context(|| format!("writing {path}"))?;
        }
        self.check(
            r#"chmod "$1" "$2""#,
            &[&format!("{mode:o}"), path],
            Vec::new(),
        )
        .with_context(|| format!("setting the permissions of {path}"))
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
    fn the_agent_starts_with_or_without_a_network() {
        let serve = "exec /run/vk-agent/vk-agent --socket vsock://4444 serve\n";
        assert_eq!(start_script(None), format!("#!/bin/sh\n{serve}"));
        let mut network = Network {
            addr: Ipv4Addr::new(192, 168, 127, 2),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 127, 1)),
        };
        let script = start_script(Some(&network));
        assert!(script.ends_with(serve), "{script}");
        let setup = "/run/vk-agent/network 52:54:00:a8:7f:02 192.168.127.2/24 192.168.127.1\n";
        assert!(script.contains(setup), "{script}");
        network.gateway = None;
        let script = start_script(Some(&network));
        assert!(script.contains(" 192.168.127.2/24 none\n"), "{script}");
        for script in [script.as_str(), NETWORK, NETWORK_UP] {
            let parsed = std::process::Command::new("sh")
                .args(["-n", "-c", script])
                .status()
                .unwrap();
            assert!(parsed.success(), "{script}");
        }
        // Both name the flag the setup leaves.
        assert!(
            NETWORK.contains(">/run/vk-network\n") && NETWORK_UP.contains("-e /run/vk-network ")
        );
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

        // The preseeded command keeps its effect and its exit code, which is noted too.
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
        // The user's, in a run directory of theirs.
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
