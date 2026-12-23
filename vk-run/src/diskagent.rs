//! Run vk-agent in a Linux guest that boots from a bundle's disk.
//!
//! A `FROM iso:` installer calls [`FINISH`] to install the systemd launcher ([`UNIT`]).
//! At each boot a small read-only disk ([`disk`]) triggers the unit and supplies its
//! [`START`] script and agent. The agent defaults to vk's own and answers over vsock.

use std::io::{Read, Write};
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

/// What [`UNIT`] runs.
const START: &str = "#!/bin/sh\nexec /run/vk-agent/vk-agent --socket vsock://4444 serve\n";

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

/// Write the agent disk in `work` using `agent` if supplied or vk's own agent otherwise.
pub fn disk(work: &Path, agent: Option<&Path>) -> Result<Disk> {
    use std::os::unix::fs::OpenOptionsExt;

    let agent = crate::guesttrim::Agent::load(agent)?;
    // A user-supplied run directory may already contain an `agent` directory.
    let tree = work.join(format!("agent-{}", crate::scratch::random_nonce()?));
    std::fs::create_dir(&tree).with_context(|| format!("creating {}", tree.display()))?;
    for (name, content) in [("vk-agent", agent.bytes()), ("start", START.as_bytes())] {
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
    let command = ["systemctl", "--no-block", "poweroff"].map(String::from);
    let quiet = OutputSink::Routed(std::sync::Arc::new(|_, _| {}));
    let ask = crate::guestexec::exec_command(addr, &command, Vec::new(), None, &quiet);
    let ended = tokio::time::timeout(Duration::from_secs(10), ask)
        .await
        .context("vk-agent did not answer")??;
    match ended.code {
        Some(0) => Ok(()),
        code => bail!("systemctl poweroff failed ({code:?})"),
    }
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

/// `sh -c CREATE vk <path> <mode>` creates the parent directories and file,
/// then reads the first bytes from stdin.
const CREATE: &str = r#"umask 022
if [ -d "$1" ]; then
	echo "it is a directory: a destination that ends with / copies into it"
	exit 1
fi
mkdir -p "${1%/*}/" && rm -f "$1" && : >"$1" && chmod "$2" "$1" && cat >>"$1""#;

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

/// How long one of vk's own commands may take: a guest may answer and then hang.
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
    fn connect(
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
        assert!(START.contains(&format!("--socket vsock://{PORT} serve")));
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
            let disk = disk(&dir, Some(&dir.join("bin"))).unwrap();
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
