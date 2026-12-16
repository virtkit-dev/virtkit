//! Load modules for vk's kernel on behalf of the agent, the kernel or guest programs.
//!
//! The agent doubles as the `kernel.modprobe` helper at [`HELPER_PATH`] so the guest image
//! needn't supply a loader. The kernel passes `-q -- <name>` with a module name or an alias
//! such as `fs-btrfs` or `rtnl-link-wireguard`. iptables passes `<name> -q`. For manual
//! loads, use `<name> [<parameter>=<value>...]`.
//!
//! The helper expects a read-only cramfs disk named by `VIRTKIT_MODULES=<device>`.
//! Its root follows the layout of `/lib/modules/<release>` with `.ko` files, `modules.dep`,
//! `modules.alias`, `modules.builtin` and `modules.builtin.alias`. Two extra files list
//! companion modules (`virtkit/with`) and default parameters (`virtkit/options`).
//! The loader trusts the image to select modules and checks that index paths stay
//! relative to its root. The kernel decides which files to accept.

use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

/// This initramfs mount keeps the filesystem pinned by LoadPin alive.
/// The guest root hides it, or a tmpfs over `/run` does if the guest
/// stays in the initramfs.
pub const BOOT_MOUNT: &str = "/run/vk-modules";
/// The kernel command line's name for the module disk.
pub const DISK_TOKEN: &str = "VIRTKIT_MODULES";
/// `VIRTKIT_MODULES_TREE=1` requests a mount at `/lib/modules/<release>`
/// for the guest's `modprobe`.
pub const TREE_TOKEN: &str = "VIRTKIT_MODULES_TREE";
/// `VIRTKIT_MODPROBE=<set>,...` selects module sets to load at boot. Each set
/// names a file under `virtkit/` in the image listing modules such as `kvm-intel`
/// or `kvm-amd`.
pub const LOAD_TOKEN: &str = "VIRTKIT_MODPROBE";

/// Guest path for the agent when it serves as `kernel.modprobe`.
pub const HELPER_PATH: &str = "/dev/vk-modprobe";

/// Recognize `vk-modprobe` or `modprobe` by the basename of `argv0`, whether invoked
/// via [`HELPER_PATH`] or a link such as `/sbin/modprobe`.
pub fn invoked_as_helper(argv0: &OsStr) -> bool {
    matches!(
        Path::new(argv0).file_name().and_then(OsStr::to_str),
        Some("vk-modprobe" | "modprobe")
    )
}

#[derive(Debug, PartialEq, Eq)]
struct Requests<'a> {
    /// Suppress load errors with `-q`.
    quiet: bool,
    /// Each module name with the parameters that follow it (`nbd max_part=16`).
    modules: Vec<(&'a str, Vec<&'a str>)>,
}

/// Reject unsupported options such as `-r` and `-n` so we never load a module by
/// mistake or treat an option's value as a module name.
fn requested(args: &[String]) -> Result<Requests<'_>, String> {
    let mut requests = Requests {
        quiet: false,
        modules: Vec::new(),
    };
    let mut options_end = false;
    for arg in args.iter().skip(1).map(String::as_str) {
        if !options_end && arg.starts_with('-') {
            match arg {
                "--" => options_end = true,
                "-q" | "--quiet" => requests.quiet = true,
                // Ignore verbosity, syslog and blacklist flags. We already try
                // every name, as `-a` requests.
                "-v" | "--verbose" | "-s" | "--syslog" | "-b" | "--use-blacklist" | "-a"
                | "--all" => {}
                _ => return Err(format!("unsupported option {arg}")),
            }
            continue;
        }
        match requests.modules.last_mut() {
            Some((_, parameters)) if arg.contains('=') => parameters.push(arg),
            _ => requests.modules.push((arg, Vec::new())),
        }
    }
    Ok(requests)
}

/// Treat `-` and `_` alike outside bracket sets.
fn normalized(name: &str) -> String {
    let mut in_set = false;
    name.chars()
        .map(|c| match c {
            '[' => {
                in_set = true;
                c
            }
            ']' => {
                in_set = false;
                c
            }
            '-' if !in_set => '_',
            _ => c,
        })
        .collect()
}

/// Match a module alias using `*`, `?` and `[…]` sets with ranges and `!` or `^` negation.
/// Outside sets, `-` and `_` match each other. Only the last `*` can backtrack.
/// For well-formed patterns, matching takes O(pattern length × text length) time.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    // Where the pattern resumes after the last `*`, and the text position that `*` ends at.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            p += 1;
            star = Some((p, t));
        } else if let Some(next) = glob_one(pattern, p, text[t]) {
            p = next;
            t += 1;
        } else if let Some((after, ends)) = star {
            // Let the last `*` take one more character.
            p = after;
            t = ends + 1;
            star = Some((after, t));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
}

/// Return the next pattern offset if the non-star element at `at` matches `c`.
fn glob_one(pattern: &[u8], at: usize, c: u8) -> Option<usize> {
    let same = |c: u8| if c == b'-' { b'_' } else { c };
    match *pattern.get(at)? {
        b'?' => Some(at + 1),
        b'[' => {
            let negated = matches!(pattern.get(at + 1), Some(b'!' | b'^'));
            let members = at + 1 + usize::from(negated);
            // A set ends at the first `]` after its first member, which may be a `]`.
            let Some(end) = pattern
                .get(members + 1..)
                .and_then(|rest| rest.iter().position(|&b| b == b']'))
                .map(|offset| members + 1 + offset)
            else {
                // Not a set: a literal `[`.
                return (c == b'[').then_some(at + 1);
            };
            let set = &pattern[members..end];
            let mut found = false;
            let mut i = 0;
            while i < set.len() {
                if i + 2 < set.len() && set[i + 1] == b'-' {
                    found |= (set[i]..=set[i + 2]).contains(&c);
                    i += 3;
                } else {
                    found |= set[i] == c;
                    i += 1;
                }
            }
            (found != negated).then_some(end + 1)
        }
        literal => (same(c) == same(literal)).then_some(at + 1),
    }
}

/// The module image's text indexes include depmod's ASCII output and vk's configuration.
#[derive(Debug, Default)]
pub struct Sources<'a> {
    pub dep: &'a str,
    pub alias: &'a str,
    pub builtin: &'a str,
    pub builtin_alias: &'a str,
    pub with: &'a str,
    pub options: &'a str,
}

/// Module files, dependencies, aliases and load settings from the image.
#[derive(Debug, Default)]
pub struct Index {
    /// Normalized name to file and dependencies in depmod order. Each dependency
    /// follows the modules that need it.
    modules: HashMap<String, (String, Vec<String>)>,
    /// The text of `modules.alias`: `alias <pattern> <module>` lines.
    aliases: String,
    /// The normalized names of the modules built into the kernel.
    builtin: Vec<String>,
    /// The text of `modules.builtin.alias`, for the modules built into the kernel.
    builtin_aliases: String,
    /// Companions to load after a module even when nothing requests them directly.
    companions: HashMap<String, Vec<String>>,
    /// Default parameters by module name.
    options: HashMap<String, String>,
}

/// Read (pattern, module) pairs from `modules.alias` lines.
fn aliases(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some("alias"), Some(pattern), Some(module)) => Some((pattern, module)),
            _ => None,
        }
    })
}

/// Extract the normalized name from an uncompressed module path.
/// For example, `kernel/fs/btrfs/btrfs.ko` becomes `btrfs`. The image uses only `.ko` files.
fn module_name(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    normalized(file.strip_suffix(".ko").unwrap_or(file))
}

/// Accept nonempty relative paths with only normal components, excluding `..`.
fn inside(path: &str) -> bool {
    !path.is_empty()
        && Path::new(path)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

/// A module and its files in load order, dependencies first, with parameters per file.
#[derive(Debug, PartialEq, Eq)]
pub struct Load<'a> {
    pub module: &'a str,
    /// Only requested modules are required. Companion failures are ignored.
    pub required: bool,
    pub files: Vec<(&'a str, String)>,
}

impl Index {
    /// Parse the image indexes. Skip the entire `modules.dep` entry if the module
    /// or any dependency has an invalid path.
    pub fn parse(sources: &Sources) -> Index {
        let mut index = Index::default();
        for line in sources.dep.lines() {
            let Some((path, needs)) = line.split_once(':') else {
                continue;
            };
            let path = path.trim();
            let needs: Vec<String> = needs.split_whitespace().map(str::to_string).collect();
            if !inside(path) || !needs.iter().all(|need| inside(need)) {
                continue;
            }
            index
                .modules
                .insert(module_name(path), (path.to_string(), needs));
        }
        index.aliases = sources.alias.to_string();
        index.builtin = sources.builtin.lines().map(module_name).collect();
        index.builtin_aliases = sources.builtin_alias.to_string();
        for line in sources.with.lines() {
            let mut names = line.split_whitespace().map(normalized);
            if let Some(module) = names.next() {
                index.companions.entry(module).or_default().extend(names);
            }
        }
        for line in sources.options.lines() {
            if let Some((module, parameters)) = line.trim().split_once(char::is_whitespace) {
                index
                    .options
                    .insert(normalized(module), parameters.trim().to_string());
            }
        }
        index
    }

    /// Read the indexes at `root`. Only `modules.dep` and `modules.alias` are required.
    pub fn read(root: &Path) -> io::Result<Index> {
        let read = |file: &str| {
            std::fs::read_to_string(root.join(file))
                .map_err(|e| io::Error::new(e.kind(), format!("{file}: {e}")))
        };
        let optional = |file: &str| match read(file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            other => other,
        };
        let (dep, alias) = (read("modules.dep")?, read("modules.alias")?);
        let (builtin, builtin_alias) = (
            optional("modules.builtin")?,
            optional("modules.builtin.alias")?,
        );
        let (with, options) = (optional("virtkit/with")?, optional("virtkit/options")?);
        Ok(Index::parse(&Sources {
            dep: &dep,
            alias: &alias,
            builtin: &builtin,
            builtin_alias: &builtin_alias,
            with: &with,
            options: &options,
        }))
    }

    /// Default parameters for `name` when the caller supplies none.
    pub fn options(&self, name: &str) -> &str {
        self.options.get(name).map_or("", String::as_str)
    }

    /// Resolve all matches first, then append each available companion once.
    #[cfg(test)]
    fn resolve(&self, request: &str) -> Vec<&str> {
        self.with_companions(self.named(&normalized(request)))
    }

    /// Append companions present in the tree, including their own companions, once each.
    fn with_companions<'a>(&'a self, mut found: Vec<&'a str>) -> Vec<&'a str> {
        let mut at = 0;
        while at < found.len() {
            for companion in self.companions.get(found[at]).into_iter().flatten() {
                if self.modules.contains_key(companion) && !found.contains(&companion.as_str()) {
                    found.push(companion);
                }
            }
            at += 1;
        }
        found
    }

    /// Prefer an exact normalized name. Otherwise return each matching alias target
    /// once, in index order.
    fn named(&self, request: &str) -> Vec<&str> {
        if let Some((name, _)) = self.modules.get_key_value(request) {
            return vec![name];
        }
        let mut found: Vec<&str> = Vec::new();
        for (pattern, module) in aliases(&self.aliases) {
            if !glob(pattern.as_bytes(), request.as_bytes()) {
                continue;
            }
            if let Some((module, _)) = self.modules.get_key_value(&normalized(module))
                && !found.contains(&module.as_str())
            {
                found.push(module);
            }
        }
        found
    }

    /// Check for a built-in module by normalized name or alias.
    fn builtin(&self, request: &str) -> bool {
        self.builtin.iter().any(|name| name == request)
            || aliases(&self.builtin_aliases)
                .any(|(pattern, _)| glob(pattern.as_bytes(), request.as_bytes()))
    }

    /// Reverse depmod order so dependencies load before their users, then load `name`.
    pub fn files(&self, name: &str) -> Vec<&str> {
        let Some((path, needs)) = self.modules.get(name) else {
            return Vec::new();
        };
        needs
            .iter()
            .rev()
            .map(String::as_str)
            .chain([path.as_str()])
            .collect()
    }

    /// Plan requested modules first, then their companions. Explicit parameters replace
    /// defaults only for requested modules. Dependencies and companions always use
    /// their own defaults from `virtkit/options`.
    pub fn plan<'a>(&'a self, named: &[&'a str], parameters: &[&str]) -> Vec<Load<'a>> {
        self.with_companions(named.to_vec())
            .into_iter()
            .map(|module| {
                let required = named.contains(&module);
                let files = self
                    .files(module)
                    .into_iter()
                    .map(|file| {
                        let own = module_name(file) == module;
                        let given = if own && required && !parameters.is_empty() {
                            parameters.join(" ")
                        } else {
                            self.options(&module_name(file)).to_string()
                        };
                        (file, given)
                    })
                    .collect();
                Load {
                    module,
                    required,
                    files,
                }
            })
            .collect()
    }
}

/// Load one module with `parameters`. An already loaded module counts as success.
fn load_file(path: &Path, parameters: &str) -> io::Result<()> {
    let file = File::open(path)?;
    let parameters = CString::new(parameters).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `file` and the NUL-terminated `parameters` outlive the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            file.as_raw_fd(),
            parameters.as_ptr(),
            0,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        e if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        e => Err(e),
    }
}

/// Try every match and its dependencies through `load_file`. Return the first required
/// load error and ignore companion failures. If no loadable module matches, a built-in
/// satisfies the request. Otherwise return `NotFound`.
fn load_with(
    index: &Index,
    request: &str,
    parameters: &[&str],
    load_file: &mut dyn FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<()> {
    let request = normalized(request);
    let named = index.named(&request);
    if named.is_empty() {
        if index.builtin(&request) {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no module {request}"),
        ));
    }
    let mut first_error = None;
    for load in index.plan(&named, parameters) {
        // A module whose dependency failed is not tried.
        let loaded = load.files.iter().try_for_each(|(file, parameters)| {
            load_file(file, parameters)
                .map_err(|e| io::Error::new(e.kind(), format!("{file}: {e}")))
        });
        if let Err(e) = loaded
            && load.required
        {
            first_error.get_or_insert(e);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Load `request` from the module tree at `root` using [`load_with`].
pub fn load(root: &Path, request: &str, parameters: &[&str]) -> io::Result<()> {
    let index = Index::read(root)?;
    load_with(&index, request, parameters, &mut |file, parameters| {
        load_file(&root.join(file), parameters)
    })
}

/// A device node that asks for its module when it is first opened.
#[derive(Debug, PartialEq, Eq)]
pub struct DeviceNode {
    pub module: String,
    /// Relative path confined to `/dev`.
    pub name: String,
    pub block: bool,
    pub major: u32,
    pub minor: u32,
    /// Initial permissions. devtmpfs keeps them when the driver registers
    /// the device, and there is no udev to widen them.
    pub mode: u32,
}

/// Parse depmod's `modules.devname` entries (`<module> <name> c|b<major>:<minor>`)
/// for static nodes, as in `kmod static-nodes`. Opening a node without a driver
/// triggers a module request by device number. Leave `/dev/kvm` to its driver
/// so its presence signals that the CPU supports virtualization.
pub fn device_nodes(devname: &str) -> Vec<DeviceNode> {
    devname
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (module, name, numbers) = (words.next()?, words.next()?, words.next()?);
            let (block, numbers) = match numbers.split_at_checked(1)? {
                ("c", numbers) => (false, numbers),
                ("b", numbers) => (true, numbers),
                _ => return None,
            };
            let (major, minor) = numbers.split_once(':')?;
            let module = normalized(module);
            if module == "kvm" || !inside(name) {
                return None;
            }
            // Allow all users to open tun and fuse. Other nodes start out root-only.
            let mode = match name {
                "net/tun" | "fuse" => 0o666,
                _ => 0o600,
            };
            Some(DeviceNode {
                module,
                name: name.to_string(),
                block,
                major: major.parse().ok()?,
                minor: minor.parse().ok()?,
                mode,
            })
        })
        .collect()
}

/// Whether the kernel command line requests the [`TREE_TOKEN`] mount.
pub fn tree_of(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|token| {
        token
            .strip_prefix(TREE_TOKEN)
            .and_then(|v| v.strip_prefix('='))
            == Some("1")
    })
}

/// Read boot sets from the last [`LOAD_TOKEN`] assignment on `cmdline`, as [`disk_of`]
/// does for the disk. Only accept `[a-z0-9-]+` because each name becomes a path
/// under the module image.
pub fn sets_of(cmdline: &str) -> impl Iterator<Item = &str> {
    cmdline
        .split_whitespace()
        .filter_map(|token| token.strip_prefix(LOAD_TOKEN)?.strip_prefix('='))
        .next_back()
        .unwrap_or_default()
        .split(',')
        .filter(|set| {
            !set.is_empty()
                && set
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Use the last `VIRTKIT_MODULES=` token so the host can override earlier values.
pub fn disk_of(cmdline: &str) -> Option<&str> {
    cmdline
        .split_whitespace()
        .filter_map(|token| token.strip_prefix(DISK_TOKEN)?.strip_prefix('='))
        .next_back()
}

/// Mount `device` read-only without attaching it to the guest's mount tree.
/// This gives the helper its own view of the module image.
fn detached_mount(device: &str) -> io::Result<OwnedFd> {
    let owned = |rc: libc::c_long| {
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::c_int::try_from(rc).map_err(|_| io::ErrorKind::InvalidData)?;
        // SAFETY: a descriptor the kernel just returned to this process.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let device = CString::new(device).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: every pointer below is a NUL-terminated string that outlives its call.
    unsafe {
        let fs = owned(libc::syscall(
            libc::SYS_fsopen,
            c"cramfs".as_ptr(),
            libc::FSOPEN_CLOEXEC,
        ))?;
        let config = |command: libc::fsconfig_command,
                      key: *const libc::c_char,
                      value: *const libc::c_char| {
            match libc::syscall(libc::SYS_fsconfig, fs.as_raw_fd(), command, key, value, 0) {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        };
        config(
            libc::FSCONFIG_SET_STRING,
            c"source".as_ptr(),
            device.as_ptr(),
        )?;
        config(libc::FSCONFIG_SET_FLAG, c"ro".as_ptr(), std::ptr::null())?;
        config(
            libc::FSCONFIG_CMD_CREATE,
            std::ptr::null(),
            std::ptr::null(),
        )?;
        owned(libc::syscall(
            libc::SYS_fsmount,
            fs.as_raw_fd(),
            libc::FSMOUNT_CLOEXEC,
            // A 64-bit constant of an `unsigned int` argument, passed in a register.
            libc::MOUNT_ATTR_RDONLY,
        ))
    }
}

/// Mount the module disk the kernel command line names, detached.
fn module_disk() -> Result<OwnedFd, String> {
    let cmdline = std::fs::read_to_string("/proc/cmdline")
        .map_err(|e| format!("reading /proc/cmdline: {e}"))?;
    let device =
        disk_of(&cmdline).ok_or_else(|| format!("no {DISK_TOKEN}= on the kernel command line"))?;
    detached_mount(device).map_err(|e| format!("mounting the module disk {device}: {e}"))
}

/// Try every request and return 0 if all succeed. Quiet mode suppresses setup and
/// load errors. Always report invalid arguments, including non-UTF-8 input.
pub fn main(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = match args.map(OsString::into_string).collect() {
        Ok(args) => args,
        Err(arg) => {
            eprintln!("vk-modprobe: an argument is not UTF-8: {}", arg.display());
            return 1;
        }
    };
    let requests = match requested(&args) {
        Ok(requests) => requests,
        Err(e) => {
            eprintln!("vk-modprobe: {e}");
            return 1;
        }
    };
    let report = |e: &dyn std::fmt::Display| {
        if !requests.quiet {
            eprintln!("vk-modprobe: {e}");
        }
    };
    // Keep the mount alive while accessing its files through /proc/self/fd.
    let mount = match module_disk() {
        Ok(mount) => mount,
        Err(e) => {
            report(&e);
            return 1;
        }
    };
    let root = PathBuf::from(format!("/proc/self/fd/{}", mount.as_raw_fd()));
    let index = match Index::read(&root) {
        Ok(index) => index,
        Err(e) => {
            report(&format!("reading the module index: {e}"));
            return 1;
        }
    };
    let mut failed = false;
    for (name, parameters) in &requests.modules {
        let loaded = load_with(&index, name, parameters, &mut |file, parameters| {
            load_file(&root.join(file), parameters)
        });
        if let Err(e) = loaded {
            report(&format!("{name}: {e}"));
            failed = true;
        }
    }
    i32::from(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEP: &str = "\
kernel/drivers/usb/common/usb-common.ko:
kernel/drivers/usb/core/usbcore.ko: kernel/drivers/usb/common/usb-common.ko
kernel/drivers/usb/serial/usbserial.ko: kernel/drivers/usb/core/usbcore.ko kernel/drivers/usb/common/usb-common.ko
kernel/drivers/usb/serial/cp210x.ko: kernel/drivers/usb/serial/usbserial.ko kernel/drivers/usb/core/usbcore.ko kernel/drivers/usb/common/usb-common.ko
kernel/drivers/usb/class/cdc-acm.ko: kernel/drivers/usb/core/usbcore.ko kernel/drivers/usb/common/usb-common.ko
kernel/drivers/net/wireguard/wireguard.ko: kernel/lib/crypto/libcurve25519.ko
kernel/lib/crypto/libcurve25519.ko:
kernel/fs/btrfs/btrfs.ko:
kernel/net/netfilter/xt_owner.ko:
kernel/net/bridge/bridge.ko:
kernel/net/bridge/br_netfilter.ko: kernel/net/bridge/bridge.ko
kernel/drivers/block/nbd.ko:
kernel/arch/x86/kvm/kvm.ko:
kernel/arch/x86/kvm/kvm-intel.ko: kernel/arch/x86/kvm/kvm.ko
/escape/abs.ko:
kernel/../../escape/up.ko:
kernel/needs/outside.ko: ../outside.ko
";
    const WITH: &str = "bridge br-netfilter absent\nnbd failing\n";
    const ALIAS: &str = "\
# Aliases extracted from modules themselves.
alias fs-btrfs btrfs
alias rtnl-link-wireguard wireguard
alias net-pf-16-proto-16-family-wireguard wireguard
alias ip6t_owner xt_owner
alias ipt_owner xt_owner
alias usb:v10C4pEA60d*dc*dsc*dp*ic*isc*ip*in* cp210x
alias usb:v*p*d*dc*dsc*dp*ic02isc02ip0[0-6]in* cdc_acm
alias fs-gone gone
alias rtnl-link-bridge bridge
alias usb:v*p*d*dc*dsc*dp*ic*isc*ip*in* usbserial
alias usb:v*p*d*dc*dsc*dp*ic*isc*ip*in* cp210x
";

    fn index(with: &str, options: &str) -> Index {
        Index::parse(&Sources {
            dep: DEP,
            alias: ALIAS,
            builtin: "kernel/drivers/block/loop.ko\n",
            builtin_alias: "alias fs-ext4 ext4\nalias crypto-sha256 sha256_generic\n",
            with,
            options,
        })
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_helper_is_the_agent_run_under_the_loaders_name() {
        let helper = |argv0: &str| invoked_as_helper(OsStr::new(argv0));
        assert!(helper(HELPER_PATH));
        assert!(helper("/sbin/modprobe"));
        assert!(helper("modprobe"));
        // How the agent runs itself, and its usual names.
        assert!(!helper("/proc/self/exe"));
        assert!(!helper("/proc/1/exe"));
        assert!(!helper("/init"));
        assert!(!helper("/run/vk/bin/vk-agent"));
        // An invalid UTF-8 basename must fail the check without panicking.
        use std::os::unix::ffi::OsStrExt;
        assert!(!invoked_as_helper(OsStr::from_bytes(b"/sbin/\xffmodprobe")));
    }

    #[test]
    fn arguments_name_modules_and_their_parameters() {
        // The kernel's form, then iptables'.
        let kernel = strings(&[HELPER_PATH, "-q", "--", "fs-btrfs"]);
        let parsed = requested(&kernel).unwrap();
        assert!(parsed.quiet);
        assert_eq!(parsed.modules, [("fs-btrfs", vec![])]);
        let iptables = strings(&[HELPER_PATH, "ip_tables", "-q"]);
        assert_eq!(
            requested(&iptables).unwrap().modules,
            [("ip_tables", vec![])]
        );
        let by_hand = strings(&["modprobe", "nbd", "max_part=16", "nbds_max=4", "dm_mod"]);
        let parsed = requested(&by_hand).unwrap();
        assert!(!parsed.quiet);
        assert_eq!(
            parsed.modules,
            [
                ("nbd", vec!["max_part=16", "nbds_max=4"]),
                ("dm_mod", vec![])
            ]
        );
        assert!(
            requested(&strings(&[HELPER_PATH]))
                .unwrap()
                .modules
                .is_empty()
        );
        // After `--`, a name may start with a dash.
        let dashed = strings(&["modprobe", "--", "-odd"]);
        assert_eq!(requested(&dashed).unwrap().modules, [("-odd", vec![])]);
    }

    #[test]
    fn options_that_change_what_is_loaded_are_refused() {
        for option in ["-r", "--remove", "-n", "--dry-run", "--show-depends", "-c"] {
            let args = strings(&["modprobe", option, "nbd"]);
            let err = requested(&args).unwrap_err();
            assert!(err.contains(option), "{err}");
        }
        // Never interpret an option's value as a module name.
        assert!(requested(&strings(&["modprobe", "-d", "/tmp", "nbd"])).is_err());
        assert!(requested(&strings(&["modprobe", "-C", "/etc/x", "nbd"])).is_err());
    }

    #[test]
    fn a_module_has_the_parameters_the_image_gives_it() {
        let index = index("", "nbd max_part=16 nbds_max=4\nbridge\n");
        assert_eq!(index.options("nbd"), "max_part=16 nbds_max=4");
        assert_eq!(index.options("bridge"), "");
        assert_eq!(index.options("btrfs"), "");
        // Option keys use normalized names.
        let index = self::index("", "kvm-intel nested=1\n");
        assert_eq!(index.options("kvm_intel"), "nested=1");
    }

    #[test]
    fn device_nodes_come_from_modules_devname() {
        let nodes = device_nodes(
            "# Device nodes to trigger on-demand module loading.\n\
             tun net/tun c10:200\n\
             dm-mod mapper/control c10:236\n\
             fuse fuse c10:229\n\
             kvm kvm c10:232\n\
             md_mod md0 b9:0\n\
             bad ../etc/passwd c1:1\n\
             bad /abs c1:1\n\
             short c10:1\n\
             odd odd x10:1\n\
             nonum nonum c10\n",
        );
        let names: Vec<_> = nodes.iter().map(|node| node.name.as_str()).collect();
        assert_eq!(names, ["net/tun", "mapper/control", "fuse", "md0"]);
        assert_eq!(
            nodes[1],
            DeviceNode {
                module: "dm_mod".into(),
                name: "mapper/control".into(),
                block: false,
                major: 10,
                minor: 236,
                mode: 0o600,
            }
        );
        assert_eq!((nodes[0].mode, nodes[2].mode), (0o666, 0o666));
        assert!(nodes[3].block && (nodes[3].major, nodes[3].minor) == (9, 0));
    }

    #[test]
    fn a_request_is_a_module_name_or_an_alias() {
        let index = index("", "");
        assert_eq!(index.resolve("btrfs"), ["btrfs"]);
        assert_eq!(index.resolve("fs-btrfs"), ["btrfs"]);
        assert_eq!(index.resolve("rtnl-link-wireguard"), ["wireguard"]);
        assert_eq!(index.resolve("ipt_owner"), ["xt_owner"]);
        // Dashes and underscores match in both names and aliases.
        assert_eq!(index.resolve("cdc-acm"), ["cdc_acm"]);
        assert_eq!(index.resolve("usb_common"), ["usb_common"]);
        assert_eq!(
            index.resolve("net_pf_16_proto_16_family_wireguard"),
            ["wireguard"]
        );
        assert!(index.resolve("fs-xfs").is_empty());
        // Ignore aliases for missing modules.
        assert!(index.resolve("fs-gone").is_empty());
    }

    #[test]
    fn a_device_alias_matches_its_pattern() {
        let index = index("", "");
        let cp210x = "usb:v10C4pEA60d0100dc00dsc00dp00icFFisc00ip00in00";
        assert_eq!(index.resolve(cp210x), ["cp210x", "usbserial"]);
        let acm = "usb:v0525pA4A7d0612dc02dsc00dp00ic02isc02ip01in00";
        assert_eq!(index.resolve(acm), ["cdc_acm", "usbserial", "cp210x"]);
        let not_acm = "usb:v0525pA4A7d0612dc02dsc00dp00ic02isc02ip07in00";
        assert!(!index.resolve(not_acm).contains(&"cdc_acm"));
    }

    #[test]
    fn an_index_path_outside_the_image_drops_its_module() {
        let index = index("", "");
        assert!(index.resolve("abs").is_empty());
        assert!(index.resolve("up").is_empty());
        assert!(index.resolve("outside").is_empty());
        assert!(inside("kernel/fs/btrfs/btrfs.ko"));
        assert!(!inside("") && !inside("/abs.ko") && !inside("a/../b.ko") && !inside("./a.ko"));
    }

    #[test]
    fn a_module_brings_its_companions() {
        let index = index(WITH, "");
        assert_eq!(
            index.resolve("rtnl-link-bridge"),
            ["bridge", "br_netfilter"]
        );
        // Skip the missing companion `absent`.
        assert_eq!(index.resolve("bridge"), ["bridge", "br_netfilter"]);
        assert_eq!(index.resolve("br_netfilter"), ["br_netfilter"]);
    }

    #[test]
    fn a_module_loads_after_what_it_needs() {
        let index = index("", "");
        assert_eq!(
            index.files("cp210x"),
            [
                "kernel/drivers/usb/common/usb-common.ko",
                "kernel/drivers/usb/core/usbcore.ko",
                "kernel/drivers/usb/serial/usbserial.ko",
                "kernel/drivers/usb/serial/cp210x.ko",
            ]
        );
        assert_eq!(index.files("btrfs"), ["kernel/fs/btrfs/btrfs.ko"]);
        assert!(index.files("xfs").is_empty());
    }

    #[test]
    fn parameters_go_to_the_named_module_and_options_to_the_rest() {
        let index = index(
            "kvm_intel bridge\n",
            "kvm ignore_msrs=1\nkvm_intel nested=1\nbridge stp=0\n",
        );
        let named = index.named("kvm_intel");
        let given = |plan: &[Load], module: &str| -> Vec<(String, String)> {
            plan.iter()
                .find(|load| load.module == module)
                .unwrap()
                .files
                .iter()
                .map(|(file, parameters)| (module_name(file), parameters.clone()))
                .collect()
        };
        let pair = |m: &str, p: &str| (m.to_string(), p.to_string());
        // Each module, including the dependency, gets its own defaults.
        let plan = index.plan(&named, &[]);
        assert_eq!(
            given(&plan, "kvm_intel"),
            [pair("kvm", "ignore_msrs=1"), pair("kvm_intel", "nested=1")]
        );
        assert_eq!(given(&plan, "bridge"), [pair("bridge", "stp=0")]);
        assert!(plan[0].required && !plan[1].required);
        // Explicit parameters replace only the requested module's defaults.
        let plan = index.plan(&named, &["nested=0", "enable_apicv=0"]);
        assert_eq!(
            given(&plan, "kvm_intel"),
            [
                pair("kvm", "ignore_msrs=1"),
                pair("kvm_intel", "nested=0 enable_apicv=0")
            ]
        );
        assert_eq!(given(&plan, "bridge"), [pair("bridge", "stp=0")]);
    }

    /// Return successful module names and the load result, simulating failures for `failing`.
    fn loads(index: &Index, request: &str, failing: &[&str]) -> (Vec<String>, io::Result<()>) {
        let mut loaded = Vec::new();
        let result = load_with(index, request, &[], &mut |file, _| {
            let name = module_name(file);
            if failing.contains(&name.as_str()) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            loaded.push(name);
            Ok(())
        });
        (loaded, result)
    }

    #[test]
    fn a_companion_that_does_not_load_is_passed_over() {
        let index = index(WITH, "");
        let (loaded, result) = loads(&index, "bridge", &["br_netfilter"]);
        result.unwrap();
        assert_eq!(loaded, ["bridge", "bridge"]);
    }

    #[test]
    fn every_module_an_alias_names_is_tried() {
        let index = index("", "");
        let acm = "usb:v0525pA4A7d0612dc02dsc00dp00ic02isc02ip01in00";
        let (loaded, result) = loads(&index, acm, &["cdc_acm"]);
        let err = result.unwrap_err().to_string();
        assert!(err.contains("cdc-acm.ko"), "{err}");
        // The modules after the failing one were still loaded.
        assert!(
            loaded.ends_with(&["usbserial".into(), "cp210x".into()]),
            "{loaded:?}"
        );
        // A module whose dependency failed is not tried.
        let (loaded, result) = loads(&index, "cp210x", &["usbcore"]);
        assert!(result.is_err());
        assert_eq!(loaded, ["usb_common"]);
    }

    #[test]
    fn a_builtin_module_is_found_by_name_or_alias() {
        let index = index("", "");
        assert!(loads(&index, "loop", &[]).1.is_ok());
        assert!(loads(&index, "fs-ext4", &[]).1.is_ok());
        assert!(loads(&index, "crypto-sha256", &[]).1.is_ok());
        let err = loads(&index, "fs-xfs", &[]).1.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(loads(&index, "loop2", &[]).1.is_err());
    }

    #[test]
    fn patterns_match_as_the_shell_matches_them() {
        let matches = |pattern: &str, text: &str| glob(pattern.as_bytes(), text.as_bytes());
        assert!(matches("fs-btrfs", "fs-btrfs"));
        assert!(!matches("fs-btrfs", "fs-btrfs2"));
        assert!(matches("a*c", "abbbc") && matches("a*c", "ac") && !matches("a*c", "ab"));
        assert!(matches("a*b*c", "aXbYbZc") && !matches("a*b*c", "aXbYc_d"));
        assert!(matches("a?c", "abc") && !matches("a?c", "ac"));
        assert!(matches("ip0[0-6]", "ip03") && !matches("ip0[0-6]", "ip07"));
        assert!(matches("x[!ab]", "xc") && !matches("x[^ab]", "xa"));
        assert!(matches("x[ab]*", "xb") && !matches("x[ab]", "x"));
        assert!(matches("*", "") && matches("**", "x"));
        // A `]` first in a set, negated or not, is a member.
        assert!(matches("x[]a]", "x]") && matches("x[]a]", "xa") && !matches("x[]a]", "xb"));
        assert!(matches("x[!]a]", "xb") && !matches("x[!]a]", "x]"));
        // A `[` without its `]` is itself.
        assert!(matches("x[", "x[") && matches("x[a", "x[a") && !matches("x[a", "xa"));
        // Many stars against a long text that does not match: no exponential backtracking.
        let text = format!("{}b", "a".repeat(200));
        assert!(!matches("*a*a*a*a*a*a*a*a*a*a*c", &text));
    }

    #[test]
    fn the_boot_module_sets_are_named_on_the_kernel_command_line() {
        let sets = |cmdline| sets_of(cmdline).collect::<Vec<_>>();
        assert!(sets("VIRTKIT_MODULES=/dev/vdc").is_empty());
        assert!(sets("VIRTKIT_MODPROBE=").is_empty());
        assert_eq!(sets("VIRTKIT_MODPROBE=a,b-2"), ["a", "b-2"]);
        assert_eq!(
            sets("VIRTKIT_MODPROBE=a VIRTKIT_MODPROBE=kvm-amd"),
            ["kvm-amd"]
        );
        assert_eq!(
            sets("VIRTKIT_MODPROBE=../x,,a/b,Kvm,kvm-intel"),
            ["kvm-intel"]
        );
        assert!(sets("VIRTKIT_MODPROBEX=a").is_empty());
    }

    #[test]
    fn the_module_tree_is_asked_for_on_the_kernel_command_line() {
        assert!(tree_of(
            "VIRTKIT_MODULES=/dev/vdc VIRTKIT_MODULES_TREE=1 quiet"
        ));
        assert!(!tree_of("VIRTKIT_MODULES=/dev/vdc"));
        assert!(!tree_of("VIRTKIT_MODULES_TREE=0"));
        assert!(!tree_of("VIRTKIT_MODULES_TREEX=1 VIRTKIT_MODULES_TREE"));
    }

    #[test]
    fn the_module_disk_is_named_on_the_kernel_command_line() {
        assert_eq!(
            disk_of("console=hvc0 VIRTKIT_MODULES=/dev/vdc quiet"),
            Some("/dev/vdc")
        );
        assert_eq!(
            disk_of("VIRTKIT_MODULESX=/dev/vdc VIRTKIT_MODE=service"),
            None
        );
        assert_eq!(
            disk_of("VIRTKIT_MODULES=/dev/vda VIRTKIT_MODULES=/dev/vdc"),
            Some("/dev/vdc")
        );
        assert_eq!(disk_of(""), None);
    }

    #[test]
    fn loading_from_a_tree_reads_its_index() {
        let root = vk_testtmp::Scratch::dir("modprobe-tree");
        // No index: an error naming the file.
        let err = load(&root, "btrfs", &[]).unwrap_err().to_string();
        assert!(err.contains("modules.dep"), "{err}");
        std::fs::write(root.join("modules.dep"), DEP).unwrap();
        std::fs::write(root.join("modules.alias"), ALIAS).unwrap();
        let err = load(&root, "fs-xfs", &[]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        // Built into the kernel: nothing to load.
        std::fs::write(
            root.join("modules.builtin"),
            "kernel/drivers/block/loop.ko\n",
        )
        .unwrap();
        load(&root, "loop", &[]).unwrap();
        // The index names a file the tree does not hold.
        let err = load(&root, "btrfs", &[]).unwrap_err().to_string();
        assert!(err.contains("kernel/fs/btrfs/btrfs.ko"), "{err}");
        // An optional file may be missing, but read errors must propagate.
        std::fs::create_dir(root.join("modules.builtin.alias")).unwrap();
        assert!(load(&root, "loop", &[]).is_err());
    }
}
