//! Identify run directories that `vk clean` can delete and the original command can
//! recreate. This includes `vk run --state-dir DIR` directories that `vk delete` keeps
//! after removing the name, recipe and last registration.
//!
//! Require a recipe and check every entry by name and type, including those under
//! `svc-<name>/`, `bin/` and `atop/`. All entries must belong to this user and be on
//! the directory's device. Only single-link regular files, sockets and the recognized
//! subdirectories qualify. Compose `persist` backings, TPM state, `vk publish` output
//! or any unrecognized entry keep the entire directory.
//!
//! Treat paths found by `named_by` as the caller's, as in `-v ./st/disk0.qcow2:/data:disk`.
//! The scan skips `--state-dir` and `--detach-log` and never reads compose or env files.
//! With service exec or dev endpoints, vk also rejects writable shares and socket volumes
//! targeting its own entries at boot.
//!
//! Runs recreate the root image, service overlays, logs and sockets. A UEFI bundle reuses
//! its `disk<N>.qcow2` overlays, UEFI variables and identity. Only the interactive table's
//! [`Machine::Discard`] policy allows deleting that machine. Unattended cleanup keeps it.
//! `vk delete`'s tree removal skips mounts and entries owned by other users.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::egress_report::{AUDIT_LOG, NET_BYTES};
use crate::run::{
    ACTIVE_STAMP, CONSOLE_LOG, GC_HOLDER, HOLD_LOCK, ROOT_IMAGE, ROOT_IMAGE_CONFIG, SWITCH_LOG,
    VMM_LOG,
};
use crate::uefi::{
    CONSOLE_SOCKET, GENERATION_ID, GUEST_AGENT_SOCKET, PERSISTENT, SYSTEM_UUID, TAP_SPEC,
    TPM_STATE, UEFI_VARS,
};
use crate::vmm::CONTROL_SOCKET;

/// The files vk writes at the top of any run's state dir.
const TOP_FILES: &[&str] = &[
    crate::names::RECIPE,
    crate::names::MADE,
    crate::vms::LAST,
    crate::vmstate::FILE,
    crate::vmstate::LOCK,
    ACTIVE_STAMP,
    GC_HOLDER,
    HOLD_LOCK,
    ROOT_IMAGE,
    ROOT_IMAGE_CONFIG,
    CONSOLE_LOG,
    VMM_LOG,
    SWITCH_LOG,
    NET_BYTES,
    AUDIT_LOG,
    "ssh-agent-forward.log",
    "host-exec-serve.log",
    "service-exec.log",
    TAP_SPEC,
    crate::diskagent::DISK,
    // the guest environment, written by vk releases before 0.100
    "env.capture",
];

/// A UEFI bundle's machine, beside its `disk<N>.qcow2` overlays: what its next run picks up.
const MACHINE_FILES: &[&str] = &[UEFI_VARS, GENERATION_ID, SYSTEM_UUID];

/// The sockets vk listens on at the top of a run's state dir; `vsock.sock*` too.
const TOP_SOCKETS: &[&str] = &[
    GUEST_AGENT_SOCKET,
    CONSOLE_SOCKET,
    CONTROL_SOCKET,
    vk_vmm::display::VNC_SOCKET,
];

/// Any of these persistent entries keeps the entire directory.
const KEPT: &[&str] = &[
    "roots", "overlays", "volumes", "publish", TPM_STATE, PERSISTENT,
];

/// The files a compose service writes in its `svc-<name>/`, beside `<name>-overlay.qcow2`,
/// its `socket-fwd-<port>.log` and its sockets.
const SERVICE_FILES: &[&str] = &[CONSOLE_LOG, VMM_LOG, "initramfs.cpio", "vmlinuz"];

/// Removal may acquire the hold lock and repair stale VM state before reclassification.
/// Ignore changes to these entries when comparing manifests.
const VOLATILE: &[&str] = &[HOLD_LOCK, crate::vmstate::FILE, crate::vmstate::LOCK];

/// The first bytes of a qcow2 image.
const QCOW2_MAGIC: &[u8; 4] = b"QFI\xfb";

/// Whether a classification may take a UEFI bundle's machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    /// a dir holding one is not regenerable: unattended cleanup
    Keep,
    /// its disks and identity go with the rest: a choice made at a terminal
    Discard,
}

/// Why the directory must stay, with the offending entry when known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    pub entry: Option<PathBuf>,
    pub why: String,
}

impl std::fmt::Display for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.entry {
            Some(entry) => write!(f, "holds {}, {}", entry.display(), self.why),
            None => f.write_str(&self.why),
        }
    }
}

impl From<String> for Kept {
    fn from(why: String) -> Self {
        Kept { entry: None, why }
    }
}

impl From<&str> for Kept {
    fn from(why: &str) -> Self {
        why.to_string().into()
    }
}

/// The entry `rel` keeps the dir, for `why`.
fn held(rel: impl AsRef<Path>, why: &str) -> Kept {
    Kept {
        entry: Some(rel.as_ref().to_path_buf()),
        why: why.to_string(),
    }
}

/// One entry of a regenerable state dir, by its path under the dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub rel: PathBuf,
    /// `(dev, inode)` when classified: an entry replaced since is not the one checked
    pub id: (u64, u64),
}

/// The entries of a regenerable state dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub entries: Vec<Entry>,
    /// the bytes its regular files take on disk
    pub bytes: u64,
    /// it holds a UEFI bundle's machine, which goes with it
    pub machine: bool,
}

impl Manifest {
    /// Paths and `(dev, inode)` pairs that must match on recheck. Excludes [`VOLATILE`].
    pub fn identity(&self) -> Vec<(&Path, (u64, u64))> {
        (self.entries.iter())
            .filter(|e| !VOLATILE.iter().any(|v| e.rel.as_os_str() == *v))
            .map(|e| (e.rel.as_path(), e.id))
            .collect()
    }
}

/// Return the [`Manifest`] if `dir` qualifies under `machine`, or the reason to keep it
/// and the first offending entry, if any.
pub fn classify(dir: &Path, machine: Machine) -> Result<Manifest, Kept> {
    let m =
        std::fs::symlink_metadata(dir).map_err(|e| Kept::from(format!("cannot read it: {e}")))?;
    if !m.is_dir() {
        return Err("not a directory".into());
    }
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if m.uid() != uid {
        return Err("owned by another user".into());
    }
    let recipe = match crate::names::Recipe::read(dir) {
        Ok(Some(r)) => r,
        Ok(None) => return Err(format!("no {}", crate::names::RECIPE).into()),
        Err(e) => return Err(format!("{e:#}").into()),
    };
    // Without a readable registration, bundle and service files keep the directory.
    let last = crate::vms::last_entry(dir).ok().flatten();
    let bundle = last.as_ref().is_some_and(|e| e.guest_agent.is_some());
    let services: Vec<String> = (last.into_iter())
        .flat_map(|e| e.services.into_iter().map(|s| s.name))
        .collect();
    let options = vk_options(&recipe);
    let detach_log = detach_log(&recipe, options, dir);
    let named = named_by(&recipe, options, dir);
    let canonical_dir = crate::vms::canonical(dir);
    let ssh_client = ssh_client_of(dir, &canonical_dir);
    let mut has_machine = false;
    let mut c = Classifier {
        dir,
        uid,
        dev: m.dev(),
        named,
        entries: Vec::new(),
        bytes: 0,
    };
    for name in names(dir)? {
        let n = name.to_string_lossy();
        if KEPT.contains(&n.as_ref()) {
            return Err(held(&*n, "which its runs keep"));
        }
        let rel = PathBuf::from(&name);
        let machine_file = bundle && (MACHINE_FILES.contains(&n.as_ref()) || is_disk_overlay(&n));
        if machine_file {
            if machine == Machine::Keep {
                return Err(held(&*n, "the machine its runs keep"));
            }
            // A bundle disk can sit beside its overlay. Only accept overlays backed by a
            // path outside this directory, so the bundle's own disk stays.
            if is_disk_overlay(&n) {
                // An unreadable header names no backing file, which keeps the dir.
                let base = qcow2_backing(&dir.join(&name)).map(|b| dir.join(b));
                if !base.is_some_and(|b| !crate::vms::canonical(&b).starts_with(&canonical_dir)) {
                    return Err(held(&*n, "which overlays no disk outside it"));
                }
            }
            has_machine = true;
        }
        let ssh_file = ssh_client
            && (n == crate::sshclient::KEY
                || n == crate::sshclient::PUBKEY
                || n == crate::sshclient::CONFIG);
        if TOP_FILES.contains(&n.as_ref()) || machine_file || ssh_file || is_socket_log(&n) {
            c.file(&rel)?;
        } else if detach_log.as_deref() == Some(name.as_os_str()) {
            // vk appends to the detach log, so require the owner's write bit.
            c.file(&rel)?;
            // A failed lookup counts as mode 0 and keeps the directory.
            let mode = std::fs::symlink_metadata(dir.join(&rel)).map_or(0, |m| m.mode());
            if mode & 0o200 == 0 {
                return Err(held(&*n, "which vk cannot have written"));
            }
        } else if TOP_SOCKETS.contains(&n.as_ref()) || n.starts_with(crate::units::VSOCK_SOCKET) {
            c.socket(&rel)?;
        } else if ssh_client && n == crate::sshclient::SHIM_DIR {
            c.subdir(&rel, |f| crate::sshclient::SHIMMED.contains(&f))?;
            for e in c
                .entries
                .iter()
                .filter(|e| e.rel.starts_with(&rel) && e.rel != rel)
            {
                if !written_by_ssh_client(&dir.join(&e.rel)) {
                    return Err(held(&e.rel, "which vk did not write"));
                }
            }
        } else if n == "atop" {
            c.subdir(&rel, |f| f == vk_core::atop::LOG_NAME)?;
        } else if let Some(svc) = n.strip_prefix("svc-")
            && services.iter().any(|s| s == svc)
        {
            let overlay = format!("{svc}-overlay.qcow2");
            c.service(&rel, &overlay)?;
        } else {
            return Err(held(&*n, "which vk did not write"));
        }
    }
    Ok(Manifest {
        entries: c.entries,
        bytes: c.bytes,
        machine: has_machine,
    })
}

/// Only arguments before `--` are vk options. The guest can use the same flags.
fn vk_options(recipe: &crate::names::Recipe) -> &[OsString] {
    let end = (recipe.args.iter())
        .position(|a| a == "--")
        .unwrap_or(recipe.args.len());
    &recipe.args[..end]
}

/// `--detach-log FILE` of the recipe when it names an entry at the top of `dir`.
fn detach_log(recipe: &crate::names::Recipe, options: &[OsString], dir: &Path) -> Option<OsString> {
    let value = (options.windows(2))
        .find(|w| w[0] == "--detach-log")
        .map(|w| w[1].clone())
        .or_else(|| {
            options.iter().find_map(|a| {
                a.to_str()?
                    .strip_prefix("--detach-log=")
                    .map(OsString::from)
            })
        })?;
    let path = recipe.cwd.join(value);
    let parent = crate::vms::canonical(path.parent()?);
    (parent == crate::vms::canonical(dir)).then(|| path.file_name().map(OsStr::to_os_string))?
}

/// Find directory entries named by vk options, such as volume backings and env files.
/// Skip `--state-dir`, `--detach-log` and non-UTF-8 arguments. Split on `:`, `=` and `,`
/// and resolve each piece from the recipe's working directory. Paths inside compose and
/// env files are invisible here.
fn named_by(recipe: &crate::names::Recipe, options: &[OsString], dir: &Path) -> Vec<PathBuf> {
    let dir = crate::vms::canonical(dir);
    let mut named = Vec::new();
    let mut skip_next = false;
    for a in options {
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "--state-dir" || a == "--detach-log" {
            skip_next = true;
            continue;
        }
        let Some(text) = a.to_str() else { continue };
        if text.starts_with("--state-dir=") || text.starts_with("--detach-log=") {
            continue;
        }
        for piece in text.split([':', '=', ',']) {
            if piece.is_empty() {
                continue;
            }
            let path = recipe.cwd.join(piece);
            let Some(parent) = path.parent() else {
                continue;
            };
            let parent = crate::vms::canonical(parent);
            if let Ok(rest) = parent.strip_prefix(&dir)
                && let Some(name) = path.file_name()
            {
                named.push(rest.join(name));
            }
        }
    }
    named
}

/// Recognize `--ssh-client` files only if `ssh-config` carries vk's header and names
/// the key beside it by its canonical path. Otherwise keep the config, keys and `bin/`.
fn ssh_client_of(dir: &Path, canonical: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let key = canonical.join(crate::sshclient::KEY);
    let want = [b"IdentityFile \"", key.as_os_str().as_bytes(), b"\""].concat();
    let path = dir.join(crate::sshclient::CONFIG);
    written_by_ssh_client(&path)
        && std::fs::read(&path).is_ok_and(|c| {
            c.split(|&b| b == b'\n')
                .any(|l| l.trim_ascii() == want.as_slice())
        })
}

/// Whether the file `path` carries the header of what `vk run --ssh-client` writes.
fn written_by_ssh_client(path: &Path) -> bool {
    let header = crate::sshclient::HEADER.as_bytes();
    std::fs::read(path).is_ok_and(|text| {
        // The config starts with it; a shim, after its #! line.
        text.split(|&b| b == b'\n')
            .take(2)
            .any(|l| l.starts_with(header))
    })
}

/// `disk<N>.qcow2`: a UEFI bundle's disk overlay.
fn is_disk_overlay(name: &str) -> bool {
    name.strip_prefix("disk")
        .and_then(|r| r.strip_suffix(".qcow2"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `socket-fwd-<port>.log`: a socket volume's forwarder log, on a port vk allocates.
fn is_socket_log(name: &str) -> bool {
    let ports = crate::run::SOCKET_VOLUME_PORT_BASE
        ..crate::run::SOCKET_VOLUME_PORT_BASE + crate::run::MAX_SOCKET_VOLUMES as u32;
    name.strip_prefix("socket-fwd-")
        .and_then(|r| r.strip_suffix(".log"))
        .filter(|n| !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|port| ports.contains(&port))
}

/// The backing file a qcow2 image's header names, if any.
fn qcow2_backing(path: &Path) -> Option<PathBuf> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::ffi::OsStringExt;
    let mut f = std::fs::File::open(path).ok()?;
    let mut header = [0u8; 20];
    f.read_exact(&mut header).ok()?;
    let offset = u64::from_be_bytes(header[8..16].try_into().ok()?);
    let len = u32::from_be_bytes(header[16..20].try_into().ok()?);
    if offset == 0 || len == 0 || len > 4096 {
        return None;
    }
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut name = vec![0u8; len as usize];
    f.read_exact(&mut name).ok()?;
    Some(PathBuf::from(OsString::from_vec(name)))
}

fn names(dir: &Path) -> Result<Vec<OsString>, Kept> {
    let mut names: Vec<OsString> = std::fs::read_dir(dir)
        .and_then(|it| it.map(|e| e.map(|e| e.file_name())).collect())
        .map_err(|e| Kept::from(format!("cannot list {}: {e}", dir.display())))?;
    names.sort();
    Ok(names)
}

struct Classifier<'a> {
    dir: &'a Path,
    uid: u32,
    /// the dir's device: a subdirectory on another is a mount, and not vk's
    dev: u64,
    /// paths identified by `named_by` belong to the caller even if vk uses the same names
    named: Vec<PathBuf>,
    entries: Vec<Entry>,
    bytes: u64,
}

impl Classifier<'_> {
    fn meta(&self, rel: &Path) -> Result<std::fs::Metadata, Kept> {
        if self.named.iter().any(|n| n == rel) {
            return Err(held(rel, "which its command names"));
        }
        let m = std::fs::symlink_metadata(self.dir.join(rel))
            .map_err(|e| held(rel, &format!("which cannot be read: {e}")))?;
        if m.uid() != self.uid {
            return Err(held(rel, "owned by another user"));
        }
        if m.dev() != self.dev {
            return Err(held(rel, "on another device"));
        }
        Ok(m)
    }

    fn push(&mut self, rel: &Path, m: &std::fs::Metadata) {
        self.entries.push(Entry {
            rel: rel.to_path_buf(),
            id: (m.dev(), m.ino()),
        });
    }

    /// Require a single-link regular file. Check qcow2 magic on nonempty `.qcow2` files.
    fn file(&mut self, rel: &Path) -> Result<(), Kept> {
        let m = self.meta(rel)?;
        if !m.file_type().is_file() || m.nlink() != 1 {
            return Err(held(rel, "not a file of its own"));
        }
        if rel.extension().is_some_and(|e| e == "qcow2") && m.len() > 0 {
            let mut magic = [0u8; 4];
            let read = std::fs::File::open(self.dir.join(rel))
                .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic));
            if read.is_err() || &magic != QCOW2_MAGIC {
                return Err(held(rel, "which is not a qcow2 image"));
            }
        }
        self.bytes = self.bytes.saturating_add(m.blocks().saturating_mul(512));
        self.push(rel, &m);
        Ok(())
    }

    fn socket(&mut self, rel: &Path) -> Result<(), Kept> {
        let m = self.meta(rel)?;
        if !m.file_type().is_socket() {
            return Err(held(rel, "not a socket"));
        }
        self.push(rel, &m);
        Ok(())
    }

    fn directory(&mut self, rel: &Path) -> Result<(), Kept> {
        let m = self.meta(rel)?;
        if !m.file_type().is_dir() {
            return Err(held(rel, "not a directory"));
        }
        self.push(rel, &m);
        Ok(())
    }

    /// A directory holding only regular files `allowed` names.
    fn subdir(&mut self, rel: &Path, allowed: impl Fn(&str) -> bool) -> Result<(), Kept> {
        self.directory(rel)?;
        for name in names(&self.dir.join(rel))? {
            let sub = rel.join(&name);
            match allowed(&name.to_string_lossy()) {
                true => self.file(&sub)?,
                false => return Err(held(sub, "which vk did not write")),
            }
        }
        Ok(())
    }

    /// A compose service's `svc-<name>/`.
    fn service(&mut self, rel: &Path, overlay: &str) -> Result<(), Kept> {
        self.directory(rel)?;
        for name in names(&self.dir.join(rel))? {
            let n = name.to_string_lossy();
            let sub = rel.join(&name);
            if SERVICE_FILES.contains(&n.as_ref()) || n == overlay || is_socket_log(&n) {
                self.file(&sub)?;
            } else if n == CONTROL_SOCKET || n.starts_with(crate::units::VSOCK_SOCKET) {
                self.socket(&sub)?;
            } else {
                return Err(held(sub, "which vk did not write"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe(dir: &Path, extra: &[&str]) {
        let mut args: Vec<OsString> = vec!["run".into(), "--state-dir".into(), dir.into()];
        args.extend(extra.iter().map(OsString::from));
        crate::names::Recipe {
            args,
            cwd: dir.parent().unwrap().to_path_buf(),
            project_dir: dir.parent().unwrap().to_path_buf(),
        }
        .write(dir)
        .unwrap();
    }

    /// Record the last run on `dir`, optionally as a UEFI bundle.
    fn last(dir: &Path, bundle: bool, services: &[&str]) {
        let services: Vec<_> = (services.iter())
            .map(|s| serde_json::json!({ "name": s, "exec_addr": "unused" }))
            .collect();
        let mut e = serde_json::json!({
            "state_dir": dir, "pid": 1, "label": "app", "exec_addr": "unused",
            "created_secs": 7, "services": services,
        });
        if bundle {
            e["guest_agent"] = serde_json::json!(dir.join(GUEST_AGENT_SOCKET));
        }
        std::fs::write(dir.join(crate::vms::LAST), e.to_string()).unwrap();
    }

    fn qcow2(path: &Path) {
        std::fs::write(path, b"QFI\xfb\0\0\0\x03").unwrap();
    }

    /// A qcow2 overlay whose header names `base` as its backing file.
    fn overlay(path: &Path, base: &Path) {
        use std::os::unix::ffi::OsStrExt;
        let name = base.as_os_str().as_bytes();
        let mut h = b"QFI\xfb\0\0\0\x03".to_vec();
        h.extend_from_slice(&64u64.to_be_bytes());
        h.extend_from_slice(&(name.len() as u32).to_be_bytes());
        h.resize(64, 0);
        h.extend_from_slice(name);
        std::fs::write(path, h).unwrap();
    }

    /// The client setup `vk run --ssh-client` writes in `dir`.
    fn ssh_client(dir: &Path) {
        use crate::sshclient::{CONFIG, HEADER, KEY, PUBKEY};
        let key = crate::vms::canonical(dir).join(KEY);
        let config = format!(
            "{HEADER}; rewritten\nHost x\n    IdentityFile \"{}\"\n",
            key.display()
        );
        std::fs::write(dir.join(CONFIG), config).unwrap();
        std::fs::write(dir.join(KEY), b"k").unwrap();
        std::fs::write(dir.join(PUBKEY), b"k.pub").unwrap();
        std::fs::create_dir(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin/ssh"), format!("#!/bin/sh\n{HEADER}: ssh\n")).unwrap();
    }

    fn sock(path: &Path) -> std::os::unix::net::UnixListener {
        std::os::unix::net::UnixListener::bind(path).unwrap()
    }

    fn st(t: &crate::testutil::TmpDir) -> PathBuf {
        let dir = t.0.join("st");
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn a_dir_of_vk_files_is_regenerable() {
        let t = crate::testutil::scratch("regen");
        let dir = st(&t);
        recipe(
            &dir,
            &["--detach-log", "st/boot.log", "--", "sh", "-c", "true"],
        );
        last(&dir, true, &["db"]);
        for f in [CONSOLE_LOG, VMM_LOG, "boot.log", ACTIVE_STAMP, HOLD_LOCK] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        qcow2(&dir.join("root.qcow2"));
        overlay(&dir.join("disk0.qcow2"), &t.0.join("bundle/disk.qcow2"));
        std::fs::write(dir.join(UEFI_VARS), b"vars").unwrap();
        std::fs::write(dir.join("socket-fwd-1300.log"), b"").unwrap();
        let _s = sock(&dir.join("vsock.sock_4444"));
        std::fs::create_dir(dir.join("svc-db")).unwrap();
        qcow2(&dir.join("svc-db/db-overlay.qcow2"));
        ssh_client(&dir);
        std::fs::create_dir(dir.join("atop")).unwrap();
        std::fs::write(dir.join("atop").join(vk_core::atop::LOG_NAME), b"").unwrap();
        let m = classify(&dir, Machine::Discard).unwrap();
        assert!(m.machine);
        assert!(
            m.entries
                .iter()
                .any(|e| e.rel == Path::new("svc-db/db-overlay.qcow2"))
        );
        assert!(
            !m.identity()
                .iter()
                .any(|(rel, _)| *rel == Path::new(HOLD_LOCK))
        );
    }

    #[test]
    fn a_file_vk_did_not_write_keeps_the_dir() {
        let t = crate::testutil::scratch("regen");
        let dir = st(&t);
        recipe(&dir, &[]);
        std::fs::write(dir.join("builder.lock"), b"").unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("builder.lock")
        );
    }

    #[test]
    fn no_recipe_or_kept_state_is_not_regenerable() {
        let t = crate::testutil::scratch("regen");
        let dir = st(&t);
        std::fs::write(dir.join(CONSOLE_LOG), b"").unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains(crate::names::RECIPE)
        );
        recipe(&dir, &[]);
        std::fs::create_dir(dir.join(TPM_STATE)).unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains(TPM_STATE)
        );
        std::fs::remove_dir(dir.join(TPM_STATE)).unwrap();
        // Compose named volumes kept under a `--state-dir`.
        std::fs::create_dir(dir.join("volumes")).unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("volumes")
        );
    }

    /// A volume backing, a key without vk's config or a bundle filename on a non-bundle
    /// run keeps the directory. A guest's `--detach-log` cannot mark a host file as a log.
    #[test]
    fn what_the_caller_may_own_keeps_the_dir() {
        let t = crate::testutil::scratch("regen");
        let dir = st(&t);
        recipe(&dir, &["-v", "st/disk0.qcow2:/data:disk"]);
        last(&dir, true, &[]);
        overlay(&dir.join("disk0.qcow2"), &t.0.join("elsewhere.qcow2"));
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("its command names")
        );
        std::fs::remove_file(dir.join("disk0.qcow2")).unwrap();

        recipe(&dir, &["--", "app", "--detach-log", "st/notes.txt"]);
        std::fs::write(dir.join("notes.txt"), b"mine").unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("notes.txt")
        );
        std::fs::remove_file(dir.join("notes.txt")).unwrap();

        std::fs::write(dir.join(crate::sshclient::KEY), b"mine").unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains(crate::sshclient::KEY)
        );
        std::fs::remove_file(dir.join(crate::sshclient::KEY)).unwrap();

        // The overlay's backing file is in the same directory.
        qcow2(&dir.join("disk1.qcow2"));
        overlay(&dir.join("disk0.qcow2"), &dir.join("disk1.qcow2"));
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("overlays no disk outside")
        );
        std::fs::remove_file(dir.join("disk0.qcow2")).unwrap();

        last(&dir, false, &[]);
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("disk1.qcow2")
        );
        std::fs::remove_file(dir.join("disk1.qcow2")).unwrap();

        std::fs::write(dir.join("socket-fwd-8080.log"), b"").unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("socket-fwd-8080.log")
        );
        std::fs::remove_file(dir.join("socket-fwd-8080.log")).unwrap();

        use std::os::unix::fs::PermissionsExt;
        recipe(&dir, &["--detach-log", "st/ro.log"]);
        std::fs::write(dir.join("ro.log"), b"mine").unwrap();
        std::fs::set_permissions(dir.join("ro.log"), std::fs::Permissions::from_mode(0o444))
            .unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("ro.log")
        );
    }

    #[test]
    fn a_disguised_entry_keeps_the_dir() {
        let t = crate::testutil::scratch("regen");
        let dir = st(&t);
        recipe(&dir, &[]);
        // Not a qcow2 image, whatever its name.
        std::fs::write(dir.join("root.qcow2"), b"user data").unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("root.qcow2")
        );
        std::fs::remove_file(dir.join("root.qcow2")).unwrap();
        // A link to a file elsewhere, or a second name of one.
        let outside = t.0.join("precious");
        std::fs::write(&outside, b"x").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join(CONSOLE_LOG)).unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains(CONSOLE_LOG)
        );
        std::fs::remove_file(dir.join(CONSOLE_LOG)).unwrap();
        std::fs::hard_link(&outside, dir.join(CONSOLE_LOG)).unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains(CONSOLE_LOG)
        );
        std::fs::remove_file(dir.join(CONSOLE_LOG)).unwrap();
        // A service dir the last run did not declare.
        std::fs::create_dir(dir.join("svc-db")).unwrap();
        assert!(
            classify(&dir, Machine::Discard)
                .unwrap_err()
                .to_string()
                .contains("svc-db")
        );
    }

    /// Unattended cleanup keeps a UEFI bundle's machine: its disks and identity.
    #[test]
    fn a_bundles_machine_is_kept_unless_discarded() {
        let t = crate::testutil::scratch("regen");
        let dir = st(&t);
        recipe(&dir, &[]);
        last(&dir, true, &[]);
        std::fs::write(dir.join(UEFI_VARS), b"vars").unwrap();
        let kept = classify(&dir, Machine::Keep).unwrap_err();
        assert_eq!(kept.entry.as_deref(), Some(Path::new(UEFI_VARS)));
        assert!(classify(&dir, Machine::Discard).unwrap().machine);
        std::fs::write(dir.join(PERSISTENT), b"").unwrap();
        assert!(classify(&dir, Machine::Discard).is_err());
    }

    /// Keep SSH files if a shim or config lacks vk's header or the config names another key.
    #[test]
    fn a_callers_ssh_setup_keeps_the_dir() {
        let t = crate::testutil::scratch("regen");
        let dir = st(&t);
        recipe(&dir, &[]);
        ssh_client(&dir);
        assert!(classify(&dir, Machine::Keep).is_ok());
        std::fs::write(dir.join("bin/ssh"), b"#!/bin/sh\nexec ssh -F mine \"$@\"\n").unwrap();
        assert_eq!(
            classify(&dir, Machine::Keep).unwrap_err().entry.as_deref(),
            Some(Path::new("bin/ssh"))
        );
        std::fs::remove_dir_all(dir.join("bin")).unwrap();
        let key = crate::vms::canonical(&dir).join(crate::sshclient::KEY);
        let config = format!("Host x\n    IdentityFile \"{}\"\n", key.display());
        std::fs::write(dir.join(crate::sshclient::CONFIG), config).unwrap();
        assert!(classify(&dir, Machine::Keep).is_err());
        // vk's header, but naming a key elsewhere: the key here is the caller's.
        let config = format!(
            "{}\n    IdentityFile \"{}x\"\n",
            crate::sshclient::HEADER,
            key.display()
        );
        std::fs::write(dir.join(crate::sshclient::CONFIG), config).unwrap();
        assert!(classify(&dir, Machine::Keep).is_err());
    }

    /// What a removal makes or drops itself does not count as a change.
    #[test]
    fn volatile_entries_leave_the_identity_alone() {
        let t = crate::testutil::scratch("regen");
        let dir = st(&t);
        recipe(&dir, &[]);
        std::fs::write(dir.join(CONSOLE_LOG), b"").unwrap();
        std::fs::write(dir.join(crate::vmstate::FILE), b"{}").unwrap();
        let before = classify(&dir, Machine::Keep).unwrap();
        std::fs::remove_file(dir.join(crate::vmstate::FILE)).unwrap();
        std::fs::write(dir.join(HOLD_LOCK), b"").unwrap();
        let after = classify(&dir, Machine::Keep).unwrap();
        assert_eq!(before.identity(), after.identity());
        // Renamed over it rather than deleted and written again: a new inode, which a
        // filesystem may otherwise hand back.
        let again = dir.join("console.log.new");
        std::fs::write(&again, b"").unwrap();
        std::fs::rename(&again, dir.join(CONSOLE_LOG)).unwrap();
        assert_ne!(
            before.identity(),
            classify(&dir, Machine::Keep).unwrap().identity()
        );
    }
}
