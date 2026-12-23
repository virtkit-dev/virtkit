//! The base layers installs leave in the cache, each made in two steps: the install, then the
//! first boot that settles it.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use crate::build::hex;
use crate::bundle::cache::{BUILT_DISK, Discarded, Lookup, Scratch, has, write_new};
use crate::bundle::media::{MediaSource, Pinned};

/// [`base`] caches two layers under separate keys. The installer writes the first, then
/// the installed system boots on its own to produce the settled base.
pub trait Installer {
    /// The stage's scheme for progress messages.
    fn label(&self) -> &'static str;

    /// The media it installs from.
    fn pins(&self) -> Vec<&Pinned>;

    /// Include the disk size in bytes in the install key. Include `mem` if it affects
    /// partition sizes.
    fn install_key(&self, disk_size: u64, mem: &str) -> String;

    /// Cache key for the base layer built from `install`.
    fn base_key(&self, install: &str) -> String;

    /// Keep a completed install for another attempt if its first boot fails.
    fn keeps_unsettled_install(&self) -> bool {
        false
    }

    /// Install from `media` onto a fresh [`BUILT_DISK`] of `disk_size` bytes in `scratch`.
    /// Register the cache entries used by this install in `refs`.
    #[allow(clippy::too_many_arguments)]
    fn install(
        &self,
        scratch: &Scratch,
        disk_size: u64,
        cpus: u32,
        mem: &str,
        media: MediaSource<'_>,
        refs: &crate::bundle::cache::Refs,
    ) -> Result<()>;

    /// Boot the installed `disk` in `scratch` until ready for build steps, then power off.
    /// Return the password vk assigned, or an empty string if it assigned none.
    fn settle(&self, scratch: &Scratch, disk: &Path, cpus: u32, mem: &str) -> Result<String>;

    /// The `base.json` record for the base layer, including `password`.
    fn record(&self, password: &str) -> serde_json::Value;
}

/// A base layer's disk, key and Administrator password from first boot. The password
/// is empty if vk assigned none.
#[derive(Debug, Clone)]
pub struct Base {
    pub disk: PathBuf,
    pub password: String,
    pub key: String,
    /// A registry-only base's manifest digest; [`pull_base`] puts its disk at `disk` when needed.
    pub pending: Option<String>,
}

/// The base layer `key` recorded in its directory `dir`, if `dir` holds one.
pub fn read_base(dir: &Path, key: &str) -> Result<Option<Base>> {
    let path = dir.join("base.json");
    let Some(text) = crate::bundle::cache::read(dir, "base.json")? else {
        return Ok(None);
    };
    let password = serde_json::from_str::<serde_json::Value>(&text)
        .with_context(|| format!("parsing {}", path.display()))?["password"]
        .as_str()
        .with_context(|| format!("{}: no password", path.display()))?
        .to_string();
    Ok(Some(Base {
        disk: crate::bundle::cache::layer_disk(dir)?,
        password,
        key: key.to_string(),
        pending: None,
    }))
}

/// Write `record`, a base layer's `base.json`, into its unpublished directory `tmp`, readable
/// by its owner only: it holds the password vk gave the install, if any.
fn write_base_record(tmp: &vk_fs::Dir, record: &serde_json::Value) -> Result<()> {
    let record = serde_json::to_string_pretty(record)?;
    crate::bundle::cache::write_new(tmp, "base.json", 0o600, record.as_bytes())
}

/// The disk of the base layer `key` if `cache` holds it.
pub fn cached_base(cache: &Path, key: &str) -> Result<Option<PathBuf>> {
    let dir = cache.join("settled").join(key);
    let there = has(&dir, "base.json")?;
    there
        .then(|| crate::bundle::cache::layer_disk(&dir))
        .transpose()
}

/// The keys of the install `first` names after `reinstalls` `--reinstall`s, and of its base
/// layer. A cache that never reinstalled keeps its keys.
pub(crate) fn keys(source: &dyn Installer, first: &str, reinstalls: u32) -> (String, String) {
    let install = if reinstalls == 0 {
        first.to_string()
    } else {
        hex(&Sha256::digest(
            format!("{first}\0reinstall {reinstalls}").as_bytes(),
        ))
    };
    let base = source.base_key(&install);
    (install, base)
}

/// The directory of the counts of [`reinstalls`] in the cache of installs.
const REINSTALLS: &str = "reinstalls";

/// How many times `--reinstall` re-keyed the install first keyed `first`, as counted in `cache`.
fn reinstalls(cache: &Path, first: &str) -> Result<u32> {
    let count = crate::bundle::cache::read_record(&cache.join(REINSTALLS), first)?;
    Ok(count.and_then(|n| n.trim().parse().ok()).unwrap_or(0))
}

/// Count one more reinstall of `first` in `cache`.
fn count_reinstall(cache: &Path, first: &str) -> Result<()> {
    let count = (reinstalls(cache, first)? + 1).to_string();
    crate::bundle::cache::write_record(&cache.join(REINSTALLS), first, count.as_bytes())
}

/// Mark the media `source` pins as in use in `rg`, so the registry's retention keeps them for
/// as long as builds use what was installed from them. Best effort: only the asking matters,
/// not the answer, and an unreachable registry costs each build the client's timeout per
/// medium, not the build. With `approved`, only those digests are asked for.
fn keep_media(rg: &crate::config::Registry, source: &dyn Installer, approved: Option<&[String]>) {
    for pinned in source.pins() {
        if approved.is_none_or(|a| a.contains(&pinned.sha256)) {
            crate::files::exists(rg, &pinned.sha256);
        }
    }
}

/// Get or build `source`'s base layer on a `disk_size`-byte disk in `cache`; with `reinstall`,
/// a new one under new keys. Cache the install by its medium and disk size, and the settle
/// overlay by the install and settle step, so changing the settle does not reinstall. Media
/// come from `media`; every build keeps them alive in its registry. Remote bases are pulled
/// from `registry`, and locally built bases are pushed there ([`crate::bundle::cache`]).
/// Base dependencies, down to the install, are referenced into `refs` once local;
/// remote dependencies only after pulling.
#[allow(clippy::too_many_arguments)]
pub fn base(
    source: &dyn Installer,
    disk_size: u64,
    cpus: u32,
    mem: &str,
    cache: &Path,
    media: MediaSource<'_>,
    reinstall: bool,
    registry: Option<&crate::config::Registry>,
    pull: bool,
    refs: &crate::bundle::cache::Refs,
) -> Result<Base> {
    let first = source.install_key(disk_size, mem);
    if reinstall {
        // Unlocked: concurrent `--reinstall`s may count once and share the new install, which
        // is harmless; counted before the install, so every build from now on uses the new keys.
        count_reinstall(cache, &first)?;
    }
    let (install_key, key) = keys(source, &first, reinstalls(cache, &first)?);
    let dir = cache.join("settled").join(&key);
    // Referenced before it is looked at, so a sweep cannot take it between the two; what it
    // stands on, before its disk is read.
    refs.reference(&dir)?;
    let root = cache.parent().context("an install cache with no parent")?;
    let here = |base: Base| -> Result<Base> {
        refs.reference_chain(root, &base.disk)?;
        Ok(base)
    };
    if let Some(base) = read_base(&dir, &key)? {
        eprintln!("virtkit: {}: base {} (cached)", source.label(), &key[..12]);
        if let Ok(rg) = media.registry {
            keep_media(rg, source, media.approved);
        }
        return here(base);
    }
    if let Ok(rg) = media.registry {
        keep_media(rg, source, media.approved);
    }
    let Some(rg) = registry else {
        return here(make_base(
            source,
            disk_size,
            cpus,
            mem,
            cache,
            &install_key,
            &key,
            media,
            refs,
        )?);
    };
    // Reinstall counts are host-local: another host may have the same key, but pulling its
    // install would skip the requested reinstall.
    let first = if reinstall || !pull {
        Lookup::Missing
    } else {
        remote_base(rg, source.label(), &dir, &key)
    };
    let failed = matches!(first, Lookup::Failed);
    if let Lookup::Found(base) = first {
        return Ok(base);
    }
    // Held while this host installs, so the others wait for its push.
    let _lock = crate::bundle::cache::lock(rg, &key, &format!("{} install", source.label()));
    if let Some(base) = read_base(&dir, &key)? {
        eprintln!("virtkit: {}: base {} (cached)", source.label(), &key[..12]);
        return here(base);
    }
    // Check for a push during the lock wait, unless the first lookup failed.
    if !reinstall
        && pull
        && !failed
        && let Lookup::Found(base) = remote_base(rg, source.label(), &dir, &key)
    {
        return Ok(base);
    }
    let base = make_base(
        source,
        disk_size,
        cpus,
        mem,
        cache,
        &install_key,
        &key,
        media,
        refs,
    )?;
    // A disk built on this host, not pulled, is pushed. A concurrent build here that placed
    // its own first may push the same base too, which is harmless.
    if base.disk.ends_with(crate::bundle::cache::BUILT_DISK) {
        let path = dir.join("base.json");
        let record: serde_json::Value = serde_json::from_str(
            &crate::bundle::cache::read(&dir, "base.json")?
                .with_context(|| format!("{} is gone", path.display()))?,
        )
        .with_context(|| format!("parsing {}", path.display()))?;
        if let Err(e) =
            crate::bundle::cache::push(rg, &key, &base.disk, &refs.chunk_dirs(), None, record)
        {
            eprintln!(
                "virtkit: warning: pushing base {} failed: {e:#}",
                &key[..12]
            );
        }
    }
    here(base)
}

/// The base layer `key` the build cache `rg` holds, to be pulled into its directory `dir` when
/// something needs its disk ([`pull_base`]). `Missing` when the registry does not have it, or
/// has it without the password a base must record; a failed lookup costs an install here.
fn remote_base(rg: &crate::config::Registry, label: &str, dir: &Path, key: &str) -> Lookup<Base> {
    let (digest, record) = match crate::bundle::cache::remote(rg, key) {
        Ok(Some(found)) => found,
        Ok(None) => return Lookup::Missing,
        Err(e) => {
            eprintln!(
                "virtkit: warning: looking up base {} in the build cache failed, installing \
                 here: {e:#}",
                &key[..12]
            );
            return Lookup::Failed;
        }
    };
    let Some(password) = record["password"].as_str() else {
        eprintln!(
            "virtkit: warning: the build cache's base {} has no password; installing again",
            &key[..12]
        );
        return Lookup::Missing;
    };
    eprintln!("virtkit: {label}: base {} (in the build cache)", &key[..12]);
    Lookup::Found(Base {
        disk: dir.join(crate::bundle::cache::PULLED_DISK),
        password: password.to_string(),
        key: key.to_string(),
        pending: Some(digest),
    })
}

/// Pull the base layer `key`, the build cache's manifest `digest`, into its directory under
/// `cache`, with its record. What boots over it with `refs` reads the chunks pulled.
pub fn pull_base(
    rg: &crate::config::Registry,
    cache: &Path,
    key: &str,
    digest: &str,
    refs: &crate::bundle::cache::Refs,
) -> Result<()> {
    let dir = cache.join("settled").join(key);
    if has(&dir, "base.json")? {
        return Ok(());
    }
    let root = cache.parent().unwrap_or(cache);
    // Held until the base is published, so a sweep keeps the chunks its view reads.
    let chunks = crate::bundle::cache::hold_chunks(root)?;
    let tmp = chunks.scratch(crate::bundle::cache::SETTLED, key)?;
    let placed = (|| {
        let (record, from) = crate::bundle::cache::pull(rg, &chunks, key, Some(digest), &tmp)?
            .with_context(|| {
                format!(
                    "base {}: gone from the build cache since this build found it there; build \
                     again",
                    &key[..12]
                )
            })?;
        write_base_record(tmp.dir(), &record)?;
        chunks.publish(&tmp, from, refs)
    })();
    if placed.is_err() {
        tmp.remove();
    }
    placed
}

/// Install `source` on a `disk_size`-byte disk, or take the install `install_key` from `cache`,
/// and settle it into the base layer `key`, its media from `media`.
/// What it uses is referenced into `refs`, the install among them.
#[allow(clippy::too_many_arguments)]
fn make_base(
    source: &dyn Installer,
    disk_size: u64,
    cpus: u32,
    mem: &str,
    cache: &Path,
    install_key: &str,
    key: &str,
    media: MediaSource<'_>,
    refs: &crate::bundle::cache::Refs,
) -> Result<Base> {
    let dir = cache.join("settled").join(key);
    let root = cache.parent().context("an install cache with no parent")?;

    let install_dir = cache.join("install").join(install_key);
    // Referenced before it is looked at, so a sweep cannot take it between the two.
    refs.reference(&install_dir)?;
    if !has(&install_dir, "installed")? {
        let scratch = refs.scratch(&install_dir)?;
        if let Err(e) = source.install(&scratch, disk_size, cpus, mem, media, refs) {
            // Its logs stay for whoever reads the error; its disk is no use to them.
            let _ = scratch.dir().at(BUILT_DISK).unlink();
            scratch.remove_if_empty();
            return Err(e);
        }
        // Best effort: what is left of it is only in the way.
        let _ = scratch.remove_dir("install");
        write_new(scratch.dir(), "installed", 0o666, b"")?;
        scratch.publish()?;
    }

    let installed_disk = crate::bundle::cache::layer_disk(&install_dir)?;
    // To tell it from an install made there once this attempt has let go of it.
    let installed = std::fs::File::open(&install_dir)
        .with_context(|| format!("opening {}", install_dir.display()))?;
    if let Err(e) = crate::qcow2::Qcow2::open(&installed_disk) {
        if unusable(&e) {
            discard_install(root, &install_dir, &installed, refs);
        }
        return Err(e.context(format!("install {} cannot be used", &install_key[..12])));
    }

    let scratch = refs.scratch(&dir)?;
    let disk = scratch.path().join(BUILT_DISK);
    crate::qcow2::create_new_overlay(&disk, &installed_disk)?;
    let password = match source.settle(&scratch, &disk, cpus, mem) {
        Ok(password) => password,
        Err(e) => {
            // Keep the first-boot logs. Removing the unpublished overlay is best effort.
            let _ = scratch.dir().at(BUILT_DISK).unlink();
            if !source.keeps_unsettled_install() {
                discard_install(root, &install_dir, &installed, refs);
            }
            return Err(e);
        }
    };
    write_base_record(scratch.dir(), &source.record(&password))?;
    // Best effort, as above.
    let _ = scratch.remove_dir("settle");
    scratch.publish()?;
    // What is in place, which is another build's base if it placed one first: its disk was
    // given that build's password, not this one's.
    read_base(&dir, key)?.context("the base just placed has no record")
}

/// Whether `e`, of opening a disk, says that it is missing or malformed, rather than that it
/// could not be read this time.
fn unusable(e: &anyhow::Error) -> bool {
    use std::io::ErrorKind;
    let mut causes = e.chain().filter_map(|c| c.downcast_ref::<std::io::Error>());
    causes.all(|e| matches!(e.kind(), ErrorKind::NotFound | ErrorKind::UnexpectedEof))
}

/// Remove the install `dir` of the cache at `root`, open as `installed`, which this build could
/// not use. One that a base or layer in the cache stands on stays, as that would not boot
/// without it: the next build tries it again. Best effort, with a warning.
fn discard_install(
    root: &Path,
    dir: &Path,
    installed: &std::fs::File,
    refs: &crate::bundle::cache::Refs,
) {
    refs.release(dir);
    let why = match crate::bundle::cache::discard(root, dir, installed) {
        Ok(Discarded::Gone) => return,
        Ok(Discarded::Referenced) => "another build uses it, so it stays".to_string(),
        Ok(Discarded::Under(over)) => format!(
            "{} stands on it, so it stays; if it keeps failing, `vk build --reinstall` installs \
             again",
            over.display()
        ),
        Err(e) => format!("not discarded: {e:#}"),
    };
    eprintln!("virtkit: warning: install {}: {why}", dir.display());
}

/// Host bytes allocated to the sparse qcow2 disk, including install data and qcow2 metadata.
pub(crate) fn disk_written(disk: &Path) -> Result<u64> {
    std::fs::metadata(disk)
        .map(|m| m.blocks() * 512)
        .with_context(|| format!("reading the allocated size of {}", disk.display()))
}

pub(crate) fn humantime(d: Duration) -> String {
    let s = d.as_secs();
    format!("{}m{:02}s", s / 60, s % 60)
}

#[cfg(test)]
mod tests {
    use anyhow::bail;

    use super::*;
    use crate::bundle::media::NO_REGISTRY;
    use crate::bundle::media::testutil::{OFFLINE, local_registry};
    use crate::winiso::testutil::source;
    use crate::winiso::{Source, install_key};

    /// A base the registry lacks, or holds without a password, is not taken from it.
    #[test]
    fn a_base_without_a_password_is_not_taken() {
        let root = std::env::temp_dir().join(format!("vk-winiso-remote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let rg = crate::config::Registry::for_share(
            root.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let dir = root.join("settled");
        let remote_base = |key: &str| remote_base(&rg, "winiso", &dir, key).found();
        assert!(remote_base(&"a".repeat(64)).is_none());
        let bare = "b".repeat(64);
        let raw = root.join("disk.raw");
        std::fs::write(&raw, vec![1u8; 4 << 20]).unwrap();
        let disk = root.join(crate::bundle::cache::BUILT_DISK);
        crate::qcow2::create_overlay(&disk, &raw).unwrap();
        crate::bundle::cache::push(
            &rg,
            &bare,
            &disk,
            &Default::default(),
            None,
            serde_json::json!({}),
        )
        .unwrap();
        assert!(remote_base(&bare).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A base placed after another build placed its own first reads back as that build's:
    /// its record, password included, is what stays in place.
    #[test]
    fn a_base_placed_second_reads_back_as_the_first() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("vk-winiso-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("settled").join("k");
        assert!(read_base(&dir, "k").unwrap().is_none());
        for password in ["first", "second"] {
            let tmp = Scratch::beside(&dir).unwrap();
            write_base_record(tmp.dir(), &serde_json::json!({ "password": password })).unwrap();
            let mode = std::fs::metadata(tmp.path().join("base.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            tmp.publish().unwrap();
            assert_eq!(read_base(&dir, "k").unwrap().unwrap().password, "first");
        }
        std::fs::write(dir.join("base.json"), "{}").unwrap();
        let err = format!("{:#}", read_base(&dir, "k").unwrap_err());
        assert!(err.contains("no password"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_reinstall_keys_the_install_and_its_base_anew() {
        let first = install_key("media", 40 << 30);
        let keys = |n| keys(&source(None, None), &first, n);
        let (install, base) = keys(0);
        assert_eq!(
            install, first,
            "a cache that never reinstalled keeps its keys"
        );
        let (install1, base1) = keys(1);
        let (install2, base2) = keys(2);
        assert!(install1 != install && install2 != install1);
        assert!(base1 != base && base2 != base1);

        let dir = std::env::temp_dir().join(format!("vk-winiso-reinstall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(reinstalls(&dir, &first).unwrap(), 0);
        count_reinstall(&dir, &first).unwrap();
        count_reinstall(&dir, &first).unwrap();
        assert_eq!(reinstalls(&dir, &first).unwrap(), 2);
        // The directory of the counts may be a link, but not a count.
        let counts = dir.join(REINSTALLS);
        std::fs::rename(&counts, dir.join("away")).unwrap();
        std::os::unix::fs::symlink(dir.join("away"), &counts).unwrap();
        assert_eq!(reinstalls(&dir, &first).unwrap(), 2);
        std::fs::rename(counts.join(&first), dir.join("count")).unwrap();
        std::os::unix::fs::symlink(dir.join("count"), counts.join(&first)).unwrap();
        assert!(reinstalls(&dir, &first).is_err() && count_reinstall(&dir, &first).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A base another host pushed is pulled, with the password of its own install, rather than
    /// installed; a `--reinstall` never pulls one.
    #[test]
    fn a_base_in_the_registry_is_pulled_unless_reinstalling() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-pull-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rg = local_registry(&dir);
        let source = Source {
            iso: Pinned {
                url: None,
                path: dir.join("absent.iso"),
                sha256: "11".repeat(32),
            },
            drivers: Pinned {
                url: None,
                path: dir.join("absent-drivers.iso"),
                sha256: "22".repeat(32),
            },
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        let size = 8 << 20;
        let cache = dir.join("winiso");
        let first = install_key(&source.media_key(), size);
        // What another host pushed, under the keys of its first install and first reinstall.
        let raw = dir.join("installed.raw");
        std::fs::write(&raw, vec![7u8; size as usize]).unwrap();
        for n in [0, 1] {
            let (_, key) = keys(&source, &first, n);
            let made = dir.join("other").join(&key);
            std::fs::create_dir_all(&made).unwrap();
            let disk = made.join(crate::bundle::cache::BUILT_DISK);
            crate::qcow2::create_overlay(&disk, &raw).unwrap();
            crate::bundle::cache::push(
                &rg,
                &key,
                &disk,
                &Default::default(),
                None,
                serde_json::json!({"password": format!("theirs-{n}")}),
            )
            .unwrap();
        }

        let from = MediaSource {
            dir: &cache,
            registry: Ok(&rg),
            approved: None,
            downloads: &OFFLINE,
        };
        let base = base(
            &source,
            size,
            1,
            "1G",
            &cache,
            from,
            false,
            Some(&rg),
            true,
            &crate::bundle::cache::Refs::default(),
        )
        .unwrap();
        assert_eq!(base.password, "theirs-0");
        assert_eq!(base.key, keys(&source, &first, 0).1);
        assert!(!base.disk.ends_with(crate::bundle::cache::BUILT_DISK));

        // Reinstalling installs, which here fails on the absent media, instead of pulling.
        let err = format!(
            "{:#}",
            super::base(
                &source,
                size,
                1,
                "1G",
                &cache,
                from,
                true,
                Some(&rg),
                true,
                &crate::bundle::cache::Refs::default()
            )
            .unwrap_err()
        );
        assert!(err.contains("vk registry put"), "{err}");
        assert!(
            !cache
                .join("settled")
                .join(keys(&source, &first, 1).1)
                .exists()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cached base is referenced with the install it stands on, before either is read.
    #[test]
    fn a_cached_base_references_its_install() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-refs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let source = Source {
            iso: Pinned {
                url: None,
                path: dir.join("absent.iso"),
                sha256: "11".repeat(32),
            },
            drivers: Pinned {
                url: None,
                path: dir.join("absent-drivers.iso"),
                sha256: "22".repeat(32),
            },
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        let size = 8 << 20;
        let cache = dir.join("winiso");
        let (install_key, key) = keys(&source, &source.install_key(size, "4G"), 0);
        let install = cache.join("install").join(&install_key);
        let settled = cache.join("settled").join(&key);
        for d in [&install, &settled] {
            std::fs::create_dir_all(d).unwrap();
        }
        let raw = install.join("disk.raw");
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        crate::qcow2::create_overlay(&install.join(crate::bundle::cache::BUILT_DISK), &raw)
            .unwrap();
        crate::qcow2::create_overlay(
            &settled.join(crate::bundle::cache::BUILT_DISK),
            &install.join(crate::bundle::cache::BUILT_DISK),
        )
        .unwrap();
        std::fs::write(settled.join("base.json"), r#"{"password": "p"}"#).unwrap();
        let refs = crate::bundle::cache::Refs::default();
        let from = MediaSource {
            dir: &cache,
            registry: Err(NO_REGISTRY),
            approved: None,
            downloads: &OFFLINE,
        };
        let base = base(
            &source, size, 1, "1G", &cache, from, false, None, true, &refs,
        )
        .unwrap();
        assert_eq!(base.password, "p");
        assert!(refs.holds(&settled) && refs.holds(&install));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An install whose disk is missing or malformed goes, for the next build to install again,
    /// unless a layer stands on it. One whose disk could not be read stays.
    #[test]
    fn an_install_without_a_usable_disk_is_discarded() {
        let tmp = crate::testtmp::Scratch::dir("winiso-broken-install");
        let absent = |n: &str| Pinned {
            url: None,
            path: tmp.join(n),
            sha256: "11".repeat(32),
        };
        let source = Source {
            iso: absent("ws.iso"),
            drivers: absent("virtio.iso"),
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        let cache = tmp.join("root/winiso");
        let from = MediaSource {
            dir: &cache,
            registry: Err(NO_REGISTRY),
            approved: None,
            downloads: &OFFLINE,
        };
        let key = "ab".repeat(32);
        let install = cache.join("install").join(&key);
        let disk = install.join(BUILT_DISK);
        let make = || {
            let refs = crate::bundle::cache::Refs::default();
            let made = make_base(&source, 1 << 20, 1, "1G", &cache, &key, &key, from, &refs);
            format!("{:#}", made.err().unwrap())
        };
        let malformed: [Option<&[u8]>; 3] = [None, Some(b"no qcow2"), Some(b"QFI\xfb")];
        for bytes in malformed {
            let layer = tmp.join("root/layers").join("cd".repeat(32));
            for dir in [&install, &layer] {
                std::fs::create_dir_all(dir).unwrap();
            }
            write_new(
                &vk_fs::Dir::open(&install).unwrap(),
                "installed",
                0o666,
                b"",
            )
            .unwrap();
            crate::qcow2::Qcow2Writer::create(&disk, 1 << 20, 0o644)
                .and_then(|disk| disk.finish())
                .unwrap();
            crate::qcow2::create_overlay(&layer.join(BUILT_DISK), &disk).unwrap();
            std::fs::remove_file(&disk).unwrap();
            if let Some(bytes) = bytes {
                std::fs::write(&disk, bytes).unwrap();
            }
            let err = make();
            assert!(err.contains("cannot be used"), "{err}");
            assert!(install.exists(), "a layer stands on it");
            std::fs::remove_dir_all(&layer).unwrap();
            make();
            assert!(!install.exists(), "{bytes:?}");
        }

        let failed = |errno| anyhow::Error::from(std::io::Error::from_raw_os_error(errno));
        for errno in [libc::EIO, libc::EMFILE, libc::EACCES, libc::ENOSPC] {
            assert!(!unusable(&failed(errno).context("reading a disk")));
        }
    }

    struct FailsToSettle {
        keeps: bool,
        installs: std::cell::Cell<u32>,
    }

    impl Installer for FailsToSettle {
        fn label(&self) -> &'static str {
            "test"
        }

        fn pins(&self) -> Vec<&Pinned> {
            Vec::new()
        }

        fn install_key(&self, _disk_size: u64, _mem: &str) -> String {
            "ab".repeat(32)
        }

        fn base_key(&self, _install: &str) -> String {
            "cd".repeat(32)
        }

        fn keeps_unsettled_install(&self) -> bool {
            self.keeps
        }

        fn install(
            &self,
            scratch: &Scratch,
            disk_size: u64,
            _cpus: u32,
            _mem: &str,
            _media: MediaSource<'_>,
            _refs: &crate::bundle::cache::Refs,
        ) -> Result<()> {
            self.installs.set(self.installs.get() + 1);
            let disk = scratch.path().join(BUILT_DISK);
            crate::qcow2::Qcow2Writer::create(&disk, disk_size, 0o644)?.finish()
        }

        fn settle(&self, _: &Scratch, _: &Path, _: u32, _: &str) -> Result<String> {
            bail!("the first boot failed")
        }

        fn record(&self, _password: &str) -> serde_json::Value {
            unreachable!("never settled")
        }
    }

    /// In this isolated cache, the second build reinstalls unless the installer opts
    /// to retry the same disk. Neither failed first boot publishes a base.
    #[test]
    fn an_install_whose_first_boot_failed_is_kept_on_request() {
        for (keeps, installs) in [(true, 1), (false, 2)] {
            let tmp = crate::testtmp::Scratch::dir(format!("winiso-unsettled-{keeps}"));
            let cache = tmp.join("root/winiso");
            let source = FailsToSettle {
                keeps,
                installs: Default::default(),
            };
            for _ in 0..2 {
                let from = MediaSource {
                    dir: &cache,
                    registry: Err(NO_REGISTRY),
                    approved: None,
                    downloads: &OFFLINE,
                };
                let refs = crate::bundle::cache::Refs::default();
                let err = base(
                    &source,
                    1 << 20,
                    1,
                    "1G",
                    &cache,
                    from,
                    false,
                    None,
                    true,
                    &refs,
                )
                .unwrap_err();
                assert!(
                    format!("{err:#}").contains("the first boot failed"),
                    "{err:#}"
                );
            }
            assert_eq!(source.installs.get(), installs, "keeps: {keeps}");
            let key = "ab".repeat(32);
            assert_eq!(cache.join("install").join(key).exists(), keeps);
            assert!(!cache.join("settled").join("cd".repeat(32)).exists());
        }
    }
}
