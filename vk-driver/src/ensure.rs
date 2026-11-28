//! `build:` unit ensure — bring a compose `build:` service's ext4 up to date before
//! boot. The image is content-addressed: its ext4 UUID is a fingerprint of the stage
//! it was built from (the chained content identity of the base digest, instructions,
//! copied files and source stages), so the staleness check is a UUID compare.
//!
//! The image is byte-clean (no agent, no config baked in — both arrive at boot) built
//! in-process from a Dockerfile stage of the merged plan, leaving the runtime config
//! next to the image as the builder's JSON sidecar so a fresh unit boots without
//! rebuilding. Pulled units (`image:`/`virtkit/`) resolve through the shared image
//! cache instead (see image.rs), so there is no pull path here.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

fn sha256_hex(data: impl AsRef<[u8]>) -> String {
    let d = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        write!(s, "{b:02x}").unwrap();
    }
    s
}

/// Content fingerprint as a canonical UUID: sha256 of the parts joined by '\n', the
/// first 16 bytes formatted 8-4-4-4-12. Called by the `vk fingerprint` subcommand
/// so build scripts can compute the same value without reimplementing the algorithm.
pub fn fingerprint(parts: &[&str]) -> String {
    let hex = sha256_hex(parts.join("\n"));
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Parse a UUID (32 hex digits, dashes optional) into 16 bytes.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// How unit images build in-process: the merged Dockerfiles and the builder
/// wiring, shared by every `build:` unit (each unit picks its target stage).
pub struct BuildRecipe {
    pub dockerfiles: Vec<PathBuf>,
    /// Build contexts, zipped positionally with `dockerfiles` (missing = the file's dir).
    pub contexts: Vec<PathBuf>,
    /// Named build contexts (`--build-context <name>=<dir>`, or a job's `buildcontext=`): extra
    /// directories a `COPY --from=<name>` or `RUN --mount=…,from=<name>` may read. Job-authored
    /// values must already be confined to the checkout by the caller, like
    /// `dockerfiles`/`contexts` are.
    pub build_contexts: Vec<(String, PathBuf)>,
    pub build_args: Vec<(String, String)>,
    pub kernel: Option<PathBuf>,
    pub agent: Option<PathBuf>,
    pub cache: crate::build::CacheDest,
    /// The local scope the build tier keeps this build under ([`build_tier_dir`]); `None` for
    /// the unscoped tier, which builds outside placed jobs share.
    pub local_scope: Option<String>,
    /// Egress policy for the build's RUN guests (`[egress.build]` and the job's own).
    /// `BuildNet::All` = unrestricted (the docker-build-like default when unconfigured).
    pub net: crate::build::BuildNet,
    /// Audit the build's RUN egress into the job trace (`[egress.build] audit` /
    /// `MICROVM_BUILD_EGRESS_AUDIT`).
    pub audit: bool,
    /// A placed job's egress record, which the build's denials and contacts go to.
    pub record: Option<crate::build::EgressRecord>,
    /// [`crate::build::Options::base_registry`].
    pub base_registry: Option<crate::config::Registry>,
    /// [`crate::build::Options::require_cached`]: restore from the instruction cache, or fail
    /// with its [`crate::build::NotCached`] before any instruction runs.
    pub require_cached: bool,
}

/// A unit image is fresh when its UUID is the expected fingerprint *and* its runtime
/// config sidecar is present (a boot needs both). The builder's export tail publishes the
/// two in an order that makes this check trustworthy: the stamped image is renamed into
/// place only after the previous sidecar is gone, and the new sidecar is written last.
pub(crate) fn unit_fresh(out: &Path, expected_uuid: &str) -> bool {
    crate::ext4::fs_uuid(out).as_deref() == Some(expected_uuid)
        && crate::build::config_sidecar(out).exists()
}

/// Ensure a `build:` unit's image: skip when the ext4's UUID already equals
/// `fingerprint(stage_key)` — the stage key is the chained content identity of
/// everything the stage is built from (base digest, instructions, copied files,
/// source stages), so a UUID match means byte-equivalent content. Otherwise build
/// the stage (the instruction cache makes that incremental); the build's export tail
/// stamps that UUID onto the image.
pub fn ensure_unit_build(
    recipe: &BuildRecipe,
    target: Option<&str>,
    stage_key: &str,
    out: &Path,
    progress_sink: Option<crate::build::ProgressSink>,
) -> Result<()> {
    let expected = fingerprint(&[stage_key]);
    if unit_fresh(out, &expected) {
        println!("virtkit: {} fresh", out.display());
        return Ok(());
    }
    crate::build::build(&crate::build::Options {
        dockerfiles: recipe.dockerfiles.clone(),
        target: target.map(String::from),
        stage_guests: Default::default(),
        contexts: recipe.contexts.clone(),
        build_contexts: recipe.build_contexts.clone(),
        out: Some(out.to_path_buf()),
        out_disk: None,
        print_plan: false,
        kernel: recipe.kernel.clone(),
        agent: recipe.agent.clone(),
        cache: recipe.cache.clone(),
        build_cache: crate::build::BuildCache::default(),
        // A `build:` unit's image lands in the shared, content-addressed, cross-restart
        // build tier `vk build`'s own journal-by-default exists for — match that default
        // here rather than leave this one path silently exempt. Every current boot of it
        // goes through a throwaway CoW overlay (never a raw read-write attach), so this is
        // precautionary consistency with the CLI default, not a fix for an unclean-shutdown
        // failure mode actually reachable on this specific path today.
        journal: true,
        out_format: crate::build::ImageFormat::Qcow2,
        tmp_tmpfs: false,
        build_args: recipe.build_args.clone(),
        // Build-phase egress: the CI job's effective `[egress.build]` policy (unrestricted
        // by default, like `docker build`, when unconfigured) + its build-audit flag.
        net: recipe.net.clone(),
        audit: recipe.audit,
        record: recipe.record.clone(),
        base_registry: recipe.base_registry.clone(),
        require_cached: recipe.require_cached,
        build_jobs: None,
        debug: false,
        progress_sink,
    })?;
    Ok(())
}

/// Build-tier qcow2 image holding the unit's ext4, beside its `.json` config sidecar.
/// Idle GC also recognizes legacy `runner.ext4` entries.
pub const UNIT_IMAGE: &str = "runner.qcow2";

/// The build-tier directory for a `build:` stage: `<state_dir>/build/<uuid>/`, named by the
/// stage's content fingerprint (the same value stamped into the ext4), so an identical stage —
/// same base, instructions, copied files — maps to the same dir and is built once. It slots
/// into the generic idle-eviction GC (`image::gc_idle`/`base_dirs`) like the pulled
/// `registry/`/`docker/` tiers.
///
/// A placed job's builds go under their local `scope`: the entry is then named for the scope
/// and the stage key together, so a job of another scope never finds it, while the image's
/// stamped UUID stays the stage's own fingerprint. The entries share the one `build/` level,
/// so the idle GC, the use locks and the staging sweep treat them alike.
pub fn build_tier_dir(state_dir: &Path, scope: Option<&str>, stage_key: &str) -> PathBuf {
    let name = match scope {
        None => fingerprint(&[stage_key]),
        Some(scope) => fingerprint(&[&format!("scope:{scope}"), stage_key]),
    };
    state_dir.join("build").join(name)
}

/// A held reference on `dir` iff it is already fresh, `None` when it must be (re)built.
///
/// Check, acquire, re-check. The idle GC only backs off a base once something holds its
/// `.inuse`, so the reference has to be taken before the answer is trusted — a peek that
/// found the dir fresh says nothing about the moment the caller actually uses it. The
/// re-check is what separates a reference worth having from one taken on a dir the GC
/// removed, or a concurrent builder replaced, while this was blocked on the lock.
fn reference_if_fresh(
    state_dir: &Path,
    dir: &Path,
    expected: &str,
) -> Result<Option<crate::cachelock::Guard>> {
    let out = dir.join(UNIT_IMAGE);
    if !unit_fresh(&out, expected) {
        return Ok(None);
    }
    let guard = match crate::image::acquire_use_lock_for(state_dir, &out) {
        Ok(Some(guard)) => guard,
        // Unreachable: a build-tier dir is always `<state_dir>/build/…`, a managed tier. Were
        // it not, the re-check below would answer `None` too, so every call would rebuild.
        Ok(None) => return Ok(None),
        // The GC removed the dir between the peek and the open, so there is nothing left to
        // put a sidecar in: that is "not fresh", not a failure.
        Err(e) if crate::cachelock::is_not_found(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    if unit_fresh(&out, expected) {
        Ok(Some(guard))
    } else {
        // The GC won the race between our first check and taking the lock (or a concurrent
        // builder is mid-promotion): the guard is worthless, fall back to rebuilding.
        Ok(None)
    }
}

/// Materialize a `build:` stage under the recipe's local scope. Return its cache dir
/// ([`UNIT_IMAGE`] and its config sidecar) and a held reference. On a fingerprint miss,
/// it builds under a pull lock into a tmp sibling, stamps the UUID, and
/// promotes atomically — so a killed build never leaves a half-image a freshness check would
/// trust, and concurrent identical builds serialize (the loser then finds it fresh). Runs idle
/// GC on the tier. `label` names the stage (its compose service / git-defined image name) in
/// the concurrent-build wait message. `sink` streams build progress when set.
///
/// The caller MUST hold the returned guard for as long as it depends on the dir — the idle GC
/// removes a build-tier entry the instant nobody holds its `.inuse`, regardless of how recently
/// `unit_fresh` last found it good. This very function sweeps the tier after every build, so a
/// caller that resolves one stage and builds the next has already given the sweep that can
/// evict the first a chance to run.
pub fn ensure_build_tier(
    state_dir: &Path,
    idle: Duration,
    recipe: &BuildRecipe,
    target: Option<&str>,
    stage_key: &str,
    label: &str,
    sink: Option<crate::build::ProgressSink>,
) -> Result<(PathBuf, crate::cachelock::Guard)> {
    let dir = build_tier_dir(state_dir, recipe.local_scope.as_deref(), stage_key);
    let expected = fingerprint(&[stage_key]);
    if let Some(guard) = reference_if_fresh(state_dir, &dir, &expected)? {
        return Ok((dir, guard));
    }
    // `label` (the service / git-defined image name) names the stage in the concurrent-build
    // wait message; the fingerprint is the cache identity.
    let mut lock = crate::image::acquire_pull_lock(&dir, "build", label, &expected)?;
    // Re-check under the lock: a concurrent build of the same stage may have just promoted it.
    if let Some(guard) = reference_if_fresh(state_dir, &dir, &expected)? {
        return Ok((dir, guard));
    }
    lock.report(vk_hub_proto::dispatch::Activity::Building {
        image: label.to_string(),
    });
    // Reclaim scratch orphaned by earlier failed/killed builds of *other* stages before
    // asking for more space ourselves — otherwise a tier stuck failing (e.g. ENOSPC) never
    // gets a chance to recover, since the success path below is never reached.
    crate::image::sweep_orphaned_build_tmp(
        &state_dir.join("build"),
        crate::image::Leftovers::Quiet,
    );
    let tmp = dir.with_extension("tmp");
    // Wipe `tmp` the instant the build below fails (or panics) — don't leave that for a
    // later sweep to notice. `ensure_unit_build`'s `?` runs this on the way out.
    let cleanup = crate::image::TmpGuard::create(&tmp)?;
    // ensure_unit_build writes the qcow2 + config sidecar and stamps the UUID at the out path.
    ensure_unit_build(recipe, target, stage_key, &tmp.join(UNIT_IMAGE), sink)?;
    // Built successfully: the rename below takes ownership of `tmp`, under its claim.
    let _claim = cleanup.keep();
    // The one removal that ignores references — but by construction nobody holds one: a
    // holder found the entry fresh, and so would the two `reference_if_fresh` checks above,
    // which would have returned long before here.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(&tmp, &dir)
        .with_context(|| format!("promoting {} to {}", tmp.display(), dir.display()))?;
    // Take the reference right away, still under the pull lock (still `lock`-held) and with
    // no `.used` marker yet on the freshly promoted dir — so there is no instant, before this
    // returns, in which the idle GC could see the promoted dir as a reclaimable, unreferenced
    // entry.
    let guard = crate::image::acquire_use_lock_for(state_dir, &dir.join(UNIT_IMAGE))?
        .context("internal invariant: the build tier is one of the managed cache tiers")?;
    let build_root = state_dir.join("build");
    crate::image::gc_idle(&build_root, idle);
    crate::image::sweep_orphaned_build_tmp(&build_root, crate::image::Leftovers::Quiet);
    Ok((dir, guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ext4::fs_uuid` reports a UUID in this canonical form (its own test pins that), and
    /// `unit_fresh` compares it with a fingerprint by parsing it back.
    #[test]
    fn parse_uuid_reads_the_form_ext4_fs_uuid_reports() {
        let uuid = [
            0x03, 0x56, 0xa1, 0xda, 0xfc, 0x66, 0xc4, 0x87, 0x3b, 0x3a, 0xdc, 0x29, 0xd7, 0x60,
            0xf2, 0x03,
        ];
        assert_eq!(
            parse_uuid("0356a1da-fc66-c487-3b3a-dc29d760f203"),
            Some(uuid)
        );
    }

    /// A scoped entry is apart from the unscoped one and from another scope's, for the same
    /// stage; the image it holds is still stamped with the stage's own fingerprint.
    #[test]
    fn a_scope_keeps_its_own_build_tier_entries() {
        let state = Path::new("/state");
        let shared = build_tier_dir(state, None, "k");
        let a = build_tier_dir(state, Some("a"), "k");
        assert_eq!(shared, state.join("build").join(fingerprint(&["k"])));
        assert_ne!(a, shared);
        assert_ne!(a, build_tier_dir(state, Some("b"), "k"));
        assert_ne!(a, build_tier_dir(state, Some("a"), "k2"));
        assert_eq!(a, build_tier_dir(state, Some("a"), "k"));
        assert_eq!(a.parent(), shared.parent());
    }

    #[test]
    fn fingerprint_parses_back_into_uuid_bytes() {
        let fp = fingerprint(&["stage-key"]);
        let bytes = parse_uuid(&fp).expect("fingerprint is canonical");
        // round-trips through the dash format
        assert_eq!(parse_uuid(&fp.replace('-', "")), Some(bytes));
        assert_eq!(parse_uuid("not-a-uuid"), None);
    }

    #[test]
    fn unit_build_skips_when_uuid_and_sidecar_match() {
        let tmp = std::env::temp_dir().join(format!("vk-ensure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let tree = tmp.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("f"), "x").unwrap();
        let out = tmp.join("svc.ext4");
        crate::ext4::build_from_dir(&tree, &out).unwrap();

        // a recipe whose Dockerfile does not exist: any attempt to build errors,
        // so an Ok() proves the freshness check short-circuited.
        let recipe = BuildRecipe {
            dockerfiles: vec![tmp.join("no-such-Dockerfile")],
            contexts: vec![],
            build_contexts: Vec::new(),
            build_args: vec![],
            kernel: None,
            agent: None,
            cache: crate::build::CacheDest::Configured(crate::build::CacheOpts {
                registry: Some("none".into()),
                insecure: false,
                auth: Default::default(),
            }),
            local_scope: None,
            net: crate::build::BuildNet::All,
            audit: false,
            record: None,
            base_registry: None,
            require_cached: false,
        };
        let key = "deadbeef";
        let expected = fingerprint(&[key]);
        crate::ext4::set_uuid(&out, &parse_uuid(&expected).unwrap()).unwrap();

        // UUID matches but the sidecar is missing -> stale (a boot needs the config).
        assert!(ensure_unit_build(&recipe, Some("svc"), key, &out, None).is_err());
        std::fs::write(crate::build::config_sidecar(&out), "{}").unwrap();
        // UUID + sidecar -> fresh, no build attempted.
        ensure_unit_build(&recipe, Some("svc"), key, &out, None).unwrap();
        // a different stage key -> stale again.
        assert!(ensure_unit_build(&recipe, Some("svc"), "other", &out, None).is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A missing config sidecar invalidates an otherwise fresh image. With an empty
    /// instruction cache, a cache-only build must fail before running any instruction.
    #[test]
    fn a_cached_unit_build_refuses_what_the_cache_lacks() {
        let tmp = std::env::temp_dir().join(format!("vk-ensure-cached-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ctx = tmp.join("ctx");
        std::fs::create_dir_all(&ctx).unwrap();
        std::fs::write(ctx.join("f"), "x").unwrap();
        std::fs::write(ctx.join("Dockerfile"), "FROM scratch\nCOPY f /f\n").unwrap();
        for asset in ["kernel", "agent"] {
            std::fs::write(tmp.join(asset), "").unwrap();
        }
        let recipe = BuildRecipe {
            dockerfiles: vec![ctx.join("Dockerfile")],
            contexts: vec![ctx.clone()],
            build_contexts: Vec::new(),
            build_args: vec![],
            kernel: Some(tmp.join("kernel")),
            agent: Some(tmp.join("agent")),
            cache: crate::build::CacheDest::Configured(crate::build::CacheOpts {
                registry: Some(tmp.join("cache").display().to_string()),
                insecure: false,
                auth: Default::default(),
            }),
            local_scope: None,
            net: crate::build::BuildNet::All,
            audit: false,
            record: None,
            base_registry: None,
            require_cached: true,
        };
        let key = "deadbeef";
        let out = tmp.join("out").join(UNIT_IMAGE);
        std::fs::create_dir_all(out.parent().unwrap()).unwrap();
        crate::ext4::build_from_dir(&ctx, &out).unwrap();
        crate::ext4::set_uuid(&out, &parse_uuid(&fingerprint(&[key])).unwrap()).unwrap();
        let err = ensure_unit_build(&recipe, None, key, &out, None).unwrap_err();
        assert!(crate::build::not_cached(&err), "{err:#}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // Regression test: before `TmpGuard`, a build failure left its `<fingerprint>.tmp`
    // scratch on disk forever (nothing but a later rebuild of that exact key, or a manual
    // `vk gc`, would ever touch it — see `image::sweep_orphaned_build_tmp`).
    #[test]
    fn ensure_build_tier_wipes_its_tmp_scratch_when_the_build_fails() {
        let state_dir =
            std::env::temp_dir().join(format!("vk-ensure-tier-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state_dir);
        // a recipe whose Dockerfile does not exist: the build always fails.
        let recipe = BuildRecipe {
            dockerfiles: vec![state_dir.join("no-such-Dockerfile")],
            contexts: vec![],
            build_contexts: Vec::new(),
            build_args: vec![],
            kernel: None,
            agent: None,
            cache: crate::build::CacheDest::Configured(crate::build::CacheOpts {
                registry: Some("none".into()),
                insecure: false,
                auth: Default::default(),
            }),
            local_scope: None,
            net: crate::build::BuildNet::All,
            audit: false,
            record: None,
            base_registry: None,
            require_cached: false,
        };
        let key = "will-fail";
        let result = ensure_build_tier(
            &state_dir,
            Duration::from_secs(3600),
            &recipe,
            Some("svc"),
            key,
            "svc",
            None,
        );
        assert!(
            result.is_err(),
            "test setup: the build must fail (missing Dockerfile)"
        );
        let tmp = build_tier_dir(&state_dir, None, key).with_extension("tmp");
        assert!(
            !tmp.exists(),
            "a failed build must not leave its .tmp scratch behind"
        );
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    // Regression test: `ensure_build_tier`'s fast (already-fresh) path used to return a bare
    // path with only a point-in-time `.used` stamp — no reference the idle GC had to respect —
    // so a `vk gc` racing a caller that resolved the dir and kept it around a while (rather
    // than booting it immediately) could remove the dir out from under that later use.
    #[test]
    fn ensure_build_tier_fast_path_holds_a_guard_the_idle_gc_must_respect() {
        let state_dir =
            std::env::temp_dir().join(format!("vk-ensure-tier-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state_dir);
        let key = "already-fresh";
        let dir = build_tier_dir(&state_dir, None, key);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join(UNIT_IMAGE);
        let tree = state_dir.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        crate::ext4::build_from_dir(&tree, &out).unwrap();
        let expected = fingerprint(&[key]);
        crate::ext4::set_uuid(&out, &parse_uuid(&expected).unwrap()).unwrap();
        std::fs::write(crate::build::config_sidecar(&out), "{}").unwrap();

        // A recipe whose Dockerfile does not exist: any attempt to actually build errors, so
        // returning `Ok` here is only possible via the already-fresh fast path.
        let recipe = BuildRecipe {
            dockerfiles: vec![state_dir.join("no-such-Dockerfile")],
            contexts: vec![],
            build_contexts: Vec::new(),
            build_args: vec![],
            kernel: None,
            agent: None,
            cache: crate::build::CacheDest::Configured(crate::build::CacheOpts {
                registry: Some("none".into()),
                insecure: false,
                auth: Default::default(),
            }),
            local_scope: None,
            net: crate::build::BuildNet::All,
            audit: false,
            record: None,
            base_registry: None,
            require_cached: false,
        };
        let (got_dir, guard) = ensure_build_tier(
            &state_dir,
            Duration::from_secs(3600),
            &recipe,
            Some("svc"),
            key,
            "svc",
            None,
        )
        .unwrap();
        assert_eq!(got_dir, dir);

        let build_root = state_dir.join("build");
        // A zero idle window would otherwise reclaim any base nothing holds a reference on.
        crate::image::gc_idle(&build_root, Duration::ZERO);
        assert!(
            dir.exists(),
            "a base the caller holds a guard on must never be evicted"
        );

        drop(guard);
        crate::image::gc_idle(&build_root, Duration::ZERO);
        assert!(
            !dir.exists(),
            "the base must become reclaimable once the guard is released"
        );

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    // `reference_if_fresh`'s three deterministic answers. The fourth — acquired, then the
    // re-check fails because the GC or a concurrent promotion landed in between — needs two
    // processes racing on the same entry and is covered by the guard test above instead.
    #[test]
    fn reference_if_fresh_answers_none_for_a_missing_or_stale_dir() {
        let state_dir = std::env::temp_dir().join(format!("vk-ensure-ref-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state_dir);
        let key = "reference-if-fresh";
        let expected = fingerprint(&[key]);
        let dir = build_tier_dir(&state_dir, None, key);

        // Nothing on disk at all: not fresh, and no error for the absent sidecar.
        assert!(
            reference_if_fresh(&state_dir, &dir, &expected)
                .unwrap()
                .is_none()
        );

        // Present but stamped with another stage's fingerprint: still not fresh.
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join(UNIT_IMAGE);
        let tree = state_dir.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        crate::ext4::build_from_dir(&tree, &out).unwrap();
        crate::ext4::set_uuid(&out, &parse_uuid(&fingerprint(&["other"])).unwrap()).unwrap();
        std::fs::write(crate::build::config_sidecar(&out), "{}").unwrap();
        assert!(
            reference_if_fresh(&state_dir, &dir, &expected)
                .unwrap()
                .is_none()
        );

        // Right fingerprint: a reference the idle GC has to respect.
        crate::ext4::set_uuid(&out, &parse_uuid(&expected).unwrap()).unwrap();
        let guard = reference_if_fresh(&state_dir, &dir, &expected)
            .unwrap()
            .expect("a fresh dir hands back a reference");
        crate::image::gc_idle(&state_dir.join("build"), Duration::ZERO);
        assert!(dir.exists(), "a referenced base must not be evicted");
        drop(guard);

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn fingerprint_is_a_canonical_uuid_and_stable() {
        let fp = fingerprint(&["myservice:tag", "abc123"]);
        // 8-4-4-4-12 lowercase hex
        let parts: Vec<&str> = fp.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(fp.chars().all(|c| c == '-' || c.is_ascii_hexdigit()));
        // deterministic + order-sensitive
        assert_eq!(fp, fingerprint(&["myservice:tag", "abc123"]));
        assert_ne!(fp, fingerprint(&["abc123", "myservice:tag"]));
    }
}
