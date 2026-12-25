//! Sessions in a running environment (`exec`, `shell`, `ssh`), plus `after_boot` and `stop`.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use vk_core::exec::client::Stdin;

use crate::dev::plan::{Plan, Source};

use super::boot::{alias, drop_booted_note, take_transition};
use super::hooks::run_start_hooks;
use super::identity::{
    NotReady, Readier, VmTie, booted_identity_of, claimed_for_me, drop_own_not_ready,
    generation_of, mark_own_not_ready, own_version, read_identity, root_identity, with_compose_of,
    write_identity,
};
use super::{Identity, Transition};

/// This plan's VM, if it is up.
pub fn running_vm(plan: &Plan) -> Option<crate::vms::VmEntry> {
    vm_at(&plan.state_dir)
}

/// Everything that happens once the guest is up: the session environment, the endpoints,
/// `hooks.create` and `hooks.start`, and recording what was booted. Runs in the parent (see
/// the module docs).
///
/// The identity file is written *last*, once every readiness step has succeeded — the
/// session environment, the endpoints and `hooks.create`/`hooks.start`. It is what a joining
/// `vk dev up` waits for and what the next one compares against, so an environment whose
/// start hook failed must not carry one: it is up, but it is not ready, and the next `up`
/// drives the whole sequence again rather than reporting a match.
pub async fn after_boot(plan: &Plan) -> Result<()> {
    let transition = take_transition(plan, std::process::id())
        .await
        .unwrap_or(Transition::Reused);
    // A marker a claim left naming this process is this parent's to ready even without the
    // child's note, which is best effort: joiners wait on this parent for as long as it lives.
    let booted = transition == Transition::Booted
        || claimed_for_me(plan, running_vm(plan).map(|vm| VmTie::of(&vm))).is_some();
    // Say who readies the VM before anything else takes time, so a joiner that finds this
    // parent gone takes the environment over rather than waiting out `READY_WAIT`.
    // Keep the handoff until the marker or identity is written so a joiner can recover if
    // this parent exits first.
    let readying = if booted {
        let (readying, marked) = begin_readying(plan)?;
        if marked {
            drop_booted_note(plan, std::process::id());
        }
        Some(readying)
    } else {
        None
    };
    // Whichever this is, the session environment is the config's rather than the boot's:
    // it is what the *next* session should see.
    sync_session_env(plan).await;
    let Some(readying) = readying else {
        // Attaching to what is running, which may not be what the config now says: the
        // recorded identity stays the running environment's own, and the hooks that belong
        // to a start do not run, and the session change applied above is not recorded, so
        // `vk dev status` keeps reporting it as drift until a restart records the new
        // identity. Endpoints are the exception: `plan --diff` calls an endpoint edit
        // host-side, applied without a restart, which holds only if the relays that no
        // longer match go first. So is an edit to the egress allowlist, which the running
        // switch picks up from its file.
        reconcile_publishers(plan);
        sync_egress(plan, read_identity(plan).as_ref().map(|i| &i.manifest))?;
        return publish_endpoints(plan).await;
    };
    if readying.claimed {
        // As on reuse, remove relays the failed parent started that no longer match: the
        // claim permits endpoint edits (see `left_behind`).
        reconcile_publishers(plan);
    }
    let readied = ready_or_mark(plan, &readying, || {
        running_vm(plan).map(|vm| VmTie::of(&vm))
    })
    .await;
    if readied.is_ok() {
        drop_booted_note(plan, std::process::id());
    }
    readied
}

/// What this parent readies: the VM, the identity it would record, and whether a joiner's
/// claim handed it over.
struct Readying {
    booted: Option<VmTie>,
    digest: String,
    manifest: serde_json::Value,
    /// what the identity records as the boot time, for the age in `vk dev list`: a
    /// takeover's is the one its marker carried over, a fresh boot's when its readying began
    booted_secs: u64,
    /// what the identity records as its creator: this vk for a fresh boot, a takeover's the
    /// one its marker carried over
    created_by: String,
    claimed: bool,
}

/// Start readying the VM now up: take over what a claim by this invocation's child left for
/// it, and write the marker naming this parent as the readier, in one step under the marker's
/// lock. A parent procfs cannot name writes none, so joiners wait out `READY_WAIT` rather
/// than take over a readying still under way. The flag reports whether the marker was written.
fn begin_readying(plan: &Plan) -> Result<(Readying, bool)> {
    let booted = running_vm(plan).map(|vm| VmTie::of(&vm));
    let super::identity::Config {
        digest, manifest, ..
    } = booted_identity_of(plan)?;
    let mut readying = Readying {
        booted,
        booted_secs: crate::vms::unix_now(),
        created_by: own_version(),
        claimed: false,
        digest,
        manifest,
    };
    let marked = mark_own_not_ready(plan, |own| {
        let vm = booted?;
        if let Some(claimed) = own.filter(|l| l.vm == vm) {
            readying.booted_secs = claimed.booted_secs;
            readying.created_by = claimed.created_by.clone();
            readying.claimed = true;
            // The boot is the claimed one: record the compose file it read, or that its
            // marker does not say, rather than this parent's snapshot. Only serializing a
            // `Value` can fail here, which it does not; were it to, the snapshot read above,
            // which that boot's `vk run` left in the same state dir, stands.
            if let Ok((digest, manifest)) =
                with_compose_of(readying.manifest.clone(), &claimed.manifest)
            {
                readying.digest = digest;
                readying.manifest = manifest;
            }
        }
        Some(NotReady {
            vm,
            digest: readying.digest.clone(),
            manifest: readying.manifest.clone(),
            booted_secs: readying.booted_secs,
            created_by: readying.created_by.clone(),
            readier: Some(Readier::of(std::process::id())?),
            why: String::new(),
        })
    });
    Ok((readying, marked))
}

/// Run [`ready_booted`], then drop this parent's marker; on failure, rewrite it naming
/// nobody — only if `running()`, checked after failure, still matches the VM this parent
/// readies. A replacement VM belongs to its own parent; with none, the marker is dropped.
async fn ready_or_mark(
    plan: &Plan,
    readying: &Readying,
    running: impl FnOnce() -> Option<VmTie>,
) -> Result<()> {
    let readied = ready_booted(plan, readying).await;
    let Err(e) = &readied else {
        drop_own_not_ready(plan);
        return readied;
    };
    let mut gone = false;
    // Up but not ready, and this process, the one that would have finished it, is about to
    // exit: say so, for the next `vk dev` to take over at once. Checked under the marker's
    // lock, so what a replacement VM's parent writes meanwhile is not overwritten.
    mark_own_not_ready(plan, |_| {
        let vm = readying.booted.filter(|vm| running() == Some(*vm));
        gone = vm.is_none();
        Some(NotReady {
            vm: vm?,
            digest: readying.digest.clone(),
            manifest: readying.manifest.clone(),
            booted_secs: readying.booted_secs,
            created_by: readying.created_by.clone(),
            readier: None,
            why: format!("{e:#}"),
        })
    });
    if gone {
        // The VM went while it was being readied: the marker describes nothing now up.
        drop_own_not_ready(plan);
    }
    readied
}

/// The readying steps of a fresh boot — the endpoints, `hooks.create`, `hooks.start` and
/// the identity recorded last — for what `readying` describes. A claimed readying records
/// that the VM's own boot did not ready it ([`Identity::readied_by_its_boot`]).
async fn ready_booted(plan: &Plan, readying: &Readying) -> Result<()> {
    let Readying {
        digest,
        manifest,
        booted_secs,
        created_by,
        claimed,
        ..
    } = readying;
    let by_its_boot = !claimed;
    // What was actually booted, read off the registry entry the boot filed. `None` where
    // there is no entry to read it from, which leaves the creation hook unstamped rather
    // than stamped with something that describes nothing.
    let generation = running_vm(plan).map(|vm| generation_of(plan, &root_identity(plan, &vm)));
    if !by_its_boot {
        // A take-over readies a VM its failed parent booted, whose switch follows the lists
        // that parent's config wrote. The claim admits only drift attaching applies, so
        // `egress.mode` is as booted and `manifest` says whether a switch follows a file.
        sync_egress(plan, Some(manifest))?;
    }
    publish_endpoints(plan).await?;
    run_start_hooks(plan, generation.as_deref()).await?;
    // What `vk dev reset` would remove, recorded so it can do so by name later without the
    // workspace's config. If inventory fails, leave it unrecorded; the boot is otherwise ready.
    let storage_backings = super::storage::inventory(plan, false)
        .map(|items| items.into_iter().map(|i| i.backing).collect())
        .ok();
    write_identity(
        plan,
        &Identity {
            digest: digest.clone(),
            booted_secs: *booted_secs,
            created_by: created_by.clone(),
            generation: generation.unwrap_or_default(),
            manifest: manifest.clone(),
            storage_backings,
            readied_by_its_boot: by_its_boot,
        },
    )?;
    name_environment(plan);
    Ok(())
}

/// Claim a stable name after recording the environment's identity. Only direct children
/// of the dev base are discoverable by name. If the claim fails, the directory name
/// remains usable, and a later start or `vk stop --tidy` retries the claim.
fn name_environment(plan: &Plan) {
    let named = crate::dev::plan::dev_state_base().and_then(|base| {
        let parent = plan.state_dir.parent().map(crate::vms::canonical);
        if parent != Some(crate::vms::canonical(&base)) {
            return Ok(());
        }
        let name = crate::dev::list::default_name(&plan.workspace, &plan.environment);
        crate::names::Index::open()?.claim(&plan.state_dir, &name)?;
        Ok(())
    });
    if let Err(e) = named {
        eprintln!(
            "vk: warning: naming the {} environment: {e:#}",
            plan.environment
        );
    }
}

/// Serialize `exec-env` for the guest's SSH server as one `NAME=value` per line. Skip names
/// or values containing newlines and return their names so the caller can report variables
/// that would otherwise silently disappear from SSH sessions.
fn session_env_text(env: &[crate::dev::plan::EnvVar]) -> (String, Vec<String>) {
    let mut text = String::new();
    let mut skipped = Vec::new();
    for e in env {
        if e.name.contains('\n') || e.value.contains('\n') {
            skipped.push(e.name.replace('\n', "\\n"));
            continue;
        }
        text.push_str(&format!("{}={}\n", e.name, e.value));
    }
    (text, skipped)
}

/// Put the plan's `exec-env` where the guest's SSH server reads every session's environment
/// from ([`vk_core::runcfg::SESSION_ENV_PATH`]), so Remote-SSH's server and its terminals
/// see what `vk dev exec` and `vk dev shell` do. Written as root through the exec channel,
/// the text travelling in the command's own environment rather than on its argv, and
/// replaced atomically; an empty `exec-env` clears what an earlier config left. Best
/// effort: an environment whose image has no `sh` still comes up, with a note.
///
/// The text rides in one `VK_SESSION_ENV=` string through an `execve`, so the whole
/// `exec-env` is bounded by the kernel's `MAX_ARG_STRLEN` (128 KiB); past that the exec
/// fails with a bare `E2BIG`, reported here as the delivery failing.
async fn sync_session_env(plan: &Plan) {
    if plan.require_resolved().is_err() {
        return;
    }
    let path = vk_core::runcfg::SESSION_ENV_PATH;
    let (text, skipped) = session_env_text(&plan.exec_env);
    if !skipped.is_empty() {
        eprintln!(
            "virtkit: exec-env {} not delivered to SSH sessions: a name or value containing a \
             newline cannot be written to {path}",
            skipped.join(", ")
        );
    }
    // `$$`-keyed tmp: two attaches racing to sync must not write the same scratch file and
    // publish a half-written interleaving of each other's text. The rename stays atomic.
    let script = "umask 077 && t=\"$1.$$.tmp\" && printf %s \"$VK_SESSION_ENV\" >\"$t\" && mv -f \"$t\" \"$1\"";
    let run = async {
        let entry = crate::vms::resolve_one(Some(&plan.state_dir))?;
        let addr: vk_core::addr::SocketAddr = entry.exec_addr.parse()?;
        let result = crate::exec::run(
            addr,
            false,
            false,
            vec![format!("VK_SESSION_ENV={text}")],
            None,
            false,
            // The session-env file is root-owned, whatever the image's USER.
            Some(crate::guestexec::GUEST_ROOT.into()),
            "sh".into(),
            vec!["-c".into(), script.into(), "sh".into(), path.into()],
            Stdin::Closed,
        )
        .await?;
        if result.code != Some(0) {
            bail!("sh exited with {:?}", result.code.or(result.signal));
        }
        anyhow::Ok(())
    };
    if let Err(e) = run.await {
        eprintln!("virtkit: exec-env not delivered to SSH sessions ({path}): {e:#}");
    }
}

/// Stop the publishers an attach can no longer stand behind: one whose endpoint has gone
/// from the config, and one whose listen address or target has moved. `publish::ensure`
/// refuses to replace a same-named publisher that runs a different spec, so without this an
/// endpoint edit — which `vk dev plan --diff` calls host-side, applied by the next `up`
/// without a restart — would fail on a required endpoint and be ignored on an optional one.
///
/// Best effort: a registry that cannot be read leaves the relays alone, and `ensure` then
/// reports whatever it runs into.
fn reconcile_publishers(plan: &Plan) {
    let live = crate::publish::live(&plan.state_dir).unwrap_or_default();
    if live.is_empty() {
        return;
    }
    // The remembered allocation, never a fresh one: an `auto` endpoint that has no address
    // yet has nothing running for it either.
    let alloc = crate::dev::endpoints::load(plan).unwrap_or_else(|e| {
        eprintln!("virtkit: the endpoints' relays were left alone: {e:#}");
        None
    });
    for (entry, _) in live {
        let ep = plan.endpoints.iter().find(|e| e.name == entry.name);
        // The endpoint's listen address in the normalized spelling `publish` recorded, so the
        // comparison is like for like rather than raw string against normalized. `None` for
        // an `auto` endpoint that has no address yet — nothing to compare.
        let wanted = ep.and_then(|ep| {
            crate::dev::endpoints::address_of(alloc.as_ref(), ep)
                .map(|a| crate::dev::endpoints::listen_on(ep, &a))
                .and_then(|l| l.parse::<vk_core::addr::SocketAddr>().ok())
                .map(|l| l.to_string())
        });
        let Some(reason) = stale_reason(&entry, ep, wanted.as_deref()) else {
            continue;
        };
        eprintln!(
            "virtkit: endpoint {}: {reason} — stopping its relay",
            entry.name
        );
        if let Err(e) =
            crate::publish::stop(&plan.state_dir, Some(&entry.name), Duration::from_secs(5))
        {
            eprintln!("virtkit: endpoint {}: {e:#}", entry.name);
        }
    }
}

/// Report a removed endpoint or changed target or listen address; return `None` for a match.
/// `wanted_listen` uses `publish`'s normalized spelling. For an unallocated `auto` endpoint
/// it is `None`, so only the target is compared.
///
/// Match records to endpoints by name, not by `service`: the record's `service` is the
/// `--via` dialer, which dev endpoints never set because the primary dials all endpoints,
/// including service endpoints. Comparing it to the endpoint's owner would stop every
/// service relay on every reattach.
fn stale_reason(
    entry: &crate::publish::Entry,
    ep: Option<&crate::dev::plan::EndpointPlan>,
    wanted_listen: Option<&str>,
) -> Option<&'static str> {
    match ep {
        None => Some("it is no longer in the config"),
        Some(ep) if entry.to != ep.to => Some("what it forwards to has changed"),
        Some(_) => match wanted_listen {
            Some(w) if w != entry.listen => Some("where it listens has changed"),
            _ => None,
        },
    }
}

/// Apply the config's allowlist to the running switch by rewriting the file it follows
/// ([`crate::dev::plan::EGRESS_FILE`]); it takes effect within a second.
///
/// Update only when both the recorded boot manifest (`booted`) and the config are
/// restricted. The manifest determines whether the switch follows a file, regardless of
/// what the state directory contains. Changing the mode requires a restart, as
/// `plan --diff` reports; until then, the switch keeps its current mode and lists.
/// Recreate a missing file: the switch retains its last lists while it is absent and
/// reloads it when it returns. The file always defines a restricted policy, so writing it
/// applies the config's allowlist without lifting the restriction.
fn sync_egress(plan: &Plan, booted: Option<&serde_json::Value>) -> Result<()> {
    let Some(egress) = &plan.egress else {
        return Ok(());
    };
    if !booted.is_some_and(|m| m["egress"]["mode"] == "restricted") {
        return Ok(());
    }
    let path = plan.state_dir.join(crate::dev::plan::EGRESS_FILE);
    let want = crate::switch::EgressFile {
        allow_ip: egress.allow_ip.clone(),
        allow_name: egress.allow_name.clone(),
    };
    let text = match std::fs::read(&path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    // A file that does not parse is one the switch refused and ignores, so the error is
    // dropped and the file replaced like any other that differs.
    if let Some(text) = text
        && let Ok(held) = serde_json::from_slice::<crate::switch::EgressFile>(&text)
        && held == want
    {
        return Ok(());
    }
    want.write(&path)
        .with_context(|| format!("updating the egress allowlist {}", path.display()))?;
    eprintln!("virtkit: egress allowlist updated — the running environment follows it");
    Ok(())
}

/// Record all declarations, or just `service`'s, before publishing so the primary can
/// already list them. On failure, warn and try to remove the stale record. Publication
/// continues.
pub(crate) fn record_declared(plan: &Plan, service: Option<&str>) {
    use crate::devendpoints::{DECLARED_FILE, record_declared, record_declared_service};
    let recorded = match service {
        None => record_declared(&plan.state_dir, &plan.endpoints),
        Some(s) => record_declared_service(&plan.state_dir, &plan.endpoints, s),
    };
    if let Err(e) = recorded {
        eprintln!("virtkit: the primary cannot list the endpoints: {e:#}");
        let _ = std::fs::remove_file(plan.state_dir.join(DECLARED_FILE));
    }
}

/// Publish the config's endpoints. One that cannot be published is reported and the rest
/// still are — the environment is up, and losing one optional endpoint should not read as a
/// failed `up`; a required one is what the environment is for, so its failure is the
/// operation's.
/// After a boot or an attach: the primary's endpoints, and those of every service the
/// manager reports running — a relay that died, or a `vk` that was upgraded under a running
/// environment, is re-published. A required primary endpoint that
/// cannot be published leaves the environment not ready.
async fn publish_endpoints(plan: &Plan) -> Result<()> {
    record_declared(plan, None);
    if plan.endpoints.is_empty() {
        return Ok(());
    }
    let entry = crate::vms::resolve_one(Some(&plan.state_dir)).context("publishing endpoints")?;
    let running: Vec<String> = match crate::vms::control_socket(&entry) {
        Some(ctl) => crate::vms::control(
            &ctl,
            &vk_core::fleetctl::Request::List,
            Some(std::time::Duration::from_secs(5)),
            |_| {},
        )
        .map(|r| {
            r.units
                .into_iter()
                .filter(|u| u.state == "running")
                .map(|u| u.name)
                .collect()
        })
        .unwrap_or_default(),
        None => Vec::new(),
    };
    let failed = publish_for(plan, &entry, None).await?;
    for service in running {
        if plan
            .endpoints
            .iter()
            .any(|e| e.service.as_deref() == Some(&*service))
        {
            // A service's required endpoint failing does not un-ready the environment; it is
            // reported, and `vk dev service up` on that service says so in its own terms.
            let _ = publish_for(plan, &entry, Some(&service)).await;
        }
    }
    if !failed.is_empty() {
        bail!(
            "required endpoint(s) not published, so the environment is not ready:\n  {}",
            failed.join("\n  ")
        );
    }
    Ok(())
}

/// Publish the endpoints of `service` (the primary for `None`), allocating their host
/// address first. Prints each URL or address as it comes up. Returns the required endpoints
/// that failed, one message each; optional failures are reported here and forgotten.
async fn publish_for(
    plan: &Plan,
    entry: &crate::vms::VmEntry,
    service: Option<&str>,
) -> Result<Vec<String>> {
    let mine: Vec<&crate::dev::plan::EndpointPlan> = plan
        .endpoints
        .iter()
        .filter(|e| e.service.as_deref() == service)
        .collect();
    if mine.is_empty() {
        return Ok(Vec::new());
    }
    let addr: vk_core::addr::SocketAddr = entry.exec_addr.parse()?;
    let live = !crate::publish::live(&plan.state_dir)
        .unwrap_or_default()
        .is_empty();
    let auto_address = if mine.iter().any(|e| e.auto()) {
        Some(
            crate::dev::endpoints::allocate(plan, service, live)
                .context("allocating the endpoints' host address")?
                .to_string(),
        )
    } else {
        None
    };
    let mut failed = Vec::new();
    for ep in mine {
        let address = if ep.auto() {
            auto_address.clone().expect("allocated above")
        } else {
            crate::dev::endpoints::require_bindable(&ep.name, &ep.address)?;
            ep.address.clone()
        };
        let listen = crate::dev::endpoints::listen_on(ep, &address);
        let result = match listen.parse() {
            Ok(l) => {
                crate::publish::ensure(&plan.state_dir, &ep.name, &addr, &l, &ep.to, None).await
            }
            Err(e) => Err(e),
        };
        match result {
            Ok(crate::publish::Ensured::Started(e)) => {
                let shown = crate::dev::endpoints::url_on(ep, &address).unwrap_or(e.listen);
                eprintln!("published {}: {shown} -> {}", ep.name, e.to);
            }
            Ok(crate::publish::Ensured::AlreadyRunning(_)) => {}
            Err(e) => {
                // An allocated address that turns out taken is not ours after all: forget
                // this service's octet, so its next publish picks another rather than
                // failing the same way. The block and the other services' octets stay —
                // relays of theirs are already up on them. `forget` keeps the octet, and
                // says so itself, while another of this service's endpoints is still up on
                // it, so only claim it was dropped when it was.
                if ep.auto()
                    && e.downcast_ref::<crate::publish::AddressInUse>().is_some()
                    && crate::dev::endpoints::forget(plan, service)
                {
                    eprintln!(
                        "virtkit: {address} is in use after all — the address remembered for \
                         {} is forgotten; the next publish picks another",
                        service.unwrap_or("the environment")
                    );
                }
                if ep.required {
                    failed.push(format!("{}: {e:#}", ep.name));
                } else {
                    eprintln!("virtkit: endpoint {} (optional): {e:#}", ep.name);
                }
            }
        }
    }
    Ok(failed)
}

/// Stop the publishers of `service`'s endpoints — its relays only, not the environment's —
/// while `run` is up: they are then that run's.
fn unpublish_for(plan: &Plan, service: &str, run: &crate::vms::Held) {
    for ep in plan
        .endpoints
        .iter()
        .filter(|e| e.service.as_deref() == Some(service))
    {
        // Best effort: a relay that will not stop is reported by the next `ensure`, which
        // refuses to replace a publisher running a different spec.
        let _ = crate::publish::stop_while(&plan.state_dir, &ep.name, &|| !run.exited());
    }
}

/// Run in the primary as `user` (else the config's), in `dir` (else the workspace folder),
/// with the plan's `exec-env` plus `extra` — the scope the dev tooling runs in, as against
/// the guest's own processes.
async fn exec_with(
    plan: &Plan,
    argv: &[String],
    dir: Option<String>,
    tty: bool,
    stdin: Stdin,
    user: Option<String>,
    extra: &[(String, String)],
) -> Result<vk_core::messages::CmdResult> {
    plan.require_resolved()?;
    // The variables naming the guest's shared caches say what its proxy serves.
    crate::sharedcache::refuse_guest_env(
        &plan.cache.shared,
        plan.exec_env.iter().map(|e| e.name.as_str()),
        "`exec-env`",
        crate::sharedcache::DEV_SHARED,
    )?;
    let entry = crate::vms::resolve_one(Some(&plan.state_dir))?;
    let addr: vk_core::addr::SocketAddr = entry.exec_addr.parse()?;
    let env: Vec<String> = plan
        .exec_env
        .iter()
        .map(|e| format!("{}={}", e.name, e.value))
        .chain(extra.iter().map(|(k, v)| format!("{k}={v}")))
        .collect();
    let (program, rest) = argv.split_first().context("empty command")?;
    crate::exec::run(
        addr,
        false,
        false,
        env,
        dir.or_else(|| plan.workspace_folder.clone()),
        tty,
        user.or_else(|| plan.user.clone()),
        program.clone(),
        rest.to_vec(),
        stdin,
    )
    .await
}

/// What the dev tooling runs in the environment on its own account — a hook, a task, the
/// editor's reconcile step — as the config's user.
pub async fn exec_in_guest(
    plan: &Plan,
    argv: &[String],
    dir: Option<String>,
    tty: bool,
    stdin: Stdin,
) -> Result<vk_core::messages::CmdResult> {
    exec_with(plan, argv, dir, tty, stdin, None, &[]).await
}

/// [`exec_in_guest`], with `extra` on top of `exec-env` — what an operation tells the
/// command about itself, such as the editor server it selected.
pub async fn exec_in_guest_with(
    plan: &Plan,
    argv: &[String],
    dir: Option<String>,
    tty: bool,
    stdin: Stdin,
    extra: &[(String, String)],
) -> Result<vk_core::messages::CmdResult> {
    exec_with(plan, argv, dir, tty, stdin, None, extra).await
}

/// `vk dev exec`: a session in the primary — as `user` when given, else the config's user —
/// with the plan's `exec-env`, reading this process's stdin.
pub async fn exec_session(
    plan: &Plan,
    argv: &[String],
    dir: Option<String>,
    tty: bool,
    user: Option<String>,
) -> Result<vk_core::messages::CmdResult> {
    exec_with(plan, argv, dir, tty, Stdin::Forward, user, &[]).await
}

/// `vk dev exec --service`: a command in a compose service of the running environment. The
/// service is its own guest, so nothing of the primary's contract applies — no `exec-env`,
/// no `user`, no workspace directory — only what the caller passes. Does not boot anything:
/// a stopped service or environment is an error. Waits if the service is still booting.
pub async fn exec_in_service(
    plan: &Plan,
    service: &str,
    argv: &[String],
    dir: Option<String>,
    tty: bool,
    user: Option<String>,
) -> Result<vk_core::messages::CmdResult> {
    let entry = running_entry(plan)?;
    let addr = crate::vms::service_exec_addr(&entry, service)?;
    let (program, rest) = argv.split_first().context("empty command")?;
    await_service(
        crate::vms::control_socket(&entry),
        service,
        &addr,
        SERVICE_BOOT_WAIT,
    )
    .await?;
    crate::exec::run(
        addr,
        false,
        false,
        Vec::new(),
        dir,
        tty,
        user,
        program.clone(),
        rest.to_vec(),
        Stdin::Forward,
    )
    .await
}

/// How long an exec waits on a service that is still booting: the run's boot timeout (dev
/// environments use the default).
const SERVICE_BOOT_WAIT: Duration = Duration::from_secs(crate::run::DEFAULT_BOOT_TIMEOUT_SECS);

/// Bounds the manager's answer to `Status`, which waits on the units lock a stop holds for up
/// to `shutdown::STOP_GRACE` plus `shutdown::END_GRACE` for a forced Linux stop.
const STATUS_TIMEOUT: Duration = crate::shutdown::STOP_GRACE
    .saturating_add(crate::shutdown::END_GRACE)
    .saturating_add(Duration::from_secs(10));

/// Return once `service`'s agent answers on `addr`, within `timeout`. A service still booting
/// — running by the account of the manager on `ctl`, its agent not yet up — is waited for; one
/// the manager reports stopped fails at once, as does any service when there is no `ctl` to
/// tell booting from stopped (one probe).
async fn await_service(
    ctl: Option<std::path::PathBuf>,
    service: &str,
    addr: &vk_core::addr::SocketAddr,
    timeout: Duration,
) -> Result<()> {
    let managed = ctl.is_some();
    let timeout = if managed { timeout } else { Duration::ZERO };
    let mut misses = 0u32;
    let still_up = || {
        misses += 1;
        // Stopped after the first check: it went down booting, and its logs say why.
        let (announce, crashed) = (misses == 2, misses > 1);
        let (ctl, service) = (ctl.clone(), service.to_string());
        async move {
            if let Some(ctl) = ctl {
                // `control` is blocking I/O: keep it off the runtime's workers.
                let svc = service.clone();
                tokio::task::spawn_blocking(move || service_running(&ctl, &svc, crashed)).await??;
            }
            if announce {
                eprintln!("virtkit: waiting for service {service} to come up");
            }
            Ok(true)
        }
    };
    match crate::vms::await_agent(addr, timeout, still_up).await? {
        crate::vms::AgentWait::Answered => Ok(()),
        // `still_up` above never reports a clean shutdown; a stopped service fails in it.
        crate::vms::AgentWait::Ended => bail!("service {service} is not running"),
        crate::vms::AgentWait::TimedOut(e) if !managed => {
            bail!("service {service} is not answering ({e})")
        }
        crate::vms::AgentWait::TimedOut(e) => bail!(
            "service {service} not ready after {}s ({e}); it is still running, \
             `vk dev logs --service {service}` shows its console",
            timeout.as_secs()
        ),
    }
}

/// An error unless the manager on `ctl` reports `service` running; `crashed` points the error
/// at the service's logs.
fn service_running(ctl: &Path, service: &str, crashed: bool) -> Result<()> {
    let req = vk_core::fleetctl::Request::Status {
        unit: service.to_string(),
    };
    let reply = crate::vms::control(ctl, &req, Some(STATUS_TIMEOUT), |_| {})
        .with_context(|| format!("asking the service manager whether {service} is running"))?;
    if !reply.ok {
        bail!("{}", reply.message);
    }
    if !reply.units.iter().any(|u| u.state == "running") {
        let why = if crashed {
            format!("; `vk dev logs --service {service}` shows why")
        } else {
            String::new()
        };
        bail!("service {service} is not running — `vk dev service up {service}` starts it{why}");
    }
    Ok(())
}

/// Send one host request to the running environment's service manager, relaying
/// on-demand build progress to stderr. This function boots nothing: `status` and
/// `down` report an absent environment; for `up`, the caller boots it first.
pub async fn service(
    plan: &Plan,
    req: &vk_core::fleetctl::Request,
) -> Result<vk_core::fleetctl::Reply> {
    // Starts may build indefinitely. The manager has its own time limit for a reboot, which can
    // exceed 120 seconds. Other requests get 120 seconds per socket operation.
    let timeout = match req {
        vk_core::fleetctl::Request::Start { .. }
        | vk_core::fleetctl::Request::StartCached { .. }
        | vk_core::fleetctl::Request::Reboot { .. } => None,
        _ => Some(std::time::Duration::from_secs(120)),
    };
    service_within(plan, req, timeout, None).await
}

/// Bound each socket connect, read and write by `timeout` (`None` waits indefinitely).
/// A stop verifies that the current run serves the connection and matches any `selected`
/// run ID. After a successful stop, try to remove its relays while that run is alive.
pub async fn service_within(
    plan: &Plan,
    req: &vk_core::fleetctl::Request,
    timeout: Option<std::time::Duration>,
    selected: Option<&str>,
) -> Result<vk_core::fleetctl::Reply> {
    let entry = running_entry(plan)?;
    if let Some(selected) = selected
        && crate::vms::run_id(&entry) != selected
    {
        bail!(
            "the dev environment is no longer the run selected (now pid {})",
            entry.pid
        );
    }
    let ctl = crate::vms::control_socket(&entry).ok_or_else(|| {
        anyhow::anyhow!(
            "the environment has no compose services (source: {})",
            match &plan.source {
                Source::Compose { file, .. } => file.display().to_string(),
                Source::Image { reference } => format!("image {reference}"),
                Source::Build { dockerfile, .. } => dockerfile.display().to_string(),
            }
        )
    })?;
    let run = match req {
        vk_core::fleetctl::Request::Stop { .. } => match crate::vms::held_run(&entry) {
            Ok(Some(run)) => Some(run),
            Ok(None) => bail!("the dev environment is not running"),
            Err(why) => bail!("the dev environment (pid {}): {why}", entry.pid),
        },
        _ => None,
    };
    let reply = crate::vms::Control::open(&ctl, crate::vms::Deadline::NEVER, timeout, run.as_ref())
        .and_then(|c| c.request(req, |line| eprintln!("{line}")))?;
    if let (vk_core::fleetctl::Request::Stop { unit }, Some(run)) = (req, &run)
        && reply.ok
    {
        unpublish_for(plan, unit, run);
    }
    if let vk_core::fleetctl::Request::Start { unit }
    | vk_core::fleetctl::Request::StartCached { unit } = req
        && reply.ok
    {
        record_declared(plan, Some(unit));
        let failed = publish_for(plan, &entry, Some(unit)).await?;
        if !failed.is_empty() {
            bail!(
                "{unit} is running, but its required endpoint(s) are not published:\n  {}",
                failed.join("\n  ")
            );
        }
    }
    Ok(reply)
}

/// This plan's running VM, or an error that says it is down and how to bring it up.
fn running_entry(plan: &Plan) -> Result<crate::vms::VmEntry> {
    running_vm(plan).ok_or_else(|| {
        anyhow::anyhow!(
            "the dev environment is not running ({}) — `vk dev up` boots it",
            plan.state_dir.display()
        )
    })
}

/// The guest directory that stands for the caller's: their working directory mapped into
/// the workspace folder when it lies inside the checkout, the workspace folder itself
/// otherwise.
pub fn guest_cwd(plan: &Plan) -> Option<String> {
    let folder = plan.workspace_folder.as_deref()?;
    let cwd = std::env::current_dir().ok()?;
    let cwd = std::fs::canonicalize(&cwd).unwrap_or(cwd);
    // Canonicalize the workspace to match: a symlink component in either would otherwise
    // fail the prefix check and drop the caller at the workspace root rather than their subdir.
    let workspace =
        std::fs::canonicalize(&plan.workspace).unwrap_or_else(|_| plan.workspace.clone());
    match cwd.strip_prefix(&workspace) {
        // A path the guest cannot spell (non-UTF-8) falls back to the workspace root rather
        // than a corrupted subdirectory.
        Ok(rel) if !rel.as_os_str().is_empty() => match rel.to_str() {
            Some(rel) => Some(format!("{folder}/{rel}")),
            None => Some(folder.to_string()),
        },
        _ => Some(folder.to_string()),
    }
}

/// `vk dev shell`: the environment's own login shell, or a service's with `--service`, on a
/// terminal — a login shell so the user's profile runs, as opening a terminal in the editor
/// would.
///
/// The exec channel starts this with at most `exec-env` for its environment — no PAM, no login,
/// hence no passwd lookup — so `$SHELL` is unset on nearly every image, and a bare
/// `${SHELL:-/bin/sh}` would drop every user to `/bin/sh` (dash on Debian: no line editing,
/// arrow keys echoed as escapes). Resolve the user's actual shell from the passwd database
/// instead, falling back to `$SHELL` then `/bin/sh` only when that finds nothing.
pub const LOGIN_SHELL: [&str; 3] = ["sh", "-lc", LOGIN_SHELL_SCRIPT];

/// The awk program in [`LOGIN_SHELL_SCRIPT`]'s passwd fallback: print the shell (field 7) of
/// the first row whose uid (field 3) equals `u`. Keying on the numeric uid, not the login
/// name, keeps an awk-special character in a name from skewing the match. A macro so the
/// `concat!` below and the test share one copy of the program (`concat!` takes only literals).
macro_rules! passwd_shell_awk {
    () => {
        "$3==u{print $7; exit}"
    };
}

/// The script [`LOGIN_SHELL`] runs. `getent` covers users from any NSS source; the
/// `/etc/passwd` scan is the fallback for images without it (busybox). The uid is resolved
/// once into `u` and shared by both lookups; when neither finds a shell it falls back to
/// `$SHELL`, then `/bin/sh`.
const LOGIN_SHELL_SCRIPT: &str = concat!(
    "u=$(id -u); ",
    "s=$(getent passwd \"$u\" 2>/dev/null | cut -d: -f7); ",
    "[ -n \"$s\" ] || s=$(awk -F: -v u=\"$u\" '",
    passwd_shell_awk!(),
    "' /etc/passwd 2>/dev/null); ",
    "exec \"${s:-${SHELL:-/bin/sh}}\" -l",
);

/// What launching the editor needs: a folder to open, and the SSH setup it connects with.
/// Returns them, so a caller about to do something irreversible can check first.
pub fn launch_checks(plan: &Plan) -> Result<(&str, crate::sshclient::Managed)> {
    let Some(folder) = &plan.workspace_folder else {
        bail!("the config sets no `workspace`, so there is no folder to open");
    };
    let managed = crate::sshclient::Managed::new(&plan.state_dir)?;
    if !managed.config().is_file() {
        bail!(
            "no SSH setup in {} — bring the environment up first",
            plan.state_dir.display()
        );
    }
    Ok((folder, managed))
}

/// `vk dev code`: hand the workspace to the selected editor over Remote-SSH.
///
/// The editor spawns bare `ssh` and `scp` with nowhere to pass a config, so the run's shims
/// go first on its PATH — except for a Windows editor reached from WSL2, whose Remote-SSH
/// runs on Windows and reads none of this: it gets a stanza of its own instead (see
/// [`crate::dev::wsl`]). Replaces this process, so the editor's own exit is the command's.
pub fn launch_editor(
    plan: &Plan,
    editor: &crate::dev::editor::Editor,
) -> Result<std::convert::Infallible> {
    use std::os::unix::process::CommandExt;
    let (folder, managed) = launch_checks(plan)?;
    // Written before anything is printed: an editor that cannot be given a working SSH setup
    // should not be launched into a connection that will fail.
    let bridge = crate::dev::wsl::bridge_needed(&editor.binary)
        .then(|| crate::dev::wsl::install(&managed))
        .transpose()?;
    let alias = alias(plan);
    let uri = format!("vscode-remote://ssh-remote+{alias}{folder}");
    eprintln!("virtkit: {} --folder-uri={uri}", editor.binary.display());
    let mut cmd = std::process::Command::new(&editor.binary);
    cmd.arg(format!("--folder-uri={uri}"));
    match &bridge {
        Some(written) => {
            eprintln!("virtkit: {}", written.note());
            if let Some(hint) = crate::dev::wsl::platform_hint(&alias, editor.channel) {
                eprintln!("virtkit: {hint}");
            }
        }
        None => {
            cmd.env("PATH", shimmed_path(&managed)?);
        }
    }
    Err(anyhow::Error::new(cmd.exec()).context(format!("running {}", editor.binary.display())))
}

/// This process's PATH with the run's shims first, for an editor that spawns bare `ssh` or
/// `scp`.
fn shimmed_path(managed: &crate::sshclient::Managed) -> Result<std::ffi::OsString> {
    let Some(path) = std::env::var_os("PATH") else {
        return Ok(managed.shim_dir().into_os_string());
    };
    let mut dirs = vec![managed.shim_dir()];
    dirs.extend(std::env::split_paths(&path));
    std::env::join_paths(dirs).context("building the editor's PATH")
}

/// What a stop did, and whether it left the environment down.
pub struct Stopped {
    /// what to print: one line per VM stopped, or why there was nothing to stop
    pub report: String,
    /// nothing of this environment is running any more — the state the caller asked for
    pub all_down: bool,
}

/// Stop the environment at `state_dir` and its publishers: the VM on that state dir alone,
/// never one whose project directory it is. Taking a directory rather than a plan lets
/// `vk stop NAME` stop an environment of any workspace.
pub fn stop(state_dir: &Path, timeout: u64) -> Result<Stopped> {
    // Stopping what is already stopped is the state asked for, not a failure — a script
    // that ends a session need not know whether the VM outlived it. Relays cannot outlive
    // the VM, but their records can; clear those too.
    let Some(vm) = vm_at(state_dir) else {
        crate::publish::stop_all_quietly(state_dir, Duration::from_secs(5));
        return Ok(Stopped {
            report: format!("dev environment not running ({})\n", state_dir.display()),
            all_down: true,
        });
    };
    let (report, all_down) = crate::vms::stop_entry(&vm, timeout).with_context(|| {
        format!(
            "the environment on {} is held by another run",
            state_dir.display()
        )
    })?;
    Ok(Stopped { report, all_down })
}

/// The VM up on `state_dir`, matched as recorded or canonicalized: the registry records
/// the canonical path, while the state base, from `$HOME` or `$XDG_STATE_HOME`, may pass
/// through a symlink. Lookup leaves the registry untouched.
fn vm_at(state_dir: &Path) -> Option<crate::vms::VmEntry> {
    let canonical = crate::vms::canonical(state_dir);
    (crate::vms::registered().0)
        .into_iter()
        .find(|e| e.state_dir.as_path() == state_dir || e.state_dir == canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::boot::ensure_state_dir;
    use crate::dev::identity::{
        COMPOSE_SNAPSHOT, Config, identity_of, mark_not_ready, read_not_ready,
    };
    use crate::dev::plan::EnvVar;
    use crate::dev::testutil::{env_guard, plan_in, scratch};

    fn env(name: &str, value: &str) -> EnvVar {
        EnvVar {
            name: name.into(),
            value: value.into(),
            sensitive: false,
        }
    }

    fn endpoint(name: &str, service: Option<&str>, to: &str) -> crate::dev::plan::EndpointPlan {
        crate::dev::plan::EndpointPlan {
            name: name.into(),
            service: service.map(String::from),
            host_port: 8443,
            address: "auto".into(),
            listen: "tcp://auto:8443".into(),
            to: to.into(),
            scheme: None,
            path: None,
            required: false,
        }
    }

    fn entry(name: &str, listen: &str, to: &str) -> crate::publish::Entry {
        crate::publish::Entry {
            name: name.into(),
            listen: listen.into(),
            to: to.into(),
            service: None,
            pid: 0,
            created_secs: 0,
        }
    }

    #[test]
    fn a_service_relay_that_still_matches_survives_a_reattach() {
        // A compose-service endpoint publishes with no `--via` — the primary dials it — so
        // its record's `service` is None while the endpoint's owning service is Some. The
        // relay still forwards exactly where it should, so nothing about it is stale;
        // comparing the two `service`s would stop every service relay on every reattach.
        let ep = endpoint("runner.https", Some("runner"), "tcp://runner:443");
        let live = entry("runner.https", "tcp://127.0.20.1:8443", "tcp://runner:443");
        let wanted = Some("tcp://127.0.20.1:8443");
        assert_eq!(stale_reason(&live, Some(&ep), wanted), None);

        // A changed forward target, listen address, or a dropped endpoint each stop it.
        let moved_to = entry("runner.https", "tcp://127.0.20.1:8443", "tcp://runner:8443");
        assert_eq!(
            stale_reason(&moved_to, Some(&ep), wanted),
            Some("what it forwards to has changed")
        );
        assert_eq!(
            stale_reason(&live, Some(&ep), Some("tcp://127.0.20.2:8443")),
            Some("where it listens has changed")
        );
        assert_eq!(
            stale_reason(&live, None, None),
            Some("it is no longer in the config")
        );
        // An auto endpoint with no address yet cannot have its listen compared — only its
        // target — so a matching target leaves it alone.
        assert_eq!(stale_reason(&live, Some(&ep), None), None);
    }

    #[test]
    fn the_session_env_is_one_line_per_variable_and_names_what_it_cannot_write() {
        let (text, skipped) = session_env_text(&[env("PATH", "/opt/bin:/usr/bin"), env("N", "")]);
        assert_eq!(text, "PATH=/opt/bin:/usr/bin\nN=\n");
        assert!(skipped.is_empty());
        assert_eq!(session_env_text(&[]), (String::new(), Vec::new()));

        // The file is line-oriented, so a newline cannot be expressed — and the variable it
        // would have silently truncated is named rather than dropped in silence.
        let (text, skipped) = session_env_text(&[
            env("GOOD", "one"),
            env("MULTI", "a\nb"),
            env("ODD\nNAME", "x"),
        ]);
        assert_eq!(text, "GOOD=one\n");
        assert_eq!(skipped, ["MULTI", "ODD\\nNAME"]);
    }

    /// `ready_or_mark` with a stand-in VM: nothing here reaches a guest either.
    #[tokio::test]
    async fn a_failed_readying_marks_the_vm_it_readied_and_a_ready_one_is_not_marked() {
        let t = scratch("ready-or-mark");
        let mut plan = plan_in(&t.0);
        plan.unresolved = vec!["${localEnv:TOKEN} is not set".into()];
        ensure_state_dir(&plan).unwrap();
        let identity = plan.state_dir.join("dev.json");
        let marker = plan.state_dir.join("not-ready");
        let vm = VmTie {
            pid: 41,
            created_secs: 7,
        };
        let Config {
            digest, manifest, ..
        } = identity_of(&plan, None).unwrap();
        let readying = |booted, booted_secs| Readying {
            booted,
            digest: digest.clone(),
            manifest: manifest.clone(),
            booted_secs,
            created_by: own_version(),
            claimed: false,
        };
        let me = Readier::of(std::process::id());
        let under_way = || NotReady {
            vm,
            digest: digest.clone(),
            manifest: manifest.clone(),
            booted_secs: 1000,
            created_by: String::new(),
            readier: me,
            why: String::new(),
        };

        // Ready: the identity is recorded, and the marker naming this parent is dropped. A
        // take-over records the boot time it carried over.
        mark_not_ready(&plan, &under_way());
        ready_or_mark(&plan, &readying(Some(vm), 1000), || Some(vm))
            .await
            .unwrap();
        let recorded: crate::dev::Identity =
            serde_json::from_slice(&std::fs::read(&identity).unwrap()).unwrap();
        assert_eq!(recorded.booted_secs, 1000);
        assert_eq!(recorded.created_by, own_version());
        assert!(recorded.readied_by_its_boot);
        assert!(!marker.exists(), "a ready environment is not marked");
        // A claim's readying records that the VM's own boot did not ready it, and the vk
        // whose boot did.
        mark_not_ready(&plan, &under_way());
        let claimed = Readying {
            claimed: true,
            created_by: "vk 0.1.0 (abc)".into(),
            ..readying(Some(vm), 1000)
        };
        ready_or_mark(&plan, &claimed, || Some(vm)).await.unwrap();
        let recorded: crate::dev::Identity =
            serde_json::from_slice(&std::fs::read(&identity).unwrap()).unwrap();
        assert!(!recorded.readied_by_its_boot);
        assert_eq!(recorded.created_by, "vk 0.1.0 (abc)");

        // The last step fails — a directory where the identity goes — with the VM this
        // parent readied still up: marked as naming nobody, with the identity it would have
        // written, so a joiner takes it over at once.
        std::fs::remove_file(&identity).unwrap();
        std::fs::create_dir(&identity).unwrap();
        mark_not_ready(&plan, &under_way());
        let e = ready_or_mark(&plan, &readying(Some(vm), 1000), || Some(vm))
            .await
            .unwrap_err();
        let left = read_not_ready(&plan).expect("a failed readying leaves the marker");
        assert_eq!(
            (left.vm, left.digest.as_str(), left.booted_secs),
            (vm, digest.as_str(), 1000)
        );
        assert_eq!(left.created_by, own_version());
        assert_eq!(left.why, format!("{e:#}"));
        assert!(left.readier.is_none() && left.abandoned());

        // A marker another readying holds for that VM by then is left as it is.
        let other = Readier {
            pid: std::process::id(),
            started: me.unwrap().started + 1,
        };
        mark_not_ready(
            &plan,
            &NotReady {
                readier: Some(other),
                ..under_way()
            },
        );
        ready_or_mark(&plan, &readying(Some(vm), 1000), || Some(vm))
            .await
            .unwrap_err();
        let left = read_not_ready(&plan).unwrap();
        assert_eq!((left.readier, left.why.as_str()), (Some(other), ""));

        // Another VM up by the time the steps fail, or none: not this parent's to mark, and
        // the marker it wrote as it began, which names a VM that is gone, is dropped.
        mark_not_ready(&plan, &under_way());
        ready_or_mark(&plan, &readying(Some(vm), 1000), || None)
            .await
            .unwrap_err();
        assert!(!marker.exists());
        ready_or_mark(&plan, &readying(None, 1000), || None)
            .await
            .unwrap_err();
        assert!(!marker.exists());
    }

    /// A take-over's switch was started by the failed parent, from the lists its config had.
    #[tokio::test]
    async fn a_take_over_holds_the_switch_it_readies_to_the_config_allowlist() {
        let t = scratch("take-over-egress");
        let mut plan = plan_in(&t.0);
        plan.unresolved = vec!["${localEnv:TOKEN} is not set".into()];
        plan.egress = Some(crate::dev::plan::EgressPlan {
            mode: crate::dev::config::Egress::Restricted,
            allow_name: vec!["debian.org".into()],
            allow_ip: vec![],
        });
        ensure_state_dir(&plan).unwrap();
        let vm = VmTie {
            pid: 41,
            created_secs: 7,
        };
        let Config {
            digest, manifest, ..
        } = identity_of(&plan, None).unwrap();
        let path = plan.state_dir.join(crate::dev::plan::EGRESS_FILE);
        let file = |names: &[&str]| crate::switch::EgressFile {
            allow_ip: vec![],
            allow_name: names.iter().map(|n| n.to_string()).collect(),
        };
        let held = || {
            serde_json::from_slice::<crate::switch::EgressFile>(&std::fs::read(&path).unwrap())
                .unwrap()
        };
        for claimed in [false, true] {
            file(&["old.example"]).write(&path).unwrap();
            let readying = Readying {
                booted: Some(vm),
                digest: digest.clone(),
                manifest: manifest.clone(),
                booted_secs: 1000,
                created_by: String::new(),
                claimed,
            };
            ready_or_mark(&plan, &readying, || Some(vm)).await.unwrap();
            // A fresh boot's switch reads what its own boot wrote, and is left to it.
            let want = if claimed {
                &["debian.org"]
            } else {
                &["old.example"]
            };
            assert_eq!(held(), file(want), "claimed: {claimed}");
        }
    }

    /// `after_boot` in the parent, against a state dir with and without the note the child
    /// leaves: the identity is written for a fresh boot and never for a reuse. Nothing here
    /// reaches a guest — no endpoints, no hooks, and an unresolved variable keeps
    /// `sync_session_env` from trying.
    #[tokio::test]
    async fn the_identity_is_written_for_a_boot_and_never_for_a_reuse() {
        let t = scratch("after-boot");
        let mut plan = plan_in(&t.0);
        plan.unresolved = vec!["${localEnv:TOKEN} is not set".into()];
        ensure_state_dir(&plan).unwrap();
        let identity = plan.state_dir.join("dev.json");
        // The note `boot` leaves for its own parent, in the shape `boot::note_transition`
        // writes it. This invocation's pid and nonce identify its note.
        let note = plan.state_dir.join(format!(
            ".transition.{}.{}",
            std::process::id(),
            crate::detach::boot_nonce()
        ));
        let booted = "booted 31337 - -\n";
        // The compose file the boot's `vk run` loaded, and the fingerprints it left.
        let Source::Compose { file, .. } = &plan.source else {
            unreachable!()
        };
        let text = "services:\n  devcontainer:\n    image: debian\n";
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
        crate::devstate::write_compose_snapshot(&plan.state_dir.join(COMPOSE_SNAPSHOT), text)
            .unwrap();

        // No note: whatever is running was not booted by this invocation, so its recorded
        // identity is left exactly as it is.
        after_boot(&plan).await.unwrap();
        assert!(
            !identity.exists(),
            "a reuse must not relabel the environment"
        );

        std::fs::write(&note, booted).unwrap();
        after_boot(&plan).await.unwrap();
        assert!(!note.exists(), "the note is consumed");
        let recorded: crate::dev::Identity =
            serde_json::from_slice(&std::fs::read(&identity).unwrap()).unwrap();
        assert_eq!(recorded.created_by, own_version());
        let digest = identity_of(&plan, None).unwrap().digest;
        assert_eq!(recorded.digest, digest);

        // And the note is not re-read: a second attach leaves that identity in place.
        std::fs::remove_file(&identity).unwrap();
        after_boot(&plan).await.unwrap();
        assert!(!identity.exists());
    }

    #[test]
    fn the_editor_is_only_launched_into_a_ready_environment() {
        let t = scratch("editor");
        let mut plan = plan_in(&t.0);
        ensure_state_dir(&plan).unwrap();
        let editor = crate::dev::editor::Editor {
            binary: t.0.join("bin/code"),
            channel: crate::dev::editor::Channel::Stable,
            version: "1.0.0".into(),
            commit: "0".repeat(40),
        };

        // Nothing to open: the config never said where the workspace lands in the guest.
        plan.workspace_folder = None;
        let err = launch_editor(&plan, &editor).unwrap_err();
        assert!(format!("{err:#}").contains("`workspace`"), "{err:#}");

        // The editor reaches the VM through the run's ssh setup, so without one there is
        // nothing to attach to — better said here than as a Remote-SSH failure later.
        plan.workspace_folder = Some("/workdir".into());
        let err = launch_editor(&plan, &editor).unwrap_err();
        assert!(format!("{err:#}").contains("SSH setup"), "{err:#}");
    }

    #[test]
    fn login_shell_script_parses_as_posix_sh() {
        let _env = env_guard();
        // Check LOGIN_SHELL_SCRIPT's getent/awk quoting without running the script.
        let out = std::process::Command::new("sh")
            .args(["-n", "-c", LOGIN_SHELL_SCRIPT])
            .output()
            .expect("run sh -n");
        assert!(
            out.status.success(),
            "sh rejected LOGIN_SHELL_SCRIPT: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn passwd_shell_awk_selects_field7_by_uid() {
        let _env = env_guard();
        // `sh -n` cannot check the single-quoted awk program. Use a synthetic passwd to
        // check that it selects field 7 of only the uid-matching row.
        let dir = std::env::temp_dir().join(format!("vk-passwd-awk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let passwd = dir.join("passwd");
        std::fs::write(
            &passwd,
            "root:x:0:0:root:/root:/bin/sh\ndev:x:1000:1000::/home/dev:/usr/bin/fish\n",
        )
        .unwrap();
        let out = std::process::Command::new("awk")
            .args(["-F:", "-v", "u=1000", passwd_shell_awk!()])
            .arg(&passwd)
            .output()
            .expect("run awk");
        std::fs::remove_dir_all(&dir).ok();
        assert!(
            out.status.success(),
            "awk failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "/usr/bin/fish");
    }

    #[test]
    fn readying_a_boot_names_this_process_in_the_marker() {
        const CHILD: &str = "VK_TEST_SESSION_BEGIN_READYING";
        let Some(tmp) = crate::dev::testutil::child_marker(CHILD).map(std::path::PathBuf::from)
        else {
            let tmp = scratch("begin-readying");
            crate::dev::testutil::in_child(
                "dev::session::tests::readying_a_boot_names_this_process_in_the_marker",
                CHILD,
                &tmp.0,
            );
            return;
        };
        let plan = plan_in(&tmp);
        let _vm = crate::dev::testutil::register_vm(&plan);
        let (readying, _) = begin_readying(&plan).unwrap();
        let left = read_not_ready(&plan).expect("a marker");
        assert_eq!(left.readier, Readier::of(std::process::id()));
        assert!(left.why.is_empty() && !left.abandoned());
        assert_eq!(Some(left.vm), readying.booted);
        assert_eq!(left.booted_secs, readying.booted_secs);
        assert_eq!(left.created_by, own_version());
        assert_eq!(readying.created_by, own_version());
        assert!(!readying.claimed);

        // A marker a claim left naming this process hands its boot time and creator over.
        let mut claimed = left;
        claimed.booted_secs = 1000;
        claimed.created_by = "vk 0.1.0 (abc)".into();
        mark_not_ready(&plan, &claimed);
        let (readying, _) = begin_readying(&plan).unwrap();
        assert!(readying.claimed);
        assert_eq!(readying.created_by, "vk 0.1.0 (abc)");
        let left = read_not_ready(&plan).unwrap();
        assert_eq!(
            (left.booted_secs, left.created_by.as_str()),
            (1000, "vk 0.1.0 (abc)")
        );

        // One a vk wrote before markers carried the creator says nothing of it.
        let mut old = serde_json::to_value(&left).unwrap();
        old.as_object_mut().unwrap().remove("created_by");
        std::fs::write(
            plan.state_dir.join("not-ready"),
            serde_json::to_vec(&old).unwrap(),
        )
        .unwrap();
        assert_eq!(begin_readying(&plan).unwrap().0.created_by, "");
    }

    /// The child's note is best effort: a claim's marker naming this parent is enough for it
    /// to ready the environment, rather than leave joiners waiting on it for good.
    #[tokio::test]
    async fn a_claimed_environment_is_readied_even_without_the_childs_note() {
        const CHILD: &str = "VK_TEST_SESSION_CLAIM_WITHOUT_NOTE";
        let Some(tmp) = crate::dev::testutil::child_marker(CHILD).map(std::path::PathBuf::from)
        else {
            let tmp = scratch("claim-without-note");
            crate::dev::testutil::in_child(
                "dev::session::tests::a_claimed_environment_is_readied_even_without_the_childs_note",
                CHILD,
                &tmp.0,
            );
            return;
        };
        let mut plan = plan_in(&tmp);
        plan.unresolved = vec!["${localEnv:TOKEN} is not set".into()];
        let _vm = crate::dev::testutil::register_vm(&plan);
        let Config {
            digest, manifest, ..
        } = identity_of(&plan, None).unwrap();
        mark_not_ready(
            &plan,
            &NotReady {
                vm: VmTie::of(&running_vm(&plan).unwrap()),
                digest,
                manifest,
                booted_secs: 1000,
                created_by: "vk 0.1.0 (abc)".into(),
                readier: Readier::of(std::process::id()),
                why: String::new(),
            },
        );
        after_boot(&plan).await.unwrap();
        let recorded: crate::dev::Identity =
            serde_json::from_slice(&std::fs::read(plan.state_dir.join("dev.json")).unwrap())
                .unwrap();
        assert_eq!(recorded.booted_secs, 1000);
        assert_eq!(
            recorded.created_by, "vk 0.1.0 (abc)",
            "a takeover records the vk whose boot it readied"
        );
        assert!(
            !recorded.readied_by_its_boot,
            "a claimed readying is not the VM's own boot's"
        );
        assert!(
            read_not_ready(&plan).is_none(),
            "the readier's marker is dropped"
        );
    }

    /// A stop takes the VM on its state dir alone, not a run whose project that dir is; one
    /// already down is the state asked for.
    #[test]
    fn stop_takes_the_vm_on_its_state_dir_alone() {
        let homes = crate::dev::testutil::Homes::new("session-stop-exact");
        let plan = plan_in(homes.dir());
        let (_env, mut env) = crate::dev::testutil::register_vm_in_child(&plan, false);
        // A `vk run` started from inside the environment's state dir.
        let run_dir = homes.dir().join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let mut run = crate::dev::testutil::StandIn::locking(&run_dir, false);
        let entry = serde_json::from_value(serde_json::json!({
            "state_dir": crate::vms::canonical(&run_dir),
            "project_dir": crate::vms::canonical(&plan.state_dir),
            "pid": run.id(),
            "label": "run",
            "exec_addr": "unused",
            "created_secs": 7
        }))
        .unwrap();
        let _run = crate::vms::register(entry);
        let stopped = stop(&plan.state_dir, 5).unwrap();
        assert!(stopped.all_down, "{}", stopped.report);
        assert!(!env.alive(), "{}", stopped.report);
        assert!(run.alive(), "{}", stopped.report);
        let again = stop(&plan.state_dir, 5).unwrap();
        assert!(again.all_down && again.report.contains("not running"));
    }

    /// Starting a dev environment must preserve other VMs' stale registrations.
    #[test]
    fn looking_its_vm_up_leaves_another_vm_s_dead_entry() {
        let homes = crate::dev::testutil::Homes::new("session-lookup-local");
        let plan = plan_in(homes.dir());
        let gone = homes.dir().join("gone");
        std::fs::create_dir_all(&gone).unwrap();
        let mut dead = crate::vms::testutil::entry(crate::vms::canonical(&gone), None);
        dead.pid = std::process::id();
        dead.pid_start_ticks = Some(1);
        let reg = crate::vms::registry_dir().unwrap();
        std::fs::create_dir_all(&reg).unwrap();
        let slug = reg.join(format!("{}.json", crate::vms::slug(&dead.state_dir)));
        std::fs::write(&slug, serde_json::to_vec(&dead).unwrap()).unwrap();
        assert!(running_vm(&plan).is_none());
        assert!(!crate::dev::targets::running(&plan.state_dir));
        assert!(slug.exists(), "another VM's entry was dropped");
    }

    #[test]
    fn running_vm_finds_a_vm_registered_under_a_symlinked_state_base() {
        const CHILD: &str = "VK_TEST_SESSION_SYMLINKED_STATE";
        let Some(tmp) = crate::dev::testutil::child_marker(CHILD).map(std::path::PathBuf::from)
        else {
            let tmp = scratch("session-symlinked-state");
            crate::dev::testutil::in_child(
                "dev::session::tests::running_vm_finds_a_vm_registered_under_a_symlinked_state_base",
                CHILD,
                &tmp.0,
            );
            return;
        };
        // The registry records the run's canonical state dir; the plan reaches it through a
        // symlinked base, as a `~/.local/state` that points to another disk does.
        let real = tmp.join("real/dev/env");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(tmp.join("real"), tmp.join("link")).unwrap();
        let via_link = tmp.join("link/dev/env");
        let entry = serde_json::from_value(serde_json::json!({
            "state_dir": crate::vms::canonical(&real),
            "pid": std::process::id(),
            "label": "devcontainer",
            "exec_addr": "unused",
            "created_secs": 0
        }))
        .unwrap();
        let _registration = crate::vms::register(entry);
        // Hold the lock the owning run holds, so the registry reads the entry as alive.
        let _lock = crate::dev::list::try_lock_state_dir(&real).expect("lock the state dir");
        let mut plan = plan_in(&tmp);
        plan.state_dir = via_link;
        assert!(running_vm(&plan).is_some());
        plan.state_dir = tmp.join("link/dev/other");
        assert!(running_vm(&plan).is_none());
    }

    /// Return the `await_service` error for `db` when its agent never answers and the
    /// manager answers `Status` with `reply`.
    async fn await_db_under(
        tag: &str,
        reply: vk_core::fleetctl::Reply,
        timeout: Duration,
    ) -> String {
        await_db_under_replies(tag, vec![reply], timeout).await
    }

    /// [`await_db_under`] with the manager answering successive `Status` requests from
    /// `replies`, in order.
    async fn await_db_under_replies(
        tag: &str,
        replies: Vec<vk_core::fleetctl::Reply>,
        timeout: Duration,
    ) -> String {
        let conns = replies
            .into_iter()
            .map(|r| Some(vec![vk_core::fleetctl::Frame::Done(r)]))
            .collect();
        let (sock, server) = crate::vms::serve_connections(tag, conns);
        let agent = vk_core::addr::SocketAddr::Unix(sock.with_extension("absent"));
        let res = await_service(Some(sock.clone()), "db", &agent, timeout).await;
        server.join().unwrap();
        std::fs::remove_file(&sock).ok();
        format!("{:#}", res.unwrap_err())
    }

    fn db(state: &str) -> vk_core::fleetctl::UnitStatus {
        vk_core::fleetctl::UnitStatus {
            name: "db".into(),
            state: state.into(),
            ip: "10.0.0.2/24".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_service_the_manager_reports_stopped_fails_at_once() {
        let reply = vk_core::fleetctl::Reply::list(vec![db("stopped")]);
        let err = await_db_under("stopped", reply, Duration::from_secs(60)).await;
        assert_eq!(
            err,
            "service db is not running — `vk dev service up db` starts it"
        );
    }

    #[tokio::test]
    async fn a_manager_refusal_propagates() {
        let reply = vk_core::fleetctl::Reply::err("no such unit \"db\"");
        let err = await_db_under("refused", reply, Duration::from_secs(60)).await;
        assert_eq!(err, "no such unit \"db\"");
    }

    #[tokio::test]
    async fn a_running_service_whose_agent_never_answers_times_out() {
        let reply = vk_core::fleetctl::Reply::list(vec![db("running")]);
        let err = await_db_under("running", reply, Duration::ZERO).await;
        assert!(err.starts_with("service db not ready after 0s ("), "{err}");
        assert!(
            err.ends_with("; it is still running, `vk dev logs --service db` shows its console"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_service_that_stops_while_booting_points_at_its_logs() {
        let replies = vec![
            vk_core::fleetctl::Reply::list(vec![db("running")]),
            vk_core::fleetctl::Reply::list(vec![db("stopped")]),
        ];
        // The service timeout is an hour. A return within a minute confirms
        // the stop ended the wait.
        let wait = await_db_under_replies("crashed", replies, Duration::from_secs(3600));
        let err = tokio::time::timeout(Duration::from_secs(60), wait)
            .await
            .expect("a stopped service ends the wait");
        assert!(
            err.ends_with("; `vk dev logs --service db` shows why"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn without_a_manager_a_silent_agent_fails_at_once() {
        let agent = vk_core::addr::SocketAddr::Unix(
            std::env::temp_dir().join(format!("vk-session-absent-{}.sock", std::process::id())),
        );
        let wait = await_service(None, "db", &agent, Duration::from_secs(3600));
        let res = tokio::time::timeout(Duration::from_secs(60), wait)
            .await
            .expect("no wait without a manager");
        let err = format!("{:#}", res.unwrap_err());
        assert!(err.starts_with("service db is not answering ("), "{err}");
    }

    #[test]
    fn an_attach_rewrites_the_allowlist_only_for_a_switch_booted_restricted() {
        let t = scratch("sync-egress");
        let open = plan_in(&t.0);
        std::fs::create_dir_all(&open.state_dir).unwrap();
        let mut held = open.clone();
        held.egress = Some(crate::dev::plan::EgressPlan {
            mode: crate::dev::config::Egress::Restricted,
            allow_name: vec!["debian.org".into()],
            allow_ip: vec![],
        });
        let restricted = identity_of(&held, None).unwrap().manifest;
        let unrestricted = identity_of(&open, None).unwrap().manifest;
        let path = open.state_dir.join(crate::dev::plan::EGRESS_FILE);
        let file = |names: &[&str]| crate::switch::EgressFile {
            allow_ip: vec![],
            allow_name: names.iter().map(|n| n.to_string()).collect(),
        };
        let read = || std::fs::read(&path).unwrap();

        // No file under a switch booted unrestricted: none is created.
        sync_egress(&held, Some(&unrestricted)).unwrap();
        assert!(!path.exists());
        // No file under a switch booted restricted: written afresh, since the switch follows
        // it back once it reappears.
        sync_egress(&held, Some(&restricted)).unwrap();
        assert_eq!(
            serde_json::from_slice::<crate::switch::EgressFile>(&read()).unwrap(),
            file(&["debian.org"])
        );
        std::fs::remove_file(&path).unwrap();

        // A file an earlier restricted boot left behind, under an environment that booted
        // unrestricted (or recorded nothing): its switch follows nothing, so it is not touched
        // and nothing claims an update.
        file(&["old.example"]).write(&path).unwrap();
        let stale = read();
        sync_egress(&held, Some(&unrestricted)).unwrap();
        sync_egress(&held, None).unwrap();
        assert_eq!(read(), stale);

        // The same lists, however spelt: left as they are.
        std::fs::write(&path, br#"{"allow_name":["debian.org"]}"#).unwrap();
        sync_egress(&held, Some(&restricted)).unwrap();
        assert_eq!(read(), br#"{"allow_name":["debian.org"]}"#);

        // Different lists, or a file that does not parse: replaced by the config's.
        file(&["github.com"]).write(&path).unwrap();
        sync_egress(&held, Some(&restricted)).unwrap();
        assert_eq!(
            serde_json::from_slice::<crate::switch::EgressFile>(&read()).unwrap(),
            file(&["debian.org"])
        );
        std::fs::write(&path, b"{\"allow_name\": [").unwrap();
        sync_egress(&held, Some(&restricted)).unwrap();
        assert_eq!(
            serde_json::from_slice::<crate::switch::EgressFile>(&read()).unwrap(),
            file(&["debian.org"])
        );

        // A config that no longer restricts leaves the running switch's lists alone.
        file(&["github.com"]).write(&path).unwrap();
        let before = read();
        sync_egress(&open, Some(&restricted)).unwrap();
        assert_eq!(read(), before);
    }
}
