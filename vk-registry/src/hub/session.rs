//! The registry's session with its hub: dial, the handshake every peer shares, then its
//! inventory, heartbeats, usage and reports, and the hub's desired state and commands, until
//! the connection is lost — and dial again, backing off, unless the hub refused the registry
//! for good.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures::StreamExt;
use tokio_tungstenite::tungstenite::Message;
use vk_hub_proto::RefusalCode;
use vk_hub_proto::registry::{HubRegistryMsg, RegistryMsg, Usage};
use vk_peer::session::{Permanent, Superseded, Ws};

use super::Link;

/// How long each step of a connection may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How often the inventory is looked at for a change.
const INVENTORY_EVERY: Duration = Duration::from_secs(60);

/// Redial delays: from the first to the longest, doubled in between.
const BACKOFF: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(60));

/// A session that lasted this long starts the backoff over.
const STABLE_SESSION: Duration = Duration::from_secs(60);

/// Keep a session with the hub for as long as `serve` runs.
pub(super) async fn hold(link: Arc<Link>) {
    let mut backoff = BACKOFF.0;
    loop {
        if link.left() {
            link.close_tokens();
            eprintln!("vk-registry: hub: this registry left its hub; no longer reporting to it");
            return;
        }
        let started = tokio::time::Instant::now();
        let outcome = tokio::select! {
            outcome = run(&link) => outcome,
            () = link.handed_over_is(true) => {
                eprintln!("vk-registry: hub: session left to the release");
                link.handed_over_is(false).await;
                // Taken back: a new session at once, no backoff, as nothing failed.
                continue;
            }
        };
        match outcome {
            Ok(()) => {}
            Err(e) if e.is::<Permanent>() => {
                eprintln!("vk-registry: hub: {e:#}; no longer reporting to it");
                return;
            }
            Err(e) => eprintln!("vk-registry: hub: session lost: {e:#}"),
        }
        if started.elapsed() >= STABLE_SESSION {
            backoff = BACKOFF.0;
        }
        tokio::time::sleep(vk_peer::jittered(backoff)).await;
        backoff = (backoff * 2).min(BACKOFF.1);
    }
}

/// A refusal from the hub as an error: [`Permanent`] when its code says so.
fn refusal(code: RefusalCode, reason: &str, dir: &std::path::Path) -> anyhow::Error {
    let mut message = format!(
        "the hub refused the session: {}",
        vk_hub_proto::display_safe(reason)
    );
    if matches!(code, RefusalCode::NotEnrolled | RefusalCode::Revoked) {
        message.push_str(&format!(
            " — the hub does not know this registry any more: `vk-registry leave` (removes {}) \
             and enroll again with `vk-registry join`",
            dir.display()
        ));
    }
    if code.is_permanent() {
        anyhow::Error::new(Permanent(message))
    } else if code == RefusalCode::Superseded {
        anyhow::Error::new(Superseded(message))
    } else {
        anyhow!(message)
    }
}

/// [`refusal`], with the hub tokens closed first when the hub no longer knows the registry.
pub(super) fn refused(link: &Link, code: RefusalCode, reason: &str) -> anyhow::Error {
    if matches!(code, RefusalCode::NotEnrolled | RefusalCode::Revoked) {
        link.close_tokens();
    }
    refusal(code, reason, &link.path)
}

/// One session, from dial to its end.
async fn run(link: &Arc<Link>) -> Result<()> {
    let hub = &link.enrollment.hub;
    let (mut ws, exported) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        vk_peer::session::connect(hub, &link.tls, vk_hub_proto::registry::SESSION_PATH),
    )
    .await
    .map_err(|_| anyhow!("connecting to {hub} timed out"))??;
    let hello = vk_peer::session::Hello {
        versions: vk_hub_proto::registry::PROTOCOL,
        id: &link.enrollment.registry_id,
        identity: &link.identity,
        incarnation: &link.incarnation,
        version: env!("CARGO_PKG_VERSION"),
    };
    let (heartbeat_secs, version) = vk_peer::session::handshake(
        &mut ws,
        &hello,
        exported.as_ref(),
        CONNECT_TIMEOUT,
        |code, reason| refused(link, code, reason),
    )
    .await?;
    confirm(link).await?;

    let beat = Duration::from_secs(u64::from(heartbeat_secs.clamp(1, 300)));
    let quiet = beat * 3;
    // Compare later inventories with the snapshot sent here.
    let mut sent_inventory = link.inventory();
    send(
        &mut ws,
        &RegistryMsg::Inventory(sent_inventory.clone()),
        beat,
    )
    .await?;
    // An older hub answers a delete's acknowledgment as recorded without storing it.
    let stores_deletes = version >= vk_hub_proto::registry::DELETES;
    // Keep the snapshots sent at connection time. Reading them again after the sends could hide
    // an intervening change. Send the report before the acknowledgments from the same snapshot.
    let (mut sent_report, unrecorded) = link.report_and_acks(stores_deletes);
    send(&mut ws, &RegistryMsg::Report(sent_report.clone()), beat).await?;
    // Replay the latest count if the queue is empty.
    let mut sent_usage = None;
    if link.next_count().is_none()
        && let Some(u) = usage_news(&mut sent_usage, link.usage())
    {
        send(&mut ws, &RegistryMsg::Usage(u), beat).await?;
    }
    send_counts(&mut ws, link, &mut sent_usage, beat).await?;
    for ack in unrecorded {
        send(&mut ws, &RegistryMsg::Ack(ack), beat).await?;
    }
    let mut heartbeat = tokio::time::interval(beat);
    let mut inventory = tokio::time::interval(INVENTORY_EVERY);
    let mut deadline = tokio::time::Instant::now() + quiet;
    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                if link.left() {
                    link.close_tokens();
                    return Err(Permanent("this registry left its hub".into()).into());
                }
                // Retry if the previous attempt could not save the trial's outcome.
                if link.persisted().trial.is_some() {
                    confirm(link).await?;
                }
                send(&mut ws, &RegistryMsg::Heartbeat(link.heartbeat()), beat).await?;
            }
            _ = inventory.tick() => {
                let now = link.inventory();
                if now != sent_inventory {
                    send(&mut ws, &RegistryMsg::Inventory(now.clone()), beat).await?;
                    sent_inventory = now;
                }
            }
            () = link.changed.notified() => {
                let (report, unrecorded) = link.report_and_acks(stores_deletes);
                if report != sent_report {
                    send(&mut ws, &RegistryMsg::Report(report.clone()), beat).await?;
                    sent_report = report;
                }
                send_counts(&mut ws, link, &mut sent_usage, beat).await?;
                for ack in unrecorded {
                    send(&mut ws, &RegistryMsg::Ack(ack), beat).await?;
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                bail!("nothing heard from the hub for {}s", quiet.as_secs());
            }
            frame = ws.next() => {
                let text = match frame {
                    None => bail!("the hub closed the connection"),
                    Some(Err(e)) => bail!("reading from the hub: {e}"),
                    Some(Ok(Message::Close(_))) => bail!("the hub closed the session"),
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(_)) => {
                        deadline = tokio::time::Instant::now() + quiet;
                        continue;
                    }
                };
                deadline = tokio::time::Instant::now() + quiet;
                match vk_peer::session::parse::<HubRegistryMsg>(text.as_str())? {
                    HubRegistryMsg::Desired(desired) => {
                        let link = link.clone();
                        tokio::task::spawn_blocking(move || link.apply_desired(desired))
                            .await
                            .context("applying desired state")??;
                    }
                    HubRegistryMsg::Command(command) => {
                        if !vk_hub_proto::valid_id(&command.id) {
                            bail!("the hub sent a command with a malformed ID");
                        }
                        let ack = match link.journaled(&command.id) {
                            Some((report, ack)) => {
                                if report != sent_report {
                                    send(&mut ws, &RegistryMsg::Report(report.clone()), beat)
                                        .await?;
                                    sent_report = report;
                                }
                                ack
                            }
                            None => link.command(command)?,
                        };
                        send(&mut ws, &RegistryMsg::Ack(ack), beat).await?;
                    }
                    // A command the hub forgot has nowhere left to store its outcome.
                    HubRegistryMsg::Recorded(ack) | HubRegistryMsg::Forgotten(ack) => {
                        // An ack stored twice costs no second save.
                        if link.persisted().records(&ack, stores_deletes) {
                            link.update(|p| p.recorded(&ack))?;
                        }
                    }
                    HubRegistryMsg::Refused { code, reason } => {
                        return Err(refused(link, code, &reason));
                    }
                }
            }
        }
    }
}

/// Try to confirm the running release once the hub accepts the session.
async fn confirm(link: &Arc<Link>) -> Result<()> {
    let link = link.clone();
    tokio::task::spawn_blocking(move || super::update::confirm(&link))
        .await
        .context("confirming the update")
}

async fn send(ws: &mut Ws, msg: &RegistryMsg, within: Duration) -> Result<()> {
    vk_peer::session::send(ws, msg, within).await
}

/// Drain pending counts oldest first. A failed send leaves the remaining counts queued
/// for the next session unless newer counts displace them.
async fn send_counts(
    ws: &mut Ws,
    link: &Link,
    sent_usage: &mut Option<Usage>,
    beat: Duration,
) -> Result<()> {
    while let Some(u) = link.next_count() {
        if let Some(news) = usage_news(sent_usage, Some(u.clone())) {
            send(ws, &RegistryMsg::Usage(news), beat).await?;
        }
        link.count_sent(&u);
    }
    Ok(())
}

/// Return and remember a changed count. Compare the whole count because same-second counts
/// share `at`.
fn usage_news(sent: &mut Option<Usage>, now: Option<Usage>) -> Option<Usage> {
    let now = now.filter(|u| sent.as_ref() != Some(u))?;
    *sent = Some(now.clone());
    Some(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session's first count is the one it sent; a second count, even within the same
    /// second, goes when it says something new.
    #[test]
    fn usage_goes_when_it_changes_within_a_second() {
        let usage = |tags| Usage {
            at: 7,
            tags,
            ..Usage::default()
        };
        let mut sent = None;
        assert_eq!(usage_news(&mut sent, None), None);
        assert_eq!(usage_news(&mut sent, Some(usage(2))), Some(usage(2)));
        assert_eq!(usage_news(&mut sent, Some(usage(2))), None);
        assert_eq!(usage_news(&mut sent, None), None);
        assert_eq!(usage_news(&mut sent, Some(usage(1))), Some(usage(1)));
        assert_eq!(sent, Some(usage(1)));
    }
}
