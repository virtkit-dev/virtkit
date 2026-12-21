//! Registry enrollment with registry tokens, the shared handshake, reporting, steering,
//! commands, updates restricted to `vk-registry` releases, and removal.

use vk_hub_proto::registry::{
    self as reg, GcPolicy, HubRegistryMsg, Inventory, Operation, RegistryMsg, Report,
};
use vk_hub_proto::{CommandAck, Outcome, RefusalCode};

use super::*;
use crate::registries;
use crate::store::{Program, TokenKind};

fn registry_token(hub: &Hub) -> String {
    hub.db
        .create_token_for(
            TokenKind::Registry,
            Duration::from_secs(60),
            None,
            "uid 0",
            now_secs(),
        )
        .unwrap()
        .0
}

/// `POST <path>` with `body`, by hand: the status and the body.
async fn post(addr: SocketAddr, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: hub\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = std::str::from_utf8(&resp[9..12]).unwrap().parse().unwrap();
    (status, resp[split + 4..].to_vec())
}

fn ask(token: &str, key: &Ed25519KeyPair) -> Vec<u8> {
    let public_key = key.public_key().as_ref();
    serde_json::to_vec(&EnrollRequest {
        token: token.to_string(),
        public_key: vk_hub_proto::to_hex(public_key),
        signature: vk_hub_proto::to_hex(
            key.sign(&vk_hub_proto::enroll_message(token, public_key))
                .as_ref(),
        ),
        hostname: "reg-1".into(),
    })
    .unwrap()
}

async fn enrolled_registry(addr: SocketAddr, hub: &Hub, key: &Ed25519KeyPair) -> String {
    let (status, body) = post(addr, reg::ENROLL_PATH, &ask(&registry_token(hub), key)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice::<reg::EnrollResponse>(&body)
        .unwrap()
        .registry_id
}

async fn dial_registry(addr: SocketAddr) -> Client {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let url = format!("ws://{addr}{}", reg::SESSION_PATH);
    tokio_tungstenite::client_async(url, Box::new(stream) as Box<dyn server::Stream>)
        .await
        .unwrap()
        .0
}

/// Hello, challenge and auth as a registry; what the hub answered.
async fn open_registry(ws: &mut Client, id: &str, key: &Ed25519KeyPair) -> HubMsg {
    open_registry_at(ws, id, key, reg::PROTOCOL).await
}

/// [`open_registry`] as a registry speaking `offered`.
async fn open_registry_at(
    ws: &mut Client,
    id: &str,
    key: &Ed25519KeyPair,
    offered: vk_hub_proto::VersionRange,
) -> HubMsg {
    send(ws, &hello(id, &"1".repeat(32), offered)).await;
    let HubMsg::Challenge {
        version,
        versions,
        nonce,
    } = receive(ws).await
    else {
        panic!("expected a challenge");
    };
    assert_eq!((version, versions), (offered.max, reg::PROTOCOL));
    let nonce = vk_hub_proto::from_hex(&nonce).unwrap();
    let signature = key.sign(&vk_hub_proto::auth_message(
        &nonce,
        id,
        &"1".repeat(32),
        offered,
        versions,
        version,
        vk_hub_proto::Channel::Plaintext,
    ));
    send(
        ws,
        &NodeMsg::Auth {
            signature: vk_hub_proto::to_hex(signature.as_ref()),
        },
    )
    .await;
    receive(ws).await
}

/// A registry's session, welcomed.
async fn session(addr: SocketAddr, id: &str, key: &Ed25519KeyPair) -> Client {
    session_at(addr, id, key, reg::PROTOCOL).await
}

/// [`session`] as a registry speaking `offered`.
async fn session_at(
    addr: SocketAddr,
    id: &str,
    key: &Ed25519KeyPair,
    offered: vk_hub_proto::VersionRange,
) -> Client {
    let mut ws = dial_registry(addr).await;
    assert!(matches!(
        open_registry_at(&mut ws, id, key, offered).await,
        HubMsg::Welcome { .. }
    ));
    ws
}

/// The code of the refusal that ends the session, past what came before it.
async fn refusal(ws: &mut Client) -> RefusalCode {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), ws.next())
            .await
            .unwrap()
        {
            Some(Ok(Message::Text(t))) => {
                if let Ok(HubRegistryMsg::Refused { code, .. }) = serde_json::from_str(t.as_str()) {
                    return code;
                }
            }
            Some(Ok(_)) => {}
            _ => panic!("the session ended without a refusal"),
        }
    }
}

/// Hear nothing but pings for a second.
async fn quiet(ws: &mut Client) {
    let heard = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                other => return other,
            }
        }
    })
    .await;
    assert!(heard.is_err(), "heard {heard:?}");
}

async fn tell(ws: &mut Client, msg: &RegistryMsg) {
    ws.send(Message::text(serde_json::to_string(msg).unwrap()))
        .await
        .unwrap();
}

async fn hear(ws: &mut Client) -> HubRegistryMsg {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(t) => return serde_json::from_str(t.as_str()).unwrap(),
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("unexpected frame {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registry_enrolls_with_a_registry_token_only() {
    let (addr, hub) = start().await;
    let key = keypair();
    // A node's token does not enroll a registry, and is not spent by trying.
    let node_token = token(&hub);
    let (status, _) = post(addr, reg::ENROLL_PATH, &ask(&node_token, &key)).await;
    assert_eq!(status, 403);
    // Nor a registry's a node.
    let registry = registry_token(&hub);
    let (status, _) = enroll(addr, &registry, &key).await;
    assert_eq!(status, 403);
    let (status, body) = post(addr, reg::ENROLL_PATH, &ask(&registry, &key)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let id = serde_json::from_slice::<reg::EnrollResponse>(&body)
        .unwrap()
        .registry_id;
    // Spent.
    let (status, _) = post(addr, reg::ENROLL_PATH, &ask(&registry, &key)).await;
    assert_eq!(status, 403);
    // The same key with a new token is the same registry.
    assert_eq!(enrolled_registry(addr, &hub, &key).await, id);
    assert_eq!(hub.db.registry(&id).unwrap().unwrap().hostname, "reg-1");
    assert!(hub.db.node(&id).unwrap().is_none());
    // The node token still enrolls a node.
    let (status, _) = enroll(addr, &node_token, &keypair()).await;
    assert_eq!(status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registry_reports_and_is_steered_over_its_session() {
    let (addr, hub) = start().await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;

    // A node's session is not a registry's, nor the reverse.
    let mut ws = dial(addr).await;
    send(&mut ws, &hello(&id, &"2".repeat(32), PROTOCOL)).await;
    let HubMsg::Refused { code, .. } = receive(&mut ws).await else {
        panic!("a registry opened a node's session");
    };
    assert_eq!(code, RefusalCode::NotEnrolled);

    let mut ws = dial_registry(addr).await;
    assert!(matches!(
        open_registry(&mut ws, &id, &key).await,
        HubMsg::Welcome { .. }
    ));
    let inventory = Inventory {
        hostname: "reg-1".into(),
        version: "0.88.0".into(),
        mode: "accounts".into(),
        allow: vec![reg::ALLOW_READ_ONLY.into(), reg::ALLOW_GC.into()],
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(inventory.clone())).await;
    tell(&mut ws, &RegistryMsg::Report(Report::default())).await;
    eventually(|| {
        hub.db
            .registry(&id)
            .unwrap()
            .is_some_and(|r| r.inventory.as_ref() == Some(&inventory) && r.report.is_some())
    })
    .await;
    assert!(registries::views(&hub).unwrap()[0].connected);

    // Desired state reaches it once set.
    registries::read_only(&hub, "uid 0", &id, Some(true)).unwrap();
    let HubRegistryMsg::Desired(desired) = hear(&mut ws).await else {
        panic!("expected desired state");
    };
    assert_eq!(desired.read_only, Some(true));
    let schedule = GcPolicy {
        every_secs: 86_400,
        retention_days: 30,
        grace_days: 1,
    };
    assert!(
        registries::gc_schedule(
            &hub,
            "uid 0",
            &id,
            Some(GcPolicy {
                every_secs: 60,
                ..schedule
            })
        )
        .is_err()
    );
    registries::gc_schedule(&hub, "uid 0", &id, Some(schedule)).unwrap();
    let HubRegistryMsg::Desired(desired) = hear(&mut ws).await else {
        panic!("expected desired state");
    };
    assert_eq!(
        (desired.read_only, desired.gc),
        (Some(true), Some(schedule))
    );
    tell(
        &mut ws,
        &RegistryMsg::Report(Report {
            applied: Some(desired.generation),
            read_only: true,
            gc: Some(schedule),
            ..Report::default()
        }),
    )
    .await;

    // A command, its ack recorded and answered.
    let command = registries::gc(&hub, "uid 0", &id, 30, 1, true).unwrap();
    let HubRegistryMsg::Command(sent) = hear(&mut ws).await else {
        panic!("expected a command");
    };
    assert_eq!(sent, command);
    let ack = CommandAck {
        id: command.id.clone(),
        outcome: Outcome::Done,
    };
    tell(&mut ws, &RegistryMsg::Ack(ack.clone())).await;
    assert_eq!(hear(&mut ws).await, HubRegistryMsg::Recorded(ack));
    eventually(|| hub.db.registry_commands(&id).unwrap()[0].outcome == Some(Outcome::Done)).await;

    // An unknown release is refused.
    let err = registries::update(&hub, "uid 0", &id, "abcdabcd").unwrap_err();
    assert!(format!("{err:#}").contains("no release"), "{err:#}");

    // Removed: its session ends, refused.
    assert!(registries::remove(&hub, "uid 0", &id).unwrap());
    assert_eq!(refusal(&mut ws).await, RefusalCode::Revoked);
    let audit = hub.db.audits(Some(&id), 50).unwrap();
    assert!(
        audit.iter().any(|a| a.event.contains("removed registry")),
        "{audit:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registry_downloads_only_the_vk_registry_release_it_updates_to() {
    let (dir, addr, hub) = start_releases("registry-release", None).await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let vk = add_release(&hub, &dir, &fake_vk("0.89.0"), "0.89.0").unwrap();
    let file = dir.join("vk-registry");
    std::fs::write(&file, fake_vk("0.90.0")).unwrap();
    let release = releases::add(&hub, "uid 0", &file, Program::Registry, "0.90.0", None).unwrap();
    assert_eq!(release.row.program(), "vk-registry");

    // Nodes do not update to it, nor registries to a vk.
    let node = enrolled(addr, &hub, &keypair()).await;
    assert!(crate::ops::update(&hub, "uid 0", &node, &release.sha256, false).is_err());
    assert!(crate::ops::plan_rollout(&hub, &rollout_plan(&release.sha256, false, 0)).is_err());
    assert!(registries::update(&hub, "uid 0", &id, &vk.sha256).is_err());

    let headers = |sha: &str| {
        let digest = vk_hub_proto::from_hex_lower::<{ vk_hub_proto::SHA256_LEN }>(sha).unwrap();
        let at = now_secs();
        let message =
            vk_hub_proto::download_message(&id, &digest, at, vk_hub_proto::Channel::Plaintext);
        vec![
            (reg::REGISTRY_HEADER, id.clone()),
            (vk_hub_proto::TIME_HEADER, at.to_string()),
            (
                vk_hub_proto::SIGNATURE_HEADER,
                vk_hub_proto::to_hex(key.sign(&message).as_ref()),
            ),
        ]
    };
    let path = format!("{}{}", reg::RELEASE_PATH, release.sha256);
    // Not before an update to it is under way.
    let (status, _) = get_with(addr, &path, &headers(&release.sha256)).await;
    assert_eq!(status, 403);
    let command = registries::update(&hub, "uid 0", &id, &release.sha256[..8]).unwrap();
    assert!(
        matches!(command.op, Operation::Update { ref sha256, .. } if *sha256 == release.sha256)
    );
    let (status, body) = get_with(addr, &path, &headers(&release.sha256)).await;
    assert_eq!(status, 200);
    assert_eq!(body, fake_vk("0.90.0"));
    // A node's path does not serve it to a registry, nor is it removed under the update.
    let (status, _) = get_with(
        addr,
        &format!("{}{}", vk_hub_proto::RELEASE_PATH, release.sha256),
        &headers(&release.sha256),
    )
    .await;
    assert_eq!(status, 401);
    assert!(releases::remove(&hub, "uid 0", &release.sha256).is_err());
    // A second update waits for the first.
    assert!(registries::update(&hub, "uid 0", &id, &release.sha256).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Refuse an update before sending when the registry's inventory reports that `[hub] allow`
/// lacks `update`, or requires signatures and the release is unsigned.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_a_registry_would_refuse_is_not_sent() {
    let (dir, addr, hub) = start_releases("registry-refusal", None).await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let mut ws = session(addr, &id, &key).await;
    let file = dir.join("vk-registry");
    std::fs::write(&file, fake_vk("0.90.0")).unwrap();
    let release = releases::add(&hub, "uid 0", &file, Program::Registry, "0.90.0", None).unwrap();
    for (allow, requires_signed, want) in [
        (
            vec!["gc".to_string()],
            false,
            "its [hub] allow lacks update",
        ),
        (
            vec![reg::ALLOW_UPDATE.to_string()],
            true,
            "takes only signed releases",
        ),
    ] {
        let inventory = Inventory {
            allow: allow.clone(),
            requires_signed,
            ..Inventory::default()
        };
        tell(&mut ws, &RegistryMsg::Inventory(inventory)).await;
        eventually(|| {
            hub.db.registry(&id).unwrap().is_some_and(|r| {
                r.inventory
                    .as_ref()
                    .is_some_and(|i| i.requires_signed == requires_signed && i.allow == allow)
            })
        })
        .await;
        let err = registries::update(&hub, "uid 0", &id, &release.sha256).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{err:#}");
    }
    assert!(hub.db.registry_commands(&id).unwrap().is_empty());

    // Once it says it would take it, it is sent.
    let inventory = Inventory {
        allow: vec![reg::ALLOW_UPDATE.to_string()],
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(inventory)).await;
    eventually(|| {
        hub.db
            .registry(&id)
            .unwrap()
            .is_some_and(|r| r.inventory.as_ref().is_some_and(|i| !i.requires_signed))
    })
    .await;
    registries::update(&hub, "uid 0", &id, &release.sha256).unwrap();
    assert_eq!(hub.db.registry_commands(&id).unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a registry reports of itself — its inventory and reports — reaches `/updates`, which
/// follows [`Hub::touch`]; its heartbeats do not.
#[tokio::test(flavor = "multi_thread")]
async fn pages_follow_registry_reports_not_heartbeats() {
    let (addr, hub) = start().await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let mut ws = session(addr, &id, &key).await;
    let mut touched = hub.subscribe_touched();
    // A heartbeat, stored once the session's connecting has touched the pages, touches nothing.
    let heartbeat = reg::Heartbeat {
        store_free_bytes: 42,
        ..reg::Heartbeat::default()
    };
    tell(&mut ws, &RegistryMsg::Heartbeat(heartbeat)).await;
    eventually(|| {
        hub.db
            .registry(&id)
            .unwrap()
            .is_some_and(|r| r.heartbeat.is_some_and(|h| h.store_free_bytes == 42))
    })
    .await;
    touched.borrow_and_update();
    tell(&mut ws, &RegistryMsg::Heartbeat(reg::Heartbeat::default())).await;
    eventually(|| {
        hub.db
            .registry(&id)
            .unwrap()
            .is_some_and(|r| r.heartbeat.is_some_and(|h| h.store_free_bytes == 0))
    })
    .await;
    assert!(
        !touched.has_changed().unwrap(),
        "a heartbeat touched the pages"
    );
    let inventory = Inventory {
        version: "0.90.0".into(),
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(inventory)).await;
    tokio::time::timeout(Duration::from_secs(30), touched.changed())
        .await
        .expect("an inventory touches the pages")
        .unwrap();
}

/// The hub combines registry heartbeat counters with host inventory in the same usage series
/// format as nodes. Removing the registry clears its last hour.
#[tokio::test(flavor = "multi_thread")]
async fn a_registry_s_heartbeats_record_its_host_usage() {
    let (addr, hub) = start().await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let mut ws = session(addr, &id, &key).await;
    let source = crate::usage::Source::registry(&id);
    let inventory = Inventory {
        host: Some(vk_hub_proto::Host {
            cpus: 4,
            mem_total_mib: Some(8192),
            nics: Some(vec![vk_hub_proto::Nic {
                name: "eth0".into(),
                speed_mbps: Some(1000),
            }]),
        }),
        store_device: Some("8:1".into()),
        store_size_bytes: 100,
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(inventory)).await;
    let every = u64::try_from(hub.heartbeat.as_millis()).unwrap();
    for (i, n) in [0u64, 10].into_iter().enumerate() {
        let heartbeat = reg::Heartbeat {
            store_free_bytes: 42,
            store_unreadable: false,
            connections: 3,
            max_connections: 8,
            uploads: 1,
            locks: 2,
            mem_available_mib: Some(6144),
            usage: Some(vk_hub_proto::Usage {
                boot_id: "b".into(),
                boottime_ms: 1000 + every * i as u64,
                cpu: Some(vk_hub_proto::CpuTicks {
                    user: n,
                    idle: 3 * n,
                    ..Default::default()
                }),
                disks: Some(vec![vk_hub_proto::DiskCounters {
                    device: "8:1".into(),
                    write_sectors: 2048 * n,
                    ..Default::default()
                }]),
                nics: Some(vec![vk_hub_proto::NicCounters {
                    name: "eth0".into(),
                    tx_bytes: 1000 * n,
                    ..Default::default()
                }]),
                ..Default::default()
            }),
        };
        tell(&mut ws, &RegistryMsg::Heartbeat(heartbeat)).await;
    }
    eventually(|| hub.usage.samples(&source, std::time::Instant::now()).len() == 2).await;
    let samples = hub.usage.samples(&source, std::time::Instant::now());
    let last = &samples[1];
    assert!(last.joined);
    assert_eq!(last.cpu.unwrap().busy, 0.25);
    assert_eq!((last.cpus, last.mem_total_mib), (Some(4), Some(8192)));
    assert_eq!(last.mem_available_mib, Some(6144));
    assert_eq!(&*last.disks[0].device, "8:1");
    assert_eq!(last.nics[0].speed_mbps, Some(1000));
    // The node series stays empty. The registry row keeps its load fields without the counters.
    let node = crate::usage::Source::node(&id);
    assert!(
        hub.usage
            .samples(&node, std::time::Instant::now())
            .is_empty()
    );
    eventually(|| {
        hub.db.registry(&id).unwrap().is_some_and(|r| {
            r.heartbeat
                .is_some_and(|h| h.store_free_bytes == 42 && h.usage.is_none())
        })
    })
    .await;
    // Removing the registry leaves a node's usage under the same ID alone.
    let usage = vk_hub_proto::Usage {
        boot_id: "b".into(),
        ..Default::default()
    };
    let gauges = crate::usage::Gauges::default();
    let now = std::time::Instant::now();
    hub.usage
        .record(&node, usage, gauges, now, hub.heartbeat)
        .unwrap();
    assert!(registries::remove(&hub, "uid 0", &id).unwrap());
    assert!(hub.usage.samples(&source, now).is_empty());
    assert_eq!(hub.usage.samples(&node, now).len(), 1);
}

/// What an operator confirmed is sent only while the hub holds the release as shown and the
/// registry runs the version shown.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirmed_registry_update_is_sent_only_as_shown() {
    let (dir, addr, hub) = start_releases("registry-shown", None).await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let mut ws = session(addr, &id, &key).await;
    let inventory = Inventory {
        allow: vec![reg::ALLOW_UPDATE.to_string()],
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(inventory)).await;
    eventually(|| {
        hub.db
            .registry(&id)
            .unwrap()
            .is_some_and(|r| r.inventory.is_some())
    })
    .await;
    let file = dir.join("vk-registry");
    std::fs::write(&file, fake_vk("0.90.0")).unwrap();
    let release = releases::add(&hub, "uid 0", &file, Program::Registry, "0.90.0", None).unwrap();
    // Removed and added again, signed: not the release shown.
    assert!(releases::remove(&hub, "uid 0", &release.sha256).unwrap());
    let signature = vk_hub_proto::to_base64(&[7u8; vk_hub_proto::SIGNATURE_LEN]);
    releases::add(
        &hub,
        "uid 0",
        &file,
        Program::Registry,
        "0.90.0",
        Some(signature),
    )
    .unwrap();
    let running = Some("");
    let err = registries::update_as_shown(&hub, "uid 0", &id, &release, running).unwrap_err();
    assert!(
        format!("{err:#}").contains("changed since it was shown"),
        "{err:#}"
    );
    let shown = hub.db.resolve_release(&release.sha256).unwrap();
    // Nor while the registry runs another version than the one shown.
    let err = registries::update_as_shown(&hub, "uid 0", &id, &shown, Some("0.89.0")).unwrap_err();
    assert!(
        format!("{err:#}").contains("changed version since"),
        "{err:#}"
    );
    assert!(hub.db.registry_commands(&id).unwrap().is_empty());
    registries::update_as_shown(&hub, "uid 0", &id, &shown, running).unwrap();
    assert_eq!(hub.db.registry_commands(&id).unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_registry_says_is_stored_display_safe() {
    let (addr, hub) = start().await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let mut ws = session(addr, &id, &key).await;
    let inventory = Inventory {
        hostname: "reg\u{1b}[2J".into(),
        version: "1\u{202e}".into(),
        upstreams: vec!["u\n".into(); reg::MAX_NAMES + 1],
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(inventory)).await;
    let report = Report {
        last_gc: Some(reg::GcRun {
            command: Some("not an id".into()),
            error: Some("e\u{7}".into()),
            ..reg::GcRun::default()
        }),
        refused: vec!["gc\r".into()],
        ..Report::default()
    };
    tell(&mut ws, &RegistryMsg::Report(report)).await;
    eventually(|| {
        hub.db
            .registry(&id)
            .unwrap()
            .is_some_and(|r| r.report.is_some())
    })
    .await;
    let row = hub.db.registry(&id).unwrap().unwrap();
    assert_eq!(row.hostname, "reg[2J");
    let inventory = row.inventory.unwrap();
    assert_eq!(inventory.version, "1");
    assert_eq!(inventory.upstreams, vec!["u".to_string(); reg::MAX_NAMES]);
    let report = row.report.unwrap();
    let gc = report.last_gc.unwrap();
    assert_eq!((gc.command, gc.error.as_deref()), (None, Some("e")));
    assert_eq!(report.refused, vec!["gc".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_session_supersedes_the_first() {
    let (addr, hub) = start().await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let mut first = session(addr, &id, &key).await;
    let _second = session(addr, &id, &key).await;
    assert_eq!(refusal(&mut first).await, RefusalCode::Superseded);
}

#[tokio::test(flavor = "multi_thread")]
async fn commands_wait_for_a_report_and_go_once_per_session() {
    let (addr, hub) = start().await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let mut ws = session(addr, &id, &key).await;
    tell(&mut ws, &RegistryMsg::Inventory(Inventory::default())).await;
    let command = registries::gc(&hub, "uid 0", &id, 30, 1, false).unwrap();
    // Nothing before its first report.
    quiet(&mut ws).await;
    tell(&mut ws, &RegistryMsg::Report(Report::default())).await;
    assert_eq!(
        hear(&mut ws).await,
        HubRegistryMsg::Command(command.clone())
    );
    // A later sync sends the new desired state, not the command again.
    registries::read_only(&hub, "uid 0", &id, Some(true)).unwrap();
    let HubRegistryMsg::Desired(desired) = hear(&mut ws).await else {
        panic!("expected desired state");
    };
    let applied = Report {
        applied: Some(desired.generation),
        read_only: true,
        ..Report::default()
    };
    tell(&mut ws, &RegistryMsg::Report(applied.clone())).await;
    quiet(&mut ws).await;
    // Asking again what it already asks changes nothing.
    assert_eq!(
        registries::read_only(&hub, "uid 0", &id, Some(true)).unwrap(),
        None
    );
    // Unacknowledged, it goes again in the next session.
    drop(ws);
    let mut ws = session(addr, &id, &key).await;
    tell(&mut ws, &RegistryMsg::Report(applied)).await;
    assert_eq!(hear(&mut ws).await, HubRegistryMsg::Command(command));
}

/// An outcome for a command the hub does not keep is answered as forgotten, not recorded;
/// as recorded to a registry at version 1, which knows no other answer.
#[tokio::test(flavor = "multi_thread")]
async fn an_outcome_for_a_command_the_hub_forgot_is_not_recorded() {
    let (addr, hub) = start().await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let stray = CommandAck {
        id: "forgotten".into(),
        outcome: Outcome::Done,
    };
    let mut ws = session(addr, &id, &key).await;
    tell(&mut ws, &RegistryMsg::Ack(stray.clone())).await;
    assert_eq!(
        hear(&mut ws).await,
        HubRegistryMsg::Forgotten(stray.clone())
    );
    assert!(hub.db.registry_commands(&id).unwrap().is_empty());
    drop(ws);
    let v1 = vk_hub_proto::VersionRange { min: 1, max: 1 };
    let mut ws = session_at(addr, &id, &key, v1).await;
    tell(&mut ws, &RegistryMsg::Ack(stray.clone())).await;
    assert_eq!(hear(&mut ws).await, HubRegistryMsg::Recorded(stray));
}

/// A delete is issued only to a registry that says it takes deletes and lists delete in its
/// `[hub] allow`, and goes only to a session whose registry says it takes them.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_goes_only_to_a_registry_that_takes_it() {
    let (addr, hub) = start().await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let mut ws = session(addr, &id, &key).await;
    let repository = || registries::Deletion::Repository {
        name: "team/app".into(),
    };
    let reported = |deletes: bool| {
        let hub = hub.clone();
        let id = id.clone();
        move || {
            hub.db
                .registry(&id)
                .unwrap()
                .and_then(|r| r.inventory)
                .is_some_and(|i| i.deletes == deletes)
        }
    };
    let older = Inventory {
        allow: vec![reg::ALLOW_DELETE.into()],
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(older.clone())).await;
    tell(&mut ws, &RegistryMsg::Report(Report::default())).await;
    wait_until(reported(false)).await;
    let refused = registries::delete(&hub, "uid 0", &id, repository()).unwrap_err();
    assert!(
        format!("{refused:#}").contains("cannot delete"),
        "{refused:#}"
    );

    let unallowed = Inventory {
        deletes: true,
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(unallowed)).await;
    wait_until(reported(true)).await;
    let refused = registries::delete(&hub, "uid 0", &id, repository()).unwrap_err();
    assert!(
        format!("{refused:#}").contains("lacks delete"),
        "{refused:#}"
    );

    let taking = Inventory {
        deletes: true,
        ..older.clone()
    };
    tell(&mut ws, &RegistryMsg::Inventory(taking.clone())).await;
    wait_until(|| {
        hub.db
            .registry(&id)
            .unwrap()
            .is_some_and(|r| r.takes_deletes())
    })
    .await;
    let bad = registries::Deletion::Flat {
        prefix: "../x".into(),
    };
    assert!(registries::delete(&hub, "uid 0", &id, bad).is_err());
    // Names the registry would refuse are refused here too.
    for name in ["team/tags".to_string(), vec!["a"; 17].join("/")] {
        let bad = registries::Deletion::Repository { name };
        assert!(registries::delete(&hub, "uid 0", &id, bad).is_err());
    }
    let many = |names: Vec<String>| registries::Deletion::Repositories { names };
    for names in [
        vec![],
        vec!["a/b".to_string(), "a/tags".to_string()],
        vec!["a/b".to_string(), "a/b".to_string()],
        (0..=reg::MAX_DELETE_NAMES)
            .map(|i| format!("r/{i}"))
            .collect(),
    ] {
        assert!(registries::delete(&hub, "uid 0", &id, many(names)).is_err());
    }
    let command = registries::delete(&hub, "uid 0", &id, repository()).unwrap();
    assert_eq!(
        command.op,
        Operation::DeleteRepository {
            name: "team/app".into()
        }
    );
    assert_eq!(
        hear(&mut ws).await,
        HubRegistryMsg::Command(command.clone())
    );
    // Unacknowledged, it waits for a session whose registry takes it again.
    drop(ws);
    let mut ws = session(addr, &id, &key).await;
    tell(&mut ws, &RegistryMsg::Inventory(older)).await;
    tell(&mut ws, &RegistryMsg::Report(Report::default())).await;
    quiet(&mut ws).await;
    tell(&mut ws, &RegistryMsg::Inventory(taking)).await;
    assert_eq!(hear(&mut ws).await, HubRegistryMsg::Command(command));
}

/// Wait up to thirty seconds for `done`.
async fn wait_until(mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn db_registry(hub: &Hub) -> String {
    let crate::store::RegistryEnrollment::Enrolled { id } = hub
        .db
        .enroll_registry(&registry_token(hub), "aa", "reg-1", "peer p", 1)
        .unwrap()
    else {
        panic!("expected an enrollment");
    };
    id
}

fn usage_at(at: u64) -> crate::store::RegistryWrite {
    crate::store::RegistryWrite::Usage(reg::Usage {
        at,
        stored_bytes: at * 10,
        ..reg::Usage::default()
    })
}

fn gc_at(at: u64, dry_run: bool, command: Option<&str>) -> crate::store::RegistryWrite {
    crate::store::RegistryWrite::Report(Report {
        last_gc: Some(reg::GcRun {
            at,
            dry_run,
            command: command.map(str::to_string),
            bytes_freed: 7,
            ..reg::GcRun::default()
        }),
        ..Report::default()
    })
}

/// When each of registry `id`'s recorded counts was taken.
fn counted(db: &crate::store::Db, id: &str) -> Vec<u64> {
    let counts = db.registry_counts(id, 0, u64::MAX).unwrap();
    counts.iter().map(|c| c.at).collect()
}

/// Registry `id`'s recorded gc runs, by start and command.
fn collected(db: &crate::store::Db, id: &str) -> Vec<(u64, Option<String>)> {
    let runs = db.registry_gc_runs(id, 0, u64::MAX).unwrap();
    runs.into_iter().map(|g| (g.at, g.command)).collect()
}

/// Registry `id`'s last gc run that was not a dry run, as of `now`, by start and command.
fn last_gc(db: &crate::store::Db, id: &str, now: u64) -> Option<(u64, Option<String>)> {
    let gc = db.last_registry_gc(id, now).unwrap();
    gc.map(|g| (g.at, g.command))
}

/// A count is recorded once by when it was taken, and a gc run that was not a dry run once
/// by its start and command: reports received again or replayed out of order add nothing,
/// two runs started in the same second are both kept, and an older count does not replace
/// the row's latest.
#[test]
fn a_registry_s_counts_and_gc_runs_are_recorded_once() {
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    let write = |w| hub.db.record_registry(&id, w, 100_000).unwrap();
    for at in [10, 10, 20, 10] {
        write(usage_at(at));
    }
    assert_eq!(counted(&hub.db, &id), [10, 20]);
    let row = hub.db.registry(&id).unwrap().unwrap();
    assert_eq!(row.usage.map(|u| u.at), Some(20));

    write(gc_at(99_000, false, None));
    write(gc_at(99_000, false, None));
    // A dry run in the same second is not recorded; a run by command in it is.
    write(gc_at(99_000, true, Some("b")));
    write(gc_at(99_000, false, Some("b")));
    // Replayed: the run by command stays the last.
    write(gc_at(99_000, false, None));
    let b = Some("b".to_string());
    assert_eq!(last_gc(&hub.db, &id, 100_000), Some((99_000, b.clone())));
    // An older run first heard of.
    write(gc_at(10, false, None));
    assert_eq!(
        collected(&hub.db, &id),
        [(10, None), (99_000, None), (99_000, b.clone())]
    );
    assert_eq!(last_gc(&hub.db, &id, 100_000), Some((99_000, b)));
    // A dry run after them leaves the last real one.
    write(gc_at(99_500, true, None));
    assert_eq!(last_gc(&hub.db, &id, 100_000).map(|g| g.0), Some(99_000));
}

/// A count or gc stamped well ahead of the hub's clock is recorded, but never taken for the
/// latest over one that is not, and does not let an older one in again.
#[test]
fn a_registry_s_reports_from_the_future_are_kept_but_not_latest() {
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    let write = |w| hub.db.record_registry(&id, w, 100_000).unwrap();
    // Within the skew allowed, then far ahead.
    write(gc_at(100_200, false, None));
    write(gc_at(200_000, false, None));
    assert_eq!(last_gc(&hub.db, &id, 100_000).map(|g| g.0), Some(100_200));
    write(gc_at(100_250, false, None));
    write(gc_at(100_200, false, None));
    assert_eq!(last_gc(&hub.db, &id, 100_000).map(|g| g.0), Some(100_250));
    assert_eq!(
        collected(&hub.db, &id)
            .iter()
            .map(|g| g.0)
            .collect::<Vec<_>>(),
        [100_200, 100_250, 200_000]
    );
    // Once the clock gets there, it is the latest.
    assert_eq!(last_gc(&hub.db, &id, 200_000).map(|g| g.0), Some(200_000));

    let latest = || hub.db.registry(&id).unwrap().unwrap().usage.map(|u| u.at);
    write(usage_at(99_000));
    write(usage_at(200_000));
    assert_eq!(latest(), Some(99_000));
    write(usage_at(99_500));
    write(usage_at(99_000));
    assert_eq!(latest(), Some(99_500));
    assert_eq!(counted(&hub.db, &id), [99_000, 99_500, 200_000]);
    // Read later, the latest count is the one the history ranks latest then, whatever the
    // row received: every reader of the registry sees the same.
    let as_of = |now| {
        let row = hub.db.registry(&id).unwrap().unwrap();
        let (row, _) = hub.db.registry_as_of(&id, row, now).unwrap();
        row.usage.map(|u| (u.at, u.stored_bytes))
    };
    assert_eq!(as_of(100_000), Some((99_500, 995_000)));
    assert_eq!(as_of(200_000), Some((200_000, 2_000_000)));
    let count = |now| {
        hub.db
            .latest_registry_count(&id, now)
            .unwrap()
            .map(|c| c.at)
    };
    assert_eq!(
        (count(100_000), count(200_000)),
        (Some(99_500), Some(200_000))
    );
}

/// Whichever count ranks latest when read, the row's usage is that count: its repositories
/// and flat stores only if the row holds that count, its totals alone otherwise.
#[test]
fn a_registry_s_latest_count_reads_as_one_count() {
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    let count = |at, name: &str| {
        crate::store::RegistryWrite::Usage(reg::Usage {
            at,
            stored_bytes: at,
            repos: vec![reg::RepoUsage {
                name: name.into(),
                tags: 1,
                bytes: 1,
                manifests: None,
                blobs: None,
            }],
            flat: vec![reg::FlatUsage {
                prefix: name.into(),
                ..reg::FlatUsage::default()
            }],
            flat_unreadable: Some(false),
            ..reg::Usage::default()
        })
    };
    // Far ahead on receipt, then one that is not: the row holds the second.
    hub.db
        .record_registry(&id, count(200_000, "ahead"), 100_000)
        .unwrap();
    hub.db
        .record_registry(&id, count(99_000, "now"), 100_000)
        .unwrap();
    let as_of = |now| {
        let row = hub.db.registry(&id).unwrap().unwrap();
        let (row, latest) = hub.db.registry_as_of(&id, row, now).unwrap();
        let u = row.usage.unwrap();
        let names = |n: Vec<String>| n.join(",");
        (
            u.stored_bytes,
            names(u.repos.into_iter().map(|r| r.name).collect()),
            names(u.flat.into_iter().map(|f| f.prefix).collect()),
            latest.map(|c| c.stored_bytes),
        )
    };
    let now = |s: &str| s.to_string();
    assert_eq!(
        as_of(100_000),
        (99_000, now("now"), now("now"), Some(99_000))
    );
    assert_eq!(as_of(200_000), (200_000, now(""), now(""), Some(200_000)));
}

/// A row read before an older registry replaced its count in the same second still reads
/// as the replacement: its details never pair with the replacement's totals.
#[test]
fn a_count_replaced_after_its_row_was_read_reads_as_the_replacement() {
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    let count = |stored_bytes, name: &str| {
        crate::store::RegistryWrite::Usage(reg::Usage {
            at: 99_000,
            stored_bytes,
            repos: vec![reg::RepoUsage {
                name: name.into(),
                tags: 1,
                bytes: 1,
                manifests: None,
                blobs: None,
            }],
            ..reg::Usage::default()
        })
    };
    hub.db
        .record_registry(&id, count(1, "first"), 99_000)
        .unwrap();
    let read_before = hub.db.registry(&id).unwrap().unwrap();
    hub.db
        .record_registry(&id, count(2, "second"), 99_000)
        .unwrap();
    let (row, latest) = hub.db.registry_as_of(&id, read_before, 99_000).unwrap();
    let u = row.usage.unwrap();
    assert_eq!((u.stored_bytes, u.repos[0].name.as_str()), (2, "second"));
    assert_eq!(latest.map(|c| c.stored_bytes), Some(2));
}

/// A count stamped ahead of when it was received thins by its receipt, so counts of one
/// period need not be next to each other: the period keeps one all the same.
#[test]
fn a_thinning_period_keeps_one_count_out_of_order_too() {
    const DAY: u64 = 86_400;
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    let now = 2000 * DAY;
    let t = now - 3 * DAY;
    // In t's quarter hour; stamped in it but received an hour before; in it again.
    for (at, received) in [(t, t), (t + 60, t - 3600), (t + 120, t + 120)] {
        hub.db.record_registry(&id, usage_at(at), received).unwrap();
    }
    hub.db.prune_registry_history(now).unwrap();
    assert_eq!(counted(&hub.db, &id), [t + 60, t + 120]);
}

/// Counts within a second stay apart when the registry stamps them finer; from an older one,
/// which does not, the later replaces the earlier, in the history and in the row.
#[test]
fn a_registry_s_counts_within_a_second_stay_apart() {
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    let write = |w| hub.db.record_registry(&id, w, 1000).unwrap();
    let usage = |at_ms: Option<u64>, tags| {
        crate::store::RegistryWrite::Usage(reg::Usage {
            at: 900,
            at_ms,
            tags,
            ..reg::Usage::default()
        })
    };
    write(usage(Some(900_100), 1));
    write(usage(Some(900_600), 2));
    let tags = || {
        let counts = hub.db.registry_counts(&id, 0, u64::MAX).unwrap();
        counts.iter().map(|c| c.tags).collect::<Vec<_>>()
    };
    assert_eq!(tags(), [1, 2]);
    let row_tags = || hub.db.registry(&id).unwrap().unwrap().usage.map(|u| u.tags);
    assert_eq!(row_tags(), Some(2));

    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let old = db_registry(&hub);
    let write = |w| hub.db.record_registry(&old, w, 1000).unwrap();
    write(usage(None, 1));
    write(usage(None, 3));
    let counts = hub.db.registry_counts(&old, 0, u64::MAX).unwrap();
    assert_eq!(counts.iter().map(|c| c.tags).collect::<Vec<_>>(), [3]);
    let row = hub.db.registry(&old).unwrap().unwrap();
    assert_eq!(row.usage.map(|u| u.tags), Some(3));
}

/// A replayed report preserves each recent non-dry GC run it carries.
#[test]
fn a_registry_s_recent_gc_runs_are_all_recorded() {
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    let run = |at| reg::GcRun {
        at,
        ..reg::GcRun::default()
    };
    let report = Report {
        last_gc: Some(reg::GcRun {
            dry_run: true,
            ..run(40)
        }),
        recent_gc: vec![run(10), run(20), run(30)],
        ..Report::default()
    };
    let write = |r: &Report| {
        let w = crate::store::RegistryWrite::Report(r.clone());
        hub.db.record_registry(&id, w, 1000).unwrap();
    };
    write(&report);
    write(&report);
    let ats: Vec<u64> = collected(&hub.db, &id).iter().map(|g| g.0).collect();
    assert_eq!(ats, [10, 20, 30]);
    assert_eq!(last_gc(&hub.db, &id, 1000).map(|g| g.0), Some(30));
}

/// A count that left flat stores out records no flat total, rather than a smaller one.
#[test]
fn a_registry_s_partial_flat_count_records_no_flat_total() {
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    let flat = vec![reg::FlatUsage {
        prefix: "a".into(),
        bytes: 5,
        objects: 1,
        cap: 10,
        ..reg::FlatUsage::default()
    }];
    // Counted whole; with a store it could not count; with more than it lists; from an older
    // registry, which does not say.
    let whole = Some(false);
    for (at, flat_unreadable, flat_more) in [
        (10, whole, false),
        (20, Some(true), false),
        (30, whole, true),
        (40, None, false),
    ] {
        let usage = reg::Usage {
            at,
            flat: flat.clone(),
            flat_unreadable,
            flat_more,
            ..reg::Usage::default()
        };
        let w = crate::store::RegistryWrite::Usage(usage);
        hub.db.record_registry(&id, w, 1000).unwrap();
    }
    let counts = hub.db.registry_counts(&id, 0, u64::MAX).unwrap();
    let flat: Vec<_> = counts.iter().map(|c| c.flat_bytes).collect();
    assert_eq!(flat, [Some(5), None, None, None]);
}

/// A heartbeat stamped ahead of the hub's clock, the clock having gone back, is fresh only as
/// long as one stamped as far behind.
#[test]
fn a_heartbeat_from_ahead_of_the_clock_ages() {
    use crate::registries::heard_within;
    assert!(heard_within(Some(100), 130, 30));
    assert!(!heard_within(Some(100), 131, 30));
    assert!(heard_within(Some(130), 100, 30));
    assert!(!heard_within(Some(10_000), 100, 30));
    assert!(!heard_within(None, 100, 30));
}

/// What was recorded on receipt is there when the hub opens its database again.
#[test]
fn a_registry_s_counts_and_gc_runs_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("vk-hub-counts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hub.redb");
    let id = {
        let hub = Hub::new(Arc::new(crate::store::Db::open(&path).unwrap()), None);
        let id = db_registry(&hub);
        let now = now_secs();
        hub.db.record_registry(&id, usage_at(now - 5), now).unwrap();
        hub.db
            .record_registry(&id, gc_at(now - 60, false, Some("c")), now)
            .unwrap();
        id
    };
    let db = crate::store::Db::open(&path).unwrap();
    assert_eq!(counted(&db, &id).len(), 1);
    assert_eq!(collected(&db, &id).len(), 1);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Older hubs kept the latest count and non-dry gc run only in the registry's row: the first
/// open by a hub with a history records them, and a later dry run leaves the run the last.
#[test]
fn a_registry_s_last_count_and_gc_before_an_upgrade_are_kept() {
    let dir = std::env::temp_dir().join(format!("vk-hub-upgrade-gc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hub.redb");
    let now = now_secs();
    let id = {
        let hub = Hub::new(Arc::new(crate::store::Db::open(&path).unwrap()), None);
        let id = db_registry(&hub);
        // As an older hub left it.
        hub.db
            .edit_registry(&id, |r| {
                r.report = Some(Report {
                    last_gc: Some(reg::GcRun {
                        at: now - 3600,
                        ..reg::GcRun::default()
                    }),
                    ..Report::default()
                });
                r.usage = Some(reg::Usage {
                    at: now - 60,
                    ..reg::Usage::default()
                });
            })
            .unwrap();
        hub.db.drop_registry_history().unwrap();
        id
    };
    let db = crate::store::Db::open(&path).unwrap();
    assert_eq!(collected(&db, &id), [(now - 3600, None)]);
    assert_eq!(counted(&db, &id), [now - 60]);
    db.record_registry(&id, gc_at(now - 60, true, None), now)
        .unwrap();
    assert_eq!(last_gc(&db, &id, now), Some((now - 3600, None)));
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A count and a gc run stamped far ahead, received long enough ago to expire, stay gone when
/// the hub opens its database again, though the row still holds them; the count shows nowhere.
#[test]
fn a_restart_does_not_bring_back_what_expired() {
    const DAY: u64 = 86_400;
    let dir = std::env::temp_dir().join(format!("vk-hub-expired-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hub.redb");
    let now = now_secs();
    let (ahead, then) = (now + 1000 * DAY, now - 800 * DAY);
    let id = {
        let hub = Hub::new(Arc::new(crate::store::Db::open(&path).unwrap()), None);
        let id = db_registry(&hub);
        hub.db.record_registry(&id, usage_at(ahead), then).unwrap();
        (hub.db)
            .record_registry(&id, gc_at(ahead, false, None), then)
            .unwrap();
        hub.db.prune_registry_history(now).unwrap();
        id
    };
    let db = crate::store::Db::open(&path).unwrap();
    assert!(counted(&db, &id).is_empty());
    assert!(collected(&db, &id).is_empty());
    let row = db.registry(&id).unwrap().unwrap();
    assert!(row.usage.is_some());
    let (row, latest) = db.registry_as_of(&id, row, now).unwrap();
    assert_eq!((row.usage, latest), (None, None));
    assert_eq!(last_gc(&db, &id, ahead), None);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A registry's counts thin with age, as the usage history's periods do, and go with it.
#[test]
fn a_registry_s_old_counts_thin_and_go_with_it() {
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    const DAY: u64 = 86_400;
    let now = 2000 * DAY;
    let write = |at| hub.db.record_registry(&id, usage_at(at), now).unwrap();
    // Three years ago; 40 days ago, twice in a six-hour period; three days ago, twice in a
    // quarter hour and once in the next; and a day ago, twice in a quarter hour.
    let old = [
        now - 1100 * DAY,
        now - 40 * DAY,
        now - 40 * DAY + 3600,
        now - 3 * DAY,
        now - 3 * DAY + 300,
        now - 3 * DAY + 900,
        now - DAY,
        now - DAY + 300,
    ];
    for at in old {
        write(at);
    }
    write(now);
    // Thinned by the hub's hourly pass, whether or not counts still come.
    hub.db.prune_registry_history(now).unwrap();
    assert_eq!(
        counted(&hub.db, &id),
        [
            now - 40 * DAY + 3600,
            now - 3 * DAY + 300,
            now - 3 * DAY + 900,
            now - DAY,
            now - DAY + 300,
            now
        ]
    );
    // Stamped far ahead by a clock since set right, but received long ago: they age by when
    // they were received.
    let ahead = now + 1000 * DAY;
    let then = now - 800 * DAY;
    hub.db.record_registry(&id, usage_at(ahead), then).unwrap();
    (hub.db)
        .record_registry(&id, gc_at(ahead, false, None), then)
        .unwrap();
    hub.db.prune_registry_history(now).unwrap();
    assert_eq!(counted(&hub.db, &id).last(), Some(&now));
    assert!(collected(&hub.db, &id).is_empty());
    hub.db
        .record_registry(&id, gc_at(now - 10, false, None), now)
        .unwrap();
    assert!(hub.db.remove_registry(&id, "uid 0", now).unwrap());
    assert!(counted(&hub.db, &id).is_empty());
    assert!(collected(&hub.db, &id).is_empty());
}

/// A change over a day is measured against a registry's latest count, from the last count a
/// day or more before it; without one, it is told whether there is any earlier count.
#[test]
fn a_registry_s_change_is_measured_a_day_before_its_latest_count() {
    use crate::store::DayBefore;
    const DAY: u64 = 86_400;
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = db_registry(&hub);
    // An offline registry's last counts, three and two days ago.
    let now = 10 * DAY;
    for at in [now - 3 * DAY, now - 3 * DAY + 600, now - 2 * DAY] {
        hub.db.record_registry(&id, usage_at(at), now).unwrap();
    }
    let latest = hub.db.latest_registry_count(&id, now).unwrap().unwrap();
    assert_eq!(latest.at, now - 2 * DAY);
    let before = |c| hub.db.registry_day_before(&id, c).unwrap();
    let at = |d: DayBefore| match d {
        DayBefore::Count(c) => Some(c.at),
        _ => None,
    };
    assert_eq!(at(before(&latest)), Some(now - 3 * DAY));
    let earliest = hub.db.registry_counts(&id, 0, u64::MAX).unwrap();
    assert_eq!(before(&earliest[1]), DayBefore::TooRecent);
    assert_eq!(before(&earliest[0]), DayBefore::None);
}

#[tokio::test(flavor = "multi_thread")]
async fn commands_issued_in_one_second_keep_their_order() {
    let (_, hub) = start().await;
    let id = db_registry(&hub);
    let issued: Vec<String> = (1..=5)
        .map(|days| {
            let op = Operation::Gc {
                retention_days: days,
                grace_days: 1,
                dry_run: true,
            };
            hub.db
                .issue_registry_command(&id, op, Duration::from_secs(60), "uid 0", 100)
                .unwrap()
                .id
        })
        .collect();
    let listed: Vec<String> = hub
        .db
        .registry_commands(&id)
        .unwrap()
        .into_iter()
        .map(|r| r.command.id)
        .collect();
    assert_eq!(listed, issued);
}

/// An update the registry took but no longer reports running holds up no other.
#[tokio::test(flavor = "multi_thread")]
async fn a_stuck_update_does_not_block_the_next() {
    use vk_hub_proto::{UpdatePhase, UpdateProgress};
    let (_, hub) = start().await;
    let id = db_registry(&hub);
    let update = || Operation::Update {
        version: "0.90.0".into(),
        sha256: "ab".repeat(32),
        size: 1,
        signature: None,
    };
    let issue = || {
        hub.db
            .issue_registry_command(&id, update(), Duration::from_secs(60), "uid 0", 100)
    };
    let first = issue().unwrap();
    // Not taken yet: it blocks.
    assert!(issue().is_err());
    let accepted = CommandAck {
        id: first.id.clone(),
        outcome: Outcome::Accepted,
    };
    assert_eq!(
        hub.db.record_registry_ack(&id, &accepted, 100).unwrap(),
        crate::store::AckStored::Now
    );
    let report = |phase: Option<UpdatePhase>| Report {
        update: phase.map(|phase| UpdateProgress {
            command: first.id.clone(),
            version: "0.90.0".into(),
            sha256: "ab".repeat(32),
            phase,
            message: None,
        }),
        ..Report::default()
    };
    let write = |r: Report| {
        hub.db
            .record_registry(&id, crate::store::RegistryWrite::Report(r), 100)
            .unwrap()
    };
    // Taken and reported running: it blocks.
    write(report(Some(UpdatePhase::Downloading)));
    assert!(issue().is_err());
    // Taken, then no longer reported: the next goes ahead.
    write(report(None));
    issue().unwrap();
}

/// An update the registry took but no longer reports when it opens a session is settled: it
/// goes no more and no longer holds its release.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_lost_by_the_registry_is_settled() {
    use vk_hub_proto::{UpdatePhase, UpdateProgress};
    let (dir, addr, hub) = start_releases("registry-lost-update", None).await;
    let key = keypair();
    let id = enrolled_registry(addr, &hub, &key).await;
    let file = dir.join("vk-registry");
    std::fs::write(&file, fake_vk("0.90.0")).unwrap();
    let release = releases::add(&hub, "uid 0", &file, Program::Registry, "0.90.0", None).unwrap();
    let command = registries::update(&hub, "uid 0", &id, &release.sha256).unwrap();
    let running = Report {
        update: Some(UpdateProgress {
            command: command.id.clone(),
            version: "0.90.0".into(),
            sha256: release.sha256.clone(),
            phase: UpdatePhase::Downloading,
            message: None,
        }),
        ..Report::default()
    };

    let mut ws = session(addr, &id, &key).await;
    let inventory = Inventory {
        hostname: "reg-1".into(),
        version: "0.89.0".into(),
        allow: vec![reg::ALLOW_UPDATE.into()],
        ..Inventory::default()
    };
    tell(&mut ws, &RegistryMsg::Inventory(inventory)).await;
    tell(&mut ws, &RegistryMsg::Report(Report::default())).await;
    assert_eq!(
        hear(&mut ws).await,
        HubRegistryMsg::Command(command.clone())
    );
    let accepted = CommandAck {
        id: command.id.clone(),
        outcome: Outcome::Accepted,
    };
    tell(&mut ws, &RegistryMsg::Ack(accepted.clone())).await;
    assert_eq!(hear(&mut ws).await, HubRegistryMsg::Recorded(accepted));
    // A later report not naming it yet settles nothing: the update may not have started.
    tell(&mut ws, &RegistryMsg::Report(Report::default())).await;
    quiet(&mut ws).await;
    assert_eq!(
        hub.db.registry_commands(&id).unwrap()[0].outcome,
        Some(Outcome::Accepted)
    );
    drop(ws);

    // A session opening on it running keeps it.
    let mut ws = session(addr, &id, &key).await;
    tell(&mut ws, &RegistryMsg::Report(running)).await;
    assert_eq!(
        hear(&mut ws).await,
        HubRegistryMsg::Command(command.clone())
    );
    assert!(releases::remove(&hub, "uid 0", &release.sha256).is_err());
    drop(ws);

    // A superseded session's first report must settle nothing. Test the store directly
    // because opening a new session ends the old one.
    assert!(
        !hub.db
            .settle_unreported_updates(&id, &Report::default(), crate::now_secs(), || false)
            .unwrap()
    );
    assert_eq!(
        hub.db.registry_commands(&id).unwrap()[0].outcome,
        Some(Outcome::Accepted)
    );

    // One opening without it settles it.
    let mut ws = session(addr, &id, &key).await;
    tell(&mut ws, &RegistryMsg::Report(Report::default())).await;
    quiet(&mut ws).await;
    assert!(matches!(
        hub.db.registry_commands(&id).unwrap()[0].outcome,
        Some(Outcome::Failed { .. })
    ));
    let audit = hub.db.audits(Some(&id), 50).unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.event.contains("no longer reports this update")),
        "{audit:?}"
    );
    releases::remove(&hub, "uid 0", &release.sha256).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Flat stores are bound only on a registry that takes them, each prefix once and apart from
/// the others; a binding is replaced whole and removed whatever the registry takes now.
#[test]
fn flat_stores_are_set_on_a_registry_that_takes_them() {
    use crate::store::{FlatEdit, RegistryWrite};
    let hub = Hub::new(Arc::new(crate::store::Db::open_memory().unwrap()), None);
    let id = super::tokens::enrolled_registry(&hub, "k");
    let setting = |prefix: &str, cap| reg::FlatSetting {
        prefix: prefix.into(),
        cap,
        evict_to_percent: None,
        durable: None,
    };
    let set = |s| registries::flat(&hub, "op", &id, FlatEdit::Set(s));
    let inventory = |allow: &[&str]| {
        let inventory = Inventory {
            hostname: "reg".into(),
            flat: true,
            allow: allow.iter().map(|a| a.to_string()).collect(),
            ..Inventory::default()
        };
        hub.db
            .record_registry(&id, RegistryWrite::Inventory(inventory), now_secs())
            .unwrap();
    };
    assert!(set(setting("sccache", 1)).is_err(), "no inventory yet");
    inventory(&[reg::ALLOW_GC]);
    assert!(set(setting("sccache", 1)).is_err(), "flat not allowed");
    inventory(&[reg::ALLOW_FLAT]);
    let flat = |d: Option<reg::DesiredState>| d.unwrap().flat.unwrap();
    assert_eq!(
        flat(set(setting("sccache", 1)).unwrap()),
        [setting("sccache", 1)]
    );
    assert_eq!(
        flat(set(setting("sccache", 2)).unwrap()),
        [setting("sccache", 2)],
        "replaced"
    );
    assert_eq!(set(setting("sccache", 2)).unwrap(), None, "unchanged");
    assert!(set(setting("sccache/x", 2)).is_err(), "overlapping");
    assert!(set(setting("Bad", 2)).is_err());
    flat(set(setting("cc", 3)).unwrap());
    inventory(&[]);
    let removed = registries::flat(
        &hub,
        "op",
        &id,
        FlatEdit::Remove {
            prefix: "sccache".into(),
        },
    )
    .unwrap();
    assert_eq!(flat(removed), [setting("cc", 3)]);
    let row = hub.db.registry(&id).unwrap().unwrap();
    assert_eq!(row.desired.unwrap().flat.unwrap(), [setting("cc", 3)]);
}
