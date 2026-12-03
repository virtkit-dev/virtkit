//! Endpoint declarations, the loopback allocation in `<state>/endpoints.json`, and views
//! of each endpoint's host address, URL and publication state.
//! `vk dev` owns the plan and allocates loopback addresses when publishing.
//! The run's service manager uses [`recorded_views`] to answer the primary.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// `<state>/endpoints.json`
pub const FILE: &str = "endpoints.json";

/// `<state>/endpoints-declared.json` holds the declarations the host records before
/// publication. The run uses this file so the guest-writable workspace config cannot
/// change its answer to the primary.
pub const DECLARED_FILE: &str = "endpoints-declared.json";

/// A guest port published on the host: the primary's once the environment is up, a
/// service's while that service runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EndpointPlan {
    /// the publisher's name (`vk publish list`)
    pub name: String,
    /// the compose service that listens; `None` for the primary
    pub service: Option<String>,
    /// the host port
    pub host_port: u16,
    /// the configured host address, or `auto` for the stable loopback address `vk dev`
    /// allocates when publishing. Keeping `auto` here keeps the allocation out of the
    /// plan's identity.
    pub address: String,
    /// `tcp://<address>:<host_port>` as configured — `auto` stays `auto`
    pub listen: String,
    pub to: String,
    /// for `vk dev open`: the URL's scheme …
    pub scheme: Option<String>,
    /// … and path
    pub path: Option<String>,
    /// the environment (or its service) is not ready until this is published
    pub required: bool,
}

impl EndpointPlan {
    /// Whether the host address is allocated rather than configured.
    pub fn auto(&self) -> bool {
        self.address == "auto"
    }
}

/// What an environment remembers: its block, and the octet each service got.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Allocation {
    pub block: u8,
    /// service name → last octet; the primary is the empty key
    #[serde(default)]
    pub octets: BTreeMap<String, u8>,
}

impl Allocation {
    /// The address `service` (the primary for `None`) was given, if it has one.
    pub fn address(&self, service: Option<&str>) -> Option<Ipv4Addr> {
        let octet = *self.octets.get(service.unwrap_or(""))?;
        Some(Ipv4Addr::new(127, 0, self.block, octet))
    }

    /// The next free octet, 1 upwards.
    pub fn next_octet(&self) -> Result<u8> {
        (1..=254u8)
            .find(|o| !self.octets.values().any(|v| v == o))
            .context("no loopback octet left in this environment's block")
    }
}

/// Read the environment's loopback allocation from `state_dir`, or return `None` if the
/// file is absent.
///
/// Report read and parse errors. Starting over could allocate another block and change
/// the environment's published auto URLs.
pub fn load_allocation(state_dir: &Path) -> Result<Option<Allocation>> {
    let path = state_dir.join(FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    serde_json::from_str(&text)
        .map(Some)
        .with_context(|| format!("parsing {}", path.display()))
}

/// One endpoint as it stands on this host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct View {
    pub name: String,
    pub service: Option<String>,
    /// `tcp://<address>:<port>`, or `None` for an auto address not allocated yet
    pub listen: Option<String>,
    pub to: String,
    /// `<scheme>://<address>:<port><path>`, when the endpoint names a scheme and has an address
    pub url: Option<String>,
    pub required: bool,
    pub published: bool,
}

/// The host address of `ep` as configured or remembered — never allocating.
pub fn address_of(alloc: Option<&Allocation>, ep: &EndpointPlan) -> Option<String> {
    if ep.auto() {
        alloc?.address(ep.service.as_deref()).map(|a| a.to_string())
    } else {
        Some(ep.address.clone())
    }
}

/// `<address>:<port>`, bracketing an IPv6 literal so the result parses as a socket address
/// and as a URL authority — a configured `::1` renders as `[::1]:<port>`, not the
/// unparseable `::1:<port>`. Auto addresses are IPv4, so this only ever changes a
/// configured loopback address a caller wrote as `::1`.
pub fn authority(address: &str, port: u16) -> String {
    if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

/// `tcp://<address>:<port>` for `ep` on `address`.
pub fn listen_on(ep: &EndpointPlan, address: &str) -> String {
    format!("tcp://{}", authority(address, ep.host_port))
}

/// The URL `ep` is reached at on `address`, if it names a scheme.
pub fn url_on(ep: &EndpointPlan, address: &str) -> Option<String> {
    let scheme = ep.scheme.as_deref()?;
    Some(format!(
        "{scheme}://{}{}",
        authority(address, ep.host_port),
        ep.path.as_deref().unwrap_or("")
    ))
}

/// Which endpoints a caller is asking about.
#[derive(Clone, Copy, Debug)]
pub enum Which<'a> {
    /// every endpoint the plan declares
    All,
    /// the primary's own — those no compose service claims
    Primary,
    /// one compose service's, whatever it is called
    Service(&'a str),
}

impl Which<'_> {
    /// Whether an endpoint of `service` (the primary's for `None`) is among those asked for.
    pub fn selects(self, service: Option<&str>) -> bool {
        match self {
            Which::All => true,
            Which::Primary => service.is_none(),
            Which::Service(name) => service == Some(name),
        }
    }
}

/// Select endpoints with `which`, resolve auto addresses from `alloc`, and mark the
/// names in `live` as published.
pub fn project(
    endpoints: &[EndpointPlan],
    alloc: Option<&Allocation>,
    live: &[String],
    which: Which<'_>,
) -> Vec<View> {
    endpoints
        .iter()
        .filter(|e| which.selects(e.service.as_deref()))
        .map(|e| {
            let address = address_of(alloc, e);
            View {
                name: e.name.clone(),
                service: e.service.clone(),
                listen: address.as_deref().map(|a| listen_on(e, a)),
                url: address.as_deref().and_then(|a| url_on(e, a)),
                to: e.to.clone(),
                required: e.required,
                published: live.contains(&e.name),
            }
        })
        .collect()
}

/// Atomically replace the declarations for [`recorded_views`] so readers see the old or
/// new list in full. Write an empty list when the last endpoint is removed.
pub fn record_declared(state_dir: &Path, endpoints: &[EndpointPlan]) -> Result<()> {
    let body = serde_json::to_vec_pretty(endpoints)?;
    vk_fs::write_atomic(&state_dir.join(DECLARED_FILE), &body, 0o600)
}

/// Replace `service`'s declarations with its entries from `endpoints`. Preserve the other
/// declarations if the previous list can be read and decoded. Otherwise start empty.
pub fn record_declared_service(
    state_dir: &Path,
    endpoints: &[EndpointPlan],
    service: &str,
) -> Result<()> {
    let ours = |ep: &EndpointPlan| ep.service.as_deref() == Some(service);
    let mut declared: Vec<EndpointPlan> = std::fs::read(state_dir.join(DECLARED_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    declared.retain(|ep| !ours(ep));
    declared.extend(endpoints.iter().filter(|ep| ours(ep)).cloned());
    declared.sort_by(|a, b| a.name.cmp(&b.name));
    record_declared(state_dir, &declared)
}

/// List endpoints using only the host's state directory. Read the saved declarations and
/// allocation without consulting the workspace config or pruning publisher records.
/// Publication requires a matching name, listen address and target, with the primary as
/// dialer. A matching record counts even if its lifetime lock could not be checked.
pub fn recorded_views(state_dir: &Path) -> Result<Vec<View>> {
    let path = state_dir.join(DECLARED_FILE);
    let read = || -> Result<(String, Option<Allocation>)> {
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::bail!(
                "the environment has no record of its endpoints (an older `vk` published \
                 them, or recording them failed); `vk dev up` on the host records them"
            ),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Ok((text, load_allocation(state_dir)?))
    };
    // A publish can change the declarations or allocation while we read the publishers.
    // Take up to three snapshots, stopping early if the surrounding reads agree. After
    // the last attempt, use the latest declarations and allocation with that snapshot.
    let (mut seen, mut running) = (read()?, Vec::new());
    for _ in 0..3 {
        running = crate::publish::snapshot(state_dir)?;
        let again = read()?;
        if again == seen {
            break;
        }
        seen = again;
    }
    let (text, alloc) = seen;
    let endpoints: Vec<EndpointPlan> =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let live: Vec<String> = endpoints
        .iter()
        .filter(|ep| {
            // `publish` records the listen address in its normalized spelling.
            let wanted = address_of(alloc.as_ref(), ep)
                .map(|a| listen_on(ep, &a))
                .and_then(|l| l.parse::<vk_core::addr::SocketAddr>().ok())
                .map(|l| l.to_string());
            running.iter().any(|(e, _)| {
                e.name == ep.name
                    && e.to == ep.to
                    && e.service.is_none()
                    && wanted.as_deref() == Some(e.listen.as_str())
            })
        })
        .map(|ep| ep.name.clone())
        .collect();
    Ok(project(&endpoints, alloc.as_ref(), &live, Which::All))
}

/// The views among `views` that `which` selects.
pub fn project_views(views: Vec<View>, which: Which<'_>) -> Vec<View> {
    views
        .into_iter()
        .filter(|v| which.selects(v.service.as_deref()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(name: &str, service: Option<&str>, port: u16, scheme: Option<&str>) -> EndpointPlan {
        EndpointPlan {
            name: name.into(),
            service: service.map(String::from),
            host_port: port,
            address: "auto".into(),
            listen: format!("tcp://auto:{port}"),
            to: format!("tcp://{}:{port}", service.unwrap_or("127.0.0.1")),
            scheme: scheme.map(String::from),
            path: scheme.map(|_| "/ui".to_string()),
            required: false,
        }
    }

    // Recorded declarations and an allocation suffice to list endpoints without a config.
    #[test]
    fn recorded_views_read_the_declarations_the_publish_recorded() {
        let nonce = crate::scratch::random_nonce().unwrap();
        let dir = std::env::temp_dir().join(format!("vk-devendpoints-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = format!("{:#}", recorded_views(&dir).unwrap_err());
        assert!(missing.contains("no record of its endpoints"), "{missing}");

        let declared = vec![
            ep("web", None, 3000, Some("http")),
            ep("runner.ssh", Some("runner"), 8022, None),
        ];
        record_declared(&dir, &declared).unwrap();
        let alloc = Allocation {
            block: 87,
            octets: [(String::new(), 2), ("runner".to_string(), 1)].into(),
        };
        std::fs::write(dir.join(FILE), serde_json::to_vec(&alloc).unwrap()).unwrap();
        let views = recorded_views(&dir).unwrap();
        assert_eq!(views, project(&declared, Some(&alloc), &[], Which::All));
        assert_eq!(views[0].url.as_deref(), Some("http://127.0.87.2:3000/ui"));
        assert_eq!(views[1].listen.as_deref(), Some("tcp://127.0.87.1:8022"));
        assert!(views.iter().all(|v| !v.published));
        let runner = project_views(views, Which::Service("runner"));
        assert_eq!(runner.len(), 1);
        assert_eq!(runner[0].name, "runner.ssh");

        // A service's start replaces its own declarations alone.
        let renamed = vec![
            ep("web", None, 3001, None),
            ep("runner.https", Some("runner"), 8443, Some("https")),
        ];
        record_declared_service(&dir, &renamed, "runner").unwrap();
        let names: Vec<_> = recorded_views(&dir)
            .unwrap()
            .into_iter()
            .map(|v| (v.name, v.listen.unwrap_or_default()))
            .collect();
        assert_eq!(
            names,
            [
                (
                    "runner.https".to_string(),
                    "tcp://127.0.87.1:8443".to_string()
                ),
                ("web".to_string(), "tcp://127.0.87.2:3000".to_string()),
            ]
        );

        // Removing the last endpoint is recorded too.
        record_declared(&dir, &[]).unwrap();
        assert!(recorded_views(&dir).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
