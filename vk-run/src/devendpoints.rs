//! Endpoint declarations, the loopback allocation in `<state>/endpoints.json`, and views
//! of each endpoint's host address, URL and publication state.
//! `vk dev` owns the plan and allocates loopback addresses when publishing.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// `<state>/endpoints.json`
pub const FILE: &str = "endpoints.json";

/// A guest port published on the host: the primary's once the environment is up, a
/// service's while that service runs.
#[derive(Debug, Clone, PartialEq, Serialize)]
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
#[derive(Debug, Clone, PartialEq, Serialize)]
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
        .filter(|e| match which {
            Which::All => true,
            Which::Primary => e.service.is_none(),
            Which::Service(name) => e.service.as_deref() == Some(name),
        })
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
