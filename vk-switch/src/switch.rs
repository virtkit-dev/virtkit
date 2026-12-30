//! Userspace L2 network gateway + switch for a LAN of microVMs.
//!
//! Each VM port has one listening host unix socket carrying qemu vhost framing: a 4-byte
//! big-endian length followed by one ethernet frame. libkrun backs the guest's virtio-net
//! device with that socket.
//!
//! With no host privileges we are both:
//!   - an L2 switch — VMs share one segment, so they reach each other directly
//!     (MAC learning + unicast forward, flood for broadcast/unknown), and
//!   - the gateway — answer ARP for our address, serve DHCP (a per-MAC lease from
//!     the subnet pool), and hand off-subnet IPv4 to `ipstack`, which terminates
//!     the guest's TCP/UDP so each flow re-originates through the host's own
//!     sockets (transparent egress). ipstack's reply packets are routed back to
//!     the owning VM by destination IP.

use anyhow::{Context, Result, anyhow, bail};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::task::{Context as TaskCtx, Poll};
use std::time::{Duration, Instant};

use ipstack::{IpStack, IpStackConfig, IpStackStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket, UnixStream};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use vk_hub_proto::egress::{EgressLayer, EgressOutcome, EgressPhase, HubEgress, HubPhase};

use crate::egress_report::Attrs;
use crate::regproxy::ProxySocket;

/// Gateway MAC — locally administered, unicast. The guest learns it via ARP.
const GW_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
const BCAST_MAC: [u8; 6] = [0xff; 6];
/// Largest ethernet frame the switch's 4-byte-length framing carries, either direction.
const MAX_FRAME: usize = 65535;
/// Ethernet header: destination MAC, source MAC, ethertype.
const ETH_HDR: usize = 14;
/// Link MTU of the switch's LAN. Every guest NIC on a switch is configured with it, the
/// gateway's own stack runs at it, and it sets the MSS the gateway advertises — siblings
/// share the LAN, so they have to agree. Jumbo packets reduce per-frame overhead during
/// bulk transfers. The ceiling is an IPv4 datagram (65535) and [`MAX_FRAME`] once the
/// 14-byte ethernet header is added.
pub const MTU: u16 = vk_core::net::SWITCH_MTU;
const _: () = assert!(MAX_FRAME >= 14 + MTU as usize);
/// Largest TCP payload the link carries: the MTU less the IPv4 and TCP headers. The gateway
/// advertises it in the SYN-ACK.
const MSS: u16 = MTU - 40;
/// Guest-bound write ceiling, reserving 12 bytes of [`MSS`] for timestamps
/// (RFC 7323 § 2.2: 10 bytes plus two NOPs). On a timestamp-enabled flow with the link's
/// MSS, enough receive window and no SACK blocks, this avoids a 12-byte tail segment.
/// Smaller peer MSS/windows or extra SACK options can still split a write.
const GUEST_BOUND_CHUNK: usize = MSS as usize - 12;
/// Ceiling for the host-bound half of a spliced flow, matching ipstack's maximum read
/// handoff of one 8 KiB reassembly chunk. The guest kernel sizes that direction's segments.
const HOST_BOUND_CHUNK: usize = 8 << 10;
/// What a spliced flow's copy buffer is first allocated at, in either direction. A job
/// opens hundreds of flows and most carry a request and a short reply, so a direction starts
/// with a small buffer on its first poll and grows it while the reader keeps filling it —
/// up to [`HOST_BOUND_CHUNK`] host-bound and [`GUEST_BOUND_CHUNK`] guest-bound, which is
/// what a bulk transfer settles at.
const SPLICE_INIT: usize = 8 << 10;
/// Frame I/O on a guest's socket works in bursts: one read takes in whatever frames the
/// socket holds, and queued frames share a write buffer. The bounds limit each batch;
/// neither direction waits for a batch to fill.
const READ_BUF: usize = 256 * 1024;
const WRITE_BATCH_BYTES: usize = 256 * 1024;
const WRITE_BATCH_FRAMES: usize = 64;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_LEASE_SECS: u32 = 86400;
const DNS_PORT: u16 = 53;
/// Upstream resolver used when /etc/resolv.conf yields no nameserver.
const FALLBACK_DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
/// Overall deadline for resolving one guest query upstream — the whole budget a lookup may
/// spend across its UDP retries and any TCP fallback. Held at a guest resolver's usual
/// patience so a slow-but-alive resolver still answers within it rather than the guest giving
/// up first.
const DNS_UPSTREAM_BUDGET: Duration = Duration::from_secs(5);
/// Upstream tries per guest query, rotating across the configured nameservers. A single
/// dropped UDP datagram — common when a guest fires a burst of parallel lookups (a yarn/npm
/// fetch) at a loaded resolver — must not surface to the guest as SERVFAIL, so a lookup gets
/// more than one shot, across more than one resolver, before it gives up.
const DNS_UPSTREAM_TRIES: usize = 3;
/// Reply deadline for every try but the last: short, so a dropped datagram fails over to the
/// next resolver quickly. The final try instead waits out whatever remains of
/// [`DNS_UPSTREAM_BUDGET`], so a lone slow-but-alive resolver is still given a full chance.
const DNS_UPSTREAM_PROBE_TIMEOUT: Duration = Duration::from_millis(700);
/// At most one upstream-failure line per distinct fault per window: a resolver that is
/// down fails every lookup a guest makes, and switch.log is read as a whole.
const DNS_LOG_WINDOW: Duration = Duration::from_secs(30);
/// At most one failed-flow line per distinct fault per window: a destination that has stopped
/// answering fails every flow a guest opens to it, and one line per flow would bury the log.
const FLOW_LOG_WINDOW: Duration = Duration::from_secs(30);
/// At most this many DNS denials are logged per [`DNS_LOG_WINDOW`], the rest counted: the
/// names are the guest's to choose, so one line per query would let it grow switch.log
/// without bound.
const DNS_DENIALS_PER_WINDOW: u32 = 32;
/// The most distinct names DNS denials are recorded under; a denial of any further name is
/// counted under [`DNS_DENIED_MORE`]. The names are the guest's to choose, and each is held
/// for the switch's life so its repeats are counted rather than written out one by one.
const DNS_DENIED_NAMES: usize = 4096;
/// The target denials past [`DNS_DENIED_NAMES`] are recorded under: a count, not a destination.
pub const DNS_DENIED_MORE: &str = "more names (not recorded)";
/// How often the repeats of DNS denials already recorded are written out, each name's as one
/// counted record: a stage's last few seconds of them reach the trace with the next stage.
const DNS_REPEATS_FLUSH: Duration = Duration::from_secs(2);
/// The denial and log label for a query whose question the switch cannot parse.
const UNPARSABLE_QUERY: &str = "an unparsable question";
/// The denial and log label for a query an allowlist cannot forward (see [`minimal_query`]).
const NONSTANDARD_QUERY: &str = "a nonstandard query";
/// The largest EDNS UDP payload size a query forwarded under an allowlist advertises: the
/// size DNS Flag Day 2020 settled on, which avoids IP fragmentation on common paths. A
/// larger answer comes back truncated and is recovered over TCP, then sent to the guest
/// whole where its own query offered room for it.
const EDNS_UDP_MAX: u16 = 1232;
/// The longest DNS name, in wire bytes (RFC 1035 §2.3.4).
const MAX_DNS_NAME: usize = 255;
/// The largest response the gateway resolver builds itself (RFC 1035 §4.2.1). It echoes no
/// OPT record, so a larger EDNS size the query offers does not apply (RFC 6891 §7).
const DNS_UDP_CLASSIC: usize = 512;
/// Response codes the gateway resolver answers with itself.
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;
/// First host index handed out by DHCP (.1 is the gateway).
const FIRST_LEASE: u32 = 2;
/// Host-side connect timeout for a guest egress flow. The guest can complete its TCP
/// handshake with ipstack before the host connects: its connect() has then already
/// returned OK and it blocks on the first read. Without a bound,
/// dialing an unreachable destination stalls on the OS default (~127s of SYN retries),
/// which surfaces in the guest as a multi-minute hang (e.g. a TLS ClientHello with no
/// ServerHello). Bounding the dial fails the flow in seconds — we reset the guest's
/// connection — so a dead backend degrades to a fast connection error, not a hang.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the switch keeps writing guest bytes to their host sockets after it is asked to
/// stop. SIGTERM reaches the switch once the VM it serves is already gone, so what an egress
/// flow still holds is the tail of an upload whose sender has exited: the switch acknowledged
/// those bytes to the guest and is the only thing left that can deliver them. Long enough for
/// a receiver on a slow link to take what a handful of flows hold, short enough that a
/// destination which has stopped reading altogether costs the teardown seconds rather than
/// minutes. Whoever stops a switch allows for it (see run's `SWITCH_STOP`).
pub const DRAIN_DEADLINE: Duration = Duration::from_secs(5);
/// How long a draining flow with nothing left to write waits for more guest bytes before
/// closing the host writer. It covers the hand-off from the stack's session task
/// to the flow — a task wakeup — and deliberately little more: a connection the guest left
/// open and idle (one pooled by a package manager, say) must still send EOF to the host.
/// A flow that still holds bytes is not subject to it: a slow receiver is waited for until
/// the deadline.
const DRAIN_SETTLE: Duration = Duration::from_millis(100);
/// Keepalive on an upstream flow: probe after this long idle, repeat every
/// [`KEEPALIVE_INTERVAL`] seconds, give up after [`KEEPALIVE_PROBES`] unanswered probes — about
/// 90 seconds to notice a destination that vanished without a FIN or a RST (powered off, a NAT
/// that dropped the flow), which nothing else would ever fail: the socket, and the guest
/// waiting on it, would stay open for good. Six probes ten seconds apart rather than a tighter
/// schedule: a job's uplink is often a lossy VPN, and killing a live connection over a handful
/// of dropped probes is the worse failure. Data the switch has sent and the peer never
/// acknowledges is left to the kernel's own retransmission limit: a user timeout would also
/// abort a peer that merely advertises a zero window, and it overrides the probe count above.
const KEEPALIVE_IDLE: libc::c_int = 30;
const KEEPALIVE_INTERVAL: libc::c_int = 10;
const KEEPALIVE_PROBES: libc::c_int = 6;
/// Retransmissions of a guest-bound TCP segment before the next timeout resets the flow.
/// With the measured timeout at its 200 ms floor, eight retransmissions allow 102.2 s
/// of silence (0.2 + 0.4 + … + 51.2); six would allow 25.4 s. Before an RTT sample,
/// the 1 s initial timeout and 60 s ceiling allow 243 s. This gives a busy guest or
/// an unscheduled switch time to recover.
const TCP_MAX_RETRANSMITS: usize = 8;
/// How long a guest flow may go without a packet from the guest before the stack resets it.
/// A leak guard for flows whose guest is gone, not a liveness check: a pooled HTTP or
/// interactive connection is idle for minutes at a time, and resetting one is a worse failure
/// than holding a socket longer — fifteen minutes is well past any real idle. A guest that has
/// stopped answering is reset by retransmission exhaustion ([`TCP_MAX_RETRANSMITS`]) first.
/// Once the guest closes its write side, the stack stops applying this timeout.
/// [`splice`] then ends the flow after 15 minutes without data from the server.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// The window the switch advertises to a guest, and the ceiling on what one flow holds
/// unacknowledged in the other direction. Scaling lets a guest that offers it use the full
/// 4 MiB; other peers retain the unscaled limit. Buffered data can occupy roughly three
/// windows per flow: reassembly, the reader handoff, and unacknowledged outgoing data.
const TCP_WINDOW: usize = 4 << 20;

#[derive(Clone, Copy)]
struct Cfg {
    gateway: Ipv4Addr,
    prefix: u8,
}

impl Cfg {
    /// Is `ip` on the switch's own subnet?
    fn on_lan(&self, ip: Ipv4Addr) -> bool {
        let mask = mask4(self.prefix);
        u32::from(ip) & mask == u32::from(self.gateway) & mask
    }
}

type Mac = [u8; 6];
type PortId = u32;
/// Groups the ports and addresses owned by one VM.
type VmId = u32;

/// Parse a colon-separated MAC (`aa:bb:cc:dd:ee:ff`) into 6 bytes; None if it is
/// not six hex octets.
pub fn parse_mac(s: &str) -> Option<Mac> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for byte in &mut out {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() {
        return None; // more than six octets
    }
    Some(out)
}

/// Egress policy — which off-subnet destinations the switch originates flows to.
/// Default `AllowAll`; CI and `vk dev`'s restricted egress pass an allowlist.
/// Direct (non-proxied) TCP/UDP egress is gated by destination IP (`allows_ip`);
/// the in-switch http(s) proxy gates web egress by hostname (`allows_host`).
#[derive(Clone, Default)]
pub enum Egress {
    #[default]
    AllowAll,
    Allow {
        /// allowed destination IPv4 ranges for direct (non-proxied) egress, each
        /// optionally scoped to a single destination port (`CIDR:port`)
        ips: Vec<Cidr4>,
        /// allowed hostname suffixes for the http(s) proxy, dot-anchored:
        /// `corp.example.com` allows that host and `*.corp.example.com`
        names: Vec<String>,
    },
}

/// An egress IP allowlist rule: an IPv4 CIDR (`a.b.c.d/prefix`), optionally scoped to a
/// single destination port (`a.b.c.d/prefix:port`). `port = None` allows any port.
#[derive(Clone, Copy)]
pub struct Cidr4 {
    net: u32,
    prefix: u8,
    port: Option<u16>,
}

impl Cidr4 {
    fn parse(s: &str) -> Result<Self> {
        let (ip, prefix, port) = vk_hub_proto::egress::parse_allow_ip(s).map_err(|e| anyhow!(e))?;
        Ok(Cidr4 {
            net: u32::from(ip) & mask4(prefix),
            prefix,
            port,
        })
    }
    /// Does this rule admit `ip:port`? The IP must fall in the CIDR and, if the rule is
    /// port-scoped, the port must match (an unscoped rule admits any port).
    fn matches(&self, ip: Ipv4Addr, port: u16) -> bool {
        (u32::from(ip) & mask4(self.prefix)) == self.net && self.port.is_none_or(|p| p == port)
    }
    /// Does this rule share an `ip:port` with `other`? Two CIDRs share an address iff the
    /// shorter prefix holds both networks; two ports any port iff either is unscoped or they are
    /// the same. Used host-side to tell an `allow_ip` entry of a job a layer above leaves
    /// nothing of.
    fn overlaps(&self, other: &Cidr4) -> bool {
        let prefix = self.prefix.min(other.prefix);
        (self.net & mask4(prefix)) == (other.net & mask4(prefix))
            && match (self.port, other.port) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }
}

/// IPv4 netmask for a prefix length (0 => 0.0.0.0, avoiding the `u32 << 32` UB).
fn mask4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

impl Egress {
    /// Build a policy from `--allow-ip` CIDRs + `--allow-name` suffixes; empty both
    /// => `AllowAll`. The dev/CLI convenience path where an unset allowlist means
    /// unrestricted; the CI executor uses [`Egress::restricted`] so an explicit empty
    /// allowlist denies everything instead.
    pub fn new(ips: &[String], names: &[String]) -> Result<Egress> {
        if ips.is_empty() && names.is_empty() {
            return Ok(Egress::AllowAll);
        }
        Self::restricted(ips, names)
    }
    /// Build an allowlist policy that is *always* restricted — empty lists deny everything
    /// (`Egress::Allow { ips: [], names: [] }`), never collapsing to `AllowAll`. The CI
    /// executor uses this when a job's phase configures egress (see the switch's
    /// `--egress-restrict`), so `allow_name = []` means "no names", not "any name".
    pub fn restricted(ips: &[String], names: &[String]) -> Result<Egress> {
        // Apply the flag and config checks to every policy, including egress files and
        // executor caps. Flags and config lists are checked first under their own keys;
        // `allow_name` is the egress file's key.
        check_allow_names(names, "allow_name")?;
        let ips = ips.iter().map(|s| Cidr4::parse(s)).collect::<Result<_>>()?;
        let names = names
            .iter()
            .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
            .collect();
        Ok(Egress::Allow { ips, names })
    }
    /// Does the CIDR entry `cidr` (`a.b.c.d/prefix[:port]`) share an address and port with
    /// this policy's ranges? `AllowAll` shares anything; an `Allow` policy iff one of its rules
    /// does (see [`Cidr4::overlaps`]). Host-side, to tell a job's `allow_ip` entry that a layer
    /// above admits only through the names it allows.
    pub fn overlaps_cidr(&self, cidr: &str) -> Result<bool> {
        let entry = Cidr4::parse(cidr)?;
        Ok(match self {
            Egress::AllowAll => true,
            Egress::Allow { ips, .. } => ips.iter().any(|c| c.overlaps(&entry)),
        })
    }
    /// Does the name suffix `suffix` share a host with this policy's names: one under the other,
    /// either way? Host-side, to tell a job's `allow_name` entry whose lookups a layer above
    /// refuses.
    pub fn overlaps_host(&self, suffix: &str) -> bool {
        match self {
            Egress::AllowAll => true,
            Egress::Allow { names, .. } => {
                let s = suffix.trim_start_matches('.').to_ascii_lowercase();
                names.iter().any(|n| {
                    s == *n || s.ends_with(&format!(".{n}")) || n.ends_with(&format!(".{s}"))
                })
            }
        }
    }
    /// Whether it allows no name at all: an allowlist listing none.
    pub fn names_none(&self) -> bool {
        matches!(self, Egress::Allow { names, .. } if names.is_empty())
    }
    /// Direct (non-proxied) egress: allow only listed IPv4 ranges, each optionally scoped
    /// to a destination port (IPv6 denied under an allowlist).
    pub fn allows_ip(&self, ip: IpAddr, port: u16) -> bool {
        match self {
            Egress::AllowAll => true,
            Egress::Allow { ips, .. } => match ip {
                IpAddr::V4(v4) => ips.iter().any(|c| c.matches(v4, port)),
                IpAddr::V6(_) => false,
            },
        }
    }
    /// Whether it restricts anything: an allowlist, even an empty one.
    pub fn restricts(&self) -> bool {
        !matches!(self, Egress::AllowAll)
    }
    /// Resolver name check: allow a host equal to or under an allowed suffix.
    pub fn allows_host(&self, host: &str) -> bool {
        match self {
            Egress::AllowAll => true,
            Egress::Allow { names, .. } => {
                let h = host.trim_end_matches('.').to_ascii_lowercase();
                names
                    .iter()
                    .any(|n| h == *n || h.ends_with(&format!(".{n}")))
            }
        }
    }
}

/// The default allowlist for `--egress-file`, reloaded when the file changes. Always
/// restricted: empty lists deny everything, so an edit cannot switch to unrestricted mode.
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressFile {
    #[serde(default)]
    pub allow_ip: Vec<String>,
    #[serde(default)]
    pub allow_name: Vec<String>,
}

impl EgressFile {
    /// Read and validate `path`, returning the policy and its bytes so
    /// [`follow_egress_file`] detects edits made after this read.
    pub fn load(path: &Path) -> Result<(Egress, Vec<u8>)> {
        let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let policy = Self::parse(&text).with_context(|| format!("in {}", path.display()))?;
        Ok((policy, text))
    }
    fn parse(text: &[u8]) -> Result<Egress> {
        let file: EgressFile = serde_json::from_slice(text)?;
        Egress::restricted(&file.allow_ip, &file.allow_name)
    }
    /// Write it whole, so a switch rereading it never sees half an edit; private, as it says
    /// what the guest may reach.
    pub fn write(&self, path: &Path) -> Result<()> {
        let body = serde_json::to_vec_pretty(self)?;
        vk_fs::write_atomic(path, &body, 0o600)
    }
}

/// Validate user-supplied allowlist suffixes before matching: a URL, a pattern or a
/// fully qualified name would match nothing. `key` names the list in errors
/// (`allow-name`, `--allow-name`).
pub fn check_allow_names(names: &[String], key: &str) -> Result<()> {
    for name in names {
        vk_hub_proto::egress::check_allow_name(name).map_err(|e| anyhow!("{key} {e}"))?;
    }
    Ok(())
}

/// Validate user allowlists before startup, naming the faulty flag or config key.
/// Check DNS suffixes and parse CIDRs with the switch's parser so all entry points
/// accept the same lists.
pub fn check_allowlist(
    ips: &[String],
    names: &[String],
    ip_key: &str,
    name_key: &str,
) -> Result<()> {
    check_allow_names(names, name_key)?;
    Egress::restricted(ips, &[]).with_context(|| ip_key.to_string())?;
    Ok(())
}

/// How often a switch with an `--egress-file` checks it for an edit.
const EGRESS_FILE_POLL: Duration = Duration::from_secs(1);

/// Why [`follow_egress_file`] last kept the policy in force, so each reason is said once.
#[derive(PartialEq)]
enum Refused {
    /// The file could not be read (missing, or no access).
    Unreadable,
    /// It read as these bytes, which do not parse to a policy.
    Rejected(Vec<u8>),
}

/// Follow `path` for the switch's life, replacing `guard`'s default policy when the contents
/// differ from `applied`, the bytes of the current policy. Missing or invalid files leave
/// that policy intact, with one warning per bad version rather than one per second.
async fn follow_egress_file(guard: Arc<EgressGuard>, path: PathBuf, mut applied: Vec<u8>) {
    let mut refused: Option<Refused> = None;
    loop {
        tokio::time::sleep(EGRESS_FILE_POLL).await;
        let read = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || std::fs::read(path)).await
        };
        let text = match read {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => {
                if refused != Some(Refused::Unreadable) {
                    eprintln!(
                        "switch: egress file {}: {e}; keeping the allowlist in force",
                        path.display()
                    );
                    refused = Some(Refused::Unreadable);
                }
                continue;
            }
            // The read panicked or the runtime is shutting down: nothing was read, and the
            // next poll tries again.
            Err(_) => continue,
        };
        if text == applied {
            refused = None;
            continue;
        }
        if matches!(&refused, Some(Refused::Rejected(bad)) if *bad == text) {
            continue;
        }
        match EgressFile::parse(&text) {
            Ok(policy) => {
                guard.replace_policy(policy);
                eprintln!("switch: egress allowlist reloaded from {}", path.display());
                applied = text;
                refused = None;
            }
            Err(e) => {
                eprintln!(
                    "switch: egress file {}: {e:#}; keeping the allowlist in force",
                    path.display()
                );
                refused = Some(Refused::Rejected(text));
            }
        }
    }
}

/// An address a guest may reach because it resolved allowed names to it.
#[derive(Default)]
struct NamePin {
    /// Every name it was resolved for, each with its own expiry, so a policy edit revokes it
    /// only once no name still allowed resolved to it.
    names: HashMap<String, Instant>,
}

impl NamePin {
    /// Pin it for `name` until `until`, never shortening what an earlier answer granted.
    fn extend(&mut self, name: &str, until: Instant) {
        let t = self.names.entry(name.to_string()).or_insert(until);
        *t = (*t).max(until);
    }
    /// The name whose pin expires first.
    fn soonest(&self) -> Option<String> {
        self.names
            .iter()
            .min_by_key(|(_, t)| **t)
            .map(|(name, _)| name.clone())
    }
}

/// The most names one address stays pinned under for one source. Past it the name expiring
/// soonest is dropped: a guest resolving ever more names that one address serves (a CDN, a
/// wildcard zone) holds no more than this of them.
const PIN_NAMES_PER_ADDR: usize = 64;
/// The most `(source, address, name)` pins one switch holds, so a guest flooding its resolver
/// with distinct allowed names cannot grow them without bound: past it the expired ones go, then
/// the eighth expiring soonest, so shedding costs one pass per many pins taken. Far past what a
/// build or a test suite resolves within a TTL.
const MAX_PINS: usize = 16384;
/// The most `(source, address)` pairs the audit remembers resolving, so a guest whose lookups
/// return ever more addresses cannot grow the set without bound.
const MAX_DNS_IPS: usize = 65536;
/// Expired pins are swept from the whole set every this many pins taken, not only when the
/// address they hold is next checked.
const PIN_SWEEP_EVERY: usize = 1024;

/// The pins of one switch, or of one of its hub dry-run rules, by `(source, address)`, with
/// the bounds above. Every eviction removes a name, so it can only shorten or revoke what a pin
/// admits, never admit more: the flow it would have carried is denied as though its name had
/// never resolved there.
struct Pins {
    by_addr: HashMap<(Ipv4Addr, Ipv4Addr), NamePin>,
    /// The names held across `by_addr`.
    len: usize,
    /// Pins taken since the last sweep.
    since_sweep: usize,
    /// The most names held: [`MAX_PINS`], or its share for one of several dry-run rules.
    max: usize,
}

impl Default for Pins {
    fn default() -> Self {
        Pins::bounded(MAX_PINS)
    }
}

impl Pins {
    /// No pins, holding at most `max` names (at least one).
    fn bounded(max: usize) -> Self {
        Pins {
            by_addr: HashMap::new(),
            len: 0,
            since_sweep: 0,
            max: max.max(1),
        }
    }
    /// Pin `key` for `name` until `until`, as [`NamePin::extend`] does, within the bounds.
    fn pin(&mut self, key: (Ipv4Addr, Ipv4Addr), name: &str, until: Instant, now: Instant) {
        self.since_sweep += 1;
        if self.since_sweep >= PIN_SWEEP_EVERY {
            self.drop_through(now);
        }
        let pin = self.by_addr.entry(key).or_default();
        let before = pin.names.len();
        pin.names.retain(|_, t| *t > now);
        if !pin.names.contains_key(name)
            && pin.names.len() >= PIN_NAMES_PER_ADDR
            && let Some(soonest) = pin.soonest()
        {
            pin.names.remove(&soonest);
        }
        pin.extend(name, until);
        self.len = self.len - before + pin.names.len();
        if self.len > self.max {
            self.shed(now);
        }
    }
    /// Whether `key` is held, at `now`, by a name `f` accepts. Its expired names go, and the
    /// entry with them once none is left.
    fn holds(
        &mut self,
        key: (Ipv4Addr, Ipv4Addr),
        now: Instant,
        mut f: impl FnMut(&str) -> bool,
    ) -> bool {
        let Some(pin) = self.by_addr.get_mut(&key) else {
            return false;
        };
        let before = pin.names.len();
        pin.names.retain(|_, t| *t > now);
        let after = pin.names.len();
        let held = pin.names.keys().any(|name| f(name));
        if after == 0 {
            self.by_addr.remove(&key);
        }
        self.len = self.len - before + after;
        held
    }
    /// Keep only the names `f` accepts, given with their address and expiry, dropping the
    /// entries left with none.
    fn retain(&mut self, mut f: impl FnMut(&(Ipv4Addr, Ipv4Addr), &str, Instant) -> bool) {
        self.by_addr.retain(|key, pin| {
            pin.names.retain(|name, t| f(key, name, *t));
            !pin.names.is_empty()
        });
        self.len = self.by_addr.values().map(|p| p.names.len()).sum();
    }
    /// Drop every name expiring at or before `cutoff` (expired, for `now`).
    fn drop_through(&mut self, cutoff: Instant) {
        self.since_sweep = 0;
        self.retain(|_, _, t| t > cutoff);
    }
    /// Back within its bound: drop the expired names, then the eighth expiring soonest (ties
    /// with the last of them too).
    fn shed(&mut self, now: Instant) {
        self.drop_through(now);
        let target = self.max - self.max / 8;
        if self.len <= target {
            return;
        }
        let mut expiries: Vec<Instant> = self
            .by_addr
            .values()
            .flat_map(|pin| pin.names.values().copied())
            .collect();
        let (_, &mut cutoff, _) = expiries.select_nth_unstable(self.len - target - 1);
        self.retain(|_, _, t| t > cutoff);
    }
    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.by_addr.is_empty()
    }
}

/// A hub dry-run rule, as a switch judges what it carries by it.
struct TrialRule {
    rule: String,
    /// The layer the hub would enforce under the rule.
    layer: Arc<Egress>,
    /// The addresses the switch handed each source in a DNS answer for a name `layer` allows,
    /// by name and for as long as a pin would hold them: the rule would admit a connection to
    /// one, as its pin would. Its own, so that names it refuses never shed what it holds; its
    /// share of [`MAX_PINS`], so a rule judges an address shed as it would enforce it: refused.
    pins: Mutex<Pins>,
}

/// Whether `pins` hold `dst` for `src`, live, under a name `layer` allows. Expired names go.
fn pinned_by(pins: &Mutex<Pins>, layer: &Egress, src: Ipv4Addr, dst: SocketAddr) -> bool {
    let IpAddr::V4(v4) = dst.ip() else {
        return false;
    };
    pins.lock()
        .unwrap()
        .holds((src, v4), Instant::now(), |name| layer.allows_host(name))
}

/// The guard's call on one direct flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allow,
    Deny,
    /// Denied by the policy, but carried: the guard is in dry-run.
    WouldDeny,
}

/// What DNS denials are counted under: the name, the source, whether a dry-run carried it, and
/// the hub's dry-run rule that would have refused it, if that is what records it.
type DnsDenialKey = (String, Ipv4Addr, bool, Option<String>);

/// The repeats of a DNS denial not yet written out, and what their record says.
#[derive(Debug, Clone, Copy)]
struct DnsRepeats {
    count: u64,
    layer: EgressLayer,
    /// When the last of them happened, in milliseconds since the Unix epoch.
    last_ms: u64,
}

/// Runtime egress enforcement: the static [`Egress`] policy + the set of IPs the
/// DNS resolver dynamically pinned (the A-records it returned for allowed names,
/// with their TTL). Transparent — the guest needs no proxy env: it resolves through
/// us (we refuse names outside the allowlist) and we only let it connect to a static
/// allowed CIDR or an IP we just resolved for an allowed name. A restricted switch
/// serves a single job VM, so the pin set is per-switch (not keyed by VM).
struct EgressGuard {
    /// The default policy — a CI job's own filter, which holds every VM of the job, its
    /// services' included. Replaced whole when an `--egress-file` changes (see
    /// [`EgressGuard::replace_policy`]); a flow takes the policy current when it is decided, so
    /// one being decided never sees half of an edit.
    policy: RwLock<Arc<Egress>>,
    /// Per-source filters, keyed by the source VM's IPv4 (a service that declared its own
    /// egress in its `variables:`), checked after `policy`, never in its place. Fixed for the
    /// switch's life: an `--egress-file` governs the default policy only.
    per_source: HashMap<Ipv4Addr, Arc<Egress>>,
    gateway: Ipv4Addr,
    /// Observe the policy instead of enforcing it. `false` (the default) blocks a denied flow:
    /// NXDOMAIN for a name outside the allowlist, RST/drop for a direct dial. `true` still
    /// records each denial to `denied_log` but carries the flow (a denied name is resolved
    /// and pinned so the guest's connection succeeds). No effect on an unrestricted policy.
    dry_run: bool,
    /// DNS-pinned A-records, keyed by `(source, resolved_ip)` so one VM's resolution never
    /// admits a connection from another VM with a different policy (per-source isolation).
    /// Bounded, as [`Pins`] says.
    pinned: Mutex<Pins>,
    /// `(sentinel, socket)`: a guest flow to `sentinel` is redirected to the host-local
    /// credential registry proxy listening on `socket` (see regproxy.rs). `None` = disabled.
    registry_proxy: Option<(Ipv4Addr, ProxySocket)>,
    /// The uid that proxy's listener must run as: the switch's own.
    proxy_uid: u32,
    /// A guest flow to the address is carried to the loopback one instead, for a test to
    /// stand as its destination.
    #[cfg(test)]
    tcp_redirect: Option<(Ipv4Addr, SocketAddr)>,
    /// Where denials are appended as typed records for the job trace (see egress_report).
    /// `None` = don't record (dev `vk run`, or an unrestricted policy that denies nothing).
    denied_log: Option<PathBuf>,
    /// Audit mode: where the switch appends, for the end-of-job summaries (see egress_report),
    /// every allowed external domain the guest resolves and every external IP it dials without
    /// a matching resolution. `None` = audit off. Independent of the allowlist — an unrestricted
    /// policy still records every contact.
    audit_log: Option<PathBuf>,
    /// Audit mode: every external IP the switch handed a guest in a DNS answer, keyed by
    /// `(source, resolved_ip)` so a subsequent connection from that same VM to one of them is
    /// attributed to its name (already in the domains summary) rather than logged again as a
    /// direct-IP contact — and one VM's resolution never masks another VM's direct dial to the
    /// same IP. Tracked independently of `pinned` because audit runs even under `AllowAll`,
    /// where nothing is pinned. Empty when audit is off.
    dns_ips: Mutex<HashSet<(Ipv4Addr, Ipv4Addr)>>,
    /// Where the bytes forwarded are written for the job trace to read. `None` = don't
    /// count. Unlike the audit channel this is not opt-in: what a job moved over the network
    /// is part of what it cost, and the counting is one relaxed add per copy buffer.
    bytes_log: Option<PathBuf>,
    /// Payload forwarded out of and into the guests, in bytes. Not wire bytes: headers,
    /// retransmits and the vsock framing around them are the host's business, not the job's.
    sent: AtomicU64,
    received: AtomicU64,
    /// What the last publish wrote out, so each one appends only what is new.
    published: Mutex<(u64, u64)>,
    /// Throttles the upstream-resolver failure log (see `log_dns_upstream`).
    dns_log: LogLimiter,
    /// Bounds the DNS denials logged (see `deny_dns`).
    dns_denials: RateLimiter,
    /// Every name a DNS denial was recorded under, by source and outcome, with its repeats not
    /// yet written out (see `deny_dns`). Empty when nothing is recorded.
    dns_denied: Mutex<HashMap<DnsDenialKey, DnsRepeats>>,
    /// The node's cap, checked first for every source, and the first layer a denial is
    /// attributed to (see [`EgressGuard::layer`]). `None` where there is none to check nor
    /// layers to tell apart (dev `vk run`).
    cap: Option<Arc<Egress>>,
    /// A build stage's own layer, what its Dockerfile declares, checked after the default
    /// policy for every source and attributed to the job, whose Dockerfile it is. `None` where
    /// the stage declares nothing.
    declared: Option<Arc<Egress>>,
    /// The services' VMs, by each of their addresses, which a record names its source by; an
    /// address not here is the job's own VM.
    vm_names: HashMap<Ipv4Addr, String>,
    /// The hub's layer for this phase, checked after the node's cap and before the policies
    /// above, for every source alike: what it refuses is refused, dry-run or not. `None` where
    /// the hub restricts nothing.
    hub: Option<Arc<Egress>>,
    /// The hub's dry-run rules, each with the layer the hub would enforce under it: what one
    /// refuses and the switch carries is recorded as that rule's would-be denial, and carried.
    hub_dry_run: Vec<TrialRule>,
    /// How long the denial and audit channels may grow, in bytes: past it a record is dropped
    /// and only counted, and the counts are written out as `omitted` records. `None` =
    /// unbounded. A guest that loops on its lookups fills a channel for as long as it runs.
    record_limit: Option<u64>,
    /// The attempts dropped past `record_limit` since they were last written out.
    dropped: Mutex<HashMap<EgressOutcome, u64>>,
    /// Throttles the failed-flow log (see `log_flow_failure`).
    flow_log: LogLimiter,
}

impl EgressGuard {
    fn new(policy: Egress, gateway: Ipv4Addr) -> Self {
        EgressGuard {
            policy: RwLock::new(Arc::new(policy)),
            per_source: HashMap::new(),
            gateway,
            dry_run: false,
            pinned: Mutex::default(),
            registry_proxy: None,
            proxy_uid: crate::regproxy::euid(),
            #[cfg(test)]
            tcp_redirect: None,
            denied_log: None,
            audit_log: None,
            dns_ips: Mutex::new(HashSet::new()),
            bytes_log: None,
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            published: Mutex::new((0, 0)),
            dns_log: LogLimiter::new(DNS_LOG_WINDOW),
            dns_denials: RateLimiter::new(DNS_LOG_WINDOW, DNS_DENIALS_PER_WINDOW),
            dns_denied: Mutex::new(HashMap::new()),
            cap: None,
            declared: None,
            vm_names: HashMap::new(),
            hub: None,
            hub_dry_run: Vec::new(),
            record_limit: None,
            dropped: Mutex::new(HashMap::new()),
            flow_log: LogLimiter::new(FLOW_LOG_WINDOW),
        }
    }
    fn with_per_source(mut self, per_source: HashMap<Ipv4Addr, Egress>) -> Self {
        self.per_source = per_source
            .into_iter()
            .map(|(src, e)| (src, Arc::new(e)))
            .collect();
        self
    }
    /// See the `dry_run` field.
    fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }
    fn with_registry_proxy(mut self, redirect: Option<(Ipv4Addr, ProxySocket)>) -> Self {
        self.registry_proxy = redirect;
        self
    }
    #[cfg(test)]
    fn with_proxy_uid(mut self, uid: u32) -> Self {
        self.proxy_uid = uid;
        self
    }
    #[cfg(test)]
    fn with_tcp_redirect(mut self, from: Ipv4Addr, to: SocketAddr) -> Self {
        self.tcp_redirect = Some((from, to));
        self
    }
    fn with_denied_log(mut self, path: Option<PathBuf>) -> Self {
        self.denied_log = path;
        self
    }
    fn with_audit_log(mut self, path: Option<PathBuf>) -> Self {
        self.audit_log = path;
        self
    }
    fn with_bytes_log(mut self, path: Option<PathBuf>) -> Self {
        self.bytes_log = path;
        self
    }
    /// See the `cap` field.
    fn with_cap(mut self, cap: Option<Egress>) -> Self {
        self.cap = cap.map(Arc::new);
        self
    }
    /// See the `declared` field.
    fn with_declared(mut self, declared: Option<Egress>) -> Self {
        self.declared = declared.map(Arc::new);
        self
    }
    /// See the `vm_names` field.
    fn with_vm_names(mut self, vm_names: HashMap<Ipv4Addr, String>) -> Self {
        self.vm_names = vm_names;
        self
    }

    /// See the `hub` and `hub_dry_run` fields. An unrestricted layer is no layer, and an
    /// unrestricted dry-run rule would refuse nothing.
    fn with_hub(mut self, hub: Option<Egress>, dry_run: Vec<(String, Egress)>) -> Self {
        self.hub = hub.filter(|h| !matches!(h, Egress::AllowAll)).map(Arc::new);
        let dry_run: Vec<_> = dry_run
            .into_iter()
            .filter(|(_, e)| !matches!(e, Egress::AllowAll))
            .collect();
        // Each rule its share of the one bound, so together they hold no more than `pinned`.
        let share = MAX_PINS / dry_run.len().max(1);
        self.hub_dry_run = dry_run
            .into_iter()
            .map(|(rule, e)| TrialRule {
                rule,
                layer: Arc::new(e),
                pins: Mutex::new(Pins::bounded(share)),
            })
            .collect();
        self
    }

    /// See the `record_limit` field.
    fn with_record_limit(mut self, limit: Option<u64>) -> Self {
        self.record_limit = limit;
        self
    }
    /// Whether a record may still go to `path`: while it is under the `record_limit`, if any.
    /// Past it, the record's `n` attempts with `outcome` are counted as dropped instead.
    fn admit_record(&self, path: &Path, outcome: EgressOutcome, n: u64) -> bool {
        let Some(limit) = self.record_limit else {
            return true;
        };
        if std::fs::metadata(path).map_or(0, |m| m.len()) < limit {
            return true;
        }
        let mut dropped = self.dropped.lock().unwrap_or_else(|e| e.into_inner());
        let count = dropped.entry(outcome).or_default();
        *count = count.saturating_add(n);
        false
    }
    /// Write out what [`Self::admit_record`] dropped since the last time: denials to the denial
    /// channel, contacts to the audit channel.
    fn flush_dropped(&self) {
        let dropped = std::mem::take(&mut *self.dropped.lock().unwrap_or_else(|e| e.into_inner()));
        for (outcome, n) in dropped {
            let path = match outcome {
                EgressOutcome::Observed => &self.audit_log,
                _ => &self.denied_log,
            };
            if let Some(path) = path {
                crate::egress_report::append_omitted(path, outcome, n);
            }
        }
    }

    /// The layer that decides a denial of `src`: the first that `refuses` it, in the order they
    /// are checked — the node's cap, the hub's layer (refusing it unless `hub_allows`), the
    /// job's policy, then the service's own where `src` has one. A destination is reachable
    /// only if every layer allows it. Where none refuses it — a policy edited since — the
    /// narrowest of `src`'s own; [`EgressLayer::Unknown`] without a cap. A denial `blocked`
    /// under dry-run, rather than carried, is the hub's layer's: dry-run softens every other.
    fn layer(
        &self,
        src: Option<Ipv4Addr>,
        refuses: impl Fn(&Egress) -> bool,
        hub_allows: bool,
        blocked: bool,
    ) -> EgressLayer {
        let Some(cap) = &self.cap else {
            return EgressLayer::Unknown;
        };
        if self.dry_run && blocked && !hub_allows {
            EgressLayer::HubRule
        } else if refuses(cap) {
            EgressLayer::NodeCap
        } else if !hub_allows {
            EgressLayer::HubRule
        } else if refuses(&self.default_policy()) || self.declared.as_deref().is_some_and(&refuses)
        {
            EgressLayer::Job
        } else if src.is_some_and(|s| self.per_source.contains_key(&s)) {
            EgressLayer::Service
        } else {
            EgressLayer::Job
        }
    }
    /// [`Self::layer`] of a direct flow to `dst`, each layer held to its own decision, pins
    /// included ([`Self::layer_allows`]).
    fn flow_layer(&self, src: Option<Ipv4Addr>, dst: SocketAddr, blocked: bool) -> EgressLayer {
        let hub_allows = src.is_some_and(|s| self.hub_allows(s, dst));
        self.layer(
            src,
            |layer| src.is_none_or(|s| !self.layer_allows(layer, s, dst)),
            hub_allows,
            blocked,
        )
    }
    /// [`Self::layer`] of a lookup of `name`: a reverse name passes a layer that holds its
    /// address through a pin, as [`Self::reverse_allowed`] decides.
    fn name_layer(&self, src: Ipv4Addr, name: &str, blocked: bool) -> EgressLayer {
        let addr = reverse_v4(name);
        let hub_allows =
            self.hub_allows_host(name) || addr.is_some_and(|ip| self.hub_allows_reverse(src, ip));
        self.layer(
            Some(src),
            |layer| {
                !layer.allows_host(name)
                    && addr.is_none_or(|ip| !pinned_by(&self.pinned, layer, src, (ip, 0).into()))
            },
            hub_allows,
            blocked,
        )
    }
    /// What a record from `src` says beyond itself: its VM, when it is a service's, and the
    /// time.
    fn attrs(&self, src: Option<Ipv4Addr>) -> Attrs {
        Attrs {
            vm: src.and_then(|s| self.vm_names.get(&s).cloned()),
            at_ms: Some(crate::egress_report::now_ms()),
            ..Attrs::default()
        }
    }

    /// Add what has just crossed to the running totals: once per copy buffer for TCP — 8 KiB
    /// at a time, not per byte — and once per datagram for UDP.
    fn count(&self, sent: u64, received: u64) {
        // Only the half that moved. A copy is one direction at a time, and the two counters
        // share a cache line, so adding zero to the other would contend it for nothing.
        if sent > 0 {
            self.sent.fetch_add(sent, Ordering::Relaxed);
        }
        if received > 0 {
            self.received.fetch_add(received, Ordering::Relaxed);
        }
    }

    /// Open the byte channel with a line of zeros, so its existence says a switch is
    /// counting for this phase. Without it an absent file means both "nothing was
    /// forwarded" and "nothing is watching", and a `net.mode = "tap"` job — whose traffic
    /// is real and goes nowhere near here — would be reported as having moved none.
    fn open_bytes(&self) {
        let Some(path) = &self.bytes_log else {
            return;
        };
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            use std::io::Write;
            let _ = file.write_all(b"0 0\n");
        }
    }

    /// Publish what has been forwarded since the last time, appending it to the channel the
    /// reader sums. A delta rather than a total, so several switches can share one file — a
    /// build gives every stage guest its own LAN, and each would otherwise overwrite the
    /// others' figure. Best-effort: a lost update costs a trace one number and the LAN
    /// nothing.
    fn publish_bytes(&self) {
        let Some(path) = &self.bytes_log else {
            return;
        };
        // Read and advanced under the one lock. The totals only rise, so serialising the
        // whole read-modify-write is what keeps a delta positive: loading them outside it
        // lets two publishers take the lock in the opposite order to their loads, and the
        // one that arrives second subtracts a larger total from a smaller one.
        let (d_sent, d_received) = {
            let mut published = self.published.lock().unwrap_or_else(|e| e.into_inner());
            let (sent, received) = (
                self.sent.load(Ordering::Relaxed),
                self.received.load(Ordering::Relaxed),
            );
            let delta = (sent - published.0, received - published.1);
            *published = (sent, received);
            delta
        };
        if d_sent == 0 && d_received == 0 {
            return; // nothing moved; leave the channel alone
        }
        // One `write_all` of one line, as the audit channel does it: two switches appending
        // at once interleave whole records rather than fragments of them.
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            use std::io::Write;
            let _ = file.write_all(format!("{d_sent} {d_received}\n").as_bytes());
        }
    }
    /// Record a flow from `src` refused, or under dry-run carried, to the denial channel for
    /// the job trace to surface, with the layer that decided it. Paired with the switch's own
    /// `eprintln!` operator log at each call site.
    fn record_denial(
        &self,
        src: Option<Ipv4Addr>,
        proto: crate::egress_report::Proto,
        dst: SocketAddr,
        would_block: bool,
    ) {
        self.record_denial_by(src, proto, dst, would_block, None);
    }
    /// [`Self::record_denial`], or with `rule` the would-be denial of that hub dry-run rule.
    fn record_denial_by(
        &self,
        src: Option<Ipv4Addr>,
        proto: crate::egress_report::Proto,
        dst: SocketAddr,
        would_block: bool,
        rule: Option<&str>,
    ) {
        let outcome = match would_block || rule.is_some() {
            true => EgressOutcome::WouldBlock,
            false => EgressOutcome::Blocked,
        };
        if let Some(path) = &self.denied_log
            && self.admit_record(path, outcome, 1)
        {
            let attrs = Attrs {
                layer: Some(match rule {
                    Some(_) => EgressLayer::HubRule,
                    None => self.flow_layer(src, dst, outcome == EgressOutcome::Blocked),
                }),
                would_block: outcome == EgressOutcome::WouldBlock,
                rule: rule.map(str::to_string),
                ..self.attrs(src)
            };
            crate::egress_report::append(path, proto, &dst.to_string(), &attrs);
        }
    }
    /// Record `target` as a lookup from `src` refused (or, in dry-run, carried: `would_block`),
    /// and log `line` within the [`DNS_DENIALS_PER_WINDOW`] budget; a line past it carries the
    /// count of those not logged. Every denial is recorded: the first of a name from a source
    /// with an outcome at once, its repeats counted and written out by
    /// [`EgressGuard::flush_dns_denials`] with the time of the last, and past
    /// [`DNS_DENIED_NAMES`] such names under [`DNS_DENIED_MORE`].
    fn deny_dns(
        &self,
        src: Ipv4Addr,
        target: &str,
        would_block: bool,
        line: impl FnOnce() -> String,
    ) {
        self.record_dns_denial(src, target, would_block, None);
        let Some(dropped) = self.dns_denials.admit(Instant::now()) else {
            return;
        };
        let more = match dropped {
            0 => String::new(),
            n => format!(" ({n} more not logged)"),
        };
        eprintln!("switch: {}{more}", line());
    }
    /// The record [`Self::deny_dns`] makes, or with `rule` the would-be denial of that hub
    /// dry-run rule, which is not logged: a rule under trial is the hub's to show.
    fn record_dns_denial(
        &self,
        src: Ipv4Addr,
        target: &str,
        would_block: bool,
        rule: Option<&str>,
    ) {
        let would_block = would_block || rule.is_some();
        if let Some(path) = &self.denied_log {
            let at_ms = crate::egress_report::now_ms();
            let first = {
                let mut denied = self.dns_denied.lock().unwrap_or_else(|e| e.into_inner());
                let mut key = (
                    target.to_string(),
                    src,
                    would_block,
                    rule.map(str::to_string),
                );
                if !denied.contains_key(&key) && denied.len() >= DNS_DENIED_NAMES {
                    key.0 = DNS_DENIED_MORE.to_string();
                }
                match denied.get_mut(&key) {
                    Some(repeats) => {
                        repeats.count += 1;
                        repeats.last_ms = at_ms;
                        None
                    }
                    None => {
                        let layer = match rule {
                            Some(_) => EgressLayer::HubRule,
                            None => self.name_layer(src, target, !would_block),
                        };
                        let repeats = DnsRepeats {
                            count: 0,
                            layer,
                            last_ms: at_ms,
                        };
                        denied.insert(key.clone(), repeats);
                        Some((key.0, layer))
                    }
                }
            };
            let outcome = match would_block {
                true => EgressOutcome::WouldBlock,
                false => EgressOutcome::Blocked,
            };
            if let Some((name, layer)) = first
                && self.admit_record(path, outcome, 1)
            {
                let attrs = Attrs {
                    layer: Some(layer),
                    would_block,
                    at_ms: Some(at_ms),
                    rule: rule.map(str::to_string),
                    ..self.attrs(Some(src))
                };
                crate::egress_report::append(path, crate::egress_report::Proto::Dns, &name, &attrs);
            }
        }
    }
    /// Write out the repeats [`EgressGuard::deny_dns`] counted since the last time, one record
    /// per name, source and outcome, then what was dropped past the `record_limit`.
    fn flush_dns_denials(&self) {
        self.flush_repeats();
        self.flush_dropped();
    }
    /// The repeats part of [`Self::flush_dns_denials`].
    fn flush_repeats(&self) {
        let Some(path) = &self.denied_log else {
            return;
        };
        let repeats: Vec<(DnsDenialKey, DnsRepeats)> = {
            let mut denied = self.dns_denied.lock().unwrap_or_else(|e| e.into_inner());
            denied
                .iter_mut()
                .filter(|(_, r)| r.count > 0)
                .map(|(key, r)| {
                    let taken = DnsRepeats {
                        count: std::mem::take(&mut r.count),
                        ..*r
                    };
                    (key.clone(), taken)
                })
                .collect()
        };
        for ((name, src, would_block, rule), r) in repeats {
            let outcome = match would_block {
                true => EgressOutcome::WouldBlock,
                false => EgressOutcome::Blocked,
            };
            if !self.admit_record(path, outcome, r.count) {
                continue;
            }
            let attrs = Attrs {
                layer: Some(r.layer),
                would_block,
                at_ms: Some(r.last_ms),
                rule,
                ..self.attrs(Some(src))
            };
            crate::egress_report::append_repeats(
                path,
                crate::egress_report::Proto::Dns,
                &name,
                r.count,
                &attrs,
            );
        }
    }
    /// Name the upstream resolver and the reason it failed a guest's lookup, throttled to
    /// one line per fault per [`DNS_LOG_WINDOW`]: nothing else in the switch says why a
    /// guest's name resolution stopped working, and a host with no resolver fails every
    /// lookup every VM makes.
    fn log_dns_upstream(&self, upstream: SocketAddr, question: &str, err: &UpstreamError) {
        let Some(suppressed) = self.dns_log.admit((upstream, err.kind()), Instant::now()) else {
            return;
        };
        let more = match suppressed {
            0 => String::new(),
            n => format!(" ({n} more since the last line)"),
        };
        eprintln!("switch: dns upstream {upstream} failed for {question}: {err}{more}");
    }
    /// Name a flow that ended with an error and the fault behind it, throttled to one line per
    /// fault per [`FLOW_LOG_WINDOW`]. Keyed by (destination, error kind), so the named guest is
    /// whichever hit the fault first this window and the count spans every guest that hit it.
    fn log_flow_failure(&self, guest: SocketAddr, dst: SocketAddr, err: &std::io::Error) {
        let Some(suppressed) = self.flow_log.admit((dst, err.kind()), Instant::now()) else {
            return;
        };
        let more = match suppressed {
            0 => String::new(),
            n => format!(" ({n} more since the last line)"),
        };
        eprintln!("switch: tcp {guest} -> {dst} failed: {err}{more}");
    }
    /// Record an allowed external domain the guest resolved to the audit channel, for the
    /// end-of-job "domains contacted" summary and the standing list of names a job reaches
    /// (see sites). No-op only where nothing reads the channel: a CI job always has one.
    fn record_contact(&self, src: Ipv4Addr, name: &str) {
        if let Some(path) = &self.audit_log
            && self.admit_record(path, EgressOutcome::Observed, 1)
        {
            crate::egress_report::append_contact(path, name, &self.attrs(Some(src)));
        }
    }
    /// Remember the A-record IPs the switch just handed `src` for an allowed name, so a
    /// connection from that VM to one of them is not re-logged as a direct-IP contact. No-op
    /// where there is no channel. Paid by every CI job now that the channel is always open, and
    /// held to [`MAX_DNS_IPS`]: an address resolved past it is logged as a direct-IP contact if
    /// dialed, which the channel's own bound holds.
    fn record_dns_ips(&self, src: Ipv4Addr, ips: &[Ipv4Addr]) {
        if self.audit_log.is_none() {
            return;
        }
        let mut dns_ips = self.dns_ips.lock().unwrap();
        for ip in ips {
            if dns_ips.len() >= MAX_DNS_IPS {
                break;
            }
            dns_ips.insert((src, *ip));
        }
    }
    /// Record an allowed external `ip:port` that `src` dialed to the audit channel — but only
    /// when the switch never resolved that IP for that same VM, so the "IPs/ports contacted"
    /// summary shows exactly the direct-IP egress the "domains contacted" summary cannot
    /// (dedup is on `(src, ip)`; DNS answers carry no port). No-op where there is no channel.
    /// A set lookup per outbound connection, which a CI job now always pays; the append
    /// behind it is reached only by a guest that dials an address it never resolved.
    fn record_ip_contact(
        &self,
        src: Ipv4Addr,
        dst: SocketAddrV4,
        proto: crate::egress_report::Proto,
    ) {
        let Some(path) = &self.audit_log else {
            return;
        };
        if self.dns_ips.lock().unwrap().contains(&(src, *dst.ip()))
            || !self.admit_record(path, EgressOutcome::Observed, 1)
        {
            return;
        }
        let attrs = Attrs {
            proto: Some(proto),
            ..self.attrs(Some(src))
        };
        crate::egress_report::append_ip_contact(path, &dst.to_string(), &attrs);
    }
    /// Any restriction at all — the node's cap, the default policy, any service's or the
    /// hub's layer. Drives the startup log summary.
    fn restricted(&self) -> bool {
        self.cap.as_deref().is_some_and(Egress::restricts)
            || self.default_policy().restricts()
            || self.declared.is_some()
            || !self.per_source.is_empty()
            || self.hub.is_some()
    }
    /// Whether `src`'s lookups are held to an allowlist: one of the node's layers', or the
    /// hub's.
    fn restricted_for(&self, src: Ipv4Addr) -> bool {
        let job = self.default_policy();
        self.node_layers(&job, src).any(Egress::restricts) || self.hub.is_some()
    }
    /// Whether what the policies cannot check — a lookup the switch cannot read or rebuild —
    /// is carried under dry-run: only where the hub restricts nothing, since dry-run softens the
    /// node's layers, never the hub's.
    fn soft(&self) -> bool {
        self.dry_run && self.hub.is_none()
    }
    fn default_policy(&self) -> Arc<Egress> {
        self.policy.read().unwrap().clone()
    }
    /// The node's layers that hold `src`, given the job's policy `job`, in the order they are
    /// checked: the node's cap, the job's, a build stage's declared one, then the service's
    /// own where `src` has one. Each is checked alone, and dry-run softens them all; the hub's
    /// layer is apart. `src` is authenticated by `handle_frame` against the address bound to
    /// its port, so a guest cannot forge a sibling's source to select its layers.
    fn node_layers<'a>(
        &'a self,
        job: &'a Egress,
        src: Ipv4Addr,
    ) -> impl Iterator<Item = &'a Egress> {
        self.cap
            .as_deref()
            .into_iter()
            .chain(std::iter::once(job))
            .chain(self.declared.as_deref())
            .chain(self.per_source.get(&src).map(|p| &**p))
    }
    /// Replace the default policy and remove disallowed names from the DNS pins, revoking
    /// their access before the TTL expires. An address stays pinned until the latest expiry
    /// among its still-allowed names. The policy holds every source, so every source's pins
    /// are pruned. Prune under the write lock: [`Self::record_if_allowed`] either pins under
    /// the old policy before this pruning, or waits and checks the new policy.
    fn replace_policy(&self, policy: Egress) {
        let mut current = self.policy.write().unwrap();
        self.pinned
            .lock()
            .unwrap()
            .retain(|_, name, _| policy.allows_host(name));
        *current = Arc::new(policy);
    }
    /// May `src`'s resolver answer this name? (allowed names get forwarded + pinned.) Every
    /// node layer of `src` must allow it, which dry-run softens; the hub's layer is
    /// [`Self::hub_allows_host`].
    fn name_allowed(&self, src: Ipv4Addr, host: &str) -> bool {
        let job = self.default_policy();
        self.node_layers(&job, src).all(|l| l.allows_host(host))
    }
    /// Does the hub's layer allow this name? Yes where it restricts nothing.
    fn hub_allows_host(&self, host: &str) -> bool {
        self.hub.as_ref().is_none_or(|h| h.allows_host(host))
    }
    /// Allow a reverse lookup of `ip`, regardless of its name, when every restricting node
    /// layer holds a live pin for `src`. Dry-run softens this check; the hub's check is
    /// [`Self::hub_allows_reverse`]. The reverse name identifies an address the switch gave
    /// `src` for an allowed name, which `src` may already dial. The guest chooses only which
    /// of those addresses to query. A listed range does not qualify: the guest could choose
    /// any address in it to encode data in the name.
    fn reverse_allowed(&self, src: Ipv4Addr, ip: Ipv4Addr) -> bool {
        let job = self.default_policy();
        self.node_layers(&job, src)
            .all(|l| !l.restricts() || pinned_by(&self.pinned, l, src, (ip, 0).into()))
    }
    /// Does the hub's layer allow a reverse lookup of `ip` from `src`? As
    /// [`Self::reverse_allowed`] decides for a node layer; yes where it restricts nothing.
    fn hub_allows_reverse(&self, src: Ipv4Addr, ip: Ipv4Addr) -> bool {
        self.hub
            .as_ref()
            .is_none_or(|hub| pinned_by(&self.pinned, hub, src, (ip, 0).into()))
    }
    /// Whether `src`'s node layers, then the hub's, admit the reverse name `name` of `ip`: by
    /// the name, or by a pin of `ip` ([`Self::reverse_allowed`], [`Self::hub_allows_reverse`]).
    fn reverse_admits(&self, src: Ipv4Addr, name: &str, ip: Ipv4Addr) -> (bool, bool) {
        (
            self.name_allowed(src, name) || self.reverse_allowed(src, ip),
            self.hub_allows_host(name) || self.hub_allows_reverse(src, ip),
        )
    }
    /// Does the hub's layer allow a direct flow from `src` to `dst`? As [`Self::layer_allows`]
    /// decides for every layer; yes where it restricts nothing.
    fn hub_allows(&self, src: Ipv4Addr, dst: SocketAddr) -> bool {
        self.hub
            .as_ref()
            .is_none_or(|hub| self.layer_allows(hub, src, dst))
    }
    /// Does `layer` alone admit a direct flow from `src` to `dst`? Unrestricted, yes. Otherwise
    /// DNS must go to our resolver (so pinning holds), and `dst` must be in a range `layer`
    /// lists, or an address pinned for `src` under a name `layer` allows: a pin admits an
    /// address only through the layers that allow its name, so a name one layer allows never
    /// opens an address another refuses.
    fn layer_allows(&self, layer: &Egress, src: Ipv4Addr, dst: SocketAddr) -> bool {
        if !layer.restricts() {
            return true;
        }
        if dst.port() == DNS_PORT && dst.ip() != IpAddr::V4(self.gateway) {
            return false; // force DNS through the switch
        }
        layer.allows_ip(dst.ip(), dst.port()) || pinned_by(&self.pinned, layer, src, dst)
    }
    /// Record, for each hub dry-run rule that would refuse a lookup of `name` the switch is
    /// carrying, that rule's would-be denial. A rule allows a reverse name whose address its
    /// own pins hold, as the hub's layer would ([`Self::hub_allows_reverse`]).
    fn dry_run_rules_dns(&self, src: Ipv4Addr, name: &str) {
        let addr = reverse_v4(name);
        for TrialRule { rule, layer, pins } in &self.hub_dry_run {
            let reverse = addr.is_some_and(|ip| pinned_by(pins, layer, src, (ip, 0).into()));
            if !layer.allows_host(name) && !reverse {
                self.record_dns_denial(src, name, true, Some(rule));
            }
        }
    }
    /// Remember that the switch handed `src` these addresses for `name`, for each hub dry-run
    /// rule allowing `name` to judge a connection to one as its pin would ([`TrialRule::pins`]).
    fn pin_for_trials(&self, src: Ipv4Addr, name: &str, ips: &[Ipv4Addr], ttl: u32) {
        let now = Instant::now();
        let until = now + Duration::from_secs(u64::from(ttl).max(30) + 60);
        for trial in self
            .hub_dry_run
            .iter()
            .filter(|t| t.layer.allows_host(name))
        {
            let mut pins = trial.pins.lock().unwrap();
            for ip in ips.iter().filter(|ip| !unroutable(**ip)) {
                pins.pin((src, *ip), name, until, now);
            }
        }
    }
    /// Record, for each hub dry-run rule that would refuse a direct flow the switch is
    /// carrying, that rule's would-be denial: as the switch would decide it under the rule's
    /// layer, its pins included.
    fn dry_run_rules_flow(
        &self,
        src: Option<Ipv4Addr>,
        proto: crate::egress_report::Proto,
        dst: SocketAddr,
    ) {
        let Some(s) = src else {
            return;
        };
        if self.hub_dry_run.is_empty() {
            return;
        }
        let foreign_dns = dst.port() == DNS_PORT && dst.ip() != IpAddr::V4(self.gateway);
        for TrialRule { rule, layer, pins } in &self.hub_dry_run {
            let allows = layer.allows_ip(dst.ip(), dst.port()) || pinned_by(pins, layer, s, dst);
            if foreign_dns || !allows {
                self.record_denial_by(src, proto, dst, true, Some(rule));
            }
        }
    }
    /// Pin the A-records `src` resolved `name` to for their TTL (+ a small grace), scoped to
    /// the resolving source so the guest's imminent connection to one of them is permitted —
    /// and only that guest's, not another VM's. Returns whether every node layer of `src`
    /// allows `name` now, which is checked and pinned under one read of the policy so an edit
    /// landing in between cannot leave a pin for a name it removed. Dry-run pins a refused name
    /// too, whose addresses then pass only the layers that allow it ([`Self::layer_allows`]).
    /// Never pin [`unroutable`] answers: an allowed name's zone must not add loopback or
    /// link-local addresses to the policy, even though the proxies refuse them before
    /// dialling. A name the hub's layer refuses is never pinned, dry-run or not; nor is
    /// anything where no layer restricts `src`.
    fn record_if_allowed(&self, src: Ipv4Addr, name: &str, ips: &[Ipv4Addr], ttl: u32) -> bool {
        let job = self.policy.read().unwrap();
        let allowed = self.node_layers(&job, src).all(|l| l.allows_host(name));
        if !self.hub_allows_host(name) {
            return false;
        }
        let restricted = self.node_layers(&job, src).any(Egress::restricts) || self.hub.is_some();
        if (!allowed && !self.dry_run) || !restricted || ips.is_empty() {
            return allowed;
        }
        let now = Instant::now();
        let until = now + Duration::from_secs(u64::from(ttl).max(30) + 60);
        let mut pinned = self.pinned.lock().unwrap();
        for ip in ips.iter().filter(|ip| !unroutable(**ip)) {
            pinned.pin((src, *ip), name, until, now);
        }
        allowed
    }
    /// May `src` open a direct flow to `dst` under the node's layers? Each of them must allow
    /// it ([`Self::layer_allows`]); the hub's layer is [`Self::hub_allows`].
    fn allows(&self, src: Ipv4Addr, dst: SocketAddr) -> bool {
        let job = self.default_policy();
        self.node_layers(&job, src)
            .all(|l| self.layer_allows(l, src, dst))
    }
    /// What to do with a direct flow from `src` to `dst`: refused if the hub's layer refuses it
    /// ([`Self::hub_allows`]), whatever dry-run says; then [`Self::allows`], softened to
    /// [`Verdict::WouldDeny`] in dry-run. A `None` source (not IPv4) is denied.
    fn verdict(&self, src: Option<Ipv4Addr>, dst: SocketAddr) -> Verdict {
        if src.is_some_and(|s| !self.hub_allows(s, dst)) {
            Verdict::Deny
        } else if src.is_some_and(|s| self.allows(s, dst)) {
            Verdict::Allow
        } else if self.dry_run && src.is_some() {
            // Only soften denials for guest flows: no IPv4 source means no policy.
            Verdict::WouldDeny
        } else {
            Verdict::Deny
        }
    }
    /// Decide a proxied flow and record it: an allowed one as an audited IP contact, a denied
    /// one to the denial channel. Returns whether to carry it. A TCP would-be denial is
    /// recorded at the SYN gate (`reject_denied_syn`) instead.
    fn admit_flow(
        &self,
        proto: crate::egress_report::Proto,
        src: Option<Ipv4Addr>,
        dst: SocketAddr,
    ) -> bool {
        let tag = proto.as_str();
        let verdict = self.verdict(src, dst);
        // A TCP flow's are recorded at the SYN gate, as its would-be denial is.
        if verdict != Verdict::Deny && proto != crate::egress_report::Proto::Tcp {
            self.dry_run_rules_flow(src, proto, dst);
        }
        match verdict {
            Verdict::Allow => {
                if let (Some(s), SocketAddr::V4(v4)) = (src, dst) {
                    self.record_ip_contact(s, v4, proto);
                }
                true
            }
            Verdict::Deny => {
                eprintln!("switch: egress denied ({tag}) {dst}");
                self.record_denial(src, proto, dst, false);
                false
            }
            Verdict::WouldDeny => {
                if proto != crate::egress_report::Proto::Tcp {
                    eprintln!("switch: egress would deny ({tag}) {dst} — dry-run, allowed");
                    self.record_denial(src, proto, dst, true);
                }
                true
            }
        }
    }

    /// If the SYN in `ip` opens a TCP connection this switch will not carry — its source's
    /// policy denies it, or its destination is one no network routes — return the RST frame
    /// refusing it; otherwise `None`, so the packet egresses normally. Rejecting the SYN
    /// (rather than letting ipstack complete the handshake and then reset the flow) makes the
    /// guest's connect() fail at once with ECONNREFUSED. The source IPv4 comes from the SYN itself, so the right per-source policy
    /// applies.
    fn reject_denied_syn(&self, ip: &[u8], client_mac: Mac) -> Option<Vec<u8>> {
        let syn = parse_tcp_syn(ip)?;
        // The registry-proxy sentinel bypasses the allowlist (a host-local
        // service, spliced in proxy_tcp), so it must never be rejected here.
        if let Some((sentinel, _)) = &self.registry_proxy
            && syn.dst.ip() == sentinel
        {
            return None;
        }
        let verdict = self.verdict(Some(*syn.src.ip()), SocketAddr::V4(syn.dst));
        if verdict != Verdict::Allow && syn.dst == SocketAddrV4::new(self.gateway, DNS_PORT) {
            // The gateway resolver serves UDP only, so this is a resolver's TCP retry, not
            // egress: refused, as there is nothing to carry it to, but not recorded.
            eprintln!("switch: no DNS over TCP at {} — sent RST", syn.dst);
            return tcp_rst_frame(&syn, client_mac);
        }
        if verdict == Verdict::Deny {
            eprintln!("switch: egress denied (tcp) {} — sent RST", syn.dst);
            self.record_denial(
                Some(*syn.src.ip()),
                crate::egress_report::Proto::Tcp,
                SocketAddr::V4(syn.dst),
                false,
            );
            return tcp_rst_frame(&syn, client_mac);
        }
        if unroutable(*syn.dst.ip()) {
            // Not a policy decision, so it is not recorded as a denial: the address itself
            // goes nowhere, and the host would fail the dial too, just seconds later. Nor is
            // a dry-run would-be denial to it, since the flow is refused, not carried.
            eprintln!("switch: unroutable destination {} — sent RST", syn.dst);
            return tcp_rst_frame(&syn, client_mac);
        }
        self.dry_run_rules_flow(
            Some(*syn.src.ip()),
            crate::egress_report::Proto::Tcp,
            SocketAddr::V4(syn.dst),
        );
        if verdict == Verdict::WouldDeny {
            // The one record of a TCP would-be denial: `admit_flow` does not repeat it (a pin
            // that expires in between is carried unrecorded).
            eprintln!(
                "switch: egress would deny (tcp) {} — dry-run, allowed",
                syn.dst
            );
            self.record_denial(
                Some(*syn.src.ip()),
                crate::egress_report::Proto::Tcp,
                SocketAddr::V4(syn.dst),
                true,
            );
        }
        None
    }
}

/// The `log` backend of the switch process: `ipstack` reports a reset connection or a
/// dropped packet through the `log` crate, and without a backend those lines are
/// dropped. stderr is switch.log, so they land next to the switch's own diagnostics.
struct SwitchLog(log::LevelFilter);

impl log::Log for SwitchLog {
    fn enabled(&self, meta: &log::Metadata) -> bool {
        meta.level() <= self.0
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!(
                "{}",
                log_line(record.level(), record.target(), record.args())
            );
        }
    }
    fn flush(&self) {}
}

/// Use the usual `switch:` prefix, followed by level and reporting module,
/// to distinguish ipstack messages from the switch's own diagnostics.
fn log_line(level: log::Level, target: &str, args: &std::fmt::Arguments) -> String {
    format!(
        "switch: {} {target}: {args}",
        level.as_str().to_ascii_lowercase()
    )
}

/// Install the switch's log backend with `VK_SWITCH_LOG` (default: `warn`).
/// `debug` and `trace` enable ipstack's per-flow and per-packet diagnostics without
/// a rebuild. One bare level applies process-wide; `RUST_LOG`-style per-module
/// filters fail to parse and fall back to `warn`.
fn install_logger() {
    let level = std::env::var("VK_SWITCH_LOG")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(log::LevelFilter::Warn);
    if log::set_boxed_logger(Box::new(SwitchLog(level))).is_ok() {
        log::set_max_level(level);
    }
}

/// Logs once per window per fault, counting suppressed lines so the operator sees the scale.
/// Keying by fault rather than by lookup keeps one entry per upstream failure kind. The window
/// is per instance, so callers throttle independently.
struct LogLimiter {
    window: Duration,
    /// Per key: when it last printed, and how many lines it has suppressed since.
    seen: Mutex<HashMap<(SocketAddr, std::io::ErrorKind), (Instant, u64)>>,
}

impl LogLimiter {
    fn new(window: Duration) -> Self {
        LogLimiter {
            window,
            seen: Mutex::new(HashMap::new()),
        }
    }
    /// Returns the suppressed count if `key` can print now, or `None` to stay quiet.
    /// Passing `now` lets tests run without sleeping.
    fn admit(&self, key: (SocketAddr, std::io::ErrorKind), now: Instant) -> Option<u64> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        match seen.get_mut(&key) {
            None => {
                seen.insert(key, (now, 0));
                Some(0)
            }
            Some((last, suppressed)) if now.duration_since(*last) < self.window => {
                *suppressed += 1;
                None
            }
            Some((last, suppressed)) => {
                *last = now;
                Some(std::mem::take(suppressed))
            }
        }
    }
}

/// Admits up to `budget` events per window and counts the rest, for a log whose keys are the
/// guest's to choose (a per-key [`LogLimiter`] would grow with them).
struct RateLimiter {
    window: Duration,
    budget: u32,
    /// When the current window opened, how many it admitted, and how many were refused since
    /// the last admitted one.
    state: Mutex<(Instant, u32, u64)>,
}

impl RateLimiter {
    fn new(window: Duration, budget: u32) -> Self {
        RateLimiter {
            window,
            budget,
            state: Mutex::new((Instant::now(), 0, 0)),
        }
    }
    /// Returns how many events were refused since the last admitted one if this one is
    /// admitted, or `None` to drop it. Passing `now` lets tests run without sleeping.
    fn admit(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (opened, admitted, refused) = &mut *state;
        if now.saturating_duration_since(*opened) >= self.window {
            (*opened, *admitted) = (now, 0);
        }
        if *admitted < self.budget {
            *admitted += 1;
            Some(std::mem::take(refused))
        } else {
            *refused += 1;
            None
        }
    }
}

/// A destination no network carries, decided from the address alone: RFC 5737 documentation
/// ranges, `0.0.0.0/8`, loopback, link-local, multicast and broadcast. Most of these only buy
/// the guest a handshake ipstack completes locally and a host dial that fails a few seconds
/// later. Loopback and link-local are worse: the host dials them as its own, so a guest would
/// reach the host's localhost services and a cloud's metadata endpoint (169.254.169.254).
/// Refused whatever the egress policy, for TCP and UDP alike ([`refuse_unroutable`]).
/// Private ranges are deliberately absent: a guest reaching the host's LAN is ordinary.
fn unroutable(dst: Ipv4Addr) -> bool {
    dst.is_documentation()
        || dst.octets()[0] == 0
        || dst.is_loopback()
        || dst.is_link_local()
        || dst.is_multicast()
        || dst.is_broadcast()
}

/// Guest egress and `ADD` reject [`unroutable`] IPv4 addresses. For IPv6, reject loopback,
/// unspecified, multicast, link-local (`fe80::/10`) and IPv4-mapped unroutable addresses.
pub fn unroutable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => unroutable(v4),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some_and(unroutable)
        }
    }
}

/// Refuse [`unroutable`] destinations before the host dials. IPv6 checks cover loopback,
/// unspecified, multicast, link-local (`fe80::/10`), and IPv4-mapped unroutable addresses
/// as defence in depth: egress is IPv4-only. Log refusals without recording denials,
/// since these are not policy decisions.
fn refuse_unroutable(proto: &str, dst: SocketAddr) -> bool {
    let refused = unroutable_ip(dst.ip());
    if refused {
        eprintln!("switch: unroutable destination ({proto}) {dst} — dropped");
    }
    refused
}

/// Map each NIC's backend-assigned MAC to its IP address and owning VM.
fn nic_macs(nics: impl Iterator<Item = (Ipv4Addr, VmId)>) -> HashMap<Mac, (Ipv4Addr, VmId)> {
    nics.filter_map(|(ip, vm)| Some((parse_mac(&vk_core::net::mac_for_ip(ip))?, (ip, vm))))
        .collect()
}

#[derive(Default)]
struct Inner {
    /// frame sink for each connected VM (its writer task)
    ports: HashMap<PortId, UnboundedSender<Vec<u8>>>,
    /// learned source MAC -> port (inter-VM L2 delivery)
    mac_port: HashMap<Mac, PortId>,
    /// IP -> MAC, so egress replies carry the owning VM's ethernet destination. Only the VM
    /// whose port is bound to an IP can source frames from it (see `handle_frame`), so each
    /// entry is set by that IP's real owner.
    ip_mac: HashMap<Ipv4Addr, Mac>,
    /// Authoritative IP -> port, from the executor-assigned address of each listen socket (a
    /// VM cannot choose which per-VM socket its frames arrive on). Selects the source's egress
    /// policy on ingress and routes egress replies on return — neither trusts a guest-supplied
    /// address.
    ip_port: HashMap<Ipv4Addr, PortId>,
    /// address -> owning VM, from the run's listen configuration
    ip_vm: HashMap<Ipv4Addr, VmId>,
    /// each NIC's MAC (`mac_for_ip` of its address, as both backends assign it) -> that
    /// address and its owning VM, so no other VM can source frames from it
    /// ([`Inner::claims_another_vm`]) or be flooded frames meant for it
    mac_nic: HashMap<Mac, (Ipv4Addr, VmId)>,
    /// connected port -> owning VM, paired with `ip_vm` for anti-spoofing
    port_vm: HashMap<PortId, VmId>,
    /// DHCP: stable lease per client MAC
    leases: HashMap<Mac, Ipv4Addr>,
    /// DHCP: per-MAC address reservations (run-assigned svc.ips). A reserved MAC
    /// gets its fixed IP; the pool skips reserved IPs so it never collides.
    reservations: HashMap<Mac, Ipv4Addr>,
    next_idx: u32,
    /// DHCP: leases granted without a router or resolver ([`Spawn::unrouted`])
    unrouted: HashSet<Ipv4Addr>,
}

struct Switch {
    cfg: Cfg,
    inner: Mutex<Inner>,
    /// IPv4 packets from any VM destined off-subnet -> the shared ipstack
    egress_tx: UnboundedSender<Vec<u8>>,
    next_port: AtomicU32,
    /// service name -> IP, answered by the gateway resolver (replaces /etc/hosts)
    hosts: Arc<HashMap<String, Ipv4Addr>>,
    /// upstream resolvers (the host's own) for everything else; forwarded across in order,
    /// with retries, so one flaky resolver or a dropped datagram does not fail a lookup
    upstreams: Arc<[SocketAddr]>,
    /// egress policy + the DNS-pinned IP set (shared with the ipstack egress tasks)
    egress: Arc<EgressGuard>,
    /// gateway DNS lookups in flight, at most [`MAX_DNS_IN_FLIGHT`]
    dns_slots: Arc<tokio::sync::Semaphore>,
}

/// How a consumer spawns its switch: the listen sockets (one per VM on the LAN),
/// the gateway identity, the resolver's local names, the egress allowlists
/// (empty = unrestricted), and where the log goes.
pub struct Spawn {
    /// One `(socket, address, VM)` tuple per NIC. Shared VM ids let a multi-homed guest source
    /// any of its addresses on any of its ports without admitting another guest's addresses.
    pub listen: Vec<(PathBuf, Ipv4Addr, u32)>,
    pub gateway: Ipv4Addr,
    pub prefix: u8,
    /// resolver entries served over the gateway DNS (`name=ip`)
    pub hosts: Vec<(String, String)>,
    /// per-MAC DHCP reservations (`mac`, `ip`): a guest with this MAC gets exactly
    /// this address instead of a pool lease, so an image-init sibling that DHCPs
    /// eth0 lands on the IP the resolver advertises for its name
    pub reservations: Vec<(String, String)>,
    /// Addresses whose DHCP lease carries no router or resolver: the switch ports of a guest
    /// whose eth0 is a host tap, whose default route and DNS go through the tap. A Windows
    /// guest DHCPs those ports, and would otherwise hold two default routes.
    pub unrouted: Vec<Ipv4Addr>,
    pub allow_ip: Vec<String>,
    pub allow_name: Vec<String>,
    /// Force allowlist mode even when both lists are empty: an empty allowlist then denies
    /// everything (`Egress::restricted`) instead of collapsing to unrestricted. Set by the
    /// CI executor for a phase whose egress is configured (so `allow_name = []` = deny all);
    /// `false` for dev `vk run`, where an unset allowlist means unrestricted.
    pub restrict: bool,
    /// Dry-run the allowlist: evaluate the policy and record would-be denials for the
    /// job trace, but carry the flow instead of blocking it (see `EgressGuard::dry_run`).
    /// Covers the cap and the default and per-source policies alike, never the hub's layer;
    /// no effect on an unrestricted one.
    pub dry_run: bool,
    /// Per-source egress filters — a service that set its own `MICROVM_EGRESS_ALLOW_*`
    /// (see vm.rs). Each entry `(source-ip, allow_ip, allow_name)` is always a restricted
    /// allowlist (empty = deny), checked for that source after the default policy, which
    /// holds every source.
    pub per_source: Vec<(Ipv4Addr, Vec<String>, Vec<String>)>,
    /// The node's cap, checked for every source before the policies above, and the layer a
    /// denial is attributed to first (see vk_hub_proto::egress). `None` = no cap, nor layers to
    /// tell apart (dev `vk run`).
    pub cap: Option<Cap>,
    /// A build stage's own layer, what its Dockerfile declares, checked for every source after
    /// the default policy. `None` = no such layer.
    pub declared: Option<Cap>,
    /// The service each VM address belongs to, which records name their source by; an address
    /// not listed is the job's own VM.
    pub vm_names: Vec<(Ipv4Addr, String)>,
    /// The hub's layer for this phase, enforced for every source on top of the policies above
    /// and never softened by `dry_run`, with its dry-run rules. Written to [`HUB_EGRESS`] beside
    /// `log` for the switch to read. `None` = no hub layer.
    pub hub: Option<HubLayer>,
    /// How long the denial and audit channels may grow, in bytes; past it records are only
    /// counted (see egress_report). `None` = unbounded.
    pub record_limit: Option<u64>,
    /// Take the default policy from this [`EgressFile`] instead of `allow_ip`/`allow_name`,
    /// and follow its edits for the switch's life. `None` = the lists above, fixed.
    pub egress_file: Option<PathBuf>,
    /// `(sentinel, socket)`: redirect a guest flow to `sentinel` to the host-local
    /// credential registry proxy listening on `socket` (see regproxy.rs). `None` = disabled.
    pub registry_proxy: Option<(Ipv4Addr, ProxySocket)>,
    pub log: PathBuf,
    /// Where the switch appends typed egress-denial records for the job trace (see
    /// egress_report). `None` = don't record (dev `vk run`).
    pub denied_log: Option<PathBuf>,
    /// Audit mode: where the switch appends every allowed external domain the guest
    /// resolves, for the end-of-job "domains contacted" summary. `None` = audit off.
    pub audit_log: Option<PathBuf>,
    /// Where the switch publishes the bytes it has forwarded, for the end-of-job resource
    /// line. `None` = don't count, which only the standalone `vk switch` reaches: every
    /// switch a run or a build boots is given a channel.
    pub bytes_log: Option<PathBuf>,
    /// Whether this switch serves a build stage, and so starts at the build's scheduling
    /// priority: it proxies everything the stage downloads (see [`crate::prio`]).
    pub prio: crate::prio::Prio,
}

/// The file beside a switch's log that [`Spawn::hub`] is written to.
pub const HUB_EGRESS: &str = "hub-egress.json";

/// A [`HubLayer`]'s policies: the one enforced, `None` where it restricts nothing, and each
/// dry-run rule's by its name.
type HubPolicies = (Option<Egress>, Vec<(String, Egress)>);

/// The hub's layer for one phase, as a switch takes it ([`Spawn::hub`]): the allowlist it
/// enforces, `None` where it restricts nothing, and each dry-run rule's, under which the
/// switch only records. Entries read as `[egress]`'s, an empty list denying.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubLayer {
    #[serde(default)]
    pub enforce: Option<HubList>,
    #[serde(default)]
    pub dry_run: Vec<HubDryRun>,
}

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubList {
    pub ips: Vec<String>,
    pub names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDryRun {
    pub rule: String,
    pub ips: Vec<String>,
    pub names: Vec<String>,
}

impl HubList {
    /// `phase` as a list; `None` where it is unrestricted. A kind this node does not know
    /// allows nothing, though [`HubEgress::check`] refuses it before any switch starts.
    fn of(phase: &HubPhase) -> Option<HubList> {
        match phase {
            HubPhase::Unrestricted => None,
            HubPhase::Allow { names, ips } => Some(HubList {
                ips: ips.clone(),
                names: names.clone(),
            }),
            HubPhase::Other => Some(HubList::default()),
        }
    }
}

impl HubLayer {
    /// The `phase` of `egress` as a switch takes it; `None` where neither the layer nor any of
    /// its dry-run rules restricts it, and the switch has nothing to check.
    pub fn of(egress: &HubEgress, phase: EgressPhase) -> Option<HubLayer> {
        let phase_of = |run: &HubPhase, build: &HubPhase| match phase {
            EgressPhase::Build => HubList::of(build),
            _ => HubList::of(run),
        };
        let layer = HubLayer {
            enforce: phase_of(&egress.run, &egress.build),
            dry_run: egress
                .dry_run
                .iter()
                .filter_map(|d| {
                    let list = phase_of(&d.run, &d.build)?;
                    Some(HubDryRun {
                        rule: d.rule.clone(),
                        ips: list.ips,
                        names: list.names,
                    })
                })
                .collect(),
        };
        (layer.enforce.is_some() || !layer.dry_run.is_empty()).then_some(layer)
    }

    /// Whether every list holds entries a switch takes, as [`spawn`] would find out too late.
    pub fn check(&self) -> Result<()> {
        self.policies().map(|_| ())
    }

    /// The layer's policies: the one enforced, and each dry-run rule's, with the checks every
    /// allowlist gets, naming the rule an entry is in.
    fn policies(&self) -> Result<HubPolicies> {
        let enforce = self
            .enforce
            .as_ref()
            .map(|l| Egress::restricted(&l.ips, &l.names).context("the hub's egress"))
            .transpose()?;
        let dry_run = self
            .dry_run
            .iter()
            .map(|d| {
                let e = Egress::restricted(&d.ips, &d.names)
                    .with_context(|| format!("the hub's dry-run rule {:?}", d.rule))?;
                Ok((d.rule.clone(), e))
            })
            .collect::<Result<_>>()?;
        Ok((enforce, dry_run))
    }

    /// Read the layer from `path`, as [`spawn`] writes it.
    pub fn read(path: &Path) -> Result<HubLayer> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_slice(&bytes).with_context(|| format!("reading {}", path.display()))
    }

    /// Write the layer to `path` for a switch to [`HubLayer::read`]: private, and published by
    /// `rename`, so a reader sees one layer whole and a name already there is replaced, never
    /// written through. Not fsynced: a switch reads it once, and nothing after a crash.
    fn write(&self, path: &Path) -> Result<()> {
        vk_fs::write_atomic_unsynced(path, &serde_json::to_vec(self)?, 0o600)
            .with_context(|| format!("writing {}", path.display()))
    }
}

/// A node's egress cap, as [`Spawn::cap`] passes it.
#[derive(Clone, Debug, PartialEq)]
pub enum Cap {
    Unrestricted,
    /// An allowlist, as `[egress]` lists it: an empty list denies.
    Allow {
        ips: Vec<String>,
        names: Vec<String>,
    },
}

/// How often the switch publishes what it has forwarded. Short, because a reader that cannot
/// stop the switch first is only ever as current as the last beat: a run and a build stop
/// theirs and lose nothing, but a CI job's figure is read while the job is still running and
/// its switch is killed with the supervisor, so this interval bounds the tail a job can miss.
/// The cost is an append of two numbers, and only when something moved.
const BYTES_PUBLISH: Duration = Duration::from_millis(500);

/// Spawn the switch as a tied child of this process (this binary's `switch`
/// subcommand). Every consumer — `run`, the gitlab job supervisor —
/// owns its LAN the way it owns its VMMs: a child that dies with
/// it (PDEATHSIG), with its own pid and log to inspect when the LAN misbehaves.
/// Returns once every listen socket is bound, so a guest never dials a
/// not-yet-listening switch.
pub fn spawn(opts: &Spawn) -> Result<std::process::Child> {
    use std::process::{Command, Stdio};
    let exe = crate::spawn::self_exe();
    let log = std::fs::File::create(&opts.log)
        .with_context(|| format!("creating {}", opts.log.display()))?;
    let mut cmd = Command::new(exe);
    cmd.arg("switch")
        .arg("--gateway")
        .arg(opts.gateway.to_string())
        .arg("--prefix")
        .arg(opts.prefix.to_string());
    for (l, ip, vm) in &opts.listen {
        let _ = std::fs::remove_file(l);
        // Keep the path first so the parser can split the IP and VM id from the right even
        // when the path contains '='.
        cmd.arg("--listen")
            .arg(format!("{}={ip}={vm}", l.display()));
    }
    for (name, ip) in &opts.hosts {
        cmd.arg("--host").arg(format!("{name}={ip}"));
    }
    for (mac, ip) in &opts.reservations {
        cmd.arg("--reserve").arg(format!("{mac}={ip}"));
    }
    for ip in &opts.unrouted {
        cmd.arg("--unrouted").arg(ip.to_string());
    }
    for a in &opts.allow_ip {
        cmd.arg("--allow-ip").arg(a);
    }
    for n in &opts.allow_name {
        cmd.arg("--allow-name").arg(n);
    }
    if opts.restrict {
        cmd.arg("--egress-restrict");
    }
    if let Some(f) = &opts.egress_file {
        cmd.arg("--egress-file").arg(f);
    }
    if opts.dry_run {
        cmd.arg("--egress-dry-run");
    }
    for (ip, ips, names) in &opts.per_source {
        // `<src-ip>;<cidr,cidr>;<name,name>` — a source's own restricted allowlist. IPv4
        // CIDRs and DNS names never contain a semicolon, so it is an unambiguous separator;
        // an empty field is an empty (deny) list.
        cmd.arg("--source-egress")
            .arg(format!("{ip};{};{}", ips.join(","), names.join(",")));
    }
    match &opts.cap {
        // The same separators as a source's allowlist above.
        Some(Cap::Allow { ips, names }) => {
            cmd.arg("--egress-cap")
                .arg(format!("{};{}", ips.join(","), names.join(",")));
        }
        Some(Cap::Unrestricted) => {
            cmd.arg("--egress-cap").arg("all");
        }
        None => {}
    }
    if let Some(Cap::Allow { ips, names }) = &opts.declared {
        cmd.arg("--egress-declared")
            .arg(format!("{};{}", ips.join(","), names.join(",")));
    }
    for (ip, name) in &opts.vm_names {
        cmd.arg("--vm-name").arg(format!("{ip}={name}"));
    }
    if let Some(limit) = opts.record_limit {
        cmd.arg("--record-limit").arg(limit.to_string());
    }
    if let Some(hub) = &opts.hub {
        // A file rather than flags: a layer and its dry-run rules can be hundreds of entries.
        // Written whole before the switch starts, which reads it once.
        let path = opts.log.with_file_name(HUB_EGRESS);
        hub.write(&path)?;
        cmd.arg("--hub-egress").arg(&path);
    }
    if let Some((sentinel, socket)) = &opts.registry_proxy {
        cmd.arg("--registry-proxy")
            .arg(format!("{sentinel}={socket}"));
    }
    if let Some(denied) = &opts.denied_log {
        cmd.arg("--denied-log").arg(denied);
    }
    if let Some(audit) = &opts.audit_log {
        cmd.arg("--audit-log").arg(audit);
    }
    if let Some(bytes) = &opts.bytes_log {
        cmd.arg("--net-bytes").arg(bytes);
    }
    cmd.stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    opts.prio.apply(&mut cmd);
    let mut child = crate::spawn::spawn_tied(cmd).context("spawning the switch subprocess")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    for (l, _, _) in &opts.listen {
        while !l.exists() {
            // A switch that cannot bind — a path past the `sun_path` limit, an address
            // already in use — writes why to its log and exits. That is the error to
            // report, not this poll running out.
            if let Some(status) = child.try_wait().context("checking on the switch")? {
                bail!(
                    "the switch exited ({status}) before binding {}{}",
                    l.display(),
                    log_tail(&opts.log, 5)
                );
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!(
                    "the switch did not bind {}{}",
                    l.display(),
                    log_tail(&opts.log, 5)
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(child)
}

/// Return the last `lines` non-blank log lines, trimmed and each prefixed with
/// a newline for appending to an error. Return an empty string if the log is
/// unreadable or has no content to show, keeping the error on one line.
fn log_tail(path: &Path, lines: usize) -> String {
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let tail: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(lines)
        .collect();
    tail.iter().rev().fold(String::new(), |mut out, l| {
        out.push('\n');
        out.push_str(l);
        out
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    listen: &[(PathBuf, Ipv4Addr, VmId)],
    gateway: Ipv4Addr,
    prefix: u8,
    hosts: HashMap<String, Ipv4Addr>,
    reservations: HashMap<Mac, Ipv4Addr>,
    unrouted: HashSet<Ipv4Addr>,
    egress: Egress,
    per_source: HashMap<Ipv4Addr, Egress>,
    registry_proxy: Option<(Ipv4Addr, ProxySocket)>,
    denied_log: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    bytes_log: Option<PathBuf>,
    dry_run: bool,
    // The node's cap, a build stage's declared layer, and each service VM's name by address
    // (see `Spawn`).
    cap: Option<Egress>,
    declared: Option<Egress>,
    vm_names: HashMap<Ipv4Addr, String>,
    // The hub's layer for this phase (see `Spawn::hub`).
    hub: Option<HubLayer>,
    record_limit: Option<u64>,
    // An `--egress-file` to follow, with the bytes `egress` was loaded from.
    egress_file: Option<(PathBuf, Vec<u8>)>,
    // Signal when all listeners are bound. An early failure drops the sender.
    bound: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<()> {
    if listen.is_empty() {
        bail!("switch: at least one --listen is required");
    }
    let (hub, hub_dry_run) = match &hub {
        Some(layer) => layer.policies()?,
        None => (None, Vec::new()),
    };
    install_logger();
    // One shared ipstack for egress: it reads the off-subnet IPv4 packets the
    // switch forwards and writes reply packets back, which we route to the owning
    // VM by destination IP.
    let (egress_tx, egress_rx) = unbounded_channel::<Vec<u8>>();
    let (ret_tx, mut ret_rx) = unbounded_channel::<Vec<u8>>();
    let ip_stack = IpStack::new(
        ip_stack_config(),
        ChannelDevice {
            rx: egress_rx,
            tx: ret_tx,
        },
    );
    let per_source_count = per_source.len();
    let guard = Arc::new(
        EgressGuard::new(egress, gateway)
            .with_per_source(per_source)
            .with_registry_proxy(registry_proxy)
            .with_denied_log(denied_log)
            .with_audit_log(audit_log)
            .with_bytes_log(bytes_log)
            .with_dry_run(dry_run)
            .with_cap(cap)
            .with_declared(declared)
            .with_vm_names(vm_names)
            .with_hub(hub, hub_dry_run)
            .with_record_limit(record_limit),
    );
    let restricted = guard.restricted();
    guard.open_bytes();
    if let Some((path, applied)) = egress_file {
        tokio::spawn(follow_egress_file(guard.clone(), path, applied));
    }
    let (drain, mut drained) = Drain::new();
    tokio::spawn(accept_loop(
        ip_stack,
        guard.clone(),
        drain.clone(),
        MAX_FLOWS,
    ));
    // The totals go out on a timer, so a reader that cannot stop the switch first — the job
    // trace, read while the job is still running — is at most a beat behind.
    tokio::spawn({
        let guard = guard.clone();
        async move {
            loop {
                tokio::time::sleep(BYTES_PUBLISH).await;
                guard.publish_bytes();
            }
        }
    });
    tokio::spawn({
        let guard = guard.clone();
        async move {
            loop {
                tokio::time::sleep(DNS_REPEATS_FLUSH).await;
                guard.flush_dns_denials();
            }
        }
    });
    // The way out: hand the host what the guests are owed, then publish once more — which is
    // what makes a `vk run` figure whole, its last flow closing as the guest exits, too late
    // for the beat before teardown. A reader that stops the switch and waits for it therefore
    // has everything it carried.
    tokio::spawn({
        let guard = guard.clone();
        let drain = drain.clone();
        async move {
            if let Ok(mut term) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                term.recv().await;
                // PDEATHSIG is SIGTERM (see spawn_tied), so handling it puts this process's
                // death on the runtime where the default disposition needed nothing at all.
                // SIGALRM's default action terminates, so a drain or a publish that wedges
                // still goes, past the deadline the drain bounds itself with.
                // SAFETY: alarm(2) only arms this process's own timer.
                unsafe { libc::alarm(DRAIN_DEADLINE.as_secs() as u32 + 3) };
                drain.start();
                // Drain accepted flows; a switch with no flows exits immediately.
                // The receiver runs dry when the last of them is done.
                let _ = tokio::time::timeout(DRAIN_DEADLINE, drained.recv()).await;
                guard.publish_bytes();
                guard.flush_dns_denials();
                // `exit` runs no destructors, so the relay main set up is finished here.
                crate::outrelay::finish();
                std::process::exit(0);
            }
        }
    });

    let upstreams = host_upstreams();
    let upstreams_display = upstreams
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let sw = Arc::new(Switch {
        cfg: Cfg { gateway, prefix },
        inner: Mutex::new(Inner {
            next_idx: FIRST_LEASE,
            reservations,
            unrouted,
            // Record ownership before any NIC connects so admission does not depend on
            // connection order.
            ip_vm: listen.iter().map(|(_, ip, vm)| (*ip, *vm)).collect(),
            mac_nic: nic_macs(listen.iter().map(|(_, ip, vm)| (*ip, *vm))),
            ..Inner::default()
        }),
        egress_tx,
        next_port: AtomicU32::new(0),
        hosts: Arc::new(hosts),
        upstreams: upstreams.into(),
        egress: guard,
        dns_slots: Arc::new(tokio::sync::Semaphore::new(MAX_DNS_IN_FLIGHT)),
    });

    // ipstack egress replies -> the owning VM port.
    {
        let sw = sw.clone();
        tokio::spawn(async move {
            while let Some(frame) = ret_rx.recv().await {
                sw.route_in(frame);
            }
        });
    }

    eprintln!(
        "switch: {} port(s), gateway {}/{} (ARP + DHCP + DNS + egress, shared LAN); \
         resolver: {} service name(s), {} DHCP reservation(s), upstream(s) {}; egress: {}{}",
        listen.len(),
        gateway,
        prefix,
        sw.hosts.len(),
        sw.inner.lock().unwrap().reservations.len(),
        upstreams_display,
        // The audit channel is open for every CI job now — the standing list of names reads
        // it too — so its presence no longer says this job audits, and the log does not claim
        // it does.
        match (restricted, dry_run) {
            (true, false) => "allowlist",
            (true, true) => "allowlist (dry-run)",
            (false, _) => "unrestricted",
        },
        if per_source_count > 0 {
            format!(" ({per_source_count} per-source override(s))")
        } else {
            String::new()
        },
    );
    let mut accepts = Vec::new();
    for (path, bound_ip, vm) in listen {
        let _ = std::fs::remove_file(path);
        let listener = vk_core::unixpath::bind_tokio(path)
            .with_context(|| format!("switch: bind {}", path.display()))?;
        let sw = sw.clone();
        let bound_ip = *bound_ip;
        let vm = *vm;
        accepts.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((conn, _)) => {
                        let sw = sw.clone();
                        tokio::spawn(async move { sw.serve_port(conn, bound_ip, vm).await });
                    }
                    Err(e) => {
                        eprintln!("switch: accept: {e}");
                        return;
                    }
                }
            }
        }));
    }
    if let Some(bound) = bound {
        let _ = bound.send(());
    }
    for a in accepts {
        let _ = a.await;
    }
    Ok(())
}

impl Inner {
    /// Does a frame from `port` speak as another VM at layer 2: a sibling NIC's MAC as its
    /// source, or, in ARP, a sibling's MAC or address as the sender? Either would let a guest
    /// take the traffic meant for that sibling — learned MACs and ARP caches believe whoever
    /// spoke last. Any other MAC is left alone: a guest bridging containers sources its own.
    ///
    /// The gateway counts as another: a guest answering ARP for its address, or sending from
    /// its MAC, would have its siblings hand it their egress and DNS.
    fn claims_another_vm(
        &self,
        port: PortId,
        frame: &[u8],
        ethertype: u16,
        gateway: Ipv4Addr,
    ) -> bool {
        let Some(vm) = self.port_vm.get(&port) else {
            return false;
        };
        let foreign_mac = |mac: &[u8]| {
            <[u8; 6]>::try_from(mac).ok().is_some_and(|m| {
                m == GW_MAC || self.mac_nic.get(&m).is_some_and(|(_, owner)| owner != vm)
            })
        };
        if foreign_mac(&frame[6..12]) {
            return true;
        }
        if ethertype == ETHERTYPE_ARP
            && let Some(arp) = frame.get(14..14 + 28)
        {
            let spa = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
            let foreign_ip = spa == gateway
                || (!spa.is_unspecified() && self.ip_vm.get(&spa).is_some_and(|owner| owner != vm));
            return foreign_ip || foreign_mac(&arp[8..14]);
        }
        false
    }
}

impl Switch {
    /// One connected VM: register a port, pump its frames into the switch, and
    /// drain queued frames back to it, until it disconnects.
    async fn serve_port(self: Arc<Self>, conn: UnixStream, bound_ip: Ipv4Addr, vm: VmId) {
        let port = self.next_port.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = unbounded_channel::<Vec<u8>>();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.ports.insert(port, tx);
            // Bind this socket's assigned address to its port authoritatively (a reconnect on
            // the same socket rebinds to the new port). This is the only trustworthy source
            // identity — the guest picks its frames' addresses, not its socket.
            inner.ip_port.insert(bound_ip, port);
            // The socket supplies the VM identity; guest frames cannot choose it.
            inner.port_vm.insert(port, vm);
        }

        let (rd, wr) = conn.into_split();
        let writer = tokio::spawn(writer_task(wr, rx));
        if let Err(e) = self.reader(port, rd).await
            && !is_peer_reset(&e)
        {
            eprintln!("switch: {bound_ip} (port {port}) disconnected: {e:#}");
        }

        writer.abort();
        self.drop_port(port);
    }

    /// Switch `port`'s frames until a clean EOF (`Ok`) or a read or framing error.
    async fn reader(&self, port: PortId, mut rd: tokio::net::unix::OwnedReadHalf) -> Result<()> {
        let mut frames = FrameReader::new();
        while let Some((a, b)) = frames.next(&mut rd).await? {
            if b - a >= 14 {
                self.handle_frame(port, &frames.buf[a..b]);
            } // else a runt
        }
        Ok(())
    }

    /// Switch one ethernet frame from `port`.
    fn handle_frame(&self, port: PortId, frame: &[u8]) {
        let dst: Mac = frame[0..6].try_into().unwrap();
        let src: Mac = frame[6..12].try_into().unwrap();
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);

        let mut inner = self.inner.lock().unwrap();
        let sip = (ethertype == ETHERTYPE_IPV4)
            .then(|| ipv4_src(&frame[14..]))
            .flatten();
        // Admit DHCP from 0.0.0.0, or a source address owned by this port's VM. The socket
        // supplies the VM identity, so accepted sources are safe inputs to `node_layers` and
        // `route_in`; a guest cannot borrow a sibling's policy or steal its replies. Anything
        // else from 0.0.0.0 would fall to the default policy rather than the sender's own.
        //
        // A frame typed IPv4 that does not carry IPv4 has no source to check, and ipstack
        // would accept an IPv6 packet in it past every check below.
        //
        // Scope ownership by VM rather than port because Linux owns addresses at host scope:
        // it may answer ARP for one NIC through another and route the reply through either.
        // Per-port ownership would reject valid multi-homed traffic, and guest configuration
        // cannot be trusted to prevent it.
        let admitted = match sip {
            None => ethertype != ETHERTYPE_IPV4,
            Some(sip) if sip.is_unspecified() => is_dhcp(&frame[14..]),
            Some(sip) => inner.ip_vm.get(&sip) == inner.port_vm.get(&port),
        };
        if !admitted {
            return;
        }
        if inner.claims_another_vm(port, frame, ethertype, self.cfg.gateway) {
            return;
        }
        inner.mac_port.insert(src, port);
        if let Some(sip) = sip {
            inner.ip_mac.insert(sip, src);
        }

        // To the gateway (ARP for us, DHCP, or off-subnet egress).
        if dst == GW_MAC {
            self.to_gateway(&mut inner, port, frame, ethertype);
            return;
        }
        // Broadcast: the gateway inspects it (ARP-for-gateway, DHCP) AND it floods
        // to the other VMs (so inter-VM ARP resolves).
        if dst == BCAST_MAC {
            self.to_gateway(&mut inner, port, frame, ethertype);
            flood(&inner, port, frame);
            return;
        }
        // Send learned unicast to its port; flood unknown MACs. An unlearned NIC's MAC goes
        // only to its own port, so a VM impersonating that NIC cannot receive its traffic.
        match (inner.mac_port.get(&dst).copied(), inner.mac_nic.get(&dst)) {
            (Some(p), _) if p != port => send(&inner, p, frame),
            // Learned on the sender's own port: nobody else is meant to see it.
            (Some(_), _) => {}
            (None, Some((ip, _))) => {
                if let Some(&p) = inner.ip_port.get(ip)
                    && p != port
                {
                    send(&inner, p, frame);
                }
            }
            (None, None) => flood(&inner, port, frame),
        }
    }

    /// Gateway side: ARP reply, DHCP, or hand IPv4 to ipstack for egress.
    fn to_gateway(&self, inner: &mut Inner, port: PortId, frame: &[u8], ethertype: u16) {
        match ethertype {
            ETHERTYPE_ARP => {
                if let Some(reply) = arp_reply(frame, &self.cfg) {
                    send(inner, port, &reply);
                }
            }
            ETHERTYPE_IPV4 => {
                let ip = &frame[14..];
                if is_dhcp(ip) {
                    if let Some(reply) = self.dhcp(inner, ip, frame[6..12].try_into().unwrap()) {
                        send(inner, port, &reply);
                    }
                } else if let Some((src_port, query)) = dns_query(ip, self.cfg.gateway) {
                    // DNS to the gateway: the resolver answers service names and forwards
                    // the rest to the host's resolver. Async (it may dial upstream), so
                    // hand it off with a clone of the port's sink and a copy of the query.
                    if let (Some(tx), Some(cip)) = (inner.ports.get(&port).cloned(), ipv4_src(ip)) {
                        let mac: Mac = frame[6..12].try_into().unwrap();
                        let hosts = self.hosts.clone();
                        let egress = self.egress.clone();
                        let (lan, upstreams, query) =
                            (self.cfg, self.upstreams.clone(), query.to_vec());
                        // At the cap the query is dropped, as a lossy network would; the
                        // resolver asks again after its timeout (glibc's default: 5 s).
                        if let Ok(slot) = self.dns_slots.clone().try_acquire_owned() {
                            tokio::spawn(async move {
                                handle_dns(
                                    query, hosts, upstreams, lan, cip, src_port, mac, tx, egress,
                                )
                                .await;
                                drop(slot);
                            });
                        }
                    }
                } else if let Some(rst) = self
                    .egress
                    .reject_denied_syn(ip, frame[6..12].try_into().unwrap())
                {
                    // A new connection the egress policy denies: refuse it with a
                    // RST so the guest's connect() fails immediately, instead of
                    // succeeding and leaving the guest to find a reset on its first read.
                    send(inner, port, &rst);
                } else {
                    // off-subnet (default route): egress via the shared ipstack
                    let mut pkt = FRAME_POOL.take(ip.len());
                    pkt.extend_from_slice(ip);
                    let _ = self.egress_tx.send(pkt);
                }
            }
            _ => {}
        }
    }

    /// Route an ipstack egress reply back to the VM that owns its destination IP. The frame
    /// arrives with its ethernet header reserved but not yet written (see `ChannelDevice`).
    fn route_in(&self, mut frame: Vec<u8>) {
        let Some(dip) = frame.get(ETH_HDR..).and_then(ipv4_dst) else {
            return;
        };
        let inner = self.inner.lock().unwrap();
        // Route by the authoritative IP -> port binding, not the learned `mac_port` (which a
        // guest can poison by sourcing a forged MAC), so an egress reply reaches only the VM
        // that actually owns the destination address.
        let Some(&port) = inner.ip_port.get(&dip) else {
            return;
        };
        let Some(mac) = inner.ip_mac.get(&dip).copied() else {
            return;
        };
        write_eth_header(&mut frame, mac);
        send_frame(&inner, port, frame);
    }

    /// Allocate (or reuse) a lease for `mac` and build the DHCP reply.
    fn dhcp(&self, inner: &mut Inner, req: &[u8], mac: Mac) -> Option<Vec<u8>> {
        let lease = alloc_lease(inner, &self.cfg, mac)?;
        inner.ip_mac.insert(lease, mac);
        let routed = !inner.unrouted.contains(&lease);
        dhcp_reply(req, mac, &self.cfg, lease, routed)
    }

    fn drop_port(&self, port: PortId) {
        let mut inner = self.inner.lock().unwrap();
        inner.ports.remove(&port);
        inner.mac_port.retain(|_, p| *p != port);
        // Drop this port's authoritative address binding; a reconnect on the same socket
        // rebinds it. leases/ip_mac are kept: the VM keeps its address across a reconnect.
        inner.ip_port.retain(|_, p| *p != port);
        inner.port_vm.remove(&port);
    }
}

/// Send a frame to one port (non-blocking; dropped if the port is gone).
fn send(inner: &Inner, port: PortId, frame: &[u8]) {
    send_frame(inner, port, frame.to_vec());
}

/// The same, for a caller that already owns the frame's buffer.
fn send_frame(inner: &Inner, port: PortId, frame: Vec<u8>) {
    if let Some(tx) = inner.ports.get(&port) {
        let _ = tx.send(frame);
    }
}

/// Flood a frame to every port except the source.
fn flood(inner: &Inner, from: PortId, frame: &[u8]) {
    for (&p, tx) in &inner.ports {
        if p != from {
            let _ = tx.send(frame.to_vec());
        }
    }
}

fn ip_stack_config() -> IpStackConfig {
    let mut config = IpStackConfig::default();
    config.mtu_unchecked(MTU);
    // At the minimum retransmission timeout of 200 ms, the stack's default limit of 7 timeouts
    // resets the flow after 25.4 s. Allow a busy guest longer.
    let mut tcp = ipstack::TcpConfig::default();
    // The stack counts the timeouts of a segment, including the last one, which resets the flow.
    tcp.max_retransmit_count = TCP_MAX_RETRANSMITS + 1;
    tcp.timeout = TCP_IDLE_TIMEOUT;
    tcp.read_buffer_size = TCP_WINDOW;
    tcp.max_unacked_bytes = TCP_WINDOW as u32;
    // Advertise the link's MSS so a guest sizes its segments to it instead of falling back
    // to the 536-byte default.
    tcp.options = Some(vec![ipstack::TcpOptions::MaximumSegmentSize(MSS)]);
    config.with_tcp_config(tcp);
    config
}

/// The switch's exit, shared with the egress flows. SIGTERM arrives once the VM the switch
/// serves has been torn down, so no flow has a guest left to answer to: what a guest was
/// still uploading when it died is lost with it, but the bytes the switch took off the LAN
/// and acknowledged are its own debt, and it settles them before it goes. Flows carrying a
/// download discard the host response — the guest reader is gone.
struct Drain {
    /// Set once, before `wake` fires, and read by every flow it wakes.
    started: AtomicBool,
    /// Wakes the flows parked in a splice so they notice the drain rather than the deadline.
    wake: tokio::sync::Notify,
    /// A sender cloned into every egress flow and dropped with the flow, plus the keeper
    /// [`Drain::start`] drops. The matching receiver reports the drain complete when the last
    /// of them goes; taking the keeper also refuses flows opened from here on.
    flows: Mutex<Option<UnboundedSender<()>>>,
}

impl Drain {
    /// A drain and the receiver that reports it complete.
    fn new() -> (Arc<Self>, UnboundedReceiver<()>) {
        let (tx, rx) = unbounded_channel();
        let drain = Drain {
            started: AtomicBool::new(false),
            wake: tokio::sync::Notify::new(),
            flows: Mutex::new(Some(tx)),
        };
        (Arc::new(drain), rx)
    }

    fn started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    /// Stop taking flows and wake the ones in flight. A flow parked on a read sees `started`
    /// set either through its own check or through the wakeup, whichever of the two it
    /// reaches first.
    fn start(&self) {
        self.started.store(true, Ordering::Release);
        self.flows.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.wake.notify_waiters();
    }

    /// The token a flow holds while it may still owe the host bytes. `None` once the drain
    /// has started: a flow opened after that has a guest that is already gone.
    fn flow(&self) -> Option<UnboundedSender<()>> {
        self.flows.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// The most guest flows one switch — one job's network — carries at once. Each holds a task
/// and a host socket, a UDP one an ephemeral port too, so without a bound one guest could
/// exhaust the host's ports and descriptors. Far past what a build or a test suite opens; a
/// bound across all of a host's jobs is not this switch's to keep.
const MAX_FLOWS: usize = 8192;

/// The most gateway DNS lookups in flight at once: each holds upstream sockets for up to
/// [`DNS_UPSTREAM_BUDGET`]. A query past it is dropped, which a resolver retries.
const MAX_DNS_IN_FLIGHT: usize = 256;

/// ipstack's accept loop: each guest flow becomes a host-side proxy, gated by the
/// egress policy (static IP allowlist + DNS-pinned IPs). At most `cap` flows run at once.
async fn accept_loop(
    mut ip_stack: IpStack,
    egress: Arc<EgressGuard>,
    drain: Arc<Drain>,
    cap: usize,
) {
    let slots = Arc::new(tokio::sync::Semaphore::new(cap));
    let refusals = RateLimiter::new(FLOW_LOG_WINDOW, 1);
    loop {
        let flow: Pin<Box<dyn Future<Output = ()> + Send>> = match ip_stack.accept().await {
            Ok(IpStackStream::Tcp(tcp)) => Box::pin(proxy_tcp(tcp, egress.clone(), drain.clone())),
            Ok(IpStackStream::Udp(udp)) => Box::pin(proxy_udp(udp, egress.clone())),
            Ok(_) => continue, // UnknownTransport (ICMP, ...) / UnknownNetwork: dropped
            Err(e) => {
                eprintln!("switch: ipstack accept: {e}");
                return;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            // Dropping it unpolled resets it if ipstack already answered the SYN; otherwise
            // the SYN goes unanswered and the guest retries it, as against a host whose
            // accept queue is full.
            if let Some(dropped) = refusals.admit(Instant::now()) {
                let more = match dropped {
                    0 => String::new(),
                    n => format!(" ({n} more since the last line)"),
                };
                eprintln!("switch: {cap} flows open — dropping new ones{more}");
            }
            continue;
        };
        tokio::spawn(async move {
            flow.await;
            drop(slot);
        });
    }
}

/// The IPv4 source of a guest egress flow (ipstack's `local_addr`), for per-source policy.
/// `None` for an IPv6 flow — egress is IPv4-only, so such a flow is denied by the caller.
fn guest_src(local: SocketAddr) -> Option<Ipv4Addr> {
    match local {
        SocketAddr::V4(a) => Some(*a.ip()),
        SocketAddr::V6(_) => None,
    }
}

/// Terminate a guest TCP flow and splice it to a host connection to its original
/// destination (egress through the host's own socket). A flow that is refused or fails is reset,
/// even after the guest has closed its side: the guest would take a FIN for the end of a complete
/// reply.
fn proxy_tcp(
    mut guest: ipstack::IpStackTcpStream,
    egress: Arc<EgressGuard>,
    drain: Arc<Drain>,
) -> impl Future<Output = ()> {
    // Register before the proxy is spawned: ipstack can acknowledge guest bytes while
    // the upstream connection is still pending.
    let owed = drain.flow();
    async move {
        let Some(_owed) = owed else {
            return;
        };
        let dst = guest.peer_addr();
        // The guest's own address, so the right per-source policy applies (`local_addr` is the
        // flow's source; egress is IPv4).
        let src = guest_src(guest.local_addr());
        // Registry proxy: a flow to the sentinel address is spliced to the host-local
        // credential proxy instead of egressing (it bypasses the egress allowlist — it is our
        // own host service, and it never touches the guest's credentials).
        if let Some((sentinel, socket)) = &egress.registry_proxy
            && dst.ip() == IpAddr::V4(*sentinel)
        {
            // A proxy behind on its accepts gets the time any other destination gets to
            // answer a dial.
            match crate::regproxy::connect(socket, egress.proxy_uid, CONNECT_TIMEOUT).await {
                Ok(host) => carry(&mut guest, host, dst, &egress, &drain).await,
                // The proxy is absent or does not answer, or the listener is not ours.
                Err(e) => {
                    eprintln!("switch: registry proxy {socket}: {e} — resetting the guest flow");
                    guest.abort();
                }
            }
            return;
        }
        #[cfg(test)]
        let redirected = egress
            .tcp_redirect
            .filter(|(from, _)| dst.ip() == IpAddr::V4(*from));
        #[cfg(not(test))]
        let redirected: Option<(Ipv4Addr, SocketAddr)> = None;
        let target = match redirected {
            Some((_, to)) => to,
            _ if refuse_unroutable("tcp", dst) => return guest.abort(),
            // Fallback deny path: a denied SYN is normally RST'd earlier in
            // `reject_denied_syn` before ipstack completes the handshake, so a denial here only
            // fires for a flow that slipped through (e.g. a DNS pin expiring between the SYN
            // and here). Per-stage dedup collapses any double-record.
            _ if egress.admit_flow(crate::egress_report::Proto::Tcp, src, dst) => dst,
            _ => return guest.abort(),
        };
        match connect_egress(target, CONNECT_TIMEOUT).await {
            Ok(host) => carry(&mut guest, host, dst, &egress, &drain).await,
            // Connect refused, failed, or timed out: fail the guest's flow at once instead of
            // leaving it hung.
            Err(e) => {
                eprintln!("switch: tcp connect {target}: {e} — resetting the guest flow");
                guest.abort();
            }
        }
    }
}

/// Splice a guest flow to `dst` with `host`, the connection standing for that destination.
async fn carry<H: AsyncRead + AsyncWrite + Unpin>(
    guest: &mut ipstack::IpStackTcpStream,
    host: H,
    dst: SocketAddr,
    egress: &Arc<EgressGuard>,
    drain: &Drain,
) {
    // Counted as the bytes pass rather than from what the copy returns: a flow torn down by
    // either end — which is how most of them end — reports an error and no counts at all, and
    // a job's traffic would read as zero.
    let mut host = Counted {
        inner: host,
        egress: egress.clone(),
    };
    // The splice errors when a side tears the flow down rather than closing it cleanly. A
    // reset is how a peer routinely closes — an HTTP server without keepalive, a client that
    // aborts — so it is left unlogged; the rarer faults are worth a line: a timeout, a broken
    // pipe, a server that stopped answering (see `detect_dead_peer`). The guest sees a reset in
    // all these cases.
    if let Err(e) = splice(
        guest,
        &mut host,
        HOST_BOUND_CHUNK,
        GUEST_BOUND_CHUNK,
        Some(drain),
    )
    .await
    {
        guest.abort();
        if e.kind() != std::io::ErrorKind::ConnectionReset {
            egress.log_flow_failure(guest.local_addr(), dst, &e);
        }
    }
}

/// One direction of a spliced flow. The copy loop is tokio's `copy_bidirectional`, with the
/// buffer allocated on the direction's first poll and doubled up to `max` whenever a read
/// fills it: a flow that carries a request and a short reply keeps kilobytes instead of a
/// jumbo segment, and a bulk one still hands the writer a full buffer per write.
/// Adapted from Tokio 1.53.1's `io/util/{copy,copy_bidirectional}.rs`; see NOTICE for
/// the pinned source and MIT license.
struct CopyBuffer {
    read_done: bool,
    /// New input since the drain last checked whether this direction was idle.
    read_progress: bool,
    need_flush: bool,
    /// The last read filled the buffer, so the next one is worth taking more room for.
    saturated: bool,
    pos: usize,
    cap: usize,
    max: usize,
    buf: Vec<u8>,
}

impl CopyBuffer {
    fn new(max: usize) -> Self {
        Self {
            read_done: false,
            read_progress: false,
            need_flush: false,
            saturated: false,
            pos: 0,
            cap: 0,
            max,
            buf: Vec::new(),
        }
    }

    /// Whether the buffer still holds bytes the writer has not taken.
    fn pending(&self) -> bool {
        self.pos < self.cap
    }

    /// Whether another read can add to the buffer, growing it if that is what it takes.
    fn has_room(&self) -> bool {
        self.cap < self.buf.len() || self.buf.len() < self.max
    }

    fn poll_fill_buf<R: AsyncRead + ?Sized>(
        &mut self,
        cx: &mut TaskCtx<'_>,
        reader: Pin<&mut R>,
    ) -> Poll<std::io::Result<()>> {
        let me = &mut *self;
        if me.buf.is_empty() {
            me.buf.resize(SPLICE_INIT.min(me.max), 0);
        } else if me.saturated && me.buf.len() < me.max {
            me.saturated = false;
            me.buf.resize((me.buf.len() * 2).min(me.max), 0);
        }
        let size = me.buf.len();
        let mut buf = ReadBuf::new(&mut me.buf);
        buf.set_filled(me.cap);

        let res = reader.poll_read(cx, &mut buf);
        if let Poll::Ready(Ok(())) = res {
            let filled_len = buf.filled().len();
            me.read_done = me.cap == filled_len;
            me.read_progress |= filled_len > me.cap;
            me.saturated = filled_len == size;
            me.cap = filled_len;
        }
        res
    }

    fn poll_write_buf<R: AsyncRead + ?Sized, W: AsyncWrite + ?Sized>(
        &mut self,
        cx: &mut TaskCtx<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<std::io::Result<usize>> {
        let me = &mut *self;
        match writer.as_mut().poll_write(cx, &me.buf[me.pos..me.cap]) {
            Poll::Pending => {
                // Top up the buffer towards full if we can read a bit more data — this
                // should improve the chances of a large write.
                if !me.read_done && me.has_room() {
                    std::task::ready!(me.poll_fill_buf(cx, reader.as_mut()))?;
                }
                Poll::Pending
            }
            res => res,
        }
    }

    fn poll_copy<R: AsyncRead + ?Sized, W: AsyncWrite + ?Sized>(
        &mut self,
        cx: &mut TaskCtx<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            // If there is some space left in our buffer, then we try to read some data to
            // continue, thus maximizing the chances of a large write.
            if self.has_room() && !self.read_done {
                match self.poll_fill_buf(cx, reader.as_mut()) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        // Ignore pending reads when our buffer is not empty, because we can
                        // try to write data immediately.
                        if self.pos == self.cap {
                            // Try flushing when the reader has no progress, to avoid a
                            // deadlock when the reader depends on a buffered writer.
                            if self.need_flush {
                                std::task::ready!(writer.as_mut().poll_flush(cx))?;
                                self.need_flush = false;
                            }
                            return Poll::Pending;
                        }
                    }
                }
            }

            while self.pos < self.cap {
                let i =
                    std::task::ready!(self.poll_write_buf(cx, reader.as_mut(), writer.as_mut()))?;
                if i == 0 {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write zero byte into writer",
                    )));
                }
                self.pos += i;
                self.need_flush = true;
            }
            // A writer reporting more written than it was given would leave `pos` past `cap`
            // and this loop would never stop.
            debug_assert!(
                self.pos <= self.cap,
                "writer returned length larger than input slice"
            );

            self.pos = 0;
            self.cap = 0;

            // Everything written and EOF seen: flush and finish the transfer.
            if self.read_done {
                std::task::ready!(writer.as_mut().poll_flush(cx))?;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

enum TransferState {
    Running(CopyBuffer),
    ShuttingDown,
    Done,
}

impl TransferState {
    /// Whether the reader has reported EOF, even if the writer has not taken everything yet.
    fn read_done(&self) -> bool {
        match self {
            TransferState::Running(buf) => buf.read_done,
            TransferState::ShuttingDown | TransferState::Done => true,
        }
    }
}

fn transfer_one_direction<R, W>(
    cx: &mut TaskCtx<'_>,
    state: &mut TransferState,
    r: &mut R,
    w: &mut W,
) -> Poll<std::io::Result<()>>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut r = Pin::new(r);
    let mut w = Pin::new(w);
    loop {
        match state {
            TransferState::Running(buf) => {
                std::task::ready!(buf.poll_copy(cx, r.as_mut(), w.as_mut()))?;
                *state = TransferState::ShuttingDown;
            }
            TransferState::ShuttingDown => {
                std::task::ready!(w.as_mut().poll_shutdown(cx))?;
                *state = TransferState::Done;
            }
            TransferState::Done => return Poll::Ready(Ok(())),
        }
    }
}

/// Copy in both directions between `a` and `b` until both have reported EOF and the opposing
/// writer has been shut down, or either side errors — tokio's `copy_bidirectional_with_sizes`
/// with the buffer sizes read as ceilings rather than as what to allocate up front.
///
/// With a `drain`, the flow answers the switch's exit: from then on it finishes writing what
/// `a` has already handed it to `b` and shuts `b` down, and abandons the other direction —
/// `a` is a guest that no longer exists. Replies are discarded until host EOF to avoid
/// resetting the socket with unread input. After [`DRAIN_SETTLE`] without guest bytes,
/// the host writer is shut down; the caller bounds the drain with [`DRAIN_DEADLINE`].
///
/// If writing to `b` fails after `b` has closed its write side, the reply is complete: finish
/// delivering it to `a` and return `Ok`. Return an error if `a` has not taken it after
/// [`TCP_IDLE_TIMEOUT`].
///
/// Once `a` closes its write side, return an error if `b` sends no data for [`TCP_IDLE_TIMEOUT`].
/// Without this timeout, a silent server could keep the flow open indefinitely.
async fn splice<A, B>(
    a: &mut A,
    b: &mut B,
    a_to_b_max: usize,
    b_to_a_max: usize,
    drain: Option<&Drain>,
) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut a_to_b = TransferState::Running(CopyBuffer::new(a_to_b_max));
    let mut b_to_a = TransferState::Running(CopyBuffer::new(b_to_a_max));
    // Registered before the flag is first read, so a drain starting between the two wakes
    // this flow instead of leaving it parked: `Notify` keeps no permit for a late waiter.
    let mut wake = drain.map(|d| Box::pin(d.wake.notified()));
    if let Some(wake) = wake.as_mut() {
        wake.as_mut().enable();
    }
    let mut draining = drain.is_some_and(Drain::started);
    let mut settle: Option<Pin<Box<tokio::time::Sleep>>> = None;
    let mut discard = tokio::io::sink();
    let mut reply_idle: Option<Pin<Box<tokio::time::Sleep>>> = None;
    // How long `a` may still take to accept a complete reply after its upload has failed.
    let mut delivery: Option<Pin<Box<tokio::time::Sleep>>> = None;
    std::future::poll_fn(|cx| {
        if !draining && let Some(wake) = wake.as_mut() {
            draining = wake.as_mut().poll(cx).is_ready();
        }
        let a_to_b_done = match transfer_one_direction(cx, &mut a_to_b, a, b) {
            // `b` already ended its reply, so the reply is complete. Deliver the end of it even
            // though `b` no longer accepts the upload.
            Poll::Ready(Err(_)) if !draining && b_to_a.read_done() => {
                a_to_b = TransferState::Done;
                delivery = Some(Box::pin(tokio::time::sleep(TCP_IDLE_TIMEOUT)));
                Poll::Ready(())
            }
            polled => polled?,
        };
        if draining {
            // Keep reading replies, but discard them: the guest is gone. Closing a TCP
            // socket with unread input resets it and can discard queued upload bytes.
            let b_to_a_done = transfer_one_direction(cx, &mut b_to_a, b, &mut discard)?;
            if a_to_b_done.is_ready() {
                return b_to_a_done.map(Ok);
            }
            match &mut a_to_b {
                TransferState::Running(buf) if !buf.pending() => {
                    if std::mem::take(&mut buf.read_progress) {
                        settle = None;
                    }
                    // Allow the stack to hand over its last bytes, then send EOF even if
                    // the vanished guest never closed its stream.
                    let settle =
                        settle.get_or_insert_with(|| Box::pin(tokio::time::sleep(DRAIN_SETTLE)));
                    if settle.as_mut().poll(cx).is_ready() {
                        buf.read_done = true;
                        cx.waker().wake_by_ref();
                    }
                }
                _ => settle = None,
            }
            // Await the host's EOF after shutting down its writer. The outer deadline
            // bounds receivers that stop reading or never close their reply stream.
            return Poll::Pending;
        }
        let b_to_a_done = transfer_one_direction(cx, &mut b_to_a, b, a)?;
        if b_to_a_done.is_pending()
            && let Some(delivery) = &mut delivery
            && delivery.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "the guest did not take the end of the reply for {} minutes",
                    TCP_IDLE_TIMEOUT.as_secs() / 60
                ),
            )));
        }
        if a_to_b_done.is_ready()
            && let TransferState::Running(buf) = &mut b_to_a
        {
            // While replies are buffered, the switch is waiting for the guest (`a`) to
            // accept them. Restart the server idle timer. The stack resets the flow if
            // the guest stops answering.
            if std::mem::take(&mut buf.read_progress) || buf.pending() {
                reply_idle = None;
            }
            let idle =
                reply_idle.get_or_insert_with(|| Box::pin(tokio::time::sleep(TCP_IDLE_TIMEOUT)));
            if idle.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "no data from the server for {} minutes after the guest closed its side",
                        TCP_IDLE_TIMEOUT.as_secs() / 60
                    ),
                )));
            }
        }
        // An early return is not a problem: the other direction keeps reporting Done on the
        // polls that follow.
        std::task::ready!(a_to_b_done);
        std::task::ready!(b_to_a_done);
        Poll::Ready(Ok(()))
    })
    .await
}

/// The host side of a guest flow, with what crosses it added to the switch's totals. Wraps
/// the host end rather than the guest end so what is counted is what actually left the box:
/// a write to the host is the guest sending, a read from it the guest receiving.
struct Counted<S> {
    inner: S,
    egress: Arc<EgressGuard>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Counted<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &polled {
            let read = buf.filled().len() - before;
            self.egress.count(0, read as u64);
        }
        polled
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(written)) = &polled {
            self.egress.count(*written as u64, 0);
        }
        polled
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Dial `target` for a guest egress flow, bounded by `timeout`. On expiry, returns a
/// `TimedOut` error instead of blocking on the OS default connect timeout — see
/// [`CONNECT_TIMEOUT`] for why an unbounded dial stalls the guest.
async fn connect_egress(target: SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    let sock = match tokio::time::timeout(timeout, TcpStream::connect(target)).await {
        Ok(res) => res?,
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("connect timed out after {}s", timeout.as_secs()),
            ));
        }
    };
    // Best effort: the socket erroring out is what gets the guest its RST, but a flow is
    // worth carrying without its timeouts — just not silently.
    if let Err(e) = detect_dead_peer(&sock) {
        log::warn!("could not set the keepalive timeouts for {target}: {e}");
    }
    Ok(sock)
}

/// Arm the kernel's keepalive on an upstream socket, so a destination that stops answering
/// surfaces as an error within about a minute and a half. See [`KEEPALIVE_IDLE`]. The options
/// are Linux-only, as is `vk`.
fn detect_dead_peer(sock: &TcpStream) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    set_sock_opt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    set_sock_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, KEEPALIVE_IDLE)?;
    set_sock_opt(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_KEEPINTVL,
        KEEPALIVE_INTERVAL,
    )?;
    set_sock_opt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, KEEPALIVE_PROBES)
}

/// One integer-valued socket option.
fn set_sock_opt(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> std::io::Result<()> {
    // SAFETY: every option here takes one int, and `value` outlives the call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            std::ptr::from_ref(&value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    match rc {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Relay a guest UDP flow (e.g. DNS) to its destination via a host socket. ipstack
/// closes the stream after its udp_timeout, ending the task.
async fn proxy_udp(mut guest: ipstack::IpStackUdpStream, egress: Arc<EgressGuard>) {
    let dst = guest.peer_addr();
    let src = guest_src(guest.local_addr());
    if refuse_unroutable("udp", dst)
        || !egress.admit_flow(crate::egress_report::Proto::Udp, src, dst)
    {
        return;
    }
    let bind: SocketAddr = if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }
        .parse()
        .unwrap();
    let host = match UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(e) => return eprintln!("switch: udp bind: {e}"),
    };
    if host.connect(dst).await.is_err() {
        return;
    }
    let mut from_guest = vec![0u8; MAX_FRAME];
    let mut from_host = vec![0u8; MAX_FRAME];
    loop {
        tokio::select! {
            r = guest.read(&mut from_guest) => match r {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if host.send(&from_guest[..n]).await.is_ok() {
                        egress.count(n as u64, 0);
                    }
                }
            },
            r = host.recv(&mut from_host) => match r {
                Ok(n) => {
                    if guest.write_all(&from_host[..n]).await.is_err() {
                        return;
                    }
                    egress.count(0, n as u64);
                }
                Err(_) => return,
            },
        }
    }
}

/// Every `nameserver` from resolv.conf text, in file order. Per resolv.conf(5) the keyword
/// and its value are separated by any run of whitespace (space(s) or tab) — matching only a
/// single space silently drops tab-separated entries (as some provisioners emit). Taking all
/// of them lets the forwarder fail over between the host's resolvers instead of pinning every
/// lookup to the first.
fn all_nameservers(text: &str) -> Vec<std::net::IpAddr> {
    text.lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("nameserver")?;
            // Require a whitespace separator so `nameserverfoo` is not treated as a match,
            // then read the first token — like glibc, ignore any trailing junk on the line.
            if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                return None;
            }
            rest.split_whitespace().next()?.parse().ok()
        })
        .collect()
}

/// The first configured resolver — retained for the resolv.conf parsing tests; the switch
/// itself forwards across all of them (see [`all_nameservers`]).
#[cfg(test)]
fn first_nameserver(text: &str) -> Option<std::net::IpAddr> {
    all_nameservers(text).into_iter().next()
}

/// The `nameserver` entries of a resolv.conf file, or empty if it cannot be read.
fn read_nameservers(path: &str) -> Vec<std::net::IpAddr> {
    std::fs::read_to_string(path)
        .map(|text| all_nameservers(&text))
        .unwrap_or_default()
}

/// Pick the resolvers to forward guest DNS to: the host's own (`/etc/resolv.conf`), followed
/// by the real uplinks behind a local resolver stub such as systemd-resolved (127.0.0.53) as
/// trailing fallbacks. The stub stays first because it is the only resolver that knows the
/// host's split-DNS routing: a VPN's `corp.example` or Tailscale's MagicDNS domain is served by
/// per-link resolvers that never appear in the stub's default uplink list, so asking those
/// uplinks directly answers NXDOMAIN for every such name. Querying the stub first concentrates
/// guest DNS load there to preserve split-DNS routing. If the stub stalls, uplinks provide
/// best-effort fallback for public names but cannot resolve split-DNS names they do not know.
fn choose_upstreams(
    etc: Vec<std::net::IpAddr>,
    uplinks: Vec<std::net::IpAddr>,
) -> Vec<std::net::IpAddr> {
    let mut servers = etc;
    if servers.iter().all(|ip| ip.is_loopback()) {
        for ip in uplinks {
            if !ip.is_loopback() && !servers.contains(&ip) {
                servers.push(ip);
            }
        }
    }
    servers
}

/// The resolvers guest DNS is forwarded to (see [`choose_upstreams`]), as socket addresses.
/// Falls back to a public resolver when nothing usable is configured.
fn host_upstreams() -> Vec<SocketAddr> {
    let servers = choose_upstreams(
        read_nameservers("/etc/resolv.conf"),
        read_nameservers("/run/systemd/resolve/resolv.conf"),
    );
    if servers.is_empty() {
        return vec![SocketAddr::new(FALLBACK_DNS.into(), DNS_PORT)];
    }
    servers
        .into_iter()
        .map(|ip| SocketAddr::new(ip, DNS_PORT))
        .collect()
}

/// Resolve a guest DNS query and send the response back to it: the `localhost` and `invalid`
/// special-use names, service names and reverse lookups on the LAN are answered by the switch;
/// anything else the egress policy admits is forwarded to the host's resolver.
#[allow(clippy::too_many_arguments)]
async fn handle_dns(
    query: Vec<u8>,
    hosts: Arc<HashMap<String, Ipv4Addr>>,
    upstreams: Arc<[SocketAddr]>,
    lan: Cfg,
    client_ip: Ipv4Addr,
    client_port: u16,
    client_mac: Mac,
    tx: UnboundedSender<Vec<u8>>,
    egress: Arc<EgressGuard>,
) {
    const TYPE_A: u16 = 1;
    // Shorter than a DNS header: nothing to answer, check or forward. vk-agent's boot-time
    // gateway probe is one; drop it rather than record a denial.
    if query.len() < 12 {
        return;
    }
    // The name the failure log attributes an upstream fault to: the primary resolver, even
    // when the fault was met (and retried) across the others.
    let primary = upstreams
        .first()
        .copied()
        .unwrap_or_else(|| SocketAddr::new(FALLBACK_DNS.into(), DNS_PORT));
    let restricted = egress.restricted_for(client_ip);
    // Dry-run carries what no layer can check only where the hub restricts nothing.
    let soft = egress.soft();
    let trial = !egress.hub_dry_run.is_empty();
    let parsed = parse_question(&query);
    // Under an allowlist the upstream is sent a query rebuilt from the checked question, not
    // the guest's bytes; `None` where the query has no shape it can be rebuilt from — which a
    // hub dry-run rule would refuse, so it is looked for under one too.
    let minimal = match &parsed {
        Some((_, _, qend)) if restricted || trial => minimal_query(&query, *qend),
        _ => None,
    };
    let response = if let Some(r) = local_answer(&query, &hosts, lan) {
        // The switch is authoritative under any policy for `localhost`, `invalid`, service
        // names and LAN reverse lookups. These answers bypass egress pinning.
        Some(r)
    } else if let Some((name, _, qend)) = &parsed
        && restricted
        && minimal.is_none()
        && !soft
    {
        egress.deny_dns(client_ip, NONSTANDARD_QUERY, false, || {
            format!("dns refused (egress allowlist): {NONSTANDARD_QUERY} for {name}")
        });
        Some(dns_error(&query, *qend, nonstandard_rcode(&query)))
    } else if let Some((name, qtype, qend)) = parsed {
        if restricted && minimal.is_none() {
            egress.deny_dns(client_ip, NONSTANDARD_QUERY, true, || {
                format!(
                    "dns would refuse (egress allowlist): {NONSTANDARD_QUERY} for {name} — dry-run, forwarded"
                )
            });
        }
        if minimal.is_none() {
            egress.dry_run_rules_dns(client_ip, NONSTANDARD_QUERY);
        }
        // Dry-run forwards the guest's own query, so the job runs unchanged; an unrestricted
        // source's goes as it came.
        let upstream_query = match &minimal {
            Some(minimal) if restricted && !soft => minimal,
            _ => &query,
        };
        // Format the lookup only when reporting a failure.
        let question = || format!("{name} ({})", qtype_name(qtype));
        // Other reverse (PTR) names are held to the allowlist like any other: forwarding
        // them would carry whatever labels the guest chose to the upstream resolver. The
        // exception is the reverse name of an address pinned for this guest, which a layer
        // that would refuse the name admits through the pin (`EgressGuard::reverse_allowed`).
        let mut name_allowed = egress.name_allowed(client_ip, &name);
        let mut hub_allows = egress.hub_allows_host(&name);
        // A reverse name not allowed by name creates no pins or contacts from its answer,
        // including when carried by dry-run. This also excludes pins for the hub's trials.
        let reverse_only = reverse_v4(&name).filter(|_| !(name_allowed && hub_allows));
        if let Some(ip) = reverse_only {
            (name_allowed, hub_allows) = egress.reverse_admits(client_ip, &name, ip);
        }
        // The hub's layer refuses what it refuses under dry-run too.
        if hub_allows && (name_allowed || egress.dry_run) {
            egress.dry_run_rules_dns(client_ip, &name);
            if name_allowed {
                // Audit: count the guest's A-record lookups as its external contacts (egress
                // is IPv4, so an A query is what precedes a connection); the paired AAAA query
                // for the same name is not double-counted.
                if qtype == TYPE_A && reverse_only.is_none() {
                    egress.record_contact(client_ip, &name);
                }
            } else {
                // Dry-run: the allowlist would refuse this name. Record the would-be denial,
                // but resolve and pin it below anyway so the guest's connection succeeds and
                // the job runs unchanged.
                egress.deny_dns(client_ip, &name, true, || {
                    format!("dns would refuse (egress allowlist): {name} — dry-run, resolved")
                });
            }
            // forward, then pin the A-records (scoped to this resolving guest) so its
            // connection is allowed — and only its, not another VM's with a different policy.
            match resolve_upstream(upstream_query, &upstreams).await {
                Ok(a) => {
                    // A truncated answer is pinned from its TCP-recovered full record set; when
                    // that recovery failed, pinning saw only the partial set, worth a log line.
                    if let Some(e) = &a.degraded {
                        egress.log_dns_upstream(primary, &question(), e);
                    }
                    let (ips, ttl) = parse_a_records(a.pin_source(), upstream_query, &name);
                    // `--egress-file` can change the policy while awaiting the upstream: a
                    // name it no longer allows is refused, and its addresses not pinned. A
                    // reverse name is checked again as it was admitted, its answer unpinned.
                    let allowed = match reverse_only {
                        Some(ip) => {
                            let (node, hub) = egress.reverse_admits(client_ip, &name, ip);
                            node && hub
                        }
                        None => egress.record_if_allowed(client_ip, &name, &ips, ttl),
                    };
                    if !allowed && !egress.dry_run {
                        egress.deny_dns(client_ip, &name, false, || {
                            format!("dns refused (egress allowlist, just changed): {name}")
                        });
                        Some(dns_nxdomain(&query, qend))
                    } else if reverse_only.is_some() {
                        Some(a.for_guest(guest_udp_size(&query, qend)))
                    } else {
                        // Audit: these IPs are now attributable to `name` for this VM, so a
                        // later connection from it is counted under the domains summary, not
                        // re-logged as a direct-IP contact.
                        egress.record_dns_ips(client_ip, &ips);
                        egress.pin_for_trials(client_ip, &name, &ips, ttl);
                        Some(a.for_guest(guest_udp_size(&query, qend)))
                    }
                }
                // SERVFAIL rather than silence: the guest's resolver gives up on the lookup
                // at once instead of sitting out its whole retry schedule for every name.
                Err(e) => {
                    egress.log_dns_upstream(primary, &question(), &e);
                    Some(dns_servfail(&query, qend))
                }
            }
        } else {
            egress.deny_dns(client_ip, &name, false, || {
                format!("dns refused (egress allowlist): {name}")
            });
            Some(dns_nxdomain(&query, qend))
        }
    } else {
        // A question the switch cannot read (a compressed or malformed name, no question, or
        // garbage) cannot be checked against the allowlist, and forwarding it would carry
        // whatever bytes the guest chose to the upstream resolver: only an unrestricted
        // source forwards it, and a dry-run records the would-be denial. Several questions
        // are refused under any policy: no resolver sends them (RFC 9619), and the first
        // could be a name the switch answers itself.
        let several =
            matches!(query.get(4..6), Some(&[hi, lo]) if u16::from_be_bytes([hi, lo]) > 1);
        let refuse = several || (restricted && !soft);
        if restricted {
            egress.deny_dns(client_ip, UNPARSABLE_QUERY, !refuse, || match refuse {
                true => format!("dns refused (egress allowlist): {UNPARSABLE_QUERY}"),
                false => format!(
                    "dns would refuse (egress allowlist): {UNPARSABLE_QUERY} — dry-run, forwarded"
                ),
            });
        }
        if !refuse {
            egress.dry_run_rules_dns(client_ip, UNPARSABLE_QUERY);
        }
        if refuse {
            dns_refused_header(&query)
        } else {
            // With no question to echo back, an upstream failure can only be dropped — but
            // it is still logged.
            resolve_upstream(&query, &upstreams)
                .await
                .inspect_err(|e| egress.log_dns_upstream(primary, UNPARSABLE_QUERY, e))
                .ok()
                .map(|a| a.reply)
        }
    };
    if let Some(resp) = response
        && let Some(frame) = dns_frame(lan.gateway, client_ip, client_port, client_mac, &resp)
    {
        let _ = tx.send(frame);
    }
}

/// Why forwarding a query to the upstream resolver failed. The upstream is the host's
/// own resolver, so every variant is a host-side fault the operator has to see — the
/// guest only ever learns that the lookup failed.
#[derive(Debug)]
enum UpstreamError {
    /// Socket setup or I/O toward the upstream: bind, connect, send, or recv (which on
    /// a connected UDP socket reports the ICMP error a closed port answers with).
    Io(std::io::Error),
    /// No reply within the deadline.
    Timeout(Duration),
    /// A reply too short to be a DNS message (the header alone is 12 bytes).
    Short(usize),
    /// A reply over TCP carrying another query's id.
    Mismatched,
}

impl UpstreamError {
    /// The fault, without its message — the log limiter's key, so a burst of the same
    /// failure collapses to one line. Timeout and a short reply borrow the io kinds
    /// that name them.
    fn kind(&self) -> std::io::ErrorKind {
        match self {
            UpstreamError::Io(e) => e.kind(),
            UpstreamError::Timeout(_) => std::io::ErrorKind::TimedOut,
            UpstreamError::Short(_) | UpstreamError::Mismatched => std::io::ErrorKind::InvalidData,
        }
    }
}

impl From<std::io::Error> for UpstreamError {
    fn from(e: std::io::Error) -> Self {
        UpstreamError::Io(e)
    }
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamError::Io(e) => write!(f, "{e}"),
            UpstreamError::Timeout(d) => write!(f, "no reply in {d:?}"),
            UpstreamError::Short(n) => write!(f, "reply too short ({n} bytes)"),
            UpstreamError::Mismatched => write!(f, "reply to another query"),
        }
    }
}

/// An answer from the host's resolvers. `reply` is the UDP datagram the upstream sent —
/// truncated (TC) when the full record set did not fit. `full` is that full set, recovered
/// over TCP, present only when `reply` was truncated and the TCP retry succeeded: egress
/// pinning reads its A-records so a connection to any returned IP is allowed, and the guest
/// is sent it where it fits (see [`UpstreamAnswer::for_guest`]). `degraded` carries the TCP
/// fault when that retry failed, for the caller to log — pinning then saw only the truncated
/// answer.
#[derive(Debug)]
struct UpstreamAnswer {
    reply: Vec<u8>,
    full: Option<Vec<u8>>,
    degraded: Option<UpstreamError>,
}

impl UpstreamAnswer {
    /// The bytes egress pinning reads A-records from: the full TCP answer when one was
    /// recovered, otherwise the guest reply itself.
    fn pin_source(&self) -> &[u8] {
        self.full.as_deref().unwrap_or(&self.reply)
    }
    /// The response for a guest that takes UDP responses of up to `size` bytes: the full TCP
    /// answer when it fits, since the gateway serves no DNS over TCP for the guest to retry
    /// on, else the truncated one.
    fn for_guest(self, size: usize) -> Vec<u8> {
        match self.full {
            Some(full) if full.len() <= size => full,
            _ => self.reply,
        }
    }
}

/// The largest UDP response the guest's `query`, whose question ends at `qend`, says it
/// takes: the size of an EDNS OPT record standing right after the question, at least 512
/// (RFC 6891 §6.2.5), else 512. Within what one datagram on the LAN carries.
fn guest_udp_size(query: &[u8], qend: usize) -> usize {
    const TYPE_OPT: u8 = 41;
    let no_other_records = query.get(6..10) == Some(&[0, 0, 0, 0]);
    let size = match query.get(qend..qend + 5) {
        Some(&[0, 0, TYPE_OPT, hi, lo]) if no_other_records => {
            usize::from(u16::from_be_bytes([hi, lo]))
        }
        _ => DNS_UDP_CLASSIC,
    };
    // Less the IPv4 and UDP headers.
    size.clamp(DNS_UDP_CLASSIC, usize::from(MTU) - 28)
}

/// Resolve a guest query against the host's resolvers. A dropped UDP datagram
/// must not reach the guest as SERVFAIL, so a lookup gets up to [`DNS_UPSTREAM_TRIES`] tries
/// rotating across the configured nameservers — each early try bounded by
/// [`DNS_UPSTREAM_PROBE_TIMEOUT`] for a quick failover, the last waiting out the rest of
/// [`DNS_UPSTREAM_BUDGET`]. A truncated (TC) answer is re-asked over TCP so pinning sees the
/// full A-set, and the guest gets it where it fits. The last fault is returned only if every
/// try failed.
async fn resolve_upstream(
    query: &[u8],
    upstreams: &[SocketAddr],
) -> Result<UpstreamAnswer, UpstreamError> {
    resolve_upstream_with(
        query,
        upstreams,
        DNS_UPSTREAM_TRIES,
        DNS_UPSTREAM_PROBE_TIMEOUT,
        DNS_UPSTREAM_BUDGET,
    )
    .await
}

/// [`resolve_upstream`] with the try count, probe deadline, and overall budget as parameters,
/// for faster tests.
async fn resolve_upstream_with(
    query: &[u8],
    upstreams: &[SocketAddr],
    tries: usize,
    probe_timeout: Duration,
    budget: Duration,
) -> Result<UpstreamAnswer, UpstreamError> {
    let fallback = [SocketAddr::new(FALLBACK_DNS.into(), DNS_PORT)];
    let servers: &[SocketAddr] = if upstreams.is_empty() {
        &fallback
    } else {
        upstreams
    };
    let deadline = Instant::now() + budget;
    let tries = tries.max(1);
    let mut last = UpstreamError::Timeout(probe_timeout);
    for attempt in 0..tries {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        // Every try but the last gets the short probe, so a dropped datagram rotates to the
        // next resolver fast; the last waits out the remaining budget, so a lone slow-but-alive
        // resolver is not abandoned before it answers.
        let this_timeout = if attempt + 1 == tries {
            remaining
        } else {
            probe_timeout.min(remaining)
        };
        let upstream = servers[attempt % servers.len()];
        match forward_upstream_with(query, upstream, this_timeout).await {
            // Truncated: the answer did not fit a UDP datagram (a CDN name behind a long CNAME
            // chain and many A records). DNS over TCP has no size limit, so the full record set
            // — and thus the pin — is recovered, bounded by whatever budget is left. The guest
            // gets it where it fits the size its own query offered, else the truncated `reply`;
            // a failed recovery is reported so the operator sees pinning ran on a partial answer.
            Ok(reply) if is_truncated(&reply) => {
                let tcp_budget = deadline.saturating_duration_since(Instant::now());
                return Ok(
                    match forward_upstream_tcp(query, upstream, tcp_budget).await {
                        Ok(full) => UpstreamAnswer {
                            reply,
                            full: Some(full),
                            degraded: None,
                        },
                        Err(e) => UpstreamAnswer {
                            reply,
                            full: None,
                            degraded: Some(e),
                        },
                    },
                );
            }
            Ok(reply) => {
                return Ok(UpstreamAnswer {
                    reply,
                    full: None,
                    degraded: None,
                });
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The DNS TC (truncation) flag of a response — set when the answer was too large for the UDP
/// transport and the querier must retry over TCP. (Bit 1 of the flags byte after the id.)
fn is_truncated(msg: &[u8]) -> bool {
    msg.len() >= 3 && msg[2] & 0x02 != 0
}

/// Forward a query over DNS-over-TCP (RFC 1035 §4.2.2: the message framed by a 2-byte
/// big-endian length prefix, both ways) and return the raw response — recovers a truncated
/// UDP answer without a size limit.
async fn forward_upstream_tcp(
    query: &[u8],
    upstream: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamError> {
    let len = u16::try_from(query.len()).map_err(|_| {
        UpstreamError::Io(std::io::Error::other("query exceeds DNS-over-TCP length"))
    })?;
    let exchange = async {
        let mut sock = TcpStream::connect(upstream).await?;
        sock.write_all(&len.to_be_bytes()).await?;
        sock.write_all(query).await?;
        let mut lenbuf = [0u8; 2];
        sock.read_exact(&mut lenbuf).await?;
        let mut resp = vec![0u8; u16::from_be_bytes(lenbuf) as usize];
        sock.read_exact(&mut resp).await?;
        Ok::<Vec<u8>, std::io::Error>(resp)
    };
    let resp = tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| UpstreamError::Timeout(timeout))??;
    if resp.len() < 12 {
        return Err(UpstreamError::Short(resp.len()));
    }
    if !same_id(query, &resp) {
        return Err(UpstreamError::Mismatched);
    }
    Ok(resp)
}

/// Whether `reply` carries `query`'s transaction id.
fn same_id(query: &[u8], reply: &[u8]) -> bool {
    query.get(..2).is_some_and(|id| reply.get(..2) == Some(id))
}

/// Send a raw DNS query to a single upstream over UDP and return its raw response, with a
/// configurable reply deadline. A datagram carrying another id is no answer to the query and
/// is dropped, as a stub resolver drops it (RFC 5452 §9.1), so the guest is never handed one:
/// the wait goes on for the answer, within the same deadline.
async fn forward_upstream_with(
    query: &[u8],
    upstream: SocketAddr,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamError> {
    let bind: SocketAddr = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .unwrap();
    let sock = UdpSocket::bind(bind).await?;
    sock.connect(upstream).await?;
    sock.send(query).await?;
    let mut buf = vec![0u8; MAX_FRAME];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf))
            .await
            .map_err(|_| UpstreamError::Timeout(timeout))??;
        if n < 12 {
            return Err(UpstreamError::Short(n));
        }
        if same_id(query, &buf[..n]) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

/// A query type as its mnemonic where the guest resolvers use one, else the number —
/// an A and an AAAA failing are different symptoms, so the log names which.
fn qtype_name(qtype: u16) -> std::borrow::Cow<'static, str> {
    match qtype {
        1 => "A".into(),
        5 => "CNAME".into(),
        12 => "PTR".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        other => other.to_string().into(),
    }
}

/// Answer queries for special-use names ([`SpecialUse`]), known services and LAN reverse
/// names. For `localhost`, return loopback addresses for A and AAAA, NODATA for other types,
/// including ANY. For services, return A records for A queries, NODATA otherwise so the name
/// never leaks upstream. For LAN reverse names, return the service names as PTR records,
/// NXDOMAIN when there are none — the host's resolver knows nothing of this subnet.
/// Return NOTIMP for non-QUERY opcodes on these names; None for other names.
fn local_answer(query: &[u8], hosts: &HashMap<String, Ipv4Addr>, lan: Cfg) -> Option<Vec<u8>> {
    let (name, qtype, qend) = parse_question(query)?;
    let special = SpecialUse::of(&name);
    let service = hosts.get(&name);
    let addr = reverse_v4(&name).filter(|ip| lan.on_lan(*ip));
    if special.is_none() && service.is_none() && addr.is_none() {
        return None;
    }
    if query[2] & 0x78 != 0 {
        return Some(dns_error(query, qend, RCODE_NOTIMP));
    }
    match special {
        Some(SpecialUse::Invalid) => return Some(dns_nxdomain(query, qend)),
        Some(SpecialUse::Localhost) => {
            const TYPE_AAAA: u16 = 28;
            return Some(match qtype {
                TYPE_AAAA => dns_answers(
                    query,
                    qend,
                    TYPE_AAAA,
                    &[std::net::Ipv6Addr::LOCALHOST.octets().to_vec()],
                ),
                _ => dns_response(query, qend, qtype, Ipv4Addr::LOCALHOST),
            });
        }
        None => {}
    }
    if let Some(ip) = service {
        return Some(dns_response(query, qend, qtype, *ip));
    }
    let addr = addr?;
    let mut names: Vec<&str> = hosts
        .iter()
        .filter(|(_, ip)| **ip == addr)
        .map(|(name, _)| name.as_str())
        .collect();
    if names.is_empty() {
        return Some(dns_nxdomain(query, qend));
    }
    names.sort_unstable();
    Some(dns_ptr_response(query, qend, qtype, &names))
}

/// The special-use names (RFC 6761) the switch answers itself under any policy, as their
/// resolvers must: never forwarded, so never a denial nor a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecialUse {
    /// `invalid` and the names under it: NXDOMAIN.
    Invalid,
    /// `localhost` and the names under it: the loopback addresses.
    Localhost,
}

impl SpecialUse {
    /// Classify `name`, lowercased by [`parse_question`], or return None.
    fn of(name: &str) -> Option<SpecialUse> {
        let under = |zone: &str| {
            name == zone
                || name
                    .strip_suffix(zone)
                    .is_some_and(|rest| rest.ends_with('.'))
        };
        if under("invalid") {
            Some(SpecialUse::Invalid)
        } else if under("localhost") {
            Some(SpecialUse::Localhost)
        } else {
            None
        }
    }
}

/// The address an IPv4 reverse name (`d.c.b.a.in-addr.arpa`) names, in canonical decimal;
/// `None` for any other name, a partial one (a zone) included.
fn reverse_v4(name: &str) -> Option<Ipv4Addr> {
    let mut labels = name.strip_suffix(".in-addr.arpa")?.split('.');
    let mut octets = [0u8; 4];
    for octet in octets.iter_mut().rev() {
        let label = labels.next()?;
        let canonical =
            label.bytes().all(|b| b.is_ascii_digit()) && (label == "0" || !label.starts_with('0'));
        *octet = label.parse().ok().filter(|_| canonical)?;
    }
    labels.next().is_none().then_some(Ipv4Addr::from(octets))
}

/// True if `ip` is a UDP datagram to the gateway's DNS port; returns the guest's
/// source port and the DNS query payload.
fn dns_query(ip: &[u8], gateway: Ipv4Addr) -> Option<(u16, &[u8])> {
    if ip.len() < 20 || (ip[0] >> 4) != 4 || ip[9] != 17 || ipv4_dst(ip)? != gateway {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let udp = ip.get(ihl..)?;
    if udp.len() < 8 || u16::from_be_bytes([udp[2], udp[3]]) != DNS_PORT {
        return None;
    }
    Some((u16::from_be_bytes([udp[0], udp[1]]), udp.get(8..)?))
}

/// Parse a query's one DNS question: lowercased name, qtype, and the byte offset just
/// past the question (where answers begin). Rejects a query with no or several questions,
/// a compressed name, a name longer than [`MAX_DNS_NAME`], and a label outside letters,
/// digits, `-` and `_`: the allowlist is checked against the name returned, so it must spell
/// the wire name exactly, and a label holding a `.` would not.
fn parse_question(msg: &[u8]) -> Option<(String, u16, usize)> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return None;
    }
    let mut i = 12;
    let mut name = String::new();
    loop {
        let len = *msg.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None; // compression pointer in the question: unexpected
        }
        let label = msg.get(i + 1..i + 1 + len)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|&b| char::from(b.to_ascii_lowercase())));
        i += 1 + len;
    }
    if i - 12 > MAX_DNS_NAME {
        return None;
    }
    let qtype = msg.get(i..i + 4)?; // qtype(2) + qclass(2)
    Some((name, u16::from_be_bytes([qtype[0], qtype[1]]), i + 4))
}

/// Rebuild `query` for upstream forwarding under an allowlist. [`parse_question`] has
/// checked the question ending at `qend`. Keep the id, RD, AD, CD and question, plus only
/// the UDP size (capped at [`EDNS_UDP_MAX`]) and DO bit from an EDNS OPT record. Other header
/// bits, records and options can carry bytes the name check never saw.
/// Return `None` for a response, a non-QUERY opcode, answer or authority records,
/// additional records other than a single OPT, or trailing bytes.
fn minimal_query(query: &[u8], qend: usize) -> Option<Vec<u8>> {
    const TYPE_OPT: u8 = 41;
    let hdr = query.get(..12)?;
    let count = |at: usize| u16::from_be_bytes([hdr[at], hdr[at + 1]]);
    let (ancount, nscount, arcount) = (count(6), count(8), count(10));
    if hdr[2] & 0xf8 != 0 || ancount != 0 || nscount != 0 || arcount > 1 {
        return None; // QR set, an opcode other than QUERY, or sections a query has no use for
    }
    let mut out = Vec::with_capacity(qend + 11);
    out.extend_from_slice(&hdr[..2]); // transaction id
    out.push(hdr[2] & 0x01); // RD
    out.push(hdr[3] & 0x30); // AD, CD
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, arcount as u8]);
    out.extend_from_slice(query.get(12..qend)?);
    let rest = query.get(qend..)?;
    if arcount == 0 {
        return rest.is_empty().then_some(out);
    }
    // Root owner, type OPT, the UDP size as its class, extended rcode, version and flags as
    // its TTL, then RDLENGTH and the options.
    let (
        &[
            0,
            0,
            TYPE_OPT,
            size_hi,
            size_lo,
            _,
            _,
            flags,
            _,
            len_hi,
            len_lo,
        ],
        options,
    ) = rest.split_first_chunk::<11>()?
    else {
        return None;
    };
    if options.len() != usize::from(u16::from_be_bytes([len_hi, len_lo])) {
        return None;
    }
    let size = u16::from_be_bytes([size_hi, size_lo]).min(EDNS_UDP_MAX);
    out.extend_from_slice(&[0, 0, TYPE_OPT]);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&[0, 0, flags & 0x80, 0, 0, 0]); // version 0, DO kept, no options
    Some(out)
}

/// The rcode refusing a query [`minimal_query`] cannot rebuild: NOTIMP for an opcode other
/// than QUERY, REFUSED for a query of another shape.
fn nonstandard_rcode(query: &[u8]) -> u8 {
    match query.get(2).map(|b| b & 0x78) {
        Some(0) => RCODE_REFUSED,
        _ => RCODE_NOTIMP,
    }
}

/// Build a DNS response echoing the question: one A record for an A query, else
/// NODATA (NOERROR, no answers).
fn dns_response(query: &[u8], qend: usize, qtype: u16, ip: Ipv4Addr) -> Vec<u8> {
    const TYPE_A: u16 = 1;
    let answers: &[Vec<u8>] = if qtype == TYPE_A {
        &[ip.octets().to_vec()]
    } else {
        &[]
    };
    dns_answers(query, qend, TYPE_A, answers)
}

/// Build a DNS response echoing a reverse question: a PTR record per name for a PTR query,
/// else NODATA. A name that cannot be encoded (an empty or overlong label) is left out.
fn dns_ptr_response(query: &[u8], qend: usize, qtype: u16, names: &[&str]) -> Vec<u8> {
    const TYPE_PTR: u16 = 12;
    let answers: Vec<Vec<u8>> = match qtype {
        TYPE_PTR => names.iter().filter_map(|n| encode_name(n)).collect(),
        _ => Vec::new(),
    };
    dns_answers(query, qend, TYPE_PTR, &answers)
}

/// `name` in DNS wire form, or `None` when a label is empty or longer than 63 bytes or the
/// whole exceeds [`MAX_DNS_NAME`].
fn encode_name(name: &str) -> Option<Vec<u8>> {
    let mut wire = Vec::with_capacity(name.len() + 2);
    for label in name.trim_end_matches('.').split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|len| (1..=63).contains(len))?;
        wire.push(len);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    (wire.len() <= MAX_DNS_NAME).then_some(wire)
}

/// An authoritative NOERROR response echoing the question, with one `rtype` record per
/// `rdata`, each owned by the question name. Records that would take it past
/// [`DNS_UDP_CLASSIC`] are left out, without setting TC: the gateway serves no DNS over TCP,
/// so a resolver retrying there would fail a lookup the records that fit can answer.
fn dns_answers(query: &[u8], qend: usize, rtype: u16, rdatas: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend + 16);
    out.extend_from_slice(&query[0..2]); // transaction id
    out.push(0x84 | (query[2] & 0x01)); // QR=1, AA=1, RD copied
    out.push(0x80); // RA=1, rcode=0
    out.extend_from_slice(&[0, 1]); // QDCOUNT
    out.extend_from_slice(&[0, 0]); // ANCOUNT, counted below
    out.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT + ARCOUNT
    out.extend_from_slice(&query[12..qend]); // echo the question
    // Capped at 512 bytes, so the count and each length (at most a name's 255) fit a u16.
    let mut ancount: u16 = 0;
    for rdata in rdatas {
        // Owner pointer, type, class, TTL and RDLENGTH, then the data.
        if out.len() + 12 + rdata.len() > DNS_UDP_CLASSIC {
            break;
        }
        out.extend_from_slice(&[0xc0, 0x0c]); // name -> pointer to the question (offset 12)
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]); // class IN
        out.extend_from_slice(&300u32.to_be_bytes()); // TTL
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes()); // RDLENGTH
        out.extend_from_slice(rdata);
        ancount += 1;
    }
    out[6..8].copy_from_slice(&ancount.to_be_bytes());
    out
}

/// An answerless response echoing the question, carrying `rcode`. AA is set only where the
/// switch is the name's authority: it owns the allowlist namespace it NXDOMAINs, but a
/// SERVFAIL means it could not reach the real resolver, and a REFUSED or NOTIMP says nothing
/// of the name, so neither claims authority.
fn dns_error(query: &[u8], qend: usize, rcode: u8) -> Vec<u8> {
    let aa = if rcode == RCODE_NXDOMAIN { 0x04 } else { 0 };
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&query[0..2]); // transaction id
    out.push(0x80 | aa | (query[2] & 0x79)); // QR=1, AA per authority, opcode and RD copied
    out.push(0x80 | rcode); // RA=1
    out.extend_from_slice(&[0, 1]); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // ANCOUNT + NSCOUNT + ARCOUNT
    out.extend_from_slice(&query[12..qend]); // echo the question
    out
}

/// A question-less REFUSED response for a query whose question could not be parsed:
/// only its 12-byte header is echoed. `None` when the query is shorter than a header.
fn dns_refused_header(query: &[u8]) -> Option<Vec<u8>> {
    let hdr = query.get(..12)?;
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&hdr[0..2]); // transaction id
    out.push(0x80 | (hdr[2] & 0x79)); // QR=1, opcode and RD copied, AA=0, TC=0
    out.push(0x80 | RCODE_REFUSED); // RA=1
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // no sections
    Some(out)
}

/// An NXDOMAIN response — refuses a name outside the egress allowlist (the guest sees
/// "could not resolve"; the name never leaks upstream).
fn dns_nxdomain(query: &[u8], qend: usize) -> Vec<u8> {
    dns_error(query, qend, RCODE_NXDOMAIN)
}

/// A SERVFAIL response — the upstream resolver did not answer, and saying so is what
/// makes the guest's resolver fail the lookup now rather than retry until it times out.
fn dns_servfail(query: &[u8], qend: usize) -> Vec<u8> {
    dns_error(query, qend, RCODE_SERVFAIL)
}

/// The longest CNAME chain followed from a question name to its A records; a longer one pins
/// nothing past it.
const MAX_CNAME_HOPS: usize = 16;

/// The DNS name at `i` in `msg`, compression pointers followed, as lowercased uncompressed
/// wire bytes, and the offset just past where it is stored. `None` for a name that runs off
/// the message, loops, uses an extended label type, or exceeds [`MAX_DNS_NAME`].
fn read_name(msg: &[u8], mut i: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut end = None;
    // Each pointer leads to at least one label or the root, and a name holds at most this
    // many of either, so more jumps than this is a loop.
    for _ in 0..MAX_DNS_NAME {
        let len = *msg.get(i)?;
        match len & 0xc0 {
            0 if len == 0 => {
                name.push(0);
                return Some((name, end.unwrap_or(i + 1)));
            }
            0 => {
                let label = msg.get(i + 1..i + 1 + usize::from(len))?;
                name.push(len);
                name.extend(label.iter().map(u8::to_ascii_lowercase));
                if name.len() >= MAX_DNS_NAME {
                    return None;
                }
                i += 1 + usize::from(len);
            }
            0xc0 => {
                let lo = *msg.get(i + 1)?;
                end.get_or_insert(i + 2);
                i = (usize::from(len & 0x3f) << 8) | usize::from(lo);
            }
            _ => return None,
        }
    }
    None
}

/// Extract the A-record IPs (and the smallest TTL among them and the aliases leading to them)
/// that answer `qname` in `msg`, the upstream's response to the guest's `query`, for pinning.
/// Only a NOERROR response to that query, echoing that question, counts; and of its answers
/// only the A records owned by `qname` or by a name its CNAME chain reaches, so a record the
/// upstream passed along for an unrelated owner never becomes a pin. The chain's targets need
/// not be allowed names themselves: an allowed name's zone may as well answer the address
/// directly, and a CDN's alias names are its own to change. Bounds-safe: stops at the first
/// truncated or malformed record, keeping what came before it.
fn parse_a_records(msg: &[u8], query: &[u8], qname: &str) -> (Vec<Ipv4Addr>, u32) {
    const TYPE_A: u16 = 1;
    const TYPE_CNAME: u16 = 5;
    const CLASS_IN: u16 = 1;
    let none = (Vec::new(), 60);
    let (Some(hdr), Some(qwire)) = (msg.get(..12), encode_name(qname)) else {
        return none;
    };
    let qwire = qwire.to_ascii_lowercase();
    // The query's id, a response (QR), NOERROR, one question.
    if query.get(..2) != Some(&hdr[..2]) || hdr[2] & 0x80 == 0 || hdr[3] & 0x0f != 0 {
        return none;
    }
    if u16::from_be_bytes([hdr[4], hdr[5]]) != 1 {
        return none;
    }
    let Some((asked, qend)) = read_name(msg, 12) else {
        return none;
    };
    if asked != qwire {
        return none;
    }
    let an = u16::from_be_bytes([hdr[6], hdr[7]]);
    let mut i = qend + 4; // qtype(2) + qclass(2)
    enum Data {
        A(Ipv4Addr),
        Cname(Vec<u8>),
    }
    // (owner, data, TTL)
    let mut records: Vec<(Vec<u8>, Data, u32)> = Vec::new();
    for _ in 0..an {
        let Some((owner, at)) = read_name(msg, i) else {
            break;
        };
        let Some(rr) = msg.get(at..at + 10) else {
            break;
        };
        let rtype = u16::from_be_bytes([rr[0], rr[1]]);
        let class = u16::from_be_bytes([rr[2], rr[3]]);
        let ttl = u32::from_be_bytes([rr[4], rr[5], rr[6], rr[7]]);
        let rdata_at = at + 10;
        let rdata_end = rdata_at + usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        let Some(rdata) = msg.get(rdata_at..rdata_end) else {
            break;
        };
        match (rtype, class, rdata) {
            (TYPE_A, CLASS_IN, &[a, b, c, d]) => {
                records.push((owner, Data::A(Ipv4Addr::new(a, b, c, d)), ttl));
            }
            (TYPE_CNAME, CLASS_IN, _) => match read_name(msg, rdata_at) {
                Some((target, target_end)) if target_end <= rdata_end => {
                    records.push((owner, Data::Cname(target), ttl));
                }
                _ => break,
            },
            _ => {}
        }
        i = rdata_end;
    }
    // Follow the chain from the question. A name with two different aliases is no chain to
    // follow: nothing is pinned past it.
    let mut chain = vec![qwire];
    let mut ttl = u32::MAX;
    for _ in 0..MAX_CNAME_HOPS {
        let Some(current) = chain.last() else { break };
        let mut targets = records.iter().filter_map(|(owner, data, ttl)| match data {
            Data::Cname(target) if owner == current => Some((target, *ttl)),
            _ => None,
        });
        let Some((target, alias_ttl)) = targets.next() else {
            break;
        };
        if targets.any(|(other, _)| other != target) || chain.contains(target) {
            break;
        }
        ttl = ttl.min(alias_ttl);
        chain.push(target.clone());
    }
    let mut ips = Vec::new();
    let mut a_ttl = u32::MAX;
    for (owner, data, rr_ttl) in &records {
        if let Data::A(ip) = data
            && chain.contains(owner)
        {
            ips.push(*ip);
            a_ttl = a_ttl.min(*rr_ttl);
        }
    }
    if ips.is_empty() {
        return none;
    }
    (ips, ttl.min(a_ttl))
}

/// Wrap a DNS response payload as gateway:53 -> client:port over UDP/IPv4/ethernet.
fn dns_frame(
    gateway: Ipv4Addr,
    client_ip: Ipv4Addr,
    client_port: u16,
    client_mac: Mac,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let builder = etherparse::PacketBuilder::ethernet2(GW_MAC, client_mac)
        .ipv4(gateway.octets(), client_ip.octets(), 64)
        .udp(DNS_PORT, client_port);
    let mut out = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).ok()?;
    Some(out)
}

/// A connection-opening TCP SYN parsed from a guest IPv4 packet.
struct TcpSyn {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
}

/// Parse `ip` (an IPv4 packet, no ethernet header) as a connection-opening TCP
/// segment. Return `Some` for every segment with SYN set, including SYN-ACK, so the same
/// egress policy applies to all of them. ipstack rejects a SYN-ACK outside an existing
/// session, but the policy does not rely on that check. A segment without SYN returns `None`.
fn parse_tcp_syn(ip: &[u8]) -> Option<TcpSyn> {
    let v4 = etherparse::Ipv4Slice::from_slice(ip).ok()?;
    if v4.header().protocol() != etherparse::IpNumber::TCP {
        return None;
    }
    let tcp = etherparse::TcpHeaderSlice::from_slice(v4.payload().payload).ok()?;
    if !tcp.syn() {
        return None;
    }
    Some(TcpSyn {
        src: SocketAddrV4::new(v4.header().source_addr(), tcp.source_port()),
        dst: SocketAddrV4::new(v4.header().destination_addr(), tcp.destination_port()),
        seq: tcp.sequence_number(),
    })
}

/// Build the ethernet frame refusing `syn`: a RST+ACK from the SYN's destination
/// back to the guest (`client_mac`), sourced from the gateway MAC like the other
/// gateway-originated replies. seq=0, ack=SYN.seq+1 per RFC 793 (a SYN spans one
/// sequence number), so no per-connection state is needed for the guest to
/// accept it and fail its connect() with ECONNREFUSED.
fn tcp_rst_frame(syn: &TcpSyn, client_mac: Mac) -> Option<Vec<u8>> {
    let builder = etherparse::PacketBuilder::ethernet2(GW_MAC, client_mac)
        .ipv4(syn.dst.ip().octets(), syn.src.ip().octets(), 64)
        .tcp(syn.dst.port(), syn.src.port(), 0, 0)
        .rst()
        .ack(syn.seq.wrapping_add(1));
    let mut out = Vec::with_capacity(builder.size(0));
    builder.write(&mut out, &[]).ok()?;
    Some(out)
}

/// Reuse jumbo packet buffers after consumers have copied them out. Small packets use
/// their actual size so a backlog of ACKs does not retain a jumbo allocation per packet.
struct FramePool {
    free: Mutex<Vec<Vec<u8>>>,
}

/// Capacity every pooled buffer holds: the largest frame the switch carries, so a buffer
/// out of the pool never has to grow.
const POOL_BUF: usize = ETH_HDR + MAX_FRAME;
/// Only large packets use the jumbo pool; smaller ones allocate their requested size.
const POOL_MIN: usize = 16 * 1024;
/// How many buffers the pool keeps: enough to cover the handful in flight between the
/// gateway and a guest's writer at any moment. Past this a returned buffer is freed, so a
/// queue that ran long does not pin memory for the rest of the run.
const POOL_FRAMES: usize = 32;

static FRAME_POOL: FramePool = FramePool {
    free: Mutex::new(Vec::new()),
};

impl FramePool {
    /// An empty buffer sized for the packet, reusing jumbo storage for large packets.
    fn take(&self, size: usize) -> Vec<u8> {
        if size < POOL_MIN {
            return Vec::with_capacity(size);
        }
        match self.free.lock().unwrap().pop() {
            Some(mut buf) => {
                buf.clear();
                buf
            }
            None => Vec::with_capacity(POOL_BUF),
        }
    }

    /// Take a buffer back. One that cannot hold a full frame, or that arrives when the pool
    /// is full, is dropped: the pool refills itself from the next `take`.
    fn give(&self, buf: Vec<u8>) {
        // Most buffers are small packets' own: they are freed without taking the lock.
        if buf.capacity() < POOL_BUF {
            return;
        }
        let mut free = self.free.lock().unwrap();
        if free.len() < POOL_FRAMES {
            free.push(buf);
        }
    }
}

/// A tun-like device for ipstack backed by two channels: it reads the off-subnet
/// IP packets the switch forwards and writes the IP packets ipstack emits back.
struct ChannelDevice {
    rx: UnboundedReceiver<Vec<u8>>,
    tx: UnboundedSender<Vec<u8>>,
}

impl AsyncRead for ChannelDevice {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut().rx.poll_recv(cx) {
            Poll::Ready(Some(pkt)) => {
                let n = pkt.len().min(buf.remaining());
                buf.put_slice(&pkt[..n]);
                FRAME_POOL.give(pkt);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ChannelDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskCtx<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // Hand the packet on in a buffer that already reserves the ethernet header, so
        // routing it to its guest writes the header in place instead of copying the packet
        // into a second buffer (see `route_in`).
        let mut frame = FRAME_POOL.take(ETH_HDR + buf.len());
        frame.resize(ETH_HDR, 0);
        frame.extend_from_slice(buf);
        let _ = self.get_mut().tx.send(frame);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The single writer to one guest's qemu stream. Frames already queued behind the one
/// that woke us share a write, reducing calls when the socket accepts the batch.
async fn writer_task<W: AsyncWrite + Unpin>(mut wr: W, mut rx: UnboundedReceiver<Vec<u8>>) {
    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(WRITE_BATCH_FRAMES);
    let mut headers = [[0u8; 4]; WRITE_BATCH_FRAMES];
    loop {
        if frames.is_empty() && rx.recv_many(&mut frames, WRITE_BATCH_FRAMES).await == 0 {
            return; // every sender is gone
        }
        // Always take the first frame, then as many as fit: the byte bound keeps a batch
        // to one write's worth whatever the frames' size.
        let mut taken = 0;
        let mut bytes = 0;
        for frame in &frames {
            if taken > 0 && bytes + 4 + frame.len() > WRITE_BATCH_BYTES {
                break;
            }
            headers[taken] = (frame.len() as u32).to_be_bytes();
            bytes += 4 + frame.len();
            taken += 1;
        }
        // Length prefixes and frames form a batch without copying frame data.
        // Short writes advance the remaining slices.
        let mut io = [IoSlice::new(&[]); 2 * WRITE_BATCH_FRAMES];
        for (i, frame) in frames[..taken].iter().enumerate() {
            io[2 * i] = IoSlice::new(&headers[i]);
            io[2 * i + 1] = IoSlice::new(frame);
        }
        let mut pending = &mut io[..2 * taken];
        while !pending.is_empty() {
            match wr.write_vectored(pending).await {
                Ok(0) | Err(_) => return,
                Ok(n) => IoSlice::advance_slices(&mut pending, n),
            }
        }
        for frame in frames.drain(..taken) {
            FRAME_POOL.give(frame);
        }
    }
}

/// Address a guest-bound frame to `guest_mac`, filling the [`ETH_HDR`] bytes it reserves
/// ahead of its IP packet. The frame carries that reservation from the moment ipstack hands
/// the packet over, so this writes a header rather than copying the packet.
fn write_eth_header(frame: &mut [u8], guest_mac: Mac) {
    let ethertype = match frame.get(ETH_HDR).map(|b| b >> 4) {
        Some(6) => ETHERTYPE_IPV6,
        _ => ETHERTYPE_IPV4,
    };
    frame[0..6].copy_from_slice(&guest_mac);
    frame[6..12].copy_from_slice(&GW_MAC);
    frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
}

/// Whether `e` is the peer resetting the socket, as a stopped or killed VM does: not worth
/// a log line, unlike a malformed stream.
fn is_peer_reset(e: &anyhow::Error) -> bool {
    e.root_cause()
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
}

/// A guest's qemu stream, read through a bounded buffer. One read can collect several
/// frames, which `next` hands out one by one.
struct FrameReader {
    buf: Vec<u8>,
    start: usize,
    end: usize,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            // Hold at least one full frame, even if it arrives across several reads.
            buf: vec![0u8; READ_BUF.max(MAX_FRAME + 4)],
            start: 0,
            end: 0,
        }
    }

    /// The next frame as a range into `buf`, valid until the following call; `Ok(None)`
    /// on a clean EOF.
    async fn next<R: AsyncRead + Unpin>(&mut self, rd: &mut R) -> Result<Option<(usize, usize)>> {
        // Buffered frames bypass socket polls, so charge each frame to Tokio's cooperative
        // budget to keep a busy guest from monopolizing this executor thread.
        tokio::task::consume_budget().await;
        loop {
            if self.end - self.start >= 4 {
                let hdr: [u8; 4] = self.buf[self.start..self.start + 4].try_into().unwrap();
                let len = u32::from_be_bytes(hdr) as usize;
                if len > MAX_FRAME {
                    bail!("frame length {len} exceeds {MAX_FRAME}");
                }
                if self.end - self.start >= 4 + len {
                    let frame = (self.start + 4, self.start + 4 + len);
                    self.start += 4 + len;
                    return Ok(Some(frame));
                }
            }
            // Keep a whole frame's worth of tail free, so the next read can complete the
            // frame in one go however little of it arrived.
            if self.buf.len() - self.end < MAX_FRAME + 4 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            match rd
                .read(&mut self.buf[self.end..])
                .await
                .context("read frame")?
            {
                0 if self.end == self.start => return Ok(None),
                0 => bail!("truncated frame"),
                n => self.end += n,
            }
        }
    }
}

/// Answer an ARP request for the gateway address; ignore everything else.
fn arp_reply(frame: &[u8], cfg: &Cfg) -> Option<Vec<u8>> {
    let a = frame.get(14..14 + 28)?;
    if a[0..2] != [0, 1] || a[2..4] != [0x08, 0x00] || a[4] != 6 || a[5] != 4 {
        return None;
    }
    if u16::from_be_bytes([a[6], a[7]]) != 1 {
        return None; // not a request
    }
    let sender_mac = &a[8..14];
    let sender_ip = &a[14..18];
    if a[24..28] != cfg.gateway.octets() {
        return None; // only proxy-ARP for the gateway itself
    }
    let mut out = Vec::with_capacity(42);
    out.extend_from_slice(sender_mac); // eth dst = requester
    out.extend_from_slice(&GW_MAC); // eth src = gateway
    out.extend_from_slice(&[0x08, 0x06]); // ethertype ARP
    out.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 2]); // reply
    out.extend_from_slice(&GW_MAC);
    out.extend_from_slice(&cfg.gateway.octets());
    out.extend_from_slice(sender_mac);
    out.extend_from_slice(sender_ip);
    Some(out)
}

/// True if this IPv4 payload is a UDP datagram to the DHCP server port.
fn is_dhcp(ip: &[u8]) -> bool {
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    ip[9] == 17
        && ip.len() >= ihl + 8
        && u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]) == DHCP_SERVER_PORT
}

fn ipv4_src(ip: &[u8]) -> Option<Ipv4Addr> {
    (ip.len() >= 20 && (ip[0] >> 4) == 4).then(|| Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]))
}

fn ipv4_dst(ip: &[u8]) -> Option<Ipv4Addr> {
    (ip.len() >= 20 && (ip[0] >> 4) == 4).then(|| Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]))
}

/// Build a DHCP OFFER/ACK granting `lease` to `client_mac`; `routed` adds the gateway as its
/// router and resolver.
fn dhcp_reply(
    ip: &[u8],
    client_mac: Mac,
    cfg: &Cfg,
    lease: Ipv4Addr,
    routed: bool,
) -> Option<Vec<u8>> {
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let req = ip.get(ihl + 8..)?; // UDP payload = the DHCP message
    if req.len() < 240 || req[0] != 1 || req[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let xid = &req[4..8];
    let reply_type = match dhcp_option(&req[240..], 53)?.first()? {
        1 => 2, // DISCOVER -> OFFER
        3 => 5, // REQUEST  -> ACK
        _ => return None,
    };

    let mut p = vec![0u8; 240];
    p[0] = 2; // BOOTREPLY
    p[1] = 1; // ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(xid);
    p[16..20].copy_from_slice(&lease.octets()); // yiaddr
    p[20..24].copy_from_slice(&cfg.gateway.octets()); // siaddr
    p[28..34].copy_from_slice(&client_mac);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie

    let gw = cfg.gateway.octets();
    let opt = |p: &mut Vec<u8>, code: u8, val: &[u8]| {
        p.push(code);
        p.push(val.len() as u8);
        p.extend_from_slice(val);
    };
    opt(&mut p, 53, &[reply_type]);
    opt(&mut p, 54, &gw); // server id
    opt(&mut p, 51, &DHCP_LEASE_SECS.to_be_bytes());
    opt(&mut p, 1, &netmask(cfg.prefix));
    if routed {
        opt(&mut p, 3, &gw); // router
        opt(&mut p, 6, &gw); // DNS = the gateway's own resolver
    }
    p.push(255);

    let builder = etherparse::PacketBuilder::ethernet2(GW_MAC, client_mac)
        .ipv4(cfg.gateway.octets(), [255, 255, 255, 255], 64)
        .udp(67, 68);
    let mut out = Vec::with_capacity(builder.size(p.len()));
    builder.write(&mut out, &p).ok()?;
    Some(out)
}

/// Find a DHCP option's value by code in the options area (TLV, 255 = end).
fn dhcp_option(opts: &[u8], code: u8) -> Option<&[u8]> {
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            255 => break,
            0 => i += 1,
            c => {
                let len = *opts.get(i + 1)? as usize;
                let val = opts.get(i + 2..i + 2 + len)?;
                if c == code {
                    return Some(val);
                }
                i += 2 + len;
            }
        }
    }
    None
}

/// The address for `mac`: its run-assigned reservation if it has one, else a stable
/// per-MAC lease from the subnet pool (same MAC always gets the same IP). Reserved
/// IPs are skipped when advancing the pool so a non-reserved guest never collides
/// with a reserved address.
fn alloc_lease(inner: &mut Inner, cfg: &Cfg, mac: Mac) -> Option<Ipv4Addr> {
    if let Some(ip) = inner.reservations.get(&mac).copied() {
        inner.leases.insert(mac, ip);
        return Some(ip);
    }
    if let Some(ip) = inner.leases.get(&mac).copied() {
        return Some(ip);
    }
    let ip = loop {
        let ip = nth_host(cfg.gateway, cfg.prefix, inner.next_idx).ok()?;
        inner.next_idx += 1;
        if !inner.reservations.values().any(|r| *r == ip) {
            break ip;
        }
    };
    inner.leases.insert(mac, ip);
    Some(ip)
}

fn netmask(prefix: u8) -> [u8; 4] {
    let bits = if prefix >= 32 {
        !0u32
    } else {
        !0u32 << (32 - prefix)
    };
    bits.to_be_bytes()
}

/// The nth host address in the gateway's subnet (index 0 = network).
fn nth_host(gateway: Ipv4Addr, prefix: u8, index: u32) -> Result<Ipv4Addr> {
    let mask = u32::from_be_bytes(netmask(prefix));
    let network = u32::from(gateway) & mask;
    let addr = network | (index & !mask);
    if addr == network {
        bail!("host index {index} is the network address");
    }
    let broadcast = network | !mask;
    if addr == broadcast {
        bail!("host index {index} is the broadcast address");
    }
    Ok(Ipv4Addr::from(addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long a test waits for a state before it fails.
    const DEADLINE: Duration = Duration::from_secs(30);

    /// The IP packet inside a frame `ChannelDevice` handed on, past the ethernet header it
    /// reserves for `route_in`.
    fn reply_ip(frame: &[u8]) -> &[u8] {
        &frame[ETH_HDR..]
    }

    #[test]
    fn log_tail_shows_the_last_lines_and_nothing_when_there_are_none() {
        let dir = std::env::temp_dir().join(format!("vk-switch-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("switch.log");
        assert_eq!(
            log_tail(&log, 5),
            "",
            "a log that is not there adds nothing"
        );
        std::fs::write(&log, "  \n\n").unwrap();
        assert_eq!(log_tail(&log, 5), "", "blank lines are nothing to show");
        std::fs::write(&log, "one\n\n  two  \nthree\nfour\n").unwrap();
        assert_eq!(log_tail(&log, 2), "\nthree\nfour");
        assert_eq!(log_tail(&log, 9), "\none\ntwo\nthree\nfour");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// One integer socket option, for checking what `detect_dead_peer` set.
    fn sock_opt(sock: &TcpStream, level: libc::c_int, name: libc::c_int) -> libc::c_int {
        use std::os::fd::AsRawFd;
        let mut value: libc::c_int = -1;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: every option read here is one int, and both out-parameters are live.
        let rc = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                level,
                name,
                std::ptr::from_mut(&mut value).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt: {}", std::io::Error::last_os_error());
        value
    }

    #[tokio::test]
    async fn an_upstream_socket_carries_the_dead_peer_options() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await });
        let sock = connect_egress(target, CONNECT_TIMEOUT).await.unwrap();
        accepted.await.unwrap().unwrap();

        assert_eq!(sock_opt(&sock, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        let tcp = libc::IPPROTO_TCP;
        assert_eq!(sock_opt(&sock, tcp, libc::TCP_KEEPIDLE), KEEPALIVE_IDLE);
        assert_eq!(
            sock_opt(&sock, tcp, libc::TCP_KEEPINTVL),
            KEEPALIVE_INTERVAL
        );
        assert_eq!(sock_opt(&sock, tcp, libc::TCP_KEEPCNT), KEEPALIVE_PROBES);
    }

    #[test]
    fn log_line_names_the_level_and_the_reporting_module() {
        let line = log_line(
            log::Level::Warn,
            "ipstack::stream::tcp",
            &format_args!("reset"),
        );
        assert_eq!(line, "switch: warn ipstack::stream::tcp: reset");
    }

    #[tokio::test]
    async fn tcp_handshake_advertises_mss_and_negotiates_window_scaling() {
        use etherparse::{PacketBuilder, PacketHeaders, TcpOptionElement, TransportHeader};
        use tokio::time::timeout;

        for scaling in [false, true] {
            let (tx, rx) = unbounded_channel();
            let (reply_tx, mut replies) = unbounded_channel();
            let mut stack = IpStack::new(ip_stack_config(), ChannelDevice { rx, tx: reply_tx });
            let guest = [192, 168, 127, 2];
            let remote = [10, 0, 0, 1];
            let mut syn = Vec::new();
            let options = if scaling {
                vec![TcpOptionElement::WindowScale(7)]
            } else {
                Vec::new()
            };
            PacketBuilder::ipv4(guest, remote, 64)
                .tcp(40000, 443, 1000, 64240)
                .syn()
                .options(&options)
                .unwrap()
                .write(&mut syn, &[])
                .unwrap();
            tx.send(syn).unwrap();

            let reply = timeout(DEADLINE, replies.recv()).await.unwrap().unwrap();
            let Some(TransportHeader::Tcp(synack)) = PacketHeaders::from_ip_slice(reply_ip(&reply))
                .unwrap()
                .transport
            else {
                panic!("expected a TCP SYN-ACK");
            };
            assert!(synack.syn && synack.ack);
            assert_eq!(synack.window_size, u16::MAX);
            assert_eq!(synack.acknowledgment_number, 1001);
            let mut expected = vec![TcpOptionElement::MaximumSegmentSize(MSS)];
            if scaling {
                expected.push(TcpOptionElement::WindowScale(7));
            }
            assert_eq!(
                synack
                    .options_iterator()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap(),
                expected
            );

            let mut ack = Vec::new();
            PacketBuilder::ipv4(guest, remote, 64)
                .tcp(40000, 443, 1001, 64240)
                .ack(synack.sequence_number.wrapping_add(1))
                .write(&mut ack, &[])
                .unwrap();
            tx.send(ack).unwrap();
            let IpStackStream::Tcp(mut stream) =
                timeout(DEADLINE, stack.accept()).await.unwrap().unwrap()
            else {
                panic!("expected a TCP stream");
            };
            timeout(DEADLINE, stream.write_all(b"reply"))
                .await
                .unwrap()
                .unwrap();
            let reply = timeout(DEADLINE, replies.recv()).await.unwrap().unwrap();
            let Some(TransportHeader::Tcp(data)) = PacketHeaders::from_ip_slice(reply_ip(&reply))
                .unwrap()
                .transport
            else {
                panic!("expected TCP data");
            };
            assert!(data.ack && !data.syn);
            assert!(data.options.is_empty());
            assert_eq!(
                data.window_size as usize,
                if scaling {
                    TCP_WINDOW >> 7
                } else {
                    u16::MAX as usize
                }
            );
        }
    }

    #[tokio::test]
    async fn a_download_can_reach_the_guest_in_packets_larger_than_8k() {
        use etherparse::{PacketBuilder, PacketHeaders, TcpOptionElement, TransportHeader};
        use tokio::time::timeout;

        timeout(DEADLINE, async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let guest = [192, 168, 127, 2];
            let remote = [10, 0, 0, 1];
            let (tx, rx) = unbounded_channel();
            let (reply_tx, mut replies) = unbounded_channel();
            let mut stack = IpStack::new(ip_stack_config(), ChannelDevice { rx, tx: reply_tx });
            let mut syn = Vec::new();
            PacketBuilder::ipv4(guest, remote, 64)
                .tcp(40000, 443, 1000, u16::MAX)
                .syn()
                // Without an MSS offer the stack uses 536-byte segments.
                .options(&[TcpOptionElement::MaximumSegmentSize(MSS)])
                .unwrap()
                .write(&mut syn, &[])
                .unwrap();
            tx.send(syn).unwrap();
            let reply = replies.recv().await.unwrap();
            let Some(TransportHeader::Tcp(synack)) = PacketHeaders::from_ip_slice(reply_ip(&reply))
                .unwrap()
                .transport
            else {
                panic!("expected SYN-ACK");
            };
            let mut ack = Vec::new();
            PacketBuilder::ipv4(guest, remote, 64)
                .tcp(40000, 443, 1001, u16::MAX)
                .ack(synack.sequence_number.wrapping_add(1))
                .write(&mut ack, &[])
                .unwrap();
            tx.send(ack).unwrap();
            let IpStackStream::Tcp(stream) = stack.accept().await.unwrap() else {
                panic!("expected TCP stream");
            };
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_tcp_redirect(remote.into(), listener.local_addr().unwrap());
            // Poll the proxy together with the peer so it is dropped even on a timeout.
            let (drain, _drained) = Drain::new();
            let proxy = proxy_tcp(stream, Arc::new(guard), drain);
            let receive = async {
                let (mut host, _) = listener.accept().await.unwrap();
                let payload = vec![0x5a; 32 * 1024];
                host.write_all(&payload).await.unwrap();
                let mut received = Vec::new();
                let mut sizes = Vec::new();
                while received.len() < payload.len() {
                    let packet = replies.recv().await.unwrap();
                    let headers = PacketHeaders::from_ip_slice(reply_ip(&packet)).unwrap();
                    let bytes = headers.payload.slice();
                    if !bytes.is_empty() {
                        received.extend_from_slice(bytes);
                        sizes.push(bytes.len());
                    }
                }
                assert_eq!(received, payload);
                assert!(sizes.iter().any(|&n| n > 8192), "payload sizes: {sizes:?}");
                assert!(sizes.iter().all(|&n| n <= usize::from(MSS)));
                eprintln!("32 KiB loopback download TCP payload sizes: {sizes:?}");
            };
            tokio::select! {
                () = proxy => panic!("proxy closed before delivering the download"),
                () = receive => {},
            }
        })
        .await
        .unwrap();
    }

    /// A guest that closes its half the moment it has written everything leaves the flow
    /// holding the tail of the upload. Every byte of it still has to reach the host.
    #[tokio::test]
    async fn an_upload_the_guest_closes_reaches_the_host_whole() {
        use etherparse::{PacketBuilder, PacketHeaders, TcpOptionElement, TransportHeader};
        use std::os::fd::AsRawFd;
        use tokio::io::AsyncReadExt;
        use tokio::time::timeout;

        /// More than the flow hands the host in one turn, so the close lands with the tail
        /// of the upload still queued behind it.
        const TOTAL: usize = 256 << 10;
        /// What an MTU-1500 guest puts in a segment.
        const SEGMENT: usize = 1460;

        timeout(Duration::from_secs(30), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            // Use a small receive buffer to exercise backpressure.
            set_sock_opt(
                listener.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                4 << 10,
            )
            .unwrap();
            let guest = [192, 168, 127, 2];
            let remote = [10, 0, 0, 1];
            let (tx, rx) = unbounded_channel();
            let (reply_tx, mut replies) = unbounded_channel();
            let mut stack = IpStack::new(ip_stack_config(), ChannelDevice { rx, tx: reply_tx });
            let mut syn = Vec::new();
            PacketBuilder::ipv4(guest, remote, 64)
                .tcp(40000, 443, 1000, 64240)
                .syn()
                .options(&[TcpOptionElement::WindowScale(7)])
                .unwrap()
                .write(&mut syn, &[])
                .unwrap();
            tx.send(syn).unwrap();
            let reply = replies.recv().await.unwrap();
            let Some(TransportHeader::Tcp(synack)) = PacketHeaders::from_ip_slice(reply_ip(&reply))
                .unwrap()
                .transport
            else {
                panic!("expected SYN-ACK");
            };
            let gateway = synack.sequence_number.wrapping_add(1);
            let mut ack = Vec::new();
            PacketBuilder::ipv4(guest, remote, 64)
                .tcp(40000, 443, 1001, 64240)
                .ack(gateway)
                .write(&mut ack, &[])
                .unwrap();
            tx.send(ack).unwrap();
            let IpStackStream::Tcp(stream) = stack.accept().await.unwrap() else {
                panic!("expected TCP stream");
            };
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_tcp_redirect(remote.into(), listener.local_addr().unwrap());
            // Poll the proxy together with the peer so it is dropped even on a timeout.
            let (drain, _drained) = Drain::new();
            let proxy = proxy_tcp(stream, Arc::new(guard), drain);
            let receive = async {
                let (mut host, _) = listener.accept().await.unwrap();
                let payload = vec![0x5a; SEGMENT];
                let mut seq: u32 = 1001;
                let mut sent = 0;
                while sent < TOTAL {
                    let len = SEGMENT.min(TOTAL - sent);
                    let mut data = Vec::new();
                    PacketBuilder::ipv4(guest, remote, 64)
                        .tcp(40000, 443, seq, 64240)
                        .ack(gateway)
                        .write(&mut data, &payload[..len])
                        .unwrap();
                    tx.send(data).unwrap();
                    seq = seq.wrapping_add(len as u32);
                    sent += len;
                }
                // The guest is done writing and closes.
                let mut fin = Vec::new();
                PacketBuilder::ipv4(guest, remote, 64)
                    .tcp(40000, 443, seq, 64240)
                    .ack(gateway)
                    .fin()
                    .write(&mut fin, &[])
                    .unwrap();
                tx.send(fin).unwrap();
                let mut got = Vec::new();
                host.read_to_end(&mut got).await.unwrap();
                assert_eq!(got.len(), TOTAL, "the host received a truncated upload");
                assert!(
                    got.iter().all(|&byte| byte == 0x5a),
                    "the upload arrived corrupt"
                );
            };
            tokio::select! {
                () = proxy => panic!("the flow ended before the upload reached the host"),
                () = receive => {},
            }
        })
        .await
        .unwrap();
    }

    /// A registry proxy socket's name, for the tests that dial none.
    const PROXY_SOCKET: &str = "@virtkit-regproxy-000102030405060708090a0b0c0d0e0f";

    /// The addresses the drain tests' guest flow runs between.
    const FLOW_GUEST: [u8; 4] = [192, 168, 127, 2];
    const FLOW_REMOTE: [u8; 4] = [10, 0, 0, 1];

    /// A guest TCP flow through a real stack, handshake done, ready to be spliced. It keeps
    /// what the flow depends on alive — dropping the stack ends the flow, and dropping the
    /// reply channel breaks the stack's device — and drives the guest side of it.
    struct GuestFlow {
        _stack: IpStack,
        _replies: UnboundedReceiver<Vec<u8>>,
        /// Taken by the test and handed to the flow's proxy.
        stream: Option<ipstack::IpStackTcpStream>,
        tx: UnboundedSender<Vec<u8>>,
        /// Where the guest's stream is at, and what it acknowledges the gateway at.
        seq: u32,
        ack: u32,
    }

    impl GuestFlow {
        async fn open() -> Self {
            use etherparse::{PacketBuilder, PacketHeaders, TcpOptionElement, TransportHeader};
            let (tx, rx) = unbounded_channel();
            let (reply_tx, mut replies) = unbounded_channel();
            let mut stack = IpStack::new(ip_stack_config(), ChannelDevice { rx, tx: reply_tx });
            let mut syn = Vec::new();
            PacketBuilder::ipv4(FLOW_GUEST, FLOW_REMOTE, 64)
                .tcp(40000, 443, 1000, 64240)
                .syn()
                .options(&[TcpOptionElement::WindowScale(7)])
                .unwrap()
                .write(&mut syn, &[])
                .unwrap();
            tx.send(syn).unwrap();
            let reply = replies.recv().await.unwrap();
            let Some(TransportHeader::Tcp(synack)) = PacketHeaders::from_ip_slice(reply_ip(&reply))
                .unwrap()
                .transport
            else {
                panic!("expected SYN-ACK");
            };
            let ack = synack.sequence_number.wrapping_add(1);
            let mut handshake = Vec::new();
            PacketBuilder::ipv4(FLOW_GUEST, FLOW_REMOTE, 64)
                .tcp(40000, 443, 1001, 64240)
                .ack(ack)
                .write(&mut handshake, &[])
                .unwrap();
            tx.send(handshake).unwrap();
            let IpStackStream::Tcp(stream) = stack.accept().await.unwrap() else {
                panic!("expected TCP stream");
            };
            GuestFlow {
                _stack: stack,
                _replies: replies,
                stream: Some(stream),
                tx,
                seq: 1001,
                ack,
            }
        }

        /// One segment from the guest.
        fn send(&mut self, payload: &[u8]) {
            use etherparse::PacketBuilder;
            let mut data = Vec::new();
            PacketBuilder::ipv4(FLOW_GUEST, FLOW_REMOTE, 64)
                .tcp(40000, 443, self.seq, 64240)
                .ack(self.ack)
                .write(&mut data, payload)
                .unwrap();
            self.tx.send(data).unwrap();
            self.seq = self.seq.wrapping_add(payload.len() as u32);
        }

        /// The guest is done writing and closes its half.
        fn close(&mut self) {
            use etherparse::PacketBuilder;
            let mut fin = Vec::new();
            PacketBuilder::ipv4(FLOW_GUEST, FLOW_REMOTE, 64)
                .tcp(40000, 443, self.seq, 64240)
                .ack(self.ack)
                .fin()
                .write(&mut fin, &[])
                .unwrap();
            self.tx.send(fin).unwrap();
        }

        /// Wait for the gateway to reset the flow. Returns the payload it sent before that.
        async fn reset(&mut self) -> Vec<u8> {
            use etherparse::{PacketHeaders, TransportHeader};
            let mut payload = Vec::new();
            loop {
                let packet = self
                    ._replies
                    .recv()
                    .await
                    .expect("the flow was never reset");
                let headers = PacketHeaders::from_ip_slice(reply_ip(&packet)).unwrap();
                payload.extend_from_slice(headers.payload.slice());
                if matches!(headers.transport, Some(TransportHeader::Tcp(tcp)) if tcp.rst) {
                    return payload;
                }
            }
        }
    }

    /// The VM is torn down with the tail of its last upload still in the switch, and the
    /// switch is asked to stop while a slow host is taking it. Every byte still has to land.
    #[tokio::test]
    async fn a_drain_hands_the_host_the_tail_of_a_closed_upload() {
        use std::os::fd::AsRawFd;
        use tokio::time::timeout;

        /// Far more than the host end takes in one turn, so the switch is still holding most
        /// of the upload when the drain starts.
        const TOTAL: usize = 256 << 10;
        /// What an MTU-1500 guest puts in a segment.
        const SEGMENT: usize = 1460;
        /// What the host takes before the switch is asked to stop.
        const FIRST: usize = 4 << 10;

        timeout(Duration::from_secs(30), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            // A small receive buffer keeps enough of the upload in the switch to
            // exercise pending writes during shutdown.
            set_sock_opt(
                listener.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                4 << 10,
            )
            .unwrap();
            let mut flow = GuestFlow::open().await;
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_tcp_redirect(FLOW_REMOTE.into(), listener.local_addr().unwrap());
            let (drain, mut drained) = Drain::new();
            let proxy = tokio::spawn(proxy_tcp(
                flow.stream.take().unwrap(),
                Arc::new(guard),
                drain.clone(),
            ));
            let payload = vec![0x5a; SEGMENT];
            let mut sent = 0;
            while sent < TOTAL {
                let len = SEGMENT.min(TOTAL - sent);
                flow.send(&payload[..len]);
                sent += len;
            }
            // The guest has written everything and closed; its VM is then torn down and the
            // switch signalled, with the upload still crossing it.
            flow.close();
            let (mut host, _) = listener.accept().await.unwrap();
            let mut got = vec![0u8; FIRST];
            host.read_exact(&mut got).await.unwrap();
            drain.start();
            // A reply arrives after draining starts. It must be consumed even though
            // the guest cannot receive it, or closing the host socket resets the upload.
            host.write_all(&[0x42; 32 << 10]).await.unwrap();
            assert!(
                matches!(
                    drained.try_recv(),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty)
                ),
                "the drain is not waiting for a flow that still owes the host"
            );
            // A receiver that takes its time still gets all of it, and the flow ends by
            // itself once it has handed the last byte over.
            let mut chunk = vec![0u8; 8 << 10];
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let read = host.read(&mut chunk).await.unwrap();
                if read == 0 {
                    break;
                }
                got.extend_from_slice(&chunk[..read]);
            }
            assert_eq!(got.len(), TOTAL, "the drained upload arrived short");
            assert!(
                got.iter().all(|&byte| byte == 0x5a),
                "the upload is corrupt"
            );
            host.shutdown().await.unwrap();
            proxy.await.unwrap();
            assert!(
                drained.recv().await.is_none(),
                "the drain is waiting on a flow that has ended"
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_drain_waits_for_a_proxy_that_has_not_connected_yet() {
        use etherparse::{PacketHeaders, TransportHeader};

        tokio::time::timeout(DEADLINE, async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut flow = GuestFlow::open().await;
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_tcp_redirect(FLOW_REMOTE.into(), listener.local_addr().unwrap());
            let (drain, mut drained) = Drain::new();
            // Keep the proxy unpolled until after shutdown starts. The stack can still
            // acknowledge the entire upload before its upstream connection is opened.
            let proxy = proxy_tcp(flow.stream.take().unwrap(), Arc::new(guard), drain.clone());
            flow.send(b"last upload");
            flow.close();
            loop {
                let reply = flow._replies.recv().await.unwrap();
                if let Some(TransportHeader::Tcp(header)) =
                    PacketHeaders::from_ip_slice(reply_ip(&reply))
                        .unwrap()
                        .transport
                    && header.acknowledgment_number == flow.seq.wrapping_add(1)
                {
                    break;
                }
            }
            drain.start();
            assert!(matches!(
                drained.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
            let peer = async {
                let (mut host, _) = listener.accept().await.unwrap();
                let mut got = Vec::new();
                host.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"last upload");
                host.shutdown().await.unwrap();
            };
            tokio::join!(proxy, peer);
            assert!(drained.recv().await.is_none());
        })
        .await
        .unwrap();
    }

    /// A switch that owes nothing goes on the signal: the drain has nobody to wait for, and
    /// takes no flows on from there.
    #[tokio::test]
    async fn a_drain_with_no_flows_completes_at_once() {
        let (drain, mut drained) = Drain::new();
        drain.start();
        assert!(matches!(
            drained.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(
            drain.flow().is_none(),
            "a flow opened after the drain is refused"
        );
    }

    /// A flow past the switch's cap is not proxied: the host never sees its connect, while
    /// the flow within the cap stays up.
    #[tokio::test]
    async fn a_flow_past_the_cap_is_not_proxied() {
        use etherparse::{PacketBuilder, PacketHeaders, TransportHeader};
        tokio::time::timeout(DEADLINE, async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (tx, rx) = unbounded_channel();
            let (reply_tx, mut replies) = unbounded_channel();
            let stack = IpStack::new(ip_stack_config(), ChannelDevice { rx, tx: reply_tx });
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_tcp_redirect(FLOW_REMOTE.into(), listener.local_addr().unwrap());
            let (drain, _drained) = Drain::new();
            tokio::spawn(accept_loop(stack, Arc::new(guard), drain, 1));
            // The guest opens a flow from `port`: SYN, then an ACK of the SYN-ACK if one comes
            // within `wait`.
            let mut open = async |port: u16, wait: Duration| {
                let mut syn = Vec::new();
                PacketBuilder::ipv4(FLOW_GUEST, FLOW_REMOTE, 64)
                    .tcp(port, 443, 1000, 64240)
                    .syn()
                    .write(&mut syn, &[])
                    .unwrap();
                tx.send(syn).unwrap();
                let synack = tokio::time::timeout(wait, async {
                    loop {
                        let reply = replies.recv().await.unwrap();
                        if let Some(TransportHeader::Tcp(tcp)) =
                            PacketHeaders::from_ip_slice(reply_ip(&reply))
                                .unwrap()
                                .transport
                            && tcp.destination_port == port
                            && tcp.syn
                            && tcp.ack
                        {
                            return tcp;
                        }
                    }
                })
                .await;
                if let Ok(synack) = synack {
                    let mut ack = Vec::new();
                    PacketBuilder::ipv4(FLOW_GUEST, FLOW_REMOTE, 64)
                        .tcp(port, 443, 1001, 64240)
                        .ack(synack.sequence_number.wrapping_add(1))
                        .write(&mut ack, &[])
                        .unwrap();
                    tx.send(ack).unwrap();
                }
            };
            // Allow the full test deadline for the first handshake.
            open(40000, DEADLINE).await;
            let (_host, _) = listener.accept().await.unwrap();
            // Past it the SYN may go unanswered: a short wait, then the ACK if any. A host
            // connect arriving after the check below would be missed, never invented.
            open(40001, Duration::from_millis(500)).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(500), listener.accept())
                    .await
                    .is_err(),
                "a flow past the cap reached the host"
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_drain_settles_only_after_guest_bytes_stop_arriving() {
        tokio::time::timeout(DEADLINE, async {
            let (mut guest, mut guest_peer) = tokio::io::duplex(64);
            let (mut host, mut host_peer) = tokio::io::duplex(64);
            let (drain, _drained) = Drain::new();
            drain.start();
            let proxy =
                tokio::spawn(
                    async move { splice(&mut guest, &mut host, 64, 64, Some(&drain)).await },
                );
            for byte in 1..=3 {
                guest_peer.write_all(&[byte]).await.unwrap();
                let mut got = [0];
                host_peer.read_exact(&mut got).await.unwrap();
                assert_eq!(got, [byte]);
                // Each new handoff arrives before the idle interval, but the whole
                // transfer outlasts the first timer. Fully written bytes reset it too.
                tokio::time::advance(DRAIN_SETTLE * 3 / 4).await;
            }
            guest_peer.shutdown().await.unwrap();
            assert_eq!(host_peer.read(&mut [0]).await.unwrap(), 0);
            host_peer.shutdown().await.unwrap();
            proxy.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    /// A flow whose guest has closed its side stays open while the server keeps sending, and ends
    /// once the server has been silent for [`TCP_IDLE_TIMEOUT`].
    #[tokio::test(start_paused = true)]
    async fn a_half_closed_flow_ends_when_the_server_goes_silent() {
        let (mut guest, mut guest_peer) = tokio::io::duplex(64);
        let (mut host, mut host_peer) = tokio::io::duplex(64);
        let proxy = tokio::spawn(async move { splice(&mut guest, &mut host, 64, 64, None).await });
        guest_peer.shutdown().await.unwrap();
        assert_eq!(host_peer.read(&mut [0]).await.unwrap(), 0);
        for byte in 1..=3 {
            tokio::time::sleep(TCP_IDLE_TIMEOUT * 3 / 4).await;
            host_peer.write_all(&[byte]).await.unwrap();
            let mut got = [0];
            guest_peer.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [byte]);
        }
        let silent_since = tokio::time::Instant::now();
        let err = proxy.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(silent_since.elapsed() >= TCP_IDLE_TIMEOUT);
    }

    /// The guest has closed its side and acknowledged the start of a reply when the server resets
    /// its connection. The guest must see a reset, not the end of a complete reply.
    #[tokio::test]
    async fn a_reply_cut_short_resets_a_half_closed_flow() {
        use etherparse::PacketHeaders;

        tokio::time::timeout(DEADLINE, async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut flow = GuestFlow::open().await;
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_tcp_redirect(FLOW_REMOTE.into(), listener.local_addr().unwrap());
            let (drain, _drained) = Drain::new();
            let proxy = tokio::spawn(proxy_tcp(
                flow.stream.take().unwrap(),
                Arc::new(guard),
                drain,
            ));
            let (mut host, _) = listener.accept().await.unwrap();
            flow.send(b"request");
            flow.close();
            let mut request = Vec::new();
            host.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request");

            host.write_all(b"half a reply").await.unwrap();
            let mut reply = Vec::new();
            while reply.len() < b"half a reply".len() {
                let packet = flow._replies.recv().await.unwrap();
                let headers = PacketHeaders::from_ip_slice(reply_ip(&packet)).unwrap();
                reply.extend_from_slice(headers.payload.slice());
            }
            assert_eq!(reply, b"half a reply");
            // The guest acknowledges the reply. It repeats its FIN, so that the stack answers once it
            // has processed the acknowledgment.
            flow.ack = flow.ack.wrapping_add(reply.len() as u32);
            flow.close();
            loop {
                let packet = flow._replies.recv().await.unwrap();
                let headers = PacketHeaders::from_ip_slice(reply_ip(&packet)).unwrap();
                let Some(etherparse::TransportHeader::Tcp(tcp)) = headers.transport else {
                    panic!("expected a TCP packet");
                };
                assert!(!tcp.fin && !tcp.rst);
                // Skip a retransmission of the reply.
                if headers.payload.slice().is_empty() {
                    break;
                }
            }

            // A zero linger time makes the close send a reset.
            host.set_zero_linger().unwrap();
            drop(host);
            assert!(flow.reset().await.is_empty());
            proxy.await.unwrap();
        })
        .await
        .unwrap();
    }

    /// A guest whose stack holds back the end of the stream until `release` completes.
    struct SlowShutdown {
        inner: tokio::io::DuplexStream,
        release: Pin<Box<dyn Future<Output = ()> + Send>>,
        released: bool,
    }

    impl AsyncRead for SlowShutdown {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskCtx<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SlowShutdown {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskCtx<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskCtx<'_>,
        ) -> Poll<std::io::Result<()>> {
            if !self.released {
                std::task::ready!(self.release.as_mut().poll(cx));
                self.released = true;
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// The server ends its reply, then stops accepting the upload. The guest must still get the
    /// whole reply, whether the switch holds the last bytes or only waits for the guest's stack to
    /// end the stream.
    #[tokio::test(start_paused = true)]
    async fn a_failed_upload_does_not_cut_a_complete_reply() {
        const WAIT: Duration = Duration::from_secs(60);
        for guest_buffer in [2, 64] {
            let (inner, mut guest_peer) = tokio::io::duplex(guest_buffer);
            let mut guest = SlowShutdown {
                inner,
                release: Box::pin(tokio::time::sleep(WAIT)),
                released: false,
            };
            let (mut host, mut host_peer) = tokio::io::duplex(64);
            let proxy =
                tokio::spawn(async move { splice(&mut guest, &mut host, 64, 64, None).await });
            host_peer.write_all(b"reply").await.unwrap();
            drop(host_peer);
            // The paused clock advances once the switch has read the end of the reply.
            tokio::time::sleep(WAIT / 4).await;
            guest_peer.write_all(b"up").await.unwrap();
            tokio::time::sleep(WAIT / 4).await;
            assert!(!proxy.is_finished());
            let mut reply = Vec::new();
            guest_peer.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
            proxy.await.unwrap().unwrap();
        }
    }

    /// The upload has failed and the guest never takes the end of the reply. The flow must not stay
    /// open forever.
    #[tokio::test(start_paused = true)]
    async fn a_failed_upload_ends_a_flow_whose_reply_is_not_taken() {
        for guest_buffer in [2, 64] {
            let (inner, mut guest_peer) = tokio::io::duplex(guest_buffer);
            let mut guest = SlowShutdown {
                inner,
                release: Box::pin(std::future::pending()),
                released: false,
            };
            let (mut host, mut host_peer) = tokio::io::duplex(64);
            let proxy =
                tokio::spawn(async move { splice(&mut guest, &mut host, 64, 64, None).await });
            host_peer.write_all(b"reply").await.unwrap();
            drop(host_peer);
            tokio::time::sleep(Duration::from_secs(1)).await;
            let failed_at = tokio::time::Instant::now();
            guest_peer.write_all(b"up").await.unwrap();
            let err = tokio::time::timeout(TCP_IDLE_TIMEOUT * 2, proxy)
                .await
                .expect("the flow is still open")
                .unwrap()
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            assert!(failed_at.elapsed() >= TCP_IDLE_TIMEOUT);
        }
    }

    /// A registry that answers one request with the body `registry`, for a proxy lending the
    /// Basic pair `robot:s3cret`: the listener, and the proxy's configuration.
    async fn registry_behind_a_proxy() -> (tokio::net::TcpListener, crate::regproxy::ProxyCfg) {
        let _ = vk_tls::install_default();
        let registry = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}", registry.local_addr().unwrap());
        let creds = crate::oci::Creds {
            username: Some("robot".to_string()),
            password: Some("s3cret".to_string()),
            ..crate::oci::Creds::anonymous()
        };
        let cfg = crate::regproxy::ProxyCfg::from_parts(&upstream, creds).unwrap();
        (registry, cfg)
    }

    /// A guest's flow to the sentinel reaches the registry proxy over the proxy's own socket:
    /// the registry gets the request with a credential, and the guest gets its answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_flow_to_the_sentinel_reaches_the_registry_proxy() {
        use etherparse::PacketHeaders;

        tokio::time::timeout(Duration::from_secs(30), async {
            let (registry, cfg) = registry_behind_a_proxy().await;
            let seen = tokio::spawn(async move {
                let (mut conn, _) = registry.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(conn.read_u8().await.unwrap());
                }
                conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nregistry")
                    .await
                    .unwrap();
                String::from_utf8(head).unwrap()
            });
            let socket = crate::regproxy::spawn(cfg).await.unwrap();

            let mut flow = GuestFlow::open().await;
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_registry_proxy(Some((FLOW_REMOTE.into(), socket)));
            let (drain, _drained) = Drain::new();
            let proxy = tokio::spawn(proxy_tcp(
                flow.stream.take().unwrap(),
                Arc::new(guard),
                drain,
            ));
            flow.send(b"GET /v2/ HTTP/1.1\r\nHost: registry.vk\r\n\r\n");
            let mut reply = Vec::new();
            // However the proxy frames the body.
            while !reply.windows(8).any(|w| w == b"registry") {
                let packet = flow._replies.recv().await.unwrap();
                let headers = PacketHeaders::from_ip_slice(reply_ip(&packet)).unwrap();
                reply.extend_from_slice(headers.payload.slice());
            }
            assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
            let head = seen.await.unwrap().to_ascii_lowercase();
            assert!(head.starts_with("get /v2/ "), "{head}");
            assert!(head.contains("authorization: basic "), "{head}");
            proxy.abort();
        })
        .await
        .unwrap();
    }

    /// A sentinel whose proxy is gone, or was never there, resets the guest's flow rather
    /// than leaving it open.
    #[tokio::test]
    async fn a_flow_to_a_sentinel_without_a_proxy_is_reset() {
        tokio::time::timeout(DEADLINE, async {
            let mut flow = GuestFlow::open().await;
            let socket = ProxySocket::random().unwrap();
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_registry_proxy(Some((FLOW_REMOTE.into(), socket)));
            let (drain, _drained) = Drain::new();
            proxy_tcp(flow.stream.take().unwrap(), Arc::new(guard), drain).await;
            assert!(flow.reset().await.is_empty());
        })
        .await
        .unwrap();
    }

    /// The switch checks who listens on the proxy's socket: a listener that does not run as
    /// the uid the switch expects is handed nothing of the guest's flow, which is reset.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_flow_to_a_proxy_of_another_user_is_reset() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (registry, cfg) = registry_behind_a_proxy().await;
            let socket = crate::regproxy::spawn(cfg).await.unwrap();

            let mut flow = GuestFlow::open().await;
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_registry_proxy(Some((FLOW_REMOTE.into(), socket)))
                .with_proxy_uid(crate::regproxy::euid().wrapping_add(1));
            let (drain, _drained) = Drain::new();
            flow.send(b"GET /v2/ HTTP/1.1\r\nHost: registry.vk\r\n\r\n");
            proxy_tcp(flow.stream.take().unwrap(), Arc::new(guard), drain).await;
            assert!(flow.reset().await.is_empty());
            // The proxy, which would have served this user, was sent no request to forward.
            let forwarded = tokio::time::timeout(Duration::from_millis(300), registry.accept());
            assert!(forwarded.await.is_err());
        })
        .await
        .unwrap();
    }

    /// An idle connection sends EOF after settling instead of waiting for the guest to
    /// close. A cooperating host lets the drain finish. This test checks completion.
    /// [`an_idle_draining_flow_sends_eof_once_settled`] checks the timing on a paused clock.
    #[tokio::test]
    async fn a_drain_does_not_wait_for_an_idle_flow() {
        tokio::time::timeout(DEADLINE, async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut flow = GuestFlow::open().await;
            let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_tcp_redirect(FLOW_REMOTE.into(), listener.local_addr().unwrap());
            let (drain, _drained) = Drain::new();
            let proxy = tokio::spawn(proxy_tcp(
                flow.stream.take().unwrap(),
                Arc::new(guard),
                drain.clone(),
            ));
            let (mut host, _) = listener.accept().await.unwrap();
            // An idle peer closes its response stream once the proxy sends EOF.
            let peer = tokio::spawn(async move {
                assert_eq!(host.read(&mut [0; 1]).await.unwrap(), 0);
                host.shutdown().await.unwrap();
            });
            drain.start();
            proxy.await.unwrap();
            peer.await.unwrap();
        })
        .await
        .expect("an idle flow held the drain");
    }

    /// With no guest traffic, the host sees EOF after at least one [`DRAIN_SETTLE`]
    /// and before two, well within [`DRAIN_DEADLINE`].
    #[tokio::test(start_paused = true)]
    async fn an_idle_draining_flow_sends_eof_once_settled() {
        const { assert!(DRAIN_SETTLE.as_millis() * 5 < DRAIN_DEADLINE.as_millis()) };
        let (mut guest, _guest_peer) = tokio::io::duplex(64);
        let (mut host, mut host_peer) = tokio::io::duplex(64);
        let (drain, _drained) = Drain::new();
        drain.start();
        let start = tokio::time::Instant::now();
        let proxy =
            tokio::spawn(async move { splice(&mut guest, &mut host, 64, 64, Some(&drain)).await });
        assert_eq!(host_peer.read(&mut [0]).await.unwrap(), 0);
        let settled = start.elapsed();
        assert!(
            settled >= DRAIN_SETTLE && settled < DRAIN_SETTLE * 2,
            "EOF after {settled:?}"
        );
        host_peer.shutdown().await.unwrap();
        proxy.await.unwrap().unwrap();
    }

    #[test]
    fn tcp_syn_reject_builds_rst() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let denied = Ipv4Addr::new(10, 10, 140, 49);
        let client_mac: Mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
        let seq = 0x1234_5678u32;

        // A guest SYN opening 192.168.231.2:44444 -> 10.10.140.49:443.
        let mut syn_ip = Vec::new();
        etherparse::PacketBuilder::ipv4(guest.octets(), denied.octets(), 64)
            .tcp(44444, 443, seq, 64240)
            .syn()
            .write(&mut syn_ip, &[])
            .unwrap();

        // It parses as a pure SYN with the expected 5-tuple + seq.
        let parsed = parse_tcp_syn(&syn_ip).expect("pure SYN parses");
        assert_eq!(parsed.src, SocketAddrV4::new(guest, 44444));
        assert_eq!(parsed.dst, SocketAddrV4::new(denied, 443));
        assert_eq!(parsed.seq, seq);

        // The refusal frame: eth GW_MAC -> client_mac, carrying a RST+ACK from the
        // denied host:port back to the guest, seq=0, ack=SYN.seq+1.
        let frame = tcp_rst_frame(&parsed, client_mac).expect("rst frame built");
        assert_eq!(&frame[0..6], &client_mac); // eth dst = guest
        assert_eq!(&frame[6..12], &GW_MAC); // eth src = gateway
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETHERTYPE_IPV4);

        let v4 = etherparse::Ipv4Slice::from_slice(&frame[14..]).unwrap();
        assert_eq!(v4.header().source_addr(), denied);
        assert_eq!(v4.header().destination_addr(), guest);
        let tcp = etherparse::TcpHeaderSlice::from_slice(v4.payload().payload).unwrap();
        assert_eq!(tcp.source_port(), 443);
        assert_eq!(tcp.destination_port(), 44444);
        assert!(tcp.rst(), "RST flag set");
        assert!(tcp.ack(), "ACK flag set");
        assert_eq!(tcp.sequence_number(), 0);
        assert_eq!(tcp.acknowledgment_number(), seq.wrapping_add(1));
    }

    #[test]
    fn tcp_syn_parse_ignores_non_opening_segments() {
        let a = Ipv4Addr::new(192, 168, 231, 2);
        let b = Ipv4Addr::new(10, 10, 140, 49);

        // The policy applies to every segment with SYN set, whatever ipstack does with it.
        let mut synack = Vec::new();
        etherparse::PacketBuilder::ipv4(a.octets(), b.octets(), 64)
            .tcp(44444, 443, 1, 64240)
            .syn()
            .ack(99)
            .write(&mut synack, &[])
            .unwrap();
        assert!(
            parse_tcp_syn(&synack).is_some(),
            "the policy must see a SYN-ACK"
        );

        // A plain ACK (mid-flow segment) is ignored.
        let mut ack = Vec::new();
        etherparse::PacketBuilder::ipv4(a.octets(), b.octets(), 64)
            .tcp(44444, 443, 2, 64240)
            .ack(100)
            .write(&mut ack, &[])
            .unwrap();
        assert!(
            parse_tcp_syn(&ack).is_none(),
            "mid-flow ACK is not rejected"
        );

        // A non-TCP (UDP) packet is ignored.
        let mut udp = Vec::new();
        etherparse::PacketBuilder::ipv4(a.octets(), b.octets(), 64)
            .udp(1000, 2000)
            .write(&mut udp, &[1, 2, 3])
            .unwrap();
        assert!(parse_tcp_syn(&udp).is_none(), "UDP is not a TCP SYN");
    }

    #[test]
    fn parse_tcp_syn_honors_ip_options() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let denied = Ipv4Addr::new(10, 10, 140, 49);

        // A pure SYN, then splice 4 bytes of IPv4 options (NOPs) after the fixed
        // 20-byte header: IHL 5 -> 6 and total length += 4. parse_tcp_syn must
        // locate the TCP header via IHL, not a hardcoded 20-byte offset.
        let mut ip = Vec::new();
        etherparse::PacketBuilder::ipv4(guest.octets(), denied.octets(), 64)
            .tcp(44444, 443, 7, 64240)
            .syn()
            .write(&mut ip, &[])
            .unwrap();
        ip[0] = 0x46; // version 4, IHL 6 (24-byte header)
        let total = u16::from_be_bytes([ip[2], ip[3]]) + 4;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.splice(20..20, [0x01, 0x01, 0x01, 0x01]); // 4 NOP option bytes

        let parsed = parse_tcp_syn(&ip).expect("SYN with IP options parses");
        assert_eq!(parsed.src, SocketAddrV4::new(guest, 44444));
        assert_eq!(parsed.dst, SocketAddrV4::new(denied, 443));
        assert_eq!(parsed.seq, 7);
    }

    /// A bare IPv4 TCP SYN from `src`:44444 to `dst`:443.
    fn syn_to(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut ip = Vec::new();
        etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
            .tcp(44444, 443, 1, 64240)
            .syn()
            .write(&mut ip, &[])
            .unwrap();
        ip
    }

    #[test]
    fn reject_denied_syn_honors_policy() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let client_mac: Mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
        let sentinel = Ipv4Addr::new(10, 0, 0, 254);

        // Allow 10.20.0.0/16; redirect a sentinel flow to the registry proxy.
        let guard = EgressGuard::new(Egress::new(&["10.20.0.0/16".into()], &[]).unwrap(), gw)
            .with_registry_proxy(Some((sentinel, PROXY_SOCKET.parse().unwrap())));

        // A denied dst is refused with a RST frame.
        assert!(
            guard
                .reject_denied_syn(&syn_to(guest, Ipv4Addr::new(203, 0, 113, 5)), client_mac)
                .is_some(),
            "denied dst is refused with a RST"
        );
        // An allowed dst returns None, so the SYN egresses normally.
        assert!(
            guard
                .reject_denied_syn(&syn_to(guest, Ipv4Addr::new(10, 20, 30, 40)), client_mac)
                .is_none(),
            "allowed dst egresses"
        );
        // The registry-proxy sentinel is exempt from the allowlist.
        assert!(
            guard
                .reject_denied_syn(&syn_to(guest, sentinel), client_mac)
                .is_none(),
            "sentinel is exempt"
        );
    }

    /// A resolver's TCP retry to the gateway resolver, which serves UDP only, is refused
    /// under an allowlist, dry-run included, and recorded as no egress denial.
    #[test]
    fn a_syn_to_the_gateway_resolver_is_refused_unrecorded() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let client_mac: Mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
        let dir = std::env::temp_dir().join(format!("vk-gw-tcp53-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let denied = dir.join("egress-denied.log");
        let mut syn = Vec::new();
        etherparse::PacketBuilder::ipv4(guest.octets(), gw.octets(), 64)
            .tcp(44444, DNS_PORT, 1, 64240)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        for dry_run in [false, true] {
            let guard = EgressGuard::new(Egress::restricted(&[], &[]).unwrap(), gw)
                .with_denied_log(Some(denied.clone()))
                .with_dry_run(dry_run);
            assert!(guard.reject_denied_syn(&syn, client_mac).is_some());
        }
        assert!(crate::egress_report::read_since(&denied, 0).0.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dry_run_records_a_denied_syn_but_carries_it() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let client_mac: Mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
        let dir = std::env::temp_dir().join(format!("vk-dryrun-syn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let denied = dir.join("egress-denied.log");

        // Restricted to 10.20.0.0/16, but dry-run: the verdict still computes, nothing blocks.
        let guard = EgressGuard::new(Egress::new(&["10.20.0.0/16".into()], &[]).unwrap(), gw)
            .with_denied_log(Some(denied.clone()))
            .with_dry_run(true);

        // A dst the allowlist denies is carried (no RST) — but recorded as a would-be denial.
        let denied_dst = Ipv4Addr::new(93, 184, 216, 34);
        assert!(
            guard
                .reject_denied_syn(&syn_to(guest, denied_dst), client_mac)
                .is_none(),
            "dry-run carries a denied SYN instead of RSTing it"
        );
        let (recorded, _) = crate::egress_report::read_since(&denied, 0);
        assert_eq!(
            recorded,
            vec![crate::egress_report::Denial {
                proto: crate::egress_report::Proto::Tcp,
                target: format!("{denied_dst}:443"),
                count: 1,
            }],
            "the would-be denial is recorded even in dry-run"
        );

        // An unroutable dst is not a policy call: it still gets a RST, dry-run or not. It is
        // also policy-denied, but refused rather than carried, so not a would-be denial.
        assert!(
            guard
                .reject_denied_syn(&syn_to(guest, Ipv4Addr::new(203, 0, 113, 5)), client_mac)
                .is_some(),
            "an unroutable dst is RST even in dry-run"
        );
        let (recorded, _) = crate::egress_report::read_since(&denied, 0);
        assert_eq!(
            recorded.len(),
            1,
            "the RST'd unroutable dst is not recorded: {recorded:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A switch with two VMs (port 0, `192.168.231.2`; port 1, `192.168.231.3`), followed by
    /// receivers for frames sent to port 0 and packets sent to ipstack.
    fn two_vm_switch(
        policy: Egress,
    ) -> (
        Switch,
        UnboundedReceiver<Vec<u8>>,
        UnboundedReceiver<Vec<u8>>,
    ) {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let (egress_tx, egress_rx) = unbounded_channel();
        let (port_tx, port_rx) = unbounded_channel();
        let sw = Switch {
            cfg: Cfg {
                gateway: gw,
                prefix: 24,
            },
            inner: Mutex::new(Inner {
                next_idx: FIRST_LEASE,
                ip_vm: [
                    (Ipv4Addr::new(192, 168, 231, 2), 1),
                    (Ipv4Addr::new(192, 168, 231, 3), 2),
                ]
                .into_iter()
                .collect(),
                mac_nic: nic_macs(
                    [
                        (Ipv4Addr::new(192, 168, 231, 2), 1),
                        (Ipv4Addr::new(192, 168, 231, 3), 2),
                    ]
                    .into_iter(),
                ),
                port_vm: [(0, 1), (1, 2)].into_iter().collect(),
                ports: [(0, port_tx)].into_iter().collect(),
                ..Inner::default()
            }),
            egress_tx,
            next_port: AtomicU32::new(1),
            hosts: Arc::new(HashMap::new()),
            upstreams: Vec::new().into(),
            egress: Arc::new(EgressGuard::new(policy, gw)),
            dns_slots: Arc::new(tokio::sync::Semaphore::new(MAX_DNS_IN_FLIGHT)),
        };
        (sw, port_rx, egress_rx)
    }

    /// `ip` in an ethernet frame to the gateway, typed `ethertype`.
    fn to_gw(ip: &[u8], ethertype: u16) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + ip.len());
        frame.extend_from_slice(&GW_MAC);
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(ip);
        frame
    }

    /// A gateway DNS query past the in-flight cap is dropped, as a lossy network would; one
    /// within it is answered.
    #[tokio::test]
    async fn dns_past_the_in_flight_cap_is_dropped() {
        // A query within the cap is answered whenever its task runs; one past it is dropped
        // in `handle_frame` itself, so a short wait can only miss an answer, never invent one.
        let ask = |slots: usize, wait: Duration| async move {
            let (mut sw, mut rx, _egress) = two_vm_switch(Egress::new(&[], &[]).unwrap());
            sw.hosts = Arc::new([("db".to_string(), Ipv4Addr::new(192, 168, 231, 9))].into());
            sw.dns_slots = Arc::new(tokio::sync::Semaphore::new(slots));
            let mut ip = Vec::new();
            etherparse::PacketBuilder::ipv4([192, 168, 231, 2], [192, 168, 231, 1], 64)
                .udp(5353, DNS_PORT)
                .write(&mut ip, &dns_question(7, "db", 1))
                .unwrap();
            sw.handle_frame(0, &to_gw(&ip, ETHERTYPE_IPV4));
            tokio::time::timeout(wait, rx.recv()).await.ok().flatten()
        };
        assert!(
            ask(1, DEADLINE).await.is_some(),
            "a query within the cap is answered"
        );
        assert!(
            ask(0, Duration::from_millis(500)).await.is_none(),
            "a query past the cap is dropped"
        );
    }

    /// A VM cannot speak at layer 2 as its sibling: not from the sibling's MAC, and not in an
    /// ARP claiming the sibling's address. Its own, or a MAC no NIC has, is left alone.
    #[test]
    fn a_vm_cannot_take_a_siblings_mac_or_address() {
        let (sw, _port0, _egress) = two_vm_switch(Egress::new(&[], &[]).unwrap());
        let mac = |ip: [u8; 4]| parse_mac(&vk_core::net::mac_for_ip(ip.into())).unwrap();
        let (mine, sibling) = (mac([192, 168, 231, 2]), mac([192, 168, 231, 3]));
        let frame = |src: Mac, ethertype: u16, payload: &[u8]| {
            let mut f = vec![0xff; 6];
            f.extend_from_slice(&src);
            f.extend_from_slice(&ethertype.to_be_bytes());
            f.extend_from_slice(payload);
            f
        };
        let arp = |sha: Mac, spa: [u8; 4]| {
            let mut a = vec![0, 1, 0x08, 0x00, 6, 4, 0, 2];
            a.extend_from_slice(&sha);
            a.extend_from_slice(&spa);
            a.extend_from_slice(&[0; 6]);
            a.extend_from_slice(&[192, 168, 231, 1]);
            a
        };
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let inner = sw.inner.lock().unwrap();
        // Its own MAC and address, or a MAC no NIC has (a bridged container): fine.
        assert!(!inner.claims_another_vm(
            0,
            &frame(mine, ETHERTYPE_ARP, &arp(mine, [192, 168, 231, 2])),
            ETHERTYPE_ARP,
            gw
        ));
        let container = [0x02, 0x42, 0xac, 0x11, 0x00, 0x02];
        assert!(!inner.claims_another_vm(
            0,
            &frame(container, ETHERTYPE_IPV4, &[]),
            ETHERTYPE_IPV4,
            gw
        ));
        // The sibling's MAC as the source, or the sibling's address or MAC in an ARP: refused.
        assert!(inner.claims_another_vm(
            0,
            &frame(sibling, ETHERTYPE_IPV4, &[]),
            ETHERTYPE_IPV4,
            gw
        ));
        assert!(inner.claims_another_vm(
            0,
            &frame(mine, ETHERTYPE_ARP, &arp(mine, [192, 168, 231, 3])),
            ETHERTYPE_ARP,
            gw
        ));
        assert!(inner.claims_another_vm(
            0,
            &frame(mine, ETHERTYPE_ARP, &arp(sibling, [192, 168, 231, 2])),
            ETHERTYPE_ARP,
            gw
        ));
        // Nor as the gateway: not its address in an ARP, not its MAC.
        assert!(inner.claims_another_vm(
            0,
            &frame(mine, ETHERTYPE_ARP, &arp(mine, [192, 168, 231, 1])),
            ETHERTYPE_ARP,
            gw
        ));
        assert!(inner.claims_another_vm(
            0,
            &frame(GW_MAC, ETHERTYPE_IPV4, &[]),
            ETHERTYPE_IPV4,
            gw
        ));
        // And the sibling itself is not refused its own.
        assert!(!inner.claims_another_vm(
            1,
            &frame(sibling, ETHERTYPE_IPV4, &[]),
            ETHERTYPE_IPV4,
            gw
        ));
    }

    /// The switch drops ARP claiming the gateway and floods ARP for the VM's own address
    /// to its sibling.
    #[test]
    fn a_spoofed_arp_never_reaches_a_sibling() {
        let (sw, _port0, _egress) = two_vm_switch(Egress::new(&[], &[]).unwrap());
        let (tx1, mut rx1) = unbounded_channel();
        sw.inner.lock().unwrap().ports.insert(1, tx1);
        let mine = parse_mac(&vk_core::net::mac_for_ip(Ipv4Addr::new(192, 168, 231, 2))).unwrap();
        let arp_from = |spa: [u8; 4]| {
            let mut f = vec![0xff; 6];
            f.extend_from_slice(&mine);
            f.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
            f.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 2]);
            f.extend_from_slice(&mine);
            f.extend_from_slice(&spa);
            f.extend_from_slice(&[0; 6]);
            f.extend_from_slice(&[192, 168, 231, 3]);
            f
        };
        sw.handle_frame(0, &arp_from([192, 168, 231, 1]));
        assert!(
            rx1.try_recv().is_err(),
            "an ARP claiming the gateway was flooded"
        );
        sw.handle_frame(0, &arp_from([192, 168, 231, 2]));
        assert!(
            rx1.try_recv().is_ok(),
            "an ARP for the VM's own address is flooded"
        );
    }

    /// Connects ports 1 (the sibling, `192.168.231.3`) and 2 (a third VM, no address) to
    /// [`two_vm_switch`], returning their receivers.
    fn with_sibling_and_observer(
        sw: &Switch,
    ) -> (UnboundedReceiver<Vec<u8>>, UnboundedReceiver<Vec<u8>>) {
        let (tx1, rx1) = unbounded_channel();
        let (tx2, rx2) = unbounded_channel();
        let mut inner = sw.inner.lock().unwrap();
        inner.ports.insert(1, tx1);
        inner.ports.insert(2, tx2);
        inner.port_vm.insert(2, 3);
        (rx1, rx2)
    }

    /// An empty ethernet frame from `src` to `dst`, of an ethertype the gateway ignores.
    fn l2_frame(dst: Mac, src: Mac) -> Vec<u8> {
        let mut f = Vec::with_capacity(14);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&0x88b5u16.to_be_bytes());
        f
    }

    /// A frame to a sibling NIC whose MAC is not learned yet goes only to that NIC's port, and
    /// nowhere while it is not connected: never flooded to a VM that could pose as it.
    #[test]
    fn a_frame_to_an_unlearned_sibling_is_not_flooded() {
        let (sw, _port0, _egress) = two_vm_switch(Egress::new(&[], &[]).unwrap());
        let (mut rx1, mut rx2) = with_sibling_and_observer(&sw);
        let mac = |ip: [u8; 4]| parse_mac(&vk_core::net::mac_for_ip(ip.into())).unwrap();
        let (mine, sibling) = (mac([192, 168, 231, 2]), mac([192, 168, 231, 3]));

        sw.handle_frame(0, &l2_frame(sibling, mine));
        assert!(rx1.try_recv().is_err() && rx2.try_recv().is_err());

        sw.inner
            .lock()
            .unwrap()
            .ip_port
            .insert(Ipv4Addr::new(192, 168, 231, 3), 1);
        sw.handle_frame(0, &l2_frame(sibling, mine));
        assert!(rx1.try_recv().is_ok(), "the sibling's port gets it");
        assert!(rx2.try_recv().is_err(), "flooded to another VM");

        // A MAC no NIC has is still flooded.
        let container = [0x02, 0x42, 0xac, 0x11, 0x00, 0x02];
        sw.handle_frame(0, &l2_frame(container, mine));
        assert!(rx1.try_recv().is_ok() && rx2.try_recv().is_ok());
    }

    /// A frame sourced from a sibling's MAC does not move that MAC to the sender's port: the
    /// sibling's traffic keeps going to the sibling.
    #[test]
    fn a_spoofed_source_mac_is_not_learned() {
        let (sw, mut port0, _egress) = two_vm_switch(Egress::new(&[], &[]).unwrap());
        let (mut rx1, mut rx2) = with_sibling_and_observer(&sw);
        let mac = |ip: [u8; 4]| parse_mac(&vk_core::net::mac_for_ip(ip.into())).unwrap();
        let sibling = mac([192, 168, 231, 3]);
        let observer = [0x02, 0x42, 0xac, 0x11, 0x00, 0x03];

        // The sibling speaks, so its MAC is learned on port 1.
        sw.handle_frame(1, &l2_frame(BCAST_MAC, sibling));
        assert!(port0.try_recv().is_ok() && rx2.try_recv().is_ok());
        // Port 0 sends as the sibling: dropped, not flooded.
        sw.handle_frame(0, &l2_frame(BCAST_MAC, sibling));
        assert!(rx1.try_recv().is_err() && rx2.try_recv().is_err());
        // Traffic to the sibling still goes to port 1 only.
        sw.handle_frame(2, &l2_frame(sibling, observer));
        assert!(rx1.try_recv().is_ok(), "the sibling's frame went astray");
        assert!(
            port0.try_recv().is_err(),
            "the impersonator got the sibling's frame"
        );
    }

    /// Only a frame whose source the switch could check gets past it: not an IPv6 packet
    /// typed as IPv4, and from 0.0.0.0 nothing but DHCP.
    #[test]
    fn egress_takes_only_a_checked_ipv4_source() {
        let (sw, mut port, mut egress) = two_vm_switch(Egress::new(&[], &[]).unwrap());
        let udp = |src: [u8; 4], dst: [u8; 4], dport: u16, payload: &[u8]| {
            let mut ip = Vec::new();
            etherparse::PacketBuilder::ipv4(src, dst, 64)
                .udp(4000, dport)
                .write(&mut ip, payload)
                .unwrap();
            ip
        };
        // The guest's own address: carried.
        let own = udp([192, 168, 231, 2], [1, 1, 1, 1], 9, b"x");
        sw.handle_frame(0, &to_gw(&own, ETHERTYPE_IPV4));
        assert!(
            egress.try_recv().is_ok(),
            "the guest's own datagram is carried"
        );

        // An IPv6 packet in an IPv4-typed frame: dropped.
        let mut v6 = Vec::new();
        let dst6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        etherparse::PacketBuilder::ipv6([0xfe; 16], dst6.octets(), 64)
            .udp(4000, 9)
            .write(&mut v6, b"x")
            .unwrap();
        sw.handle_frame(0, &to_gw(&v6, ETHERTYPE_IPV4));
        assert!(
            egress.try_recv().is_err(),
            "IPv6 dressed as IPv4 is dropped"
        );

        // 0.0.0.0 that is not DHCP, off-subnet or a DNS query to the gateway: dropped.
        let stray = udp([0, 0, 0, 0], [1, 1, 1, 1], 9, b"x");
        sw.handle_frame(0, &to_gw(&stray, ETHERTYPE_IPV4));
        let dns = udp([0, 0, 0, 0], [192, 168, 231, 1], 53, &[0; 12]);
        sw.handle_frame(0, &to_gw(&dns, ETHERTYPE_IPV4));
        assert!(
            egress.try_recv().is_err() && port.try_recv().is_err(),
            "a non-DHCP datagram from 0.0.0.0 is dropped"
        );

        // A DHCP DISCOVER from 0.0.0.0: answered.
        let mut discover = vec![0u8; 240];
        discover[0] = 1; // BOOTREQUEST
        discover[236..240].copy_from_slice(&[99, 130, 83, 99]);
        discover.extend_from_slice(&[53, 1, 1, 255]);
        let mut ip = Vec::new();
        etherparse::PacketBuilder::ipv4([0, 0, 0, 0], [255, 255, 255, 255], 64)
            .udp(68, DHCP_SERVER_PORT)
            .write(&mut ip, &discover)
            .unwrap();
        sw.handle_frame(0, &to_gw(&ip, ETHERTYPE_IPV4));
        assert!(port.try_recv().is_ok(), "a DHCP DISCOVER is answered");
    }

    #[test]
    fn verdict_softens_a_denial_only_in_dry_run() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Some(Ipv4Addr::new(192, 168, 231, 2));
        let allowed: SocketAddr = "10.20.30.40:443".parse().unwrap();
        let denied: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let policy = || Egress::new(&["10.20.0.0/16".into()], &[]).unwrap();

        let enforcing = EgressGuard::new(policy(), gw);
        assert_eq!(enforcing.verdict(guest, allowed), Verdict::Allow);
        assert_eq!(enforcing.verdict(guest, denied), Verdict::Deny);
        assert_eq!(enforcing.verdict(None, allowed), Verdict::Deny);

        let dry = EgressGuard::new(policy(), gw).with_dry_run(true);
        assert_eq!(dry.verdict(guest, allowed), Verdict::Allow);
        assert_eq!(dry.verdict(guest, denied), Verdict::WouldDeny);
        assert_eq!(dry.verdict(None, allowed), Verdict::Deny);

        // Unrestricted: nothing to soften.
        let open = EgressGuard::new(Egress::AllowAll, gw).with_dry_run(true);
        assert_eq!(open.verdict(guest, denied), Verdict::Allow);
    }

    /// Past its record limit a channel takes no more records: what would have gone in is
    /// counted, by outcome, and the counts are written out instead.
    #[test]
    fn a_record_limit_bounds_the_channels() {
        use crate::egress_report::Proto;
        let dir = std::env::temp_dir().join(format!("vk-egress-limit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (denied, audit) = (dir.join("denied.log"), dir.join("audit.log"));
        let guest = Ipv4Addr::new(10, 0, 0, 2);
        let g = EgressGuard::new(
            Egress::restricted(&[], &[]).unwrap(),
            Ipv4Addr::new(10, 0, 0, 1),
        )
        .with_denied_log(Some(denied.clone()))
        .with_audit_log(Some(audit.clone()))
        .with_record_limit(Some(1));
        g.deny_dns(guest, "a.example", false, String::new);
        g.deny_dns(guest, "b.example", false, String::new);
        g.deny_dns(guest, "a.example", false, String::new);
        assert!(!g.admit_flow(Proto::Tcp, Some(guest), "10.9.9.9:443".parse().unwrap()));
        g.record_contact(guest, "c.example");
        g.record_contact(guest, "d.example");
        g.flush_dns_denials();
        let lines = |p: &Path| -> Vec<String> {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .map(|l| {
                    l.split("\tlayer=")
                        .next()
                        .unwrap()
                        .split("\tt=")
                        .next()
                        .unwrap()
                        .to_string()
                })
                .collect()
        };
        assert_eq!(lines(&denied), ["dns\ta.example\t1", "omitted\tblocked\t3"]);
        assert_eq!(lines(&audit), ["name\tc.example", "omitted\tobserved\t1"]);
        // Nothing more dropped, nothing more written.
        g.flush_dns_denials();
        assert_eq!(lines(&denied).len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each denial names the layer that decided it — the node's cap when the cap alone refuses
    /// it, else the narrowing of the VM it came from — the service it came from, whether a
    /// dry-run carried it, and when. Without a cap there is no telling the layers apart.
    #[test]
    fn denials_name_their_layer_vm_and_outcome() {
        use crate::egress_report::Proto;
        let dir = std::env::temp_dir().join(format!("vk-egress-layers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let (job, svc) = (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3));
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let cap = Egress::restricted(
            &names(&["1.2.3.0/24"]),
            &names(&["crates.io", "debian.org"]),
        )
        .unwrap();
        let guard = |name: &str, cap: Option<Egress>| {
            let log = dir.join(format!("{name}.log"));
            let job_policy = Egress::restricted(&[], &names(&["debian.org"])).unwrap();
            let svc_policy = Egress::restricted(&[], &names(&["crates.io"])).unwrap();
            let g = EgressGuard::new(job_policy, gw)
                .with_per_source(HashMap::from([(svc, svc_policy)]))
                .with_denied_log(Some(log.clone()))
                .with_cap(cap)
                .with_vm_names(HashMap::from([(svc, "db".to_string())]));
            (g, log)
        };
        // The record after its time, which only says that there is one.
        let lines = |log: &Path| -> Vec<String> {
            std::fs::read_to_string(log)
                .unwrap()
                .lines()
                .map(|l| {
                    let (head, t) = l.rsplit_once("\tt=").unwrap();
                    assert!(t.parse::<u64>().unwrap() > 0, "{l}");
                    head.to_string()
                })
                .collect()
        };

        let (g, log) = guard("layers", Some(cap));
        g.deny_dns(job, "crates.io", false, String::new);
        g.deny_dns(job, "evil.example", false, String::new);
        g.deny_dns(svc, "debian.org", false, String::new);
        g.deny_dns(svc, "debian.org", false, String::new);
        g.deny_dns(job, "crates.io", true, String::new);
        assert!(!g.admit_flow(Proto::Tcp, Some(job), "1.2.3.4:443".parse().unwrap()));
        assert!(!g.admit_flow(Proto::Udp, Some(svc), "9.9.9.9:443".parse().unwrap()));
        g.flush_dns_denials();
        assert_eq!(
            lines(&log),
            [
                "dns\tcrates.io\t1\tlayer=job",
                "dns\tevil.example\t1\tlayer=node_cap",
                "dns\tdebian.org\t1\tlayer=service\tvm=db",
                "dns\tcrates.io\t1\tlayer=job\tdry=1",
                "tcp\t1.2.3.4:443\t1\tlayer=job",
                "udp\t9.9.9.9:443\t1\tlayer=node_cap\tvm=db",
                // The repeat, counted when written out.
                "dns\tdebian.org\t1\tlayer=service\tvm=db",
            ]
        );

        let (g, log) = guard("uncapped", None);
        g.deny_dns(job, "crates.io", false, String::new);
        assert_eq!(lines(&log), ["dns\tcrates.io\t1\tlayer=unknown"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admit_flow_records_and_carries_by_verdict() {
        use crate::egress_report::{Denial, Proto};
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let allowed: SocketAddr = "10.20.30.40:123".parse().unwrap();
        let denied: SocketAddr = "93.184.216.34:123".parse().unwrap();
        let dir = std::env::temp_dir().join(format!("vk-admit-flow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let guard = |name: &str, dry_run: bool| {
            let denied_log = dir.join(format!("{name}-denied.log"));
            let audit_log = dir.join(format!("{name}-audit.log"));
            let g = EgressGuard::new(Egress::new(&["10.20.0.0/16".into()], &[]).unwrap(), gw)
                .with_denied_log(Some(denied_log.clone()))
                .with_audit_log(Some(audit_log.clone()))
                .with_dry_run(dry_run);
            (g, denied_log, audit_log)
        };
        let denial = |proto| Denial {
            proto,
            target: denied.to_string(),
            count: 1,
        };

        // Dry-run: a denied UDP flow is recorded, then carried, and is not an audited contact.
        let (g, denied_log, audit_log) = guard("dry", true);
        assert!(g.admit_flow(Proto::Udp, Some(guest), denied));
        // A denied TCP flow is carried without a second record: the SYN gate made it.
        assert!(g.admit_flow(Proto::Tcp, Some(guest), denied));
        assert_eq!(
            crate::egress_report::read_since(&denied_log, 0).0,
            vec![denial(Proto::Udp)]
        );
        assert!(crate::egress_report::read_ip_contacts(&audit_log).is_empty());
        // An allowed flow is carried and audited, not recorded as a denial.
        assert!(g.admit_flow(Proto::Udp, Some(guest), allowed));
        assert_eq!(
            crate::egress_report::read_ip_contacts(&audit_log),
            vec![(allowed.to_string(), 1)]
        );
        assert_eq!(
            crate::egress_report::read_since(&denied_log, 0).0,
            vec![denial(Proto::Udp)]
        );

        // Enforcing: both protocols are refused and recorded.
        let (g, denied_log, audit_log) = guard("enforce", false);
        assert!(!g.admit_flow(Proto::Udp, Some(guest), denied));
        assert!(!g.admit_flow(Proto::Tcp, Some(guest), denied));
        assert_eq!(
            crate::egress_report::read_since(&denied_log, 0).0,
            vec![denial(Proto::Udp), denial(Proto::Tcp)]
        );
        assert!(crate::egress_report::read_ip_contacts(&audit_log).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stub upstream resolver answering its first query with one A record for `answer_ip`,
    /// after running `on_query` on the query it received.
    async fn stub_upstream(
        answer_ip: Ipv4Addr,
        on_query: impl FnOnce(&[u8]) + Send + 'static,
    ) -> SocketAddr {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = upstream.recv_from(&mut buf).await.unwrap();
            on_query(&buf[..n]);
            let mut resp = buf[..n].to_vec();
            resp[2..4].copy_from_slice(&[0x81, 0x80]); // QR, RD, RA; NOERROR
            resp[6..8].copy_from_slice(&[0, 1]); // ANCOUNT = 1
            resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4]);
            resp.extend_from_slice(&answer_ip.octets());
            upstream.send_to(&resp, from).await.unwrap();
        });
        upstream_addr
    }

    /// The LAN the DNS tests' guests sit on.
    const DNS_TEST_LAN: Cfg = Cfg {
        gateway: Ipv4Addr::new(192, 168, 231, 1),
        prefix: 24,
    };

    /// Send `query` from `guest` through `handle_dns` under `guard`, with `hosts` as the
    /// service names, against a stub upstream that runs `on_query` and answers `answer_ip`.
    /// Returns the DNS payload the guest got (`None`: no reply) and the query the upstream
    /// received (`None`: nothing was forwarded).
    async fn exchange(
        guard: &Arc<EgressGuard>,
        guest: Ipv4Addr,
        query: Vec<u8>,
        hosts: HashMap<String, Ipv4Addr>,
        answer_ip: Ipv4Addr,
        on_query: impl FnOnce() + Send + 'static,
    ) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let forwarded = Arc::new(Mutex::new(None));
        let upstream = stub_upstream(answer_ip, {
            let forwarded = forwarded.clone();
            move |q| {
                *forwarded.lock().unwrap() = Some(q.to_vec());
                on_query();
            }
        })
        .await;
        let (tx, mut rx) = unbounded_channel();
        handle_dns(
            query,
            Arc::new(hosts),
            vec![upstream].into(),
            DNS_TEST_LAN,
            guest,
            40000,
            [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc],
            tx,
            guard.clone(),
        )
        .await;
        // Past the IPv4 and UDP headers.
        let reply = rx.try_recv().ok().map(|f| f[ETH_HDR + 20 + 8..].to_vec());
        let forwarded = forwarded.lock().unwrap().take();
        (reply, forwarded)
    }

    /// Send `query` from `guest` through `handle_dns` under `guard`, against a stub upstream.
    /// Returns the reply's RCODE (`None`: no reply) and whether the query reached the upstream.
    async fn lookup(
        guard: &Arc<EgressGuard>,
        guest: Ipv4Addr,
        query: Vec<u8>,
    ) -> (Option<u8>, bool) {
        let (reply, forwarded) = exchange(
            guard,
            guest,
            query,
            HashMap::new(),
            Ipv4Addr::new(10, 0, 0, 1),
            || {},
        )
        .await;
        (reply.map(|r| r[3] & 0x0f), forwarded.is_some())
    }

    /// Run one A query for a name outside the allowlist through `handle_dns`, against a stub
    /// upstream that answers it with `answer_ip`. Returns the DNS payload the guest got, the
    /// guard, and the denied and audit logs.
    async fn dns_outside_allowlist(
        tag: &str,
        dry_run: bool,
        answer_ip: Ipv4Addr,
    ) -> (Vec<u8>, Arc<EgressGuard>, PathBuf, PathBuf) {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let dir = std::env::temp_dir().join(format!("vk-dns-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (denied_log, audit_log) = (dir.join("denied.log"), dir.join("audit.log"));
        let guard = Arc::new(
            EgressGuard::new(
                Egress::new(&[], &["corp.example.com".into()]).unwrap(),
                DNS_TEST_LAN.gateway,
            )
            .with_denied_log(Some(denied_log.clone()))
            .with_audit_log(Some(audit_log.clone()))
            .with_dry_run(dry_run),
        );
        let query = dns_question(9, "blocked.example", 1);
        let (reply, _) = exchange(&guard, guest, query, HashMap::new(), answer_ip, || {}).await;
        let reply = reply.expect("handle_dns answers the guest");
        (reply, guard, denied_log, audit_log)
    }

    #[tokio::test]
    async fn dry_run_dns_resolves_a_denied_name_and_pins_its_answer() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let (reply, guard, denied_log, audit_log) = dns_outside_allowlist("dry", true, ip).await;
        assert_eq!(reply[3] & 0x0f, 0, "NOERROR, not NXDOMAIN");
        let query = dns_question(9, "blocked.example", 1);
        assert_eq!(
            parse_a_records(&reply, &query, "blocked.example").0,
            vec![ip],
            "the upstream answer"
        );
        assert_eq!(
            crate::egress_report::read_since(&denied_log, 0).0,
            vec![crate::egress_report::Denial {
                proto: crate::egress_report::Proto::Dns,
                target: "blocked.example".into(),
                count: 1,
            }]
        );
        assert!(crate::egress_report::read_contacts(&audit_log).is_empty());
        // Its address is pinned, through a name the allowlist refuses: carried, as a would-be
        // denial.
        assert_eq!(
            guard.verdict(Some(guest), SocketAddr::new(ip.into(), 443)),
            Verdict::WouldDeny
        );
        let _ = std::fs::remove_dir_all(denied_log.parent().unwrap());
    }

    #[tokio::test]
    async fn enforcing_dns_refuses_a_denied_name() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let (reply, guard, denied_log, _) = dns_outside_allowlist("enforce", false, ip).await;
        assert_eq!(reply[3] & 0x0f, RCODE_NXDOMAIN, "NXDOMAIN");
        assert_eq!(
            crate::egress_report::read_since(&denied_log, 0).0,
            vec![crate::egress_report::Denial {
                proto: crate::egress_report::Proto::Dns,
                target: "blocked.example".into(),
                count: 1,
            }]
        );
        assert!(!guard.allows(guest, SocketAddr::new(ip.into(), 443)));
        let _ = std::fs::remove_dir_all(denied_log.parent().unwrap());
    }

    /// The hub's layer on an unrestricted node: what it refuses is refused even under the
    /// node's dry-run, a name it refuses resolves to nothing and is never pinned, a name it
    /// allows is pinned for the connection, and DNS still goes through the switch. Each denial
    /// names the first layer that refuses it, the hub's for what dry-run does not carry. The
    /// registry proxy stays the host's own service.
    #[test]
    fn the_hub_layer_refuses_whatever_dry_run_says() {
        use crate::egress_report::Proto;
        let dir = std::env::temp_dir().join(format!("vk-hub-layer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("denied.log");
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let sentinel = Ipv4Addr::new(240, 0, 0, 1);
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let hub = Egress::restricted(&names(&["1.2.3.0/24"]), &names(&["crates.io"])).unwrap();
        let cap = Egress::restricted(
            &names(&["1.2.3.0/24", "9.9.9.0/24"]),
            &names(&["crates.io"]),
        )
        .unwrap();
        let guard = EgressGuard::new(Egress::AllowAll, gw)
            .with_dry_run(true)
            .with_cap(Some(cap))
            .with_hub(Some(hub), Vec::new())
            .with_denied_log(Some(log.clone()))
            .with_registry_proxy(Some((sentinel, PROXY_SOCKET.parse().unwrap())));
        assert!(guard.restricted() && guard.restricted_for(guest) && !guard.soft());
        let at = |ip: [u8; 4], port| SocketAddr::from((ip, port));
        assert_eq!(
            guard.verdict(Some(guest), at([1, 2, 3, 4], 443)),
            Verdict::Allow
        );
        assert_eq!(
            guard.verdict(Some(guest), at([9, 9, 9, 9], 443)),
            Verdict::Deny
        );
        assert_eq!(
            guard.verdict(Some(guest), at([1, 2, 3, 4], 53)),
            Verdict::Deny
        );
        assert!(
            guard.hub_allows_host("static.crates.io") && !guard.hub_allows_host("evil.example")
        );

        let resolved = Ipv4Addr::new(5, 6, 7, 8);
        assert!(!guard.record_if_allowed(guest, "evil.example", &[resolved], 60));
        assert_eq!(
            guard.verdict(Some(guest), at([5, 6, 7, 8], 443)),
            Verdict::Deny
        );
        assert!(guard.record_if_allowed(guest, "crates.io", &[resolved], 60));
        assert_eq!(
            guard.verdict(Some(guest), at([5, 6, 7, 8], 443)),
            Verdict::Allow
        );

        let client_mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
        assert!(
            guard
                .reject_denied_syn(&syn_to(guest, sentinel), client_mac)
                .is_none()
        );
        assert!(
            guard
                .reject_denied_syn(&syn_to(guest, Ipv4Addr::new(9, 9, 9, 9)), client_mac)
                .is_some()
        );
        assert!(!guard.admit_flow(Proto::Udp, Some(guest), at([8, 8, 8, 8], 443)));
        guard.deny_dns(guest, "evil.example", false, String::new);
        let lines: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|l| l.rsplit_once("\tt=").unwrap().0.to_string())
            .collect();
        assert_eq!(
            lines,
            [
                // Within the cap, refused by the hub.
                "tcp\t9.9.9.9:443\t1\tlayer=hub_rule",
                // Outside both: the hub's, as dry-run carries what the cap alone refuses.
                "udp\t8.8.8.8:443\t1\tlayer=hub_rule",
                "dns\tevil.example\t1\tlayer=hub_rule",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The hub's layer reaches the switch as a file, whose entries get every allowlist's checks
    /// and name the rule they are in.
    #[test]
    fn a_hub_layer_file_reads_back_with_its_checks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vk-hub-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(HUB_EGRESS);
        let layer = HubLayer {
            enforce: Some(HubList {
                ips: vec!["10.0.0.0/8".into()],
                names: vec![],
            }),
            dry_run: vec![HubDryRun {
                rule: "trial".into(),
                ips: vec![],
                names: vec!["crates.io".into()],
            }],
        };
        // A name already there is replaced, not written through.
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, b"kept").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        layer.write(&path).unwrap();
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"kept");
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let read = HubLayer::read(&path).unwrap();
        assert_eq!(read, layer);
        let (enforce, dry_run) = read.policies().unwrap();
        assert!(enforce.unwrap().allows_ip("10.1.2.3".parse().unwrap(), 443));
        assert!(dry_run[0].1.allows_host("crates.io"));
        let bad = HubLayer {
            dry_run: vec![HubDryRun {
                rule: "trial".into(),
                ips: vec!["not-a-cidr".into()],
                names: vec![],
            }],
            ..layer
        };
        let Err(e) = bad.policies() else {
            panic!("a bad entry passed")
        };
        assert!(format!("{e:#}").contains("\"trial\""), "{e:#}");
        std::fs::write(&path, br#"{"enforce": null, "widen": true}"#).unwrap();
        assert!(HubLayer::read(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A hub dry-run rule records what it would refuse of what the switch carries, by its name,
    /// and blocks nothing; a connection to an address the switch resolved passes it as its pin
    /// would, through a name it allows. What the switch refuses is no dry-run rule's to record.
    #[test]
    fn a_hub_dry_run_rule_records_and_carries() {
        use crate::egress_report::Proto;
        let dir = std::env::temp_dir().join(format!("vk-hub-trial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("denied.log");
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let trial = Egress::restricted(&[], &["crates.io".to_string()]).unwrap();
        let policy = Egress::restricted(&["0.0.0.0/0".to_string()], &[]).unwrap();
        let guard = EgressGuard::new(policy, gw)
            .with_cap(Some(Egress::AllowAll))
            .with_hub(
                Some(Egress::AllowAll),
                vec![("trial".into(), trial), ("open".into(), Egress::AllowAll)],
            )
            .with_denied_log(Some(log.clone()));
        // An unrestricted layer is none, and an unrestricted rule refuses nothing.
        assert!(guard.hub.is_none() && guard.hub_dry_run.len() == 1);
        let at = |ip: [u8; 4], port| SocketAddr::from((ip, port));
        assert!(guard.admit_flow(Proto::Udp, Some(guest), at([9, 9, 9, 9], 443)));
        // Resolved for a name the rule allows: its pin would admit the connection; for one it
        // refuses, not.
        guard.pin_for_trials(guest, "static.crates.io", &[Ipv4Addr::new(7, 7, 7, 7)], 60);
        guard.pin_for_trials(guest, "evil.example", &[Ipv4Addr::new(6, 6, 6, 6)], 60);
        assert!(guard.admit_flow(Proto::Udp, Some(guest), at([7, 7, 7, 7], 443)));
        assert!(guard.admit_flow(Proto::Udp, Some(guest), at([6, 6, 6, 6], 443)));
        assert!(
            guard
                .reject_denied_syn(&syn_to(guest, Ipv4Addr::new(9, 9, 9, 8)), [0; 6])
                .is_none()
        );
        guard.dry_run_rules_dns(guest, "crates.io");
        guard.dry_run_rules_dns(guest, "evil.example");
        guard.dry_run_rules_dns(guest, "evil.example");
        guard.flush_dns_denials();
        // Refused by the switch: no rule's.
        assert!(!guard.admit_flow(Proto::Udp, Some(guest), at([8, 8, 8, 8], 53)));
        let lines: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|l| l.rsplit_once("\tt=").unwrap().0.to_string())
            .collect();
        assert_eq!(
            lines,
            [
                "udp\t9.9.9.9:443\t1\tlayer=hub_rule\tdry=1",
                "udp\t6.6.6.6:443\t1\tlayer=hub_rule\tdry=1",
                "tcp\t9.9.9.8:443\t1\tlayer=hub_rule\tdry=1",
                "dns\tevil.example\t1\tlayer=hub_rule\tdry=1",
                "dns\tevil.example\t1\tlayer=hub_rule\tdry=1",
                "udp\t8.8.8.8:53\t1\tlayer=job",
            ]
        );
        let records = std::fs::read_to_string(&log).unwrap();
        assert_eq!(records.matches("\trule=trial").count(), 5, "{records}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A name the hub's layer refuses is NXDOMAIN under the node's dry-run, and a forwarded one
    /// goes upstream rebuilt from its question, as under an enforced allowlist.
    #[tokio::test]
    async fn dns_under_the_hub_layer_ignores_the_nodes_dry_run() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let guard = Arc::new(
            EgressGuard::new(Egress::AllowAll, DNS_TEST_LAN.gateway)
                .with_dry_run(true)
                .with_hub(
                    Some(Egress::restricted(&[], &["corp.example.com".into()]).unwrap()),
                    Vec::new(),
                ),
        );
        let (rcode, forwarded) = lookup(&guard, guest, dns_question(9, "blocked.example", 1)).await;
        assert_eq!((rcode, forwarded), (Some(RCODE_NXDOMAIN), false));
        let ip = Ipv4Addr::new(10, 20, 30, 40);
        let (reply, forwarded) = exchange(
            &guard,
            guest,
            dns_question(9, "git.corp.example.com", 1),
            HashMap::new(),
            ip,
            || {},
        )
        .await;
        assert_eq!(reply.unwrap()[3] & 0x0f, 0);
        assert!(forwarded.is_some());
        // Pinned for the connection, which the hub's layer checks.
        assert_eq!(
            guard.verdict(Some(guest), SocketAddr::new(ip.into(), 443)),
            Verdict::Allow
        );
    }

    #[tokio::test]
    async fn dns_refuses_a_name_the_policy_dropped_while_it_was_resolving() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let ip = Ipv4Addr::new(10, 20, 30, 40);
        let dir = std::env::temp_dir().join(format!("vk-dns-changed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let denied_log = dir.join("denied.log");
        let guard = Arc::new(
            EgressGuard::new(
                Egress::restricted(&[], &["corp.example.com".into()]).unwrap(),
                DNS_TEST_LAN.gateway,
            )
            .with_denied_log(Some(denied_log.clone())),
        );
        // The edit lands while the upstream holds the query.
        let edit = {
            let guard = guard.clone();
            move || guard.replace_policy(Egress::restricted(&[], &[]).unwrap())
        };
        let query = dns_question(9, "git.corp.example.com", 1);
        let (reply, _) = exchange(&guard, guest, query, HashMap::new(), ip, edit).await;
        let reply = reply.expect("handle_dns answers the guest");
        assert_eq!(reply[3] & 0x0f, RCODE_NXDOMAIN, "NXDOMAIN");
        assert_eq!(
            crate::egress_report::read_since(&denied_log, 0).0,
            vec![crate::egress_report::Denial {
                proto: crate::egress_report::Proto::Dns,
                target: "git.corp.example.com".into(),
                count: 1,
            }]
        );
        assert!(!guard.allows(guest, SocketAddr::new(ip.into(), 443)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Send one PTR query from `guest` through `handle_dns` under `guard`, against a stub
    /// upstream. Returns the reply's RCODE and whether the query reached the upstream.
    async fn reverse_lookup(guard: &Arc<EgressGuard>, guest: Ipv4Addr) -> (u8, bool) {
        let query = dns_question(9, "73.65.63.72.65.74.in-addr.arpa", 12);
        let (rcode, queried) = lookup(guard, guest, query).await;
        (rcode.expect("handle_dns answers the guest"), queried)
    }

    #[tokio::test]
    async fn reverse_lookups_reach_the_upstream_only_where_egress_allows_them() {
        use crate::egress_report::{Denial, Proto};
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let (guest, open_guest) = (
            Ipv4Addr::new(192, 168, 231, 2),
            Ipv4Addr::new(192, 168, 231, 3),
        );
        let dir = std::env::temp_dir().join(format!("vk-dns-ptr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let denial = vec![Denial {
            proto: Proto::Dns,
            target: "73.65.63.72.65.74.in-addr.arpa".into(),
            count: 1,
        }];
        let allowlist = || Egress::restricted(&[], &["corp.example.com".into()]).unwrap();

        // Unrestricted: forwarded.
        let open = Arc::new(EgressGuard::new(Egress::AllowAll, gw));
        assert_eq!(reverse_lookup(&open, guest).await, (0, true));

        // Allowlist: answered NXDOMAIN without reaching the upstream, and recorded.
        let log = dir.join("enforce.log");
        let enforce =
            Arc::new(EgressGuard::new(allowlist(), gw).with_denied_log(Some(log.clone())));
        assert_eq!(
            reverse_lookup(&enforce, guest).await,
            (RCODE_NXDOMAIN, false)
        );
        assert_eq!(crate::egress_report::read_since(&log, 0).0, denial);

        // Dry-run: forwarded, and recorded as a would-be denial.
        let log = dir.join("dry.log");
        let dry = Arc::new(
            EgressGuard::new(allowlist(), gw)
                .with_denied_log(Some(log.clone()))
                .with_dry_run(true),
        );
        assert_eq!(reverse_lookup(&dry, guest).await, (0, true));
        assert_eq!(crate::egress_report::read_since(&log, 0).0, denial);

        // Per-source: an unrestricted default does not open a restricted source, nor an
        // unrestricted source a restricted default: both hold it.
        let per_source = Arc::new(
            EgressGuard::new(Egress::AllowAll, gw)
                .with_per_source(HashMap::from([(guest, allowlist())])),
        );
        assert_eq!(
            reverse_lookup(&per_source, guest).await,
            (RCODE_NXDOMAIN, false)
        );
        assert_eq!(reverse_lookup(&per_source, open_guest).await, (0, true));
        let per_source = Arc::new(
            EgressGuard::new(allowlist(), gw)
                .with_per_source(HashMap::from([(open_guest, Egress::AllowAll)])),
        );
        assert_eq!(
            reverse_lookup(&per_source, open_guest).await,
            (RCODE_NXDOMAIN, false)
        );

        // A replaced default policy governs the next lookup.
        let reloaded = Arc::new(EgressGuard::new(Egress::AllowAll, gw));
        reloaded.replace_policy(allowlist());
        assert_eq!(
            reverse_lookup(&reloaded, guest).await,
            (RCODE_NXDOMAIN, false)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unparsable_queries_reach_the_upstream_only_where_egress_is_unrestricted() {
        use crate::egress_report::{Denial, Proto};
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let (guest, open_guest) = (
            Ipv4Addr::new(192, 168, 231, 2),
            Ipv4Addr::new(192, 168, 231, 3),
        );
        let dir = std::env::temp_dir().join(format!("vk-dns-unparsable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A compression pointer as the question name; a label holding a dot, which would
        // read as the allowed `payload.corp.example.com`; a non-ASCII and a control byte in
        // a label; a name longer than DNS allows; a question cut short inside its class; and
        // a bare header with no question.
        let compressed = || {
            let mut q = dns_question(7, "x", 1);
            q.truncate(12);
            q.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
            q
        };
        let with_labels = |labels: &[&[u8]]| {
            let mut q = dns_question(7, "x", 1);
            q.truncate(12);
            for label in labels {
                q.push(label.len() as u8);
                q.extend_from_slice(label);
            }
            q.extend_from_slice(&[0, 0, 1, 0, 1]);
            q
        };
        let dotted = move || with_labels(&[b"payload.corp.example", b"com"]);
        let non_ascii = move || with_labels(&[b"caf\xc3\xa9", b"corp", b"example", b"com"]);
        let control = move || with_labels(&[b"a\nb", b"corp", b"example", b"com"]);
        let overlong = || {
            let name = format!("{}.corp.example.com", vec!["a".repeat(63); 4].join("."));
            dns_question(7, &name, 1)
        };
        let cut_short = || {
            let mut q = dns_question(7, "corp.example.com", 1);
            q.truncate(q.len() - 1);
            q
        };
        let no_question = || {
            let mut q = dns_question(7, "x", 1);
            q.truncate(12);
            q[5] = 0;
            q
        };
        let queries: [&dyn Fn() -> Vec<u8>; 7] = [
            &compressed,
            &dotted,
            &non_ascii,
            &control,
            &overlong,
            &cut_short,
            &no_question,
        ];
        // A second question carrying the payload after an allowed first one.
        let two_questions = || {
            let mut q = dns_question(8, "corp.example.com", 1);
            q[5] = 2;
            q.extend_from_slice(&dns_question(0, "73.65.63.72.65.74.example", 1)[12..]);
            q
        };
        let denial = Denial {
            proto: Proto::Dns,
            target: UNPARSABLE_QUERY.into(),
            count: 1,
        };
        let allowlist = || Egress::restricted(&[], &["corp.example.com".into()]).unwrap();

        // Unrestricted: forwarded, but for several questions, which are refused under any
        // policy — even when the first is a service name the switch would answer.
        let open = Arc::new(EgressGuard::new(Egress::AllowAll, gw));
        for q in queries {
            assert_eq!(lookup(&open, guest, q()).await, (Some(0), true));
        }
        assert_eq!(
            lookup(&open, guest, two_questions()).await,
            (Some(RCODE_REFUSED), false)
        );
        let mut service_first = dns_question(8, "redis", 1);
        service_first[5] = 2;
        service_first.extend_from_slice(&dns_question(0, "payload.example", 1)[12..]);
        let hosts = HashMap::from([("redis".to_string(), Ipv4Addr::new(192, 168, 231, 9))]);
        let (reply, forwarded) = exchange(
            &open,
            guest,
            service_first,
            hosts,
            Ipv4Addr::new(10, 0, 0, 1),
            || {},
        )
        .await;
        assert_eq!(reply.map(|r| r[3] & 0x0f), Some(RCODE_REFUSED));
        assert!(forwarded.is_none());

        // Allowlist: REFUSED without reaching the upstream, and recorded; a datagram shorter
        // than a header (vk-agent's gateway probe among them) is dropped unrecorded.
        let log = dir.join("enforce.log");
        let enforce =
            Arc::new(EgressGuard::new(allowlist(), gw).with_denied_log(Some(log.clone())));
        for q in queries
            .into_iter()
            .chain([&two_questions as &dyn Fn() -> Vec<u8>])
        {
            assert_eq!(
                lookup(&enforce, guest, q()).await,
                (Some(RCODE_REFUSED), false)
            );
        }
        for short in [vec![0], vec![0; 11]] {
            assert_eq!(lookup(&enforce, guest, short.clone()).await, (None, false));
            assert_eq!(lookup(&open, guest, short).await, (None, false));
        }
        // The first at once, the repeats counted in one record when they are written out.
        assert_eq!(
            crate::egress_report::read_since(&log, 0).0,
            std::slice::from_ref(&denial)
        );
        enforce.flush_dns_denials();
        let repeats = Denial {
            count: queries.len() as u64,
            ..denial.clone()
        };
        assert_eq!(
            crate::egress_report::read_since(&log, 0).0,
            [denial.clone(), repeats]
        );

        // Dry-run: forwarded, and recorded as a would-be denial; several questions are still
        // refused.
        let log = dir.join("dry.log");
        let dry = Arc::new(
            EgressGuard::new(allowlist(), gw)
                .with_denied_log(Some(log.clone()))
                .with_dry_run(true),
        );
        assert_eq!(lookup(&dry, guest, compressed()).await, (Some(0), true));
        assert_eq!(
            lookup(&dry, guest, two_questions()).await,
            (Some(RCODE_REFUSED), false)
        );
        assert_eq!(lookup(&dry, guest, vec![0]).await, (None, false));
        dry.flush_dns_denials();
        assert_eq!(crate::egress_report::read_since(&log, 0).0, vec![denial; 2]);

        // Per-source and a replaced default policy decide as for names.
        let per_source = Arc::new(
            EgressGuard::new(Egress::AllowAll, gw)
                .with_per_source(HashMap::from([(guest, allowlist())])),
        );
        assert_eq!(
            lookup(&per_source, guest, compressed()).await,
            (Some(RCODE_REFUSED), false)
        );
        assert_eq!(
            lookup(&per_source, open_guest, compressed()).await,
            (Some(0), true)
        );
        let reloaded = Arc::new(EgressGuard::new(Egress::AllowAll, gw));
        reloaded.replace_policy(allowlist());
        assert_eq!(
            lookup(&reloaded, guest, compressed()).await,
            (Some(RCODE_REFUSED), false)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_listed_reverse_zone_is_forwarded() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let listed = Arc::new(EgressGuard::new(
            Egress::restricted(&[], &["in-addr.arpa".into()]).unwrap(),
            DNS_TEST_LAN.gateway,
        ));
        assert_eq!(reverse_lookup(&listed, guest).await, (0, true));
    }

    /// A reverse lookup of an address pinned for the guest under an allowed name is forwarded
    /// and recorded as nothing; one of an address not pinned for it, open only through
    /// `allow_ip`, pinned for another guest, or whose pin expired is NXDOMAIN and recorded.
    #[tokio::test]
    async fn a_reverse_lookup_of_a_pinned_address_is_forwarded() {
        use crate::egress_report::{Denial, Proto};
        let (guest, other) = (
            Ipv4Addr::new(192, 168, 231, 2),
            Ipv4Addr::new(192, 168, 231, 3),
        );
        let dir = std::env::temp_dir().join(format!("vk-dns-ptr-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ptr = |ip: &str| dns_question(9, &format!("{ip}.in-addr.arpa"), 12);
        let denial = |ip: &str| Denial {
            proto: Proto::Dns,
            target: format!("{ip}.in-addr.arpa"),
            count: 1,
        };
        let policy =
            || Egress::restricted(&["10.20.0.0/16".into()], &["corp.example.com".into()]).unwrap();
        let pinned = Ipv4Addr::new(172, 16, 0, 68);

        let log = dir.join("enforce.log");
        let guard = Arc::new(
            EgressGuard::new(policy(), DNS_TEST_LAN.gateway).with_denied_log(Some(log.clone())),
        );
        assert!(guard.record_if_allowed(guest, "wab.corp.example.com", &[pinned], 60));
        assert_eq!(
            lookup(&guard, guest, ptr("68.0.16.172")).await,
            (Some(0), true)
        );
        // Any qtype: the name is what is checked.
        let any = dns_question(9, "68.0.16.172.in-addr.arpa", 255);
        assert_eq!(lookup(&guard, guest, any).await, (Some(0), true));
        assert!(crate::egress_report::read_since(&log, 0).0.is_empty());
        for (src, ip) in [
            (guest, "69.0.16.172"), // not pinned
            (guest, "5.0.20.10"),   // allow_ip only
            (other, "68.0.16.172"), // pinned for another guest
        ] {
            assert_eq!(
                lookup(&guard, src, ptr(ip)).await,
                (Some(RCODE_NXDOMAIN), false),
                "{ip}"
            );
        }
        // Expired.
        let expired = Ipv4Addr::new(172, 16, 0, 70);
        let now = Instant::now();
        guard
            .pinned
            .lock()
            .unwrap()
            .pin((guest, expired), "old.corp.example.com", now, now);
        assert_eq!(
            lookup(&guard, guest, ptr("70.0.16.172")).await,
            (Some(RCODE_NXDOMAIN), false)
        );
        assert_eq!(
            crate::egress_report::read_since(&log, 0).0,
            ["69.0.16.172", "5.0.20.10", "68.0.16.172", "70.0.16.172"].map(denial)
        );

        // Dry-run: forwarded either way, a would-be denial only where nothing pins it.
        let log = dir.join("dry.log");
        let dry = Arc::new(
            EgressGuard::new(policy(), DNS_TEST_LAN.gateway)
                .with_denied_log(Some(log.clone()))
                .with_dry_run(true),
        );
        assert!(dry.record_if_allowed(guest, "wab.corp.example.com", &[pinned], 60));
        assert_eq!(
            lookup(&dry, guest, ptr("68.0.16.172")).await,
            (Some(0), true)
        );
        assert_eq!(
            lookup(&dry, guest, ptr("69.0.16.172")).await,
            (Some(0), true)
        );
        assert_eq!(
            crate::egress_report::read_since(&log, 0).0,
            [denial("69.0.16.172")]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The hub's layer admits a reverse lookup through its own pins only: an address resolved
    /// under a name it refuses is never pinned, so its reverse lookup is refused, node dry-run
    /// or not. A hub dry-run rule records no would-be denial for an address its pins hold.
    #[tokio::test]
    async fn reverse_lookups_through_the_hub_layer_and_its_dry_run_rules() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let ptr = |ip: &str| dns_question(9, &format!("{ip}.in-addr.arpa"), 12);
        let corp = || Egress::restricted(&[], &["corp.example.com".into()]).unwrap();
        let dir = std::env::temp_dir().join(format!("vk-dns-ptr-hub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let log = dir.join("hub.log");
        let hub = Arc::new(
            EgressGuard::new(
                Egress::restricted(&[], &["corp.example.com".into(), "other.example".into()])
                    .unwrap(),
                DNS_TEST_LAN.gateway,
            )
            .with_dry_run(true)
            .with_cap(Some(Egress::AllowAll))
            .with_hub(Some(corp()), Vec::new())
            .with_denied_log(Some(log.clone())),
        );
        assert!(hub.record_if_allowed(
            guest,
            "git.corp.example.com",
            &[Ipv4Addr::new(10, 0, 0, 1)],
            60
        ));
        assert!(!hub.record_if_allowed(
            guest,
            "x.other.example",
            &[Ipv4Addr::new(10, 0, 0, 2)],
            60
        ));
        assert_eq!(lookup(&hub, guest, ptr("1.0.0.10")).await, (Some(0), true));
        assert_eq!(
            lookup(&hub, guest, ptr("2.0.0.10")).await,
            (Some(RCODE_NXDOMAIN), false)
        );
        assert_eq!(
            crate::egress_report::read_records_since(&log, 0)
                .0
                .into_iter()
                .map(|(d, a)| (d.target, a.layer))
                .collect::<Vec<_>>(),
            [(
                "2.0.0.10.in-addr.arpa".to_string(),
                Some(EgressLayer::HubRule)
            )]
        );

        let log = dir.join("trial.log");
        let trial = Arc::new(
            EgressGuard::new(Egress::AllowAll, DNS_TEST_LAN.gateway)
                .with_hub(None, vec![("trial".into(), corp())])
                .with_denied_log(Some(log.clone())),
        );
        trial.pin_for_trials(
            guest,
            "git.corp.example.com",
            &[Ipv4Addr::new(10, 0, 0, 1)],
            60,
        );
        assert_eq!(
            lookup(&trial, guest, ptr("1.0.0.10")).await,
            (Some(0), true)
        );
        assert_eq!(
            lookup(&trial, guest, ptr("2.0.0.10")).await,
            (Some(0), true)
        );
        let records = std::fs::read_to_string(&log).unwrap();
        assert_eq!(records.lines().count(), 1, "{records}");
        assert!(
            records.starts_with("dns\t2.0.0.10.in-addr.arpa\t1\tlayer=hub_rule\tdry=1"),
            "{records}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A forwarded reverse lookup, admitted through a pin or carried by dry-run, pins nothing
    /// from its answer, for the guest or the hub's trials, and counts no contact, whatever its
    /// qtype.
    #[tokio::test]
    async fn a_forwarded_reverse_lookup_pins_nothing_and_counts_no_contact() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        // What `lookup`'s stub upstream answers.
        let answer = Ipv4Addr::new(10, 0, 0, 1);
        let dir = std::env::temp_dir().join(format!("vk-dns-ptr-nopin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let corp = || Egress::restricted(&[], &["corp.example.com".into()]).unwrap();
        for dry_run in [false, true] {
            let audit_log = dir.join(format!("audit-{dry_run}.log"));
            let guard = Arc::new(
                EgressGuard::new(corp(), DNS_TEST_LAN.gateway)
                    .with_hub(None, vec![("trial".into(), corp())])
                    .with_audit_log(Some(audit_log.clone()))
                    .with_dry_run(dry_run),
            );
            assert!(guard.record_if_allowed(
                guest,
                "wab.corp.example.com",
                &[Ipv4Addr::new(172, 16, 0, 68)],
                60
            ));
            // Pinned, then (dry-run only) not pinned.
            let names: &[&str] = match dry_run {
                false => &["68.0.16.172.in-addr.arpa"],
                true => &["68.0.16.172.in-addr.arpa", "69.0.16.172.in-addr.arpa"],
            };
            for name in names {
                for qtype in [1, 12] {
                    assert_eq!(
                        lookup(&guard, guest, dns_question(9, name, qtype)).await,
                        (Some(0), true),
                        "{name} {qtype} dry_run={dry_run}"
                    );
                }
            }
            let held = |pins: &Mutex<Pins>| {
                pins.lock()
                    .unwrap()
                    .holds((guest, answer), Instant::now(), |_| true)
            };
            assert!(!held(&guard.pinned), "dry_run={dry_run}");
            assert!(!held(&guard.hub_dry_run[0].pins), "dry_run={dry_run}");
            assert!(crate::egress_report::read_contacts(&audit_log).is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A reverse lookup requires a pin under a name every node layer still allows, including
    /// after a policy edit during the upstream wait. A pin from a name carried only by dry-run
    /// does not qualify. Reverse names are matched case-insensitively.
    #[tokio::test]
    async fn a_reverse_lookup_follows_the_names_that_pinned_its_address() {
        use crate::egress_report::{Denial, Proto};
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let pinned = [Ipv4Addr::new(172, 16, 0, 68)];
        let name = "68.0.16.172.in-addr.arpa";
        let ptr = |name: &str| dns_question(9, name, 12);
        let corp = || Egress::restricted(&[], &["corp.example.com".into()]).unwrap();
        let denial = || Denial {
            proto: Proto::Dns,
            target: name.into(),
            count: 1,
        };
        let dir = std::env::temp_dir().join(format!("vk-dns-ptr-follow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let guard = Arc::new(EgressGuard::new(corp(), DNS_TEST_LAN.gateway));
        assert!(guard.record_if_allowed(guest, "wab.corp.example.com", &pinned, 60));
        assert_eq!(
            lookup(&guard, guest, ptr("68.0.16.172.IN-ADDR.ARPA")).await,
            (Some(0), true)
        );
        guard.replace_policy(Egress::restricted(&[], &["other.example".into()]).unwrap());
        assert_eq!(
            lookup(&guard, guest, ptr(name)).await,
            (Some(RCODE_NXDOMAIN), false)
        );

        // The edit lands while the upstream holds the query.
        let log = dir.join("changed.log");
        let guard = Arc::new(
            EgressGuard::new(corp(), DNS_TEST_LAN.gateway).with_denied_log(Some(log.clone())),
        );
        assert!(guard.record_if_allowed(guest, "wab.corp.example.com", &pinned, 60));
        let edit = {
            let guard = guard.clone();
            move || guard.replace_policy(Egress::restricted(&[], &[]).unwrap())
        };
        let (reply, forwarded) =
            exchange(&guard, guest, ptr(name), HashMap::new(), pinned[0], edit).await;
        assert!(forwarded.is_some());
        assert_eq!(reply.expect("an answer")[3] & 0x0f, RCODE_NXDOMAIN);
        assert_eq!(crate::egress_report::read_since(&log, 0).0, [denial()]);

        // Dry-run pins a name the node layer refuses; that pin does not admit the reverse
        // lookup, which is carried as a would-be denial.
        let log = dir.join("dry.log");
        let dry = Arc::new(
            EgressGuard::new(corp(), DNS_TEST_LAN.gateway)
                .with_denied_log(Some(log.clone()))
                .with_dry_run(true),
        );
        assert!(!dry.record_if_allowed(guest, "x.other.example", &pinned, 60));
        assert_eq!(lookup(&dry, guest, ptr(name)).await, (Some(0), true));
        assert_eq!(crate::egress_report::read_since(&log, 0).0, [denial()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reverse_lookups_on_the_lan_are_answered_locally_under_any_policy() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let dir = std::env::temp_dir().join(format!("vk-dns-lan-ptr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("denied.log");
        let hosts = HashMap::from([
            ("redis".to_string(), Ipv4Addr::new(192, 168, 231, 3)),
            ("cache".to_string(), Ipv4Addr::new(192, 168, 231, 3)),
        ]);
        let enforce = Arc::new(
            EgressGuard::new(Egress::restricted(&[], &[]).unwrap(), DNS_TEST_LAN.gateway)
                .with_denied_log(Some(log.clone())),
        );
        let open = Arc::new(EgressGuard::new(Egress::AllowAll, DNS_TEST_LAN.gateway));
        for guard in [&enforce, &open] {
            let ask = |name: &str, qtype| {
                exchange(
                    guard,
                    guest,
                    dns_question(4, name, qtype),
                    hosts.clone(),
                    Ipv4Addr::new(10, 0, 0, 1),
                    || {},
                )
            };
            // A service's address: its names, sorted, as PTR records.
            let (reply, forwarded) = ask("3.231.168.192.in-addr.arpa", 12).await;
            let reply = reply.expect("answered");
            assert!(forwarded.is_none());
            assert_eq!(reply[3] & 0x0f, 0);
            assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 2); // ANCOUNT
            let (_, _, qend) = parse_question(&reply).unwrap();
            let ptr = |name: &str| {
                let mut rr = vec![0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 1, 0x2c, 0];
                rr.push(name.len() as u8 + 2);
                rr.push(name.len() as u8);
                rr.extend_from_slice(name.as_bytes());
                rr.push(0);
                rr
            };
            assert_eq!(reply[qend..], [ptr("cache"), ptr("redis")].concat());
            // Another type for that name: NODATA.
            let (reply, forwarded) = ask("3.231.168.192.in-addr.arpa", 1).await;
            let reply = reply.expect("answered");
            assert!(forwarded.is_none());
            assert_eq!((reply[3] & 0x0f, reply[7]), (0, 0));
            // A LAN address nothing is named at, the gateway's included: NXDOMAIN.
            for name in ["4.231.168.192.in-addr.arpa", "1.231.168.192.in-addr.arpa"] {
                let (reply, forwarded) = ask(name, 12).await;
                assert_eq!(reply.map(|r| r[3] & 0x0f), Some(RCODE_NXDOMAIN));
                assert!(forwarded.is_none());
            }
        }
        // None of it is a denial; an address off the LAN still is.
        assert!(crate::egress_report::read_since(&log, 0).0.is_empty());
        let off_lan = dns_question(4, "3.231.168.10.in-addr.arpa", 12);
        assert_eq!(
            lookup(&enforce, guest, off_lan.clone()).await,
            (Some(RCODE_NXDOMAIN), false)
        );
        assert_eq!(crate::egress_report::read_since(&log, 0).0.len(), 1);
        assert_eq!(lookup(&open, guest, off_lan).await, (Some(0), true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// More service names at one address than fit a 512-byte answer: as many as fit, whole
    /// records only, and TC never set — the gateway has no TCP resolver to retry against.
    #[test]
    fn a_local_ptr_answer_is_capped_at_512_bytes_without_tc() {
        let addr = Ipv4Addr::new(192, 168, 231, 3);
        let hosts: HashMap<String, Ipv4Addr> = (0..40)
            .map(|i| (format!("service-with-a-long-name-{i:02}"), addr))
            .collect();
        let q = dns_question(4, "3.231.168.192.in-addr.arpa", 12);
        let reply = local_answer(&q, &hosts, DNS_TEST_LAN).expect("answered");
        assert!(reply.len() <= DNS_UDP_CLASSIC, "{} bytes", reply.len());
        assert_eq!(reply[2] & 0x02, 0, "TC clear");
        let ancount = u16::from_be_bytes([reply[6], reply[7]]);
        let (_, _, qend) = parse_question(&reply).unwrap();
        // Each record: 12 bytes of header, then the name in wire form.
        let record = 12 + encode_name("service-with-a-long-name-00").unwrap().len();
        assert_eq!(reply.len(), qend + usize::from(ancount) * record);
        assert!(
            reply.len() + record > DNS_UDP_CLASSIC,
            "no room was left unused"
        );
        assert!(ancount > 0 && usize::from(ancount) < hosts.len());

        let few: HashMap<String, Ipv4Addr> = hosts.into_iter().take(3).collect();
        let reply = local_answer(&q, &few, DNS_TEST_LAN).expect("answered");
        assert_eq!(reply[2] & 0x02, 0, "TC clear");
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 3);
    }

    /// Special-use names are answered by the switch under any policy: nothing reaches the
    /// upstream, and nothing is recorded as a denial or a contact.
    #[tokio::test]
    async fn special_use_names_are_answered_locally_under_any_policy() {
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let dir = std::env::temp_dir().join(format!("vk-dns-special-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let closed = || Egress::restricted(&[], &[]).unwrap();
        for (tag, policy, dry_run, hub, hub_dry_run) in [
            ("open", Egress::AllowAll, false, None, Vec::new()),
            ("enforce", closed(), false, None, Vec::new()),
            ("dry", closed(), true, None, Vec::new()),
            // Only the hub's layer restricts.
            ("hub", Egress::AllowAll, false, Some(closed()), Vec::new()),
            (
                "hub-dry",
                Egress::AllowAll,
                false,
                None,
                vec![("trial".into(), closed())],
            ),
        ] {
            let (denied_log, audit_log) = (
                dir.join(format!("{tag}-denied.log")),
                dir.join(format!("{tag}-audit.log")),
            );
            let guard = Arc::new(
                EgressGuard::new(policy, DNS_TEST_LAN.gateway)
                    .with_denied_log(Some(denied_log.clone()))
                    .with_audit_log(Some(audit_log.clone()))
                    .with_dry_run(dry_run)
                    .with_hub(hub, hub_dry_run),
            );
            let ask = |name: &str, qtype| {
                let guard = guard.clone();
                let query = dns_question(9, name, qtype);
                async move {
                    let (reply, forwarded) = exchange(
                        &guard,
                        guest,
                        query,
                        HashMap::new(),
                        Ipv4Addr::new(10, 0, 0, 1),
                        || {},
                    )
                    .await;
                    assert!(forwarded.is_none(), "{tag}: forwarded");
                    reply.expect("handle_dns answers the guest")
                }
            };
            for name in ["invalid", "x.Invalid", "X.INVALID", "a.b.invalid"] {
                for qtype in [1, 28, 12] {
                    let reply = ask(name, qtype).await;
                    assert_eq!(reply[3] & 0x0f, RCODE_NXDOMAIN, "{tag}: {name}");
                }
            }
            for name in ["localhost", "db.localhost", "DB.LocalHost"] {
                let query = dns_question(9, name, 1);
                let reply = ask(name, 1).await;
                assert_eq!(reply[3] & 0x0f, 0, "{tag}: {name}");
                assert_eq!(
                    parse_a_records(&reply, &query, name).0,
                    vec![Ipv4Addr::LOCALHOST],
                    "{tag}: {name}"
                );
                let reply = ask(name, 28).await;
                assert_eq!(
                    (reply[3] & 0x0f, &reply[6..8]),
                    (0, &[0, 1][..]),
                    "{tag}: {name}"
                );
                // The answer's type, past the echoed question and the answer's owner pointer.
                let rtype = query.len() + 2;
                assert_eq!(&reply[rtype..rtype + 2], &[0, 28], "{tag}: {name}");
                assert!(
                    reply.ends_with(&std::net::Ipv6Addr::LOCALHOST.octets()),
                    "{tag}: {name}"
                );
                // TXT, then ANY: NODATA
                for qtype in [16, 255] {
                    let reply = ask(name, qtype).await;
                    assert_eq!(
                        (reply[3] & 0x0f, &reply[6..8]),
                        (0, &[0, 0][..]),
                        "{tag}: {name} {qtype}"
                    );
                }
            }
            for name in ["localhost", "x.invalid"] {
                let mut query = dns_question(9, name, 1);
                query[2] |= 5 << 3; // UPDATE
                let (reply, forwarded) = exchange(
                    &guard,
                    guest,
                    query,
                    HashMap::new(),
                    Ipv4Addr::new(10, 0, 0, 1),
                    || {},
                )
                .await;
                assert!(forwarded.is_none(), "{tag}: {name}: forwarded");
                let reply = reply.expect("handle_dns answers the guest");
                assert_eq!(reply[3] & 0x0f, RCODE_NOTIMP, "{tag}: {name}");
            }
            assert!(
                crate::egress_report::read_since(&denied_log, 0)
                    .0
                    .is_empty(),
                "{tag}"
            );
            assert!(
                crate::egress_report::read_contacts(&audit_log).is_empty(),
                "{tag}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn special_use_names_are_whole_labels() {
        for (name, want) in [
            ("invalid", Some(SpecialUse::Invalid)),
            ("x.invalid", Some(SpecialUse::Invalid)),
            ("localhost", Some(SpecialUse::Localhost)),
            ("a.b.localhost", Some(SpecialUse::Localhost)),
            ("notinvalid", None),
            ("mylocalhost", None),
            ("invalid.example", None),
            ("localhost.localdomain", None),
            ("printer.local", None),
            ("x.test", None),
        ] {
            assert_eq!(SpecialUse::of(name), want, "{name}");
        }
    }

    #[test]
    fn reverse_v4_reads_only_a_canonical_full_address() {
        assert_eq!(
            reverse_v4("3.231.168.192.in-addr.arpa"),
            Some(Ipv4Addr::new(192, 168, 231, 3))
        );
        assert_eq!(
            reverse_v4("0.0.0.10.in-addr.arpa"),
            Some(Ipv4Addr::new(10, 0, 0, 0))
        );
        for name in [
            "231.168.192.in-addr.arpa",     // a zone, not an address
            "1.3.231.168.192.in-addr.arpa", // five octets
            "03.231.168.192.in-addr.arpa",  // not canonical
            "256.231.168.192.in-addr.arpa",
            "3.231.168.192.ip6.arpa",
            "in-addr.arpa",
        ] {
            assert_eq!(reverse_v4(name), None, "{name}");
        }
    }

    #[test]
    fn parse_question_takes_service_style_names() {
        let q = dns_question(1, "_sip._tcp.Corp-1.example", 33);
        assert_eq!(
            parse_question(&q),
            Some(("_sip._tcp.corp-1.example".into(), 33, q.len()))
        );
        // The longest name DNS allows still parses.
        let name = format!("{}.{}", vec!["a".repeat(63); 3].join("."), "a".repeat(61));
        let q = dns_question(1, &name, 1);
        assert_eq!(parse_question(&q).map(|(n, ..)| n.len()), Some(253));
    }

    #[test]
    fn rate_limiter_admits_a_budget_per_window() {
        let limiter = RateLimiter::new(Duration::from_secs(30), 2);
        let t0 = Instant::now();
        assert_eq!(limiter.admit(t0), Some(0));
        assert_eq!(limiter.admit(t0 + Duration::from_secs(1)), Some(0));
        assert_eq!(limiter.admit(t0 + Duration::from_secs(2)), None);
        assert_eq!(limiter.admit(t0 + Duration::from_secs(3)), None);
        // A new window: admitted again, carrying the count dropped.
        let t1 = t0 + Duration::from_secs(31);
        assert_eq!(limiter.admit(t1), Some(2));
        assert_eq!(limiter.admit(t1), Some(0));
        assert_eq!(limiter.admit(t1), None);
    }

    /// Every DNS denial is recorded, however many the guest makes: each name once, its repeats
    /// counted as they are written out, and names past [`DNS_DENIED_NAMES`] under
    /// [`DNS_DENIED_MORE`]. Only the log is rate-limited.
    #[test]
    fn dns_denials_are_all_recorded_in_bounded_storage() {
        use crate::egress_report::Proto;
        let dir = std::env::temp_dir().join(format!("vk-dns-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("denied.log");
        let guard = EgressGuard::new(Egress::restricted(&[], &[]).unwrap(), DNS_TEST_LAN.gateway)
            .with_denied_log(Some(log.clone()));
        let names = DNS_DENIED_NAMES + 10;
        let round = || {
            for i in 0..names {
                guard.deny_dns(
                    Ipv4Addr::new(10, 0, 0, 2),
                    &format!("n{i}.example"),
                    false,
                    || format!("dns refused: n{i}"),
                );
            }
        };
        round();
        let denials = crate::egress_report::read_since(&log, 0).0;
        assert_eq!(denials.len(), DNS_DENIED_NAMES + 1);
        assert_eq!(denials[0].target, "n0.example");
        assert_eq!(denials[DNS_DENIED_NAMES].target, DNS_DENIED_MORE);
        assert!(denials.iter().all(|d| d.count == 1));
        guard.flush_dns_denials();
        round();
        round();
        guard.flush_dns_denials();
        let flushed = crate::egress_report::read_since(&log, 0).0;
        let count = |target: &str| -> u64 {
            flushed
                .iter()
                .filter(|d| d.target == target)
                .map(|d| d.count)
                .sum()
        };
        assert_eq!(count("n0.example"), 3);
        assert_eq!(count(&format!("n{}.example", DNS_DENIED_NAMES - 1)), 3);
        assert_eq!(count(&format!("n{DNS_DENIED_NAMES}.example")), 0);
        assert_eq!(count(DNS_DENIED_MORE), 30);
        assert_eq!(
            flushed.iter().map(|d| d.count).sum::<u64>(),
            3 * names as u64
        );
        // Written out once: a flush with nothing new adds nothing.
        guard.flush_dns_denials();
        assert_eq!(crate::egress_report::read_since(&log, 0).0, flushed);
        assert!(flushed.iter().all(|d| d.proto == Proto::Dns));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `query` with an EDNS OPT record appended: UDP size `size`, version `version`, the DO
    /// bit per `dnssec_ok`, and `options` as its RDATA.
    fn with_opt(
        mut query: Vec<u8>,
        size: u16,
        version: u8,
        dnssec_ok: bool,
        options: &[u8],
    ) -> Vec<u8> {
        query[11] += 1; // ARCOUNT
        query.extend_from_slice(&[0, 0, 41]);
        query.extend_from_slice(&size.to_be_bytes());
        query.extend_from_slice(&[0, version, if dnssec_ok { 0x80 } else { 0 }, 0]);
        query.extend_from_slice(&(options.len() as u16).to_be_bytes());
        query.extend_from_slice(options);
        query
    }

    #[test]
    fn minimal_query_keeps_only_the_question_and_the_edns_basics() {
        let minimal = |q: &[u8]| minimal_query(q, parse_question(q).unwrap().2);
        let plain = dns_question(0x1234, "git.corp.example.com", 1);
        assert_eq!(minimal(&plain), Some(plain.clone()));

        // Header bits other than RD, AD and CD are cleared.
        let mut bits = plain.clone();
        bits[2] |= 0x06; // AA, TC
        bits[3] |= 0x70 | 0x0f; // Z, AD, CD, an rcode
        let mut expected = plain.clone();
        expected[3] = 0x30; // AD, CD
        assert_eq!(minimal(&bits), Some(expected));

        // EDNS: the size clamped, DO kept, the version and the options dropped.
        let cookie = [0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let opt = with_opt(plain.clone(), 4096, 1, true, &cookie);
        assert_eq!(
            minimal(&opt),
            Some(with_opt(plain.clone(), EDNS_UDP_MAX, 0, true, &[]))
        );
        let small = with_opt(plain.clone(), 512, 0, false, &[]);
        assert_eq!(minimal(&small), Some(small.clone()));

        // Anything else has no minimal form.
        let opcode = |op: u8| {
            let mut q = plain.clone();
            q[2] |= op << 3;
            q
        };
        let mut response = plain.clone();
        response[2] |= 0x80;
        let mut answer = plain.clone();
        answer[7] = 1;
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1]);
        let mut authority = plain.clone();
        authority[9] = 1;
        authority.extend_from_slice(&[0, 0, 2, 0, 1, 0, 0, 0, 60, 0, 1, 0]);
        let mut not_opt = plain.clone();
        not_opt[11] = 1;
        not_opt.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, b'x']);
        let mut two_opts = with_opt(
            with_opt(plain.clone(), 1232, 0, false, &[]),
            1232,
            0,
            false,
            &[],
        );
        two_opts[11] = 2;
        let mut trailing = plain.clone();
        trailing.push(0);
        let mut opt_trailing = with_opt(plain.clone(), 1232, 0, false, &[]);
        opt_trailing.push(0);
        let mut opt_short = with_opt(plain.clone(), 1232, 0, false, &cookie);
        opt_short.pop();
        for (what, q) in [
            ("NOTIFY", opcode(4)),
            ("UPDATE", opcode(5)),
            ("IQUERY", opcode(1)),
            ("a response", response),
            ("an answer", answer),
            ("an authority record", authority),
            ("an additional record that is not OPT", not_opt),
            ("two additional records", two_opts),
            ("trailing bytes", trailing),
            ("bytes after the OPT", opt_trailing),
            ("an OPT cut short", opt_short),
        ] {
            assert_eq!(minimal(&q), None, "{what}");
        }
    }

    #[tokio::test]
    async fn an_allowlist_forwards_only_the_rebuilt_query() {
        use crate::egress_report::{Denial, Proto};
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let dir = std::env::temp_dir().join(format!("vk-dns-minimal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let allowlist = || Egress::restricted(&[], &["corp.example.com".into()]).unwrap();
        let ask = |guard: &Arc<EgressGuard>, query: Vec<u8>| {
            let hosts = HashMap::from([("redis".to_string(), Ipv4Addr::new(192, 168, 231, 9))]);
            let guard = guard.clone();
            async move {
                let (reply, forwarded) = exchange(
                    &guard,
                    guest,
                    query,
                    hosts,
                    Ipv4Addr::new(10, 0, 0, 1),
                    || {},
                )
                .await;
                (reply.map(|r| r[3] & 0x0f), forwarded)
            }
        };
        let plain = dns_question(3, "git.corp.example.com", 1);
        let opcode = |q: &[u8], op: u8| {
            let mut q = q.to_vec();
            q[2] |= op << 3;
            q
        };
        let mut extra = plain.clone();
        extra[11] = 1;
        extra.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, b'x']);
        let cookie = [0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let opt = with_opt(plain.clone(), 4096, 0, true, &cookie);
        let nonstandard = Denial {
            proto: Proto::Dns,
            target: NONSTANDARD_QUERY.into(),
            count: 1,
        };

        // Enforced: a plain query goes as it is, an OPT stripped of its options; UPDATE and
        // NOTIFY are NOTIMP and another shape REFUSED, none of them forwarded and all
        // recorded — but for a service name, answered NOTIMP by the switch itself.
        let log = dir.join("enforce.log");
        let enforce = Arc::new(
            EgressGuard::new(allowlist(), DNS_TEST_LAN.gateway).with_denied_log(Some(log.clone())),
        );
        assert_eq!(
            ask(&enforce, plain.clone()).await,
            (Some(0), Some(plain.clone()))
        );
        assert_eq!(
            ask(&enforce, opt.clone()).await,
            (
                Some(0),
                Some(with_opt(plain.clone(), EDNS_UDP_MAX, 0, true, &[]))
            )
        );
        for (q, rcode) in [
            (opcode(&plain, 5), RCODE_NOTIMP),
            (opcode(&plain, 4), RCODE_NOTIMP),
            (opcode(&dns_question(4, "redis", 1), 4), RCODE_NOTIMP),
            (extra.clone(), RCODE_REFUSED),
        ] {
            assert_eq!(ask(&enforce, q).await, (Some(rcode), None));
        }
        enforce.flush_dns_denials();
        let repeats = Denial {
            count: 2,
            ..nonstandard.clone()
        };
        assert_eq!(
            crate::egress_report::read_since(&log, 0).0,
            [nonstandard.clone(), repeats]
        );

        // Dry-run: the guest's own bytes are forwarded, and the would-be refusal recorded.
        let log = dir.join("dry.log");
        let dry = Arc::new(
            EgressGuard::new(allowlist(), DNS_TEST_LAN.gateway)
                .with_denied_log(Some(log.clone()))
                .with_dry_run(true),
        );
        assert_eq!(ask(&dry, opt.clone()).await, (Some(0), Some(opt.clone())));
        assert_eq!(
            ask(&dry, extra.clone()).await,
            (Some(0), Some(extra.clone()))
        );
        assert_eq!(
            crate::egress_report::read_since(&log, 0).0,
            vec![nonstandard]
        );

        // Unrestricted: forwarded as sent. A NOTIFY for a service name or a reverse name on
        // the LAN is NOTIMP from the switch under any policy, never forwarded.
        let open = Arc::new(EgressGuard::new(Egress::AllowAll, DNS_TEST_LAN.gateway));
        for q in [opt, extra] {
            assert_eq!(ask(&open, q.clone()).await, (Some(0), Some(q)));
        }
        for guard in [&open, &dry, &enforce] {
            for name in ["redis", "9.231.168.192.in-addr.arpa"] {
                let notify = opcode(&dns_question(4, name, 1), 4);
                assert_eq!(
                    ask(guard, notify).await,
                    (Some(RCODE_NOTIMP), None),
                    "{name}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A truncated upstream answer recovered whole over TCP goes to the guest whole where its
    /// own query offered room for it: the gateway has no TCP resolver to retry on.
    #[test]
    fn a_recovered_answer_reaches_the_guest_where_it_fits() {
        let plain = dns_question(3, "git.corp.example.com", 1);
        let qend = parse_question(&plain).unwrap().2;
        let size = |q: &[u8]| guest_udp_size(q, qend);
        assert_eq!(size(&plain), DNS_UDP_CLASSIC);
        assert_eq!(size(&with_opt(plain.clone(), 4096, 0, false, &[])), 4096);
        assert_eq!(size(&with_opt(plain.clone(), 100, 0, false, &[])), 512);
        assert_eq!(
            size(&with_opt(plain.clone(), u16::MAX, 0, false, &[])),
            usize::from(MTU) - 28
        );
        let mut answered = with_opt(plain.clone(), 4096, 0, false, &[]);
        answered[7] = 1; // an answer record where the OPT is looked for
        assert_eq!(size(&answered), DNS_UDP_CLASSIC);

        let answer = |full: Option<usize>| UpstreamAnswer {
            reply: vec![1; 1200],
            full: full.map(|n| vec![2; n]),
            degraded: None,
        };
        assert_eq!(answer(Some(3000)).for_guest(4096), vec![2; 3000]);
        assert_eq!(answer(Some(3000)).for_guest(1232), vec![1; 1200]);
        assert_eq!(answer(None).for_guest(4096), vec![1; 1200]);
    }

    #[test]
    fn a_refusal_echoes_the_opcode_and_claims_no_authority() {
        let mut query = dns_question(0xbeef, "x.example", 1);
        query[2] |= 5 << 3; // UPDATE
        let (_, _, qend) = parse_question(&query).unwrap();
        for rcode in [RCODE_NOTIMP, RCODE_REFUSED] {
            let resp = dns_error(&query, qend, rcode);
            assert_eq!(resp[2], 0x80 | (5 << 3) | 0x01); // QR, opcode, RD; AA clear
            assert_eq!(resp[3] & 0x0f, rcode);
        }
        assert_eq!(nonstandard_rcode(&query), RCODE_NOTIMP);
        assert_eq!(nonstandard_rcode(&dns_question(1, "x", 1)), RCODE_REFUSED);
    }

    #[test]
    fn refused_header_echoes_the_id_opcode_and_rd_only() {
        let mut q = dns_question(0xbeef, "x", 1);
        q[2] |= 0x06; // AA and TC set by the guest: not echoed
        let r = dns_refused_header(&q).unwrap();
        assert_eq!(
            r,
            [
                0xbe,
                0xef,
                0x81,
                0x80 | RCODE_REFUSED,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ]
        );
        assert!(dns_refused_header(&q[..11]).is_none());
    }

    #[test]
    fn the_host_is_never_dialled_at_loopback_or_link_local() {
        let refused = |s: &str| refuse_unroutable("test", s.parse().unwrap());
        assert!(refused("127.0.0.1:2375"));
        assert!(refused("169.254.169.254:80"));
        assert!(refused("169.254.169.254:53"));
        assert!(refused("[::1]:22"));
        assert!(refused("[fe80::1]:22"));
        assert!(refused("[::ffff:127.0.0.1]:22"));
        assert!(refused("[::]:53"));
        assert!(!refused("10.1.2.3:443"));
        assert!(!refused("[2001:db8::1]:443"));
        assert!(!refused("1.1.1.1:53"));

        // Under the default open policy, a loopback SYN-ACK gets a RST just like a SYN.
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let guard = EgressGuard::new(Egress::new(&[], &[]).unwrap(), gw);
        let mut synack = Vec::new();
        etherparse::PacketBuilder::ipv4(guest.octets(), [127, 0, 0, 1], 64)
            .tcp(44444, 2375, 1, 64240)
            .syn()
            .ack(99)
            .write(&mut synack, &[])
            .unwrap();
        assert!(
            guard
                .reject_denied_syn(&synack, [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc])
                .is_some(),
            "a SYN-ACK to loopback must be refused"
        );
    }

    #[test]
    fn unroutable_covers_reserved_space_but_not_the_lan() {
        let u = |s: &str| unroutable(s.parse().unwrap());
        // RFC 5737 documentation ranges — what a test dials when it wants nowhere.
        assert!(u("192.0.2.1"));
        assert!(u("198.51.100.1"));
        assert!(u("203.0.113.1"));
        assert!(u("0.0.0.0"));
        assert!(u("0.1.2.3"));
        assert!(u("127.0.0.1"));
        assert!(u("169.254.1.1"));
        assert!(u("224.0.0.1"));
        assert!(u("255.255.255.255"));
        // The LAN and the internet must keep working: a guest reaching either is the point.
        assert!(!u("10.1.2.3"));
        assert!(!u("192.168.1.254"));
        assert!(!u("172.16.0.1"));
        assert!(!u("1.1.1.1"));
    }

    #[tokio::test]
    async fn connect_egress_never_hangs_on_unreachable() {
        // 192.0.2.1 is TEST-NET-1 (RFC 5737): guaranteed unroutable, so the dial either
        // black-holes (our timeout bounds it) or fails fast with a routing error. Either
        // way connect_egress must return an error well within the OS default connect
        // timeout (~127 s) — this is the fail-fast that stops a dead backend hanging the
        // guest. The bound leaves a loaded host tens of seconds past the 300 ms dial.
        let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let start = Instant::now();
        let res = connect_egress(target, Duration::from_millis(300)).await;
        assert!(res.is_err(), "unreachable dial must error, not connect");
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "dial must fail fast, took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn mac_roundtrip() {
        assert_eq!(
            parse_mac("52:54:00:d2:f0:01"),
            Some([0x52, 0x54, 0x00, 0xd2, 0xf0, 0x01])
        );
        assert_eq!(
            parse_mac("aa:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
    }

    #[test]
    fn mac_rejects_malformed() {
        assert_eq!(parse_mac("52:54:00:d2:f0"), None); // too few
        assert_eq!(parse_mac("52:54:00:d2:f0:01:02"), None); // too many
        assert_eq!(parse_mac("52:54:00:zz:f0:01"), None); // non-hex
    }

    #[test]
    fn egress_allowlist() {
        let e = Egress::new(
            &["10.0.0.0/8".into(), "192.168.231.1/32".into()],
            &["corp.example.com".into(), ".github.com".into()],
        )
        .unwrap();
        // direct-egress IP allowlist (unscoped rules => any port)
        assert!(e.allows_ip("10.1.2.3".parse().unwrap(), 443));
        assert!(e.allows_ip("192.168.231.1".parse().unwrap(), 22));
        assert!(!e.allows_ip("8.8.8.8".parse().unwrap(), 443));
        assert!(!e.allows_ip("::1".parse().unwrap(), 443)); // v6 denied under an allowlist
        // proxy host allowlist (suffix-anchored)
        assert!(e.allows_host("gitlab.corp.example.com"));
        assert!(e.allows_host("corp.example.com"));
        assert!(e.allows_host("api.github.com"));
        assert!(!e.allows_host("evil.com"));
        assert!(!e.allows_host("corp.example.com.evil.com")); // not a real suffix match
        // no rules => allow all (the dev default)
        assert!(matches!(Egress::new(&[], &[]).unwrap(), Egress::AllowAll));
        let any = Egress::default();
        assert!(any.allows_ip("8.8.8.8".parse().unwrap(), 443) && any.allows_host("evil.com"));
    }

    #[test]
    fn restricted_empty_denies_everything() {
        // `restricted` never collapses to AllowAll — an empty allowlist is deny-all,
        // unlike `new` (the dev default) which treats empty as unrestricted.
        let deny = Egress::restricted(&[], &[]).unwrap();
        assert!(matches!(deny, Egress::Allow { .. }));
        assert!(!deny.allows_host("anything.com"));
        assert!(!deny.allows_ip("8.8.8.8".parse().unwrap(), 443));
    }

    #[test]
    fn an_entry_overlaps_a_policy_wider_narrower_or_beside_it() {
        let cap =
            Egress::restricted(&["10.0.0.0/8".into(), "192.168.0.0/16:443".into()], &[]).unwrap();
        // Narrower, wider, or the same: they share addresses.
        assert!(cap.overlaps_cidr("10.1.2.0/24").unwrap());
        assert!(cap.overlaps_cidr("10.1.2.3/32").unwrap());
        assert!(cap.overlaps_cidr("0.0.0.0/0").unwrap());
        // A sibling range shares none.
        assert!(!cap.overlaps_cidr("172.16.0.0/12").unwrap());
        // Ports: an unscoped entry or rule shares any port, two scoped ones only their own.
        assert!(cap.overlaps_cidr("192.168.1.0/24:443").unwrap());
        assert!(cap.overlaps_cidr("192.168.1.0/24").unwrap());
        assert!(!cap.overlaps_cidr("192.168.1.0/24:80").unwrap());
        assert!(cap.overlaps_cidr("10.0.0.0/8:80").unwrap());
        // An empty allowlist shares nothing; AllowAll everything.
        let none = Egress::restricted(&[], &[]).unwrap();
        assert!(!none.overlaps_cidr("10.0.0.0/8").unwrap() && none.names_none());
        assert!(Egress::AllowAll.overlaps_cidr("8.8.8.8/32").unwrap());
        assert!(!Egress::AllowAll.names_none());

        // Names: one under the other, either way, never a sibling or a mere tail.
        let names =
            Egress::restricted(&[], &["api.corp.example.com".into(), "crates.io".into()]).unwrap();
        assert!(names.overlaps_host("corp.example.com"));
        assert!(names.overlaps_host("v2.api.corp.example.com"));
        assert!(names.overlaps_host(".Crates.IO"));
        assert!(!names.overlaps_host("www.corp.example.com"));
        assert!(names.overlaps_host("io"));
        assert!(!names.overlaps_host("ates.io") && !names.overlaps_host("pypi.org"));
        assert!(!none.overlaps_host("crates.io") && Egress::AllowAll.overlaps_host("x.org"));
    }

    #[test]
    fn egress_ip_port_scoping() {
        // a port-scoped rule alongside an any-port rule
        let e = Egress::new(&["10.0.0.0/8:443".into(), "192.168.0.0/16".into()], &[]).unwrap();
        // port-scoped: only 443 to 10/8
        assert!(e.allows_ip("10.1.2.3".parse().unwrap(), 443));
        assert!(!e.allows_ip("10.1.2.3".parse().unwrap(), 22));
        // unscoped: any port to 192.168/16
        assert!(e.allows_ip("192.168.5.5".parse().unwrap(), 22));
        assert!(e.allows_ip("192.168.5.5".parse().unwrap(), 443));
        // a bare host with a port (implied /32)
        let h = Egress::new(&["1.2.3.4:5432".into()], &[]).unwrap();
        assert!(h.allows_ip("1.2.3.4".parse().unwrap(), 5432));
        assert!(!h.allows_ip("1.2.3.4".parse().unwrap(), 5433));
        // a bad port is rejected at parse time
        assert!(Egress::new(&["1.2.3.4:notaport".into()], &[]).is_err());
        // IPv6 is refused as such, not as a bad port or address
        for v6 in ["2001:db8::/32", "::1", "[::1]:443", "fe80::1%eth0"] {
            let msg = format!("{:#}", Egress::new(&[v6.into()], &[]).err().unwrap());
            assert!(msg.contains("IPv6 is refused"), "{v6}: {msg}");
        }
        // extra colons in an IPv4 entry do not imply IPv6
        for v4 in ["1.2.3.4:80:90", "10.0.0.0/8::443"] {
            let msg = format!("{:#}", Egress::new(&[v4.into()], &[]).err().unwrap());
            assert!(!msg.contains("IPv6"), "{v4}: {msg}");
        }
    }

    /// Bare DNS suffixes may have a leading dot. URLs, patterns and fully qualified
    /// names would match nothing, so errors reject them with the list's own name.
    #[test]
    fn allow_names_are_bare_dns_suffixes() {
        let ok = |n: &str| check_allow_names(&[n.to_string()], "--allow-name").is_ok();
        assert!(ok("debian.org") && ok(".debian.org") && ok("localhost"));
        assert!(check_allow_names(&[], "--allow-name").is_ok());
        for bad in [
            "",
            ".",
            "debian.org.",
            "*.debian.org",
            "https://debian.org",
            "debian.org:443",
            "user@debian.org",
            "debian .org",
        ] {
            let msg = check_allow_names(&["ok.example".into(), bad.into()], "--allow-name")
                .unwrap_err()
                .to_string();
            assert!(
                msg.starts_with("--allow-name ") && msg.contains("DNS suffix"),
                "{bad:?}: {msg}"
            );
            // Egress files, `vk switch --allow-name` and executor caps use this parser
            // and must reject the same names as the flags.
            assert!(Egress::restricted(&[], &[bad.into()]).is_err(), "{bad:?}");
            assert!(Egress::new(&[], &[bad.into()]).is_err(), "{bad:?}");
        }
        let ip = format!(
            "{:#}",
            check_allowlist(&["10.0.0.0/33".into()], &[], "--x-ip", "--x-name").unwrap_err()
        );
        assert!(ip.starts_with("--x-ip"), "{ip}");
        let name = check_allowlist(&[], &["*.a.com".into()], "--x-ip", "--x-name")
            .unwrap_err()
            .to_string();
        assert!(name.starts_with("--x-name "), "{name}");
    }

    #[test]
    fn parse_a_records_extracts_ips_and_ttl() {
        // header (qd=1, an=1) + question (a. A IN) + answer (A IN ttl=300 -> the IP)
        let msg: Vec<u8> = vec![
            0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, // header
            1, b'a', 0, 0, 1, 0, 1, // question "a" A IN
            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 93, 184, 216, 34, // answer
        ];
        let query = &msg[..19];
        let (ips, ttl) = parse_a_records(&msg, query, "a");
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
        assert_eq!(ttl, 300);
        assert!(parse_a_records(&[0u8; 12], query, "a").0.is_empty()); // no answers
        // Not the question asked, not the query's id, not a NOERROR response: nothing.
        assert!(parse_a_records(&msg, query, "b").0.is_empty());
        let mut other_id = msg.clone();
        other_id[1] = 1;
        assert!(parse_a_records(&other_id, query, "a").0.is_empty());
        let mut servfail = msg.clone();
        servfail[3] |= RCODE_SERVFAIL;
        assert!(parse_a_records(&servfail, query, "a").0.is_empty());
    }

    /// A response holding `records`, each `(owner, type, ttl, rdata)` with names uncompressed,
    /// to the A query `dns_question(7, qname, 1)`.
    fn answer_of(qname: &str, records: &[(&str, u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut msg = dns_question(7, qname, 1);
        msg[2] |= 0x80;
        msg[7] = records.len() as u8;
        for (owner, rtype, ttl, rdata) in records {
            msg.extend(encode_name(owner).unwrap());
            msg.extend(rtype.to_be_bytes());
            msg.extend([0, 1]);
            msg.extend(ttl.to_be_bytes());
            msg.extend((rdata.len() as u16).to_be_bytes());
            msg.extend(rdata);
        }
        msg
    }

    /// Only the A records the question's CNAME chain reaches are pinned, whatever order they
    /// come in and however their names are compressed; the chain's aliases need not be
    /// allowed names, and their TTLs bound the pin's.
    #[test]
    fn parse_a_records_follows_the_cname_chain_only() {
        let q = "github.com";
        let query = dns_question(7, q, 1);
        let cname = |target: &str| encode_name(target).unwrap();
        let a = |o: [u8; 4]| o.to_vec();
        let msg = answer_of(
            q,
            &[
                ("cdn.fastly.example", 1, 300, a([151, 101, 1, 1])),
                ("evil.example", 1, 300, a([6, 6, 6, 6])),
                ("GitHub.com", 5, 120, cname("edge.github.example")),
                ("edge.github.example", 5, 600, cname("cdn.fastly.example")),
                ("cdn.fastly.example", 1, 300, a([151, 101, 2, 1])),
            ],
        );
        let (ips, ttl) = parse_a_records(&msg, &query, q);
        assert_eq!(
            ips,
            vec![Ipv4Addr::new(151, 101, 1, 1), Ipv4Addr::new(151, 101, 2, 1)]
        );
        assert_eq!(ttl, 120, "the shortest of the chain's TTLs");

        // A record owned by no name the question leads to is not pinned.
        let msg = answer_of(q, &[("evil.example", 1, 300, a([6, 6, 6, 6]))]);
        assert!(parse_a_records(&msg, &query, q).0.is_empty());

        // Compression pointers into the question and into an earlier record are followed.
        let mut msg = dns_question(7, q, 1);
        msg[2] |= 0x80;
        msg[7] = 2;
        msg.extend([
            0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 4, b'e', b'd', b'g', b'e',
        ]);
        let edge = msg.len() - 5; // the target's first label
        msg.extend([0xc0, 0x0c]); // ... ".github.com": edge.github.com
        let fix = msg.len() - 8;
        msg[fix] = 7; // RDLENGTH counts the pointer too
        msg.extend([
            0xc0, edge as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 140, 82, 1, 1,
        ]);
        assert_eq!(
            parse_a_records(&msg, &query, q).0,
            vec![Ipv4Addr::new(140, 82, 1, 1)]
        );

        // A loop, or a name aliased two ways, pins nothing past it.
        let msg = answer_of(
            q,
            &[
                (q, 5, 60, cname("x.example")),
                ("x.example", 5, 60, cname(q)),
                ("x.example", 1, 60, a([1, 2, 3, 4])),
            ],
        );
        assert_eq!(
            parse_a_records(&msg, &query, q).0,
            vec![Ipv4Addr::new(1, 2, 3, 4)]
        );
        let msg = answer_of(
            q,
            &[
                (q, 5, 60, cname("x.example")),
                (q, 5, 60, cname("y.example")),
                ("x.example", 1, 60, a([1, 2, 3, 4])),
                ("y.example", 1, 60, a([5, 6, 7, 8])),
            ],
        );
        assert!(parse_a_records(&msg, &query, q).0.is_empty());
        // A pointer loop in a name ends the parse.
        let mut msg = dns_question(7, q, 1);
        msg[2] |= 0x80;
        msg[7] = 1;
        let at = msg.len();
        msg.extend([0xc0, at as u8, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert!(parse_a_records(&msg, &query, q).0.is_empty());
    }

    #[test]
    fn egress_guard_pins_and_blocks() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let g = EgressGuard::new(Egress::new(&[], &["corp.example.com".into()]).unwrap(), gw);
        let corp: SocketAddr = "10.20.30.40:443".parse().unwrap();
        assert!(!g.allows(src, corp)); // not resolved yet
        // resolver pinned it for this src
        assert!(g.record_if_allowed(
            src,
            "git.corp.example.com",
            &[Ipv4Addr::new(10, 20, 30, 40)],
            300
        ));
        assert!(g.allows(src, corp)); // now allowed
        assert!(!g.allows(src, "8.8.8.8:443".parse().unwrap())); // unrelated dst
        assert!(!g.allows(src, "8.8.8.8:53".parse().unwrap())); // DNS forced through the switch
        // a different source does NOT inherit src's pin (per-source isolation)
        let other = Ipv4Addr::new(192, 168, 231, 3);
        assert!(!g.allows(other, corp));
        // An allowed name answering loopback or link-local pins neither: the policy never
        // grants an unroutable address. Its routable answers are still pinned.
        assert!(g.record_if_allowed(
            src,
            "evil.corp.example.com",
            &[
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(169, 254, 169, 254),
                Ipv4Addr::new(10, 20, 30, 41)
            ],
            300
        ));
        assert!(g.allows(src, "10.20.30.41:443".parse().unwrap()));
        assert!(!g.allows(src, "127.0.0.1:2375".parse().unwrap()));
        assert!(!g.allows(src, "169.254.169.254:80".parse().unwrap()));
        // unrestricted guard allows anything
        let any = EgressGuard::new(Egress::AllowAll, gw);
        assert!(any.allows(src, "8.8.8.8:443".parse().unwrap()));
        assert!(any.allows(src, "8.8.8.8:53".parse().unwrap()));
    }

    /// A destination passes only if the node's cap, the job's policy and a service's own each
    /// allow it, every one of them checked alone: an address pinned under a name counts only
    /// for the layers that allow that name, so a name pinned under dry-run, or under one layer,
    /// never opens its address to another.
    #[test]
    fn every_layer_must_allow_a_destination_each_through_its_own_names() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let (job, svc) = (
            Ipv4Addr::new(192, 168, 231, 2),
            Ipv4Addr::new(192, 168, 231, 5),
        );
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let cap = Egress::restricted(
            &names(&["1.2.3.0/24"]),
            &names(&["crates.io", "debian.org"]),
        )
        .unwrap();
        let guard = |dry_run: bool| {
            EgressGuard::new(
                Egress::restricted(&[], &names(&["debian.org", "pypi.org"])).unwrap(),
                gw,
            )
            .with_per_source(HashMap::from([(
                svc,
                Egress::restricted(&[], &names(&["crates.io", "debian.org"])).unwrap(),
            )]))
            .with_cap(Some(cap.clone()))
            .with_dry_run(dry_run)
        };
        let g = guard(false);
        assert!(g.name_allowed(job, "deb.debian.org"));
        // Refused by the job's policy, then by the cap.
        assert!(!g.name_allowed(job, "crates.io") && !g.name_allowed(job, "pypi.org"));
        // A service is held to the job's policy as well as its own.
        assert!(g.name_allowed(svc, "debian.org") && !g.name_allowed(svc, "crates.io"));
        assert_eq!(g.name_layer(svc, "crates.io", true), EgressLayer::Job);
        assert_eq!(g.name_layer(job, "pypi.org", true), EgressLayer::NodeCap);
        // The cap's range is no use to a job whose policy lists no ranges.
        let listed: SocketAddr = "1.2.3.4:443".parse().unwrap();
        assert!(!g.allows(job, listed));
        assert_eq!(g.flow_layer(Some(job), listed, true), EgressLayer::Job);

        let (both, pypi) = (Ipv4Addr::new(7, 7, 7, 7), Ipv4Addr::new(5, 6, 7, 8));
        assert!(g.record_if_allowed(job, "debian.org", &[both], 60));
        assert!(g.allows(job, SocketAddr::new(both.into(), 443)));
        assert!(!g.record_if_allowed(job, "pypi.org", &[pypi], 60));
        assert!(!g.allows(job, SocketAddr::new(pypi.into(), 443)));

        // Dry-run pins a name the cap refuses; the job's policy admits its address, the cap does
        // not, so the flow is a would-be denial the cap decides.
        let g = guard(true);
        assert!(!g.record_if_allowed(job, "pypi.org", &[pypi], 60));
        let to_pypi = SocketAddr::new(pypi.into(), 443);
        assert!(g.layer_allows(&g.default_policy(), job, to_pypi));
        assert_eq!(g.verdict(Some(job), to_pypi), Verdict::WouldDeny);
        assert_eq!(
            g.flow_layer(Some(job), to_pypi, false),
            EgressLayer::NodeCap
        );
        // The same address pinned for a name every layer allows is reachable.
        assert!(g.record_if_allowed(job, "debian.org", &[pypi], 60));
        assert_eq!(g.verdict(Some(job), to_pypi), Verdict::Allow);
    }

    /// The hub's layer too admits a pinned address only through a name it allows.
    #[test]
    fn the_hub_layer_admits_a_pin_only_through_its_own_names() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let guest = Ipv4Addr::new(192, 168, 231, 2);
        let job = Egress::restricted(&[], &["crates.io".into()]).unwrap();
        let hub = Egress::restricted(&[], &["crates.io".into(), "debian.org".into()]).unwrap();
        let g = EgressGuard::new(job, gw)
            .with_cap(Some(Egress::AllowAll))
            .with_hub(Some(hub), Vec::new())
            .with_dry_run(true);
        let ip = Ipv4Addr::new(5, 6, 7, 8);
        let to = SocketAddr::new(ip.into(), 443);
        // The hub refuses the name: never pinned, refused whatever dry-run says.
        assert!(!g.record_if_allowed(guest, "evil.example", &[ip], 60));
        assert_eq!(g.verdict(Some(guest), to), Verdict::Deny);
        // The hub allows it, the job does not: pinned under dry-run, and carried as the job's
        // would-be denial.
        assert!(!g.record_if_allowed(guest, "debian.org", &[ip], 60));
        assert!(g.hub_allows(guest, to));
        assert_eq!(g.verdict(Some(guest), to), Verdict::WouldDeny);
        assert_eq!(g.flow_layer(Some(guest), to, false), EgressLayer::Job);
    }

    #[test]
    fn egress_guard_per_source_override() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        // Default policy allows corp.example.com; a service source is pinned to deny-all.
        let db = Ipv4Addr::new(192, 168, 231, 5);
        let mut per = HashMap::new();
        per.insert(db, Egress::restricted(&[], &[]).unwrap());
        let g = EgressGuard::new(Egress::new(&["10.0.0.0/8".into()], &[]).unwrap(), gw)
            .with_per_source(per);
        let primary = Ipv4Addr::new(192, 168, 231, 2);
        // The default source may reach the allowlisted CIDR; the overridden service may not.
        assert!(g.allows(primary, "10.1.2.3:443".parse().unwrap()));
        assert!(!g.allows(db, "10.1.2.3:443".parse().unwrap()));
        // The DB's deny-all policy refuses every name at the resolver, so it never resolves
        // (and thus never pins) an external host — no egress at all.
        assert!(!g.name_allowed(db, "example.com"));
    }

    #[test]
    fn a_declared_layer_holds_every_source_on_top_of_the_policy_and_cap() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let g = EgressGuard::new(Egress::AllowAll, gw)
            .with_cap(Some(
                Egress::restricted(&[], &["github.com".into(), "nixos.org".into()]).unwrap(),
            ))
            .with_declared(Some(
                Egress::restricted(&[], &["cache.nixos.org".into(), "example.org".into()]).unwrap(),
            ));
        assert!(g.restricted());
        // Only what both allow: the cap refuses example.org, the declaration github.com.
        assert!(g.name_allowed(src, "cache.nixos.org"));
        assert!(!g.name_allowed(src, "example.org"));
        assert!(!g.name_allowed(src, "github.com"));
        let ip = [Ipv4Addr::new(151, 101, 1, 91)];
        assert!(g.record_if_allowed(src, "cache.nixos.org", &ip, 300));
        assert!(g.allows(src, "151.101.1.91:443".parse().unwrap()));
        assert!(!g.allows(src, "140.82.121.4:443".parse().unwrap()));
        // A refusal is the cap's where it refuses, else the job's, whose Dockerfile declared it.
        assert_eq!(g.name_layer(src, "example.org", true), EgressLayer::NodeCap);
        assert_eq!(g.name_layer(src, "github.com", true), EgressLayer::Job);
        // A declaration of nothing denies everything.
        let sealed = EgressGuard::new(Egress::AllowAll, gw)
            .with_declared(Some(Egress::restricted(&[], &[]).unwrap()));
        assert!(!sealed.name_allowed(src, "cache.nixos.org"));
        assert!(!sealed.allows(src, "151.101.1.91:443".parse().unwrap()));
    }

    #[test]
    fn a_replaced_policy_decides_the_next_flow_and_revokes_the_old_pins() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let db = Ipv4Addr::new(192, 168, 231, 5);
        let mut per = HashMap::new();
        per.insert(
            db,
            Egress::restricted(&[], &["corp.example.com".into()]).unwrap(),
        );
        let g = EgressGuard::new(
            Egress::restricted(&[], &["corp.example.com".into()]).unwrap(),
            gw,
        )
        .with_per_source(per);
        let corp: SocketAddr = "10.20.30.40:443".parse().unwrap();
        let ip = [Ipv4Addr::new(10, 20, 30, 40)];
        assert!(g.record_if_allowed(src, "git.corp.example.com", &ip, 300));
        assert!(g.record_if_allowed(db, "git.corp.example.com", &ip, 300));
        assert!(g.allows(src, corp) && g.allows(db, corp));

        g.replace_policy(Egress::restricted(&["192.0.2.0/24:22".into()], &[]).unwrap());
        // The default source is held to the new lists at once: the name is refused, and the
        // address it resolved to before is no longer reachable on the old word.
        assert!(!g.name_allowed(src, "git.corp.example.com"));
        assert!(!g.allows(src, corp));
        assert!(g.allows(src, "192.0.2.7:22".parse().unwrap()));
        assert!(!g.allows(src, "192.0.2.7:80".parse().unwrap()));
        // Nor can a lookup decided on the old policy pin it after the fact.
        assert!(!g.record_if_allowed(src, "git.corp.example.com", &ip, 300));
        assert!(!g.allows(src, corp));
        // A source with its own policy is held to the new one too, its own allowing it or not.
        assert!(!g.name_allowed(db, "git.corp.example.com"));
        assert!(!g.allows(db, corp));
    }

    #[test]
    fn a_policy_edit_keeps_the_pins_of_names_it_still_allows() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let names = |n: &[&str]| n.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let g = EgressGuard::new(
            Egress::restricted(&[], &names(&["debian.org", "github.com"])).unwrap(),
            gw,
        );
        let deb: SocketAddr = "93.184.216.1:443".parse().unwrap();
        let gh: SocketAddr = "93.184.216.2:443".parse().unwrap();
        assert!(g.record_if_allowed(
            src,
            "deb.debian.org",
            &[Ipv4Addr::new(93, 184, 216, 1)],
            300
        ));
        assert!(g.record_if_allowed(src, "github.com", &[Ipv4Addr::new(93, 184, 216, 2)], 300));

        // An addition leaves every address already resolved reachable.
        g.replace_policy(
            Egress::restricted(&[], &names(&["debian.org", "github.com", "gitlab.com"])).unwrap(),
        );
        assert!(g.allows(src, deb) && g.allows(src, gh));
        // A removal revokes what that name resolved to, and only that.
        g.replace_policy(Egress::restricted(&[], &names(&["debian.org", "gitlab.com"])).unwrap());
        assert!(g.allows(src, deb));
        assert!(!g.allows(src, gh));
    }

    #[test]
    fn a_shared_address_stays_pinned_while_one_of_its_names_is_allowed() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let names = |n: &[&str]| n.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let g = EgressGuard::new(
            Egress::restricted(&[], &names(&["a.com", "b.com"])).unwrap(),
            gw,
        );
        let shared: SocketAddr = "93.184.216.7:443".parse().unwrap();
        let ip = [Ipv4Addr::new(93, 184, 216, 7)];
        assert!(g.record_if_allowed(src, "a.com", &ip, 300));
        assert!(g.record_if_allowed(src, "b.com", &ip, 300));
        // b.com last resolved to it, but a.com still vouches for it.
        g.replace_policy(Egress::restricted(&[], &names(&["a.com"])).unwrap());
        assert!(g.allows(src, shared));
        g.replace_policy(Egress::restricted(&[], &[]).unwrap());
        assert!(!g.allows(src, shared));
        assert!(g.pinned.lock().unwrap().is_empty());
    }

    #[test]
    fn a_pin_lasts_until_the_latest_of_its_names_expiries() {
        let now = Instant::now();
        let at = |secs| now + Duration::from_secs(secs);
        let key = (
            Ipv4Addr::new(192, 168, 231, 2),
            Ipv4Addr::new(93, 184, 216, 7),
        );
        let mut pins = Pins::default();
        pins.pin(key, "a.com", at(600), now);
        // A shorter answer later, for the same name or another, does not cut it short.
        pins.pin(key, "a.com", at(60), now);
        pins.pin(key, "b.com", at(90), now);
        assert!(pins.holds(key, at(300), |name| name == "a.com"));
        assert!(!pins.holds(key, at(601), |_| true));
        assert!(
            pins.is_empty() && pins.len == 0,
            "an expired entry goes on touch"
        );
        // Once the longer name is gone, the shorter one is all that holds it.
        pins.pin(key, "a.com", at(600), now);
        pins.pin(key, "b.com", at(90), now);
        pins.retain(|_, name, _| name != "a.com");
        assert!(pins.holds(key, at(80), |_| true));
        assert!(!pins.holds(key, at(91), |_| true));
    }

    /// A guest resolving ever more names, all to one address or each to its own, holds no more
    /// pins than the bounds allow, and what expired is swept without the address being checked.
    #[test]
    fn pins_stay_bounded_under_a_flood_of_names() {
        let now = Instant::now();
        let at = |secs| now + Duration::from_secs(secs);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let shared = (src, Ipv4Addr::new(93, 184, 216, 7));
        let mut pins = Pins::default();
        for i in 0..10_000u64 {
            pins.pin(shared, &format!("n{i}.cdn.example"), at(300 + i), now);
        }
        assert_eq!(pins.by_addr[&shared].names.len(), PIN_NAMES_PER_ADDR);
        // The names kept are those expiring last; the newest is among them.
        assert!(
            pins.by_addr[&shared]
                .names
                .contains_key("n9999.cdn.example")
        );
        assert!(!pins.by_addr[&shared].names.contains_key("n0.cdn.example"));

        for i in 0..(3 * MAX_PINS as u32) {
            let ip = Ipv4Addr::from(0x0a00_0000 + i);
            pins.pin((src, ip), &format!("h{i}.example"), at(300), now);
            assert!(pins.len <= MAX_PINS);
        }
        let counted: usize = pins.by_addr.values().map(|p| p.names.len()).sum();
        assert_eq!(pins.len, counted);
        assert!(pins.by_addr.len() <= MAX_PINS);

        // Expired names go in the periodic sweep, though nothing checks their addresses.
        let mut pins = Pins::default();
        let stale = (src, Ipv4Addr::new(10, 0, 0, 1));
        pins.pin(stale, "old.example", at(10), now);
        for i in 0..PIN_SWEEP_EVERY as u32 {
            pins.pin(
                (src, Ipv4Addr::from(0x0b00_0000 + i)),
                "new.example",
                at(400),
                at(20),
            );
        }
        assert!(!pins.by_addr.contains_key(&stale));
        assert_eq!(pins.len, pins.by_addr.len());
    }

    /// Shedding pins past the bounds only ever revokes: every address still reachable is one
    /// the guest resolved an allowed name to, and an evicted one is refused again — both for the
    /// pins the switch enforces and for those a hub dry-run rule judges by.
    #[test]
    fn an_evicted_pin_only_denies() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let g = EgressGuard::new(
            Egress::restricted(&[], &["example.com".into()]).unwrap(),
            gw,
        )
        .with_hub(
            None,
            vec![(
                "trial".into(),
                Egress::restricted(&[], &["example.com".into()]).unwrap(),
            )],
        );
        let ip = |i: u32| Ipv4Addr::from(0x0a00_0000 + i);
        let flood = 2 * MAX_PINS as u32;
        for i in 0..flood {
            let name = format!("h{i}.example.com");
            // Each lookup's TTL longer than the last, so the earliest lookups expire first.
            assert!(g.record_if_allowed(src, &name, &[ip(i)], 300 + i));
            g.pin_for_trials(src, &name, &[ip(i)], 300 + i);
        }
        let trial = Egress::restricted(&[], &["example.com".into()]).unwrap();
        let reachable = |i: u32| g.allows(src, SocketAddr::new(ip(i).into(), 443));
        let judged = |i: u32| {
            pinned_by(
                &g.hub_dry_run[0].pins,
                &trial,
                src,
                SocketAddr::new(ip(i).into(), 443),
            )
        };
        assert!(g.pinned.lock().unwrap().len <= MAX_PINS);
        assert!(g.hub_dry_run[0].pins.lock().unwrap().len <= MAX_PINS);
        // The latest lookup holds, the earliest was shed and is refused once more.
        assert!(reachable(flood - 1) && judged(flood - 1));
        assert!(!reachable(0) && !judged(0));
        // Nothing never resolved is reachable, and the count of those that are fits the bound.
        assert!(!reachable(flood) && !judged(flood));
        let live = (0..flood).filter(|&i| reachable(i)).count();
        assert!(live > 0 && live <= MAX_PINS, "{live}");
        assert_eq!(live, (0..flood).filter(|&i| judged(i)).count());
    }

    /// Each dry-run rule holds the pins of the names it allows only, within its share of the
    /// bound: a flood of names one rule refuses sheds nothing another holds.
    #[test]
    fn a_dry_run_rules_pins_are_its_own() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let narrow = Egress::restricted(&[], &["crates.io".into()]).unwrap();
        let wide = Egress::restricted(&[], &["example.com".into()]).unwrap();
        let g = EgressGuard::new(Egress::AllowAll, gw).with_hub(
            None,
            vec![("narrow".into(), narrow.clone()), ("wide".into(), wide)],
        );
        let crates = Ipv4Addr::new(7, 7, 7, 7);
        // Expiring before every name of the flood: the first to go from a shared bound.
        g.pin_for_trials(src, "static.crates.io", &[crates], 30);
        for i in 0..(2 * MAX_PINS as u32) {
            let ip = Ipv4Addr::from(0x0a00_0000 + i);
            g.pin_for_trials(src, &format!("h{i}.example.com"), &[ip], 300);
        }
        let held = |t: &TrialRule| t.pins.lock().unwrap().len;
        assert_eq!(held(&g.hub_dry_run[0]), 1);
        assert!(held(&g.hub_dry_run[0]) + held(&g.hub_dry_run[1]) <= MAX_PINS);
        let to = SocketAddr::new(crates.into(), 443);
        assert!(pinned_by(&g.hub_dry_run[0].pins, &narrow, src, to));
    }

    #[test]
    fn an_egress_file_is_always_restricted_and_strictly_read() {
        let deny = |e: &Egress| {
            !e.allows_host("example.com") && !e.allows_ip("192.0.2.1".parse().unwrap(), 443)
        };
        // Empty — or empty lists — is a closed switch, never an open one.
        assert!(deny(&EgressFile::parse(b"{}").unwrap()));
        assert!(deny(
            &EgressFile::parse(br#"{"allow_ip": [], "allow_name": []}"#).unwrap()
        ));
        let e = EgressFile::parse(br#"{"allow_name": ["Debian.org"]}"#).unwrap();
        assert!(e.allows_host("deb.debian.org") && !e.allows_host("example.com"));
        // A misspelt key or a bad range is refused rather than read as "nothing allowed".
        assert!(EgressFile::parse(br#"{"allow_names": ["debian.org"]}"#).is_err());
        assert!(EgressFile::parse(br#"{"allow_ip": ["10.0.0.0/33"]}"#).is_err());
        let msg = format!(
            "{:#}",
            EgressFile::parse(br#"{"allow_name": ["*.debian.org"]}"#)
                .err()
                .unwrap()
        );
        assert!(
            msg.contains("allow_name") && msg.contains("DNS suffix"),
            "{msg}"
        );
        assert!(EgressFile::parse(b"not json").is_err());

        let dir = std::env::temp_dir().join(format!("vk-egress-file-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("egress.json");
        EgressFile {
            allow_ip: vec!["192.0.2.0/24".into()],
            allow_name: vec!["debian.org".into()],
        }
        .write(&path)
        .unwrap();
        let (e, text) = EgressFile::load(&path).unwrap();
        assert_eq!(text, std::fs::read(&path).unwrap());
        assert!(e.allows_host("deb.debian.org") && e.allows_ip("192.0.2.9".parse().unwrap(), 1));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Paused: the follower's polls, and the waits for them, run on the test clock.
    #[tokio::test(start_paused = true)]
    async fn a_switch_follows_its_egress_file_and_keeps_the_last_good_one() {
        let dir = std::env::temp_dir().join(format!("vk-egress-follow-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("egress.json");
        let write = |names: &[&str]| {
            EgressFile {
                allow_ip: vec![],
                allow_name: names.iter().map(|n| n.to_string()).collect(),
            }
            .write(&path)
            .unwrap()
        };
        write(&["debian.org"]);
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let (policy, applied) = EgressFile::load(&path).unwrap();
        let g = Arc::new(EgressGuard::new(policy, gw));
        tokio::spawn(follow_egress_file(g.clone(), path.clone(), applied));
        // Within a few polls of an edit, the next decision is the new list's.
        let settles = |name: &'static str, want: bool| {
            let g = g.clone();
            async move {
                for _ in 0..50 {
                    if g.name_allowed(src, name) == want {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                false
            }
        };
        assert!(g.name_allowed(src, "deb.debian.org"));
        write(&["debian.org", "github.com"]);
        assert!(
            settles("github.com", true).await,
            "an added name is followed"
        );
        write(&["debian.org"]);
        assert!(
            settles("github.com", false).await,
            "a removed name is followed"
        );
        // A broken edit, then a missing file: the switch keeps what it last read.
        std::fs::write(&path, b"{\"allow_name\": [").unwrap();
        tokio::time::sleep(EGRESS_FILE_POLL * 3).await;
        assert!(g.name_allowed(src, "deb.debian.org") && !g.name_allowed(src, "github.com"));
        // So does an edit naming a pattern rather than a suffix.
        write(&["*.github.com"]);
        tokio::time::sleep(EGRESS_FILE_POLL * 3).await;
        assert!(g.name_allowed(src, "deb.debian.org") && !g.name_allowed(src, "api.github.com"));
        std::fs::remove_file(&path).unwrap();
        tokio::time::sleep(EGRESS_FILE_POLL * 3).await;
        assert!(g.name_allowed(src, "deb.debian.org") && !g.name_allowed(src, "github.com"));
        // And follows again once it is repaired.
        write(&["github.com"]);
        assert!(settles("deb.debian.org", false).await);
        assert!(g.name_allowed(src, "github.com"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_ip_contacts_dedup_resolved_per_source() {
        let dir = std::env::temp_dir().join(format!("vk-switch-audit-ip-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("egress-audit.log");
        let _ = std::fs::remove_file(&path);

        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let vm_a = Ipv4Addr::new(192, 168, 231, 2);
        let vm_b = Ipv4Addr::new(192, 168, 231, 3);
        let resolved = Ipv4Addr::new(93, 184, 216, 34);
        let direct = Ipv4Addr::new(1, 1, 1, 1);
        // Audit runs even under AllowAll — nothing is pinned, yet contacts are still recorded.
        let g = EgressGuard::new(Egress::AllowAll, gw).with_audit_log(Some(path.clone()));

        // vm_a resolved `resolved` through the switch, then dials it: already attributed to the
        // name in the domains summary, so it is NOT re-logged as a direct-IP contact.
        g.record_dns_ips(vm_a, &[resolved]);
        g.record_ip_contact(
            vm_a,
            SocketAddrV4::new(resolved, 443),
            crate::egress_report::Proto::Tcp,
        );
        // vm_a dials an IP it never resolved: a genuine direct-IP contact, logged.
        g.record_ip_contact(
            vm_a,
            SocketAddrV4::new(direct, 443),
            crate::egress_report::Proto::Tcp,
        );
        // vm_b never resolved `resolved`, so vm_a's resolution must not mask vm_b's direct dial
        // to the same IP — the per-source key keeps them distinct.
        g.record_ip_contact(
            vm_b,
            SocketAddrV4::new(resolved, 8080),
            crate::egress_report::Proto::Tcp,
        );

        // Only the two genuine direct dials survive; the resolved-then-dialed one is suppressed.
        assert_eq!(
            crate::egress_report::read_ip_contacts(&path),
            vec![("1.1.1.1:443".into(), 1), ("93.184.216.34:8080".into(), 1),]
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Audit off: both record entry points are silent no-ops (no channel to write to).
        let off = dir.join("never-written.log");
        let g = EgressGuard::new(Egress::AllowAll, gw);
        g.record_dns_ips(vm_a, &[resolved]);
        g.record_ip_contact(
            vm_a,
            SocketAddrV4::new(direct, 443),
            crate::egress_report::Proto::Tcp,
        );
        assert!(!off.exists());
    }

    #[test]
    fn the_audit_remembers_a_bounded_set_of_resolved_addresses() {
        let gw = Ipv4Addr::new(192, 168, 231, 1);
        let src = Ipv4Addr::new(192, 168, 231, 2);
        let path = std::env::temp_dir().join("vk-switch-audit-bound-never-written.log");
        let g = EgressGuard::new(Egress::AllowAll, gw).with_audit_log(Some(path));
        let ips: Vec<Ipv4Addr> = (0..MAX_DNS_IPS as u32 + 100)
            .map(|i| Ipv4Addr::from(0x0a00_0000 + i))
            .collect();
        g.record_dns_ips(src, &ips);
        g.record_dns_ips(src, &ips[..10]);
        assert_eq!(g.dns_ips.lock().unwrap().len(), MAX_DNS_IPS);
    }

    #[test]
    fn netmask_and_host() {
        assert_eq!(netmask(24), [255, 255, 255, 0]);
        assert_eq!(
            nth_host(Ipv4Addr::new(192, 168, 127, 1), 24, 2).unwrap(),
            Ipv4Addr::new(192, 168, 127, 2)
        );
        assert_eq!(
            nth_host(Ipv4Addr::new(192, 168, 127, 1), 24, 3).unwrap(),
            Ipv4Addr::new(192, 168, 127, 3)
        );
    }

    fn arp_request_for(target: [u8; 4], sender_mac: Mac, sender_ip: [u8; 4]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&sender_mac);
        f.extend_from_slice(&[0x08, 0x06]);
        f.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 1]);
        f.extend_from_slice(&sender_mac);
        f.extend_from_slice(&sender_ip);
        f.extend_from_slice(&[0; 6]);
        f.extend_from_slice(&target);
        f
    }

    #[test]
    fn arp_answers_only_for_the_gateway() {
        let cfg = Cfg {
            gateway: Ipv4Addr::new(192, 168, 127, 1),
            prefix: 24,
        };
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let reply = arp_reply(
            &arp_request_for([192, 168, 127, 1], mac, [192, 168, 127, 2]),
            &cfg,
        )
        .expect("gateway arp");
        assert_eq!(&reply[0..6], &mac); // to requester
        assert_eq!(&reply[6..12], &GW_MAC);
        assert_eq!(reply[21], 2); // reply
        // ARP for another VM is not answered by the gateway (it floods instead).
        assert!(
            arp_reply(
                &arp_request_for([192, 168, 127, 3], mac, [192, 168, 127, 2]),
                &cfg
            )
            .is_none()
        );
    }

    fn eth(dst: Mac, src: Mac, ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(14 + payload.len());
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// A minimal 20-byte IPv4-header stand-in with `src` at bytes 12..16 (where `ipv4_src`
    /// reads it), plus an optional tail — enough for the switch's source-based handling.
    fn ipv4_payload(src: Ipv4Addr, tail: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45u8; 20];
        p[12..16].copy_from_slice(&src.octets());
        p.extend_from_slice(tail);
        p
    }

    /// A stream that yields one byte per read, so a frame is split across as many reads
    /// as it has bytes.
    struct Trickle {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for Trickle {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskCtx<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let me = self.get_mut();
            if me.pos < me.data.len() && buf.remaining() > 0 {
                buf.put_slice(&me.data[me.pos..me.pos + 1]);
                me.pos += 1;
            }
            Poll::Ready(Ok(()))
        }
    }

    fn framed(frames: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for f in frames {
            out.extend_from_slice(&(f.len() as u32).to_be_bytes());
            out.extend_from_slice(f);
        }
        out
    }

    /// The reader hands frames out one at a time however the stream is chopped up: a
    /// whole burst arriving in one read, or a frame dribbling in a byte at a time.
    #[tokio::test]
    async fn frame_reader_is_indifferent_to_how_the_stream_is_chopped_up() {
        let frames: [&[u8]; 3] = [b"one", b"a longer second frame", b"three"];

        let (mut w, mut r) = tokio::io::duplex(64 * 1024);
        w.write_all(&framed(&frames)).await.unwrap();
        let mut burst = FrameReader::new();
        for expect in frames {
            let (a, b) = burst.next(&mut r).await.unwrap().unwrap();
            assert_eq!(&burst.buf[a..b], expect);
        }

        let mut trickle = Trickle {
            data: framed(&frames),
            pos: 0,
        };
        let mut split = FrameReader::new();
        for expect in frames {
            let (a, b) = split.next(&mut trickle).await.unwrap().unwrap();
            assert_eq!(&split.buf[a..b], expect);
        }
        // Drained, so the peer going away is a clean EOF rather than a truncated frame.
        assert!(split.next(&mut trickle).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn frame_reader_compacts_maximum_frames_and_accepts_empty_ones() {
        let large: Vec<u8> = (0..MAX_FRAME).map(|i| i as u8).collect();
        let frames = [
            large.as_slice(),
            &[],
            large.as_slice(),
            large.as_slice(),
            large.as_slice(),
            b"tail",
        ];
        let wire = framed(&frames);
        assert!(wire.len() > READ_BUF);
        let mut input = wire.as_slice();
        let mut reader = FrameReader::new();
        for expected in frames {
            let (a, b) = reader.next(&mut input).await.unwrap().unwrap();
            assert_eq!(&reader.buf[a..b], expected);
        }
        assert!(reader.next(&mut input).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn frame_reader_rejects_oversized_and_truncated_frames() {
        for size in [MAX_FRAME as u32 + 1, u32::MAX] {
            let header = size.to_be_bytes();
            let mut input = header.as_slice();
            let err = FrameReader::new().next(&mut input).await.unwrap_err();
            assert!(err.to_string().contains("exceeds"));
        }
        let wire = framed(&[b"payload"]);
        for end in 1..wire.len() {
            let mut input = &wire[..end];
            let err = FrameReader::new().next(&mut input).await.unwrap_err();
            assert!(err.to_string().contains("truncated"));
        }
        assert!(
            FrameReader::new()
                .next(&mut &b""[..])
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn only_a_peer_reset_is_a_quiet_disconnect() {
        let reset = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            .context("read frame");
        assert!(is_peer_reset(&reset));
        let other = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::InvalidData))
            .context("read frame");
        assert!(!is_peer_reset(&other));
        for framing in ["frame length 70000 exceeds 65535", "truncated frame"] {
            assert!(!is_peer_reset(&anyhow::anyhow!(framing)));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn buffered_frames_let_another_task_run() {
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let other = ran.clone();
        let task = tokio::spawn(async move { other.store(true, Ordering::SeqCst) });
        let wire = framed(&vec![b"small".as_slice(); 1024]);
        let mut input = wire.as_slice();
        let mut reader = FrameReader::new();
        for _ in 0..1024 {
            assert!(reader.next(&mut input).await.unwrap().is_some());
        }
        assert!(
            ran.load(Ordering::SeqCst),
            "buffered reads monopolized the executor"
        );
        task.await.unwrap();
    }

    enum WriteStep {
        Limit(usize),
        Pending,
        Error,
    }

    struct BatchWriter {
        writes: Vec<Vec<u8>>,
        max_write: usize,
        steps: std::collections::VecDeque<WriteStep>,
    }

    impl AsyncWrite for BatchWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut TaskCtx<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let n = buf.len().min(self.max_write);
            self.writes.push(buf[..n].to_vec());
            Poll::Ready(Ok(n))
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut TaskCtx<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            let max_write = match self.steps.pop_front() {
                Some(WriteStep::Pending) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Some(WriteStep::Error) => {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
                Some(WriteStep::Limit(n)) => n,
                None => self.max_write,
            };
            let mut write = Vec::new();
            for buf in bufs {
                if write.len() >= max_write {
                    break;
                }
                let n = buf.len().min(max_write - write.len());
                write.extend_from_slice(&buf[..n]);
            }
            let n = write.len();
            self.writes.push(write);
            Poll::Ready(Ok(n))
        }
        fn is_write_vectored(&self) -> bool {
            true
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn writer_drains_closed_channels_in_bounded_batches_and_handles_short_writes() {
        let frames: Vec<Vec<u8>> = (0..WRITE_BATCH_FRAMES * 2 + 5)
            .map(|i| vec![i as u8; if i % 5 == 0 { MAX_FRAME } else { i % 14 }])
            .collect();
        let expected = framed(&frames.iter().map(Vec::as_slice).collect::<Vec<_>>());
        for max_write in [usize::MAX, 1024] {
            let (tx, rx) = unbounded_channel();
            for frame in &frames {
                tx.send(frame.clone()).unwrap();
            }
            drop(tx);
            let mut writer = BatchWriter {
                writes: Vec::new(),
                max_write,
                steps: Default::default(),
            };
            writer_task(&mut writer, rx).await;
            assert_eq!(writer.writes.concat(), expected);
            if max_write == usize::MAX {
                assert!(writer.writes.len() > 2);
                for batch in &writer.writes {
                    assert!(batch.len() <= WRITE_BATCH_BYTES);
                    let mut count = 0;
                    let mut rest = batch.as_slice();
                    while !rest.is_empty() {
                        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
                        rest = &rest[4 + len..];
                        count += 1;
                    }
                    assert!(count <= WRITE_BATCH_FRAMES);
                }
            }
        }
    }

    #[tokio::test]
    async fn writer_limits_the_number_of_small_frames_per_batch() {
        let (tx, rx) = unbounded_channel();
        for _ in 0..WRITE_BATCH_FRAMES * 2 + 1 {
            tx.send(vec![0x5a]).unwrap();
        }
        drop(tx);
        let mut writer = BatchWriter {
            writes: Vec::new(),
            max_write: usize::MAX,
            steps: Default::default(),
        };
        writer_task(&mut writer, rx).await;
        assert_eq!(
            writer.writes.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![WRITE_BATCH_FRAMES * 5, WRITE_BATCH_FRAMES * 5, 5]
        );
    }

    #[tokio::test]
    async fn writer_resumes_partial_vectored_writes_past_an_empty_batch_tail() {
        let mut frames: Vec<&[u8]> = vec![b""; WRITE_BATCH_FRAMES];
        frames[1] = b"one";
        frames[2] = b"tail";
        // The next batch detects a writer mistaking the final frame's empty payload
        // for a closed socket after sending its header.
        frames.push(b"sentinel");
        let (tx, rx) = unbounded_channel();
        for frame in &frames {
            tx.send(frame.to_vec()).unwrap();
        }
        drop(tx);
        let mut writer = BatchWriter {
            writes: Vec::new(),
            max_write: usize::MAX,
            steps: [
                WriteStep::Limit(2),
                WriteStep::Pending,
                WriteStep::Limit(3),
                WriteStep::Pending,
                WriteStep::Limit(7),
            ]
            .into(),
        };
        tokio::time::timeout(DEADLINE, writer_task(&mut writer, rx))
            .await
            .unwrap();
        assert!(writer.steps.is_empty());
        assert_eq!(writer.writes.concat(), framed(&frames));
    }

    #[tokio::test]
    async fn writer_stops_on_zero_or_error_after_partial_vectored_progress() {
        for stop in [WriteStep::Limit(0), WriteStep::Error] {
            let (tx, rx) = unbounded_channel();
            tx.send(b"payload".to_vec()).unwrap();
            let mut writer = BatchWriter {
                writes: Vec::new(),
                max_write: usize::MAX,
                steps: [
                    WriteStep::Limit(2),
                    WriteStep::Pending,
                    stop,
                    WriteStep::Limit(usize::MAX),
                ]
                .into(),
            };
            tokio::time::timeout(DEADLINE, writer_task(&mut writer, rx))
                .await
                .unwrap();
            assert_eq!(writer.writes.concat(), framed(&[b"payload"])[..2]);
            assert_eq!(writer.steps.len(), 1, "polled again after zero or error");
            assert!(tx.is_closed(), "the failed port still accepts frames");
        }
    }

    #[tokio::test]
    async fn writer_sends_an_isolated_frame_without_waiting_for_a_full_batch() {
        let (writer, mut reader) = UnixStream::pair().unwrap();
        let (_, writer) = writer.into_split();
        let (tx, rx) = unbounded_channel();
        let task = tokio::spawn(writer_task(writer, rx));
        tx.send(b"one".to_vec()).unwrap();
        let mut bytes = [0; 7];
        tokio::time::timeout(DEADLINE, reader.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bytes.as_slice(), framed(&[b"one"]));
        drop(tx);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_reply_reaches_the_switch_with_its_ethernet_header_reserved() {
        let (_tx, rx) = unbounded_channel();
        let (reply_tx, mut replies) = unbounded_channel();
        let mut device = ChannelDevice { rx, tx: reply_tx };
        let mut packet = vec![0x45];
        packet.extend((1..40u8).map(|i| i * 3));
        device.write_all(&packet).await.unwrap();

        let mut frame = replies.recv().await.unwrap();
        assert_eq!(frame.len(), ETH_HDR + packet.len());
        assert_eq!(reply_ip(&frame), packet, "the packet is copied once, whole");

        let guest = [0x52, 0x54, 0x00, 0x11, 0x22, 0x33];
        write_eth_header(&mut frame, guest);
        assert_eq!(&frame[0..6], guest);
        assert_eq!(&frame[6..12], GW_MAC);
        assert_eq!(&frame[12..14], ETHERTYPE_IPV4.to_be_bytes());
        assert_eq!(reply_ip(&frame), packet, "the payload is left alone");

        frame[ETH_HDR] = 0x60;
        write_eth_header(&mut frame, guest);
        assert_eq!(&frame[12..14], ETHERTYPE_IPV6.to_be_bytes());
    }

    #[test]
    fn the_frame_pool_hands_back_the_buffer_it_was_given() {
        let pool = FramePool {
            free: Mutex::new(Vec::new()),
        };
        let mut first = pool.take(POOL_BUF);
        assert!(first.capacity() >= POOL_BUF);
        first.extend_from_slice(b"spent");
        let address = first.as_ptr();
        pool.give(first);
        // A small packet must not take the jumbo buffer waiting in the pool.
        let mut small = pool.take(40);
        assert_eq!(small.capacity(), 40);
        small.extend_from_slice(&[0x45; 40]);
        let reused = pool.take(POOL_MIN);
        assert!(reused.is_empty(), "a buffer comes back ready to fill");
        assert_eq!(reused.as_ptr(), address, "and on the same allocation");
        pool.give(reused);
        pool.give(small);

        pool.give(Vec::with_capacity(8));
        assert_eq!(pool.free.lock().unwrap().len(), 1, "too small to keep");
        for _ in 0..POOL_FRAMES * 2 {
            pool.give(Vec::with_capacity(POOL_BUF));
        }
        assert_eq!(pool.free.lock().unwrap().len(), POOL_FRAMES);
    }

    /// A reader that fills whatever it is handed, `bursts` times, then stalls.
    struct Bursty {
        bursts: usize,
    }

    impl AsyncRead for Bursty {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut TaskCtx<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.bursts == 0 {
                return Poll::Pending;
            }
            self.bursts -= 1;
            let room = buf.remaining();
            buf.put_slice(&vec![0x5a; room]);
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_saturated_download_with_timestamps_has_no_tiny_tail_segments() {
        use etherparse::{PacketBuilder, PacketHeaders, TcpOptionElement, TransportHeader};
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(DEADLINE, async {
            let (tx, rx) = unbounded_channel();
            let (reply_tx, mut replies) = unbounded_channel();
            let mut stack = IpStack::new(ip_stack_config(), ChannelDevice { rx, tx: reply_tx });
            let guest = [192, 168, 127, 2];
            let remote = [10, 0, 0, 1];
            let mut syn = Vec::new();
            PacketBuilder::ipv4(guest, remote, 64)
                .tcp(40000, 443, 1000, u16::MAX)
                .syn()
                .options(&[
                    TcpOptionElement::MaximumSegmentSize(MSS),
                    TcpOptionElement::WindowScale(7),
                    TcpOptionElement::Timestamp(7000, 0),
                ])
                .unwrap()
                .write(&mut syn, &[])
                .unwrap();
            tx.send(syn).unwrap();
            let reply = replies.recv().await.unwrap();
            let Some(TransportHeader::Tcp(synack)) = PacketHeaders::from_ip_slice(reply_ip(&reply))
                .unwrap()
                .transport
            else {
                panic!("expected SYN-ACK");
            };
            let timestamp = synack
                .options_iterator()
                .find_map(|option| match option.unwrap() {
                    TcpOptionElement::Timestamp(value, _) => Some(value),
                    _ => None,
                })
                .expect("timestamps were not negotiated");
            let mut ack = Vec::new();
            PacketBuilder::ipv4(guest, remote, 64)
                .tcp(40000, 443, 1001, u16::MAX)
                .ack(synack.sequence_number.wrapping_add(1))
                .options(&[TcpOptionElement::Timestamp(7000, timestamp)])
                .unwrap()
                .write(&mut ack, b"ready")
                .unwrap();
            tx.send(ack).unwrap();
            let IpStackStream::Tcp(mut stream) = stack.accept().await.unwrap() else {
                panic!("expected TCP stream");
            };
            // Reading the request confirms the ACK opened the scaled receive window.
            let mut request = [0; 5];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ready");

            // Fill each buffer through its growth steps, then twice at the ceiling.
            let mut reader = Bursty { bursts: 5 };
            let mut copy = CopyBuffer::new(GUEST_BOUND_CHUNK);
            std::future::poll_fn(|cx| {
                assert!(
                    copy.poll_copy(cx, Pin::new(&mut reader), Pin::new(&mut stream))
                        .is_pending()
                );
                if reader.bursts == 0 && !copy.pending() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;

            let full_segment = usize::from(MTU) - 20 - 32;
            let expected = [
                SPLICE_INIT,
                SPLICE_INIT * 2,
                SPLICE_INIT * 4,
                full_segment,
                full_segment,
            ];
            let mut sizes = Vec::new();
            let mut received = 0;
            while received < expected.iter().sum() {
                let packet = replies.recv().await.unwrap();
                let headers = PacketHeaders::from_ip_slice(reply_ip(&packet)).unwrap();
                let bytes = headers.payload.slice();
                if !bytes.is_empty() {
                    assert!(bytes.iter().all(|&byte| byte == 0x5a));
                    sizes.push(bytes.len());
                    received += bytes.len();
                }
            }
            assert_eq!(sizes, expected);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_spliced_direction_starts_small_and_grows_to_the_ceiling() {
        for (max, bursts) in [(GUEST_BOUND_CHUNK, 64), (HOST_BOUND_CHUNK, 8)] {
            let mut copy = CopyBuffer::new(max);
            assert!(copy.buf.is_empty(), "no buffer before the first poll");
            let mut reader = Bursty { bursts: 0 };
            let mut writer = tokio::io::sink();
            std::future::poll_fn(|cx| {
                assert!(
                    copy.poll_copy(cx, Pin::new(&mut reader), Pin::new(&mut writer))
                        .is_pending()
                );
                Poll::Ready(())
            })
            .await;
            assert_eq!(copy.buf.len(), SPLICE_INIT.min(max), "it starts small");

            reader.bursts = bursts;
            std::future::poll_fn(|cx| {
                assert!(
                    copy.poll_copy(cx, Pin::new(&mut reader), Pin::new(&mut writer))
                        .is_pending()
                );
                Poll::Ready(())
            })
            .await;
            assert_eq!(copy.buf.len(), max, "a bulk transfer reaches the ceiling");
        }
    }

    #[tokio::test]
    async fn a_spliced_flow_copies_both_ways_and_ends_once_both_sides_close() {
        tokio::time::timeout(DEADLINE, async {
            let (mut a, mut a_peer) = tokio::io::duplex(1024);
            // Queue enough input to grow the guest-bound buffer while its small
            // destination forces partial writes and backpressure.
            let (mut b, mut b_peer) = tokio::io::duplex(MSS as usize * 2);
            let spliced = tokio::spawn(async move {
                splice(&mut a, &mut b, HOST_BOUND_CHUNK, GUEST_BOUND_CHUNK, None).await
            });
            let request: Vec<u8> = (0..HOST_BOUND_CHUNK * 3 + 123)
                .map(|i| (i % 251) as u8)
                .collect();
            let mut received = Vec::new();
            let ((), read) = tokio::join!(
                async {
                    a_peer.write_all(&request).await.unwrap();
                    a_peer.shutdown().await.unwrap();
                },
                b_peer.read_to_end(&mut received)
            );
            read.unwrap();
            assert_eq!(received, request);

            // The first direction has reached EOF; the other must still carry a
            // reply larger than its maximum copy buffer without losing a byte.
            let reply: Vec<u8> = (0..MSS as usize * 3 + 321)
                .map(|i| (i % 239) as u8)
                .collect();
            received.clear();
            let ((), read) = tokio::join!(
                async {
                    b_peer.write_all(&reply).await.unwrap();
                    b_peer.shutdown().await.unwrap();
                },
                a_peer.read_to_end(&mut received)
            );
            read.unwrap();
            assert_eq!(received, reply);
            spliced.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[derive(Clone, Copy, PartialEq)]
    enum CopyFault {
        Read,
        Write,
        WriteZero,
        Flush,
        Shutdown,
    }

    struct CopyTestIo {
        fault: Option<CopyFault>,
        pending_read: bool,
        remaining: &'static [u8],
    }

    impl AsyncRead for CopyTestIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskCtx<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let me = self.get_mut();
            if me.fault == Some(CopyFault::Read) {
                return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
            }
            if me.pending_read {
                return Poll::Pending;
            }
            let take = me.remaining.len().min(buf.remaining());
            buf.put_slice(&me.remaining[..take]);
            me.remaining = &me.remaining[take..];
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for CopyTestIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskCtx<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(match self.fault {
                Some(CopyFault::Write) => Err(std::io::ErrorKind::BrokenPipe.into()),
                Some(CopyFault::WriteZero) => Ok(0),
                _ => Ok(buf.len()),
            })
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(if self.fault == Some(CopyFault::Flush) {
                Err(std::io::ErrorKind::TimedOut.into())
            } else {
                Ok(())
            })
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskCtx<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(if self.fault == Some(CopyFault::Shutdown) {
                Err(std::io::ErrorKind::ConnectionAborted.into())
            } else {
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn splice_propagates_failures_while_the_other_direction_is_pending() {
        use std::io::ErrorKind;

        for (fault, expected) in [
            (CopyFault::Read, ErrorKind::ConnectionReset),
            (CopyFault::Write, ErrorKind::BrokenPipe),
            (CopyFault::WriteZero, ErrorKind::WriteZero),
            (CopyFault::Flush, ErrorKind::TimedOut),
            (CopyFault::Shutdown, ErrorKind::ConnectionAborted),
        ] {
            for reverse in [false, true] {
                let mut source = CopyTestIo {
                    fault: (fault == CopyFault::Read).then_some(fault),
                    pending_read: false,
                    remaining: b"payload",
                };
                let mut sink = CopyTestIo {
                    fault: (fault != CopyFault::Read).then_some(fault),
                    pending_read: true,
                    remaining: b"",
                };
                let (a, b) = if reverse {
                    (&mut sink, &mut source)
                } else {
                    (&mut source, &mut sink)
                };
                let error = tokio::time::timeout(
                    DEADLINE,
                    splice(a, b, HOST_BOUND_CHUNK, GUEST_BOUND_CHUNK, None),
                )
                .await
                .expect("a failure waited for the other direction")
                .unwrap_err();
                assert_eq!(error.kind(), expected);
            }
        }
    }

    async fn send(s: &mut UnixStream, frame: &[u8]) {
        s.write_all(&(frame.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s.write_all(frame).await.unwrap();
    }

    async fn recv(s: &mut UnixStream) -> Vec<u8> {
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await.unwrap();
        let mut buf = vec![0u8; u32::from_be_bytes(hdr) as usize];
        s.read_exact(&mut buf).await.unwrap();
        buf
    }

    /// Send a unicast ARP request from `mac` at `ip` to the gateway. Its reply on `s`
    /// confirms the switch registered the port and learned its MAC.
    async fn registered(s: &mut UnixStream, mac: Mac, ip: Ipv4Addr) {
        let mut request = arp_request_for([192, 168, 127, 1], mac, ip.octets());
        request[0..6].copy_from_slice(&GW_MAC);
        send(s, &request).await;
        let reply = tokio::time::timeout(DEADLINE, recv(s)).await.unwrap();
        assert_eq!(&reply[0..6], &mac, "{reply:?}");
        assert_eq!(&reply[12..14], &ETHERTYPE_ARP.to_be_bytes(), "{reply:?}");
        assert_eq!(reply[21], 2, "an ARP reply: {reply:?}");
    }

    /// Start a switch on 192.168.127.1/24 with open egress. Wait for every socket in
    /// `listen` to bind and propagate startup errors to the test.
    async fn spawn_switch(listen: Vec<(PathBuf, Ipv4Addr, VmId)>) {
        let (bound, bound_rx) = tokio::sync::oneshot::channel();
        let switch = tokio::spawn(async move {
            run(
                &listen,
                Ipv4Addr::new(192, 168, 127, 1),
                24,
                HashMap::new(),
                HashMap::new(),
                HashSet::new(),
                Egress::AllowAll,
                HashMap::new(),
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                HashMap::new(),
                None,
                None,
                None,
                Some(bound),
            )
            .await
        });
        if bound_rx.await.is_err() {
            panic!("the switch did not start: {:?}", switch.await);
        }
    }

    /// Two "VMs" on the switch: a unicast frame from A to B's MAC is forwarded to
    /// B's port (MAC learning), and a broadcast floods to B.
    #[tokio::test]
    async fn forwards_between_vms() {
        let dir = crate::testtmp::Scratch::dir(format!("switchtest-{}", std::process::id()));
        let (sa, sb) = (dir.join("a.sock"), dir.join("b.sock"));
        let (ip_a, ip_b) = (
            Ipv4Addr::new(192, 168, 127, 2),
            Ipv4Addr::new(192, 168, 127, 3),
        );
        // Two separate guests, so a frame sourcing the other's address is a spoof.
        let listen = vec![(sa.clone(), ip_a, 0), (sb.clone(), ip_b, 1)];
        spawn_switch(listen).await;
        let mut a = UnixStream::connect(&sa).await.unwrap();
        let mut b = UnixStream::connect(&sb).await.unwrap();
        let (mac_a, mac_b) = ([2, 0, 0, 0, 0, 0xaa], [2, 0, 0, 0, 0, 0xbb]);

        // Register B and teach the switch its MAC.
        registered(&mut b, mac_b, ip_b).await;

        // Unicast A → B (from A's own address) is delivered to B.
        let unicast = eth(mac_b, mac_a, ETHERTYPE_IPV4, &ipv4_payload(ip_a, b"to-b"));
        send(&mut a, &unicast).await;
        let got = tokio::time::timeout(DEADLINE, recv(&mut b)).await.unwrap();
        assert_eq!(got, unicast);

        // Broadcast A → flood reaches B.
        let bcast = eth(BCAST_MAC, mac_a, 0x88b5, b"broadcast-payload");
        send(&mut a, &bcast).await;
        let got = tokio::time::timeout(DEADLINE, recv(&mut b)).await.unwrap();
        assert_eq!(got, bcast);
    }

    /// A compose service's ports live one directory below its environment's, so a long state
    /// dir puts them past what `sun_path` holds. The switch still binds them there, and a peer
    /// dialling through `unixpath` reaches it.
    #[tokio::test]
    async fn serves_ports_bound_deeper_than_sun_path_holds() {
        let root = crate::testtmp::Scratch::path(format!("switchtest-deep-{}", std::process::id()));
        let env = root.join("e".repeat(90));
        let svc = env.join("svc-runner");
        std::fs::create_dir_all(&svc).unwrap();
        let (sa, sb) = (svc.join("vsock.sock_1024"), svc.join("vsock.sock_1025"));
        assert!(sa.as_os_str().len() > vk_core::unixpath::SUN_PATH_MAX);
        let (ip_a, ip_b) = (
            Ipv4Addr::new(192, 168, 127, 2),
            Ipv4Addr::new(192, 168, 127, 3),
        );
        let listen = vec![(sa.clone(), ip_a, 0), (sb.clone(), ip_b, 1)];
        spawn_switch(listen).await;
        let mut a = vk_core::unixpath::connect_tokio(&sa).await.unwrap();
        let mut b = vk_core::unixpath::connect_tokio(&sb).await.unwrap();
        let (mac_a, mac_b) = ([2, 0, 0, 0, 0, 0xaa], [2, 0, 0, 0, 0, 0xbb]);
        registered(&mut b, mac_b, ip_b).await;
        let bcast = eth(BCAST_MAC, mac_a, 0x88b5, b"broadcast-payload");
        send(&mut a, &bcast).await;
        let got = tokio::time::timeout(DEADLINE, recv(&mut b)).await.unwrap();
        assert_eq!(got, bcast);
    }

    /// A VM may only source IPv4 from the address bound to its socket: a frame forging a
    /// sibling's source is dropped before it can flood, egress, or select that sibling's
    /// egress policy. Since the source drives `node_layers`/`route_in`, this is the isolation
    /// that makes per-service egress sound against an untrusted guest.
    #[tokio::test]
    async fn drops_source_spoofed_frames() {
        let dir = crate::testtmp::Scratch::dir(format!("switchspoof-{}", std::process::id()));
        let (sa, sb) = (dir.join("a.sock"), dir.join("b.sock"));
        let (ip_a, ip_b) = (
            Ipv4Addr::new(192, 168, 127, 2),
            Ipv4Addr::new(192, 168, 127, 3),
        );
        // Two separate guests, so a frame sourcing the other's address is a spoof.
        let listen = vec![(sa.clone(), ip_a, 0), (sb.clone(), ip_b, 1)];
        spawn_switch(listen).await;
        let mut a = UnixStream::connect(&sa).await.unwrap();
        let mut b = UnixStream::connect(&sb).await.unwrap();
        let (mac_a, mac_b) = ([2, 0, 0, 0, 0, 0xaa], [2, 0, 0, 0, 0, 0xbb]);

        // Establish that a flooded frame can reach A before testing the spoof.
        registered(&mut a, mac_a, ip_a).await;

        // B broadcasts first with A's source address, then with its own. The switch
        // handles frames from each port in order. Receiving B's valid frame first
        // shows the spoof was dropped and the flood path works.
        let spoofed = eth(
            BCAST_MAC,
            mac_b,
            ETHERTYPE_IPV4,
            &ipv4_payload(ip_a, b"spoof"),
        );
        send(&mut b, &spoofed).await;
        let honest = eth(
            BCAST_MAC,
            mac_b,
            ETHERTYPE_IPV4,
            &ipv4_payload(ip_b, b"honest"),
        );
        send(&mut b, &honest).await;
        let got = tokio::time::timeout(DEADLINE, recv(&mut a)).await.unwrap();
        assert_eq!(
            got, honest,
            "a source-spoofed broadcast must be dropped, not flooded"
        );
    }

    /// A multi-homed guest may use any of its addresses on any of its ports, while addresses
    /// owned by another guest remain blocked.
    #[tokio::test]
    async fn a_multi_nic_guest_may_source_any_of_its_own_addresses() {
        let dir = crate::testtmp::Scratch::dir(format!("switchmultinic-{}", std::process::id()));
        let (s0, s1, s_other) = (
            dir.join("eth0.sock"),
            dir.join("eth1.sock"),
            dir.join("other.sock"),
        );
        let (ip0, ip1, ip_other) = (
            Ipv4Addr::new(192, 168, 127, 2),
            Ipv4Addr::new(192, 168, 127, 254),
            Ipv4Addr::new(192, 168, 127, 3),
        );
        // eth0 and eth1 share VM 0; the observer belongs to VM 1.
        let listen = vec![
            (s0.clone(), ip0, 0),
            (s1.clone(), ip1, 0),
            (s_other.clone(), ip_other, 1),
        ];
        spawn_switch(listen).await;
        let mut eth0 = UnixStream::connect(&s0).await.unwrap();
        let mut other = UnixStream::connect(&s_other).await.unwrap();
        let (mac0, mac_other) = ([2, 0, 0, 0, 0, 0x01], [2, 0, 0, 0, 0, 0x03]);

        // Register the observer before checking which frames the switch refuses.
        registered(&mut other, mac_other, ip_other).await;

        // Cross-NIC traffic within one VM must be forwarded.
        let cross = eth(
            BCAST_MAC,
            mac0,
            ETHERTYPE_IPV4,
            &ipv4_payload(ip1, b"cross-nic"),
        );
        send(&mut eth0, &cross).await;
        let got = tokio::time::timeout(DEADLINE, recv(&mut other))
            .await
            .unwrap();
        assert_eq!(got, cross);

        // The same port still cannot source another VM's address. Frames from one port are
        // handled in order, so the next one `other` gets is the honest frame sent after.
        let spoofed = eth(
            BCAST_MAC,
            mac0,
            ETHERTYPE_IPV4,
            &ipv4_payload(ip_other, b"spoof"),
        );
        send(&mut eth0, &spoofed).await;
        send(&mut eth0, &cross).await;
        let got = tokio::time::timeout(DEADLINE, recv(&mut other))
            .await
            .unwrap();
        assert_eq!(got, cross, "another guest's address must still be refused");
    }

    /// Build a minimal DNS query for `name` with the given qtype.
    fn dns_question(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00]); // RD set
        q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1, others 0
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]); // class IN
        q
    }

    #[test]
    fn first_nameserver_tolerates_any_whitespace() {
        use std::net::IpAddr;
        // Tab-separated (as some provisioners emit) must parse, not just single-space.
        assert_eq!(
            first_nameserver("nameserver\t10.10.1.219\n"),
            Some("10.10.1.219".parse::<IpAddr>().unwrap())
        );
        // Single space, multiple spaces, and leading indentation all work.
        assert_eq!(
            first_nameserver("nameserver 1.1.1.1"),
            Some("1.1.1.1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            first_nameserver("  nameserver   8.8.8.8  "),
            Some("8.8.8.8".parse::<IpAddr>().unwrap())
        );
        // First entry wins; comments and other directives are skipped.
        assert_eq!(
            first_nameserver(
                "# comment\nsearch corp.example.com\nnameserver\t9.9.9.9\nnameserver 1.1.1.1\n"
            ),
            Some("9.9.9.9".parse::<IpAddr>().unwrap())
        );
        // Only the first token is read, so a trailing inline comment is ignored.
        assert_eq!(
            first_nameserver("nameserver 1.1.1.1 # corp resolver\n"),
            Some("1.1.1.1".parse::<IpAddr>().unwrap())
        );
        // A bare keyword, a glued token, a commented-out line, or no nameserver at
        // all yields None.
        assert_eq!(first_nameserver("nameserver\n"), None);
        assert_eq!(first_nameserver("nameserverfoo 1.2.3.4\n"), None);
        assert_eq!(first_nameserver(";nameserver 9.9.9.9\n"), None);
        assert_eq!(first_nameserver("search corp.example.com\n"), None);
    }

    #[test]
    fn all_nameservers_collects_every_entry_in_order() {
        use std::net::IpAddr;
        let p = |s: &str| s.parse::<IpAddr>().unwrap();
        // Every `nameserver` line, in file order, tab- or space-separated, other directives and
        // inline comments skipped — the switch rotates across all of them, not just the first.
        assert_eq!(
            all_nameservers(
                "search corp.example.com\nnameserver 1.1.1.1\nnameserver\t8.8.8.8\n  nameserver   9.9.9.9 # corp\n"
            ),
            vec![p("1.1.1.1"), p("8.8.8.8"), p("9.9.9.9")]
        );
        // A bare keyword and a glued token contribute nothing; empty input is empty.
        assert_eq!(
            all_nameservers("nameserver\nnameserverfoo 1.2.3.4\n"),
            Vec::<IpAddr>::new()
        );
        assert_eq!(all_nameservers(""), Vec::<IpAddr>::new());
    }

    #[test]
    fn resolver_answers_service_a_records() {
        let lan = Cfg {
            gateway: Ipv4Addr::new(192, 168, 127, 1),
            prefix: 24,
        };
        let mut hosts = HashMap::new();
        hosts.insert("redis.lan".to_string(), Ipv4Addr::new(192, 168, 127, 3));
        // A query for a known name -> one A answer with the mapped IP.
        let resp =
            local_answer(&dns_question(0x1234, "redis.lan", 1), &hosts, lan).expect("A answer");
        assert_eq!(&resp[0..2], &[0x12, 0x34]); // echoed id
        assert_eq!(resp[2] & 0x80, 0x80); // QR=1
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT
        assert_eq!(&resp[resp.len() - 4..], &[192, 168, 127, 3]); // A rdata
        // case-insensitive match
        assert!(local_answer(&dns_question(1, "REDIS.LAN", 1), &hosts, lan).is_some());
        // AAAA for a known name -> NODATA (no answers), never forwarded upstream.
        let aaaa = local_answer(&dns_question(2, "redis.lan", 28), &hosts, lan).expect("NODATA");
        assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 0); // ANCOUNT 0
        // unknown name -> not answered locally (caller forwards upstream)
        assert!(local_answer(&dns_question(3, "github.com", 1), &hosts, lan).is_none());
    }

    #[test]
    fn dns_query_matches_only_gateway_port_53() {
        let gw = Ipv4Addr::new(192, 168, 127, 1);
        let udp = |dst: [u8; 4], dport: u16| {
            let b = etherparse::PacketBuilder::ipv4([192, 168, 127, 2], dst, 64).udp(40000, dport);
            let mut v = Vec::with_capacity(b.size(1));
            b.write(&mut v, b"q").unwrap();
            v
        };
        assert!(dns_query(&udp(gw.octets(), 53), gw).is_some());
        assert!(dns_query(&udp(gw.octets(), 80), gw).is_none()); // wrong port
        assert!(dns_query(&udp([8, 8, 8, 8], 53), gw).is_none()); // not the gateway
    }

    #[test]
    fn dns_error_echoes_the_question_with_the_rcode() {
        let query = dns_question(0xbeef, "pool.ntp.org", 1);
        let (_, _, qend) = parse_question(&query).expect("question parses");
        for (build, rcode, aa) in [
            (
                dns_servfail as fn(&[u8], usize) -> Vec<u8>,
                RCODE_SERVFAIL,
                0,
            ),
            (
                dns_nxdomain as fn(&[u8], usize) -> Vec<u8>,
                RCODE_NXDOMAIN,
                0x04,
            ),
        ] {
            let resp = build(&query, qend);
            assert_eq!(&resp[0..2], &[0xbe, 0xef]); // echoed id
            assert_eq!(resp[2] & 0x80, 0x80); // QR=1
            assert_eq!(resp[2] & 0x04, aa); // AA only where the switch is authoritative
            assert_eq!(resp[2] & 0x01, 0x01); // RD copied from the query
            assert_eq!(resp[3] & 0x80, 0x80); // RA=1
            assert_eq!(resp[3] & 0x0f, rcode);
            assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1); // QDCOUNT
            assert_eq!(&resp[6..12], &[0, 0, 0, 0, 0, 0]); // no answers, NS or additional
            assert_eq!(&resp[12..], &query[12..qend]); // the question, verbatim
        }
    }

    #[tokio::test]
    async fn forward_upstream_reports_why_it_failed() {
        let query = dns_question(1, "pool.ntp.org", 1);
        // A bound socket that never answers: the deadline expires.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let err = forward_upstream_with(
            &query,
            silent.local_addr().unwrap(),
            Duration::from_millis(150),
        )
        .await
        .expect_err("a silent upstream times out");
        assert!(matches!(err, UpstreamError::Timeout(_)), "{err}");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "no reply in 150ms");

        // No socket takes the datagram: the ICMP port-unreachable surfaces on the connected
        // socket's recv. The port stays held, so no parallel bind can take it, and its holder
        // is connected elsewhere, so a datagram from another source finds no socket.
        let holder = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        holder.connect("127.0.0.1:9").unwrap();
        let closed = holder.local_addr().unwrap();
        let err = forward_upstream_with(&query, closed, DEADLINE)
            .await
            .expect_err("a closed port is refused");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused, "{err}");
        drop(holder);

        // A reply shorter than a DNS header is not a reply the switch can relay.
        let stub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = stub.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, from) = stub.recv_from(&mut buf).await.unwrap();
            stub.send_to(&[0u8; 4], from).await.unwrap();
        });
        let err = forward_upstream_with(&query, stub_addr, DEADLINE)
            .await
            .expect_err("a truncated reply is rejected");
        assert!(matches!(err, UpstreamError::Short(4)), "{err}");
        assert_eq!(err.to_string(), "reply too short (4 bytes)");

        // A reply to another query is dropped, and the answer waited for; none, a timeout.
        let stub = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = stub.local_addr().unwrap();
        let answer = {
            let mut a = query.clone();
            a[2] |= 0x80;
            a
        };
        let stray = {
            let mut s = answer.clone();
            s[0] ^= 0xff;
            s
        };
        let (stray2, answer2) = (stray.clone(), answer.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, from) = stub.recv_from(&mut buf).await.unwrap();
            stub.send_to(&stray2, from).await.unwrap();
            stub.send_to(&answer2, from).await.unwrap();
            let (_, from) = stub.recv_from(&mut buf).await.unwrap();
            stub.send_to(&stray2, from).await.unwrap();
        });
        let got = forward_upstream_with(&query, stub_addr, DEADLINE)
            .await
            .unwrap();
        assert_eq!(got, answer);
        let err = forward_upstream_with(&query, stub_addr, Duration::from_millis(300))
            .await
            .expect_err("only a stray came back");
        assert!(matches!(err, UpstreamError::Timeout(_)), "{err}");
    }

    /// Whole-lookup budget for an expected answer. These tests exercise the short probes;
    /// leave enough overall time for host scheduling delays, which can otherwise exhaust
    /// the budget and fail a lookup that would succeed.
    const ANSWERED_BUDGET: Duration = Duration::from_secs(30);

    #[tokio::test]
    async fn resolve_upstream_retries_past_a_dropped_datagram() {
        // A resolver that drops the first datagram and answers the second — the pattern a
        // loaded resolver shows under a burst of parallel lookups (a yarn/npm fetch). One try
        // would SERVFAIL; the retry must recover it.
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        // Answer every retry. A slow reply can miss the second probe, leaving the
        // last attempt to use the remaining budget.
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = server.recv_from(&mut buf).await.unwrap(); // first datagram: dropped
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80; // QR: mark as a response
                server.send_to(&resp, from).await.unwrap();
            }
        });
        let query = dns_question(1, "registry.yarnpkg.com", 1);
        let resp = resolve_upstream_with(
            &query,
            &[addr],
            3,
            Duration::from_millis(200),
            ANSWERED_BUDGET,
        )
        .await
        .expect("a retry recovers a single dropped datagram");
        assert_eq!(resp.reply[0..2], query[0..2]); // same transaction id
        assert_eq!(resp.reply[2] & 0x80, 0x80); // and it is a response
    }

    #[tokio::test]
    async fn resolve_upstream_fails_over_to_a_healthy_resolver() {
        // The first resolver is a black hole (bound, never answers); the second answers. The
        // lookup must succeed by rotating onto the second within the try budget.
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap(); // held so the port stays bound (times out)
        let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        // Answer every live probe in case a reply arrives late. Four attempts give
        // the live resolver the remaining budget on the last try.
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = live.recv_from(&mut buf).await.unwrap();
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80;
                live.send_to(&resp, from).await.unwrap();
            }
        });
        let query = dns_question(7, "example.com", 1);
        let resp = resolve_upstream_with(
            &query,
            &[dead_addr, live_addr],
            4,
            Duration::from_millis(200),
            ANSWERED_BUDGET,
        )
        .await
        .expect("failover reaches the healthy resolver");
        assert_eq!(resp.reply[0..2], query[0..2]);
        drop(dead);
    }

    #[tokio::test]
    async fn resolve_upstream_gives_up_when_every_try_fails() {
        // Two bound-but-silent resolvers: every try times out, so the lookup surfaces the last
        // fault — the Err `handle_dns` turns into the guest's SERVFAIL.
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (aa, ba) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let query = dns_question(3, "nope.example", 1);
        let err = resolve_upstream_with(
            &query,
            &[aa, ba],
            3,
            Duration::from_millis(60),
            Duration::from_millis(200),
        )
        .await
        .expect_err("every try times out");
        assert!(matches!(err, UpstreamError::Timeout(_)), "{err}");
        drop((a, b));
    }

    #[tokio::test]
    async fn a_truncated_answer_is_recovered_over_tcp_while_the_guest_keeps_the_udp_reply() {
        use tokio::net::TcpListener;
        // One address answers UDP with a TC-truncated datagram and TCP with the full record set.
        // A free UDP port can have its TCP twin held by a parallel test: retry on a new one.
        let (udp, tcp, addr) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            match TcpListener::bind(addr).await {
                Ok(tcp) => break (udp, tcp, addr),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("bind {addr}/tcp: {e}"),
            }
        };
        // Every try is answered: on a loaded host an answer can miss its probe.
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80 | 0x02; // QR + TC: a truncated response
                udp.send_to(&resp, from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            let (mut sock, _) = tcp.accept().await.unwrap();
            let mut lenbuf = [0u8; 2];
            sock.read_exact(&mut lenbuf).await.unwrap();
            let mut msg = vec![0u8; u16::from_be_bytes(lenbuf) as usize];
            sock.read_exact(&mut msg).await.unwrap();
            msg[2] |= 0x80; // QR, and not truncated
            msg.push(0xAB); // a sentinel byte marking this as the full-record TCP body
            sock.write_all(&(msg.len() as u16).to_be_bytes())
                .await
                .unwrap();
            sock.write_all(&msg).await.unwrap();
        });
        let query = dns_question(4, "cdn.example", 1);
        let answer = resolve_upstream_with(
            &query,
            &[addr],
            3,
            Duration::from_millis(500),
            ANSWERED_BUDGET,
        )
        .await
        .expect("the truncated answer resolves");
        // The guest keeps the UDP-sized (still TC-marked) reply, not the oversized TCP body.
        assert_eq!(answer.reply[0..2], query[0..2]);
        assert_eq!(answer.reply[2] & 0x02, 0x02);
        // Pinning, though, reads the full TCP record set.
        let full = answer.full.as_deref().expect("TCP recovered the full set");
        assert_eq!(full[2] & 0x02, 0, "the TCP answer is not truncated");
        assert_eq!(*full.last().unwrap(), 0xAB);
        assert_eq!(answer.pin_source(), full);
        assert!(answer.degraded.is_none());
    }

    #[tokio::test]
    async fn a_truncated_answer_with_no_tcp_falls_back_to_the_udp_reply() {
        // UDP truncates; nothing answers TCP on that port, so the guest still gets the truncated
        // reply, pinning runs on it, and the TCP fault is recorded for the operator. The TCP
        // port is held bound but not listening, so no parallel test can listen there and a
        // connect is refused at once. A free UDP port can have its TCP twin taken: retry.
        let (udp, _tcp, addr) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            let tcp = tokio::net::TcpSocket::new_v4().unwrap();
            match tcp.bind(addr) {
                Ok(()) => break (udp, tcp, addr),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("bind {addr}/tcp: {e}"),
            }
        };
        // Every try is answered: on a loaded host an answer can miss its probe.
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x80 | 0x02;
                udp.send_to(&resp, from).await.unwrap();
            }
        });
        let query = dns_question(5, "cdn.example", 1);
        let answer = resolve_upstream_with(
            &query,
            &[addr],
            3,
            Duration::from_millis(500),
            ANSWERED_BUDGET,
        )
        .await
        .expect("a truncated answer still resolves for the guest");
        assert_eq!(answer.reply[2] & 0x02, 0x02);
        assert!(answer.full.is_none());
        assert!(
            answer.degraded.is_some(),
            "the failed TCP recovery is recorded"
        );
        assert_eq!(answer.pin_source(), answer.reply.as_slice());
    }

    #[tokio::test]
    async fn forward_upstream_tcp_round_trips_a_length_prefixed_message() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut lenbuf = [0u8; 2];
            sock.read_exact(&mut lenbuf).await.unwrap();
            let mut msg = vec![0u8; u16::from_be_bytes(lenbuf) as usize];
            sock.read_exact(&mut msg).await.unwrap();
            msg[2] |= 0x80; // QR
            sock.write_all(&(msg.len() as u16).to_be_bytes())
                .await
                .unwrap();
            sock.write_all(&msg).await.unwrap();
        });
        let query = dns_question(9, "files.pythonhosted.org", 1);
        let resp = forward_upstream_tcp(&query, addr, DEADLINE)
            .await
            .expect("tcp exchange returns the framed response");
        assert_eq!(resp[0..2], query[0..2]);
        assert_eq!(resp[2] & 0x80, 0x80);
    }

    #[test]
    fn truncation_flag_is_read_from_the_header() {
        let mut msg = dns_question(1, "x.example", 1);
        assert!(!is_truncated(&msg));
        msg[2] |= 0x02; // TC
        assert!(is_truncated(&msg));
        assert!(!is_truncated(&[0u8; 2])); // too short to carry a flags byte
    }

    #[test]
    fn upstreams_keep_the_local_resolver_stub_first_and_its_uplinks_as_fallbacks() {
        let stub: std::net::IpAddr = "127.0.0.53".parse().unwrap();
        let a: std::net::IpAddr = "10.10.1.218".parse().unwrap();
        let b: std::net::IpAddr = "10.10.1.219".parse().unwrap();
        // Keep the systemd-resolved stub first for split-DNS routing, then its uplinks.
        assert_eq!(choose_upstreams(vec![stub], vec![a, b]), vec![stub, a, b]);
        // Real resolvers already in resolv.conf -> keep them, ignore the uplink file.
        assert_eq!(choose_upstreams(vec![a], vec![b]), vec![a]);
        // Empty resolv.conf -> fall back to the uplinks.
        assert_eq!(choose_upstreams(vec![], vec![a, b]), vec![a, b]);
        // The stub, but no usable uplinks -> just the stub.
        assert_eq!(choose_upstreams(vec![stub], vec![]), vec![stub]);
        assert_eq!(choose_upstreams(vec![stub], vec![stub]), vec![stub]);
        // The host already lists a real resolver alongside the stub -> keep both as-is.
        assert_eq!(choose_upstreams(vec![stub, a], vec![a, b]), vec![stub, a]);
        // A repeated uplink is appended once.
        assert_eq!(
            choose_upstreams(vec![stub], vec![a, a, b]),
            vec![stub, a, b]
        );
    }

    #[test]
    fn qtype_name_is_the_mnemonic_or_the_number() {
        assert_eq!(qtype_name(1), "A");
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(255), "255"); // ANY: no mnemonic, so the number
    }

    #[test]
    fn log_limiter_collapses_a_burst_into_one_line() {
        let limiter = LogLimiter::new(DNS_LOG_WINDOW);
        let up: SocketAddr = "127.0.0.53:53".parse().unwrap();
        let refused = (up, std::io::ErrorKind::ConnectionRefused);
        let t0 = Instant::now();
        assert_eq!(limiter.admit(refused, t0), Some(0)); // first of its kind: print it
        assert_eq!(limiter.admit(refused, t0 + Duration::from_secs(1)), None);
        assert_eq!(limiter.admit(refused, t0 + Duration::from_secs(29)), None);
        // A different fault on the same upstream is its own line.
        assert_eq!(
            limiter.admit((up, std::io::ErrorKind::TimedOut), t0),
            Some(0)
        );
        // Past the window: print again, carrying the two lines swallowed in between.
        let past = t0 + DNS_LOG_WINDOW + Duration::from_secs(1);
        assert_eq!(limiter.admit(refused, past), Some(2));
        // …and the count starts over.
        assert_eq!(limiter.admit(refused, past + Duration::from_secs(1)), None);
        assert_eq!(limiter.admit(refused, past + DNS_LOG_WINDOW), Some(1));
    }

    /// Each limiter throttles on its own window: the same fault prints again once the shorter
    /// window has passed while the longer one still suppresses it.
    #[test]
    fn a_limiters_window_is_its_own() {
        let short = LogLimiter::new(Duration::from_secs(1));
        let long = LogLimiter::new(Duration::from_secs(60));
        let dst: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let fault = (dst, std::io::ErrorKind::ConnectionReset);
        let t0 = Instant::now();
        assert_eq!(short.admit(fault, t0), Some(0));
        assert_eq!(long.admit(fault, t0), Some(0));
        // Two seconds on: past the short window, still inside the long one.
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(short.admit(fault, t1), Some(0));
        assert_eq!(long.admit(fault, t1), None);
    }

    #[test]
    fn dhcp_pool_is_stable_per_mac() {
        let cfg = Cfg {
            gateway: Ipv4Addr::new(192, 168, 127, 1),
            prefix: 24,
        };
        let mut inner = Inner {
            next_idx: FIRST_LEASE,
            ..Inner::default()
        };
        let a = [0xaa; 6];
        let b = [0xbb; 6];
        // distinct MACs draw sequential leases; the same MAC keeps its address
        assert_eq!(
            alloc_lease(&mut inner, &cfg, a),
            Some(Ipv4Addr::new(192, 168, 127, 2))
        );
        assert_eq!(
            alloc_lease(&mut inner, &cfg, b),
            Some(Ipv4Addr::new(192, 168, 127, 3))
        );
        assert_eq!(
            alloc_lease(&mut inner, &cfg, a),
            Some(Ipv4Addr::new(192, 168, 127, 2))
        );
    }

    #[test]
    fn an_unrouted_lease_carries_no_router_or_resolver() {
        let (sw, _port, _egress) = two_vm_switch(Egress::new(&[], &[]).unwrap());
        let tapped = [0x52, 0x54, 0x00, 0xa8, 0xe7, 0x03];
        let tapped_ip = Ipv4Addr::new(192, 168, 231, 3);
        let mut discover = vec![0u8; 240];
        discover[0] = 1; // BOOTREQUEST
        discover[236..240].copy_from_slice(&[99, 130, 83, 99]);
        discover.extend_from_slice(&[53, 1, 1, 255]);
        let mut ip = Vec::new();
        etherparse::PacketBuilder::ipv4([0, 0, 0, 0], [255, 255, 255, 255], 64)
            .udp(68, DHCP_SERVER_PORT)
            .write(&mut ip, &discover)
            .unwrap();
        let mut inner = sw.inner.lock().unwrap();
        inner.reservations.insert(tapped, tapped_ip);
        inner.unrouted.insert(tapped_ip);
        // The reply's options: past ethernet, IPv4, UDP and the fixed BOOTP fields.
        let options = |reply: Vec<u8>| reply[ETH_HDR + 20 + 8 + 240..].to_vec();
        let routed = options(sw.dhcp(&mut inner, &ip, [0xaa; 6]).unwrap());
        assert_eq!(dhcp_option(&routed, 3), Some(&[192, 168, 231, 1][..]));
        assert_eq!(dhcp_option(&routed, 6), Some(&[192, 168, 231, 1][..]));
        let reply = sw.dhcp(&mut inner, &ip, tapped).unwrap();
        assert_eq!(reply[ETH_HDR + 20 + 8 + 16..][..4], tapped_ip.octets());
        let unrouted = options(reply);
        assert_eq!(dhcp_option(&unrouted, 1), Some(&[255, 255, 255, 0][..]));
        assert_eq!(dhcp_option(&unrouted, 3), None);
        assert_eq!(dhcp_option(&unrouted, 6), None);
    }

    #[test]
    fn reserved_mac_gets_its_ip_and_pool_skips_it() {
        let cfg = Cfg {
            gateway: Ipv4Addr::new(192, 168, 127, 1),
            prefix: 24,
        };
        let reserved_mac = [0x52, 0x54, 0x00, 0xa8, 0x7f, 0xfe];
        let reserved_ip = Ipv4Addr::new(192, 168, 127, 254);
        let mut inner = Inner {
            next_idx: FIRST_LEASE,
            reservations: HashMap::from([(reserved_mac, reserved_ip)]),
            ..Inner::default()
        };
        // The reserved MAC always gets its reserved IP, not a pool address.
        assert_eq!(
            alloc_lease(&mut inner, &cfg, reserved_mac),
            Some(reserved_ip)
        );
        // …and it is recorded as a lease (so ARP/DNS route-back stays consistent).
        assert_eq!(inner.leases.get(&reserved_mac), Some(&reserved_ip));
        // A non-reserved MAC still draws from the pool bottom (.2).
        assert_eq!(
            alloc_lease(&mut inner, &cfg, [0xbb; 6]),
            Some(Ipv4Addr::new(192, 168, 127, 2))
        );

        // A reserved IP inside the pool range is skipped when advancing the pool.
        let low_reserved = Ipv4Addr::new(192, 168, 127, 3);
        let mut inner = Inner {
            next_idx: FIRST_LEASE,
            reservations: HashMap::from([([0x52, 0x54, 0x00, 0xa8, 0x7f, 0x03], low_reserved)]),
            ..Inner::default()
        };
        assert_eq!(
            alloc_lease(&mut inner, &cfg, [0xaa; 6]),
            Some(Ipv4Addr::new(192, 168, 127, 2))
        );
        // .3 is reserved for another MAC, so the next pool lease is .4, not .3.
        assert_eq!(
            alloc_lease(&mut inner, &cfg, [0xcc; 6]),
            Some(Ipv4Addr::new(192, 168, 127, 4))
        );
    }

    /// A scratch byte channel for the counter tests, where the rest of this module's tests
    /// put theirs.
    fn bytes_channel(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("vk-switch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch dir");
        dir.join(crate::egress_report::NET_BYTES)
    }

    /// Every byte counted reaches the channel exactly once, however many publishers race.
    /// The reader sums the deltas, so a publish that went backwards would both lose its own
    /// figure and — the totals being unsigned — invent an astronomical one in its place,
    /// which `admit` would then remember as this job's appetite for a fortnight.
    #[test]
    fn racing_publishers_sum_to_exactly_what_was_counted() {
        const THREADS: u64 = 8;
        const EACH: u64 = 2000;
        const SENT: u64 = 8192;
        const RECEIVED: u64 = 4096;

        let path = bytes_channel("racing");
        let guard = Arc::new(
            EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
                .with_bytes_log(Some(path.clone())),
        );
        guard.open_bytes();
        let writers: Vec<_> = (0..THREADS)
            .map(|_| {
                let guard = Arc::clone(&guard);
                std::thread::spawn(move || {
                    for _ in 0..EACH {
                        guard.count(SENT, RECEIVED);
                        guard.publish_bytes();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().expect("a publishing thread panicked");
        }
        // Whatever the threads left unpublished goes out here, so the sum is the whole of it.
        guard.publish_bytes();

        assert_eq!(
            crate::egress_report::read_net_bytes(&path),
            Some((THREADS * EACH * SENT, THREADS * EACH * RECEIVED))
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// The two directions are kept apart, and a channel nobody wrote to reads as nothing at
    /// all rather than as a pair of zeros — the distinction the trace line rests on.
    #[test]
    fn each_direction_is_counted_on_its_own_side() {
        let path = bytes_channel("directions");
        let guard = EgressGuard::new(Egress::AllowAll, Ipv4Addr::new(192, 168, 127, 1))
            .with_bytes_log(Some(path.clone()));

        assert_eq!(crate::egress_report::read_net_bytes(&path), None);
        guard.open_bytes();
        assert_eq!(crate::egress_report::read_net_bytes(&path), Some((0, 0)));

        guard.count(1500, 0);
        guard.count(0, 9000);
        guard.publish_bytes();
        assert_eq!(
            crate::egress_report::read_net_bytes(&path),
            Some((1500, 9000))
        );

        // Nothing moved since, so nothing is appended and the totals stand.
        guard.publish_bytes();
        assert_eq!(
            crate::egress_report::read_net_bytes(&path),
            Some((1500, 9000))
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
