//! Shared formats for `vk` and local readers such as `vk-hub`, and for `vk node` and
//! `vk-hub` in fleet mode. Shared message types and signing payloads prevent format drift;
//! each side handles its own transport, storage and crypto.
//!
//! Five exchanges exist, and [`registry`] adds a sixth for a registry the hub manages, with
//! [`token`]'s tokens, and [`gitlab`] a seventh for a `vk-gitlab` relay:
//!
//! - **Workloads**: `vk workloads` prints the VMs running on its host for its user as a
//!   [`WorkloadList`], one JSON document per line, for a local UI or any other reader on the
//!   host. The list's fields are only ever added to, each optional, and [`WORKLOADS_VERSION`]
//!   changes only for a change an older reader would misread.
//! - **Enrollment**: `POST` [`ENROLL_PATH`] with an [`EnrollRequest`] — a single-use token and
//!   the node's ed25519 public key, signed with the matching private key so the hub pins a
//!   key the caller actually holds. The hub answers with an [`EnrollResponse`] naming the
//!   node's ID and the release keys it is to pin, or an [`ErrorBody`].
//! - **The session**: a WebSocket at [`NODE_PATH`], JSON in text frames, [`NodeMsg`] one way
//!   and [`HubMsg`] the other. It opens with [`NodeMsg::Hello`] → [`HubMsg::Challenge`] →
//!   [`NodeMsg::Auth`] → [`HubMsg::Welcome`]; after that the node sends its inventory,
//!   heartbeats and a [`Report`] of its VMs, and from version 2 on the hub steers it.
//! - **A release download**: `GET` [`RELEASE_PATH`]`<sha256>`, which a node makes to fetch the
//!   `vk` an [`Operation::Update`] names, and so only on the word of a version 2 session. It
//!   carries the node's ID, the time and the node's signature over [`download_message`] in the
//!   [`NODE_HEADER`], [`TIME_HEADER`] and [`SIGNATURE_HEADER`] headers; the body is the binary.
//!   A tools download, `GET` [`TOOLS_PATH`]`<sha256>`, fetches the definition an
//!   [`Operation::Tools`] names the same way, signed over [`tools_download_message`]; the body
//!   is the definition's tar.
//! - **The client API** ([`client`]): a job producer holding an API key, or a [`gitlab`] relay
//!   signing each request with its key ([`client::client_request_message`]), reserves
//!   capacity, submits [`job::JobSpec`]s and follows their output and results over HTTP.
//!
//! A registry token ([`token`]) grants access to path prefixes on one registry: the hub signs
//! it, and the registry verifies it against the token keys the hub sends in its desired state,
//! without calling the hub back.
//!
//! **Versioning.** Each side of a session speaks a [`VersionRange`], and the hub picks the
//! highest version both ranges contain ([`VersionRange::negotiate`]); every message after the
//! challenge is in that version. The node checks the pick against both ranges
//! ([`VersionRange::accepts_pick`]), and both ranges and the pick are signed into the auth
//! ([`auth_message`]), so a peer in the middle cannot steer a session down to an older
//! version. The hello, the challenge and a refusal are read before a version is agreed, so
//! their shapes are frozen: a later version may add optional fields to them and nothing else.
//! Enrollment is versioned by its `/v1/` path. Version 1, first released in 0.83.0, is
//! frozen: a message or variant an older peer could not parse takes a new version, and only
//! optional fields are added within one. Enrollment's `/v1/` request and response fall under
//! the same rule, and [`TLS_EXPORTER_LABEL`] and the signed payloads' layout are part of
//! version 1 too. Tests pin every message's JSON and the signed payloads' bytes.
//!
//! Version 2 ([`STEERING`]) adds [`HubMsg::Desired`], [`HubMsg::Command`], [`HubMsg::Recorded`],
//! [`NodeMsg::Ack`] and [`Report`]'s steering fields. Absent steering fields are omitted from
//! the wire, preserving version-1 report bytes. Version-1 sessions carry monitoring only;
//! a node connected to a version-1 hub follows its local policy alone. Version 2 also carries
//! updates and resets: [`Operation::Update`], [`Operation::Reset`], the
//! [`NodeState::Maintenance`] and [`NodeState::Validating`] states, the report's
//! [`UpdateProgress`], and the release download. [`Versions::vk_sha256`] is an optional
//! inventory field, which a hub of any version reads or ignores.
//!
//! Version 3 ([`JOBS`]) adds job placement: [`NodeMsg::Job`] and [`HubMsg::Job`] carry
//! [`dispatch`]'s reservations, job starts, output and results, and a job message in a
//! session below it is a protocol error. [`PROTOCOL`] stays at 1 to 2; a peer that places or
//! runs jobs negotiates from a range of its own reaching [`JOBS`]. Producers such as
//! `vk-gitlab` submit [`job`]'s specs through the hub's [`client`] API.
//!
//! Version 4 ([`TOOLS`]) adds the CI tools a hub has its nodes build: [`Operation::Tools`],
//! [`Report::tools`] and the tools download. A hub sends no such command in a session below
//! it, and a node leaves the report's tools progress out there. [`Versions::tools`] is an
//! optional inventory field, which a hub of any version reads or ignores, as are its own
//! optional [`ToolsInstalled::files`], [`ToolsInstalled::egress`] and [`ToolsInstalled::check`].
//!
//! Version 5 ([`RUNNER_NONE`]) adds [`RunnerMode::None`], a node that runs no gitlab-runner. In
//! a session below it a node reports that mode as [`RunnerMode::External`], which an older hub
//! reads and steers more cautiously: it leaves the node out of an unforced rollout.
//!
//! Version 6 ([`LIVE_EGRESS`]) adds [`dispatch::NodeJobMsg::Egress`], a running job's egress
//! report. Below it a node sends the report with the job's result only.
//!
//! Version 7 ([`REGISTRY_ACCESS`]) adds [`HubMsg::RegistryAccess`], the node's own token for the
//! registry its `[registry]` names, renewed or cleared by the hub, and the token it lends its own
//! runner's guests. A hub sends none below it, nor `guest_credential = "job-or-node"` in the
//! node's settings.
//!
//! **Steering.** From version 2 the node's [`Report`] also carries its observed state — the
//! desired state it last applied, its [`NodeState`], whether its runner is taking jobs, its
//! concurrency, drain and update progress — and the node acks every command whose
//! outcome the hub has not yet recorded. The hub answers each ack with [`HubMsg::Recorded`],
//! resends desired state to a node whose report shows it behind, and resends commands that
//! have no final outcome; the node recognizes a command it journaled by its ID and answers
//! with the outcome it recorded rather than acting twice.
//!
//! **Display.** Every string a host reports is the host's to choose; whoever prints one to a
//! terminal, a log or a page passes it through [`display_safe`] first. Escaping it for the
//! markup it lands in — HTML, say — stays the printer's job.
//!
//! Node IDs, incarnations and command IDs are 16 random bytes as lowercase hex ([`valid_id`]):
//! the node ID the hub assigns at enrollment, the incarnation a node draws each time `vk node
//! run` starts, and the ID the hub gives each [`Command`]. Keys, signatures and nonces are
//! lowercase hex too, read with [`from_hex_lower`], except a release key's and its signature,
//! which are base64 ([`to_base64`]) in configuration, beside a binary and in
//! [`Operation::Update`]. A token key ([`token::TokenKey`]) is base64 too, and a token
//! base64url ([`token::to_base64url`]).
//! Timestamps are seconds since the Unix epoch.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Embed `<program> <version>` in the calling binary, NUL on both sides, so the version
/// stands as a string of its own: the hub refuses to add a release that lacks it
/// (`vk-hub release add`, or a fetch from GitHub). The compiler would otherwise store the
/// version only run together with other literals. Invoke it once in each released binary.
#[macro_export]
macro_rules! version_mark {
    ($program:literal) => {
        #[used]
        static VERSION_MARK: &str = concat!("\0", $program, " ", env!("CARGO_PKG_VERSION"), "\0");
    };
}

pub mod client;
pub mod definition;
pub mod dispatch;
pub mod dockerfile;
pub mod egress;
pub mod gitlab;
pub mod job;
pub mod registry;
pub mod settings;
pub mod stamp;
pub mod token;

/// Where a node enrolls.
pub const ENROLL_PATH: &str = "/v1/enroll";

/// Where a node holds its session.
pub const NODE_PATH: &str = "/v1/node";

/// Where a node downloads a release: this, then the release's sha256 in lowercase hex. A hub
/// that holds releases serves it; a node fetches from it only for an [`Operation::Update`].
pub const RELEASE_PATH: &str = "/v1/releases/";

/// Where a node downloads a tools definition: this, then the definition's sha256 in lowercase
/// hex. A node fetches from it only for an [`Operation::Tools`], with the headers a release
/// download carries, signed over [`tools_download_message`].
pub const TOOLS_PATH: &str = "/v1/tools/";

/// A release download's header carrying the node's ID ([`valid_id`]).
pub const NODE_HEADER: &str = "vk-node";

/// A release download's header carrying when the node signed, decimal seconds since the Unix
/// epoch.
pub const TIME_HEADER: &str = "vk-time";

/// A release download's header carrying the node's ed25519 signature over
/// [`download_message`], lowercase hex.
pub const SIGNATURE_HEADER: &str = "vk-signature";

/// How far a download's signed time may be from the hub's clock. The signature is bound to
/// the connection as well, so this bounds only how long a signature made for one connection
/// could sit before it is used on it.
pub const DOWNLOAD_SKEW_SECS: u64 = 300;

/// Length of a sha256 digest.
pub const SHA256_LEN: usize = 32;

/// The [`WorkloadList`] version this build writes and reads.
pub const WORKLOADS_VERSION: u32 = 1;

/// The most workloads a [`WorkloadList`] or a node's [`Report`] carries.
pub const MAX_WORKLOADS: usize = 256;

/// The most bytes a [`WorkloadList`]'s workloads take, serialized.
pub const MAX_WORKLOADS_BYTES: usize = 256 * 1024;

/// The protocol versions this build speaks.
pub const PROTOCOL: VersionRange = VersionRange { min: 1, max: 2 };

/// The first protocol version with desired state and commands. Earlier versions support
/// monitoring only.
pub const STEERING: u32 = 2;

/// The first protocol version carrying [`NodeMsg::Job`] and [`HubMsg::Job`]. Not in
/// [`PROTOCOL`]; peers implementing it use their own range that includes it.
pub const JOBS: u32 = 3;

/// The first protocol version carrying tools definitions: [`Operation::Tools`],
/// [`Report::tools`] and the tools download. Not in [`PROTOCOL`] either.
pub const TOOLS: u32 = 4;

/// The first protocol version whose [`Report::runner`] may be [`RunnerMode::None`]. Not in
/// [`PROTOCOL`] either.
pub const RUNNER_NONE: u32 = 5;

/// The first protocol version carrying [`dispatch::NodeJobMsg::Egress`]. Not in [`PROTOCOL`]
/// either.
pub const LIVE_EGRESS: u32 = 6;

/// The first protocol version carrying [`HubMsg::RegistryAccess`]. Not in [`PROTOCOL`] either.
pub const REGISTRY_ACCESS: u32 = 7;

/// The largest tools definition — a build context packed as a tar — a hub holds and a node
/// takes: a Dockerfile and the few files it copies, not the tools themselves.
pub const MAX_TOOLS_DEFINITION: u64 = 64 << 20;

/// Tools definitions must provide `git` for cloning when the job image lacks it.
/// Hub jobs need no `gitlab-runner`: `vk-agent` archives and extracts caches and
/// artifacts, and the node transfers them.
pub const REQUIRED_TOOLS: [&str; 1] = ["git"];

/// The largest message either side accepts, as a WebSocket message or an enrollment body.
/// An inventory is a few kilobytes; this bounds what a confused or hostile peer can make the
/// other buffer.
pub const MAX_MESSAGE: usize = 1 << 20;

/// Length of an ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;

/// Length of an ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// Length of the nonce in a [`HubMsg::Challenge`].
pub const CHALLENGE_LEN: usize = 32;

/// Length of an ID's random bytes (see [`valid_id`]).
pub const ID_BYTES: usize = 16;

/// An inclusive range of protocol versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRange {
    pub min: u32,
    pub max: u32,
}

impl VersionRange {
    /// The highest version both ranges contain, or `None` when they do not overlap. An
    /// inverted range contains nothing.
    pub fn negotiate(self, theirs: VersionRange) -> Option<u32> {
        let low = self.min.max(theirs.min);
        let high = self.max.min(theirs.max);
        (self.min <= self.max && theirs.min <= theirs.max && low <= high).then_some(high)
    }

    /// Whether `picked`, the version a hub's challenge names, is the one
    /// [`negotiate`](Self::negotiate) gives for these ranges. A node checks this before it
    /// signs, so nobody else gets to choose the session's version.
    pub fn accepts_pick(self, theirs: VersionRange, picked: u32) -> bool {
        self.negotiate(theirs) == Some(picked)
    }
}

/// Whether `s` is a node ID, incarnation or command ID as this protocol writes one:
/// [`ID_BYTES`] bytes of lowercase hex. IDs become database keys and log fields, so anything
/// else is refused at the boundary.
pub fn valid_id(s: &str) -> bool {
    from_hex_lower::<ID_BYTES>(s).is_some()
}

/// Whether `s` is a sha256 as this protocol writes one: [`SHA256_LEN`] bytes of lowercase hex.
pub fn valid_sha256(s: &str) -> bool {
    from_hex_lower::<SHA256_LEN>(s).is_some()
}

/// `bytes` as lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// Hex back to bytes; `None` for an odd length or a non-hex digit. Either case is accepted.
/// Wire fields use [`from_hex_lower`].
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some((digit(high)? << 4) | digit(low)?))
        .collect()
}

/// Decode exactly `N` bytes of lowercase hex; return `None` otherwise, including uppercase.
/// Every hex wire field uses this reader so each value has one spelling.
pub fn from_hex_lower<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    from_hex(s)?.try_into().ok()
}

/// What a node signs to enroll: the token under the key being enrolled. Proves the caller
/// holds the private half of the key the hub is about to pin, and binds the signature to this
/// one token so it cannot be replayed with another.
///
/// Each signed payload starts with its own label, so a signature made for one purpose is
/// never valid for another, and length-prefixes every variable-length part, so no two
/// different inputs encode alike.
pub fn enroll_message(token: &str, public_key: &[u8]) -> Vec<u8> {
    let mut m = b"vk-fleet enroll v1\0".to_vec();
    part(&mut m, public_key);
    part(&mut m, token.as_bytes());
    m
}

/// The label both sides export TLS keying material under for [`Channel::Tls`] (RFC 5705),
/// which reserves the `EXPERIMENTAL` prefix for labels not registered with IANA.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL-vk-fleet-node-auth";

/// Length of the keying material exported under [`TLS_EXPORTER_LABEL`].
pub const TLS_EXPORTER_LEN: usize = 32;

/// The transport a session's auth is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel<'a> {
    /// A TLS connection, identified by the [`TLS_EXPORTER_LEN`] bytes both ends export under
    /// [`TLS_EXPORTER_LABEL`] with no context: a signature relayed onto another connection —
    /// by a proxy terminating TLS with a certificate the node was tricked into trusting —
    /// does not verify there.
    Tls(&'a [u8; TLS_EXPORTER_LEN]),
    /// Plain TCP, which a hub serves only on loopback. Signed as its own label, so a TLS
    /// session's signature can never be presented as a plaintext one or the reverse.
    Plaintext,
}

/// What a node signs to open a session: the hub's challenge, the node ID and incarnation the
/// hello announced, both version ranges and the version the hub chose from them, and the
/// channel the session runs on. A signature answers exactly one hello, on one connection, at
/// the version both sides meant. A node signs only once [`VersionRange::accepts_pick`] holds
/// for the challenge.
///
/// Every variable-length part is length-prefixed, so no two different inputs encode alike.
pub fn auth_message(
    challenge: &[u8],
    node_id: &str,
    incarnation: &str,
    node_versions: VersionRange,
    hub_versions: VersionRange,
    version: u32,
    channel: Channel<'_>,
) -> Vec<u8> {
    let mut m = b"vk-fleet node-auth v1\0".to_vec();
    part(&mut m, challenge);
    part(&mut m, node_id.as_bytes());
    part(&mut m, incarnation.as_bytes());
    for n in [
        node_versions.min,
        node_versions.max,
        hub_versions.min,
        hub_versions.max,
        version,
    ] {
        m.extend_from_slice(&n.to_be_bytes());
    }
    channel_part(&mut m, channel);
    m
}

/// Append `bytes` to `m` with a big-endian `u64` length prefix to keep inputs unambiguous.
fn part(m: &mut Vec<u8>, bytes: &[u8]) {
    m.extend_from_slice(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
    m.extend_from_slice(bytes);
}

fn channel_part(m: &mut Vec<u8>, channel: Channel<'_>) {
    match channel {
        Channel::Tls(exported) => {
            part(m, b"tls-exporter");
            part(m, exported);
        }
        Channel::Plaintext => part(m, b"plaintext"),
    }
}

/// What a node signs to download the release whose sha256 is `sha256`: its node ID, the
/// digest, the time, and the channel the request arrives on. A signature fetches that one
/// release, on that one connection, near that time.
pub fn download_message(
    node_id: &str,
    sha256: &[u8; SHA256_LEN],
    at: u64,
    channel: Channel<'_>,
) -> Vec<u8> {
    signed_download(
        b"vk-fleet release-download v1\0",
        node_id,
        sha256,
        at,
        channel,
    )
}

/// What a node signs to download tools definition `sha256`: the same fields as
/// [`download_message`], with a distinct label so tools and release signatures cannot
/// authorize each other's downloads.
pub fn tools_download_message(
    node_id: &str,
    sha256: &[u8; SHA256_LEN],
    at: u64,
    channel: Channel<'_>,
) -> Vec<u8> {
    signed_download(
        b"vk-fleet tools-download v1\0",
        node_id,
        sha256,
        at,
        channel,
    )
}

fn signed_download(
    label: &[u8],
    node_id: &str,
    sha256: &[u8; SHA256_LEN],
    at: u64,
    channel: Channel<'_>,
) -> Vec<u8> {
    let mut m = label.to_vec();
    part(&mut m, node_id.as_bytes());
    part(&mut m, sha256);
    m.extend_from_slice(&at.to_be_bytes());
    channel_part(&mut m, channel);
    m
}

/// What a release key signs: the binary's sha256 and release version. The signature binds
/// those bytes to that version, not another version string a hub might supply.
pub fn release_message(sha256: &[u8; SHA256_LEN], version: &str) -> Vec<u8> {
    let mut m = b"vk-fleet release v1\0".to_vec();
    part(&mut m, sha256);
    part(&mut m, version.as_bytes());
    m
}

/// The signing payload for a hub's own `vk-hub` release: [`release_message`]'s fields under
/// a distinct label, so signatures for another program cannot verify as the hub's or vice
/// versa.
pub fn hub_release_message(sha256: &[u8; SHA256_LEN], version: &str) -> Vec<u8> {
    let mut m = b"vk-fleet hub-release v1\0".to_vec();
    part(&mut m, sha256);
    part(&mut m, version.as_bytes());
    m
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `bytes` as standard, padded base64 (RFC 4648 §4).
pub fn to_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let index = (n >> (18 - 6 * i)) & 0x3f;
                out.push(char::from(BASE64[index as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decode standard, padded base64; return `None` for invalid length or alphabet, misplaced
/// padding or nonzero padding bits. Padding is allowed only at the end. Ignore surrounding
/// whitespace because the text often comes from a file.
pub fn from_base64(s: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        BASE64.iter().position(|&b| b == c).map(|v| v as u32)
    }
    let (quads, rest) = s.trim().as_bytes().as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(quads.len() * 3);
    for (i, quad) in quads.iter().enumerate() {
        let last = i + 1 == quads.len();
        let pad = quad.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for &c in &quad[..4 - pad] {
            n = (n << 6) | value(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        // Bits below what the padding keeps must be zero: one encoding per input.
        let keep = 3 - pad;
        if bytes[keep..].iter().any(|&b| b != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Some(out)
}

/// The longest string of a host's that is kept for display.
pub const MAX_DISPLAY: usize = 256;

/// Whether `url` is fit for a page to link to: an absolute `https://` or `http://` URL — a
/// GitLab on a private network is often served over plain http — with a host and no
/// userinfo, of printable ASCII but for quotes, angle brackets, backslashes and backticks,
/// and at most [`MAX_DISPLAY`] bytes. Anything else — another scheme, a relative URL, one a
/// browser would read differently from how it reads — is not a link.
pub fn is_web_link(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    url.len() <= MAX_DISPLAY
        && !authority.is_empty()
        && !authority.starts_with(':')
        && !authority.contains('@')
        && url.bytes().all(|b| {
            b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`')
        })
}

/// GitLab's page for job `job_id` of the project at `project_path` on the GitLab at
/// `server_url`, `<server_url>/<project_path>/-/jobs/<job_id>`: `None` unless the job ID is a
/// number, the path is one GitLab gives, and the result [`is_web_link`].
pub fn gitlab_job_url(server_url: &str, project_path: &str, job_id: &str) -> Option<String> {
    let server = server_url.trim_end_matches('/');
    let path_ok = !project_path.is_empty()
        && project_path.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        });
    let id_ok = !job_id.is_empty() && job_id.bytes().all(|b| b.is_ascii_digit());
    if !path_ok || !id_ok || server.contains(['?', '#']) {
        return None;
    }
    Some(format!("{server}/{project_path}/-/jobs/{job_id}")).filter(|u| is_web_link(u))
}

/// For `skip_serializing_if` on a flag that defaults to false.
pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}

/// `s` made safe to print, cut to [`MAX_DISPLAY`] characters. Dropped: control characters
/// and the [`invisible`] ones.
pub fn display_safe(s: &str) -> String {
    display_safe_up_to(s, MAX_DISPLAY)
}

/// [`display_safe`] keeping up to `max` characters, for text whose end matters past
/// [`MAX_DISPLAY`]: a job event's detail, which ends with what happened.
pub fn display_safe_up_to(s: &str, max: usize) -> String {
    s.chars()
        .filter(|&c| !c.is_control() && !invisible(c))
        .take(max)
        .collect()
}

/// Whether `c` is one of the characters that can rewrite or hide what a terminal or a page
/// shows around it without showing itself: the line and paragraph separators, and the
/// invisible format characters — bidirectional marks, overrides and isolates, zero-width and
/// blank fillers, variation selectors, the byte-order mark, tags.
pub fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{17b4}'
            | '\u{17b5}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

/// `POST` [`ENROLL_PATH`]'s body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// The single-use enrollment token an operator issued.
    pub token: String,
    /// The node's ed25519 public key, hex.
    pub public_key: String,
    /// The node's signature over [`enroll_message`], hex.
    pub signature: String,
    /// The node's hostname, as the hub names it until an inventory arrives. Not signed:
    /// untrusted display text.
    pub hostname: String,
}

/// A successful enrollment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub node_id: String,
    /// The ed25519 public keys, base64, a `vk` release's signature is checked against: the
    /// hub's `[nodes] release_keys`. The node pins them with its enrollment; no session
    /// changes them. Absent from an older hub, and ignored by an older node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_keys: Vec<String>,
}

/// Any failed request's body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

/// Node → hub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeMsg {
    /// The first message of a session. Frozen in shape; see the module docs.
    Hello {
        versions: VersionRange,
        node_id: String,
        /// New each time `vk node run` starts, so the hub tells a reconnect from a restart.
        incarnation: String,
        /// The `vk` release, for display and the hub's log.
        vk_version: String,
    },
    /// The node's ed25519 signature over [`auth_message`], hex, sent only once
    /// [`VersionRange::accepts_pick`] holds for the challenge.
    Auth { signature: String },
    /// Sent once a session is up and again whenever it changes.
    Inventory(Inventory),
    /// Sent every [`HubMsg::Welcome`] `heartbeat_secs`.
    Heartbeat(Heartbeat),
    /// Sent once a session is up and again whenever it changes.
    Report(Report),
    /// What became of a [`HubMsg::Command`]; repeated until the hub answers
    /// [`HubMsg::Recorded`]. From version 2.
    Ack(CommandAck),
    /// Reservations and jobs. From version [`JOBS`].
    Job(dispatch::NodeJobMsg),
}

/// Hub → node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubMsg {
    /// The version the session runs at and the nonce the node signs.
    Challenge {
        version: u32,
        /// The range the hub speaks, for the node to check `version` against
        /// ([`VersionRange::accepts_pick`]).
        versions: VersionRange,
        /// [`CHALLENGE_LEN`] random bytes, hex.
        nonce: String,
    },
    /// The node is authenticated.
    Welcome {
        /// How often the node sends a heartbeat. The hub picks it because the hub decides
        /// when a node that has gone quiet counts as unreachable. A hub sends at least 1; a
        /// node takes 0 as 1.
        heartbeat_secs: u32,
    },
    /// The session is refused or ended; the connection closes after this.
    Refused { code: RefusalCode, reason: String },
    /// The state the hub wants the node in, applied at most once per generation. From
    /// version 2.
    Desired(DesiredState),
    /// An operation, journaled by the node before it acts on it. From version 2.
    Command(Command),
    /// The hub has stored this ack; the node stops repeating it. From version 2.
    Recorded(CommandAck),
    /// Reservations and jobs. From version [`JOBS`].
    Job(dispatch::HubJobMsg),
    /// The node's own access to the registry its `[registry]` names, replacing any it holds;
    /// `None` clears it. Sent once the hub knows which registry the node uses, again before it
    /// expires, and whenever the registry or its grants change. From version
    /// [`REGISTRY_ACCESS`].
    RegistryAccess { access: Option<NodeRegistryAccess> },
}

/// A node's own access to a registry the hub manages ([`HubMsg::RegistryAccess`]): what it is
/// bound to, and its token. Never part of the node's settings or reports; its `Debug` leaves
/// the tokens out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRegistryAccess {
    /// The registry's ID, the token's audience.
    pub registry_id: String,
    /// The registry's base URL as the hub binds it, `<scheme>://<host>[:<port>]`.
    pub origin: String,
    /// The SHA-256, lowercase hex, of the CA PEM the hub names the registry with in its
    /// settings; `None` when it names none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_sha256: Option<String>,
    /// The generation of the node's desired state the access was minted under.
    pub generation: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    /// What the token may do, as the registry checks it.
    pub grants: Vec<token::Grant>,
    /// The token for the node's own requests.
    pub token: String,
    /// The token a node lends the guests of jobs the hub did not place, under `[registry]
    /// guest_credential = "job-or-node"`: same subject, its own ID, what namespaces grant
    /// guests within [`NodeRegistryAccess::grants`], expiring with the node's token. `None`
    /// when namespaces grant guests nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_token: Option<String>,
    /// What [`NodeRegistryAccess::guest_token`] may do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guest_grants: Vec<token::Grant>,
}

impl std::fmt::Debug for NodeRegistryAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeRegistryAccess")
            .field("registry_id", &self.registry_id)
            .field("origin", &self.origin)
            .field("ca_sha256", &self.ca_sha256)
            .field("generation", &self.generation)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("grants", &self.grants)
            .field("guest_grants", &self.guest_grants)
            .finish_non_exhaustive()
    }
}

/// Why a session was refused or ended, for the node to decide whether redialing can help.
/// Frozen with [`HubMsg::Refused`]: a code a node does not know reads as [`RefusalCode::Other`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    /// The hub has no such node: never enrolled, or removed. Permanent.
    NotEnrolled,
    /// The auth does not verify against the node's pinned key. Permanent. A proxy in front of
    /// the hub must pass TLS through: one terminating it breaks the [`Channel::Tls`] binding,
    /// and shows up as this refusal.
    BadSignature,
    /// The node was removed during its session. Permanent.
    Revoked,
    /// The two sides share no protocol version: one of them must be updated.
    Version,
    /// A newer session of the same node took over.
    Superseded,
    /// The node broke the protocol or took too long.
    Protocol,
    /// Something failed on the hub.
    Internal,
    /// A code from a later hub; never permanent.
    #[serde(other)]
    Other,
}

impl RefusalCode {
    /// Whether redialing cannot help: the node's enrollment is gone or not its own.
    pub fn is_permanent(self) -> bool {
        matches!(
            self,
            RefusalCode::NotEnrolled | RefusalCode::BadSignature | RefusalCode::Revoked
        )
    }
}

/// What a node is: hardware, storage, versions and runner configuration. Facts that change
/// only when the host or its configuration does — readings that move by the second ride on
/// the [`Heartbeat`] instead, so an inventory is sent again only when something real changed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub hostname: String,
    pub hardware: Hardware,
    pub storage: Vec<Filesystem>,
    pub versions: Versions,
    /// `None` when no gitlab-runner configuration could be read.
    pub runner: Option<Runner>,
    /// The base URL of the node's `[registry]` (`https://host[:port]`), which the hub matches
    /// against the URLs bound to its registries to mint a job's token for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    /// Whether the node uses a job's registry token ([`dispatch::JobRegistry`]): one that
    /// does not would run the job with its own credential.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub job_tokens: bool,
    /// Whether the node's guest registry proxy maps a job's aliases
    /// ([`dispatch::JobRegistry::areas`]): one that does not gets none, and a job's `job/…`
    /// paths reach the registry unmapped, which refuses them unless a grant covers them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub registry_areas: bool,
    /// Whether the node builds a placed job with its cache at
    /// [`dispatch::JobRegistry::build_prefix`] under the job's token, or with no cache, never
    /// its own shared cache, and never lends a guest its own registry credential. A node
    /// without it gets no `build_prefix`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub job_build_cache: bool,
    /// Whether the node uses [`dispatch::JobRegistry::media`] to fetch approved Windows media
    /// for scoped placed jobs without a remote `[build] cache_registry`. Only digests listed
    /// in `[executor] windows_media` are accepted. Nodes without this capability get no token.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub job_media: bool,
    /// Whether the node reads a placed job's directory grants and lends its guest the job's
    /// token. Required for placement with [`dispatch::JobRegistry::dirs`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dir_grants: bool,
    /// Whether the node tells the guest its space and forwards `/artifacts/` requests
    /// to the registry with the job's token. Required for [`dispatch::JobRegistry::space`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub artifact_space: bool,
    /// Whether the node forwards its guest's `/artifacts/` requests to the registry a job's
    /// [`dispatch::JobRegistry::artifacts`] names, when that is not its own: a node without it
    /// reaches the hub's artifact registry only where it is the node's own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub artifact_registry: bool,
    /// Whether the node's guests have the artifact commands that create and present a
    /// delegation: a job holding a directory grant for delegations waits for one that has.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub artifact_delegations: bool,
    /// Whether the node's guests have the artifact commands that share a pipeline's files and
    /// receive shared files. A job named by a share rule waits for such a node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub artifact_shares: bool,
    /// Whether the node sends each placed job's egress report ([`job::JobResult::egress`]): a job
    /// placed on one that does not has no report to show.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub egress_reports: bool,
    /// Whether the node enforces the hub's egress layer for a placed job
    /// ([`dispatch::JobStart::egress`]) and reports what its dry-run rules would block: a job
    /// the hub's rules restrict is placed only on one that does, since an older node ignores the
    /// layer and runs the job under its cap alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub egress_rules: bool,
    /// Whether the node enforces the hub's Fallback egress layer for the jobs its gitlab-runner
    /// runs ([`DesiredState::egress`]): apart from [`Inventory::egress_rules`], which covers
    /// placed jobs only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub egress_fallback: bool,
    /// The node's own egress caps, `[egress]` and `[egress.build]`, versioned by their
    /// fingerprint; `None` from an older node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_caps: Option<egress::NodeEgressCaps>,
    /// Whether the node accepts the hub's settings ([`DesiredState::settings`]) and reports
    /// their effective values ([`Report::settings`]): an older node would ignore them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hub_settings: bool,
    /// The account `vk node run` runs as; `None` from an older node or when its passwd entry
    /// is missing, cannot be read, or has a non-UTF-8 name or home directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The host's device-backed network interfaces by name, up to [`MAX_NICS`]. `None` when
    /// unreadable or from an older node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nics: Option<Vec<Nic>>,
}

/// A device-backed network interface, physical or virtio: not a bridge, veth or tunnel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nic {
    pub name: String,
    /// Link speed in Mb/s. `None` when the link is down or the driver omits the speed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u32>,
}

/// Host inventory for interpreting a non-node peer's [`Usage`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    /// Reported online CPU count, or 0 if unavailable.
    pub cpus: u32,
    /// `None` when unreadable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_total_mib: Option<u64>,
    /// The device-backed network interfaces by name, up to [`MAX_NICS`]. `None` when
    /// unreadable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nics: Option<Vec<Nic>>,
}

/// The most entries a node reports in [`Inventory::nics`] and [`Usage::nics`].
pub const MAX_NICS: usize = 8;

/// The most entries a node reports in [`Usage::disks`].
pub const MAX_USAGE_DISKS: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hardware {
    /// Logical CPUs online on the host, whatever this process's own affinity or cgroup allows.
    pub cpus: u32,
    pub cpu_model: Option<String>,
    pub mem_total_mib: Option<u64>,
    /// Empty on a host with a single memory node.
    pub memory_nodes: Vec<MemoryNode>,
    /// The `vk check` results the node gates enrollment on.
    pub checks: Vec<Check>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryNode {
    pub id: u32,
    pub cpus: u32,
    pub mem_total_mib: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    /// Why it failed; empty when it passed.
    pub detail: String,
}

/// What a filesystem holds on a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageRole {
    /// The CI job directories: rootfs overlays and per-job state.
    Jobs,
    /// Host-side checkouts.
    Checkouts,
}

/// How fast the operator says a filesystem is. Declared, not measured: a measurement would
/// be a transient reading, and one never changes a node's declared capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeedClass {
    Fast,
    Slow,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Filesystem {
    pub role: StorageRole,
    pub path: String,
    /// The device the filesystem is on, `major:minor`: two roles on one device share it.
    pub device: String,
    pub size_bytes: u64,
    pub tmpfs: bool,
    pub speed: Option<SpeedClass>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Versions {
    pub vk: String,
    /// The embedded guest kernel's release; `None` when this `vk` embeds none.
    pub guest_kernel: Option<String>,
    /// A hash of the node's effective configuration, so drift between nodes that should
    /// match shows up.
    pub config_hash: String,
    /// The sha256 of the running `vk` binary, lowercase hex ([`valid_sha256`]): which release
    /// it is, where two builds can share a version. `None` when the binary could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vk_sha256: Option<String>,
    /// The CI tools the node built from its hub's tools definition and made current; `None`
    /// when it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolsInstalled>,
}

/// The CI tools a node built from a tools definition ([`Operation::Tools`]) and made current.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolsInstalled {
    /// The definition's sha256, lowercase hex ([`valid_sha256`]).
    pub sha256: String,
    /// The label the operator gave it.
    pub version: String,
    /// The first line each tool printed for `--version`, by file name; empty when the node
    /// runs none of them outside a VM.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, String>,
    /// Whether `[executor] tools_dir` names them: when not, jobs are given whatever it names.
    pub in_use: bool,
    /// What the node installed, by file name, as it recorded it then: at most
    /// [`MAX_TOOLS_FILES`]. Empty from a node that records none, or tools installed before it
    /// did. A reproducible definition gives every node the same.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, ToolsFile>,
    /// What the build that made them contacted and was refused; `None` from a node that says
    /// nothing of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<ToolsEgress>,
    /// Whether they are still what [`ToolsInstalled::files`] records, as the node found them when
    /// it gathered this inventory; `None` from a node that does not check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<ToolsCheck>,
}

/// The most entries [`ToolsInstalled::files`] holds: a node installs no more.
pub const MAX_TOOLS_FILES: usize = 64;

/// The most hosts each of [`ToolsEgress`]'s lists holds in an inventory.
pub const MAX_TOOLS_EGRESS_HOSTS: usize = 64;

/// One entry of installed tools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolsFile {
    /// A regular file: its contents' sha256, lowercase hex ([`valid_sha256`]), and size.
    File { sha256: String, size: u64 },
    /// A symlink naming a file beside it.
    Link { target: String },
}

/// What a tools build's RUN steps contacted — names they resolved and addresses they dialled
/// without one — and the names and addresses they were refused, each sorted, once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolsEgress {
    #[serde(default)]
    pub contacted: Vec<String>,
    #[serde(default)]
    pub refused: Vec<String>,
}

/// Installed tools against what the node recorded as it installed them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ToolsCheck {
    /// Every entry is as recorded, and there is no other.
    Intact,
    /// Nothing was recorded to check them against: a `vk` that recorded nothing installed them.
    Unrecorded,
    /// These entries, sorted, are not as recorded: changed, missing, or added since. The node
    /// gives them to no job.
    Modified { entries: Vec<String> },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Runner {
    /// The gitlab-runner configuration file read.
    pub config: String,
    pub concurrent: Option<u32>,
    /// The `name` of each `[[runners]]` entry.
    pub runners: Vec<String>,
}

/// What a node is doing now.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    /// `None` when the admission ledger could not be read.
    pub admission: Option<Admission>,
    /// The runner concurrency the node's controller last asked for.
    pub desired_concurrency: Option<u32>,
    pub mem_available_mib: Option<u64>,
    /// Free space on each [`Filesystem`] of the inventory, by role.
    pub storage: Vec<FsUsage>,
    /// What each of the report's [`Workload`]s holds on the host now, in bytes, by its ID.
    /// Here rather than on the workload, so a figure that moves every second does not resend
    /// the report. A workload missing here could not be measured.
    #[serde(default)]
    pub workload_mem_bytes: BTreeMap<String, u64>,
    /// The workloads' memory measured for this heartbeat alone; `None` when none was, and
    /// from an older node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_mem_measured: Option<MemMeasured>,
    /// The host's 1-minute load average (runnable and uninterruptible tasks), in hundredths.
    /// `None` when unreadable or omitted by an older node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load1_hundredths: Option<u32>,
    /// How old `admission` was when the heartbeat was sent, in milliseconds: a node reuses its
    /// last reading while the ledger is busy. `None` without a reading or from an older node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_age_ms: Option<u64>,
    /// Cumulative host counters, for rates between two heartbeats. `None` when unreadable or
    /// from an older node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

/// One measurement of what a node's workloads hold on the host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemMeasured {
    /// How often the node measures, in seconds.
    pub every_secs: u32,
    /// What each workload's process tree held, in bytes, by its ID, unsmoothed. Only the
    /// workloads measured for this heartbeat.
    pub bytes: BTreeMap<String, u64>,
}

/// A node's cumulative kernel counters. They do not compare across boots, and a disk's or
/// NIC's restart when it is re-created within one. Each family is `None` where the host cannot
/// read it, independently of the others.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Kernel boot ID: counters from two boots do not compare.
    pub boot_id: String,
    /// Sample time in milliseconds since boot, suspend included.
    pub boottime_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuTicks>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure: Option<Pressure>,
    /// Up to [`MAX_USAGE_DISKS`] block devices selected by the reporting host. Nodes use the
    /// disks backing job storage and the state, image, data and cache directories, excluding tmpfs.
    /// A device without counters of its own is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disks: Option<Vec<DiskCounters>>,
    /// The device-backed network interfaces, up to [`MAX_NICS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nics: Option<Vec<NicCounters>>,
}

/// Aggregate `/proc/stat` time across all host CPUs, in clock ticks. `user` includes `guest`,
/// and `nice` includes `guest_nice`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuTicks {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
    pub guest: u64,
    pub guest_nice: u64,
}

/// Host pressure stall totals in microseconds: how long at least one (`some`) or all
/// (`full`) non-idle tasks were stalled on a resource.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pressure {
    pub cpu_some_us: u64,
    pub memory_some_us: u64,
    pub memory_full_us: u64,
    pub io_some_us: u64,
    pub io_full_us: u64,
}

/// A block device's I/O counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskCounters {
    /// Device ID, `major:minor`, as [`Filesystem::device`] names it.
    pub device: String,
    /// Reads completed.
    pub reads: u64,
    /// 512-byte sectors read.
    pub read_sectors: u64,
    /// Writes completed.
    pub writes: u64,
    /// 512-byte sectors written.
    pub write_sectors: u64,
    /// Milliseconds the device had I/O in flight.
    pub io_ms: u64,
}

/// A network interface's traffic counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicCounters {
    pub name: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admission {
    pub committed_mib: u64,
    /// `None` when no memory budget is configured.
    pub budget_mib: Option<u64>,
    /// Jobs holding a reservation.
    pub running: u32,
    /// Jobs waiting for one.
    pub waiting: u32,
    /// vCPUs held by jobs with reservations; `None` from nodes predating this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_cpus: Option<u32>,
    /// Total vCPU limit across jobs; `None` without a budget or from nodes predating this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_budget: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsUsage {
    pub role: StorageRole,
    pub free_bytes: u64,
    pub free_inodes: u64,
    /// The inode total, a reading rather than a fact: XFS and others derive it from free
    /// space. `0` on a filesystem with no inode count.
    pub inodes: u64,
}

/// What a node observes of itself. The steering fields, from version 2, are absent from a
/// version-1 node's report, which says nothing of them: not that the node is ready.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The VMs running on the node for its user, oldest first. `None` until the node has
    /// looked. At most [`MAX_WORKLOADS`] of them and [`MAX_WORKLOADS_BYTES`]: a node keeps its
    /// CI jobs first, then its newest VMs, and counts the rest in `workloads_omitted`.
    pub workloads: Option<Vec<Workload>>,
    /// VMs running but left out of `workloads`.
    #[serde(default)]
    pub workloads_omitted: u32,
    /// Whether the node could not read its CI jobs: `workloads` lists those it last read
    /// that still run, and a CI job left out may run too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub workloads_partial: bool,
    /// The last applied desired state; `None` before the first. A hub with no desired state
    /// for the node adopts it to preserve the node's restrictions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<DesiredState>,
    /// What of the applied desired state this node cannot carry out, in words.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<NodeState>,
    /// Whether the runner can take jobs: `Stop` only once a stopped runner has exited, since
    /// a runner still quitting may yet be one that never heard the signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquisition: Option<Acquisition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<RunnerMode>,
    /// The supervised runner's process; `None` for an external runner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_state: Option<RunnerState>,
    /// `None` until the node's concurrency loop has run once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<Concurrency>,
    /// Why the node's last attempt to set its runner's concurrency failed, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency_error: Option<String>,
    /// Present while draining: which of the conditions for `drained` hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain: Option<DrainProgress>,
    /// The update under way, or the last one, with how it ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<UpdateProgress>,
    /// The tools build under way, or the last one, with how it ended. From version [`TOOLS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolsProgress>,
    /// The node's placed-job intake. Older nodes omit this field and declare no policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placed: Option<PlacedIntake>,
    /// Effective values of keys the hub may set, and the hub settings the node refused.
    /// `None` from a node that does not announce [`Inventory::hub_settings`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<SettingsReport>,
    /// The keys the node checks a `vk` release's signature against, and whether it requires
    /// one. Absent from an older node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_keys: Option<ReleaseKeys>,
}

/// The keys a node checks a `vk` release's signature against.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseKeys {
    /// The ed25519 public keys, base64; none when releases are not checked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// Where `keys` come from; `None` with none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ReleaseKeySource>,
    /// Whether every release must carry a signature by one of `keys`.
    pub required: bool,
}

/// Where a node's release keys come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseKeySource {
    /// Pinned when the node enrolled, from the hub's answer.
    Enrollment,
    /// The node's own configuration, `[node] release_keys`, which replaces pinned keys.
    Local,
    /// A source from a later `vk`.
    #[serde(other)]
    Other,
}

/// Effective values on a node for keys the hub may set ([`DesiredState::settings`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsReport {
    /// Every key the hub may set, by dotted key: its effective value and where it comes from.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub effective: BTreeMap<String, Setting>,
    /// The hub's entries the node refused, by key: why. The other entries still apply.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub refused: BTreeMap<String, String>,
}

/// A key's effective value on a node, and where it comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    /// The value, of the key's TOML type; `None` when unset, as an unset `mem_budget` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
    pub source: SettingSource,
}

/// Where a node's setting comes from: the later layer wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSource {
    /// Built in. A node before [`SettingSource::Detected`] reports its host-derived values so
    /// too.
    Default,
    /// Derived from the node's host, such as its memory or CPU count.
    Detected,
    /// The hub's settings.
    Hub,
    /// The node's own configuration file.
    Local,
    /// A source from a later `vk`.
    #[serde(other)]
    Other,
}

/// A node's configured intake of hub-placed jobs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacedIntake {
    /// Why the node takes none: the host runs a gitlab-runner of its own with the vk executor,
    /// in words. A host runs one or the other, never both. `None`: it takes them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    /// The node's `[executor.schedule] max_concurrency` limit on unfinished placed jobs and
    /// reservations. The hub's ceiling also applies; the smaller limit wins.
    /// `None`: no limit of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// How long the node keeps an image it built or pulled for a job once no job uses it
    /// (`image_cache_idle_secs`), in seconds: at most how long the hub counts the node as still
    /// holding the images of the jobs it ran. `None`: a node from before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_cache_idle_secs: Option<u64>,
}

/// `vk`'s `image_cache_idle_secs` when its config sets none, and what a hub takes for a node
/// that does not report it ([`PlacedIntake::image_cache_idle_secs`]).
pub const DEFAULT_IMAGE_CACHE_IDLE_SECS: u64 = 1800;

impl Report {
    pub fn applied_generation(&self) -> Option<u64> {
        self.applied.as_ref().map(|d| d.generation)
    }

    /// This report as a session below [`STEERING`] carries it: its workloads alone.
    pub fn without_steering(self) -> Report {
        Report {
            workloads: self.workloads,
            workloads_omitted: self.workloads_omitted,
            workloads_partial: self.workloads_partial,
            ..Report::default()
        }
    }

    /// This report without tools progress, for sessions below [`TOOLS`].
    pub fn without_tools(self) -> Report {
        Report {
            tools: None,
            ..self
        }
    }

    /// Replace [`RunnerMode::None`] with [`RunnerMode::External`] for sessions below
    /// [`RUNNER_NONE`], whose hub cannot read the new mode.
    pub fn without_runner_none(self) -> Report {
        Report {
            runner: match self.runner {
                Some(RunnerMode::None) => Some(RunnerMode::External),
                runner => runner,
            },
            ..self
        }
    }
}

/// Progress of an [`Operation::Update`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateProgress {
    /// The command's ID.
    pub command: String,
    pub version: String,
    pub sha256: String,
    pub phase: UpdatePhase,
    /// Why it failed or was rolled back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    /// Waiting for the running jobs to finish.
    Draining,
    /// Fetching and checking the release.
    Downloading,
    /// Running the new binary on trial, checking it before it is kept.
    Validating,
    /// The new binary is installed and the node is back where it was.
    Done,
    /// The new binary did not pass its trial; the previous one runs again.
    RolledBack,
    /// Given up before the switch; the binary is unchanged.
    Failed,
}

/// Progress of an [`Operation::Tools`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolsProgress {
    /// The command's ID.
    pub command: String,
    /// The label the operator gave the definition.
    pub version: String,
    /// The definition's sha256, lowercase hex ([`valid_sha256`]).
    pub sha256: String,
    pub phase: ToolsPhase,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The last lines a failed build printed, at most [`MAX_TOOLS_LOG_LINES`] of at most
    /// [`MAX_TOOLS_LOG_LINE`] characters each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log: Vec<String>,
}

/// The most lines of a failed tools build's output a report carries.
pub const MAX_TOOLS_LOG_LINES: usize = 40;

/// The longest line of a failed tools build's output a report carries, in characters: the
/// hub cuts a longer one to it, as it cuts every string it keeps for display.
pub const MAX_TOOLS_LOG_LINE: usize = MAX_DISPLAY;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolsPhase {
    /// Fetching and checking the definition.
    Downloading,
    /// Building it in microVMs.
    Building,
    /// Checking the tools built and making them current.
    Installing,
    /// Current: jobs that start from now on are given them.
    Done,
    /// Given up; the tools that were current still are.
    Failed,
    /// A phase from a later `vk`.
    #[serde(other)]
    Other,
}

/// The state the hub wants a node in. It only ever narrows local policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredState {
    /// Increases with every change; a node applies each generation at most once.
    pub generation: u64,
    /// The hub's cap on the runner's concurrency; `None` leaves it to the node.
    pub ceiling: Option<u32>,
    pub acquisition: Acquisition,
    /// The hub's egress layer for the jobs the node's gitlab-runner runs: the Fallback
    /// (`default`) rule's alone, since such a job's project and ref come from variables the job
    /// can set. `None` imposes none, as before. Sent only to a node announcing
    /// [`Inventory::egress_fallback`]: an older one would ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<egress::HubEgress>,
    /// The hub's settings for the node, by dotted key (`executor.vm.max_cpus`), each a value of
    /// that key's TOML type, `registry` a table. They fill in what the node's configuration file
    /// leaves unset; the node refuses a key the hub may not set, or a value that does not fit,
    /// and reports it ([`Report::settings`]). Sent only to a node announcing
    /// [`Inventory::hub_settings`]: an older one would ignore them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, serde_json::Value>,
}

/// A node's own state, persisted on the node: losing the hub changes none of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeState {
    #[default]
    Ready,
    Draining,
    Drained,
    /// Drained, and being worked on: an update downloading and switching.
    Maintenance,
    /// Checking itself after maintenance before it goes back to the state it was in.
    Validating,
    /// Left only by [`Operation::Release`].
    Quarantined,
}

/// How the node's gitlab-runner is run, if it runs one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerMode {
    /// `vk node run` supervises it, and can stop and resume its acquisition.
    Managed,
    /// Something else runs it; only its concurrency can be steered.
    #[default]
    External,
    /// The host runs none: it takes only the jobs the hub places, which a drain, a quarantine
    /// and a stop of acquisition stop. From version [`RUNNER_NONE`].
    None,
}

/// `effective = min(estimate, hub_ceiling, local_ceiling)`, as the node last worked it out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Concurrency {
    pub estimate: Option<u32>,
    pub hub_ceiling: Option<u32>,
    pub local_ceiling: Option<u32>,
    pub effective: Option<u32>,
}

/// A supervised runner's process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerState {
    Running,
    /// Sent `SIGQUIT`: taking no new jobs, finishing the ones it has. gitlab-runner has no way
    /// back from this, so acquisition resumes only with a new runner once this one exits.
    Quitting,
    #[default]
    Stopped,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainProgress {
    /// The runner has exited, having finished its jobs.
    pub runner_stopped: bool,
    /// No reservation is held or waited for in the admission ledger.
    pub ledger_empty: bool,
    /// Job supervisors still running.
    pub active_jobs: u32,
}

/// Whether the runner may take new jobs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Acquisition {
    #[default]
    Run,
    Stop,
}

/// An operation for a node, identified so a redelivery after a reconnect is recognized.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    /// [`ID_BYTES`] of lowercase hex ([`valid_id`]).
    pub id: String,
    /// After this, the node refuses the command rather than starting it.
    pub expires_at: u64,
    pub op: Operation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operation {
    /// Stop taking jobs, let running ones finish, then report [`NodeState::Drained`].
    Drain,
    /// Back to [`NodeState::Ready`] from a drain, taking jobs again.
    Undrain,
    /// Stop taking jobs until an operator releases the node, whatever else it is told.
    Quarantine,
    /// Leave a quarantine for [`NodeState::Ready`].
    Release,
    /// Drain, replace the node's `vk` with release `sha256`, validate it, and return to the
    /// state the node was in; roll back to the previous binary if it does not pass.
    Update {
        /// The version the release's `--version` must report.
        version: String,
        /// The binary's sha256, lowercase hex ([`valid_sha256`]): what it is downloaded by and
        /// checked against.
        sha256: String,
        /// Its size in bytes; a download longer than this is refused.
        size: u64,
        /// A release key's ed25519 signature over [`release_message`], base64.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        /// Update while jobs may still be running because `vk node` cannot drain the external
        /// runner.
        #[serde(default)]
        force: bool,
        /// How long the update may take once the drain is over: past it, the node rolls the
        /// release back rather than keep it. A drain still under way at the command's
        /// `expires_at` calls the update off. `None`: the node's own trial deadline alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within_secs: Option<u64>,
    },
    /// Drain, stop what past jobs left running, clear their job dirs and the host checkouts —
    /// the materialized images too with `images` — validate, and return to the state the node
    /// was in. The build cache's registry store is never touched.
    Reset {
        /// Evict the materialized images. Omitted means false, as from a hub that predates
        /// it; `vk-hub nodes reset` and the web UI send true unless asked to keep them.
        #[serde(default)]
        images: bool,
    },
    /// Build the CI tools from tools definition `sha256` — a build context whose Dockerfile
    /// has a `tools` stage holding the tools at its root — and make them the ones
    /// `<state_dir>/tools/current` names. Nothing drains: a job keeps the tools it started
    /// with. From version [`TOOLS`].
    Tools {
        /// The label the operator gave the definition.
        version: String,
        /// The definition's sha256, lowercase hex ([`valid_sha256`]): what it is downloaded
        /// by and checked against.
        sha256: String,
        /// Its size in bytes; a download longer than this is refused.
        size: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandAck {
    /// The [`Command`]'s ID.
    pub id: String,
    pub outcome: Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    /// Journaled and under way.
    Accepted,
    Done,
    Failed {
        message: String,
    },
    /// Not permitted by local policy, or not supported by this node.
    Refused {
        reason: String,
    },
    /// It arrived past its `expires_at`.
    Expired,
}

/// The VMs running on a host, as `vk workloads` prints them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadList {
    /// [`WORKLOADS_VERSION`].
    pub version: u32,
    /// Oldest first. At most [`MAX_WORKLOADS`] of them and [`MAX_WORKLOADS_BYTES`]: CI jobs
    /// first, then the newest of the rest, the others counted in `omitted`.
    pub workloads: Vec<Workload>,
    /// VMs running but left out of `workloads`.
    #[serde(default)]
    pub omitted: u32,
    /// What each workload holds on the host, in bytes, by its ID: its managing process's
    /// whole tree, counted proportionally. A workload missing here could not be measured.
    #[serde(default)]
    pub mem_bytes: BTreeMap<String, u64>,
}

/// A VM running on a host. Only what changes when the VM starts or stops: what it holds on
/// the host now is apart from it ([`WorkloadList::mem_bytes`], and a node's
/// [`Heartbeat::workload_mem_bytes`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workload {
    /// The first 16 hex digits of the SHA-256 of the state directory's raw path bytes,
    /// before display sanitization. Stable while running and across boots in the same dir.
    pub id: String,
    pub kind: WorkloadKind,
    /// The VM's state directory; the job dir for a CI job. Made fit to show: decoded lossily
    /// where it is not UTF-8, and [`display_safe`].
    pub state_dir: String,
    /// What it boots: the image or compose primary, or a CI job's image as the job asked.
    pub label: Option<String>,
    /// A CI job's project, by its full path.
    pub project: Option<String>,
    pub job_name: Option<String>,
    pub job_id: Option<String>,
    /// The directory it works on: a dev environment's workspace, a run's project directory.
    pub workspace: Option<String>,
    /// A dev environment's name.
    pub environment: Option<String>,
    /// The process managing the VM, whose process tree is what it holds on the host: the
    /// `vk run`, or a CI job's supervisor.
    pub pid: Option<u32>,
    pub cpus: Option<u32>,
    /// A CI job's admission reservation; otherwise the memory the VM was booted with.
    pub mem_reserved_mib: Option<u64>,
    /// When it started, in seconds since the epoch.
    pub started_at: Option<u64>,
    /// A dev environment's SSH host alias, as `vk dev ssh-config` names it; `None` without an
    /// SSH setup in its state dir, and when it is not display-safe as it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_alias: Option<String>,
    /// The guest directory a dev environment's workspace is at; `None` when it is not
    /// display-safe as it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_workspace: Option<String>,
    /// A CI job's page on its GitLab; `None` where `vk` cannot tell, and when it is not a
    /// link a page may open ([`is_web_link`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_url: Option<String>,
    /// Indexed VM name shown by `vk list` and accepted as a VM reference. CI jobs and older
    /// unnamed runs omit it. Display validation drops values that fail [`is_vm_name`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// A VM name matches `[a-z0-9][a-z0-9._-]*`, fits in 40 bytes and contains a non-digit.
pub fn is_vm_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
        && !b.iter().all(u8::is_ascii_digit)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadKind {
    /// A job of the host's gitlab-runner.
    CiJob,
    /// A `vk dev` environment.
    Dev,
    /// A pinned `vk run --state-dir`.
    Run,
    /// A kind this build does not know, from a later `vk`.
    #[serde(other)]
    Other,
}

/// Bytes in a workload's ID ([`Workload::id`]), which `vk` writes as lowercase hex.
pub const WORKLOAD_ID_BYTES: usize = 8;

/// Whether `id` has the shape `vk` gives a workload's ID: [`WORKLOAD_ID_BYTES`] in lowercase
/// hex.
pub fn is_workload_id(id: &str) -> bool {
    from_hex_lower::<WORKLOAD_ID_BYTES>(id).is_some()
}

/// Apply [`display_safe`] to display text. Drop unsafe SSH aliases and guest workspaces
/// because links need their exact values. Drop names that fail [`is_vm_name`] and URLs that
/// fail [`is_web_link`]. Return false for an invalid workload ID ([`is_workload_id`]) so the
/// caller omits the entry.
pub fn make_display_safe(w: &mut Workload) -> bool {
    if !is_workload_id(&w.id) {
        return false;
    }
    w.state_dir = display_safe(&w.state_dir);
    for s in [
        &mut w.label,
        &mut w.project,
        &mut w.job_name,
        &mut w.job_id,
        &mut w.workspace,
        &mut w.environment,
    ]
    .into_iter()
    .flatten()
    {
        *s = display_safe(s);
    }
    for s in [&mut w.ssh_alias, &mut w.guest_workspace] {
        if s.as_deref().is_some_and(|v| display_safe(v) != v) {
            *s = None;
        }
    }
    if w.name.as_deref().is_some_and(|n| !is_vm_name(n)) {
        w.name = None;
    }
    if w.job_url.as_deref().is_some_and(|u| !is_web_link(u)) {
        w.job_url = None;
    }
    true
}

/// Sanitize `found` with [`make_display_safe`] and limit its JSON array to [`MAX_WORKLOADS`]
/// and [`MAX_WORKLOADS_BYTES`], preserving each workload's attached caller data.
/// Keep CI jobs first because they guide host capacity, then the newest other workloads.
/// Stop at the first that does not fit; never skip it for a lower-priority workload.
/// Return retained workloads oldest first and an omitted count, including invalid IDs.
pub fn bound_workloads<T>(found: Vec<(Workload, T)>) -> (Vec<(Workload, T)>, u32) {
    let total = found.len();
    let mut found: Vec<(Workload, T)> = found
        .into_iter()
        .filter_map(|(mut w, t)| make_display_safe(&mut w).then_some((w, t)))
        .collect();
    found.sort_by(|(a, _), (b, _)| {
        let key = |w: &Workload| {
            (
                w.kind != WorkloadKind::CiJob,
                std::cmp::Reverse(w.started_at),
            )
        };
        key(a).cmp(&key(b)).then_with(|| a.id.cmp(&b.id))
    });
    // The array's brackets, and a comma before every item but the first: 1 + Σ(len + 1).
    let mut bytes = 1usize;
    let mut kept = Vec::new();
    for (w, t) in found {
        let size = serde_json::to_vec(&w).map_or(usize::MAX, |j| j.len().saturating_add(1));
        if kept.len() == MAX_WORKLOADS || bytes.saturating_add(size) > MAX_WORKLOADS_BYTES {
            break;
        }
        bytes = bytes.saturating_add(size);
        kept.push((w, t));
    }
    let omitted = u32::try_from(total - kept.len()).unwrap_or(u32::MAX);
    kept.sort_by(|(a, _), (b, _)| (a.started_at, &a.id).cmp(&(b.started_at, &b.id)));
    (kept, omitted)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn round_trip<T>(value: &T)
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let json = serde_json::to_string(value).unwrap();
        let back: T = serde_json::from_str(&json).unwrap();
        assert_eq!(&back, value, "{json}");
    }

    fn inventory() -> Inventory {
        Inventory {
            hostname: "ci-7".into(),
            hardware: Hardware {
                cpus: 64,
                cpu_model: Some("AMD EPYC 7543".into()),
                mem_total_mib: Some(515_000),
                memory_nodes: vec![
                    MemoryNode {
                        id: 0,
                        cpus: 32,
                        mem_total_mib: 257_000,
                    },
                    MemoryNode {
                        id: 1,
                        cpus: 32,
                        mem_total_mib: 258_000,
                    },
                ],
                checks: vec![Check {
                    name: "kvm".into(),
                    ok: true,
                    detail: String::new(),
                }],
            },
            storage: vec![Filesystem {
                role: StorageRole::Checkouts,
                path: "/builds/vk".into(),
                device: "0:45".into(),
                size_bytes: 1 << 37,
                tmpfs: true,
                speed: Some(SpeedClass::Fast),
            }],
            versions: Versions {
                vk: "0.80.0".into(),
                guest_kernel: Some("6.18.52".into()),
                config_hash: "ab".repeat(32),
                vk_sha256: None,
                tools: None,
            },
            runner: Some(Runner {
                config: "/home/ci/.gitlab-runner/config.toml".into(),
                concurrent: Some(8),
                runners: vec!["ci-7".into()],
            }),
            registry: None,
            job_tokens: false,
            registry_areas: false,
            job_build_cache: false,
            job_media: false,
            dir_grants: false,
            artifact_space: false,
            artifact_registry: false,
            artifact_delegations: false,
            artifact_shares: false,
            egress_reports: false,
            egress_rules: false,
            egress_fallback: false,
            egress_caps: None,
            hub_settings: false,
            user: Some("gitlab-runner".into()),
            nics: None,
        }
    }

    fn workload() -> Workload {
        Workload {
            id: "ab".repeat(8),
            kind: WorkloadKind::CiJob,
            state_dir: "/var/lib/vk/jobs/4242".into(),
            label: Some("rust:1.90".into()),
            project: Some("acme/web".into()),
            job_name: Some("test:unit".into()),
            job_id: Some("4242".into()),
            workspace: None,
            environment: None,
            pid: Some(1234),
            cpus: Some(4),
            mem_reserved_mib: Some(8192),
            started_at: Some(1_800_000_000),
            ssh_alias: None,
            guest_workspace: None,
            job_url: None,
            name: None,
        }
    }

    /// A list from a `vk` that measured nothing and omitted nothing reads all the same.
    #[test]
    fn a_list_reads_without_its_optional_fields() {
        let list: WorkloadList = serde_json::from_str(r#"{"version":1,"workloads":[]}"#).unwrap();
        assert_eq!(
            list,
            WorkloadList {
                version: 1,
                ..WorkloadList::default()
            }
        );
        let list = WorkloadList {
            version: WORKLOADS_VERSION,
            workloads: vec![workload()],
            omitted: 2,
            mem_bytes: BTreeMap::from([("abababababababab".into(), 5)]),
        };
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(serde_json::from_str::<WorkloadList>(&json).unwrap(), list);
    }

    fn workload_bare() -> Workload {
        Workload {
            id: "cd".repeat(8),
            kind: WorkloadKind::Dev,
            state_dir: "/home/u/.local/state/virtkit/dev/w-1".into(),
            label: None,
            project: None,
            job_name: None,
            job_id: None,
            workspace: Some("/home/u/w".into()),
            environment: Some("dev".into()),
            pid: None,
            cpus: None,
            mem_reserved_mib: None,
            started_at: None,
            ssh_alias: None,
            guest_workspace: None,
            job_url: None,
            name: None,
        }
    }

    fn heartbeat() -> Heartbeat {
        Heartbeat {
            admission: Some(Admission {
                committed_mib: 4096,
                budget_mib: Some(400_000),
                running: 1,
                waiting: 2,
                committed_cpus: None,
                cpu_budget: None,
            }),
            desired_concurrency: Some(9),
            mem_available_mib: Some(300_000),
            storage: vec![FsUsage {
                role: StorageRole::Jobs,
                free_bytes: 1 << 30,
                free_inodes: 1000,
                inodes: 1 << 20,
            }],
            workload_mem_bytes: BTreeMap::from([("ab".repeat(8), 1 << 30)]),
            workload_mem_measured: None,
            load1_hundredths: Some(250),
            admission_age_ms: Some(1500),
            usage: None,
        }
    }

    #[test]
    fn every_message_round_trips() {
        let id = "0123456789abcdef0123456789abcdef".to_string();
        for msg in [
            NodeMsg::Hello {
                versions: PROTOCOL,
                node_id: id.clone(),
                incarnation: id.clone(),
                vk_version: "0.80.0".into(),
            },
            NodeMsg::Auth {
                signature: "00".repeat(SIGNATURE_LEN),
            },
            NodeMsg::Inventory(inventory()),
            NodeMsg::Inventory(Inventory::default()),
            NodeMsg::Inventory(Inventory {
                versions: Versions {
                    vk_sha256: Some("cd".repeat(SHA256_LEN)),
                    ..inventory().versions
                },
                ..inventory()
            }),
            NodeMsg::Heartbeat(heartbeat()),
            NodeMsg::Heartbeat(Heartbeat::default()),
            NodeMsg::Report(Report::default()),
            NodeMsg::Report(Report {
                workloads: Some(vec![workload(), workload_bare()]),
                workloads_omitted: 3,
                ..Report::default()
            }),
            NodeMsg::Report(Report {
                workloads: Some(Vec::new()),
                ..Report::default()
            }),
            NodeMsg::Report(steering_report()),
            NodeMsg::Ack(CommandAck {
                id: id.clone(),
                outcome: Outcome::Failed {
                    message: "no".into(),
                },
            }),
            NodeMsg::Ack(CommandAck {
                id: id.clone(),
                outcome: Outcome::Expired,
            }),
        ] {
            round_trip(&msg);
        }
        for msg in [
            HubMsg::Challenge {
                version: 1,
                versions: PROTOCOL,
                nonce: "11".repeat(CHALLENGE_LEN),
            },
            HubMsg::Welcome { heartbeat_secs: 5 },
            HubMsg::Refused {
                code: RefusalCode::NotEnrolled,
                reason: "unknown node".into(),
            },
            HubMsg::Desired(DesiredState {
                generation: 3,
                ceiling: Some(4),
                acquisition: Acquisition::Stop,
                egress: None,
                settings: BTreeMap::new(),
            }),
            HubMsg::Desired(DesiredState {
                generation: 1,
                ceiling: None,
                acquisition: Acquisition::Run,
                egress: None,
                settings: BTreeMap::new(),
            }),
            HubMsg::Command(Command {
                id: id.clone(),
                expires_at: 0,
                op: Operation::Drain,
            }),
            HubMsg::Command(Command {
                id: id.clone(),
                expires_at: 0,
                op: Operation::Quarantine,
            }),
            HubMsg::Command(Command {
                id: id.clone(),
                expires_at: 1_800_000_000,
                op: update(),
            }),
            HubMsg::Command(Command {
                id: id.clone(),
                expires_at: 1_800_000_000,
                op: Operation::Update {
                    version: "0.84.0".into(),
                    sha256: "ab".repeat(SHA256_LEN),
                    size: 1,
                    signature: None,
                    force: true,
                    within_secs: None,
                },
            }),
            HubMsg::Recorded(CommandAck {
                id: id.clone(),
                outcome: Outcome::Done,
            }),
        ] {
            round_trip(&msg);
        }
        round_trip(&EnrollRequest {
            token: "vkh_x".into(),
            public_key: "22".repeat(PUBLIC_KEY_LEN),
            signature: "33".repeat(SIGNATURE_LEN),
            hostname: "ci-7".into(),
        });
    }

    /// The hello, the challenge and a refusal are read before a version is agreed, so their
    /// wire shapes are pinned here: a change that breaks this test breaks every mixed-version
    /// fleet.
    #[test]
    fn the_pre_negotiation_messages_keep_their_wire_shape() {
        let wire = r#"{"type":"challenge","version":2,"versions":{"min":1,"max":2},"nonce":"ab","added_later":1}"#;
        assert_eq!(
            serde_json::from_str::<HubMsg>(wire).unwrap(),
            HubMsg::Challenge {
                version: 2,
                versions: VersionRange { min: 1, max: 2 },
                nonce: "ab".into(),
            }
        );
        let wire = r#"{"type":"refused","code":"revoked","reason":"r"}"#;
        assert_eq!(
            serde_json::from_str::<HubMsg>(wire).unwrap(),
            HubMsg::Refused {
                code: RefusalCode::Revoked,
                reason: "r".into(),
            }
        );
        // A code from a later hub is not a parse error, and not taken as permanent.
        let wire = r#"{"type":"refused","code":"maintenance","reason":"r"}"#;
        let HubMsg::Refused { code, .. } = serde_json::from_str::<HubMsg>(wire).unwrap() else {
            panic!("expected a refusal");
        };
        assert_eq!(code, RefusalCode::Other);
        assert!(!code.is_permanent());
        assert!(RefusalCode::NotEnrolled.is_permanent());
        assert!(!RefusalCode::Superseded.is_permanent());

        let wire = r#"{"type":"hello","versions":{"min":1,"max":3},"node_id":"n","incarnation":"i","vk_version":"9.9.9","added_later":true}"#;
        let msg: NodeMsg = serde_json::from_str(wire).unwrap();
        assert_eq!(
            msg,
            NodeMsg::Hello {
                versions: VersionRange { min: 1, max: 3 },
                node_id: "n".into(),
                incarnation: "i".into(),
                vk_version: "9.9.9".into(),
            }
        );
        pinned(
            &msg,
            json!({
                "type": "hello",
                "versions": {"min": 1, "max": 3},
                "node_id": "n",
                "incarnation": "i",
                "vk_version": "9.9.9",
            }),
        );
        pinned(
            &HubMsg::Challenge {
                version: 2,
                versions: VersionRange { min: 1, max: 2 },
                nonce: "ab".into(),
            },
            json!({
                "type": "challenge",
                "version": 2,
                "versions": {"min": 1, "max": 2},
                "nonce": "ab",
            }),
        );
    }

    /// In version 1, older nodes omit heartbeat usage and inventory NICs, and older hubs
    /// ignore both.
    #[test]
    fn usage_and_nics_are_optional_on_the_wire() {
        /// [`Heartbeat`] as decoded by a hub predating `usage`.
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct OldHeartbeat {
            admission: Option<Admission>,
            desired_concurrency: Option<u32>,
            mem_available_mib: Option<u64>,
            storage: Vec<FsUsage>,
            #[serde(default)]
            workload_mem_bytes: BTreeMap<String, u64>,
            #[serde(default)]
            load1_hundredths: Option<u32>,
            #[serde(default)]
            admission_age_ms: Option<u64>,
        }
        /// Selected [`Inventory`] fields, as decoded by a hub predating `nics`.
        #[derive(Debug, Deserialize)]
        struct OldInventory {
            hostname: String,
            #[serde(default)]
            user: Option<String>,
        }

        let usage = Usage {
            boot_id: "0f5c4a3e-1d2b-4c6a-9e8f-7a6b5c4d3e2f".into(),
            boottime_ms: 86_400_000,
            cpu: Some(CpuTicks {
                user: 1,
                nice: 2,
                system: 3,
                idle: 4,
                iowait: 5,
                irq: 6,
                softirq: 7,
                steal: 8,
                guest: 9,
                guest_nice: 10,
            }),
            pressure: Some(Pressure {
                cpu_some_us: 11,
                memory_some_us: 12,
                memory_full_us: 13,
                io_some_us: 14,
                io_full_us: 15,
            }),
            disks: Some(vec![DiskCounters {
                device: "259:0".into(),
                reads: 16,
                read_sectors: 17,
                writes: 18,
                write_sectors: 19,
                io_ms: 20,
            }]),
            nics: Some(vec![NicCounters {
                name: "eno1".into(),
                rx_bytes: 21,
                rx_packets: 22,
                rx_errors: 23,
                rx_drops: 24,
                tx_bytes: 25,
                tx_packets: 26,
                tx_errors: 27,
                tx_drops: 28,
            }]),
        };
        let beat = Heartbeat {
            usage: Some(usage),
            ..heartbeat()
        };
        let mut wire = serde_json::to_value(NodeMsg::Heartbeat(heartbeat())).unwrap();
        assert!(wire.get("usage").is_none());
        wire["usage"] = json!({
            "boot_id": "0f5c4a3e-1d2b-4c6a-9e8f-7a6b5c4d3e2f",
            "boottime_ms": 86_400_000,
            "cpu": {"user": 1, "nice": 2, "system": 3, "idle": 4, "iowait": 5, "irq": 6,
                    "softirq": 7, "steal": 8, "guest": 9, "guest_nice": 10},
            "pressure": {"cpu_some_us": 11, "memory_some_us": 12, "memory_full_us": 13,
                         "io_some_us": 14, "io_full_us": 15},
            "disks": [{"device": "259:0", "reads": 16, "read_sectors": 17, "writes": 18,
                       "write_sectors": 19, "io_ms": 20}],
            "nics": [{"name": "eno1", "rx_bytes": 21, "rx_packets": 22, "rx_errors": 23,
                      "rx_drops": 24, "tx_bytes": 25, "tx_packets": 26, "tx_errors": 27,
                      "tx_drops": 28}],
        });
        pinned(&NodeMsg::Heartbeat(beat.clone()), wire.clone());
        let old: OldHeartbeat = serde_json::from_value(wire).unwrap();
        assert_eq!(old.mem_available_mib, heartbeat().mem_available_mib);
        // Boot ID and sample time remain when every family is missing.
        pinned(
            &Usage {
                boot_id: "b".into(),
                boottime_ms: 1,
                ..Usage::default()
            },
            json!({"boot_id": "b", "boottime_ms": 1}),
        );

        let inv = Inventory {
            nics: Some(vec![
                Nic {
                    name: "eno1".into(),
                    speed_mbps: Some(25_000),
                },
                Nic {
                    name: "eno2".into(),
                    speed_mbps: None,
                },
            ]),
            ..inventory()
        };
        let mut wire = serde_json::to_value(inventory()).unwrap();
        assert!(wire.get("nics").is_none());
        wire["nics"] = json!([{"name": "eno1", "speed_mbps": 25_000}, {"name": "eno2"}]);
        pinned(&inv, wire.clone());
        let old: OldInventory = serde_json::from_value(wire).unwrap();
        assert_eq!((old.hostname, old.user), (inv.hostname, inv.user.clone()));
    }

    /// Admission's two vCPU fields are ignored by older hubs and optional in older heartbeats.
    #[test]
    fn admission_vcpus_are_optional_on_the_wire() {
        let admission = Admission {
            committed_cpus: Some(6),
            cpu_budget: Some(32),
            ..Admission::default()
        };
        pinned(
            &admission,
            json!({"committed_mib": 0, "budget_mib": null, "running": 0, "waiting": 0,
                   "committed_cpus": 6, "cpu_budget": 32}),
        );
    }

    fn pinned<T>(value: &T, wire: serde_json::Value)
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        assert_eq!(serde_json::to_value(value).unwrap(), wire);
        assert_eq!(&serde_json::from_value::<T>(wire).unwrap(), value);
    }

    /// Every version 1 message as it goes on the wire. The hello and the challenge are pinned
    /// with the pre-negotiation messages, a workload with the workloads, and the signed
    /// payloads with their bytes. A new optional field is added to the literals here; any other
    /// change that breaks this test needs a new protocol version.
    #[test]
    fn version_1_keeps_its_wire_shape() {
        pinned(
            &NodeMsg::Auth {
                signature: "ab".into(),
            },
            json!({"type": "auth", "signature": "ab"}),
        );
        pinned(
            &HubMsg::Welcome { heartbeat_secs: 5 },
            json!({"type": "welcome", "heartbeat_secs": 5}),
        );
        for (code, wire) in [
            (RefusalCode::NotEnrolled, "not_enrolled"),
            (RefusalCode::BadSignature, "bad_signature"),
            (RefusalCode::Revoked, "revoked"),
            (RefusalCode::Version, "version"),
            (RefusalCode::Superseded, "superseded"),
            (RefusalCode::Protocol, "protocol"),
            (RefusalCode::Internal, "internal"),
            (RefusalCode::Other, "other"),
        ] {
            pinned(
                &HubMsg::Refused {
                    code,
                    reason: "r".into(),
                },
                json!({"type": "refused", "code": wire, "reason": "r"}),
            );
        }

        let mut inv = inventory();
        inv.storage.push(Filesystem {
            role: StorageRole::Jobs,
            path: "/var/lib/vk".into(),
            device: "8:1".into(),
            size_bytes: 1 << 40,
            tmpfs: false,
            speed: Some(SpeedClass::Slow),
        });
        inv.storage.push(Filesystem {
            role: StorageRole::Jobs,
            path: "/scratch".into(),
            device: "8:2".into(),
            size_bytes: 1 << 30,
            tmpfs: false,
            speed: None,
        });
        pinned(
            &NodeMsg::Inventory(inv),
            json!({
                "type": "inventory",
                "hostname": "ci-7",
                "hardware": {
                    "cpus": 64,
                    "cpu_model": "AMD EPYC 7543",
                    "mem_total_mib": 515_000,
                    "memory_nodes": [
                        {"id": 0, "cpus": 32, "mem_total_mib": 257_000},
                        {"id": 1, "cpus": 32, "mem_total_mib": 258_000},
                    ],
                    "checks": [{"name": "kvm", "ok": true, "detail": ""}],
                },
                "storage": [
                    {
                        "role": "checkouts",
                        "path": "/builds/vk",
                        "device": "0:45",
                        "size_bytes": 1_u64 << 37,
                        "tmpfs": true,
                        "speed": "fast",
                    },
                    {
                        "role": "jobs",
                        "path": "/var/lib/vk",
                        "device": "8:1",
                        "size_bytes": 1_u64 << 40,
                        "tmpfs": false,
                        "speed": "slow",
                    },
                    {
                        "role": "jobs",
                        "path": "/scratch",
                        "device": "8:2",
                        "size_bytes": 1_u64 << 30,
                        "tmpfs": false,
                        "speed": null,
                    },
                ],
                "versions": {
                    "vk": "0.80.0",
                    "guest_kernel": "6.18.52",
                    "config_hash": "ab".repeat(32),
                },
                "runner": {
                    "config": "/home/ci/.gitlab-runner/config.toml",
                    "concurrent": 8,
                    "runners": ["ci-7"],
                },
                "user": "gitlab-runner",
            }),
        );
        pinned(
            &NodeMsg::Heartbeat(heartbeat()),
            json!({
                "type": "heartbeat",
                "admission": {
                    "committed_mib": 4096,
                    "budget_mib": 400_000,
                    "running": 1,
                    "waiting": 2,
                },
                "desired_concurrency": 9,
                "mem_available_mib": 300_000,
                "storage": [{
                    "role": "jobs",
                    "free_bytes": 1_u64 << 30,
                    "free_inodes": 1000,
                    "inodes": 1_u64 << 20,
                }],
                "workload_mem_bytes": {"abababababababab": 1_u64 << 30},
                "load1_hundredths": 250,
                "admission_age_ms": 1500,
            }),
        );
        pinned(
            &NodeMsg::Inventory(Inventory::default()),
            json!({
                "type": "inventory",
                "hostname": "",
                "hardware": {
                    "cpus": 0,
                    "cpu_model": null,
                    "mem_total_mib": null,
                    "memory_nodes": [],
                    "checks": [],
                },
                "storage": [],
                "versions": {"vk": "", "guest_kernel": null, "config_hash": ""},
                "runner": null,
            }),
        );
        pinned(
            &NodeMsg::Heartbeat(Heartbeat::default()),
            json!({
                "type": "heartbeat",
                "admission": null,
                "desired_concurrency": null,
                "mem_available_mib": null,
                "storage": [],
                "workload_mem_bytes": {},
            }),
        );
        pinned(
            &NodeMsg::Heartbeat(Heartbeat {
                admission: Some(Admission {
                    committed_mib: 0,
                    budget_mib: None,
                    running: 0,
                    waiting: 0,
                    committed_cpus: None,
                    cpu_budget: None,
                }),
                ..Heartbeat::default()
            }),
            json!({
                "type": "heartbeat",
                "admission": {"committed_mib": 0, "budget_mib": null, "running": 0, "waiting": 0},
                "desired_concurrency": null,
                "mem_available_mib": null,
                "storage": [],
                "workload_mem_bytes": {},
            }),
        );
        pinned(
            &NodeMsg::Report(Report {
                workloads: Some(vec![workload(), workload_bare()]),
                workloads_omitted: 3,
                ..Report::default()
            }),
            json!({
                "type": "report",
                "workloads": [
                    serde_json::to_value(workload()).unwrap(),
                    {
                        "id": "cdcdcdcdcdcdcdcd",
                        "kind": "dev",
                        "state_dir": "/home/u/.local/state/virtkit/dev/w-1",
                        "label": null,
                        "project": null,
                        "job_name": null,
                        "job_id": null,
                        "workspace": "/home/u/w",
                        "environment": "dev",
                        "pid": null,
                        "cpus": null,
                        "mem_reserved_mib": null,
                        "started_at": null,
                    },
                ],
                "workloads_omitted": 3,
            }),
        );
        for (kind, wire) in [
            (WorkloadKind::CiJob, "ci_job"),
            (WorkloadKind::Dev, "dev"),
            (WorkloadKind::Run, "run"),
            (WorkloadKind::Other, "other"),
        ] {
            pinned(&kind, json!(wire));
        }
        pinned(
            &NodeMsg::Report(Report::default()),
            json!({"type": "report", "workloads": null, "workloads_omitted": 0}),
        );

        pinned(
            &EnrollRequest {
                token: "vkh_x".into(),
                public_key: "22".into(),
                signature: "33".into(),
                hostname: "ci-7".into(),
            },
            json!({
                "token": "vkh_x",
                "public_key": "22",
                "signature": "33",
                "hostname": "ci-7",
            }),
        );
        pinned(
            &EnrollResponse {
                node_id: "n".into(),
                release_keys: Vec::new(),
            },
            json!({"node_id": "n"}),
        );
        pinned(
            &EnrollResponse {
                node_id: "n".into(),
                release_keys: vec!["k".into()],
            },
            json!({"node_id": "n", "release_keys": ["k"]}),
        );
        pinned(&ErrorBody { error: "e".into() }, json!({"error": "e"}));
    }

    fn steering_report() -> Report {
        Report {
            workloads: Some(vec![workload()]),
            workloads_omitted: 1,
            workloads_partial: false,
            applied: Some(DesiredState {
                generation: 4,
                ceiling: Some(4),
                acquisition: Acquisition::Stop,
                egress: None,
                settings: BTreeMap::new(),
            }),
            unsupported: vec!["stop acquisition".into()],
            state: Some(NodeState::Draining),
            acquisition: Some(Acquisition::Stop),
            runner: Some(RunnerMode::Managed),
            runner_state: Some(RunnerState::Quitting),
            concurrency: Some(Concurrency {
                estimate: Some(8),
                hub_ceiling: Some(4),
                local_ceiling: None,
                effective: Some(4),
            }),
            concurrency_error: Some("invalid [executor.vm] mem".into()),
            drain: Some(DrainProgress {
                runner_stopped: false,
                ledger_empty: true,
                active_jobs: 1,
            }),
            update: Some(UpdateProgress {
                command: "0123456789abcdef0123456789abcdef".into(),
                version: "0.84.0".into(),
                sha256: "ab".repeat(SHA256_LEN),
                phase: UpdatePhase::RolledBack,
                message: Some("validation failed".into()),
            }),
            tools: None,
            placed: None,
            settings: None,
            release_keys: None,
        }
    }

    /// A node's release keys are optional in its report: absent from an older node's, and an
    /// unknown source reads as one this peer does not know.
    #[test]
    fn release_keys_keep_their_wire_shape() {
        let report = Report {
            release_keys: Some(ReleaseKeys {
                keys: vec!["k".into()],
                source: Some(ReleaseKeySource::Enrollment),
                required: true,
            }),
            ..Report::default()
        };
        let mut wire = serde_json::to_value(Report::default()).unwrap();
        assert!(wire.get("release_keys").is_none());
        wire["release_keys"] = json!({"keys": ["k"], "source": "enrollment", "required": true});
        pinned(&report, wire);
        pinned(&ReleaseKeys::default(), json!({"required": false}));
        assert_eq!(report.without_steering().release_keys, None);
        assert_eq!(
            serde_json::from_value::<ReleaseKeySource>(json!("fleet_root")).unwrap(),
            ReleaseKeySource::Other
        );
    }

    /// Hub settings and what a node reports of them are optional within version 2: absent from
    /// the wire when empty, so older peers' bytes are unchanged, and read back as such.
    #[test]
    fn hub_settings_keep_their_wire_shape() {
        let desired = DesiredState {
            generation: 5,
            ceiling: None,
            acquisition: Acquisition::Run,
            egress: None,
            settings: BTreeMap::from([
                ("executor.vm.max_cpus".to_string(), json!(16)),
                (
                    "registry".to_string(),
                    json!({"repo": "reg.example.com/ci"}),
                ),
            ]),
        };
        pinned(
            &HubMsg::Desired(desired.clone()),
            json!({"type": "desired", "generation": 5, "ceiling": null, "acquisition": "run",
                   "settings": {"executor.vm.max_cpus": 16,
                                "registry": {"repo": "reg.example.com/ci"}}}),
        );
        let old =
            json!({"type": "desired", "generation": 5, "ceiling": null, "acquisition": "run"});
        let HubMsg::Desired(read) = serde_json::from_value(old).unwrap() else {
            panic!("not a desired state");
        };
        assert!(read.settings.is_empty());
        let mut flagged = serde_json::to_value(inventory()).unwrap();
        assert!(flagged.get("hub_settings").is_none());
        flagged["hub_settings"] = json!(true);
        pinned(
            &Inventory {
                hub_settings: true,
                ..inventory()
            },
            flagged,
        );
        let report = Report {
            applied: Some(desired),
            settings: Some(SettingsReport {
                effective: BTreeMap::from([
                    (
                        "executor.vm.max_cpus".to_string(),
                        Setting {
                            value: Some(json!(16)),
                            source: SettingSource::Hub,
                        },
                    ),
                    (
                        "executor.schedule.mem_budget".to_string(),
                        Setting {
                            value: None,
                            source: SettingSource::Default,
                        },
                    ),
                    (
                        "executor.vm.cpus".to_string(),
                        Setting {
                            value: Some(json!(8)),
                            source: SettingSource::Local,
                        },
                    ),
                    (
                        "executor.vm.mem".to_string(),
                        Setting {
                            value: Some(json!("6G")),
                            source: SettingSource::Detected,
                        },
                    ),
                ]),
                refused: BTreeMap::from([("state_dir".to_string(), "not settable".to_string())]),
            }),
            ..Report::default()
        };
        let mut wire = serde_json::to_value(Report {
            settings: None,
            ..report.clone()
        })
        .unwrap();
        assert!(wire.get("settings").is_none());
        wire["settings"] = json!({
            "effective": {
                "executor.schedule.mem_budget": {"source": "default"},
                "executor.vm.cpus": {"value": 8, "source": "local"},
                "executor.vm.max_cpus": {"value": 16, "source": "hub"},
                "executor.vm.mem": {"value": "6G", "source": "detected"},
            },
            "refused": {"state_dir": "not settable"},
        });
        pinned(&report, wire);
        assert_eq!(report.clone().without_steering().settings, None);
        // A source from a later node reads as one this peer does not know.
        assert_eq!(
            serde_json::from_value::<SettingSource>(json!("fleet")).unwrap(),
            SettingSource::Other
        );
    }

    fn update() -> Operation {
        Operation::Update {
            version: "0.84.0".into(),
            sha256: "ab".repeat(SHA256_LEN),
            size: 1 << 26,
            signature: Some(to_base64(&[1; SIGNATURE_LEN])),
            force: false,
            within_secs: Some(1800),
        }
    }

    /// Every message version 2 adds, as it goes on the wire. Version 2 changes nothing of
    /// version 1's: a report without its steering fields is version 1's byte for byte.
    #[test]
    fn version_2_keeps_its_wire_shape() {
        assert_eq!(STEERING, 2);
        let id = "0123456789abcdef0123456789abcdef";
        pinned(
            &HubMsg::Desired(DesiredState {
                generation: 3,
                ceiling: Some(4),
                acquisition: Acquisition::Stop,
                egress: None,
                settings: BTreeMap::new(),
            }),
            json!({"type": "desired", "generation": 3, "ceiling": 4, "acquisition": "stop"}),
        );
        pinned(
            &HubMsg::Desired(DesiredState {
                generation: 1,
                ceiling: None,
                acquisition: Acquisition::Run,
                egress: None,
                settings: BTreeMap::new(),
            }),
            json!({"type": "desired", "generation": 1, "ceiling": null, "acquisition": "run"}),
        );
        // The Fallback for gitlab-runner's jobs, optional within the version.
        pinned(
            &HubMsg::Desired(DesiredState {
                generation: 2,
                ceiling: None,
                acquisition: Acquisition::Run,
                egress: Some(egress::HubEgress {
                    rules: vec!["default".into()],
                    run: egress::HubPhase::Allow {
                        names: Vec::new(),
                        ips: Vec::new(),
                    },
                    build: egress::HubPhase::Unrestricted,
                    dry_run: Vec::new(),
                }),
                settings: BTreeMap::new(),
            }),
            json!({"type": "desired", "generation": 2, "ceiling": null, "acquisition": "run",
                   "egress": {"rules": ["default"], "run": {"kind": "allow", "names": [], "ips": []},
                              "build": {"kind": "unrestricted"}}}),
        );
        for (op, kind) in [
            (Operation::Drain, "drain"),
            (Operation::Undrain, "undrain"),
            (Operation::Quarantine, "quarantine"),
            (Operation::Release, "release"),
        ] {
            pinned(
                &HubMsg::Command(Command {
                    id: id.into(),
                    expires_at: 1_800_000_000,
                    op,
                }),
                json!({
                    "type": "command",
                    "id": id,
                    "expires_at": 1_800_000_000,
                    "op": {"kind": kind},
                }),
            );
        }
        for (outcome, wire) in [
            (Outcome::Accepted, json!({"state": "accepted"})),
            (Outcome::Done, json!({"state": "done"})),
            (
                Outcome::Failed {
                    message: "m".into(),
                },
                json!({"state": "failed", "message": "m"}),
            ),
            (
                Outcome::Refused { reason: "r".into() },
                json!({"state": "refused", "reason": "r"}),
            ),
            (Outcome::Expired, json!({"state": "expired"})),
        ] {
            pinned(
                &NodeMsg::Ack(CommandAck {
                    id: id.into(),
                    outcome: outcome.clone(),
                }),
                json!({"type": "ack", "id": id, "outcome": wire}),
            );
            pinned(
                &HubMsg::Recorded(CommandAck {
                    id: id.into(),
                    outcome,
                }),
                json!({"type": "recorded", "id": id, "outcome": wire}),
            );
        }
        pinned(
            &NodeMsg::Report(steering_report()),
            json!({
                "type": "report",
                "workloads": [serde_json::to_value(workload()).unwrap()],
                "workloads_omitted": 1,
                "applied": {"generation": 4, "ceiling": 4, "acquisition": "stop"},
                "unsupported": ["stop acquisition"],
                "state": "draining",
                "acquisition": "stop",
                "runner": "managed",
                "runner_state": "quitting",
                "concurrency": {
                    "estimate": 8,
                    "hub_ceiling": 4,
                    "local_ceiling": null,
                    "effective": 4,
                },
                "concurrency_error": "invalid [executor.vm] mem",
                "drain": {"runner_stopped": false, "ledger_empty": true, "active_jobs": 1},
                "update": {
                    "command": id,
                    "version": "0.84.0",
                    "sha256": "ab".repeat(SHA256_LEN),
                    "phase": "rolled_back",
                    "message": "validation failed",
                },
            }),
        );
        pinned(
            &UpdateProgress {
                command: id.into(),
                version: "0.84.0".into(),
                sha256: "ab".into(),
                phase: UpdatePhase::Draining,
                message: None,
            },
            json!({"command": id, "version": "0.84.0", "sha256": "ab", "phase": "draining"}),
        );
        for (phase, wire) in [
            (UpdatePhase::Draining, "draining"),
            (UpdatePhase::Downloading, "downloading"),
            (UpdatePhase::Validating, "validating"),
            (UpdatePhase::Done, "done"),
            (UpdatePhase::RolledBack, "rolled_back"),
            (UpdatePhase::Failed, "failed"),
        ] {
            pinned(&phase, json!(wire));
        }
        pinned(
            &update(),
            json!({
                "kind": "update",
                "version": "0.84.0",
                "sha256": "ab".repeat(SHA256_LEN),
                "size": 1_u64 << 26,
                "signature": to_base64(&[1; SIGNATURE_LEN]),
                "force": false,
                "within_secs": 1800,
            }),
        );
        let bare = json!({"kind": "update", "version": "v", "sha256": "ab", "size": 1});
        assert_eq!(
            serde_json::from_value::<Operation>(bare.clone()).unwrap(),
            Operation::Update {
                version: "v".into(),
                sha256: "ab".into(),
                size: 1,
                signature: None,
                force: false,
                within_secs: None,
            }
        );
        pinned(
            &Operation::Update {
                version: "v".into(),
                sha256: "ab".into(),
                size: 1,
                signature: None,
                force: true,
                within_secs: None,
            },
            json!({"kind": "update", "version": "v", "sha256": "ab", "size": 1, "force": true}),
        );
        pinned(
            &Operation::Reset { images: true },
            json!({"kind": "reset", "images": true}),
        );
        assert_eq!(
            serde_json::from_value::<Operation>(json!({"kind": "reset"})).unwrap(),
            Operation::Reset { images: false }
        );
        let mut tokens = serde_json::to_value(inventory()).unwrap();
        tokens["registry"] = json!("https://reg.example.com");
        tokens["job_tokens"] = json!(true);
        tokens["registry_areas"] = json!(true);
        tokens["job_build_cache"] = json!(true);
        tokens["job_media"] = json!(true);
        tokens["dir_grants"] = json!(true);
        tokens["artifact_space"] = json!(true);
        tokens["artifact_registry"] = json!(true);
        tokens["artifact_delegations"] = json!(true);
        tokens["artifact_shares"] = json!(true);
        tokens["egress_reports"] = json!(true);
        tokens["egress_rules"] = json!(true);
        tokens["egress_fallback"] = json!(true);
        pinned(
            &Inventory {
                registry: Some("https://reg.example.com".into()),
                job_tokens: true,
                registry_areas: true,
                job_build_cache: true,
                job_media: true,
                dir_grants: true,
                artifact_space: true,
                artifact_registry: true,
                artifact_delegations: true,
                artifact_shares: true,
                egress_reports: true,
                egress_rules: true,
                egress_fallback: true,
                ..inventory()
            },
            tokens,
        );
        let mut capped = serde_json::to_value(inventory()).unwrap();
        capped["egress_caps"] = json!({
            "kind": "listed",
            "fingerprint": "ab".repeat(32),
            "run": {"kind": "allow", "names": ["corp.example.com"], "ips": []},
            "run_dry_run": true,
            "build": {"kind": "unrestricted"},
        });
        pinned(
            &Inventory {
                egress_caps: Some(egress::NodeEgressCaps::Listed(egress::EgressCaps {
                    fingerprint: "ab".repeat(32),
                    run: egress::HubPhase::Allow {
                        names: vec!["corp.example.com".into()],
                        ips: vec![],
                    },
                    run_dry_run: true,
                    build: egress::HubPhase::Unrestricted,
                })),
                ..inventory()
            },
            capped,
        );
        let mut too_large = serde_json::to_value(inventory()).unwrap();
        too_large["egress_caps"] = json!({"kind": "too_large"});
        pinned(
            &Inventory {
                egress_caps: Some(egress::NodeEgressCaps::TooLarge),
                ..inventory()
            },
            too_large,
        );
        // Ignore configured labels reported by nodes before 0.112.
        let mut labelled = serde_json::to_value(inventory()).unwrap();
        labelled["labels"] = json!(["large-memory"]);
        assert_eq!(
            serde_json::from_value::<Inventory>(labelled).unwrap(),
            inventory()
        );
        let mut versions = serde_json::to_value(&inventory().versions).unwrap();
        versions["vk_sha256"] = json!("cd".repeat(SHA256_LEN));
        pinned(
            &Versions {
                vk_sha256: Some("cd".repeat(SHA256_LEN)),
                ..inventory().versions
            },
            versions,
        );
        for (state, wire) in [
            (NodeState::Ready, "ready"),
            (NodeState::Draining, "draining"),
            (NodeState::Drained, "drained"),
            (NodeState::Maintenance, "maintenance"),
            (NodeState::Validating, "validating"),
            (NodeState::Quarantined, "quarantined"),
        ] {
            pinned(&state, json!(wire));
        }
        for (state, wire) in [
            (RunnerState::Running, "running"),
            (RunnerState::Quitting, "quitting"),
            (RunnerState::Stopped, "stopped"),
        ] {
            pinned(&state, json!(wire));
        }
        pinned(&RunnerMode::External, json!("external"));
    }

    /// Version 4 wire format. Without tools progress, reports match version 3 byte for byte;
    /// without tools, inventories match every earlier version.
    #[test]
    fn version_4_keeps_its_wire_shape() {
        assert_eq!(TOOLS, 4);
        assert_eq!(TOOLS_PATH, "/v1/tools/");
        let id = "0123456789abcdef0123456789abcdef";
        let sha = "ab".repeat(SHA256_LEN);
        pinned(
            &HubMsg::Command(Command {
                id: id.into(),
                expires_at: 1_800_000_000,
                op: Operation::Tools {
                    version: "2026.10".into(),
                    sha256: sha.clone(),
                    size: 4096,
                },
            }),
            json!({
                "type": "command",
                "id": id,
                "expires_at": 1_800_000_000,
                "op": {"kind": "tools", "version": "2026.10", "sha256": sha, "size": 4096},
            }),
        );
        let progress = ToolsProgress {
            command: id.into(),
            version: "2026.10".into(),
            sha256: sha.clone(),
            phase: ToolsPhase::Failed,
            message: Some("the build failed".into()),
            log: vec!["ERROR: no stage tools".into()],
        };
        pinned(
            &progress,
            json!({
                "command": id,
                "version": "2026.10",
                "sha256": sha,
                "phase": "failed",
                "message": "the build failed",
                "log": ["ERROR: no stage tools"],
            }),
        );
        pinned(
            &ToolsProgress {
                phase: ToolsPhase::Building,
                message: None,
                log: Vec::new(),
                ..progress.clone()
            },
            json!({"command": id, "version": "2026.10", "sha256": sha, "phase": "building"}),
        );
        for (phase, wire) in [
            (ToolsPhase::Downloading, "downloading"),
            (ToolsPhase::Building, "building"),
            (ToolsPhase::Installing, "installing"),
            (ToolsPhase::Done, "done"),
            (ToolsPhase::Failed, "failed"),
            (ToolsPhase::Other, "other"),
        ] {
            pinned(&phase, json!(wire));
        }
        let later: ToolsPhase = serde_json::from_value(json!("verifying")).unwrap();
        assert_eq!(later, ToolsPhase::Other);
        let mut report = serde_json::to_value(NodeMsg::Report(steering_report())).unwrap();
        report["tools"] = serde_json::to_value(&progress).unwrap();
        pinned(
            &NodeMsg::Report(Report {
                tools: Some(progress.clone()),
                ..steering_report()
            }),
            report,
        );
        assert_eq!(
            Report {
                tools: Some(progress),
                ..steering_report()
            }
            .without_tools(),
            steering_report()
        );
        let mut versions = serde_json::to_value(&inventory().versions).unwrap();
        versions["tools"] = json!({
            "sha256": sha,
            "version": "2026.10",
            "tools": {"git": "git version 2.49.0"},
            "in_use": true,
        });
        pinned(
            &Versions {
                tools: Some(ToolsInstalled {
                    sha256: sha.clone(),
                    version: "2026.10".into(),
                    tools: BTreeMap::from([("git".into(), "git version 2.49.0".into())]),
                    in_use: true,
                    files: BTreeMap::new(),
                    egress: None,
                    check: None,
                }),
                ..inventory().versions
            },
            versions,
        );
        let old = serde_json::from_value::<ToolsInstalled>(
            json!({"sha256": sha, "version": "v", "in_use": false}),
        )
        .unwrap();
        assert_eq!(old.tools, BTreeMap::new());
        assert_eq!((old.files.len(), old.egress, old.check), (0, None, None));

        // What a node records of its tools, and found of them, are optional fields of version 4.
        pinned(
            &ToolsInstalled {
                sha256: sha.clone(),
                version: "v".into(),
                tools: BTreeMap::new(),
                in_use: true,
                files: BTreeMap::from([
                    (
                        "git".into(),
                        ToolsFile::File {
                            sha256: sha.clone(),
                            size: 7,
                        },
                    ),
                    (
                        "git-remote-https".into(),
                        ToolsFile::Link {
                            target: "git-remote-http".into(),
                        },
                    ),
                ]),
                egress: Some(ToolsEgress {
                    contacted: vec!["cache.nixos.org".into()],
                    refused: vec!["example.com".into()],
                }),
                check: Some(ToolsCheck::Modified {
                    entries: vec!["git".into()],
                }),
            },
            json!({
                "sha256": sha,
                "version": "v",
                "in_use": true,
                "files": {
                    "git": {"file": {"sha256": sha, "size": 7}},
                    "git-remote-https": {"link": {"target": "git-remote-http"}},
                },
                "egress": {"contacted": ["cache.nixos.org"], "refused": ["example.com"]},
                "check": {"state": "modified", "entries": ["git"]},
            }),
        );
        pinned(&ToolsCheck::Intact, json!({"state": "intact"}));
        pinned(&ToolsCheck::Unrecorded, json!({"state": "unrecorded"}));
    }

    /// Version 5 adds the `none` runner mode. Older hubs cannot read it, so reports sent to
    /// them use `external` instead.
    #[test]
    fn version_5_keeps_its_wire_shape() {
        /// [`RunnerMode`] as a hub before version 5 has it.
        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum OldMode {
            Managed,
            External,
        }
        #[derive(Debug, Deserialize)]
        struct OldReport {
            runner: Option<OldMode>,
        }
        let old =
            |r: &Report| serde_json::from_value::<OldReport>(serde_json::to_value(r).unwrap());

        assert_eq!(RUNNER_NONE, 5);
        pinned(&RunnerMode::Managed, json!("managed"));
        pinned(&RunnerMode::None, json!("none"));
        let placed_only = Report {
            runner: Some(RunnerMode::None),
            ..steering_report()
        };
        let mut wire = serde_json::to_value(NodeMsg::Report(steering_report())).unwrap();
        wire["runner"] = json!("none");
        pinned(&NodeMsg::Report(placed_only.clone()), wire);
        assert!(old(&placed_only).is_err());
        let told = placed_only.clone().without_runner_none();
        assert!(matches!(
            old(&told).unwrap().runner,
            Some(OldMode::External)
        ));
        assert_eq!(
            told,
            Report {
                runner: Some(RunnerMode::External),
                ..placed_only
            }
        );
        // Every other mode goes through as it is, read by hubs old and new alike.
        for mode in [RunnerMode::Managed, RunnerMode::External] {
            let r = Report {
                runner: Some(mode),
                ..steering_report()
            };
            assert_eq!(r.clone().without_runner_none(), r);
            assert!(old(&r).is_ok());
        }
    }

    /// Version 7's message: the access, bound to its registry, or `null` to clear it; its
    /// `Debug` never shows a token.
    #[test]
    fn version_7_keeps_its_wire_shape() {
        assert_eq!(REGISTRY_ACCESS, 7);
        let access = NodeRegistryAccess {
            registry_id: "ab".repeat(16),
            origin: "https://reg.example.com".into(),
            ca_sha256: Some("cd".repeat(32)),
            generation: 3,
            issued_at: 1_800_000_000,
            expires_at: 1_800_003_600,
            grants: vec![token::Grant {
                prefix: "images".into(),
                read: true,
                write: false,
                lock: false,
            }],
            token: "vkt_secret".into(),
            guest_token: None,
            guest_grants: Vec::new(),
        };
        pinned(
            &HubMsg::RegistryAccess {
                access: Some(access.clone()),
            },
            json!({
                "type": "registry_access",
                "access": {
                    "registry_id": "ab".repeat(16),
                    "origin": "https://reg.example.com",
                    "ca_sha256": "cd".repeat(32),
                    "generation": 3,
                    "issued_at": 1_800_000_000u64,
                    "expires_at": 1_800_003_600u64,
                    "grants": [serde_json::to_value(&access.grants[0]).unwrap()],
                    "token": "vkt_secret",
                },
            }),
        );
        pinned(
            &HubMsg::RegistryAccess { access: None },
            json!({"type": "registry_access", "access": null}),
        );
        let shown = format!(
            "{:?}",
            HubMsg::RegistryAccess {
                access: Some(NodeRegistryAccess {
                    guest_token: Some("vkt_guest".into()),
                    ..access
                })
            }
        );
        assert!(!shown.contains("vkt_"), "{shown}");
    }

    /// A report as 0.83.0 and 0.84.0 write it reads with every steering field absent, and goes
    /// back on the wire as it came; one stripped of its steering is version 1's.
    #[test]
    fn a_version_1_report_reads_without_steering() {
        let wire = r#"{"type":"report","workloads":[],"workloads_omitted":2}"#;
        let msg: NodeMsg = serde_json::from_str(wire).unwrap();
        let NodeMsg::Report(report) = &msg else {
            panic!("expected a report");
        };
        assert_eq!(
            report,
            &Report {
                workloads: Some(Vec::new()),
                workloads_omitted: 2,
                ..Report::default()
            }
        );
        assert_eq!((report.state, report.acquisition), (None, None));
        assert_eq!(serde_json::to_string(&msg).unwrap(), wire);

        let stripped = steering_report().without_steering();
        assert_eq!(
            serde_json::to_string(&stripped).unwrap(),
            format!(
                r#"{{"workloads":[{}],"workloads_omitted":1}}"#,
                serde_json::to_string(&workload()).unwrap()
            )
        );
        assert_eq!(
            serde_json::to_string(&Report::default()).unwrap(),
            r#"{"workloads":null,"workloads_omitted":0}"#
        );
    }

    /// Older reports omit placed-job intake; absence does not mean refusal.
    #[test]
    fn placed_intake_keeps_its_wire_shape() {
        let runner = Report {
            placed: Some(PlacedIntake {
                runner: Some("[node] runner = \"managed\"".into()),
                limit: None,
                image_cache_idle_secs: None,
            }),
            ..steering_report()
        };
        let mut wire = serde_json::to_value(NodeMsg::Report(steering_report())).unwrap();
        wire["placed"] = json!({"runner": "[node] runner = \"managed\""});
        pinned(&NodeMsg::Report(runner), wire);
        pinned(&PlacedIntake::default(), json!({}));
        pinned(
            &PlacedIntake {
                runner: None,
                limit: Some(3),
                image_cache_idle_secs: Some(1800),
            },
            json!({"limit": 3, "image_cache_idle_secs": 1800}),
        );
        let older: PlacedIntake = serde_json::from_value(json!({"limit": 3})).unwrap();
        assert_eq!(older.image_cache_idle_secs, None);
        assert_eq!(steering_report().placed, None);
    }

    /// A report and a heartbeat without workloads still read, as "not looked" and "none
    /// measured". A workload's own shape is pinned here, and a kind from a later node reads as
    /// `Other`.
    #[test]
    fn workloads_keep_their_wire_shape() {
        let report: Report = serde_json::from_str("{}").unwrap();
        assert_eq!((report.workloads, report.workloads_omitted), (None, 0));
        let hb: Heartbeat = serde_json::from_str(
            r#"{"admission":null,"desired_concurrency":null,"mem_available_mib":null,"storage":[]}"#,
        )
        .unwrap();
        assert!(hb.workload_mem_bytes.is_empty());

        let wire = r#"{"id":"abababababababab","kind":"ci_job","state_dir":"/var/lib/vk/jobs/4242","label":"rust:1.90","project":"acme/web","job_name":"test:unit","job_id":"4242","workspace":null,"environment":null,"pid":1234,"cpus":4,"mem_reserved_mib":8192,"started_at":1800000000}"#;
        assert_eq!(serde_json::to_string(&workload()).unwrap(), wire);
        assert_eq!(serde_json::from_str::<Workload>(wire).unwrap(), workload());
        let later: Workload =
            serde_json::from_str(r#"{"id":"x","kind":"service","state_dir":"/s","added_later":1}"#)
                .unwrap();
        assert_eq!(later.kind, WorkloadKind::Other);
        assert_eq!((later.pid, later.label), (None, None));
        let hb = Heartbeat {
            workload_mem_bytes: BTreeMap::from([("abababababababab".into(), 5)]),
            ..Heartbeat::default()
        };
        assert!(
            serde_json::to_string(&hb)
                .unwrap()
                .ends_with(r#""workload_mem_bytes":{"abababababababab":5}}"#)
        );
        let measured = Heartbeat {
            workload_mem_measured: Some(MemMeasured {
                every_secs: 30,
                bytes: BTreeMap::from([("abababababababab".into(), 7)]),
            }),
            ..hb
        };
        let wire = serde_json::to_string(&measured).unwrap();
        assert!(
            wire.ends_with(
                r#""workload_mem_measured":{"every_secs":30,"bytes":{"abababababababab":7}}}"#
            ),
            "{wire}"
        );
        assert_eq!(serde_json::from_str::<Heartbeat>(&wire).unwrap(), measured);
        let dev = Workload {
            kind: WorkloadKind::Dev,
            ssh_alias: Some("vk-w-1".into()),
            guest_workspace: Some("/workdir".into()),
            ..workload()
        };
        let json = serde_json::to_string(&dev).unwrap();
        assert!(
            json.ends_with(r#""ssh_alias":"vk-w-1","guest_workspace":"/workdir"}"#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<Workload>(&json).unwrap(), dev);
    }

    /// Only an absolute http(s) URL with a host, no userinfo and nothing a browser reads
    /// otherwise than as written is a link; a job's page is built only of a number and a path
    /// GitLab gives.
    #[test]
    fn only_a_plain_web_url_is_a_link() {
        for good in [
            "https://gitlab.example.com/acme/web/-/jobs/7",
            "http://10.0.0.5:8080/g/p/-/jobs/1?x=%20#top",
        ] {
            assert!(is_web_link(good), "{good}");
        }
        for bad in [
            "javascript:alert(1)",
            "data:text/html,x",
            "//gitlab.example.com/x",
            "/acme/web",
            "HTTPS://gitlab.example.com/",
            "https://",
            "https:///path",
            "https://:8080/x",
            "https://user:pw@gitlab.example.com/",
            "https://gitlab.example.com@evil.example/",
            "https://evil.example\\@gitlab.example.com/",
            "https://gitlab.example.com/a b",
            "https://gitlab.example.com/\u{202e}",
            "https://gitlab.example.com/\n",
            "https://gitlab.example.com/\"onmouseover=\"x",
            "https://gitlab.example.com/<b>",
            "https://gitlab.example.com/é",
            &format!("https://gitlab.example.com/{}", "a".repeat(MAX_DISPLAY)),
        ] {
            assert!(!is_web_link(bad), "{bad:?}");
        }
        assert_eq!(
            gitlab_job_url("https://gitlab.example.com/", "acme/sub/web", "8938680").as_deref(),
            Some("https://gitlab.example.com/acme/sub/web/-/jobs/8938680")
        );
        assert_eq!(
            gitlab_job_url("http://gl:8080/root", "acme/web", "7").as_deref(),
            Some("http://gl:8080/root/acme/web/-/jobs/7")
        );
        for (server, path, id) in [
            ("https://g", "acme/web", "dev"),
            ("https://g", "acme/web", ""),
            ("https://g", "acme/../web", "7"),
            ("https://g", "/acme", "7"),
            ("https://g", "", "7"),
            ("https://g?x=", "acme/web", "7"),
            ("ftp://g", "acme/web", "7"),
            ("https://u@g", "acme/web", "7"),
        ] {
            assert_eq!(
                gitlab_job_url(server, path, id),
                None,
                "{server} {path} {id}"
            );
        }
    }

    #[test]
    fn negotiation_picks_the_highest_common_version() {
        let r = |min, max| VersionRange { min, max };
        assert_eq!(r(1, 3).negotiate(r(2, 5)), Some(3));
        assert_eq!(r(2, 5).negotiate(r(1, 3)), Some(3));
        assert_eq!(r(1, 1).negotiate(r(1, 1)), Some(1));
        assert_eq!(r(1, 2).negotiate(r(3, 4)), None);
        assert_eq!(r(3, 4).negotiate(r(1, 2)), None);
        // An inverted range contains nothing, even where its bounds straddle the other's.
        assert_eq!(r(3, 1).negotiate(r(1, 3)), None);
        assert_eq!(r(1, 3).negotiate(r(3, 1)), None);
        assert_eq!(PROTOCOL.negotiate(PROTOCOL), Some(PROTOCOL.max));
    }

    #[test]
    fn a_node_accepts_only_the_negotiated_version() {
        let r = |min, max| VersionRange { min, max };
        assert!(r(1, 3).accepts_pick(r(2, 5), 3));
        assert!(r(2, 5).accepts_pick(r(1, 3), 3));
        assert!(!r(1, 3).accepts_pick(r(2, 5), 2));
        assert!(!r(1, 3).accepts_pick(r(2, 5), 4));
        assert!(!r(1, 2).accepts_pick(r(3, 4), 2));
        assert!(PROTOCOL.accepts_pick(PROTOCOL, PROTOCOL.max));
    }

    #[test]
    fn hex_round_trips_and_rejects_what_is_not_hex() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(from_hex(&to_hex(&bytes)), Some(bytes));
        assert_eq!(from_hex("ABcd"), Some(vec![0xab, 0xcd]));
        assert_eq!(from_hex(""), Some(vec![]));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
        assert_eq!(from_hex("é1"), None);
    }

    #[test]
    fn wire_hex_is_lowercase_and_exactly_sized() {
        let key = [0x5a; PUBLIC_KEY_LEN];
        assert_eq!(from_hex_lower(&to_hex(&key)), Some(key));
        assert_eq!(from_hex_lower::<2>("abcd"), Some([0xab, 0xcd]));
        assert_eq!(from_hex_lower::<0>(""), Some([]));
        assert_eq!(from_hex_lower::<2>("ABCD"), None);
        assert_eq!(from_hex_lower::<2>("abCd"), None);
        assert_eq!(from_hex_lower::<2>("abc"), None);
        assert_eq!(from_hex_lower::<2>("abcdef"), None);
        assert_eq!(from_hex_lower::<1>("zz"), None);
        assert_eq!(from_hex_lower::<1>("+1"), None);
        assert_eq!(from_hex_lower::<1>("é"), None);
    }

    #[test]
    fn only_lowercase_hex_of_the_right_length_is_a_sha256() {
        assert!(valid_sha256(&"ab".repeat(SHA256_LEN)));
        assert!(!valid_sha256(&"AB".repeat(SHA256_LEN)));
        assert!(!valid_sha256(&"ab".repeat(SHA256_LEN - 1)));
        assert!(!valid_sha256(&"ab".repeat(SHA256_LEN + 1)));
        assert!(!valid_sha256(&format!("..{}", "ab".repeat(SHA256_LEN - 1))));
        assert!(!valid_sha256(""));
    }

    #[test]
    fn only_lowercase_hex_of_the_right_length_is_an_id() {
        assert!(valid_id(&to_hex(&[0xab; ID_BYTES])));
        assert!(!valid_id(&to_hex(&[0xab; ID_BYTES]).to_uppercase()));
        assert!(!valid_id(&to_hex(&[0xab; ID_BYTES - 1])));
        assert!(!valid_id(&"g".repeat(ID_BYTES * 2)));
        assert!(!valid_id("../../etc/passwd"));
    }

    #[test]
    fn signed_payloads_are_labelled_and_bound_to_their_inputs() {
        let key = [7u8; PUBLIC_KEY_LEN];
        let c = [9u8; CHALLENGE_LEN];
        let r = |min, max| VersionRange { min, max };
        let pt = Channel::Plaintext;
        let tls = Channel::Tls(&[1; TLS_EXPORTER_LEN]);
        let base = auth_message(&c, "t", "i", r(1, 2), r(1, 2), 2, pt);
        let enroll = enroll_message("t", &key);
        assert_ne!(enroll, base);
        assert!(enroll.starts_with(b"vk-fleet enroll v1\0"));
        assert!(base.starts_with(b"vk-fleet node-auth v1\0"));
        assert_ne!(enroll_message("t1", &key), enroll_message("t2", &key));
        // Lengths keep the key and the token from sliding into each other.
        assert_ne!(enroll_message("c", b"ab"), enroll_message("bc", b"a"));
        // Every input changes the payload; lengths keep adjacent parts from sliding into each
        // other.
        for other in [
            auth_message(&[8; CHALLENGE_LEN], "t", "i", r(1, 2), r(1, 2), 2, pt),
            auth_message(&c, "ti", "", r(1, 2), r(1, 2), 2, pt),
            auth_message(&c, "t", "i", r(2, 2), r(1, 2), 2, pt),
            auth_message(&c, "t", "i", r(1, 2), r(1, 3), 2, pt),
            auth_message(&c, "t", "i", r(1, 2), r(1, 2), 1, pt),
            auth_message(&c, "t", "i", r(1, 2), r(1, 2), 2, tls),
        ] {
            assert_ne!(other, base);
        }
        assert_ne!(
            auth_message(&c, "t", "i", r(1, 2), r(1, 2), 2, tls),
            auth_message(
                &c,
                "t",
                "i",
                r(1, 2),
                r(1, 2),
                2,
                Channel::Tls(&[2; TLS_EXPORTER_LEN])
            ),
        );
    }

    #[test]
    fn release_and_download_payloads_are_labelled_and_bound() {
        let sha = [7u8; SHA256_LEN];
        let release = release_message(&sha, "0.84.0");
        assert!(release.starts_with(b"vk-fleet release v1\0"));
        assert_ne!(release, release_message(&sha, "0.84.1"));
        assert_ne!(release, release_message(&[8; SHA256_LEN], "0.84.0"));
        let download = |id: &str, at, ch| download_message(id, &sha, at, ch);
        let base = download("n", 5, Channel::Plaintext);
        assert!(base.starts_with(b"vk-fleet release-download v1\0"));
        for other in [
            download("m", 5, Channel::Plaintext),
            download("n", 6, Channel::Plaintext),
            download("n", 5, Channel::Tls(&[1; TLS_EXPORTER_LEN])),
            download_message("n", &[8; SHA256_LEN], 5, Channel::Plaintext),
        ] {
            assert_ne!(other, base);
        }
        assert_ne!(release, base);
        let tools = tools_download_message("n", &sha, 5, Channel::Plaintext);
        assert!(tools.starts_with(b"vk-fleet tools-download v1\0"));
        assert_eq!(
            tools.get(b"vk-fleet tools-download v1\0".len()..),
            base.get(b"vk-fleet release-download v1\0".len()..)
        );
    }

    #[test]
    fn base64_round_trips_and_rejects_every_other_spelling() {
        // RFC 4648's test vectors.
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(to_base64(plain.as_bytes()), encoded);
            assert_eq!(from_base64(encoded).unwrap(), plain.as_bytes());
        }
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(from_base64(&to_base64(&bytes)), Some(bytes));
        assert_eq!(from_base64(" Zm9v\n"), Some(b"foo".to_vec()));
        for bad in [
            "Zg", "Zg=", "Zg===", "Z===", "Zh==", "Zm9=v", "Zg==Zg==", "Zm9-", "Zm 9v", "Zm9v_",
            "====",
        ] {
            assert_eq!(from_base64(bad), None, "{bad}");
        }
    }

    /// The exact bytes each side signs: a change here breaks every signature between peers of
    /// different builds.
    #[test]
    fn signed_payloads_keep_their_bytes() {
        assert_eq!(TLS_EXPORTER_LABEL, b"EXPERIMENTAL-vk-fleet-node-auth");
        assert_eq!((ENROLL_PATH, NODE_PATH), ("/v1/enroll", "/v1/node"));
        assert_eq!(
            (RELEASE_PATH, NODE_HEADER, TIME_HEADER, SIGNATURE_HEADER),
            ("/v1/releases/", "vk-node", "vk-time", "vk-signature")
        );
        let sha = *b"0123456789abcdef0123456789ABCDEF";
        assert_eq!(
            release_message(&sha, "0.84.0"),
            b"vk-fleet release v1\0\
              \0\0\0\0\0\0\0\x200123456789abcdef0123456789ABCDEF\
              \0\0\0\0\0\0\0\x060.84.0"
        );
        assert_eq!(
            download_message("n", &sha, 0x0102, Channel::Plaintext),
            b"vk-fleet release-download v1\0\
              \0\0\0\0\0\0\0\x01n\
              \0\0\0\0\0\0\0\x200123456789abcdef0123456789ABCDEF\
              \0\0\0\0\0\0\x01\x02\
              \0\0\0\0\0\0\0\x09plaintext"
        );
        assert_eq!(
            tools_download_message("n", &sha, 0x0102, Channel::Plaintext),
            b"vk-fleet tools-download v1\0\
              \0\0\0\0\0\0\0\x01n\
              \0\0\0\0\0\0\0\x200123456789abcdef0123456789ABCDEF\
              \0\0\0\0\0\0\x01\x02\
              \0\0\0\0\0\0\0\x09plaintext"
        );
        assert_eq!(
            enroll_message("tok", b"KEY"),
            b"vk-fleet enroll v1\0\
              \0\0\0\0\0\0\0\x03KEY\
              \0\0\0\0\0\0\0\x03tok"
        );
        let r = |min, max| VersionRange { min, max };
        let tls = Channel::Tls(&[b'Z'; TLS_EXPORTER_LEN]);
        let head: &[u8] = b"vk-fleet node-auth v1\0\
              \0\0\0\0\0\0\0\x02ch\
              \0\0\0\0\0\0\0\x01n\
              \0\0\0\0\0\0\0\x01i\
              \0\0\0\x01\0\0\0\x02\0\0\0\x01\0\0\0\x03\0\0\0\x02";
        assert_eq!(
            auth_message(b"ch", "n", "i", r(1, 2), r(1, 3), 2, Channel::Plaintext),
            [head, b"\0\0\0\0\0\0\0\x09plaintext"].concat()
        );
        assert_eq!(
            auth_message(b"ch", "n", "i", r(1, 2), r(1, 3), 2, tls),
            [
                head,
                b"\0\0\0\0\0\0\0\x0ctls-exporter\0\0\0\0\0\0\0\x20",
                b"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
            ]
            .concat()
        );
    }

    #[test]
    fn display_safe_drops_what_rewrites_a_terminal() {
        assert_eq!(display_safe("ci-1\u{1b}[2J\r\n"), "ci-1[2J");
        assert_eq!(display_safe("a\u{202e}b\u{2066}c\u{200f}"), "abc");
        assert_eq!(display_safe("a\u{2028}b\u{2029}c"), "abc");
        assert_eq!(
            display_safe("p\u{200b}a\u{200d}y\u{2060}p\u{feff}a\u{00ad}l\u{e0041}"),
            "paypal"
        );
        assert_eq!(
            display_safe(
                "a\u{034f}b\u{115f}\u{1160}c\u{3164}\u{ffa0}d\u{17b4}\u{17b5}e\u{fe0f}\u{e0100}f"
            ),
            "abcdef"
        );
        assert_eq!(display_safe("héllo ✓"), "héllo ✓");
        assert_eq!(display_safe(&"x".repeat(1000)).len(), MAX_DISPLAY);
    }

    /// What is shown is made display-safe; what a link is built of is kept as it is or
    /// dropped; a workload whose ID `vk` cannot have given is not listed.
    #[test]
    fn a_workload_is_made_fit_to_show() {
        let hostile = "a\u{1b}[2J\u{202e}<b>";
        let mut w = Workload {
            state_dir: hostile.into(),
            label: Some(hostile.into()),
            workspace: Some(hostile.into()),
            ssh_alias: Some(hostile.into()),
            guest_workspace: Some("/workdir".into()),
            job_url: Some("javascript:alert(1)".into()),
            ..workload_bare()
        };
        assert!(make_display_safe(&mut w));
        assert_eq!(w.state_dir, "a[2J<b>");
        assert_eq!(w.label.as_deref(), Some("a[2J<b>"));
        assert_eq!(w.workspace.as_deref(), Some("a[2J<b>"));
        assert_eq!(w.ssh_alias, None);
        assert_eq!(w.guest_workspace.as_deref(), Some("/workdir"));
        assert_eq!(w.job_url, None);
        let url = "https://gitlab.example.com/acme/web/-/jobs/7";
        let mut w = Workload {
            job_url: Some(url.into()),
            ..workload()
        };
        assert!(make_display_safe(&mut w));
        assert_eq!(w.job_url.as_deref(), Some(url));
        for id in ["ABABABABABABABAB", "abab", "x\u{1b}", &"ab".repeat(16)] {
            let mut w = Workload {
                id: id.into(),
                ..workload()
            };
            assert!(!make_display_safe(&mut w), "{id:?}");
        }
        let (kept, omitted) = bound_workloads(vec![
            (
                Workload {
                    id: "nope".into(),
                    ..workload()
                },
                1,
            ),
            (workload_bare(), 2),
        ]);
        assert_eq!((kept.len(), kept[0].1, omitted), (1, 2, 1));
    }

    /// CI jobs are kept first, then the newest; what is kept comes back oldest first.
    #[test]
    fn the_cut_keeps_ci_jobs_then_the_newest() {
        let at = |i: usize, kind| Workload {
            id: format!("{i:016x}"),
            kind,
            started_at: Some(i as u64),
            ..workload_bare()
        };
        let mut all: Vec<_> = (0..MAX_WORKLOADS + 3)
            .map(|i| (at(i, WorkloadKind::Run), ()))
            .collect();
        all.push((at(MAX_WORKLOADS + 10, WorkloadKind::CiJob), ()));
        all[0].0.kind = WorkloadKind::CiJob;
        let (kept, omitted) = bound_workloads(all);
        assert_eq!((kept.len(), omitted), (MAX_WORKLOADS, 4));
        let started: Vec<u64> = kept.iter().map(|(w, _)| w.started_at.unwrap()).collect();
        assert_eq!(started[0], 0, "the oldest, but a CI job");
        assert_eq!(started[1], 5);
        assert!(started.windows(2).all(|p| p[0] <= p[1]));
    }

    /// The JSON array budget includes names. An exact fit keeps every entry. One extra byte
    /// drops the last entry.
    #[test]
    fn the_byte_budget_is_the_json_array_s() {
        // A workload whose strings take `lens` bytes, each of one- and two-byte characters
        // and at most MAX_DISPLAY of them.
        let with = |i: usize, lens: [usize; 7]| {
            let text = |b: usize| {
                let wide = b.saturating_sub(MAX_DISPLAY);
                "é".repeat(wide) + &"x".repeat(b - 2 * wide)
            };
            Workload {
                id: format!("{i:016x}"),
                kind: WorkloadKind::Run,
                state_dir: text(lens[0]),
                label: Some(text(lens[1])),
                project: Some(text(lens[2])),
                job_name: Some(text(lens[3])),
                job_id: Some(text(lens[4])),
                workspace: Some(text(lens[5])),
                environment: Some(text(lens[6])),
                // As many digits for every one, so each full one is as long as the next.
                started_at: Some(1_000_000 + i as u64),
                name: Some("n".repeat(40)),
                ..workload_bare()
            }
        };
        let size = |w: &Workload| serde_json::to_vec(w).unwrap().len();
        let unit = size(&with(1, [MAX_DISPLAY; 7]));
        let bare = size(&with(0, [0; 7]));
        // One of `bytes`, the oldest and so the last considered.
        let sized = |bytes: usize| {
            let mut left = bytes - bare;
            let lens = [(); 7].map(|()| {
                let b = left.min(2 * MAX_DISPLAY);
                left -= b;
                b
            });
            let w = with(0, lens);
            assert_eq!(size(&w), bytes);
            w
        };
        // `k` like the first, and one of `rest` bytes: brackets, items and the commas between
        // come to the budget exactly.
        let mut k = (MAX_WORKLOADS_BYTES - 2) / (unit + 1);
        let mut rest = MAX_WORKLOADS_BYTES - 2 - k * (unit + 1);
        if rest < bare {
            k -= 1;
            rest += unit + 1;
        }
        let list = |last: Workload| {
            let mut all: Vec<_> = (1..=k).map(|i| (with(i, [MAX_DISPLAY; 7]), ())).collect();
            all.push((last, ()));
            all
        };
        let exact = list(sized(rest));
        let array: Vec<&Workload> = exact.iter().map(|(w, _)| w).collect();
        assert_eq!(
            serde_json::to_vec(&array).unwrap().len(),
            MAX_WORKLOADS_BYTES
        );
        assert_eq!(bound_workloads(exact).1, 0);
        let over = bound_workloads(list(sized(rest + 1)));
        assert_eq!((over.0.len(), over.1), (k, 1));
    }

    #[test]
    fn a_workload_name_is_kept_only_when_it_is_one() {
        for ok in ["app", "wab-wt1", "a.b_c"] {
            assert!(is_vm_name(ok), "{ok}");
        }
        for bad in ["", "App", "-rf", "123", "a/b", "a b", &"x".repeat(41)] {
            assert!(!is_vm_name(bad), "{bad}");
        }
        // Older reports omit the name. An unnamed workload keeps that wire format.
        let w: Workload = serde_json::from_str(
            r#"{"id":"0011223344556677","kind":"dev","state_dir":"/s","label":null,"project":null,
            "job_name":null,"job_id":null,"workspace":null,"environment":null,"pid":null,
            "cpus":null,"mem_reserved_mib":null,"started_at":null}"#,
        )
        .unwrap();
        assert_eq!(w.name, None);
        assert!(!serde_json::to_string(&w).unwrap().contains("\"name\""));
        let mut named = Workload {
            name: Some("staging".into()),
            ..workload_bare()
        };
        assert!(make_display_safe(&mut named));
        assert_eq!(named.name.as_deref(), Some("staging"));
        for bad in ["App", "123", "a\u{1b}b"] {
            let mut w = Workload {
                name: Some(bad.into()),
                ..workload_bare()
            };
            assert!(make_display_safe(&mut w));
            assert_eq!(w.name, None, "{bad:?}");
        }
    }
}
