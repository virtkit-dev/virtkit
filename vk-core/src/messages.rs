use core::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// Wire protocol version, reported in [`Status`]. A job VM's boot readiness check
/// requires the host-supplied agent (the `[build].agent` override, the embedded one or
/// the installed one) to report exactly this version, so a stale agent fails at boot
/// instead of with an opaque mid-command "connection lost".
///
/// Bump this on ANY change to how a [`Message`] serializes (adding, removing or
/// reordering a struct field, adding an enum variant, ...): rmp_serde encodes
/// structs as fixed-length arrays, so such changes can break compatibility
/// across versions. A virtkit-agent predating this field decodes its `protocol` as 0.
///
/// `Status::rebooting` is an exception: it did not change the version, because it is sent only
/// while the guest reboots.
///
/// A version bump can advertise a wire-compatible option. Clients check the agent's
/// status before requesting it, as with [`RAW_DATA_PROTOCOL`]. The job boot check
/// still requires an exact match, capability bumps included.
pub const PROTOCOL_VERSION: u32 = 5;

/// First protocol version that supports `raw` requests. These sessions send
/// [`Message::Data`] in raw frames (see [`crate::framing`]).
pub const RAW_DATA_PROTOCOL: u32 = 5;

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
pub enum RunMode {
    Interactive,
    Background,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Message {
    CmdExec(CmdExec),
    CmdStatus,
    /// Dial `target` (an `addr::SocketAddr`, e.g. `tcp://192.168.127.252:443`) from the
    /// guest and splice raw bytes to it, framed the same way a `CmdExec`'s stdio is:
    /// `Data{Fd::Stdout}` for target->client, `Data{Fd::Stdin}` for client->target. Lets
    /// a host reach any address the guest's own network can — a LAN peer included —
    /// over the always-open agent control channel, with no dedicated vsock port to wire
    /// up for it. A malformed `target` gets a `StartErr`, matching a `CmdExec` that
    /// fails to spawn.
    CmdConnect {
        target: String,
        /// Request raw frames (protocol 5+). Omit when false for older agents.
        #[serde(default, skip_serializing_if = "is_false")]
        raw: bool,
    },
    StartOK,
    StartErr {
        msg: String,
    },
    RespStatus {
        status: Status,
    },
    /// Stream bytes travel in raw frames when requested (see [`crate::framing`]).
    /// Otherwise they use protocol 4's MessagePack integer arrays.
    Data {
        fd: Fd,
        #[serde(with = "legacy_bytes")]
        msg: Bytes,
    },
    Close {
        fd: Fd,
        error: Option<String>,
    },
    ExecDone(CmdResult),
    /// The client's terminal was resized (tty mode only)
    Resize {
        rows: u16,
        cols: u16,
    },
}

impl Message {
    /// Whether this is a request whose session carries raw data frames.
    pub fn asks_raw(&self) -> bool {
        match self {
            Message::CmdExec(cmd) => cmd.raw,
            Message::CmdConnect { raw, .. } => *raw,
            _ => false,
        }
    }
}

/// Encode [`Message::Data`] as a MessagePack integer array for protocol 4.
/// Decode both integer arrays and binary payloads.
mod legacy_bytes {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(msg: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(msg.iter())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        Ok(serde_bytes::ByteBuf::deserialize(d)?.into_vec().into())
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CmdExec {
    pub name: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub clear_env: bool,
    pub mode: RunMode,
    pub dir: Option<String>,
    /// Run the command on a pty instead of pipes (interactive mode only); stdout
    /// and stderr merge into the single terminal stream (sent as Fd::Stdout)
    pub tty: Option<Tty>,
    /// Drop to this Unix user before exec (None = run as the virtkit-agent user,
    /// or the VIRTKIT_DEFAULT_RUN_USER fallback; Some("") = explicitly keep the
    /// current user, skipping that fallback). Sets uid/gid/supplementary groups
    /// and HOME/USER/LOGNAME.
    #[serde(default)]
    pub user: Option<String>,
    /// Request raw stdio frames (protocol 5+). Omit when false for older agents.
    #[serde(default, skip_serializing_if = "is_false")]
    pub raw: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Tty {
    /// TERM of the client's terminal, exported to the command
    pub term: Option<String>,
    pub rows: u16,
    pub cols: u16,
    /// RFC 4254 opcode/value pairs applied to the pty to match the client terminal's
    /// keys, line discipline and echo.
    pub modes: Vec<(u8, u32)>,
}

impl Tty {
    /// The terminal on stdin, read before it goes raw: its TERM, its size (24x80 when
    /// it reports none) and its modes.
    pub fn local() -> Self {
        let (rows, cols) = match crate::pty::get_winsize(0) {
            Ok((0, 0)) | Err(_) => (24, 80),
            Ok(size) => size,
        };
        Tty {
            term: std::env::var("TERM").ok(),
            rows,
            cols,
            // A terminal whose modes cannot be read gets the pty's defaults.
            modes: crate::pty::terminal_modes(0).unwrap_or_default(),
        }
    }
}

/// The longest a [`CmdExec`] is shown in a log line: the request is the client's, and a line
/// per request must not be as long as the client likes.
const SHOWN_MAX: usize = 256;

impl fmt::Display for CmdExec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Environment values may contain secrets.
        let env: Vec<&str> = self
            .env
            .iter()
            .map(|e| e.split_once('=').map_or(e.as_str(), |(k, _)| k))
            .collect();
        let mut shown = format!(
            "(name:{}, args:{:?}, {:?}{}{})",
            self.name,
            self.args,
            self.mode,
            if self.clear_env { ", clear_env" } else { "" },
            if env.is_empty() {
                String::new()
            } else {
                format!(", env:{env:?}")
            },
        );
        if shown.len() > SHOWN_MAX {
            let mut end = SHOWN_MAX;
            while !shown.is_char_boundary(end) {
                end -= 1;
            }
            shown.truncate(end);
            shown.push('…');
        }
        f.write_str(&shown)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CmdResult {
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

#[cfg(test)]
mod tests {
    use super::{CmdExec, Fd, HandoffState, Message, PROTOCOL_VERSION, RunMode, SHOWN_MAX, Status};

    /// Encode an array for protocol 4. Accept either an array or a bin on input.
    #[test]
    fn data_encodes_as_protocol_4_and_reads_bin_too() {
        let data = Message::Data {
            fd: Fd::Stdin,
            msg: vec![1, 200].into(),
        };
        assert_eq!(
            rmp_serde::to_vec(&data).unwrap(),
            b"\x81\xa4Data\x92\xa5Stdin\x92\x01\xcc\xc8"
        );
        for wire in [
            &b"\x81\xa4Data\x92\xa5Stdin\x92\x01\xcc\xc8"[..],
            b"\x81\xa4Data\x92\xa5Stdin\xc4\x02\x01\xc8",
        ] {
            match rmp_serde::from_slice(wire).unwrap() {
                Message::Data { fd, msg } => assert_eq!((fd, &msg[..]), (Fd::Stdin, &[1, 200][..])),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Check protocol 4 request bytes and round-trip both kinds of raw request.
    #[test]
    fn requests_encode_as_protocol_4_unless_raw() {
        let connect = Message::CmdConnect {
            target: "t".into(),
            raw: false,
        };
        assert_eq!(
            rmp_serde::to_vec(&connect).unwrap(),
            b"\x81\xaaCmdConnect\x91\xa1t"
        );
        // The 8-field array protocol 4 sent.
        let legacy = (
            "sh",
            Vec::<String>::new(),
            Vec::<String>::new(),
            false,
            RunMode::Interactive,
            None::<String>,
            None::<()>,
            None::<String>,
        );
        let mut wire = rmp_serde::to_vec(&Message::CmdExec(exec("sh", false))).unwrap();
        assert_eq!(wire[..9], *b"\x81\xa7CmdExec");
        assert_eq!(wire.split_off(9), rmp_serde::to_vec(&legacy).unwrap());

        for raw in [
            Message::CmdExec(exec("sh", true)),
            Message::CmdConnect {
                target: "t".into(),
                raw: true,
            },
        ] {
            let back: Message = rmp_serde::from_slice(&rmp_serde::to_vec(&raw).unwrap()).unwrap();
            assert!(back.asks_raw(), "{back:?}");
        }
    }

    fn exec(name: &str, raw: bool) -> CmdExec {
        CmdExec {
            name: name.into(),
            args: vec![],
            env: vec![],
            clear_env: false,
            mode: RunMode::Interactive,
            dir: None,
            tty: None,
            user: None,
            raw,
        }
    }

    /// A request is shown at most [`SHOWN_MAX`] bytes long, cut on a character boundary.
    #[test]
    fn a_long_request_is_shown_cut() {
        let cmd = CmdExec {
            name: "é".repeat(400),
            args: vec![],
            env: vec![],
            clear_env: false,
            mode: RunMode::Interactive,
            dir: None,
            tty: None,
            user: None,
            raw: false,
        };
        let shown = cmd.to_string();
        assert!(shown.len() <= SHOWN_MAX + '…'.len_utf8(), "{}", shown.len());
        assert!(shown.ends_with('…'));
    }

    #[test]
    fn a_request_shows_its_environment_by_name() {
        let cmd = CmdExec {
            name: "sh".into(),
            args: vec![],
            env: vec!["TOKEN=SENTINEL".into(), "BARE".into()],
            clear_env: false,
            mode: RunMode::Interactive,
            dir: None,
            tty: None,
            user: None,
            raw: false,
        };
        let shown = cmd.to_string();
        assert!(shown.contains(r#"env:["TOKEN", "BARE"]"#), "{shown}");
        assert!(!shown.contains("SENTINEL"), "{shown}");
        let bare = CmdExec { env: vec![], ..cmd };
        assert!(!bare.to_string().contains("env:"), "{bare}");
    }

    #[test]
    fn default_status_reports_current_protocol() {
        assert_eq!(Status::default().protocol(), PROTOCOL_VERSION);
    }

    #[test]
    fn status_round_trips_with_protocol() {
        let s = Status::default();
        let bytes = rmp_serde::to_vec(&s).unwrap();
        let back: Status = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(back.protocol(), PROTOCOL_VERSION);
        assert_eq!(s, back);
    }

    /// A Status from a virtkit-agent predating the protocol field is, on the wire, a
    /// 4-element array (rmp_serde encodes structs positionally). It must still
    /// decode — with protocol() == 0 — so the host reports a clear skew error
    /// rather than failing to read the status at all.
    #[test]
    fn pre_protocol_status_decodes_as_zero() {
        let legacy: (u32, u64, u32, String) = (621, 1_781_346_012, 708_802_242, "0.1.0".into());
        let bytes = rmp_serde::to_vec(&legacy).unwrap();
        let status: Status = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(status.protocol(), 0);
        assert_ne!(status.protocol(), PROTOCOL_VERSION);
    }

    /// A Status from a virtkit-agent predating the handoff field still decodes, as a guest
    /// that reports none.
    #[test]
    fn pre_handoff_status_decodes_as_none() {
        let legacy: (u32, u64, u32, String, u32) =
            (621, 1_781_346_012, 708_802_242, "0.1.0".into(), 3);
        let bytes = rmp_serde::to_vec(&legacy).unwrap();
        let status: Status = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(status.handoff(), None);
        let failed =
            Status::default().with_handoff(Some(HandoffState::Failed("prepare exited 1".into())));
        let back: Status = rmp_serde::from_slice(&rmp_serde::to_vec(&failed).unwrap()).unwrap();
        assert_eq!(
            back.handoff(),
            Some(&HandoffState::Failed("prepare exited 1".into()))
        );
        // the handoff moves while the server runs: it is still the same server
        assert!(back.is_same_server(&failed.clone().with_handoff(None)));
        assert!(
            back.to_string()
                .ends_with(", handoff:failed (prepare exited 1))")
        );
    }

    /// A peer without the `rebooting` field can read every status, except that of a rebooting
    /// guest.
    #[test]
    fn a_status_carries_a_reboot_only_while_there_is_one() {
        type Before = (u32, u64, u32, String, u32, Option<HandoffState>);
        let status = Status::default();
        let bytes = rmp_serde::to_vec(&status).unwrap();
        rmp_serde::from_slice::<Before>(&bytes).unwrap();
        assert!(!rmp_serde::from_slice::<Status>(&bytes).unwrap().rebooting());
        let rebooting = status.clone().with_rebooting(true);
        let bytes = rmp_serde::to_vec(&rebooting).unwrap();
        assert!(rmp_serde::from_slice::<Before>(&bytes).is_err());
        let back: Status = rmp_serde::from_slice(&bytes).unwrap();
        assert!(back.rebooting());
        assert!(back.is_same_server(&status));
        assert!(back.to_string().ends_with(", rebooting)"));
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy, Debug)]
pub enum Fd {
    Stdin,
    Stdout,
    Stderr,
}

impl fmt::Display for Fd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match &self {
                Fd::Stdin => "<stdin>",
                Fd::Stdout => "<stdout>",
                Fd::Stderr => "<stderr>",
            }
        )
    }
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
pub struct Status {
    pid: u32,
    timestamp_sec: u64,
    timestamp_nano: u32,
    version: String,
    /// PROTOCOL_VERSION of the virtkit-agent that produced this Status. Appended after the
    /// original fields, in this order, and serde(default) so a Status from a pre-protocol
    /// virtkit-agent still decodes
    /// (as 0) — letting the host report a clear skew error rather than failing to
    /// parse the status at all. See [`PROTOCOL_VERSION`].
    #[serde(default)]
    protocol: u32,
    /// Where the guest's `init: image` handoff stands; `None` on a guest that hands no
    /// PID 1 to its image's init. Appended after `protocol`, and serde(default) for the same
    /// reason.
    #[serde(default)]
    handoff: Option<HandoffState>,
    /// The guest has begun to shut down for a reboot. Omitted when false, so that a peer without
    /// this field can still read the status. Keep this field last: a field added after it would be
    /// read as `rebooting` whenever `rebooting` is omitted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rebooting: bool,
}

/// Where the agent's handoff of PID 1 to the image's own init stands.
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Debug)]
pub enum HandoffState {
    /// The agent still holds PID 1: its setup, the `prepare` command or the read-only
    /// remount is under way.
    Pending,
    /// The image's init holds PID 1.
    Done,
    /// It never will, and why: the agent holds PID 1 for inspection.
    Failed(String),
}

impl Status {
    /// Wire protocol version reported by this virtkit-agent (0 = predates versioning).
    pub fn protocol(&self) -> u32 {
        self.protocol
    }

    /// Whether the agent supports raw frames ([`RAW_DATA_PROTOCOL`]).
    pub fn serves_raw(&self) -> bool {
        self.protocol >= RAW_DATA_PROTOCOL
    }

    pub fn handoff(&self) -> Option<&HandoffState> {
        self.handoff.as_ref()
    }

    pub fn with_handoff(self, handoff: Option<HandoffState>) -> Self {
        Status { handoff, ..self }
    }

    /// Whether the guest is shutting down for a reboot, which ends the commands it runs.
    pub fn rebooting(&self) -> bool {
        self.rebooting
    }

    pub fn with_rebooting(self, rebooting: bool) -> Self {
        Status { rebooting, ..self }
    }

    /// Whether `other` comes from the same server process as this: everything but the
    /// handoff state and the `rebooting` flag, which change while the server runs.
    pub fn is_same_server(&self, other: &Status) -> bool {
        let fixed = |s: &Status| s.clone().with_handoff(None).with_rebooting(false);
        fixed(self) == fixed(other)
    }
}

impl Default for Status {
    fn default() -> Self {
        let pid = std::process::id();
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let timestamp_sec = timestamp.as_secs();
        let timestamp_nano = timestamp.subsec_nanos();
        Status {
            pid,
            timestamp_sec,
            timestamp_nano,
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol: PROTOCOL_VERSION,
            handoff: None,
            rebooting: false,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "(pid:{}, version:{}, protocol:{}, timestamp_sec:{}, timestamp_nano:{}",
            self.pid, self.version, self.protocol, self.timestamp_sec, self.timestamp_nano
        )?;
        match &self.handoff {
            None => {}
            Some(HandoffState::Pending) => write!(f, ", handoff:pending")?,
            Some(HandoffState::Done) => write!(f, ", handoff:done")?,
            Some(HandoffState::Failed(why)) => write!(f, ", handoff:failed ({why})")?,
        }
        if self.rebooting {
            f.write_str(", rebooting")?;
        }
        f.write_str(")")
    }
}
