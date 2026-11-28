//! The boot child relays a Unix socket to a socketpair whose other end the VMM holds.
//! This serves COM1's input (`vk console`) and, shared among its clients, a UEFI guest's
//! qemu-ga port ([`crate::qga`]).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// Bind `path` (replacing a stale socket from an earlier boot) and relay its client to `guest`
/// on a thread named `thread`, for the life of the process.
///
/// One client at a time; the newest wins. A new connection drops the previous client so a
/// hung or abandoned client cannot lock the channel. A client that stops reading is dropped
/// after [`CLIENT_WRITE_TIMEOUT`]. Guest output with no connected client is dropped.
///
/// Guest writes are nonblocking. The relay buffers one client read and drains it in order
/// before reading from any client again. Buffered input survives a client disconnect.
/// Dropping a client discards its unread input.
pub fn serve_socket(path: &Path, guest: UnixStream, thread: &str) -> Result<()> {
    let _ = std::fs::remove_file(path);
    let listener =
        vk_core::unixpath::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::thread::Builder::new()
        .name(thread.into())
        .spawn(move || relay(&listener, &guest))
        .context("spawning the socket relay")?;
    Ok(())
}

/// How long the relay waits on a client that does not read what the guest sends it.
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

fn relay(listener: &UnixListener, guest: &UnixStream) {
    let mut client: Option<UnixStream> = None;
    let mut to_guest: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let poll_in = |fd: i32| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ready =
        |fd: &libc::pollfd| fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;
    loop {
        let mut fds = vec![poll_in(listener.as_raw_fd()), poll_in(guest.as_raw_fd())];
        if to_guest.is_empty() {
            if let Some(c) = &client {
                fds.push(poll_in(c.as_raw_fd()));
            }
        } else {
            // Resume client reads when the guest socket accepts the buffered input.
            fds[1].events |= libc::POLLOUT;
        }
        // SAFETY: valid pollfds on fds borrowed for the call.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) } < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if fds.get(2).is_some_and(ready)
            && let Some(c) = &client
        {
            match (&*c).read(&mut buf) {
                Ok(0) | Err(_) => client = None,
                Ok(n) => to_guest.extend_from_slice(&buf[..n]),
            }
        }
        if send_ready(guest, &mut to_guest).is_err() {
            to_guest.clear();
            client = None;
        }
        if ready(&fds[1]) {
            match &client {
                Some(c) => {
                    if !copy(guest, c, &mut buf) {
                        client = None;
                    }
                }
                // Nobody to hand it to.
                None => {
                    if (&*guest).read(&mut buf).is_ok_and(|n| n == 0) {
                        return;
                    }
                }
            }
        }
        if ready(&fds[0])
            && let Ok((c, _)) = listener.accept()
            && c.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT)).is_ok()
        {
            client = Some(c);
        }
    }
}

/// Bind `path` (replacing a stale socket from an earlier boot) and share qemu-ga's port `guest`
/// among its clients on a thread named `thread`, for the life of the process.
///
/// qemu-ga answers each JSON object it reads with one line, so clients take turns request by
/// request: a client's request goes to the agent once the previous one is answered, and its
/// answer to that client alone. A request is a line holding one JSON object, after any leading
/// 0xFF (which only makes the agent answer an extra error line); the relay answers any other
/// line with an error itself and ignores a blank one. A client that stays connected without
/// asking blocks no one; one that shuts down its sending side is still answered what it sent;
/// the answer to a client that left is dropped. A client that does not read its answer is
/// dropped after [`CLIENT_WRITE_TIMEOUT`]. At most [`MAX_CLIENTS`] are served at once.
///
/// After [`REPLY_TIMEOUT`] without an answer, the relay drops the client and resynchronizes
/// with the agent (`guest-sync-delimited`) before the next request, discarding late answers.
/// The request may still run late, once the guest reads what the port buffered. A [`NO_REPLY`]
/// command gets an answer only on failure. The relay sends the sync as soon as the port
/// accepts the whole command.
///
/// The same deadline covers nonblocking port writes. On timeout the relay discards any
/// unsent bytes and disconnects the request's client, even for a [`NO_REPLY`] command.
///
/// Waiting for a turn counts against each client's timeout, so one slow request can make
/// others give up. A stop asking qemu-ga to shut down while another request holds the agent
/// exhausts its connect budget, leaving the VMM to be killed at the end of its grace.
pub fn serve_agent_socket(path: &Path, guest: UnixStream, thread: &str) -> Result<()> {
    let _ = std::fs::remove_file(path);
    let listener =
        vk_core::unixpath::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::thread::Builder::new()
        .name(thread.into())
        .spawn(move || Relay::new(&guest, REPLY_TIMEOUT, Box::new(Instant::now)).run(&listener))
        .context("spawning the guest agent relay")?;
    Ok(())
}

/// How long a request may hold the agent: as long as [`crate::qga::Client`] waits by default.
const REPLY_TIMEOUT: Duration = crate::qga::DEFAULT_TIMEOUT;

/// The most a client may have sent that has not gone to the agent yet. vk's largest request, a
/// 48 KiB `guest-file-write` in base64, is far below; qemu's JSON parser takes up to 64 MiB.
const MAX_REQUEST: usize = 256 << 10;

/// The longest answer line the relay holds: qemu-ga keeps up to 16 MiB of a command's output
/// for `guest-exec-status`, and base64 makes it a third larger.
const MAX_ANSWER: usize = 32 << 20;

/// How many clients the relay serves at once; it refuses more connections.
const MAX_CLIENTS: usize = 64;

/// The commands qemu-ga answers by acting, with no reply unless they fail.
const NO_REPLY: [&str; 4] = [
    "guest-shutdown",
    "guest-suspend-disk",
    "guest-suspend-ram",
    "guest-suspend-hybrid",
];

/// What the agent's next answer line is for.
#[derive(Clone, Copy, PartialEq)]
enum Awaiting {
    /// nothing: the next request may go
    Nothing,
    /// a request of the client with this key, or of none once it left
    Answer(Option<u64>),
    /// the relay's own `guest-sync-delimited` with this id; anything before its answer is dropped
    Sync(u64),
}

/// A client line, as the relay reads it.
enum Request<'a> {
    /// nothing to send: the agent would answer nothing
    Blank,
    /// one JSON object, to send as is
    Execute { json: &'a [u8], no_reply: bool },
    /// anything else, which the relay answers with this error in the agent's stead
    Invalid(String),
}

impl Request<'_> {
    fn parse(line: &[u8]) -> Request<'_> {
        let mut json = line;
        while let [0xff, rest @ ..] = json {
            json = rest;
        }
        let json = json.trim_ascii();
        if json.is_empty() {
            return Request::Blank;
        }
        match serde_json::from_slice::<serde_json::Value>(json) {
            Ok(serde_json::Value::Object(request)) => Request::Execute {
                json,
                no_reply: request
                    .get("execute")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|command| NO_REPLY.contains(&command)),
            },
            Ok(_) => Request::Invalid("a request must be a JSON object".into()),
            Err(e) => Request::Invalid(format!("a request must be one JSON object per line: {e}")),
        }
    }
}

/// A client of the relay.
struct Peer {
    stream: UnixStream,
    /// what it sent that has not gone to the agent yet
    pending: Vec<u8>,
    /// it shut down its sending side: it leaves once what it sent is answered
    eof: bool,
}

/// The state of [`serve_agent_socket`]'s relay.
struct Relay<'a> {
    guest: &'a UnixStream,
    timeout: Duration,
    clients: BTreeMap<u64, Peer>,
    next_key: u64,
    /// the client whose request went last, for round-robin turns
    last: u64,
    awaiting: Awaiting,
    /// when what the relay awaits is late
    deadline: Instant,
    /// unsent bytes of the current request or sync
    to_guest: Vec<u8>,
    /// sync after the port accepts the complete [`NO_REPLY`] command in `to_guest`
    no_reply: bool,
    /// the agent's output not yet split into lines
    from_guest: Vec<u8>,
    /// Discard the rest of an oversized line through its newline or up to the sync marker.
    discarding: bool,
    /// monotonic clock, advanced explicitly in timeout tests
    clock: Box<dyn Fn() -> Instant>,
}

impl<'a> Relay<'a> {
    fn new(guest: &'a UnixStream, timeout: Duration, clock: Box<dyn Fn() -> Instant>) -> Relay<'a> {
        Relay {
            guest,
            timeout,
            clients: BTreeMap::new(),
            next_key: 0,
            last: 0,
            awaiting: Awaiting::Nothing,
            deadline: clock(),
            to_guest: Vec::new(),
            no_reply: false,
            from_guest: Vec::new(),
            discarding: false,
            clock,
        }
    }

    /// Serve the clients of `listener` until the agent's end closes or fails.
    fn run(mut self, listener: &UnixListener) {
        let mut buf = vec![0u8; 64 * 1024];
        while self.step(listener, &mut buf).is_ok() {}
    }

    fn step(&mut self, listener: &UnixListener, buf: &mut [u8]) -> std::io::Result<()> {
        self.next_request()?;
        // A client that has shut down its sending side leaves once it has nothing left to ask
        // and nothing to be answered.
        let awaiting = self.awaiting;
        self.clients.retain(|&key, peer| {
            !peer.eof || peer.pending.contains(&b'\n') || awaiting == Awaiting::Answer(Some(key))
        });

        let poll_in = |fd: i32| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let (keys, client_fds): (Vec<u64>, Vec<libc::pollfd>) = self
            .clients
            .iter()
            .filter(|(_, peer)| !peer.eof)
            .map(|(&key, peer)| (key, poll_in(peer.stream.as_raw_fd())))
            .unzip();
        let mut fds = vec![
            poll_in(listener.as_raw_fd()),
            libc::pollfd {
                fd: self.guest.as_raw_fd(),
                events: self.guest_events(),
                revents: 0,
            },
        ];
        fds.extend(client_fds);
        let wait = self.poll_timeout();
        // SAFETY: valid pollfds on fds borrowed for the call.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) } < 0 {
            let e = std::io::Error::last_os_error();
            return match e.kind() {
                std::io::ErrorKind::Interrupted => Ok(()),
                _ => Err(e),
            };
        }
        // Expire the request before handling ready events, even if its answer is buffered.
        self.on_timeout()?;
        let ready =
            |fd: &libc::pollfd| fd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;

        if ready(&fds[1]) {
            match self.guest.read(buf)? {
                0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                n => self.on_agent_output(&buf[..n])?,
            }
        }
        // Drain stale input before flushing. Once the queue empties, the next line
        // can answer the current request.
        while !self.to_guest.is_empty() {
            // SAFETY: recv writes at most `buf.len()` bytes into `buf`, from a socket open for
            // the borrow of `guest`. MSG_DONTWAIT makes this one call non-blocking.
            let n = unsafe {
                libc::recv(
                    self.guest.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            match usize::try_from(n) {
                Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => self.on_agent_output(&buf[..n])?,
                Err(_) => {
                    let e = std::io::Error::last_os_error();
                    match e.kind() {
                        std::io::ErrorKind::Interrupted => {}
                        std::io::ErrorKind::WouldBlock => break,
                        _ => return Err(e),
                    }
                }
            }
        }
        self.flush()?;
        // By key: answering may have dropped a client polled here.
        for (key, fd) in keys.into_iter().zip(&fds[2..]) {
            if ready(fd) && self.clients.contains_key(&key) {
                self.on_client_readable(key, buf);
            }
        }
        if ready(&fds[0])
            && let Ok((stream, _)) = listener.accept()
            && self.clients.len() < MAX_CLIENTS
            && stream.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT)).is_ok()
        {
            self.next_key += 1;
            let peer = Peer {
                stream,
                pending: Vec::new(),
                eof: false,
            };
            self.clients.insert(self.next_key, peer);
        }
        Ok(())
    }

    fn guest_events(&self) -> libc::c_short {
        match self.to_guest.is_empty() {
            true => libc::POLLIN,
            false => libc::POLLIN | libc::POLLOUT,
        }
    }

    /// Milliseconds until the deadline, rounded up, or -1 when idle.
    fn poll_timeout(&self) -> i32 {
        match self.awaiting {
            Awaiting::Nothing => -1,
            _ => self
                .deadline
                .saturating_duration_since((self.clock)())
                .as_nanos()
                .div_ceil(1_000_000)
                .min(i32::MAX as u128) as i32,
        }
    }

    /// While the agent is free, send it the next request in turn.
    fn next_request(&mut self) -> std::io::Result<()> {
        while self.awaiting == Awaiting::Nothing
            && let Some((key, line)) = self.next_line()
        {
            match Request::parse(&line) {
                Request::Blank => {}
                Request::Invalid(desc) => {
                    let error = serde_json::json!({
                        "error": { "class": "GenericError", "desc": desc }
                    });
                    let reply = format!("{error}\n");
                    if let Some(peer) = self.clients.get(&key)
                        && (&peer.stream).write_all(reply.as_bytes()).is_err()
                    {
                        self.clients.remove(&key);
                    }
                }
                Request::Execute { json, no_reply } => {
                    // The reply deadline includes time waiting for room on the port.
                    self.deadline = (self.clock)() + self.timeout;
                    // Keep the client until the reply or the final write of a no-reply command.
                    self.awaiting = Awaiting::Answer(Some(key));
                    self.no_reply = no_reply;
                    self.to_guest.extend_from_slice(json);
                    self.to_guest.push(b'\n');
                    self.flush()?;
                }
            }
        }
        Ok(())
    }

    /// The next client in turn with a whole line, and that line.
    fn next_line(&mut self) -> Option<(u64, Vec<u8>)> {
        let has_line = |(_, peer): &(&u64, &Peer)| peer.pending.contains(&b'\n');
        let key = *self
            .clients
            .range(self.last + 1..)
            .chain(&self.clients)
            .find(has_line)?
            .0;
        let pending = &mut self.clients.get_mut(&key)?.pending;
        let end = pending.iter().position(|&b| b == b'\n')?;
        self.last = key;
        Some((key, pending.drain(..=end).collect()))
    }

    fn on_agent_output(&mut self, mut bytes: &[u8]) -> std::io::Result<()> {
        if self.discarding {
            // Consume the newline but keep 0xFF, which can start a sync reply immediately
            // after a truncated answer.
            let Some(end) = bytes.iter().position(|&b| b == b'\n' || b == 0xff) else {
                return Ok(());
            };
            self.discarding = false;
            bytes = &bytes[end + usize::from(bytes[end] == b'\n')..];
        }
        // The buffered prefix has no newline. Rescanning it on every read would be quadratic.
        let mut scanned = self.from_guest.len();
        self.from_guest.extend_from_slice(bytes);
        while let Some(at) = self.from_guest[scanned..].iter().position(|&b| b == b'\n') {
            let end = scanned + at;
            scanned = 0;
            if end > MAX_ANSWER {
                self.from_guest.drain(..=end);
                self.abandon()?;
                continue;
            }
            let line: Vec<u8> = self.from_guest.drain(..=end).collect();
            self.on_agent_line(&line);
        }
        if self.from_guest.len() > MAX_ANSWER {
            // Discard subsequent fragments without sending another sync.
            self.from_guest.clear();
            self.discarding = true;
            self.abandon()?;
        }
        Ok(())
    }

    fn on_agent_line(&mut self, line: &[u8]) {
        match self.awaiting {
            // Input received before the final write is stale.
            Awaiting::Answer(_) if !self.to_guest.is_empty() => {}
            Awaiting::Answer(owner) => {
                if let Some(key) = owner
                    && let Some(peer) = self.clients.get(&key)
                    && (&peer.stream).write_all(line).is_err()
                {
                    self.clients.remove(&key);
                }
                self.awaiting = Awaiting::Nothing;
            }
            Awaiting::Sync(id) if crate::qga::is_synced(line, id) => {
                self.awaiting = Awaiting::Nothing;
            }
            // An answer nobody waits for any more.
            Awaiting::Sync(_) | Awaiting::Nothing => {}
        }
    }

    fn on_client_readable(&mut self, key: u64, buf: &mut [u8]) {
        let Some(peer) = self.clients.get_mut(&key) else {
            return;
        };
        let open = match (&peer.stream).read(buf) {
            Ok(0) => {
                peer.eof = true;
                true
            }
            Ok(n) => {
                peer.pending.extend_from_slice(&buf[..n]);
                peer.pending.len() <= MAX_REQUEST
            }
            Err(_) => false,
        };
        if !open {
            self.clients.remove(&key);
            if self.awaiting == Awaiting::Answer(Some(key)) {
                self.awaiting = Awaiting::Answer(None);
            }
        }
    }

    fn on_timeout(&mut self) -> std::io::Result<()> {
        if self.awaiting != Awaiting::Nothing && (self.clock)() >= self.deadline {
            self.abandon()?;
        }
        Ok(())
    }

    /// Give up on what the agent was to answer: drop the client it was for, and resynchronize.
    fn abandon(&mut self) -> std::io::Result<()> {
        if let Awaiting::Answer(Some(key)) = self.awaiting {
            self.clients.remove(&key);
        }
        // Replace any unsent request or sync. The new sync's leading 0xFF tells the
        // agent to discard a partial request.
        self.to_guest.clear();
        self.no_reply = false;
        self.resync()
    }

    /// Send the agent a `guest-sync-delimited` that skips whatever it answers before.
    fn resync(&mut self) -> std::io::Result<()> {
        let id = crate::qga::sync_id();
        self.deadline = (self.clock)() + self.timeout;
        self.to_guest.extend(crate::qga::sync_request(id));
        self.awaiting = Awaiting::Sync(id);
        send_ready(self.guest, &mut self.to_guest)
    }

    /// Flush queued bytes and start a sync after the final write of a [`NO_REPLY`] command.
    fn flush(&mut self) -> std::io::Result<()> {
        let unsent = !self.to_guest.is_empty();
        send_ready(self.guest, &mut self.to_guest)?;
        if unsent
            && self.to_guest.is_empty()
            && matches!(self.awaiting, Awaiting::Answer(_))
            && !self.from_guest.is_empty()
        {
            // A line that began before the final write is stale through its newline.
            self.from_guest.clear();
            self.discarding = true;
        }
        if self.no_reply && self.to_guest.is_empty() {
            self.no_reply = false;
            self.resync()?;
        }
        Ok(())
    }
}

/// Write without blocking and retain unsent bytes for the next writable poll.
fn send_ready(guest: &UnixStream, queue: &mut Vec<u8>) -> std::io::Result<()> {
    let mut sent = 0;
    let result = loop {
        let rest = queue.get(sent..).unwrap_or_default();
        if rest.is_empty() {
            break Ok(());
        }
        // SAFETY: `rest` is valid for its length, and the fd is open for the borrow of
        // `guest`. MSG_DONTWAIT makes this one call non-blocking on a blocking socket.
        let n = unsafe {
            libc::send(
                guest.as_raw_fd(),
                rest.as_ptr().cast(),
                rest.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        match usize::try_from(n) {
            Ok(n) => sent += n,
            Err(_) => {
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    std::io::ErrorKind::Interrupted => {}
                    std::io::ErrorKind::WouldBlock => break Ok(()),
                    _ => break Err(e),
                }
            }
        }
    };
    queue.drain(..sent);
    result
}

/// Move ready bytes from `from` to `to`; false at end of stream or on error.
fn copy(mut from: &UnixStream, mut to: &UnixStream, buf: &mut [u8]) -> bool {
    match from.read(buf) {
        Ok(0) | Err(_) => false,
        Ok(n) => to.write_all(&buf[..n]).is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn clients_take_turns_on_the_port() {
        let dir = std::env::temp_dir().join(format!("vk-relay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("relay.sock");
        let (mut port, host) = UnixStream::pair().unwrap();
        serve_socket(&sock, host, "vk-relay-test").unwrap();

        for round in 0..2 {
            let mut client = vk_core::unixpath::connect(&sock).unwrap();
            let request = format!("request {round}\n");
            client.write_all(request.as_bytes()).unwrap();
            let mut got = vec![0u8; request.len()];
            port.read_exact(&mut got).unwrap();
            assert_eq!(got, request.as_bytes());

            port.write_all(b"reply\n").unwrap();
            let mut reply = [0u8; 6];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"reply\n");
            // The next round's client gets the port once this one hangs up.
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_client_that_stops_reading_is_dropped() {
        let dir = std::env::temp_dir().join(format!("vk-relay-stuck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("relay.sock");
        let (mut port, host) = UnixStream::pair().unwrap();
        serve_socket(&sock, host, "vk-relay-test").unwrap();

        // A client that asks, then never reads the flood the guest answers with.
        let mut stuck = vk_core::unixpath::connect(&sock).unwrap();
        stuck.write_all(b"first\n").unwrap();
        let mut got = [0u8; 6];
        port.read_exact(&mut got).unwrap();
        // More than both socket buffers hold: only dropping the client lets it all through.
        port.write_all(&vec![b'x'; 8 << 20]).unwrap();
        port.write_all(b"\n").unwrap();

        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        client.write_all(b"second\n").unwrap();
        let mut got = [0u8; 7];
        port.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"second\n");
        port.write_all(b"reply\n").unwrap();
        // Possibly behind the end of the flood.
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut reply = Vec::new();
        let mut byte = [0u8; 1];
        while !reply.ends_with(b"reply\n") {
            client.read_exact(&mut byte).unwrap();
            reply.push(byte[0]);
        }
        drop(stuck);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_client_takes_the_port_from_one_that_hangs() {
        let dir = std::env::temp_dir().join(format!("vk-relay-preempt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("relay.sock");
        let (mut port, host) = UnixStream::pair().unwrap();
        serve_socket(&sock, host, "vk-relay-test").unwrap();

        // A client that connects, asks, and then neither reads nor leaves.
        let mut stuck = vk_core::unixpath::connect(&sock).unwrap();
        stuck.write_all(b"first\n").unwrap();
        let mut got = [0u8; 6];
        port.read_exact(&mut got).unwrap();

        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        client.write_all(b"second\n").unwrap();
        let mut got = [0u8; 7];
        port.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"second\n");
        port.write_all(b"reply\n").unwrap();
        let mut reply = [0u8; 6];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"reply\n");
        drop(stuck);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_guest_that_stops_reading_input_does_not_hold_the_console() {
        let dir = crate::qga::testutil::TempDir::new("relay-console-full");
        let sock = dir.0.join("relay.sock");
        let (mut port, host) = small_port();
        serve_socket(&sock, host, "vk-relay-test").unwrap();
        // A bound on the relay's progress, not a wait for it.
        let bound = Some(Duration::from_secs(10));
        port.set_read_timeout(bound).unwrap();

        // Each write fits in the client socket but exceeds both the guest port's capacity
        // and one relay read.
        let input: Vec<u8> = (0..32 << 10).map(|i| (i % 251) as u8).collect();
        let mut typing = vk_core::unixpath::connect(&sock).unwrap();
        typing.set_read_timeout(bound).unwrap();
        typing.set_write_timeout(bound).unwrap();
        typing.write_all(&input).unwrap();
        // Peek to confirm the relay forwarded input without freeing space in the port.
        let port_fd = port.as_raw_fd();
        let input_arrives = move || {
            let mut byte = [0u8; 1];
            // SAFETY: peeks one byte into a local, on an open socket.
            let peeked =
                unsafe { libc::recv(port_fd, byte.as_mut_ptr().cast(), 1, libc::MSG_PEEK) };
            assert_eq!(peeked, 1, "{}", std::io::Error::last_os_error());
        };
        input_arrives();
        // Output must still reach the client while guest input is backed up.
        port.write_all(b"output\n").unwrap();
        let mut output = [0u8; 7];
        typing.read_exact(&mut output).unwrap();
        assert_eq!(&output, b"output\n");

        let mut got = vec![0u8; input.len()];
        port.read_exact(&mut got).unwrap();
        assert!(got == input, "the guest read other than what was typed");

        // Fill the port again before the second client connects.
        typing.write_all(&input).unwrap();
        input_arrives();
        let mut byte = [0u8; 1];
        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        client.set_read_timeout(bound).unwrap();
        // Wait for the first client to disconnect. Earlier output could still go to it.
        match typing.read(&mut byte) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("the relay kept the first client: {other:?}"),
        }
        port.write_all(b"output\n").unwrap();
        client.read_exact(&mut output).unwrap();
        assert_eq!(&output, b"output\n");
    }

    /// A frozen clock and its offset in milliseconds.
    fn frozen() -> (Box<dyn Fn() -> Instant + Send>, Arc<AtomicU64>) {
        let moved = Arc::new(AtomicU64::new(0));
        let start = Instant::now();
        let clock = {
            let moved = moved.clone();
            move || start + Duration::from_millis(moved.load(Ordering::SeqCst))
        };
        (Box::new(clock), moved)
    }

    /// Starts a relay on a socket in `dir` and returns the socket path, agent endpoint, and
    /// [`frozen`] clock offset. Only advancing the clock can expire a reply deadline.
    fn shared(dir: &Path) -> (std::path::PathBuf, UnixStream, Arc<AtomicU64>) {
        let sock = dir.join("qga.sock");
        let listener = vk_core::unixpath::bind(&sock).unwrap();
        let (port, host) = UnixStream::pair().unwrap();
        let (clock, moved) = frozen();
        std::thread::spawn(move || Relay::new(&host, REPLY_TIMEOUT, clock).run(&listener));
        (sock, port, moved)
    }

    /// The request line running `command`.
    fn request(command: &str) -> Vec<u8> {
        format!("{{\"execute\":\"{command}\"}}\n").into_bytes()
    }

    /// The next line from `from`, newline included.
    fn line(mut from: &UnixStream) -> Vec<u8> {
        from.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\n") {
            from.read_exact(&mut byte).unwrap();
            line.push(byte[0]);
        }
        line
    }

    /// The `guest-sync-delimited` the relay sent the agent, read from `port`.
    fn relay_sync(port: &UnixStream) -> serde_json::Value {
        let line = line(port);
        assert_eq!(line[0], 0xff);
        let sync: serde_json::Value = serde_json::from_slice(&line[1..]).unwrap();
        assert_eq!(sync["execute"], "guest-sync-delimited");
        sync
    }

    #[test]
    fn the_answer_to_a_client_that_left_goes_to_no_one() {
        let dir = crate::qga::testutil::TempDir::new("relay-left");
        let (sock, mut port, _) = shared(&dir.0);

        let mut left = vk_core::unixpath::connect(&sock).unwrap();
        left.write_all(&request("a")).unwrap();
        assert_eq!(line(&port), request("a"));
        drop(left);
        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        client.write_all(&request("b")).unwrap();
        // Its request waits for the answer to the first.
        port.write_all(b"answer a\n").unwrap();
        assert_eq!(line(&port), request("b"));
        port.write_all(b"answer b\n").unwrap();
        assert_eq!(line(&client), b"answer b\n");
    }

    #[test]
    fn an_unanswered_request_costs_its_client_and_the_relay_resyncs() {
        let dir = crate::qga::testutil::TempDir::new("relay-unanswered");
        let (sock, mut port, clock) = shared(&dir.0);

        let mut stuck = vk_core::unixpath::connect(&sock).unwrap();
        stuck.write_all(&request("a")).unwrap();
        assert_eq!(line(&port), request("a"));
        // Expire `a` before the next client wakes the relay.
        clock.fetch_add(REPLY_TIMEOUT.as_millis() as u64, Ordering::SeqCst);
        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        client.write_all(&request("b")).unwrap();

        let sync = relay_sync(&port);
        let mut gone = [0u8; 1];
        assert_eq!(stuck.read(&mut gone).unwrap(), 0);
        // The late answer, the error for the sync's 0xFF, then the sync's answer.
        port.write_all(b"answer a\n").unwrap();
        port.write_all(crate::qga::testutil::STRAY_FF).unwrap();
        port.write_all(&crate::qga::testutil::synced(&sync))
            .unwrap();
        assert_eq!(line(&port), request("b"));
        port.write_all(b"answer b\n").unwrap();
        assert_eq!(line(&client), b"answer b\n");
    }

    #[test]
    fn a_line_that_is_not_one_json_object_is_answered_by_the_relay() {
        let dir = crate::qga::testutil::TempDir::new("relay-invalid");
        let (sock, mut port, _) = shared(&dir.0);

        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        // Blank lines get no answer, as from the agent.
        client
            .write_all(b"hello\n\n{\"execute\":\"a\"}{\"execute\":\"b\"}\n \xff\n[1]\n")
            .unwrap();
        for _ in 0..4 {
            let error: serde_json::Value = serde_json::from_slice(&line(&client)).unwrap();
            assert_eq!(error["error"]["class"], "GenericError");
        }
        // The agent saw none of it, and gets a client's sync without its 0xFF.
        let sync = crate::qga::sync_request(7);
        client.write_all(&sync).unwrap();
        assert_eq!(line(&port), sync[1..]);
        port.write_all(b"\xff{\"return\": 7}\n").unwrap();
        assert_eq!(line(&client), b"\xff{\"return\": 7}\n");
    }

    #[test]
    fn pipelined_requests_are_answered_in_turn() {
        let dir = crate::qga::testutil::TempDir::new("relay-pipelined");
        let (sock, mut port, _) = shared(&dir.0);

        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        client
            .write_all(&[request("a"), request("b")].concat())
            .unwrap();
        assert_eq!(line(&port), request("a"));
        port.write_all(b"answer a\n").unwrap();
        assert_eq!(line(&port), request("b"));
        port.write_all(b"answer b\n").unwrap();
        assert_eq!(line(&client), b"answer a\n");
        assert_eq!(line(&client), b"answer b\n");
    }

    #[test]
    fn a_client_that_shut_down_its_sending_side_is_answered() {
        let dir = crate::qga::testutil::TempDir::new("relay-half-closed");
        let (sock, mut port, _) = shared(&dir.0);

        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        client
            .write_all(&[request("a"), request("b")].concat())
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        for name in ["a", "b"] {
            assert_eq!(line(&port), request(name));
            port.write_all(format!("answer {name}\n").as_bytes())
                .unwrap();
            assert_eq!(line(&client), format!("answer {name}\n").as_bytes());
        }
        // Then the relay lets it go.
        let mut end = [0u8; 1];
        assert_eq!(client.read(&mut end).unwrap(), 0);
    }

    #[test]
    fn a_command_with_no_reply_frees_the_agent_at_once() {
        let dir = crate::qga::testutil::TempDir::new("relay-no-reply");
        let (sock, mut port, _) = shared(&dir.0);

        let mut stopping = vk_core::unixpath::connect(&sock).unwrap();
        stopping.write_all(&request("guest-shutdown")).unwrap();
        assert_eq!(line(&port), request("guest-shutdown"));
        let sync = relay_sync(&port);
        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        client.write_all(&request("b")).unwrap();
        port.write_all(crate::qga::testutil::STRAY_FF).unwrap();
        port.write_all(&crate::qga::testutil::synced(&sync))
            .unwrap();
        assert_eq!(line(&port), request("b"));
        port.write_all(b"answer b\n").unwrap();
        assert_eq!(line(&client), b"answer b\n");
    }

    #[test]
    fn a_client_dropped_as_it_is_answered_does_not_stall_the_others() {
        let dir = crate::qga::testutil::TempDir::new("relay-dropped");
        let (sock, mut port, _) = shared(&dir.0);

        let mut stuck = vk_core::unixpath::connect(&sock).unwrap();
        let mut leaving = vk_core::unixpath::connect(&sock).unwrap();
        let _idle = vk_core::unixpath::connect(&sock).unwrap();
        let mut client = vk_core::unixpath::connect(&sock).unwrap();
        // The relay answers an invalid line itself: once it has, it polls `leaving`.
        leaving.write_all(b"hello\n").unwrap();
        let error: serde_json::Value = serde_json::from_slice(&line(&leaving)).unwrap();
        assert_eq!(error["error"]["class"], "GenericError");
        stuck.write_all(&request("a")).unwrap();
        assert_eq!(line(&port), request("a"));
        // Written before the flood: a poll finding the flood readable finds `b` readable too, so
        // the relay holds `b` by the end of the step that reads the flood's end, and sends it to
        // the agent before it reads anything after the flood.
        leaving.write_all(&request("b")).unwrap();
        // An answer `stuck` does not read holds the relay until `stuck` leaves, or for at most
        // CLIENT_WRITE_TIMEOUT. A byte reaching `stuck` means the relay has read the whole flood,
        // since it forwards whole lines, and is blocked writing it.
        port.write_all(&[vec![b'x'; 4 << 20], b"\n".to_vec()].concat())
            .unwrap();
        let mut byte = [0u8; 1];
        // A bound on the relay's progress, not a wait for it.
        stuck
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stuck.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"x");
        // Meanwhile the answer to `leaving` comes early and `leaving` leaves; `stuck` leaving
        // then frees the relay, which finds both at once and drops `leaving` as it answers it.
        // Should CLIENT_WRITE_TIMEOUT free it first, it finds them in turn: still in order,
        // since `b` went to the agent ahead of its answer.
        port.write_all(b"answer b\n").unwrap();
        drop(leaving);
        drop(stuck);
        assert_eq!(line(&port), request("b"));

        client.write_all(&request("c")).unwrap();
        assert_eq!(line(&port), request("c"));
        port.write_all(b"answer c\n").unwrap();
        assert_eq!(line(&client), b"answer c\n");
    }

    #[test]
    fn an_answer_too_long_is_dropped_however_the_reads_split_it() {
        const M: usize = MAX_ANSWER;
        // Vary the first read so overflow occurs before or with the newline. Even a reply
        // over twice the limit should trigger only one sync.
        for (len, first) in [
            (M + 1, M),
            (M + 1, M + 1),
            (2 * M + 2, M + 1),
            (2 * M + 2, M + 2),
        ] {
            let (port, host) = UnixStream::pair().unwrap();
            let mut relay = Relay::new(&host, REPLY_TIMEOUT, Box::new(Instant::now));
            relay.awaiting = Awaiting::Answer(None);
            relay.on_agent_output(&vec![b'x'; first]).unwrap();
            let rest = [vec![b'x'; len - first], b"\n".to_vec()].concat();
            let sync = if first > M {
                // The first read triggered the sync. Its reply arrives with the discarded tail.
                let sync = relay_sync(&port);
                let answer = [
                    crate::qga::testutil::STRAY_FF,
                    &crate::qga::testutil::synced(&sync),
                ];
                relay
                    .on_agent_output(&[&rest[..], &answer.concat()].concat())
                    .unwrap();
                sync
            } else {
                relay.on_agent_output(&rest).unwrap();
                let sync = relay_sync(&port);
                relay
                    .on_agent_output(crate::qga::testutil::STRAY_FF)
                    .unwrap();
                relay
                    .on_agent_output(&crate::qga::testutil::synced(&sync))
                    .unwrap();
                sync
            };
            assert!(
                relay.awaiting == Awaiting::Nothing,
                "{len} bytes, {first} first: the answer to sync {sync} did not free the relay"
            );
            assert!(relay.from_guest.is_empty(), "{len} bytes, {first} first");
            // A second sync would leave another request on the port.
            port.set_nonblocking(true).unwrap();
            let e = (&port).read(&mut [0u8; 1]).unwrap_err();
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::WouldBlock,
                "{len} bytes, {first} first"
            );
        }
    }

    #[test]
    fn a_sync_answer_right_after_an_answer_too_long_frees_the_relay() {
        let (port, host) = UnixStream::pair().unwrap();
        let mut relay = Relay::new(&host, REPLY_TIMEOUT, Box::new(Instant::now));
        relay.awaiting = Awaiting::Answer(None);
        relay.on_agent_output(&vec![b'x'; MAX_ANSWER + 1]).unwrap();
        let sync = relay_sync(&port);
        // No newline separates the oversized answer from the sync reply.
        relay
            .on_agent_output(&[&b"xx"[..], &crate::qga::testutil::synced(&sync)].concat())
            .unwrap();
        assert!(relay.awaiting == Awaiting::Nothing);
        assert!(relay.from_guest.is_empty());
    }

    /// Returns a relay awaiting the answer to `a`, its client endpoint, and its clock offset.
    fn one_request<'a>(
        host: &'a UnixStream,
        port: &UnixStream,
    ) -> (Relay<'a>, UnixStream, Arc<AtomicU64>) {
        let (stream, client) = UnixStream::pair().unwrap();
        let (clock, moved) = frozen();
        let mut relay = Relay::new(host, REPLY_TIMEOUT, clock);
        assert_eq!(relay.poll_timeout(), -1);
        let peer = Peer {
            stream,
            pending: request("a"),
            eof: false,
        };
        relay.clients.insert(1, peer);
        relay.next_request().unwrap();
        assert_eq!(line(port), request("a"));
        (relay, client, moved)
    }

    #[test]
    fn an_outstanding_request_bounds_the_poll_of_an_idle_relay() {
        let dir = crate::qga::testutil::TempDir::new("relay-idle");
        let listener = vk_core::unixpath::bind(&dir.0.join("qga.sock")).unwrap();
        let (port, host) = UnixStream::pair().unwrap();
        let (mut relay, _client, moved) = one_request(&host, &port);

        let timeout = REPLY_TIMEOUT.as_millis() as u64;
        assert_eq!(relay.poll_timeout() as u64, timeout);
        moved.store(timeout - 1, Ordering::SeqCst);
        assert_eq!(relay.poll_timeout(), 1);
        moved.store(timeout, Ordering::SeqCst);
        assert_eq!(relay.poll_timeout(), 0);
        // With nothing else to wake it, the relay gives up on `a` in one step.
        relay.step(&listener, &mut [0u8; 1024]).unwrap();
        relay_sync(&port);
        // A child forked by a parallel test can keep the relay's socket open and delay EOF.
        assert!(relay.clients.is_empty());
    }

    /// Limit the relay's send buffer so a long request requires multiple writes.
    fn small_port() -> (UnixStream, UnixStream) {
        let (port, host) = UnixStream::pair().unwrap();
        let small: libc::c_int = 4096;
        // SAFETY: the option value is a c_int that outlives the call, on an open socket.
        let rc = unsafe {
            libc::setsockopt(
                host.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                std::ptr::from_ref(&small).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0);
        (port, host)
    }

    /// The request line running `command` with 200 KiB of arguments.
    fn long_request(command: &str) -> Vec<u8> {
        let arguments = "x".repeat(200 << 10);
        format!("{{\"execute\":\"{command}\",\"arguments\":\"{arguments}\"}}\n").into_bytes()
    }

    /// Partially send `request` through [`small_port`] to a guest that never reads.
    /// Return the relay, client endpoint and clock offset.
    fn stalled<'a>(
        host: &'a UnixStream,
        request: &[u8],
    ) -> (Relay<'a>, UnixStream, Arc<AtomicU64>) {
        // A relay that blocks on the port fails here instead of hanging the test.
        host.set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let (stream, client) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let (clock, moved) = frozen();
        let mut relay = Relay::new(host, REPLY_TIMEOUT, clock);
        let peer = Peer {
            stream,
            pending: request.to_vec(),
            eof: false,
        };
        relay.clients.insert(1, peer);
        relay.next_request().unwrap();
        assert!(relay.awaiting == Awaiting::Answer(Some(1)));
        let unsent = relay.to_guest.len();
        assert!(0 < unsent && unsent < request.len(), "{unsent}");
        assert_eq!(relay.to_guest, request[request.len() - unsent..]);
        assert_eq!(relay.guest_events(), libc::POLLIN | libc::POLLOUT);
        assert_eq!(relay.poll_timeout() as u128, REPLY_TIMEOUT.as_millis());
        (relay, client, moved)
    }

    fn only_a_sync_is_queued(relay: &Relay) {
        let Awaiting::Sync(id) = relay.awaiting else {
            panic!("the relay awaits no sync");
        };
        assert_eq!(relay.to_guest, crate::qga::sync_request(id));
    }

    /// Appends to `got` what the guest can read from `port` now.
    fn read_ready(mut port: &UnixStream, got: &mut Vec<u8>) {
        port.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 4096];
        loop {
            match port.read(&mut buf) {
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
                    break;
                }
            }
        }
    }

    #[test]
    fn a_guest_that_stops_reading_costs_the_request_and_not_the_relay() {
        let dir = crate::qga::testutil::TempDir::new("relay-port-full");
        let listener = vk_core::unixpath::bind(&dir.0.join("qga.sock")).unwrap();
        let (port, host) = small_port();
        let request = long_request("a");
        let (mut relay, mut client, moved) = stalled(&host, &request);
        let unsent = relay.to_guest.len();

        // A line read before the port took the request is not its answer.
        relay.on_agent_output(b"stale\n").unwrap();
        assert!(relay.awaiting == Awaiting::Answer(Some(1)));
        let e = client.read(&mut [0u8; 1]).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);

        // Timeout disconnects the client and replaces the unsent bytes with a sync.
        let timeout = REPLY_TIMEOUT.as_millis() as u64;
        moved.store(timeout, Ordering::SeqCst);
        relay.step(&listener, &mut [0u8; 1024]).unwrap();
        // Check the client table directly. A child forked by a parallel test can delay socket EOF.
        assert!(relay.clients.is_empty());
        only_a_sync_is_queued(&relay);
        // A second timeout replaces the pending sync.
        moved.store(2 * timeout, Ordering::SeqCst);
        relay.step(&listener, &mut [0u8; 1024]).unwrap();
        only_a_sync_is_queued(&relay);
        let sync = relay.to_guest.clone();

        // The guest sees the request prefix followed by the sync that discards it.
        let mut got = Vec::new();
        read_ready(&port, &mut got);
        assert_eq!(got, request[..request.len() - unsent]);
        relay.step(&listener, &mut [0u8; 1024]).unwrap();
        assert_eq!(relay.guest_events(), libc::POLLIN);
        got.clear();
        read_ready(&port, &mut got);
        assert_eq!(got, sync);
        relay
            .on_agent_output(crate::qga::testutil::STRAY_FF)
            .unwrap();
        let sync = serde_json::from_slice(&sync[1..]).unwrap();
        relay
            .on_agent_output(&crate::qga::testutil::synced(&sync))
            .unwrap();
        assert!(relay.awaiting == Awaiting::Nothing);
    }

    #[test]
    fn a_line_sent_before_the_port_took_a_request_is_not_its_answer() {
        let dir = crate::qga::testutil::TempDir::new("relay-port-full-stale");
        let listener = vk_core::unixpath::bind(&dir.0.join("qga.sock")).unwrap();
        let (mut port, host) = small_port();
        let request = long_request("a");
        let (mut relay, client, _) = stalled(&host, &request);

        // Queue a stale line and a partial line before every write, including the final
        // write. The read buffer fits exactly one line, forcing a second read.
        let mut got = Vec::new();
        while !relay.to_guest.is_empty() {
            port.write_all(b"stale\nsta").unwrap();
            read_ready(&port, &mut got);
            relay.step(&listener, &mut [0u8; 6]).unwrap();
        }
        read_ready(&port, &mut got);
        assert_eq!(got, request);
        assert!(relay.awaiting == Awaiting::Answer(Some(1)));

        // Finish the stale line before sending the answer.
        port.write_all(b"le\nanswer a\n").unwrap();
        while relay.awaiting != Awaiting::Nothing {
            relay.step(&listener, &mut [0u8; 6]).unwrap();
        }
        client.set_nonblocking(false).unwrap();
        assert_eq!(line(&client), b"answer a\n");
    }

    #[test]
    fn a_command_with_no_reply_is_its_clients_until_the_port_takes_it() {
        let dir = crate::qga::testutil::TempDir::new("relay-port-full-no-reply");
        let listener = vk_core::unixpath::bind(&dir.0.join("qga.sock")).unwrap();
        let request = long_request("guest-shutdown");

        // A stalled no-reply command still times out and disconnects its client.
        let (_port, host) = small_port();
        let (mut relay, _client, moved) = stalled(&host, &request);
        moved.store(REPLY_TIMEOUT.as_millis() as u64, Ordering::SeqCst);
        relay.step(&listener, &mut [0u8; 1024]).unwrap();
        assert!(relay.clients.is_empty());
        only_a_sync_is_queued(&relay);

        // If the write completes in time, the sync follows the command and the client stays.
        let (port, host) = small_port();
        let (mut relay, _client, _) = stalled(&host, &request);
        let mut got = Vec::new();
        while !relay.to_guest.is_empty() {
            read_ready(&port, &mut got);
            relay.step(&listener, &mut [0u8; 1024]).unwrap();
        }
        read_ready(&port, &mut got);
        let Awaiting::Sync(id) = relay.awaiting else {
            panic!("the relay awaits no sync");
        };
        assert_eq!(got, [request, crate::qga::sync_request(id)].concat());
        assert!(relay.clients.contains_key(&1));
    }

    #[test]
    fn an_answer_read_once_its_time_is_up_is_late() {
        let dir = crate::qga::testutil::TempDir::new("relay-expired");
        let listener = vk_core::unixpath::bind(&dir.0.join("qga.sock")).unwrap();
        let (mut port, host) = UnixStream::pair().unwrap();
        let (mut relay, mut client, moved) = one_request(&host, &port);

        // Queue the answer before advancing the clock to the deadline.
        port.write_all(b"answer a\n").unwrap();
        moved.store(REPLY_TIMEOUT.as_millis() as u64, Ordering::SeqCst);
        relay.step(&listener, &mut [0u8; 1024]).unwrap();
        relay_sync(&port);
        assert!(relay.clients.is_empty());
        // A forked child can delay EOF. Either way, no reply bytes should reach the client.
        client.set_nonblocking(true).unwrap();
        match client.read(&mut [0u8; 1]) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            read => panic!("the late answer went to the client: {read:?}"),
        }
    }
}
