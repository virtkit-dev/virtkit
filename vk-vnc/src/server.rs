//! The capture thread waits for a client, then updates the shared frame at intervals of
//! at least [`FRAME_INTERVAL`]. Each client has a reader thread for incoming messages
//! and a writer thread that encodes and sends pending tiles on request or continuously.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use crate::capture::{Capture, Change, Screen};
use crate::client::{self, Client, Fence, Job};
use crate::encode::Encoder;
use crate::frame::{Frame, Rect};
use crate::input::{Held, Input, Inputs};
use crate::keymap;
use crate::pixel::PixelFormat;

/// Minimum interval between capture starts, for roughly 30 frames per second.
const FRAME_INTERVAL: Duration = Duration::from_millis(33);
/// Maximum number of simultaneous connections, including handshakes. Each connection starts a
/// second thread, the writer, after the handshake.
const MAX_CLIENTS: usize = 16;
/// Disconnect a client that does not complete the handshake in this time.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Disconnect the client if a socket write makes no progress for this long.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a listener waits after a failure that can recur, such as too many open files.
const ACCEPT_RETRY: Duration = Duration::from_secs(1);
/// Maximum clipboard size in bytes. The server reads and discards clipboard text.
const MAX_CUT_TEXT: u32 = 16 << 20;
/// Write an update to the socket each time this many encoded bytes are ready.
const BATCH: usize = 256 << 10;

/// An RFB server. Dropping `Server` does not stop the capture or listener threads.
pub struct Server {
    shared: Arc<Shared>,
}

struct Shared {
    screen: Arc<dyn Screen>,
    inputs: Inputs,
    name: String,
    /// Lock order: `capture`, then `clients`, then `frame` or a client's state.
    capture: Mutex<Capture>,
    frame: RwLock<Frame>,
    clients: Mutex<Vec<Arc<Client>>>,
    /// Wakes the capture thread when a client arrives.
    arrived: Condvar,
    /// The number of connections, at most [`MAX_CLIENTS`].
    connections: Mutex<usize>,
    log: Mutex<LogLimit>,
    /// [`HANDSHAKE_TIMEOUT`] and [`WRITE_TIMEOUT`], except in tests.
    handshake_timeout: Duration,
    write_timeout: Duration,
    /// Runs while a client registers, after the server read the frame's dimensions.
    #[cfg(test)]
    registering: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Server {
    /// Start a server named `name` with `screen` as its display and `input` for client events.
    /// The capture thread waits for the first client before reading the screen.
    pub fn start(screen: Arc<dyn Screen>, input: Arc<dyn Input>, name: &str) -> io::Result<Server> {
        let shared = Arc::new(Shared::new(screen, input, name));
        let capture = shared.clone();
        std::thread::Builder::new()
            .name("vnc-capture".into())
            .spawn(move || {
                loop {
                    capture.wait_for_client();
                    capture.refresh();
                }
            })?;
        Ok(Server { shared })
    }

    /// Start a listener thread that accepts Unix socket connections. Each connected client has
    /// a reader thread and a writer thread.
    pub fn listen(&self, listener: UnixListener) -> io::Result<()> {
        self.accept("vnc-listen", move || {
            listener.accept().map(|(stream, _)| stream)
        })
    }

    /// Accept TCP connections. Anyone who can reach the listening address can control the VM
    /// without authentication.
    pub fn listen_tcp(&self, listener: TcpListener) -> io::Result<()> {
        self.accept("vnc-listen-tcp", move || {
            let (stream, _) = listener.accept()?;
            // If this fails, the connection still works, with more latency.
            let _ = stream.set_nodelay(true);
            // The connection handler uses only read, write, shutdown and timeout operations.
            // These operations work on both TCP and Unix stream sockets.
            Ok(UnixStream::from(OwnedFd::from(stream)))
        })
    }

    fn accept(
        &self,
        thread: &str,
        accept: impl FnMut() -> io::Result<UnixStream> + Send + 'static,
    ) -> io::Result<()> {
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name(thread.into())
            .spawn(move || accept_clients(&shared, accept, std::thread::sleep))?;
        Ok(())
    }

    /// Serve the client at the other end of `stream`.
    pub fn connect(&self, stream: UnixStream) {
        connect(&self.shared, stream);
    }
}

/// Serve the connections that `accept` returns, until the listener fails permanently.
fn accept_clients(
    shared: &Arc<Shared>,
    mut accept: impl FnMut() -> io::Result<UnixStream>,
    mut sleep: impl FnMut(Duration),
) {
    loop {
        match accept() {
            Ok(stream) => connect(shared, stream),
            // The client left before the server accepted its connection.
            Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => {}
            // The socket is not listening, so every later attempt fails too.
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                print(&format!("stopped accepting VNC connections: {e}"));
                return;
            }
            Err(e) => {
                shared.log(&format!("could not accept a VNC connection: {e}"));
                sleep(ACCEPT_RETRY);
            }
        }
    }
}

/// Print a diagnostic to the VMM's log.
fn print(message: &str) {
    // Nothing can report a failure to write the log, and the display must keep working.
    let _ = writeln!(io::stderr(), "virtkit: vnc: {message}");
}

/// Limit the rate of client diagnostics to slow the growth of the VMM's log on disk.
#[derive(Default)]
struct LogLimit {
    period_start: Option<Instant>,
    lines: u32,
}

impl LogLimit {
    const PERIOD: Duration = Duration::from_secs(60);
    const LINES: u32 = 20;

    /// Count a line at `now`. Return false if the line must not be printed.
    fn allow(&mut self, now: Instant) -> bool {
        if self
            .period_start
            .is_none_or(|start| now.saturating_duration_since(start) >= Self::PERIOD)
        {
            self.period_start = Some(now);
            self.lines = 0;
        }
        self.lines = self.lines.saturating_add(1);
        self.lines <= Self::LINES
    }
}

/// One of the [`MAX_CLIENTS`] connections. Dropping it lets another client connect.
struct Slot(Arc<Shared>);

impl Slot {
    fn reserve(shared: &Arc<Shared>) -> Option<Slot> {
        let mut connections = lock(&shared.connections);
        if *connections >= MAX_CLIENTS {
            return None;
        }
        *connections = connections.saturating_add(1);
        Some(Slot(shared.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut connections = lock(&self.0.connections);
        *connections = connections.saturating_sub(1);
    }
}

fn connect(shared: &Arc<Shared>, stream: UnixStream) {
    let Some(slot) = Slot::reserve(shared) else {
        shared.log(&format!(
            "refused a new VNC connection because {MAX_CLIENTS} clients are connected. \
             Disconnect another client and try again."
        ));
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("vnc-client".into())
        .spawn(move || {
            let shared = &slot.0;
            if let Err(e) = serve(shared, stream)
                && !is_disconnection(&e)
            {
                shared.log(&format!("VNC connection failed: {e}"));
            }
        });
    if let Err(e) = spawned {
        shared.log(&format!("could not start a thread for the VNC client: {e}"));
    }
}

/// Whether `e` only means that the client closed the connection.
fn is_disconnection(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

impl Shared {
    fn new(screen: Arc<dyn Screen>, input: Arc<dyn Input>, name: &str) -> Shared {
        Shared {
            screen,
            inputs: Inputs::new(input),
            name: name.to_string(),
            capture: Mutex::default(),
            frame: RwLock::new(Frame::new(640, 480)),
            clients: Mutex::default(),
            arrived: Condvar::new(),
            connections: Mutex::new(0),
            log: Mutex::default(),
            handshake_timeout: HANDSHAKE_TIMEOUT,
            write_timeout: WRITE_TIMEOUT,
            #[cfg(test)]
            registering: Mutex::default(),
        }
    }

    fn log(&self, message: &str) {
        if lock(&self.log).allow(Instant::now()) {
            print(message);
        }
    }

    fn wait_for_client(&self) {
        let mut clients = lock(&self.clients);
        while clients.is_empty() {
            clients = self
                .arrived
                .wait(clients)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Wait for a capture that starts at or after this call to finish. The capture keeps the
    /// previous frame if the display is off or its mode is invalid. Even when several
    /// threads call `refresh`, captures start at least [`FRAME_INTERVAL`] apart.
    fn refresh(&self) {
        let called = Instant::now();
        loop {
            let mut capture = lock(&self.capture);
            let now = Instant::now();
            let wait = match capture.started {
                Some(started) if started >= called => return,
                Some(started) => {
                    FRAME_INTERVAL.saturating_sub(now.saturating_duration_since(started))
                }
                None => Duration::ZERO,
            };
            if wait.is_zero() {
                capture.started = Some(now);
                self.capture(&mut capture);
                return;
            }
            drop(capture);
            std::thread::sleep(wait);
        }
    }

    /// Update the frame and tell the clients what changed.
    fn capture(&self, capture: &mut Capture) {
        let Some(change) = capture.capture(&*self.screen, &self.frame) else {
            return;
        };
        let clients = lock(&self.clients);
        let screen = self.dimensions();
        for client in clients.iter() {
            match &change {
                Change::All => client.changed(screen, None),
                Change::Tiles(tiles) => client.changed(screen, Some(tiles)),
            }
        }
    }

    /// The dimensions of the frame.
    fn dimensions(&self) -> (u32, u32) {
        let frame = self.frame.read().unwrap_or_else(PoisonError::into_inner);
        (frame.width, frame.height)
    }

    /// Add a client whose desktop has the dimensions of the frame.
    fn register(&self) -> Arc<Client> {
        // Hold the client list lock from the dimension check through registration.
        // A capture that changes the frame in between needs this lock to notify clients,
        // so the new client receives the change too.
        let mut clients = lock(&self.clients);
        let (width, height) = self.dimensions();
        #[cfg(test)]
        if let Some(hook) = lock(&self.registering).take() {
            hook();
        }
        let client = Arc::new(Client::new(width, height));
        clients.push(client.clone());
        self.arrived.notify_all();
        client
    }

    fn unregister(&self, client: &Arc<Client>) {
        lock(&self.clients).retain(|other| !Arc::ptr_eq(other, client));
    }
}

fn read_exact<const N: usize>(stream: &mut impl Read) -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

/// Whether `e` indicates that a socket operation timed out.
fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Write all of `data`. Fail if no byte can be sent for the stream's write timeout.
fn write_all(stream: &mut impl Write, data: &[u8]) -> io::Result<()> {
    stream.write_all(data).map_err(|e| {
        if is_timeout(&e) {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "The server timed out while sending data to the VNC client.",
            )
        } else {
            e
        }
    })
}

/// Reads the client's part of the handshake, which must arrive before a deadline.
struct HandshakeReader<'a> {
    stream: &'a UnixStream,
    started: Instant,
    timeout: Duration,
    now: &'a dyn Fn() -> Instant,
}

impl HandshakeReader<'_> {
    fn read<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let late = || {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "The client did not complete the RFB handshake within {} seconds.",
                    self.timeout.as_secs()
                ),
            )
        };
        let left = || {
            let elapsed = (self.now)().saturating_duration_since(self.started);
            let left = self.timeout.saturating_sub(elapsed);
            if left.is_zero() {
                Err(late())
            } else {
                Ok(left)
            }
        };
        let mut buf = [0u8; N];
        // Check the same deadline before each byte and after the last one so a slow client
        // cannot extend the handshake.
        for byte in &mut buf {
            self.stream.set_read_timeout(Some(left()?))?;
            self.stream
                .read_exact(std::slice::from_mut(byte))
                .map_err(|e| if is_timeout(&e) { late() } else { e })?;
        }
        left()?;
        Ok(buf)
    }
}

/// Agree on a protocol version and security type, up to and including the ClientInit message.
fn handshake(stream: &UnixStream, timeout: Duration, now: &dyn Fn() -> Instant) -> io::Result<()> {
    let mut reader = HandshakeReader {
        stream,
        started: now(),
        timeout,
        now,
    };
    let mut writer = stream;
    write_all(&mut writer, b"RFB 003.008\n")?;
    let version: [u8; 12] = reader.read()?;
    let minor = match &version {
        [
            b'R',
            b'F',
            b'B',
            b' ',
            b'0',
            b'0',
            b'3',
            b'.',
            minor @ ..,
            b'\n',
        ] if minor.iter().all(u8::is_ascii_digit) => minor,
        _ => return Err(invalid("Invalid RFB version. Use RFB 3.3, 3.7 or 3.8.")),
    };
    // Use the 3.3 handshake for all RFB 3.x versions except 3.7 and 3.8 (RFC 6143, 7.1.1).
    let (v7, v8) = (minor == b"007", minor == b"008");
    if !v7 && !v8 {
        write_all(&mut writer, &1u32.to_be_bytes())?;
    } else {
        // The server offers no authentication. Anyone who can connect can control the VM.
        write_all(&mut writer, &[1, 1])?;
        let [chosen] = reader.read()?;
        if chosen != 1 {
            return Err(invalid(&format!(
                "The server does not support security type {chosen}. Select type 1 (None)."
            )));
        }
        if v8 {
            write_all(&mut writer, &0u32.to_be_bytes())?;
        }
    }
    // Ignore the ClientInit shared flag. All clients share the display.
    let [_shared] = reader.read()?;
    Ok(())
}

fn server_init((width, height): (u32, u32), name: &str) -> Vec<u8> {
    let mut init = Vec::new();
    init.extend_from_slice(&(width as u16).to_be_bytes());
    init.extend_from_slice(&(height as u16).to_be_bytes());
    init.extend_from_slice(&PixelFormat::SERVER.encode());
    init.extend_from_slice(&(name.len() as u32).to_be_bytes());
    init.extend_from_slice(name.as_bytes());
    init
}

/// Complete the RFB handshake, then process messages until the client disconnects.
fn serve(shared: &Arc<Shared>, stream: UnixStream) -> io::Result<()> {
    stream.set_write_timeout(Some(shared.write_timeout))?;
    handshake(&stream, shared.handshake_timeout, &Instant::now)?;
    stream.set_read_timeout(None)?;
    // The frame may be stale because capture pauses while no clients are connected.
    shared.refresh();
    let client = shared.register();
    let result = serve_client(shared, &client, stream);
    shared.unregister(&client);
    result
}

fn serve_client(
    shared: &Arc<Shared>,
    client: &Arc<Client>,
    mut stream: UnixStream,
) -> io::Result<()> {
    write_all(&mut stream, &server_init(client.desktop(), &shared.name))?;
    let writer = {
        let shared = shared.clone();
        let client = client.clone();
        let stream = stream.try_clone()?;
        std::thread::Builder::new()
            .name("vnc-writer".into())
            .spawn(move || write_updates(&shared, &client, stream))?
    };
    let mut held = Held::default();
    let result = read_messages(shared, client, &mut stream, &mut held);
    shared.inputs.release(&mut held);
    // The writer may be blocked on a client that stopped reading.
    close(client, &stream);
    match writer.join() {
        // The writer's error is the cause: the reader fails once the writer has closed the
        // connection.
        Ok(Err(e)) => Err(e),
        Ok(Ok(())) => result,
        Err(_) => Err(io::Error::other("The VNC writer thread panicked.")),
    }
}

/// End the connection. Return false if it was closed before.
fn close(client: &Client, stream: &UnixStream) -> bool {
    let first = client.close();
    // This fails if the client already disconnected, which has the same effect.
    let _ = stream.shutdown(Shutdown::Both);
    first
}

fn read_messages(
    shared: &Shared,
    client: &Client,
    stream: &mut UnixStream,
    held: &mut Held,
) -> io::Result<()> {
    // A fence whose answer must take effect together with the next message.
    let mut pending: Option<Fence> = None;
    loop {
        let [kind] = read_exact(stream)?;
        let Some(fence) = pending.take() else {
            pending = read_message(shared, client, stream, held, kind)?;
            continue;
        };
        // Updates before the fence reply must reflect the old state. Hold later updates
        // until the next message takes effect. If that message is another fence, leave
        // updates enabled because a fence changes no display state and may wait for updates.
        client.update(|state| state.hold_updates(kind != client::FENCE));
        client.answer(&fence)?;
        pending = read_message(shared, client, stream, held, kind)?;
        client.update(|state| state.hold_updates(false));
    }
}

/// Process a message of type `kind`. Return `Some(fence)` only when the reply must
/// wait for the next message.
fn read_message(
    shared: &Shared,
    client: &Client,
    stream: &mut UnixStream,
    held: &mut Held,
    kind: u8,
) -> io::Result<Option<Fence>> {
    match kind {
        // SetPixelFormat
        0 => {
            let _padding: [u8; 3] = read_exact(stream)?;
            let format = PixelFormat::parse(&read_exact(stream)?).ok_or_else(|| {
                invalid(
                    "Invalid pixel format. Use 8-, 16- or 32-bit true colour with valid channel \
                     masks.",
                )
            })?;
            client.update(|state| state.set_format(format));
        }
        // SetEncodings
        2 => {
            let [_, high, low] = read_exact(stream)?;
            let count = u16::from_be_bytes([high, low]);
            let mut raw = vec![0u8; usize::from(count).saturating_mul(4)];
            stream.read_exact(&mut raw)?;
            let encodings: Vec<i32> = raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|e| i32::from_be_bytes(*e))
                .collect();
            client.update(|state| state.set_encodings(&encodings))?;
        }
        // FramebufferUpdateRequest
        3 => {
            let [incremental] = read_exact(stream)?;
            let area = read_area(stream)?;
            client.update(|state| state.request(area, incremental != 0));
        }
        // KeyEvent
        4 => {
            let [down, _, _, k0, k1, k2, k3] = read_exact(stream)?;
            let keysym = u32::from_be_bytes([k0, k1, k2, k3]);
            if let Some(usage) = keymap::keysym_to_usage(keysym) {
                shared.inputs.key(held, usage, down != 0);
            }
        }
        // PointerEvent
        5 => {
            let [mask, x0, x1, y0, y1] = read_exact(stream)?;
            let x = u32::from(u16::from_be_bytes([x0, x1]));
            let y = u32::from(u16::from_be_bytes([y0, y1]));
            // A client's desktop shows the guest's pixels at the same coordinates, even if
            // the desktop is smaller or larger than the guest's screen.
            shared.inputs.pointer(held, mask, (x, y), client.screen());
        }
        // Discard ClientCutText because the guest has no clipboard interface.
        6 => {
            let [_, _, _, l0, l1, l2, l3] = read_exact(stream)?;
            let len = u32::from_be_bytes([l0, l1, l2, l3]);
            if len > MAX_CUT_TEXT {
                return Err(invalid(
                    "Clipboard text exceeds the 16 MiB limit. Send at most 16 MiB.",
                ));
            }
            io::copy(&mut stream.take(u64::from(len)), &mut io::sink())?;
        }
        // EnableContinuousUpdates
        client::END_OF_CONTINUOUS_UPDATES => {
            let [enable] = read_exact(stream)?;
            let area = read_area(stream)?;
            client.update(|state| state.set_continuous((enable != 0).then_some(area)))?;
        }
        client::FENCE => {
            let [_, _, _, f0, f1, f2, f3, len] = read_exact(stream)?;
            let flags = u32::from_be_bytes([f0, f1, f2, f3]);
            let len = usize::from(len);
            if len > client::MAX_FENCE_PAYLOAD {
                return Err(invalid(
                    "The fence payload exceeds the 64-byte limit. Send at most 64 bytes.",
                ));
            }
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload)?;
            // Without the request flag, this is the client's answer to the server's fence.
            if flags & client::FENCE_REQUEST != 0 {
                let fence = Fence { flags, payload };
                if flags & client::FENCE_BLOCK_BEFORE != 0 {
                    client.wait_for_due_updates();
                }
                if flags & client::FENCE_SYNC_NEXT != 0 {
                    return Ok(Some(fence));
                }
                client.answer(&fence)?;
            }
        }
        // SetDesktopSize
        251 => {
            let [_, _, _, _, _, screens, _] = read_exact(stream)?;
            for _ in 0..screens {
                let _screen: [u8; 16] = read_exact(stream)?;
            }
            client.update(client::ClientState::refuse_desktop_size)?;
        }
        // QEMU client message
        255 => {
            let [subtype] = read_exact(stream)?;
            if subtype != 0 {
                return Err(invalid(&format!(
                    "Unsupported QEMU message subtype {subtype}. Only extended key events \
                     (subtype 0) are supported."
                )));
            }
            let [d0, d1, s0, s1, s2, s3, c0, c1, c2, c3] = read_exact(stream)?;
            let down = [d0, d1] != [0, 0];
            let keysym = u32::from_be_bytes([s0, s1, s2, s3]);
            let keycode = u32::from_be_bytes([c0, c1, c2, c3]);
            if let Some(usage) =
                keymap::qnum_to_usage(keycode).or_else(|| keymap::keysym_to_usage(keysym))
            {
                shared.inputs.key(held, usage, down);
            }
        }
        other => {
            return Err(invalid(&format!(
                "The server does not support RFB client message type {other}."
            )));
        }
    }
    Ok(None)
}

/// Read an x position, y position, width and height.
fn read_area(stream: &mut impl Read) -> io::Result<Rect> {
    let mut field = || read_exact(stream).map(|raw| u32::from(u16::from_be_bytes(raw)));
    Ok(Rect::new(field()?, field()?, field()?, field()?))
}

/// Send replies and updates until the connection closes. If the reader closed it first, the
/// socket error that this causes is not reported.
fn write_updates(shared: &Shared, client: &Client, stream: UnixStream) -> io::Result<()> {
    /// Ends the connection when the writer stops, even if it panics. Otherwise the reader
    /// would keep the connection open without a writer.
    struct CloseOnDrop<'a>(&'a Client, UnixStream);
    impl Drop for CloseOnDrop<'_> {
        fn drop(&mut self) {
            close(self.0, &self.1);
        }
    }
    let connection = CloseOnDrop(client, stream);
    let mut encoder = Encoder::new();
    while let Some(job) = client.next_job() {
        if let Err(e) = send(&shared.frame, &mut encoder, &mut &connection.1, job) {
            return if close(client, &connection.1) || !is_disconnection(&e) {
                Err(e)
            } else {
                Ok(())
            };
        }
        client.job_sent();
    }
    Ok(())
}

/// Encode `job` and write it to `stream` in batches, without holding the frame's lock while
/// writing.
fn send(
    frame: &RwLock<Frame>,
    encoder: &mut Encoder,
    stream: &mut impl Write,
    job: Job,
) -> io::Result<()> {
    encoder.settings = job.settings;
    let mut out = job.replies;
    if let Some(update) = job.update {
        let count = update.pseudo_count.saturating_add(update.rects.len());
        let count = u16::try_from(count)
            .map_err(|_| io::Error::other(format!("An update cannot hold {count} rectangles.")))?;
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&update.pseudo);
        for rect in update.rects {
            // A capture may have changed these pixels since the job started. The changed
            // tiles stay marked for a later update.
            let pixels = frame
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .copy(rect);
            encoder.encode(&pixels, rect, &mut out)?;
            if out.len() >= BATCH {
                write_all(stream, &out)?;
                out.clear();
            }
        }
    }
    write_all(stream, &out)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use std::cell::Cell;
    use std::sync::Barrier;
    use std::thread::JoinHandle;

    use super::*;
    use crate::capture::tests::FakeScreen;
    use crate::client::{
        END_OF_CONTINUOUS_UPDATES, FENCE_BLOCK_AFTER, FENCE_BLOCK_BEFORE, FENCE_REQUEST,
        FENCE_SYNC_NEXT, PSEUDO_CONTINUOUS_UPDATES, PSEUDO_DESKTOP_SIZE,
        PSEUDO_EXTENDED_DESKTOP_SIZE, PSEUDO_FENCE, PSEUDO_QEMU_EXTENDED_KEY, Update,
    };
    use crate::encode::tests::{Decoder, test_frame};
    use crate::encode::{self, Settings};
    use crate::frame::{MAX_RUN, TILE};
    use crate::input::tests::FakeInput;
    use crate::tests::{DEADLINE, NOVNC, wait_until};

    /// The rectangles of a framebuffer update.
    #[derive(Debug, Default)]
    struct Received {
        pseudo: Vec<i32>,
        rects: Vec<(Rect, i32)>,
    }

    /// A test client that completes the RFB handshake and requests noVNC's pixel format.
    struct TestClient {
        stream: UnixStream,
        decoder: Decoder,
        frame: Frame,
    }

    impl TestClient {
        fn connect(server: &Server, encodings: &[i32]) -> TestClient {
            let (ours, theirs) = UnixStream::pair().unwrap();
            server.connect(theirs);
            TestClient::start(ours, encodings)
        }

        /// Return the connected client and a handle to the thread serving the connection.
        fn serve(
            shared: &Arc<Shared>,
            encodings: &[i32],
        ) -> (TestClient, JoinHandle<io::Result<()>>) {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let shared = shared.clone();
            let served = std::thread::spawn(move || serve(&shared, theirs));
            (TestClient::start(ours, encodings), served)
        }

        fn start(mut stream: UnixStream, encodings: &[i32]) -> TestClient {
            stream.set_read_timeout(Some(DEADLINE)).unwrap();
            let version: [u8; 12] = read_exact(&mut stream).unwrap();
            assert_eq!(&version, b"RFB 003.008\n");
            stream.write_all(b"RFB 003.008\n").unwrap();
            assert_eq!(read_exact::<2>(&mut stream).unwrap(), [1, 1]);
            stream.write_all(&[1]).unwrap();
            assert_eq!(read_exact::<4>(&mut stream).unwrap(), [0; 4]);
            stream.write_all(&[1]).unwrap();
            TestClient::init(stream, encodings)
        }

        /// Continue after the handshake.
        fn init(mut stream: UnixStream, encodings: &[i32]) -> TestClient {
            let init: [u8; 24] = read_exact(&mut stream).unwrap();
            let width = u32::from(u16::from_be_bytes([init[0], init[1]]));
            let height = u32::from(u16::from_be_bytes([init[2], init[3]]));
            let name_len = u32::from_be_bytes([init[20], init[21], init[22], init[23]]);
            let mut name = vec![0; name_len as usize];
            stream.read_exact(&mut name).unwrap();
            assert_eq!(name, b"test-vm");
            let mut client = TestClient {
                stream,
                decoder: Decoder::new(),
                frame: Frame::new(width, height),
            };
            client.set_format(NOVNC);
            let mut set_encodings = vec![2, 0];
            set_encodings.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
            for e in encodings {
                set_encodings.extend_from_slice(&e.to_be_bytes());
            }
            client.send(&set_encodings);
            client
        }

        fn send(&mut self, message: &[u8]) {
            self.stream.write_all(message).unwrap();
        }

        fn set_format(&mut self, format: PixelFormat) {
            self.send(&[&[0, 0, 0, 0][..], &format.encode()].concat());
        }

        fn fence(&mut self, flags: u32, payload: &[u8]) {
            self.send(&fence_message(flags, payload));
        }

        fn size(&self) -> (u32, u32) {
            (self.frame.width, self.frame.height)
        }

        fn read_vec(&mut self, len: usize) -> Vec<u8> {
            let mut data = vec![0; len];
            self.stream.read_exact(&mut data).unwrap();
            data
        }

        /// Read a Tight length and append its encoded bytes to `data`.
        fn read_compact(&mut self, data: &mut Vec<u8>) -> usize {
            let mut len = 0;
            for i in 0..3 {
                let [byte] = read_exact(&mut self.stream).unwrap();
                data.push(byte);
                if i == 2 {
                    len |= usize::from(byte) << 14;
                    break;
                }
                len |= usize::from(byte & 0x7f) << (7 * i);
                if byte & 0x80 == 0 {
                    break;
                }
            }
            len
        }

        /// Read the rest of the rectangle and return it with `header`.
        fn read_rect(&mut self, header: [u8; 12]) -> Vec<u8> {
            let be = |i: usize| usize::from(u16::from_be_bytes([header[i], header[i + 1]]));
            let (w, h) = (be(4), be(6));
            let encoding = i32::from_be_bytes([header[8], header[9], header[10], header[11]]);
            let mut data = header.to_vec();
            match encoding {
                encode::RAW => data.extend(self.read_vec(w * h * 4)),
                encode::ZRLE => {
                    let len: [u8; 4] = read_exact(&mut self.stream).unwrap();
                    data.extend_from_slice(&len);
                    data.extend(self.read_vec(u32::from_be_bytes(len) as usize));
                }
                encode::TIGHT => {
                    let [control] = read_exact(&mut self.stream).unwrap();
                    data.push(control);
                    match control >> 4 {
                        0x8 => data.extend(self.read_vec(3)),
                        0x9 => {
                            let len = self.read_compact(&mut data);
                            data.extend(self.read_vec(len));
                        }
                        basic => {
                            let mut colours = 0;
                            if basic & 0x4 != 0 {
                                let filter: [u8; 2] = read_exact(&mut self.stream).unwrap();
                                data.extend_from_slice(&filter);
                                colours = usize::from(filter[1]) + 1;
                                data.extend(self.read_vec(3 * colours));
                            }
                            let len = match colours {
                                0 => w * 3 * h,
                                2 => w.div_ceil(8) * h,
                                _ => w * h,
                            };
                            if len < 12 {
                                data.extend(self.read_vec(len));
                            } else {
                                let len = self.read_compact(&mut data);
                                data.extend(self.read_vec(len));
                            }
                        }
                    }
                }
                other => panic!("encoding {other}"),
            }
            data
        }

        fn request(&mut self, incremental: bool) {
            let (w, h) = (self.frame.width as u16, self.frame.height as u16);
            let mut msg = vec![3, u8::from(incremental), 0, 0, 0, 0];
            msg.extend_from_slice(&w.to_be_bytes());
            msg.extend_from_slice(&h.to_be_bytes());
            self.send(&msg);
        }

        /// Read a fence and return its flags and payload.
        fn read_fence(&mut self) -> (u32, Vec<u8>) {
            let [kind] = read_exact(&mut self.stream).unwrap();
            assert_eq!(kind, client::FENCE);
            let raw: [u8; 8] = read_exact(&mut self.stream).unwrap();
            let flags = u32::from_be_bytes([raw[3], raw[4], raw[5], raw[6]]);
            (flags, self.read_vec(usize::from(raw[7])))
        }

        /// Read an update, which must be the next message, and draw it into `self.frame`.
        fn update(&mut self) -> Received {
            let [kind, _, high, low] = read_exact(&mut self.stream).unwrap();
            assert_eq!(kind, 0, "the message type of an update");
            let mut received = Received::default();
            for _ in 0..u16::from_be_bytes([high, low]) {
                let header: [u8; 12] = read_exact(&mut self.stream).unwrap();
                let encoding = i32::from_be_bytes([header[8], header[9], header[10], header[11]]);
                let be = |i: usize| u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
                assert!(
                    !received.pseudo.contains(&PSEUDO_DESKTOP_SIZE),
                    "the server sent another rectangle after DesktopSize"
                );
                match encoding {
                    PSEUDO_DESKTOP_SIZE => {
                        self.frame = Frame::new(be(4), be(6));
                        received.pseudo.push(encoding);
                    }
                    PSEUDO_EXTENDED_DESKTOP_SIZE => {
                        let screens: [u8; 4] = read_exact(&mut self.stream).unwrap();
                        for _ in 0..screens[0] {
                            let _: [u8; 16] = read_exact(&mut self.stream).unwrap();
                        }
                        if be(0) == 0 {
                            self.frame = Frame::new(be(4), be(6));
                        }
                        received.pseudo.push(encoding);
                    }
                    PSEUDO_QEMU_EXTENDED_KEY => received.pseudo.push(encoding),
                    _ => {
                        let data = self.read_rect(header);
                        self.decoder.decode(&data, &mut self.frame);
                        let rect = Rect::new(be(0), be(2), be(4), be(6));
                        received.rects.push((rect, encoding));
                    }
                }
            }
            received
        }

        /// Request updates until the client shows `expected`.
        fn update_until(&mut self, size: (u32, u32), expected: &[u32]) {
            while self.size() != size || self.frame.pixels != expected {
                self.request(true);
                self.update();
            }
        }
    }

    fn fence_message(flags: u32, payload: &[u8]) -> Vec<u8> {
        let mut msg = vec![client::FENCE, 0, 0, 0];
        msg.extend_from_slice(&flags.to_be_bytes());
        msg.push(payload.len() as u8);
        msg.extend_from_slice(payload);
        msg
    }

    fn server(screen: &Arc<FakeScreen>) -> (Server, Arc<FakeInput>) {
        let input = Arc::new(FakeInput::default());
        let server = Server::start(screen.clone(), input.clone(), "test-vm").unwrap();
        (server, input)
    }

    /// The state of a server without its capture thread.
    fn shared(screen: &Arc<FakeScreen>) -> Shared {
        Shared::new(screen.clone(), Arc::new(FakeInput::default()), "test-vm")
    }

    #[test]
    fn a_client_sees_the_screen_and_then_only_what_changes() {
        let screen = FakeScreen::new(200, 100);
        screen.draw(10, 10, 50, 20, 0x00_ff_00_00);
        let (server, _) = server(&screen);
        // The server should pick ZRLE, the first supported encoding the client lists.
        let mut client = TestClient::connect(&server, &[encode::ZRLE, encode::RAW]);
        client.request(false);
        client.update();
        assert!(client.frame.pixels == screen.pixels());
        // The changed area is inside the tile at column 2, row 1.
        screen.draw(150, 70, 5, 5, 0x00_00_00_ff);
        while client.frame.pixels != screen.pixels() {
            client.request(true);
            let tile = (Rect::new(128, 64, 64, 36), encode::ZRLE);
            assert_eq!(client.update().rects, [tile]);
        }
    }

    #[test]
    fn the_first_client_gets_the_current_screen() {
        let screen = FakeScreen::new(200, 100);
        // There is no capture thread, so only a new connection refreshes the frame.
        let shared = Arc::new(shared(&screen));
        for (width, height, colour) in [(200, 100, 0x00_12_34_56), (400, 300, 0x00_65_43_21)] {
            screen.resize(width, height);
            screen.draw(0, 0, width, height, colour);
            let (mut client, served) = TestClient::serve(&shared, &[encode::RAW]);
            assert_eq!(client.size(), (width, height));
            client.request(false);
            client.update();
            assert!(client.frame.pixels == screen.pixels());
            drop(client);
            assert!(is_disconnection(&served.join().unwrap().unwrap_err()));
        }
    }

    #[test]
    fn a_client_that_registers_during_a_resize_learns_the_new_size() {
        let screen = FakeScreen::new(200, 100);
        let shared = Arc::new(shared(&screen));
        shared.refresh();
        let (resized, capture) = std::sync::mpsc::channel();
        let hook = {
            let shared = shared.clone();
            move || {
                screen.resize(400, 300);
                let capturing = shared.clone();
                resized
                    .send(std::thread::spawn(move || capturing.refresh()))
                    .unwrap();
                wait_until(|| shared.dimensions() == (400, 300));
            }
        };
        *lock(&shared.registering) = Some(Box::new(hook));
        let client = shared.register();
        capture.recv().unwrap().join().unwrap();
        assert_eq!(client.screen(), (400, 300));
        // ServerInit and the updates use the dimensions of the client's desktop.
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.set_read_timeout(Some(DEADLINE)).unwrap();
        let served = std::thread::spawn(move || serve_client(&shared, &client, theirs));
        let mut client = TestClient::init(ours, &[encode::RAW]);
        assert_eq!(client.size(), (200, 100));
        client.request(false);
        assert_eq!(client.update().rects.len(), 2);
        drop(client);
        served.join().unwrap().unwrap_err();
    }

    #[test]
    fn a_client_connects_over_tcp() {
        let (server, _input) = server(&FakeScreen::new(64, 64));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        server.listen_tcp(listener).unwrap();
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let client = TestClient::start(OwnedFd::from(stream).into(), &[encode::RAW]);
        assert_eq!(client.size(), (64, 64));
    }

    /// Run the handshake of a client that sends `data`. Return what the server sent as well.
    fn run_handshake(data: &[u8], now: &dyn Fn() -> Instant) -> (io::Result<()>, Vec<u8>) {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(data).unwrap();
        let result = handshake(&theirs, HANDSHAKE_TIMEOUT, now);
        // Shut down writes even if the handshake failed so `read_to_end` can finish.
        theirs.shutdown(Shutdown::Write).unwrap();
        let mut sent = Vec::new();
        ours.read_to_end(&mut sent).unwrap();
        (result, sent)
    }

    #[test]
    fn the_handshake_follows_the_client_version() {
        let old: &[u8] = &[0, 0, 0, 1];
        let v7: &[u8] = &[1, 1];
        let v8: &[u8] = &[1, 1, 0, 0, 0, 0];
        for (version, security, reply) in [
            ("003.003", &[][..], old),
            ("003.005", &[], old),
            ("003.007", &[1], v7),
            ("003.008", &[1], v8),
            ("003.889", &[], old),
        ] {
            let data = [format!("RFB {version}\n").as_bytes(), security, &[1]].concat();
            let (result, sent) = run_handshake(&data, &Instant::now);
            result.unwrap();
            assert_eq!(sent, [b"RFB 003.008\n", reply].concat(), "{version}");
        }
    }

    #[test]
    fn invalid_handshakes_are_refused() {
        for data in [
            &b"RFB 003.abcd"[..],
            b"RFB 003.0a8\n",
            b"RFB 003.0088",
            b"RFB 004.000\n",
            b"GET / HTTP/1.1\r\n",
            b"RFB 003.008\n\x02",
        ] {
            let (result, _) = run_handshake(data, &Instant::now);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn a_slow_or_stalled_handshake_times_out() {
        // The clock advances by one second for each byte that the server reads.
        let start = Instant::now();
        let seconds = Cell::new(0);
        let clock = || {
            seconds.set(seconds.get() + 1);
            start + Duration::from_secs(seconds.get())
        };
        let (result, _) = run_handshake(b"RFB 003.008\n\x01\x01", &clock);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // The deadline passes while the server reads the last byte, before its last look at the
        // clock.
        let looks = Cell::new(0);
        let last = Cell::new(u32::MAX);
        let clock = || {
            looks.set(looks.get() + 1);
            if looks.get() < last.get() {
                start
            } else {
                start + HANDSHAKE_TIMEOUT
            }
        };
        let (result, _) = run_handshake(b"RFB 003.008\n\x01\x01", &clock);
        result.unwrap();
        last.set(looks.replace(0));
        let (result, _) = run_handshake(b"RFB 003.008\n\x01\x01", &clock);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // The client sends nothing. One millisecond is left when the server starts to read.
        let calls = Cell::new(0);
        let clock = || {
            calls.set(calls.get() + 1);
            let elapsed = HANDSHAKE_TIMEOUT - Duration::from_millis(1);
            if calls.get() == 1 {
                start
            } else {
                start + elapsed
            }
        };
        let (result, _) = run_handshake(b"", &clock);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn connections_are_limited_from_their_first_byte() {
        let mut shared = shared(&FakeScreen::new(64, 64));
        // Keep the stalled handshakes open for the whole test.
        shared.handshake_timeout = Duration::MAX;
        let server = Server {
            shared: Arc::new(shared),
        };
        let barrier = Barrier::new(3 * MAX_CLIENTS);
        // None of these clients sends its version.
        let mut streams: Vec<UnixStream> = std::thread::scope(|scope| {
            let connecting: Vec<_> = (0..3 * MAX_CLIENTS)
                .map(|_| {
                    scope.spawn(|| {
                        let (ours, theirs) = UnixStream::pair().unwrap();
                        ours.set_read_timeout(Some(DEADLINE)).unwrap();
                        barrier.wait();
                        server.connect(theirs);
                        ours
                    })
                })
                .collect();
            connecting.into_iter().map(|c| c.join().unwrap()).collect()
        });
        // The server closes a refused connection without sending its version.
        streams.retain_mut(|stream| read_exact::<12>(stream).is_ok());
        assert_eq!(streams.len(), MAX_CLIENTS);
        drop(streams);
        wait_until(|| *lock(&server.shared.connections) == 0);
        TestClient::connect(&server, &[encode::RAW]);
    }

    #[test]
    fn a_listener_waits_after_a_failure_and_stops_after_a_permanent_one() {
        let shared = Arc::new(shared(&FakeScreen::new(64, 64)));
        const EMFILE: i32 = 24;
        const EINVAL: i32 = 22;
        const ECONNABORTED: i32 = 103;
        let mut errors = [EMFILE, ECONNABORTED, EMFILE, EINVAL].into_iter();
        let mut waits = Vec::new();
        accept_clients(
            &shared,
            || Err(io::Error::from_raw_os_error(errors.next().unwrap())),
            |wait| waits.push(wait),
        );
        assert_eq!(errors.next(), None);
        assert_eq!(waits, [ACCEPT_RETRY; 2]);
    }

    #[test]
    fn log_lines_are_limited_in_each_period() {
        let mut limit = LogLimit::default();
        let start = Instant::now();
        let allowed =
            |limit: &mut LogLimit, at: Instant| (0..100).filter(|_| limit.allow(at)).count() as u32;
        assert_eq!(allowed(&mut limit, start), LogLimit::LINES);
        assert_eq!(allowed(&mut limit, start + LogLimit::PERIOD / 2), 0);
        assert_eq!(
            allowed(&mut limit, start + LogLimit::PERIOD),
            LogLimit::LINES
        );
    }

    #[test]
    fn a_resize_reaches_the_client_as_an_extended_desktop_size() {
        let screen = FakeScreen::new(320, 200);
        let (server, _) = server(&screen);
        let mut client = TestClient::connect(
            &server,
            &[
                encode::TIGHT,
                PSEUDO_EXTENDED_DESKTOP_SIZE,
                PSEUDO_QEMU_EXTENDED_KEY,
            ],
        );
        client.request(false);
        let first = client.update();
        assert_eq!(
            first.pseudo,
            [PSEUDO_QEMU_EXTENDED_KEY, PSEUDO_EXTENDED_DESKTOP_SIZE]
        );
        screen.resize(400, 300);
        screen.draw(0, 0, 400, 300, 0x00_12_34_56);
        client.update_until((400, 300), &screen.pixels());
    }

    #[test]
    fn a_client_that_cannot_resize_sees_and_controls_the_top_left_of_the_screen() {
        let screen = FakeScreen::new(200, 100);
        let (server, input) = server(&screen);
        let mut client = TestClient::connect(&server, &[encode::RAW]);
        assert_eq!(client.size(), (200, 100));
        screen.resize(401, 301);
        screen.draw(0, 0, 401, 301, 0x00_12_34_56);
        // The decoder panics on a rectangle outside its frame.
        client.update_until((200, 100), &[0x00_12_34_56; 200 * 100]);
        // A capture during the resize can show the new colour before the new dimensions.
        wait_until(|| lock(&server.shared.clients)[0].screen() == (401, 301));
        // The pointer is on pixel (100, 75) of a screen whose last pixel is (400, 300).
        client.send(&[5, 0, 0, 100, 0, 75]);
        client.request(false);
        client.update();
        assert_eq!(input.take(), ["pointer 8191 8191 0 0"]);
        // The desktop around a smaller screen is black.
        screen.resize(64, 64);
        screen.draw(0, 0, 64, 64, 0x00_ff_ff_ff);
        let mut expected = Frame::new(200, 100);
        for y in 0..64 {
            expected.row_mut(y)[..64].fill(0x00_ff_ff_ff);
        }
        client.update_until((200, 100), &expected.pixels);
    }

    #[test]
    fn a_client_that_leaves_releases_what_it_holds() {
        let (server, input) = server(&FakeScreen::new(64, 64));
        let (mut client, served) = TestClient::serve(&server.shared, &[encode::RAW]);
        // Hold down left Ctrl and the left mouse button at the top-left corner.
        let mut ctrl = vec![4, 1, 0, 0];
        ctrl.extend_from_slice(&0xffe3u32.to_be_bytes());
        client.send(&ctrl);
        client.send(&[5, 1, 0, 0, 0, 0]);
        drop(client);
        served.join().unwrap().unwrap_err();
        assert_eq!(
            input.take(),
            [
                "key 0xe0 true",
                "pointer 0 0 1 0",
                "key 0xe0 false",
                "pointer 0 0 0 0",
            ]
        );
    }

    #[test]
    fn keys_and_pointer_reach_the_input() {
        let (server, input) = server(&FakeScreen::new(641, 481));
        let mut client = TestClient::connect(&server, &[encode::RAW]);
        // Press the French A key. Its scancode is 0x10 and its keysym is 'a'.
        let mut key = vec![255, 0, 0, 1];
        key.extend_from_slice(&0x61u32.to_be_bytes());
        key.extend_from_slice(&0x10u32.to_be_bytes());
        client.send(&key);
        // Press and release Escape with plain KeyEvent messages.
        for down in [1, 0] {
            let mut plain = vec![4, down, 0, 0];
            plain.extend_from_slice(&0xff1bu32.to_be_bytes());
            client.send(&plain);
        }
        // Right button at the bottom right, then a wheel notch up at the middle.
        client.send(&[5, 4, 0x02, 0x80, 0x01, 0xe0]);
        client.send(&[5, 8, 0x01, 0x40, 0x00, 0xf0]);
        client.send(&[5, 0, 0x01, 0x40, 0x00, 0xf0]);
        // The server processes the input events before answering this request.
        client.request(false);
        client.update();
        assert_eq!(
            input.take(),
            [
                "key 0x14 true",
                "key 0x29 true",
                "key 0x29 false",
                "pointer 32767 32767 2 0",
                "pointer 16383 16383 0 1",
                "pointer 16383 16383 0 0",
            ]
        );
    }

    #[test]
    fn the_server_announces_fences_and_continuous_updates_flow_without_requests() {
        let screen = FakeScreen::new(128, 64);
        let (server, _) = server(&screen);
        let mut client = TestClient::connect(
            &server,
            &[encode::RAW, PSEUDO_FENCE, PSEUDO_CONTINUOUS_UPDATES],
        );
        // The server first sends a fence request and EndOfContinuousUpdates to announce both
        // extensions.
        assert_eq!(client.read_fence(), (FENCE_REQUEST, vec![]));
        let [kind] = read_exact(&mut client.stream).unwrap();
        assert_eq!(kind, END_OF_CONTINUOUS_UPDATES);
        client.send(&[150, 1, 0, 0, 0, 0, 0, 128, 0, 64]);
        for colour in [0x00_ff_ff_ff, 0x00_12_34_56] {
            screen.draw(0, 0, 10, 10, colour);
            while client.frame.pixels != screen.pixels() {
                client.update();
            }
        }
    }

    #[test]
    fn fences_are_answered_in_order_with_updates_and_messages() {
        let screen = FakeScreen::new(64, 64);
        screen.draw(0, 0, 64, 64, 0x00_12_34_56);
        let (server, _) = server(&screen);
        let mut client = TestClient::connect(&server, &[encode::RAW, PSEUDO_EXTENDED_DESKTOP_SIZE]);
        // An update that was requested before the fence arrives before the answer.
        client.request(false);
        client.fence(FENCE_REQUEST | FENCE_BLOCK_BEFORE, &[1]);
        assert_eq!(client.update().pseudo, [PSEUDO_EXTENDED_DESKTOP_SIZE]);
        assert_eq!(client.read_fence(), (FENCE_BLOCK_BEFORE, vec![1]));
        client.request(true);
        client.fence(FENCE_REQUEST | FENCE_BLOCK_BEFORE, &[1]);
        assert_eq!(client.update().rects.len(), 1);
        assert_eq!(client.read_fence(), (FENCE_BLOCK_BEFORE, vec![1]));
        // An unchanged area has no update to wait for. The server clears unknown flags.
        client.request(true);
        client.fence(FENCE_REQUEST | 0xf8 | FENCE_BLOCK_BEFORE, &[2]);
        assert_eq!(client.read_fence(), (FENCE_BLOCK_BEFORE, vec![2]));
        // The new pixel format applies to all updates after the answer and none before it.
        client.fence(FENCE_REQUEST | FENCE_SYNC_NEXT | FENCE_BLOCK_AFTER, &[3]);
        client.set_format(PixelFormat::SERVER);
        assert_eq!(
            client.read_fence(),
            (FENCE_SYNC_NEXT | FENCE_BLOCK_AFTER, vec![3])
        );
        client.update();
        // The decoder expects noVNC's format, which has red and blue the other way round.
        assert!(client.frame.pixels == [0x00_56_34_12; 64 * 64]);
        // Two fences that both wait for the next message, then a refused resize.
        client.fence(FENCE_REQUEST | FENCE_SYNC_NEXT, &[4]);
        client.fence(FENCE_REQUEST | FENCE_SYNC_NEXT | FENCE_BLOCK_BEFORE, &[5]);
        client.send(&[251, 0, 0, 100, 0, 100, 0, 0]);
        assert_eq!(client.read_fence().1, [4]);
        assert_eq!(client.read_fence().1, [5]);
        assert_eq!(client.update().pseudo, [PSEUDO_EXTENDED_DESKTOP_SIZE]);
        assert_eq!(client.size(), (64, 64));
    }

    #[test]
    fn a_fence_that_waits_for_the_next_message_is_not_answered_before() {
        let shared = shared(&FakeScreen::new(64, 64));
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let message = fence_message(FENCE_REQUEST | FENCE_SYNC_NEXT, &[7]);
        ours.write_all(&message[1..]).unwrap();
        let client = shared.register();
        let pending = read_message(
            &shared,
            &client,
            &mut theirs,
            &mut Held::default(),
            client::FENCE,
        );
        assert_eq!(pending.unwrap().unwrap().payload, [7]);
        assert!(client.try_job().is_none());
    }

    #[test]
    fn a_client_that_does_not_read_replies_is_disconnected() {
        let mut shared = shared(&FakeScreen::new(64, 64));
        // Only the full queue can end the connection.
        shared.write_timeout = Duration::MAX;
        let shared = Arc::new(shared);
        let (mut client, served) = TestClient::serve(&shared, &[encode::RAW]);
        let fences = fence_message(FENCE_REQUEST, &[0; 64]).repeat(100);
        while client.stream.write_all(&fences).is_ok() {}
        let error = served.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(lock(&shared.clients).is_empty());
    }

    #[test]
    fn a_client_that_does_not_read_updates_is_disconnected() {
        let mut shared = shared(&FakeScreen::new(1024, 1024));
        shared.write_timeout = Duration::from_millis(1);
        let shared = Arc::new(shared);
        let (mut client, served) = TestClient::serve(&shared, &[encode::RAW]);
        // Request updates of 4 MiB until the socket buffers are full.
        while client
            .stream
            .write_all(&[3, 0, 0, 0, 0, 0, 4, 0, 4, 0])
            .is_ok()
        {}
        let error = served.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
        assert!(lock(&shared.clients).is_empty());
    }

    #[test]
    fn updates_are_written_in_batches_without_the_frame_lock() {
        struct Batches<'a> {
            frame: &'a RwLock<Frame>,
            sizes: Vec<usize>,
        }
        impl Write for Batches<'_> {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                assert!(self.frame.try_write().is_ok(), "the frame is locked");
                self.sizes.push(data.len());
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let frame = RwLock::new(test_frame(4096, 1024));
        let mut stream = Batches {
            frame: &frame,
            sizes: Vec::new(),
        };
        let rects =
            crate::frame::TileSet::full(4096, 1024).take(Rect::new(0, 0, 4096, 1024), usize::MAX);
        let rect_count = rects.len();
        let job = Job {
            replies: Vec::new(),
            update: Some(Update {
                rects,
                ..Update::default()
            }),
            settings: Settings::DEFAULT,
        };
        send(&frame, &mut Encoder::new(), &mut stream, job).unwrap();
        let total: usize = stream.sizes.iter().sum();
        assert_eq!(total, 4 + rect_count * 12 + 4096 * 1024 * 4);
        let largest_rect = 12 + (MAX_RUN * TILE * TILE * 4) as usize;
        assert!(stream.sizes.iter().all(|size| *size < BATCH + largest_rect));
    }

    #[test]
    fn a_compression_failure_ends_the_connection() {
        let frame = RwLock::new(Frame::new(64, 64));
        let mut encoder = Encoder::new();
        encoder.fail();
        let job = Job {
            replies: Vec::new(),
            update: Some(Update {
                rects: vec![Rect::new(0, 0, 64, 64)],
                ..Update::default()
            }),
            settings: Settings {
                encoding: encode::ZRLE,
                ..Settings::DEFAULT
            },
        };
        let mut sent = Vec::new();
        send(&frame, &mut encoder, &mut sent, job).unwrap_err();
        assert!(sent.is_empty(), "the server sent a partial rectangle");
    }
}
