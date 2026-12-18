//! The capture thread waits for a client, then updates the shared frame at intervals of
//! at least [`FRAME_INTERVAL`]. Each client has a reader thread for incoming messages
//! and a writer thread that encodes and sends pending tiles on request or continuously.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use crate::encode::{self, Encoder};
use crate::frame::{Frame, Rect, TILE, TileSet};
use crate::keymap;
use crate::pixel::PixelFormat;

/// Minimum interval between capture starts, for roughly 30 frames per second.
pub const FRAME_INTERVAL: Duration = Duration::from_millis(33);
/// Refuse a new connection if this many clients are already registered.
const MAX_CLIENTS: usize = 16;
/// A page of video memory, the unit [`Screen::written`] reports in.
const PAGE: usize = 4096;
/// The largest clipboard text a client may send, which is read and dropped.
const MAX_CUT_TEXT: u32 = 16 << 20;

const PSEUDO_DESKTOP_SIZE: i32 = -223;
const PSEUDO_EXTENDED_DESKTOP_SIZE: i32 = -308;
const PSEUDO_QEMU_EXTENDED_KEY: i32 = -258;
const PSEUDO_FENCE: i32 = -312;
const PSEUDO_CONTINUOUS_UPDATES: i32 = -313;
const PSEUDO_QUALITY: std::ops::RangeInclusive<i32> = -32..=-23;
const PSEUDO_COMPRESSION: std::ops::RangeInclusive<i32> = -256..=-247;

const FENCE_REQUEST: u32 = 1 << 31;
const FENCE_FLAGS: u32 = 0b111;
const END_OF_CONTINUOUS_UPDATES: u8 = 150;

/// The scanout a guest set, as its framebuffer holds it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScreenMode {
    pub width: u32,
    pub height: u32,
    /// Bytes from one line to the next.
    pub stride: u32,
    /// 2 (RGB565) or 4 (XRGB8888).
    pub bytes_per_pixel: u32,
    /// Where the picture starts in video memory.
    pub offset: u64,
    /// XRGB8888 stored big-endian.
    pub big_endian: bool,
}

/// What the server shows.
pub trait Screen: Send + Sync {
    /// The current scanout, None while the display is off.
    fn mode(&self) -> Option<ScreenMode>;
    /// Copy video memory starting at `offset` into `out` and return the number of bytes copied.
    fn read(&self, offset: usize, out: &mut [u8]) -> usize;
    /// Report the 4 KiB pages written since the last call. Page `n` sets bit `n % 64` in
    /// `pages[n / 64]`. Return false if the caller must assume every page changed.
    fn written(&self, pages: &mut Vec<u64>) -> bool;
}

/// Where the clients' input goes.
pub trait Input: Send + Sync {
    /// Press or release the key of HID usage `usage`.
    fn key(&self, usage: u8, down: bool);
    /// Put the pointer at `x`, `y` (0..=0x7fff across the screen) with `buttons` held (bit 0
    /// left, 1 right, 2 middle), the wheel turned `wheel` notches (up positive).
    fn pointer(&self, x: u16, y: u16, buttons: u8, wheel: i8);
}

pub struct Server {
    shared: Arc<Shared>,
}

struct Shared {
    screen: Arc<dyn Screen>,
    input: Arc<dyn Input>,
    name: String,
    frame: RwLock<Frame>,
    clients: Mutex<Vec<Arc<Client>>>,
    /// Wakes the capture thread when a client arrives.
    arrived: Condvar,
}

impl Server {
    /// Start a server named `name` with `screen` as its display and `input` for client events.
    /// The capture thread waits for the first client before reading the screen.
    pub fn start(screen: Arc<dyn Screen>, input: Arc<dyn Input>, name: &str) -> io::Result<Server> {
        let shared = Arc::new(Shared {
            screen,
            input,
            name: name.to_string(),
            frame: RwLock::new(Frame::new(640, 480)),
            clients: Mutex::new(Vec::new()),
            arrived: Condvar::new(),
        });
        let capture = Capture {
            shared: shared.clone(),
            mode: None,
            pages: Vec::new(),
            line: Vec::new(),
            pixels: Vec::new(),
        };
        std::thread::Builder::new()
            .name("vnc-capture".into())
            .spawn(move || capture.run())?;
        Ok(Server { shared })
    }

    /// Serve every connection `listener` accepts, from a thread of its own.
    pub fn listen(&self, listener: UnixListener) -> io::Result<()> {
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name("vnc-listen".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    match stream {
                        Ok(stream) => Shared::connect(&shared, stream),
                        Err(e) => eprintln!("virtkit: vnc: accepting a client: {e}"),
                    }
                }
            })?;
        Ok(())
    }

    /// [`Server::listen`] on TCP. Whoever reaches the address has the console.
    pub fn listen_tcp(&self, listener: TcpListener) -> io::Result<()> {
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name("vnc-listen-tcp".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    match stream {
                        Ok(stream) => {
                            let _ = stream.set_nodelay(true);
                            // Only reads, writes and shutdowns follow, the same on any stream
                            // socket.
                            Shared::connect(&shared, UnixStream::from(OwnedFd::from(stream)));
                        }
                        Err(e) => eprintln!("virtkit: vnc: accepting a client: {e}"),
                    }
                }
            })?;
        Ok(())
    }

    /// Serve the client at the other end of `stream`.
    pub fn connect(&self, stream: UnixStream) {
        Shared::connect(&self.shared, stream);
    }
}

impl Shared {
    fn connect(shared: &Arc<Shared>, stream: UnixStream) {
        if lock(&shared.clients).len() >= MAX_CLIENTS {
            eprintln!("virtkit: vnc: {MAX_CLIENTS} clients already: turning one away");
            return;
        }
        let shared = shared.clone();
        let spawned = std::thread::Builder::new()
            .name("vnc-client".into())
            .spawn(move || {
                if let Err(e) = serve(&shared, stream)
                    && e.kind() != io::ErrorKind::UnexpectedEof
                {
                    eprintln!("virtkit: vnc: a client: {e}");
                }
            });
        if let Err(e) = spawned {
            eprintln!("virtkit: vnc: no thread for a client: {e}");
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Copies what changed on the screen into the server's frame and tells the clients.
struct Capture {
    shared: Arc<Shared>,
    mode: Option<ScreenMode>,
    pages: Vec<u64>,
    line: Vec<u8>,
    pixels: Vec<u32>,
}

impl Capture {
    fn run(mut self) {
        loop {
            {
                let mut clients = lock(&self.shared.clients);
                while clients.is_empty() {
                    clients = self
                        .shared
                        .arrived
                        .wait(clients)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }
            let started = Instant::now();
            self.capture();
            std::thread::sleep(FRAME_INTERVAL.saturating_sub(started.elapsed()));
        }
    }

    /// Read line `y` of the scanout into `self.pixels` as `0x00RRGGBB`.
    fn read_line(&mut self, mode: &ScreenMode, y: u32) {
        let len = (mode.width * mode.bytes_per_pixel) as usize;
        self.line.resize(len, 0);
        let offset = mode.offset as usize + y as usize * mode.stride as usize;
        let read = self.shared.screen.read(offset, &mut self.line);
        self.line[read..].fill(0);
        self.pixels.clear();
        if mode.bytes_per_pixel == 2 {
            self.pixels
                .extend(self.line.as_chunks::<2>().0.iter().map(|p| {
                    let v = u32::from(u16::from_le_bytes(*p));
                    let (r, g, b) = ((v >> 11) & 0x1f, (v >> 5) & 0x3f, v & 0x1f);
                    ((r << 3 | r >> 2) << 16) | ((g << 2 | g >> 4) << 8) | (b << 3 | b >> 2)
                }));
        } else if mode.big_endian {
            self.pixels.extend(
                self.line
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|p| u32::from_be_bytes([0, p[1], p[2], p[3]])),
            );
        } else {
            self.pixels.extend(
                self.line
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|p| u32::from_le_bytes([p[0], p[1], p[2], 0])),
            );
        }
    }

    /// The lines of `mode` that the written pages cover.
    fn written_lines(&mut self, mode: &ScreenMode) -> Vec<bool> {
        let height = mode.height as usize;
        if !self.shared.screen.written(&mut self.pages) {
            return vec![true; height];
        }
        let mut lines = vec![false; height];
        let start = mode.offset as usize;
        let stride = mode.stride as usize;
        let end = start + stride * height;
        for (word_index, &word) in self.pages.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let page = word_index * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let (from, to) = (page * PAGE, (page + 1) * PAGE);
                if to <= start || from >= end {
                    continue;
                }
                let first = from.saturating_sub(start) / stride;
                let last = ((to.min(end) - 1) - start) / stride;
                for line in lines.iter_mut().take(last + 1).skip(first) {
                    *line = true;
                }
            }
        }
        lines
    }

    fn capture(&mut self) {
        let Some(mode) = self.shared.screen.mode() else {
            // The display is off: the clients keep its last picture.
            return;
        };
        if self.mode != Some(mode) {
            let resized = self
                .mode
                .is_none_or(|old| (old.width, old.height) != (mode.width, mode.height));
            self.mode = Some(mode);
            // Clear the dirty log before reading the whole frame so later writes are tracked.
            self.shared.screen.written(&mut self.pages);
            let mut frame = Frame::new(mode.width, mode.height);
            for y in 0..mode.height {
                self.read_line(&mode, y);
                let start = y as usize * mode.width as usize;
                frame.pixels[start..start + mode.width as usize].copy_from_slice(&self.pixels);
            }
            *self
                .shared
                .frame
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = frame;
            for client in lock(&self.shared.clients).iter() {
                client.changed(mode.width, mode.height, resized, None);
            }
            return;
        }
        let lines = self.written_lines(&mode);
        let mut changed = TileSet::new(mode.width, mode.height);
        let mut any = false;
        let shared = self.shared.clone();
        let mut frame = shared
            .frame
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (y, _) in lines.iter().enumerate().filter(|(_, written)| **written) {
            let y = y as u32;
            self.read_line(&mode, y);
            let start = y as usize * mode.width as usize;
            let row = &mut frame.pixels[start..start + mode.width as usize];
            for (column, (new, old)) in self
                .pixels
                .chunks(TILE as usize)
                .zip(row.chunks_mut(TILE as usize))
                .enumerate()
            {
                if new != old {
                    old.copy_from_slice(new);
                    changed.set(column as u32, y / TILE);
                    any = true;
                }
            }
        }
        drop(frame);
        if any {
            for client in lock(&self.shared.clients).iter() {
                client.changed(mode.width, mode.height, false, Some(&changed));
            }
        }
    }
}

/// What a client asked for, shared by its reader and writer.
struct Client {
    state: Mutex<ClientState>,
    wake: Condvar,
}

struct ClientState {
    closed: bool,
    /// Messages other than updates, sent before the next one.
    replies: Vec<u8>,
    /// The area of an update request not answered yet.
    request: Option<Rect>,
    /// Continuous updates' area, while they are on.
    continuous: Option<Rect>,
    dirty: TileSet,
    /// The client's current desktop size and the guest's current screen size.
    size: (u32, u32),
    screen: (u32, u32),
    encoding: i32,
    format: PixelFormat,
    quality: Option<u8>,
    compression: u32,
    desktop_size: bool,
    extended_desktop_size: bool,
    /// The client takes ExtendedDesktopSize and has yet to be told the screen layout.
    layout_due: bool,
    /// Acknowledge QEMU extended key events with a pseudo-rectangle in the next update.
    extended_key_due: bool,
    fence: bool,
    continuous_updates: bool,
    /// The answer to a client's SetDesktopSize, owed in the next update.
    desktop_size_reply: bool,
    /// The keys the client holds down, by HID usage.
    keys: Vec<u8>,
    buttons: u8,
    /// Where its pointer last was, as handed to the input.
    pointer: (u16, u16),
}

impl Client {
    fn lock(&self) -> MutexGuard<'_, ClientState> {
        lock(&self.state)
    }

    /// The screen is `width` x `height` (`resized` if that is new), and `tiles` changed
    /// (None: all of it).
    fn changed(&self, width: u32, height: u32, resized: bool, tiles: Option<&TileSet>) {
        let mut state = self.lock();
        state.screen = (width, height);
        match tiles {
            Some(tiles) if !resized => state.dirty.merge(tiles),
            _ => state.dirty = TileSet::full(width, height),
        }
        self.wake.notify_all();
    }

    fn close(&self) {
        self.lock().closed = true;
        self.wake.notify_all();
    }
}

fn read_exact<const N: usize>(stream: &mut UnixStream) -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// The handshake, then the client's messages until it leaves.
fn serve(shared: &Arc<Shared>, mut stream: UnixStream) -> io::Result<()> {
    stream.write_all(b"RFB 003.008\n")?;
    let version: [u8; 12] = read_exact(&mut stream)?;
    let minor = match &version {
        b"RFB 003.008\n" => 8,
        b"RFB 003.007\n" => 7,
        b"RFB 003.003\n" => 3,
        // Use the 3.8 handshake for any other RFB 003.x version.
        _ if version.starts_with(b"RFB 003.") => 8,
        _ => return Err(invalid("not an RFB client")),
    };
    // Security: none. Whoever reaches the socket is the console's user.
    if minor == 3 {
        stream.write_all(&1u32.to_be_bytes())?;
    } else {
        stream.write_all(&[1, 1])?;
        let [chosen] = read_exact(&mut stream)?;
        if chosen != 1 {
            return Err(invalid("the client chose a security type not offered"));
        }
        if minor == 8 {
            stream.write_all(&0u32.to_be_bytes())?;
        }
    }
    // ClientInit: shared or not, every client shares the screen.
    let [_shared] = read_exact(&mut stream)?;
    let (width, height) = {
        let frame = shared
            .frame
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (frame.width, frame.height)
    };
    let mut init = Vec::new();
    init.extend_from_slice(&(width as u16).to_be_bytes());
    init.extend_from_slice(&(height as u16).to_be_bytes());
    init.extend_from_slice(&PixelFormat::SERVER.encode());
    init.extend_from_slice(&(shared.name.len() as u32).to_be_bytes());
    init.extend_from_slice(shared.name.as_bytes());
    stream.write_all(&init)?;

    let client = Arc::new(Client {
        state: Mutex::new(ClientState {
            closed: false,
            replies: Vec::new(),
            request: None,
            continuous: None,
            dirty: TileSet::full(width, height),
            size: (width, height),
            screen: (width, height),
            encoding: encode::RAW,
            format: PixelFormat::SERVER,
            quality: None,
            compression: 1,
            desktop_size: false,
            extended_desktop_size: false,
            layout_due: false,
            extended_key_due: false,
            fence: false,
            continuous_updates: false,
            desktop_size_reply: false,
            keys: Vec::new(),
            buttons: 0,
            pointer: (0, 0),
        }),
        wake: Condvar::new(),
    });
    let writer = {
        let shared = shared.clone();
        let client = client.clone();
        let stream = stream.try_clone()?;
        std::thread::Builder::new()
            .name("vnc-writer".into())
            .spawn(move || write_updates(&shared, &client, stream))?
    };
    {
        let mut clients = lock(&shared.clients);
        clients.push(client.clone());
        shared.arrived.notify_all();
    }
    let result = read_messages(shared, &client, &mut stream);
    lock(&shared.clients).retain(|c| !Arc::ptr_eq(c, &client));
    client.close();
    release(shared, &client);
    // The writer may be blocked on a client that stopped reading.
    let _ = stream.shutdown(Shutdown::Both);
    let _ = writer.join();
    result
}

fn read_messages(shared: &Shared, client: &Client, stream: &mut UnixStream) -> io::Result<()> {
    loop {
        let [kind] = read_exact(stream)?;
        match kind {
            // SetPixelFormat
            0 => {
                let raw: [u8; 19] = read_exact(stream)?;
                let mut format = [0u8; 16];
                format.copy_from_slice(&raw[3..]);
                let format = PixelFormat::parse(&format)
                    .ok_or_else(|| invalid("a pixel format other than true colour"))?;
                let mut state = client.lock();
                state.format = format;
                // Resend the screen in the new pixel format.
                let (w, h) = state.screen;
                state.dirty = TileSet::full(w, h);
            }
            // SetEncodings
            2 => {
                let [_, high, low] = read_exact(stream)?;
                let count = u16::from_be_bytes([high, low]);
                let mut encodings = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    encodings.push(i32::from_be_bytes(read_exact(stream)?));
                }
                set_encodings(&mut client.lock(), &encodings);
                client.wake.notify_all();
            }
            // FramebufferUpdateRequest
            3 => {
                let raw: [u8; 9] = read_exact(stream)?;
                let be = |i: usize| u32::from(u16::from_be_bytes([raw[i], raw[i + 1]]));
                let area = Rect::new(be(1), be(3), be(5), be(7));
                let mut state = client.lock();
                if raw[0] == 0 {
                    state.dirty.mark(area);
                }
                state.request = Some(match state.request {
                    // Both requests are answered by one update covering both.
                    Some(old) => {
                        let x = old.x.min(area.x);
                        let y = old.y.min(area.y);
                        Rect::new(
                            x,
                            y,
                            (old.x + old.w).max(area.x + area.w) - x,
                            (old.y + old.h).max(area.y + area.h) - y,
                        )
                    }
                    None => area,
                });
                client.wake.notify_all();
            }
            // KeyEvent
            4 => {
                let raw: [u8; 7] = read_exact(stream)?;
                let keysym = u32::from_be_bytes([raw[3], raw[4], raw[5], raw[6]]);
                if let Some(usage) = keymap::keysym_to_usage(keysym) {
                    key(shared, client, usage, raw[0] != 0);
                }
            }
            // PointerEvent
            5 => {
                let raw: [u8; 5] = read_exact(stream)?;
                let mask = raw[0];
                let x = u32::from(u16::from_be_bytes([raw[1], raw[2]]));
                let y = u32::from(u16::from_be_bytes([raw[3], raw[4]]));
                // Clients that cannot resize keep their original desktop coordinates.
                let (width, height) = {
                    let state = client.lock();
                    if state.size.0 == 0 {
                        state.screen
                    } else {
                        state.size
                    }
                };
                pointer(shared, client, mask, x, y, width, height);
            }
            // ClientCutText: the guest has no clipboard to give it to.
            6 => {
                let raw: [u8; 7] = read_exact(stream)?;
                let len = u32::from_be_bytes([raw[3], raw[4], raw[5], raw[6]]);
                if len > MAX_CUT_TEXT {
                    return Err(invalid("clipboard text too long"));
                }
                io::copy(&mut (&mut *stream).take(u64::from(len)), &mut io::sink())?;
            }
            // EnableContinuousUpdates
            END_OF_CONTINUOUS_UPDATES => {
                let raw: [u8; 9] = read_exact(stream)?;
                let be = |i: usize| u32::from(u16::from_be_bytes([raw[i], raw[i + 1]]));
                let mut state = client.lock();
                if raw[0] != 0 {
                    state.continuous = Some(Rect::new(be(1), be(3), be(5), be(7)));
                } else {
                    state.continuous = None;
                    state.replies.push(END_OF_CONTINUOUS_UPDATES);
                }
                client.wake.notify_all();
            }
            // ClientFence: answered in order with what precedes it.
            248 => {
                let raw: [u8; 8] = read_exact(stream)?;
                let flags = u32::from_be_bytes([raw[3], raw[4], raw[5], raw[6]]);
                let len = usize::from(raw[7]);
                if len > 64 {
                    return Err(invalid("fence payload too long"));
                }
                let mut payload = vec![0u8; len];
                stream.read_exact(&mut payload)?;
                if flags & FENCE_REQUEST != 0 {
                    let mut state = client.lock();
                    fence(&mut state.replies, flags & FENCE_FLAGS, &payload);
                    client.wake.notify_all();
                }
            }
            // SetDesktopSize: the guest sets its own resolution.
            251 => {
                let raw: [u8; 7] = read_exact(stream)?;
                for _ in 0..raw[5] {
                    let _screen: [u8; 16] = read_exact(stream)?;
                }
                let mut state = client.lock();
                if state.extended_desktop_size {
                    state.desktop_size_reply = true;
                    client.wake.notify_all();
                }
            }
            // QEMU client message
            255 => {
                let [subtype] = read_exact(stream)?;
                if subtype != 0 {
                    return Err(invalid("an unknown QEMU client message"));
                }
                let raw: [u8; 10] = read_exact(stream)?;
                let down = u16::from_be_bytes([raw[0], raw[1]]) != 0;
                let keysym = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
                let keycode = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]);
                if let Some(usage) =
                    keymap::qnum_to_usage(keycode).or_else(|| keymap::keysym_to_usage(keysym))
                {
                    key(shared, client, usage, down);
                }
            }
            other => return Err(invalid(&format!("unknown message type {other}"))),
        }
    }
}

fn fence(out: &mut Vec<u8>, flags: u32, payload: &[u8]) {
    out.extend_from_slice(&[248, 0, 0, 0]);
    out.extend_from_slice(&flags.to_be_bytes());
    out.push(payload.len() as u8);
    out.extend_from_slice(payload);
}

fn set_encodings(state: &mut ClientState, encodings: &[i32]) {
    state.encoding = encodings
        .iter()
        .copied()
        .find(|e| matches!(*e, encode::RAW | encode::TIGHT | encode::ZRLE))
        .unwrap_or(encode::RAW);
    state.quality = None;
    let mut extended_key = false;
    let (desktop_size, extended_desktop_size) = (state.desktop_size, state.extended_desktop_size);
    state.desktop_size = false;
    state.extended_desktop_size = false;
    for &encoding in encodings {
        match encoding {
            PSEUDO_DESKTOP_SIZE => state.desktop_size = true,
            PSEUDO_EXTENDED_DESKTOP_SIZE => state.extended_desktop_size = true,
            PSEUDO_QEMU_EXTENDED_KEY => extended_key = true,
            PSEUDO_FENCE if !state.fence => {
                // Announce fences with one the client answers.
                state.fence = true;
                fence(&mut state.replies, FENCE_REQUEST, &[]);
            }
            PSEUDO_CONTINUOUS_UPDATES if !state.continuous_updates => {
                // Announce continuous updates by ending them.
                state.continuous_updates = true;
                state.replies.push(END_OF_CONTINUOUS_UPDATES);
            }
            e if PSEUDO_QUALITY.contains(&e) => state.quality = Some((e + 32) as u8),
            e if PSEUDO_COMPRESSION.contains(&e) => state.compression = (e + 256) as u32,
            _ => {}
        }
    }
    if state.extended_desktop_size && !extended_desktop_size {
        state.layout_due = true;
    }
    // A client newly able to follow the screen's size learns it with the next update.
    if (state.desktop_size && !desktop_size) || state.layout_due {
        state.size = (0, 0);
    }
    state.extended_key_due = extended_key;
}

/// Hand a key event to the input.
fn key(shared: &Shared, client: &Client, usage: u8, down: bool) {
    {
        let mut state = client.lock();
        state.keys.retain(|held| *held != usage);
        if down {
            state.keys.push(usage);
        }
    }
    shared.input.key(usage, down);
}

/// Release keys and buttons on disconnect. Otherwise a key could keep repeating or
/// a held Ctrl could affect what the next client types.
fn release(shared: &Shared, client: &Client) {
    let (keys, buttons, (x, y)) = {
        let mut state = client.lock();
        (
            std::mem::take(&mut state.keys),
            std::mem::take(&mut state.buttons),
            state.pointer,
        )
    };
    for usage in keys {
        shared.input.key(usage, false);
    }
    if buttons != 0 {
        shared.input.pointer(x, y, 0, 0);
    }
}

/// Hand a PointerEvent to the input: `x`, `y` on a `width` x `height` screen, RFB's buttons
/// (1 left, 2 middle, 4 right, 8 and 16 the wheel up and down).
fn pointer(shared: &Shared, client: &Client, mask: u8, x: u32, y: u32, width: u32, height: u32) {
    let scale = |v: u32, size: u32| {
        let v = u64::from(v.min(size.saturating_sub(1)));
        (v * 0x7fff / u64::from(size.saturating_sub(1).max(1))) as u16
    };
    let buttons = (mask & 1) | ((mask & 4) >> 1) | ((mask & 2) << 1);
    let (x, y) = (scale(x, width), scale(y, height));
    let pressed = {
        let mut state = client.lock();
        let pressed = mask & !state.buttons;
        state.buttons = mask;
        state.pointer = (x, y);
        pressed
    };
    let wheel = i8::from(pressed & 8 != 0) - i8::from(pressed & 16 != 0);
    shared.input.pointer(x, y, buttons, wheel);
}

/// What one pass of the writer sends.
struct Job {
    replies: Vec<u8>,
    rects: Vec<Rect>,
    /// New dimensions and resize pseudo-encoding. The resize must come last in the update
    /// (RFC 6143, 7.8.2), so send pixel rectangles in a later update.
    resize: Option<(u32, u32, i32)>,
    desktop_size_reply: Option<(u32, u32)>,
    extended_key: bool,
    encoder: (i32, PixelFormat, Option<u8>, u32),
}

impl ClientState {
    /// The next thing to send, if anything is due.
    fn job(&mut self) -> Option<Job> {
        let area = self.request.or(self.continuous);
        let resize_due = self.size != self.screen
            && (self.desktop_size || self.extended_desktop_size || self.layout_due);
        let update_due = area.is_some_and(|area| {
            resize_due
                || self.extended_key_due
                || self.desktop_size_reply
                || self.dirty.touches(area)
        });
        if !update_due {
            if self.replies.is_empty() {
                return None;
            }
            return Some(Job {
                replies: std::mem::take(&mut self.replies),
                rects: Vec::new(),
                resize: None,
                desktop_size_reply: None,
                extended_key: false,
                encoder: (self.encoding, self.format, self.quality, self.compression),
            });
        }
        let area = area?;
        let resize = resize_due.then(|| {
            self.size = self.screen;
            self.layout_due = false;
            // A client resizing drops what it had.
            self.dirty = TileSet::full(self.screen.0, self.screen.1);
            let pseudo = if self.extended_desktop_size {
                PSEUDO_EXTENDED_DESKTOP_SIZE
            } else {
                PSEUDO_DESKTOP_SIZE
            };
            (self.screen.0, self.screen.1, pseudo)
        });
        let rects = if resize.is_some() {
            Vec::new()
        } else {
            // Whole tiles of the screen, which a client that kept its size may not hold.
            let (w, h) = self.size;
            self.dirty
                .take(area.clip(w, h))
                .into_iter()
                .map(|rect| rect.clip(w, h))
                .filter(|rect| !rect.is_empty())
                .collect()
        };
        self.request = None;
        let desktop_size_reply = std::mem::take(&mut self.desktop_size_reply).then_some(self.size);
        Some(Job {
            replies: std::mem::take(&mut self.replies),
            rects,
            resize,
            desktop_size_reply,
            extended_key: std::mem::take(&mut self.extended_key_due),
            encoder: (self.encoding, self.format, self.quality, self.compression),
        })
    }
}

fn desktop_size_rect(
    width: u32,
    height: u32,
    pseudo: i32,
    reason: u32,
    status: u32,
    out: &mut Vec<u8>,
) {
    encode::rect_header(Rect::new(reason, status, width, height), pseudo, out);
    if pseudo == PSEUDO_EXTENDED_DESKTOP_SIZE {
        // One screen, id 0, covering the desktop.
        out.extend_from_slice(&[1, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(width as u16).to_be_bytes());
        out.extend_from_slice(&(height as u16).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
    }
}

fn write_updates(shared: &Shared, client: &Client, mut stream: UnixStream) {
    let mut encoder = Encoder::new();
    loop {
        let job = {
            let mut state = client.lock();
            loop {
                if state.closed {
                    return;
                }
                if let Some(job) = state.job() {
                    break job;
                }
                state = client
                    .wake
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        };
        (
            encoder.encoding,
            encoder.format,
            encoder.quality,
            encoder.compression,
        ) = job.encoder;
        let mut out = job.replies;
        let count = job.rects.len()
            + usize::from(job.resize.is_some())
            + usize::from(job.desktop_size_reply.is_some())
            + usize::from(job.extended_key);
        if count > 0 {
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(&(count.min(usize::from(u16::MAX)) as u16).to_be_bytes());
            if job.extended_key {
                encode::rect_header(Rect::new(0, 0, 0, 0), PSEUDO_QEMU_EXTENDED_KEY, &mut out);
            }
            if let Some((w, h)) = job.desktop_size_reply {
                // Requested by the client (1), and prohibited (1).
                desktop_size_rect(w, h, PSEUDO_EXTENDED_DESKTOP_SIZE, 1, 1, &mut out);
            }
            if let Some((w, h, pseudo)) = job.resize {
                desktop_size_rect(w, h, pseudo, 0, 0, &mut out);
            }
            let frame = shared
                .frame
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for rect in job.rects {
                // Send black if the frame shrank and the rectangle no longer fits.
                let inside = rect.clip(frame.width, frame.height);
                if inside == rect {
                    encoder.encode(&frame, rect, &mut out);
                } else {
                    let black = Frame::new(rect.x + rect.w, rect.y + rect.h);
                    encoder.encode(&black, rect, &mut out);
                }
            }
        }
        if stream.write_all(&out).is_err() {
            let _ = stream.shutdown(Shutdown::Both);
            client.close();
            return;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::encode::tests::Decoder;
    use crate::tests::NOVNC;

    /// A 4-byte-per-pixel framebuffer the test draws into, with the pages it wrote.
    struct FakeScreen {
        memory: Mutex<Vec<u8>>,
        mode: Mutex<Option<ScreenMode>>,
        written: Mutex<Vec<u64>>,
    }

    impl FakeScreen {
        fn new(width: u32, height: u32) -> Arc<FakeScreen> {
            let screen = Arc::new(FakeScreen {
                memory: Mutex::new(vec![0; 16 << 20]),
                mode: Mutex::new(None),
                written: Mutex::new(Vec::new()),
            });
            screen.set_mode(width, height);
            screen
        }

        fn set_mode(&self, width: u32, height: u32) {
            *lock(&self.mode) = Some(ScreenMode {
                width,
                height,
                stride: width * 4,
                bytes_per_pixel: 4,
                offset: 0,
                big_endian: false,
            });
        }

        fn draw(&self, x: u32, y: u32, w: u32, h: u32, rgb: u32) {
            let mode = lock(&self.mode).unwrap();
            let mut memory = lock(&self.memory);
            let mut written = lock(&self.written);
            for py in y..y + h {
                for px in x..x + w {
                    let at = (py * mode.stride + px * 4) as usize;
                    memory[at..at + 4].copy_from_slice(&rgb.to_le_bytes());
                    let page = at / PAGE;
                    if written.len() <= page / 64 {
                        written.resize(page / 64 + 1, 0);
                    }
                    written[page / 64] |= 1 << (page % 64);
                }
            }
        }
    }

    impl Screen for FakeScreen {
        fn mode(&self) -> Option<ScreenMode> {
            *lock(&self.mode)
        }

        fn read(&self, offset: usize, out: &mut [u8]) -> usize {
            let memory = lock(&self.memory);
            let len = out.len().min(memory.len() - offset);
            out[..len].copy_from_slice(&memory[offset..offset + len]);
            len
        }

        fn written(&self, pages: &mut Vec<u64>) -> bool {
            *pages = std::mem::take(&mut *lock(&self.written));
            true
        }
    }

    #[derive(Default)]
    struct FakeInput(Mutex<Vec<String>>);

    impl Input for FakeInput {
        fn key(&self, usage: u8, down: bool) {
            lock(&self.0).push(format!("key {usage:#04x} {down}"));
        }

        fn pointer(&self, x: u16, y: u16, buttons: u8, wheel: i8) {
            lock(&self.0).push(format!("pointer {x} {y} {buttons} {wheel}"));
        }
    }

    /// A test client: the handshake done, noVNC's pixel format set.
    struct TestClient {
        stream: UnixStream,
        decoder: Decoder,
        frame: Frame,
    }

    impl TestClient {
        fn connect(server: &Server, encodings: &[i32]) -> TestClient {
            let (ours, theirs) = UnixStream::pair().unwrap();
            ours.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            server.connect(theirs);
            let mut stream = ours;
            let version: [u8; 12] = read_exact(&mut stream).unwrap();
            assert_eq!(&version, b"RFB 003.008\n");
            stream.write_all(b"RFB 003.008\n").unwrap();
            assert_eq!(read_exact::<2>(&mut stream).unwrap(), [1, 1]);
            stream.write_all(&[1]).unwrap();
            assert_eq!(read_exact::<4>(&mut stream).unwrap(), [0; 4]);
            stream.write_all(&[1]).unwrap();
            let init: [u8; 24] = read_exact(&mut stream).unwrap();
            let width = u32::from(u16::from_be_bytes([init[0], init[1]]));
            let height = u32::from(u16::from_be_bytes([init[2], init[3]]));
            let name_len = u32::from_be_bytes([init[20], init[21], init[22], init[23]]);
            let mut name = vec![0; name_len as usize];
            stream.read_exact(&mut name).unwrap();
            assert_eq!(name, b"test-vm");
            let mut set_format = vec![0, 0, 0, 0];
            set_format.extend_from_slice(&NOVNC.encode());
            stream.write_all(&set_format).unwrap();
            let mut set_encodings = vec![2, 0];
            set_encodings.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
            for e in encodings {
                set_encodings.extend_from_slice(&e.to_be_bytes());
            }
            stream.write_all(&set_encodings).unwrap();
            TestClient {
                stream,
                decoder: Decoder::new(),
                frame: Frame::new(width, height),
            }
        }

        fn read_vec(&mut self, len: usize) -> Vec<u8> {
            let mut data = vec![0; len];
            self.stream.read_exact(&mut data).unwrap();
            data
        }

        /// Tight's compact length, appended to `data` as read.
        fn read_compact(&mut self, data: &mut Vec<u8>) -> usize {
            let mut len = 0;
            for i in 0..3 {
                let [byte] = read_exact(&mut self.stream).unwrap();
                data.push(byte);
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
            self.stream.write_all(&msg).unwrap();
        }

        /// Read through the next update and return its pseudo-encodings.
        fn update(&mut self) -> Vec<i32> {
            let mut pseudo = Vec::new();
            loop {
                let [kind] = read_exact(&mut self.stream).unwrap();
                match kind {
                    0 => break,
                    150 => continue,
                    248 => {
                        let raw: [u8; 8] = read_exact(&mut self.stream).unwrap();
                        let mut payload = vec![0; usize::from(raw[7])];
                        self.stream.read_exact(&mut payload).unwrap();
                    }
                    other => panic!("server message {other}"),
                }
            }
            let [_, high, low] = read_exact(&mut self.stream).unwrap();
            let mut resized = false;
            for _ in 0..u16::from_be_bytes([high, low]) {
                let header: [u8; 12] = read_exact(&mut self.stream).unwrap();
                let encoding = i32::from_be_bytes([header[8], header[9], header[10], header[11]]);
                let be = |i: usize| u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
                assert!(!resized, "a rectangle after a resize");
                resized = matches!(encoding, PSEUDO_DESKTOP_SIZE);
                match encoding {
                    PSEUDO_DESKTOP_SIZE => {
                        self.frame = Frame::new(be(4), be(6));
                        pseudo.push(encoding);
                    }
                    PSEUDO_EXTENDED_DESKTOP_SIZE => {
                        let screens: [u8; 4] = read_exact(&mut self.stream).unwrap();
                        for _ in 0..screens[0] {
                            let _: [u8; 16] = read_exact(&mut self.stream).unwrap();
                        }
                        if be(0) == 0 {
                            self.frame = Frame::new(be(4), be(6));
                        }
                        pseudo.push(encoding);
                    }
                    PSEUDO_QEMU_EXTENDED_KEY => pseudo.push(encoding),
                    _ => {
                        let data = self.read_rect(header);
                        self.decoder.decode(&data, &mut self.frame);
                    }
                }
            }
            pseudo
        }
    }

    fn server(screen: &Arc<FakeScreen>) -> (Server, Arc<FakeInput>) {
        let input = Arc::new(FakeInput::default());
        let server = Server::start(screen.clone(), input.clone(), "test-vm").unwrap();
        (server, input)
    }

    fn expected(screen: &FakeScreen) -> Vec<u32> {
        let mode = screen.mode().unwrap();
        let memory = lock(&screen.memory);
        (0..mode.height)
            .flat_map(|y| (0..mode.width).map(move |x| (x, y)))
            .map(|(x, y)| {
                let at = (y * mode.stride + x * 4) as usize;
                u32::from_le_bytes([memory[at], memory[at + 1], memory[at + 2], 0])
            })
            .collect()
    }

    #[test]
    fn a_client_sees_the_screen_and_then_only_what_changes() {
        let screen = FakeScreen::new(200, 100);
        screen.draw(10, 10, 50, 20, 0x00_ff_00_00);
        let (server, _) = server(&screen);
        // The server should pick ZRLE, the first supported encoding the client lists.
        let mut client =
            TestClient::connect(&server, &[encode::ZRLE, encode::RAW, PSEUDO_DESKTOP_SIZE]);
        client.request(false);
        // The server starts at 640x480 until the capture finds the guest's 200x100.
        client.update();
        while (client.frame.width, client.frame.height) != (200, 100)
            || client.frame.pixels != expected(&screen)
        {
            client.request(true);
            client.update();
        }
        screen.draw(150, 70, 5, 5, 0x00_00_00_ff);
        client.request(true);
        let mut rects = 0;
        while client.frame.pixels != expected(&screen) {
            client.update();
            rects += 1;
            client.request(true);
        }
        assert!(rects <= 2);
    }

    #[test]
    fn a_client_connects_over_tcp() {
        let (server, _input) = server(&FakeScreen::new(64, 32));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        server.listen_tcp(listener).unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut version = [0; 12];
        stream.read_exact(&mut version).unwrap();
        assert_eq!(&version, b"RFB 003.008\n");
        stream.write_all(&version).unwrap();
        let mut security = [0; 2];
        stream.read_exact(&mut security).unwrap();
        assert_eq!(security, [1, 1]);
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
        assert!(first.contains(&PSEUDO_EXTENDED_DESKTOP_SIZE));
        assert!(first.contains(&PSEUDO_QEMU_EXTENDED_KEY));
        screen.set_mode(400, 300);
        screen.draw(0, 0, 400, 300, 0x00_12_34_56);
        loop {
            client.request(true);
            client.update();
            if (client.frame.width, client.frame.height) == (400, 300)
                && client.frame.pixels == expected(&screen)
            {
                break;
            }
        }
    }

    #[test]
    fn a_client_that_cannot_resize_gets_nothing_past_its_size() {
        let screen = FakeScreen::new(200, 100);
        let (server, _) = server(&screen);
        // Reconnect until the initial desktop size matches the captured screen.
        let mut client = loop {
            let client = TestClient::connect(&server, &[encode::RAW]);
            if (client.frame.width, client.frame.height) == (200, 100) {
                break client;
            }
            std::thread::sleep(FRAME_INTERVAL);
        };
        screen.set_mode(400, 300);
        screen.draw(0, 0, 400, 300, 0x00_12_34_56);
        // The decoder panics on a rectangle outside its frame.
        while !client.frame.pixels.iter().all(|p| *p == 0x12_34_56) {
            client.request(true);
            client.update();
        }
    }

    #[test]
    fn a_client_that_leaves_releases_what_it_holds() {
        let screen = FakeScreen::new(64, 32);
        let (server, input) = server(&screen);
        let mut client = TestClient::connect(&server, &[encode::RAW]);
        // Left Ctrl, then a click held at the top left.
        let mut ctrl = vec![4, 1, 0, 0];
        ctrl.extend_from_slice(&0xffe3u32.to_be_bytes());
        client.stream.write_all(&ctrl).unwrap();
        client.stream.write_all(&[5, 1, 0, 0, 0, 0]).unwrap();
        drop(client);
        let started = Instant::now();
        while lock(&input.0).len() < 4 && started.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            *lock(&input.0),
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
        let screen = FakeScreen::new(641, 481);
        let (server, input) = server(&screen);
        let mut client = TestClient::connect(&server, &[encode::RAW, PSEUDO_DESKTOP_SIZE]);
        // Pointer positions are in the client's desktop: wait until it is the guest's.
        while (client.frame.width, client.frame.height) != (641, 481) {
            client.request(true);
            client.update();
        }
        // QEMU extended key event: A pressed by scancode 0x10 (a French A, keysym 'a').
        let mut key = vec![255, 0, 0, 1];
        key.extend_from_slice(&0x61u32.to_be_bytes());
        key.extend_from_slice(&0x10u32.to_be_bytes());
        client.stream.write_all(&key).unwrap();
        // A plain KeyEvent: Escape released.
        let mut plain = vec![4, 0, 0, 0];
        plain.extend_from_slice(&0xff1bu32.to_be_bytes());
        client.stream.write_all(&plain).unwrap();
        // Right button at the bottom right, then a wheel notch up at the middle.
        client
            .stream
            .write_all(&[5, 4, 0x02, 0x80, 0x01, 0xe0])
            .unwrap();
        client
            .stream
            .write_all(&[5, 8, 0x01, 0x40, 0x00, 0xf0])
            .unwrap();
        client
            .stream
            .write_all(&[5, 0, 0x01, 0x40, 0x00, 0xf0])
            .unwrap();
        client.request(false);
        client.update();
        assert_eq!(
            *lock(&input.0),
            [
                "key 0x14 true",
                "key 0x29 false",
                "pointer 32767 32767 2 0",
                "pointer 16383 16383 0 1",
                "pointer 16383 16383 0 0",
            ]
        );
    }

    #[test]
    fn fences_are_answered_and_continuous_updates_flow_without_requests() {
        let screen = FakeScreen::new(128, 64);
        let (server, _) = server(&screen);
        let mut client = TestClient::connect(
            &server,
            &[
                encode::RAW,
                PSEUDO_DESKTOP_SIZE,
                PSEUDO_FENCE,
                PSEUDO_CONTINUOUS_UPDATES,
            ],
        );
        // The server's own fence and end of continuous updates come first.
        let [kind] = read_exact(&mut client.stream).unwrap();
        assert_eq!(kind, 248);
        let fence: [u8; 8] = read_exact(&mut client.stream).unwrap();
        assert_eq!(
            u32::from_be_bytes([fence[3], fence[4], fence[5], fence[6]]),
            FENCE_REQUEST
        );
        let [kind] = read_exact(&mut client.stream).unwrap();
        assert_eq!(kind, END_OF_CONTINUOUS_UPDATES);
        let mut msg = vec![248, 0, 0, 0];
        msg.extend_from_slice(&(FENCE_REQUEST | 1).to_be_bytes());
        msg.extend_from_slice(&[2, 0xab, 0xcd]);
        client.stream.write_all(&msg).unwrap();
        let reply: [u8; 11] = read_exact(&mut client.stream).unwrap();
        assert_eq!(reply, [248, 0, 0, 0, 0, 0, 0, 1, 2, 0xab, 0xcd]);
        client
            .stream
            .write_all(&[150, 1, 0, 0, 0, 0, 0, 128, 0, 64])
            .unwrap();
        screen.draw(0, 0, 10, 10, 0x00_ff_ff_ff);
        while client.frame.pixels != expected(&screen) {
            client.update();
        }
    }

    #[test]
    fn written_pages_map_to_their_lines() {
        let screen = FakeScreen::new(1024, 16);
        let (server, _) = server(&screen);
        let mut capture = Capture {
            shared: server.shared.clone(),
            mode: None,
            pages: Vec::new(),
            line: Vec::new(),
            pixels: Vec::new(),
        };
        let mode = screen.mode().unwrap();
        // A line is 4096 bytes, one page: pages 3 and 5 are lines 3 and 5.
        *lock(&screen.written) = vec![0b10_1000];
        let lines = capture.written_lines(&mode);
        let marked: Vec<usize> = (0..16).filter(|y| lines[*y]).collect();
        assert_eq!(marked, [3, 5]);
    }
}
