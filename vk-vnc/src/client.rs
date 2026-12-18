//! What a client negotiated and requested, shared by its reader and writer threads.

use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use crate::encode::{self, Settings};
use crate::frame::{Rect, TileSet};
use crate::server::{invalid, lock};

/// Maximum number of reply bytes queued for one client.
const MAX_REPLIES: usize = 64 << 10;
/// Maximum number of pixel rectangles in one update. Reserve one slot in the 16-bit
/// count for the acknowledgement of QEMU extended key events.
const MAX_RECTS: usize = u16::MAX as usize - 1;

pub const PSEUDO_DESKTOP_SIZE: i32 = -223;
pub const PSEUDO_EXTENDED_DESKTOP_SIZE: i32 = -308;
pub const PSEUDO_QEMU_EXTENDED_KEY: i32 = -258;
pub const PSEUDO_FENCE: i32 = -312;
pub const PSEUDO_CONTINUOUS_UPDATES: i32 = -313;
const PSEUDO_QUALITY: std::ops::RangeInclusive<i32> = -32..=-23;
const PSEUDO_COMPRESSION: std::ops::RangeInclusive<i32> = -256..=-247;

pub const FENCE: u8 = 248;
pub const FENCE_REQUEST: u32 = 1 << 31;
/// Wait for earlier messages to take effect before answering the fence.
pub const FENCE_BLOCK_BEFORE: u32 = 1;
/// Send the fence reply before processing later messages.
pub const FENCE_BLOCK_AFTER: u32 = 1 << 1;
/// Make the next message take effect at the same time as the fence reply.
pub const FENCE_SYNC_NEXT: u32 = 1 << 2;
pub const MAX_FENCE_PAYLOAD: usize = 64;
pub const END_OF_CONTINUOUS_UPDATES: u8 = 150;

/// A fence request that the server has to answer.
pub struct Fence {
    pub flags: u32,
    pub payload: Vec<u8>,
}

pub struct Client {
    state: Mutex<ClientState>,
    /// Wakes the client's writer when there may be something to send, and its reader when the
    /// writer has sent something.
    wake: Condvar,
}

pub struct ClientState {
    closed: bool,
    /// Send these replies before the next framebuffer update.
    replies: Vec<u8>,
    /// The screen region covered by pending update requests.
    request: Option<Rect>,
    /// The region subscribed to continuous updates, or None when disabled.
    continuous: Option<Rect>,
    /// Send replies but no updates while a message takes effect in step with a fence.
    hold_updates: bool,
    /// How many jobs the writer has started and finished.
    started: u64,
    finished: u64,
    /// The tiles of the client's desktop that the client still needs.
    dirty: TileSet,
    /// The dimensions of the client's desktop. Clients with a fixed desktop show the
    /// top-left corner of a larger screen and fill unused space with black.
    desktop: (u32, u32),
    /// The dimensions of the guest's screen.
    screen: (u32, u32),
    settings: Settings,
    desktop_size: bool,
    extended_desktop_size: bool,
    /// The client supports ExtendedDesktopSize and is waiting for the screen layout.
    layout_due: bool,
    /// Acknowledge QEMU extended key events with a pseudo-rectangle in the next update.
    extended_key_due: bool,
    fence: bool,
    continuous_updates: bool,
    /// How many times a thread waited for a change.
    #[cfg(test)]
    waits: usize,
}

/// What one pass of the writer sends.
pub struct Job {
    pub replies: Vec<u8>,
    pub update: Option<Update>,
    pub settings: Settings,
}

#[derive(Debug, Default, PartialEq)]
pub struct Update {
    /// Encoded pseudo-rectangles and their count. They precede the pixel rectangles.
    pub pseudo: Vec<u8>,
    pub pseudo_count: usize,
    /// The areas whose pixels follow.
    pub rects: Vec<Rect>,
}

impl Client {
    /// A client whose desktop has the dimensions of the guest's screen.
    pub fn new(width: u32, height: u32) -> Client {
        Client {
            state: Mutex::new(ClientState {
                closed: false,
                replies: Vec::new(),
                request: None,
                continuous: None,
                hold_updates: false,
                started: 0,
                finished: 0,
                dirty: TileSet::full(width, height),
                desktop: (width, height),
                screen: (width, height),
                settings: Settings::DEFAULT,
                desktop_size: false,
                extended_desktop_size: false,
                layout_due: false,
                extended_key_due: false,
                fence: false,
                continuous_updates: false,
                #[cfg(test)]
                waits: 0,
            }),
            wake: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, ClientState> {
        lock(&self.state)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, ClientState>) -> MutexGuard<'a, ClientState> {
        #[cfg(test)]
        let state = {
            let mut state = state;
            state.waits = state.waits.saturating_add(1);
            state
        };
        self.wake
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Change the client's state, then wake its writer.
    pub fn update<T>(&self, change: impl FnOnce(&mut ClientState) -> T) -> T {
        let result = change(&mut self.lock());
        self.wake.notify_all();
        result
    }

    /// The dimensions of the client's desktop.
    pub fn desktop(&self) -> (u32, u32) {
        self.lock().desktop
    }

    /// The dimensions of the guest's screen.
    pub fn screen(&self) -> (u32, u32) {
        self.lock().screen
    }

    /// Stop the client's writer. Return false if the client was closed before.
    pub fn close(&self) -> bool {
        self.update(|state| !std::mem::replace(&mut state.closed, true))
    }

    /// Wait for the next replies and update to send. Return None once the client is closed.
    pub fn next_job(&self) -> Option<Job> {
        let mut state = self.lock();
        loop {
            if state.closed {
                return None;
            }
            if let Some(job) = state.job() {
                return Some(job);
            }
            state = self.wait(state);
        }
    }

    /// The next job, or None if the writer would wait.
    #[cfg(test)]
    pub fn try_job(&self) -> Option<Job> {
        self.lock().job()
    }

    /// Record that the writer sent the last job.
    pub fn job_sent(&self) {
        self.update(|state| state.finished = state.started);
    }

    /// Wait until the writer has sent the updates due for earlier requests. An incremental
    /// request can stay pending forever if its area does not change and no layout report or key
    /// event acknowledgement is due. Do not wait for such a request.
    pub fn wait_for_due_updates(&self) {
        let mut state = self.lock();
        // Only the reader adds requests, and the reader is waiting here.
        while !state.closed && state.request_due() {
            state = self.wait(state);
        }
        // The writer may still be sending the last of these updates.
        let target = state.started;
        while !state.closed && state.finished < target {
            state = self.wait(state);
        }
    }

    /// Answer `fence`. If the fence blocks the messages after it, wait until the answer is
    /// sent.
    pub fn answer(&self, fence: &Fence) -> io::Result<()> {
        // Clear the flags that the server does not support.
        let flags = fence.flags & (FENCE_BLOCK_BEFORE | FENCE_BLOCK_AFTER | FENCE_SYNC_NEXT);
        // The writer's next job sends all queued replies.
        let target = self.update(|state| {
            state.reply_fence(flags, &fence.payload)?;
            io::Result::Ok(state.started.saturating_add(1))
        })?;
        if flags & FENCE_BLOCK_AFTER != 0 {
            let mut state = self.lock();
            while !state.closed && state.finished < target {
                state = self.wait(state);
            }
        }
        Ok(())
    }

    /// Record the current screen dimensions and mark the changed tiles. Pass None for
    /// `tiles` when the entire screen changed.
    pub fn changed(&self, screen: (u32, u32), tiles: Option<&TileSet>) {
        self.update(|state| {
            state.screen = screen;
            match tiles {
                Some(tiles) => state.dirty.merge(tiles),
                None => state.dirty = state.whole_desktop(),
            }
        });
    }
}

impl ClientState {
    fn whole_desktop(&self) -> TileSet {
        TileSet::full(self.desktop.0, self.desktop.1)
    }

    /// Queue a reply unless it would exceed the queue limit.
    pub fn reply(&mut self, reply: &[u8]) -> io::Result<()> {
        if self.replies.len().saturating_add(reply.len()) > MAX_REPLIES {
            return Err(invalid(&format!(
                "The next VNC reply would exceed the {MAX_REPLIES}-byte queue limit. Read \
                 pending replies before sending more requests."
            )));
        }
        self.replies.extend_from_slice(reply);
        Ok(())
    }

    pub fn reply_fence(&mut self, flags: u32, payload: &[u8]) -> io::Result<()> {
        let mut out = vec![FENCE, 0, 0, 0];
        out.extend_from_slice(&flags.to_be_bytes());
        out.push(payload.len() as u8);
        out.extend_from_slice(payload);
        self.reply(&out)
    }

    /// Refuse a SetDesktopSize request, because the guest selects the resolution.
    pub fn refuse_desktop_size(&mut self) -> io::Result<()> {
        // Clients that do not support ExtendedDesktopSize cannot decode the refusal.
        if !self.extended_desktop_size {
            return Ok(());
        }
        // A FramebufferUpdate message with one rectangle.
        let mut out = vec![0, 0, 0, 1];
        // Reason 1 identifies a client request. Status 1 means the server refuses the resize.
        desktop_size_rect(self.desktop, PSEUDO_EXTENDED_DESKTOP_SIZE, 1, 1, &mut out);
        self.reply(&out)
    }

    pub fn set_format(&mut self, format: crate::pixel::PixelFormat) {
        self.settings.format = format;
        // Resend the screen in the new pixel format.
        self.dirty = self.whole_desktop();
    }

    /// Process an update request for `area`. A full request includes unchanged pixels.
    /// For clients that support ExtendedDesktopSize, a full request also asks for the
    /// screen layout.
    pub fn request(&mut self, area: Rect, incremental: bool) {
        if !incremental {
            self.dirty.mark(area);
            self.layout_due = self.extended_desktop_size;
        } else if self.continuous.is_some() {
            // The protocol ignores incremental requests during continuous updates.
            return;
        }
        // One update covering both areas answers both requests.
        self.request = Some(self.request.map_or(area, |pending| pending.union(area)));
    }

    /// Subscribe to continuous updates of `area`, or end them.
    pub fn set_continuous(&mut self, area: Option<Rect>) -> io::Result<()> {
        self.continuous = area;
        if area.is_none() {
            self.reply(&[END_OF_CONTINUOUS_UPDATES])?;
        }
        Ok(())
    }

    /// Hold updates back, or resume them.
    pub fn hold_updates(&mut self, hold: bool) {
        self.hold_updates = hold;
    }

    pub fn set_encodings(&mut self, encodings: &[i32]) -> io::Result<()> {
        // Reset the encoding, JPEG quality and compression level before applying the list.
        self.settings = Settings {
            format: self.settings.format,
            ..Settings::DEFAULT
        };
        if let Some(encoding) = encodings
            .iter()
            .find(|e| matches!(**e, encode::RAW | encode::TIGHT | encode::ZRLE))
        {
            self.settings.encoding = *encoding;
        }
        for &encoding in encodings {
            match encoding {
                PSEUDO_FENCE if !self.fence => {
                    // Send a fence request to announce fence support.
                    self.fence = true;
                    self.reply_fence(FENCE_REQUEST, &[])?;
                }
                PSEUDO_CONTINUOUS_UPDATES if !self.continuous_updates => {
                    // Send EndOfContinuousUpdates to announce support for continuous updates.
                    self.continuous_updates = true;
                    self.reply(&[END_OF_CONTINUOUS_UPDATES])?;
                }
                e if PSEUDO_QUALITY.contains(&e) => {
                    self.settings.quality = u8::try_from(e.saturating_add(32)).ok();
                }
                e if PSEUDO_COMPRESSION.contains(&e) => {
                    self.settings.compression = e.saturating_add(256).unsigned_abs();
                }
                _ => {}
            }
        }
        // Report the screen layout in the next update when the client first supports
        // ExtendedDesktopSize. A client that withdraws support must not get this report.
        let extended_desktop_size = encodings.contains(&PSEUDO_EXTENDED_DESKTOP_SIZE);
        self.layout_due = extended_desktop_size && (self.layout_due || !self.extended_desktop_size);
        self.extended_desktop_size = extended_desktop_size;
        self.desktop_size = encodings.contains(&PSEUDO_DESKTOP_SIZE);
        self.extended_key_due = encodings.contains(&PSEUDO_QEMU_EXTENDED_KEY);
        Ok(())
    }

    fn resize_due(&self) -> bool {
        (self.desktop_size || self.extended_desktop_size) && self.desktop != self.screen
    }

    fn is_dirty(&self, area: Option<Rect>) -> bool {
        area.is_some_and(|area| self.dirty.touches(area))
    }

    /// Whether there is something to send for a pending request or subscription for `area`.
    fn is_due(&self, area: Option<Rect>) -> bool {
        area.is_some()
            && (self.resize_due()
                || self.layout_due
                || self.extended_key_due
                || self.is_dirty(area))
    }

    fn request_due(&self) -> bool {
        self.is_due(self.request)
    }

    /// Whether the client asked for an update and there is something to send.
    fn update_due(&self) -> bool {
        self.request_due() || self.is_due(self.continuous)
    }

    /// Return the next pending replies and framebuffer update, or None if the writer should
    /// wait.
    fn job(&mut self) -> Option<Job> {
        let update = (!self.hold_updates && self.update_due()).then(|| self.take_update());
        if update.is_none() && self.replies.is_empty() {
            return None;
        }
        self.started = self.started.saturating_add(1);
        Some(Job {
            replies: std::mem::take(&mut self.replies),
            update,
            settings: self.settings,
        })
    }

    fn take_update(&mut self) -> Update {
        let mut update = Update::default();
        if std::mem::take(&mut self.extended_key_due) {
            encode::rect_header(
                Rect::new(0, 0, 0, 0),
                PSEUDO_QEMU_EXTENDED_KEY,
                &mut update.pseudo,
            );
            update.pseudo_count = 1;
        }
        let resize = self.resize_due();
        let report = resize || self.layout_due;
        // Without continuous updates, even an update with no pixels answers the pending
        // requests. During continuous updates, keep the request pending until an update
        // includes pixels from the requested area.
        let answered = self.continuous.is_none() || (!report && self.is_dirty(self.request));
        if report {
            // This rectangle must come last in the update (RFC 6143, 7.8.2), so send the pixels
            // in a later update.
            self.layout_due = false;
            let encoding = if self.extended_desktop_size {
                PSEUDO_EXTENDED_DESKTOP_SIZE
            } else {
                PSEUDO_DESKTOP_SIZE
            };
            desktop_size_rect(self.screen, encoding, 0, 0, &mut update.pseudo);
            update.pseudo_count = update.pseudo_count.saturating_add(1);
            if resize {
                // Resend the entire screen because the client may discard its framebuffer
                // during a resize.
                self.desktop = self.screen;
                self.dirty = self.whole_desktop();
            }
        } else {
            for area in [self.request, self.continuous].into_iter().flatten() {
                let limit = MAX_RECTS.saturating_sub(update.rects.len());
                update.rects.extend(self.dirty.take(area, limit));
            }
        }
        if answered {
            self.request = None;
        }
        update
    }
}

/// Append a DesktopSize or ExtendedDesktopSize rectangle.
fn desktop_size_rect(
    (width, height): (u32, u32),
    encoding: i32,
    reason: u32,
    status: u32,
    out: &mut Vec<u8>,
) {
    encode::rect_header(Rect::new(reason, status, width, height), encoding, out);
    if encoding == PSEUDO_EXTENDED_DESKTOP_SIZE {
        // One screen, id 0, covering the desktop.
        out.extend_from_slice(&[1, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(width as u16).to_be_bytes());
        out.extend_from_slice(&(height as u16).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
    }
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
    use super::*;
    use crate::tests::{NOVNC, wait_until};

    const ALL: Rect = Rect {
        x: 0,
        y: 0,
        w: 0xffff,
        h: 0xffff,
    };

    fn client(width: u32, height: u32, encodings: &[i32]) -> Client {
        let client = Client::new(width, height);
        client.update(|s| s.set_encodings(encodings)).unwrap();
        client
    }

    fn update(client: &Client) -> Option<Update> {
        client.try_job().and_then(|job| job.update)
    }

    /// Send the whole screen, so that nothing is dirty.
    fn drain(client: &Client) {
        client.update(|s| s.request(ALL, true));
        while update(client).is_some() {
            client.update(|s| s.request(ALL, true));
        }
        client.update(|s| s.request = None);
    }

    fn tile(screen: (u32, u32), column: u32, row: u32) -> TileSet {
        let mut tiles = TileSet::new(screen.0, screen.1);
        tiles.set(column, row);
        tiles
    }

    #[test]
    fn changes_outside_the_desktop_are_no_update() {
        let client = client(640, 480, &[]);
        client.changed((1280, 960), None);
        client.update(|s| s.set_continuous(Some(ALL))).unwrap();
        // The desktop is still 640x480: 10 tiles by 7.5.
        let rects = update(&client).unwrap().rects;
        assert_eq!(rects.len(), 8);
        assert_eq!(rects[7], Rect::new(0, 448, 640, 32));
        client.changed((1280, 960), Some(&tile((1280, 960), 15, 3)));
        assert!(client.try_job().is_none());
        client.changed((1280, 960), Some(&tile((1280, 960), 9, 3)));
        assert_eq!(
            update(&client).unwrap().rects,
            [Rect::new(576, 192, 64, 64)]
        );
    }

    #[test]
    fn a_smaller_screen_repaints_the_whole_desktop() {
        let client = client(640, 480, &[]);
        drain(&client);
        client.changed((320, 200), None);
        client.update(|s| s.request(ALL, true));
        let rects = update(&client).unwrap().rects;
        assert_eq!(rects.first(), Some(&Rect::new(0, 0, 640, 64)));
        assert_eq!(rects.last(), Some(&Rect::new(0, 448, 640, 32)));
    }

    #[test]
    fn a_pending_request_does_not_block_continuous_updates() {
        let client = client(640, 480, &[]);
        drain(&client);
        let screen = (640, 480);
        client.update(|s| s.request(Rect::new(0, 0, 64, 64), true));
        client
            .update(|s| s.set_continuous(Some(Rect::new(128, 0, 64, 64))))
            .unwrap();
        client.changed(screen, Some(&tile(screen, 2, 0)));
        assert_eq!(update(&client).unwrap().rects, [Rect::new(128, 0, 64, 64)]);
        // The request is still pending.
        client.changed(screen, Some(&tile(screen, 0, 0)));
        assert_eq!(update(&client).unwrap().rects, [Rect::new(0, 0, 64, 64)]);
        client.changed(screen, Some(&tile(screen, 0, 0)));
        assert!(client.try_job().is_none());
    }

    #[test]
    fn incremental_requests_are_ignored_during_continuous_updates() {
        let client = client(640, 480, &[]);
        drain(&client);
        let screen = (640, 480);
        let subscribed = Rect::new(128, 0, 64, 64);
        client
            .update(|s| s.set_continuous(Some(subscribed)))
            .unwrap();
        client.update(|s| s.request(ALL, true));
        client.changed(screen, Some(&tile(screen, 0, 0)));
        assert!(client.try_job().is_none());
        client.update(|s| s.request(Rect::new(64, 0, 64, 64), false));
        assert_eq!(update(&client).unwrap().rects, [Rect::new(64, 0, 64, 64)]);
    }

    /// The pseudo-encoding of an update that contains only a DesktopSize or
    /// ExtendedDesktopSize rectangle.
    fn resize_encoding(update: &Update) -> i32 {
        assert_eq!(update.pseudo_count, 1);
        assert!(update.rects.is_empty());
        i32::from_be_bytes(update.pseudo[8..12].try_into().unwrap())
    }

    #[test]
    fn each_full_request_gets_the_screen_layout_and_the_next_one_the_pixels() {
        let client = client(64, 64, &[PSEUDO_EXTENDED_DESKTOP_SIZE]);
        for _ in 0..2 {
            client.update(|s| s.request(ALL, false));
            let layout = update(&client).unwrap();
            assert_eq!(resize_encoding(&layout), PSEUDO_EXTENDED_DESKTOP_SIZE);
            // One update answers one request.
            assert!(client.try_job().is_none());
            client.update(|s| s.request(ALL, true));
            assert_eq!(update(&client).unwrap().rects, [Rect::new(0, 0, 64, 64)]);
        }
    }

    #[test]
    fn desktop_size_reports_only_changed_dimensions() {
        let client = client(64, 64, &[PSEUDO_DESKTOP_SIZE]);
        client.update(|s| s.request(ALL, false));
        assert_eq!(update(&client).unwrap().pseudo_count, 0);
        client.changed((128, 64), None);
        client.update(|s| s.request(ALL, true));
        let resize = update(&client).unwrap();
        assert_eq!(resize_encoding(&resize), PSEUDO_DESKTOP_SIZE);
        assert!(client.try_job().is_none());
        client.update(|s| s.request(ALL, true));
        assert_eq!(update(&client).unwrap().rects, [Rect::new(0, 0, 128, 64)]);
    }

    #[test]
    fn withdrawing_resize_support_cancels_the_report() {
        for remaining in [&[][..], &[PSEUDO_DESKTOP_SIZE]] {
            let client = client(64, 64, &[PSEUDO_EXTENDED_DESKTOP_SIZE]);
            client.update(|s| s.set_encodings(remaining)).unwrap();
            client.update(|s| s.request(ALL, true));
            let update = update(&client).unwrap();
            assert_eq!(update.pseudo_count, 0);
            assert_eq!(update.rects, [Rect::new(0, 0, 64, 64)]);
        }
    }

    #[test]
    fn a_blocking_fence_waits_for_the_pixels_that_follow_a_resize() {
        let client = client(64, 64, &[PSEUDO_DESKTOP_SIZE]);
        client.update(|s| s.request(ALL, false));
        client.update(|s| s.set_continuous(Some(ALL))).unwrap();
        client.changed((128, 64), None);
        // The writer is sending the resize. The resize does not answer the request, because
        // continuous updates are active.
        assert_eq!(update(&client).unwrap().pseudo_count, 1);
        let waits = |count: usize| {
            wait_until(|| client.lock().waits >= count);
        };
        std::thread::scope(|scope| {
            let fence = scope.spawn(|| client.wait_for_due_updates());
            waits(1);
            client.job_sent();
            waits(2);
            assert_eq!(update(&client).unwrap().rects, [Rect::new(0, 0, 128, 64)]);
            // Wake the fence while the writer is sending the pixels.
            client.update(|_| ());
            waits(3);
            assert!(!fence.is_finished());
            client.job_sent();
            fence.join().unwrap();
        });
    }

    #[test]
    fn a_new_pixel_format_resends_the_screen() {
        let client = client(64, 64, &[]);
        drain(&client);
        client.update(|s| s.set_continuous(Some(ALL))).unwrap();
        assert!(client.try_job().is_none());
        client.update(|s| s.set_format(NOVNC));
        let job = client.try_job().unwrap();
        assert_eq!(job.settings.format, NOVNC);
        assert_eq!(job.update.unwrap().rects, [Rect::new(0, 0, 64, 64)]);
    }

    #[test]
    fn options_that_a_client_stops_listing_return_to_their_defaults() {
        let client = client(64, 64, &[encode::TIGHT, -23, -247]);
        let settings = client.lock().settings;
        assert_eq!(settings.encoding, encode::TIGHT);
        assert_eq!((settings.quality, settings.compression), (Some(9), 9));
        client.update(|s| s.set_encodings(&[])).unwrap();
        assert_eq!(client.lock().settings, Settings::DEFAULT);
    }

    #[test]
    fn each_refused_resize_gets_its_own_reply_without_a_request() {
        let client = client(640, 480, &[PSEUDO_EXTENDED_DESKTOP_SIZE]);
        for _ in 0..2 {
            client.update(ClientState::refuse_desktop_size).unwrap();
        }
        let job = client.try_job().unwrap();
        assert!(job.update.is_none());
        let (first, second) = job.replies.split_at(job.replies.len() / 2);
        assert_eq!(first, second);
        // One rectangle: reason 1, status 1, 640x480, encoding -308.
        assert_eq!(first[..4], [0, 0, 0, 1]);
        assert_eq!(first[4..12], [0, 1, 0, 1, 0x02, 0x80, 0x01, 0xe0]);
        assert_eq!(first[12..16], PSEUDO_EXTENDED_DESKTOP_SIZE.to_be_bytes());
    }

    #[test]
    fn unread_replies_are_limited() {
        let client = client(64, 64, &[PSEUDO_EXTENDED_DESKTOP_SIZE]);
        client
            .update(|s| s.reply(&vec![0; MAX_REPLIES]))
            .expect("the limit itself is allowed");
        client.update(|s| s.reply_fence(0, &[])).unwrap_err();
        client.update(|s| s.set_continuous(None)).unwrap_err();
        client.update(ClientState::refuse_desktop_size).unwrap_err();
        assert_eq!(client.try_job().unwrap().replies.len(), MAX_REPLIES);
        client.update(|s| s.reply_fence(0, &[])).unwrap();
    }

    #[test]
    fn held_updates_wait_but_replies_do_not() {
        let client = client(64, 64, &[]);
        client.update(|s| s.request(ALL, false));
        client.update(|s| s.hold_updates(true));
        assert!(client.try_job().is_none());
        client.update(|s| s.reply_fence(0, &[])).unwrap();
        assert!(client.try_job().unwrap().update.is_none());
        client.update(|s| s.hold_updates(false));
        assert!(update(&client).is_some());
    }
}
