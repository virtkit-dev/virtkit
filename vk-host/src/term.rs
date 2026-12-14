//! Shared terminal support for full-screen panels: terminal detection, the alternate
//! screen, raw-mode restoration on signals, key decoding and two drawing helpers.
//!
//! The terminal is left exactly as it was found. Raw mode is the caller's: it holds its own
//! guard, and hands [`catch_terminating_signals`] the settings [`current_termios`] read before
//! entering it. The alternate screen is held by a guard that restores on drop, so a panic or an
//! error path cannot leave a shell without its cursor — and because a signal is neither, the
//! terminating ones are caught long enough to restore it and then re-raised.
//!
//! The keys are decoded here rather than by a library, because an arrow key is several bytes
//! and the terminal gives no promise about delivering them in one read: a decoder that gives
//! up on a half-read sequence loses the key, which under a multiplexer is most of them.
//! [`Keys`] holds an unfinished sequence until it either completes or a moment passes with
//! nothing following — the same rule that tells a bare Escape from the start of an arrow — and
//! being a function over bytes it is tested without a terminal at all.

use std::io::{IsTerminal, Write};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use anyhow::{Context, Result};

/// Whether this terminal can carry a panel at all — for a caller that has something else
/// to do when it cannot (a live attach records headless), rather than a flag to refuse.
/// `atop_view::view` refuses on the same conditions; keep the two in step.
pub fn can_draw() -> bool {
    std::io::stdout().is_terminal()
        && std::io::stdin().is_terminal()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

/// The terminal settings a signal handler puts back on stdin. Read once before raw mode is
/// entered: a handler may touch nothing that is not already there.
static ON_SIGNAL: std::sync::Mutex<Option<libc::termios>> = std::sync::Mutex::new(None);

/// Whether an [`AltScreen`] is held, so a signal handler also leaves it and shows the cursor.
static ON_SIGNAL_ALT_SCREEN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// This terminal's settings as they stand, or `None` where stdin is not one.
pub fn current_termios(fd: libc::c_int) -> Option<libc::termios> {
    // SAFETY: tcgetattr only fills the termios it is given.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    match unsafe { libc::tcgetattr(fd, &mut t) } {
        0 => Some(t),
        _ => None,
    }
}

/// Restore the terminal and re-raise, so the process still dies of what it was sent and the
/// shell it dies in is usable. Only `tcsetattr` and `write` run here, both async-signal-safe.
extern "C" fn restore_and_reraise(sig: libc::c_int) {
    if let Ok(saved) = ON_SIGNAL.lock()
        && let Some(saved) = saved.as_ref()
    {
        // SAFETY: a termios read from this same fd before raw mode was entered.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, saved) };
    }
    const RESTORE: &[u8] = b"\x1b[?25h\x1b[?1049l";
    // SAFETY: writing a fixed buffer to a raw fd.
    unsafe {
        if ON_SIGNAL_ALT_SCREEN.load(std::sync::atomic::Ordering::Relaxed) {
            libc::write(libc::STDOUT_FILENO, RESTORE.as_ptr().cast(), RESTORE.len());
        }
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Catch the signals that would otherwise end a raw-mode caller without unwinding, restoring
/// `saved` and, while an [`AltScreen`] is held, the main screen and the cursor. SIGINT is not
/// among them: raw mode clears ISIG, so Ctrl-C arrives as a byte the caller handles.
pub fn catch_terminating_signals(saved: libc::termios) {
    if let Ok(mut slot) = ON_SIGNAL.lock() {
        *slot = Some(saved);
    }
    for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
        // SAFETY: the handler only calls async-signal-safe functions.
        unsafe {
            libc::signal(sig, restore_and_reraise as *const () as libc::sighandler_t);
        }
    }
}

/// A key as a panel receives it, whatever the terminal spelled it as.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Press {
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Tab,
    /// Shift-Tab, which has no byte of its own: terminals send `ESC [ Z`.
    BackTab,
    Backspace,
    Delete,
    ClearLine,
    Eof,
    NonAscii,
    Escape,
    /// Ctrl-C, which raw mode delivers as a byte rather than as a signal.
    Interrupt,
    Char(char),
}

/// How long an unfinished escape sequence waits for the rest of itself. Long enough for a
/// multiplexer to pass the bytes through, short enough that a bare Escape still feels instant.
const ESC_WAIT: Duration = Duration::from_millis(60);

/// The bytes of a terminal turned into presses. An escape sequence arrives in pieces, so a
/// sequence in progress is held until it completes or [`Keys::flush`] gives up on it.
/// Keep one `Keys` per reader so escape sequences can span calls to [`read_key`].
#[derive(Default)]
pub struct Keys {
    /// The escape sequence read so far, empty when no sequence is in progress.
    pending: Vec<u8>,
    /// The last byte was a CR: a pasted line ends in CR LF, which is one Enter, not two.
    after_cr: bool,
}

impl Keys {
    /// The press this byte completes, if any.
    fn feed(&mut self, byte: u8) -> Option<Press> {
        let after_cr = std::mem::replace(&mut self.after_cr, byte == b'\r');
        if self.pending.is_empty() {
            return match byte {
                b'\n' if after_cr => None,
                0x1b => {
                    self.pending.push(byte);
                    None
                }
                0x01 => Some(Press::Home),
                0x04 => Some(Press::Eof),
                0x05 => Some(Press::End),
                0x15 => Some(Press::ClearLine),
                0x03 => Some(Press::Interrupt),
                b'\r' | b'\n' => Some(Press::Enter),
                b'\t' => Some(Press::Tab),
                0x7f | 0x08 => Some(Press::Backspace),
                // One press per character: a UTF-8 lead byte, its continuation bytes dropped.
                0x80..=0xbf => None,
                0xc0..=0xff => Some(Press::NonAscii),
                b if b.is_ascii_graphic() || b == b' ' => Some(Press::Char(b as char)),
                _ => None,
            };
        }
        // Escape opens a sequence; `[` and `O` are the two introducers a terminal uses for
        // the movement keys, and anything else after Escape is a key there is none for.
        if self.pending.as_slice() == [0x1b] {
            // A second Escape is an Escape, not the start of a sequence: a reader pressing it twice
            // to leave gets an answer to the first press rather than to the third.
            if byte == 0x1b {
                return Some(Press::Escape);
            }
            if byte != b'[' && byte != b'O' {
                self.pending.clear();
                return None;
            }
            self.pending.push(byte);
            return None;
        }
        self.pending.push(byte);
        // A sequence runs until its final byte; the parameters before it vary by terminal (a
        // modifier makes `ESC [ D` arrive as `ESC [ 1 ; 5 D`), so it is the end that is read.
        // Consuming to the end is what keeps an unknown sequence's own letters from being
        // taken for commands.
        let final_byte = (0x40..=0x7e).contains(&byte);
        if !final_byte {
            if self.pending.len() > 16 {
                self.pending.clear(); // not a sequence any terminal sends
            }
            return None;
        }
        let sequence = std::mem::take(&mut self.pending);
        match (sequence.as_slice(), byte) {
            (_, b'D') => Some(Press::Left),
            (_, b'C') => Some(Press::Right),
            (_, b'A') => Some(Press::Up),
            (_, b'B') => Some(Press::Down),
            (_, b'H') => Some(Press::Home),
            (_, b'F') => Some(Press::End),
            (_, b'Z') => Some(Press::BackTab),
            // The numbered `ESC [ n ~` forms, read by their first parameter so a modifier
            // (`ESC [ 5 ; 5 ~`) does not hide the key: 1/7 and 4/8 are the Home and End tmux and
            // rxvt send, 5/6 the VT220 PageUp and PageDown.
            ([0x1b, b'[', params @ .., b'~'], _) => match params.split(|&b| b == b';').next() {
                Some(b"1" | b"7") => Some(Press::Home),
                Some(b"3") => Some(Press::Delete),
                Some(b"4" | b"8") => Some(Press::End),
                Some(b"5") => Some(Press::PageUp),
                Some(b"6") => Some(Press::PageDown),
                _ => None,
            },
            _ => None,
        }
    }

    /// The press an unfinished sequence turns out to have been: Escape typed on its own.
    fn flush(&mut self) -> Option<Press> {
        match std::mem::take(&mut self.pending).as_slice() {
            [0x1b] => Some(Press::Escape),
            _ => None,
        }
    }
}

/// Read one key from raw terminal `fd` or return `None` at EOF. Reuse `keys` to
/// preserve any pending escape sequence.
pub fn read_key(fd: libc::c_int, keys: &mut Keys) -> std::io::Result<Option<Press>> {
    let mut byte = [0u8; 1];
    loop {
        // Limit the wait only while an escape sequence is pending.
        let timeout = match keys.pending.is_empty() {
            true => -1,
            false => ESC_WAIT.as_millis() as libc::c_int,
        };
        let mut fds = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one caller-owned pollfd, and the count matches.
        let ready = unsafe { libc::poll(&mut fds, 1, timeout) };
        if ready == 0 {
            // Only a lone Escape produces a key on timeout.
            if let Some(press) = keys.flush() {
                return Ok(Some(press));
            }
            continue;
        }
        if ready < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a one-byte buffer this thread owns.
        let n = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(std::io::Error::last_os_error());
        }
        if n == 0 {
            return Ok(None); // stdin closed: nobody is left to drive the panel
        }
        if let Some(press) = keys.feed(byte[0]) {
            return Ok(Some(press));
        }
    }
}

/// Presses from a thread of its own: reading a byte blocks, and a panel's own work must not
/// wait for it, so a channel joins the two.
pub fn key_thread() -> Receiver<Press> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut keys = Keys::default();
        while let Ok(Some(press)) = read_key(libc::STDIN_FILENO, &mut keys) {
            if tx.send(press).is_err() {
                return;
            }
        }
    });
    rx
}

/// The alternate screen: a panel draws on a screen of its own, and the shell's scrollback
/// comes back untouched when it leaves.
pub struct AltScreen;

impl AltScreen {
    pub fn enter() -> Result<AltScreen> {
        let mut out = std::io::stdout();
        // hide the cursor too: it would otherwise sit wherever the last line ended
        out.write_all(b"\x1b[?1049h\x1b[?25l")
            .context("switching to the alternate screen")?;
        out.flush().context("switching to the alternate screen")?;
        ON_SIGNAL_ALT_SCREEN.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(AltScreen)
    }
}

impl Drop for AltScreen {
    fn drop(&mut self) {
        ON_SIGNAL_ALT_SCREEN.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
    }
}

/// A proportional bar `width` cells wide. Full blocks with a partial one at the edge, so a
/// short bar still shows the difference between nothing and a little.
pub fn bar(share: f64, width: usize) -> String {
    const PARTIAL: [char; 8] = ['▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];
    let share = share.clamp(0.0, 1.0);
    let eighths = (share * (width * 8) as f64).round() as usize;
    let mut out = String::from("[");
    let (full, rest) = (eighths / 8, eighths % 8);
    for _ in 0..full.min(width) {
        out.push('█');
    }
    let mut drawn = full.min(width);
    if rest > 0 && drawn < width {
        out.push(PARTIAL[rest.saturating_sub(1)]);
        drawn += 1;
    }
    for _ in drawn..width {
        out.push(' ');
    }
    out.push(']');
    out
}

/// A line cut to the width of the screen, counted in characters — a bar and a command line
/// are both full of multi-byte ones.
pub fn clip(line: &str, cols: usize) -> String {
    match line.chars().count() > cols {
        true => line.chars().take(cols).collect(),
        false => line.to_string(),
    }
}

/// Whether there is a terminal to ask a question on — stdin to read the answer from and
/// stderr to print it to.
pub fn on_terminal() -> bool {
    // SAFETY: isatty has no failure mode beyond returning 0.
    unsafe { libc::isatty(0) == 1 && libc::isatty(2) == 1 }
}

/// A yes/no question, answered on the terminal — and answered "no" where there is none, so
/// a script never hangs on a prompt it cannot see.
pub fn ask_on_terminal(question: &str) -> Result<bool> {
    if !on_terminal() {
        return Ok(false);
    }
    eprint!("virtkit: {question} [y/N] ");
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("reading the answer")?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An arrow key is several bytes and a terminal gives no promise about delivering them in
    /// one read: every form of them decodes, whether the bytes arrive together or one at a
    /// time, and a bare Escape is told from the start of a sequence by nothing following it.
    #[test]
    fn the_keys_decode_however_their_bytes_arrive() {
        let feed = |bytes: &[u8]| {
            let mut keys = Keys::default();
            let mut out = Vec::new();
            for b in bytes {
                if let Some(press) = keys.feed(*b) {
                    out.push(press);
                }
            }
            (out, keys)
        };
        // xterm's arrows and jumps, and the numbered forms tmux and rxvt send
        assert_eq!(feed(b"\x1b[D").0, vec![Press::Left]);
        assert_eq!(feed(b"\x1b[C").0, vec![Press::Right]);
        assert_eq!(feed(b"\x1b[A").0, vec![Press::Up]);
        assert_eq!(feed(b"\x1b[B").0, vec![Press::Down]);
        assert_eq!(feed(b"\x1b[H").0, vec![Press::Home]);
        assert_eq!(feed(b"\x1b[F").0, vec![Press::End]);
        assert_eq!(feed(b"\x1bOD").0, vec![Press::Left], "application mode");
        assert_eq!(feed(b"\x1bOA").0, vec![Press::Up], "application mode");
        assert_eq!(feed(b"\x1bOB").0, vec![Press::Down], "application mode");
        assert_eq!(feed(b"\x1b[1~").0, vec![Press::Home]);
        assert_eq!(feed(b"\x1b[4~").0, vec![Press::End]);
        assert_eq!(feed(b"\x1b[7~").0, vec![Press::Home]);
        assert_eq!(feed(b"\x1b[8~").0, vec![Press::End]);
        assert_eq!(feed(b"\x1b[5~").0, vec![Press::PageUp]);
        assert_eq!(feed(b"\x1b[6~").0, vec![Press::PageDown]);
        // the keys a line is edited with, Ctrl-A and Ctrl-E as Home and End
        assert_eq!(feed(b"\x1b[3~").0, vec![Press::Delete]);
        assert_eq!(
            feed(&[1, 5, 21, 4]).0,
            vec![Press::Home, Press::End, Press::ClearLine, Press::Eof]
        );
        // the keys a list is walked with, Tab and Shift-Tab
        assert_eq!(feed(b"\t").0, vec![Press::Tab]);
        assert_eq!(feed(b"\x1b[Z").0, vec![Press::BackTab]);
        // a modifier changes the parameters, not the key
        assert_eq!(feed(b"\x1b[1;2A").0, vec![Press::Up], "shift");
        assert_eq!(feed(b"\x1b[1;5B").0, vec![Press::Down], "ctrl");
        assert_eq!(feed(b"\x1b[5;5~").0, vec![Press::PageUp], "ctrl");
        assert_eq!(feed(b"\x1b[4;2~").0, vec![Press::End], "shift");
        assert_eq!(
            feed(b"\x1b[200~x").0,
            vec![Press::Char('x')],
            "a numbered form there is no key for is consumed whole"
        );
        // several keys in one read, and the letters and controls a panel uses
        assert_eq!(
            feed(b"\x1b[Dq").0,
            vec![Press::Left, Press::Char('q')],
            "a sequence does not swallow the key after it"
        );
        assert_eq!(feed("é".as_bytes()).0, vec![Press::NonAscii]);
        assert_eq!(
            feed("€x".as_bytes()).0,
            vec![Press::NonAscii, Press::Char('x')]
        );
        assert_eq!(feed(b"cmd/a").0.len(), 5);
        assert_eq!(feed(b"\r").0, vec![Press::Enter]);
        assert_eq!(feed(b"\n").0, vec![Press::Enter]);
        assert_eq!(feed(b"\r\n").0, vec![Press::Enter], "a pasted line's CR LF");
        assert_eq!(feed(b"\n\n\r\r").0, vec![Press::Enter; 4]);
        assert_eq!(feed(b"\r1\n").0.len(), 3);
        assert_eq!(feed(&[0x7f]).0, vec![Press::Backspace]);
        assert_eq!(feed(&[0x03]).0, vec![Press::Interrupt]);
        // A sequence in progress yields nothing until it completes...
        let (presses, mut keys) = feed(b"\x1b[");
        assert!(presses.is_empty());
        assert_eq!(keys.feed(b'D'), Some(Press::Left));
        let (presses, mut split) = feed(b"\x1b[6");
        assert!(presses.is_empty());
        assert_eq!(split.feed(b'~'), Some(Press::PageDown));
        let (presses, mut split) = feed(b"\x1bO");
        assert!(presses.is_empty());
        assert_eq!(split.feed(b'A'), Some(Press::Up));
        let (presses, mut split) = feed(b"\x1b[");
        assert!(presses.is_empty());
        assert_eq!(split.feed(b'Z'), Some(Press::BackTab));
        // ...and an escape that never completes was a bare Escape.
        let (_, mut alone) = feed(b"\x1b");
        assert_eq!(alone.flush(), Some(Press::Escape));
        assert_eq!(alone.flush(), None, "and only once");
        // A sequence there is no key for is dropped whole, letters included.
        let (presses, mut unknown) = feed(b"\x1b[200~");
        assert!(presses.is_empty(), "{presses:?}");
        assert_eq!(unknown.flush(), None);
    }

    /// The second Escape starts the next sequence or times out as another Escape.
    #[test]
    fn a_reader_carries_a_sequence_across_keys() {
        // Read `bytes` from a pipe whose write end stays open, so a wait times out.
        let read = |bytes: &[u8], count: usize| {
            let mut fds = [0; 2];
            // SAFETY: a two-int array for the pipe's ends.
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            // SAFETY: a caller-owned buffer, written to the pipe this test made.
            let n = unsafe { libc::write(fds[1], bytes.as_ptr().cast(), bytes.len()) };
            assert_eq!(n, bytes.len() as isize);
            let mut keys = Keys::default();
            let presses: Vec<_> = (0..count)
                .map(|_| read_key(fds[0], &mut keys).unwrap())
                .collect();
            // SAFETY: both ends are this test's, each closed once.
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            presses
        };
        assert_eq!(
            read(b"\x1b\x1b", 2),
            [Some(Press::Escape), Some(Press::Escape)]
        );
        assert_eq!(
            read(b"\x1b\x1b[A", 2),
            [Some(Press::Escape), Some(Press::Up)]
        );
        assert_eq!(
            read(b"\x1b[Dx\r\nq", 4),
            [
                Some(Press::Left),
                Some(Press::Char('x')),
                Some(Press::Enter),
                Some(Press::Char('q'))
            ]
        );
    }

    /// The bars are a panel's only picture, and a reader compares them against each other:
    /// nothing is empty, everything is full, and the width is exactly what was asked for.
    #[test]
    fn a_bar_fills_from_nothing_to_full() {
        assert_eq!(bar(0.0, 4), "[    ]");
        assert_eq!(bar(1.0, 4), "[████]");
        assert_eq!(bar(0.5, 4), "[██  ]");
        // Out-of-range shares (a counter that moved backwards) are clamped, not panicked on.
        assert_eq!(bar(-1.0, 4), "[    ]");
        assert_eq!(bar(2.0, 4), "[████]");
        // A sliver still shows: the smallest partial block, not an empty bar.
        assert!(bar(0.02, 4).contains('▏'));
        for width in [1, 8, 12] {
            assert_eq!(bar(0.37, width).chars().count(), width + 2);
        }
    }
}
