//! `vk run --quiet` suppresses status notes process-wide, from image pull through build,
//! boot and teardown. Guest output, warnings and errors still print, as do the `--ssh`
//! command, `--audit-egress` summary and `--detach` PID. A failed build prints its log tail.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

static QUIET: AtomicBool = AtomicBool::new(false);

/// `vmm` sets this only on the VMM boot child. A `--host-exec` command that runs
/// `vk` uses its own quiet setting.
pub const ENV: &str = "VIRTKIT_QUIET";

/// Silence this process's status notes from here on.
pub fn set() {
    QUIET.store(true, Ordering::Relaxed);
}

/// Take the setting the parent `vk` passed this VMM boot child, if any.
pub fn inherit() {
    if std::env::var_os(ENV).is_some() {
        QUIET.store(true, Ordering::Relaxed);
    }
}

/// Whether status notes are silenced.
pub fn on() -> bool {
    QUIET.load(Ordering::Relaxed)
}

/// `println!` a status note, unless silenced.
#[macro_export]
macro_rules! note {
    ($($arg:tt)*) => {
        if !$crate::quiet::on() {
            println!($($arg)*);
        }
    };
}

/// `eprintln!` a status note, unless silenced.
#[macro_export]
macro_rules! enote {
    ($($arg:tt)*) => {
        if !$crate::quiet::on() {
            eprintln!($($arg)*);
        }
    };
}

/// Write a line to stdout and ignore write errors. `println!` panics on a write error.
/// Use this macro when work must continue even if stdout goes to a log file on a full disk.
/// For example, cache eviction may need to free space on that same disk.
#[macro_export]
macro_rules! try_println {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

/// Write a line to stderr and ignore write errors.
#[macro_export]
macro_rules! try_eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

/// Write a status line to stdout unless quiet mode is on, and ignore write errors.
#[macro_export]
macro_rules! try_note {
    ($($arg:tt)*) => {
        if !$crate::quiet::on() {
            $crate::try_println!($($arg)*);
        }
    };
}

pub use crate::{enote, note, try_eprintln, try_note, try_println};

/// Maximum number of recent build log lines to print on failure.
const HELD_LINES: usize = 1000;

/// A quiet build's progress log, buffered until failure.
#[derive(Clone, Default)]
pub struct Held(Arc<Mutex<VecDeque<String>>>);

impl Held {
    /// The progress sink that holds each line, dropping the oldest past [`HELD_LINES`].
    pub fn sink(&self) -> Arc<dyn Fn(&str) + Send + Sync> {
        let lines = Arc::clone(&self.0);
        Arc::new(move |line: &str| {
            let mut lines = lines.lock().unwrap();
            if lines.len() == HELD_LINES {
                lines.pop_front();
            }
            lines.push_back(line.to_string());
        })
    }

    /// Print what was held, to stderr.
    pub fn dump(&self) {
        let lines = std::mem::take(&mut *self.0.lock().unwrap());
        for line in lines {
            eprintln!("{line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn held_keeps_the_end_of_the_log() {
        let held = Held::default();
        let sink = held.sink();
        for i in 0..HELD_LINES + 5 {
            sink(&format!("#{i}"));
        }
        let lines = held.0.lock().unwrap();
        assert_eq!(lines.len(), HELD_LINES);
        assert_eq!(lines.front().map(String::as_str), Some("#5"));
        assert_eq!(
            lines.back().map(String::as_str),
            Some(format!("#{}", HELD_LINES + 4).as_str())
        );
    }
}
