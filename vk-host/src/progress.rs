//! How a long operation reports itself: in plain lines off a terminal, with a heartbeat while
//! a phase or a wait goes on, the time waited in whole seconds.

use std::io::IsTerminal;
use std::time::Duration;

/// How often a plain/routed build reports each long phase still in flight.
pub const HEARTBEAT: Duration = Duration::from_secs(10);

/// Whether a build reports in plain lines rather than the live dashboard: stdout is not a
/// terminal, `TERM=dumb`, or `VIRTKIT_PROGRESS=plain`.
pub fn plain_progress() -> bool {
    let forced_plain = std::env::var("VIRTKIT_PROGRESS")
        .map(|v| v == "plain")
        .unwrap_or(false);
    let dumb = std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false);
    forced_plain || dumb || !std::io::stdout().is_terminal()
}

/// A wait as `40s`, `2m10s` or `1h05m` — whole seconds, as a heartbeat needs no more.
pub fn fmt_wait(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m{:02}s", s / 60, s % 60),
        _ => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt_wait_is_whole_seconds_then_minutes_then_hours() {
        assert_eq!(fmt_wait(Duration::from_millis(9_900)), "9s");
        assert_eq!(fmt_wait(Duration::from_secs(40)), "40s");
        assert_eq!(fmt_wait(Duration::from_secs(130)), "2m10s");
        assert_eq!(fmt_wait(Duration::from_secs(65)), "1m05s");
        assert_eq!(fmt_wait(Duration::from_secs(3_900)), "1h05m");
    }
}
