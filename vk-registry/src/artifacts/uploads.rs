//! What chunk uploads hold at once. Before it reads a chunk's body, an upload takes one of
//! [`WORK`] slots and its chunk's [`units`] of the [`BUDGET`], and keeps both until the store
//! is done with the bytes, even past a client gone. A body that sends nothing for [`IDLE`] is
//! given up, and what it held with it.
//!
//! A pack ([`super::pack`]) waits for one of [`READERS`] and [`READ_AHEAD`] of the budget
//! before it reads anything, then for each of its chunks as an upload of its own.
//!
//! Uploads of the same chunk, of one pack or several requests, are stored in turn
//! ([`Uploads::turn`]), so that a later one finds the chunk staged rather than charge it again.
//!
//! The budget covers a chunk's bytes as read, the buffer of the compressed copy the store may
//! make of them, and what a pack holds of its body past the chunk it reads. It leaves out what
//! any request holds: the connection's buffers, the transport frame being copied out of them
//! among them, and the request's own state; and the compressor's own state, one for each
//! store thread, which a chunk does not grow.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// What the budget is counted in.
pub(crate) const UNIT: usize = 64 << 10;

/// The memory uploads hold for chunk bytes at once.
pub(crate) const BUDGET: usize = 256 << 20;

/// Uploads read or stored at once, whatever their size: half the store's lock waiter slots
/// ([`crate::LOCK_WAITERS`]), which reads and other writes share.
pub(crate) const WORK: usize = 32;

/// Packs read at once.
pub(crate) const READERS: usize = 4;

/// What a pack being read holds of its body past the bytes it took, at most: a part of the
/// piece the server last handed over, which HTTP/1 bounds by its read buffer, about 400 KiB.
pub(crate) const READ_AHEAD: usize = 1 << 20;

/// The longest an upload's body may send nothing once read: the wait to hold it does not count.
pub(crate) const IDLE: Duration = Duration::from_secs(30);

/// The turns kept before those no upload holds are dropped.
const TURNS_KEPT: usize = 1024;

/// The slots and the budget uploads share.
pub(crate) struct Uploads {
    work: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    readers: Arc<Semaphore>,
    /// The turn of each chunk an upload is storing, or waits to, by digest.
    turns: std::sync::Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
}

/// A pack reader's slot and its read-ahead, given back on drop.
pub(crate) struct Reader {
    _reader: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
}

/// An upload's slot and share of the budget, given back on drop.
pub(crate) struct Held {
    _work: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
}

impl Uploads {
    pub(crate) fn new() -> Uploads {
        Uploads {
            work: Arc::new(Semaphore::new(WORK)),
            bytes: Arc::new(Semaphore::new(BUDGET / UNIT)),
            readers: Arc::new(Semaphore::new(READERS)),
            turns: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// The turn uploads of the chunk `digest` take to store it, one after another. Only
    /// uploads holding a slot take one, so the turns held are few; those no longer held are
    /// dropped once [`TURNS_KEPT`] are kept.
    pub(crate) fn turn(&self, digest: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut turns = self.turns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(turn) = turns.get(digest).and_then(Weak::upgrade) {
            return turn;
        }
        if turns.len() >= TURNS_KEPT {
            turns.retain(|_, t| t.strong_count() > 0);
        }
        let turn = Arc::new(tokio::sync::Mutex::new(()));
        turns.insert(digest.to_string(), Arc::downgrade(&turn));
        turn
    }

    /// Wait for a pack reader's slot, then for its read-ahead.
    pub(crate) async fn reader(&self) -> Result<Reader> {
        let reader = Arc::clone(&self.readers)
            .acquire_owned()
            .await
            .context("the pack readers are closed")?;
        let bytes = Arc::clone(&self.bytes)
            .acquire_many_owned((READ_AHEAD / UNIT) as u32)
            .await
            .context("the upload budget is closed")?;
        Ok(Reader {
            _reader: reader,
            _bytes: bytes,
        })
    }

    /// The pack readers free now.
    #[cfg(test)]
    pub(crate) fn readers_free(&self) -> usize {
        self.readers.available_permits()
    }

    /// `units` of the budget, held elsewhere.
    #[cfg(test)]
    pub(crate) async fn take_budget(&self, units: usize) -> OwnedSemaphorePermit {
        let units = u32::try_from(units).unwrap();
        Arc::clone(&self.bytes)
            .acquire_many_owned(units)
            .await
            .unwrap()
    }

    /// Wait for a slot, then for what a chunk of `len` bytes takes of the budget.
    pub(crate) async fn hold(&self, len: usize) -> Result<Held> {
        let work = Arc::clone(&self.work)
            .acquire_owned()
            .await
            .context("the upload slots are closed")?;
        let bytes = Arc::clone(&self.bytes)
            .acquire_many_owned(units(len))
            .await
            .context("the upload budget is closed")?;
        Ok(Held {
            _work: work,
            _bytes: bytes,
        })
    }

    /// The slots and the units of the budget free now.
    #[cfg(test)]
    pub(crate) fn free(&self) -> (usize, usize) {
        (
            self.work.available_permits(),
            self.bytes.available_permits(),
        )
    }
}

/// The units of the budget a chunk of `len` bytes takes: its length and the longest frame it
/// may compress to ([`crate::zctx::compressed_bound`]), each in units begun; never more than
/// the whole budget.
pub(crate) fn units(len: usize) -> u32 {
    let len = len.min(BUDGET);
    let n = len.div_ceil(UNIT).max(1) + crate::zctx::compressed_bound(len).div_ceil(UNIT);
    u32::try_from(n.min(BUDGET / UNIT)).unwrap_or(u32::MAX)
}

/// Why a body did not arrive whole.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Broken {
    /// It ended before its length, or its connection failed.
    Short,
    /// It went on past its length.
    Long,
    /// It sent nothing for the time allowed.
    Idle,
}

/// The next data `body` sends, `None` at its end, skipping trailers and empty frames;
/// [`Broken::Idle`] if it sends no byte for `idle`, whatever else it sends, and for what
/// arrives only once that time is out.
pub(crate) async fn next_data<B>(body: &mut B, idle: Duration) -> Result<Option<Bytes>, Broken>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let deadline = tokio::time::Instant::now() + idle;
    loop {
        let frame = tokio::time::timeout_at(deadline, body.frame()).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(Broken::Idle);
        }
        match frame {
            Err(_) => return Err(Broken::Idle),
            Ok(None) => return Ok(None),
            Ok(Some(Err(_))) => return Err(Broken::Short),
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data()
                    && !data.is_empty()
                {
                    return Ok(Some(data));
                }
            }
        }
    }
}

/// The `len` bytes `body` sends, in one buffer: [`Broken`] for more or fewer, or a body that
/// sends nothing for `idle`.
pub(crate) async fn read_exact<B>(body: &mut B, len: usize, idle: Duration) -> Result<Bytes, Broken>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let mut out = BytesMut::with_capacity(len);
    while let Some(data) = next_data(body, idle).await? {
        if data.len() > len - out.len() {
            return Err(Broken::Long);
        }
        out.extend_from_slice(&data);
    }
    if out.len() != len {
        return Err(Broken::Short);
    }
    Ok(out.freeze())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use futures::FutureExt;
    use hyper::body::Frame;
    use tokio::sync::{Notify, mpsc};

    use super::*;

    /// A body sending what its test feeds it, as it feeds it, ending when the feed is
    /// dropped: it counts its polls and notifies each.
    pub(crate) struct Fed {
        feed: mpsc::UnboundedReceiver<Bytes>,
        pub(crate) polls: Arc<(AtomicUsize, Notify)>,
    }

    impl Fed {
        /// Whether everything sent was read, its sender gone.
        pub(crate) fn drained(&self) -> bool {
            self.feed.is_closed() && self.feed.is_empty()
        }

        pub(crate) fn new() -> (mpsc::UnboundedSender<Bytes>, Fed) {
            let (tx, feed) = mpsc::unbounded_channel();
            let polls = Arc::new((AtomicUsize::new(0), Notify::new()));
            (tx, Fed { feed, polls })
        }
    }

    impl hyper::body::Body for Fed {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            self.polls.0.fetch_add(1, Ordering::SeqCst);
            self.polls.1.notify_one();
            self.feed
                .poll_recv(cx)
                .map(|d| d.map(|d| Ok(Frame::data(d))))
        }
    }

    /// Wait until `fed` was polled `n` times.
    pub(crate) async fn polled(polls: &(AtomicUsize, Notify), n: usize) {
        while polls.0.load(Ordering::SeqCst) < n {
            polls.1.notified().await;
        }
    }

    #[test]
    fn a_chunk_takes_its_length_and_its_compressed_bound() {
        assert_eq!(units(0), 2);
        assert_eq!(units(1), 2);
        assert_eq!(units(UNIT - 128), 2);
        assert_eq!(units(UNIT), 3);
        assert_eq!(units(UNIT + 1), 4);
        assert_eq!(units(16 << 20), 513);
        assert_eq!(units(usize::MAX), (BUDGET / UNIT) as u32);
    }

    /// An upload waits for a slot whatever its size, and for its share of the budget.
    #[test]
    fn uploads_wait_for_a_slot_and_their_share() {
        let u = Uploads::new();
        let all = BUDGET / UNIT;
        let small: Vec<Held> = (0..WORK)
            .map(|_| u.hold(1).now_or_never().unwrap().unwrap())
            .collect();
        assert_eq!(u.free(), (0, all - 2 * WORK));
        assert!(u.hold(1).now_or_never().is_none(), "no slot");
        drop(small);
        assert_eq!(u.free(), (WORK, all));
        let big: Vec<Held> = (0..all / 513)
            .map(|_| u.hold(16 << 20).now_or_never().unwrap().unwrap())
            .collect();
        assert_eq!(u.free(), (WORK - all / 513, all % 513));
        assert!(u.hold(16 << 20).now_or_never().is_none(), "no budget");
        drop(big);
        assert_eq!(u.free(), (WORK, all));
    }

    #[tokio::test]
    async fn a_body_is_read_whole_or_refused() {
        let feed = |parts: &[&[u8]]| {
            let (tx, body) = Fed::new();
            for p in parts {
                tx.send(Bytes::copy_from_slice(p)).unwrap();
            }
            body
        };
        let idle = Duration::from_secs(3600);
        let mut body = feed(&[b"ab", b"", b"cde"]);
        assert_eq!(read_exact(&mut body, 5, idle).await.unwrap(), &b"abcde"[..]);
        assert_eq!(
            read_exact(&mut feed(&[b"ab"]), 5, idle).await,
            Err(Broken::Short)
        );
        assert_eq!(
            read_exact(&mut feed(&[b"abc", b"def"]), 5, idle).await,
            Err(Broken::Long)
        );
        assert_eq!(read_exact(&mut feed(&[]), 0, idle).await.unwrap(), &b""[..]);
    }

    /// A body is given up once it sent no byte for the time allowed: bytes give it the time
    /// again, empty frames do not.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_body_is_given_up() {
        let (tx, mut body) = Fed::new();
        let read = read_exact(&mut body, 5, IDLE);
        let mut read = std::pin::pin!(read);
        let step = |d: Duration| tokio::time::advance(d);
        assert!(futures::poll!(&mut read).is_pending());
        step(IDLE / 2).await;
        tx.send(Bytes::from_static(b"ab")).unwrap();
        assert!(futures::poll!(&mut read).is_pending());
        step(IDLE / 2).await;
        tx.send(Bytes::new()).unwrap();
        assert!(futures::poll!(&mut read).is_pending());
        step(IDLE / 2 - Duration::from_secs(1)).await;
        assert!(
            futures::poll!(&mut read).is_pending(),
            "the bytes gave it the time again"
        );
        let given_up = tokio::time::timeout(Duration::from_secs(2), &mut read).await;
        assert_eq!(given_up, Ok(Err(Broken::Idle)));
        drop(tx);
    }

    /// Bytes ready only once the time allowed is out do not count, nor does a stream of empty
    /// frames always ready.
    #[tokio::test(start_paused = true)]
    async fn bytes_past_the_time_allowed_are_refused() {
        let (tx, mut body) = Fed::new();
        let read = read_exact(&mut body, 5, IDLE);
        let mut read = std::pin::pin!(read);
        assert!(futures::poll!(&mut read).is_pending());
        tokio::time::advance(IDLE).await;
        tx.send(Bytes::from_static(b"abcde")).unwrap();
        let late = futures::poll!(&mut read);
        assert_eq!(late, std::task::Poll::Ready(Err(Broken::Idle)));

        let (tx, mut body) = Fed::new();
        for _ in 0..1000 {
            tx.send(Bytes::new()).unwrap();
        }
        tx.send(Bytes::from_static(b"abcde")).unwrap();
        let read = read_exact(&mut body, 5, Duration::ZERO);
        assert_eq!(read.await, Err(Broken::Idle));
    }
}
