//! Packs: chunks uploaded several at a time (`POST /artifacts/pack`). A pack's body is a
//! sequence of frames, each a big-endian `u32` length, the chunk's raw SHA-256 and that many
//! bytes. Each chunk is held and stored as an upload of its own ([`super::uploads`]), up to
//! [`IN_FLIGHT`] of a pack at once so that their syncs overlap.

use std::collections::VecDeque;
use std::future::Future;
use std::time::Duration;

use anyhow::Result;
use bytes::{Bytes, BytesMut};

use super::files::{MAX_CHUNK, Refused};
use super::uploads::{self, Broken, Held, Uploads};

/// The longest pack body, advertised in the probe's answer as `pack`.
pub const MAX_PACK: usize = 64 << 20;

/// The most frames a pack carries, advertised in the probe's answer as `pack_frames`.
pub const MAX_FRAMES: usize = 4096;

/// A frame's length and digest, before the chunk's bytes.
pub const FRAME_HEAD: usize = 4 + 32;

/// The chunks of one pack stored at once.
pub(crate) const IN_FLIGHT: usize = 16;

/// Why a pack stopped, at the frame it stopped at.
#[derive(Debug)]
pub(crate) enum Stop {
    /// The store refused the chunk, as it would a `PUT` of it.
    Refused(Refused),
    /// Storing the chunk failed.
    Failed(anyhow::Error),
    /// The body did not arrive whole, or stalled.
    Broken(Broken),
    /// A frame of no bytes.
    Empty,
    /// A frame longer than [`MAX_CHUNK`].
    TooLarge,
    /// A frame past [`MAX_FRAMES`].
    TooMany,
}

/// What became of a pack.
#[derive(Debug)]
pub(crate) struct Packed {
    /// The frames stored.
    pub(crate) stored: usize,
    /// The first frame, in frame order, that was not, and why; `None` if every frame was.
    pub(crate) stop: Option<(usize, Stop)>,
}

/// Read the frames of `body` and store each chunk with `store`, which gets the chunk's
/// digest, its bytes and what the upload holds for it, to drop once done with the bytes. The
/// future `store` returns does its work only once polled, in the chunk's turn
/// ([`Uploads::turn`]).
///
/// A pack waits for one of [`uploads::READERS`] before it reads anything, and each frame for
/// its slot and share of the budget before its bytes. Reading stops at the first frame that
/// cannot be stored: a malformed or excess one, a body broken or stalled for `idle`, or a chunk
/// refused or failed once those before it are settled; the rest of a body still whole is
/// read to its end and dropped. Every chunk started is waited for, and the first frame in
/// frame order not stored answers: those before it are stored, and some after it may be.
pub(crate) async fn read<B, S, F>(
    uploads: &Uploads,
    body: &mut B,
    idle: Duration,
    store: S,
) -> Packed
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    S: Fn(String, Bytes, Held) -> F,
    F: Future<Output = Result<Result<(), Refused>>> + Send + 'static,
{
    let mut packed = Packed {
        stored: 0,
        stop: None,
    };
    let _reader = match uploads.reader().await {
        Ok(r) => r,
        Err(e) => {
            packed.stop = Some((0, Stop::Failed(e)));
            return packed;
        }
    };
    let mut storing = VecDeque::new();
    // What the body sent past the bytes taken: a part of one of its data frames at most, which
    // the reader's share of the budget covers.
    let mut ahead = Bytes::new();
    let mut frames = 0;
    let stop = 'read: loop {
        // Settle the chunks done, in frame order, and enough to start another.
        while storing.len() >= IN_FLIGHT
            || storing
                .front()
                .is_some_and(|h: &tokio::task::JoinHandle<_>| h.is_finished())
        {
            let at = frames - storing.len();
            let Some(first) = storing.pop_front() else {
                break;
            };
            match settle(first.await) {
                Ok(()) => packed.stored += 1,
                Err(stop) => break 'read Some((at, stop)),
            }
        }
        if ahead.is_empty() {
            match uploads::next_data(body, idle).await {
                Ok(None) => break None,
                Ok(Some(data)) => ahead = data,
                Err(broken) => break Some((frames, Stop::Broken(broken))),
            }
        }
        let mut head = BytesMut::with_capacity(FRAME_HEAD);
        if let Err(broken) = fill(body, &mut ahead, &mut head, FRAME_HEAD, idle).await {
            break Some((frames, Stop::Broken(broken)));
        }
        if frames == MAX_FRAMES {
            break Some((frames, Stop::TooMany));
        }
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        if len == 0 {
            break Some((frames, Stop::Empty));
        }
        if len > MAX_CHUNK {
            break Some((frames, Stop::TooLarge));
        }
        let held = match uploads.hold(len).await {
            Ok(held) => held,
            Err(e) => break Some((frames, Stop::Failed(e))),
        };
        let mut chunk = BytesMut::with_capacity(len);
        if let Err(broken) = fill(body, &mut ahead, &mut chunk, len, idle).await {
            break Some((frames, Stop::Broken(broken)));
        }
        let digest = format!("sha256:{}", crate::hex_of(&head[4..]));
        let turn = uploads.turn(&digest);
        let stored = store(digest, chunk.freeze(), held);
        storing.push_back(tokio::spawn(async move {
            let _turn = turn.lock().await;
            stored.await
        }));
        frames += 1;
    };
    // The rest of a body still whole read to its end, nothing of it kept, so that the client
    // that sent it reads the answer rather than a connection cut while it sends.
    if let Some((_, stop)) = &stop
        && !matches!(stop, Stop::Broken(_))
    {
        while let Ok(Some(_)) = uploads::next_data(body, idle).await {}
    }
    packed.stop = stop;
    // Every chunk started, waited for: one before the stop that failed answers instead.
    let first = frames - storing.len();
    for (i, h) in storing.into_iter().enumerate() {
        match settle(h.await) {
            Ok(()) => packed.stored += 1,
            Err(stop) => {
                let at = first + i;
                if packed.stop.as_ref().is_none_or(|(s, _)| at < *s) {
                    packed.stop = Some((at, stop));
                }
            }
        }
    }
    packed
}

/// A stored chunk's outcome as a stop, if it is one.
fn settle(
    joined: std::result::Result<Result<Result<(), Refused>>, tokio::task::JoinError>,
) -> std::result::Result<(), Stop> {
    match joined {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(refused))) => Err(Stop::Refused(refused)),
        Ok(Err(e)) => Err(Stop::Failed(e)),
        Err(e) => Err(Stop::Failed(
            anyhow::Error::new(e).context("storing a chunk"),
        )),
    }
}

/// Fill `into` to `n` bytes from `ahead`, then from `body`, keeping what is left in `ahead`.
async fn fill<B>(
    body: &mut B,
    ahead: &mut Bytes,
    into: &mut BytesMut,
    n: usize,
    idle: Duration,
) -> std::result::Result<(), Broken>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    while into.len() < n {
        if ahead.is_empty() {
            *ahead = uploads::next_data(body, idle).await?.ok_or(Broken::Short)?;
        }
        let take = (n - into.len()).min(ahead.len());
        into.extend_from_slice(&ahead.split_to(take));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::sync::Notify;

    use super::*;
    use crate::artifacts::uploads::tests::{Fed, polled};

    /// The raw digest frame `i` carries in these tests.
    fn named(i: usize) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[..8].copy_from_slice(&(i as u64).to_be_bytes());
        d
    }

    fn digest(i: usize) -> String {
        format!("sha256:{}", crate::hex_of(&named(i)))
    }

    /// Frame `i`, of `len` bytes.
    fn frame(i: usize, len: usize) -> Vec<u8> {
        let mut f = (len as u32).to_be_bytes().to_vec();
        f.extend_from_slice(&named(i));
        f.extend(std::iter::repeat_n(i as u8, len));
        f
    }

    /// A body sending `bytes` in pieces of `piece`, then ending.
    fn body(bytes: &[u8], piece: usize) -> Fed {
        let (tx, body) = Fed::new();
        for p in bytes.chunks(piece) {
            tx.send(Bytes::copy_from_slice(p)).unwrap();
        }
        body
    }

    /// What a store keeps of the chunks it is given, in the order it is done with them.
    type Kept = Arc<Mutex<Vec<(String, Bytes)>>>;

    /// A store keeping what it is given.
    fn keeping(
        kept: &Kept,
    ) -> impl Fn(String, Bytes, Held) -> std::future::Ready<Result<Result<(), Refused>>> {
        let kept = Arc::clone(kept);
        move |digest, bytes, _held| {
            kept.lock().unwrap().push((digest, bytes));
            std::future::ready(Ok(Ok(())))
        }
    }

    const IDLE: Duration = Duration::from_secs(3600);

    /// A pack's frames are read the same whether its body comes in pieces smaller than a
    /// frame's head or in one, and more frames than are stored at once.
    #[tokio::test]
    async fn a_pack_is_read_however_its_body_comes() {
        let n = 2 * IN_FLIGHT + 3;
        let bytes: Vec<u8> = (0..n).flat_map(|i| frame(i, 1 + i * 100)).collect();
        for piece in [7, 1000, bytes.len()] {
            let u = Uploads::new();
            let full = (u.free(), u.readers_free());
            let kept = Kept::default();
            let mut b = body(&bytes, piece);
            let packed = read(&u, &mut b, IDLE, keeping(&kept)).await;
            assert!(packed.stop.is_none(), "{piece}: {:?}", packed.stop);
            assert_eq!(packed.stored, n);
            let mut kept = std::mem::take(&mut *kept.lock().unwrap());
            kept.sort_by_key(|(_, b)| b.len());
            for (i, (d, b)) in kept.iter().enumerate() {
                assert_eq!((d, b.len()), (&digest(i), 1 + i * 100));
                assert!(b.iter().all(|&x| x == i as u8));
            }
            assert_eq!((u.free(), u.readers_free()), full);
        }
        let u = Uploads::new();
        let packed = read(&u, &mut body(&[], 1), IDLE, keeping(&Kept::default())).await;
        assert!(packed.stop.is_none());
        assert_eq!(packed.stored, 0);
    }

    /// A pack of [`MAX_FRAMES`] frames is stored whole; one more stops at it, the frames before
    /// stored.
    #[tokio::test]
    async fn a_pack_carries_at_most_its_frames() {
        for extra in [0, 1] {
            let n = MAX_FRAMES + extra;
            let bytes: Vec<u8> = (0..n).flat_map(|i| frame(i, 1)).collect();
            let u = Uploads::new();
            let kept = Kept::default();
            let packed = read(&u, &mut body(&bytes, 4096), IDLE, keeping(&kept)).await;
            assert_eq!(packed.stored, MAX_FRAMES);
            assert_eq!(kept.lock().unwrap().len(), MAX_FRAMES);
            match (extra, packed.stop) {
                (0, None) => {}
                (1, Some((at, Stop::TooMany))) => assert_eq!(at, MAX_FRAMES),
                (_, stop) => panic!("{extra}: {stop:?}"),
            }
        }
    }

    /// A malformed or cut frame stops the pack there; the frames before it are stored.
    #[tokio::test]
    async fn a_pack_stops_at_a_malformed_frame() {
        let whole = frame(1, 10);
        let mut long = frame(1, 10);
        long[..4].copy_from_slice(&((MAX_CHUNK + 1) as u32).to_be_bytes());
        for (bad, expect) in [
            (whole[..whole.len() - 1].to_vec(), "Broken(Short)"),
            (whole[..10].to_vec(), "Broken(Short)"),
            (frame(1, 0), "Empty"),
            (long, "TooLarge"),
        ] {
            let bytes = [frame(0, 5), bad].concat();
            let u = Uploads::new();
            let full = u.free();
            let packed = read(&u, &mut body(&bytes, 3), IDLE, keeping(&Kept::default())).await;
            assert_eq!(packed.stored, 1);
            let (at, stop) = packed.stop.unwrap();
            assert_eq!((at, format!("{stop:?}").as_str()), (1, expect));
            assert_eq!(u.free(), full);
        }
    }

    /// Every chunk started is waited for, and the first frame not stored answers, however the
    /// chunks finish: a refusal of frame 1 still being stored when frame 2 fails answers.
    #[tokio::test]
    async fn the_first_frame_not_stored_answers() {
        let bytes: Vec<u8> = (0..5).flat_map(|i| frame(i, 10)).collect();
        let failed = Arc::new(Notify::new());
        let done = Arc::new(Mutex::new(Vec::new()));
        // No store settles before all five have started.
        let started = Arc::new(tokio::sync::Barrier::new(5));
        let store = {
            let (failed, done, started) =
                (Arc::clone(&failed), Arc::clone(&done), Arc::clone(&started));
            move |d: String, _: Bytes, held: Held| {
                let (failed, done, started) =
                    (Arc::clone(&failed), Arc::clone(&done), Arc::clone(&started));
                async move {
                    let _held = held;
                    started.wait().await;
                    let r = if d == digest(1) {
                        failed.notified().await;
                        Ok(Err(Refused::Digest))
                    } else if d == digest(2) {
                        failed.notify_one();
                        Err(anyhow::anyhow!("an injected storage failure"))
                    } else {
                        Ok(Ok(()))
                    };
                    done.lock().unwrap().push(d);
                    r
                }
            }
        };
        let u = Uploads::new();
        let full = u.free();
        let packed = read(&u, &mut body(&bytes, bytes.len()), IDLE, store).await;
        assert!(
            matches!(packed.stop, Some((1, Stop::Refused(Refused::Digest)))),
            "{:?}",
            packed.stop
        );
        let mut done = std::mem::take(&mut *done.lock().unwrap());
        done.sort();
        assert_eq!(done, (0..5).map(digest).collect::<Vec<_>>());
        assert_eq!(u.free(), full);
    }

    /// Chunks finishing in the reverse of their frames' order are all stored.
    #[tokio::test]
    async fn chunks_finishing_out_of_order_are_stored() {
        let n = IN_FLIGHT;
        let bytes: Vec<u8> = (0..n).flat_map(|i| frame(i, 10)).collect();
        // Frame i finishes once frame i + 1 has.
        let after: Arc<Vec<Notify>> = Arc::new((0..=n).map(|_| Notify::new()).collect());
        after[n].notify_one();
        let order = Arc::new(Mutex::new(Vec::new()));
        let store = {
            let (after, order) = (Arc::clone(&after), Arc::clone(&order));
            move |d: String, b: Bytes, held: Held| {
                let (after, order) = (Arc::clone(&after), Arc::clone(&order));
                async move {
                    let _held = held;
                    let i = b[0] as usize;
                    after[i + 1].notified().await;
                    order.lock().unwrap().push(i);
                    after[i].notify_one();
                    assert_eq!(d, digest(i));
                    Ok(Ok(()))
                }
            }
        };
        let u = Uploads::new();
        let packed = read(&u, &mut body(&bytes, bytes.len()), IDLE, store).await;
        assert!(packed.stop.is_none(), "{:?}", packed.stop);
        assert_eq!(packed.stored, n);
        assert_eq!(*order.lock().unwrap(), (0..n).rev().collect::<Vec<_>>());
    }

    /// A pack reads nothing before it has a reader's slot and its read-ahead, and nothing of a
    /// chunk before it has its share of the budget; a body stalled for the time allowed is
    /// given up, and what the pack held with it.
    #[tokio::test(start_paused = true)]
    async fn a_pack_reads_only_what_it_may_hold() {
        use std::sync::atomic::Ordering::SeqCst;
        let u = Uploads::new();
        let full = (u.free(), u.readers_free());
        let ahead = uploads::READ_AHEAD / uploads::UNIT;
        let mut readers = Vec::new();
        for _ in 0..uploads::READERS {
            readers.push(u.reader().await.unwrap());
        }
        // The head of a frame of the longest chunk, whose bytes never come.
        let mut head = (MAX_CHUNK as u32).to_be_bytes().to_vec();
        head.extend_from_slice(&named(0));
        let (tx, mut fed) = Fed::new();
        let polls = Arc::clone(&fed.polls);
        tx.send(Bytes::from(head)).unwrap();
        let kept = Kept::default();
        let read = read(&u, &mut fed, uploads::IDLE, keeping(&kept));
        let mut read = std::pin::pin!(read);
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(polls.0.load(SeqCst), 0, "no reader's slot");
        // Less of the budget left, later, than the chunk takes.
        let held = u.take_budget(u.free().1 - 100).await;
        // A slot, but not its read-ahead.
        drop(readers.pop());
        assert_eq!(u.free().1, 100 + ahead);
        let rest = u.take_budget(100).await;
        let one = u.take_budget(1).await;
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(polls.0.load(SeqCst), 0, "no read-ahead");
        assert_eq!(u.readers_free(), 0);
        // Its read-ahead exactly, then the head, and no more.
        drop(one);
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(polls.0.load(SeqCst), 1, "the head");
        assert_eq!(u.free().1, 0);
        drop(rest);
        drop(held);
        // The chunk's share: its bytes are waited for, then given up.
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(polls.0.load(SeqCst), 2);
        let packed = tokio::time::timeout(2 * uploads::IDLE, &mut read)
            .await
            .unwrap();
        assert!(
            matches!(packed.stop, Some((0, Stop::Broken(Broken::Idle)))),
            "{:?}",
            packed.stop
        );
        drop(readers);
        assert_eq!((u.free(), u.readers_free()), full);
        drop(tx);
    }

    /// A pack stopped early still reads the rest of its body, so that its client reads the
    /// answer, keeping nothing of it.
    #[tokio::test]
    async fn a_pack_stopped_early_reads_its_body_to_the_end() {
        let n = 40;
        let bytes: Vec<u8> = (0..n).flat_map(|i| frame(i, 64 << 10)).collect();
        let stored = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let store = {
            let stored = Arc::clone(&stored);
            move |d: String, _: Bytes, held: Held| {
                let stored = Arc::clone(&stored);
                async move {
                    let _held = held;
                    if d == digest(0) {
                        return Ok(Err(Refused::Digest));
                    }
                    stored.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(Ok(()))
                }
            }
        };
        let u = Uploads::new();
        let full = u.free();
        let mut fed = body(&bytes, 1000);
        let packed = read(&u, &mut fed, IDLE, store).await;
        assert!(
            matches!(packed.stop, Some((0, Stop::Refused(Refused::Digest)))),
            "{:?}",
            packed.stop
        );
        assert!(fed.drained());
        // Those started before the refusal was settled, not the rest.
        assert!(stored.load(std::sync::atomic::Ordering::SeqCst) < IN_FLIGHT);
        assert_eq!(u.free(), full);
    }

    /// A pack dropped while it reads, as for a client gone, gives back what it held once the
    /// chunks it started are stored.
    #[tokio::test]
    async fn a_pack_dropped_gives_back_what_it_held() {
        let u = Arc::new(Uploads::new());
        let full = (u.free(), u.readers_free());
        let release = Arc::new(Notify::new());
        let store = {
            let release = Arc::clone(&release);
            move |_: String, _: Bytes, held: Held| {
                let release = Arc::clone(&release);
                async move {
                    release.notified().await;
                    drop(held);
                    Ok(Ok(()))
                }
            }
        };
        let (tx, fed) = Fed::new();
        let polls = Arc::clone(&fed.polls);
        tx.send(Bytes::from(frame(0, 10))).unwrap();
        let task = {
            let u = Arc::clone(&u);
            tokio::spawn(async move {
                let mut fed = fed;
                read(&u, &mut fed, IDLE, store).await
            })
        };
        // Frame 0 started, the body waited on for the next.
        let bound = Duration::from_secs(60);
        tokio::time::timeout(bound, polled(&polls, 2))
            .await
            .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(u.readers_free(), full.1);
        assert_ne!(u.free(), full.0, "frame 0 holds its share until stored");
        release.notify_one();
        tokio::time::timeout(bound, async {
            while u.free() != full.0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(tx);
    }

    /// Every frame of a digest is stored in the chunk's turn, which another upload of it waits
    /// for.
    #[tokio::test]
    async fn frames_of_one_digest_are_stored_in_turn() {
        let n = IN_FLIGHT;
        let bytes: Vec<u8> = (0..n).flat_map(|_| frame(7, 10)).collect();
        let u = Arc::new(Uploads::new());
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let store = {
            let (u, seen) = (Arc::clone(&u), Arc::clone(&seen));
            move |d: String, _: Bytes, held: Held| {
                let (u, seen) = (Arc::clone(&u), Arc::clone(&seen));
                async move {
                    let _held = held;
                    assert_eq!(d, digest(7));
                    assert!(u.turn(&d).try_lock().is_err(), "stored out of its turn");
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(Ok(()))
                }
            }
        };
        let packed = read(&u, &mut body(&bytes, bytes.len()), IDLE, store).await;
        assert!(packed.stop.is_none(), "{:?}", packed.stop);
        assert_eq!(packed.stored, n);
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), n);
        // The same turn for every upload of the chunk while one holds it, and none kept after.
        let turn = u.turn(&digest(7));
        assert!(Arc::ptr_eq(&turn, &u.turn(&digest(7))));
        assert!(!Arc::ptr_eq(&turn, &u.turn(&digest(8))));
        let weak = Arc::downgrade(&turn);
        drop(turn);
        assert!(weak.upgrade().is_none());
    }
}
