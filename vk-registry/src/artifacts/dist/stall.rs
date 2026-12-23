//! A blocked write starts a [`Pace::stall`] deadline. Writing [`Pace::min`] bytes or
//! completing a flush or shutdown clears it. The next blocked write starts a fresh
//! deadline, so transfer duration is unlimited but a trickle cannot keep a connection
//! alive. A timeout releases the response's leases, descriptors and body slots.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// How slow a peer may read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pace {
    /// How long a peer has, from when a write first waits on it, to take `min` bytes.
    pub stall: Duration,
    pub min: u64,
}

/// Guard registry writes against stalls only while a capability or `/public/` download
/// holds body slots, or while a job or a maintenance key reads a rebuilt copy. Other registry
/// responses have no minimum transfer rate.
#[derive(Clone, Debug, Default)]
pub struct Watch(Arc<AtomicUsize>);

impl Watch {
    /// Apply the guard until the returned value is dropped.
    pub fn hold(&self) -> Watched {
        self.0.fetch_add(1, Ordering::SeqCst);
        Watched(Arc::clone(&self.0))
    }

    fn held(&self) -> bool {
        self.0.load(Ordering::SeqCst) > 0
    }
}

/// [`Watch::hold`]'s hold, let go on drop.
pub struct Watched(Arc<AtomicUsize>);

impl Drop for Watched {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `T`, its writes failed once a peer reads slower than its [`Pace`].
pub struct Stalled<T> {
    inner: T,
    pace: Pace,
    /// When set, the guard applies only while it is held.
    watch: Option<Watch>,
    /// Armed by the first write that could not progress, dropped once `min` bytes moved since,
    /// or once a flush completes: the peer took all there was.
    deadline: Option<Pin<Box<Sleep>>>,
    /// Bytes written since `deadline` was armed.
    moved: u64,
    timed_out: bool,
}

impl<T> Stalled<T> {
    pub fn new(inner: T, pace: Pace) -> Self {
        Stalled {
            inner,
            pace,
            watch: None,
            deadline: None,
            moved: 0,
            timed_out: false,
        }
    }

    /// [`Stalled::new`], guarded only while `watch` is held.
    pub fn watching(inner: T, pace: Pace, watch: Watch) -> Self {
        Stalled {
            watch: Some(watch),
            ..Stalled::new(inner, pace)
        }
    }

    /// `polled`, a write-side poll's result, and the bytes it wrote: pending starts the wait,
    /// or goes on with the one already started, and fails once it has run out; a ready write
    /// fails too if the wait ran out before it, else counts what it moved, and ends the wait
    /// once that is enough; a ready flush or shutdown ends it.
    fn guard<R>(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<R>>,
        moved: impl FnOnce(&R) -> Option<usize>,
    ) -> Poll<io::Result<R>> {
        if self.timed_out {
            return Poll::Ready(Err(stalled()));
        }
        if self.watch.as_ref().is_some_and(|w| !w.held()) {
            self.disarm();
            return polled;
        }
        match polled {
            Poll::Ready(Ok(r)) => {
                match moved(&r) {
                    // A wait that ran out before this poll, its task late to be polled:
                    // what it moves now is past its time.
                    Some(_) if self.deadline.as_ref().is_some_and(|d| d.is_elapsed()) => {
                        self.timed_out = true;
                        self.deadline = None;
                        return Poll::Ready(Err(stalled()));
                    }
                    Some(n) => {
                        self.moved = self.moved.saturating_add(n as u64);
                        if self.moved >= self.pace.min {
                            self.disarm();
                        }
                    }
                    None => self.disarm(),
                }
                Poll::Ready(Ok(r))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if self.deadline.is_none() {
                    self.moved = 0;
                }
                let stall = self.pace.stall;
                let deadline = self
                    .deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(stall)));
                if deadline.as_mut().poll(cx).is_ready() {
                    self.timed_out = true;
                    self.deadline = None;
                    return Poll::Ready(Err(stalled()));
                }
                Poll::Pending
            }
        }
    }

    fn disarm(&mut self) {
        self.deadline = None;
        self.moved = 0;
    }
}

fn stalled() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the peer read too little for too long",
    )
}

impl<T: AsyncRead + Unpin> AsyncRead for Stalled<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Stalled<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.timed_out {
            return Poll::Ready(Err(stalled()));
        }
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.guard(cx, polled, |n| Some(*n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.timed_out {
            return Poll::Ready(Err(stalled()));
        }
        let polled = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.guard(cx, polled, |n| Some(*n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.timed_out {
            return Poll::Ready(Err(stalled()));
        }
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.guard(cx, polled, |_| None)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.timed_out {
            return Poll::Ready(Err(stalled()));
        }
        let polled = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.guard(cx, polled, |_| None)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::AsyncWriteExt;

    use super::*;

    /// A writer that takes bytes only as fast as it is let: `usize::MAX` lets everything
    /// through, `0` makes every method wait, `n` lets `n` bytes more through.
    #[derive(Clone, Default)]
    struct Gate {
        allowed: Arc<Mutex<usize>>,
        waker: Arc<Mutex<Option<std::task::Waker>>>,
    }

    impl Gate {
        fn set(&self, allowed: usize) {
            *self.allowed.lock().unwrap() = allowed;
            if let Some(w) = self.waker.lock().unwrap().take() {
                w.wake();
            }
        }

        fn open(&self, open: bool) {
            self.set(if open { usize::MAX } else { 0 });
        }

        fn poll<R>(
            &self,
            cx: &mut Context<'_>,
            want: usize,
            r: impl FnOnce(usize) -> R,
        ) -> Poll<io::Result<R>> {
            let mut allowed = self.allowed.lock().unwrap();
            if *allowed == 0 {
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = want.min(*allowed);
            if *allowed != usize::MAX {
                *allowed -= n;
            }
            Poll::Ready(Ok(r(n)))
        }
    }

    impl AsyncWrite for Gate {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll(cx, buf.len(), |n| n)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll(cx, 0, |_| ())
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll(cx, 0, |_| ())
        }
    }

    impl AsyncRead for Gate {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    const STALL: Duration = Duration::from_secs(60);
    const PACE: Pace = Pace {
        stall: STALL,
        min: 100,
    };

    /// Let `n` bytes through `gate` every `every`, `times` times, then everything.
    fn trickle(
        gate: &Gate,
        n: usize,
        every: Duration,
        times: usize,
    ) -> tokio::task::JoinHandle<()> {
        let gate = gate.clone();
        tokio::spawn(async move {
            for _ in 0..times {
                tokio::time::sleep(every).await;
                gate.set(n);
            }
            tokio::time::sleep(every).await;
            gate.open(true);
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_write_is_cut() {
        let gate = Gate::default();
        let mut w = Stalled::new(gate.clone(), PACE);
        let e = w.write_all(b"x").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        // and stays cut
        gate.open(true);
        assert!(w.write_all(b"x").await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stall_that_recovers_is_not_cut_and_the_next_is_timed_afresh() {
        let gate = Gate::default();
        let mut w = Stalled::new(gate.clone(), PACE);
        let opener = trickle(&gate, 0, STALL - Duration::from_secs(1), 0);
        w.write_all(&[0; 100]).await.unwrap();
        opener.await.unwrap();
        // A second stall, nearly as long, after the first: timed from its own start.
        gate.open(false);
        let opener = trickle(&gate, 0, STALL - Duration::from_secs(1), 0);
        w.write_all(&[0; 100]).await.unwrap();
        opener.await.unwrap();
    }

    /// A peer that takes a few bytes now and then, too few for its pace, is cut when its
    /// time runs out, its progress notwithstanding.
    #[tokio::test(start_paused = true)]
    async fn a_trickle_is_cut() {
        let gate = Gate::default();
        let mut w = Stalled::new(gate.clone(), PACE);
        let started = tokio::time::Instant::now();
        let _trickle = trickle(&gate, 10, Duration::from_secs(10), 100);
        let e = w.write_all(&[0; 1000]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), STALL);
    }

    /// A peer that keeps its pace is never cut, however long the transfer.
    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_at_its_pace_is_not_cut() {
        let gate = Gate::default();
        let mut w = Stalled::new(gate.clone(), PACE);
        let started = tokio::time::Instant::now();
        let feeder = trickle(&gate, 50, Duration::from_secs(25), 40);
        w.write_all(&[0; 2000]).await.unwrap();
        assert!(started.elapsed() > 10 * STALL);
        feeder.abort();
    }

    /// A completed flush ends a wait: the peer took all there was, and the next wait is
    /// timed afresh however little the last one moved.
    #[tokio::test(start_paused = true)]
    async fn a_flush_ends_the_wait() {
        let gate = Gate::default();
        let mut w = Stalled::new(gate.clone(), PACE);
        let opener = trickle(&gate, 0, Duration::from_secs(1), 0);
        w.write_all(b"x").await.unwrap();
        opener.await.unwrap();
        w.flush().await.unwrap();
        tokio::time::sleep(2 * STALL).await;
        gate.open(false);
        let opener = trickle(&gate, 0, STALL - Duration::from_secs(1), 0);
        w.write_all(b"y").await.unwrap();
        opener.await.unwrap();
    }

    /// Watched, a connection is guarded only while its watch is held.
    #[tokio::test(start_paused = true)]
    async fn a_watched_connection_is_guarded_while_held() {
        let gate = Gate::default();
        let watch = Watch::default();
        let mut w = Stalled::watching(gate.clone(), PACE, watch.clone());
        let opener = trickle(&gate, 0, 3 * STALL, 0);
        w.write_all(b"x").await.unwrap();
        opener.await.unwrap();
        gate.open(false);
        let held = watch.hold();
        assert_eq!(
            w.write_all(b"x").await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        drop(held);
        // let go while a wait was running: the wait ends with it
        let mut w = Stalled::watching(gate.clone(), PACE, watch.clone());
        let held = watch.hold();
        let letgo = tokio::spawn(async move {
            tokio::time::sleep(STALL / 2).await;
            drop(held);
        });
        let opener = trickle(&gate, 0, 2 * STALL, 0);
        w.write_all(b"x").await.unwrap();
        letgo.await.unwrap();
        opener.await.unwrap();
    }

    /// A wait that ran out before the writer is polled again is cut, though the peer took
    /// enough meanwhile.
    #[tokio::test(start_paused = true)]
    async fn a_wait_run_out_before_its_poll_is_cut() {
        let gate = Gate::default();
        let mut w = Stalled::new(gate.clone(), PACE);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut w).poll_write(&mut cx, &[0; 100]).is_pending());
        tokio::time::advance(2 * STALL).await;
        gate.set(100);
        match Pin::new(&mut w).poll_write(&mut cx, &[0; 100]) {
            Poll::Ready(Err(e)) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_flush_and_shutdown_are_cut() {
        let gate = Gate::default();
        let mut w = Stalled::new(gate.clone(), PACE);
        assert_eq!(w.flush().await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let mut w = Stalled::new(gate, PACE);
        assert_eq!(
            w.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
