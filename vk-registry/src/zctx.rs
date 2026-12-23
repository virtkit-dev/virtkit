//! zstd contexts kept between operations.
//!
//! The store uses the safe Rust `zstd-codec` codec. Decoding a large frame into its final
//! buffer takes about 0.4 MiB of decoder state. Smaller reads also need a window buffer.
//! Streaming a large store frame uses about 5–5.5 MiB. Two 2 MiB windows and one block
//! of pending input take up to 4.1 MiB. Tables and block buffers add about 1.0 MiB at
//! `FastDecode` or 1.4 MiB at `Better`. Reusing encoders preserves frame bytes and avoids
//! repeated allocations and page faults on released memory.
//!
//! Streamed HTTP bodies need a `'static` reader or writer, so each adapter owns its context.

use std::io::{self, Read, Write};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::StoredFrames;

/// Largest window a frame may declare, zstd's own default limit for decoders. The
/// window buffer grows with the bytes decoded, not with the declaration.
const MAX_WINDOW: u64 = 1 << 27;

/// A full pool drops additional contexts. With one store level, full idle pools hold up
/// to 128 MiB of decoders, about 13 MiB of `Fast` encoders and up to about 88 MiB of
/// store encoders, roughly 230 MiB in total.
const MAX_IDLE: usize = 16;

/// Retained heap bytes per context. Even a streaming store encoder fits. A sender can
/// select a large window for a pushed or pulled frame, so decoders trim their buffers
/// when the whole context exceeds the limit.
const MAX_KEPT: usize = 8 << 20;

/// A decoder's or an encoder's tables and buffers. Each frame starts from its own header
/// and clears what it reads of them, so a context needs no reset after an abandoned or
/// failed frame.
pub(crate) trait Context: Sized {
    /// Bytes allocated to the context.
    fn size(&self) -> usize;
}

impl Context for zstd_codec::State {
    fn size(&self) -> usize {
        zstd_codec::State::size(self)
    }
}

/// Keep [`ENCODERS`] at a fixed level so identical chunks deduplicate by compressed digest.
const LEVEL: zstd_codec::Level = zstd_codec::Level::Fast;

impl Context for zstd_codec::Encoder {
    fn size(&self) -> usize {
        zstd_codec::Encoder::size(self)
    }
}

/// Idle contexts and their constructor.
pub(crate) struct Pool<T> {
    idle: Mutex<Vec<T>>,
    create: fn() -> T,
}

static DECODERS: Pool<zstd_codec::State> = Pool::new();
/// Encoders for compressed-digest chunks and transparent pushes.
static ENCODERS: Pool<zstd_codec::Encoder> = Pool::with(fast);
/// Local VMs decode stored chunks on first read. On VM disk-image chunks,
/// [`zstd_codec::Level::FastDecode`] decoded about 1.8 times as fast as `Fast`, with 8%
/// larger frames.
static FAST_DECODE_ENCODERS: Pool<zstd_codec::Encoder> = Pool::with(fast_decode);
/// [`zstd_codec::Level::Better`] reduces transfer size for network registries. On VM
/// disk-image chunks, frames were about 8% smaller than `Fast` and decoded 8% slower.
/// Encoding ran at about half the speed of `Fast` in one run and matched it in another.
static BETTER_ENCODERS: Pool<zstd_codec::Encoder> = Pool::with(better);

fn fast() -> zstd_codec::Encoder {
    zstd_codec_cpu::encoder(LEVEL)
}

fn fast_decode() -> zstd_codec::Encoder {
    zstd_codec_cpu::encoder(zstd_codec::Level::FastDecode)
}

fn better() -> zstd_codec::Encoder {
    zstd_codec_cpu::encoder(zstd_codec::Level::Better)
}

fn store_pool(frames: StoredFrames) -> &'static Pool<zstd_codec::Encoder> {
    match frames {
        StoredFrames::Local => &FAST_DECODE_ENCODERS,
        StoredFrames::Served => &BETTER_ENCODERS,
    }
}

impl Pool<zstd_codec::State> {
    const fn new() -> Self {
        Self::with(zstd_codec_cpu::state)
    }
}

impl<T: Context> Pool<T> {
    const fn with(create: fn() -> T) -> Self {
        Pool {
            idle: Mutex::new(Vec::new()),
            create,
        }
    }

    /// The idle list remains valid after a panic because each push or pop is complete
    /// or has made no change.
    fn idle(&self) -> MutexGuard<'_, Vec<T>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An idle context, or a new one if the pool is empty.
    fn take(&'static self) -> Pooled<T> {
        // Pop in a separate statement so the lock is released before creating one.
        let kept = self.idle().pop();
        Pooled {
            ctx: Some(kept.unwrap_or_else(self.create)),
            pool: self,
        }
    }
}

/// A checked-out context. On drop, its [`Pool`] keeps it if both limits allow.
pub(crate) struct Pooled<T: Context + 'static> {
    /// `None` only after `drop` takes the context.
    ctx: Option<T>,
    pool: &'static Pool<T>,
}

impl<T: Context> Pooled<T> {
    /// Take the context out. Nothing goes back to the pool unless [`Pooled::put`] does.
    fn take(&mut self) -> Option<T> {
        self.ctx.take()
    }

    fn put(&mut self, ctx: T) {
        self.ctx = Some(ctx);
    }
}

impl<T: Context> Drop for Pooled<T> {
    fn drop(&mut self) {
        let Some(ctx) = self.ctx.take() else {
            return;
        };
        if ctx.size() > MAX_KEPT {
            return;
        }
        let mut idle = self.pool.idle();
        if idle.len() < MAX_IDLE {
            idle.push(ctx);
        }
    }
}

/// Counts the bytes its reader returned.
struct Counted<R> {
    inner: R,
    bytes: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes = self.bytes.saturating_add(n as u64);
        Ok(n)
    }
}

/// Reads concatenated frames as one stream, buffering one compressed block at a time.
/// Empty input is an incomplete frame, as with `zstd::stream::read::Decoder`.
pub(crate) struct Decoder<R: Read> {
    /// `None` only after `drop` takes the reader.
    reader: Option<zstd_codec::Reader<Counted<R>>>,
    state: Pooled<zstd_codec::State>,
}

impl<R: Read> Read for Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(reader) = self.reader.as_mut() else {
            return Err(io::Error::other("missing zstd context"));
        };
        let n = reader.read(buf)?;
        if n == 0 && !buf.is_empty() && reader.get_ref().bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete frame",
            ));
        }
        Ok(n)
    }
}

impl<R: Read> Drop for Decoder<R> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            // Keep the tables of a state whose window buffer grew past the limit.
            let mut state = reader.into_state();
            state.trim(MAX_KEPT);
            self.state.put(state);
        }
    }
}

/// Decode frames from `reader`. A file or a byte slice needs no buffering in between.
pub(crate) fn decoder<R: Read>(reader: R) -> io::Result<Decoder<R>> {
    decoder_from(&DECODERS, reader)
}

fn decoder_from<R: Read>(
    pool: &'static Pool<zstd_codec::State>,
    reader: R,
) -> io::Result<Decoder<R>> {
    let mut state = pool.take();
    let taken = state
        .take()
        .ok_or_else(|| io::Error::other("missing zstd context"))?;
    let counted = Counted {
        inner: reader,
        bytes: 0,
    };
    Ok(Decoder {
        reader: Some(zstd_codec::Reader::with_state(counted, MAX_WINDOW, taken)),
        state,
    })
}

/// Decode concatenated frames to the same bytes as `zstd::decode_all`.
pub(crate) fn decode_all(frames: &[u8]) -> io::Result<Vec<u8>> {
    // The sender controls the first frame's size claim: zero-fill at most this much of
    // it, and only if the allocation succeeds.
    const MAX_FILLED: u64 = 4 << 20;
    let declared = zstd_codec::content_size(frames).ok().flatten();
    let filled_up_front = declared.unwrap_or(0).min(MAX_FILLED) as usize;
    let mut out = Vec::new();
    let mut decoder = decoder(frames)?;
    let mut filled = 0;
    if out.try_reserve_exact(filled_up_front).is_ok() {
        // A read into room for the whole frame decodes in place, without a window
        // buffer in between.
        out.resize(filled_up_front, 0);
        while filled < out.len() {
            match decoder.read(out.get_mut(filled..).unwrap_or_default())? {
                0 => break,
                n => filled += n,
            }
        }
    }
    out.truncate(filled);
    // The rest of a larger first frame, and any following frames.
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

/// Writes one zstd frame to `W`. Call [`finish`] to end it.
pub(crate) struct Encoder<W: Write> {
    /// `None` only after `finish` or `drop` takes the writer.
    writer: Option<zstd_codec::Writer<W>>,
    state: Pooled<zstd_codec::Encoder>,
}

impl<W: Write> Encoder<W> {
    fn writer(&mut self) -> io::Result<&mut zstd_codec::Writer<W>> {
        self.writer
            .as_mut()
            .ok_or_else(|| io::Error::other("missing zstd encoder"))
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer()?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer()?.flush()
    }
}

/// An abandoned frame leaves nothing in the state the next one reads.
impl<W: Write> Drop for Encoder<W> {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            self.state.put(trimmed(writer.into_state()));
        }
    }
}

/// Release the encoder's buffers if their combined capacity exceeds the retention limit.
fn trimmed(mut state: zstd_codec::Encoder) -> zstd_codec::Encoder {
    state.trim(MAX_KEPT);
    state
}

/// Write one stored frame with its content size in the header. The input length must
/// match `raw_len`. Calling [`finish`] as the first operation overrides the pledge and
/// writes an empty frame.
pub(crate) fn store_encoder<W: Write>(
    writer: W,
    raw_len: u64,
    frames: StoredFrames,
) -> io::Result<Encoder<W>> {
    encoder_from(store_pool(frames), writer, Some(raw_len))
}

fn encoder_from<W: Write>(
    pool: &'static Pool<zstd_codec::Encoder>,
    writer: W,
    raw_len: Option<u64>,
) -> io::Result<Encoder<W>> {
    let mut state = pool.take();
    let taken = state
        .take()
        .ok_or_else(|| io::Error::other("missing zstd context"))?;
    Ok(Encoder {
        writer: Some(zstd_codec::Writer::with_state(writer, raw_len, taken)),
        state,
    })
}

/// Read `raw` directly into a new compressed frame. The bytes match streaming output
/// with a pledge of `raw.len()` when `sized` is true, or without a pledge otherwise.
pub(crate) fn compress(raw: &[u8], sized: bool) -> io::Result<Vec<u8>> {
    compress_from(&ENCODERS, raw, sized, Vec::new())
}

/// The longest frame [`compress_stored`] makes of `len` bytes: the bytes themselves where they
/// do not compress, a 3-byte header for each block, of at least 8 KiB, and the frame's header
/// and checksum, with room to spare.
pub(crate) fn compressed_bound(len: usize) -> usize {
    len + len / 1024 + 64
}

/// Compress `raw` to the same frame as [`store_encoder`].
pub(crate) fn compress_stored(raw: &[u8], frames: StoredFrames) -> io::Result<Vec<u8>> {
    compress_from(store_pool(frames), raw, true, Vec::new())
}

/// [`compress_stored`], in a buffer of [`compressed_bound`] made at once, which it never
/// outgrows: what it takes is known before it starts.
pub(crate) fn compress_stored_bounded(raw: &[u8], frames: StoredFrames) -> io::Result<Vec<u8>> {
    let frame = Vec::with_capacity(compressed_bound(raw.len()));
    compress_from(store_pool(frames), raw, true, frame)
}

fn compress_from(
    pool: &'static Pool<zstd_codec::Encoder>,
    raw: &[u8],
    sized: bool,
    mut frame: Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut state = pool.take();
    let mut enc = state
        .take()
        .ok_or_else(|| io::Error::other("missing zstd context"))?;
    match sized {
        true => enc.compress(raw, &mut frame),
        false => enc.compress_unsized(raw, &mut frame),
    }
    state.put(trimmed(enc));
    Ok(frame)
}

/// Finish the frame and return the underlying writer. Discard the encoder state on error.
pub(crate) fn finish<W: Write>(mut encoder: Encoder<W>) -> io::Result<W> {
    let writer = encoder
        .writer
        .take()
        .ok_or_else(|| io::Error::other("missing zstd encoder"))?;
    let (inner, state) = writer.finish()?;
    encoder.state.put(trimmed(state));
    Ok(inner)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A frame of bytes that do not compress fits its bound, in the buffer made for it.
    #[test]
    fn a_frame_fits_its_bound() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let noise: Vec<u8> = (0..(16 << 20) + 1)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        for len in [
            0,
            1,
            8 << 10,
            (128 << 10) + 1,
            1 << 20,
            16 << 20,
            (16 << 20) + 1,
        ] {
            for frames in [StoredFrames::Local, StoredFrames::Served] {
                let raw = &noise[..len];
                let frame = compress_stored_bounded(raw, frames).unwrap();
                assert!(
                    frame.len() <= compressed_bound(len),
                    "{len}: {}",
                    frame.len()
                );
                assert_eq!(frame.capacity(), compressed_bound(len), "{len}");
            }
        }
    }

    /// Partly compressible test data with a repeatable mix of random and patterned bytes.
    pub(crate) fn sample(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|i| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                if i % 7 < 4 {
                    (state >> 56) as u8
                } else {
                    (i % 13) as u8
                }
            })
            .collect()
    }

    /// Encode `raw` with the C library, its size in the header.
    fn reference_frame(raw: &[u8]) -> Vec<u8> {
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.set_pledged_src_size(Some(raw.len() as u64)).unwrap();
        enc.include_contentsize(true).unwrap();
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    fn encode(pool: &'static Pool<zstd_codec::Encoder>, raw: &[u8]) -> Vec<u8> {
        let mut enc = encoder_from(pool, Vec::new(), Some(raw.len() as u64)).unwrap();
        enc.write_all(raw).unwrap();
        finish(enc).unwrap()
    }

    fn encode_unsized(pool: &'static Pool<zstd_codec::Encoder>, raw: &[u8]) -> Vec<u8> {
        let mut enc = encoder_from(pool, Vec::new(), None).unwrap();
        enc.write_all(raw).unwrap();
        finish(enc).unwrap()
    }

    /// The frame a new encoder writes for `raw`, checked against the C decoder.
    fn fresh_frame(raw: &[u8], sized: bool) -> Vec<u8> {
        fresh_frame_at(LEVEL, raw, sized)
    }

    /// [`fresh_frame`] at `level`.
    fn fresh_frame_at(level: zstd_codec::Level, raw: &[u8], sized: bool) -> Vec<u8> {
        let pledged = sized.then_some(raw.len() as u64);
        let state = zstd_codec::Encoder::new(level);
        let mut enc = zstd_codec::Writer::with_state(Vec::new(), pledged, state);
        enc.write_all(raw).unwrap();
        let frame = enc.finish().unwrap().0;
        let back = zstd::decode_all(&frame[..]).unwrap();
        assert!(back == raw, "{} bytes back from {}", back.len(), raw.len());
        frame
    }

    /// Streamed and one-shot store frames match at each level. Pushes use `Fast`.
    #[test]
    fn a_store_keeps_frames_of_its_level() {
        for (len, seed) in [(0, 41), (300, 42), (100_000, 43), (3 << 20, 44)] {
            let raw = sample(len, seed);
            for (frames, level) in [
                (StoredFrames::Local, zstd_codec::Level::FastDecode),
                (StoredFrames::Served, zstd_codec::Level::Better),
            ] {
                let want = fresh_frame_at(level, &raw, true);
                assert_eq!(compress_stored(&raw, frames).unwrap(), want, "{len} bytes");
                let mut enc = store_encoder(Vec::new(), raw.len() as u64, frames).unwrap();
                enc.write_all(&raw).unwrap();
                assert_eq!(finish(enc).unwrap(), want, "{len} bytes");
            }
            assert_eq!(compress(&raw, true).unwrap(), fresh_frame(&raw, true));
        }
    }

    fn decode(pool: &'static Pool<zstd_codec::State>, frames: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        decoder_from(pool, frames)?.read_to_end(&mut out)?;
        Ok(out)
    }

    /// On the shared pool, [`decode_all`] matches `zstd::decode_all` on concatenated
    /// frames and fails on a truncated final frame.
    #[test]
    fn decode_all_matches_zstd() {
        let (a, b) = (sample(300_000, 20), sample(10, 21));
        let frames = [reference_frame(&a), reference_frame(&b)].concat();
        assert_eq!(decode_all(&frames).unwrap(), [a, b].concat());
        assert_eq!(
            decode_all(&frames).unwrap(),
            zstd::decode_all(&frames[..]).unwrap()
        );
        assert!(decode_all(&frames[..frames.len() - 3]).is_err());
    }

    /// A frame declaring more than [`decode_all`] fills up front still decodes whole.
    #[test]
    fn decode_all_reads_past_its_reservation() {
        let raw = vec![7u8; 40 << 20];
        let back = decode_all(&reference_frame(&raw)).unwrap();
        // Avoid printing two 40 MiB buffers on failure.
        assert!(back == raw, "{} bytes back from {}", back.len(), raw.len());
    }

    /// A reused encoder produces the same frame bytes as a fresh encoder, whether the
    /// preceding input was larger or smaller.
    #[test]
    fn a_reused_encoder_writes_the_frames_a_new_one_does() {
        static POOL: Pool<zstd_codec::Encoder> = Pool::with(fast);
        for (len, seed) in [
            (0, 1),
            (1, 2),
            (100_000, 3),
            (5 << 20, 4),
            (300, 5),
            (5 << 20, 6),
            (70_000, 7),
        ] {
            let raw = sample(len, seed);
            assert_eq!(encode(&POOL, &raw), fresh_frame(&raw, true), "{len} bytes");
            assert_eq!(POOL.idle().len(), 1, "the context went back to the pool");
        }
    }

    /// Reused and fresh encoders must produce identical unsized frames after larger,
    /// smaller or sized writes.
    #[test]
    fn a_reused_encoder_writes_the_unsized_frames_a_new_one_does() {
        static POOL: Pool<zstd_codec::Encoder> = Pool::with(fast);
        for (len, seed) in [
            (0, 31),
            (1, 32),
            (100_000, 33),
            (16 << 20, 34),
            (300, 35),
            (5 << 20, 36),
            (70_000, 37),
        ] {
            let raw = sample(len, seed);
            let frame = encode_unsized(&POOL, &raw);
            assert_eq!(frame, fresh_frame(&raw, false), "{len} bytes");
            assert_eq!(compress(&raw, false).unwrap(), frame, "{len} bytes");
            assert_eq!(compress(&raw, true).unwrap(), fresh_frame(&raw, true));
            // The size of an empty frame is known when it ends.
            assert_eq!(
                zstd_codec::content_size(&frame).unwrap(),
                (len == 0).then_some(0),
                "{len} bytes"
            );
            assert_eq!(POOL.idle().len(), 1, "the context went back to the pool");
            // A sized frame in between leaves neither its pledge nor its flag behind.
            assert_eq!(encode(&POOL, &raw), fresh_frame(&raw, true), "{len} bytes");
        }
    }

    /// An abandoned or failed frame leaves no state in the next encoding.
    #[test]
    fn an_abandoned_encoder_is_reset_before_reuse() {
        static POOL: Pool<zstd_codec::Encoder> = Pool::with(fast);
        let raw = sample(400_000, 8);

        let mut enc = encoder_from(&POOL, Vec::new(), Some(raw.len() as u64)).unwrap();
        enc.write_all(&raw[..raw.len() / 2]).unwrap();
        drop(enc);
        assert_eq!(POOL.idle().len(), 1);
        assert_eq!(encode(&POOL, &raw), fresh_frame(&raw, true));

        // Finishing with fewer bytes than pledged fails.
        let mut enc = encoder_from(&POOL, Vec::new(), Some(raw.len() as u64)).unwrap();
        enc.write_all(&raw[..10]).unwrap();
        assert!(finish(enc).is_err(), "a short frame must not finish");
        assert_eq!(POOL.idle().len(), 0, "the failed frame took its state");
        assert_eq!(encode(&POOL, &raw), fresh_frame(&raw, true));

        // Finishing immediately overrides the pledge.
        let enc = encoder_from(&POOL, Vec::new(), Some(raw.len() as u64)).unwrap();
        assert_eq!(finish(enc).unwrap(), fresh_frame(&[], true));
        assert_eq!(encode(&POOL, &raw), fresh_frame(&raw, true));
    }

    /// Threads sharing a pool each get a context of their own and write the frames a
    /// fresh encoder does.
    #[test]
    fn concurrent_encoders_do_not_share_a_context() {
        static POOL: Pool<zstd_codec::Encoder> = Pool::with(fast);
        std::thread::scope(|scope| {
            for seed in 50..58 {
                scope.spawn(move || {
                    for round in 0..20 {
                        let raw = sample(50_000 + 7_000 * round, seed + round as u64);
                        assert_eq!(encode(&POOL, &raw), fresh_frame(&raw, true));
                    }
                });
            }
        });
        let idle = POOL.idle().len();
        assert!((1..=8).contains(&idle), "{idle} idle contexts");
    }

    /// A reused decoder reads back-to-back frames and still decodes a valid frame
    /// after truncated or corrupt input.
    #[test]
    fn a_reused_decoder_reads_what_a_new_one_does() {
        static POOL: Pool<zstd_codec::State> = Pool::new();
        let (a, b) = (sample(300_000, 9), sample(5 << 20, 10));
        let (fa, fb) = (reference_frame(&a), reference_frame(&b));

        assert_eq!(decode(&POOL, &fa).unwrap(), a);
        assert_eq!(decode(&POOL, &fb).unwrap(), b);
        assert_eq!(
            decode(&POOL, &[fa.clone(), fb.clone()].concat()).unwrap(),
            [a.clone(), b.clone()].concat()
        );
        assert_eq!(
            decode(&POOL, &[]).ok(),
            zstd::decode_all(&[][..]).ok(),
            "no input at all"
        );

        let cut = decode(&POOL, &fb[..fb.len() / 2]).unwrap_err();
        assert_eq!(cut.kind(), io::ErrorKind::UnexpectedEof, "{cut}");
        let mut head = [0u8; 1000];
        decoder_from(&POOL, &fb[..])
            .unwrap()
            .read_exact(&mut head)
            .unwrap();
        assert_eq!(head[..], b[..1000]);
        assert_eq!(decode(&POOL, &fa).unwrap(), a);

        // Corrupt compressed data can decode successfully to different bytes.
        assert!(decode(&POOL, b"not a zstd frame").is_err());
        let mut corrupt = fa.clone();
        let mid = corrupt.len() / 2;
        corrupt[mid..mid + 64].fill(0xff);
        assert_ne!(decode(&POOL, &corrupt).ok(), Some(a.clone()));
        assert_eq!(decode(&POOL, &fa).unwrap(), a);

        assert_eq!(POOL.idle().len(), 1, "one context served them all");
        let mut theirs = Vec::new();
        zstd::stream::read::Decoder::new(&fb[..])
            .unwrap()
            .read_to_end(&mut theirs)
            .unwrap();
        let mut ours = Vec::new();
        decoder_from(&POOL, &fb[..])
            .unwrap()
            .read_to_end(&mut ours)
            .unwrap();
        assert_eq!(ours, theirs);
    }

    /// The pool keeps at most [`MAX_IDLE`] contexts, however many were out at once, and
    /// none larger than [`MAX_KEPT`].
    #[test]
    fn the_pool_is_bounded() {
        static POOL: Pool<zstd_codec::State> = Pool::new();
        let out: Vec<_> = (0..MAX_IDLE + 5).map(|_| POOL.take()).collect();
        assert_eq!(POOL.idle().len(), 0);
        drop(out);
        assert_eq!(POOL.idle().len(), MAX_IDLE);

        // A window wider than the retention limit lets the decoder's buffer grow past it.
        // The state is kept without that buffer.
        static BIG: Pool<zstd_codec::State> = Pool::new();
        let raw = sample(12 << 20, 11);
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.window_log(26).unwrap();
        enc.write_all(&raw).unwrap();
        let frame = enc.finish().unwrap();
        assert_eq!(decode(&BIG, &frame).unwrap(), raw);
        let kept: Vec<usize> = BIG.idle().iter().map(Context::size).collect();
        assert_eq!(kept.len(), 1);
        assert!(kept[0] <= MAX_KEPT, "{} bytes kept", kept[0]);
        assert_eq!(decode(&BIG, &reference_frame(&raw)).unwrap(), raw);
        assert_eq!(BIG.idle().len(), 1);
    }
}
