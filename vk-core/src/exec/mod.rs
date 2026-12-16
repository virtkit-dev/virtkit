pub mod client;
pub mod server;

use crate::framing::SHARE_MIN;

/// Capacity of the bounded stdin/stdout/stderr data channels (messages of up to
/// 4 KiB): bounds the buffering at ~1 MiB per stream so a fast producer feeding a
/// slow consumer backpressures down to the pipe instead of buffering in memory.
pub(crate) const DATA_CHANNEL_CAPACITY: usize = 256;

/// The most a raw session's client reads, and so frames, at once. With its 4-byte frame
/// header a full chunk is 64 KiB, libkrun's largest vsock packet (`MAX_PKT_BUF_SIZE` in
/// third_party/libkrun/src/devices/src/virtio/vsock/mod.rs). A read returns what is there,
/// so small interactive writes still go out at once.
pub const CLIENT_CHUNK: usize = 64 * 1024 - 4;

/// [`CLIENT_CHUNK`] for the serving end, under 32 KiB so that an agent in a guest sends each
/// frame as one buffer libkrun takes as is. The guest kernel (Linux 6.18) builds a vsock
/// packet of up to 32 KiB less its overheads as one linear buffer (`virtio_vsock_alloc_skb` in
/// include/linux/virtio_vsock.h) and a larger one from page fragments, which libkrun copies
/// into a buffer of its own (`from_tx_virtq_head` in
/// third_party/libkrun/src/devices/src/virtio/vsock/packet.rs).
pub(crate) const SERVER_CHUNK: usize = 31 * 1024;

/// Budget about 256 KiB per raw channel, excluding in-flight reads at each end.
/// Queue `RAW_QUEUE / chunk` reads, with a minimum of two.
const RAW_QUEUE: usize = 256 * 1024;

/// Read and queue limits for one stream.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Chunks {
    /// Maximum bytes per read.
    pub size: usize,
    /// Number of chunks the channel can hold.
    pub capacity: usize,
}

impl Chunks {
    /// Use up to `size` bytes per raw read and 4 KiB for older peers.
    pub fn of(raw: bool, size: usize) -> Chunks {
        if raw {
            Chunks {
                size,
                capacity: (RAW_QUEUE / size).max(2),
            }
        } else {
            Chunks {
                size: 4096,
                capacity: DATA_CHANNEL_CAPACITY,
            }
        }
    }
}

/// Read up to `size` bytes from `src` through `buf`. Return `None` at EOF.
/// Large reads share storage that `buf` can reuse once the last reference drops.
pub(crate) async fn read_chunk(
    src: &mut (impl tokio::io::AsyncRead + Unpin),
    buf: &mut bytes::BytesMut,
    size: usize,
) -> std::io::Result<Option<bytes::Bytes>> {
    use bytes::BufMut;
    use tokio::io::AsyncReadExt;
    buf.clear();
    buf.reserve(size);
    if src.read_buf(&mut (&mut *buf).limit(size)).await? == 0 {
        return Ok(None);
    }
    Ok(Some(take(buf)))
}

/// [`read_chunk`] for a blocking reader. `buf` retains initialized bytes between calls.
/// Only the space split off after a large read needs zeroing again.
pub(crate) fn read_chunk_blocking(
    src: &mut impl std::io::Read,
    buf: &mut bytes::BytesMut,
    size: usize,
) -> std::io::Result<Option<bytes::Bytes>> {
    if buf.len() < size {
        buf.resize(size, 0);
    }
    let n = loop {
        let Some(dst) = buf.get_mut(..size) else {
            return Err(std::io::ErrorKind::InvalidInput.into());
        };
        match src.read(dst) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            read => break read?,
        }
    };
    if n == 0 {
        return Ok(None);
    }
    if n < SHARE_MIN {
        Ok(buf.get(..n).map(bytes::Bytes::copy_from_slice))
    } else {
        Ok(Some(buf.split_to(n).freeze()))
    }
}

fn take(buf: &mut bytes::BytesMut) -> bytes::Bytes {
    if buf.len() < SHARE_MIN {
        bytes::Bytes::copy_from_slice(buf)
    } else {
        buf.split().freeze()
    }
}
