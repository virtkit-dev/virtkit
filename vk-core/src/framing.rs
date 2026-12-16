//! Each frame starts with a big-endian `u32`. The top two bits identify the frame kind
//! and the remaining 30 give the payload length in bytes.
//!
//! Kind 0 carries a MessagePack [`Message`]. Its header is the plain length expected by
//! protocol 4 and earlier. Kinds 1, 2 and 3 carry unencoded stdin, stdout and stderr
//! as [`Message::Data`]. The decoder shares payloads of at least 4 KiB and copies
//! smaller ones.
//!
//! Both ends send and accept raw frames only after a `raw` request. Clients request
//! them only from agents running [`crate::messages::RAW_DATA_PROTOCOL`] or later.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio_util::codec::{Decoder, Encoder, FramedRead, FramedWrite};

use crate::messages::{Fd, Message};

/// Any bidirectional byte stream a virtkit-agent conversation can run over
/// (unix socket, vsock, ...).
pub trait Connection: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Connection for T {}

pub type SerStream = FramedRead<ReadHalf<Box<dyn Connection>>, Codec>;
pub type DeSink = FramedWrite<WriteHalf<Box<dyn Connection>>, Codec>;

pub fn wrap_stream(stream: impl Connection + 'static) -> (SerStream, DeSink) {
    let (read, write) = tokio::io::split(Box::new(stream) as Box<dyn Connection>);
    let codec = Codec::default();
    (
        FramedRead::new(read, codec.clone()),
        FramedWrite::new(write, codec),
    )
}

const HEADER: usize = 4;
const KIND_SHIFT: u32 = 30;
const LEN_MASK: u32 = (1 << KIND_SHIFT) - 1;
/// The largest message, as `LengthDelimitedCodec`'s default bounded it before.
const MAX_MESSAGE: usize = 8 << 20;
/// The largest raw data frame: well over any chunk a peer sends.
const MAX_DATA: usize = 1 << 20;
/// Copy smaller payloads so a single keystroke cannot retain the whole read buffer.
pub(crate) const SHARE_MIN: usize = 4096;

/// Both halves share the raw mode for this connection. The client sets it when encoding
/// the request and the server when decoding it.
#[derive(Clone, Default)]
pub struct Codec {
    raw: Arc<AtomicBool>,
}

impl Codec {
    fn raw(&self) -> bool {
        // Acquire pairs with the Release in `note`: the decoder half that saw the request and
        // the encoder half answering it may run on different threads.
        self.raw.load(Ordering::Acquire)
    }

    /// Note a request that asks for raw data.
    fn note(&self, msg: &Message) {
        if msg.asks_raw() {
            self.raw.store(true, Ordering::Release);
        }
    }
}

fn kind(fd: Fd) -> u32 {
    match fd {
        Fd::Stdin => 1,
        Fd::Stdout => 2,
        Fd::Stderr => 3,
    }
}

fn invalid(msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl Decoder for Codec {
    type Item = Message;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<Message>> {
        let Some(header) = src.get(..HEADER) else {
            return Ok(None);
        };
        let header = u32::from_be_bytes(header.try_into().unwrap_or_default());
        let (kind, len) = (header >> KIND_SHIFT, (header & LEN_MASK) as usize);
        let (max, fd) = match kind {
            0 => (MAX_MESSAGE, None),
            1 => (MAX_DATA, Some(Fd::Stdin)),
            2 => (MAX_DATA, Some(Fd::Stdout)),
            _ => (MAX_DATA, Some(Fd::Stderr)),
        };
        if len > max {
            return Err(invalid(format!("a {len}-byte frame of kind {kind}")));
        }
        if fd.is_some() && !self.raw() {
            return Err(invalid("raw data on a session that did not ask for it"));
        }
        if src.len() < HEADER + len {
            src.reserve(HEADER + len - src.len());
            return Ok(None);
        }
        src.advance(HEADER);
        let payload = src.split_to(len);
        let Some(fd) = fd else {
            let msg: Message = rmp_serde::from_slice(&payload).map_err(invalid)?;
            self.note(&msg);
            return Ok(Some(msg));
        };
        let msg = if len < SHARE_MIN {
            Bytes::copy_from_slice(&payload)
        } else {
            payload.freeze()
        };
        Ok(Some(Message::Data { fd, msg }))
    }
}

impl Encoder<Message> for Codec {
    type Error = io::Error;

    fn encode(&mut self, msg: Message, dst: &mut BytesMut) -> io::Result<()> {
        self.note(&msg);
        let start = dst.len();
        match msg {
            Message::Data { fd, msg } if self.raw() => {
                if msg.len() > MAX_DATA {
                    return Err(invalid(format!("a {}-byte data frame", msg.len())));
                }
                dst.reserve(HEADER + msg.len());
                dst.put_u32(kind(fd) << KIND_SHIFT | msg.len() as u32);
                dst.put_slice(&msg);
            }
            msg => {
                dst.put_u32(0);
                if let Err(e) = rmp_serde::encode::write(&mut dst.writer(), &msg) {
                    dst.truncate(start);
                    return Err(invalid(e));
                }
                let len = dst.len() - start - HEADER;
                if len > MAX_MESSAGE {
                    dst.truncate(start);
                    return Err(invalid(format!("a {len}-byte message")));
                }
                dst[start..start + HEADER].copy_from_slice(&(len as u32).to_be_bytes());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bytes::{Bytes, BytesMut};
    use tokio_util::codec::{Decoder, Encoder};

    use super::Codec;
    use crate::messages::{Fd, Message};

    fn data(fd: Fd, msg: &[u8]) -> Message {
        Message::Data {
            fd,
            msg: Bytes::copy_from_slice(msg),
        }
    }

    fn connect(raw: bool) -> Message {
        Message::CmdConnect {
            target: "t".into(),
            raw,
        }
    }

    fn encode(codec: &mut Codec, msg: Message) -> BytesMut {
        let mut wire = BytesMut::new();
        codec.encode(msg, &mut wire).unwrap();
        wire
    }

    /// Without a raw request, use protocol 4 framing (big-endian length followed by MessagePack).
    #[test]
    fn a_session_without_raw_frames_as_protocol_4() {
        let mut codec = Codec::default();
        assert_eq!(
            &encode(&mut codec, connect(false))[..],
            b"\0\0\0\x0f\x81\xaaCmdConnect\x91\xa1t"
        );
        assert_eq!(
            &encode(&mut codec, data(Fd::Stdin, &[1, 200]))[..],
            b"\0\0\0\x11\x81\xa4Data\x92\xa5Stdin\x92\x01\xcc\xc8"
        );
        let mut wire = BytesMut::from(&b"\0\0\0\x12\x81\xa4Data\x92\xa6Stdout\x92\x01\xcc\xc8"[..]);
        match codec.decode(&mut wire).unwrap() {
            Some(Message::Data { fd, msg }) => {
                assert_eq!((fd, &msg[..]), (Fd::Stdout, &[1, 200][..]))
            }
            other => panic!("{other:?}"),
        }
    }

    /// A raw frame before any raw request is an error, not data.
    #[test]
    fn raw_frames_need_a_raw_request() {
        let mut codec = Codec::default();
        let mut wire = BytesMut::from(&b"\x80\0\0\x02ab"[..]);
        assert!(codec.decode(&mut wire).is_err());
        let _ = encode(&mut codec, connect(false));
        let mut wire = BytesMut::from(&b"\x80\0\0\x02ab"[..]);
        assert!(codec.decode(&mut wire).is_err());
    }

    /// A raw request enables raw frames in both directions. The decoder shares the read
    /// buffer for large payloads and copies small ones.
    #[test]
    fn a_raw_request_switches_both_ends_to_raw_frames() {
        let (mut client, mut server) = (Codec::default(), Codec::default());
        let mut wire = encode(&mut client, connect(true));
        assert!(server.decode(&mut wire).unwrap().unwrap().asks_raw());

        let big: Vec<u8> = (0..=255).cycle().take(64 * 1024 - 4).collect();
        let mut wire = encode(&mut client, data(Fd::Stdin, &big));
        assert_eq!(wire.len(), 4 + big.len());
        assert_eq!(wire[..4], (0x4000_0000u32 | big.len() as u32).to_be_bytes());
        let start = wire[4..].as_ptr();
        match server.decode(&mut wire).unwrap() {
            Some(Message::Data { fd: Fd::Stdin, msg }) => {
                assert!(msg == big);
                assert_eq!(msg.as_ptr(), start, "copied");
            }
            other => panic!("{other:?}"),
        }

        let mut wire = encode(&mut server, data(Fd::Stderr, b"ab"));
        assert_eq!(&wire[..], b"\xc0\0\0\x02ab");
        // a frame arriving in pieces
        let mut partial = wire.split_to(3);
        assert!(client.decode(&mut partial).unwrap().is_none());
        partial.unsplit(wire);
        match client.decode(&mut partial).unwrap() {
            Some(Message::Data {
                fd: Fd::Stderr,
                msg,
            }) => assert_eq!(&msg[..], b"ab"),
            other => panic!("{other:?}"),
        }
        assert!(partial.is_empty());

        // control messages stay msgpack
        let mut wire = encode(&mut server, Message::StartOK);
        assert_eq!(wire[..4], [0, 0, 0, wire.len() as u8 - 4]);
        assert!(matches!(
            client.decode(&mut wire).unwrap(),
            Some(Message::StartOK)
        ));
    }

    /// An empty raw frame is a header alone and decodes as empty data.
    #[test]
    fn an_empty_raw_frame_round_trips() {
        let (mut client, mut server) = (Codec::default(), Codec::default());
        let mut wire = encode(&mut client, connect(true));
        assert!(server.decode(&mut wire).unwrap().unwrap().asks_raw());
        let mut wire = encode(&mut server, data(Fd::Stdout, b""));
        assert_eq!(&wire[..], b"\x80\0\0\0");
        match client.decode(&mut wire).unwrap() {
            Some(Message::Data {
                fd: Fd::Stdout,
                msg,
            }) => assert!(msg.is_empty()),
            other => panic!("{other:?}"),
        }
        assert!(wire.is_empty());
    }

    /// Raw data over the frame limit is refused at encoding, leaving the buffer as it was.
    #[test]
    fn oversized_raw_data_is_not_encoded() {
        let mut codec = Codec::default();
        let _ = encode(&mut codec, connect(true));
        let mut wire = BytesMut::from(&b"queued"[..]);
        let big = data(Fd::Stdin, &vec![0; super::MAX_DATA + 1]);
        assert!(codec.encode(big, &mut wire).is_err());
        assert_eq!(&wire[..], b"queued");
    }

    #[test]
    fn oversized_frames_are_refused() {
        let mut codec = Codec::default();
        let mut wire = BytesMut::from(&b"\x01\0\0\x01"[..]);
        assert!(codec.decode(&mut wire).is_err());
        let _ = encode(&mut codec, connect(true));
        let mut wire = BytesMut::from(&b"\x40\x10\0\x01"[..]);
        assert!(codec.decode(&mut wire).is_err());
    }
}
