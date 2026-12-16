//! The agent protocol's framing: each frame is a big-endian `u32` length, then a msgpack
//! [`Message`] of that many bytes.

use std::io;

use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio_util::codec::{Decoder, Encoder, FramedRead, FramedWrite};

use crate::messages::Message;

/// Any bidirectional byte stream a virtkit-agent conversation can run over
/// (unix socket, vsock, ...).
pub trait Connection: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Connection for T {}

pub type SerStream = FramedRead<ReadHalf<Box<dyn Connection>>, Codec>;
pub type DeSink = FramedWrite<WriteHalf<Box<dyn Connection>>, Codec>;

pub fn wrap_stream(stream: impl Connection + 'static) -> (SerStream, DeSink) {
    let (read, write) = tokio::io::split(Box::new(stream) as Box<dyn Connection>);
    (FramedRead::new(read, Codec), FramedWrite::new(write, Codec))
}

const HEADER: usize = 4;
/// The largest message, as `LengthDelimitedCodec`'s default bounded it before.
const MAX_MESSAGE: usize = 8 << 20;

/// Encodes and decodes one connection's frames.
#[derive(Clone, Copy, Debug, Default)]
pub struct Codec;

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
        let len = u32::from_be_bytes(header.try_into().unwrap_or_default()) as usize;
        if len > MAX_MESSAGE {
            return Err(invalid(format!("a {len}-byte frame")));
        }
        if src.len() < HEADER + len {
            src.reserve(HEADER + len - src.len());
            return Ok(None);
        }
        src.advance(HEADER);
        let payload = src.split_to(len);
        rmp_serde::from_slice(&payload).map(Some).map_err(invalid)
    }
}

impl Encoder<Message> for Codec {
    type Error = io::Error;

    fn encode(&mut self, msg: Message, dst: &mut BytesMut) -> io::Result<()> {
        let start = dst.len();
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
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bytes::{Bytes, BytesMut};
    use tokio_util::codec::{Decoder, Encoder};

    use super::Codec;
    use crate::messages::{Fd, Message};

    fn encode(msg: Message) -> BytesMut {
        let mut wire = BytesMut::new();
        Codec.encode(msg, &mut wire).unwrap();
        wire
    }

    /// Check the exact length prefix and MessagePack bytes used with `tokio-serde`.
    #[test]
    fn frames_are_a_length_then_msgpack() {
        assert_eq!(
            &encode(Message::CmdConnect { target: "t".into() })[..],
            b"\0\0\0\x0f\x81\xaaCmdConnect\x91\xa1t"
        );
        let data = Message::Data {
            fd: Fd::Stdin,
            msg: Bytes::from_static(&[1, 200]),
        };
        assert_eq!(
            &encode(data)[..],
            b"\0\0\0\x11\x81\xa4Data\x92\xa5Stdin\x92\x01\xcc\xc8"
        );
        let mut wire = BytesMut::from(&b"\0\0\0\x12\x81\xa4Data\x92\xa6Stdout\x92\x01\xcc\xc8"[..]);
        // a frame arriving in pieces
        let mut partial = wire.split_to(3);
        assert!(Codec.decode(&mut partial).unwrap().is_none());
        partial.unsplit(wire);
        match Codec.decode(&mut partial).unwrap() {
            Some(Message::Data { fd, msg }) => {
                assert_eq!((fd, &msg[..]), (Fd::Stdout, &[1, 200][..]))
            }
            other => panic!("{other:?}"),
        }
        assert!(partial.is_empty());
    }

    #[test]
    fn oversized_frames_are_refused() {
        let mut wire = BytesMut::from(&b"\x01\0\0\x01"[..]);
        assert!(Codec.decode(&mut wire).is_err());
    }
}
