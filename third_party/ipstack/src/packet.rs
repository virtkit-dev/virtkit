use crate::error::IpStackError;
use bitflags::bitflags;
use etherparse::{Ipv4Header, Ipv6Header, NetSlice, SlicedPacket, TcpHeader, UdpHeader, checksum::Sum16BitWords, ip_number};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Eq, Hash, PartialEq, Debug, Clone, Copy)]
pub struct NetworkTuple {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub tcp: bool,
}

impl NetworkTuple {
    pub fn new(src: SocketAddr, dst: SocketAddr, tcp: bool) -> Self {
        NetworkTuple { src, dst, tcp }
    }
}

impl std::fmt::Display for NetworkTuple {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tcp = if self.tcp { "TCP" } else { "UDP" };
        write!(f, "{} {} -> {}", tcp, self.src, self.dst)
    }
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct TcpFlags: u8 {
        const CWR = 0b10000000;
        const ECE = 0b01000000;
        const URG = 0b00100000;
        const ACK = 0b00010000;
        const PSH = 0b00001000;
        const RST = 0b00000100;
        const SYN = 0b00000010;
        const FIN = 0b00000001;
    }
}

#[derive(Debug, Clone)]
pub(crate) enum IpHeader {
    Ipv4(Ipv4Header),
    Ipv6(Ipv6Header),
}

#[derive(Debug, Clone)]
pub(crate) enum TransportHeader {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    Unknown,
}

#[derive(Debug, Clone)]
pub struct NetworkPacket {
    pub(crate) ip: IpHeader,
    pub(crate) transport: TransportHeader,
    pub(crate) payload: Option<Vec<u8>>,
}

pub(crate) enum ParseError {
    InvalidChecksum(IpStackError),
    Other(IpStackError),
}

#[inline]
fn is_ipv4_header_checksum_valid(header_slice: &[u8]) -> bool {
    // RFC 1071: summing all header octets including the checksum field
    // yields 0xFFFF (-0) for both +0 (0x0000) and -0 (0xFFFF) checksums.
    Sum16BitWords::new().add_slice(header_slice).ones_complement() == 0
}

#[inline]
fn is_tcp_checksum_valid(ip: &IpHeader, tcp_slice: &[u8]) -> Result<bool, ParseError> {
    let pseudo_sum = match ip {
        IpHeader::Ipv4(ip) => {
            let len = u16::try_from(tcp_slice.len()).map_err(|_| ParseError::Other(IpStackError::InvalidTcpPacket))?;
            Sum16BitWords::new()
                .add_4bytes(ip.source)
                .add_4bytes(ip.destination)
                .add_2bytes([0, ip_number::TCP.0])
                .add_2bytes(len.to_be_bytes())
        }
        IpHeader::Ipv6(ip) => {
            let len = u32::try_from(tcp_slice.len()).map_err(|_| ParseError::Other(IpStackError::InvalidTcpPacket))?;
            Sum16BitWords::new()
                .add_16bytes(ip.source)
                .add_16bytes(ip.destination)
                .add_4bytes(len.to_be_bytes())
                .add_4bytes([0, 0, 0, ip_number::TCP.0])
        }
    };
    Ok(pseudo_sum.add_slice(tcp_slice).ones_complement() == 0)
}

impl NetworkPacket {
    pub fn parse(buf: &[u8]) -> Result<Self, IpStackError> {
        Self::parse_checked(buf).map_err(|e| match e {
            ParseError::InvalidChecksum(err) | ParseError::Other(err) => err,
        })
    }

    pub(crate) fn parse_checked(buf: &[u8]) -> Result<Self, ParseError> {
        let p = SlicedPacket::from_ip(buf).map_err(|_| ParseError::Other(IpStackError::InvalidPacket))?;
        let ip = p.net.ok_or(ParseError::Other(IpStackError::InvalidPacket))?;

        let (ip, ip_payload) = match ip {
            NetSlice::Ipv4(ip) => {
                if !is_ipv4_header_checksum_valid(ip.header().slice()) {
                    return Err(ParseError::InvalidChecksum(IpStackError::InvalidPacket));
                }
                (IpHeader::Ipv4(ip.header().to_header()), ip.payload().payload)
            }
            NetSlice::Ipv6(ip) => (IpHeader::Ipv6(ip.header().to_header()), ip.payload().payload),
            NetSlice::Arp(_) => return Err(ParseError::Other(IpStackError::UnsupportedTransportProtocol)),
        };
        let (transport, payload) = match p.transport {
            Some(etherparse::TransportSlice::Tcp(h)) => {
                if !is_tcp_checksum_valid(&ip, h.slice())? {
                    return Err(ParseError::InvalidChecksum(IpStackError::InvalidTcpPacket));
                }
                (TransportHeader::Tcp(h.to_header()), h.payload())
            }
            Some(etherparse::TransportSlice::Udp(u)) => (TransportHeader::Udp(u.to_header()), u.payload()),
            _ => (TransportHeader::Unknown, ip_payload),
        };
        let payload = if payload.is_empty() { None } else { Some(payload.to_vec()) };

        Ok(NetworkPacket { ip, transport, payload })
    }
    pub(crate) fn transport_header(&self) -> &TransportHeader {
        &self.transport
    }
    pub fn src_addr(&self) -> SocketAddr {
        let port = match &self.transport {
            TransportHeader::Udp(udp) => udp.source_port,
            TransportHeader::Tcp(tcp) => tcp.source_port,
            _ => 0,
        };
        match &self.ip {
            IpHeader::Ipv4(ip) => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip.source)), port),
            IpHeader::Ipv6(ip) => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip.source)), port),
        }
    }
    pub fn dst_addr(&self) -> SocketAddr {
        let port = match &self.transport {
            TransportHeader::Udp(udp) => udp.destination_port,
            TransportHeader::Tcp(tcp) => tcp.destination_port,
            _ => 0,
        };
        match &self.ip {
            IpHeader::Ipv4(ip) => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip.destination)), port),
            IpHeader::Ipv6(ip) => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip.destination)), port),
        }
    }
    pub fn network_tuple(&self) -> NetworkTuple {
        NetworkTuple {
            src: self.src_addr(),
            dst: self.dst_addr(),
            tcp: matches!(self.transport, TransportHeader::Tcp(_)),
        }
    }
    pub fn reverse_network_tuple(&self) -> NetworkTuple {
        NetworkTuple {
            src: self.dst_addr(),
            dst: self.src_addr(),
            tcp: matches!(self.transport, TransportHeader::Tcp(_)),
        }
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>, IpStackError> {
        let mut buf = Vec::with_capacity(self.serialized_len());
        self.write_to(&mut buf)?;
        Ok(buf)
    }

    pub(crate) fn serialized_len(&self) -> usize {
        let ip_len = match &self.ip {
            IpHeader::Ipv4(ip) => ip.header_len(),
            IpHeader::Ipv6(ip) => ip.header_len(),
        };
        let transport_len = match &self.transport {
            TransportHeader::Tcp(tcp) => tcp.header_len(),
            TransportHeader::Udp(_) => UdpHeader::LEN,
            TransportHeader::Unknown => 0,
        };
        ip_len + transport_len + self.payload.as_ref().map_or(0, Vec::len)
    }

    pub(crate) fn write_to(&self, buf: &mut Vec<u8>) -> Result<(), IpStackError> {
        match self.ip {
            IpHeader::Ipv4(ref ip) => ip.write(&mut *buf)?,
            IpHeader::Ipv6(ref ip) => ip.write(&mut *buf)?,
        }
        match self.transport {
            TransportHeader::Tcp(ref h) => h.write(&mut *buf)?,
            TransportHeader::Udp(ref h) => h.write(&mut *buf)?,
            _ => {}
        };

        if let Some(payload) = &self.payload {
            buf.extend_from_slice(payload);
        }
        Ok(())
    }
    pub fn ttl(&self) -> u8 {
        match &self.ip {
            IpHeader::Ipv4(ip) => ip.time_to_live,
            IpHeader::Ipv6(ip) => ip.hop_limit,
        }
    }
}

pub fn tcp_header_fmt(header: &TcpHeader) -> String {
    let mut flags = String::new();
    if header.cwr {
        flags.push_str("CWR ");
    }
    if header.ece {
        flags.push_str("ECE ");
    }
    if header.urg {
        flags.push_str("URG ");
    }
    if header.ack {
        flags.push_str("ACK ");
    }
    if header.psh {
        flags.push_str("PSH ");
    }
    if header.rst {
        flags.push_str("RST ");
    }
    if header.syn {
        flags.push_str("SYN ");
    }
    if header.fin {
        flags.push_str("FIN ");
    }
    format!(
        "TcpHeader {{ seq: {}, ack: {}, flags: {} }}",
        header.sequence_number,
        header.acknowledgment_number,
        flags.trim()
    )
}

pub(crate) fn tcp_header_flags(inner: &TcpHeader) -> TcpFlags {
    let mut flags = TcpFlags::empty();
    if inner.cwr {
        flags |= TcpFlags::CWR;
    }
    if inner.ece {
        flags |= TcpFlags::ECE;
    }
    if inner.urg {
        flags |= TcpFlags::URG;
    }
    if inner.ack {
        flags |= TcpFlags::ACK;
    }
    if inner.psh {
        flags |= TcpFlags::PSH;
    }
    if inner.rst {
        flags |= TcpFlags::RST;
    }
    if inner.syn {
        flags |= TcpFlags::SYN;
    }
    if inner.fin {
        flags |= TcpFlags::FIN;
    }

    flags
}

// pub struct UdpPacket {
//     header: UdpHeader,
// }

// impl UdpPacket {
//     pub fn inner(&self) -> &UdpHeader {
//         &self.header
//     }
// }

// impl From<&UdpHeader> for UdpPacket {
//     fn from(header: &UdpHeader) -> Self {
//         UdpPacket {
//             header: header.clone(),
//         }
//     }
// }
