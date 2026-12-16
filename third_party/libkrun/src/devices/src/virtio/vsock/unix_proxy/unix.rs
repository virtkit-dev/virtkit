use std::collections::VecDeque;
use std::num::Wrapping;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::socket::{
    AddressFamily, Backlog, MsgFlags, Shutdown, SockFlag, SockType, UnixAddr, accept, bind,
    connect, listen, recv, send, shutdown, socket,
};

#[cfg(target_os = "macos")]
use super::super::super::linux_errno::linux_errno_raw;
use super::super::defs;
use super::super::muxer::{MuxerRx, push_packet};
use super::super::packet::{TsiConnectReq, VsockPacket};
use super::super::proxy::{
    NewProxyType, ProxyError, ProxyRemoval, ProxyStatus, ProxyUpdate, RecvPkt,
};
use utils::epoll::EventSet;

pub type PlatformHandle = OwnedFd;

pub(crate) fn create_socket(id: u64) -> Result<PlatformHandle, ProxyError> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;

    // macOS forces us to do this here instead of just using SockFlag::SOCK_NONBLOCK above.
    match fcntl(&fd, FcntlArg::F_GETFL) {
        Ok(flags) => match OFlag::from_bits(flags) {
            Some(flags) => {
                if let Err(e) = fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)) {
                    warn!("error switching to non-blocking: id={id}, err={e}");
                }
            }
            None => error!("invalid fd flags id={id}"),
        },
        Err(e) => error!("couldn't obtain fd flags id={id}, err={e}"),
    };

    #[cfg(target_os = "macos")]
    {
        // nix doesn't provide an abstraction for SO_NOSIGPIPE, fall back to libc.
        let option_value: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                &option_value as *const _ as *const libc::c_void,
                std::mem::size_of_val(&option_value) as libc::socklen_t,
            )
        };
    }

    Ok(fd)
}

pub(crate) fn switch_to_connected(proxy: &mut super::UnixProxy) {
    let Some(fd) = &proxy.fd else {
        return;
    };
    proxy.status = ProxyStatus::Connected;
    match fcntl(fd, FcntlArg::F_GETFL) {
        Ok(flags) => match OFlag::from_bits(flags) {
            Some(flags) => {
                if let Err(e) = fcntl(fd, FcntlArg::F_SETFL(flags & !OFlag::O_NONBLOCK)) {
                    warn!("error switching to blocking: id={}, err={}", proxy.id, e);
                }
            }
            None => error!("invalid fd flags id={}", proxy.id),
        },
        Err(e) => error!("couldn't obtain fd flags id={}, err={}", proxy.id, e),
    };
}

fn push_connect_rsp(proxy: &super::UnixProxy, result: i32) {
    debug!(
        "push_connect_rsp: id: {}, control_port: {}, result: {}",
        proxy.id, proxy.control_port, result
    );

    // This response goes to the control port (DGRAM).
    let rx = MuxerRx::ConnResponse {
        local_port: 1025,
        peer_port: proxy.control_port,
        result,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);
}

pub(crate) fn recv_to_pkt(proxy: &super::UnixProxy, pkt: &mut VsockPacket) -> RecvPkt {
    if let Some(buf) = pkt.buf_mut() {
        let peer_credit = proxy.peer_avail_credit();
        let max_len = std::cmp::min(buf.len(), peer_credit);

        debug!(
            "recv_to_pkt: peer_avail_credit={}, buf.len={}, max_len={}",
            proxy.peer_avail_credit(),
            buf.len(),
            max_len
        );

        if max_len == 0 {
            return RecvPkt::WaitForCredit;
        }

        match recv(
            proxy.as_raw_fd(),
            &mut buf[..max_len],
            MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(cnt) => {
                debug!("recv cnt={cnt}");
                if cnt > 0 {
                    debug!("recv rx_cnt={}", proxy.rx_cnt);
                    RecvPkt::Read(cnt)
                } else {
                    RecvPkt::Close
                }
            }
            Err(e) => {
                debug!("recv_pkt: recv error: {e:?}");
                RecvPkt::Error
            }
        }
    } else {
        debug!("recv_pkt: pkt without buf");
        RecvPkt::Error
    }
}

pub(crate) fn do_connect(
    proxy: &mut super::UnixProxy,
    _pkt: &VsockPacket,
    _req: TsiConnectReq,
) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    if proxy.fd.is_none() {
        return update;
    }
    let addr = UnixAddr::new(&proxy.path).unwrap();

    let result = match connect(proxy.as_raw_fd(), &addr) {
        Ok(()) => {
            debug!("connect: Connected");
            switch_to_connected(proxy);
            0
        }
        Err(nix::errno::Errno::EINPROGRESS) => {
            debug!("connect: Connecting");
            proxy.status = ProxyStatus::Connecting;
            0
        }
        Err(e) => {
            debug!("Error connecting: {e}");
            #[cfg(target_os = "macos")]
            let errno = -linux_errno_raw(Errno::last_raw());
            #[cfg(target_os = "linux")]
            let errno = -Errno::last_raw();
            errno
        }
    };

    repoll(proxy, &mut update);
    if proxy.status != ProxyStatus::Connecting {
        push_connect_rsp(proxy, result);
    }
    update
}

pub(crate) fn confirm_connect(
    proxy: &mut super::UnixProxy,
    pkt: &VsockPacket,
) -> Option<ProxyUpdate> {
    debug!(
        "confirm_connect: local_port={} peer_port={}, src_port={}, dst_port={}",
        pkt.dst_port(),
        pkt.src_port(),
        proxy.local_port,
        proxy.peer_port,
    );

    proxy.fd.as_ref()?;
    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

    proxy.local_port = pkt.dst_port();
    proxy.peer_port = pkt.src_port();

    // This response goes to the connection.
    let rx = MuxerRx::OpResponse {
        local_port: pkt.dst_port(),
        peer_port: pkt.src_port(),
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);

    None
}

/// Give the guest its credit back once the socket has taken a quarter of the window since
/// the last update: the guest never has more than the window in flight, so it never waits
/// on an update that is not coming.
const CREDIT_UPDATE_EVERY: u32 = (defs::CONN_TX_BUF_SIZE / 4) as u32;

const SHUTDOWN_MASK: u32 =
    super::uapi::VSOCK_FLAGS_SHUTDOWN_RCV | super::uapi::VSOCK_FLAGS_SHUTDOWN_SEND;

/// Why [`send_queued`] took nothing more.
#[derive(Debug, PartialEq)]
pub(crate) enum TxError {
    /// The data would queue more than the window: the guest sent past its credit.
    Overrun,
    /// The socket failed, its peer gone: what was queued is dropped.
    Gone(Errno),
}

/// Send what `queue` holds to `fd` without blocking, keeping what the socket does not take.
/// Returns how much it took.
pub(crate) fn flush_queued(fd: RawFd, queue: &mut VecDeque<u8>) -> Result<usize, Errno> {
    let mut sent = 0;
    while !queue.is_empty() {
        match send(fd, queue.as_slices().0, tx_flags()) {
            Ok(n) => {
                // from the front: no bytes move
                queue.drain(..n);
                sent += n;
            }
            Err(Errno::EINTR) => {}
            Err(Errno::EAGAIN) => break,
            Err(e) => {
                queue.clear();
                return Err(e);
            }
        }
    }
    Ok(sent)
}

/// Send `data` to `fd` after what `queue` holds, without blocking, and queue what the
/// socket does not take, `queue` holding at most `limit`. Returns how much the socket took.
pub(crate) fn send_queued(
    fd: RawFd,
    queue: &mut VecDeque<u8>,
    data: &[u8],
    limit: usize,
) -> Result<usize, TxError> {
    let mut sent = flush_queued(fd, queue).map_err(TxError::Gone)?;
    let mut rest = data;
    while queue.is_empty() && !rest.is_empty() {
        match send(fd, rest, tx_flags()) {
            Ok(n) => {
                sent += n;
                rest = &rest[n..];
            }
            Err(Errno::EINTR) => {}
            Err(Errno::EAGAIN) => break,
            Err(e) => return Err(TxError::Gone(e)),
        }
    }
    if queue.len() + rest.len() > limit {
        return Err(TxError::Overrun);
    }
    queue.extend(rest);
    Ok(sent)
}

fn tx_flags() -> MsgFlags {
    #[cfg(target_os = "macos")]
    let flags = MsgFlags::MSG_DONTWAIT;
    #[cfg(target_os = "linux")]
    let flags = MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_NOSIGNAL;
    flags
}

/// The events to poll a proxy's socket for: `queued` says guest data waits for it,
/// `peer_shutdown` is what the guest shut, `host_eof` that the host peer closed its write side.
fn interest(status: ProxyStatus, queued: bool, peer_shutdown: u32, host_eof: bool) -> EventSet {
    let out = if queued {
        EventSet::OUT
    } else {
        EventSet::empty()
    };
    // A socket shut for reading polls readable and reads as the host peer's EOF, which would
    // reset the connection with guest data still queued.
    let reading = peer_shutdown & super::uapi::VSOCK_FLAGS_SHUTDOWN_RCV == 0 && !host_eof;
    match status {
        ProxyStatus::Connecting => EventSet::IN | EventSet::OUT,
        ProxyStatus::Connected if reading => EventSet::IN | out,
        ProxyStatus::Connected | ProxyStatus::WaitingCreditUpdate => out,
        _ => EventSet::empty(),
    }
}

/// Have the muxer poll for [`interest`] if that changed.
fn repoll(proxy: &mut super::UnixProxy, update: &mut ProxyUpdate) {
    let want = interest(
        proxy.status,
        !proxy.tx_queue.is_empty(),
        proxy.peer_shutdown,
        proxy.host_eof,
    );
    if want != proxy.polled {
        proxy.polled = want;
        update.polling = Some((proxy.id, proxy.as_raw_fd(), want));
    }
    // A burst of short-lived execs (notably virtio-fs cache trims) can exhaust the
    // VMM's descriptors before the reaper runs. Only the ID needs to linger. Take
    // the socket once, after any queued writes have drained or been reset.
    if proxy.status == ProxyStatus::Closed
        && let Some(fd) = proxy.fd.take()
    {
        update.closed_socket = Some(fd);
    }
}

/// Count what the socket took toward the guest's credit, sending the update when due.
fn took(proxy: &mut super::UnixProxy, sent: usize, update: &mut ProxyUpdate) {
    proxy.tx_cnt += Wrapping(sent as u32);
    if (proxy.tx_cnt - proxy.last_tx_cnt_sent).0 < CREDIT_UPDATE_EVERY {
        return;
    }
    debug!(
        "sending credit update: id={}, tx_cnt={}, last_tx_cnt={}",
        proxy.id, proxy.tx_cnt, proxy.last_tx_cnt_sent
    );
    proxy.last_tx_cnt_sent = proxy.tx_cnt;
    let rx = MuxerRx::CreditUpdate {
        local_port: proxy.local_port,
        peer_port: proxy.peer_port,
        fwd_cnt: proxy.tx_cnt.0,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);
    update.signal_queue = true;
}

/// Reset the guest's connection and release the proxy, as a full shutdown does.
fn reset(proxy: &mut super::UnixProxy, update: &mut ProxyUpdate) {
    proxy.push_reset();
    let released = release(proxy);
    update.polling = released.polling.or(update.polling.take());
    update.closed_socket = released.closed_socket;
    update.remove_proxy = released.remove_proxy;
    update.signal_queue = true;
}

/// Guest data for the host socket. It never blocks the device thread on a peer that reads
/// slowly, or not at all: what the socket does not take waits in `tx_queue` (local patch).
pub(crate) fn sendmsg(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();
    if pkt.len() == 0 {
        return update;
    }
    if proxy.status == ProxyStatus::Closed {
        debug!("sendmsg: id={} is closed", proxy.id);
        return update;
    }
    // The descriptor may hold more than the packet carries.
    let Some(buf) = pkt.buf().and_then(|buf| buf.get(..pkt.len() as usize)) else {
        warn!("packet longer than its buffer, resetting: id={}", proxy.id);
        reset(proxy, &mut update);
        return update;
    };
    let fd = proxy.as_raw_fd();
    match send_queued(fd, &mut proxy.tx_queue, buf, defs::CONN_TX_BUF_SIZE) {
        Ok(sent) => took(proxy, sent, &mut update),
        Err(TxError::Overrun) => {
            warn!("guest sent past its credit, resetting: id={}", proxy.id);
            reset(proxy, &mut update);
            return update;
        }
        Err(TxError::Gone(e)) => {
            debug!(
                "sendmsg: host peer gone, resetting: id={}, err={e}",
                proxy.id
            );
            reset(proxy, &mut update);
            return update;
        }
    }
    settle(proxy, &mut update);
    repoll(proxy, &mut update);
    update
}

/// Send what waits in `tx_queue` once the socket polls writable.
fn flush_tx(proxy: &mut super::UnixProxy, update: &mut ProxyUpdate) {
    match flush_queued(proxy.as_raw_fd(), &mut proxy.tx_queue) {
        Ok(sent) => took(proxy, sent, update),
        Err(e) => {
            debug!(
                "flush_tx: host peer gone, resetting: id={}, err={e}",
                proxy.id
            );
            reset(proxy, update);
            return;
        }
    }
    settle(proxy, update);
}

/// Once the socket took everything queued, release what a stall left allocated and complete
/// what waited on the queue: a shutdown the guest asked for, or the host peer's EOF.
fn settle(proxy: &mut super::UnixProxy, update: &mut ProxyUpdate) {
    if !proxy.tx_queue.is_empty() {
        return;
    }
    proxy.tx_queue.shrink_to(defs::MAX_PKT_BUF_SIZE);
    if proxy.host_eof {
        debug!("settle: endpoint closed, sending reset: id={}", proxy.id);
        reset(proxy, update);
        return;
    }
    if proxy.peer_shutdown & super::uapi::VSOCK_FLAGS_SHUTDOWN_SEND == 0 {
        return;
    }
    if let Err(e) = shutdown(proxy.as_raw_fd(), Shutdown::Write) {
        debug!("settle: shutdown failed: {e}");
    }
    if proxy.peer_shutdown == SHUTDOWN_MASK {
        reset(proxy, update);
    }
}

pub(crate) fn update_peer_credit(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    debug!(
        "update_credit: buf_alloc={} rx_cnt={} fwd_cnt={}",
        pkt.buf_alloc(),
        proxy.rx_cnt,
        pkt.fwd_cnt()
    );
    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

    // Only a connection waiting on credit resumes: a closed one stays closed (local patch).
    if proxy.status == ProxyStatus::WaitingCreditUpdate {
        proxy.status = ProxyStatus::Connected;
    }

    let mut update = ProxyUpdate::default();
    repoll(proxy, &mut update);
    update
}

pub(crate) fn push_op_request(proxy: &super::UnixProxy) {
    debug!(
        "push_op_request: id={}, local_port={} peer_port={}",
        proxy.id, proxy.local_port, proxy.peer_port
    );

    // This packet goes to the connection.
    let rx = MuxerRx::OpRequest {
        local_port: proxy.local_port,
        peer_port: proxy.peer_port,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);
}

pub(crate) fn process_op_response(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    debug!(
        "process_op_response: id={} src_port={} dst_port={}",
        proxy.id,
        pkt.src_port(),
        pkt.dst_port()
    );

    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

    switch_to_connected(proxy);

    let mut update = ProxyUpdate::default();
    repoll(proxy, &mut update);
    update
}

pub(crate) fn do_shutdown(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    let recv_off = pkt.flags() & super::uapi::VSOCK_FLAGS_SHUTDOWN_RCV != 0;
    // The socket's write side closes once the guest data queued for it is sent (`settle`).
    let send_off =
        pkt.flags() & super::uapi::VSOCK_FLAGS_SHUTDOWN_SEND != 0 && proxy.tx_queue.is_empty();

    let how = if recv_off && send_off {
        Some(Shutdown::Both)
    } else if recv_off {
        Some(Shutdown::Read)
    } else if send_off {
        Some(Shutdown::Write)
    } else {
        None
    };

    if let Some(how) = how
        && let Err(e) = shutdown(proxy.as_raw_fd(), how)
    {
        warn!("error sending shutdown to socket: {e}");
    }

    let mut update = ProxyUpdate::default();
    // The guest is done with the connection: the queue gets at most 5 s, the reaper's linger,
    // to drain, so a host peer that stopped reading does not keep the socket and the queue
    // forever (local patch).
    if proxy.peer_shutdown == SHUTDOWN_MASK && !proxy.tx_queue.is_empty() {
        update.remove_proxy = ProxyRemoval::Deferred;
    }
    repoll(proxy, &mut update);
    update
}

pub(crate) fn release(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    debug!(
        "release: id={}, tx_cnt={}, last_tx_cnt={}",
        proxy.id, proxy.tx_cnt, proxy.last_tx_cnt_sent
    );

    // A connection that never reached Connected carries no data and is not
    // registered for polling yet, so there is nothing to reserve its id for.
    // Keeping it would leave the accepted host socket open, and its peer
    // blocked, until the reaper reclaims the proxy.
    let remove_proxy = match proxy.status {
        ProxyStatus::ReverseInit | ProxyStatus::Connecting => ProxyRemoval::Immediate,
        _ => ProxyRemoval::Deferred,
    };
    if !matches!(remove_proxy, ProxyRemoval::Deferred) {
        return ProxyUpdate {
            remove_proxy,
            ..Default::default()
        };
    }

    if proxy.fd.is_none() {
        return ProxyUpdate::default();
    }
    proxy.status = ProxyStatus::Closed;
    proxy.tx_queue = VecDeque::new();

    let mut update = ProxyUpdate {
        remove_proxy,
        ..Default::default()
    };
    repoll(proxy, &mut update);
    update
}

pub(crate) fn process_event(proxy: &mut super::UnixProxy, evset: EventSet) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    // An event epoll reported before the proxy stopped polling for it is stale: the other
    // thread already handled the connection (local patch).
    if proxy.polled.is_empty() {
        debug!("process_event: stale event: id={}", proxy.id);
        return update;
    }

    if evset.contains(EventSet::HANG_UP) {
        debug!("process_event: HANG_UP");

        if proxy.status == ProxyStatus::Connecting {
            push_connect_rsp(proxy, -libc::ECONNREFUSED);
        } else {
            proxy.push_reset();
        }

        proxy.status = ProxyStatus::Closed;
        proxy.tx_queue = VecDeque::new();
        repoll(proxy, &mut update);
        update.signal_queue = true;
        update.remove_proxy = ProxyRemoval::Deferred;

        return update;
    }

    // So is one for an event the proxy no longer polls for.
    if evset.contains(EventSet::IN) && proxy.polled.contains(EventSet::IN) {
        debug!("process_event: IN");
        if proxy.status == ProxyStatus::Connected {
            let (signal_queue, wait_credit) = proxy.recv_pkt();
            update.signal_queue = signal_queue;

            if wait_credit && proxy.status != ProxyStatus::WaitingCreditUpdate {
                proxy.status = ProxyStatus::WaitingCreditUpdate;
                let rx = MuxerRx::CreditRequest {
                    local_port: proxy.local_port,
                    peer_port: proxy.peer_port,
                    fwd_cnt: proxy.tx_cnt.0,
                };
                update.push_credit_req = Some(rx);
            }

            if proxy.status == ProxyStatus::Closed && !proxy.tx_queue.is_empty() {
                // The host peer may still read: the reset waits for the guest data queued for
                // it to be sent (local patch).
                debug!(
                    "process_event: endpoint closed, sending queued data first: id={}",
                    proxy.id
                );
                proxy.status = ProxyStatus::Connected;
                proxy.host_eof = true;
            } else if proxy.status == ProxyStatus::Closed {
                debug!(
                    "process_event: endpoint closed, sending reset: id={}",
                    proxy.id
                );

                proxy.push_reset();
                update.signal_queue = true;
                // Nothing polls the socket from now on, so no hang-up will release it
                // (local patch).
                update.remove_proxy = ProxyRemoval::Deferred;
                repoll(proxy, &mut update);
                return update;
            } else if proxy.status == ProxyStatus::WaitingCreditUpdate {
                debug!("process_event: WaitingCreditUpdate");
            }
        } else {
            debug!("EventSet::IN while not connected: {:?}", proxy.status);
        }
    }

    if evset.contains(EventSet::OUT) && proxy.polled.contains(EventSet::OUT) {
        debug!("process_event: OUT");
        if proxy.status == ProxyStatus::Connecting {
            switch_to_connected(proxy);
            push_connect_rsp(proxy, 0);
            update.signal_queue = true;
        } else {
            // Polled for OUT, so guest data is queued.
            flush_tx(proxy, &mut update);
        }
    }

    repoll(proxy, &mut update);
    update
}

pub(crate) fn as_raw_fd(proxy: &super::UnixProxy) -> RawFd {
    proxy.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
}

pub(crate) fn new_acceptor_proxy(
    id: u64,
    path: &Path,
    peer_port: u32,
) -> Result<super::UnixAcceptorProxy, ProxyError> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    bind(
        fd.as_raw_fd(),
        &UnixAddr::new(path)
            .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    listen(
        &fd,
        Backlog::new(5)
            .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    Ok(super::UnixAcceptorProxy { id, fd, peer_port })
}

pub(crate) fn process_acceptor_event(
    proxy: &mut super::UnixAcceptorProxy,
    evset: EventSet,
) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    if evset.contains(EventSet::HANG_UP) {
        debug!("process_event: HANG_UP");
        update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
        update.signal_queue = true;
        update.remove_proxy = ProxyRemoval::Deferred;
        return update;
    }
    if evset.contains(EventSet::IN) {
        match accept(proxy.fd.as_raw_fd()) {
            Ok(accept_fd) => {
                // Safe because we've just obtained the FD from the `accept` call above.
                let new_fd = unsafe { OwnedFd::from_raw_fd(accept_fd) };
                update.new_proxy = Some((
                    proxy.peer_port,
                    new_fd,
                    AddressFamily::Unix,
                    NewProxyType::Unix,
                ));
            }
            Err(e) => warn!("error accepting connection: id={}, err={}", proxy.id, e),
        };
        update.signal_queue = true;
    }
    update
}

pub(crate) fn as_raw_acceptor_fd(proxy: &super::UnixAcceptorProxy) -> RawFd {
    proxy.fd.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::super::super::muxer_rxq::MuxerRxQ;
    use super::super::super::packet::VSOCK_PKT_HDR_SIZE;
    use super::super::super::proxy::Proxy;
    use super::super::UnixProxy;
    use super::super::uapi;
    use super::*;
    use crate::virtio::DescriptorChain;
    use crate::virtio::queue::VIRTQ_DESC_F_WRITE;
    use crate::virtio::queue::tests::VirtQueue;
    use nix::sys::socket::socketpair;
    use std::sync::{Arc, Mutex};
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::SOCK_NONBLOCK,
        )
        .unwrap()
    }

    fn drain(fd: &OwnedFd, into: &mut Vec<u8>) {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n @ 1..) = recv(fd.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT) {
            into.extend_from_slice(&buf[..n]);
        }
    }

    /// A peer that stops reading leaves the rest queued instead of blocking the caller; once
    /// it reads again everything arrives, in order, and every byte is counted once.
    #[test]
    fn a_stalled_peer_queues_without_blocking_or_losing_data() {
        let (ours, theirs) = pair();
        let fd = ours.as_raw_fd();
        let sent: Vec<u8> = (0..8u32 << 20).map(|i| (i % 251) as u8).collect();
        let mut queue = VecDeque::new();
        let mut took = 0;
        let mut got = Vec::new();
        let limit = 1 << 20;
        let mut chunks = sent.chunks(64 * 1024);
        let mut next = chunks.next();
        while let Some(chunk) = next {
            // Feed only what the window allows, as a guest under credit does.
            if queue.len() + chunk.len() <= limit {
                took += send_queued(fd, &mut queue, chunk, limit).unwrap();
                next = chunks.next();
                continue;
            }
            assert!(!queue.is_empty());
            drain(&theirs, &mut got);
            took += flush_queued(fd, &mut queue).unwrap();
        }
        while !queue.is_empty() {
            drain(&theirs, &mut got);
            took += flush_queued(fd, &mut queue).unwrap();
        }
        drain(&theirs, &mut got);
        assert_eq!(took, sent.len());
        assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
    }

    /// Data past the window is refused, not queued.
    #[test]
    fn data_past_the_window_is_an_overrun() {
        let (ours, _theirs) = pair();
        let fd = ours.as_raw_fd();
        let mut queue = VecDeque::new();
        let chunk = vec![7u8; 64 * 1024];
        let limit = 256 * 1024;
        let mut result = Ok(0);
        for _ in 0..1024 {
            result = send_queued(fd, &mut queue, &chunk, limit);
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(TxError::Overrun));
        assert!(queue.len() <= limit);
    }

    /// A peer that went away fails the send and drops what was queued for it.
    #[test]
    fn a_gone_peer_drops_the_queue() {
        let (ours, theirs) = pair();
        let fd = ours.as_raw_fd();
        let mut queue = VecDeque::from(vec![1u8; 16]);
        drop(theirs);
        assert!(matches!(
            send_queued(fd, &mut queue, b"more", 1 << 20),
            Err(TxError::Gone(Errno::EPIPE))
        ));
        assert!(queue.is_empty());
    }

    #[test]
    fn interest_follows_the_connection_state() {
        use ProxyStatus::*;
        const RCV: u32 = uapi::VSOCK_FLAGS_SHUTDOWN_RCV;
        const SEND: u32 = uapi::VSOCK_FLAGS_SHUTDOWN_SEND;
        let (none, rd, wr) = (EventSet::empty(), EventSet::IN, EventSet::OUT);
        // (status, queued, peer_shutdown, host_eof) -> interest
        let table = [
            (Connecting, false, 0, false, rd | wr),
            (Connected, false, 0, false, rd),
            (Connected, true, 0, false, rd | wr),
            (Connected, false, SEND, false, rd),
            (Connected, true, SEND, false, rd | wr),
            // The guest no longer reads: the socket shut for reading must not read as EOF.
            (Connected, false, RCV, false, none),
            (Connected, true, RCV, false, wr),
            (Connected, true, SHUTDOWN_MASK, false, wr),
            // The host peer closed its write side: only the queue is left to send.
            (Connected, true, 0, true, wr),
            (WaitingCreditUpdate, false, 0, false, none),
            (WaitingCreditUpdate, true, 0, false, wr),
            (Closed, false, 0, false, none),
            (Closed, true, SHUTDOWN_MASK, true, none),
            (ReverseInit, false, 0, false, none),
            (Idle, false, 0, false, none),
        ];
        for (status, queued, shut, eof, want) in table {
            assert_eq!(
                interest(status, queued, shut, eof),
                want,
                "{status:?} queued={queued} peer_shutdown={shut} host_eof={eof}"
            );
        }
    }

    /// Where the guest's packets for the proxy go: one descriptor at `TX_TABLE`, header and
    /// data at `TX_PKT`. The RX queue's buffers follow at `RX_BUFS`.
    const TX_TABLE: u64 = 0x1000;
    const TX_PKT: u64 = 0x2000;
    const RX_BUFS: u64 = 0x20000;
    const RX_BUF_LEN: u32 = 0x1000;
    const QSIZE: u16 = 16;

    /// A proxy over `fd`, connected, whose guest offers its RX queue's every buffer.
    fn connected_proxy<'a>(
        mem: &'a GuestMemoryMmap,
        fd: OwnedFd,
    ) -> (UnixProxy, VirtQueue<'a>, VirtQueue<'a>) {
        let rx = VirtQueue::new(GuestAddress(0), mem, QSIZE);
        for i in 0..QSIZE {
            let addr = RX_BUFS + u64::from(i) * u64::from(RX_BUF_LEN);
            rx.dtable[i as usize].set(addr, RX_BUF_LEN, VIRTQ_DESC_F_WRITE, 0);
            rx.avail.ring[i as usize].set(i);
        }
        rx.avail.idx.set(QSIZE);
        let tx = VirtQueue::new(GuestAddress(TX_TABLE), mem, QSIZE);
        let queue = Arc::new(Mutex::new(rx.create_queue()));
        let rxq = Arc::new(Mutex::new(MuxerRxQ::new()));
        let mut proxy = UnixProxy::new_reverse(1, 3, 1024, 2048, fd, mem.clone(), queue, rxq);
        proxy.status = ProxyStatus::Connected;
        proxy.peer_buf_alloc = 64 * 1024;
        let mut update = ProxyUpdate::default();
        repoll(&mut proxy, &mut update);
        (proxy, rx, tx)
    }

    /// A guest packet of `op` with `flags` and `data`.
    fn guest_pkt(
        mem: &GuestMemoryMmap,
        tx: &VirtQueue,
        op: u16,
        flags: u32,
        data: &[u8],
    ) -> VsockPacket {
        let hdr_len = VSOCK_PKT_HDR_SIZE as u32;
        let head = |len: u32| {
            tx.dtable[0].set(TX_PKT, len, 0, 0);
            DescriptorChain::checked_new(mem, GuestAddress(TX_TABLE), QSIZE, 0).unwrap()
        };
        mem.write_slice(&[0; VSOCK_PKT_HDR_SIZE], GuestAddress(TX_PKT))
            .unwrap();
        VsockPacket::from_tx_virtq_head(&head(hdr_len))
            .unwrap()
            .set_op(op)
            .set_flags(flags)
            .set_len(data.len() as u32);
        if data.is_empty() {
            return VsockPacket::from_tx_virtq_head(&head(hdr_len)).unwrap();
        }
        mem.write_slice(data, GuestAddress(TX_PKT + u64::from(hdr_len)))
            .unwrap();
        VsockPacket::from_tx_virtq_head(&head(hdr_len + data.len() as u32)).unwrap()
    }

    /// The ops of the packets the proxy pushed to the guest, in order.
    fn pushed_ops(mem: &GuestMemoryMmap, rx: &VirtQueue) -> Vec<u16> {
        (0..rx.used.idx.get())
            .map(|i| {
                let id = u64::from(rx.used.ring[i as usize].get().id);
                // the op field of the packet header
                let op = GuestAddress(RX_BUFS + id * u64::from(RX_BUF_LEN) + 30);
                mem.read_obj::<u16>(op).unwrap()
            })
            .collect()
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Send `data` to the proxy as the guest does, a packet at a time.
    fn guest_sends(
        mem: &GuestMemoryMmap,
        tx: &VirtQueue,
        proxy: &mut UnixProxy,
        data: &[u8],
    ) -> Vec<ProxyUpdate> {
        data.chunks(defs::MAX_PKT_BUF_SIZE)
            .map(|chunk| proxy.sendmsg(&guest_pkt(mem, tx, uapi::VSOCK_OP_RW, 0, chunk)))
            .collect()
    }

    /// Run the proxy's events until the host peer read everything queued for it.
    fn host_reads(proxy: &mut UnixProxy, theirs: &OwnedFd, evset: EventSet) -> Vec<u8> {
        let mut got = Vec::new();
        for _ in 0..1000 {
            drain(theirs, &mut got);
            if proxy.tx_queue.is_empty() {
                break;
            }
            proxy.process_event(evset);
        }
        drain(theirs, &mut got);
        got
    }

    fn host_eof(fd: &OwnedFd) -> bool {
        matches!(
            recv(fd.as_raw_fd(), &mut [0; 1], MsgFlags::MSG_DONTWAIT),
            Ok(0)
        )
    }

    /// A guest that writes a response and closes while the host peer reads slowly: the
    /// connection resets only once the host peer has it all.
    #[test]
    fn a_full_guest_shutdown_waits_for_the_queue() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (ours, theirs) = pair();
        let (mut proxy, rx, tx) = connected_proxy(&mem, ours);
        let sent = pattern(defs::CONN_TX_BUF_SIZE);
        guest_sends(&mem, &tx, &mut proxy, &sent);
        assert!(!proxy.tx_queue.is_empty());

        let shutdown = guest_pkt(&mem, &tx, uapi::VSOCK_OP_SHUTDOWN, SHUTDOWN_MASK, &[]);
        let update = proxy.shutdown(&shutdown);
        assert!(matches!(update.remove_proxy, ProxyRemoval::Deferred));
        assert_eq!(proxy.polled, EventSet::OUT);
        assert!(proxy.fd.is_some());
        assert!(!pushed_ops(&mem, &rx).contains(&uapi::VSOCK_OP_RST));

        // The socket shut for reading polls readable: an IN reported with it reads nothing.
        let got = host_reads(&mut proxy, &theirs, EventSet::IN | EventSet::OUT);
        assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
        assert!(host_eof(&theirs));
        assert_eq!(pushed_ops(&mem, &rx).last(), Some(&uapi::VSOCK_OP_RST));
        assert_eq!(proxy.status, ProxyStatus::Closed);
        assert!(proxy.fd.is_none());
    }

    /// A host peer that shuts its write side still reads the guest data queued for it.
    #[test]
    fn a_host_eof_waits_for_the_queue() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (ours, theirs) = pair();
        let (mut proxy, rx, tx) = connected_proxy(&mem, ours);
        let sent = pattern(defs::CONN_TX_BUF_SIZE);
        guest_sends(&mem, &tx, &mut proxy, &sent);
        assert!(!proxy.tx_queue.is_empty());

        shutdown(theirs.as_raw_fd(), Shutdown::Write).unwrap();
        proxy.process_event(EventSet::IN);
        assert_eq!(proxy.status, ProxyStatus::Connected);
        assert_eq!(proxy.polled, EventSet::OUT);
        assert!(proxy.fd.is_some());
        assert!(!pushed_ops(&mem, &rx).contains(&uapi::VSOCK_OP_RST));

        let got = host_reads(&mut proxy, &theirs, EventSet::OUT);
        assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
        assert_eq!(pushed_ops(&mem, &rx).last(), Some(&uapi::VSOCK_OP_RST));
        assert_eq!(proxy.status, ProxyStatus::Closed);
        assert!(proxy.fd.is_none());
    }

    /// A guest that sends past its credit is reset.
    #[test]
    fn a_guest_overrun_resets_the_connection() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (ours, _theirs) = pair();
        let (mut proxy, rx, tx) = connected_proxy(&mem, ours);
        let updates = guest_sends(&mem, &tx, &mut proxy, &pattern(4 * defs::CONN_TX_BUF_SIZE));
        assert!(
            updates
                .iter()
                .any(|u| matches!(u.remove_proxy, ProxyRemoval::Deferred))
        );
        assert_eq!(proxy.status, ProxyStatus::Closed);
        assert!(proxy.tx_queue.is_empty());
        assert_eq!(pushed_ops(&mem, &rx).last(), Some(&uapi::VSOCK_OP_RST));
    }

    /// A host peer's EOF with nothing queued resets the connection and hands the proxy to
    /// the reaper: nothing polls the socket any more.
    #[test]
    fn a_host_eof_with_nothing_queued_reaps_the_proxy() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (ours, theirs) = pair();
        let (mut proxy, rx, _tx) = connected_proxy(&mem, ours);
        shutdown(theirs.as_raw_fd(), Shutdown::Write).unwrap();
        let update = proxy.process_event(EventSet::IN);
        assert!(matches!(update.remove_proxy, ProxyRemoval::Deferred));
        assert_eq!(proxy.polled, EventSet::empty());
        assert_eq!(pushed_ops(&mem, &rx), [uapi::VSOCK_OP_RST]);
        assert!(proxy.fd.is_none());
        assert!(update.closed_socket.is_some());
        drop(update);
        assert!(host_eof(&theirs));
    }

    /// The muxer can deregister the socket before its descriptor is reused. A late
    /// response cannot reopen the proxy while its ID is still reserved.
    #[test]
    fn a_reset_releases_the_socket_before_the_proxy_id() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (ours, theirs) = pair();
        let fd = ours.as_raw_fd();
        let (mut proxy, _rx, tx) = connected_proxy(&mem, ours);
        let update = proxy.release();
        assert!(matches!(update.remove_proxy, ProxyRemoval::Deferred));
        assert_eq!(update.polling, Some((proxy.id, fd, EventSet::empty())));
        assert_eq!(update.closed_socket.as_ref().unwrap().as_raw_fd(), fd);
        drop(update);
        assert!(host_eof(&theirs));
        let response = guest_pkt(&mem, &tx, uapi::VSOCK_OP_RESPONSE, 0, &[]);
        assert!(proxy.process_op_response(&response).polling.is_none());
        assert_eq!(proxy.status, ProxyStatus::Closed);
    }

    /// Once reset, a connection ignores a credit update, a guest shutdown and the events
    /// epoll reported before it stopped polling.
    #[test]
    fn a_reset_connection_stays_closed() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (ours, _theirs) = pair();
        let (mut proxy, rx, tx) = connected_proxy(&mem, ours);
        let mut update = ProxyUpdate::default();
        reset(&mut proxy, &mut update);
        assert_eq!(proxy.polled, EventSet::empty());

        let credit = guest_pkt(&mem, &tx, uapi::VSOCK_OP_CREDIT_UPDATE, 0, &[]);
        let update = proxy.update_peer_credit(&credit);
        assert!(update.polling.is_none());
        let shutdown = guest_pkt(&mem, &tx, uapi::VSOCK_OP_SHUTDOWN, SHUTDOWN_MASK, &[]);
        let update = proxy.shutdown(&shutdown);
        assert!(matches!(update.remove_proxy, ProxyRemoval::Keep));
        let update = proxy.process_event(EventSet::HANG_UP | EventSet::IN | EventSet::OUT);
        assert!(matches!(update.remove_proxy, ProxyRemoval::Keep));

        assert_eq!(proxy.status, ProxyStatus::Closed);
        assert_eq!(proxy.polled, EventSet::empty());
        assert_eq!(pushed_ops(&mem, &rx), [uapi::VSOCK_OP_RST]);
    }
}
