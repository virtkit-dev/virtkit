use super::seqnum::SeqNum;
use etherparse::TcpHeader;
use std::{
    cell::Cell,
    collections::{BTreeMap, VecDeque},
    time::Duration,
};

pub(super) const MAX_UNACK: u32 = 1024 * 16; // 16KB
pub(super) const READ_BUFFER_SIZE: usize = 1024 * 16; // 16KB
pub(super) const READ_CHUNK: usize = 8192; // 8KB, bytes drained from the received queue per handoff
pub(super) const MAX_COUNT_FOR_DUP_ACK: usize = 3; // Maximum number of duplicate ACKs before retransmission

/// Retransmission timeout, and the floor RFC 6298 §2.4 rounds a configured one up to
pub(super) const RTO: std::time::Duration = std::time::Duration::from_secs(1);

/// RFC 6298 §2.4 recommends a one-second minimum. On a link with a few milliseconds of latency,
/// that can cost hundreds of round trips. Use the same 200 ms minimum as Linux.
pub(super) const MIN_RTO: std::time::Duration = std::time::Duration::from_millis(200);

/// Ceiling on the backed-off retransmission timeout; RFC 6298 §2.5 permits one of at least 60 seconds
pub(super) const MAX_RTO: std::time::Duration = std::time::Duration::from_secs(60);

/// Close the connection when the retransmission timer of one segment expires this many times (R2 in
/// RFC 9293 §3.8.3). With an initial timeout of one second and a maximum of 60 seconds, seven
/// expirations take 123 seconds. A shorter measured timeout can reduce this period.
pub(super) const MAX_RETRANSMIT_COUNT: usize = 7;

/// Maximum window scale shift count, which RFC 7323 §2.3 limits to 14 for a maximum window of 1 GiB
const MAX_WINDOW_SHIFT: u8 = 14;

#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum TcpState {
    // Init, /* Since we always act as a server, it starts from `Listen`, so we don't use states Init & SynSent. */
    // SynSent,
    Listen,
    SynReceived,
    Established,
    FinWait1, // act as a client, actively send a farewell packet to the other side, followed with FinWait2, TimeWait, Closed
    FinWait2,
    Closing,
    TimeWait,
    CloseWait, // act as a server, followed with LastAck, Closed
    LastAck,
    Closed,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub(super) enum PacketType {
    WindowUpdate,
    Invalid,
    RetransmissionRequest,
    NewPacket,
    Ack,
    KeepAlive,
}

/// TCP Control Block
/// - `inflight_packets` is prerepresented bytes stream from upstream application,
///   which have been sent to the lower device but not yet acknowledged.
/// - `unordered_packets` is the bytes stream received from the lower device,
///   whose in-sequence part `acknowledge_unordered_packets` acknowledges and moves to `received`.
/// - `received` is the acknowledged bytes stream, which `take_received` hands to the upstream reader.
/// - `send_window_shift` is the peer's window scale, applied to every window the peer advertises,
///   and `recv_window_shift` is this stack's own, applied to every window this stack advertises.
///   Both are settled by the SYN exchange, and `recv_window_shift` is `None` when the peer's SYN
///   carried no window scale option, which leaves both directions unscaled.
#[derive(Debug, Clone)]
pub(crate) struct Tcb {
    seq: SeqNum,
    ack: SeqNum,
    mtu: u16,
    /// Peer MSS. No limit applies here until `set_peer_mss` sets the advertised or default value.
    peer_mss: u16,
    last_received_ack: SeqNum,
    snd_wl1: SeqNum,
    snd_wl2: SeqNum,
    send_window: u32,
    send_window_shift: u8,
    recv_window_shift: Option<u8>,
    state: TcpState,
    inflight_packets: BTreeMap<SeqNum, InflightPacket>,
    inflight_syn: Option<InflightSyn>,
    inflight_fin: Option<InflightFin>,
    persist_probe: Option<PersistProbe>,
    time_wait_deadline: Option<tokio::time::Instant>,
    unordered_packets: BTreeMap<SeqNum, Vec<u8>>,
    /// Start and end of each contiguous range of `unordered_packets`.
    held_ranges: BTreeMap<SeqNum, SeqNum>,
    unordered_fin_seq: Option<SeqNum>,
    received: VecDeque<u8>,
    /// Last advertised receive window in bytes, as decoded by the peer.
    announced_window: Cell<u32>,
    /// A reset before the peer's FIN makes reads fail after the acknowledged data runs out.
    aborted: bool,
    duplicate_ack_count: usize,
    duplicate_ack_count_helper: SeqNum,
    max_unacked_bytes: u32,
    read_buffer_size: usize,
    max_count_for_dup_ack: usize,
    rto: Rto,
    max_retransmit_count: usize,
    /// Tracks recovery until the peer acknowledges all data outstanding at the timeout.
    loss_recovery: Option<LossRecovery>,
    /// The peer offered SACK in its SYN, enabling it in both directions (RFC 2018).
    sack_permitted: bool,
    /// Ranges to report in selective ACKs: the most recently updated first, then others in sequence
    /// order.
    sack_blocks: Vec<(SeqNum, SeqNum)>,
    /// A timestamp offer in the peer's SYN enables timestamps in both directions.
    timestamps: Option<Timestamps>,
}

impl Tcb {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        ack: SeqNum,
        peer_window: u16,
        peer_window_shift: Option<u8>,
        mtu: u16,
        max_unacked_bytes: u32,
        read_buffer_size: usize,
        max_count_for_dup_ack: usize,
        rto: std::time::Duration,
        max_retransmit_count: usize,
    ) -> Tcb {
        let rto = rto.max(RTO);
        #[cfg(debug_assertions)]
        let _ = rand::rng;
        #[cfg(debug_assertions)]
        let seq = 100;
        #[cfg(not(debug_assertions))]
        let seq = rand::RngExt::random::<u32>(&mut rand::rng());
        let send_window_shift = peer_window_shift.map_or(0, |shift| {
            if shift > MAX_WINDOW_SHIFT {
                log::warn!("Peer window scale shift count {shift} is too large, limiting it to {MAX_WINDOW_SHIFT}");
                MAX_WINDOW_SHIFT
            } else {
                shift
            }
        });
        // The stack scales its own receive window by the smallest shift that expresses the whole
        // read buffer in the 16-bit window field.
        let recv_window_shift = peer_window_shift.map(|_| {
            (0..=MAX_WINDOW_SHIFT)
                .find(|&shift| read_buffer_size >> shift <= u16::MAX as usize)
                .unwrap_or_else(|| {
                    log::warn!("Read buffer size {read_buffer_size} is too large to scale, limiting the shift count to {MAX_WINDOW_SHIFT}");
                    MAX_WINDOW_SHIFT
                })
        });
        Tcb {
            seq: seq.into(),
            ack,
            mtu,
            peer_mss: u16::MAX,
            last_received_ack: seq.into(),
            snd_wl1: ack,
            snd_wl2: seq.into(),
            send_window: peer_window as u32,
            send_window_shift,
            recv_window_shift,
            state: TcpState::Listen,
            inflight_packets: BTreeMap::new(),
            inflight_syn: None,
            inflight_fin: None,
            persist_probe: None,
            time_wait_deadline: None,
            unordered_packets: BTreeMap::new(),
            held_ranges: BTreeMap::new(),
            unordered_fin_seq: None,
            received: VecDeque::new(),
            announced_window: Cell::new(0),
            aborted: false,
            duplicate_ack_count: 0,
            duplicate_ack_count_helper: seq.into(),
            max_unacked_bytes,
            read_buffer_size,
            max_count_for_dup_ack,
            rto: Rto::new(rto),
            max_retransmit_count,
            loss_recovery: None,
            sack_permitted: false,
            sack_blocks: Vec::new(),
            timestamps: None,
        }
    }

    /// RFC 9293 §3.7.1: a sender never sends a segment larger than the peer announced. Below 88,
    /// the floor Linux applies (TCP_MIN_MSS), the option is not followed, so a peer cannot ask for
    /// its data a few bytes at a time.
    pub(super) fn set_peer_mss(&mut self, mss: u16) {
        self.peer_mss = mss.max(88);
    }

    /// Keep the ceiling at least as high as the initial timeout. Clamp the floor between the clock
    /// granularity and the ceiling.
    pub(super) fn set_rto_bounds(&mut self, min: Duration, max: Duration) {
        self.rto.max = max.max(self.rto.current);
        self.rto.min = min.clamp(CLOCK_GRANULARITY, self.rto.max);
    }
    pub(super) fn permit_sack(&mut self) {
        self.sack_permitted = true;
    }

    pub(super) fn is_sack_permitted(&self) -> bool {
        self.sack_permitted
    }

    /// Report the range containing `seq` first if a gap still precedes it. Repeat recent ranges in
    /// case an earlier ACK was lost (RFC 2018 §4). Fill the blocks left with other buffered ranges.
    pub(super) fn update_sack_blocks(&mut self, seq: SeqNum) {
        if !self.sack_permitted {
            return;
        }
        let mut blocks: Vec<(SeqNum, SeqNum)> = Vec::new();
        for start in std::iter::once(seq).chain(self.sack_blocks.iter().map(|block| block.0)) {
            if let Some(run) = self.held_range_at(start)
                && !blocks.contains(&run)
            {
                blocks.push(run);
            }
        }
        for (&start, &end) in &self.held_ranges {
            if blocks.len() >= MAX_SACK_BLOCKS {
                break;
            }
            if !blocks.contains(&(start, end)) {
                blocks.push((start, end));
            }
        }
        blocks.truncate(MAX_SACK_BLOCKS);
        self.sack_blocks = blocks;
    }

    /// The contiguous range of buffered data that includes `seq`.
    fn held_range_at(&self, seq: SeqNum) -> Option<(SeqNum, SeqNum)> {
        let (&start, &end) = self.held_ranges.range(..=seq).next_back()?;
        (seq < end).then_some((start, end))
    }

    /// Buffers bytes that are not held yet, and joins them to the adjacent ranges.
    fn hold(&mut self, seq: SeqNum, bytes: Vec<u8>) {
        let (mut start, mut end) = (seq, seq + bytes.len() as u32);
        self.unordered_packets.insert(seq, bytes);
        if let Some((&previous, &previous_end)) = self.held_ranges.range(..seq).next_back()
            && previous_end == seq
        {
            start = previous;
        }
        if let Some(next_end) = self.held_ranges.remove(&end) {
            end = next_end;
        }
        self.held_ranges.insert(start, end);
    }

    /// An ACK has room for four SACK blocks, or three with timestamps.
    pub(super) fn sack_blocks_to_send(&self) -> &[(SeqNum, SeqNum)] {
        let room = if self.has_timestamps() {
            MAX_SACK_BLOCKS - 1
        } else {
            MAX_SACK_BLOCKS
        };
        &self.sack_blocks[..self.sack_blocks.len().min(room)]
    }

    /// Initializes the timestamp echo from the peer's SYN (`tsval`).
    pub(super) fn accept_timestamps(&mut self, tsval: u32) {
        let now = tokio::time::Instant::now();
        self.timestamps = Some(Timestamps {
            start: now,
            offset: rand::RngExt::random::<u32>(&mut rand::rng()),
            recent: tsval,
            recent_at: now,
        });
    }

    pub(super) fn has_timestamps(&self) -> bool {
        self.timestamps.is_some()
    }

    /// TSval and TSecr of a segment sent now.
    pub(super) fn timestamp_to_send(&self) -> Option<(u32, u32)> {
        self.timestamps.as_ref().map(|ts| (ts.now(), ts.recent))
    }

    /// An older TSval can expose a duplicate after sequence numbers wrap into the receive window.
    /// Ignore expired references (RFC 7323 §5.3).
    pub(super) fn is_old_duplicate(&self, tsval: u32) -> bool {
        self.timestamps.as_ref().is_some_and(|ts| ts.is_older(tsval) && !ts.is_expired())
    }

    /// Immediate ACKs for received data let us use RCV.NXT as Last.ACK.sent (RFC 7323 §4.3). Skip
    /// timestamps beyond a gap because the ACK stops at the gap and would echo a segment it does
    /// not cover.
    pub(super) fn record_timestamp(&mut self, seq: SeqNum, tsval: u32) {
        let ack = self.ack;
        if let Some(ts) = self.timestamps.as_mut()
            && seq <= ack
            && (!ts.is_older(tsval) || ts.is_expired())
        {
            ts.recent = tsval;
            ts.recent_at = tokio::time::Instant::now();
        }
    }

    pub fn calculate_payload_max_len(&self, ip_header_size: usize, tcp_header_size: usize) -> usize {
        let send_window = self.get_send_window() as usize;
        let mtu = self.get_mtu() as usize;
        // The MSS counts the payload and the TCP options of a segment, but not the 20-byte base header.
        let mss = (self.peer_mss as usize).saturating_sub(tcp_header_size.saturating_sub(20));
        send_window.min(mtu.saturating_sub(ip_header_size + tcp_header_size)).min(mss)
    }

    /// Estimates a full payload from the peer's MSS and the MTU minus 40 bytes of base headers.
    fn full_segment_len(&self) -> usize {
        self.peer_mss.min(self.mtu.saturating_sub(40)) as usize
    }

    pub(super) fn update_duplicate_ack_count(&mut self, tcp_header: &TcpHeader, payload: &[u8]) {
        let rcvd_ack = SeqNum(tcp_header.acknowledgment_number);
        if rcvd_ack < self.last_received_ack {
            return;
        }
        if rcvd_ack != self.duplicate_ack_count_helper {
            self.duplicate_ack_count_helper = rcvd_ack;
            self.duplicate_ack_count = 0; // reset duplicate ACK count
            return;
        }
        // RFC 5681 §2: count only duplicate ACKs (no data, SYN/FIN off, open window, same window, not keepalive, outstanding data).
        let rcvd_seq = SeqNum(tcp_header.sequence_number);
        if rcvd_ack < self.seq
            && !self.inflight_packets.is_empty()
            && self.get_send_window() > 0
            && payload.is_empty()
            && !tcp_header.syn
            && !tcp_header.fin
            && self.ack - 1 != rcvd_seq
            && self.honoured_window(tcp_header) == self.get_send_window()
        {
            self.duplicate_ack_count = self.duplicate_ack_count.saturating_add(1);
        }
    }

    pub fn is_duplicate_ack_threshold_reached(&self) -> bool {
        self.max_count_for_dup_ack > 0 && self.duplicate_ack_count == self.max_count_for_dup_ack
    }

    /// Buffers an incoming segment and returns whether its end sequence number fit within the receive window.
    pub(super) fn add_unordered_packet(&mut self, mut seq: SeqNum, mut buf: Vec<u8>) -> bool {
        if seq < self.ack {
            // A retransmission re-segmented across the ack: keep the bytes past it.
            let received = self.ack.distance(seq) as usize;
            if received >= buf.len() {
                if received == buf.len() {
                    return self.get_recv_window_size() > 0;
                }
                #[rustfmt::skip]
                log::warn!("{:?}: Received packet seq {seq} < self ack {}, len = {}", self.state, self.ack, buf.len());
                return false;
            }
            buf.drain(..received);
            seq = self.ack;
        }
        // A segment starting beyond a closed receive window is dropped for the peer's RTO to resend.
        if seq != self.ack && self.get_recv_window_size() == 0 {
            #[rustfmt::skip]
            log::warn!("{:?}: Receive window full, dropping packet seq {seq}, len = {}", self.state, buf.len());
            return false;
        }
        // Bytes past the right edge of the receive window are dropped for the peer to resend.
        let max_len = self.get_recv_window_size().saturating_sub(seq.distance(self.ack) as usize);
        let accepted = buf.len() <= max_len && (!buf.is_empty() || max_len > 0);
        if buf.len() > max_len {
            // Release the memory of the bytes dropped: the rest can stay buffered for a long time.
            buf.truncate(max_len);
            buf.shrink_to_fit();
        }
        if buf.is_empty() {
            return accepted;
        }
        // Keep the bytes already buffered. Store each incoming byte only if it is missing.
        let end = seq + buf.len() as u32;
        let mut missing_from = match self.unordered_packets.range(..=seq).next_back() {
            Some((&start, held)) => seq.max(start + held.len() as u32),
            None => seq,
        };
        if missing_from == seq && self.unordered_packets.range(seq..end).next().is_none() {
            self.hold(seq, buf);
            return accepted;
        }
        let mut missing = Vec::new();
        for (&start, held) in self.unordered_packets.range(seq + 1..end) {
            if missing_from < start {
                missing.push((missing_from, start));
            }
            missing_from = missing_from.max(start + held.len() as u32);
        }
        if missing_from < end {
            missing.push((missing_from, end));
        }
        for (from, to) in missing {
            let bytes = buf[from.distance(seq) as usize..to.distance(seq) as usize].to_vec();
            self.hold(from, bytes);
        }
        accepted
    }

    pub(super) fn record_unordered_fin(&mut self, fin_seq: SeqNum) {
        if self.unordered_fin_seq.is_none_or(|existing| fin_seq < existing) {
            self.unordered_fin_seq = Some(fin_seq);
        }
    }

    pub(super) fn take_unordered_fin(&mut self) -> bool {
        if self.unordered_fin_seq == Some(self.ack) {
            self.unordered_fin_seq = None;
            self.unordered_packets.clear();
            self.held_ranges.clear();
            self.increase_ack();
            true
        } else {
            false
        }
    }
    /// The receive window, counted from the next expected byte. Out-of-order bytes already occupy
    /// positions inside the window. Subtracting them would move its right edge backward.
    pub(super) fn get_recv_window_size(&self) -> usize {
        self.read_buffer_size.saturating_sub(self.received.len())
    }
    #[cfg(test)]
    pub(crate) fn get_unordered_packets_total_len(&self) -> usize {
        self.unordered_packets.values().map(|p| p.len()).sum()
    }

    pub(super) fn consume_unordered_packets(&mut self, max_bytes: usize) -> Option<Vec<u8>> {
        let mut data = Vec::new();
        let mut remaining_bytes = max_bytes;

        while remaining_bytes > 0 {
            if let Some(seq) = self.unordered_packets.keys().next().copied() {
                if seq > self.ack {
                    break; // sequence number is not continuous, stop extracting
                }

                if seq < self.ack {
                    // A retransmission re-segmented across `ack` left a stale head entry; trim the
                    // part already delivered so consumption can continue from `ack`.
                    let payload = self.unordered_packets.remove(&seq).unwrap();
                    let consumed = self.ack.distance(seq) as usize;
                    if consumed < payload.len() {
                        self.unordered_packets.insert(self.ack, payload[consumed..].to_vec());
                    }
                    continue;
                }

                // remove and get the first packet
                let mut payload = self.unordered_packets.remove(&seq).unwrap();
                let payload_len = payload.len();

                if payload_len <= remaining_bytes {
                    // current packet can be fully extracted
                    data.extend(payload);
                    self.ack += payload_len as u32;
                    remaining_bytes -= payload_len;
                } else {
                    // current packet can only be partially extracted
                    let remaining_payload = payload.split_off(remaining_bytes);
                    data.extend_from_slice(&payload);
                    self.ack += remaining_bytes as u32;
                    self.unordered_packets.insert(self.ack, remaining_payload);
                    break;
                }
            } else {
                break; // no more packets to extract
            }
        }

        while let Some((&start, &end)) = self.held_ranges.first_key_value()
            && start < self.ack
        {
            self.held_ranges.remove(&start);
            if end > self.ack {
                self.held_ranges.insert(self.ack, end);
            }
        }

        if data.is_empty() { None } else { Some(data) }
    }

    /// Acknowledges the in-sequence data of the reassembly buffer, moving it to `received`.
    pub(super) fn acknowledge_unordered_packets(&mut self) {
        let max_bytes = self.unordered_fin_seq.map_or(usize::MAX, |fin_seq| {
            if fin_seq <= self.ack {
                0
            } else {
                fin_seq.distance(self.ack) as usize
            }
        });
        if let Some(data) = self.consume_unordered_packets(max_bytes) {
            self.received.extend(data);
        }
    }

    /// Takes up to `max_bytes` of acknowledged data, in sequence order.
    pub(super) fn take_received(&mut self, max_bytes: usize) -> Option<Vec<u8>> {
        let len = max_bytes.min(self.received.len());
        if len == 0 {
            return None;
        }
        // Copy from the ring buffer in slices to avoid collecting the drain byte by byte.
        let (front, back) = self.received.as_slices();
        let front = &front[..len.min(front.len())];
        let data = [front, &back[..len - front.len()]].concat();
        self.received.drain(..len);
        Some(data)
    }

    /// Discards the acknowledged bytes not yet read and releases the receive buffer.
    pub(super) fn discard_received(&mut self) {
        self.received = VecDeque::new();
    }

    /// Discards unread received data, outstanding data to the peer and the recovery state.
    pub(super) fn discard_data(&mut self) {
        self.discard_received();
        self.unordered_packets.clear();
        self.held_ranges.clear();
        self.sack_blocks.clear();
        self.inflight_packets.clear();
        self.loss_recovery = None;
    }

    /// Number of acknowledged bytes still waiting for handoff to the reader.
    pub(super) fn received_len(&self) -> usize {
        self.received.len()
    }
    pub(super) fn increase_seq(&mut self) {
        self.seq += 1;
    }
    pub(super) fn get_seq(&self) -> SeqNum {
        self.seq
    }
    pub(super) fn increase_ack(&mut self) {
        self.ack += 1;
    }
    pub(super) fn get_ack(&self) -> SeqNum {
        self.ack
    }
    pub(super) fn get_mtu(&self) -> u16 {
        self.mtu
    }
    pub(super) fn get_last_received_ack(&self) -> SeqNum {
        self.last_received_ack
    }
    pub(super) fn change_state(&mut self, state: TcpState) {
        self.state = state;
        if !matches!(state, TcpState::Established | TcpState::CloseWait) {
            self.persist_probe = None;
        }
    }
    pub(super) fn get_state(&self) -> TcpState {
        self.state
    }
    /// Closes the connection after a local or remote reset or after retries run out. Preserve EOF
    /// if the stack already accepted the peer's FIN.
    pub(super) fn abort(&mut self) {
        self.aborted = matches!(
            self.state,
            TcpState::Listen | TcpState::SynReceived | TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        ) || self.aborted;
        self.clear_inflight_syn();
        self.clear_inflight_fin();
        self.change_state(TcpState::Closed);
    }
    pub(super) fn is_aborted(&self) -> bool {
        self.aborted
    }
    fn honoured_window(&self, tcp_header: &TcpHeader) -> u32 {
        // RFC 7323 §2.3: SND.WND = SEG.WND << Snd.Wind.Shift, except on a segment carrying SYN,
        // whose window field is never scaled.
        let window = tcp_header.window_size as u32;
        if tcp_header.syn { window } else { window << self.send_window_shift }
    }
    pub(super) fn update_send_window(&mut self, tcp_header: &TcpHeader) {
        self.send_window = self.honoured_window(tcp_header);
        if self.send_window > 0 {
            if self.persist_probe.take().is_some() && self.inflight_packets.is_empty() && self.inflight_fin.is_none() {
                self.rto.current = self.rto.base;
            }
            if let Some(fin) = self.inflight_fin.as_mut() {
                fin.window_opened = true;
            }
            for packet in self.inflight_packets.values_mut() {
                packet.window_opened = true;
            }
        }
    }

    /// RFC 9293 §3.10.7.4: update `SND.WND` only when the segment is not older than the
    /// one that last updated it (`SND.WL1 < SEG.SEQ` or `(SND.WL1 == SEG.SEQ && SND.WL2 <= SEG.ACK)`).
    pub(super) fn update_send_window_if_newer(&mut self, tcp_header: &TcpHeader) {
        let seg_seq = SeqNum(tcp_header.sequence_number);
        let seg_ack = SeqNum(tcp_header.acknowledgment_number);
        if self.snd_wl1 < seg_seq || (self.snd_wl1 == seg_seq && self.snd_wl2 <= seg_ack) {
            self.update_send_window(tcp_header);
            self.snd_wl1 = seg_seq;
            self.snd_wl2 = seg_ack;
        }
    }

    /// RFC 9293 §3.10.7.4: returns whether `seq` falls within `[RCV.NXT, RCV.NXT + RCV.WND)`.
    pub(super) fn is_seq_in_recv_window(&self, seq: SeqNum) -> bool {
        let rcv_wnd = self.get_recv_window_size().min(i32::MAX as usize) as u32;
        rcv_wnd > 0 && seq.0.wrapping_sub(self.ack.0) < rcv_wnd
    }

    /// RFC 9293 §3.10.7.4 Table 5: checks whether an incoming segment overlaps the receive window
    /// `[RCV.NXT, RCV.NXT + RCV.WND)`.
    pub(super) fn is_segment_acceptable(&self, seq: SeqNum, seg_len: usize) -> bool {
        let rcv_wnd = self.get_recv_window_size().min(i32::MAX as usize) as u32;
        if seg_len == 0 {
            if rcv_wnd == 0 {
                seq == self.ack
            } else {
                seq.0.wrapping_sub(self.ack.0) < rcv_wnd
            }
        } else if rcv_wnd == 0 {
            false
        } else if seq >= self.ack {
            seq.0.wrapping_sub(self.ack.0) < rcv_wnd
        } else {
            (self.ack.distance(seq) as usize) < seg_len
        }
    }
    pub(super) fn get_send_window(&self) -> u32 {
        self.send_window
    }
    pub(super) fn get_recv_window(&self) -> u16 {
        self.get_recv_window_size().try_into().unwrap_or(u16::MAX)
    }
    pub(super) fn get_scaled_recv_window(&self) -> u16 {
        // RFC 7323 §2.3: SEG.WND = RCV.WND >> Rcv.Wind.Shift
        let window = self.get_recv_window_size() >> self.recv_window_shift.unwrap_or(0);
        window.try_into().unwrap_or(u16::MAX)
    }
    /// Records the advertised window after scaling. SYN segments carry an unscaled window (RFC 7323
    /// §2.2).
    pub(super) fn note_window_announced(&self, field: u16, syn: bool) {
        let shift = if syn { 0 } else { self.recv_window_shift.unwrap_or(0) };
        self.announced_window.set((field as u32) << shift);
    }
    /// Send a separate update only when the advertised window grows to at least twice its previous
    /// size and reaches the smaller of the MTU and the read buffer size. This gives the peer room
    /// for a full segment when possible and avoids an ACK per read (RFC 9293 §3.8.6.2.2).
    pub(super) fn is_window_update_due(&self) -> bool {
        let window = (self.get_scaled_recv_window() as u32) << self.recv_window_shift.unwrap_or(0);
        let announced = self.announced_window.get();
        let full_segment = (self.mtu as u32).min(self.read_buffer_size.try_into().unwrap_or(u32::MAX));
        window > announced && window >= full_segment.max(announced.saturating_mul(2))
    }
    pub(super) fn get_recv_window_shift(&self) -> Option<u8> {
        self.recv_window_shift
    }
    // #[inline(always)]
    // pub(super) fn buffer_size(&self, payload_len: u16) -> u16 {
    //     match MAX_UNACK - self.inflight_packets.len() as u32 {
    //         // b if b.saturating_sub(payload_len as u32 + 64) != 0 => payload_len,
    //         // b if b < 128 && b >= 4 => (b / 2) as u16,
    //         // b if b < 4 => b as u16,
    //         // b => (b - 64) as u16,
    //         b if b >= payload_len as u32 * 2 && b > 0 => payload_len,
    //         b if b < 4 => b as u16,
    //         b => (b / 2) as u16,
    //     }
    // }

    pub(super) fn check_pkt_type(&self, tcp_header: &TcpHeader, payload: &[u8]) -> PacketType {
        let rcvd_ack = SeqNum(tcp_header.acknowledgment_number);
        let rcvd_seq = SeqNum(tcp_header.sequence_number);
        let rcvd_window = self.honoured_window(tcp_header);
        let len = payload.len();
        let res = if rcvd_ack > self.seq || (self.state == TcpState::SynReceived && rcvd_ack != self.seq) {
            PacketType::Invalid
        } else {
            match rcvd_ack.cmp(&self.get_last_received_ack()) {
                std::cmp::Ordering::Less => {
                    if payload.is_empty() {
                        PacketType::Ack
                    } else {
                        PacketType::NewPacket
                    }
                }
                std::cmp::Ordering::Equal => {
                    if self.ack - 1 == rcvd_seq && payload.len() <= 1 {
                        PacketType::KeepAlive
                    } else if !payload.is_empty() {
                        PacketType::NewPacket
                    } else if !tcp_header.fin
                        && self.get_send_window() > 0
                        && self.get_send_window() == rcvd_window
                        && self.seq != rcvd_ack
                        && !self.inflight_packets.is_empty()
                        && self.is_duplicate_ack_threshold_reached()
                    {
                        PacketType::RetransmissionRequest
                    } else {
                        PacketType::WindowUpdate
                    }
                }
                std::cmp::Ordering::Greater => {
                    if payload.is_empty() {
                        PacketType::Ack
                    } else {
                        PacketType::NewPacket
                    }
                }
            }
        };
        #[rustfmt::skip]
        log::trace!("received {{ ack = {:08X?}, seq = {:08X?}, window = {rcvd_window} }}, self {{ ack = {:08X?}, seq = {:08X?}, send_window = {} }}, len = {len}, {res:?}", rcvd_ack.0, rcvd_seq.0, self.ack.0, self.seq.0, self.get_send_window());
        res
    }

    pub(super) fn add_inflight_packet(&mut self, buf: Vec<u8>) -> std::io::Result<()> {
        if buf.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Empty payload"));
        }
        let buf_len = buf.len() as u32;
        let mut packet = InflightPacket::new(self.seq, buf);
        packet.window_opened = self.send_window > 0;
        self.inflight_packets.insert(self.seq, packet);
        self.persist_probe = None;
        self.seq += buf_len;
        Ok(())
    }

    pub(super) fn update_last_received_ack(&mut self, ack: SeqNum) {
        self.last_received_ack = ack;
    }

    #[cfg(test)]
    pub(crate) fn update_inflight_packet_queue(&mut self, ack: SeqNum) {
        self.acknowledge(ack, None);
    }

    /// Retires acknowledged data. `echo` is the ACK's TSecr.
    pub(crate) fn acknowledge(&mut self, ack: SeqNum, echo: Option<u32>) {
        let acknowledged = match self.inflight_packets.first_key_value() {
            Some((&seq, _)) if seq < ack => ack.distance(seq) as usize,
            _ => return,
        };
        let sample = match &self.timestamps {
            Some(timestamps) => echo.and_then(|tsecr| timestamps.round_trip(tsecr)),
            None => self.round_trip(ack),
        };
        if let Some(sample) = sample {
            self.rto.sample(sample);
        }
        if let Some(seq) = self
            .inflight_packets
            .iter()
            .find(|(_, p)| p.contains_seq_num(ack - 1))
            .map(|(&s, _)| s)
        {
            let mut inflight_packet = self.inflight_packets.remove(&seq).unwrap();
            let distance = ack.distance(inflight_packet.seq) as usize;
            if distance < inflight_packet.payload.len() {
                inflight_packet.payload.drain(0..distance);
                inflight_packet.seq = ack;
                self.inflight_packets.insert(ack, inflight_packet);
            }
        }
        self.inflight_packets.retain(|_, p| ack < p.seq + p.payload.len() as u32);
        if let Some(recovery) = self.loss_recovery.as_mut() {
            // In slow start, each newly acknowledged byte adds a byte to the window. A full window
            // of ACKs doubles it (RFC 5681 §3.1).
            recovery.window += acknowledged;
            if ack >= recovery.end {
                self.loss_recovery = None;
            }
        }
        if let Some(head) = self.inflight_packets.values_mut().next() {
            // RFC 6298 §5.3: restart the retransmission timer when an ACK acknowledges new data.
            head.send_time = tokio::time::Instant::now();
        }
    }

    /// Samples the oldest segment once `ack` covers it in full. Skip the entire sample if the ACK
    /// covers retransmitted data because either copy could have prompted it (RFC 6298 §3).
    fn round_trip(&self, ack: SeqNum) -> Option<Duration> {
        if self.inflight_packets.values().take_while(|p| p.seq < ack).any(|p| p.retransmitted) {
            return None;
        }
        let (_, oldest) = self.inflight_packets.first_key_value()?;
        (oldest.seq + oldest.payload.len() as u32 <= ack).then(|| oldest.sent_at.elapsed())
    }

    /// Returns the segment at `seq` for retransmission before its timer expires, and restarts the
    /// timer. The retry count does not change.
    pub(crate) fn take_fast_retransmit(&mut self, seq: SeqNum) -> Option<InflightPacket> {
        let packet = self.inflight_packets.get_mut(&seq)?;
        if packet.resent || packet.sacked {
            return None;
        }
        packet.retransmitted = true;
        packet.resent = true;
        packet.send_time = tokio::time::Instant::now();
        Some(packet.clone())
    }

    /// Ignore blocks outside the flight. Mark fully covered segments as received and infer earlier
    /// losses from the number of later SACKed ranges or bytes (RFC 6675 §4).
    pub(crate) fn record_sack_blocks(&mut self, blocks: &[(SeqNum, SeqNum)]) {
        let Some((&oldest, _)) = self.inflight_packets.first_key_value() else {
            return;
        };
        let in_flight = |&&(start, end): &&(SeqNum, SeqNum)| oldest <= start && start < end && end <= self.seq;
        let blocks: Vec<_> = blocks.iter().filter(in_flight).collect();
        if !self.sack_permitted || blocks.is_empty() {
            return;
        }

        let runs_needed = self.max_count_for_dup_ack;
        let bytes_needed = runs_needed.saturating_sub(1).saturating_mul(self.full_segment_len());
        let (mut runs_after, mut bytes_after, mut in_run) = (0, 0, false);
        for packet in self.inflight_packets.values_mut().rev() {
            let end = packet.seq + packet.payload.len() as u32;
            packet.sacked |= blocks.iter().any(|&&(start, block_end)| start <= packet.seq && end <= block_end);
            if packet.sacked {
                runs_after += usize::from(!in_run);
                bytes_after += packet.payload.len();
                packet.lost = false;
            } else if runs_needed > 0 && (runs_after >= runs_needed || bytes_after > bytes_needed) {
                packet.lost = true;
            }
            in_run = packet.sacked;
        }
    }

    /// Returns lost segments oldest first, up to the recovery limit and the right edge of the
    /// peer's window.
    pub(crate) fn take_lost_segments(&mut self) -> Vec<InflightPacket> {
        let Some((&oldest, _)) = self.inflight_packets.first_key_value() else {
            return Vec::new();
        };
        if self.loss_recovery.is_none() && !self.sack_permitted {
            return Vec::new();
        }
        let window = self.max_unacked_bytes.min(self.send_window) as usize;
        let window = self.loss_recovery.as_ref().map_or(window, |recovery| recovery.window);
        let window_end = oldest + self.send_window;
        let mut pipe = self.bytes_on_the_wire();
        let mut segments = Vec::new();
        for packet in self.inflight_packets.values_mut().filter(|p| p.lost && !p.resent) {
            pipe += packet.payload.len();
            if pipe > window || packet.seq + packet.payload.len() as u32 > window_end {
                break;
            }
            packet.retransmitted = true;
            packet.resent = true;
            packet.send_time = tokio::time::Instant::now();
            segments.push(packet.clone());
        }
        segments
    }

    pub(crate) fn arm_inflight_syn(&mut self, seq: SeqNum) {
        self.inflight_syn = Some(InflightSyn {
            seq,
            send_time: tokio::time::Instant::now(),
            retransmit_count: 0,
        });
    }

    pub(crate) fn inflight_syn_seq(&self) -> Option<SeqNum> {
        self.inflight_syn.map(|syn| syn.seq)
    }

    pub(crate) fn clear_inflight_syn(&mut self) {
        self.inflight_syn = None;
    }

    pub(crate) fn arm_inflight_fin(&mut self, seq: SeqNum) {
        self.inflight_fin = Some(InflightFin {
            seq,
            send_time: tokio::time::Instant::now(),
            retransmit_count: 0,
            unanswered_probes: 0,
            window_opened: self.send_window > 0,
        });
    }

    pub(crate) fn arm_persist_probe(&mut self) -> bool {
        if self.persist_probe.is_none()
            && self.send_window == 0
            && self.inflight_packets.is_empty()
            && matches!(self.state, TcpState::Established | TcpState::CloseWait)
        {
            self.persist_probe = Some(PersistProbe {
                send_time: tokio::time::Instant::now(),
                unanswered_probes: 0,
            });
            true
        } else {
            false
        }
    }

    pub(crate) fn reset_unanswered_probes(&mut self) {
        if let Some(fin) = self.inflight_fin.as_mut() {
            fin.unanswered_probes = 0;
        }
        if let Some(probe) = self.persist_probe.as_mut() {
            probe.unanswered_probes = 0;
        }
        if let Some(packet) = self.inflight_packets.values_mut().next() {
            packet.unanswered_probes = 0;
        }
    }

    pub(crate) fn take_probed_inflight_packet(&mut self) -> Option<InflightPacket> {
        let packet = self.inflight_packets.values_mut().next()?;
        if !packet.probed_zero_window {
            return None;
        }
        packet.probed_zero_window = false;
        packet.retransmitted = true;
        packet.resent = true;
        packet.send_time = tokio::time::Instant::now();
        Some(packet.clone())
    }

    pub(crate) fn inflight_fin_seq(&self) -> Option<SeqNum> {
        self.inflight_fin.map(|fin| fin.seq)
    }

    pub(crate) fn clear_inflight_fin(&mut self) {
        self.inflight_fin = None;
    }

    pub(crate) fn restart_time_wait(&mut self, two_msl: Duration) -> std::io::Result<()> {
        let Some(deadline) = tokio::time::Instant::now().checked_add(two_msl) else {
            return Err(std::io::Error::other(format!("time wait deadline overflow, two_msl: {two_msl:?}")));
        };
        self.time_wait_deadline = Some(deadline);
        Ok(())
    }

    pub(crate) fn time_wait_deadline(&self) -> Option<tokio::time::Instant> {
        self.time_wait_deadline
    }

    pub(crate) fn clear_time_wait_deadline(&mut self) {
        self.time_wait_deadline = None;
    }

    /// The deadline the connection waits on: the earliest send time in the inflight queue (or an
    /// unacknowledged SYN|ACK or FIN, including zero-window probes) plus the current
    /// retransmission timeout, when the sum fits the clock.
    pub(crate) fn get_retransmission_deadline(&self) -> Option<tokio::time::Instant> {
        if let Some(packet) = self.inflight_packets.values().next() {
            return packet.send_time.checked_add(self.rto.current);
        }
        if self.state == TcpState::SynReceived
            && let Some(syn) = self.inflight_syn
        {
            return syn.send_time.checked_add(self.rto.current);
        }
        if matches!(self.state, TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck)
            && let Some(fin) = self.inflight_fin
        {
            return fin.send_time.checked_add(self.rto.current);
        }
        if matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && self.send_window == 0
            && self.inflight_packets.is_empty()
            && let Some(probe) = self.persist_probe
        {
            return probe.send_time.checked_add(self.rto.current);
        }
        None
    }

    /// Returns the unacknowledged SYN|ACK sequence number if its RTO elapsed, or `exhausted = true`
    /// once the timer has expired `max_retransmit_count` times.
    #[must_use]
    pub(crate) fn collect_timed_out_inflight_syn(&mut self) -> (Option<SeqNum>, bool) {
        if self.state != TcpState::SynReceived {
            return (None, false);
        }
        let Some(syn) = self.inflight_syn.as_mut() else {
            return (None, false);
        };
        if syn.send_time.elapsed() < self.rto.current {
            return (None, false);
        }
        if syn.retransmit_count + 1 >= self.max_retransmit_count {
            return (None, true);
        }
        syn.retransmit_count += 1;
        syn.send_time = tokio::time::Instant::now();
        let seq = syn.seq;
        self.rto.back_off();
        (Some(seq), false)
    }

    /// Returns the unacknowledged FIN sequence number if its RTO elapsed, or `exhausted = true`
    /// once the timer has expired `max_retransmit_count` times with an open window, or the same
    /// number of zero-window probes got no answer. Answered probes never reach the limit.
    #[must_use]
    pub(crate) fn collect_timed_out_inflight_fin(&mut self) -> (Option<SeqNum>, bool) {
        if !matches!(self.state, TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck) {
            return (None, false);
        }
        let Some(fin) = self.inflight_fin.as_mut() else {
            return (None, false);
        };
        if fin.send_time.elapsed() < self.rto.current {
            return (None, false);
        }
        if advance_r2_or_probe(
            self.send_window,
            self.max_retransmit_count,
            &mut fin.retransmit_count,
            &mut fin.unanswered_probes,
            &mut fin.window_opened,
        ) {
            return (None, true);
        }
        fin.send_time = tokio::time::Instant::now();
        let seq = fin.seq;
        self.rto.back_off();
        (Some(seq), false)
    }

    /// Returns the probe sequence number if the persist timer elapsed while waiting on a zero
    /// window with an empty inflight queue, or `exhausted = true` once `max_retransmit_count`
    /// unanswered probes pass.
    #[must_use]
    pub(crate) fn collect_timed_out_persist_probe(&mut self) -> (Option<SeqNum>, bool) {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) || self.send_window > 0 || !self.inflight_packets.is_empty() {
            return (None, false);
        }
        let Some(probe) = self.persist_probe.as_mut() else {
            return (None, false);
        };
        if probe.send_time.elapsed() < self.rto.current {
            return (None, false);
        }
        if probe.unanswered_probes + 1 >= self.max_retransmit_count {
            return (None, true);
        }
        probe.unanswered_probes += 1;
        probe.send_time = tokio::time::Instant::now();
        self.rto.back_off();
        (Some(self.seq - 1), false)
    }

    #[must_use]
    /// Returns the oldest outstanding segment when its timer expires, or `(None, true)` when the
    /// limit that closes the connection is reached.
    pub(crate) fn collect_timed_out_inflight_packet(&mut self) -> (Option<InflightPacket>, bool) {
        let Some(packet) = self.inflight_packets.values_mut().next() else {
            return (None, false);
        };
        if !packet.is_timed_out(self.rto.current) {
            return (None, false);
        }
        if advance_r2_or_probe(
            self.send_window,
            self.max_retransmit_count,
            &mut packet.retransmit_count,
            &mut packet.unanswered_probes,
            &mut packet.window_opened,
        ) {
            return (None, true);
        }
        if self.send_window == 0 {
            packet.probed_zero_window = true;
        } else {
            packet.retransmitted = true;
        }
        packet.send_time = tokio::time::Instant::now(); // restart the timer, per RFC 6298 §5.6
        let packet = packet.clone();
        if self.send_window > 0 {
            // Treat the whole flight as lost on timeout. Retransmit the oldest segment first and
            // let its ACK start recovery of the rest.
            // Clear SACK marks too. The peer may have discarded the data and can report any ranges
            // it still holds (RFC 2018 §8).
            for other in self.inflight_packets.values_mut() {
                other.sacked = false;
                other.lost = true;
                other.resent = other.seq == packet.seq;
            }
            self.loss_recovery = Some(LossRecovery {
                end: self.seq,
                window: packet.payload.len().max(self.full_segment_len()),
            });
        }
        self.rto.back_off(); // back off the timer, per RFC 6298 §5.5
        (Some(packet), false)
    }

    pub(crate) fn get_inflight_packets_total_len(&self) -> usize {
        self.inflight_packets.values().map(|p| p.payload.len()).sum()
    }

    pub(crate) fn is_inflight_queue_empty(&self) -> bool {
        self.inflight_packets.is_empty()
    }

    #[allow(dead_code)]
    pub(crate) fn get_all_inflight_packets(&self) -> Vec<&InflightPacket> {
        self.inflight_packets.values().collect::<Vec<_>>()
    }

    /// Number of new bytes that can be sent, within the peer's window and the cap on unacknowledged
    /// bytes. After a timeout, it is zero while a lost segment still waits to be resent. It then
    /// stays within the room left in the recovery window.
    pub(super) fn get_usable_send_window(&self) -> u32 {
        let in_flight = self.seq.distance(self.get_last_received_ack());
        let usable = self.max_unacked_bytes.min(self.get_send_window()).saturating_sub(in_flight);
        let Some(recovery) = &self.loss_recovery else {
            return usable;
        };
        if self.inflight_packets.values().any(|p| p.lost && !p.resent) {
            return 0;
        }
        let room = recovery.window.saturating_sub(self.bytes_on_the_wire());
        usable.min(room.try_into().unwrap_or(u32::MAX))
    }

    /// Counts the bytes in transit, without the bytes selectively acknowledged and the lost bytes
    /// that still wait to be resent.
    fn bytes_on_the_wire(&self) -> usize {
        let on_the_wire = self.inflight_packets.values().filter(|p| !p.sacked && (!p.lost || p.resent));
        on_the_wire.map(|p| p.payload.len()).sum()
    }

    pub fn is_send_buffer_full(&self) -> bool {
        self.get_usable_send_window() == 0
    }
}

fn advance_r2_or_probe(
    send_window: u32,
    max_retransmit_count: usize,
    retransmit_count: &mut usize,
    unanswered_probes: &mut usize,
    window_opened: &mut bool,
) -> bool {
    if send_window > 0 || *window_opened {
        if *retransmit_count + 1 >= max_retransmit_count {
            return true;
        }
        *retransmit_count += 1;
        *window_opened = send_window > 0;
    } else {
        if *unanswered_probes + 1 >= max_retransmit_count {
            return true;
        }
        *unanswered_probes += 1;
    }
    false
}

/// Expire TS.Recent after 24 days, before a 32-bit millisecond clock can appear to run backward at
/// 24.8 days (RFC 7323 §5.5).
const TIMESTAMP_LIFETIME: Duration = Duration::from_secs(24 * 24 * 60 * 60);

/// Timestamp state negotiated in the SYN (RFC 7323 §3).
#[derive(Debug, Clone)]
struct Timestamps {
    /// The local millisecond clock starts here with a random `offset` to hide the host's clock
    /// origin.
    start: tokio::time::Instant,
    offset: u32,
    /// TS.Recent: the peer's timestamp to echo, and when it was taken.
    recent: u32,
    recent_at: tokio::time::Instant,
}

impl Timestamps {
    fn now(&self) -> u32 {
        self.offset.wrapping_add(self.start.elapsed().as_millis() as u32)
    }

    fn is_older(&self, tsval: u32) -> bool {
        (tsval.wrapping_sub(self.recent) as i32) < 0
    }

    fn is_expired(&self) -> bool {
        self.recent_at.elapsed() >= TIMESTAMP_LIFETIME
    }

    /// The echoed timestamp identifies the transmission even after a retry. Ignore echoes ahead of
    /// the local clock.
    fn round_trip(&self, tsecr: u32) -> Option<Duration> {
        let elapsed = self.now().wrapping_sub(tsecr) as i32;
        (elapsed >= 0).then(|| Duration::from_millis(elapsed as u64))
    }
}

/// The SACK blocks that fit in the 40 bytes of TCP options.
const MAX_SACK_BLOCKS: usize = 4;

/// Slow start after a retransmission timeout (RFC 5681 §3.1).
#[derive(Debug, Clone)]
struct LossRecovery {
    /// Sequence number just past the data in flight at timeout.
    end: SeqNum,
    /// Start with room for one full segment or the retransmitted payload, whichever is larger. Grow
    /// the window by the number of bytes acknowledged.
    window: usize,
}

/// Minimum duration of an RTT sample.
const CLOCK_GRANULARITY: Duration = Duration::from_millis(1);

/// Use the configured timeout until the first RTT sample. Then add the larger of four times the RTT
/// variation and one clock tick to the smoothed RTT, subject to the configured bounds (RFC 6298
/// §2).
#[derive(Debug, Clone)]
struct Rto {
    srtt: Option<Duration>,
    rttvar: Duration,
    /// The timeout as configured or last measured.
    base: Duration,
    /// Each expiry doubles the active timeout up to `max`, starting from `base` (RFC 6298 §5.5).
    current: Duration,
    min: Duration,
    max: Duration,
}

impl Rto {
    fn new(initial: Duration) -> Self {
        Self {
            srtt: None,
            rttvar: Duration::ZERO,
            base: initial,
            current: initial,
            min: MIN_RTO,
            max: MAX_RTO.max(initial),
        }
    }

    fn sample(&mut self, rtt: Duration) {
        let rtt = rtt.max(CLOCK_GRANULARITY);
        let srtt = match self.srtt {
            None => {
                self.rttvar = rtt / 2;
                rtt
            }
            // §2.3: the variation is taken against the smoothed value from before this sample.
            Some(srtt) => {
                self.rttvar = (self.rttvar * 3 + srtt.abs_diff(rtt)) / 4;
                (srtt * 7 + rtt) / 8
            }
        };
        self.srtt = Some(srtt);
        self.base = (srtt + (self.rttvar * 4).max(CLOCK_GRANULARITY)).clamp(self.min, self.max);
        self.current = self.base;
    }

    fn back_off(&mut self) {
        self.current = self.current.saturating_mul(2).min(self.max);
    }
}

#[derive(Debug, Clone, Copy)]
struct InflightSyn {
    seq: SeqNum,
    send_time: tokio::time::Instant,
    retransmit_count: usize,
}

#[derive(Debug, Clone, Copy)]
struct InflightFin {
    seq: SeqNum,
    send_time: tokio::time::Instant,
    retransmit_count: usize,
    unanswered_probes: usize,
    window_opened: bool,
}

#[derive(Debug, Clone, Copy)]
struct PersistProbe {
    send_time: tokio::time::Instant,
    unanswered_probes: usize,
}

#[derive(Debug, Clone)]
pub struct InflightPacket {
    pub seq: SeqNum,
    pub payload: Vec<u8>,
    /// Last timer start. An advancing ACK can restart the oldest segment's timer without resending
    /// it.
    pub send_time: tokio::time::Instant,
    sent_at: tokio::time::Instant,
    /// An ACK alone cannot identify which transmission it covers.
    retransmitted: bool,
    /// The peer selectively acknowledged this segment beyond a gap.
    sacked: bool,
    lost: bool,
    /// Already retransmitted. A further loss must wait for the timer.
    resent: bool,
    pub retransmit_count: usize,
    unanswered_probes: usize,
    window_opened: bool,
    probed_zero_window: bool,
}

impl InflightPacket {
    fn new(seq: SeqNum, payload: Vec<u8>) -> Self {
        let now = tokio::time::Instant::now();
        Self {
            seq,
            payload,
            send_time: now,
            sent_at: now,
            retransmitted: false,
            sacked: false,
            lost: false,
            resent: false,
            retransmit_count: 0,
            unanswered_probes: 0,
            window_opened: false,
            probed_zero_window: false,
        }
    }
    pub(crate) fn contains_seq_num(&self, seq: SeqNum) -> bool {
        self.seq <= seq && seq < self.seq + self.payload.len() as u32
    }
    pub(crate) fn is_timed_out(&self, rto: Duration) -> bool {
        self.send_time.elapsed() >= rto
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn default_tcb(ack: SeqNum) -> Tcb {
        Tcb::new(
            ack,
            u16::MAX,
            None,
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            RTO,
            MAX_RETRANSMIT_COUNT,
        )
    }

    fn tcb_with_rto(rto: Duration) -> Tcb {
        Tcb::new(
            SeqNum(1000),
            u16::MAX,
            None,
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            rto,
            MAX_RETRANSMIT_COUNT,
        )
    }

    // A `Tcb` opened by a SYN advertising `peer_window` under `peer_window_shift`.
    fn window_tcb(peer_window: u16, peer_window_shift: Option<u8>, read_buffer_size: usize) -> Tcb {
        Tcb::new(
            SeqNum(1000),
            peer_window,
            peer_window_shift,
            1500,
            MAX_UNACK,
            read_buffer_size,
            MAX_COUNT_FOR_DUP_ACK,
            RTO,
            MAX_RETRANSMIT_COUNT,
        )
    }

    #[test]
    fn restart_time_wait_returns_error_on_deadline_overflow() {
        let mut tcb = default_tcb(SeqNum(1000));
        let existing_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        tcb.time_wait_deadline = Some(existing_deadline);

        let error = tcb.restart_time_wait(Duration::MAX).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert_eq!(tcb.time_wait_deadline(), Some(existing_deadline));
    }

    // --- In-flight packet & queue tests ---

    #[rstest]
    #[case(u32::MAX - 1, true)]
    #[case(u32::MAX, true)]
    #[case(0, true)]
    #[case(1, true)]
    #[case(2, true)]
    #[case(3, false)]
    fn test_in_flight_packet(#[case] seq: u32, #[case] expected: bool) {
        let p = InflightPacket::new((u32::MAX - 1).into(), vec![10, 20, 30, 40, 50]);
        assert_eq!(p.contains_seq_num(seq.into()), expected);
    }

    #[test]
    fn test_update_inflight_packet_queue() {
        let mut tcb = default_tcb(SeqNum(1000));
        tcb.seq = SeqNum(100); // setting the initial seq

        // insert 3 consecutive packets
        tcb.add_inflight_packet(vec![1; 500]).unwrap(); // seq=100, len=500
        tcb.add_inflight_packet(vec![2; 500]).unwrap(); // seq=600, len=500
        tcb.add_inflight_packet(vec![3; 500]).unwrap(); // seq=1100, len=500

        // test 1: confirm partial packets (ack=800)
        tcb.update_inflight_packet_queue(SeqNum(800));
        assert_eq!(tcb.inflight_packets.len(), 2); // remaining two packets
        let first_packet = tcb.inflight_packets.first_key_value().unwrap().1;
        assert_eq!(first_packet.seq, SeqNum(800)); // the remaining part of the first packet
        assert_eq!(first_packet.payload.len(), 300); // remaining 300 bytes in the first packet
        let second_packet = tcb.inflight_packets.last_key_value().unwrap().1;
        assert_eq!(second_packet.seq, SeqNum(1100)); // no change in the second packet

        // test 2: confirm all packets (ack=2000)
        tcb.update_inflight_packet_queue(SeqNum(2000));
        assert_eq!(tcb.inflight_packets.len(), 0); // all packets are acknowledged
    }

    #[test]
    fn test_update_inflight_packet_queue_cumulative_ack() {
        let mut tcb = default_tcb(SeqNum(1000));
        tcb.seq = SeqNum(1000);

        // Insert 3 consecutive packets
        tcb.add_inflight_packet(vec![1; 500]).unwrap(); // seq=1000, len=500
        tcb.add_inflight_packet(vec![2; 500]).unwrap(); // seq=1500, len=500
        tcb.add_inflight_packet(vec![3; 500]).unwrap(); // seq=2000, len=500

        // Emulate cumulative ACK: ack=2500
        tcb.update_inflight_packet_queue(SeqNum(2500));
        assert_eq!(tcb.inflight_packets.len(), 0); // all packets should be removed
    }

    // --- Unordered packet & receive buffer tests ---

    #[test]
    fn test_get_unordered_packets_with_max_bytes() {
        let mut tcb = default_tcb(SeqNum(1000));

        // insert 3 consecutive packets
        tcb.add_unordered_packet(SeqNum(1000), vec![1; 500]); // seq=1000, len=500
        tcb.add_unordered_packet(SeqNum(1500), vec![2; 500]); // seq=1500, len=500
        tcb.add_unordered_packet(SeqNum(2000), vec![3; 500]); // seq=2000, len=500

        // test 1: extract up to 700 bytes
        let data = tcb.consume_unordered_packets(700).unwrap();
        assert_eq!(data.len(), 700); // extract 500 + 200
        assert_eq!(data[..500], vec![1; 500]); // the first packet
        assert_eq!(data[500..700], vec![2; 200]); // the first 200 bytes of the second packet
        assert_eq!(tcb.ack, SeqNum(1700)); // ack increased by 700
        assert_eq!(tcb.unordered_packets.len(), 2); // remaining two packets
        assert_eq!(tcb.unordered_packets.get(&SeqNum(1700)).unwrap().len(), 300); // the second packet remaining 300 bytes
        assert_eq!(tcb.unordered_packets.get(&SeqNum(2000)).unwrap().len(), 500); // the third packet unchanged

        // test 2: extract up to 800 bytes
        let data = tcb.consume_unordered_packets(800).unwrap();
        assert_eq!(data.len(), 800); // extract 300 bytes of the second packet and the third packet
        assert_eq!(data[..300], vec![2; 300]); // the remaining 300 bytes of the second packet
        assert_eq!(data[300..800], vec![3; 500]); // the third packet
        assert_eq!(tcb.ack, SeqNum(2500)); // ack increased by 800
        assert_eq!(tcb.unordered_packets.len(), 0); // no remaining packets

        // test 3: no data to extract
        let data = tcb.consume_unordered_packets(1000);
        assert!(data.is_none());
    }

    /// A retransmission re-segmented across the ack keeps the bytes past it (RFC 9293 §3.10.7.4
    /// trims a segment to the part that lies in the window), instead of being dropped whole.
    #[test]
    fn test_add_unordered_packet_keeps_the_new_part_of_a_straddling_segment() {
        let mut tcb = default_tcb(SeqNum(1000));
        tcb.add_unordered_packet(SeqNum(1000), vec![1; 100]);
        tcb.consume_unordered_packets(usize::MAX).unwrap();
        assert_eq!(tcb.ack, SeqNum(1100));

        // 1050..1150: the first 50 bytes were already received, the last 50 are new.
        tcb.add_unordered_packet(SeqNum(1050), vec![2; 100]);
        assert_eq!(tcb.consume_unordered_packets(usize::MAX), Some(vec![2; 50]));
        assert_eq!(tcb.ack, SeqNum(1150));

        // Entirely below the ack: a pure duplicate, nothing is stored.
        tcb.add_unordered_packet(SeqNum(1000), vec![3; 100]);
        assert_eq!(tcb.consume_unordered_packets(usize::MAX), None);
    }

    #[test]
    fn test_add_unordered_packet_keeps_straddling_tail_across_sequence_wrap() {
        let mut tcb = default_tcb(SeqNum(3));

        // MAX-2, MAX-1, MAX, 0, 1, 2 are already acknowledged; 3 and 4 are new.
        tcb.add_unordered_packet(SeqNum(u32::MAX - 2), vec![10, 11, 12, 13, 14, 15, 16, 17]);
        assert_eq!(tcb.consume_unordered_packets(usize::MAX), Some(vec![16, 17]));
        assert_eq!(tcb.ack, SeqNum(5));
        assert!(tcb.unordered_packets.is_empty());

        // Repeating the segment after delivery must not duplicate its tail.
        tcb.add_unordered_packet(SeqNum(u32::MAX - 2), vec![10, 11, 12, 13, 14, 15, 16, 17]);
        assert_eq!(tcb.consume_unordered_packets(usize::MAX), None);
        assert_eq!(tcb.ack, SeqNum(5));
        assert!(tcb.unordered_packets.is_empty());
    }

    #[test]
    fn test_add_unordered_packet_enforces_read_buffer() {
        let mut tcb = default_tcb(SeqNum(1000));

        // fill the receive buffer to its limit
        tcb.add_unordered_packet(SeqNum(1000), vec![7; READ_BUFFER_SIZE]);
        assert_eq!(tcb.get_unordered_packets_total_len(), READ_BUFFER_SIZE);

        // a further out-of-order segment is dropped, keeping the buffer bounded
        tcb.add_unordered_packet(SeqNum(1000 + 2 * READ_BUFFER_SIZE as u32), vec![8; 500]);
        assert_eq!(tcb.get_unordered_packets_total_len(), READ_BUFFER_SIZE);
    }

    #[test]
    fn test_consume_trims_overlapping_head_entry() {
        let mut tcb = default_tcb(SeqNum(1000));

        // an out-of-order segment stored ahead of ack
        tcb.add_unordered_packet(SeqNum(1200), vec![2; 300]);
        // the gap-filler that a retransmission re-segmented to overlap the stored one
        tcb.add_unordered_packet(SeqNum(1000), vec![1; 400]);

        // consuming pulls [1000..1400), advancing ack into the stored entry keyed at 1200
        let data = tcb.consume_unordered_packets(10_000).unwrap();
        assert_eq!(data.len(), 500); // 400 + the 100 bytes of the stored entry past ack
        assert_eq!(tcb.ack, SeqNum(1500));
        assert_eq!(tcb.unordered_packets.len(), 0);
    }

    // --- Retransmission timer & backoff tests ---

    /// RFC 6298 §5's note: the backed-off timeout collapses once a segment sent exactly once is acknowledged
    #[tokio::test(start_paused = true)]
    async fn test_backoff_collapses_on_an_unretransmitted_segment() {
        let mut tcb = default_tcb(SeqNum(1000));

        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        tokio::time::advance(RTO).await;
        assert!(tcb.collect_timed_out_inflight_packet().0.is_some());
        assert_eq!(tcb.rto.current, RTO * 2);

        // the retransmitted segment cannot say which transmission the acknowledgement answers
        tcb.update_inflight_packet_queue(tcb.get_seq());
        assert!(tcb.is_inflight_queue_empty());
        assert_eq!(tcb.rto.current, RTO * 2);

        // a segment sent exactly once, whose acknowledgement is the measurement
        tcb.add_inflight_packet(vec![2; 500]).unwrap();
        tcb.update_inflight_packet_queue(tcb.get_seq());
        assert!(tcb.is_inflight_queue_empty());
        assert_eq!(tcb.rto.current, MIN_RTO);
    }

    /// The first sample sets the smoothed RTT. Later samples adjust it (RFC 6298 §2.2 and §2.3).
    #[test]
    fn round_trips_move_the_estimate() {
        let mut rto = Rto::new(RTO);
        rto.sample(Duration::from_millis(100));
        assert_eq!(rto.current, Duration::from_millis(300), "100ms + 4 * 50ms");

        // rttvar = 3/4 * 50ms + 1/4 * |100ms - 200ms|, srtt = 7/8 * 100ms + 1/8 * 200ms
        rto.sample(Duration::from_millis(200));
        assert_eq!(rto.current, Duration::from_micros(362_500), "112.5ms + 4 * 62.5ms");
    }

    #[rstest]
    #[case::defaults(MIN_RTO, MAX_RTO, MIN_RTO, MAX_RTO)]
    #[case::floor_of_zero(Duration::ZERO, MAX_RTO, Duration::from_millis(3), MAX_RTO)]
    #[case::ceiling_below_the_initial_timeout(MIN_RTO, Duration::ZERO, MIN_RTO, RTO)]
    #[case::floor_above_the_ceiling(MAX_RTO * 2, MAX_RTO, MAX_RTO, MAX_RTO)]
    fn the_estimate_stays_within_its_bounds(#[case] min: Duration, #[case] max: Duration, #[case] least: Duration, #[case] most: Duration) {
        let mut tcb = default_tcb(SeqNum(1000));
        tcb.set_rto_bounds(min, max);
        tcb.rto.sample(Duration::ZERO);
        assert_eq!(tcb.rto.current, least);
        tcb.rto.sample(MAX_RTO * 10);
        assert_eq!(tcb.rto.current, most);
        tcb.rto.back_off();
        assert_eq!(tcb.rto.current, most);
    }

    /// An advancing ACK restarts the oldest segment's timer. Measure its RTT once, from the
    /// original send until the ACK covers the whole segment.
    #[tokio::test(start_paused = true)]
    async fn a_round_trip_is_measured_from_the_transmission() {
        let mut tcb = default_tcb(SeqNum(1000));
        let start = tcb.get_seq();
        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        tcb.add_inflight_packet(vec![2; 500]).unwrap();

        tokio::time::advance(Duration::from_millis(100)).await;
        tcb.update_inflight_packet_queue(start + 250);
        assert_eq!(tcb.rto.srtt, None, "part of a segment was measured");
        tokio::time::advance(Duration::from_millis(100)).await;
        tcb.update_inflight_packet_queue(start + 1000);
        assert_eq!(tcb.rto.srtt, Some(Duration::from_millis(200)));
    }

    /// An ACK covering a retransmission gives no RTT sample, even if it also covers later segments
    /// sent only once (RFC 6298 §3).
    #[tokio::test(start_paused = true)]
    async fn an_ack_covering_a_retransmission_is_not_measured() {
        let mut tcb = default_tcb(SeqNum(1000));
        let start = tcb.get_seq();
        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        tcb.add_inflight_packet(vec![2; 500]).unwrap();
        assert_eq!(tcb.take_fast_retransmit(start).unwrap().payload, vec![1; 500]);
        assert_eq!(tcb.rto.current, RTO, "a fast retransmit is no timeout");
        tcb.update_inflight_packet_queue(tcb.get_seq());
        assert_eq!(tcb.rto.srtt, None);
    }

    fn sack_tcb() -> Tcb {
        let mut tcb = default_tcb(SeqNum(1000));
        tcb.permit_sack();
        tcb
    }

    /// Processes a segment as the session loop does and returns the resulting ACK's SACK blocks.
    fn blocks_after(tcb: &mut Tcb, start: u32, end: u32) -> Vec<(u32, u32)> {
        tcb.add_unordered_packet(SeqNum(start), vec![1; (end - start) as usize]);
        tcb.acknowledge_unordered_packets();
        tcb.update_sack_blocks(SeqNum(start));
        tcb.sack_blocks_to_send().iter().map(|(start, end)| (start.0, end.0)).collect()
    }

    /// Each block covers a contiguous range. Report the most recently extended range first and
    /// remove it when the cumulative ACK covers it (RFC 2018 §4).
    #[test]
    fn blocks_name_the_runs_beyond_a_gap() {
        let mut tcb = sack_tcb();
        assert_eq!(blocks_after(&mut tcb, 1000, 1100), []);
        assert_eq!(blocks_after(&mut tcb, 1200, 1300), [(1200, 1300)]);
        assert_eq!(blocks_after(&mut tcb, 1500, 1600), [(1500, 1600), (1200, 1300)]);
        assert_eq!(blocks_after(&mut tcb, 1300, 1400), [(1200, 1400), (1500, 1600)]);
        assert_eq!(blocks_after(&mut tcb, 1400, 1500), [(1200, 1600)]);
        assert_eq!(blocks_after(&mut tcb, 1100, 1200), []);

        let mut unnegotiated = default_tcb(SeqNum(1000));
        assert_eq!(blocks_after(&mut unnegotiated, 1200, 1300), []);
    }

    /// The ranges stay equal to what the buffered segments cover, whatever the order they arrive in.
    #[test]
    fn held_ranges_match_the_buffered_segments() {
        let mut tcb = window_tcb(u16::MAX, None, 10_000);
        // A fixed sequence of overlapping segments that leaves and fills gaps.
        for step in 0..400u32 {
            let (start, len) = (step * 7919 % 4000, 1 + step * 31 % 90);
            tcb.add_unordered_packet(SeqNum(1000 + start), vec![1; len as usize]);
            tcb.acknowledge_unordered_packets();

            let mut covered: Vec<(SeqNum, SeqNum)> = Vec::new();
            for (&start, bytes) in &tcb.unordered_packets {
                let end = start + bytes.len() as u32;
                match covered.last_mut() {
                    Some(last) if last.1 == start => last.1 = end,
                    _ => covered.push((start, end)),
                }
            }
            let held: Vec<_> = tcb.held_ranges.iter().map(|(&start, &end)| (start, end)).collect();
            assert_eq!(held, covered, "after step {step}");
        }
    }

    #[test]
    fn only_the_most_recent_blocks_that_fit_are_reported() {
        let mut tcb = sack_tcb();
        for start in [1200, 1400, 1600, 1800] {
            blocks_after(&mut tcb, start, start + 100);
        }
        let blocks = [(2000, 2100), (1800, 1900), (1600, 1700), (1400, 1500)];
        assert_eq!(blocks_after(&mut tcb, 2000, 2100), blocks);
        tcb.accept_timestamps(1);
        assert_eq!(blocks_after(&mut tcb, 2000, 2100), blocks[..3]);
    }

    /// The fifth range displaces the oldest one from the ACK. Merging two recent ranges makes room for
    /// the oldest range again.
    #[test]
    fn a_displaced_range_is_reported_again_once_a_block_is_free() {
        let mut tcb = sack_tcb();
        for start in [2000, 1800, 1600, 1400, 1200] {
            blocks_after(&mut tcb, start, start + 100);
        }
        assert!(!tcb.sack_blocks_to_send().contains(&(SeqNum(2000), SeqNum(2100))));
        assert_eq!(
            blocks_after(&mut tcb, 1300, 1400),
            [(1200, 1500), (1600, 1700), (1800, 1900), (2000, 2100)]
        );
        blocks_after(&mut tcb, 1500, 1600);
        assert_eq!(blocks_after(&mut tcb, 1700, 1800), [(1200, 1900), (2000, 2100)]);
    }

    /// A connection with `count` segments of 1000 bytes in flight to a peer with that MSS.
    fn sack_tcb_sending(count: usize) -> (Tcb, SeqNum) {
        let mut tcb = sack_tcb();
        tcb.set_peer_mss(1000);
        let start = tcb.get_seq();
        for _ in 0..count {
            tcb.add_inflight_packet(vec![1; 1000]).unwrap();
        }
        (tcb, start)
    }

    /// Takes SACK blocks and returns retransmission offsets, all relative to `start`.
    fn resent_after(tcb: &mut Tcb, start: SeqNum, blocks: &[(u32, u32)]) -> Vec<u32> {
        let blocks: Vec<_> = blocks.iter().map(|&(from, to)| (start + from, start + to)).collect();
        tcb.record_sack_blocks(&blocks);
        tcb.take_lost_segments().iter().map(|packet| packet.seq.distance(start)).collect()
    }

    /// With the default threshold, three later SACKed ranges or more than two full segments of
    /// SACKed data imply loss (RFC 6675 §4). Resend each loss once and skip SACKed segments.
    #[rstest]
    #[case::too_little_after(&[(1000, 3000)], &[])]
    #[case::enough_bytes_after(&[(1000, 4000)], &[0])]
    #[case::two_gaps(&[(1000, 4000), (5000, 8000)], &[0, 4000])]
    #[case::part_of_a_segment(&[(1500, 4000)], &[])]
    #[case::past_what_was_sent(&[(1000, 9000)], &[])]
    #[case::before_what_is_in_flight(&[(0, 0), (4000, 1000)], &[])]
    fn segments_the_peer_reports_missing_are_resent_once(#[case] blocks: &[(u32, u32)], #[case] resent: &[u32]) {
        let (mut tcb, start) = sack_tcb_sending(8);
        assert_eq!(resent_after(&mut tcb, start, blocks), resent);
        assert!(resent_after(&mut tcb, start, blocks).is_empty());
    }

    #[test]
    fn three_runs_after_a_short_segment_make_it_lost() {
        let mut tcb = sack_tcb();
        let start = tcb.get_seq();
        for _ in 0..6 {
            tcb.add_inflight_packet(vec![1; 100]).unwrap();
        }
        assert!(resent_after(&mut tcb, start, &[(100, 200), (300, 400)]).is_empty());
        assert_eq!(resent_after(&mut tcb, start, &[(500, 600)]), [0]);
    }

    /// The segments resent fit the peer's window along with what is still on its way.
    #[test]
    fn resent_segments_stay_inside_the_peer_window() {
        let (mut tcb, start) = sack_tcb_sending(8);
        tcb.send_window = 4500;
        assert_eq!(resent_after(&mut tcb, start, &[(1000, 4000), (5000, 8000)]), [0]);
    }

    /// An early retransmission restarts the timer without reducing the number of timer retries
    /// available.
    #[rstest]
    #[case::duplicate_acks(false)]
    #[case::selective_acks(true)]
    #[tokio::test(start_paused = true)]
    async fn an_early_retransmission_restarts_the_timer_and_uses_no_retry(#[case] selective: bool) {
        let (mut tcb, start) = sack_tcb_sending(4);
        tokio::time::advance(RTO - Duration::from_millis(1)).await;
        if selective {
            assert_eq!(resent_after(&mut tcb, start, &[(1000, 4000)]), [0]);
        } else {
            assert_eq!(tcb.take_fast_retransmit(start).unwrap().seq, start);
        }
        tokio::time::advance(RTO - Duration::from_millis(1)).await;
        assert!(
            matches!(tcb.collect_timed_out_inflight_packet(), (None, false)),
            "the timer fired or the limit was reached before the new deadline"
        );
        for _ in 1..MAX_RETRANSMIT_COUNT {
            tokio::time::advance(MAX_RTO).await;
            let (packet, exhausted) = tcb.collect_timed_out_inflight_packet();
            assert_eq!(packet.map(|p| p.seq), Some(start));
            assert!(!exhausted);
        }
        tokio::time::advance(MAX_RTO).await;
        assert!(matches!(tcb.collect_timed_out_inflight_packet(), (None, true)));
    }

    /// Clear SACK marks on timeout because the peer may have discarded the data (RFC 2018 §8).
    #[tokio::test(start_paused = true)]
    async fn a_timeout_forgets_what_the_peer_reported() {
        let (mut tcb, start) = sack_tcb_sending(4);
        assert_eq!(resent_after(&mut tcb, start, &[(1000, 4000)]), [0]);
        assert!(tcb.take_fast_retransmit(start).is_none(), "it is already on its way again");

        tokio::time::advance(RTO).await;
        assert_eq!(tcb.collect_timed_out_inflight_packet().0.unwrap().seq, start);
        tcb.acknowledge(start + 1000, None);
        let resent: Vec<_> = tcb.take_lost_segments().iter().map(|packet| packet.seq.distance(start)).collect();
        assert_eq!(resent, [1000, 2000]);
    }

    /// Segments that the peer reported do not use the recovery window, and each new write does.
    #[tokio::test(start_paused = true)]
    async fn new_data_gets_the_recovery_window_that_reported_segments_leave() {
        let (mut tcb, start) = sack_tcb_sending(4);
        tokio::time::advance(RTO).await;
        assert!(tcb.collect_timed_out_inflight_packet().0.is_some());
        tcb.acknowledge(start + 1000, None);
        tcb.update_last_received_ack(start + 1000);
        assert_eq!(tcb.get_usable_send_window(), 0, "lost segments wait to be resent");
        assert_eq!(resent_after(&mut tcb, start, &[(2000, 4000)]), [1000]);

        // The window of 2000 bytes holds the segment resent.
        for left in (0..1000).rev() {
            assert_eq!(tcb.get_usable_send_window(), left + 1);
            tcb.add_inflight_packet(vec![1]).unwrap();
            assert_eq!(tcb.get_usable_send_window(), left);
        }
        assert!(tcb.is_send_buffer_full());
    }

    /// The echo distinguishes the retransmission from the original, so the RTT sample ends backoff
    /// (RFC 7323 §4.1).
    #[tokio::test(start_paused = true)]
    async fn an_echo_measures_a_retransmitted_segment() {
        let mut tcb = default_tcb(SeqNum(1000));
        tcb.accept_timestamps(1);
        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        tokio::time::advance(RTO).await;
        assert!(tcb.collect_timed_out_inflight_packet().0.is_some());
        let (resent_at, _) = tcb.timestamp_to_send().unwrap();
        tokio::time::advance(Duration::from_millis(40)).await;
        tcb.acknowledge(tcb.get_seq(), Some(resent_at));
        assert_eq!(tcb.rto.srtt, Some(Duration::from_millis(40)));
        assert_eq!(tcb.rto.current, MIN_RTO);
    }

    /// The clock wraps, and an echo it has not reached yet measures nothing.
    #[rstest]
    #[case::wrapped(u32::MAX - 19, Some(u32::MAX - 19), Some(40))]
    #[case::zero(0, Some(0), Some(40))]
    #[case::from_ahead_of_the_clock(1000, Some(1041), None)]
    #[case::missing(1000, None, None)]
    #[tokio::test(start_paused = true)]
    async fn echoes_are_measured_on_a_wrapping_clock(#[case] offset: u32, #[case] echo: Option<u32>, #[case] srtt: Option<u64>) {
        let mut tcb = default_tcb(SeqNum(1000));
        tcb.accept_timestamps(1);
        tcb.timestamps.as_mut().unwrap().offset = offset;
        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        tokio::time::advance(Duration::from_millis(40)).await;
        tcb.acknowledge(tcb.get_seq(), echo);
        assert_eq!(tcb.rto.srtt, srtt.map(Duration::from_millis));
    }

    /// The echo skips segments beyond a gap and never moves backward while TS.Recent is valid (RFC
    /// 7323 §4.3).
    #[test]
    fn the_echo_follows_the_stream() {
        let mut tcb = default_tcb(SeqNum(1000));
        tcb.accept_timestamps(100);
        let echo = |tcb: &Tcb| tcb.timestamp_to_send().unwrap().1;
        tcb.record_timestamp(SeqNum(2000), 200);
        assert_eq!(echo(&tcb), 100);
        tcb.record_timestamp(SeqNum(1000), 150);
        assert_eq!(echo(&tcb), 150);
        tcb.record_timestamp(SeqNum(1000), 120);
        assert_eq!(echo(&tcb), 150);
    }

    /// After a long idle period the peer's clock may have wrapped. An older timestamp can then
    /// replace the expired reference (RFC 7323 §5.5).
    #[tokio::test(start_paused = true)]
    async fn an_expired_timestamp_no_longer_marks_old_duplicates() {
        let mut tcb = default_tcb(SeqNum(1000));
        assert!(!tcb.is_old_duplicate(0), "no timestamps were negotiated");
        tcb.accept_timestamps(0);
        assert!(tcb.is_old_duplicate(u32::MAX), "the comparison did not wrap");
        assert!(!tcb.is_old_duplicate(0) && !tcb.is_old_duplicate(1));

        tokio::time::advance(TIMESTAMP_LIFETIME).await;
        assert!(!tcb.is_old_duplicate(u32::MAX));
        tcb.record_timestamp(SeqNum(1000), u32::MAX);
        assert!(tcb.is_old_duplicate(u32::MAX - 1));
    }

    /// RFC 6298 §2.4: a configured timeout below one second is raised to one second.
    #[tokio::test(start_paused = true)]
    async fn test_timeout_below_one_second_is_raised() {
        let mut tcb = tcb_with_rto(Duration::from_millis(100));

        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        assert_eq!(
            tcb.get_retransmission_deadline(),
            Some(tokio::time::Instant::now() + Duration::from_secs(1))
        );
    }

    /// A configured timeout beyond the clock's range gives a deadline of `None`.
    #[tokio::test(start_paused = true)]
    async fn test_timeout_too_large_for_the_clock_has_no_deadline() {
        let mut tcb = tcb_with_rto(Duration::MAX);

        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        assert!(tcb.get_retransmission_deadline().is_none());
    }

    /// RFC 6298 §5.3/§5.4/§5.6: an expiry retransmits only the earliest segment and restarts its
    /// timer without resetting later segments; an ACK for the earliest segment restarts the timer
    /// for the new head.
    #[tokio::test(start_paused = true)]
    async fn test_expiry_retransmits_only_earliest_segment() {
        let mut tcb = default_tcb(SeqNum(1000));

        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        let first_seq = tcb.inflight_packets.first_key_value().unwrap().0.to_owned();
        tokio::time::advance(Duration::from_millis(900)).await;
        tcb.add_inflight_packet(vec![2; 500]).unwrap();
        let second_seq = tcb.inflight_packets.last_key_value().unwrap().0.to_owned();
        let second_initial_send_time = tcb.inflight_packets.get(&second_seq).unwrap().send_time;

        // the first segment expires at 1s, doubling the timeout to two seconds
        tokio::time::advance(Duration::from_millis(100)).await;
        let first_retry = tcb.collect_timed_out_inflight_packet().0.unwrap();
        assert_eq!(first_retry.seq, first_seq);
        assert_eq!(first_retry.retransmit_count, 1);
        assert_eq!(tcb.inflight_packets.get(&second_seq).unwrap().send_time, second_initial_send_time);
        assert_eq!(tcb.inflight_packets.get(&second_seq).unwrap().retransmit_count, 0);

        // nothing expires until two seconds after that expiry, and then only the earliest segment does
        tokio::time::advance(Duration::from_millis(1900)).await;
        assert!(tcb.collect_timed_out_inflight_packet().0.is_none());
        tokio::time::advance(Duration::from_millis(100)).await;
        let second_retry = tcb.collect_timed_out_inflight_packet().0.unwrap();
        assert_eq!(second_retry.seq, first_seq);
        assert_eq!(second_retry.retransmit_count, 2);
        assert_eq!(tcb.inflight_packets.get(&second_seq).unwrap().send_time, second_initial_send_time);
        assert_eq!(tcb.inflight_packets.get(&second_seq).unwrap().retransmit_count, 0);

        // ACKing the first segment past second_initial_send_time + 4s restarts the timer on the second
        tokio::time::advance(Duration::from_millis(2000)).await;
        tcb.update_inflight_packet_queue(second_seq);
        assert_eq!(tcb.rto.current, RTO * 4);
        assert!(tcb.collect_timed_out_inflight_packet().0.is_none());
        tokio::time::advance(RTO * 4).await;
        let head_retry = tcb.collect_timed_out_inflight_packet().0.unwrap();
        assert_eq!(head_retry.seq, second_seq);
        assert_eq!(head_retry.retransmit_count, 1);
    }

    /// RFC 6298 §5.5: an expiry doubles the timeout, bounded above by the ceiling, so a configured
    /// timeout larger than `MAX_RTO` is never shortened.
    #[tokio::test(start_paused = true)]
    async fn test_backoff_never_shortens_a_large_configured_timeout() {
        let rto = Duration::from_secs(120);
        let mut tcb = tcb_with_rto(rto);

        tcb.add_inflight_packet(vec![1; 500]).unwrap();
        tokio::time::advance(rto).await;
        assert!(tcb.collect_timed_out_inflight_packet().0.is_some());
        assert!(tcb.rto.current >= rto, "the backoff shortened the timeout to {:?}", tcb.rto.current);
    }

    /// RFC 6298 §5.5: every expiry backs the connection's timer off, so the segment is retransmitted
    /// after a longer wait each time, and it stays outstanding once R2 reports the connection closed.
    #[tokio::test(start_paused = true)]
    async fn test_retransmit_with_exponential_backoff() {
        let mut tcb = default_tcb(SeqNum(1000));

        tcb.add_inflight_packet(vec![1; 500]).unwrap();

        // Simulate retransmission timeouts
        let mut previous_wait = Duration::ZERO;
        for i in 0..MAX_RETRANSMIT_COUNT {
            // Wait exactly as long as the connection asks, which is longer on every round
            let wait = tcb.get_retransmission_deadline().unwrap() - tokio::time::Instant::now();
            println!("timeout: {wait:?}");
            assert!(wait >= previous_wait); // doubling, until the ceiling flattens it
            previous_wait = wait;
            tokio::time::advance(wait).await;

            let (packet, exhausted) = tcb.collect_timed_out_inflight_packet();
            if i + 1 < MAX_RETRANSMIT_COUNT {
                let packet = packet.expect("expected retransmission");
                assert_eq!(packet.retransmit_count, i + 1);
                assert!(!exhausted);
            } else {
                assert!(packet.is_none());
                assert!(exhausted);
            }
            assert!(tcb.rto.current > RTO);
        }

        // the segment stays outstanding at R2; the connection closes rather than the queue losing it
        assert!(!tcb.is_inflight_queue_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn test_inflight_syn_retransmit_backoff_and_r2() {
        let mut tcb = default_tcb(SeqNum(1000));
        let syn_seq = tcb.get_seq();
        tcb.increase_seq();
        tcb.change_state(TcpState::SynReceived);
        tcb.arm_inflight_syn(syn_seq);

        assert_eq!(tcb.inflight_syn_seq(), Some(syn_seq));
        assert_eq!(tcb.collect_timed_out_inflight_syn(), (None, false));

        for i in 0..MAX_RETRANSMIT_COUNT {
            let wait = tcb.get_retransmission_deadline().unwrap() - tokio::time::Instant::now();
            tokio::time::advance(wait).await;

            let (seq, exhausted) = tcb.collect_timed_out_inflight_syn();
            if i + 1 < MAX_RETRANSMIT_COUNT {
                assert_eq!(seq, Some(syn_seq));
                assert!(!exhausted);
            } else {
                assert_eq!(seq, None);
                assert!(exhausted);
            }
        }

        tcb.clear_inflight_syn();
        assert_eq!(tcb.inflight_syn_seq(), None);
        assert!(tcb.get_retransmission_deadline().is_none());
    }

    // --- Window scaling tests ---

    /// RFC 7323 §2.3: peer window shift is taken from the SYN, omitted when absent, and clamped to 14.
    #[rstest]
    #[case::no_option(None, 40_000, None)]
    #[case::from_syn(Some(7), 40_000 << 7, Some(0))]
    #[case::clamped_above_max(Some(15), 40_000 << MAX_WINDOW_SHIFT, Some(0))]
    fn test_peer_window_shift(#[case] peer_shift: Option<u8>, #[case] expected_send_window: u32, #[case] expected_recv_shift: Option<u8>) {
        let mut tcb = window_tcb(4000, peer_shift, READ_BUFFER_SIZE);
        assert_eq!(tcb.get_send_window(), 4000); // the SYN's own window is unscaled
        assert_eq!(tcb.get_recv_window_shift(), expected_recv_shift);

        tcb.update_send_window(&TcpHeader::new(1, 2, 1000, 40_000));
        assert_eq!(tcb.get_send_window(), expected_send_window);
    }

    /// A peer opening with a closed window is held to it, whatever shift the same SYN offers.
    #[rstest]
    #[case::unscaled(None)]
    #[case::scaled(Some(7))]
    fn test_zero_peer_window_is_honoured(#[case] peer_window_shift: Option<u8>) {
        assert_eq!(window_tcb(0, peer_window_shift, READ_BUFFER_SIZE).get_send_window(), 0);
    }

    /// The announced shift is the smallest expressing the read buffer in 16 bits, the advertised
    /// window is the free space shifted down by it, and a peer shift of 0 still enables scaling.
    #[test]
    fn test_advertised_window_is_derived_from_the_read_buffer() {
        assert_eq!(window_tcb(4000, Some(0), 16 * 1024).get_recv_window_shift(), Some(0));
        assert_eq!(window_tcb(4000, Some(0), 64 * 1024).get_recv_window_shift(), Some(1));

        // 1.2 MiB needs a shift of 5, which expresses the window only in multiples of 32, so the
        // advertised value rounds down and withholds the remainder rather than overstating the room
        let buffer = 1_258_291;
        let mut tcb = window_tcb(4000, Some(0), buffer);
        assert_eq!(tcb.get_recv_window_shift(), Some(5));
        assert_eq!(usize::from(tcb.get_scaled_recv_window()), buffer >> 5);
        assert!(usize::from(tcb.get_scaled_recv_window()) << 5 < buffer);

        // the advertised window shrinks as acknowledged data waits for the reader
        tcb.add_unordered_packet(SeqNum(1000), vec![0; buffer - 1000]);
        tcb.acknowledge_unordered_packets();
        assert_eq!(usize::from(tcb.get_scaled_recv_window()), 1000 >> 5);
    }

    #[test]
    fn test_check_pkt_type_rejects_unacceptable_ack_in_syn_received() {
        let mut tcb = default_tcb(SeqNum(1000));
        let isn = tcb.get_seq();
        tcb.increase_seq();
        tcb.change_state(TcpState::SynReceived);

        let mut hdr = TcpHeader::new(12345, 80, 1001, u16::MAX);
        hdr.ack = true;
        hdr.acknowledgment_number = isn.0;
        assert_eq!(tcb.check_pkt_type(&hdr, &[]), PacketType::Invalid);
        assert_eq!(tcb.check_pkt_type(&hdr, b"early"), PacketType::Invalid);

        hdr.acknowledgment_number = (isn + 1).0;
        assert_eq!(tcb.check_pkt_type(&hdr, &[]), PacketType::Ack);
        assert_eq!(tcb.check_pkt_type(&hdr, b"ok"), PacketType::NewPacket);
    }

    #[test]
    fn test_duplicate_ack_counting_ignores_non_dup_acks_and_fires_once() {
        let mut tcb = default_tcb(SeqNum(1001));
        tcb.change_state(TcpState::Established);
        let first_seq = tcb.get_seq();
        tcb.add_inflight_packet(vec![1; 100]).unwrap();
        tcb.add_inflight_packet(vec![2; 100]).unwrap();

        let make_hdr = |seq: u32, ack: u32, window: u16, fin: bool| {
            let mut hdr = TcpHeader::new(12345, 80, seq, window);
            hdr.ack = true;
            hdr.fin = fin;
            hdr.acknowledgment_number = ack;
            hdr
        };

        // Data segments, window updates, FINs, and keepalives do not increment duplicate_ack_count.
        for _ in 0..5 {
            let data_hdr = make_hdr(1001, first_seq.0, u16::MAX, false);
            tcb.update_duplicate_ack_count(&data_hdr, b"data");
            assert_eq!(tcb.check_pkt_type(&data_hdr, b"data"), PacketType::NewPacket);

            let win_hdr = make_hdr(1001, first_seq.0, 4096, false);
            tcb.update_duplicate_ack_count(&win_hdr, &[]);
            assert_eq!(tcb.check_pkt_type(&win_hdr, &[]), PacketType::WindowUpdate);

            let fin_hdr = make_hdr(1001, first_seq.0, u16::MAX, true);
            tcb.update_duplicate_ack_count(&fin_hdr, &[]);

            let ka_hdr = make_hdr(1000, first_seq.0, u16::MAX, false);
            tcb.update_duplicate_ack_count(&ka_hdr, &[]);
            assert_eq!(tcb.check_pkt_type(&ka_hdr, &[]), PacketType::KeepAlive);
        }
        assert_eq!(tcb.duplicate_ack_count, 0);

        // Pure duplicate ACKs fire RetransmissionRequest only on the 3rd duplicate ACK.
        let dup_hdr = make_hdr(1001, first_seq.0, u16::MAX, false);
        for expected in [
            PacketType::WindowUpdate,
            PacketType::WindowUpdate,
            PacketType::RetransmissionRequest,
            PacketType::WindowUpdate,
            PacketType::WindowUpdate,
        ] {
            tcb.update_duplicate_ack_count(&dup_hdr, &[]);
            assert_eq!(tcb.check_pkt_type(&dup_hdr, &[]), expected);
        }
        assert_eq!(tcb.duplicate_ack_count, 5);

        // A new ACK resets the duplicate ACK count.
        let new_ack_hdr = make_hdr(1001, (first_seq + 100).0, u16::MAX, false);
        tcb.update_duplicate_ack_count(&new_ack_hdr, &[]);
        tcb.update_inflight_packet_queue(first_seq + 100);
        tcb.update_last_received_ack(first_seq + 100);
        assert_eq!(tcb.duplicate_ack_count, 0);

        // Reaching threshold while open, then closing the window to 0, must not fire
        // RetransmissionRequest on subsequent zero-window probe responses.
        for _ in 0..MAX_COUNT_FOR_DUP_ACK {
            let hdr = make_hdr(1001, (first_seq + 100).0, u16::MAX, false);
            tcb.update_duplicate_ack_count(&hdr, &[]);
        }
        assert!(tcb.is_duplicate_ack_threshold_reached());
        let close_win_hdr = make_hdr(1001, (first_seq + 100).0, 0, false);
        tcb.update_send_window_if_newer(&close_win_hdr);
        tcb.update_duplicate_ack_count(&close_win_hdr, &[]);
        assert_eq!(tcb.check_pkt_type(&close_win_hdr, &[]), PacketType::WindowUpdate);
    }

    #[test]
    fn test_add_unordered_packet_preserves_longer_segment_and_deduplicates_overlaps() {
        let mut tcb = window_tcb(u16::MAX, None, 1000);

        // Longer segment [1100, 1500) is not overwritten by a shorter retransmission [1100, 1200).
        let long_seg: Vec<u8> = (0..400).map(|i| (i % 251) as u8).collect();
        assert!(tcb.add_unordered_packet(SeqNum(1100), long_seg.clone()));
        assert!(tcb.add_unordered_packet(SeqNum(1100), vec![0xAA; 100]));
        assert_eq!(tcb.get_unordered_packets_total_len(), 400);
        assert_eq!(tcb.get_recv_window_size(), 1000);

        // Overlapping segments at distinct keys do not store duplicate bytes.
        assert!(tcb.add_unordered_packet(SeqNum(1200), vec![0xBB; 200])); // strictly inside [1100, 1500)
        assert_eq!(tcb.get_unordered_packets_total_len(), 400);
        assert!(tcb.add_unordered_packet(SeqNum(1300), vec![0xCC; 300])); // extends to 1600
        assert_eq!(tcb.get_unordered_packets_total_len(), 500);
        assert!(tcb.add_unordered_packet(SeqNum(1050), vec![0xDD; 650])); // spans [1050, 1700)
        assert_eq!(tcb.get_unordered_packets_total_len(), 650);
        assert_eq!(tcb.get_recv_window_size(), 1000);

        // Gap filler [1000, 1050) fits and delivers contiguous data with preserved [1100, 1500).
        assert!(tcb.add_unordered_packet(SeqNum(1000), vec![0xEE; 50]));
        let data = tcb.consume_unordered_packets(usize::MAX).unwrap();
        assert_eq!(data.len(), 700);
        assert_eq!(&data[0..50], &[0xEE; 50]);
        assert_eq!(&data[50..100], &[0xDD; 50]);
        assert_eq!(&data[100..500], &long_seg[..]);
        assert_eq!(&data[500..600], &[0xCC; 100]);
        assert_eq!(&data[600..700], &[0xDD; 100]);
        assert_eq!(tcb.ack, SeqNum(1700));
        assert!(tcb.unordered_packets.is_empty());
    }

    /// A segment that covers many buffered fragments stores exactly the bytes that were missing.
    #[test]
    fn a_segment_fills_the_gaps_between_many_fragments() {
        let mut tcb = window_tcb(u16::MAX, None, 10_000);
        let data: Vec<u8> = (0..9000).map(|i| (i % 251) as u8).collect();
        for index in (1..9000).step_by(3) {
            assert!(tcb.add_unordered_packet(SeqNum(1000 + index as u32), vec![data[index]]));
        }
        assert!(tcb.add_unordered_packet(SeqNum(1000), data.clone()));
        assert_eq!(tcb.get_unordered_packets_total_len(), data.len());
        assert!(tcb.unordered_packets.values().all(|bytes| bytes.capacity() <= 2));
        assert_eq!(tcb.consume_unordered_packets(usize::MAX).unwrap(), data);

        // Only the last byte of the window is kept, not the memory of the whole segment.
        let mut tcb = window_tcb(u16::MAX, None, 10_000);
        assert!(!tcb.add_unordered_packet(SeqNum(1000 + 9999), vec![1; 1400]));
        assert!(tcb.unordered_packets[&SeqNum(1000 + 9999)].capacity() < 100);
    }

    #[test]
    fn test_update_send_window_if_newer_enforces_wl1_wl2() {
        let mut tcb = default_tcb(SeqNum(1000));
        let hdr = |seq: u32, ack: u32, win: u16| {
            let mut h = TcpHeader::new(12345, 80, seq, win);
            h.ack = true;
            h.acknowledgment_number = ack;
            h
        };

        tcb.update_send_window_if_newer(&hdr(1001, 101, 4096));
        assert_eq!(tcb.get_send_window(), 4096);

        // Older SEG.SEQ with same SEG.ACK must not overwrite send_window.
        tcb.update_send_window_if_newer(&hdr(1000, 101, 0));
        assert_eq!(tcb.get_send_window(), 4096);

        // Same SEG.SEQ with older SEG.ACK must not overwrite send_window.
        tcb.update_send_window_if_newer(&hdr(1001, 100, 512));
        assert_eq!(tcb.get_send_window(), 4096);

        // Same SEG.SEQ and equal SEG.ACK updates send_window.
        tcb.update_send_window_if_newer(&hdr(1001, 101, 2048));
        assert_eq!(tcb.get_send_window(), 2048);

        // Newer SEG.SEQ updates even with same SEG.ACK.
        tcb.update_send_window_if_newer(&hdr(1005, 101, 8192));
        assert_eq!(tcb.get_send_window(), 8192);
    }

    #[tokio::test(start_paused = true)]
    async fn test_persist_probe_and_zero_window_inflight_packet_accounting() {
        let mut tcb = window_tcb(0, None, READ_BUFFER_SIZE);
        tcb.change_state(TcpState::Established);

        assert!(tcb.arm_persist_probe());
        assert!(!tcb.arm_persist_probe(), "re-arming must be idempotent");
        assert!(tcb.get_retransmission_deadline().is_some());

        // Answered probes never exhaust R2.
        for _ in 0..(MAX_RETRANSMIT_COUNT * 2) {
            let wait = tcb.get_retransmission_deadline().unwrap() - tokio::time::Instant::now();
            tokio::time::advance(wait).await;
            let (seq, exhausted) = tcb.collect_timed_out_persist_probe();
            assert_eq!(seq, Some(tcb.get_seq() - 1));
            assert!(!exhausted);
            tcb.reset_unanswered_probes();
        }

        // Unanswered probes exhaust after MAX_RETRANSMIT_COUNT rounds.
        for i in 0..MAX_RETRANSMIT_COUNT {
            let wait = tcb.get_retransmission_deadline().unwrap() - tokio::time::Instant::now();
            tokio::time::advance(wait).await;
            let (seq, exhausted) = tcb.collect_timed_out_persist_probe();
            if i + 1 < MAX_RETRANSMIT_COUNT {
                assert_eq!(seq, Some(tcb.get_seq() - 1));
                assert!(!exhausted);
            } else {
                assert_eq!(seq, None);
                assert!(exhausted);
            }
        }
    }
}
