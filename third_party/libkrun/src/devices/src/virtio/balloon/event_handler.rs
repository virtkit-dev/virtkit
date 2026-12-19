#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use utils::windows::AsRawFd;

use polly::event_manager::{EventManager, Subscriber};
use utils::epoll::{EpollEvent, EventSet};

use super::device::{Balloon, DFQ_INDEX, FRQ_INDEX, IFQ_INDEX, PHQ_INDEX, STQ_INDEX};
use crate::virtio::device::VirtioDevice;

/// The queues' names, by index, for the log.
const QUEUE_NAMES: [&str; 5] = [
    "inflate",
    "deflate",
    "stats",
    "page-hinting",
    "free-page reporting",
];

const _: () = {
    assert!(QUEUE_NAMES.len() == super::defs::NUM_QUEUES);
    assert!(matches!(QUEUE_NAMES[IFQ_INDEX].as_bytes(), b"inflate"));
    assert!(matches!(QUEUE_NAMES[DFQ_INDEX].as_bytes(), b"deflate"));
    assert!(matches!(QUEUE_NAMES[STQ_INDEX].as_bytes(), b"stats"));
    assert!(matches!(QUEUE_NAMES[PHQ_INDEX].as_bytes(), b"page-hinting"));
    assert!(matches!(
        QUEUE_NAMES[FRQ_INDEX].as_bytes(),
        b"free-page reporting"
    ));
};

impl Balloon {
    /// A notification on queue `index`. One arriving between a reset and the next activation
    /// is dropped: the driver sets its queues up again.
    fn handle_queue_event(&mut self, index: usize, event: &EpollEvent) {
        let name = QUEUE_NAMES[index];
        debug!("balloon: {name} queue event");

        let event_set = event.event_set();
        if event_set != EventSet::IN {
            warn!("balloon: {name} unexpected event {event_set:?}");
            return;
        }
        if let Err(e) = self.queue_evts[index].read() {
            error!("Failed to read balloon {name} queue event: {e:?}");
            return;
        }
        if !self.is_activated() {
            debug!("balloon: {name} queue event on a reset device");
            return;
        }

        let used = match index {
            IFQ_INDEX => self.process_ifq(),
            DFQ_INDEX => self.process_dfq(),
            STQ_INDEX => self.process_stq(),
            FRQ_INDEX => self.process_frq(),
            PHQ_INDEX => {
                error!("balloon: unsupported page-hinting queue event");
                false
            }
            _ => unreachable!(),
        };
        if used {
            self.device_state.signal_used_queue();
        }
    }

    fn handle_activate_event(&mut self, event_manager: &mut EventManager) {
        debug!("balloon: activate event");
        if let Err(e) = self.activate_evt.read() {
            error!("Failed to consume balloon activate event: {e:?}");
        }

        // The subscriber must exist as we previously registered activate_evt via
        // `interest_list()`.
        let self_subscriber = event_manager
            .subscriber(self.activate_evt.as_raw_fd())
            .unwrap();

        for (event, name) in self.queue_evts.iter().zip(QUEUE_NAMES) {
            event_manager
                .register(
                    event.as_raw_fd(),
                    EpollEvent::new(EventSet::IN, event.as_raw_fd() as u64),
                    self_subscriber.clone(),
                )
                .unwrap_or_else(|e| {
                    error!("Failed to register balloon {name} queue with event manager: {e:?}");
                });
        }

        event_manager
            .unregister(self.activate_evt.as_raw_fd())
            .unwrap_or_else(|e| {
                error!("Failed to unregister balloon activate evt: {e:?}");
            });
        // After a snapshot's restore, which runs before the event loop does.
        self.release_unsized();
    }
}

impl Subscriber for Balloon {
    fn process(&mut self, event: &EpollEvent, event_manager: &mut EventManager) {
        let source = event.fd();
        if source == self.activate_evt.as_raw_fd() {
            self.handle_activate_event(event_manager);
        } else if self.ticker.as_ref().is_some_and(|t| t.fd() == source) {
            self.sample();
        } else if let Some(index) = self.queue_evts.iter().position(|e| e.as_raw_fd() == source) {
            self.handle_queue_event(index, event);
        } else {
            warn!("Unexpected balloon event received: {source:?}");
        }
    }

    fn interest_list(&self) -> Vec<EpollEvent> {
        let mut events = vec![EpollEvent::new(
            EventSet::IN,
            self.activate_evt.as_raw_fd() as u64,
        )];
        if let Some(ticker) = &self.ticker {
            events.push(EpollEvent::new(EventSet::IN, ticker.fd() as u64));
        }
        events
    }
}
