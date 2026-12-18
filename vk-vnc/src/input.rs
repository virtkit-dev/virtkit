//! Combine the input of all clients: the guest has one keyboard and one pointer.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::server::lock;

/// Deliver keyboard and pointer events to the guest.
pub trait Input: Send + Sync {
    /// Press or release the key identified by the HID usage code.
    fn key(&self, usage: u8, down: bool);
    /// Move the pointer to (`x`, `y`). Each axis ranges from 0 to 0x7fff. Button bits 0, 1
    /// and 2 represent left, right and middle. Positive `wheel` values scroll up.
    fn pointer(&self, x: u16, y: u16, buttons: u8, wheel: i8);
}

/// RFB button masks that report a wheel notch.
const WHEEL_UP: u8 = 8;
const WHEEL_DOWN: u8 = 16;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Item {
    /// A key, by HID usage.
    Key(u8),
    /// A button, by its bit in [`Input::pointer`].
    Button(u8),
}

/// The keys and buttons that one client holds down.
#[derive(Default)]
pub struct Held {
    /// In the order pressed.
    items: Vec<Item>,
    /// The RFB button mask of the client's last pointer event.
    mask: u8,
}

/// Combine input from all clients. Keep each key or button pressed until the last
/// client releases it.
pub struct Inputs {
    input: Arc<dyn Input>,
    combined: Mutex<Combined>,
}

#[derive(Default)]
struct Combined {
    /// How many clients hold each key and button.
    holders: HashMap<Item, usize>,
    buttons: u8,
    /// The last pointer position sent to the guest.
    pointer: (u16, u16),
}

impl Combined {
    /// Record a client's press or release of `item`. Return true on the first press
    /// or the last release across all clients.
    fn set(&mut self, held: &mut Held, item: Item, down: bool) -> bool {
        if held.items.contains(&item) == down {
            return false;
        }
        let holders = self.holders.entry(item).or_insert(0);
        let changed = if down {
            held.items.push(item);
            *holders = holders.saturating_add(1);
            *holders == 1
        } else {
            held.items.retain(|other| *other != item);
            *holders = holders.saturating_sub(1);
            *holders == 0
        };
        if *holders == 0 {
            self.holders.remove(&item);
        }
        if changed && let Item::Button(bit) = item {
            self.buttons ^= bit;
        }
        changed
    }
}

impl Inputs {
    pub fn new(input: Arc<dyn Input>) -> Inputs {
        Inputs {
            input,
            combined: Mutex::default(),
        }
    }

    pub fn key(&self, held: &mut Held, usage: u8, down: bool) {
        // Hold the lock while forwarding events so the guest sees changes in order.
        let mut combined = lock(&self.combined);
        if combined.set(held, Item::Key(usage), down) {
            self.input.key(usage, down);
        }
    }

    /// Convert a client's pointer event to a guest tablet event. `position` is in pixels of
    /// the guest's `screen`. Clamp a position outside the screen to the nearest edge. RFB
    /// button masks 1, 2 and 4 select left, middle and right. Masks 8 and 16 scroll up and
    /// down.
    pub fn pointer(&self, held: &mut Held, mask: u8, position: (u32, u32), screen: (u32, u32)) {
        let position = (scale(position.0, screen.0), scale(position.1, screen.1));
        let pressed = mask & !held.mask;
        held.mask = mask;
        let wheel = match (pressed & WHEEL_UP != 0, pressed & WHEEL_DOWN != 0) {
            (true, false) => 1,
            (false, true) => -1,
            _ => 0,
        };
        let mut combined = lock(&self.combined);
        for (rfb, bit) in [(1, 1), (2, 4), (4, 2)] {
            combined.set(held, Item::Button(bit), mask & rfb != 0);
        }
        combined.pointer = position;
        self.input
            .pointer(position.0, position.1, combined.buttons, wheel);
    }

    /// Release the keys and buttons of a client that disconnects. Otherwise a key could keep
    /// repeating or a held Ctrl could affect what the next client types.
    pub fn release(&self, held: &mut Held) {
        let mut combined = lock(&self.combined);
        let mut buttons_changed = false;
        for item in held.items.clone() {
            let changed = combined.set(held, item, false);
            match item {
                Item::Key(usage) if changed => self.input.key(usage, false),
                Item::Key(_) => {}
                Item::Button(_) => buttons_changed |= changed,
            }
        }
        if buttons_changed {
            let (x, y) = combined.pointer;
            self.input.pointer(x, y, combined.buttons, 0);
        }
    }
}

/// Convert pixel `v` of an axis with `size` pixels to the range 0 to 0x7fff.
fn scale(v: u32, size: u32) -> u16 {
    let last = u64::from(size.saturating_sub(1).max(1));
    let v = u64::from(v).min(last);
    v.saturating_mul(0x7fff).checked_div(last).unwrap_or(0) as u16
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;

    /// Records the events that the guest receives.
    #[derive(Default)]
    pub(crate) struct FakeInput(pub(crate) Mutex<Vec<String>>);

    impl FakeInput {
        pub(crate) fn take(&self) -> Vec<String> {
            std::mem::take(&mut lock(&self.0))
        }
    }

    impl Input for FakeInput {
        fn key(&self, usage: u8, down: bool) {
            lock(&self.0).push(format!("key {usage:#04x} {down}"));
        }

        fn pointer(&self, x: u16, y: u16, buttons: u8, wheel: i8) {
            lock(&self.0).push(format!("pointer {x} {y} {buttons} {wheel}"));
        }
    }

    const SCREEN: (u32, u32) = (0x8000, 0x8000);

    #[test]
    fn a_key_stays_down_until_the_last_client_releases_it() {
        let guest = Arc::new(FakeInput::default());
        let inputs = Inputs::new(guest.clone());
        let (mut a, mut b) = (Held::default(), Held::default());
        inputs.key(&mut a, 0xe0, true);
        inputs.key(&mut a, 0xe0, true);
        inputs.key(&mut b, 0xe0, true);
        assert_eq!(guest.take(), ["key 0xe0 true"]);
        inputs.release(&mut a);
        // A client cannot release a key that only another client holds.
        inputs.key(&mut a, 0xe0, false);
        assert!(guest.take().is_empty());
        inputs.key(&mut b, 0xe0, false);
        assert_eq!(guest.take(), ["key 0xe0 false"]);
        inputs.release(&mut b);
        assert!(guest.take().is_empty());
    }

    #[test]
    fn a_button_stays_down_while_another_client_moves_or_disconnects() {
        let guest = Arc::new(FakeInput::default());
        let inputs = Inputs::new(guest.clone());
        let (mut a, mut b) = (Held::default(), Held::default());
        inputs.pointer(&mut a, 1, (10, 20), SCREEN);
        inputs.pointer(&mut b, 0, (30, 40), SCREEN);
        inputs.pointer(&mut b, 1 | 2, (30, 40), SCREEN);
        inputs.release(&mut a);
        inputs.release(&mut b);
        assert_eq!(
            guest.take(),
            [
                "pointer 10 20 1 0",
                "pointer 30 40 1 0",
                "pointer 30 40 5 0",
                "pointer 30 40 0 0",
            ]
        );
    }

    #[test]
    fn positions_scale_to_the_screen_and_stop_at_its_edges() {
        for (v, size, scaled) in [
            (0, 641, 0),
            (320, 641, 0x3fff),
            (640, 641, 0x7fff),
            (1000, 641, 0x7fff),
            (0, 1, 0),
        ] {
            assert_eq!(scale(v, size), scaled, "{v} of {size}");
        }
    }
}
