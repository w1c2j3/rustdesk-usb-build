use base::message_proto::{
    usb_redir_channel, Message, UsbDeviceInfo, UsbRedirAttach, UsbRedirAttached, UsbRedirChannel,
    UsbRedirData, UsbRedirDetach, UsbRedirWindowUpdate,
};
use bytes::Bytes;
use std::sync::Mutex;
use tokio::sync::Notify;

/// Initial credit granted before `Attached` brings the peer's full receive window.
pub const INITIAL_WINDOW: u32 = 128 * 1024;
/// Minimum charge per `UsbRedirData` frame so tiny frames cannot exhaust queue entries.
pub const MIN_FRAME_CHARGE: u32 = 64;
/// Per-channel receive window (512 KiB) — large enough for 256 KiB Bulk URBs while strictly
/// bounding memory per redirected USB device.
pub const CHANNEL_WINDOW: u32 = 512 * 1024;
/// Maximum payload bytes per `UsbRedirData` protobuf frame so USB never HoL-blocks video/input.
pub const MAX_FRAME: usize = 64 * 1024;
/// Replenish window once half of `CHANNEL_WINDOW` has been drained.
pub const UPDATE_THRESHOLD: u32 = CHANNEL_WINDOW / 2;
/// Hard ceiling on sender credit regardless of peer advertisements.
pub const MAX_SEND_CREDIT: u32 = CHANNEL_WINDOW;
/// Maximum simultaneously redirected USB devices per RustDesk connection.
pub const MAX_USB_CHANNELS: usize = 8;
/// Maximum concurrent in-flight URBs per redirected USB device.
pub const MAX_INFLIGHT_URBS: usize = 32;

pub fn effective_window(advertised: u32) -> u32 {
    advertised.max(INITIAL_WINDOW).min(CHANNEL_WINDOW)
}

pub fn charge(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX).max(MIN_FRAME_CHARGE)
}

/// Receiver-side credit accounting.
pub struct RecvWindow {
    remaining: u32,
    drained_since_update: u32,
}

impl RecvWindow {
    pub fn new(granted: u32) -> Self {
        Self {
            remaining: effective_window(granted),
            drained_since_update: 0,
        }
    }

    /// Returns `false` if the peer exceeded its granted window (protocol violation).
    pub fn accept(&mut self, len: usize) -> bool {
        match self.remaining.checked_sub(charge(len)) {
            Some(left) => {
                self.remaining = left;
                true
            }
            None => false,
        }
    }

    pub fn grant(&mut self, n: u32) {
        self.remaining = self.remaining.saturating_add(n);
    }

    /// Records `n` bytes drained to the local USB backend/VHCI and returns the credit delta
    /// to advertise in a `WindowUpdate` once `UPDATE_THRESHOLD` is reached.
    pub fn drained(&mut self, n: usize) -> Option<u32> {
        self.drained_since_update = self.drained_since_update.saturating_add(charge(n));
        if self.drained_since_update < UPDATE_THRESHOLD {
            return None;
        }
        let add = self.drained_since_update;
        self.drained_since_update = 0;
        self.remaining = self.remaining.saturating_add(add);
        Some(add)
    }

    pub fn remaining(&self) -> u32 {
        self.remaining
    }
}

/// Sender-side credit gate. Never holds its mutex across an `.await`.
pub struct SendCredit {
    credit: Mutex<u32>,
    notify: Notify,
}

impl SendCredit {
    pub fn new(initial: u32) -> Self {
        Self {
            credit: Mutex::new(initial.min(MAX_SEND_CREDIT)),
            notify: Notify::new(),
        }
    }

    /// Reserves up to `max` bytes (at least `MIN_FRAME_CHARGE`) when credit is available.
    pub async fn take(&self, max: usize) -> usize {
        let clamped_max = max.max(MIN_FRAME_CHARGE as usize);
        loop {
            {
                let mut guard = self.credit.lock().unwrap_or_else(|e| e.into_inner());
                if *guard >= MIN_FRAME_CHARGE {
                    let n = (*guard as usize).min(clamped_max);
                    *guard -= n as u32;
                    return n;
                }
            }
            self.notify.notified().await;
        }
    }

    /// Refunds unused credit after reserving `reserved` and actually sending `actual` bytes.
    pub fn refund_unused(&self, reserved: usize, actual: usize) {
        let cost = charge(actual) as usize;
        if reserved > cost {
            self.add((reserved - cost) as u32);
        }
    }

    pub fn add(&self, n: u32) {
        {
            let mut guard = self.credit.lock().unwrap_or_else(|e| e.into_inner());
            *guard = guard.saturating_add(n).min(MAX_SEND_CREDIT);
        }
        self.notify.notify_one();
    }

    pub fn raise_initial(&self, total: u32) {
        let extra = effective_window(total).saturating_sub(INITIAL_WINDOW);
        if extra > 0 {
            self.add(extra);
        }
    }

    pub fn available(&self) -> u32 {
        *self.credit.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn wrap_channel(union: usb_redir_channel::Union) -> Message {
    let mut ch = UsbRedirChannel::new();
    ch.union = Some(union);
    let mut msg = Message::new();
    msg.set_usb_redir_channel(ch);
    msg
}

pub fn attach_msg(
    channel_id: i32,
    device: UsbDeviceInfo,
    window: u32,
    force_unsafe: bool,
) -> Message {
    wrap_channel(usb_redir_channel::Union::Attach(UsbRedirAttach {
        channel_id,
        device: Some(device).into(),
        window,
        force_unsafe,
        ..Default::default()
    }))
}

pub fn attached_msg(
    channel_id: i32,
    success: bool,
    message: &str,
    window: u32,
    rhport: u32,
) -> Message {
    wrap_channel(usb_redir_channel::Union::Attached(UsbRedirAttached {
        channel_id,
        success,
        message: message.to_owned(),
        window,
        rhport,
        ..Default::default()
    }))
}

pub fn data_msg(channel_id: i32, data: Bytes) -> Message {
    wrap_channel(usb_redir_channel::Union::Data(UsbRedirData {
        channel_id,
        data,
        ..Default::default()
    }))
}

pub fn detach_msg(channel_id: i32, reason: &str) -> Message {
    wrap_channel(usb_redir_channel::Union::Detach(UsbRedirDetach {
        channel_id,
        reason: reason.to_owned(),
        ..Default::default()
    }))
}

pub fn window_update_msg(channel_id: i32, add: u32) -> Message {
    wrap_channel(usb_redir_channel::Union::WindowUpdate(
        UsbRedirWindowUpdate {
            channel_id,
            add,
            ..Default::default()
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_window_enforces_limit_and_replenishes() {
        let mut w = RecvWindow::new(INITIAL_WINDOW);
        assert!(w.accept(64 * 1024));
        assert!(w.accept(64 * 1024));
        assert!(!w.accept(1));

        w.grant(CHANNEL_WINDOW - INITIAL_WINDOW);
        assert!(w.accept(64 * 1024));
        assert_eq!(w.drained(64 * 1024), None);
        assert_eq!(w.drained(64 * 1024), None);
        assert_eq!(w.drained(64 * 1024), None);
        assert_eq!(w.drained(64 * 1024), Some(256 * 1024));
    }

    #[tokio::test]
    async fn send_credit_blocks_when_empty_and_wakes_on_add() {
        let credit = std::sync::Arc::new(SendCredit::new(64 * 1024));
        assert_eq!(credit.take(MAX_FRAME).await, 64 * 1024);
        assert_eq!(credit.available(), 0);

        let waiter = credit.clone();
        let handle = tokio::spawn(async move { waiter.take(MAX_FRAME).await });
        tokio::task::yield_now().await;
        credit.add(32 * 1024);
        assert_eq!(handle.await.unwrap(), 32 * 1024);
    }
}
