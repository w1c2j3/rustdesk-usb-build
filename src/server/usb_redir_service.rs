use super::connection::Sender;
use base::message_proto::UsbRedirChannel;
use std::sync::Arc;
use usb_redir::{default_vhci_backend, vhci_available, UsbRedirVhciSession};

/// Controlled-side USB-over-IP service owned by a single `Connection`.
///
/// Receives `UsbRedirChannel` frames from the controller, enforces explicit local
/// `allow-usb-redir` opt-in, attaches virtual USB devices into the local VHCI bus,
/// and guarantees clean unplug of all virtual ports on `close_all()` or `Drop`.
pub struct UsbRedirService {
    session: UsbRedirVhciSession,
}

impl UsbRedirService {
    pub fn new(tx: Sender) -> Self {
        Self {
            session: UsbRedirVhciSession::new(default_vhci_backend(), Arc::new(tx)),
        }
    }

    pub fn is_supported() -> bool {
        vhci_available()
    }

    pub fn handle(&mut self, frame: UsbRedirChannel, usb_permitted: impl FnOnce() -> bool) {
        self.session.handle_frame(frame, usb_permitted);
    }

    pub fn close_all(&mut self) {
        self.session.close_all();
    }
}
