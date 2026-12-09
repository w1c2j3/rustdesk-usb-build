use base::message_proto::{Message, UsbRedirChannel};
use hbb_common::{
    anyhow::{anyhow, Result},
    tokio::sync::mpsc,
    ResultType,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use usb_redir::{
    default_stub_backend, stub_available, UsbChannelSnapshot, UsbDeviceDescriptor,
    UsbMessageSender, UsbRedirStubSession, UsbSessionEvent,
};

struct ClientDataSender(mpsc::UnboundedSender<crate::client::Data>);

impl UsbMessageSender for ClientDataSender {
    fn send_message(&self, msg: Message) -> Result<()> {
        self.0
            .send(crate::client::Data::Message(msg))
            .map_err(|_| anyhow!("client io_loop sender closed"))
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

/// Controller-side USB-over-IP client owned by `Remote<T>` in `io_loop`.
///
/// Enumerates and claims local USB devices on the controller host, tunnels USB/IP URBs
/// over `UsbRedirChannel`, updates shared channel snapshots for UI queries, emits lifecycle
/// events, and releases all local USB handles on detach or disconnect.
pub struct UsbRedirClient {
    session: UsbRedirStubSession,
}

impl UsbRedirClient {
    pub fn new(
        sender: mpsc::UnboundedSender<crate::client::Data>,
        snapshots: Arc<Mutex<HashMap<i32, UsbChannelSnapshot>>>,
        events: Option<mpsc::UnboundedSender<UsbSessionEvent>>,
    ) -> Self {
        Self {
            session: UsbRedirStubSession::with_shared_state(
                default_stub_backend(),
                Arc::new(ClientDataSender(sender)),
                snapshots,
                events,
            ),
        }
    }

    pub fn is_supported() -> bool {
        stub_available()
    }

    pub fn list_local_devices(&self) -> ResultType<Vec<UsbDeviceDescriptor>> {
        self.session.list_devices()
    }

    pub async fn attach_device(&mut self, bus_id: &str, force_unsafe: bool) -> ResultType<i32> {
        self.session.attach_device(bus_id, force_unsafe).await
    }

    pub fn detach_device(&mut self, channel_id: i32, reason: &str) {
        self.session.detach_device(channel_id, reason);
    }

    pub fn handle_frame(&mut self, frame: UsbRedirChannel) {
        self.session.handle_frame(frame);
    }

    pub fn close_all(&mut self) {
        self.session.close_all();
    }
}
