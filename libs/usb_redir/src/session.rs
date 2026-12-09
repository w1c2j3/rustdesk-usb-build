use crate::{
    flow_control::{
        attach_msg, attached_msg, data_msg, detach_msg, effective_window, window_update_msg,
        RecvWindow, SendCredit, CHANNEL_WINDOW, INITIAL_WINDOW, MAX_FRAME, MAX_INFLIGHT_URBS,
        MAX_USB_CHANNELS,
    },
    protocol::{
        RetSubmit, RetUnlink, UsbIpDecoder, UsbIpHeaderBasic, UsbIpPacket, USBIP_RET_SUBMIT,
        USBIP_RET_UNLINK,
    },
    safety::DeviceSafetyPolicy,
    stub::{UsbDeviceHandle, UsbStubBackend},
    vhci::{VhciAttachment, VhciBackend},
    UsbDeviceDescriptor,
};
use anyhow::{anyhow, bail, Result};
use base::message_proto::{usb_redir_channel, Message, UsbRedirAttach, UsbRedirChannel};
use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::{mpsc, watch, Semaphore};

/// Snapshot of a single redirected USB channel for UI state queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbChannelSnapshot {
    pub channel_id: i32,
    pub bus_id: String,
    pub rhport: Option<u32>,
    pub attached: bool,
}

/// Lifecycle notifications emitted by `UsbRedirStubSession` to drive UI updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UsbSessionEvent {
    Attached {
        channel_id: i32,
        bus_id: String,
        success: bool,
        rhport: u32,
        message: String,
    },
    Detached {
        channel_id: i32,
        bus_id: String,
        reason: String,
    },
}

/// Sink abstraction allowing both RustDesk's server connection sender, client UI/IO sender,
/// and unit test channels to carry `UsbRedirChannel` messages without coupling.
pub trait UsbMessageSender: Send + Sync + 'static {
    fn send_message(&self, msg: Message) -> Result<()>;
    fn is_closed(&self) -> bool;
}

impl UsbMessageSender for mpsc::UnboundedSender<Message> {
    fn send_message(&self, msg: Message) -> Result<()> {
        self.send(msg)
            .map_err(|_| anyhow!("USB message sender closed"))
    }

    fn is_closed(&self) -> bool {
        mpsc::UnboundedSender::is_closed(self)
    }
}

impl UsbMessageSender for mpsc::UnboundedSender<(tokio::time::Instant, Arc<Message>)> {
    fn send_message(&self, msg: Message) -> Result<()> {
        self.send((tokio::time::Instant::now(), Arc::new(msg)))
            .map_err(|_| anyhow!("RustDesk connection sender closed"))
    }

    fn is_closed(&self) -> bool {
        mpsc::UnboundedSender::is_closed(self)
    }
}

/// Sends `payload` as `<= MAX_FRAME` `UsbRedirData` frames gated by `SendCredit` and `teardown`.
async fn send_chunked_data(
    channel_id: i32,
    mut payload: Bytes,
    credit: &SendCredit,
    sender: &dyn UsbMessageSender,
    teardown: &mut watch::Receiver<bool>,
) -> Result<()> {
    while !payload.is_empty() {
        let want = payload.len().min(MAX_FRAME);
        let reserved = tokio::select! {
            biased;
            _ = teardown.changed() => {
                if *teardown.borrow() {
                    bail!("USB channel {} torn down while awaiting send credit", channel_id);
                }
                continue;
            }
            n = credit.take(want) => n,
        };
        let chunk_len = reserved.min(payload.len());
        let chunk = payload.split_to(chunk_len);
        credit.refund_unused(reserved, chunk_len);
        sender.send_message(data_msg(channel_id, chunk))?;
    }
    Ok(())
}

// ============================================================================
// Controller Side: `UsbRedirStubSession`
// ============================================================================

enum StubInbound {
    Attached {
        success: bool,
        message: String,
        rhport: u32,
    },
    Data(Bytes),
    Detach(String),
    Violation,
}

struct StubChannelEntry {
    bus_id: String,
    inbound: mpsc::UnboundedSender<StubInbound>,
    credit: Arc<SendCredit>,
    window: Arc<Mutex<RecvWindow>>,
}

/// Controller-side USB-over-IP session manager.
///
/// Enumerates and claims local USB devices on the controller, sends `UsbRedirAttach` to the
/// controlled peer, executes incoming `CMD_SUBMIT`/`CMD_UNLINK` URBs against local devices,
/// and guarantees release/reattach of all local USB devices on detach or `Drop`.
pub struct UsbRedirStubSession {
    backend: Arc<dyn UsbStubBackend>,
    sender: Arc<dyn UsbMessageSender>,
    channels: HashMap<i32, StubChannelEntry>,
    snapshots: Arc<Mutex<HashMap<i32, UsbChannelSnapshot>>>,
    events: Option<mpsc::UnboundedSender<UsbSessionEvent>>,
    next_channel_id: i32,
    teardown: watch::Sender<bool>,
}

impl UsbRedirStubSession {
    pub fn new(backend: Arc<dyn UsbStubBackend>, sender: Arc<dyn UsbMessageSender>) -> Self {
        Self {
            backend,
            sender,
            channels: HashMap::new(),
            snapshots: Arc::new(Mutex::new(HashMap::new())),
            events: None,
            next_channel_id: 1,
            teardown: watch::channel(false).0,
        }
    }

    pub fn with_shared_state(
        backend: Arc<dyn UsbStubBackend>,
        sender: Arc<dyn UsbMessageSender>,
        snapshots: Arc<Mutex<HashMap<i32, UsbChannelSnapshot>>>,
        events: Option<mpsc::UnboundedSender<UsbSessionEvent>>,
    ) -> Self {
        Self {
            backend,
            sender,
            channels: HashMap::new(),
            snapshots,
            events,
            next_channel_id: 1,
            teardown: watch::channel(false).0,
        }
    }

    pub fn set_event_sender(&mut self, tx: mpsc::UnboundedSender<UsbSessionEvent>) {
        self.events = Some(tx);
    }

    pub fn snapshots_handle(&self) -> Arc<Mutex<HashMap<i32, UsbChannelSnapshot>>> {
        self.snapshots.clone()
    }

    pub fn channel_snapshots(&self) -> Vec<UsbChannelSnapshot> {
        let mut out: Vec<UsbChannelSnapshot> = self
            .snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        out.sort_by_key(|s| s.channel_id);
        out
    }

    fn emit_event(&self, evt: UsbSessionEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(evt);
        }
    }

    pub fn list_devices(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        self.backend.list_devices()
    }

    pub fn active_channels(&self) -> usize {
        self.channels
            .values()
            .filter(|e| !e.inbound.is_closed())
            .count()
    }

    /// Claims a local USB device by `bus_id` and initiates remote attachment on the controlled peer.
    /// Returns the allocated `channel_id`.
    pub async fn attach_device(&mut self, bus_id: &str, force_unsafe: bool) -> Result<i32> {
        self.channels.retain(|_, e| !e.inbound.is_closed());
        if self.channels.len() >= MAX_USB_CHANNELS {
            bail!(
                "Maximum concurrent redirected USB devices ({}) reached",
                MAX_USB_CHANNELS
            );
        }
        if self.channels.values().any(|e| e.bus_id == bus_id) {
            bail!("USB device {} is already attached in this session", bus_id);
        }

        let devices = self.backend.list_devices()?;
        let desc = devices
            .into_iter()
            .find(|d| d.bus_id == bus_id)
            .ok_or_else(|| anyhow!("Local USB device {} not found", bus_id))?;

        let safety = DeviceSafetyPolicy::evaluate(&desc, force_unsafe);
        if !safety.allowed {
            bail!("USB redirection blocked by safety policy: {}", safety.reason);
        }

        let handle = self.backend.open_device(bus_id).await?;
        let channel_id = self.next_channel_id;
        self.next_channel_id = self.next_channel_id.wrapping_add(1).max(1);

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let credit = Arc::new(SendCredit::new(INITIAL_WINDOW));
        let window = Arc::new(Mutex::new(RecvWindow::new(CHANNEL_WINDOW)));

        if let Err(e) = self.sender.send_message(attach_msg(
            channel_id,
            (&desc).into(),
            CHANNEL_WINDOW,
            force_unsafe,
        )) {
            handle.close().await;
            return Err(e);
        }

        self.channels.insert(
            channel_id,
            StubChannelEntry {
                bus_id: bus_id.to_owned(),
                inbound: inbound_tx,
                credit: credit.clone(),
                window: window.clone(),
            },
        );
        self.snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                channel_id,
                UsbChannelSnapshot {
                    channel_id,
                    bus_id: bus_id.to_owned(),
                    rhport: None,
                    attached: false,
                },
            );

        let sender = self.sender.clone();
        let snapshots = self.snapshots.clone();
        let events = self.events.clone();
        let teardown = self.teardown.subscribe();
        tokio::spawn(run_stub_channel(
            channel_id,
            bus_id.to_owned(),
            handle,
            credit,
            window,
            inbound_rx,
            sender,
            snapshots,
            events,
            teardown,
        ));
        Ok(channel_id)
    }

    pub fn detach_device(&mut self, channel_id: i32, reason: &str) {
        if let Some(entry) = self.channels.remove(&channel_id) {
            self.snapshots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&channel_id);
            let _ = entry.inbound.send(StubInbound::Detach(reason.to_owned()));
            let _ = self.sender.send_message(detach_msg(channel_id, reason));
        }
    }

    pub fn handle_frame(&mut self, frame: UsbRedirChannel) {
        match frame.union {
            Some(usb_redir_channel::Union::Attached(a)) => {
                if let Some(entry) = self.channels.get(&a.channel_id) {
                    let bus_id = entry.bus_id.clone();
                    if a.success {
                        entry.credit.raise_initial(a.window);
                        if let Some(snap) = self
                            .snapshots
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get_mut(&a.channel_id)
                        {
                            snap.attached = true;
                            snap.rhport = Some(a.rhport);
                        }
                    } else {
                        self.snapshots
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&a.channel_id);
                    }
                    self.emit_event(UsbSessionEvent::Attached {
                        channel_id: a.channel_id,
                        bus_id,
                        success: a.success,
                        rhport: a.rhport,
                        message: a.message.clone(),
                    });
                    let _ = entry.inbound.send(StubInbound::Attached {
                        success: a.success,
                        message: a.message,
                        rhport: a.rhport,
                    });
                    if !a.success {
                        self.channels.remove(&a.channel_id);
                    }
                }
            }
            Some(usb_redir_channel::Union::Data(d)) => {
                let len = d.data.len();
                let Some(entry) = self.channels.get(&d.channel_id) else {
                    return;
                };
                let accepted = entry
                    .window
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .accept(len);
                if accepted && entry.inbound.send(StubInbound::Data(d.data)).is_ok() {
                    return;
                }
                if let Some(entry) = self.channels.remove(&d.channel_id) {
                    if !accepted {
                        log::warn!(
                            "USB stub channel {} peer exceeded receive window",
                            d.channel_id
                        );
                        let _ = entry.inbound.send(StubInbound::Violation);
                    }
                }
            }
            Some(usb_redir_channel::Union::WindowUpdate(u)) => {
                if let Some(entry) = self.channels.get(&u.channel_id) {
                    entry.credit.add(u.add);
                }
            }
            Some(usb_redir_channel::Union::Detach(d)) => {
                if let Some(entry) = self.channels.remove(&d.channel_id) {
                    let _ = entry.inbound.send(StubInbound::Detach(d.reason));
                }
            }
            Some(usb_redir_channel::Union::Attach(_)) | None | Some(_) => {}
        }
    }

    pub fn close_all(&mut self) {
        self.channels.clear();
        let removed: Vec<UsbChannelSnapshot> = self
            .snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, v)| v)
            .collect();
        for snap in removed {
            self.emit_event(UsbSessionEvent::Detached {
                channel_id: snap.channel_id,
                bus_id: snap.bus_id,
                reason: "session closed".to_owned(),
            });
        }
        let prev = std::mem::replace(&mut self.teardown, watch::channel(false).0);
        prev.send_replace(true);
    }
}

impl Drop for UsbRedirStubSession {
    fn drop(&mut self) {
        self.close_all();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_stub_channel(
    channel_id: i32,
    bus_id: String,
    device: Arc<dyn UsbDeviceHandle>,
    credit: Arc<SendCredit>,
    window: Arc<Mutex<RecvWindow>>,
    mut inbound: mpsc::UnboundedReceiver<StubInbound>,
    sender: Arc<dyn UsbMessageSender>,
    snapshots: Arc<Mutex<HashMap<i32, UsbChannelSnapshot>>>,
    events: Option<mpsc::UnboundedSender<UsbSessionEvent>>,
    mut teardown: watch::Receiver<bool>,
) {
    let mut decoder = UsbIpDecoder::new();
    let mut rx_buf = BytesMut::with_capacity(64 * 1024);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Bytes>();
    let inflight_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_URBS));

    let writer_sender = sender.clone();
    let writer_credit = credit.clone();
    let mut writer_teardown = teardown.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                biased;
                _ = writer_teardown.changed() => {
                    if *writer_teardown.borrow() {
                        break;
                    }
                    continue;
                }
                pkt = out_rx.recv() => pkt,
            };
            let Some(encoded) = next else {
                break;
            };
            if let Err(e) = send_chunked_data(
                channel_id,
                encoded,
                &writer_credit,
                writer_sender.as_ref(),
                &mut writer_teardown,
            )
            .await
            {
                log::debug!("USB stub channel {} writer stopped: {}", channel_id, e);
                break;
            }
        }
    });

    let mut attached = false;
    let mut detach_reason = String::new();
    let mut rejected_attach = false;
    loop {
        let evt = tokio::select! {
            biased;
            _ = teardown.changed() => {
                if *teardown.borrow() {
                    detach_reason = "session closed".to_owned();
                    break;
                }
                continue;
            }
            item = inbound.recv() => item,
        };

        let Some(evt) = evt else {
            detach_reason = "channel closed".to_owned();
            break;
        };

        match evt {
            StubInbound::Attached {
                success,
                message,
                rhport,
            } => {
                if !success {
                    log::warn!(
                        "Remote rejected USB attach for {} (channel {}): {}",
                        bus_id,
                        channel_id,
                        message
                    );
                    rejected_attach = true;
                    break;
                }
                attached = true;
                log::info!(
                    "USB device {} attached on remote port {} (channel {})",
                    bus_id,
                    rhport,
                    channel_id
                );
            }
            StubInbound::Data(chunk) => {
                if !attached {
                    log::warn!(
                        "USB stub channel {} received data before remote Attached",
                        channel_id
                    );
                    let _ = sender.send_message(detach_msg(channel_id, "Data before Attached"));
                    break;
                }
                let drained_len = chunk.len();
                rx_buf.extend_from_slice(&chunk);

                let mut protocol_err = false;
                loop {
                    match decoder.decode(&mut rx_buf) {
                        Ok(Some(UsbIpPacket::CmdSubmit(cmd))) => {
                            let Ok(permit) = inflight_sem.clone().acquire_owned().await else {
                                break;
                            };
                            let dev = device.clone();
                            let out = out_tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let seqnum = cmd.header.seqnum;
                                let devid = cmd.header.devid;
                                let direction = cmd.header.direction;
                                let ep = cmd.header.ep;
                                let ret = match dev.submit_urb(cmd).await {
                                    Ok(r) => r,
                                    Err(e) => {
                                        log::trace!(
                                            "USB submit_urb seq={} failed: {}",
                                            seqnum,
                                            e
                                        );
                                        RetSubmit {
                                            header: UsbIpHeaderBasic {
                                                command: USBIP_RET_SUBMIT,
                                                seqnum,
                                                devid,
                                                direction,
                                                ep,
                                            },
                                            status: -19, // -ENODEV
                                            actual_length: 0,
                                            start_frame: 0,
                                            number_of_packets: 0,
                                            error_count: 0,
                                            transfer_buffer: Bytes::new(),
                                            iso_descriptors: Vec::new(),
                                        }
                                    }
                                };
                                if let Ok(bytes) = UsbIpPacket::RetSubmit(ret).encode_to_bytes() {
                                    let _ = out.send(bytes);
                                }
                            });
                        }
                        Ok(Some(UsbIpPacket::CmdUnlink(unlink))) => {
                            let dev = device.clone();
                            let out = out_tx.clone();
                            tokio::spawn(async move {
                                let status = dev.unlink_urb(unlink.unlink_seqnum).await;
                                let ret = UsbIpPacket::RetUnlink(RetUnlink {
                                    header: UsbIpHeaderBasic {
                                        command: USBIP_RET_UNLINK,
                                        seqnum: unlink.header.seqnum,
                                        devid: unlink.header.devid,
                                        direction: unlink.header.direction,
                                        ep: unlink.header.ep,
                                    },
                                    status,
                                });
                                if let Ok(bytes) = ret.encode_to_bytes() {
                                    let _ = out.send(bytes);
                                }
                            });
                        }
                        Ok(Some(_)) => {
                            log::trace!("Ignoring unexpected RET packet on controller stub");
                        }
                        Ok(None) => break,
                        Err(e) => {
                            log::warn!("USB/IP decode error on stub channel {}: {}", channel_id, e);
                            let _ = sender.send_message(detach_msg(
                                channel_id,
                                &format!("USB/IP decode error: {}", e),
                            ));
                            protocol_err = true;
                            break;
                        }
                    }
                }
                if protocol_err {
                    break;
                }

                let update = window
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .drained(drained_len);
                if let Some(add) = update {
                    let _ = sender.send_message(window_update_msg(channel_id, add));
                }
            }
            StubInbound::Detach(reason) => {
                log::info!(
                    "USB device {} detached (channel {}): {}",
                    bus_id,
                    channel_id,
                    reason
                );
                detach_reason = reason;
                break;
            }
            StubInbound::Violation => {
                detach_reason = "Receive window overrun".to_owned();
                let _ = sender.send_message(detach_msg(channel_id, &detach_reason));
                break;
            }
        }
    }

    drop(out_tx);
    writer_task.abort();
    device.close().await;
    snapshots
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&channel_id);
    if !rejected_attach && detach_reason != "session closed" {
        if let Some(tx) = events {
            let _ = tx.send(UsbSessionEvent::Detached {
                channel_id,
                bus_id,
                reason: detach_reason,
            });
        }
    }
}

// ============================================================================
// Controlled Side: `UsbRedirVhciSession`
// ============================================================================

enum VhciInbound {
    Data(Bytes),
    Detach(String),
    Violation,
}

struct VhciChannelEntry {
    inbound: mpsc::UnboundedSender<VhciInbound>,
    credit: Arc<SendCredit>,
    window: Arc<Mutex<RecvWindow>>,
}

/// Controlled-side USB-over-IP session manager.
///
/// Mirrors RustDesk's `PortForwardMux`: receives `UsbRedirChannel` frames from the remote
/// controller, validates explicit local permission and safety policy, plugs a virtual USB
/// device into the local VHCI bus, pumps URBs with credit backpressure, and guarantees
/// clean VHCI unplug on detach or session `Drop`.
pub struct UsbRedirVhciSession {
    backend: Arc<dyn VhciBackend>,
    sender: Arc<dyn UsbMessageSender>,
    channels: HashMap<i32, VhciChannelEntry>,
    teardown: watch::Sender<bool>,
}

impl UsbRedirVhciSession {
    pub fn new(backend: Arc<dyn VhciBackend>, sender: Arc<dyn UsbMessageSender>) -> Self {
        Self {
            backend,
            sender,
            channels: HashMap::new(),
            teardown: watch::channel(false).0,
        }
    }

    pub fn active_channels(&self) -> usize {
        self.channels
            .values()
            .filter(|e| !e.inbound.is_closed())
            .count()
    }

    pub fn handle_frame(&mut self, frame: UsbRedirChannel, usb_permitted: impl FnOnce() -> bool) {
        match frame.union {
            Some(usb_redir_channel::Union::Attach(attach)) => {
                let permitted = usb_permitted();
                self.on_attach(attach, permitted);
            }
            Some(usb_redir_channel::Union::Data(d)) => {
                let len = d.data.len();
                let Some(entry) = self.channels.get(&d.channel_id) else {
                    return;
                };
                let accepted = entry
                    .window
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .accept(len);
                if accepted && entry.inbound.send(VhciInbound::Data(d.data)).is_ok() {
                    return;
                }
                if let Some(entry) = self.channels.remove(&d.channel_id) {
                    if !accepted {
                        log::warn!(
                            "USB VHCI channel {} controller exceeded receive window",
                            d.channel_id
                        );
                        let _ = entry.inbound.send(VhciInbound::Violation);
                    }
                }
            }
            Some(usb_redir_channel::Union::WindowUpdate(u)) => {
                if let Some(entry) = self.channels.get(&u.channel_id) {
                    entry.credit.add(u.add);
                }
            }
            Some(usb_redir_channel::Union::Detach(d)) => {
                if let Some(entry) = self.channels.remove(&d.channel_id) {
                    let _ = entry.inbound.send(VhciInbound::Detach(d.reason));
                }
            }
            Some(usb_redir_channel::Union::Attached(_)) | None | Some(_) => {}
        }
    }

    fn on_attach(&mut self, attach: UsbRedirAttach, permitted: bool) {
        let id = attach.channel_id;
        self.channels.retain(|_, e| !e.inbound.is_closed());

        if !permitted {
            let _ = self.sender.send_message(attached_msg(
                id,
                false,
                "USB redirection is disabled on this host (enable allow-usb-redir)",
                0,
                0,
            ));
            return;
        }
        if !self.backend.is_available() {
            let _ = self.sender.send_message(attached_msg(
                id,
                false,
                &format!(
                    "VHCI driver ({}) is not installed or accessible on this host",
                    self.backend.backend_name()
                ),
                0,
                0,
            ));
            return;
        }
        if self.channels.len() >= MAX_USB_CHANNELS {
            let _ = self.sender.send_message(attached_msg(
                id,
                false,
                "Too many redirected USB devices on this connection",
                0,
                0,
            ));
            return;
        }
        if self.channels.contains_key(&id) {
            return;
        }
        let Some(dev_proto) = attach.device.as_ref() else {
            let _ = self
                .sender
                .send_message(attached_msg(id, false, "Missing UsbDeviceInfo", 0, 0));
            return;
        };
        let desc = UsbDeviceDescriptor::from(dev_proto);

        // Defense-in-depth safety check on the controlled host as well.
        let safety = DeviceSafetyPolicy::evaluate(&desc, attach.force_unsafe);
        if !safety.allowed {
            let _ = self
                .sender
                .send_message(attached_msg(id, false, &safety.reason, 0, 0));
            return;
        }

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let credit = Arc::new(SendCredit::new(effective_window(attach.window)));
        let window = Arc::new(Mutex::new(RecvWindow::new(INITIAL_WINDOW)));
        self.channels.insert(
            id,
            VhciChannelEntry {
                inbound: inbound_tx,
                credit: credit.clone(),
                window: window.clone(),
            },
        );

        let backend = self.backend.clone();
        let sender = self.sender.clone();
        let teardown = self.teardown.subscribe();
        tokio::spawn(run_vhci_channel(
            id,
            desc,
            backend,
            credit,
            window,
            inbound_rx,
            sender,
            teardown,
        ));
    }

    pub fn close_all(&mut self) {
        self.channels.clear();
        let prev = std::mem::replace(&mut self.teardown, watch::channel(false).0);
        prev.send_replace(true);
    }
}

impl Drop for UsbRedirVhciSession {
    fn drop(&mut self) {
        self.close_all();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_vhci_channel(
    channel_id: i32,
    desc: UsbDeviceDescriptor,
    backend: Arc<dyn VhciBackend>,
    credit: Arc<SendCredit>,
    window: Arc<Mutex<RecvWindow>>,
    mut inbound: mpsc::UnboundedReceiver<VhciInbound>,
    sender: Arc<dyn UsbMessageSender>,
    mut teardown: watch::Receiver<bool>,
) {
    let attachment: Arc<dyn VhciAttachment> = match backend.attach(&desc).await {
        Ok(a) => a,
        Err(e) => {
            log::warn!("VHCI attach failed for {}: {}", desc.display_name(), e);
            let _ = sender.send_message(attached_msg(channel_id, false, &e.to_string(), 0, 0));
            return;
        }
    };
    let rhport = attachment.rhport();
    // Grant full channel receive window before advertising it in `Attached`.
    window
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .grant(CHANNEL_WINDOW - INITIAL_WINDOW);
    if sender
        .send_message(attached_msg(channel_id, true, "", CHANNEL_WINDOW, rhport))
        .is_err()
    {
        attachment.detach().await;
        return;
    }

    let decoder = Arc::new(Mutex::new(UsbIpDecoder::new()));
    let mut rx_buf = BytesMut::with_capacity(64 * 1024);

    // Host -> Remote pump: reads CMD_SUBMIT / CMD_UNLINK from VHCI and sends chunked data frames.
    let pump_att = attachment.clone();
    let pump_dec = decoder.clone();
    let pump_credit = credit.clone();
    let pump_sender = sender.clone();
    let mut pump_teardown = teardown.clone();
    let host_to_remote = tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                biased;
                _ = pump_teardown.changed() => {
                    if *pump_teardown.borrow() {
                        break;
                    }
                    continue;
                }
                res = pump_att.recv_from_host() => res,
            };
            let pkt = match next {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(e) => {
                    log::debug!("VHCI recv_from_host channel {} ended: {}", channel_id, e);
                    break;
                }
            };
            if let UsbIpPacket::CmdSubmit(ref cmd) = pkt {
                pump_dec
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_inflight_direction(cmd.header.seqnum, cmd.header.direction);
            }
            let encoded = match pkt.encode_to_bytes() {
                Ok(b) => b,
                Err(e) => {
                    log::warn!("USB/IP encode error on VHCI channel {}: {}", channel_id, e);
                    break;
                }
            };
            if let Err(e) = send_chunked_data(
                channel_id,
                encoded,
                &pump_credit,
                pump_sender.as_ref(),
                &mut pump_teardown,
            )
            .await
            {
                log::debug!("VHCI send_chunked_data channel {} stopped: {}", channel_id, e);
                break;
            }
        }
    });

    // Remote -> Host pump: decodes RET_SUBMIT / RET_UNLINK and feeds local VHCI.
    loop {
        let evt = tokio::select! {
            biased;
            _ = teardown.changed() => {
                if *teardown.borrow() {
                    break;
                }
                continue;
            }
            item = inbound.recv() => item,
        };
        let Some(evt) = evt else {
            break;
        };
        match evt {
            VhciInbound::Data(chunk) => {
                let drained_len = chunk.len();
                rx_buf.extend_from_slice(&chunk);
                let mut decoded_packets = Vec::new();
                let mut decode_err = None;
                {
                    let mut dec = decoder.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        match dec.decode(&mut rx_buf) {
                            Ok(Some(pkt)) => decoded_packets.push(pkt),
                            Ok(None) => break,
                            Err(e) => {
                                decode_err = Some(e);
                                break;
                            }
                        }
                    }
                }
                if let Some(e) = decode_err {
                    log::warn!("USB/IP decode error on VHCI channel {}: {}", channel_id, e);
                    let _ = sender.send_message(detach_msg(
                        channel_id,
                        &format!("USB/IP decode error: {}", e),
                    ));
                    break;
                }
                let mut send_failed = false;
                for pkt in decoded_packets {
                    if let Err(e) = attachment.send_to_host(pkt).await {
                        log::debug!("VHCI send_to_host failed on channel {}: {}", channel_id, e);
                        send_failed = true;
                        break;
                    }
                }
                if send_failed {
                    break;
                }
                let update = window
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .drained(drained_len);
                if let Some(add) = update {
                    let _ = sender.send_message(window_update_msg(channel_id, add));
                }
            }
            VhciInbound::Detach(reason) => {
                log::info!("USB VHCI channel {} detached: {}", channel_id, reason);
                break;
            }
            VhciInbound::Violation => {
                let _ = sender.send_message(detach_msg(channel_id, "Receive window overrun"));
                break;
            }
        }
    }

    host_to_remote.abort();
    attachment.detach().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocol::{
            CmdSubmit, CmdUnlink, USBIP_CMD_SUBMIT, USBIP_CMD_UNLINK, USBIP_DIR_IN, USBIP_DIR_OUT,
        },
        stub::MockUsbBackend,
        vhci::{MockHostPort, MockVhciBackend},
        UsbDeviceSpeed,
    };
    use base::message_proto::message;
    use std::time::Duration;
    use tokio::time::timeout;

    /// Spawns a full-duplex in-memory RustDesk link bridging `UsbRedirStubSession` (controller)
    /// and `UsbRedirVhciSession` (controlled).
    fn wire_pair(
        stub_backend: Arc<MockUsbBackend>,
        vhci_backend: Arc<MockVhciBackend>,
        permitted: bool,
    ) -> (
        Arc<tokio::sync::Mutex<UsbRedirStubSession>>,
        Arc<tokio::sync::Mutex<UsbRedirVhciSession>>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (c2s_tx, mut c2s_rx) = mpsc::unbounded_channel::<Message>();
        let (s2c_tx, mut s2c_rx) = mpsc::unbounded_channel::<Message>();

        let stub = Arc::new(tokio::sync::Mutex::new(UsbRedirStubSession::new(
            stub_backend,
            Arc::new(c2s_tx),
        )));
        let vhci = Arc::new(tokio::sync::Mutex::new(UsbRedirVhciSession::new(
            vhci_backend,
            Arc::new(s2c_tx),
        )));

        let vhci_ref = vhci.clone();
        let pump_c2s = tokio::spawn(async move {
            while let Some(msg) = c2s_rx.recv().await {
                if let Some(message::Union::UsbRedirChannel(ch)) = msg.union {
                    vhci_ref.lock().await.handle_frame(ch, || permitted);
                }
            }
        });

        let stub_ref = stub.clone();
        let pump_s2c = tokio::spawn(async move {
            while let Some(msg) = s2c_rx.recv().await {
                if let Some(message::Union::UsbRedirChannel(ch)) = msg.union {
                    stub_ref.lock().await.handle_frame(ch);
                }
            }
        });

        (stub, vhci, pump_c2s, pump_s2c)
    }

    async fn wait_host_port(rx: &mut mpsc::UnboundedReceiver<MockHostPort>) -> MockHostPort {
        timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timed out waiting for VHCI attach")
            .expect("VHCI channel closed")
    }

    #[tokio::test]
    async fn end_to_end_usb_control_and_bulk_loopback() {
        let stub_backend = Arc::new(MockUsbBackend::with_default_adb_device());
        let (vhci_raw, mut host_ports_rx) = MockVhciBackend::new();
        let vhci_backend = Arc::new(vhci_raw);

        let (stub, vhci, t1, t2) = wire_pair(stub_backend.clone(), vhci_backend.clone(), true);

        let ch_id = stub.lock().await.attach_device("1-2", false).await.unwrap();
        assert_eq!(stub_backend.open_count(), 1);

        let mut host_port = wait_host_port(&mut host_ports_rx).await;
        assert_eq!(host_port.device.vendor_id, 0x18D1);
        assert_eq!(host_port.device.product_id, 0x4EE7);
        let devid = host_port.device.devid();

        // 1. Control GET_DESCRIPTOR(DEVICE)
        host_port
            .cmd_tx
            .send(UsbIpPacket::CmdSubmit(CmdSubmit {
                header: UsbIpHeaderBasic {
                    command: USBIP_CMD_SUBMIT,
                    seqnum: 1,
                    devid,
                    direction: USBIP_DIR_IN,
                    ep: 0,
                },
                transfer_flags: 0,
                transfer_buffer_length: 18,
                start_frame: 0,
                number_of_packets: 0,
                interval: 0,
                setup: [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0x00],
                transfer_buffer: Bytes::new(),
                iso_descriptors: Vec::new(),
            }))
            .unwrap();

        let ret1 = timeout(Duration::from_secs(2), host_port.ret_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ret1 {
            UsbIpPacket::RetSubmit(r) => {
                assert_eq!(r.status, 0);
                assert_eq!(r.actual_length, 18);
                assert_eq!(r.transfer_buffer[8], 0xD1);
                assert_eq!(r.transfer_buffer[9], 0x18);
            }
            other => panic!("unexpected packet: {:?}", other),
        }

        // 2. Bulk OUT -> Bulk IN loopback
        let payload = Bytes::from_static(b"rustdesk-usb-over-ip-e2e-payload");
        host_port
            .cmd_tx
            .send(UsbIpPacket::CmdSubmit(CmdSubmit {
                header: UsbIpHeaderBasic {
                    command: USBIP_CMD_SUBMIT,
                    seqnum: 2,
                    devid,
                    direction: USBIP_DIR_OUT,
                    ep: 1,
                },
                transfer_flags: 0,
                transfer_buffer_length: payload.len() as u32,
                start_frame: 0,
                number_of_packets: 0,
                interval: 0,
                setup: [0; 8],
                transfer_buffer: payload.clone(),
                iso_descriptors: Vec::new(),
            }))
            .unwrap();
        let ret2 = timeout(Duration::from_secs(2), host_port.ret_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ret2, UsbIpPacket::RetSubmit(ref r) if r.status == 0 && r.actual_length as usize == payload.len()));

        host_port
            .cmd_tx
            .send(UsbIpPacket::CmdSubmit(CmdSubmit {
                header: UsbIpHeaderBasic {
                    command: USBIP_CMD_SUBMIT,
                    seqnum: 3,
                    devid,
                    direction: USBIP_DIR_IN,
                    ep: 1,
                },
                transfer_flags: 0,
                transfer_buffer_length: payload.len() as u32,
                start_frame: 0,
                number_of_packets: 0,
                interval: 0,
                setup: [0; 8],
                transfer_buffer: Bytes::new(),
                iso_descriptors: Vec::new(),
            }))
            .unwrap();
        let ret3 = timeout(Duration::from_secs(2), host_port.ret_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match ret3 {
            UsbIpPacket::RetSubmit(r) => {
                assert_eq!(r.status, 0);
                assert_eq!(r.transfer_buffer, payload);
            }
            other => panic!("unexpected packet: {:?}", other),
        }

        // 3. Clean detach releases both controller stub handle and controlled VHCI port.
        stub.lock().await.detach_device(ch_id, "user detached");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(stub_backend.open_count(), 0);
        assert_eq!(vhci_backend.detached_count(), 1);

        vhci.lock().await.close_all();
        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn multi_frame_large_bulk_urb_respects_64k_chunking_and_credit_window() {
        let stub_backend = Arc::new(MockUsbBackend::with_default_adb_device());
        let (vhci_raw, mut host_ports_rx) = MockVhciBackend::new();
        let vhci_backend = Arc::new(vhci_raw);
        let (stub, vhci, t1, t2) = wire_pair(stub_backend.clone(), vhci_backend.clone(), true);

        let ch_id = stub.lock().await.attach_device("1-2", false).await.unwrap();
        let mut host_port = wait_host_port(&mut host_ports_rx).await;
        let devid = host_port.device.devid();

        // 320 KiB payload (> 5 * MAX_FRAME and > UPDATE_THRESHOLD) transferred twice (> CHANNEL_WINDOW)
        // proves WindowUpdate replenishment prevents credit starvation!
        let large: Vec<u8> = (0..(320 * 1024)).map(|i| (i % 251) as u8).collect();
        let large_bytes = Bytes::from(large);

        for round in 0..2u32 {
            let seq_out = round * 2 + 10;
            let seq_in = round * 2 + 11;
            host_port
                .cmd_tx
                .send(UsbIpPacket::CmdSubmit(CmdSubmit {
                    header: UsbIpHeaderBasic {
                        command: USBIP_CMD_SUBMIT,
                        seqnum: seq_out,
                        devid,
                        direction: USBIP_DIR_OUT,
                        ep: 2,
                    },
                    transfer_flags: 0,
                    transfer_buffer_length: large_bytes.len() as u32,
                    start_frame: 0,
                    number_of_packets: 0,
                    interval: 0,
                    setup: [0; 8],
                    transfer_buffer: large_bytes.clone(),
                    iso_descriptors: Vec::new(),
                }))
                .unwrap();
            let r_out = timeout(Duration::from_secs(3), host_port.ret_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(r_out, UsbIpPacket::RetSubmit(ref r) if r.status == 0));

            host_port
                .cmd_tx
                .send(UsbIpPacket::CmdSubmit(CmdSubmit {
                    header: UsbIpHeaderBasic {
                        command: USBIP_CMD_SUBMIT,
                        seqnum: seq_in,
                        devid,
                        direction: USBIP_DIR_IN,
                        ep: 2,
                    },
                    transfer_flags: 0,
                    transfer_buffer_length: large_bytes.len() as u32,
                    start_frame: 0,
                    number_of_packets: 0,
                    interval: 0,
                    setup: [0; 8],
                    transfer_buffer: Bytes::new(),
                    iso_descriptors: Vec::new(),
                }))
                .unwrap();
            let r_in = timeout(Duration::from_secs(3), host_port.ret_rx.recv())
                .await
                .unwrap()
                .unwrap();
            match r_in {
                UsbIpPacket::RetSubmit(r) => {
                    assert_eq!(r.status, 0);
                    assert_eq!(r.transfer_buffer.len(), large_bytes.len());
                    assert_eq!(r.transfer_buffer, large_bytes);
                }
                other => panic!("unexpected packet: {:?}", other),
            }
        }

        stub.lock().await.detach_device(ch_id, "done");
        tokio::time::sleep(Duration::from_millis(60)).await;
        vhci.lock().await.close_all();
        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn cmd_unlink_cancels_inflight_urb() {
        let stub_backend = Arc::new(
            MockUsbBackend::with_default_adb_device()
                .with_slow_endpoint(3, Duration::from_secs(5)),
        );
        let (vhci_raw, mut host_ports_rx) = MockVhciBackend::new();
        let vhci_backend = Arc::new(vhci_raw);
        let (stub, vhci, t1, t2) = wire_pair(stub_backend.clone(), vhci_backend.clone(), true);

        let _ch_id = stub.lock().await.attach_device("1-2", false).await.unwrap();
        let mut host_port = wait_host_port(&mut host_ports_rx).await;
        let devid = host_port.device.devid();

        host_port
            .cmd_tx
            .send(UsbIpPacket::CmdSubmit(CmdSubmit {
                header: UsbIpHeaderBasic {
                    command: USBIP_CMD_SUBMIT,
                    seqnum: 42,
                    devid,
                    direction: USBIP_DIR_IN,
                    ep: 3,
                },
                transfer_flags: 0,
                transfer_buffer_length: 64,
                start_frame: 0,
                number_of_packets: 0,
                interval: 0,
                setup: [0; 8],
                transfer_buffer: Bytes::new(),
                iso_descriptors: Vec::new(),
            }))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        host_port
            .cmd_tx
            .send(UsbIpPacket::CmdUnlink(CmdUnlink {
                header: UsbIpHeaderBasic {
                    command: USBIP_CMD_UNLINK,
                    seqnum: 43,
                    devid,
                    direction: USBIP_DIR_OUT,
                    ep: 0,
                },
                unlink_seqnum: 42,
            }))
            .unwrap();

        let mut got_unlink = false;
        let mut got_cancelled_submit = false;
        for _ in 0..2 {
            let pkt = timeout(Duration::from_secs(1), host_port.ret_rx.recv())
                .await
                .unwrap()
                .unwrap();
            match pkt {
                UsbIpPacket::RetUnlink(u) if u.header.seqnum == 43 && u.status == -104 => {
                    got_unlink = true;
                }
                UsbIpPacket::RetSubmit(r) if r.header.seqnum == 42 && r.status == -104 => {
                    got_cancelled_submit = true;
                }
                other => panic!("unexpected packet: {:?}", other),
            }
        }
        assert!(got_unlink && got_cancelled_submit);

        // Simulate abrupt disconnect teardown: both sides must auto-release!
        stub.lock().await.close_all();
        vhci.lock().await.close_all();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(stub_backend.open_count(), 0);
        assert_eq!(vhci_backend.detached_count(), 1);

        // Verify reconnect/re-attach on the same session instance works cleanly after close_all().
        let ch_id_2 = stub.lock().await.attach_device("1-2", false).await.unwrap();
        let _host_port_2 = wait_host_port(&mut host_ports_rx).await;
        assert_eq!(stub_backend.open_count(), 1);
        stub.lock().await.detach_device(ch_id_2, "second detach");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(stub_backend.open_count(), 0);
        assert_eq!(vhci_backend.detached_count(), 2);

        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn controlled_side_rejects_unpermitted_and_hub_attach() {
        let (vhci_raw, _rx) = MockVhciBackend::new();
        let vhci_backend = Arc::new(vhci_raw);
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
        let mut session = UsbRedirVhciSession::new(vhci_backend, Arc::new(tx));

        let normal_dev = MockUsbBackend::with_default_adb_device()
            .list_devices()
            .unwrap()
            .remove(0);

        // 1. Unpermitted controlled host rejects attach.
        if let Some(message::Union::UsbRedirChannel(ch)) =
            attach_msg(1, (&normal_dev).into(), CHANNEL_WINDOW, false).union
        {
            session.handle_frame(ch, || false);
        }
        let reply1 = rx.recv().await.unwrap();
        match reply1.union {
            Some(message::Union::UsbRedirChannel(UsbRedirChannel {
                union: Some(usb_redir_channel::Union::Attached(a)),
                ..
            })) => {
                assert!(!a.success);
                assert!(a.message.contains("allow-usb-redir"));
            }
            other => panic!("expected Attached(false), got {:?}", other),
        }

        // 2. Forged Hub attach is rejected even if permitted=true and force_unsafe=true.
        let hub = UsbDeviceDescriptor {
            device_class: crate::safety::USB_CLASS_HUB,
            speed: UsbDeviceSpeed::High,
            ..normal_dev
        };
        if let Some(message::Union::UsbRedirChannel(ch)) =
            attach_msg(2, (&hub).into(), CHANNEL_WINDOW, true).union
        {
            session.handle_frame(ch, || true);
        }
        let reply2 = rx.recv().await.unwrap();
        assert!(matches!(
            reply2.union,
            Some(message::Union::UsbRedirChannel(UsbRedirChannel {
                union: Some(usb_redir_channel::Union::Attached(ref a)),
                ..
            })) if !a.success && a.message.contains("hub")
        ));
    }

    #[tokio::test]
    async fn end_to_end_iso_packets_and_session_events() {
        use crate::protocol::IsoPacketDescriptor;
        let stub_backend = Arc::new(MockUsbBackend::with_default_adb_device());
        let (vhci_raw, mut host_ports_rx) = MockVhciBackend::new();
        let vhci_backend = Arc::new(vhci_raw);
        let (stub, vhci, t1, t2) = wire_pair(stub_backend.clone(), vhci_backend.clone(), true);

        let (evt_tx, mut evt_rx) = mpsc::unbounded_channel();
        stub.lock().await.set_event_sender(evt_tx);

        let ch_id = stub.lock().await.attach_device("1-2", false).await.unwrap();
        let mut host_port = wait_host_port(&mut host_ports_rx).await;
        let devid = host_port.device.devid();

        let evt1 = timeout(Duration::from_secs(2), evt_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            evt1,
            UsbSessionEvent::Attached {
                channel_id,
                success: true,
                ..
            } if channel_id == ch_id
        ));
        let snaps = stub.lock().await.channel_snapshots();
        assert_eq!(snaps.len(), 1);
        assert!(snaps[0].attached);

        // ISO OUT with 2 packets ("abcd" + "efgh") -> ISO IN readback
        let iso_payload = Bytes::from_static(b"abcdefgh");
        host_port
            .cmd_tx
            .send(UsbIpPacket::CmdSubmit(CmdSubmit {
                header: UsbIpHeaderBasic {
                    command: USBIP_CMD_SUBMIT,
                    seqnum: 77,
                    devid,
                    direction: USBIP_DIR_OUT,
                    ep: 4,
                },
                transfer_flags: 0,
                transfer_buffer_length: 8,
                start_frame: 100,
                number_of_packets: 2,
                interval: 1,
                setup: [0; 8],
                transfer_buffer: iso_payload.clone(),
                iso_descriptors: vec![
                    IsoPacketDescriptor {
                        offset: 0,
                        length: 4,
                        actual_length: 0,
                        status: 0,
                    },
                    IsoPacketDescriptor {
                        offset: 4,
                        length: 4,
                        actual_length: 0,
                        status: 0,
                    },
                ],
            }))
            .unwrap();
        let r_out = timeout(Duration::from_secs(2), host_port.ret_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            r_out,
            UsbIpPacket::RetSubmit(ref r)
                if r.status == 0 && r.actual_length == 8 && r.iso_descriptors.len() == 2
        ));

        host_port
            .cmd_tx
            .send(UsbIpPacket::CmdSubmit(CmdSubmit {
                header: UsbIpHeaderBasic {
                    command: USBIP_CMD_SUBMIT,
                    seqnum: 78,
                    devid,
                    direction: USBIP_DIR_IN,
                    ep: 4,
                },
                transfer_flags: 0,
                transfer_buffer_length: 8,
                start_frame: 101,
                number_of_packets: 2,
                interval: 1,
                setup: [0; 8],
                transfer_buffer: Bytes::new(),
                iso_descriptors: vec![
                    IsoPacketDescriptor {
                        offset: 0,
                        length: 4,
                        actual_length: 0,
                        status: 0,
                    },
                    IsoPacketDescriptor {
                        offset: 4,
                        length: 4,
                        actual_length: 0,
                        status: 0,
                    },
                ],
            }))
            .unwrap();
        let r_in = timeout(Duration::from_secs(2), host_port.ret_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match r_in {
            UsbIpPacket::RetSubmit(r) => {
                assert_eq!(r.status, 0);
                assert_eq!(r.transfer_buffer, iso_payload);
                assert_eq!(r.iso_descriptors.len(), 2);
                assert_eq!(r.iso_descriptors[0].actual_length, 4);
                assert_eq!(r.iso_descriptors[1].actual_length, 4);
            }
            other => panic!("unexpected ISO packet: {:?}", other),
        }

        stub.lock().await.detach_device(ch_id, "user eject");
        let evt2 = timeout(Duration::from_secs(2), evt_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            evt2,
            UsbSessionEvent::Detached {
                channel_id,
                ..
            } if channel_id == ch_id
        ));
        assert!(stub.lock().await.channel_snapshots().is_empty());

        vhci.lock().await.close_all();
        t1.abort();
        t2.abort();
    }
}
