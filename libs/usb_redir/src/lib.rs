pub mod flow_control;
pub mod protocol;
pub mod safety;
pub mod session;
pub mod stub;
pub mod vhci;

use base::message_proto::{UsbDeviceInfo, UsbInterfaceInfo, UsbSpeed};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub use flow_control::{
    attach_msg, attached_msg, data_msg, detach_msg, window_update_msg, RecvWindow, SendCredit,
    CHANNEL_WINDOW, INITIAL_WINDOW, MAX_FRAME, MAX_INFLIGHT_URBS, MAX_USB_CHANNELS,
};
pub use safety::{DeviceSafetyPolicy, RedirectionRecommendation, SafetyDecision};
pub use session::{
    UsbChannelSnapshot, UsbMessageSender, UsbRedirStubSession, UsbRedirVhciSession,
    UsbSessionEvent,
};
pub use stub::{default_stub_backend, MockUsbBackend, UsbDeviceHandle, UsbStubBackend};
pub use vhci::{default_vhci_backend, MockVhciBackend, VhciAttachment, VhciBackend};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsbDeviceSpeed {
    Unknown,
    Low,
    Full,
    High,
    Wireless,
    Super,
    SuperPlus,
}

impl UsbDeviceSpeed {
    /// Linux kernel `enum usb_device_speed` integer encoding used by `vhci_hcd` sysfs `attach`.
    pub fn to_linux_usbip_code(self) -> u32 {
        match self {
            Self::Unknown => 0,
            Self::Low => 1,
            Self::Full => 2,
            Self::High => 3,
            Self::Wireless => 4,
            Self::Super => 5,
            Self::SuperPlus => 6,
        }
    }

    pub fn from_sysfs_str(s: &str) -> Self {
        match s.trim() {
            "1.5" => Self::Low,
            "12" => Self::Full,
            "480" => Self::High,
            "5000" => Self::Super,
            "10000" | "20000" => Self::SuperPlus,
            _ => Self::Unknown,
        }
    }

    pub fn is_superspeed(self) -> bool {
        matches!(self, Self::Super | Self::SuperPlus)
    }
}

impl From<UsbDeviceSpeed> for UsbSpeed {
    fn from(speed: UsbDeviceSpeed) -> Self {
        match speed {
            UsbDeviceSpeed::Unknown => UsbSpeed::USB_SPEED_UNKNOWN,
            UsbDeviceSpeed::Low => UsbSpeed::USB_SPEED_LOW,
            UsbDeviceSpeed::Full => UsbSpeed::USB_SPEED_FULL,
            UsbDeviceSpeed::High => UsbSpeed::USB_SPEED_HIGH,
            UsbDeviceSpeed::Wireless => UsbSpeed::USB_SPEED_WIRELESS,
            UsbDeviceSpeed::Super => UsbSpeed::USB_SPEED_SUPER,
            UsbDeviceSpeed::SuperPlus => UsbSpeed::USB_SPEED_SUPER_PLUS,
        }
    }
}

impl From<UsbSpeed> for UsbDeviceSpeed {
    fn from(speed: UsbSpeed) -> Self {
        match speed {
            UsbSpeed::USB_SPEED_UNKNOWN => UsbDeviceSpeed::Unknown,
            UsbSpeed::USB_SPEED_LOW => UsbDeviceSpeed::Low,
            UsbSpeed::USB_SPEED_FULL => UsbDeviceSpeed::Full,
            UsbSpeed::USB_SPEED_HIGH => UsbDeviceSpeed::High,
            UsbSpeed::USB_SPEED_WIRELESS => UsbDeviceSpeed::Wireless,
            UsbSpeed::USB_SPEED_SUPER => UsbDeviceSpeed::Super,
            UsbSpeed::USB_SPEED_SUPER_PLUS => UsbDeviceSpeed::SuperPlus,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbInterfaceDescriptor {
    pub interface_class: u8,
    pub interface_subclass: u8,
    pub interface_protocol: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDeviceDescriptor {
    pub bus_id: String,
    pub busnum: u32,
    pub devnum: u32,
    pub speed: UsbDeviceSpeed,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub device_class: u8,
    pub device_subclass: u8,
    pub device_protocol: u8,
    pub configuration_value: u8,
    pub num_configurations: u8,
    pub num_interfaces: u8,
    pub interfaces: Vec<UsbInterfaceDescriptor>,
    pub manufacturer: String,
    pub product: String,
    pub serial_number: String,
}

impl UsbDeviceDescriptor {
    /// USB/IP `devid` packing: `(busnum << 16) | devnum`.
    pub fn devid(&self) -> u32 {
        ((self.busnum & 0xFFFF) << 16) | (self.devnum & 0xFFFF)
    }

    pub fn display_name(&self) -> String {
        if !self.product.is_empty() && !self.manufacturer.is_empty() {
            format!("{} {}", self.manufacturer, self.product)
        } else if !self.product.is_empty() {
            self.product.clone()
        } else {
            format!("USB {:04x}:{:04x} ({})", self.vendor_id, self.product_id, self.bus_id)
        }
    }
}

impl From<&UsbDeviceDescriptor> for UsbDeviceInfo {
    fn from(d: &UsbDeviceDescriptor) -> Self {
        UsbDeviceInfo {
            bus_id: d.bus_id.clone(),
            busnum: d.busnum,
            devnum: d.devnum,
            speed: UsbSpeed::from(d.speed).into(),
            vendor_id: d.vendor_id as u32,
            product_id: d.product_id as u32,
            bcd_device: d.bcd_device as u32,
            device_class: d.device_class as u32,
            device_subclass: d.device_subclass as u32,
            device_protocol: d.device_protocol as u32,
            configuration_value: d.configuration_value as u32,
            num_configurations: d.num_configurations as u32,
            num_interfaces: d.num_interfaces as u32,
            interfaces: d
                .interfaces
                .iter()
                .map(|i| UsbInterfaceInfo {
                    interface_class: i.interface_class as u32,
                    interface_subclass: i.interface_subclass as u32,
                    interface_protocol: i.interface_protocol as u32,
                    ..Default::default()
                })
                .collect(),
            manufacturer: d.manufacturer.clone(),
            product: d.product.clone(),
            serial_number: d.serial_number.clone(),
            ..Default::default()
        }
    }
}

impl From<&UsbDeviceInfo> for UsbDeviceDescriptor {
    fn from(p: &UsbDeviceInfo) -> Self {
        Self {
            bus_id: p.bus_id.clone(),
            busnum: p.busnum,
            devnum: p.devnum,
            speed: UsbDeviceSpeed::from(p.speed.enum_value_or_default()),
            vendor_id: p.vendor_id as u16,
            product_id: p.product_id as u16,
            bcd_device: p.bcd_device as u16,
            device_class: p.device_class as u8,
            device_subclass: p.device_subclass as u8,
            device_protocol: p.device_protocol as u8,
            configuration_value: p.configuration_value as u8,
            num_configurations: p.num_configurations as u8,
            num_interfaces: p.num_interfaces as u8,
            interfaces: p
                .interfaces
                .iter()
                .map(|i| UsbInterfaceDescriptor {
                    interface_class: i.interface_class as u8,
                    interface_subclass: i.interface_subclass as u8,
                    interface_protocol: i.interface_protocol as u8,
                })
                .collect(),
            manufacturer: p.manufacturer.clone(),
            product: p.product.clone(),
            serial_number: p.serial_number.clone(),
        }
    }
}

/// Returns `true` if a platform VHCI driver (`vhci_hcd` on Linux, `usbip-win2` on Windows)
/// is installed and accessible on the controlled host.
pub fn vhci_available() -> bool {
    default_vhci_backend().is_available()
}

/// Returns `true` if the controller host can enumerate/claim local USB devices
/// (`usbfs` on Linux, `UsbDkHelper.dll` on Windows).
pub fn stub_available() -> bool {
    default_stub_backend().is_available()
}

/// Helper returning the platform default backends as `Arc`.
pub fn platform_backends() -> (Arc<dyn UsbStubBackend>, Arc<dyn VhciBackend>) {
    (default_stub_backend(), default_vhci_backend())
}
