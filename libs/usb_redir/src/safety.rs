use crate::UsbDeviceDescriptor;

/// USB-IF standard class codes relevant for redirection safety & transport routing.
pub const USB_CLASS_PER_INTERFACE: u8 = 0x00;
pub const USB_CLASS_AUDIO: u8 = 0x01;
pub const USB_CLASS_COMM: u8 = 0x02;
pub const USB_CLASS_HID: u8 = 0x03;
pub const USB_CLASS_PRINTER: u8 = 0x07;
pub const USB_CLASS_MASS_STORAGE: u8 = 0x08;
pub const USB_CLASS_HUB: u8 = 0x09;
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
pub const USB_CLASS_SMART_CARD: u8 = 0x0B;
pub const USB_CLASS_VIDEO: u8 = 0x0E;
pub const USB_CLASS_WIRELESS: u8 = 0xE0;
pub const USB_CLASS_MISC: u8 = 0xEF;
pub const USB_CLASS_VENDOR_SPEC: u8 = 0xFF;

/// USB HID Boot Interface Subclass (mouse / keyboard).
pub const USB_HID_SUBCLASS_BOOT: u8 = 0x01;
/// CDC Ethernet / RNDIS / NCM / MBIM subclasses that provide host networking.
pub const USB_CDC_SUBCLASS_ECM: u8 = 0x06;
pub const USB_CDC_SUBCLASS_NCM: u8 = 0x0D;
pub const USB_CDC_SUBCLASS_MBIM: u8 = 0x0E;
/// Misc class RNDIS subclass.
pub const USB_MISC_SUBCLASS_RNDIS: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectionRecommendation {
    /// Best served by raw USB/IP URB tunneling (ADB, J-Link, UKey/SmartCard, Serial, Printer, Vendor).
    RawUsbIp,
    /// Works over USB/IP, but high-level virtual drive / file transfer is faster over WAN.
    VirtualDriveFastPath,
    /// Works over USB/IP on LAN, but encoded audio/camera stream is strongly preferred over WAN.
    VirtualMediaFastPath,
    /// Dangerous to detach from the controller host (root hub, boot keyboard/mouse, NIC).
    BlockUnsafe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyDecision {
    pub allowed: bool,
    pub hard_blocked: bool,
    pub recommendation: RedirectionRecommendation,
    pub reason: String,
}

/// Evaluates whether a local USB device is safe to detach and forward over USB/IP.
///
/// - USB Hubs (`0x09`) are **always** hard-blocked (redirecting a hub orphans downstream devices).
/// - Boot HID keyboards/mice (`0x03/0x01`) and USB network adapters (ECM/NCM/MBIM/RNDIS/Wireless)
///   are blocked by default to prevent cutting off the controller's own input or network, and
///   require explicit `force_unsafe = true`.
/// - Mass Storage (`0x08`) and Audio/Video (`0x01`/`0x0E`) are allowed with a fast-path advisory.
pub struct DeviceSafetyPolicy;

impl DeviceSafetyPolicy {
    pub fn evaluate(dev: &UsbDeviceDescriptor, force_unsafe: bool) -> SafetyDecision {
        // 1. Hubs are never safe to redirect, even with force_unsafe.
        if dev.device_class == USB_CLASS_HUB
            || dev
                .interfaces
                .iter()
                .any(|i| i.interface_class == USB_CLASS_HUB)
        {
            return SafetyDecision {
                allowed: false,
                hard_blocked: true,
                recommendation: RedirectionRecommendation::BlockUnsafe,
                reason: "USB hubs cannot be redirected; select a specific downstream device instead"
                    .to_owned(),
            };
        }

        // 2. Boot HID keyboard/mouse: detaching can lock the controller out of local input.
        let is_boot_hid = (dev.device_class == USB_CLASS_HID
            && dev.device_subclass == USB_HID_SUBCLASS_BOOT)
            || dev.interfaces.iter().any(|i| {
                i.interface_class == USB_CLASS_HID && i.interface_subclass == USB_HID_SUBCLASS_BOOT
            });
        if is_boot_hid {
            return SafetyDecision {
                allowed: force_unsafe,
                hard_blocked: false,
                recommendation: RedirectionRecommendation::BlockUnsafe,
                reason: if force_unsafe {
                    "Redirecting Boot HID input device by explicit override".to_owned()
                } else {
                    "Boot HID keyboard/mouse blocked by default to avoid losing local control (set force_unsafe to override)".to_owned()
                },
            };
        }

        // 3. USB network / wireless adapters: detaching can drop the active remote session itself.
        let is_network = dev.device_class == USB_CLASS_WIRELESS
            || dev.interfaces.iter().any(|i| {
                i.interface_class == USB_CLASS_WIRELESS
                    || (i.interface_class == USB_CLASS_COMM
                        && matches!(
                            i.interface_subclass,
                            USB_CDC_SUBCLASS_ECM | USB_CDC_SUBCLASS_NCM | USB_CDC_SUBCLASS_MBIM
                        ))
                    || (i.interface_class == USB_CLASS_MISC
                        && i.interface_subclass == USB_MISC_SUBCLASS_RNDIS)
            });
        if is_network {
            return SafetyDecision {
                allowed: force_unsafe,
                hard_blocked: false,
                recommendation: RedirectionRecommendation::BlockUnsafe,
                reason: if force_unsafe {
                    "Redirecting USB network/wireless adapter by explicit override".to_owned()
                } else {
                    "USB network/wireless adapter blocked by default to avoid dropping the remote connection (set force_unsafe to override)".to_owned()
                },
            };
        }

        // 4. Mass storage advisory.
        let is_storage = dev.device_class == USB_CLASS_MASS_STORAGE
            || dev
                .interfaces
                .iter()
                .any(|i| i.interface_class == USB_CLASS_MASS_STORAGE);
        if is_storage {
            return SafetyDecision {
                allowed: true,
                hard_blocked: false,
                recommendation: RedirectionRecommendation::VirtualDriveFastPath,
                reason: "USB Mass Storage allowed; for high-latency WAN links, virtual drive/file transfer offers higher throughput".to_owned(),
            };
        }

        // 5. Audio/Video advisory (ISO bandwidth sensitive).
        let is_media = matches!(dev.device_class, USB_CLASS_AUDIO | USB_CLASS_VIDEO)
            || dev
                .interfaces
                .iter()
                .any(|i| matches!(i.interface_class, USB_CLASS_AUDIO | USB_CLASS_VIDEO));
        if is_media {
            return SafetyDecision {
                allowed: true,
                hard_blocked: false,
                recommendation: RedirectionRecommendation::VirtualMediaFastPath,
                reason: "USB Audio/Video device allowed; native encoded audio/camera forwarding is recommended over WAN".to_owned(),
            };
        }

        // 6. All other devices (Vendor-Specific/ADB/J-Link, SmartCard/UKey, Serial/CDC-ACM, Printer, etc.)
        SafetyDecision {
            allowed: true,
            hard_blocked: false,
            recommendation: RedirectionRecommendation::RawUsbIp,
            reason: "Eligible for raw USB/IP redirection".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UsbDeviceSpeed, UsbInterfaceDescriptor};

    fn sample_dev(class: u8, interfaces: Vec<(u8, u8, u8)>) -> UsbDeviceDescriptor {
        UsbDeviceDescriptor {
            bus_id: "1-2".to_owned(),
            busnum: 1,
            devnum: 2,
            speed: UsbDeviceSpeed::High,
            vendor_id: 0x18D1,
            product_id: 0x4EE7,
            bcd_device: 0x0100,
            device_class: class,
            device_subclass: 0,
            device_protocol: 0,
            configuration_value: 1,
            num_configurations: 1,
            num_interfaces: interfaces.len() as u8,
            interfaces: interfaces
                .into_iter()
                .map(|(c, s, p)| UsbInterfaceDescriptor {
                    interface_class: c,
                    interface_subclass: s,
                    interface_protocol: p,
                })
                .collect(),
            manufacturer: "Test".to_owned(),
            product: "Device".to_owned(),
            serial_number: "0001".to_owned(),
        }
    }

    #[test]
    fn hub_is_always_hard_blocked() {
        let hub = sample_dev(USB_CLASS_HUB, vec![(USB_CLASS_HUB, 0, 0)]);
        let d = DeviceSafetyPolicy::evaluate(&hub, true);
        assert!(!d.allowed);
        assert!(d.hard_blocked);
        assert_eq!(d.recommendation, RedirectionRecommendation::BlockUnsafe);
    }

    #[test]
    fn boot_hid_and_nic_require_explicit_override() {
        let kbd = sample_dev(USB_CLASS_PER_INTERFACE, vec![(USB_CLASS_HID, USB_HID_SUBCLASS_BOOT, 1)]);
        assert!(!DeviceSafetyPolicy::evaluate(&kbd, false).allowed);
        assert!(DeviceSafetyPolicy::evaluate(&kbd, true).allowed);

        let nic = sample_dev(USB_CLASS_PER_INTERFACE, vec![(USB_CLASS_COMM, USB_CDC_SUBCLASS_ECM, 0)]);
        assert!(!DeviceSafetyPolicy::evaluate(&nic, false).allowed);
        assert!(DeviceSafetyPolicy::evaluate(&nic, true).allowed);
    }

    #[test]
    fn adb_ukey_and_storage_classifications() {
        let adb = sample_dev(USB_CLASS_PER_INTERFACE, vec![(USB_CLASS_VENDOR_SPEC, 0x42, 0x01)]);
        let d_adb = DeviceSafetyPolicy::evaluate(&adb, false);
        assert!(d_adb.allowed);
        assert_eq!(d_adb.recommendation, RedirectionRecommendation::RawUsbIp);

        let ukey = sample_dev(USB_CLASS_PER_INTERFACE, vec![(USB_CLASS_SMART_CARD, 0, 0)]);
        assert_eq!(
            DeviceSafetyPolicy::evaluate(&ukey, false).recommendation,
            RedirectionRecommendation::RawUsbIp
        );

        let disk = sample_dev(USB_CLASS_PER_INTERFACE, vec![(USB_CLASS_MASS_STORAGE, 0x06, 0x50)]);
        let d_disk = DeviceSafetyPolicy::evaluate(&disk, false);
        assert!(d_disk.allowed);
        assert_eq!(
            d_disk.recommendation,
            RedirectionRecommendation::VirtualDriveFastPath
        );
    }
}
