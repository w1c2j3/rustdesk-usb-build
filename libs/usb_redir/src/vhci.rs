use crate::{
    protocol::UsbIpPacket,
    UsbDeviceDescriptor,
};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use std::sync::{
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::sync::mpsc;

#[async_trait]
pub trait VhciAttachment: Send + Sync {
    fn rhport(&self) -> u32;
    /// Receives the next `CMD_SUBMIT` or `CMD_UNLINK` packet originated by the controlled OS.
    async fn recv_from_host(&self) -> Result<Option<UsbIpPacket>>;
    /// Delivers a `RET_SUBMIT` or `RET_UNLINK` packet back to the controlled OS USB stack.
    async fn send_to_host(&self, pkt: UsbIpPacket) -> Result<()>;
    /// Unplugs the virtual USB device from the controlled OS. Idempotent.
    async fn detach(&self);
}

#[async_trait]
pub trait VhciBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    async fn attach(&self, dev: &UsbDeviceDescriptor) -> Result<Arc<dyn VhciAttachment>>;
}

pub fn default_vhci_backend() -> Arc<dyn VhciBackend> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux_vhci::LinuxVhciBackend)
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(windows_usbip_win2::WindowsUsbipWin2Backend)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Arc::new(UnsupportedVhciBackend)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
struct UnsupportedVhciBackend;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[async_trait]
impl VhciBackend for UnsupportedVhciBackend {
    fn backend_name(&self) -> &'static str {
        "unsupported"
    }
    fn is_available(&self) -> bool {
        false
    }
    async fn attach(&self, _dev: &UsbDeviceDescriptor) -> Result<Arc<dyn VhciAttachment>> {
        bail!("VHCI virtual USB bus is not supported on this platform")
    }
}

// ============================================================================
// Linux mainline `vhci_hcd` sysfs + loopback TCP bridge backend
// ============================================================================
#[cfg(target_os = "linux")]
pub mod linux_vhci {
    use super::*;
    use crate::protocol::{read_packet, write_packet, UsbIpDecoder};
    use bytes::BytesMut;
    use std::{
        fs,
        net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream},
        os::unix::io::AsRawFd,
        path::Path,
    };
    use tokio::{
        net::{
            tcp::{OwnedReadHalf, OwnedWriteHalf},
            TcpStream,
        },
        sync::Mutex as TokioMutex,
    };

    const VHCI_SYSFS_DIR: &str = "/sys/devices/platform/vhci_hcd.0";
    /// `VDEV_ST_NULL` in Linux `drivers/usb/usbip/usbip_common.h`.
    const VDEV_ST_NULL: u32 = 4;

    fn find_free_rhport(superspeed: bool) -> Result<u32> {
        let status_path = Path::new(VHCI_SYSFS_DIR).join("status");
        let content = fs::read_to_string(&status_path)
            .map_err(|e| anyhow!("Failed to read {}: {}", status_path.display(), e))?;
        let wanted_hub = if superspeed { "ss" } else { "hs" };
        for line in content.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 3 {
                continue;
            }
            if parts[0] != wanted_hub {
                continue;
            }
            let Ok(port) = parts[1].parse::<u32>() else {
                continue;
            };
            let Ok(sta) = parts[2].parse::<u32>() else {
                continue;
            };
            if sta == VDEV_ST_NULL {
                return Ok(port);
            }
        }
        bail!("No free {} vhci_hcd port available", wanted_hub)
    }

    fn detach_sysfs_port(rhport: u32) {
        let detach_path = Path::new(VHCI_SYSFS_DIR).join("detach");
        if let Err(e) = fs::write(&detach_path, format!("{}\n", rhport)) {
            log::warn!("Failed to detach Linux vhci_hcd port {}: {}", rhport, e);
        } else {
            log::info!("Detached Linux vhci_hcd virtual USB port {}", rhport);
        }
    }

    pub struct LinuxVhciBackend;

    #[async_trait]
    impl VhciBackend for LinuxVhciBackend {
        fn backend_name(&self) -> &'static str {
            "linux-vhci-hcd"
        }

        fn is_available(&self) -> bool {
            let base = Path::new(VHCI_SYSFS_DIR);
            base.join("attach").exists()
                && base.join("detach").exists()
                && base.join("status").exists()
        }

        async fn attach(&self, dev: &UsbDeviceDescriptor) -> Result<Arc<dyn VhciAttachment>> {
            let dev_clone = dev.clone();
            let (rhport, peer_std) =
                tokio::task::spawn_blocking(move || -> Result<(u32, StdTcpStream)> {
                    let rhport = find_free_rhport(dev_clone.speed.is_superspeed())?;
                    let listener = StdTcpListener::bind("127.0.0.1:0")?;
                    let addr = listener.local_addr()?;
                    let kernel_sock = StdTcpStream::connect(addr)?;
                    kernel_sock.set_nodelay(true)?;
                    let (peer_sock, _) = listener.accept()?;
                    peer_sock.set_nodelay(true)?;
                    peer_sock.set_nonblocking(true)?;

                    let attach_line = format!(
                        "{} {} {} {}\n",
                        rhport,
                        kernel_sock.as_raw_fd(),
                        dev_clone.devid(),
                        crate::protocol::effective_usbip_speed(dev_clone.speed)
                    );
                    let attach_path = Path::new(VHCI_SYSFS_DIR).join("attach");
                    fs::write(&attach_path, attach_line).map_err(|e| {
                        anyhow!(
                            "Failed to attach vhci_hcd port {} (requires CAP_SYS_ADMIN / root): {}",
                            rhport,
                            e
                        )
                    })?;
                    // Kernel `vhci_hcd` incremented the socket file refcount via `sockfd_lookup`;
                    // dropping `kernel_sock` here releases only our userspace fd.
                    drop(kernel_sock);
                    Ok((rhport, peer_sock))
                })
                .await
                .map_err(|e| anyhow!("vhci attach task panicked: {}", e))??;

            let stream = TcpStream::from_std(peer_std)?;
            let (read_half, write_half) = stream.into_split();
            Ok(Arc::new(LinuxVhciAttachment {
                rhport,
                reader: TokioMutex::new((read_half, UsbIpDecoder::new(), BytesMut::with_capacity(64 * 1024))),
                writer: TokioMutex::new(write_half),
                detached: AtomicBool::new(false),
            }))
        }
    }

    struct LinuxVhciAttachment {
        rhport: u32,
        reader: TokioMutex<(OwnedReadHalf, UsbIpDecoder, BytesMut)>,
        writer: TokioMutex<OwnedWriteHalf>,
        detached: AtomicBool,
    }

    impl LinuxVhciAttachment {
        fn detach_sync(&self) {
            if !self.detached.swap(true, Ordering::SeqCst) {
                detach_sysfs_port(self.rhport);
            }
        }
    }

    impl Drop for LinuxVhciAttachment {
        fn drop(&mut self) {
            self.detach_sync();
        }
    }

    #[async_trait]
    impl VhciAttachment for LinuxVhciAttachment {
        fn rhport(&self) -> u32 {
            self.rhport
        }

        async fn recv_from_host(&self) -> Result<Option<UsbIpPacket>> {
            let mut guard = self.reader.lock().await;
            let (read_half, decoder, buf) = &mut *guard;
            read_packet(read_half, decoder, buf).await
        }

        async fn send_to_host(&self, pkt: UsbIpPacket) -> Result<()> {
            let mut writer = self.writer.lock().await;
            write_packet(&mut *writer, &pkt).await
        }

        async fn detach(&self) {
            let rhport = self.rhport;
            if !self.detached.swap(true, Ordering::SeqCst) {
                let _ = tokio::task::spawn_blocking(move || detach_sysfs_port(rhport)).await;
            }
        }
    }
}

// ============================================================================
// Windows `vadimgrn/usbip-win2` UDE VHCI driver backend (exact `vhci.h` + WSK)
// ============================================================================
#[cfg(target_os = "windows")]
pub mod windows_usbip_win2 {
    use super::*;
    use crate::protocol::{
        read_packet, serve_import_handshake, write_packet, UsbIpDecoder, USBIP_BUS_ID_SIZE,
    };
    use bytes::BytesMut;
    use std::{mem, ptr, time::Duration};
    use tokio::{
        net::{
            tcp::{OwnedReadHalf, OwnedWriteHalf},
            TcpListener,
        },
        sync::Mutex as TokioMutex,
        time::timeout,
    };
    use winapi::{
        ctypes::c_void,
        shared::{
            guiddef::GUID,
            minwindef::{DWORD, FALSE},
        },
        um::{
            fileapi::{CreateFileW, OPEN_EXISTING},
            handleapi::{CloseHandle, INVALID_HANDLE_VALUE},
            ioapiset::DeviceIoControl,
            setupapi::{
                SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
                SetupDiGetDeviceInterfaceDetailW, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT,
                SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
            },
            winioctl::{FILE_DEVICE_UNKNOWN, METHOD_BUFFERED},
            winnt::{
                FILE_ATTRIBUTE_NORMAL, FILE_READ_DATA, FILE_WRITE_DATA, GENERIC_READ,
                GENERIC_WRITE, HANDLE,
            },
        },
    };

    /// `GUID_DEVINTERFACE_USBIP_VHCI` from `vadimgrn/usbip-win2/include/usbip/vhci.h`:
    /// `{B4030C06-DC5F-4FCC-87EB-E5515A0935C0}`.
    const GUID_DEVINTERFACE_USBIP_VHCI: GUID = GUID {
        Data1: 0xB403_0C06,
        Data2: 0xDC5F,
        Data3: 0x4FCC,
        Data4: [0x87, 0xEB, 0xE5, 0x51, 0x5A, 0x09, 0x35, 0xC0],
    };

    const NI_MAXSERV: usize = 32;
    const NI_MAXHOST: usize = 1025;
    const SERIAL_BUFSZ: usize = 16;

    const fn ctl_code(device_type: DWORD, function: DWORD, method: DWORD, access: DWORD) -> DWORD {
        (device_type << 16) | (access << 14) | (function << 2) | method
    }

    const IOCTL_USBIP_VHCI_PLUGIN_HARDWARE: DWORD = ctl_code(
        FILE_DEVICE_UNKNOWN,
        0x800,
        METHOD_BUFFERED,
        FILE_READ_DATA | FILE_WRITE_DATA,
    );
    const IOCTL_USBIP_VHCI_PLUGOUT_HARDWARE: DWORD = ctl_code(
        FILE_DEVICE_UNKNOWN,
        0x801,
        METHOD_BUFFERED,
        FILE_READ_DATA | FILE_WRITE_DATA,
    );
    const IOCTL_USBIP_VHCI_PLUGIN_HARDWARE_ONCE: DWORD = ctl_code(
        FILE_DEVICE_UNKNOWN,
        0x806,
        METHOD_BUFFERED,
        FILE_READ_DATA | FILE_WRITE_DATA,
    );

    #[repr(C)]
    struct ImportedDeviceLocation {
        busid: [u8; USBIP_BUS_ID_SIZE],
        service: [u8; NI_MAXSERV],
        host: [u8; NI_MAXHOST],
    }

    #[repr(C)]
    struct ImportedDeviceConfig {
        location: ImportedDeviceLocation,
        serial: [u8; SERIAL_BUFSZ],
        wsk_events: u8,
    }

    /// Exact layout of `usbip::vhci::ioctl::plugin_hardware` from `vhci.h`.
    #[repr(C)]
    struct PluginHardwareIoctl {
        size: u32,
        port: i32,
        location_hash: u32,
        config: ImportedDeviceConfig,
    }

    /// Exact layout of `usbip::vhci::ioctl::plugout_hardware` from `vhci.h`.
    #[repr(C)]
    struct PlugoutHardwareIoctl {
        size: u32,
        port: i32,
    }

    const _: () = {
        assert!(mem::size_of::<PlugoutHardwareIoctl>() == 8);
        assert!(mem::size_of::<ImportedDeviceLocation>() == 32 + 32 + 1025);
        assert!(mem::size_of::<ImportedDeviceConfig>() == 32 + 32 + 1025 + 16 + 1);
        assert!(mem::size_of::<PluginHardwareIoctl>() == 12 + 1106 + 2); // 4-byte aligned = 1120
    };

    fn copy_cstr(dst: &mut [u8], src: &str) {
        dst.fill(0);
        let bytes = src.as_bytes();
        let n = bytes.len().min(dst.len().saturating_sub(1));
        dst[..n].copy_from_slice(&bytes[..n]);
    }

    fn find_vhci_device_path() -> Option<Vec<u16>> {
        unsafe {
            let hdev = SetupDiGetClassDevsW(
                &GUID_DEVINTERFACE_USBIP_VHCI,
                ptr::null(),
                ptr::null_mut(),
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            );
            if hdev == INVALID_HANDLE_VALUE || hdev.is_null() {
                return None;
            }
            let mut iface_data: SP_DEVICE_INTERFACE_DATA = mem::zeroed();
            iface_data.cbSize = mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as DWORD;
            let ok = SetupDiEnumDeviceInterfaces(
                hdev,
                ptr::null_mut(),
                &GUID_DEVINTERFACE_USBIP_VHCI,
                0,
                &mut iface_data,
            );
            if ok == FALSE {
                SetupDiDestroyDeviceInfoList(hdev);
                return None;
            }
            let mut req_size: DWORD = 0;
            SetupDiGetDeviceInterfaceDetailW(
                hdev,
                &mut iface_data,
                ptr::null_mut(),
                0,
                &mut req_size,
                ptr::null_mut(),
            );
            if req_size == 0 {
                SetupDiDestroyDeviceInfoList(hdev);
                return None;
            }
            let mut buf = vec![0u8; req_size as usize];
            let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
            (*detail).cbSize = mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as DWORD;
            let ok2 = SetupDiGetDeviceInterfaceDetailW(
                hdev,
                &mut iface_data,
                detail,
                req_size,
                ptr::null_mut(),
                ptr::null_mut(),
            );
            SetupDiDestroyDeviceInfoList(hdev);
            if ok2 == FALSE {
                return None;
            }
            let path_ptr = ptr::addr_of!((*detail).DevicePath) as *const u16;
            let mut wide = Vec::new();
            let mut i = 0usize;
            while *path_ptr.add(i) != 0 {
                wide.push(*path_ptr.add(i));
                i += 1;
            }
            wide.push(0);
            Some(wide)
        }
    }

    fn open_vhci_handle() -> Result<HANDLE> {
        let path = find_vhci_device_path().ok_or_else(|| {
            anyhow!("usbip-win2 VHCI driver not found; install vadimgrn/usbip-win2 first")
        })?;
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            bail!(
                "Failed to open usbip-win2 VHCI device: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(handle)
    }

    fn plugout_port(handle: HANDLE, port: i32) {
        let mut req = PlugoutHardwareIoctl {
            size: mem::size_of::<PlugoutHardwareIoctl>() as u32,
            port,
        };
        let mut returned: DWORD = 0;
        unsafe {
            let _ = DeviceIoControl(
                handle,
                IOCTL_USBIP_VHCI_PLUGOUT_HARDWARE,
                &mut req as *mut _ as *mut c_void,
                mem::size_of::<PlugoutHardwareIoctl>() as DWORD,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            );
        }
    }

    pub struct WindowsUsbipWin2Backend;

    #[async_trait]
    impl VhciBackend for WindowsUsbipWin2Backend {
        fn backend_name(&self) -> &'static str {
            "windows-usbip-win2"
        }

        fn is_available(&self) -> bool {
            find_vhci_device_path().is_some()
        }

        async fn attach(&self, dev: &UsbDeviceDescriptor) -> Result<Arc<dyn VhciAttachment>> {
            // `usbip-win2` is a kernel WSK client: bind a local 127.0.0.1 ephemeral USB/IP server
            // socket and run `DeviceIoControl(PLUGIN_HARDWARE_ONCE)` concurrently with
            // `accept() + OP_REQ_IMPORT/OP_REP_IMPORT` so neither side deadlocks.
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let local_port = listener.local_addr()?.port();
            let desc = dev.clone();
            let bus_id = if desc.bus_id.is_empty() {
                "1-1".to_owned()
            } else {
                desc.bus_id.clone()
            };

            let ioctl_bus_id = bus_id.clone();
            let ioctl_task = tokio::task::spawn_blocking(move || -> Result<(usize, i32)> {
                let handle = open_vhci_handle()?;
                let mut req = PluginHardwareIoctl {
                    size: mem::size_of::<PluginHardwareIoctl>() as u32,
                    port: 0,
                    location_hash: 0,
                    config: ImportedDeviceConfig {
                        location: ImportedDeviceLocation {
                            busid: [0u8; USBIP_BUS_ID_SIZE],
                            service: [0u8; NI_MAXSERV],
                            host: [0u8; NI_MAXHOST],
                        },
                        serial: [0u8; SERIAL_BUFSZ],
                        wsk_events: 1,
                    },
                };
                copy_cstr(&mut req.config.location.busid, &ioctl_bus_id);
                copy_cstr(&mut req.config.location.service, &local_port.to_string());
                copy_cstr(&mut req.config.location.host, "127.0.0.1");

                let mut returned: DWORD = 0;
                let mut ok = unsafe {
                    DeviceIoControl(
                        handle,
                        IOCTL_USBIP_VHCI_PLUGIN_HARDWARE_ONCE,
                        &mut req as *mut _ as *mut c_void,
                        mem::size_of::<PluginHardwareIoctl>() as DWORD,
                        &mut req as *mut _ as *mut c_void,
                        mem::size_of::<PluginHardwareIoctl>() as DWORD,
                        &mut returned,
                        ptr::null_mut(),
                    )
                };
                if ok == FALSE {
                    // Fallback to `PLUGIN_HARDWARE` (0x800) for older usbip-win2 builds.
                    ok = unsafe {
                        DeviceIoControl(
                            handle,
                            IOCTL_USBIP_VHCI_PLUGIN_HARDWARE,
                            &mut req as *mut _ as *mut c_void,
                            mem::size_of::<PluginHardwareIoctl>() as DWORD,
                            &mut req as *mut _ as *mut c_void,
                            mem::size_of::<PluginHardwareIoctl>() as DWORD,
                            &mut returned,
                            ptr::null_mut(),
                        )
                    };
                }
                if ok == FALSE || req.port <= 0 {
                    let err = std::io::Error::last_os_error();
                    unsafe { CloseHandle(handle) };
                    bail!(
                        "usbip-win2 IOCTL_PLUGIN_HARDWARE failed (port={}): {}",
                        req.port,
                        err
                    );
                }
                Ok((handle as usize, req.port))
            });

            let accept_task = async move {
                let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept())
                    .await
                    .map_err(|_| anyhow!("Timed out waiting for usbip-win2 WSK connection"))??;
                stream.set_nodelay(true)?;
                timeout(
                    Duration::from_secs(5),
                    serve_import_handshake(&mut stream, &desc),
                )
                .await
                .map_err(|_| anyhow!("Timed out during usbip-win2 OP_REQ_IMPORT handshake"))??;
                Ok::<_, anyhow::Error>(stream)
            };

            let (ioctl_res, stream_res) = tokio::join!(ioctl_task, accept_task);
            let (raw_handle, rhport) = match ioctl_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => return Err(e),
                Err(e) => bail!("usbip-win2 IOCTL task panicked: {}", e),
            };
            let stream = match stream_res {
                Ok(s) => s,
                Err(e) => {
                    let h = raw_handle as HANDLE;
                    plugout_port(h, rhport);
                    unsafe { CloseHandle(h) };
                    return Err(e);
                }
            };

            let (read_half, write_half) = stream.into_split();
            Ok(Arc::new(WindowsVhciAttachment {
                rhport: rhport as u32,
                handle: raw_handle as HANDLE,
                reader: TokioMutex::new((
                    read_half,
                    UsbIpDecoder::new(),
                    BytesMut::with_capacity(64 * 1024),
                )),
                writer: TokioMutex::new(write_half),
                detached: AtomicBool::new(false),
            }))
        }
    }

    struct WindowsVhciAttachment {
        rhport: u32,
        handle: HANDLE,
        reader: TokioMutex<(OwnedReadHalf, UsbIpDecoder, BytesMut)>,
        writer: TokioMutex<OwnedWriteHalf>,
        detached: AtomicBool,
    }

    unsafe impl Send for WindowsVhciAttachment {}
    unsafe impl Sync for WindowsVhciAttachment {}

    impl WindowsVhciAttachment {
        fn unplug_and_close(&self) {
            if self.detached.swap(true, Ordering::SeqCst) {
                return;
            }
            plugout_port(self.handle, self.rhport as i32);
            unsafe {
                CloseHandle(self.handle);
            }
            log::info!("Unplugged Windows usbip-win2 virtual USB port {}", self.rhport);
        }
    }

    impl Drop for WindowsVhciAttachment {
        fn drop(&mut self) {
            self.unplug_and_close();
        }
    }

    #[async_trait]
    impl VhciAttachment for WindowsVhciAttachment {
        fn rhport(&self) -> u32 {
            self.rhport
        }

        async fn recv_from_host(&self) -> Result<Option<UsbIpPacket>> {
            if self.detached.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let mut guard = self.reader.lock().await;
            let (read_half, decoder, buf) = &mut *guard;
            read_packet(read_half, decoder, buf).await
        }

        async fn send_to_host(&self, pkt: UsbIpPacket) -> Result<()> {
            if self.detached.load(Ordering::SeqCst) {
                bail!("Windows VHCI port {} already detached", self.rhport);
            }
            let mut writer = self.writer.lock().await;
            write_packet(&mut *writer, &pkt).await
        }

        async fn detach(&self) {
            self.unplug_and_close();
        }
    }
}

// ============================================================================
// In-memory Mock VHCI backend for deterministic end-to-end tests
// ============================================================================

/// Test-side handle representing the controlled OS USB stack talking to a virtual port.
pub struct MockHostPort {
    pub rhport: u32,
    pub device: UsbDeviceDescriptor,
    pub cmd_tx: mpsc::UnboundedSender<UsbIpPacket>,
    pub ret_rx: mpsc::UnboundedReceiver<UsbIpPacket>,
}

pub struct MockVhciBackend {
    next_port: AtomicU32,
    detached_count: Arc<AtomicUsize>,
    attached_tx: Mutex<Option<mpsc::UnboundedSender<MockHostPort>>>,
}

impl MockVhciBackend {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<MockHostPort>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Self {
                next_port: AtomicU32::new(0),
                detached_count: Arc::new(AtomicUsize::new(0)),
                attached_tx: Mutex::new(Some(tx)),
            },
            rx,
        )
    }

    pub fn detached_count(&self) -> usize {
        self.detached_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl VhciBackend for MockVhciBackend {
    fn backend_name(&self) -> &'static str {
        "mock-vhci"
    }

    fn is_available(&self) -> bool {
        true
    }

    async fn attach(&self, dev: &UsbDeviceDescriptor) -> Result<Arc<dyn VhciAttachment>> {
        let rhport = self.next_port.fetch_add(1, Ordering::SeqCst);
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ret_tx, ret_rx) = mpsc::unbounded_channel();
        let host_port = MockHostPort {
            rhport,
            device: dev.clone(),
            cmd_tx,
            ret_rx,
        };
        if let Some(tx) = self
            .attached_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            tx.send(host_port)
                .map_err(|_| anyhow!("MockVhciBackend receiver dropped"))?;
        }
        Ok(Arc::new(MockVhciAttachment {
            rhport,
            cmd_rx: tokio::sync::Mutex::new(cmd_rx),
            ret_tx,
            detached_count: self.detached_count.clone(),
            detached: AtomicBool::new(false),
        }))
    }
}

struct MockVhciAttachment {
    rhport: u32,
    cmd_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<UsbIpPacket>>,
    ret_tx: mpsc::UnboundedSender<UsbIpPacket>,
    detached_count: Arc<AtomicUsize>,
    detached: AtomicBool,
}

impl MockVhciAttachment {
    fn mark_detached(&self) {
        if !self.detached.swap(true, Ordering::SeqCst) {
            self.detached_count.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Drop for MockVhciAttachment {
    fn drop(&mut self) {
        self.mark_detached();
    }
}

#[async_trait]
impl VhciAttachment for MockVhciAttachment {
    fn rhport(&self) -> u32 {
        self.rhport
    }

    async fn recv_from_host(&self) -> Result<Option<UsbIpPacket>> {
        let mut rx = self.cmd_rx.lock().await;
        Ok(rx.recv().await)
    }

    async fn send_to_host(&self, pkt: UsbIpPacket) -> Result<()> {
        self.ret_tx
            .send(pkt)
            .map_err(|_| anyhow!("MockHostPort receiver closed"))
    }

    async fn detach(&self) {
        self.mark_detached();
    }
}
