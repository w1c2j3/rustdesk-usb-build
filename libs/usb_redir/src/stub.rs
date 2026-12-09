use crate::{
    protocol::{
        CmdSubmit, IsoPacketDescriptor, RetSubmit, UsbIpHeaderBasic, USBIP_DIR_IN, USBIP_DIR_OUT,
        USBIP_NON_ISO_PACKETS, USBIP_RET_SUBMIT,
    },
    UsbDeviceDescriptor, UsbDeviceSpeed, UsbInterfaceDescriptor,
};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use bytes::Bytes;
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::Notify;

#[async_trait]
pub trait UsbDeviceHandle: Send + Sync {
    async fn submit_urb(&self, cmd: CmdSubmit) -> Result<RetSubmit>;
    async fn unlink_urb(&self, seqnum: u32) -> i32;
    async fn close(&self);
}

#[async_trait]
pub trait UsbStubBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn is_available(&self) -> bool;
    fn list_devices(&self) -> Result<Vec<UsbDeviceDescriptor>>;
    async fn open_device(&self, bus_id: &str) -> Result<Arc<dyn UsbDeviceHandle>>;
}

pub fn default_stub_backend() -> Arc<dyn UsbStubBackend> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(linux_usbfs::LinuxUsbfsBackend)
    }
    #[cfg(target_os = "windows")]
    {
        Arc::new(windows_usbdk::WindowsUsbDkBackend)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Arc::new(UnsupportedStubBackend)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
struct UnsupportedStubBackend;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[async_trait]
impl UsbStubBackend for UnsupportedStubBackend {
    fn backend_name(&self) -> &'static str {
        "unsupported"
    }
    fn is_available(&self) -> bool {
        false
    }
    fn list_devices(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        Ok(Vec::new())
    }
    async fn open_device(&self, _bus_id: &str) -> Result<Arc<dyn UsbDeviceHandle>> {
        bail!("USB redirection stub is not supported on this platform")
    }
}

// ============================================================================
// Linux pure-Rust sysfs + async `usbfs` (`SUBMITURB` / `REAPURBNDELAY` / `DISCARDURB`)
// ============================================================================
#[cfg(target_os = "linux")]
pub mod linux_usbfs {
    use super::*;
    use std::{
        fs::{self, File, OpenOptions},
        mem,
        os::unix::io::{AsRawFd, RawFd},
        path::Path,
        thread,
    };
    use tokio::sync::oneshot;

    const USBDEVFS_MAGIC: u32 = b'U' as u32;
    const IOC_NONE: u32 = 0;
    const IOC_WRITE: u32 = 1;
    const IOC_READ: u32 = 2;

    const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> libc::Ioctl {
        ((dir << 30) | ((size as u32) << 16) | (ty << 8) | nr) as libc::Ioctl
    }

    const USBDEVFS_URB_TYPE_ISO: u8 = 0;
    const USBDEVFS_URB_TYPE_INTERRUPT: u8 = 1;
    const USBDEVFS_URB_TYPE_CONTROL: u8 = 2;
    const USBDEVFS_URB_TYPE_BULK: u8 = 3;

    const USBDEVFS_URB_ISO_ASAP: u32 = 0x02;

    #[repr(C)]
    struct UsbdevfsSetInterface {
        interface: libc::c_uint,
        altsetting: libc::c_uint,
    }

    #[repr(C)]
    struct UsbdevfsIoctl {
        ifno: libc::c_int,
        ioctl_code: libc::c_int,
        data: *mut libc::c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct UsbdevfsIsoPacketDesc {
        length: libc::c_uint,
        actual_length: libc::c_uint,
        status: libc::c_uint,
    }

    #[repr(C)]
    struct UsbdevfsUrb {
        urb_type: u8,
        endpoint: u8,
        status: libc::c_int,
        flags: libc::c_uint,
        buffer: *mut libc::c_void,
        buffer_length: libc::c_int,
        actual_length: libc::c_int,
        start_frame: libc::c_int,
        number_of_packets: libc::c_int,
        error_count: libc::c_int,
        signr: libc::c_uint,
        usercontext: *mut libc::c_void,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(mem::size_of::<UsbdevfsUrb>() == 56);
        assert!(mem::size_of::<UsbdevfsIsoPacketDesc>() == 12);
    };

    fn ioctl_setinterface() -> libc::Ioctl {
        ioc(
            IOC_READ,
            USBDEVFS_MAGIC,
            4,
            mem::size_of::<UsbdevfsSetInterface>(),
        )
    }

    fn ioctl_setconfiguration() -> libc::Ioctl {
        ioc(IOC_READ, USBDEVFS_MAGIC, 5, mem::size_of::<libc::c_uint>())
    }

    fn ioctl_submiturb() -> libc::Ioctl {
        ioc(IOC_READ, USBDEVFS_MAGIC, 10, mem::size_of::<UsbdevfsUrb>())
    }

    fn ioctl_discardurb() -> libc::Ioctl {
        ioc(IOC_NONE, USBDEVFS_MAGIC, 11, 0)
    }

    fn ioctl_reapurbndelay() -> libc::Ioctl {
        ioc(
            IOC_WRITE,
            USBDEVFS_MAGIC,
            13,
            mem::size_of::<*mut libc::c_void>(),
        )
    }

    fn ioctl_claiminterface() -> libc::Ioctl {
        ioc(IOC_READ, USBDEVFS_MAGIC, 15, mem::size_of::<libc::c_uint>())
    }

    fn ioctl_releaseinterface() -> libc::Ioctl {
        ioc(IOC_READ, USBDEVFS_MAGIC, 16, mem::size_of::<libc::c_uint>())
    }

    fn ioctl_wrapper() -> libc::Ioctl {
        ioc(
            IOC_READ | IOC_WRITE,
            USBDEVFS_MAGIC,
            18,
            mem::size_of::<UsbdevfsIoctl>(),
        )
    }

    fn ioctl_clear_halt() -> libc::Ioctl {
        ioc(IOC_READ, USBDEVFS_MAGIC, 21, mem::size_of::<libc::c_uint>())
    }

    const USBDEVFS_DISCONNECT: libc::c_int = ioc(IOC_NONE, USBDEVFS_MAGIC, 22, 0) as libc::c_int;
    const USBDEVFS_CONNECT: libc::c_int = ioc(IOC_NONE, USBDEVFS_MAGIC, 23, 0) as libc::c_int;

    fn read_sysfs_string(dir: &Path, name: &str) -> String {
        fs::read_to_string(dir.join(name))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    }

    fn read_sysfs_hex_u16(dir: &Path, name: &str) -> Option<u16> {
        let s = fs::read_to_string(dir.join(name)).ok()?;
        u16::from_str_radix(s.trim(), 16).ok()
    }

    fn read_sysfs_hex_u8(dir: &Path, name: &str) -> u8 {
        fs::read_to_string(dir.join(name))
            .ok()
            .and_then(|s| u8::from_str_radix(s.trim(), 16).ok())
            .unwrap_or(0)
    }

    fn read_sysfs_dec_u32(dir: &Path, name: &str) -> Option<u32> {
        let s = fs::read_to_string(dir.join(name)).ok()?;
        s.trim().parse::<u32>().ok()
    }

    fn read_sysfs_dec_u8(dir: &Path, name: &str) -> u8 {
        fs::read_to_string(dir.join(name))
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(0)
    }

    fn discover_sysfs_endpoint_types(dev_dir: &Path, bus_id: &str) -> HashMap<u8, u8> {
        let mut map = HashMap::new();
        let prefix = format!("{bus_id}:");
        let Ok(entries) = fs::read_dir(dev_dir) else {
            return map;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with(&prefix) {
                continue;
            }
            let Ok(sub_entries) = fs::read_dir(entry.path()) else {
                continue;
            };
            for sub in sub_entries.flatten() {
                let sname = sub.file_name();
                if !sname.to_string_lossy().starts_with("ep_") {
                    continue;
                }
                let ep_path = sub.path();
                let addr = read_sysfs_hex_u8(&ep_path, "bEndpointAddress");
                let ty = read_sysfs_string(&ep_path, "type");
                let urb_ty = match ty.as_str() {
                    "Iso" | "Isochronous" => USBDEVFS_URB_TYPE_ISO,
                    "Interrupt" => USBDEVFS_URB_TYPE_INTERRUPT,
                    "Control" => USBDEVFS_URB_TYPE_CONTROL,
                    _ => USBDEVFS_URB_TYPE_BULK,
                };
                if addr != 0 {
                    map.insert(addr, urb_ty);
                }
            }
        }
        map
    }

    fn parse_sysfs_device(path: &Path, bus_id: &str) -> Option<UsbDeviceDescriptor> {
        let vendor_id = read_sysfs_hex_u16(path, "idVendor")?;
        let product_id = read_sysfs_hex_u16(path, "idProduct")?;
        let busnum = read_sysfs_dec_u32(path, "busnum")?;
        let devnum = read_sysfs_dec_u32(path, "devnum")?;
        let device_class = read_sysfs_hex_u8(path, "bDeviceClass");
        if device_class == crate::safety::USB_CLASS_HUB {
            return None;
        }
        let speed = UsbDeviceSpeed::from_sysfs_str(&read_sysfs_string(path, "speed"));
        let bcd_device = read_sysfs_hex_u16(path, "bcdDevice").unwrap_or(0);
        let device_subclass = read_sysfs_hex_u8(path, "bDeviceSubClass");
        let device_protocol = read_sysfs_hex_u8(path, "bDeviceProtocol");
        let configuration_value = read_sysfs_dec_u8(path, "bConfigurationValue");
        let num_configurations = read_sysfs_dec_u8(path, "bNumConfigurations");
        let num_interfaces = read_sysfs_dec_u8(path, "bNumInterfaces");

        let mut interfaces = Vec::new();
        let prefix = format!("{bus_id}:");
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with(&prefix) {
                    let p = entry.path();
                    interfaces.push(UsbInterfaceDescriptor {
                        interface_class: read_sysfs_hex_u8(&p, "bInterfaceClass"),
                        interface_subclass: read_sysfs_hex_u8(&p, "bInterfaceSubClass"),
                        interface_protocol: read_sysfs_hex_u8(&p, "bInterfaceProtocol"),
                    });
                }
            }
        }

        Some(UsbDeviceDescriptor {
            bus_id: bus_id.to_owned(),
            busnum,
            devnum,
            speed,
            vendor_id,
            product_id,
            bcd_device,
            device_class,
            device_subclass,
            device_protocol,
            configuration_value,
            num_configurations,
            num_interfaces: num_interfaces.max(interfaces.len() as u8),
            interfaces,
            manufacturer: read_sysfs_string(path, "manufacturer"),
            product: read_sysfs_string(path, "product"),
            serial_number: read_sysfs_string(path, "serial"),
        })
    }

    fn last_neg_errno() -> i32 {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        -code
    }

    /// Heap-allocated URB kept pinned until the Linux kernel returns its pointer from
    /// `USBDEVFS_REAPURBNDELAY` (or `usbfs` fd is closed).
    struct InflightLinuxUrb {
        header: UsbIpHeaderBasic,
        urb_type: u8,
        is_in: bool,
        iso_count: usize,
        iso_offsets: Vec<u32>,
        data_buf: Vec<u8>,
        /// 8-byte-aligned backing store for `UsbdevfsUrb` + trailing `UsbdevfsIsoPacketDesc[]`.
        urb_words: Vec<u64>,
        tx: Option<oneshot::Sender<RetSubmit>>,
        unlinked: bool,
    }

    // SAFETY: Ownership is strictly serialized by `InflightState`'s mutex and kernel submission/reap.
    unsafe impl Send for InflightLinuxUrb {}

    #[derive(Default)]
    struct InflightState {
        by_ptr: HashMap<usize, Box<InflightLinuxUrb>>,
        seq_to_ptr: HashMap<u32, usize>,
    }

    fn complete_inflight_urb(mut item: Box<InflightLinuxUrb>, override_status: Option<i32>) {
        let urb_ref = unsafe { &*(item.urb_words.as_ptr() as *const UsbdevfsUrb) };
        let status = if let Some(st) = override_status {
            st
        } else if item.unlinked && urb_ref.status == -libc::ENOENT {
            -libc::ECONNRESET
        } else {
            urb_ref.status
        };
        let actual_raw = urb_ref.actual_length.max(0) as usize;
        let start_frame = urb_ref.start_frame.max(0) as u32;
        let error_count = urb_ref.error_count.max(0) as u32;

        let mut iso_descriptors = Vec::new();
        let (actual_length, transfer_buffer) = if item.urb_type == USBDEVFS_URB_TYPE_ISO {
            let desc_ptr = unsafe {
                (item.urb_words.as_ptr() as *const u8).add(mem::size_of::<UsbdevfsUrb>())
                    as *const UsbdevfsIsoPacketDesc
            };
            let descs = unsafe { std::slice::from_raw_parts(desc_ptr, item.iso_count) };
            let mut packed_in = Vec::new();
            let mut total_actual = 0u32;
            for (i, d) in descs.iter().enumerate() {
                let offset = item.iso_offsets.get(i).copied().unwrap_or(0);
                iso_descriptors.push(IsoPacketDescriptor {
                    offset,
                    length: d.length,
                    actual_length: d.actual_length,
                    status: d.status,
                });
                total_actual = total_actual.saturating_add(d.actual_length);
                if item.is_in && d.actual_length > 0 {
                    let start = offset as usize;
                    let end = start.saturating_add(d.actual_length as usize).min(item.data_buf.len());
                    if start < end {
                        packed_in.extend_from_slice(&item.data_buf[start..end]);
                    }
                }
            }
            if item.is_in {
                (packed_in.len() as u32, Bytes::from(packed_in))
            } else {
                (total_actual, Bytes::new())
            }
        } else if item.urb_type == USBDEVFS_URB_TYPE_CONTROL {
            let avail = item.data_buf.len().saturating_sub(8);
            let actual = actual_raw.min(avail);
            let buf = if item.is_in && status == 0 {
                Bytes::copy_from_slice(&item.data_buf[8..8 + actual])
            } else {
                Bytes::new()
            };
            (if status == 0 { actual as u32 } else { 0 }, buf)
        } else {
            let actual = actual_raw.min(item.data_buf.len());
            let buf = if item.is_in && status == 0 {
                item.data_buf.truncate(actual);
                Bytes::from(item.data_buf)
            } else {
                Bytes::new()
            };
            (if status == 0 { actual as u32 } else { 0 }, buf)
        };

        let ret = RetSubmit {
            header: item.header,
            status,
            actual_length,
            start_frame,
            number_of_packets: if item.iso_count > 0 {
                item.iso_count as u32
            } else {
                0
            },
            error_count,
            transfer_buffer,
            iso_descriptors,
        };
        if let Some(tx) = item.tx.take() {
            let _ = tx.send(ret);
        }
    }

    fn run_usbfs_reaper(fd: RawFd, stop_read_fd: RawFd, inflight: Arc<Mutex<InflightState>>) {
        let mut fds = [
            libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            },
            libc::pollfd {
                fd: stop_read_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            fds[0].revents = 0;
            fds[1].revents = 0;
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if rc < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EINTR {
                    continue;
                }
                break;
            }
            if (fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                break;
            }
            if (fds[0].revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL))
                != 0
            {
                loop {
                    let mut reaped: *mut libc::c_void = std::ptr::null_mut();
                    let r = unsafe { libc::ioctl(fd, ioctl_reapurbndelay(), &mut reaped) };
                    if r < 0 {
                        let errno = std::io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EIO);
                        if errno == libc::EAGAIN {
                            break;
                        }
                        if errno == libc::ENODEV || errno == libc::EBADF {
                            let leftover: Vec<Box<InflightLinuxUrb>> = {
                                let mut st = inflight.lock().unwrap_or_else(|e| e.into_inner());
                                st.seq_to_ptr.clear();
                                st.by_ptr.drain().map(|(_, v)| v).collect()
                            };
                            for item in leftover {
                                complete_inflight_urb(item, Some(-libc::ENODEV));
                            }
                            return;
                        }
                        break;
                    }
                    if reaped.is_null() {
                        break;
                    }
                    let removed = {
                        let mut st = inflight.lock().unwrap_or_else(|e| e.into_inner());
                        let key = reaped as usize;
                        if let Some(item) = st.by_ptr.remove(&key) {
                            st.seq_to_ptr.remove(&item.header.seqnum);
                            Some(item)
                        } else {
                            None
                        }
                    };
                    if let Some(item) = removed {
                        complete_inflight_urb(item, None);
                    }
                }
            }
        }
    }

    pub struct LinuxUsbfsBackend;

    #[async_trait]
    impl UsbStubBackend for LinuxUsbfsBackend {
        fn backend_name(&self) -> &'static str {
            "linux-usbfs"
        }

        fn is_available(&self) -> bool {
            Path::new("/sys/bus/usb/devices").is_dir() && Path::new("/dev/bus/usb").is_dir()
        }

        fn list_devices(&self) -> Result<Vec<UsbDeviceDescriptor>> {
            let root = Path::new("/sys/bus/usb/devices");
            if !root.is_dir() {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for entry in fs::read_dir(root)?.flatten() {
                let name = entry.file_name();
                let bus_id = name.to_string_lossy();
                if bus_id.contains(':') || bus_id.starts_with("usb") {
                    continue;
                }
                if let Some(dev) = parse_sysfs_device(&entry.path(), &bus_id) {
                    out.push(dev);
                }
            }
            out.sort_by(|a, b| a.bus_id.cmp(&b.bus_id));
            Ok(out)
        }

        async fn open_device(&self, bus_id: &str) -> Result<Arc<dyn UsbDeviceHandle>> {
            let bus_id_owned = bus_id.to_owned();
            tokio::task::spawn_blocking(move || -> Result<Arc<dyn UsbDeviceHandle>> {
                let sys_path = Path::new("/sys/bus/usb/devices").join(&bus_id_owned);
                let desc = parse_sysfs_device(&sys_path, &bus_id_owned)
                    .ok_or_else(|| anyhow!("USB device {} not found in sysfs", bus_id_owned))?;
                let ep_types = discover_sysfs_endpoint_types(&sys_path, &bus_id_owned);
                let dev_path = format!("/dev/bus/usb/{:03}/{:03}", desc.busnum, desc.devnum);
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&dev_path)
                    .map_err(|e| {
                        anyhow!(
                            "Failed to open {} (check udev permissions): {}",
                            dev_path,
                            e
                        )
                    })?;
                let fd = file.as_raw_fd();
                let mut detached_ifaces = Vec::new();
                let mut claimed_ifaces = Vec::new();
                let iface_count = desc.num_interfaces.max(1);
                for ifno in 0..iface_count {
                    let mut disconnect = UsbdevfsIoctl {
                        ifno: ifno as libc::c_int,
                        ioctl_code: USBDEVFS_DISCONNECT,
                        data: std::ptr::null_mut(),
                    };
                    let rc = unsafe { libc::ioctl(fd, ioctl_wrapper(), &mut disconnect) };
                    if rc == 0 {
                        detached_ifaces.push(ifno as u32);
                    }
                    let mut ifno_u32: libc::c_uint = ifno as libc::c_uint;
                    let claim_rc =
                        unsafe { libc::ioctl(fd, ioctl_claiminterface(), &mut ifno_u32) };
                    if claim_rc == 0 {
                        claimed_ifaces.push(ifno as u32);
                    } else {
                        log::warn!(
                            "usbfs claim interface {} on {} failed: {}",
                            ifno,
                            bus_id_owned,
                            std::io::Error::last_os_error()
                        );
                    }
                }

                let mut pipe_fds = [0 as libc::c_int; 2];
                if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
                    bail!(
                        "Failed to create usbfs shutdown pipe: {}",
                        std::io::Error::last_os_error()
                    );
                }
                let stop_read_fd = pipe_fds[0];
                let stop_write_fd = pipe_fds[1];

                let inflight = Arc::new(Mutex::new(InflightState::default()));
                let reaper_inflight = inflight.clone();
                let reaper_name = format!("usb-reap-{}", bus_id_owned);
                let reaper = thread::Builder::new()
                    .name(reaper_name)
                    .spawn(move || run_usbfs_reaper(fd, stop_read_fd, reaper_inflight))
                    .map_err(|e| {
                        unsafe {
                            libc::close(stop_read_fd);
                            libc::close(stop_write_fd);
                        }
                        anyhow!("Failed to spawn usbfs reaper thread: {}", e)
                    })?;

                Ok(Arc::new(LinuxUsbfsHandle {
                    bus_id: bus_id_owned,
                    file: Mutex::new(Some(file)),
                    fd,
                    iface_count,
                    ep_types: Arc::new(Mutex::new(ep_types)),
                    claimed_ifaces: Arc::new(Mutex::new(claimed_ifaces)),
                    detached_ifaces: Arc::new(Mutex::new(detached_ifaces)),
                    inflight,
                    stop_read_fd,
                    stop_write_fd,
                    reaper: Mutex::new(Some(reaper)),
                    closed: AtomicBool::new(false),
                }))
            })
            .await
            .map_err(|e| anyhow!("usbfs open task failed: {}", e))?
        }
    }

    struct LinuxUsbfsHandle {
        bus_id: String,
        file: Mutex<Option<File>>,
        fd: RawFd,
        iface_count: u8,
        ep_types: Arc<Mutex<HashMap<u8, u8>>>,
        claimed_ifaces: Arc<Mutex<Vec<u32>>>,
        detached_ifaces: Arc<Mutex<Vec<u32>>>,
        inflight: Arc<Mutex<InflightState>>,
        stop_read_fd: RawFd,
        stop_write_fd: RawFd,
        reaper: Mutex<Option<thread::JoinHandle<()>>>,
        closed: AtomicBool,
    }

    impl LinuxUsbfsHandle {
        fn release_and_reattach(&self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            // 1. Discard all in-flight URBs while fd is still open.
            {
                let st = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                for &ptr_key in st.by_ptr.keys() {
                    unsafe {
                        let _ = libc::ioctl(self.fd, ioctl_discardurb(), ptr_key as *mut libc::c_void);
                    }
                }
            }
            // 2. Wake & join the reaper thread.
            let byte: u8 = 1;
            unsafe {
                let _ = libc::write(self.stop_write_fd, &byte as *const u8 as *const libc::c_void, 1);
            }
            if let Some(handle) = self.reaper.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = handle.join();
            }
            unsafe {
                libc::close(self.stop_read_fd);
                libc::close(self.stop_write_fd);
            }

            // 3. Release claimed interfaces and reconnect kernel drivers, then close `File`
            //    BEFORE dropping any leftover un-reaped URB buffers so the kernel can never
            //    touch freed memory.
            {
                let mut file_guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(file) = file_guard.take() {
                    let fd = file.as_raw_fd();
                    let claimed = {
                        let mut g = self
                            .claimed_ifaces
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        mem::take(&mut *g)
                    };
                    for ifno in claimed {
                        let mut ifno_u32: libc::c_uint = ifno;
                        unsafe {
                            let _ = libc::ioctl(fd, ioctl_releaseinterface(), &mut ifno_u32);
                        }
                    }
                    let detached = {
                        let mut g = self
                            .detached_ifaces
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        mem::take(&mut *g)
                    };
                    for ifno in detached {
                        let mut reconnect = UsbdevfsIoctl {
                            ifno: ifno as libc::c_int,
                            ioctl_code: USBDEVFS_CONNECT,
                            data: std::ptr::null_mut(),
                        };
                        unsafe {
                            let _ = libc::ioctl(fd, ioctl_wrapper(), &mut reconnect);
                        }
                    }
                    drop(file);
                }
            }

            let leftover: Vec<Box<InflightLinuxUrb>> = {
                let mut st = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                st.seq_to_ptr.clear();
                st.by_ptr.drain().map(|(_, v)| v).collect()
            };
            for item in leftover {
                complete_inflight_urb(item, Some(-libc::ENODEV));
            }
            log::info!("Released local USB device {}", self.bus_id);
        }

        fn handle_special_control(&self, cmd: &CmdSubmit) -> Option<RetSubmit> {
            let bm_request_type = cmd.setup[0];
            let b_request = cmd.setup[1];
            let w_value = u16::from_le_bytes([cmd.setup[2], cmd.setup[3]]);
            let w_index = u16::from_le_bytes([cmd.setup[4], cmd.setup[5]]);
            let ret_header = UsbIpHeaderBasic {
                command: USBIP_RET_SUBMIT,
                seqnum: cmd.header.seqnum,
                devid: cmd.header.devid,
                direction: cmd.header.direction,
                ep: cmd.header.ep,
            };

            // SET_CONFIGURATION: release claimed interfaces first to avoid -EBUSY, then re-claim.
            if bm_request_type == 0x00 && b_request == 0x09 {
                let mut claimed = self
                    .claimed_ifaces
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for &ifno in claimed.iter() {
                    let mut ifno_u32: libc::c_uint = ifno;
                    unsafe {
                        let _ = libc::ioctl(self.fd, ioctl_releaseinterface(), &mut ifno_u32);
                    }
                }
                claimed.clear();
                let mut cfg: libc::c_uint = w_value as libc::c_uint;
                let rc = unsafe { libc::ioctl(self.fd, ioctl_setconfiguration(), &mut cfg) };
                let err_status = if rc < 0 { last_neg_errno() } else { 0 };
                let mut detached = self
                    .detached_ifaces
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for ifno in 0..self.iface_count {
                    let mut disconnect = UsbdevfsIoctl {
                        ifno: ifno as libc::c_int,
                        ioctl_code: USBDEVFS_DISCONNECT,
                        data: std::ptr::null_mut(),
                    };
                    if unsafe { libc::ioctl(self.fd, ioctl_wrapper(), &mut disconnect) } == 0
                        && !detached.contains(&(ifno as u32))
                    {
                        detached.push(ifno as u32);
                    }
                    let mut ifno_u32: libc::c_uint = ifno as libc::c_uint;
                    if unsafe { libc::ioctl(self.fd, ioctl_claiminterface(), &mut ifno_u32) } == 0 {
                        claimed.push(ifno as u32);
                    }
                }
                // Refresh endpoint types from sysfs after configuration change.
                let sys_path = Path::new("/sys/bus/usb/devices").join(&self.bus_id);
                let refreshed = discover_sysfs_endpoint_types(&sys_path, &self.bus_id);
                if !refreshed.is_empty() {
                    *self.ep_types.lock().unwrap_or_else(|e| e.into_inner()) = refreshed;
                }
                return Some(RetSubmit {
                    header: ret_header,
                    status: err_status,
                    actual_length: 0,
                    start_frame: 0,
                    number_of_packets: 0,
                    error_count: 0,
                    transfer_buffer: Bytes::new(),
                    iso_descriptors: Vec::new(),
                });
            }

            if bm_request_type == 0x01 && b_request == 0x0B {
                let mut req = UsbdevfsSetInterface {
                    interface: w_index as libc::c_uint,
                    altsetting: w_value as libc::c_uint,
                };
                let rc = unsafe { libc::ioctl(self.fd, ioctl_setinterface(), &mut req) };
                return Some(RetSubmit {
                    header: ret_header,
                    status: if rc < 0 { last_neg_errno() } else { 0 },
                    actual_length: 0,
                    start_frame: 0,
                    number_of_packets: 0,
                    error_count: 0,
                    transfer_buffer: Bytes::new(),
                    iso_descriptors: Vec::new(),
                });
            }

            if bm_request_type == 0x02 && b_request == 0x01 && w_value == 0 {
                let mut ep_halt: libc::c_uint = w_index as libc::c_uint;
                let rc = unsafe { libc::ioctl(self.fd, ioctl_clear_halt(), &mut ep_halt) };
                return Some(RetSubmit {
                    header: ret_header,
                    status: if rc < 0 { last_neg_errno() } else { 0 },
                    actual_length: 0,
                    start_frame: 0,
                    number_of_packets: 0,
                    error_count: 0,
                    transfer_buffer: Bytes::new(),
                    iso_descriptors: Vec::new(),
                });
            }

            None
        }
    }

    impl Drop for LinuxUsbfsHandle {
        fn drop(&mut self) {
            self.release_and_reattach();
        }
    }

    #[async_trait]
    impl UsbDeviceHandle for LinuxUsbfsHandle {
        async fn submit_urb(&self, cmd: CmdSubmit) -> Result<RetSubmit> {
            if self.closed.load(Ordering::SeqCst) {
                bail!("USB device {} already closed", self.bus_id);
            }
            let ep_num = (cmd.header.ep & 0x0F) as u8;
            if ep_num == 0 {
                if let Some(special) = self.handle_special_control(&cmd) {
                    return Ok(special);
                }
            }

            let iso_count = if cmd.number_of_packets == 0
                || cmd.number_of_packets == USBIP_NON_ISO_PACKETS
            {
                0usize
            } else {
                cmd.iso_descriptors.len()
            };

            let (urb_type, is_in, ep_addr, data_buf, iso_offsets) = if ep_num == 0 {
                let is_in =
                    (cmd.setup[0] & 0x80) != 0 || cmd.header.direction == USBIP_DIR_IN;
                let w_length = u16::from_le_bytes([cmd.setup[6], cmd.setup[7]]) as usize;
                let mut buf = vec![0u8; 8 + w_length];
                buf[..8].copy_from_slice(&cmd.setup);
                if !is_in {
                    let copy_len = cmd.transfer_buffer.len().min(w_length);
                    buf[8..8 + copy_len].copy_from_slice(&cmd.transfer_buffer[..copy_len]);
                }
                (USBDEVFS_URB_TYPE_CONTROL, is_in, 0u8, buf, Vec::new())
            } else {
                let is_in = cmd.header.direction == USBIP_DIR_IN;
                let ep_addr = ep_num | if is_in { 0x80 } else { 0x00 };
                let urb_type = if iso_count > 0 {
                    USBDEVFS_URB_TYPE_ISO
                } else {
                    self.ep_types
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&ep_addr)
                        .copied()
                        .unwrap_or(USBDEVFS_URB_TYPE_BULK)
                };
                let iso_offsets: Vec<u32> = cmd.iso_descriptors.iter().map(|d| d.offset).collect();
                let buf = if is_in {
                    vec![0u8; cmd.transfer_buffer_length as usize]
                } else {
                    cmd.transfer_buffer.to_vec()
                };
                (urb_type, is_in, ep_addr, buf, iso_offsets)
            };

            let total_urb_bytes =
                mem::size_of::<UsbdevfsUrb>() + iso_count * mem::size_of::<UsbdevfsIsoPacketDesc>();
            let word_len = (total_urb_bytes + 7) / 8;
            let urb_words = vec![0u64; word_len];

            let (tx, rx) = oneshot::channel();
            let mut item = Box::new(InflightLinuxUrb {
                header: UsbIpHeaderBasic {
                    command: USBIP_RET_SUBMIT,
                    seqnum: cmd.header.seqnum,
                    devid: cmd.header.devid,
                    direction: if is_in { USBIP_DIR_IN } else { USBIP_DIR_OUT },
                    ep: cmd.header.ep,
                },
                urb_type,
                is_in,
                iso_count,
                iso_offsets,
                data_buf,
                urb_words,
                tx: Some(tx),
                unlinked: false,
            });

            // Populate `UsbdevfsUrb` pointing into `item.data_buf` (which stays pinned inside Box).
            let buf_ptr = if item.data_buf.is_empty() {
                std::ptr::null_mut()
            } else {
                item.data_buf.as_mut_ptr() as *mut libc::c_void
            };
            let buf_len = item.data_buf.len() as libc::c_int;
            let urb_ptr = item.urb_words.as_mut_ptr() as *mut UsbdevfsUrb;
            unsafe {
                (*urb_ptr).urb_type = urb_type;
                (*urb_ptr).endpoint = ep_addr;
                (*urb_ptr).status = 0;
                (*urb_ptr).flags = if urb_type == USBDEVFS_URB_TYPE_ISO {
                    USBDEVFS_URB_ISO_ASAP
                } else {
                    0
                };
                (*urb_ptr).buffer = buf_ptr;
                (*urb_ptr).buffer_length = buf_len;
                (*urb_ptr).actual_length = 0;
                (*urb_ptr).start_frame = cmd.start_frame as libc::c_int;
                (*urb_ptr).number_of_packets = iso_count as libc::c_int;
                (*urb_ptr).error_count = 0;
                (*urb_ptr).signr = 0;
                (*urb_ptr).usercontext = cmd.header.seqnum as usize as *mut libc::c_void;

                if iso_count > 0 {
                    let desc_ptr = (item.urb_words.as_mut_ptr() as *mut u8)
                        .add(mem::size_of::<UsbdevfsUrb>())
                        as *mut UsbdevfsIsoPacketDesc;
                    let descs = std::slice::from_raw_parts_mut(desc_ptr, iso_count);
                    for (dst, src) in descs.iter_mut().zip(cmd.iso_descriptors.iter()) {
                        dst.length = src.length;
                        dst.actual_length = 0;
                        dst.status = 0;
                    }
                }
            }

            let ptr_key = urb_ptr as usize;
            let seqnum = cmd.header.seqnum;
            let submit_err = {
                let mut st = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
                if self.closed.load(Ordering::SeqCst) {
                    Some(-libc::ENODEV)
                } else {
                    st.by_ptr.insert(ptr_key, item);
                    st.seq_to_ptr.insert(seqnum, ptr_key);
                    let rc = unsafe { libc::ioctl(self.fd, ioctl_submiturb(), urb_ptr) };
                    if rc < 0 {
                        let errno = last_neg_errno();
                        st.seq_to_ptr.remove(&seqnum);
                        st.by_ptr.remove(&ptr_key);
                        Some(errno)
                    } else {
                        None
                    }
                }
            };

            if let Some(errno) = submit_err {
                return Ok(RetSubmit {
                    header: UsbIpHeaderBasic {
                        command: USBIP_RET_SUBMIT,
                        seqnum,
                        devid: cmd.header.devid,
                        direction: if is_in { USBIP_DIR_IN } else { USBIP_DIR_OUT },
                        ep: cmd.header.ep,
                    },
                    status: errno,
                    actual_length: 0,
                    start_frame: 0,
                    number_of_packets: 0,
                    error_count: 0,
                    transfer_buffer: Bytes::new(),
                    iso_descriptors: Vec::new(),
                });
            }

            rx.await
                .map_err(|_| anyhow!("usbfs URB {} dropped before completion", seqnum))
        }

        async fn unlink_urb(&self, seqnum: u32) -> i32 {
            let mut st = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            let Some(&ptr_key) = st.seq_to_ptr.get(&seqnum) else {
                return -libc::ENOENT;
            };
            if let Some(item) = st.by_ptr.get_mut(&ptr_key) {
                item.unlinked = true;
            }
            let rc =
                unsafe { libc::ioctl(self.fd, ioctl_discardurb(), ptr_key as *mut libc::c_void) };
            if rc == 0 {
                -libc::ECONNRESET
            } else {
                -libc::ENOENT
            }
        }

        async fn close(&self) {
            self.release_and_reattach();
        }
    }
}

// ============================================================================
// Windows dynamic UsbDkHelper.dll async OVERLAPPED + CancelIoEx + ISO backend
// ============================================================================
#[cfg(target_os = "windows")]
pub mod windows_usbdk {
    use super::*;
    use std::{mem, ptr};
    use winapi::{
        ctypes::c_void,
        shared::{
            minwindef::{BOOL, DWORD, FALSE, HMODULE, TRUE, ULONG},
            winerror::ERROR_OPERATION_ABORTED,
        },
        um::{
            errhandlingapi::GetLastError,
            handleapi::{CloseHandle, INVALID_HANDLE_VALUE},
            ioapiset::{CancelIoEx, GetOverlappedResult},
            libloaderapi::{GetProcAddress, LoadLibraryW},
            minwinbase::OVERLAPPED,
            synchapi::{CreateEventW, SetEvent, WaitForMultipleObjects},
            winbase::WAIT_OBJECT_0,
            winnt::{HANDLE, LPCSTR},
        },
    };

    /// Exact `<cfgmgr32.h>` `MAX_DEVICE_ID_LEN` used by `daynix/UsbDk/UsbDk/UsbDkData.h`.
    const MAX_DEVICE_ID_LEN: usize = 200;

    /// `TransferResult` enum from `UsbDkData.h`.
    const TRANSFER_SUCCESS: u32 = 1;
    const TRANSFER_SUCCESS_ASYNC: u32 = 2;

    /// `USB_DK_TRANSFER_TYPE` enum from `UsbDkData.h`.
    const TRANSFER_TYPE_CONTROL: u64 = 0;
    const TRANSFER_TYPE_BULK: u64 = 1;
    const TRANSFER_TYPE_INTERRUPT: u64 = 2;
    const TRANSFER_TYPE_ISOCHRONOUS: u64 = 3;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UsbDkDeviceId {
        device_id: [u16; MAX_DEVICE_ID_LEN],
        instance_id: [u16; MAX_DEVICE_ID_LEN],
    }

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct UsbDeviceDescriptorRaw {
        b_length: u8,
        b_descriptor_type: u8,
        bcd_usb: u16,
        b_device_class: u8,
        b_device_sub_class: u8,
        b_device_protocol: u8,
        b_max_packet_size0: u8,
        id_vendor: u16,
        id_product: u16,
        bcd_device: u16,
        i_manufacturer: u8,
        i_product: u8,
        i_serial_number: u8,
        b_num_configurations: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UsbDkDeviceInfo {
        id: UsbDkDeviceId,
        filter_id: u64,
        port: u64,
        speed: u64,
        device_descriptor: UsbDeviceDescriptorRaw,
    }

    #[repr(C)]
    struct UsbDkConfigDescriptorRequest {
        id: UsbDkDeviceId,
        index: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct UsbDkIsoTransferResult {
        actual_length: u64,
        transfer_result: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UsbDkGenTransferResult {
        bytes_transferred: u64,
        usbd_status: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UsbDkTransferResult {
        gen_result: UsbDkGenTransferResult,
        isochronous_results_array: *mut c_void,
    }

    #[repr(C)]
    struct UsbDkTransferRequest {
        endpoint_address: u64,
        buffer: *mut c_void,
        buffer_length: u64,
        transfer_type: u64,
        iso_packets_array_size: u64,
        iso_packets_array: *mut c_void,
        result: UsbDkTransferResult,
    }

    // Compile-time ABI verification against x64 `UsbDkData.h`.
    #[cfg(target_pointer_width = "64")]
    const _: () = {
        assert!(mem::size_of::<UsbDeviceDescriptorRaw>() == 18);
        assert!(mem::size_of::<UsbDkDeviceId>() == 800);
        assert!(mem::size_of::<UsbDkDeviceInfo>() == 848);
        assert!(mem::size_of::<UsbDkIsoTransferResult>() == 16);
        assert!(mem::size_of::<UsbDkTransferResult>() == 24);
        assert!(mem::size_of::<UsbDkTransferRequest>() == 72);
    };

    type FnGetDevicesList = unsafe extern "C" fn(*mut *mut UsbDkDeviceInfo, *mut ULONG) -> BOOL;
    type FnReleaseDevicesList = unsafe extern "C" fn(*mut UsbDkDeviceInfo);
    type FnGetConfigDesc =
        unsafe extern "C" fn(*mut UsbDkConfigDescriptorRequest, *mut *mut u8, *mut ULONG) -> BOOL;
    type FnReleaseConfigDesc = unsafe extern "C" fn(*mut u8);
    type FnStartRedirect = unsafe extern "C" fn(*mut UsbDkDeviceId) -> HANDLE;
    type FnStopRedirect = unsafe extern "C" fn(HANDLE) -> BOOL;
    type FnTransferPipe =
        unsafe extern "C" fn(HANDLE, *mut UsbDkTransferRequest, *mut OVERLAPPED) -> u32;
    type FnResetPipe = unsafe extern "C" fn(HANDLE, u64) -> BOOL;
    type FnSetAltsetting = unsafe extern "C" fn(HANDLE, u64, u64) -> BOOL;
    type FnGetSystemHandle = unsafe extern "C" fn(HANDLE) -> HANDLE;

    struct UsbDkApi {
        _module: HMODULE,
        get_devices_list: FnGetDevicesList,
        release_devices_list: FnReleaseDevicesList,
        get_config_desc: Option<FnGetConfigDesc>,
        release_config_desc: Option<FnReleaseConfigDesc>,
        start_redirect: FnStartRedirect,
        stop_redirect: FnStopRedirect,
        read_pipe: FnTransferPipe,
        write_pipe: FnTransferPipe,
        reset_pipe: Option<FnResetPipe>,
        set_altsetting: Option<FnSetAltsetting>,
        get_system_handle: Option<FnGetSystemHandle>,
    }

    unsafe impl Send for UsbDkApi {}
    unsafe impl Sync for UsbDkApi {}

    impl UsbDkApi {
        fn load() -> Option<Arc<Self>> {
            const DLL_NAME: [u16; 16] = [
                b'U' as u16, b's' as u16, b'b' as u16, b'D' as u16, b'k' as u16, b'H' as u16,
                b'e' as u16, b'l' as u16, b'p' as u16, b'e' as u16, b'r' as u16, b'.' as u16,
                b'd' as u16, b'l' as u16, b'l' as u16, 0,
            ];
            unsafe {
                let module = LoadLibraryW(DLL_NAME.as_ptr());
                if module.is_null() {
                    return None;
                }
                let p_get = GetProcAddress(module, b"UsbDk_GetDevicesList\0".as_ptr() as LPCSTR);
                let p_rel =
                    GetProcAddress(module, b"UsbDk_ReleaseDevicesList\0".as_ptr() as LPCSTR);
                let p_start = GetProcAddress(module, b"UsbDk_StartRedirect\0".as_ptr() as LPCSTR);
                let p_stop = GetProcAddress(module, b"UsbDk_StopRedirect\0".as_ptr() as LPCSTR);
                let p_read = GetProcAddress(module, b"UsbDk_ReadPipe\0".as_ptr() as LPCSTR);
                let p_write = GetProcAddress(module, b"UsbDk_WritePipe\0".as_ptr() as LPCSTR);
                if p_get.is_null()
                    || p_rel.is_null()
                    || p_start.is_null()
                    || p_stop.is_null()
                    || p_read.is_null()
                    || p_write.is_null()
                {
                    return None;
                }
                let p_get_cfg = GetProcAddress(
                    module,
                    b"UsbDk_GetConfigurationDescriptor\0".as_ptr() as LPCSTR,
                );
                let p_rel_cfg = GetProcAddress(
                    module,
                    b"UsbDk_ReleaseConfigurationDescriptor\0".as_ptr() as LPCSTR,
                );
                let p_reset = GetProcAddress(module, b"UsbDk_ResetPipe\0".as_ptr() as LPCSTR);
                let p_alt = GetProcAddress(module, b"UsbDk_SetAltsetting\0".as_ptr() as LPCSTR);
                let p_sys = GetProcAddress(
                    module,
                    b"UsbDk_GetRedirectorSystemHandle\0".as_ptr() as LPCSTR,
                );
                Some(Arc::new(Self {
                    _module: module,
                    get_devices_list: mem::transmute(p_get),
                    release_devices_list: mem::transmute(p_rel),
                    get_config_desc: if !p_get_cfg.is_null() {
                        Some(mem::transmute(p_get_cfg))
                    } else {
                        None
                    },
                    release_config_desc: if !p_rel_cfg.is_null() {
                        Some(mem::transmute(p_rel_cfg))
                    } else {
                        None
                    },
                    start_redirect: mem::transmute(p_start),
                    stop_redirect: mem::transmute(p_stop),
                    read_pipe: mem::transmute(p_read),
                    write_pipe: mem::transmute(p_write),
                    reset_pipe: if !p_reset.is_null() {
                        Some(mem::transmute(p_reset))
                    } else {
                        None
                    },
                    set_altsetting: if !p_alt.is_null() {
                        Some(mem::transmute(p_alt))
                    } else {
                        None
                    },
                    get_system_handle: if !p_sys.is_null() {
                        Some(mem::transmute(p_sys))
                    } else {
                        None
                    },
                }))
            }
        }

        fn query_config0(
            &self,
            id: UsbDkDeviceId,
        ) -> (u8, Vec<UsbInterfaceDescriptor>, HashMap<u8, u64>) {
            let mut interfaces = Vec::new();
            let mut ep_types = HashMap::new();
            let mut config_val = 1u8;
            let (Some(get_cfg), Some(rel_cfg)) = (self.get_config_desc, self.release_config_desc)
            else {
                return (config_val, interfaces, ep_types);
            };
            let mut req = UsbDkConfigDescriptorRequest { id, index: 0 };
            let mut desc_ptr: *mut u8 = ptr::null_mut();
            let mut desc_len: ULONG = 0;
            let ok = unsafe { get_cfg(&mut req, &mut desc_ptr, &mut desc_len) };
            if ok != 0 && !desc_ptr.is_null() && desc_len >= 9 {
                let bytes = unsafe { std::slice::from_raw_parts(desc_ptr, desc_len as usize) };
                if bytes[1] == 0x02 {
                    config_val = bytes[5].max(1);
                }
                let mut pos = 0usize;
                while pos + 2 <= bytes.len() {
                    let len = bytes[pos] as usize;
                    if len < 2 || pos + len > bytes.len() {
                        break;
                    }
                    let dtype = bytes[pos + 1];
                    if dtype == 0x04 && len >= 9 {
                        interfaces.push(UsbInterfaceDescriptor {
                            interface_class: bytes[pos + 5],
                            interface_subclass: bytes[pos + 6],
                            interface_protocol: bytes[pos + 7],
                        });
                    } else if dtype == 0x05 && len >= 7 {
                        let ep_addr = bytes[pos + 2];
                        let usb_xfer = bytes[pos + 3] & 0x03;
                        let usbdk_xfer = match usb_xfer {
                            0 => TRANSFER_TYPE_CONTROL,
                            1 => TRANSFER_TYPE_ISOCHRONOUS,
                            2 => TRANSFER_TYPE_BULK,
                            _ => TRANSFER_TYPE_INTERRUPT,
                        };
                        ep_types.insert(ep_addr, usbdk_xfer);
                    }
                    pos += len;
                }
                unsafe { rel_cfg(desc_ptr) };
            }
            (config_val, interfaces, ep_types)
        }
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn usbdk_speed_to_enum(speed: u64) -> UsbDeviceSpeed {
        match speed {
            1 => UsbDeviceSpeed::Low,
            2 => UsbDeviceSpeed::Full,
            3 => UsbDeviceSpeed::High,
            4 => UsbDeviceSpeed::Super,
            _ => UsbDeviceSpeed::Unknown,
        }
    }

    fn usbdk_info_to_desc(api: &UsbDkApi, info: &UsbDkDeviceInfo) -> UsbDeviceDescriptor {
        let bus_id = format!("{}-{}", info.filter_id.max(1), info.port.max(1));
        let raw = info.device_descriptor;
        let vendor_id = raw.id_vendor;
        let product_id = raw.id_product;
        let bcd_device = raw.bcd_device;
        let (config_val, interfaces, _) = api.query_config0(info.id);
        UsbDeviceDescriptor {
            bus_id,
            busnum: info.filter_id.max(1) as u32,
            devnum: info.port.max(1) as u32,
            speed: usbdk_speed_to_enum(info.speed),
            vendor_id,
            product_id,
            bcd_device,
            device_class: raw.b_device_class,
            device_subclass: raw.b_device_sub_class,
            device_protocol: raw.b_device_protocol,
            configuration_value: config_val,
            num_configurations: raw.b_num_configurations.max(1),
            num_interfaces: (interfaces.len() as u8).max(1),
            interfaces,
            manufacturer: String::new(),
            product: utf16_z_to_string(&info.id.device_id),
            serial_number: utf16_z_to_string(&info.id.instance_id),
        }
    }

    fn usbd_status_to_errno(usbd_status: u64) -> i32 {
        let code = usbd_status as u32;
        if code == 0 || (code & 0xC000_0000) == 0 {
            return 0;
        }
        if code == 0xC000_0004 || code == 0xC000_0030 {
            -32 // -EPIPE
        } else {
            -5 // -EIO
        }
    }

    struct WinEventHandle(HANDLE);
    unsafe impl Send for WinEventHandle {}
    unsafe impl Sync for WinEventHandle {}

    impl WinEventHandle {
        fn new_manual_reset() -> Option<Self> {
            let h = unsafe { CreateEventW(ptr::null_mut(), TRUE, FALSE, ptr::null()) };
            if h.is_null() {
                None
            } else {
                Some(Self(h))
            }
        }

        fn signal(&self) {
            unsafe {
                let _ = SetEvent(self.0);
            }
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for WinEventHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    struct WinUsbDkInner {
        bus_id: String,
        api: Arc<UsbDkApi>,
        handle: HANDLE,
        sys_handle: HANDLE,
        stopped_redirect: AtomicBool,
    }

    unsafe impl Send for WinUsbDkInner {}
    unsafe impl Sync for WinUsbDkInner {}

    impl Drop for WinUsbDkInner {
        fn drop(&mut self) {
            if !self.stopped_redirect.swap(true, Ordering::SeqCst) {
                unsafe {
                    let _ = (self.api.stop_redirect)(self.handle);
                }
                log::info!("Stopped UsbDk redirection for {}", self.bus_id);
            }
        }
    }

    /// Executes `ReadPipe`/`WritePipe` using Windows `OVERLAPPED` I/O when `sys_handle` is valid
    /// so `unlink_urb` can cancel in-flight requests via `CancelIoEx`, falling back to synchronous
    /// `OVERLAPPED = NULL` if `UsbDk_GetRedirectorSystemHandle` is unavailable.
    fn run_usbdk_transfer(
        inner: &WinUsbDkInner,
        stop_event: Option<&WinEventHandle>,
        inflight: &Mutex<HashMap<u32, usize>>,
        seqnum: u32,
        is_in: bool,
        req: &mut UsbDkTransferRequest,
    ) -> i32 {
        let handle = inner.handle;
        let sys_handle = inner.sys_handle;
        let use_async = !sys_handle.is_null()
            && sys_handle != INVALID_HANDLE_VALUE
            && stop_event.is_some();
        if !use_async {
            let res = unsafe {
                if is_in {
                    (inner.api.read_pipe)(handle, req, ptr::null_mut())
                } else {
                    (inner.api.write_pipe)(handle, req, ptr::null_mut())
                }
            };
            if res != TRANSFER_SUCCESS && res != TRANSFER_SUCCESS_ASYNC {
                return -5;
            }
            return usbd_status_to_errno(req.result.gen_result.usbd_status);
        }

        let ev = unsafe { CreateEventW(ptr::null_mut(), FALSE, FALSE, ptr::null()) };
        if ev.is_null() {
            return -12; // -ENOMEM
        }
        let mut ov: Box<OVERLAPPED> = Box::new(unsafe { mem::zeroed() });
        ov.hEvent = ev;
        let ov_ptr = (&mut *ov as *mut OVERLAPPED) as usize;

        {
            let mut map = inflight.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(seqnum, ov_ptr);
        }

        let res = unsafe {
            if is_in {
                (inner.api.read_pipe)(handle, req, ov_ptr as *mut OVERLAPPED)
            } else {
                (inner.api.write_pipe)(handle, req, ov_ptr as *mut OVERLAPPED)
            }
        };

        let status = match res {
            TRANSFER_SUCCESS => usbd_status_to_errno(req.result.gen_result.usbd_status),
            TRANSFER_SUCCESS_ASYNC => {
                let stop_raw = stop_event.map(|e| e.raw()).unwrap_or(ptr::null_mut());
                let handles = [ev, stop_raw];
                let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), FALSE, 5000) };
                if wait != WAIT_OBJECT_0 {
                    unsafe {
                        let _ = CancelIoEx(sys_handle, ov_ptr as *mut OVERLAPPED);
                    }
                }
                let mut transferred: DWORD = 0;
                // Wait with bWait=TRUE so the kernel finishes all writes to `ov` and `req`
                // before this stack frame frees them.
                let ok = unsafe {
                    GetOverlappedResult(sys_handle, ov_ptr as *mut OVERLAPPED, &mut transferred, TRUE)
                };
                if ok == FALSE {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_OPERATION_ABORTED {
                        -104 // -ECONNRESET
                    } else {
                        -5 // -EIO
                    }
                } else {
                    usbd_status_to_errno(req.result.gen_result.usbd_status)
                }
            }
            _ => -5,
        };

        // Remove under lock so concurrent `unlink_urb` calling `CancelIoEx` never races with drop.
        {
            let mut map = inflight.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&seqnum);
        }
        unsafe {
            CloseHandle(ev);
        }
        status
    }

    pub struct WindowsUsbDkBackend;

    #[async_trait]
    impl UsbStubBackend for WindowsUsbDkBackend {
        fn backend_name(&self) -> &'static str {
            "windows-usbdk"
        }

        fn is_available(&self) -> bool {
            UsbDkApi::load().is_some()
        }

        fn list_devices(&self) -> Result<Vec<UsbDeviceDescriptor>> {
            let api = UsbDkApi::load()
                .ok_or_else(|| anyhow!("UsbDkHelper.dll not found; install UsbDk first"))?;
            let mut list_ptr: *mut UsbDkDeviceInfo = ptr::null_mut();
            let mut count: ULONG = 0;
            let ok = unsafe { (api.get_devices_list)(&mut list_ptr, &mut count) };
            if ok == 0 || list_ptr.is_null() {
                return Ok(Vec::new());
            }
            let slice = unsafe { std::slice::from_raw_parts(list_ptr, count as usize) };
            let out = slice
                .iter()
                .filter(|d| d.device_descriptor.b_device_class != crate::safety::USB_CLASS_HUB)
                .map(|d| usbdk_info_to_desc(&api, d))
                .collect();
            unsafe { (api.release_devices_list)(list_ptr) };
            Ok(out)
        }

        async fn open_device(&self, bus_id: &str) -> Result<Arc<dyn UsbDeviceHandle>> {
            let target = bus_id.to_owned();
            tokio::task::spawn_blocking(move || -> Result<Arc<dyn UsbDeviceHandle>> {
                let api = UsbDkApi::load()
                    .ok_or_else(|| anyhow!("UsbDkHelper.dll not found; install UsbDk first"))?;
                let mut list_ptr: *mut UsbDkDeviceInfo = ptr::null_mut();
                let mut count: ULONG = 0;
                let ok = unsafe { (api.get_devices_list)(&mut list_ptr, &mut count) };
                if ok == 0 || list_ptr.is_null() {
                    bail!("UsbDk_GetDevicesList failed");
                }
                let slice = unsafe { std::slice::from_raw_parts(list_ptr, count as usize) };
                let found = slice
                    .iter()
                    .find(|d| format!("{}-{}", d.filter_id.max(1), d.port.max(1)) == target)
                    .map(|d| d.id);
                unsafe { (api.release_devices_list)(list_ptr) };

                let mut dev_id = found
                    .ok_or_else(|| anyhow!("USB device {} not found in UsbDk list", target))?;
                let (_, _, ep_types) = api.query_config0(dev_id);
                let handle = unsafe { (api.start_redirect)(&mut dev_id) };
                if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                    bail!("UsbDk_StartRedirect failed for {}", target);
                }
                let sys_handle = api
                    .get_system_handle
                    .map(|f| unsafe { f(handle) })
                    .unwrap_or(ptr::null_mut());
                let stop_event = WinEventHandle::new_manual_reset().map(Arc::new);
                let inner = Arc::new(WinUsbDkInner {
                    bus_id: target.clone(),
                    api,
                    handle,
                    sys_handle,
                    stopped_redirect: AtomicBool::new(false),
                });
                Ok(Arc::new(WindowsUsbDkHandle {
                    inner,
                    stop_event,
                    ep_types: Arc::new(ep_types),
                    inflight_overlappeds: Arc::new(Mutex::new(HashMap::new())),
                    closed: AtomicBool::new(false),
                }))
            })
            .await
            .map_err(|e| anyhow!("UsbDk open task panicked: {}", e))?
        }
    }

    struct WindowsUsbDkHandle {
        inner: Arc<WinUsbDkInner>,
        stop_event: Option<Arc<WinEventHandle>>,
        ep_types: Arc<HashMap<u8, u64>>,
        inflight_overlappeds: Arc<Mutex<HashMap<u32, usize>>>,
        closed: AtomicBool,
    }

    impl WindowsUsbDkHandle {
        fn stop(&self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            if let Some(ev) = &self.stop_event {
                ev.signal();
            }
            let sys_handle = self.inner.sys_handle;
            if !sys_handle.is_null() && sys_handle != INVALID_HANDLE_VALUE {
                let map = self
                    .inflight_overlappeds
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for &ov_ptr in map.values() {
                    unsafe {
                        let _ = CancelIoEx(sys_handle, ov_ptr as *mut OVERLAPPED);
                    }
                }
            }
        }
    }

    impl Drop for WindowsUsbDkHandle {
        fn drop(&mut self) {
            self.stop();
        }
    }

    #[async_trait]
    impl UsbDeviceHandle for WindowsUsbDkHandle {
        async fn submit_urb(&self, cmd: CmdSubmit) -> Result<RetSubmit> {
            if self.closed.load(Ordering::SeqCst) {
                bail!("UsbDk handle for {} already closed", self.inner.bus_id);
            }
            let inner = self.inner.clone();
            let stop_event = self.stop_event.clone();
            let ep_types = self.ep_types.clone();
            let inflight = self.inflight_overlappeds.clone();
            tokio::task::spawn_blocking(move || {
                let handle = inner.handle;
                let ep_num = (cmd.header.ep & 0x0F) as u8;
                let mut ret_header = UsbIpHeaderBasic {
                    command: USBIP_RET_SUBMIT,
                    seqnum: cmd.header.seqnum,
                    devid: cmd.header.devid,
                    direction: cmd.header.direction,
                    ep: cmd.header.ep,
                };

                if ep_num == 0 {
                    let bm_request_type = cmd.setup[0];
                    let b_request = cmd.setup[1];
                    let w_value = u16::from_le_bytes([cmd.setup[2], cmd.setup[3]]);
                    let w_index = u16::from_le_bytes([cmd.setup[4], cmd.setup[5]]);
                    let w_length = u16::from_le_bytes([cmd.setup[6], cmd.setup[7]]) as usize;

                    if bm_request_type == 0x01 && b_request == 0x0B {
                        if let Some(set_alt) = inner.api.set_altsetting {
                            let ok = unsafe { set_alt(handle, w_index as u64, w_value as u64) };
                            return RetSubmit {
                                header: ret_header,
                                status: if ok != 0 { 0 } else { -5 },
                                actual_length: 0,
                                start_frame: 0,
                                number_of_packets: 0,
                                error_count: 0,
                                transfer_buffer: Bytes::new(),
                                iso_descriptors: Vec::new(),
                            };
                        }
                    }
                    if bm_request_type == 0x02 && b_request == 0x01 && w_value == 0 {
                        if let Some(reset_pipe) = inner.api.reset_pipe {
                            let ok = unsafe { reset_pipe(handle, w_index as u64) };
                            return RetSubmit {
                                header: ret_header,
                                status: if ok != 0 { 0 } else { -5 },
                                actual_length: 0,
                                start_frame: 0,
                                number_of_packets: 0,
                                error_count: 0,
                                transfer_buffer: Bytes::new(),
                                iso_descriptors: Vec::new(),
                            };
                        }
                    }

                    let is_in =
                        (bm_request_type & 0x80) != 0 || cmd.header.direction == USBIP_DIR_IN;
                    ret_header.direction = if is_in { USBIP_DIR_IN } else { USBIP_DIR_OUT };
                    let mut ctrl_buf = vec![0u8; 8 + w_length];
                    ctrl_buf[..8].copy_from_slice(&cmd.setup);
                    if !is_in {
                        let copy_len = cmd.transfer_buffer.len().min(w_length);
                        ctrl_buf[8..8 + copy_len].copy_from_slice(&cmd.transfer_buffer[..copy_len]);
                    }
                    let mut req = UsbDkTransferRequest {
                        endpoint_address: 0,
                        buffer: ctrl_buf.as_mut_ptr() as *mut c_void,
                        buffer_length: ctrl_buf.len() as u64,
                        transfer_type: TRANSFER_TYPE_CONTROL,
                        iso_packets_array_size: 0,
                        iso_packets_array: ptr::null_mut(),
                        result: UsbDkTransferResult {
                            gen_result: UsbDkGenTransferResult {
                                bytes_transferred: 0,
                                usbd_status: 0,
                            },
                            isochronous_results_array: ptr::null_mut(),
                        },
                    };
                    let status = run_usbdk_transfer(
                        &inner,
                        stop_event.as_deref(),
                        &inflight,
                        cmd.header.seqnum,
                        is_in,
                        &mut req,
                    );
                    let actual = (req.result.gen_result.bytes_transferred as usize).min(w_length);
                    let transfer_buffer = if is_in && status == 0 {
                        Bytes::copy_from_slice(&ctrl_buf[8..8 + actual])
                    } else {
                        Bytes::new()
                    };
                    return RetSubmit {
                        header: ret_header,
                        status,
                        actual_length: if status == 0 { actual as u32 } else { 0 },
                        start_frame: 0,
                        number_of_packets: 0,
                        error_count: 0,
                        transfer_buffer,
                        iso_descriptors: Vec::new(),
                    };
                }

                // Non-zero endpoint: Bulk, Interrupt, or Isochronous.
                let is_in = cmd.header.direction == USBIP_DIR_IN;
                let ep_addr = ep_num | if is_in { 0x80 } else { 0x00 };
                let iso_count = if cmd.number_of_packets == 0
                    || cmd.number_of_packets == USBIP_NON_ISO_PACKETS
                {
                    0usize
                } else {
                    cmd.iso_descriptors.len()
                };
                let transfer_type = if iso_count > 0 {
                    TRANSFER_TYPE_ISOCHRONOUS
                } else {
                    ep_types
                        .get(&ep_addr)
                        .copied()
                        .unwrap_or(TRANSFER_TYPE_BULK)
                };
                let mut data_buf = if is_in {
                    vec![0u8; cmd.transfer_buffer_length as usize]
                } else {
                    cmd.transfer_buffer.to_vec()
                };
                let mut iso_pkt_sizes: Vec<u64> = cmd
                    .iso_descriptors
                    .iter()
                    .map(|d| d.length as u64)
                    .collect();
                let mut iso_results: Vec<UsbDkIsoTransferResult> =
                    vec![UsbDkIsoTransferResult::default(); iso_count];

                let mut req = UsbDkTransferRequest {
                    endpoint_address: ep_addr as u64,
                    buffer: if data_buf.is_empty() {
                        ptr::null_mut()
                    } else {
                        data_buf.as_mut_ptr() as *mut c_void
                    },
                    buffer_length: data_buf.len() as u64,
                    transfer_type,
                    iso_packets_array_size: iso_count as u64,
                    iso_packets_array: if iso_count > 0 {
                        iso_pkt_sizes.as_mut_ptr() as *mut c_void
                    } else {
                        ptr::null_mut()
                    },
                    result: UsbDkTransferResult {
                        gen_result: UsbDkGenTransferResult {
                            bytes_transferred: 0,
                            usbd_status: 0,
                        },
                        isochronous_results_array: if iso_count > 0 {
                            iso_results.as_mut_ptr() as *mut c_void
                        } else {
                            ptr::null_mut()
                        },
                    },
                };

                let status = run_usbdk_transfer(
                    &inner,
                    stop_event.as_deref(),
                    &inflight,
                    cmd.header.seqnum,
                    is_in,
                    &mut req,
                );

                if iso_count > 0 {
                    let mut out_descs = Vec::with_capacity(iso_count);
                    let mut packed_in = Vec::new();
                    let mut total_actual = 0u32;
                    let mut error_count = 0u32;
                    for (src, res) in cmd.iso_descriptors.iter().zip(iso_results.iter()) {
                        let pkt_actual = (res.actual_length as u32).min(src.length);
                        let pkt_err = if res.transfer_result == 0 { 0u32 } else {
                            error_count = error_count.saturating_add(1);
                            (-5i32) as u32
                        };
                        out_descs.push(IsoPacketDescriptor {
                            offset: src.offset,
                            length: src.length,
                            actual_length: pkt_actual,
                            status: pkt_err,
                        });
                        total_actual = total_actual.saturating_add(pkt_actual);
                        if is_in && pkt_actual > 0 {
                            let start = src.offset as usize;
                            let end = start.saturating_add(pkt_actual as usize).min(data_buf.len());
                            if start < end {
                                packed_in.extend_from_slice(&data_buf[start..end]);
                            }
                        }
                    }
                    return RetSubmit {
                        header: ret_header,
                        status,
                        actual_length: if is_in {
                            packed_in.len() as u32
                        } else {
                            total_actual
                        },
                        start_frame: cmd.start_frame,
                        number_of_packets: iso_count as u32,
                        error_count,
                        transfer_buffer: if is_in {
                            Bytes::from(packed_in)
                        } else {
                            Bytes::new()
                        },
                        iso_descriptors: out_descs,
                    };
                }

                let actual = (req.result.gen_result.bytes_transferred as usize).min(data_buf.len());
                let transfer_buffer = if is_in && status == 0 {
                    data_buf.truncate(actual);
                    Bytes::from(data_buf)
                } else {
                    Bytes::new()
                };
                RetSubmit {
                    header: ret_header,
                    status,
                    actual_length: if status == 0 { actual as u32 } else { 0 },
                    start_frame: 0,
                    number_of_packets: 0,
                    error_count: 0,
                    transfer_buffer,
                    iso_descriptors: Vec::new(),
                }
            })
            .await
            .map_err(|e| anyhow!("UsbDk submit task panicked: {}", e))
        }

        async fn unlink_urb(&self, seqnum: u32) -> i32 {
            let sys_handle = self.inner.sys_handle;
            if sys_handle.is_null() || sys_handle == INVALID_HANDLE_VALUE {
                return -2;
            }
            let map = self
                .inflight_overlappeds
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(&ov_ptr) = map.get(&seqnum) else {
                return -2; // -ENOENT
            };
            let ok = unsafe { CancelIoEx(sys_handle, ov_ptr as *mut OVERLAPPED) };
            if ok != FALSE {
                -104 // -ECONNRESET
            } else {
                -2
            }
        }

        async fn close(&self) {
            self.stop();
        }
    }
}

// ============================================================================
// In-memory Mock USB backend for deterministic cross-platform testing
// ============================================================================

/// In-memory virtual USB device simulating Control `GET_DESCRIPTOR`, `SET_CONFIGURATION`,
/// Bulk OUT -> Bulk IN FIFO loopback, Isochronous packet echoing, and cancellable delayed URBs.
pub struct MockUsbBackend {
    devices: Mutex<Vec<UsbDeviceDescriptor>>,
    open_handles: Arc<AtomicUsize>,
    slow_ep: Option<u32>,
    slow_delay: Duration,
}

impl MockUsbBackend {
    pub fn with_default_adb_device() -> Self {
        Self::new(vec![UsbDeviceDescriptor {
            bus_id: "1-2".to_owned(),
            busnum: 1,
            devnum: 2,
            speed: UsbDeviceSpeed::High,
            vendor_id: 0x18D1,
            product_id: 0x4EE7,
            bcd_device: 0x0400,
            device_class: 0x00,
            device_subclass: 0x00,
            device_protocol: 0x00,
            configuration_value: 1,
            num_configurations: 1,
            num_interfaces: 1,
            interfaces: vec![UsbInterfaceDescriptor {
                interface_class: crate::safety::USB_CLASS_VENDOR_SPEC,
                interface_subclass: 0x42,
                interface_protocol: 0x01,
            }],
            manufacturer: "MockVendor".to_owned(),
            product: "Mock ADB Debug Bridge".to_owned(),
            serial_number: "MOCK-USB-0001".to_owned(),
        }])
    }

    pub fn new(devices: Vec<UsbDeviceDescriptor>) -> Self {
        Self {
            devices: Mutex::new(devices),
            open_handles: Arc::new(AtomicUsize::new(0)),
            slow_ep: None,
            slow_delay: Duration::from_millis(0),
        }
    }

    pub fn with_slow_endpoint(mut self, ep: u32, delay: Duration) -> Self {
        self.slow_ep = Some(ep);
        self.slow_delay = delay;
        self
    }

    pub fn open_count(&self) -> usize {
        self.open_handles.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl UsbStubBackend for MockUsbBackend {
    fn backend_name(&self) -> &'static str {
        "mock-usb-stub"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn list_devices(&self) -> Result<Vec<UsbDeviceDescriptor>> {
        Ok(self.devices.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    async fn open_device(&self, bus_id: &str) -> Result<Arc<dyn UsbDeviceHandle>> {
        let desc = self
            .devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|d| d.bus_id == bus_id)
            .cloned()
            .ok_or_else(|| anyhow!("Mock USB device {} not found", bus_id))?;
        self.open_handles.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(MockUsbHandle {
            desc,
            bulk_fifo: Mutex::new(VecDeque::new()),
            inflight_cancels: Mutex::new(HashMap::new()),
            open_handles: self.open_handles.clone(),
            closed: AtomicBool::new(false),
            slow_ep: self.slow_ep,
            slow_delay: self.slow_delay,
        }))
    }
}

struct MockUsbHandle {
    desc: UsbDeviceDescriptor,
    bulk_fifo: Mutex<VecDeque<u8>>,
    inflight_cancels: Mutex<HashMap<u32, Arc<Notify>>>,
    open_handles: Arc<AtomicUsize>,
    closed: AtomicBool,
    slow_ep: Option<u32>,
    slow_delay: Duration,
}

impl MockUsbHandle {
    fn release(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.open_handles.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn build_device_descriptor_bytes(&self) -> [u8; 18] {
        let vid = self.desc.vendor_id.to_le_bytes();
        let pid = self.desc.product_id.to_le_bytes();
        let bcd = self.desc.bcd_device.to_le_bytes();
        [
            18,
            0x01,
            0x00,
            0x02,
            self.desc.device_class,
            self.desc.device_subclass,
            self.desc.device_protocol,
            64,
            vid[0],
            vid[1],
            pid[0],
            pid[1],
            bcd[0],
            bcd[1],
            1,
            2,
            3,
            self.desc.num_configurations.max(1),
        ]
    }
}

impl Drop for MockUsbHandle {
    fn drop(&mut self) {
        self.release();
    }
}

#[async_trait]
impl UsbDeviceHandle for MockUsbHandle {
    async fn submit_urb(&self, cmd: CmdSubmit) -> Result<RetSubmit> {
        if self.closed.load(Ordering::SeqCst) {
            bail!("Mock USB handle closed");
        }
        let ret_header = UsbIpHeaderBasic {
            command: USBIP_RET_SUBMIT,
            seqnum: cmd.header.seqnum,
            devid: cmd.header.devid,
            direction: cmd.header.direction,
            ep: cmd.header.ep,
        };

        if self.slow_ep == Some(cmd.header.ep) && !self.slow_delay.is_zero() {
            let cancel_notify = Arc::new(Notify::new());
            {
                let mut map = self
                    .inflight_cancels
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.insert(cmd.header.seqnum, cancel_notify.clone());
            }
            let cancelled = tokio::select! {
                _ = cancel_notify.notified() => true,
                _ = tokio::time::sleep(self.slow_delay) => false,
            };
            {
                let mut map = self
                    .inflight_cancels
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.remove(&cmd.header.seqnum);
            }
            if cancelled {
                return Ok(RetSubmit {
                    header: ret_header,
                    status: -104,
                    actual_length: 0,
                    start_frame: 0,
                    number_of_packets: 0,
                    error_count: 0,
                    transfer_buffer: Bytes::new(),
                    iso_descriptors: Vec::new(),
                });
            }
        }

        if (cmd.header.ep & 0x0F) == 0 {
            let b_request = cmd.setup[1];
            let desc_type = cmd.setup[3];
            let w_length = u16::from_le_bytes([cmd.setup[6], cmd.setup[7]]) as usize;
            if b_request == 0x06 && desc_type == 0x01 {
                let raw = self.build_device_descriptor_bytes();
                let take = raw.len().min(w_length);
                return Ok(RetSubmit {
                    header: UsbIpHeaderBasic {
                        direction: USBIP_DIR_IN,
                        ..ret_header
                    },
                    status: 0,
                    actual_length: take as u32,
                    start_frame: 0,
                    number_of_packets: 0,
                    error_count: 0,
                    transfer_buffer: Bytes::copy_from_slice(&raw[..take]),
                    iso_descriptors: Vec::new(),
                });
            }
            return Ok(RetSubmit {
                header: ret_header,
                status: 0,
                actual_length: 0,
                start_frame: 0,
                number_of_packets: 0,
                error_count: 0,
                transfer_buffer: Bytes::new(),
                iso_descriptors: Vec::new(),
            });
        }

        // Isochronous packet simulation
        if !cmd.iso_descriptors.is_empty() {
            let mut out_descs = Vec::with_capacity(cmd.iso_descriptors.len());
            if cmd.header.direction == USBIP_DIR_OUT {
                let mut fifo = self.bulk_fifo.lock().unwrap_or_else(|e| e.into_inner());
                let mut total = 0u32;
                for d in &cmd.iso_descriptors {
                    let start = d.offset as usize;
                    let end = start.saturating_add(d.length as usize).min(cmd.transfer_buffer.len());
                    let actual = if start < end {
                        fifo.extend(cmd.transfer_buffer[start..end].iter().copied());
                        (end - start) as u32
                    } else {
                        0
                    };
                    total = total.saturating_add(actual);
                    out_descs.push(IsoPacketDescriptor {
                        offset: d.offset,
                        length: d.length,
                        actual_length: actual,
                        status: 0,
                    });
                }
                return Ok(RetSubmit {
                    header: ret_header,
                    status: 0,
                    actual_length: total,
                    start_frame: cmd.start_frame,
                    number_of_packets: out_descs.len() as u32,
                    error_count: 0,
                    transfer_buffer: Bytes::new(),
                    iso_descriptors: out_descs,
                });
            } else {
                let mut fifo = self.bulk_fifo.lock().unwrap_or_else(|e| e.into_inner());
                let mut out_bytes = Vec::new();
                for d in &cmd.iso_descriptors {
                    let want = (d.length as usize).min(fifo.len());
                    for _ in 0..want {
                        if let Some(b) = fifo.pop_front() {
                            out_bytes.push(b);
                        }
                    }
                    out_descs.push(IsoPacketDescriptor {
                        offset: d.offset,
                        length: d.length,
                        actual_length: want as u32,
                        status: 0,
                    });
                }
                return Ok(RetSubmit {
                    header: ret_header,
                    status: 0,
                    actual_length: out_bytes.len() as u32,
                    start_frame: cmd.start_frame,
                    number_of_packets: out_descs.len() as u32,
                    error_count: 0,
                    transfer_buffer: Bytes::from(out_bytes),
                    iso_descriptors: out_descs,
                });
            }
        }

        if cmd.header.direction == USBIP_DIR_OUT {
            let mut fifo = self.bulk_fifo.lock().unwrap_or_else(|e| e.into_inner());
            fifo.extend(cmd.transfer_buffer.iter().copied());
            Ok(RetSubmit {
                header: ret_header,
                status: 0,
                actual_length: cmd.transfer_buffer.len() as u32,
                start_frame: 0,
                number_of_packets: 0,
                error_count: 0,
                transfer_buffer: Bytes::new(),
                iso_descriptors: Vec::new(),
            })
        } else {
            let mut fifo = self.bulk_fifo.lock().unwrap_or_else(|e| e.into_inner());
            let want = (cmd.transfer_buffer_length as usize).min(fifo.len());
            let mut out = Vec::with_capacity(want);
            for _ in 0..want {
                if let Some(b) = fifo.pop_front() {
                    out.push(b);
                }
            }
            Ok(RetSubmit {
                header: ret_header,
                status: 0,
                actual_length: out.len() as u32,
                start_frame: 0,
                number_of_packets: 0,
                error_count: 0,
                transfer_buffer: Bytes::from(out),
                iso_descriptors: Vec::new(),
            })
        }
    }

    async fn unlink_urb(&self, seqnum: u32) -> i32 {
        let notify = self
            .inflight_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&seqnum);
        if let Some(n) = notify {
            n.notify_one();
            -104
        } else {
            -2
        }
    }

    async fn close(&self) {
        self.release();
    }
}
