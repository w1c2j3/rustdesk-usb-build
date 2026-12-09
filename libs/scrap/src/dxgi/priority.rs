use std::{
    mem, ptr,
    sync::atomic::{AtomicU32, Ordering},
};

use winapi::{
    ctypes::c_void,
    shared::{
        dxgi::{DXGI_ADAPTER_DESC1, IDXGIDevice, IID_IDXGIDevice},
        minwindef::{DWORD, HMODULE, UINT},
        ntdef::{HANDLE, LONG, LPCSTR, LUID},
    },
    um::{
        d3d11::ID3D11Device,
        libloaderapi::{GetModuleHandleA, GetProcAddress, LoadLibraryA},
        processthreadsapi::{GetCurrentProcess, GetCurrentThread, SetThreadPriority},
        winbase::THREAD_PRIORITY_ABOVE_NORMAL,
    },
};

const ADAPTER_VENDOR_NVIDIA: UINT = 0x10DE;
const KMTQAITYPE_WDDM_2_7_CAPS: UINT = 70;

const D3DKMT_SP_ABOVE_NORMAL: UINT = 3;
const D3DKMT_SP_HIGH: UINT = 4;
const D3DKMT_SP_REALTIME: UINT = 5;

#[repr(C)]
struct D3dkmtOpenAdapterFromLuid {
    adapter_luid: LUID,
    h_adapter: UINT,
}

#[repr(C)]
struct D3dkmtCloseAdapter {
    h_adapter: UINT,
}

#[repr(C)]
struct D3dkmtQueryAdapterInfo {
    h_adapter: UINT,
    info_type: UINT,
    private_driver_data: *mut c_void,
    private_driver_data_size: UINT,
}

type FnSetProcGpuPriority = unsafe extern "system" fn(HANDLE, UINT) -> LONG;
type FnOpenAdapterFromLuid = unsafe extern "system" fn(*mut D3dkmtOpenAdapterFromLuid) -> LONG;
type FnQueryAdapterInfo = unsafe extern "system" fn(*const D3dkmtQueryAdapterInfo) -> LONG;
type FnCloseAdapter = unsafe extern "system" fn(*const D3dkmtCloseAdapter) -> LONG;
type FnTimePeriod = unsafe extern "system" fn(UINT) -> UINT;
type FnAvSetMmThreadCharacteristicsW = unsafe extern "system" fn(*const u16, *mut DWORD) -> HANDLE;
type FnAvRevertMmThreadCharacteristics = unsafe extern "system" fn(HANDLE) -> i32;

unsafe fn load_module(name: &[u8]) -> HMODULE {
    let ptr = name.as_ptr() as LPCSTR;
    let m = GetModuleHandleA(ptr);
    if !m.is_null() {
        m
    } else {
        LoadLibraryA(ptr)
    }
}

unsafe fn query_hags_enabled(gdi32: HMODULE, adapter_luid: LUID) -> bool {
    let open_ptr = GetProcAddress(gdi32, b"D3DKMTOpenAdapterFromLuid\0".as_ptr() as LPCSTR);
    let query_ptr = GetProcAddress(gdi32, b"D3DKMTQueryAdapterInfo\0".as_ptr() as LPCSTR);
    let close_ptr = GetProcAddress(gdi32, b"D3DKMTCloseAdapter\0".as_ptr() as LPCSTR);
    if open_ptr.is_null() || query_ptr.is_null() || close_ptr.is_null() {
        return false;
    }

    let open_fn: FnOpenAdapterFromLuid = mem::transmute(open_ptr);
    let query_fn: FnQueryAdapterInfo = mem::transmute(query_ptr);
    let close_fn: FnCloseAdapter = mem::transmute(close_ptr);

    let mut open_arg = D3dkmtOpenAdapterFromLuid {
        adapter_luid,
        h_adapter: 0,
    };
    if open_fn(&mut open_arg) < 0 || open_arg.h_adapter == 0 {
        return false;
    }

    let mut wddm27_caps: UINT = 0;
    let query_arg = D3dkmtQueryAdapterInfo {
        h_adapter: open_arg.h_adapter,
        info_type: KMTQAITYPE_WDDM_2_7_CAPS,
        private_driver_data: &mut wddm27_caps as *mut UINT as *mut c_void,
        private_driver_data_size: mem::size_of::<UINT>() as UINT,
    };
    let status = query_fn(&query_arg);
    let close_arg = D3dkmtCloseAdapter {
        h_adapter: open_arg.h_adapter,
    };
    let _ = close_fn(&close_arg);

    // D3DKMT_WDDM_2_7_CAPS: bit 1 = HwSchEnabled.
    status >= 0 && (wddm27_caps & 0x2) != 0
}

/// Elevates WDDM process GPU scheduling priority (capping to HIGH on NVIDIA+HAGS to avoid
/// driver stalls) and sets the D3D11 device's DXGI GPU thread priority to maximum (7).
pub fn boost_gpu_scheduling_priority(device: *mut ID3D11Device, adapter_desc: &DXGI_ADAPTER_DESC1) {
    static LAST_APPLIED_PRIO: AtomicU32 = AtomicU32::new(u32::MAX);
    let vendor_id = adapter_desc.VendorId;
    let adapter_luid = adapter_desc.AdapterLuid;

    unsafe {
        let gdi32 = load_module(b"gdi32.dll\0");
        if !gdi32.is_null() {
            let set_ptr = GetProcAddress(
                gdi32,
                b"D3DKMTSetProcessSchedulingPriorityClass\0".as_ptr() as LPCSTR,
            );
            if !set_ptr.is_null() {
                let set_fn: FnSetProcGpuPriority = mem::transmute(set_ptr);
                let is_nvidia = vendor_id == ADAPTER_VENDOR_NVIDIA;
                let hags = query_hags_enabled(gdi32, adapter_luid);
                let preferred = if is_nvidia && hags {
                    D3DKMT_SP_HIGH
                } else {
                    D3DKMT_SP_REALTIME
                };
                if LAST_APPLIED_PRIO.load(Ordering::Relaxed) != preferred {
                    let proc = GetCurrentProcess();
                    let mut applied = preferred;
                    let mut st = set_fn(proc, applied);
                    if st < 0 && applied == D3DKMT_SP_REALTIME {
                        applied = D3DKMT_SP_HIGH;
                        st = set_fn(proc, applied);
                    }
                    if st < 0 && applied == D3DKMT_SP_HIGH {
                        applied = D3DKMT_SP_ABOVE_NORMAL;
                        st = set_fn(proc, applied);
                    }
                    if st >= 0 {
                        LAST_APPLIED_PRIO.store(applied, Ordering::Relaxed);
                        hbb_common::log::info!(
                            "DXGI WDDM GPU scheduling priority set to {} (nvidia={}, hags={})",
                            applied,
                            is_nvidia,
                            hags
                        );
                    }
                }
            }
        }
    }

    if !device.is_null() {
        unsafe {
            let mut dxgi_device: *mut IDXGIDevice = ptr::null_mut();
            let hr = (*device).QueryInterface(
                &IID_IDXGIDevice,
                &mut dxgi_device as *mut *mut IDXGIDevice as *mut *mut c_void,
            );
            if hr >= 0 && !dxgi_device.is_null() {
                let _ = (*dxgi_device).SetGPUThreadPriority(7);
                (*dxgi_device).Release();
            }
        }
    }
}

/// RAII guard for capture/encode threads on Windows:
/// - Requests 1 ms timer resolution via `timeBeginPeriod(1)` so frame pacing sleeps do not
///   quantize to 15.6 ms.
/// - Registers thread with MMCSS (`Pro Audio`) and elevates thread priority.
pub struct HighResCaptureThreadGuard {
    timer_active: bool,
    mmcss_handle: HANDLE,
    time_end_fn: Option<FnTimePeriod>,
    mmcss_revert_fn: Option<FnAvRevertMmThreadCharacteristics>,
}

impl HighResCaptureThreadGuard {
    pub fn enter() -> Self {
        let mut guard = Self {
            timer_active: false,
            mmcss_handle: ptr::null_mut(),
            time_end_fn: None,
            mmcss_revert_fn: None,
        };
        unsafe {
            let winmm = load_module(b"winmm.dll\0");
            if !winmm.is_null() {
                let begin_ptr = GetProcAddress(winmm, b"timeBeginPeriod\0".as_ptr() as LPCSTR);
                let end_ptr = GetProcAddress(winmm, b"timeEndPeriod\0".as_ptr() as LPCSTR);
                if !begin_ptr.is_null() && !end_ptr.is_null() {
                    let begin_fn: FnTimePeriod = mem::transmute(begin_ptr);
                    let end_fn: FnTimePeriod = mem::transmute(end_ptr);
                    if begin_fn(1) == 0 {
                        guard.timer_active = true;
                        guard.time_end_fn = Some(end_fn);
                    }
                }
            }

            let avrt = load_module(b"avrt.dll\0");
            if !avrt.is_null() {
                let set_ptr =
                    GetProcAddress(avrt, b"AvSetMmThreadCharacteristicsW\0".as_ptr() as LPCSTR);
                let revert_ptr =
                    GetProcAddress(avrt, b"AvRevertMmThreadCharacteristics\0".as_ptr() as LPCSTR);
                if !set_ptr.is_null() && !revert_ptr.is_null() {
                    let set_fn: FnAvSetMmThreadCharacteristicsW = mem::transmute(set_ptr);
                    let revert_fn: FnAvRevertMmThreadCharacteristics = mem::transmute(revert_ptr);
                    // UTF-16LE "Pro Audio\0"
                    const PRO_AUDIO: [u16; 10] = [
                        b'P' as u16, b'r' as u16, b'o' as u16, b' ' as u16, b'A' as u16,
                        b'u' as u16, b'd' as u16, b'i' as u16, b'o' as u16, 0,
                    ];
                    let mut task_index: DWORD = 0;
                    let handle = set_fn(PRO_AUDIO.as_ptr(), &mut task_index);
                    if !handle.is_null() {
                        guard.mmcss_handle = handle;
                        guard.mmcss_revert_fn = Some(revert_fn);
                    }
                }
            }

            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL as i32);
        }
        guard
    }
}

impl Drop for HighResCaptureThreadGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.mmcss_handle.is_null() {
                if let Some(revert) = self.mmcss_revert_fn {
                    let _ = revert(self.mmcss_handle);
                }
                self.mmcss_handle = ptr::null_mut();
            }
            if self.timer_active {
                if let Some(end_fn) = self.time_end_fn {
                    let _ = end_fn(1);
                }
                self.timer_active = false;
            }
        }
    }
}
