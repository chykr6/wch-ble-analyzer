use super::*;
use std::{
    io,
    mem::{size_of, zeroed},
    ptr::*,
};
use windows_sys::{
    Win32::{
        Devices::DeviceAndDriverInstallation::*, Foundation::*, Storage::FileSystem::*,
        System::IO::DeviceIoControl,
    },
    core::GUID,
};
pub const WCH: GUID = GUID::from_u128(0x06639281_9e73_401f_ac76_18f23c405aa2);
const USB: GUID = GUID::from_u128(0xa5dcbf10_6530_11d2_901f_00c04fb951ed);
struct Set(HDEVINFO);
impl Drop for Set {
    fn drop(&mut self) {
        unsafe {
            SetupDiDestroyDeviceInfoList(self.0);
        }
    }
}
pub fn enumerate() -> Result<Vec<Device>> {
    let mut out = vec![];
    for guid in [WCH, USB] {
        // SetupDi detail records end in a variable length UTF-16 string. Allocate aligned storage.
        unsafe {
            let h = SetupDiGetClassDevsW(
                &guid,
                null(),
                null_mut(),
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            );
            ensure!(h as isize != -1, "{}", io::Error::last_os_error());
            let _set = Set(h);
            for i in 0.. {
                let mut iface: SP_DEVICE_INTERFACE_DATA = zeroed();
                iface.cbSize = size_of_val(&iface) as _;
                if SetupDiEnumDeviceInterfaces(h, null(), &guid, i, &mut iface) == 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(259) {
                        break;
                    }
                    return Err(err.into());
                }
                let mut info: SP_DEVINFO_DATA = zeroed();
                info.cbSize = size_of_val(&info) as _;
                let mut buf = [0u32; 1024];
                let detail = buf.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
                (*detail).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as _;
                if SetupDiGetDeviceInterfaceDetailW(h, &iface, detail, 4096, null_mut(), &mut info)
                    == 0
                {
                    return Err(io::Error::last_os_error().into());
                }
                let s =
                    std::slice::from_raw_parts(addr_of!((*detail).DevicePath).cast::<u16>(), 2046);
                let path = wide(s);
                if !path.to_ascii_lowercase().contains("#vid_1a86&pid_8009#") {
                    continue;
                }
                let mut srv = [0u16; 256];
                if SetupDiGetDeviceRegistryPropertyW(
                    h,
                    &info,
                    SPDRP_SERVICE,
                    null_mut(),
                    srv.as_mut_ptr().cast(),
                    512,
                    null_mut(),
                ) == 0
                {
                    continue;
                }
                let service = wide(&srv);
                if guid.data1 == WCH.data1 && !service.eq_ignore_ascii_case("winusb") {
                    out.push(Device {
                        path,
                        service,
                        backend: "wch",
                        channel: 0,
                    })
                } else if guid.data1 == USB.data1
                    && !service.eq_ignore_ascii_case("winusb")
                    && !out
                        .iter()
                        .any(|d| d.path.split("#{").next() == path.split("#{").next())
                {
                    out.push(Device {
                        path,
                        service,
                        backend: "unsupported",
                        channel: 0,
                    })
                }
            }
        }
    }
    Ok(out)
}
fn wide(s: &[u16]) -> String {
    String::from_utf16_lossy(&s[..s.iter().position(|&x| x == 0).unwrap_or(s.len())])
}
pub struct Native(HANDLE);
impl Native {
    pub fn open(path: &str) -> Result<Self> {
        let s: Vec<_> = path.encode_utf16().chain([0]).collect();
        let h = unsafe {
            CreateFileW(
                s.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                3,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error()).context("Close BleAnalyzer and retry");
        }
        let mut me = Self(h);
        me.io(11, &[1], 0)?;
        me.io(16, &[2], 0)?;
        Ok(me)
    }
    fn io(&mut self, op: u32, data: &[u8], n: usize) -> Result<Vec<u8>> {
        ensure!(data.len() <= 4096 && n <= 4096);
        let mut b = [0u8; 4104];
        b[..4].copy_from_slice(&op.to_le_bytes());
        b[4..8].copy_from_slice(&(n.max(data.len()) as u32).to_le_bytes());
        b[8..8 + data.len()].copy_from_slice(data);
        let (input, output) = match op {
            6 => (8, n + 8),
            7 => (8 + data.len(), 8),
            _ => (72, 72),
        };
        let mut got = 0;
        let ptr = b.as_mut_ptr().cast();
        // Buffered synchronous IOCTL uses the same allocation in both directions.
        if unsafe {
            DeviceIoControl(
                self.0,
                0x223cdc,
                ptr,
                input as _,
                ptr,
                output as _,
                &mut got,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        // The input header shares this buffer. A short reply would otherwise
        // appear to confirm exactly the number of bytes that we requested.
        if matches!(op, 6 | 7) {
            ensure!(got >= 8, "short driver header: {got}");
        }
        let len = u32::from_le_bytes(b[4..8].try_into()?) as usize;
        if op == 7 {
            ensure!(len == data.len(), "short write")
        }
        if op == 6 {
            ensure!(
                len <= n && got as usize >= 8 + len,
                "invalid driver count {got}/{len}"
            );
            return Ok(b[8..8 + len].to_vec());
        }
        Ok(vec![])
    }
}
impl UsbTransport for Native {
    fn write(&mut self, d: &[u8]) -> Result<()> {
        self.io(7, d, 0)?;
        Ok(())
    }
    fn read(&mut self) -> Result<Vec<u8>> {
        self.io(6, &[], 4096)
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        let _ = self.io(11, &[0], 0);
        let _ = self.io(16, &[0], 0);
        unsafe {
            CloseHandle(self.0);
        }
    }
}
