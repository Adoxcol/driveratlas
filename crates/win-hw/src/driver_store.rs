//! Native Windows helpers used by the explicit driver backup and recovery commands.
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use windows::core::PCWSTR;
use windows::Win32::Devices::DeviceAndDriverInstallation::{SetupVerifyInfFileW, SP_INF_SIGNER_INFO_V2_W};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

pub fn system_tool(name: &str) -> std::io::Result<PathBuf> {
    if !matches!(name, "pnputil.exe" | "expand.exe") {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Unknown system tool"));
    }
    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
    if length == 0 || length >= buffer.len() { return Err(std::io::Error::last_os_error()); }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..length])).join(name))
}

/// Windows verifies the INF against its signing catalog for the current platform.
pub fn verify_inf_signature(path: &Path) -> bool {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut info = SP_INF_SIGNER_INFO_V2_W { cbSize: std::mem::size_of::<SP_INF_SIGNER_INFO_V2_W>() as u32, ..Default::default() };
    unsafe { SetupVerifyInfFileW(PCWSTR(wide.as_ptr()), None, &mut info).as_bool() }
}
