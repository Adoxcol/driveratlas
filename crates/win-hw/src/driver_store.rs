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

use driveratlas_core::{DriverVersion, HwidMatchRank, match_hwid_rank};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DiInstallDevice, DiRollbackDriver, SetupCopyOEMInfW, SetupDiBuildDriverInfoList,
    SetupDiCreateDeviceInfoList, SetupDiDestroyDeviceInfoList, SetupDiEnumDriverInfoW,
    SetupDiGetDeviceInstallParamsW, SetupDiGetDriverInfoDetailW, SetupDiOpenDeviceInfoW,
    SetupDiSetDeviceInstallParamsW, DIINSTALLDEVICE_FLAGS, DIROLLBACKDRIVER_FLAGS, DI_ENUMSINGLEINF,
    DI_QUIETINSTALL, HDEVINFO, SPOST_PATH, SP_COPY_STYLE, SP_DEVINFO_DATA, SP_DEVINSTALL_PARAMS_W,
    SP_DRVINFO_DATA_V2_W, SP_DRVINFO_DETAIL_DATA_W, SPDIT_COMPATDRIVER,
};
use windows::Win32::Foundation::{BOOL, HWND, ERROR_NO_MORE_ITEMS};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfMatch {
    pub hardware_id: String,
    pub version: DriverVersion,
    pub rank: HwidMatchRank,
}

struct DeviceInfoSet(HDEVINFO);
impl Drop for DeviceInfoSet {
    fn drop(&mut self) { let _ = unsafe { SetupDiDestroyDeviceInfoList(self.0) }; }
}

fn native_error(error: windows::core::Error) -> std::io::Error {
    std::io::Error::other(error.to_string())
}

fn open_device(instance_id: &str) -> std::io::Result<(DeviceInfoSet, SP_DEVINFO_DATA)> {
    if instance_id.trim().is_empty() || instance_id.contains('\0') { return Err(std::io::Error::other("Invalid device instance ID")); }
    let wide: Vec<_> = instance_id.encode_utf16().chain(Some(0)).collect();
    let set = DeviceInfoSet(unsafe { SetupDiCreateDeviceInfoList(None, HWND::default()) }.map_err(native_error)?);
    let mut device = SP_DEVINFO_DATA { cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32, ..Default::default() };
    unsafe { SetupDiOpenDeviceInfoW(set.0, PCWSTR(wide.as_ptr()), HWND::default(), 0, Some(&mut device)) }.map_err(native_error)?;
    Ok((set, device))
}

fn inf_driver_version(raw: u64) -> DriverVersion {
    DriverVersion::new((raw >> 48) as u16, (raw >> 32) as u16, (raw >> 16) as u16, raw as u16)
}

fn first_hardware_id(set: HDEVINFO, device: &SP_DEVINFO_DATA, driver: &SP_DRVINFO_DATA_V2_W) -> std::io::Result<Option<String>> {
    let mut needed = 0u32;
    let _ = unsafe { SetupDiGetDriverInfoDetailW(set, Some(device), driver, None, 0, Some(&mut needed)) };
    if needed < std::mem::size_of::<SP_DRVINFO_DETAIL_DATA_W>() as u32 || needed > 1024 * 1024 {
        return Err(std::io::Error::other("Invalid INF driver information size"));
    }
    // The variable-length detail structure is pointer-aligned on Windows.
    let mut words = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    let detail = words.as_mut_ptr().cast::<SP_DRVINFO_DETAIL_DATA_W>();
    unsafe {
        (*detail).cbSize = std::mem::size_of::<SP_DRVINFO_DETAIL_DATA_W>() as u32;
        SetupDiGetDriverInfoDetailW(set, Some(device), driver, Some(detail), needed, None).map_err(native_error)?;
        let offset = std::mem::offset_of!(SP_DRVINFO_DETAIL_DATA_W, HardwareID);
        let count = (needed as usize - offset) / std::mem::size_of::<u16>();
        let hardware_len = (*detail).CompatIDsOffset as usize;
        if hardware_len <= 1 || hardware_len > count { return Ok(None); }
        let chars = std::slice::from_raw_parts(words.as_ptr().cast::<u8>().add(offset).cast::<u16>(), hardware_len);
        let end = chars.iter().position(|value| *value == 0).unwrap_or(chars.len());
        Ok((end > 0).then(|| String::from_utf16_lossy(&chars[..end])))
    }
}

fn matching_inf(
    instance_id: &str, path: &Path, hardware_ids: &[String], require_subsystem: bool,
    expected: Option<DriverVersion>, apply: bool,
) -> std::io::Result<(InfMatch, bool)> {
    let path = std::path::absolute(path)?;
    let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (set, mut device) = open_device(instance_id)?;
    let mut parameters = SP_DEVINSTALL_PARAMS_W { cbSize: std::mem::size_of::<SP_DEVINSTALL_PARAMS_W>() as u32, ..Default::default() };
    unsafe { SetupDiGetDeviceInstallParamsW(set.0, Some(&device), &mut parameters) }.map_err(native_error)?;
    if wide.len() > parameters.DriverPath.len() { return Err(std::io::Error::other("INF path is too long for SetupAPI")); }
    parameters.DriverPath.fill(0);
    parameters.DriverPath[..wide.len()].copy_from_slice(&wide);
    parameters.Flags |= DI_ENUMSINGLEINF | DI_QUIETINSTALL;
    unsafe {
        SetupDiSetDeviceInstallParamsW(set.0, Some(&device), &parameters).map_err(native_error)?;
        SetupDiBuildDriverInfoList(set.0, Some(&mut device), SPDIT_COMPATDRIVER).map_err(native_error)?;
    }
    let mut best: Option<(InfMatch, SP_DRVINFO_DATA_V2_W)> = None;
    for index in 0..1024 {
        let mut driver = SP_DRVINFO_DATA_V2_W { cbSize: std::mem::size_of::<SP_DRVINFO_DATA_V2_W>() as u32, ..Default::default() };
        match unsafe { SetupDiEnumDriverInfoW(set.0, Some(&device), SPDIT_COMPATDRIVER, index, &mut driver) } {
            Ok(()) => {},
            Err(error) if error.code() == windows::core::HRESULT::from_win32(ERROR_NO_MORE_ITEMS.0) => break,
            Err(error) => return Err(native_error(error)),
        }
        let Some(id) = first_hardware_id(set.0, &device, &driver)? else { continue; };
        let Some(rank) = match_hwid_rank(hardware_ids, &[], &id) else { continue; };
        if require_subsystem && !matches!(rank, HwidMatchRank::ExactHardwareIdWithSubsys { .. }) { continue; }
        let version = inf_driver_version(driver.DriverVersion);
        if expected.is_some_and(|value| value != version) { continue; }
        if best.as_ref().is_none_or(|(old, _)| (rank, std::cmp::Reverse(version)) < (old.rank, std::cmp::Reverse(old.version))) {
            best = Some((InfMatch { hardware_id: id, version, rank }, driver));
        }
    }
    let (selected, driver) = best.ok_or_else(|| std::io::Error::other("Windows found no exact compatible INF driver for the selected device and OS"))?;
    let mut reboot = BOOL::default();
    if apply {
        unsafe { DiInstallDevice(HWND::default(), set.0, &device, Some(&driver), DIINSTALLDEVICE_FLAGS(0), Some(&mut reboot)) }.map_err(native_error)?;
    }
    Ok((selected, reboot.as_bool()))
}

pub fn inspect_matching_inf(instance_id: &str, path: &Path, hardware_ids: &[String], require_subsystem: bool, expected: Option<DriverVersion>) -> std::io::Result<InfMatch> {
    matching_inf(instance_id, path, hardware_ids, require_subsystem, expected, false).map(|(matched, _)| matched)
}

/// Locates the official published OEM INF after Windows has staged the package.
pub fn published_inf(path: &Path) -> std::io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut destination = [0u16; 260];
    unsafe { SetupCopyOEMInfW(PCWSTR(wide.as_ptr()), PCWSTR::null(), SPOST_PATH, SP_COPY_STYLE(0), Some(&mut destination), None, None) }.map_err(native_error)?;
    let end = destination.iter().position(|value| *value == 0).unwrap_or(destination.len());
    if end == 0 { return Err(std::io::Error::other("Windows did not return a published INF")); }
    Ok(PathBuf::from(OsString::from_wide(&destination[..end])))
}

pub fn install_published_inf(instance_id: &str, path: &Path, hardware_ids: &[String], require_subsystem: bool, expected: DriverVersion) -> std::io::Result<bool> {
    matching_inf(instance_id, path, hardware_ids, require_subsystem, Some(expected), true).map(|(_, reboot)| reboot)
}

pub fn rollback_device(instance_id: &str) -> std::io::Result<bool> {
    let (set, device) = open_device(instance_id)?;
    let mut reboot = BOOL::default();
    unsafe { DiRollbackDriver(set.0, &device, HWND::default(), DIROLLBACKDRIVER_FLAGS(0), Some(&mut reboot)) }.map_err(native_error)?;
    Ok(reboot.as_bool())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_windows_driver_version_without_comparing_text() {
        assert_eq!(inf_driver_version(0x0020_0000_000F_19EC), DriverVersion::new(32, 0, 15, 6636));
    }
}
