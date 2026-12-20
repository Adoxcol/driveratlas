use crate::sysinfo::collect_system_info;
use driveratlas_core::{
    DeviceClass, DeviceRecord, DriverPackageType, DriverVersion, ParsedHardwareId, ScanReport,
    SignatureStatus,
};
use std::collections::HashMap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_DEVNODE_STATUS_FLAGS, CM_Get_DevNode_PropertyW, CM_Get_DevNode_Status,
    CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, CM_Locate_DevNodeW,
    CM_GETIDLIST_FILTER_PRESENT, CM_LOCATE_DEVNODE_NORMAL, CM_PROB, CR_BUFFER_SMALL,
    CR_NO_SUCH_VALUE, CR_SUCCESS, DN_HAS_PROBLEM,
};
use windows::Win32::Devices::Properties::{
    DEVPKEY_Device_Class, DEVPKEY_Device_CompatibleIds, DEVPKEY_Device_DeviceDesc,
    DEVPKEY_Device_DriverDate, DEVPKEY_Device_DriverInfPath, DEVPKEY_Device_DriverProvider,
    DEVPKEY_Device_DriverVersion, DEVPKEY_Device_ExtendedConfigurationIds,
    DEVPKEY_Device_FriendlyName, DEVPKEY_Device_HardwareIds, DEVPKEY_Device_Manufacturer,
    DEVPKEY_Device_ProblemCode, DEVPROPKEY, DEVPROPTYPE, DEVPROP_TYPE_FILETIME,
    DEVPROP_TYPE_STRING, DEVPROP_TYPE_STRING_LIST, DEVPROP_TYPE_UINT32,
};
use windows::Win32::Foundation::{FILETIME, HANDLE, HWND, INVALID_HANDLE_VALUE, SYSTEMTIME};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_REVOKE_WHOLECHAIN, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::System::Time::FileTimeToSystemTime;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("Windows CfgMgr32 call '{op}' failed with CONFIGRET {code:#x}")]
    CfgMgr { op: &'static str, code: u32 },
}

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    /// When false, filters out purely virtual/software noise devices while preserving all
    /// hardware classes and any device with a problem or missing driver.
    pub include_all_virtual: bool,
    /// When true, runs offline WinVerifyTrust verification on unique OEM catalog/INF files.
    pub verify_signatures: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            include_all_virtual: false,
            verify_signatures: true,
        }
    }
}

pub trait HardwareScanner {
    fn scan(&self, options: ScanOptions) -> Result<ScanReport, ScanError>;
}

pub struct WindowsHardwareScanner;

impl HardwareScanner for WindowsHardwareScanner {
    fn scan(&self, options: ScanOptions) -> Result<ScanReport, ScanError> {
        let started = Instant::now();
        let system_info = collect_system_info();
        let instance_ids = enumerate_present_device_ids()?;

        let mut sig_cache: HashMap<String, SignatureStatus> = HashMap::new();
        let mut devices = Vec::with_capacity(instance_ids.len());

        for instance_id in instance_ids {
            let Some(record) =
                inspect_device(&instance_id, options, &mut sig_cache)
            else {
                continue;
            };

            if !options.include_all_virtual && should_filter_virtual(&record) {
                continue;
            }

            devices.push(record);
        }

        // Sort deterministically: problems first, then by triage class rank, then display name.
        devices.sort_by(|a, b| {
            let a_prob = a.has_problem || (a.driver_version.is_none() && a.inf_path.is_none());
            let b_prob = b.has_problem || (b.driver_version.is_none() && b.inf_path.is_none());
            b_prob
                .cmp(&a_prob)
                .then_with(|| a.class.triage_rank().cmp(&b.class.triage_rank()))
                .then_with(|| {
                    a.display_name()
                        .to_ascii_lowercase()
                        .cmp(&b.display_name().to_ascii_lowercase())
                })
        });

        let duration_ms = started.elapsed().as_millis() as u64;
        let summary = ScanReport::compute_summary(&devices);
        let epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(ScanReport {
            scan_id: format!("scan-{epoch_secs}"),
            timestamp_utc: format_utc_now(),
            scan_duration_ms: duration_ms,
            system_info,
            devices,
            summary,
        })
    }
}

fn should_filter_virtual(dev: &DeviceRecord) -> bool {
    if dev.has_problem || dev.problem_code.is_some() {
        return false;
    }
    let upper = dev.instance_id.to_ascii_uppercase();
    if upper.starts_with("SWD\\") || upper.starts_with("ROOT\\") || upper.starts_with("HTREE\\") {
        // Keep audio endpoints or explicitly missing/problem devices, skip generic SWD enumerator noise.
        return !matches!(
            dev.class,
            DeviceClass::Gpu | DeviceClass::Network | DeviceClass::Bluetooth | DeviceClass::Storage
        );
    }
    false
}

fn enumerate_present_device_ids() -> Result<Vec<String>, ScanError> {
    unsafe {
        let mut len = 0u32;
        let cr = CM_Get_Device_ID_List_SizeW(&mut len, PCWSTR::null(), CM_GETIDLIST_FILTER_PRESENT);
        if cr != CR_SUCCESS {
            return Err(ScanError::CfgMgr {
                op: "CM_Get_Device_ID_List_SizeW",
                code: cr.0,
            });
        }
        if len == 0 {
            return Ok(Vec::new());
        }

        let mut buf = vec![0u16; len as usize + 2];
        let cr = CM_Get_Device_ID_ListW(PCWSTR::null(), &mut buf, CM_GETIDLIST_FILTER_PRESENT);
        if cr != CR_SUCCESS {
            return Err(ScanError::CfgMgr {
                op: "CM_Get_Device_ID_ListW",
                code: cr.0,
            });
        }

        Ok(parse_multi_sz(&buf))
    }
}

fn inspect_device(
    instance_id: &str,
    options: ScanOptions,
    sig_cache: &mut HashMap<String, SignatureStatus>,
) -> Option<DeviceRecord> {
    let instance_w = to_wide_null(instance_id);
    let mut devinst = 0u32;

    unsafe {
        let cr = CM_Locate_DevNodeW(
            &mut devinst,
            PCWSTR(instance_w.as_ptr()),
            CM_LOCATE_DEVNODE_NORMAL,
        );
        if cr != CR_SUCCESS {
            return None;
        }
    }

    let friendly_name = read_prop_string(devinst, &DEVPKEY_Device_FriendlyName).unwrap_or_default();
    let description = read_prop_string(devinst, &DEVPKEY_Device_DeviceDesc).unwrap_or_default();
    let manufacturer = read_prop_string(devinst, &DEVPKEY_Device_Manufacturer).unwrap_or_default();
    let raw_class = read_prop_string(devinst, &DEVPKEY_Device_Class).unwrap_or_default();
    let hardware_ids = read_prop_string_list(devinst, &DEVPKEY_Device_HardwareIds);
    let compatible_ids = read_prop_string_list(devinst, &DEVPKEY_Device_CompatibleIds);
    let driver_version_raw = read_prop_string(devinst, &DEVPKEY_Device_DriverVersion);
    let driver_date = read_prop_filetime(devinst, &DEVPKEY_Device_DriverDate);
    let inf_path = read_prop_string(devinst, &DEVPKEY_Device_DriverInfPath);
    let driver_provider = read_prop_string(devinst, &DEVPKEY_Device_DriverProvider);
    let extended_infs = read_prop_string_list(devinst, &DEVPKEY_Device_ExtendedConfigurationIds);

    let (status_flags, cm_problem) = read_devnode_status(devinst);
    let prop_problem = read_prop_u32(devinst, &DEVPKEY_Device_ProblemCode);
    let has_problem = (status_flags & DN_HAS_PROBLEM.0) != 0 || prop_problem.unwrap_or(0) != 0;
    let problem_code = if has_problem {
        prop_problem.or(if cm_problem != 0 { Some(cm_problem) } else { None })
    } else {
        None
    };
    let problem_description = problem_code.map(|c| describe_cm_problem(c).to_string());

    let class = DeviceClass::from_windows_class(
        if raw_class.is_empty() {
            None
        } else {
            Some(raw_class.as_str())
        },
        has_problem && raw_class.is_empty(),
    );

    let primary_parsed_hwid = hardware_ids.first().map(|h| ParsedHardwareId::parse(h));
    let driver_version = driver_version_raw
        .as_deref()
        .and_then(|raw| raw.parse::<DriverVersion>().ok());

    let package_type = classify_package_type(
        inf_path.as_deref(),
        driver_provider.as_deref(),
        &extended_infs,
    );

    let signature_status = if options.verify_signatures {
        verify_driver_signature_cached(
            inf_path.as_deref(),
            driver_provider.as_deref(),
            sig_cache,
        )
    } else {
        SignatureStatus::Unknown
    };

    Some(DeviceRecord {
        instance_id: instance_id.to_string(),
        friendly_name,
        description,
        class,
        raw_class,
        manufacturer,
        hardware_ids,
        compatible_ids,
        primary_parsed_hwid,
        driver_version,
        driver_version_raw,
        driver_date,
        inf_path,
        extended_infs,
        driver_provider,
        package_type,
        signature_status,
        problem_code,
        problem_description,
        is_present: true,
        has_problem,
    })
}

fn classify_package_type(
    inf_path: Option<&str>,
    provider: Option<&str>,
    extended_infs: &[String],
) -> DriverPackageType {
    let Some(inf) = inf_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return DriverPackageType::Unknown;
    };
    let inf_lower = inf.to_ascii_lowercase();
    let is_oem_inf = inf_lower.starts_with("oem");
    let prov_lower = provider.unwrap_or_default().to_ascii_lowercase();

    if !is_oem_inf && prov_lower.contains("microsoft") {
        return DriverPackageType::Inbox;
    }

    if is_oem_inf {
        let oem_provider = ["dell", "lenovo", "hp", "hewlett", "asus", "acer", "msi", "gigabyte"]
            .iter()
            .any(|o| prov_lower.contains(o));
        // An OEM-branded provider or attached extension INFs marks an OEM-customized package.
        if !extended_infs.is_empty() || oem_provider {
            return DriverPackageType::OemDch;
        }
        return DriverPackageType::GenericDch;
    }

    DriverPackageType::Legacy
}

fn verify_driver_signature_cached(
    inf_path: Option<&str>,
    provider: Option<&str>,
    cache: &mut HashMap<String, SignatureStatus>,
) -> SignatureStatus {
    let Some(inf) = inf_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return SignatureStatus::Unknown;
    };
    let key = inf.to_ascii_lowercase();
    if let Some(&status) = cache.get(&key) {
        return status;
    }

    let status = compute_inf_signature_status(inf, provider);
    cache.insert(key, status);
    status
}

fn compute_inf_signature_status(inf: &str, provider: Option<&str>) -> SignatureStatus {
    let inf_lower = inf.to_ascii_lowercase();
    if !inf_lower.starts_with("oem") {
        if provider
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("microsoft")
        {
            return SignatureStatus::VerifiedMicrosoft;
        }
        return SignatureStatus::CatalogSigned;
    }

    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let full_inf = Path::new(&win_dir).join("INF").join(inf);

    // Check if the INF specifies a CatalogFile and look for the corresponding installed .cat
    // in CatRoot or alongside the INF in DriverStore.
    if let Some(cat_name) = parse_inf_catalog_file(&full_inf) {
        let cat_root = Path::new(&win_dir)
            .join("System32")
            .join("CatRoot")
            .join("{F750E6C3-38EE-11D1-85E5-00C04FC295EE}");

        // Windows renames OEM catalogs in CatRoot to oemN.cat or preserves catalog name.
        let direct_cat = cat_root.join(&cat_name);
        if direct_cat.exists() {
            return verify_file_authenticode(&direct_cat);
        }

        // Fallback: oemXX.inf -> oemXX.cat in CatRoot
        let oem_cat_name = Path::new(inf).with_extension("cat");
        let oem_cat = cat_root.join(oem_cat_name);
        if oem_cat.exists() {
            return verify_file_authenticode(&oem_cat);
        }

        return SignatureStatus::CatalogSigned;
    }

    SignatureStatus::Unknown
}

fn parse_inf_catalog_file(inf_path: &Path) -> Option<String> {
    let Ok(bytes) = std::fs::read(inf_path) else {
        return None;
    };

    // INF files can be UTF-16LE (with BOM) or UTF-8/ANSI.
    let text = if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };

    for line in text.lines().take(80) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if key == "catalogfile" || key.starts_with("catalogfile.") {
                let val = v.split(';').next().unwrap_or("").trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

pub fn verify_file_authenticode(path: &Path) -> SignatureStatus {
    verify_authenticode(path, false)
}

/// Download verification includes online certificate-chain revocation checks.
pub fn verify_file_authenticode_online(path: &Path) -> SignatureStatus {
    verify_authenticode(path, true)
}

fn verify_authenticode(path: &Path, online: bool) -> SignatureStatus {
    let path_w = to_wide_null(&path.to_string_lossy());
    unsafe {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(path_w.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut trust_data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: if online { WTD_REVOKE_WHOLECHAIN } else { WTD_REVOKE_NONE },
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: if online { WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT } else { WTD_CACHE_ONLY_URL_RETRIEVAL },
            ..Default::default()
        };

        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let hwnd = HWND(INVALID_HANDLE_VALUE.0);
        let status = WinVerifyTrust(
            hwnd,
            &mut action,
            &mut trust_data as *mut WINTRUST_DATA as *mut _,
        );

        // Close state handle allocated by WTD_STATEACTION_VERIFY.
        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            hwnd,
            &mut action,
            &mut trust_data as *mut WINTRUST_DATA as *mut _,
        );

        if status == 0 {
            SignatureStatus::VerifiedVendor
        } else {
            SignatureStatus::Invalid
        }
    }
}

fn read_devnode_status(devinst: u32) -> (u32, u32) {
    unsafe {
        let mut status = CM_DEVNODE_STATUS_FLAGS::default();
        let mut problem = CM_PROB::default();
        let cr = CM_Get_DevNode_Status(&mut status, &mut problem, devinst, 0);
        if cr == CR_SUCCESS {
            (status.0, problem.0)
        } else {
            (0, 0)
        }
    }
}

fn read_raw_property(devinst: u32, key: &DEVPROPKEY) -> Option<(DEVPROPTYPE, Vec<u8>)> {
    unsafe {
        let mut prop_type = DEVPROPTYPE::default();
        let mut size = 0u32;
        let cr = CM_Get_DevNode_PropertyW(devinst, key, &mut prop_type, None, &mut size, 0);
        if cr == CR_NO_SUCH_VALUE || size == 0 {
            return None;
        }
        if cr != CR_BUFFER_SMALL && cr != CR_SUCCESS {
            return None;
        }

        let mut buf = vec![0u8; size as usize];
        let cr = CM_Get_DevNode_PropertyW(
            devinst,
            key,
            &mut prop_type,
            Some(buf.as_mut_ptr()),
            &mut size,
            0,
        );
        if cr != CR_SUCCESS {
            return None;
        }
        buf.truncate(size as usize);
        Some((prop_type, buf))
    }
}

fn read_prop_string(devinst: u32, key: &DEVPROPKEY) -> Option<String> {
    let (ptype, bytes) = read_raw_property(devinst, key)?;
    if ptype != DEVPROP_TYPE_STRING {
        return None;
    }
    let u16s = bytes_to_u16_vec(&bytes);
    let end = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
    let s = OsString::from_wide(&u16s[..end])
        .to_string_lossy()
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_prop_string_list(devinst: u32, key: &DEVPROPKEY) -> Vec<String> {
    let Some((ptype, bytes)) = read_raw_property(devinst, key) else {
        return Vec::new();
    };
    if ptype != DEVPROP_TYPE_STRING_LIST {
        return Vec::new();
    }
    let u16s = bytes_to_u16_vec(&bytes);
    parse_multi_sz(&u16s)
}

fn read_prop_u32(devinst: u32, key: &DEVPROPKEY) -> Option<u32> {
    let (ptype, bytes) = read_raw_property(devinst, key)?;
    if ptype != DEVPROP_TYPE_UINT32 || bytes.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_prop_filetime(devinst: u32, key: &DEVPROPKEY) -> Option<String> {
    let (ptype, bytes) = read_raw_property(devinst, key)?;
    if ptype != DEVPROP_TYPE_FILETIME || bytes.len() < 8 {
        return None;
    }
    let low = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let high = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if low == 0 && high == 0 {
        return None;
    }
    let ft = FILETIME {
        dwLowDateTime: low,
        dwHighDateTime: high,
    };
    let mut st = SYSTEMTIME::default();
    unsafe {
        if FileTimeToSystemTime(&ft, &mut st).is_ok() && st.wYear >= 1980 {
            Some(format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay))
        } else {
            None
        }
    }
}

fn bytes_to_u16_vec(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

fn parse_multi_sz(buf: &[u16]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (idx, &ch) in buf.iter().enumerate() {
        if ch == 0 {
            if idx == start {
                break;
            }
            let s = OsString::from_wide(&buf[start..idx])
                .to_string_lossy()
                .trim()
                .to_string();
            if !s.is_empty() {
                out.push(s);
            }
            start = idx + 1;
        }
    }
    out
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date conversion from UNIX epoch seconds (Howard Hinnant's algorithm)
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn describe_cm_problem(code: u32) -> &'static str {
    match code {
        1 => "Code 1: Device is not configured correctly",
        3 => "Code 3: Driver might be corrupted or system is low on memory",
        10 => "Code 10: Device cannot start",
        12 => "Code 12: Cannot find enough free resources",
        14 => "Code 14: Restart required to finish device setup",
        18 => "Code 18: Reinstall the drivers for this device",
        19 => "Code 19: Windows cannot start this hardware device (registry incomplete)",
        21 => "Code 21: Windows is removing this device",
        22 => "Code 22: This device is disabled",
        24 => "Code 24: Device is not present or not working properly",
        28 => "Code 28: Drivers for this device are not installed",
        29 => "Code 29: Device is disabled because firmware did not assign resources",
        31 => "Code 31: Device is not working properly (driver failed to load)",
        32 => "Code 32: A driver service for this device has been disabled",
        37 => "Code 37: Windows cannot initialize the device driver",
        39 => "Code 39: Windows cannot load the device driver (corrupted or missing)",
        43 => "Code 43: Windows has stopped this device because it reported problems",
        45 => "Code 45: Currently, this hardware device is not connected",
        47 => "Code 47: Prepared for safe removal",
        48 => "Code 48: Software for this device has been blocked from starting",
        52 => "Code 52: Windows cannot verify the digital signature for the drivers",
        54 => "Code 54: Device failed and has been reset",
        _ => "Device reported a Windows Configuration Manager error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_driver_package_types() {
        let none: &[String] = &[];
        let ext = vec!["oem99.inf".to_string()];
        let cases = [
            (Some("display.inf"), Some("Microsoft"), none, DriverPackageType::Inbox),
            (Some("oem12.inf"), Some("Dell Inc."), none, DriverPackageType::OemDch),
            (Some("oem12.inf"), Some("NVIDIA"), ext.as_slice(), DriverPackageType::OemDch),
            (Some("oem12.inf"), Some("NVIDIA"), none, DriverPackageType::GenericDch),
            (Some("vendor.inf"), Some("Realtek"), none, DriverPackageType::Legacy),
            (None, Some("NVIDIA"), none, DriverPackageType::Unknown),
        ];
        for (inf, provider, extended, expected) in cases {
            assert_eq!(classify_package_type(inf, provider, extended), expected, "{inf:?} {provider:?}");
        }
    }

    #[test]
    fn live_scan_completes_under_three_seconds() {
        let scanner = WindowsHardwareScanner;
        let report = scanner.scan(ScanOptions::default()).expect("scan should succeed");
        assert!(
            report.scan_duration_ms < 3000,
            "scan took {} ms",
            report.scan_duration_ms
        );
        assert!(
            !report.devices.is_empty(),
            "expected at least some hardware devices"
        );
        assert!(!report.system_info.build_number.is_empty());
    }
}
