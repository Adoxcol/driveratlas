use driveratlas_core::SystemInfo;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::{GetSystemFirmwareTable, FIRMWARE_TABLE_PROVIDER};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SmbiosInfo {
    pub system_manufacturer: String,
    pub system_product: String,
    pub baseboard_manufacturer: String,
    pub baseboard_product: String,
}

/// Collects Windows OS build, HVCI status, and SMBIOS hardware identity without WMI.
pub fn collect_system_info() -> SystemInfo {
    let nt_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let mut os_name = read_reg_string(HKEY_LOCAL_MACHINE, nt_key, "ProductName")
        .unwrap_or_else(|| "Windows".to_string());
    let display_version = read_reg_string(HKEY_LOCAL_MACHINE, nt_key, "DisplayVersion")
        .or_else(|| read_reg_string(HKEY_LOCAL_MACHINE, nt_key, "ReleaseId"))
        .unwrap_or_default();
    let build_number =
        read_reg_string(HKEY_LOCAL_MACHINE, nt_key, "CurrentBuildNumber").unwrap_or_default();
    let ubr = read_reg_dword(HKEY_LOCAL_MACHINE, nt_key, "UBR").unwrap_or(0);

    // Windows 11 keeps ProductName as "Windows 10 ..." in the registry for compatibility,
    // while CurrentBuildNumber >= 22000 indicates Windows 11.
    if let Ok(build_num) = build_number.parse::<u32>() {
        if build_num >= 22000 && os_name.contains("Windows 10") {
            os_name = os_name.replace("Windows 10", "Windows 11");
        }
    }

    let hvci_key =
        r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
    let hvci_enabled = read_reg_dword(HKEY_LOCAL_MACHINE, hvci_key, "Enabled").map(|v| v != 0);

    let smbios = read_smbios_firmware_table().unwrap_or_default();
    let is_oem_system = detect_oem_system(&smbios.system_manufacturer);

    SystemInfo {
        os_name,
        display_version,
        build_number,
        ubr,
        architecture: std::env::consts::ARCH.to_string(),
        system_manufacturer: smbios.system_manufacturer,
        system_product: smbios.system_product,
        baseboard_manufacturer: smbios.baseboard_manufacturer,
        baseboard_product: smbios.baseboard_product,
        is_oem_system,
        hvci_enabled,
    }
}

fn detect_oem_system(manufacturer: &str) -> bool {
    let m = manufacturer.trim().to_ascii_lowercase();
    if m.is_empty()
        || m.contains("to be filled")
        || m.contains("system manufacturer")
        || m.contains("default string")
    {
        return false;
    }
    ["dell", "lenovo", "hp", "hewlett", "asus", "acer", "msi", "razer", "samsung", "lg", "microsoft", "framework"]
        .iter()
        .any(|oem| m.contains(oem))
}

fn read_smbios_firmware_table() -> Option<SmbiosInfo> {
    // 'RSMB' as big-endian u32 provider signature.
    let provider = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    unsafe {
        let size = GetSystemFirmwareTable(provider, 0, None);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let written = GetSystemFirmwareTable(provider, 0, Some(&mut buf));
        if written == 0 || (written as usize) < 8 {
            return None;
        }
        // RawSMBIOSData header is 8 bytes:
        // Used20CallingMethod(1), SMBIOSMajorVersion(1), SMBIOSMinorVersion(1),
        // DmiRevision(1), Length(4), SMBIOSTableData[]
        Some(parse_smbios_strings(&buf[8..written as usize]))
    }
}

/// Parses SMBIOS Type 1 (System Information) and Type 2 (Baseboard Information) from raw SMBIOS table bytes.
pub fn parse_smbios_strings(table: &[u8]) -> SmbiosInfo {
    let mut info = SmbiosInfo::default();
    let mut pos = 0usize;

    while pos + 4 <= table.len() {
        let struct_type = table[pos];
        let struct_len = table[pos + 1] as usize;
        if struct_len < 4 || pos + struct_len > table.len() {
            break;
        }

        let formatted = &table[pos..pos + struct_len];
        let mut str_pos = pos + struct_len;

        // Collect null-terminated strings until double-null terminator.
        let mut strings: Vec<String> = Vec::new();
        while str_pos < table.len() {
            if table[str_pos] == 0 {
                // Empty string at start means double-null (or end of empty string section)
                str_pos += 1;
                if strings.is_empty() && str_pos < table.len() && table[str_pos] == 0 {
                    str_pos += 1;
                }
                break;
            }
            let start = str_pos;
            while str_pos < table.len() && table[str_pos] != 0 {
                str_pos += 1;
            }
            let s = String::from_utf8_lossy(&table[start..str_pos]).trim().to_string();
            strings.push(s);
            if str_pos < table.len() && table[str_pos] == 0 {
                str_pos += 1;
            }
            if str_pos < table.len() && table[str_pos] == 0 {
                str_pos += 1;
                break;
            }
        }

        let get_str = |idx_byte: Option<u8>| -> String {
            match idx_byte {
                Some(idx) if idx > 0 => strings
                    .get((idx - 1) as usize)
                    .cloned()
                    .unwrap_or_default(),
                _ => String::new(),
            }
        };

        if struct_type == 1 && formatted.len() >= 6 {
            // Type 1: offset 4 = Manufacturer, offset 5 = Product Name
            info.system_manufacturer = get_str(formatted.get(4).copied());
            info.system_product = get_str(formatted.get(5).copied());
        } else if struct_type == 2 && formatted.len() >= 6 {
            // Type 2: offset 4 = Manufacturer, offset 5 = Product
            info.baseboard_manufacturer = get_str(formatted.get(4).copied());
            info.baseboard_product = get_str(formatted.get(5).copied());
        } else if struct_type == 127 {
            // End-of-table structure
            break;
        }

        pos = str_pos;
    }

    info
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }

        let mut reg_type = REG_VALUE_TYPE::default();
        let mut byte_len = 0u32;
        let query_len = RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        );
        if query_len.is_err() || byte_len == 0 || reg_type != REG_SZ {
            let _ = RegCloseKey(hkey);
            return None;
        }

        let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
        let query_data = RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut byte_len),
        );
        let _ = RegCloseKey(hkey);
        if query_data.is_err() {
            return None;
        }

        let valid_u16 = (byte_len as usize) / 2;
        let slice = &buf[..valid_u16.min(buf.len())];
        let trimmed_end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Some(
            OsString::from_wide(&slice[..trimmed_end])
                .to_string_lossy()
                .trim()
                .to_string(),
        )
    }
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide_null(subkey);
    let value_w = to_wide_null(value_name);

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }

        let mut reg_type = REG_VALUE_TYPE::default();
        let mut val = 0u32;
        let mut byte_len = std::mem::size_of::<u32>() as u32;
        let res = RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut byte_len),
        );
        let _ = RegCloseKey(hkey);
        if res.is_ok() && reg_type == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_smbios_type1_and_type2() {
        let mut raw = Vec::new();
        // Type 1: len=6, handle=1, mfg=1, product=2
        raw.extend_from_slice(&[1, 6, 1, 0, 1, 2]);
        raw.extend_from_slice(b"Dell Inc.\0XPS 15 9530\0\0");
        // Type 2: len=6, handle=2, mfg=1, product=2
        raw.extend_from_slice(&[2, 6, 2, 0, 1, 2]);
        raw.extend_from_slice(b"Dell Inc.\00PHW49\0\0");
        // Type 127 end of table
        raw.extend_from_slice(&[127, 4, 3, 0, 0, 0]);

        let parsed = parse_smbios_strings(&raw);
        assert_eq!(parsed.system_manufacturer, "Dell Inc.");
        assert_eq!(parsed.system_product, "XPS 15 9530");
        assert_eq!(parsed.baseboard_manufacturer, "Dell Inc.");
        assert_eq!(parsed.baseboard_product, "0PHW49");
    }

    #[test]
    fn collects_live_windows_system_info() {
        let info = collect_system_info();
        assert!(!info.build_number.is_empty());
        assert!(!info.os_name.is_empty());
    }
}
