use crate::{DiscoveryContext, DriverProvider, ProviderError, published_release_channel};
use driveratlas_core::{
    DeviceRecord, DriverCandidate, DriverPackageType, DriverVersion,
    ProviderId, match_hwid_rank,
};
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_BOOL};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::UpdateAgent::{
    IUpdate, IUpdateSession, IWindowsDriverUpdate, UpdateSession,
};
use windows::core::{BSTR, Interface};

#[derive(Debug, Clone)]
pub struct WuaDriverEntry {
    pub title: String,
    pub driver_class: String,
    pub release_channel: driveratlas_core::DriverReleaseChannel,
    pub hardware_id: String,
    pub manufacturer: String,
    pub model: String,
    pub release_date: Option<String>,
    pub support_url: Option<String>,
    pub size_bytes: Option<u64>,
    pub version: Option<DriverVersion>,
    pub version_raw: String,
}

/// Native Windows Update Agent (WUA) COM driver provider.
///
/// Optionally holds a pre-fetched list of pending driver updates so scanning 200+
/// devices only invokes `IUpdateSearcher::Search` once.
#[derive(Debug, Default, Clone)]
pub struct WuaProvider {
    cached_entries: Option<Vec<WuaDriverEntry>>,
}

impl WuaProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_cached_entries(entries: Vec<WuaDriverEntry>) -> Self {
        Self {
            cached_entries: Some(entries),
        }
    }

    /// Queries the local Windows Update Agent (`IsInstalled=0 and IsHidden=0 and Type='Driver'`) once
    /// and returns all pending driver entries.
    pub fn fetch_pending_drivers(online: bool) -> Result<Vec<WuaDriverEntry>, ProviderError> {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            let should_uninit = if hr.is_ok() {
                true
            } else if hr == RPC_E_CHANGED_MODE {
                false
            } else {
                return Err(ProviderError::Wua(format!(
                    "CoInitializeEx failed: 0x{:08x}",
                    hr.0
                )));
            };

            let result = query_wua_inner(online);
            if should_uninit {
                CoUninitialize();
            }
            result
        }
    }
}

unsafe fn query_wua_inner(online: bool) -> Result<Vec<WuaDriverEntry>, ProviderError> {
    let session: IUpdateSession =
        unsafe { CoCreateInstance(&UpdateSession, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| ProviderError::Wua(format!("CoCreateInstance(UpdateSession): {e}")))?;

    let searcher = unsafe { session.CreateUpdateSearcher() }
        .map_err(|e| ProviderError::Wua(format!("CreateUpdateSearcher: {e}")))?;

    let online_flag = VARIANT_BOOL::from(online);
    unsafe { searcher.SetOnline(online_flag) }
        .map_err(|e| ProviderError::Wua(format!("SetOnline: {e}")))?;

    let query = BSTR::from("IsInstalled=0 and IsHidden=0 and Type='Driver'");
    let search_res = unsafe { searcher.Search(&query) }
        .map_err(|e| ProviderError::Wua(format!("Search: {e}")))?;

    let updates = unsafe { search_res.Updates() }
        .map_err(|e| ProviderError::Wua(format!("Updates: {e}")))?;

    let count = unsafe { updates.Count() }
        .map_err(|e| ProviderError::Wua(format!("Updates.Count: {e}")))?;

    let mut entries = Vec::new();
    for i in 0..count {
        let Ok(update) = (unsafe { updates.get_Item(i) }) else {
            continue;
        };
        if let Some(entry) = extract_wua_entry(&update) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn extract_wua_entry(update: &IUpdate) -> Option<WuaDriverEntry> {
    let title = unsafe { update.Title() }.ok()?.to_string();
    let drv: IWindowsDriverUpdate = update.cast().ok()?;
    let driver_class = unsafe { drv.DriverClass() }.ok().map(|value| value.to_string()).unwrap_or_default();
    let release_channel = match unsafe { update.IsBeta() } {
        Ok(value) if value.0 != 0 => driveratlas_core::DriverReleaseChannel::Beta,
        Ok(_) => published_release_channel(&title),
        Err(_) => driveratlas_core::DriverReleaseChannel::Unknown,
    };
    let hardware_id = unsafe { drv.DriverHardwareID() }
        .ok()
        .map(|b| b.to_string())
        .unwrap_or_default();
    if hardware_id.trim().is_empty() {
        return None;
    }

    let manufacturer = unsafe { drv.DriverManufacturer() }
        .ok()
        .map(|b| b.to_string())
        .unwrap_or_default();
    let model = unsafe { drv.DriverModel() }
        .ok()
        .map(|b| b.to_string())
        .unwrap_or_default();
    let release_date = unsafe { drv.DriverVerDate() }
        .ok()
        .and_then(ole_date_to_iso);
    let support_url = unsafe { update.SupportUrl() }
        .ok()
        .map(|b| b.to_string())
        .filter(|s| !s.trim().is_empty());
    let size_bytes = unsafe { update.MaxDownloadSize() }.ok().and_then(|dec| {
        // Windows DECIMAL: Lo64 + Hi32, scaled by signscale.scale
        let scale = unsafe { dec.Anonymous1.Anonymous.scale };
        if scale == 0 && dec.Hi32 == 0 {
            Some(unsafe { dec.Anonymous2.Lo64 })
        } else {
            None
        }
    });

    let version = extract_version_from_title(&title);
    let version_raw = version
        .map(|v| v.to_string())
        .unwrap_or_else(|| "Windows Update".to_string());

    Some(WuaDriverEntry {
        title,
        driver_class,
        release_channel,
        hardware_id,
        manufacturer,
        model,
        release_date,
        support_url,
        size_bytes,
        version,
        version_raw,
    })
}

/// Converts an OLE Automation DATE (`f64` days since 1899-12-30) to `YYYY-MM-DD`.
pub fn ole_date_to_iso(ole_date: f64) -> Option<String> {
    if !ole_date.is_finite() || ole_date < 25_000.0 || ole_date > 80_000.0 {
        return None;
    }
    // 1899-12-30 to 1970-01-01 is 25,569 days.
    let unix_days = (ole_date.floor() as i64) - 25_569;
    let z = unix_days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    Some(format!("{year:04}-{m:02}-{d:02}"))
}

/// Extracts a 4-part `DriverVersion` from WUA titles like:
/// `"NVIDIA - Display - 32.0.15.6636"` or `"Intel - Net - 23.80.0.4"`.
pub fn extract_version_from_title(title: &str) -> Option<DriverVersion> {
    for token in title.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        if trimmed.matches('.').count() == 3 {
            if let Ok(v) = trimmed.parse::<DriverVersion>() {
                return Some(v);
            }
        }
    }
    None
}

impl DriverProvider for WuaProvider {
    fn id(&self) -> ProviderId {
        ProviderId::MicrosoftWua
    }

    fn supports_device(&self, device: &DeviceRecord) -> bool {
        !device.hardware_ids.is_empty() || !device.compatible_ids.is_empty()
    }

    fn discover(
        &self,
        device: &DeviceRecord,
        ctx: &DiscoveryContext<'_>,
    ) -> Result<Vec<DriverCandidate>, ProviderError> {
        let owned;
        let entries = match &self.cached_entries {
            Some(c) => c,
            None => {
                owned = Self::fetch_pending_drivers(ctx.online)?;
                &owned
            }
        };

        let mut out = Vec::new();
        for entry in entries {
            if entry.driver_class.eq_ignore_ascii_case("Firmware") || (matches!(entry.driver_class.to_ascii_lowercase().as_str(), "extension" | "softwarecomponent")
                && !entry.driver_class.eq_ignore_ascii_case(&device.raw_class)) { continue; }
            if !entry.driver_class.is_empty() && !device.raw_class.is_empty() && !device.raw_class.eq_ignore_ascii_case("Unknown")
                && !entry.driver_class.eq_ignore_ascii_case(&device.raw_class) { continue; }
            if let Some(rank) = match_hwid_rank(
                &device.hardware_ids,
                &device.compatible_ids,
                &entry.hardware_id,
            ) {
                out.push(DriverCandidate {
                    provider: ProviderId::MicrosoftWua,
                    title: entry.title.clone(),
                    version: entry.version,
                    version_raw: entry.version_raw.clone(),
                    release_date: entry.release_date.clone(),
                    download_url: None,
                    release_notes_url: entry.support_url.clone(),
                    size_bytes: entry.size_bytes,
                    expected_sha256: None,
                    package_type: DriverPackageType::GenericDch,
                    release_channel: entry.release_channel,
                    supported_os: vec![ctx.system_info.os_summary()],
                    matched_hwid: Some(entry.hardware_id.clone()),
                    match_rank: Some(rank),
                    model_confirmed: false,
                is_security_update: false,
                    known_issues_summary: None,
                package_publisher: None,
                package_driver_provider: None,
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_ole_date_accurately() {
        // 2024-12-03 -> 45629.0 in OLE Automation date
        assert_eq!(ole_date_to_iso(45_629.0).as_deref(), Some("2024-12-03"));
        assert_eq!(ole_date_to_iso(0.0), None);
    }

    #[test]
    fn extracts_version_from_wua_title() {
        assert_eq!(
            extract_version_from_title("NVIDIA - Display - 32.0.15.6636"),
            Some(DriverVersion::new(32, 0, 15, 6636))
        );
        assert_eq!(
            extract_version_from_title("Generic Update Without Version"),
            None
        );
    }

    #[test]
    fn offline_wua_matches_cached_entries_by_hwid() {
        let provider = WuaProvider::with_cached_entries(vec![WuaDriverEntry {
            title: "Intel Corporation - Net - 23.80.0.4".to_string(),
            driver_class: "Net".into(),
            release_channel: driveratlas_core::DriverReleaseChannel::Published,
            hardware_id: r"PCI\VEN_8086&DEV_51F0".to_string(),
            manufacturer: "Intel Corporation".to_string(),
            model: "Intel Wi-Fi 6E AX211".to_string(),
            release_date: Some("2024-10-01".to_string()),
            support_url: None,
            size_bytes: Some(12_000_000),
            version: Some(DriverVersion::new(23, 80, 0, 4)),
            version_raw: "23.80.0.4".to_string(),
        }]);

        let dev = DeviceRecord {
            instance_id: r"PCI\VEN_8086&DEV_51F0\1".to_string(),
            friendly_name: "Intel Wi-Fi 6E AX211".to_string(),
            description: "Intel Wi-Fi 6E AX211".to_string(),
            class: driveratlas_core::DeviceClass::Network,
            raw_class: "Net".to_string(),
            manufacturer: "Intel".to_string(),
            hardware_ids: vec![r"PCI\VEN_8086&DEV_51F0".to_string()],
            compatible_ids: vec![],
            primary_parsed_hwid: None,
            driver_version: Some(DriverVersion::new(23, 60, 0, 1)),
            driver_version_raw: Some("23.60.0.1".to_string()),
            driver_date: None,
            inf_path: Some("oem5.inf".to_string()),
            extended_infs: vec![],
            driver_provider: Some("Intel".to_string()),
            package_type: DriverPackageType::GenericDch,
            signature_status: driveratlas_core::SignatureStatus::VerifiedVendor,
            problem_code: None,
            problem_description: None,
            is_present: true,
            has_problem: false,
        };

        let sys = driveratlas_core::SystemInfo {
            os_name: "Windows 11 Pro".to_string(),
            display_version: "24H2".to_string(),
            build_number: "26100".to_string(),
            ubr: 1,
            architecture: "x86_64".to_string(),
            system_manufacturer: String::new(),
            system_product: String::new(),
            baseboard_manufacturer: String::new(),
            baseboard_product: String::new(),
            is_oem_system: false,
            hvci_enabled: None,
        };

        let ctx = DiscoveryContext {
            system_info: &sys,
            online: false,
        };

        let hits = provider.discover(&dev, &ctx).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].version, Some(DriverVersion::new(23, 80, 0, 4)));
    }
}
