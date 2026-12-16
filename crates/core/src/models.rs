use crate::{DriverVersion, ParsedHardwareId};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceClass {
    Gpu,
    Audio,
    Network,
    Bluetooth,
    Storage,
    Usb,
    Chipset,
    Cpu,
    Peripheral,
    Unknown,
    Other,
}

impl DeviceClass {
    /// Maps a Windows Setup Class name (from `DEVPKEY_Device_Class`) to `DeviceClass`.
    pub fn from_windows_class(class_name: Option<&str>, is_unknown_problem: bool) -> Self {
        let Some(name) = class_name.map(str::trim).filter(|s| !s.is_empty()) else {
            return if is_unknown_problem {
                Self::Unknown
            } else {
                Self::Other
            };
        };

        match name.to_ascii_lowercase().as_str() {
            "display" => Self::Gpu,
            "media" | "audioendpoint" | "sound" => Self::Audio,
            "net" => Self::Network,
            "bluetooth" => Self::Bluetooth,
            "diskdrive" | "scsiadapter" | "hdc" | "nvme" => Self::Storage,
            "usb" | "ucm" | "usbfunctioncontroller" => Self::Usb,
            "system" => Self::Chipset,
            "processor" => Self::Cpu,
            "hidclass" | "keyboard" | "mouse" | "camera" | "image" | "biometric" | "ports"
            | "printer" | "monitor" => Self::Peripheral,
            "unknown" => Self::Unknown,
            _ => Self::Other,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Gpu => "Display / GPU",
            Self::Audio => "Audio",
            Self::Network => "Network",
            Self::Bluetooth => "Bluetooth",
            Self::Storage => "Storage",
            Self::Usb => "USB",
            Self::Chipset => "System / Chipset",
            Self::Cpu => "Processor",
            Self::Peripheral => "Peripheral",
            Self::Unknown => "Unknown",
            Self::Other => "Other",
        }
    }

    /// Priority for triage sorting (lower number = higher priority in Overview).
    pub fn triage_rank(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Gpu => 1,
            Self::Network => 2,
            Self::Bluetooth => 3,
            Self::Audio => 4,
            Self::Storage => 5,
            Self::Chipset => 6,
            Self::Usb => 7,
            Self::Cpu => 8,
            Self::Peripheral => 9,
            Self::Other => 10,
        }
    }
}

impl fmt::Display for DeviceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DriverPackageType {
    Inbox,
    OemDch,
    GenericDch,
    Legacy,
    Unknown,
}

impl DriverPackageType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Inbox => "Microsoft Inbox",
            Self::OemDch => "OEM DCH",
            Self::GenericDch => "Generic DCH",
            Self::Legacy => "Vendor / Legacy",
            Self::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureStatus {
    VerifiedMicrosoft,
    VerifiedVendor,
    CatalogSigned,
    Unsigned,
    Invalid,
    Unknown,
}

impl SignatureStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::VerifiedMicrosoft => "Signed (Microsoft)",
            Self::VerifiedVendor => "Signed (Authenticode)",
            Self::CatalogSigned => "Catalog Signed",
            Self::Unsigned => "Unsigned",
            Self::Invalid => "Invalid Signature",
            Self::Unknown => "Unverified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum RecommendationChannel {
    #[default]
    Stable,
    Gaming,
    Latest,
    Security,
    Custom,
}

impl RecommendationChannel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stable => "Stable",
            Self::Gaming => "Gaming",
            Self::Latest => "Latest",
            Self::Security => "Security",
            Self::Custom => "Custom",
        }
    }

    pub fn from_label(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "gaming" => Self::Gaming,
            "latest" => Self::Latest,
            "security" => Self::Security,
            "custom" => Self::Custom,
            _ => Self::Stable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecommendationState {
    UpToDate,
    Recommended,
    OptionalUpdate,
    UseCaution,
    Avoid,
    InsufficientData,
    Incompatible,
    SecurityUpdate,
    MissingDriver,
}

impl RecommendationState {
    pub fn label(self) -> &'static str {
        match self {
            Self::UpToDate => "Up to date",
            Self::Recommended => "Recommended",
            Self::OptionalUpdate => "Optional update",
            Self::UseCaution => "Use caution",
            Self::Avoid => "Avoid",
            Self::InsufficientData => "Insufficient data",
            Self::Incompatible => "Incompatible",
            Self::SecurityUpdate => "Security update",
            Self::MissingDriver => "Missing / Problem",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os_name: String,
    pub display_version: String,
    pub build_number: String,
    pub ubr: u32,
    pub architecture: String,
    pub system_manufacturer: String,
    pub system_product: String,
    pub baseboard_manufacturer: String,
    pub baseboard_product: String,
    pub is_oem_system: bool,
    pub hvci_enabled: Option<bool>,
}

impl SystemInfo {
    pub fn os_summary(&self) -> String {
        let ver = if self.display_version.is_empty() {
            ""
        } else {
            &self.display_version
        };
        if ver.is_empty() {
            format!("{} (Build {}.{})", self.os_name, self.build_number, self.ubr)
        } else {
            format!(
                "{} {} (Build {}.{})",
                self.os_name, ver, self.build_number, self.ubr
            )
        }
    }

    pub fn hardware_summary(&self) -> String {
        let mfg = self.system_manufacturer.trim();
        let prod = self.system_product.trim();
        if !mfg.is_empty() && !prod.is_empty() && !mfg.eq_ignore_ascii_case("System manufacturer")
        {
            format!("{mfg} {prod}")
        } else if !self.baseboard_manufacturer.trim().is_empty()
            || !self.baseboard_product.trim().is_empty()
        {
            format!(
                "{} {}",
                self.baseboard_manufacturer.trim(),
                self.baseboard_product.trim()
            )
            .trim()
            .to_string()
        } else {
            "Unknown System / Motherboard".to_string()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub instance_id: String,
    pub friendly_name: String,
    pub description: String,
    pub class: DeviceClass,
    pub raw_class: String,
    pub manufacturer: String,
    pub hardware_ids: Vec<String>,
    pub compatible_ids: Vec<String>,
    pub primary_parsed_hwid: Option<ParsedHardwareId>,
    pub driver_version: Option<DriverVersion>,
    pub driver_version_raw: Option<String>,
    pub driver_date: Option<String>,
    pub inf_path: Option<String>,
    pub extended_infs: Vec<String>,
    pub driver_provider: Option<String>,
    pub package_type: DriverPackageType,
    pub signature_status: SignatureStatus,
    pub problem_code: Option<u32>,
    pub problem_description: Option<String>,
    pub is_present: bool,
    pub has_problem: bool,
}

impl DeviceRecord {
    /// Returns the preferred human-facing name (FriendlyName if non-empty, else Description).
    pub fn display_name(&self) -> &str {
        if !self.friendly_name.trim().is_empty() {
            self.friendly_name.trim()
        } else if !self.description.trim().is_empty() {
            self.description.trim()
        } else {
            &self.instance_id
        }
    }

    /// Formats the installed driver version including vendor-friendly number when known.
    pub fn formatted_version(&self) -> String {
        match &self.driver_version {
            Some(v) => {
                let vid = self
                    .primary_parsed_hwid
                    .as_ref()
                    .and_then(|p| p.vendor_id.as_deref());
                match v.vendor_display(vid) {
                    Some(alias) => format!("{v} ({alias})"),
                    None => v.to_string(),
                }
            }
            None => self
                .driver_version_raw
                .clone()
                .unwrap_or_else(|| "—".to_string()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total_devices: usize,
    pub healthy_devices: usize,
    pub problem_devices: usize,
    pub missing_driver_devices: usize,
    pub unsigned_or_unverified: usize,
    pub oem_dch_drivers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scan_id: String,
    pub timestamp_utc: String,
    pub scan_duration_ms: u64,
    pub system_info: SystemInfo,
    pub devices: Vec<DeviceRecord>,
    pub summary: ScanSummary,
}

impl ScanReport {
    pub fn compute_summary(devices: &[DeviceRecord]) -> ScanSummary {
        let mut summary = ScanSummary {
            total_devices: devices.len(),
            ..Default::default()
        };

        for dev in devices {
            let missing_driver = dev.driver_version.is_none() && dev.inf_path.is_none();
            if dev.has_problem || missing_driver {
                summary.problem_devices += 1;
            } else {
                summary.healthy_devices += 1;
            }
            if missing_driver || dev.problem_code == Some(28) {
                summary.missing_driver_devices += 1;
            }
            if matches!(
                dev.signature_status,
                SignatureStatus::Unsigned | SignatureStatus::Invalid
            ) {
                summary.unsigned_or_unverified += 1;
            }
            if dev.package_type == DriverPackageType::OemDch {
                summary.oem_dch_drivers += 1;
            }
        }

        summary
    }
}
