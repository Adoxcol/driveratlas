use crate::{DriverVersion, HwidMatchRank, ParsedHardwareId, match_hwid_rank};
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
    DeviceProblem,
    CheckIncomplete,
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
            Self::MissingDriver => "Missing driver",
            Self::DeviceProblem => "Device problem",
            Self::CheckIncomplete => "Check incomplete",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProviderId {
    MicrosoftWua,
    MicrosoftCatalog,
    Nvidia,
    Intel,
    Amd,
    Realtek,
    Dell,
    Lenovo,
}

impl ProviderId {
    pub fn label(self) -> &'static str {
        match self {
            Self::MicrosoftWua => "Windows Update (WUA)",
            Self::MicrosoftCatalog => "Microsoft Update Catalog",
            Self::Nvidia => "NVIDIA",
            Self::Intel => "Intel",
            Self::Amd => "AMD",
            Self::Realtek => "Realtek",
            Self::Dell => "Dell",
            Self::Lenovo => "Lenovo",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::MicrosoftWua => "wua",
            Self::MicrosoftCatalog => "ms-catalog",
            Self::Nvidia => "nvidia",
            Self::Intel => "intel",
            Self::Amd => "amd",
            Self::Realtek => "realtek",
            Self::Dell => "dell",
            Self::Lenovo => "lenovo",
        }
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DriverReleaseChannel {
    Whql,
    GameReady,
    Studio,
    Beta,
    Oem,
    Inbox,
    Published,
    Unknown,
}

impl DriverReleaseChannel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Whql => "WHQL",
            Self::GameReady => "Game Ready",
            Self::Studio => "Studio",
            Self::Beta => "Beta",
            Self::Oem => "OEM",
            Self::Inbox => "Inbox",
            Self::Published => "Published driver",
            Self::Unknown => "Unconfirmed release channel",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverCandidate {
    pub provider: ProviderId,
    pub title: String,
    pub version: Option<DriverVersion>,
    pub version_raw: String,
    pub release_date: Option<String>,
    pub download_url: Option<String>,
    pub release_notes_url: Option<String>,
    pub size_bytes: Option<u64>,
    pub expected_sha256: Option<String>,
    pub package_type: DriverPackageType,
    pub release_channel: DriverReleaseChannel,
    pub supported_os: Vec<String>,
    pub matched_hwid: Option<String>,
    pub match_rank: Option<HwidMatchRank>,
    /// Vendor metadata confirmed the model, without an INF hardware ID match.
    #[serde(default)]
    pub model_confirmed: bool,
    pub is_security_update: bool,
    pub known_issues_summary: Option<String>,
    /// The official catalog company that submitted the package.
    #[serde(default)]
    pub package_publisher: Option<String>,
    /// The driver provider named in the package metadata.
    #[serde(default)]
    pub package_driver_provider: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionComparison {
    pub device_instance_id: String,
    pub device_name: String,
    pub installed_version: Option<DriverVersion>,
    pub recommended_candidate: Option<DriverCandidate>,
    pub latest_candidate: Option<DriverCandidate>,
    #[serde(default)]
    pub rollback_candidate: Option<DriverCandidate>,
    pub all_candidates: Vec<DriverCandidate>,
    pub state: RecommendationState,
    pub reason: String,
}

impl VersionComparison {
    /// The suggested update, if discovery found a reason to change the installed driver.
    pub fn update_candidate(&self) -> Option<&DriverCandidate> {
        match self.state {
            RecommendationState::Recommended | RecommendationState::OptionalUpdate
            | RecommendationState::SecurityUpdate | RecommendationState::UseCaution => {
                self.recommended_candidate.as_ref()
            }
            _ => None,
        }
    }
}

/// Evaluates discovered candidates for a single device according to the user's
/// selected channel and OEM vs. generic package semantics.
pub fn evaluate_device_candidates(
    device: &DeviceRecord,
    mut candidates: Vec<DriverCandidate>,
    channel: RecommendationChannel,
) -> VersionComparison {
    let missing_driver = device.problem_code == Some(28)
        || (device.driver_version.is_none() && device.inf_path.is_none());
    let allows_beta = !matches!(
        channel,
        RecommendationChannel::Stable | RecommendationChannel::Security
    );
    let matches_device = |candidate: &DriverCandidate| {
        candidate.matched_hwid.as_deref().is_some_and(|id| {
            match_hwid_rank(&device.hardware_ids, &device.compatible_ids, id)
                .is_some_and(|rank| candidate.match_rank == Some(rank))
        }) || (candidate.provider == ProviderId::Nvidia && candidate.model_confirmed
            && candidate.matched_hwid.is_none() && candidate.match_rank.is_none())
    };
    let release_allowed = |candidate: &DriverCandidate| {
        allows_beta || !matches!(candidate.release_channel, DriverReleaseChannel::Beta | DriverReleaseChannel::Unknown)
    };
    let eligible = |candidate: &DriverCandidate| release_allowed(candidate) && matches_device(candidate) && candidate.version.is_some();
    let rollback_candidate = device.driver_version.and_then(|installed| candidates.iter()
        .filter(|candidate| matches_device(candidate)
            && matches!(candidate.match_rank, Some(HwidMatchRank::ExactHardwareIdWithSubsys { .. } | HwidMatchRank::ExactHardwareId { .. }))
            && !matches!(candidate.release_channel, DriverReleaseChannel::Beta | DriverReleaseChannel::Unknown)
            && candidate.version.is_some_and(|version| version < installed))
        .max_by_key(|candidate| candidate.version).cloned());
    if device.problem_code == Some(22) || (device.has_problem && !missing_driver) {
        return VersionComparison {
            device_instance_id: device.instance_id.clone(),
            device_name: device.display_name().to_string(),
            installed_version: device.driver_version,
            recommended_candidate: None,
            latest_candidate: candidates
                .iter()
                .filter(|candidate| eligible(candidate))
                .max_by_key(|candidate| candidate.version)
                .cloned(),
            rollback_candidate,
            all_candidates: candidates,
            state: RecommendationState::DeviceProblem,
            reason: device.problem_description.clone()
                .unwrap_or_else(|| "Windows reported a device problem.".into()),
        };
    }
    if candidates.is_empty() {
        let (state, reason) = if missing_driver {
            (
                RecommendationState::MissingDriver,
                device
                    .problem_description
                    .clone()
                    .unwrap_or_else(|| "No installed driver was detected.".to_string()),
            )
        } else {
            (
                RecommendationState::UpToDate,
                "No newer compatible driver found from enabled providers.".to_string(),
            )
        };
        return VersionComparison {
            device_instance_id: device.instance_id.clone(),
            device_name: device.display_name().to_string(),
            installed_version: device.driver_version,
            recommended_candidate: None,
            latest_candidate: None,
            rollback_candidate: None,
            all_candidates: Vec::new(),
            state,
            reason,
        };
    }

    // Sort candidates: stronger HWID match first, then higher version, then WHQL/OEM preference.
    candidates.sort_by(|a, b| {
        let rank_a = a.match_rank.map(rank_score).unwrap_or(u32::MAX);
        let rank_b = b.match_rank.map(rank_score).unwrap_or(u32::MAX);
        rank_a
            .cmp(&rank_b)
            .then_with(|| b.version.cmp(&a.version))
            .then_with(|| channel_preference(b, channel).cmp(&channel_preference(a, channel)))
    });

    // The latest displayed release and the suggested update use the same eligibility rules.
    let latest_candidate = candidates
        .iter()
        .filter(|candidate| eligible(candidate))
        .max_by_key(|candidate| candidate.version)
        .cloned();

    let recommended_candidate = candidates
        .iter()
        .filter(|candidate| eligible(candidate) && (missing_driver || device.driver_version.is_none_or(|installed| candidate.version.is_some_and(|version| version > installed))))
        .max_by(|a, b| {
            let score_a = candidate_suitability(device, a, channel);
            let score_b = candidate_suitability(device, b, channel);
            score_a.cmp(&score_b).then_with(|| a.version.cmp(&b.version))
        })
        .cloned();

    let installed_version = if missing_driver { None } else { device.driver_version };
    let (state, reason) = match (&installed_version, &recommended_candidate) {
        (_, None) => {
            let has_unconfirmed_package = candidates.iter().any(|candidate| {
                release_allowed(candidate) && (!matches_device(candidate) || candidate.version.is_none())
            });
            let state = if missing_driver {
                RecommendationState::MissingDriver
            } else if has_unconfirmed_package {
                RecommendationState::CheckIncomplete
            } else {
                RecommendationState::UpToDate
            };
            let reason = if has_unconfirmed_package {
                "Search found packages, but their hardware compatibility could not be confirmed."
            } else if candidates.iter().all(|candidate| !release_allowed(candidate)) {
                "The selected channel excludes beta and unconfirmed releases."
            } else {
                "No newer eligible compatible driver was found."
            };
            (state, reason.into())
        }
        (None, Some(rec)) => (
            if !missing_driver || (rec.model_confirmed && rec.match_rank.is_none()) || matches!(rec.match_rank, Some(HwidMatchRank::CompatibleId { .. })) { RecommendationState::UseCaution } else { RecommendationState::Recommended },
            format!(
                "Compatible driver {} found via {}.",
                rec.version_raw,
                rec.provider.label()
            ),
        ),
        (Some(installed), Some(rec)) => {
            if rec.is_security_update && rec.version.map(|v| v > *installed).unwrap_or(false) {
                (
                    RecommendationState::SecurityUpdate,
                    format!(
                        "Security-relevant update {} available via {}.",
                        rec.version_raw,
                        rec.provider.label()
                    ),
                )
            } else if rec.version.map(|v| v > *installed).unwrap_or(false) {
                let crossing_oem_to_generic = device.package_type == DriverPackageType::OemDch
                    && rec.package_type == DriverPackageType::GenericDch;
                if rec.model_confirmed && rec.match_rank.is_none() {
                    (RecommendationState::UseCaution, "Vendor confirms the GPU model; the package hardware IDs must be checked before installation.".into())
                } else if matches!(rec.match_rank, Some(HwidMatchRank::CompatibleId { .. })) {
                    (RecommendationState::UseCaution, "Package matches a generic compatible ID. Verify the exact hardware before installation.".into())
                } else if crossing_oem_to_generic {
                    (
                        RecommendationState::UseCaution,
                        format!(
                            "Newer generic DCH driver {} found via {}, but an OEM-customized DCH driver is currently installed.",
                            rec.version_raw,
                            rec.provider.label()
                        ),
                    )
                } else {
                    (
                        RecommendationState::Recommended,
                        format!(
                            "Newer compatible driver {} available via {} (installed: {}).",
                            rec.version_raw,
                            rec.provider.label(),
                            installed
                        ),
                    )
                }
            } else {
                (
                    RecommendationState::UpToDate,
                    format!("Installed version {} is up to date with discovered releases.", installed),
                )
            }
        }
    };

    VersionComparison {
        device_instance_id: device.instance_id.clone(),
        device_name: device.display_name().to_string(),
        installed_version: device.driver_version,
        recommended_candidate: if state == RecommendationState::UpToDate {
            None
        } else {
            recommended_candidate
        },
        latest_candidate,
        rollback_candidate,
        all_candidates: candidates,
        state,
        reason,
    }
}

fn rank_score(rank: HwidMatchRank) -> u32 {
    match rank {
        HwidMatchRank::ExactHardwareIdWithSubsys { hwid_index } => hwid_index as u32,
        HwidMatchRank::ExactHardwareId { hwid_index } => 1_000 + hwid_index as u32,
        HwidMatchRank::CompatibleId { compat_index } => 10_000 + compat_index as u32,
    }
}

fn channel_preference(c: &DriverCandidate, channel: RecommendationChannel) -> u8 {
    match (channel, c.release_channel) {
        (RecommendationChannel::Gaming, DriverReleaseChannel::GameReady) => 4,
        (RecommendationChannel::Stable, DriverReleaseChannel::Oem) => 4,
        (RecommendationChannel::Stable, DriverReleaseChannel::Whql | DriverReleaseChannel::Published) => 3,
        (RecommendationChannel::Stable, DriverReleaseChannel::Studio) => 3,
        (RecommendationChannel::Security, _) if c.is_security_update => 5,
        _ => 1,
    }
}

fn candidate_suitability(
    device: &DeviceRecord,
    c: &DriverCandidate,
    channel: RecommendationChannel,
) -> (u8, u8) {
    let oem_bonus = if device.package_type == DriverPackageType::OemDch
        && c.package_type == DriverPackageType::OemDch
    {
        2
    } else if c.package_type != DriverPackageType::GenericDch {
        1
    } else {
        0
    };
    let hwid_tier = match c.match_rank {
        Some(HwidMatchRank::ExactHardwareIdWithSubsys { .. }) => 3,
        Some(HwidMatchRank::ExactHardwareId { .. }) => 2,
        Some(HwidMatchRank::CompatibleId { .. }) => 1,
        None => 0,
    };
    (
        hwid_tier,
        oem_bonus + channel_preference(c, channel),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_driver_on_disabled_device_is_a_device_problem() {
        let version = DriverVersion::new(32, 0, 16, 2147);
        let mut device = test_device(DriverPackageType::GenericDch, Some(version));
        device.has_problem = true;
        device.problem_code = Some(22);
        device.problem_description = Some("This device is disabled".into());
        let cmp = evaluate_device_candidates(&device, Vec::new(), RecommendationChannel::Stable);
        assert_eq!(cmp.state, RecommendationState::DeviceProblem);
        assert_eq!(cmp.reason, "This device is disabled");
        assert!(cmp.update_candidate().is_none());
    }

    fn test_device(pkg: DriverPackageType, ver: Option<DriverVersion>) -> DeviceRecord {
        DeviceRecord {
            instance_id: r"PCI\VEN_10DE&DEV_2786\1".to_string(),
            friendly_name: "Test GPU".to_string(),
            description: "Test GPU".to_string(),
            class: DeviceClass::Gpu,
            raw_class: "Display".to_string(),
            manufacturer: "NVIDIA".to_string(),
            hardware_ids: vec![r"PCI\VEN_10DE&DEV_2786".to_string()],
            compatible_ids: vec![],
            primary_parsed_hwid: None,
            driver_version: ver,
            driver_version_raw: ver.map(|v| v.to_string()),
            driver_date: None,
            inf_path: Some("oem1.inf".to_string()),
            extended_infs: vec![],
            driver_provider: Some("NVIDIA".to_string()),
            package_type: pkg,
            signature_status: SignatureStatus::VerifiedVendor,
            problem_code: None,
            problem_description: None,
            is_present: true,
            has_problem: false,
        }
    }

    fn test_candidate(ver: DriverVersion, pkg: DriverPackageType, ch: DriverReleaseChannel) -> DriverCandidate {
        DriverCandidate {
            provider: ProviderId::Nvidia,
            title: "Test Driver".to_string(),
            version: Some(ver),
            version_raw: ver.to_string(),
            release_date: None,
            download_url: Some("https://download.nvidia.com/test.exe".to_string()),
            release_notes_url: None,
            size_bytes: None,
            expected_sha256: None,
            package_type: pkg,
            release_channel: ch,
            supported_os: vec!["Windows 11 x64".to_string()],
            matched_hwid: Some(r"PCI\VEN_10DE&DEV_2786".to_string()),
            match_rank: Some(HwidMatchRank::ExactHardwareId { hwid_index: 0 }),
            model_confirmed: false,
            is_security_update: false,
            known_issues_summary: None,
            package_publisher: None,
            package_driver_provider: None,
        }
    }

    #[test]
    fn flags_caution_when_oem_dch_crossed_to_generic_dch() {
        let dev = test_device(DriverPackageType::OemDch, Some(DriverVersion::new(32, 0, 15, 6000)));
        let cand = test_candidate(
            DriverVersion::new(32, 0, 15, 6636),
            DriverPackageType::GenericDch,
            DriverReleaseChannel::Whql,
        );
        let cmp = evaluate_device_candidates(&dev, vec![cand], RecommendationChannel::Stable);
        assert_eq!(cmp.state, RecommendationState::UseCaution);
    }

    #[test]
    fn stays_up_to_date_when_installed_equals_or_exceeds_candidates() {
        let dev = test_device(
            DriverPackageType::GenericDch,
            Some(DriverVersion::new(32, 0, 15, 6636)),
        );
        let cand = test_candidate(
            DriverVersion::new(32, 0, 15, 6636),
            DriverPackageType::GenericDch,
            DriverReleaseChannel::Whql,
        );
        let cmp = evaluate_device_candidates(&dev, vec![cand], RecommendationChannel::Stable);
        assert_eq!(cmp.state, RecommendationState::UpToDate);
        assert!(cmp.recommended_candidate.is_none());
        assert!(cmp.latest_candidate.is_some());
    }

    #[test]
    fn intel_requires_package_hardware_evidence_for_a_recommendation() {
        let mut dev = test_device(
            DriverPackageType::GenericDch,
            Some(DriverVersion::new(1, 0, 0, 0)),
        );
        let device_id = r"PCI\VEN_8086&DEV_51F0";
        dev.hardware_ids = vec![device_id.into()];
        let mut intel = test_candidate(
            DriverVersion::new(2, 0, 0, 0),
            DriverPackageType::GenericDch,
            DriverReleaseChannel::Whql,
        );
        intel.provider = ProviderId::Intel;
        intel.matched_hwid = None;
        intel.match_rank = None;

        let cmp = evaluate_device_candidates(&dev, vec![intel.clone()], RecommendationChannel::Stable);
        assert_eq!(cmp.state, RecommendationState::CheckIncomplete);
        assert!(cmp.update_candidate().is_none());
        assert!(cmp.latest_candidate.is_none());
        assert_eq!(cmp.all_candidates.len(), 1);

        intel.match_rank = Some(HwidMatchRank::ExactHardwareId { hwid_index: 0 });
        intel.matched_hwid = Some(r"PCI\VEN_8086&DEV_1234".into());
        let cmp = evaluate_device_candidates(&dev, vec![intel.clone()], RecommendationChannel::Latest);
        assert!(cmp.update_candidate().is_none());
        assert!(cmp.latest_candidate.is_none());

        intel.matched_hwid = Some(device_id.into());
        let cmp = evaluate_device_candidates(&dev, vec![intel], RecommendationChannel::Stable);
        assert_eq!(cmp.update_candidate().unwrap().provider, ProviderId::Intel);
    }

    #[test]
    fn catalog_search_hits_and_mismatched_subsystems_are_ineligible() {
        let dev = test_device(DriverPackageType::GenericDch, Some(DriverVersion::new(1, 0, 0, 0)));
        let mut candidate = test_candidate(DriverVersion::new(2, 0, 0, 0), DriverPackageType::GenericDch, DriverReleaseChannel::Whql);
        candidate.provider = ProviderId::MicrosoftCatalog;
        candidate.match_rank = None;
        candidate.matched_hwid = None;
        assert_eq!(evaluate_device_candidates(&dev, vec![candidate.clone()], RecommendationChannel::Stable).state, RecommendationState::CheckIncomplete);
        candidate.match_rank = Some(HwidMatchRank::ExactHardwareIdWithSubsys { hwid_index: 0 });
        candidate.matched_hwid = Some(r"PCI\VEN_10DE&DEV_2786&SUBSYS_12345678".into());
        assert!(evaluate_device_candidates(&dev, vec![candidate], RecommendationChannel::Stable).update_candidate().is_none());
    }

    #[test]
    fn older_matching_release_does_not_hide_a_newer_update() {
        let dev = test_device(DriverPackageType::OemDch, Some(DriverVersion::new(2, 0, 0, 0)));
        let older = test_candidate(DriverVersion::new(1, 0, 0, 0), DriverPackageType::OemDch, DriverReleaseChannel::Oem);
        let newer = test_candidate(DriverVersion::new(3, 0, 0, 0), DriverPackageType::GenericDch, DriverReleaseChannel::Whql);
        let result = evaluate_device_candidates(&dev, vec![older, newer], RecommendationChannel::Stable);
        assert_eq!(result.state, RecommendationState::UseCaution);
        assert_eq!(result.update_candidate().unwrap().version, Some(DriverVersion::new(3, 0, 0, 0)));
        assert_eq!(result.rollback_candidate.unwrap().version, Some(DriverVersion::new(1, 0, 0, 0)));
    }

    #[test]
    fn stable_and_security_never_fall_back_to_a_beta_package() {
        let installed = DriverVersion::new(1, 0, 0, 0);
        let stable = test_candidate(
            DriverVersion::new(2, 0, 0, 0),
            DriverPackageType::GenericDch,
            DriverReleaseChannel::Whql,
        );
        let beta = test_candidate(
            DriverVersion::new(3, 0, 0, 0),
            DriverPackageType::GenericDch,
            DriverReleaseChannel::Beta,
        );
        let dev = test_device(DriverPackageType::GenericDch, Some(installed));
        let mut missing = test_device(DriverPackageType::Unknown, None);
        missing.inf_path = None;

        for channel in [RecommendationChannel::Stable, RecommendationChannel::Security] {
            let cmp = evaluate_device_candidates(&dev, vec![beta.clone()], channel);
            assert!(cmp.recommended_candidate.is_none());
            assert!(cmp.latest_candidate.is_none());
            assert_eq!(cmp.all_candidates.len(), 1);
            assert!(cmp.reason.contains("excludes beta"));

            let cmp = evaluate_device_candidates(&missing, vec![beta.clone()], channel);
            assert_eq!(cmp.state, RecommendationState::MissingDriver);
            assert!(cmp.update_candidate().is_none());

            let cmp = evaluate_device_candidates(&dev, vec![stable.clone(), beta.clone()], channel);
            assert_eq!(cmp.update_candidate().unwrap().version, stable.version);
            assert_eq!(cmp.latest_candidate.unwrap().version, stable.version);
        }

        let cmp = evaluate_device_candidates(&dev, vec![beta], RecommendationChannel::Latest);
        assert_eq!(cmp.update_candidate().unwrap().release_channel, DriverReleaseChannel::Beta);
    }
}
