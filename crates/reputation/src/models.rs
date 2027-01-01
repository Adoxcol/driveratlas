use driveratlas_core::{ProviderId, RecommendationState};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SourceKind {
    ForumReport,
    VerifiedTelemetry,
    ReproducedBug,
    SecurityAdvisory,
    OfficialErrata,
}

impl SourceKind {
    pub(crate) fn is_stability_evidence(self) -> bool {
        matches!(self, Self::VerifiedTelemetry | Self::ReproducedBug)
    }

    pub fn credibility_weight(self) -> f32 {
        match self {
            Self::OfficialErrata => 1.0,
            Self::SecurityAdvisory => 1.0,
            Self::ReproducedBug => 0.75,
            Self::VerifiedTelemetry => 0.70,
            Self::ForumReport => 0.25,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::OfficialErrata => "Official Release Notes",
            Self::SecurityAdvisory => "Security Advisory",
            Self::ReproducedBug => "Reproduced Bug Report",
            Self::VerifiedTelemetry => "Verified Outcome",
            Self::ForumReport => "Community Forum",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IssueCategory {
    Bsod,
    BlackScreen,
    DisplayFlicker,
    GamingCrash,
    Stuttering,
    FpsRegression,
    HighCpuUsage,
    ExcessivePower,
    SleepWake,
    WifiDisconnect,
    AudioIssue,
    InstallFailure,
    MultiMonitor,
    SecurityVulnerability,
    PositiveOutcome,
    Other,
}

impl IssueCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bsod => "BSOD / Crash",
            Self::BlackScreen => "Black Screen",
            Self::DisplayFlicker => "Display Flicker",
            Self::GamingCrash => "Gaming Crash",
            Self::Stuttering => "Stuttering",
            Self::FpsRegression => "FPS Regression",
            Self::HighCpuUsage => "High CPU Usage",
            Self::ExcessivePower => "Excessive Power",
            Self::SleepWake => "Sleep / Wake",
            Self::WifiDisconnect => "Wi-Fi Disconnection",
            Self::AudioIssue => "Audio Problem",
            Self::InstallFailure => "Install Failure",
            Self::MultiMonitor => "Multi-Monitor",
            Self::SecurityVulnerability => "Security Vulnerability",
            Self::PositiveOutcome => "Stable Outcome",
            Self::Other => "Other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IssueSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl IssueSeverity {
    pub fn penalty(self) -> f32 {
        match self {
            Self::Critical => 1.0,
            Self::High => 0.75,
            Self::Medium => 0.45,
            Self::Low => 0.20,
            Self::Info => 0.05,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceReport {
    pub id: String,
    /// Curator-assigned, random per-machine identifier. Never returned in public evidence links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    pub driver_version: String,
    pub provider: ProviderId,
    pub hardware_vendor_id: Option<String>,
    pub hardware_device_id: Option<String>,
    pub subsys_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_revision: Option<String>,
    pub hardware_model: Option<String>,
    pub os_build: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_family: Option<WindowsFamily>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
    pub multi_monitor: Option<bool>,
    pub source_kind: SourceKind,
    pub source_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_on: Option<String>,
    pub report_age_days: u32,
    pub category: IssueCategory,
    pub severity: IssueSeverity,
    pub is_positive_outcome: bool,
    pub reproduced: bool,
    pub resolved: bool,
    pub corroboration_count: u32,
    pub summary: String,
    pub workaround: Option<String>,
    pub cvss_score: Option<f32>,
    pub cisa_kev: bool,
}

impl EvidenceReport {
    pub fn scoring_machine(&self) -> Option<String> {
        self.machine_id.as_ref().filter(|id| {
            self.source_kind.is_stability_evidence()
                && id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
                && self.hardware_vendor_id.as_deref().is_some_and(|v| !v.trim().is_empty())
                && self.hardware_device_id.as_deref().is_some_and(|v| !v.trim().is_empty())
                && self.os_build.as_deref().is_some_and(|v| v.parse::<u32>().is_ok())
        }).map(|id| id.to_ascii_lowercase())
    }

    /// Derives a stable ID from the report's identifying content.
    ///
    /// Re-submitting the same evidence yields the same ID (an idempotent upsert),
    /// while different driver versions, sources, summaries or hardware never collide.
    pub fn content_id(&self, prefix: &str) -> String {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        let version = self.driver_version.trim().to_ascii_lowercase();
        let fields = [
            Some(self.provider.slug()),
            Some(version.as_str()),
            Some(self.source_url.trim()),
            Some(self.summary.as_str()),
            self.hardware_vendor_id.as_deref(),
            self.hardware_device_id.as_deref(),
            self.subsys_id.as_deref(),
            self.hardware_model.as_deref(),
            self.os_build.as_deref(),
        ];
        let additional_scope = [
            self.os_family.map(WindowsFamily::label),
            self.configuration.as_deref(),
            self.multi_monitor.map(|enabled| if enabled { "true" } else { "false" }),
        ];
        let additional_scope = if additional_scope.iter().any(Option::is_some) {
            additional_scope.as_slice()
        } else {
            &[]
        };
        for field in fields.into_iter().chain(additional_scope.iter().copied()) {
            // Length-prefix each field so adjacent values cannot shift into one another.
            let bytes = field.unwrap_or_default().as_bytes();
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        if let Some(revision) = &self.hardware_revision {
            hasher.update(b"hardware_revision");
            hasher.update(revision.to_ascii_uppercase().as_bytes());
        }
        if let Some(machine) = self.scoring_machine() {
            hasher.update(b"machine_id");
            hasher.update(machine.as_bytes());
        }
        let digest = hasher.finalize();
        let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        format!("{prefix}-{}-{hex}", self.provider.slug())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WindowsFamily {
    Windows10,
    Windows11,
}

impl WindowsFamily {
    pub fn label(self) -> &'static str {
        match self {
            Self::Windows10 => "Windows 10",
            Self::Windows11 => "Windows 11",
        }
    }

    pub(crate) fn from_build(build: &str) -> Option<Self> {
        match build.trim().split('.').next()?.parse::<u32>().ok()? {
            10240..=21999 => Some(Self::Windows10),
            22000.. => Some(Self::Windows11),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Applicability {
    #[default]
    Unspecified,
    MatchesProfile,
    CheckConfiguration,
    OtherConfiguration,
}

impl Applicability {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "",
            Self::MatchesProfile => "Applies to this PC",
            Self::CheckConfiguration => "Check applicability",
            Self::OtherConfiguration => "Other configuration",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EvidenceConfidence {
    None,
    Low,
    Medium,
    High,
}

impl EvidenceConfidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DimensionScores {
    pub stability: u8,
    pub compatibility: u8,
    pub performance: u8,
    pub security: u8,
    pub sentiment: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceLink {
    pub summary: String,
    pub category: IssueCategory,
    pub severity: IssueSeverity,
    pub source_kind: SourceKind,
    pub source_url: String,
    #[serde(default)]
    pub published_on: Option<String>,
    #[serde(default)]
    pub applicability: Applicability,
    #[serde(default)]
    pub scope_label: String,
    #[serde(default)]
    pub workaround: Option<String>,
    pub resolved: bool,
    pub corroboration_count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HardwareProfile {
    pub vendor_id: Option<String>,
    pub device_id: Option<String>,
    pub subsys_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_revision: Option<String>,
    pub os_build: Option<String>,
    pub is_oem_system: bool,
    pub multi_monitor: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalReputation {
    pub score: Option<u8>,
    pub confidence: EvidenceConfidence,
    pub independent_reports: usize,
    pub effective_sample_size: f32,
    pub critical_issues: usize,
    pub dimensions: Option<DimensionScores>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersonalCompatibility {
    pub state: RecommendationState,
    pub matched_specific_reports: usize,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationAssessment {
    pub driver_version: String,
    pub provider: ProviderId,
    pub recommendation: RecommendationState,
    pub global: GlobalReputation,
    pub personal: PersonalCompatibility,
    pub evidence: Vec<EvidenceLink>,
    #[serde(default)]
    pub evidence_total: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeedbackOutcome {
    WorkingNormally,
    HavingIssues,
    RolledBack,
    NotTested,
}

/// User-submitted outcomes are unverified and remain outside reputation scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedbackSubmission {
    pub contributor_id: String,
    pub provider: ProviderId,
    pub driver_version: String,
    pub vendor_id: String,
    pub device_id: String,
    pub subsys_id: Option<String>,
    pub hardware_revision: Option<String>,
    pub os_build: String,
    pub outcome: FeedbackOutcome,
    pub rollback_to: Option<String>,
}

impl FeedbackSubmission {
    pub fn valid(&self) -> bool {
        fn hex(value: &str, length: usize) -> bool {
            value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        }
        fn version(value: &str) -> bool {
            matches!(value.split('.').count(), 2 | 4)
                && value.len() <= 24 && value.split('.').all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        }
        hex(&self.contributor_id, 32)
            && version(&self.driver_version)
            && hex(&self.vendor_id, 4)
            && hex(&self.device_id, 4)
            && self.subsys_id.as_deref().is_none_or(|value| hex(value, 8))
            && self.hardware_revision.as_deref().is_none_or(|value| hex(value, 2) || hex(value, 4))
            && self.os_build.parse::<u32>().is_ok()
            && match (&self.outcome, &self.rollback_to) {
                (FeedbackOutcome::RolledBack, Some(target)) => version(target) && target != &self.driver_version,
                (FeedbackOutcome::RolledBack, None) | (_, Some(_)) => false,
                _ => true,
            }
    }
}
