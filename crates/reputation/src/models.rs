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
    pub driver_version: String,
    pub provider: ProviderId,
    pub hardware_vendor_id: Option<String>,
    pub hardware_device_id: Option<String>,
    pub subsys_id: Option<String>,
    pub hardware_model: Option<String>,
    pub os_build: Option<String>,
    pub multi_monitor: Option<bool>,
    pub source_kind: SourceKind,
    pub source_url: String,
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
    pub resolved: bool,
    pub corroboration_count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub vendor_id: Option<String>,
    pub device_id: Option<String>,
    pub subsys_id: Option<String>,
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
}
