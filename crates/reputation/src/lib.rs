pub mod dedup;
pub mod models;
pub mod scorer;

pub use dedup::deduplicate_reports;
pub use models::{
    DimensionScores, EvidenceConfidence, EvidenceLink, EvidenceReport, GlobalReputation,
    HardwareProfile, IssueCategory, IssueSeverity, PersonalCompatibility, ReputationAssessment,
    SourceKind,
};
pub use scorer::assess_driver;
