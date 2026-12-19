pub mod dedup;
pub mod extractor;
pub mod models;
pub mod scorer;

pub use dedup::deduplicate_reports;
pub use extractor::{extract_signals_from_text, sanitize_untrusted_text};
pub use models::{
    Applicability, DimensionScores, EvidenceConfidence, EvidenceLink, EvidenceReport, GlobalReputation,
    HardwareProfile, IssueCategory, IssueSeverity, PersonalCompatibility, ReputationAssessment,
    FeedbackOutcome, FeedbackSubmission, SourceKind, WindowsFamily,
};
pub use scorer::assess_driver;
