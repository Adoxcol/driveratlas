pub mod hwid;
pub mod models;
pub mod version;

pub use hwid::{HwidMatchRank, ParsedHardwareId, match_hwid_rank};
pub use models::{
    DeviceClass, DeviceRecord, DriverCandidate, DriverPackageType, DriverReleaseChannel,
    ProviderId, RecommendationChannel, RecommendationState, ScanReport, ScanSummary,
    SignatureStatus, SystemInfo, VersionComparison, evaluate_device_candidates,
};
pub use version::{DriverVersion, VersionParseError};
