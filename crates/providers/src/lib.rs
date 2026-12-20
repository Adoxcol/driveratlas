pub mod allowlist;
pub mod downloader;
pub mod intel;
pub mod intelligence_client;
pub mod ms_catalog;
pub mod nvidia;
pub mod registry;
pub mod wua;

use allowlist::AllowlistError;
use driveratlas_core::{DeviceRecord, DriverCandidate, ProviderId, SystemInfo};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("URL validation failed: {0}")]
    Allowlist(#[from] AllowlistError),
    #[error("response parse error: {0}")]
    Parse(String),
    #[error("Windows Update Agent error: {0}")]
    Wua(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("SHA-256 verification failed: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("download cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy)]
pub struct DiscoveryContext<'a> {
    pub system_info: &'a SystemInfo,
    pub online: bool,
}

pub trait DriverProvider: Send + Sync {
    fn id(&self) -> ProviderId;
    fn supports_device(&self, device: &DeviceRecord) -> bool;
    fn discover(
        &self,
        device: &DeviceRecord,
        ctx: &DiscoveryContext<'_>,
    ) -> Result<Vec<DriverCandidate>, ProviderError>;
}

/// Microsoft publishes drivers through its update channels, but a search result
/// does not independently prove WHQL status. Keep preview labels explicit.
pub(crate) fn published_release_channel(title: &str) -> driveratlas_core::DriverReleaseChannel {
    let lower = title.to_ascii_lowercase();
    if lower.contains("beta") || lower.contains("preview") || lower.contains("hotfix") {
        driveratlas_core::DriverReleaseChannel::Beta
    } else {
        driveratlas_core::DriverReleaseChannel::Published
    }
}
