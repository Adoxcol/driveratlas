pub mod installation;
pub mod backup;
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
    #[error("download length mismatch: expected {expected} bytes, received {actual}")]
    LengthMismatch { expected: u64, actual: u64 },
    #[error("download signature could not be verified: {0}")]
    SignatureFailed(String),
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

/// Preserve each provider's HTTPS domain restrictions across metadata redirects.
pub(crate) fn official_client(provider: ProviderId) -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("DriverAtlas/0.1")
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 { return attempt.error("too many redirects"); }
            if let Err(error) = allowlist::validate_download_url(provider, attempt.url().as_str()) { return attempt.error(error); }
            attempt.follow()
        }))
        .build().expect("valid HTTPS provider client configuration")
}
