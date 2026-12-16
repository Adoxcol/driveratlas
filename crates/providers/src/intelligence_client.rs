use crate::ProviderError;
use crate::allowlist::AllowlistError;
use driveratlas_core::{ProviderId, RecommendationChannel};
use driveratlas_reputation::{EvidenceReport, HardwareProfile, ReputationAssessment};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntelligenceQueryPayload {
    pub provider: ProviderId,
    pub driver_version: String,
    pub channel: RecommendationChannel,
    pub hardware_profile: HardwareProfile,
}

#[derive(Debug, Clone)]
pub struct IntelligenceClient {
    base_url: Url,
    client: Client,
}

impl IntelligenceClient {
    /// Creates a client for an Intelligence Server endpoint.
    /// Allows `https://` for remote servers, or `http://127.0.0.1` / `http://localhost` for local self-hosting.
    pub fn new(raw_base_url: &str) -> Result<Self, ProviderError> {
        let base_url = validate_server_base_url(raw_base_url)?;
        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .user_agent("DriverAtlas/0.1")
            .build()?;
        Ok(Self { base_url, client })
    }

    pub fn query_reputation(
        &self,
        payload: &IntelligenceQueryPayload,
    ) -> Result<ReputationAssessment, ProviderError> {
        let url = self
            .base_url
            .join("/v1/reputation/query")
            .map_err(|e| ProviderError::Parse(e.to_string()))?;
        let resp = self
            .client
            .post(url)
            .json(payload)
            .send()?
            .error_for_status()?
            .json::<ReputationAssessment>()?;
        Ok(resp)
    }

    pub fn submit_report(&self, report: &EvidenceReport) -> Result<(), ProviderError> {
        let url = self
            .base_url
            .join("/v1/reports")
            .map_err(|e| ProviderError::Parse(e.to_string()))?;
        self.client
            .post(url)
            .json(report)
            .send()?
            .error_for_status()?;
        Ok(())
    }

    pub fn health(&self) -> Result<serde_json::Value, ProviderError> {
        let url = self
            .base_url
            .join("/health")
            .map_err(|e| ProviderError::Parse(e.to_string()))?;
        let val = self
            .client
            .get(url)
            .send()?
            .error_for_status()?
            .json::<serde_json::Value>()?;
        Ok(val)
    }
}

pub fn validate_server_base_url(raw: &str) -> Result<Url, ProviderError> {
    let url = Url::parse(raw.trim()).map_err(|e| AllowlistError::InvalidUrl(e.to_string()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AllowlistError::UserInfoForbidden.into());
    }
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";

    if scheme == "https" || (scheme == "http" && is_loopback) {
        Ok(url)
    } else if scheme == "http" {
        Err(AllowlistError::InsecureScheme("http (non-loopback)".to_string()).into())
    } else {
        Err(AllowlistError::InsecureScheme(scheme).into())
    }
}

/// Maps a Windows device's installed provider string / PCI vendor ID to a canonical `ProviderId`.
pub fn infer_device_provider_id(
    driver_provider: Option<&str>,
    vendor_id: Option<&str>,
) -> ProviderId {
    let prov = driver_provider.unwrap_or("").to_ascii_lowercase();
    let vid = vendor_id.unwrap_or("").to_ascii_uppercase();
    if prov.contains("nvidia") || vid == "10DE" {
        ProviderId::Nvidia
    } else if prov.contains("intel") || vid == "8086" {
        ProviderId::Intel
    } else if prov.contains("dell") {
        ProviderId::Dell
    } else if prov.contains("lenovo") {
        ProviderId::Lenovo
    } else {
        ProviderId::MicrosoftCatalog
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_server_endpoints() {
        assert!(validate_server_base_url("http://127.0.0.1:8787").is_ok());
        assert!(validate_server_base_url("http://localhost:8787").is_ok());
        assert!(validate_server_base_url("https://intel.driveratlas.org").is_ok());
        assert!(validate_server_base_url("http://intel.driveratlas.org").is_err());
    }
}
