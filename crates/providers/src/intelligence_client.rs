use crate::ProviderError;
use crate::allowlist::AllowlistError;
use driveratlas_core::{DeviceRecord, ProviderId, RecommendationChannel, RecommendationState, SystemInfo, VersionComparison};
use driveratlas_reputation::{Applicability, EvidenceReport, FeedbackOutcome, FeedbackSubmission, HardwareProfile, IssueCategory, IssueSeverity, ReputationAssessment, SourceKind};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

const REPUTATION_PATH: &str = "/v1/reputation/query";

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

    fn reputation_url(&self) -> Url {
        self.base_url
            .join(REPUTATION_PATH)
            .expect("an HTTP(S) base URL accepts an absolute path")
    }

    pub fn reputation_cache_key(&self, payload: &IntelligenceQueryPayload) -> String {
        // Keep legacy entries out of lookups. JSON includes every field sent to the server.
        let identity = serde_json::to_string(&(self.reputation_url().as_str(), payload))
            .expect("reputation requests contain only JSON-compatible values");
        format!("reputation:v3:{identity}")
    }

    pub fn query_reputation(
        &self,
        payload: &IntelligenceQueryPayload,
    ) -> Result<ReputationAssessment, ProviderError> {
        let resp = self
            .client
            .post(self.reputation_url())
            .json(payload)
            .send()?
            .error_for_status()?
            .json::<ReputationAssessment>()?;
        Ok(resp)
    }

    /// Submits evidence using the server's curator credential.
    pub fn submit_report(
        &self,
        report: &EvidenceReport,
        write_token: &str,
    ) -> Result<(), ProviderError> {
        let url = self
            .base_url
            .join("/v1/reports")
            .map_err(|e| ProviderError::Parse(e.to_string()))?;
        self.client
            .post(url)
            .bearer_auth(write_token)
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

    pub fn submit_feedback(&self, submission: &FeedbackSubmission) -> Result<(), ProviderError> {
        self.client.post(self.base_url.join("/v1/feedback").expect("valid server URL"))
            .json(submission).send()?.error_for_status()?;
        Ok(())
    }
}

/// Query the proposed version using the same hardware profile as the installed-driver
/// Intelligence page. A missing assessment preserves ordinary compatibility results.
pub fn check_update_reputation(
    client: &IntelligenceClient,
    device: &DeviceRecord,
    system: &SystemInfo,
    channel: RecommendationChannel,
    multi_monitor: Option<bool>,
    comparison: &mut VersionComparison,
) -> Result<(), ProviderError> {
    let Some(version) = comparison.update_candidate().and_then(|candidate| candidate.version) else { return Ok(()); };
    let hwid = device.primary_parsed_hwid.as_ref();
    let vendor = hwid.and_then(|id| id.vendor_id.as_deref());
    let provider = infer_device_provider_id(device.driver_provider.as_deref(), vendor);
    let version_key = version.vendor_display(vendor).unwrap_or_else(|| version.to_string());
    let payload = IntelligenceQueryPayload {
        provider, driver_version: version_key, channel,
        hardware_profile: HardwareProfile {
            vendor_id: hwid.and_then(|id| id.vendor_id.clone()),
            device_id: hwid.and_then(|id| id.device_id.clone()),
            subsys_id: hwid.and_then(|id| id.subsys_id.clone()),
            hardware_revision: hwid.and_then(|id| id.rev.clone()),
            os_build: Some(system.build_number.clone()), is_oem_system: system.is_oem_system, multi_monitor,
        },
    };
    let assessment = client.query_reputation(&payload)?;
    if assessment.provider != payload.provider || assessment.driver_version != payload.driver_version {
        return Err(ProviderError::Parse("Intelligence response did not match the proposed driver".into()));
    }
    apply_update_assessment(comparison, &assessment);
    Ok(())
}

fn apply_update_assessment(comparison: &mut VersionComparison, assessment: &ReputationAssessment) {
    let Some(candidate) = comparison.recommended_candidate.as_mut() else { return; };
    let relevant_official = |entry: &&driveratlas_reputation::EvidenceLink| {
        matches!(entry.source_kind, SourceKind::OfficialErrata | SourceKind::SecurityAdvisory)
            && entry.applicability != Applicability::OtherConfiguration
    };
    let known = assessment.evidence.iter().filter(relevant_official).filter(|e| !e.resolved).collect::<Vec<_>>();
    let security_fix = assessment.evidence.iter().filter(relevant_official).any(|e| e.resolved
        && e.category == IssueCategory::SecurityVulnerability
        && matches!(e.applicability, Applicability::MatchesProfile | Applicability::Unspecified));
    let fixes = assessment.evidence.iter().filter(relevant_official).filter(|e| e.resolved).count();
    let community = assessment.evidence.iter().filter(|e| e.source_kind == SourceKind::ForumReport && e.applicability != Applicability::OtherConfiguration).count();
    candidate.known_issues_summary = (!known.is_empty()).then(|| known.iter().take(2).map(|e| e.summary.as_str()).collect::<Vec<_>>().join("; "));
    candidate.is_security_update = security_fix;
    if assessment.recommendation == RecommendationState::Avoid {
        comparison.state = RecommendationState::Avoid;
        comparison.reason = "Intelligence identified a verified applicable critical issue. Review its source before selecting another release.".into();
    } else if assessment.recommendation == RecommendationState::UseCaution || known.iter().any(|entry| entry.severity >= IssueSeverity::Medium) {
        comparison.state = RecommendationState::UseCaution;
        comparison.reason.push_str(" Intelligence lists a potential applicable issue; review the source and configuration.");
    } else if security_fix && comparison.state == RecommendationState::Recommended {
        comparison.state = RecommendationState::SecurityUpdate;
        comparison.reason.push_str(" Official security fix documented for this release.");
    }
    if let Some(summary) = &candidate.known_issues_summary {
        comparison.reason.push_str(" Known issues: ");
        comparison.reason.push_str(summary);
    }
    if fixes > 0 { comparison.reason.push_str(&format!(" {fixes} documented fix(es).")); }
    if community > 0 { comparison.reason.push_str(&format!(" {community} unverified community report(s).")); }
    if assessment.global.score.is_none() { comparison.reason.push_str(" Stability score unavailable."); }
}

pub fn feedback_for_device(
    device: &driveratlas_core::DeviceRecord,
    os_build: &str,
    contributor_id: String,
    outcome: FeedbackOutcome,
    previous: Option<driveratlas_core::DriverVersion>,
) -> Option<FeedbackSubmission> {
    let hwid = device.primary_parsed_hwid.as_ref()?;
    let current = device.driver_version?;
    let installed = if outcome == FeedbackOutcome::RolledBack { previous.filter(|version| *version > current)? } else { current };
    let display_version = |version: driveratlas_core::DriverVersion| {
        version.vendor_display(hwid.vendor_id.as_deref()).unwrap_or_else(|| version.to_string())
    };
    let submission = FeedbackSubmission {
        contributor_id,
        provider: infer_device_provider_id(device.driver_provider.as_deref(), hwid.vendor_id.as_deref()),
        driver_version: display_version(installed),
        vendor_id: hwid.vendor_id.clone()?,
        device_id: hwid.device_id.clone()?,
        subsys_id: hwid.subsys_id.clone(),
        hardware_revision: hwid.rev.clone(),
        os_build: os_build.to_owned(),
        outcome,
        rollback_to: (outcome == FeedbackOutcome::RolledBack).then(|| display_version(current)),
    };
    submission.valid().then_some(submission)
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
    } else if vid == "1002" || prov.contains("advanced micro devices") || prov == "amd" {
        ProviderId::Amd
    } else if prov.contains("realtek") || matches!(vid.as_str(), "10EC" | "0BDA") {
        ProviderId::Realtek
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
    fn amd_graphics_uses_amd_reputation_provider_and_installed_version() {
        assert_eq!(
            infer_device_provider_id(Some("Advanced Micro Devices, Inc."), Some("1002")),
            ProviderId::Amd
        );
        assert_eq!(
            infer_device_provider_id(None, Some("1002")),
            ProviderId::Amd
        );
        let version: driveratlas_core::DriverVersion = "32.0.31035.1003".parse().unwrap();
        assert_eq!(
            version.vendor_display(Some("1002")).unwrap_or_else(|| version.to_string()),
            "32.0.31035.1003"
        );
    }

    #[test]
    fn realtek_reputation_supports_pci_and_usb_adapters() {
        assert_eq!(infer_device_provider_id(None, Some("10EC")), ProviderId::Realtek);
        assert_eq!(infer_device_provider_id(None, Some("0BDA")), ProviderId::Realtek);
        assert_eq!(infer_device_provider_id(Some("Realtek Semiconductor Corp."), None), ProviderId::Realtek);
    }

    #[test]
    fn cached_assessments_are_scoped_to_the_endpoint_and_request() {
        let client = IntelligenceClient::new("https://scores.example").unwrap();
        let same_endpoint = IntelligenceClient::new("https://SCORES.example:443/").unwrap();
        let other_endpoint = IntelligenceClient::new("https://other.example").unwrap();
        let payload = IntelligenceQueryPayload {
            provider: ProviderId::Nvidia,
            driver_version: "566.36".into(),
            channel: RecommendationChannel::Stable,
            hardware_profile: HardwareProfile::default(),
        };
        let key = client.reputation_cache_key(&payload);
        assert_eq!(key, same_endpoint.reputation_cache_key(&payload));
        assert_ne!(key, other_endpoint.reputation_cache_key(&payload));
        assert_ne!(key, "nvidia:566.36:Stable");

        for (field, value) in [
            ("vendor_id", serde_json::json!("10DE")),
            ("device_id", serde_json::json!("2786")),
            ("subsys_id", serde_json::json!("51111462")),
            ("os_build", serde_json::json!("26300")),
            ("is_oem_system", serde_json::json!(true)),
            ("multi_monitor", serde_json::json!(false)),
            ("multi_monitor", serde_json::json!(true)),
        ] {
            let mut changed = serde_json::to_value(&payload).unwrap();
            changed["hardware_profile"][field] = value;
            let changed = serde_json::from_value(changed).unwrap();
            assert_ne!(key, client.reputation_cache_key(&changed), "{field}");
        }
    }

    #[test]
    fn validates_server_endpoints() {
        assert!(validate_server_base_url("http://127.0.0.1:8787").is_ok());
        assert!(validate_server_base_url("http://localhost:8787").is_ok());
        assert!(validate_server_base_url("https://intel.driveratlas.org").is_ok());
        assert!(validate_server_base_url("http://intel.driveratlas.org").is_err());
    }
}
