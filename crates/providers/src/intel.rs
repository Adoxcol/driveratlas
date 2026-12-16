use crate::allowlist::validate_download_url;
use crate::{DiscoveryContext, DriverProvider, ProviderError};
use driveratlas_core::{
    DeviceClass, DeviceRecord, DriverCandidate, DriverPackageType, DriverReleaseChannel,
    DriverVersion, HwidMatchRank, ProviderId,
};
use reqwest::blocking::Client;
use serde::Deserialize;
use std::time::Duration;

pub struct IntelProvider {
    client: Client,
}

impl Default for IntelProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct IntelSearchResponse {
    #[serde(default, alias = "Results", alias = "results")]
    results: Vec<IntelSearchItem>,
}

#[derive(Debug, Deserialize)]
struct IntelSearchItem {
    #[serde(default, alias = "Title", alias = "title")]
    title: String,
    #[serde(default, alias = "Version", alias = "version")]
    version: String,
    #[serde(default, alias = "ReleaseDate", alias = "releaseDate")]
    release_date: Option<String>,
    #[serde(default, alias = "DownloadUrl", alias = "downloadUrl")]
    download_url: Option<String>,
    #[serde(default, alias = "Url", alias = "url")]
    url: Option<String>,
}

impl IntelProvider {
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("DriverAtlas/0.1")
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { client }
    }

    pub fn parse_search_json(
        json_text: &str,
        matched_hwid: Option<&str>,
    ) -> Result<Vec<DriverCandidate>, ProviderError> {
        let resp: IntelSearchResponse = serde_json::from_str(json_text)
            .map_err(|e| ProviderError::Parse(format!("Intel JSON error: {e}")))?;

        let mut out = Vec::new();
        for item in resp.results {
            if item.title.trim().is_empty() {
                continue;
            }
            let download_url = item
                .download_url
                .filter(|u| validate_download_url(ProviderId::Intel, u).is_ok());
            let details_url = item
                .url
                .filter(|u| validate_download_url(ProviderId::Intel, u).is_ok());

            let version = item.version.parse::<DriverVersion>().ok();
            let version_raw = if item.version.trim().is_empty() {
                "Intel Download".to_string()
            } else {
                item.version.trim().to_string()
            };

            out.push(DriverCandidate {
                provider: ProviderId::Intel,
                title: item.title,
                version,
                version_raw,
                release_date: item.release_date,
                download_url,
                release_notes_url: details_url,
                size_bytes: None,
                expected_sha256: None,
                package_type: DriverPackageType::GenericDch,
                release_channel: DriverReleaseChannel::Whql,
                supported_os: vec!["Windows 10/11 x64".to_string()],
                matched_hwid: matched_hwid.map(str::to_string),
                match_rank: matched_hwid.map(|_| HwidMatchRank::ExactHardwareId { hwid_index: 0 }),
                is_security_update: false,
                known_issues_summary: None,
            });
        }
        Ok(out)
    }
}

impl DriverProvider for IntelProvider {
    fn id(&self) -> ProviderId {
        ProviderId::Intel
    }

    fn supports_device(&self, device: &DeviceRecord) -> bool {
        let is_intel_vid = device
            .primary_parsed_hwid
            .as_ref()
            .and_then(|p| p.vendor_id.as_deref())
            .map(|v| v.eq_ignore_ascii_case("8086"))
            .unwrap_or(false);

        is_intel_vid
            && matches!(
                device.class,
                DeviceClass::Gpu | DeviceClass::Network | DeviceClass::Bluetooth
            )
    }

    fn discover(
        &self,
        device: &DeviceRecord,
        ctx: &DiscoveryContext<'_>,
    ) -> Result<Vec<DriverCandidate>, ProviderError> {
        if !ctx.online || !self.supports_device(device) {
            return Ok(Vec::new());
        }

        let query = url::form_urlencoded::byte_serialize(device.display_name().as_bytes())
            .collect::<String>();
        let url = format!(
            "https://www.intel.com/content/www/us/en/search.html?ws=ids-json&q={query}&page=1"
        );
        let resp = self.client.get(url).send()?;
        if !resp.status().is_success() {
            return Ok(Vec::new());
        }
        let body = resp.text()?;
        if !body.trim_start().starts_with('{') {
            return Ok(Vec::new());
        }
        Self::parse_search_json(&body, device.hardware_ids.first().map(String::as_str))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_intel_fixture_json() {
        let fixture = r#"{
            "results": [
                {
                    "title": "Intel Wireless Wi-Fi Drivers for Windows 10 and Windows 11",
                    "version": "23.80.0.4",
                    "releaseDate": "2024-10-15",
                    "downloadUrl": "https://downloadmirror.intel.com/834123/WiFi-23.80.0-Driver64-Win10-Win11.exe",
                    "url": "https://www.intel.com/content/www/us/en/download/19351/intel-wireless-wi-fi-drivers.html"
                }
            ]
        }"#;

        let items = IntelProvider::parse_search_json(fixture, Some(r"PCI\VEN_8086&DEV_51F0")).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].version, Some(DriverVersion::new(23, 80, 0, 4)));
        assert!(items[0].download_url.is_some());
    }
}
