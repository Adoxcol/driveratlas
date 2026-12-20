use crate::allowlist::validate_download_url;
use crate::{DiscoveryContext, DriverProvider, ProviderError};
use driveratlas_core::{
    DeviceClass, DeviceRecord, DriverCandidate, DriverPackageType, DriverReleaseChannel,
    DriverVersion, ProviderId,
};
use percent_encoding::percent_decode_str;
use reqwest::blocking::Client;
use serde::Deserialize;
use std::time::Duration;

pub struct NvidiaProvider {
    client: Client,
}

impl Default for NvidiaProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct NvidiaApiResponse {
    #[serde(rename = "Success")]
    success: Option<String>,
    #[serde(rename = "IDS")]
    ids: Option<Vec<NvidiaDriverWrapper>>,
}

#[derive(Debug, Deserialize)]
struct NvidiaDriverWrapper {
    #[serde(rename = "downloadInfo")]
    download_info: NvidiaDownloadInfo,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NvidiaDownloadInfo {
    name: Option<String>,
    version: Option<String>,
    release_date_time: Option<String>,
    #[serde(rename = "DownloadURL")]
    download_url: Option<String>,
    #[serde(rename = "DetailsURL")]
    details_url: Option<String>,
    #[serde(rename = "DownloadURLFileSize")]
    download_url_file_size: Option<String>,
    #[serde(rename = "IsWHQL")]
    is_whql: Option<String>,
    #[serde(rename = "IsBeta")]
    is_beta: Option<String>,
}

#[derive(Deserialize)]
struct NvidiaDetailsResponse {
    #[serde(rename = "driverDetails")]
    details: NvidiaDetails,
}

#[derive(Deserialize)]
struct NvidiaDetails {
    #[serde(rename = "IDS")]
    entries: Vec<NvidiaDetailsEntry>,
}

#[derive(Deserialize)]
struct NvidiaDetailsEntry {
    #[serde(rename = "downloadInfo")]
    info: NvidiaPackageDetails,
}

#[derive(Deserialize)]
struct NvidiaPackageDetails {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "DownloadURL")]
    download_url: String,
    series: Vec<NvidiaProductSeries>,
}

#[derive(Deserialize)]
struct NvidiaProductSeries {
    products: Vec<NvidiaProduct>,
}

#[derive(Deserialize)]
struct NvidiaProduct {
    #[serde(rename = "productName")]
    name: String,
}

fn product_name(raw: &str) -> String {
    let decoded = percent_decode_str(raw)
        .decode_utf8_lossy()
        .to_ascii_lowercase();
    decoded
        .trim()
        .trim_start_matches("nvidia ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

impl NvidiaDetailsResponse {
    fn supports(&self, details_id: &str, url: &str, model: &str) -> bool {
        self.details.entries.iter().any(|entry| {
            entry.info.id == details_id
                && entry.info.download_url == url
                && entry
                    .info
                    .series
                    .iter()
                    .flat_map(|series| &series.products)
                    .any(|product| product_name(&product.name) == model)
        })
    }
}

impl NvidiaProvider {
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("DriverAtlas/0.1")
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { client }
    }

    pub fn parse_api_json(json_text: &str) -> Result<Vec<DriverCandidate>, ProviderError> {
        let resp: NvidiaApiResponse = serde_json::from_str(json_text)
            .map_err(|e| ProviderError::Parse(format!("NVIDIA JSON error: {e}")))?;

        if resp.success.as_deref() == Some("0") {
            return Err(ProviderError::Parse(
                "NVIDIA driver lookup reported failure".into(),
            ));
        }

        let ids = resp
            .ids
            .ok_or_else(|| ProviderError::Parse("NVIDIA response omitted driver results".into()))?;

        let mut out = Vec::new();
        for item in ids {
            let info = item.download_info;
            let version_raw = info.version.clone().unwrap_or_default();
            if version_raw.trim().is_empty() {
                continue;
            }

            let download_url = info
                .download_url
                .filter(|u| validate_download_url(ProviderId::Nvidia, u).is_ok());
            let details_url = info
                .details_url
                .filter(|u| validate_download_url(ProviderId::Nvidia, u).is_ok());

            let name = info.name.as_deref().unwrap_or_default().to_ascii_lowercase();
            let is_beta = info.is_beta.as_deref() == Some("1") || name.contains("beta") || name.contains("hotfix") || name.contains("preview");
            let is_whql = info.is_whql.as_deref() == Some("1");
            let channel = if is_beta {
                DriverReleaseChannel::Beta
            } else if is_whql && name.contains("studio")
            {
                DriverReleaseChannel::Studio
            } else if is_whql {
                DriverReleaseChannel::GameReady
            } else {
                DriverReleaseChannel::Unknown
            };

            let normalized_ver = normalize_nvidia_marketing_to_windows(&version_raw);
            let size_bytes = info
                .download_url_file_size
                .as_deref()
                .and_then(parse_mb_size);

            out.push(DriverCandidate {
                provider: ProviderId::Nvidia,
                title: info
                    .name
                    .map(|name| percent_decode_str(&name).decode_utf8_lossy().into_owned())
                    .unwrap_or_else(|| format!("NVIDIA GeForce Driver {version_raw}")),
                version: normalized_ver,
                version_raw,
                release_date: info.release_date_time,
                download_url,
                release_notes_url: details_url,
                size_bytes,
                expected_sha256: None,
                package_type: DriverPackageType::GenericDch,
                release_channel: channel,
                supported_os: vec!["Windows 10/11 x64 DCH".to_string()],
                matched_hwid: None,
                match_rank: None,
                model_confirmed: false,
                is_security_update: false,
                known_issues_summary: None,
            });
        }

        Ok(out)
    }
}

/// Converts NVIDIA marketing version like `"566.36"` or `"621.47"` into Windows
/// 4-part `DriverVersion` (`32.0.15.6636` / `32.0.16.2147`) so numerical comparisons
/// against the installed Windows `DriverVersion` work consistently.
pub fn normalize_nvidia_marketing_to_windows(marketing: &str) -> Option<DriverVersion> {
    let (maj_s, min_s) = marketing.trim().split_once('.')?;
    let maj: u32 = maj_s.parse().ok()?;
    let min: u32 = min_s.parse().ok()?;
    if min >= 100 || maj < 100 {
        return None;
    }
    let combined = maj * 100 + min; // e.g. 56636 or 62147
    let third = (10 + (combined / 10_000)) as u16;
    let fourth = (combined % 10_000) as u16;
    Some(DriverVersion::new(32, 0, third, fourth))
}

fn parse_mb_size(raw: &str) -> Option<u64> {
    let mut fields = raw.split_whitespace();
    let value: f64 = fields.next()?.replace(',', "").parse().ok()?;
    let bytes = match fields.next()?.to_ascii_uppercase().as_str() {
        "MB" => 1024_f64.powi(2),
        "GB" => 1024_f64.powi(3),
        _ => return None,
    };
    Some((value * bytes) as u64)
}

impl DriverProvider for NvidiaProvider {
    fn id(&self) -> ProviderId {
        ProviderId::Nvidia
    }

    fn supports_device(&self, device: &DeviceRecord) -> bool {
        device.class == DeviceClass::Gpu
            && device
                .primary_parsed_hwid
                .as_ref()
                .and_then(|p| p.vendor_id.as_deref())
                .map(|v| v.eq_ignore_ascii_case("10DE"))
                .unwrap_or(false)
    }

    fn discover(
        &self,
        device: &DeviceRecord,
        ctx: &DiscoveryContext<'_>,
    ) -> Result<Vec<DriverCandidate>, ProviderError> {
        if !ctx.online || !self.supports_device(device) {
            return Ok(Vec::new());
        }

        if ctx.system_info.architecture != "x86_64" {
            return Err(ProviderError::Parse(
                "NVIDIA discovery currently supports Windows x64".into(),
            ));
        }
        // osID=135 is Windows 11 64-bit, osID=57 is Windows 10 64-bit.
        let os_id = if ctx.system_info.os_name.contains("11") {
            "135"
        } else {
            "57"
        };

        let url = format!(
            "https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php?func=DriverManualLookup&osID={os_id}&languageCode=1033&isWHQL=1&dch=1&sort1=0&numberOfResults=6"
        );

        let body = self.client.get(url).send()?.error_for_status()?.text()?;
        let model = product_name(device.display_name());
        let mut matches = Vec::new();
        for mut candidate in Self::parse_api_json(&body)? {
            let (Some(url), Some(notes)) = (&candidate.download_url, &candidate.release_notes_url)
            else {
                continue;
            };
            let package_url = validate_download_url(ProviderId::Nvidia, url)?;
            if package_url.path().to_ascii_lowercase().contains("arm64") {
                continue;
            }
            let details_url = validate_download_url(ProviderId::Nvidia, notes)?;
            let Some(id) = details_url
                .path()
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
            else {
                continue;
            };
            let mut metadata_url = url::Url::parse("https://www.nvidia.com/services/com.nvidia.services/AEMDriversContent/getDownloadDetails")
                .expect("valid NVIDIA metadata URL");
            metadata_url.set_query(Some(&serde_json::json!({ "ddID": id }).to_string()));
            let details: NvidiaDetailsResponse = self
                .client
                .get(metadata_url)
                .send()?
                .error_for_status()?
                .json()?;
            if details.supports(id, url, &model) {
                candidate.model_confirmed = true;
                matches.push(candidate);
            }
        }
        if matches.is_empty() {
            return Err(ProviderError::Parse(
                "NVIDIA did not confirm this model for the returned packages".into(),
            ));
        }
        Ok(matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notebook_product_never_matches_desktop_gpu() {
        let details: NvidiaDetailsResponse = serde_json::from_str(r#"{
            "driverDetails": {"IDS": [{"downloadInfo": {
                "ID": "123", "DownloadURL": "https://download.nvidia.com/notebook.exe",
                "series": [{"products": [{"productName": "NVIDIA%20GeForce%20RTX%205070%20Ti%20Laptop%20GPU"}]}]
            }}]}
        }"#).unwrap();
        let url = "https://download.nvidia.com/notebook.exe";
        assert!(details.supports(
            "123",
            url,
            &product_name("NVIDIA GeForce RTX 5070 Ti Laptop GPU")
        ));
        assert!(!details.supports("123", url, &product_name("NVIDIA GeForce RTX 5070 Ti")));
        assert_eq!(
            parse_mb_size("1.04 GB"),
            Some((1.04 * 1024_f64.powi(3)) as u64)
        );
    }

    #[test]
    fn normalizes_nvidia_marketing_versions() {
        assert_eq!(
            normalize_nvidia_marketing_to_windows("566.36"),
            Some(DriverVersion::new(32, 0, 15, 6636))
        );
        assert_eq!(
            normalize_nvidia_marketing_to_windows("621.47"),
            Some(DriverVersion::new(32, 0, 16, 2147))
        );
    }

    #[test]
    fn parses_nvidia_fixture_json_and_enforces_allowlist() {
        let fixture = r#"{
            "Success": "1",
            "IDS": [
                {
                    "downloadInfo": {
                        "Name": "GeForce Game Ready Driver",
                        "Version": "566.36",
                        "ReleaseDateTime": "2024-12-05",
                        "DownloadURL": "https://us.download.nvidia.com/Windows/566.36/566.36-desktop-win10-win11-64bit-international-dch-whql.exe",
                        "DetailsURL": "https://www.nvidia.com/en-us/drivers/details/237719/",
                        "DownloadURLFileSize": "715.20 MB",
                        "IsWHQL": "1",
                        "IsBeta": "0"
                    }
                },
                {
                    "downloadInfo": {
                        "Name": "Untrusted Mirror Driver",
                        "Version": "566.36",
                        "ReleaseDateTime": "2024-12-05",
                        "DownloadURL": "https://evil-mirror.example/driver.exe",
                        "IsWHQL": "1",
                        "IsBeta": "0"
                    }
                }
            ]
        }"#;

        let parsed = NvidiaProvider::parse_api_json(fixture).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parsed[0].download_url.is_some());
        assert_eq!(parsed[1].download_url, None);
        assert_eq!(parsed[0].version, Some(DriverVersion::new(32, 0, 15, 6636)));
    }
}
