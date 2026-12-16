use crate::allowlist::validate_download_url;
use crate::{DiscoveryContext, DriverProvider, ProviderError};
use driveratlas_core::{
    DeviceClass, DeviceRecord, DriverCandidate, DriverPackageType, DriverReleaseChannel,
    DriverVersion, HwidMatchRank, ProviderId,
};
use reqwest::blocking::Client;
use scraper::{Html, Selector};
use std::time::Duration;

pub struct MicrosoftCatalogProvider {
    client: Client,
}

impl Default for MicrosoftCatalogProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MicrosoftCatalogProvider {
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("DriverAtlas/0.1 (Windows Driver Manager; +https://github.com/driveratlas/driveratlas)")
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { client }
    }

    pub fn parse_search_html(
        html: &str,
        matched_hwid: &str,
        match_rank: Option<HwidMatchRank>,
    ) -> Result<Vec<DriverCandidate>, ProviderError> {
        let document = Html::parse_document(html);
        let row_sel = Selector::parse("#ctl00_catalogBody_updateMatches tr")
            .map_err(|e| ProviderError::Parse(format!("invalid row selector: {e}")))?;
        let td_sel = Selector::parse("td")
            .map_err(|e| ProviderError::Parse(format!("invalid td selector: {e}")))?;
        let a_sel = Selector::parse("a")
            .map_err(|e| ProviderError::Parse(format!("invalid a selector: {e}")))?;

        let mut results = Vec::new();
        for row in document.select(&row_sel) {
            let cells: Vec<_> = row.select(&td_sel).collect();
            if cells.len() < 7 {
                continue;
            }

            let title = cells[1].text().collect::<String>().trim().to_string();
            if title.is_empty() {
                continue;
            }

            let update_id = cells[1]
                .select(&a_sel)
                .next()
                .and_then(|a| a.value().attr("id").or_else(|| a.value().attr("onclick")))
                .and_then(extract_guid_token);

            let products = cells[2].text().collect::<String>().trim().to_string();
            let release_date_raw = cells[4].text().collect::<String>().trim().to_string();
            let version_raw = cells[5].text().collect::<String>().trim().to_string();
            let size_raw = cells[6].text().collect::<String>().trim().to_string();

            let version = version_raw.parse::<DriverVersion>().ok();
            let size_bytes = parse_human_size(&size_raw);

            let details_url = update_id.map(|uid| {
                format!("https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid={uid}")
            });
            if let Some(ref url) = details_url {
                if validate_download_url(ProviderId::MicrosoftCatalog, url).is_err() {
                    continue;
                }
            }

            results.push(DriverCandidate {
                provider: ProviderId::MicrosoftCatalog,
                title,
                version,
                version_raw: if version_raw.is_empty() {
                    "Catalog".to_string()
                } else {
                    version_raw
                },
                release_date: if release_date_raw.is_empty() {
                    None
                } else {
                    Some(release_date_raw)
                },
                download_url: None,
                release_notes_url: details_url,
                size_bytes,
                expected_sha256: None,
                package_type: DriverPackageType::GenericDch,
                release_channel: DriverReleaseChannel::Whql,
                supported_os: if products.is_empty() {
                    Vec::new()
                } else {
                    vec![products]
                },
                matched_hwid: Some(matched_hwid.to_string()),
                match_rank,
                is_security_update: false,
                known_issues_summary: None,
            });
        }

        Ok(results)
    }
}

fn extract_guid_token(raw: &str) -> Option<String> {
    // Handles IDs like "<guid>_link" or "goToDetails('guid')"
    for part in raw.split(|c: char| !c.is_ascii_hexdigit() && c != '-') {
        if part.len() == 36 && part.chars().filter(|&c| c == '-').count() == 4 {
            return Some(part.to_string());
        }
    }
    None
}

fn parse_human_size(raw: &str) -> Option<u64> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let val = parts[0].replace(',', "").parse::<f64>().ok()?;
    let mult = match parts[1].to_ascii_uppercase().as_str() {
        "KB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        "B" | "BYTES" => 1.0,
        _ => return None,
    };
    Some((val * mult) as u64)
}

impl DriverProvider for MicrosoftCatalogProvider {
    fn id(&self) -> ProviderId {
        ProviderId::MicrosoftCatalog
    }

    fn supports_device(&self, device: &DeviceRecord) -> bool {
        if device.hardware_ids.is_empty() {
            return false;
        }
        device.has_problem
            || (device.driver_version.is_none() && device.inf_path.is_none())
            || matches!(
                device.class,
                DeviceClass::Gpu
                    | DeviceClass::Network
                    | DeviceClass::Bluetooth
                    | DeviceClass::Audio
                    | DeviceClass::Storage
            )
    }

    fn discover(
        &self,
        device: &DeviceRecord,
        ctx: &DiscoveryContext<'_>,
    ) -> Result<Vec<DriverCandidate>, ProviderError> {
        if !ctx.online {
            return Ok(Vec::new());
        }
        let Some(hwid) = device.hardware_ids.first() else {
            return Ok(Vec::new());
        };
        let encoded = url::form_urlencoded::byte_serialize(hwid.as_bytes()).collect::<String>();
        let url = format!("https://www.catalog.update.microsoft.com/Search.aspx?q={encoded}");
        let html = self.client.get(url).send()?.error_for_status()?.text()?;

        let rank = Some(HwidMatchRank::ExactHardwareId { hwid_index: 0 });
        Self::parse_search_html(&html, hwid, rank)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_microsoft_catalog_fixture_html() {
        let html = r#"
        <html><body>
        <table id="ctl00_catalogBody_updateMatches">
          <tr class="headerRow"><th>Add</th><th>Title</th><th>Products</th><th>Class</th><th>Updated</th><th>Version</th><th>Size</th></tr>
          <tr>
            <td><input type="button" /></td>
            <td><a id="12345678-1234-1234-1234-1234567890ab_link" onclick="goToDetails('12345678-1234-1234-1234-1234567890ab')">Realtek - Net - 1125.31.603.2026</a></td>
            <td>Windows 11</td>
            <td>Drivers (Networking)</td>
            <td>6/3/2026</td>
            <td>1125.31.603.2026</td>
            <td>4.5 MB</td>
          </tr>
        </table>
        </body></html>
        "#;

        let items = MicrosoftCatalogProvider::parse_search_html(
            html,
            r"PCI\VEN_10EC&DEV_8125",
            Some(HwidMatchRank::ExactHardwareId { hwid_index: 0 }),
        )
        .unwrap();

        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].version,
            Some(DriverVersion::new(1125, 31, 603, 2026))
        );
        assert_eq!(items[0].size_bytes, Some((4.5 * 1024.0 * 1024.0) as u64));
        assert!(items[0]
            .release_notes_url
            .as_deref()
            .unwrap()
            .contains("12345678-1234-1234-1234-1234567890ab"));
    }
}
