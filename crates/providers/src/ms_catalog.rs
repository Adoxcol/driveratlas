use crate::allowlist::validate_download_url;
use crate::{DiscoveryContext, DriverProvider, ProviderError, published_release_channel};
use base64::{Engine, engine::general_purpose::STANDARD};
use driveratlas_core::{
    DeviceClass, DeviceRecord, DriverCandidate, DriverPackageType,
    DriverVersion, HwidMatchRank, ParsedHardwareId, ProviderId, SystemInfo, match_hwid_rank,
};
use reqwest::blocking::Client;
use scraper::{Html, Selector};

pub struct MicrosoftCatalogProvider {
    client: Client,
}

impl Default for MicrosoftCatalogProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MicrosoftCatalogProvider {
    pub(crate) fn confirm_match(
        &self,
        candidate: &mut DriverCandidate,
        device: &DeviceRecord,
        system: &SystemInfo,
    ) -> Result<(), ProviderError> {
        let details = candidate
            .release_notes_url
            .as_deref()
            .ok_or_else(|| ProviderError::Parse("Catalog result has no package details".into()))?;
        let details = validate_download_url(ProviderId::MicrosoftCatalog, details)?;
        let html = self
            .client
            .get(details)
            .send()?
            .error_for_status()?
            .text()?;
        confirm_candidate_details(&html, candidate, device, system)?;
        Ok(())
    }

    pub(crate) fn resolve_download(
        &self,
        candidate: &mut DriverCandidate,
    ) -> Result<(), ProviderError> {
        let update_id = candidate
            .release_notes_url
            .as_deref()
            .and_then(|url| url::Url::parse(url).ok())
            .and_then(|url| {
                url.query_pairs()
                    .find(|(key, _)| key == "updateid")
                    .map(|(_, value)| value.into_owned())
            })
            .filter(|id| extract_guid_token(id).as_deref() == Some(id.as_str()))
            .ok_or_else(|| ProviderError::Parse("Catalog result has no update ID".into()))?;
        let ids = serde_json::json!([{ "size": 0, "updateID": update_id, "uidInfo": update_id }]);
        let dialog = self
            .client
            .post("https://www.catalog.update.microsoft.com/DownloadDialog.aspx")
            .form(&[("updateIDs", ids.to_string())])
            .send()?
            .error_for_status()?
            .text()?;
        let (url, sha256) = parse_download_dialog(&dialog, &update_id)?;
        candidate.download_url = Some(url);
        candidate.expected_sha256 = sha256;
        Ok(())
    }

    pub fn new() -> Self {
        let client = crate::official_client(ProviderId::MicrosoftCatalog);
        Self { client }
    }

    pub fn parse_search_html(
        html: &str,
        _matched_hwid: &str,
        _match_rank: Option<HwidMatchRank>,
    ) -> Result<Vec<DriverCandidate>, ProviderError> {
        let document = Html::parse_document(html);
        let results_sel = Selector::parse("#ctl00_catalogBody_updateMatches")
            .map_err(|e| ProviderError::Parse(format!("invalid results selector: {e}")))?;
        let Some(results_table) = document.select(&results_sel).next() else {
            let empty_sel = Selector::parse("#ctl00_catalogBody_noResultText").map_err(|e| {
                ProviderError::Parse(format!("invalid empty results selector: {e}"))
            })?;
            if document.select(&empty_sel).next().is_some() {
                return Ok(Vec::new());
            }
            return Err(ProviderError::Parse(
                "unexpected Microsoft Update Catalog page".into(),
            ));
        };
        let row_sel = Selector::parse("tr")
            .map_err(|e| ProviderError::Parse(format!("invalid row selector: {e}")))?;
        let td_sel = Selector::parse("td")
            .map_err(|e| ProviderError::Parse(format!("invalid td selector: {e}")))?;
        let a_sel = Selector::parse("a")
            .map_err(|e| ProviderError::Parse(format!("invalid a selector: {e}")))?;

        let mut results = Vec::new();
        for row in results_table.select(&row_sel) {
            let cells: Vec<_> = row.select(&td_sel).collect();
            if cells.len() < 7 {
                continue;
            }

            let title = cells[1].text().collect::<String>().trim().to_string();
            if title.is_empty() || title.to_ascii_lowercase().contains(" - firmware - ") {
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

            let version = (version_raw.split('.').count() == 4).then(|| version_raw.parse::<DriverVersion>().ok()).flatten();
            let size_bytes = parse_human_size(&size_raw);

            let details_url = update_id.map(|uid| {
                format!(
                    "https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid={uid}"
                )
            });
            if let Some(ref url) = details_url {
                if validate_download_url(ProviderId::MicrosoftCatalog, url).is_err() {
                    continue;
                }
            }

            let release_channel = published_release_channel(&title);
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
                release_channel,
                supported_os: if products.is_empty() {
                    Vec::new()
                } else {
                    vec![products]
                },
                // Search text is not package compatibility evidence.
                matched_hwid: None,
                match_rank: None,
                model_confirmed: false,
                is_security_update: false,
                known_issues_summary: None,
                package_publisher: None,
                package_driver_provider: None,
            });
        }

        Ok(results)
    }
}

fn extract_guid_token(raw: &str) -> Option<String> {
    // Handles IDs like "<guid>_link" or "goToDetails('guid')"
    for part in raw.split(|c: char| !c.is_ascii_hexdigit() && c != '-') {
        if part.len() == 36 && part.split('-').map(str::len).eq([8, 4, 4, 4, 12]) && part.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit()) {
            return Some(part.to_string());
        }
    }
    None
}

fn field(document: &Html, selector: &str) -> Option<String> {
    document.select(&Selector::parse(selector).ok()?).next()
        .map(|element| element.text().collect::<String>().split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|value| !value.is_empty())
}

fn split_products(raw: &str) -> Vec<String> {
    let mut products: Vec<String> = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|part| !part.is_empty()) {
        let part = part.split_whitespace().collect::<Vec<_>>().join(" ");
        if part.to_ascii_lowercase().starts_with("windows") || products.is_empty() {
            products.push(part);
        } else if let Some(last) = products.last_mut() {
            last.push_str(", ");
            last.push_str(&part);
        }
    }
    products
}

fn confirm_candidate_details(html: &str, candidate: &mut DriverCandidate, device: &DeviceRecord, system: &SystemInfo) -> Result<(), ProviderError> {
    let document = Html::parse_document(html);
    let details_id = field(&document, "#ScopedViewHandler_UpdateID").ok_or_else(|| ProviderError::Parse("Catalog details omitted update ID".into()))?;
    let expected_id = candidate.release_notes_url.as_deref().and_then(|raw| url::Url::parse(raw).ok())
        .and_then(|url| url.query_pairs().find(|(key, _)| key == "updateid").map(|(_, value)| value.into_owned()));
    if !expected_id.as_deref().is_some_and(|id| id.eq_ignore_ascii_case(&details_id)) {
        return Err(ProviderError::Parse("Catalog details belong to another update".into()));
    }
    if !field(&document, "#classificationDiv").is_some_and(|value| value.eq_ignore_ascii_case("Classification: Drivers")) {
        return Err(ProviderError::Parse("Catalog package was not classified as a driver".into()));
    }
    let product_text = field(&document, "#productsDiv").ok_or_else(|| ProviderError::Parse("Catalog package omitted Windows products".into()))?;
    let products = split_products(product_text.strip_prefix("Supported products:").unwrap_or(&product_text));
    if !catalog_os_matches(&products, &system.os_name, &system.build_number) {
        return Err(ProviderError::Parse("Catalog details do not support this Windows build".into()));
    }
    let version_raw = field(&document, "#ScopedViewHandler_version").ok_or_else(|| ProviderError::Parse("Catalog details omitted driver version".into()))?;
    let version = (version_raw.split('.').count() == 4).then(|| version_raw.parse::<DriverVersion>().ok()).flatten()
        .ok_or_else(|| ProviderError::Parse("Catalog details omitted an exact four-part driver version".into()))?;
    if candidate.version.is_some_and(|listed| listed != version) {
        return Err(ProviderError::Parse("Catalog search and package versions disagree".into()));
    }
    let driver_class = field(&document, "#ScopedViewHandler_driverClass").unwrap_or_default().to_ascii_lowercase();
    if driver_class.contains("firmware") || (driver_class.contains("extension") && !device.raw_class.eq_ignore_ascii_case("Extension"))
        || (driver_class.contains("softwarecomponent") && !device.raw_class.eq_ignore_ascii_case("SoftwareComponent")) {
        return Err(ProviderError::Parse("Catalog package driver class does not match selected device".into()));
    }
    let (id, rank) = confirm_package_details(html, &device.hardware_ids, &device.compatible_ids, &system.architecture)?;
    candidate.version = Some(version);
    candidate.version_raw = version_raw;
    candidate.release_date = field(&document, "#ScopedViewHandler_versionDate").or_else(|| candidate.release_date.clone());
    candidate.supported_os = products;
    candidate.matched_hwid = Some(id);
    candidate.match_rank = Some(rank);
    candidate.package_publisher = field(&document, "#ScopedViewHandler_company");
    candidate.package_driver_provider = field(&document, "#ScopedViewHandler_driverProvider");
    Ok(())
}

fn confirm_package_details(
    html: &str,
    hardware_ids: &[String],
    compatible_ids: &[String],
    architecture: &str,
) -> Result<(String, HwidMatchRank), ProviderError> {
    let document = Html::parse_document(html);
    let architecture = match architecture {
        "x86_64" => "AMD64",
        "x86" => "X86",
        "aarch64" => "ARM64",
        _ => {
            return Err(ProviderError::Parse(
                "Unrecognized Windows architecture".into(),
            ));
        }
    };
    let arch = Selector::parse("#archDiv").expect("valid selector");
    if !document
        .select(&arch)
        .flat_map(|field| field.text())
        .any(|value| value.trim().eq_ignore_ascii_case(architecture))
    {
        return Err(ProviderError::Parse(
            "Catalog package architecture could not be confirmed".into(),
        ));
    }
    let ids = Selector::parse("#driverhwIDs > div").expect("valid selector");
    let supported_ids: Vec<_> = document
        .select(&ids)
        .map(|row| row.text().collect::<String>())
        .collect();
    let matched_id = hardware_ids
        .iter()
        .chain(compatible_ids)
        .find(|id| {
            supported_ids
                .iter()
                .any(|supported| supported.trim().eq_ignore_ascii_case(id.trim()))
        })
        .ok_or_else(|| {
            ProviderError::Parse("Catalog package does not list a matching hardware ID".into())
        })?;
    let rank = match_hwid_rank(hardware_ids, compatible_ids, matched_id).ok_or_else(|| {
        ProviderError::Parse("Catalog package could not be ranked for this device".into())
    })?;
    Ok((matched_id.clone(), rank))
}

fn parse_download_dialog(
    html: &str,
    update_id: &str,
) -> Result<(String, Option<String>), ProviderError> {
    fn assignment<'a>(line: &'a str, field: &str) -> Option<&'a str> {
        line.trim()
            .strip_prefix(field)?
            .trim_start()
            .strip_prefix('=')?
            .trim()
            .strip_suffix(';')?
            .trim_end()
            .strip_prefix('\'')?
            .strip_suffix('\'')
    }

    let mut ids = html
        .lines()
        .filter_map(|line| assignment(line, "downloadInformation[0].updateID"));
    if !ids
        .next()
        .is_some_and(|id| id.eq_ignore_ascii_case(update_id))
        || ids.next().is_some()
    {
        return Err(ProviderError::Parse(
            "Catalog download update ID did not match".into(),
        ));
    }
    if html.lines().any(|line| {
        line.trim_start()
            .starts_with("downloadInformation[0].files[1]")
    }) {
        return Err(ProviderError::Parse(
            "Catalog lists multiple files; a single driver package could not be selected".into(),
        ));
    }
    let raw_url = html
        .lines()
        .find_map(|line| assignment(line, "downloadInformation[0].files[0].url"))
        .ok_or_else(|| ProviderError::Parse("Catalog did not supply a download URL".into()))?;
    let url = validate_download_url(ProviderId::MicrosoftCatalog, raw_url)?;
    if !url.path().to_ascii_lowercase().ends_with(".cab") {
        return Err(ProviderError::Parse(
            "Catalog driver download is not a CAB package".into(),
        ));
    }
    let sha256 = html
        .lines()
        .find_map(|line| assignment(line, "downloadInformation[0].files[0].sha256"))
        .filter(|value| !value.is_empty())
        .map(|value| {
            let bytes = STANDARD
                .decode(value)
                .ok()
                .filter(|bytes| bytes.len() == 32)
                .ok_or_else(|| {
                    ProviderError::Parse("Catalog supplied an invalid SHA-256 digest".into())
                })?;
            Ok::<_, ProviderError>(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
        })
        .transpose()?;
    Ok((url.into(), sha256))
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

fn catalog_os_matches(products: &[String], os: &str, build: &str) -> bool {
    let windows11 = os.contains("11");
    let windows10 = os.contains("10");
    let Ok(build) = build.split('.').next().unwrap_or_default().parse::<u32>() else { return false; };
    products.iter().flat_map(|product| split_products(product)).any(|product| {
        let product = product.to_ascii_lowercase();
        if !product.starts_with("windows") || product.contains("server") { return false; }
        let is_s_mode = product.starts_with("windows 11 client s") || product.starts_with("windows 10 s");
        if is_s_mode && !os.to_ascii_lowercase().contains("s mode") { return false; }
        let family_matches = (windows11 && (product.contains("windows 11") || product.contains("windows 10 and later")))
            || (windows10 && product.contains("windows 10"));
        if !family_matches { return false; }
        let versions = [("26h2", 26300), ("25h2", 26200), ("24h2", 26100), ("23h2", 22631),
            ("22h2", if windows11 {22621} else {19045}), ("21h2", if windows11 {22000} else {19044}),
            ("21h1", 19043), ("20h2", 19042), ("2004", 19041), ("1909", 18363), ("1903", 18362),
            ("1809", 17763), ("1803", 17134), ("1709", 16299), ("1703", 15063), ("1607", 14393), ("1511", 10586), ("1507", 10240)];
        if let Some((_, version_text)) = product.split_once("version ") {
            let version = version_text.split_whitespace().next().unwrap_or_default().trim_end_matches(',');
            let Some((_, minimum)) = versions.iter().find(|(label, _)| *label == version) else { return false; };
            return if product.contains("and later") { build >= *minimum } else { build == *minimum };
        }
        if product.contains("vibranium") { return build >= 19041; }
        // Unversioned Windows 10 and 11 product categories still declare their family.
        true
    })
}

/// Use vendor/device-specific PnP IDs. Generic class IDs and software nodes
/// create unrelated Catalog results, particularly for chipsets and USB devices.
pub(crate) fn catalog_hardware_ids(device: &DeviceRecord) -> Vec<&str> {
    let mut ids = Vec::new();
    for raw in &device.hardware_ids {
        let id = raw.trim();
        let parsed = ParsedHardwareId::parse(id);
        let concrete = match parsed.bus.as_str() {
            "PCI" | "USB" | "HDAUDIO" | "INTELAUDIO" | "HID" | "SD" => {
                parsed.vendor_id.is_some() && parsed.device_id.is_some()
            }
            "ACPI" => {
                let suffix = id.split_once('\\').map(|(_, suffix)| suffix).unwrap_or_default();
                !suffix.to_ascii_uppercase().starts_with("PNP") && suffix.len() >= 7
            }
            _ => false,
        };
        if concrete && !ids.iter().any(|existing: &&str| existing.eq_ignore_ascii_case(id)) {
            ids.push(id);
        }
    }
    ids
}

impl DriverProvider for MicrosoftCatalogProvider {
    fn id(&self) -> ProviderId {
        ProviderId::MicrosoftCatalog
    }

    fn supports_device(&self, device: &DeviceRecord) -> bool {
        if catalog_hardware_ids(device).is_empty() {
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
                    | DeviceClass::Chipset
                    | DeviceClass::Usb
                    | DeviceClass::Peripheral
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
        // A vendor may list the less-specific matching ID rather than the first
        // device ID (which often includes revision and subsystem). Try up to three.
        let mut unconfirmed = Vec::new();
        for hwid in catalog_hardware_ids(device).into_iter().take(3) {
            let encoded = url::form_urlencoded::byte_serialize(hwid.as_bytes()).collect::<String>();
            let url = format!("https://www.catalog.update.microsoft.com/Search.aspx?q={encoded}");
            let html = self.client.get(url).send()?.error_for_status()?.text()?;
            let rank = match_hwid_rank(&device.hardware_ids, &device.compatible_ids, hwid);
            let mut results = Self::parse_search_html(&html, hwid, rank)?;
            results.sort_by_key(|candidate| std::cmp::Reverse(candidate.version));
            let mut confirmed = Vec::new();
            for mut candidate in results.into_iter().take(10) {
                let lower_title = candidate.title.to_ascii_lowercase();
                let different_component = (lower_title.contains(" - extension - ") && !device.raw_class.eq_ignore_ascii_case("Extension"))
                    || (lower_title.contains(" - softwarecomponent - ") && !device.raw_class.eq_ignore_ascii_case("SoftwareComponent"));
                if !different_component && catalog_os_matches(&candidate.supported_os, ctx.system_info.os_name.as_str(), &ctx.system_info.build_number)
                    && self.confirm_match(&mut candidate, device, ctx.system_info).is_ok()
                {
                    confirmed.push(candidate);
                } else {
                    unconfirmed.push(candidate);
                }
            }
            if !confirmed.is_empty() {
                confirmed.extend(unconfirmed);
                return Ok(confirmed);
            }
        }
        Ok(unconfirmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_products_must_support_the_installed_windows_build() {
        let products = ["Windows 11, version 24H2 and later, Servicing Drivers".into()];
        assert!(catalog_os_matches(&products, "Windows 11", "26300"));
        assert!(!catalog_os_matches(&products, "Windows 11", "22631"));
        assert!(!catalog_os_matches(&products, "Windows 10", "19045"));
        assert!(!catalog_os_matches(&["Windows Server 2025".into()], "Windows 11", "26300"));
        assert!(!catalog_os_matches(&[], "Windows 11", "26300"));
        let mixed = ["Windows 11 Client S, version 24H2 and later, Upgrade & Servicing Drivers, Windows 11 Client, version 24H2 and later, Servicing Drivers, Windows - Server, version 24H2 and later".into()];
        assert!(catalog_os_matches(&mixed, "Windows 11", "26300"));
        assert!(!catalog_os_matches(&mixed, "Windows 11", "22631"));
        let s_only = ["Windows 11 Client S, version 24H2 and later, Servicing Drivers".into()];
        assert!(!catalog_os_matches(&s_only, "Windows 11 Pro", "26300"));
        let vibranium = ["Windows 10, Vibranium and later, Servicing Drivers".into()];
        assert!(!catalog_os_matches(&vibranium, "Windows 10", "18363"));
        assert!(catalog_os_matches(&vibranium, "Windows 10", "19045"));
        assert!(!catalog_os_matches(&vibranium, "Windows 11", "26300"));
    }

    #[test]
    fn confirms_catalog_hardware_and_architecture_before_download() {
        let details = r#"<div id="archDiv"><span>Architecture:</span> AMD64 </div>
            <div id="driverhwIDs"><div>usb\vid_0e8d&amp;pid_0616&amp;mi_00</div></div>"#;
        let ids = [
            r"USB\VID_0E8D&PID_0616&REV_0100&MI_00".into(),
            r"USB\VID_0E8D&PID_0616&MI_00".into(),
        ];
        let (id, rank) = confirm_package_details(details, &ids, &[], "x86_64").unwrap();
        assert_eq!(id, ids[1]);
        assert_eq!(rank, HwidMatchRank::ExactHardwareId { hwid_index: 1 });
        assert!(confirm_package_details(details, &ids, &[], "aarch64").is_err());
        assert!(confirm_package_details(details, &ids[..1], &[], "x86_64").is_err());
    }

    #[test]
    fn catalog_download_links_preserve_published_sha256() {
        let id = "1664711f-ee64-4442-9e22-3c14d575b755";
        let dialog = format!(
            "downloadInformation[0].updateID ='{id}';\n\
            downloadInformation[0].files[0].url = 'https://catalog.s.download.windowsupdate.com/example.cab';\n\
            downloadInformation[0].files[0].sha256 = '04QLOSX6rU+itj7vJSMUUsETxlHc1Lxs9NoBmgjkU2Q=';"
        );
        let (url, digest) = parse_download_dialog(&dialog, id).unwrap();
        assert!(url.ends_with("example.cab"));
        assert_eq!(
            digest.as_deref(),
            Some("d3840b3925faad4fa2b63eef25231452c113c651dcd4bc6cf4da019a08e45364")
        );
        assert!(
            parse_download_dialog(
                &dialog.replace("catalog.s.download.windowsupdate.com", "example.com"),
                id
            )
            .is_err()
        );
        assert!(parse_download_dialog(&dialog, "different-id").is_err());
        assert!(
            parse_download_dialog(
                &(dialog + "\ndownloadInformation[0].files[1].url = 'another.cab';"),
                id
            )
            .is_err()
        );
    }

    #[test]
    fn distinguishes_no_matches_from_an_unexpected_catalog_page() {
        let no_matches =
            r#"<span id="ctl00_catalogBody_noResultText">We did not find any results</span>"#;
        assert!(
            MicrosoftCatalogProvider::parse_search_html(no_matches, "test", None)
                .unwrap()
                .is_empty()
        );
        assert!(
            MicrosoftCatalogProvider::parse_search_html(
                "<html>Temporary error</html>",
                "test",
                None
            )
            .is_err()
        );
    }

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
        assert!(items[0].matched_hwid.is_none());
        assert!(items[0].match_rank.is_none());
        assert_eq!(
            items[0].version,
            Some(DriverVersion::new(1125, 31, 603, 2026))
        );
        assert_eq!(items[0].size_bytes, Some((4.5 * 1024.0 * 1024.0) as u64));
        assert!(
            items[0]
                .release_notes_url
                .as_deref()
                .unwrap()
                .contains("12345678-1234-1234-1234-1234567890ab")
        );
    }
}
