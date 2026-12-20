use crate::intel::IntelProvider;
use crate::ms_catalog::{MicrosoftCatalogProvider, catalog_hardware_ids};
use crate::nvidia::NvidiaProvider;
use crate::wua::WuaProvider;
use crate::{DiscoveryContext, DriverProvider};
use driveratlas_core::{
    DeviceClass, DeviceRecord, ProviderId, RecommendationChannel, RecommendationState, ScanReport,
    VersionComparison, evaluate_device_candidates,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryReport {
    pub comparisons: Vec<VersionComparison>,
    pub warnings: Vec<String>,
}

pub struct ProviderRegistry {
    online: bool,
    max_catalog_queries: usize,
}

impl ProviderRegistry {
    pub fn new(online: bool) -> Self {
        Self {
            online,
            max_catalog_queries: 24,
        }
    }

    /// Discovers compatible driver candidates across WUA and official vendor providers
    /// for devices in `report`, returning evaluated `VersionComparison` results.
    pub fn check_scan(
        &self,
        report: &ScanReport,
        channel: RecommendationChannel,
        device_filter: Option<&str>,
    ) -> DiscoveryReport {
        let mut warnings = Vec::new();
        let ctx = DiscoveryContext {
            system_info: &report.system_info,
            online: self.online,
        };

        // Always query WUA's local cache (online=false) to avoid 30-90s full Windows Update
        // service stalls; online vendor/catalog queries run directly with bounded 10s timeouts.
        let wua_entries = WuaProvider::fetch_pending_drivers(false);
        let wua_available = wua_entries.is_ok();
        let wua_provider = match wua_entries {
            Ok(entries) => WuaProvider::with_cached_entries(entries),
            Err(e) => {
                warnings.push(format!("Windows Update Agent query skipped: {e}"));
                WuaProvider::with_cached_entries(Vec::new())
            }
        };

        let nvidia = NvidiaProvider::new();
        let intel = IntelProvider::new();
        let catalog = MicrosoftCatalogProvider::new();

        let filter_lower = device_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let mut catalog_queries_used = 0usize;
        let mut catalog_queries_skipped = 0usize;
        let mut comparisons = Vec::new();

        let mut devices: Vec<_> = report.devices.iter().collect();
        devices.sort_by_key(|dev| (!dev.has_problem, dev.class.triage_rank()));
        for dev in devices {
            if let Some(ref f) = filter_lower {
                let matches_filter = dev.display_name().to_ascii_lowercase().contains(f)
                    || dev.class.label().to_ascii_lowercase().contains(f)
                    || dev
                        .hardware_ids
                        .iter()
                        .any(|h| h.to_ascii_lowercase().contains(f));
                if !matches_filter {
                    continue;
                }
            }

            // Skip noisy generic/virtual items unless they have a problem or match an explicit filter.
            if filter_lower.is_none() && !is_discovery_target(dev) {
                continue;
            }

            // Code 22 is a disabled device. Looking up updates cannot resolve it.
            if dev.problem_code == Some(22) {
                comparisons.push(evaluate_device_candidates(dev, Vec::new(), channel));
                continue;
            }

            let catalog_applicable = self.online
                && catalog.supports_device(dev)
                && !dev.instance_id.to_ascii_uppercase().starts_with("SWD\\");
            let catalog_within_limit = catalog_queries_used < self.max_catalog_queries;
            let check_catalog = catalog_applicable && catalog_within_limit;
            let skip_catalog = catalog_applicable && !catalog_within_limit;
            if check_catalog {
                catalog_queries_used += 1;
            }
            if skip_catalog {
                catalog_queries_skipped += 1;
            }
            let providers: [Option<&dyn DriverProvider>; 4] = [
                wua_available.then_some(&wua_provider),
                self.online.then_some(&nvidia),
                self.online.then_some(&intel),
                check_catalog.then_some(&catalog),
            ];
            let incomplete = skip_catalog || (!wua_available && wua_provider.supports_device(dev));
            let mut comparison = check_device(
                dev,
                &ctx,
                channel,
                providers.into_iter().flatten(),
                incomplete,
                &mut warnings,
            );
            if report.system_info.is_oem_system && comparison.state == RecommendationState::Recommended
                && comparison.update_candidate().is_some_and(|candidate| candidate.package_type == driveratlas_core::DriverPackageType::GenericDch
                    && !matches!(candidate.match_rank, Some(driveratlas_core::HwidMatchRank::ExactHardwareIdWithSubsys { .. })))
            {
                comparison.state = RecommendationState::UseCaution;
                comparison.reason = "OEM system: confirm this generic package with the PC manufacturer before installing.".into();
            }
            if comparison.state == RecommendationState::Recommended && comparison.update_candidate().is_some_and(publisher_needs_confirmation) {
                comparison.state = RecommendationState::UseCaution;
                comparison.reason.push_str(" Catalog publisher and driver provider differ; verify OEM applicability for this nonspecific hardware match.");
            }
            if let Some(mut package) = comparison
                .update_candidate()
                .filter(|candidate| candidate.provider == ProviderId::MicrosoftCatalog)
                .cloned()
            {
                match catalog.resolve_download(&mut package) {
                    Ok(()) => {
                        for candidate in comparison
                            .all_candidates
                            .iter_mut()
                            .chain(comparison.latest_candidate.iter_mut())
                        {
                            if candidate.provider == package.provider
                                && candidate.release_notes_url == package.release_notes_url
                            {
                                candidate.clone_from(&package);
                            }
                        }
                        comparison.recommended_candidate = Some(package);
                    }
                    Err(error) => {
                        comparison.recommended_candidate = Some(package);
                        comparison
                            .reason
                            .push_str(" The Catalog package could not be resolved for download.");
                        warnings.push(format!(
                            "Catalog download lookup for {} failed: {error}",
                            dev.display_name()
                        ));
                    }
                }
            }
            comparisons.push(comparison);
        }

        if catalog_queries_skipped > 0 {
            warnings.push(format!(
                "Microsoft Update Catalog query limit reached. Skipped {catalog_queries_skipped} devices."
            ));
        }

        DiscoveryReport {
            comparisons,
            warnings,
        }
    }
}

fn check_device<'a>(
    device: &DeviceRecord,
    ctx: &DiscoveryContext<'_>,
    channel: RecommendationChannel,
    providers: impl Iterator<Item = &'a dyn DriverProvider>,
    mut incomplete: bool,
    warnings: &mut Vec<String>,
) -> VersionComparison {
    let mut candidates = Vec::new();
    let mut checked = false;
    for provider in providers.filter(|p| p.supports_device(device)) {
        checked = true;
        match provider.discover(device, ctx) {
            Ok(found) => candidates.extend(found),
            Err(err) => {
                incomplete = true;
                warnings.push(format!(
                    "{} error for {}: {err}",
                    provider.id(),
                    device.display_name()
                ));
            }
        }
    }

    let mut comparison = evaluate_device_candidates(device, candidates, channel);
    if comparison.state == RecommendationState::UpToDate {
        if incomplete {
            comparison.state = RecommendationState::CheckIncomplete;
            comparison.reason = "Some update sources could not be checked for this device.".into();
        } else if !checked {
            comparison.state = RecommendationState::CheckIncomplete;
            comparison.reason = "No enabled update source could check this device.".into();
        }
    }
    comparison
}

fn publisher_needs_confirmation(candidate: &driveratlas_core::DriverCandidate) -> bool {
    fn identity(value: &str) -> String {
        value.to_ascii_lowercase().split(|ch: char| !ch.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty() && !matches!(*word, "inc" | "corp" | "corporation" | "co" | "ltd" | "limited"))
            .collect::<Vec<_>>().join("")
    }
    candidate.provider == ProviderId::MicrosoftCatalog
        && !matches!(candidate.match_rank, Some(driveratlas_core::HwidMatchRank::ExactHardwareIdWithSubsys { .. }))
        && candidate.package_publisher.as_deref().zip(candidate.package_driver_provider.as_deref())
            .is_some_and(|(publisher, provider)| identity(publisher) != identity(provider))
}

fn is_discovery_target(dev: &DeviceRecord) -> bool {
    if !dev.is_present {
        return false;
    }
    if dev.has_problem || (dev.driver_version.is_none() && dev.inf_path.is_none()) {
        return true;
    }
    let concrete_hardware = !catalog_hardware_ids(dev).is_empty();
    if !concrete_hardware {
        return false;
    }
    // Windows Update and Catalog carry vendor and OEM-specific packages across
    // these classes, including AMD chipset, Realtek, Qualcomm and MediaTek devices.
    matches!(dev.class, DeviceClass::Gpu | DeviceClass::Network | DeviceClass::Bluetooth |
        DeviceClass::Audio | DeviceClass::Storage | DeviceClass::Chipset | DeviceClass::Usb | DeviceClass::Peripheral)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProviderError;
    use driveratlas_core::DriverCandidate;

    struct FailedProvider;

    impl DriverProvider for FailedProvider {
        fn id(&self) -> driveratlas_core::ProviderId {
            driveratlas_core::ProviderId::Intel
        }

        fn supports_device(&self, _: &DeviceRecord) -> bool {
            true
        }

        fn discover(
            &self,
            _: &DeviceRecord,
            _: &DiscoveryContext<'_>,
        ) -> Result<Vec<DriverCandidate>, ProviderError> {
            Err(ProviderError::Parse("unexpected response".into()))
        }
    }

    #[test]
    fn expands_discovery_to_physical_chipset_storage_usb_and_peripherals() {
        for (class, id) in [
            ("Chipset", r"PCI\VEN_1022&DEV_790B"),
            ("Storage", r"PCI\VEN_8086&DEV_1234"),
            ("Network", r"PCI\VEN_10EC&DEV_8125"),
            ("Network", r"PCI\VEN_17CB&DEV_1103"),
            ("Bluetooth", r"USB\VID_0E8D&PID_0616"),
            ("Peripheral", r"ACPI\AMDI0030"),
            ("Usb", r"USB\VID_046D&PID_C52B"),
        ] {
            let device: DeviceRecord = serde_json::from_value(serde_json::json!({
                "instance_id": id, "friendly_name": "Fixture", "description": "", "class": class,
                "raw_class": "", "manufacturer": "", "hardware_ids": [id], "compatible_ids": [],
                "inf_path": "oem1.inf", "extended_infs": [], "driver_provider": "Microsoft",
                "package_type": "Inbox", "signature_status": "Unknown", "is_present": true, "has_problem": false
            })).unwrap();
            assert!(is_discovery_target(&device), "{class}: {id}");
            assert!(MicrosoftCatalogProvider::new().supports_device(&device));
        }
    }

    #[test]
    fn failed_provider_does_not_turn_empty_results_into_up_to_date() {
        let device = serde_json::from_value(serde_json::json!({
            "instance_id": "test-device", "friendly_name": "Test network adapter",
            "description": "", "class": "Network", "raw_class": "Net", "manufacturer": "",
            "hardware_ids": ["PCI\\VEN_8086&DEV_1234"], "compatible_ids": [],
            "inf_path": "oem10.inf", "extended_infs": [], "package_type": "GenericDch",
            "signature_status": "Unknown", "is_present": true, "has_problem": false
        }))
        .unwrap();
        let system_info = serde_json::from_value(serde_json::json!({
            "os_name": "Windows 11", "display_version": "", "build_number": "26300", "ubr": 0,
            "architecture": "x86_64", "system_manufacturer": "", "system_product": "",
            "baseboard_manufacturer": "", "baseboard_product": "", "is_oem_system": false
        }))
        .unwrap();
        let ctx = DiscoveryContext {
            system_info: &system_info,
            online: true,
        };
        let wua = WuaProvider::with_cached_entries(Vec::new());
        let successful: &dyn DriverProvider = &wua;
        let failed: &dyn DriverProvider = &FailedProvider;

        for (providers, skipped_source, expected) in [
            (vec![successful], false, RecommendationState::UpToDate),
            (vec![successful], true, RecommendationState::CheckIncomplete),
            (
                vec![successful, failed],
                false,
                RecommendationState::CheckIncomplete,
            ),
        ] {
            let provider_failed = providers.len() > 1;
            let mut warnings = Vec::new();
            let comparison = check_device(
                &device,
                &ctx,
                RecommendationChannel::Stable,
                providers.into_iter(),
                skipped_source,
                &mut warnings,
            );
            assert_eq!(comparison.state, expected);
            if provider_failed {
                let json = serde_json::to_value(DiscoveryReport {
                    comparisons: vec![comparison],
                    warnings,
                })
                .unwrap();
                assert_eq!(json["comparisons"][0]["state"], "CheckIncomplete");
                assert!(
                    json["warnings"][0]
                        .as_str()
                        .unwrap()
                        .contains("unexpected response")
                );
            }
        }
    }
}
