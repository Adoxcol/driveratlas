use crate::intel::IntelProvider;
use crate::ms_catalog::MicrosoftCatalogProvider;
use crate::nvidia::NvidiaProvider;
use crate::wua::WuaProvider;
use crate::{DiscoveryContext, DriverProvider};
use driveratlas_core::{
    DeviceClass, DeviceRecord, DriverCandidate, RecommendationChannel, ScanReport,
    VersionComparison, evaluate_device_candidates,
};

#[derive(Debug, Clone)]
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
            max_catalog_queries: 12,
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
        let wua_provider = match WuaProvider::fetch_pending_drivers(false) {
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
        let mut comparisons = Vec::new();

        for dev in &report.devices {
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

            let mut candidates: Vec<DriverCandidate> = Vec::new();

            if wua_provider.supports_device(dev) {
                match wua_provider.discover(dev, &ctx) {
                    Ok(mut c) => candidates.append(&mut c),
                    Err(e) => warnings.push(format!("WUA error for {}: {e}", dev.display_name())),
                }
            }

            if nvidia.supports_device(dev) {
                match nvidia.discover(dev, &ctx) {
                    Ok(mut c) => candidates.append(&mut c),
                    Err(e) => warnings.push(format!("NVIDIA error for {}: {e}", dev.display_name())),
                }
            }

            if intel.supports_device(dev) {
                match intel.discover(dev, &ctx) {
                    Ok(mut c) => candidates.append(&mut c),
                    Err(e) => warnings.push(format!("Intel error for {}: {e}", dev.display_name())),
                }
            }

            if self.online
                && catalog.supports_device(dev)
                && catalog_queries_used < self.max_catalog_queries
                && !dev.instance_id.to_ascii_uppercase().starts_with("SWD\\")
            {
                catalog_queries_used += 1;
                match catalog.discover(dev, &ctx) {
                    Ok(mut c) => candidates.append(&mut c),
                    Err(e) => {
                        warnings.push(format!("MS Catalog error for {}: {e}", dev.display_name()))
                    }
                }
            }

            comparisons.push(evaluate_device_candidates(dev, candidates, channel));
        }

        DiscoveryReport {
            comparisons,
            warnings,
        }
    }
}

fn is_discovery_target(dev: &DeviceRecord) -> bool {
    if dev.has_problem || (dev.driver_version.is_none() && dev.inf_path.is_none()) {
        return true;
    }
    matches!(
        dev.class,
        DeviceClass::Gpu | DeviceClass::Network | DeviceClass::Bluetooth | DeviceClass::Audio
    ) && !dev
        .driver_provider
        .as_deref()
        .unwrap_or("")
        .eq_ignore_ascii_case("Microsoft")
}
