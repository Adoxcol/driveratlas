use crate::models::EvidenceReport;
use std::collections::HashMap;

/// Normalizes summary text into a deterministic dedup fingerprint so cross-posted
/// or identically worded reports collapse into a single cluster.
pub fn normalize_fingerprint(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .take(12)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Deduplicates repeated reports with the same source kind, scope, and status.
/// Corroboration remains available for display without establishing independence.
pub fn deduplicate_reports(reports: &[EvidenceReport]) -> Vec<EvidenceReport> {
    let mut clusters = HashMap::<_, EvidenceReport>::new();

    for r in reports {
        let key = (
            r.scoring_machine(),
            r.driver_version.trim().to_ascii_lowercase(),
            r.category,
            normalize_fingerprint(&r.summary),
            r.source_kind,
            r.resolved,
            (
                r.hardware_vendor_id.as_deref(),
                r.hardware_device_id.as_deref(),
                r.subsys_id.as_deref(),
                r.hardware_revision.as_deref(),
                r.hardware_model.as_deref(),
                r.os_family,
                r.os_build.as_deref(),
                r.multi_monitor,
                r.configuration.as_deref(),
            ),
        );

        match clusters.get_mut(&key) {
            Some(existing) => {
                existing.corroboration_count = existing
                    .corroboration_count
                    .saturating_add(r.corroboration_count.max(1));
                if (r.severity, std::cmp::Reverse(&r.id))
                    > (existing.severity, std::cmp::Reverse(&existing.id))
                {
                    existing.id.clone_from(&r.id);
                    existing.source_url = r.source_url.clone();
                    existing.published_on.clone_from(&r.published_on);
                    existing.workaround.clone_from(&r.workaround);
                }
                if r.severity > existing.severity {
                    existing.severity = r.severity;
                }
                existing.reproduced |= r.reproduced;
                existing.cisa_kev |= r.cisa_kev;
                if let Some(cvss) = r.cvss_score {
                    existing.cvss_score = Some(existing.cvss_score.map_or(cvss, |c| c.max(cvss)));
                }
                existing.report_age_days = existing.report_age_days.min(r.report_age_days);
            }
            None => {
                let mut cloned = r.clone();
                cloned.corroboration_count = cloned.corroboration_count.max(1);
                clusters.insert(key, cloned);
            }
        }
    }

    let mut out: Vec<EvidenceReport> = clusters.into_values().collect();
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.corroboration_count.cmp(&a.corroboration_count))
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}
