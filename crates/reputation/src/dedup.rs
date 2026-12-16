use crate::models::{EvidenceReport, IssueCategory};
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

/// Deduplicates repeated, cross-posted, and identically copied reports into
/// independent evidence clusters while preserving total corroboration counts
/// and retaining the highest-credibility source.
pub fn deduplicate_reports(reports: &[EvidenceReport]) -> Vec<EvidenceReport> {
    let mut clusters: HashMap<(String, IssueCategory, String), EvidenceReport> = HashMap::new();

    for r in reports {
        let key = (
            r.driver_version.trim().to_ascii_lowercase(),
            r.category,
            normalize_fingerprint(&r.summary),
        );

        match clusters.get_mut(&key) {
            Some(existing) => {
                existing.corroboration_count = existing
                    .corroboration_count
                    .saturating_add(r.corroboration_count.max(1));
                if r.source_kind > existing.source_kind {
                    existing.source_kind = r.source_kind;
                    existing.source_url = r.source_url.clone();
                }
                if r.severity > existing.severity {
                    existing.severity = r.severity;
                }
                existing.reproduced |= r.reproduced;
                existing.resolved |= r.resolved;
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
