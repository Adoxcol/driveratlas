use crate::models::{EvidenceReport, IssueCategory, IssueSeverity, SourceKind};
use driveratlas_core::ProviderId;

/// Strips HTML tags and control characters, collapses whitespace, and enforces a strict
/// maximum character length so untrusted external text cannot inject markup or bloat storage.
pub fn sanitize_untrusted_text(raw: &str, max_len: usize) -> String {
    let mut no_tags = String::with_capacity(raw.len().min(max_len * 2));
    let mut in_tag = false;
    for ch in raw.chars() {
        if ch == '<' {
            in_tag = true;
            no_tags.push(' ');
            continue;
        }
        if ch == '>' {
            in_tag = false;
            no_tags.push(' ');
            continue;
        }
        if in_tag {
            continue;
        }
        if ch.is_control() && ch != '\n' && ch != '\t' {
            continue;
        }
        no_tags.push(ch);
    }

    let collapsed = no_tags.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_len {
        collapsed
    } else {
        let mut out: String = collapsed.chars().take(max_len.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Extracts structured `EvidenceReport` items from untrusted release notes, security
/// advisories, or community posts while preserving mandatory `https://` source links.
pub fn extract_signals_from_text(
    raw_text: &str,
    provider: ProviderId,
    driver_version: &str,
    source_kind: SourceKind,
    source_url: &str,
) -> Vec<EvidenceReport> {
    let url_clean = source_url.trim();
    if !url_clean.starts_with("https://") {
        return Vec::new();
    }

    let mut in_fixed_section = false;
    let mut reports = Vec::new();

    for raw_line in raw_text.lines() {
        let clean = sanitize_untrusted_text(raw_line, 280);
        if clean.len() < 10 {
            continue;
        }
        let lower = clean.to_ascii_lowercase();

        if lower.contains("fixed issues")
            || lower.contains("resolved issues")
            || lower.contains("bug fixes")
        {
            in_fixed_section = true;
            continue;
        }
        if lower.contains("open issues")
            || lower.contains("known issues")
            || lower.contains("unresolved")
        {
            in_fixed_section = false;
            continue;
        }

        let Some((category, default_sev)) = classify_line(&lower) else {
            continue;
        };

        let resolved = in_fixed_section
            || lower.starts_with("fixed")
            || lower.contains("[fixed]")
            || lower.contains("resolved:");

        let multi_monitor = if lower.contains("multi-monitor")
            || lower.contains("multiple monitor")
            || lower.contains("dual monitor")
            || lower.contains("two monitors")
        {
            Some(true)
        } else {
            None
        };

        let has_cve = contains_cve_id(&lower);
        let cvss_score = if has_cve {
            extract_cvss(&lower).or(Some(7.5))
        } else {
            None
        };

        let severity = if has_cve || category == IssueCategory::Bsod {
            IssueSeverity::Critical
        } else {
            default_sev
        };

        let mut report = EvidenceReport {
            id: String::new(),
            machine_id: None,
            driver_version: driver_version.trim().to_string(),
            provider,
            hardware_vendor_id: None,
            hardware_device_id: None,
            subsys_id: None,
            hardware_revision: None,
            hardware_model: None,
            os_build: None,
            os_family: None,
            configuration: None,
            multi_monitor,
            source_kind,
            source_url: url_clean.to_string(),
            published_on: None,
            report_age_days: 1,
            category,
            severity,
            is_positive_outcome: false,
            reproduced: matches!(
                source_kind,
                SourceKind::OfficialErrata | SourceKind::SecurityAdvisory | SourceKind::ReproducedBug
            ),
            resolved,
            corroboration_count: 1,
            summary: clean,
            workaround: None,
            cvss_score,
            cisa_kev: lower.contains("cisa kev") || lower.contains("actively exploited"),
        };
        report.id = report.content_id("ext");
        reports.push(report);
    }

    reports
}

fn classify_line(lower: &str) -> Option<(IssueCategory, IssueSeverity)> {
    if contains_cve_id(lower) || lower.contains("privilege escalation") || lower.contains("vulnerability") {
        return Some((IssueCategory::SecurityVulnerability, IssueSeverity::Critical));
    }
    if lower.contains("bsod") || lower.contains("bugcheck") || lower.contains("blue screen") {
        return Some((IssueCategory::Bsod, IssueSeverity::Critical));
    }
    if lower.contains("black screen") || lower.contains("no signal") {
        return Some((IssueCategory::BlackScreen, IssueSeverity::High));
    }
    if lower.contains("flicker") || lower.contains("screen flashing") {
        return Some((IssueCategory::DisplayFlicker, IssueSeverity::High));
    }
    if lower.contains("multi-monitor") || lower.contains("dual monitor") {
        return Some((IssueCategory::MultiMonitor, IssueSeverity::Medium));
    }
    if lower.contains("crash") || lower.contains("tdr") || lower.contains("dxgi_error_device") {
        return Some((IssueCategory::GamingCrash, IssueSeverity::High));
    }
    if lower.contains("stutter") || lower.contains("micro-stutter") || lower.contains("frametime") {
        return Some((IssueCategory::Stuttering, IssueSeverity::Medium));
    }
    if lower.contains("fps drop") || lower.contains("fps regression") || lower.contains("lower fps") {
        return Some((IssueCategory::FpsRegression, IssueSeverity::Medium));
    }
    if lower.contains("sleep") || lower.contains("wake") || lower.contains("s3") || lower.contains("modern standby") {
        return Some((IssueCategory::SleepWake, IssueSeverity::Medium));
    }
    if lower.contains("wi-fi") && (lower.contains("drop") || lower.contains("disconnect")) {
        return Some((IssueCategory::WifiDisconnect, IssueSeverity::High));
    }
    if lower.contains("audio") && (lower.contains("crackl") || lower.contains("no sound") || lower.contains("drop")) {
        return Some((IssueCategory::AudioIssue, IssueSeverity::Medium));
    }
    if lower.contains("install fail") || lower.contains("failed to install") {
        return Some((IssueCategory::InstallFailure, IssueSeverity::High));
    }
    if lower.contains("high cpu") || lower.contains("excessive power") || lower.contains("battery drain") {
        return Some((IssueCategory::HighCpuUsage, IssueSeverity::Medium));
    }
    None
}

fn contains_cve_id(lower: &str) -> bool {
    // Matches "cve-2024-..." or "cve-2025-..."
    if let Some(pos) = lower.find("cve-") {
        let rest = &lower[pos + 4..];
        let year: String = rest.chars().take(4).collect();
        return year.len() == 4 && year.chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn extract_cvss(lower: &str) -> Option<f32> {
    let idx = lower.find("cvss")?;
    let tail = &lower[idx + 4..];
    for token in tail.split_whitespace().take(4) {
        let cleaned = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        if let Ok(val) = cleaned.parse::<f32>() {
            if (0.0..=10.0).contains(&val) {
                return Some(val);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_ids_are_unique_across_versions_and_stable_on_reingest() {
        let notes = "Known issues:\nDisplay flickering on multi-monitor setups.\nGame crash when launching titles.";
        let url = "https://www.nvidia.com/release-notes";
        let a = extract_signals_from_text(notes, ProviderId::Nvidia, "566.36", SourceKind::OfficialErrata, url);
        let b = extract_signals_from_text(notes, ProviderId::Nvidia, "572.16", SourceKind::OfficialErrata, url);
        assert_eq!(a.len(), 2);
        assert_ne!(a[0].id, a[1].id, "lines in one ingest must not share an ID");
        assert!(a.iter().all(|r| b.iter().all(|o| o.id != r.id)), "versions must not collide");

        let again = extract_signals_from_text(notes, ProviderId::Nvidia, "566.36", SourceKind::OfficialErrata, url);
        let ids = |v: &[EvidenceReport]| v.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&a), ids(&again), "re-ingesting the same text must be idempotent");
    }

    #[test]
    fn sanitizes_html_and_control_chars() {
        let dirty = "<script>alert(1)</script>Hello\x00   <b>World</b>\nLine2";
        let clean = sanitize_untrusted_text(dirty, 100);
        assert_eq!(clean, "alert(1) Hello World Line2");
    }

    #[test]
    fn extracts_fixed_vs_open_release_notes_and_cves() {
        let notes = r#"
        Fixed Issues:
        - Fixed game crash in DirectX 12 titles on Windows 11.
        Open Issues:
        - Display flickering observed on multi-monitor G-Sync configurations.
        - Security update addresses CVE-2025-4321 (CVSS 8.4) privilege escalation.
        "#;

        let extracted = extract_signals_from_text(
            notes,
            ProviderId::Nvidia,
            "566.36",
            SourceKind::OfficialErrata,
            "https://us.download.nvidia.com/Windows/566.36/release-notes.pdf",
        );

        assert_eq!(extracted.len(), 3);
        assert!(extracted[0].resolved);
        assert_eq!(extracted[0].category, IssueCategory::GamingCrash);

        assert!(!extracted[1].resolved);
        assert_eq!(extracted[1].category, IssueCategory::DisplayFlicker);
        assert_eq!(extracted[1].multi_monitor, Some(true));

        assert!(!extracted[2].resolved);
        assert_eq!(extracted[2].category, IssueCategory::SecurityVulnerability);
        assert_eq!(extracted[2].cvss_score, Some(8.4));
    }

    #[test]
    fn rejects_non_https_source_urls() {
        let res = extract_signals_from_text(
            "BSOD bugcheck in driver",
            ProviderId::Intel,
            "23.80.0.4",
            SourceKind::ForumReport,
            "http://insecure.example/post",
        );
        assert!(res.is_empty());
    }
}
