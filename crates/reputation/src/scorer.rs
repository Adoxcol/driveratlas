use crate::dedup::deduplicate_reports;
use crate::models::{
    Applicability, DimensionScores, EvidenceConfidence, EvidenceLink, EvidenceReport, GlobalReputation,
    HardwareProfile, IssueCategory, IssueSeverity, PersonalCompatibility, ReputationAssessment,
    SourceKind, WindowsFamily,
};
use driveratlas_core::{ProviderId, RecommendationChannel, RecommendationState};
use std::collections::HashSet;

const MIN_EFFECTIVE_SAMPLE_SIZE: f32 = 10.0;
const MIN_INDEPENDENT_CLUSTERS: usize = 5;
const BAYESIAN_PRIOR_MEAN: f32 = 0.78;
const BAYESIAN_PRIOR_STRENGTH: f32 = 12.0;

#[derive(Default)]
struct DimAccumulator {
    pos_weight: f32,
    neg_weight: f32,
}

impl DimAccumulator {
    fn posterior(&self) -> f32 {
        let total = self.pos_weight + self.neg_weight + BAYESIAN_PRIOR_STRENGTH;
        let num = self.pos_weight + BAYESIAN_PRIOR_STRENGTH * BAYESIAN_PRIOR_MEAN;
        (num / total).clamp(0.0, 1.0)
    }
}

/// Evaluates global reputation, evidence confidence, and hardware-specific
/// personal compatibility for a driver version.
pub fn assess_driver(
    provider: ProviderId,
    driver_version: &str,
    reports: &[EvidenceReport],
    profile: &HardwareProfile,
    channel: RecommendationChannel,
) -> ReputationAssessment {
    let clusters = deduplicate_reports(reports);

    let mut stability = DimAccumulator::default();
    let mut compatibility = DimAccumulator::default();
    let mut performance = DimAccumulator::default();
    let mut security = DimAccumulator::default();
    let mut sentiment = DimAccumulator::default();

    let mut n_eff = 0.0f32;
    let mut scored_machines = HashSet::new();
    let mut scored_sources = HashSet::new();
    let mut critical_issues = 0usize;
    let mut unpatched_critical_cve = false;

    let mut personal_matches = 0usize;
    let mut personal_critical = false;
    let mut personal_caution = false;
    let mut personal_reasons: Vec<String> = Vec::new();
    let mut evidence_links: Vec<EvidenceLink> = Vec::new();

    for c in &clusters {
        let (applicability, scope_label) = evidence_scope(c, profile);
        let relevant = matches!(applicability, Applicability::Unspecified | Applicability::MatchesProfile);
        let positive = c.is_positive_outcome || c.category == IssueCategory::PositiveOutcome;
        if relevant && !positive && !c.resolved && c.source_kind != SourceKind::ForumReport {
            if c.severity == IssueSeverity::Critical {
                critical_issues += 1;
            }
            if c.category == IssueCategory::SecurityVulnerability
                && matches!(c.source_kind, SourceKind::SecurityAdvisory | SourceKind::OfficialErrata)
                && (c.cisa_kev || c.cvss_score.unwrap_or(0.0) >= 7.0)
            {
                unpatched_critical_cve = true;
            }
            if applicability == Applicability::MatchesProfile {
                personal_matches += 1;
                personal_critical |= c.severity == IssueSeverity::Critical;
                personal_caution |= matches!(c.severity, IssueSeverity::High | IssueSeverity::Medium);
                personal_reasons.push(c.summary.clone());
            }
        }

        evidence_links.push(EvidenceLink {
            summary: c.summary.clone(),
            category: c.category,
            severity: c.severity,
            source_kind: c.source_kind,
            source_url: c.source_url.clone(),
            published_on: c.published_on.clone(),
            applicability,
            scope_label,
            workaround: c.workaround.clone(),
            resolved: c.resolved,
            corroboration_count: c.corroboration_count,
        });

        let source = c.source_url.split('#').next().unwrap_or_default().trim_end_matches('/');
        if !relevant || c.resolved || !c.source_kind.is_stability_evidence() || c.id.starts_with("ext-")
        {
            continue;
        }
        // A shared test document may cover many machines. Older reports have
        // only a source URL, so retain their original independence rule.
        let independent = match c.scoring_machine() {
            Some(machine) => scored_machines.insert(machine),
            None => c.machine_id.is_none() && scored_sources.insert(source),
        };
        if !independent { continue; }
        let recency_decay = (-0.005 * (c.report_age_days as f32)).exp();
        let w = (c.source_kind.credibility_weight() * recency_decay).max(0.05);
        n_eff += w;

        if positive {
            stability.pos_weight += w;
            compatibility.pos_weight += w;
            performance.pos_weight += w * 0.8;
            security.pos_weight += w * 0.5;
            sentiment.pos_weight += w;
        } else {
            let repro_factor = if c.reproduced { 1.15 } else { 0.85 };
            let pen = w * c.severity.penalty() * repro_factor;

            match c.category {
                IssueCategory::Bsod
                | IssueCategory::BlackScreen
                | IssueCategory::GamingCrash
                | IssueCategory::SleepWake
                | IssueCategory::InstallFailure => {
                    stability.neg_weight += pen;
                    sentiment.neg_weight += pen * 0.6;
                }
                IssueCategory::DisplayFlicker
                | IssueCategory::MultiMonitor
                | IssueCategory::WifiDisconnect
                | IssueCategory::AudioIssue => {
                    compatibility.neg_weight += pen;
                    stability.neg_weight += pen * 0.4;
                    sentiment.neg_weight += pen * 0.5;
                }
                IssueCategory::Stuttering
                | IssueCategory::FpsRegression
                | IssueCategory::HighCpuUsage
                | IssueCategory::ExcessivePower => {
                    performance.neg_weight += pen;
                    sentiment.neg_weight += pen * 0.5;
                }
                IssueCategory::SecurityVulnerability => {
                    security.neg_weight += pen * 1.4;
                }
                IssueCategory::PositiveOutcome => {}
                IssueCategory::Other => {
                    sentiment.neg_weight += pen;
                }
            }

        }
    }

    evidence_links.sort_by_key(|item| (
        item.applicability == Applicability::OtherConfiguration,
        item.resolved || item.category == IssueCategory::PositiveOutcome,
    ));
    let evidence_total = evidence_links.len();
    evidence_links.truncate(8);

    let independent_reports = scored_sources.len() + scored_machines.len();
    let confidence = if n_eff < 3.0 {
        EvidenceConfidence::None
    } else if n_eff < MIN_EFFECTIVE_SAMPLE_SIZE || independent_reports < MIN_INDEPENDENT_CLUSTERS {
        EvidenceConfidence::Low
    } else if n_eff < 30.0 {
        EvidenceConfidence::Medium
    } else {
        EvidenceConfidence::High
    };

    let has_sufficient_evidence =
        n_eff >= MIN_EFFECTIVE_SAMPLE_SIZE && independent_reports >= MIN_INDEPENDENT_CLUSTERS;

    let (global_score, dimensions) = if has_sufficient_evidence {
        let dims = DimensionScores {
            stability: (stability.posterior() * 100.0).round() as u8,
            compatibility: (compatibility.posterior() * 100.0).round() as u8,
            performance: (performance.posterior() * 100.0).round() as u8,
            security: (security.posterior() * 100.0).round() as u8,
            sentiment: (sentiment.posterior() * 100.0).round() as u8,
        };

        let (ws, wc, wp, wsec, wsent) = channel_weights(channel);
        let mut raw = ws * (dims.stability as f32)
            + wc * (dims.compatibility as f32)
            + wp * (dims.performance as f32)
            + wsec * (dims.security as f32)
            + wsent * (dims.sentiment as f32);

        if channel == RecommendationChannel::Stable {
            // Conservative lower credible bound adjustment so high-sample proven drivers lead
            raw -= 8.0 / (n_eff + 1.0).sqrt();
        }
        if unpatched_critical_cve {
            raw = raw.min(35.0);
        }

        (Some(raw.round().clamp(0.0, 100.0) as u8), Some(dims))
    } else {
        (None, None)
    };

    let personal_state = if unpatched_critical_cve || personal_critical {
        RecommendationState::Avoid
    } else if personal_caution {
        RecommendationState::UseCaution
    } else if !has_sufficient_evidence {
        RecommendationState::InsufficientData
    } else if global_score.unwrap_or(0) >= 80 && critical_issues == 0 {
        RecommendationState::Recommended
    } else if global_score.unwrap_or(0) >= 65 {
        RecommendationState::OptionalUpdate
    } else {
        RecommendationState::UseCaution
    };

    if unpatched_critical_cve {
        personal_reasons.insert(
            0,
            "Unpatched high-severity security vulnerability (CVSS >= 7.0 or CISA KEV).".to_string(),
        );
    }

    if personal_reasons.is_empty() {
        match personal_state {
            RecommendationState::Recommended => personal_reasons.push(
                "Strong global stability with no known hardware-specific conflicts for your configuration.".to_string(),
            ),
            RecommendationState::InsufficientData => personal_reasons.push(
                "Insufficient verified community/telemetry evidence for a reliable score yet.".to_string(),
            ),
            _ => {}
        }
    }

    let final_recommendation = if unpatched_critical_cve || personal_critical {
        RecommendationState::Avoid
    } else if personal_caution {
        RecommendationState::UseCaution
    } else if !has_sufficient_evidence {
        RecommendationState::InsufficientData
    } else {
        personal_state
    };

    ReputationAssessment {
        driver_version: driver_version.to_string(),
        provider,
        recommendation: final_recommendation,
        global: GlobalReputation {
            score: global_score,
            confidence,
            independent_reports,
            effective_sample_size: n_eff,
            critical_issues,
            dimensions,
        },
        personal: PersonalCompatibility {
            state: personal_state,
            matched_specific_reports: personal_matches,
            reasons: personal_reasons,
        },
        evidence: evidence_links,
        evidence_total,
    }
}

fn channel_weights(channel: RecommendationChannel) -> (f32, f32, f32, f32, f32) {
    match channel {
        RecommendationChannel::Stable | RecommendationChannel::Latest | RecommendationChannel::Custom => {
            (0.35, 0.25, 0.15, 0.15, 0.10)
        }
        RecommendationChannel::Gaming => (0.30, 0.20, 0.30, 0.10, 0.10),
        RecommendationChannel::Security => (0.25, 0.20, 0.10, 0.35, 0.10),
    }
}

fn evidence_scope(report: &EvidenceReport, profile: &HardwareProfile) -> (Applicability, String) {
    let mut checks = Vec::new();
    let mut labels = Vec::new();
    for (label, required, actual) in [
        ("Vendor ID", &report.hardware_vendor_id, &profile.vendor_id),
        ("Device ID", &report.hardware_device_id, &profile.device_id),
        ("Subsystem ID", &report.subsys_id, &profile.subsys_id),
        ("Hardware revision", &report.hardware_revision, &profile.hardware_revision),
        ("Windows build", &report.os_build, &profile.os_build),
    ] {
        if let Some(required) = required {
            checks.push(actual.as_ref().map(|actual| required.eq_ignore_ascii_case(actual)));
            if matches!(label, "Windows build" | "Hardware revision") || report.hardware_model.is_none() {
                labels.push(format!("{label} {required}"));
            }
        }
    }
    if let Some(model) = &report.hardware_model {
        labels.push(model.clone());
        if report.hardware_device_id.is_none() {
            checks.push(None);
        }
    }
    if let Some(family) = report.os_family {
        labels.push(family.label().to_string());
        let actual = profile.os_build.as_deref().and_then(WindowsFamily::from_build);
        checks.push(actual.map(|actual| actual == family));
    }
    if let Some(required) = report.multi_monitor {
        labels.push(if required { "Multiple monitors" } else { "Single monitor" }.to_string());
        checks.push(profile.multi_monitor.map(|actual| actual == required));
    }
    if let Some(configuration) = &report.configuration {
        labels.push(configuration.clone());
        // For machine outcomes this describes the test. Applicability uses
        // the structured hardware and OS fields checked above.
        if report.scoring_machine().is_none() {
            checks.push(None);
        }
    }

    let applicability = if checks.contains(&Some(false)) {
        Applicability::OtherConfiguration
    } else if checks.contains(&None) {
        Applicability::CheckConfiguration
    } else if checks.is_empty() {
        Applicability::Unspecified
    } else {
        Applicability::MatchesProfile
    };
    (applicability, labels.join(" · "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SourceKind;

    fn make_report(
        id: &str,
        kind: SourceKind,
        category: IssueCategory,
        severity: IssueSeverity,
        positive: bool,
        summary: &str,
    ) -> EvidenceReport {
        EvidenceReport {
            id: id.to_string(),
            machine_id: None,
            driver_version: "566.36".to_string(),
            provider: ProviderId::Nvidia,
            hardware_vendor_id: None,
            hardware_device_id: None,
            subsys_id: None,
            hardware_revision: None,
            hardware_model: None,
            os_build: None,
            os_family: None,
            configuration: None,
            multi_monitor: None,
            source_kind: kind,
            source_url: format!("https://source.example/reports/{id}"),
            published_on: None,
            report_age_days: 5,
            category,
            severity,
            is_positive_outcome: positive,
            reproduced: true,
            resolved: false,
            corroboration_count: 1,
            summary: summary.to_string(),
            workaround: None,
            cvss_score: None,
            cisa_kev: false,
        }
    }

    #[test]
    fn small_sample_returns_insufficient_data() {
        let reports = [make_report(
            "1",
            SourceKind::OfficialErrata,
            IssueCategory::InstallFailure,
            IssueSeverity::Low,
            false,
            "Installer may stall",
        )];
        let res = assess_driver(
            ProviderId::Nvidia,
            "566.36",
            &reports,
            &HardwareProfile::default(),
            RecommendationChannel::Stable,
        );
        assert_eq!(res.global.score, None);
        assert_eq!(res.recommendation, RecommendationState::InsufficientData);
        assert_eq!(res.evidence.len(), 1);
        assert_eq!(res.evidence[0].summary, reports[0].summary);
        assert_eq!(res.evidence[0].source_url, reports[0].source_url);
        assert!(!res.evidence[0].resolved);
    }

    #[test]
    fn windows_advisory_preserves_source_and_only_warns_matching_profiles() {
        let mut report = make_report(
            "windows-10-installer", SourceKind::OfficialErrata, IssueCategory::InstallFailure,
            IssueSeverity::Medium, false, "Installer may stall on Windows 10",
        );
        report.os_family = Some(WindowsFamily::Windows10);
        report.published_on = Some("2026-12-01".to_string());
        report.workaround = Some("Restart installer after reboot".to_string());

        for (build, applicability, recommendation) in [
            (Some("19045.1234"), Applicability::MatchesProfile, RecommendationState::UseCaution),
            (Some("22631"), Applicability::OtherConfiguration, RecommendationState::InsufficientData),
            (None, Applicability::CheckConfiguration, RecommendationState::InsufficientData),
        ] {
            let profile = HardwareProfile { os_build: build.map(str::to_string), ..HardwareProfile::default() };
            let assessment = assess_driver(
                report.provider, &report.driver_version, std::slice::from_ref(&report),
                &profile, RecommendationChannel::Stable,
            );
            assert_eq!(assessment.recommendation, recommendation);
            assert_eq!(assessment.global.score, None);
            let evidence = &assessment.evidence[0];
            assert_eq!(evidence.applicability, applicability);
            assert_eq!(evidence.scope_label, "Windows 10");
            assert_eq!(evidence.source_url, report.source_url);
            assert_eq!(evidence.published_on, report.published_on);
            assert_eq!(evidence.workaround, report.workaround);
        }

        report.configuration = Some("Example peripheral".to_string());
        let profile = HardwareProfile { os_build: Some("19045".to_string()), ..HardwareProfile::default() };
        let (applicability, scope) = evidence_scope(&report, &profile);
        assert_eq!(applicability, Applicability::CheckConfiguration);
        assert_eq!(scope, "Windows 10 · Example peripheral");
    }

    #[test]
    fn pci_revision_is_required_when_vendor_evidence_names_it() {
        let mut advisory = make_report(
            "radeon-revision",
            SourceKind::OfficialErrata,
            IssueCategory::Other,
            IssueSeverity::Low,
            false,
            "AMD advisory scoped to a verified graphics board",
        );
        advisory.provider = ProviderId::Amd;
        advisory.hardware_vendor_id = Some("1002".into());
        advisory.hardware_device_id = Some("7590".into());
        advisory.subsys_id = Some("84051EAE".into());
        advisory.hardware_revision = Some("DF".into());
        let id = advisory.content_id("rpt");
        for (revision, expected) in [
            (Some("df"), Applicability::MatchesProfile),
            (Some("CF"), Applicability::OtherConfiguration),
            (None, Applicability::CheckConfiguration),
        ] {
            let profile = HardwareProfile {
                vendor_id: advisory.hardware_vendor_id.clone(),
                device_id: advisory.hardware_device_id.clone(),
                subsys_id: advisory.subsys_id.clone(),
                hardware_revision: revision.map(str::to_string),
                ..HardwareProfile::default()
            };
            let result = assess_driver(
                ProviderId::Amd,
                &advisory.driver_version,
                std::slice::from_ref(&advisory),
                &profile,
                RecommendationChannel::Stable,
            );
            assert_eq!(result.evidence[0].applicability, expected);
        }
        let mut other_revision = advisory.clone();
        other_revision.hardware_revision = Some("CF".into());
        assert_ne!(id, other_revision.content_id("rpt"));
        assert_eq!(deduplicate_reports(&[advisory, other_revision]).len(), 2);
    }

    #[test]
    fn verified_machines_count_once_even_with_shared_test_notes() {
        let mut reports = Vec::new();
        let mut profile = HardwareProfile::default();
        profile.vendor_id = Some("10DE".into());
        profile.device_id = Some("2786".into());
        profile.os_build = Some("26100".into());
        for i in 0..15 {
            let mut report = make_report(
                "", SourceKind::VerifiedTelemetry, IssueCategory::PositiveOutcome,
                IssueSeverity::Info, true, "Test passed",
            );
            report.machine_id = Some(format!("{i:032x}"));
            report.hardware_vendor_id = profile.vendor_id.clone();
            report.hardware_device_id = profile.device_id.clone();
            report.os_build = profile.os_build.clone();
            report.configuration = Some("One hour of playback".into());
            report.report_age_days = 0;
            report.id = report.content_id("rpt");
            reports.push(report);
        }
        let score = |profile: &HardwareProfile| assess_driver(
            ProviderId::Nvidia, "566.36", &reports, profile, RecommendationChannel::Stable,
        );
        let result = score(&profile);
        assert_eq!(result.global.independent_reports, 15);
        assert!(result.global.score.is_some());
        assert_eq!(result.evidence_total, 15);
        profile.os_build = Some("19045".into());
        assert_eq!(score(&profile).global.independent_reports, 0);
        profile.os_build = Some("26100".into());
        profile.device_id = Some("1234".into());
        assert_eq!(score(&profile).global.independent_reports, 0);
        profile.device_id = Some("2786".into());
        let mut repeat = reports.pop().unwrap();
        repeat.machine_id = reports[10].machine_id.as_ref().map(|id| id.to_ascii_uppercase());
        repeat.source_url = "https://source.example/retest".into();
        repeat.summary = "Second test passed".into();
        reports.push(repeat);
        let result = assess_driver(
            ProviderId::Nvidia, "566.36", &reports, &profile, RecommendationChannel::Stable,
        );
        assert_eq!(result.global.independent_reports, 14);
        assert_eq!(result.global.score, None);
    }

    #[test]
    fn advisory_volume_and_repeated_citations_do_not_earn_a_score() {
        let mut reports = Vec::new();
        for id in 0..25 {
            let mut advisory = make_report(
                &format!("advisory-{id}"), SourceKind::OfficialErrata, IssueCategory::Other,
                IssueSeverity::Low, false, &format!("Vendor entry {id}"),
            );
            advisory.resolved = true;
            reports.push(advisory);
            let mut repeated = make_report(
                &format!("outcome-{id}"), SourceKind::VerifiedTelemetry, IssueCategory::PositiveOutcome,
                IssueSeverity::Info, true, &format!("Outcome {id}"),
            );
            repeated.source_url = format!("https://source.example/one-report#row-{id}");
            reports.push(repeated);
        }
        let result = assess_driver(
            ProviderId::Nvidia, "566.36", &reports, &HardwareProfile::default(),
            RecommendationChannel::Stable,
        );
        assert_eq!(result.global.score, None);
        assert_eq!(result.global.independent_reports, 1);
        assert_eq!(result.evidence_total, 50);
    }

    #[test]
    fn deduplicates_identical_forum_spam_sublinearly() {
        let mut reports = Vec::new();
        for i in 0..50 {
            reports.push(make_report(
                &format!("spam-{i}"),
                SourceKind::ForumReport,
                IssueCategory::Stuttering,
                IssueSeverity::Medium,
                false,
                "Exact same copy pasted forum complaint about stutter",
            ));
        }
        let deduped = deduplicate_reports(&reports);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].corroboration_count, 50);

        let res = assess_driver(
            ProviderId::Nvidia,
            "566.36",
            &reports,
            &HardwareProfile::default(),
            RecommendationChannel::Stable,
        );
        // Only 1 independent cluster (< 5), so still insufficient data instead of being brigaded!
        assert_eq!(res.global.score, None);
    }

    #[test]
    fn critical_cve_overrides_high_stability_to_avoid() {
        let mut reports = Vec::new();
        for i in 0..25 {
            reports.push(make_report(
                &format!("ok-{i}"),
                SourceKind::VerifiedTelemetry,
                IssueCategory::PositiveOutcome,
                IssueSeverity::Info,
                true,
                &format!("Verified stable gaming run cluster {i}"),
            ));
        }
        let mut cve = make_report(
            "cve-1",
            SourceKind::SecurityAdvisory,
            IssueCategory::SecurityVulnerability,
            IssueSeverity::Critical,
            false,
            "CVE-2025-12345 privilege escalation",
        );
        cve.cvss_score = Some(8.8);
        cve.cisa_kev = true;
        reports.push(cve);

        let res = assess_driver(
            ProviderId::Nvidia,
            "566.36",
            &reports,
            &HardwareProfile::default(),
            RecommendationChannel::Stable,
        );
        assert_eq!(res.recommendation, RecommendationState::Avoid);
    }

    #[test]
    fn hardware_specific_multi_monitor_issue_warns_only_affected_profile() {
        let mut reports = Vec::new();
        for i in 0..30 {
            reports.push(make_report(
                &format!("ok-{i}"),
                SourceKind::VerifiedTelemetry,
                IssueCategory::PositiveOutcome,
                IssueSeverity::Info,
                true,
                &format!("Stable system report {i}"),
            ));
        }
        let mut mm = make_report(
            "mm-flicker",
            SourceKind::OfficialErrata,
            IssueCategory::DisplayFlicker,
            IssueSeverity::High,
            false,
            "Display flickering with G-Sync on multi-monitor setups",
        );
        mm.multi_monitor = Some(true);
        reports.push(mm);

        let affected_profile = HardwareProfile {
            vendor_id: Some("10DE".to_string()),
            device_id: Some("2786".to_string()),
            subsys_id: None,
            hardware_revision: None,
            os_build: None,
            is_oem_system: false,
            multi_monitor: Some(true),
        };
        let unaffected_profile = HardwareProfile {
            vendor_id: Some("10DE".to_string()),
            device_id: Some("2786".to_string()),
            subsys_id: None,
            hardware_revision: None,
            os_build: None,
            is_oem_system: false,
            multi_monitor: Some(false),
        };

        let affected = assess_driver(
            ProviderId::Nvidia,
            "566.36",
            &reports,
            &affected_profile,
            RecommendationChannel::Stable,
        );
        let unaffected = assess_driver(
            ProviderId::Nvidia,
            "566.36",
            &reports,
            &unaffected_profile,
            RecommendationChannel::Stable,
        );

        assert!(affected.global.score.unwrap() >= 80);
        assert_eq!(affected.personal.state, RecommendationState::UseCaution);
        assert_eq!(unaffected.personal.state, RecommendationState::Recommended);
    }
}
