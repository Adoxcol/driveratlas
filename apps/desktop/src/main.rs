#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod wcag;

use clap::Parser;
use driveratlas_core::{
    DeviceClass, DeviceRecord, DriverPackageType, DriverVersion, HwidMatchRank, ProviderId, RecommendationChannel,
    RecommendationState, ScanReport, SignatureStatus, VersionComparison,
};
use driveratlas_providers::backup::{default_backup_dir, export_driver_backup, verify_backup, restore_backup_to_store};
use driveratlas_providers::downloader::{
    DownloadRequest, DownloadResult, default_downloads_dir, download_and_verify,
};
use driveratlas_providers::intelligence_client::{
    IntelligenceClient, IntelligenceQueryPayload, feedback_for_device, infer_device_provider_id, check_update_reputation,
    validate_server_base_url,
};
use driveratlas_providers::registry::ProviderRegistry;
use driveratlas_providers::installation::{InstallRequest, install_driver};
use driveratlas_reputation::{Applicability, EvidenceLink, FeedbackOutcome, FeedbackSubmission, HardwareProfile, IssueCategory, ReputationAssessment};
use driveratlas_storage::{LocalStore, default_db_path};
use driveratlas_win_hw::{
    HardwareScanner, ScanOptions, WindowsHardwareScanner, copy_text_to_clipboard,
    current_process_working_set_bytes,
};
use slint::{ModelRc, VecModel};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

slint::include_modules!();

#[derive(Parser)]
#[command(name = "driveratlas-desktop", version)]
struct DesktopArgs {
    /// Display clearly labeled mock reputation/update previews alongside real hardware
    #[arg(long)]
    demo: bool,
}

#[derive(Default)]
struct AppState {
    latest_report: Option<ScanReport>,
    comparisons: HashMap<String, VersionComparison>,
    assessments: HashMap<String, ReputationAssessment>,
    filtered_rows: Vec<DeviceRow>,
    downloads: Vec<DownloadRow>,
    search_query: String,
    active_filter: String,
    channel: RecommendationChannel,
    intelligence_url: String,
    multi_monitor: Option<bool>,
    demo_mode: bool,
}

fn main() -> Result<(), slint::PlatformError> {
    let args = DesktopArgs::parse();
    let db_path = default_db_path();
    let dl_dir = default_downloads_dir();

    let mut initial_dark = false;
    let mut initial_large_text = false;
    let mut initial_channel = RecommendationChannel::Stable;
    let mut initial_intel_url = String::new();
    let mut initial_multi_monitor = None;
    let mut cached_report = None;

    if let Ok(store) = LocalStore::open(&db_path) {
        if let Ok(Some(theme)) = store.get_setting("theme") {
            initial_dark = theme != "light";
        }
        if let Ok(Some(lt)) = store.get_setting("large_text") {
            initial_large_text = lt == "true";
        }
        if let Ok(Some(ch)) = store.get_setting("channel") {
            initial_channel = RecommendationChannel::from_label(&ch);
        }
        if let Ok(Some(url)) = store.get_setting("intelligence_server_url") {
            initial_intel_url = url;
        }
        if let Ok(Some(mm)) = store.get_setting("multi_monitor") {
            initial_multi_monitor = mm.parse().ok();
        }
        cached_report = store.latest_scan().ok().flatten();
    }

    let window = DriverAtlasWindow::new()?;
    window.set_dark_mode(initial_dark);
    window.set_large_text(initial_large_text);
    window.set_demo_mode(args.demo);
    window.set_selected_channel(initial_channel.label().into());
    window.set_intelligence_server_url(initial_intel_url.as_str().into());
    window.set_multi_monitor_flag(initial_multi_monitor.unwrap_or_default());
    if !initial_intel_url.is_empty() {
        window.set_intelligence_status_text(
            format!("Configured endpoint: {initial_intel_url}. Click 'Query Intelligence' to check reputation.").into(),
        );
    }
    window.set_db_path_text(db_path.to_string_lossy().as_ref().into());
    window.set_downloads_dir_text(dl_dir.to_string_lossy().as_ref().into());
    window.set_backup_path(default_backup_dir().to_string_lossy().as_ref().into());

    let state = Arc::new(Mutex::new(AppState {
        latest_report: cached_report.clone(),
        comparisons: HashMap::new(),
        assessments: HashMap::new(),
        filtered_rows: Vec::new(),
        downloads: Vec::new(),
        search_query: String::new(),
        active_filter: "all".to_string(),
        channel: initial_channel,
        intelligence_url: initial_intel_url,
        multi_monitor: initial_multi_monitor,
        demo_mode: args.demo,
    }));
    let cancel_download = Arc::new(AtomicBool::new(false));

    if let Some(report) = &cached_report {
        apply_report_to_ui(&window, &state, report);
    }
    refresh_history(&window, &db_path);
    update_ram_indicator(&window);

    // Rescan callback
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        let db = db_path.clone();
        window.on_rescan_requested(move || {
            if let Some(win) = weak.upgrade() {
                trigger_background_scan(win, Arc::clone(&state_ref), db.clone());
            }
        });
    }

    // Check Updates callback (Phase 2 Discovery)
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_check_updates_requested(move || {
            if let Some(win) = weak.upgrade() {
                trigger_update_check(win, Arc::clone(&state_ref));
            }
        });
    }

    // Query Intelligence callback (Phase 3)
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        let db = db_path.clone();
        window.on_query_intelligence_requested(move || {
            if let Some(win) = weak.upgrade() {
                trigger_intelligence_query(win, Arc::clone(&state_ref), db.clone());
            }
        });
    }

    // Save Intelligence settings
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        let db = db_path.clone();
        window.on_save_intelligence_settings(move |raw_url, mm| {
            let trimmed = raw_url.trim().to_string();
            let Some(win) = weak.upgrade() else {
                return;
            };
            if !trimmed.is_empty() {
                if let Err(e) = validate_server_base_url(&trimmed) {
                    win.set_intelligence_status_text(
                        format!("Invalid endpoint URL ({e}). Use https://... or http://127.0.0.1:8787").into(),
                    );
                    return;
                }
            }
            if let Ok(store) = LocalStore::open(&db) {
                let _ = store.set_setting("intelligence_server_url", &trimmed);
                let _ = store.set_setting("multi_monitor", if mm { "true" } else { "false" });
            }
            let settings_changed = {
                let mut st = state_ref.lock().unwrap();
                let changed = st.intelligence_url != trimmed || st.multi_monitor != Some(mm);
                st.intelligence_url = trimmed.clone();
                st.multi_monitor = Some(mm);
                if changed {
                    st.assessments.clear();
                }
                changed
            };
            win.set_intelligence_server_url(trimmed.as_str().into());
            win.set_multi_monitor_flag(mm);
            if settings_changed {
                win.set_intelligence_rows(ModelRc::default());
                reapply_filter(&win, &state_ref);
            }
            if trimmed.is_empty() {
                win.set_intelligence_status_text("Local-only mode active (no Intelligence Server configured).".into());
            } else {
                win.set_intelligence_status_text(format!("Saved endpoint: {trimmed}").into());
            }
        });
    }

    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_show_issues_requested(move || {
            let Some(win) = weak.upgrade() else { return; };
            {
                let mut st = state_ref.lock().unwrap();
                st.search_query.clear();
                st.active_filter = "issues".into();
            }
            win.set_search_query("".into());
            win.set_active_filter("issues".into());
            reapply_filter(&win, &state_ref);
        });
    }

    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_review_requested(move |instance_id| {
            let Some(win) = weak.upgrade() else { return; };
            let review = if win.get_scanning() || win.get_checking_updates() {
                None
            } else {
                state_ref.lock().unwrap().comparisons.get(instance_id.as_str())
                    .and_then(comparison_to_review)
            };
            win.set_update_review(review.unwrap_or_default());
        });
    }

    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_show_intelligence_evidence(move |instance_id| {
            let Some(win) = weak.upgrade() else { return; };
            let state = state_ref.lock().unwrap();
            let Some(assessment) = state.assessments.get(instance_id.as_str()) else { return; };
            let mut relevant = Vec::new();
            let mut resolved = Vec::new();
            let mut community = Vec::new();
            let mut other = Vec::new();
            for item in &assessment.evidence {
                let rows = if item.applicability == Applicability::OtherConfiguration {
                    &mut other
                } else if item.source_kind == driveratlas_reputation::SourceKind::ForumReport {
                    &mut community
                } else if item.resolved {
                    &mut resolved
                } else {
                    &mut relevant
                };
                rows.push(intelligence_evidence_row(item));
            }
            win.set_intelligence_evidence(ModelRc::from(Rc::new(VecModel::from(relevant))));
            win.set_intelligence_community(ModelRc::from(Rc::new(VecModel::from(community))));
            win.set_intelligence_resolved(ModelRc::from(Rc::new(VecModel::from(resolved))));
            win.set_intelligence_other(ModelRc::from(Rc::new(VecModel::from(other))));
        });
    }

    {
        let weak = window.as_weak();
        window.on_open_intelligence_source(move |address| {
            if let Some(win) = weak.upgrade() {
                if !open_intelligence_source(address.as_str()) {
                    win.set_status_banner_text("Could not open the evidence source.".into());
                }
            }
        });
    }

    let pending_feedback = Arc::new(Mutex::new(None::<(String, String, FeedbackSubmission)>));
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        let pending = Arc::clone(&pending_feedback);
        let db = db_path.clone();
        window.on_prepare_feedback(move |instance, label| {
            let Some(win) = weak.upgrade() else { return; };
            win.set_feedback_preview("".into());
            *pending.lock().unwrap() = None;
            let state = state_ref.lock().unwrap();
            let prepared = (|| {
                let report = state.latest_report.as_ref()?;
                let device = report.devices.iter().find(|device| device.instance_id == instance.as_str())?;
                let store = LocalStore::open(&db).ok()?;
                let endpoint = validate_server_base_url(&state.intelligence_url).ok()?;
                let contributor = store.feedback_contributor_id(endpoint.as_str()).ok()?;
                let outcome = match label.as_str() {
                    "Working normally" => FeedbackOutcome::WorkingNormally,
                    "Having issues" => FeedbackOutcome::HavingIssues,
                    "Rolled back" => FeedbackOutcome::RolledBack,
                    "Not tested yet" => FeedbackOutcome::NotTested,
                    _ => return None,
                };
                let previous = if outcome == FeedbackOutcome::RolledBack {
                    store.previous_driver(&device.instance_id, device.driver_version?).ok().flatten()
                } else { None };
                let submission = feedback_for_device(device, &report.system_info.build_number, contributor, outcome, previous)?;
                Some((report.scan_id.clone(), state.intelligence_url.clone(), submission))
            })();
            if let Some((scan, url, submission)) = prepared {
                win.set_feedback_preview(feedback_preview_text(&url, &submission).into());
                win.set_feedback_status("".into());
                *pending.lock().unwrap() = Some((scan, url, submission));
            } else {
                win.set_feedback_status("Unable to prepare verified hardware details. Rollback feedback requires a saved scan of the newer driver.".into());
            }
        });
    }
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        let pending = Arc::clone(&pending_feedback);
        window.on_submit_feedback(move || {
            let Some(win) = weak.upgrade() else { return; };
            if win.get_feedback_sending() || win.get_scanning() { return; }
            let Some((scan, url, submission)) = pending.lock().unwrap().take() else { return; };
            let state = state_ref.lock().unwrap();
            if state.latest_report.as_ref().map(|report| &report.scan_id) != Some(&scan) || state.intelligence_url != url {
                win.set_feedback_preview("".into());
                win.set_feedback_status("Hardware or server changed. Prepare feedback again.".into());
                return;
            }
            drop(state);
            win.set_feedback_sending(true);
            let weak = weak.clone();
            let pending = Arc::clone(&pending);
            std::thread::spawn(move || {
                let result = IntelligenceClient::new(&url).and_then(|client| client.submit_feedback(&submission));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = weak.upgrade() {
                        win.set_feedback_sending(false);
                        match result {
                            Ok(()) => {
                                win.set_feedback_preview("".into());
                                win.set_feedback_status("Feedback received for review. Thank you.".into());
                            }
                            Err(_) if !win.get_feedback_preview().is_empty() => {
                                *pending.lock().unwrap() = Some((scan, url, submission));
                                win.set_feedback_status("Feedback was not accepted. You can retry or change your selection.".into());
                            }
                            Err(_) => {}
                        }
                    }
                });
            });
        });
    }

    // Backup / recovery actions are explicit and run off the UI thread.
    {
        let weak = window.as_weak();
        window.on_backup_action(move |action, path| {
            let Some(win) = weak.upgrade() else { return; };
            if win.get_backup_busy() || win.get_install_busy() || path.trim().is_empty() { return; }
            win.set_backup_busy(true);
            win.set_backup_status("Working…".into());
            let path = std::path::PathBuf::from(path.as_str());
            let action = action.to_string();
            let weak = win.as_weak();
            std::thread::spawn(move || {
                let result = match action.as_str() {
                    "export" => export_driver_backup(&path, None).map(|backup| format!("Backup verified: {} packages, {} files", backup.package_count(), backup.files.len())),
                    "verify" => verify_backup(&path).map(|backup| format!("Backup integrity verified: {} packages, {} files", backup.package_count(), backup.files.len())),
                    "restore" => restore_backup_to_store(&path).map(|packages| format!("Restored {packages} packages to the Driver Store.")),
                    _ => return,
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = weak.upgrade() {
                        win.set_backup_busy(false);
                        win.set_backup_status(match result { Ok(message) => message, Err(error) => format!("Driver backup action failed: {error}") }.into());
                        win.set_backup_restore_confirmed(false);
                    }
                });
            });
        });
    }

    // Download callback
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        let cancel_ref = Arc::clone(&cancel_download);
        let target_dir = dl_dir.clone();
        window.on_download_requested(move |instance_id| {
            let Some(win) = weak.upgrade() else { return; };
            if win.get_scanning() || win.get_checking_updates() || win.get_install_busy()
                || win.get_update_review().instance_id != instance_id {
                return;
            }
            let (req, title, version) = {
                let st = state_ref.lock().unwrap();
                let Some(comparison) = st.comparisons.get(instance_id.as_str()) else { return; };
                let Some(candidate) = comparison.update_candidate() else { return; };
                let Some(url) = candidate.download_url.clone() else { return; };
                (DownloadRequest {
                    provider: candidate.provider,
                    url,
                    target_dir: target_dir.clone(),
                    filename_override: None,
                    expected_sha256: candidate.expected_sha256.clone(),
                }, comparison.device_name.clone(), candidate.version)
            };
            trigger_verified_download(win, Arc::clone(&state_ref), Arc::clone(&cancel_ref), req, title, instance_id.to_string(), version);
        });
    }

    // CAB installation is two-step: inspect the signed package and exact device,
    // then allow an explicit installation after the user has reviewed that plan.
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_install_action(move |row, apply| {
            let Some(win) = weak.upgrade() else { return; };
            if win.get_install_busy() || win.get_downloading() || win.get_scanning() || win.get_checking_updates() || win.get_backup_busy() { return; }
            let Ok(index) = usize::try_from(row) else { return; };
            let request = {
                let mut st = state_ref.lock().unwrap();
                let Some(entry) = st.downloads.get_mut(index) else { return; };
                if !entry.install_ready || (apply && !entry.install_prepared) { return; }
                let Ok(expected_version) = entry.expected_version.as_str().parse::<DriverVersion>() else { return; };
                entry.install_status = "Checking package and device…".into();
                entry.install_prepared = false;
                InstallRequest { device_instance_id: entry.device_instance_id.to_string(), package: std::path::PathBuf::from(entry.file_path.as_str()), expected_sha256: Some(entry.sha256_hex.to_string()), expected_version, backup_dir: None, from_backup: false }
            };
            win.set_install_busy(true);
            let weak = win.as_weak();
            let st = Arc::clone(&state_ref);
            let rescan_state = Arc::clone(&state_ref);
            std::thread::spawn(move || {
                let result = install_driver(&request, apply);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(win) = weak.upgrade() else { return; };
                    win.set_install_busy(false);
                    let mut st = st.lock().unwrap();
                    if let Some(entry) = st.downloads.get_mut(index) {
                        match result {
                            Ok(outcome) => {
                                entry.install_prepared = !apply;
                                if apply { entry.install_ready = false; }
                                entry.install_status = format!("{} · {} · {}{}", outcome.status, outcome.target_version, outcome.matched_hardware_id, outcome.backup.map(|path| format!(" · Backup: {}", path.display())).unwrap_or_default()).into();
                            }
                            Err(error) => entry.install_status = format!("{error}").into(),
                        }
                    }
                    win.set_downloads(ModelRc::from(Rc::new(VecModel::from(st.downloads.clone()))));
                    if apply {
                        // The prior comparison may no longer reflect the installed version.
                        st.comparisons.clear();
                        st.latest_report = None;
                        win.set_updates(ModelRc::from(Rc::new(VecModel::from(Vec::<UpdateRow>::new()))));
                        win.set_available_updates_count(0);
                        win.set_update_review(UpdateReview::default());
                        win.set_update_check_summary("Installation attempted. Refreshing hardware.".into());
                        drop(st);
                        trigger_background_scan(win, rescan_state, default_db_path());
                    }
                });
            });
        });
    }

    // Cancel Download callback
    {
        let cancel_ref = Arc::clone(&cancel_download);
        window.on_cancel_download_requested(move || {
            cancel_ref.store(true, Ordering::Relaxed);
        });
    }

    // Jump to Inspector for a specific instance ID
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_inspect_instance_requested(move |instance_id| {
            if let Some(win) = weak.upgrade() {
                let hidden_by_filter = !state_ref
                    .lock()
                    .unwrap()
                    .filtered_rows
                    .iter()
                    .any(|row| row.instance_id == instance_id);
                if hidden_by_filter {
                    {
                        let mut st = state_ref.lock().unwrap();
                        st.active_filter = "all".into();
                        st.search_query.clear();
                    }
                    win.set_active_filter("all".into());
                    win.set_search_query("".into());
                    reapply_filter(&win, &state_ref);
                }
                let st = state_ref.lock().unwrap();
                if let Some((idx, row)) = st
                    .filtered_rows
                    .iter()
                    .enumerate()
                    .find(|(_, r)| r.instance_id == instance_id)
                {
                    win.set_selected_device_index(idx as i32);
                    win.set_current_device(row.clone());
                }
            }
        });
    }

    // Search filter
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_search_changed(move |query| {
            if let Some(win) = weak.upgrade() {
                {
                    let mut st = state_ref.lock().unwrap();
                    st.search_query = query.to_string();
                }
                reapply_filter(&win, &state_ref);
            }
        });
    }

    // Quick filter chips
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_filter_changed(move |filter_key| {
            if let Some(win) = weak.upgrade() {
                {
                    let mut st = state_ref.lock().unwrap();
                    st.active_filter = filter_key.to_string();
                }
                reapply_filter(&win, &state_ref);
            }
        });
    }

    // Copy HWID to Windows Clipboard
    {
        let weak = window.as_weak();
        window.on_copy_hwid_requested(move || {
            if let Some(win) = weak.upgrade() {
                let cur = win.get_current_device();
                let payload = format!(
                    "Device: {}\nInstance ID: {}\nHardware IDs:\n{}",
                    cur.name, cur.instance_id, cur.hardware_ids
                );
                if copy_text_to_clipboard(&payload) {
                    win.set_status_banner_text(
                        format!("Copied Hardware IDs for '{}' to clipboard.", cur.name).into(),
                    );
                } else {
                    win.set_status_banner_text("Unable to access Windows clipboard.".into());
                }
            }
        });
    }

    // Channel selector
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        let db = db_path.clone();
        window.on_channel_changed(move |label| {
            let channel = RecommendationChannel::from_label(label.as_str());
            if let Ok(store) = LocalStore::open(&db) {
                let _ = store.set_setting("channel", channel.label());
            }
            if let Some(win) = weak.upgrade() {
                {
                    let mut st = state_ref.lock().unwrap();
                    if st.channel == channel {
                        return;
                    }
                    st.channel = channel;
                    st.comparisons.clear();
                    st.assessments.clear();
                }
                win.set_updates(ModelRc::default());
                win.set_update_review(UpdateReview::default());
                win.set_available_updates_count(0);
                win.set_update_check_summary("".into());
                win.set_intelligence_rows(ModelRc::default());
                if !win.get_intelligence_server_url().is_empty() {
                    win.set_intelligence_status_text("Channel changed. Query intelligence to refresh assessments.".into());
                }
                reapply_filter(&win, &state_ref);
            }
        });
    }

    // Light/Dark theme toggle
    {
        let db = db_path.clone();
        let weak = window.as_weak();
        window.on_theme_toggled(move |dark| {
            if let Ok(store) = LocalStore::open(&db) {
                let _ = store.set_setting("theme", if dark { "dark" } else { "light" });
            }
            if let Some(win) = weak.upgrade() {
                win.set_status_banner_text(
                    if dark { "Dark theme enabled." } else { "Light theme enabled." }.into(),
                );
            }
        });
    }

    // Large text toggle
    {
        let db = db_path.clone();
        let weak = window.as_weak();
        window.on_large_text_toggled(move |large| {
            if let Ok(store) = LocalStore::open(&db) {
                let _ = store.set_setting("large_text", if large { "true" } else { "false" });
            }
            if let Some(win) = weak.upgrade() {
                win.set_status_banner_text(
                    format!("Typography scaling set to {}.", if large { "115% (Large Text)" } else { "100% (Standard)" }).into(),
                );
            }
        });
    }

    // Device selection in Master-Detail list
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        window.on_device_selected(move |idx| {
            if let Some(win) = weak.upgrade() {
                let st = state_ref.lock().unwrap();
                if let Some(row) = st.filtered_rows.get(idx as usize) {
                    win.set_current_device(row.clone());
                }
            }
        });
    }

    // Tab change housekeeping
    {
        let weak = window.as_weak();
        let db = db_path.clone();
        window.on_tab_changed(move |tab| {
            if let Some(win) = weak.upgrade() {
                if tab == 6 {
                    refresh_history(&win, &db);
                }
                update_ram_indicator(&win);
            }
        });
    }

    trigger_background_scan(window.clone_strong(), Arc::clone(&state), db_path);

    window.run()
}

fn feedback_preview_text(url: &str, submission: &FeedbackSubmission) -> String {
    let outcome = match submission.outcome {
        FeedbackOutcome::WorkingNormally => "Working normally",
        FeedbackOutcome::HavingIssues => "Having issues",
        FeedbackOutcome::RolledBack => "Rolled back",
        FeedbackOutcome::NotTested => "Not tested yet",
    };
    let rollback = submission.rollback_to.as_deref().unwrap_or("None");
    format!(
        "Destination: {url}\nDriver: {} {} · Outcome: {outcome}\nHardware: vendor {} · device {} · subsystem {} · revision {}\nWindows build: {} · Rollback target: {rollback}\nRandom contributor ID: {}",
        submission.provider.label(), submission.driver_version, submission.vendor_id,
        submission.device_id, submission.subsys_id.as_deref().unwrap_or("Unknown"),
        submission.hardware_revision.as_deref().unwrap_or("Unknown"), submission.os_build,
        submission.contributor_id,
    )
}

fn trigger_background_scan(
    window: DriverAtlasWindow,
    state: Arc<Mutex<AppState>>,
    db_path: std::path::PathBuf,
) {
    if window.get_scanning() || window.get_install_busy() {
        return;
    }
    window.set_scanning(true);
    let weak = window.as_weak();

    std::thread::spawn(move || {
        let scanner = WindowsHardwareScanner;
        let scan_res = scanner.scan(ScanOptions::default());

        if let Ok(ref report) = scan_res {
            if let Ok(mut store) = LocalStore::open(&db_path) {
                let _ = store.save_scan(report);
            }
        }

        let _ = slint::invoke_from_event_loop(move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            win.set_scanning(false);
            match scan_res {
                Ok(report) => {
                    win.set_status_banner_text("".into());
                    apply_report_to_ui(&win, &state, &report);
                    refresh_history(&win, &db_path);
                }
                Err(err) => {
                    win.set_last_scan_summary(format!("Scan failed: {err}").into());
                }
            }
            update_ram_indicator(&win);
        });
    });
}

fn trigger_update_check(window: DriverAtlasWindow, state: Arc<Mutex<AppState>>) {
    if window.get_checking_updates() || window.get_install_busy() {
        return;
    }
    let (report, channel, intelligence_url, multi_monitor) = {
        let st = state.lock().unwrap();
        let Some(ref r) = st.latest_report else {
            return;
        };
        (r.clone(), st.channel, st.intelligence_url.clone(), st.multi_monitor)
    };

    window.set_checking_updates(true);
    window.set_update_review(UpdateReview::default());
    window.set_update_check_summary("Querying local WUA cache and official NVIDIA, Intel, and Microsoft Update Catalog endpoints...".into());
    let weak = window.as_weak();

    std::thread::spawn(move || {
        let registry = ProviderRegistry::new(true);
        let mut discovery = registry.check_scan(&report, channel, None);
        if !intelligence_url.is_empty() {
            match IntelligenceClient::new(&intelligence_url) {
                Ok(client) => {
                    for comparison in &mut discovery.comparisons {
                        if let Some(device) = report.devices.iter().find(|device| device.instance_id == comparison.device_instance_id) {
                            if let Err(error) = check_update_reputation(&client, device, &report.system_info, channel, multi_monitor, comparison) {
                                discovery.warnings.push(format!("Intelligence update check incomplete: {error}"));
                                break;
                            }
                        }
                    }
                }
                Err(error) => discovery.warnings.push(format!("Intelligence update check unavailable: {error}")),
            }
        }

        let _ = slint::invoke_from_event_loop(move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            win.set_checking_updates(false);

            let mut update_rows = Vec::new();
            let mut available_count = 0;
            let mut device_problem_count = 0;
            let mut incomplete_count = 0;

            {
                let mut st = state.lock().unwrap();
                if st.channel != channel || st.intelligence_url != intelligence_url || st.multi_monitor != multi_monitor || st.latest_report.as_ref().map(|r| &r.scan_id) != Some(&report.scan_id) {
                    return;
                }
                st.comparisons.clear();
                for cmp in discovery.comparisons {
                    if cmp.state == RecommendationState::CheckIncomplete {
                        incomplete_count += 1;
                    }
                    if cmp.update_candidate().is_some() {
                        available_count += 1;
                    } else if matches!(
                        cmp.state,
                        RecommendationState::MissingDriver | RecommendationState::DeviceProblem
                    ) {
                        device_problem_count += 1;
                    }
                    update_rows.push(comparison_to_update_row(&cmp));
                    st.comparisons.insert(cmp.device_instance_id.clone(), cmp);
                }
            }

            let checked_count = update_rows.len();
            let mut summary = format!(
                "Checked {checked_count} devices · Updates: {available_count} · Device issues: {device_problem_count}."
            );
            if incomplete_count > 0 {
                summary.push_str(&format!(" Incomplete checks: {incomplete_count}."));
            }
            if !discovery.warnings.is_empty() {
                summary.push_str(&format!(" Warnings: {}", discovery.warnings.join("; ")));
            }

            win.set_available_updates_count(available_count);
            win.set_update_check_summary(summary.into());
            win.set_updates(ModelRc::from(Rc::new(VecModel::from(update_rows))));
            reapply_filter(&win, &state);
            update_ram_indicator(&win);
        });
    });
}

fn intelligence_evidence_row(item: &EvidenceLink) -> IntelligenceEvidenceRow {
    let status = if item.source_kind == driveratlas_reputation::SourceKind::ForumReport {
        "Community report"
    } else if item.resolved {
        "Resolved issue"
    } else if item.category == IssueCategory::PositiveOutcome {
        "Reported outcome"
    } else {
        "Known issue"
    };
    let evidence_confidence = match item.source_kind {
        driveratlas_reputation::SourceKind::ForumReport => "Unverified community evidence",
        driveratlas_reputation::SourceKind::OfficialErrata | driveratlas_reputation::SourceKind::SecurityAdvisory => "Official documentation",
        driveratlas_reputation::SourceKind::ReproducedBug => "Reproduced evidence",
        driveratlas_reputation::SourceKind::VerifiedTelemetry => "Verified outcome evidence",
    };
    let mut source = vec![item.source_kind.label()];
    let url = evidence_source_url(&item.source_url);
    source.extend(url.as_ref().and_then(url::Url::host_str));
    source.extend(item.published_on.as_deref());
    let scope = [item.applicability.label(), item.scope_label.as_str()]
        .into_iter()
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    IntelligenceEvidenceRow {
        status: format!("{status} · {}", item.category.label()).into(),
        confidence: evidence_confidence.into(),
        workaround: item.workaround.as_deref().unwrap_or_default().into(),
        summary: item.summary.as_str().into(),
        scope: scope.into(),
        source_label: source.join(" · ").into(),
        source_url: url.map(|url| url.as_str().into()).unwrap_or_default(),
    }
}

fn intelligence_evidence_summary(assessment: &ReputationAssessment) -> String {
    let shown = assessment.evidence.len();
    if assessment.evidence_total > shown {
        return format!("Showing {shown} of {} entries", assessment.evidence_total);
    }
    let mut known = 0;
    let mut resolved = 0;
    let mut other = 0;
    let mut outcomes = 0;
    let mut community = 0;
    for item in &assessment.evidence {
        if item.applicability == Applicability::OtherConfiguration {
            other += 1;
        } else if item.source_kind == driveratlas_reputation::SourceKind::ForumReport {
            community += 1;
        } else if item.resolved {
            resolved += 1;
        } else if item.category == IssueCategory::PositiveOutcome {
            outcomes += 1;
        } else {
            known += 1;
        }
    }
    [
        (known, "known issue", "known issues"),
        (resolved, "resolved issue", "resolved issues"),
        (other, "issue for another configuration", "issues for other configurations"),
        (outcomes, "reported outcome", "reported outcomes"),
        (community, "community report", "community reports"),
    ]
        .into_iter()
        .filter(|(count, _, _)| *count > 0)
        .map(|(count, singular, plural)| format!("{count} {}", if count == 1 { singular } else { plural }))
        .collect::<Vec<_>>()
        .join(" · ")
}

fn evidence_source_url(address: &str) -> Option<url::Url> {
    let url = url::Url::parse(address.trim()).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none())
        .then_some(url)
}

fn open_intelligence_source(address: &str) -> bool {
    let Some(url) = evidence_source_url(address) else {
        return false;
    };
    let wide: Vec<u16> = url.as_str().encode_utf16().chain(std::iter::once(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            HWND::default(),
            w!("open"),
            PCWSTR(wide.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    result.0 as isize > 32
}

fn trigger_intelligence_query(
    window: DriverAtlasWindow,
    state: Arc<Mutex<AppState>>,
    db_path: std::path::PathBuf,
) {
    if window.get_querying_intelligence() {
        return;
    }
    let (report, channel, url, multi_monitor) = {
        let st = state.lock().unwrap();
        let Some(ref r) = st.latest_report else {
            return;
        };
        if st.intelligence_url.trim().is_empty() {
            return;
        }
        (
            r.clone(),
            st.channel,
            st.intelligence_url.clone(),
            st.multi_monitor,
        )
    };

    window.set_querying_intelligence(true);
    window.set_intelligence_status_text(format!("Querying {url}...").into());
    let weak = window.as_weak();

    std::thread::spawn(move || {
        let client_res = IntelligenceClient::new(&url);
        let store = LocalStore::open(&db_path).ok();
        let mut rows_out: Vec<IntelligenceRow> = Vec::new();
        let mut map_out: HashMap<String, ReputationAssessment> = HashMap::new();
        let mut live_hits = 0usize;
        let mut cache_hits = 0usize;
        let mut err_msg: Option<String> = None;

        match client_res {
            Ok(client) => {
                for dev in &report.devices {
                    if !matches!(
                        dev.class,
                        DeviceClass::Gpu
                            | DeviceClass::Network
                            | DeviceClass::Bluetooth
                            | DeviceClass::Audio
                    ) || dev
                        .driver_provider
                        .as_deref()
                        .unwrap_or("")
                        .eq_ignore_ascii_case("Microsoft")
                    {
                        continue;
                    }
                    let Some(ver) = dev.driver_version else {
                        continue;
                    };
                    let vid = dev
                        .primary_parsed_hwid
                        .as_ref()
                        .and_then(|p| p.vendor_id.clone());
                    let did = dev
                        .primary_parsed_hwid
                        .as_ref()
                        .and_then(|p| p.device_id.clone());
                    let sub = dev
                        .primary_parsed_hwid
                        .as_ref()
                        .and_then(|p| p.subsys_id.clone());
                    let provider =
                        infer_device_provider_id(dev.driver_provider.as_deref(), vid.as_deref());
                    let version_key = ver
                        .vendor_display(vid.as_deref())
                        .unwrap_or_else(|| ver.to_string());
                    let payload = IntelligenceQueryPayload {
                        provider,
                        driver_version: version_key,
                        channel,
                        hardware_profile: HardwareProfile {
                            vendor_id: vid,
                            device_id: did,
                            subsys_id: sub,
                            hardware_revision: dev.primary_parsed_hwid.as_ref().and_then(|p| p.rev.clone()),
                            os_build: Some(report.system_info.build_number.clone()),
                            is_oem_system: report.system_info.is_oem_system,
                            multi_monitor,
                        },
                    };
                    let cache_key = client.reputation_cache_key(&payload);

                    let (assessment_opt, from_cache) = match client.query_reputation(&payload) {
                        Ok(a) => {
                            live_hits += 1;
                            if let (Some(s), Ok(raw)) = (&store, serde_json::to_string(&a)) {
                                let _ = s.save_reputation_cache(&cache_key, &raw);
                            }
                            (Some(a), false)
                        }
                        Err(e) => {
                            err_msg = Some(e.to_string());
                            let cached = store
                                .as_ref()
                                .and_then(|s| s.load_reputation_cache(&cache_key).ok().flatten())
                                .and_then(|j| serde_json::from_str::<ReputationAssessment>(&j).ok());
                            if cached.is_some() {
                                cache_hits += 1;
                            }
                            (cached, true)
                        }
                    };

                    if let Some(a) = assessment_opt {
                        let score_str = a
                            .global
                            .dimensions
                            .map(|scores| format!("{}/100", scores.stability))
                            .unwrap_or_default();
                        let dims_text = match a.global.dimensions {
                            Some(d) => format!(
                                "Reputation score {}/100 · Compatibility {} · Performance {} · Security {} · Sentiment {} · {} independent reports",
                                a.global.score.unwrap_or_default(),
                                d.compatibility,
                                d.performance,
                                d.security,
                                d.sentiment,
                                a.global.independent_reports
                            ),
                            None => "More independent outcome reports are needed for a score.".to_string(),
                        };
                        rows_out.push(IntelligenceRow {
                            instance_id: dev.instance_id.as_str().into(),
                            device_name: dev.display_name().into(),
                            driver_version: a.driver_version.as_str().into(),
                            provider_label: a.provider.label().into(),
                            global_score: score_str.into(),
                            confidence: a.global.confidence.label().into(),
                            personal_label: a.personal.state.label().into(),
                            personal_level: state_to_level(a.personal.state),
                            dimensions_text: dims_text.into(),
                            reasons_text: if a.personal.state == RecommendationState::InsufficientData {
                                Default::default()
                            } else {
                                a.personal.reasons.join("\n").into()
                            },
                            evidence_summary: intelligence_evidence_summary(&a).into(),
                            evidence_count: a.evidence.len() as i32,
                            source_label: if from_cache { "Local Cache" } else { "Live Server" }.into(),
                        });
                        map_out.insert(dev.instance_id.clone(), a);
                    }
                }
            }
            Err(e) => {
                err_msg = Some(e.to_string());
            }
        }

        rows_out.sort_by_key(|row| row.evidence_count == 0);
        let _ = slint::invoke_from_event_loop(move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            win.set_querying_intelligence(false);
            {
                let mut st = state.lock().unwrap();
                if st.intelligence_url != url || st.multi_monitor != multi_monitor || st.channel != channel {
                    return;
                }
                if st.latest_report.as_ref().map(|r| &r.scan_id) != Some(&report.scan_id) {
                    win.set_intelligence_status_text("Hardware was rescanned. Query Intelligence again for the current scan.".into());
                    return;
                }
                st.assessments = map_out;
            }
            let status = if live_hits > 0 {
                format!("Queried {live_hits} devices from {url} (and {cache_hits} from cache).")
            } else if cache_hits > 0 {
                format!("Server unreachable; loaded {cache_hits} cached assessments from local SQLite.")
            } else {
                format!(
                    "Unable to reach {url}: {}",
                    err_msg.unwrap_or_else(|| "no matching devices".to_string())
                )
            };
            win.set_intelligence_status_text(status.into());
            win.set_intelligence_rows(ModelRc::from(Rc::new(VecModel::from(rows_out))));
            reapply_filter(&win, &state);
            update_ram_indicator(&win);
        });
    });
}

fn trigger_verified_download(
    window: DriverAtlasWindow,
    state: Arc<Mutex<AppState>>,
    cancel_flag: Arc<AtomicBool>,
    req: DownloadRequest,
    title: String,
    instance_id: String,
    version: Option<DriverVersion>,
) {
    if window.get_downloading() || window.get_install_busy() {
        return;
    }

    cancel_flag.store(false, Ordering::Relaxed);
    window.set_downloading(true);

    let row_index = {
        let mut st = state.lock().unwrap();
        st.downloads.insert(
            0,
            DownloadRow {
                title: title.clone().into(),
                provider_label: req.provider.label().into(),
                status_label: "Downloading".into(),
                status_level: 3,
                progress_text: "Starting...".into(),
                sha256_hex: "".into(),
                sha256_status: "".into(),
                file_path: "".into(),
                device_instance_id: instance_id.into(),
                expected_version: version.map(|v| v.to_string()).unwrap_or_default().into(),
                ..Default::default()
            },
        );
        let model = ModelRc::from(Rc::new(VecModel::from(st.downloads.clone())));
        window.set_downloads(model);
        0usize
    };

    let weak = window.as_weak();
    std::thread::spawn(move || {
        let mut last_reported = 0u64;
        let weak_prog = weak.clone();
        let state_prog = Arc::clone(&state);

        let result = download_and_verify(&req, &cancel_flag, |p| {
            if p.bytes_downloaded - last_reported >= 256 * 1024 || Some(p.bytes_downloaded) == p.total_bytes {
                last_reported = p.bytes_downloaded;
                let text = match p.total_bytes {
                    Some(total) if total > 0 => format!(
                        "{:.1} / {:.1} MB",
                        p.bytes_downloaded as f64 / (1024.0 * 1024.0),
                        total as f64 / (1024.0 * 1024.0)
                    ),
                    _ => format!("{:.1} MB", p.bytes_downloaded as f64 / (1024.0 * 1024.0)),
                };
                let w = weak_prog.clone();
                let s = Arc::clone(&state_prog);
                let _ = slint::invoke_from_event_loop(move || {
                    let Some(win) = w.upgrade() else {
                        return;
                    };
                    let mut st = s.lock().unwrap();
                    if let Some(row) = st.downloads.get_mut(row_index) {
                        row.progress_text = text.into();
                    }
                    win.set_downloads(ModelRc::from(Rc::new(VecModel::from(st.downloads.clone()))));
                });
            }
        });

        let _ = slint::invoke_from_event_loop(move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            win.set_downloading(false);
            let mut st = state.lock().unwrap();
            if let Some(row) = st.downloads.get_mut(row_index) {
                match result {
                    Ok(res) => apply_download_result(row, res),
                    Err(e) => {
                        row.status_label = "Failed".into();
                        row.status_level = 2;
                        row.progress_text = format!("{e}").into();
                    }
                }
            }
            win.set_downloads(ModelRc::from(Rc::new(VecModel::from(st.downloads.clone()))));
            update_ram_indicator(&win);
        });
    });
}

fn apply_download_result(row: &mut DownloadRow, result: DownloadResult) {
    let (status, level) = match result.signature_status {
        SignatureStatus::VerifiedMicrosoft | SignatureStatus::VerifiedVendor => {
            ("Signature verified", 0)
        }
        SignatureStatus::Invalid => ("Signature check failed", 2),
        SignatureStatus::Unsigned => ("Unsigned", 1),
        SignatureStatus::CatalogSigned | SignatureStatus::Unknown => ("Signature unverified", 1),
    };
    row.status_label = status.into();
    row.status_level = level;
    row.progress_text =
        format!("{:.2} MB", result.bytes_written as f64 / (1024.0 * 1024.0)).into();
    row.sha256_status = match result.sha256_verified {
        Some(true) => "Matched expected hash",
        Some(false) => "Hash mismatch",
        None => "No expected hash available",
    }
    .into();
    row.sha256_hex = result.sha256_hex.into();
    row.file_path = result.file_path.to_string_lossy().as_ref().into();
    row.install_ready = matches!(result.signature_status, SignatureStatus::VerifiedVendor | SignatureStatus::VerifiedMicrosoft)
        && result.file_path.extension().and_then(|extension| extension.to_str()).is_some_and(|extension| extension.eq_ignore_ascii_case("cab"))
        && !row.device_instance_id.is_empty() && !row.expected_version.is_empty();
}

fn comparison_to_update_row(cmp: &VersionComparison) -> UpdateRow {
    let rec = cmp.recommended_candidate.as_ref();
    let latest = cmp.latest_candidate.as_ref();
    let size_label = rec
        .and_then(|c| c.size_bytes)
        .map(|b| format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)))
        .unwrap_or_default();

    UpdateRow {
        instance_id: cmp.device_instance_id.as_str().into(),
        device_name: cmp.device_name.as_str().into(),
        installed_version: cmp
            .installed_version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".to_string())
            .into(),
        recommended_version: rec
            .map(|c| c.version_raw.as_str())
            .unwrap_or("—")
            .into(),
        latest_version: latest
            .map(|c| c.version_raw.as_str())
            .unwrap_or("—")
            .into(),
        provider_label: rec.or(latest).map(|c| c.provider.label()).unwrap_or("—").into(),
        reviewable: cmp.update_candidate().is_some(),
        status_label: cmp.state.label().into(),
        status_level: state_to_level(cmp.state),
        reason: match cmp.rollback_candidate.as_ref() {
            Some(older) => format!("{} Older matching release: {} (verify before rollback).", cmp.reason, older.version_raw).into(),
            None => cmp.reason.as_str().into(),
        },
        size_label: size_label.into(),
    }
}

fn comparison_to_review(comparison: &VersionComparison) -> Option<UpdateReview> {
    let candidate = comparison.update_candidate()?;
    let match_description = match (candidate.provider, candidate.match_rank) {
        (ProviderId::Nvidia, _) => "NVIDIA lists this GPU model as supported for the package.",
        (_, Some(HwidMatchRank::ExactHardwareIdWithSubsys { .. })) => "Exact hardware ID match, including the subsystem ID.",
        (_, Some(HwidMatchRank::ExactHardwareId { .. })) => "Exact match to one of this device’s hardware IDs.",
        (_, Some(HwidMatchRank::CompatibleId { .. })) => "Matches a Windows compatible ID. This is a broader match than an exact hardware ID.",
        _ => "No exact hardware ID match is available.",
    };
    let matched_id = candidate.matched_hwid.as_deref().unwrap_or("");
    let has_download = candidate.download_url.is_some();
    let (checksum_note, unavailable_note) = if has_download {
        let note = if candidate.expected_sha256.is_some() {
            "DriverAtlas checks the Windows signature and compares SHA-256 with the published checksum."
        } else {
            "DriverAtlas checks the Windows signature and computes SHA-256. The source didn’t supply a checksum to compare."
        };
        (note, "")
    } else if candidate.provider == ProviderId::MicrosoftWua {
        ("", "Check Windows Update for this package. DriverAtlas doesn’t have a direct download link.")
    } else {
        ("", "This source didn’t provide a direct download for the package.")
    };
    Some(UpdateReview {
        instance_id: comparison.device_instance_id.as_str().into(),
        device_name: comparison.device_name.as_str().into(),
        installed_version: comparison.installed_version.map(|version| version.to_string()).unwrap_or_else(|| "Not detected".into()).into(),
        proposed_version: candidate.version_raw.as_str().into(),
        package_title: candidate.title.as_str().into(),
        provider_label: candidate.package_publisher.as_deref().map(|publisher| format!("{} · {}", candidate.provider.label(), publisher)).unwrap_or_else(|| candidate.provider.label().to_string()).into(),
        reason: comparison.reason.as_str().into(),
        match_description: match_description.into(),
        matched_id: matched_id.into(),
        checksum_note: checksum_note.into(),
        unavailable_note: unavailable_note.into(),
        status_label: comparison.state.label().into(),
        status_level: state_to_level(comparison.state),
        has_download,
    })
}

fn state_to_level(state: RecommendationState) -> i32 {
    match state {
        RecommendationState::UpToDate | RecommendationState::Recommended => 0,
        RecommendationState::OptionalUpdate
        | RecommendationState::UseCaution
        | RecommendationState::CheckIncomplete
        | RecommendationState::InsufficientData => 1,
        RecommendationState::Avoid
        | RecommendationState::Incompatible
        | RecommendationState::SecurityUpdate
        | RecommendationState::DeviceProblem
        | RecommendationState::MissingDriver => 2,
    }
}

fn apply_report_to_ui(
    window: &DriverAtlasWindow,
    state: &Arc<Mutex<AppState>>,
    report: &ScanReport,
) {
    window.set_os_summary(report.system_info.os_summary().as_str().into());
    window.set_hardware_summary(report.system_info.hardware_summary().as_str().into());
    let hvci_text = match report.system_info.hvci_enabled {
        Some(true) => "Memory Integrity (HVCI): Enabled",
        Some(false) => "Memory Integrity (HVCI): Disabled",
        None => "Memory Integrity (HVCI): Unknown",
    };
    window.set_hvci_summary(hvci_text.into());
    window.set_last_scan_summary(
        format!(
            "Last scan: {} ({} ms)",
            report.timestamp_utc, report.scan_duration_ms
        )
        .into(),
    );

    window.set_total_devices(report.summary.total_devices as i32);
    window.set_healthy_devices(report.summary.healthy_devices as i32);
    window.set_issue_devices(report.summary.problem_devices as i32);
    window.set_missing_devices(report.summary.missing_driver_devices as i32);
    window.set_oem_dch_count(report.summary.oem_dch_drivers as i32);

    let had_assessments = {
        let mut st = state.lock().unwrap();
        let had_assessments = !st.assessments.is_empty();
        st.latest_report = Some(report.clone());
        st.assessments.clear();
        st.comparisons.clear();
        had_assessments
    };
    window.set_updates(ModelRc::default());
    window.set_update_review(UpdateReview::default());
    window.set_available_updates_count(0);
    window.set_update_check_summary("".into());
    if had_assessments {
        window.set_intelligence_rows(ModelRc::default());
        window.set_intelligence_status_text("Hardware was rescanned. Query Intelligence again for the current scan.".into());
    }
    reapply_filter(window, state);
}

fn reapply_filter(window: &DriverAtlasWindow, state: &Arc<Mutex<AppState>>) {
    let mut st = state.lock().unwrap();
    let Some(report) = st.latest_report.clone() else {
        return;
    };
    let q = st.search_query.trim().to_ascii_lowercase();
    let filter_key = st.active_filter.as_str();
    let demo = st.demo_mode;
    let channel = st.channel;
    let to_row = |device: &DeviceRecord| {
        device_to_row(
            device,
            st.comparisons.get(&device.instance_id),
            st.assessments.get(&device.instance_id),
            demo,
            channel,
        )
    };
    let overview = report.devices.iter().take(12).map(to_row).collect::<Vec<_>>();

    let rows: Vec<DeviceRow> = report
        .devices
        .iter()
        .filter(|d| {
            let matches_chip = match filter_key {
                "issues" => {
                    d.has_problem || (d.driver_version.is_none() && d.inf_path.is_none())
                }
                "gpu" => d.class == DeviceClass::Gpu,
                "network" => matches!(d.class, DeviceClass::Network | DeviceClass::Bluetooth),
                "audio" => d.class == DeviceClass::Audio,
                "oem" => d.package_type == DriverPackageType::OemDch,
                _ => true,
            };
            if !matches_chip {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            d.display_name().to_ascii_lowercase().contains(&q)
                || d.class.label().to_ascii_lowercase().contains(&q)
                || d.driver_provider
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&q)
                || d.inf_path
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&q)
                || d.hardware_ids
                    .iter()
                    .any(|h| h.to_ascii_lowercase().contains(&q))
        })
        .map(to_row)
        .collect();

    window.set_overview_devices(ModelRc::from(Rc::new(VecModel::from(overview))));
    window.set_filtered_count(rows.len() as i32);
    let selection = window.get_current_device().instance_id;
    let selected_index = rows.iter().position(|row| row.instance_id == selection).unwrap_or(0);
    window.set_selected_device_index(selected_index as i32);
    window.set_current_device(rows.get(selected_index).cloned().unwrap_or_default());
    st.filtered_rows = rows.clone();
    let model = ModelRc::from(Rc::new(VecModel::from(rows)));
    window.set_devices(model);
}

fn device_to_row(
    dev: &DeviceRecord,
    comparison: Option<&VersionComparison>,
    assessment: Option<&ReputationAssessment>,
    demo_mode: bool,
    channel: RecommendationChannel,
) -> DeviceRow {
    let missing = dev.driver_version.is_none() && dev.inf_path.is_none();

    let (mut status_label, mut status_level) = if dev.problem_code == Some(22) {
        ("Disabled".to_string(), 2)
    } else if dev.has_problem || missing {
        if dev.problem_code == Some(28) || missing {
            ("Missing driver".to_string(), 2)
        } else {
            (format!("Problem ({})", dev.problem_code.unwrap_or(0)), 2)
        }
    } else if matches!(
        dev.signature_status,
        driveratlas_core::SignatureStatus::Unsigned | driveratlas_core::SignatureStatus::Invalid
    ) {
        ("Signature warning".to_string(), 1)
    } else {
        ("Detected".to_string(), 0)
    };

    let mut recommended_version = "—".to_string();
    let mut latest_version = "—".to_string();
    let mut reputation_label = "—".to_string();
    let mut demo_notes = String::new();
    let mut comparison_reason = String::new();
    let mut reviewable = false;
    let mut provider_label = String::new();

    if let Some(cmp) = comparison {
        comparison_reason = cmp.reason.clone();
        if dev.problem_code != Some(22) {
            status_label = cmp.state.label().to_string();
            status_level = state_to_level(cmp.state);
        }
        if let Some(rec) = &cmp.recommended_candidate {
            recommended_version = rec.version_raw.clone();
            provider_label = rec.provider.label().to_string();
        }
        reviewable = cmp.update_candidate().is_some();
        if let Some(latest) = &cmp.latest_candidate {
            latest_version = latest.version_raw.clone();
        }
    } else if let Some(a) = assessment.filter(|_| !dev.has_problem && !missing) {
        reputation_label = match a.global.score {
            Some(s) => format!("{s}/100 ({})", a.global.confidence.label()),
            None => format!("Insufficient data ({})", a.global.confidence.label()),
        };
        if !a.personal.reasons.is_empty() {
            comparison_reason = format!(
                "Intelligence ({}): {}",
                a.personal.state.label(),
                a.personal.reasons.join("; ")
            );
        }
        status_label = a.personal.state.label().to_string();
        status_level = state_to_level(a.personal.state);
    } else if demo_mode && !dev.has_problem && !missing {
        match dev.class {
            DeviceClass::Gpu => {
                recommended_version = match channel {
                    RecommendationChannel::Latest => "Latest (Mock)".to_string(),
                    _ => "Stable (Mock)".to_string(),
                };
                latest_version = "Mock vNext".to_string();
                reputation_label = "94 / 100 (High)".to_string();
                status_label = "Use caution (DEMO)".to_string();
                status_level = 1;
                demo_notes = "[DEMO / MOCK DATA] Global reputation: 94/100 (High confidence, 420 reports). Personal system note: Multi-monitor flicker reported on newer branch — Stable channel recommends proven release.".to_string();
            }
            DeviceClass::Network => {
                recommended_version = "Update (Mock)".to_string();
                latest_version = "Mock vNext".to_string();
                reputation_label = "91 / 100 (High)".to_string();
                status_label = "Recommended (DEMO)".to_string();
                status_level = 0;
                demo_notes = "[DEMO / MOCK DATA] Global reputation: 91/100. Fixes sleep/wake Wi-Fi drop reported in earlier build.".to_string();
            }
            _ => {
                reputation_label = "Insufficient data".to_string();
            }
        }
    }

    let compat_warning = if dev.package_type == DriverPackageType::OemDch {
        "OEM-customized DCH driver detected. Generic silicon vendor drivers may override OEM tuning or companion features.".to_string()
    } else {
        String::new()
    };

    let pci_summary = dev
        .primary_parsed_hwid
        .as_ref()
        .map(|p| {
            format!(
                "Bus: {} | VEN: {} | DEV: {} | SUBSYS: {}",
                if p.bus.is_empty() { "—" } else { &p.bus },
                p.vendor_id.as_deref().unwrap_or("—"),
                p.device_id.as_deref().unwrap_or("—"),
                p.subsys_id.as_deref().unwrap_or("—"),
            )
        })
        .unwrap_or_default();

    DeviceRow {
        instance_id: dev.instance_id.as_str().into(),
        name: dev.display_name().into(),
        class_label: dev.class.label().into(),
        installed_version: dev.formatted_version().into(),
        recommended_version: recommended_version.into(),
        latest_version: latest_version.into(),
        reputation_label: reputation_label.into(),
        status_label: status_label.into(),
        status_level,
        provider: dev.driver_provider.as_deref().unwrap_or("—").into(),
        driver_date: dev.driver_date.as_deref().unwrap_or("—").into(),
        inf_path: dev.inf_path.as_deref().unwrap_or("—").into(),
        extended_infs: dev.extended_infs.join(", ").into(),
        package_type: dev.package_type.label().into(),
        signature_status: dev.signature_status.label().into(),
        manufacturer: if dev.manufacturer.is_empty() {
            "—".into()
        } else {
            dev.manufacturer.as_str().into()
        },
        hardware_ids: dev.hardware_ids.join("\n").into(),
        compatible_ids: dev.compatible_ids.join("\n").into(),
        pci_summary: pci_summary.into(),
        problem_detail: dev.problem_description.as_deref().unwrap_or(if missing { "No installed driver was detected." } else { "" }).into(),
        problem_action: match dev.problem_code {
            Some(22) => "If you need this device, enable it in Windows Device Manager. A driver update won’t enable it.",
            Some(14) => "Restart Windows to finish setting up this device, then rescan.",
            Some(28) => "Check for an update that supplies a compatible driver for this device.",
            Some(10 | 31 | 37 | 39) => "Open the device’s properties in Windows Device Manager. A compatible driver update or reinstall may help.",
            _ if missing => "Check for an update that supplies a compatible driver for this device.",
            _ if dev.has_problem => "Open the device’s properties in Windows Device Manager for more details before changing its driver.",
            _ => "",
        }.into(),
        needs_driver: dev.problem_code != Some(22) && (dev.problem_code == Some(28) || missing),
        compat_warning: compat_warning.into(),
        demo_notes: demo_notes.into(),
        comparison_reason: comparison_reason.into(),
        reviewable,
        provider_label: provider_label.into(),
    }
}

fn refresh_history(window: &DriverAtlasWindow, db_path: &std::path::Path) {
    let Ok(store) = LocalStore::open(db_path) else {
        return;
    };
    let Ok(entries) = store.list_scans(25) else {
        return;
    };
    let rows: Vec<HistoryRow> = entries
        .into_iter()
        .map(|e| HistoryRow {
            scan_id: e.scan_id.into(),
            timestamp: e.timestamp_utc.into(),
            duration: format!("{} ms", e.scan_duration_ms).into(),
            devices: e.summary.total_devices as i32,
            issues: e.summary.problem_devices as i32,
        })
        .collect();
    window.set_history_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
}

fn update_ram_indicator(window: &DriverAtlasWindow) {
    if let Some(bytes) = current_process_working_set_bytes() {
        let mb = bytes as f64 / (1024.0 * 1024.0);
        window.set_process_ram_text(format!("{mb:.1} MB").into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_layout_renders_at_multiple_sizes_and_scale_factors() {
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::{Platform, PlatformError, WindowAdapter, WindowEvent};
        struct SnapshotPlatform(Rc<MinimalSoftwareWindow>);
        impl Platform for SnapshotPlatform {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
                Ok(self.0.clone())
            }
        }
        let adapter = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(SnapshotPlatform(adapter.clone()))).unwrap();
        let ui = DriverAtlasWindow::new().unwrap();
        ui.show().unwrap();
        let target = std::env::var_os("DRIVERATLAS_QA_DIR").map(std::path::PathBuf::from);
        if let Some(path) = &target { std::fs::create_dir_all(path).unwrap(); }
        ui.set_last_scan_summary("Last scan: QA fixture".into());
        ui.set_os_summary("Windows 11 · Build 26300".into());
        ui.set_hardware_summary("QA hardware fixture".into());
        ui.set_total_devices(2);
        ui.set_healthy_devices(1);
        ui.set_issue_devices(1);
        let device = DeviceRow { instance_id: "qa-device".into(), name: "AMD Radeon RX 7900 XTX".into(),
            installed_version: "32.0.32031.5009".into(), class_label: "Display / GPU".into(),
            status_label: "Detected".into(), ..Default::default() };
        ui.set_overview_devices(ModelRc::from(Rc::new(VecModel::from(vec![device.clone()]))));
        ui.set_devices(ModelRc::from(Rc::new(VecModel::from(vec![device.clone()]))));
        ui.set_current_device(device);
        ui.set_filtered_count(1);
        ui.set_update_check_summary("Update source unavailable. Try again.".into());
        ui.set_downloads(ModelRc::from(Rc::new(VecModel::from(vec![DownloadRow {
            title: "QA sample driver".into(), status_label: "Checksum mismatch".into(),
            status_level: 2, sha256_status: "Verification failed".into(), ..Default::default()
        }]))));
        for (width, height, scale, dark, large) in [
            (1030, 680, 1.0, false, true),
            (1440, 900, 1.25, true, true),
            (1920, 1080, 1.5, false, false),
        ] {
            ui.window().dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: scale });
            adapter.set_size(slint::LogicalSize::new(width as f32 / scale, height as f32 / scale));
            ui.set_dark_mode(dark);
            ui.set_large_text(large);
            slint::platform::update_timers_and_animations();
            for tab in [0, 1, 2, 4, 5, 6, 7] {
                ui.set_active_tab(tab);
                render_qa_snapshot(&adapter, width, height, target.as_deref(), &format!("{width}-tab-{tab}"));
            }
            ui.set_active_tab(3);
            ui.set_intelligence_server_url("https://example.invalid".into());
            for (screen, status) in [("empty", "Ready to query"), ("error", "Server unavailable. Retry the request.")] {
                ui.set_intelligence_status_text(status.into());
                ui.set_intelligence_rows(ModelRc::default());
                render_qa_snapshot(&adapter, width, height, target.as_deref(), &format!("{width}-{screen}"));
            }
            ui.set_intelligence_rows(ModelRc::from(Rc::new(VecModel::from(vec![IntelligenceRow {
                instance_id: "qa-device".into(),
                device_name: "AMD Radeon RX 7900 XTX".into(),
                driver_version: "32.0.32031.5009".into(),
                provider_label: "AMD".into(),
                personal_label: "Insufficient data".into(),
                evidence_count: 1,
                evidence_summary: "1 community report".into(),
                ..Default::default()
            }]))));
            slint::platform::update_timers_and_animations();
            ui.set_feedback_device("qa-device".into());
            ui.set_feedback_title("AMD Radeon RX 7900 XTX · 32.0.32031.5009".into());
            ui.set_feedback_preview(feedback_preview_text("https://example.invalid", &FeedbackSubmission {
                contributor_id: "0123456789abcdef0123456789abcdef".into(), provider: ProviderId::Amd,
                driver_version: "32.0.32031.5009".into(), vendor_id: "1002".into(), device_id: "744C".into(),
                subsys_id: Some("05061043".into()), hardware_revision: Some("C8".into()), os_build: "26300".into(),
                outcome: FeedbackOutcome::WorkingNormally, rollback_to: None,
            }).into());
            ui.set_feedback_status("Feedback was not accepted. You can retry or change your selection.".into());
            render_qa_snapshot(&adapter, width, height, target.as_deref(), &format!("{width}-feedback"));
            ui.set_feedback_device("".into());
        }
    }

    fn render_qa_snapshot(
        adapter: &slint::platform::software_renderer::MinimalSoftwareWindow,
        width: u32, height: u32, target: Option<&std::path::Path>, name: &str,
    ) {
        use slint::platform::WindowAdapter;
        adapter.request_redraw();
        let mut pixels = vec![slint::Rgb8Pixel::default(); (width * height) as usize];
        assert!(adapter.draw_if_needed(|renderer| { renderer.render(&mut pixels, width as usize); }));
        assert!(pixels.iter().any(|pixel| *pixel != pixels[0]), "Expected rendered UI content");
        if let Some(folder) = target {
            let mut bytes = format!("P6\n{width} {height}\n255\n").into_bytes();
            for pixel in pixels { bytes.extend_from_slice(&[pixel.r, pixel.g, pixel.b]); }
            std::fs::write(folder.join(format!("{name}.ppm")), bytes).unwrap();
        }
    }

    #[test]
    fn evidence_sources_accept_https_links_without_credentials() {
        let release_notes = "https://vendor.example/release-notes.pdf#page=23";
        assert_eq!(evidence_source_url(release_notes).unwrap().as_str(), release_notes);
        assert!(evidence_source_url("file:///C:/release-notes.pdf").is_none());
        assert!(evidence_source_url("https://user@vendor.example").is_none());
    }

    #[test]
    fn download_row_reports_signature_and_checksum_separately() {
        for (signature_status, sha256_verified, expected_label, expected_level, expected_hash) in [
            (
                SignatureStatus::VerifiedVendor,
                None,
                "Signature verified",
                0,
                "No expected hash available",
            ),
            (
                SignatureStatus::Invalid,
                Some(true),
                "Signature check failed",
                2,
                "Matched expected hash",
            ),
            (
                SignatureStatus::Unsigned,
                None,
                "Unsigned",
                1,
                "No expected hash available",
            ),
            (
                SignatureStatus::Unknown,
                None,
                "Signature unverified",
                1,
                "No expected hash available",
            ),
        ] {
            let mut row = DownloadRow::default();
            apply_download_result(
                &mut row,
                DownloadResult {
                    file_path: "driver.exe".into(),
                    bytes_written: 100,
                    sha256_hex: "test-digest".into(),
                    sha256_verified,
                    signature_status,
                },
            );

            assert_eq!(row.status_label.as_str(), expected_label);
            assert_eq!(row.status_level, expected_level);
            assert_eq!(row.sha256_status.as_str(), expected_hash);
        }
    }
}
