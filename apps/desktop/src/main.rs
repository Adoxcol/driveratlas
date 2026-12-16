#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use clap::Parser;
use driveratlas_core::{
    DeviceClass, DeviceRecord, DriverPackageType, ProviderId, RecommendationChannel,
    RecommendationState, ScanReport, VersionComparison,
};
use driveratlas_providers::downloader::{
    DownloadRequest, default_downloads_dir, download_and_verify,
};
use driveratlas_providers::registry::ProviderRegistry;
use driveratlas_storage::{LocalStore, default_db_path};
use driveratlas_win_hw::{
    HardwareScanner, ScanOptions, WindowsHardwareScanner, current_process_working_set_bytes,
};
use slint::{ModelRc, VecModel};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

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
    filtered_rows: Vec<DeviceRow>,
    downloads: Vec<DownloadRow>,
    search_query: String,
    channel: RecommendationChannel,
    demo_mode: bool,
}

fn main() -> Result<(), slint::PlatformError> {
    let args = DesktopArgs::parse();
    let db_path = default_db_path();
    let dl_dir = default_downloads_dir();

    let mut initial_dark = true;
    let mut initial_channel = RecommendationChannel::Stable;
    let mut cached_report = None;

    if let Ok(store) = LocalStore::open(&db_path) {
        if let Ok(Some(theme)) = store.get_setting("theme") {
            initial_dark = theme != "light";
        }
        if let Ok(Some(ch)) = store.get_setting("channel") {
            initial_channel = RecommendationChannel::from_label(&ch);
        }
        cached_report = store.latest_scan().ok().flatten();
    }

    let window = DriverAtlasWindow::new()?;
    window.set_dark_mode(initial_dark);
    window.set_demo_mode(args.demo);
    window.set_selected_channel(initial_channel.label().into());
    window.set_db_path_text(db_path.to_string_lossy().as_ref().into());
    window.set_downloads_dir_text(dl_dir.to_string_lossy().as_ref().into());

    let state = Arc::new(Mutex::new(AppState {
        latest_report: cached_report.clone(),
        comparisons: HashMap::new(),
        filtered_rows: Vec::new(),
        downloads: Vec::new(),
        search_query: String::new(),
        channel: initial_channel,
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

    // Verified Download callback
    {
        let weak = window.as_weak();
        let state_ref = Arc::clone(&state);
        let cancel_ref = Arc::clone(&cancel_download);
        let target_dir = dl_dir.clone();
        window.on_download_requested(move |provider_slug, url, title| {
            if let Some(win) = weak.upgrade() {
                trigger_verified_download(
                    win,
                    Arc::clone(&state_ref),
                    Arc::clone(&cancel_ref),
                    provider_slug.to_string(),
                    url.to_string(),
                    title.to_string(),
                    target_dir.clone(),
                );
            }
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
                state_ref.lock().unwrap().channel = channel;
                reapply_filter(&win, &state_ref);
            }
        });
    }

    // Light/Dark theme toggle
    {
        let db = db_path.clone();
        window.on_theme_toggled(move |dark| {
            if let Ok(store) = LocalStore::open(&db) {
                let _ = store.set_setting("theme", if dark { "dark" } else { "light" });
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

fn trigger_background_scan(
    window: DriverAtlasWindow,
    state: Arc<Mutex<AppState>>,
    db_path: std::path::PathBuf,
) {
    if window.get_scanning() {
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
    if window.get_checking_updates() {
        return;
    }
    let (report, channel) = {
        let st = state.lock().unwrap();
        let Some(ref r) = st.latest_report else {
            return;
        };
        (r.clone(), st.channel)
    };

    window.set_checking_updates(true);
    window.set_update_check_summary("Querying local WUA cache and official NVIDIA, Intel, and Microsoft Update Catalog endpoints...".into());
    let weak = window.as_weak();

    std::thread::spawn(move || {
        let registry = ProviderRegistry::new(true);
        let discovery = registry.check_scan(&report, channel, None);

        let _ = slint::invoke_from_event_loop(move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            win.set_checking_updates(false);

            let mut update_rows = Vec::new();
            let mut actionable_count = 0i32;

            {
                let mut st = state.lock().unwrap();
                st.comparisons.clear();
                for cmp in discovery.comparisons {
                    if matches!(
                        cmp.state,
                        RecommendationState::Recommended
                            | RecommendationState::SecurityUpdate
                            | RecommendationState::UseCaution
                            | RecommendationState::MissingDriver
                    ) {
                        actionable_count += 1;
                    }
                    update_rows.push(comparison_to_update_row(&cmp));
                    st.comparisons.insert(cmp.device_instance_id.clone(), cmp);
                }
            }

            let checked_count = update_rows.len();
            let summary = if discovery.warnings.is_empty() {
                format!(
                    "Checked {checked_count} key hardware devices · {actionable_count} actionable items."
                )
            } else {
                format!(
                    "Checked {checked_count} devices ({actionable_count} actionable). Warnings: {}",
                    discovery.warnings.join("; ")
                )
            };

            win.set_available_updates_count(actionable_count);
            win.set_update_check_summary(summary.into());
            win.set_updates(ModelRc::from(Rc::new(VecModel::from(update_rows))));
            reapply_filter(&win, &state);
            update_ram_indicator(&win);
        });
    });
}

fn trigger_verified_download(
    window: DriverAtlasWindow,
    state: Arc<Mutex<AppState>>,
    cancel_flag: Arc<AtomicBool>,
    provider_slug: String,
    url: String,
    title: String,
    target_dir: std::path::PathBuf,
) {
    if window.get_downloading() {
        return;
    }
    let Some(provider_id) = provider_from_slug(&provider_slug) else {
        return;
    };

    cancel_flag.store(false, Ordering::Relaxed);
    window.set_downloading(true);

    let row_index = {
        let mut st = state.lock().unwrap();
        st.downloads.insert(
            0,
            DownloadRow {
                title: title.clone().into(),
                provider_label: provider_id.label().into(),
                status_label: "Downloading".into(),
                status_level: 3,
                progress_text: "Starting...".into(),
                sha256_hex: "".into(),
                signature_status: "Pending".into(),
                file_path: "".into(),
            },
        );
        let model = ModelRc::from(Rc::new(VecModel::from(st.downloads.clone())));
        window.set_downloads(model);
        0usize
    };

    let weak = window.as_weak();
    std::thread::spawn(move || {
        let req = DownloadRequest {
            provider: provider_id,
            url,
            target_dir,
            filename_override: None,
            expected_sha256: None,
        };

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
                    Ok(res) => {
                        row.status_label = "Verified".into();
                        row.status_level = 0;
                        row.progress_text =
                            format!("{:.2} MB", res.bytes_written as f64 / (1024.0 * 1024.0)).into();
                        row.sha256_hex = res.sha256_hex.into();
                        row.signature_status = res.signature_status.label().into();
                        row.file_path = res.file_path.to_string_lossy().as_ref().into();
                    }
                    Err(e) => {
                        row.status_label = "Failed".into();
                        row.status_level = 2;
                        row.progress_text = format!("{e}").into();
                        row.signature_status = "Not verified".into();
                    }
                }
            }
            win.set_downloads(ModelRc::from(Rc::new(VecModel::from(st.downloads.clone()))));
            update_ram_indicator(&win);
        });
    });
}

fn provider_from_slug(slug: &str) -> Option<ProviderId> {
    match slug {
        "nvidia" => Some(ProviderId::Nvidia),
        "intel" => Some(ProviderId::Intel),
        "ms-catalog" => Some(ProviderId::MicrosoftCatalog),
        "wua" => Some(ProviderId::MicrosoftWua),
        "dell" => Some(ProviderId::Dell),
        "lenovo" => Some(ProviderId::Lenovo),
        _ => None,
    }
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
        provider_label: rec.map(|c| c.provider.label()).unwrap_or("—").into(),
        provider_slug: rec.map(|c| c.provider.slug()).unwrap_or("").into(),
        download_url: rec
            .and_then(|c| c.download_url.as_deref())
            .unwrap_or("")
            .into(),
        status_label: cmp.state.label().into(),
        status_level: state_to_level(cmp.state),
        reason: cmp.reason.as_str().into(),
        size_label: size_label.into(),
    }
}

fn state_to_level(state: RecommendationState) -> i32 {
    match state {
        RecommendationState::UpToDate | RecommendationState::Recommended => 0,
        RecommendationState::OptionalUpdate
        | RecommendationState::UseCaution
        | RecommendationState::InsufficientData => 1,
        RecommendationState::Avoid
        | RecommendationState::Incompatible
        | RecommendationState::SecurityUpdate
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

    state.lock().unwrap().latest_report = Some(report.clone());
    reapply_filter(window, state);
}

fn reapply_filter(window: &DriverAtlasWindow, state: &Arc<Mutex<AppState>>) {
    let mut st = state.lock().unwrap();
    let Some(report) = st.latest_report.clone() else {
        return;
    };
    let q = st.search_query.trim().to_ascii_lowercase();
    let demo = st.demo_mode;
    let channel = st.channel;

    let rows: Vec<DeviceRow> = report
        .devices
        .iter()
        .filter(|d| {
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
        .map(|d| device_to_row(d, st.comparisons.get(&d.instance_id), demo, channel))
        .collect();

    if let Some(first) = rows.first() {
        window.set_current_device(first.clone());
        window.set_selected_device_index(0);
    }
    st.filtered_rows = rows.clone();
    let model = ModelRc::from(Rc::new(VecModel::from(rows)));
    window.set_devices(model);
}

fn device_to_row(
    dev: &DeviceRecord,
    comparison: Option<&VersionComparison>,
    demo_mode: bool,
    channel: RecommendationChannel,
) -> DeviceRow {
    let missing = dev.driver_version.is_none() && dev.inf_path.is_none();

    let (mut status_label, mut status_level) = if dev.has_problem || missing {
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
    let mut download_url = String::new();
    let mut provider_slug = String::new();
    let mut provider_label = String::new();

    if let Some(cmp) = comparison {
        comparison_reason = cmp.reason.clone();
        status_label = cmp.state.label().to_string();
        status_level = state_to_level(cmp.state);
        if let Some(rec) = &cmp.recommended_candidate {
            recommended_version = rec.version_raw.clone();
            provider_slug = rec.provider.slug().to_string();
            provider_label = rec.provider.label().to_string();
            if let Some(url) = &rec.download_url {
                download_url = url.clone();
            }
        }
        if let Some(latest) = &cmp.latest_candidate {
            latest_version = latest.version_raw.clone();
        }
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
        problem_detail: dev.problem_description.as_deref().unwrap_or("").into(),
        compat_warning: compat_warning.into(),
        demo_notes: demo_notes.into(),
        comparison_reason: comparison_reason.into(),
        download_url: download_url.into(),
        provider_slug: provider_slug.into(),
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
