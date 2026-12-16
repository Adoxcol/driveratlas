#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use clap::Parser;
use driveratlas_core::{DeviceClass, DeviceRecord, DriverPackageType, RecommendationChannel, ScanReport};
use driveratlas_storage::{LocalStore, default_db_path};
use driveratlas_win_hw::{
    HardwareScanner, ScanOptions, WindowsHardwareScanner, current_process_working_set_bytes,
};
use slint::{ModelRc, VecModel};
use std::rc::Rc;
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
    filtered_rows: Vec<DeviceRow>,
    search_query: String,
    channel: RecommendationChannel,
    demo_mode: bool,
}

fn main() -> Result<(), slint::PlatformError> {
    let args = DesktopArgs::parse();
    let db_path = default_db_path();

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

    let state = Arc::new(Mutex::new(AppState {
        latest_report: cached_report.clone(),
        filtered_rows: Vec::new(),
        search_query: String::new(),
        channel: initial_channel,
        demo_mode: args.demo,
    }));

    if let Some(report) = &cached_report {
        apply_report_to_ui(&window, &state, report);
    }
    refresh_history(&window, &db_path);
    update_ram_indicator(&window);

    // Wire callbacks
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

    {
        let db = db_path.clone();
        window.on_theme_toggled(move |dark| {
            if let Ok(store) = LocalStore::open(&db) {
                let _ = store.set_setting("theme", if dark { "dark" } else { "light" });
            }
        });
    }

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

    // Trigger live native scan asynchronously on startup so UI opens immediately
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
    let Some(report) = &st.latest_report else {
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
        .map(|d| device_to_row(d, demo, channel))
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
    demo_mode: bool,
    channel: RecommendationChannel,
) -> DeviceRow {
    let missing = dev.driver_version.is_none() && dev.inf_path.is_none();

    let (mut status_label, mut status_level) = if dev.has_problem || missing {
        if dev.problem_code == Some(28) || missing {
            ("Missing driver".to_string(), 2)
        } else {
            (
                format!("Problem ({})", dev.problem_code.unwrap_or(0)),
                2,
            )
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

    if demo_mode && !dev.has_problem && !missing {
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
