use clap::{Parser, Subcommand};
use driveratlas_core::{DeviceClass, DriverVersion, ProviderId, RecommendationChannel};
use driveratlas_providers::backup::{default_backup_dir, export_driver_backup, verify_backup, restore_backup_to_store};
use driveratlas_providers::downloader::{DownloadRequest, default_downloads_dir, download_and_verify};
use driveratlas_providers::intelligence_client::{
    IntelligenceClient, IntelligenceQueryPayload, infer_device_provider_id, check_update_reputation,
};
use driveratlas_providers::registry::ProviderRegistry;
use driveratlas_providers::installation::{InstallRequest, install_driver, rollback_selected_device};
use driveratlas_reputation::{HardwareProfile, ReputationAssessment};
use driveratlas_storage::{LocalStore, default_db_path};
use driveratlas_win_hw::{
    HardwareScanner, ScanOptions, WindowsHardwareScanner, collect_system_info,
    current_process_working_set_bytes,
};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

#[derive(Parser)]
#[command(
    name = "driveratlas",
    version,
    about = "DriverAtlas — The right driver. Not just the latest."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan native Windows hardware and installed drivers
    Scan {
        /// Output full scan report as JSON
        #[arg(long)]
        json: bool,
        /// Save the scan snapshot to the local SQLite database
        #[arg(long)]
        save: bool,
        /// Show only devices with problems or missing drivers
        #[arg(long)]
        problems_only: bool,
        /// Include virtual/root software devices
        #[arg(long)]
        all: bool,
    },
    /// Show OS, SMBIOS OEM/motherboard, HVCI, and database info
    Info,
    /// List saved scan snapshots from local SQLite
    History {
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Run reproducible hardware detection & memory benchmarks
    Bench {
        #[arg(long, default_value_t = 5)]
        iterations: usize,
    },
    /// Discover compatible driver updates from WUA and official vendor providers
    Check {
        /// Filter by device name, class, or hardware ID substring
        #[arg(long)]
        device: Option<String>,
        /// Offline mode: query only local WUA cache without online HTTP calls
        #[arg(long)]
        offline: bool,
        /// Recommendation channel (Stable, Gaming, Latest, Security, Custom)
        #[arg(long, default_value = "Stable")]
        channel: String,
        /// Optional Intelligence server to check proposed driver evidence
        #[arg(long)]
        server: Option<String>,
        /// Output comparison results as JSON
        #[arg(long)]
        json: bool,
    },
    /// Download a driver package from an allowlisted official URL and verify SHA-256 + Authenticode
    Download {
        /// Provider slug (nvidia, intel, amd, realtek, ms-catalog, dell, lenovo)
        #[arg(long)]
        provider: String,
        /// Official HTTPS download URL
        #[arg(long)]
        url: String,
        /// Optional expected SHA-256 hex digest
        #[arg(long)]
        sha256: Option<String>,
        /// Optional target directory (defaults to %LOCALAPPDATA%\DriverAtlas\downloads)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Export Windows Driver Store packages into a new verified backup directory
    Backup {
        #[arg(long)]
        out: Option<PathBuf>,
        /// Export only this published OEM INF (for example oem42.inf)
        #[arg(long)]
        inf: Option<String>,
    },
    /// Verify a backup and optionally restore signed packages to the Driver Store
    Restore {
        #[arg(long)]
        backup: PathBuf,
        /// Stage the verified packages in the Driver Store; default is verification only
        #[arg(long)]
        apply: bool,
    },
    /// Preview or explicitly install a signed CAB/INF on one exact device instance
    Install {
        #[arg(long)]
        device: String,
        #[arg(long)]
        package: PathBuf,
        /// Expected Windows four-part driver version
        #[arg(long)]
        version: String,
        /// Required SHA-256 for a signed CAB; optional for local signed INF
        #[arg(long)]
        sha256: Option<String>,
        /// New backup directory (defaults to a timestamped DriverAtlas backup)
        #[arg(long)]
        backup: Option<PathBuf>,
        /// Explicitly authorize device installation after validation and backup
        #[arg(long)]
        apply: bool,
    },
    /// Recover one exact previous driver from an integrity-verified backup
    Recover {
        #[arg(long)]
        device: String,
        #[arg(long)]
        backup: PathBuf,
        /// Exact previous Windows driver version
        #[arg(long)]
        version: String,
        /// Destination for a safeguard backup of the current Driver Store
        #[arg(long)]
        safeguard: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
    },
    /// Preview or roll back a specific device using Windows' retained prior driver
    Rollback {
        #[arg(long)]
        device: String,
        #[arg(long)]
        backup: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
    },
    /// Query a DriverAtlas Intelligence Server for reputation scores and hardware-specific advisories
    Intelligence {
        /// Intelligence server base URL (e.g. http://127.0.0.1:8787 or https://...)
        #[arg(long)]
        server: String,
        /// Filter by device name, class, or hardware ID substring
        #[arg(long)]
        device: Option<String>,
        /// Recommendation channel (Stable, Gaming, Latest, Security, Custom)
        #[arg(long, default_value = "Stable")]
        channel: String,
        /// Indicate multi-monitor setup for hardware-specific display compatibility checks
        #[arg(long)]
        multi_monitor: bool,
        /// Output assessments as JSON
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            json,
            save,
            problems_only,
            all,
        } => {
            let scanner = WindowsHardwareScanner;
            let opts = ScanOptions {
                include_all_virtual: all,
                verify_signatures: true,
            };
            let mut report = match scanner.scan(opts) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Scan failed: {e}");
                    std::process::exit(1);
                }
            };

            if save {
                let db_path = default_db_path();
                match LocalStore::open(&db_path).and_then(|mut s| s.save_scan(&report)) {
                    Ok(()) => {
                        if !json {
                            eprintln!("Saved scan {} to {}", report.scan_id, db_path.display());
                        }
                    }
                    Err(e) => eprintln!("Warning: failed to save scan to SQLite: {e}"),
                }
            }

            if problems_only {
                report
                    .devices
                    .retain(|d| d.has_problem || (d.driver_version.is_none() && d.inf_path.is_none()));
            }

            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(out) => println!("{out}"),
                    Err(e) => {
                        eprintln!("JSON serialization error: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                println!(
                    "System: {} | {} | Scan: {} ms",
                    report.system_info.os_summary(),
                    report.system_info.hardware_summary(),
                    report.scan_duration_ms
                );
                println!(
                    "Summary: {} devices | {} healthy | {} issues | {} missing | {} OEM DCH",
                    report.summary.total_devices,
                    report.summary.healthy_devices,
                    report.summary.problem_devices,
                    report.summary.missing_driver_devices,
                    report.summary.oem_dch_drivers
                );
                println!();
                println!(
                    "{:<42} {:<16} {:<24} {:<18} {:<14} {}",
                    "DEVICE", "CLASS", "VERSION", "PROVIDER", "PACKAGE", "STATUS"
                );
                println!("{}", "-".repeat(130));
                for dev in &report.devices {
                    let name = truncate(dev.display_name(), 40);
                    let cls = truncate(dev.class.label(), 14);
                    let ver = truncate(&dev.formatted_version(), 22);
                    let prov = truncate(dev.driver_provider.as_deref().unwrap_or("—"), 16);
                    let pkg = truncate(dev.package_type.label(), 12);
                    let status = if let Some(code) = dev.problem_code {
                        format!("Problem (Code {code})")
                    } else if dev.driver_version.is_none() && dev.inf_path.is_none() {
                        "Missing driver".to_string()
                    } else {
                        dev.signature_status.label().to_string()
                    };
                    println!(
                        "{:<42} {:<16} {:<24} {:<18} {:<14} {}",
                        name, cls, ver, prov, pkg, status
                    );
                }
            }
        }
        Commands::Info => {
            let info = collect_system_info();
            let db_path = default_db_path();
            println!("OS:           {}", info.os_summary());
            println!("Architecture: {}", info.architecture);
            println!(
                "System OEM:   {} {}",
                info.system_manufacturer, info.system_product
            );
            println!(
                "Baseboard:    {} {}",
                info.baseboard_manufacturer, info.baseboard_product
            );
            println!("OEM System:   {}", info.is_oem_system);
            println!(
                "HVCI / Core Isolation: {}",
                match info.hvci_enabled {
                    Some(true) => "Enabled",
                    Some(false) => "Disabled",
                    None => "Unknown",
                }
            );
            println!("Local DB:     {}", db_path.display());
        }
        Commands::History { limit } => {
            let db_path = default_db_path();
            let store = match LocalStore::open(&db_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to open {}: {e}", db_path.display());
                    std::process::exit(1);
                }
            };
            let entries = match store.list_scans(limit) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Failed to query scan history: {e}");
                    std::process::exit(1);
                }
            };
            if entries.is_empty() {
                println!("No saved scans in {}", db_path.display());
            } else {
                println!(
                    "{:<18} {:<22} {:<10} {:<10} {}",
                    "SCAN ID", "TIMESTAMP (UTC)", "DURATION", "DEVICES", "ISSUES"
                );
                for entry in entries {
                    println!(
                        "{:<18} {:<22} {:<10} {:<10} {}",
                        entry.scan_id,
                        entry.timestamp_utc,
                        format!("{} ms", entry.scan_duration_ms),
                        entry.summary.total_devices,
                        entry.summary.problem_devices
                    );
                }
            }
        }
        Commands::Bench { iterations } => {
            let n = iterations.max(1);
            let scanner = WindowsHardwareScanner;
            let mut durations = Vec::with_capacity(n);
            let mut last_count = 0usize;

            for i in 0..n {
                let report = scanner
                    .scan(ScanOptions::default())
                    .expect("benchmark scan failed");
                durations.push(report.scan_duration_ms);
                last_count = report.devices.len();
                println!(
                    "Iteration {}/{}: {} ms ({} devices)",
                    i + 1,
                    n,
                    report.scan_duration_ms,
                    last_count
                );
            }

            durations.sort_unstable();
            let min = durations[0];
            let max = durations[durations.len() - 1];
            let median = durations[durations.len() / 2];
            let private_mb = current_process_working_set_bytes()
                .map(|b| format!("{:.2} MB", b as f64 / (1024.0 * 1024.0)))
                .unwrap_or_else(|| "N/A".to_string());

            println!();
            println!("--- Benchmark Summary ---");
            println!("Devices enumerated: {last_count}");
            println!("Scan min / median / max: {min} ms / {median} ms / {max} ms");
            println!("Process Private Usage:   {private_mb}");
        }
        Commands::Check {
            device,
            offline,
            channel,
            server,
            json,
        } => {
            let scanner = WindowsHardwareScanner;
            let report = match scanner.scan(ScanOptions::default()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Scan failed: {e}");
                    std::process::exit(1);
                }
            };
            let rec_channel = RecommendationChannel::from_label(&channel);
            let registry = ProviderRegistry::new(!offline);
            let mut discovery = registry.check_scan(&report, rec_channel, device.as_deref());
            if !offline && let Some(url) = server {
                match IntelligenceClient::new(&url) {
                    Ok(client) => {
                        for cmp in &mut discovery.comparisons {
                            if let Some(dev) = report.devices.iter().find(|dev| dev.instance_id == cmp.device_instance_id) {
                                if let Err(error) = check_update_reputation(&client, dev, &report.system_info, rec_channel, None, cmp) {
                                    discovery.warnings.push(format!("Intelligence update check incomplete: {error}"));
                                    break;
                                }
                            }
                        }
                    }
                    Err(error) => discovery.warnings.push(format!("Intelligence update check unavailable: {error}")),
                }
            }

            if json {
                match serde_json::to_string_pretty(&discovery) {
                    Ok(out) => println!("{out}"),
                    Err(e) => {
                        eprintln!("JSON serialization error: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                for w in &discovery.warnings {
                    eprintln!("Warning: {w}");
                }
                println!(
                    "{:<40} {:<20} {:<18} {:<18} {:<22} {}",
                    "DEVICE", "INSTALLED", "RECOMMENDED", "LATEST", "PROVIDER", "STATUS"
                );
                println!("{}", "-".repeat(134));
                for cmp in &discovery.comparisons {
                    let dev = truncate(&cmp.device_name, 38);
                    let inst = cmp
                        .installed_version
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".to_string());
                    let rec = cmp
                        .recommended_candidate
                        .as_ref()
                        .map(|c| c.version_raw.clone())
                        .unwrap_or_else(|| "—".to_string());
                    let latest = cmp
                        .latest_candidate
                        .as_ref()
                        .map(|c| c.version_raw.clone())
                        .unwrap_or_else(|| "—".to_string());
                    let prov = cmp
                        .recommended_candidate
                        .as_ref()
                        .map(|c| c.provider.label().to_string())
                        .unwrap_or_else(|| "—".to_string());
                    println!(
                        "{:<40} {:<20} {:<18} {:<18} {:<22} {}",
                        dev,
                        truncate(&inst, 18),
                        truncate(&rec, 16),
                        truncate(&latest, 16),
                        truncate(&prov, 20),
                        cmp.state.label()
                    );
                    if let Some(older) = &cmp.rollback_candidate {
                        println!("  Older matching release: {} (verify before rollback)", older.version_raw);
                    }
                }
            }
        }
        Commands::Download {
            provider,
            url,
            sha256,
            out,
        } => {
            let provider_id = match provider.trim().to_ascii_lowercase().as_str() {
                "nvidia" => ProviderId::Nvidia,
                "intel" => ProviderId::Intel,
                "amd" => ProviderId::Amd,
                "realtek" => ProviderId::Realtek,
                "ms-catalog" | "microsoft" | "catalog" => ProviderId::MicrosoftCatalog,
                "wua" => ProviderId::MicrosoftWua,
                "dell" => ProviderId::Dell,
                "lenovo" => ProviderId::Lenovo,
                other => {
                    eprintln!("Unknown provider '{other}'. Use: nvidia, intel, amd, realtek, ms-catalog, dell, lenovo");
                    std::process::exit(1);
                }
            };

            let req = DownloadRequest {
                provider: provider_id,
                url,
                target_dir: out.unwrap_or_else(default_downloads_dir),
                filename_override: None,
                expected_sha256: sha256,
            };
            let cancel = AtomicBool::new(false);
            match download_and_verify(&req, &cancel, |p| {
                if let Some(total) = p.total_bytes {
                    eprint!("\rDownloaded {} / {} bytes", p.bytes_downloaded, total);
                } else {
                    eprint!("\rDownloaded {} bytes", p.bytes_downloaded);
                }
            }) {
                Ok(res) => {
                    eprintln!();
                    println!("Saved to:    {}", res.file_path.display());
                    println!("Bytes:       {}", res.bytes_written);
                    println!("SHA-256:     {}", res.sha256_hex);
                    println!(
                        "SHA Verify:  {}",
                        match res.sha256_verified {
                            Some(true) => "MATCHED",
                            Some(false) => "MISMATCH",
                            None => "Not provided (computed only)",
                        }
                    );
                    println!("Signature:   {}", res.signature_status.label());
                }
                Err(e) => {
                    eprintln!("\nDownload/verification failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Backup { out, inf } => {
            let path = out.unwrap_or_else(default_backup_dir);
            match export_driver_backup(&path, inf.as_deref()) {
                Ok(backup) => println!("Verified backup: {} ({} INF packages, {} files)", path.display(), backup.package_count(), backup.files.len()),
                Err(error) => { eprintln!("Backup failed: {error}"); std::process::exit(1); }
            }
        }
        Commands::Restore { backup, apply } => {
            let result = if apply { restore_backup_to_store(&backup) } else { verify_backup(&backup).map(|manifest| manifest.package_count()) };
            match result {
                Ok(count) => println!("{}: {count} INF packages", if apply { "Staged in Driver Store" } else { "Backup integrity verified" }),
                Err(error) => { eprintln!("Backup verification/recovery failed: {error}"); std::process::exit(1); }
            }
        }
        Commands::Install { device, package, version, sha256, backup, apply } => {
            let expected_version = match version.parse::<DriverVersion>() {
                Ok(parsed) if version.split('.').count() == 4 => parsed,
                _ => { eprintln!("Provide the exact four-part Windows driver version"); std::process::exit(1); }
            };
            let request = InstallRequest { device_instance_id: device, package, expected_sha256: sha256, expected_version, backup_dir: backup, from_backup: false };
            match install_driver(&request, apply) {
                Ok(outcome) => println!("{}", serde_json::to_string_pretty(&outcome).expect("serializable installation result")),
                Err(error) => { eprintln!("Driver installation failed: {error}"); std::process::exit(1); }
            }
        }
        Commands::Recover { device, backup, version, safeguard, apply } => {
            let expected_version = match version.parse::<DriverVersion>() {
                Ok(parsed) if version.split('.').count() == 4 => parsed,
                _ => { eprintln!("Provide the exact four-part previous driver version"); std::process::exit(1); }
            };
            let request = InstallRequest { device_instance_id: device, package: backup, expected_sha256: None, expected_version, backup_dir: safeguard, from_backup: true };
            match install_driver(&request, apply) {
                Ok(outcome) => println!("{}", serde_json::to_string_pretty(&outcome).expect("serializable recovery result")),
                Err(error) => { eprintln!("Driver recovery failed: {error}"); std::process::exit(1); }
            }
        }
        Commands::Rollback { device, backup, apply } => {
            match rollback_selected_device(&device, backup.as_deref(), apply) {
                Ok(outcome) => println!("{outcome}"),
                Err(error) => { eprintln!("Device rollback failed: {error}"); std::process::exit(1); }
            }
        }
        Commands::Intelligence {
            server,
            device,
            channel,
            multi_monitor,
            json,
        } => {
            let client = match IntelligenceClient::new(&server) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Invalid server URL: {e}");
                    std::process::exit(1);
                }
            };
            let scanner = WindowsHardwareScanner;
            let report = match scanner.scan(ScanOptions::default()) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Scan failed: {e}");
                    std::process::exit(1);
                }
            };
            let rec_channel = RecommendationChannel::from_label(&channel);
            let db_path = default_db_path();
            let store = LocalStore::open(&db_path).ok();
            let filter_lower = device.as_deref().map(str::to_ascii_lowercase);

            let mut results: Vec<(String, ReputationAssessment, bool)> = Vec::new();
            for dev in &report.devices {
                if let Some(ref f) = filter_lower {
                    if !dev.display_name().to_ascii_lowercase().contains(f)
                        && !dev.class.label().to_ascii_lowercase().contains(f)
                    {
                        continue;
                    }
                } else if !matches!(
                    dev.class,
                    DeviceClass::Gpu | DeviceClass::Network | DeviceClass::Bluetooth | DeviceClass::Audio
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
                let provider = infer_device_provider_id(
                    dev.driver_provider.as_deref(),
                    vid.as_deref(),
                );
                let version_key = ver
                    .vendor_display(vid.as_deref())
                    .unwrap_or_else(|| ver.to_string());
                let payload = IntelligenceQueryPayload {
                    provider,
                    driver_version: version_key,
                    channel: rec_channel,
                    hardware_profile: HardwareProfile {
                        vendor_id: vid,
                        device_id: did,
                        subsys_id: sub,
                        hardware_revision: dev.primary_parsed_hwid.as_ref().and_then(|p| p.rev.clone()),
                        os_build: Some(report.system_info.build_number.clone()),
                        is_oem_system: report.system_info.is_oem_system,
                        multi_monitor: multi_monitor.then_some(true),
                    },
                };
                let cache_key = client.reputation_cache_key(&payload);

                match client.query_reputation(&payload) {
                    Ok(assessment) => {
                        if let (Some(s), Ok(raw)) = (&store, serde_json::to_string(&assessment)) {
                            let _ = s.save_reputation_cache(&cache_key, &raw);
                        }
                        results.push((dev.display_name().to_string(), assessment, false));
                    }
                    Err(err) => {
                        if let Some(cached_json) = store
                            .as_ref()
                            .and_then(|s| s.load_reputation_cache(&cache_key).ok().flatten())
                        {
                            if let Ok(assessment) =
                                serde_json::from_str::<ReputationAssessment>(&cached_json)
                            {
                                results.push((dev.display_name().to_string(), assessment, true));
                                continue;
                            }
                        }
                        eprintln!(
                            "Warning: failed to query intelligence for {}: {err}",
                            dev.display_name()
                        );
                    }
                }
            }

            if json {
                let list: Vec<_> = results.iter().map(|(_, a, _)| a).collect();
                println!("{}", serde_json::to_string_pretty(&list).unwrap_or_default());
            } else {
                println!(
                    "{:<38} {:<14} {:<12} {:<10} {:<18} {}",
                    "DEVICE", "VERSION", "GLOBAL", "CONFIDENCE", "PERSONAL", "SOURCE"
                );
                println!("{}", "-".repeat(115));
                for (name, a, from_cache) in results {
                    let score = a
                        .global
                        .score
                        .map(|s| format!("{s}/100"))
                        .unwrap_or_else(|| "Insufficient".to_string());
                    println!(
                        "{:<38} {:<14} {:<12} {:<10} {:<18} {}",
                        truncate(&name, 36),
                        truncate(&a.driver_version, 12),
                        score,
                        a.global.confidence.label(),
                        a.personal.state.label(),
                        if from_cache { "Local Cache" } else { "Live Server" }
                    );
                }
            }
        }
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars > 1 {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    } else {
        s.chars().take(max_chars).collect()
    }
}
