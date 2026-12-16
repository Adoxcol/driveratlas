use clap::{Parser, Subcommand};
use driveratlas_storage::{LocalStore, default_db_path};
use driveratlas_win_hw::{
    HardwareScanner, ScanOptions, WindowsHardwareScanner, collect_system_info,
    current_process_working_set_bytes,
};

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
