//! Device-specific installation from a signed CAB or a signed local INF package.
//! No driver store or device mutation occurs unless apply is explicitly requested.
use crate::backup::{default_backup_dir, export_driver_backup, is_inf, is_oem_inf, regular_path, verify_backup};
use crate::downloader::file_sha256;
use crate::ProviderError;
use driveratlas_core::{DeviceRecord, DriverPackageType, DriverVersion, ParsedHardwareId, SignatureStatus, SystemInfo};
use driveratlas_win_hw::{HardwareScanner, InfMatch, ScanOptions, WindowsHardwareScanner, inspect_matching_inf, install_published_inf,
    published_inf, rollback_device, system_tool, verify_file_authenticode_online, verify_inf_signature};
use serde::Serialize;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static OPERATION_ID: AtomicU64 = AtomicU64::new(0);
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub device_instance_id: String,
    pub package: PathBuf,
    pub expected_sha256: Option<String>,
    pub expected_version: DriverVersion,
    pub backup_dir: Option<PathBuf>,
    /// Recovery may select an older exact package from a verified backup.
    pub from_backup: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallOutcome {
    pub device_instance_id: String,
    pub device_name: String,
    pub previous_version: Option<DriverVersion>,
    pub target_version: DriverVersion,
    pub matched_hardware_id: String,
    pub backup: Option<PathBuf>,
    pub published_inf: Option<PathBuf>,
    pub reboot_required: bool,
    pub status: String,
}

struct Extraction(PathBuf);
impl Drop for Extraction {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn extraction_dir() -> Result<Extraction, ProviderError> {
    loop {
        let path = std::env::temp_dir().join(format!("driveratlas-install-{}-{}", std::process::id(), OPERATION_ID.fetch_add(1, Ordering::Relaxed)));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(Extraction(path)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn collect_infs(dir: &Path, depth: usize, result: &mut Vec<PathBuf>) -> Result<(), ProviderError> {
    if depth > 16 || result.len() > 4096 { return Err(ProviderError::Parse("Driver package tree exceeds supported limits".into())); }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = regular_path(&path)?;
        if meta.is_dir() { collect_infs(&path, depth + 1, result)?; }
        else if meta.is_file() && is_inf(&path) { result.push(path); }
    }
    Ok(())
}

fn verify_package_hash(path: &Path, expected: Option<&str>, required: bool) -> Result<(), ProviderError> {
    if let Some(expected) = expected {
        let expected = expected.trim();
        if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ProviderError::Parse("Expected SHA-256 must be 64 hexadecimal characters".into()));
        }
        let actual = file_sha256(path)?;
        if !actual.eq_ignore_ascii_case(expected) { return Err(ProviderError::ChecksumMismatch { expected: expected.into(), actual }); }
    } else if required { return Err(ProviderError::Parse("A verified CAB checksum is required before installation".into())); }
    Ok(())
}

fn package_infs(request: &InstallRequest) -> Result<(Vec<PathBuf>, Option<Extraction>), ProviderError> {
    let package = std::path::absolute(&request.package)?;
    if request.from_backup {
        let manifest = verify_backup(&package)?;
        let infs = manifest.files.into_iter().filter(|file| is_inf(&file.path)).map(|file| package.join(file.path)).collect();
        return Ok((infs, None));
    }
    if !regular_path(&package)?.is_file() { return Err(ProviderError::Parse("Select a driver INF or signed CAB package".into())); }
    if is_inf(&package) {
        verify_package_hash(&package, request.expected_sha256.as_deref(), false)?;
        return Ok((vec![package], None));
    }
    if !package.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("cab")) {
        return Err(ProviderError::Parse("Device-specific installation supports signed CAB or INF driver packages".into()));
    }
    let extraction = extraction_dir()?;
    let staged_cab = extraction.0.join("package.cab");
    fs::copy(&package, &staged_cab)?;
    verify_package_hash(&staged_cab, request.expected_sha256.as_deref(), true)?;
    if !matches!(verify_file_authenticode_online(&staged_cab), SignatureStatus::VerifiedVendor | SignatureStatus::VerifiedMicrosoft) {
        return Err(ProviderError::SignatureFailed("CAB signature".into()));
    }
    let contents = extraction.0.join("contents");
    fs::create_dir(&contents)?;
    let result = Command::new(system_tool("expand.exe")?).arg("-F:*").arg(&staged_cab).arg(&contents).creation_flags(CREATE_NO_WINDOW).output()?;
    if !result.status.success() { return Err(ProviderError::Parse("Windows could not extract the driver CAB".into())); }
    let mut infs = Vec::new();
    collect_infs(&contents, 0, &mut infs)?;
    Ok((infs, Some(extraction)))
}

fn inspect_device(instance_id: &str) -> Result<(DeviceRecord, SystemInfo, bool), ProviderError> {
    let report = WindowsHardwareScanner.scan(ScanOptions { include_all_virtual: true, verify_signatures: false })
        .map_err(|error| ProviderError::Parse(error.to_string()))?;
    let any_oem = report.devices.iter().any(|device| device.inf_path.as_deref().is_some_and(is_oem_inf));
    let device = report.devices.into_iter().find(|device| device.instance_id.eq_ignore_ascii_case(instance_id) && device.is_present)
        .ok_or_else(|| ProviderError::Parse("Selected device is no longer present".into()))?;
    if device.raw_class.eq_ignore_ascii_case("Firmware") { return Err(ProviderError::Parse("Firmware packages are outside the driver installation workflow".into())); }
    if device.problem_code == Some(22) || device.hardware_ids.is_empty() {
        return Err(ProviderError::Parse("Selected device is disabled or lacks hardware identification".into()));
    }
    Ok((device, report.system_info, any_oem))
}

fn version_allowed(device: &DeviceRecord, expected: DriverVersion, recovery: bool) -> bool {
    device.driver_version.is_none_or(|installed| if recovery { expected < installed || (expected == installed && device.has_problem) } else { expected > installed || (expected == installed && device.has_problem) })
}

fn choose_inf(infs: Vec<PathBuf>, device: &DeviceRecord, system: &SystemInfo, expected: DriverVersion) -> Result<(PathBuf, InfMatch, bool), ProviderError> {
    let require_subsystem = (system.is_oem_system || device.package_type == DriverPackageType::OemDch)
        && device.hardware_ids.iter().any(|id| ParsedHardwareId::parse(id).has_subsys());
    let mut matches = Vec::new();
    for inf in infs {
        if !verify_inf_signature(&inf) { continue; }
        if let Ok(matched) = inspect_matching_inf(&device.instance_id, &inf, &device.hardware_ids, require_subsystem, Some(expected)) {
            matches.push((inf, matched));
        }
    }
    matches.sort_by_key(|(_, matched)| matched.rank);
    let mut iter = matches.into_iter();
    let (inf, matched) = iter.next().ok_or_else(|| ProviderError::Parse("No signed INF matches the exact hardware, Windows platform, and expected driver version".into()))?;
    if iter.next().is_some_and(|(_, other)| other.rank == matched.rank) {
        return Err(ProviderError::Parse("Multiple equally ranked INF packages match; select the specific signed INF".into()));
    }
    Ok((inf, matched, require_subsystem))
}

fn operation_backup(requested: Option<&Path>, has_oem: bool) -> Result<Option<PathBuf>, ProviderError> {
    if !has_oem { return Ok(None); }
    let path = requested.map(Path::to_path_buf).unwrap_or_else(default_backup_dir);
    export_driver_backup(&path, None)?;
    Ok(Some(path))
}

fn save_receipt(backup: Option<&Path>, receipt: &InstallOutcome, initial: bool) -> Result<(), ProviderError> {
    let Some(backup) = backup else { return Ok(()); };
    // Keep the operation record outside the backup tree so its hash manifest remains exact.
    let mut name = backup.as_os_str().to_os_string();
    name.push(".installation.json");
    let path = PathBuf::from(name);
    let bytes = serde_json::to_vec_pretty(receipt).map_err(|error| ProviderError::Parse(error.to_string()))?;
    if initial {
        use std::io::Write;
        let mut file = fs::File::create_new(path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    } else { fs::write(path, bytes)?; }
    Ok(())
}

pub fn install_driver(request: &InstallRequest, apply: bool) -> Result<InstallOutcome, ProviderError> {
    let (device, system, has_oem) = inspect_device(&request.device_instance_id)?;
    if !version_allowed(&device, request.expected_version, request.from_backup) { return Err(ProviderError::Parse(if request.from_backup { "Recovery requires a prior version or a same-version repair of a problematic device." } else { "Target version must be newer, or the same version for a device with a reported problem. Use rollback or verified-backup recovery for previous drivers." }.into())); }
    let (infs, _extraction) = package_infs(request)?;
    let (source_inf, matched, require_subsystem) = choose_inf(infs, &device, &system, request.expected_version)?;
    let planned_inf_hash = file_sha256(&source_inf)?;
    let mut outcome = InstallOutcome {
        device_instance_id: device.instance_id.clone(), device_name: device.display_name().into(), previous_version: device.driver_version,
        target_version: matched.version, matched_hardware_id: matched.hardware_id.clone(), backup: None, published_inf: None,
        reboot_required: false, status: "Verified plan; no driver changes made.".into(),
    };
    if !apply { return Ok(outcome); }
    outcome.backup = operation_backup(request.backup_dir.as_deref(), has_oem)?;
    outcome.status = "Backup complete; installation pending".into();
    save_receipt(outcome.backup.as_deref(), &outcome, true)?;
    let result = (|| -> Result<(), ProviderError> {
        let (current, _, _) = inspect_device(&device.instance_id)?;
        if current.driver_version != device.driver_version || current.hardware_ids != device.hardware_ids || current.package_type != device.package_type {
            return Err(ProviderError::Parse("Device changed since the installation plan; review again".into()));
        }
        if request.from_backup { verify_backup(&request.package)?; }
        if !verify_inf_signature(&source_inf) { return Err(ProviderError::SignatureFailed("INF changed after inspection".into())); }
        if file_sha256(&source_inf)? != planned_inf_hash { return Err(ProviderError::Parse("INF changed after the installation plan".into())); }
        let staged = Command::new(system_tool("pnputil.exe")?).arg("/add-driver").arg(&source_inf).creation_flags(CREATE_NO_WINDOW).output()?;
        if !staged.status.success() { return Err(ProviderError::Parse(format!("Windows rejected driver package staging (exit {:?})", staged.status.code()))); }
        let published = published_inf(&source_inf)?;
        if file_sha256(&published)? != planned_inf_hash { return Err(ProviderError::Parse("Published INF bytes differ from the inspected INF".into())); }
        outcome.published_inf = Some(published.clone());
        outcome.reboot_required = install_published_inf(&device.instance_id, &published, &device.hardware_ids, require_subsystem, request.expected_version)?;
        let (after, _, _) = inspect_device(&device.instance_id)?;
        if after.driver_version == Some(request.expected_version) && !after.has_problem {
            outcome.status = if outcome.reboot_required { "Expected driver detected; reboot required to finish." } else { "Expected driver installed and device reports healthy." }.into();
        } else if outcome.reboot_required {
            outcome.status = "Windows reports a reboot is required; verify the driver and device health after restart.".into();
        } else {
            return Err(ProviderError::Parse("Post-install check could not confirm the expected healthy driver".into()));
        }
        Ok(())
    })();
    if let Err(error) = result {
        outcome.status = format!("Installation incomplete: {error}. Review the backup and use an explicit device rollback if needed.");
        let _ = save_receipt(outcome.backup.as_deref(), &outcome, false);
        return Err(ProviderError::Parse(format!("{} Recovery backup: {}", outcome.status, outcome.backup.as_ref().map(|path| path.display().to_string()).unwrap_or_else(|| "No third-party driver package was present".into()))));
    }
    if let Err(error) = save_receipt(outcome.backup.as_deref(), &outcome, false) { outcome.status.push_str(&format!(" Receipt update failed: {error}")); }
    Ok(outcome)
}

/// Windows rolls back only the named present device to its previously retained driver.
pub fn rollback_selected_device(instance_id: &str, backup_dir: Option<&Path>, apply: bool) -> Result<String, ProviderError> {
    let (before, _, has_oem) = inspect_device(instance_id)?;
    if !apply { return Ok(format!("Rollback plan for {} ({})", before.display_name(), before.formatted_version())); }
    let backup = operation_backup(backup_dir, has_oem)?;
    let reboot = rollback_device(&before.instance_id).map_err(|error| ProviderError::Parse(format!("Windows rollback failed: {error}. Backup: {backup:?}")))?;
    let (after, _, _) = inspect_device(&before.instance_id)?;
    if reboot { return Ok(format!("Windows requires a restart to complete rollback. Backup: {backup:?}")); }
    if after.driver_version.is_none() || after.driver_version == before.driver_version || after.has_problem {
        return Err(ProviderError::Parse(format!("Rollback could not be verified. Backup: {backup:?}")));
    }
    Ok(format!("Rollback verified: {}. Backup: {backup:?}", after.formatted_version()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cab_hash_is_required_and_invalid_digest_rejected_before_inspection() {
        let path = Path::new("nonexistent.cab");
        assert!(verify_package_hash(path, None, true).is_err());
        assert!(verify_package_hash(path, Some("wrong"), true).is_err());
    }
}
