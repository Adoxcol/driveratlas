//! Export third-party Driver Store packages and verify a complete backup before recovery.
use crate::downloader::file_sha256;
use crate::ProviderError;
use driveratlas_win_hw::{system_tool, verify_inf_signature};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const MANIFEST: &str = "driveratlas-backup.json";
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFile {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverBackup {
    pub format_version: u32,
    pub created_unix: u64,
    pub scope: String,
    pub files: Vec<BackupFile>,
}

impl DriverBackup {
    pub fn package_count(&self) -> usize {
        self.files.iter().filter(|file| is_inf(&file.path)).count()
    }
}

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }

pub fn default_backup_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
        .join("DriverAtlas").join("backups").join(format!("backup-{}", now()))
}

pub(crate) fn is_oem_inf(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.strip_prefix("oem").and_then(|name| name.strip_suffix(".inf"))
         .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
}

pub(crate) fn is_inf(path: &Path) -> bool {
    path.extension().and_then(|value| value.to_str()).is_some_and(|value| value.eq_ignore_ascii_case("inf"))
}

pub(crate) fn regular_path(path: &Path) -> Result<fs::Metadata, ProviderError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_attributes() & 0x400 != 0 || meta.file_type().is_symlink() {
        return Err(ProviderError::Parse(format!("Reparse points are not supported in driver packages: {}", path.display())));
    }
    Ok(meta)
}

fn collect_files(root: &Path, dir: &Path, depth: usize, files: &mut Vec<BackupFile>) -> Result<(), ProviderError> {
    if depth > 32 || files.len() > 200_000 { return Err(ProviderError::Parse("Backup exceeds supported tree size".into())); }
    if !regular_path(dir)?.is_dir() { return Err(ProviderError::Parse("Backup must be a directory".into())); }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let relative = path.strip_prefix(root).expect("child of backup root");
        let meta = regular_path(&path)?;
        if relative == Path::new(MANIFEST) && dir == root {
            if !meta.is_file() { return Err(ProviderError::Parse("Invalid backup manifest".into())); }
            continue;
        }
        if meta.is_dir() { collect_files(root, &path, depth + 1, files)?; }
        else if meta.is_file() { files.push(BackupFile { path: relative.to_path_buf(), bytes: meta.len(), sha256: file_sha256(&path)? }); }
        else { return Err(ProviderError::Parse("Backup contains a nonregular file".into())); }
    }
    Ok(())
}

fn inventory(root: &Path) -> Result<Vec<BackupFile>, ProviderError> {
    let mut files = Vec::new();
    collect_files(root, root, 0, &mut files)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn write_manifest(root: &Path, scope: String) -> Result<DriverBackup, ProviderError> {
    let backup = DriverBackup { format_version: 1, created_unix: now(), scope, files: inventory(root)? };
    if backup.package_count() == 0 { return Err(ProviderError::Parse("No exported INF packages found".into())); }
    let manifest = serde_json::to_vec_pretty(&backup).map_err(|error| ProviderError::Parse(error.to_string()))?;
    use std::io::Write;
    let mut file = fs::File::create_new(root.join(MANIFEST))?;
    file.write_all(&manifest)?;
    file.sync_all()?;
    Ok(backup)
}

pub fn verify_backup(root: &Path) -> Result<DriverBackup, ProviderError> {
    if !regular_path(root)?.is_dir() { return Err(ProviderError::Parse("Backup must be a directory".into())); }
    let path = root.join(MANIFEST);
    let meta = regular_path(&path)?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 { return Err(ProviderError::Parse("Invalid backup manifest".into())); }
    let mut backup: DriverBackup = serde_json::from_slice(&fs::read(path)?).map_err(|error| ProviderError::Parse(error.to_string()))?;
    backup.files.sort_by(|a, b| a.path.cmp(&b.path));
    if backup.format_version != 1 || backup.package_count() == 0 || backup.files != inventory(root)? {
        return Err(ProviderError::Parse("Backup is incomplete, changed, or contains unlisted files".into()));
    }
    Ok(backup)
}

fn pnputil(args: &[&std::ffi::OsStr]) -> Result<Output, ProviderError> {
    Ok(Command::new(system_tool("pnputil.exe")?).args(args).creation_flags(CREATE_NO_WINDOW).output()?)
}

fn command_failure(operation: &str, output: &Output) -> ProviderError {
    let message = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    ProviderError::Parse(format!("{operation} failed (exit {:?}). {} {}", output.status.code(), message.trim(), stdout.trim()))
}

/// A new directory is required. Failed/partial exports are deliberately left
/// without a manifest so they cannot be mistaken for a recoverable backup.
pub fn export_driver_backup(root: &Path, published_inf: Option<&str>) -> Result<DriverBackup, ProviderError> {
    let root = &std::path::absolute(root)?;
    let scope = published_inf.unwrap_or("*");
    if published_inf.is_some_and(|name| !is_oem_inf(name)) { return Err(ProviderError::Parse("Use an OEM published INF name such as oem42.inf".into())); }
    if let Some(parent) = root.parent().filter(|path| !path.as_os_str().is_empty()) { fs::create_dir_all(parent)?; }
    fs::create_dir(root)?;
    let output = pnputil(&["/export-driver".as_ref(), scope.as_ref(), root.as_os_str()])?;
    if !output.status.success() { return Err(command_failure("Driver backup", &output)); }
    write_manifest(root, scope.into())?;
    verify_backup(root)
}

/// Restores the verified packages to the Driver Store without requesting live
/// device installation. Windows validates package signing and catalog contents.
pub fn restore_backup_to_store(root: &Path) -> Result<usize, ProviderError> {
    let root = &std::path::absolute(root)?;
    let backup = verify_backup(root)?;
    let infs: Vec<_> = backup.files.iter().filter(|file| is_inf(&file.path)).map(|file| root.join(&file.path)).collect();
    for path in &infs {
        if !verify_inf_signature(path) { return Err(ProviderError::SignatureFailed(format!("INF catalog: {}", path.display()))); }
    }
    for (index, path) in infs.iter().enumerate() {
        let result = pnputil(&["/add-driver".as_ref(), path.as_os_str()])?;
        if !result.status.success() {
            return Err(command_failure(&format!("Restore after {index} of {} packages", infs.len()), &result));
        }
    }
    Ok(infs.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backup_inventory_detects_tampering_and_extra_files() {
        let root = std::env::temp_dir().join(format!("driveratlas-backup-test-{}-{}", std::process::id(), now()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("driver.inf"), b"fixture").unwrap();
        fs::write(root.join("driver.cat"), b"fixture catalog").unwrap();
        write_manifest(&root, "oem42.inf".into()).unwrap();
        assert_eq!(verify_backup(&root).unwrap().package_count(), 1);
        fs::write(root.join("driver.inf"), b"changed").unwrap();
        assert!(verify_backup(&root).is_err());
        fs::write(root.join("driver.inf"), b"fixture").unwrap();
        fs::write(root.join("unexpected.dll"), b"extra").unwrap();
        assert!(verify_backup(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn published_inf_names_are_not_paths_or_wildcards() {
        assert!(is_oem_inf("OEM42.INF"));
        for name in ["*", "../oem1.inf", "oem.inf", "usb.inf", "oem1.inf.exe"] { assert!(!is_oem_inf(name)); }
    }
}
