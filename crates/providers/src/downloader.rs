use crate::ProviderError;
use crate::allowlist::validate_download_url;
use driveratlas_core::{ProviderId, SignatureStatus};
use driveratlas_win_hw::{verify_file_authenticode, verify_file_authenticode_online};
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct DownloadRequest {
    pub provider: ProviderId,
    pub url: String,
    pub target_dir: PathBuf,
    pub filename_override: Option<String>,
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct DownloadProgress {
    pub bytes_downloaded: u64,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct DownloadResult {
    pub file_path: PathBuf,
    pub bytes_written: u64,
    pub sha256_hex: String,
    pub sha256_verified: Option<bool>,
    pub signature_status: SignatureStatus,
}

/// Returns `%LOCALAPPDATA%\DriverAtlas\downloads` (or `./downloads`).
pub fn default_downloads_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("DriverAtlas").join("downloads")
}

pub fn download_and_verify<F>(
    req: &DownloadRequest,
    cancel_flag: &AtomicBool,
    on_progress: F,
) -> Result<DownloadResult, ProviderError>
where
    F: FnMut(DownloadProgress),
{
    let parsed_url = validate_download_url(req.provider, &req.url)?;
    validate_expected_hash(req.expected_sha256.as_deref())?;
    if !package_path_allowed(parsed_url.path()) { return Err(ProviderError::Parse("URL does not identify a supported driver package".into())); }
    if cancel_flag.load(Ordering::Relaxed) { return Err(ProviderError::Cancelled); }
    fs::create_dir_all(&req.target_dir)?;

    let filename = req
        .filename_override
        .as_deref()
        .map(sanitize_filename)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| derive_filename(&parsed_url));

    if !package_path_allowed(&filename) || reserved_filename(&filename) { return Err(ProviderError::Parse("Invalid driver package filename".into())); }
    let dest_path = req.target_dir.join(filename);
    let provider = req.provider;

    let client = Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent("DriverAtlas/0.1")
        .redirect(Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            if let Err(err) = validate_download_url(provider, attempt.url().as_str()) {
                return attempt.error(err);
            }
            attempt.follow()
        }))
        .build()?;

    let resp = client.get(parsed_url).send()?.error_for_status()?;
    if !package_path_allowed(resp.url().path()) { return Err(ProviderError::Parse("Final URL does not identify a supported driver package".into())); }
    let total_bytes = resp.content_length();

    stream_with_policy(
        resp,
        total_bytes,
        &dest_path,
        req.expected_sha256.as_deref(),
        cancel_flag,
        on_progress,
        verify_file_authenticode_online,
        true,
    )
}

/// Streams bytes into a unique staging directory, checks the expected hash,
/// and reports Authenticode status. Network downloads use the strict signature policy.
pub fn stream_to_disk_and_verify<R, F>(
    reader: R,
    total_bytes: Option<u64>,
    dest_path: &Path,
    expected_sha256: Option<&str>,
    cancel_flag: &AtomicBool,
    on_progress: F,
) -> Result<DownloadResult, ProviderError>
where
    R: Read,
    F: FnMut(DownloadProgress),
{
    stream_with_policy(reader, total_bytes, dest_path, expected_sha256, cancel_flag, on_progress, verify_file_authenticode, false)
}

const MAX_PACKAGE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
static STAGING_ID: AtomicU64 = AtomicU64::new(0);

struct StagingDir(PathBuf);
impl Drop for StagingDir {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn validate_expected_hash(expected: Option<&str>) -> Result<(), ProviderError> {
    if expected.is_some_and(|hash| hash.trim().len() != 64 || !hash.trim().bytes().all(|byte| byte.is_ascii_hexdigit())) {
        return Err(ProviderError::Parse("Expected SHA-256 must be exactly 64 hexadecimal characters".into()));
    }
    Ok(())
}

fn package_path_allowed(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    [".cab", ".exe", ".msi"].iter().any(|extension| path.ends_with(extension))
}

fn reserved_filename(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit())
}

pub fn file_sha256(path: &Path) -> Result<String, ProviderError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let bytes = file.read(&mut buffer)?;
        if bytes == 0 { break; }
        hasher.update(&buffer[..bytes]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn stream_with_policy<R: Read, F: FnMut(DownloadProgress)>(
    mut reader: R, total_bytes: Option<u64>, dest_path: &Path, expected_sha256: Option<&str>,
    cancel_flag: &AtomicBool, mut on_progress: F, verify_signature: fn(&Path) -> SignatureStatus, require_signature: bool,
) -> Result<DownloadResult, ProviderError> {
    validate_expected_hash(expected_sha256)?;
    if total_bytes.is_some_and(|total| total == 0 || total > MAX_PACKAGE_BYTES) {
        return Err(ProviderError::Parse("Invalid driver package length".into()));
    }
    let parent = dest_path.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let filename = dest_path.file_name().ok_or_else(|| ProviderError::Parse("Missing destination filename".into()))?;
    let stage = loop {
        let path = parent.join(format!(".driveratlas-part-{}-{}", std::process::id(), STAGING_ID.fetch_add(1, Ordering::Relaxed)));
        match fs::create_dir(&path) {
            Ok(()) => break StagingDir(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    };
    // Keep the original extension for Windows SIP/Authenticode detection.
    let stage_file = stage.0.join(filename);
    let mut writer = BufWriter::with_capacity(64 * 1024, File::create_new(&stage_file)?);
    let mut hasher = Sha256::new();
    let mut buf = [0; 64 * 1024];
    let mut downloaded = 0u64;
    loop {
        if cancel_flag.load(Ordering::Relaxed) { return Err(ProviderError::Cancelled); }
        let n = reader.read(&mut buf)?;
        if n == 0 { break; }
        downloaded += n as u64;
        if downloaded > MAX_PACKAGE_BYTES { return Err(ProviderError::Parse("Driver package exceeds size limit".into())); }
        if let Some(expected) = total_bytes && downloaded > expected { return Err(ProviderError::LengthMismatch { expected, actual: downloaded }); }
        writer.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        on_progress(DownloadProgress { bytes_downloaded: downloaded, total_bytes });
    }
    if cancel_flag.load(Ordering::Relaxed) { return Err(ProviderError::Cancelled); }
    if let Some(expected) = total_bytes && downloaded != expected { return Err(ProviderError::LengthMismatch { expected, actual: downloaded }); }
    if downloaded == 0 { return Err(ProviderError::Parse("Empty driver package".into())); }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    drop(writer);
    let sha256_hex = hex_lower(&hasher.finalize());
    let sha256_verified = expected_sha256.map(|expected| sha256_hex.eq_ignore_ascii_case(expected.trim()));
    if sha256_verified == Some(false) { return Err(ProviderError::ChecksumMismatch { expected: expected_sha256.unwrap().trim().to_ascii_lowercase(), actual: sha256_hex }); }
    let signature_status = verify_signature(&stage_file);
    if require_signature && !matches!(signature_status, SignatureStatus::VerifiedVendor | SignatureStatus::VerifiedMicrosoft) {
        return Err(ProviderError::SignatureFailed(signature_status.label().into()));
    }
    if cancel_flag.load(Ordering::Relaxed) { return Err(ProviderError::Cancelled); }
    // Creating a hard link atomically publishes the verified file without ever
    // replacing an existing one; retrying may reuse identical verified bytes.
    match fs::hard_link(&stage_file, dest_path) {
        Ok(()) => {},
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(dest_path)?.file_type().is_file() || file_sha256(dest_path)? != sha256_hex { return Err(ProviderError::Parse("Destination already contains a different file".into())); }
        }
        Err(error) => return Err(error.into()),
    }
    Ok(DownloadResult { file_path: dest_path.to_path_buf(), bytes_written: downloaded, sha256_hex, sha256_verified, signature_status })
}

fn derive_filename(url: &url::Url) -> String {
    let seg = url
        .path_segments()
        .and_then(|mut s| s.rfind(|part| !part.is_empty()))
        .map(sanitize_filename)
        .filter(|s| !s.is_empty());
    seg.unwrap_or_else(|| "driver_package.bin".to_string())
}

fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('.')
        .to_string()
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "driveratlas_dl_test_{tag}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn streams_and_verifies_matching_sha256() {
        let dir = temp_test_dir("ok");
        let dest = dir.join("sample_driver.bin");
        let payload = b"driveratlas-verified-payload";
        let expected = hex_lower(&Sha256::digest(payload));
        let cancel = AtomicBool::new(false);
        let mut progress_calls = 0usize;

        let res = stream_to_disk_and_verify(
            Cursor::new(payload.as_slice()),
            Some(payload.len() as u64),
            &dest,
            Some(&expected),
            &cancel,
            |_| progress_calls += 1,
        )
        .unwrap();

        assert_eq!(res.bytes_written, payload.len() as u64);
        assert_eq!(res.sha256_verified, Some(true));
        assert_eq!(res.sha256_hex, expected);
        assert!(dest.exists());
        assert!(!PathBuf::from(format!("{}.part", dest.display())).exists());
        assert!(progress_calls >= 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deletes_part_file_on_checksum_mismatch() {
        let dir = temp_test_dir("mismatch");
        let dest = dir.join("bad_driver.bin");
        let cancel = AtomicBool::new(false);

        let err = stream_to_disk_and_verify(
            Cursor::new(b"payload".as_slice()),
            None,
            &dest,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            &cancel,
            |_| {},
        )
        .unwrap_err();

        assert!(matches!(err, ProviderError::ChecksumMismatch { .. }));
        assert!(!dest.exists());
        assert!(!PathBuf::from(format!("{}.part", dest.display())).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleans_up_part_file_on_cancellation() {
        let dir = temp_test_dir("cancel");
        let dest = dir.join("cancelled.bin");
        let cancel = AtomicBool::new(true);

        let err = stream_to_disk_and_verify(
            Cursor::new(b"payload".as_slice()),
            None,
            &dest,
            None,
            &cancel,
            |_| {},
        )
        .unwrap_err();

        assert!(matches!(err, ProviderError::Cancelled));
        assert!(!dest.exists());
        assert!(!PathBuf::from(format!("{}.part", dest.display())).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_truncated_and_unsigned_packages_without_publishing() {
        let dir = temp_test_dir("strict");
        let dest = dir.join("driver.cab");
        let cancel = AtomicBool::new(false);
        let err = stream_with_policy(Cursor::new(b"test"), Some(5), &dest, None, &cancel, |_| {}, |_| SignatureStatus::VerifiedVendor, true).unwrap_err();
        assert!(matches!(err, ProviderError::LengthMismatch { .. }));
        assert!(!dest.exists());
        let err = stream_with_policy(Cursor::new(b"test"), Some(4), &dest, None, &cancel, |_| {}, |_| SignatureStatus::Invalid, true).unwrap_err();
        assert!(matches!(err, ProviderError::SignatureFailed(_)));
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn existing_different_file_is_never_overwritten() {
        let dir = temp_test_dir("existing");
        let dest = dir.join("driver.cab");
        fs::write(&dest, b"original").unwrap();
        let cancel = AtomicBool::new(false);
        assert!(stream_with_policy(Cursor::new(b"replacement"), None, &dest, None, &cancel, |_| {}, |_| SignatureStatus::VerifiedVendor, true).is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"original");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn blocks_untrusted_download_url_before_network() {
        let dir = temp_test_dir("allowlist");
        let req = DownloadRequest {
            provider: ProviderId::Nvidia,
            url: "https://untrusted.example/driver.exe".to_string(),
            target_dir: dir.clone(),
            filename_override: None,
            expected_sha256: None,
        };
        let cancel = AtomicBool::new(false);
        let err = download_and_verify(&req, &cancel, |_| {}).unwrap_err();
        assert!(matches!(err, ProviderError::Allowlist(_)));

        let _ = fs::remove_dir_all(&dir);
    }
}
