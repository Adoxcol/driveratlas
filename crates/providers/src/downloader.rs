use crate::ProviderError;
use crate::allowlist::validate_download_url;
use driveratlas_core::{ProviderId, SignatureStatus};
use driveratlas_win_hw::verify_file_authenticode;
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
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
    fs::create_dir_all(&req.target_dir)?;

    let filename = req
        .filename_override
        .as_deref()
        .map(sanitize_filename)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| derive_filename(&parsed_url));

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
    let total_bytes = resp.content_length();

    stream_to_disk_and_verify(
        resp,
        total_bytes,
        &dest_path,
        req.expected_sha256.as_deref(),
        cancel_flag,
        on_progress,
    )
}

/// Streams bytes from `reader` into `<dest_path>.part` while computing SHA-256,
/// validates `expected_sha256` if provided, atomically renames to `dest_path`,
/// and checks Authenticode signature status via Windows `WinVerifyTrust`.
pub fn stream_to_disk_and_verify<R, F>(
    mut reader: R,
    total_bytes: Option<u64>,
    dest_path: &Path,
    expected_sha256: Option<&str>,
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> Result<DownloadResult, ProviderError>
where
    R: Read,
    F: FnMut(DownloadProgress),
{
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let part_path = PathBuf::from(format!("{}.part", dest_path.display()));
    let file = File::create(&part_path)?;
    let mut writer = BufWriter::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut downloaded = 0u64;

    loop {
        if cancel_flag.load(Ordering::Relaxed) {
            drop(writer);
            let _ = fs::remove_file(&part_path);
            return Err(ProviderError::Cancelled);
        }

        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                drop(writer);
                let _ = fs::remove_file(&part_path);
                return Err(ProviderError::Io(e));
            }
        };

        if let Err(e) = writer.write_all(&buf[..n]) {
            drop(writer);
            let _ = fs::remove_file(&part_path);
            return Err(ProviderError::Io(e));
        }

        hasher.update(&buf[..n]);
        downloaded += n as u64;
        on_progress(DownloadProgress {
            bytes_downloaded: downloaded,
            total_bytes,
        });
    }

    writer.flush()?;
    drop(writer);

    let sha256_hex = hex_lower(&hasher.finalize());
    let sha256_verified = if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        if !sha256_hex.eq_ignore_ascii_case(expected) {
            let _ = fs::remove_file(&part_path);
            return Err(ProviderError::ChecksumMismatch {
                expected: expected.to_ascii_lowercase(),
                actual: sha256_hex,
            });
        }
        Some(true)
    } else {
        None
    };

    if dest_path.exists() {
        let _ = fs::remove_file(dest_path);
    }
    fs::rename(&part_path, dest_path)?;

    let signature_status = verify_file_authenticode(dest_path);

    Ok(DownloadResult {
        file_path: dest_path.to_path_buf(),
        bytes_written: downloaded,
        sha256_hex,
        sha256_verified,
        signature_status,
    })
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
