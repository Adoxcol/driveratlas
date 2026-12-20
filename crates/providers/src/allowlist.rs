use driveratlas_core::ProviderId;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AllowlistError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("download URL must use HTTPS, got scheme '{0}'")]
    InsecureScheme(String),
    #[error("download URL must use the default HTTPS port")]
    NonstandardPort,
    #[error("download URL must not contain userinfo")]
    UserInfoForbidden,
    #[error("download URL must not target raw IP addresses")]
    IpLiteralForbidden,
    #[error("download URL host '{host}' is not an official allowlisted domain for {provider}")]
    UntrustedHost { host: String, provider: ProviderId },
}

/// Validates that a driver download URL uses HTTPS, has no IP literal or userinfo,
/// and belongs to an official domain (or subdomain) for the given provider.
pub fn validate_download_url(provider: ProviderId, raw_url: &str) -> Result<Url, AllowlistError> {
    let url = Url::parse(raw_url.trim()).map_err(|e| AllowlistError::InvalidUrl(e.to_string()))?;

    if !url.scheme().eq_ignore_ascii_case("https") {
        return Err(AllowlistError::InsecureScheme(url.scheme().to_string()));
    }

    if url.port().is_some_and(|port| port != 443) {
        return Err(AllowlistError::NonstandardPort);
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(AllowlistError::UserInfoForbidden);
    }

    let Some(host) = url.host() else {
        return Err(AllowlistError::InvalidUrl("missing host".to_string()));
    };

    let host_str = match host {
        url::Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => return Err(AllowlistError::IpLiteralForbidden),
    };

    if host_str.is_empty() {
        return Err(AllowlistError::InvalidUrl("empty host".to_string()));
    }

    let allowed_domains = allowed_domains_for(provider);
    let is_allowed = allowed_domains
        .iter()
        .any(|allowed| host_str == *allowed || host_str.ends_with(&format!(".{allowed}")));

    if !is_allowed {
        return Err(AllowlistError::UntrustedHost {
            host: host_str,
            provider,
        });
    }

    Ok(url)
}

fn allowed_domains_for(provider: ProviderId) -> &'static [&'static str] {
    match provider {
        ProviderId::MicrosoftWua | ProviderId::MicrosoftCatalog => &[
            "windowsupdate.com",
            "download.windowsupdate.com",
            "catalog.update.microsoft.com",
            "catalog.s.download.windowsupdate.com",
            "microsoft.com",
        ],
        ProviderId::Nvidia => &[
            "download.nvidia.com",
            "us.download.nvidia.com",
            "international.download.nvidia.com",
            "gfwsl.geforce.com",
            "nvidia.com",
        ],
        ProviderId::Intel => &["downloadmirror.intel.com", "intel.com"],
        ProviderId::Amd => &["amd.com"],
        ProviderId::Realtek => &["realtek.com"],
        ProviderId::Dell => &["dl.dell.com", "downloads.dell.com", "dell.com"],
        ProviderId::Lenovo => &["download.lenovo.com", "lenovo.com"],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_official_provider_urls() {
        assert!(validate_download_url(
            ProviderId::Nvidia,
            "https://us.download.nvidia.com/Windows/566.36/566.36-desktop-win10-win11-64bit-international-dch-whql.exe"
        )
        .is_ok());

        assert!(validate_download_url(
            ProviderId::MicrosoftCatalog,
            "https://catalog.s.download.windowsupdate.com/d/msdownload/update/driver/2024/11/pkg.cab"
        )
        .is_ok());

        assert!(validate_download_url(
            ProviderId::Intel,
            "https://downloadmirror.intel.com/834000/gfx_win_101.6078.exe"
        )
        .is_ok());
    }

    #[test]
    fn rejects_insecure_http_and_spoofed_hosts() {
        assert!(matches!(
            validate_download_url(ProviderId::Nvidia, "http://download.nvidia.com/pkg.exe"),
            Err(AllowlistError::InsecureScheme(_))
        ));

        assert!(matches!(
            validate_download_url(ProviderId::Nvidia, "https://download.nvidia.com.evil.example/pkg.exe"),
            Err(AllowlistError::UntrustedHost { .. })
        ));

        assert!(matches!(
            validate_download_url(ProviderId::Intel, "https://127.0.0.1/gfx.exe"),
            Err(AllowlistError::IpLiteralForbidden)
        ));

        assert!(matches!(
            validate_download_url(ProviderId::Dell, "https://user:pass@dl.dell.com/driver.exe"),
            Err(AllowlistError::UserInfoForbidden)
        ));
    }
}
