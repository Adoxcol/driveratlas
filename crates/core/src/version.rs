use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Represents a standard Windows 4-part driver version: `major.minor.build.revision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DriverVersion(pub u16, pub u16, pub u16, pub u16);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VersionParseError {
    #[error("driver version string is empty")]
    Empty,
    #[error("expected 1 to 4 numeric components, got {0}")]
    InvalidComponentCount(usize),
    #[error("invalid numeric component '{part}': {err}")]
    InvalidNumber {
        part: String,
        err: std::num::ParseIntError,
    },
}

impl DriverVersion {
    /// Creates a new `DriverVersion` from four 16-bit components.
    pub const fn new(major: u16, minor: u16, build: u16, revision: u16) -> Self {
        Self(major, minor, build, revision)
    }

    /// Formats a vendor-friendly display string when the vendor maps Windows 4-part
    /// versions to a well-known marketing version (e.g., NVIDIA `32.0.15.6636` -> `566.36`).
    pub fn vendor_display(&self, vendor_id: Option<&str>) -> Option<String> {
        let vid = vendor_id?.to_ascii_uppercase();
        if vid == "10DE" {
            // NVIDIA encodes its driver branch + build across the last 5 digits of (build, revision):
            // e.g. 32.0.15.6636 -> build=15 (last digit '5'), revision=6636 -> "566.36".
            let raw = (self.2 as u32 % 10) * 10_000 + (self.3 as u32);
            if raw >= 10_000 {
                let major_part = raw / 100;
                let minor_part = raw % 100;
                return Some(format!("{major_part}.{minor_part:02}"));
            }
        }
        None
    }
}

impl fmt::Display for DriverVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0, self.1, self.2, self.3)
    }
}

impl FromStr for DriverVersion {
    type Err = VersionParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(VersionParseError::Empty);
        }

        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.is_empty() || parts.len() > 4 {
            return Err(VersionParseError::InvalidComponentCount(parts.len()));
        }

        let mut nums = [0u16; 4];
        for (idx, part) in parts.iter().enumerate() {
            nums[idx] = part.trim().parse::<u16>().map_err(|err| {
                VersionParseError::InvalidNumber {
                    part: (*part).to_string(),
                    err,
                }
            })?;
        }

        Ok(Self(nums[0], nums[1], nums[2], nums[3]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_four_part_version() {
        let v: DriverVersion = "32.0.15.6636".parse().unwrap();
        assert_eq!(v, DriverVersion(32, 0, 15, 6636));
        assert_eq!(v.to_string(), "32.0.15.6636");
    }

    #[test]
    fn parses_partial_versions_zero_padded() {
        let v: DriverVersion = "23.80".parse().unwrap();
        assert_eq!(v, DriverVersion(23, 80, 0, 0));
    }

    #[test]
    fn orders_numerically_not_lexicographically() {
        let v1: DriverVersion = "10.0.9.100".parse().unwrap();
        let v2: DriverVersion = "10.0.10.2".parse().unwrap();
        assert!(v2 > v1);
    }

    #[test]
    fn formats_nvidia_marketing_version() {
        let v: DriverVersion = "32.0.15.6636".parse().unwrap();
        assert_eq!(v.vendor_display(Some("10DE")).as_deref(), Some("566.36"));
        assert_eq!(v.vendor_display(Some("8086")), None);
    }

    #[test]
    fn rejects_invalid_versions() {
        assert_eq!("".parse::<DriverVersion>(), Err(VersionParseError::Empty));
        assert!(matches!(
            "1.2.3.4.5".parse::<DriverVersion>(),
            Err(VersionParseError::InvalidComponentCount(5))
        ));
        assert!(matches!(
            "1.2.abc.4".parse::<DriverVersion>(),
            Err(VersionParseError::InvalidNumber { .. })
        ));
    }
}
