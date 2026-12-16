use serde::{Deserialize, Serialize};

/// Structured representation parsed from a Windows Hardware ID or Compatible ID string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParsedHardwareId {
    pub raw: String,
    pub bus: String,
    pub vendor_id: Option<String>,
    pub device_id: Option<String>,
    pub subsys_id: Option<String>,
    pub rev: Option<String>,
}

/// Rank of a candidate driver's hardware ID match against a device's PnP IDs.
/// Smaller ordinal variants represent stronger matches (matching Windows PnP ranking).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HwidMatchRank {
    /// Exact match on a device Hardware ID that includes a Subsystem ID (e.g. `SUBSYS_...`).
    ExactHardwareIdWithSubsys { hwid_index: usize },
    /// Exact match on a device Hardware ID without Subsystem specificity.
    ExactHardwareId { hwid_index: usize },
    /// Match against a device Compatible ID (fallback generic match).
    CompatibleId { compat_index: usize },
}

impl ParsedHardwareId {
    /// Parses a Windows PnP ID string such as:
    /// - `PCI\VEN_10DE&DEV_2786&SUBSYS_51111462&REV_A1`
    /// - `USB\VID_046D&PID_C52B&REV_1211`
    /// - `HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_1462EC94`
    /// - `ACPI\VEN_INT&DEV_34C6`
    pub fn parse(raw: &str) -> Self {
        let normalized = raw.trim().to_ascii_uppercase();
        let (bus, rest) = match normalized.split_once('\\') {
            Some((b, r)) => (b.to_string(), r),
            None => (String::new(), normalized.as_str()),
        };

        let mut vendor_id = None;
        let mut device_id = None;
        let mut subsys_id = None;
        let mut rev = None;

        for token in rest.split('&') {
            if let Some(val) = token.strip_prefix("VEN_").or_else(|| token.strip_prefix("VID_")) {
                if !val.is_empty() {
                    vendor_id = Some(val.to_string());
                }
            } else if let Some(val) = token.strip_prefix("DEV_").or_else(|| token.strip_prefix("PID_")) {
                if !val.is_empty() {
                    device_id = Some(val.to_string());
                }
            } else if let Some(val) = token.strip_prefix("SUBSYS_") {
                if !val.is_empty() {
                    subsys_id = Some(val.to_string());
                }
            } else if let Some(val) = token.strip_prefix("REV_") {
                if !val.is_empty() {
                    rev = Some(val.to_string());
                }
            }
        }

        Self {
            raw: raw.trim().to_string(),
            bus,
            vendor_id,
            device_id,
            subsys_id,
            rev,
        }
    }

    pub fn has_subsys(&self) -> bool {
        self.subsys_id.is_some()
    }
}

/// Evaluates how strongly a candidate driver Hardware ID matches a device's reported
/// Hardware IDs and Compatible IDs (case-insensitive).
pub fn match_hwid_rank(
    device_hwids: &[String],
    device_compat_ids: &[String],
    candidate_hwid: &str,
) -> Option<HwidMatchRank> {
    let cand = candidate_hwid.trim();
    if cand.is_empty() {
        return None;
    }

    for (idx, hwid) in device_hwids.iter().enumerate() {
        if hwid.trim().eq_ignore_ascii_case(cand) {
            let parsed = ParsedHardwareId::parse(cand);
            return Some(if parsed.has_subsys() {
                HwidMatchRank::ExactHardwareIdWithSubsys { hwid_index: idx }
            } else {
                HwidMatchRank::ExactHardwareId { hwid_index: idx }
            });
        }
    }

    for (idx, compat) in device_compat_ids.iter().enumerate() {
        if compat.trim().eq_ignore_ascii_case(cand) {
            return Some(HwidMatchRank::CompatibleId { compat_index: idx });
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pci_hwid() {
        let p = ParsedHardwareId::parse(r"PCI\VEN_10DE&DEV_2786&SUBSYS_51111462&REV_A1");
        assert_eq!(p.bus, "PCI");
        assert_eq!(p.vendor_id.as_deref(), Some("10DE"));
        assert_eq!(p.device_id.as_deref(), Some("2786"));
        assert_eq!(p.subsys_id.as_deref(), Some("51111462"));
        assert_eq!(p.rev.as_deref(), Some("A1"));
    }

    #[test]
    fn parses_usb_hwid() {
        let p = ParsedHardwareId::parse(r"usb\vid_046d&pid_c52b&rev_1211");
        assert_eq!(p.bus, "USB");
        assert_eq!(p.vendor_id.as_deref(), Some("046D"));
        assert_eq!(p.device_id.as_deref(), Some("C52B"));
        assert_eq!(p.subsys_id, None);
        assert_eq!(p.rev.as_deref(), Some("1211"));
    }

    #[test]
    fn parses_hdaudio_and_acpi_hwids() {
        let hd = ParsedHardwareId::parse(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0897&SUBSYS_1462EC94");
        assert_eq!(hd.bus, "HDAUDIO");
        assert_eq!(hd.vendor_id.as_deref(), Some("10EC"));
        assert_eq!(hd.device_id.as_deref(), Some("0897"));
        assert_eq!(hd.subsys_id.as_deref(), Some("1462EC94"));

        let acpi = ParsedHardwareId::parse(r"ACPI\VEN_INT&DEV_34C6");
        assert_eq!(acpi.bus, "ACPI");
        assert_eq!(acpi.vendor_id.as_deref(), Some("INT"));
        assert_eq!(acpi.device_id.as_deref(), Some("34C6"));
    }

    #[test]
    fn ranks_subsys_above_generic_and_compat() {
        let hwids = vec![
            r"PCI\VEN_10DE&DEV_2786&SUBSYS_51111462&REV_A1".to_string(),
            r"PCI\VEN_10DE&DEV_2786".to_string(),
        ];
        let compat = vec![r"PCI\CC_030000".to_string()];

        let r1 = match_hwid_rank(&hwids, &compat, r"pci\ven_10de&dev_2786&subsys_51111462&rev_a1").unwrap();
        let r2 = match_hwid_rank(&hwids, &compat, r"PCI\VEN_10DE&DEV_2786").unwrap();
        let r3 = match_hwid_rank(&hwids, &compat, r"PCI\CC_030000").unwrap();
        let r4 = match_hwid_rank(&hwids, &compat, r"PCI\VEN_8086&DEV_1234");

        assert!(r1 < r2);
        assert!(r2 < r3);
        assert_eq!(r4, None);
    }
}
