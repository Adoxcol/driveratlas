use driveratlas_core::{DeviceRecord, ScanReport, ScanSummary, SystemInfo};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct ScanHistoryEntry {
    pub scan_id: String,
    pub timestamp_utc: String,
    pub scan_duration_ms: u64,
    pub summary: ScanSummary,
}

pub struct LocalStore {
    conn: Connection,
}

/// Returns `%LOCALAPPDATA%\DriverAtlas\driveratlas.db` (or a fallback in current dir).
pub fn default_db_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("DriverAtlas").join("driveratlas.db")
}

impl LocalStore {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init_pragmas_and_schema(true)?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_pragmas_and_schema(false)?;
        Ok(store)
    }

    fn init_pragmas_and_schema(&self, enable_wal: bool) -> Result<(), StorageError> {
        if enable_wal {
            self.conn.pragma_update(None, "journal_mode", "WAL")?;
        }
        self.conn.pragma_update(None, "foreign_keys", "ON")?;
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                scan_duration_ms INTEGER NOT NULL,
                system_info_json TEXT NOT NULL,
                summary_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                scan_id TEXT NOT NULL,
                idx INTEGER NOT NULL,
                instance_id TEXT NOT NULL,
                device_json TEXT NOT NULL,
                PRIMARY KEY (scan_id, idx),
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_devices_instance ON devices(instance_id);

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS reputation_cache (
                cache_key TEXT PRIMARY KEY,
                assessment_json TEXT NOT NULL,
                updated_at_epoch INTEGER NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn save_scan(&mut self, report: &ScanReport) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        let sys_json = serde_json::to_string(&report.system_info)?;
        let sum_json = serde_json::to_string(&report.summary)?;

        tx.execute(
            "INSERT OR REPLACE INTO scans (scan_id, timestamp_utc, scan_duration_ms, system_info_json, summary_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                report.scan_id,
                report.timestamp_utc,
                report.scan_duration_ms as i64,
                sys_json,
                sum_json,
            ],
        )?;

        tx.execute(
            "DELETE FROM devices WHERE scan_id = ?1",
            params![report.scan_id],
        )?;

        {
            let mut stmt = tx.prepare(
                "INSERT INTO devices (scan_id, idx, instance_id, device_json) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (idx, dev) in report.devices.iter().enumerate() {
                let dev_json = serde_json::to_string(dev)?;
                stmt.execute(params![
                    report.scan_id,
                    idx as i64,
                    dev.instance_id,
                    dev_json
                ])?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    pub fn list_scans(&self, limit: usize) -> Result<Vec<ScanHistoryEntry>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT scan_id, timestamp_utc, scan_duration_ms, summary_json
             FROM scans
             ORDER BY rowid DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let scan_id: String = row.get(0)?;
            let timestamp_utc: String = row.get(1)?;
            let duration: i64 = row.get(2)?;
            let sum_json: String = row.get(3)?;
            Ok((scan_id, timestamp_utc, duration, sum_json))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (scan_id, timestamp_utc, duration, sum_json) = row?;
            let summary: ScanSummary = serde_json::from_str(&sum_json)?;
            out.push(ScanHistoryEntry {
                scan_id,
                timestamp_utc,
                scan_duration_ms: duration.max(0) as u64,
                summary,
            });
        }
        Ok(out)
    }

    pub fn load_scan(&self, scan_id: &str) -> Result<Option<ScanReport>, StorageError> {
        let row: Option<(String, String, i64, String, String)> = self
            .conn
            .query_row(
                "SELECT scan_id, timestamp_utc, scan_duration_ms, system_info_json, summary_json
                 FROM scans WHERE scan_id = ?1",
                params![scan_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;

        let Some((id, timestamp_utc, duration, sys_json, sum_json)) = row else {
            return Ok(None);
        };

        let system_info: SystemInfo = serde_json::from_str(&sys_json)?;
        let summary: ScanSummary = serde_json::from_str(&sum_json)?;

        let mut stmt = self
            .conn
            .prepare("SELECT device_json FROM devices WHERE scan_id = ?1 ORDER BY idx ASC")?;
        let dev_rows = stmt.query_map(params![id], |r| r.get::<_, String>(0))?;

        let mut devices = Vec::new();
        for dev_res in dev_rows {
            let dev_json = dev_res?;
            devices.push(serde_json::from_str::<DeviceRecord>(&dev_json)?);
        }

        Ok(Some(ScanReport {
            scan_id: id,
            timestamp_utc,
            scan_duration_ms: duration.max(0) as u64,
            system_info,
            devices,
            summary,
        }))
    }

    pub fn latest_scan(&self) -> Result<Option<ScanReport>, StorageError> {
        let id: Option<String> = self
            .conn
            .query_row(
                "SELECT scan_id FROM scans ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match id {
            Some(scan_id) => self.load_scan(&scan_id),
            None => Ok(None),
        }
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn feedback_contributor_id(&self, endpoint: &str) -> Result<String, StorageError> {
        let key = format!("feedback_contributor:{endpoint}");
        self.conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, lower(hex(randomblob(16))))",
            params![key],
        )?;
        Ok(self.conn.query_row("SELECT value FROM settings WHERE key = ?1", params![key], |row| row.get(0))?)
    }

    pub fn previous_driver(&self, instance_id: &str, current: driveratlas_core::DriverVersion) -> Result<Option<driveratlas_core::DriverVersion>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT devices.device_json FROM devices JOIN scans USING (scan_id)
             WHERE instance_id = ?1 ORDER BY scans.rowid DESC LIMIT 30",
        )?;
        let rows = stmt.query_map(params![instance_id], |row| row.get::<_, String>(0))?;
        for row in rows {
            let device: DeviceRecord = serde_json::from_str(&row?)?;
            if let Some(version) = device.driver_version.filter(|version| *version != current) {
                return Ok(Some(version));
            }
        }
        Ok(None)
    }

    pub fn save_reputation_cache(&self, key: &str, json: &str) -> Result<(), StorageError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.conn.execute(
            "INSERT OR REPLACE INTO reputation_cache (cache_key, assessment_json, updated_at_epoch)
             VALUES (?1, ?2, ?3)",
            params![key, json, now],
        )?;
        Ok(())
    }

    pub fn load_reputation_cache(&self, key: &str) -> Result<Option<String>, StorageError> {
        self.conn
            .query_row(
                "SELECT assessment_json FROM reputation_cache WHERE cache_key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(StorageError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feedback_contributor_is_random_and_scoped_to_endpoint() {
        let store = LocalStore::open_in_memory().unwrap();
        let first = store.feedback_contributor_id("https://one.example/").unwrap();
        assert_eq!(first.len(), 32);
        assert_eq!(first, store.feedback_contributor_id("https://one.example/").unwrap());
        assert_ne!(first, store.feedback_contributor_id("https://two.example/").unwrap());
    }
    use driveratlas_core::{
        DeviceClass, DriverPackageType, DriverVersion, ParsedHardwareId, SignatureStatus,
    };

    fn sample_report() -> ScanReport {
        let devices = vec![DeviceRecord {
            instance_id: r"PCI\VEN_10DE&DEV_2786&SUBSYS_51111462&REV_A1\4&1234".to_string(),
            friendly_name: "NVIDIA GeForce RTX 4070".to_string(),
            description: "NVIDIA GeForce RTX 4070".to_string(),
            class: DeviceClass::Gpu,
            raw_class: "Display".to_string(),
            manufacturer: "NVIDIA".to_string(),
            hardware_ids: vec![r"PCI\VEN_10DE&DEV_2786&SUBSYS_51111462&REV_A1".to_string()],
            compatible_ids: vec![r"PCI\CC_030000".to_string()],
            primary_parsed_hwid: Some(ParsedHardwareId::parse(
                r"PCI\VEN_10DE&DEV_2786&SUBSYS_51111462&REV_A1",
            )),
            driver_version: Some(DriverVersion::new(32, 0, 15, 6636)),
            driver_version_raw: Some("32.0.15.6636".to_string()),
            driver_date: Some("2024-12-03".to_string()),
            inf_path: Some("oem14.inf".to_string()),
            extended_infs: vec![],
            driver_provider: Some("NVIDIA".to_string()),
            package_type: DriverPackageType::GenericDch,
            signature_status: SignatureStatus::VerifiedVendor,
            problem_code: None,
            problem_description: None,
            is_present: true,
            has_problem: false,
        }];
        let summary = ScanReport::compute_summary(&devices);
        ScanReport {
            scan_id: "scan-100".to_string(),
            timestamp_utc: "2026-12-17T00:00:00Z".to_string(),
            scan_duration_ms: 85,
            system_info: SystemInfo {
                os_name: "Windows 11 Pro".to_string(),
                display_version: "24H2".to_string(),
                build_number: "26100".to_string(),
                ubr: 2033,
                architecture: "x86_64".to_string(),
                system_manufacturer: "Dell Inc.".to_string(),
                system_product: "XPS 15 9530".to_string(),
                baseboard_manufacturer: "Dell Inc.".to_string(),
                baseboard_product: "0PHW49".to_string(),
                is_oem_system: true,
                hvci_enabled: Some(true),
            },
            devices,
            summary,
        }
    }

    #[test]
    fn round_trips_scan_and_settings() {
        let mut store = LocalStore::open_in_memory().unwrap();
        let report = sample_report();
        store.save_scan(&report).unwrap();

        let history = store.list_scans(10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].scan_id, "scan-100");
        assert_eq!(history[0].summary.total_devices, 1);

        let loaded = store.latest_scan().unwrap().unwrap();
        assert_eq!(loaded.devices.len(), 1);
        assert_eq!(loaded.devices[0].friendly_name, "NVIDIA GeForce RTX 4070");
        assert_eq!(
            loaded.devices[0].driver_version,
            Some(DriverVersion::new(32, 0, 15, 6636))
        );

        store.set_setting("theme", "dark").unwrap();
        assert_eq!(store.get_setting("theme").unwrap().as_deref(), Some("dark"));

        store
            .save_reputation_cache("nvidia:566.36", r#"{"score":94}"#)
            .unwrap();
        assert_eq!(
            store.load_reputation_cache("nvidia:566.36").unwrap().as_deref(),
            Some(r#"{"score":94}"#)
        );
    }
}
