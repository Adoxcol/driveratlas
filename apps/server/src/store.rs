use driveratlas_core::ProviderId;
use driveratlas_reputation::EvidenceReport;
use driveratlas_reputation::dedup::normalize_fingerprint;
use rusqlite::{Connection, TransactionBehavior, params};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct ServerStore {
    conn: Connection,
}

impl ServerStore {
    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(path)?;
        let mut store = Self { conn };
        store.init(true)?;
        Ok(store)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        let mut store = Self { conn };
        store.init(false)?;
        Ok(store)
    }

    fn init(&mut self, enable_wal: bool) -> Result<(), rusqlite::Error> {
        if enable_wal {
            self.conn.pragma_update(None, "journal_mode", "WAL")?;
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                driver_version TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at_epoch INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_reports_lookup
                ON reports(provider, driver_version);
            ",
        )?;
        let version: u32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version == 0 {
            // Preserve reports accepted before authentication, but exclude them from scoring.
            tx.execute_batch(
                "ALTER TABLE reports ADD COLUMN authenticated INTEGER NOT NULL DEFAULT 0;
                 PRAGMA user_version = 1;",
            )?;
        }
        tx.commit()
    }

    pub fn insert_report(&mut self, report: &EvidenceReport) -> Result<(), String> {
        let json = serde_json::to_string(report).map_err(|e| e.to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let fp = normalize_fingerprint(&report.summary);

        self.conn
            .execute(
                "INSERT OR REPLACE INTO reports (id, provider, driver_version, fingerprint, report_json, created_at_epoch, authenticated)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                params![
                    report.id,
                    report.provider.slug(),
                    report.driver_version.trim().to_ascii_lowercase(),
                    fp,
                    json,
                    now,
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn query_reports(
        &self,
        provider: ProviderId,
        driver_version: &str,
    ) -> Result<Vec<EvidenceReport>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT report_json, MAX(0, (unixepoch() - created_at_epoch) / 86400) FROM reports
                 WHERE provider = ?1 AND driver_version = ?2 AND authenticated = 1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(
                params![provider.slug(), driver_version.trim().to_ascii_lowercase()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)),
            )
            .map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        for row in rows {
            let (raw, days_since_ingest) = row.map_err(|e| e.to_string())?;
            if let Ok(mut parsed) = serde_json::from_str::<EvidenceReport>(&raw) {
                parsed.report_age_days = parsed.report_age_days.saturating_add(days_since_ingest);
                out.push(parsed);
            }
        }
        Ok(out)
    }

    pub fn count_reports(&self) -> Result<usize, String> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM reports WHERE authenticated = 1", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        Ok(count.max(0) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use driveratlas_reputation::{SourceKind, extract_signals_from_text};

    #[test]
    fn legacy_evidence_is_preserved_but_excluded_until_resubmitted() {
        let mut store = ServerStore::open_in_memory().unwrap();
        let report = extract_signals_from_text(
            "Display flickering observed on multi-monitor setups.",
            ProviderId::Nvidia,
            "566.36",
            SourceKind::OfficialErrata,
            "https://www.nvidia.com/release-notes",
        )
        .pop()
        .unwrap();
        store.insert_report(&report).unwrap();

        // Recreate the original schema with a valid report written before authentication.
        store
            .conn
            .execute_batch(
                "ALTER TABLE reports DROP COLUMN authenticated;
                 PRAGMA user_version = 0;",
            )
            .unwrap();
        store.init(false).unwrap();

        let stored: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM reports", [], |row| row.get(0))
            .unwrap();
        assert_eq!(stored, 1);
        assert_eq!(store.count_reports().unwrap(), 0);
        assert!(store
            .query_reports(report.provider, &report.driver_version)
            .unwrap()
            .is_empty());

        store.insert_report(&report).unwrap();
        store.init(false).unwrap();
        assert_eq!(store.count_reports().unwrap(), 1);
        let reports = store
            .query_reports(report.provider, &report.driver_version)
            .unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].id, report.id);
    }
}
