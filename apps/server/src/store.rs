use driveratlas_core::ProviderId;
use driveratlas_reputation::EvidenceReport;
use driveratlas_reputation::dedup::normalize_fingerprint;
use rusqlite::{Connection, params};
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
        let store = Self { conn };
        store.init(true)?;
        Ok(store)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init(false)?;
        Ok(store)
    }

    fn init(&self, enable_wal: bool) -> Result<(), rusqlite::Error> {
        if enable_wal {
            self.conn.pragma_update(None, "journal_mode", "WAL")?;
        }
        self.conn.execute_batch(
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
        Ok(())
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
                "INSERT OR REPLACE INTO reports (id, provider, driver_version, fingerprint, report_json, created_at_epoch)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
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
                "SELECT report_json FROM reports WHERE provider = ?1 AND driver_version = ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(
                params![provider.slug(), driver_version.trim().to_ascii_lowercase()],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| e.to_string())?;

        let mut out = Vec::new();
        for row in rows {
            let raw = row.map_err(|e| e.to_string())?;
            if let Ok(parsed) = serde_json::from_str::<EvidenceReport>(&raw) {
                out.push(parsed);
            }
        }
        Ok(out)
    }

    pub fn count_reports(&self) -> Result<usize, String> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM reports", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        Ok(count.max(0) as usize)
    }
}
