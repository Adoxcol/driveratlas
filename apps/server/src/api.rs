use crate::store::ServerStore;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use driveratlas_core::{ProviderId, RecommendationChannel};
use driveratlas_reputation::{
    EvidenceReport, HardwareProfile, ReputationAssessment, SourceKind, assess_driver,
    extract_signals_from_text, sanitize_untrusted_text,
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

pub type SharedStore = Arc<Mutex<ServerStore>>;

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub reports_count: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReputationQueryRequest {
    pub provider: ProviderId,
    pub driver_version: String,
    #[serde(default)]
    pub channel: RecommendationChannel,
    #[serde(default)]
    pub hardware_profile: HardwareProfile,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IngestTextRequest {
    pub provider: ProviderId,
    pub driver_version: String,
    pub source_kind: SourceKind,
    pub source_url: String,
    pub raw_text: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IngestTextResponse {
    pub ingested: usize,
}

pub fn build_router(store: SharedStore) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/reputation/query", post(query_reputation_handler))
        .route("/v1/reports", post(submit_report_handler))
        .route("/v1/ingest/text", post(ingest_text_handler))
        .with_state(store)
}

async fn health_handler(State(store): State<SharedStore>) -> Result<Json<HealthResponse>, StatusCode> {
    let count = store
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .count_reports()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(HealthResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        reports_count: count,
    }))
}

async fn query_reputation_handler(
    State(store): State<SharedStore>,
    Json(req): Json<ReputationQueryRequest>,
) -> Result<Response, StatusCode> {
    if req.driver_version.trim().is_empty() || req.driver_version.len() > 64 {
        return Err(StatusCode::BAD_REQUEST);
    }

    let reports = store
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .query_reports(req.provider, &req.driver_version)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let assessment: ReputationAssessment = assess_driver(
        req.provider,
        req.driver_version.trim(),
        &reports,
        &req.hardware_profile,
        req.channel,
    );

    let mut resp = Json(assessment).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    Ok(resp)
}

async fn submit_report_handler(
    State(store): State<SharedStore>,
    Json(mut report): Json<EvidenceReport>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    if report.driver_version.trim().is_empty() || report.driver_version.len() > 64 {
        return Err((StatusCode::BAD_REQUEST, "invalid driver_version".to_string()));
    }
    if !report.source_url.trim().starts_with("https://") {
        return Err((
            StatusCode::BAD_REQUEST,
            "source_url must use https://".to_string(),
        ));
    }

    report.summary = sanitize_untrusted_text(&report.summary, 280);
    if report.summary.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "summary cannot be empty".to_string()));
    }
    report.workaround = report
        .workaround
        .as_deref()
        .map(|w| sanitize_untrusted_text(w, 280))
        .filter(|w| !w.is_empty());
    report.hardware_model = report
        .hardware_model
        .as_deref()
        .map(|m| sanitize_untrusted_text(m, 96))
        .filter(|m| !m.is_empty());
    if report.id.trim().is_empty() {
        report.id = format!(
            "rpt-{}-{}",
            report.provider.slug(),
            report.driver_version.trim()
        );
    }

    store
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?
        .insert_report(&report)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "status": "accepted", "id": report.id })),
    ))
}

async fn ingest_text_handler(
    State(store): State<SharedStore>,
    Json(req): Json<IngestTextRequest>,
) -> Result<Json<IngestTextResponse>, (StatusCode, String)> {
    if !req.source_url.trim().starts_with("https://") {
        return Err((
            StatusCode::BAD_REQUEST,
            "source_url must use https://".to_string(),
        ));
    }
    let extracted = extract_signals_from_text(
        &req.raw_text,
        req.provider,
        &req.driver_version,
        req.source_kind,
        &req.source_url,
    );

    let mut guard = store
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;

    let mut count = 0usize;
    for r in &extracted {
        guard
            .insert_report(r)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        count += 1;
    }

    Ok(Json(IngestTextResponse { ingested: count }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use driveratlas_core::RecommendationState;
    use driveratlas_reputation::{IssueCategory, IssueSeverity};
    use tower::ServiceExt;

    #[tokio::test]
    async fn server_health_ingest_submit_and_query_workflow() {
        let store = Arc::new(Mutex::new(ServerStore::open_in_memory().unwrap()));
        let app = build_router(store);

        // 1. Health check
        let resp = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 2. Submit 20 positive telemetry reports
        for i in 0..20 {
            let report = EvidenceReport {
                id: format!("tel-{i}"),
                driver_version: "566.36".to_string(),
                provider: ProviderId::Nvidia,
                hardware_vendor_id: Some("10DE".to_string()),
                hardware_device_id: Some("2786".to_string()),
                subsys_id: None,
                hardware_model: None,
                os_build: None,
                multi_monitor: None,
                source_kind: SourceKind::VerifiedTelemetry,
                source_url: "https://driveratlas.org/telemetry".to_string(),
                report_age_days: 2,
                category: IssueCategory::PositiveOutcome,
                severity: IssueSeverity::Info,
                is_positive_outcome: true,
                reproduced: true,
                resolved: false,
                corroboration_count: 1,
                summary: format!("Clean run {i}"),
                workaround: None,
                cvss_score: None,
                cisa_kev: false,
            };
            let req = Request::post("/v1/reports")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&report).unwrap()))
                .unwrap();
            let r = app.clone().oneshot(req).await.unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
        }

        // 3. Ingest untrusted release notes mentioning multi-monitor flicker
        let ingest_body = serde_json::json!({
            "provider": "Nvidia",
            "driver_version": "566.36",
            "source_kind": "OfficialErrata",
            "source_url": "https://us.download.nvidia.com/Windows/566.36/notes.pdf",
            "raw_text": "Open Issues:\n- Display flickering observed on multi-monitor G-Sync setups."
        });
        let r = app
            .clone()
            .oneshot(
                Request::post("/v1/ingest/text")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&ingest_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // 4. Query for multi-monitor user -> UseCaution despite high global score
        let q_body = ReputationQueryRequest {
            provider: ProviderId::Nvidia,
            driver_version: "566.36".to_string(),
            channel: RecommendationChannel::Stable,
            hardware_profile: HardwareProfile {
                vendor_id: Some("10DE".to_string()),
                device_id: Some("2786".to_string()),
                subsys_id: None,
                os_build: None,
                is_oem_system: false,
                multi_monitor: Some(true),
            },
        };
        let q_resp = app
            .oneshot(
                Request::post("/v1/reputation/query")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&q_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(q_resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(q_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let assessment: ReputationAssessment = serde_json::from_slice(&bytes).unwrap();
        assert!(assessment.global.score.unwrap() >= 80);
        assert_eq!(assessment.personal.state, RecommendationState::UseCaution);
    }
}
