use crate::store::ServerStore;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use driveratlas_core::{ProviderId, RecommendationChannel};
use driveratlas_reputation::{
    EvidenceReport, FeedbackSubmission, HardwareProfile, ReputationAssessment, SourceKind, assess_driver,
    extract_signals_from_text, sanitize_untrusted_text,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;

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

pub fn build_router(store: SharedStore, write_token: Option<&str>, enable_feedback: bool) -> Router {
    let token_hash = write_token.map(|token| <[u8; 32]>::from(Sha256::digest(token)));
    let write_routes = Router::new()
        .route("/v1/reports", post(submit_report_handler))
        .route("/v1/ingest/text", post(ingest_text_handler))
        .route("/v1/feedback/inbox", get(feedback_inbox_handler))
        .route_layer(middleware::from_fn_with_state(
            token_hash,
            require_write_token,
        ));

    let router = Router::new()
        .route("/health", get(health_handler))
        .route("/v1/reputation/query", post(query_reputation_handler))
        .merge(write_routes);
    let router = if enable_feedback {
        router.route("/v1/feedback", post(submit_feedback_handler).layer(DefaultBodyLimit::max(4096)))
    } else { router };
    router.with_state(store)
}

async fn submit_feedback_handler(
    State(store): State<SharedStore>, Json(submission): Json<FeedbackSubmission>,
) -> Result<StatusCode, StatusCode> {
    if !submission.valid() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let accepted = store.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .save_feedback(&submission).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if accepted { Ok(StatusCode::ACCEPTED) } else { Err(StatusCode::SERVICE_UNAVAILABLE) }
}

async fn feedback_inbox_handler(State(store): State<SharedStore>) -> Result<Json<Vec<FeedbackSubmission>>, StatusCode> {
    let inbox = store.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .feedback_inbox().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(inbox))
}

async fn require_write_token(
    State(token_hash): State<Option<[u8; 32]>>,
    request: Request,
    next: Next,
) -> Response {
    let Some(expected) = token_hash else {
        return (StatusCode::SERVICE_UNAVAILABLE, "report writes are disabled").into_response();
    };

    let authorization = request.headers().get(header::AUTHORIZATION);
    if let Some((_, token)) = authorization
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
    {
        let supplied: [u8; 32] = Sha256::digest(token.trim_start_matches(' ')).into();
        if bool::from(expected.ct_eq(&supplied)) {
            return next.run(request).await;
        }
    }

    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
    )
        .into_response()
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
    if report.machine_id.is_some() && report.scoring_machine().is_none() {
        return Err((StatusCode::BAD_REQUEST,
            "machine_id requires verified evidence, 32 hex digits, vendor and device IDs, and a numeric Windows build".into()));
    }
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
    report.configuration = report
        .configuration
        .as_deref()
        .map(|value| sanitize_untrusted_text(value, 160))
        .filter(|value| !value.is_empty());
    if let Some(date) = &report.published_on {
        let bytes = date.as_bytes();
        if bytes.len() != 10 || bytes.iter().enumerate().any(|(index, byte)| {
            if matches!(index, 4 | 7) { *byte != b'-' } else { !byte.is_ascii_digit() }
        }) {
            return Err((StatusCode::BAD_REQUEST, "published_on must use YYYY-MM-DD".to_string()));
        }
    }
    if report.id.trim().is_empty() {
        report.id = report.content_id("rpt");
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
    if matches!(req.source_kind, SourceKind::VerifiedTelemetry | SourceKind::ReproducedBug) {
        return Err((StatusCode::BAD_REQUEST, "verified outcomes require a curated structured report".to_string()));
    }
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

    const WRITE_TOKEN: &str = "curator-test-token-not-used-in-production";

    #[tokio::test]
    async fn feedback_is_opt_in_bounded_and_deduplicated_outside_scores() {
        let store = Arc::new(Mutex::new(ServerStore::open_in_memory().unwrap()));
        let body = serde_json::json!({
            "contributor_id": "0123456789abcdef0123456789abcdef", "provider": "Realtek",
            "driver_version": "10.56.20.1104", "vendor_id": "0BDA", "device_id": "8153",
            "hardware_revision": "3111", "os_build": "19045", "outcome": "WorkingNormally"
        });
        let request = |data: &serde_json::Value| Request::post("/v1/feedback")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(data).unwrap())).unwrap();
        let disabled = build_router(Arc::clone(&store), Some(WRITE_TOKEN), false);
        assert_eq!(disabled.oneshot(request(&body)).await.unwrap().status(), StatusCode::NOT_FOUND);
        let app = build_router(Arc::clone(&store), Some(WRITE_TOKEN), true);
        assert_eq!(app.clone().oneshot(request(&body)).await.unwrap().status(), StatusCode::ACCEPTED);
        let mut repeated = body.clone();
        repeated["outcome"] = serde_json::json!("HavingIssues");
        assert_eq!(app.clone().oneshot(request(&repeated)).await.unwrap().status(), StatusCode::ACCEPTED);
        let mut invalid = body.clone();
        invalid["contributor_id"] = serde_json::json!("bad");
        assert_eq!(app.clone().oneshot(request(&invalid)).await.unwrap().status(), StatusCode::BAD_REQUEST);
        let response = app.clone().oneshot(Request::get("/v1/feedback/inbox").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = app.oneshot(Request::get("/v1/feedback/inbox")
            .header(header::AUTHORIZATION, format!("Bearer {WRITE_TOKEN}")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let inbox = store.lock().unwrap().feedback_inbox().unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].outcome, driveratlas_reputation::FeedbackOutcome::HavingIssues);
        assert_eq!(store.lock().unwrap().count_reports().unwrap(), 0);
    }

    #[tokio::test]
    async fn reports_without_ids_do_not_overwrite_each_other() {
        let store = Arc::new(Mutex::new(ServerStore::open_in_memory().unwrap()));
        let app = build_router(Arc::clone(&store), Some(WRITE_TOKEN), false);
        let mut ids = Vec::new();
        // Two distinct reports for one version, plus an exact resubmission of the first.
        for summary in ["Black screen after resume", "Fan curve ignored at idle", "Black screen after resume"] {
            let body = serde_json::json!({
                "id": "", "driver_version": "566.36", "provider": "Nvidia",
                "hardware_vendor_id": null, "hardware_device_id": null, "subsys_id": null,
                "hardware_model": null, "os_build": null, "multi_monitor": null,
                "source_kind": "ForumReport", "source_url": "https://forums.example/thread",
                "report_age_days": 1, "category": "BlackScreen", "severity": "High",
                "is_positive_outcome": false, "reproduced": false, "resolved": false,
                "corroboration_count": 1, "summary": summary, "workaround": null,
                "cvss_score": null, "cisa_kev": false
            });
            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/reports")
                        .header("content-type", "application/json")
                        .header(header::AUTHORIZATION, format!("Bearer {WRITE_TOKEN}"))
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            ids.push(json["id"].as_str().unwrap().to_string());
        }
        assert_ne!(ids[0], ids[1]);
        assert_eq!(ids[0], ids[2], "identical evidence resubmits idempotently");
        assert_eq!(store.lock().unwrap().count_reports().unwrap(), 2);
    }

    #[tokio::test]
    async fn both_write_routes_require_curator_authentication() {
        let store = Arc::new(Mutex::new(ServerStore::open_in_memory().unwrap()));
        for (configured, supplied, expected_status) in [
            (None, Some(WRITE_TOKEN), StatusCode::SERVICE_UNAVAILABLE),
            (Some(WRITE_TOKEN), None, StatusCode::UNAUTHORIZED),
            (Some(WRITE_TOKEN), Some("wrong-token"), StatusCode::UNAUTHORIZED),
        ] {
            let app = build_router(Arc::clone(&store), configured, false);
            for route in ["/v1/reports", "/v1/ingest/text"] {
                let mut request = Request::post(route).header("content-type", "application/json");
                if let Some(token) = supplied {
                    request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
                }
                let response = app
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected_status, "{route}");
                if expected_status == StatusCode::UNAUTHORIZED {
                    assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
                }
            }
            let health = app
                .oneshot(Request::get("/health").body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(health.status(), StatusCode::OK);
        }
        assert_eq!(store.lock().unwrap().count_reports().unwrap(), 0);
    }

    #[tokio::test]
    async fn server_health_ingest_submit_and_query_workflow() {
        let store = Arc::new(Mutex::new(ServerStore::open_in_memory().unwrap()));
        let app = build_router(store, Some(WRITE_TOKEN), false);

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
                machine_id: None,
                driver_version: "566.36".to_string(),
                provider: ProviderId::Nvidia,
                hardware_vendor_id: Some("10DE".to_string()),
                hardware_device_id: Some("2786".to_string()),
                subsys_id: None,
                hardware_revision: None,
                hardware_model: None,
                os_build: None,
                os_family: None,
                configuration: None,
                multi_monitor: None,
                source_kind: SourceKind::VerifiedTelemetry,
                source_url: format!("https://example.test/telemetry/{i}"),
                published_on: None,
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
                .header(header::AUTHORIZATION, format!("Bearer {WRITE_TOKEN}"))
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
                    .header(header::AUTHORIZATION, format!("Bearer {WRITE_TOKEN}"))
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
                hardware_revision: None,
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
