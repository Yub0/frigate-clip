use std::future::{Future, IntoFuture};
use std::sync::{Arc, RwLock, RwLockReadGuard};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::routing::get;
use axum::{Json, Router};

use crate::frigate::status::Status;
use crate::metrics::{CONTENT_TYPE, CameraStatusView, Metrics, StatusView};

pub type SharedStatus = Arc<RwLock<Status>>;

#[derive(Clone)]
struct HttpState {
    status: SharedStatus,
    metrics: Arc<Metrics>,
}

impl HttpState {
    fn read_status(&self) -> RwLockReadGuard<'_, Status> {
        self.status.read().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn router(status: SharedStatus, metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/statusz", get(statusz))
        .route("/metrics", get(metricsz))
        .with_state(HttpState { status, metrics })
}

pub fn serve(
    listener: tokio::net::TcpListener,
    status: SharedStatus,
    metrics: Arc<Metrics>,
) -> impl Future<Output = std::io::Result<()>> {
    axum::serve(listener, router(status, metrics)).into_future()
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<HttpState>) -> (StatusCode, &'static str) {
    let readiness = state.read_status().readiness();
    match readiness.reason_code() {
        None => (StatusCode::OK, "ok"),
        Some(code) => (StatusCode::SERVICE_UNAVAILABLE, code),
    }
}

async fn statusz(State(state): State<HttpState>) -> Json<Status> {
    let snapshot = state.read_status().clone();
    Json(snapshot)
}

async fn metricsz(State(state): State<HttpState>) -> (HeaderMap, String) {
    let view = status_view(&state.read_status());
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    (headers, state.metrics.render_with_status(&view))
}

fn status_view(status: &Status) -> StatusView {
    StatusView {
        ready: status.ready,
        mqtt_connected: status.mqtt_connected,
        mqtt_events_dropped: status.mqtt_events_dropped,
        events_filtered: status.filtered,
        events_malformed: status.malformed,
        cameras: status
            .cameras
            .iter()
            .map(|(key, cam)| {
                (
                    key.clone(),
                    CameraStatusView {
                        motion: cam.motion,
                        active_events: cam.active_events,
                        ingest_connected: cam.ingest_connected,
                    },
                )
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::frigate::status::CameraStatus;

    async fn spawn_health(status: SharedStatus) -> String {
        spawn_health_with(status, Arc::new(Metrics::new())).await
    }

    async fn spawn_health_with(status: SharedStatus, metrics: Arc<Metrics>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, status, metrics));
        format!("http://{addr}")
    }

    fn status(ready: bool) -> SharedStatus {
        Arc::new(RwLock::new(Status {
            ready,
            ..Default::default()
        }))
    }

    #[tokio::test]
    async fn healthz_returns_ok() {
        let base = spawn_health(status(false)).await;
        let resp = reqwest::get(format!("{base}/healthz")).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn readyz_reason_codes() {
        let shared = status(false);
        let base = spawn_health(shared.clone()).await;
        let client = reqwest::Client::new();

        let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(resp.status(), 503);
        assert_eq!(resp.text().await.unwrap(), "starting");

        {
            let mut s = shared.write().unwrap();
            s.ready = true;
            s.frigate_configured = true;
            s.mqtt_connected = false;
        }
        let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(resp.status(), 503);
        assert_eq!(resp.text().await.unwrap(), "mqtt_disconnected");

        shared.write().unwrap().mqtt_connected = true;
        let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "ok");

        shared.write().unwrap().discovery_failed = true;
        let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(resp.status(), 503);
        assert_eq!(resp.text().await.unwrap(), "discovery_failed");

        {
            let mut s = shared.write().unwrap();
            s.discovery_failed = false;
            s.mqtt_connected = false;
            s.frigate_configured = false;
        }
        let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn statusz_json_shape_and_privacy() {
        let shared = status(false);
        {
            let mut s = shared.write().unwrap();
            s.ready = true;
            s.frigate_configured = true;
            s.mqtt_connected = false;
            s.mqtt_last_error_kind = Some("io".into());
            s.mqtt_events_dropped = 7;
            s.filtered = 8;
            s.malformed = 9;
            s.cameras = BTreeMap::from([
                (
                    "garden".into(),
                    CameraStatus {
                        motion: false,
                        active_events: 0,
                        ingest_connected: true,
                    },
                ),
                (
                    "front".into(),
                    CameraStatus {
                        motion: true,
                        active_events: 2,
                        ingest_connected: true,
                    },
                ),
            ]);
        }
        let base = spawn_health(shared).await;
        let resp = reqwest::get(format!("{base}/statusz")).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        let body = resp.text().await.unwrap();
        assert!(
            !body.contains("http://")
                && !body.contains("rtsp://")
                && !body.contains("password")
                && !body.contains("token")
                && !body.contains("payload")
                && !body.contains("secret"),
            "{body}"
        );
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        let obj = value.as_object().unwrap();
        let expected: std::collections::BTreeSet<&str> = [
            "ready",
            "mqtt_connected",
            "mqtt_last_error_kind",
            "mqtt_events_dropped",
            "filtered",
            "malformed",
            "cameras",
        ]
        .into_iter()
        .collect();
        assert_eq!(
            obj.keys()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>(),
            expected
        );
        assert_eq!(obj["ready"], true);
        assert_eq!(obj["mqtt_connected"], false);
        assert_eq!(obj["mqtt_last_error_kind"], "io");
        assert_eq!(obj["mqtt_events_dropped"], 7);
        assert_eq!(obj["filtered"], 8);
        assert_eq!(obj["malformed"], 9);
        let cameras = obj["cameras"].as_array().unwrap();
        assert_eq!(cameras.len(), 2);
        assert_eq!(cameras[0]["key"], "front");
        assert_eq!(cameras[0]["motion"], true);
        assert_eq!(cameras[0]["active_events"], 2);
        assert_eq!(cameras[0]["ingest_connected"], true);
        assert_eq!(cameras[1]["key"], "garden");
        assert_eq!(cameras[1]["motion"], false);
        assert_eq!(cameras[1]["active_events"], 0);
        assert_eq!(cameras[1]["ingest_connected"], true);
    }

    #[tokio::test]
    async fn metrics_route_returns_prometheus_text() {
        let shared = status(true);
        let metrics = Arc::new(Metrics::new());
        let garden = metrics.camera("garden");
        garden.snapshot_request();
        let base = spawn_health_with(shared, metrics).await;
        let resp = reqwest::get(format!("{base}/metrics")).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            CONTENT_TYPE
        );
        let body = resp.text().await.unwrap();
        assert!(
            body.lines()
                .any(|l| l == "frigate_clip_snapshot_requests_total{camera=\"garden\"} 1"),
            "{body}"
        );
        assert!(body.lines().any(|l| l == "frigate_clip_ready 1"), "{body}");
    }

    #[test]
    fn status_view_maps_all_fields() {
        let mut status = Status {
            ready: true,
            frigate_configured: true,
            discovery_failed: true,
            mqtt_connected: true,
            mqtt_events_dropped: 7,
            filtered: 8,
            malformed: 9,
            ..Status::default()
        };
        status.cameras.insert(
            "front".into(),
            CameraStatus {
                motion: true,
                active_events: 2,
                ingest_connected: true,
            },
        );
        status.cameras.insert(
            "garden".into(),
            CameraStatus {
                motion: false,
                active_events: 0,
                ingest_connected: false,
            },
        );
        let view = status_view(&status);
        assert_eq!(
            view,
            StatusView {
                ready: true,
                mqtt_connected: true,
                mqtt_events_dropped: 7,
                events_filtered: 8,
                events_malformed: 9,
                cameras: BTreeMap::from([
                    (
                        "front".into(),
                        CameraStatusView {
                            motion: true,
                            active_events: 2,
                            ingest_connected: true,
                        },
                    ),
                    (
                        "garden".into(),
                        CameraStatusView {
                            motion: false,
                            active_events: 0,
                            ingest_connected: false,
                        },
                    ),
                ]),
            }
        );
    }

    #[tokio::test]
    async fn existing_health_routes_still_work() {
        let shared = status(true);
        let base = spawn_health(shared).await;
        let client = reqwest::Client::new();
        let health = client.get(format!("{base}/healthz")).send().await.unwrap();
        assert_eq!(health.status(), 200);
        assert_eq!(health.text().await.unwrap(), "ok");
        let ready = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(ready.status(), 200);
        assert_eq!(ready.text().await.unwrap(), "ok");
        let statusz = client.get(format!("{base}/statusz")).send().await.unwrap();
        assert_eq!(statusz.status(), 200);
        let value: serde_json::Value =
            serde_json::from_str(&statusz.text().await.unwrap()).unwrap();
        assert_eq!(value["ready"], true);
    }
}
