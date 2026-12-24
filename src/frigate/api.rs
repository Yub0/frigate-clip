use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde::Deserialize;

use super::config::FrigateConfig;
use crate::media::snapshot::SnapshotAuth;
use crate::redact::redact;

pub const ATTEMPTS: u32 = 3;
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEADLINE: Duration = Duration::from_secs(15);
pub const BACKOFFS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraInfo {
    pub friendly_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrigateCameras {
    pub cameras: BTreeMap<String, CameraInfo>,
}

#[derive(Deserialize)]
struct RawConfigResponse {
    #[serde(default)]
    cameras: BTreeMap<String, RawCameraInfo>,
}

#[derive(Deserialize)]
struct RawCameraInfo {
    friendly_name: Option<String>,
}

#[async_trait]
pub trait FrigateApi: Send + Sync {
    async fn config(&self) -> Result<FrigateCameras>;
}

pub struct ReqwestApi {
    client: reqwest::Client,
    config_url: String,
    auth: Option<SnapshotAuth>,
}

impl ReqwestApi {
    pub fn new(frigate: &FrigateConfig) -> Result<Self> {
        Self::build(frigate, ATTEMPT_TIMEOUT)
    }

    fn build(frigate: &FrigateConfig, timeout: Duration) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .context("building Frigate HTTP client")?;
        Ok(Self {
            client,
            config_url: frigate.config_url(),
            auth: frigate.snapshot_auth(),
        })
    }

    fn redact_error(&self, msg: &str) -> String {
        let masked = redact(msg);
        match &self.auth {
            Some(auth) => auth.redact(&masked),
            None => masked,
        }
    }
}

#[async_trait]
impl FrigateApi for ReqwestApi {
    async fn config(&self) -> Result<FrigateCameras> {
        let mut req = self.client.get(&self.config_url);
        if let Some(auth) = &self.auth {
            req = auth.apply(req)?;
        }
        let resp = req.send().await.map_err(|e| {
            anyhow!(
                "GET {} failed: {}",
                redact(&self.config_url),
                self.redact_error(&format!("{e:#}"))
            )
        })?;
        let status = resp.status();
        if !status.is_success() {
            bail!("GET {} returned HTTP {status}", redact(&self.config_url));
        }
        let body = resp.bytes().await.map_err(|e| {
            anyhow!(
                "GET {} failed: {}",
                redact(&self.config_url),
                self.redact_error(&format!("{e:#}"))
            )
        })?;
        let raw: RawConfigResponse = serde_json::from_slice(&body)
            .with_context(|| format!("GET {}: invalid JSON response", redact(&self.config_url)))?;
        Ok(FrigateCameras {
            cameras: raw
                .cameras
                .into_iter()
                .map(|(key, cam)| {
                    (
                        key,
                        CameraInfo {
                            friendly_name: cam.friendly_name,
                        },
                    )
                })
                .collect(),
        })
    }
}

type SleepFn = Arc<dyn Fn(Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
type NowFn = Arc<dyn Fn() -> Instant + Send + Sync>;

#[derive(Clone)]
pub struct RetryOptions {
    pub attempts: u32,
    pub per_attempt_timeout: Duration,
    pub backoff: Vec<Duration>,
    pub deadline: Duration,
    pub sleep: SleepFn,
    pub now: NowFn,
}

impl Default for RetryOptions {
    fn default() -> Self {
        Self {
            attempts: ATTEMPTS,
            per_attempt_timeout: ATTEMPT_TIMEOUT,
            backoff: BACKOFFS.to_vec(),
            deadline: DEADLINE,
            sleep: Arc::new(|d| Box::pin(tokio::time::sleep(d))),
            now: Arc::new(Instant::now),
        }
    }
}

pub async fn fetch_config(
    api: &dyn FrigateApi,
    url: &str,
    opts: &RetryOptions,
) -> Result<FrigateCameras> {
    let redacted_url = redact(url);
    let start = (opts.now)();
    let mut last_error = String::from("no attempt made");
    let mut deadline_hit = false;
    for attempt in 1..=opts.attempts {
        let elapsed = (opts.now)().saturating_duration_since(start);
        let limit = opts
            .deadline
            .saturating_sub(elapsed)
            .min(opts.per_attempt_timeout);
        let result = match tokio::time::timeout(limit, api.config()).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!("timed out after {} s", limit.as_secs())),
        };
        match result {
            Ok(cameras) => return Ok(cameras),
            Err(e) => {
                last_error = redact(&format!("{e:#}"));
                tracing::warn!(url = %redacted_url, attempt, error = %last_error, "Frigate config request failed");
            }
        }
        let elapsed = (opts.now)().saturating_duration_since(start);
        if elapsed >= opts.deadline {
            deadline_hit = true;
            break;
        }
        if attempt == opts.attempts {
            break;
        }
        let backoff = opts
            .backoff
            .get((attempt - 1) as usize)
            .copied()
            .unwrap_or_default();
        if elapsed + backoff >= opts.deadline {
            deadline_hit = true;
            break;
        }
        (opts.sleep)(backoff).await;
    }
    if deadline_hit {
        bail!(
            "Frigate discovery at {redacted_url} exceeded {} s deadline: {last_error}",
            opts.deadline.as_secs()
        );
    }
    bail!(
        "Frigate discovery at {redacted_url} failed after {} attempts: {last_error}",
        opts.attempts
    );
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;

    use super::*;

    fn frigate(base_url: &str, extra: &str) -> FrigateConfig {
        let text = format!(
            r#"
[server]
setup_code = "031-45-154"
state_dir = "/tmp/state"

[frigate]
url = "{base_url}"
mqtt_url = "mqtt://broker:1883"
{extra}
"#
        );
        crate::config::parse_with_env(&text, |_| None)
            .unwrap()
            .frigate
            .unwrap()
    }

    async fn spawn_server(app: Router) -> String {
        use std::future::IntoFuture;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(axum::serve(listener, app).into_future());
        format!("http://{addr}")
    }

    fn mock_config(seen: Arc<Mutex<Vec<Option<String>>>>) -> Router {
        Router::new()
            .route(
                "/api/config",
                get(
                    move |State(seen): State<Arc<Mutex<Vec<Option<String>>>>>,
                          headers: HeaderMap| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(String::from);
                        seen.lock().unwrap().push(auth);
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "cameras": {
                                    "front": {"friendly_name": "Front Door", "ignore": true},
                                    "garden": {}
                                },
                                "other": 1
                            })),
                        )
                    },
                ),
            )
            .with_state(seen)
            .route("/bad-json/api/config", get(|| async { "not json" }))
            .route("/empty/api/config", get(|| async { "{}" }))
            .route(
                "/status/api/config",
                get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "nope") }),
            )
            .route(
                "/slow/api/config",
                get(|| async { tokio::time::sleep(Duration::from_millis(80)).await }),
            )
    }

    #[tokio::test]
    async fn reqwest_api_fetches_config_with_auth() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_server(mock_config(seen.clone())).await;

        let cfg = frigate(&format!("{base}/"), "api_token = \"tok-secret\"");
        let api = ReqwestApi::new(&cfg).unwrap();
        let cams = api.config().await.unwrap();
        assert_eq!(cams.cameras.len(), 2);
        assert_eq!(
            cams.cameras["front"].friendly_name.as_deref(),
            Some("Front Door")
        );
        assert_eq!(cams.cameras["garden"].friendly_name, None);
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[Some("Bearer tok-secret".to_string())]
        );

        let cfg = frigate(&base, "");
        let api = ReqwestApi::new(&cfg).unwrap();
        api.config().await.unwrap();
        assert_eq!(seen.lock().unwrap().last().unwrap(), &None);

        let cfg = frigate(&base, "api_username = \"u\"\napi_password = \"p\"");
        let api = ReqwestApi::new(&cfg).unwrap();
        api.config().await.unwrap();
        assert_eq!(
            seen.lock().unwrap().last().unwrap().as_deref(),
            Some("Basic dTpw")
        );
    }

    #[tokio::test]
    async fn reqwest_api_reports_status_json_and_auth_errors() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_server(mock_config(seen)).await;

        let cfg = frigate(&format!("{base}/status"), "api_token = \"tok-secret\"");
        let err = ReqwestApi::new(&cfg)
            .unwrap()
            .config()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("500"), "{err}");
        assert!(err.contains("/api/config"), "{err}");
        assert!(!err.contains("tok-secret"), "{err}");

        let cfg = frigate(&format!("{base}/bad-json"), "");
        let err = ReqwestApi::new(&cfg)
            .unwrap()
            .config()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid JSON"), "{err}");

        let cfg = frigate(&format!("{base}/empty"), "");
        assert!(
            ReqwestApi::new(&cfg)
                .unwrap()
                .config()
                .await
                .unwrap()
                .cameras
                .is_empty()
        );

        let cfg = frigate(&base, "api_token = \"bad\\ntoken\"");
        let err = ReqwestApi::new(&cfg)
            .unwrap()
            .config()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid auth header value"), "{err}");
        assert!(!err.contains("bad"), "{err}");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let cfg = frigate(
            &format!("http://user:pwsecret@127.0.0.1:{port}"),
            "api_token = \"tok-secret\"",
        );
        let err = ReqwestApi::new(&cfg)
            .unwrap()
            .config()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("GET http://***:***@127.0.0.1"), "{err}");
        assert!(!err.contains("pwsecret"), "{err}");
        assert!(!err.contains("tok-secret"), "{err}");

        let base = spawn_truncated_server().await;
        let cfg = frigate(&base, "api_token = \"tok-secret\"");
        let err = ReqwestApi::new(&cfg)
            .unwrap()
            .config()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("GET"), "{err}");
        assert!(!err.contains("tok-secret"), "{err}");
    }

    async fn spawn_truncated_server() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"cameras\"")
                .await;
            let _ = sock.shutdown().await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn reqwest_api_timeout_is_reported() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let base = spawn_server(mock_config(seen)).await;
        let cfg = frigate(&format!("{base}/slow"), "");
        let api = ReqwestApi::build(&cfg, Duration::from_millis(20)).unwrap();
        let start = Instant::now();
        let err = api.config().await.unwrap_err().to_string();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(err.contains("GET"), "{err}");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    struct ScriptedApi {
        calls: Arc<AtomicUsize>,
        results: Mutex<VecDeque<Result<FrigateCameras, String>>>,
        delay: Option<Duration>,
        now: Option<Arc<Mutex<Instant>>>,
        step: Duration,
    }

    impl ScriptedApi {
        fn new(results: Vec<Result<FrigateCameras, String>>) -> Self {
            Self {
                calls: Arc::new(AtomicUsize::new(0)),
                results: Mutex::new(results.into()),
                delay: None,
                now: None,
                step: Duration::ZERO,
            }
        }
    }

    #[async_trait]
    impl FrigateApi for ScriptedApi {
        async fn config(&self) -> Result<FrigateCameras> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(now) = &self.now {
                *now.lock().unwrap() += self.step;
            }
            if let Some(delay) = self.delay {
                tokio::time::sleep(delay).await;
            }
            let result = self
                .results
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted result");
            match result {
                Ok(cams) => Ok(cams),
                Err(msg) => Err(anyhow!("{msg}")),
            }
        }
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn fake_opts(sleeps: &Arc<Mutex<Vec<Duration>>>, now: &Arc<Mutex<Instant>>) -> RetryOptions {
        let sleeps = sleeps.clone();
        let now = now.clone();
        RetryOptions {
            sleep: Arc::new(move |d| {
                sleeps.lock().unwrap().push(d);
                Box::pin(async {})
            }),
            now: Arc::new(move || *now.lock().unwrap()),
            ..Default::default()
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retries_transport_and_status_failures_with_backoff() {
        let cap = Capture::default();
        let cap2 = cap.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || cap2.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let ok = FrigateCameras {
            cameras: BTreeMap::from([(
                "front".to_string(),
                CameraInfo {
                    friendly_name: None,
                },
            )]),
        };
        let api = ScriptedApi::new(vec![
            Err("HTTP 500 Internal Server Error".into()),
            Err("connection refused".into()),
            Ok(ok.clone()),
        ]);
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let now = Arc::new(Mutex::new(Instant::now()));
        let opts = fake_opts(&sleeps, &now);
        std::io::Write::flush(&mut Capture::default()).unwrap();
        let got = fetch_config(&api, "http://user:pwsecret@frigate:5000", &opts)
            .await
            .unwrap();
        assert_eq!(got, ok);
        assert_eq!(api.calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            *sleeps.lock().unwrap(),
            vec![Duration::from_secs(1), Duration::from_secs(2)]
        );
        let logs = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            logs.matches("Frigate config request failed").count(),
            2,
            "{logs}"
        );
        assert!(logs.contains("http://***:***@frigate:5000"), "{logs}");
        assert!(logs.contains("HTTP 500"), "{logs}");
        assert!(logs.contains("connection refused"), "{logs}");
        assert!(!logs.contains("pwsecret"), "{logs}");
    }

    #[tokio::test]
    async fn fails_after_three_attempts_with_redacted_url() {
        let api = ScriptedApi::new(vec![
            Err("first cause".into()),
            Err("second cause".into()),
            Err("final cause".into()),
        ]);
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let now = Arc::new(Mutex::new(Instant::now()));
        let opts = fake_opts(&sleeps, &now);
        let err = fetch_config(&api, "http://admin:secret@broker/x", &opts)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(api.calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            *sleeps.lock().unwrap(),
            vec![Duration::from_secs(1), Duration::from_secs(2)]
        );
        assert!(err.contains("failed after 3 attempts"), "{err}");
        assert!(err.contains("http://***:***@broker/x"), "{err}");
        assert!(err.contains("final cause"), "{err}");
        assert!(!err.contains("secret"), "{err}");
    }

    #[tokio::test]
    async fn attempt_timeout_is_retried() {
        let mut api = ScriptedApi::new(vec![Err("never".into())]);
        api.delay = Some(Duration::from_millis(80));
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let now = Arc::new(Mutex::new(Instant::now()));
        let mut opts = fake_opts(&sleeps, &now);
        opts.attempts = 1;
        opts.per_attempt_timeout = Duration::from_millis(10);
        let err = fetch_config(&api, "http://frigate:5000", &opts)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"), "{err}");
        assert_eq!(api.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn deadline_stops_retries() {
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let now = Arc::new(Mutex::new(Instant::now()));

        let mut api = ScriptedApi::new(vec![Err("slow".into()), Err("slow2".into())]);
        api.now = Some(now.clone());
        api.step = Duration::from_secs(16);
        let opts = fake_opts(&sleeps, &now);
        let err = fetch_config(&api, "http://frigate:5000", &opts)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("deadline"), "{err}");
        assert_eq!(api.calls.load(Ordering::SeqCst), 1);
        assert!(sleeps.lock().unwrap().is_empty());

        *now.lock().unwrap() = Instant::now();
        let mut api = ScriptedApi::new(vec![Err("slow".into()), Err("slow2".into())]);
        api.now = Some(now.clone());
        api.step = Duration::from_secs(14);
        let err = fetch_config(&api, "http://frigate:5000", &opts)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("deadline"), "{err}");
        assert_eq!(api.calls.load(Ordering::SeqCst), 1);
        assert!(sleeps.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn default_retry_options_use_expected_defaults() {
        let opts = RetryOptions::default();
        assert_eq!(opts.attempts, 3);
        assert_eq!(opts.per_attempt_timeout, Duration::from_secs(5));
        assert_eq!(
            opts.backoff,
            vec![Duration::from_secs(1), Duration::from_secs(2)]
        );
        assert_eq!(opts.deadline, Duration::from_secs(15));
        let _ = (opts.now)();
        (opts.sleep)(Duration::ZERO).await;
    }
}
