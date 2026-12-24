mod common;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use common::{FakeRtsp, MockFrigate, TestBroker, free_consecutive_ports, free_port_outside};
use reqwest::Client;
use serde_json::Value;
use tempfile::TempDir;

const API_TOKEN: &str = "e2e-api-token-7f3c9a";
const MQTT_PASSWORD: &str = "e2e-mqtt-pass-91bd";
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn render_config(
    state_dir: &Path,
    health_port: u16,
    base_port: u16,
    frigate_url: &str,
    mqtt_url: &str,
    rtsp: &FakeRtsp,
    extra: &str,
) -> String {
    let main_template = rtsp.template("_main");
    let sub_template = rtsp.template("_sub");
    format!(
        r#"[server]
setup_code = "031-45-154"
state_dir = {state_dir:?}
bind = "127.0.0.1"
base_port = {base_port}
health_port = {health_port}
info_wait_secs = 3
motion_hold_secs = 1

[frigate]
url = {frigate_url:?}
mqtt_url = {mqtt_url:?}
stream_main_template = {main_template:?}
stream_sub_template = {sub_template:?}
{extra}
"#
    )
}

fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn read_log(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    strip_ansi(&String::from_utf8_lossy(&bytes))
}

async fn spawn_child(
    dir: &Path,
    state_dir: &Path,
    frigate_url: &str,
    mqtt_url: &str,
    rtsp: &FakeRtsp,
    extra: &str,
    env: &[(&str, &str)],
) -> (Child, PathBuf, String, Client) {
    let config_path = dir.join("config.toml");
    let client = Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("http client");
    let mut last_log = String::new();
    'attempts: for attempt in 0..3 {
        let base_port = free_consecutive_ports(2);
        let health_port = free_port_outside(base_port, 100);
        let config = render_config(
            state_dir,
            health_port,
            base_port,
            frigate_url,
            mqtt_url,
            rtsp,
            extra,
        );
        std::fs::write(&config_path, config).expect("write e2e config");
        let log_path = dir.join(format!("child-{attempt}.log"));
        let log = File::create(&log_path).expect("create log file");
        let err_log = log.try_clone().expect("clone log handle");
        let mut command = Command::new(env!("CARGO_BIN_EXE_frigate-clip"));
        command
            .arg("--config")
            .arg(&config_path)
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(err_log));
        for (key, value) in env {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("spawn frigate-clip");
        let base = format!("http://127.0.0.1:{health_port}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(resp) = client.get(format!("{base}/healthz")).send().await
                && resp.status() == 200
            {
                return (child, log_path, base, client);
            }
            if let Ok(Some(status)) = child.try_wait() {
                last_log = read_log(&log_path);
                if last_log.contains("Address already in use")
                    || last_log.contains("binding health server")
                    || last_log.contains("listening on")
                {
                    continue 'attempts;
                }
                panic!("child exited early with {status}:\n{last_log}");
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "child did not serve /healthz within 3 s:\n{}",
                    read_log(&log_path)
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    panic!("free-port race persisted after 3 attempts:\n{last_log}");
}

async fn fetch_status(client: &Client, base: &str) -> Value {
    let resp = client
        .get(format!("{base}/statusz"))
        .send()
        .await
        .expect("GET /statusz");
    assert_eq!(resp.status(), 200);
    serde_json::from_str(&resp.text().await.expect("statusz body")).expect("statusz json")
}

async fn eventual<T>(
    timeout: Duration,
    what: &str,
    mut probe: impl AsyncFnMut() -> Option<T>,
) -> T {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(value) = probe().await {
            return value;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out after {timeout:?} waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_ready(client: &Client, base: &str) -> Value {
    eventual(
        Duration::from_secs(5),
        "readyz 200 and mqtt connected",
        || async {
            let status = fetch_status(client, base).await;
            if status["ready"] == true && status["mqtt_connected"] == true {
                let resp = client
                    .get(format!("{base}/readyz"))
                    .send()
                    .await
                    .expect("GET /readyz");
                if resp.status() == 200 {
                    return Some(status);
                }
            }
            None
        },
    )
    .await
}

async fn wait_subscription(broker: &TestBroker, topic: &str, at_least: usize) {
    eventual(Duration::from_secs(5), "broker subscription", || async {
        (broker.subscription_count(topic) >= at_least).then_some(())
    })
    .await;
}

fn wait_exit_zero(child: &mut Child, log_path: &Path, within: Duration) -> String {
    let deadline = Instant::now() + within;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait child") {
            assert_eq!(status.code(), Some(0), "child exit status: {status:?}");
            let logs = read_log(log_path);
            assert!(
                !logs.to_lowercase().contains("panicked at"),
                "panic in child logs:\n{logs}"
            );
            return logs;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "child did not exit within {within:?}:\n{}",
                read_log(log_path)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn terminate(child: &mut Child, log_path: &Path) -> String {
    let pid = child.id() as i32;
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(rc, 0, "kill(SIGTERM) failed");
    wait_exit_zero(child, log_path, Duration::from_secs(5))
}

fn event_payload(kind: &str, id: &str, camera: &str, label: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","after":{{"id":"{id}","camera":"{camera}","label":"{label}","score":0.9,"current_zones":["porch"],"entered_zones":[]}}}}"#
    )
    .into_bytes()
}

fn state_files(state_dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(state_dir)
        .expect("read state_dir")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.ends_with(".json").then_some(name)
        })
        .collect();
    names.sort();
    names
}

fn read_state(state_dir: &Path, key: &str) -> Value {
    let text = std::fs::read_to_string(state_dir.join(format!("{key}.json"))).expect("state file");
    serde_json::from_str(&text).expect("state json")
}

fn camera_keys(status: &Value) -> Vec<&str> {
    status["cameras"]
        .as_array()
        .expect("cameras array")
        .iter()
        .map(|camera| camera["key"].as_str().expect("camera key"))
        .collect()
}

fn camera<'a>(status: &'a Value, key: &str) -> &'a Value {
    status["cameras"]
        .as_array()
        .expect("cameras array")
        .iter()
        .find(|camera| camera["key"] == key)
        .unwrap_or_else(|| panic!("camera {key} missing from /statusz: {status}"))
}

struct TestEnv {
    tmp: TempDir,
    state_dir: PathBuf,
    config_path: PathBuf,
    frigate: MockFrigate,
    broker: TestBroker,
    rtsp: FakeRtsp,
}

impl TestEnv {
    async fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).expect("state_dir");
        let frigate = MockFrigate::start(Some(API_TOKEN)).await;
        let broker = TestBroker::start().await;
        let rtsp = FakeRtsp::start().await;
        let config_path = tmp.path().join("config.toml");
        Self {
            tmp,
            state_dir,
            config_path,
            frigate,
            broker,
            rtsp,
        }
    }

    fn mqtt_url(&self) -> String {
        self.broker.credential_url("frigate-user", MQTT_PASSWORD)
    }

    async fn spawn(&self, extra: &str, env: &[(&str, &str)]) -> (Child, PathBuf, String, Client) {
        spawn_child(
            self.tmp.path(),
            &self.state_dir,
            &self.frigate.url,
            &self.mqtt_url(),
            &self.rtsp,
            extra,
            env,
        )
        .await
    }

    fn rewrite_config(&self, extra: &str) {
        let base_port = free_consecutive_ports(2);
        let health_port = free_port_outside(base_port, 100);
        let config = render_config(
            &self.state_dir,
            health_port,
            base_port,
            &self.frigate.url,
            &self.mqtt_url(),
            &self.rtsp,
            extra,
        );
        std::fs::write(&self.config_path, config).expect("rewrite config");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_are_structured_and_redacted() {
    let _serial = TEST_LOCK.lock().await;
    let env = TestEnv::start().await;
    let (mut child, log_path, base, client) =
        env.spawn("", &[("FRIGATE_API_TOKEN", API_TOKEN)]).await;

    let status = wait_ready(&client, &base).await;
    assert_eq!(camera_keys(&status), ["front", "garden"]);

    assert_eq!(
        state_files(&env.state_dir),
        ["front.json", "garden.json"],
        "one state file per camera key"
    );
    let mut seeds = Vec::new();
    for key in ["front", "garden"] {
        let state = read_state(&env.state_dir, key);
        seeds.push(state["seed"].as_str().expect("seed").to_string());
    }

    wait_subscription(&env.broker, "frigate/events", 1).await;
    let connects = env.broker.state.lock().unwrap().connects.clone();
    let last = connects.last().expect("mqtt connect recorded");
    assert!(!last.client_id.is_empty());
    assert!(last.clean_session);
    assert_eq!(last.username.as_deref(), Some("frigate-user"));
    assert_eq!(last.password.as_deref(), Some(MQTT_PASSWORD));

    {
        let requests = env.frigate.requests.lock().unwrap().clone();
        let config_req = requests
            .iter()
            .find(|req| req.path == "/api/config")
            .expect("mock Frigate /api/config request");
        assert_eq!(
            config_req.authorization.as_deref(),
            Some(format!("Bearer {API_TOKEN}").as_str())
        );
    }

    let logs = terminate(&mut child, &log_path);
    assert!(
        logs.contains("startup complete: 2 cameras hosted"),
        "{logs}"
    );
    assert!(logs.contains("Frigate discovery found 2 cameras"), "{logs}");
    assert!(logs.contains("camera \"Front Door\""), "{logs}");
    assert!(logs.contains("listening on 127.0.0.1:"), "{logs}");
    assert!(logs.contains("RTSP ingest connected"), "{logs}");
    assert!(logs.contains("MQTT connected"), "{logs}");
    assert!(logs.contains("mqtt://***:***@127.0.0.1"), "{logs}");
    assert!(logs.contains("exiting"), "{logs}");

    for secret in [
        API_TOKEN,
        MQTT_PASSWORD,
        "frigate-user",
        "mqtt://frigate-user",
    ] {
        assert!(!logs.contains(secret), "secret {secret:?} leaked in logs");
    }
    for seed in &seeds {
        assert!(!logs.contains(seed), "pairing seed leaked in logs");
        let bytes = hex::decode(seed).expect("seed hex");
        let encoded = B64.encode(&bytes);
        assert!(
            !logs.contains(&encoded),
            "base64 pairing seed leaked in logs"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_input_and_ffmpeg_failure_do_not_panic() {
    let _serial = TEST_LOCK.lock().await;
    let env = TestEnv::start().await;
    let fakebin = env.tmp.path().join("fakebin");
    std::fs::create_dir_all(&fakebin).expect("fakebin");
    let marker = env.tmp.path().join("ffmpeg-called");
    let script_path = fakebin.join("ffmpeg");
    let script = format!(
        "#!/bin/sh\necho \"$@\" >> {:?}\necho 'fake ffmpeg failure' >&2\nexit 1\n",
        marker.to_str().expect("marker path")
    );
    std::fs::write(&script_path, script).expect("fake ffmpeg");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake ffmpeg");
    }
    let path = format!(
        "{}:{}",
        fakebin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let extra = "labels = [\"person\"]\n[frigate.overrides.front]\nsnapshot = \"http://127.0.0.1:1/none.jpg\"\n";
    let (mut child, log_path, base, client) = env
        .spawn(
            extra,
            &[
                ("FRIGATE_API_TOKEN", API_TOKEN),
                ("PATH", &path),
                // Triggers a one-shot snapshot fetch on Frigate cameras (debug and release builds).
                ("HKSV_E2E_SNAPSHOT", "1"),
            ],
        )
        .await;
    wait_ready(&client, &base).await;
    wait_subscription(&env.broker, "frigate/events", 1).await;

    env.broker
        .publish("frigate/events", b"{not valid json")
        .await;
    env.broker
        .publish("frigate/events", &vec![b'x'; 256 * 1024 + 2048])
        .await;
    env.broker
        .publish(
            "frigate/wrong",
            &event_payload("new", "wrong-topic", "front", "person"),
        )
        .await;
    env.broker
        .publish(
            "frigate/events",
            &event_payload("new", "filtered-1", "front", "car"),
        )
        .await;

    let status = eventual(
        Duration::from_secs(5),
        "malformed and filtered counters",
        || async {
            let status = fetch_status(&client, &base).await;
            (status["malformed"].as_u64().unwrap_or(0) >= 3
                && status["filtered"].as_u64().unwrap_or(0) >= 1)
                .then_some(status)
        },
    )
    .await;
    assert_eq!(status["ready"], true);
    assert_eq!(status["mqtt_connected"], true);

    eventual(Duration::from_secs(5), "fake ffmpeg invocation", || async {
        marker.exists().then_some(())
    })
    .await;

    let resp = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ok");
    assert!(
        child.try_wait().unwrap().is_none(),
        "child exited after faults"
    );

    let logs = terminate(&mut child, &log_path);
    assert!(logs.contains("fake ffmpeg failure"), "{logs}");
    assert!(logs.contains("snapshot failed"), "{logs}");
    assert!(logs.contains("frigate_event_invalid_json"), "{logs}");
    assert!(logs.contains("frigate_mqtt_bad_topic"), "{logs}");
    assert!(logs.contains("frigate_oversize"), "{logs}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_metrics_endpoint_exposes_prometheus_text() {
    let _serial = TEST_LOCK.lock().await;
    let env = TestEnv::start().await;
    let (mut child, log_path, base, client) =
        env.spawn("", &[("FRIGATE_API_TOKEN", API_TOKEN)]).await;
    wait_ready(&client, &base).await;
    let resp = client
        .get(format!("{base}/metrics"))
        .send()
        .await
        .expect("GET /metrics");
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .expect("content-type")
            .to_str()
            .unwrap(),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let body = resp.text().await.expect("metrics body");
    assert!(
        body.lines()
            .any(|l| l == r#"frigate_clip_camera_ingest_connected{camera="front"} 1"#),
        "{body}"
    );
    assert!(
        body.lines()
            .any(|l| l == r#"frigate_clip_snapshot_requests_total{camera="front"} 0"#),
        "{body}"
    );
    for secret in [
        API_TOKEN,
        MQTT_PASSWORD,
        "frigate-user",
        "http://",
        "rtsp://",
        "mqtt://",
    ] {
        assert!(
            !body.contains(secret),
            "secret {secret:?} leaked in metrics"
        );
    }
    let logs = terminate(&mut child, &log_path);
    assert!(
        logs.contains("startup complete: 2 cameras hosted"),
        "{logs}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn happy_path_discovery_state_motion_reconnect_restart_and_sigterm() {
    let _serial = TEST_LOCK.lock().await;
    let mut env = TestEnv::start().await;
    let (mut child, log_path, base, client) =
        env.spawn("", &[("FRIGATE_API_TOKEN", API_TOKEN)]).await;

    let health = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(health.status(), 200);
    let status = wait_ready(&client, &base).await;
    assert_eq!(camera_keys(&status), ["front", "garden"]);
    for key in ["front", "garden"] {
        let cam = camera(&status, key);
        assert_eq!(cam["ingest_connected"], true, "{cam}");
        assert_eq!(cam["motion"], false, "{cam}");
        assert_eq!(cam["active_events"], 0, "{cam}");
    }
    assert_eq!(
        state_files(&env.state_dir),
        ["front.json", "garden.json"],
        "one state file per camera key"
    );
    let before: Vec<Value> = ["front", "garden"]
        .iter()
        .map(|key| read_state(&env.state_dir, key))
        .collect();
    wait_subscription(&env.broker, "frigate/events", 1).await;

    // motion new -> true within 1 s
    let started = Instant::now();
    env.broker
        .publish(
            "frigate/events",
            &event_payload("new", "evt-1", "front", "person"),
        )
        .await;
    let status = eventual(Duration::from_secs(1), "motion true within 1 s", || async {
        let status = fetch_status(&client, &base).await;
        (camera(&status, "front")["motion"] == true).then_some(status)
    })
    .await;
    assert!(
        started.elapsed() <= Duration::from_secs(1),
        "motion raise took {:?}",
        started.elapsed()
    );
    assert_eq!(camera(&status, "front")["active_events"], 1);

    // end -> false after the 1 s hold
    let ended = Instant::now();
    env.broker
        .publish(
            "frigate/events",
            &event_payload("end", "evt-1", "front", "person"),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let still = fetch_status(&client, &base).await;
    assert_eq!(camera(&still, "front")["motion"], true, "hold not applied");
    let status = eventual(
        Duration::from_secs(3),
        "motion false after hold",
        || async {
            let status = fetch_status(&client, &base).await;
            (camera(&status, "front")["motion"] == false).then_some(status)
        },
    )
    .await;
    assert!(
        ended.elapsed() >= Duration::from_millis(800),
        "motion cleared before hold deadline: {:?}",
        ended.elapsed()
    );
    assert_eq!(camera(&status, "front")["active_events"], 0);

    // config file edits are not hot-reloaded
    env.rewrite_config("[[camera]]\nname = \"Attic\"\nmain = \"rtsp://127.0.0.1:1/a_main\"\nsub = \"rtsp://127.0.0.1:1/a_sub\"\n");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let status = fetch_status(&client, &base).await;
    assert_eq!(camera_keys(&status), ["front", "garden"]);
    assert_eq!(status["ready"], true);
    let health = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(health.status(), 200);

    // broker stop -> mqtt disconnected and not ready; restart -> resubscribed
    env.broker.stop().await;
    let status = eventual(Duration::from_secs(3), "mqtt_connected false", || async {
        let status = fetch_status(&client, &base).await;
        (status["mqtt_connected"] == false).then_some(status)
    })
    .await;
    assert_eq!(status["ready"], true);
    let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(resp.status(), 503);
    assert_eq!(resp.text().await.unwrap(), "mqtt_disconnected");
    let connects_before = env.broker.connect_count();

    env.broker.restart();
    wait_ready(&client, &base).await;
    wait_subscription(&env.broker, "frigate/events", 2).await;
    assert!(env.broker.connect_count() > connects_before);
    assert!(env.broker.subscription_count("frigate/events") >= 2);
    let resp = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    // resubscription still drives motion
    env.broker
        .publish(
            "frigate/events",
            &event_payload("new", "evt-2", "garden", "person"),
        )
        .await;
    eventual(Duration::from_secs(1), "motion after reconnect", || async {
        let status = fetch_status(&client, &base).await;
        (camera(&status, "garden")["motion"] == true).then_some(())
    })
    .await;

    let first_logs = terminate(&mut child, &log_path);
    assert!(first_logs.contains("startup complete: 2 cameras hosted"));
    assert!(first_logs.contains("MQTT connected"));
    assert!(first_logs.contains("exiting"));

    // pairing state and identity survive a fresh process with the same state_dir
    let ltpk = {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        hex::encode(signing.verifying_key().to_bytes())
    };
    for key in ["front", "garden"] {
        let mut state = read_state(&env.state_dir, key);
        state["pairings"] = serde_json::json!([{
            "id": "e2e-controller",
            "ltpk": ltpk,
            "admin": true
        }]);
        std::fs::write(
            env.state_dir.join(format!("{key}.json")),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .expect("seed pairing state");
    }

    let (mut child2, log_path2, base2, client2) =
        env.spawn("", &[("FRIGATE_API_TOKEN", API_TOKEN)]).await;
    let status2 = wait_ready(&client2, &base2).await;
    assert_eq!(camera_keys(&status2), ["front", "garden"]);
    for (i, key) in ["front", "garden"].iter().enumerate() {
        let state = read_state(&env.state_dir, key);
        assert_eq!(
            state["device_id"], before[i]["device_id"],
            "identity changed"
        );
        assert_eq!(state["seed"], before[i]["seed"], "pairing seed changed");
        assert_eq!(
            state["config_number"].as_u64().unwrap(),
            before[i]["config_number"].as_u64().unwrap() + 1
        );
        assert_eq!(state["pairings"][0]["id"], "e2e-controller");
        assert_eq!(state["pairings"][0]["ltpk"], ltpk);
    }
    let second_logs = terminate(&mut child2, &log_path2);
    assert!(second_logs.contains(", paired=true"), "{second_logs}");
    assert!(!second_logs.contains(&ltpk), "pairing key leaked in logs");
    assert!(second_logs.contains("startup complete: 2 cameras hosted"));
    assert!(second_logs.contains("exiting"));
}
