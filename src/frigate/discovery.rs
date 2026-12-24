use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};

use super::api::{CameraInfo, FrigateApi, RetryOptions, fetch_config};
use super::config::{FrigateConfig, render_template};
use crate::config::{Camera, Config};
use crate::media::snapshot::SnapshotAuth;
use crate::redact::redact;

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedCamera {
    pub key: String,
    pub name: String,
    pub state_key: String,
    pub index: usize,
    pub main: String,
    pub sub: String,
    pub motion: Option<String>,
    pub snapshot_url: Option<String>,
    pub snapshot_auth: Option<SnapshotAuth>,
    pub recording: bool,
    pub labels: Vec<String>,
    pub zones: Vec<String>,
    pub min_score: f32,
    pub is_frigate: bool,
    pub manual_motion_ignored: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolution {
    pub cameras: Vec<ResolvedCamera>,
    pub discovery_failed: bool,
}

/// lowercase ASCII, spaces/underscores -> '-', no accents or other symbols.
pub fn slug(name: &str) -> String {
    name.chars()
        .filter_map(|c| match c.to_ascii_lowercase() {
            c @ ('a'..='z' | '0'..='9') => Some(c),
            ' ' | '_' | '-' => Some('-'),
            _ => match c {
                'á' | 'à' | 'ä' | 'â' | 'Á' | 'À' | 'Ä' | 'Â' => Some('a'),
                'é' | 'è' | 'ë' | 'ê' | 'É' | 'È' | 'Ë' | 'Ê' => Some('e'),
                'í' | 'ì' | 'ï' | 'î' | 'Í' | 'Ì' | 'Ï' | 'Î' => Some('i'),
                'ó' | 'ò' | 'ö' | 'ô' | 'Ó' | 'Ò' | 'Ö' | 'Ô' => Some('o'),
                'ú' | 'ù' | 'ü' | 'û' | 'Ú' | 'Ù' | 'Ü' | 'Û' => Some('u'),
                'ñ' | 'Ñ' => Some('n'),
                _ => None,
            },
        })
        .collect()
}

pub async fn resolve(
    cfg: &Config,
    api: &dyn FrigateApi,
    opts: &RetryOptions,
) -> Result<Resolution> {
    let Some(frigate) = &cfg.frigate else {
        return Ok(Resolution {
            cameras: resolve_manual_only(cfg)?,
            discovery_failed: false,
        });
    };
    let discovered = match fetch_config(api, &frigate.url, opts).await {
        Ok(cameras) => cameras.cameras,
        Err(e) => {
            if cfg.camera.is_empty() {
                return Err(e);
            }
            let url = redact(&frigate.url);
            tracing::warn!("Frigate discovery failed for {url}: {e:#}; using manual cameras only");
            return Ok(Resolution {
                cameras: resolve_manual_only(cfg)?,
                discovery_failed: true,
            });
        }
    };
    tracing::info!("Frigate discovery found {} cameras", discovered.len());
    Ok(Resolution {
        cameras: resolve_with_discovered(cfg, frigate, &discovered)?,
        discovery_failed: false,
    })
}

fn resolve_manual_only(cfg: &Config) -> Result<Vec<ResolvedCamera>> {
    let cameras = cfg.camera.iter().map(manual_camera).collect();
    finalize(cfg, cameras)
}

fn resolve_with_discovered(
    cfg: &Config,
    frigate: &FrigateConfig,
    discovered: &BTreeMap<String, CameraInfo>,
) -> Result<Vec<ResolvedCamera>> {
    let host = frigate.host().context("frigate.url has no host")?;
    validate_allowlist_and_overrides(frigate, discovered)?;
    let auth = frigate.snapshot_auth();
    let mut resolved = Vec::new();
    for (key, info) in discovered {
        if !frigate.cameras.is_empty() && !frigate.cameras.contains(key) {
            continue;
        }
        let ov = frigate.overrides.get(key);
        if !ov.is_none_or(|o| o.enabled) {
            continue;
        }
        let name = ov
            .and_then(|o| o.name.as_deref())
            .or_else(|| {
                info.friendly_name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(key)
            .to_string();
        let main = ov
            .and_then(|o| o.main.clone())
            .unwrap_or_else(|| render_template(&frigate.stream_main_template, &host, key));
        let sub = ov
            .and_then(|o| o.sub.clone())
            .unwrap_or_else(|| render_template(&frigate.stream_sub_template, &host, key));
        let (snapshot_url, snapshot_auth) = match ov.and_then(|o| o.snapshot.clone()) {
            Some(url) => (Some(url), None),
            None => (Some(frigate.snapshot_url(key)), auth.clone()),
        };
        resolved.push(ResolvedCamera {
            key: key.clone(),
            name,
            state_key: key.clone(),
            index: 0,
            main,
            sub,
            motion: None,
            snapshot_url,
            snapshot_auth,
            recording: ov.is_none_or(|o| o.recording),
            labels: ov
                .and_then(|o| o.labels.clone())
                .unwrap_or_else(|| frigate.labels.clone()),
            zones: ov
                .and_then(|o| o.zones.clone())
                .unwrap_or_else(|| frigate.zones.clone()),
            min_score: ov.and_then(|o| o.min_score).unwrap_or(frigate.min_score),
            is_frigate: true,
            manual_motion_ignored: false,
        });
    }
    for cam in &cfg.camera {
        let key = slug(&cam.name);
        if cam.motion.is_some()
            && let Some(frigate_cam) = resolved.iter_mut().find(|c| c.is_frigate && c.key == key)
        {
            frigate_cam.manual_motion_ignored = true;
            continue;
        }
        resolved.push(manual_camera(cam));
    }
    finalize(cfg, resolved)
}

fn validate_allowlist_and_overrides(
    frigate: &FrigateConfig,
    discovered: &BTreeMap<String, CameraInfo>,
) -> Result<()> {
    for key in &frigate.cameras {
        if !discovered.contains_key(key) {
            bail!(
                "frigate.cameras: unknown camera {key:?} (discovered: {})",
                discovered_list(discovered)
            );
        }
    }
    for key in frigate.overrides.keys() {
        if !discovered.contains_key(key) {
            bail!(
                "frigate.overrides.{key}: unknown camera (discovered: {})",
                discovered_list(discovered)
            );
        }
    }
    Ok(())
}

fn discovered_list(discovered: &BTreeMap<String, CameraInfo>) -> String {
    if discovered.is_empty() {
        "(none)".to_string()
    } else {
        discovered.keys().cloned().collect::<Vec<_>>().join(", ")
    }
}

fn manual_camera(cam: &Camera) -> ResolvedCamera {
    let key = slug(&cam.name);
    ResolvedCamera {
        key: key.clone(),
        name: cam.name.clone(),
        state_key: key,
        index: 0,
        main: cam.main.clone(),
        sub: cam.sub.clone(),
        motion: cam.motion.clone(),
        snapshot_url: cam.snapshot.clone(),
        snapshot_auth: None,
        recording: true,
        labels: Vec::new(),
        zones: Vec::new(),
        min_score: 0.0,
        is_frigate: false,
        manual_motion_ignored: false,
    }
}

fn finalize(cfg: &Config, mut cameras: Vec<ResolvedCamera>) -> Result<Vec<ResolvedCamera>> {
    if cameras.is_empty() {
        bail!(
            "no cameras resolved: [frigate] produced no enabled cameras and no [[camera]] entries are configured"
        );
    }
    let mut state_keys: BTreeMap<String, String> = BTreeMap::new();
    let mut display_slugs: BTreeMap<String, String> = BTreeMap::new();
    for cam in &cameras {
        if cam.state_key.is_empty() {
            bail!("camera {:?} produces an empty identifier", cam.name);
        }
        if let Some(other) = state_keys.insert(cam.state_key.clone(), cam.name.clone()) {
            bail!(
                "camera {:?} collides with camera {:?} on state key {:?}",
                cam.name,
                other,
                cam.state_key
            );
        }
        let display_slug = slug(&cam.name);
        if display_slug.is_empty() {
            bail!("camera {:?} produces an empty identifier", cam.name);
        }
        if let Some(other) = display_slugs.insert(display_slug.clone(), cam.name.clone()) {
            bail!(
                "duplicate camera display name {:?} (slug {:?}) collides with {:?}",
                cam.name,
                display_slug,
                other
            );
        }
    }
    check_ports(cfg, cameras.len())?;
    for (index, cam) in cameras.iter_mut().enumerate() {
        cam.index = index;
    }
    Ok(cameras)
}

fn check_ports(cfg: &Config, count: usize) -> Result<()> {
    let base = cfg.server.base_port as u32;
    anyhow::ensure!(
        base + count as u32 <= 65535,
        "base_port + number of cameras ({count}) exceeds 65535"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use async_trait::async_trait;

    use super::*;
    use crate::frigate::api::FrigateCameras;

    fn parse_frigate(server_extra: &str, frigate_extra: &str, manual: &str) -> Result<Config> {
        let text = format!(
            r#"
[server]
setup_code = "031-45-154"
state_dir = "/tmp/state"
{server_extra}

[frigate]
url = "http://frigate.frigate.svc:5000"
mqtt_url = "mqtt://broker:1883"
{frigate_extra}
{manual}
"#
        );
        crate::config::parse_with_env(&text, |_| None)
    }

    fn frigate_cfg(frigate_extra: &str, manual: &str) -> Config {
        parse_frigate("", frigate_extra, manual).unwrap()
    }

    fn manual_cfg(server_extra: &str, manual: &str) -> Config {
        let text = format!(
            r#"
[server]
setup_code = "031-45-154"
state_dir = "/tmp/state"
{server_extra}
{manual}
"#
        );
        crate::config::parse_with_env(&text, |_| None).unwrap()
    }

    fn discovered(pairs: &[(&str, Option<&str>)]) -> BTreeMap<String, CameraInfo> {
        pairs
            .iter()
            .map(|(key, friendly_name)| {
                (
                    (*key).to_string(),
                    CameraInfo {
                        friendly_name: friendly_name.map(String::from),
                    },
                )
            })
            .collect()
    }

    fn resolve_pure(cfg: &Config, pairs: &[(&str, Option<&str>)]) -> Result<Vec<ResolvedCamera>> {
        resolve_with_discovered(cfg, cfg.frigate.as_ref().unwrap(), &discovered(pairs))
    }

    struct FakeApi {
        calls: Arc<AtomicUsize>,
        results: Mutex<VecDeque<Result<FrigateCameras, String>>>,
    }

    #[async_trait]
    impl FrigateApi for FakeApi {
        async fn config(&self) -> Result<FrigateCameras> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self
                .results
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted result")
            {
                Ok(cameras) => Ok(cameras),
                Err(msg) => Err(anyhow::anyhow!("{msg}")),
            }
        }
    }

    impl FakeApi {
        fn new(results: Vec<Result<FrigateCameras, String>>) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    calls: calls.clone(),
                    results: Mutex::new(results.into()),
                },
                calls,
            )
        }
    }

    fn fast_opts(sleeps: &Arc<Mutex<Vec<Duration>>>) -> RetryOptions {
        let sleeps = sleeps.clone();
        let now = Arc::new(Mutex::new(Instant::now()));
        RetryOptions {
            sleep: Arc::new(move |d| {
                sleeps.lock().unwrap().push(d);
                Box::pin(async {})
            }),
            now: Arc::new(move || *now.lock().unwrap()),
            ..Default::default()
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

    #[test]
    fn slug_cases() {
        assert_eq!(slug("Balcón"), "balcon");
        assert_eq!(slug("Kitchen 2"), "kitchen-2");
        assert_eq!(slug("Back_Yard!"), "back-yard");
        assert_eq!(slug("áàäâÁÀÄÂ"), "aaaaaaaa");
        assert_eq!(slug("éèëêÉÈËÊ"), "eeeeeeee");
        assert_eq!(slug("íìïîÍÌÏÎ"), "iiiiiiii");
        assert_eq!(slug("óòöôÓÒÖÔ"), "oooooooo");
        assert_eq!(slug("úùüûÚÙÜÛ"), "uuuuuuuu");
        assert_eq!(slug("ñÑ"), "nn");
    }

    #[test]
    fn sorts_discovered_cameras_and_uses_keys_as_state_keys() {
        let cfg = frigate_cfg("", "");
        let cams = resolve_pure(
            &cfg,
            &[
                ("garden", None),
                ("front", Some("Front Door")),
                ("empty", Some("  ")),
            ],
        )
        .unwrap();
        let keys: Vec<&str> = cams.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(keys, vec!["empty", "front", "garden"]);
        assert_eq!(cams[0].name, "empty");
        assert_eq!(cams[0].index, 0);
        assert_eq!(cams[0].state_key, "empty");
        assert_eq!(cams[1].name, "Front Door");
        assert_eq!(cams[1].index, 1);
        assert_eq!(cams[1].state_key, "front");
        assert_eq!(cams[2].name, "garden");
        assert_eq!(cams[2].index, 2);
        assert!(cams.iter().all(|c| c.is_frigate));
        assert!(cams.iter().all(|c| c.recording));
        assert!(cams.iter().all(|c| c.labels.is_empty()));
        assert!(cams.iter().all(|c| c.zones.is_empty()));
        assert!(cams.iter().all(|c| c.min_score == 0.0));
        assert!(cams.iter().all(|c| c.motion.is_none()));
    }

    #[test]
    fn allow_list_and_overrides_filter_and_rename() {
        let cfg = frigate_cfg(
            r#"
cameras = ["front"]
labels = ["person"]
zones = ["porch"]
min_score = 0.4
[frigate.overrides.front]
name = "Porch"
recording = false
labels = ["person", "car"]
zones = ["driveway"]
min_score = 0.8
[frigate.overrides.garden]
enabled = false
"#,
            "",
        );
        let cams = resolve_pure(
            &cfg,
            &[
                ("front", Some("Front Door")),
                ("garden", Some("Garden")),
                ("side", Some("Side")),
            ],
        )
        .unwrap();
        assert_eq!(cams.len(), 1);
        let cam = &cams[0];
        assert_eq!(cam.key, "front");
        assert_eq!(cam.name, "Porch");
        assert!(!cam.recording);
        assert_eq!(cam.labels, vec!["person", "car"]);
        assert_eq!(cam.zones, vec!["driveway"]);
        assert_eq!(cam.min_score, 0.8);

        let cfg = frigate_cfg(
            r#"
labels = ["person"]
zones = ["porch"]
min_score = 0.4
[frigate.overrides.garden]
enabled = false
"#,
            "",
        );
        let cams = resolve_pure(
            &cfg,
            &[("front", Some("Front Door")), ("garden", Some("Garden"))],
        )
        .unwrap();
        assert_eq!(cams.len(), 1);
        assert_eq!(cams[0].key, "front");
        assert_eq!(cams[0].labels, vec!["person"]);
        assert_eq!(cams[0].zones, vec!["porch"]);
        assert_eq!(cams[0].min_score, 0.4);
        assert!(cams[0].recording);
    }

    #[test]
    fn unknown_allowlist_or_override_key_errors() {
        let cfg = frigate_cfg("cameras = [\"missing\"]", "");
        let err = resolve_pure(&cfg, &[("front", None), ("garden", None)])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("missing") && err.contains("front") && err.contains("garden"),
            "{err}"
        );

        let cfg = frigate_cfg("[frigate.overrides.missing]\nname = \"X\"", "");
        let err = resolve_pure(&cfg, &[("front", None), ("garden", None)])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("missing") && err.contains("front") && err.contains("garden"),
            "{err}"
        );

        let cfg = frigate_cfg("cameras = [\"missing\"]", "");
        let err = resolve_pure(&cfg, &[]).unwrap_err().to_string();
        assert!(err.contains("(none)"), "{err}");
    }

    #[test]
    fn rejects_manual_and_display_name_collisions() {
        let manual =
            "[[camera]]\nname = \"Front Door\"\nmain = \"rtsp://h/m\"\nsub = \"rtsp://h/s\"\n";

        let cfg = frigate_cfg("", manual);
        let err = resolve_pure(&cfg, &[("front-door", None)])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Front Door") && err.contains("front-door"),
            "{err}"
        );

        let cfg = frigate_cfg("", manual);
        let err = resolve_pure(&cfg, &[("front", Some("Front Door"))])
            .unwrap_err()
            .to_string();
        assert!(err.contains("Front Door"), "{err}");

        let cfg = frigate_cfg("", "");
        let err = resolve_pure(&cfg, &[("a", Some("Door")), ("b", Some("Door"))])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("duplicate camera display name") && err.contains("Door"),
            "{err}"
        );

        let two = "[[camera]]\nname = \"Front Door\"\nmain = \"a\"\nsub = \"b\"\n[[camera]]\nname = \"Front-Door\"\nmain = \"a\"\nsub = \"b\"\n";
        let cfg = manual_cfg("", two);
        let err = resolve_manual_only(&cfg).unwrap_err().to_string();
        assert!(err.contains("Front-Door"), "{err}");

        let bad = "[[camera]]\nname = \"!!!\"\nmain = \"a\"\nsub = \"b\"\n";
        let cfg = manual_cfg("", bad);
        let err = resolve_manual_only(&cfg).unwrap_err().to_string();
        assert!(err.contains("empty identifier"), "{err}");

        let cfg = frigate_cfg("", "");
        let err = resolve_pure(&cfg, &[("front", Some("!!!"))])
            .unwrap_err()
            .to_string();
        assert!(err.contains("empty identifier"), "{err}");
    }

    #[test]
    fn renders_templates_and_applies_stream_overrides() {
        let cfg = frigate_cfg("", "");
        let cams = resolve_pure(&cfg, &[("front", None)]).unwrap();
        assert_eq!(cams[0].main, "rtsp://frigate.frigate.svc:8554/front_main");
        assert_eq!(cams[0].sub, "rtsp://frigate.frigate.svc:8554/front_sub");

        let cfg = frigate_cfg(
            r#"
stream_main_template = "rtsp://{host}:8554/{camera}/main"
stream_sub_template = "rtsp://{host}:8554/{camera}/sub"
[frigate.overrides.front]
main = "rtsp://override/main"
sub = "rtsp://override/sub"
"#,
            "",
        );
        let cams = resolve_pure(&cfg, &[("front", None), ("garden", None)]).unwrap();
        assert_eq!(cams[0].main, "rtsp://override/main");
        assert_eq!(cams[0].sub, "rtsp://override/sub");
        assert_eq!(cams[1].main, "rtsp://frigate.frigate.svc:8554/garden/main");
        assert_eq!(cams[1].sub, "rtsp://frigate.frigate.svc:8554/garden/sub");
    }

    #[test]
    fn derives_snapshot_url_and_scopes_auth() {
        let cfg = frigate_cfg("api_token = \"tok\"", "");
        let cams = resolve_pure(&cfg, &[("front", None)]).unwrap();
        assert_eq!(
            cams[0].snapshot_url.as_deref(),
            Some("http://frigate.frigate.svc:5000/api/front/latest.jpg")
        );
        assert_eq!(cams[0].snapshot_auth, Some(SnapshotAuth::bearer("tok")));

        let cfg = frigate_cfg(
            r#"
api_token = "tok"
[frigate.overrides.front]
snapshot = "http://cam/snap.jpg"
"#,
            "",
        );
        let cams = resolve_pure(&cfg, &[("front", None)]).unwrap();
        assert_eq!(cams[0].snapshot_url.as_deref(), Some("http://cam/snap.jpg"));
        assert_eq!(cams[0].snapshot_auth, None);

        let cfg = frigate_cfg("", "");
        let cams = resolve_pure(&cfg, &[("front", None)]).unwrap();
        assert_eq!(cams[0].snapshot_auth, None);

        let cfg = parse_frigate("", "", "[[camera]]\nname = \"Patio\"\nmain = \"a\"\nsub = \"b\"\nsnapshot = \"http://cam/s.jpg\"\n").unwrap();
        let cams = resolve_pure(&cfg, &[("front", None)]).unwrap();
        let manual = cams.iter().find(|c| !c.is_frigate).unwrap();
        assert_eq!(manual.snapshot_url.as_deref(), Some("http://cam/s.jpg"));
        assert_eq!(manual.snapshot_auth, None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn discovery_failure_fallback_and_retry() {
        let cap = Capture::default();
        let cap2 = cap.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || cap2.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let cfg = frigate_cfg("", "");
        let ok = FrigateCameras {
            cameras: discovered(&[("front", None), ("garden", None)]),
        };
        let (api, calls) =
            FakeApi::new(vec![Err("HTTP 500".into()), Err("timeout".into()), Ok(ok)]);
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        std::io::Write::flush(&mut Capture::default()).unwrap();
        let resolution = resolve(&cfg, &api, &fast_opts(&sleeps)).await.unwrap();
        assert!(!resolution.discovery_failed);
        let cams = resolution.cameras;
        assert_eq!(cams.len(), 2);
        assert_eq!(cams[0].key, "front");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            *sleeps.lock().unwrap(),
            vec![Duration::from_secs(1), Duration::from_secs(2)]
        );

        let manual = "[[camera]]\nname = \"Patio\"\nmain = \"rtsp://h/m\"\nsub = \"rtsp://h/s\"\n";
        let cfg = parse_frigate("", "api_token = \"tok\"", manual).unwrap();
        let url_cfg = frigate_cfg("", manual);
        assert!(url_cfg.frigate.is_some());
        let api = FakeApi::new(vec![
            Err("down 1".into()),
            Err("down 2".into()),
            Err("down 3".into()),
        ])
        .0;
        let resolution = resolve(&cfg, &api, &fast_opts(&Arc::new(Mutex::new(vec![]))))
            .await
            .unwrap();
        assert!(resolution.discovery_failed);
        let cams = resolution.cameras;
        assert_eq!(cams.len(), 1);
        assert_eq!(cams[0].name, "Patio");
        assert_eq!(cams[0].state_key, "patio");
        assert!(!cams[0].is_frigate);
        let logs = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("using manual cameras only"), "{logs}");

        let text = r#"
[server]
setup_code = "031-45-154"
state_dir = "/tmp/state"
[frigate]
url = "http://user:secret@frigate.local:5000"
mqtt_url = "mqtt://broker:1883"
"#;
        let cfg = crate::config::parse_with_env(text, |_| None).unwrap();
        let api = FakeApi::new(vec![
            Err("down 1".into()),
            Err("down 2".into()),
            Err("down 3".into()),
        ])
        .0;
        let err = resolve(&cfg, &api, &fast_opts(&Arc::new(Mutex::new(vec![]))))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("http://***:***@frigate.local:5000"), "{err}");
        assert!(!err.contains("secret"), "{err}");
        assert!(err.contains("down 3"), "{err}");
    }

    #[tokio::test]
    async fn manual_only_resolution_matches_upstream() {
        let manual = r#"
[[camera]]
name = "Patio"
main = "rtsp://h/patio-main"
sub = "rtsp://h/patio-sub"
motion = "dvrip://u:p@h:34567"
snapshot = "http://h/patio.jpg"

[[camera]]
name = "Front Door"
main = "rtsp://h/front-main"
sub = "rtsp://h/front-sub"
"#;
        let cfg = manual_cfg("", manual);
        let (api, calls) = FakeApi::new(vec![]);
        let resolution = resolve(&cfg, &api, &fast_opts(&Arc::new(Mutex::new(vec![]))))
            .await
            .unwrap();
        assert!(!resolution.discovery_failed);
        let cams = resolution.cameras;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(cams.len(), 2);
        assert_eq!(cams[0].name, "Patio");
        assert_eq!(cams[0].key, "patio");
        assert_eq!(cams[0].state_key, "patio");
        assert_eq!(cams[0].index, 0);
        assert_eq!(cams[0].main, "rtsp://h/patio-main");
        assert_eq!(cams[0].sub, "rtsp://h/patio-sub");
        assert_eq!(cams[0].motion.as_deref(), Some("dvrip://u:p@h:34567"));
        assert_eq!(cams[0].snapshot_url.as_deref(), Some("http://h/patio.jpg"));
        assert_eq!(cams[0].snapshot_auth, None);
        assert!(cams[0].recording);
        assert!(!cams[0].is_frigate);
        assert_eq!(cams[1].name, "Front Door");
        assert_eq!(cams[1].key, "front-door");
        assert_eq!(cams[1].state_key, "front-door");
        assert_eq!(cams[1].index, 1);
    }

    #[test]
    fn manual_appended_after_frigate_in_file_order() {
        let manual = "[[camera]]\nname = \"Yard\"\nmain = \"m1\"\nsub = \"s1\"\n[[camera]]\nname = \"Patio\"\nmain = \"m2\"\nsub = \"s2\"\n";
        let cfg = frigate_cfg("", manual);
        let cams = resolve_pure(&cfg, &[("front", None), ("garden", None)]).unwrap();
        let keys: Vec<&str> = cams.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(keys, vec!["front", "garden", "yard", "patio"]);
        assert_eq!(cams[2].index, 2);
        assert_eq!(cams[3].index, 3);
    }

    #[test]
    fn resolves_trimmed_allowlist_and_override_keys() {
        let cfg = frigate_cfg(
            r#"
cameras = [" front "]
[frigate.overrides." front "]
name = "Porch"
"#,
            "",
        );
        let cams = resolve_pure(
            &cfg,
            &[("front", Some("Front Door")), ("garden", Some("Garden"))],
        )
        .unwrap();
        assert_eq!(cams.len(), 1);
        assert_eq!(cams[0].key, "front");
        assert_eq!(cams[0].name, "Porch");
    }

    #[test]
    fn manual_motion_matching_frigate_key_is_ignored_once() {
        let manual = "[[camera]]\nname = \"front\"\nmain = \"rtsp://h/m\"\nsub = \"rtsp://h/s\"\nmotion = \"dvrip://u:p@h\"\n";
        let cfg = frigate_cfg("", manual);
        let cams = resolve_pure(&cfg, &[("front", None)]).unwrap();
        assert_eq!(cams.len(), 1);
        assert!(cams[0].is_frigate);
        assert_eq!(cams[0].key, "front");
        assert_eq!(cams[0].motion, None);
        assert!(cams[0].manual_motion_ignored);

        let no_motion =
            "[[camera]]\nname = \"front\"\nmain = \"rtsp://h/m\"\nsub = \"rtsp://h/s\"\n";
        let cfg = frigate_cfg("", no_motion);
        let err = resolve_pure(&cfg, &[("front", None)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("collides"), "{err}");

        let cfg = frigate_cfg("", manual);
        let cams = resolve_pure(&cfg, &[("garden", None)]).unwrap();
        assert_eq!(cams.len(), 2);
        assert!(!cams[0].manual_motion_ignored);
        assert!(!cams[1].is_frigate);
        assert_eq!(cams[1].motion.as_deref(), Some("dvrip://u:p@h"));
    }

    #[test]
    fn rejects_port_overflow() {
        let manual = "[[camera]]\nname = \"Patio\"\nmain = \"m\"\nsub = \"s\"\n";

        let cfg = parse_frigate("base_port = 65534", "", manual).unwrap();
        let err = resolve_pure(&cfg, &[("front", None)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("exceeds 65535"), "{err}");

        let cfg = parse_frigate("base_port = 65535", "", "").unwrap();
        let err = resolve_pure(&cfg, &[("front", None)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("exceeds 65535"), "{err}");

        let cfg = parse_frigate("base_port = 65532", "", manual).unwrap();
        let cams = resolve_pure(&cfg, &[("front", None), ("garden", None)]).unwrap();
        assert_eq!(cams.len(), 3);
    }

    #[test]
    fn empty_result_errors() {
        let cfg = frigate_cfg("", "");
        let err = resolve_pure(&cfg, &[]).unwrap_err().to_string();
        assert!(err.contains("no cameras resolved"), "{err}");

        let cfg = frigate_cfg("[frigate.overrides.front]\nenabled = false", "");
        let err = resolve_pure(&cfg, &[("front", None)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("no cameras resolved"), "{err}");
    }
}
