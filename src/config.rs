use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::frigate::{FrigateConfig, RawFrigateConfig};

#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HwAccel {
    #[default]
    None,
    Vaapi,
}

/// Maximum resolution advertised in the classic H.264 service (114).
#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
pub enum MaxResolution {
    #[default]
    #[serde(rename = "720p")]
    P720,
    #[serde(rename = "360p")]
    P360,
}

/// Classic H.264 service (Camera RTP Stream Management, 110) for controllers without iOS 27.
#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Legacy {
    /// On the same accessory, alongside the HSV3 services.
    #[default]
    Same,
    /// Second accessory `<name> (H.264)` per camera, with its own identity.
    Separate,
    Off,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub server: Server,
    pub frigate: Option<FrigateConfig>,
    pub camera: Vec<Camera>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: Server,
    #[serde(default)]
    frigate: Option<RawFrigateConfig>,
    #[serde(default)]
    camera: Vec<Camera>,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub setup_code: String,
    pub state_dir: PathBuf,
    #[serde(default = "default_bind")]
    pub bind: IpAddr,
    #[serde(default = "default_base_port")]
    pub base_port: u16,
    #[serde(default)]
    pub hwaccel: HwAccel,
    #[serde(default = "default_prebuffer_secs")]
    pub prebuffer_secs: u32,
    /// Seconds that MotionDetected stays true after the camera's LAST alarm.
    #[serde(default = "default_motion_hold_secs")]
    pub motion_hold_secs: u32,
    /// Also publishes the iOS 27 HSV3/H.265 services (Multi-Tier RTP, WebRTC...). By default
    /// only the classic H.264 services, which is what works remotely today.
    #[serde(default)]
    pub hsv3: bool,
    /// Only applies with `hsv3 = true`.
    #[serde(default)]
    pub legacy: Legacy,
    /// Maximum resolution the classic service advertises (`"720p"` or `"360p"`).
    #[serde(default)]
    pub max_resolution: MaxResolution,
    #[serde(default)]
    pub health_port: Option<u16>,
    /// Maximum concurrent live-view sessions per camera.
    #[serde(default = "default_max_live_sessions")]
    pub max_live_sessions: usize,
    /// Startup budget (seconds) for Frigate discovery and accessory hosting.
    #[serde(default = "default_info_wait_secs")]
    pub info_wait_secs: u64,
}

/// With `legacy = "separate"` the H.264 accessory of camera `i` uses port `base_port + 100 + i`.
pub const LEGACY_PORT_OFFSET: u16 = 100;

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Camera {
    pub name: String,
    pub main: String,
    pub sub: String,
    pub motion: Option<String>,
    pub snapshot: Option<String>,
}

/// `::` is dual-stack (accepts IPv4 and IPv6); on Linux it is, unless `net.ipv6.bindv6only=1`.
/// This is needed because mDNS also advertises IPv6 addresses.
fn default_bind() -> IpAddr {
    IpAddr::from([0u16; 8])
}

fn default_base_port() -> u16 {
    51830
}

fn default_motion_hold_secs() -> u32 {
    10
}

fn default_prebuffer_secs() -> u32 {
    8
}

fn default_max_live_sessions() -> usize {
    2
}

fn default_info_wait_secs() -> u64 {
    15
}

pub fn load(path: &Path) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    parse(&text)
}

pub(crate) fn parse(text: &str) -> Result<Config> {
    parse_with_env(text, |key| std::env::var(key).ok())
}

pub(crate) fn parse_with_env(text: &str, env: impl Fn(&str) -> Option<String>) -> Result<Config> {
    let raw: RawConfig =
        toml::from_str(text).map_err(|e| anyhow::anyhow!("invalid TOML config: {e}"))?;
    let frigate = raw
        .frigate
        .map(|raw| FrigateConfig::resolve_with_env(raw, env))
        .transpose()?;
    let cfg = Config {
        server: raw.server,
        frigate,
        camera: raw.camera,
    };
    validate_setup_code(&cfg.server.setup_code)?;
    if cfg.server.max_live_sessions == 0 {
        bail!("server.max_live_sessions must be at least 1");
    }
    if cfg.server.info_wait_secs == 0 {
        bail!("server.info_wait_secs must be at least 1");
    }
    if cfg.camera.is_empty() && cfg.frigate.is_none() {
        bail!("at least one [[camera]] or a [frigate] section is required");
    }
    if cfg.frigate.is_some() && cfg.server.hsv3 {
        bail!("server.hsv3 = true is not supported with [frigate]; use classic HKSV");
    }
    if cfg.server.base_port as u32 + cfg.camera.len() as u32 > 65535 {
        bail!("base_port + number of cameras exceeds 65535");
    }
    let separate = cfg.server.hsv3 && cfg.server.legacy == Legacy::Separate;
    if separate
        && cfg.server.base_port as u32 + LEGACY_PORT_OFFSET as u32 + cfg.camera.len() as u32 > 65535
    {
        bail!("base_port + 100 + number of cameras exceeds 65535 (legacy = \"separate\")");
    }
    if separate && cfg.camera.len() > LEGACY_PORT_OFFSET as usize {
        bail!("legacy = \"separate\" supports at most 100 cameras");
    }
    if let Some(health_port) = cfg.server.health_port {
        let base = cfg.server.base_port as u32;
        let port = health_port as u32;
        let in_main = (base..base + LEGACY_PORT_OFFSET as u32).contains(&port);
        let in_legacy = separate
            && (base + LEGACY_PORT_OFFSET as u32..base + 2 * LEGACY_PORT_OFFSET as u32)
                .contains(&port);
        if in_main || in_legacy {
            bail!("health_port {health_port} collides with a HAP camera port range");
        }
    }
    let mut names = HashSet::new();
    for cam in &cfg.camera {
        if cam.name.trim().is_empty() {
            bail!("empty camera name");
        }
        if !names.insert(cam.name.as_str()) {
            bail!("duplicate camera name: {}", cam.name);
        }
    }
    Ok(cfg)
}

/// Format `DDD-DD-DDD`; rejects codes that HAP does not accept.
fn validate_setup_code(code: &str) -> Result<()> {
    let b = code.as_bytes();
    let shape_ok = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            3 | 6 => *c == b'-',
            _ => c.is_ascii_digit(),
        });
    if !shape_ok {
        bail!("setup_code must have the format DDD-DD-DDD");
    }
    let digits: String = code.chars().filter(|c| *c != '-').collect();
    let all_same = digits.bytes().all(|c| c == digits.as_bytes()[0]);
    if all_same || digits == "12345678" || digits == "87654321" {
        bail!("setup_code {code} is not valid for HomeKit");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml");

    fn with_setup_code(code: &str) -> String {
        format!(
            r#"
[server]
setup_code = "{code}"
state_dir = "/tmp/state"

[[camera]]
name = "Patio"
main = "rtsp://h/main"
sub = "rtsp://h/sub"
"#
        )
    }

    const SERVER: &str = r#"
[server]
setup_code = "031-45-154"
state_dir = "/tmp/state"
"#;

    const FRIGATE: &str = r#"
[frigate]
url = "http://frigate:5000"
mqtt_url = "mqtt://broker:1883"
"#;

    const MANUAL_CAMERA: &str = r#"
[[camera]]
name = "Patio"
main = "rtsp://h/main"
sub = "rtsp://h/sub"
"#;

    fn frigate_text(extra: &str) -> String {
        format!("{SERVER}{FRIGATE}{extra}{MANUAL_CAMERA}")
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn load_example_config() {
        let text = std::fs::read_to_string(EXAMPLE).expect("config.example.toml must be readable");
        assert!(parse(&text).is_ok());
    }

    #[test]
    fn frigate_section_parses() {
        let cfg = parse_with_env(&frigate_text(""), no_env).unwrap();
        let f = cfg.frigate.expect("frigate section");
        assert_eq!(f.url, "http://frigate:5000");
        assert_eq!(f.mqtt_url, "mqtt://broker:1883");
        assert_eq!(f.mqtt_prefix, "frigate");
        assert_eq!(f.min_score, 0.0);
        assert_eq!(f.stream_main_template, "rtsp://{host}:8554/{camera}_main");
        assert_eq!(f.stream_sub_template, "rtsp://{host}:8554/{camera}_sub");
        assert!(f.overrides.is_empty());
        assert_eq!(cfg.camera.len(), 1);
    }

    #[test]
    fn frigate_only_config_parses_without_manual_cameras() {
        let cfg = parse_with_env(&format!("{SERVER}{FRIGATE}"), no_env).unwrap();
        assert!(cfg.frigate.is_some());
        assert!(cfg.camera.is_empty());
    }

    #[test]
    fn rejects_missing_frigate_urls() {
        let text = format!("{SERVER}\n[frigate]\nurl = \"http://frigate:5000\"\n");
        let err = parse_with_env(&text, no_env).unwrap_err().to_string();
        assert!(err.contains("mqtt_url"), "{err}");

        let text = format!("{SERVER}\n[frigate]\nmqtt_url = \"mqtt://broker:1883\"\n");
        let err = parse_with_env(&text, no_env).unwrap_err().to_string();
        assert!(err.contains("url"), "{err}");
    }

    #[test]
    fn manual_config_without_frigate_still_parses() {
        let cfg = parse_with_env(&format!("{SERVER}{MANUAL_CAMERA}"), no_env).unwrap();
        assert!(cfg.frigate.is_none());
        assert_eq!(cfg.camera.len(), 1);
        assert_eq!(cfg.server.base_port, 51830);
        assert_eq!(cfg.server.motion_hold_secs, 10);
    }

    #[test]
    fn secret_file_precedence_and_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        std::fs::write(&token_path, "file-token\n").unwrap();
        let token_path = token_path.to_string_lossy().to_string();

        let text = frigate_text(&format!(
            "api_token = \"inline\"\napi_token_file = \"{token_path}\"\n"
        ));
        let env = |k: &str| (k == "FRIGATE_API_TOKEN").then(|| "env-token".to_string());
        let err = parse_with_env(&text, env).unwrap_err().to_string();
        assert!(err.contains("api_token"), "{err}");
        assert!(
            !err.contains("inline") && !err.contains("env-token"),
            "{err}"
        );

        let text = frigate_text(&format!("api_token_file = \"{token_path}\"\n"));
        let cfg = parse_with_env(&text, env).unwrap();
        let f = cfg.frigate.unwrap();
        assert_eq!(f.api_token.as_ref().unwrap().expose(), "file-token");
        let debug = format!("{f:?}");
        assert!(
            debug.contains("***") && !debug.contains("file-token"),
            "{debug}"
        );

        let text = frigate_text("api_token = \"inline\"\n");
        let err = parse_with_env(&text, env).unwrap_err().to_string();
        assert!(
            err.contains("api_token") && !err.contains("env-token"),
            "{err}"
        );
        let cfg = parse_with_env(&text, no_env).unwrap();
        let f = cfg.frigate.unwrap();
        assert_eq!(f.api_token.as_ref().unwrap().expose(), "inline");

        let text = frigate_text("api_token = \"\"\n");
        assert!(parse_with_env(&text, no_env).is_err());

        let text = frigate_text("api_token_file = \"/nonexistent/secret/token\"\n");
        let err = parse_with_env(&text, no_env).unwrap_err().to_string();
        assert!(err.contains("api_token_file"), "{err}");

        let empty_path = dir.path().join("empty");
        std::fs::write(&empty_path, "  \n").unwrap();
        let text = frigate_text(&format!("api_token_file = \"{}\"\n", empty_path.display()));
        assert!(parse_with_env(&text, no_env).is_err());

        let text = frigate_text(
            "mqtt_username = \"u\"\nmqtt_password = \"p\"\napi_username = \"a\"\napi_password = \"b\"\n",
        );
        let cfg = parse_with_env(&text, no_env).unwrap();
        let f = cfg.frigate.unwrap();
        assert_eq!(f.mqtt_username.unwrap().expose(), "u");
        assert_eq!(f.mqtt_password.unwrap().expose(), "p");
        assert_eq!(f.api_username.unwrap().expose(), "a");
        assert_eq!(f.api_password.unwrap().expose(), "b");

        let env_empty = |k: &str| (k == "FRIGATE_API_PASSWORD").then(String::new);
        let text = frigate_text("");
        let err = parse_with_env(&text, env_empty).unwrap_err().to_string();
        assert!(err.contains("api_password"), "{err}");
    }

    #[test]
    fn template_validation() {
        let t = frigate_text("stream_main_template = \"rtsp://{host}/x\"\n");
        let err = parse_with_env(&t, no_env).unwrap_err().to_string();
        assert!(err.contains("stream_main_template"), "{err}");

        let t = frigate_text("stream_main_template = \"rtsp://{camera}/{bogus}\"\n");
        let err = parse_with_env(&t, no_env).unwrap_err().to_string();
        assert!(
            err.contains("bogus") && err.contains("stream_main_template"),
            "{err}"
        );

        let t = frigate_text(
            "stream_main_template = \"rtsp://{host}:8554/{camera}_main\"\nstream_sub_template = \"rtsp://{host}:8554/{camera}_sub\"\n",
        );
        let cfg = parse_with_env(&t, no_env).unwrap();
        assert_eq!(
            cfg.frigate.unwrap().stream_main_template,
            "rtsp://{host}:8554/{camera}_main"
        );

        for bad in [
            "rtsp://{host}/x",
            "rtsp://{camera",
            "rtsp://{camera}}",
            "rtsp://{camera}/{bogus}",
        ] {
            let t = frigate_text(&format!("stream_sub_template = \"{bad}\"\n"));
            let err = parse_with_env(&t, no_env).unwrap_err().to_string();
            assert!(err.contains("stream_sub_template"), "{bad}: {err}");
        }
    }

    #[test]
    fn static_validation_rejects_bad_values() {
        let cases: Vec<(String, &str)> = vec![
            (frigate_text("bogus = 1\n"), "bogus"),
            (
                frigate_text("stream_main_template = \"rtsp://{host}/{camera}\"\n").replace(
                    "url = \"http://frigate:5000\"",
                    "url = \"ftp://frigate:5000\"",
                ),
                "frigate.url",
            ),
            (
                frigate_text("").replace(
                    "mqtt_url = \"mqtt://broker:1883\"",
                    "mqtt_url = \"http://broker:1883\"",
                ),
                "mqtt_url",
            ),
            (frigate_text("min_score = 1.5\n"), "min_score"),
            (frigate_text("min_score = -0.1\n"), "min_score"),
            (frigate_text("min_score = nan\n"), "min_score"),
            (
                frigate_text("cameras = [\"front\", \" front \"]\n"),
                "cameras",
            ),
            (frigate_text("cameras = [\"\"]\n"), "cameras"),
            (frigate_text("cameras = [\"  \"]\n"), "cameras"),
            (frigate_text("max_clip_secs = 4\n"), "max_clip_secs"),
            (frigate_text("max_clip_secs = 181\n"), "max_clip_secs"),
            (
                frigate_text(
                    "[frigate.overrides.\"front\"]\nname = \"A\"\n[frigate.overrides.\" front \"]\nname = \"B\"\n",
                ),
                "overrides",
            ),
            (
                frigate_text("[frigate.overrides.front]\nname = \"\"\n"),
                "name",
            ),
            (
                frigate_text("[frigate.overrides.front]\nmin_score = 2.0\n"),
                "min_score",
            ),
            (
                frigate_text("api_token = \"super-secret-value\"\nmin_score = 2.0\n"),
                "min_score",
            ),
            (
                frigate_text("[frigate.overrides.front]\nbogus = true\n"),
                "bogus",
            ),
        ];
        let invalid_url = frigate_text("").replace("http://frigate:5000", "not a url");
        let err = parse_with_env(&invalid_url, no_env)
            .unwrap_err()
            .to_string();
        assert!(err.contains("frigate.url"), "{err}");

        for (text, needle) in cases {
            let err = parse_with_env(&text, no_env).unwrap_err().to_string();
            assert!(err.contains(needle), "{needle}: {err}");
            assert!(!err.contains("super-secret-value"), "{err}");
        }

        let err = parse_with_env(
            &frigate_text("[frigate.overrides.\" \"]\nname = \"x\"\n"),
            no_env,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("overrides"), "{err}");
    }

    #[test]
    fn applies_server_defaults() {
        let cfg = parse(&with_setup_code("031-45-154")).unwrap();
        assert_eq!(cfg.server.bind, IpAddr::from([0u16; 8]));
        assert_eq!(cfg.server.base_port, 51830);
        assert_eq!(cfg.server.hwaccel, HwAccel::None);
        assert_eq!(cfg.server.prebuffer_secs, 8);
        assert_eq!(cfg.server.motion_hold_secs, 10);
        assert_eq!(cfg.server.legacy, Legacy::Same);
        assert!(!cfg.server.hsv3, "HSV3 disabled by default");
        assert_eq!(cfg.server.max_resolution, MaxResolution::P720);
        assert_eq!(cfg.server.max_live_sessions, 2);
        assert_eq!(cfg.server.info_wait_secs, 15);
        assert_eq!(cfg.camera[0].motion, None);
    }

    #[test]
    fn rejects_bad_setup_code() {
        for code in [
            "12345678",
            "111-11-111",
            "123-45-678",
            "876-54-321",
            "03a-45-154",
        ] {
            assert!(
                parse(&with_setup_code(code)).is_err(),
                "should have rejected setup_code {code}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_camera_names() {
        let text = format!(
            "{}\n[[camera]]\nname = \"Patio\"\nmain = \"rtsp://h/m2\"\nsub = \"rtsp://h/s2\"\n",
            with_setup_code("031-45-154")
        );
        assert!(parse(&text).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let t = with_setup_code("031-45-154");
        assert!(parse(&t.replace("state_dir", "bogus = 1\nstate_dir")).is_err());
        assert!(
            parse(&format!(
                "{t}\n[[camera]]\nname=\"B\"\nmain=\"a\"\nsub=\"b\"\nextra=1\n"
            ))
            .is_err()
        );
        assert!(parse(&format!("bogus = 1\n{t}")).is_err());
    }

    #[test]
    fn rejects_empty_camera_list_and_empty_name() {
        let server = "[server]\nsetup_code = \"031-45-154\"\nstate_dir = \"/tmp/s\"\n";
        assert!(parse(server).is_err());
        let t = with_setup_code("031-45-154").replace("name = \"Patio\"", "name = \"  \"");
        assert!(parse(&t).is_err());
    }

    #[test]
    fn rejects_port_overflow() {
        let t = with_setup_code("031-45-154").replace("state_dir", "base_port = 65535\nstate_dir");
        assert!(parse(&t).is_err());
        let t = with_setup_code("031-45-154").replace("state_dir", "base_port = 65534\nstate_dir");
        assert!(parse(&t).is_ok());

        let separate = with_setup_code("031-45-154").replace(
            "state_dir",
            "hsv3 = true\nlegacy = \"separate\"\nbase_port = 65435\nstate_dir",
        );
        // legacy range 65535 + 1 overflows; main range is fine (65436).
        assert!(parse(&separate).is_err());
        let separate_ok = with_setup_code("031-45-154").replace(
            "state_dir",
            "hsv3 = true\nlegacy = \"separate\"\nbase_port = 65434\nstate_dir",
        );
        assert!(parse(&separate_ok).is_ok());
        let mut many = with_setup_code("031-45-154")
            .replace("state_dir", "hsv3 = true\nlegacy = \"separate\"\nstate_dir");
        for i in 0..101 {
            many.push_str(&format!(
                "[[camera]]\nname = \"C{i}\"\nmain = \"m\"\nsub = \"s\"\n"
            ));
        }
        assert!(parse(&many).is_err());
    }

    fn with_health_port(port: u16) -> String {
        with_setup_code("031-45-154")
            .replace("state_dir", &format!("health_port = {port}\nstate_dir"))
    }

    #[test]
    fn health_port_validation() {
        for port in [51830, 51929] {
            let err = parse(&with_health_port(port)).unwrap_err().to_string();
            assert!(err.contains("health_port"), "{port}: {err}");
        }
        assert!(parse(&with_health_port(51930)).is_ok());
        assert!(parse(&with_health_port(8080)).is_ok());

        for port in [51929, 51930, 52029] {
            let text = with_setup_code("031-45-154").replace(
                "state_dir",
                &format!("hsv3 = true\nlegacy = \"separate\"\nhealth_port = {port}\nstate_dir"),
            );
            let err = parse(&text).unwrap_err().to_string();
            assert!(err.contains("health_port"), "{port}: {err}");
        }
        let text = with_setup_code("031-45-154").replace(
            "state_dir",
            "hsv3 = true\nlegacy = \"separate\"\nhealth_port = 52030\nstate_dir",
        );
        assert!(parse(&text).is_ok());
    }

    #[test]
    fn health_port_is_optional() {
        let cfg = parse(&with_setup_code("031-45-154")).unwrap();
        assert_eq!(cfg.server.health_port, None);
        let cfg = parse(&with_health_port(8080)).unwrap();
        assert_eq!(cfg.server.health_port, Some(8080));
    }

    #[test]
    fn load_reads_file_and_reports_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, format!("{SERVER}{MANUAL_CAMERA}")).unwrap();
        assert_eq!(load(&path).unwrap().camera.len(), 1);
        let err = load(&dir.path().join("missing.toml"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("reading config"), "{err}");
    }

    #[test]
    fn hsv3_flag_parses() {
        let t = with_setup_code("031-45-154").replace("state_dir", "hsv3 = true\nstate_dir");
        assert!(parse(&t).unwrap().server.hsv3);
        let t = with_setup_code("031-45-154").replace("state_dir", "hsv3 = 1\nstate_dir");
        assert!(parse(&t).is_err());
    }

    #[test]
    fn frigate_rejects_hsv3_and_manual_allows_it() {
        let base = with_setup_code("031-45-154").replace("state_dir", "hsv3 = true\nstate_dir");
        let with_frigate = format!(
            "{base}\n[frigate]\nurl = \"http://frigate:5000\"\nmqtt_url = \"mqtt://broker:1883\"\n"
        );
        let err = parse(&with_frigate).unwrap_err().to_string();
        assert!(err.contains("hsv3"), "{err}");
        let manual = parse(&base).unwrap();
        assert!(manual.server.hsv3);
        assert!(manual.frigate.is_none());
    }

    #[test]
    fn max_resolution_parses() {
        for (v, want) in [("720p", MaxResolution::P720), ("360p", MaxResolution::P360)] {
            let t = with_setup_code("031-45-154")
                .replace("state_dir", &format!("max_resolution = \"{v}\"\nstate_dir"));
            assert_eq!(parse(&t).unwrap().server.max_resolution, want);
        }
        let t = with_setup_code("031-45-154")
            .replace("state_dir", "max_resolution = \"1080p\"\nstate_dir");
        assert!(parse(&t).is_err());
    }

    #[test]
    fn legacy_modes_parse_and_reject_unknown() {
        for (v, want) in [
            ("same", Legacy::Same),
            ("separate", Legacy::Separate),
            ("off", Legacy::Off),
        ] {
            let t = with_setup_code("031-45-154")
                .replace("state_dir", &format!("legacy = \"{v}\"\nstate_dir"));
            assert_eq!(parse(&t).unwrap().server.legacy, want);
        }
        let t = with_setup_code("031-45-154").replace("state_dir", "legacy = \"x\"\nstate_dir");
        assert!(parse(&t).is_err());
    }

    #[test]
    fn session_cap_and_info_wait_parse_and_validate() {
        let t = with_setup_code("031-45-154").replace(
            "state_dir",
            "max_live_sessions = 1\ninfo_wait_secs = 3\nstate_dir",
        );
        let cfg = parse(&t).unwrap();
        assert_eq!(cfg.server.max_live_sessions, 1);
        assert_eq!(cfg.server.info_wait_secs, 3);

        for (extra, needle) in [
            ("max_live_sessions = 0\n", "max_live_sessions"),
            ("info_wait_secs = 0\n", "info_wait_secs"),
        ] {
            let t =
                with_setup_code("031-45-154").replace("state_dir", &format!("{extra}state_dir"));
            let err = parse(&t).unwrap_err().to_string();
            assert!(err.contains(needle), "{err}");
        }
    }
}
