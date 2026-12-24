use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::media::snapshot::SnapshotAuth;
use crate::redact::redact;

pub const DEFAULT_MQTT_PREFIX: &str = "frigate";
pub const DEFAULT_MAIN_TEMPLATE: &str = "rtsp://{host}:8554/{camera}_main";
pub const DEFAULT_SUB_TEMPLATE: &str = "rtsp://{host}:8554/{camera}_sub";
pub const DEFAULT_MAX_CLIP_SECS: u32 = 60;
const MAX_CLIP_SECS: std::ops::RangeInclusive<u32> = 5..=180;

fn default_mqtt_prefix() -> String {
    DEFAULT_MQTT_PREFIX.to_string()
}

fn default_main_template() -> String {
    DEFAULT_MAIN_TEMPLATE.to_string()
}

fn default_sub_template() -> String {
    DEFAULT_SUB_TEMPLATE.to_string()
}

fn default_max_clip_secs() -> u32 {
    DEFAULT_MAX_CLIP_SECS
}

fn default_true() -> bool {
    true
}

#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"***\"")
    }
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CameraOverride {
    pub name: Option<String>,
    pub main: Option<String>,
    pub sub: Option<String>,
    pub snapshot: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub recording: bool,
    pub labels: Option<Vec<String>>,
    pub zones: Option<Vec<String>>,
    pub min_score: Option<f32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFrigateConfig {
    pub url: String,
    pub mqtt_url: String,
    #[serde(default = "default_mqtt_prefix")]
    pub mqtt_prefix: String,
    pub mqtt_username: Option<String>,
    pub mqtt_password: Option<String>,
    pub mqtt_username_file: Option<String>,
    pub mqtt_password_file: Option<String>,
    pub api_token: Option<String>,
    pub api_token_file: Option<String>,
    pub api_username: Option<String>,
    pub api_password: Option<String>,
    pub api_username_file: Option<String>,
    pub api_password_file: Option<String>,
    #[serde(default)]
    pub cameras: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub zones: Vec<String>,
    #[serde(default)]
    pub min_score: f32,
    #[serde(default = "default_main_template")]
    pub stream_main_template: String,
    #[serde(default = "default_sub_template")]
    pub stream_sub_template: String,
    #[serde(default)]
    pub overrides: BTreeMap<String, CameraOverride>,
    #[serde(default = "default_max_clip_secs")]
    pub max_clip_secs: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FrigateConfig {
    pub url: String,
    pub mqtt_url: String,
    pub mqtt_prefix: String,
    pub mqtt_username: Option<Secret>,
    pub mqtt_password: Option<Secret>,
    pub api_token: Option<Secret>,
    pub api_username: Option<Secret>,
    pub api_password: Option<Secret>,
    pub cameras: Vec<String>,
    pub labels: Vec<String>,
    pub zones: Vec<String>,
    pub min_score: f32,
    pub stream_main_template: String,
    pub stream_sub_template: String,
    pub overrides: BTreeMap<String, CameraOverride>,
    pub max_clip_secs: u32,
}

impl FrigateConfig {
    pub fn resolve_with_env(
        raw: RawFrigateConfig,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let mut cfg = Self {
            url: raw.url,
            mqtt_url: raw.mqtt_url,
            mqtt_prefix: raw.mqtt_prefix,
            mqtt_username: resolve_secret(
                "mqtt_username",
                "FRIGATE_MQTT_USERNAME",
                raw.mqtt_username,
                raw.mqtt_username_file,
                &env,
            )?,
            mqtt_password: resolve_secret(
                "mqtt_password",
                "FRIGATE_MQTT_PASSWORD",
                raw.mqtt_password,
                raw.mqtt_password_file,
                &env,
            )?,
            api_token: resolve_secret(
                "api_token",
                "FRIGATE_API_TOKEN",
                raw.api_token,
                raw.api_token_file,
                &env,
            )?,
            api_username: resolve_secret(
                "api_username",
                "FRIGATE_API_USERNAME",
                raw.api_username,
                raw.api_username_file,
                &env,
            )?,
            api_password: resolve_secret(
                "api_password",
                "FRIGATE_API_PASSWORD",
                raw.api_password,
                raw.api_password_file,
                &env,
            )?,
            cameras: raw.cameras,
            labels: raw.labels,
            zones: raw.zones,
            min_score: raw.min_score,
            stream_main_template: raw.stream_main_template,
            stream_sub_template: raw.stream_sub_template,
            overrides: raw.overrides,
            max_clip_secs: raw.max_clip_secs,
        };
        validate(&cfg)?;
        cfg.cameras = trim_names(cfg.cameras);
        cfg.labels = trim_names(cfg.labels);
        cfg.zones = trim_names(cfg.zones);
        cfg.overrides = std::mem::take(&mut cfg.overrides)
            .into_iter()
            .map(|(key, mut ov)| {
                ov.labels = ov.labels.map(trim_names);
                ov.zones = ov.zones.map(trim_names);
                (key.trim().to_string(), ov)
            })
            .collect();
        Ok(cfg)
    }

    pub fn snapshot_auth(&self) -> Option<SnapshotAuth> {
        if let Some(token) = &self.api_token {
            return Some(SnapshotAuth::bearer(token.expose()));
        }
        match (&self.api_username, &self.api_password) {
            (Some(username), Some(password)) => {
                Some(SnapshotAuth::basic(username.expose(), password.expose()))
            }
            _ => None,
        }
    }

    pub fn base_url(&self) -> &str {
        self.url.trim_end_matches('/')
    }

    pub fn config_url(&self) -> String {
        format!("{}/api/config", self.base_url())
    }

    pub fn snapshot_url(&self, camera: &str) -> String {
        format!("{}/api/{camera}/latest.jpg", self.base_url())
    }

    pub fn host(&self) -> Option<String> {
        url::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
    }
}

fn resolve_secret(
    key: &str,
    env_name: &str,
    inline: Option<String>,
    file: Option<String>,
    env: &impl Fn(&str) -> Option<String>,
) -> Result<Option<Secret>> {
    if inline.is_some() && (file.is_some() || env(env_name).is_some()) {
        bail!("frigate.{key}: set either {key} or {key}_file/{env_name}, not both");
    }
    if let Some(path) = file {
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("frigate.{key}_file: cannot read {path}"))?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            bail!("frigate.{key}_file: resolved value is empty");
        }
        return Ok(Some(Secret(trimmed.to_string())));
    }
    if let Some(value) = inline {
        if value.trim().is_empty() {
            bail!("frigate.{key}: value is empty");
        }
        return Ok(Some(Secret(value)));
    }
    if let Some(value) = env(env_name) {
        if value.trim().is_empty() {
            bail!("frigate.{key}: environment value {env_name} is empty");
        }
        return Ok(Some(Secret(value)));
    }
    Ok(None)
}

fn validate(cfg: &FrigateConfig) -> Result<()> {
    validate_url("url", &cfg.url, &["http", "https"])?;
    validate_url("mqtt_url", &cfg.mqtt_url, &["mqtt", "mqtts"])?;
    validate_score("min_score", cfg.min_score)?;
    validate_template("stream_main_template", &cfg.stream_main_template)?;
    validate_template("stream_sub_template", &cfg.stream_sub_template)?;
    if !MAX_CLIP_SECS.contains(&cfg.max_clip_secs) {
        bail!(
            "frigate.max_clip_secs: {} is outside {}..={}",
            cfg.max_clip_secs,
            MAX_CLIP_SECS.start(),
            MAX_CLIP_SECS.end()
        );
    }
    validate_names("cameras", &cfg.cameras)?;
    validate_names("labels", &cfg.labels)?;
    validate_names("zones", &cfg.zones)?;
    validate_overrides(&cfg.overrides)?;
    Ok(())
}

fn trim_names(names: Vec<String>) -> Vec<String> {
    names.iter().map(|name| name.trim().to_string()).collect()
}

fn validate_url(key: &str, value: &str, schemes: &[&str]) -> Result<()> {
    validate_url_at(&format!("frigate.{key}"), value, schemes)
}

fn validate_url_at(path: &str, value: &str, schemes: &[&str]) -> Result<()> {
    let parsed = url::Url::parse(value)
        .with_context(|| format!("{path}: invalid URL {:?}", redact(value)))?;
    if !schemes.contains(&parsed.scheme()) || parsed.host_str().is_none() {
        bail!(
            "{path}: invalid URL {:?} (expected {})",
            redact(value),
            schemes.join(" or ")
        );
    }
    Ok(())
}

fn validate_stream_url(path: &str, value: &str) -> Result<()> {
    let parsed = url::Url::parse(value)
        .with_context(|| format!("{path}: invalid URL {:?}", redact(value)))?;
    if !parsed.has_host() {
        bail!(
            "{path}: invalid URL {:?} (expected an absolute URL with scheme)",
            redact(value)
        );
    }
    Ok(())
}

fn validate_score(key_path: &str, value: f32) -> Result<()> {
    if value.is_nan() || !(0.0..=1.0).contains(&value) {
        bail!("{key_path}: {value} is outside 0.0..=1.0");
    }
    Ok(())
}

fn validate_template(key: &str, value: &str) -> Result<()> {
    let mut has_camera = false;
    let mut rest = value;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            bail!("frigate.{key}: template {value:?} has an unterminated placeholder");
        };
        let name = &after[..close];
        match name {
            "camera" => has_camera = true,
            "host" => {}
            other => {
                bail!("frigate.{key}: template {value:?} has unknown placeholder {{{other}}}");
            }
        }
        rest = &after[close + 1..];
    }
    if rest.contains('}') {
        bail!("frigate.{key}: template {value:?} has an unmatched '}}'");
    }
    if !has_camera {
        bail!("frigate.{key}: template {value:?} must contain {{camera}}");
    }
    Ok(())
}

pub fn render_template(template: &str, host: &str, camera: &str) -> String {
    template.replace("{host}", host).replace("{camera}", camera)
}

fn validate_names(key: &str, names: &[String]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in names {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            bail!("frigate.{key}: empty entry");
        }
        if !seen.insert(trimmed) {
            bail!("frigate.{key}: duplicate entry {trimmed:?}");
        }
    }
    Ok(())
}

fn validate_overrides(overrides: &BTreeMap<String, CameraOverride>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for (key, ov) in overrides {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            bail!("frigate.overrides: empty override key");
        }
        if !seen.insert(trimmed) {
            bail!("frigate.overrides: duplicate key {trimmed:?}");
        }
        if let Some(name) = &ov.name
            && name.trim().is_empty()
        {
            bail!("frigate.overrides.{trimmed}.name: name must not be empty");
        }
        if let Some(score) = ov.min_score {
            validate_score(&format!("frigate.overrides.{trimmed}.min_score"), score)?;
        }
        if let Some(url) = &ov.snapshot {
            validate_url_at(
                &format!("frigate.overrides.{trimmed}.snapshot"),
                url,
                &["http", "https"],
            )?;
        }
        if let Some(url) = &ov.main {
            validate_stream_url(&format!("frigate.overrides.{trimmed}.main"), url)?;
        }
        if let Some(url) = &ov.sub {
            validate_stream_url(&format!("frigate.overrides.{trimmed}.sub"), url)?;
        }
        if let Some(labels) = &ov.labels {
            validate_names(&format!("overrides.{trimmed}.labels"), labels)?;
        }
        if let Some(zones) = &ov.zones {
            validate_names(&format!("overrides.{trimmed}.zones"), zones)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_with_templates(main: &str, sub: &str) -> RawFrigateConfig {
        RawFrigateConfig {
            url: "http://frigate:5000".into(),
            mqtt_url: "mqtt://broker:1883".into(),
            mqtt_prefix: default_mqtt_prefix(),
            mqtt_username: None,
            mqtt_password: None,
            mqtt_username_file: None,
            mqtt_password_file: None,
            api_token: None,
            api_token_file: None,
            api_username: None,
            api_password: None,
            api_username_file: None,
            api_password_file: None,
            cameras: vec![],
            labels: vec![],
            zones: vec![],
            min_score: 0.0,
            stream_main_template: main.into(),
            stream_sub_template: sub.into(),
            overrides: BTreeMap::new(),
            max_clip_secs: DEFAULT_MAX_CLIP_SECS,
        }
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn override_fields_and_defaults() {
        let ov: CameraOverride = toml::from_str("").unwrap();
        assert!(ov.enabled);
        assert!(ov.recording);
        assert_eq!(ov.name, None);

        let ov: CameraOverride = toml::from_str(
            r#"
recording = false
labels = ["person"]
zones = ["driveway"]
min_score = 0.7
"#,
        )
        .unwrap();
        assert!(ov.enabled);
        assert!(!ov.recording);
        assert_eq!(ov.labels.as_deref(), Some(&["person".to_string()][..]));
        assert_eq!(ov.zones.as_deref(), Some(&["driveway".to_string()][..]));
        assert_eq!(ov.min_score, Some(0.7));
    }

    #[test]
    fn max_clip_secs_default_and_range() {
        let cfg = FrigateConfig::resolve_with_env(
            raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE),
            no_env,
        )
        .unwrap();
        assert_eq!(cfg.max_clip_secs, 60);
        for ok in [5, 180] {
            let mut raw = raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE);
            raw.max_clip_secs = ok;
            let cfg = FrigateConfig::resolve_with_env(raw, no_env).unwrap();
            assert_eq!(cfg.max_clip_secs, ok);
        }
        for bad in [0, 4, 181] {
            let mut raw = raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE);
            raw.max_clip_secs = bad;
            let err = FrigateConfig::resolve_with_env(raw, no_env)
                .unwrap_err()
                .to_string();
            assert!(err.contains("max_clip_secs"), "{bad}: {err}");
        }
    }

    #[test]
    fn rejects_unknown_override_field() {
        assert!(toml::from_str::<CameraOverride>("bogus = true").is_err());
    }

    fn config_from(extra: &str) -> Result<FrigateConfig> {
        let raw: RawFrigateConfig = toml::from_str(&format!(
            "url = \"http://frigate:5000\"\nmqtt_url = \"mqtt://broker:1883\"\n{extra}\n"
        ))
        .unwrap();
        FrigateConfig::resolve_with_env(raw, no_env)
    }

    #[test]
    fn trims_camera_and_override_keys() {
        let cfg = config_from(
            "cameras = [\" front \"]\nlabels = [\" person \"]\nzones = [\" porch \"]\n[overrides.\" front \"]\nname = \"Porch\"\nlabels = [\" car \"]\nzones = [\" driveway \"]\n",
        )
        .unwrap();
        assert_eq!(cfg.cameras, vec!["front"]);
        assert_eq!(cfg.labels, vec!["person"]);
        assert_eq!(cfg.zones, vec!["porch"]);
        assert!(cfg.overrides.contains_key("front"));
        let ov = &cfg.overrides["front"];
        assert_eq!(ov.name.as_deref(), Some("Porch"));
        assert_eq!(ov.labels.as_deref(), Some(&["car".to_string()][..]));
        assert_eq!(ov.zones.as_deref(), Some(&["driveway".to_string()][..]));
    }

    #[test]
    fn validates_override_urls_and_filters() {
        let cases: &[(&str, &str)] = &[
            (
                "[overrides.front]\nsnapshot = \"ftp://cam/snap.jpg\"\n",
                "overrides.front.snapshot",
            ),
            (
                "[overrides.front]\nsnapshot = \"not a url\"\n",
                "overrides.front.snapshot",
            ),
            (
                "[overrides.front]\nmain = \"not-a-url\"\n",
                "overrides.front.main",
            ),
            (
                "[overrides.front]\nmain = \"rtsp:///path\"\n",
                "overrides.front.main",
            ),
            (
                "[overrides.front]\nsub = \"/relative/sub\"\n",
                "overrides.front.sub",
            ),
            (
                "[overrides.front]\nlabels = [\"  \"]\n",
                "overrides.front.labels",
            ),
            (
                "[overrides.front]\nlabels = [\"person\", \" person \"]\n",
                "overrides.front.labels",
            ),
            (
                "[overrides.front]\nzones = [\"\"]\n",
                "overrides.front.zones",
            ),
            (
                "[overrides.front]\nzones = [\"porch\", \"porch \"]\n",
                "overrides.front.zones",
            ),
            ("labels = [\"person\", \" person \"]\n", "frigate.labels"),
            ("zones = [\"\"]\n", "frigate.zones"),
        ];
        for (extra, needle) in cases {
            let err = config_from(extra).unwrap_err().to_string();
            assert!(err.contains(needle), "{needle}: {err}");
        }

        let cfg = config_from(
            "[overrides.front]\nmain = \"rtsp://cam/main\"\nsub = \"rtsps://cam/sub\"\nsnapshot = \"https://cam/snap.jpg\"\nlabels = [\"person\"]\nzones = [\"porch\"]\n",
        )
        .unwrap();
        assert!(cfg.overrides.contains_key("front"));
        let cfg = config_from("[overrides.front]\nlabels = []\nzones = []\n").unwrap();
        assert!(cfg.overrides.contains_key("front"));
    }

    #[test]
    fn defaults_and_render() {
        let cfg = FrigateConfig::resolve_with_env(
            raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE),
            no_env,
        )
        .unwrap();
        assert_eq!(cfg.mqtt_prefix, "frigate");
        assert_eq!(cfg.min_score, 0.0);
        assert_eq!(cfg.max_clip_secs, 60);
        assert_eq!(
            render_template(&cfg.stream_main_template, "frigate.frigate.svc", "front"),
            "rtsp://frigate.frigate.svc:8554/front_main"
        );
        assert_eq!(
            render_template(&cfg.stream_sub_template, "frigate.frigate.svc", "front"),
            "rtsp://frigate.frigate.svc:8554/front_sub"
        );
    }

    #[test]
    fn secret_debug_is_redacted() {
        let raw = RawFrigateConfig {
            api_token: Some("tok-secret".into()),
            ..raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE)
        };
        let cfg = FrigateConfig::resolve_with_env(raw, no_env).unwrap();
        let debug = format!("{cfg:?}");
        assert!(debug.contains("***"));
        assert!(!debug.contains("tok-secret"));
    }

    #[test]
    fn env_secret_resolution_and_validation() {
        let raw = raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE);
        let err = FrigateConfig::resolve_with_env(raw, |k| {
            (k == "FRIGATE_MQTT_USERNAME").then(|| "   ".to_string())
        })
        .unwrap_err();
        assert!(err.to_string().contains("mqtt_username"), "{err}");

        let raw = raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE);
        let cfg = FrigateConfig::resolve_with_env(raw, |k| {
            (k == "FRIGATE_API_TOKEN").then(|| "env-token".to_string())
        })
        .unwrap();
        assert_eq!(cfg.api_token.unwrap().expose(), "env-token");
    }

    #[test]
    fn snapshot_auth_from_api_credentials() {
        let raw = RawFrigateConfig {
            api_token: Some("tok".into()),
            ..raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE)
        };
        let cfg = FrigateConfig::resolve_with_env(raw, no_env).unwrap();
        assert_eq!(cfg.snapshot_auth(), Some(SnapshotAuth::bearer("tok")));

        let raw = RawFrigateConfig {
            api_username: Some("user".into()),
            api_password: Some("pass".into()),
            ..raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE)
        };
        let cfg = FrigateConfig::resolve_with_env(raw, no_env).unwrap();
        assert_eq!(
            cfg.snapshot_auth(),
            Some(SnapshotAuth::basic("user", "pass"))
        );

        let raw = RawFrigateConfig {
            api_username: Some("user".into()),
            api_token: Some("tok".into()),
            api_password: Some("pass".into()),
            ..raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE)
        };
        let cfg = FrigateConfig::resolve_with_env(raw, no_env).unwrap();
        assert_eq!(cfg.snapshot_auth(), Some(SnapshotAuth::bearer("tok")));

        let raw = RawFrigateConfig {
            api_username: Some("user".into()),
            ..raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE)
        };
        let cfg = FrigateConfig::resolve_with_env(raw, no_env).unwrap();
        assert_eq!(cfg.snapshot_auth(), None);

        let raw = raw_with_templates(DEFAULT_MAIN_TEMPLATE, DEFAULT_SUB_TEMPLATE);
        let cfg = FrigateConfig::resolve_with_env(raw, no_env).unwrap();
        assert_eq!(cfg.snapshot_auth(), None);
    }
}
