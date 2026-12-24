use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::Deserialize;

#[cfg(test)]
use super::config::FrigateConfig;
use super::discovery::ResolvedCamera;
use super::status::Status;

pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    New,
    Update,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropKind {
    BadTopic,
    Oversize,
    InvalidJson,
    UnsupportedType,
    MissingId,
    MissingCamera,
    Filtered,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedEvent<'a> {
    pub kind: EventKind,
    pub id: Cow<'a, str>,
    pub camera: Cow<'a, str>,
    pub label: Cow<'a, str>,
    pub score: f64,
    pub current_zones: Vec<Cow<'a, str>>,
    pub entered_zones: Vec<Cow<'a, str>>,
}

pub fn events_topic(mqtt_prefix: &str) -> String {
    format!("{mqtt_prefix}/events")
}

pub fn guarded_payload<'a>(
    topic: &str,
    expected_topic: &str,
    payload: &'a [u8],
) -> Result<&'a [u8], DropKind> {
    if topic != expected_topic {
        tracing::warn!(marker = "frigate_mqtt_bad_topic", "wrong MQTT topic");
        return Err(DropKind::BadTopic);
    }
    if payload.len() > MAX_PAYLOAD_BYTES {
        tracing::warn!(marker = "frigate_oversize", "oversize");
        return Err(DropKind::Oversize);
    }
    Ok(payload)
}

#[derive(Deserialize)]
struct RawEvent<'a> {
    #[serde(rename = "type")]
    kind: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    after: Option<RawAfter<'a>>,
}

#[derive(Deserialize)]
struct RawAfter<'a> {
    #[serde(default, borrow)]
    id: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    camera: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    label: Option<Cow<'a, str>>,
    #[serde(default)]
    score: f64,
    #[serde(default, borrow)]
    current_zones: Vec<Cow<'a, str>>,
    #[serde(default, borrow)]
    entered_zones: Vec<Cow<'a, str>>,
}

pub fn parse_event<'a>(payload: &'a [u8]) -> Result<ParsedEvent<'a>, DropKind> {
    let raw: RawEvent<'a> = serde_json::from_slice(payload).map_err(|_| {
        tracing::warn!(marker = "frigate_event_invalid_json", "bad JSON");
        DropKind::InvalidJson
    })?;
    let kind = match raw.kind.as_deref() {
        Some("new") => EventKind::New,
        Some("update") => EventKind::Update,
        Some("end") => EventKind::End,
        _ => {
            tracing::debug!(marker = "frigate_unsupported_type", "unsupported type");
            return Err(DropKind::UnsupportedType);
        }
    };
    let Some(after) = raw.after else {
        tracing::debug!(marker = "frigate_event_missing_id", "missing after");
        return Err(DropKind::MissingId);
    };
    let Some(id) = after.id.filter(|id| !id.is_empty()) else {
        tracing::debug!(marker = "frigate_event_missing_id", "missing id");
        return Err(DropKind::MissingId);
    };
    let Some(camera) = after.camera.filter(|camera| !camera.is_empty()) else {
        tracing::debug!(marker = "frigate_event_missing_camera", "missing camera");
        return Err(DropKind::MissingCamera);
    };
    Ok(ParsedEvent {
        kind,
        id,
        camera,
        label: after.label.unwrap_or(Cow::Borrowed("")),
        score: after.score,
        current_zones: after.current_zones,
        entered_zones: after.entered_zones,
    })
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct CameraFilter {
    pub labels: Vec<String>,
    pub zones: Vec<String>,
    pub min_score: f32,
}

impl CameraFilter {
    #[cfg(test)]
    pub fn for_camera(global: &FrigateConfig, camera_key: &str) -> Self {
        let ov = global.overrides.get(camera_key);
        Self {
            labels: ov
                .and_then(|o| o.labels.clone())
                .unwrap_or_else(|| global.labels.clone()),
            zones: ov
                .and_then(|o| o.zones.clone())
                .unwrap_or_else(|| global.zones.clone()),
            min_score: ov.and_then(|o| o.min_score).unwrap_or(global.min_score),
        }
    }

    pub fn from_resolved(cam: &ResolvedCamera) -> Self {
        Self {
            labels: cam.labels.clone(),
            zones: cam.zones.clone(),
            min_score: cam.min_score,
        }
    }

    pub fn matches(&self, event: &ParsedEvent<'_>) -> bool {
        self.matches_label(event.label.as_ref())
            && self.matches_zones(&event.current_zones, &event.entered_zones)
            && (event.score as f32) >= self.min_score
    }

    fn matches_label(&self, label: &str) -> bool {
        self.labels.is_empty() || self.labels.iter().any(|allowed| allowed == label)
    }

    fn matches_zones(&self, current: &[Cow<'_, str>], entered: &[Cow<'_, str>]) -> bool {
        self.zones.is_empty()
            || self.zones.iter().any(|zone| {
                current
                    .iter()
                    .chain(entered.iter())
                    .any(|event_zone| event_zone.as_ref() == zone.as_str())
            })
    }
}

pub fn filters_from_resolved(cameras: &[ResolvedCamera]) -> BTreeMap<String, CameraFilter> {
    cameras
        .iter()
        .filter(|cam| cam.is_frigate)
        .map(|cam| (cam.key.clone(), CameraFilter::from_resolved(cam)))
        .collect()
}

pub fn should_process(event: &ParsedEvent<'_>, cameras: &BTreeMap<String, CameraFilter>) -> bool {
    cameras
        .get(event.camera.as_ref())
        .is_some_and(|filter| filter.matches(event))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventCounters {
    pub guard: u64,
    pub malformed: u64,
    pub filtered: u64,
    pub mqtt_events_dropped: u64,
}

impl EventCounters {
    pub fn record(&mut self, kind: DropKind) {
        match kind {
            DropKind::BadTopic | DropKind::Oversize => self.guard += 1,
            DropKind::InvalidJson
            | DropKind::UnsupportedType
            | DropKind::MissingId
            | DropKind::MissingCamera => self.malformed += 1,
            DropKind::Filtered => self.filtered += 1,
        }
    }

    pub fn apply_to_status(&self, status: &mut Status) {
        status.malformed = self.guard + self.malformed;
        status.filtered = self.filtered;
        status.mqtt_events_dropped = self.mqtt_events_dropped;
    }
}

pub fn ingest<'a>(
    topic: &str,
    expected_topic: &str,
    payload: &'a [u8],
    cameras: &BTreeMap<String, CameraFilter>,
    counters: &mut EventCounters,
) -> Option<ParsedEvent<'a>> {
    let parsed = guarded_payload(topic, expected_topic, payload)
        .and_then(parse_event)
        .and_then(|event| {
            if should_process(&event, cameras) {
                Ok(event)
            } else {
                let camera = event.camera.as_ref();
                let id = event.id.as_ref();
                tracing::debug!(marker = "frigate_event_filtered", camera, id, "filtered");
                Err(DropKind::Filtered)
            }
        });
    match parsed {
        Ok(event) => Some(event),
        Err(kind) => {
            counters.record(kind);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::frigate::config::RawFrigateConfig;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn frigate_config(frigate_extra: &str) -> FrigateConfig {
        let raw: RawFrigateConfig = toml::from_str(&format!(
            r#"
url = "http://frigate:5000"
mqtt_url = "mqtt://broker:1883"
{frigate_extra}
"#
        ))
        .unwrap();
        FrigateConfig::resolve_with_env(raw, no_env).unwrap()
    }

    fn resolved_camera(
        key: &str,
        labels: &[&str],
        zones: &[&str],
        min_score: f32,
    ) -> ResolvedCamera {
        ResolvedCamera {
            key: key.into(),
            name: key.into(),
            state_key: key.into(),
            index: 0,
            main: "rtsp://h/m".into(),
            sub: "rtsp://h/s".into(),
            motion: None,
            snapshot_url: None,
            snapshot_auth: None,
            recording: true,
            labels: labels.iter().map(|s| s.to_string()).collect(),
            zones: zones.iter().map(|s| s.to_string()).collect(),
            min_score,
            is_frigate: true,
            manual_motion_ignored: false,
        }
    }

    fn event<'a>(
        label: &'a str,
        score: f64,
        current: &[&'a str],
        entered: &[&'a str],
    ) -> ParsedEvent<'a> {
        ParsedEvent {
            kind: EventKind::New,
            id: Cow::Borrowed("e1"),
            camera: Cow::Borrowed("front"),
            label: Cow::Borrowed(label),
            score,
            current_zones: current.iter().map(|z| Cow::Borrowed(*z)).collect(),
            entered_zones: entered.iter().map(|z| Cow::Borrowed(*z)).collect(),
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

    fn capture_logs<T>(f: impl FnOnce() -> T) -> (T, String) {
        let cap = Capture::default();
        let writer = cap.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, f);
        std::io::Write::flush(&mut Capture::default()).unwrap();
        let logs = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        (result, logs)
    }

    fn oversized_valid_payload(len: usize) -> Vec<u8> {
        let prefix = br#"{"type":"end","after":{"id":"x","camera":"front","pad":""#;
        let suffix = br#""}}"#;
        let mut payload = Vec::with_capacity(len);
        payload.extend_from_slice(prefix);
        payload.resize(len - suffix.len(), b'A');
        payload.extend_from_slice(suffix);
        payload
    }

    #[test]
    fn topic_and_size_guards() {
        assert_eq!(events_topic("frigate"), "frigate/events");
        assert_eq!(events_topic("home"), "home/events");
        let exact = oversized_valid_payload(MAX_PAYLOAD_BYTES);
        assert_eq!(exact.len(), MAX_PAYLOAD_BYTES);
        let over = oversized_valid_payload(MAX_PAYLOAD_BYTES + 1);
        assert_eq!(over.len(), MAX_PAYLOAD_BYTES + 1);

        let (ok, logs) = capture_logs(|| {
            guarded_payload("frigate/events", "frigate/events", &exact).map(<[u8]>::len)
        });
        assert_eq!(ok, Ok(MAX_PAYLOAD_BYTES));
        assert_eq!(logs, "");

        let parsed = parse_event(&exact).unwrap();
        assert_eq!(parsed.kind, EventKind::End);
        assert_eq!(parsed.id, "x");
        assert_eq!(parsed.camera, "front");

        let (bad_topic, logs) =
            capture_logs(|| guarded_payload("frigate/events/extra", "frigate/events", &exact));
        assert_eq!(bad_topic, Err(DropKind::BadTopic));
        assert!(logs.contains("WARN"), "{logs}");
        assert!(logs.contains("frigate_mqtt_bad_topic"), "{logs}");

        let (oversize, logs) =
            capture_logs(|| guarded_payload("frigate/events", "frigate/events", &over));
        assert_eq!(oversize, Err(DropKind::Oversize));
        assert!(logs.contains("WARN"), "{logs}");
        assert!(logs.contains("frigate_oversize"), "{logs}");

        let mut counters = EventCounters::default();
        let cameras = BTreeMap::new();
        assert!(
            ingest(
                "frigate/events/extra",
                "frigate/events",
                b"{}",
                &cameras,
                &mut counters
            )
            .is_none()
        );
        assert!(
            ingest(
                "frigate/events",
                "frigate/events",
                &over,
                &cameras,
                &mut counters
            )
            .is_none()
        );
        assert_eq!(counters.guard, 2);
        assert_eq!(counters.malformed, 0);
        assert_eq!(counters.filtered, 0);
    }

    #[test]
    fn parses_minimal_and_drops_malformed() {
        let payload = br#"{
            "type":"update",
            "before":{"id":"old","camera":"front","extra":1},
            "after":{
                "id":"e1","camera":"front","label":"person","sub_label":null,
                "score":0.82,"current_zones":["driveway"],"entered_zones":["porch"],
                "start_time":1.5,"end_time":2.0,"has_clip":true
            },
            "unknown":{"nested":[1,2,3]}
        }"#;
        let parsed = parse_event(payload).unwrap();
        assert_eq!(parsed.kind, EventKind::Update);
        assert_eq!(parsed.id, "e1");
        assert_eq!(parsed.camera, "front");
        assert_eq!(parsed.label, "person");
        assert_eq!(parsed.score, 0.82);
        assert_eq!(parsed.current_zones, vec!["driveway"]);
        assert_eq!(parsed.entered_zones, vec!["porch"]);

        let new_event = parse_event(br#"{"type":"new","after":{"id":"a","camera":"b"}}"#).unwrap();
        assert_eq!(new_event.kind, EventKind::New);
        assert_eq!(new_event.label, "");
        assert_eq!(new_event.score, 0.0);
        assert!(new_event.current_zones.is_empty());
        assert!(new_event.entered_zones.is_empty());

        let end_event =
            parse_event(br#"{"type":"end","after":{"id":"a","camera":"b","score":1}}"#).unwrap();
        assert_eq!(end_event.kind, EventKind::End);

        let escaped = parse_event(
            br#"{"type":"new","after":{"id":"a\u0062","camera":"c\u0064","label":"per\u0073on"}}"#,
        )
        .unwrap();
        assert_eq!(escaped.id, "ab");
        assert_eq!(escaped.camera, "cd");
        assert_eq!(escaped.label, "person");

        let (invalid, logs) = capture_logs(|| parse_event(b"not json"));
        assert_eq!(invalid, Err(DropKind::InvalidJson));
        assert!(logs.contains("WARN"), "{logs}");
        assert!(logs.contains("frigate_event_invalid_json"), "{logs}");

        for payload in [
            &br#"{"type":"new"}"#[..],
            &br#"{"type":"new","after":{"camera":"b"}}"#[..],
            &br#"{"type":"new","after":{"id":"","camera":"b"}}"#[..],
            &br#"{"type":"new","after":null}"#[..],
        ] {
            let (result, logs) = capture_logs(|| parse_event(payload));
            assert_eq!(result, Err(DropKind::MissingId), "{payload:?}");
            assert!(logs.contains("DEBUG"), "{logs}");
            assert!(logs.contains("frigate_event_missing_id"), "{logs}");
        }

        for payload in [
            &br#"{"type":"detect","after":{"id":"a","camera":"b"}}"#[..],
            &br#"{"after":{"id":"a","camera":"b"}}"#[..],
            &br#"{"type":null,"after":{"id":"a","camera":"b"}}"#[..],
        ] {
            let (result, logs) = capture_logs(|| parse_event(payload));
            assert_eq!(result, Err(DropKind::UnsupportedType), "{payload:?}");
            assert!(logs.contains("DEBUG"), "{logs}");
            assert!(logs.contains("frigate_unsupported_type"), "{logs}");
        }

        for payload in [
            &br#"{"type":"new","after":{"id":"a"}}"#[..],
            &br#"{"type":"new","after":{"id":"a","camera":""}}"#[..],
        ] {
            let (result, logs) = capture_logs(|| parse_event(payload));
            assert_eq!(result, Err(DropKind::MissingCamera), "{payload:?}");
            assert!(logs.contains("DEBUG"), "{logs}");
            assert!(logs.contains("frigate_event_missing_camera"), "{logs}");
        }

        let mut counters = EventCounters::default();
        let cameras = BTreeMap::new();
        assert!(
            ingest(
                "frigate/events",
                "frigate/events",
                b"not json",
                &cameras,
                &mut counters
            )
            .is_none()
        );
        assert!(
            ingest(
                "frigate/events",
                "frigate/events",
                br#"{"type":"detect","after":{"id":"a","camera":"b"}}"#,
                &cameras,
                &mut counters
            )
            .is_none()
        );
        assert!(
            ingest(
                "frigate/events",
                "frigate/events",
                br#"{"type":"new","after":{"camera":"b"}}"#,
                &cameras,
                &mut counters
            )
            .is_none()
        );
        assert!(
            ingest(
                "frigate/events",
                "frigate/events",
                br#"{"type":"new","after":{"id":"a"}}"#,
                &cameras,
                &mut counters
            )
            .is_none()
        );
        assert_eq!(counters.malformed, 4);
        assert_eq!(counters.guard, 0);
    }

    #[test]
    fn filter_predicate_matrix() {
        let pass_all = CameraFilter::default();
        assert!(pass_all.matches(&event("car", 0.0, &[], &[])));

        let labels = CameraFilter {
            labels: vec!["person".into()],
            ..Default::default()
        };
        assert!(!labels.matches(&event("car", 0.9, &[], &[])));
        assert!(labels.matches(&event("person", 0.0, &[], &[])));

        let zones = CameraFilter {
            zones: vec!["porch".into()],
            ..Default::default()
        };
        assert!(!zones.matches(&event("person", 0.9, &["driveway"], &[])));
        assert!(zones.matches(&event("person", 0.9, &["porch"], &[])));
        assert!(zones.matches(&event("person", 0.9, &["driveway"], &["porch"])));
        assert!(zones.matches(&event("person", 0.9, &["porch", "driveway"], &[])));

        let score = CameraFilter {
            min_score: 0.6,
            ..Default::default()
        };
        assert!(!score.matches(&event("person", 0.5, &[], &[])));
        assert!(!score.matches(&event("person", f64::NAN, &[], &[])));
        assert!(!score.matches(&event("person", f64::NEG_INFINITY, &[], &[])));
        assert!(score.matches(&event("person", 0.6, &[], &[])));
        assert!(score.matches(&event("person", 0.9, &[], &[])));

        let combined = CameraFilter {
            labels: vec!["person".into()],
            zones: vec!["porch".into()],
            min_score: 0.6,
        };
        assert!(!combined.matches(&event("car", 0.9, &["porch"], &[])));
        assert!(!combined.matches(&event("person", 0.9, &["driveway"], &[])));
        assert!(!combined.matches(&event("person", 0.5, &["porch"], &[])));
        assert!(combined.matches(&event("person", 0.6, &[], &["porch"])));

        let mut cameras = BTreeMap::new();
        cameras.insert("front".to_string(), combined);
        assert!(should_process(
            &event("person", 0.6, &["porch"], &[]),
            &cameras
        ));
        assert!(!should_process(
            &event("person", 0.6, &["driveway"], &[]),
            &cameras
        ));

        let mut unknown_camera = event("person", 0.9, &["porch"], &[]);
        unknown_camera.camera = Cow::Borrowed("garden");
        assert!(!should_process(&unknown_camera, &cameras));

        let mut counters = EventCounters::default();
        let rejected = br#"{"type":"new","after":{"id":"e1","camera":"front","label":"car","score":0.9,"current_zones":["porch"]}}"#;
        let (result, logs) = capture_logs(|| {
            ingest(
                "frigate/events",
                "frigate/events",
                rejected,
                &cameras,
                &mut counters,
            )
        });
        assert!(result.is_none());
        assert!(logs.contains("DEBUG"), "{logs}");
        assert!(logs.contains("frigate_event_filtered"), "{logs}");
        assert!(logs.contains("front"), "{logs}");
        assert_eq!(counters.filtered, 1);
        assert_eq!(counters.malformed, 0);
        assert_eq!(counters.guard, 0);

        let accepted = br#"{"type":"new","after":{"id":"e2","camera":"front","label":"person","score":0.6,"entered_zones":["porch"]}}"#;
        let parsed = ingest(
            "frigate/events",
            "frigate/events",
            accepted,
            &cameras,
            &mut counters,
        )
        .unwrap();
        assert_eq!(parsed.id, "e2");
        assert_eq!(counters.filtered, 1);
    }

    #[test]
    fn per_camera_filters_override_global() {
        let cfg = frigate_config(
            r#"
labels = ["person"]
zones = ["yard"]
min_score = 0.3
[overrides.front]
labels = ["person"]
min_score = 0.7
"#,
        );
        let front = CameraFilter::for_camera(&cfg, "front");
        assert_eq!(front.labels, vec!["person"]);
        assert_eq!(front.zones, vec!["yard"]);
        assert_eq!(front.min_score, 0.7);
        assert!(!front.matches(&event("person", 0.65, &["yard"], &[])));
        assert!(!front.matches(&event("car", 0.9, &["yard"], &[])));
        assert!(front.matches(&event("person", 0.7, &["yard"], &[])));

        let garden = CameraFilter::for_camera(&cfg, "garden");
        assert_eq!(garden.min_score, 0.3);
        assert!(garden.matches(&event("person", 0.4, &["yard"], &[])));
        assert!(!garden.matches(&event("person", 0.2, &["yard"], &[])));
        assert!(!garden.matches(&event("car", 0.9, &["yard"], &[])));

        let zone_override = frigate_config(
            r#"
zones = ["yard"]
[overrides.front]
zones = ["porch"]
"#,
        );
        let front = CameraFilter::for_camera(&zone_override, "front");
        assert_eq!(front.zones, vec!["porch"]);
        let garden = CameraFilter::for_camera(&zone_override, "garden");
        assert_eq!(garden.zones, vec!["yard"]);

        let empty_override = frigate_config(
            r#"
labels = ["person"]
[overrides.front]
labels = []
"#,
        );
        assert!(
            CameraFilter::for_camera(&empty_override, "front")
                .labels
                .is_empty()
        );

        let resolved = vec![
            resolved_camera("front", &["person"], &["porch"], 0.7),
            ResolvedCamera {
                is_frigate: false,
                ..resolved_camera("manual", &[], &[], 0.0)
            },
        ];
        let map = filters_from_resolved(&resolved);
        assert_eq!(map.len(), 1);
        assert_eq!(map["front"], CameraFilter::from_resolved(&resolved[0]));
        assert_eq!(map["front"].min_score, 0.7);
        assert!(!map.contains_key("manual"));

        let mut counters = EventCounters::default();
        counters.record(DropKind::BadTopic);
        counters.record(DropKind::Oversize);
        counters.record(DropKind::InvalidJson);
        counters.record(DropKind::UnsupportedType);
        counters.record(DropKind::MissingId);
        counters.record(DropKind::MissingCamera);
        counters.record(DropKind::Filtered);
        counters.mqtt_events_dropped = 3;
        assert_eq!(counters.guard, 2);
        assert_eq!(counters.malformed, 4);
        assert_eq!(counters.filtered, 1);

        let mut status = Status {
            mqtt_connected: true,
            ..Default::default()
        };
        counters.apply_to_status(&mut status);
        assert!(status.mqtt_connected);
        assert_eq!(status.malformed, 6);
        assert_eq!(status.filtered, 1);
        assert_eq!(status.mqtt_events_dropped, 3);
    }
}
