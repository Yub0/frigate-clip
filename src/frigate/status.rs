use std::collections::BTreeMap;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CameraStatus {
    pub motion: bool,
    pub active_events: u64,
    pub ingest_connected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    Starting,
    DiscoveryFailed,
    MqttDisconnected,
}

impl Readiness {
    pub fn reason_code(self) -> Option<&'static str> {
        match self {
            Readiness::Ready => None,
            Readiness::Starting => Some("starting"),
            Readiness::DiscoveryFailed => Some("discovery_failed"),
            Readiness::MqttDisconnected => Some("mqtt_disconnected"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub ready: bool,
    pub frigate_configured: bool,
    pub discovery_failed: bool,
    pub mqtt_connected: bool,
    pub mqtt_last_error_kind: Option<String>,
    pub mqtt_events_dropped: u64,
    pub filtered: u64,
    pub malformed: u64,
    pub cameras: BTreeMap<String, CameraStatus>,
}

impl Status {
    pub fn readiness(&self) -> Readiness {
        if !self.ready {
            return Readiness::Starting;
        }
        if self.discovery_failed {
            return Readiness::DiscoveryFailed;
        }
        if self.frigate_configured && !self.mqtt_connected {
            return Readiness::MqttDisconnected;
        }
        Readiness::Ready
    }
}

impl Serialize for Status {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Status", 7)?;
        state.serialize_field("ready", &self.ready)?;
        state.serialize_field("mqtt_connected", &self.mqtt_connected)?;
        state.serialize_field("mqtt_last_error_kind", &self.mqtt_last_error_kind)?;
        state.serialize_field("mqtt_events_dropped", &self.mqtt_events_dropped)?;
        state.serialize_field("filtered", &self.filtered)?;
        state.serialize_field("malformed", &self.malformed)?;
        state.serialize_field("cameras", &CameraList(&self.cameras))?;
        state.end()
    }
}

struct CameraList<'a>(&'a BTreeMap<String, CameraStatus>);

impl Serialize for CameraList<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let items: Vec<CameraEntry<'_>> = self
            .0
            .iter()
            .map(|(key, cam)| CameraEntry { key, cam })
            .collect();
        items.serialize(serializer)
    }
}

struct CameraEntry<'a> {
    key: &'a str,
    cam: &'a CameraStatus,
}

impl Serialize for CameraEntry<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("CameraStatus", 4)?;
        state.serialize_field("key", self.key)?;
        state.serialize_field("motion", &self.cam.motion)?;
        state.serialize_field("active_events", &self.cam.active_events)?;
        state.serialize_field("ingest_connected", &self.cam.ingest_connected)?;
        state.end()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn readiness_maps_state_to_reason() {
        let mut s = Status::default();
        assert_eq!(s.readiness(), Readiness::Starting);
        assert_eq!(s.readiness().reason_code(), Some("starting"));
        s.ready = true;
        assert_eq!(s.readiness(), Readiness::Ready);
        assert_eq!(s.readiness().reason_code(), None);
        s.mqtt_connected = false;
        assert_eq!(s.readiness(), Readiness::Ready);
        s.frigate_configured = true;
        assert_eq!(s.readiness(), Readiness::MqttDisconnected);
        assert_eq!(s.readiness().reason_code(), Some("mqtt_disconnected"));
        s.mqtt_connected = true;
        assert_eq!(s.readiness(), Readiness::Ready);
        s.discovery_failed = true;
        assert_eq!(s.readiness(), Readiness::DiscoveryFailed);
        assert_eq!(s.readiness().reason_code(), Some("discovery_failed"));
        s.ready = false;
        assert_eq!(s.readiness(), Readiness::Starting);
    }

    #[test]
    fn serialized_status_has_no_secret_fields() {
        let mut status = Status {
            ready: true,
            frigate_configured: true,
            discovery_failed: true,
            mqtt_connected: true,
            mqtt_last_error_kind: Some("auth".into()),
            mqtt_events_dropped: 1,
            filtered: 2,
            malformed: 3,
            cameras: BTreeMap::new(),
        };
        status.cameras.insert(
            "front".into(),
            CameraStatus {
                motion: true,
                active_events: 2,
                ingest_connected: true,
            },
        );
        let value = serde_json::to_value(&status).unwrap();
        let obj = value.as_object().unwrap();
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "ready",
                "mqtt_connected",
                "mqtt_last_error_kind",
                "mqtt_events_dropped",
                "filtered",
                "malformed",
                "cameras",
            ])
        );
        let cam_keys: BTreeSet<&str> = obj["cameras"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            cam_keys,
            BTreeSet::from(["key", "motion", "active_events", "ingest_connected"])
        );
        let text = serde_json::to_string(&status).unwrap();
        for forbidden in [
            "url", "token", "password", "payload", "secret", "http://", "rtsp://",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}
