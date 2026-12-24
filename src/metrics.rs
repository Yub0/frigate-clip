use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusView {
    pub ready: bool,
    pub mqtt_connected: bool,
    pub mqtt_events_dropped: u64,
    pub events_filtered: u64,
    pub events_malformed: u64,
    pub cameras: BTreeMap<String, CameraStatusView>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CameraStatusView {
    pub motion: bool,
    pub active_events: u64,
    pub ingest_connected: bool,
}

const REJECT_REASONS: [&str; 4] = ["busy", "inactive", "no_motion", "retry"];
const FINISH_REASONS: [&str; 4] = ["hub_closed", "cap", "ffmpeg_exit", "error"];
const PLAN_VIDEO: [&str; 2] = ["copy", "transcode"];
const PLAN_AUDIO: [&str; 2] = ["copy", "transcode_aac"];
const LIVE_RESULTS: [&str; 3] = ["ok", "busy", "error"];
const SPAWN_KINDS: [&str; 3] = ["recording", "live_video", "live_audio"];

pub struct Metrics {
    cameras: Mutex<BTreeMap<String, CameraMetrics>>,
}

impl Metrics {
    pub fn new() -> Metrics {
        Metrics {
            cameras: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn camera(&self, name: &str) -> CameraMetrics {
        let mut cameras = self.cameras.lock().unwrap_or_else(|e| e.into_inner());
        cameras
            .entry(name.to_owned())
            .or_insert_with(|| CameraMetrics(Arc::new(CameraInner::new(name.to_owned()))))
            .clone()
    }

    // Exposed for unit tests; the HTTP endpoint uses render_with_status.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn render(&self) -> String {
        self.render_inner(None)
    }

    pub fn render_with_status(&self, status: &StatusView) -> String {
        self.render_inner(Some(status))
    }

    fn render_inner(&self, status: Option<&StatusView>) -> String {
        let cameras: Vec<CameraMetrics> = self
            .cameras
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut renderer = Renderer::new();
        render_state(&mut renderer, status);
        render_events(&mut renderer, &cameras);
        renderer.out
    }
}

#[derive(Clone)]
pub struct CameraMetrics(Arc<CameraInner>);

struct CameraInner {
    name: String,
    ingest_reconnects: AtomicU64,
    ingest_info_fallbacks: AtomicU64,
    recording_active: AtomicU64,
    recording_started: AtomicU64,
    recording_rejected: [AtomicU64; 4],
    recording_finished: [AtomicU64; 4],
    recording_plan: [AtomicU64; 4],
    recording_video_lag: AtomicU64,
    recording_lag_skipped_frames: AtomicU64,
    recording_ffmpeg_early_exit: AtomicU64,
    live_sessions: AtomicU64,
    live_starts: [AtomicU64; 3],
    live_video_lag: AtomicU64,
    live_video_drops: AtomicU64,
    live_ffmpeg_exit: AtomicU64,
    live_audio_ffmpeg_exit: AtomicU64,
    live_rtcp_timeout: AtomicU64,
    snapshot_requests: AtomicU64,
    snapshot_cache_hits: AtomicU64,
    snapshot_coalesced: AtomicU64,
    snapshot_inflight: AtomicU64,
    snapshot_url_success: AtomicU64,
    snapshot_url_fallback: AtomicU64,
    snapshot_keyframe_success: AtomicU64,
    snapshot_failures: AtomicU64,
    snapshot_cancelled: AtomicU64,
    ffmpeg_spawns: [AtomicU64; 3],
    ffmpeg_spawn_errors: [AtomicU64; 3],
}

fn zero_counters<const N: usize>() -> [AtomicU64; N] {
    std::array::from_fn(|_| AtomicU64::new(0))
}

impl CameraInner {
    fn new(name: String) -> CameraInner {
        CameraInner {
            name,
            ingest_reconnects: AtomicU64::new(0),
            ingest_info_fallbacks: AtomicU64::new(0),
            recording_active: AtomicU64::new(0),
            recording_started: AtomicU64::new(0),
            recording_rejected: zero_counters(),
            recording_finished: zero_counters(),
            recording_plan: zero_counters(),
            recording_video_lag: AtomicU64::new(0),
            recording_lag_skipped_frames: AtomicU64::new(0),
            recording_ffmpeg_early_exit: AtomicU64::new(0),
            live_sessions: AtomicU64::new(0),
            live_starts: zero_counters(),
            live_video_lag: AtomicU64::new(0),
            live_video_drops: AtomicU64::new(0),
            live_ffmpeg_exit: AtomicU64::new(0),
            live_audio_ffmpeg_exit: AtomicU64::new(0),
            live_rtcp_timeout: AtomicU64::new(0),
            snapshot_requests: AtomicU64::new(0),
            snapshot_cache_hits: AtomicU64::new(0),
            snapshot_coalesced: AtomicU64::new(0),
            snapshot_inflight: AtomicU64::new(0),
            snapshot_url_success: AtomicU64::new(0),
            snapshot_url_fallback: AtomicU64::new(0),
            snapshot_keyframe_success: AtomicU64::new(0),
            snapshot_failures: AtomicU64::new(0),
            snapshot_cancelled: AtomicU64::new(0),
            ffmpeg_spawns: zero_counters(),
            ffmpeg_spawn_errors: zero_counters(),
        }
    }
}

fn load(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

fn index_of(table: &[&str], value: &str) -> Option<usize> {
    table.iter().position(|entry| *entry == value)
}

impl CameraMetrics {
    pub fn detached() -> CameraMetrics {
        CameraMetrics(Arc::new(CameraInner::new(String::new())))
    }

    pub fn name(&self) -> &str {
        &self.0.name
    }

    pub fn ingest_reconnect(&self) {
        self.0.ingest_reconnects.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_info_fallback(&self) {
        self.0.ingest_info_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    pub fn recording_started(&self) {
        self.0.recording_started.fetch_add(1, Ordering::Relaxed);
    }

    pub fn recording_rejected(&self, reason: &str) {
        if let Some(i) = index_of(&REJECT_REASONS, reason) {
            self.0.recording_rejected[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn recording_finished(&self, reason: &str) {
        if let Some(i) = index_of(&FINISH_REASONS, reason) {
            self.0.recording_finished[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn recording_plan(&self, video: &str, audio: &str) {
        if let (Some(v), Some(a)) = (index_of(&PLAN_VIDEO, video), index_of(&PLAN_AUDIO, audio)) {
            self.0.recording_plan[v * PLAN_AUDIO.len() + a].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn recording_video_lag(&self, n: u64) {
        self.0.recording_video_lag.fetch_add(1, Ordering::Relaxed);
        self.0
            .recording_lag_skipped_frames
            .fetch_add(n, Ordering::Relaxed);
    }

    pub fn recording_early_exit(&self) {
        self.0
            .recording_ffmpeg_early_exit
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn recording_active(&self, active: bool) {
        self.0
            .recording_active
            .store(u64::from(active), Ordering::Relaxed);
    }

    pub fn live_start(&self, result: &str) {
        if let Some(i) = index_of(&LIVE_RESULTS, result) {
            self.0.live_starts[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn live_session_started(&self) {
        self.0.live_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn live_session_ended(&self) {
        let _ = self
            .0
            .live_sessions
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
    }

    pub fn live_video_lag(&self) {
        self.0.live_video_lag.fetch_add(1, Ordering::Relaxed);
    }

    pub fn live_video_drop(&self) {
        self.0.live_video_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn live_ffmpeg_exit(&self) {
        self.0.live_ffmpeg_exit.fetch_add(1, Ordering::Relaxed);
    }

    pub fn live_audio_ffmpeg_exit(&self) {
        self.0
            .live_audio_ffmpeg_exit
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn live_rtcp_timeout(&self) {
        self.0.live_rtcp_timeout.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_request(&self) {
        self.0.snapshot_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_cache_hit(&self) {
        self.0.snapshot_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_coalesced(&self) {
        self.0.snapshot_coalesced.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_inflight_inc(&self) {
        self.0.snapshot_inflight.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_inflight_dec(&self) {
        let _ = self
            .0
            .snapshot_inflight
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
    }

    pub fn snapshot_url_success(&self) {
        self.0.snapshot_url_success.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_url_fallback(&self) {
        self.0.snapshot_url_fallback.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_keyframe_success(&self) {
        self.0
            .snapshot_keyframe_success
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_failure(&self) {
        self.0.snapshot_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot_cancelled(&self) {
        self.0.snapshot_cancelled.fetch_add(1, Ordering::Relaxed);
    }

    pub fn ffmpeg_spawn(&self, kind: &str) {
        if let Some(i) = index_of(&SPAWN_KINDS, kind) {
            self.0.ffmpeg_spawns[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn ffmpeg_spawn_error(&self, kind: &str) {
        if let Some(i) = index_of(&SPAWN_KINDS, kind) {
            self.0.ffmpeg_spawn_errors[i].fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct Renderer {
    out: String,
}

impl Renderer {
    fn new() -> Renderer {
        Renderer { out: String::new() }
    }

    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.out, "# HELP {name} {help}");
        let _ = writeln!(self.out, "# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &str, value: u64) {
        if labels.is_empty() {
            let _ = writeln!(self.out, "{name} {value}");
        } else {
            let _ = writeln!(self.out, "{name}{{{labels}}} {value}");
        }
    }
}

fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn camera_label(name: &str) -> String {
    format!("camera=\"{}\"", escape_label(name))
}

fn render_state(r: &mut Renderer, status: Option<&StatusView>) {
    r.family(
        "frigate_clip_ready",
        "gauge",
        "Whether startup completed and the service is ready.",
    );
    if let Some(s) = status {
        r.sample("frigate_clip_ready", "", u64::from(s.ready));
    }
    r.family(
        "frigate_clip_mqtt_connected",
        "gauge",
        "Whether the Frigate MQTT bridge is connected.",
    );
    if let Some(s) = status {
        r.sample(
            "frigate_clip_mqtt_connected",
            "",
            u64::from(s.mqtt_connected),
        );
    }
    r.family(
        "frigate_clip_mqtt_events_dropped_total",
        "counter",
        "MQTT event messages dropped before processing.",
    );
    if let Some(s) = status {
        r.sample(
            "frigate_clip_mqtt_events_dropped_total",
            "",
            s.mqtt_events_dropped,
        );
    }
    r.family(
        "frigate_clip_events_filtered_total",
        "counter",
        "Frigate events filtered out.",
    );
    if let Some(s) = status {
        r.sample("frigate_clip_events_filtered_total", "", s.events_filtered);
    }
    r.family(
        "frigate_clip_events_malformed_total",
        "counter",
        "Malformed Frigate events rejected.",
    );
    if let Some(s) = status {
        r.sample(
            "frigate_clip_events_malformed_total",
            "",
            s.events_malformed,
        );
    }
    r.family(
        "frigate_clip_camera_motion",
        "gauge",
        "Whether motion is currently detected for the camera.",
    );
    if let Some(s) = status {
        for (name, cam) in &s.cameras {
            r.sample(
                "frigate_clip_camera_motion",
                &camera_label(name),
                u64::from(cam.motion),
            );
        }
    }
    r.family(
        "frigate_clip_camera_active_events",
        "gauge",
        "Number of active Frigate events for the camera.",
    );
    if let Some(s) = status {
        for (name, cam) in &s.cameras {
            r.sample(
                "frigate_clip_camera_active_events",
                &camera_label(name),
                cam.active_events,
            );
        }
    }
    r.family(
        "frigate_clip_camera_ingest_connected",
        "gauge",
        "Whether the camera RTSP ingest is connected.",
    );
    if let Some(s) = status {
        for (name, cam) in &s.cameras {
            r.sample(
                "frigate_clip_camera_ingest_connected",
                &camera_label(name),
                u64::from(cam.ingest_connected),
            );
        }
    }
}

fn render_camera_counter(
    r: &mut Renderer,
    cams: &[CameraMetrics],
    name: &str,
    help: &str,
    value: impl Fn(&CameraInner) -> u64,
) {
    r.family(name, "counter", help);
    for cam in cams {
        r.sample(name, &camera_label(cam.name()), value(&cam.0));
    }
}

fn render_camera_gauge(
    r: &mut Renderer,
    cams: &[CameraMetrics],
    name: &str,
    help: &str,
    value: impl Fn(&CameraInner) -> u64,
) {
    r.family(name, "gauge", help);
    for cam in cams {
        r.sample(name, &camera_label(cam.name()), value(&cam.0));
    }
}

fn render_categorical(
    r: &mut Renderer,
    cams: &[CameraMetrics],
    name: &str,
    help: &str,
    label: &str,
    values: &[&str],
    read: impl Fn(&CameraInner, usize) -> u64,
) {
    r.family(name, "counter", help);
    for cam in cams {
        let camera = camera_label(cam.name());
        for (i, value) in values.iter().enumerate() {
            let labels = format!("{camera},{label}=\"{value}\"");
            r.sample(name, &labels, read(&cam.0, i));
        }
    }
}

fn render_events(r: &mut Renderer, cams: &[CameraMetrics]) {
    render_camera_counter(
        r,
        cams,
        "frigate_clip_ingest_reconnects_total",
        "RTSP ingest reconnects.",
        |c| load(&c.ingest_reconnects),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_ingest_info_fallbacks_total",
        "Stream info fallbacks during startup.",
        |c| load(&c.ingest_info_fallbacks),
    );
    render_camera_gauge(
        r,
        cams,
        "frigate_clip_recording_active",
        "Whether a recording is active for the camera.",
        |c| load(&c.recording_active),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_recording_started_total",
        "Recordings started.",
        |c| load(&c.recording_started),
    );
    render_categorical(
        r,
        cams,
        "frigate_clip_recording_rejected_total",
        "Recording opens rejected.",
        "reason",
        &REJECT_REASONS,
        |c, i| load(&c.recording_rejected[i]),
    );
    render_categorical(
        r,
        cams,
        "frigate_clip_recording_finished_total",
        "Recordings finished.",
        "reason",
        &FINISH_REASONS,
        |c, i| load(&c.recording_finished[i]),
    );
    r.family(
        "frigate_clip_recording_plan_total",
        "counter",
        "Recording output plans.",
    );
    for cam in cams {
        let camera = camera_label(cam.name());
        for (vi, video) in PLAN_VIDEO.iter().enumerate() {
            for (ai, audio) in PLAN_AUDIO.iter().enumerate() {
                let labels = format!("{camera},video=\"{video}\",audio=\"{audio}\"");
                r.sample(
                    "frigate_clip_recording_plan_total",
                    &labels,
                    load(&cam.0.recording_plan[vi * PLAN_AUDIO.len() + ai]),
                );
            }
        }
    }
    render_camera_counter(
        r,
        cams,
        "frigate_clip_recording_video_lag_total",
        "Recording video lag events.",
        |c| load(&c.recording_video_lag),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_recording_lag_skipped_frames_total",
        "Recording frames skipped after video lag.",
        |c| load(&c.recording_lag_skipped_frames),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_recording_ffmpeg_early_exit_total",
        "Recording ffmpeg early exits.",
        |c| load(&c.recording_ffmpeg_early_exit),
    );
    render_camera_gauge(
        r,
        cams,
        "frigate_clip_live_sessions",
        "Active HomeKit live sessions.",
        |c| load(&c.live_sessions),
    );
    render_categorical(
        r,
        cams,
        "frigate_clip_live_starts_total",
        "Live session start attempts.",
        "result",
        &LIVE_RESULTS,
        |c, i| load(&c.live_starts[i]),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_live_video_lag_total",
        "Live session video lag events.",
        |c| load(&c.live_video_lag),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_live_video_drops_total",
        "Live session video frames dropped.",
        |c| load(&c.live_video_drops),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_live_ffmpeg_exit_total",
        "Live video ffmpeg exits.",
        |c| load(&c.live_ffmpeg_exit),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_live_audio_ffmpeg_exit_total",
        "Live audio ffmpeg exits.",
        |c| load(&c.live_audio_ffmpeg_exit),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_live_rtcp_timeout_total",
        "Live RTCP timeouts.",
        |c| load(&c.live_rtcp_timeout),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_snapshot_requests_total",
        "Snapshot requests.",
        |c| load(&c.snapshot_requests),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_snapshot_cache_hits_total",
        "Snapshot cache hits.",
        |c| load(&c.snapshot_cache_hits),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_snapshot_coalesced_total",
        "Snapshot requests coalesced onto an in-flight encode.",
        |c| load(&c.snapshot_coalesced),
    );
    render_camera_gauge(
        r,
        cams,
        "frigate_clip_snapshot_inflight",
        "Snapshot encodes in flight.",
        |c| load(&c.snapshot_inflight),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_snapshot_url_success_total",
        "Snapshots fetched from the camera URL.",
        |c| load(&c.snapshot_url_success),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_snapshot_url_fallback_total",
        "Snapshot URL failures that fell back to keyframe capture.",
        |c| load(&c.snapshot_url_fallback),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_snapshot_keyframe_success_total",
        "Snapshots captured from a keyframe.",
        |c| load(&c.snapshot_keyframe_success),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_snapshot_failures_total",
        "Snapshot failures.",
        |c| load(&c.snapshot_failures),
    );
    render_camera_counter(
        r,
        cams,
        "frigate_clip_snapshot_cancelled_total",
        "Snapshot requests cancelled.",
        |c| load(&c.snapshot_cancelled),
    );
    render_categorical(
        r,
        cams,
        "frigate_clip_ffmpeg_spawns_total",
        "ffmpeg processes spawned.",
        "kind",
        &SPAWN_KINDS,
        |c, i| load(&c.ffmpeg_spawns[i]),
    );
    render_categorical(
        r,
        cams,
        "frigate_clip_ffmpeg_spawn_errors_total",
        "ffmpeg spawn failures.",
        "kind",
        &SPAWN_KINDS,
        |c, i| load(&c.ffmpeg_spawn_errors[i]),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATE_FAMILIES: [&str; 8] = [
        "frigate_clip_ready",
        "frigate_clip_mqtt_connected",
        "frigate_clip_mqtt_events_dropped_total",
        "frigate_clip_events_filtered_total",
        "frigate_clip_events_malformed_total",
        "frigate_clip_camera_motion",
        "frigate_clip_camera_active_events",
        "frigate_clip_camera_ingest_connected",
    ];

    const EVENT_FAMILIES: [&str; 28] = [
        "frigate_clip_ingest_reconnects_total",
        "frigate_clip_ingest_info_fallbacks_total",
        "frigate_clip_recording_active",
        "frigate_clip_recording_started_total",
        "frigate_clip_recording_rejected_total",
        "frigate_clip_recording_finished_total",
        "frigate_clip_recording_plan_total",
        "frigate_clip_recording_video_lag_total",
        "frigate_clip_recording_lag_skipped_frames_total",
        "frigate_clip_recording_ffmpeg_early_exit_total",
        "frigate_clip_live_sessions",
        "frigate_clip_live_starts_total",
        "frigate_clip_live_video_lag_total",
        "frigate_clip_live_video_drops_total",
        "frigate_clip_live_ffmpeg_exit_total",
        "frigate_clip_live_audio_ffmpeg_exit_total",
        "frigate_clip_live_rtcp_timeout_total",
        "frigate_clip_snapshot_requests_total",
        "frigate_clip_snapshot_cache_hits_total",
        "frigate_clip_snapshot_coalesced_total",
        "frigate_clip_snapshot_inflight",
        "frigate_clip_snapshot_url_success_total",
        "frigate_clip_snapshot_url_fallback_total",
        "frigate_clip_snapshot_keyframe_success_total",
        "frigate_clip_snapshot_failures_total",
        "frigate_clip_snapshot_cancelled_total",
        "frigate_clip_ffmpeg_spawns_total",
        "frigate_clip_ffmpeg_spawn_errors_total",
    ];

    fn sample_lines(text: &str) -> Vec<&str> {
        text.lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect()
    }

    fn assert_has(text: &str, line: &str) {
        assert!(
            text.lines().any(|l| l == line),
            "missing `{line}` in:\n{text}"
        );
    }

    #[test]
    fn render_empty_has_all_help_and_type() {
        let metrics = Metrics::new();
        let empty = metrics.render();
        let with_status = metrics.render_with_status(&StatusView::default());
        for text in [&empty, &with_status] {
            for name in STATE_FAMILIES.iter().chain(EVENT_FAMILIES.iter()) {
                assert!(
                    text.lines()
                        .any(|l| l.starts_with(&format!("# HELP {name} "))),
                    "missing HELP {name} in:\n{text}"
                );
                assert!(
                    text.lines()
                        .any(|l| l.starts_with(&format!("# TYPE {name} "))),
                    "missing TYPE {name} in:\n{text}"
                );
            }
        }
        assert!(sample_lines(&empty).is_empty(), "{empty}");
    }

    #[test]
    fn render_escapes_camera_labels() {
        let metrics = Metrics::new();
        let weird = "weird\"name\\x\n";
        let cam = metrics.camera(weird);
        cam.snapshot_request();
        let text = metrics.render();
        assert_has(
            &text,
            r#"frigate_clip_snapshot_requests_total{camera="weird\"name\\x\n"} 1"#,
        );
        let status = StatusView {
            cameras: BTreeMap::from([(
                weird.to_string(),
                CameraStatusView {
                    motion: true,
                    active_events: 1,
                    ingest_connected: true,
                },
            )]),
            ..StatusView::default()
        };
        let with_status = metrics.render_with_status(&status);
        assert_has(
            &with_status,
            r#"frigate_clip_camera_motion{camera="weird\"name\\x\n"} 1"#,
        );
    }

    #[test]
    fn camera_registration_is_idempotent_and_bounded() {
        let metrics = Metrics::new();
        let first = metrics.camera("front");
        let second = metrics.camera("front");
        let third = metrics.camera("front");
        first.snapshot_request();
        second.snapshot_request();
        third.snapshot_request();
        let detached = CameraMetrics::detached();
        detached.snapshot_request();
        assert_eq!(detached.name(), "");
        assert_eq!(first.name(), "front");
        let text = metrics.render();
        assert_has(
            &text,
            r#"frigate_clip_snapshot_requests_total{camera="front"} 3"#,
        );
        assert_eq!(
            sample_lines(&text)
                .iter()
                .filter(|l| l.starts_with("frigate_clip_snapshot_requests_total{"))
                .count(),
            1
        );
        assert!(!text.contains("camera=\"\""), "{text}");
        for name in ["cam-a", "cam-b", "cam-c"] {
            metrics.camera(name);
        }
        let text = metrics.render();
        assert_eq!(
            sample_lines(&text)
                .iter()
                .filter(|l| l.starts_with("frigate_clip_snapshot_requests_total{"))
                .count(),
            4,
            "{text}"
        );
    }

    #[test]
    fn all_metric_methods_increment_and_render() {
        let metrics = Metrics::new();
        let cam = metrics.camera("front");
        cam.ingest_reconnect();
        cam.ingest_reconnect();
        cam.note_info_fallback();
        cam.recording_started();
        for reason in ["busy", "inactive", "no_motion", "retry"] {
            cam.recording_rejected(reason);
        }
        cam.recording_rejected("bogus");
        for reason in ["hub_closed", "cap", "ffmpeg_exit", "error"] {
            cam.recording_finished(reason);
        }
        cam.recording_finished("bogus");
        cam.recording_plan("copy", "transcode_aac");
        cam.recording_plan("copy", "transcode_aac");
        cam.recording_plan("transcode", "copy");
        cam.recording_plan("bogus", "copy");
        cam.recording_plan("copy", "bogus");
        cam.recording_video_lag(5);
        cam.recording_early_exit();
        cam.recording_active(true);
        let active = metrics.render();
        assert_has(
            &active,
            r#"frigate_clip_recording_active{camera="front"} 1"#,
        );
        cam.recording_active(false);
        let inactive = metrics.render();
        assert_has(
            &inactive,
            r#"frigate_clip_recording_active{camera="front"} 0"#,
        );
        cam.recording_active(true);
        cam.live_start("ok");
        cam.live_start("ok");
        cam.live_start("busy");
        cam.live_start("error");
        cam.live_start("bogus");
        cam.live_session_started();
        cam.live_session_started();
        cam.live_session_ended();
        let one_session = metrics.render();
        assert_has(
            &one_session,
            "frigate_clip_live_sessions{camera=\"front\"} 1",
        );
        for _ in 0..5 {
            cam.live_session_ended();
        }
        let no_session = metrics.render();
        assert_has(
            &no_session,
            "frigate_clip_live_sessions{camera=\"front\"} 0",
        );
        cam.live_session_started();
        cam.live_video_lag();
        cam.live_video_lag();
        cam.live_video_drop();
        cam.live_video_drop();
        cam.live_video_drop();
        cam.live_ffmpeg_exit();
        cam.live_audio_ffmpeg_exit();
        cam.live_rtcp_timeout();
        cam.snapshot_request();
        cam.snapshot_request();
        cam.snapshot_cache_hit();
        cam.snapshot_coalesced();
        cam.snapshot_inflight_inc();
        cam.snapshot_inflight_inc();
        cam.snapshot_inflight_dec();
        cam.snapshot_url_success();
        cam.snapshot_url_fallback();
        cam.snapshot_keyframe_success();
        cam.snapshot_failure();
        cam.snapshot_cancelled();
        cam.ffmpeg_spawn("recording");
        cam.ffmpeg_spawn("live_video");
        cam.ffmpeg_spawn("live_video");
        cam.ffmpeg_spawn("live_audio");
        cam.ffmpeg_spawn("bogus");
        for kind in ["recording", "live_video", "live_audio"] {
            cam.ffmpeg_spawn_error(kind);
        }
        cam.ffmpeg_spawn_error("bogus");

        let text = metrics.render();
        let front = r#"camera="front""#;
        for (name, value) in [
            ("frigate_clip_ingest_reconnects_total", 2),
            ("frigate_clip_ingest_info_fallbacks_total", 1),
            ("frigate_clip_recording_active", 1),
            ("frigate_clip_recording_started_total", 1),
            ("frigate_clip_recording_video_lag_total", 1),
            ("frigate_clip_recording_lag_skipped_frames_total", 5),
            ("frigate_clip_recording_ffmpeg_early_exit_total", 1),
            ("frigate_clip_live_sessions", 1),
            ("frigate_clip_live_video_lag_total", 2),
            ("frigate_clip_live_video_drops_total", 3),
            ("frigate_clip_live_ffmpeg_exit_total", 1),
            ("frigate_clip_live_audio_ffmpeg_exit_total", 1),
            ("frigate_clip_live_rtcp_timeout_total", 1),
            ("frigate_clip_snapshot_requests_total", 2),
            ("frigate_clip_snapshot_cache_hits_total", 1),
            ("frigate_clip_snapshot_coalesced_total", 1),
            ("frigate_clip_snapshot_inflight", 1),
            ("frigate_clip_snapshot_url_success_total", 1),
            ("frigate_clip_snapshot_url_fallback_total", 1),
            ("frigate_clip_snapshot_keyframe_success_total", 1),
            ("frigate_clip_snapshot_failures_total", 1),
            ("frigate_clip_snapshot_cancelled_total", 1),
        ] {
            assert_has(&text, &format!("{name}{{{front}}} {value}"));
        }
        for reason in ["busy", "inactive", "no_motion", "retry"] {
            assert_has(
                &text,
                &format!("frigate_clip_recording_rejected_total{{{front},reason=\"{reason}\"}} 1"),
            );
        }
        for reason in ["hub_closed", "cap", "ffmpeg_exit", "error"] {
            assert_has(
                &text,
                &format!("frigate_clip_recording_finished_total{{{front},reason=\"{reason}\"}} 1"),
            );
        }
        for (video, audio, value) in [
            ("copy", "copy", 0),
            ("copy", "transcode_aac", 2),
            ("transcode", "copy", 1),
            ("transcode", "transcode_aac", 0),
        ] {
            assert_has(
                &text,
                &format!(
                    "frigate_clip_recording_plan_total{{{front},video=\"{video}\",audio=\"{audio}\"}} {value}"
                ),
            );
        }
        for (result, value) in [("ok", 2), ("busy", 1), ("error", 1)] {
            assert_has(
                &text,
                &format!("frigate_clip_live_starts_total{{{front},result=\"{result}\"}} {value}"),
            );
        }
        for (kind, value) in [("recording", 1), ("live_video", 2), ("live_audio", 1)] {
            assert_has(
                &text,
                &format!("frigate_clip_ffmpeg_spawns_total{{{front},kind=\"{kind}\"}} {value}"),
            );
        }
        for kind in ["recording", "live_video", "live_audio"] {
            assert_has(
                &text,
                &format!("frigate_clip_ffmpeg_spawn_errors_total{{{front},kind=\"{kind}\"}} 1"),
            );
        }
    }

    #[test]
    fn render_is_deterministic() {
        let build = |order: [&str; 2]| {
            let metrics = Metrics::new();
            for name in order {
                let cam = metrics.camera(name);
                cam.snapshot_request();
                cam.recording_rejected("busy");
                cam.recording_plan("copy", "copy");
            }
            metrics
        };
        let a = build(["front", "garden"]);
        let b = build(["garden", "front"]);
        assert_eq!(a.render(), b.render());
        assert_eq!(a.render(), a.render());
        let status = StatusView {
            ready: true,
            cameras: BTreeMap::from([
                (
                    "garden".to_string(),
                    CameraStatusView {
                        motion: true,
                        active_events: 2,
                        ingest_connected: true,
                    },
                ),
                (
                    "front".to_string(),
                    CameraStatusView {
                        motion: false,
                        active_events: 0,
                        ingest_connected: false,
                    },
                ),
            ]),
            ..StatusView::default()
        };
        assert_eq!(a.render_with_status(&status), b.render_with_status(&status));
        assert_eq!(a.render_with_status(&status), a.render_with_status(&status));
    }

    #[test]
    fn render_with_status_emits_state_families_once() {
        let metrics = Metrics::new();
        metrics.camera("front").recording_started();
        metrics.camera("garden");
        let status = StatusView {
            ready: true,
            mqtt_connected: false,
            mqtt_events_dropped: 7,
            events_filtered: 8,
            events_malformed: 9,
            cameras: BTreeMap::from([
                (
                    "front".to_string(),
                    CameraStatusView {
                        motion: true,
                        active_events: 2,
                        ingest_connected: true,
                    },
                ),
                (
                    "garden".to_string(),
                    CameraStatusView {
                        motion: false,
                        active_events: 0,
                        ingest_connected: false,
                    },
                ),
            ]),
        };
        let text = metrics.render_with_status(&status);
        for line in [
            "frigate_clip_ready 1",
            "frigate_clip_mqtt_connected 0",
            "frigate_clip_mqtt_events_dropped_total 7",
            "frigate_clip_events_filtered_total 8",
            "frigate_clip_events_malformed_total 9",
            r#"frigate_clip_camera_motion{camera="front"} 1"#,
            r#"frigate_clip_camera_motion{camera="garden"} 0"#,
            r#"frigate_clip_camera_active_events{camera="front"} 2"#,
            r#"frigate_clip_camera_active_events{camera="garden"} 0"#,
            r#"frigate_clip_camera_ingest_connected{camera="front"} 1"#,
            r#"frigate_clip_camera_ingest_connected{camera="garden"} 0"#,
            r#"frigate_clip_recording_started_total{camera="front"} 1"#,
            r#"frigate_clip_recording_started_total{camera="garden"} 0"#,
        ] {
            assert_has(&text, line);
        }
        let mut seen = std::collections::BTreeSet::new();
        for line in sample_lines(&text) {
            let (series, _) = line.rsplit_once(' ').unwrap();
            assert!(seen.insert(series.to_string()), "duplicate series {series}");
        }
        for name in STATE_FAMILIES.iter().chain(EVENT_FAMILIES.iter()) {
            let help = text
                .lines()
                .filter(|l| l.starts_with(&format!("# HELP {name} ")))
                .count();
            let kind = text
                .lines()
                .filter(|l| l.starts_with(&format!("# TYPE {name} ")))
                .count();
            assert_eq!(help, 1, "{name}");
            assert_eq!(kind, 1, "{name}");
            if name.ends_with("_total") {
                assert!(
                    text.contains(&format!("# TYPE {name} counter")),
                    "{name} must be counter"
                );
            } else {
                assert!(
                    text.contains(&format!("# TYPE {name} gauge")),
                    "{name} must be gauge"
                );
            }
        }
        assert!(!text.contains("frigate_clip_ingest_connected"), "{text}");
    }
}
