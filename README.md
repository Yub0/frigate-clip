# FrigateClip

**HomeKit Secure Video bridge for Frigate.**

**HomeKit and HomeKit Secure Video companion for Frigate NVR: exposes Frigate cameras to Apple Home with live view, snapshots, motion sensor, and iCloud+ HKSV recordings.**

[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)

## Overview

FrigateClip (`frigate-clip`) is a single Rust binary that sits beside Frigate and makes Frigate cameras appear in
the Apple Home app as native HomeKit cameras. It discovers cameras from Frigate's HTTP API
(`GET /api/config`), pulls their main and sub streams from go2rtc through configurable RTSP URL
templates, serves snapshots from Frigate `/api/<camera>/latest.jpg` with an RTSP keyframe fallback,
and turns filtered Frigate MQTT events into HomeKit motion notifications and HomeKit Secure Video
clips stored end-to-end encrypted in iCloud+ through a HomePod or Apple TV home hub.

It is a fork of [`Im-Fran/hksv-rtsp-bridge`](https://github.com/Im-Fran/hksv-rtsp-bridge) v0.1.2
(GPL-3.0-only). The HomeKit core (HAP pairing, HDS, SRTP, HKSV legacy recording, mDNS) is inherited
from upstream; the Frigate adapter, health endpoints, and operations tooling are added here. See
[NOTICE](NOTICE) for attribution.

> [!WARNING]
> **AI-generated project — written in AI mode.** This codebase was produced largely by AI coding
> agents, with human review and tests. It is hobby-grade software, it has not been security audited,
> and may contain defects. Use it at your own risk.

## Features

- **Frigate camera discovery** — cameras from Frigate `GET /api/config`, sorted deterministically by
  Frigate camera key, with an allowlist and per-camera overrides.
- **HomeKit live view** — H.264 over the classic HomeKit camera service with SRTP, audio, and a GOP
  prebuffer so streams open quickly on Wi-Fi and over cellular through the home hub. Sessions start
  at the live edge (recent IDR warm-up or wait for the next IDR) with a 1 s outgoing GOP, gated audio,
  and an immediate SRTCP sender report.
- **Snapshots** — Frigate `latest.jpg` API snapshot with auth injection, coalescing, and an RTSP
  keyframe fallback when the API is unreachable.
- **MQTT motion sensor** — one shared MQTT connection to `<prefix>/events` with camera, label, zone,
  and minimum score filters; `new`/`update` raise motion, `end` or hold expiry clears it.
- **HomeKit Secure Video** — legacy H.264/AAC fMP4 clips triggered by HomeKit motion, recorded
  from the main stream with minimal transcoding, tuned for 2 CPUs alongside live view.
- **Health endpoints and metrics** — `/healthz`, `/readyz`, `/statusz`, and Prometheus `/metrics` on
  `health_port` for Kubernetes probes, motion visibility, and observability.
- **Manual cameras stay supported** — omit `[frigate]` and use `[[camera]]` entries as in v0.1.2.
- **Log redaction** — camera, MQTT, and Frigate URLs and credentials are masked in logs.

## Architecture summary

```
config.toml + env/secret files
        |
        v
  config.rs (parse + validate)
        |
        +--> Frigate HTTP API  GET /api/config
        |         -> resolved cameras: name, state key, main/sub RTSP, snapshot auth
        |
        +--> go2rtc RTSP  (main + sub streams, per camera)
        |
        +--> Frigate MQTT  <prefix>/events -> filter -> state machine -> motion watch channel
        |                                                        |
        |                                    motion::hook + HKSV Recorder
        |
        +--> HAP / HDS / SRTP / mDNS  (HomeKit core, unchanged upstream)
        |
        +--> axum health server  /healthz  /readyz  /statusz  /metrics
```

- **Discovery** runs at startup only (bounded retries, fail-fast): Frigate `/api/config` lists camera
  keys; allowlist and overrides are merged; a new Frigate camera requires a restart.
- **State** (HAP identity keys and pairings) lives in `state_dir`, one `<state_key>.json` per camera
  where the state key is the Frigate camera key for Frigate-managed cameras and the slug of the
  manual camera name otherwise. Losing `state_dir` means re-pairing every camera.
- **No config hot reload** — configuration changes apply only on process or pod restart.

## Requirements

- **Home hub** — HomePod or Apple TV on the same LAN, with an iCloud+ plan for HKSV recordings.
- **Network** — the host/container/node running `frigate-clip` must be on the **same layer-2 network
  (VLAN)** as the home hub. HomeKit discovery uses mDNS/Bonjour (`_hap._tcp`, UDP 5353 multicast),
  which does not cross VLANs or guest Wi-Fi.
- **Frigate** — reachable HTTP API (default `http://frigate.frigate.svc:5000` in Kubernetes), go2rtc
  restreams (default templates use `<frigate-host>:8554/<camera>_main` and `_sub`), and an MQTT broker
  with Frigate events published on `<prefix>/events` (prefix default `frigate`).
- **ffmpeg** at runtime with `libx264`, `libopus`, and `aac` (included in the container image).
- **To build** — Rust 1.85 or newer (edition 2024). Building and unit tests run on macOS too.

## Quick start

### 1. Configure

Default config path: `/etc/frigate-clip/config.toml`. Default state directory:
`/var/lib/frigate-clip`. For Compose or local runs, copy the example and edit:

```bash
cp config.example.toml config.toml   # git-ignored; never commit real credentials
```

Minimal `[frigate]` configuration:

```toml
[server]
setup_code = "031-45-154"
state_dir = "/var/lib/frigate-clip"
health_port = 8080

[frigate]
url = "http://frigate.example.lan:5000"
mqtt_url = "mqtt://mqtt.example.lan:1883"
labels = ["person"]
```

### 2. Deploy on Kubernetes (recommended beside Frigate)

Kustomize base and `frigate` overlay live in `deploy/k8s/`; the operator runbook is
[`deploy/k8s/overlays/frigate/NOTES.md`](deploy/k8s/overlays/frigate/NOTES.md). It covers node
pinning on the LAN node, Secret creation, pairing, firewall ports, state backup, the restart-only
config policy, and the opt-in VAAPI `/dev/dri` patch. Short version:

```bash
kubectl create namespace frigate   # if it does not exist yet (overlay never creates it)
# edit deploy/k8s/overlays/frigate/kustomization.yaml (node pin, image) and patch-config.yaml
# create Secret frigate-clip-secrets first as described in NOTES.md step 3
kubectl apply -k deploy/k8s/overlays/frigate
kubectl logs -n frigate -l app.kubernetes.io/name=frigate-clip -f
```

The pod runs as non-root (UID/GID 10001) with a read-only root filesystem, `hostNetwork: true`,
`dnsPolicy: ClusterFirstWithHostNet`, one replica with `Recreate`, a 1Gi `ReadWriteOnce` PVC
`frigate-clip-state` at `/var/lib/frigate-clip`, ConfigMap `frigate-clip-config` mounted read-only at
`/etc/frigate-clip/config.toml`, and Secret `frigate-clip-secrets` injected only as optional
`secretKeyRef` environment variables. `kubectl apply -k` never renders or touches the Secret
(`base/secret.example.yaml` is a documentation template only; create the Secret manually before apply).

### 3. Or run with Docker Compose

```bash
mkdir -m 700 state
sudo chown 10001:10001 state
docker compose up -d --build
docker compose logs -f frigate-clip
```

`compose.yaml` uses service/image `frigate-clip`, `network_mode: host` (required for mDNS), mounts
`./config.toml` read-only at `/etc/frigate-clip/config.toml` and `./state` at
`/var/lib/frigate-clip`. The image runs as non-root UID/GID 10001 (same as the Kubernetes pod), so
`./state` must be owned by `10001:10001` and `config.toml` readable by UID 10001 (a default 0644
copy works). The `/dev/dri` device block is only for `hwaccel = "vaapi"`; remove it when
using `hwaccel = "none"` or on arm64 (VAAPI drivers are amd64-only). If VAAPI cannot open
`/dev/dri`, add the host `render` GID via `group_add` (see `compose.yaml`) or override `user: "0:0"`.
Docker Desktop on macOS runs containers in a VM, so `network_mode: host` does not expose the
container on the LAN; run the native binary instead.

### 4. Or build and run natively / with systemd

```bash
cargo build --release --locked
# config.example.toml sets state_dir = "/var/lib/frigate-clip"; it must exist and be writable (0700)
sudo install -d -m 700 -o "$(id -un)" -g "$(id -gn)" /var/lib/frigate-clip
RUST_LOG=info ./target/release/frigate-clip --config config.toml
```

The default `--config` path is `/etc/frigate-clip/config.toml`. The systemd unit is
[`deploy/frigate-clip.service`](deploy/frigate-clip.service):

```bash
sudo install -m 0755 target/release/frigate-clip /usr/local/bin/frigate-clip
sudo useradd --system --no-create-home --shell /usr/sbin/nologin frigate-clip
sudo install -d -m 0750 -o root -g frigate-clip /etc/frigate-clip
sudo install -m 0640 -o root -g frigate-clip config.toml /etc/frigate-clip/config.toml
sudo install -m 0644 deploy/frigate-clip.service /etc/systemd/system/frigate-clip.service
sudo systemctl daemon-reload
sudo systemctl enable --now frigate-clip
```

`StateDirectory=frigate-clip` creates `/var/lib/frigate-clip` with mode 0700, owned by
`frigate-clip:frigate-clip`. Running the binary outside systemd does not create it: create
`/var/lib/frigate-clip` first (`sudo install -d -m 700 -o frigate-clip -g frigate-clip
/var/lib/frigate-clip`) or set `state_dir` to an existing writable path. With `hwaccel = "vaapi"`,
uncomment `SupplementaryGroups=render video` in the unit (or add the user to those groups) only when
those groups exist on the host.

## Configuration reference

Copy [`config.example.toml`](config.example.toml) for the full commented schema. At least one
`[[camera]]` entry or a `[frigate]` section is required; both can be combined (names must not collide
after slugging). Unknown keys are rejected.

### `[server]`

| Key | Default | Notes |
| --- | --- | --- |
| `setup_code` | required | HomeKit pairing code `DDD-DD-DDD`. Invalid HAP codes are rejected. |
| `state_dir` | required | HAP keys and pairings. Must exist and be writable (0700); state files 0600. Created by systemd (`StateDirectory`) and the container image; create manually for other runs. Mount this on persistent storage. |
| `bind` | `"::"` | Listen address for HAP listeners; `"0.0.0.0"` for IPv4 only. |
| `base_port` | `51830` | Camera `i` listens on `base_port + i`. Port overflow is a validation error. |
| `health_port` | disabled | Optional TCP port for `/healthz`, `/readyz`, `/statusz`, `/metrics` (Kubernetes example uses `8080`). Binds on `bind`; with `hostNetwork: true` and `bind = "::"` it is reachable on the node LAN. Must not collide with the HAP range. |
| `hwaccel` | `"none"` | `"vaapi"` uses `/dev/dri/renderD128` (`h264_vaapi`), amd64 images include drivers. |
| `prebuffer_secs` | `8` | GOP ring buffer kept before an event. |
| `motion_hold_secs` | `10` | How long `MotionDetected` stays true after the last matching event or alarm. Also used for Frigate motion. |
| `max_resolution` | `"720p"` | `"360p"` or `"720p"` classic service cap. |
| `max_live_sessions` | `2` | Concurrent HomeKit live view sessions per camera; extras get a busy status. |
| `info_wait_secs` | `15` | Max wait for RTSP stream info at startup. |
| `hsv3` | `false` | Upstream HSV3/H.265 experiment. **Keep `false` with `[frigate]`**: frigate-clip v1 targets the classic H.264/AAC HKSV legacy path. |
| `legacy` | `"same"` | Only meaningful with `hsv3 = true`; v1 requires the legacy H.264 service. |

### `[frigate]`

| Key | Default | Notes |
| --- | --- | --- |
| `url` | required | Frigate base URL, `http://` or `https://`. Snapshots use `<url>/api/<camera>/latest.jpg`; `{host}` in stream templates is this URL's host. |
| `mqtt_url` | required | MQTT broker URL, `mqtt://` or `mqtts://`. |
| `mqtt_prefix` | `"frigate"` | Subscribes to `<mqtt_prefix>/events`. |
| `cameras` | `[]` (all) | Allowlist of Frigate camera keys. Entries missing from Frigate are startup errors. |
| `labels` | `[]` (any) | Allowed Frigate labels for motion. |
| `zones` | `[]` (any) | Matches `current_zones ∪ entered_zones`. |
| `min_score` | `0.0` | `0.0..=1.0`; events below are ignored. |
| `stream_main_template` | `rtsp://{host}:8554/{camera}_main` | Must contain `{camera}`; only `{host}` and `{camera}` placeholders are valid. |
| `stream_sub_template` | `rtsp://{host}:8554/{camera}_sub` | Same template rules. |
| `max_clip_secs` | `60` | `5..=180`; HKSV clip stops and restarts while motion continues. |
| `overrides` | `{}` | Per-camera overrides keyed by Frigate camera key (see below). |

Per-camera override `[frigate.overrides.<key>]`: `name` (HomeKit display name; empty is invalid),
`main`, `sub`, `snapshot` (explicit URLs), `enabled` (default `true`; `false` hides the camera),
`recording` (default `true`; `false` disables HKSV recording), `labels`, `zones`, `min_score` (per-camera
motion filters that replace the global values).

### Secrets and environment variables

Applies to `api_token`, `api_username`, `api_password`, `mqtt_username`, `mqtt_password`:

1. Explicit `<key>_file` path (readable at startup, trimmed, empty is an error)
2. Environment variable `FRIGATE_API_TOKEN`, `FRIGATE_API_USERNAME`, `FRIGATE_API_PASSWORD`,
   `FRIGATE_MQTT_USERNAME`, `FRIGATE_MQTT_PASSWORD`
3. Inline `<key>` in the TOML file

Setting an inline key together with a `*_file` or the environment variable for the same secret is a
validation error. Resolved empty values are errors. Values are never logged; logs mask credentials
in URLs. In Kubernetes inject the environment variables from Secret `frigate-clip-secrets` via
`secretKeyRef`; never put credentials in the ConfigMap or committed files.

### Manual `[[camera]]` entries

Manual camera entries remain supported, with or without `[frigate]`: `name` (required, unique),
`main` and `sub` RTSP URLs (required), optional `motion = "dvrip://U:P@host:34567"` for DVRIP alarm
sensors, and optional `snapshot` URL. A Frigate-managed camera ignores a manual `motion` URL. When
`[frigate]` is absent, behaviour matches upstream v0.1.2.

Scan logs mask `user:pass@` and `user=`/`password=` in camera URLs; still review logs before sharing.

## Pairing

1. Start `frigate-clip`. Each resolved camera advertises an `_hap._tcp` accessory on
   `base_port + i`; Frigate cameras are ordered by camera key, then manual cameras in file order.
2. In the Home app tap **Add Accessory** and enter `setup_code`. Repeat once per camera: each camera
   is a separate accessory.
3. Configure live view and HKSV recording per camera in the Home app.
4. Pairings persist in `state_dir` (`<state_key>.json`) across restarts. To re-pair a camera, stop the
   service, delete its state file, restart, and remove the old accessory from the Home app.

On Kubernetes see `deploy/k8s/overlays/frigate/NOTES.md` for pairing and node/L2 requirements; on
Docker keep `network_mode: host` on the same L2 as the hub.

## HKSV event flow

1. Frigate publishes an event on `<mqtt_prefix>/events` (`new`, `update`, `end`).
2. The shared dispatcher parses the minimal payload (cap 256 KiB; malformed and oversized payloads
   are dropped and counted), checks the camera is enabled, then applies `labels`, `zones` and
   `min_score` (global or per-camera override).
3. A matching `new`/`update` sets the camera's motion state to true and refreshes the hold deadline to
   now + `server.motion_hold_secs`. `MotionDetected` is raised once (idempotent on repeats).
4. A matching `end` removes the event and keeps motion true until at least the hold expires; unknown
   or duplicate `end` events never raise motion. When the hold expires with no active event, motion
   clears.
5. The home hub watches the camera's motion sensor and, when motion is active, starts an HKSV
   recording session; `frigate-clip` serves a compliant fMP4 stream from the main stream and ends the
   session at `max_clip_secs` (restarting while motion continues).
6. On MQTT disconnect, active events are cleared, motion is released after the hold, and the client
   reconnects with bounded exponential backoff (1 s up to 30 s), resubscribing on reconnect.

## HomeKit live view behavior

- **Start at the live edge.** When the Home app opens a stream, a recent IDR (age ≤ 250 ms) is used as
  a catch-up warm-up: those frames are written to ffmpeg immediately, outside the pacing schedule,
  then the live pacer is reset so the first live frame is due on arrival with no permanent offset.
  Without a recent IDR, the session waits for the next IDR; it never replays a full GOP in real time
  and never starts on an orphan P-frame.
- **1 s outgoing GOP.** The keyframe interval is computed from the real source fps:
  `gop = round(clamp(fps, 1, 60))` frames (invalid/non-positive fps falls back to 25). The pacing
  frame interval is `1 / clamp(fps, 1, 60)`, so sources above 60 fps are paced at 60 fps (about
  16.7 ms per frame) and keyframes stay about 1 s apart regardless of the negotiated 25/30 fps.
  SPS/PPS are repeated on every keyframe because HAP RTP carries no SDP.
- **Live encode.** On CPU, live video uses `libx264 -preset ultrafast -tune zerolatency
  -threads:v 1`, no B-frames/lookahead/scenecut, `repeat-headers=1`, and 640x360 from the sub stream
  (1280x720 is upscaled from the sub stream unless `hwaccel = "vaapi"`).
- **Audio and lip-sync.** Audio starts with the first video IDR; the A-law audio ffmpeg runs as a
  separate process and A-law silence is inserted when audio lags (bounded to 8000 bytes). Audio RTP
  is held until the first video RTP packet is sent, and sender reports provide A/V alignment.
- **SRTCP and pacing.** The RTP muxer SSRC is bounded to `1..=i32::MAX` and matches the SSRC
  advertised in Setup Endpoints; no `out of range` muxer error. An SRTCP sender report is sent
  immediately after the first RTP packet, then every 1 s (never re-armed by later packets). Frames
  are paced on a bounded queue and the relay is bounded, so a slow receiver drops until the next IDR
  instead of replaying stale frames. Sessions end after 30 s without receiver RTCP.

## HKSV recording behavior and CPU tuning

- **Legacy format constraints.** Recordings are emitted as H.264 video at **1080p or lower** with
  **AAC or Opus** audio. Compliant sources are remuxed without re-encoding; only non-compliant
  resolution or codecs are transcoded (ffmpeg child process). `hsv3` / iOS 27 H.265 services stay off
  in v1. Do not set `hsv3 = true` with `[frigate]`. Recordings require an iCloud+ plan and a home hub;
  clips can take a few minutes to appear in the Home app.
- **GOP and fragment contract.** Recording keeps the hub-negotiated 4 s GOP (`iframe_ms = 4000`,
  `-force_key_frames expr:gte(t,n_forced*4)`), adds `-forced-idr 1`, and keeps `-r 30` (the 30 fps
  HKSV contract). Fragments stay 4 s; the prebuffer stays 8 s (`PREBUFFER_MS = 8000`).
- **Transcode settings.** Transcoding uses `libx264 -preset superfast -tune zerolatency -threads:v 1
  -bf 0` with explicit x264 params
  `scenecut=0:rc-lookahead=0:sync-lookahead=0:bframes=0:ref=1:subme=1:me=dia:trellis=0:weightp=0:8x8dct=0:mbtree=0`,
  and a 512 KiB video probe (`-probesize 524288 -analyzeduration 0`). The 30 fps output and 4 s
  forced-keyframe GOP above are kept; there is no hardware requirement.
- **Backlog and live pacing.** The prebuffer backlog and live frames share one leaky-bucket
  scheduler (2 s burst, 2.0x drain) until live catches up: the 8 s prebuffer drains in about 6 s,
  maximum live delay is about 3 s at the start of the drain and decreases, and the finish path
  bounds its drain so a closing hub cannot truncate the clip.
- **2 CPU budget.** The target is one Frigate main stream 2304x1296 H.264 -> 1080p@30 recording
  transcode concurrent with a 720p `ultrafast` live transcode staying at or above 1.0x realtime on
  2 CPUs (raise the example pod limits to 2 CPU / 1Gi, `hwaccel = "none"`). Keep `-threads:v 1`
  for live; see [`docs/release.md`](docs/release.md) for the benchmark procedure and measured
  result.

## Health endpoints and Prometheus metrics

When `server.health_port` is set (for example `8080` in the Kubernetes base manifests):

- `GET /healthz` — `200 ok` while the process is alive (liveness).
- `GET /readyz` — `200` only after startup finished, Frigate discovery succeeded, and MQTT `ConnAck`
  was received; `503` otherwise, including while MQTT is disconnected after startup (readiness).
- `GET /statusz` — JSON `{ ready, mqtt_connected, mqtt_last_error_kind, cameras: [{ key, motion,
  active_events, ingest_connected }], ... }`, with no URLs or credentials.
- `GET /metrics` — Prometheus text format (`text/plain; version=0.0.4`) with the `frigate_clip_`
  prefix. It exposes state gauges and counters from `/statusz` (`ready`, `mqtt_*`, `events_*`,
  `camera_motion`, `camera_active_events`, `camera_ingest_connected`) plus per-camera event counters
  and gauges for ingest (`ingest_reconnects_total`, `ingest_info_fallbacks_total`), live sessions
  (`live_sessions`, `live_starts_total`, `live_video_lag_total`, `live_video_drops_total`,
  `live_ffmpeg_exit_total`, `live_audio_ffmpeg_exit_total`, `live_rtcp_timeout_total`), recordings
  (`recording_active`, `recording_started_total`, `recording_rejected_total`,
  `recording_finished_total`, `recording_plan_total`, `recording_video_lag_total`,
  `recording_lag_skipped_frames_total`, `recording_ffmpeg_early_exit_total`), snapshots
  (`snapshot_requests_total`, `snapshot_cache_hits_total`, `snapshot_coalesced_total`,
  `snapshot_inflight`, `snapshot_url_success_total`, `snapshot_url_fallback_total`,
  `snapshot_keyframe_success_total`, `snapshot_failures_total`, `snapshot_cancelled_total`), and
  ffmpeg spawns (`ffmpeg_spawns_total`, `ffmpeg_spawn_errors_total`).
- **Bounded labels, no secrets.** Labels are limited to `camera` (the resolved camera state key)
  and fixed enums: `reason` in `busy|inactive|no_motion|retry` or
  `hub_closed|cap|ffmpeg_exit|error`, `result` in `ok|busy|error`, `video` in `copy|transcode`,
  `audio` in `copy|transcode_aac`, and `kind` in `recording|live_video|live_audio`. The endpoint
  never emits URLs, credentials, tokens, or payloads.
- **Exposure.** The health server binds on `server.bind` (`"::"` by default, dual-stack). With
  Kubernetes `hostNetwork: true` this exposes `/healthz`, `/readyz`, `/statusz`, and `/metrics` on
  node port `health_port` (for example `8080`); with Docker `network_mode: host` they are
  exposed on the host as well. Restrict the port to the monitoring network with host firewall rules
  or `bind` if LAN exposure is not wanted. Example Prometheus scrape:

```yaml
scrape_configs:
  - job_name: frigate-clip
    static_configs:
      - targets: ["<node-lan-ip>:8080"]
    metrics_path: /metrics
```

Only the `frigate_clip_*` metric families are exported; the same `health_port` also serves the
health/readiness/status endpoints used by the Kubernetes probes.

## Troubleshooting

**Camera does not show up in Home, or stays on "Searching".**
- The host and home hub must share the same L2 network; with Docker check `network_mode: host`.
- Allow UDP 5353 (multicast) and TCP `base_port`..`base_port + N - 1` (plus legacy ports and 8080
  health if used) in the host firewall.
- Check startup logs for Frigate discovery errors (redacted URL + HTTP status); the pod is not ready
  until discovery and MQTT connect succeed.
- An unpaired accessory advertises `sf=1` in mDNS; if it stays unpaired, check `state_dir` ownership
  (0700) and that the PVC is writable by UID 10001.

**Frigate camera is missing.**
- Confirm the key is not excluded by `cameras` or an override with `enabled = false`; unknown
  allowlist/override keys fail startup and list discovered keys. New Frigate cameras need a restart.

**Live view stutters or will not start.**
- Check `stream_sub_template` reaches go2rtc: `ffprobe -rtsp_transport tcp "<sub url>"`.
- Try `max_resolution = "360p"` to avoid upscaling; with `hwaccel = "vaapi"` 720p comes from main.

**Motion notifications never fire.**
- Verify Frigate publishes events on `<mqtt_prefix>/events`; check `mqtt_url`, prefix, and broker
  credentials. Use `/statusz` to inspect `mqtt_connected` and per-camera `motion`.
- Check filters: unknown camera, non-matching label/zone, or `score < min_score` are ignored.

**Snapshots fail.**
- Verify Frigate API auth (`api_token` or `api_username`/`api_password`, or the `FRIGATE_*` env names)
  and that `/api/<camera>/latest.jpg` works; when the API is down, snapshots fall back to an RTSP
  keyframe from the sub stream.

**VAAPI does not work.**
- Confirm `/dev/dri/renderD128` exists on the host and inside the container (Kubernetes needs the
  opt-in `/dev/dri` patch in `NOTES.md`). Check `vainfo` in the container; fall back to
  `hwaccel = "none"`.

**"ffmpeg: not found" or missing encoders.**
- Outside the container install ffmpeg with `libx264`, `libopus`, and `aac`; verify with
  `ffmpeg -encoders | grep -E "libx264|libopus|aac"`.

**Config change has no effect.**
- v1 has no hot reload. Edit the ConfigMap or config file, then restart the pod/process.

## Testing and acceptance

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --release
cargo test --locked --test e2e_binary
bash scripts/adapter-boundary.sh
bash scripts/coverage-gate.sh
kubectl kustomize deploy/k8s/overlays/frigate >/dev/null
```

CI runs formatting, clippy, unit tests, the binary e2e test against mock Frigate HTTP and an embedded
MQTT broker, the coverage gate, kustomize manifest validation, a release build, and Docker builds.
Real-ffmpeg `#[ignore]` tests and the 2 CPU benchmark are release prerequisites; see
[`docs/release.md`](docs/release.md).

Apple Home behavior cannot be verified in CI. Real-device pairing, live view, snapshots, motion
notifications, HKSV clips and restart/outage behavior must be checked manually with your own hub
and cameras before relying on a release.

Coverage: critical files are gated at 100% and the workspace at 97.5% lines by
`scripts/coverage-gate.sh`.

## Upstream attribution and license

FrigateClip is a fork of [`Im-Fran/hksv-rtsp-bridge`](https://github.com/Im-Fran/hksv-rtsp-bridge)
v0.1.2, licensed under GPL-3.0-only. Upstream copyright and license terms are preserved in
[LICENSE](LICENSE) and [NOTICE](NOTICE). The container image ships both files under
`/usr/share/doc/frigate-clip/`.

Licensed under the GNU General Public License v3.0 only (GPL-3.0-only) — see [LICENSE](LICENSE).
