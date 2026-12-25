# FrigateClip

**HomeKit Secure Video bridge for Frigate.**

FrigateClip connects Frigate NVR cameras to Apple Home. It provides live view, snapshots, motion
notifications, and HomeKit Secure Video clips.

[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)

> [!WARNING]
> **AI-generated project — written in AI mode.** This codebase was produced largely by AI coding
> agents, with human review and tests. It is hobby-grade software, it has not been security audited,
> and may contain defects. Use it at your own risk.

## Features

- **Camera discovery** — Frigate cameras come from `GET /api/config`, with an allowlist and
  per-camera overrides. A new Frigate camera needs a restart.
- **HomeKit live view** — H.264 over SRTP with audio and a GOP prebuffer. Streams start at the live
  edge and open quickly on Wi-Fi and cellular.
- **Snapshots** — Frigate `latest.jpg` with auth injection, request coalescing, and an RTSP keyframe
  fallback when the API is unreachable.
- **MQTT motion sensor** — One MQTT connection. Filter events by camera, label, zone, and score.
- **HomeKit Secure Video** — H.264/AAC fMP4 clips triggered by HomeKit motion. Tuned for 2 CPUs with
  live view.
- **Health endpoints** — `/healthz`, `/readyz`, `/statusz`, and Prometheus `/metrics`.
- **Manual cameras** — Omit `[frigate]` and use `[[camera]]` entries as in upstream v0.1.2.
- **Log redaction** — Camera, MQTT, and Frigate URLs and credentials are masked in logs.

## Requirements

- **Home hub** — A HomePod or Apple TV on the same LAN. HKSV recordings need an iCloud+ plan.
- **Network** — The host must share a layer-2 network (VLAN) with the home hub. HomeKit discovery
  uses mDNS (`_hap._tcp`, UDP 5353 multicast) and does not cross VLANs or guest Wi-Fi.
- **Frigate** — Reachable HTTP API, go2rtc restreams, and an MQTT broker with Frigate events.
- **ffmpeg** — With `libx264`, `libopus`, and `aac`. The container image includes it.
- **Build** — Rust 1.85 or newer (edition 2024).

## Quick start

### 1. Configure

The default config path is `/etc/frigate-clip/config.toml`. The default state directory is
`/var/lib/frigate-clip`. Copy the example for Compose or local runs:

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

### 2. Deploy with Helm

The Helm chart in [`charts/frigate-clip`](charts/frigate-clip) is the only Kubernetes deployment
path. The runbook in [`docs/kubernetes.md`](docs/kubernetes.md) covers node pinning, Secret
creation, pairing, firewall ports, state backup, VAAPI, and migration.

Create the namespace and optional Secret from a gitignored env file with the five credential keys
(`FRIGATE_API_TOKEN`, `FRIGATE_API_USERNAME`, `FRIGATE_API_PASSWORD`, `FRIGATE_MQTT_USERNAME`,
`FRIGATE_MQTT_PASSWORD`):

```bash
kubectl create namespace frigate
kubectl create secret generic frigate-clip-secrets -n frigate \
  --from-env-file=secret.env \
  --dry-run=client -o yaml | kubectl apply -f -
```

Create a local `values.yaml` to pin the LAN node with `nodeSelector` and set `config.frigate` and
`config.server.setupCode`. The published OCI chart is available after release tags:

```bash
helm install frigate-clip oci://ghcr.io/yub0/charts/frigate-clip \
  --version 0.1.0 -n frigate -f values.yaml
# Or from a local checkout:
helm install frigate-clip ./charts/frigate-clip -n frigate -f values.yaml
```

Upgrade, roll back, and uninstall. The state PVC `frigate-clip-state` is retained on uninstall by
default:

```bash
helm upgrade --install frigate-clip oci://ghcr.io/yub0/charts/frigate-clip \
  --version 0.1.0 -n frigate -f values.yaml
helm history frigate-clip -n frigate
helm rollback frigate-clip <revision> -n frigate
helm uninstall frigate-clip -n frigate
```

The pod runs as non-root (UID/GID 10001), with a read-only root filesystem and `hostNetwork: true`.
It uses one replica with `Recreate`, a 1Gi `ReadWriteOnce` PVC `frigate-clip-state` (kept on
uninstall by default), and a read-only ConfigMap `frigate-clip-config`. The chart never renders or
changes the Secret; credentials are injected as optional `secretKeyRef` environment variables. Config
changes are restart-only. See [`docs/kubernetes.md`](docs/kubernetes.md) for the full runbook,
including migration that preserves the existing `frigate-clip-state` PVC.

### 3. Or run with Docker Compose

```bash
mkdir -m 700 state
sudo chown 10001:10001 state
docker compose up -d --build
docker compose logs -f frigate-clip
```

`compose.yaml` uses `network_mode: host` and runs as UID/GID 10001. Make `state` writable by
`10001:10001` and `config.toml` readable by UID 10001. Remove the `/dev/dri` device block when you
use `hwaccel = "none"` or arm64. Docker Desktop on macOS runs containers in a VM: `network_mode: host`
does not expose the container on the LAN. Use the native binary instead.

### 4. Or run natively with systemd

```bash
cargo build --release --locked
sudo install -d -m 700 -o "$(id -un)" -g "$(id -gn)" /var/lib/frigate-clip
RUST_LOG=info ./target/release/frigate-clip --config config.toml
```

The default `--config` path is `/etc/frigate-clip/config.toml`. The unit is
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

`StateDirectory=frigate-clip` creates `/var/lib/frigate-clip` with mode 0700. Always create the
state directory before you run the binary outside systemd. With `hwaccel = "vaapi"`, uncomment
`SupplementaryGroups=render video` in the unit only if those groups exist on the host.

## How it works

```mermaid
flowchart LR
    subgraph LAN["Same layer-2 network (VLAN)"]
        Frigate["Frigate NVR<br/>HTTP API + MQTT"]
        Go2RTC["go2rtc<br/>RTSP restream"]
        FC["frigate-clip"]
        Hub["HomePod / Apple TV<br/>home hub"]
    end
    iCloud["iCloud+"]

    Frigate -->|"GET /api/config, latest.jpg"| FC
    Frigate -->|"MQTT events"| FC
    FC -->|"RTSP main + sub"| Go2RTC
    FC <-->|"HAP, HDS, SRTP, mDNS"| Hub
    Hub <-->|"Encrypted HKSV clips"| iCloud
```

```mermaid
sequenceDiagram
    participant F as Frigate
    participant C as frigate-clip
    participant H as Home hub
    participant I as iCloud+
    F->>C: MQTT event on prefix/events
    C->>C: Filter camera, label, zone, score
    C->>H: MotionDetected = true
    H->>C: Start HKSV recording
    C->>H: fMP4 H.264/AAC over SRTP
    H->>I: Store encrypted clip
    C->>H: MotionDetected = false after hold
    Note over C,H: Clip stops at max_clip_secs
```

- **Discovery** runs at startup only, with bounded retries.
- **State** lives in `state_dir`, one `<state_key>.json` file per camera. Losing `state_dir` means
  you must pair every camera again.
- **No hot reload.** Configuration changes apply only after a process or pod restart.

## Configuration

Copy [`config.example.toml`](config.example.toml) for the full schema. You need at least one
`[[camera]]` entry or a `[frigate]` section. You can combine both if the names do not collide after
slugging. Unknown keys are rejected.

### `[server]`

| Key | Default | Description |
| --- | --- | --- |
| `setup_code` | required | HomeKit pairing code `DDD-DD-DDD`. |
| `state_dir` | required | HAP keys and pairings. Must exist and be writable (0700). |
| `bind` | `"::"` | Listen address. Use `"0.0.0.0"` for IPv4 only. |
| `base_port` | `51830` | Camera `i` listens on `base_port + i`. |
| `health_port` | disabled | Port for health endpoints and metrics. Must not collide with the HAP range. |
| `hwaccel` | `"none"` | `"vaapi"` uses `/dev/dri/renderD128`. |
| `prebuffer_secs` | `8` | GOP ring buffer kept before an event. |
| `motion_hold_secs` | `10` | Motion stays true after the last matching event. |
| `max_resolution` | `"720p"` | `"360p"` or `"720p"` live view cap. |
| `max_live_sessions` | `2` | Concurrent live view sessions per camera. |
| `info_wait_secs` | `15` | Maximum wait for RTSP stream info at startup. |
| `hsv3` | `false` | Keep `false` with `[frigate]`. v1 uses classic H.264/AAC recording. |
| `legacy` | `"same"` | Only used when `hsv3 = true`. |

### `[frigate]`

| Key | Default | Description |
| --- | --- | --- |
| `url` | required | Frigate base URL. `{host}` in stream templates uses this host. |
| `mqtt_url` | required | MQTT broker URL (`mqtt://` or `mqtts://`). |
| `mqtt_prefix` | `"frigate"` | Subscribes to `<mqtt_prefix>/events`. |
| `cameras` | `[]` (all) | Allowlist of Frigate camera keys. Unknown keys fail startup. |
| `labels` | `[]` (any) | Allowed Frigate labels for motion. |
| `zones` | `[]` (any) | Matches `current_zones` or `entered_zones`. |
| `min_score` | `0.0` | `0.0..=1.0`. Lower scores are ignored. |
| `stream_main_template` | `rtsp://{host}:8554/{camera}_main` | Must contain `{camera}`. Only `{host}` and `{camera}` are valid. |
| `stream_sub_template` | `rtsp://{host}:8554/{camera}_sub` | Same rules as the main template. |
| `max_clip_secs` | `60` | `5..=180`. A clip stops and restarts while motion continues. |
| `overrides` | `{}` | Per-camera overrides keyed by Frigate camera key. |

Per-camera override `[frigate.overrides.<key>]` accepts `name`, `main`, `sub`, `snapshot`,
`enabled`, `recording`, `labels`, `zones`, and `min_score`. An empty `name` is invalid.

### Secrets

The keys `api_token`, `api_username`, `api_password`, `mqtt_username`, and `mqtt_password` resolve
in this order:

1. `<key>_file` path, read at startup.
2. Environment variable: `FRIGATE_API_TOKEN`, `FRIGATE_API_USERNAME`, `FRIGATE_API_PASSWORD`,
   `FRIGATE_MQTT_USERNAME`, or `FRIGATE_MQTT_PASSWORD`.
3. Inline `<key>` in the TOML file.

Do not set an inline key together with a `*_file` or environment variable for the same secret.
Empty values are errors. Values are never logged. In Kubernetes, inject the environment variables
from Secret `frigate-clip-secrets` with `secretKeyRef`. Never put credentials in the ConfigMap or
committed files.

### Manual cameras

`[[camera]]` entries work with or without `[frigate]`. Each entry needs a unique `name`, plus `main`
and `sub` RTSP URLs. Optional keys are `motion = "dvrip://U:P@host:34567"` for DVRIP alarm sensors
and `snapshot`. Frigate-managed cameras ignore a manual `motion` URL. Logs mask `user:pass@` and
`password=` in camera URLs. Review logs before you share them.

## Pairing

1. Start `frigate-clip`. Each camera advertises an `_hap._tcp` accessory on `base_port + i`.
   Frigate cameras come first, ordered by camera key, then manual cameras in file order.
2. In the Home app, tap **Add Accessory** and enter `setup_code`. Repeat for each camera: each
   camera is a separate accessory.
3. Configure live view and HKSV recording in the Home app.
4. Pairings persist in `state_dir`. To pair a camera again, stop the service, delete its state
   file, restart, and remove the old accessory from the Home app.

On Kubernetes, install the Helm chart and see [`docs/kubernetes.md`](docs/kubernetes.md). On
Docker, keep `network_mode: host` on the same layer-2 network as the hub.

## Live view and HKSV recording

- **Live view** starts at the live edge. A recent IDR warms up the stream; without one, the session
  waits for the next IDR. The outgoing GOP is about 1 s. SPS/PPS repeat on every keyframe.
- **Audio** starts with the first video IDR. A separate ffmpeg process inserts A-law silence and
  aligns audio with sender reports.
- **Sessions** end after 30 s without receiver RTCP. A slow receiver drops frames until the next
  IDR.
- **HKSV clips** are H.264 at 1080p or lower with AAC or Opus audio. Compliant sources are remuxed
  without re-encoding. Other sources are transcoded with libx264.
- **Recording** keeps a 4 s GOP, 4 s fragments, and an 8 s prebuffer. Clip output stays at 30 fps.
- **2 CPU budget** — Use `hwaccel = "none"` and set the pod limits to 2 CPU / 1Gi. Keep
  `-threads:v 1` for live view. See [`docs/release.md`](docs/release.md) for the benchmark.
- **HKSV** needs an iCloud+ plan and a home hub. Clips can take a few minutes to appear in the Home
  app.

## Health endpoints and metrics

Set `server.health_port` to enable the health server (for example `8080`):

| Endpoint | Purpose |
| --- | --- |
| `GET /healthz` | `200 ok` while the process is alive. |
| `GET /readyz` | `200` after startup, Frigate discovery, and MQTT `ConnAck`. `503` otherwise. |
| `GET /statusz` | JSON status with readiness, MQTT, and per-camera motion. No URLs or credentials. |
| `GET /metrics` | Prometheus text format with the `frigate_clip_` prefix. |

Metrics labels are limited to `camera` and fixed enums. The endpoint never emits URLs, credentials,
tokens, or payloads. With Kubernetes `hostNetwork: true` or Docker `network_mode: host`, the server
binds on the host. Restrict the port with firewall rules or `bind` when needed.

```yaml
scrape_configs:
  - job_name: frigate-clip
    static_configs:
      - targets: ["<node-lan-ip>:8080"]
    metrics_path: /metrics
```

## Troubleshooting

| Problem | Check |
| --- | --- |
| Camera stays on "Searching" | Same L2 network and mDNS. Allow UDP 5353 and TCP `base_port`..`base_port + N - 1`. Check `state_dir` ownership (0700). |
| Frigate camera is missing | Allowlist, `enabled = false` override, and startup logs. Restart after you add a camera in Frigate. |
| Live view stutters | Test the sub stream with `ffprobe -rtsp_transport tcp`. Try `max_resolution = "360p"`. |
| No motion notifications | Check `mqtt_url`, prefix, and filters. Inspect `/statusz` for `mqtt_connected` and `motion`. |
| Snapshots fail | Check Frigate API auth and `/api/<camera>/latest.jpg`. |
| VAAPI fails | Check `/dev/dri/renderD128` on the host and in the container. Fall back to `hwaccel = "none"`. |
| ffmpeg errors | Install ffmpeg with `libx264`, `libopus`, and `aac`. |
| Config change has no effect | Restart the pod or process. v1 has no hot reload. |

## Testing

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --release
cargo test --locked --test e2e_binary
bash scripts/adapter-boundary.sh
bash scripts/coverage-gate.sh
bash scripts/validate-chart.sh
```

CI runs formatting, clippy, unit tests, the binary e2e test, the coverage gate, chart validation,
a release build, and Docker builds. Real-ffmpeg `#[ignore]` tests and the 2 CPU benchmark are release
prerequisites; see [`docs/release.md`](docs/release.md).

CI cannot verify Apple Home behavior. Test pairing, live view, snapshots, motion notifications, HKSV
clips, and restart behavior with your own hub and cameras before you rely on a release.

## License

FrigateClip is a fork of [`Im-Fran/hksv-rtsp-bridge`](https://github.com/Im-Fran/hksv-rtsp-bridge)
v0.1.2. Upstream copyright and license terms are preserved in [LICENSE](LICENSE) and
[NOTICE](NOTICE). The container image includes both files under `/usr/share/doc/frigate-clip/`.

Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
