# Release checklist

This document covers release prerequisites for `frigate-clip`: gates, real ffmpeg smoke tests,
the 2 CPU benchmark, and container image publishing. Never commit credentials, SRTP keys, RTSP
URLs, or tokens.

## 1. Version and gates

Bump `Cargo.toml` and `Cargo.lock` together, then run from the repository root:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --test e2e_binary
cargo test --locked --release
bash scripts/adapter-boundary.sh
bash scripts/coverage-gate.sh
kubectl kustomize deploy/k8s/base >/dev/null
kubectl kustomize deploy/k8s/overlays/frigate >/dev/null
```

The coverage gate enforces 100% line coverage on the critical files and at least 97.5% workspace
coverage, excluding only the ignored real-camera harness `src/camera/rtp_session/live_repro.rs`.

## 2. Real ffmpeg smoke tests

Prerequisites: `ffmpeg` and `ffprobe` on `PATH` with x264 `repeat-headers`, `-forced-idr`, and
AAC/Opus muxers. The ignored tests need real processes:

```bash
cargo test --locked --release -- --ignored legacy_ffmpeg_sends_h264_srtp_over_udp
cargo test --locked --release -- --ignored ffmpeg_sends_srtp_over_udp
cargo test --locked --release -- --ignored audio_rtp_has_no_gaps_while_video_transcodes
cargo test --locked --release -- --ignored remux_and_transcode_outputs_probe_clean
cargo test --locked --release -- --ignored splitter_on_real_ffmpeg_output
cargo test --locked --release -- --ignored ffmpeg_converts_alaw_to_opus_rtp
cargo test --locked --release -- --ignored ffmpeg_killed_on_drop
```

These verify H.264 SRTP over UDP, audio/video RTP interleaving, HKSV recording fMP4 output, and
ffmpeg process cleanup. Tests requiring a real camera (`real_camera_records_fmp4`, the live
repro against a camera) or a real multicast interface (`mdns_update_live`) stay opt-in through
their environment variables.

## 3. 2 CPU benchmark

Target: one Frigate main stream 2304x1296 H.264 -> 1080p@30 HKSV recording transcode
(`superfast`, `-threads:v 1`, `-tune zerolatency`, `-bf 0`, explicit x264 params, `-forced-idr 1`,
2000 kbps default profile high/level 4.0, 4 s GOP) running concurrently with a live 720p
`ultrafast` transcode (`-threads:v 1`, `-preset ultrafast -tune zerolatency`, 600 kbps, from a
640x360 HEVC sub stream, 15 fps) inside a container limited to 2 CPUs.

Procedure: generate a 25 s 2304x1296@15fps H.264 `testsrc2` source and a 640x360 HEVC `testsrc2`
sub source, run in `debian:bookworm` with `podman run --cpus=2`, feed the live source at 15 fps into
the live args over a pipe, start the recording transcode 2 s later with the recording args via
stdin, and stop the live feed 1 s after recording exits. Both processes run under the same 2 CPU
cgroup quota.

Reference run on an arm64 2-vCPU container (re-check on your target x86_64 hardware before sizing
deployments):

| Recording bitrate | Recording wall | Wall throughput | Recording CPU | Recording max RSS | Live ffmpeg fps / speed | Live CPU | Live max RSS |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2000 kbps (default) | 5.23 s | 4.78x (143.3 fps) | 5.13 + 0.15 s | 124 MiB | 16 fps / 0.998x | 0.46 + 0.20 s | 66 MiB |
| 800 kbps | 4.84 s | 5.17x (155.1 fps) | 4.62 + 0.15 s | 123 MiB | 16 fps / 0.998x | 0.41 + 0.17 s | 66 MiB |

Both clips are 25.000 s, 750 frames, 1920x1080 H.264 High@4.0 30 fps, and decode cleanly with
`ffmpeg -v error -i clip.mp4 -f null -` (exit 0). Recording stays well above 1.0x realtime and live
stays at realtime `0.998x` with sub-4 ms input backpressure.

## 4. Container image

The `Dockerfile` builds both stages directly on an x86_64 host with Docker or Podman:

```bash
podman build --platform linux/amd64 -t frigate-clip:0.2.0 .
podman image inspect frigate-clip:0.2.0 --format 'arch={{.Architecture}} os={{.Os}}'
# arch=amd64 os=linux
podman run --rm --platform linux/amd64 frigate-clip:0.2.0 --help
# usage: frigate-clip [--config <path>]  (default /etc/frigate-clip/config.toml)
```

On Apple Silicon, the build stage under `--platform linux/amd64` qemu-user can fail with
`rustc -vV` SIGSEGV. Cross-compile the release binary (`cargo zigbuild --locked --release --target
x86_64-unknown-linux-musl`) and run the same runtime stage locally, or rely on the native x86_64 CI
builder for published images.

## 5. Publishing a release

1. Ensure CI is green on `main`.
2. Tag a release commit (`vX.Y.Z` for a stable release, or `vX.Y.Z-rc.1` for a pre-release).
3. `.github/workflows/release.yml` builds amd64 and arm64 images, pushes
   `ghcr.io/<owner>/frigate-clip` with the version tag (and `latest` for stable tags), and attaches
   OCI labels including the GPL-3.0-only license.
4. Verify the published image architecture and `--help`, then smoke-test `/healthz`, `/readyz`,
   `/statusz`, and `/metrics` on a test deployment before announcing the release.
5. Rollback: pin the previous image tag/digest in your deployment configuration and confirm the pod
   reports healthy readiness and status. Pairing state and the state volume are unchanged across
   patch/minor releases.
