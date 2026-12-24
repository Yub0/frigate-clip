#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CHART="charts/frigate-clip"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/inputs"

render() {
  local out="$1"
  shift
  helm template frigate-clip "$CHART" "$@" >"$out"
}

expect_fail() {
  local desc="$1"
  shift
  if helm template frigate-clip "$CHART" "$@" >"$WORK/negative.out" 2>&1; then
    echo "expected render failure: $desc" >&2
    exit 1
  fi
}

helm lint --strict "$CHART"

cat >"$WORK/inputs/values-manual.yaml" <<'EOF'
config:
  frigate:
    enabled: false
  cameras:
    - name: Porch
      main: rtsp://porch/main
      sub: rtsp://porch/sub
      motion: rtsp://porch/motion
      snapshot: rtsp://porch/snapshot
EOF

cat >"$WORK/inputs/values-overrides.yaml" <<'EOF'
config:
  frigate:
    overrides:
      zzz:
        name: ZZZ
        enabled: false
        recording: true
        minScore: 0.75
      aaa:
        name: AAA
        labels: [person]
        zones: [driveway]
        minScore: 0.25
EOF

render "$WORK/default.yaml"
render "$WORK/frigate.yaml" -f "$CHART/ci/values-frigate.yaml"
render "$WORK/digest.yaml" --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000
render "$WORK/existing-claim.yaml" --set persistence.existingClaim=my-pvc
render "$WORK/emptydir.yaml" --set persistence.enabled=false
render "$WORK/manual.yaml" -f "$WORK/inputs/values-manual.yaml"
render "$WORK/overrides.yaml" -f "$WORK/inputs/values-overrides.yaml"
render "$WORK/vaapi.yaml" --set config.server.hwaccel=vaapi --set vaapi.enabled=true --set vaapi.renderGid=109
render "$WORK/metrics.yaml" --set metrics.enabled=true --set metrics.service.enabled=true

for file in "$WORK"/*.yaml; do
  if grep -Eq '^kind: (Secret|Namespace)$' "$file"; then
    echo "forbidden kind Secret or Namespace rendered in $file" >&2
    exit 1
  fi
done

grep -q '@sha256:' "$WORK/digest.yaml"
if grep -q '^kind: PersistentVolumeClaim$' "$WORK/existing-claim.yaml"; then
  echo "existingClaim render must not include a PersistentVolumeClaim" >&2
  exit 1
fi
grep -Eq 'claimName: "?my-pvc"?$' "$WORK/existing-claim.yaml"
if grep -q '^kind: PersistentVolumeClaim$' "$WORK/emptydir.yaml"; then
  echo "persistence.enabled=false render must not include a PersistentVolumeClaim" >&2
  exit 1
fi
if grep -q 'persistentVolumeClaim' "$WORK/emptydir.yaml"; then
  echo "persistence.enabled=false render must not reference a persistentVolumeClaim" >&2
  exit 1
fi
grep -A1 '^        - name: state$' "$WORK/emptydir.yaml" | grep -q 'emptyDir: {}'
grep -q '/dev/dri' "$WORK/vaapi.yaml"
grep -A2 'supplementalGroups:' "$WORK/vaapi.yaml" | grep -q '109'
grep -q '^kind: Service$' "$WORK/metrics.yaml"
grep -q 'name: frigate-clip-metrics' "$WORK/metrics.yaml"
grep -q 'prometheus.io/scrape: "true"' "$WORK/metrics.yaml"
grep -q 'prometheus.io/port: "8080"' "$WORK/metrics.yaml"
grep -q 'prometheus.io/path: /metrics' "$WORK/metrics.yaml"

expect_fail "replicaCount=2" --set replicaCount=2
expect_fail "config.frigate.apiToken" --set config.frigate.apiToken=leak
expect_fail "config.frigate.enabled=false without cameras" --set config.frigate.enabled=false
expect_fail "hsv3 with frigate enabled" --set config.frigate.enabled=true --set config.server.hsv3=true
expect_fail "hwaccel=vaapi without vaapi.enabled" --set config.server.hwaccel=vaapi
expect_fail "vaapi.enabled without hwaccel" --set vaapi.enabled=true
expect_fail "vaapi.enabled without renderGid" --set config.server.hwaccel=vaapi --set vaapi.enabled=true
expect_fail "healthPort collision" --set config.server.healthPort=51830
expect_fail "hap port overflow" --set config.server.basePort=65530
expect_fail "duplicate generated port" --set ports.hapSlots=101
expect_fail "schema type error basePort" --set config.server.basePort=notaport

python3 - "$WORK" <<'PY'
import pathlib
import re
import sys
import tomllib

work = pathlib.Path(sys.argv[1])
render_paths = [
    work / "default.yaml",
    work / "frigate.yaml",
    work / "digest.yaml",
    work / "existing-claim.yaml",
    work / "emptydir.yaml",
    work / "manual.yaml",
    work / "overrides.yaml",
    work / "vaapi.yaml",
    work / "metrics.yaml",
]
frigate_required = {
    work / "default.yaml",
    work / "frigate.yaml",
    work / "overrides.yaml",
    work / "vaapi.yaml",
}
frigate_forbidden = {
    work / "manual.yaml",
}

for path in render_paths:
    lines = path.read_text().splitlines()
    blocks = []
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)config\.toml:\s*\|\s*$", line)
        if not m:
            continue
        indent = len(m.group(1)) + 2
        body = []
        for nxt in lines[i + 1:]:
            stripped = nxt.strip()
            if stripped and len(nxt) - len(nxt.lstrip(" ")) < indent:
                break
            body.append(nxt[indent:] if len(nxt) >= indent else "")
        blocks.append("\n".join(body))
    if not blocks:
        raise SystemExit(f"{path.name}: no ConfigMap config.toml block found")
    for block in blocks:
        cfg = tomllib.loads(block)
        server = cfg.get("server", {})
        if server.get("state_dir") != "/var/lib/frigate-clip":
            raise SystemExit(f"{path.name}: unexpected server.state_dir")
        if server.get("health_port") != 8080:
            raise SystemExit(f"{path.name}: unexpected server.health_port")
        if path in frigate_required and "frigate" not in cfg:
            raise SystemExit(f"{path.name}: missing [frigate] section")
        if path in frigate_forbidden and "frigate" in cfg:
            raise SystemExit(f"{path.name}: unexpected [frigate] section")
        if path == work / "default.yaml":
            overrides = cfg.get("frigate", {}).get("overrides")
            if overrides not in (None, {}):
                raise SystemExit(f"{path.name}: frigate.overrides must be nil or empty")
        if path == work / "manual.yaml":
            cameras = cfg.get("camera")
            if not isinstance(cameras, list) or len(cameras) != 1:
                raise SystemExit(f"{path.name}: expected one [[camera]] table")
            camera = cameras[0]
            expected = {
                "name": "Porch",
                "main": "rtsp://porch/main",
                "sub": "rtsp://porch/sub",
                "motion": "rtsp://porch/motion",
                "snapshot": "rtsp://porch/snapshot",
            }
            if camera != expected:
                raise SystemExit(f"{path.name}: unexpected camera entry {camera!r}")
        if path == work / "overrides.yaml":
            overrides = cfg.get("frigate", {}).get("overrides")
            if not isinstance(overrides, dict):
                raise SystemExit(f"{path.name}: missing frigate.overrides")
            if list(overrides.keys()) != ["aaa", "zzz"]:
                raise SystemExit(f"{path.name}: overrides keys not sorted: {list(overrides.keys())}")
            if overrides["aaa"] != {
                "name": "AAA",
                "labels": ["person"],
                "zones": ["driveway"],
                "min_score": 0.25,
            }:
                raise SystemExit(f"{path.name}: unexpected aaa override {overrides['aaa']!r}")
            if overrides["zzz"] != {
                "name": "ZZZ",
                "enabled": False,
                "recording": True,
                "min_score": 0.75,
            }:
                raise SystemExit(f"{path.name}: unexpected zzz override {overrides['zzz']!r}")

chart_text = pathlib.Path("charts/frigate-clip/Chart.yaml").read_text()
cargo_text = pathlib.Path("Cargo.toml").read_text()

version_match = re.search(r"^version:\s*[\"']?([^\"'\s]+)[\"']?\s*$", chart_text, re.MULTILINE)
app_version_match = re.search(r"^appVersion:\s*[\"']?([^\"'\s]+)[\"']?\s*$", chart_text, re.MULTILINE)
cargo_match = re.search(r"^version\s*=\s*[\"']([^\"']+)[\"']", cargo_text, re.MULTILINE)
if not version_match or not app_version_match or not cargo_match:
    raise SystemExit("could not parse chart or crate version")
expected_version = cargo_match.group(1)
if version_match.group(1) != expected_version:
    raise SystemExit(f"Chart.yaml version {version_match.group(1)} != Cargo.toml {expected_version}")
if app_version_match.group(1) != expected_version:
    raise SystemExit(f"Chart.yaml appVersion {app_version_match.group(1)} != Cargo.toml {expected_version}")
PY

cmp LICENSE charts/frigate-clip/LICENSE
cmp NOTICE charts/frigate-clip/NOTICE

echo "chart validation: ok"
