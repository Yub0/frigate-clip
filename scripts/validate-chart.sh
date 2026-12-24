#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CHART="charts/frigate-clip"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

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

render "$WORK/default.yaml"
render "$WORK/frigate.yaml" -f "$CHART/ci/values-frigate.yaml"
render "$WORK/digest.yaml" --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000
render "$WORK/existing-claim.yaml" --set persistence.existingClaim=my-pvc
render "$WORK/vaapi.yaml" --set config.server.hwaccel=vaapi --set vaapi.enabled=true --set vaapi.renderGid=109
render "$WORK/metrics.yaml" --set metrics.service.enabled=true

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
grep -q '/dev/dri' "$WORK/vaapi.yaml"
grep -A2 'supplementalGroups:' "$WORK/vaapi.yaml" | grep -q '109'
grep -q '^kind: Service$' "$WORK/metrics.yaml"
grep -q 'name: frigate-clip-metrics' "$WORK/metrics.yaml"

expect_fail "replicaCount=2" --set replicaCount=2
expect_fail "config.frigate.apiToken" --set config.frigate.apiToken=leak
expect_fail "config.frigate.enabled=false without cameras" --set config.frigate.enabled=false
expect_fail "hsv3 with frigate enabled" --set config.frigate.enabled=true --set config.server.hsv3=true
expect_fail "hwaccel=vaapi without vaapi.enabled" --set config.server.hwaccel=vaapi
expect_fail "vaapi.enabled without hwaccel" --set vaapi.enabled=true
expect_fail "healthPort collision" --set config.server.healthPort=51830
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
    work / "vaapi.yaml",
    work / "metrics.yaml",
]
frigate_required = {
    work / "default.yaml",
    work / "frigate.yaml",
    work / "vaapi.yaml",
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
        if path == work / "default.yaml":
            overrides = cfg.get("frigate", {}).get("overrides")
            if overrides not in (None, {}):
                raise SystemExit(f"{path.name}: frigate.overrides must be nil or empty")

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
