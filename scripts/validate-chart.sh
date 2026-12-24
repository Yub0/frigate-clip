#!/bin/bash
#
# Validate the frigate-clip Helm chart: lint, rendered output, TOML config,
# metadata, and license files.

set -euo pipefail

readonly CHART_DIR='charts/frigate-clip'
readonly NEGATIVE_OUTPUT_NAME='negative.out'
DIGEST="sha256:$(printf '%064d' 0)"
readonly DIGEST

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

work_dir=''

#######################################
# Print an error message with a timestamp to stderr.
# Arguments:
#   Error message.
# Outputs:
#   Writes the formatted message to stderr.
#######################################
err() {
  echo "[$(date +'%Y-%m-%dT%H:%M:%S%z')]: $*" >&2
}

#######################################
# Remove the temporary work directory.
# Globals:
#   work_dir
#######################################
cleanup() {
  if [[ -n "${work_dir}" ]]; then
    rm -rf "${work_dir}"
  fi
}

#######################################
# Render the Helm chart to a file.
# Arguments:
#   Output file path, followed by `helm template` arguments.
#######################################
render() {
  local output_file="$1"
  shift
  helm template frigate-clip "${CHART_DIR}" "$@" >"${output_file}"
}

#######################################
# Assert that a chart render fails.
# Arguments:
#   Output file path, failure description, followed by `helm template`
#   arguments.
#######################################
expect_fail() {
  local output_file="$1"
  local description="$2"
  shift 2
  if helm template frigate-clip "${CHART_DIR}" "$@" \
    >"${output_file}" 2>&1; then
    err "expected render failure: ${description}"
    exit 1
  fi
}

#######################################
# Assert that an extended regular expression matches a file.
# Arguments:
#   Extended regular expression, file path, and assertion description.
#######################################
expect_match() {
  local pattern="$1"
  local file="$2"
  local description="$3"
  if ! grep -Eq -- "${pattern}" "${file}"; then
    err "missing ${description} in ${file}"
    exit 1
  fi
}

#######################################
# Assert that an extended regular expression does not match a file.
# Arguments:
#   Extended regular expression, file path, and assertion description.
#######################################
expect_no_match() {
  local pattern="$1"
  local file="$2"
  local description="$3"
  if grep -Eq -- "${pattern}" "${file}"; then
    err "unexpected ${description} in ${file}"
    exit 1
  fi
}

#######################################
# Assert that a rendered manifest has no Secret or Namespace resource.
# Arguments:
#   Rendered manifest path.
#######################################
expect_no_forbidden_kind() {
  local file="$1"
  if grep -Eq '^kind: (Secret|Namespace)$' "${file}"; then
    err "forbidden kind Secret or Namespace rendered in ${file}"
    exit 1
  fi
}

#######################################
# Run the chart validation suite.
#######################################
main() {
  local file
  local negative_output

  if ! cd "${ROOT_DIR}"; then
    err "unable to enter repository root: ${ROOT_DIR}"
    exit 1
  fi

  work_dir="$(mktemp -d)"
  trap cleanup EXIT
  mkdir -p "${work_dir}/inputs"
  negative_output="${work_dir}/${NEGATIVE_OUTPUT_NAME}"

  helm lint --strict "${CHART_DIR}"

  cat >"${work_dir}/inputs/values-manual.yaml" <<'EOF'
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

  cat >"${work_dir}/inputs/values-overrides.yaml" <<'EOF'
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

  render "${work_dir}/default.yaml"
  render "${work_dir}/frigate.yaml" \
    -f "${CHART_DIR}/ci/values-frigate.yaml"
  render "${work_dir}/digest.yaml" --set "image.digest=${DIGEST}"
  render "${work_dir}/existing-claim.yaml" \
    --set persistence.existingClaim=my-pvc
  render "${work_dir}/emptydir.yaml" --set persistence.enabled=false
  render "${work_dir}/manual.yaml" \
    -f "${work_dir}/inputs/values-manual.yaml"
  render "${work_dir}/overrides.yaml" \
    -f "${work_dir}/inputs/values-overrides.yaml"
  render "${work_dir}/vaapi.yaml" \
    --set config.server.hwaccel=vaapi \
    --set vaapi.enabled=true \
    --set vaapi.renderGid=109
  render "${work_dir}/metrics.yaml" \
    --set metrics.enabled=true \
    --set metrics.service.enabled=true

  for file in "${work_dir}"/*.yaml; do
    expect_no_forbidden_kind "${file}"
  done

  expect_match '@sha256:' "${work_dir}/digest.yaml" 'digest image'
  expect_no_match '^kind: PersistentVolumeClaim$' \
    "${work_dir}/existing-claim.yaml" \
    'existingClaim PersistentVolumeClaim'
  expect_match 'claimName: "?my-pvc"?$' \
    "${work_dir}/existing-claim.yaml" \
    'existingClaim claim name'
  expect_no_match '^kind: PersistentVolumeClaim$' \
    "${work_dir}/emptydir.yaml" \
    'persistence.enabled=false PersistentVolumeClaim'
  expect_no_match 'persistentVolumeClaim' \
    "${work_dir}/emptydir.yaml" \
    'persistence.enabled=false volume claim reference'

  if ! grep -Eq '^[[:space:]]+emptyDir: \{\}$' \
    < <(grep -A1 '^        - name: state$' "${work_dir}/emptydir.yaml"); then
    err "persistence.enabled=false render must use an emptyDir state volume"
    exit 1
  fi

  expect_match '/dev/dri' "${work_dir}/vaapi.yaml" 'VAAPI device mount'
  if ! grep -Eq '^[[:space:]]*-[[:space:]]*109$' \
    < <(grep -A2 'supplementalGroups:' "${work_dir}/vaapi.yaml"); then
    err "VAAPI render must set supplementalGroups to 109"
    exit 1
  fi

  expect_match '^kind: Service$' "${work_dir}/metrics.yaml" \
    'metrics Service'
  expect_match 'name: frigate-clip-metrics' "${work_dir}/metrics.yaml" \
    'metrics Service name'
  expect_match 'prometheus.io/scrape: "true"' "${work_dir}/metrics.yaml" \
    'metrics scrape annotation'
  expect_match 'prometheus.io/port: "8080"' "${work_dir}/metrics.yaml" \
    'metrics port annotation'
  expect_match 'prometheus.io/path: /metrics' "${work_dir}/metrics.yaml" \
    'metrics path annotation'

  expect_fail "${negative_output}" 'replicaCount=2' \
    --set replicaCount=2
  expect_fail "${negative_output}" 'config.frigate.apiToken' \
    --set config.frigate.apiToken=leak
  expect_fail "${negative_output}" \
    'config.frigate.enabled=false without cameras' \
    --set config.frigate.enabled=false
  expect_fail "${negative_output}" 'hsv3 with frigate enabled' \
    --set config.frigate.enabled=true --set config.server.hsv3=true
  expect_fail "${negative_output}" 'hwaccel=vaapi without vaapi.enabled' \
    --set config.server.hwaccel=vaapi
  expect_fail "${negative_output}" 'vaapi.enabled without hwaccel' \
    --set vaapi.enabled=true
  expect_fail "${negative_output}" 'vaapi.enabled without renderGid' \
    --set config.server.hwaccel=vaapi --set vaapi.enabled=true
  expect_fail "${negative_output}" 'healthPort collision' \
    --set config.server.healthPort=51830
  expect_fail "${negative_output}" 'hap port overflow' \
    --set config.server.basePort=65530
  expect_fail "${negative_output}" 'duplicate generated port' \
    --set ports.hapSlots=101
  expect_fail "${negative_output}" 'schema type error basePort' \
    --set config.server.basePort=notaport

  python3 - "${work_dir}" <<'PY'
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
                raise SystemExit(
                    f"{path.name}: frigate.overrides must be nil or empty"
                )
        if path == work / "manual.yaml":
            cameras = cfg.get("camera")
            if not isinstance(cameras, list) or len(cameras) != 1:
                raise SystemExit(
                    f"{path.name}: expected one [[camera]] table"
                )
            camera = cameras[0]
            expected = {
                "name": "Porch",
                "main": "rtsp://porch/main",
                "sub": "rtsp://porch/sub",
                "motion": "rtsp://porch/motion",
                "snapshot": "rtsp://porch/snapshot",
            }
            if camera != expected:
                raise SystemExit(
                    f"{path.name}: unexpected camera entry {camera!r}"
                )
        if path == work / "overrides.yaml":
            overrides = cfg.get("frigate", {}).get("overrides")
            if not isinstance(overrides, dict):
                raise SystemExit(f"{path.name}: missing frigate.overrides")
            if list(overrides.keys()) != ["aaa", "zzz"]:
                raise SystemExit(
                    f"{path.name}: overrides keys not sorted: "
                    f"{list(overrides.keys())}"
                )
            if overrides["aaa"] != {
                "name": "AAA",
                "labels": ["person"],
                "zones": ["driveway"],
                "min_score": 0.25,
            }:
                raise SystemExit(
                    f"{path.name}: unexpected aaa override {overrides['aaa']!r}"
                )
            if overrides["zzz"] != {
                "name": "ZZZ",
                "enabled": False,
                "recording": True,
                "min_score": 0.75,
            }:
                raise SystemExit(
                    f"{path.name}: unexpected zzz override {overrides['zzz']!r}"
                )

chart_text = pathlib.Path("charts/frigate-clip/Chart.yaml").read_text()
cargo_text = pathlib.Path("Cargo.toml").read_text()

version_match = re.search(
    r"^version:\s*[\"']?([^\"'\s]+)[\"']?\s*$", chart_text, re.MULTILINE
)
app_version_match = re.search(
    r"^appVersion:\s*[\"']?([^\"'\s]+)[\"']?\s*$",
    chart_text,
    re.MULTILINE,
)
cargo_match = re.search(
    r"^version\s*=\s*[\"']([^\"']+)[\"']", cargo_text, re.MULTILINE
)
if not version_match or not app_version_match or not cargo_match:
    raise SystemExit("could not parse chart or crate version")
expected_version = cargo_match.group(1)
if version_match.group(1) != expected_version:
    raise SystemExit(
        f"Chart.yaml version {version_match.group(1)} != "
        f"Cargo.toml {expected_version}"
    )
if app_version_match.group(1) != expected_version:
    raise SystemExit(
        f"Chart.yaml appVersion {app_version_match.group(1)} != "
        f"Cargo.toml {expected_version}"
    )
PY

  cmp LICENSE charts/frigate-clip/LICENSE
  cmp NOTICE charts/frigate-clip/NOTICE

  echo 'chart validation: ok'
}

main "$@"
