#!/usr/bin/env bash
# Coverage gate.
#
# Runs cargo llvm-cov (all tests, including the mock binary e2e) and enforces:
#   * 100% line coverage on src/frigate/**, src/app.rs, src/health.rs,
#     src/config.rs, src/media/snapshot.rs, and src/redact.rs.
#   * >= 97.5% line coverage workspace-wide, excluding only the documented
#     test-only ignored harness src/camera/rtp_session/live_repro.rs (it needs a
#     real camera and is #[ignore]d; production code has no exclusion).
#
# Accepted exclusions: the remaining uncovered lines are bodies of #[ignore]d
# tests needing ffmpeg/ffprobe, a real camera or multicast on a real interface,
# plus defensive error branches, subscriber-off tracing field expressions and
# test-helper arms.
#
# Line counts come from lcov DA records deduplicated per (file, line) so a file
# at 100% has no uncovered executable line. Every required gated file must be
# present in the lcov report with a nonzero line total; a missing file fails the
# gate. Requires `cargo llvm-cov` and `llvm-tools-preview`.
#
# Optional base ref: pass `BASE_REF=<ref>` (or set COVERAGE_BASE_REF, or rely on
# GITHUB_BASE_REF) to report changed files against the base. The gated critical
# set above is always enforced; base ref never loosens it.
set -euo pipefail

if ! command -v cargo-llvm-cov >/dev/null 2>&1 && ! cargo llvm-cov --version >/dev/null 2>&1; then
  echo "coverage-gate: cargo-llvm-cov not found; run: rustup component add llvm-tools-preview && cargo install cargo-llvm-cov --locked" >&2
  exit 1
fi

base_ref=${BASE_REF:-${COVERAGE_BASE_REF:-${GITHUB_BASE_REF:-}}}
if [ -n "$base_ref" ]; then
  if git rev-parse --verify --quiet "$base_ref" >/dev/null 2>&1; then
    changed=$(git diff --name-only "$base_ref"...HEAD -- 'src/*.rs' | wc -l | tr -d ' ')
    echo "coverage-gate: base ref $base_ref ($changed changed src file(s); critical set enforced)"
  else
    echo "coverage-gate: base ref '$base_ref' not found; continuing with critical set" >&2
  fi
fi

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/cov-gate.XXXXXX")
trap 'rm -rf "$tmp_dir"' EXIT
lcov="$tmp_dir/lcov.info"

cargo llvm-cov --locked --lcov --output-path "$lcov"

python3 - "$lcov" <<'PY'
import os
import sys

lcov_path = sys.argv[1]
root = os.getcwd()
frigate_required = {
    "src/frigate/api.rs",
    "src/frigate/config.rs",
    "src/frigate/discovery.rs",
    "src/frigate/event.rs",
    "src/frigate/motion_state.rs",
    "src/frigate/mqtt.rs",
    "src/frigate/status.rs",
}
explicit = {
    "src/app.rs",
    "src/health.rs",
    "src/config.rs",
    "src/media/snapshot.rs",
    "src/redact.rs",
}
required = frigate_required | explicit
excluded = {"src/camera/rtp_session/live_repro.rs"}
workspace_floor = 97.5
file_floor = 100.0

line_counts = {}
cur = None
for raw in open(lcov_path, encoding="utf-8"):
    line = raw.strip()
    if line.startswith("SF:"):
        path = line[3:]
        rel = os.path.relpath(path, root) if os.path.isabs(path) else path
        rel = rel.replace(os.sep, "/")
        cur = rel
        line_counts.setdefault(rel, {})
    elif line.startswith("DA:") and cur is not None:
        parts = line[3:].split(",")
        line_no = int(parts[0])
        count = int(parts[1]) if len(parts) > 1 else 0
        prev = line_counts[cur].get(line_no)
        line_counts[cur][line_no] = count if prev is None else max(prev, count)

stats = {}
for rel, lines in line_counts.items():
    stats[rel] = [sum(1 for c in lines.values() if c > 0), len(lines)]

gated = sorted(
    required
    | {
        rel
        for rel in stats
        if rel.startswith("src/frigate/")
    }
)

errors = []
rows = []
for rel in gated:
    cov, total = stats.get(rel, [0, 0])
    pct = 100.0 * cov / total if total else 0.0
    ok = total > 0 and cov == total
    if total == 0:
        errors.append(f"{rel}: required gated file missing from coverage report")
    elif not ok:
        errors.append(f"{rel}: {pct:.2f}% lines < {file_floor:.2f}%")
    rows.append((rel, cov, total, pct, file_floor, "ok" if ok else "FAIL"))

covered = total = 0
for rel, (cov, tot) in stats.items():
    if rel in excluded:
        continue
    covered += cov
    total += tot
ws_pct = 100.0 * covered / total if total else 0.0
ws_ok = total > 0 and covered * 100 >= workspace_floor * total
if not ws_ok:
    errors.append(f"workspace: {ws_pct:.2f}% lines < {workspace_floor:.2f}%")

name_w = 44
print(f"{'FILE':<{name_w}} {'COVERED':>8} {'TOTAL':>7} {'LINES%':>8} {'FLOOR':>8}  STATUS")
print("-" * (name_w + 44))
for rel, cov, tot, pct, floor, status in rows:
    print(f"{rel:<{name_w}} {cov:>8} {tot:>7} {pct:>7.2f}% {floor:>7.2f}%  {status}")
print("-" * (name_w + 44))
label = "workspace (excl. live_repro.rs)"
print(
    f"{label:<{name_w}} {covered:>8} {total:>7} {ws_pct:>7.2f}% "
    f"{workspace_floor:>7.2f}%  {'ok' if ws_ok else 'FAIL'}"
)
raw_total = sum(tot for _, (_, tot) in stats.items())
raw_covered = sum(cov for _, (cov, _) in stats.items())
print(
    f"info: raw workspace (incl. live_repro.rs) is "
    f"{100.0 * raw_covered / raw_total:.2f}% ({raw_covered}/{raw_total})"
)

if errors:
    print("coverage-gate: FAILED")
    for err in errors:
        print(f"  - {err}")
    sys.exit(1)
print("coverage-gate: ok")
PY
