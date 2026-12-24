#!/usr/bin/env bash
# Adapter boundary gate: HAP/HDS and upstream camera/media modules must not depend
# on the Frigate adapter (`crate::frigate`, grouped `crate::{..., frigate, ...}`,
# or `super::...::frigate` paths, including multi-line imports). Comments and
# string literals are ignored. src/app.rs is the composition root and is allowed
# to reference both sides; it is outside scan_dirs. Additive seams may be
# allowlisted below with a reason; the allowlist is intentionally empty today.
set -euo pipefail

allowlist_entries=""
# Add allowed relative paths here with a reason, e.g.:
# allowlist_entries="$allowlist_entries src/camera/recording.rs"

scan_dirs=(src/hap src/hds src/camera src/media)
for dir in "${scan_dirs[@]}"; do
  if [ ! -d "$dir" ]; then
    printf 'adapter-boundary: scan directory missing: %s\n' "$dir" >&2
    exit 1
  fi
done

python3 - "$allowlist_entries" "${scan_dirs[@]}" <<'PY'
import os
import re
import sys

allowlist = set(sys.argv[1].split())
scan_dirs = sys.argv[2:]


def strip_comments_and_strings(src):
    out = list(src)
    i = 0
    n = len(src)

    def blank(pos):
        if out[pos] != "\n":
            out[pos] = " "

    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            blank(i)
            blank(i + 1)
            i += 2
            while i < n and src[i] != "\n":
                blank(i)
                i += 1
        elif c == "/" and nxt == "*":
            depth = 1
            blank(i)
            blank(i + 1)
            i += 2
            while i < n and depth:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    blank(i)
                    blank(i + 1)
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    blank(i)
                    blank(i + 1)
                    i += 2
                else:
                    blank(i)
                    i += 1
        elif c == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = j - i - 1
                terminator = '"' + "#" * hashes
                end = src.find(terminator, j + 1)
                end = n if end == -1 else end + len(terminator)
                for k in range(i, end):
                    blank(k)
                i = end
                continue
            i += 1
        elif c == '"':
            blank(i)
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\" and i + 1 < n:
                    blank(i)
                    blank(i + 1)
                    i += 2
                else:
                    blank(i)
                    i += 1
            if i < n:
                blank(i)
                i += 1
        else:
            i += 1
    return "".join(out)


path_re = re.compile(
    r"(?<![\w:])(?:crate|super)\s*::(?:\s*(?:super|self|[A-Za-z_]\w*)\s*::)*\s*frigate\b"
)
group_open_re = re.compile(
    r"(?<![\w:])(?:crate|super)\s*::(?:\s*(?:super|self|[A-Za-z_]\w*)\s*::)*\s*\{"
)
group_item_re = re.compile(r"(?<![:\w])frigate\b")


def find_matches(stripped):
    hits = []
    for m in path_re.finditer(stripped):
        hits.append(m.start())
    for m in group_open_re.finditer(stripped):
        start = m.end() - 1
        depth = 0
        end = None
        for pos in range(start, len(stripped)):
            ch = stripped[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = pos
                    break
        if end is None:
            hits.append(m.start())
            continue
        body = stripped[start + 1 : end]
        for item in group_item_re.finditer(body):
            hits.append(start + 1 + item.start())
    return sorted(set(hits))


violations = 0
for scan_dir in scan_dirs:
    for root, dirs, files in os.walk(scan_dir):
        dirs.sort()
        for name in sorted(files):
            if not name.endswith(".rs"):
                continue
            path = os.path.join(root, name)
            rel = os.path.normpath(path).replace(os.sep, "/")
            if rel in allowlist:
                continue
            with open(path, encoding="utf-8") as fh:
                original = fh.read()
            stripped = strip_comments_and_strings(original)
            lines = original.splitlines()
            for pos in find_matches(stripped):
                line_no = original.count("\n", 0, pos) + 1
                text = lines[line_no - 1].strip() if line_no - 1 < len(lines) else ""
                print(f"adapter-boundary: {rel}:{line_no}: forbidden Frigate adapter reference: {text}")
                violations += 1

if violations:
    print(f"adapter-boundary: {violations} violation(s) found", file=sys.stderr)
    sys.exit(1)
print("adapter-boundary: ok (no Frigate adapter references in HAP/HDS/camera/media)")
PY
