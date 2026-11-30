#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CORPUS_DIR="${CODEKNIFE_CORPUS_DIR:-/tmp/codeknife-oss-corpus}"
OUT_DIR="${CODEKNIFE_CORPUS_OUT:-/tmp/codeknife-oss-audit}"
BIN="${CODEKNIFE_BIN:-$ROOT_DIR/target/release/codeknife}"

if [ ! -x "$BIN" ]; then
  echo "Building release binary..."
  (cd "$ROOT_DIR" && cargo build --release)
fi

mkdir -p "$CORPUS_DIR" "$OUT_DIR"

REPOS=(
  "ripgrep|https://github.com/BurntSushi/ripgrep.git"
  "zod|https://github.com/colinhacks/zod.git"
  "httpx|https://github.com/encode/httpx.git"
  "chi|https://github.com/go-chi/chi.git"
  "fd|https://github.com/sharkdp/fd.git"
)

for entry in "${REPOS[@]}"; do
  name="${entry%%|*}"
  url="${entry##*|}"
  dest="$CORPUS_DIR/$name"
  if [ ! -d "$dest/.git" ]; then
    echo "Cloning $name..."
    git clone --depth 1 "$url" "$dest"
  fi
  echo "Auditing $name (read-only --no-cache)..."
  "$BIN" --no-cache --path "$dest" check --format json > "$OUT_DIR/$name.json" || true
  "$BIN" --no-cache --path "$dest" map --out "$OUT_DIR/$name-map.html" >/dev/null
done

python3 - "$OUT_DIR" <<'PY'
import glob, json, os, sys
from collections import Counter

out_dir = sys.argv[1]
print(f"{'Repo':12s} {'Files':>6s} {'Time(ms)':>9s} {'Errors':>7s} {'Warns':>7s} {'Info':>7s}  Top Rules")
for path in sorted(glob.glob(os.path.join(out_dir, "*.json"))):
    name = os.path.basename(path)[:-5]
    data = json.load(open(path))
    findings = data.get("findings", [])
    e = sum(1 for f in findings if f["severity"] == "error")
    w = sum(1 for f in findings if f["severity"] == "warning")
    i = sum(1 for f in findings if f["severity"] == "info")
    top = ", ".join(f"{r}:{n}" for r, n in Counter(f["rule"] for f in findings).most_common(3))
    print(f"{name:12s} {data.get('files_scanned', 0):6d} {data.get('elapsed_ms', 0):9d} {e:7d} {w:7d} {i:7d}  {top}")
PY
