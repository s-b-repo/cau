#!/usr/bin/env bash
# benchmark-wild.sh — run continuous full + hash-blind recall benchmarks
# against held-out real malware samples (MalwareBazaar via scripts/fetch-heldout.sh
# or an isolated local --malware-dir) combined with enterprise benign files.
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(dirname -- "$SCRIPT_DIR")
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/eval-out/benchmark}"
MANIFEST="${REPO_ROOT}/corpus/heldout/manifest.json"
MALWARE_DIR="${MALWARE_DIR:-}"
BENIGN_DIRS="${BENIGN_DIRS:-/usr/bin,/usr/sbin}"
MAX_BENIGN="${MAX_BENIGN:-1000}"

mkdir -p "$OUT_DIR"
cd "$REPO_ROOT"

args=()
if [ -n "$MALWARE_DIR" ]; then
    args+=(--malware-dir "$MALWARE_DIR")
elif [ -f "$MANIFEST" ]; then
    args+=(--malware-manifest "$MANIFEST")
else
    echo "benchmark-wild: no held-out manifest at $MANIFEST and MALWARE_DIR unset" >&2
    echo "  populate first with: CAU_HELDOUT_KEY=... MB_API_KEY=... scripts/fetch-heldout.sh --limit 200" >&2
    exit 0
fi

echo "== 1/2 Full wild + benign benchmark (hashes + YARA + static + peeler + tradecraft) =="
go run ./tools/corpusbench \
    --mode combined \
    "${args[@]}" \
    --benign-dirs "$BENIGN_DIRS" \
    --max-benign "$MAX_BENIGN" \
    --max-malicious-fpr 0.0 \
    --out-json "$OUT_DIR/wild-full.json" \
    --out-md "$OUT_DIR/wild-full.md" \
    --history-jsonl "$OUT_DIR/history.jsonl"

echo "== 2/2 Hash-blind zero-day recall benchmark (--no-hash) =="
go run ./tools/corpusbench \
    --mode wild-malware \
    "${args[@]}" \
    --no-hash \
    --out-json "$OUT_DIR/wild-hashblind.json" \
    --out-md "$OUT_DIR/wild-hashblind.md" \
    --history-jsonl "$OUT_DIR/history.jsonl"
