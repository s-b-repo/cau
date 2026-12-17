#!/usr/bin/env bash
# benchmark-enterprise.sh — measure CAU false-positive rate, near-misses,
# throughput (MB/s), p95/p99 latency, and peak RSS across real enterprise Linux
# system binaries, libraries, scripts, and configs.
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(dirname -- "$SCRIPT_DIR")
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/eval-out/benchmark}"
MAX_BENIGN="${MAX_BENIGN:-3000}"
BENIGN_DIRS="${BENIGN_DIRS:-/usr/bin,/usr/sbin,/etc,/usr/share/doc}"
MAX_SUSP_FPR="${MAX_SUSP_FPR:-0.01}"

mkdir -p "$OUT_DIR"
cd "$REPO_ROOT"

go run ./tools/corpusbench \
    --mode enterprise-benign \
    --benign-dirs "$BENIGN_DIRS" \
    --max-benign "$MAX_BENIGN" \
    --max-malicious-fpr 0.0 \
    --max-suspicious-fpr "$MAX_SUSP_FPR" \
    --out-json "$OUT_DIR/enterprise-benign.json" \
    --out-md "$OUT_DIR/enterprise-benign.md" \
    --history-jsonl "$OUT_DIR/history.jsonl"
