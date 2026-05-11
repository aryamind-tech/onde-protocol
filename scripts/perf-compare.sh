#!/usr/bin/env bash
#
# perf-compare.sh — JMH baseline comparator.
#
# Compares two JMH JSON result files and exits non-zero when any
# benchmark regresses (lower throughput or higher latency) by more
# than the configured threshold.
#
# Usage:
#   perf-compare.sh <baseline.json> <current.json> [threshold_pct]
#
# Defaults to a 20 % regression threshold per prompt 10.03 §6.
#
# When the baseline file is missing or empty we treat that as
# "no baseline yet; skip comparison" and exit 0 — this is the
# initial-PR case before any baseline has been committed.

set -euo pipefail

THRESHOLD_PCT="${3:-20}"
BASELINE="${1:-}"
CURRENT="${2:-}"

if [[ -z "${BASELINE}" || -z "${CURRENT}" ]]; then
    echo "usage: $0 <baseline.json> <current.json> [threshold_pct]" >&2
    exit 2
fi

if [[ ! -s "${BASELINE}" ]]; then
    echo "perf-compare: baseline '${BASELINE}' missing or empty — skipping comparison."
    echo "perf-compare: capture a baseline with:"
    echo "  cp ${CURRENT} ${BASELINE} && git add ${BASELINE}"
    exit 0
fi

if [[ ! -s "${CURRENT}" ]]; then
    echo "perf-compare: current results '${CURRENT}' missing or empty." >&2
    exit 2
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "perf-compare: jq is required but not installed." >&2
    exit 2
fi

echo "perf-compare: threshold = ${THRESHOLD_PCT}%"
echo "perf-compare: baseline  = ${BASELINE}"
echo "perf-compare: current   = ${CURRENT}"

# Build a flat list of (benchmark, mode, score) tuples for both files.
extract() {
    jq -r '.[] | [.benchmark, .mode, .primaryMetric.score, .primaryMetric.scoreUnit] | @tsv' "$1"
}

declare -A BASELINE_SCORES
declare -A BASELINE_MODES
declare -A BASELINE_UNITS

while IFS=$'\t' read -r bench mode score unit; do
    [[ -z "${bench}" ]] && continue
    BASELINE_SCORES["${bench}"]="${score}"
    BASELINE_MODES["${bench}"]="${mode}"
    BASELINE_UNITS["${bench}"]="${unit}"
done < <(extract "${BASELINE}")

regressions=0
checks=0

while IFS=$'\t' read -r bench mode score unit; do
    [[ -z "${bench}" ]] && continue
    base_score="${BASELINE_SCORES[${bench}]:-}"
    if [[ -z "${base_score}" ]]; then
        echo "perf-compare: ${bench} — new benchmark (no baseline entry); skipping"
        continue
    fi

    checks=$((checks + 1))

    # JMH conventions:
    #   thrpt  → higher is better
    #   avgt / sample / ss → lower is better
    case "${mode}" in
        thrpt)
            # delta = (current - baseline) / baseline * 100
            # negative delta == regression
            pct=$(awk -v c="${score}" -v b="${base_score}" \
                'BEGIN { if (b == 0) { print 0 } else { printf "%.2f", (c - b) / b * 100 } }')
            regressed=$(awk -v p="${pct}" -v t="${THRESHOLD_PCT}" \
                'BEGIN { print (p < -t) ? 1 : 0 }')
            ;;
        *)
            # avgt / sample / ss → lower is better, so a positive delta is a regression
            pct=$(awk -v c="${score}" -v b="${base_score}" \
                'BEGIN { if (b == 0) { print 0 } else { printf "%.2f", (c - b) / b * 100 } }')
            regressed=$(awk -v p="${pct}" -v t="${THRESHOLD_PCT}" \
                'BEGIN { print (p > t) ? 1 : 0 }')
            ;;
    esac

    if [[ "${regressed}" == "1" ]]; then
        echo "REGRESSION  ${bench}  baseline=${base_score} ${unit}  current=${score} ${unit}  delta=${pct}%"
        regressions=$((regressions + 1))
    else
        echo "ok          ${bench}  baseline=${base_score} ${unit}  current=${score} ${unit}  delta=${pct}%"
    fi
done < <(extract "${CURRENT}")

echo "perf-compare: ${checks} benchmarks compared, ${regressions} regression(s)."

if [[ "${regressions}" -gt 0 ]]; then
    echo "perf-compare: FAIL — ${regressions} benchmark(s) regressed by more than ${THRESHOLD_PCT}%." >&2
    exit 1
fi

echo "perf-compare: PASS"
