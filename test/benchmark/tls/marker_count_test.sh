#!/usr/bin/env bash
# Exercise the benchmark's marker accounting without a live capture.
set -euo pipefail

[[ "$(uname -s)" == Linux ]] || { echo 'Marker checks require Linux' >&2; exit 1; }
# shellcheck source=test/benchmark/tls/run_benchmark.sh
source "$(dirname "${BASH_SOURCE[0]}")/run_benchmark.sh"

event_log="$(mktemp)"
trap 'rm -f "$event_log"' EXIT
prefix="ECAPTURE_BENCH_1_CAPTURE_42_"

check_count() {
    local direction="$1" expected="$2" actual
    actual="$(count_unique_markers "$event_log" "${prefix}${direction}_")"
    [[ "$actual" == "$expected" ]] || fail "$direction: expected $expected markers, got $actual"
}

BENCH_REQUESTS=2
check_count REQ 0
printf '%s\n' "ECAPTURE_BENCH_2_CAPTURE_42_REQ_000001" >"$event_log"
check_count REQ 0

# A duplicate and an unexpected ID must not make up for the missing second request.
printf '%s\n' "${prefix}REQ_000001 ${prefix}REQ_000001 ${prefix}REQ_000003" \
    "${prefix}RESP_000002 ${prefix}RESP_000001" >>"$event_log"
check_count REQ 1
check_count RESP 2

printf '%s\n' "${prefix}REQ_000000" "${prefix}REQ_00001" "${prefix}REQ_0000002" >"$event_log"
check_count REQ 0

# The first six digits of 1000000 are also a valid request ID.
BENCH_REQUESTS=1000000
printf '%sREQ_%06d\n' "$prefix" 100000 "$prefix" 1000000 >"$event_log"
check_count REQ 2
printf '%sRESP_%06d\n' "$prefix" 999999 "$prefix" 1000000 "$prefix" 1000001 >>"$event_log"
check_count RESP 2
